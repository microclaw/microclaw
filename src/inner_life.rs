//! Inner life (1.2): the dreaming loop and the proactive loop.
//!
//! Both are OFF by default and, once enabled, run only in chats switched on
//! with `/dream on` / `/proactive on` (runtime meta `dreaming:<chat>` /
//! `proactive:<chat>`) unless `all_chats` is set. Every dream is a row in
//! `dream_runs` (snapshot, changes, tokens; undoable); every proactive
//! decision, silent ones included, is a row in `proactive_logs`.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{Timelike, Utc};
use tokio::time::{Duration, MissedTickBehavior};
use tracing::{info, warn};

use crate::agent_engine::{process_with_agent, AgentRequestContext};
use crate::runtime::AppState;
use microclaw::engine::budget::{self, BudgetPhase};
use microclaw::engine::channel::{
    deliver_and_store_bot_message, get_chat_routing, ChatRouting, ConversationKind,
};
use microclaw::engine::inner_life::{
    aux_model, dreaming_on_for, log_usage, proactive_on_for, response_text, run_dream,
};
use microclaw::engine::proactive::{self, Trigger};
use microclaw::engine::storage::db::{call_blocking, AgendaItem, UsageWindow};
use microclaw::protocol::llm_types::{Message, MessageContent};

// ------------------------------------------------------------------ dreaming

pub fn spawn_dreaming(state: Arc<AppState>) {
    if !state.config.dreaming.enabled {
        return;
    }
    crate::supervision::spawn_supervised("dreaming", move || {
        let state = state.clone();
        async move {
            info!(
                "Dreaming started (idle_hours={}, min_interval_hours={}, all_chats={})",
                state.config.dreaming.idle_hours,
                state.config.dreaming.min_interval_hours,
                state.config.dreaming.all_chats
            );
            let mut ticker = tokio::time::interval(Duration::from_secs(1800));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                run_due_dreams(&state).await;
            }
        }
    });
}

async fn run_due_dreams(state: &Arc<AppState>) {
    let cfg = &state.config.dreaming;
    let cutoff = (Utc::now() - chrono::Duration::hours(cfg.idle_hours.max(1) as i64)).to_rfc3339();
    let chats =
        match call_blocking(state.db.clone(), move |db| db.list_idle_chats(&cutoff, 100)).await {
            Ok(v) => v,
            Err(e) => {
                warn!("dreaming: failed to list idle chats: {e}");
                return;
            }
        };
    let min_gap = chrono::Duration::hours(cfg.min_interval_hours.max(1) as i64);
    for chat_id in chats {
        if !dreaming_on_for(state, chat_id).await {
            continue;
        }
        let last = call_blocking(state.db.clone(), move |db| db.last_dream_run_at(chat_id))
            .await
            .ok()
            .flatten()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(&t).ok());
        if last.is_some_and(|t| Utc::now().signed_duration_since(t) < min_gap) {
            continue;
        }
        match run_dream(state, chat_id).await {
            Ok(outcome) => info!("dreaming: chat {chat_id}: {outcome}"),
            Err(e) => warn!("dreaming: chat {chat_id} failed: {e}"),
        }
    }
}

// ----------------------------------------------------------------- proactive

/// Per-chat cursors of the proactive loop (in memory; a restart starts
/// from "now", so old messages never fire a watch twice).
#[derive(Default)]
struct ProactiveCursors {
    watch_since: HashMap<i64, String>,
    group_since: HashMap<i64, String>,
    idle_checked: HashMap<i64, chrono::DateTime<Utc>>,
}

pub fn spawn_proactive(state: Arc<AppState>) {
    if !state.config.proactive.enabled {
        return;
    }
    crate::supervision::spawn_supervised("proactive", move || {
        let state = state.clone();
        async move {
            let cfg = &state.config.proactive;
            info!(
                "Proactive loop started (threshold={}, daily_token_cap_per_chat={}, group={}, idle_hours={})",
                cfg.threshold, cfg.daily_token_cap_per_chat, cfg.group_interjection, cfg.idle_checkin_hours
            );
            let mut cursors = ProactiveCursors::default();
            let started = Utc::now().to_rfc3339();
            let mut ticker = tokio::time::interval(Duration::from_secs(cfg.tick_secs.max(15)));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                proactive_tick(&state, &mut cursors, &started).await;
            }
        }
    });
}

async fn proactive_tick(state: &Arc<AppState>, cursors: &mut ProactiveCursors, started: &str) {
    let now = Utc::now();
    let now_s = now.to_rfc3339();

    // 1. Due agenda items.
    let n = now_s.clone();
    let due = call_blocking(state.db.clone(), move |db| db.due_agenda_items(&n, 50))
        .await
        .unwrap_or_default();
    for item in due {
        let decided = evaluate(state, item.chat_id, Trigger::AgendaDue, Some(&item)).await;
        if decided != Decision::Deferred {
            let (id, at) = (item.id, now_s.clone());
            let _ = call_blocking(state.db.clone(), move |db| {
                db.mark_agenda_triggered(id, &at)
            })
            .await;
        }
    }

    // 2. Watches: new non-bot messages that mention the pattern.
    let watches = call_blocking(state.db.clone(), |db| db.open_watches())
        .await
        .unwrap_or_default();
    let mut by_chat: HashMap<i64, Vec<AgendaItem>> = HashMap::new();
    for w in watches {
        by_chat.entry(w.chat_id).or_default().push(w);
    }
    for (chat_id, items) in by_chat {
        let since = cursors
            .watch_since
            .get(&chat_id)
            .cloned()
            .unwrap_or_else(|| started.to_string());
        let s = since.clone();
        let msgs = call_blocking(state.db.clone(), move |db| {
            db.get_messages_since(chat_id, &s, 100)
        })
        .await
        .unwrap_or_default();
        if let Some(last) = msgs.last() {
            cursors.watch_since.insert(chat_id, last.timestamp.clone());
        }
        let texts: Vec<String> = msgs
            .iter()
            .filter(|m| !m.is_from_bot)
            .map(|m| m.content.to_lowercase())
            .collect();
        for item in items {
            let Some(pattern) = item.watch_pattern.as_deref().map(str::to_lowercase) else {
                continue;
            };
            if pattern.trim().is_empty() || !texts.iter().any(|t| t.contains(pattern.trim())) {
                continue;
            }
            evaluate(state, chat_id, Trigger::Watch, Some(&item)).await;
            let (id, at) = (item.id, now_s.clone());
            let _ = call_blocking(state.db.clone(), move |db| {
                db.mark_agenda_triggered(id, &at)
            })
            .await;
        }
    }

    // 3. Group conversations the bot was not addressed in (opt-in).
    if state.config.proactive.group_interjection {
        let since = (now - chrono::Duration::minutes(10)).to_rfc3339();
        let chats = call_blocking(state.db.clone(), move |db| {
            db.get_active_chat_ids_since(&since)
        })
        .await
        .unwrap_or_default();
        for chat_id in chats {
            let since = cursors
                .group_since
                .get(&chat_id)
                .cloned()
                .unwrap_or_else(|| started.to_string());
            let s = since.clone();
            let fresh = call_blocking(state.db.clone(), move |db| {
                db.get_messages_since(chat_id, &s, 50)
            })
            .await
            .unwrap_or_default();
            let Some(last) = fresh.last() else { continue };
            cursors.group_since.insert(chat_id, last.timestamp.clone());
            // Only when the latest message is from someone else and the bot
            // has not answered since.
            if last.is_from_bot || fresh.iter().any(|m| m.is_from_bot) {
                continue;
            }
            evaluate(state, chat_id, Trigger::Group, None).await;
        }
    }

    // 4. Long silences (opt-in).
    let idle_hours = state.config.proactive.idle_checkin_hours;
    if idle_hours > 0 {
        let cutoff = (now - chrono::Duration::hours(idle_hours as i64)).to_rfc3339();
        let chats = call_blocking(state.db.clone(), move |db| db.list_idle_chats(&cutoff, 100))
            .await
            .unwrap_or_default();
        let gap = chrono::Duration::hours(idle_hours as i64);
        for chat_id in chats {
            if cursors
                .idle_checked
                .get(&chat_id)
                .is_some_and(|t| now.signed_duration_since(*t) < gap)
            {
                continue;
            }
            cursors.idle_checked.insert(chat_id, now);
            evaluate(state, chat_id, Trigger::Idle, None).await;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    /// Not this chat, or quiet hours: try again later, nothing logged.
    Deferred,
    /// Logged (silent, skipped, failed or spoke).
    Logged,
}

#[allow(clippy::too_many_arguments)]
async fn log_decision(
    state: &AppState,
    chat_id: i64,
    trigger: Trigger,
    decision: &str,
    motive: Option<f64>,
    reason: Option<String>,
    item: Option<i64>,
    tokens: i64,
) -> Decision {
    let decision = decision.to_string();
    let _ = call_blocking(state.db.clone(), move |db| {
        db.log_proactive(
            chat_id,
            trigger.as_str(),
            &decision,
            motive,
            reason.as_deref(),
            item,
            tokens,
        )
    })
    .await;
    Decision::Logged
}

fn quiet_now(state: &AppState, chat_id: i64) -> bool {
    let Some(window) = state
        .config
        .proactive
        .quiet_hours
        .as_deref()
        .and_then(microclaw::engine::config::parse_quiet_hours)
    else {
        return false;
    };
    let tz_name = microclaw::engine::chat_timezone::effective_timezone(
        &state.db,
        chat_id,
        &state.config.timezone,
    );
    let tz: chrono_tz::Tz = tz_name.parse().unwrap_or(chrono_tz::UTC);
    let local = Utc::now().with_timezone(&tz);
    microclaw::engine::config::in_quiet_hours(window, local.hour() * 60 + local.minute())
}

async fn evaluate(
    state: &Arc<AppState>,
    chat_id: i64,
    trigger: Trigger,
    item: Option<&AgendaItem>,
) -> Decision {
    let cfg = &state.config.proactive;
    if !proactive_on_for(state, chat_id).await {
        return Decision::Deferred;
    }
    let Some(routing) = get_chat_routing(&state.channel_registry, state.db.clone(), chat_id)
        .await
        .ok()
        .flatten()
    else {
        return Decision::Deferred;
    };
    if trigger == Trigger::Group && !matches!(routing.conversation, ConversationKind::Group) {
        return Decision::Deferred;
    }
    if quiet_now(state, chat_id) {
        return Decision::Deferred;
    }
    let item_id = item.map(|i| i.id);
    let item_text = item.map(|i| i.content.clone());

    // Rate limit (agenda items are commitments: they are not rate limited).
    if trigger != Trigger::AgendaDue {
        let last = call_blocking(state.db.clone(), move |db| {
            db.last_proactive_spoke_at(chat_id)
        })
        .await
        .ok()
        .flatten()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(&t).ok());
        let gap = chrono::Duration::minutes(cfg.min_interval_mins as i64);
        if last.is_some_and(|t| Utc::now().signed_duration_since(t) < gap) {
            if trigger == Trigger::Watch {
                return log_decision(
                    state,
                    chat_id,
                    trigger,
                    "skipped_rate",
                    None,
                    Some("spoke too recently".into()),
                    item_id,
                    0,
                )
                .await;
            }
            return Decision::Deferred;
        }
    }

    // Daily cost cap for proactive work, then the operator's budgets.
    let day_start = budget::day_start_utc(&state.config);
    let spent = call_blocking(state.db.clone(), move |db| {
        db.proactive_tokens_since(chat_id, &day_start)
    })
    .await
    .unwrap_or(0);
    if cfg.daily_token_cap_per_chat > 0 && spent >= cfg.daily_token_cap_per_chat {
        if item.is_some() {
            return log_decision(
                state,
                chat_id,
                trigger,
                "skipped_budget",
                None,
                Some(format!(
                    "daily proactive cap reached ({spent} of {} tokens)",
                    cfg.daily_token_cap_per_chat
                )),
                item_id,
                0,
            )
            .await;
        }
        return Decision::Deferred;
    }
    if let Some(text) = budget::check(
        &state.config,
        state.db.clone(),
        chat_id,
        None,
        BudgetPhase::BeforeTurn,
    )
    .await
    {
        return log_decision(
            state,
            chat_id,
            trigger,
            "skipped_budget",
            None,
            Some(text),
            item_id,
            0,
        )
        .await;
    }

    // Motive check: small model, minimal context.
    let recent = call_blocking(state.db.clone(), move |db| {
        db.get_recent_messages(chat_id, 12)
    })
    .await
    .unwrap_or_default();
    let recent: Vec<(String, String)> = recent
        .iter()
        .map(|m| (m.sender_name.clone(), m.content.clone()))
        .collect();
    let prompt = proactive::build_motive_prompt(trigger, item_text.as_deref(), &recent);
    let model = aux_model(state, cfg.evaluator_model.as_deref());
    let response = match state
        .llm
        .send_message_with_model(
            proactive::MOTIVE_SYSTEM_PROMPT,
            vec![Message {
                role: "user".into(),
                content: MessageContent::Text(prompt),
            }],
            None,
            model.as_deref(),
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return log_decision(
                state,
                chat_id,
                trigger,
                "failed",
                None,
                Some(format!("motive check failed: {e}")),
                item_id,
                0,
            )
            .await;
        }
    };
    let (input_tokens, output_tokens) = response
        .usage
        .as_ref()
        .map(|u| (i64::from(u.input_tokens), i64::from(u.output_tokens)))
        .unwrap_or((0, 0));
    let model_name = model.unwrap_or_else(|| state.config.model.clone());
    log_usage(
        state,
        chat_id,
        &routing.channel_name,
        &model_name,
        input_tokens,
        output_tokens,
        "proactive_motive",
    )
    .await;
    let motive_tokens = input_tokens + output_tokens;
    let motive = proactive::parse_motive(&response_text(&response.content));
    let persona =
        microclaw::engine::persona::persona_for_chat(&state.config, &routing.channel_name, chat_id);
    let mood = if state.config.persona.affect.enabled {
        microclaw::engine::affect::load(&state.db, chat_id)
            .await
            .map(|s| s.pad)
    } else {
        None
    };
    let threshold = proactive::adjusted_threshold(cfg.threshold, &persona, mood);
    if !proactive::should_speak(&motive, threshold) {
        let reason = format!(
            "{} (motive {:.2} < threshold {:.2})",
            motive.reason, motive.motive, threshold
        );
        return log_decision(
            state,
            chat_id,
            trigger,
            "silent",
            Some(motive.motive),
            Some(reason),
            item_id,
            motive_tokens,
        )
        .await;
    }

    // Speak: one full proactive turn, which may still say SKIP.
    let watermark = budget::usage_watermark(state.db.clone()).await;
    let turn_prompt = proactive::turn_prompt(trigger, item_text.as_deref(), &motive.reason);
    let reply = process_with_agent(
        state,
        AgentRequestContext {
            caller_channel: &routing.channel_name,
            chat_id,
            chat_type: routing.conversation.as_agent_chat_type(),
        },
        Some(&turn_prompt),
        None,
    )
    .await;
    let turn_tokens = budget::window_totals(
        &state.config,
        state.db.clone(),
        UsageWindow {
            chat_id: Some(chat_id),
            since: None,
            after_id: Some(watermark),
        },
    )
    .await
    .map(|t| t.total_tokens())
    .unwrap_or(0);
    let tokens = motive_tokens + turn_tokens;
    match reply {
        Err(e) => {
            log_decision(
                state,
                chat_id,
                trigger,
                "failed",
                Some(motive.motive),
                Some(format!("turn failed: {e}")),
                item_id,
                tokens,
            )
            .await
        }
        Ok(text) => match crate::scheduler::proactive_deliverable(&text) {
            None => {
                log_decision(
                    state,
                    chat_id,
                    trigger,
                    "silent",
                    Some(motive.motive),
                    Some(format!("{} (turn said SKIP)", motive.reason)),
                    item_id,
                    tokens,
                )
                .await
            }
            Some(message) => {
                deliver(state, &routing, chat_id, message).await;
                log_decision(
                    state,
                    chat_id,
                    trigger,
                    "spoke",
                    Some(motive.motive),
                    Some(motive.reason.clone()),
                    item_id,
                    tokens,
                )
                .await
            }
        },
    }
}

async fn deliver(state: &AppState, routing: &ChatRouting, chat_id: i64, text: &str) {
    let bot = state.config.bot_username_for_channel(&routing.channel_name);
    if let Err(e) = deliver_and_store_bot_message(
        &state.channel_registry,
        state.db.clone(),
        &bot,
        chat_id,
        text,
    )
    .await
    {
        warn!("proactive: delivery failed for chat {chat_id}: {e}");
    }
}
