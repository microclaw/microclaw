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

use crate::agent_engine::AgentRequestContext;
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
    /// The last message a group got its second look for.
    second_look: HashMap<i64, String>,
}

/// A group message nobody has replied to gets a second look after this
/// long (1.2.6 live run: a fresh question was rightly left to people, and
/// then never looked at again).
const GROUP_SECOND_LOOK_MINS: i64 = 10;
/// Messages older than this get no second look.
const GROUP_SECOND_LOOK_MAX_MINS: i64 = 60;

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
        for item in items {
            let Some(pattern) = item.watch_pattern.as_deref().map(str::to_lowercase) else {
                continue;
            };
            // Only messages after the watch was set: the request that set it
            // usually names the phrase itself (1.2.6 live run).
            let hit = msgs.iter().any(|m| {
                !m.is_from_bot
                    && is_after(&m.timestamp, &item.created_at)
                    && m.content.to_lowercase().contains(pattern.trim())
            });
            if pattern.trim().is_empty() || !hit {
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
        let since = (now - chrono::Duration::minutes(GROUP_SECOND_LOOK_MAX_MINS)).to_rfc3339();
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
            let Some(last) = fresh.last() else {
                // Nothing new: maybe a message is still waiting for a reply.
                let latest = call_blocking(state.db.clone(), move |db| {
                    db.get_recent_messages(chat_id, 1)
                })
                .await
                .unwrap_or_default();
                let Some(latest) = latest.last() else {
                    continue;
                };
                let age = chrono::DateTime::parse_from_rfc3339(&latest.timestamp)
                    .map(|t| {
                        now.signed_duration_since(t.with_timezone(&Utc))
                            .num_minutes()
                    })
                    .unwrap_or(i64::MAX);
                let looked = cursors.second_look.get(&chat_id) == Some(&latest.id);
                if !second_look_due(latest.is_from_bot, age, looked) {
                    continue;
                }
                cursors.second_look.insert(chat_id, latest.id.clone());
                evaluate(state, chat_id, Trigger::GroupUnanswered, None).await;
                continue;
            };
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
pub(crate) enum Decision {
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

/// Tools a proactive turn is offered.
pub(crate) const PROACTIVE_TOOLS: &[&str] = &[
    "agenda",
    "read_memory",
    "structured_memory_search",
    "list_scheduled_tasks",
];

fn proactive_profile() -> microclaw::protocol::run_protocol::AgentProfile {
    let mut profile = microclaw::protocol::run_protocol::AgentProfile::new("proactive");
    profile.allowed_tools = Some(PROACTIVE_TOOLS.iter().map(|t| t.to_string()).collect());
    profile
}

/// Whether a group's latest message gets its second look now: a user's
/// message, unanswered for 10 to 60 minutes, not looked at twice already.
fn second_look_due(from_bot: bool, age_mins: i64, already_looked: bool) -> bool {
    !from_bot
        && !already_looked
        && (GROUP_SECOND_LOOK_MINS..=GROUP_SECOND_LOOK_MAX_MINS).contains(&age_mins)
}

/// Whether RFC 3339 time `a` is later than `b` (false when either fails to parse).
fn is_after(a: &str, b: &str) -> bool {
    match (
        chrono::DateTime::parse_from_rfc3339(a),
        chrono::DateTime::parse_from_rfc3339(b),
    ) {
        (Ok(a), Ok(b)) => a > b,
        _ => false,
    }
}

fn chat_tz(state: &AppState, chat_id: i64) -> chrono_tz::Tz {
    microclaw::engine::chat_timezone::effective_timezone(&state.db, chat_id, &state.config.timezone)
        .parse()
        .unwrap_or(chrono_tz::UTC)
}

/// The chat's local time for the motive check, e.g. `2026-12-01 09:05 (Tuesday, Asia/Shanghai)`.
fn local_now(state: &AppState, chat_id: i64) -> String {
    let tz = chat_tz(state, chat_id);
    let local = Utc::now().with_timezone(&tz);
    format!(
        "{} ({}, {tz})",
        local.format("%Y-%m-%d %H:%M"),
        local.format("%A")
    )
}

/// How long ago, roughly: `5 min ago`, `3 h ago`, `2 days ago`.
fn ago(now: chrono::DateTime<Utc>, then: chrono::DateTime<Utc>) -> String {
    let mins = now.signed_duration_since(then).num_minutes().max(0);
    if mins < 90 {
        format!("{mins} min ago")
    } else if mins < 48 * 60 {
        format!("{} h ago", (mins + 30) / 60)
    } else {
        format!("{} days ago", (mins + 720) / (24 * 60))
    }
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
    let local = Utc::now().with_timezone(&chat_tz(state, chat_id));
    microclaw::engine::config::in_quiet_hours(window, local.hour() * 60 + local.minute())
}

pub(crate) async fn evaluate(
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
    if matches!(trigger, Trigger::Group | Trigger::GroupUnanswered)
        && !matches!(routing.conversation, ConversationKind::Group)
    {
        return Decision::Deferred;
    }
    if quiet_now(state, chat_id) {
        return Decision::Deferred;
    }
    let item_id = item.map(|i| i.id);
    let item_text = item.map(|i| i.content.clone());

    // Rate limit. Due agenda items and watches are commitments someone asked
    // for, so they are not rate limited (1.2.6 live run: a watch was dropped
    // because an unrelated proactive answer had gone out 26 s earlier); the
    // daily cap and quiet hours still apply to them.
    if !matches!(trigger, Trigger::AgendaDue | Trigger::Watch) {
        let last = call_blocking(state.db.clone(), move |db| {
            db.last_proactive_spoke_at(chat_id)
        })
        .await
        .ok()
        .flatten()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(&t).ok());
        let gap = chrono::Duration::minutes(cfg.min_interval_mins as i64);
        if last.is_some_and(|t| Utc::now().signed_duration_since(t) < gap) {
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
    let now = Utc::now();
    let recent: Vec<(String, String)> = recent
        .iter()
        .map(|m| {
            // The bot's own earlier messages are "you": with its display
            // name the live model took them for another bot (1.2.5).
            let who = if m.is_from_bot {
                "you (the assistant)".to_string()
            } else {
                m.sender_name.clone()
            };
            let label = chrono::DateTime::parse_from_rfc3339(&m.timestamp)
                .map(|t| format!("[{}] {who}", ago(now, t.with_timezone(&Utc))))
                .unwrap_or(who);
            (label, m.content.clone())
        })
        .collect();
    let prompt = proactive::build_motive_prompt(
        trigger,
        item_text.as_deref(),
        &local_now(state, chat_id),
        &recent,
    );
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
    let turn_prompt = proactive::turn_prompt(
        trigger,
        item_text.as_deref(),
        &motive.reason,
        microclaw::engine::lang::chat_language(state.db.clone(), chat_id).await,
    );
    // A proactive turn says one short thing: offer only the tools it may
    // need, which keeps the request small (1.2.5: a full catalog made a
    // spoken proactive turn cost about 20k tokens).
    let reply = crate::agent_engine::run_agent_turn(
        state,
        crate::agent_engine::AgentTurn::new(AgentRequestContext {
            caller_channel: &routing.channel_name,
            chat_id,
            chat_type: routing.conversation.as_agent_chat_type(),
        })
        .override_prompt(Some(&turn_prompt))
        .profile(proactive_profile()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::test_prelude::{test_config_template, test_state_with_config};
    use microclaw::engine::llm::LlmProvider;
    use microclaw::engine::storage::db::{
        NewAgendaItem, StoredMessage, AGENDA_INTENT, AGENDA_WATCH,
    };
    use microclaw::protocol::error::MicroClawError;
    use microclaw::protocol::llm_types::{MessagesResponse, ToolDefinition, Usage};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Mutex;

    /// Motive checks get `motive`; agent turns get a fixed message. Every
    /// call reports 300 tokens.
    struct ScriptedProactiveLlm {
        motive: Arc<Mutex<f64>>,
        motive_calls: Arc<AtomicU32>,
        turn_calls: Arc<AtomicU32>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for ScriptedProactiveLlm {
        async fn send_message(
            &self,
            system: &str,
            _messages: Vec<Message>,
            _tools: Option<Vec<ToolDefinition>>,
        ) -> Result<MessagesResponse, MicroClawError> {
            let text = if system == proactive::MOTIVE_SYSTEM_PROMPT {
                self.motive_calls.fetch_add(1, Ordering::SeqCst);
                let m = *self.motive.lock().unwrap();
                format!(
                    r#"{{"speak": {}, "motive": {m}, "reason": "scripted"}}"#,
                    m > 0.5
                )
            } else {
                self.turn_calls.fetch_add(1, Ordering::SeqCst);
                "Quick follow-up: how did the launch go?".to_string()
            };
            Ok(MessagesResponse {
                content: vec![microclaw::protocol::llm_types::ResponseContentBlock::Text { text }],
                stop_reason: Some("end_turn".into()),
                usage: Some(Usage {
                    input_tokens: 250,
                    output_tokens: 50,
                    ..Usage::default()
                }),
            })
        }
    }

    struct Rig {
        state: Arc<AppState>,
        motive: Arc<Mutex<f64>>,
        motive_calls: Arc<AtomicU32>,
        turn_calls: Arc<AtomicU32>,
        chat_id: i64,
    }

    fn rig(edit: impl FnOnce(&mut crate::config::Config)) -> Rig {
        let mut cfg = test_config_template();
        cfg.proactive.enabled = true;
        cfg.proactive.all_chats = true;
        cfg.proactive.min_interval_mins = 0;
        edit(&mut cfg);
        let motive = Arc::new(Mutex::new(0.9));
        let motive_calls = Arc::new(AtomicU32::new(0));
        let turn_calls = Arc::new(AtomicU32::new(0));
        let state = test_state_with_config(
            Box::new(ScriptedProactiveLlm {
                motive: motive.clone(),
                motive_calls: motive_calls.clone(),
                turn_calls: turn_calls.clone(),
            }),
            cfg,
        );
        let chat_id = state
            .db
            .resolve_or_create_chat_id("web", "proactive-test", Some("proactive"), "web")
            .unwrap();
        Rig {
            state,
            motive,
            motive_calls,
            turn_calls,
            chat_id,
        }
    }

    fn due_item(r: &Rig, text: &str) -> i64 {
        r.state
            .db
            .insert_agenda_item(&NewAgendaItem {
                chat_id: r.chat_id,
                kind: AGENDA_INTENT.into(),
                content: text.into(),
                due_at: Some((Utc::now() - chrono::Duration::minutes(1)).to_rfc3339()),
                origin: "tool".into(),
                ..Default::default()
            })
            .unwrap()
    }

    fn logs(r: &Rig) -> Vec<(String, String)> {
        let mut l: Vec<_> = r
            .state
            .db
            .list_proactive_logs(Some(r.chat_id), 50)
            .unwrap()
            .into_iter()
            .map(|l| (l.trigger, l.decision))
            .collect();
        l.reverse();
        l
    }

    fn bot_messages(r: &Rig) -> usize {
        r.state
            .db
            .get_all_messages(r.chat_id)
            .unwrap()
            .iter()
            .filter(|m| m.is_from_bot)
            .count()
    }

    #[tokio::test]
    async fn due_items_speak_stay_silent_and_respect_the_daily_cap() {
        // Each model call costs 300 tokens; the cap allows two calls a day.
        let r = rig(|c| c.proactive.daily_token_cap_per_chat = 700);
        let mut cursors = ProactiveCursors::default();
        let started = Utc::now().to_rfc3339();

        // Low motive: silent, with the reason, and no turn.
        *r.motive.lock().unwrap() = 0.2;
        due_item(&r, "ask about the launch");
        proactive_tick(&r.state, &mut cursors, &started).await;
        assert_eq!(logs(&r), vec![("agenda_due".into(), "silent".into())]);
        assert_eq!(r.turn_calls.load(Ordering::SeqCst), 0);
        let reason = r.state.db.list_proactive_logs(Some(r.chat_id), 1).unwrap()[0]
            .reason
            .clone()
            .unwrap();
        assert!(reason.contains("< threshold"), "{reason}");

        // The item fired once: another tick does nothing.
        proactive_tick(&r.state, &mut cursors, &started).await;
        assert_eq!(logs(&r).len(), 1);

        // High motive: a full turn, delivered and stored, logged as spoke.
        *r.motive.lock().unwrap() = 0.9;
        due_item(&r, "check on the launch");
        proactive_tick(&r.state, &mut cursors, &started).await;
        assert_eq!(logs(&r)[1], ("agenda_due".into(), "spoke".into()));
        assert_eq!(r.turn_calls.load(Ordering::SeqCst), 1);
        assert_eq!(bot_messages(&r), 1);
        let spoke = &r.state.db.list_proactive_logs(Some(r.chat_id), 1).unwrap()[0];
        assert!(
            spoke.tokens >= 600,
            "motive + turn tokens: {}",
            spoke.tokens
        );

        // Over the daily cap: skipped without a model call.
        let before = r.motive_calls.load(Ordering::SeqCst);
        due_item(&r, "one more thing");
        proactive_tick(&r.state, &mut cursors, &started).await;
        assert_eq!(logs(&r)[2], ("agenda_due".into(), "skipped_budget".into()));
        assert_eq!(r.motive_calls.load(Ordering::SeqCst), before);
    }

    #[tokio::test]
    async fn quiet_hours_and_switched_off_chats_defer_without_logging() {
        let r = rig(|c| c.proactive.quiet_hours = Some("00:00-23:59".into()));
        let mut cursors = ProactiveCursors::default();
        let started = Utc::now().to_rfc3339();
        let id = due_item(&r, "ask about the launch");
        // Inside quiet hours unless the test runs in the one open minute.
        let open_minute = {
            let now = Utc::now();
            now.hour() == 23 && now.minute() == 59
        };
        proactive_tick(&r.state, &mut cursors, &started).await;
        if !open_minute {
            assert!(logs(&r).is_empty());
            assert_eq!(r.motive_calls.load(Ordering::SeqCst), 0);
            let item = r.state.db.get_agenda_item(id).unwrap().unwrap();
            assert!(item.last_triggered_at.is_none(), "deferred, not consumed");
        }

        let off = rig(|c| c.proactive.all_chats = false);
        due_item(&off, "nope");
        proactive_tick(&off.state, &mut ProactiveCursors::default(), &started).await;
        assert!(logs(&off).is_empty());
        assert_eq!(off.motive_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_watch_fires_once_on_a_new_message_that_mentions_it() {
        let r = rig(|_| {});
        let mut cursors = ProactiveCursors::default();
        let started = (Utc::now() - chrono::Duration::seconds(5)).to_rfc3339();
        r.state
            .db
            .insert_agenda_item(&NewAgendaItem {
                chat_id: r.chat_id,
                kind: AGENDA_WATCH.into(),
                content: "remind them of the release checklist".into(),
                watch_pattern: Some("Release".into()),
                origin: "tool".into(),
                ..Default::default()
            })
            .unwrap();
        // Nothing mentions it yet.
        proactive_tick(&r.state, &mut cursors, &started).await;
        assert!(logs(&r).is_empty());

        r.state
            .db
            .store_message(&StoredMessage {
                id: "m-release".into(),
                chat_id: r.chat_id,
                sender_name: "alice".into(),
                content: "shipping the RELEASE tonight".into(),
                is_from_bot: false,
                timestamp: Utc::now().to_rfc3339(),
            })
            .unwrap();
        proactive_tick(&r.state, &mut cursors, &started).await;
        assert_eq!(logs(&r), vec![("watch".into(), "spoke".into())]);
        // The cursor moved on: the same message does not fire it again.
        proactive_tick(&r.state, &mut cursors, &started).await;
        assert_eq!(logs(&r).len(), 1);
    }

    #[tokio::test]
    async fn a_watch_ignores_the_message_that_set_it_up() {
        let r = rig(|_| {});
        let mut cursors = ProactiveCursors::default();
        let started = (Utc::now() - chrono::Duration::seconds(30)).to_rfc3339();
        // The request that asks for the watch names the phrase itself.
        r.state
            .db
            .store_message(&StoredMessage {
                id: "m-setup".into(),
                chat_id: r.chat_id,
                sender_name: "alice".into(),
                content: "if anyone says deploy failed, point them at the CI log".into(),
                is_from_bot: false,
                timestamp: (Utc::now() - chrono::Duration::seconds(10)).to_rfc3339(),
            })
            .unwrap();
        r.state
            .db
            .insert_agenda_item(&NewAgendaItem {
                chat_id: r.chat_id,
                kind: AGENDA_WATCH.into(),
                content: "point them at the CI log".into(),
                watch_pattern: Some("deploy failed".into()),
                origin: "tool".into(),
                ..Default::default()
            })
            .unwrap();
        proactive_tick(&r.state, &mut cursors, &started).await;
        assert!(logs(&r).is_empty(), "{:?}", logs(&r));
    }

    #[test]
    fn a_group_message_gets_one_second_look_after_ten_minutes() {
        assert!(!second_look_due(false, 2, false)); // too fresh: leave it to people
        assert!(second_look_due(false, 12, false));
        assert!(!second_look_due(false, 12, true)); // only once
        assert!(!second_look_due(true, 12, false)); // the bot spoke last
        assert!(!second_look_due(false, 90, false)); // too old
    }
}
