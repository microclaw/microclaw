//! Inner life (1.2), the runtime half: per-chat switches for dreaming and
//! proactive turns, the dream runner, and the `/dream`, `/agenda` and
//! `/proactive` commands. The background loops live in the Server.

use crate::engine::budget::{self, BudgetPhase};
use crate::engine::dreaming::{self, DreamInput, DreamLimits, DreamVerdict};
use crate::engine::internal::storage::db::call_blocking;
use crate::engine::lang::{chat_language, Lang};
use crate::engine::runtime::AppState;
use crate::protocol::llm_types::{Message, MessageContent, ResponseContentBlock};
use chrono::Utc;

/// Runtime-meta key of a chat's dreaming switch.
pub fn dreaming_key(chat_id: i64) -> String {
    format!("dreaming:{chat_id}")
}

/// Runtime-meta key of a chat's proactive switch.
pub fn proactive_key(chat_id: i64) -> String {
    format!("proactive:{chat_id}")
}

/// `all_chats` unless the chat said "off"; otherwise only chats that said "on".
fn switched_on(all_chats: bool, value: Option<&str>) -> bool {
    match value {
        Some("on") => true,
        Some("off") => false,
        _ => all_chats,
    }
}

async fn chat_switch(state: &AppState, key: String) -> Option<String> {
    call_blocking(state.db.clone(), move |db| db.get_runtime_meta(&key))
        .await
        .ok()
        .flatten()
}

pub async fn dreaming_on_for(state: &AppState, chat_id: i64) -> bool {
    state.config.dreaming.enabled
        && switched_on(
            state.config.dreaming.all_chats,
            chat_switch(state, dreaming_key(chat_id)).await.as_deref(),
        )
}

pub async fn proactive_on_for(state: &AppState, chat_id: i64) -> bool {
    state.config.proactive.enabled
        && switched_on(
            state.config.proactive.all_chats,
            chat_switch(state, proactive_key(chat_id)).await.as_deref(),
        )
}

pub fn response_text(blocks: &[ResponseContentBlock]) -> String {
    blocks
        .iter()
        .filter_map(|b| match b {
            ResponseContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}

pub fn aux_model(state: &AppState, preferred: Option<&str>) -> Option<String> {
    preferred
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .or_else(|| {
            state
                .config
                .aux_models
                .reflector_model()
                .map(str::to_string)
        })
}

pub async fn log_usage(
    state: &AppState,
    chat_id: i64,
    channel: &str,
    model: &str,
    input: i64,
    output: i64,
    kind: &'static str,
) {
    let channel = channel.to_string();
    let provider = state.config.llm_provider.clone();
    let model = model.to_string();
    let _ = call_blocking(state.db.clone(), move |db| {
        db.log_llm_usage(chat_id, &channel, &provider, &model, input, output, kind)
            .map(|_| ())
    })
    .await;
}

/// One dream pass for a chat. Returns a one-line outcome.
pub async fn run_dream(state: &AppState, chat_id: i64) -> Result<String, String> {
    let cfg = state.config.dreaming.clone();
    let db = state.db.clone();
    let now = Utc::now().to_rfc3339();
    let recent_n = cfg.recent_messages.clamp(10, 1000);
    let (memories, messages, agenda, channel, tasks) = call_blocking(db.clone(), move |db| {
        Ok::<_, crate::protocol::error::MicroClawError>((
            db.get_all_memories_for_chat(Some(chat_id))?,
            db.get_recent_messages(chat_id, recent_n)?,
            db.list_agenda_items(Some(chat_id), true, 200)?,
            db.get_chat_channel(chat_id)?.unwrap_or_default(),
            db.get_tasks_for_chat(chat_id)?,
        ))
    })
    .await
    .map_err(|e| e.to_string())?;

    let dream_memories = dreaming::dream_memories(&memories, &now, cfg.weak_after_days);
    // User messages that may feed memory, plus the bot's own replies as
    // context (so the dream sees what was already answered).
    let trusted: Vec<_> = messages
        .iter()
        .filter(|m| dreaming::message_is_trusted(m) || m.is_from_bot)
        .collect();
    let assistant_messages: std::collections::HashSet<String> = trusted
        .iter()
        .filter(|m| m.is_from_bot)
        .map(|m| m.id.clone())
        .collect();
    let scheduled: Vec<String> = tasks
        .iter()
        .filter(|t| t.status == "active")
        .take(20)
        .map(|t| {
            let prompt: String = t.prompt.chars().take(160).collect();
            format!("{}: {prompt}", t.next_run)
        })
        .collect();
    let ids: Vec<String> = trusted.iter().map(|m| m.id.clone()).collect();
    let senders = call_blocking(db.clone(), move |db| db.message_sender_keys(chat_id, &ids))
        .await
        .unwrap_or_default();
    let (loop_sources, tracked_messages) = dreaming::loop_tracking(&agenda);
    let input = DreamInput {
        chat_id,
        memories: dream_memories,
        messages: trusted
            .iter()
            .map(|m| {
                (
                    m.id.clone(),
                    if m.is_from_bot {
                        "assistant".to_string()
                    } else {
                        m.sender_name.clone()
                    },
                    m.timestamp.clone(),
                    m.content.clone(),
                )
            })
            .collect(),
        open_loops: dreaming::open_loops_for_prompt(&agenda),
        loop_sources,
        tracked_messages,
        assistant_messages,
        scheduled,
    };
    if input.memories.is_empty() && input.messages.is_empty() {
        return Ok("nothing to dream about".into());
    }
    let snapshot = serde_json::to_string(
        &memories
            .iter()
            .filter(|m| !m.is_archived)
            .map(|m| {
                serde_json::json!({
                    "id": m.id, "category": m.category, "content": m.content,
                    "sender": m.sender, "confidence": m.confidence,
                })
            })
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".into());
    let seen = input.memories.len();
    let run_id = call_blocking(db.clone(), move |db| {
        db.start_dream_run(chat_id, &snapshot, seen)
    })
    .await
    .map_err(|e| e.to_string())?;

    let finish = |status: &'static str, summary: Option<String>, error: Option<String>| {
        let db = db.clone();
        async move {
            let _ = call_blocking(db, move |db| {
                db.finish_dream_run(
                    run_id,
                    status,
                    None,
                    0,
                    0,
                    summary.as_deref(),
                    error.as_deref(),
                )
            })
            .await;
        }
    };

    let prompt = dreaming::build_dream_prompt(&input);
    let estimate = dreaming::estimate_tokens(dreaming::DREAM_SYSTEM_PROMPT, &prompt);
    if estimate > cfg.max_input_tokens {
        let why = format!(
            "estimated {estimate} input tokens, over dreaming.max_input_tokens {}",
            cfg.max_input_tokens
        );
        finish("skipped_budget", None, Some(why.clone())).await;
        return Ok(why);
    }
    if let Some(text) = budget::check(
        &state.config,
        db.clone(),
        chat_id,
        None,
        BudgetPhase::BeforeTurn,
    )
    .await
    {
        finish("skipped_budget", None, Some(text.clone())).await;
        return Ok(text);
    }

    let model = aux_model(state, cfg.model.as_deref());
    let response = match state
        .llm
        .send_message_with_model(
            dreaming::DREAM_SYSTEM_PROMPT,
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
            finish("failed", None, Some(e.to_string())).await;
            return Err(e.to_string());
        }
    };
    let model_name = model.unwrap_or_else(|| state.config.model.clone());
    let (input_tokens, output_tokens) = response
        .usage
        .as_ref()
        .map(|u| (i64::from(u.input_tokens), i64::from(u.output_tokens)))
        .unwrap_or((0, 0));
    log_usage(
        state,
        chat_id,
        &channel,
        &model_name,
        input_tokens,
        output_tokens,
        "dream",
    )
    .await;
    let text = response_text(&response.content);
    let limits = DreamLimits {
        max_archive_ratio: cfg.max_archive_ratio,
    };
    match dreaming::check_plan(&text, &input, &senders, limits) {
        DreamVerdict::Refuse { reason } => {
            let m = model_name.clone();
            let r = reason.clone();
            let _ = call_blocking(db, move |db| {
                db.finish_dream_run(
                    run_id,
                    "refused",
                    Some(&m),
                    input_tokens,
                    output_tokens,
                    None,
                    Some(&r),
                )
            })
            .await;
            Ok(format!("run #{run_id} refused: {reason}"))
        }
        DreamVerdict::Accept {
            plan,
            summary,
            rejected,
        } => {
            let mut summary = summary;
            if !rejected.is_empty() {
                let notes: String = rejected.join("; ").chars().take(400).collect();
                summary.push_str(&format!(" (guardrails dropped: {notes})"));
            }
            let m = model_name.clone();
            let s = summary.clone();
            let changes = call_blocking(db, move |db| {
                db.apply_dream_run(
                    run_id,
                    chat_id,
                    &plan,
                    Some(&m),
                    input_tokens,
                    output_tokens,
                    &s,
                )
            })
            .await
            .map_err(|e| e.to_string())?;
            Ok(format!(
                "run #{run_id}: {} change(s) — {summary}",
                changes.len()
            ))
        }
    }
}

// ------------------------------------------------------------------ commands

fn may_change(state: &AppState, channel: &str, sender_id: Option<&str>) -> bool {
    // On a channel with an operator list, only operators flip switches or
    // undo dreams; elsewhere anyone in the chat may.
    state
        .config
        .operators_for(channel)
        .is_none_or(|v| v.is_empty())
        || state.config.is_operator(channel, sender_id)
}

async fn set_switch(state: &AppState, key: String, value: &'static str) {
    let _ = call_blocking(state.db.clone(), move |db| db.set_runtime_meta(&key, value)).await;
}

/// `/dream [on|off|now|log|undo <run>]`. Answers in the chat's language.
pub async fn handle_dream_command(
    state: &AppState,
    chat_id: i64,
    channel: &str,
    args: &str,
    sender_id: Option<&str>,
) -> String {
    let lang = chat_language(state.db.clone(), chat_id).await;
    let zh = lang == Lang::Zh;
    let args = args.trim();
    let cfg = &state.config.dreaming;
    let mut parts = args.split_whitespace();
    let sub = parts.next().unwrap_or("");
    let operator_only = operator_only(lang);
    let server_off = lang
        .pick(
            "Dreaming is off on this server (dreaming.enabled: false).",
            "这台服务器没有开启做梦（dreaming.enabled: false）。",
        )
        .to_string();
    match sub {
        "" | "status" => {
            let on = dreaming_on_for(state, chat_id).await;
            let runs = call_blocking(state.db.clone(), move |db| {
                db.list_dream_runs(Some(chat_id), 1)
            })
            .await
            .unwrap_or_default();
            let last = runs
                .first()
                .map(|r| {
                    format!(
                        "\n{} #{} {} ({}) {}",
                        lang.pick("Last dream:", "上一次做梦："),
                        r.id,
                        r.started_at,
                        r.status,
                        r.summary.clone().unwrap_or_default()
                    )
                })
                .unwrap_or_default();
            if !cfg.enabled {
                format!("{server_off}{last}")
            } else if zh {
                format!(
                    "本聊天的做梦：{}。聊天安静 {} 小时后才会做梦，两次之间至少隔 {} 小时。\n/dream on|off、/dream now、/dream log、/dream undo <编号>{last}",
                    if on { "开" } else { "关" },
                    cfg.idle_hours,
                    cfg.min_interval_hours
                )
            } else {
                format!(
                    "Dreaming in this chat: {}. Dreams run after {}h of quiet, at most every {}h.\n/dream on|off, /dream now, /dream log, /dream undo <run>{last}",
                    if on { "on" } else { "off" },
                    cfg.idle_hours,
                    cfg.min_interval_hours
                )
            }
        }
        "on" | "off" => {
            if !may_change(state, channel, sender_id) {
                return operator_only;
            }
            set_switch(
                state,
                dreaming_key(chat_id),
                if sub == "on" { "on" } else { "off" },
            )
            .await;
            let state_word = if zh {
                if sub == "on" {
                    "开启"
                } else {
                    "关闭"
                }
            } else {
                sub
            };
            match (cfg.enabled, zh) {
                (true, false) => format!("Dreaming is now {sub} for this chat."),
                (true, true) => format!("本聊天的做梦已{state_word}。"),
                (false, false) => format!("Saved: dreaming {sub} for this chat. It takes effect once dreaming.enabled is set on the server."),
                (false, true) => format!("已保存：本聊天的做梦{state_word}。服务器开启 dreaming.enabled 后生效。"),
            }
        }
        "now" => {
            if !may_change(state, channel, sender_id) {
                return operator_only;
            }
            if !cfg.enabled {
                return server_off;
            }
            match run_dream(state, chat_id).await {
                Ok(outcome) => format!("{} {outcome}", lang.pick("Dream finished:", "做梦完成：")),
                Err(e) => format!("{} {e}", lang.pick("Dream failed:", "做梦失败：")),
            }
        }
        "log" => {
            let runs = call_blocking(state.db.clone(), move |db| {
                db.list_dream_runs(Some(chat_id), 5)
            })
            .await
            .unwrap_or_default();
            if runs.is_empty() {
                return lang
                    .pick("No dreams yet in this chat.", "这个聊天还没有做过梦。")
                    .into();
            }
            let mut out = String::from(lang.pick(
                "Recent dreams (a log only; never used as memory):\n",
                "最近的做梦记录（只是日志，不会当作记忆使用）：\n",
            ));
            for r in runs {
                out.push_str(&format!(
                    "#{} {} {}{} — {}\n",
                    r.id,
                    r.started_at.get(..16).unwrap_or(&r.started_at),
                    r.status,
                    if r.undone_at.is_some() {
                        lang.pick(" (undone)", "（已撤销）")
                    } else {
                        ""
                    },
                    r.summary.clone().or(r.error.clone()).unwrap_or_default()
                ));
                for c in r.changes.iter().take(8) {
                    out.push_str(&format!("   · {}\n", describe_change_in(lang, c)));
                }
            }
            out
        }
        "undo" => {
            if !may_change(state, channel, sender_id) {
                return operator_only;
            }
            let Some(run_id) = parts
                .next()
                .and_then(|v| v.trim_start_matches('#').parse::<i64>().ok())
            else {
                return lang
                    .pick("Usage: /dream undo <run id>", "用法：/dream undo <编号>")
                    .into();
            };
            match call_blocking(state.db.clone(), move |db| {
                db.undo_dream_run(run_id, Some(chat_id))
            })
            .await
            {
                Ok(Some(n)) if zh => format!("已撤销做梦 #{run_id}（还原了 {n} 处改动）。"),
                Ok(Some(n)) => format!("Dream #{run_id} undone ({n} change(s) reversed)."),
                Ok(None) if zh => format!("这个聊天里没有可撤销的做梦 #{run_id}。"),
                Ok(None) => format!("No dream #{run_id} to undo in this chat."),
                Err(e) => format!("{} {e}", lang.pick("Undo failed:", "撤销失败：")),
            }
        }
        _ => lang
            .pick(
                "Usage: /dream [on|off|now|log|undo <run>]",
                "用法：/dream [on|off|now|log|undo <编号>]",
            )
            .into(),
    }
}

fn operator_only(lang: Lang) -> String {
    lang.pick(
        "Only an operator can do that in this chat.",
        "在这个聊天里只有 operator 可以这样做。",
    )
    .to_string()
}

/// One line describing a dream change (English).
pub fn describe_change(c: &crate::engine::internal::storage::db::DreamChange) -> String {
    describe_change_in(Lang::En, c)
}

/// One line describing a dream change, in `lang`.
pub fn describe_change_in(
    lang: Lang,
    c: &crate::engine::internal::storage::db::DreamChange,
) -> String {
    use crate::engine::internal::storage::db::DreamChange;
    let clip = |s: &str| s.chars().take(80).collect::<String>();
    let zh = lang == Lang::Zh;
    match c {
        DreamChange::Archive {
            memory_id,
            content,
            reason,
        } if zh => format!("归档记忆 #{memory_id}“{}”（{reason}）", clip(content)),
        DreamChange::Archive {
            memory_id,
            content,
            reason,
        } => format!(
            "archived memory #{memory_id} \"{}\" ({reason})",
            clip(content)
        ),
        DreamChange::Rewrite {
            memory_id,
            after,
            reason,
            ..
        } if zh => format!("改写记忆 #{memory_id} 为“{}”（{reason}）", clip(after)),
        DreamChange::Rewrite {
            memory_id,
            after,
            reason,
            ..
        } => format!(
            "rewrote memory #{memory_id} as \"{}\" ({reason})",
            clip(after)
        ),
        DreamChange::OpenLoop {
            agenda_id, content, ..
        } if zh => format!("新增未了事项 #{agenda_id}：{}", clip(content)),
        DreamChange::OpenLoop {
            agenda_id, content, ..
        } => format!("open loop #{agenda_id}: {}", clip(content)),
        DreamChange::CloseLoop { agenda_id, reason } if zh => {
            format!("关闭未了事项 #{agenda_id}（{reason}）")
        }
        DreamChange::CloseLoop { agenda_id, reason } => {
            format!("closed loop #{agenda_id} ({reason})")
        }
    }
}

fn agenda_kind(lang: Lang, kind: &str) -> String {
    match (lang, kind) {
        (Lang::Zh, "open_loop") => "未了事项".into(),
        (Lang::Zh, "intent") => "打算".into(),
        (Lang::Zh, "watch") => "留意".into(),
        _ => kind.to_string(),
    }
}

/// `/agenda [all|done <id>|drop <id>]`. Answers in the chat's language.
pub async fn handle_agenda_command(
    state: &AppState,
    chat_id: i64,
    channel: &str,
    args: &str,
    sender_id: Option<&str>,
) -> String {
    let lang = chat_language(state.db.clone(), chat_id).await;
    let zh = lang == Lang::Zh;
    let mut parts = args.split_whitespace();
    let sub = parts.next().unwrap_or("");
    match sub {
        "" | "all" => {
            let all = sub == "all";
            let items = call_blocking(state.db.clone(), move |db| {
                db.list_agenda_items(Some(chat_id), all, 30)
            })
            .await
            .unwrap_or_default();
            if items.is_empty() {
                return lang
                    .pick(
                        "The agenda for this chat is empty.",
                        "这个聊天的 agenda 是空的。",
                    )
                    .into();
            }
            let mut out = String::from(lang.pick(
                "Agenda (things I mean to do here):\n",
                "Agenda（我打算在这里做的事）：\n",
            ));
            for i in items {
                let mut line = format!("#{} [{}] {}", i.id, agenda_kind(lang, &i.kind), i.content);
                if let Some(p) = &i.watch_pattern {
                    if zh {
                        line.push_str(&format!(" — 提到“{p}”时"));
                    } else {
                        line.push_str(&format!(" — when \"{p}\" comes up"));
                    }
                }
                if let Some(d) = &i.due_at {
                    let d = d.get(..16).unwrap_or(d);
                    line.push_str(&format!(" — {} {d}", lang.pick("due", "到期")));
                }
                if i.status != "open" {
                    line.push_str(&format!(" ({})", i.status));
                }
                out.push_str(&line);
                out.push('\n');
            }
            out.push_str(lang.pick(
                "/agenda done <id> · /agenda drop <id> · /agenda all",
                "/agenda done <编号> · /agenda drop <编号> · /agenda all",
            ));
            out
        }
        "done" | "drop" => {
            if !may_change(state, channel, sender_id) {
                return operator_only(lang);
            }
            let Some(id) = parts
                .next()
                .and_then(|v| v.trim_start_matches('#').parse::<i64>().ok())
            else {
                return if zh {
                    format!("用法：/agenda {sub} <编号>")
                } else {
                    format!("Usage: /agenda {sub} <id>")
                };
            };
            let status = if sub == "done" { "done" } else { "dropped" };
            match call_blocking(state.db.clone(), move |db| {
                db.set_agenda_status(id, Some(chat_id), status)
            })
            .await
            {
                Ok(true) if zh => format!(
                    "Agenda #{id} 已标记为{}。",
                    if status == "done" { "完成" } else { "放弃" }
                ),
                Ok(true) => format!("Agenda item #{id} marked {status}."),
                Ok(false) if zh => format!("这个聊天里没有 agenda #{id}。"),
                Ok(false) => format!("No agenda item #{id} in this chat."),
                Err(e) => format!("{} {e}", lang.pick("Failed:", "失败：")),
            }
        }
        _ => lang
            .pick(
                "Usage: /agenda [all|done <id>|drop <id>]",
                "用法：/agenda [all|done <编号>|drop <编号>]",
            )
            .into(),
    }
}

/// `/proactive [on|off|log]`. Answers in the chat's language.
pub async fn handle_proactive_command(
    state: &AppState,
    chat_id: i64,
    channel: &str,
    args: &str,
    sender_id: Option<&str>,
) -> String {
    let lang = chat_language(state.db.clone(), chat_id).await;
    let zh = lang == Lang::Zh;
    let cfg = &state.config.proactive;
    let sub = args.trim();
    match sub {
        "" | "status" => {
            if !cfg.enabled {
                return lang
                    .pick(
                        "Proactive turns are off on this server (proactive.enabled: false).",
                        "这台服务器没有开启主动发言（proactive.enabled: false）。",
                    )
                    .into();
            }
            let on = proactive_on_for(state, chat_id).await;
            let day = budget::day_start_utc(&state.config);
            let spent = call_blocking(state.db.clone(), move |db| {
                db.proactive_tokens_since(chat_id, &day)
            })
            .await
            .unwrap_or(0);
            let quiet = cfg
                .quiet_hours
                .as_deref()
                .unwrap_or(lang.pick("none", "无"));
            if zh {
                format!(
                    "本聊天的主动发言：{}。今天已用 {spent} / {} token。安静时段：{quiet}。\n/proactive on|off、/proactive log",
                    if on { "开" } else { "关" },
                    cfg.daily_token_cap_per_chat
                )
            } else {
                format!(
                    "Proactive turns in this chat: {}. Today: {spent} of {} tokens. Quiet hours: {quiet}.\n/proactive on|off, /proactive log",
                    if on { "on" } else { "off" },
                    cfg.daily_token_cap_per_chat
                )
            }
        }
        "on" | "off" => {
            if !may_change(state, channel, sender_id) {
                return operator_only(lang);
            }
            set_switch(
                state,
                proactive_key(chat_id),
                if sub == "on" { "on" } else { "off" },
            )
            .await;
            if zh {
                format!(
                    "本聊天的主动发言已{}。",
                    if sub == "on" { "开启" } else { "关闭" }
                )
            } else {
                format!("Proactive turns are now {sub} for this chat.")
            }
        }
        "log" => {
            let logs = call_blocking(state.db.clone(), move |db| {
                db.list_proactive_logs(Some(chat_id), 10)
            })
            .await
            .unwrap_or_default();
            if logs.is_empty() {
                return lang
                    .pick(
                        "No proactive decisions yet in this chat.",
                        "这个聊天还没有主动发言的决策记录。",
                    )
                    .into();
            }
            let mut out = String::from(lang.pick(
                "Recent proactive decisions (including why I stayed quiet):\n",
                "最近的主动发言决策（包括为什么没有开口）：\n",
            ));
            for l in logs {
                out.push_str(&format!(
                    "{} {} → {}{} {}\n",
                    l.created_at.get(..16).unwrap_or(&l.created_at),
                    l.trigger,
                    l.decision,
                    l.motive.map(|m| format!(" ({m:.2})")).unwrap_or_default(),
                    l.reason.unwrap_or_default()
                ));
            }
            out
        }
        _ => lang
            .pick(
                "Usage: /proactive [on|off|log]",
                "用法：/proactive [on|off|log]",
            )
            .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_chat_switch_semantics() {
        assert!(!switched_on(false, None));
        assert!(switched_on(false, Some("on")));
        assert!(switched_on(true, None));
        assert!(!switched_on(true, Some("off")));
    }
}
