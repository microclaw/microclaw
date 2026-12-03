//! `/memory`: inspect, search, correct and forget memories from any chat.
//!
//! ```text
//! /memory                 recent memories visible here
//! /memory search <text>   memories containing <text>
//! /memory why <id>        where a memory came from and when it was last used
//! /memory fix <id> <text> replace a memory's text
//! /memory forget <id>     delete a memory
//! ```
//!
//! Scoping follows recall: a chat sees its own and global memories; in a
//! shared chat a member sees chat-wide memories and their own, never another
//! member's. Global memories are changed only from a control chat; a control
//! chat may also address any memory by id.

use crate::engine::internal::storage::db::{
    call_blocking, stable_sender_key, Database, MemoryListFilter, MemoryRecord, MemoryScope,
};
use crate::engine::internal::storage::memory_quality;
use crate::engine::runtime::AppState;
use crate::protocol::error::MicroClawError;

/// Longest reply: fits Discord's 2000-character limit with room to spare.
const MAX_REPLY_CHARS: usize = 1900;
const LIST_LIMIT: usize = 10;
const LINE_CONTENT_CHARS: usize = 110;
const MAX_MEMORY_CHARS: usize = 300;

const USAGE: &str = "Usage:\n\
/memory - recent memories here\n\
/memory search <text>\n\
/memory why <id> - where it came from, when it was last used\n\
/memory fix <id> <new text>\n\
/memory forget <id>\n\
/memory status - where memory is stored and whether it is reachable";

/// `Some(args)` when `command` is `/memory` (args may be empty).
pub fn memory_command_args(command: &str) -> Option<&str> {
    let rest = command.trim().strip_prefix("/memory")?;
    if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        Some(rest.trim())
    } else {
        // `/memoryfoo`, or a bot-name suffix like `/memory@my_bot args`.
        let rest = rest.strip_prefix('@')?;
        let args = rest
            .split_once(char::is_whitespace)
            .map(|(_, a)| a)
            .unwrap_or("");
        Some(args.trim())
    }
}

/// Who is asking: the chat and (in a shared chat) the member.
struct Caller {
    chat_id: i64,
    is_control: bool,
    scope: MemoryScope,
    /// Stable sender key of the person asking.
    sender: Option<String>,
    /// Their display name (label only).
    sender_name: Option<String>,
}

impl Caller {
    fn can_see(&self, record: &MemoryRecord) -> bool {
        match record.memory.chat_id {
            None => true,
            Some(chat) if chat == self.chat_id => self.scope.allows(&record.memory),
            Some(_) => self.is_control,
        }
    }

    /// Why the caller may not change this memory, if they may not.
    fn change_denied(&self, record: &MemoryRecord) -> Option<String> {
        let id = record.memory.id;
        match record.memory.chat_id {
            None if !self.is_control => Some(format!(
                "Memory #{id} is global; only a control chat can change it."
            )),
            Some(chat) if chat != self.chat_id && !self.is_control => {
                Some(format!("No memory #{id} in this chat."))
            }
            Some(chat) if chat == self.chat_id && !self.scope.allows(&record.memory) => {
                Some(format!("No memory #{id} in this chat."))
            }
            _ => None,
        }
    }
}

/// Answer a `/memory` command. Ownership is decided by the stable sender id
/// (`sender_id` on `caller_channel`); `sender_name` is only a label. A
/// caller without a stable id in a shared chat sees chat-wide memories only.
pub async fn handle_memory_command(
    state: &AppState,
    chat_id: i64,
    caller_channel: &str,
    args: &str,
    sender_id: Option<&str>,
    sender_name: Option<&str>,
) -> String {
    let shared = call_blocking(state.db.clone(), move |db| {
        Ok::<_, MicroClawError>(
            db.chat_is_shared(chat_id)?
                || crate::engine::memory_service::current_memory_turn(db, chat_id).shared,
        )
    })
    .await
    .unwrap_or(false);
    let sender = stable_sender_key(caller_channel, sender_id);
    let linked = match sender.clone() {
        Some(key) => call_blocking(state.db.clone(), move |db| db.person_keys_for(&key))
            .await
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let sender_name = sender_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let caller = Caller {
        chat_id,
        is_control: state.config.is_control_chat(chat_id),
        scope: if shared {
            MemoryScope::shared_for(sender.as_deref()).with_linked(linked)
        } else {
            MemoryScope::unscoped()
        },
        sender,
        sender_name,
    };
    let reply = run(state, &caller, args).await.unwrap_or_else(|e| {
        tracing::warn!("/memory failed in chat {chat_id}: {e}");
        "Memory lookup failed; the details are in the server log.".to_string()
    });
    clip(&reply, MAX_REPLY_CHARS)
}

async fn run(state: &AppState, caller: &Caller, args: &str) -> Result<String, MicroClawError> {
    let (verb, rest) = match args.split_once(char::is_whitespace) {
        Some((v, r)) => (v, r.trim()),
        None => (args, ""),
    };
    match verb.to_ascii_lowercase().as_str() {
        "" | "list" | "recent" => list(state, caller, None).await,
        "search" | "find" => {
            if rest.is_empty() {
                Ok("Usage: /memory search <text>".into())
            } else {
                list(state, caller, Some(rest)).await
            }
        }
        "why" | "show" => match parse_id(rest) {
            Some(id) => why(state, caller, id).await,
            None => Ok("Usage: /memory why <id>".into()),
        },
        "forget" | "delete" => match parse_id(rest) {
            Some(id) => forget(state, caller, id).await,
            None => Ok("Usage: /memory forget <id>".into()),
        },
        "fix" | "edit" => {
            let (id, text) = match rest.split_once(char::is_whitespace) {
                Some((id, text)) => (parse_id(id), text.trim()),
                None => (parse_id(rest), ""),
            };
            match (id, text.is_empty()) {
                (Some(id), false) => fix(state, caller, id, text).await,
                _ => Ok("Usage: /memory fix <id> <new text>".into()),
            }
        }
        "status" => Ok(status(state).await),
        "help" => Ok(USAGE.into()),
        _ => Ok(USAGE.into()),
    }
}

fn parse_id(text: &str) -> Option<i64> {
    text.trim().trim_start_matches('#').parse().ok()
}

async fn load(state: &AppState, id: i64) -> Result<Option<MemoryRecord>, MicroClawError> {
    call_blocking(state.db.clone(), move |db| db.get_memory_record(id)).await
}

fn owner_label(record: &MemoryRecord, caller: &Caller) -> String {
    match (record.memory.chat_id, record.memory.sender.as_deref()) {
        (None, _) => "global".into(),
        (Some(_), Some(owner)) if !owner.trim().is_empty() => {
            if caller.sender.as_deref() == Some(owner.trim()) {
                "you".into()
            } else {
                record
                    .memory
                    .sender_name
                    .clone()
                    .unwrap_or_else(|| owner.trim().to_string())
            }
        }
        _ => "chat-wide".into(),
    }
}

async fn list(
    state: &AppState,
    caller: &Caller,
    query: Option<&str>,
) -> Result<String, MicroClawError> {
    let filter = MemoryListFilter {
        chat_id: Some(caller.chat_id),
        scope: Some(caller.scope.clone()),
        query: query.map(str::to_string),
        limit: LIST_LIMIT,
        ..Default::default()
    };
    let chat_id = caller.chat_id;
    let hidden_filter = caller.scope.shared.then(|| MemoryListFilter {
        chat_id: Some(chat_id),
        query: query.map(str::to_string),
        limit: 1,
        ..Default::default()
    });
    let (rows, total, hidden) = call_blocking(state.db.clone(), move |db: &Database| {
        let (rows, total) = db.list_memory_records(&filter)?;
        let hidden = match hidden_filter {
            Some(all) => db.list_memory_records(&all)?.1 - total,
            None => 0,
        };
        Ok::<_, MicroClawError>((rows, total, hidden))
    })
    .await?;
    let mut out = String::new();
    if rows.is_empty() {
        out.push_str(match query {
            Some(_) => "No memories here match that.",
            None => "No memories here yet.",
        });
    } else {
        let what = match query {
            Some(q) => format!("Memories matching \"{}\"", clip(q, 40)),
            None => "Memories here".to_string(),
        };
        if (rows.len() as i64) < total {
            out.push_str(&format!(
                "{what} ({} of {total}, newest first):\n",
                rows.len()
            ));
        } else {
            out.push_str(&format!("{what} ({total}):\n"));
        }
        for record in &rows {
            let m = &record.memory;
            out.push_str(&format!(
                "#{} [{} · {}] {}\n",
                m.id,
                m.category,
                owner_label(record, caller),
                clip(&m.content, LINE_CONTENT_CHARS)
            ));
        }
    }
    if hidden > 0 {
        out.push_str(&format!(
            "\n{hidden} personal memor{} of other members not shown.",
            if hidden == 1 { "y" } else { "ies" }
        ));
    }
    out.push_str("\n/memory why <id> · fix <id> <text> · forget <id>");
    Ok(out.trim().to_string())
}

async fn why(state: &AppState, caller: &Caller, id: i64) -> Result<String, MicroClawError> {
    let Some(record) = load(state, id).await? else {
        return Ok(format!("No memory #{id}."));
    };
    if !caller.can_see(&record) {
        return Ok(format!("No memory #{id} in this chat."));
    }
    let m = record.memory.clone();
    let details = call_blocking(state.db.clone(), move |db| {
        let origin = match (m.chat_id, m.origin_message_id.as_deref()) {
            (Some(chat), Some(msg)) => db.get_chat_message(chat, msg)?,
            _ => None,
        };
        let recall = db.get_last_memory_recall(m.id)?;
        let edges = db.get_memory_supersede_edges(m.id)?;
        Ok::<_, MicroClawError>((origin, recall, edges))
    })
    .await?;
    let (origin, recall, edges) = details;
    let m = &record.memory;
    let mut out = format!("Memory #{}: {}\n", m.id, clip(&m.content, 300));
    out.push_str(&format!(
        "Kind: {} · scope: {} · confidence {:.2}{}\n",
        m.category,
        owner_label(&record, caller),
        m.confidence,
        if m.is_archived { " · archived" } else { "" }
    ));
    let chat = match (m.chat_id, record.chat_title.as_deref()) {
        (None, _) => "global".to_string(),
        (Some(id), Some(title)) if !title.trim().is_empty() => {
            format!("{} (chat {id})", clip(title, 40))
        }
        (Some(id), _) => format!("chat {id}"),
    };
    out.push_str(&format!("Chat: {chat}\n"));
    out.push_str(&format!(
        "Written by: {}\n",
        written_by(&m.source, m.origin_detail.as_deref())
    ));
    match (&origin, m.origin_message_id.as_deref()) {
        (Some(msg), _) => out.push_str(&format!(
            "From message: {} at {}: \"{}\"\n",
            msg.sender_name,
            short_time(&msg.timestamp),
            clip(&msg.content, 120)
        )),
        (None, Some(id)) => out.push_str(&format!("From message: {id} (no longer stored)\n")),
        (None, None) => {}
    }
    out.push_str(&format!(
        "Created {} · updated {}\n",
        short_time(&m.created_at),
        short_time(&m.updated_at)
    ));
    match &recall {
        Some(r) => out.push_str(&format!(
            "Recalled {}× · last {} into the turn answering {}\n",
            m.recall_count.max(1),
            short_time(&r.created_at),
            match (
                r.sender_name.as_deref().or(r.sender.as_deref()),
                r.message_id.as_deref()
            ) {
                (Some(s), _) => s.to_string(),
                (None, Some(msg)) => format!("message {msg}"),
                (None, None) => "a scheduled or system run".to_string(),
            }
        )),
        None => out.push_str("Never recalled into a turn yet.\n"),
    }
    for edge in &edges {
        if edge.to_memory_id == m.id {
            out.push_str(&format!(
                "Replaces #{} ({})\n",
                edge.from_memory_id,
                edge.reason.as_deref().unwrap_or("update")
            ));
        } else {
            out.push_str(&format!(
                "Replaced by #{} ({})\n",
                edge.to_memory_id,
                edge.reason.as_deref().unwrap_or("update")
            ));
        }
    }
    if let Some(expires) = m.expires_at.as_deref() {
        out.push_str(&format!("Expires {}\n", short_time(expires)));
    }
    Ok(out.trim().to_string())
}

async fn forget(state: &AppState, caller: &Caller, id: i64) -> Result<String, MicroClawError> {
    let Some(record) = load(state, id).await? else {
        return Ok(format!("No memory #{id}."));
    };
    if let Some(denied) = caller.change_denied(&record) {
        return Ok(denied);
    }
    let removed = call_blocking(state.db.clone(), move |db| db.forget_memory(id)).await?;
    if !removed {
        return Ok(format!("No memory #{id}."));
    }
    let actor = caller
        .sender_name
        .clone()
        .or_else(|| caller.sender.clone())
        .unwrap_or_else(|| "chat".into());
    let chat_id = caller.chat_id;
    let _ = call_blocking(state.db.clone(), move |db| {
        db.log_audit_event(
            "memory",
            &format!("chat:{chat_id}"),
            "memory.forget",
            Some(&id.to_string()),
            "ok",
            Some(&format!("/memory forget by {actor}")),
        )
    })
    .await;
    Ok(format!(
        "Forgot memory #{id}: \"{}\"",
        clip(&record.memory.content, 120)
    ))
}

async fn fix(
    state: &AppState,
    caller: &Caller,
    id: i64,
    text: &str,
) -> Result<String, MicroClawError> {
    let Some(record) = load(state, id).await? else {
        return Ok(format!("No memory #{id}."));
    };
    if let Some(denied) = caller.change_denied(&record) {
        return Ok(denied);
    }
    let Some(content) = memory_quality::normalize_memory_content(text, MAX_MEMORY_CHARS) else {
        return Ok("Usage: /memory fix <id> <new text>".into());
    };
    let content = crate::protocol::redact::redact(&content);
    let detail = format!(
        "/memory fix by {}",
        caller
            .sender_name
            .as_deref()
            .or(caller.sender.as_deref())
            .unwrap_or("this chat")
    );
    let stored = content.clone();
    let changed = call_blocking(state.db.clone(), move |db| {
        db.correct_memory(id, &stored, None, &detail)
    })
    .await?;
    if !changed {
        return Ok(format!("No memory #{id}."));
    }
    Ok(format!(
        "Fixed memory #{id}.\nWas: {}\nNow: {}",
        clip(&record.memory.content, 300),
        clip(&content, 300)
    ))
}

/// The origin detail when there is one (it is the more specific), the
/// source otherwise; reflector runs keep both.
fn written_by(source: &str, detail: Option<&str>) -> String {
    match (source, detail.map(str::trim).filter(|d| !d.is_empty())) {
        ("reflector" | "reflector_conflict", Some(d)) => format!("{} ({d})", source_label(source)),
        (_, Some(d)) => d.to_string(),
        (_, None) => source_label(source).to_string(),
    }
}

fn source_label(source: &str) -> &str {
    match source {
        "reflector" => "background reflector",
        "reflector_conflict" => "background reflector (replaced an older memory)",
        "explicit" => "an explicit \"remember\" request",
        "explicit_conflict" => "an explicit \"remember\" request (replaced an older memory)",
        "write_memory_tool" => "the write_memory tool",
        "tool" => "a memory tool",
        "user_fix" => "a user correction",
        "web" => "the Web console",
        "legacy" => "an older version (no provenance recorded)",
        "mcp_memory" => "the external memory provider",
        other => other,
    }
}

fn short_time(ts: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(ts)
        .map(|t| {
            t.with_timezone(&chrono::Utc)
                .format("%Y-%m-%d %H:%M UTC")
                .to_string()
        })
        .unwrap_or_else(|_| ts.to_string())
}

fn clip(text: &str, max: usize) -> String {
    let text = text.trim();
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// `/memory status`: store backend, health and the outage queue.
async fn status(state: &AppState) -> String {
    let health = state.memory_backend.health();
    let queued = state.memory_backend.queued_writes().await.unwrap_or(0);
    let reachable = state.memory_backend.run_startup_health_check().await;
    let mut out = format!("Memory store: {}\n", health.backend);
    match reachable {
        Ok(()) => out.push_str("Reachable: yes\n"),
        Err(e) => out.push_str(&format!("Reachable: no ({e})\n")),
    }
    if health.total_failures > 0 {
        out.push_str(&format!(
            "Failures: {} in total, {} in a row\n",
            health.total_failures, health.consecutive_failures
        ));
    }
    out.push_str(&format!("Queued writes: {queued}"));
    if queued > 0 {
        out.push_str(" (written when the store is reachable again)");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_command_forms() {
        assert_eq!(memory_command_args("/memory"), Some(""));
        assert_eq!(
            memory_command_args("/memory search tea"),
            Some("search tea")
        );
        assert_eq!(memory_command_args("/memory@my_bot why 3"), Some("why 3"));
        assert_eq!(memory_command_args("/memoryx"), None);
        assert_eq!(memory_command_args("/memo"), None);
        assert_eq!(parse_id("#12"), Some(12));
        assert_eq!(parse_id("x"), None);
    }

    #[test]
    fn clip_respects_char_boundaries() {
        assert_eq!(clip("短文本", 10), "短文本");
        assert_eq!(clip("abcdefghij", 5), "abcd…");
        assert_eq!(clip("记忆透明记忆透明", 4).chars().count(), 4);
    }
}
