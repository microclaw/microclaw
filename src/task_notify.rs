//! Failure, recovery and delivery notices for scheduled tasks.
//!
//! A scheduled run that fails, or whose reply exhausts the outbox retries,
//! must be visible in the chat the task belongs to. The notices are
//! rate-limited per task (`Database::record_task_failure`): the first failure
//! is reported at once, later ones at most once an hour with a count, and the
//! first success afterwards is reported as a recovery. When the task's own
//! chat cannot be reached, the notice goes to the fallback chat
//! (`task_failure_fallback_chat_id`, else the first control chat).

use std::sync::Arc;

use tracing::{info, warn};

use crate::runtime::AppState;
use microclaw::engine::channel::{
    deliver_and_store_bot_message_with_status, get_required_chat_routing, DeliveryOutcome,
};
use microclaw::engine::storage::db::{call_blocking, FailureNotice, StoredMessage};
use microclaw::protocol::text::floor_char_boundary;

const NOTICE_ERROR_CHARS: usize = 300;

fn clip(text: &str, max: usize) -> String {
    let text = text.trim();
    if text.len() <= max {
        text.to_string()
    } else {
        format!("{}…", &text[..floor_char_boundary(text, max)])
    }
}

/// Chat that hears about a task when the task's own chat is unreachable.
pub fn fallback_chat_id(config: &crate::config::Config, task_chat_id: i64) -> Option<i64> {
    config
        .task_failure_fallback_chat_id
        .or_else(|| config.control_chat_ids.first().copied())
        .filter(|id| *id != task_chat_id)
}

/// Send `text` to `chat_id` right now, without queueing it in the outbox:
/// a notice about a failed delivery must not itself wait behind that queue.
async fn send_direct(state: &Arc<AppState>, chat_id: i64, text: &str) -> Result<(), String> {
    let routing =
        get_required_chat_routing(&state.channel_registry, state.db.clone(), chat_id).await?;
    let adapter = state
        .channel_registry
        .get(&routing.channel_name)
        .ok_or_else(|| format!("no adapter for channel '{}'", routing.channel_name))?;
    if !adapter.is_local_only() {
        let external = call_blocking(state.db.clone(), move |db| db.get_chat_external_id(chat_id))
            .await
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| chat_id.to_string());
        adapter.send_text(&external, text).await?;
    }
    let message = StoredMessage {
        id: uuid::Uuid::new_v4().to_string(),
        chat_id,
        sender_name: state.config.bot_username_for_channel(&routing.channel_name),
        content: text.to_string(),
        is_from_bot: true,
        timestamp: chrono::Utc::now().to_rfc3339(),
    };
    call_blocking(state.db.clone(), move |db| db.store_message(&message))
        .await
        .map_err(|e| e.to_string())
}

/// Deliver a notice to the task's chat, and to the fallback chat when the
/// task's chat did not take it. `target_known_unreachable` skips the outbox
/// for the target (used after the outbox itself gave up on that chat).
async fn send_notice(
    state: &Arc<AppState>,
    task_id: i64,
    chat_id: i64,
    text: &str,
    target_known_unreachable: bool,
) {
    let target_result: Result<(), String> = if target_known_unreachable {
        send_direct(state, chat_id, text).await
    } else {
        let routing_channel =
            get_required_chat_routing(&state.channel_registry, state.db.clone(), chat_id)
                .await
                .map(|r| r.channel_name);
        match routing_channel {
            Err(e) => Err(e),
            Ok(channel) => {
                let bot_username = state.config.bot_username_for_channel(&channel);
                match deliver_and_store_bot_message_with_status(
                    &state.channel_registry,
                    state.db.clone(),
                    &bot_username,
                    chat_id,
                    text,
                )
                .await
                {
                    Ok(DeliveryOutcome::Delivered) => Ok(()),
                    Ok(DeliveryOutcome::Queued { delivery_id, .. }) => Err(format!(
                        "queued for retry as {delivery_id}; the chat did not accept it"
                    )),
                    Err(e) => Err(e),
                }
            }
        }
    };
    let Err(target_error) = target_result else {
        return;
    };
    warn!("Scheduler: notice for task #{task_id} did not reach chat {chat_id}: {target_error}");
    let Some(fallback) = fallback_chat_id(&state.config, chat_id) else {
        warn!(
            "Scheduler: no fallback chat configured (task_failure_fallback_chat_id / control_chat_ids); \
             the notice for task #{task_id} is only in the log and the task-runs API"
        );
        return;
    };
    let relayed = format!("{text}\n(Chat {chat_id} could not be reached: {target_error})");
    if let Err(e) = send_direct(state, fallback, &relayed).await {
        warn!(
            "Scheduler: notice for task #{task_id} also failed to reach fallback chat {fallback}: {e}"
        );
    }
}

/// Count a failed run and, unless the rate limit says to stay quiet, tell the
/// chat. Returns the decision so callers and tests can see it.
pub async fn notify_task_failure(
    state: &Arc<AppState>,
    task_id: i64,
    chat_id: i64,
    error: &str,
) -> FailureNotice {
    let decision = call_blocking(state.db.clone(), move |db| {
        db.record_task_failure(task_id, chrono::Utc::now())
    })
    .await
    .unwrap_or(FailureNotice::First);
    let error = clip(error, NOTICE_ERROR_CHARS);
    let zh = chat_speaks_chinese(state, chat_id).await;
    let text = match &decision {
        FailureNotice::Suppressed => {
            info!("Scheduler: task #{task_id} failed again; notice suppressed by the hourly limit");
            return decision;
        }
        FailureNotice::First if zh => format!(
            "定时任务 #{task_id} 执行失败：{error}\n\
             如果一直失败，我最多每小时提醒一次，恢复后会告诉你。"
        ),
        FailureNotice::First => format!(
            "Scheduled task #{task_id} failed: {error}\n\
             If it keeps failing I will report at most once an hour, and tell you when it recovers."
        ),
        FailureNotice::Repeat { failures } if zh => format!(
            "定时任务 #{task_id} 仍在失败：自上次提醒以来又失败了 {failures} 次。最近的错误：{error}"
        ),
        FailureNotice::Repeat { failures } => format!(
            "Scheduled task #{task_id} is still failing: {failures} failed run(s) since my last notice. \
             Latest error: {error}"
        ),
    };
    send_notice(state, task_id, chat_id, &text, false).await;
    decision
}

/// After a successful run: report a recovery if the task had been failing.
/// Returns how many runs had failed in a row.
pub async fn notify_task_recovered(state: &Arc<AppState>, task_id: i64, chat_id: i64) -> i64 {
    let previous = call_blocking(state.db.clone(), move |db| db.record_task_recovery(task_id))
        .await
        .unwrap_or(0);
    if previous > 0 {
        let text = if chat_speaks_chinese(state, chat_id).await {
            format!("定时任务 #{task_id} 已恢复正常（此前连续失败 {previous} 次）。")
        } else {
            format!("Scheduled task #{task_id} recovered after {previous} failed run(s).")
        };
        send_notice(state, task_id, chat_id, &text, false).await;
    }
    previous
}

/// Settle runs whose queued reply reached a final outbox state: mark them
/// `delivered` or `delivery_failed`, and report an exhausted delivery (to the
/// task's chat directly, then the fallback chat). Called from the outbox loop.
pub async fn settle_task_run_deliveries(state: &Arc<AppState>) -> usize {
    let changes = match call_blocking(state.db.clone(), |db| db.sync_task_run_deliveries()).await {
        Ok(changes) => changes,
        Err(e) => {
            warn!("outbox: failed to settle task run deliveries: {e}");
            return 0;
        }
    };
    let count = changes.len();
    for change in changes {
        if change.delivered {
            notify_task_recovered(state, change.task_id, change.chat_id).await;
            continue;
        }
        let task_id = change.task_id;
        let decision = call_blocking(state.db.clone(), move |db| {
            db.record_task_failure(task_id, chrono::Utc::now())
        })
        .await
        .unwrap_or(FailureNotice::First);
        let reason = clip(
            change.last_error.as_deref().unwrap_or("unknown error"),
            NOTICE_ERROR_CHARS,
        );
        let zh = chat_speaks_chinese(state, change.chat_id).await;
        let text = match decision {
            FailureNotice::Suppressed => continue,
            FailureNotice::First if zh => format!(
                "定时任务 #{task_id} 已执行，但多次尝试后仍无法把结果发到聊天 {}：{reason}",
                change.chat_id
            ),
            FailureNotice::Repeat { failures } if zh => format!(
                "定时任务 #{task_id}：结果仍无法发到聊天 {}（自上次提醒以来失败 {failures} 次）。最近的错误：{reason}",
                change.chat_id
            ),
            FailureNotice::First => format!(
                "Scheduled task #{task_id} ran, but its reply could not be delivered to chat {} \
                 after repeated attempts: {reason}",
                change.chat_id
            ),
            FailureNotice::Repeat { failures } => format!(
                "Scheduled task #{task_id}: replies still cannot be delivered to chat {} \
                 ({failures} failure(s) since my last notice). Latest error: {reason}",
                change.chat_id
            ),
        };
        send_notice(state, task_id, change.chat_id, &text, true).await;
    }
    count
}

/// Whether the people in this chat write Chinese: the notices are written in
/// the chat's language (Chinese or English), judged from its latest messages.
pub(crate) async fn chat_speaks_chinese(state: &Arc<AppState>, chat_id: i64) -> bool {
    let recent = call_blocking(state.db.clone(), move |db| {
        db.get_recent_messages(chat_id, 20)
    })
    .await
    .unwrap_or_default();
    recent
        .iter()
        .filter(|m| !m.is_from_bot)
        .any(|m| m.content.chars().any(is_cjk))
}

fn is_cjk(c: char) -> bool {
    matches!(c, '\u{4E00}'..='\u{9FFF}' | '\u{3400}'..='\u{4DBF}')
}
