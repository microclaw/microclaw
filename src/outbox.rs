//! Delivery outbox: final replies that failed to send are retried here.
//!
//! Channel adapters deliver the final agent reply themselves (with their own
//! formatting). When that direct send fails — a Telegram outage, a Slack 5xx —
//! the inbound pipeline queues it instead of dropping it: one row per part
//! the channel split the reply into, with the parts that did arrive already
//! marked delivered. This supervised loop drains the queue with exponential
//! backoff, part by part and in order (a part is due only after the one
//! before it arrived), so a retry resumes at the part that failed and never
//! repeats a delivered one. The full message is stored in chat history once
//! its last part is out. After `MAX_ATTEMPTS` the part and the ones behind it
//! are marked `failed` and kept for post-mortem; nothing is silently deleted,
//! and the chat and the model are told (`task_notify::report_undelivered_reply`).

use std::sync::Arc;
use std::time::Duration;

use tracing::{info, warn};

use crate::runtime::AppState;
use microclaw::engine::channel::{send_persisted_outbox_chunk, OutboxChunkSend};
use microclaw::engine::storage::db::call_blocking;

const FLUSH_INTERVAL_SECS: u64 = 10;
const MAX_ATTEMPTS: i64 = 8;
const MAX_BACKOFF_SECS: i64 = 600;

/// Exponential backoff for the next redelivery attempt, capped so an outage
/// longer than ~10 minutes still gets probed every 10 minutes.
fn backoff_secs(attempts: i64) -> i64 {
    (1_i64 << attempts.clamp(0, 10)).min(MAX_BACKOFF_SECS)
}

/// A part of a split reply becomes due only once the part before it has
/// been delivered, so one flush walks a multi-part delivery in this many
/// passes at most; what is left waits for the next tick.
const MAX_PASSES_PER_FLUSH: usize = 32;

/// Drain what is due. Returns how many rows were processed (delivered or
/// rescheduled). Extracted from the loop for testability.
pub async fn flush_outbox_once(state: &Arc<AppState>, max_batch: usize) -> usize {
    let mut processed = 0usize;
    for _ in 0..MAX_PASSES_PER_FLUSH {
        let (handled, delivered) = flush_due_rows(state, max_batch).await;
        processed += handled;
        // Only a delivered part can make the next part of its message due.
        if delivered == 0 {
            break;
        }
    }
    // Scheduled runs whose queued reply just reached a final state: record
    // delivered / delivery_failed and report exhausted deliveries.
    crate::task_notify::settle_task_run_deliveries(state).await;
    processed
}

/// One pass over the due rows: `(processed, delivered)`.
async fn flush_due_rows(state: &Arc<AppState>, max_batch: usize) -> (usize, usize) {
    let now = chrono::Utc::now().to_rfc3339();
    let rows = match call_blocking(state.db.clone(), move |db| {
        db.list_due_outbox_messages(&now, max_batch)
    })
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            warn!("outbox: failed to list due messages: {e}");
            return (0, 0);
        }
    };

    let mut processed = 0usize;
    let mut delivered = 0usize;
    for row in rows {
        let bot_username = state.config.bot_username_for_channel(&row.channel);
        let delivery = send_persisted_outbox_chunk(
            state.channel_registry.as_ref(),
            state.db.clone(),
            &bot_username,
            &row,
        )
        .await;
        match delivery {
            Ok(OutboxChunkSend::Delivered { .. }) => {
                delivered += 1;
                info!(
                    "outbox: delivered chunk {}/{} to chat {} via {} after {} failed attempt(s)",
                    row.chunk_index + 1,
                    row.total_chunks,
                    row.chat_id,
                    row.channel,
                    row.attempts
                );
                if row.chunk_index + 1 < row.total_chunks {
                    if let Some(delay) = state
                        .channel_registry
                        .get(&row.channel)
                        .and_then(|adapter| adapter.text_chunk_delay())
                    {
                        tokio::time::sleep(delay).await;
                    }
                }
            }
            Ok(OutboxChunkSend::NotClaimed) => continue,
            Err(err) => {
                let next_attempts = row.attempts + 1;
                let terminal = next_attempts >= MAX_ATTEMPTS;
                let next_at = if terminal {
                    None
                } else {
                    Some(
                        (chrono::Utc::now()
                            + chrono::Duration::seconds(backoff_secs(next_attempts)))
                        .to_rfc3339(),
                    )
                };
                if terminal {
                    warn!(
                        "outbox: giving up on reply to chat {} via {} after {} attempts: {}",
                        row.chat_id, row.channel, next_attempts, err
                    );
                }
                let id = row.id;
                let error_text = err.clone();
                let _ = call_blocking(state.db.clone(), move |db| {
                    db.mark_outbox_retry(id, next_attempts, next_at.as_deref(), &err, terminal)
                })
                .await;
                if terminal {
                    crate::task_notify::report_undelivered_reply(state, &row, &error_text).await;
                }
            }
        }
        processed += 1;
    }
    (processed, delivered)
}

/// Spawn the supervised background flush loop.
pub fn spawn_outbox_flush(state: Arc<AppState>) {
    let recovery_db = state.db.clone();
    tokio::spawn(async move {
        match call_blocking(recovery_db, |db| db.recover_sending_outbox_messages()).await {
            Ok(count) if count > 0 => {
                warn!("outbox: recovered {count} interrupted delivery chunk(s)")
            }
            Ok(_) => {}
            Err(err) => warn!("outbox: failed to recover interrupted chunks: {err}"),
        }
    });
    crate::supervision::spawn_supervised("outbox_flush", move || {
        let state = state.clone();
        async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(FLUSH_INTERVAL_SECS));
            loop {
                ticker.tick().await;
                flush_outbox_once(&state, 50).await;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::backoff_secs;

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff_secs(0), 1);
        assert_eq!(backoff_secs(1), 2);
        assert_eq!(backoff_secs(3), 8);
        assert_eq!(backoff_secs(9), 512);
        assert_eq!(backoff_secs(10), 600);
        assert_eq!(backoff_secs(50), 600);
    }
}
