//! Permission requests from external agents (ACP sub-agents such as
//! Claude Code or Codex) answered from the chat.
//!
//! The ACP run asks [`request`]; the request is stored in
//! `pending_approvals` (schema v49), handed to the host's notifier (the
//! Server posts it to the run's chat with one button per option), and the
//! run waits. [`answer`] — a button tap or `/answer <id> <n>` — settles the
//! row once (`status = 'pending'` guard) and wakes the run. A request not
//! answered within its time limit is denied. Without a notifier (SDK,
//! headless) a request is denied at once, as before 1.4.
//!
//! The waiting run lives in this process only: after a restart the agent
//! that asked is gone, so [`close_interrupted`] marks what was still pending
//! `interrupted`, and a late answer says that nothing was approved.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use tokio::sync::oneshot;

use crate::engine::internal::storage::db::{call_blocking, Database};
use crate::protocol::error::MicroClawError;

/// Default time an external agent's request waits for an answer.
pub const DEFAULT_TTL: Duration = Duration::from_secs(30 * 60);

/// One choice the agent offered.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ApprovalOption {
    /// The agent's option id (returned to it verbatim).
    pub id: String,
    pub label: String,
    /// The option allows the operation (`allow_once` / `allow_always`).
    pub allows: bool,
}

/// A request waiting for someone in the chat.
#[derive(Debug, Clone)]
pub struct ExternalApproval {
    /// Short id used in buttons and `/answer`.
    pub id: String,
    pub chat_id: i64,
    pub caller_channel: String,
    pub run_id: Option<String>,
    /// Who asks, e.g. `claude-code`.
    pub agent: String,
    /// What it wants to do.
    pub title: String,
    pub options: Vec<ApprovalOption>,
    pub expires_at: String,
}

/// The host side: posts a request to its chat. Must not block.
pub type ApprovalNotifier = Arc<dyn Fn(ExternalApproval) + Send + Sync>;

fn notifier() -> &'static RwLock<Option<ApprovalNotifier>> {
    static NOTIFIER: OnceLock<RwLock<Option<ApprovalNotifier>>> = OnceLock::new();
    NOTIFIER.get_or_init(Default::default)
}

/// Install the host's notifier (the Server does this at boot).
pub fn set_notifier(f: ApprovalNotifier) {
    *notifier().write().unwrap_or_else(|p| p.into_inner()) = Some(f);
}

fn waiters() -> &'static Mutex<HashMap<String, oneshot::Sender<Option<String>>>> {
    static WAITERS: OnceLock<Mutex<HashMap<String, oneshot::Sender<Option<String>>>>> =
        OnceLock::new();
    WAITERS.get_or_init(Default::default)
}

fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_string()
}

/// Ask the chat. Returns the chosen option id, or `None` when the request
/// was denied, expired, or could not be shown to anyone.
#[allow(clippy::too_many_arguments)]
pub async fn request(
    db: Arc<Database>,
    chat_id: i64,
    caller_channel: &str,
    run_id: Option<&str>,
    agent: &str,
    title: &str,
    options: Vec<ApprovalOption>,
    ttl: Duration,
) -> Option<String> {
    let notify = notifier()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()?;
    let now = chrono::Utc::now();
    let expires_at = (now + chrono::Duration::from_std(ttl).unwrap_or_default()).to_rfc3339();
    let approval = ExternalApproval {
        id: new_id(),
        chat_id,
        caller_channel: caller_channel.to_string(),
        run_id: run_id.map(str::to_string),
        agent: agent.to_string(),
        title: title.to_string(),
        options,
        expires_at: expires_at.clone(),
    };
    let row = approval.clone();
    let stored = call_blocking(db.clone(), move |db| {
        let conn = db.lock_conn();
        conn.execute(
            "INSERT INTO pending_approvals
                (id, chat_id, caller_channel, run_id, title, options_json, status, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?8)",
            rusqlite::params![
                row.id,
                row.chat_id,
                row.caller_channel,
                row.run_id,
                format!("{}: {}", row.agent, row.title),
                serde_json::to_string(&row.options).unwrap_or_else(|_| "[]".into()),
                chrono::Utc::now().to_rfc3339(),
                row.expires_at,
            ],
        )?;
        Ok::<_, MicroClawError>(())
    })
    .await;
    if let Err(e) = stored {
        tracing::warn!("external approval not stored, denying: {e}");
        return None;
    }
    let (tx, rx) = oneshot::channel();
    waiters()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(approval.id.clone(), tx);
    // Closes the request however this wait ends, including the run being
    // stopped while it waits.
    let guard = WaitGuard {
        db: db.clone(),
        id: approval.id.clone(),
    };
    notify(approval);
    match tokio::time::timeout(ttl, rx).await {
        Ok(Ok(choice)) => choice,
        Ok(Err(_)) => None,
        Err(_) => {
            let id = guard.id.clone();
            let _ = call_blocking(db, move |db| {
                db.lock_conn().execute(
                    "UPDATE pending_approvals SET status = 'expired', resolved_at = ?2
                     WHERE id = ?1 AND status = 'pending'",
                    rusqlite::params![id, chrono::Utc::now().to_rfc3339()],
                )?;
                Ok::<_, MicroClawError>(())
            })
            .await;
            None
        }
    }
}

/// Withdraw a run's unanswered requests (the run was steered or is being
/// stopped): each wait ends as a refusal and the row closes as
/// `interrupted`, so a late tap is told nothing was approved.
pub async fn withdraw_for_run(db: Arc<Database>, run_id: &str) -> usize {
    let run = run_id.to_string();
    let ids: Vec<String> = call_blocking(db, move |db| {
        let conn = db.lock_conn();
        let mut stmt = conn
            .prepare("SELECT id FROM pending_approvals WHERE run_id = ?1 AND status = 'pending'")?;
        let rows = stmt.query_map(rusqlite::params![run], |row| row.get::<_, String>(0))?;
        Ok::<_, MicroClawError>(rows.filter_map(Result::ok).collect())
    })
    .await
    .unwrap_or_default();
    let mut table = waiters().lock().unwrap_or_else(|p| p.into_inner());
    // Dropping the sender ends the wait; its guard closes the row.
    ids.iter().filter(|id| table.remove(*id).is_some()).count()
}

struct WaitGuard {
    db: Arc<Database>,
    id: String,
}

impl Drop for WaitGuard {
    fn drop(&mut self) {
        waiters()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.id);
        let _ = self.db.lock_conn().execute(
            "UPDATE pending_approvals SET status = 'interrupted', resolved_at = ?2
             WHERE id = ?1 AND status = 'pending'",
            rusqlite::params![self.id, chrono::Utc::now().to_rfc3339()],
        );
    }
}

/// What became of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerOutcome {
    /// The agent got the answer. `allowed` = the chosen option allows.
    Delivered { label: String, allowed: bool },
    /// Answered before (by someone else, or a double tap).
    AlreadyAnswered,
    /// Past its time limit: denied.
    Expired,
    /// The agent that asked was stopped (restart, `/stop`): nothing approved.
    Interrupted,
    /// No request with that id in this chat, or no such option.
    Unknown,
}

/// Answer request `id` in `chat_id` with option number `choice` (1-based).
pub fn answer(
    db: &Database,
    chat_id: i64,
    id: &str,
    choice: usize,
) -> Result<AnswerOutcome, MicroClawError> {
    let conn = db.lock_conn();
    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT status, options_json, expires_at FROM pending_approvals
             WHERE id = ?1 AND chat_id = ?2",
            rusqlite::params![id, chat_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();
    let Some((status, options_json, expires_at)) = row else {
        return Ok(AnswerOutcome::Unknown);
    };
    match status.as_str() {
        "pending" => {}
        "expired" => return Ok(AnswerOutcome::Expired),
        "interrupted" => return Ok(AnswerOutcome::Interrupted),
        _ => return Ok(AnswerOutcome::AlreadyAnswered),
    }
    let now = chrono::Utc::now().to_rfc3339();
    if expires_at <= now {
        conn.execute(
            "UPDATE pending_approvals SET status = 'expired', resolved_at = ?2
             WHERE id = ?1 AND status = 'pending'",
            rusqlite::params![id, now],
        )?;
        return Ok(AnswerOutcome::Expired);
    }
    let options: Vec<ApprovalOption> = serde_json::from_str(&options_json).unwrap_or_default();
    let Some(option) = choice.checked_sub(1).and_then(|i| options.get(i)).cloned() else {
        return Ok(AnswerOutcome::Unknown);
    };
    let waiter = waiters()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(id);
    let Some(waiter) = waiter else {
        conn.execute(
            "UPDATE pending_approvals SET status = 'interrupted', resolved_at = ?2
             WHERE id = ?1 AND status = 'pending'",
            rusqlite::params![id, now],
        )?;
        return Ok(AnswerOutcome::Interrupted);
    };
    let changed = conn.execute(
        "UPDATE pending_approvals SET status = ?2, choice = ?3, resolved_at = ?4
         WHERE id = ?1 AND status = 'pending'",
        rusqlite::params![
            id,
            if option.allows { "approved" } else { "denied" },
            option.id,
            now
        ],
    )?;
    if changed == 0 {
        return Ok(AnswerOutcome::AlreadyAnswered);
    }
    if waiter.send(Some(option.id.clone())).is_err() {
        return Ok(AnswerOutcome::Interrupted);
    }
    Ok(AnswerOutcome::Delivered {
        label: option.label,
        allowed: option.allows,
    })
}

/// At startup: requests still pending belong to agents that died with the
/// previous process. Returns how many were closed.
pub fn close_interrupted(db: &Database) -> Result<usize, MicroClawError> {
    Ok(db.lock_conn().execute(
        "UPDATE pending_approvals SET status = 'interrupted', resolved_at = ?1
         WHERE status = 'pending'",
        rusqlite::params![chrono::Utc::now().to_rfc3339()],
    )?)
}

/// The text of a request, for chats without buttons and as the button
/// message's body.
pub fn request_text(a: &ExternalApproval, chinese: bool, buttons: bool) -> String {
    let mut text = if chinese {
        format!("🔐 {} 请求许可：{}", a.agent, a.title)
    } else {
        format!("🔐 {} asks for permission: {}", a.agent, a.title)
    };
    if !buttons {
        for (i, o) in a.options.iter().enumerate() {
            text.push_str(&format!("\n{}. {}", i + 1, o.label));
        }
        text.push_str(&if chinese {
            format!("\n回复 /answer {} <编号>。30 分钟内未回复则拒绝。", a.id)
        } else {
            format!(
                "\nReply /answer {} <number>. Denied if not answered in 30 minutes.",
                a.id
            )
        });
    } else if chinese {
        text.push_str("\n30 分钟内未回复则拒绝。");
    } else {
        text.push_str("\nDenied if not answered in 30 minutes.");
    }
    text
}

/// The reply to an answer.
pub fn outcome_text(outcome: &AnswerOutcome, chinese: bool) -> String {
    match (outcome, chinese) {
        (AnswerOutcome::Delivered { label, .. }, true) => format!("已回复：{label}"),
        (AnswerOutcome::Delivered { label, .. }, false) => format!("Answered: {label}"),
        (AnswerOutcome::AlreadyAnswered, true) => "这个请求已经回复过了。".into(),
        (AnswerOutcome::AlreadyAnswered, false) => "This request was already answered.".into(),
        (AnswerOutcome::Expired, true) => "这个请求已过期，已按拒绝处理。".into(),
        (AnswerOutcome::Expired, false) => "This request expired and was denied.".into(),
        (AnswerOutcome::Interrupted, true) => {
            "提出请求的 agent 已经停止，没有批准任何操作。".into()
        }
        (AnswerOutcome::Interrupted, false) => {
            "The agent that asked has stopped; nothing was approved.".into()
        }
        (AnswerOutcome::Unknown, true) => "没有这个请求或选项。".into(),
        (AnswerOutcome::Unknown, false) => "No such request or option.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> Vec<ApprovalOption> {
        vec![
            ApprovalOption {
                id: "allow".into(),
                label: "Allow".into(),
                allows: true,
            },
            ApprovalOption {
                id: "reject".into(),
                label: "Reject".into(),
                allows: false,
            },
        ]
    }

    /// One notifier for every test (it is process-global).
    fn seen() -> &'static Mutex<Vec<ExternalApproval>> {
        static SEEN: OnceLock<Mutex<Vec<ExternalApproval>>> = OnceLock::new();
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| {
            set_notifier(Arc::new(|a| seen().lock().unwrap().push(a)));
        });
        SEEN.get_or_init(Default::default)
    }

    fn id_for(chat_id: i64) -> Option<String> {
        seen()
            .lock()
            .unwrap()
            .iter()
            .find(|a| a.chat_id == chat_id)
            .map(|a| a.id.clone())
    }

    fn db() -> (tempfile::TempDir, Arc<Database>) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::new(dir.path().to_str().unwrap()).unwrap());
        (dir, db)
    }

    #[tokio::test]
    async fn answered_once_from_the_chat() {
        let (_dir, db) = db();
        seen();
        let ask = tokio::spawn({
            let db = db.clone();
            async move {
                request(
                    db,
                    7,
                    "telegram",
                    Some("run-1"),
                    "claude-code",
                    "Write src/a.rs",
                    options(),
                    DEFAULT_TTL,
                )
                .await
            }
        });
        let id = loop {
            if let Some(id) = id_for(7) {
                break id;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert_eq!(
            answer(&db, 8, &id, 1).unwrap(),
            AnswerOutcome::Unknown,
            "other chat"
        );
        assert_eq!(
            answer(&db, 7, &id, 9).unwrap(),
            AnswerOutcome::Unknown,
            "no option 9"
        );
        assert_eq!(
            answer(&db, 7, &id, 1).unwrap(),
            AnswerOutcome::Delivered {
                label: "Allow".into(),
                allowed: true
            }
        );
        assert_eq!(
            answer(&db, 7, &id, 2).unwrap(),
            AnswerOutcome::AlreadyAnswered
        );
        assert_eq!(ask.await.unwrap().as_deref(), Some("allow"));
    }

    #[tokio::test]
    async fn unanswered_requests_expire_and_restarts_interrupt() {
        let (_dir, db) = db();
        seen();
        let choice = request(
            db.clone(),
            9,
            "telegram",
            None,
            "codex",
            "Run cargo test",
            options(),
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(choice, None);
        let id = id_for(9).unwrap();
        assert_eq!(answer(&db, 9, &id, 1).unwrap(), AnswerOutcome::Expired);

        // A row left pending by a previous process.
        db.lock_conn()
            .execute(
                "INSERT INTO pending_approvals (id, chat_id, caller_channel, title, options_json, created_at, expires_at)
                 VALUES ('old1', 9, 'telegram', 't', ?1, '2026-12-02T00:00:00Z', '2999-01-01T00:00:00Z')",
                [serde_json::to_string(&options()).unwrap()],
            )
            .unwrap();
        assert_eq!(close_interrupted(&db).unwrap(), 1);
        assert_eq!(
            answer(&db, 9, "old1", 1).unwrap(),
            AnswerOutcome::Interrupted
        );
    }

    #[tokio::test]
    async fn a_stopped_run_closes_its_request() {
        let (_dir, db) = db();
        seen();
        let ask = tokio::spawn({
            let db = db.clone();
            async move {
                request(
                    db,
                    11,
                    "telegram",
                    None,
                    "codex",
                    "Delete build/",
                    options(),
                    DEFAULT_TTL,
                )
                .await
            }
        });
        let id = loop {
            if let Some(id) = id_for(11) {
                break id;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        ask.abort();
        let _ = ask.await;
        assert_eq!(answer(&db, 11, &id, 1).unwrap(), AnswerOutcome::Interrupted);
    }
}
