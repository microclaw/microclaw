use super::*;

#[derive(Debug, Clone)]
pub struct AuditLogRecord {
    pub id: i64,
    pub kind: String,
    pub actor: String,
    pub action: String,
    pub target: Option<String>,
    pub status: String,
    pub detail: Option<String>,
    pub created_at: String,
}

/// Genesis link for the tamper-evident audit hash chain — the `prev_hash` of the
/// first sealed entry.
pub(crate) const AUDIT_GENESIS_HASH: &str = "GENESIS";

/// Lowercase hex of a byte slice (avoids pulling in the `hex` crate).
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Compute the sealing hash for an audit entry: SHA-256 over the previous
/// entry's hash followed by this entry's content fields, each `\x1f`-terminated
/// so field boundaries can't be ambiguous. The chain link in `prev_hash` makes
/// deletion or reordering detectable; covering every field makes in-place edits
/// detectable.
#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_entry_hash(
    prev_hash: &str,
    kind: &str,
    actor: &str,
    action: &str,
    target: Option<&str>,
    status: &str,
    detail: Option<&str>,
    created_at: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for field in [
        prev_hash,
        kind,
        actor,
        action,
        target.unwrap_or(""),
        status,
        detail.unwrap_or(""),
        created_at,
    ] {
        h.update(field.as_bytes());
        h.update([0x1f]);
    }
    to_hex(&h.finalize())
}

/// A sealed audit row as read for chain verification: id + content fields +
/// `prev_hash` + `entry_hash`.
pub(crate) type AuditChainRow = (
    i64,
    String,
    String,
    String,
    Option<String>,
    String,
    Option<String>,
    String,
    Option<String>,
    String,
);

/// Result of verifying the audit hash chain.
#[derive(Debug, Clone)]
pub struct AuditChainStatus {
    /// Number of sealed (hash-bearing) entries inspected.
    pub sealed_entries: usize,
    /// Whether the chain is fully intact.
    pub intact: bool,
    /// The `id` of the first entry where verification failed, if any.
    pub broken_at: Option<i64>,
    /// Human-readable reason for the break, if any.
    pub reason: Option<String>,
}

impl Database {
    pub fn log_audit_event(
        &self,
        kind: &str,
        actor: &str,
        action: &str,
        target: Option<&str>,
        status: &str,
        detail: Option<&str>,
    ) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        let now = chrono::Utc::now().to_rfc3339();
        // Seal the entry into the hash chain. Reading the latest sealed hash and
        // inserting happen under the same connection lock, so concurrent callers
        // can't race the chain.
        let prev_hash: String = conn
            .query_row(
                "SELECT entry_hash FROM audit_logs
                 WHERE entry_hash IS NOT NULL
                 ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| AUDIT_GENESIS_HASH.to_string());
        let entry_hash = audit_entry_hash(
            &prev_hash, kind, actor, action, target, status, detail, &now,
        );
        conn.execute(
            "INSERT INTO audit_logs(kind, actor, action, target, status, detail, created_at, prev_hash, entry_hash)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![kind, actor, action, target, status, detail, now, prev_hash, entry_hash],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Verify the tamper-evident audit hash chain. Walks all sealed entries in
    /// `id` order, checking that each links to the previous (`prev_hash`) and
    /// that its `entry_hash` still matches its content. Returns the first break,
    /// if any. Unsealed legacy rows (NULL `entry_hash`) are ignored.
    pub fn verify_audit_chain(&self) -> Result<AuditChainStatus, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, kind, actor, action, target, status, detail, created_at, prev_hash, entry_hash
             FROM audit_logs
             WHERE entry_hash IS NOT NULL
             ORDER BY id ASC",
        )?;
        // Collect first so the statement borrow is released before we iterate.
        let rows: Vec<AuditChainRow> = stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                ))
            })?
            .collect::<Result<_, _>>()?;

        let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
        let mut sealed = 0usize;
        for (id, kind, actor, action, target, status, detail, created_at, prev_hash, entry_hash) in
            &rows
        {
            sealed += 1;
            let prev = prev_hash.as_deref().unwrap_or("");
            if prev != expected_prev {
                return Ok(AuditChainStatus {
                    sealed_entries: sealed,
                    intact: false,
                    broken_at: Some(*id),
                    reason: Some(
                        "prev_hash does not link to the previous entry (an entry was deleted, inserted, or reordered)".to_string(),
                    ),
                });
            }
            let recomputed = audit_entry_hash(
                prev,
                kind,
                actor,
                action,
                target.as_deref(),
                status,
                detail.as_deref(),
                created_at,
            );
            if &recomputed != entry_hash {
                return Ok(AuditChainStatus {
                    sealed_entries: sealed,
                    intact: false,
                    broken_at: Some(*id),
                    reason: Some(
                        "entry_hash does not match content (an entry was modified)".to_string(),
                    ),
                });
            }
            expected_prev = entry_hash.clone();
        }

        Ok(AuditChainStatus {
            sealed_entries: sealed,
            intact: true,
            broken_at: None,
            reason: None,
        })
    }

    pub fn list_audit_logs(
        &self,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditLogRecord>, MicroClawError> {
        let conn = self.lock_conn();
        let mut rows = Vec::new();
        if let Some(k) = kind {
            let mut stmt = conn.prepare(
                "SELECT id, kind, actor, action, target, status, detail, created_at
                 FROM audit_logs
                 WHERE kind = ?1
                 ORDER BY id DESC
                 LIMIT ?2",
            )?;
            let iter = stmt.query_map(params![k, limit as i64], |row| {
                Ok(AuditLogRecord {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    actor: row.get(2)?,
                    action: row.get(3)?,
                    target: row.get(4)?,
                    status: row.get(5)?,
                    detail: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })?;
            for item in iter {
                rows.push(item?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, kind, actor, action, target, status, detail, created_at
                 FROM audit_logs
                 ORDER BY id DESC
                 LIMIT ?1",
            )?;
            let iter = stmt.query_map(params![limit as i64], |row| {
                Ok(AuditLogRecord {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    actor: row.get(2)?,
                    action: row.get(3)?,
                    target: row.get(4)?,
                    status: row.get(5)?,
                    detail: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })?;
            for item in iter {
                rows.push(item?);
            }
        }
        Ok(rows)
    }

    // --- Metrics history ---

    /// Count audit-chain events of one kind recorded at or after `since`.
    pub fn count_audit_events_since(&self, kind: &str, since: &str) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM audit_logs WHERE kind = ?1 AND created_at >= ?2",
            [kind, since],
            |row| row.get(0),
        )?;
        Ok(count)
    }
}

/// One tool call as the audit trail records it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ToolCallAuditRecord {
    pub id: i64,
    pub created_at: String,
    pub channel: String,
    pub chat_id: i64,
    /// `channel:chat_id` of the conversation the call ran in.
    pub session_key: Option<String>,
    /// The platform sender whose message started the turn, when known.
    pub sender_id: Option<String>,
    /// Authorization principal (`main`, `scheduler`, `subagent:<id>`, ...).
    pub principal: String,
    pub tool: String,
    /// `low`, `medium` or `high`.
    pub risk: String,
    /// `allowed`, `approved`, `approval_required`, `denied_policy`,
    /// `denied_operator`, `denied_user`, `budget` or `failed`.
    pub outcome: String,
    pub detail: Option<String>,
    pub duration_ms: i64,
}

/// Filters for [`Database::list_tool_call_audit`]. Empty fields match all.
#[derive(Debug, Clone, Default)]
pub struct ToolCallAuditQuery {
    pub sender_id: Option<String>,
    pub tool: Option<String>,
    pub outcome: Option<String>,
    pub channel: Option<String>,
    pub chat_id: Option<i64>,
    /// Inclusive RFC 3339 lower bound.
    pub since: Option<String>,
    /// Exclusive RFC 3339 upper bound.
    pub until: Option<String>,
    /// Only rows with an id below this (paging backwards).
    pub before_id: Option<i64>,
    pub limit: usize,
}

impl Database {
    /// Append one tool call to the audit trail. Returns the row id.
    pub fn record_tool_call_audit(
        &self,
        record: &ToolCallAuditRecord,
    ) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        let created_at = if record.created_at.is_empty() {
            chrono::Utc::now().to_rfc3339()
        } else {
            record.created_at.clone()
        };
        conn.execute(
            "INSERT INTO tool_call_audit
                (created_at, channel, chat_id, session_key, sender_id, principal, tool, risk,
                 outcome, detail, duration_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                created_at,
                record.channel,
                record.chat_id,
                record.session_key,
                record.sender_id,
                record.principal,
                record.tool,
                record.risk,
                record.outcome,
                record.detail,
                record.duration_ms.max(0),
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Recent tool calls, newest first, narrowed by `query`.
    pub fn list_tool_call_audit(
        &self,
        query: &ToolCallAuditQuery,
    ) -> Result<Vec<ToolCallAuditRecord>, MicroClawError> {
        let conn = self.lock_conn();
        let mut sql = String::from(
            "SELECT id, created_at, channel, chat_id, session_key, sender_id, principal, tool,
                    risk, outcome, detail, duration_ms
               FROM tool_call_audit WHERE 1 = 1",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        let mut push = |sql: &mut String, clause: &str, value: rusqlite::types::Value| {
            args.push(value);
            sql.push_str(&format!(" AND {clause} ?{}", args.len()));
        };
        if let Some(v) = query.sender_id.as_deref().filter(|v| !v.is_empty()) {
            push(&mut sql, "sender_id =", v.to_string().into());
        }
        if let Some(v) = query.tool.as_deref().filter(|v| !v.is_empty()) {
            push(&mut sql, "tool =", v.to_string().into());
        }
        if let Some(v) = query.outcome.as_deref().filter(|v| !v.is_empty()) {
            push(&mut sql, "outcome =", v.to_string().into());
        }
        if let Some(v) = query.channel.as_deref().filter(|v| !v.is_empty()) {
            push(&mut sql, "channel =", v.to_string().into());
        }
        if let Some(v) = query.chat_id {
            push(&mut sql, "chat_id =", v.into());
        }
        if let Some(v) = query.since.as_deref().filter(|v| !v.is_empty()) {
            push(&mut sql, "created_at >=", v.to_string().into());
        }
        if let Some(v) = query.until.as_deref().filter(|v| !v.is_empty()) {
            push(&mut sql, "created_at <", v.to_string().into());
        }
        if let Some(v) = query.before_id {
            push(&mut sql, "id <", v.into());
        }
        let limit = query.limit.clamp(1, 1000) as i64;
        args.push(limit.into());
        sql.push_str(&format!(" ORDER BY id DESC LIMIT ?{}", args.len()));
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args), |row| {
            Ok(ToolCallAuditRecord {
                id: row.get(0)?,
                created_at: row.get(1)?,
                channel: row.get(2)?,
                chat_id: row.get(3)?,
                session_key: row.get(4)?,
                sender_id: row.get(5)?,
                principal: row.get(6)?,
                tool: row.get(7)?,
                risk: row.get(8)?,
                outcome: row.get(9)?,
                detail: row.get(10)?,
                duration_ms: row.get(11)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Tool calls per outcome since `since`: `(outcome, count)`.
    pub fn count_tool_call_outcomes_since(
        &self,
        since: &str,
    ) -> Result<Vec<(String, i64)>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT outcome, COUNT(*) FROM tool_call_audit WHERE created_at >= ?1
              GROUP BY outcome ORDER BY outcome",
        )?;
        let rows = stmt.query_map(params![since], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Delete tool-call audit rows older than `before` (RFC 3339). Returns
    /// how many were removed.
    pub fn prune_tool_call_audit(&self, before: &str) -> Result<usize, MicroClawError> {
        let conn = self.lock_conn();
        Ok(conn.execute(
            "DELETE FROM tool_call_audit WHERE created_at < ?1",
            params![before],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::internal::storage::db::test_support::*;

    #[test]
    fn audit_chain_intact_after_appends() {
        let (db, dir) = test_db();
        db.log_audit_event("auth", "alice", "login", None, "ok", None)
            .unwrap();
        db.log_audit_event(
            "tool",
            "bot",
            "web_fetch",
            Some("https://x"),
            "ok",
            Some("200"),
        )
        .unwrap();
        db.log_audit_event("auth", "alice", "logout", None, "ok", None)
            .unwrap();
        let status = db.verify_audit_chain().unwrap();
        assert!(status.intact, "reason: {:?}", status.reason);
        assert_eq!(status.sealed_entries, 3);
        assert_eq!(status.broken_at, None);
        cleanup(&dir);
    }

    #[test]
    fn audit_chain_detects_modification() {
        let (db, dir) = test_db();
        db.log_audit_event("auth", "alice", "login", None, "ok", None)
            .unwrap();
        let id = db
            .log_audit_event("tool", "bot", "web_fetch", Some("https://x"), "ok", None)
            .unwrap();
        db.log_audit_event("auth", "alice", "logout", None, "ok", None)
            .unwrap();
        {
            let conn = db.lock_conn();
            conn.execute(
                "UPDATE audit_logs SET status='tampered' WHERE id=?1",
                params![id],
            )
            .unwrap();
        }
        let status = db.verify_audit_chain().unwrap();
        assert!(!status.intact);
        assert_eq!(status.broken_at, Some(id));
        assert!(status.reason.unwrap().contains("modified"));
        cleanup(&dir);
    }

    #[test]
    fn audit_chain_detects_deletion() {
        let (db, dir) = test_db();
        db.log_audit_event("auth", "alice", "login", None, "ok", None)
            .unwrap();
        let id = db
            .log_audit_event("tool", "bot", "web_fetch", Some("https://x"), "ok", None)
            .unwrap();
        db.log_audit_event("auth", "alice", "logout", None, "ok", None)
            .unwrap();
        {
            let conn = db.lock_conn();
            conn.execute("DELETE FROM audit_logs WHERE id=?1", params![id])
                .unwrap();
        }
        let status = db.verify_audit_chain().unwrap();
        assert!(!status.intact);
        assert!(status.broken_at.is_some());
        assert!(status.reason.unwrap().contains("deleted"));
        cleanup(&dir);
    }

    #[test]
    fn tool_call_audit_filters_and_prunes() {
        let (db, dir) = test_db();
        let base = ToolCallAuditRecord {
            channel: "webhook.ops".into(),
            chat_id: 7,
            session_key: Some("webhook.ops:7".into()),
            principal: "main".into(),
            risk: "high".into(),
            ..Default::default()
        };
        db.record_tool_call_audit(&ToolCallAuditRecord {
            created_at: "2026-01-01T00:00:00+00:00".into(),
            sender_id: Some("alice".into()),
            tool: "bash".into(),
            outcome: "approved".into(),
            duration_ms: 12,
            ..base.clone()
        })
        .unwrap();
        db.record_tool_call_audit(&ToolCallAuditRecord {
            sender_id: Some("bob".into()),
            tool: "bash".into(),
            outcome: "denied_operator".into(),
            ..base.clone()
        })
        .unwrap();
        db.record_tool_call_audit(&ToolCallAuditRecord {
            sender_id: Some("bob".into()),
            tool: "web_search".into(),
            risk: "low".into(),
            outcome: "allowed".into(),
            ..base.clone()
        })
        .unwrap();

        let all = db
            .list_tool_call_audit(&ToolCallAuditQuery {
                limit: 50,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].tool, "web_search", "newest first");

        let bob_bash = db
            .list_tool_call_audit(&ToolCallAuditQuery {
                sender_id: Some("bob".into()),
                tool: Some("bash".into()),
                limit: 50,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(bob_bash.len(), 1);
        assert_eq!(bob_bash[0].outcome, "denied_operator");

        let early = db
            .list_tool_call_audit(&ToolCallAuditQuery {
                until: Some("2026-06-01T00:00:00+00:00".into()),
                limit: 50,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(early.len(), 1);
        assert_eq!(early[0].sender_id.as_deref(), Some("alice"));

        let counts = db
            .count_tool_call_outcomes_since("2000-01-01T00:00:00+00:00")
            .unwrap();
        assert_eq!(counts.len(), 3);

        assert_eq!(
            db.prune_tool_call_audit("2026-06-01T00:00:00+00:00")
                .unwrap(),
            1
        );
        cleanup(&dir);
    }
}
