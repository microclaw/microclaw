//! Watchdog alerts (schema v49): one row per alert kind and chat, counted
//! while the same alert repeats inside the quiet window.

use super::*;

/// One stored alert.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AlertRecord {
    pub id: i64,
    pub kind: String,
    pub chat_id: i64,
    pub run_id: Option<String>,
    pub detail: String,
    pub count: i64,
    pub first_at: String,
    pub last_at: String,
    pub notified_at: Option<String>,
}

/// What `record_alert` decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertDecision {
    pub id: i64,
    /// Times this alert fired inside the current window, this one included.
    pub count: i64,
    /// Whether to tell someone now. False while the same kind already
    /// notified this chat inside the quiet window.
    pub notify: bool,
}

fn alert_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AlertRecord> {
    Ok(AlertRecord {
        id: row.get(0)?,
        kind: row.get(1)?,
        chat_id: row.get(2)?,
        run_id: row.get(3)?,
        detail: row.get(4)?,
        count: row.get(5)?,
        first_at: row.get(6)?,
        last_at: row.get(7)?,
        notified_at: row.get(8)?,
    })
}

impl Database {
    /// Record an alert at `now`. An alert of the same kind for the same chat
    /// whose last occurrence is after `quiet_since` is counted on that row
    /// and not notified again; otherwise a new row starts and is notified.
    pub fn record_alert(
        &self,
        kind: &str,
        chat_id: i64,
        run_id: Option<&str>,
        detail: &str,
        now: &str,
        quiet_since: &str,
    ) -> Result<AlertDecision, MicroClawError> {
        let conn = self.lock_conn();
        let existing: Option<(i64, i64)> = conn
            .query_row(
                "SELECT id, count FROM alerts
                  WHERE kind = ?1 AND chat_id = ?2 AND last_at >= ?3
                  ORDER BY last_at DESC LIMIT 1",
                params![kind, chat_id, quiet_since],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((id, count)) = existing {
            conn.execute(
                "UPDATE alerts SET count = count + 1, last_at = ?2, detail = ?3,
                        run_id = COALESCE(?4, run_id)
                  WHERE id = ?1",
                params![id, now, detail, run_id],
            )?;
            return Ok(AlertDecision {
                id,
                count: count + 1,
                notify: false,
            });
        }
        conn.execute(
            "INSERT INTO alerts(kind, chat_id, run_id, detail, count, first_at, last_at, notified_at)
             VALUES(?1, ?2, ?3, ?4, 1, ?5, ?5, ?5)",
            params![kind, chat_id, run_id, detail, now],
        )?;
        Ok(AlertDecision {
            id: conn.last_insert_rowid(),
            count: 1,
            notify: true,
        })
    }

    /// Most recent alerts first, optionally for one chat.
    pub fn list_alerts(
        &self,
        chat_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<AlertRecord>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, kind, chat_id, run_id, detail, count, first_at, last_at, notified_at
               FROM alerts WHERE (?1 IS NULL OR chat_id = ?1)
              ORDER BY last_at DESC, id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![chat_id, limit as i64], alert_from_row)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Delete alerts last seen before `before`. Returns how many went.
    pub fn prune_alerts(&self, before: &str) -> Result<usize, MicroClawError> {
        let conn = self.lock_conn();
        Ok(conn.execute("DELETE FROM alerts WHERE last_at < ?1", params![before])?)
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{cleanup, test_db};

    #[test]
    fn repeats_inside_the_window_are_counted_not_notified() {
        let (db, dir) = test_db();
        let first = db
            .record_alert(
                "burn_rate",
                7,
                None,
                "a",
                "2026-12-02T10:00:00Z",
                "2026-12-02T09:00:00Z",
            )
            .unwrap();
        assert!(first.notify);
        let second = db
            .record_alert(
                "burn_rate",
                7,
                Some("r1"),
                "b",
                "2026-12-02T10:30:00Z",
                "2026-12-02T09:30:00Z",
            )
            .unwrap();
        assert!(!second.notify);
        assert_eq!(second.count, 2);
        assert_eq!(second.id, first.id);
        // Another chat and another kind are separate alerts.
        assert!(
            db.record_alert(
                "burn_rate",
                8,
                None,
                "c",
                "2026-12-02T10:31:00Z",
                "2026-12-02T09:31:00Z"
            )
            .unwrap()
            .notify
        );
        assert!(
            db.record_alert(
                "stalled",
                7,
                None,
                "d",
                "2026-12-02T10:32:00Z",
                "2026-12-02T09:32:00Z"
            )
            .unwrap()
            .notify
        );
        // After the window the same alert notifies again.
        let later = db
            .record_alert(
                "burn_rate",
                7,
                None,
                "e",
                "2026-12-02T12:00:00Z",
                "2026-12-02T11:00:00Z",
            )
            .unwrap();
        assert!(later.notify);
        assert_ne!(later.id, first.id);

        let all = db.list_alerts(None, 10).unwrap();
        assert_eq!(all.len(), 4);
        assert_eq!(all[0].detail, "e");
        let seven = db.list_alerts(Some(7), 10).unwrap();
        assert_eq!(seven.len(), 3);
        assert_eq!(seven.iter().find(|a| a.id == first.id).unwrap().count, 2);
        assert_eq!(db.prune_alerts("2026-12-02T11:00:00Z").unwrap(), 3);
        cleanup(&dir);
    }
}
