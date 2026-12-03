//! The local queue of memory writes the store did not take (store outage),
//! replayed in order by `MemoryBackend::replay_queue`. Always in the local
//! SQLite database, whatever the memory store is.

use super::*;

/// One queued write.
#[derive(Debug, Clone)]
pub struct QueuedMemoryWrite {
    pub id: i64,
    pub op: String,
    pub payload_json: String,
}

impl Database {
    pub fn enqueue_memory_write(
        &self,
        op: &str,
        payload_json: &str,
    ) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO memory_write_queue (op, payload_json, created_at) VALUES (?1, ?2, ?3)",
            params![op, payload_json, chrono::Utc::now().to_rfc3339()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Pending writes, oldest first.
    pub fn pending_memory_writes(
        &self,
        limit: usize,
    ) -> Result<Vec<QueuedMemoryWrite>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, op, payload_json FROM memory_write_queue
             WHERE status = 'pending' ORDER BY id ASC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(QueuedMemoryWrite {
                id: row.get(0)?,
                op: row.get(1)?,
                payload_json: row.get(2)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn complete_memory_write(&self, id: i64) -> Result<(), MicroClawError> {
        self.lock_conn()
            .execute("DELETE FROM memory_write_queue WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// The store was unreachable: count the attempt, keep it pending.
    pub fn fail_memory_write(&self, id: i64, error: &str) -> Result<(), MicroClawError> {
        self.lock_conn().execute(
            "UPDATE memory_write_queue SET attempts = attempts + 1, last_error = ?2 WHERE id = ?1",
            params![id, error],
        )?;
        Ok(())
    }

    /// The store refused the write itself: keep it for inspection, stop
    /// replaying it.
    pub fn park_memory_write(&self, id: i64, error: &str) -> Result<(), MicroClawError> {
        self.lock_conn().execute(
            "UPDATE memory_write_queue
             SET status = 'refused', attempts = attempts + 1, last_error = ?2 WHERE id = ?1",
            params![id, error],
        )?;
        Ok(())
    }

    /// Pending writes.
    pub fn memory_write_queue_len(&self) -> Result<i64, MicroClawError> {
        Ok(self.lock_conn().query_row(
            "SELECT COUNT(*) FROM memory_write_queue WHERE status = 'pending'",
            [],
            |row| row.get(0),
        )?)
    }
}
