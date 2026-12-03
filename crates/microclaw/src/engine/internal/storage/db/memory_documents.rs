//! Memory documents (the global, per-bot and per-chat AGENTS.md and the
//! per-chat USER.md) in the memory store, keyed by scope.

use super::*;

impl Database {
    pub fn get_memory_document(&self, scope: &str) -> Result<Option<String>, MicroClawError> {
        self.memory(|tx| {
            query_value(
                tx,
                "SELECT content FROM memory_documents WHERE scope = ?1",
                sqlp![scope],
            )
        })
    }

    pub fn put_memory_document(&self, scope: &str, content: &str) -> Result<(), MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        self.memory(|tx| {
            tx.execute(
                "INSERT INTO memory_documents (scope, content, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT (scope) DO UPDATE SET content = excluded.content,
                    updated_at = excluded.updated_at",
                sqlp![scope, content, now],
            )
            .map(|_| ())
        })
    }

    pub fn delete_memory_document(&self, scope: &str) -> Result<bool, MicroClawError> {
        self.memory(|tx| {
            Ok(tx.execute(
                "DELETE FROM memory_documents WHERE scope = ?1",
                sqlp![scope],
            )? > 0)
        })
    }

    /// `(scope, updated_at)` of every document whose scope starts with `prefix`.
    pub fn list_memory_documents(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, String)>, MicroClawError> {
        let pattern = format!("{}%", prefix.replace('%', "\\%").replace('_', "\\_"));
        self.memory(|tx| {
            tx.query(
                "SELECT scope, updated_at FROM memory_documents
                 WHERE scope LIKE ?1 ESCAPE '\\' ORDER BY scope",
                sqlp![pattern],
            )?
            .iter()
            .map(|row| Ok((row.get(0)?, row.get(1)?)))
            .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(db: &Database) {
        assert!(db.get_memory_document("chat:web:1").unwrap().is_none());
        db.put_memory_document("chat:web:1", "a").unwrap();
        db.put_memory_document("chat:web:1", "b").unwrap();
        db.put_memory_document("chat:web:2", "c").unwrap();
        db.put_memory_document("global", "g").unwrap();
        assert_eq!(
            db.get_memory_document("chat:web:1").unwrap().as_deref(),
            Some("b")
        );
        let listed = db.list_memory_documents("chat:web:").unwrap();
        assert_eq!(listed.len(), 2);
        assert!(db.delete_memory_document("chat:web:1").unwrap());
        assert!(!db.delete_memory_document("chat:web:1").unwrap());
    }

    #[test]
    fn documents_round_trip_on_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(dir.path().to_str().unwrap()).unwrap();
        round_trip(&db);
    }

    #[cfg(feature = "memory-postgres")]
    #[test]
    fn documents_round_trip_on_postgres() {
        if let Some((_dir, db)) = super::super::memstore::tests::postgres_test_db() {
            round_trip(&db);
        }
    }
}
