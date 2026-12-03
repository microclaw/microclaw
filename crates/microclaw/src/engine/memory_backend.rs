//! Async front of the memory store (`Database::memory`, SQLite or Postgres).
//!
//! There is one store and no silent fallback: when the store fails, reads
//! fail (the turn goes on without recalled memories and the watchdog raises
//! a `memory_store` alert) and a new memory is put in the local
//! `memory_write_queue` and written once the store is back
//! ([`MemoryBackend::replay_queue`]).

use std::sync::Arc;

use tracing::{info, warn};

use crate::engine::internal::storage::db::{
    call_blocking, Database, Memory, MemoryProvenance, MemoryScope, MemoryStoreHealth,
    QueuedMemoryWrite, STORE_UNAVAILABLE,
};
use crate::protocol::error::MicroClawError;
use crate::protocol::text::floor_char_boundary;

/// Queue op for a new memory with its owner and provenance.
const OP_REMEMBER: &str = "remember";

/// Point `db`'s memory store at the configured backend (`memory.backend`).
/// Call once, right after opening the database. SQLite needs nothing.
pub fn attach_configured_store(
    db: &Database,
    config: &crate::engine::config::Config,
) -> Result<(), MicroClawError> {
    use crate::engine::config::MemoryStoreBackend;
    match config.memory.backend {
        MemoryStoreBackend::Sqlite => Ok(()),
        #[cfg(feature = "memory-postgres")]
        MemoryStoreBackend::Postgres => {
            let url = config
                .memory
                .postgres
                .resolved_url()
                .map_err(MicroClawError::Config)?;
            db.attach_memory_postgres(&url)?;
            info!("memory store: postgres");
            Ok(())
        }
        #[cfg(not(feature = "memory-postgres"))]
        MemoryStoreBackend::Postgres => Err({
            let _ = db;
            MicroClawError::Config(
                "memory.backend: postgres needs a build with the `memory-postgres` feature".into(),
            )
        }),
    }
}

/// Result of [`MemoryBackend::remember`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remembered {
    /// Written; the new memory id.
    Stored(i64),
    /// The store is unreachable; queued locally and written when it is back.
    Queued,
}

impl Remembered {
    pub fn id(self) -> Option<i64> {
        match self {
            Remembered::Stored(id) => Some(id),
            Remembered::Queued => None,
        }
    }
}

/// Whether an error means the store could not be reached (as opposed to a
/// bad query or a missing row).
pub fn is_store_unavailable(err: &MicroClawError) -> bool {
    err.to_string().contains(STORE_UNAVAILABLE)
}

/// Append a write-ahead log entry for memory operations (for auditing and poisoning detection).
/// Spawns a background task — never blocks the write path.
fn audit_memory_write(data_dir: &str, entry: serde_json::Value) {
    let data_dir = data_dir.to_string();
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        let result = tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let wal_dir = std::path::Path::new(&data_dir).join("runtime").join("wal");
            std::fs::create_dir_all(&wal_dir)?;
            let path = wal_dir.join("memory_writes.jsonl");
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            let mut line = serde_json::to_string(&entry).unwrap_or_default();
            line.push('\n');
            file.write_all(line.as_bytes())
        })
        .await;
        if let Err(e) = result {
            tracing::debug!("Memory WAL write failed (non-critical): {e}");
        }
    });
}

pub struct MemoryBackend {
    db: Arc<Database>,
    data_dir: String,
}

impl MemoryBackend {
    /// The memory store of `db`, with a write log under `data_dir`.
    pub fn new(db: Arc<Database>, data_dir: &str) -> Self {
        Self {
            db,
            data_dir: data_dir.to_string(),
        }
    }

    /// The memory store of `db`, without a write log (tests, embedded hosts).
    pub fn local_only(db: Arc<Database>) -> Self {
        Self {
            db,
            data_dir: String::new(),
        }
    }

    /// Both backends rank by local embeddings when an embedding provider is set.
    pub fn supports_local_semantic_ranking(&self) -> bool {
        true
    }

    /// `sqlite` or `postgres`.
    pub fn backend_name(&self) -> &'static str {
        self.db.memory_backend_name()
    }

    pub fn health(&self) -> MemoryStoreHealth {
        self.db.memory_store_health()
    }

    /// The reflector stops writing while the store keeps failing.
    pub fn should_pause_reflector_writes(&self) -> bool {
        self.health().consecutive_failures >= 3
    }

    /// Probe the store once at startup.
    pub async fn run_startup_health_check(&self) -> Result<(), MicroClawError> {
        call_blocking(self.db.clone(), |db| db.ping_memory_store()).await
    }

    /// Writes waiting in the local queue.
    pub async fn queued_writes(&self) -> Result<i64, MicroClawError> {
        call_blocking(self.db.clone(), |db| db.memory_write_queue_len()).await
    }

    pub async fn get_all_memories_for_chat(
        &self,
        chat_id: Option<i64>,
    ) -> Result<Vec<Memory>, MicroClawError> {
        call_blocking(self.db.clone(), move |db| {
            db.get_all_memories_for_chat(chat_id)
        })
        .await
    }

    pub async fn get_memory_by_id(&self, id: i64) -> Result<Option<Memory>, MicroClawError> {
        call_blocking(self.db.clone(), move |db| db.get_memory_by_id(id)).await
    }

    pub async fn insert_memory_with_metadata(
        &self,
        chat_id: Option<i64>,
        content: &str,
        category: &str,
        source: &str,
        confidence: f64,
    ) -> Result<i64, MicroClawError> {
        self.audit("insert", chat_id, content, category, source, confidence);
        let content = content.to_string();
        let category = category.to_string();
        let source = source.to_string();
        call_blocking(self.db.clone(), move |db| {
            db.insert_memory_with_metadata(chat_id, &content, &category, &source, confidence)
        })
        .await
    }

    /// Write a new memory with its owner and provenance. When the store is
    /// unreachable the write is queued locally (in order) and replayed later.
    #[allow(clippy::too_many_arguments)]
    pub async fn remember(
        &self,
        chat_id: Option<i64>,
        content: &str,
        category: &str,
        source: &str,
        confidence: f64,
        provenance: &MemoryProvenance,
    ) -> Result<Remembered, MicroClawError> {
        self.audit("insert", chat_id, content, category, source, confidence);
        let payload = remember_payload(chat_id, content, category, source, confidence, provenance);
        let result = call_blocking(self.db.clone(), {
            let payload = payload.clone();
            move |db| apply_remember(db, &payload)
        })
        .await;
        match result {
            Ok(id) => Ok(Remembered::Stored(id)),
            Err(e) if is_store_unavailable(&e) => {
                warn!("memory store unavailable, queueing the write: {e}");
                let text = payload.to_string();
                call_blocking(self.db.clone(), move |db| {
                    db.enqueue_memory_write(OP_REMEMBER, &text)
                })
                .await?;
                Ok(Remembered::Queued)
            }
            Err(e) => Err(e),
        }
    }

    /// Write queued memories in order while the store accepts them. Returns
    /// how many were written; stops at the first failure.
    pub async fn replay_queue(&self) -> Result<usize, MicroClawError> {
        call_blocking(self.db.clone(), |db| {
            let mut written = 0usize;
            loop {
                let batch = db.pending_memory_writes(50)?;
                if batch.is_empty() {
                    break;
                }
                for QueuedMemoryWrite {
                    id,
                    op,
                    payload_json,
                } in batch
                {
                    let result = match op.as_str() {
                        OP_REMEMBER => serde_json::from_str::<serde_json::Value>(&payload_json)
                            .map_err(MicroClawError::from)
                            .and_then(|payload| apply_remember(db, &payload).map(|_| ())),
                        other => Err(MicroClawError::ToolExecution(format!(
                            "unknown queued memory write '{other}'"
                        ))),
                    };
                    match result {
                        Ok(()) => {
                            db.complete_memory_write(id)?;
                            written += 1;
                        }
                        Err(e) if is_store_unavailable(&e) => {
                            db.fail_memory_write(id, &e.to_string())?;
                            return Ok(written);
                        }
                        Err(e) => {
                            // A write the store refuses (not an outage) would
                            // block the queue forever: keep it, marked, and
                            // move on.
                            warn!("queued memory write #{id} refused: {e}");
                            db.park_memory_write(id, &e.to_string())?;
                        }
                    }
                }
            }
            if written > 0 {
                info!("memory store: wrote {written} queued memories");
            }
            Ok(written)
        })
        .await
    }

    pub async fn update_memory_with_metadata(
        &self,
        id: i64,
        content: &str,
        category: &str,
        confidence: f64,
        source: &str,
    ) -> Result<bool, MicroClawError> {
        let content = content.to_string();
        let category = category.to_string();
        let source = source.to_string();
        call_blocking(self.db.clone(), move |db| {
            db.update_memory_with_metadata(id, &content, &category, confidence, &source)
        })
        .await
    }

    pub async fn update_memory_content(
        &self,
        id: i64,
        content: &str,
        category: &str,
    ) -> Result<bool, MicroClawError> {
        self.update_memory_with_metadata(id, content, category, 0.8, "tool")
            .await
    }

    pub async fn archive_memory(&self, id: i64) -> Result<bool, MicroClawError> {
        call_blocking(self.db.clone(), move |db| db.archive_memory(id)).await
    }

    pub async fn supersede_memory(
        &self,
        from_memory_id: i64,
        new_content: &str,
        category: &str,
        source: &str,
        confidence: f64,
        reason: Option<&str>,
    ) -> Result<i64, MicroClawError> {
        let new_content = new_content.to_string();
        let category = category.to_string();
        let source = source.to_string();
        let reason = reason.map(str::to_string);
        call_blocking(self.db.clone(), move |db| {
            db.supersede_memory(
                from_memory_id,
                &new_content,
                &category,
                &source,
                confidence,
                reason.as_deref(),
            )
        })
        .await
    }

    pub async fn touch_memory_last_seen(
        &self,
        id: i64,
        confidence_floor: Option<f64>,
    ) -> Result<bool, MicroClawError> {
        call_blocking(self.db.clone(), move |db| {
            db.touch_memory_last_seen(id, confidence_floor)
        })
        .await
    }

    /// Context memories visible in `scope` (sender scoping in shared chats).
    pub async fn get_memories_for_context_scoped(
        &self,
        chat_id: i64,
        limit: usize,
        scope: &MemoryScope,
    ) -> Result<Vec<Memory>, MicroClawError> {
        let scope = scope.clone();
        call_blocking(self.db.clone(), move |db| {
            db.get_memories_for_context_scoped(chat_id, limit, &scope)
        })
        .await
    }

    /// Keyword search restricted to `scope`.
    pub async fn search_memories_scoped(
        &self,
        chat_id: i64,
        query: &str,
        limit: usize,
        include_archived: bool,
        broad_recall: bool,
        scope: &MemoryScope,
    ) -> Result<Vec<Memory>, MicroClawError> {
        let query = query.to_string();
        let scope = scope.clone();
        call_blocking(self.db.clone(), move |db| {
            db.search_memories_scoped(
                chat_id,
                &query,
                limit,
                include_archived,
                broad_recall,
                &scope,
            )
        })
        .await
    }

    /// Record owner and provenance of a memory.
    pub async fn annotate_memory(
        &self,
        id: i64,
        provenance: &MemoryProvenance,
        set_sender: bool,
    ) -> Result<bool, MicroClawError> {
        let prov = provenance.clone();
        let result = call_blocking(self.db.clone(), move |db| {
            db.annotate_memory(id, &prov, set_sender)
        })
        .await;
        // A new row is inserted chat-wide and then given its owner here. If
        // that fails, a member's private memory would be recalled for every
        // member of a shared chat, so fail closed: archive the row.
        let owned = provenance
            .sender
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if let (Err(e), true, true) = (&result, set_sender, owned) {
            tracing::warn!("could not record the owner of memory #{id} ({e}); archiving it");
            let _ = self.archive_memory(id).await;
        }
        result
    }

    fn audit(
        &self,
        op: &str,
        chat_id: Option<i64>,
        content: &str,
        category: &str,
        source: &str,
        confidence: f64,
    ) {
        if self.data_dir.is_empty() {
            return;
        }
        audit_memory_write(
            &self.data_dir,
            serde_json::json!({
                "op": op,
                "chat_id": chat_id,
                "category": category,
                "source": source,
                "confidence": confidence,
                "content_len": content.len(),
                "content_preview": &content[..floor_char_boundary(content, 100)],
                "ts": chrono::Utc::now().to_rfc3339(),
            }),
        );
    }
}

fn remember_payload(
    chat_id: Option<i64>,
    content: &str,
    category: &str,
    source: &str,
    confidence: f64,
    provenance: &MemoryProvenance,
) -> serde_json::Value {
    serde_json::json!({
        "chat_id": chat_id,
        "content": content,
        "category": category,
        "source": source,
        "confidence": confidence,
        "sender": provenance.sender,
        "sender_name": provenance.sender_name,
        "origin_message_id": provenance.origin_message_id,
        "origin_detail": provenance.origin_detail,
        "queued_at": chrono::Utc::now().to_rfc3339(),
    })
}

/// Insert one new memory and give it its owner; a memory whose owner could
/// not be recorded is archived (never recalled chat-wide by mistake).
fn apply_remember(db: &Database, payload: &serde_json::Value) -> Result<i64, MicroClawError> {
    let text = |key: &str| {
        payload
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };
    let chat_id = payload.get("chat_id").and_then(|v| v.as_i64());
    let content = text("content").unwrap_or_default();
    let category = text("category").unwrap_or_else(|| "KNOWLEDGE".into());
    let source = text("source").unwrap_or_else(|| "tool".into());
    let confidence = payload
        .get("confidence")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.8);
    let provenance = MemoryProvenance {
        sender: text("sender"),
        sender_name: text("sender_name"),
        origin_message_id: text("origin_message_id"),
        origin_detail: text("origin_detail"),
    };
    let id = db.insert_memory_with_metadata(chat_id, &content, &category, &source, confidence)?;
    if let Err(e) = db.annotate_memory(id, &provenance, true) {
        if provenance
            .sender
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            let _ = db.archive_memory(id);
        }
        return Err(e);
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backend() -> (tempfile::TempDir, Arc<Database>, MemoryBackend) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::new(dir.path().to_str().unwrap()).unwrap());
        let backend = MemoryBackend::local_only(db.clone());
        (dir, db, backend)
    }

    fn provenance(sender: &str) -> MemoryProvenance {
        MemoryProvenance {
            sender: Some(sender.into()),
            sender_name: Some("Ann".into()),
            origin_message_id: Some("m1".into()),
            origin_detail: Some("test".into()),
        }
    }

    #[tokio::test]
    async fn remember_stores_with_owner() {
        let (_dir, db, backend) = backend();
        let id = backend
            .remember(
                Some(5),
                "likes tea",
                "PROFILE",
                "tool",
                0.9,
                &provenance("telegram:1"),
            )
            .await
            .unwrap()
            .id()
            .unwrap();
        let m = db.get_memory_by_id(id).unwrap().unwrap();
        assert_eq!(m.sender.as_deref(), Some("telegram:1"));
        assert_eq!(m.origin_detail.as_deref(), Some("test"));
        assert_eq!(backend.backend_name(), "sqlite");
        assert!(!backend.should_pause_reflector_writes());
    }

    #[tokio::test]
    async fn queued_writes_replay_in_order_with_owner() {
        let (_dir, db, backend) = backend();
        for content in ["first", "second"] {
            let payload = remember_payload(
                Some(5),
                content,
                "KNOWLEDGE",
                "tool",
                0.8,
                &provenance("slack:U1"),
            );
            db.enqueue_memory_write(OP_REMEMBER, &payload.to_string())
                .unwrap();
        }
        db.enqueue_memory_write("bogus", "{}").unwrap();
        assert_eq!(backend.queued_writes().await.unwrap(), 3);
        assert_eq!(backend.replay_queue().await.unwrap(), 2);
        // The refused write is parked, not retried forever.
        assert_eq!(backend.queued_writes().await.unwrap(), 0);
        let all = db.get_all_memories_for_chat(Some(5)).unwrap();
        let mut contents: Vec<(i64, String, Option<String>)> = all
            .into_iter()
            .map(|m| (m.id, m.content, m.sender))
            .collect();
        contents.sort();
        assert_eq!(contents[0].1, "first");
        assert_eq!(contents[1].1, "second");
        assert!(contents.iter().all(|c| c.2.as_deref() == Some("slack:U1")));
    }

    #[cfg(feature = "memory-postgres")]
    #[tokio::test]
    async fn unreachable_postgres_queues_the_write_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::new(dir.path().to_str().unwrap()).unwrap());
        // Nothing listens on port 1: the store is attached but unreachable.
        db.attach_memory_postgres("postgres://microclaw@127.0.0.1:1/none?connect_timeout=1")
            .unwrap();
        let backend = MemoryBackend::local_only(db.clone());
        assert_eq!(backend.backend_name(), "postgres");
        let outcome = backend
            .remember(
                Some(5),
                "likes tea",
                "PROFILE",
                "tool",
                0.9,
                &provenance("telegram:1"),
            )
            .await
            .unwrap();
        assert_eq!(outcome, Remembered::Queued);
        assert_eq!(backend.queued_writes().await.unwrap(), 1);
        // Reads fail loudly (no silent fallback to SQLite).
        assert!(backend.get_all_memories_for_chat(Some(5)).await.is_err());
        assert!(!backend.health().ok);
        // Replay stops at the outage and keeps the write.
        assert_eq!(backend.replay_queue().await.unwrap(), 0);
        assert_eq!(backend.queued_writes().await.unwrap(), 1);
        assert!(backend.should_pause_reflector_writes());
    }
}
