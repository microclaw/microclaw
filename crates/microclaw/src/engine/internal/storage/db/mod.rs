use rusqlite::OptionalExtension;
use rusqlite::{params, Connection, Transaction};
use std::path::Path;
#[cfg(feature = "sqlite-vec")]
use std::sync::Once;
use std::sync::{Mutex, MutexGuard};

use crate::protocol::error::MicroClawError;

pub struct Database {
    conn: Mutex<Connection>,
    /// The Postgres memory store, when `memory.backend: postgres`.
    #[cfg(feature = "memory-postgres")]
    memory_pg: std::sync::OnceLock<memstore::pg::PgPool>,
    store_stats: memstore::StoreStats,
}

#[cfg(feature = "sqlite-vec")]
static SQLITE_VEC_AUTOEXT_INIT: Once = Once::new();

#[cfg(feature = "sqlite-vec")]
type SqliteAutoExtensionFn = unsafe extern "C" fn(
    *mut rusqlite::ffi::sqlite3,
    *mut *mut std::ffi::c_char,
    *const rusqlite::ffi::sqlite3_api_routines,
) -> std::ffi::c_int;

pub async fn call_blocking<T, F>(db: std::sync::Arc<Database>, f: F) -> Result<T, MicroClawError>
where
    T: Send + 'static,
    F: FnOnce(&Database) -> Result<T, MicroClawError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || f(db.as_ref()))
        .await
        .map_err(|e| MicroClawError::ToolExecution(format!("DB task join error: {e}")))?
}

impl Database {
    pub(crate) fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        match self.conn.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn new(data_dir: &str) -> Result<Self, MicroClawError> {
        let db_path = Path::new(data_dir).join("microclaw.db");
        std::fs::create_dir_all(data_dir)?;

        #[cfg(feature = "sqlite-vec")]
        SQLITE_VEC_AUTOEXT_INIT.call_once(|| unsafe {
            let init_fn_ptr = sqlite_vec::sqlite3_vec_init as *const ();
            let init_fn: SqliteAutoExtensionFn = std::mem::transmute(init_fn_ptr);
            rusqlite::ffi::sqlite3_auto_extension(Some(init_fn));
        });

        let conn = Connection::open(db_path)?;
        // Refuse before touching anything: a data directory older than the
        // migration baseline, or written by a newer release, must not be
        // half-migrated or silently relabelled.
        check_openable(schema_state_of(&conn)?)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS chats (
                chat_id INTEGER PRIMARY KEY,
                chat_title TEXT,
                chat_type TEXT NOT NULL DEFAULT 'private',
                last_message_time TEXT NOT NULL,
                channel TEXT,
                external_chat_id TEXT
            );

            CREATE TABLE IF NOT EXISTS messages (
                id TEXT NOT NULL,
                chat_id INTEGER NOT NULL,
                sender_name TEXT NOT NULL,
                content TEXT NOT NULL,
                is_from_bot INTEGER NOT NULL DEFAULT 0,
                timestamp TEXT NOT NULL,
                PRIMARY KEY (id, chat_id)
            );

            CREATE INDEX IF NOT EXISTS idx_messages_chat_timestamp
                ON messages(chat_id, timestamp);

            CREATE TABLE IF NOT EXISTS scheduled_tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id INTEGER NOT NULL,
                prompt TEXT NOT NULL,
                schedule_type TEXT NOT NULL DEFAULT 'cron',
                schedule_value TEXT NOT NULL,
                timezone TEXT NOT NULL DEFAULT '',
                next_run TEXT NOT NULL,
                last_run TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                exit_criteria TEXT,
                run_count INTEGER NOT NULL DEFAULT 0,
                max_runs INTEGER,
                not_after TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_scheduled_tasks_status_next
                ON scheduled_tasks(status, next_run);

            CREATE TABLE IF NOT EXISTS task_run_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL,
                chat_id INTEGER NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                success INTEGER NOT NULL DEFAULT 1,
                result_summary TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_task_run_logs_task_id
                ON task_run_logs(task_id);

            CREATE TABLE IF NOT EXISTS scheduled_task_dlq (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL,
                chat_id INTEGER NOT NULL,
                failed_at TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                error_summary TEXT,
                replayed_at TEXT,
                replay_note TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_scheduled_task_dlq_task_failed
                ON scheduled_task_dlq(task_id, failed_at DESC);
            CREATE INDEX IF NOT EXISTS idx_scheduled_task_dlq_chat_failed
                ON scheduled_task_dlq(chat_id, failed_at DESC);

            CREATE TABLE IF NOT EXISTS sessions (
                chat_id INTEGER PRIMARY KEY,
                messages_json TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                label TEXT,
                thinking_level TEXT,
                verbose_level TEXT,
                reasoning_level TEXT,
                skill_envs_json TEXT,
                parent_session_key TEXT,
                fork_point INTEGER
            );

            CREATE TABLE IF NOT EXISTS llm_usage_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id INTEGER NOT NULL,
                caller_channel TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                input_tokens INTEGER NOT NULL,
                output_tokens INTEGER NOT NULL,
                total_tokens INTEGER NOT NULL,
                request_kind TEXT NOT NULL DEFAULT 'agent_loop',
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_llm_usage_chat_created
                ON llm_usage_logs(chat_id, created_at);

            CREATE INDEX IF NOT EXISTS idx_llm_usage_created
                ON llm_usage_logs(created_at);

            CREATE TABLE IF NOT EXISTS memories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id INTEGER,
                content TEXT NOT NULL,
                category TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                embedding_model TEXT,
                confidence REAL NOT NULL DEFAULT 0.70,
                source TEXT NOT NULL DEFAULT 'legacy',
                last_seen_at TEXT NOT NULL,
                is_archived INTEGER NOT NULL DEFAULT 0,
                archived_at TEXT,
                chat_channel TEXT,
                external_chat_id TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_memories_chat ON memories(chat_id);

            CREATE TABLE IF NOT EXISTS memory_reflector_state (
                chat_id INTEGER PRIMARY KEY,
                last_reflected_ts TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS memory_reflector_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id INTEGER NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                extracted_count INTEGER NOT NULL DEFAULT 0,
                inserted_count INTEGER NOT NULL DEFAULT 0,
                updated_count INTEGER NOT NULL DEFAULT 0,
                skipped_count INTEGER NOT NULL DEFAULT 0,
                dedup_method TEXT NOT NULL,
                parse_ok INTEGER NOT NULL DEFAULT 1,
                error_text TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_memory_reflector_runs_chat_started
                ON memory_reflector_runs(chat_id, started_at);

            CREATE TABLE IF NOT EXISTS memory_injection_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                retrieval_method TEXT NOT NULL,
                candidate_count INTEGER NOT NULL DEFAULT 0,
                selected_count INTEGER NOT NULL DEFAULT 0,
                omitted_count INTEGER NOT NULL DEFAULT 0,
                tokens_est INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_memory_injection_logs_chat_created
                ON memory_injection_logs(chat_id, created_at);

            CREATE TABLE IF NOT EXISTS auth_passwords (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auth_sessions (
                session_id TEXT PRIMARY KEY,
                label TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                revoked_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires ON auth_sessions(expires_at);

            CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                prefix TEXT NOT NULL,
                created_at TEXT NOT NULL,
                revoked_at TEXT,
                last_used_at TEXT,
                expires_at TEXT,
                rotated_from_key_id INTEGER
            );
            CREATE TABLE IF NOT EXISTS api_key_scopes (
                api_key_id INTEGER NOT NULL,
                scope TEXT NOT NULL,
                PRIMARY KEY (api_key_id, scope)
            );
            CREATE INDEX IF NOT EXISTS idx_api_key_scopes_scope ON api_key_scopes(scope);

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                status TEXT NOT NULL,
                detail TEXT,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_logs_kind_created
                ON audit_logs(kind, created_at DESC);

            CREATE TABLE IF NOT EXISTS metrics_history (
                timestamp_ms INTEGER PRIMARY KEY,
                llm_completions INTEGER NOT NULL DEFAULT 0,
                llm_input_tokens INTEGER NOT NULL DEFAULT 0,
                llm_output_tokens INTEGER NOT NULL DEFAULT 0,
                http_requests INTEGER NOT NULL DEFAULT 0,
                tool_executions INTEGER NOT NULL DEFAULT 0,
                mcp_calls INTEGER NOT NULL DEFAULT 0,
                mcp_rate_limited_rejections INTEGER NOT NULL DEFAULT 0,
                mcp_bulkhead_rejections INTEGER NOT NULL DEFAULT 0,
                mcp_circuit_open_rejections INTEGER NOT NULL DEFAULT 0,
                active_sessions INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_metrics_history_ts ON metrics_history(timestamp_ms);
            ",
        )?;

        ensure_chat_identity_schema(&conn)?;
        ensure_memory_schema(&conn)?;
        ensure_sessions_schema(&conn)?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_memories_active_updated ON memories(is_archived, updated_at)",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_memories_confidence ON memories(confidence)",
            [],
        )?;
        // Composite index for archive_excess_memories: covers capacity enforcement queries
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_memories_chat_active_confidence ON memories(chat_id, is_archived, confidence, last_seen_at)",
            [],
        )?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS db_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
            [],
        )?;
        apply_schema_migrations(&conn)?;

        Ok(Database {
            conn: Mutex::new(conn),
            #[cfg(feature = "memory-postgres")]
            memory_pg: std::sync::OnceLock::new(),
            store_stats: memstore::StoreStats::default(),
        })
    }
}

/// What a database file contains, read without changing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaState {
    /// No MicroClaw tables: a new database.
    Fresh,
    /// MicroClaw tables at this schema version (0 = predates versioning).
    Version(i64),
}

/// Why this binary will not open a database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaRefusal {
    /// Older than the migration baseline.
    BelowBaseline { found: i64 },
    /// Written by a newer release.
    Newer { found: i64 },
}

/// Schema version this binary writes.
pub const fn schema_version_current() -> i64 {
    SCHEMA_VERSION_CURRENT
}

/// Oldest schema version this binary upgrades from, and the release that
/// wrote it.
pub const fn schema_baseline() -> (i64, &'static str) {
    (SCHEMA_VERSION_BASELINE, SCHEMA_BASELINE_RELEASE)
}

/// `(version, what it changes)` for every migration after the baseline.
pub fn schema_migration_notes() -> &'static [(i64, &'static str)] {
    MIGRATION_NOTES
}

fn schema_state_of(conn: &Connection) -> Result<SchemaState, MicroClawError> {
    let tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type='table' AND name IN ('chats', 'messages', 'db_meta')",
        [],
        |row| row.get(0),
    )?;
    if tables == 0 {
        return Ok(SchemaState::Fresh);
    }
    let has_meta: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='db_meta'",
        [],
        |row| row.get(0),
    )?;
    if has_meta == 0 {
        return Ok(SchemaState::Version(0));
    }
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM db_meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    Ok(SchemaState::Version(
        raw.and_then(|s| s.parse::<i64>().ok()).unwrap_or(0),
    ))
}

/// Whether this binary can open a database in `state`.
pub fn schema_refusal(state: SchemaState) -> Option<SchemaRefusal> {
    match state {
        SchemaState::Fresh => None,
        SchemaState::Version(found) if found < SCHEMA_VERSION_BASELINE => {
            Some(SchemaRefusal::BelowBaseline { found })
        }
        SchemaState::Version(found) if found > SCHEMA_VERSION_CURRENT => {
            Some(SchemaRefusal::Newer { found })
        }
        SchemaState::Version(_) => None,
    }
}

fn check_openable(state: SchemaState) -> Result<(), MicroClawError> {
    match schema_refusal(state) {
        None => Ok(()),
        Some(SchemaRefusal::BelowBaseline { found }) => Err(MicroClawError::Config(format!(
            "this data directory has database schema v{found}, older than the v{SCHEMA_VERSION_BASELINE} \
             that MicroClaw {SCHEMA_BASELINE_RELEASE} wrote. Upgrades to this version start from \
             {SCHEMA_BASELINE_RELEASE}: install MicroClaw {SCHEMA_BASELINE_RELEASE}, start it once so it \
             migrates the data, then upgrade again. Nothing was changed. \
             See https://microclaw.org/docs/upgrade-1.0#below-baseline"
        ))),
        Some(SchemaRefusal::Newer { found }) => Err(MicroClawError::Config(format!(
            "this data directory has database schema v{found}, newer than the v{SCHEMA_VERSION_CURRENT} \
             this binary understands. It was written by a newer MicroClaw; install that version, \
             or restore a backup with `microclaw upgrade --rollback`. Nothing was changed."
        ))),
    }
}

impl Database {
    /// Read the schema state of `<data_dir>/microclaw.db` without creating,
    /// migrating or locking it for writes. `None` when the file is absent.
    pub fn peek_schema_state(data_dir: &str) -> Result<Option<SchemaState>, MicroClawError> {
        Self::peek_schema_state_of_file(&Path::new(data_dir).join("microclaw.db"))
    }

    /// [`Self::peek_schema_state`] for an explicit database file.
    pub fn peek_schema_state_of_file(path: &Path) -> Result<Option<SchemaState>, MicroClawError> {
        if !path.exists() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )?;
        Ok(Some(schema_state_of(&conn)?))
    }

    /// Write a consistent copy of `<data_dir>/microclaw.db` to `dest` with
    /// `VACUUM INTO`: safe on a live WAL database, and the copy is a single
    /// file with no `-wal`/`-shm` companions.
    pub fn backup_database_file(data_dir: &str, dest: &Path) -> Result<(), MicroClawError> {
        let src = Path::new(data_dir).join("microclaw.db");
        let conn = Connection::open(&src)?;
        conn.execute("VACUUM INTO ?1", params![dest.to_string_lossy()])?;
        Ok(())
    }

    /// Record which release last opened this database (`db_meta.app_version`).
    pub fn record_app_version(&self, version: &str) -> Result<(), MicroClawError> {
        self.lock_conn().execute(
            "INSERT INTO db_meta(key, value) VALUES('app_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![version],
        )?;
        Ok(())
    }

    /// Release that last opened a database file, if it recorded one.
    pub fn peek_app_version_of_file(path: &Path) -> Option<String> {
        let conn =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
        conn.query_row(
            "SELECT value FROM db_meta WHERE key = 'app_version'",
            [],
            |row| row.get(0),
        )
        .ok()
    }
}

pub mod agent_workspaces;
pub mod alerts;
pub mod audit;
pub mod auth;
pub mod chats;
pub mod inner_life;
pub mod learning;
pub mod memory;
pub mod memory_documents;
pub mod memory_queue;
pub mod memory_records;
pub mod memstore;
pub mod meta;
pub mod outbox;
pub mod pairing;
pub mod persons;
pub mod schema;
pub mod sessions;
pub mod subagents;
pub mod tasks;
#[cfg(test)]
pub(crate) mod test_support;
pub mod tool_cache;
pub mod turns;
pub mod usage;

pub use self::agent_workspaces::*;
pub use self::alerts::*;
pub use self::audit::*;
pub use self::auth::*;
pub use self::chats::*;
pub use self::inner_life::*;
pub use self::learning::*;
pub use self::memory::*;
pub use self::memory_queue::*;
pub use self::memory_records::*;
pub use self::memstore::*;
pub use self::meta::*;
pub use self::outbox::*;
pub use self::pairing::*;
pub(crate) use self::schema::*;
pub use self::sessions::*;
pub use self::subagents::*;
pub use self::tasks::*;
pub use self::tool_cache::*;
pub use self::turns::*;
pub use self::usage::*;
