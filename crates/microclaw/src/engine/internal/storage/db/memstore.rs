//! The memory store: where long-term memory lives.
//!
//! Memories (with provenance and recall stamps), the per-chat memory
//! documents, injection logs, compaction records, reflector bookkeeping, the
//! knowledge graph, dreams, agenda items, proactive logs and cross-channel
//! identities live in the *memory store*. Chats, messages, sessions, tasks and
//! audit stay in the local SQLite database.
//!
//! The store is the local SQLite database (`memory.backend: sqlite`, the
//! default) or a Postgres database (`memory.backend: postgres`, cargo feature
//! `memory-postgres`). Every store query goes through [`Database::memory`],
//! which hands the query code a [`MemExec`]: one transaction on whichever
//! backend is configured. Query code is written once, in the SQL both
//! backends accept: `?N` placeholders (rewritten to `$N` for Postgres),
//! `RETURNING id` instead of `last_insert_rowid()`, `COALESCE`, explicit
//! `ON CONFLICT`. `LIKE` is rewritten to `ILIKE` on Postgres so matching stays
//! case-insensitive as in SQLite. Nothing falls back silently: a Postgres
//! failure is an error, counted in [`MemoryStoreHealth`].

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;

use super::Database;
use crate::protocol::error::MicroClawError;

/// One SQL value, the common ground of SQLite and Postgres.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

macro_rules! from_int {
    ($($t:ty),*) => {$(
        impl From<$t> for SqlValue {
            fn from(v: $t) -> Self {
                SqlValue::Int(v as i64)
            }
        }
    )*};
}
from_int!(i64, i32, u32, usize, u64);

impl From<bool> for SqlValue {
    fn from(v: bool) -> Self {
        SqlValue::Int(i64::from(v))
    }
}
impl From<f64> for SqlValue {
    fn from(v: f64) -> Self {
        SqlValue::Real(v)
    }
}
impl From<&str> for SqlValue {
    fn from(v: &str) -> Self {
        SqlValue::Text(v.to_string())
    }
}
impl From<String> for SqlValue {
    fn from(v: String) -> Self {
        SqlValue::Text(v)
    }
}
impl From<&String> for SqlValue {
    fn from(v: &String) -> Self {
        SqlValue::Text(v.clone())
    }
}
impl From<Vec<u8>> for SqlValue {
    fn from(v: Vec<u8>) -> Self {
        SqlValue::Blob(v)
    }
}
impl<T: Into<SqlValue>> From<Option<T>> for SqlValue {
    fn from(v: Option<T>) -> Self {
        v.map(Into::into).unwrap_or(SqlValue::Null)
    }
}
impl From<&Option<String>> for SqlValue {
    fn from(v: &Option<String>) -> Self {
        v.clone().into()
    }
}

/// Parameter list: `sqlp![a, b, c]`.
#[macro_export]
#[doc(hidden)]
macro_rules! sqlp {
    () => { &[] as &[$crate::engine::internal::storage::db::SqlValue] };
    ($($v:expr),+ $(,)?) => {
        &[$($crate::engine::internal::storage::db::SqlValue::from($v)),+]
    };
}
pub(crate) use sqlp;

/// Conversion out of a [`SqlValue`].
pub trait FromSqlValue: Sized {
    fn from_sql_value(v: &SqlValue) -> Result<Self, String>;
}

impl FromSqlValue for i64 {
    fn from_sql_value(v: &SqlValue) -> Result<Self, String> {
        match v {
            SqlValue::Int(i) => Ok(*i),
            SqlValue::Real(f) => Ok(*f as i64),
            SqlValue::Text(t) => t.trim().parse().map_err(|_| format!("not an integer: {t}")),
            other => Err(format!("expected integer, got {other:?}")),
        }
    }
}
impl FromSqlValue for usize {
    fn from_sql_value(v: &SqlValue) -> Result<Self, String> {
        i64::from_sql_value(v).map(|i| i.max(0) as usize)
    }
}
impl FromSqlValue for f64 {
    fn from_sql_value(v: &SqlValue) -> Result<Self, String> {
        match v {
            SqlValue::Real(f) => Ok(*f),
            SqlValue::Int(i) => Ok(*i as f64),
            SqlValue::Text(t) => t.trim().parse().map_err(|_| format!("not a number: {t}")),
            other => Err(format!("expected number, got {other:?}")),
        }
    }
}
impl FromSqlValue for bool {
    fn from_sql_value(v: &SqlValue) -> Result<Self, String> {
        i64::from_sql_value(v).map(|i| i != 0)
    }
}
impl FromSqlValue for String {
    fn from_sql_value(v: &SqlValue) -> Result<Self, String> {
        match v {
            SqlValue::Text(t) => Ok(t.clone()),
            SqlValue::Int(i) => Ok(i.to_string()),
            SqlValue::Real(f) => Ok(f.to_string()),
            SqlValue::Blob(b) => String::from_utf8(b.clone()).map_err(|e| e.to_string()),
            SqlValue::Null => Err("expected text, got NULL".into()),
        }
    }
}
impl FromSqlValue for Vec<u8> {
    fn from_sql_value(v: &SqlValue) -> Result<Self, String> {
        match v {
            SqlValue::Blob(b) => Ok(b.clone()),
            SqlValue::Text(t) => Ok(t.clone().into_bytes()),
            other => Err(format!("expected blob, got {other:?}")),
        }
    }
}
impl<T: FromSqlValue> FromSqlValue for Option<T> {
    fn from_sql_value(v: &SqlValue) -> Result<Self, String> {
        match v {
            SqlValue::Null => Ok(None),
            other => T::from_sql_value(other).map(Some),
        }
    }
}

/// One result row.
#[derive(Debug, Clone, Default)]
pub struct SqlRow(pub Vec<SqlValue>);

impl SqlRow {
    pub fn get<T: FromSqlValue>(&self, idx: usize) -> Result<T, MicroClawError> {
        let v = self.0.get(idx).unwrap_or(&SqlValue::Null);
        T::from_sql_value(v)
            .map_err(|e| MicroClawError::ToolExecution(format!("memory store column {idx}: {e}")))
    }
}

/// One transaction on the memory store.
pub trait MemExec {
    /// Run a statement; returns the number of rows changed.
    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, MicroClawError>;
    /// Run a query; returns every row.
    fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlRow>, MicroClawError>;
    /// Whether this is the Postgres store (for the few statements whose
    /// spelling differs, e.g. vector search).
    fn is_postgres(&self) -> bool;

    /// First row, if any.
    fn query_opt(
        &mut self,
        sql: &str,
        params: &[SqlValue],
    ) -> Result<Option<SqlRow>, MicroClawError> {
        Ok(self.query(sql, params)?.into_iter().next())
    }

    /// First column of the first row (`None` when there is no row).
    fn query_value<T: FromSqlValue>(
        &mut self,
        sql: &str,
        params: &[SqlValue],
    ) -> Result<Option<T>, MicroClawError>
    where
        Self: Sized,
    {
        match self.query_opt(sql, params)? {
            Some(row) => row.get(0).map(Some),
            None => Ok(None),
        }
    }

    /// `INSERT … RETURNING id`: the new row id.
    fn insert_id(&mut self, sql: &str, params: &[SqlValue]) -> Result<i64, MicroClawError> {
        let row = self.query_opt(sql, params)?.ok_or_else(|| {
            MicroClawError::ToolExecution("memory store insert returned no id".into())
        })?;
        row.get(0)
    }
}

/// `query_value` for a `dyn MemExec`.
pub fn query_value<T: FromSqlValue>(
    tx: &mut dyn MemExec,
    sql: &str,
    params: &[SqlValue],
) -> Result<Option<T>, MicroClawError> {
    match tx.query_opt(sql, params)? {
        Some(row) => row.get(0).map(Some),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// SQLite

fn to_rusqlite(v: &SqlValue) -> rusqlite::types::Value {
    use rusqlite::types::Value;
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Int(i) => Value::Integer(*i),
        SqlValue::Real(f) => Value::Real(*f),
        SqlValue::Text(t) => Value::Text(t.clone()),
        SqlValue::Blob(b) => Value::Blob(b.clone()),
    }
}

fn from_rusqlite(v: rusqlite::types::ValueRef<'_>) -> SqlValue {
    use rusqlite::types::ValueRef;
    match v {
        ValueRef::Null => SqlValue::Null,
        ValueRef::Integer(i) => SqlValue::Int(i),
        ValueRef::Real(f) => SqlValue::Real(f),
        ValueRef::Text(t) => SqlValue::Text(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => SqlValue::Blob(b.to_vec()),
    }
}

/// The SQLite store: a connection inside an open transaction.
pub struct SqliteExec<'a>(pub &'a rusqlite::Connection);

impl MemExec for SqliteExec<'_> {
    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, MicroClawError> {
        let values: Vec<rusqlite::types::Value> = params.iter().map(to_rusqlite).collect();
        let mut stmt = self.0.prepare_cached(sql)?;
        Ok(stmt.execute(rusqlite::params_from_iter(values))?)
    }

    fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlRow>, MicroClawError> {
        let values: Vec<rusqlite::types::Value> = params.iter().map(to_rusqlite).collect();
        let mut stmt = self.0.prepare_cached(sql)?;
        let width = stmt.column_count();
        let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let mut cells = Vec::with_capacity(width);
            for i in 0..width {
                cells.push(from_rusqlite(row.get_ref(i)?));
            }
            out.push(SqlRow(cells));
        }
        Ok(out)
    }

    fn is_postgres(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------
// SQL dialect

/// Rewrite store SQL for Postgres: `?N` → `$N` (a bare `?` takes the next
/// number), `LIKE` → `ILIKE`; string literals and quoted names are left alone.
pub fn to_postgres_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 8);
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0;
    let mut next_bare = 1usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' || c == '"' {
            // Copy a quoted run verbatim ('' escapes stay inside).
            out.push(c);
            i += 1;
            while i < chars.len() {
                out.push(chars[i]);
                if chars[i] == c {
                    if i + 1 < chars.len() && chars[i + 1] == c {
                        out.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if c == '?' {
            let start = i + 1;
            let mut end = start;
            while end < chars.len() && chars[end].is_ascii_digit() {
                end += 1;
            }
            if end > start {
                let n: String = chars[start..end].iter().collect();
                out.push('$');
                out.push_str(&n);
                if let Ok(num) = n.parse::<usize>() {
                    next_bare = next_bare.max(num + 1);
                }
                i = end;
            } else {
                out.push('$');
                out.push_str(&next_bare.to_string());
                next_bare += 1;
                i += 1;
            }
            continue;
        }
        if (c == 'L' || c == 'l')
            && i + 4 <= chars.len()
            && chars[i..i + 4]
                .iter()
                .collect::<String>()
                .eq_ignore_ascii_case("like")
            && (i == 0 || !is_ident_char(chars[i - 1]))
            && (i + 4 == chars.len() || !is_ident_char(chars[i + 4]))
        {
            out.push_str("ILIKE");
            i += 4;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

// ---------------------------------------------------------------------------
// Health

/// How the memory store is doing (for `/memory status`, doctor, the Web
/// console and alerts).
#[derive(Debug, Clone, serde::Serialize)]
pub struct MemoryStoreHealth {
    /// `sqlite` or `postgres`.
    pub backend: &'static str,
    /// Whether the last store call succeeded.
    pub ok: bool,
    pub consecutive_failures: u64,
    pub total_failures: u64,
    pub last_error: Option<String>,
    pub last_success_ts: Option<i64>,
    pub last_failure_ts: Option<i64>,
}

#[derive(Default)]
pub(crate) struct StoreStats {
    consecutive_failures: AtomicU64,
    total_failures: AtomicU64,
    last_success_ts: AtomicI64,
    last_failure_ts: AtomicI64,
    last_error: Mutex<Option<String>>,
}

impl StoreStats {
    pub(crate) fn record<T>(&self, result: &Result<T, MicroClawError>) {
        let now = chrono::Utc::now().timestamp();
        match result {
            Ok(_) => {
                self.consecutive_failures.store(0, Ordering::SeqCst);
                self.last_success_ts.store(now, Ordering::SeqCst);
            }
            Err(e) => {
                self.consecutive_failures.fetch_add(1, Ordering::SeqCst);
                self.total_failures.fetch_add(1, Ordering::SeqCst);
                self.last_failure_ts.store(now, Ordering::SeqCst);
                *self.last_error.lock().unwrap_or_else(|p| p.into_inner()) = Some(e.to_string());
            }
        }
    }

    fn snapshot(&self, backend: &'static str) -> MemoryStoreHealth {
        let consecutive = self.consecutive_failures.load(Ordering::SeqCst);
        let nz = |v: i64| (v != 0).then_some(v);
        MemoryStoreHealth {
            backend,
            ok: consecutive == 0,
            consecutive_failures: consecutive,
            total_failures: self.total_failures.load(Ordering::SeqCst),
            last_error: self
                .last_error
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            last_success_ts: nz(self.last_success_ts.load(Ordering::SeqCst)),
            last_failure_ts: nz(self.last_failure_ts.load(Ordering::SeqCst)),
        }
    }
}

/// Error text that marks a store as unreachable (as opposed to a bad query).
pub const STORE_UNAVAILABLE: &str = "memory store unavailable";

impl Database {
    /// Run `f` in one transaction on the memory store.
    pub fn memory<T, F>(&self, f: F) -> Result<T, MicroClawError>
    where
        T: Send,
        F: FnOnce(&mut dyn MemExec) -> Result<T, MicroClawError> + Send,
    {
        #[cfg(feature = "memory-postgres")]
        if let Some(pg) = self.memory_pg.get() {
            let result = pg.run(f);
            self.store_stats.record(&result);
            return result;
        }
        let conn = self.lock_conn();
        let tx = conn.unchecked_transaction()?;
        let value = f(&mut SqliteExec(&tx))?;
        tx.commit()?;
        Ok(value)
    }

    /// `sqlite` or `postgres`.
    pub fn memory_backend_name(&self) -> &'static str {
        #[cfg(feature = "memory-postgres")]
        if self.memory_pg.get().is_some() {
            return "postgres";
        }
        "sqlite"
    }

    /// Whether the memory store is Postgres.
    pub fn memory_is_postgres(&self) -> bool {
        self.memory_backend_name() == "postgres"
    }

    pub fn memory_store_health(&self) -> MemoryStoreHealth {
        self.store_stats.snapshot(self.memory_backend_name())
    }

    /// Probe the store (a trivial query); updates the health counters.
    pub fn ping_memory_store(&self) -> Result<(), MicroClawError> {
        self.memory(|tx| tx.query("SELECT 1", &[]).map(|_| ()))
    }

    /// Point the memory store at Postgres. Creates the store tables (and the
    /// `vector` extension when it is available). Called once at startup.
    #[cfg(feature = "memory-postgres")]
    pub fn attach_memory_postgres(&self, url: &str) -> Result<(), MicroClawError> {
        let pool = pg::PgPool::new(url)?;
        // An unreachable store does not stop startup: the tables are created
        // on the first call that gets through, and failures until then are
        // counted (and alerted) like any other.
        if let Err(e) = pool.run(|_| Ok(())) {
            tracing::warn!("memory store (postgres) not reachable at startup: {e}");
            self.store_stats.record::<()>(&Err(e));
        }
        self.memory_pg
            .set(pool)
            .map_err(|_| MicroClawError::Config("memory store already attached".into()))
    }
}

// ---------------------------------------------------------------------------
// Postgres

#[cfg(feature = "memory-postgres")]
pub mod pg {
    use super::*;
    use postgres::types::{IsNull, ToSql, Type};

    const MAX_IDLE: usize = 8;

    /// Connections to the Postgres store. Each call takes one, runs on a
    /// scoped thread (the sync client drives its own runtime, which must not
    /// nest inside the caller's Tokio runtime) and gives it back.
    pub struct PgPool {
        url: String,
        idle: Mutex<Vec<postgres::Client>>,
        migrated: std::sync::atomic::AtomicBool,
    }

    impl PgPool {
        pub fn new(url: &str) -> Result<Self, MicroClawError> {
            if url.trim().is_empty() {
                return Err(MicroClawError::Config(
                    "memory.postgres.url is empty".into(),
                ));
            }
            // Parse now so a malformed URL is a config error at startup.
            url.parse::<postgres::Config>()
                .map_err(|e| MicroClawError::Config(format!("memory.postgres.url: {e}")))?;
            Ok(Self {
                url: url.to_string(),
                idle: Mutex::new(Vec::new()),
                migrated: std::sync::atomic::AtomicBool::new(false),
            })
        }

        fn connect(&self) -> Result<postgres::Client, MicroClawError> {
            let config: postgres::Config = self
                .url
                .parse()
                .map_err(|e| MicroClawError::Config(format!("memory.postgres.url: {e}")))?;
            let result = if matches!(config.get_ssl_mode(), postgres::config::SslMode::Disable) {
                config.connect(postgres::NoTls)
            } else {
                config.connect(tls_connector())
            };
            result.map_err(unavailable)
        }

        fn checkout(&self) -> Result<postgres::Client, MicroClawError> {
            loop {
                let next = self.idle.lock().unwrap_or_else(|p| p.into_inner()).pop();
                match next {
                    Some(client) if !client.is_closed() => return Ok(client),
                    Some(_) => continue,
                    None => return self.connect(),
                }
            }
        }

        fn checkin(&self, client: postgres::Client) {
            if client.is_closed() {
                return;
            }
            let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
            if idle.len() < MAX_IDLE {
                idle.push(client);
            }
        }

        pub fn run<T, F>(&self, f: F) -> Result<T, MicroClawError>
        where
            T: Send,
            F: FnOnce(&mut dyn MemExec) -> Result<T, MicroClawError> + Send,
        {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        let mut client = self.checkout()?;
                        if !self.migrated.load(Ordering::SeqCst) {
                            let mut tx = client.transaction().map_err(pg_error)?;
                            migrate(&mut PgExec { tx: &mut tx })?;
                            tx.commit().map_err(pg_error)?;
                            self.migrated.store(true, Ordering::SeqCst);
                        }
                        let result = (|| {
                            let mut tx = client.transaction().map_err(pg_error)?;
                            let value = f(&mut PgExec { tx: &mut tx })?;
                            tx.commit().map_err(pg_error)?;
                            Ok(value)
                        })();
                        self.checkin(client);
                        result
                    })
                    .join()
                    .unwrap_or_else(|_| {
                        Err(MicroClawError::ToolExecution(
                            "memory store call panicked".into(),
                        ))
                    })
            })
        }
    }

    impl Drop for PgPool {
        /// A sync client shuts its own runtime down when dropped, which
        /// panics on a thread that drives Tokio; close them elsewhere.
        fn drop(&mut self) {
            let idle = std::mem::take(self.idle.get_mut().unwrap_or_else(|p| p.into_inner()));
            if !idle.is_empty() {
                let _ = std::thread::spawn(move || drop(idle)).join();
            }
        }
    }

    fn tls_connector() -> tokio_postgres_rustls::MakeRustlsConnect {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        tokio_postgres_rustls::MakeRustlsConnect::new(config)
    }

    fn unavailable(e: postgres::Error) -> MicroClawError {
        let detail = match e.as_db_error() {
            Some(db) => db.message().to_string(),
            None => match std::error::Error::source(&e) {
                Some(source) => format!("{e}: {source}"),
                None => e.to_string(),
            },
        };
        MicroClawError::ToolExecution(format!("{STORE_UNAVAILABLE}: {detail}"))
    }

    fn pg_error(e: postgres::Error) -> MicroClawError {
        if e.code().is_none() {
            // No SQLSTATE: the connection, not the query.
            return unavailable(e);
        }
        let detail = e
            .as_db_error()
            .map(|d| d.message().to_string())
            .unwrap_or_else(|| e.to_string());
        MicroClawError::ToolExecution(format!("memory store (postgres): {detail}"))
    }

    struct PgExec<'t, 'c> {
        tx: &'t mut postgres::Transaction<'c>,
    }

    impl<'c> PgExec<'_, 'c> {
        fn tx(&mut self) -> &mut postgres::Transaction<'c> {
            self.tx
        }
    }

    impl MemExec for PgExec<'_, '_> {
        fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, MicroClawError> {
            let sql = to_postgres_sql(sql);
            let refs: Vec<&(dyn ToSql + Sync)> =
                params.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
            self.tx()
                .execute(sql.as_str(), &refs)
                .map(|n| n as usize)
                .map_err(pg_error)
        }

        fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlRow>, MicroClawError> {
            let sql = to_postgres_sql(sql);
            let refs: Vec<&(dyn ToSql + Sync)> =
                params.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
            let rows = self.tx().query(sql.as_str(), &refs).map_err(pg_error)?;
            rows.iter().map(decode_row).collect()
        }

        fn is_postgres(&self) -> bool {
            true
        }
    }

    fn decode_row(row: &postgres::Row) -> Result<SqlRow, MicroClawError> {
        let mut cells = Vec::with_capacity(row.len());
        for (i, col) in row.columns().iter().enumerate() {
            let ty = col.type_();
            let cell = match *ty {
                Type::INT8 => row.get::<_, Option<i64>>(i).map(SqlValue::Int),
                Type::INT4 => row
                    .get::<_, Option<i32>>(i)
                    .map(|v| SqlValue::Int(v.into())),
                Type::INT2 => row
                    .get::<_, Option<i16>>(i)
                    .map(|v| SqlValue::Int(v.into())),
                Type::FLOAT8 => row.get::<_, Option<f64>>(i).map(SqlValue::Real),
                Type::FLOAT4 => row
                    .get::<_, Option<f32>>(i)
                    .map(|v| SqlValue::Real(v.into())),
                Type::BOOL => row
                    .get::<_, Option<bool>>(i)
                    .map(|v| SqlValue::Int(v.into())),
                Type::BYTEA => row.get::<_, Option<Vec<u8>>>(i).map(SqlValue::Blob),
                Type::NUMERIC => row.get::<_, Option<Numeric>>(i).map(|n| {
                    if n.0.fract() == 0.0 && n.0.abs() < 9.0e15 {
                        SqlValue::Int(n.0 as i64)
                    } else {
                        SqlValue::Real(n.0)
                    }
                }),
                Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN => {
                    row.get::<_, Option<String>>(i).map(SqlValue::Text)
                }
                _ => {
                    return Err(MicroClawError::ToolExecution(format!(
                        "memory store (postgres): column '{}' has unsupported type {ty}",
                        col.name()
                    )))
                }
            };
            cells.push(cell.unwrap_or(SqlValue::Null));
        }
        Ok(SqlRow(cells))
    }

    /// NUMERIC (from `SUM` / `AVG` over integers) read as `f64`.
    struct Numeric(f64);

    impl<'a> postgres::types::FromSql<'a> for Numeric {
        fn from_sql(
            _ty: &Type,
            raw: &'a [u8],
        ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
            if raw.len() < 8 {
                return Err("short numeric".into());
            }
            let rd = |i: usize| i16::from_be_bytes([raw[i], raw[i + 1]]);
            let ndigits = rd(0) as usize;
            let weight = rd(2) as i32;
            let sign = u16::from_be_bytes([raw[4], raw[5]]);
            if sign == 0xC000 {
                return Ok(Numeric(f64::NAN));
            }
            let mut value = 0f64;
            for d in 0..ndigits {
                let at = 8 + d * 2;
                if at + 1 >= raw.len() {
                    break;
                }
                let digit = f64::from(rd(at));
                value += digit * 10000f64.powi(weight - d as i32);
            }
            if sign == 0x4000 {
                value = -value;
            }
            Ok(Numeric(value))
        }

        fn accepts(ty: &Type) -> bool {
            *ty == Type::NUMERIC
        }
    }

    impl ToSql for SqlValue {
        fn to_sql(
            &self,
            ty: &Type,
            out: &mut postgres::types::private::BytesMut,
        ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
            match self {
                SqlValue::Null => Ok(IsNull::Yes),
                SqlValue::Int(i) => match *ty {
                    Type::INT8 => i.to_sql(ty, out),
                    Type::INT4 => i32::try_from(*i)?.to_sql(ty, out),
                    Type::INT2 => i16::try_from(*i)?.to_sql(ty, out),
                    Type::FLOAT8 => (*i as f64).to_sql(ty, out),
                    Type::FLOAT4 => (*i as f32).to_sql(ty, out),
                    Type::BOOL => (*i != 0).to_sql(ty, out),
                    _ => i.to_string().to_sql(&Type::TEXT, out),
                },
                SqlValue::Real(f) => match *ty {
                    Type::FLOAT8 => f.to_sql(ty, out),
                    Type::FLOAT4 => (*f as f32).to_sql(ty, out),
                    Type::INT8 => (*f as i64).to_sql(ty, out),
                    Type::INT4 => (*f as i32).to_sql(ty, out),
                    _ => f.to_string().to_sql(&Type::TEXT, out),
                },
                SqlValue::Text(t) => match *ty {
                    Type::INT8 => t.trim().parse::<i64>()?.to_sql(ty, out),
                    Type::INT4 => t.trim().parse::<i32>()?.to_sql(ty, out),
                    Type::FLOAT8 => t.trim().parse::<f64>()?.to_sql(ty, out),
                    Type::BYTEA => t.as_bytes().to_sql(ty, out),
                    _ => t.as_str().to_sql(&Type::TEXT, out),
                },
                SqlValue::Blob(b) => b.as_slice().to_sql(&Type::BYTEA, out),
            }
        }

        fn accepts(_ty: &Type) -> bool {
            true
        }

        postgres::types::to_sql_checked!();
    }

    /// Create the store tables. Same names and columns as the SQLite store
    /// (see `schema.rs`), Postgres types; idempotent.
    pub fn migrate(tx: &mut dyn MemExec) -> Result<(), MicroClawError> {
        for stmt in PG_SCHEMA
            .split(";\n")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            tx.execute(stmt, &[])?;
        }
        // pgvector is optional: without it recall is keyword-only.
        let has_vector = query_value::<i64>(
            tx,
            "SELECT COUNT(*) FROM pg_available_extensions WHERE name = 'vector'",
            &[],
        )?
        .unwrap_or(0)
            > 0;
        if has_vector {
            // Install into `public` (on every default search_path), not into
            // whichever schema comes first for this connection. Another
            // connection may be creating it at the same moment: the savepoint
            // absorbs that error.
            tx.execute("SAVEPOINT microclaw_vector", &[])?;
            if tx
                .execute(
                    "CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public",
                    &[],
                )
                .is_err()
            {
                tx.execute("ROLLBACK TO SAVEPOINT microclaw_vector", &[])?;
            }
            tx.execute("RELEASE SAVEPOINT microclaw_vector", &[])?;
        }
        // Installed somewhere this connection cannot see: keyword-only recall.
        let has_vector = has_vector
            && query_value::<bool>(tx, "SELECT to_regtype('vector') IS NOT NULL", &[])?
                .unwrap_or(false);
        if !has_vector {
            tracing::warn!(
                "memory store: pgvector is not usable on this connection's search_path; recall is keyword-only"
            );
        }
        if has_vector {
            tx.execute(
                "CREATE TABLE IF NOT EXISTS memory_embeddings (
                    memory_id BIGINT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
                    embedding vector NOT NULL
                )",
                &[],
            )?;
        }
        Ok(())
    }

    pub(super) const PG_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS memory_store_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT INTO memory_store_meta (key, value) VALUES ('schema_version', '1')
    ON CONFLICT (key) DO NOTHING;
CREATE TABLE IF NOT EXISTS memories (
    id BIGSERIAL PRIMARY KEY,
    chat_id BIGINT,
    content TEXT NOT NULL,
    category TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    embedding_model TEXT,
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.70,
    source TEXT NOT NULL DEFAULT 'legacy',
    last_seen_at TEXT NOT NULL,
    is_archived BIGINT NOT NULL DEFAULT 0,
    archived_at TEXT,
    chat_channel TEXT,
    external_chat_id TEXT,
    expires_at TEXT,
    valid_from TEXT,
    valid_to TEXT,
    sender TEXT,
    origin_message_id TEXT,
    origin_detail TEXT,
    last_recalled_at TEXT,
    last_recall_id BIGINT,
    recall_count BIGINT NOT NULL DEFAULT 0,
    sender_name TEXT
);
CREATE INDEX IF NOT EXISTS idx_memories_chat ON memories(chat_id);
CREATE INDEX IF NOT EXISTS idx_memories_active_updated ON memories(is_archived, updated_at);
CREATE INDEX IF NOT EXISTS idx_memories_confidence ON memories(confidence);
CREATE INDEX IF NOT EXISTS idx_memories_chat_active_confidence
    ON memories(chat_id, is_archived, confidence, last_seen_at);
CREATE INDEX IF NOT EXISTS idx_memories_expires ON memories(expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_memories_chat_sender ON memories(chat_id, sender);
CREATE TABLE IF NOT EXISTS memory_supersede_edges (
    id BIGSERIAL PRIMARY KEY,
    from_memory_id BIGINT NOT NULL,
    to_memory_id BIGINT NOT NULL,
    reason TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_supersede_from ON memory_supersede_edges(from_memory_id, created_at);
CREATE INDEX IF NOT EXISTS idx_memory_supersede_to ON memory_supersede_edges(to_memory_id, created_at);
CREATE TABLE IF NOT EXISTS memory_reflector_state (
    chat_id BIGINT PRIMARY KEY,
    last_reflected_ts TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memory_reflector_runs (
    id BIGSERIAL PRIMARY KEY,
    chat_id BIGINT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    extracted_count BIGINT NOT NULL DEFAULT 0,
    inserted_count BIGINT NOT NULL DEFAULT 0,
    updated_count BIGINT NOT NULL DEFAULT 0,
    skipped_count BIGINT NOT NULL DEFAULT 0,
    dedup_method TEXT NOT NULL,
    parse_ok BIGINT NOT NULL DEFAULT 1,
    error_text TEXT
);
CREATE INDEX IF NOT EXISTS idx_memory_reflector_runs_chat_started ON memory_reflector_runs(chat_id, started_at);
CREATE TABLE IF NOT EXISTS memory_injection_logs (
    id BIGSERIAL PRIMARY KEY,
    chat_id BIGINT NOT NULL,
    created_at TEXT NOT NULL,
    retrieval_method TEXT NOT NULL,
    candidate_count BIGINT NOT NULL DEFAULT 0,
    selected_count BIGINT NOT NULL DEFAULT 0,
    omitted_count BIGINT NOT NULL DEFAULT 0,
    tokens_est BIGINT NOT NULL DEFAULT 0,
    memory_ids TEXT,
    message_id TEXT,
    sender TEXT,
    sender_name TEXT
);
CREATE INDEX IF NOT EXISTS idx_memory_injection_logs_chat_created ON memory_injection_logs(chat_id, created_at);
CREATE TABLE IF NOT EXISTS compaction_records (
    id BIGSERIAL PRIMARY KEY,
    chat_id BIGINT NOT NULL,
    channel TEXT NOT NULL,
    created_at TEXT NOT NULL,
    method TEXT NOT NULL,
    messages_summarized BIGINT NOT NULL DEFAULT 0,
    messages_kept BIGINT NOT NULL DEFAULT 0,
    tokens_before BIGINT NOT NULL DEFAULT 0,
    tokens_after BIGINT NOT NULL DEFAULT 0,
    summary TEXT NOT NULL,
    summarized_json TEXT NOT NULL DEFAULT '[]',
    reinjected_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_compaction_records_chat_created ON compaction_records(chat_id, created_at);
CREATE TABLE IF NOT EXISTS knowledge_graph (
    id BIGSERIAL PRIMARY KEY,
    subject TEXT NOT NULL,
    predicate TEXT NOT NULL,
    object TEXT NOT NULL,
    chat_id BIGINT,
    valid_from TEXT NOT NULL,
    valid_to TEXT,
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.70,
    source TEXT NOT NULL DEFAULT 'reflector',
    source_memory_id BIGINT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kg_subject ON knowledge_graph(subject);
CREATE INDEX IF NOT EXISTS idx_kg_object ON knowledge_graph(object);
CREATE INDEX IF NOT EXISTS idx_kg_predicate ON knowledge_graph(predicate);
CREATE INDEX IF NOT EXISTS idx_kg_chat ON knowledge_graph(chat_id);
CREATE INDEX IF NOT EXISTS idx_kg_valid_range ON knowledge_graph(valid_from, valid_to);
CREATE TABLE IF NOT EXISTS dream_runs (
    id BIGSERIAL PRIMARY KEY,
    chat_id BIGINT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    model TEXT,
    input_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    memories_seen BIGINT NOT NULL DEFAULT 0,
    summary TEXT,
    changes_json TEXT NOT NULL DEFAULT '[]',
    snapshot_json TEXT NOT NULL DEFAULT '[]',
    error TEXT,
    undone_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_dream_runs_chat_started ON dream_runs(chat_id, started_at);
CREATE TABLE IF NOT EXISTS agenda_items (
    id BIGSERIAL PRIMARY KEY,
    chat_id BIGINT NOT NULL,
    kind TEXT NOT NULL,
    content TEXT NOT NULL,
    sender TEXT,
    watch_pattern TEXT,
    due_at TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    origin TEXT NOT NULL,
    source_message_id TEXT,
    last_triggered_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agenda_items_chat_status ON agenda_items(chat_id, status);
CREATE TABLE IF NOT EXISTS proactive_logs (
    id BIGSERIAL PRIMARY KEY,
    chat_id BIGINT NOT NULL,
    created_at TEXT NOT NULL,
    trigger TEXT NOT NULL,
    decision TEXT NOT NULL,
    motive DOUBLE PRECISION,
    reason TEXT,
    agenda_item_id BIGINT,
    tokens BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_proactive_logs_chat_created ON proactive_logs(chat_id, created_at);
CREATE TABLE IF NOT EXISTS memory_documents (
    scope TEXT PRIMARY KEY,
    content TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS persons (
    id BIGSERIAL PRIMARY KEY,
    display_name TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS person_links (
    sender_key TEXT PRIMARY KEY,
    person_id BIGINT NOT NULL,
    linked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_person_links_person ON person_links(person_id)
"#;
}

/// One end of a memory store copy.
pub enum StoreEnd<'a> {
    /// The local SQLite store of this database.
    Sqlite(&'a Database),
    /// A Postgres store.
    #[cfg(feature = "memory-postgres")]
    Postgres(&'a pg::PgPool),
}

impl StoreEnd<'_> {
    fn run<T, F>(&self, f: F) -> Result<T, MicroClawError>
    where
        T: Send,
        F: FnOnce(&mut dyn MemExec) -> Result<T, MicroClawError> + Send,
    {
        match self {
            StoreEnd::Sqlite(db) => db.sqlite_memory(f),
            #[cfg(feature = "memory-postgres")]
            StoreEnd::Postgres(pool) => pool.run(f),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            StoreEnd::Sqlite(_) => "sqlite",
            #[cfg(feature = "memory-postgres")]
            StoreEnd::Postgres(_) => "postgres",
        }
    }
}

/// Rows per table before and after a copy.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct TableCopy {
    pub table: String,
    pub source_rows: i64,
    pub target_rows_before: i64,
    pub target_rows_after: i64,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct StoreCopyReport {
    pub from: String,
    pub to: String,
    pub dry_run: bool,
    pub tables: Vec<TableCopy>,
    /// Memories compared field by field after the copy.
    pub sampled: usize,
    /// Problems found by the check (empty = the copy is complete).
    pub mismatches: Vec<String>,
}

const COPY_PAGE: usize = 500;

/// Copy every memory store table from `from` to `to`. Rows are matched by
/// primary key, so the copy can be repeated: rows already in the target are
/// left as they are. Vectors are not copied (`embedding_model` is cleared so
/// the target re-embeds). Afterwards row counts and a sample of memories are
/// compared.
pub fn copy_memory_store(
    from: &StoreEnd<'_>,
    to: &StoreEnd<'_>,
    columns_db: &Database,
    dry_run: bool,
) -> Result<StoreCopyReport, MicroClawError> {
    let mut report = StoreCopyReport {
        from: from.name().into(),
        to: to.name().into(),
        dry_run,
        ..Default::default()
    };
    for &table in MEMORY_STORE_TABLES {
        let columns = columns_db.memory_store_columns(table)?;
        let count_sql = format!("SELECT COUNT(*) FROM {table}");
        let source_rows: i64 = from
            .run(|tx| query_value(tx, &count_sql, &[]))?
            .unwrap_or(0);
        let target_rows_before: i64 = to.run(|tx| query_value(tx, &count_sql, &[]))?.unwrap_or(0);
        let mut entry = TableCopy {
            table: table.into(),
            source_rows,
            target_rows_before,
            target_rows_after: target_rows_before,
        };
        if !dry_run && source_rows > 0 {
            let order = columns[0].clone();
            let select = format!(
                "SELECT {} FROM {table} ORDER BY {order} LIMIT {COPY_PAGE} OFFSET ?1",
                columns.join(", ")
            );
            let placeholders: Vec<String> = (1..=columns.len()).map(|i| format!("?{i}")).collect();
            let insert = format!(
                "INSERT INTO {table} ({}) VALUES ({}) ON CONFLICT DO NOTHING",
                columns.join(", "),
                placeholders.join(", ")
            );
            let embedding_col = (table == "memories")
                .then(|| columns.iter().position(|c| c == "embedding_model"))
                .flatten();
            let mut offset = 0usize;
            loop {
                let rows = from.run(|tx| tx.query(&select, sqlp![offset]))?;
                if rows.is_empty() {
                    break;
                }
                offset += rows.len();
                to.run(|tx| {
                    for mut row in rows {
                        if let Some(i) = embedding_col {
                            row.0[i] = SqlValue::Null;
                        }
                        tx.execute(&insert, &row.0)?;
                    }
                    Ok(())
                })?;
            }
            if to.name() == "postgres" && columns[0] == "id" {
                to.run(|tx| {
                    tx.query(
                        &format!(
                            "SELECT setval(pg_get_serial_sequence('{table}', 'id'), \
                             COALESCE((SELECT MAX(id) FROM {table}), 0) + 1, false)"
                        ),
                        &[],
                    )
                    .map(|_| ())
                })?;
            }
            entry.target_rows_after = to.run(|tx| query_value(tx, &count_sql, &[]))?.unwrap_or(0);
        }
        if !dry_run && entry.target_rows_after < source_rows {
            report.mismatches.push(format!(
                "{table}: {source_rows} rows in {} but {} in {}",
                from.name(),
                entry.target_rows_after,
                to.name()
            ));
        }
        report.tables.push(entry);
    }
    if !dry_run {
        let sample_sql = "SELECT id, content, category, chat_id, sender, is_archived \
                          FROM memories ORDER BY id LIMIT 50";
        let source = from.run(|tx| tx.query(sample_sql, &[]))?;
        let target = to.run(|tx| tx.query(sample_sql, &[]))?;
        let target: std::collections::HashMap<i64, &SqlRow> = target
            .iter()
            .filter_map(|r| r.get::<i64>(0).ok().map(|id| (id, r)))
            .collect();
        for row in &source {
            let id: i64 = row.get(0)?;
            match target.get(&id) {
                Some(t) if t.0[1..] == row.0[1..] => {}
                Some(_) => report
                    .mismatches
                    .push(format!("memory #{id} differs between the stores")),
                None => report
                    .mismatches
                    .push(format!("memory #{id} is missing in {}", to.name())),
            }
            report.sampled += 1;
        }
    }
    Ok(report)
}

impl Database {
    /// The local SQLite memory store, even when Postgres is attached.
    pub fn sqlite_memory<T, F>(&self, f: F) -> Result<T, MicroClawError>
    where
        F: FnOnce(&mut dyn MemExec) -> Result<T, MicroClawError>,
    {
        let conn = self.lock_conn();
        let tx = conn.unchecked_transaction()?;
        let value = f(&mut SqliteExec(&tx))?;
        tx.commit()?;
        Ok(value)
    }

    /// Column names of a memory store table (from the SQLite schema, which
    /// the Postgres schema mirrors).
    pub fn memory_store_columns(&self, table: &str) -> Result<Vec<String>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        if cols.is_empty() {
            return Err(MicroClawError::ToolExecution(format!(
                "unknown memory store table {table}"
            )));
        }
        Ok(cols)
    }
}

/// A Postgres memory store opened on its own (for `memory migrate`); the
/// tables are created on first use.
#[cfg(feature = "memory-postgres")]
pub fn open_postgres_store(url: &str) -> Result<pg::PgPool, MicroClawError> {
    let pool = pg::PgPool::new(url)?;
    pool.run(|_| Ok(()))?;
    Ok(pool)
}

/// Tables that make up the memory store, in copy order (parents first).
pub const MEMORY_STORE_TABLES: &[&str] = &[
    "memories",
    "memory_supersede_edges",
    "memory_reflector_state",
    "memory_reflector_runs",
    "memory_injection_logs",
    "compaction_records",
    "knowledge_graph",
    "dream_runs",
    "agenda_items",
    "proactive_logs",
    "memory_documents",
    "persons",
    "person_links",
];

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn placeholders_and_like_are_rewritten_outside_literals() {
        assert_eq!(
            to_postgres_sql("SELECT id FROM m WHERE a = ?1 AND b LIKE ?2 ESCAPE '\\'"),
            "SELECT id FROM m WHERE a = $1 AND b ILIKE $2 ESCAPE '\\'"
        );
        assert_eq!(to_postgres_sql("VALUES (?, ?, ?)"), "VALUES ($1, $2, $3)");
        assert_eq!(
            to_postgres_sql("SELECT '?1 like' , likely FROM t WHERE x = ?3"),
            "SELECT '?1 like' , likely FROM t WHERE x = $3"
        );
        assert_eq!(
            to_postgres_sql("a = 'it''s ?1' AND b = ?2"),
            "a = 'it''s ?1' AND b = $2"
        );
    }

    #[test]
    fn sqlite_exec_round_trips_values() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(dir.path().to_str().unwrap()).unwrap();
        let id = db
            .memory(|tx| {
                tx.insert_id(
                    "INSERT INTO memory_documents (scope, content, updated_at) VALUES (?1, ?2, ?3)
                     RETURNING rowid",
                    sqlp!["chat:1", "hello", "2026-12-02T00:00:00Z"],
                )
            })
            .unwrap();
        assert!(id > 0);
        let content: Option<String> = db
            .memory(|tx| {
                query_value(
                    tx,
                    "SELECT content FROM memory_documents WHERE scope = ?1",
                    sqlp!["chat:1"],
                )
            })
            .unwrap();
        assert_eq!(content.as_deref(), Some("hello"));
        assert_eq!(db.memory_backend_name(), "sqlite");
        assert!(db.memory_store_health().ok);
    }

    /// Attach a fresh Postgres schema from `MICROCLAW_TEST_POSTGRES_URL` to
    /// `db` (false when the variable is unset). Safe to call from async
    /// tests: the setup runs on its own thread.
    #[cfg(feature = "memory-postgres")]
    pub(crate) fn attach_test_postgres(db: &Database) -> bool {
        let Some(base) = std::env::var("MICROCLAW_TEST_POSTGRES_URL")
            .ok()
            .filter(|u| !u.trim().is_empty())
        else {
            return false;
        };
        let schema = format!("t_{}", uuid::Uuid::new_v4().simple());
        let admin_url = base.clone();
        let create = schema.clone();
        std::thread::spawn(move || {
            let mut admin =
                postgres::Client::connect(&admin_url, postgres::NoTls).expect("test postgres");
            admin
                .batch_execute(&format!("CREATE SCHEMA {create}"))
                .expect("create schema");
        })
        .join()
        .expect("schema setup");
        let sep = if base.contains('?') { '&' } else { '?' };
        let url = format!("{base}{sep}options=-csearch_path%3D{schema},public");
        db.attach_memory_postgres(&url)
            .expect("attach postgres store");
        true
    }

    #[cfg(not(feature = "memory-postgres"))]
    pub(crate) fn attach_test_postgres(_db: &Database) -> bool {
        false
    }

    /// A fresh database whose memory store is a new Postgres schema (None
    /// when `MICROCLAW_TEST_POSTGRES_URL` is unset).
    #[cfg(feature = "memory-postgres")]
    pub(crate) fn postgres_test_db() -> Option<(tempfile::TempDir, Database)> {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(dir.path().to_str().unwrap()).unwrap();
        attach_test_postgres(&db).then_some((dir, db))
    }

    #[cfg(feature = "memory-postgres")]
    #[test]
    fn copy_sqlite_to_postgres_and_back() {
        let Some((_pg_dir, pg_db)) = postgres_test_db() else {
            return;
        };
        let pool = pg_db.memory_pg.get().expect("pool");
        let src_dir = tempfile::tempdir().unwrap();
        let src = Database::new(src_dir.path().to_str().unwrap()).unwrap();
        let a = src
            .insert_memory(None, "Likes green tea", "PROFILE")
            .unwrap();
        src.insert_memory(None, "Works on MicroClaw", "KNOWLEDGE")
            .unwrap();
        src.kg_insert_triple(
            "user",
            "likes",
            "tea",
            None,
            "2026-12-02T00:00:00Z",
            0.9,
            "test",
            Some(a),
        )
        .unwrap();
        src.put_memory_document("global", "# Notes").unwrap();

        let dry = copy_memory_store(
            &StoreEnd::Sqlite(&src),
            &StoreEnd::Postgres(pool),
            &src,
            true,
        )
        .unwrap();
        assert!(dry.dry_run);
        assert_eq!(
            pg_db
                .memory(|tx| query_value::<i64>(tx, "SELECT COUNT(*) FROM memories", &[]))
                .unwrap(),
            Some(0)
        );

        let report = copy_memory_store(
            &StoreEnd::Sqlite(&src),
            &StoreEnd::Postgres(pool),
            &src,
            false,
        )
        .unwrap();
        assert!(report.mismatches.is_empty(), "{:?}", report.mismatches);
        assert_eq!(report.sampled, 2);
        let memories = report
            .tables
            .iter()
            .find(|t| t.table == "memories")
            .unwrap();
        assert_eq!((memories.source_rows, memories.target_rows_after), (2, 2));

        // Repeating the copy changes nothing.
        let again = copy_memory_store(
            &StoreEnd::Sqlite(&src),
            &StoreEnd::Postgres(pool),
            &src,
            false,
        )
        .unwrap();
        assert!(again.mismatches.is_empty());
        assert!(again
            .tables
            .iter()
            .all(|t| t.target_rows_after == t.source_rows));

        // The sequence continues after the copied ids.
        let next = pg_db
            .insert_memory(None, "New after copy", "KNOWLEDGE")
            .unwrap();
        assert!(next > a + 1);

        let back_dir = tempfile::tempdir().unwrap();
        let back = Database::new(back_dir.path().to_str().unwrap()).unwrap();
        let report = copy_memory_store(
            &StoreEnd::Postgres(pool),
            &StoreEnd::Sqlite(&back),
            &back,
            false,
        )
        .unwrap();
        assert!(report.mismatches.is_empty(), "{:?}", report.mismatches);
        let docs: Option<String> = back
            .memory(|tx| {
                query_value(
                    tx,
                    "SELECT content FROM memory_documents WHERE scope = 'global'",
                    &[],
                )
            })
            .unwrap();
        assert_eq!(docs.as_deref(), Some("# Notes"));
        let kg: Option<i64> = back
            .memory(|tx| query_value(tx, "SELECT COUNT(*) FROM knowledge_graph", &[]))
            .unwrap();
        assert_eq!(kg, Some(1));
    }

    #[cfg(feature = "memory-postgres")]
    #[test]
    fn postgres_exec_round_trips_values() {
        let Some((_dir, db)) = postgres_test_db() else {
            return;
        };
        assert_eq!(db.memory_backend_name(), "postgres");
        let id = db
            .memory(|tx| {
                tx.insert_id(
                    "INSERT INTO memories (chat_id, content, category, created_at, updated_at,
                        confidence, source, last_seen_at)
                     VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?4) RETURNING id",
                    sqlp![
                        7i64,
                        "Likes Tea",
                        "PROFILE",
                        "2026-12-02T00:00:00Z",
                        0.9,
                        "test"
                    ],
                )
            })
            .unwrap();
        assert!(id > 0);
        let (content, confidence, archived): (String, f64, bool) = db
            .memory(|tx| {
                let row = tx
                    .query_opt(
                        "SELECT content, confidence, is_archived FROM memories
                         WHERE content LIKE ?1 AND chat_id = ?2",
                        sqlp!["%tea%", 7i64],
                    )?
                    .expect("row");
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .unwrap();
        assert_eq!(content, "Likes Tea");
        assert!((confidence - 0.9).abs() < 1e-9);
        assert!(!archived);
        let total: Option<i64> = db
            .memory(|tx| query_value(tx, "SELECT SUM(recall_count) + COUNT(*) FROM memories", &[]))
            .unwrap();
        assert_eq!(total, Some(1));
        db.ping_memory_store().unwrap();
        assert!(db.memory_store_health().ok);
    }
}
