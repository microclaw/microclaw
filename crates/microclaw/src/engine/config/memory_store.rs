//! `memory:` — where long-term memory lives (the memory store).

use serde::{Deserialize, Serialize};

/// Memory store backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemoryStoreBackend {
    /// The local SQLite database (default).
    #[default]
    Sqlite,
    /// A Postgres database (`memory.postgres.url`; pgvector for semantic
    /// recall). Needs the `memory-postgres` build feature.
    Postgres,
}

impl MemoryStoreBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            MemoryStoreBackend::Sqlite => "sqlite",
            MemoryStoreBackend::Postgres => "postgres",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryPostgresConfig {
    /// Connection URL, e.g. `postgres://user:pass@host:5432/microclaw`, or
    /// `env:NAME` to read it from an environment variable (keeps the password
    /// out of the file). `sslmode=disable` connects without TLS; otherwise
    /// TLS with the public root certificates.
    #[serde(default)]
    pub url: String,
}

impl MemoryPostgresConfig {
    /// The URL with an `env:NAME` reference resolved.
    pub fn resolved_url(&self) -> Result<String, String> {
        let raw = self.url.trim();
        match raw.strip_prefix("env:") {
            Some(name) => std::env::var(name.trim()).map_err(|_| {
                format!("memory.postgres.url: environment variable {name} is not set")
            }),
            None => Ok(raw.to_string()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryStoreConfig {
    #[serde(default)]
    pub backend: MemoryStoreBackend,
    #[serde(default)]
    pub postgres: MemoryPostgresConfig,
}

impl MemoryStoreConfig {
    /// Problems with this section, for config validation.
    pub fn validate(&self) -> Result<(), String> {
        if self.backend == MemoryStoreBackend::Postgres {
            if !cfg!(feature = "memory-postgres") {
                return Err(
                    "memory.backend: postgres needs a build with the `memory-postgres` feature"
                        .into(),
                );
            }
            if self.postgres.url.trim().is_empty() {
                return Err("memory.backend is postgres but memory.postgres.url is empty".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_reference_resolves() {
        std::env::set_var("MICROCLAW_TEST_MEMSTORE_URL", "postgres://x@y/z");
        let pg = MemoryPostgresConfig {
            url: "env:MICROCLAW_TEST_MEMSTORE_URL".into(),
        };
        assert_eq!(pg.resolved_url().unwrap(), "postgres://x@y/z");
        let missing = MemoryPostgresConfig {
            url: "env:MICROCLAW_TEST_MEMSTORE_NOPE".into(),
        };
        assert!(missing.resolved_url().is_err());
    }

    #[test]
    fn postgres_needs_a_url() {
        let cfg: MemoryStoreConfig = serde_yaml::from_str("backend: postgres").unwrap();
        assert!(cfg.validate().is_err());
        assert!(MemoryStoreConfig::default().validate().is_ok());
    }
}
