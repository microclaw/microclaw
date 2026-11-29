//! Upgrade safety: preview, automatic backup, data migration and rollback.
//!
//! 1.0 has no deprecation release, so the tooling carries the migration:
//!
//! - [`dry_run`] reads the user's config and data directory and lists what
//!   this version changes for them, without touching anything. Every finding
//!   has an id that is also a heading in `site/docs/upgrade-1.0.md`.
//! - [`create_backup`] snapshots the database (`VACUUM INTO`, safe on a live
//!   WAL database) and the config file into
//!   `<data_dir>/backups/<timestamp>-<from>-to-<to>/` before any schema
//!   migration or config rewrite, and keeps the newest N.
//! - [`migrate`] applies the mechanical config fixes and the schema
//!   migrations after taking a backup.
//! - [`rollback`] restores a backup after checking that this binary can open
//!   its schema, and names the install command for the version it came from.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{
    config_file_version, config_key_issues, Config, ConfigKeyIssue, ConfigKeyIssueKind,
};
use crate::db::{
    schema_baseline, schema_migration_notes, schema_refusal, schema_version_current, Database,
    SchemaRefusal, SchemaState,
};

/// Version of the running binary.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// The upgrade guide; finding ids are anchors in it.
pub const UPGRADE_DOC_URL: &str = "https://microclaw.org/docs/upgrade-1.0";
/// Channels whose adapters were removed in 1.0.
pub const REMOVED_CHANNELS: &[&str] = &[
    "dingtalk", "qq", "whatsapp", "signal", "nostr", "email", "imessage",
];
/// Every finding id [`dry_run`] can print. Each one is a heading anchor in
/// `site/docs/upgrade-1.0.md` (checked by a test).
pub const FINDING_IDS: &[&str] = &[
    "below-baseline",
    "newer-data",
    "database-migration",
    "config-keys",
    "unknown-config-keys",
    "config-version",
    "removed-channels",
    "no-config",
    "default-password",
    "api-clients",
    "scheduled-tasks",
];
const DB_FILE: &str = "microclaw.db";
const MANIFEST_FILE: &str = "manifest.json";

/// How much a finding matters for the exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// For your information; nothing to do.
    Info,
    /// Something has to change (by `--migrate` or by hand).
    Action,
    /// This data directory cannot be upgraded by this version.
    Blocker,
}

/// One thing the upgrade changes for this installation.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Stable id; also the anchor of the matching heading in the guide.
    pub id: &'static str,
    pub severity: Severity,
    pub title: String,
    pub details: Vec<String>,
    pub fix: String,
    /// Whether `microclaw upgrade --migrate` takes care of it.
    pub automatic: bool,
}

impl Finding {
    pub fn doc_url(&self) -> String {
        format!("{UPGRADE_DOC_URL}#{}", self.id)
    }
}

/// Result of [`dry_run`].
#[derive(Debug, Clone, Serialize)]
pub struct DryRunReport {
    pub app_version: &'static str,
    pub config_path: Option<String>,
    pub data_dir: Option<String>,
    /// Schema version found in the data directory (`None`: no database yet).
    pub schema_from: Option<i64>,
    pub schema_to: i64,
    pub findings: Vec<Finding>,
}

impl DryRunReport {
    /// 0 = nothing to do, 1 = action needed, 2 = cannot upgrade.
    pub fn exit_code(&self) -> i32 {
        if self
            .findings
            .iter()
            .any(|f| f.severity == Severity::Blocker)
        {
            2
        } else if self.findings.iter().any(|f| f.severity == Severity::Action) {
            1
        } else {
            0
        }
    }

    /// Human-readable report.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "MicroClaw {} upgrade check (dry run: nothing is changed)\n",
            self.app_version
        ));
        out.push_str(&format!(
            "  config:   {}\n",
            self.config_path.as_deref().unwrap_or("(none found)")
        ));
        out.push_str(&format!(
            "  data dir: {}\n",
            self.data_dir.as_deref().unwrap_or("(unknown)")
        ));
        out.push_str(&format!(
            "  database: {}\n",
            match self.schema_from {
                None => format!("none yet (will be created at schema v{})", self.schema_to),
                Some(from) if from == self.schema_to => format!("schema v{from} (current)"),
                Some(from) => format!("schema v{from} -> v{}", self.schema_to),
            }
        ));
        for (label, severity) in [
            ("CANNOT UPGRADE", Severity::Blocker),
            ("ACTION NEEDED", Severity::Action),
            ("FOR YOUR INFORMATION", Severity::Info),
        ] {
            let group: Vec<&Finding> = self
                .findings
                .iter()
                .filter(|f| f.severity == severity)
                .collect();
            if group.is_empty() {
                continue;
            }
            out.push_str(&format!("\n{label}\n"));
            for finding in group {
                out.push_str(&format!("\n  [{}] {}\n", finding.id, finding.title));
                for line in &finding.details {
                    out.push_str(&format!("      - {line}\n"));
                }
                out.push_str(&format!(
                    "      fix:  {}{}\n",
                    finding.fix,
                    if finding.automatic {
                        " (done by `microclaw upgrade --migrate`)"
                    } else {
                        ""
                    }
                ));
                out.push_str(&format!("      docs: {}\n", finding.doc_url()));
            }
        }
        out.push('\n');
        out.push_str(match self.exit_code() {
            0 => "Result: nothing to do.\n",
            1 => {
                "Result: action needed. Run `microclaw upgrade --migrate` for the automatic part \
                  (a backup is taken first); fix the rest by hand, then run the check again.\n"
            }
            _ => "Result: this data directory cannot be upgraded by this version.\n",
        });
        out
    }
}

/// Where an installation keeps its files, resolved without validating keys.
struct Installation {
    config_path: Option<PathBuf>,
    raw: Option<serde_yaml::Value>,
    config_text: Option<String>,
    data_root: Option<PathBuf>,
    runtime_dir: Option<String>,
    web_host: String,
    backup_keep: usize,
}

fn resolve_installation() -> Result<Installation, String> {
    let config_path = Config::resolve_config_path().map_err(|e| e.to_string())?;
    let mut installation = Installation {
        config_path: config_path.clone(),
        raw: None,
        config_text: None,
        data_root: None,
        runtime_dir: None,
        web_host: "127.0.0.1".to_string(),
        backup_keep: 3,
    };
    let Some(path) = config_path else {
        return Ok(installation);
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    let raw: serde_yaml::Value = serde_yaml::from_str(&text)
        .map_err(|e| format!("{} is not valid YAML: {e}", path.display()))?;
    // Deserialize without the key checks: an upgrade preview has to work on
    // exactly the configs the normal load refuses.
    let mut config: Config = serde_yaml::from_str(&text)
        .map_err(|e| format!("{} could not be read: {e}", path.display()))?;
    let mut normalized = config.clone();
    if normalized.post_deserialize().is_ok() {
        config = normalized;
    }
    installation.data_root = Some(config.data_root_dir());
    installation.runtime_dir = Some(config.runtime_data_dir());
    installation.web_host = config.web_host.clone();
    installation.backup_keep = config.upgrade_backup_keep;
    installation.raw = Some(raw);
    installation.config_text = Some(text);
    Ok(installation)
}

fn schema_state(installation: &Installation) -> Result<Option<SchemaState>, String> {
    match &installation.runtime_dir {
        Some(dir) => Database::peek_schema_state(dir).map_err(|e| e.to_string()),
        None => Ok(None),
    }
}

/// Install command for a specific release, per platform.
pub fn install_command_for(version: &str) -> String {
    let version = version.trim_start_matches('v');
    if cfg!(windows) {
        format!(
            "$env:MICROCLAW_VERSION='{version}'; iwr https://microclaw.org/install.ps1 -UseBasicParsing | iex"
        )
    } else {
        format!("curl -fsSL https://microclaw.org/install.sh | MICROCLAW_VERSION={version} bash")
    }
}

fn key_issue_line(issue: &ConfigKeyIssue) -> String {
    issue.message()
}

fn findings_for(installation: &Installation, state: Option<SchemaState>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let (baseline, baseline_release) = schema_baseline();
    let current = schema_version_current();
    let schema_from = match state {
        Some(SchemaState::Version(v)) => Some(v),
        _ => None,
    };

    // --- data directory ---------------------------------------------------
    match state.and_then(schema_refusal) {
        Some(SchemaRefusal::BelowBaseline { found }) => findings.push(Finding {
            id: "below-baseline",
            severity: Severity::Blocker,
            title: format!(
                "Data directory is older than MicroClaw {baseline_release} (schema v{found}, baseline v{baseline})"
            ),
            details: vec![format!(
                "Upgrades to {APP_VERSION} start from {baseline_release}. Older migration code is not part of this version."
            )],
            fix: format!(
                "install {baseline_release} and start it once, then upgrade again: {}",
                install_command_for(baseline_release)
            ),
            automatic: false,
        }),
        Some(SchemaRefusal::Newer { found }) => findings.push(Finding {
            id: "newer-data",
            severity: Severity::Blocker,
            title: format!(
                "Data directory was written by a newer MicroClaw (schema v{found}; this binary reads up to v{current})"
            ),
            details: Vec::new(),
            fix: "install the newer version again, or restore a backup with `microclaw upgrade --rollback`"
                .to_string(),
            automatic: false,
        }),
        None => {
            if let Some(from) = schema_from.filter(|from| *from < current) {
                let details = schema_migration_notes()
                    .iter()
                    .filter(|(version, _)| *version > from)
                    .map(|(version, note)| format!("v{version}: {note}"))
                    .collect();
                findings.push(Finding {
                    id: "database-migration",
                    severity: Severity::Action,
                    title: format!("Database schema v{from} -> v{current}"),
                    details,
                    fix: "nothing by hand: the migration runs at the first start of this version, after an automatic backup into <data_dir>/backups/"
                        .to_string(),
                    automatic: true,
                });
            }
        }
    }

    // --- config -----------------------------------------------------------
    if let Some(raw) = &installation.raw {
        let issues = config_key_issues(raw);
        let (unknown, changed): (Vec<_>, Vec<_>) = issues
            .iter()
            .partition(|issue| issue.kind == ConfigKeyIssueKind::Unknown);
        let changed: Vec<&ConfigKeyIssue> = changed
            .into_iter()
            .filter(|issue| issue.kind != ConfigKeyIssueKind::UnsupportedVersion)
            .collect();
        if !changed.is_empty() {
            findings.push(Finding {
                id: "config-keys",
                severity: Severity::Action,
                title: format!(
                    "{} config key(s) removed or renamed in this version",
                    changed.len()
                ),
                details: changed.iter().map(|issue| key_issue_line(issue)).collect(),
                fix: "apply the change shown for each key".to_string(),
                automatic: changed.iter().all(|issue| issue.auto_fixable),
            });
        }
        if !unknown.is_empty() {
            findings.push(Finding {
                id: "unknown-config-keys",
                severity: Severity::Action,
                title: format!(
                    "{} unknown config key(s): they were silently ignored before and are an error now",
                    unknown.len()
                ),
                details: unknown.iter().map(|issue| key_issue_line(issue)).collect(),
                fix: "correct the key name or delete the line".to_string(),
                automatic: false,
            });
        }
        match config_file_version(raw) {
            Ok(None) => findings.push(Finding {
                id: "config-version",
                severity: Severity::Action,
                title: "Config has no `version` (0.31-style file)".to_string(),
                details: vec![
                    "The file still loads; `version: 1` marks it as checked against this version."
                        .to_string(),
                ],
                fix: "add `version: 1` at the top of the config".to_string(),
                automatic: true,
            }),
            Ok(Some(_)) => {}
            Err(issue) => findings.push(Finding {
                id: "config-version",
                severity: Severity::Blocker,
                title: "Config `version` is not supported".to_string(),
                details: vec![issue.fix.clone()],
                fix: "use the config that belongs to this version".to_string(),
                automatic: false,
            }),
        }
        let removed_channels: Vec<String> = raw
            .get("channels")
            .and_then(serde_yaml::Value::as_mapping)
            .map(|channels| {
                channels
                    .keys()
                    .filter_map(|k| k.as_str())
                    .filter(|name| REMOVED_CHANNELS.contains(name))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if !removed_channels.is_empty() {
            findings.push(Finding {
                id: "removed-channels",
                severity: Severity::Action,
                title: format!(
                    "{} configured channel(s) no longer exist: {}",
                    removed_channels.len(),
                    removed_channels.join(", ")
                ),
                details: removed_channels
                    .iter()
                    .map(|name| {
                        if name == "imessage" {
                            format!("channels.{name}: removed, no replacement")
                        } else {
                            format!(
                                "channels.{name}: the bridge adapter is removed; move it to the generic `webhook` channel"
                            )
                        }
                    })
                    .collect(),
                fix: "remove the section, or re-create it as a `channels.webhook` entry".to_string(),
                automatic: false,
            });
        }
    } else {
        findings.push(Finding {
            id: "no-config",
            severity: Severity::Info,
            title: "No config file found".to_string(),
            details: vec![
                "Looked at MICROCLAW_CONFIG and ./microclaw.config.yaml (or .yml).".to_string(),
            ],
            fix: "run `microclaw setup`, or pass `--config <path>`".to_string(),
            automatic: false,
        });
    }

    // --- operator password --------------------------------------------------
    let stored_hash = installation
        .runtime_dir
        .as_deref()
        .filter(|_| matches!(state, Some(SchemaState::Version(_))))
        .and_then(|dir| peek_password_hash(Path::new(dir)));
    let default_password = match (&stored_hash, state) {
        (Some(hash), _) => crate::web::is_default_password_hash(hash),
        // A database without a stored password gets the default at first start.
        (None, Some(SchemaState::Version(_))) => true,
        _ => false,
    };
    let env_password = std::env::var(crate::web::WEB_PASSWORD_ENV_VAR)
        .map(|v| v.trim().len() >= 8)
        .unwrap_or(false);
    if default_password && !env_password {
        let loopback = crate::web::bind_host_is_loopback(&installation.web_host);
        findings.push(Finding {
            id: "default-password",
            severity: if loopback {
                Severity::Info
            } else {
                Severity::Action
            },
            title: if loopback {
                "The Web console still uses the default password (works from this machine only)"
                    .to_string()
            } else {
                format!(
                    "The Web console still uses the default password and web_host is {} (not loopback)",
                    installation.web_host
                )
            },
            details: vec![
                "From this version on the default password is accepted only from a loopback address and never through a reverse proxy; other logins are refused."
                    .to_string(),
            ],
            fix: format!(
                "set a password: `microclaw web password <new>`, or `microclaw setup`, or {}=<new> in the environment",
                crate::web::WEB_PASSWORD_ENV_VAR
            ),
            automatic: false,
        });
    }

    // --- things no tool can see ---------------------------------------------
    let coming_from_pre_1 = schema_from.is_some_and(|from| from < current)
        || installation
            .raw
            .as_ref()
            .is_some_and(|raw| matches!(config_file_version(raw), Ok(None)));
    if coming_from_pre_1 {
        findings.push(Finding {
            id: "api-clients",
            severity: Severity::Info,
            title: "HTTP API clients must switch to /api/v1".to_string(),
            details: vec![
                "Unversioned paths (/api/send, /api/chat, /api/send_stream, /hooks/agent, /hooks/wake, …) answer 410 Gone with a pointer to /api/v1."
                    .to_string(),
                "Scripts, webhooks (for example CI hooks posting to /hooks/agent) and A2A peers need the new paths."
                    .to_string(),
            ],
            fix: "update callers using the route map in the guide".to_string(),
            automatic: false,
        });
        findings.push(Finding {
            id: "scheduled-tasks",
            severity: Severity::Info,
            title: "Scheduled tasks report failures and record a state for every run".to_string(),
            details: vec![
                "A failed run posts a short notice in the task's chat (first failure, then at most once an hour, then a recovery notice)."
                    .to_string(),
                "Runs are listed with status and delivery_status at /api/v1/tasks/:id/runs.".to_string(),
            ],
            fix: "nothing; optionally set `task_failure_fallback_chat_id`".to_string(),
            automatic: false,
        });
    }
    findings
}

fn peek_password_hash(runtime_dir: &Path) -> Option<String> {
    let conn = rusqlite::Connection::open_with_flags(
        runtime_dir.join(DB_FILE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .ok()?;
    conn.query_row(
        "SELECT password_hash FROM auth_passwords WHERE id = 1",
        [],
        |row| row.get(0),
    )
    .ok()
}

/// Inspect the current config and data directory and report what upgrading
/// to this version involves. Reads only.
pub fn dry_run() -> Result<DryRunReport, String> {
    let installation = resolve_installation()?;
    let state = schema_state(&installation)?;
    Ok(DryRunReport {
        app_version: APP_VERSION,
        config_path: installation
            .config_path
            .as_ref()
            .map(|p| p.display().to_string()),
        data_dir: installation
            .data_root
            .as_ref()
            .map(|p| p.display().to_string()),
        schema_from: match state {
            Some(SchemaState::Version(v)) => Some(v),
            _ => None,
        },
        schema_to: schema_version_current(),
        findings: findings_for(&installation, state),
    })
}

// --- backups ----------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupFile {
    /// File name inside the backup directory.
    pub name: String,
    /// Where it came from and is restored to.
    pub original_path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupManifest {
    pub created_at: String,
    /// Release that wrote the data (`0.31.0`, or `schema-vN` when unknown).
    pub app_from: String,
    pub app_to: String,
    pub schema_from: i64,
    pub schema_to: i64,
    pub reason: String,
    pub files: Vec<BackupFile>,
}

/// A backup on disk.
#[derive(Debug, Clone)]
pub struct Backup {
    pub dir: PathBuf,
    pub manifest: BackupManifest,
}

impl Backup {
    pub fn name(&self) -> String {
        self.dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default()
    }
}

fn sha256_file(path: &Path) -> std::io::Result<(String, u64)> {
    let bytes = std::fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    Ok((
        digest.iter().map(|b| format!("{b:02x}")).collect(),
        bytes.len() as u64,
    ))
}

fn backups_root(data_root: &Path) -> PathBuf {
    data_root.join("backups")
}

/// Release that wrote a database at `schema`, as far as it can be known.
fn release_of(db_file: &Path, schema: i64) -> String {
    let (baseline, baseline_release) = schema_baseline();
    Database::peek_app_version_of_file(db_file).unwrap_or_else(|| {
        if schema == baseline {
            baseline_release.to_string()
        } else {
            format!("schema-v{schema}")
        }
    })
}

/// Snapshot the database and the config file before they are changed.
/// Returns `None` when there is nothing to back up (no database, no config).
pub fn create_backup(
    data_root: &Path,
    runtime_dir: &str,
    config_path: Option<&Path>,
    keep: usize,
    reason: &str,
) -> Result<Option<Backup>, String> {
    let db_file = Path::new(runtime_dir).join(DB_FILE);
    let state = Database::peek_schema_state(runtime_dir).map_err(|e| e.to_string())?;
    let schema_from = match state {
        Some(SchemaState::Version(v)) => Some(v),
        _ => None,
    };
    let config_path = config_path.filter(|p| p.is_file());
    if schema_from.is_none() && config_path.is_none() {
        return Ok(None);
    }
    let schema_from_n = schema_from.unwrap_or(0);
    let app_from = match schema_from {
        Some(schema) => release_of(&db_file, schema),
        None => "none".to_string(),
    };
    let now = chrono::Utc::now();
    let root = backups_root(data_root);
    let mut dir = root.join(format!(
        "{}-{}-to-{}",
        now.format("%Y%m%dT%H%M%SZ"),
        app_from,
        APP_VERSION
    ));
    let mut suffix = 1;
    while dir.exists() {
        suffix += 1;
        dir = root.join(format!(
            "{}-{}-to-{}-{suffix}",
            now.format("%Y%m%dT%H%M%SZ"),
            app_from,
            APP_VERSION
        ));
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let mut files = Vec::new();
    let result: Result<(), String> = (|| {
        if schema_from.is_some() {
            let dest = dir.join(DB_FILE);
            Database::backup_database_file(runtime_dir, &dest)
                .map_err(|e| format!("database backup failed: {e}"))?;
            let (sha256, bytes) = sha256_file(&dest).map_err(|e| e.to_string())?;
            files.push(BackupFile {
                name: DB_FILE.to_string(),
                original_path: db_file.display().to_string(),
                sha256,
                bytes,
            });
        }
        if let Some(config_path) = config_path {
            let name = "config.yaml".to_string();
            let dest = dir.join(&name);
            std::fs::copy(config_path, &dest).map_err(|e| format!("config backup failed: {e}"))?;
            let (sha256, bytes) = sha256_file(&dest).map_err(|e| e.to_string())?;
            let original =
                std::fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());
            files.push(BackupFile {
                name,
                original_path: original.display().to_string(),
                sha256,
                bytes,
            });
        }
        Ok(())
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }
    let manifest = BackupManifest {
        created_at: now.to_rfc3339(),
        app_from,
        app_to: APP_VERSION.to_string(),
        schema_from: schema_from_n,
        schema_to: schema_version_current(),
        reason: reason.to_string(),
        files,
    };
    let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(MANIFEST_FILE), text).map_err(|e| e.to_string())?;
    prune_backups(data_root, keep);
    Ok(Some(Backup { dir, manifest }))
}

/// Backups under `<data_root>/backups`, oldest first.
pub fn list_backups(data_root: &Path) -> Vec<Backup> {
    let mut backups: Vec<Backup> = std::fs::read_dir(backups_root(data_root))
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| {
                    let dir = entry.path();
                    let text = std::fs::read_to_string(dir.join(MANIFEST_FILE)).ok()?;
                    let manifest = serde_json::from_str(&text).ok()?;
                    Some(Backup { dir, manifest })
                })
                .collect()
        })
        .unwrap_or_default();
    backups.sort_by(|a, b| {
        a.manifest
            .created_at
            .cmp(&b.manifest.created_at)
            .then(a.dir.cmp(&b.dir))
    });
    backups
}

fn prune_backups(data_root: &Path, keep: usize) {
    let backups = list_backups(data_root);
    let keep = keep.max(1);
    if backups.len() <= keep {
        return;
    }
    for old in &backups[..backups.len() - keep] {
        if let Err(e) = std::fs::remove_dir_all(&old.dir) {
            tracing::warn!("could not remove old backup {}: {e}", old.dir.display());
        }
    }
}

/// Take the automatic pre-migration backup if the database is about to be
/// migrated by this binary. Called before the database is opened at startup.
/// Refusals (below baseline, newer) are left to `Database::new`, which
/// reports them without touching the file.
pub fn backup_before_startup_migration(config: &Config) -> Result<Option<Backup>, String> {
    let runtime_dir = config.runtime_data_dir();
    let state = Database::peek_schema_state(&runtime_dir).map_err(|e| e.to_string())?;
    let Some(SchemaState::Version(version)) = state else {
        return Ok(None);
    };
    if version >= schema_version_current()
        || schema_refusal(SchemaState::Version(version)).is_some()
    {
        return Ok(None);
    }
    let config_path = Config::resolve_config_path().ok().flatten();
    create_backup(
        &config.data_root_dir(),
        &runtime_dir,
        config_path.as_deref(),
        config.upgrade_backup_keep,
        &format!(
            "automatic backup before schema migration v{version} -> v{}",
            schema_version_current()
        ),
    )
}

// --- config rewrite -----------------------------------------------------------

/// What [`migrate_config_text`] did to a config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigRewrite {
    pub text: String,
    pub changes: Vec<String>,
}

/// Dotted key path of every block-mapping line (`None` for other lines).
fn line_paths(text: &str) -> Vec<Option<String>> {
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
            out.push(None);
            continue;
        }
        let indent = line.len() - trimmed.len();
        let Some((raw_key, _)) = trimmed.split_once(':') else {
            out.push(None);
            continue;
        };
        let key = raw_key.trim().trim_matches(|c| c == '"' || c == '\'');
        if key.is_empty() || key.contains(' ') {
            out.push(None);
            continue;
        }
        while stack.last().is_some_and(|(depth, _)| *depth >= indent) {
            stack.pop();
        }
        stack.push((indent, key.to_string()));
        out.push(Some(
            stack
                .iter()
                .map(|(_, k)| k.as_str())
                .collect::<Vec<_>>()
                .join("."),
        ));
    }
    out
}

/// Apply the mechanical, behaviour-preserving config fixes: comment out the
/// keys 0.31 already ignored, rewrite a channel `model` that names a provider
/// preset (0.31 did that in memory), and add `version: 1`. The result is
/// re-parsed and must be free of auto-fixable issues, otherwise the config is
/// left for a manual edit.
pub fn migrate_config_text(text: &str) -> Result<ConfigRewrite, String> {
    let raw: serde_yaml::Value =
        serde_yaml::from_str(text).map_err(|e| format!("config is not valid YAML: {e}"))?;
    let issues = config_key_issues(&raw);
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let paths = line_paths(text);
    let mut changes = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    for (line, path) in text.lines().zip(paths.iter()) {
        let issue = path.as_deref().and_then(|path| {
            issues
                .iter()
                .find(|issue| issue.auto_fixable && issue.path == path)
        });
        let Some(issue) = issue else {
            lines.push(line.to_string());
            continue;
        };
        let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
        let body = line.trim_start();
        if issue.path.ends_with(".model") {
            // `model: alias` -> `provider_preset: alias`
            let value = body.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
            let (value, comment) = match value.split_once(" #") {
                Some((value, comment)) => (value.trim(), format!("  #{comment}")),
                None => (value, String::new()),
            };
            let alias = value
                .trim_matches(|c| c == '"' || c == '\'')
                .to_ascii_lowercase();
            lines.push(format!("{indent}provider_preset: {alias}{comment}"));
            changes.push(format!(
                "{}: rewritten to `provider_preset: {alias}`",
                issue.path
            ));
        } else {
            lines.push(format!(
                "{indent}# {body}  # removed in 1.0 (was ignored by 0.31)"
            ));
            changes.push(format!(
                "{}: commented out (0.31 ignored it; nothing changes)",
                issue.path
            ));
        }
    }
    if matches!(config_file_version(&raw), Ok(None)) {
        // After the leading comment block, before the first key.
        let at = lines
            .iter()
            .position(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            .unwrap_or(lines.len());
        lines.insert(at, "version: 1".to_string());
        changes.push("version: 1 added".to_string());
    }
    let mut rewritten = lines.join(newline);
    if text.ends_with('\n') {
        rewritten.push_str(newline);
    }
    let reparsed: serde_yaml::Value = serde_yaml::from_str(&rewritten)
        .map_err(|e| format!("the rewritten config would not parse ({e}); edit it by hand"))?;
    let left: Vec<String> = config_key_issues(&reparsed)
        .into_iter()
        .filter(|issue| issue.auto_fixable)
        .map(|issue| issue.path)
        .collect();
    if !left.is_empty() {
        return Err(format!(
            "could not rewrite these keys automatically, edit them by hand: {}",
            left.join(", ")
        ));
    }
    Ok(ConfigRewrite {
        text: rewritten,
        changes,
    })
}

/// Result of [`migrate`].
#[derive(Debug, Clone)]
pub struct MigrateOutcome {
    pub backup: Option<Backup>,
    pub config_changes: Vec<String>,
    pub schema_from: Option<i64>,
    pub schema_to: i64,
    /// What is still open afterwards.
    pub remaining: DryRunReport,
}

/// Back up, then apply the config rewrite and the schema migrations.
pub fn migrate() -> Result<MigrateOutcome, String> {
    let installation = resolve_installation()?;
    let state = schema_state(&installation)?;
    if let Some(refusal) = state.and_then(schema_refusal) {
        return Err(match refusal {
            SchemaRefusal::BelowBaseline { found } => format!(
                "cannot upgrade: the data directory has schema v{found}, older than MicroClaw {}. Install it first: {}",
                schema_baseline().1,
                install_command_for(schema_baseline().1)
            ),
            SchemaRefusal::Newer { found } => format!(
                "cannot upgrade: the data directory has schema v{found}, newer than this binary (v{})",
                schema_version_current()
            ),
        });
    }
    let (Some(data_root), Some(runtime_dir)) = (&installation.data_root, &installation.runtime_dir)
    else {
        return Err("no config file found; run `microclaw setup` or pass --config".to_string());
    };
    let schema_from = match state {
        Some(SchemaState::Version(v)) => Some(v),
        _ => None,
    };
    let rewrite = match &installation.config_text {
        Some(text) => Some(migrate_config_text(text)?),
        None => None,
    };
    let config_changed = rewrite.as_ref().is_some_and(|r| !r.changes.is_empty());
    let schema_changes = schema_from.is_some_and(|from| from < schema_version_current());
    let backup = if config_changed || schema_changes {
        create_backup(
            data_root,
            runtime_dir,
            installation.config_path.as_deref(),
            installation.backup_keep,
            "backup before `microclaw upgrade --migrate`",
        )?
    } else {
        None
    };
    let mut config_changes = Vec::new();
    if let (Some(rewrite), Some(path)) = (rewrite, &installation.config_path) {
        if !rewrite.changes.is_empty() {
            std::fs::write(path, &rewrite.text)
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            config_changes = rewrite.changes;
        }
    }
    if schema_from.is_some() {
        let db = Database::new(runtime_dir).map_err(|e| e.to_string())?;
        db.record_app_version(APP_VERSION)
            .map_err(|e| e.to_string())?;
    }
    Ok(MigrateOutcome {
        backup,
        config_changes,
        schema_from,
        schema_to: schema_version_current(),
        remaining: dry_run()?,
    })
}

// --- rollback -----------------------------------------------------------------

/// Result of [`rollback`].
#[derive(Debug, Clone)]
pub struct RollbackOutcome {
    pub backup: Backup,
    pub restored: Vec<String>,
    /// Install command for the release the backup was taken from.
    pub install_command: String,
    /// Whether this binary would migrate the restored data again at start.
    pub will_migrate_again: bool,
}

/// Restore the newest backup, or the one named `name`.
pub fn rollback(name: Option<&str>) -> Result<RollbackOutcome, String> {
    let installation = resolve_installation()?;
    let Some(data_root) = &installation.data_root else {
        return Err("no config file found; pass --config <path>".to_string());
    };
    rollback_in(data_root, name)
}

/// [`rollback`] for an explicit data directory.
pub fn rollback_in(data_root: &Path, name: Option<&str>) -> Result<RollbackOutcome, String> {
    let backups = list_backups(data_root);
    if backups.is_empty() {
        return Err(format!(
            "no backups found in {}",
            backups_root(data_root).display()
        ));
    }
    let backup = match name {
        None => backups.last().cloned().expect("non-empty"),
        Some(name) => backups
            .iter()
            .find(|b| b.name() == name)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "no backup named '{name}'. Available: {}",
                    backups
                        .iter()
                        .map(Backup::name)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })?,
    };
    let install_command = install_command_for(&backup.manifest.app_from);

    // Verify the copy before anything is overwritten.
    for file in &backup.manifest.files {
        let (sha256, _) = sha256_file(&backup.dir.join(&file.name))
            .map_err(|e| format!("backup file {} is unreadable: {e}", file.name))?;
        if sha256 != file.sha256 {
            return Err(format!(
                "backup file {} does not match its recorded checksum; not restoring",
                file.name
            ));
        }
    }
    let mut will_migrate_again = false;
    if backup.manifest.files.iter().any(|f| f.name == DB_FILE) {
        let state = Database::peek_schema_state_of_file(&backup.dir.join(DB_FILE))
            .map_err(|e| e.to_string())?
            .unwrap_or(SchemaState::Fresh);
        match schema_refusal(state) {
            Some(refusal) => {
                let found = match refusal {
                    SchemaRefusal::BelowBaseline { found } | SchemaRefusal::Newer { found } => {
                        found
                    }
                };
                return Err(format!(
                    "this binary (MicroClaw {APP_VERSION}, schema v{}) cannot open the backup's database (schema v{found}, from MicroClaw {}). Nothing was restored. Install that version first, then run the rollback with it:\n  {install_command}",
                    schema_version_current(),
                    backup.manifest.app_from
                ));
            }
            None => {
                will_migrate_again =
                    matches!(state, SchemaState::Version(v) if v < schema_version_current());
            }
        }
    }
    let mut restored = Vec::new();
    for file in &backup.manifest.files {
        let target = PathBuf::from(&file.original_path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        if file.name == DB_FILE {
            // A stale WAL would be replayed over the restored file.
            for suffix in ["-wal", "-shm"] {
                let side = PathBuf::from(format!("{}{suffix}", target.display()));
                if side.exists() {
                    std::fs::remove_file(&side)
                        .map_err(|e| format!("cannot remove {}: {e}", side.display()))?;
                }
            }
        }
        std::fs::copy(backup.dir.join(&file.name), &target)
            .map_err(|e| format!("cannot restore {}: {e}", target.display()))?;
        restored.push(target.display().to_string());
    }
    Ok(RollbackOutcome {
        backup,
        restored,
        install_command,
        will_migrate_again,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rewrite_is_mechanical_and_keeps_everything_else() {
        let before = "# my bot\n\nllm_provider: deepseek\napi_key: k   # secret\ntimezone: \"Asia/Shanghai\"\nweb_auth_token: old\nprovider_presets:\n  fast:\n    provider: openai\nchannels:\n  web:\n    enabled: true\n    auth_token: x\n  telegram:\n    bot_token: t\n    model: Fast  # preset\n";
        let rewrite = migrate_config_text(before).unwrap();
        assert_eq!(
            rewrite.text,
            "# my bot\n\nversion: 1\nllm_provider: deepseek\napi_key: k   # secret\n# timezone: \"Asia/Shanghai\"  # removed in 1.0 (was ignored by 0.31)\n# web_auth_token: old  # removed in 1.0 (was ignored by 0.31)\nprovider_presets:\n  fast:\n    provider: openai\nchannels:\n  web:\n    enabled: true\n    # auth_token: x  # removed in 1.0 (was ignored by 0.31)\n  telegram:\n    bot_token: t\n    provider_preset: fast  # preset\n"
        );
        assert_eq!(rewrite.changes.len(), 5);
        let reparsed: serde_yaml::Value = serde_yaml::from_str(&rewrite.text).unwrap();
        assert!(config_key_issues(&reparsed).is_empty());

        // Running it again changes nothing.
        let again = migrate_config_text(&rewrite.text).unwrap();
        assert_eq!(again.text, rewrite.text);
        assert!(again.changes.is_empty());
    }

    #[test]
    fn config_rewrite_leaves_unknown_keys_for_a_human() {
        let rewrite = migrate_config_text("api_key: k\nmodle: x\n").unwrap();
        assert_eq!(rewrite.text, "version: 1\napi_key: k\nmodle: x\n");
        let reparsed: serde_yaml::Value = serde_yaml::from_str(&rewrite.text).unwrap();
        assert_eq!(config_key_issues(&reparsed).len(), 1);
    }

    #[test]
    fn every_finding_has_a_heading_in_the_upgrade_guide() {
        let guide = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("site/docs/upgrade-1.0.md"),
        )
        .unwrap();
        for id in FINDING_IDS {
            assert!(
                guide.contains(&format!("{{#{id}}}")),
                "site/docs/upgrade-1.0.md has no heading for finding `{id}`"
            );
        }
        // And no finding is emitted under an id that is not in the list.
        let source = include_str!("upgrade.rs");
        for line in source.lines() {
            if let Some(rest) = line.trim().strip_prefix("id: \"") {
                let id = rest.trim_end_matches("\",");
                assert!(
                    FINDING_IDS.contains(&id),
                    "finding id `{id}` is not documented"
                );
            }
        }
        // Removed keys are all named in the guide.
        for removed in crate::config::REMOVED_KEYS {
            assert!(
                guide.contains(&format!("`{}`", removed.path)),
                "the guide does not list removed key `{}`",
                removed.path
            );
        }
    }

    #[test]
    fn install_command_pins_the_version() {
        let command = install_command_for("v0.31.0");
        assert!(command.contains("0.31.0"));
        assert!(command.contains("MICROCLAW_VERSION"));
    }

    #[test]
    fn backups_are_pruned_to_the_newest_n_and_rollback_picks_by_name() {
        let root = tempfile::tempdir().unwrap();
        let data_root = root.path().join("data");
        let runtime = data_root.join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        let config = root.path().join("microclaw.config.yaml");
        let runtime_str = runtime.to_string_lossy().to_string();
        drop(Database::new(&runtime_str).unwrap());

        let mut names = Vec::new();
        for round in 0..5 {
            std::fs::write(&config, format!("api_key: round-{round}\n")).unwrap();
            let backup = create_backup(&data_root, &runtime_str, Some(&config), 3, "test")
                .unwrap()
                .unwrap();
            assert!(backup.dir.join(DB_FILE).is_file());
            assert!(!backup.dir.join("microclaw.db-wal").exists());
            names.push(backup.name());
        }
        let kept: Vec<String> = list_backups(&data_root).iter().map(Backup::name).collect();
        assert_eq!(kept, names[2..].to_vec(), "the newest three are kept");
        assert!(
            kept[0].contains(&format!("-to-{APP_VERSION}")),
            "{}",
            kept[0]
        );

        std::fs::write(&config, "api_key: changed-later\n").unwrap();
        let outcome = rollback_in(&data_root, Some(&names[3])).unwrap();
        assert_eq!(outcome.restored.len(), 2);
        assert_eq!(
            std::fs::read_to_string(&config).unwrap(),
            "api_key: round-3\n"
        );
        let newest = rollback_in(&data_root, None).unwrap();
        assert_eq!(newest.backup.name(), names[4]);
        assert!(!newest.will_migrate_again);
        assert!(rollback_in(&data_root, Some("nope"))
            .unwrap_err()
            .contains("Available:"));
    }

    #[test]
    fn rollback_refuses_a_tampered_or_unopenable_backup() {
        let root = tempfile::tempdir().unwrap();
        let data_root = root.path().join("data");
        let runtime = data_root.join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        let runtime_str = runtime.to_string_lossy().to_string();
        drop(Database::new(&runtime_str).unwrap());
        let backup = create_backup(&data_root, &runtime_str, None, 3, "test")
            .unwrap()
            .unwrap();

        // A backup from a newer release: schema this binary cannot open.
        let conn = rusqlite::Connection::open(backup.dir.join(DB_FILE)).unwrap();
        conn.execute(
            "UPDATE db_meta SET value = ?1 WHERE key = 'schema_version'",
            [(schema_version_current() + 5).to_string()],
        )
        .unwrap();
        drop(conn);
        let live_before = std::fs::read(runtime.join(DB_FILE)).unwrap();
        let err = rollback_in(&data_root, None).unwrap_err();
        assert!(err.contains("checksum"), "tampering is caught first: {err}");

        // Same content, honest checksum: now the schema check speaks.
        let mut manifest = backup.manifest.clone();
        manifest.files[0].sha256 = sha256_file(&backup.dir.join(DB_FILE)).unwrap().0;
        manifest.app_from = "9.9.9".into();
        std::fs::write(
            backup.dir.join(MANIFEST_FILE),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
        let err = rollback_in(&data_root, None).unwrap_err();
        assert!(err.contains("cannot open the backup's database"), "{err}");
        assert!(err.contains("MICROCLAW_VERSION"), "{err}");
        assert!(err.contains("9.9.9"), "{err}");
        assert_eq!(
            std::fs::read(runtime.join(DB_FILE)).unwrap(),
            live_before,
            "nothing is restored when the check fails"
        );
    }
}
