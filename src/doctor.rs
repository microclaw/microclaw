use std::collections::HashMap;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use serde::Serialize;

use crate::config::{Config, SandboxBackend, SandboxMode};
use crate::mcp::McpConfig;
use microclaw::engine::tool_runtime::sandbox::{
    runtime_available_for_backend, selected_runtime_cli,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Miss,
    Warn,
    Fail,
}

impl CheckStatus {
    fn as_label(self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Miss => "MISS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        }
    }

    fn as_emoji(self) -> &'static str {
        match self {
            CheckStatus::Pass => "✅",
            CheckStatus::Miss => "🌿",
            CheckStatus::Warn => "⚠️",
            CheckStatus::Fail => "❌",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub title: String,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub platform: String,
    pub arch: String,
    pub in_wsl: bool,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    fn new() -> Self {
        Self {
            platform: current_platform().to_string(),
            arch: std::env::consts::ARCH.to_string(),
            in_wsl: is_wsl(),
            checks: Vec::new(),
        }
    }

    fn push(
        &mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        status: CheckStatus,
        detail: impl Into<String>,
        fix: Option<String>,
    ) {
        self.checks.push(DoctorCheck {
            id: id.into(),
            title: title.into(),
            status,
            detail: detail.into(),
            fix,
        });
    }

    fn summary(&self) -> (usize, usize, usize, usize) {
        let mut pass = 0usize;
        let mut miss = 0usize;
        let mut warn = 0usize;
        let mut fail = 0usize;
        for check in &self.checks {
            match check.status {
                CheckStatus::Pass => pass += 1,
                CheckStatus::Miss => miss += 1,
                CheckStatus::Warn => warn += 1,
                CheckStatus::Fail => fail += 1,
            }
        }
        (pass, miss, warn, fail)
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "microclaw doctor",
    about = "Preflight diagnostics",
    long_about = "Checks PATH, shell/runtime dependencies, browser automation prerequisites, MCP command dependencies, and sandbox readiness.",
    after_help = "\x1b[1mExamples:\x1b[22m\n  \
        microclaw doctor             Run the offline preflight checks\n  \
        microclaw doctor --online    …and verify the API key/model with a live request\n  \
        microclaw doctor delivery    Inspect durable delivery and retry health\n  \
        microclaw doctor sandbox     Check the shell sandbox (OS sandbox, or Docker runtime + image)\n  \
        microclaw doctor --json      Machine-readable report"
)]
struct DoctorCli {
    #[command(subcommand)]
    command: Option<DoctorCommand>,
    #[arg(long)]
    json: bool,
    #[arg(long, default_value_t = false)]
    apply_config_migrations: bool,
    /// Send a live test request to the LLM provider to verify the API key/model.
    #[arg(long, default_value_t = false)]
    online: bool,
}

#[derive(Debug, Subcommand)]
enum DoctorCommand {
    Sandbox,
    /// Inspect the durable outbound-delivery ledger without sending a message.
    Delivery,
}

pub fn run_cli(args: &[String]) -> anyhow::Result<()> {
    let cli = match DoctorCli::try_parse_from(
        std::iter::once("doctor").chain(args.iter().map(std::string::String::as_str)),
    ) {
        Ok(cli) => cli,
        Err(err)
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            err.print()?;
            return Ok(());
        }
        Err(err) => return Err(anyhow::anyhow!(err.to_string())),
    };
    let json_output = cli.json;
    let sandbox_only = matches!(cli.command, Some(DoctorCommand::Sandbox));
    let delivery_only = matches!(cli.command, Some(DoctorCommand::Delivery));

    match migrate_channels_config(cli.apply_config_migrations) {
        Ok(Some((path, changed, applied))) => {
            if changed > 0 && !json_output {
                if applied {
                    println!(
                        "Applied channel migration ({changed} block(s)) in {}.",
                        path.display()
                    );
                } else {
                    println!(
                        "Detected channel migration opportunity ({changed} block(s)) in {}. Re-run with --apply-config-migrations to persist changes.",
                        path.display()
                    );
                }
            }
        }
        Ok(None) => {}
        Err(err) => {
            if !json_output {
                // Non-fatal: doctor checks should still run even if migration fails.
                eprintln!("Channel migration skipped: {err}");
            }
        }
    }

    let mut report = if sandbox_only {
        build_sandbox_report()
    } else if delivery_only {
        build_delivery_report()?
    } else {
        build_report()
    };
    if !sandbox_only && !delivery_only {
        // Network probe lives outside `build_report` so the offline report stays
        // pure (and hermetic for tests).
        check_llm_credentials(&mut report, cli.online);
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_report(&report);
    }

    let (_, _, _, fail) = report.summary();
    if fail > 0 {
        std::process::exit(2);
    }

    Ok(())
}

fn build_delivery_report() -> anyhow::Result<DoctorReport> {
    let config = Config::load()?;
    let db = microclaw::engine::storage::db::Database::new(&config.runtime_data_dir())?;
    let health = db.outbound_delivery_health()?;
    let mut report = DoctorReport::new();

    let active = health.pending_chunks + health.sending_chunks + health.retry_chunks;
    report.push(
        "delivery-ledger",
        "Durable delivery ledger",
        CheckStatus::Pass,
        format!(
            "{} logical deliveries tracked; {} completed",
            health.total_deliveries, health.delivered_deliveries
        ),
        None,
    );
    report.push(
        "delivery-queue",
        "Outbound retry queue",
        if active == 0 {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        format!(
            "{active} unfinished chunk(s): {} pending, {} sending, {} retrying{}",
            health.pending_chunks,
            health.sending_chunks,
            health.retry_chunks,
            health
                .oldest_unfinished_at
                .as_deref()
                .map(|value| format!("; oldest {value}"))
                .unwrap_or_default()
        ),
        (active > 0).then(|| {
            "Keep MicroClaw running so the supervised outbox can retry; inspect logs for `outbox:` if the count does not fall.".to_string()
        }),
    );
    report.push(
        "delivery-failures",
        "Terminal delivery failures",
        if health.failed_chunks == 0 {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        format!("{} terminally failed chunk(s)", health.failed_chunks),
        (health.failed_chunks > 0).then(|| {
            "Check channel credentials/connectivity and the `outbound_delivery_chunks.last_error` diagnostic field before replaying.".to_string()
        }),
    );
    Ok(report)
}

fn migrate_channels_config(apply: bool) -> anyhow::Result<Option<(PathBuf, usize, bool)>> {
    let Some(path) = Config::resolve_config_path()? else {
        return Ok(None);
    };
    let mut cfg = Config::load()?;
    let before_cfg = cfg.clone();
    let changed = migrate_channels_to_accounts(&mut cfg);
    let mut applied = false;
    if apply && changed > 0 {
        crate::config_persistence::save_config_delta_preserving_comments(&path, &before_cfg, &cfg)?;
        applied = true;
    }
    Ok(Some((path, changed, applied)))
}

fn channel_default_account_id(channel_cfg: &serde_yaml::Mapping) -> String {
    channel_cfg
        .get(serde_yaml::Value::String("default_account".to_string()))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| "main".to_string())
}

fn migrate_channel_accounts(
    channel_cfg: &mut serde_yaml::Mapping,
    legacy_keys: &[&str],
    default_account: &str,
) -> bool {
    let has_accounts = channel_cfg
        .get(serde_yaml::Value::String("accounts".to_string()))
        .and_then(|v| v.as_mapping())
        .is_some_and(|m| !m.is_empty());
    if has_accounts {
        return false;
    }

    let mut account_map = serde_yaml::Mapping::new();
    for key in legacy_keys {
        let yaml_key = serde_yaml::Value::String((*key).to_string());
        if let Some(value) = channel_cfg.get(&yaml_key).cloned() {
            let present = !matches!(&value, serde_yaml::Value::Null)
                && match &value {
                    serde_yaml::Value::String(s) => !s.trim().is_empty(),
                    serde_yaml::Value::Sequence(seq) => !seq.is_empty(),
                    _ => true,
                };
            if present {
                account_map.insert(yaml_key, value);
            }
        }
    }
    if account_map.is_empty() {
        return false;
    }
    account_map.insert(
        serde_yaml::Value::String("enabled".to_string()),
        serde_yaml::Value::Bool(true),
    );

    let mut accounts_map = serde_yaml::Mapping::new();
    accounts_map.insert(
        serde_yaml::Value::String(default_account.to_string()),
        serde_yaml::Value::Mapping(account_map),
    );
    channel_cfg.insert(
        serde_yaml::Value::String("default_account".to_string()),
        serde_yaml::Value::String(default_account.to_string()),
    );
    channel_cfg.insert(
        serde_yaml::Value::String("accounts".to_string()),
        serde_yaml::Value::Mapping(accounts_map),
    );

    for key in legacy_keys {
        channel_cfg.remove(serde_yaml::Value::String((*key).to_string()));
    }
    true
}

fn ensure_channel_mapping<'a>(cfg: &'a mut Config, name: &str) -> &'a mut serde_yaml::Mapping {
    let entry = cfg
        .channels
        .entry(name.to_string())
        .or_insert_with(|| serde_yaml::Value::Mapping(Default::default()));
    if !entry.is_mapping() {
        *entry = serde_yaml::Value::Mapping(Default::default());
    }
    entry
        .as_mapping_mut()
        .expect("channel config should be mapping")
}

fn migrate_channels_to_accounts(cfg: &mut Config) -> usize {
    let mut changed = 0usize;

    let telegram_token_legacy = cfg.telegram_bot_token.clone();
    let telegram_bot_username_legacy = cfg.bot_username.clone();
    let telegram_allowed_groups_legacy = cfg.allowed_groups.clone();
    let discord_token_legacy = cfg.discord_bot_token.clone();
    let discord_allowed_channels_legacy = cfg.discord_allowed_channels.clone();

    if !telegram_token_legacy.trim().is_empty() {
        let telegram = ensure_channel_mapping(cfg, "telegram");
        telegram.insert(
            serde_yaml::Value::String("bot_token".to_string()),
            serde_yaml::Value::String(telegram_token_legacy),
        );
    }
    if !telegram_bot_username_legacy.trim().is_empty() {
        let telegram = ensure_channel_mapping(cfg, "telegram");
        telegram
            .entry(serde_yaml::Value::String("bot_username".to_string()))
            .or_insert_with(|| serde_yaml::Value::String(telegram_bot_username_legacy));
    }
    if !telegram_allowed_groups_legacy.is_empty() {
        let telegram = ensure_channel_mapping(cfg, "telegram");
        let groups = telegram_allowed_groups_legacy
            .iter()
            .map(|v| serde_yaml::Value::Number(serde_yaml::Number::from(*v)))
            .collect::<Vec<_>>();
        telegram
            .entry(serde_yaml::Value::String("allowed_groups".to_string()))
            .or_insert_with(|| serde_yaml::Value::Sequence(groups));
    }
    if let Some(token) = discord_token_legacy.filter(|v| !v.trim().is_empty()) {
        let discord = ensure_channel_mapping(cfg, "discord");
        discord.insert(
            serde_yaml::Value::String("bot_token".to_string()),
            serde_yaml::Value::String(token),
        );
    }
    if !discord_allowed_channels_legacy.is_empty() {
        let discord = ensure_channel_mapping(cfg, "discord");
        let channels = discord_allowed_channels_legacy
            .iter()
            .map(|v| serde_yaml::Value::Number(serde_yaml::Number::from(*v)))
            .collect::<Vec<_>>();
        discord
            .entry(serde_yaml::Value::String("allowed_channels".to_string()))
            .or_insert_with(|| serde_yaml::Value::Sequence(channels));
    }
    if cfg.discord_no_mention {
        let discord = ensure_channel_mapping(cfg, "discord");
        discord
            .entry(serde_yaml::Value::String("no_mention".to_string()))
            .or_insert_with(|| serde_yaml::Value::Bool(true));
    }

    let channels_to_migrate: [(&str, &[&str]); 3] = [
        (
            "telegram",
            &["bot_token", "bot_username", "allowed_groups", "no_mention"],
        ),
        (
            "discord",
            &[
                "bot_token",
                "bot_username",
                "allowed_channels",
                "no_mention",
            ],
        ),
        (
            "slack",
            &["bot_token", "app_token", "bot_username", "allowed_channels"],
        ),
    ];

    for (channel_name, keys) in channels_to_migrate {
        let Some(channel_cfg) = cfg.channels.get_mut(channel_name) else {
            continue;
        };
        let Some(channel_map) = channel_cfg.as_mapping_mut() else {
            continue;
        };
        let default_account = channel_default_account_id(channel_map);
        if migrate_channel_accounts(channel_map, keys, &default_account) {
            changed += 1;
            if channel_name == "telegram" {
                cfg.telegram_bot_token.clear();
                cfg.allowed_groups.clear();
            }
            if channel_name == "discord" {
                cfg.discord_bot_token = None;
                cfg.discord_allowed_channels.clear();
                cfg.discord_no_mention = false;
            }
        }
    }

    changed
}

fn build_report() -> DoctorReport {
    let mut report = DoctorReport::new();

    report.push(
        "env.platform",
        "Platform",
        CheckStatus::Pass,
        format!(
            "os={} arch={} wsl={}",
            report.platform, report.arch, report.in_wsl
        ),
        None,
    );

    check_config(&mut report);
    check_channels(&mut report);
    check_data_dirs(&mut report);
    check_memory_store(&mut report);
    check_acp_subagent_config(&mut report);
    check_web_fetch_validation(&mut report);
    check_context_layers(&mut report);
    check_bash_dangerous_patterns(&mut report);
    check_secure_runtime_policy(&mut report);
    check_active_shell_sandbox(&mut report);
    check_path(&mut report);
    check_shell(&mut report);
    check_browser_dependency(&mut report);
    check_mcp_dependencies(&mut report);

    report
}

fn build_sandbox_report() -> DoctorReport {
    let mut report = DoctorReport::new();
    report.push(
        "env.platform",
        "Platform",
        CheckStatus::Pass,
        format!(
            "os={} arch={} wsl={}",
            report.platform, report.arch, report.in_wsl
        ),
        None,
    );
    check_config(&mut report);
    check_acp_subagent_config(&mut report);
    check_web_fetch_validation(&mut report);
    check_secure_runtime_policy(&mut report);
    check_active_shell_sandbox(&mut report);
    check_sandbox_config(&mut report);
    check_docker_runtime(&mut report);
    check_sandbox_image(&mut report);
    check_mount_allowlist(&mut report);
    report
}

fn check_secure_runtime_policy(report: &mut DoctorReport) {
    let config = match Config::load() {
        Ok(config) => config,
        Err(_) => return,
    };
    let policy = &config.tool_policy;
    let policy_off = policy.mode == crate::tool_guardrails::ToolPolicyMode::Off;
    let policy_empty = crate::tool_guardrails::global_policy_has_no_rules(policy);
    report.push(
        "security.tool_policy",
        "Global tool policy",
        if policy_off || policy_empty {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        },
        format!(
            "mode={:?}; allow_tools={}; deny_tools={}; max_risk={}",
            policy.mode,
            if policy.allow_tools.is_empty() {
                "(none: every tool)".to_string()
            } else {
                policy.allow_tools.join(",")
            },
            if policy.deny_tools.is_empty() {
                "(none)".to_string()
            } else {
                policy.deny_tools.join(",")
            },
            policy
                .max_risk
                .map_or("unrestricted".to_string(), |r| r.as_str().to_string())
        )
        .to_ascii_lowercase(),
        if policy_off {
            Some(
                "Set tool_policy.mode to warn or block and restrict tools with allow_tools \
                 (allowlist), deny_tools or max_risk."
                    .to_string(),
            )
        } else if policy_empty {
            Some(
                "tool_policy.mode is on but allow_tools, deny_tools and max_risk are all \
                 empty, so every tool is still permitted. Add an allowlist, a deny list \
                 or a max_risk ceiling."
                    .to_string(),
            )
        } else {
            None
        },
    );

    let grants_enabled =
        config.tool_policy.grants_mode != crate::tool_guardrails::ToolPolicyMode::Off;
    report.push(
        "security.capability_grants",
        "Tool capability grants",
        if grants_enabled {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        format!(
            "mode={:?}; {} scoped grant(s); control_chat_bypass={}",
            config.tool_policy.grants_mode,
            config.tool_policy.grants.len(),
            config.tool_policy.control_chat_bypass
        )
        .to_ascii_lowercase(),
        (!grants_enabled).then(|| {
            "Set tool_policy.grants_mode to warn or block and define least-privilege grants."
                .to_string()
        }),
    );

    let egress_enabled = config.egress_policy.mode != crate::config::EgressPolicyMode::Off;
    report.push(
        "security.egress_policy",
        "Outbound network policy",
        if egress_enabled {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        format!(
            "mode={:?}; allow_hosts={}; deny_hosts={}; block_private_ips={}",
            config.egress_policy.mode,
            config.egress_policy.allow_hosts.len(),
            config.egress_policy.deny_hosts.len(),
            config.egress_policy.block_private_ips
        )
        .to_ascii_lowercase(),
        (!egress_enabled).then(|| {
            "Set egress_policy.mode to warn or block; use allow_hosts for production lockdown."
                .to_string()
        }),
    );

    report.push(
        "security.sandbox_credentials",
        "Sandbox credential boundary",
        if config.sandbox.no_network {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        format!(
            "network_disabled={}; {} credential variable(s) explicitly allowed",
            config.sandbox.no_network,
            config.sandbox.credential_env_allowlist.len()
        ),
        (!config.sandbox.no_network).then(|| {
            "Set sandbox.no_network: true unless a reviewed sandbox workload requires network."
                .to_string()
        }),
    );
}

fn check_config(report: &mut DoctorReport) {
    match Config::resolve_config_path() {
        Ok(Some(path)) => match Config::load() {
            Ok(_) => report.push(
                "config.file",
                "Config file",
                CheckStatus::Pass,
                format!("found and valid: {}", path.display()),
                None,
            ),
            Err(err) => report.push(
                "config.file",
                "Config file",
                CheckStatus::Fail,
                err.to_string(),
                Some("Fix the config per the message above, or run `microclaw setup`.".to_string()),
            ),
        },
        Ok(None) => report.push(
            "config.file",
            "Config file",
            CheckStatus::Warn,
            "microclaw.config.yaml not found".to_string(),
            Some("Run `microclaw setup` to create configuration.".to_string()),
        ),
        Err(err) => report.push(
            "config.file",
            "Config file",
            CheckStatus::Fail,
            err.to_string(),
            Some("Fix MICROCLAW_CONFIG or create a valid config file.".to_string()),
        ),
    }
}

fn check_channels(report: &mut DoctorReport) {
    // A failed load (e.g. no channel enabled at all) is already reported by
    // `check_config`; here we add detail when the config does load.
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(_) => return,
    };
    let (enabled, configured_but_disabled) = config.channel_status();
    if enabled.is_empty() {
        report.push(
            "channels.enabled",
            "Channels",
            CheckStatus::Fail,
            "no channels are enabled".to_string(),
            Some(
                "Enable a channel with `channels.<name>.enabled: true`, or run `microclaw setup`."
                    .to_string(),
            ),
        );
    } else {
        report.push(
            "channels.enabled",
            "Channels",
            CheckStatus::Pass,
            format!("enabled: {}", enabled.join(", ")),
            None,
        );
    }
    let open = config.channels_without_operators();
    if !open.is_empty() {
        report.push(
            "channels.operators",
            "Channel operators",
            CheckStatus::Warn,
            format!(
                "{} {} no `operators` list: every sender, in groups too, can trigger shell \
                 commands and file writes",
                open.join(", "),
                if open.len() == 1 { "has" } else { "have" }
            ),
            Some(format!(
                "Set `channels.{}.operators: [<your sender id>]` (or `operators.<channel>`). \
                 Guide: https://microclaw.org/docs/permissions",
                open[0].split('.').next().unwrap_or(&open[0])
            )),
        );
    }
    if !configured_but_disabled.is_empty() {
        report.push(
            "channels.configured_disabled",
            "Channels configured but disabled",
            CheckStatus::Warn,
            format!(
                "{} configured but not enabled",
                configured_but_disabled.join(", ")
            ),
            Some(format!(
                "Set `channels.{}.enabled: true` to activate (or remove the unused config).",
                configured_but_disabled[0]
            )),
        );
    }
}

/// Verify the data and working directories can be created and written to — the
/// most common "it just won't start" cause (read-only path, wrong permissions,
/// a typo'd `data_dir`). The DB, runtime state, and skills all live under these.
fn check_data_dirs(report: &mut DoctorReport) {
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(_) => return,
    };
    for (id, label, raw) in [
        (
            "storage.data_dir",
            "Data dir writable",
            config.runtime_data_dir(),
        ),
        (
            "storage.working_dir",
            "Working dir writable",
            config.working_dir.clone(),
        ),
    ] {
        let path = PathBuf::from(shellexpand::tilde(&raw).as_ref());
        match check_dir_writable(&path) {
            Ok(()) => report.push(
                id,
                label,
                CheckStatus::Pass,
                format!("writable: {}", path.display()),
                None,
            ),
            Err(err) => report.push(
                id,
                label,
                CheckStatus::Fail,
                err,
                Some("Check the path's permissions and free space, or point `data_dir`/`working_dir` at a writable location.".to_string()),
            ),
        }
    }
}

fn check_memory_store(report: &mut DoctorReport) {
    use crate::config::MemoryStoreBackend;
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(_) => return,
    };
    let (id, title) = ("storage.memory_store", "Long-term memory store");
    match config.memory.backend {
        MemoryStoreBackend::Sqlite => report.push(
            id,
            title,
            CheckStatus::Pass,
            "sqlite (in the local database)",
            None,
        ),
        MemoryStoreBackend::Postgres => {
            let fix = Some(
                "Check `memory.postgres.url` and that the server is reachable; until it is, recall is skipped and new memories wait in the local queue.".to_string(),
            );
            let url = match config.memory.postgres.resolved_url() {
                Ok(url) => url,
                Err(e) => return report.push(id, title, CheckStatus::Fail, e, fix),
            };
            let probe = crate::db::open_postgres_store(&url).and_then(|pool| {
                pool.run(|tx| {
                    let memories: Option<i64> =
                        crate::db::query_value(tx, "SELECT COUNT(*) FROM memories", &[])?;
                    let vector: Option<String> = crate::db::query_value(
                        tx,
                        "SELECT extversion FROM pg_extension WHERE extname = 'vector'",
                        &[],
                    )?;
                    Ok((memories.unwrap_or(0), vector))
                })
            });
            match probe {
                Ok((memories, Some(vector))) => report.push(
                    id,
                    title,
                    CheckStatus::Pass,
                    format!("postgres reachable, {memories} memories, pgvector {vector}"),
                    None,
                ),
                Ok((memories, None)) => report.push(
                    id,
                    title,
                    CheckStatus::Warn,
                    format!("postgres reachable, {memories} memories, pgvector not installed (keyword recall only)"),
                    Some("Install the pgvector extension on the server to enable semantic recall.".to_string()),
                ),
                Err(e) => report.push(
                    id,
                    title,
                    CheckStatus::Fail,
                    e.to_string().trim_start_matches("Tool execution error: ").to_string(),
                    fix,
                ),
            }
        }
    }
}

/// Create `dir` if needed and confirm a file can be written there, cleaning up
/// the probe file. Returns a human-readable reason on failure.
fn check_dir_writable(dir: &std::path::Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let probe = dir.join(format!(".microclaw-doctor-{}.tmp", std::process::id()));
    std::fs::write(&probe, b"ok").map_err(|e| format!("cannot write to {}: {e}", dir.display()))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// Verify the configured LLM credentials with a live "hi" request (only when
/// `online` is set, since `doctor` is otherwise hermetic). Reuses the same probe
/// as `microclaw setup`. Runs on a dedicated thread because the probe uses
/// blocking HTTP and `doctor` runs inside an async runtime.
fn check_llm_credentials(report: &mut DoctorReport, online: bool) {
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(_) => return, // load failure already reported by check_config
    };
    let provider = config.llm_provider.clone();

    if crate::codex_auth::is_openai_codex_provider(&provider) {
        report.push(
            "llm.credentials",
            "LLM credentials",
            CheckStatus::Miss,
            "openai-codex uses external auth (~/.codex); not probed".to_string(),
            None,
        );
        return;
    }

    if !online {
        report.push(
            "llm.credentials",
            "LLM credentials",
            CheckStatus::Miss,
            "not verified (offline)".to_string(),
            Some(
                "Run `microclaw doctor --online` to send a test request to the provider."
                    .to_string(),
            ),
        );
        return;
    }

    let api_key = config.api_key.clone();
    let base_url = config.llm_base_url.clone().unwrap_or_default();
    let model = config.model.clone();
    let user_agent = config.llm_user_agent.clone();

    // Blocking probe on its own thread (doctor runs under Tokio).
    let probe = std::thread::spawn(move || {
        crate::setup::validate_llm_credentials(
            &provider,
            &api_key,
            &base_url,
            &user_agent,
            &model,
            None,
        )
    })
    .join();

    match probe {
        Ok(Ok(msg)) => report.push(
            "llm.credentials",
            "LLM credentials",
            CheckStatus::Pass,
            msg,
            None,
        ),
        Ok(Err(err)) => {
            let detail = err.to_string();
            if looks_like_auth_error(&detail) {
                report.push(
                    "llm.credentials",
                    "LLM credentials",
                    CheckStatus::Fail,
                    detail,
                    Some("Check your `api_key` and `model` — run `microclaw setup`.".to_string()),
                );
            } else {
                report.push(
                    "llm.credentials",
                    "LLM credentials",
                    CheckStatus::Warn,
                    format!("could not verify: {detail}"),
                    Some("Provider unreachable or a transient error; check `llm_base_url`/network and retry.".to_string()),
                );
            }
        }
        Err(_) => report.push(
            "llm.credentials",
            "LLM credentials",
            CheckStatus::Warn,
            "credential probe thread panicked".to_string(),
            None,
        ),
    }
}

/// Heuristic: does this validation error look like rejected credentials (vs a
/// network/transient failure)?
fn looks_like_auth_error(detail: &str) -> bool {
    let l = detail.to_lowercase();
    [
        "401",
        "403",
        "unauthorized",
        "invalid x-api-key",
        "invalid api key",
        "incorrect api key",
        "authentication",
        "api key",
        "api-key",
        "permission denied",
    ]
    .iter()
    .any(|needle| l.contains(needle))
}

fn check_web_fetch_validation(report: &mut DoctorReport) {
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(_) => return,
    };

    let content_cfg = config.web_fetch_validation;
    report.push(
        "web_fetch.content_validation",
        "Web fetch content validation",
        if content_cfg.enabled {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        format!(
            "enabled={} strict_mode={} max_scan_bytes={}",
            content_cfg.enabled, content_cfg.strict_mode, content_cfg.max_scan_bytes
        ),
        if content_cfg.enabled {
            None
        } else {
            Some(
                "Set web_fetch_validation.enabled: true for prompt-injection screening."
                    .to_string(),
            )
        },
    );

    if content_cfg.enabled && !content_cfg.strict_mode {
        report.push(
            "web_fetch.content_validation.strict_mode",
            "Web fetch strict mode",
            CheckStatus::Warn,
            "strict_mode=false".to_string(),
            Some("Set web_fetch_validation.strict_mode: true for stricter blocking.".to_string()),
        );
    }

    let url_cfg = config.web_fetch_url_validation;
    let url_policy_has_hosts =
        !url_cfg.allowlist_hosts.is_empty() || !url_cfg.denylist_hosts.is_empty();
    let url_status = if !url_cfg.enabled || !url_policy_has_hosts {
        CheckStatus::Warn
    } else {
        CheckStatus::Pass
    };
    let url_fix = if !url_cfg.enabled {
        Some("Set web_fetch_url_validation.enabled: true.".to_string())
    } else if url_cfg.allowlist_hosts.is_empty() && url_cfg.denylist_hosts.is_empty() {
        Some(
            "Configure web_fetch_url_validation.allowlist_hosts and/or denylist_hosts.".to_string(),
        )
    } else {
        None
    };
    report.push(
        "web_fetch.url_policy",
        "Web fetch URL policy",
        url_status,
        format!(
            "enabled={} schemes={} allowlist_hosts={} denylist_hosts={}",
            url_cfg.enabled,
            url_cfg.allowed_schemes.join(","),
            url_cfg.allowlist_hosts.len(),
            url_cfg.denylist_hosts.len()
        ),
        url_fix,
    );

    if url_cfg.enabled {
        let bad_schemes: Vec<String> = url_cfg
            .allowed_schemes
            .iter()
            .filter(|s| *s != "http" && *s != "https")
            .cloned()
            .collect();
        if !bad_schemes.is_empty() {
            report.push(
                "web_fetch.url_policy.schemes",
                "Web fetch allowed schemes",
                CheckStatus::Warn,
                format!("non-default schemes configured: {}", bad_schemes.join(",")),
                Some("Review allowed_schemes; prefer only https/http unless required.".to_string()),
            );
        }
    }

    if !url_cfg.enabled {
        return;
    }

    let feed_sync = &url_cfg.feed_sync;
    if !feed_sync.enabled {
        report.push(
            "web_fetch.feed_sync",
            "Web fetch feed sync",
            CheckStatus::Miss,
            "feed sync disabled".to_string(),
            Some(
                "Enable web_fetch_url_validation.feed_sync if you want remote allow/deny feeds."
                    .to_string(),
            ),
        );
        return;
    }

    if feed_sync.sources.is_empty() {
        report.push(
            "web_fetch.feed_sync.sources",
            "Web fetch feed sources",
            CheckStatus::Warn,
            "feed sync enabled but no sources configured".to_string(),
            Some(
                "Add at least one feed source under web_fetch_url_validation.feed_sync.sources."
                    .to_string(),
            ),
        );
        return;
    }

    if feed_sync.fail_open {
        report.push(
            "web_fetch.feed_sync.fail_open",
            "Web fetch feed fail-open",
            CheckStatus::Warn,
            "fail_open=true".to_string(),
            Some(
                "Set fail_open=false if you prefer fail-closed behavior when feeds fail."
                    .to_string(),
            ),
        );
    } else {
        report.push(
            "web_fetch.feed_sync.fail_open",
            "Web fetch feed fail-open",
            CheckStatus::Pass,
            "fail_open=false".to_string(),
            None,
        );
    }

    let mut bad_sources = 0usize;
    for (idx, source) in feed_sync.sources.iter().enumerate() {
        let id = format!("web_fetch.feed_sync.source.{}", idx + 1);
        let title = format!("Web fetch feed source #{}", idx + 1);
        if !source.enabled {
            report.push(
                id,
                title,
                CheckStatus::Miss,
                "source disabled".to_string(),
                None,
            );
            continue;
        }

        let parsed = reqwest::Url::parse(&source.url);
        let scheme_ok = parsed
            .as_ref()
            .map(|u| matches!(u.scheme(), "http" | "https"))
            .unwrap_or(false);
        if !scheme_ok {
            bad_sources += 1;
            report.push(
                id,
                title,
                CheckStatus::Fail,
                format!("invalid or unsupported source URL: {}", source.url),
                Some("Use a valid http/https URL for feed source.".to_string()),
            );
            continue;
        }
        if source.timeout_secs == 0 || source.refresh_interval_secs == 0 {
            bad_sources += 1;
            report.push(
                id,
                title,
                CheckStatus::Fail,
                format!(
                    "invalid timing values timeout_secs={} refresh_interval_secs={}",
                    source.timeout_secs, source.refresh_interval_secs
                ),
                Some("Set timeout_secs >= 1 and refresh_interval_secs >= 1.".to_string()),
            );
            continue;
        }
        report.push(
            id,
            title,
            CheckStatus::Pass,
            format!(
                "mode={:?} format={:?} refresh={}s timeout={}s",
                source.mode, source.format, source.refresh_interval_secs, source.timeout_secs
            ),
            None,
        );
    }

    if bad_sources == 0 {
        report.push(
            "web_fetch.feed_sync.sources",
            "Web fetch feed sources",
            CheckStatus::Pass,
            format!("{} source(s) configured", feed_sync.sources.len()),
            None,
        );
    }
}

fn check_acp_subagent_config(report: &mut DoctorReport) {
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(_) => return,
    };
    if !config.subagents.acp.default_target.enabled {
        report.push(
            "subagents.acp.runtime",
            "ACP subagent runtime",
            CheckStatus::Miss,
            "ACP-backed subagent runtime is disabled".to_string(),
            Some(
                "Set subagents.acp.enabled: true and configure subagents.acp.command or subagents.acp.targets."
                    .to_string(),
            ),
        );
        return;
    }

    match config.subagents.acp.resolve_target(None) {
        Ok(target) => {
            let command_ok = if target.command.contains(std::path::MAIN_SEPARATOR)
                || target.command.starts_with('.')
            {
                Path::new(&target.command).is_file()
            } else {
                command_exists(&target.command)
            };
            report.push(
                "subagents.acp.runtime",
                "ACP subagent runtime",
                if command_ok {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                format!(
                    "selected target={} command={} auto_approve={}",
                    target.name.as_deref().unwrap_or("default"),
                    target.command,
                    target.auto_approve
                ),
                if command_ok {
                    None
                } else {
                    Some(
                        "Install the ACP worker command or point subagents.acp.command / target.command to a valid executable."
                            .to_string(),
                    )
                },
            );
            if target.permission_mode.as_deref().unwrap_or("").trim().is_empty()
                && !target.auto_approve
            {
                report.push(
                    "subagents.acp.permission_mode",
                    "ACP agent permission mode",
                    CheckStatus::Warn,
                    format!(
                        "target '{}' has no permission_mode: the agent keeps its own starting mode and may never ask the chat",
                        target.name.as_deref().unwrap_or("default")
                    ),
                    Some(
                        "Set permission_mode on the target (Claude Code: default; Codex: read-only or auto)."
                            .to_string(),
                    ),
                );
            }
            if let Some(repo) = target.repo.as_deref().filter(|r| !r.trim().is_empty()) {
                let path = std::path::PathBuf::from(shellexpand::tilde(repo.trim()).into_owned());
                let is_git = microclaw::engine::agent_workspace::repo_root(&path).is_some();
                report.push(
                    "subagents.acp.repo",
                    "ACP agent repository",
                    if is_git {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    },
                    format!("repo={repo} (one git worktree per run)"),
                    (!is_git).then(|| "Point `repo` at a git repository with at least one commit.".to_string()),
                );
            }
            if target.auto_approve {
                report.push(
                    "subagents.acp.permissions",
                    "ACP permission mode",
                    CheckStatus::Warn,
                    format!(
                        "target '{}' auto-approves ACP permission requests",
                        target.name.as_deref().unwrap_or("default")
                    ),
                    Some(
                        "Set subagents.acp.auto_approve: false (or target-specific auto_approve: false) if you need a stricter policy."
                            .to_string(),
                    ),
                );
            }
        }
        Err(err) => report.push(
            "subagents.acp.runtime",
            "ACP subagent runtime",
            CheckStatus::Fail,
            err,
            Some(
                "Configure a valid default ACP command or choose a named target via subagents.acp.default_target."
                    .to_string(),
            ),
        ),
    }
}

fn check_context_layers(report: &mut DoctorReport) {
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(_) => return,
    };

    // Project context cap. Honor 0 as an explicit "disabled" signal — that's
    // a deliberate operator choice, not a misconfiguration.
    let ctx_cap = config.context_max_chars;
    let ctx_status = if ctx_cap == 0 || ctx_cap > 32_000 {
        CheckStatus::Warn
    } else {
        CheckStatus::Pass
    };
    let ctx_fix = if ctx_cap == 0 {
        Some("context_max_chars=0 disables project context entirely; set a positive cap (default 8000) to re-enable.".to_string())
    } else if ctx_cap > 32_000 {
        Some(
            "context_max_chars > 32000 risks blowing the prefix-cache budget; consider 8000–16000."
                .to_string(),
        )
    } else {
        None
    };
    report.push(
        "context.max_chars",
        "Project Context cap",
        ctx_status,
        format!("context_max_chars={ctx_cap}"),
        ctx_fix,
    );

    // USER.md cap. 0 disables the layer; very large caps defeat curation.
    let um_cap = config.user_model_max_chars;
    let um_status = if um_cap == 0 || um_cap > 8_000 {
        CheckStatus::Warn
    } else {
        CheckStatus::Pass
    };
    let um_fix = if um_cap == 0 {
        Some(
            "user_model_max_chars=0 disables USER.md curation; set a positive cap (default 1500)."
                .to_string(),
        )
    } else if um_cap > 8_000 {
        Some("user_model_max_chars > 8000 defeats the point of a curated narrative; Hermes ships 1375.".to_string())
    } else {
        None
    };
    report.push(
        "user_model.max_chars",
        "USER.md cap",
        um_status,
        format!("user_model_max_chars={um_cap}"),
        um_fix,
    );
}

fn check_bash_dangerous_patterns(report: &mut DoctorReport) {
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(_) => return,
    };

    let patterns = &config.bash_dangerous_patterns;
    if patterns.is_empty() {
        report.push(
            "bash.dangerous_patterns",
            "Bash command-content gate",
            CheckStatus::Warn,
            "bash_dangerous_patterns is empty".to_string(),
            Some("Empty list disables command-content approval — restore the default set or add at least sudo / rm -rf / pipe-to-shell patterns.".to_string()),
        );
        return;
    }

    let mut bad: Vec<String> = Vec::new();
    for raw in patterns {
        let with_flag = if raw.starts_with("(?i)") {
            raw.clone()
        } else {
            format!("(?i){raw}")
        };
        if let Err(e) = regex::Regex::new(&with_flag) {
            bad.push(format!("{raw:?}: {e}"));
        }
    }
    if bad.is_empty() {
        report.push(
            "bash.dangerous_patterns",
            "Bash command-content gate",
            CheckStatus::Pass,
            format!("{} pattern(s), all valid", patterns.len()),
            None,
        );
    } else {
        report.push(
            "bash.dangerous_patterns",
            "Bash command-content gate",
            CheckStatus::Fail,
            format!("{} invalid regex(es): {}", bad.len(), bad.join("; ")),
            Some(
                "Fix or remove invalid bash_dangerous_patterns entries — invalid ones are silently skipped at runtime, leaving the gate weaker than intended."
                    .to_string(),
            ),
        );
    }
}

fn check_path(report: &mut DoctorReport) {
    let target = if cfg!(target_os = "windows") {
        user_home_dir().map(|h| h.join(".local").join("bin"))
    } else {
        None
    };

    if let Some(dir) = target {
        if path_contains(&dir) {
            report.push(
                "path.install_dir",
                "Install dir in PATH",
                CheckStatus::Pass,
                format!("{} is in PATH", dir.display()),
                None,
            );
        } else {
            report.push(
                "path.install_dir",
                "Install dir in PATH",
                CheckStatus::Warn,
                format!("{} is not in PATH", dir.display()),
                Some(
                    "Re-run install.ps1 or add `%USERPROFILE%\\.local\\bin` to user PATH and restart terminal."
                        .to_string(),
                ),
            );
        }
    } else if command_exists("microclaw") {
        report.push(
            "path.microclaw",
            "microclaw in PATH",
            CheckStatus::Pass,
            "microclaw is discoverable in PATH".to_string(),
            None,
        );
    } else {
        report.push(
            "path.microclaw",
            "microclaw in PATH",
            CheckStatus::Warn,
            "microclaw is not discoverable in PATH".to_string(),
            Some("Add the microclaw binary directory to PATH.".to_string()),
        );
    }
}

fn check_shell(report: &mut DoctorReport) {
    if cfg!(target_os = "windows") {
        let status = if command_exists("pwsh") || command_exists("powershell") {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        };

        let detail = if status == CheckStatus::Pass {
            "PowerShell runtime detected".to_string()
        } else {
            "PowerShell runtime not found".to_string()
        };

        let fix = if status == CheckStatus::Pass {
            None
        } else {
            Some("Install PowerShell 7+ or ensure Windows PowerShell is available.".to_string())
        };

        report.push("shell.runtime", "Shell runtime", status, detail, fix);

        match detect_execution_policy() {
            Ok(policy) => {
                let (status, detail, fix) = classify_execution_policy(&policy);
                report.push(
                    "powershell.policy",
                    "PowerShell execution policy",
                    status,
                    detail,
                    fix,
                );
            }
            Err(err) => {
                report.push(
                    "powershell.policy",
                    "PowerShell execution policy",
                    CheckStatus::Warn,
                    format!("failed to read policy: {err}"),
                    Some(
                        "Run `Get-ExecutionPolicy -Scope CurrentUser` manually in PowerShell."
                            .to_string(),
                    ),
                );
            }
        }
    } else {
        let shell_ok = command_exists("bash") || command_exists("sh");
        report.push(
            "shell.runtime",
            "Shell runtime",
            if shell_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            if shell_ok {
                "bash/sh runtime detected".to_string()
            } else {
                "bash/sh runtime not found".to_string()
            },
            if shell_ok {
                None
            } else {
                Some("Install a POSIX shell (bash or sh).".to_string())
            },
        );
    }
}

fn check_browser_dependency(report: &mut DoctorReport) {
    let browser_cmd = if cfg!(target_os = "windows") {
        command_exists("agent-browser.cmd") || command_exists("agent-browser")
    } else {
        command_exists("agent-browser")
    };

    report.push(
        "deps.agent_browser",
        "agent-browser",
        if browser_cmd {
            CheckStatus::Pass
        } else {
            CheckStatus::Miss
        },
        if browser_cmd {
            "agent-browser command found".to_string()
        } else {
            "agent-browser command not found".to_string()
        },
        if browser_cmd {
            None
        } else {
            Some("Run `npm install -g agent-browser && agent-browser install`.".to_string())
        },
    );
}

fn check_mcp_dependencies(report: &mut DoctorReport) {
    let data_root = match Config::load() {
        Ok(cfg) => cfg.data_root_dir(),
        Err(_) => PathBuf::from("./microclaw.data"),
    };

    let mcp_paths = crate::mcp::collect_config_paths(&data_root);
    let existing_paths = mcp_paths
        .into_iter()
        .filter(|path| path.exists())
        .collect::<Vec<_>>();
    if existing_paths.is_empty() {
        report.push(
            "mcp.config",
            "MCP config",
            CheckStatus::Miss,
            format!(
                "{} and {} not found",
                data_root.join("mcp.json").display(),
                data_root.join("mcp.d").display()
            ),
            Some("Create mcp.json or mcp.d/*.json if you need MCP servers.".to_string()),
        );
        return;
    }

    let mut merged_servers: HashMap<String, crate::mcp::McpServerConfig> = HashMap::new();
    let mut loaded_sources = 0usize;
    for path in &existing_paths {
        let content = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(err) => {
                report.push(
                    "mcp.config",
                    "MCP config",
                    CheckStatus::Fail,
                    format!("failed reading {}: {err}", path.display()),
                    None,
                );
                continue;
            }
        };
        let parsed: McpConfig = match serde_json::from_str(&content) {
            Ok(cfg) => cfg,
            Err(err) => {
                report.push(
                    "mcp.config",
                    "MCP config",
                    CheckStatus::Fail,
                    format!("invalid JSON in {}: {err}", path.display()),
                    Some("Validate MCP JSON format and key names.".to_string()),
                );
                continue;
            }
        };
        loaded_sources += 1;
        for (name, server) in parsed.mcp_servers {
            merged_servers.insert(name, server);
        }
    }
    if loaded_sources == 0 {
        return;
    }

    report.push(
        "mcp.config",
        "MCP config",
        CheckStatus::Pass,
        format!(
            "loaded {} source file(s) with {} merged server(s)",
            loaded_sources,
            merged_servers.len()
        ),
        None,
    );

    let mut names = merged_servers.keys().cloned().collect::<Vec<_>>();
    names.sort();
    for name in names {
        let Some(server) = merged_servers.get(&name) else {
            continue;
        };
        let transport = server.transport.trim().to_ascii_lowercase();
        if transport == "streamable_http" || transport == "http" {
            if server.endpoint.trim().is_empty() {
                report.push(
                    format!("mcp.{name}.endpoint"),
                    format!("MCP server '{name}' endpoint"),
                    CheckStatus::Fail,
                    "endpoint is empty".to_string(),
                    Some("Set endpoint/url for streamable_http transport.".to_string()),
                );
            } else {
                report.push(
                    format!("mcp.{name}.endpoint"),
                    format!("MCP server '{name}' endpoint"),
                    CheckStatus::Pass,
                    server.endpoint.to_string(),
                    None,
                );
            }
            continue;
        }

        let command = server.command.trim();
        if command.is_empty() {
            report.push(
                format!("mcp.{name}.command"),
                format!("MCP server '{name}' command"),
                CheckStatus::Fail,
                "command is empty for stdio transport".to_string(),
                Some("Set command/args for stdio MCP server.".to_string()),
            );
            continue;
        }

        if command_exists(command) {
            report.push(
                format!("mcp.{name}.command"),
                format!("MCP server '{name}' command"),
                CheckStatus::Pass,
                format!("{command} found"),
                None,
            );
        } else {
            report.push(
                format!("mcp.{name}.command"),
                format!("MCP server '{name}' command"),
                CheckStatus::Fail,
                format!("{command} not found in PATH"),
                Some("Install the MCP command dependency or use absolute path.".to_string()),
            );
        }
    }
}

/// Which mechanism confines shell commands right now, in one word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveSandbox {
    Seatbelt,
    Bubblewrap,
    Landlock,
    Mxc,
    Docker,
    Podman,
    None,
}

impl ActiveSandbox {
    fn label(self) -> &'static str {
        match self {
            Self::Seatbelt => "Seatbelt",
            Self::Bubblewrap => "bubblewrap",
            Self::Landlock => "Landlock",
            Self::Mxc => "MXC",
            Self::Docker => "Docker",
            Self::Podman => "Podman",
            Self::None => "none",
        }
    }
}

/// What the machine offers, gathered once so the decision is a pure function.
struct SandboxFacts<'a> {
    /// `darwin`, `linux`, `windows` or `unknown`.
    platform: &'a str,
    mode_all: bool,
    /// `sandbox.mode: auto` (the default): the OS sandbox when there is one.
    mode_auto: bool,
    backend: SandboxBackend,
    local: Option<microclaw::engine::tool_runtime::local_sandbox::LocalSandboxKind>,
    /// Why MXC cannot run, when `backend: mxc` is configured and it cannot.
    mxc_error: Option<&'a str>,
    docker_cli: bool,
    podman_cli: bool,
    approvals_on: bool,
}

/// State plainly which shell sandbox is active (Seatbelt / bubblewrap /
/// Landlock / MXC / Docker / Podman / none), and what to do when it is none.
fn describe_active_shell_sandbox(
    facts: &SandboxFacts<'_>,
) -> (ActiveSandbox, CheckStatus, String, Option<String>) {
    use microclaw::engine::tool_runtime::local_sandbox::LocalSandboxKind;
    let windows = facts.platform == "windows";
    let local_kind = |kind: LocalSandboxKind| match kind {
        LocalSandboxKind::Seatbelt => ActiveSandbox::Seatbelt,
        LocalSandboxKind::Bubblewrap => ActiveSandbox::Bubblewrap,
        LocalSandboxKind::Landlock => ActiveSandbox::Landlock,
        LocalSandboxKind::Mxc => ActiveSandbox::Mxc,
    };
    let container = match facts.backend {
        SandboxBackend::Podman if facts.podman_cli => Some(ActiveSandbox::Podman),
        SandboxBackend::Auto | SandboxBackend::Docker if facts.docker_cli => {
            Some(ActiveSandbox::Docker)
        }
        _ => None,
    };
    let approvals = if facts.approvals_on {
        "approval mode is on (high_risk_tool_user_confirmation_required: true): shell commands on approval channels wait for a human"
    } else {
        "approval mode is OFF (high_risk_tool_user_confirmation_required: false)"
    };
    let windows_note =
        "Windows has no OS-level shell sandbox in MicroClaw by default (MXC is a separate opt-in).";
    let windows_alternatives = "Alternatives on Windows: the Docker backend (`sandbox.mode: all`, `sandbox.backend: docker`, with Docker Desktop running), MXC (`sandbox.mode: all`, `sandbox.backend: mxc`; a separate install that needs a recent Windows 11 and sends required telemetry to Microsoft, see the Sandbox section of the configuration docs) and approval mode (`high_risk_tool_user_confirmation_required: true`, the default).";

    let local_active = || {
        if windows {
            ActiveSandbox::None
        } else {
            facts.local.map(local_kind).unwrap_or(ActiveSandbox::None)
        }
    };
    if facts.backend == SandboxBackend::Mxc && (facts.mode_all || facts.mode_auto) {
        return match facts.mxc_error {
            None => (
                ActiveSandbox::Mxc,
                CheckStatus::Pass,
                "active: MXC (OS sandbox: read-only drives, writable workspace, credential directories hidden)".to_string(),
                None,
            ),
            Some(reason) => (
                ActiveSandbox::None,
                CheckStatus::Fail,
                format!("active: none — shell commands are refused: sandbox.backend is `mxc` but {reason}. {approvals}."),
                Some(format!("Fix MXC (see {}), or choose another `sandbox.backend`.", microclaw::engine::tool_runtime::mxc::DOCS_URL)),
            ),
        };
    }
    let active = if facts.mode_auto {
        match facts.backend {
            SandboxBackend::Auto | SandboxBackend::Local => local_active(),
            _ => container.unwrap_or(ActiveSandbox::None),
        }
    } else if !facts.mode_all {
        ActiveSandbox::None
    } else if facts.backend == SandboxBackend::Local {
        local_active()
    } else if facts.backend == SandboxBackend::Auto {
        // `auto`: Docker, else the local OS sandbox.
        container.unwrap_or_else(local_active)
    } else {
        container.unwrap_or(ActiveSandbox::None)
    };

    if active != ActiveSandbox::None {
        let mut detail = format!("active: {}", active.label());
        match active {
            ActiveSandbox::Landlock => detail.push_str(
                " (write confinement only: it cannot hide credential directories; install bubblewrap for the full sandbox)",
            ),
            ActiveSandbox::Docker | ActiveSandbox::Podman => {
                detail.push_str(" (shell commands run in a container)")
            }
            _ => detail.push_str(" (OS sandbox: read-only root, writable workspace, credential directories hidden)"),
        }
        if windows {
            detail.push_str(&format!(". {windows_note}"));
        }
        let status = if active == ActiveSandbox::Landlock {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        };
        return (active, status, detail, None);
    }

    // No sandbox: say why, and what is available here.
    let mut detail = String::from(
        "active: none — shell commands run directly on this machine with the bot's user rights",
    );
    let fix;
    let status;
    if windows {
        detail.push_str(&format!(". {windows_note} {approvals}."));
        if facts.mode_all && facts.backend == SandboxBackend::Local {
            detail.push_str(" `sandbox.backend: local` is not available on Windows.");
        }
        fix = Some(if facts.docker_cli {
            format!("{windows_alternatives} Docker was found on PATH.")
        } else {
            format!("{windows_alternatives} Docker was not found on PATH.")
        });
        status = if facts.mode_all {
            CheckStatus::Fail
        } else {
            CheckStatus::Warn
        };
    } else if facts.mode_all {
        detail.push_str(match facts.backend {
            SandboxBackend::Local => {
                "; sandbox.backend is `local` but no working OS sandbox was found"
            }
            SandboxBackend::Podman => {
                "; sandbox.backend is `podman` but podman was not found on PATH"
            }
            SandboxBackend::Auto => {
                "; sandbox.backend is `auto` but neither docker nor a working OS sandbox was found"
            }
            _ => "; sandbox.mode is `all` but docker was not found on PATH",
        });
        detail.push_str(&format!(". {approvals}."));
        fix = Some(match facts.platform {
            "linux" => {
                "Install bubblewrap (`bwrap`) and set `sandbox.backend: local`, or install Docker."
                    .to_string()
            }
            "darwin" => {
                "Set `sandbox.backend: local` (Seatbelt ships with macOS), or install Docker."
                    .to_string()
            }
            _ => "Install Docker, or keep approval mode on.".to_string(),
        });
        status = CheckStatus::Fail;
    } else if facts.mode_auto {
        detail.push_str(&format!(
            " (sandbox.mode is `auto` but this machine has no OS sandbox). {approvals}."
        ));
        fix = Some(match facts.platform {
            "linux" => "Install bubblewrap (`bwrap`), or use a kernel with Landlock.".to_string(),
            _ => {
                "Use `sandbox.mode: all` with `sandbox.backend: docker`, or keep approval mode on."
                    .to_string()
            }
        });
        status = CheckStatus::Warn;
    } else {
        let available = match facts.local {
            Some(kind) => format!(
                "{} is available here: `sandbox.mode: all` with `sandbox.backend: local`",
                local_kind(kind).label()
            ),
            None if facts.docker_cli => {
                "Docker is available here: `sandbox.mode: all` with `sandbox.backend: docker`".to_string()
            }
            None => "no sandbox mechanism was found on this machine (bubblewrap on Linux, Seatbelt on macOS, or Docker)".to_string(),
        };
        detail.push_str(&format!(" (sandbox.mode is `off`). {approvals}."));
        fix = Some(format!(
            "{available}. Quick switch: `microclaw setup --enable-sandbox`."
        ));
        status = CheckStatus::Warn;
    }
    (active, status, detail, fix)
}

fn check_active_shell_sandbox(report: &mut DoctorReport) {
    let config = Config::load().ok();
    let (mode_all, mode_auto, backend, approvals_on) = match &config {
        Some(config) => (
            matches!(config.sandbox.mode, SandboxMode::All),
            matches!(config.sandbox.mode, SandboxMode::Auto),
            config.sandbox.backend,
            config.high_risk_tool_user_confirmation_required,
        ),
        None => (false, true, SandboxBackend::Auto, true),
    };
    let platform = report.platform.clone();
    let facts = SandboxFacts {
        platform: &platform,
        mode_all,
        mode_auto,
        backend,
        local: microclaw::engine::tool_runtime::local_sandbox::detect(),
        mxc_error: (backend == SandboxBackend::Mxc)
            .then(|| microclaw::engine::tool_runtime::mxc::status().err())
            .flatten(),
        docker_cli: command_exists("docker"),
        podman_cli: command_exists("podman"),
        approvals_on,
    };
    let (_, status, detail, fix) = describe_active_shell_sandbox(&facts);
    report.push("sandbox.active", "Shell sandbox", status, detail, fix);
}

fn check_sandbox_config(report: &mut DoctorReport) {
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(err) => {
            report.push(
                "sandbox.config",
                "Sandbox config",
                CheckStatus::Warn,
                format!("config unavailable: {err}"),
                Some("Run `microclaw setup` first.".to_string()),
            );
            return;
        }
    };
    let mode_label = match config.sandbox.mode {
        SandboxMode::Off => "off",
        SandboxMode::All => "all",
        SandboxMode::Auto => "auto",
    };
    report.push(
        "sandbox.mode",
        "Sandbox mode",
        if !matches!(config.sandbox.mode, SandboxMode::Off) {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        format!(
            "mode={} backend={:?} no_network={} require_runtime={} security_profile={} cap_add=[{}]",
            mode_label,
            config.sandbox.backend,
            config.sandbox.no_network,
            config.sandbox.require_runtime,
            config.sandbox.security_profile,
            config.sandbox.cap_add.join(","),
        ),
        if matches!(config.sandbox.mode, SandboxMode::Off) {
            Some("Enable quickly: `microclaw setup --enable-sandbox`.".to_string())
        } else {
            None
        },
    );
}

fn check_docker_runtime(report: &mut DoctorReport) {
    let backend = Config::load()
        .map(|c| c.sandbox.backend)
        .unwrap_or(SandboxBackend::Auto);
    if backend == SandboxBackend::Auto && !command_exists("docker") {
        if let Some(kind) = microclaw::engine::tool_runtime::local_sandbox::detect() {
            report.push(
                "sandbox.local",
                "Local OS sandbox",
                CheckStatus::Pass,
                format!(
                    "backend auto: docker not found on PATH, using the local OS sandbox ({})",
                    kind.name()
                ),
                None,
            );
            return;
        }
    }
    let expected_clis: &[&str] = match backend {
        SandboxBackend::Auto => &["docker"],
        SandboxBackend::Docker => &["docker"],
        SandboxBackend::Podman => &["podman"],
        SandboxBackend::Mxc => {
            let status = microclaw::engine::tool_runtime::mxc::status();
            report.push(
                "sandbox.mxc",
                "MXC",
                if status.is_ok() {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                match status {
                    Ok(exe) => format!("available: {}", exe.display()),
                    Err(reason) => reason.to_string(),
                },
                None,
            );
            return;
        }
        SandboxBackend::Local => {
            let detected = microclaw::engine::tool_runtime::local_sandbox::detect();
            report.push(
                "sandbox.local",
                "Local OS sandbox",
                if detected.is_some() {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                match detected {
                    Some(kind) => format!("available: {}", kind.name()),
                    None => "no working OS sandbox (bubblewrap on Linux, sandbox-exec on macOS)"
                        .to_string(),
                },
                detected
                    .is_none()
                    .then(|| "Install bubblewrap (`bwrap`) and allow unprivileged user namespaces, or use backend: docker.".to_string()),
            );
            return;
        }
    };
    let found_clis = expected_clis
        .iter()
        .copied()
        .filter(|cli| command_exists(cli))
        .collect::<Vec<_>>();
    if found_clis.is_empty() {
        report.push(
            "sandbox.container_cli",
            "Container runtime CLI",
            CheckStatus::Fail,
            format!(
                "no supported runtime CLI found in PATH (tried: {})",
                expected_clis.join(", ")
            ),
            Some("Install Docker or Podman, and ensure the CLI is in PATH.".to_string()),
        );
        return;
    }
    report.push(
        "sandbox.container_cli",
        "Container runtime CLI",
        CheckStatus::Pass,
        format!("found: {}", found_clis.join(", ")),
        None,
    );
    if !runtime_available_for_backend(backend) {
        report.push(
            "sandbox.container_runtime",
            "Container runtime",
            CheckStatus::Fail,
            format!(
                "runtime unavailable for backend {:?} (found cli: {})",
                backend,
                found_clis.join(", ")
            ),
            Some(
                "Start container runtime daemon/service and verify local permissions.".to_string(),
            ),
        );
        return;
    }

    let cli = selected_runtime_cli(backend).unwrap_or(found_clis[0]);
    let output = std::process::Command::new(cli)
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
            report.push(
                "sandbox.container_runtime",
                "Container runtime",
                CheckStatus::Pass,
                format!("running via {cli} (server={version})"),
                None,
            );
        }
        Ok(_) => report.push(
            "sandbox.container_runtime",
            "Container runtime",
            CheckStatus::Pass,
            format!("running via {cli}"),
            None,
        ),
        Err(err) => report.push(
            "sandbox.container_runtime",
            "Container runtime",
            CheckStatus::Pass,
            format!("running via {cli} (version probe skipped: {err})"),
            None,
        ),
    }
}

fn check_sandbox_image(report: &mut DoctorReport) {
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(_) => return,
    };
    let image = config.sandbox.image.trim();
    if image.is_empty() {
        report.push(
            "sandbox.image",
            "Sandbox image",
            CheckStatus::Warn,
            "sandbox.image is empty".to_string(),
            Some("Set sandbox.image to a valid image tag (for example: ubuntu:25.10).".to_string()),
        );
        return;
    }
    let backend = config.sandbox.backend;
    if matches!(backend, SandboxBackend::Local | SandboxBackend::Mxc)
        || (backend == SandboxBackend::Auto
            && selected_runtime_cli(backend).is_none()
            && microclaw::engine::tool_runtime::local_sandbox::detect().is_some())
    {
        // The OS sandboxes use no image.
        return;
    }
    let Some(cli) = selected_runtime_cli(backend) else {
        report.push(
            "sandbox.image",
            "Sandbox image",
            CheckStatus::Warn,
            format!("image={image} (container runtime unavailable, skipped image check)"),
            Some("Install/start Docker or Podman, then pull the configured image.".to_string()),
        );
        return;
    };
    let output = std::process::Command::new(cli)
        .args(["image", "inspect", image])
        .output();
    match output {
        Ok(out) if out.status.success() => report.push(
            "sandbox.image",
            "Sandbox image",
            CheckStatus::Pass,
            format!("{image} is available locally"),
            None,
        ),
        Ok(_) => report.push(
            "sandbox.image",
            "Sandbox image",
            CheckStatus::Warn,
            format!("{image} is not present locally"),
            Some(format!("Pull image: `{cli} pull {image}`")),
        ),
        Err(err) => report.push(
            "sandbox.image",
            "Sandbox image",
            CheckStatus::Warn,
            format!("failed to check image '{image}': {err}"),
            Some(format!("Pull image manually: `{cli} pull {image}`")),
        ),
    }
}

fn check_mount_allowlist(report: &mut DoctorReport) {
    let config = match Config::load() {
        Ok(cfg) => cfg,
        Err(_) => return,
    };
    let allowlist = config
        .sandbox
        .mount_allowlist_path
        .map(PathBuf::from)
        .or_else(default_mount_allowlist_path);
    let Some(path) = allowlist else {
        report.push(
            "sandbox.mount_allowlist",
            "Mount allowlist",
            CheckStatus::Miss,
            "no allowlist path configured".to_string(),
            Some("Set sandbox.mount_allowlist_path to an external file with one allowed root path per line.".to_string()),
        );
        return;
    };
    if path.exists() {
        let has_entries = std::fs::read_to_string(&path)
            .ok()
            .map(|s| {
                s.lines()
                    .map(str::trim)
                    .any(|line| !line.is_empty() && !line.starts_with('#'))
            })
            .unwrap_or(false);
        report.push(
            "sandbox.mount_allowlist",
            "Mount allowlist",
            if has_entries {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            format!("allowlist file: {}", path.display()),
            if has_entries {
                None
            } else {
                Some("Add at least one allowed root path to the allowlist file.".to_string())
            },
        );
    } else {
        report.push(
            "sandbox.mount_allowlist",
            "Mount allowlist",
            CheckStatus::Miss,
            format!("allowlist file not found: {}", path.display()),
            Some("Create the file and list one allowed root path per line.".to_string()),
        );
    }
}

fn default_mount_allowlist_path() -> Option<PathBuf> {
    user_home_dir().map(|h| h.join(".microclaw/sandbox-mount-allowlist.txt"))
}

fn print_report(report: &DoctorReport) {
    println!("MicroClaw Doctor");
    println!(
        "Environment: os={} arch={} wsl={}",
        report.platform, report.arch, report.in_wsl
    );
    println!();

    let mut prev_optional: Option<bool> = None;
    for check in &report.checks {
        let is_optional = check.status == CheckStatus::Miss;
        if let Some(prev) = prev_optional {
            if prev != is_optional {
                println!();
            }
        }
        prev_optional = Some(is_optional);

        let id_label = if check.status == CheckStatus::Miss {
            format!("optional, {}", check.id)
        } else {
            check.id.clone()
        };

        println!(
            "[{} {:<4}] {:<28} ({}) {}",
            check.status.as_emoji(),
            check.status.as_label(),
            check.title,
            id_label,
            check.detail
        );
        if let Some(fix) = &check.fix {
            println!("        fix: {}", fix);
        }
    }

    let (pass, miss, warn, fail) = report.summary();
    println!();
    println!(
        "Summary: pass={} miss={} warn={} fail={}",
        pass, miss, warn, fail
    );
    if fail > 0 {
        println!("Doctor exit code: 2 (hard failures present)");
    } else {
        println!("Doctor exit code: 0");
    }
}

fn current_platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "unknown"
    }
}

fn is_wsl() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }

    if std::env::var_os("WSL_INTEROP").is_some() || std::env::var_os("WSL_DISTRO_NAME").is_some() {
        return true;
    }

    if let Ok(content) = std::fs::read_to_string("/proc/version") {
        let lower = content.to_ascii_lowercase();
        return lower.contains("microsoft") || lower.contains("wsl");
    }

    false
}

fn user_home_dir() -> Option<PathBuf> {
    if cfg!(target_os = "windows") {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    } else {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

fn path_contains(dir: &Path) -> bool {
    let Ok(path_var) = std::env::var("PATH") else {
        return false;
    };

    let want = normalize_path_for_compare(dir);
    for entry in std::env::split_paths(&path_var) {
        if normalize_path_for_compare(&entry) == want {
            return true;
        }
    }
    false
}

fn normalize_path_for_compare(path: &Path) -> String {
    let s = path
        .to_string_lossy()
        .trim()
        .trim_end_matches(['/', '\\'])
        .to_string();
    if cfg!(target_os = "windows") {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

fn command_exists(command: &str) -> bool {
    if command.trim().is_empty() {
        return false;
    }

    let path_var = std::env::var_os("PATH").unwrap_or_default();

    #[cfg(target_os = "windows")]
    let candidates: Vec<String> = {
        let exts = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        let ext_list: Vec<String> = exts
            .split(';')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let mut out = vec![command.to_string()];
        let lower = command.to_ascii_lowercase();
        if !ext_list.iter().any(|ext| lower.ends_with(ext)) {
            for ext in ext_list {
                out.push(format!("{command}{ext}"));
            }
        }
        out
    };

    #[cfg(not(target_os = "windows"))]
    let candidates: Vec<String> = vec![command.to_string()];

    for base in std::env::split_paths(&path_var) {
        for candidate in &candidates {
            let full = base.join(candidate);
            if full.is_file() {
                return true;
            }
        }
    }
    false
}

fn detect_execution_policy() -> Result<String, String> {
    if !cfg!(target_os = "windows") {
        return Ok("NotApplicable".to_string());
    }

    let output = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-ExecutionPolicy -Scope CurrentUser",
        ])
        .output()
        .map_err(|e| e.to_string())?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn classify_execution_policy(policy: &str) -> (CheckStatus, String, Option<String>) {
    let p = policy.trim().to_ascii_lowercase();
    match p.as_str() {
        "remotesigned" | "allsigned" | "bypass" | "unrestricted" => {
            (CheckStatus::Pass, format!("CurrentUser={policy}"), None)
        }
        "undefined" => (
            CheckStatus::Warn,
            format!("CurrentUser={policy}"),
            Some(
                "Set execution policy: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`"
                    .into(),
            ),
        ),
        "restricted" => (
            CheckStatus::Fail,
            format!("CurrentUser={policy}"),
            Some("Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` in PowerShell.".into()),
        ),
        _ => (
            CheckStatus::Warn,
            format!("CurrentUser={policy}"),
            Some("Verify policy allows running local install scripts.".into()),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use chrono::Utc;

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::test_support::env_lock()
    }

    #[test]
    fn dir_writable_ok_and_failure() {
        let base = std::env::temp_dir().join(format!(
            "mc_doctor_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        // Fresh nested path is created and written to.
        assert!(check_dir_writable(&base.join("sub")).is_ok());
        // A path *under a regular file* can't be made into a directory.
        let file = base.join("afile");
        std::fs::write(&file, b"x").unwrap();
        assert!(check_dir_writable(&file.join("nope")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn auth_error_classification() {
        // Provider rejections → auth (Fail).
        assert!(looks_like_auth_error(
            "LLM validation failed: invalid x-api-key"
        ));
        assert!(looks_like_auth_error("HTTP 401 Unauthorized"));
        assert!(looks_like_auth_error("Incorrect API key provided"));
        // Network/transient → not auth (Warn).
        assert!(!looks_like_auth_error("error sending request: dns error"));
        assert!(!looks_like_auth_error("operation timed out"));
    }

    #[test]
    fn test_classify_execution_policy_restricted() {
        let (status, detail, fix) = classify_execution_policy("Restricted");
        assert_eq!(status, CheckStatus::Fail);
        assert!(detail.contains("Restricted"));
        assert!(fix.unwrap().contains("RemoteSigned"));
    }

    #[test]
    fn test_classify_execution_policy_remotesigned() {
        let (status, _detail, fix) = classify_execution_policy("RemoteSigned");
        assert_eq!(status, CheckStatus::Pass);
        assert!(fix.is_none());
    }

    #[test]
    fn test_normalize_path_compare() {
        let p = PathBuf::from("/tmp/abc/");
        let normalized = normalize_path_for_compare(&p);
        assert!(!normalized.ends_with('/'));
    }

    fn facts(platform: &str, mode_all: bool, backend: SandboxBackend) -> SandboxFacts<'_> {
        SandboxFacts {
            platform,
            mode_all,
            mode_auto: false,
            backend,
            local: None,
            mxc_error: None,
            docker_cli: false,
            podman_cli: false,
            approvals_on: true,
        }
    }

    #[test]
    fn test_auto_mode_uses_the_os_sandbox_or_says_there_is_none() {
        use microclaw::engine::tool_runtime::local_sandbox::LocalSandboxKind;
        let mut f = facts("darwin", false, SandboxBackend::Auto);
        f.mode_auto = true;
        f.local = Some(LocalSandboxKind::Seatbelt);
        f.docker_cli = true;
        let (active, status, _, _) = describe_active_shell_sandbox(&f);
        // Auto mode prefers the OS sandbox even when Docker is installed.
        assert_eq!(active, ActiveSandbox::Seatbelt);
        assert_eq!(status, CheckStatus::Pass);
        f.local = None;
        let (active, status, detail, fix) = describe_active_shell_sandbox(&f);
        assert_eq!(active, ActiveSandbox::None);
        assert_eq!(status, CheckStatus::Warn);
        assert!(detail.contains("`auto`"), "{detail}");
        assert!(fix.is_some());
    }

    #[test]
    fn test_active_sandbox_is_named_on_each_platform() {
        use microclaw::engine::tool_runtime::local_sandbox::LocalSandboxKind;
        for (platform, kind, expected) in [
            (
                "darwin",
                LocalSandboxKind::Seatbelt,
                ActiveSandbox::Seatbelt,
            ),
            (
                "linux",
                LocalSandboxKind::Bubblewrap,
                ActiveSandbox::Bubblewrap,
            ),
            ("linux", LocalSandboxKind::Landlock, ActiveSandbox::Landlock),
        ] {
            let mut f = facts(platform, true, SandboxBackend::Local);
            f.local = Some(kind);
            let (active, status, detail, _) = describe_active_shell_sandbox(&f);
            assert_eq!(active, expected);
            assert!(
                detail.starts_with(&format!("active: {}", expected.label())),
                "{detail}"
            );
            assert_ne!(status, CheckStatus::Fail);
        }
        let mut docker = facts("linux", true, SandboxBackend::Auto);
        docker.docker_cli = true;
        assert_eq!(
            describe_active_shell_sandbox(&docker).0,
            ActiveSandbox::Docker
        );
        let mut podman = facts("linux", true, SandboxBackend::Podman);
        podman.podman_cli = true;
        assert_eq!(
            describe_active_shell_sandbox(&podman).0,
            ActiveSandbox::Podman
        );

        // Off: none, with what this machine could use.
        let mut off = facts("darwin", false, SandboxBackend::Auto);
        off.local = Some(LocalSandboxKind::Seatbelt);
        let (active, status, detail, fix) = describe_active_shell_sandbox(&off);
        assert_eq!(active, ActiveSandbox::None);
        assert_eq!(status, CheckStatus::Warn);
        assert!(detail.starts_with("active: none"), "{detail}");
        assert!(fix.unwrap().contains("Seatbelt is available here"));

        // `auto` without Docker: the local OS sandbox.
        let mut auto_local = facts("darwin", true, SandboxBackend::Auto);
        auto_local.local = Some(LocalSandboxKind::Seatbelt);
        let (active, status, _, _) = describe_active_shell_sandbox(&auto_local);
        assert_eq!(
            (active, status),
            (ActiveSandbox::Seatbelt, CheckStatus::Pass)
        );
        let mut auto_docker = auto_local;
        auto_docker.docker_cli = true;
        assert_eq!(
            describe_active_shell_sandbox(&auto_docker).0,
            ActiveSandbox::Docker
        );
        let (active, status, detail, _) =
            describe_active_shell_sandbox(&facts("linux", true, SandboxBackend::Auto));
        assert_eq!((active, status), (ActiveSandbox::None, CheckStatus::Fail));
        assert!(
            detail.contains("neither docker nor a working OS sandbox"),
            "{detail}"
        );

        // Requested but missing: a failure, not a silent downgrade.
        let (active, status, detail, _) =
            describe_active_shell_sandbox(&facts("linux", true, SandboxBackend::Local));
        assert_eq!((active, status), (ActiveSandbox::None, CheckStatus::Fail));
        assert!(detail.contains("no working OS sandbox"), "{detail}");
    }

    #[test]
    fn test_windows_sandbox_statement_names_the_gap_and_the_alternatives() {
        let (active, status, detail, fix) =
            describe_active_shell_sandbox(&facts("windows", false, SandboxBackend::Auto));
        assert_eq!(active, ActiveSandbox::None);
        assert_eq!(status, CheckStatus::Warn);
        assert!(detail.starts_with("active: none"), "{detail}");
        assert!(
            detail.contains("Windows has no OS-level shell sandbox"),
            "{detail}"
        );
        assert!(detail.contains("approval mode is on"), "{detail}");
        let fix = fix.unwrap();
        assert!(fix.contains("Docker backend"), "{fix}");
        assert!(fix.contains("approval mode"), "{fix}");

        // backend: local cannot work on Windows even if requested.
        let mut local = facts("windows", true, SandboxBackend::Local);
        local.approvals_on = false;
        let (active, status, detail, _) = describe_active_shell_sandbox(&local);
        assert_eq!((active, status), (ActiveSandbox::None, CheckStatus::Fail));
        assert!(detail.contains("not available on Windows"), "{detail}");
        assert!(detail.contains("approval mode is OFF"), "{detail}");

        // Docker on Windows is a real sandbox, and the gap is still stated.
        let mut docker = facts("windows", true, SandboxBackend::Docker);
        docker.docker_cli = true;
        let (active, status, detail, _) = describe_active_shell_sandbox(&docker);
        assert_eq!((active, status), (ActiveSandbox::Docker, CheckStatus::Pass));
        assert!(
            detail.contains("Windows has no OS-level shell sandbox"),
            "{detail}"
        );
    }

    #[test]
    fn test_mxc_is_active_or_refuses_commands() {
        for mode_auto in [false, true] {
            let mut mxc = facts("windows", !mode_auto, SandboxBackend::Mxc);
            mxc.mode_auto = mode_auto;
            let (active, status, _, _) = describe_active_shell_sandbox(&mxc);
            assert_eq!((active, status), (ActiveSandbox::Mxc, CheckStatus::Pass));
            mxc.mxc_error = Some("wxc-exec.exe was not found");
            let (active, status, detail, _) = describe_active_shell_sandbox(&mxc);
            assert_eq!((active, status), (ActiveSandbox::None, CheckStatus::Fail));
            assert!(detail.contains("commands are refused"), "{detail}");
            assert!(detail.contains("was not found"), "{detail}");
        }
        // The other Windows messages say how to turn it on.
        let (_, _, _, fix) =
            describe_active_shell_sandbox(&facts("windows", false, SandboxBackend::Auto));
        let fix = fix.unwrap();
        assert!(fix.contains("`sandbox.backend: mxc`"), "{fix}");
        assert!(fix.contains("telemetry"), "{fix}");
    }

    #[test]
    fn test_reports_state_the_active_shell_sandbox() {
        let _guard = env_lock();
        let path = std::env::temp_dir().join(format!(
            "microclaw_doctor_active_{}.yaml",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        Config::test_defaults()
            .save_yaml(path.to_string_lossy().as_ref())
            .unwrap();
        std::env::set_var("MICROCLAW_CONFIG", &path);
        let full = build_report();
        let sandbox = build_sandbox_report();
        std::env::remove_var("MICROCLAW_CONFIG");
        let _ = std::fs::remove_file(path);
        for report in [full, sandbox] {
            let check = report
                .checks
                .iter()
                .find(|c| c.id == "sandbox.active")
                .expect("sandbox.active check");
            assert!(check.detail.starts_with("active: "), "{}", check.detail);
            let json = serde_json::to_value(&report).unwrap();
            assert!(json["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["id"] == "sandbox.active"));
        }
    }

    #[test]
    fn test_build_sandbox_report_has_mode_check() {
        let _guard = env_lock();
        let path = std::env::temp_dir().join(format!(
            "microclaw_doctor_test_{}.yaml",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let cfg = Config::test_defaults();
        cfg.save_yaml(path.to_string_lossy().as_ref()).unwrap();
        std::env::set_var("MICROCLAW_CONFIG", &path);
        let report = build_sandbox_report();
        std::env::remove_var("MICROCLAW_CONFIG");
        let _ = std::fs::remove_file(path);
        assert!(report.checks.iter().any(|c| c.id == "sandbox.mode"));
    }

    #[test]
    fn test_build_sandbox_report_flags_tool_policy_without_rules() {
        let _guard = env_lock();
        let path = std::env::temp_dir().join(format!(
            "microclaw_doctor_tool_policy_{}.yaml",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let mut cfg = Config::test_defaults();
        cfg.tool_policy.mode = crate::tool_guardrails::ToolPolicyMode::Block;
        cfg.save_yaml(path.to_string_lossy().as_ref()).unwrap();
        std::env::set_var("MICROCLAW_CONFIG", &path);
        let report = build_sandbox_report();
        std::env::remove_var("MICROCLAW_CONFIG");
        let _ = std::fs::remove_file(path);

        let check = report
            .checks
            .iter()
            .find(|c| c.id == "security.tool_policy")
            .expect("tool policy check present");
        assert!(matches!(check.status, CheckStatus::Warn));
        assert!(check
            .fix
            .as_deref()
            .is_some_and(|fix| fix.contains("every tool is still permitted")));
    }

    #[test]
    fn test_build_sandbox_report_passes_tool_policy_with_allowlist() {
        let _guard = env_lock();
        let path = std::env::temp_dir().join(format!(
            "microclaw_doctor_tool_policy_ok_{}.yaml",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let mut cfg = Config::test_defaults();
        cfg.tool_policy.mode = crate::tool_guardrails::ToolPolicyMode::Block;
        cfg.tool_policy.allow_tools = vec!["read_file".to_string()];
        cfg.save_yaml(path.to_string_lossy().as_ref()).unwrap();
        std::env::set_var("MICROCLAW_CONFIG", &path);
        let report = build_sandbox_report();
        std::env::remove_var("MICROCLAW_CONFIG");
        let _ = std::fs::remove_file(path);

        let check = report
            .checks
            .iter()
            .find(|c| c.id == "security.tool_policy")
            .expect("tool policy check present");
        assert!(matches!(check.status, CheckStatus::Pass));
        assert!(check.detail.contains("allow_tools=read_file"));
    }

    #[test]
    fn test_build_report_has_web_fetch_validation_checks() {
        let _guard = env_lock();
        let path = std::env::temp_dir().join(format!(
            "microclaw_doctor_webfetch_{}.yaml",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let mut cfg = Config::test_defaults();
        cfg.web_fetch_validation.enabled = true;
        cfg.web_fetch_validation.strict_mode = true;
        cfg.web_fetch_url_validation.enabled = true;
        cfg.web_fetch_url_validation.denylist_hosts = vec!["example.com".to_string()];
        cfg.save_yaml(path.to_string_lossy().as_ref()).unwrap();
        std::env::set_var("MICROCLAW_CONFIG", &path);

        let report = build_report();

        std::env::remove_var("MICROCLAW_CONFIG");
        let _ = std::fs::remove_file(path);

        assert!(report
            .checks
            .iter()
            .any(|c| c.id == "web_fetch.content_validation"));
        assert!(report.checks.iter().any(|c| c.id == "web_fetch.url_policy"));
    }

    #[test]
    fn test_build_report_flags_invalid_bash_dangerous_pattern() {
        let _guard = env_lock();
        let path = std::env::temp_dir().join(format!(
            "microclaw_doctor_bash_{}.yaml",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let mut cfg = Config::test_defaults();
        cfg.bash_dangerous_patterns = vec!["[unclosed".to_string()];
        cfg.save_yaml(path.to_string_lossy().as_ref()).unwrap();
        std::env::set_var("MICROCLAW_CONFIG", &path);

        let report = build_report();

        std::env::remove_var("MICROCLAW_CONFIG");
        let _ = std::fs::remove_file(path);

        let bash_check = report
            .checks
            .iter()
            .find(|c| c.id == "bash.dangerous_patterns")
            .expect("bash.dangerous_patterns check should exist");
        assert!(matches!(bash_check.status, CheckStatus::Fail));
        assert!(bash_check.detail.contains("invalid"));
    }

    #[test]
    fn test_build_report_warns_when_user_model_disabled() {
        let _guard = env_lock();
        let path = std::env::temp_dir().join(format!(
            "microclaw_doctor_user_model_{}.yaml",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let mut cfg = Config::test_defaults();
        cfg.user_model_max_chars = 0;
        cfg.save_yaml(path.to_string_lossy().as_ref()).unwrap();
        std::env::set_var("MICROCLAW_CONFIG", &path);

        let report = build_report();

        std::env::remove_var("MICROCLAW_CONFIG");
        let _ = std::fs::remove_file(path);

        let check = report
            .checks
            .iter()
            .find(|c| c.id == "user_model.max_chars")
            .expect("user_model.max_chars check should exist");
        assert!(matches!(check.status, CheckStatus::Warn));
    }

    #[test]
    fn test_build_report_warns_when_feed_sync_enabled_without_sources() {
        let _guard = env_lock();
        let path = std::env::temp_dir().join(format!(
            "microclaw_doctor_feed_sync_warn_{}.yaml",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let mut cfg = Config::test_defaults();
        cfg.web_fetch_url_validation.feed_sync.enabled = true;
        cfg.web_fetch_url_validation.feed_sync.sources.clear();
        cfg.save_yaml(path.to_string_lossy().as_ref()).unwrap();
        std::env::set_var("MICROCLAW_CONFIG", &path);

        let report = build_report();

        std::env::remove_var("MICROCLAW_CONFIG");
        let _ = std::fs::remove_file(path);

        let check = report
            .checks
            .iter()
            .find(|c| c.id == "web_fetch.feed_sync.sources")
            .expect("web_fetch.feed_sync.sources check missing");
        assert_eq!(check.status, CheckStatus::Warn);
    }

    #[test]
    fn test_build_report_fails_invalid_feed_source_url() {
        let _guard = env_lock();
        let path = std::env::temp_dir().join(format!(
            "microclaw_doctor_feed_sync_invalid_url_{}.yaml",
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let mut cfg = Config::test_defaults();
        cfg.web_fetch_url_validation.feed_sync.enabled = true;
        cfg.web_fetch_url_validation.feed_sync.fail_open = false;
        cfg.web_fetch_url_validation.feed_sync.sources = vec![
            microclaw::engine::tool_runtime::web_fetch::WebFetchFeedSource {
                enabled: true,
                mode: microclaw::engine::tool_runtime::web_fetch::WebFetchFeedMode::Denylist,
                url: "notaurl".to_string(),
                format: microclaw::engine::tool_runtime::web_fetch::WebFetchFeedFormat::Lines,
                refresh_interval_secs: 60,
                timeout_secs: 5,
            },
        ];
        cfg.save_yaml(path.to_string_lossy().as_ref()).unwrap();
        std::env::set_var("MICROCLAW_CONFIG", &path);

        let report = build_report();

        std::env::remove_var("MICROCLAW_CONFIG");
        let _ = std::fs::remove_file(path);

        let check = report
            .checks
            .iter()
            .find(|c| c.id == "web_fetch.feed_sync.source.1")
            .expect("web_fetch.feed_sync.source.1 check missing");
        assert_eq!(check.status, CheckStatus::Fail);
    }

    #[test]
    fn test_migrate_channels_to_accounts_telegram_and_discord() {
        let mut cfg = Config::test_defaults();
        cfg.telegram_bot_token = "tg_token".to_string();
        cfg.bot_username = "tg_bot".to_string();
        cfg.allowed_groups = vec![1, 2];
        cfg.discord_bot_token = Some("dc_token".to_string());
        cfg.discord_allowed_channels = vec![10, 20];
        cfg.discord_no_mention = true;
        cfg.channels.clear();

        let changed = migrate_channels_to_accounts(&mut cfg);
        assert_eq!(changed, 2);

        let telegram = cfg.channels.get("telegram").unwrap();
        let telegram_default = telegram
            .get("default_account")
            .and_then(|v| v.as_str())
            .unwrap();
        assert_eq!(telegram_default, "main");
        let telegram_account = telegram
            .get("accounts")
            .and_then(|v| v.get("main"))
            .unwrap();
        assert_eq!(
            telegram_account
                .get("bot_token")
                .and_then(|v| v.as_str())
                .unwrap(),
            "tg_token"
        );
        assert_eq!(
            telegram_account
                .get("bot_username")
                .and_then(|v| v.as_str())
                .unwrap(),
            "tg_bot"
        );
        assert!(telegram_account
            .get("allowed_groups")
            .and_then(|v| v.as_sequence())
            .is_some());

        let discord = cfg.channels.get("discord").unwrap();
        let discord_account = discord.get("accounts").and_then(|v| v.get("main")).unwrap();
        assert_eq!(
            discord_account
                .get("bot_token")
                .and_then(|v| v.as_str())
                .unwrap(),
            "dc_token"
        );
        assert!(discord_account
            .get("allowed_channels")
            .and_then(|v| v.as_sequence())
            .is_some());
        assert!(discord_account
            .get("no_mention")
            .and_then(|v| v.as_bool())
            .unwrap_or(false));

        assert!(cfg.telegram_bot_token.is_empty());
        assert!(cfg.discord_bot_token.is_none());
        assert!(cfg.allowed_groups.is_empty());
        assert!(cfg.discord_allowed_channels.is_empty());
        assert!(!cfg.discord_no_mention);
    }

    #[test]
    fn test_migrate_channels_to_accounts_is_idempotent() {
        let mut cfg = Config::test_defaults();
        cfg.channels = serde_yaml::from_str(
            r#"
telegram:
  enabled: true
  default_account: "ops"
  accounts:
    ops:
      enabled: true
      bot_token: "already"
"#,
        )
        .unwrap();
        cfg.telegram_bot_token = String::new();

        let changed = migrate_channels_to_accounts(&mut cfg);
        assert_eq!(changed, 0);
        let telegram = cfg.channels.get("telegram").unwrap();
        assert_eq!(
            telegram
                .get("accounts")
                .and_then(|v| v.get("ops"))
                .and_then(|v| v.get("bot_token"))
                .and_then(|v| v.as_str()),
            Some("already")
        );
    }
}
