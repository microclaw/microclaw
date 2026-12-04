use argon2::password_hash::{rand_core::OsRng, PasswordHashString, SaltString};
use argon2::{Argon2, PasswordHasher};
use clap::{Args, CommandFactory, Parser, Subcommand};
use microclaw_server::config::Config;
use microclaw_server::error::MicroClawError;
use microclaw_server::{
    builtin_skills, db, doctor, eval, gateway, hooks, logging, mcp, memory, runtime, setup, skills,
};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use tracing::info;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const LONG_ABOUT: &str = concat!(
    "\x1b[1mMicroClaw v",
    env!("CARGO_PKG_VERSION"),
    "\x1b[22m\n",
    "\x1b[1mWebsite:\x1b[22m https://microclaw.org\n",
    "\x1b[1mGitHub:\x1b[22m https://github.com/microclaw/microclaw\n",
    "\x1b[1mDiscord:\x1b[22m https://discord.gg/eGzEaP6TzR\n",
    "\n",
    "\x1b[1mQuick Start:\x1b[22m\n",
    "  1) microclaw setup\n",
    "  2) microclaw doctor\n",
    "  3) microclaw start\n",
    "\n",
    "Once running, send \x1b[1m/help\x1b[22m in any chat to list the in-chat commands.",
);

const EXAMPLES: &str = concat!(
    "\x1b[1mExamples:\x1b[22m\n",
    "  microclaw setup                 Create or edit microclaw.config.yaml\n",
    "  microclaw doctor                Run preflight checks\n",
    "  microclaw config check          Validate the config file (typos, schema)\n",
    "  microclaw doctor --online       Also test your API key/model with a live request\n",
    "  microclaw doctor delivery       Inspect durable delivery and retry health\n",
    "  microclaw start                 Start the bot on the enabled channels\n",
    "  microclaw skill audit           Audit local skills (duplicates, stale, thin)\n",
    "  microclaw skill validate <dir>  Check skills against the Agent Skills spec\n",
    "  microclaw audit verify          Verify the tamper-evident audit log\n",
    "  microclaw eval <file|dir>       Evaluate recorded session trajectories\n",
    "  microclaw eval replay|compaction|dream|proactive|persona|subagent  Replay suites with a score table (live or --offline)\n",
    "  microclaw canary <model>        Probe a candidate model before switching config\n",
    "  microclaw canary providers      Run the provider regression matrix (keys from env)\n",
    "\n",
    "Run 'microclaw <command> --help' for command-specific options.",
);

#[derive(Debug, Parser)]
#[command(
    name = "microclaw",
    version = VERSION,
    about = LONG_ABOUT,
    after_help = EXAMPLES,
    after_long_help = EXAMPLES,
)]
struct Cli {
    /// Explicit config file path (absolute or relative)
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<MainCommand>,
}

#[derive(Debug, Subcommand)]
enum MainCommand {
    /// Start runtime (enabled channels)
    Start,
    /// Serve Agent Client Protocol (ACP) over stdio
    Acp,
    /// Run a single prompt headlessly and print the reply (for scripts/CI)
    Run(RunCommand),
    /// Set up or change the configuration by answering a few questions
    Setup(SetupCommand),
    /// Preflight diagnostics
    #[command(disable_help_flag = true)]
    Doctor {
        /// Use `microclaw doctor --help` for options and examples.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage service (install/start/stop/status/logs)
    Gateway {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage ClawHub skills (search/install/list/inspect)
    Skill {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage runtime hooks (list/info/enable/disable)
    Hooks {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage Web UI configurations
    Web(WebCommand),
    /// Validate the config file (syntax, typos, schema)
    #[command(name = "config")]
    ConfigCmd(ConfigCheckCommand),
    /// Evaluate recorded session trajectories (CI gate; no LLM call)
    Eval(EvalCommand),
    /// Probe a candidate model with live calls before switching `model:`
    Canary(CanaryCommand),
    /// Inspect and verify the tamper-evident audit log
    Audit(AuditCommand),
    /// Re-embed active memories (requires `sqlite-vec` feature)
    Reembed,
    /// Long-term memory store tools (copy between SQLite and Postgres)
    Memory(MemoryCommand),
    /// Upgrade MicroClaw: install the latest release, or check / migrate /
    /// roll back this installation's config and data
    Upgrade(UpgradeCommand),
    /// Show version
    Version,
}

#[derive(Debug, Args)]
#[command(after_help = "\x1b[1mExamples:\x1b[22m\n  \
    microclaw run -p \"summarize docs/README.md\"\n  \
    microclaw run -p \"run the tests\" --json | jq .response")]
struct RunCommand {
    /// The prompt to run
    #[arg(short = 'p', long = "prompt", value_name = "TEXT")]
    prompt: String,
    /// Emit a JSON envelope ({"ok":..., "response":..., "chat_id":...})
    /// instead of plain text
    #[arg(long)]
    json: bool,
    /// Reuse a named headless session instead of the default one, so
    /// consecutive runs share conversation context
    #[arg(long, value_name = "NAME")]
    session: Option<String>,
}

#[derive(Debug, Args)]
struct MemoryCommand {
    #[command(subcommand)]
    action: MemoryAction,
}

#[derive(Debug, Subcommand)]
enum MemoryAction {
    /// Copy every memory store table to another store. Rows are matched by
    /// id, so the copy can be repeated; nothing is deleted from the source.
    #[command(after_help = "\x1b[1mExamples:\x1b[22m\n  \
        microclaw memory migrate --to postgres --dry-run\n  \
        microclaw memory migrate --to postgres --url postgres://user@host/db\n  \
        microclaw memory migrate --to sqlite")]
    Migrate(MemoryMigrateArgs),
}

#[derive(Debug, Args)]
struct MemoryMigrateArgs {
    /// Target store: `postgres` (copy local SQLite into Postgres) or
    /// `sqlite` (copy Postgres back into the local SQLite database)
    #[arg(long, value_parser = ["postgres", "sqlite"])]
    to: String,
    /// Postgres URL (`postgres://…` or `env:NAME`); defaults to
    /// `memory.postgres.url` from the config
    #[arg(long, value_name = "URL")]
    url: Option<String>,
    /// Only count the rows on both sides
    #[arg(long)]
    dry_run: bool,
    /// Print the report as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
#[command(after_help = "\x1b[1mExamples:\x1b[22m\n  \
    microclaw config check                      Validate microclaw.config.yaml\n  \
    microclaw --config /etc/mc.yaml config check")]
struct ConfigCheckCommand {
    #[command(subcommand)]
    action: ConfigCheckAction,
}

#[derive(Debug, Subcommand)]
enum ConfigCheckAction {
    /// Validate the config file: YAML syntax with line numbers, unknown keys
    /// with did-you-mean suggestions, full schema + value validation.
    Check,
}

#[derive(Debug, Args)]
#[command(after_help = "\x1b[1mExamples:\x1b[22m\n  \
    microclaw eval session.json                 Check one recorded session\n  \
    microclaw eval docs/test/eval-fixtures      Check every fixture in a directory\n  \
    microclaw eval fixtures --strict-tool-errors --json\n  \
    microclaw eval replay                       Replay suite against DeepSeek (DEEPSEEK_API_KEY)\n  \
    microclaw eval compaction --markdown s3.md  Compaction key-fact suite, Markdown score table\n  \
    microclaw eval replay --offline             Deterministic offline run (no key, CI)")]
struct EvalCommand {
    /// Path to a session fixture (.json) or a directory of fixtures, or
    /// `replay` / `compaction` / `dream` / `proactive` / `persona` / `subagent` to run a replay suite
    path: String,
    /// Replay suites: use the deterministic offline model (no key needed)
    #[arg(long)]
    offline: bool,
    /// Replay suites: provider-matrix row of the live model (default deepseek-chat)
    #[arg(long)]
    row: Option<String>,
    /// Replay suites: run only these cases (comma-separated ids)
    #[arg(long, value_delimiter = ',')]
    cases: Vec<String>,
    /// Replay suites: also write the Markdown score table to this file
    #[arg(long)]
    markdown: Option<String>,
    /// Maximum allowed tool calls per session before flagging
    #[arg(long, default_value_t = 100)]
    max_tool_calls: usize,
    /// Flag a stuck loop when the same tool + arguments is called this many times
    #[arg(long, default_value_t = 3)]
    max_repeats: usize,
    /// Flag this many consecutive tool errors as a failure
    #[arg(long, default_value_t = 3)]
    max_error_streak: usize,
    /// Treat tool errors in the trajectory as a failure
    #[arg(long)]
    strict_tool_errors: bool,
    /// Emit a JSON report instead of human-readable text
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
#[command(after_help = "\x1b[1mExamples:\x1b[22m\n  \
    microclaw canary claude-sonnet-5            Probe a candidate before switching model:\n  \
    microclaw canary gpt-5.6 --json             Machine-readable probe report\n  \
    microclaw canary gpt-5.6 --skip-baseline    Probe only the candidate\n  \
    microclaw canary providers                  Provider regression matrix (keys from env)\n  \
    microclaw canary providers --only deepseek-chat --markdown matrix.md")]
struct CanaryCommand {
    /// Candidate model id to probe (uses the configured provider/credentials),
    /// or `providers` to run the provider regression matrix
    model: String,
    /// Skip probing the currently configured model as a baseline
    #[arg(long)]
    skip_baseline: bool,
    /// Emit a JSON report instead of human-readable text
    #[arg(long)]
    json: bool,
    /// `canary providers`: also write the Markdown report to this file
    #[arg(long, value_name = "FILE")]
    markdown: Option<PathBuf>,
    /// `canary providers`: run only these rows (comma-separated row ids)
    #[arg(long, value_delimiter = ',', value_name = "ROWS")]
    only: Vec<String>,
    /// `canary providers`: run only these cases (comma-separated case ids)
    #[arg(long, value_delimiter = ',', value_name = "CASES")]
    cases: Vec<String>,
}

#[derive(Debug, Args)]
#[command(after_help = "\x1b[1mExamples:\x1b[22m\n  \
    microclaw audit verify                 Check the audit log hasn't been tampered with\n  \
    microclaw audit list --kind auth       Show recent auth events\n  \
    microclaw audit list --limit 100")]
struct AuditCommand {
    #[command(subcommand)]
    action: AuditAction,
}

#[derive(Debug, Subcommand)]
enum AuditAction {
    /// Verify the tamper-evident hash chain over the audit log
    Verify,
    /// List recent audit-log entries
    List {
        /// Filter by event kind (e.g. `auth`, `tool`, `hook`)
        #[arg(long)]
        kind: Option<String>,
        /// Maximum number of entries to show
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

#[derive(Debug, Args)]
struct SetupCommand {
    /// Enable sandbox mode in config
    #[arg(long)]
    enable_sandbox: bool,
    /// No questions: take flags, the environment and the existing config
    #[arg(short = 'y', long)]
    yes: bool,
    /// Suppress follow-up tips
    #[arg(long)]
    quiet: bool,
    /// One answer per line instead of the interactive prompts
    #[arg(long)]
    plain: bool,
    /// Language of the questions: en or zh
    #[arg(long, value_name = "LANG")]
    lang: Option<String>,
    /// Save without the live checks of the model and the chat platforms
    #[arg(long)]
    no_verify: bool,
    /// Model provider id (anthropic, openai, deepseek, openrouter, ollama, custom, ...)
    #[arg(long, value_name = "ID")]
    provider: Option<String>,
    /// Environment variable that holds the provider's API key
    #[arg(long, value_name = "VAR")]
    api_key_env: Option<String>,
    /// Model name (default: the provider's first model)
    #[arg(long, value_name = "NAME")]
    model: Option<String>,
    /// API base URL, for `custom` and self-hosted providers
    #[arg(long, value_name = "URL")]
    base_url: Option<String>,
    /// Environment variable that holds a Telegram bot token (turns Telegram on)
    #[arg(long, value_name = "VAR")]
    telegram_token_env: Option<String>,
    /// Environment variable that holds a Discord bot token (turns Discord on)
    #[arg(long, value_name = "VAR")]
    discord_token_env: Option<String>,
    /// Environment variable that holds a Slack bot token, xoxb-… (turns
    /// Slack on; needs --slack-app-token-env too)
    #[arg(long, value_name = "VAR")]
    slack_bot_token_env: Option<String>,
    /// Environment variable that holds a Slack app-level token, xapp-…
    #[arg(long, value_name = "VAR")]
    slack_app_token_env: Option<String>,
    /// Owner of the bot on a channel, as <channel>=<id> (repeatable)
    #[arg(long = "operator", value_name = "CHANNEL=ID")]
    operators: Vec<String>,
    /// Environment variable that holds a new Web console password
    #[arg(long, value_name = "VAR")]
    web_password_env: Option<String>,
    /// Where the bot keeps its data
    #[arg(long, value_name = "DIR")]
    data_dir: Option<String>,
    /// Personality: chat (the bot asks in the first conversation), default,
    /// concise, warm, playful or formal
    #[arg(long, value_name = "CHOICE")]
    persona: Option<String>,
}

impl SetupCommand {
    fn options(&self) -> setup::SetupOptions {
        setup::SetupOptions {
            yes: self.yes,
            plain: self.plain,
            lang: self.lang.clone(),
            no_verify: self.no_verify,
            provider: self.provider.clone(),
            api_key_env: self.api_key_env.clone(),
            model: self.model.clone(),
            base_url: self.base_url.clone(),
            telegram_token_env: self.telegram_token_env.clone(),
            discord_token_env: self.discord_token_env.clone(),
            slack_bot_token_env: self.slack_bot_token_env.clone(),
            slack_app_token_env: self.slack_app_token_env.clone(),
            operators: self.operators.clone(),
            web_password_env: self.web_password_env.clone(),
            data_dir: self.data_dir.clone(),
            persona: self.persona.clone(),
        }
    }
}

#[derive(Debug, Args)]
#[command(after_help = "\x1b[1mExamples:\x1b[22m\n  \
    microclaw upgrade --dry-run          # what would change here? (exit 0 nothing, 1 action needed, 2 cannot upgrade)\n  \
    microclaw upgrade --migrate          # back up, then rewrite the config and migrate the database\n  \
    microclaw upgrade --rollback         # restore the newest backup\n  \
    microclaw upgrade                    # download and install the latest release")]
struct UpgradeCommand {
    /// Report what upgrading to this version changes for the current config
    /// and data directory, without changing anything
    #[arg(long, conflicts_with_all = ["migrate", "rollback", "list_backups"])]
    dry_run: bool,
    /// Take a backup, apply the mechanical config fixes and run the database
    /// migrations
    #[arg(long, conflicts_with_all = ["rollback", "list_backups"])]
    migrate: bool,
    /// Restore the newest backup from <data_dir>/backups, or the named one
    #[arg(long, value_name = "BACKUP", num_args = 0..=1, default_missing_value = "")]
    rollback: Option<String>,
    /// List the backups in <data_dir>/backups
    #[arg(long)]
    list_backups: bool,
    /// Print the dry-run report as JSON
    #[arg(long, requires = "dry_run")]
    json: bool,
}

#[derive(Debug, Args)]
struct WebCommand {
    #[command(subcommand)]
    action: Option<WebAction>,
}

#[derive(Debug, Subcommand)]
enum WebAction {
    /// Set the exact new password (min 8 chars)
    Password { value: String },
    /// Generate and set a random password
    PasswordGenerate,
    /// Clear password hash and revoke sessions (test/reset)
    PasswordClear,
}

fn print_version() {
    println!("microclaw {VERSION}");
}

/// `microclaw upgrade --dry-run | --migrate | --rollback | --list-backups`.
/// Returns the process exit code.
fn handle_upgrade_data_cli(cmd: &UpgradeCommand) -> i32 {
    use microclaw_server::upgrade;
    if cmd.dry_run {
        return match upgrade::dry_run() {
            Ok(report) => {
                if cmd.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "exit_code": report.exit_code(),
                            "report": report,
                        }))
                        .unwrap_or_default()
                    );
                } else {
                    print!("{}", report.render());
                }
                report.exit_code()
            }
            Err(e) => {
                eprintln!("upgrade check failed: {e}");
                2
            }
        };
    }
    if cmd.list_backups {
        let listed = Config::resolve_config_path()
            .ok()
            .flatten()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .and_then(|text| serde_yaml::from_str::<Config>(&text).ok())
            .map(|config| upgrade::list_backups(&config.data_root_dir()))
            .unwrap_or_default();
        if listed.is_empty() {
            println!("No backups found.");
        }
        for backup in listed.iter().rev() {
            println!(
                "{}  (schema v{}, MicroClaw {} -> {}; {})",
                backup.name(),
                backup.manifest.schema_from,
                backup.manifest.app_from,
                backup.manifest.app_to,
                backup.manifest.reason
            );
        }
        return 0;
    }
    if let Some(name) = &cmd.rollback {
        let name = Some(name.as_str()).filter(|n| !n.is_empty());
        return match upgrade::rollback(name) {
            Ok(outcome) => {
                println!("Restored backup {}:", outcome.backup.name());
                for path in &outcome.restored {
                    println!("  {path}");
                }
                if outcome.will_migrate_again {
                    println!(
                        "The restored data is at schema v{} (MicroClaw {}). This binary ({}) migrates it again at the next start.",
                        outcome.backup.manifest.schema_from,
                        outcome.backup.manifest.app_from,
                        upgrade::APP_VERSION
                    );
                    println!(
                        "To keep running MicroClaw {}, install it before starting:\n  {}",
                        outcome.backup.manifest.app_from, outcome.install_command
                    );
                }
                0
            }
            Err(e) => {
                eprintln!("rollback failed: {e}");
                2
            }
        };
    }
    // --migrate
    match upgrade::migrate() {
        Ok(outcome) => {
            match &outcome.backup {
                Some(backup) => println!("Backup: {}", backup.dir.display()),
                None => println!("Backup: not needed (nothing to change)"),
            }
            for change in &outcome.config_changes {
                println!("Config: {change}");
            }
            match outcome.schema_from {
                Some(from) if from < outcome.schema_to => {
                    println!(
                        "Database: migrated schema v{from} -> v{}",
                        outcome.schema_to
                    )
                }
                Some(from) => println!("Database: schema v{from} (current)"),
                None => println!("Database: none yet"),
            }
            let code = outcome.remaining.exit_code();
            if code == 0 {
                println!(
                    "Done: nothing left to do. Roll back with `microclaw upgrade --rollback`."
                );
            } else {
                println!("\nStill open after the automatic part:\n");
                print!("{}", outcome.remaining.render());
            }
            code
        }
        Err(e) => {
            eprintln!("upgrade failed: {e}");
            2
        }
    }
}

fn handle_upgrade_cli() -> anyhow::Result<()> {
    let repo = "microclaw/microclaw";
    println!("Current version: {VERSION}");
    println!("Upgrading from latest release of {repo}...");

    let status = match std::env::consts::OS {
        "windows" => {
            let script_url = format!("https://raw.githubusercontent.com/{repo}/main/install.ps1");
            let current_pid = std::process::id();
            ProcessCommand::new("powershell")
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    &format!(
                        "$script = (iwr '{url}' -UseBasicParsing).Content; \
                         $scriptPath = Join-Path $env:TEMP ('microclaw-install-' + [guid]::NewGuid().ToString() + '.ps1'); \
                         Set-Content -Path $scriptPath -Value $script; \
                         Start-Process powershell -WindowStyle Hidden -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File', $scriptPath, '-SkipRun', '-WaitForPid', '{pid}')",
                        url = script_url,
                        pid = current_pid
                    ),
                ])
                .status()
                .map_err(|e| anyhow::anyhow!("failed to run powershell installer: {e}"))?
        }
        _ => {
            let script_url = format!("https://raw.githubusercontent.com/{repo}/main/install.sh");
            let cmd = format!(
                "(curl -fsSL '{url}' || wget -qO- '{url}') | bash -s -- --skip-run",
                url = script_url
            );
            ProcessCommand::new("sh")
                .args(["-c", &cmd])
                .status()
                .map_err(|e| anyhow::anyhow!("failed to run shell installer: {e}"))?
        }
    };

    if !status.success() {
        anyhow::bail!(
            "upgrade failed (exit code {:?}). You can retry with install script:\n  macOS/Linux: curl -fsSL https://microclaw.org/install.sh | bash\n  Windows: iwr https://microclaw.org/install.ps1 -UseBasicParsing | iex",
            status.code()
        );
    }

    if std::env::consts::OS == "windows" {
        println!("Upgrade started in the background. Wait a few seconds, then re-run `microclaw version` to verify.");
    } else {
        println!("Upgrade completed. Re-run `microclaw version` to verify.");
        // The binary on disk is the new one now: let it look at this
        // installation and say what the new version changes.
        if let Ok(exe) = std::env::current_exe() {
            let mut check = ProcessCommand::new(exe);
            check.args(["upgrade", "--dry-run"]);
            if let Ok(config) = std::env::var("MICROCLAW_CONFIG") {
                check.env("MICROCLAW_CONFIG", config);
            }
            println!();
            let _ = check.status();
        }
    }
    Ok(())
}

fn print_web_help() {
    println!(
        r#"Manage Web UI Configurations

Usage:
  microclaw web [password <value> | password-generate | password-clear]

Options:
  password <value>      Set the exact new password (min 8 chars)
  password-generate     Generate a random password
  password-clear        Clear password hash and revoke sessions (test/reset)

Notes:
  - Existing Web login sessions are revoked automatically.
  - Restart is not required."#
    );
}

fn make_password_hash(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash: PasswordHashString = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("password hashing failed: {e}"))?
        .serialize();
    Ok(hash.to_string())
}

fn generate_password() -> String {
    let rand = uuid::Uuid::new_v4().simple().to_string();
    format!("mc-{}-{}!", &rand[..6], &rand[6..12])
}

fn handle_web_cli(action: Option<WebAction>) -> anyhow::Result<()> {
    if action.is_none() {
        print_web_help();
        return Ok(());
    }

    if matches!(action, Some(WebAction::PasswordClear)) {
        let config = Config::load()?;
        let runtime_data_dir = config.runtime_data_dir();
        let database = db::Database::new(&runtime_data_dir)?;
        database.clear_auth_password_hash()?;
        let revoked = database.revoke_all_auth_sessions()?;
        println!("Web password cleared.");
        println!("Revoked web sessions: {revoked}");
        println!(
            "State is now uninitialized. On next `microclaw start`, default password bootstrap policy will apply."
        );
        return Ok(());
    }

    let (password, generated) = match action {
        Some(WebAction::PasswordGenerate) => (generate_password(), true),
        Some(WebAction::Password { value }) => (value, false),
        Some(WebAction::PasswordClear) => unreachable!("handled above"),
        None => unreachable!("handled above"),
    };
    let normalized = password.trim().to_string();
    if normalized.len() < 8 {
        anyhow::bail!("password must be at least 8 chars");
    }

    let config = Config::load()?;
    let runtime_data_dir = config.runtime_data_dir();
    let database = db::Database::new(&runtime_data_dir)?;
    let hash = make_password_hash(&normalized)?;
    database.upsert_auth_password_hash(&hash)?;
    let revoked = database.revoke_all_auth_sessions()?;

    println!("Web password reset successfully.");
    println!("Revoked web sessions: {revoked}");
    if generated {
        println!("Generated password: {normalized}");
    }
    Ok(())
}

fn apply_config_override(path: Option<&PathBuf>) -> anyhow::Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    if path.as_os_str().is_empty() {
        anyhow::bail!("--config path cannot be empty");
    }
    let resolved = if path.is_absolute() {
        path.clone()
    } else {
        std::env::current_dir()
            .map_err(|e| anyhow::anyhow!("failed to resolve current directory: {e}"))?
            .join(path)
    };
    std::env::set_var("MICROCLAW_CONFIG", &resolved);
    Ok(())
}

/// Handle `microclaw audit <verify|list>`. Returns the process exit code:
/// 0 when the chain is intact (or for `list`), 1 when tampering is detected.
fn handle_audit_cli(cmd: AuditCommand) -> anyhow::Result<i32> {
    let config = Config::load()?;
    let db = db::Database::new(&config.runtime_data_dir())?;
    match cmd.action {
        AuditAction::Verify => {
            let status = db.verify_audit_chain()?;
            if status.intact {
                println!(
                    "Audit chain intact: {} sealed entr{} verified.",
                    status.sealed_entries,
                    if status.sealed_entries == 1 {
                        "y"
                    } else {
                        "ies"
                    }
                );
                Ok(0)
            } else {
                eprintln!(
                    "Audit chain BROKEN at entry id {}: {}",
                    status.broken_at.unwrap_or(-1),
                    status.reason.as_deref().unwrap_or("unknown"),
                );
                eprintln!(
                    "({} entr{} verified before the break)",
                    status.sealed_entries.saturating_sub(1),
                    if status.sealed_entries.saturating_sub(1) == 1 {
                        "y"
                    } else {
                        "ies"
                    }
                );
                Ok(1)
            }
        }
        AuditAction::List { kind, limit } => {
            let rows = db.list_audit_logs(kind.as_deref(), limit)?;
            if rows.is_empty() {
                println!("No audit-log entries.");
            } else {
                for r in &rows {
                    println!(
                        "[{}] {} {} {} {} target={} {}",
                        r.created_at,
                        r.kind,
                        r.actor,
                        r.action,
                        r.status,
                        r.target.as_deref().unwrap_or("-"),
                        r.detail.as_deref().unwrap_or(""),
                    );
                }
            }
            Ok(0)
        }
    }
}

fn memory_migrate_cli(args: &MemoryMigrateArgs) -> anyhow::Result<i32> {
    use microclaw_server::config::MemoryPostgresConfig;
    use microclaw_server::db::{copy_memory_store, open_postgres_store, StoreEnd};

    let config = Config::load()?;
    let url = match &args.url {
        Some(url) => MemoryPostgresConfig { url: url.clone() }.resolved_url(),
        None => config.memory.postgres.resolved_url(),
    }
    .map_err(|e| anyhow::anyhow!("{e} (pass --url or set memory.postgres.url)"))?;
    let local = db::Database::new(&config.runtime_data_dir())?;
    let pool = open_postgres_store(&url)?;
    let (from, to) = if args.to == "postgres" {
        (StoreEnd::Sqlite(&local), StoreEnd::Postgres(&pool))
    } else {
        (StoreEnd::Postgres(&pool), StoreEnd::Sqlite(&local))
    };
    let report = copy_memory_store(&from, &to, &local, args.dry_run)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Memory store {} {} -> {}",
            if report.dry_run { "dry run" } else { "copy" },
            report.from,
            report.to
        );
        println!(
            "  {:<26} {:>8} {:>8} {:>8}",
            "table", "source", "before", "after"
        );
        for t in &report.tables {
            println!(
                "  {:<26} {:>8} {:>8} {:>8}",
                t.table, t.source_rows, t.target_rows_before, t.target_rows_after
            );
        }
        if !report.dry_run {
            println!("  checked {} memories field by field", report.sampled);
        }
        for m in &report.mismatches {
            println!("  MISMATCH: {m}");
        }
        if !report.dry_run && report.mismatches.is_empty() {
            let backend = if args.to == "postgres" {
                "postgres"
            } else {
                "sqlite"
            };
            println!("\nDone. Next steps:");
            println!("  1. set `memory.backend: {backend}` in the config and restart microclaw");
            println!(
                "  2. run `microclaw reembed` to rebuild the vector index (vectors are not copied)"
            );
            println!("  Writes made to the old store after this copy are not included: stop");
            println!("  microclaw before the copy, or run it again before switching.");
        }
    }
    Ok(if report.mismatches.is_empty() { 0 } else { 1 })
}

async fn reembed_memories() -> anyhow::Result<()> {
    let config = Config::load()?;

    #[cfg(not(feature = "sqlite-vec"))]
    {
        let _ = config;
        anyhow::bail!(
            "sqlite-vec feature not enabled. Rebuild with: cargo build --release --features sqlite-vec"
        );
    }

    #[cfg(feature = "sqlite-vec")]
    {
        use microclaw_server::embedding;
        let runtime_data_dir = config.runtime_data_dir();
        let db = db::Database::new(&runtime_data_dir)?;
        microclaw_server::memory_backend::attach_configured_store(&db, &config)?;

        let provider = embedding::create_provider(&config);
        let provider = match provider {
            Some(p) => p,
            None => {
                eprintln!("No embedding provider configured. Check embedding_provider in config.");
                std::process::exit(1);
            }
        };

        let dim = provider.dimension();
        db.prepare_vector_index(dim)?;
        println!("Embedding provider: {} ({}D)", provider.model(), dim);

        let memories = db.get_all_active_memories()?;
        println!("Re-embedding {} active memories...", memories.len());

        let mut success = 0usize;
        let mut failed = 0usize;
        for (i, (id, content)) in memories.iter().enumerate() {
            match provider.embed(content).await {
                Ok(embedding) => {
                    if let Err(e) = db.upsert_memory_vec(*id, &embedding) {
                        eprintln!("  [{}] DB error: {}", id, e);
                        failed += 1;
                    } else {
                        let _ = db.update_memory_embedding_model(*id, provider.model());
                        success += 1;
                    }
                }
                Err(e) => {
                    eprintln!("  [{}] Embed error: {}", id, e);
                    failed += 1;
                }
            }
            if (i + 1) % 20 == 0 {
                println!(
                    "  Progress: {}/{} (ok={}, fail={})",
                    i + 1,
                    memories.len(),
                    success,
                    failed
                );
            }
        }

        println!("Done! {} embedded, {} failed", success, failed);
        Ok(())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    apply_config_override(cli.config.as_ref())?;

    let mut run_command: Option<RunCommand> = None;
    let launch_mode = match cli.command {
        Some(MainCommand::Start) => Some("start"),
        Some(MainCommand::Acp) => Some("acp"),
        Some(MainCommand::Run(run)) => {
            run_command = Some(run);
            Some("run")
        }
        Some(MainCommand::Gateway { args }) => {
            gateway::handle_gateway_cli(&args)?;
            return Ok(());
        }
        Some(MainCommand::Setup(setup_args)) => {
            if setup_args.enable_sandbox {
                let path = setup::enable_sandbox_in_config()?;
                println!("Sandbox enabled in {path}");
                if !setup_args.yes && !setup_args.quiet {
                    println!(
                        "Tip: run `microclaw doctor sandbox` to see which sandbox is active (Docker, or the local OS sandbox when Docker is not running)."
                    );
                }
                return Ok(());
            } else {
                let result = setup::run_setup(setup_args.options())?;
                if result.cancelled {
                    std::process::exit(130);
                }
                match result.after {
                    setup::After::Start => Some("start"),
                    setup::After::InstallService => {
                        gateway::handle_gateway_cli(&["install".to_string()])?;
                        return Ok(());
                    }
                    setup::After::Nothing => return Ok(()),
                }
            }
        }
        Some(MainCommand::Doctor { args }) => {
            doctor::run_cli(&args)?;
            return Ok(());
        }
        Some(MainCommand::Web(web)) => {
            handle_web_cli(web.action)?;
            return Ok(());
        }
        Some(MainCommand::ConfigCmd(cmd)) => match cmd.action {
            ConfigCheckAction::Check => {
                let code = microclaw_server::config::run_config_check();
                std::process::exit(code);
            }
        },
        Some(MainCommand::Skill { args }) => {
            // `validate` checks skill files and needs no config.
            if args.first().map(String::as_str) == Some("validate") {
                let mut path = None;
                let mut json = false;
                for arg in &args[1..] {
                    match arg.as_str() {
                        "--json" => json = true,
                        other if path.is_none() => path = Some(other.to_string()),
                        other => anyhow::bail!("unexpected argument: {other}"),
                    }
                }
                let Some(path) = path else {
                    anyhow::bail!("usage: microclaw skill validate <path> [--json]");
                };
                std::process::exit(microclaw_server::clawhub::cli::run_validate(&path, json));
            }
            let config = Config::load()?;
            microclaw_server::clawhub::cli::handle_skill_cli(&args, &config).await?;
            return Ok(());
        }
        Some(MainCommand::Hooks { args }) => {
            hooks::handle_hooks_cli(&args).await?;
            return Ok(());
        }
        Some(MainCommand::Canary(canary_args)) => {
            // `canary providers` reads its keys from the environment and
            // needs no config file.
            if canary_args.model == "providers" {
                let code = microclaw_server::provider_matrix::run_providers_cli(
                    microclaw_server::provider_matrix::ProvidersArgs {
                        json: canary_args.json,
                        markdown: canary_args.markdown,
                        only: canary_args.only,
                        cases: canary_args.cases,
                    },
                )
                .await;
                std::process::exit(code);
            }
            let config = Config::load()?;
            let code = microclaw_server::canary::run_canary(
                &config,
                &canary_args.model,
                canary_args.skip_baseline,
                canary_args.json,
            )
            .await;
            std::process::exit(code);
        }
        Some(MainCommand::Eval(eval_args)) => {
            if let Some(suite) = eval::Suite::parse(&eval_args.path) {
                let options = eval::SuiteOptions {
                    offline: eval_args.offline,
                    row: eval_args.row.clone(),
                    cases: eval_args.cases.clone(),
                };
                let code = eval::run_suite_cli(
                    suite,
                    &options,
                    eval_args.json,
                    eval_args.markdown.as_deref(),
                )
                .await?;
                std::process::exit(code);
            }
            let thresholds = eval::EvalThresholds {
                max_tool_calls: eval_args.max_tool_calls,
                strict_tool_errors: eval_args.strict_tool_errors,
                max_repeats: eval_args.max_repeats,
                max_error_streak: eval_args.max_error_streak,
            };
            let code = eval::run_eval(&eval_args.path, &thresholds, eval_args.json)?;
            std::process::exit(code);
        }
        Some(MainCommand::Audit(audit_args)) => {
            let code = handle_audit_cli(audit_args)?;
            std::process::exit(code);
        }
        Some(MainCommand::Reembed) => {
            return reembed_memories().await;
        }
        Some(MainCommand::Memory(cmd)) => match cmd.action {
            MemoryAction::Migrate(args) => {
                std::process::exit(memory_migrate_cli(&args)?);
            }
        },
        Some(MainCommand::Upgrade(cmd)) => {
            if cmd.dry_run || cmd.migrate || cmd.rollback.is_some() || cmd.list_backups {
                std::process::exit(handle_upgrade_data_cli(&cmd));
            }
            handle_upgrade_cli()?;
            return Ok(());
        }
        Some(MainCommand::Version) => {
            print_version();
            return Ok(());
        }
        None => {
            let mut cmd = Cli::command();
            cmd.print_help()?;
            println!();
            return Ok(());
        }
    };

    let config = match Config::load() {
        Ok(c) => c,
        Err(MicroClawError::Config(e)) => {
            // Only a missing file starts setup; a file that exists but does
            // not load is the operator's to fix, never to be overwritten.
            let missing = matches!(Config::resolve_config_path(), Ok(None))
                || !Config::config_path_for_setup().exists();
            if !missing || !setup::can_prompt() {
                eprintln!("Config missing/invalid: {e}");
                if missing {
                    eprintln!("Run `microclaw setup` to create one (or `microclaw setup --yes` with flags, see `microclaw setup --help`).");
                }
                return Err(anyhow::anyhow!("no usable configuration"));
            }
            eprintln!("No configuration yet. Starting setup...");
            let result = setup::run_setup(setup::SetupOptions::default())?;
            if !result.saved {
                return Err(anyhow::anyhow!(
                    "setup was cancelled and there is no configuration"
                ));
            }
            if result.after == setup::After::InstallService {
                gateway::handle_gateway_cli(&["install".to_string()])?;
                return Ok(());
            }
            Config::load()?
        }
        Err(e) => return Err(e.into()),
    };
    info!("Starting MicroClaw bot...");

    let data_root_dir = config.data_root_dir();
    let runtime_data_dir = config.runtime_data_dir();
    let skills_data_dir = config.skills_data_dir();

    if std::env::var("MICROCLAW_GATEWAY").is_ok() {
        logging::init_logging(&runtime_data_dir, config.observability.as_ref())?;
    } else {
        logging::init_console_logging(config.observability.as_ref());
    }

    builtin_skills::ensure_builtin_skills(Path::new(&skills_data_dir))?;

    // Before any schema migration: snapshot the database and the config.
    match microclaw_server::upgrade::backup_before_startup_migration(&config) {
        Ok(Some(backup)) => info!(
            "Upgrade backup written to {} (restore with `microclaw upgrade --rollback`)",
            backup.dir.display()
        ),
        Ok(None) => {}
        Err(e) => {
            return Err(anyhow::anyhow!(
                "refusing to migrate the database without a backup: {e}"
            ))
        }
    }
    let db = db::Database::new(&runtime_data_dir)?;
    db.record_app_version(VERSION)?;
    info!("Database initialized");

    let memory_manager = memory::MemoryManager::new(&runtime_data_dir);
    info!("Memory manager initialized");

    let skill_manager =
        skills::SkillManager::from_skills_and_runtime(&skills_data_dir, &runtime_data_dir)
            .with_config_verification(&config);
    let discovered = skill_manager.discover_skills();
    info!(
        "Skill manager initialized ({} skills discovered)",
        discovered.len()
    );

    // Initialize MCP servers (optional, configured via <data_root>/mcp.json and <data_root>/mcp.d/*.json)
    let mcp_config_paths = mcp::collect_config_paths(&data_root_dir);
    let mcp_manager =
        mcp::McpManager::from_config_paths(&mcp_config_paths, config.mcp_request_timeout_secs())
            .await;
    let mcp_tool_count: usize = mcp_manager.all_tools().len();
    if mcp_tool_count > 0 {
        info!("MCP initialized: {} tools available", mcp_tool_count);
    }

    let mut runtime_config = config.clone();
    runtime_config.data_dir = runtime_data_dir;
    // Keep tool-side skill resolution aligned with the already-resolved skills directory.
    // Otherwise, changing data_dir to runtime/ would make tools default to runtime/skills.
    runtime_config.skills_dir = Some(skills_data_dir);

    match launch_mode {
        Some("start") => {
            runtime::run(
                runtime_config,
                db,
                memory_manager,
                skill_manager,
                mcp_manager,
            )
            .await?;
        }
        Some("acp") => {
            microclaw_server::acp::serve(
                runtime_config,
                db,
                memory_manager,
                skill_manager,
                mcp_manager,
            )
            .await?;
        }
        Some("run") => {
            let run = run_command.expect("run command args resolved above");
            let code = microclaw_server::headless::run_once(
                runtime_config,
                db,
                memory_manager,
                skill_manager,
                mcp_manager,
                run.prompt,
                run.session,
                run.json,
            )
            .await?;
            std::process::exit(code);
        }
        _ => unreachable!("launch mode must be resolved before runtime init"),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{apply_config_override, Cli, MainCommand, UpgradeCommand};
    use clap::Parser;
    use microclaw_server::config::Config;
    use std::path::PathBuf;

    fn unique_temp_dir() -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("microclaw-main-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn cli_parses_global_config_option_for_start() {
        let cli = Cli::parse_from([
            "microclaw",
            "--config",
            "api_test_microclaw.config.yaml",
            "start",
        ]);
        let config = cli
            .config
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        assert_eq!(config, "api_test_microclaw.config.yaml");
        assert!(matches!(cli.command, Some(MainCommand::Start)));
    }

    #[test]
    fn apply_config_override_accepts_relative_path() {
        let base = unique_temp_dir();
        let cfg = base.join("api_test_microclaw.config.yaml");
        std::fs::write(&cfg, "web_enabled: true\n").expect("write config");

        let old_cwd = std::env::current_dir().expect("current_dir");
        let old_cfg = std::env::var("MICROCLAW_CONFIG").ok();
        std::env::set_current_dir(&base).expect("set_current_dir");
        let rel = PathBuf::from("api_test_microclaw.config.yaml");
        apply_config_override(Some(&rel)).expect("apply config override");
        let resolved = std::env::var("MICROCLAW_CONFIG").expect("MICROCLAW_CONFIG");
        assert!(resolved.ends_with("api_test_microclaw.config.yaml"));

        if let Some(v) = old_cfg {
            std::env::set_var("MICROCLAW_CONFIG", v);
        } else {
            std::env::remove_var("MICROCLAW_CONFIG");
        }
        std::env::set_current_dir(old_cwd).expect("restore cwd");
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn runtime_config_keeps_resolved_skills_dir_after_data_dir_swap() {
        let root = unique_temp_dir();
        let mut config: Config = serde_yaml::from_str("{}").expect("default config from yaml");
        config.data_dir = root.to_string_lossy().to_string();

        let runtime_data_dir = config.runtime_data_dir();
        let resolved_skills_dir = config.skills_data_dir();

        let mut runtime_config = config.clone();
        runtime_config.data_dir = runtime_data_dir;
        runtime_config.skills_dir = Some(resolved_skills_dir.clone());

        assert_eq!(runtime_config.skills_data_dir(), resolved_skills_dir);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn cli_parses_upgrade_command() {
        let cli = Cli::parse_from(["microclaw", "upgrade"]);
        assert!(matches!(
            cli.command,
            Some(MainCommand::Upgrade(UpgradeCommand {
                dry_run: false,
                migrate: false,
                rollback: None,
                list_backups: false,
                json: false,
            }))
        ));
        for (args, check) in [
            (
                vec!["microclaw", "upgrade", "--dry-run", "--json"],
                (|c: &UpgradeCommand| c.dry_run && c.json) as fn(&UpgradeCommand) -> bool,
            ),
            (vec!["microclaw", "upgrade", "--migrate"], |c| c.migrate),
            (vec!["microclaw", "upgrade", "--rollback"], |c| {
                c.rollback.as_deref() == Some("")
            }),
            (
                vec![
                    "microclaw",
                    "upgrade",
                    "--rollback",
                    "20261129T000000Z-0.31.0-to-1.0.0",
                ],
                |c| c.rollback.as_deref() == Some("20261129T000000Z-0.31.0-to-1.0.0"),
            ),
        ] {
            match Cli::parse_from(args.clone()).command {
                Some(MainCommand::Upgrade(cmd)) => assert!(check(&cmd), "{args:?}"),
                other => panic!("{args:?} parsed as {other:?}"),
            }
        }
        assert!(Cli::try_parse_from(["microclaw", "upgrade", "--dry-run", "--migrate"]).is_err());
    }
}
