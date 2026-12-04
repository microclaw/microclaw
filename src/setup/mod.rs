//! `microclaw setup`: a short conversation that leaves a working config.
//!
//! It asks for a model and a place to chat, checks each answer against the
//! real service, and offers everything else as optional sections of a review
//! screen. Run again on an existing config, it shows the current answers as
//! defaults and changes only what the operator edits. `--yes` runs without
//! questions from flags and the environment.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::{Config, SandboxBackend, SandboxMode};
use microclaw::engine::onboarding;
use microclaw::engine::setup::find_provider_preset;
use microclaw::protocol::error::MicroClawError;

mod backup;
mod detect;
mod draft;
mod flow;
mod term;
mod verify;

pub(crate) use verify::validate_llm_credentials;

use draft::{Draft, Persona, Style};
use flow::{Outcome, World};
use term::{Choice, Lang, Stop, Ui};

/// Flags of `microclaw setup`.
#[derive(Debug, Clone, Default)]
pub struct SetupOptions {
    /// No questions: take flags, the environment and the existing config.
    pub yes: bool,
    /// One answer per line instead of the interactive prompts.
    pub plain: bool,
    /// `en` or `zh`.
    pub lang: Option<String>,
    /// Skip the live checks of the model and the chat platforms.
    pub no_verify: bool,
    pub provider: Option<String>,
    /// Name of the environment variable that holds the API key.
    pub api_key_env: Option<String>,
    pub model: Option<String>,
    pub base_url: Option<String>,
    /// Name of the environment variable that holds the Telegram bot token.
    pub telegram_token_env: Option<String>,
    /// Name of the environment variable that holds the Discord bot token.
    pub discord_token_env: Option<String>,
    /// Names of the environment variables that hold the Slack bot token
    /// (`xoxb-…`) and app-level token (`xapp-…`).
    pub slack_bot_token_env: Option<String>,
    pub slack_app_token_env: Option<String>,
    /// `<channel>=<id>`, repeatable.
    pub operators: Vec<String>,
    /// Name of the environment variable that holds a new Web console password.
    pub web_password_env: Option<String>,
    pub data_dir: Option<String>,
    /// `chat` (the bot asks in the first conversation), `default`, or one of
    /// `concise` / `warm` / `playful` / `formal`.
    pub persona: Option<String>,
}

/// What the operator asked for after saving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum After {
    Nothing,
    /// Start the bot in this terminal.
    Start,
    /// Install and start the background service.
    InstallService,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupResult {
    pub saved: bool,
    pub after: After,
    /// Ctrl-C, or the answers ran out: the caller exits with a failure code.
    pub cancelled: bool,
}

/// True when saving `draft` over `before` would write nothing.
fn nothing_to_save(before: &Config, draft: &Draft) -> bool {
    let mut after = before.clone();
    draft.apply(&mut after);
    serde_yaml::to_value(&after).ok() == serde_yaml::to_value(before).ok()
        && draft.persona == Persona::Keep
        && draft.web_password.is_none()
}

fn config_error(message: impl Into<String>) -> MicroClawError {
    MicroClawError::Config(message.into())
}

/// The config to edit: `(what the file holds, is it a new install)`.
fn load_for_edit(path: &Path) -> Result<(Config, bool), MicroClawError> {
    if !path.exists() {
        return Ok((draft::default_config()?, true));
    }
    let shown = path.display().to_string();
    let text = std::fs::read_to_string(path)
        .map_err(|e| config_error(format!("Cannot read {shown}: {e}")))?;
    if text.trim().is_empty() {
        return Ok((draft::default_config()?, true));
    }
    let raw: serde_yaml::Value = serde_yaml::from_str(&text).map_err(|e| {
        config_error(format!(
            "{shown} is not valid YAML ({e}). Fix it, or move it away and run `microclaw setup` again."
        ))
    })?;
    if raw.get("version").is_none() {
        return Err(config_error(format!(
            "{shown} has no `version:` line, so it is from before MicroClaw 1.0. Run `microclaw upgrade --migrate` first, then `microclaw setup`."
        )));
    }
    if let Some(message) = crate::config::config_key_error(&shown, &raw) {
        return Err(config_error(message));
    }
    let config: Config = serde_yaml::from_str(&text).map_err(|e| {
        config_error(format!(
            "{shown} could not be read ({e}). Fix it, or move it away and run `microclaw setup` again."
        ))
    })?;
    Ok((config, false))
}

fn env_value(name: &str) -> Result<String, MicroClawError> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            config_error(format!(
                "The environment variable {name} is empty or not set."
            ))
        })
}

/// Put the flags into the draft. Used by both modes, so a flag is also the
/// default of its question.
fn apply_flags(draft: &mut Draft, options: &SetupOptions) -> Result<(), MicroClawError> {
    if let Some(provider) = options
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let id = microclaw::engine::setup::normalize_setup_provider_id(provider);
        if find_provider_preset(&id).is_none() {
            return Err(config_error(format!(
                "Unknown provider `{provider}`. Use an id from `microclaw setup` (for example anthropic, openai, deepseek, openrouter, ollama) or `custom` with --base-url."
            )));
        }
        if draft.provider != id {
            draft.provider = id.clone();
            draft.api_key.clear();
            draft.model.clear();
            draft.base_url.clear();
        }
    }
    if let Some(name) = options.api_key_env.as_deref() {
        draft.api_key = env_value(name)?;
    }
    if let Some(model) = options.model.as_deref() {
        draft.model = model.trim().to_string();
    }
    if let Some(url) = options.base_url.as_deref() {
        draft.base_url = url.trim().to_string();
    }
    for (platform, name) in [
        ("telegram", options.telegram_token_env.as_deref()),
        ("discord", options.discord_token_env.as_deref()),
    ] {
        let Some(name) = name else { continue };
        let token = env_value(name)?;
        let channel = draft.channel_mut(platform);
        channel.enabled = true;
        if channel.field("bot_token") != token {
            channel.identity.clear();
        }
        channel.set("bot_token", token);
    }
    match (
        options.slack_bot_token_env.as_deref(),
        options.slack_app_token_env.as_deref(),
    ) {
        (Some(bot), Some(app)) => {
            let bot = env_value(bot)?;
            let app = env_value(app)?;
            let channel = draft.channel_mut("slack");
            channel.enabled = true;
            if channel.field("bot_token") != bot || channel.field("app_token") != app {
                channel.identity.clear();
            }
            channel.set("bot_token", bot);
            channel.set("app_token", app);
        }
        (None, None) => {}
        _ => {
            return Err(config_error(
                "Slack needs both tokens: --slack-bot-token-env and --slack-app-token-env.",
            ))
        }
    }
    for entry in &options.operators {
        let Some((channel, id)) = entry.split_once('=') else {
            return Err(config_error(format!(
                "--operator takes <channel>=<id>, for example telegram=123456789 (got `{entry}`)."
            )));
        };
        let channel = channel.trim().to_lowercase();
        if !draft::PLATFORMS.iter().any(|p| p.name == channel) {
            return Err(config_error(format!(
                "--operator: unknown channel `{channel}` (telegram, discord, slack)."
            )));
        }
        let id = id.trim().to_string();
        let operators = &mut draft.channel_mut(&channel).operators;
        if !id.is_empty() && !operators.contains(&id) {
            operators.push(id);
        }
    }
    if let Some(name) = options.web_password_env.as_deref() {
        let password = env_value(name)?;
        if password.chars().count() < 8 {
            return Err(config_error(
                "The Web console password needs at least 8 characters.",
            ));
        }
        draft.web_password = Some(password);
    }
    if let Some(dir) = options.data_dir.as_deref() {
        draft.data_dir = detect::expand_home(dir.trim())
            .to_string_lossy()
            .to_string();
    }
    if let Some(persona) = options.persona.as_deref() {
        draft.persona = match persona.trim().to_ascii_lowercase().as_str() {
            "chat" => Persona::AskInChat,
            "default" | "keep" => Persona::Keep,
            other => match Style::parse(other) {
                Some(style) => Persona::Written(draft::PersonaAnswers {
                    bot_name: String::new(),
                    user_name: String::new(),
                    style,
                }),
                None => {
                    return Err(config_error(format!(
                        "--persona takes chat, default, concise, warm, playful or formal (got `{persona}`)."
                    )))
                }
            },
        };
    }
    Ok(())
}

/// `--yes`: fill what the flags left open from the environment, then check.
fn unattended(draft: &mut Draft, world: &World<'_>, lang: Lang) -> Result<(), MicroClawError> {
    if draft.provider.is_empty() {
        let ready = detect::ready_providers(world.env, world.logins);
        let Some(first) = ready.first() else {
            return Err(config_error(
                "No model provider: pass --provider (with --api-key-env), or set a key such as ANTHROPIC_API_KEY, OPENAI_API_KEY or DEEPSEEK_API_KEY.",
            ));
        };
        draft.provider = first.provider.clone();
        draft.api_key = first.key.clone();
        println!("Using {} ({}).", draft.provider_label(), first.source);
    }
    if draft.api_key.is_empty() {
        if let Some((name, key)) = detect::key_in_env(&draft.provider, world.env) {
            draft.api_key = key;
            println!("Using the key in {name}.");
        }
    }
    let problems = draft.problems(lang);
    if !problems.is_empty() {
        return Err(config_error(problems.join("\n")));
    }
    if world.verify {
        (world.model_check)(draft).map_err(|reason| {
            config_error(format!(
                "The test request to {} failed: {reason}\n(--no-verify saves without this check.)",
                draft.effective_model()
            ))
        })?;
        draft.model_checked = true;
        println!("{} answered.", draft.effective_model());
        let telegram = draft.channel("telegram").clone();
        if telegram.enabled && !telegram.multi_account && telegram.identity.is_empty() {
            let name = verify::telegram_me(&world.endpoints, telegram.field("bot_token")).map_err(
                |reason| config_error(format!("Telegram refused the bot token: {reason}")),
            )?;
            println!("Telegram bot @{name}.");
            draft.channel_mut("telegram").identity = format!("@{name}");
        }
        let discord = draft.channel("discord").clone();
        if discord.enabled && !discord.multi_account && discord.identity.is_empty() {
            let token = discord.field("bot_token");
            let name = verify::discord_me(&world.endpoints, token).map_err(|reason| {
                config_error(format!("Discord refused the bot token: {reason}"))
            })?;
            println!("Discord bot {name}.");
            draft.channel_mut("discord").identity = name;
            if let Ok(app) = verify::discord_app(&world.endpoints, token) {
                if !app.message_content {
                    println!("Warning: Message Content Intent is off; the bot still connects, but in a server it only reads messages that mention it until it is turned on (discord.com/developers → Bot).");
                }
                if !app.in_a_server {
                    println!("Add the bot to a server: {}", app.invite_url());
                }
            }
        }
        let slack = draft.channel("slack").clone();
        if slack.enabled && !slack.multi_account && slack.identity.is_empty() {
            let bot = verify::slack_bot(&world.endpoints, slack.field("bot_token"))
                .map_err(|reason| config_error(format!("Slack refused the bot token: {reason}")))?;
            verify::slack_socket(&world.endpoints, slack.field("app_token")).map_err(|reason| {
                config_error(format!(
                    "Slack refused the {}",
                    flow::slack_app_token_reason(&reason, lang)
                ))
            })?;
            println!("Slack bot {}.", bot.identity);
            let missing = bot.missing_scopes();
            if !missing.is_empty() {
                println!(
                    "Warning: the Slack bot token lacks these scopes: {} (api.slack.com/apps → OAuth & Permissions).",
                    missing.join(", ")
                );
            }
            draft.channel_mut("slack").identity = bot.identity;
        }
    }
    Ok(())
}

/// What was written, for the closing lines.
struct Saved {
    path: PathBuf,
    backup: Option<String>,
    notes: Vec<String>,
}

/// Write the draft: config file, personality files, Web password.
fn persist(
    path: &Path,
    before: &Config,
    draft: &Draft,
    is_new: bool,
    lang: Lang,
) -> Result<Saved, MicroClawError> {
    let mut after = before.clone();
    draft.apply(&mut after);
    let backup = backup::create_config_backup(path)?;
    draft.save(path, before, &after)?;

    // The file must be one `microclaw start` accepts.
    let loaded = Config::load_from_path(path).map_err(|e| {
        let restore = match &backup {
            Some(b) => format!(" The previous file is at {b}."),
            None => String::new(),
        };
        config_error(format!("The saved config does not load: {e}.{restore}"))
    })?;

    let mut notes = Vec::new();
    let data_dir = loaded.data_root_dir().to_string_lossy().to_string();
    std::fs::create_dir_all(&data_dir)?;
    match &draft.persona {
        Persona::Keep => {}
        Persona::AskInChat => {
            onboarding::request(&data_dir)?;
            notes.push(
                lang.pick(
                    "In your first private chat the bot will ask its name, yours, and how it should talk.",
                    "第一次私聊时，机器人会问它叫什么、怎么称呼你、以及怎么说话。",
                )
                .to_string(),
            );
        }
        Persona::Written(answers) => {
            let soul = onboarding::write_soul(
                &data_dir,
                &onboarding::PersonaAnswers {
                    assistant_name: answers.bot_name.clone(),
                    user_name: answers.user_name.clone(),
                    style: answers.style.id().to_string(),
                    notes: String::new(),
                },
            )?;
            onboarding::cancel(&data_dir);
            notes.push(format!(
                "{} {}",
                lang.pick("Personality written to", "人格已写入"),
                detect::tilde(&soul)
            ));
        }
    }

    if let Some(password) = &draft.web_password {
        let stored = (|| -> Result<(), MicroClawError> {
            let db = crate::db::Database::new(&loaded.runtime_data_dir())?;
            db.upsert_auth_password_hash(&crate::web::hash_operator_password(password))?;
            db.revoke_all_auth_sessions()?;
            Ok(())
        })();
        match stored {
            Ok(()) => notes.push(
                lang.pick(
                    "Web console password stored (existing sessions were signed out).",
                    "Web 控制台密码已保存（已有登录会话已退出）。",
                )
                .to_string(),
            ),
            Err(e) => notes.push(format!(
                "{}: {e}",
                lang.pick(
                    "The Web console password could not be stored",
                    "Web 控制台密码未能保存"
                )
            )),
        }
    } else if is_new && draft.web {
        notes.push(
            lang.pick(
                "Web console password: `helloworld` (works from this machine only; change it under Settings).",
                "Web 控制台密码：`helloworld`（仅本机可用；可在设置里修改）。",
            )
            .to_string(),
        );
    }

    Ok(Saved {
        path: path.to_path_buf(),
        backup,
        notes,
    })
}

fn closing_lines(saved: &Saved, draft: &Draft, lang: Lang) -> Vec<String> {
    let mut lines = vec![format!(
        "{} {}",
        lang.pick("Saved", "已保存"),
        saved.path.display()
    )];
    if let Some(backup) = &saved.backup {
        lines.push(format!(
            "{} {backup}",
            lang.pick("Previous version kept at", "旧版本保留在")
        ));
    }
    lines.extend(saved.notes.iter().cloned());
    let mut places = Vec::new();
    if draft.web {
        let host = if draft.web_host == "0.0.0.0" {
            "127.0.0.1"
        } else {
            draft.web_host.as_str()
        };
        places.push(format!("http://{host}:{}", draft.web_port));
    }
    for platform in draft.enabled_platforms() {
        let channel = draft.channel(platform.name);
        if platform.name == "telegram" && !channel.identity.is_empty() {
            places.push(format!(
                "https://t.me/{}",
                channel.identity.trim_start_matches('@')
            ));
        } else {
            places.push(platform.label.to_string());
        }
    }
    if !places.is_empty() {
        lines.push(format!(
            "{}{}",
            lang.pick("Once it runs, talk to it at ", "启动后可以在这里和它对话："),
            places.join(" · ")
        ));
    }
    lines
}

fn ask_what_next<U: Ui>(ui: &mut U, is_new: bool) -> After {
    let l = ui.lang();
    let choices = [
        Choice::new(
            l.pick("Start it now, in this terminal", "现在就在这个终端里启动"),
            "microclaw start",
        ),
        Choice::new(
            l.pick("Install it as a background service", "安装为后台服务"),
            "microclaw gateway install",
        ),
        Choice::new(
            if is_new {
                l.pick("Not now", "暂不启动")
            } else {
                l.pick(
                    "Nothing (restart the bot to apply the changes)",
                    "不用（重启机器人后生效）",
                )
            },
            "",
        ),
    ];
    let default = if is_new { 0 } else { 2 };
    match ui.select(l.pick("What next?", "接下来？"), &choices, default) {
        Ok(0) => After::Start,
        Ok(1) => After::InstallService,
        _ => After::Nothing,
    }
}

fn setup_with<U: Ui>(
    ui: &mut U,
    options: &SetupOptions,
    path: &Path,
    world: &mut World<'_>,
) -> Result<SetupResult, MicroClawError> {
    let (before, is_new) = load_for_edit(path)?;
    world.is_new = is_new;
    let mut draft = if is_new {
        Draft::fresh(&before)
    } else {
        Draft::from_config(&before)
    };
    apply_flags(&mut draft, options)?;
    let none = SetupResult {
        saved: false,
        after: After::Nothing,
        cancelled: false,
    };
    let cancelled = SetupResult {
        cancelled: true,
        ..none
    };

    if options.yes {
        let lang = ui.lang();
        unattended(&mut draft, world, lang)?;
        if !is_new && nothing_to_save(&before, &draft) {
            println!("{}", lang.pick("Nothing changed.", "没有改动。"));
            return Ok(none);
        }
        let saved = persist(path, &before, &draft, is_new, lang)?;
        for line in closing_lines(&saved, &draft, lang) {
            println!("{line}");
        }
        return Ok(SetupResult {
            saved: true,
            after: After::Nothing,
            cancelled: false,
        });
    }

    if is_new && options.lang.is_none() {
        let choices = [Choice::new("English", ""), Choice::new("中文", "")];
        let default = usize::from(ui.lang() == Lang::Zh);
        match ui.select("Language / 语言", &choices, default) {
            Ok(index) => ui.set_lang(if index == 1 { Lang::Zh } else { Lang::En }),
            Err(stop) => {
                ui.say("Setup cancelled; nothing was saved.");
                return Ok(if stop == Stop::Cancel {
                    cancelled
                } else {
                    none
                });
            }
        }
    }
    let l = ui.lang();
    if !is_new {
        ui.say(&format!(
            "{} {}",
            l.pick("Editing", "正在编辑"),
            path.display()
        ));
    }

    match flow::converse(ui, &mut draft, world) {
        Ok(Outcome::Save) => {}
        outcome => {
            let l = ui.lang();
            ui.say(l.pick(
                "Setup cancelled; nothing was saved.",
                "已取消设置，没有保存任何内容。",
            ));
            return Ok(if outcome == Err(Stop::Cancel) {
                cancelled
            } else {
                none
            });
        }
    }

    let l = ui.lang();
    let unchanged = !is_new && nothing_to_save(&before, &draft);
    if unchanged {
        ui.ok(l.pick("Nothing changed.", "没有改动。"));
        return Ok(none);
    }
    let saved = persist(path, &before, &draft, is_new, l)?;
    ui.section(l.pick("Done", "完成"));
    let lines = closing_lines(&saved, &draft, l);
    ui.ok(&lines[0]);
    ui.say(&lines[1..].join("\n"));
    let after = ask_what_next(ui, is_new);
    if after == After::Nothing {
        ui.say(l.pick(
            "Start it with `microclaw start`. Check the setup any time with `microclaw doctor`.",
            "用 `microclaw start` 启动。随时可以用 `microclaw doctor` 检查配置。",
        ));
    }
    Ok(SetupResult {
        saved: true,
        after,
        cancelled: false,
    })
}

fn run_blocking(options: SetupOptions) -> Result<SetupResult, MicroClawError> {
    let path = Config::config_path_for_setup();
    let lang = match options.lang.as_deref().map(str::trim) {
        Some("zh") | Some("zh-CN") | Some("cn") => Lang::Zh,
        Some("en") => Lang::En,
        Some(other) => {
            return Err(config_error(format!(
                "--lang takes en or zh (got `{other}`)."
            )))
        }
        None => Lang::from_env(),
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut world = World {
        endpoints: verify::Endpoints::default(),
        env: &detect::process_env,
        logins: true,
        verify: !options.no_verify,
        model_check: &flow::live_model_check,
        cwd,
        agents: detect::coding_agents(),
        is_new: false,
        claim_wait: Duration::from_secs(180),
    };
    if !options.yes && !options.plain && term::interactive_terminal() {
        let mut ui = term::TermUi::new(lang);
        let result = setup_with(&mut ui, &options, &path, &mut world);
        let _ = std::io::stdout().flush();
        result
    } else {
        let mut ui = term::stdio_line_ui(lang);
        setup_with(&mut ui, &options, &path, &mut world)
    }
}

/// Run setup. The prompts and their HTTP checks are blocking, so they get
/// their own thread (the caller is usually inside the async runtime).
pub fn run_setup(options: SetupOptions) -> Result<SetupResult, MicroClawError> {
    std::thread::spawn(move || run_blocking(options))
        .join()
        .map_err(|_| config_error("setup crashed"))?
}

/// Can setup talk to a person here? (False under a service manager, in a
/// container without a TTY, or with piped input.)
pub fn can_prompt() -> bool {
    term::interactive_terminal()
}

pub fn enable_sandbox_in_config() -> Result<String, MicroClawError> {
    let Some(path) = Config::resolve_config_path()? else {
        return Err(MicroClawError::Config(
            "No microclaw.config.yaml found. Run `microclaw setup` first.".to_string(),
        ));
    };
    let mut cfg = Config::load()?;
    let before_cfg = cfg.clone();
    cfg.sandbox.mode = SandboxMode::All;
    // `auto`: Docker when it runs, otherwise the local OS sandbox
    // (Seatbelt on macOS, bubblewrap or Landlock on Linux).
    cfg.sandbox.backend = SandboxBackend::Auto;
    cfg.sandbox.no_network = true;
    cfg.sandbox.require_runtime = true;
    crate::config_persistence::save_config_delta_preserving_comments(&path, &before_cfg, &cfg)?;
    Ok(path.to_string_lossy().to_string())
}

#[cfg(test)]
mod tests;
