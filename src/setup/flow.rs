//! The questions, in order. Every step reads its defaults from the draft and
//! writes its answers back, so the same step serves a first run and a later
//! edit. Esc goes back one question; from a step's first question it leaves
//! the step.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::codex_auth::{
    is_openai_codex_provider, provider_allows_empty_api_key, resolve_openai_codex_auth,
    resolve_qwen_portal_auth,
};
use microclaw::engine::setup::{
    find_provider_preset, is_placeholder_provider_model_list, ProviderPreset, PROVIDER_PRESETS,
};

use super::detect::{self, CodingAgent, EnvLookup};
use super::draft::{AgentDraft, Draft, Persona, PersonaAnswers, Platform, Style, PLATFORMS};
use super::term::{mask, Ask, Choice, Input, Lang, Stop, Ui};
use super::verify::{self, Endpoints};

/// Sends one tiny request with the draft's provider, key and model.
pub(crate) type ModelCheck<'a> = &'a dyn Fn(&Draft) -> Result<String, String>;

/// Everything outside the terminal that the questions depend on.
pub(crate) struct World<'a> {
    pub endpoints: Endpoints,
    pub env: EnvLookup<'a>,
    /// Look for the Codex / Qwen logins in the home directory.
    pub logins: bool,
    /// Make live requests (off with `--no-verify`).
    pub verify: bool,
    pub model_check: ModelCheck<'a>,
    pub cwd: PathBuf,
    pub agents: Vec<CodingAgent>,
    /// No config file yet.
    pub is_new: bool,
    /// How long to wait for the owner's Telegram message.
    pub claim_wait: Duration,
}

/// The real model check: the draft's credentials, or the login it stands for.
pub(crate) fn live_model_check(draft: &Draft) -> Result<String, String> {
    let provider = draft.provider.to_lowercase();
    let (key, account) = if is_openai_codex_provider(&provider) {
        let auth = resolve_openai_codex_auth("").map_err(|e| e.to_string())?;
        (auth.bearer_token, auth.account_id)
    } else if provider == "qwen-portal" && draft.api_key.trim().is_empty() {
        let auth = resolve_qwen_portal_auth("").map_err(|e| e.to_string())?;
        (auth.bearer_token, None)
    } else {
        (draft.api_key.clone(), None)
    };
    let base_url = draft.base_url.clone();
    let model = draft.model.clone();
    // Blocking HTTP: keep it off any async runtime thread.
    std::thread::spawn(move || {
        verify::validate_llm_credentials(&provider, &key, &base_url, "", &model, account.as_deref())
    })
    .join()
    .map_err(|_| "the check crashed".to_string())?
    .map_err(|e| {
        e.to_string()
            .trim_start_matches("Config error: ")
            .trim_start_matches("LLM validation failed: ")
            .to_string()
    })
}

/// The sections of the review screen, in the order a first run asks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Model,
    Channels,
    Persona,
    Agent,
    Storage,
}

pub(crate) const SECTIONS: [Section; 5] = [
    Section::Model,
    Section::Channels,
    Section::Persona,
    Section::Agent,
    Section::Storage,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Save,
    Quit,
}

fn key_page(provider: &str) -> &'static str {
    match provider {
        "anthropic" => "https://console.anthropic.com/settings/keys",
        "openai" => "https://platform.openai.com/api-keys",
        "deepseek" => "https://platform.deepseek.com/api_keys",
        "google" => "https://aistudio.google.com/apikey",
        "openrouter" => "https://openrouter.ai/keys",
        "moonshot" => "https://platform.moonshot.cn/console/api-keys",
        "zhipu" => "https://open.bigmodel.cn/usercenter/apikeys",
        "groq" => "https://console.groq.com/keys",
        "xai" => "https://console.x.ai",
        "mistral" => "https://console.mistral.ai/api-keys",
        "aimlapi" => "https://aimlapi.com/app/keys",
        "martllm" => "https://martllm.com/signup?ref=agent:microclaw&next=/dashboard/keys",
        _ => "",
    }
}

/// Providers in the order the list shows them: the common ones, then the rest.
fn provider_order() -> Vec<&'static ProviderPreset> {
    let mut list: Vec<&ProviderPreset> = detect::POPULAR
        .iter()
        .filter_map(|id| find_provider_preset(id))
        .collect();
    for preset in PROVIDER_PRESETS {
        if !list.iter().any(|p| p.id == preset.id) {
            list.push(preset);
        }
    }
    list
}

fn needs_base_url(preset: Option<&ProviderPreset>) -> bool {
    match preset {
        None => true,
        Some(p) => {
            p.id == "custom"
                || p.default_base_url.contains("localhost")
                || p.default_base_url.contains("127.0.0.1")
                || p.default_base_url.contains("YOUR-")
        }
    }
}

fn url_check(lang: Lang) -> impl Fn(&str) -> Result<(), String> {
    move |value: &str| {
        if !(value.starts_with("http://") || value.starts_with("https://")) {
            return Err(lang
                .pick(
                    "Start with http:// or https://",
                    "需要以 http:// 或 https:// 开头",
                )
                .to_string());
        }
        if value.contains("YOUR-") {
            return Err(lang
                .pick(
                    "Replace the YOUR-… part with your own value.",
                    "请把 YOUR-… 部分换成你自己的值。",
                )
                .to_string());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModelAt {
    Shortcut,
    Provider,
    Key,
    BaseUrl,
    Model,
    Check,
}

pub(crate) fn model_step<U: Ui>(ui: &mut U, draft: &mut Draft, world: &World<'_>) -> Ask<()> {
    let l = ui.lang();
    ui.section(l.pick("Model", "模型"));
    let ready = detect::ready_providers(world.env, world.logins);
    let original = draft.clone();
    let mut at = ModelAt::Shortcut;
    // Where "back" from the provider-specific questions leads.
    let mut came_from_shortcut = false;
    loop {
        match at {
            ModelAt::Shortcut => {
                let mut choices = Vec::new();
                // 0 = keep current (when there is one)
                let has_current = !draft.provider.is_empty();
                if has_current {
                    choices.push(Choice::new(
                        format!(
                            "{} {} · {}",
                            l.pick("Keep", "保持"),
                            draft.provider_label(),
                            draft.effective_model()
                        ),
                        l.pick("change only the key or the model", "只改 key 或模型"),
                    ));
                }
                let offered: Vec<&detect::ReadyProvider> = ready
                    .iter()
                    .filter(|r| !(has_current && r.provider == draft.provider))
                    .collect();
                for found in &offered {
                    let label = find_provider_preset(&found.provider)
                        .map(|p| p.label)
                        .unwrap_or(found.provider.as_str());
                    choices.push(Choice::new(
                        format!("{} {label}", l.pick("Use", "使用")),
                        format!("{} {}", l.pick("found", "已发现"), found.source),
                    ));
                }
                if choices.is_empty() {
                    at = ModelAt::Provider;
                    continue;
                }
                choices.push(Choice::new(
                    l.pick("Choose another provider…", "选择其他服务商…"),
                    "",
                ));
                let picked = ui.select(
                    l.pick(
                        "Which model should the bot think with?",
                        "机器人用哪个模型？",
                    ),
                    &choices,
                    0,
                )?;
                came_from_shortcut = true;
                if has_current && picked == 0 {
                    at = ModelAt::Key;
                } else if picked == choices.len() - 1 {
                    at = ModelAt::Provider;
                } else {
                    let found = offered[picked - usize::from(has_current)];
                    if draft.provider != found.provider {
                        draft.model.clear();
                        draft.base_url.clear();
                    }
                    draft.provider = found.provider.clone();
                    draft.api_key = found.key.clone();
                    draft.model_checked = false;
                    at = ModelAt::Model;
                }
            }
            ModelAt::Provider => {
                let list = provider_order();
                let choices: Vec<Choice> = list
                    .iter()
                    .map(|p| {
                        let hint = match detect::key_in_env(p.id, world.env) {
                            Some((name, _)) => format!("{} · {name}", p.id),
                            None => p.id.to_string(),
                        };
                        Choice::new(p.label, hint)
                    })
                    .collect();
                let default = list
                    .iter()
                    .position(|p| p.id == draft.provider)
                    .unwrap_or(0);
                match ui.select(l.pick("Model provider", "模型服务商"), &choices, default) {
                    Ok(index) => {
                        let id = list[index].id;
                        if draft.provider != id {
                            draft.provider = id.to_string();
                            draft.model.clear();
                            draft.base_url.clear();
                            draft.api_key = if original.provider == id {
                                original.api_key.clone()
                            } else {
                                detect::key_in_env(id, world.env)
                                    .map(|(_, key)| key)
                                    .unwrap_or_default()
                            };
                            draft.model_checked = false;
                        }
                        at = ModelAt::Key;
                    }
                    Err(Stop::Back) if came_from_shortcut => at = ModelAt::Shortcut,
                    Err(stop) => {
                        *draft = original;
                        return Err(stop);
                    }
                }
            }
            ModelAt::Key => {
                if provider_allows_empty_api_key(&draft.provider) && draft.api_key.is_empty() {
                    if draft.provider == "ollama" {
                        ui.say(l.pick(
                            "Ollama runs on this machine and needs no key.",
                            "Ollama 在本机运行，不需要 key。",
                        ));
                    } else {
                        ui.say(l.pick(
                            "This provider uses the login of its own CLI; no key to type.",
                            "这个服务商使用其命令行工具的登录状态，不需要输入 key。",
                        ));
                    }
                    at = ModelAt::BaseUrl;
                    continue;
                }
                let page = key_page(&draft.provider);
                let help = if page.is_empty() {
                    String::new()
                } else {
                    format!("{} {page}", l.pick("Create one at", "在这里创建："))
                };
                let keep = if draft.api_key.is_empty() {
                    String::new()
                } else {
                    mask(&draft.api_key)
                };
                let allow_empty = provider_allows_empty_api_key(&draft.provider);
                match ui.input(&Input {
                    question: &format!("{} API key", draft.provider_label()),
                    help: &help,
                    secret: true,
                    keep: &keep,
                    allow_empty,
                    ..Default::default()
                }) {
                    Ok(value) => {
                        if !value.is_empty() && value != draft.api_key {
                            draft.api_key = value;
                            draft.model_checked = false;
                        }
                        at = ModelAt::BaseUrl;
                    }
                    Err(Stop::Back) => at = ModelAt::Provider,
                    Err(stop) => {
                        *draft = original;
                        return Err(stop);
                    }
                }
            }
            ModelAt::BaseUrl => {
                let preset = find_provider_preset(&draft.provider);
                if !needs_base_url(preset) && draft.base_url.is_empty() {
                    at = ModelAt::Model;
                    continue;
                }
                let initial = if draft.base_url.is_empty() {
                    preset.map(|p| p.default_base_url).unwrap_or("").to_string()
                } else {
                    draft.base_url.clone()
                };
                let check = url_check(l);
                match ui.input(&Input {
                    question: l.pick("API base URL", "API 地址（base URL）"),
                    help: l.pick(
                        "The OpenAI-compatible endpoint, usually ending in /v1",
                        "OpenAI 兼容接口地址，通常以 /v1 结尾",
                    ),
                    initial: &initial,
                    validate: Some(&check),
                    ..Default::default()
                }) {
                    Ok(value) => {
                        let default = preset.map(|p| p.default_base_url).unwrap_or("");
                        let value = if value == default {
                            String::new()
                        } else {
                            value
                        };
                        if value != draft.base_url {
                            draft.base_url = value;
                            draft.model_checked = false;
                        }
                        at = ModelAt::Model;
                    }
                    Err(Stop::Back) => at = ModelAt::Key,
                    Err(stop) => {
                        *draft = original;
                        return Err(stop);
                    }
                }
            }
            ModelAt::Model => {
                let preset = find_provider_preset(&draft.provider);
                let known: Vec<&str> = preset
                    .map(|p| p.models.to_vec())
                    .filter(|m| !is_placeholder_provider_model_list(m))
                    .unwrap_or_default();
                let back_to = |draft: &Draft| {
                    if provider_allows_empty_api_key(&draft.provider) && draft.api_key.is_empty() {
                        ModelAt::Provider
                    } else {
                        ModelAt::Key
                    }
                };
                let typed = |ui: &mut U, draft: &Draft| {
                    ui.input(&Input {
                        question: l.pick("Model name", "模型名称"),
                        help: l.pick("Exactly as the provider names it", "按服务商的写法原样填写"),
                        initial: &draft.model,
                        ..Default::default()
                    })
                };
                let answer = if known.is_empty() {
                    typed(ui, draft)
                } else {
                    let mut names: Vec<String> = known.iter().map(|m| m.to_string()).collect();
                    if !draft.model.is_empty() && !names.contains(&draft.model) {
                        names.insert(0, draft.model.clone());
                    }
                    let mut choices: Vec<Choice> = names
                        .iter()
                        .enumerate()
                        .map(|(i, name)| {
                            let hint = if *name == draft.model {
                                l.pick("current", "当前")
                            } else if i == 0 && draft.model.is_empty() {
                                l.pick("recommended", "推荐")
                            } else {
                                ""
                            };
                            Choice::new(name.clone(), hint)
                        })
                        .collect();
                    choices.push(Choice::new(
                        l.pick("Type another model name…", "输入其他模型名…"),
                        "",
                    ));
                    let default = names.iter().position(|n| *n == draft.model).unwrap_or(0);
                    match ui.select(l.pick("Model", "模型"), &choices, default) {
                        Ok(index) if index == names.len() => match typed(ui, draft) {
                            Err(Stop::Back) => continue,
                            other => other,
                        },
                        Ok(index) => Ok(names[index].clone()),
                        Err(stop) => Err(stop),
                    }
                };
                match answer {
                    Ok(model) => {
                        if model != draft.model {
                            draft.model = model;
                            draft.model_checked = false;
                        }
                        at = ModelAt::Check;
                    }
                    Err(Stop::Back) => at = back_to(draft),
                    Err(stop) => {
                        *draft = original;
                        return Err(stop);
                    }
                }
            }
            ModelAt::Check => {
                if !world.verify || draft.model_checked {
                    return Ok(());
                }
                let result = {
                    let _spin = ui.spin(&format!(
                        "{} {}…",
                        l.pick("Asking", "正在请求"),
                        draft.effective_model()
                    ));
                    (world.model_check)(draft)
                };
                match result {
                    Ok(_) => {
                        draft.model_checked = true;
                        ui.ok(&format!(
                            "{} {}",
                            draft.effective_model(),
                            l.pick("answered.", "已正常应答。")
                        ));
                        return Ok(());
                    }
                    Err(reason) => {
                        ui.fail(&format!(
                            "{}: {reason}",
                            l.pick("The test request failed", "测试请求失败")
                        ));
                        let mut choices = vec![];
                        let mut targets = vec![];
                        if !(provider_allows_empty_api_key(&draft.provider)
                            && draft.api_key.is_empty())
                        {
                            choices.push(Choice::new(
                                l.pick("Enter the key again", "重新输入 key"),
                                "",
                            ));
                            targets.push(Some(ModelAt::Key));
                        }
                        choices.push(Choice::new(
                            l.pick("Choose another model", "换一个模型"),
                            "",
                        ));
                        targets.push(Some(ModelAt::Model));
                        choices.push(Choice::new(
                            l.pick("Choose another provider", "换一个服务商"),
                            "",
                        ));
                        targets.push(Some(ModelAt::Provider));
                        choices.push(Choice::new(l.pick("Try again", "重试"), ""));
                        targets.push(Some(ModelAt::Check));
                        choices.push(Choice::new(
                            l.pick("Keep these settings anyway", "仍然使用这些设置"),
                            l.pick(
                                "the bot will not answer until this works",
                                "修好之前机器人无法回复",
                            ),
                        ));
                        targets.push(None);
                        match ui.select(l.pick("What now?", "接下来？"), &choices, 0) {
                            Ok(index) => match targets[index] {
                                Some(next) => {
                                    if next == ModelAt::Key {
                                        // Ask for a new key rather than offer to keep the one that failed.
                                        draft.api_key.clear();
                                    }
                                    at = next;
                                }
                                None => return Ok(()),
                            },
                            Err(Stop::Back) => at = ModelAt::Model,
                            Err(stop) => {
                                *draft = original;
                                return Err(stop);
                            }
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Chat apps
// ---------------------------------------------------------------------------

fn field_label(platform: &Platform, key: &str, lang: Lang) -> String {
    match (platform.name, key) {
        ("telegram", "bot_token") => lang.pick("Telegram bot token", "Telegram bot token").into(),
        ("discord", "bot_token") => lang.pick("Discord bot token", "Discord bot token").into(),
        ("slack", "bot_token") => lang
            .pick("Slack bot token (xoxb-…)", "Slack bot token（xoxb-…）")
            .into(),
        ("slack", "app_token") => lang
            .pick(
                "Slack app-level token (xapp-…)",
                "Slack 应用级 token（xapp-…）",
            )
            .into(),
        _ => key.to_string(),
    }
}

fn field_help(platform: &Platform, key: &str, lang: Lang) -> &'static str {
    match (platform.name, key) {
        ("telegram", "bot_token") => lang.pick(
            "In Telegram, talk to @BotFather, send /newbot, and paste the token it gives you.",
            "在 Telegram 里找 @BotFather，发送 /newbot，把它给的 token 粘贴到这里。",
        ),
        ("discord", "bot_token") => lang.pick(
            "discord.com/developers → your application → Bot → Reset Token. Turn on Message Content Intent there.",
            "discord.com/developers → 你的应用 → Bot → Reset Token，并开启 Message Content Intent。",
        ),
        ("slack", "bot_token") => lang.pick(
            "api.slack.com/apps → your app → OAuth & Permissions → Bot User OAuth Token.",
            "api.slack.com/apps → 你的应用 → OAuth & Permissions → Bot User OAuth Token。",
        ),
        ("slack", "app_token") => lang.pick(
            "Basic Information → App-Level Tokens (scope connections:write); Socket Mode must be on.",
            "Basic Information → App-Level Tokens（权限 connections:write），并开启 Socket Mode。",
        ),
        _ => "",
    }
}

fn field_check(platform: &Platform, key: &str, lang: Lang) -> impl Fn(&str) -> Result<(), String> {
    let name = platform.name;
    let key = key.to_string();
    move |value: &str| {
        let ok = match (name, key.as_str()) {
            ("telegram", "bot_token") => {
                let mut parts = value.splitn(2, ':');
                let id = parts.next().unwrap_or("");
                let rest = parts.next().unwrap_or("");
                !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()) && rest.len() >= 10
            }
            ("slack", "bot_token") => value.starts_with("xoxb-"),
            ("slack", "app_token") => value.starts_with("xapp-"),
            _ => !value.contains(char::is_whitespace),
        };
        if ok {
            return Ok(());
        }
        Err(match (name, key.as_str()) {
            ("telegram", _) => lang.pick(
                "A bot token looks like 123456789:AA… (digits, a colon, then letters).",
                "bot token 的格式是 123456789:AA…（数字、冒号、再一串字母）。",
            ),
            ("slack", "bot_token") => lang.pick(
                "The bot token starts with xoxb-.",
                "bot token 以 xoxb- 开头。",
            ),
            ("slack", "app_token") => lang.pick(
                "The app-level token starts with xapp-.",
                "应用级 token 以 xapp- 开头。",
            ),
            _ => lang.pick("This cannot contain spaces.", "不能包含空格。"),
        }
        .to_string())
    }
}

/// Check the platform credentials. `Ok(identity)` or the platform's reason.
fn check_platform(
    platform: &Platform,
    draft: &Draft,
    world: &World<'_>,
    lang: Lang,
) -> Result<String, String> {
    let channel = draft.channel(platform.name);
    match platform.name {
        "telegram" => verify::telegram_me(&world.endpoints, channel.field("bot_token"))
            .map(|name| format!("@{name}")),
        "discord" => verify::discord_me(&world.endpoints, channel.field("bot_token")),
        "slack" => {
            let bot = verify::slack_bot(&world.endpoints, channel.field("bot_token"))
                .map_err(|reason| format!("bot token: {reason}"))?;
            verify::slack_socket(&world.endpoints, channel.field("app_token"))
                .map_err(|reason| slack_app_token_reason(&reason, lang))?;
            Ok(bot.identity)
        }
        _ => Ok(String::new()),
    }
}

/// Slack's reason for refusing the app-level token, with what to do.
pub(crate) fn slack_app_token_reason(reason: &str, lang: Lang) -> String {
    let hint = match reason {
        "not_allowed_token_type" => lang.pick(
            " (this is not an app-level token; it starts with xapp- and is under Basic Information → App-Level Tokens)",
            "（这不是应用级 token；应用级 token 以 xapp- 开头，在 Basic Information → App-Level Tokens 里）",
        ),
        "missing_scope" => lang.pick(
            " (the app-level token needs the connections:write scope)",
            "（应用级 token 需要 connections:write 权限）",
        ),
        _ => "",
    };
    format!("app-level token: {reason}{hint}")
}

/// Scopes a working Slack bot token still lacks. Best effort; a failed
/// lookup says nothing.
fn slack_readiness<U: Ui>(ui: &mut U, draft: &Draft, world: &World<'_>) {
    let l = ui.lang();
    let token = draft.channel("slack").field("bot_token").to_string();
    let Ok(bot) = verify::slack_bot(&world.endpoints, &token) else {
        return;
    };
    let missing = bot.missing_scopes();
    if !missing.is_empty() {
        ui.warn(&format!(
            "{} {}. {}",
            l.pick(
                "The bot token lacks these scopes:",
                "bot token 缺少这些权限："
            ),
            missing.join(", "),
            l.pick(
                "Add them at api.slack.com/apps → your app → OAuth & Permissions → Bot Token Scopes, then reinstall the app.",
                "请到 api.slack.com/apps → 你的应用 → OAuth & Permissions → Bot Token Scopes 里添加，然后重新安装应用。",
            )
        ));
    }
}

/// What still stands between a Discord token that works and a bot that
/// answers: the Message Content intent and a server to be in. Best effort;
/// a failed lookup says nothing.
fn discord_readiness<U: Ui>(ui: &mut U, draft: &Draft, world: &World<'_>) {
    let l = ui.lang();
    let token = draft.channel("discord").field("bot_token").to_string();
    let app = {
        let _spin = ui.spin(l.pick("Checking the bot's settings…", "正在检查 bot 的设置…"));
        verify::discord_app(&world.endpoints, &token)
    };
    let Ok(app) = app else {
        return;
    };
    if !app.message_content {
        ui.warn(l.pick(
            "Message Content Intent is off: the bot still connects, but in a server it only reads messages that mention it. Turn it on at discord.com/developers → your application → Bot → Privileged Gateway Intents.",
            "Message Content Intent 没有开启：bot 仍能连接，但在服务器里只能读到提及它的消息。请到 discord.com/developers → 你的应用 → Bot → Privileged Gateway Intents 里打开。",
        ));
    }
    if !app.in_a_server {
        ui.say(l.pick(
            "The bot is in no server yet. Open this link to add it to one (you can only message a bot you share a server with):",
            "这个 bot 还没有加入任何服务器。打开下面的链接把它加进一个服务器（只有和 bot 在同一个服务器里才能给它发消息）：",
        ));
        ui.say(&app.invite_url());
    }
}

/// The Discord account behind a user id, so a mistyped id is caught here
/// and not as a bot that ignores its owner. `Err` = ask again.
fn discord_owner_name(
    draft: &Draft,
    world: &World<'_>,
    id: &str,
    lang: Lang,
) -> Result<String, String> {
    let token = draft.channel("discord").field("bot_token");
    match verify::discord_user(&world.endpoints, token, id) {
        Ok(Some(name)) => Ok(name),
        Ok(None) => Err(lang
            .pick(
                "Discord knows no user with this id. Copy User ID gives a number of 17 to 20 digits.",
                "Discord 上没有这个 ID 的用户。“复制用户 ID”得到的是一串 17 到 20 位的数字。",
            )
            .to_string()),
        // Not reachable right now: keep what was typed.
        Err(_) => Ok(String::new()),
    }
}

fn owner_help(platform: &Platform, lang: Lang) -> &'static str {
    match platform.name {
        "telegram" => lang.pick(
            "Your numeric Telegram user id (ask @userinfobot). Empty = skip.",
            "你的 Telegram 数字 user id（可以问 @userinfobot）。留空 = 跳过。",
        ),
        "discord" => lang.pick(
            "Settings → Advanced → Developer Mode, then right-click yourself → Copy User ID. Empty = skip.",
            "设置 → 高级 → 开发者模式，然后右键自己 → 复制用户 ID。留空 = 跳过。",
        ),
        _ => lang.pick(
            "Your profile → ⋮ → Copy member ID (starts with U). Empty = skip.",
            "个人资料 → ⋮ → 复制成员 ID（以 U 开头）。留空 = 跳过。",
        ),
    }
}

/// Wait for a private message to the Telegram bot and offer its sender as
/// the owner. `Ok(None)` = nobody wrote, or the operator skipped.
fn claim_telegram_owner<U: Ui>(
    ui: &mut U,
    draft: &Draft,
    world: &World<'_>,
) -> Ask<Option<verify::TelegramSender>> {
    let l = ui.lang();
    let channel = draft.channel("telegram");
    let token = channel.field("bot_token").to_string();
    let mut offset = match verify::telegram_next_offset(&world.endpoints, &token) {
        Ok(offset) => offset,
        Err(reason) => {
            ui.warn(&format!(
                "{}: {reason}",
                l.pick(
                    "Cannot listen for your message (is the bot already running somewhere?)",
                    "无法等待你的消息（这个 bot 是不是已经在别处运行？）"
                )
            ));
            return Ok(None);
        }
    };
    ui.say(&format!(
        "{} {}",
        l.pick(
            "Open Telegram and send any message to",
            "打开 Telegram，给它发一条任意消息："
        ),
        channel.identity
    ));
    ui.say(l.pick(
        "Whoever writes first becomes the owner: the only account allowed to run commands and change files.",
        "第一个发消息的账号会成为主人：只有主人可以让它执行命令、修改文件。",
    ));
    let deadline = Instant::now() + world.claim_wait;
    loop {
        let mut found = None;
        let mut failed = None;
        let waited = ui.wait(
            l.pick("Waiting for your message…", "正在等待你的消息…"),
            &mut || {
                if Instant::now() >= deadline {
                    return true;
                }
                match verify::telegram_private_sender(&world.endpoints, &token, offset, 1) {
                    Ok((sender, next)) => {
                        offset = next;
                        found = sender;
                        found.is_some()
                    }
                    Err(reason) => {
                        failed = Some(reason);
                        true
                    }
                }
            },
        );
        match waited {
            Err(Stop::Back) => return Ok(None),
            Err(stop) => return Err(stop),
            Ok(()) => {}
        }
        if let Some(reason) = failed {
            ui.warn(&format!(
                "{}: {reason}",
                l.pick("Telegram did not answer", "Telegram 没有响应")
            ));
            return Ok(None);
        }
        let Some(sender) = found else {
            ui.warn(l.pick("No message arrived.", "没有收到消息。"));
            return Ok(None);
        };
        // Acknowledge the update so the running bot does not answer it later.
        let _ = verify::telegram_private_sender(&world.endpoints, &token, offset, 0);
        let who = if sender.username.is_empty() {
            format!("{} (id {})", sender.name, sender.id)
        } else {
            format!("{} (@{}, id {})", sender.name, sender.username, sender.id)
        };
        match ui.confirm(
            &format!(
                "{} {who}{}",
                l.pick("Make", "把"),
                l.pick(" the owner?", " 设为主人？")
            ),
            true,
        ) {
            Ok(true) => return Ok(Some(sender)),
            Ok(false) => {
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                ui.say(l.pick(
                    "Waiting for a message from the right account.",
                    "继续等待正确的账号发来消息。",
                ));
            }
            Err(Stop::Back) => return Ok(None),
            Err(stop) => return Err(stop),
        }
    }
}

fn owner_step<U: Ui>(
    ui: &mut U,
    draft: &mut Draft,
    world: &World<'_>,
    platform: &Platform,
) -> Ask<()> {
    let l = ui.lang();
    let current = draft.channel(platform.name).operators.clone();
    if !current.is_empty() {
        let keep = ui.confirm(
            &format!(
                "{} {}: {}. {}",
                platform.label,
                l.pick("owner", "主人"),
                current.join(", "),
                l.pick("Keep?", "保持不变？")
            ),
            true,
        )?;
        if keep {
            return Ok(());
        }
    }
    let mut owner = String::new();
    let mut owner_name = String::new();
    if platform.name == "telegram" && world.verify && !draft.channel("telegram").identity.is_empty()
    {
        if let Some(sender) = claim_telegram_owner(ui, draft, world)? {
            owner = sender.id.to_string();
        }
    }
    if owner.is_empty() {
        let digits = |value: &str| {
            if value.chars().all(|c| c.is_ascii_digit()) {
                Ok(())
            } else {
                Err(l
                    .pick("A user id is digits only.", "user id 只包含数字。")
                    .to_string())
            }
        };
        let no_space = |value: &str| {
            if value.contains(char::is_whitespace) {
                Err(l
                    .pick("An id has no spaces.", "ID 不包含空格。")
                    .to_string())
            } else {
                Ok(())
            }
        };
        let numeric = matches!(platform.name, "telegram" | "discord");
        let lookup = platform.name == "discord"
            && world.verify
            && !draft.channel("discord").identity.is_empty();
        loop {
            owner = ui.input(&Input {
                question: &match l {
                    Lang::En => format!("Your user id on {}", platform.label),
                    Lang::Zh => format!("你在 {} 上的用户 ID", platform.label),
                },
                help: owner_help(platform, l),
                initial: current.first().map(String::as_str).unwrap_or(""),
                allow_empty: true,
                validate: Some(if numeric { &digits } else { &no_space }),
                ..Default::default()
            })?;
            if owner.is_empty() || !lookup {
                break;
            }
            let found = {
                let _spin = ui.spin(l.pick("Looking up this id…", "正在查询这个 ID…"));
                discord_owner_name(draft, world, &owner, l)
            };
            match found {
                Ok(name) => {
                    owner_name = name;
                    break;
                }
                Err(reason) => ui.fail(&reason),
            }
        }
    }
    let channel = draft.channel_mut(platform.name);
    if owner.is_empty() {
        channel.operators.clear();
        ui.warn(&format!(
            "{} {}",
            platform.label,
            l.pick(
                "has no owner: everyone who can message the bot may use every tool. Set one later with `microclaw setup`.",
                "没有设置主人：任何能给它发消息的人都能使用全部工具。之后可以用 `microclaw setup` 设置。"
            )
        ));
    } else {
        let shown = if owner_name.is_empty() {
            owner.clone()
        } else {
            format!("{owner_name} ({owner})")
        };
        channel.operators = vec![owner];
        ui.ok(&format!(
            "{} {}{shown}",
            platform.label,
            l.pick("owner: ", "主人：")
        ));
    }
    Ok(())
}

/// Credentials, live check and owner of one platform. `Ok(false)` = the
/// operator switched the platform off instead.
fn platform_step<U: Ui>(
    ui: &mut U,
    draft: &mut Draft,
    world: &World<'_>,
    platform: &Platform,
) -> Ask<bool> {
    let l = ui.lang();
    if draft.channel(platform.name).multi_account {
        ui.say(&format!(
            "{} {}",
            platform.label,
            l.pick(
                "has several accounts in the config; edit them in the file or the Web console.",
                "在配置里有多个账号；请在配置文件或 Web 控制台里修改。"
            )
        ));
        return Ok(true);
    }
    'credentials: loop {
        let mut index = 0usize;
        while index < platform.fields.len() {
            let (key, secret) = platform.fields[index];
            let current = draft.channel(platform.name).field(key).to_string();
            let check = field_check(platform, key, l);
            let keep = if secret && !current.is_empty() {
                mask(&current)
            } else {
                String::new()
            };
            let asked = ui
                .input(&Input {
                    question: &field_label(platform, key, l),
                    help: field_help(platform, key, l),
                    initial: if secret { "" } else { &current },
                    secret,
                    keep: &keep,
                    validate: Some(&check),
                    ..Default::default()
                })
                .map(|value| if value.is_empty() { current } else { value });
            match asked {
                Ok(value) => {
                    let channel = draft.channel_mut(platform.name);
                    if channel.field(key) != value {
                        channel.identity.clear();
                    }
                    channel.set(key, value);
                    index += 1;
                }
                Err(Stop::Back) if index > 0 => index -= 1,
                Err(stop) => return Err(stop),
            }
        }

        if world.verify {
            let result = {
                let _spin = ui.spin(&format!(
                    "{} {}…",
                    l.pick("Checking", "正在检查"),
                    platform.label
                ));
                check_platform(platform, draft, world, l)
            };
            match result {
                Ok(identity) => {
                    if !identity.is_empty() {
                        draft.channel_mut(platform.name).identity = identity.clone();
                    }
                    let accepted = l.pick("accepted the credentials", "已接受这些凭证");
                    if identity.is_empty() {
                        ui.ok(&format!("{} {accepted}", platform.label));
                    } else {
                        ui.ok(&format!(
                            "{} {accepted}{}{identity}",
                            platform.label,
                            l.pick(": ", "：")
                        ));
                    }
                    match platform.name {
                        "discord" => discord_readiness(ui, draft, world),
                        "slack" => slack_readiness(ui, draft, world),
                        _ => {}
                    }
                }
                Err(reason) => {
                    ui.fail(&format!(
                        "{} {}: {reason}",
                        platform.label,
                        l.pick("refused the credentials", "拒绝了这些凭证")
                    ));
                    let choices = [
                        Choice::new(l.pick("Enter them again", "重新输入"), ""),
                        Choice::new(l.pick("Keep them anyway", "仍然保留"), ""),
                        Choice::new(
                            format!("{} {}", l.pick("Do not use", "先不用"), platform.label),
                            "",
                        ),
                    ];
                    match ui.select(l.pick("What now?", "接下来？"), &choices, 0)? {
                        0 => {
                            let channel = draft.channel_mut(platform.name);
                            for (key, secret) in platform.fields {
                                if *secret {
                                    channel.set(key, "");
                                }
                            }
                            continue 'credentials;
                        }
                        1 => {}
                        _ => {
                            draft.channel_mut(platform.name).enabled = false;
                            return Ok(false);
                        }
                    }
                }
            }
        }
        break;
    }
    owner_step(ui, draft, world, platform)?;
    Ok(true)
}

pub(crate) fn channels_step<U: Ui>(ui: &mut U, draft: &mut Draft, world: &World<'_>) -> Ask<()> {
    let l = ui.lang();
    ui.section(l.pick("Chat apps", "聊天入口"));
    let original = draft.clone();
    let result = (|| -> Ask<()> {
        loop {
            let mut choices = vec![Choice::new(
                l.pick("Web console", "Web 控制台"),
                l.pick(
                    "chat in your browser, nothing to register",
                    "在浏览器里对话，无需注册",
                ),
            )];
            let mut on = vec![draft.web];
            for platform in PLATFORMS {
                let channel = draft.channel(platform.name);
                let hint = if !channel.identity.is_empty() {
                    channel.identity.clone()
                } else if platform.name == "telegram" {
                    l.pick("easiest to start with", "最容易上手").to_string()
                } else {
                    String::new()
                };
                choices.push(Choice::new(platform.label, hint));
                on.push(channel.enabled);
            }
            let picked = ui.multi_select(
                l.pick(
                    "Where do you want to talk to the bot?",
                    "你想在哪里和机器人对话？",
                ),
                &choices,
                &on,
            )?;
            if !picked.iter().any(|p| *p) {
                ui.warn(l.pick(
                    "Pick at least one, or the bot has nowhere to answer.",
                    "至少选择一个，否则机器人没有地方回复。",
                ));
                continue;
            }
            draft.web = picked[0];
            let mut went_back = false;
            for (i, platform) in PLATFORMS.iter().enumerate() {
                let enabled = picked[i + 1];
                draft.channel_mut(platform.name).enabled = enabled;
                if !enabled {
                    continue;
                }
                match platform_step(ui, draft, world, platform) {
                    Ok(_) => {}
                    Err(Stop::Back) => {
                        went_back = true;
                        break;
                    }
                    Err(stop) => return Err(stop),
                }
            }
            if went_back {
                continue;
            }
            if !draft.web && draft.enabled_platforms().is_empty() {
                ui.warn(l.pick(
                    "Nothing is switched on now. Pick again.",
                    "现在没有任何入口。请重新选择。",
                ));
                continue;
            }
            return Ok(());
        }
    })();
    if result.is_err() {
        *draft = original;
    }
    result
}

/// Port and password of the Web console (asked in the step-by-step mode and
/// from the review screen's storage section).
fn web_details<U: Ui>(ui: &mut U, draft: &mut Draft) -> Ask<()> {
    let l = ui.lang();
    if !draft.web {
        return Ok(());
    }
    let port_check = |value: &str| match value.parse::<u16>() {
        Ok(port) if port >= 1 => Ok(()),
        _ => Err(l
            .pick(
                "A port is a number from 1 to 65535.",
                "端口是 1 到 65535 的数字。",
            )
            .to_string()),
    };
    let port = ui.input(&Input {
        question: l.pick("Web console port", "Web 控制台端口"),
        initial: &draft.web_port.to_string(),
        validate: Some(&port_check),
        ..Default::default()
    })?;
    draft.web_port = port.parse().unwrap_or(draft.web_port);
    let length = |value: &str| {
        if value.chars().count() >= 8 {
            Ok(())
        } else {
            Err(l
                .pick("At least 8 characters.", "至少 8 个字符。")
                .to_string())
        }
    };
    let password = ui.input(&Input {
        question: l.pick("Web console password", "Web 控制台密码"),
        help: l.pick(
            "Empty = leave it. A new install accepts `helloworld`, from this machine only.",
            "留空 = 不修改。新安装默认密码是 `helloworld`，且只能从本机登录。",
        ),
        secret: true,
        password: true,
        allow_empty: true,
        validate: Some(&length),
        ..Default::default()
    })?;
    if !password.is_empty() {
        draft.web_password = Some(password);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Personality
// ---------------------------------------------------------------------------

pub(crate) fn persona_step<U: Ui>(ui: &mut U, draft: &mut Draft, world: &World<'_>) -> Ask<()> {
    let l = ui.lang();
    ui.section(l.pick("Personality", "人格"));
    loop {
        let keep_label = if world.is_new {
            l.pick("Use the built-in personality", "使用内置人格")
        } else {
            l.pick("Leave it as it is", "保持现状")
        };
        let choices = [
            Choice::new(
                l.pick(
                    "Let the bot ask me in our first chat",
                    "第一次对话时让机器人来问我",
                ),
                l.pick(
                    "it asks its name, yours, and how to talk",
                    "它会问自己叫什么、怎么称呼你、怎么说话",
                ),
            ),
            Choice::new(l.pick("Answer three questions now", "现在回答三个问题"), ""),
            Choice::new(keep_label, ""),
        ];
        let default = match draft.persona {
            Persona::AskInChat => 0,
            Persona::Written(_) => 1,
            Persona::Keep => 2,
        };
        match ui.select(
            l.pick("Who should the bot be?", "机器人应该是谁？"),
            &choices,
            default,
        )? {
            0 => {
                draft.persona = Persona::AskInChat;
                return Ok(());
            }
            2 => {
                draft.persona = Persona::Keep;
                return Ok(());
            }
            _ => {}
        }
        let previous = match &draft.persona {
            Persona::Written(answers) => answers.clone(),
            _ => PersonaAnswers {
                bot_name: String::new(),
                user_name: String::new(),
                style: Style::Concise,
            },
        };
        let answers = (|| -> Ask<PersonaAnswers> {
            let bot_name = ui.input(&Input {
                question: l.pick("What should the bot be called?", "机器人叫什么名字？"),
                help: l.pick("Empty = no name", "留空 = 不取名"),
                initial: &previous.bot_name,
                allow_empty: true,
                ..Default::default()
            })?;
            let user_name = ui.input(&Input {
                question: l.pick("What should it call you?", "它怎么称呼你？"),
                help: l.pick("Empty = skip", "留空 = 跳过"),
                initial: &previous.user_name,
                allow_empty: true,
                ..Default::default()
            })?;
            let styles: Vec<Choice> = Style::ALL
                .iter()
                .map(|s| Choice::new(s.label(l), ""))
                .collect();
            let default = Style::ALL
                .iter()
                .position(|s| *s == previous.style)
                .unwrap_or(0);
            let style = ui.select(
                l.pick("How should it talk?", "它怎么说话？"),
                &styles,
                default,
            )?;
            Ok(PersonaAnswers {
                bot_name,
                user_name,
                style: Style::ALL[style],
            })
        })();
        match answers {
            Ok(answers) => {
                draft.persona = Persona::Written(answers);
                return Ok(());
            }
            Err(Stop::Back) => continue,
            Err(stop) => return Err(stop),
        }
    }
}

// ---------------------------------------------------------------------------
// Coding agent
// ---------------------------------------------------------------------------

pub(crate) fn agent_step<U: Ui>(ui: &mut U, draft: &mut Draft, world: &World<'_>) -> Ask<()> {
    let l = ui.lang();
    ui.section(l.pick("Coding agent", "编程 agent"));
    if world.agents.is_empty() {
        ui.say(l.pick(
            "No coding agent found on this machine (looked for `claude` and `codex`, which start through `npx`).\nInstall Claude Code, then run `microclaw setup` again to connect it.",
            "这台机器上没有找到编程 agent（查找了 `claude` 和 `codex`，它们通过 `npx` 启动）。\n安装 Claude Code 后再运行 `microclaw setup` 即可接入。",
        ));
        return Ok(());
    }
    ui.say(l.pick(
        "MicroClaw can hand coding tasks to an agent on this machine. Each task gets its own git branch; you review and merge from the chat with /agents.",
        "MicroClaw 可以把编程任务交给本机的 agent。每个任务有自己的 git 分支，你在聊天里用 /agents 查看并合并。",
    ));
    loop {
        let mut choices: Vec<Choice> = world
            .agents
            .iter()
            .map(|agent| {
                Choice::new(
                    format!("{} {}", l.pick("Connect", "接入"), agent.label),
                    if agent.experimental {
                        l.pick(
                            "experimental: approvals untested",
                            "实验性：审批流程未经验证",
                        )
                    } else {
                        l.pick(
                            "asks in the chat before it writes or runs a command",
                            "写文件、跑命令前会在聊天里请示",
                        )
                    },
                )
            })
            .collect();
        let no_index = choices.len();
        choices.push(Choice::new(
            if draft.agent_current.is_empty() {
                l.pick("Not now", "暂不接入").to_string()
            } else {
                format!(
                    "{} ({})",
                    l.pick("Leave as it is", "保持现状"),
                    draft.agent_current
                )
            },
            "",
        ));
        let off_index = if draft.agent_current.is_empty() {
            None
        } else {
            choices.push(Choice::new(
                l.pick("Switch coding agents off", "关闭编程 agent"),
                "",
            ));
            Some(choices.len() - 1)
        };
        let default = match &draft.agent {
            Some(agent) => world
                .agents
                .iter()
                .position(|a| a.name == agent.name)
                .unwrap_or(no_index),
            None => no_index,
        };
        let picked = ui.select(
            l.pick("Connect a coding agent?", "要接入编程 agent 吗？"),
            &choices,
            default,
        )?;
        if picked == no_index {
            draft.agent = None;
            draft.agent_off = false;
            return Ok(());
        }
        if Some(picked) == off_index {
            draft.agent = None;
            draft.agent_off = true;
            return Ok(());
        }
        let agent = &world.agents[picked];
        let previous = draft.agent.clone().filter(|a| a.name == agent.name);
        let guess = previous
            .as_ref()
            .map(|a| a.repo.clone())
            .or_else(|| detect::git_root(&world.cwd).map(|p| detect::tilde(&p)))
            .unwrap_or_default();
        let repo_check = |value: &str| {
            let path = detect::expand_home(value);
            if !path.is_dir() {
                return Err(l
                    .pick("That folder does not exist.", "这个目录不存在。")
                    .to_string());
            }
            if detect::git_root(&path).as_deref() != Some(path.as_path()) {
                return Err(l
                    .pick(
                        "That is not the top of a git repository (no .git there).",
                        "这不是 git 仓库的根目录（没有 .git）。",
                    )
                    .to_string());
            }
            Ok(())
        };
        let asked = (|| -> Ask<(String, String)> {
            let repo = ui.input(&Input {
                question: l.pick("Which project should it work on?", "让它在哪个项目里工作？"),
                help: l.pick(
                    "The folder of a git repository. Its checkout is not touched until you merge.",
                    "一个 git 仓库的目录。合并之前不会改动你的工作区。",
                ),
                initial: &guess,
                validate: Some(&repo_check),
                ..Default::default()
            })?;
            let test_guess = previous
                .as_ref()
                .map(|a| a.test_command.clone())
                .unwrap_or_else(|| {
                    detect::guess_test_command(&detect::expand_home(&repo)).to_string()
                });
            let test = ui.input(&Input {
                question: l.pick("Test command to run before a merge", "合并前运行的测试命令"),
                help: l.pick("Empty = merge without tests", "留空 = 合并时不跑测试"),
                initial: &test_guess,
                allow_empty: true,
                ..Default::default()
            })?;
            Ok((repo, test))
        })();
        match asked {
            Ok((repo, test_command)) => {
                draft.agent = Some(AgentDraft {
                    name: agent.name.to_string(),
                    label: agent.label.to_string(),
                    command: agent.command.to_string(),
                    args: agent.args.iter().map(|a| a.to_string()).collect(),
                    permission_mode: agent.permission_mode.to_string(),
                    repo,
                    test_command,
                });
                draft.agent_off = false;
                return Ok(());
            }
            Err(Stop::Back) => continue,
            Err(stop) => return Err(stop),
        }
    }
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

pub(crate) fn storage_step<U: Ui>(ui: &mut U, draft: &mut Draft, _world: &World<'_>) -> Ask<()> {
    let l = ui.lang();
    ui.section(l.pick("Storage and Web console", "存储与 Web 控制台"));
    let original = draft.clone();
    let result = (|| -> Ask<()> {
        let data_dir = ui.input(&Input {
            question: l.pick(
                "Where should the bot keep its data?",
                "机器人的数据放在哪里？",
            ),
            help: l.pick(
                "Database, memory, skills and personality files",
                "数据库、记忆、技能和人格文件",
            ),
            initial: &detect::tilde(&detect::expand_home(&draft.data_dir)),
            ..Default::default()
        })?;
        draft.data_dir = detect::expand_home(&data_dir).to_string_lossy().to_string();
        let tz_check = |value: &str| {
            if value == "auto" || value.parse::<chrono_tz::Tz>().is_ok() {
                Ok(())
            } else {
                Err(l
                    .pick(
                        "Use an IANA name such as Asia/Shanghai or Europe/Berlin, or `auto`.",
                        "请使用 IANA 时区名，例如 Asia/Shanghai 或 Europe/Berlin，或填 `auto`。",
                    )
                    .to_string())
            }
        };
        draft.timezone = ui.input(&Input {
            question: l.pick("Time zone", "时区"),
            help: l.pick(
                "Used for reminders and scheduled tasks",
                "用于提醒和定时任务",
            ),
            initial: &draft.timezone,
            validate: Some(&tz_check),
            ..Default::default()
        })?;
        web_details(ui, draft)
    })();
    if result.is_err() {
        *draft = original;
    }
    result
}

fn run_section<U: Ui>(
    ui: &mut U,
    draft: &mut Draft,
    world: &World<'_>,
    section: Section,
) -> Ask<()> {
    match section {
        Section::Model => model_step(ui, draft, world),
        Section::Channels => channels_step(ui, draft, world),
        Section::Persona => persona_step(ui, draft, world),
        Section::Agent => agent_step(ui, draft, world),
        Section::Storage => storage_step(ui, draft, world),
    }
}

// ---------------------------------------------------------------------------
// The whole conversation
// ---------------------------------------------------------------------------

/// First run: the questions in order. `Err(Back)` = backed out of the very
/// first question.
fn first_run<U: Ui>(ui: &mut U, draft: &mut Draft, world: &World<'_>) -> Ask<()> {
    let l = ui.lang();
    loop {
        let choices = [
            Choice::new(
                l.pick("Quick start", "快速开始"),
                l.pick(
                    "a model and a place to chat; the rest gets good defaults",
                    "选模型和聊天入口，其余用默认值",
                ),
            ),
            Choice::new(
                l.pick("Step by step", "逐项设置"),
                l.pick(
                    "also personality, coding agent, data folder, time zone, Web port",
                    "还包括人格、编程 agent、数据目录、时区、Web 端口",
                ),
            ),
        ];
        let full = ui.select(
            l.pick("How do you want to set up?", "想怎么设置？"),
            &choices,
            0,
        )? == 1;
        let mut steps = vec![Section::Model, Section::Channels];
        if full {
            steps.extend([Section::Persona, Section::Agent, Section::Storage]);
        } else if !world.agents.is_empty() {
            steps.push(Section::Agent);
        }
        let mut index = 0usize;
        let mut restart = false;
        while index < steps.len() {
            match run_section(ui, draft, world, steps[index]) {
                Ok(()) => index += 1,
                Err(Stop::Back) if index > 0 => index -= 1,
                Err(Stop::Back) => {
                    restart = true;
                    break;
                }
                Err(stop) => return Err(stop),
            }
        }
        if !restart {
            return Ok(());
        }
    }
}

/// The review screen: every section with its value, change any of them,
/// then save or quit.
pub(crate) fn review<U: Ui>(
    ui: &mut U,
    draft: &mut Draft,
    world: &World<'_>,
    saved: &Draft,
) -> Ask<Outcome> {
    loop {
        let l = ui.lang();
        ui.section(l.pick("Review", "确认"));
        let summary = draft.summary(l);
        let width = summary
            .iter()
            .map(|(name, _)| unicode_width::UnicodeWidthStr::width(name.as_str()))
            .max()
            .unwrap_or(0);
        let mut choices: Vec<Choice> = summary
            .iter()
            .map(|(name, value)| {
                let pad = width - unicode_width::UnicodeWidthStr::width(name.as_str());
                Choice::new(format!("{name}{}", " ".repeat(pad)), value.clone())
            })
            .collect();
        let problems = draft.problems(l);
        for problem in &problems {
            ui.warn(problem);
        }
        let changed = draft != saved;
        let save_index = choices.len();
        choices.push(Choice::new(
            if world.is_new || changed {
                l.pick("Save and finish", "保存并完成")
            } else {
                l.pick("Finish (nothing changed)", "完成（没有改动）")
            },
            "",
        ));
        let quit_index = choices.len();
        choices.push(Choice::new(l.pick("Quit without saving", "不保存退出"), ""));
        let default = if problems.is_empty() { save_index } else { 0 };
        let picked = match ui.select(
            l.pick("Change something, or save?", "要修改哪一项，还是保存？"),
            &choices,
            default,
        ) {
            Ok(index) => index,
            // Nothing is behind the review: Esc here means leaving.
            Err(Stop::Back) => quit_index,
            Err(stop) => return Err(stop),
        };
        if picked == save_index {
            if problems.is_empty() {
                return Ok(Outcome::Save);
            }
            continue;
        }
        if picked == quit_index {
            if !changed
                || ui.confirm(l.pick("Discard the changes?", "放弃这些改动？"), false) == Ok(true)
            {
                return Ok(Outcome::Quit);
            }
            continue;
        }
        match run_section(ui, draft, world, SECTIONS[picked]) {
            Ok(()) | Err(Stop::Back) => {}
            Err(stop) => return Err(stop),
        }
    }
}

/// Ask everything. `saved` is what is on disk (for "nothing changed").
pub(crate) fn converse<U: Ui>(ui: &mut U, draft: &mut Draft, world: &World<'_>) -> Ask<Outcome> {
    let saved = draft.clone();
    if world.is_new {
        let l = ui.lang();
        ui.say(l.pick(
            "A few questions and the bot is ready. Enter accepts what is shown, Esc goes back, Ctrl-C quits without saving.",
            "回答几个问题就能用。回车接受当前值，Esc 返回上一步，Ctrl-C 不保存退出。",
        ));
        match first_run(ui, draft, world) {
            Ok(()) => {}
            Err(Stop::Back) => return Ok(Outcome::Quit),
            Err(stop) => return Err(stop),
        }
    }
    review(ui, draft, world, &saved)
}

#[cfg(test)]
mod tests {
    use super::super::draft::default_config;
    use super::super::term::scripted;
    use super::*;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn world<'a>(check: ModelCheck<'a>, env: EnvLookup<'a>) -> World<'a> {
        World {
            endpoints: Endpoints {
                telegram: "http://127.0.0.1:9".into(),
                discord: "http://127.0.0.1:9".into(),
                slack: "http://127.0.0.1:9".into(),
            },
            env,
            logins: false,
            verify: true,
            model_check: check,
            cwd: std::env::temp_dir(),
            agents: Vec::new(),
            is_new: true,
            claim_wait: Duration::from_millis(1),
        }
    }

    fn fresh() -> Draft {
        Draft::fresh(&default_config().unwrap())
    }

    fn output<R: std::io::BufRead>(ui: super::super::term::LineUi<R, Vec<u8>>) -> String {
        String::from_utf8(ui.into_output()).unwrap()
    }

    #[test]
    fn quick_start_with_a_key_in_the_environment_is_four_enters() {
        let env =
            |name: &str| (name == "DEEPSEEK_API_KEY").then(|| "sk-env-0123456789".to_string());
        let ok = |_: &Draft| Ok("fine".to_string());
        let mut world = world(&ok, &env);
        world.verify = true;
        let mut draft = fresh();
        // mode, shortcut (use DeepSeek), model, channels (web only), review (save)
        let mut ui = scripted("\n\n\n\n\n");
        assert_eq!(converse(&mut ui, &mut draft, &world), Ok(Outcome::Save));
        assert_eq!(draft.provider, "deepseek");
        assert_eq!(draft.api_key, "sk-env-0123456789");
        assert!(draft.model_checked);
        assert!(draft.web);
        assert_eq!(draft.persona, Persona::AskInChat);
        let out = output(ui);
        assert!(out.contains("found DEEPSEEK_API_KEY"), "{out}");
        assert!(
            !out.contains("sk-env-0123456789"),
            "the key is never printed"
        );
    }

    #[test]
    fn a_failed_check_lets_the_key_be_typed_again() {
        let ok_key = "sk-good-0123456789";
        let check = move |d: &Draft| {
            if d.api_key == ok_key {
                Ok(String::new())
            } else {
                Err("Incorrect API key provided".to_string())
            }
        };
        let world = world(&check, &no_env);
        let mut draft = fresh();
        // provider list: 2 = OpenAI; bad key; default model; failure menu -> 1 (enter key again);
        // good key; model again
        let mut ui = scripted("2\nsk-bad-000000000\n\n1\nsk-good-0123456789\n\n");
        assert_eq!(model_step(&mut ui, &mut draft, &world), Ok(()));
        assert_eq!(draft.provider, "openai");
        assert_eq!(draft.api_key, ok_key);
        assert!(draft.model_checked);
        let out = output(ui);
        assert!(out.contains("Incorrect API key provided"), "{out}");
    }

    #[test]
    fn keeping_a_failing_setup_is_allowed_and_marked_untested() {
        let check = |_: &Draft| Err("connection refused".to_string());
        let world = world(&check, &no_env);
        let mut draft = fresh();
        // Ollama is 8th in the list; no key; base url default; first model; menu: keep anyway.
        let mut ui = scripted("ollama\n\n\n4\n");
        let result = model_step(&mut ui, &mut draft, &world);
        let out = output(ui);
        assert_eq!(result, Ok(()), "{out}");
        assert_eq!(draft.provider, "ollama");
        assert!(!draft.model_checked);
        assert!(draft.problems(Lang::En).is_empty());
        assert!(out.contains("needs no key"), "{out}");
    }

    #[test]
    fn editing_keeps_the_key_when_enter_is_pressed() {
        let ok = |_: &Draft| Ok(String::new());
        let mut world = world(&ok, &no_env);
        world.is_new = false;
        let mut draft = fresh();
        draft.provider = "anthropic".into();
        draft.api_key = "sk-ant-current-0001".into();
        draft.model = "claude-sonnet-4-5".into();
        // shortcut: keep; key: Enter keeps; model: type another -> custom name
        let models = find_provider_preset("anthropic").unwrap().models.len();
        let script = format!("\n\n{}\nclaude-next\n", models + 2);
        let mut ui = scripted(&script);
        let result = model_step(&mut ui, &mut draft, &world);
        let out = output(ui);
        assert_eq!(result, Ok(()), "{out}");
        assert_eq!(draft.api_key, "sk-ant-current-0001");
        assert_eq!(draft.model, "claude-next");
        assert!(out.contains("sk-a…0001"), "{out}");
        assert!(!out.contains("sk-ant-current-0001"), "{out}");
    }

    #[test]
    fn back_from_the_first_question_restores_the_draft() {
        let ok = |_: &Draft| Ok(String::new());
        let world = world(&ok, &no_env);
        let mut draft = fresh();
        let before = draft.clone();
        // choose provider 1, then "<" at the key goes back to the list, "<" again leaves.
        let mut ui = scripted("1\n<\n<\n");
        assert_eq!(model_step(&mut ui, &mut draft, &world), Err(Stop::Back));
        assert_eq!(draft, before);
    }

    #[test]
    fn channels_need_at_least_one_and_web_only_asks_nothing_more() {
        let ok = |_: &Draft| Ok(String::new());
        let world = world(&ok, &no_env);
        let mut draft = fresh();
        let mut ui = scripted("0\n1\n");
        assert_eq!(channels_step(&mut ui, &mut draft, &world), Ok(()));
        assert!(draft.web);
        assert!(draft.enabled_platforms().is_empty());
        assert!(output(ui).contains("Pick at least one"));
    }

    #[test]
    fn telegram_without_live_checks_takes_token_and_typed_owner() {
        let ok = |_: &Draft| Ok(String::new());
        let mut world = world(&ok, &no_env);
        world.verify = false;
        let mut draft = fresh();
        // pick web + telegram; a malformed token is refused; then a good one; owner id.
        let mut ui = scripted("1,2\nnot-a-token\n123456:ABCDEFGHIJKLMNOP\n4242\n");
        assert_eq!(channels_step(&mut ui, &mut draft, &world), Ok(()));
        let telegram = draft.channel("telegram");
        assert!(telegram.enabled);
        assert_eq!(telegram.field("bot_token"), "123456:ABCDEFGHIJKLMNOP");
        assert_eq!(telegram.operators, vec!["4242".to_string()]);
        assert!(output(ui).contains("A bot token looks like"));
    }

    #[test]
    fn skipping_the_owner_warns() {
        let ok = |_: &Draft| Ok(String::new());
        let mut world = world(&ok, &no_env);
        world.verify = false;
        let mut draft = fresh();
        let mut ui = scripted("3\nabc.def.ghi\n\n");
        assert_eq!(channels_step(&mut ui, &mut draft, &world), Ok(()));
        assert!(!draft.web);
        assert!(draft.channel("discord").operators.is_empty());
        assert!(output(ui).contains("has no owner"));
    }

    #[test]
    fn persona_answers_are_kept_as_defaults_for_the_next_edit() {
        let ok = |_: &Draft| Ok(String::new());
        let world = world(&ok, &no_env);
        let mut draft = fresh();
        let mut ui = scripted("2\nMika\nSam\n3\n");
        assert_eq!(persona_step(&mut ui, &mut draft, &world), Ok(()));
        assert_eq!(
            draft.persona,
            Persona::Written(PersonaAnswers {
                bot_name: "Mika".into(),
                user_name: "Sam".into(),
                style: Style::Playful,
            })
        );
        // Again: Enter on everything keeps the same answers.
        let mut ui = scripted("\n\n\n\n");
        assert_eq!(persona_step(&mut ui, &mut draft, &world), Ok(()));
        assert!(matches!(&draft.persona, Persona::Written(a) if a.bot_name == "Mika"));
    }

    #[test]
    fn coding_agent_wants_a_real_repository() {
        let ok = |_: &Draft| Ok(String::new());
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("app");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join("Cargo.toml"), "").unwrap();
        let mut world = world(&ok, &no_env);
        world.agents = vec![detect::CLAUDE_CODE];
        world.cwd = repo.clone();
        let mut draft = fresh();
        // connect Claude Code; a wrong folder is refused; Enter takes the detected repo; Enter takes `cargo test`.
        let script = format!("1\n{}\n{}\n\n", dir.path().display(), repo.display());
        let mut ui = scripted(&script);
        let result = agent_step(&mut ui, &mut draft, &world);
        let out = output(ui);
        assert_eq!(result, Ok(()), "{out}");
        let agent = draft.agent.clone().unwrap();
        assert_eq!(agent.name, "claude");
        assert_eq!(agent.permission_mode, "default");
        assert_eq!(agent.test_command, "cargo test");
        assert!(out.contains("not the top of a git repository"), "{out}");
    }

    #[test]
    fn review_edits_a_section_then_saves() {
        let ok = |_: &Draft| Ok(String::new());
        let mut world = world(&ok, &no_env);
        world.is_new = false;
        world.verify = false;
        let mut draft = fresh();
        draft.provider = "openai".into();
        draft.api_key = "sk-current-00000001".into();
        draft.persona = Persona::Keep;
        let saved = draft.clone();
        // 5 = storage: data dir, tz (bad then good), port, password empty; then save.
        let mut ui = scripted("5\n/srv/claw\nMars/Phobos\nEurope/Berlin\n8080\n\n\n");
        let result = review(&mut ui, &mut draft, &world, &saved);
        let out = output(ui);
        assert_eq!(result, Ok(Outcome::Save), "{out}");
        assert_eq!(draft.data_dir, "/srv/claw");
        assert_eq!(draft.timezone, "Europe/Berlin");
        assert_eq!(draft.web_port, 8080);
        assert!(out.contains("IANA name"), "{out}");
    }

    #[test]
    fn review_refuses_to_save_an_incomplete_draft_and_quit_asks_first() {
        let ok = |_: &Draft| Ok(String::new());
        let mut world = world(&ok, &no_env);
        world.is_new = false;
        let mut draft = fresh();
        let saved = draft.clone();
        draft.timezone = "UTC".into();
        // 6 = save (refused: no provider) ; 7 = quit -> confirm no ; 7 -> confirm yes
        let mut ui = scripted("6\n7\nn\n7\ny\n");
        let result = review(&mut ui, &mut draft, &world, &saved);
        let out = output(ui);
        assert_eq!(result, Ok(Outcome::Quit), "{out}");
        assert!(out.contains("No model provider chosen."), "{out}");
    }

    #[test]
    fn input_ending_early_cancels() {
        let ok = |_: &Draft| Ok(String::new());
        let world = world(&ok, &no_env);
        let mut draft = fresh();
        let mut ui = scripted("\n");
        assert_eq!(converse(&mut ui, &mut draft, &world), Err(Stop::Cancel));
    }
}
