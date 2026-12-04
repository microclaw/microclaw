//! Live checks of what the operator typed: one tiny model request, and one
//! identity call per chat platform. Blocking HTTP, so callers inside an async
//! runtime run these on a dedicated thread.

use std::time::Duration;

use crate::codex_auth::{codex_config_default_openai_base_url, is_openai_codex_provider};
use crate::http_client::llm_user_agent;
use microclaw::engine::setup::{
    default_model_for_provider, find_provider_preset, provider_protocol, ProviderPreset,
    ProviderProtocol,
};
use microclaw::protocol::error::MicroClawError;

/// Send a minimal "hi" message to the configured LLM provider to verify the
/// API key/model work. Returns a human-friendly "LLM OK (...)" string on
/// success, or a `MicroClawError::Config` describing the failure. Shared by the
/// setup and `microclaw doctor`. Synchronous (blocking HTTP), so callers
/// inside an async runtime must run it on a dedicated thread.
pub(crate) fn validate_llm_credentials(
    provider: &str,
    api_key: &str,
    base_url: &str,
    configured_user_agent: &str,
    model: &str,
    codex_account_id: Option<&str>,
) -> Result<String, MicroClawError> {
    const VALIDATION_MAX_OUTPUT_TOKENS: u32 = 64;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(llm_user_agent(configured_user_agent))
        .build()?;

    let preset = find_provider_preset(provider);
    let protocol = provider_protocol(provider);
    let model = if model.is_empty() {
        default_model_for_provider(provider).to_string()
    } else {
        model.to_string()
    };

    if protocol == ProviderProtocol::Anthropic {
        let mut base = if base_url.is_empty() {
            "https://api.anthropic.com".to_string()
        } else {
            base_url.trim_end_matches('/').to_string()
        };
        if base.ends_with("/v1/messages") {
            base = base.trim_end_matches("/v1/messages").to_string();
        }
        let body = serde_json::json!({
            "model": model,
            "max_tokens": VALIDATION_MAX_OUTPUT_TOKENS,
            "messages": [{"role": "user", "content": "hi"}]
        });
        let resp = client
            .post(format!("{base}/v1/messages"))
            .header("x-api-key", api_key)
            .header("anthropic-version", "2023-06-01")
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().unwrap_or_default();
            let detail = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .and_then(|e| e.get("message"))
                        .and_then(|m| m.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(MicroClawError::Config(format!(
                "LLM validation failed: {detail}"
            )));
        }
        Ok(format!("LLM OK (anthropic, model={model})"))
    } else {
        let base = resolve_openai_compat_validation_base(provider, base_url, preset);
        let resp = if is_openai_codex_provider(provider) {
            let body = serde_json::json!({
                "model": model,
                "input": [{"type":"message","role":"user","content":"hi"}],
                "instructions": "You are a helpful assistant.",
                "store": false,
                "stream": true,
            });
            let mut req = client
                .post(format!("{}/responses", base.trim_end_matches('/')))
                .header("content-type", "application/json")
                .body(body.to_string());
            if !api_key.trim().is_empty() {
                req = req.bearer_auth(api_key);
            }
            if let Some(account_id) = codex_account_id {
                if !account_id.trim().is_empty() {
                    req = req.header("ChatGPT-Account-ID", account_id.trim());
                }
            }
            req.send()?
        } else {
            let endpoint = format!("{}/chat/completions", base.trim_end_matches('/'));
            let mut body = serde_json::json!({
                "model": model,
                "max_tokens": VALIDATION_MAX_OUTPUT_TOKENS,
                "messages": [{"role": "user", "content": "hi"}]
            });
            let mut resp = send_openai_validation_chat_request(&client, &endpoint, api_key, &body)?;
            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().unwrap_or_default();
                if should_retry_with_max_completion_tokens(&text)
                    && switch_to_max_completion_tokens(&mut body)
                {
                    resp = send_openai_validation_chat_request(&client, &endpoint, api_key, &body)?;
                } else {
                    return Err(MicroClawError::Config(format!(
                        "LLM validation failed: {}",
                        extract_openai_error_detail(status, &text)
                    )));
                }
            }
            resp
        };
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().unwrap_or_default();
            if is_validation_output_capped_error(&text) {
                return Ok(format!(
                    "LLM OK (openai-compatible, model={model}; probe output capped)"
                ));
            }
            let detail = extract_openai_error_detail(status, &text);
            return Err(MicroClawError::Config(format!(
                "LLM validation failed: {detail}"
            )));
        }
        Ok(format!("LLM OK (openai-compatible, model={model})"))
    }
}

pub(crate) fn send_openai_validation_chat_request(
    client: &reqwest::blocking::Client,
    endpoint: &str,
    api_key: &str,
    body: &serde_json::Value,
) -> Result<reqwest::blocking::Response, reqwest::Error> {
    let mut req = client
        .post(endpoint)
        .header("content-type", "application/json")
        .body(body.to_string());
    if !api_key.trim().is_empty() {
        req = req.bearer_auth(api_key);
    }
    req.send()
}

pub(crate) fn extract_openai_error_detail(status: reqwest::StatusCode, text: &str) -> String {
    fn extract_message(value: &serde_json::Value) -> Option<String> {
        if let Some(message) = value.get("message").and_then(|m| m.as_str()) {
            return Some(message.to_string());
        }
        if let Some(error) = value.get("error") {
            if let Some(message) = extract_message(error) {
                return Some(message);
            }
        }
        if let Some(items) = value.as_array() {
            for item in items {
                if let Some(message) = extract_message(item) {
                    return Some(message);
                }
            }
        }
        None
    }

    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| extract_message(&v))
        .unwrap_or_else(|| format!("HTTP {status}"))
}

pub(crate) fn should_retry_with_max_completion_tokens(error_text: &str) -> bool {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(error_text) {
        let param_is_max_tokens = value
            .get("error")
            .and_then(|e| e.get("param"))
            .and_then(|p| p.as_str())
            .map(|p| p == "max_tokens")
            .unwrap_or(false);
        if param_is_max_tokens {
            return true;
        }
    }

    let lower = error_text.to_ascii_lowercase();
    lower.contains("max_tokens") && lower.contains("max_completion_tokens")
}

pub(crate) fn is_validation_output_capped_error(error_text: &str) -> bool {
    let lower = error_text.to_ascii_lowercase();
    lower.contains("max_tokens or model output limit was reached")
        || (lower.contains("max_tokens") && lower.contains("output limit"))
}

pub(crate) fn switch_to_max_completion_tokens(body: &mut serde_json::Value) -> bool {
    if body.get("max_completion_tokens").is_some() {
        return false;
    }
    let Some(max_tokens) = body.get("max_tokens").cloned() else {
        return false;
    };
    if let Some(obj) = body.as_object_mut() {
        obj.remove("max_tokens");
        obj.insert("max_completion_tokens".to_string(), max_tokens);
        return true;
    }
    false
}

pub(crate) fn resolve_openai_compat_validation_base(
    provider: &str,
    base_url: &str,
    preset: Option<&ProviderPreset>,
) -> String {
    let resolved = if base_url.is_empty() {
        preset
            .map(|p| p.default_base_url)
            .filter(|s| !s.is_empty())
            .unwrap_or("https://api.openai.com/v1")
            .trim_end_matches('/')
            .to_string()
    } else {
        base_url.trim_end_matches('/').to_string()
    };

    if is_openai_codex_provider(provider) {
        if let Some(codex_base) = codex_config_default_openai_base_url() {
            return codex_base.trim_end_matches('/').to_string();
        }
        return "https://chatgpt.com/backend-api/codex".to_string();
    }

    resolved
}

// ---------------------------------------------------------------------------
// Chat platforms
// ---------------------------------------------------------------------------

/// Where the platform APIs live. Tests and `MICROCLAW_SETUP_*_API` point
/// these at a local server.
#[derive(Debug, Clone)]
pub(crate) struct Endpoints {
    pub telegram: String,
    pub discord: String,
    pub slack: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        let from_env = |name: &str, default: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().trim_end_matches('/').to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| default.to_string())
        };
        Self {
            telegram: from_env("MICROCLAW_SETUP_TELEGRAM_API", "https://api.telegram.org"),
            discord: from_env("MICROCLAW_SETUP_DISCORD_API", "https://discord.com/api/v10"),
            slack: from_env("MICROCLAW_SETUP_SLACK_API", "https://slack.com/api"),
        }
    }
}

fn platform_client(timeout_secs: u64) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(llm_user_agent(""))
        .build()
        .map_err(|e| e.to_string())
}

/// A request error without the URL (a Telegram URL contains the bot token).
fn net_error(error: reqwest::Error) -> String {
    let error = error.without_url();
    if error.is_timeout() {
        "the request timed out".to_string()
    } else if error.is_connect() {
        "could not connect (check the network or proxy)".to_string()
    } else {
        error.to_string()
    }
}

/// A Telegram account that wrote to the bot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TelegramSender {
    pub id: i64,
    pub name: String,
    pub username: String,
}

fn telegram_call(
    endpoints: &Endpoints,
    token: &str,
    method: &str,
    query: &[(&str, String)],
    timeout_secs: u64,
) -> Result<serde_json::Value, String> {
    let url = format!("{}/bot{}/{method}", endpoints.telegram, token.trim());
    let reply: serde_json::Value = platform_client(timeout_secs)?
        .get(url)
        .query(query)
        .send()
        .map_err(net_error)?
        .json()
        .map_err(net_error)?;
    if reply.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        Ok(reply.get("result").cloned().unwrap_or_default())
    } else {
        Err(reply
            .get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("Telegram refused the request")
            .to_string())
    }
}

/// The bot's username for this token.
pub(crate) fn telegram_me(endpoints: &Endpoints, token: &str) -> Result<String, String> {
    let me = telegram_call(endpoints, token, "getMe", &[], 20)?;
    Ok(me
        .get("username")
        .and_then(|u| u.as_str())
        .unwrap_or_default()
        .to_string())
}

/// The id after the newest update waiting for the bot, so that messages sent
/// before setup asked are not taken for the owner's.
pub(crate) fn telegram_next_offset(endpoints: &Endpoints, token: &str) -> Result<i64, String> {
    let updates = telegram_call(
        endpoints,
        token,
        "getUpdates",
        &[("offset", "-1".to_string()), ("timeout", "0".to_string())],
        20,
    )?;
    Ok(updates
        .as_array()
        .and_then(|list| list.last())
        .and_then(|u| u.get("update_id"))
        .and_then(|id| id.as_i64())
        .map(|id| id + 1)
        .unwrap_or(0))
}

/// Wait up to `wait_secs` for a private message to the bot. Returns who
/// wrote, and the offset to continue from.
pub(crate) fn telegram_private_sender(
    endpoints: &Endpoints,
    token: &str,
    offset: i64,
    wait_secs: u64,
) -> Result<(Option<TelegramSender>, i64), String> {
    let updates = telegram_call(
        endpoints,
        token,
        "getUpdates",
        &[
            ("offset", offset.to_string()),
            ("timeout", wait_secs.to_string()),
            ("allowed_updates", "[\"message\"]".to_string()),
        ],
        wait_secs + 15,
    )?;
    let mut next = offset;
    for update in updates.as_array().into_iter().flatten() {
        if let Some(id) = update.get("update_id").and_then(|v| v.as_i64()) {
            next = next.max(id + 1);
        }
        let Some(message) = update.get("message") else {
            continue;
        };
        let private = message
            .get("chat")
            .and_then(|c| c.get("type"))
            .and_then(|t| t.as_str())
            == Some("private");
        let from = message.get("from");
        let is_bot = from
            .and_then(|f| f.get("is_bot"))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        let Some(id) = from.and_then(|f| f.get("id")).and_then(|v| v.as_i64()) else {
            continue;
        };
        if !private || is_bot {
            continue;
        }
        let text = |key: &str| {
            from.and_then(|f| f.get(key))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let name = format!("{} {}", text("first_name"), text("last_name"))
            .trim()
            .to_string();
        return Ok((
            Some(TelegramSender {
                id,
                name,
                username: text("username"),
            }),
            next,
        ));
    }
    Ok((None, next))
}

/// The Discord bot's name for this token.
pub(crate) fn discord_me(endpoints: &Endpoints, token: &str) -> Result<String, String> {
    let resp = platform_client(20)?
        .get(format!("{}/users/@me", endpoints.discord))
        .header("Authorization", format!("Bot {}", token.trim()))
        .send()
        .map_err(net_error)?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().unwrap_or_default();
    if !status.is_success() {
        return Err(body
            .get("message")
            .and_then(|m| m.as_str())
            .map(|m| m.to_string())
            .unwrap_or_else(|| format!("HTTP {status}")));
    }
    Ok(body
        .get("username")
        .and_then(|u| u.as_str())
        .unwrap_or_default()
        .to_string())
}

/// What setup needs to know about the Discord application behind a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscordApp {
    /// Application (client) id, for the invite link.
    pub id: String,
    /// Whether the Message Content intent is switched on in the portal.
    pub message_content: bool,
    /// Whether the bot is a member of at least one server.
    pub in_a_server: bool,
}

impl DiscordApp {
    /// The link that adds the bot to a server with the permissions a chat
    /// bot needs (view, send, threads, history, files, embeds, reactions).
    pub(crate) fn invite_url(&self) -> String {
        format!(
            "https://discord.com/oauth2/authorize?client_id={}&scope=bot&permissions={}",
            self.id, DISCORD_INVITE_PERMISSIONS
        )
    }
}

/// View Channels, Send Messages, Embed Links, Attach Files, Read Message
/// History, Add Reactions, Send Messages in Threads.
const DISCORD_INVITE_PERMISSIONS: u64 =
    (1 << 10) | (1 << 11) | (1 << 14) | (1 << 15) | (1 << 16) | (1 << 6) | (1 << 38);

fn discord_get(
    endpoints: &Endpoints,
    token: &str,
    path: &str,
) -> Result<(reqwest::StatusCode, serde_json::Value), String> {
    let resp = platform_client(20)?
        .get(format!("{}{path}", endpoints.discord))
        .header("Authorization", format!("Bot {}", token.trim()))
        .send()
        .map_err(net_error)?;
    let status = resp.status();
    Ok((status, resp.json().unwrap_or_default()))
}

fn discord_reason(status: reqwest::StatusCode, body: &serde_json::Value) -> String {
    body.get("message")
        .and_then(|m| m.as_str())
        .map(|m| m.to_string())
        .unwrap_or_else(|| format!("HTTP {status}"))
}

/// The application's id, its Message Content intent and whether the bot has
/// joined a server yet.
pub(crate) fn discord_app(endpoints: &Endpoints, token: &str) -> Result<DiscordApp, String> {
    let (status, app) = discord_get(endpoints, token, "/applications/@me")?;
    if !status.is_success() {
        return Err(discord_reason(status, &app));
    }
    let id = match app.get("id") {
        Some(serde_json::Value::String(id)) => id.clone(),
        Some(serde_json::Value::Number(id)) => id.to_string(),
        _ => return Err("the application has no id".to_string()),
    };
    // GATEWAY_MESSAGE_CONTENT (verified bots) or its _LIMITED twin.
    let flags = app.get("flags").and_then(|f| f.as_u64()).unwrap_or(0);
    let message_content = flags & ((1 << 18) | (1 << 19)) != 0;
    let (status, guilds) = discord_get(endpoints, token, "/users/@me/guilds?limit=1")?;
    if !status.is_success() {
        return Err(discord_reason(status, &guilds));
    }
    let in_a_server = guilds.as_array().is_some_and(|g| !g.is_empty());
    Ok(DiscordApp {
        id,
        message_content,
        in_a_server,
    })
}

/// The display name of a Discord user id. `Ok(None)` = Discord knows no
/// such user.
pub(crate) fn discord_user(
    endpoints: &Endpoints,
    token: &str,
    id: &str,
) -> Result<Option<String>, String> {
    let (status, user) = discord_get(endpoints, token, &format!("/users/{}", id.trim()))?;
    if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::BAD_REQUEST {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(discord_reason(status, &user));
    }
    let name = ["global_name", "username"]
        .iter()
        .filter_map(|key| user.get(*key).and_then(|v| v.as_str()))
        .find(|name| !name.is_empty())
        .unwrap_or_default();
    Ok(Some(name.to_string()))
}

/// What Slack says about a bot token.
pub(crate) struct SlackBot {
    /// `<bot user> @ <workspace>`.
    pub identity: String,
    /// The token's scopes; empty when Slack did not list them.
    pub scopes: Vec<String>,
}

/// Scopes the bot needs: to answer, to hear a mention, to read a direct
/// message and a channel, and to send a file.
const SLACK_SCOPES: &[&str] = &[
    "chat:write",
    "app_mentions:read",
    "im:history",
    "channels:history",
    "groups:history",
    "mpim:history",
    "files:write",
    "files:read",
];

impl SlackBot {
    /// The needed scopes this token lacks. Nothing when Slack listed none.
    pub(crate) fn missing_scopes(&self) -> Vec<&'static str> {
        if self.scopes.is_empty() {
            return Vec::new();
        }
        SLACK_SCOPES
            .iter()
            .copied()
            .filter(|scope| !self.scopes.iter().any(|have| have == scope))
            .collect()
    }
}

fn slack_error(body: &serde_json::Value) -> String {
    body.get("error")
        .and_then(|e| e.as_str())
        .unwrap_or("Slack refused the token")
        .to_string()
}

/// The Slack bot user, workspace and scopes for this bot token.
pub(crate) fn slack_bot(endpoints: &Endpoints, bot_token: &str) -> Result<SlackBot, String> {
    let response = platform_client(20)?
        .post(format!("{}/auth.test", endpoints.slack))
        .bearer_auth(bot_token.trim())
        .send()
        .map_err(net_error)?;
    let scopes = response
        .headers()
        .get("x-oauth-scopes")
        .and_then(|v| v.to_str().ok())
        .map(|list| {
            list.split(',')
                .map(|scope| scope.trim().to_string())
                .filter(|scope| !scope.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let body: serde_json::Value = response.json().map_err(net_error)?;
    if body.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let text = |key: &str| body.get(key).and_then(|v| v.as_str()).unwrap_or_default();
        Ok(SlackBot {
            identity: format!("{} @ {}", text("user"), text("team")),
            scopes,
        })
    } else {
        Err(slack_error(&body))
    }
}

/// Whether this app-level token can open a Socket Mode connection, which
/// is how the bot receives messages.
pub(crate) fn slack_socket(endpoints: &Endpoints, app_token: &str) -> Result<(), String> {
    let body: serde_json::Value = platform_client(20)?
        .post(format!("{}/apps.connections.open", endpoints.slack))
        .bearer_auth(app_token.trim())
        .send()
        .map_err(net_error)?
        .json()
        .map_err(net_error)?;
    if body.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        Ok(())
    } else {
        Err(slack_error(&body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_openai_error_detail_handles_array_wrapped_messages() {
        let detail = extract_openai_error_detail(
            reqwest::StatusCode::BAD_REQUEST,
            r#"[{"error":{"message":"Request contains an invalid argument."}}]"#,
        );
        assert_eq!(detail, "Request contains an invalid argument.");
    }

    #[test]
    fn test_resolve_openai_compat_validation_base_codex() {
        let _guard = crate::test_support::env_lock();
        let prev_codex_home = std::env::var("CODEX_HOME").ok();
        let temp = std::env::temp_dir().join(format!(
            "microclaw-setup-codex-base-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&temp);
        std::env::set_var("CODEX_HOME", &temp);

        let base = resolve_openai_compat_validation_base("openai-codex", "", None);
        assert_eq!(base, "https://chatgpt.com/backend-api/codex");
        let legacy = resolve_openai_compat_validation_base(
            "openai-codex",
            "https://chatgpt.com/backend-api",
            None,
        );
        assert_eq!(legacy, "https://chatgpt.com/backend-api/codex");

        if let Some(prev) = prev_codex_home {
            std::env::set_var("CODEX_HOME", prev);
        } else {
            std::env::remove_var("CODEX_HOME");
        }
        let _ = std::fs::remove_dir(temp);
    }

    #[test]
    fn test_resolve_openai_compat_validation_base_openai() {
        let base = resolve_openai_compat_validation_base("openai", "https://api.openai.com", None);
        assert_eq!(base, "https://api.openai.com");
    }

    #[test]
    fn test_should_retry_with_max_completion_tokens() {
        let err = r#"{"error":{"message":"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.","param":"max_tokens"}}"#;
        assert!(should_retry_with_max_completion_tokens(err));
        assert!(!should_retry_with_max_completion_tokens(
            r#"{"error":{"message":"bad request","param":"messages"}}"#
        ));
    }

    #[test]
    fn test_switch_to_max_completion_tokens() {
        let mut body = serde_json::json!({"model":"gpt-5.2","max_tokens":1});
        assert!(switch_to_max_completion_tokens(&mut body));
        assert_eq!(body.get("max_tokens"), None);
        assert_eq!(body["max_completion_tokens"], 1);
        assert!(!switch_to_max_completion_tokens(&mut body));
    }

    #[test]
    fn test_is_validation_output_capped_error() {
        assert!(is_validation_output_capped_error(
            "Could not finish the message because max_tokens or model output limit was reached"
        ));
        assert!(!is_validation_output_capped_error("invalid api key"));
    }
}
