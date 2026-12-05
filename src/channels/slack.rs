use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tracing::{error, info, warn};

use crate::channels::capabilities;
use crate::channels::inbound::{
    process_button_tap, process_inbound, ButtonTap, InboundImage, InboundMessage,
};
use crate::channels::registry::{ChannelDescriptor, ChannelRuntime};
use crate::channels::startup_guard::{mark_channel_started, parse_epoch_ms_from_seconds_fraction};
use crate::chat_commands::is_slash_command;
use crate::runtime::AppState;
use crate::setup_def::{ChannelFieldDef, DynamicChannelDef};
use microclaw::engine::channel::ConversationKind;
use microclaw::engine::channel_adapter::{
    ButtonStyle, ButtonTapHandle, ChannelAdapter, ChannelButton, ChannelCapabilities,
    OutboundContext,
};
use microclaw::protocol::text::split_text;

pub const SETUP_DEF: DynamicChannelDef = DynamicChannelDef {
    name: "slack",
    presence_keys: &["bot_token", "app_token"],
    fields: &[
        ChannelFieldDef {
            yaml_key: "bot_token",
            label: "Slack bot token (OAuth, xoxb-...)",
            default: "",
            secret: true,
            required: true,
        },
        ChannelFieldDef {
            yaml_key: "app_token",
            label: "Slack app token (xapp-...)",
            default: "",
            secret: true,
            required: true,
        },
        ChannelFieldDef {
            yaml_key: "bot_username",
            label: "Slack bot username override (optional)",
            default: "",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "model",
            label: "Slack bot model override (optional)",
            default: "",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "capture_unmentioned_images",
            label: "Capture images without mention (true/false)",
            default: "false",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "inbound_image_max_mb",
            label: "Max inbound image size in MB (optional)",
            default: "20",
            secret: false,
            required: false,
        },
    ],
};

#[derive(Debug, Clone, Deserialize)]
pub struct SlackAccountConfig {
    pub bot_token: String,
    pub app_token: String,
    #[serde(default)]
    pub allowed_channels: Vec<String>,
    #[serde(default)]
    pub bot_username: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub capture_unmentioned_images: Option<bool>,
    #[serde(default)]
    pub inbound_image_max_mb: Option<u64>,
    #[serde(default)]
    pub inbound_image_max_bytes: Option<u64>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

fn default_slack_capture_unmentioned_images() -> bool {
    false
}

fn default_slack_inbound_image_max_mb() -> u64 {
    20
}

fn mb_to_bytes(mb: u64) -> u64 {
    mb.saturating_mul(1024 * 1024)
}

fn normalize_slack_inbound_image_max_mb(max_mb: u64) -> u64 {
    if max_mb == 0 {
        return default_slack_inbound_image_max_mb();
    }
    max_mb
}

fn normalize_slack_inbound_image_max_bytes(max_bytes: u64) -> u64 {
    if max_bytes == 0 {
        return mb_to_bytes(default_slack_inbound_image_max_mb());
    }
    max_bytes
}

#[derive(Debug, Clone, Deserialize)]
pub struct SlackChannelConfig {
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub app_token: String,
    #[serde(default)]
    pub allowed_channels: Vec<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default = "default_slack_capture_unmentioned_images")]
    pub capture_unmentioned_images: bool,
    #[serde(default = "default_slack_inbound_image_max_mb")]
    pub inbound_image_max_mb: u64,
    #[serde(default)]
    pub inbound_image_max_bytes: Option<u64>,
    #[serde(default)]
    pub accounts: HashMap<String, SlackAccountConfig>,
    #[serde(default)]
    pub default_account: Option<String>,
}

fn pick_default_account_id(
    configured: Option<&str>,
    accounts: &HashMap<String, SlackAccountConfig>,
) -> Option<String> {
    let explicit = configured
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned);
    if explicit.is_some() {
        return explicit;
    }
    if accounts.contains_key("default") {
        return Some("default".to_string());
    }
    let mut keys: Vec<String> = accounts.keys().cloned().collect();
    keys.sort();
    keys.first().cloned()
}

pub fn build_slack_runtime_contexts(config: &crate::config::Config) -> Vec<SlackRuntimeContext> {
    let Some(slack_cfg) = config.channel_config::<SlackChannelConfig>("slack") else {
        return Vec::new();
    };

    let default_account =
        pick_default_account_id(slack_cfg.default_account.as_deref(), &slack_cfg.accounts);
    let mut runtimes = Vec::new();
    let mut account_ids: Vec<String> = slack_cfg.accounts.keys().cloned().collect();
    account_ids.sort();
    for account_id in account_ids {
        let Some(account_cfg) = slack_cfg.accounts.get(&account_id) else {
            continue;
        };
        if !account_cfg.enabled
            || account_cfg.bot_token.trim().is_empty()
            || account_cfg.app_token.trim().is_empty()
        {
            continue;
        }
        let is_default = default_account
            .as_deref()
            .map(|v| v == account_id.as_str())
            .unwrap_or(false);
        let channel_name = if is_default {
            "slack".to_string()
        } else {
            format!("slack.{account_id}")
        };
        let bot_username = if account_cfg.bot_username.trim().is_empty() {
            config.bot_username_for_channel(&channel_name)
        } else {
            account_cfg.bot_username.trim().to_string()
        };
        let model = account_cfg
            .model
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned);
        let capture_unmentioned_images = account_cfg
            .capture_unmentioned_images
            .unwrap_or(slack_cfg.capture_unmentioned_images);
        let inbound_image_max_bytes = if let Some(mb) = account_cfg.inbound_image_max_mb {
            mb_to_bytes(normalize_slack_inbound_image_max_mb(mb))
        } else if let Some(bytes) = account_cfg.inbound_image_max_bytes {
            normalize_slack_inbound_image_max_bytes(bytes)
        } else if let Some(bytes) = slack_cfg.inbound_image_max_bytes {
            normalize_slack_inbound_image_max_bytes(bytes)
        } else {
            mb_to_bytes(normalize_slack_inbound_image_max_mb(
                slack_cfg.inbound_image_max_mb,
            ))
        };
        runtimes.push(SlackRuntimeContext {
            channel_name,
            app_token: account_cfg.app_token.clone(),
            bot_token: account_cfg.bot_token.clone(),
            allowed_channels: account_cfg.allowed_channels.clone(),
            bot_username,
            model,
            capture_unmentioned_images,
            inbound_image_max_bytes,
        });
    }

    if runtimes.is_empty()
        && !slack_cfg.bot_token.trim().is_empty()
        && !slack_cfg.app_token.trim().is_empty()
    {
        runtimes.push(SlackRuntimeContext {
            channel_name: "slack".to_string(),
            app_token: slack_cfg.app_token,
            bot_token: slack_cfg.bot_token,
            allowed_channels: slack_cfg.allowed_channels,
            bot_username: config.bot_username_for_channel("slack"),
            model: slack_cfg
                .model
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned),
            capture_unmentioned_images: slack_cfg.capture_unmentioned_images,
            inbound_image_max_bytes: slack_cfg
                .inbound_image_max_bytes
                .map(normalize_slack_inbound_image_max_bytes)
                .unwrap_or_else(|| {
                    mb_to_bytes(normalize_slack_inbound_image_max_mb(
                        slack_cfg.inbound_image_max_mb,
                    ))
                }),
        });
    }

    runtimes
}

pub struct SlackAdapter {
    name: String,
    bot_token: String,
    http_client: reqwest::Client,
    /// Web API root; only tests point it elsewhere.
    api_base: String,
}

static SLACK_ASSISTANT_THREADS: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn slack_assistant_key(channel: &str, user: &str) -> String {
    format!("{channel}:{user}")
}

fn normalize_non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|v| !v.is_empty())
}

fn remember_assistant_thread(channel: &str, user: &str, thread_ts: &str) {
    let Some(thread_ts) = normalize_non_empty(Some(thread_ts)) else {
        return;
    };
    let cache = SLACK_ASSISTANT_THREADS.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut guard) = cache.lock() else {
        return;
    };
    guard.insert(slack_assistant_key(channel, user), thread_ts.to_string());
}

fn resolve_assistant_thread(channel: &str, user: &str) -> Option<String> {
    let cache = SLACK_ASSISTANT_THREADS.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(guard) = cache.lock() else {
        return None;
    };
    guard.get(&slack_assistant_key(channel, user)).cloned()
}

fn normalize_slack_thread_ts(thread_ts: Option<&str>) -> Option<&str> {
    thread_ts.map(str::trim).filter(|v| !v.is_empty())
}

fn extract_slack_thread_ts(event: &serde_json::Value) -> Option<String> {
    [
        event.get("thread_ts").and_then(|v| v.as_str()),
        event
            .pointer("/assistant_thread/thread_ts")
            .and_then(|v| v.as_str()),
        event
            .pointer("/assistant_thread/channel_thread_ts")
            .and_then(|v| v.as_str()),
        event.pointer("/message/thread_ts").and_then(|v| v.as_str()),
    ]
    .into_iter()
    .flatten()
    .find_map(|v| normalize_non_empty(Some(v)).map(ToOwned::to_owned))
}

fn should_handle_assistant_event(event_type: &str) -> bool {
    matches!(
        event_type,
        "assistant_thread_started" | "assistant_thread_context_changed"
    )
}

fn extract_assistant_event_channel_user(event: &serde_json::Value) -> Option<(String, String)> {
    let channel = [
        event.get("channel").and_then(|v| v.as_str()),
        event
            .pointer("/assistant_thread/channel_id")
            .and_then(|v| v.as_str()),
    ]
    .into_iter()
    .flatten()
    .find_map(|v| normalize_non_empty(Some(v)).map(ToOwned::to_owned))?;

    let user = [
        event.get("user").and_then(|v| v.as_str()),
        event
            .pointer("/assistant_thread/user_id")
            .and_then(|v| v.as_str()),
    ]
    .into_iter()
    .flatten()
    .find_map(|v| normalize_non_empty(Some(v)).map(ToOwned::to_owned))?;

    Some((channel, user))
}

fn slack_external_chat_id(channel: &str, thread_ts: Option<&str>) -> String {
    match normalize_slack_thread_ts(thread_ts) {
        Some(thread_ts) => format!("{channel}:{thread_ts}"),
        None => channel.to_string(),
    }
}

fn split_slack_external_chat_id(external_chat_id: &str) -> (&str, Option<&str>) {
    let normalized = external_chat_id.trim();
    if let Some((channel, thread_ts)) = normalized.split_once(':') {
        let channel = channel.trim();
        let thread_ts = thread_ts.trim();
        if !channel.is_empty() && !thread_ts.is_empty() {
            return (channel, Some(thread_ts));
        }
    }
    (normalized, None)
}

fn slack_chat_title(channel: &str, thread_ts: Option<&str>) -> String {
    match normalize_slack_thread_ts(thread_ts) {
        Some(thread_ts) => format!("slack-{channel}-thread-{thread_ts}"),
        None => format!("slack-{channel}"),
    }
}

fn should_skip_slack_message_subtype(subtype: Option<&str>) -> bool {
    match subtype {
        None => false,
        Some("thread_broadcast") | Some("reply_broadcast") => false,
        Some("file_share") => false, // file/image attachments from users
        Some(_) => true,
    }
}

/// Longest message text sent in one `chat.postMessage`.
const SLACK_MAX_LEN: usize = 4000;

/// Converts the model's Markdown to Slack `mrkdwn`: Slack shows a fence's
/// language tag as a code line and `**bold**`, `[text](url)` and `# heading`
/// literally. Code (fenced and inline) is left untouched.
fn to_slack_mrkdwn(text: &str) -> String {
    static INLINE: OnceLock<[(regex::Regex, &'static str); 4]> = OnceLock::new();
    let inline = INLINE.get_or_init(|| {
        [
            (
                regex::Regex::new(r"\[([^\]\n]+)\]\((https?://[^)\s]+)\)").unwrap(),
                "<$2|$1>",
            ),
            (regex::Regex::new(r"\*\*([^*\n]+?)\*\*").unwrap(), "*$1*"),
            (regex::Regex::new(r"__([^_\n]+?)__").unwrap(), "*$1*"),
            (regex::Regex::new(r"~~([^~\n]+?)~~").unwrap(), "~$1~"),
        ]
    });
    static HEADING: OnceLock<regex::Regex> = OnceLock::new();
    let heading = HEADING.get_or_init(|| regex::Regex::new(r"^#{1,6}\s+(.+?)\s*#*\s*$").unwrap());

    let convert_prose = |segment: &str| -> String {
        let mut out = segment.to_string();
        for (re, rep) in inline.iter() {
            out = re.replace_all(&out, *rep).into_owned();
        }
        out
    };

    let mut out = Vec::new();
    let mut in_fence = false;
    for line in text.split('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            // Slack has no language tags: keep only the fence.
            let indent = &line[..line.len() - trimmed.len()];
            out.push(format!("{indent}```"));
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            out.push(line.to_string());
            continue;
        }
        let line = match heading.captures(line) {
            Some(c) => format!("**{}**", c[1].trim_matches('*')),
            None => line.to_string(),
        };
        let line = match line.strip_prefix("* ").or_else(|| line.strip_prefix("- ")) {
            Some(rest) => format!("• {rest}"),
            None => line,
        };
        // Leave inline code spans (odd segments between backticks) as they are.
        let converted: Vec<String> = line
            .split('`')
            .enumerate()
            .map(|(i, part)| {
                if i % 2 == 0 {
                    convert_prose(part)
                } else {
                    part.to_string()
                }
            })
            .collect();
        out.push(converted.join("`"));
    }
    out.join("\n")
}

/// `chat.postMessage` body; a blank `thread_ts` posts to the channel.
fn message_body(channel: &str, thread_ts: Option<&str>, text: &str) -> serde_json::Value {
    let mut body = serde_json::json!({
        "channel": channel,
        "text": to_slack_mrkdwn(text),
    });
    if let Some(thread_ts) = normalize_slack_thread_ts(thread_ts) {
        body["thread_ts"] = serde_json::Value::String(thread_ts.to_string());
    }
    body
}

/// `chat.update` body replacing the text of a plain message.
fn update_body(channel: &str, ts: &str, text: &str) -> serde_json::Value {
    serde_json::json!({
        "channel": channel,
        "ts": ts,
        "text": to_slack_mrkdwn(text),
    })
}

/// `chat.update` body that turns a button message into the acknowledgement:
/// `chat.update` keeps a message's blocks unless they are replaced, so the
/// blocks are emptied to remove the buttons.
fn button_ack_body(channel: &str, ts: &str, ack_text: &str) -> serde_json::Value {
    let mut body = update_body(channel, ts, ack_text);
    body["blocks"] = serde_json::json!([]);
    body
}

/// `chat.postMessage` body with the text and one Block Kit row of buttons.
/// Each button carries its id as both `action_id` and `value`; the
/// `block_actions` payload hands them back.
fn buttons_body(
    channel: &str,
    thread_ts: Option<&str>,
    text: &str,
    buttons: &[ChannelButton],
) -> serde_json::Value {
    let elements: Vec<serde_json::Value> = buttons
        .iter()
        .map(|b| {
            let mut button = serde_json::json!({
                "type": "button",
                "text": {"type": "plain_text", "text": b.label},
                "action_id": b.id,
                "value": b.id,
            });
            // Block Kit has two accents; a button without one is neutral.
            match b.style {
                ButtonStyle::Success => button["style"] = "primary".into(),
                ButtonStyle::Danger => button["style"] = "danger".into(),
                ButtonStyle::Primary => {}
            }
            button
        })
        .collect();
    let mut body = message_body(channel, thread_ts, text);
    body["blocks"] = serde_json::json!([
        {"type": "section", "text": {"type": "mrkdwn", "text": to_slack_mrkdwn(text)}},
        {"type": "actions", "elements": elements},
    ]);
    body
}

/// The Slack channel and thread an outbound action addresses. The thread
/// the inbound message arrived in wins over one encoded in the chat id
/// (`channel:thread_ts`).
fn slack_target<'a>(
    external_chat_id: &'a str,
    ctx: &'a OutboundContext,
) -> Result<(&'a str, Option<&'a str>), String> {
    let (channel, encoded_thread) = split_slack_external_chat_id(external_chat_id);
    if channel.is_empty() {
        return Err("Invalid Slack external_chat_id: empty channel".to_string());
    }
    let thread = normalize_slack_thread_ts(ctx.thread.as_deref()).or(encoded_thread);
    Ok((channel, thread))
}

impl SlackAdapter {
    pub fn new(name: String, bot_token: String) -> Self {
        SlackAdapter {
            name,
            bot_token,
            http_client: reqwest::Client::new(),
            api_base: "https://slack.com/api".to_string(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_api_base(mut self, api_base: impl Into<String>) -> Self {
        self.api_base = api_base.into();
        self
    }

    /// The parsed response of a Web API call; `ok: false` is an error.
    async fn api_result(
        method: &str,
        resp: reqwest::Response,
    ) -> Result<serde_json::Value, String> {
        let status = resp.status();
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("Failed to parse Slack {method} response (HTTP {status}): {e}"))?;
        if json.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let err = json
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            return Err(format!("Slack {method} error: {err}"));
        }
        Ok(json)
    }

    /// Call a Web API method with a JSON body and the bot token.
    async fn call(
        &self,
        method: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let resp = self
            .http_client
            .post(format!("{}/{method}", self.api_base))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {}", self.bot_token),
            )
            .json(body)
            .send()
            .await
            .map_err(|e| format!("Slack {method} request failed: {e}"))?;
        Self::api_result(method, resp).await
    }

    /// Post text, split at [`SLACK_MAX_LEN`]. Returns the message `ts` when
    /// the text went out as one message (so it can be edited later).
    async fn post_text(
        &self,
        channel: &str,
        thread_ts: Option<&str>,
        text: &str,
    ) -> Result<Option<String>, String> {
        let chunks = split_text(text, SLACK_MAX_LEN);
        let single = chunks.len() == 1;
        let mut ts = None;
        for chunk in chunks {
            let posted = self
                .call(
                    "chat.postMessage",
                    &message_body(channel, thread_ts, &chunk),
                )
                .await?;
            ts = posted
                .get("ts")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
        }
        Ok(ts.filter(|_| single))
    }

    /// Upload a file to a channel or thread. Slack retired `files.upload`;
    /// this is its replacement: ask for an upload URL, send the bytes there,
    /// then complete the upload into the channel.
    async fn upload_file(
        &self,
        channel: &str,
        thread_ts: Option<&str>,
        file_path: &Path,
        initial_comment: Option<&str>,
        fallback_name: &str,
    ) -> Result<(), String> {
        let filename = file_path
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or(fallback_name)
            .to_string();
        let bytes = tokio::fs::read(file_path)
            .await
            .map_err(|e| format!("Failed to read file to upload: {e}"))?;
        if bytes.is_empty() {
            return Err(format!("Slack does not accept an empty file: {filename}"));
        }

        let length = bytes.len().to_string();
        let resp = self
            .http_client
            .get(format!("{}/files.getUploadURLExternal", self.api_base))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {}", self.bot_token),
            )
            .query(&[("filename", filename.as_str()), ("length", length.as_str())])
            .send()
            .await
            .map_err(|e| format!("Slack files.getUploadURLExternal request failed: {e}"))?;
        let ticket = Self::api_result("files.getUploadURLExternal", resp).await?;
        let field = |key: &str| {
            ticket
                .get(key)
                .and_then(|v| v.as_str())
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("Slack files.getUploadURLExternal returned no {key}"))
        };
        let upload_url = field("upload_url")?;
        let file_id = field("file_id")?;

        let sent = self
            .http_client
            .post(&upload_url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes)
            .send()
            .await
            .map_err(|e| format!("Failed to upload Slack file: {e}"))?;
        if !sent.status().is_success() {
            return Err(format!(
                "Failed to upload Slack file: HTTP {}",
                sent.status()
            ));
        }

        let mut body = serde_json::json!({
            "files": [{ "id": file_id, "title": filename }],
            "channel_id": channel,
        });
        if let Some(comment) = initial_comment.filter(|c| !c.trim().is_empty()) {
            body["initial_comment"] = serde_json::json!(comment);
        }
        if let Some(ts) = thread_ts {
            body["thread_ts"] = serde_json::json!(ts);
        }
        self.call("files.completeUploadExternal", &body)
            .await
            .map(|_| ())
    }
}

#[async_trait::async_trait]
impl ChannelAdapter for SlackAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ChannelCapabilities {
        capabilities::SLACK.capabilities
    }

    fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)> {
        vec![
            ("slack", ConversationKind::Group),
            ("slack_dm", ConversationKind::Private),
        ]
    }

    /// Tool and scheduler sends are stored as one outbox row per native
    /// message, so a retry resumes at the message that failed.
    fn text_chunk_limit_bytes(&self) -> Option<usize> {
        Some(SLACK_MAX_LEN)
    }

    async fn send_text(&self, external_chat_id: &str, text: &str) -> Result<(), String> {
        let ctx = OutboundContext::default();
        let (channel, thread_ts) = slack_target(external_chat_id, &ctx)?;
        self.post_text(channel, thread_ts, text).await.map(|_| ())
    }

    async fn send_reply(
        &self,
        external_chat_id: &str,
        text: &str,
        ctx: &OutboundContext,
    ) -> Result<(), String> {
        let (channel, thread_ts) = slack_target(external_chat_id, ctx)?;
        self.post_text(channel, thread_ts, text).await.map(|_| ())
    }

    async fn send_reply_tracked(
        &self,
        external_chat_id: &str,
        text: &str,
        ctx: &OutboundContext,
        _delivery_id: &str,
    ) -> Result<(), microclaw::engine::channel_adapter::PartialDelivery> {
        let (channel, thread_ts) = slack_target(external_chat_id, ctx).map_err(|e| {
            microclaw::engine::channel_adapter::PartialDelivery::nothing_delivered(text, e)
        })?;
        microclaw::engine::channel_adapter::send_parts_in_order(
            split_text(text, SLACK_MAX_LEN),
            |_, part| async move {
                self.call("chat.postMessage", &message_body(channel, thread_ts, &part))
                    .await
                    .map(|_| ())
            },
        )
        .await
    }

    async fn send_notice(
        &self,
        external_chat_id: &str,
        text: &str,
        ctx: &OutboundContext,
    ) -> Result<Option<String>, String> {
        let (channel, thread_ts) = slack_target(external_chat_id, ctx)?;
        self.post_text(channel, thread_ts, text).await
    }

    async fn edit_text(
        &self,
        external_chat_id: &str,
        message_id: &str,
        text: &str,
    ) -> Result<(), String> {
        let (channel, _) = split_slack_external_chat_id(external_chat_id);
        self.call("chat.update", &update_body(channel, message_id, text))
            .await
            .map(|_| ())
    }

    async fn send_buttons(
        &self,
        external_chat_id: &str,
        text: &str,
        buttons: &[ChannelButton],
        ctx: &OutboundContext,
    ) -> Result<Option<String>, String> {
        let (channel, thread_ts) = slack_target(external_chat_id, ctx)?;
        let posted = self
            .call(
                "chat.postMessage",
                &buttons_body(channel, thread_ts, text, buttons),
            )
            .await?;
        Ok(posted
            .get("ts")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned))
    }

    /// The Socket Mode envelope is acknowledged when it is received; this
    /// replaces the button message with the chosen label.
    async fn answer_button(&self, tap: &ButtonTapHandle, ack_text: &str) -> Result<(), String> {
        let Some(message_ts) = normalize_non_empty(tap.message_id.as_deref()) else {
            return Ok(());
        };
        let (channel, _) = split_slack_external_chat_id(&tap.external_chat_id);
        self.call(
            "chat.update",
            &button_ack_body(channel, message_ts, ack_text),
        )
        .await
        .map(|_| ())
    }

    async fn send_voice(
        &self,
        external_chat_id: &str,
        audio_path: &Path,
        ctx: &OutboundContext,
    ) -> Result<(), String> {
        let (channel, thread_ts) = slack_target(external_chat_id, ctx)?;
        self.upload_file(channel, thread_ts, audio_path, None, "reply.mp3")
            .await
    }

    async fn send_attachment(
        &self,
        external_chat_id: &str,
        file_path: &Path,
        caption: Option<&str>,
    ) -> Result<String, String> {
        let ctx = OutboundContext::default();
        let (channel, thread_ts) = slack_target(external_chat_id, &ctx)?;
        self.upload_file(
            channel,
            thread_ts,
            file_path,
            Some(caption.unwrap_or_default()),
            "attachment.bin",
        )
        .await?;

        Ok(match caption {
            Some(c) => format!("[attachment:{}] {}", file_path.display(), c),
            None => format!("[attachment:{}]", file_path.display()),
        })
    }
}

/// Registry entry: one runtime per configured bot account.
pub struct SlackChannel;

pub static DESCRIPTOR: SlackChannel = SlackChannel;

impl ChannelDescriptor for SlackChannel {
    fn declaration(&self) -> &'static capabilities::ChannelDeclaration {
        &capabilities::SLACK
    }

    fn build(&self, config: &crate::config::Config) -> Result<Vec<ChannelRuntime>, String> {
        Ok(build_slack_runtime_contexts(config)
            .into_iter()
            .map(|ctx| {
                let adapter = Arc::new(SlackAdapter::new(
                    ctx.channel_name.clone(),
                    ctx.bot_token.clone(),
                ));
                let summary = format!(
                    "{} (Socket Mode)",
                    crate::channels::registry::adapter_summary(
                        "Slack",
                        &ctx.channel_name,
                        &ctx.bot_username
                    )
                );
                let model = ctx.model.clone();
                ChannelRuntime::new(
                    ctx.channel_name.clone(),
                    adapter,
                    summary,
                    move |state| async move { start_slack_bot(state, ctx).await },
                )
                .with_model(model)
            })
            .collect())
    }
}

/// Request a WebSocket URL from Slack's apps.connections.open endpoint.
async fn open_socket_mode_connection(app_token: &str) -> Result<String, String> {
    let client = reqwest::Client::new();
    let resp = client
        .post("https://slack.com/api/apps.connections.open")
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {app_token}"),
        )
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .send()
        .await
        .map_err(|e| format!("Failed to call apps.connections.open: {e}"))?;

    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse connections.open response: {e}"))?;

    if body.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let err = body
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        return Err(format!("apps.connections.open failed: {err}"));
    }

    body.get("url")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "apps.connections.open response missing url".to_string())
}

/// Resolve the bot's own Slack user ID via auth.test.
async fn resolve_bot_user_id(bot_token: &str) -> Result<String, String> {
    let client = reqwest::Client::new();
    let resp = client
        .post("https://slack.com/api/auth.test")
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {bot_token}"),
        )
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .send()
        .await
        .map_err(|e| format!("auth.test failed: {e}"))?;

    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse auth.test response: {e}"))?;
    info!("Slack auth.test response: {}", body);

    if body.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let err = body
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        return Err(format!("auth.test failed: {err}"));
    }

    body.get("user_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "auth.test response missing user_id".to_string())
}

/// Download all audio attachments from a Slack `files` array, transcribe them
/// via the configured STT provider, and return inbound-formatted text. Returns
/// `None` if no audio attachments are present (so the caller keeps the original
/// text). When transcription is not configured this is a no-op as well — the
/// original message is preserved verbatim.
async fn maybe_inject_slack_audio_transcripts(
    app_state: &AppState,
    bot_token: &str,
    files: &[serde_json::Value],
    user: &str,
    original_text: &str,
    max_bytes: u64,
) -> Option<String> {
    let audio_files: Vec<&serde_json::Value> = files
        .iter()
        .filter(|f| {
            f.get("mimetype")
                .and_then(|v| v.as_str())
                .map(|m| m.starts_with("audio/"))
                .unwrap_or(false)
        })
        .collect();
    if audio_files.is_empty() {
        return None;
    }
    if !crate::voice::can_transcribe(&app_state.config) {
        return None;
    }

    let client = reqwest::Client::new();
    let mut transcripts: Vec<String> = Vec::new();
    for file in audio_files {
        let url = file
            .get("url_private")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if url.is_empty() {
            continue;
        }
        if let Some(content_length) = file.get("size").and_then(|v| v.as_u64()) {
            if content_length > max_bytes {
                warn!(
                    "Slack: skipping audio download; size={} exceeds max_bytes={}",
                    content_length, max_bytes
                );
                continue;
            }
        }
        let bytes = match client
            .get(url)
            .header("Authorization", format!("Bearer {bot_token}"))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(b) if b.len() as u64 <= max_bytes => b.to_vec(),
                Ok(b) => {
                    warn!(
                        "Slack: skipping audio; size={} exceeds max_bytes={}",
                        b.len(),
                        max_bytes
                    );
                    continue;
                }
                Err(e) => {
                    warn!("Slack: failed to read audio bytes: {e}");
                    continue;
                }
            },
            Ok(resp) => {
                warn!("Slack: audio download returned HTTP {}", resp.status());
                continue;
            }
            Err(e) => {
                warn!("Slack: failed to download audio: {e}");
                continue;
            }
        };
        match crate::voice::transcribe_audio(&app_state.config, &bytes).await {
            Ok(t) => transcripts.push(crate::voice::format_voice_inbound(user, &t)),
            Err(e) => {
                warn!("Slack: voice transcription failed: {e}");
                transcripts.push(crate::voice::format_voice_inbound_error(user, &e));
            }
        }
    }
    if transcripts.is_empty() {
        return None;
    }
    let joined = transcripts.join("\n");
    if original_text.trim().is_empty() {
        Some(joined)
    } else {
        Some(format!("{}\n\n{}", original_text.trim(), joined))
    }
}

/// Download the first image from a Slack `files` array and return it as (base64, media_type).
/// Slack requires the bot token as a Bearer header to access `url_private`.
async fn download_first_slack_image(
    bot_token: &str,
    files: &[serde_json::Value],
    max_bytes: u64,
) -> Option<(String, String)> {
    for file in files {
        let mimetype = file.get("mimetype").and_then(|v| v.as_str()).unwrap_or("");
        if !mimetype.starts_with("image/") {
            continue;
        }
        let url = file
            .get("url_private")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if url.is_empty() {
            continue;
        }
        let client = reqwest::Client::new();
        match client
            .get(url)
            .header("Authorization", format!("Bearer {bot_token}"))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Some(content_length) = resp.content_length() {
                    if content_length > max_bytes {
                        warn!(
                            "Slack: skipping image download; content-length={} exceeds max_bytes={}",
                            content_length, max_bytes
                        );
                        continue;
                    }
                }
                match resp.bytes().await {
                    Ok(bytes) => {
                        if bytes.len() as u64 > max_bytes {
                            warn!(
                                "Slack: skipping image; size={} exceeds max_bytes={}",
                                bytes.len(),
                                max_bytes
                            );
                            continue;
                        }
                        use base64::Engine;
                        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                        let media_type = guess_slack_image_media_type(&bytes, mimetype);
                        return Some((b64, media_type));
                    }
                    Err(e) => {
                        warn!("Slack: failed to read image bytes: {e}");
                    }
                }
            }
            Ok(resp) => {
                warn!("Slack: image download returned HTTP {}", resp.status());
            }
            Err(e) => {
                warn!("Slack: failed to download image: {e}");
            }
        }
    }
    None
}

fn guess_slack_image_media_type(data: &[u8], mimetype: &str) -> String {
    if data.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
        "image/png".into()
    } else if data.starts_with(&[0xFF, 0xD8]) {
        "image/jpeg".into()
    } else if data.starts_with(b"GIF") {
        "image/gif".into()
    } else if data.starts_with(b"RIFF") && data.len() >= 12 && &data[8..12] == b"WEBP" {
        "image/webp".into()
    } else if !mimetype.is_empty() {
        mimetype.into()
    } else {
        "image/jpeg".into()
    }
}

#[derive(Clone)]
pub struct SlackRuntimeContext {
    pub channel_name: String,
    pub app_token: String,
    pub bot_token: String,
    pub allowed_channels: Vec<String>,
    pub bot_username: String,
    pub model: Option<String>,
    pub capture_unmentioned_images: bool,
    pub inbound_image_max_bytes: u64,
}

/// Start the Slack bot using Socket Mode.
pub async fn start_slack_bot(app_state: Arc<AppState>, runtime: SlackRuntimeContext) {
    mark_channel_started(&runtime.channel_name);

    let bot_user_id = match resolve_bot_user_id(&runtime.bot_token).await {
        Ok(id) => {
            info!("Slack bot user ID: {id}");
            id
        }
        Err(e) => {
            error!(
                "Slack channel failed to start: {e}. If this is an authentication error, \
                 check `slack.bot_token` and `slack.app_token` — run `microclaw setup`."
            );
            return;
        }
    };

    loop {
        if let Err(e) = run_socket_mode(app_state.clone(), runtime.clone(), &bot_user_id).await {
            warn!("Slack Socket Mode disconnected: {e}");
        }
        info!("Slack: reconnecting in 5 seconds...");
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

async fn run_socket_mode(
    app_state: Arc<AppState>,
    runtime: SlackRuntimeContext,
    bot_user_id: &str,
) -> Result<(), String> {
    let ws_url = open_socket_mode_connection(&runtime.app_token).await?;
    info!("Slack Socket Mode: connecting to WebSocket...");

    crate::tls::ensure_rustls_crypto_provider()
        .map_err(|e| format!("WebSocket TLS init failed: {e}"))?;

    let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .map_err(|e| format!("WebSocket connect failed: {e}"))?;

    info!("Slack Socket Mode: connected");

    let (mut write, mut read) = ws_stream.split();

    while let Some(msg_result) = read.next().await {
        let msg = match msg_result {
            Ok(m) => m,
            Err(e) => {
                return Err(format!("WebSocket read error: {e}"));
            }
        };

        match msg {
            WsMessage::Text(text) => {
                let envelope: serde_json::Value = match serde_json::from_str(&text) {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("Slack: failed to parse envelope: {e}");
                        continue;
                    }
                };

                // Acknowledge the envelope immediately
                if let Some(envelope_id) = envelope.get("envelope_id").and_then(|v| v.as_str()) {
                    let ack = serde_json::json!({ "envelope_id": envelope_id });
                    if let Err(e) = write.send(WsMessage::Text(ack.to_string())).await {
                        warn!("Slack: failed to send ack: {e}");
                    }
                }

                let envelope_type = envelope.get("type").and_then(|v| v.as_str()).unwrap_or("");

                // Block Kit button taps arrive as `interactive` envelopes in
                // Socket Mode.
                if envelope_type == "interactive" {
                    if let Some(tap) = envelope
                        .get("payload")
                        .and_then(|payload| parse_slack_button_tap(&runtime, payload))
                    {
                        let state = app_state.clone();
                        tokio::spawn(async move {
                            process_button_tap(state, tap).await;
                        });
                    }
                    continue;
                }

                if envelope_type == "events_api" {
                    let event = &envelope["payload"]["event"];
                    let event_type = event.get("type").and_then(|v| v.as_str()).unwrap_or("");

                    if should_handle_assistant_event(event_type) {
                        let assistant_thread_ts = extract_slack_thread_ts(event);
                        if let Some((assistant_channel, assistant_user)) =
                            extract_assistant_event_channel_user(event)
                        {
                            if let Some(thread_ts) = assistant_thread_ts {
                                remember_assistant_thread(
                                    &assistant_channel,
                                    &assistant_user,
                                    &thread_ts,
                                );
                            }
                        }
                        continue;
                    }

                    if event_type == "message" || event_type == "app_mention" {
                        let Some(mut event) =
                            parse_slack_message_event(event_type, event, bot_user_id)
                        else {
                            continue;
                        };
                        info!(
                            "Slack event: channel={} text={:?} files={} event_type={}",
                            event.channel,
                            event.text,
                            event.files.len(),
                            event_type
                        );
                        apply_assistant_thread(&mut event);
                        tokio::spawn(handle_slack_event(
                            app_state.clone(),
                            runtime.clone(),
                            bot_user_id.to_string(),
                            event,
                        ));
                    }
                }
            }
            WsMessage::Close(_) => {
                return Err("WebSocket closed by server".to_string());
            }
            WsMessage::Ping(data) => {
                if let Err(e) = write.send(WsMessage::Pong(data)).await {
                    warn!("Slack: failed to send pong: {e}");
                }
            }
            _ => {}
        }
    }

    Err("WebSocket stream ended".to_string())
}

/// The fields of a Slack `message` / `app_mention` event the translation
/// needs.
#[derive(Debug, Clone, PartialEq)]
struct SlackEvent {
    channel: String,
    user: String,
    text: String,
    is_dm: bool,
    is_app_mention: bool,
    thread_ts: Option<String>,
    ts: String,
    files: Vec<serde_json::Value>,
}

/// Read a `message` / `app_mention` event. Returns `None` for what is never
/// a user message: system and edit subtypes, the bot's own messages, events
/// without a user or channel, and events with neither text nor files.
fn parse_slack_message_event(
    event_type: &str,
    event: &serde_json::Value,
    bot_user_id: &str,
) -> Option<SlackEvent> {
    let field = |key: &str| event.get(key).and_then(|v| v.as_str()).unwrap_or("");

    // Skip system/edit variants, but keep user-visible thread broadcasts.
    if should_skip_slack_message_subtype(event.get("subtype").and_then(|v| v.as_str())) {
        return None;
    }
    let user = field("user");
    if user.is_empty() || user == bot_user_id {
        return None;
    }
    let channel = field("channel");
    let text = field("text");
    let files: Vec<serde_json::Value> = event
        .get("files")
        .and_then(|f| f.as_array())
        .cloned()
        .unwrap_or_default();
    if channel.is_empty() || (text.is_empty() && files.is_empty()) {
        return None;
    }
    Some(SlackEvent {
        channel: channel.to_string(),
        user: user.to_string(),
        text: text.to_string(),
        is_dm: field("channel_type") == "im",
        is_app_mention: event_type == "app_mention",
        thread_ts: extract_slack_thread_ts(event),
        ts: field("ts").to_string(),
        files,
    })
}

/// A direct message without a thread continues the assistant thread Slack
/// last announced for that user; a threaded message becomes that thread.
fn apply_assistant_thread(event: &mut SlackEvent) {
    match event.thread_ts.as_deref() {
        Some(thread_ts) => remember_assistant_thread(&event.channel, &event.user, thread_ts),
        None if event.is_dm => {
            event.thread_ts = resolve_assistant_thread(&event.channel, &event.user);
        }
        None => {}
    }
}

/// Translate a Slack event into the channel-neutral inbound message.
///
/// Returns `None` for a channel outside the allow-list (a direct message is
/// never a channel, so the list does not apply to it). Channel chatter that
/// does not address the bot goes to the pipeline unaddressed: it is stored,
/// so the bot can catch up when it is mentioned later, and not answered.
/// `capture_unmentioned_images` lets an unmentioned channel message with
/// files through as if it were addressed.
fn translate_slack_event(
    runtime: &SlackRuntimeContext,
    bot_user_id: &str,
    event: &SlackEvent,
) -> Option<InboundMessage> {
    if !event.is_dm
        && !runtime.allowed_channels.is_empty()
        && !runtime.allowed_channels.contains(&event.channel)
    {
        return None;
    }

    let mentioned =
        event.is_dm || event.is_app_mention || event.text.contains(&format!("<@{bot_user_id}>"));
    let is_slash = is_slash_command(&event.text);
    let captured = runtime.capture_unmentioned_images && !event.files.is_empty() && !event.is_dm;

    let thread_ts = event.thread_ts.as_deref();
    Some(InboundMessage {
        chat_kind: if event.is_dm {
            ConversationKind::Private
        } else {
            ConversationKind::Group
        },
        chat_title: Some(slack_chat_title(&event.channel, thread_ts)),
        sender_id: Some(event.user.clone()),
        timestamp_ms: parse_epoch_ms_from_seconds_fraction(&event.ts),
        // An unmentioned slash command is left to the pipeline's
        // `allow_group_slash_without_mention` rule.
        addressed: mentioned || (captured && !is_slash),
        thread: normalize_slack_thread_ts(thread_ts).map(ToOwned::to_owned),
        bot_username: runtime.bot_username.clone(),
        ..InboundMessage::text_message(
            runtime.channel_name.clone(),
            slack_external_chat_id(&event.channel, thread_ts),
            if event.is_dm { "slack_dm" } else { "slack" },
            event.user.clone(),
            event.ts.clone(),
            event.text.clone(),
        )
    })
}

/// Download what the message's files contribute: audio is transcribed into
/// the text (a voice message), the first image is attached for vision.
/// A slash command is plain text, so its files are left alone.
async fn attach_slack_media(
    app_state: &AppState,
    runtime: &SlackRuntimeContext,
    event: &SlackEvent,
    inbound: &mut InboundMessage,
) {
    // Files are only fetched for a message the bot will answer.
    if event.files.is_empty() || !inbound.addressed || is_slash_command(&inbound.text) {
        return;
    }
    if let Some(text) = maybe_inject_slack_audio_transcripts(
        app_state,
        &runtime.bot_token,
        &event.files,
        &event.user,
        &inbound.text,
        runtime.inbound_image_max_bytes,
    )
    .await
    {
        inbound.text = text;
        inbound.voice = true;
    }
    if let Some((base64, media_type)) = download_first_slack_image(
        &runtime.bot_token,
        &event.files,
        runtime.inbound_image_max_bytes,
    )
    .await
    {
        inbound.images.push(InboundImage { base64, media_type });
    }
}

async fn handle_slack_event(
    app_state: Arc<AppState>,
    runtime: SlackRuntimeContext,
    bot_user_id: String,
    event: SlackEvent,
) {
    let Some(mut inbound) = translate_slack_event(&runtime, &bot_user_id, &event) else {
        return;
    };
    attach_slack_media(&app_state, &runtime, &event, &mut inbound).await;
    process_inbound(app_state, inbound).await;
}

/// Translate a Socket Mode `interactive` payload (a Block Kit button tap)
/// into the pipeline's button tap. The button id travels in the action's
/// `value`; the message that carried the buttons is edited to acknowledge.
fn parse_slack_button_tap(
    runtime: &SlackRuntimeContext,
    payload: &serde_json::Value,
) -> Option<ButtonTap> {
    if payload.get("type").and_then(|v| v.as_str()) != Some("block_actions") {
        return None;
    }
    let first = |pointers: &[&str]| {
        pointers.iter().find_map(|p| {
            normalize_non_empty(payload.pointer(p).and_then(|v| v.as_str())).map(ToOwned::to_owned)
        })
    };
    let button_id = first(&["/actions/0/value", "/actions/0/action_id"])?;
    let channel = first(&["/channel/id", "/container/channel_id"])?;
    Some(ButtonTap {
        channel: runtime.channel_name.clone(),
        button_id,
        clicker_name: first(&["/user/username", "/user/name"])
            .unwrap_or_else(|| "slack-user".to_string()),
        clicker_id: first(&["/user/id"]),
        handle: ButtonTapHandle {
            external_chat_id: channel,
            message_id: first(&["/message/ts", "/container/message_ts"]),
            callback_token: None,
        },
        thread: first(&["/message/thread_ts", "/container/thread_ts"]),
        bot_username: runtime.bot_username.clone(),
    })
}

/// Contract-test fixture: a sample platform event run through this channel's
/// own translation (see `channels/contract_tests.rs`).
#[cfg(test)]
pub(crate) fn contract_inbound(
    sample: &crate::channels::contract_tests::ContractSample,
) -> Option<InboundMessage> {
    let runtime = SlackRuntimeContext {
        channel_name: "slack".into(),
        app_token: String::new(),
        bot_token: String::new(),
        allowed_channels: Vec::new(),
        bot_username: crate::channels::contract_tests::BOT_NAME.into(),
        model: None,
        capture_unmentioned_images: false,
        inbound_image_max_bytes: 0,
    };
    let text = if sample.group && sample.mention {
        format!("<@UBOT> {}", sample.text)
    } else {
        sample.text.clone()
    };
    let event = serde_json::json!({
        "type": "message",
        "channel": if sample.group { "C0TEAM" } else { "D0ALICE" },
        "channel_type": if sample.group { "channel" } else { "im" },
        "user": "U0ALICE",
        "text": text,
        "ts": format!("{}.{:06}", sample.timestamp_ms / 1000, sample.seq % 1_000_000),
    });
    let parsed = parse_slack_message_event("message", &event, "UBOT")?;
    translate_slack_event(&runtime, "UBOT", &parsed)
}

#[cfg(test)]
mod tests {
    #[test]
    fn markdown_becomes_slack_mrkdwn_and_code_is_untouched() {
        let md = "# Plan\n**bold** and [docs](https://example.com) ~~old~~\n- item `**raw**`\n```rust\nlet x = **y**;\n```";
        assert_eq!(
            super::to_slack_mrkdwn(md),
            "*Plan*\n*bold* and <https://example.com|docs> ~old~\n• item `**raw**`\n```\nlet x = **y**;\n```"
        );
        assert_eq!(super::to_slack_mrkdwn("hi"), "hi");
    }

    use super::*;
    use crate::channels::inbound::{approval_buttons, parse_approval_button_id};

    fn runtime() -> SlackRuntimeContext {
        SlackRuntimeContext {
            channel_name: "slack.ops".to_string(),
            app_token: "xapp-test".to_string(),
            bot_token: "xoxb-test".to_string(),
            allowed_channels: Vec::new(),
            bot_username: "clawbot".to_string(),
            model: None,
            capture_unmentioned_images: false,
            inbound_image_max_bytes: 1024,
        }
    }

    fn channel_event(text: &str) -> serde_json::Value {
        serde_json::json!({
            "type": "message",
            "channel": "C111",
            "channel_type": "channel",
            "user": "U222",
            "text": text,
            "ts": "1740659112.001200",
        })
    }

    fn parsed(event: &serde_json::Value) -> SlackEvent {
        let event_type = event["type"].as_str().unwrap();
        parse_slack_message_event(event_type, event, "UBOT").expect("event")
    }

    #[test]
    fn adapter_declares_the_table_capabilities() {
        let adapter = SlackAdapter::new("slack".into(), "xoxb-test".into());
        assert_eq!(adapter.capabilities(), capabilities::SLACK.capabilities);
        assert_eq!(
            capabilities::SLACK.capabilities.max_text_len,
            Some(SLACK_MAX_LEN)
        );
    }

    #[test]
    fn parse_event_reads_the_message_fields() {
        let mut event = channel_event("<@UBOT> hi");
        event["thread_ts"] = "1740650000.000100".into();
        event["files"] = serde_json::json!([{"mimetype": "image/png"}]);
        let parsed = parsed(&event);
        assert_eq!(parsed.channel, "C111");
        assert_eq!(parsed.user, "U222");
        assert_eq!(parsed.text, "<@UBOT> hi");
        assert!(!parsed.is_dm);
        assert!(!parsed.is_app_mention);
        assert_eq!(parsed.thread_ts.as_deref(), Some("1740650000.000100"));
        assert_eq!(parsed.ts, "1740659112.001200");
        assert_eq!(parsed.files.len(), 1);
    }

    #[test]
    fn parse_event_skips_what_is_not_a_user_message() {
        let parse = |event: &serde_json::Value| parse_slack_message_event("message", event, "UBOT");

        let mut edited = channel_event("hi");
        edited["subtype"] = "message_changed".into();
        assert_eq!(parse(&edited), None);

        let mut own = channel_event("hi");
        own["user"] = "UBOT".into();
        assert_eq!(parse(&own), None);

        let mut no_user = channel_event("hi");
        no_user.as_object_mut().unwrap().remove("user");
        assert_eq!(parse(&no_user), None);

        let mut no_channel = channel_event("hi");
        no_channel["channel"] = "".into();
        assert_eq!(parse(&no_channel), None);

        assert_eq!(parse(&channel_event("")), None);

        // A file-only message has no text but is still a message.
        let mut file_only = channel_event("");
        file_only["subtype"] = "file_share".into();
        file_only["files"] = serde_json::json!([{"mimetype": "image/png"}]);
        assert!(parse(&file_only).is_some());
    }

    #[test]
    fn translate_channel_mention_in_a_thread() {
        let mut event = channel_event("<@UBOT> deploy status?");
        event["thread_ts"] = "1740650000.000100".into();
        let msg = translate_slack_event(&runtime(), "UBOT", &parsed(&event)).expect("inbound");
        assert_eq!(msg.channel, "slack.ops");
        assert_eq!(msg.external_chat_id, "C111:1740650000.000100");
        assert_eq!(msg.chat_kind, ConversationKind::Group);
        assert_eq!(msg.db_chat_type, "slack");
        assert_eq!(
            msg.chat_title.as_deref(),
            Some("slack-C111-thread-1740650000.000100")
        );
        assert_eq!(msg.sender_id.as_deref(), Some("U222"));
        assert_eq!(msg.sender_name, "U222");
        assert_eq!(msg.message_id, "1740659112.001200");
        assert_eq!(msg.timestamp_ms, Some(1_740_659_112_001));
        // The mention is kept in the text, as it always was.
        assert_eq!(msg.text, "<@UBOT> deploy status?");
        assert!(msg.images.is_empty() && msg.attachments.is_empty());
        assert_eq!(msg.reply_quote, None);
        assert!(msg.addressed);
        assert_eq!(msg.thread.as_deref(), Some("1740650000.000100"));
        assert!(!msg.voice);
        assert_eq!(msg.fallback_chat_id, None);
        assert_eq!(msg.bot_username, "clawbot");
    }

    #[test]
    fn translate_direct_message_and_app_mention() {
        let mut dm = channel_event("hello");
        dm["channel"] = "D999".into();
        dm["channel_type"] = "im".into();
        let msg = translate_slack_event(&runtime(), "UBOT", &parsed(&dm)).expect("inbound");
        assert_eq!(msg.external_chat_id, "D999");
        assert_eq!(msg.chat_kind, ConversationKind::Private);
        assert_eq!(msg.db_chat_type, "slack_dm");
        assert_eq!(msg.chat_title.as_deref(), Some("slack-D999"));
        assert!(msg.addressed);
        assert_eq!(msg.thread, None);

        let mut mention = channel_event("hello");
        mention["type"] = "app_mention".into();
        let msg = translate_slack_event(&runtime(), "UBOT", &parsed(&mention)).expect("inbound");
        assert!(msg.addressed);
    }

    #[test]
    fn translate_passes_channel_chatter_unaddressed() {
        // Stored for catch-up, never answered.
        let event = parsed(&channel_event("lunch?"));
        let msg = translate_slack_event(&runtime(), "UBOT", &event).expect("inbound");
        assert!(!msg.addressed);

        // An unmentioned slash command goes to the pipeline unaddressed, so
        // `allow_group_slash_without_mention` decides.
        let slash = parsed(&channel_event("/status"));
        let msg = translate_slack_event(&runtime(), "UBOT", &slash).expect("inbound");
        assert!(!msg.addressed);
    }

    #[test]
    fn translate_captures_unmentioned_files_when_configured() {
        let mut event = channel_event("look at this");
        event["files"] = serde_json::json!([{"mimetype": "image/png"}]);
        let event = parsed(&event);
        let msg = translate_slack_event(&runtime(), "UBOT", &event).expect("inbound");
        assert!(!msg.addressed);

        let mut capturing = runtime();
        capturing.capture_unmentioned_images = true;
        let msg = translate_slack_event(&capturing, "UBOT", &event).expect("inbound");
        assert!(msg.addressed);
        // Without files there is nothing to capture.
        let plain = parsed(&channel_event("lunch?"));
        let msg = translate_slack_event(&capturing, "UBOT", &plain).expect("inbound");
        assert!(!msg.addressed);
    }

    #[test]
    fn translate_honours_the_channel_allow_list() {
        let event = parsed(&channel_event("<@UBOT> hi"));
        let mut limited = runtime();
        limited.allowed_channels = vec!["C999".to_string()];
        assert!(translate_slack_event(&limited, "UBOT", &event).is_none());
        // A direct message is not a channel: the list never drops it.
        let mut dm = channel_event("hi");
        dm["channel"] = "D999".into();
        dm["channel_type"] = "im".into();
        assert!(translate_slack_event(&limited, "UBOT", &parsed(&dm)).is_some());
        limited.allowed_channels.push("C111".to_string());
        assert!(translate_slack_event(&limited, "UBOT", &event).is_some());
    }

    #[test]
    fn message_body_adds_the_thread_only_when_present() {
        assert_eq!(
            message_body("C111", None, "hi"),
            serde_json::json!({"channel": "C111", "text": "hi"})
        );
        assert_eq!(
            message_body("C111", Some("  "), "hi"),
            serde_json::json!({"channel": "C111", "text": "hi"})
        );
        assert_eq!(
            message_body("C111", Some("1.2"), "hi"),
            serde_json::json!({"channel": "C111", "text": "hi", "thread_ts": "1.2"})
        );
    }

    #[test]
    fn update_bodies_edit_text_and_clear_buttons() {
        assert_eq!(
            update_body("C111", "1.2", "50%"),
            serde_json::json!({"channel": "C111", "ts": "1.2", "text": "50%"})
        );
        assert_eq!(
            button_ack_body("C111", "1.2", "Approved"),
            serde_json::json!({"channel": "C111", "ts": "1.2", "text": "Approved", "blocks": []})
        );
    }

    #[test]
    fn buttons_body_carries_the_button_ids() {
        let buttons = approval_buttons(
            crate::config::UserMessageLanguage::default(),
            77,
            ConversationKind::Private,
        );
        let body = buttons_body("C111", Some("1.2"), "Choose", &buttons);
        assert_eq!(body["channel"], "C111");
        assert_eq!(body["thread_ts"], "1.2");
        assert_eq!(body["text"], "Choose");
        assert_eq!(body["blocks"][0]["type"], "section");
        assert_eq!(body["blocks"][0]["text"]["text"], "Choose");
        assert_eq!(body["blocks"][1]["type"], "actions");
        let elements = body["blocks"][1]["elements"].as_array().unwrap();
        assert_eq!(elements.len(), 3);
        for (element, button) in elements.iter().zip(&buttons) {
            assert_eq!(element["type"], "button");
            assert_eq!(element["text"]["text"], button.label.as_str());
            assert_eq!(element["action_id"], button.id.as_str());
            assert_eq!(element["value"], button.id.as_str());
        }
        assert_eq!(elements[0]["value"], "apv:1:77:p");
        assert_eq!(elements[0]["style"], "primary");
        assert!(elements[1].get("style").is_none());
        assert_eq!(elements[2]["style"], "danger");
    }

    #[test]
    fn button_tap_is_parsed_from_a_block_actions_payload() {
        let payload = serde_json::json!({
            "type": "block_actions",
            "user": {"id": "U222", "username": "alice", "name": "alice.s"},
            "channel": {"id": "C111", "name": "ops"},
            "container": {
                "type": "message",
                "message_ts": "1740659200.000300",
                "channel_id": "C111"
            },
            "message": {
                "ts": "1740659200.000300",
                "thread_ts": "1740650000.000100",
                "text": "Choose"
            },
            "response_url": "https://hooks.slack.invalid/actions/T1/2/3",
            "actions": [{
                "type": "button",
                "action_id": "apv:2:77:g",
                "block_id": "b1",
                "value": "apv:2:77:g",
                "action_ts": "1740659201.000000"
            }]
        });
        let tap = parse_slack_button_tap(&runtime(), &payload).expect("tap");
        assert_eq!(tap.channel, "slack.ops");
        assert_eq!(tap.button_id, "apv:2:77:g");
        assert_eq!(
            parse_approval_button_id(&tap.button_id),
            Some((2, 77, ConversationKind::Group))
        );
        assert_eq!(tap.clicker_name, "alice");
        assert_eq!(tap.handle.external_chat_id, "C111");
        assert_eq!(tap.handle.message_id.as_deref(), Some("1740659200.000300"));
        assert_eq!(tap.handle.callback_token, None);
        assert_eq!(tap.thread.as_deref(), Some("1740650000.000100"));
        assert_eq!(tap.bot_username, "clawbot");
    }

    #[test]
    fn button_tap_ignores_other_interactive_payloads() {
        let view = serde_json::json!({"type": "view_submission", "user": {"id": "U1"}});
        assert!(parse_slack_button_tap(&runtime(), &view).is_none());
        let no_action = serde_json::json!({
            "type": "block_actions",
            "channel": {"id": "C111"},
            "actions": []
        });
        assert!(parse_slack_button_tap(&runtime(), &no_action).is_none());
        // Without a user name the stored reply still has a sender.
        let anonymous = serde_json::json!({
            "type": "block_actions",
            "container": {"channel_id": "C111", "message_ts": "1.2"},
            "actions": [{"action_id": "apv:1:5:p"}]
        });
        let tap = parse_slack_button_tap(&runtime(), &anonymous).expect("tap");
        assert_eq!(tap.button_id, "apv:1:5:p");
        assert_eq!(tap.clicker_name, "slack-user");
        assert_eq!(tap.handle.external_chat_id, "C111");
        assert_eq!(tap.handle.message_id.as_deref(), Some("1.2"));
        assert_eq!(tap.thread, None);
    }

    #[test]
    fn target_prefers_the_inbound_thread_over_the_encoded_one() {
        let none = OutboundContext::default();
        assert_eq!(slack_target("C111", &none), Ok(("C111", None)));
        assert_eq!(slack_target("C111:1.2", &none), Ok(("C111", Some("1.2"))));
        let threaded = OutboundContext {
            thread: Some("3.4".to_string()),
            reply_to_message_id: Some("9.9".to_string()),
        };
        assert_eq!(slack_target("C111", &threaded), Ok(("C111", Some("3.4"))));
        assert_eq!(
            slack_target("C111:1.2", &threaded),
            Ok(("C111", Some("3.4")))
        );
        let blank = OutboundContext {
            thread: Some(" ".to_string()),
            reply_to_message_id: None,
        };
        assert_eq!(slack_target("C111:1.2", &blank), Ok(("C111", Some("1.2"))));
        assert!(slack_target("  ", &none).is_err());
    }

    #[test]
    fn descriptor_builds_one_runtime_per_account() {
        let mut cfg = crate::config::Config::test_defaults();
        cfg.channels.insert(
            "slack".to_string(),
            serde_yaml::from_str(
                r#"
default_account: main
accounts:
  main:
    bot_token: xoxb-main
    app_token: xapp-main
    model: "  gpt-test  "
  ops:
    bot_token: xoxb-ops
    app_token: xapp-ops
    bot_username: opsbot
  half:
    bot_token: xoxb-half
    app_token: ""
"#,
            )
            .unwrap(),
        );
        let runtimes = DESCRIPTOR.build(&cfg).expect("build");
        let names: Vec<&str> = runtimes.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["slack", "slack.ops"]);
        assert_eq!(runtimes[0].adapter.name(), "slack");
        assert_eq!(runtimes[0].model.as_deref(), Some("gpt-test"));
        assert_eq!(runtimes[1].model, None);
        assert_eq!(
            runtimes[1].summary,
            "Slack bot adapter 'slack.ops' as @opsbot (Socket Mode)"
        );
    }

    #[test]
    fn test_slack_chat_id_and_title_use_thread_ts() {
        assert_eq!(
            slack_external_chat_id("D123", Some("1740659112.001200")),
            "D123:1740659112.001200"
        );
        assert_eq!(
            slack_chat_title("D123", Some("1740659112.001200")),
            "slack-D123-thread-1740659112.001200"
        );
    }

    #[test]
    fn test_slack_chat_id_and_title_ignore_blank_thread_ts() {
        assert_eq!(slack_external_chat_id("D123", Some("   ")), "D123");
        assert_eq!(slack_chat_title("D123", Some("   ")), "slack-D123");
    }

    #[test]
    fn test_split_slack_external_chat_id() {
        assert_eq!(
            split_slack_external_chat_id("D123:1740659112.001200"),
            ("D123", Some("1740659112.001200"))
        );
        assert_eq!(split_slack_external_chat_id("D123"), ("D123", None));
    }

    #[test]
    fn test_should_skip_slack_message_subtype_allows_thread_broadcast_variants() {
        assert!(!should_skip_slack_message_subtype(None));
        assert!(!should_skip_slack_message_subtype(Some("thread_broadcast")));
        assert!(!should_skip_slack_message_subtype(Some("reply_broadcast")));
    }

    #[test]
    fn test_should_skip_slack_message_subtype_skips_other_variants() {
        assert!(should_skip_slack_message_subtype(Some("message_changed")));
        assert!(should_skip_slack_message_subtype(Some("bot_message")));
    }

    #[test]
    fn test_should_skip_slack_message_subtype_allows_file_share() {
        assert!(!should_skip_slack_message_subtype(Some("file_share")));
    }

    #[test]
    fn test_guess_slack_image_media_type_from_magic_bytes() {
        // PNG magic bytes
        assert_eq!(
            guess_slack_image_media_type(&[0x89, 0x50, 0x4E, 0x47, 0x0D], "image/png"),
            "image/png"
        );
        // JPEG magic bytes
        assert_eq!(
            guess_slack_image_media_type(&[0xFF, 0xD8, 0x00], "image/jpeg"),
            "image/jpeg"
        );
        // Falls back to mimetype for unknown bytes
        assert_eq!(
            guess_slack_image_media_type(&[0x00, 0x01, 0x02], "image/webp"),
            "image/webp"
        );
        // Falls back to jpeg for truly unknown
        assert_eq!(
            guess_slack_image_media_type(&[0x00, 0x01, 0x02], ""),
            "image/jpeg"
        );
    }

    #[test]
    fn test_slack_channel_config_defaults_for_image_capture_settings() {
        let cfg: SlackChannelConfig = serde_yaml::from_str("{}").unwrap();
        assert!(!cfg.capture_unmentioned_images);
        assert_eq!(cfg.inbound_image_max_mb, 20);
    }

    #[test]
    fn test_build_slack_runtime_contexts_account_overrides_image_capture_settings() {
        let mut cfg = crate::config::Config::test_defaults();
        cfg.channels.insert(
            "slack".to_string(),
            serde_yaml::from_str(
                r#"
capture_unmentioned_images: false
inbound_image_max_mb: 1
accounts:
  default:
    bot_token: xoxb-account
    app_token: xapp-account
    capture_unmentioned_images: true
    inbound_image_max_mb: 2
"#,
            )
            .unwrap(),
        );

        let runtimes = build_slack_runtime_contexts(&cfg);
        assert_eq!(runtimes.len(), 1);
        assert!(runtimes[0].capture_unmentioned_images);
        assert_eq!(runtimes[0].inbound_image_max_bytes, 2 * 1024 * 1024);
    }

    #[test]
    fn test_build_slack_runtime_contexts_image_limit_uses_default_when_zero() {
        let mut cfg = crate::config::Config::test_defaults();
        cfg.channels.insert(
            "slack".to_string(),
            serde_yaml::from_str(
                r#"
bot_token: xoxb-top
app_token: xapp-top
capture_unmentioned_images: false
inbound_image_max_mb: 0
"#,
            )
            .unwrap(),
        );

        let runtimes = build_slack_runtime_contexts(&cfg);
        assert_eq!(runtimes.len(), 1);
        assert_eq!(runtimes[0].inbound_image_max_bytes, 20 * 1024 * 1024);
    }

    #[test]
    fn test_extract_slack_thread_ts_prefers_top_level_then_assistant() {
        let event = serde_json::json!({
            "thread_ts": "111.222",
            "assistant_thread": {
                "thread_ts": "333.444",
                "channel_thread_ts": "555.666"
            },
            "message": { "thread_ts": "777.888" }
        });
        assert_eq!(extract_slack_thread_ts(&event).as_deref(), Some("111.222"));
    }

    #[test]
    fn test_extract_slack_thread_ts_uses_assistant_fallbacks() {
        let event = serde_json::json!({
            "assistant_thread": {
                "thread_ts": "333.444"
            }
        });
        assert_eq!(extract_slack_thread_ts(&event).as_deref(), Some("333.444"));
    }

    #[test]
    fn test_extract_assistant_event_channel_user_from_assistant_payload() {
        let event = serde_json::json!({
            "assistant_thread": {
                "channel_id": "D123",
                "user_id": "U456"
            }
        });
        assert_eq!(
            extract_assistant_event_channel_user(&event),
            Some(("D123".to_string(), "U456".to_string()))
        );
    }
    /// A stand-in Slack Web API for the three upload calls.
    async fn upload_stand_in() -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
    ) {
        use axum::routing::{get, post};
        type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;
        let seen: Seen = Default::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let upload_url = format!("{base}/upload/F123");
        let app = axum::Router::new()
            .route(
                "/api/files.getUploadURLExternal",
                get({
                    let seen = seen.clone();
                    move |axum::extract::RawQuery(q): axum::extract::RawQuery| {
                        let seen = seen.clone();
                        let upload_url = upload_url.clone();
                        async move {
                            seen.lock()
                                .unwrap()
                                .push(("ticket".into(), q.unwrap_or_default()));
                            axum::Json(serde_json::json!({
                                "ok": true, "upload_url": upload_url, "file_id": "F123"
                            }))
                        }
                    }
                }),
            )
            .route(
                "/upload/F123",
                post({
                    let seen = seen.clone();
                    move |body: String| {
                        let seen = seen.clone();
                        async move {
                            seen.lock().unwrap().push(("bytes".into(), body));
                            "OK"
                        }
                    }
                }),
            )
            .route(
                "/api/files.completeUploadExternal",
                post({
                    let seen = seen.clone();
                    move |body: String| {
                        let seen = seen.clone();
                        async move {
                            seen.lock().unwrap().push(("complete".into(), body));
                            axum::Json(serde_json::json!({ "ok": true }))
                        }
                    }
                }),
            );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("{base}/api"), seen)
    }

    #[tokio::test]
    async fn an_attachment_goes_through_the_external_upload_calls() {
        let (api_base, seen) = upload_stand_in().await;
        let mut adapter = SlackAdapter::new("slack".into(), "xoxb-test".into());
        adapter.api_base = api_base;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hello.txt");
        std::fs::write(&file, "hello").unwrap();

        adapter
            .send_attachment("C1:1700000000.000100", &file, Some("a note"))
            .await
            .expect("upload");

        let seen = seen.lock().unwrap().clone();
        let steps: Vec<&str> = seen.iter().map(|(step, _)| step.as_str()).collect();
        assert_eq!(steps, ["ticket", "bytes", "complete"]);
        assert!(seen[0].1.contains("filename=hello.txt"), "{}", seen[0].1);
        assert!(seen[0].1.contains("length=5"), "{}", seen[0].1);
        assert_eq!(seen[1].1, "hello");
        let complete: serde_json::Value = serde_json::from_str(&seen[2].1).unwrap();
        assert_eq!(complete["files"][0]["id"], "F123");
        assert_eq!(complete["files"][0]["title"], "hello.txt");
        assert_eq!(complete["channel_id"], "C1");
        assert_eq!(complete["thread_ts"], "1700000000.000100");
        assert_eq!(complete["initial_comment"], "a note");
    }

    #[tokio::test]
    async fn an_empty_file_is_refused_before_any_call() {
        let (api_base, seen) = upload_stand_in().await;
        let mut adapter = SlackAdapter::new("slack".into(), "xoxb-test".into());
        adapter.api_base = api_base;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("empty.txt");
        std::fs::write(&file, "").unwrap();

        let err = adapter
            .send_attachment("C1", &file, None)
            .await
            .expect_err("empty file");
        assert!(err.contains("empty file"), "{err}");
        assert!(seen.lock().unwrap().is_empty());
    }
}
