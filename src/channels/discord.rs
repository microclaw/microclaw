use std::collections::HashMap;
use std::error::Error;
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::json;
use serenity::async_trait;
use serenity::model::channel::Message as DiscordMessage;
use serenity::model::gateway::Ready;
use serenity::prelude::*;
use tracing::{error, info, warn};

use crate::channels::capabilities;
use crate::channels::inbound::{
    process_button_tap, process_inbound, ButtonTap, InboundImage, InboundMessage, ReplyQuote,
};
use crate::channels::registry::{ChannelDescriptor, ChannelRuntime};
use crate::channels::startup_guard::mark_channel_started;
use crate::runtime::AppState;
use microclaw::engine::channel::ConversationKind;
use microclaw::engine::channel_adapter::{
    ButtonStyle, ButtonTapHandle, ChannelAdapter, ChannelButton, ChannelCapabilities,
    OutboundContext,
};
use microclaw::protocol::text::{floor_char_boundary, split_text};

#[derive(Debug, Clone, Deserialize)]
pub struct DiscordAccountConfig {
    pub bot_token: String,
    #[serde(
        default,
        deserialize_with = "microclaw::engine::config_persistence::deserialize_u64_id_list"
    )]
    pub allowed_channels: Vec<u64>,
    #[serde(default)]
    pub no_mention: bool,
    #[serde(default)]
    pub bot_username: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct DiscordChannelConfig {
    #[serde(default)]
    pub bot_token: String,
    #[serde(
        default,
        deserialize_with = "microclaw::engine::config_persistence::deserialize_u64_id_list"
    )]
    pub allowed_channels: Vec<u64>,
    #[serde(default)]
    pub no_mention: bool,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub accounts: HashMap<String, DiscordAccountConfig>,
    #[serde(default)]
    pub default_account: Option<String>,
}

fn pick_default_account_id(
    configured: Option<&str>,
    accounts: &HashMap<String, DiscordAccountConfig>,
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

pub fn build_discord_runtime_contexts(
    config: &crate::config::Config,
) -> Vec<(String, DiscordRuntimeContext)> {
    let Some(discord_cfg) = config.channel_config::<DiscordChannelConfig>("discord") else {
        return Vec::new();
    };

    let default_account = pick_default_account_id(
        discord_cfg.default_account.as_deref(),
        &discord_cfg.accounts,
    );
    let mut runtimes = Vec::new();
    let mut account_ids: Vec<String> = discord_cfg.accounts.keys().cloned().collect();
    account_ids.sort();
    for account_id in account_ids {
        let Some(account_cfg) = discord_cfg.accounts.get(&account_id) else {
            continue;
        };
        if !account_cfg.enabled || account_cfg.bot_token.trim().is_empty() {
            continue;
        }
        let is_default = default_account
            .as_deref()
            .map(|v| v == account_id.as_str())
            .unwrap_or(false);
        let channel_name = if is_default {
            "discord".to_string()
        } else {
            format!("discord.{account_id}")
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
        runtimes.push((
            account_cfg.bot_token.clone(),
            DiscordRuntimeContext {
                channel_name,
                allowed_channels: account_cfg.allowed_channels.clone(),
                no_mention: account_cfg.no_mention,
                bot_username,
                model,
            },
        ));
    }

    if runtimes.is_empty() && !discord_cfg.bot_token.trim().is_empty() {
        runtimes.push((
            discord_cfg.bot_token.clone(),
            DiscordRuntimeContext {
                channel_name: "discord".to_string(),
                allowed_channels: discord_cfg.allowed_channels,
                no_mention: discord_cfg.no_mention,
                bot_username: config.bot_username_for_channel("discord"),
                model: discord_cfg
                    .model
                    .as_deref()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(ToOwned::to_owned),
            },
        ));
    }

    runtimes
}

const DISCORD_API: &str = "https://discord.com/api/v10";

/// Longest message content Discord accepts.
const DISCORD_MAX_LEN: usize = 2000;

/// Largest audio attachment that is downloaded for transcription.
const MAX_AUDIO_BYTES: u32 = 25 * 1024 * 1024;
/// Largest image attachment handed to the model, and how many per message.
const MAX_IMAGE_BYTES: u32 = 10 * 1024 * 1024;
const MAX_IMAGES_PER_MESSAGE: usize = 4;

pub struct DiscordAdapter {
    name: String,
    token: String,
    http_client: reqwest::Client,
    /// `DISCORD_API` except in tests, which point it at a stand-in.
    api_base: String,
}

fn format_reqwest_error(prefix: &str, err: &reqwest::Error) -> String {
    let mut details = Vec::new();
    if err.is_timeout() {
        details.push("timeout");
    }
    if err.is_connect() {
        details.push("connect");
    }
    if err.is_request() {
        details.push("request");
    }
    if err.is_body() {
        details.push("body");
    }
    if err.is_decode() {
        details.push("decode");
    }
    if err.is_status() {
        details.push("status");
    }

    let mut source_chain = Vec::new();
    let mut source = err.source();
    while let Some(s) = source {
        source_chain.push(s.to_string());
        source = s.source();
    }

    let url = err
        .url()
        .map(|u| u.as_str().to_string())
        .unwrap_or_default();
    let class = if details.is_empty() {
        "unknown".to_string()
    } else {
        details.join("|")
    };
    if source_chain.is_empty() {
        format!("{prefix}: {err} [class={class}, url={url}]")
    } else {
        format!(
            "{prefix}: {err} [class={class}, url={url}, source_chain={}]",
            source_chain.join(" -> ")
        )
    }
}

/// Split a reply into parts of at most [`DISCORD_MAX_LEN`] bytes, breaking
/// at the last newline of a part when it has one. Parts are never empty.
fn split_discord_text(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut remaining = text;
    while !remaining.is_empty() {
        let len = if remaining.len() <= DISCORD_MAX_LEN {
            remaining.len()
        } else {
            let boundary = floor_char_boundary(remaining, DISCORD_MAX_LEN);
            remaining[..boundary].rfind('\n').unwrap_or(boundary)
        };
        if len > 0 {
            parts.push(&remaining[..len]);
        }
        remaining = &remaining[len..];
        if let Some(rest) = remaining.strip_prefix('\n') {
            remaining = rest;
        }
    }
    parts
}

fn message_body(content: &str) -> serde_json::Value {
    json!({ "content": content })
}

/// Discord button style codes (1 primary, 3 success, 4 danger).
fn button_style_code(style: ButtonStyle) -> u8 {
    match style {
        ButtonStyle::Primary => 1,
        ButtonStyle::Success => 3,
        ButtonStyle::Danger => 4,
    }
}

/// A message with one action row; each button's `custom_id` is the button
/// id, which Discord hands back in the component interaction.
fn buttons_body(text: &str, buttons: &[ChannelButton]) -> serde_json::Value {
    let row: Vec<serde_json::Value> = buttons
        .iter()
        .map(|b| {
            json!({
                "type": 2,
                "style": button_style_code(b.style),
                "label": b.label,
                "custom_id": b.id,
            })
        })
        .collect();
    json!({
        "content": text,
        "components": [{ "type": 1, "components": row }],
    })
}

/// Interaction response type 7 (update message): replace the button message
/// with the acknowledgement and drop its buttons.
fn interaction_ack_body(ack_text: &str) -> serde_json::Value {
    json!({
        "type": 7,
        "data": { "content": ack_text, "components": [] },
    })
}

/// `ButtonTapHandle::callback_token` of a component interaction.
fn interaction_callback_token(interaction_id: u64, interaction_token: &str) -> String {
    format!("{interaction_id}:{interaction_token}")
}

/// Split a callback token back into `(interaction id, interaction token)`.
fn parse_interaction_callback_token(raw: &str) -> Option<(&str, &str)> {
    let (id, token) = raw.split_once(':')?;
    let valid = !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) && !token.is_empty();
    valid.then_some((id, token))
}

impl DiscordAdapter {
    pub fn new(name: String, token: String) -> Self {
        DiscordAdapter {
            name,
            token,
            http_client: reqwest::Client::new(),
            api_base: DISCORD_API.to_string(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_api_base(mut self, api_base: impl Into<String>) -> Self {
        self.api_base = api_base.into();
        self
    }

    fn channel_id(external_chat_id: &str) -> Result<u64, String> {
        external_chat_id
            .parse::<u64>()
            .map_err(|_| format!("Invalid Discord external_chat_id '{}'", external_chat_id))
    }

    fn messages_url(&self, channel_id: u64) -> String {
        format!("{}/channels/{channel_id}/messages", self.api_base)
    }

    /// Send one authorized request; a non-2xx status is an error. `action`
    /// completes the sentence "Failed to …".
    async fn request(
        &self,
        req: reqwest::RequestBuilder,
        action: &str,
    ) -> Result<reqwest::Response, String> {
        let resp = req
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bot {}", self.token),
            )
            .send()
            .await
            .map_err(|e| format_reqwest_error(&format!("Failed to {action}"), &e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!(
                "Failed to {action}: HTTP {status} {}",
                body.chars().take(300).collect::<String>()
            ));
        }
        Ok(resp)
    }

    /// Create a message and return its id.
    async fn post_message(
        &self,
        channel_id: u64,
        body: &serde_json::Value,
    ) -> Result<Option<String>, String> {
        let resp = self
            .request(
                self.http_client
                    .post(self.messages_url(channel_id))
                    .json(body),
                "send Discord message",
            )
            .await?;
        let created: serde_json::Value = resp.json().await.unwrap_or_default();
        Ok(created
            .get("id")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned))
    }
}

#[async_trait::async_trait]
impl ChannelAdapter for DiscordAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ChannelCapabilities {
        capabilities::DISCORD.capabilities
    }

    fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)> {
        vec![("discord", ConversationKind::Private)]
    }

    /// Tool and scheduler sends are stored as one outbox row per native
    /// message, so a retry resumes at the message that failed.
    fn text_chunk_limit_bytes(&self) -> Option<usize> {
        Some(DISCORD_MAX_LEN)
    }

    async fn send_text(&self, external_chat_id: &str, text: &str) -> Result<(), String> {
        let channel_id = Self::channel_id(external_chat_id)?;
        for chunk in split_text(text, DISCORD_MAX_LEN) {
            self.post_message(channel_id, &message_body(&chunk)).await?;
        }
        Ok(())
    }

    /// Every part is attempted even after one fails, so a transient error in
    /// the middle does not drop the rest; any failure makes the reply `Err`.
    async fn send_reply(
        &self,
        external_chat_id: &str,
        text: &str,
        _ctx: &OutboundContext,
    ) -> Result<(), String> {
        let channel_id = Self::channel_id(external_chat_id)?;
        let mut first_error = None;
        for part in split_discord_text(text) {
            if let Err(e) = self.post_message(channel_id, &message_body(part)).await {
                warn!("Discord: send failed: {e}");
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Parts are sent in order and sending stops at the first failure, so
    /// the outbox can resume there without reordering the reply.
    async fn send_reply_tracked(
        &self,
        external_chat_id: &str,
        text: &str,
        _ctx: &OutboundContext,
        _delivery_id: &str,
    ) -> Result<(), microclaw::engine::channel_adapter::PartialDelivery> {
        let channel_id = Self::channel_id(external_chat_id).map_err(|e| {
            microclaw::engine::channel_adapter::PartialDelivery::nothing_delivered(text, e)
        })?;
        let parts = split_discord_text(text)
            .into_iter()
            .map(str::to_string)
            .collect();
        microclaw::engine::channel_adapter::send_parts_in_order(parts, |_, part| async move {
            self.post_message(channel_id, &message_body(&part))
                .await
                .map(|_| ())
        })
        .await
    }

    /// The message id is returned only for a notice that fits one message;
    /// a longer one is split and cannot be edited as a whole.
    async fn send_notice(
        &self,
        external_chat_id: &str,
        text: &str,
        _ctx: &OutboundContext,
    ) -> Result<Option<String>, String> {
        let channel_id = Self::channel_id(external_chat_id)?;
        let parts = split_discord_text(text);
        if let [only] = parts.as_slice() {
            return self.post_message(channel_id, &message_body(only)).await;
        }
        for part in parts {
            self.post_message(channel_id, &message_body(part)).await?;
        }
        Ok(None)
    }

    async fn edit_text(
        &self,
        external_chat_id: &str,
        message_id: &str,
        text: &str,
    ) -> Result<(), String> {
        let channel_id = Self::channel_id(external_chat_id)?;
        let message_id = message_id
            .parse::<u64>()
            .map_err(|_| format!("Invalid Discord message id '{message_id}'"))?;
        let url = format!("{}/{message_id}", self.messages_url(channel_id));
        self.request(
            self.http_client.patch(url).json(&message_body(text)),
            "edit Discord message",
        )
        .await
        .map(|_| ())
    }

    async fn send_buttons(
        &self,
        external_chat_id: &str,
        text: &str,
        buttons: &[ChannelButton],
        _ctx: &OutboundContext,
    ) -> Result<Option<String>, String> {
        let channel_id = Self::channel_id(external_chat_id)?;
        self.post_message(channel_id, &buttons_body(text, buttons))
            .await
    }

    /// Answers the interaction itself (Discord shows "interaction failed"
    /// unless it is answered within three seconds) by updating the message.
    async fn answer_button(&self, tap: &ButtonTapHandle, ack_text: &str) -> Result<(), String> {
        let (interaction_id, interaction_token) = tap
            .callback_token
            .as_deref()
            .and_then(parse_interaction_callback_token)
            .ok_or_else(|| "Discord button tap has no interaction token".to_string())?;
        let url = format!(
            "{}/interactions/{interaction_id}/{interaction_token}/callback",
            self.api_base
        );
        self.request(
            self.http_client
                .post(url)
                .json(&interaction_ack_body(ack_text)),
            "answer Discord interaction",
        )
        .await
        .map(|_| ())
    }

    async fn send_typing(
        &self,
        external_chat_id: &str,
        _ctx: &OutboundContext,
    ) -> Result<(), String> {
        let channel_id = Self::channel_id(external_chat_id)?;
        let url = format!("{}/channels/{channel_id}/typing", self.api_base);
        self.request(
            self.http_client
                .post(url)
                .header(reqwest::header::CONTENT_LENGTH, 0),
            "send Discord typing indicator",
        )
        .await
        .map(|_| ())
    }

    async fn send_attachment(
        &self,
        external_chat_id: &str,
        file_path: &Path,
        caption: Option<&str>,
    ) -> Result<String, String> {
        let channel_id = Self::channel_id(external_chat_id)?;

        let filename = file_path
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or("attachment.bin")
            .to_string();
        let bytes = tokio::fs::read(file_path)
            .await
            .map_err(|e| format!("Failed to read attachment file: {e}"))?;

        let form = reqwest::multipart::Form::new()
            .text(
                "payload_json",
                message_body(caption.unwrap_or_default()).to_string(),
            )
            .part(
                "files[0]",
                reqwest::multipart::Part::bytes(bytes).file_name(filename),
            );

        self.request(
            self.http_client
                .post(self.messages_url(channel_id))
                .multipart(form),
            "send Discord attachment",
        )
        .await?;

        Ok(match caption {
            Some(c) => format!("[attachment:{}] {}", file_path.display(), c),
            None => format!("[attachment:{}]", file_path.display()),
        })
    }
}

/// Registry entry: one runtime per configured bot account.
pub struct DiscordChannel;

pub static DESCRIPTOR: DiscordChannel = DiscordChannel;

impl ChannelDescriptor for DiscordChannel {
    fn declaration(&self) -> &'static capabilities::ChannelDeclaration {
        &capabilities::DISCORD
    }

    fn build(&self, config: &crate::config::Config) -> Result<Vec<ChannelRuntime>, String> {
        Ok(build_discord_runtime_contexts(config)
            .into_iter()
            .map(|(token, ctx)| {
                let adapter =
                    Arc::new(DiscordAdapter::new(ctx.channel_name.clone(), token.clone()));
                let summary = crate::channels::registry::adapter_summary(
                    "Discord",
                    &ctx.channel_name,
                    &ctx.bot_username,
                );
                let model = ctx.model.clone();
                ChannelRuntime::new(
                    ctx.channel_name.clone(),
                    adapter,
                    summary,
                    move |state| async move { start_discord_bot(state, ctx, &token).await },
                )
                .with_model(model)
            })
            .collect())
    }
}

struct Handler {
    app_state: Arc<AppState>,
    runtime: DiscordRuntimeContext,
}

#[derive(Clone)]
pub struct DiscordRuntimeContext {
    pub channel_name: String,
    pub allowed_channels: Vec<u64>,
    pub no_mention: bool,
    pub bot_username: String,
    pub model: Option<String>,
}

/// The fields of a Discord message the translation needs.
struct DiscordInbound {
    channel_id: u64,
    message_id: u64,
    author_id: u64,
    author_name: String,
    /// Message content, with audio transcriptions appended when `voice`.
    text: String,
    /// Sent in a server channel (not a direct message).
    in_guild: bool,
    mentions_bot: bool,
    timestamp_ms: i64,
    reply_quote: Option<ReplyQuote>,
    voice: bool,
    images: Vec<InboundImage>,
}

/// `allowed_channels` limits which server channels the bot listens in. An
/// empty list admits every channel, and a direct message is never a server
/// channel, so it always passes.
fn channel_allowed(allowed_channels: &[u64], channel_id: u64, in_guild: bool) -> bool {
    !in_guild || allowed_channels.is_empty() || allowed_channels.contains(&channel_id)
}

/// Direct messages always address the bot; a server message does when it
/// mentions the bot or the account answers without a mention.
fn discord_addressed(runtime: &DiscordRuntimeContext, in_guild: bool, mentions_bot: bool) -> bool {
    !in_guild || runtime.no_mention || mentions_bot
}

fn is_image_attachment(att: &serenity::model::channel::Attachment) -> bool {
    att.content_type
        .as_deref()
        .is_some_and(|c| c.starts_with("image/"))
}

/// Download the image attachments of a message for the model to look at.
async fn download_image_attachments(
    attachments: &[serenity::model::channel::Attachment],
) -> Vec<InboundImage> {
    use base64::Engine;
    let client = reqwest::Client::new();
    let mut images = Vec::new();
    for att in attachments.iter().filter(|a| is_image_attachment(a)) {
        if images.len() >= MAX_IMAGES_PER_MESSAGE {
            break;
        }
        if att.size > MAX_IMAGE_BYTES {
            warn!(
                "Discord: skipping image attachment {}; size={} exceeds 10MB",
                att.filename, att.size
            );
            continue;
        }
        match client.get(&att.url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(bytes) => images.push(InboundImage {
                    base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
                    media_type: att
                        .content_type
                        .as_deref()
                        .and_then(|c| c.split(';').next())
                        .unwrap_or("image/jpeg")
                        .trim()
                        .to_string(),
                }),
                Err(e) => warn!("Discord: failed to read image bytes: {e}"),
            },
            Ok(resp) => warn!("Discord: image download HTTP {}", resp.status()),
            Err(e) => warn!("Discord: failed to download image: {e}"),
        }
    }
    images
}

/// Translate a Discord message into the channel-neutral inbound message. A
/// direct message is always addressed to the bot; a server message only
/// when it mentions the bot or the account sets `no_mention`.
fn translate_discord_message(
    runtime: &DiscordRuntimeContext,
    event: DiscordInbound,
) -> InboundMessage {
    InboundMessage {
        chat_kind: if event.in_guild {
            ConversationKind::Group
        } else {
            ConversationKind::Private
        },
        chat_title: Some(format!("discord-{}", event.channel_id)),
        sender_id: Some(event.author_id.to_string()),
        timestamp_ms: Some(event.timestamp_ms),
        reply_quote: event.reply_quote,
        addressed: discord_addressed(runtime, event.in_guild, event.mentions_bot),
        voice: event.voice,
        images: event.images,
        fallback_chat_id: Some(event.channel_id as i64),
        bot_username: runtime.bot_username.clone(),
        ..InboundMessage::text_message(
            runtime.channel_name.clone(),
            event.channel_id.to_string(),
            "discord",
            event.author_name,
            event.message_id.to_string(),
            event.text,
        )
    }
}

/// Translate a tap on a message button into the pipeline's button tap.
fn discord_button_tap(
    runtime: &DiscordRuntimeContext,
    custom_id: &str,
    (clicker_name, clicker_id): (&str, u64),
    channel_id: u64,
    message_id: u64,
    interaction_id: u64,
    interaction_token: &str,
) -> ButtonTap {
    ButtonTap {
        channel: runtime.channel_name.clone(),
        button_id: custom_id.to_string(),
        clicker_name: clicker_name.to_string(),
        clicker_id: Some(clicker_id.to_string()),
        handle: ButtonTapHandle {
            external_chat_id: channel_id.to_string(),
            message_id: Some(message_id.to_string()),
            callback_token: Some(interaction_callback_token(
                interaction_id,
                interaction_token,
            )),
        },
        thread: None,
        bot_username: runtime.bot_username.clone(),
    }
}

/// Download and transcribe the audio attachments of a message (voice
/// messages arrive as attachments with an `audio/*` content type). Returns
/// one formatted line per attachment; empty when there is no audio or no
/// transcription provider.
async fn transcribe_audio_attachments(
    config: &crate::config::Config,
    sender_name: &str,
    attachments: &[serenity::model::channel::Attachment],
) -> Vec<String> {
    let audio: Vec<&serenity::model::channel::Attachment> = attachments
        .iter()
        .filter(|a| {
            a.content_type
                .as_deref()
                .is_some_and(|c| c.starts_with("audio/"))
        })
        .collect();
    if audio.is_empty() || !crate::voice::can_transcribe(config) {
        return Vec::new();
    }

    let client = reqwest::Client::new();
    let mut transcripts = Vec::new();
    for att in audio {
        if att.size > MAX_AUDIO_BYTES {
            warn!(
                "Discord: skipping audio attachment {}; size={} exceeds 25MB",
                att.filename, att.size
            );
            continue;
        }
        let bytes = match client.get(&att.url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(b) => b.to_vec(),
                Err(e) => {
                    warn!("Discord: failed to read audio bytes: {e}");
                    continue;
                }
            },
            Ok(resp) => {
                warn!("Discord: audio download HTTP {}", resp.status());
                continue;
            }
            Err(e) => {
                warn!("Discord: failed to download audio: {e}");
                continue;
            }
        };
        match crate::voice::transcribe_audio(config, &bytes).await {
            Ok(t) => transcripts.push(crate::voice::format_voice_inbound(sender_name, &t)),
            Err(e) => {
                warn!("Discord: voice transcription failed: {e}");
                transcripts.push(crate::voice::format_voice_inbound_error(sender_name, &e));
            }
        }
    }
    transcripts
}

/// The message text followed by its audio transcriptions.
fn text_with_transcripts(text: &str, transcripts: &[String]) -> String {
    let joined = transcripts.join("\n");
    if text.trim().is_empty() {
        joined
    } else {
        format!("{}\n\n{}", text.trim(), joined)
    }
}

#[async_trait]
impl EventHandler for Handler {
    async fn message(&self, ctx: Context, msg: DiscordMessage) {
        // Ignore messages from bots (including ourselves)
        if msg.author.bot {
            return;
        }
        let channel_id = msg.channel_id.get();
        let in_guild = msg.guild_id.is_some();
        if !channel_allowed(&self.runtime.allowed_channels, channel_id, in_guild) {
            return;
        }

        let transcripts = transcribe_audio_attachments(
            &self.app_state.config,
            &msg.author.name,
            &msg.attachments,
        )
        .await;
        let voice = !transcripts.is_empty();
        let text = if voice {
            text_with_transcripts(&msg.content, &transcripts)
        } else {
            msg.content.clone()
        };
        let has_image = msg.attachments.iter().any(is_image_attachment);
        if text.is_empty() && !has_image {
            if in_guild {
                info!(
                    "Discord message content is empty in guild channel {}. If this persists, enable Message Content Intent in Discord Developer Portal (Bot -> Privileged Gateway Intents).",
                    channel_id
                );
            }
            return;
        }

        let mentions_bot = {
            let bot_id = ctx.cache.current_user().id;
            msg.mentions.iter().any(|u| u.id == bot_id)
        };
        // Images are only fetched for a message the bot will answer; a slash
        // command is plain text.
        let images = if has_image
            && discord_addressed(&self.runtime, in_guild, mentions_bot)
            && !crate::chat_commands::is_slash_command(&text)
        {
            download_image_attachments(&msg.attachments).await
        } else {
            Vec::new()
        };
        let inbound = translate_discord_message(
            &self.runtime,
            DiscordInbound {
                channel_id,
                message_id: msg.id.get(),
                author_id: msg.author.id.get(),
                author_name: msg.author.name.clone(),
                text,
                in_guild,
                mentions_bot,
                timestamp_ms: msg.timestamp.unix_timestamp().saturating_mul(1000),
                reply_quote: msg.referenced_message.as_deref().map(|quoted| ReplyQuote {
                    author: Some(quoted.author.name.clone()),
                    text: quoted.content.clone(),
                }),
                voice,
                images,
            },
        );
        process_inbound(self.app_state.clone(), inbound).await;
    }

    async fn ready(&self, _ctx: Context, ready: Ready) {
        info!("Discord bot connected as {}", ready.user.name);
    }

    /// A tap on a message button: hand it to the pipeline, which answers
    /// the interaction through `answer_button`, stores the choice as a
    /// synthetic reply and runs a turn.
    async fn interaction_create(
        &self,
        _ctx: Context,
        interaction: serenity::model::application::Interaction,
    ) {
        let serenity::model::application::Interaction::Component(comp) = interaction else {
            return;
        };
        let tap = discord_button_tap(
            &self.runtime,
            &comp.data.custom_id,
            (&comp.user.name, comp.user.id.get()),
            comp.channel_id.get(),
            comp.message.id.get(),
            comp.id.get(),
            &comp.token,
        );
        process_button_tap(self.app_state.clone(), tap).await;
    }
}

async fn run_discord_client(
    app_state: Arc<AppState>,
    runtime: DiscordRuntimeContext,
    token: &str,
    intents: GatewayIntents,
) -> Result<(), serenity::Error> {
    let handler = Handler { app_state, runtime };
    let mut client = Client::builder(token, intents)
        .event_handler(handler)
        .await?;
    client.start().await
}

fn is_disallowed_gateway_intents(err: &serenity::Error) -> bool {
    let text = err.to_string().to_ascii_lowercase();
    text.contains("disallowed gateway intents")
        || text.contains("disallowed intent")
        || text.contains("4014")
}

/// Start the Discord bot. Called from run_bot() if discord_bot_token is configured.
pub async fn start_discord_bot(
    app_state: Arc<AppState>,
    runtime: DiscordRuntimeContext,
    token: &str,
) {
    mark_channel_started(&runtime.channel_name);
    let base_intents = GatewayIntents::GUILD_MESSAGES | GatewayIntents::DIRECT_MESSAGES;
    let full_intents = base_intents | GatewayIntents::MESSAGE_CONTENT;

    info!("Starting Discord bot (requesting MESSAGE_CONTENT intent)...");
    match run_discord_client(app_state.clone(), runtime.clone(), token, full_intents).await {
        Ok(()) => {}
        Err(e) if is_disallowed_gateway_intents(&e) => {
            warn!(
                "Discord rejected MESSAGE_CONTENT intent (4014). Falling back to non-privileged intents. Enable Message Content Intent in Discord Developer Portal for full behavior."
            );
            if let Err(e2) = run_discord_client(app_state, runtime, token, base_intents).await {
                error!("Discord bot error (fallback intents): {e2}");
            }
        }
        Err(e) => {
            error!(
                "Discord bot failed to start: {e}. If this is an authentication error, \
                 check `discord.bot_token` (from the Discord Developer Portal) — run `microclaw setup`."
            );
        }
    }
}

/// Contract-test fixture: a sample platform event run through this channel's
/// own translation (see `channels/contract_tests.rs`).
#[cfg(test)]
pub(crate) fn contract_inbound(
    sample: &crate::channels::contract_tests::ContractSample,
) -> Option<InboundMessage> {
    let runtime = DiscordRuntimeContext {
        channel_name: "discord".into(),
        allowed_channels: Vec::new(),
        no_mention: false,
        bot_username: crate::channels::contract_tests::BOT_NAME.into(),
        model: None,
    };
    Some(translate_discord_message(
        &runtime,
        DiscordInbound {
            channel_id: if sample.group { 7_000_001 } else { 7_000_002 },
            message_id: u64::from(sample.seq),
            author_id: 4242,
            author_name: "alice".into(),
            text: sample.text.clone(),
            in_guild: sample.group,
            mentions_bot: sample.mention,
            timestamp_ms: sample.timestamp_ms,
            reply_quote: None,
            voice: false,
            images: Vec::new(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels::inbound::{approval_buttons, parse_approval_button_id};

    fn runtime(no_mention: bool) -> DiscordRuntimeContext {
        DiscordRuntimeContext {
            channel_name: "discord.ops".to_string(),
            allowed_channels: Vec::new(),
            no_mention,
            bot_username: "clawbot".to_string(),
            model: None,
        }
    }

    fn event(in_guild: bool, mentions_bot: bool) -> DiscordInbound {
        DiscordInbound {
            channel_id: 1122334455,
            message_id: 987654321,
            author_id: 42,
            author_name: "alice".to_string(),
            text: "hello".to_string(),
            in_guild,
            mentions_bot,
            timestamp_ms: 1_700_000_000_000,
            reply_quote: None,
            voice: false,
            images: Vec::new(),
        }
    }

    #[test]
    fn adapter_declares_the_table_capabilities() {
        let adapter = DiscordAdapter::new("discord".into(), "token".into());
        assert_eq!(adapter.capabilities(), capabilities::DISCORD.capabilities);
        assert_eq!(
            capabilities::DISCORD.capabilities.max_text_len,
            Some(DISCORD_MAX_LEN)
        );
    }

    #[test]
    fn translate_direct_message() {
        let msg = translate_discord_message(&runtime(false), event(false, false));
        assert_eq!(msg.channel, "discord.ops");
        assert_eq!(msg.external_chat_id, "1122334455");
        assert_eq!(msg.chat_kind, ConversationKind::Private);
        assert_eq!(msg.db_chat_type, "discord");
        assert_eq!(msg.chat_title.as_deref(), Some("discord-1122334455"));
        assert_eq!(msg.sender_id.as_deref(), Some("42"));
        assert_eq!(msg.sender_name, "alice");
        assert_eq!(msg.message_id, "987654321");
        assert_eq!(msg.timestamp_ms, Some(1_700_000_000_000));
        assert_eq!(msg.text, "hello");
        assert!(msg.images.is_empty() && msg.attachments.is_empty());
        assert!(msg.addressed);
        assert_eq!(msg.thread, None);
        assert!(!msg.voice);
        assert_eq!(msg.fallback_chat_id, Some(1122334455));
        assert_eq!(msg.bot_username, "clawbot");
    }

    #[test]
    fn translate_server_message_is_addressed_only_by_mention_or_no_mention() {
        let msg = translate_discord_message(&runtime(false), event(true, false));
        assert_eq!(msg.chat_kind, ConversationKind::Group);
        assert_eq!(msg.db_chat_type, "discord");
        assert!(!msg.addressed);

        assert!(translate_discord_message(&runtime(false), event(true, true)).addressed);
        assert!(translate_discord_message(&runtime(true), event(true, false)).addressed);
    }

    #[test]
    fn translate_carries_the_reply_quote_and_the_voice_flag() {
        let mut ev = event(true, true);
        ev.reply_quote = Some(ReplyQuote {
            author: Some("bob".to_string()),
            text: "the plan".to_string(),
        });
        ev.voice = true;
        let msg = translate_discord_message(&runtime(false), ev);
        // The pipeline adds the quote prefix; the text is left alone here.
        assert_eq!(msg.text, "hello");
        let quote = msg.reply_quote.expect("quote");
        assert_eq!(quote.author.as_deref(), Some("bob"));
        assert_eq!(quote.text, "the plan");
        assert!(msg.voice);
    }

    #[test]
    fn allow_list_filters_channels() {
        assert!(channel_allowed(&[], 7, true));
        assert!(channel_allowed(&[5, 7], 7, true));
        assert!(!channel_allowed(&[5], 7, true));
        // A direct message is not a server channel: the list never drops it.
        assert!(channel_allowed(&[5], 7, false));
    }

    #[test]
    fn transcripts_follow_the_message_text() {
        let t = ["[voice message from a]: hi".to_string()];
        assert_eq!(
            text_with_transcripts("  ", &t),
            "[voice message from a]: hi"
        );
        assert_eq!(
            text_with_transcripts(" note ", &t),
            "note\n\n[voice message from a]: hi"
        );
    }

    #[test]
    fn split_keeps_a_short_reply_whole() {
        assert_eq!(split_discord_text("hello\nworld"), ["hello\nworld"]);
        assert!(split_discord_text("").is_empty());
    }

    #[test]
    fn split_breaks_at_the_last_newline_within_the_limit() {
        let first = "a".repeat(1500);
        let second = "b".repeat(1500);
        let text = format!("{first}\n{second}");
        assert_eq!(split_discord_text(&text), [first.as_str(), second.as_str()]);
    }

    #[test]
    fn split_hard_cuts_on_a_char_boundary_and_never_yields_an_empty_part() {
        // 3-byte characters: 2000 is not a boundary, 1998 is.
        let text = "界".repeat(700);
        let parts = split_discord_text(&text);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].len(), 1998);
        assert_eq!(parts.concat(), text);

        // A blank line straddling the limit leaves a tail that starts with a
        // newline and has no other one to break at. That used to produce an
        // empty part, which Discord rejects.
        let text = format!("{}\n\n{}", "a".repeat(1999), "b".repeat(2100));
        let parts = split_discord_text(&text);
        let lengths: Vec<usize> = parts.iter().map(|p| p.len()).collect();
        assert_eq!(lengths, [1999, 2000, 100]);
    }

    #[test]
    fn buttons_body_is_one_action_row_with_the_button_ids() {
        let buttons = approval_buttons(
            crate::config::UserMessageLanguage::default(),
            77,
            ConversationKind::Group,
        );
        let body = buttons_body("Choose", &buttons);
        assert_eq!(body["content"], "Choose");
        assert_eq!(body["components"].as_array().unwrap().len(), 1);
        assert_eq!(body["components"][0]["type"], 1);
        let row = body["components"][0]["components"].as_array().unwrap();
        assert_eq!(row.len(), 3);
        let ids: Vec<&str> = row
            .iter()
            .map(|b| b["custom_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["apv:1:77:g", "apv:2:77:g", "apv:3:77:g"]);
        let styles: Vec<u64> = row.iter().map(|b| b["style"].as_u64().unwrap()).collect();
        assert_eq!(styles, [3, 1, 4]);
        for (button, sent) in row.iter().zip(&buttons) {
            assert_eq!(button["type"], 2);
            assert_eq!(button["label"], sent.label.as_str());
        }
    }

    #[test]
    fn interaction_ack_updates_the_message_and_removes_the_buttons() {
        assert_eq!(
            interaction_ack_body("Approved"),
            json!({ "type": 7, "data": { "content": "Approved", "components": [] } })
        );
    }

    #[test]
    fn callback_token_round_trips() {
        let raw = interaction_callback_token(123456789, "aW50:ZXJh.Y3Rpb24");
        assert_eq!(raw, "123456789:aW50:ZXJh.Y3Rpb24");
        assert_eq!(
            parse_interaction_callback_token(&raw),
            Some(("123456789", "aW50:ZXJh.Y3Rpb24"))
        );
        assert_eq!(parse_interaction_callback_token("no-separator"), None);
        assert_eq!(parse_interaction_callback_token("abc:token"), None);
        assert_eq!(parse_interaction_callback_token("123:"), None);
        assert_eq!(parse_interaction_callback_token(":token"), None);
    }

    #[test]
    fn button_tap_hands_the_custom_id_back_verbatim() {
        let tap = discord_button_tap(
            &runtime(false),
            "apv:2:77:g",
            ("alice", 42),
            1122334455,
            555,
            999,
            "tok",
        );
        assert_eq!(tap.channel, "discord.ops");
        assert_eq!(tap.button_id, "apv:2:77:g");
        assert_eq!(
            parse_approval_button_id(&tap.button_id),
            Some((2, 77, ConversationKind::Group))
        );
        assert_eq!(tap.clicker_name, "alice");
        assert_eq!(tap.handle.external_chat_id, "1122334455");
        assert_eq!(tap.handle.message_id.as_deref(), Some("555"));
        assert_eq!(tap.handle.callback_token.as_deref(), Some("999:tok"));
        assert_eq!(tap.thread, None);
        assert_eq!(tap.bot_username, "clawbot");
    }

    #[test]
    fn descriptor_builds_one_runtime_per_account() {
        let mut cfg = crate::config::Config::test_defaults();
        cfg.channels.insert(
            "discord".to_string(),
            serde_yaml::from_str(
                r#"
default_account: main
accounts:
  main:
    bot_token: token-main
    model: "  gpt-test  "
  ops:
    bot_token: token-ops
    bot_username: opsbot
  off:
    bot_token: token-off
    enabled: false
"#,
            )
            .unwrap(),
        );
        let runtimes = DESCRIPTOR.build(&cfg).expect("build");
        let names: Vec<&str> = runtimes.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["discord", "discord.ops"]);
        assert_eq!(runtimes[0].adapter.name(), "discord");
        assert_eq!(runtimes[0].model.as_deref(), Some("gpt-test"));
        assert_eq!(runtimes[1].model, None);
        assert_eq!(
            runtimes[1].summary,
            "Discord bot adapter 'discord.ops' as @opsbot"
        );
    }
}
