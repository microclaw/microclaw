use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio::sync::RwLock;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tracing::{error, info, warn};

use crate::channels::capabilities;
use crate::channels::inbound::{
    process_button_tap, process_inbound, ButtonTap, InboundDisposition, InboundImage,
    InboundMessage, ReplyQuote,
};
use crate::channels::registry::{ChannelDescriptor, ChannelRuntime};
use crate::channels::startup_guard::{
    mark_channel_started, should_drop_pre_start_message, should_drop_recent_duplicate_message,
};
use crate::runtime::AppState;
use crate::setup_def::{ChannelFieldDef, DynamicChannelDef};
use microclaw::engine::channel::ConversationKind;
use microclaw::engine::channel_adapter::{
    ButtonStyle, ButtonTapHandle, ChannelAdapter, ChannelButton, ChannelCapabilities,
    OutboundContext,
};

type WsSink = Arc<
    tokio::sync::Mutex<
        futures_util::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            WsMessage,
        >,
    >,
>;
use microclaw::protocol::text::split_text;

pub const SETUP_DEF: DynamicChannelDef = DynamicChannelDef {
    name: "feishu",
    presence_keys: &["app_id", "app_secret"],
    fields: &[
        ChannelFieldDef {
            yaml_key: "app_id",
            label: "Feishu app ID",
            default: "",
            secret: false,
            required: true,
        },
        ChannelFieldDef {
            yaml_key: "app_secret",
            label: "Feishu app secret",
            default: "",
            secret: true,
            required: true,
        },
        ChannelFieldDef {
            yaml_key: "domain",
            label: "Feishu domain (feishu/lark/custom)",
            default: "feishu",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "bot_username",
            label: "Feishu bot username override (optional)",
            default: "",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "model",
            label: "Feishu bot model override (optional)",
            default: "",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "topic_mode",
            label: "Feishu topic mode (true/false, optional)",
            default: "false",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "show_progress",
            label: "Feishu topic progress updates (true/false, optional)",
            default: "false",
            secret: false,
            required: false,
        },
    ],
};

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

fn default_connection_mode() -> String {
    "websocket".into()
}
fn default_domain() -> String {
    "feishu".into()
}
fn default_webhook_path() -> String {
    "/feishu/events".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct FeishuAccountConfig {
    pub app_id: String,
    pub app_secret: String,
    #[serde(default = "default_connection_mode")]
    pub connection_mode: String,
    #[serde(default = "default_domain")]
    pub domain: String,
    #[serde(default)]
    pub allowed_chats: Vec<String>,
    #[serde(default = "default_webhook_path")]
    pub webhook_path: String,
    #[serde(default)]
    pub verification_token: Option<String>,
    #[serde(default)]
    pub encrypt_key: Option<String>,
    #[serde(default)]
    pub bot_username: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub topic_mode: bool,
    #[serde(default)]
    pub show_progress: bool,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct FeishuChannelConfig {
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub app_secret: String,
    #[serde(default = "default_connection_mode")]
    pub connection_mode: String,
    #[serde(default = "default_domain")]
    pub domain: String,
    #[serde(default)]
    pub allowed_chats: Vec<String>,
    #[serde(default = "default_webhook_path")]
    pub webhook_path: String,
    #[serde(default)]
    pub verification_token: Option<String>,
    #[serde(default)]
    pub encrypt_key: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub topic_mode: bool,
    #[serde(default)]
    pub show_progress: bool,
    #[serde(default)]
    pub accounts: HashMap<String, FeishuAccountConfig>,
    #[serde(default)]
    pub default_account: Option<String>,
    #[serde(default)]
    pub ack_reaction: bool,
}

fn pick_default_account_id(
    configured: Option<&str>,
    accounts: &HashMap<String, FeishuAccountConfig>,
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

pub fn build_feishu_runtime_contexts(config: &crate::config::Config) -> Vec<FeishuRuntimeContext> {
    let Some(feishu_cfg) = config.channel_config::<FeishuChannelConfig>("feishu") else {
        return Vec::new();
    };

    let default_account =
        pick_default_account_id(feishu_cfg.default_account.as_deref(), &feishu_cfg.accounts);
    let mut runtimes = Vec::new();

    let mut account_ids: Vec<String> = feishu_cfg.accounts.keys().cloned().collect();
    account_ids.sort();
    for account_id in account_ids {
        let Some(account_cfg) = feishu_cfg.accounts.get(&account_id) else {
            continue;
        };
        if !account_cfg.enabled
            || account_cfg.app_id.trim().is_empty()
            || account_cfg.app_secret.trim().is_empty()
        {
            continue;
        }
        let is_default = default_account
            .as_deref()
            .map(|v| v == account_id.as_str())
            .unwrap_or(false);
        let channel_name = if is_default {
            "feishu".to_string()
        } else {
            format!("feishu.{account_id}")
        };
        let account_feishu_cfg = FeishuChannelConfig {
            app_id: account_cfg.app_id.clone(),
            app_secret: account_cfg.app_secret.clone(),
            connection_mode: account_cfg.connection_mode.clone(),
            domain: account_cfg.domain.clone(),
            allowed_chats: account_cfg.allowed_chats.clone(),
            webhook_path: account_cfg.webhook_path.clone(),
            verification_token: account_cfg.verification_token.clone(),
            encrypt_key: account_cfg.encrypt_key.clone(),
            model: account_cfg.model.clone(),
            topic_mode: account_cfg.topic_mode,
            show_progress: account_cfg.show_progress,
            accounts: HashMap::new(),
            default_account: None,
            ack_reaction: feishu_cfg.ack_reaction,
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
        runtimes.push(FeishuRuntimeContext {
            channel_name,
            bot_username,
            model,
            config: account_feishu_cfg,
        });
    }

    if runtimes.is_empty()
        && !feishu_cfg.app_id.trim().is_empty()
        && !feishu_cfg.app_secret.trim().is_empty()
    {
        runtimes.push(FeishuRuntimeContext {
            channel_name: "feishu".to_string(),
            bot_username: config.bot_username_for_channel("feishu"),
            model: feishu_cfg
                .model
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned),
            config: feishu_cfg,
        });
    }

    runtimes
}

static FEISHU_RUNTIME_BOT_OPEN_ID: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn runtime_bot_id_registry() -> &'static Mutex<HashMap<String, String>> {
    FEISHU_RUNTIME_BOT_OPEN_ID.get_or_init(|| Mutex::new(HashMap::new()))
}

fn set_runtime_bot_open_id(channel_name: &str, bot_open_id: &str) {
    if bot_open_id.trim().is_empty() {
        return;
    }
    if let Ok(mut map) = runtime_bot_id_registry().lock() {
        map.insert(channel_name.to_string(), bot_open_id.to_string());
    }
}

fn runtime_bot_open_id(channel_name: &str) -> Option<String> {
    runtime_bot_id_registry()
        .lock()
        .ok()
        .and_then(|map| map.get(channel_name).cloned())
}

// ---------------------------------------------------------------------------
// Domain resolution
// ---------------------------------------------------------------------------

fn resolve_domain(domain: &str) -> String {
    match domain {
        "feishu" => "https://open.feishu.cn".into(),
        "lark" => "https://open.larksuite.com".into(),
        other => other.trim_end_matches('/').to_string(),
    }
}

// ---------------------------------------------------------------------------
// Token management
// ---------------------------------------------------------------------------

struct TokenState {
    token: String,
    expires_at: Instant,
}

pub struct FeishuAdapter {
    name: String,
    app_id: String,
    app_secret: String,
    base_url: String,
    http_client: reqwest::Client,
    token: Arc<RwLock<TokenState>>,
    /// Reply inside the thread of the inbound message.
    topic_mode: bool,
    /// Put the model's thinking block in front of the reply.
    show_thinking: bool,
}

impl FeishuAdapter {
    pub fn new(name: String, app_id: String, app_secret: String, domain: String) -> Self {
        let base_url = resolve_domain(&domain);
        FeishuAdapter {
            name,
            app_id,
            app_secret,
            base_url,
            http_client: reqwest::Client::new(),
            token: Arc::new(RwLock::new(TokenState {
                token: String::new(),
                expires_at: Instant::now(),
            })),
            topic_mode: false,
            show_thinking: false,
        }
    }

    /// How final replies are rendered: `topic_mode` replies in the inbound
    /// message's thread, `show_thinking` keeps the thinking block.
    pub fn with_reply_options(mut self, topic_mode: bool, show_thinking: bool) -> Self {
        self.topic_mode = topic_mode;
        self.show_thinking = show_thinking;
        self
    }

    /// Point the adapter at another Open API host (tests).
    #[cfg(test)]
    fn with_base_url(mut self, base_url: &str) -> Self {
        self.base_url = base_url.trim_end_matches('/').to_string();
        self
    }

    /// The message an outbound action hangs off: the one being answered,
    /// else the inbound thread's root. Only used in topic mode.
    /// The reaction protocol of a final reply: send the reaction, separate
    /// the thinking block, and return the text that is left to post (`None`
    /// when the reply was a reaction only or has no visible text).
    async fn reply_outbound(&self, text: &str, ctx: &OutboundContext) -> Option<String> {
        let message_id = ctx.reply_to_message_id.as_deref().unwrap_or("");
        let (visible, thinking) = split_feishu_visible_and_thinking(text);
        if !thinking.is_empty() {
            info!(
                "Feishu: separated thinking block from visible reply ({} chars)",
                thinking.chars().count()
            );
        }
        let plan = parse_feishu_reaction_plan(&visible);
        let mut sent_reaction = false;
        if let Some(reaction_token) = plan.token.as_deref() {
            sent_reaction = self.send_reaction_token(reaction_token, message_id).await;
        }
        let outbound_visible = if plan.reaction_only {
            if sent_reaction {
                return None;
            }
            if !plan.allow_text_fallback_on_reaction_failure {
                warn!("Feishu: reaction-only requested but the reaction could not be sent");
                return None;
            }
            visible
        } else if plan.token.is_some() {
            plan.text
        } else {
            visible
        };
        let outbound = compose_feishu_outbound(self.show_thinking, &thinking, &outbound_visible);
        (!outbound.is_empty()).then_some(outbound)
    }

    fn anchor<'a>(&self, ctx: &'a OutboundContext) -> Option<&'a str> {
        if !self.topic_mode {
            return None;
        }
        ctx.reply_to_message_id
            .as_deref()
            .or(ctx.thread.as_deref())
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }

    async fn post_message(
        &self,
        external_chat_id: &str,
        msg_type: &str,
        content: String,
        anchor: Option<&str>,
        uuid: Option<&str>,
    ) -> Result<Option<String>, String> {
        let token = self.ensure_token().await?;
        let (path, body) = feishu_send_request(external_chat_id, msg_type, content, anchor, uuid);
        let resp = feishu_request(
            &self.http_client,
            reqwest::Method::POST,
            format!("{}{path}", self.base_url),
            &token,
            Some(&body),
            "send_message",
        )
        .await?;
        Ok(feishu_sent_message_id(&resp))
    }

    /// Send `text` split at the native limit. Returns the message id when it
    /// went out as a single message.
    async fn post_text(
        &self,
        external_chat_id: &str,
        text: &str,
        anchor: Option<&str>,
    ) -> Result<Option<String>, String> {
        let chunks = split_text(text, FEISHU_TEXT_MAX_LEN);
        let single = chunks.len() == 1;
        let mut last = None;
        for chunk in chunks {
            last = self
                .post_message(
                    external_chat_id,
                    "text",
                    feishu_text_content(&chunk),
                    anchor,
                    None,
                )
                .await?;
        }
        Ok(if single { last } else { None })
    }

    /// React to the user's message with the emoji the model asked for.
    /// Returns whether a reaction was placed.
    async fn send_reaction_token(&self, reaction_token: &str, message_id: &str) -> bool {
        if message_id.trim().is_empty() {
            return false;
        }
        let Some(emoji_type) = map_feishu_reaction_emoji_type(reaction_token) else {
            return false;
        };
        let Ok(token) = self.ensure_token().await else {
            return false;
        };
        if let Err(e) = send_feishu_reaction(
            &self.http_client,
            &self.base_url,
            &token,
            message_id,
            emoji_type,
        )
        .await
        {
            // Some tenants reject specific reaction types with code=231001.
            // Fall back to SMILE so reaction mode remains functional.
            if e.contains("code=231001")
                && !emoji_type.eq_ignore_ascii_case("SMILE")
                && send_feishu_reaction(
                    &self.http_client,
                    &self.base_url,
                    &token,
                    message_id,
                    "SMILE",
                )
                .await
                .is_ok()
            {
                warn!(
                    "Feishu: reaction '{}' unsupported, downgraded to SMILE",
                    reaction_token
                );
            } else {
                warn!("Feishu: failed to send reaction '{reaction_token}': {e}");
                return false;
            }
        }
        true
    }

    async fn ensure_token(&self) -> Result<String, String> {
        {
            let state = self.token.read().await;
            if !state.token.is_empty() && Instant::now() < state.expires_at {
                return Ok(state.token.clone());
            }
        }

        let url = format!(
            "{}/open-apis/auth/v3/tenant_access_token/internal",
            self.base_url
        );
        let body = serde_json::json!({
            "app_id": self.app_id,
            "app_secret": self.app_secret,
        });
        let resp = self
            .http_client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("Failed to get tenant_access_token: {e}"))?;

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("Failed to parse token response: {e}"))?;

        let code = json.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
        if code != 0 {
            let msg = json
                .get("msg")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            return Err(format!("tenant_access_token error: code={code} msg={msg}"));
        }

        let token = json
            .get("tenant_access_token")
            .and_then(|v| v.as_str())
            .ok_or("Missing tenant_access_token in response")?
            .to_string();

        let expire_secs = json.get("expire").and_then(|v| v.as_u64()).unwrap_or(7200);
        // Refresh 5 minutes before expiry
        let ttl = Duration::from_secs(expire_secs.saturating_sub(300));

        let mut state = self.token.write().await;
        state.token = token.clone();
        state.expires_at = Instant::now() + ttl;

        Ok(token)
    }
}

#[async_trait::async_trait]
impl ChannelAdapter for FeishuAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)> {
        vec![
            ("feishu_group", ConversationKind::Group),
            ("feishu_dm", ConversationKind::Private),
        ]
    }

    fn capabilities(&self) -> ChannelCapabilities {
        capabilities::FEISHU.capabilities
    }

    fn max_edits_per_message(&self) -> Option<u32> {
        Some(FEISHU_MAX_EDITS_PER_MESSAGE)
    }

    async fn send_text(&self, external_chat_id: &str, text: &str) -> Result<(), String> {
        self.post_text(external_chat_id, text, None)
            .await
            .map(|_| ())
    }

    fn text_chunk_limit_bytes(&self) -> Option<usize> {
        Some(FEISHU_TEXT_MAX_LEN)
    }

    async fn send_text_chunk(
        &self,
        external_chat_id: &str,
        text: &str,
        idempotency_key: &str,
    ) -> Result<(), String> {
        let uuid = feishu_uuid_for(idempotency_key);
        self.post_message(
            external_chat_id,
            "text",
            feishu_text_content(text),
            None,
            Some(&uuid),
        )
        .await
        .map(|_| ())
    }

    /// The final reply. Applies the Feishu reaction protocol: a
    /// `reaction: X` line becomes a reaction on the user's message, and
    /// `reaction-only: X` sends nothing else.
    async fn send_reply(
        &self,
        external_chat_id: &str,
        text: &str,
        ctx: &OutboundContext,
    ) -> Result<(), String> {
        let Some(outbound) = self.reply_outbound(text, ctx).await else {
            return Ok(());
        };
        self.post_text(external_chat_id, &outbound, self.anchor(ctx))
            .await
            .map(|_| ())
    }

    async fn send_reply_tracked(
        &self,
        external_chat_id: &str,
        text: &str,
        ctx: &OutboundContext,
        delivery_id: &str,
    ) -> Result<(), microclaw::engine::channel_adapter::PartialDelivery> {
        let Some(outbound) = self.reply_outbound(text, ctx).await else {
            return Ok(());
        };
        let anchor = self.anchor(ctx);
        microclaw::engine::channel_adapter::send_parts_in_order(
            split_text(&outbound, FEISHU_TEXT_MAX_LEN),
            |index, part| async move {
                let uuid = feishu_uuid_for(&format!("{delivery_id}:{}", index + 1));
                self.post_message(
                    external_chat_id,
                    "text",
                    feishu_text_content(&part),
                    anchor,
                    Some(&uuid),
                )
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
        self.post_text(external_chat_id, text, self.anchor(ctx))
            .await
    }

    async fn edit_text(
        &self,
        _external_chat_id: &str,
        message_id: &str,
        text: &str,
    ) -> Result<(), String> {
        let token = self.ensure_token().await?;
        feishu_request(
            &self.http_client,
            reqwest::Method::PUT,
            format!("{}/open-apis/im/v1/messages/{message_id}", self.base_url),
            &token,
            Some(&feishu_text_update_body(text)),
            "update_message",
        )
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
        self.post_message(
            external_chat_id,
            "interactive",
            feishu_button_card(text, buttons).to_string(),
            self.anchor(ctx),
            None,
        )
        .await
    }

    async fn answer_button(&self, tap: &ButtonTapHandle, ack_text: &str) -> Result<(), String> {
        let Some(message_id) = tap.message_id.as_deref() else {
            return Ok(());
        };
        let token = self.ensure_token().await?;
        feishu_request(
            &self.http_client,
            reqwest::Method::PATCH,
            format!("{}/open-apis/im/v1/messages/{message_id}", self.base_url),
            &token,
            Some(&feishu_card_update_body(&feishu_ack_card(ack_text))),
            "update_card",
        )
        .await
        .map(|_| ())
    }

    async fn pin(&self, _external_chat_id: &str, message_id: &str) -> Result<(), String> {
        let token = self.ensure_token().await?;
        feishu_request(
            &self.http_client,
            reqwest::Method::POST,
            format!("{}/open-apis/im/v1/pins", self.base_url),
            &token,
            Some(&serde_json::json!({ "message_id": message_id })),
            "pin_message",
        )
        .await
        .map(|_| ())
    }

    async fn unpin(&self, _external_chat_id: &str, message_id: &str) -> Result<(), String> {
        let token = self.ensure_token().await?;
        feishu_request(
            &self.http_client,
            reqwest::Method::DELETE,
            format!("{}/open-apis/im/v1/pins/{message_id}", self.base_url),
            &token,
            None,
            "unpin_message",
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
        let token = self.ensure_token().await?;
        let filename = file_path
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or("attachment.bin")
            .to_string();
        let bytes = tokio::fs::read(file_path)
            .await
            .map_err(|e| format!("Failed to read attachment: {e}"))?;

        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        let is_image = matches!(
            ext.as_str(),
            "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp"
        );

        if is_image {
            // Upload image
            let form = reqwest::multipart::Form::new()
                .text("image_type", "message")
                .part(
                    "image",
                    reqwest::multipart::Part::bytes(bytes).file_name(filename),
                );
            let upload_url = format!("{}/open-apis/im/v1/images", self.base_url);
            let resp = self
                .http_client
                .post(&upload_url)
                .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
                .multipart(form)
                .send()
                .await
                .map_err(|e| format!("Failed to upload Feishu image: {e}"))?;
            let resp_json: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("Failed to parse Feishu image upload response: {e}"))?;
            let code = resp_json.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
            if code != 0 {
                let msg = resp_json
                    .get("msg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                return Err(format!("Feishu image upload error: code={code} msg={msg}"));
            }
            let image_key = resp_json
                .pointer("/data/image_key")
                .and_then(|v| v.as_str())
                .ok_or("Missing image_key in upload response")?;

            // Send image message
            let content = serde_json::json!({ "image_key": image_key }).to_string();
            let body = serde_json::json!({
                "receive_id": external_chat_id,
                "msg_type": "image",
                "content": content,
            });
            let send_url = format!(
                "{}/open-apis/im/v1/messages?receive_id_type=chat_id",
                self.base_url
            );
            let resp = self
                .http_client
                .post(&send_url)
                .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Failed to send Feishu image message: {e}"))?;
            let resp_json: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("Failed to parse Feishu image send response: {e}"))?;
            let code = resp_json.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
            if code != 0 {
                let msg = resp_json
                    .get("msg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                return Err(format!(
                    "Feishu send image message error: code={code} msg={msg}"
                ));
            }
        } else {
            // Upload file
            let form = reqwest::multipart::Form::new()
                .text("file_type", "stream")
                .text("file_name", filename.clone())
                .part(
                    "file",
                    reqwest::multipart::Part::bytes(bytes).file_name(filename),
                );
            let upload_url = format!("{}/open-apis/im/v1/files", self.base_url);
            let resp = self
                .http_client
                .post(&upload_url)
                .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
                .multipart(form)
                .send()
                .await
                .map_err(|e| format!("Failed to upload Feishu file: {e}"))?;
            let resp_json: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("Failed to parse Feishu file upload response: {e}"))?;
            let code = resp_json.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
            if code != 0 {
                let msg = resp_json
                    .get("msg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                return Err(format!("Feishu file upload error: code={code} msg={msg}"));
            }
            let file_key = resp_json
                .pointer("/data/file_key")
                .and_then(|v| v.as_str())
                .ok_or("Missing file_key in upload response")?;

            // Send file message
            let content = serde_json::json!({ "file_key": file_key }).to_string();
            let body = serde_json::json!({
                "receive_id": external_chat_id,
                "msg_type": "file",
                "content": content,
            });
            let send_url = format!(
                "{}/open-apis/im/v1/messages?receive_id_type=chat_id",
                self.base_url
            );
            let resp = self
                .http_client
                .post(&send_url)
                .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Failed to send Feishu file message: {e}"))?;
            let resp_json: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("Failed to parse Feishu file send response: {e}"))?;
            let code = resp_json.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
            if code != 0 {
                let msg = resp_json
                    .get("msg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                return Err(format!(
                    "Feishu send file message error: code={code} msg={msg}"
                ));
            }
        }

        // Send caption as a separate text message if provided
        if let Some(cap) = caption {
            if !cap.is_empty() {
                let _ = self.send_text(external_chat_id, cap).await;
            }
        }

        Ok(match caption {
            Some(c) => format!("[attachment:{}] {}", file_path.display(), c),
            None => format!("[attachment:{}]", file_path.display()),
        })
    }
}

// ---------------------------------------------------------------------------
// Minimal protobuf codec for Feishu WebSocket Frame
// ---------------------------------------------------------------------------
// Frame proto:
//   1: uint64  seq_id
//   2: uint64  log_id
//   3: int32   service
//   4: int32   method       (0=control, 1=data)
//   5: repeated Header headers  { 1: string key, 2: string value }
//   6: string  payload_encoding
//   7: string  payload_type
//   8: bytes   payload
//   9: string  log_id_new

mod pb {
    pub struct Header {
        pub key: String,
        pub value: String,
    }

    pub struct Frame {
        pub seq_id: u64,
        pub log_id: u64,
        pub service: i32,
        pub method: i32,
        pub headers: Vec<Header>,
        pub payload_encoding: String,
        pub payload_type: String,
        pub payload: Vec<u8>,
        pub log_id_new: String,
    }

    impl Frame {
        pub fn header(&self, key: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|h| h.key == key)
                .map(|h| h.value.as_str())
        }
    }

    // --- encoding helpers ---

    fn encode_varint(mut val: u64, buf: &mut Vec<u8>) {
        loop {
            let byte = (val & 0x7F) as u8;
            val >>= 7;
            if val == 0 {
                buf.push(byte);
                break;
            }
            buf.push(byte | 0x80);
        }
    }

    fn encode_tag(field: u32, wire_type: u8, buf: &mut Vec<u8>) {
        encode_varint(((field as u64) << 3) | wire_type as u64, buf);
    }

    fn encode_varint_field(field: u32, val: u64, buf: &mut Vec<u8>) {
        if val != 0 {
            encode_tag(field, 0, buf);
            encode_varint(val, buf);
        }
    }

    fn encode_sint32_field(field: u32, val: i32, buf: &mut Vec<u8>) {
        if val != 0 {
            encode_tag(field, 0, buf);
            encode_varint(val as u32 as u64, buf);
        }
    }

    fn encode_bytes_field(field: u32, data: &[u8], buf: &mut Vec<u8>) {
        if !data.is_empty() {
            encode_tag(field, 2, buf);
            encode_varint(data.len() as u64, buf);
            buf.extend_from_slice(data);
        }
    }

    fn encode_string_field(field: u32, s: &str, buf: &mut Vec<u8>) {
        encode_bytes_field(field, s.as_bytes(), buf);
    }

    impl Header {
        fn encode(&self, buf: &mut Vec<u8>) {
            let mut inner = Vec::new();
            encode_string_field(1, &self.key, &mut inner);
            encode_string_field(2, &self.value, &mut inner);
            encode_tag(5, 2, buf);
            encode_varint(inner.len() as u64, buf);
            buf.extend_from_slice(&inner);
        }
    }

    impl Frame {
        pub fn encode(&self) -> Vec<u8> {
            let mut buf = Vec::new();
            encode_varint_field(1, self.seq_id, &mut buf);
            encode_varint_field(2, self.log_id, &mut buf);
            encode_sint32_field(3, self.service, &mut buf);
            encode_sint32_field(4, self.method, &mut buf);
            for h in &self.headers {
                h.encode(&mut buf);
            }
            encode_string_field(6, &self.payload_encoding, &mut buf);
            encode_string_field(7, &self.payload_type, &mut buf);
            encode_bytes_field(8, &self.payload, &mut buf);
            encode_string_field(9, &self.log_id_new, &mut buf);
            buf
        }
    }

    // --- decoding helpers ---

    fn decode_varint(data: &[u8], pos: &mut usize) -> Result<u64, String> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        loop {
            if *pos >= data.len() {
                return Err("unexpected EOF in varint".into());
            }
            let byte = data[*pos];
            *pos += 1;
            result |= ((byte & 0x7F) as u64) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift >= 64 {
                return Err("varint too long".into());
            }
        }
        Ok(result)
    }

    fn decode_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
        let len = decode_varint(data, pos)? as usize;
        if *pos + len > data.len() {
            return Err("unexpected EOF in length-delimited field".into());
        }
        let slice = &data[*pos..*pos + len];
        *pos += len;
        Ok(slice)
    }

    fn decode_header(data: &[u8]) -> Result<Header, String> {
        let mut pos = 0;
        let mut key = String::new();
        let mut value = String::new();
        while pos < data.len() {
            let tag = decode_varint(data, &mut pos)?;
            let field = (tag >> 3) as u32;
            let wire = (tag & 0x07) as u8;
            match (field, wire) {
                (1, 2) => {
                    let b = decode_bytes(data, &mut pos)?;
                    key = String::from_utf8_lossy(b).into_owned();
                }
                (2, 2) => {
                    let b = decode_bytes(data, &mut pos)?;
                    value = String::from_utf8_lossy(b).into_owned();
                }
                (_, 0) => {
                    decode_varint(data, &mut pos)?;
                }
                (_, 2) => {
                    decode_bytes(data, &mut pos)?;
                }
                _ => {
                    return Err(format!("unexpected wire type {wire} in Header"));
                }
            }
        }
        Ok(Header { key, value })
    }

    impl Frame {
        pub fn decode(data: &[u8]) -> Result<Frame, String> {
            let mut pos = 0;
            let mut frame = Frame {
                seq_id: 0,
                log_id: 0,
                service: 0,
                method: 0,
                headers: Vec::new(),
                payload_encoding: String::new(),
                payload_type: String::new(),
                payload: Vec::new(),
                log_id_new: String::new(),
            };
            while pos < data.len() {
                let tag = decode_varint(data, &mut pos)?;
                let field = (tag >> 3) as u32;
                let wire = (tag & 0x07) as u8;
                match (field, wire) {
                    (1, 0) => frame.seq_id = decode_varint(data, &mut pos)?,
                    (2, 0) => frame.log_id = decode_varint(data, &mut pos)?,
                    (3, 0) => frame.service = decode_varint(data, &mut pos)? as i32,
                    (4, 0) => frame.method = decode_varint(data, &mut pos)? as i32,
                    (5, 2) => {
                        let b = decode_bytes(data, &mut pos)?;
                        frame.headers.push(decode_header(b)?);
                    }
                    (6, 2) => {
                        let b = decode_bytes(data, &mut pos)?;
                        frame.payload_encoding = String::from_utf8_lossy(b).into_owned();
                    }
                    (7, 2) => {
                        let b = decode_bytes(data, &mut pos)?;
                        frame.payload_type = String::from_utf8_lossy(b).into_owned();
                    }
                    (8, 2) => {
                        let b = decode_bytes(data, &mut pos)?;
                        frame.payload = b.to_vec();
                    }
                    (9, 2) => {
                        let b = decode_bytes(data, &mut pos)?;
                        frame.log_id_new = String::from_utf8_lossy(b).into_owned();
                    }
                    (_, 0) => {
                        decode_varint(data, &mut pos)?;
                    }
                    (_, 2) => {
                        decode_bytes(data, &mut pos)?;
                    }
                    (_, 5) => {
                        // 32-bit fixed
                        if pos + 4 > data.len() {
                            return Err("unexpected EOF in fixed32".into());
                        }
                        pos += 4;
                    }
                    (_, 1) => {
                        // 64-bit fixed
                        if pos + 8 > data.len() {
                            return Err("unexpected EOF in fixed64".into());
                        }
                        pos += 8;
                    }
                    _ => {
                        return Err(format!("unexpected wire type {wire} for field {field}"));
                    }
                }
            }
            Ok(frame)
        }
    }
}

// Frame constants
const FRAME_METHOD_CONTROL: i32 = 0;
const FRAME_METHOD_DATA: i32 = 1;
const MSG_TYPE_EVENT: &str = "event";
const MSG_TYPE_CARD: &str = "card";
const MSG_TYPE_PING: &str = "ping";

// ---------------------------------------------------------------------------
// Standalone helpers
// ---------------------------------------------------------------------------

/// Send a text response to a Feishu chat, splitting at 4000 chars.
///
/// When `topic_mode` is `true`, replies to the original message in a thread.
/// When `false` (default), sends a new message directly to the chat.
async fn send_feishu_response(
    http_client: &reqwest::Client,
    base_url: &str,
    token: &str,
    chat_id: &str,
    text: &str,
    message_id: &str,
    topic_mode: bool,
) -> Result<(), String> {
    for chunk in split_text(text, 4000) {
        let content = serde_json::json!({ "text": chunk }).to_string();

        let (url, body) = if topic_mode {
            let body = serde_json::json!({
                "msg_type": "text",
                "content": content,
                "reply_in_thread": true,
            });
            let url = format!("{base_url}/open-apis/im/v1/messages/{message_id}/reply");
            (url, body)
        } else {
            let body = serde_json::json!({
                "receive_id": chat_id,
                "msg_type": "text",
                "content": content,
            });
            let url = format!("{base_url}/open-apis/im/v1/messages?receive_id_type=chat_id");
            (url, body)
        };

        let resp = http_client
            .post(&url)
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("Failed to send Feishu message: {e}"))?;

        let resp_json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("Failed to parse Feishu send response: {e}"))?;
        let code = resp_json.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
        if code != 0 {
            let msg = resp_json
                .get("msg")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            return Err(format!("Feishu send error: code={code} msg={msg}"));
        }
    }
    Ok(())
}

fn looks_like_feishu_reaction_token(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return None;
    }
    if trimmed.len() > 64 {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("ok") {
        return None;
    }
    if map_feishu_reaction_emoji_type(trimmed).is_some() {
        return Some(trimmed.to_string());
    }
    if trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(trimmed.to_string())
}

const FEISHU_EMOJI_TYPES: &[&str] = &[
    "SMILE",
    "DROOL",
    "SCOWL",
    "COOL",
    "SOB",
    "SHY",
    "SILENT",
    "SLEEPY",
    "CRY",
    "AWKWARD",
    "ANGRY",
    "SPEECHLESS",
    "LAUGH_WITH_TEARS",
    "WICKED",
    "FACE_WITH_ROLLING_EYES",
    "SULK",
    "SMIRK",
    "THUMBSUP",
    "SLAP",
    "OK",
    "HEY",
    "FACEPALM",
    "TEARS",
    "FEARFUL",
    "LOVE",
    "WINK",
    "HAPPY",
    "DIZZY",
    "SHRUG",
    "SHAKING_HEAD",
    "PETRIFIED",
    "HEARTBROKEN",
    "LIKED",
    "AWESOME",
    "BORGHEAD",
    "ROSE",
    "WiltedRose",
    "HEART",
    "BROKENHEART",
    "BIRTHDAYCAKE",
    "COFFEE",
    "Candle",
    "GIFT",
    "BOMB",
    "COLLISION",
    "THUMBSDOWN",
    "CLAP",
    "TREMPLE",
    "FREEZE",
    "NO",
    "SHOCK",
    "BEER",
    "FOOTBALL",
    "YEAH",
    "Fire",
    "LUCK",
    "STRONG",
    "WEAK",
    "TOP",
    "18X",
    "NO1",
    "BASKETBALL",
    "PINGPONG",
    "Badminton",
    "REDPACKET",
    "PISSED",
    "YEAHOK",
    "LOOKDOWN",
    "Cheers",
    "Aaagh",
    "Speechless",
    "Byebye",
    "Wrath",
    "Puke",
    "Yummy",
    "Salute",
    "NOD",
    "Clap",
    "Hug",
    "Sticky",
    "Think",
    "SMART",
    "Tears",
    "Sweat",
    "Celebrate",
    "Worry",
    "Loveyou",
    "LOL",
    "Frown",
    "Wow",
    "Joyful",
    "Blush",
    "Inlove",
    "SHRUG_GESTURE",
    "SICK",
    "Concerned",
    "Laugh",
    "Anguished",
    "CoolGuy",
    "Whimper",
    "Delighted",
    "Disappoint",
    "Rage",
    "Scare",
    "CryWithEyesClosed",
    "Scream",
    "BrokenHeart",
    "Heart",
    "PurpleHeart",
    "HeartShapedEyes",
    "Skull",
    "TurnDown",
    "SlightSmile",
    "Tension",
    "Grin",
    "DroolingFace",
    "Yawn",
    "CheerUp",
    "ClapHands",
    "Contempt",
    "StrokeFace",
    "Smug",
    "ThinkingFace",
    "JoyWithTears",
    "BlushFace",
    "Invisible",
    "Delicious",
    "AngryFace",
    "CoolFace",
    "Distressed",
    "AngryToDeath",
    "Slobber",
    "Struggle",
    "QuestionMark",
    "YawnFace",
    "Sigh",
    "Drowsy",
    "Sleeping",
    "Relieved",
    "ShyFace",
    "SkullFace",
    "AwkwardSmile",
    "Greedy",
    "WowFace",
    "Trick",
    "JoyfulFace",
    "SlapFace",
    "SlightFrown",
    "FrownFace",
    "Fear",
    "SpeechlessFace",
    "ColdSweat",
    "SlightDizzy",
    "SmirkFace",
    "Pride",
    "Flash",
    "Titter",
    "WinkFace",
    "ScreamFace",
    "Vomit",
    "ShrugFace",
    "Happy",
    "Disdain",
    "Celebration",
    "Panic",
    "SmilingFaceWithHearts",
    "SmilingFaceWithHeartEyes",
    "LaughingWithTears",
    "ROCKET",
    "100",
    "SKULL",
    "EYES",
    "FISTBUMP",
    "THANKS",
    "PARTY",
    "JawDrop",
    "TearsofJoy",
    "666",
    "BrokenHeart2",
    "LetMeSee",
    "Great",
    "NoProb",
    "Emm",
    "Huh",
    "Happyface",
    "Dulling",
    "OMG",
    "Awsl",
    "Boring",
    "Sleep",
    "Cold",
    "Delight",
    "Hahaha",
    "NuhUh",
    "Haha",
    "Tears2",
    "Oops",
    "Speechless2",
    "Wronged",
    "Panic2",
    "Rage2",
    "Cry2",
    "Chuckle",
    "Joy",
    "Slight",
    "Smug2",
    "Hug2",
    "Scowl2",
    "Shocked",
    "Complacent",
    "Thinking2",
    "Lovely",
    "Greedy2",
    "WOW2",
    "Envy",
    "Ok",
    "Shh",
    "Drowsy2",
    "Puke2",
    "Hammer",
    "Eat",
    "Coffee2",
    "Basketball2",
    "Football2",
    "Cue",
    "Pingpong2",
    "Badminton2",
    "Triathlon",
    "Trophy",
    "RedPacket",
    "BubbleTea",
    "Popcorn",
    "Heart2",
    "Rose2",
    "WiltedRose2",
    "Lipstick",
    "MoonCake",
    "Gift2",
    "Fireworks",
    "Pumpkin",
    "BirthdayCake2",
    "ConfettiBall",
    "Candle2",
    "Beers",
    "Coffee3",
    "Cake",
    "SaltedFish",
    "Watermelon",
    "Bomb2",
    "Poop",
    "Pig",
    "Rose3",
    "Fade",
    "Status_PrivateMessage",
];

// ---------------------------------------------------------------------------
// ACK Reaction (已读标记)
// ---------------------------------------------------------------------------

const FEISHU_ACK_REACTIONS: &[&str] = &["OK", "THUMBSUP", "DONE", "SMILE", "APPLAUSE", "MUSCLE"];

fn pick_uniform_index(len: usize, seed: &str) -> usize {
    debug_assert!(len > 0);
    // Simple hash-based selection using message text as seed
    let hash: u64 = seed
        .bytes()
        .fold(0u64, |acc, b| acc.wrapping_mul(33).wrapping_add(b as u64));
    (hash as usize) % len
}

fn random_feishu_ack_reaction(text: &str) -> &'static str {
    FEISHU_ACK_REACTIONS[pick_uniform_index(FEISHU_ACK_REACTIONS.len(), text)]
}

fn normalize_reaction_alias(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn map_feishu_reaction_emoji_type(token: &str) -> Option<&'static str> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }

    match trimmed {
        "👍" | ":+1:" | "+1" | "点赞" | "赞" => return Some("THUMBSUP"),
        "👎" | ":-1:" | "-1" | "点踩" | "踩" => return Some("THUMBSDOWN"),
        "👏" | ":clap:" | "鼓掌" => return Some("CLAP"),
        "🙏" | ":pray:" | "感谢" | "谢谢" => return Some("THANKS"),
        "❤️" | "❤" | ":heart:" | "爱心" | "红心" => return Some("HEART"),
        "💔" | ":broken_heart:" => return Some("BROKENHEART"),
        "🔥" | ":fire:" => return Some("Fire"),
        "🎉" | ":tada:" | "庆祝" => return Some("PARTY"),
        "😄" | "😀" | "🙂" | "😊" | ":smile:" | "微笑" => return Some("SMILE"),
        "😂" | "🤣" | ":joy:" | "笑哭" => return Some("TearsofJoy"),
        "😭" | "😢" | ":sob:" | "大哭" => return Some("SOB"),
        "😡" | "😠" | ":rage:" | "生气" => return Some("RAGE"),
        "🤝" => return Some("FISTBUMP"),
        "🚀" => return Some("ROCKET"),
        "💯" => return Some("100"),
        "🙈" => return Some("LetMeSee"),
        "👌" => return Some("OK"),
        _ => {}
    }

    if let Some(exact) = FEISHU_EMOJI_TYPES.iter().copied().find(|t| *t == trimmed) {
        return Some(exact);
    }

    let stripped_colons = trimmed
        .strip_prefix(':')
        .and_then(|s| s.strip_suffix(':'))
        .unwrap_or(trimmed);
    if let Some(ignore_case) = FEISHU_EMOJI_TYPES
        .iter()
        .copied()
        .find(|t| t.eq_ignore_ascii_case(stripped_colons))
    {
        return Some(ignore_case);
    }

    let normalized = normalize_reaction_alias(stripped_colons);
    if normalized.is_empty() {
        return None;
    }

    if let Some(by_shape) = FEISHU_EMOJI_TYPES
        .iter()
        .copied()
        .find(|t| normalize_reaction_alias(t) == normalized)
    {
        return Some(by_shape);
    }

    match normalized.as_str() {
        "thumbsup" | "like" => Some("THUMBSUP"),
        "thumbsdown" | "dislike" => Some("THUMBSDOWN"),
        "clap" => Some("CLAP"),
        "pray" | "thanks" | "thankyou" => Some("THANKS"),
        "heart" => Some("HEART"),
        "brokenheart" => Some("BROKENHEART"),
        "fire" => Some("Fire"),
        "tada" | "party" => Some("PARTY"),
        "smile" => Some("SMILE"),
        "joy" | "tearsofjoy" => Some("TearsofJoy"),
        "sob" | "cry" => Some("SOB"),
        "rage" | "angry" => Some("RAGE"),
        "fistbump" => Some("FISTBUMP"),
        "rocket" => Some("ROCKET"),
        "letmesee" => Some("LetMeSee"),
        "speechless" => Some("SPEECHLESS"),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct FeishuReactionPlan {
    token: Option<String>,
    text: String,
    reaction_only: bool,
    allow_text_fallback_on_reaction_failure: bool,
}

fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .map(|p| p.eq_ignore_ascii_case(prefix))
        .unwrap_or(false)
}

fn parse_feishu_reaction_plan(response: &str) -> FeishuReactionPlan {
    let trimmed = response.trim();
    if trimmed.is_empty() {
        return FeishuReactionPlan {
            token: None,
            text: String::new(),
            reaction_only: false,
            allow_text_fallback_on_reaction_failure: false,
        };
    }

    let parse_directive = |input: &str| -> Option<FeishuReactionPlan> {
        for (prefix, only) in [
            ("reaction-only:", true),
            ("react-only:", true),
            ("reaction:", false),
            ("react:", false),
        ] {
            if starts_with_ascii_ci(input, prefix) {
                let body = input[prefix.len()..].trim_start();
                let (token_line, tail) = if let Some((head, rest)) = body.split_once('\n') {
                    (head.trim(), rest.trim())
                } else {
                    (body.trim(), "")
                };
                if token_line.is_empty() {
                    return None;
                }
                return Some(FeishuReactionPlan {
                    token: Some(token_line.to_string()),
                    text: if only {
                        String::new()
                    } else {
                        tail.to_string()
                    },
                    reaction_only: only || tail.is_empty(),
                    allow_text_fallback_on_reaction_failure: false,
                });
            }
        }
        None
    };

    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((inner, tail)) = rest.split_once(']') {
            if let Some(mut plan) = parse_directive(inner.trim()) {
                let tail_text = tail.trim();
                if !tail_text.is_empty() {
                    plan.text = tail_text.to_string();
                    plan.reaction_only = false;
                }
                return plan;
            }
        }
    }

    if let Some(plan) = parse_directive(trimmed) {
        return plan;
    }

    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let first = parts.next().unwrap_or("").trim();
    let rest = parts.next().unwrap_or("").trim().to_string();
    if map_feishu_reaction_emoji_type(first).is_some() && !first.eq_ignore_ascii_case("ok") {
        return FeishuReactionPlan {
            token: Some(first.to_string()),
            text: rest.clone(),
            reaction_only: rest.is_empty(),
            allow_text_fallback_on_reaction_failure: true,
        };
    }

    if trimmed.chars().count() <= 2 {
        if let Some(token) = looks_like_feishu_reaction_token(trimmed) {
            return FeishuReactionPlan {
                token: Some(token),
                text: String::new(),
                reaction_only: true,
                allow_text_fallback_on_reaction_failure: true,
            };
        }
    }

    FeishuReactionPlan {
        token: None,
        text: trimmed.to_string(),
        reaction_only: false,
        allow_text_fallback_on_reaction_failure: false,
    }
}

fn split_feishu_visible_and_thinking(response: &str) -> (String, String) {
    fn strip_and_collect(input: &str, open: &str, close: &str) -> (String, String) {
        let mut visible = String::with_capacity(input.len());
        let mut thinking_parts: Vec<String> = Vec::new();
        let mut rest = input;
        while let Some(start) = rest.find(open) {
            visible.push_str(&rest[..start]);
            let body_start = start + open.len();
            let after_open = &rest[body_start..];
            if let Some(end_rel) = after_open.find(close) {
                let piece = after_open[..end_rel].trim();
                if !piece.is_empty() {
                    thinking_parts.push(piece.to_string());
                }
                rest = &after_open[end_rel + close.len()..];
            } else {
                let piece = after_open.trim();
                if !piece.is_empty() {
                    thinking_parts.push(piece.to_string());
                }
                rest = "";
                break;
            }
        }
        visible.push_str(rest);
        (visible, thinking_parts.join("\n\n"))
    }

    let (v1, t1) = strip_and_collect(response, "<think>", "</think>");
    let (v2, t2) = strip_and_collect(&v1, "<thought>", "</thought>");
    let mut thinking = String::new();
    if !t1.is_empty() {
        thinking.push_str(&t1);
    }
    if !t2.is_empty() {
        if !thinking.is_empty() {
            thinking.push_str("\n\n");
        }
        thinking.push_str(&t2);
    }
    (v2.trim().to_string(), thinking)
}

fn compose_feishu_outbound(show_thinking: bool, thinking_text: &str, visible_text: &str) -> String {
    let visible = visible_text.trim();
    if !show_thinking {
        return visible.to_string();
    }
    let thinking = thinking_text.trim();
    if thinking.is_empty() {
        return visible.to_string();
    }
    if visible.is_empty() {
        return format!("<thought>\n{}\n</thought>", thinking);
    }
    format!("<thought>\n{}\n</thought>\n\n{}", thinking, visible)
}

async fn send_feishu_reaction(
    http_client: &reqwest::Client,
    base_url: &str,
    token: &str,
    message_id: &str,
    emoji_type: &str,
) -> Result<(), String> {
    let url = format!("{base_url}/open-apis/im/v1/messages/{message_id}/reactions");
    let body = serde_json::json!({
        "reaction_type": {
            "emoji_type": emoji_type,
        }
    });

    let resp = http_client
        .post(&url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Feishu send_reaction failed: {e}"))?;

    let resp_json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Feishu send_reaction parse failed: {e}"))?;
    let code = resp_json.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
    if code != 0 {
        let msg = resp_json
            .get("msg")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        return Err(format!("Feishu send_reaction error: code={code} msg={msg}"));
    }
    Ok(())
}

/// Key of the button id inside a card button's `value` object.
const FEISHU_BUTTON_VALUE_KEY: &str = "microclaw_button";
/// Longest text sent as one Feishu message.
const FEISHU_TEXT_MAX_LEN: usize = 4000;
/// Feishu allows a message to be edited 20 times.
const FEISHU_MAX_EDITS_PER_MESSAGE: u32 = 20;

/// `Err` unless the Open API response carries `code: 0`.
fn feishu_api_ok(body: &serde_json::Value, what: &str) -> Result<(), String> {
    let code = body.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
    if code == 0 {
        return Ok(());
    }
    let msg = body
        .get("msg")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    Err(format!("Feishu {what} error: code={code} msg={msg}"))
}

/// Path and body of one message send. With `anchor` the message is a reply
/// inside the thread of that message; otherwise it is a new message in the
/// chat. `uuid` is Feishu's idempotency key (a repeat within an hour is not
/// delivered twice).
fn feishu_send_request(
    chat_id: &str,
    msg_type: &str,
    content: String,
    anchor: Option<&str>,
    uuid: Option<&str>,
) -> (String, serde_json::Value) {
    let (path, mut body) = match anchor.map(str::trim).filter(|v| !v.is_empty()) {
        Some(message_id) => (
            format!("/open-apis/im/v1/messages/{message_id}/reply"),
            serde_json::json!({
                "msg_type": msg_type,
                "content": content,
                "reply_in_thread": true,
            }),
        ),
        None => (
            "/open-apis/im/v1/messages?receive_id_type=chat_id".to_string(),
            serde_json::json!({
                "receive_id": chat_id,
                "msg_type": msg_type,
                "content": content,
            }),
        ),
    };
    if let Some(uuid) = uuid {
        body["uuid"] = serde_json::json!(uuid);
    }
    (path, body)
}

fn feishu_text_content(text: &str) -> String {
    serde_json::json!({ "text": text }).to_string()
}

/// Feishu's `uuid` is at most 50 characters; derive a stable one from the
/// delivery's idempotency key.
fn feishu_uuid_for(idempotency_key: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(idempotency_key.as_bytes())
        .iter()
        .take(20)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// An interactive card: the prompt text and one row of buttons. Each
/// button's `value` carries the button id back in the card-action callback.
fn feishu_button_card(text: &str, buttons: &[ChannelButton]) -> serde_json::Value {
    let actions: Vec<serde_json::Value> = buttons
        .iter()
        .map(|b| {
            serde_json::json!({
                "tag": "button",
                "text": { "tag": "plain_text", "content": b.label },
                "type": match b.style {
                    ButtonStyle::Success | ButtonStyle::Primary => "primary",
                    ButtonStyle::Danger => "danger",
                },
                "value": { FEISHU_BUTTON_VALUE_KEY: b.id },
            })
        })
        .collect();
    serde_json::json!({
        "config": { "wide_screen_mode": true },
        "elements": [
            { "tag": "div", "text": { "tag": "plain_text", "content": text } },
            { "tag": "action", "actions": actions },
        ],
    })
}

/// The card a button message is replaced with once a choice was made: the
/// acknowledgement text and no buttons, so it cannot be tapped twice.
fn feishu_ack_card(text: &str) -> serde_json::Value {
    serde_json::json!({
        "config": { "wide_screen_mode": true },
        "elements": [
            { "tag": "div", "text": { "tag": "plain_text", "content": text } },
        ],
    })
}

/// `PUT /im/v1/messages/{id}` body that replaces a text message.
fn feishu_text_update_body(text: &str) -> serde_json::Value {
    serde_json::json!({
        "msg_type": "text",
        "content": feishu_text_content(text),
    })
}

/// `PATCH /im/v1/messages/{id}` body that replaces a card.
fn feishu_card_update_body(card: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "content": card.to_string() })
}

/// Send one authenticated JSON request and check the Open API `code`.
async fn feishu_request(
    http_client: &reqwest::Client,
    method: reqwest::Method,
    url: String,
    token: &str,
    body: Option<&serde_json::Value>,
    what: &str,
) -> Result<serde_json::Value, String> {
    let mut req = http_client
        .request(method, &url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(body) = body {
        req = req
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(body);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Feishu {what} failed: {e}"))?;
    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Feishu {what} parse failed: {e}"))?;
    feishu_api_ok(&json, what)?;
    Ok(json)
}

fn feishu_sent_message_id(resp: &serde_json::Value) -> Option<String> {
    resp.pointer("/data/message_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}
fn parse_message_content(content: &str, message_type: &str) -> String {
    match message_type {
        "text" => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(content) {
                v.get("text")
                    .and_then(|t| t.as_str())
                    .unwrap_or(content)
                    .to_string()
            } else {
                content.to_string()
            }
        }
        "post" => {
            // Rich text: try to extract plain text from the post structure
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(content) {
                // Post content has locale keys (zh_cn, en_us, etc.) with title + content array
                let mut texts = Vec::new();
                if let Some(obj) = v.as_object() {
                    // Use first locale only
                    if let Some((_lang, post)) = obj.iter().next() {
                        if let Some(title) = post.get("title").and_then(|t| t.as_str()) {
                            if !title.is_empty() {
                                texts.push(title.to_string());
                            }
                        }
                        if let Some(content_arr) = post.get("content").and_then(|c| c.as_array()) {
                            for line in content_arr {
                                if let Some(elements) = line.as_array() {
                                    for elem in elements {
                                        if let Some(text) =
                                            elem.get("text").and_then(|t| t.as_str())
                                        {
                                            texts.push(text.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if texts.is_empty() {
                    content.to_string()
                } else {
                    texts.join("\n")
                }
            } else {
                content.to_string()
            }
        }
        _ => content.to_string(),
    }
}

#[derive(Debug, Clone, Copy)]
struct MentionFlags {
    bot_mentioned: bool,
    at_all: bool,
}

fn parse_feishu_mentions(
    mentions: Option<&Vec<serde_json::Value>>,
    bot_open_id: &str,
) -> MentionFlags {
    let Some(mentions) = mentions else {
        return MentionFlags {
            bot_mentioned: false,
            at_all: false,
        };
    };

    let mut flags = MentionFlags {
        bot_mentioned: false,
        at_all: false,
    };

    for mention in mentions {
        let key = mention.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let open_id = mention
            .pointer("/id/open_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        if !bot_open_id.is_empty() && open_id == bot_open_id {
            flags.bot_mentioned = true;
        }
        if key == "@_all" || open_id == "all" {
            flags.at_all = true;
        }
    }

    flags
}

fn text_has_at_all_marker(text: &str, content_raw: &str) -> bool {
    text.contains("@_all")
        || content_raw.contains("@_all")
        || content_raw.contains("user_id\":\"all\"")
        || content_raw.contains("user_id=\\\"all\\\"")
}

/// Download a resource (image or file) from Feishu via GET /open-apis/im/v1/messages/{message_id}/resources/{key}?type={type}
async fn download_feishu_resource(
    http_client: &reqwest::Client,
    base_url: &str,
    token: &str,
    message_id: &str,
    resource_key: &str,
    resource_type: &str,
) -> Result<Vec<u8>, String> {
    let url = format!(
        "{}/open-apis/im/v1/messages/{}/resources/{}?type={}",
        base_url, message_id, resource_key, resource_type
    );
    let resp = http_client
        .get(&url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .map_err(|e| format!("Failed to download Feishu resource: {e}"))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Feishu resource download HTTP {status}: {body}"));
    }

    resp.bytes()
        .await
        .map(|b| b.to_vec())
        .map_err(|e| format!("Failed to read Feishu resource bytes: {e}"))
}

fn base64_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn guess_image_media_type(data: &[u8]) -> String {
    if data.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
        "image/png".into()
    } else if data.starts_with(&[0xFF, 0xD8]) {
        "image/jpeg".into()
    } else if data.starts_with(b"GIF") {
        "image/gif".into()
    } else if data.starts_with(b"RIFF") && data.len() >= 12 && &data[8..12] == b"WEBP" {
        "image/webp".into()
    } else {
        "image/jpeg".into()
    }
}

/// Resolve the bot's own open_id via GET /open-apis/bot/v3/info.
async fn resolve_bot_open_id(
    http_client: &reqwest::Client,
    base_url: &str,
    token: &str,
) -> Result<String, String> {
    let url = format!("{base_url}/open-apis/bot/v3/info");
    let resp = http_client
        .get(&url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .map_err(|e| format!("Failed to get bot info: {e}"))?;

    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse bot info: {e}"))?;
    let code = json.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
    if code != 0 {
        let msg = json
            .get("msg")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        return Err(format!("bot/v3/info error: code={code} msg={msg}"));
    }

    json.pointer("/bot/open_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "bot/v3/info: missing bot.open_id".to_string())
}

/// Get the WebSocket endpoint URL from Feishu.
async fn get_ws_endpoint(
    http_client: &reqwest::Client,
    base_url: &str,
    app_id: &str,
    app_secret: &str,
) -> Result<(String, Option<u64>), String> {
    let url = format!("{base_url}/callback/ws/endpoint");
    let body = serde_json::json!({
        "AppID": app_id,
        "AppSecret": app_secret,
    });
    let resp = http_client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Failed to get WS endpoint: {e}"))?;

    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse WS endpoint response: {e}"))?;

    let code = json.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
    if code != 0 {
        let msg = json
            .get("msg")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        return Err(format!("WS endpoint error: code={code} msg={msg}"));
    }

    let ws_url = json
        .pointer("/data/URL")
        .or_else(|| json.pointer("/data/url"))
        .and_then(|v| v.as_str())
        .ok_or("WS endpoint response missing URL")?
        .to_string();

    let ping_interval = json
        .pointer("/data/ClientConfig/PingInterval")
        .or_else(|| json.pointer("/data/client_config/ping_interval"))
        .and_then(|v| v.as_u64());

    Ok((ws_url, ping_interval))
}

/// Extract service_id from the WebSocket URL query parameters.
fn extract_service_id(url: &str) -> i32 {
    url.split('?')
        .nth(1)
        .and_then(|qs| {
            qs.split('&')
                .find(|p| p.starts_with("service_id="))
                .and_then(|p| p.strip_prefix("service_id="))
                .and_then(|v| v.parse::<i32>().ok())
        })
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Ensure token helper for standalone functions
// ---------------------------------------------------------------------------

async fn get_token(
    http_client: &reqwest::Client,
    base_url: &str,
    app_id: &str,
    app_secret: &str,
) -> Result<String, String> {
    let url = format!("{base_url}/open-apis/auth/v3/tenant_access_token/internal");
    let body = serde_json::json!({
        "app_id": app_id,
        "app_secret": app_secret,
    });
    let resp = http_client
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Failed to get token: {e}"))?;
    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse token response: {e}"))?;
    let code = json.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
    if code != 0 {
        let msg = json
            .get("msg")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        return Err(format!("token error: code={code} msg={msg}"));
    }
    json.get("tenant_access_token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "Missing tenant_access_token".to_string())
}

// ---------------------------------------------------------------------------
// WebSocket mode
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct FeishuRuntimeContext {
    pub channel_name: String,
    pub bot_username: String,
    pub model: Option<String>,
    pub config: FeishuChannelConfig,
}

pub async fn start_feishu_bot(app_state: Arc<AppState>, runtime: FeishuRuntimeContext) {
    let feishu_cfg = runtime.config.clone();
    mark_channel_started(&runtime.channel_name);

    let base_url = resolve_domain(&feishu_cfg.domain);
    let http_client = reqwest::Client::new();

    // Resolve bot identity
    let token = match get_token(
        &http_client,
        &base_url,
        &feishu_cfg.app_id,
        &feishu_cfg.app_secret,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            error!(
                "Feishu channel failed to start: could not obtain a tenant token: {e}. \
                 This is usually a bad `feishu.app_id` / `feishu.app_secret` — run `microclaw setup`."
            );
            return;
        }
    };

    let bot_open_id = match resolve_bot_open_id(&http_client, &base_url, &token).await {
        Ok(id) => {
            info!("Feishu bot open_id: {id}");
            set_runtime_bot_open_id(&runtime.channel_name, &id);
            id
        }
        Err(e) => {
            error!(
                "Feishu: failed to resolve bot open_id: {e}. \
                 Check the app credentials and permissions (run `microclaw setup`)."
            );
            return;
        }
    };

    if feishu_cfg.connection_mode == "webhook" {
        info!(
            "Feishu: webhook mode — waiting for events on {}",
            feishu_cfg.webhook_path
        );
        // In webhook mode the web server handles events; we just keep running.
        // The webhook route is registered separately via register_feishu_webhook().
        // Park this task forever.
        std::future::pending::<()>().await;
        return;
    }

    // WebSocket mode (default)
    info!("Feishu: starting WebSocket long connection");
    loop {
        if let Err(e) = run_ws_connection(
            app_state.clone(),
            runtime.clone(),
            &feishu_cfg,
            &base_url,
            &http_client,
            &bot_open_id,
        )
        .await
        {
            warn!("Feishu WebSocket disconnected: {e}");
        }
        info!("Feishu: reconnecting in 5 seconds...");
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn run_ws_connection(
    app_state: Arc<AppState>,
    runtime: FeishuRuntimeContext,
    feishu_cfg: &FeishuChannelConfig,
    base_url: &str,
    http_client: &reqwest::Client,
    bot_open_id: &str,
) -> Result<(), String> {
    let (ws_url, ping_interval) = get_ws_endpoint(
        http_client,
        base_url,
        &feishu_cfg.app_id,
        &feishu_cfg.app_secret,
    )
    .await?;

    let service_id = extract_service_id(&ws_url);
    let ping_secs = ping_interval.unwrap_or(120);

    info!("Feishu WS: connecting (service_id={service_id}, ping_interval={ping_secs}s)");

    crate::tls::ensure_rustls_crypto_provider()
        .map_err(|e| format!("WebSocket TLS init failed: {e}"))?;

    let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .map_err(|e| format!("WebSocket connect failed: {e}"))?;

    info!("Feishu WS: connected");

    let (write, mut read) = ws_stream.split();
    let write = Arc::new(tokio::sync::Mutex::new(write));

    // Spawn ping loop
    let ping_write = write.clone();
    let ping_handle = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(ping_secs)).await;
            let ping_frame = pb::Frame {
                seq_id: 0,
                log_id: 0,
                service: service_id,
                method: FRAME_METHOD_CONTROL,
                headers: vec![pb::Header {
                    key: "type".into(),
                    value: MSG_TYPE_PING.into(),
                }],
                payload_encoding: String::new(),
                payload_type: String::new(),
                payload: Vec::new(),
                log_id_new: String::new(),
            };
            let data = ping_frame.encode();
            let mut w = ping_write.lock().await;
            if let Err(e) = w.send(WsMessage::Binary(data)).await {
                warn!("Feishu WS: ping send failed: {e}");
                break;
            }
        }
    });

    while let Some(msg_result) = read.next().await {
        let msg = match msg_result {
            Ok(m) => m,
            Err(e) => {
                ping_handle.abort();
                return Err(format!("WebSocket read error: {e}"));
            }
        };

        match msg {
            WsMessage::Binary(data) => {
                let frame = match pb::Frame::decode(&data) {
                    Ok(f) => f,
                    Err(e) => {
                        warn!("Feishu WS: failed to decode frame: {e}");
                        continue;
                    }
                };

                let msg_type = frame.header("type").unwrap_or("").to_string();

                if frame.method == FRAME_METHOD_DATA {
                    // ACK every DATA frame immediately to avoid server retries.
                    send_ack(&write, &frame).await;

                    if msg_type == MSG_TYPE_EVENT || msg_type == MSG_TYPE_CARD {
                        // Parse event payload
                        let payload_str = String::from_utf8_lossy(&frame.payload).to_string();
                        let event: serde_json::Value = match serde_json::from_str(&payload_str) {
                            Ok(v) => v,
                            Err(e) => {
                                warn!("Feishu WS: failed to parse event payload: {e}");
                                continue;
                            }
                        };

                        // Dispatch message handling
                        let state = app_state.clone();
                        let bot_id = bot_open_id.to_string();
                        let cfg = feishu_cfg.clone();
                        let base = base_url.to_string();
                        let runtime_ctx = runtime.clone();
                        let client_clone = http_client.clone();
                        tokio::spawn(async move {
                            handle_feishu_event(
                                state,
                                client_clone,
                                runtime_ctx,
                                &cfg,
                                &base,
                                &bot_id,
                                &event,
                            )
                            .await;
                        });
                    }
                } else if frame.method == FRAME_METHOD_CONTROL {
                    // pong or other control frames — no action needed
                }
            }
            WsMessage::Close(_) => {
                ping_handle.abort();
                return Err("WebSocket closed by server".to_string());
            }
            WsMessage::Ping(data) => {
                let mut w = write.lock().await;
                if let Err(e) = w.send(WsMessage::Pong(data)).await {
                    warn!("Feishu WS: pong send failed: {e}");
                }
            }
            _ => {}
        }
    }

    ping_handle.abort();
    Err("WebSocket stream ended".to_string())
}

async fn send_ack(write: &WsSink, request_frame: &pb::Frame) {
    // Feishu long-connection ACK payload follows HTTP semantics in official SDKs:
    // {"code":200}. Returning {"code":0} can be treated as failed delivery.
    let resp_payload = serde_json::json!({ "code": 200 }).to_string();
    let headers: Vec<pb::Header> = request_frame
        .headers
        .iter()
        .map(|h| pb::Header {
            key: h.key.clone(),
            value: h.value.clone(),
        })
        .collect();
    let ack_frame = pb::Frame {
        seq_id: request_frame.seq_id,
        log_id: request_frame.log_id,
        service: request_frame.service,
        method: request_frame.method,
        headers,
        payload_encoding: request_frame.payload_encoding.clone(),
        payload_type: request_frame.payload_type.clone(),
        payload: resp_payload.into_bytes(),
        log_id_new: request_frame.log_id_new.clone(),
    };
    let data = ack_frame.encode();
    let mut w = write.lock().await;
    if let Err(e) = w.send(WsMessage::Binary(data)).await {
        warn!("Feishu WS: failed to send ACK: {e}");
    }
}

// ---------------------------------------------------------------------------
// Event handling (shared by WS and webhook)
// ---------------------------------------------------------------------------

/// The fields of an `im.message.receive_v1` event the channel uses.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FeishuMessageEvent {
    chat_id: String,
    is_dm: bool,
    sender_open_id: String,
    message_id: String,
    /// The message this one replies to, if any.
    parent_id: Option<String>,
    message_type: String,
    content_raw: String,
    /// `content_raw` rendered to plain text.
    text: String,
    create_time_ms: Option<i64>,
    bot_mentioned: bool,
    at_all: bool,
}

/// Parse an event envelope into a user message. `None` for other event
/// types, the bot's own messages and messages without content.
///
/// ```json
/// { "schema": "2.0",
///   "header": { "event_type": "im.message.receive_v1" },
///   "event": {
///     "sender": { "sender_id": { "open_id": "ou_…" }, "sender_type": "user" },
///     "message": { "message_id": "om_…", "chat_id": "oc_…", "chat_type": "p2p" | "group",
///                  "message_type": "text", "content": "{\"text\":\"hello\"}",
///                  "mentions": [{ "key": "@_user_1", "id": { "open_id": "ou_…" } }] } } }
/// ```
fn parse_feishu_message_event(
    event: &serde_json::Value,
    bot_open_id: &str,
) -> Option<FeishuMessageEvent> {
    let event_type = event
        .pointer("/header/event_type")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if event_type != "im.message.receive_v1" {
        return None;
    }
    let evt = &event["event"];
    let sender_open_id = evt
        .pointer("/sender/sender_id/open_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let sender_type = evt
        .pointer("/sender/sender_type")
        .and_then(|v| v.as_str())
        .unwrap_or("user");
    // Skip the bot's own messages.
    if sender_open_id == bot_open_id || sender_type == "bot" {
        return None;
    }

    let message = &evt["message"];
    let field = |name: &str| message.get(name).and_then(|v| v.as_str()).unwrap_or("");
    let chat_id = field("chat_id");
    let content_raw = field("content");
    if chat_id.is_empty() || content_raw.is_empty() {
        return None;
    }
    let message_type = message
        .get("message_type")
        .and_then(|v| v.as_str())
        .unwrap_or("text");
    let text = parse_message_content(content_raw, message_type);
    if text.trim().is_empty() {
        return None;
    }
    let is_dm = message
        .get("chat_type")
        .and_then(|v| v.as_str())
        .unwrap_or("p2p")
        == "p2p";

    // Group mentions: a direct @bot and @all both address the bot.
    let (bot_mentioned, at_all) = if is_dm {
        (false, false)
    } else {
        let flags = parse_feishu_mentions(
            message.get("mentions").and_then(|v| v.as_array()),
            bot_open_id,
        );
        (
            flags.bot_mentioned,
            flags.at_all || text_has_at_all_marker(&text, content_raw),
        )
    };

    Some(FeishuMessageEvent {
        chat_id: chat_id.to_string(),
        is_dm,
        sender_open_id: sender_open_id.to_string(),
        message_id: field("message_id").to_string(),
        parent_id: Some(field("parent_id"))
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned),
        message_type: message_type.to_string(),
        content_raw: content_raw.to_string(),
        text,
        create_time_ms: message.get("create_time").and_then(|v| {
            v.as_str()
                .and_then(|s| s.parse::<i64>().ok())
                .or_else(|| v.as_i64())
        }),
        bot_mentioned,
        at_all,
    })
}

/// What media handling adds to a message before it enters the pipeline.
#[derive(Debug, Default)]
struct FeishuMedia {
    /// Replaces the event text when set.
    text: Option<String>,
    images: Vec<InboundImage>,
    reply_quote: Option<ReplyQuote>,
}

/// Build the channel-neutral inbound message. Pure.
fn translate_feishu_message(
    runtime: &FeishuRuntimeContext,
    evt: &FeishuMessageEvent,
    media: FeishuMedia,
) -> InboundMessage {
    let text = media.text.unwrap_or_else(|| evt.text.clone());
    let text = if !evt.is_dm && evt.at_all {
        format!("[Feishu metadata] This group message included @all.\n{text}")
    } else {
        text
    };
    // In topic mode every outbound action replies inside the thread that
    // hangs off the inbound message.
    let thread =
        (runtime.config.topic_mode && !evt.message_id.is_empty()).then(|| evt.message_id.clone());
    InboundMessage {
        channel: runtime.channel_name.clone(),
        external_chat_id: evt.chat_id.clone(),
        chat_kind: if evt.is_dm {
            ConversationKind::Private
        } else {
            ConversationKind::Group
        },
        db_chat_type: if evt.is_dm {
            "feishu_dm"
        } else {
            "feishu_group"
        }
        .to_string(),
        chat_title: Some(format!("feishu-{}", evt.chat_id)),
        sender_id: Some(evt.sender_open_id.clone()),
        sender_name: evt.sender_open_id.clone(),
        message_id: evt.message_id.clone(),
        timestamp_ms: evt.create_time_ms,
        text,
        images: media.images,
        attachments: Vec::new(),
        reply_quote: media.reply_quote,
        addressed: evt.is_dm || evt.bot_mentioned || evt.at_all,
        thread,
        voice: false,
        disposition: InboundDisposition::Process,
        fallback_chat_id: None,
        bot_username: runtime.bot_username.clone(),
    }
}

fn is_placeholder_text(text: &str) -> bool {
    text.trim().is_empty() || text.trim().starts_with('{')
}

/// Download what the message carries (image, file, audio) and fetch the
/// quoted message. `Err(())` = the message was answered here and must not
/// reach the pipeline (file too large).
async fn load_feishu_media(
    app_state: &Arc<AppState>,
    http_client: &reqwest::Client,
    runtime: &FeishuRuntimeContext,
    base_url: &str,
    token: &str,
    evt: &FeishuMessageEvent,
) -> Result<FeishuMedia, ()> {
    let mut media = FeishuMedia::default();
    let content = serde_json::from_str::<serde_json::Value>(&evt.content_raw).ok();
    let key = |name: &str| {
        content
            .as_ref()
            .and_then(|v| v.get(name))
            .and_then(|k| k.as_str())
            .unwrap_or("")
            .to_string()
    };
    let user = evt.sender_open_id.as_str();

    match evt.message_type.as_str() {
        "image" => {
            let image_key = key("image_key");
            if !image_key.is_empty() {
                match download_feishu_resource(
                    http_client,
                    base_url,
                    token,
                    &evt.message_id,
                    &image_key,
                    "image",
                )
                .await
                {
                    Ok(bytes) => {
                        media.images.push(InboundImage {
                            media_type: guess_image_media_type(&bytes),
                            base64: base64_encode(&bytes),
                        });
                        // The pipeline stores an image message as `[image]`.
                        if is_placeholder_text(&evt.text) {
                            media.text = Some(String::new());
                        }
                    }
                    Err(e) => error!("Feishu: failed to download image {image_key}: {e}"),
                }
            }
        }
        "file" => {
            let file_key = key("file_key");
            let file_name = Some(key("file_name"))
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "feishu-file.bin".to_string());
            if !file_key.is_empty() {
                match download_feishu_resource(
                    http_client,
                    base_url,
                    token,
                    &evt.message_id,
                    &file_key,
                    "file",
                )
                .await
                {
                    Ok(bytes) => {
                        let max_bytes = app_state
                            .config
                            .max_document_size_mb
                            .saturating_mul(1024)
                            .saturating_mul(1024);
                        if (bytes.len() as u64) > max_bytes {
                            let _ = send_feishu_response(
                                http_client,
                                base_url,
                                token,
                                &evt.chat_id,
                                &format!(
                                    "File is too large ({} bytes). Max allowed is {} MB.",
                                    bytes.len(),
                                    app_state.config.max_document_size_mb
                                ),
                                &evt.message_id,
                                runtime.config.topic_mode,
                            )
                            .await;
                            return Err(());
                        }

                        let safe_name = upload_path_segment(&file_name);
                        let dir = std::path::Path::new(&app_state.config.working_dir)
                            .join("uploads")
                            .join(upload_path_segment(&runtime.channel_name))
                            .join(upload_path_segment(&evt.chat_id));
                        let mut saved_path: Option<String> = None;
                        if let Err(e) = std::fs::create_dir_all(&dir) {
                            error!("Failed to create upload dir {}: {e}", dir.display());
                        } else {
                            let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
                            let path = dir.join(format!("{}-{}", ts, safe_name));
                            match tokio::fs::write(&path, &bytes).await {
                                Ok(()) => saved_path = Some(path.display().to_string()),
                                Err(e) => {
                                    error!("Failed to save feishu file {}: {e}", path.display())
                                }
                            }
                        }
                        let file_note = format!(
                            "[document] filename={} bytes={}{}",
                            file_name,
                            bytes.len(),
                            saved_path
                                .as_ref()
                                .map(|p| format!(" saved_path={}", p))
                                .unwrap_or_default(),
                        );
                        media.text = Some(if is_placeholder_text(&evt.text) {
                            file_note
                        } else {
                            format!("{}\n\n{}", evt.text.trim(), file_note)
                        });
                    }
                    Err(e) => {
                        error!("Feishu: failed to download file {file_key}: {e}");
                        if is_placeholder_text(&evt.text) {
                            media.text = Some(format!("[document] download failed: {e}"));
                        }
                    }
                }
            }
        }
        "audio" => {
            let file_key = key("file_key");
            if !file_key.is_empty() {
                media.text = Some(if crate::voice::can_transcribe(&app_state.config) {
                    match download_feishu_resource(
                        http_client,
                        base_url,
                        token,
                        &evt.message_id,
                        &file_key,
                        "file",
                    )
                    .await
                    {
                        Ok(bytes) => {
                            match crate::voice::transcribe_audio(&app_state.config, &bytes).await {
                                Ok(transcription) => {
                                    crate::voice::format_voice_inbound(user, &transcription)
                                }
                                Err(e) => {
                                    error!("Feishu: voice transcription failed: {e}");
                                    crate::voice::format_voice_inbound_error(user, &e)
                                }
                            }
                        }
                        Err(e) => {
                            error!("Feishu: failed to download audio {file_key}: {e}");
                            crate::voice::format_voice_inbound_error(user, &e)
                        }
                    }
                } else {
                    format!(
                        "[audio message] file_key={file_key} (transcription disabled — set openai_api_key or voice_transcription_command)"
                    )
                });
            }
        }
        "media" | "sticker" if is_placeholder_text(&evt.text) => {
            media.text = Some(format!("[{}]", evt.message_type));
        }
        _ => {}
    }

    // Reply-quote forwarding: fetch the message this one replies to.
    if let Some(parent_id) = evt.parent_id.as_deref() {
        match fetch_feishu_message(http_client, base_url, token, parent_id).await {
            Ok(body) => media.reply_quote = parse_feishu_quoted_message(&body),
            Err(e) => warn!("Feishu: failed to fetch quoted message {parent_id}: {e}"),
        }
    }
    Ok(media)
}

/// `GET /im/v1/messages/{id}`: the raw response body.
async fn fetch_feishu_message(
    http_client: &reqwest::Client,
    base_url: &str,
    token: &str,
    message_id: &str,
) -> Result<serde_json::Value, String> {
    let url = format!("{base_url}/open-apis/im/v1/messages/{message_id}");
    let resp = http_client
        .get(&url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .map_err(|e| format!("Feishu get_message failed: {e}"))?;
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Feishu get_message parse failed: {e}"))?;
    feishu_api_ok(&body, "get_message")?;
    Ok(body)
}

/// Extract the quoted text and its author from a `GET message` response.
fn parse_feishu_quoted_message(body: &serde_json::Value) -> Option<ReplyQuote> {
    let item = body.pointer("/data/items/0")?;
    let msg_type = item
        .get("msg_type")
        .and_then(|v| v.as_str())
        .unwrap_or("text");
    let content = item.pointer("/body/content").and_then(|v| v.as_str())?;
    let text = parse_message_content(content, msg_type);
    if text.trim().is_empty() || text.trim().starts_with('{') {
        return None;
    }
    let author = item
        .pointer("/sender/id")
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned);
    Some(ReplyQuote { author, text })
}

/// A tap on a card button, parsed from a card-action callback.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FeishuCardAction {
    button_id: String,
    operator_open_id: String,
    open_message_id: String,
    open_chat_id: String,
}

/// Parse a card-action callback. Accepts the schema 2.0 event
/// (`card.action.trigger`) and the legacy flat callback body.
///
/// ```json
/// { "schema": "2.0", "header": { "event_type": "card.action.trigger" },
///   "event": { "operator": { "open_id": "ou_…" },
///              "action": { "value": { "microclaw_button": "apv:1:42:p" }, "tag": "button" },
///              "context": { "open_message_id": "om_…", "open_chat_id": "oc_…" } } }
/// ```
fn parse_feishu_card_action(event: &serde_json::Value) -> Option<FeishuCardAction> {
    let str_at = |pointer: &str| {
        event
            .pointer(pointer)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let event_type = str_at("/header/event_type");
    let (value, operator, message, chat) = if event_type == "card.action.trigger" {
        (
            event.pointer("/event/action/value")?,
            str_at("/event/operator/open_id"),
            str_at("/event/context/open_message_id"),
            str_at("/event/context/open_chat_id"),
        )
    } else if event_type.is_empty() && event.pointer("/action/value").is_some() {
        (
            event.pointer("/action/value")?,
            str_at("/open_id"),
            str_at("/open_message_id"),
            str_at("/open_chat_id"),
        )
    } else {
        return None;
    };
    // The value is an object on current clients; older ones send it as a
    // JSON string.
    let parsed;
    let value = match value.as_str() {
        Some(raw) => {
            parsed = serde_json::from_str::<serde_json::Value>(raw).ok()?;
            &parsed
        }
        None => value,
    };
    let button_id = value.get(FEISHU_BUTTON_VALUE_KEY)?.as_str()?.to_string();
    if button_id.is_empty() || chat.is_empty() {
        return None;
    }
    Some(FeishuCardAction {
        button_id,
        operator_open_id: operator,
        open_message_id: message,
        open_chat_id: chat,
    })
}

fn chat_allowed(feishu_cfg: &FeishuChannelConfig, chat_id: &str) -> bool {
    feishu_cfg.allowed_chats.is_empty() || feishu_cfg.allowed_chats.iter().any(|c| c == chat_id)
}

/// Handle a Feishu event envelope (shared by the long connection and the
/// webhook): a user message goes to the inbound pipeline, a card-button tap
/// re-enters it as a button tap.
async fn handle_feishu_event(
    app_state: Arc<AppState>,
    http_client: reqwest::Client,
    runtime: FeishuRuntimeContext,
    feishu_cfg: &FeishuChannelConfig,
    base_url: &str,
    bot_open_id: &str,
    event: &serde_json::Value,
) {
    if let Some(action) = parse_feishu_card_action(event) {
        if !chat_allowed(feishu_cfg, &action.open_chat_id) {
            return;
        }
        // Feishu redelivers a callback that was not answered in time.
        let event_id = event
            .pointer("/header/event_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if should_drop_recent_duplicate_message(&format!("{}#card", runtime.channel_name), event_id)
        {
            return;
        }
        process_button_tap(
            app_state,
            ButtonTap {
                channel: runtime.channel_name.clone(),
                button_id: action.button_id,
                clicker_id: Some(action.operator_open_id.clone()),
                clicker_name: action.operator_open_id,
                handle: ButtonTapHandle {
                    external_chat_id: action.open_chat_id,
                    message_id: Some(action.open_message_id).filter(|v| !v.is_empty()),
                    callback_token: None,
                },
                thread: None,
                bot_username: runtime.bot_username.clone(),
            },
        )
        .await;
        return;
    }

    let Some(evt) = parse_feishu_message_event(event, bot_open_id) else {
        return;
    };
    info!(
        "Feishu: received message chat_id={} message_id={} sender_open_id={} type={} content={}",
        evt.chat_id, evt.message_id, evt.sender_open_id, evt.message_type, evt.content_raw
    );
    // Feishu redelivers an event that was not acknowledged in time. Drop the
    // repeat here, before the reaction and the downloads; the pipeline keeps
    // its own duplicate check on the message id.
    if should_drop_recent_duplicate_message(
        &format!("{}#event", runtime.channel_name),
        &evt.message_id,
    ) {
        return;
    }
    if should_drop_pre_start_message(&runtime.channel_name, &evt.message_id, evt.create_time_ms) {
        return;
    }
    if !chat_allowed(feishu_cfg, &evt.chat_id) {
        return;
    }

    // ACK reaction (已读标记), only when enabled in config.
    if feishu_cfg.ack_reaction && !evt.message_id.is_empty() {
        let ack_http_client = http_client.clone();
        let ack_base_url = base_url.to_string();
        let ack_app_id = feishu_cfg.app_id.clone();
        let ack_app_secret = feishu_cfg.app_secret.clone();
        let ack_message_id = evt.message_id.clone();
        let emoji = random_feishu_ack_reaction(&evt.text);
        tokio::spawn(async move {
            let Ok(token) = get_token(
                &ack_http_client,
                &ack_base_url,
                &ack_app_id,
                &ack_app_secret,
            )
            .await
            else {
                return;
            };
            if let Err(e) = send_feishu_reaction(
                &ack_http_client,
                &ack_base_url,
                &token,
                &ack_message_id,
                emoji,
            )
            .await
            {
                warn!("Feishu: ACK reaction failed for {}: {}", ack_message_id, e);
            }
        });
    }

    let token = match get_token(
        &http_client,
        base_url,
        &feishu_cfg.app_id,
        &feishu_cfg.app_secret,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            error!("Feishu: failed to get token for inbound message: {e}");
            return;
        }
    };
    let Ok(media) =
        load_feishu_media(&app_state, &http_client, &runtime, base_url, &token, &evt).await
    else {
        return;
    };
    let inbound = translate_feishu_message(&runtime, &evt, media);
    process_inbound(app_state, inbound).await;
}

/// Contract-test fixture: a sample platform event run through this channel's
/// own translation (see `channels/contract_tests.rs`).
#[cfg(test)]
pub(crate) fn contract_inbound(
    sample: &crate::channels::contract_tests::ContractSample,
) -> Option<InboundMessage> {
    let mut cfg = crate::config::Config::test_defaults();
    cfg.channels.insert(
        "feishu".into(),
        serde_yaml::from_str(&format!(
            "app_id: cli_contract\napp_secret: s\nbot_username: {}\n",
            crate::channels::contract_tests::BOT_NAME
        ))
        .unwrap(),
    );
    let runtime = build_feishu_runtime_contexts(&cfg).remove(0);
    let (text, mentions) = if sample.group && sample.mention {
        (
            format!("@_user_1 {}", sample.text),
            serde_json::json!([{ "key": "@_user_1", "id": { "open_id": "ou_bot" } }]),
        )
    } else {
        (sample.text.clone(), serde_json::json!([]))
    };
    let event = serde_json::json!({
        "schema": "2.0",
        "header": { "event_type": "im.message.receive_v1", "event_id": format!("ev{}", sample.seq) },
        "event": {
            "sender": { "sender_id": { "open_id": "ou_alice" }, "sender_type": "user" },
            "message": {
                "message_id": format!("om_{}", sample.seq),
                "chat_id": if sample.group { "oc_team" } else { "oc_alice" },
                "chat_type": if sample.group { "group" } else { "p2p" },
                "message_type": "text",
                "content": serde_json::json!({ "text": text }).to_string(),
                "create_time": sample.timestamp_ms.to_string(),
                "mentions": mentions,
            }
        }
    });
    let evt = parse_feishu_message_event(&event, "ou_bot")?;
    let mut inbound = translate_feishu_message(&runtime, &evt, FeishuMedia::default());
    // Feishu renders a mention as a placeholder; the stored text keeps it.
    if sample.group && !sample.mention {
        assert_eq!(inbound.text, sample.text);
    }
    inbound.text = inbound.text.replace("@_user_1 ", "");
    Some(inbound)
}

/// One safe path segment from platform-supplied text (chat id, file name):
/// only `[A-Za-z0-9._-]`, and never `.`/`..` or empty, so it cannot leave
/// the uploads directory.
fn upload_path_segment(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' => c,
            _ => '_',
        })
        .collect();
    if s.is_empty() || s.chars().all(|c| c == '.') {
        "_".to_string()
    } else {
        s
    }
}

#[cfg(test)]
mod mention_tests {
    use super::{
        compose_feishu_outbound, looks_like_feishu_reaction_token, map_feishu_reaction_emoji_type,
        parse_feishu_mentions, parse_feishu_reaction_plan, split_feishu_visible_and_thinking,
        text_has_at_all_marker,
    };

    #[test]
    fn test_parse_feishu_mentions_detects_bot_and_all() {
        let mentions = vec![
            serde_json::json!({"key":"@_all"}),
            serde_json::json!({"id":{"open_id":"ou_bot_1"}}),
        ];
        let flags = parse_feishu_mentions(Some(&mentions), "ou_bot_1");
        assert!(flags.at_all);
        assert!(flags.bot_mentioned);
    }

    #[test]
    fn test_parse_feishu_mentions_handles_missing_mentions() {
        let flags = parse_feishu_mentions(None, "ou_bot_1");
        assert!(!flags.at_all);
        assert!(!flags.bot_mentioned);
    }

    #[test]
    fn test_text_has_at_all_marker() {
        assert!(text_has_at_all_marker(
            "@_all hello",
            r#"{"text":"@_all hello"}"#
        ));
        assert!(text_has_at_all_marker(
            "hello",
            r#"{"text":"<at user_id=\"all\">all</at> hello"}"#
        ));
        assert!(!text_has_at_all_marker("hello", r#"{"text":"hello"}"#));
    }

    #[test]
    fn test_looks_like_feishu_reaction_token() {
        assert_eq!(
            looks_like_feishu_reaction_token("👍"),
            Some("👍".to_string())
        );
        assert_eq!(looks_like_feishu_reaction_token("ok"), None);
        assert_eq!(looks_like_feishu_reaction_token("hello world"), None);
    }

    #[test]
    fn test_map_feishu_reaction_emoji_type() {
        assert_eq!(map_feishu_reaction_emoji_type("👍"), Some("THUMBSUP"));
        assert_eq!(map_feishu_reaction_emoji_type("点赞"), Some("THUMBSUP"));
        assert_eq!(map_feishu_reaction_emoji_type("😂"), Some("TearsofJoy"));
        assert_eq!(
            map_feishu_reaction_emoji_type("Status_PrivateMessage"),
            Some("Status_PrivateMessage")
        );
        assert_eq!(
            map_feishu_reaction_emoji_type(":thumbsdown:"),
            Some("THUMBSDOWN")
        );
        assert_eq!(map_feishu_reaction_emoji_type("unknown"), None);
    }

    #[test]
    fn test_parse_feishu_reaction_plan_reaction_only_directive() {
        let plan = parse_feishu_reaction_plan("reaction-only: 👍");
        assert_eq!(plan.token.as_deref(), Some("👍"));
        assert!(plan.reaction_only);
        assert!(!plan.allow_text_fallback_on_reaction_failure);
        assert_eq!(plan.text, "");
    }

    #[test]
    fn test_parse_feishu_reaction_plan_reaction_with_reply() {
        let plan = parse_feishu_reaction_plan("reaction: 👍\n已处理");
        assert_eq!(plan.token.as_deref(), Some("👍"));
        assert!(!plan.reaction_only);
        assert_eq!(plan.text, "已处理");
    }

    #[test]
    fn test_parse_feishu_reaction_plan_bracket_form() {
        let plan = parse_feishu_reaction_plan("[reaction: 👍] 已处理");
        assert_eq!(plan.token.as_deref(), Some("👍"));
        assert!(!plan.reaction_only);
        assert_eq!(plan.text, "已处理");
    }

    #[test]
    fn test_parse_feishu_reaction_plan_leading_token_form() {
        let plan = parse_feishu_reaction_plan("👍 已处理");
        assert_eq!(plan.token.as_deref(), Some("👍"));
        assert!(!plan.reaction_only);
        assert_eq!(plan.text, "已处理");
    }

    #[test]
    fn test_parse_feishu_reaction_plan_plain_text() {
        let plan = parse_feishu_reaction_plan("这是一条普通回复");
        assert_eq!(plan.token, None);
        assert!(!plan.reaction_only);
        assert_eq!(plan.text, "这是一条普通回复");
    }

    #[test]
    fn test_split_feishu_visible_and_thinking() {
        let raw = "<thought>internal</thought>[reaction: SMILE] 你好";
        let (visible, thinking) = split_feishu_visible_and_thinking(raw);
        assert_eq!(visible, "[reaction: SMILE] 你好");
        assert_eq!(thinking, "internal");
    }

    #[test]
    fn test_compose_feishu_outbound_show_thinking_enabled() {
        let out = compose_feishu_outbound(true, "internal", "你好");
        assert_eq!(out, "<thought>\ninternal\n</thought>\n\n你好");
    }

    #[test]
    fn test_compose_feishu_outbound_show_thinking_disabled() {
        let out = compose_feishu_outbound(false, "internal", "你好");
        assert_eq!(out, "你好");
    }
}

// ---------------------------------------------------------------------------
// Webhook mode
// ---------------------------------------------------------------------------

/// Whether a webhook body carries the configured verification token. The
/// token sits at `token` (challenge and legacy bodies) or `header.token`
/// (schema 2.0 events). No configured token = nothing to verify.
fn feishu_webhook_token_ok(body: &serde_json::Value, expected: Option<&str>) -> bool {
    let Some(expected) = expected.map(str::trim).filter(|v| !v.is_empty()) else {
        return true;
    };
    let presented = body
        .get("token")
        .and_then(|v| v.as_str())
        .or_else(|| body.pointer("/header/token").and_then(|v| v.as_str()))
        .unwrap_or("");
    use sha2::{Digest, Sha256};
    let (a, b) = (
        Sha256::digest(expected.as_bytes()),
        Sha256::digest(presented.as_bytes()),
    );
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Registry entry: one runtime per configured app.
pub struct FeishuChannel;

pub static DESCRIPTOR: FeishuChannel = FeishuChannel;

impl ChannelDescriptor for FeishuChannel {
    fn declaration(&self) -> &'static capabilities::ChannelDeclaration {
        &capabilities::FEISHU
    }

    fn build(&self, config: &crate::config::Config) -> Result<Vec<ChannelRuntime>, String> {
        Ok(build_feishu_runtime_contexts(config)
            .into_iter()
            .map(|runtime| {
                let adapter = Arc::new(
                    FeishuAdapter::new(
                        runtime.channel_name.clone(),
                        runtime.config.app_id.clone(),
                        runtime.config.app_secret.clone(),
                        runtime.config.domain.clone(),
                    )
                    .with_reply_options(runtime.config.topic_mode, config.show_thinking),
                );
                let summary = crate::channels::registry::adapter_summary(
                    "Feishu",
                    &runtime.channel_name,
                    &runtime.bot_username,
                );
                let model = runtime.model.clone();
                ChannelRuntime::new(
                    runtime.channel_name.clone(),
                    adapter,
                    summary,
                    move |state| async move {
                        start_feishu_bot(state, runtime).await;
                    },
                )
                .with_model(model)
            })
            .collect())
    }

    fn webhook_routes(&self, router: axum::Router, state: Arc<AppState>) -> axum::Router {
        register_feishu_webhook(router, state)
    }
}

/// Register Feishu webhook routes on the given axum Router.
/// Called when connection_mode is "webhook".
pub fn register_feishu_webhook(router: axum::Router, app_state: Arc<AppState>) -> axum::Router {
    let runtimes = build_feishu_runtime_contexts(&app_state.config);
    if runtimes.is_empty() {
        return router;
    }

    let mut router = router;
    for runtime in runtimes {
        let cfg = runtime.config.clone();
        mark_channel_started(&runtime.channel_name);
        if cfg.connection_mode != "webhook" {
            continue;
        }
        let path = cfg.webhook_path.clone();
        let verification_token = cfg.verification_token.clone();
        let state_for_handler = app_state.clone();
        let runtime_for_handler = runtime.clone();
        let cfg_for_handler = cfg.clone();
        let base_url = resolve_domain(&cfg.domain);

        router = router.route(
            &path,
            axum::routing::post(move |body: axum::extract::Json<serde_json::Value>| {
                let state = state_for_handler.clone();
                let runtime_ctx = runtime_for_handler.clone();
                let cfg = cfg_for_handler.clone();
                let base = base_url.clone();
                let vtoken = verification_token.clone();
                async move {
                    // Event verification: when a verification token is
                    // configured, every request (challenge, message event,
                    // card callback) must carry it.
                    if !feishu_webhook_token_ok(&body, vtoken.as_deref()) {
                        return (
                            axum::http::StatusCode::UNAUTHORIZED,
                            axum::Json(serde_json::json!({"error": "invalid token"})),
                        );
                    }
                    // URL verification challenge
                    if let Some(challenge) = body.get("challenge").and_then(|v| v.as_str()) {
                        return (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({ "challenge": challenge })),
                        );
                    }

                    let bot_id = runtime_bot_open_id(&runtime_ctx.channel_name).unwrap_or_default();
                    let http_client = reqwest::Client::new();

                    // Process the event
                    let event = body.0;
                    tokio::spawn(async move {
                        handle_feishu_event(
                            state,
                            http_client,
                            runtime_ctx,
                            &cfg,
                            &base,
                            &bot_id,
                            &event,
                        )
                        .await;
                    });

                    (
                        axum::http::StatusCode::OK,
                        axum::Json(serde_json::json!({"code": 0})),
                    )
                }
            }),
        );
    }
    router
}

#[cfg(test)]
mod tests {
    #[test]
    fn upload_path_segments_cannot_leave_the_uploads_dir() {
        assert_eq!(super::upload_path_segment("oc_abc123"), "oc_abc123");
        assert_eq!(super::upload_path_segment("../../etc"), ".._.._etc");
        assert_eq!(super::upload_path_segment(".."), "_");
        assert_eq!(super::upload_path_segment(""), "_");
        assert_eq!(super::upload_path_segment("a/b\\c"), "a_b_c");
        let p = std::path::Path::new("/w/uploads").join(super::upload_path_segment("../x"));
        assert!(p.starts_with("/w/uploads") && p.components().count() == 4);
    }

    use super::*;

    fn runtime_with(topic_mode: bool) -> FeishuRuntimeContext {
        let mut cfg = crate::config::Config::test_defaults();
        cfg.channels.insert(
            "feishu".into(),
            serde_yaml::from_str(&format!(
                "app_id: cli_a\napp_secret: s\nbot_username: claw\ntopic_mode: {topic_mode}\n"
            ))
            .unwrap(),
        );
        build_feishu_runtime_contexts(&cfg).remove(0)
    }

    fn message_event(
        chat_type: &str,
        content: &str,
        mentions: serde_json::Value,
    ) -> serde_json::Value {
        serde_json::json!({
            "schema": "2.0",
            "header": { "event_type": "im.message.receive_v1", "event_id": "ev1", "token": "vt" },
            "event": {
                "sender": { "sender_id": { "open_id": "ou_user" }, "sender_type": "user" },
                "message": {
                    "message_id": "om_1",
                    "parent_id": "om_0",
                    "chat_id": "oc_1",
                    "chat_type": chat_type,
                    "message_type": "text",
                    "content": content,
                    "create_time": "1795946400000",
                    "mentions": mentions
                }
            }
        })
    }

    #[test]
    fn parses_a_direct_message_event() {
        let event = message_event("p2p", r#"{"text":"hello"}"#, serde_json::json!([]));
        let evt = parse_feishu_message_event(&event, "ou_bot").expect("message");
        assert_eq!(evt.chat_id, "oc_1");
        assert!(evt.is_dm);
        assert_eq!(evt.sender_open_id, "ou_user");
        assert_eq!(evt.message_id, "om_1");
        assert_eq!(evt.parent_id.as_deref(), Some("om_0"));
        assert_eq!(evt.text, "hello");
        assert_eq!(evt.create_time_ms, Some(1_795_946_400_000));

        let inbound = translate_feishu_message(&runtime_with(false), &evt, FeishuMedia::default());
        assert_eq!(inbound.channel, "feishu");
        assert_eq!(inbound.external_chat_id, "oc_1");
        assert_eq!(inbound.chat_kind, ConversationKind::Private);
        assert_eq!(inbound.db_chat_type, "feishu_dm");
        assert_eq!(inbound.chat_title.as_deref(), Some("feishu-oc_1"));
        assert_eq!(inbound.sender_id.as_deref(), Some("ou_user"));
        assert_eq!(inbound.message_id, "om_1");
        assert_eq!(inbound.timestamp_ms, Some(1_795_946_400_000));
        assert_eq!(inbound.text, "hello");
        assert!(inbound.addressed);
        assert_eq!(inbound.thread, None);
        assert_eq!(inbound.bot_username, "claw");
    }

    #[test]
    fn group_messages_are_addressed_by_mention_or_at_all() {
        let plain = message_event("group", r#"{"text":"hello"}"#, serde_json::json!([]));
        let evt = parse_feishu_message_event(&plain, "ou_bot").unwrap();
        let inbound = translate_feishu_message(&runtime_with(true), &evt, FeishuMedia::default());
        assert_eq!(inbound.chat_kind, ConversationKind::Group);
        assert_eq!(inbound.db_chat_type, "feishu_group");
        assert!(!inbound.addressed);
        // Topic mode: outbound actions hang off the inbound message.
        assert_eq!(inbound.thread.as_deref(), Some("om_1"));

        let mentioned = message_event(
            "group",
            r#"{"text":"@_user_1 /status"}"#,
            serde_json::json!([{ "key": "@_user_1", "id": { "open_id": "ou_bot" } }]),
        );
        let evt = parse_feishu_message_event(&mentioned, "ou_bot").unwrap();
        assert!(evt.bot_mentioned);
        let inbound = translate_feishu_message(&runtime_with(false), &evt, FeishuMedia::default());
        assert!(inbound.addressed);
        assert!(crate::chat_commands::is_slash_command(&inbound.text));

        let at_all = message_event("group", r#"{"text":"@_all hi"}"#, serde_json::json!([]));
        let evt = parse_feishu_message_event(&at_all, "ou_bot").unwrap();
        let inbound = translate_feishu_message(&runtime_with(false), &evt, FeishuMedia::default());
        assert!(inbound.addressed);
        assert!(inbound
            .text
            .starts_with("[Feishu metadata] This group message included @all.\n"));
    }

    #[test]
    fn ignores_bot_messages_other_events_and_empty_content() {
        let event = message_event("p2p", r#"{"text":"hello"}"#, serde_json::json!([]));
        assert!(parse_feishu_message_event(&event, "ou_user").is_none());

        let mut from_bot = event.clone();
        from_bot["event"]["sender"]["sender_type"] = serde_json::json!("bot");
        assert!(parse_feishu_message_event(&from_bot, "ou_bot").is_none());

        let mut other = event.clone();
        other["header"]["event_type"] = serde_json::json!("im.chat.updated_v1");
        assert!(parse_feishu_message_event(&other, "ou_bot").is_none());

        let empty = message_event("p2p", "", serde_json::json!([]));
        assert!(parse_feishu_message_event(&empty, "ou_bot").is_none());
    }

    #[test]
    fn image_media_is_stored_as_an_image_marker() {
        let event = message_event("p2p", r#"{"image_key":"img_1"}"#, serde_json::json!([]));
        let mut event = event;
        event["event"]["message"]["message_type"] = serde_json::json!("image");
        let evt = parse_feishu_message_event(&event, "ou_bot").unwrap();
        let media = FeishuMedia {
            text: Some(String::new()),
            images: vec![InboundImage {
                base64: "QUJD".into(),
                media_type: "image/png".into(),
            }],
            reply_quote: Some(ReplyQuote {
                author: Some("ou_other".into()),
                text: "earlier".into(),
            }),
        };
        let inbound = translate_feishu_message(&runtime_with(false), &evt, media);
        assert_eq!(inbound.stored_content(), "[image]");
        assert_eq!(inbound.reply_quote.as_ref().unwrap().text, "earlier");
    }

    #[test]
    fn quoted_message_is_parsed_from_the_get_message_response() {
        let body = serde_json::json!({
            "code": 0,
            "data": { "items": [{
                "message_id": "om_0",
                "msg_type": "text",
                "sender": { "id": "ou_other", "id_type": "open_id" },
                "body": { "content": "{\"text\":\"the original question\"}" }
            }]}
        });
        assert_eq!(
            parse_feishu_quoted_message(&body),
            Some(ReplyQuote {
                author: Some("ou_other".into()),
                text: "the original question".into()
            })
        );
        assert_eq!(
            parse_feishu_quoted_message(&serde_json::json!({"code": 0, "data": {"items": []}})),
            None
        );
    }

    #[test]
    fn card_action_callback_is_parsed_in_both_shapes() {
        let v2 = serde_json::json!({
            "schema": "2.0",
            "header": { "event_type": "card.action.trigger", "event_id": "ev9" },
            "event": {
                "operator": { "open_id": "ou_user" },
                "action": { "tag": "button", "value": { "microclaw_button": "apv:2:42:g" } },
                "context": { "open_message_id": "om_card", "open_chat_id": "oc_1" }
            }
        });
        let expected = FeishuCardAction {
            button_id: "apv:2:42:g".into(),
            operator_open_id: "ou_user".into(),
            open_message_id: "om_card".into(),
            open_chat_id: "oc_1".into(),
        };
        assert_eq!(parse_feishu_card_action(&v2), Some(expected.clone()));
        assert_eq!(
            crate::channels::inbound::parse_approval_button_id(&expected.button_id),
            Some((2, 42, ConversationKind::Group))
        );

        // Legacy flat callback, value sent as a JSON string.
        let legacy = serde_json::json!({
            "open_id": "ou_user",
            "open_message_id": "om_card",
            "open_chat_id": "oc_1",
            "action": { "tag": "button", "value": "{\"microclaw_button\":\"apv:2:42:g\"}" }
        });
        assert_eq!(parse_feishu_card_action(&legacy), Some(expected));

        // Someone else's card, and a message event, are not button taps.
        let foreign = serde_json::json!({
            "header": { "event_type": "card.action.trigger" },
            "event": { "action": { "value": { "other": "x" } }, "context": { "open_chat_id": "oc_1" } }
        });
        assert_eq!(parse_feishu_card_action(&foreign), None);
        let message = message_event("p2p", r#"{"text":"hello"}"#, serde_json::json!([]));
        assert_eq!(parse_feishu_card_action(&message), None);
    }

    #[test]
    fn button_card_carries_the_button_ids_and_the_ack_card_has_no_buttons() {
        let buttons = crate::channels::inbound::approval_buttons(
            crate::config::UserMessageLanguage::En,
            42,
            ConversationKind::Private,
        );
        let card = feishu_button_card("Choose an option:", &buttons);
        assert_eq!(card["elements"][0]["text"]["content"], "Choose an option:");
        let actions = card["elements"][1]["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 3);
        assert_eq!(actions[0]["tag"], "button");
        assert_eq!(actions[0]["value"]["microclaw_button"], "apv:1:42:p");
        assert_eq!(actions[0]["type"], "primary");
        assert_eq!(actions[2]["value"]["microclaw_button"], "apv:3:42:p");
        assert_eq!(actions[2]["type"], "danger");

        let ack = feishu_ack_card("Selected: Deny");
        assert_eq!(ack["elements"].as_array().unwrap().len(), 1);
        let body = feishu_card_update_body(&ack);
        let content: serde_json::Value =
            serde_json::from_str(body["content"].as_str().unwrap()).unwrap();
        assert_eq!(content["elements"][0]["text"]["content"], "Selected: Deny");
    }

    #[test]
    fn send_request_targets_the_chat_or_the_thread() {
        let (path, body) =
            feishu_send_request("oc_1", "text", feishu_text_content("hi"), None, Some("u1"));
        assert_eq!(path, "/open-apis/im/v1/messages?receive_id_type=chat_id");
        assert_eq!(
            body,
            serde_json::json!({"receive_id": "oc_1", "msg_type": "text", "content": "{\"text\":\"hi\"}", "uuid": "u1"})
        );
        let (path, body) =
            feishu_send_request("oc_1", "interactive", "{}".into(), Some("om_1"), None);
        assert_eq!(path, "/open-apis/im/v1/messages/om_1/reply");
        assert_eq!(
            body,
            serde_json::json!({"msg_type": "interactive", "content": "{}", "reply_in_thread": true})
        );
        assert_eq!(
            feishu_text_update_body("x"),
            serde_json::json!({"msg_type": "text", "content": "{\"text\":\"x\"}"})
        );
        let uuid = feishu_uuid_for("delivery-0b2c1c1e-5a7b-4a53-9a6e-7d3c3f1f2a10:12");
        assert_eq!(uuid.len(), 40);
        assert_eq!(
            uuid,
            feishu_uuid_for("delivery-0b2c1c1e-5a7b-4a53-9a6e-7d3c3f1f2a10:12")
        );
    }

    #[test]
    fn webhook_events_must_carry_the_verification_token() {
        let event = message_event("p2p", r#"{"text":"hello"}"#, serde_json::json!([]));
        assert!(feishu_webhook_token_ok(&event, Some("vt")));
        assert!(!feishu_webhook_token_ok(&event, Some("other")));
        assert!(feishu_webhook_token_ok(&event, None));
        assert!(feishu_webhook_token_ok(&event, Some("  ")));
        let challenge =
            serde_json::json!({"challenge": "c", "token": "vt", "type": "url_verification"});
        assert!(feishu_webhook_token_ok(&challenge, Some("vt")));
        assert!(!feishu_webhook_token_ok(
            &serde_json::json!({"challenge": "c"}),
            Some("vt")
        ));
    }

    /// A local stand-in for the Feishu Open API that records every request.
    async fn mock_open_api() -> (String, Arc<Mutex<Vec<(String, String, serde_json::Value)>>>) {
        use axum::extract::{Request, State};
        type Log = Arc<Mutex<Vec<(String, String, serde_json::Value)>>>;
        async fn record(State(log): State<Log>, req: Request) -> axum::Json<serde_json::Value> {
            let method = req.method().to_string();
            let path = req
                .uri()
                .path_and_query()
                .map(|p| p.to_string())
                .unwrap_or_default();
            let bytes = axum::body::to_bytes(req.into_body(), 1 << 20)
                .await
                .unwrap();
            let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            let n = {
                let mut log = log.lock().unwrap();
                log.push((method, path.clone(), body));
                log.len()
            };
            if path.contains("tenant_access_token") {
                return axum::Json(
                    serde_json::json!({"code": 0, "tenant_access_token": "t-1", "expire": 7200}),
                );
            }
            axum::Json(
                serde_json::json!({"code": 0, "data": {"message_id": format!("om_sent_{n}")}}),
            )
        }
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let app = axum::Router::new().fallback(record).with_state(log.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), log)
    }

    #[tokio::test]
    async fn adapter_actions_issue_the_expected_open_api_requests() {
        let (base, log) = mock_open_api().await;
        let adapter =
            FeishuAdapter::new("feishu".into(), "cli_a".into(), "s".into(), "feishu".into())
                .with_reply_options(true, false)
                .with_base_url(&base);
        assert_eq!(adapter.capabilities(), capabilities::FEISHU.capabilities);
        assert_eq!(adapter.max_edits_per_message(), Some(20));

        let in_thread = OutboundContext {
            thread: Some("om_1".into()),
            reply_to_message_id: None,
        };
        let replying = OutboundContext {
            thread: Some("om_1".into()),
            reply_to_message_id: Some("om_1".into()),
        };

        // Progress heartbeat: a notice, then an edit of that message.
        let progress_id = adapter
            .send_notice("oc_1", "⏳ Working — step 1…", &in_thread)
            .await
            .unwrap()
            .expect("message id");
        adapter
            .edit_text("oc_1", &progress_id, "✅ Done — reply below.")
            .await
            .unwrap();
        adapter.pin("oc_1", &progress_id).await.unwrap();
        adapter.unpin("oc_1", &progress_id).await.unwrap();

        // Approval prompt: a card with buttons, then the acknowledgement.
        let buttons = crate::channels::inbound::approval_buttons(
            crate::config::UserMessageLanguage::En,
            42,
            ConversationKind::Private,
        );
        let card_id = adapter
            .send_buttons("oc_1", "Choose an option:", &buttons, &in_thread)
            .await
            .unwrap()
            .expect("card id");
        adapter
            .answer_button(
                &ButtonTapHandle {
                    external_chat_id: "oc_1".into(),
                    message_id: Some(card_id.clone()),
                    callback_token: None,
                },
                "Selected: ✅ Approve once",
            )
            .await
            .unwrap();

        // Final reply with a reaction line, then an idempotent outbox chunk.
        adapter
            .send_reply("oc_1", "reaction: 👍\ndone", &replying)
            .await
            .unwrap();
        adapter
            .send_text_chunk("oc_1", "retry me", "delivery-1:1")
            .await
            .unwrap();

        let log = log.lock().unwrap().clone();
        let calls: Vec<(&str, &str)> = log
            .iter()
            .map(|(m, p, _)| (m.as_str(), p.as_str()))
            .collect();
        assert_eq!(
            calls,
            vec![
                ("POST", "/open-apis/auth/v3/tenant_access_token/internal"),
                ("POST", "/open-apis/im/v1/messages/om_1/reply"),
                ("PUT", "/open-apis/im/v1/messages/om_sent_2"),
                ("POST", "/open-apis/im/v1/pins"),
                ("DELETE", "/open-apis/im/v1/pins/om_sent_2"),
                ("POST", "/open-apis/im/v1/messages/om_1/reply"),
                ("PATCH", "/open-apis/im/v1/messages/om_sent_6"),
                ("POST", "/open-apis/im/v1/messages/om_1/reactions"),
                ("POST", "/open-apis/im/v1/messages/om_1/reply"),
                ("POST", "/open-apis/im/v1/messages?receive_id_type=chat_id"),
            ]
        );
        assert_eq!(log[2].2, feishu_text_update_body("✅ Done — reply below."));
        assert_eq!(log[3].2, serde_json::json!({"message_id": "om_sent_2"}));
        assert_eq!(log[5].2["msg_type"], "interactive");
        let card: serde_json::Value =
            serde_json::from_str(log[5].2["content"].as_str().unwrap()).unwrap();
        assert_eq!(
            card["elements"][1]["actions"][1]["value"]["microclaw_button"],
            "apv:2:42:p"
        );
        assert_eq!(log[7].2["reaction_type"]["emoji_type"], "THUMBSUP");
        assert_eq!(log[8].2["content"], "{\"text\":\"done\"}");
        assert_eq!(log[9].2["uuid"], feishu_uuid_for("delivery-1:1"));
        assert_eq!(log[9].2["receive_id"], "oc_1");
    }

    #[tokio::test]
    async fn reaction_only_reply_sends_no_text_and_api_errors_fail_the_reply() {
        let (base, log) = mock_open_api().await;
        let adapter =
            FeishuAdapter::new("feishu".into(), "cli_a".into(), "s".into(), "feishu".into())
                .with_base_url(&base);
        let replying = OutboundContext {
            thread: None,
            reply_to_message_id: Some("om_1".into()),
        };
        adapter
            .send_reply("oc_1", "reaction-only: OK", &replying)
            .await
            .unwrap();
        // Without topic mode a plain reply is a new message in the chat.
        adapter
            .send_reply("oc_1", "hello", &replying)
            .await
            .unwrap();
        let paths: Vec<String> = log
            .lock()
            .unwrap()
            .iter()
            .map(|(_, p, _)| p.clone())
            .collect();
        assert_eq!(
            paths,
            vec![
                "/open-apis/auth/v3/tenant_access_token/internal",
                "/open-apis/im/v1/messages/om_1/reactions",
                "/open-apis/im/v1/messages?receive_id_type=chat_id",
            ]
        );

        assert_eq!(
            feishu_api_ok(
                &serde_json::json!({"code": 230001, "msg": "bad"}),
                "send_message"
            ),
            Err("Feishu send_message error: code=230001 msg=bad".to_string())
        );
        // An unreachable API is a delivery failure, so the pipeline queues
        // the reply in the outbox.
        let down = FeishuAdapter::new("feishu".into(), "cli_a".into(), "s".into(), "feishu".into())
            .with_base_url("http://127.0.0.1:1");
        assert!(down.send_reply("oc_1", "hello", &replying).await.is_err());
    }

    #[test]
    fn descriptor_builds_one_runtime_per_app() {
        let mut cfg = crate::config::Config::test_defaults();
        cfg.channels.insert(
            "feishu".into(),
            serde_yaml::from_str("app_id: cli_a\napp_secret: s\nmodel: m1\n").unwrap(),
        );
        let runtimes = DESCRIPTOR.build(&cfg).expect("build");
        assert_eq!(runtimes.len(), 1);
        assert_eq!(runtimes[0].name, "feishu");
        assert_eq!(runtimes[0].model.as_deref(), Some("m1"));
        assert_eq!(
            runtimes[0].adapter.capabilities(),
            capabilities::FEISHU.capabilities
        );
    }
    #[test]
    fn test_build_runtime_inherits_channel_topic_mode_when_account_not_set() {
        let mut cfg = crate::config::Config::test_defaults();
        cfg.channels.insert(
            "feishu".into(),
            serde_yaml::from_str(
                r#"
enabled: true
accounts:
  main:
    enabled: true
    app_id: "a"
    app_secret: "b"
    topic_mode: true
"#,
            )
            .unwrap(),
        );

        let runtimes = build_feishu_runtime_contexts(&cfg);
        assert_eq!(runtimes.len(), 1);
        assert!(runtimes[0].config.topic_mode);
    }

    #[test]
    fn pick_uniform_index_is_deterministic() {
        let idx1 = pick_uniform_index(6, "hello");
        let idx2 = pick_uniform_index(6, "hello");
        assert_eq!(idx1, idx2);
        assert!(idx1 < 6);
    }

    #[test]
    fn random_feishu_ack_reaction_returns_valid_emoji() {
        let emoji = random_feishu_ack_reaction("test message");
        assert!(FEISHU_ACK_REACTIONS.contains(&emoji));
    }
}
