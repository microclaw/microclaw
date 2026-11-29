//! Weixin (iLink bot API) channel adapter.
//!
//! Inbound: the native long-poll loop (`ilink/bot/getupdates`) and the
//! webhook route both normalize a platform message, translate it into an
//! [`InboundMessage`] and hand it to the shared inbound pipeline.
//! Outbound: the [`ChannelAdapter`] actions on [`WeixinAdapter`].
//! The rest is login/CLI, account storage and CDN media crypto.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use axum::http::HeaderMap;
use axum::{Json, Router};
use base64::Engine as _;
use ecb::Decryptor as EcbDecryptor;
use ecb::Encryptor as EcbEncryptor;
use qrcode::QrCode;
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use crate::channels::capabilities;
use crate::channels::inbound::{process_inbound, InboundDisposition, InboundMessage, ReplyQuote};
use crate::channels::registry::{ChannelDescriptor, ChannelRuntime};
use crate::channels::startup_guard::{
    mark_channel_started, parse_epoch_ms_from_seconds_str, parse_epoch_ms_from_str,
    should_drop_pre_start_message,
};
use crate::config::Config;
use crate::runtime::AppState;
use crate::setup_def::{ChannelFieldDef, DynamicChannelDef};
use microclaw::engine::channel::ConversationKind;
use microclaw::engine::channel_adapter::{ChannelAdapter, ChannelCapabilities, OutboundContext};
use microclaw::protocol::text::split_text;

const CHANNEL_KEY: &str = "weixin";
/// Max bytes per outbound Weixin text item. The ilink `sendmessage` API
/// silently truncates anything longer, so long replies are split into
/// multiple messages at newline boundaries (see `split_text`).
const WEIXIN_TEXT_MAX_LEN: usize = 2048;
/// Pause between consecutive `sendmessage` calls of one logical message;
/// ilink may accept the first item and silently drop later ones in a burst.
const WEIXIN_CHUNK_DELAY_MS: u64 = 250;
const WEIXIN_DM_CHAT_TYPE: &str = "weixin_dm";
const DEFAULT_BASE_URL: &str = "https://ilinkai.weixin.qq.com";
const DEFAULT_CDN_BASE_URL: &str = "https://novac2c.cdn.weixin.qq.com/c2c";
const DEFAULT_WEBHOOK_PATH: &str = "/weixin/messages";
const BOT_TYPE: &str = "3";
const LONG_POLL_TIMEOUT_MS: u64 = 35_000;
const QR_POLL_TIMEOUT_MS: u64 = 35_000;
const DEFAULT_API_TIMEOUT_MS: u64 = 15_000;
const RETRY_DELAY_MS: u64 = 2_000;
const BACKOFF_DELAY_MS: u64 = 30_000;
const MAX_CONSECUTIVE_FAILURES: usize = 3;
const CONFIG_CACHE_TTL_MS: u64 = 24 * 60 * 60 * 1000;
const CONFIG_CACHE_INITIAL_RETRY_MS: u64 = 2_000;
const CONFIG_CACHE_MAX_RETRY_MS: u64 = 60 * 60 * 1000;
const SESSION_EXPIRED_ERRCODE: i64 = -14;
const MSG_TYPE_USER: i32 = 1;
const MSG_TYPE_BOT: i32 = 2;
const MSG_STATE_FINISH: i32 = 2;
const MSG_ITEM_TEXT: i32 = 1;
const TYPING_STATUS_TYPING: i32 = 1;
const TYPING_STATUS_CANCEL: i32 = 2;

pub const SETUP_DEF: DynamicChannelDef = DynamicChannelDef {
    name: CHANNEL_KEY,
    presence_keys: &["base_url", "cdn_base_url"],
    fields: &[
        ChannelFieldDef {
            yaml_key: "base_url",
            label: "Weixin API base URL",
            default: DEFAULT_BASE_URL,
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "cdn_base_url",
            label: "Weixin CDN base URL",
            default: DEFAULT_CDN_BASE_URL,
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "webhook_path",
            label: "Weixin webhook path (default /weixin/messages)",
            default: DEFAULT_WEBHOOK_PATH,
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "webhook_token",
            label: "Weixin webhook token (optional)",
            default: "",
            secret: true,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "allowed_user_ids",
            label: "Weixin allowed user ids csv (optional)",
            default: "",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "bot_username",
            label: "Weixin bot username override (optional)",
            default: "",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "model",
            label: "Weixin bot model override (optional)",
            default: "",
            secret: false,
            required: false,
        },
    ],
};

fn default_enabled() -> bool {
    true
}

fn default_base_url() -> String {
    DEFAULT_BASE_URL.to_string()
}

fn default_cdn_base_url() -> String {
    DEFAULT_CDN_BASE_URL.to_string()
}

fn default_webhook_path() -> String {
    DEFAULT_WEBHOOK_PATH.to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct WeixinAccountConfig {
    #[serde(default)]
    pub allowed_user_ids: String,
    #[serde(default)]
    pub webhook_token: String,
    #[serde(default)]
    pub bot_username: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub cdn_base_url: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WeixinChannelConfig {
    #[serde(default)]
    pub allowed_user_ids: String,
    #[serde(default = "default_webhook_path")]
    pub webhook_path: String,
    #[serde(default)]
    pub webhook_token: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default = "default_base_url")]
    pub base_url: String,
    #[serde(default = "default_cdn_base_url")]
    pub cdn_base_url: String,
    #[serde(default)]
    pub accounts: HashMap<String, WeixinAccountConfig>,
    #[serde(default)]
    pub default_account: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum FlexibleId {
    String(String),
    Integer(i64),
    Unsigned(u64),
}

impl FlexibleId {
    fn as_string(&self) -> String {
        match self {
            Self::String(value) => value.clone(),
            Self::Integer(value) => value.to_string(),
            Self::Unsigned(value) => value.to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct WeixinWebhookTextItem {
    #[serde(default)]
    text: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct WeixinWebhookVoiceItem {
    #[serde(default)]
    text: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct WeixinWebhookFileItem {
    #[serde(default)]
    file_name: String,
    #[serde(default)]
    len: String,
    #[serde(default)]
    media: Option<WeixinCdnMedia>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct WeixinCdnMedia {
    #[serde(default)]
    encrypt_query_param: String,
    #[serde(default)]
    aes_key: String,
    #[serde(default)]
    encrypt_type: i32,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct WeixinWebhookImageItem {
    #[serde(default)]
    media: Option<WeixinCdnMedia>,
    #[serde(default)]
    mid_size: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct WeixinWebhookVideoItem {
    #[serde(default)]
    media: Option<WeixinCdnMedia>,
    #[serde(default)]
    video_size: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct WeixinWebhookRefMessage {
    #[serde(default)]
    title: String,
    /// Full referenced content when the webhook payload provides it
    /// (falls back to `title` otherwise).
    #[serde(default)]
    desc: String,
    /// Display name of the quoted message's author, when provided.
    #[serde(default)]
    display_name: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct WeixinWebhookMessageItem {
    #[serde(default)]
    r#type: i32,
    #[serde(default)]
    text_item: Option<WeixinWebhookTextItem>,
    #[serde(default)]
    voice_item: Option<WeixinWebhookVoiceItem>,
    #[serde(default)]
    file_item: Option<WeixinWebhookFileItem>,
    #[serde(default)]
    image_item: Option<WeixinWebhookImageItem>,
    #[serde(default)]
    video_item: Option<WeixinWebhookVideoItem>,
    #[serde(default)]
    ref_msg: Option<WeixinWebhookRefMessage>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct WeixinWireMessage {
    #[serde(default)]
    from_user_id: String,
    #[serde(default)]
    message_id: Option<FlexibleId>,
    #[serde(default)]
    create_time_ms: Option<i64>,
    #[serde(default)]
    context_token: String,
    #[serde(default)]
    item_list: Vec<WeixinWebhookMessageItem>,
    #[serde(default)]
    message_type: Option<i32>,
    #[serde(default)]
    message_state: Option<i32>,
}

#[derive(Debug, Clone, Deserialize)]
struct WeixinWebhookPayload {
    #[serde(default)]
    account_id: String,
    #[serde(default)]
    from_user_id: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    message_id: Option<FlexibleId>,
    #[serde(default)]
    timestamp_ms: Option<i64>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    context_token: String,
    #[serde(default)]
    item_list: Vec<WeixinWebhookMessageItem>,
    #[serde(default)]
    message: Option<WeixinWireMessage>,
}

#[derive(Debug, Clone, Deserialize)]
struct QrCodeResponse {
    qrcode: String,
    qrcode_img_content: String,
}

#[derive(Debug, Clone, Deserialize)]
struct QrStatusResponse {
    status: String,
    #[serde(default)]
    bot_token: String,
    #[serde(default)]
    ilink_bot_id: String,
    #[serde(default)]
    baseurl: String,
    #[serde(default)]
    ilink_user_id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct WeixinGetUpdatesResp {
    #[serde(default)]
    ret: i64,
    #[serde(default)]
    errcode: Option<i64>,
    #[serde(default)]
    errmsg: Option<String>,
    #[serde(default)]
    msgs: Vec<WeixinWireMessage>,
    #[serde(default)]
    get_updates_buf: String,
    #[serde(default)]
    longpolling_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct WeixinGetUploadUrlResp {
    #[serde(default)]
    upload_param: String,
    #[serde(default)]
    thumb_upload_param: String,
}

#[derive(Debug, Clone, Deserialize)]
struct WeixinGetConfigResp {
    #[serde(default)]
    ret: i64,
    #[serde(default)]
    errmsg: Option<String>,
    #[serde(default)]
    typing_ticket: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoredWeixinAccount {
    #[serde(default)]
    token: String,
    #[serde(default = "default_base_url")]
    base_url: String,
    #[serde(default)]
    remote_account_id: String,
    #[serde(default)]
    user_id: String,
    #[serde(default)]
    saved_at: String,
    #[serde(default)]
    context_tokens: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct NativeWeixinAccount {
    token: String,
    base_url: String,
    cdn_base_url: String,
}

#[derive(Debug, Clone)]
struct NormalizedWeixinInbound {
    sender: String,
    text: String,
    message_id: String,
    timestamp_ms: Option<i64>,
    timestamp: Option<String>,
    context_token: String,
    items: Vec<WeixinWebhookMessageItem>,
    /// The message this one quotes, when the text came from `items`.
    reply_quote: Option<ReplyQuote>,
}

pub struct WeixinChannel;

pub static DESCRIPTOR: WeixinChannel = WeixinChannel;

impl ChannelDescriptor for WeixinChannel {
    fn declaration(&self) -> &'static capabilities::ChannelDeclaration {
        &capabilities::WEIXIN
    }

    fn build(&self, config: &Config) -> Result<Vec<ChannelRuntime>, String> {
        Ok(build_weixin_runtime_contexts(config)
            .into_iter()
            .map(|runtime| {
                let adapter = Arc::new(WeixinAdapter::from_runtime(&runtime));
                let summary = format!("Weixin adapter '{}'", runtime.channel_name);
                let model = runtime.model.clone();
                ChannelRuntime::new(
                    runtime.channel_name.clone(),
                    adapter,
                    summary,
                    move |state| async move {
                        start_weixin_bot(state, runtime).await;
                    },
                )
                .with_model(model)
            })
            .collect())
    }

    fn webhook_routes(&self, router: Router, state: Arc<AppState>) -> Router {
        register_weixin_webhook(router, state)
    }
}

#[derive(Debug, Clone)]
pub struct WeixinRuntimeContext {
    pub channel_name: String,
    pub account_id: String,
    pub local_account_key: String,
    pub allowed_user_ids: Vec<String>,
    pub webhook_token: String,
    pub bot_username: String,
    pub model: Option<String>,
    pub base_url: String,
    pub cdn_base_url: String,
    pub state_root: PathBuf,
}

static WEIXIN_CONTEXT_TOKENS: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
static WEIXIN_TYPING_TICKETS: OnceLock<Mutex<HashMap<String, TypingTicketCacheEntry>>> =
    OnceLock::new();

#[derive(Debug, Clone)]
struct TypingTicketCacheEntry {
    typing_ticket: String,
    next_fetch_at_ms: u64,
    retry_delay_ms: u64,
}

fn context_token_registry() -> &'static Mutex<HashMap<String, String>> {
    WEIXIN_CONTEXT_TOKENS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn typing_ticket_registry() -> &'static Mutex<HashMap<String, TypingTicketCacheEntry>> {
    WEIXIN_TYPING_TICKETS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn context_token_key(channel_name: &str, external_chat_id: &str) -> String {
    format!("{channel_name}:{external_chat_id}")
}

fn cache_context_token(channel_name: &str, external_chat_id: &str, context_token: &str) {
    let token = context_token.trim();
    if token.is_empty() {
        return;
    }
    if let Ok(mut guard) = context_token_registry().lock() {
        guard.insert(
            context_token_key(channel_name, external_chat_id),
            token.to_string(),
        );
    }
}

fn get_cached_context_token(channel_name: &str, external_chat_id: &str) -> Option<String> {
    context_token_registry().lock().ok().and_then(|guard| {
        guard
            .get(&context_token_key(channel_name, external_chat_id))
            .cloned()
    })
}

fn parse_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn truncate_for_log(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let normalized = text.replace('\n', "\\n");
    let mut chars = normalized.chars();
    for _ in 0..max_chars {
        let Some(ch) = chars.next() else {
            return normalized;
        };
        out.push(ch);
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
}

fn pick_default_account_id(
    configured: Option<&str>,
    accounts: &HashMap<String, WeixinAccountConfig>,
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

fn local_account_key(account_id: &str) -> String {
    let trimmed = account_id.trim();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_account_key(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "default".to_string()
    } else {
        out
    }
}

fn weixin_state_root(data_root: &Path) -> PathBuf {
    data_root.join(CHANNEL_KEY)
}

fn account_file_path(state_root: &Path, local_account_key: &str) -> PathBuf {
    state_root
        .join("accounts")
        .join(format!("{}.json", sanitize_account_key(local_account_key)))
}

fn sync_buf_file_path(state_root: &Path, local_account_key: &str) -> PathBuf {
    state_root
        .join("sync")
        .join(format!("{}.txt", sanitize_account_key(local_account_key)))
}

fn resolve_context_token_from_store(
    state_root: &Path,
    local_account_key: &str,
    channel_name: &str,
    external_chat_id: &str,
) -> Option<String> {
    if let Some(token) = get_cached_context_token(channel_name, external_chat_id) {
        return Some(token);
    }
    let account = load_account_data(state_root, local_account_key)?;
    let token = account
        .context_tokens
        .get(external_chat_id)
        .cloned()
        .filter(|token| !token.trim().is_empty())?;
    cache_context_token(channel_name, external_chat_id, &token);
    Some(token)
}

fn hydrate_context_token_cache(runtime: &WeixinRuntimeContext) {
    let Some(account) = load_account_data(&runtime.state_root, &runtime.local_account_key) else {
        return;
    };
    for (external_chat_id, token) in account.context_tokens {
        cache_context_token(&runtime.channel_name, &external_chat_id, &token);
    }
}

fn persist_context_token(
    runtime: &WeixinRuntimeContext,
    external_chat_id: &str,
    context_token: &str,
) -> Result<(), String> {
    let token = context_token.trim();
    if token.is_empty() {
        return Ok(());
    }
    cache_context_token(&runtime.channel_name, external_chat_id, token);

    let mut account = load_account_data(&runtime.state_root, &runtime.local_account_key)
        .unwrap_or_else(|| StoredWeixinAccount {
            base_url: runtime.base_url.clone(),
            ..StoredWeixinAccount::default()
        });
    account
        .context_tokens
        .insert(external_chat_id.to_string(), token.to_string());
    if account.base_url.trim().is_empty() {
        account.base_url = runtime.base_url.clone();
    }
    save_account_data(&runtime.state_root, &runtime.local_account_key, &account)
}

fn load_account_data(state_root: &Path, local_account_key: &str) -> Option<StoredWeixinAccount> {
    let path = account_file_path(state_root, local_account_key);
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_account_data(
    state_root: &Path,
    local_account_key: &str,
    account: &StoredWeixinAccount,
) -> Result<(), String> {
    let path = account_file_path(state_root, local_account_key);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create Weixin account dir: {e}"))?;
    }
    let raw = serde_json::to_string_pretty(account)
        .map_err(|e| format!("Failed to serialize Weixin account state: {e}"))?;
    std::fs::write(&path, raw).map_err(|e| format!("Failed to write Weixin account state: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn delete_account_data(state_root: &Path, local_account_key: &str) -> Result<(), String> {
    let path = account_file_path(state_root, local_account_key);
    if path.exists() {
        std::fs::remove_file(&path)
            .map_err(|e| format!("Failed to remove Weixin account state: {e}"))?;
    }
    let sync_path = sync_buf_file_path(state_root, local_account_key);
    if sync_path.exists() {
        std::fs::remove_file(&sync_path)
            .map_err(|e| format!("Failed to remove Weixin sync state: {e}"))?;
    }
    Ok(())
}

fn load_sync_buf(state_root: &Path, local_account_key: &str) -> String {
    std::fs::read_to_string(sync_buf_file_path(state_root, local_account_key)).unwrap_or_default()
}

fn save_sync_buf(
    state_root: &Path,
    local_account_key: &str,
    get_updates_buf: &str,
) -> Result<(), String> {
    let path = sync_buf_file_path(state_root, local_account_key);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create Weixin sync dir: {e}"))?;
    }
    std::fs::write(path, get_updates_buf)
        .map_err(|e| format!("Failed to write Weixin sync buf: {e}"))
}

fn stored_account_exists(state_root: &Path, local_account_key: &str) -> bool {
    load_account_data(state_root, local_account_key)
        .map(|account| !account.token.trim().is_empty())
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WeixinAttachmentKind {
    Image,
    Video,
    File,
}

#[derive(Debug, Clone)]
struct UploadedWeixinMedia {
    download_encrypted_query_param: String,
    aes_key: Vec<u8>,
    file_size: u64,
    file_size_ciphertext: u64,
}

struct GetUploadUrlRequest<'a> {
    filekey: &'a str,
    media_type: i32,
    to_user_id: &'a str,
    rawsize: u64,
    rawfilemd5: &'a str,
    filesize: u64,
    aeskey_hex: &'a str,
}

fn infer_attachment_kind(file_path: &Path) -> WeixinAttachmentKind {
    let ext = file_path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" => WeixinAttachmentKind::Image,
        "mp4" | "mov" | "webm" | "mkv" | "avi" => WeixinAttachmentKind::Video,
        _ => WeixinAttachmentKind::File,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn aes_ecb_padded_size(plaintext_size: usize) -> usize {
    ((plaintext_size + 1).div_ceil(16)) * 16
}

fn encrypt_aes_ecb(plaintext: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = EcbEncryptor::<Aes128>::new_from_slice(key)
        .map_err(|e| format!("Failed to initialize AES-128-ECB cipher: {e}"))?;
    Ok(cipher.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
}

fn decrypt_aes_ecb(ciphertext: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    match key.len() {
        16 => {
            let cipher = EcbDecryptor::<Aes128>::new_from_slice(key)
                .map_err(|e| format!("Failed to initialize AES-128-ECB decryptor: {e}"))?;
            cipher
                .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
                .map_err(|e| format!("Failed to decrypt AES-128-ECB payload: {e}"))
        }
        24 => {
            let cipher = EcbDecryptor::<Aes192>::new_from_slice(key)
                .map_err(|e| format!("Failed to initialize AES-192-ECB decryptor: {e}"))?;
            cipher
                .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
                .map_err(|e| format!("Failed to decrypt AES-192-ECB payload: {e}"))
        }
        32 => {
            let cipher = EcbDecryptor::<Aes256>::new_from_slice(key)
                .map_err(|e| format!("Failed to initialize AES-256-ECB decryptor: {e}"))?;
            cipher
                .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
                .map_err(|e| format!("Failed to decrypt AES-256-ECB payload: {e}"))
        }
        other => Err(format!("Unsupported AES key length: {other}")),
    }
}

fn sanitize_upload_file_name(name: &str, fallback: &str) -> String {
    let sanitized: String = name
        .trim()
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' => c,
            _ => '_',
        })
        .collect();
    if sanitized.is_empty() {
        fallback.to_string()
    } else {
        sanitized
    }
}

fn parse_declared_len(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok()
}

fn hex_decode(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if !trimmed.len().is_multiple_of(2) || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = Vec::with_capacity(trimmed.len() / 2);
    let mut chars = trimmed.as_bytes().chunks_exact(2);
    for chunk in &mut chars {
        let text = std::str::from_utf8(chunk).ok()?;
        bytes.push(u8::from_str_radix(text, 16).ok()?);
    }
    Some(bytes)
}

fn decode_weixin_aes_key_candidates(raw: &str) -> Vec<Vec<u8>> {
    let mut keys = Vec::new();
    let mut push_candidate = |candidate: Vec<u8>| {
        if matches!(candidate.len(), 16 | 24 | 32)
            && !keys.iter().any(|existing| existing == &candidate)
        {
            keys.push(candidate);
        }
    };

    if let Some(bytes) = hex_decode(raw) {
        push_candidate(bytes);
    }

    for decoded in [
        base64::engine::general_purpose::STANDARD.decode(raw.trim()),
        base64::engine::general_purpose::URL_SAFE.decode(raw.trim()),
    ] {
        let Ok(bytes) = decoded else {
            continue;
        };
        push_candidate(bytes.clone());
        if let Ok(text) = std::str::from_utf8(&bytes) {
            if let Some(hex_bytes) = hex_decode(text) {
                push_candidate(hex_bytes);
            }
            if let Ok(nested_b64) = base64::engine::general_purpose::STANDARD.decode(text.trim()) {
                push_candidate(nested_b64);
            }
            if let Ok(nested_b64) = base64::engine::general_purpose::URL_SAFE.decode(text.trim()) {
                push_candidate(nested_b64);
            }
        }
    }

    let raw_bytes = raw.trim().as_bytes().to_vec();
    if matches!(raw_bytes.len(), 16 | 24 | 32) {
        push_candidate(raw_bytes);
    }
    keys
}

fn normalize_file_bytes_for_extension<'a>(file_name: &str, bytes: &'a [u8]) -> Option<&'a [u8]> {
    let ext = Path::new(file_name)
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase());
    match ext.as_deref() {
        Some("pdf") => bytes
            .windows(5)
            .take(1024)
            .position(|window| window == b"%PDF-")
            .map(|offset| &bytes[offset..]),
        Some("png") => bytes
            .starts_with(&[0x89, b'P', b'N', b'G'])
            .then_some(bytes),
        Some("jpg") | Some("jpeg") => bytes.starts_with(&[0xFF, 0xD8, 0xFF]).then_some(bytes),
        Some("gif") => bytes.starts_with(b"GIF8").then_some(bytes),
        Some("webp") => {
            (bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP")).then_some(bytes)
        }
        Some("zip") | Some("docx") | Some("xlsx") | Some("pptx") => {
            bytes.starts_with(b"PK\x03\x04").then_some(bytes)
        }
        Some("mp4") | Some("mov") => {
            (bytes.len() > 12 && bytes.get(4..8) == Some(b"ftyp")).then_some(bytes)
        }
        Some("txt") | Some("md") | Some("csv") | Some("json") | Some("yaml") | Some("yml") => {
            std::str::from_utf8(bytes).ok().map(|_| bytes)
        }
        _ => Some(bytes),
    }
}

fn build_cdn_upload_url(cdn_base_url: &str, upload_param: &str, filekey: &str) -> String {
    format!(
        "{}/upload?encrypted_query_param={}&filekey={}",
        ensure_trailing_slash(cdn_base_url).trim_end_matches('/'),
        urlencoding::encode(upload_param),
        urlencoding::encode(filekey)
    )
}

fn build_cdn_download_url(cdn_base_url: &str, encrypted_query_param: &str) -> String {
    format!(
        "{}/download?encrypted_query_param={}",
        ensure_trailing_slash(cdn_base_url).trim_end_matches('/'),
        urlencoding::encode(encrypted_query_param)
    )
}

fn typing_ticket_cache_key(channel_name: &str, external_chat_id: &str) -> String {
    format!("{channel_name}:{external_chat_id}")
}

/// What to do about a chat's typing ticket right now.
#[derive(Debug, PartialEq, Eq)]
enum TypingTicketLookup {
    /// A ticket is cached and still fresh.
    Cached(String),
    /// The last `getconfig` gave no ticket; do not ask again yet.
    Backoff,
    /// Nothing usable is cached: call `getconfig`.
    Fetch,
}

/// The typing indicator is refreshed every few seconds while a turn runs, so
/// both a cached ticket and a recent miss must be answered from memory.
fn lookup_typing_ticket(entry: Option<&TypingTicketCacheEntry>, now_ms: u64) -> TypingTicketLookup {
    match entry {
        Some(entry) if now_ms < entry.next_fetch_at_ms => {
            let ticket = entry.typing_ticket.trim();
            if ticket.is_empty() {
                TypingTicketLookup::Backoff
            } else {
                TypingTicketLookup::Cached(ticket.to_string())
            }
        }
        _ => TypingTicketLookup::Fetch,
    }
}

/// Record a `getconfig` call that produced no ticket: wait `retry_delay_ms`
/// before the next call and double the delay (capped).
fn record_typing_ticket_miss(
    entries: &mut HashMap<String, TypingTicketCacheEntry>,
    cache_key: String,
    now_ms: u64,
) {
    let entry = entries.entry(cache_key).or_insert(TypingTicketCacheEntry {
        typing_ticket: String::new(),
        next_fetch_at_ms: 0,
        retry_delay_ms: CONFIG_CACHE_INITIAL_RETRY_MS,
    });
    entry.next_fetch_at_ms = now_ms + entry.retry_delay_ms;
    entry.retry_delay_ms = entry
        .retry_delay_ms
        .saturating_mul(2)
        .min(CONFIG_CACHE_MAX_RETRY_MS);
}

/// The ticket a typing indicator was last sent with, without any network
/// call (used to cancel the indicator).
fn peek_typing_ticket(channel_name: &str, external_chat_id: &str) -> Option<String> {
    let cache_key = typing_ticket_cache_key(channel_name, external_chat_id);
    typing_ticket_registry().lock().ok().and_then(|guard| {
        guard
            .get(&cache_key)
            .map(|entry| entry.typing_ticket.trim().to_string())
            .filter(|ticket| !ticket.is_empty())
    })
}

async fn get_cached_typing_ticket(
    client: &reqwest::Client,
    channel_name: &str,
    account: &NativeWeixinAccount,
    external_chat_id: &str,
    context_token: Option<&str>,
) -> Option<String> {
    let cache_key = typing_ticket_cache_key(channel_name, external_chat_id);
    let now_ms = now_epoch_ms();

    let lookup = typing_ticket_registry()
        .lock()
        .map(|guard| lookup_typing_ticket(guard.get(&cache_key), now_ms))
        .unwrap_or(TypingTicketLookup::Fetch);
    match lookup {
        TypingTicketLookup::Cached(ticket) => return Some(ticket),
        TypingTicketLookup::Backoff => return None,
        TypingTicketLookup::Fetch => {}
    }

    match get_config(client, account, external_chat_id, context_token).await {
        Ok(response) if response.ret == 0 => {
            let typing_ticket = response.typing_ticket.trim().to_string();
            if let Ok(mut guard) = typing_ticket_registry().lock() {
                if typing_ticket.is_empty() {
                    // The account has no typing ticket for this chat.
                    guard.remove(&cache_key);
                    record_typing_ticket_miss(&mut guard, cache_key, now_ms);
                } else {
                    guard.insert(
                        cache_key,
                        TypingTicketCacheEntry {
                            typing_ticket: typing_ticket.clone(),
                            next_fetch_at_ms: now_ms + CONFIG_CACHE_TTL_MS,
                            retry_delay_ms: CONFIG_CACHE_INITIAL_RETRY_MS,
                        },
                    );
                }
            }
            if typing_ticket.is_empty() {
                None
            } else {
                Some(typing_ticket)
            }
        }
        Ok(response) => {
            if let Ok(mut guard) = typing_ticket_registry().lock() {
                record_typing_ticket_miss(&mut guard, cache_key, now_ms);
            }
            warn!(
                "Weixin getconfig returned ret={} for '{}': {}",
                response.ret,
                channel_name,
                response.errmsg.unwrap_or_default()
            );
            None
        }
        Err(err) => {
            if let Ok(mut guard) = typing_ticket_registry().lock() {
                record_typing_ticket_miss(&mut guard, cache_key, now_ms);
            }
            warn!(
                "Weixin getconfig failed for '{}'/{}: {}",
                channel_name, external_chat_id, err
            );
            None
        }
    }
}

fn ensure_trailing_slash(base_url: &str) -> String {
    if base_url.ends_with('/') {
        base_url.to_string()
    } else {
        format!("{base_url}/")
    }
}

fn build_post_headers(token: Option<&str>, body: Option<&str>) -> Vec<(String, String)> {
    let uuid = uuid::Uuid::new_v4();
    let bytes = uuid.as_bytes();
    let wechat_uin = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let mut headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        (
            "AuthorizationType".to_string(),
            "ilink_bot_token".to_string(),
        ),
        (
            "X-WECHAT-UIN".to_string(),
            base64::engine::general_purpose::STANDARD.encode(wechat_uin.to_string()),
        ),
    ];
    if let Some(body) = body {
        headers.push(("Content-Length".to_string(), body.len().to_string()));
    }
    if let Some(token) = token.map(str::trim).filter(|token| !token.is_empty()) {
        headers.push(("Authorization".to_string(), format!("Bearer {token}")));
    }
    headers
}

async fn api_post(
    client: &reqwest::Client,
    base_url: &str,
    endpoint: &str,
    body: String,
    token: Option<&str>,
    timeout_ms: u64,
) -> Result<String, String> {
    let url = format!("{}{}", ensure_trailing_slash(base_url), endpoint);
    let mut request = client.post(url).timeout(Duration::from_millis(timeout_ms));
    for (key, value) in build_post_headers(token, Some(&body)) {
        request = request.header(&key, value);
    }
    let response = request
        .body(body)
        .send()
        .await
        .map_err(|e| format!("Weixin request failed: {e}"))?;
    let status = response.status();
    let text = response
        .text()
        .await
        .map_err(|e| format!("Failed reading Weixin response: {e}"))?;
    if !status.is_success() {
        return Err(format!("Weixin HTTP {}: {}", status.as_u16(), text));
    }
    Ok(text)
}

async fn api_get(
    client: &reqwest::Client,
    url: &str,
    headers: &[(&str, &str)],
    timeout_ms: u64,
) -> Result<String, String> {
    let mut request = client.get(url).timeout(Duration::from_millis(timeout_ms));
    for (key, value) in headers {
        request = request.header(*key, *value);
    }
    let response = request
        .send()
        .await
        .map_err(|e| format!("Weixin GET request failed: {e}"))?;
    let status = response.status();
    let text = response
        .text()
        .await
        .map_err(|e| format!("Failed reading Weixin GET response: {e}"))?;
    if !status.is_success() {
        return Err(format!("Weixin HTTP {}: {}", status.as_u16(), text));
    }
    Ok(text)
}

async fn upload_cdn_ciphertext(
    client: &reqwest::Client,
    cdn_base_url: &str,
    upload_param: &str,
    filekey: &str,
    plaintext: &[u8],
    aes_key: &[u8],
) -> Result<String, String> {
    let ciphertext = encrypt_aes_ecb(plaintext, aes_key)?;
    let cdn_url = build_cdn_upload_url(cdn_base_url, upload_param, filekey);
    let mut last_error = String::new();

    for attempt in 1..=3 {
        let response = client
            .post(&cdn_url)
            .timeout(Duration::from_millis(DEFAULT_API_TIMEOUT_MS))
            .header("Content-Type", "application/octet-stream")
            .body(ciphertext.clone())
            .send()
            .await;

        match response {
            Ok(response) => {
                let status = response.status();
                let headers = response.headers().clone();
                let body = response.text().await.unwrap_or_default();
                if status.is_success() {
                    if let Some(value) = headers
                        .get("x-encrypted-param")
                        .and_then(|value| value.to_str().ok())
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                    {
                        return Ok(value.to_string());
                    }
                    return Err("CDN upload response missing x-encrypted-param header".to_string());
                }

                let error_message = headers
                    .get("x-error-message")
                    .and_then(|value| value.to_str().ok())
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .unwrap_or(body.trim());
                last_error = format!(
                    "CDN upload failed with HTTP {}: {}",
                    status.as_u16(),
                    error_message
                );
                if status.is_client_error() {
                    return Err(last_error);
                }
            }
            Err(err) => {
                last_error = format!("CDN upload request failed: {err}");
            }
        }

        if attempt < 3 {
            tokio::time::sleep(Duration::from_millis(RETRY_DELAY_MS)).await;
        }
    }

    Err(last_error)
}

async fn download_cdn_media(
    client: &reqwest::Client,
    cdn_base_url: &str,
    file_name: &str,
    media: &WeixinCdnMedia,
) -> Result<Vec<u8>, String> {
    let encrypted_query_param = media.encrypt_query_param.trim();
    if encrypted_query_param.is_empty() {
        return Err("Weixin media is missing encrypt_query_param".to_string());
    }
    let url = build_cdn_download_url(cdn_base_url, encrypted_query_param);
    let response = client
        .get(&url)
        .timeout(Duration::from_millis(DEFAULT_API_TIMEOUT_MS))
        .send()
        .await
        .map_err(|e| format!("Weixin CDN download request failed: {e}"))?;
    let status = response.status();
    let payload = response
        .bytes()
        .await
        .map_err(|e| format!("Failed reading Weixin CDN response bytes: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "Weixin CDN download HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&payload)
        ));
    }
    if media.aes_key.trim().is_empty() {
        if let Some(normalized) = normalize_file_bytes_for_extension(file_name, &payload) {
            return Ok(normalized.to_vec());
        }
        return Err(format!(
            "Weixin CDN payload does not match expected file signature for '{}'",
            file_name
        ));
    }
    let key_candidates = decode_weixin_aes_key_candidates(&media.aes_key);
    if key_candidates.is_empty() {
        return Err("Failed to decode Weixin media aes_key as hex or base64".to_string());
    }
    let key_lengths = key_candidates
        .iter()
        .map(|key| key.len().to_string())
        .collect::<Vec<_>>()
        .join(",");
    info!(
        "Weixin: CDN download candidate keys file={} encrypt_type={} raw_aes_key_len={} candidate_key_lens={} payload_bytes={}",
        file_name,
        media.encrypt_type,
        media.aes_key.trim().len(),
        key_lengths,
        payload.len()
    );

    if let Some(normalized) = normalize_file_bytes_for_extension(file_name, &payload) {
        return Ok(normalized.to_vec());
    }

    let mut first_successful_decrypt: Option<Vec<u8>> = None;
    for key in key_candidates {
        if let Ok(decrypted) = decrypt_aes_ecb(&payload, &key) {
            if let Some(normalized) = normalize_file_bytes_for_extension(file_name, &decrypted) {
                return Ok(normalized.to_vec());
            }
            if first_successful_decrypt.is_none() {
                first_successful_decrypt = Some(decrypted);
            }
        }
    }

    if Path::new(file_name)
        .extension()
        .and_then(|value| value.to_str())
        .is_some()
    {
        return Err(format!(
            "Weixin CDN payload could not be validated for '{}'",
            file_name
        ));
    }

    first_successful_decrypt
        .ok_or_else(|| "Failed to decrypt Weixin CDN payload with provided aes_key".to_string())
}

async fn fetch_qrcode(client: &reqwest::Client, base_url: &str) -> Result<QrCodeResponse, String> {
    let url = format!(
        "{}ilink/bot/get_bot_qrcode?bot_type={}",
        ensure_trailing_slash(base_url),
        BOT_TYPE
    );
    let raw = api_get(client, &url, &[], DEFAULT_API_TIMEOUT_MS).await?;
    serde_json::from_str(&raw).map_err(|e| format!("Failed to parse QR response: {e}"))
}

async fn poll_qr_status(
    client: &reqwest::Client,
    base_url: &str,
    qrcode: &str,
) -> Result<QrStatusResponse, String> {
    let url = format!(
        "{}ilink/bot/get_qrcode_status?qrcode={}",
        ensure_trailing_slash(base_url),
        urlencoding::encode(qrcode)
    );
    api_get(
        client,
        &url,
        &[("iLink-App-ClientVersion", "1")],
        QR_POLL_TIMEOUT_MS,
    )
    .await
    .and_then(|raw| {
        serde_json::from_str(&raw).map_err(|e| format!("Failed to parse QR status response: {e}"))
    })
}

fn base_info() -> serde_json::Value {
    serde_json::json!({ "channel_version": env!("CARGO_PKG_VERSION") })
}

fn build_get_updates_body(get_updates_buf: &str) -> serde_json::Value {
    serde_json::json!({
        "get_updates_buf": get_updates_buf,
        "base_info": base_info(),
    })
}

fn build_get_upload_url_body(request: &GetUploadUrlRequest<'_>) -> serde_json::Value {
    serde_json::json!({
        "filekey": request.filekey,
        "media_type": request.media_type,
        "to_user_id": request.to_user_id,
        "rawsize": request.rawsize,
        "rawfilemd5": request.rawfilemd5,
        "filesize": request.filesize,
        "no_need_thumb": true,
        "aeskey": request.aeskey_hex,
        "base_info": base_info(),
    })
}

fn build_get_config_body(ilink_user_id: &str, context_token: Option<&str>) -> serde_json::Value {
    serde_json::json!({
        "ilink_user_id": ilink_user_id,
        "context_token": context_token.filter(|value| !value.trim().is_empty()),
        "base_info": base_info(),
    })
}

fn build_send_typing_body(
    ilink_user_id: &str,
    typing_ticket: &str,
    status: i32,
) -> serde_json::Value {
    serde_json::json!({
        "ilink_user_id": ilink_user_id,
        "typing_ticket": typing_ticket,
        "status": status,
        "base_info": base_info(),
    })
}

/// A finished bot message carrying exactly one item. `client_id` is the
/// message's idempotency key on the platform side.
fn build_item_message_body(
    to_user_id: &str,
    item: serde_json::Value,
    context_token: &str,
    client_id: &str,
) -> serde_json::Value {
    serde_json::json!({
        "msg": {
            "from_user_id": "",
            "to_user_id": to_user_id,
            "client_id": client_id,
            "message_type": MSG_TYPE_BOT,
            "message_state": MSG_STATE_FINISH,
            "item_list": [item],
            "context_token": context_token,
        },
        "base_info": base_info(),
    })
}

fn build_text_message_body(
    to_user_id: &str,
    text: &str,
    context_token: &str,
    client_id: &str,
) -> serde_json::Value {
    build_item_message_body(
        to_user_id,
        serde_json::json!({
            "type": MSG_ITEM_TEXT,
            "text_item": { "text": text, "content_type": "markdown" }
        }),
        context_token,
        client_id,
    )
}

async fn get_updates(
    client: &reqwest::Client,
    account: &NativeWeixinAccount,
    get_updates_buf: &str,
    timeout_ms: u64,
) -> Result<WeixinGetUpdatesResp, String> {
    let raw = api_post(
        client,
        &account.base_url,
        "ilink/bot/getupdates",
        build_get_updates_body(get_updates_buf).to_string(),
        Some(&account.token),
        timeout_ms,
    )
    .await?;
    serde_json::from_str(&raw).map_err(|e| format!("Failed to parse getupdates response: {e}"))
}

async fn get_upload_url(
    client: &reqwest::Client,
    account: &NativeWeixinAccount,
    request: GetUploadUrlRequest<'_>,
) -> Result<WeixinGetUploadUrlResp, String> {
    let raw = api_post(
        client,
        &account.base_url,
        "ilink/bot/getuploadurl",
        build_get_upload_url_body(&request).to_string(),
        Some(&account.token),
        DEFAULT_API_TIMEOUT_MS,
    )
    .await?;
    serde_json::from_str(&raw).map_err(|e| format!("Failed to parse getuploadurl response: {e}"))
}

async fn get_config(
    client: &reqwest::Client,
    account: &NativeWeixinAccount,
    ilink_user_id: &str,
    context_token: Option<&str>,
) -> Result<WeixinGetConfigResp, String> {
    let raw = api_post(
        client,
        &account.base_url,
        "ilink/bot/getconfig",
        build_get_config_body(ilink_user_id, context_token).to_string(),
        Some(&account.token),
        DEFAULT_API_TIMEOUT_MS,
    )
    .await?;
    serde_json::from_str(&raw).map_err(|e| format!("Failed to parse getconfig response: {e}"))
}

async fn send_typing_native(
    client: &reqwest::Client,
    account: &NativeWeixinAccount,
    ilink_user_id: &str,
    typing_ticket: &str,
    status: i32,
) -> Result<(), String> {
    let _ = api_post(
        client,
        &account.base_url,
        "ilink/bot/sendtyping",
        build_send_typing_body(ilink_user_id, typing_ticket, status).to_string(),
        Some(&account.token),
        DEFAULT_API_TIMEOUT_MS,
    )
    .await?;
    Ok(())
}

fn generate_client_id() -> String {
    format!("microclaw-weixin:{}", uuid::Uuid::new_v4())
}

async fn send_text_message_native(
    client: &reqwest::Client,
    account: &NativeWeixinAccount,
    to_user_id: &str,
    text: &str,
    context_token: &str,
) -> Result<String, String> {
    let client_id = generate_client_id();
    send_text_message_native_with_client_id(
        client,
        account,
        to_user_id,
        text,
        context_token,
        &client_id,
    )
    .await?;
    Ok(client_id)
}

async fn send_text_message_native_with_client_id(
    client: &reqwest::Client,
    account: &NativeWeixinAccount,
    to_user_id: &str,
    text: &str,
    context_token: &str,
    client_id: &str,
) -> Result<(), String> {
    let _ = api_post(
        client,
        &account.base_url,
        "ilink/bot/sendmessage",
        build_text_message_body(to_user_id, text, context_token, client_id).to_string(),
        Some(&account.token),
        DEFAULT_API_TIMEOUT_MS,
    )
    .await?;
    Ok(())
}

async fn send_single_item_message_native(
    client: &reqwest::Client,
    account: &NativeWeixinAccount,
    to_user_id: &str,
    item: WeixinWebhookMessageItem,
    context_token: &str,
) -> Result<String, String> {
    let client_id = generate_client_id();
    let body = build_item_message_body(
        to_user_id,
        serde_json::json!(item),
        context_token,
        &client_id,
    );
    let _ = api_post(
        client,
        &account.base_url,
        "ilink/bot/sendmessage",
        body.to_string(),
        Some(&account.token),
        DEFAULT_API_TIMEOUT_MS,
    )
    .await?;
    Ok(client_id)
}

async fn upload_media_native(
    client: &reqwest::Client,
    account: &NativeWeixinAccount,
    to_user_id: &str,
    file_path: &Path,
    kind: WeixinAttachmentKind,
) -> Result<UploadedWeixinMedia, String> {
    let plaintext = fs::read(file_path)
        .map_err(|e| format!("Failed to read attachment '{}': {e}", file_path.display()))?;
    let rawsize = plaintext.len() as u64;
    let rawfilemd5 = format!("{:x}", md5::compute(&plaintext));
    let file_size_ciphertext = aes_ecb_padded_size(plaintext.len()) as u64;
    let filekey_uuid = uuid::Uuid::new_v4();
    let filekey = hex_encode(filekey_uuid.as_bytes());
    let aes_key = *uuid::Uuid::new_v4().as_bytes();
    let aeskey_hex = hex_encode(&aes_key);
    let media_type = match kind {
        WeixinAttachmentKind::Image => 1,
        WeixinAttachmentKind::Video => 2,
        WeixinAttachmentKind::File => 3,
    };

    let upload_url = get_upload_url(
        client,
        account,
        GetUploadUrlRequest {
            filekey: &filekey,
            media_type,
            to_user_id,
            rawsize,
            rawfilemd5: &rawfilemd5,
            filesize: file_size_ciphertext,
            aeskey_hex: &aeskey_hex,
        },
    )
    .await?;
    if upload_url.upload_param.trim().is_empty() {
        return Err("Weixin getuploadurl returned empty upload_param".to_string());
    }
    let _ = upload_url.thumb_upload_param;

    let download_encrypted_query_param = upload_cdn_ciphertext(
        client,
        &account.cdn_base_url,
        &upload_url.upload_param,
        &filekey,
        &plaintext,
        &aes_key,
    )
    .await?;

    Ok(UploadedWeixinMedia {
        download_encrypted_query_param,
        aes_key: aes_key.to_vec(),
        file_size: rawsize,
        file_size_ciphertext,
    })
}

async fn send_attachment_native(
    client: &reqwest::Client,
    account: &NativeWeixinAccount,
    to_user_id: &str,
    file_path: &Path,
    caption: Option<&str>,
    context_token: &str,
) -> Result<String, String> {
    let kind = infer_attachment_kind(file_path);
    let uploaded = upload_media_native(client, account, to_user_id, file_path, kind).await?;
    let media = WeixinCdnMedia {
        encrypt_query_param: uploaded.download_encrypted_query_param,
        aes_key: base64::engine::general_purpose::STANDARD.encode(uploaded.aes_key),
        encrypt_type: 1,
    };

    if let Some(text) = caption.map(str::trim).filter(|value| !value.is_empty()) {
        let _ = send_text_message_native(client, account, to_user_id, text, context_token).await?;
    }

    let item = match kind {
        WeixinAttachmentKind::Image => WeixinWebhookMessageItem {
            r#type: 2,
            image_item: Some(WeixinWebhookImageItem {
                media: Some(media),
                mid_size: Some(uploaded.file_size_ciphertext),
            }),
            ..Default::default()
        },
        WeixinAttachmentKind::Video => WeixinWebhookMessageItem {
            r#type: 5,
            video_item: Some(WeixinWebhookVideoItem {
                media: Some(media),
                video_size: Some(uploaded.file_size_ciphertext),
            }),
            ..Default::default()
        },
        WeixinAttachmentKind::File => WeixinWebhookMessageItem {
            r#type: 4,
            file_item: Some(WeixinWebhookFileItem {
                file_name: file_path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .unwrap_or("attachment")
                    .to_string(),
                len: uploaded.file_size.to_string(),
                media: Some(media),
            }),
            ..Default::default()
        },
    };

    send_single_item_message_native(client, account, to_user_id, item, context_token).await
}

fn summarize_weixin_item(item: &WeixinWebhookMessageItem) -> Option<String> {
    match item.r#type {
        1 => item
            .text_item
            .as_ref()
            .map(|text| text.text.trim().to_string())
            .filter(|text| !text.is_empty()),
        2 => Some("[image]".to_string()),
        3 => item
            .voice_item
            .as_ref()
            .map(|voice| voice.text.trim().to_string())
            .filter(|text| !text.is_empty())
            .or_else(|| Some("[voice]".to_string())),
        4 => item
            .file_item
            .as_ref()
            .map(|file| file.file_name.trim().to_string())
            .filter(|name| !name.is_empty())
            .map(|name| format!("[file: {name}]"))
            .or_else(|| Some("[file]".to_string())),
        5 => Some("[video]".to_string()),
        _ => None,
    }
}

fn summarize_weixin_items(items: &[WeixinWebhookMessageItem]) -> String {
    items
        .iter()
        .filter_map(summarize_weixin_item)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The message an inbound reply quotes: the `ref_msg` of the first non-empty
/// text item that has one. The inbound pipeline turns it into the
/// `[quoted from …]` prefix.
fn weixin_reply_quote(items: &[WeixinWebhookMessageItem]) -> Option<ReplyQuote> {
    items.iter().find_map(|item| {
        if item.r#type != MSG_ITEM_TEXT {
            return None;
        }
        item.text_item
            .as_ref()
            .filter(|text| !text.text.trim().is_empty())?;
        let reference = item.ref_msg.as_ref()?;
        // Prefer the full referenced content over its title.
        let excerpt = if reference.desc.trim().is_empty() {
            reference.title.trim()
        } else {
            reference.desc.trim()
        };
        if excerpt.is_empty() {
            return None;
        }
        let author = Some(reference.display_name.trim())
            .filter(|name| !name.is_empty())
            .map(ToOwned::to_owned);
        Some(ReplyQuote {
            author,
            text: excerpt.to_string(),
        })
    })
}

trait EmptyStringFallback {
    fn if_empty_then<F>(self, fallback: F) -> Option<String>
    where
        F: FnOnce() -> Option<String>;
}

impl EmptyStringFallback for String {
    fn if_empty_then<F>(self, fallback: F) -> Option<String>
    where
        F: FnOnce() -> Option<String>,
    {
        if self.trim().is_empty() {
            fallback()
        } else {
            Some(self)
        }
    }
}

fn normalize_weixin_inbound(payload: &WeixinWebhookPayload) -> Option<NormalizedWeixinInbound> {
    let nested = payload.message.as_ref();
    let items = if !payload.item_list.is_empty() {
        payload.item_list.clone()
    } else {
        nested
            .map(|message| message.item_list.clone())
            .unwrap_or_default()
    };
    let sender = payload
        .from_user_id
        .trim()
        .to_string()
        .if_empty_then(|| Some(nested?.from_user_id.trim().to_string()))?;
    // A bridge that sends `text` has already flattened the message; the
    // items (and their quote) describe it only when `text` is absent.
    let (text, reply_quote) = {
        let direct = payload.text.trim();
        if !direct.is_empty() {
            (direct.to_string(), None)
        } else if !items.is_empty() {
            (summarize_weixin_items(&items), weixin_reply_quote(&items))
        } else {
            (String::new(), None)
        }
    };
    if text.trim().is_empty() {
        return None;
    }
    let message_id = payload
        .message_id
        .as_ref()
        .map(FlexibleId::as_string)
        .or_else(|| {
            nested.and_then(|message| message.message_id.as_ref().map(FlexibleId::as_string))
        })
        .unwrap_or_default();
    let timestamp_ms = payload
        .timestamp_ms
        .or_else(|| nested.and_then(|message| message.create_time_ms));
    let context_token = if !payload.context_token.trim().is_empty() {
        payload.context_token.trim().to_string()
    } else {
        nested
            .map(|message| message.context_token.trim().to_string())
            .filter(|token| !token.is_empty())
            .unwrap_or_default()
    };
    Some(NormalizedWeixinInbound {
        sender,
        text,
        message_id,
        timestamp_ms,
        timestamp: payload.timestamp.clone(),
        context_token,
        items,
        reply_quote,
    })
}

fn normalize_polled_message(message: &WeixinWireMessage) -> Option<NormalizedWeixinInbound> {
    if message.message_type != Some(MSG_TYPE_USER) {
        return None;
    }
    let sender = message.from_user_id.trim();
    if sender.is_empty() {
        return None;
    }
    let text = summarize_weixin_items(&message.item_list);
    if text.trim().is_empty() {
        return None;
    }
    Some(NormalizedWeixinInbound {
        sender: sender.to_string(),
        text,
        message_id: message
            .message_id
            .as_ref()
            .map(FlexibleId::as_string)
            .unwrap_or_default(),
        timestamp_ms: message.create_time_ms,
        timestamp: None,
        context_token: message.context_token.trim().to_string(),
        items: message.item_list.clone(),
        reply_quote: weixin_reply_quote(&message.item_list),
    })
}

fn provided_weixin_webhook_token(headers: &HeaderMap) -> String {
    if let Some(token) = headers
        .get("x-weixin-webhook-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return token.to_string();
    }
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

fn state_root_for_runtime_config(config: &Config) -> PathBuf {
    weixin_state_root(Path::new(&config.runtime_data_dir()))
}

pub fn build_weixin_runtime_contexts(config: &crate::config::Config) -> Vec<WeixinRuntimeContext> {
    let state_root = state_root_for_runtime_config(config);
    let Some(wx_cfg) = config.channel_config::<WeixinChannelConfig>(CHANNEL_KEY) else {
        return Vec::new();
    };

    let mut runtimes = Vec::new();
    let default_account =
        pick_default_account_id(wx_cfg.default_account.as_deref(), &wx_cfg.accounts);
    let mut account_ids: Vec<String> = wx_cfg.accounts.keys().cloned().collect();
    account_ids.sort();
    for account_id in account_ids {
        let Some(account_cfg) = wx_cfg.accounts.get(&account_id) else {
            continue;
        };
        if !account_cfg.enabled {
            continue;
        }
        let is_default = default_account
            .as_deref()
            .map(|v| v == account_id.as_str())
            .unwrap_or(false);
        let channel_name = if is_default {
            CHANNEL_KEY.to_string()
        } else {
            format!("{CHANNEL_KEY}.{account_id}")
        };
        let webhook_token = if account_cfg.webhook_token.trim().is_empty() {
            wx_cfg.webhook_token.trim().to_string()
        } else {
            account_cfg.webhook_token.trim().to_string()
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
        let base_url = if account_cfg.base_url.trim().is_empty() {
            wx_cfg.base_url.trim().to_string()
        } else {
            account_cfg.base_url.trim().to_string()
        };
        let cdn_base_url = if account_cfg.cdn_base_url.trim().is_empty() {
            wx_cfg.cdn_base_url.trim().to_string()
        } else {
            account_cfg.cdn_base_url.trim().to_string()
        };
        runtimes.push(WeixinRuntimeContext {
            channel_name,
            account_id: account_id.clone(),
            local_account_key: local_account_key(&account_id),
            allowed_user_ids: parse_csv(&account_cfg.allowed_user_ids),
            webhook_token,
            bot_username,
            model,
            base_url: if base_url.is_empty() {
                DEFAULT_BASE_URL.to_string()
            } else {
                base_url
            },
            cdn_base_url: if cdn_base_url.is_empty() {
                DEFAULT_CDN_BASE_URL.to_string()
            } else {
                cdn_base_url
            },
            state_root: state_root.clone(),
        });
    }

    if runtimes.is_empty() {
        runtimes.push(WeixinRuntimeContext {
            channel_name: CHANNEL_KEY.to_string(),
            account_id: String::new(),
            local_account_key: local_account_key(""),
            allowed_user_ids: parse_csv(&wx_cfg.allowed_user_ids),
            webhook_token: wx_cfg.webhook_token.trim().to_string(),
            bot_username: config.bot_username_for_channel(CHANNEL_KEY),
            model: wx_cfg
                .model
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned),
            base_url: if wx_cfg.base_url.trim().is_empty() {
                DEFAULT_BASE_URL.to_string()
            } else {
                wx_cfg.base_url.trim().to_string()
            },
            cdn_base_url: if wx_cfg.cdn_base_url.trim().is_empty() {
                DEFAULT_CDN_BASE_URL.to_string()
            } else {
                wx_cfg.cdn_base_url.trim().to_string()
            },
            state_root,
        });
    }

    runtimes
}

fn select_runtime_context(
    runtimes: &[WeixinRuntimeContext],
    account_id: &str,
) -> Option<WeixinRuntimeContext> {
    let requested = account_id.trim();
    if !requested.is_empty() {
        if let Some(runtime) = runtimes
            .iter()
            .find(|runtime| runtime.account_id == requested || runtime.channel_name == requested)
        {
            return Some(runtime.clone());
        }
        if let Some(runtime) = runtimes
            .iter()
            .find(|runtime| runtime.channel_name == format!("{CHANNEL_KEY}.{requested}"))
        {
            return Some(runtime.clone());
        }
        return None;
    }
    runtimes
        .iter()
        .find(|runtime| runtime.channel_name == CHANNEL_KEY)
        .cloned()
        .or_else(|| runtimes.first().cloned())
}

fn build_default_runtime_context(
    config: &Config,
    account_id: Option<&str>,
) -> WeixinRuntimeContext {
    let configured_account = account_id.unwrap_or("").trim();
    let is_default = configured_account.is_empty();
    let channel_name = if is_default {
        CHANNEL_KEY.to_string()
    } else {
        format!("{CHANNEL_KEY}.{configured_account}")
    };
    let account_id = configured_account.to_string();
    WeixinRuntimeContext {
        channel_name,
        local_account_key: local_account_key(&account_id),
        account_id,
        allowed_user_ids: Vec::new(),
        webhook_token: String::new(),
        bot_username: config.bot_username_for_channel(CHANNEL_KEY),
        model: None,
        base_url: DEFAULT_BASE_URL.to_string(),
        cdn_base_url: DEFAULT_CDN_BASE_URL.to_string(),
        state_root: weixin_state_root(Path::new(&config.runtime_data_dir())),
    }
}

fn resolve_weixin_runtime_for_cli(
    config: &Config,
    account_id: Option<&str>,
    base_url_override: Option<&str>,
) -> Result<WeixinRuntimeContext, String> {
    let mut runtime = if let Some(runtime) = select_runtime_context(
        &build_weixin_runtime_contexts(config),
        account_id.unwrap_or(""),
    ) {
        runtime
    } else {
        build_default_runtime_context(config, account_id)
    };
    if let Some(base_url) = base_url_override
        .map(str::trim)
        .filter(|base_url| !base_url.is_empty())
    {
        runtime.base_url = base_url.to_string();
    }
    Ok(runtime)
}

pub struct WeixinAdapter {
    name: String,
    local_account_key: String,
    base_url: String,
    cdn_base_url: String,
    state_root: PathBuf,
    http_client: reqwest::Client,
    /// Chats whose typing indicator is shown and not yet cancelled.
    typing_active: Mutex<HashSet<String>>,
}

/// The `client_id` of part `index` (0-based) of a chunk that had to be split
/// into `total` native messages. A chunk that fits keeps its key unchanged.
fn chunk_client_id(idempotency_key: &str, index: usize, total: usize) -> String {
    if total <= 1 {
        idempotency_key.to_string()
    } else {
        format!("{idempotency_key}:{}", index + 1)
    }
}

impl WeixinAdapter {
    pub fn from_runtime(runtime: &WeixinRuntimeContext) -> Self {
        Self {
            name: runtime.channel_name.clone(),
            local_account_key: runtime.local_account_key.clone(),
            base_url: runtime.base_url.clone(),
            cdn_base_url: runtime.cdn_base_url.clone(),
            state_root: runtime.state_root.clone(),
            http_client: reqwest::Client::new(),
            typing_active: Mutex::new(HashSet::new()),
        }
    }

    fn resolve_context_token(&self, external_chat_id: &str) -> Option<String> {
        resolve_context_token_from_store(
            &self.state_root,
            &self.local_account_key,
            &self.name,
            external_chat_id,
        )
    }

    /// Every outbound message must carry the context token of the chat's
    /// latest inbound message.
    fn require_context_token(&self, external_chat_id: &str) -> Result<String, String> {
        self.resolve_context_token(external_chat_id).ok_or_else(|| {
            format!(
                "weixin requires a cached context_token for target '{}'; wait for an inbound message before replying",
                external_chat_id
            )
        })
    }

    fn load_native_account(&self) -> Result<NativeWeixinAccount, String> {
        let stored =
            load_account_data(&self.state_root, &self.local_account_key).ok_or_else(|| {
                format!(
                    "No Weixin credentials found for '{}'. Run `microclaw weixin login{}` first. Expected path: {}",
                    self.name,
                    if self.local_account_key == "default" {
                        "".to_string()
                    } else {
                        format!(" --account {}", self.local_account_key)
                    },
                    account_file_path(&self.state_root, &self.local_account_key).display()
                )
            })?;
        let token = stored.token.trim();
        if token.is_empty() {
            return Err(format!(
                "Stored Weixin credentials for '{}' are incomplete at {}. Run login again.",
                self.name,
                account_file_path(&self.state_root, &self.local_account_key).display()
            ));
        }
        let base_url = if stored.base_url.trim().is_empty() {
            self.base_url.clone()
        } else {
            stored.base_url.trim().to_string()
        };
        Ok(NativeWeixinAccount {
            token: token.to_string(),
            base_url,
            cdn_base_url: self.cdn_base_url.clone(),
        })
    }

    /// Send one text item, retrying with the same `client_id` so a retry of
    /// a request the platform did receive is not delivered twice.
    async fn send_text_item_with_retry(
        &self,
        account: &NativeWeixinAccount,
        external_chat_id: &str,
        text: &str,
        context_token: &str,
        client_id: &str,
    ) -> Result<(), String> {
        let mut last_error = None;
        for attempt in 1..=3 {
            match send_text_message_native_with_client_id(
                &self.http_client,
                account,
                external_chat_id,
                text,
                context_token,
                client_id,
            )
            .await
            {
                Ok(()) => return Ok(()),
                Err(err) => {
                    last_error = Some(err);
                    if attempt < 3 {
                        tokio::time::sleep(Duration::from_millis(RETRY_DELAY_MS * attempt as u64))
                            .await;
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| "unknown error".to_string()))
    }

    /// Clear the typing indicator `send_typing` showed for this chat. Best
    /// effort and free when no indicator is shown.
    async fn cancel_typing(&self, external_chat_id: &str) {
        let was_active = self
            .typing_active
            .lock()
            .map(|mut active| active.remove(external_chat_id))
            .unwrap_or(false);
        if !was_active {
            return;
        }
        let Some(typing_ticket) = peek_typing_ticket(&self.name, external_chat_id) else {
            return;
        };
        let Ok(account) = self.load_native_account() else {
            return;
        };
        let _ = send_typing_native(
            &self.http_client,
            &account,
            external_chat_id,
            &typing_ticket,
            TYPING_STATUS_CANCEL,
        )
        .await;
    }
}

#[async_trait::async_trait]
impl ChannelAdapter for WeixinAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ChannelCapabilities {
        capabilities::WEIXIN.capabilities
    }

    fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)> {
        vec![(WEIXIN_DM_CHAT_TYPE, ConversationKind::Private)]
    }

    fn text_chunk_limit_bytes(&self) -> Option<usize> {
        Some(WEIXIN_TEXT_MAX_LEN)
    }

    fn text_chunk_delay(&self) -> Option<Duration> {
        Some(Duration::from_millis(WEIXIN_CHUNK_DELAY_MS))
    }

    /// `ilink/bot/sendmessage` with `idempotency_key` as the `client_id`.
    /// A chunk longer than one native text item (the caller did not split
    /// it) is split here instead of being truncated by the platform.
    async fn send_text_chunk(
        &self,
        external_chat_id: &str,
        text: &str,
        idempotency_key: &str,
    ) -> Result<(), String> {
        let context_token = self.require_context_token(external_chat_id)?;
        let account = self.load_native_account()?;
        let parts = split_text(text, WEIXIN_TEXT_MAX_LEN);
        let total = parts.len();
        for (index, part) in parts.iter().enumerate() {
            let client_id = chunk_client_id(idempotency_key, index, total);
            self.send_text_item_with_retry(
                &account,
                external_chat_id,
                part,
                &context_token,
                &client_id,
            )
            .await
            .map_err(|err| {
                if total == 1 {
                    format!("Weixin text chunk failed after 3 attempts: {err}")
                } else {
                    format!(
                        "Weixin text chunk {}/{} failed after 3 attempts: {err}",
                        index + 1,
                        total
                    )
                }
            })?;
            if index + 1 < total {
                tokio::time::sleep(Duration::from_millis(WEIXIN_CHUNK_DELAY_MS)).await;
            }
        }
        Ok(())
    }

    async fn send_text(&self, external_chat_id: &str, text: &str) -> Result<(), String> {
        let context_token = self.require_context_token(external_chat_id)?;
        let account = self.load_native_account()?;
        // The ilink sendmessage API truncates over-long text items, so split
        // long replies into multiple messages like the other channel adapters.
        let chunks = split_text(text, WEIXIN_TEXT_MAX_LEN);
        let total_chunks = chunks.len();
        for (chunk_index, chunk) in chunks.into_iter().enumerate() {
            if chunk.is_empty() {
                continue;
            }
            let mut last_error = None;
            for attempt in 1..=3 {
                match send_text_message_native(
                    &self.http_client,
                    &account,
                    external_chat_id,
                    &chunk,
                    &context_token,
                )
                .await
                {
                    Ok(_) => {
                        last_error = None;
                        break;
                    }
                    Err(err) => {
                        last_error = Some(err);
                        if attempt < 3 {
                            tokio::time::sleep(Duration::from_millis(
                                RETRY_DELAY_MS * attempt as u64,
                            ))
                            .await;
                        }
                    }
                }
            }
            if let Some(err) = last_error {
                return Err(format!(
                    "Weixin text chunk {}/{} failed after 3 attempts: {}",
                    chunk_index + 1,
                    total_chunks,
                    err
                ));
            }
            // Avoid bursting several sendmessage calls back-to-back; ilink may
            // accept the first item and silently drop later items under load.
            if chunk_index + 1 < total_chunks {
                tokio::time::sleep(Duration::from_millis(WEIXIN_CHUNK_DELAY_MS)).await;
            }
        }
        Ok(())
    }

    /// The final reply of a turn: clear the typing indicator, then send the
    /// text as one `sendmessage` per 2048-byte part. `Err` when any part was
    /// not accepted, so the caller can queue the reply for redelivery.
    async fn send_reply(
        &self,
        external_chat_id: &str,
        text: &str,
        _ctx: &OutboundContext,
    ) -> Result<(), String> {
        self.cancel_typing(external_chat_id).await;
        self.send_text_chunk(external_chat_id, text, &generate_client_id())
            .await
    }

    async fn send_reply_tracked(
        &self,
        external_chat_id: &str,
        text: &str,
        _ctx: &OutboundContext,
        delivery_id: &str,
    ) -> Result<(), microclaw::engine::channel_adapter::PartialDelivery> {
        self.cancel_typing(external_chat_id).await;
        microclaw::engine::channel_adapter::send_parts_in_order(
            split_text(text, WEIXIN_TEXT_MAX_LEN),
            |index, part| async move {
                if index > 0 {
                    tokio::time::sleep(Duration::from_millis(WEIXIN_CHUNK_DELAY_MS)).await;
                }
                let key = format!("{delivery_id}:{}", index + 1);
                self.send_text_chunk(external_chat_id, &part, &key).await
            },
        )
        .await
    }

    /// `ilink/bot/sendtyping` (status "typing"). The typing ticket comes
    /// from `ilink/bot/getconfig` once per chat and is cached, as is a
    /// failed lookup, so the repeated calls during a turn cost one request.
    async fn send_typing(
        &self,
        external_chat_id: &str,
        _ctx: &OutboundContext,
    ) -> Result<(), String> {
        let account = self.load_native_account()?;
        let context_token = self.resolve_context_token(external_chat_id);
        let Some(typing_ticket) = get_cached_typing_ticket(
            &self.http_client,
            &self.name,
            &account,
            external_chat_id,
            context_token.as_deref(),
        )
        .await
        else {
            return Ok(());
        };
        if let Ok(mut active) = self.typing_active.lock() {
            active.insert(external_chat_id.to_string());
        }
        send_typing_native(
            &self.http_client,
            &account,
            external_chat_id,
            &typing_ticket,
            TYPING_STATUS_TYPING,
        )
        .await
    }

    async fn send_attachment(
        &self,
        external_chat_id: &str,
        file_path: &Path,
        caption: Option<&str>,
    ) -> Result<String, String> {
        let context_token = self.require_context_token(external_chat_id)?;
        let account = self.load_native_account()?;
        send_attachment_native(
            &self.http_client,
            &account,
            external_chat_id,
            file_path,
            caption,
            &context_token,
        )
        .await
    }
}

async fn build_weixin_file_note(
    config: &Config,
    runtime_ctx: &WeixinRuntimeContext,
    external_chat_id: &str,
    inbound_message_id: &str,
    item_index: usize,
    file_item: &WeixinWebhookFileItem,
) -> String {
    let file_name = if file_item.file_name.trim().is_empty() {
        "weixin-file.bin".to_string()
    } else {
        file_item.file_name.trim().to_string()
    };
    let declared_bytes = parse_declared_len(&file_item.len);
    let declared_bytes_display = declared_bytes
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unknown".to_string());

    info!(
        "Weixin: inbound file item channel={} sender={} message_id={} item_index={} filename={} declared_bytes={} has_media={} has_aes_key={} raw_aes_key_len={} encrypt_type={}",
        runtime_ctx.channel_name,
        external_chat_id,
        inbound_message_id,
        item_index,
        file_name,
        declared_bytes_display,
        file_item.media.is_some(),
        file_item
            .media
            .as_ref()
            .map(|media| !media.aes_key.trim().is_empty())
            .unwrap_or(false),
        file_item
            .media
            .as_ref()
            .map(|media| media.aes_key.trim().len())
            .unwrap_or(0),
        file_item
            .media
            .as_ref()
            .map(|media| media.encrypt_type)
            .unwrap_or_default()
    );

    let Some(media) = file_item.media.as_ref() else {
        warn!(
            "Weixin: file item missing media metadata channel={} sender={} message_id={} item_index={} filename={}",
            runtime_ctx.channel_name,
            external_chat_id,
            inbound_message_id,
            item_index,
            file_name
        );
        return format!(
            "[document] filename={} bytes={} media=missing",
            file_name, declared_bytes_display
        );
    };

    let max_bytes = config
        .max_document_size_mb
        .saturating_mul(1024)
        .saturating_mul(1024);
    if let Some(size) = declared_bytes {
        if size > max_bytes {
            warn!(
                "Weixin: skipping oversized inbound file channel={} sender={} message_id={} item_index={} filename={} declared_bytes={} max_bytes={}",
                runtime_ctx.channel_name,
                external_chat_id,
                inbound_message_id,
                item_index,
                file_name,
                size,
                max_bytes
            );
            return format!(
                "[document] filename={} bytes={} skipped=size_limit(max_mb={})",
                file_name, size, config.max_document_size_mb
            );
        }
    }

    let client = reqwest::Client::new();
    match download_cdn_media(&client, &runtime_ctx.cdn_base_url, &file_name, media).await {
        Ok(bytes) => {
            if (bytes.len() as u64) > max_bytes {
                warn!(
                    "Weixin: downloaded inbound file exceeds size limit channel={} sender={} message_id={} item_index={} filename={} actual_bytes={} max_bytes={}",
                    runtime_ctx.channel_name,
                    external_chat_id,
                    inbound_message_id,
                    item_index,
                    file_name,
                    bytes.len(),
                    max_bytes
                );
                return format!(
                    "[document] filename={} bytes={} skipped=size_limit(max_mb={})",
                    file_name,
                    bytes.len(),
                    config.max_document_size_mb
                );
            }

            let dir = Path::new(&config.working_dir)
                .join("uploads")
                .join(runtime_ctx.channel_name.replace('/', "_"))
                .join(external_chat_id);
            if let Err(err) = std::fs::create_dir_all(&dir) {
                error!(
                    "Weixin: failed to create upload dir {}: {err}",
                    dir.display()
                );
                return format!(
                    "[document] filename={} bytes={} save_failed=create_dir",
                    file_name,
                    bytes.len()
                );
            }

            let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
            let safe_message_id = sanitize_upload_file_name(inbound_message_id, "message");
            let safe_name = sanitize_upload_file_name(&file_name, "weixin-file.bin");
            let path = dir.join(format!(
                "{}-{}-{}-{}",
                ts, safe_message_id, item_index, safe_name
            ));
            match tokio::fs::write(&path, &bytes).await {
                Ok(()) => {
                    info!(
                        "Weixin: saved inbound file channel={} sender={} message_id={} item_index={} path={} bytes={}",
                        runtime_ctx.channel_name,
                        external_chat_id,
                        inbound_message_id,
                        item_index,
                        path.display(),
                        bytes.len()
                    );
                    format!(
                        "[document] filename={} bytes={} saved_path={}",
                        file_name,
                        bytes.len(),
                        path.display()
                    )
                }
                Err(err) => {
                    error!(
                        "Weixin: failed to save inbound file {}: {err}",
                        path.display()
                    );
                    format!(
                        "[document] filename={} bytes={} save_failed=write",
                        file_name,
                        bytes.len()
                    )
                }
            }
        }
        Err(err) => {
            let media_json = serde_json::to_string(media).unwrap_or_default();
            warn!(
                "Weixin: failed to download inbound file channel={} sender={} message_id={} item_index={} filename={} encrypt_type={} raw_aes_key_len={} media_json={} error={}",
                runtime_ctx.channel_name,
                external_chat_id,
                inbound_message_id,
                item_index,
                file_name,
                media.encrypt_type,
                media.aes_key.trim().len(),
                truncate_for_log(&media_json, 300),
                truncate_for_log(&err, 300)
            );
            format!(
                "[document] filename={} bytes={} download_failed={}",
                file_name, declared_bytes_display, err
            )
        }
    }
}

async fn enrich_weixin_inbound_text(
    config: &Config,
    runtime_ctx: &WeixinRuntimeContext,
    external_chat_id: &str,
    inbound_message_id: &str,
    base_text: &str,
    items: &[WeixinWebhookMessageItem],
) -> String {
    let mut notes = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if item.r#type != 4 {
            continue;
        }
        let Some(file_item) = item.file_item.as_ref() else {
            warn!(
                "Weixin: file item missing file_item payload channel={} sender={} message_id={} item_index={}",
                runtime_ctx.channel_name,
                external_chat_id,
                inbound_message_id,
                index
            );
            continue;
        };
        notes.push(
            build_weixin_file_note(
                config,
                runtime_ctx,
                external_chat_id,
                inbound_message_id,
                index,
                file_item,
            )
            .await,
        );
    }

    if notes.is_empty() {
        return base_text.to_string();
    }
    let notes_text = notes.join("\n");
    if base_text.trim().is_empty() {
        notes_text
    } else {
        format!("{}\n{}", base_text.trim(), notes_text)
    }
}

fn weixin_sender_allowed(allowed_user_ids: &[String], sender: &str) -> bool {
    allowed_user_ids.is_empty() || allowed_user_ids.iter().any(|id| id == sender)
}

/// Platform send time: `timestamp_ms`, else the webhook's `timestamp` string
/// read as epoch milliseconds, else as epoch seconds.
fn weixin_inbound_timestamp_ms(timestamp_ms: Option<i64>, timestamp: Option<&str>) -> Option<i64> {
    timestamp_ms.or_else(|| {
        timestamp
            .and_then(parse_epoch_ms_from_str)
            .or_else(|| timestamp.and_then(parse_epoch_ms_from_seconds_str))
    })
}

/// The channel-neutral form of a Weixin message. iLink bots only receive
/// direct chats, so the sender is the chat and the bot is always addressed.
fn build_weixin_inbound_message(
    runtime: &WeixinRuntimeContext,
    sender: &str,
    message_id: String,
    timestamp_ms: Option<i64>,
    text: String,
    reply_quote: Option<ReplyQuote>,
) -> InboundMessage {
    InboundMessage {
        channel: runtime.channel_name.clone(),
        external_chat_id: sender.to_string(),
        chat_kind: ConversationKind::Private,
        db_chat_type: WEIXIN_DM_CHAT_TYPE.to_string(),
        chat_title: Some(format!("weixin-{sender}")),
        sender_id: Some(sender.to_string()),
        sender_name: sender.to_string(),
        message_id,
        timestamp_ms,
        text,
        // Images, voice and video arrive as `[image]` / transcript /
        // `[video]` placeholders in the text; files are saved and described
        // by a `[document] …` note in the text.
        images: Vec::new(),
        attachments: Vec::new(),
        reply_quote,
        addressed: true,
        thread: None,
        voice: false,
        disposition: InboundDisposition::Process,
        fallback_chat_id: None,
        bot_username: runtime.bot_username.clone(),
    }
}

/// Translate a normalized Weixin message (polled or from the webhook) into
/// an [`InboundMessage`]: allow-list, context-token persistence for the
/// reply, file download. Returns `None` when the message must be ignored.
async fn translate_weixin_inbound(
    config: &Config,
    runtime: &WeixinRuntimeContext,
    normalized: NormalizedWeixinInbound,
) -> Option<InboundMessage> {
    let NormalizedWeixinInbound {
        sender,
        text,
        message_id,
        timestamp_ms,
        timestamp,
        context_token,
        items,
        reply_quote,
    } = normalized;
    let sender = sender.trim().to_string();
    let base_text = text.trim().to_string();
    if sender.is_empty() || base_text.is_empty() {
        return None;
    }
    if !weixin_sender_allowed(&runtime.allowed_user_ids, &sender) {
        return None;
    }

    if let Err(err) = persist_context_token(runtime, &sender, &context_token) {
        warn!(
            "Weixin: failed to persist context token for {}: {}",
            sender, err
        );
    }

    let message_id = if message_id.trim().is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        message_id
    };
    let timestamp_ms = weixin_inbound_timestamp_ms(timestamp_ms, timestamp.as_deref());

    // The pipeline decides what is dropped; this only avoids downloading the
    // files of a message it is going to drop as older than the channel start.
    let text = if should_drop_pre_start_message(&runtime.channel_name, &message_id, timestamp_ms) {
        base_text
    } else {
        enrich_weixin_inbound_text(config, runtime, &sender, &message_id, &base_text, &items).await
    };
    info!(
        "Weixin: received message channel={} message_id={} sender={} text={}",
        runtime.channel_name,
        message_id,
        sender,
        truncate_for_log(&text, 300)
    );

    Some(build_weixin_inbound_message(
        runtime,
        &sender,
        message_id,
        timestamp_ms,
        text,
        reply_quote,
    ))
}

async fn handle_weixin_inbound(
    app_state: Arc<AppState>,
    runtime: &WeixinRuntimeContext,
    normalized: NormalizedWeixinInbound,
) {
    if let Some(inbound) = translate_weixin_inbound(&app_state.config, runtime, normalized).await {
        process_inbound(app_state, inbound).await;
    }
}

async fn start_native_poll_loop(
    app_state: Arc<AppState>,
    runtime: WeixinRuntimeContext,
    account: NativeWeixinAccount,
) {
    let client = reqwest::Client::new();
    let mut get_updates_buf = load_sync_buf(&runtime.state_root, &runtime.local_account_key);
    let mut next_timeout_ms = LONG_POLL_TIMEOUT_MS;
    let mut consecutive_failures = 0usize;

    hydrate_context_token_cache(&runtime);
    info!(
        "Weixin native polling started for '{}' (account_key={}, base_url={})",
        runtime.channel_name, runtime.local_account_key, account.base_url
    );

    loop {
        match get_updates(&client, &account, &get_updates_buf, next_timeout_ms).await {
            Ok(response) => {
                let errcode = response.errcode.unwrap_or(0);
                if response.ret != 0 || errcode != 0 {
                    if response.ret == SESSION_EXPIRED_ERRCODE || errcode == SESSION_EXPIRED_ERRCODE
                    {
                        error!(
                            "Weixin session expired for '{}'; run `microclaw weixin login{}` again",
                            runtime.channel_name,
                            if runtime.local_account_key == "default" {
                                "".to_string()
                            } else {
                                format!(" --account {}", runtime.local_account_key)
                            }
                        );
                        tokio::time::sleep(Duration::from_millis(BACKOFF_DELAY_MS)).await;
                        continue;
                    }
                    consecutive_failures += 1;
                    warn!(
                        "Weixin getupdates failed for '{}': ret={} errcode={} errmsg={}",
                        runtime.channel_name,
                        response.ret,
                        errcode,
                        response.errmsg.unwrap_or_default()
                    );
                    let sleep_ms = if consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                        consecutive_failures = 0;
                        BACKOFF_DELAY_MS
                    } else {
                        RETRY_DELAY_MS
                    };
                    tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                    continue;
                }

                consecutive_failures = 0;
                if !response.get_updates_buf.is_empty() {
                    get_updates_buf = response.get_updates_buf.clone();
                    if let Err(err) = save_sync_buf(
                        &runtime.state_root,
                        &runtime.local_account_key,
                        &get_updates_buf,
                    ) {
                        warn!("Weixin: failed to save sync buf: {err}");
                    }
                }
                if let Some(timeout_ms) = response
                    .longpolling_timeout_ms
                    .filter(|timeout_ms| *timeout_ms > 0)
                {
                    next_timeout_ms = timeout_ms;
                }
                for message in response.msgs {
                    if let Some(normalized) = normalize_polled_message(&message) {
                        handle_weixin_inbound(app_state.clone(), &runtime, normalized).await;
                    }
                }
            }
            Err(err) => {
                consecutive_failures += 1;
                warn!(
                    "Weixin polling error for '{}': {}",
                    runtime.channel_name, err
                );
                let sleep_ms = if consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                    consecutive_failures = 0;
                    BACKOFF_DELAY_MS
                } else {
                    RETRY_DELAY_MS
                };
                tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
            }
        }
    }
}

pub async fn start_weixin_bot(app_state: Arc<AppState>, runtime: WeixinRuntimeContext) {
    mark_channel_started(&runtime.channel_name);
    info!("Weixin adapter '{}' is ready", runtime.channel_name);

    let adapter = WeixinAdapter::from_runtime(&runtime);
    match adapter.load_native_account() {
        Ok(account) => {
            start_native_poll_loop(app_state, runtime, account).await;
        }
        Err(err) => {
            warn!(
                "Weixin '{}' polling disabled until login completes: {}",
                runtime.channel_name, err
            );
        }
    }
}

pub fn register_weixin_webhook(router: Router, app_state: Arc<AppState>) -> Router {
    let Some(cfg) = app_state
        .config
        .channel_config::<WeixinChannelConfig>(CHANNEL_KEY)
    else {
        return router;
    };
    if !app_state.config.channel_enabled(CHANNEL_KEY) {
        return router;
    }
    let path = cfg.webhook_path.trim();
    if path.is_empty() {
        return router;
    }
    let state_for_post = app_state.clone();
    router.route(
        path,
        axum::routing::post(
            move |headers: HeaderMap, Json(payload): Json<WeixinWebhookPayload>| {
                let state = state_for_post.clone();
                async move { weixin_webhook_handler(state, headers, payload).await }
            },
        ),
    )
}

async fn weixin_webhook_handler(
    app_state: Arc<AppState>,
    headers: HeaderMap,
    payload: WeixinWebhookPayload,
) -> impl axum::response::IntoResponse {
    let runtime_contexts = build_weixin_runtime_contexts(&app_state.config);
    let Some(runtime_ctx) = select_runtime_context(&runtime_contexts, &payload.account_id) else {
        return axum::http::StatusCode::NOT_FOUND;
    };
    let provided_token = provided_weixin_webhook_token(&headers);
    if !runtime_ctx.webhook_token.trim().is_empty()
        && runtime_ctx.webhook_token.trim() != provided_token
    {
        return axum::http::StatusCode::FORBIDDEN;
    }

    let Some(normalized) = normalize_weixin_inbound(&payload) else {
        return axum::http::StatusCode::BAD_REQUEST;
    };
    handle_weixin_inbound(app_state, &runtime_ctx, normalized).await;
    axum::http::StatusCode::OK
}

async fn do_qr_login(runtime: &WeixinRuntimeContext) -> Result<StoredWeixinAccount, String> {
    let client = reqwest::Client::new();
    let qr = fetch_qrcode(&client, &runtime.base_url).await?;
    eprintln!();
    eprintln!("Scan this QR code with Weixin to complete login:");
    eprintln!();
    if let Some(rendered_qr) = render_terminal_qr(&qr.qrcode_img_content) {
        eprintln!("{rendered_qr}");
    }
    eprintln!();
    eprintln!("QR link: {}", qr.qrcode_img_content);
    eprintln!("If the QR code does not render correctly in your terminal, open the link above in a browser or display it on another device and scan it there.");
    eprintln!();

    let deadline = std::time::Instant::now() + Duration::from_secs(480);
    let mut scanned_logged = false;
    while std::time::Instant::now() < deadline {
        let status = poll_qr_status(&client, &runtime.base_url, &qr.qrcode).await?;
        match status.status.as_str() {
            "wait" => {}
            "scaned" => {
                if !scanned_logged {
                    eprintln!("QR code scanned. Confirm the login in Weixin.");
                    scanned_logged = true;
                }
            }
            "expired" => {
                return Err("QR code expired. Run the login command again.".to_string());
            }
            "confirmed" => {
                if status.bot_token.trim().is_empty() || status.ilink_bot_id.trim().is_empty() {
                    return Err(
                        "Login was confirmed, but the server did not return a complete bot credential set."
                            .to_string(),
                    );
                }
                return Ok(StoredWeixinAccount {
                    token: status.bot_token.trim().to_string(),
                    base_url: if status.baseurl.trim().is_empty() {
                        runtime.base_url.clone()
                    } else {
                        status.baseurl.trim().to_string()
                    },
                    remote_account_id: status.ilink_bot_id.trim().to_string(),
                    user_id: status.ilink_user_id.trim().to_string(),
                    saved_at: chrono::Utc::now().to_rfc3339(),
                    context_tokens: load_account_data(
                        &runtime.state_root,
                        &runtime.local_account_key,
                    )
                    .map(|stored| stored.context_tokens)
                    .unwrap_or_default(),
                });
            }
            other => {
                warn!("Unexpected Weixin QR status '{}'", other);
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Err("Login timed out.".to_string())
}

fn render_terminal_qr(value: &str) -> Option<String> {
    let data = value.trim();
    if data.is_empty() {
        return None;
    }
    let code = QrCode::new(data.as_bytes()).ok()?;
    let width = code.width();
    let quiet = 2usize;
    let size = width + quiet * 2;
    let mut out = String::new();

    for y in (0..size).step_by(2) {
        out.push_str("  ");
        for x in 0..size {
            let top = qr_dark(&code, x, y, quiet);
            let bottom = qr_dark(&code, x, y + 1, quiet);
            out.push(match (top, bottom) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push('\n');
    }

    Some(out)
}

fn qr_dark(code: &QrCode, x: usize, y: usize, quiet: usize) -> bool {
    let width = code.width();
    if x < quiet || y < quiet {
        return false;
    }
    let x = x - quiet;
    let y = y - quiet;
    if x >= width || y >= width {
        return false;
    }
    code[(x, y)] == qrcode::Color::Dark
}

pub async fn login_via_cli(
    config: &Config,
    account_id: Option<&str>,
    base_url_override: Option<&str>,
) -> Result<String, String> {
    let runtime = resolve_weixin_runtime_for_cli(config, account_id, base_url_override)?;
    let account = do_qr_login(&runtime).await?;
    save_account_data(&runtime.state_root, &runtime.local_account_key, &account)?;
    let mut summary = String::new();
    let _ = writeln!(
        summary,
        "Weixin login succeeded for '{}'.",
        runtime.channel_name
    );
    let _ = writeln!(summary, "Local account key: {}", runtime.local_account_key);
    let _ = writeln!(summary, "Remote account id: {}", account.remote_account_id);
    let _ = writeln!(summary, "Base URL: {}", account.base_url);
    let _ = writeln!(summary, "CDN Base URL: {}", runtime.cdn_base_url);
    if !account.user_id.trim().is_empty() {
        let _ = writeln!(summary, "Linked user id: {}", account.user_id);
    }
    Ok(summary.trim().to_string())
}

pub fn status_via_cli(config: &Config, account_id: Option<&str>) -> Result<String, String> {
    let runtime = resolve_weixin_runtime_for_cli(config, account_id, None)?;
    let stored = load_account_data(&runtime.state_root, &runtime.local_account_key);
    let sync_buf = load_sync_buf(&runtime.state_root, &runtime.local_account_key);
    let mut out = String::new();
    let _ = writeln!(out, "Channel: {}", runtime.channel_name);
    let _ = writeln!(out, "Base URL: {}", runtime.base_url);
    let _ = writeln!(out, "CDN Base URL: {}", runtime.cdn_base_url);
    let _ = writeln!(
        out,
        "Native polling active when started: {}",
        stored_account_exists(&runtime.state_root, &runtime.local_account_key)
    );
    match stored {
        Some(account) => {
            let credentials_ok = !account.token.trim().is_empty();
            let _ = writeln!(
                out,
                "Credentials: {}",
                if credentials_ok { "yes" } else { "incomplete" }
            );
            let _ = writeln!(
                out,
                "Remote account id: {}",
                if account.remote_account_id.trim().is_empty() {
                    "(unknown)"
                } else {
                    account.remote_account_id.trim()
                }
            );
            let _ = writeln!(
                out,
                "Saved at: {}",
                if account.saved_at.trim().is_empty() {
                    "(unknown)"
                } else {
                    account.saved_at.trim()
                }
            );
            let _ = writeln!(
                out,
                "Cached context tokens: {}",
                account.context_tokens.len()
            );
        }
        None => {
            let _ = writeln!(out, "Credentials: no");
        }
    }
    let _ = writeln!(out, "Sync buf bytes: {}", sync_buf.len());
    Ok(out.trim().to_string())
}

pub fn logout_via_cli(config: &Config, account_id: Option<&str>) -> Result<String, String> {
    let runtime = resolve_weixin_runtime_for_cli(config, account_id, None)?;
    delete_account_data(&runtime.state_root, &runtime.local_account_key)?;
    Ok(format!(
        "Removed Weixin credentials for '{}'.",
        runtime.channel_name
    ))
}

/// Contract-test fixture: a sample platform event run through this channel's
/// own translation (see `channels/contract_tests.rs`).
#[cfg(test)]
pub(crate) fn contract_inbound(
    scratch: &Path,
    sample: &crate::channels::contract_tests::ContractSample,
) -> Option<InboundMessage> {
    if sample.group {
        // iLink bots only receive direct chats.
        return None;
    }
    let runtime = WeixinRuntimeContext {
        channel_name: "weixin".to_string(),
        account_id: String::new(),
        local_account_key: "default".to_string(),
        allowed_user_ids: Vec::new(),
        webhook_token: String::new(),
        bot_username: crate::channels::contract_tests::BOT_NAME.to_string(),
        model: None,
        base_url: DEFAULT_BASE_URL.to_string(),
        cdn_base_url: DEFAULT_CDN_BASE_URL.to_string(),
        state_root: scratch.join("weixin-state"),
    };
    let payload: WeixinWebhookPayload = serde_json::from_value(serde_json::json!({
        "from_user_id": "alice@im.wechat",
        "message_id": format!("wx-{}", sample.seq),
        "timestamp_ms": sample.timestamp_ms,
        "context_token": "ctx-contract",
        "item_list": [{ "type": 1, "text_item": { "text": sample.text } }],
    }))
    .expect("weixin payload json");
    let normalized = normalize_weixin_inbound(&payload)?;
    let timestamp_ms =
        weixin_inbound_timestamp_ms(normalized.timestamp_ms, normalized.timestamp.as_deref());
    Some(build_weixin_inbound_message(
        &runtime,
        &normalized.sender,
        normalized.message_id.clone(),
        timestamp_ms,
        normalized.text.clone(),
        normalized.reply_quote.clone(),
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::SocketAddr;

    use super::*;
    use crate::config::Config;
    use axum::http::{HeaderMap, HeaderValue};
    use axum::{routing::get, Router};
    use microclaw::engine::channel_adapter::ChannelAdapter;

    fn unique_temp_dir() -> PathBuf {
        let root = std::env::temp_dir().join(format!("mc_weixin_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    async fn spawn_test_server(app: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (addr, handle)
    }

    #[test]
    fn test_build_weixin_runtime_contexts_with_default_account() {
        let mut cfg: Config = serde_yaml::from_str("{}").unwrap();
        cfg.bot_username = "assistant".to_string();
        cfg.data_dir = unique_temp_dir().to_string_lossy().to_string();
        cfg.channels = serde_yaml::from_str(
            r#"
weixin:
  enabled: true
  base_url: https://example.invalid
  default_account: ops
  accounts:
    main:
      enabled: true
      allowed_user_ids: "alice,bob"
    ops:
      enabled: true
      bot_username: "ops-bot"
      model: "gpt-4.1"
"#,
        )
        .unwrap();

        let runtimes = build_weixin_runtime_contexts(&cfg);
        assert_eq!(runtimes.len(), 2);

        let default_runtime = runtimes
            .iter()
            .find(|runtime| runtime.channel_name == CHANNEL_KEY)
            .unwrap();
        assert_eq!(default_runtime.account_id, "ops");
        assert_eq!(default_runtime.bot_username, "ops-bot");
        assert_eq!(default_runtime.model.as_deref(), Some("gpt-4.1"));
        assert_eq!(default_runtime.cdn_base_url, DEFAULT_CDN_BASE_URL);

        let secondary = runtimes
            .iter()
            .find(|runtime| runtime.channel_name == "weixin.main")
            .unwrap();
        assert_eq!(secondary.account_id, "main");
        assert_eq!(secondary.allowed_user_ids, vec!["alice", "bob"]);

        let _ = fs::remove_dir_all(cfg.data_dir);
    }

    #[test]
    fn test_select_runtime_context_uses_payload_account_id() {
        let mut cfg: Config = serde_yaml::from_str("{}").unwrap();
        cfg.data_dir = unique_temp_dir().to_string_lossy().to_string();
        cfg.channels = serde_yaml::from_str(
            r#"
weixin:
  enabled: true
  default_account: main
  accounts:
    main:
      enabled: true
    side:
      enabled: true
"#,
        )
        .unwrap();
        let runtimes = build_weixin_runtime_contexts(&cfg);
        let selected = select_runtime_context(&runtimes, "side").unwrap();
        assert_eq!(selected.channel_name, "weixin.side");
        assert!(select_runtime_context(&runtimes, "missing").is_none());
        let _ = fs::remove_dir_all(cfg.data_dir);
    }

    #[tokio::test]
    async fn test_weixin_adapter_rejects_missing_context_token() {
        let root = unique_temp_dir();
        let runtime = WeixinRuntimeContext {
            channel_name: "weixin.test".to_string(),
            account_id: String::new(),
            local_account_key: "default".to_string(),
            allowed_user_ids: Vec::new(),
            webhook_token: String::new(),
            bot_username: "bot".to_string(),
            model: None,
            base_url: DEFAULT_BASE_URL.to_string(),
            cdn_base_url: DEFAULT_CDN_BASE_URL.to_string(),
            state_root: root.clone(),
        };
        let adapter = WeixinAdapter::from_runtime(&runtime);
        let err = adapter
            .send_text("user@im.wechat", "hello")
            .await
            .unwrap_err();
        assert!(err.contains("context_token"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn test_normalize_weixin_inbound_accepts_nested_upstream_message() {
        let payload = WeixinWebhookPayload {
            account_id: "main".to_string(),
            from_user_id: String::new(),
            text: String::new(),
            message_id: None,
            timestamp_ms: None,
            timestamp: None,
            context_token: String::new(),
            item_list: Vec::new(),
            message: Some(WeixinWireMessage {
                from_user_id: "alice@im.wechat".to_string(),
                message_id: Some(FlexibleId::Integer(42)),
                create_time_ms: Some(123_456),
                context_token: "ctx-nested".to_string(),
                item_list: vec![
                    WeixinWebhookMessageItem {
                        r#type: 2,
                        ..Default::default()
                    },
                    WeixinWebhookMessageItem {
                        r#type: 3,
                        voice_item: Some(WeixinWebhookVoiceItem {
                            text: "voice transcript".to_string(),
                        }),
                        ..Default::default()
                    },
                    WeixinWebhookMessageItem {
                        r#type: 1,
                        text_item: Some(WeixinWebhookTextItem {
                            text: "hello".to_string(),
                        }),
                        ..Default::default()
                    },
                ],
                message_type: Some(MSG_TYPE_USER),
                message_state: None,
            }),
        };

        let normalized = normalize_weixin_inbound(&payload).unwrap();
        assert_eq!(normalized.sender, "alice@im.wechat");
        assert_eq!(normalized.message_id, "42");
        assert_eq!(normalized.timestamp_ms, Some(123_456));
        assert_eq!(normalized.context_token, "ctx-nested");
        assert_eq!(normalized.text, "[image]\nvoice transcript\nhello");
        assert_eq!(normalized.items.len(), 3);
    }

    #[test]
    fn test_normalize_polled_message_filters_non_user_messages() {
        let message = WeixinWireMessage {
            from_user_id: "bot@im.wechat".to_string(),
            message_id: Some(FlexibleId::Integer(5)),
            create_time_ms: Some(1),
            context_token: "ctx".to_string(),
            item_list: vec![WeixinWebhookMessageItem {
                r#type: 1,
                text_item: Some(WeixinWebhookTextItem {
                    text: "ignored".to_string(),
                }),
                ..Default::default()
            }],
            message_type: Some(MSG_TYPE_BOT),
            message_state: Some(MSG_STATE_FINISH),
        };
        assert!(normalize_polled_message(&message).is_none());
    }

    #[test]
    fn test_provided_weixin_webhook_token_accepts_bearer_fallback() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer bridge-token"),
        );
        assert_eq!(provided_weixin_webhook_token(&headers), "bridge-token");

        headers.insert(
            "x-weixin-webhook-token",
            HeaderValue::from_static("header-token"),
        );
        assert_eq!(provided_weixin_webhook_token(&headers), "header-token");
    }

    #[test]
    fn test_render_terminal_qr_generates_block_output() {
        let rendered = render_terminal_qr("https://example.com/qr").unwrap();
        assert!(rendered.contains('█') || rendered.contains('▀') || rendered.contains('▄'));
        assert!(rendered.lines().count() > 5);
    }

    #[test]
    fn test_truncate_for_log_normalizes_newlines_and_limits_length() {
        let preview = truncate_for_log("hello\nworld and beyond", 8);
        assert_eq!(preview, "hello\\nw...");
    }

    #[test]
    fn test_account_state_roundtrip_persists_context_tokens() {
        let root = unique_temp_dir();
        let runtime = WeixinRuntimeContext {
            channel_name: CHANNEL_KEY.to_string(),
            account_id: String::new(),
            local_account_key: "default".to_string(),
            allowed_user_ids: Vec::new(),
            webhook_token: String::new(),
            bot_username: "bot".to_string(),
            model: None,
            base_url: DEFAULT_BASE_URL.to_string(),
            cdn_base_url: DEFAULT_CDN_BASE_URL.to_string(),
            state_root: root.clone(),
        };
        persist_context_token(&runtime, "alice@im.wechat", "ctx-a").unwrap();
        persist_context_token(&runtime, "bob@im.wechat", "ctx-b").unwrap();

        let stored = load_account_data(&root, "default").unwrap();
        assert_eq!(
            stored
                .context_tokens
                .get("alice@im.wechat")
                .map(String::as_str),
            Some("ctx-a")
        );
        assert_eq!(
            resolve_context_token_from_store(&root, "default", CHANNEL_KEY, "bob@im.wechat")
                .as_deref(),
            Some("ctx-b")
        );

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn test_enrich_weixin_inbound_text_downloads_and_saves_file() {
        let plaintext = b"%PDF-1.4\nmock pdf\n".to_vec();
        let aes_key = *uuid::Uuid::new_v4().as_bytes();
        let ciphertext = encrypt_aes_ecb(&plaintext, &aes_key).unwrap();
        let response_body = ciphertext.clone();
        let app = Router::new().route(
            "/download",
            get(move || {
                let response_body = response_body.clone();
                async move { response_body }
            }),
        );
        let (addr, handle) = spawn_test_server(app).await;

        let root = unique_temp_dir();
        let mut cfg = Config::test_defaults();
        cfg.working_dir = root.to_string_lossy().to_string();
        cfg.max_document_size_mb = 10;
        let runtime = WeixinRuntimeContext {
            channel_name: CHANNEL_KEY.to_string(),
            account_id: String::new(),
            local_account_key: "default".to_string(),
            allowed_user_ids: Vec::new(),
            webhook_token: String::new(),
            bot_username: "bot".to_string(),
            model: None,
            base_url: DEFAULT_BASE_URL.to_string(),
            cdn_base_url: format!("http://{}", addr),
            state_root: root.clone(),
        };

        let text = enrich_weixin_inbound_text(
            &cfg,
            &runtime,
            "alice@im.wechat",
            "wx-msg-1",
            "[file: shuangpin.pdf]",
            &[WeixinWebhookMessageItem {
                r#type: 4,
                file_item: Some(WeixinWebhookFileItem {
                    file_name: "shuangpin.pdf".to_string(),
                    len: plaintext.len().to_string(),
                    media: Some(WeixinCdnMedia {
                        encrypt_query_param: "enc-token".to_string(),
                        aes_key: hex_encode(&aes_key),
                        encrypt_type: 1,
                    }),
                }),
                ..Default::default()
            }],
        )
        .await;

        handle.abort();

        let saved_path = text
            .split("saved_path=")
            .nth(1)
            .and_then(|value| value.lines().next())
            .expect("saved_path missing in enriched text");
        assert_eq!(fs::read(saved_path).unwrap(), plaintext);
        assert!(text.contains("[document] filename=shuangpin.pdf"));

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn test_enrich_weixin_inbound_text_rejects_invalid_pdf_payload() {
        let ciphertext = vec![0x11; 64];
        let response_body = ciphertext.clone();
        let app = Router::new().route(
            "/download",
            get(move || {
                let response_body = response_body.clone();
                async move { response_body }
            }),
        );
        let (addr, handle) = spawn_test_server(app).await;

        let root = unique_temp_dir();
        let mut cfg = Config::test_defaults();
        cfg.working_dir = root.to_string_lossy().to_string();
        cfg.max_document_size_mb = 10;
        let runtime = WeixinRuntimeContext {
            channel_name: CHANNEL_KEY.to_string(),
            account_id: String::new(),
            local_account_key: "default".to_string(),
            allowed_user_ids: Vec::new(),
            webhook_token: String::new(),
            bot_username: "bot".to_string(),
            model: None,
            base_url: DEFAULT_BASE_URL.to_string(),
            cdn_base_url: format!("http://{}", addr),
            state_root: root.clone(),
        };

        let text = enrich_weixin_inbound_text(
            &cfg,
            &runtime,
            "alice@im.wechat",
            "wx-msg-2",
            "[file: broken.pdf]",
            &[WeixinWebhookMessageItem {
                r#type: 4,
                file_item: Some(WeixinWebhookFileItem {
                    file_name: "broken.pdf".to_string(),
                    len: "64".to_string(),
                    media: Some(WeixinCdnMedia {
                        encrypt_query_param: "enc-token".to_string(),
                        aes_key: "00112233445566778899aabbccddeeff".to_string(),
                        encrypt_type: 1,
                    }),
                }),
                ..Default::default()
            }],
        )
        .await;

        handle.abort();

        assert!(text.contains("download_failed="));
        assert!(!text.contains("saved_path="));

        let _ = fs::remove_dir_all(root);
    }

    fn test_runtime(channel_name: &str, root: &Path) -> WeixinRuntimeContext {
        WeixinRuntimeContext {
            channel_name: channel_name.to_string(),
            account_id: String::new(),
            local_account_key: "default".to_string(),
            allowed_user_ids: Vec::new(),
            webhook_token: String::new(),
            bot_username: "wx-bot".to_string(),
            model: None,
            base_url: DEFAULT_BASE_URL.to_string(),
            cdn_base_url: DEFAULT_CDN_BASE_URL.to_string(),
            state_root: root.to_path_buf(),
        }
    }

    #[tokio::test]
    async fn test_translate_webhook_payload_into_inbound_message() {
        let root = unique_temp_dir();
        let runtime = test_runtime("weixin.translate-webhook", &root);
        let payload: WeixinWebhookPayload = serde_json::from_value(serde_json::json!({
            "account_id": "translate-webhook",
            "message": {
                "from_user_id": "alice@im.wechat",
                "message_id": 7001,
                "create_time_ms": 1_700_000_000_123_i64,
                "context_token": "ctx-webhook",
                "message_type": 1,
                "item_list": [{
                    "type": 1,
                    "text_item": { "text": "  what does this mean?  " },
                    "ref_msg": {
                        "title": "short title",
                        "desc": "the deploy failed",
                        "display_name": "Bob"
                    }
                }]
            }
        }))
        .unwrap();

        let normalized = normalize_weixin_inbound(&payload).unwrap();
        let inbound = translate_weixin_inbound(&Config::test_defaults(), &runtime, normalized)
            .await
            .unwrap();

        assert_eq!(inbound.channel, "weixin.translate-webhook");
        assert_eq!(inbound.external_chat_id, "alice@im.wechat");
        assert_eq!(inbound.chat_kind, ConversationKind::Private);
        assert_eq!(inbound.db_chat_type, "weixin_dm");
        assert_eq!(
            inbound.chat_title.as_deref(),
            Some("weixin-alice@im.wechat")
        );
        assert_eq!(inbound.sender_id.as_deref(), Some("alice@im.wechat"));
        assert_eq!(inbound.sender_name, "alice@im.wechat");
        assert_eq!(inbound.message_id, "7001");
        assert_eq!(inbound.timestamp_ms, Some(1_700_000_000_123));
        assert_eq!(inbound.text, "what does this mean?");
        assert_eq!(
            inbound.reply_quote,
            Some(ReplyQuote {
                author: Some("Bob".to_string()),
                text: "the deploy failed".to_string(),
            })
        );
        assert!(inbound.addressed);
        assert!(!inbound.voice);
        assert_eq!(inbound.thread, None);
        assert_eq!(inbound.disposition, InboundDisposition::Process);
        assert_eq!(inbound.bot_username, "wx-bot");
        assert!(inbound.images.is_empty() && inbound.attachments.is_empty());
        // History stores exactly the text (the pipeline adds the quote).
        assert_eq!(inbound.stored_content(), "what does this mean?");
        // The reply needs the context token of this message.
        assert_eq!(
            get_cached_context_token("weixin.translate-webhook", "alice@im.wechat").as_deref(),
            Some("ctx-webhook")
        );
        assert_eq!(
            load_account_data(&root, "default")
                .unwrap()
                .context_tokens
                .get("alice@im.wechat")
                .map(String::as_str),
            Some("ctx-webhook")
        );

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn test_translate_flat_webhook_payload_uses_text_and_string_timestamp() {
        let root = unique_temp_dir();
        let runtime = test_runtime("weixin.translate-flat", &root);
        let payload: WeixinWebhookPayload = serde_json::from_value(serde_json::json!({
            "from_user_id": "carol@im.wechat",
            "text": "/status",
            "message_id": "bridge-1",
            "timestamp": "1700000000456",
            "context_token": "ctx-flat",
            "item_list": [{
                "type": 1,
                "text_item": { "text": "ignored" },
                "ref_msg": { "title": "quoted" }
            }]
        }))
        .unwrap();

        let normalized = normalize_weixin_inbound(&payload).unwrap();
        let inbound = translate_weixin_inbound(&Config::test_defaults(), &runtime, normalized)
            .await
            .unwrap();
        assert_eq!(inbound.text, "/status");
        assert_eq!(inbound.message_id, "bridge-1");
        assert_eq!(inbound.timestamp_ms, Some(1_700_000_000_456));
        // A bridge-provided `text` wins over the items, quote included.
        assert_eq!(inbound.reply_quote, None);

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn test_translate_polled_message_into_inbound_message() {
        let root = unique_temp_dir();
        let runtime = test_runtime("weixin.translate-polled", &root);
        let message: WeixinWireMessage = serde_json::from_value(serde_json::json!({
            "from_user_id": " bob@im.wechat ",
            "message_id": "wx-9",
            "create_time_ms": 1_700_000_000_999_i64,
            "context_token": "ctx-polled",
            "message_type": 1,
            "message_state": 2,
            "item_list": [
                { "type": 1, "text_item": { "text": "hello bot" } },
                { "type": 2, "image_item": {} },
                { "type": 3, "voice_item": { "text": "" } }
            ]
        }))
        .unwrap();

        let normalized = normalize_polled_message(&message).unwrap();
        let inbound = translate_weixin_inbound(&Config::test_defaults(), &runtime, normalized)
            .await
            .unwrap();

        assert_eq!(inbound.channel, "weixin.translate-polled");
        assert_eq!(inbound.external_chat_id, "bob@im.wechat");
        assert_eq!(inbound.chat_kind, ConversationKind::Private);
        assert_eq!(inbound.db_chat_type, "weixin_dm");
        assert_eq!(inbound.sender_id.as_deref(), Some("bob@im.wechat"));
        assert_eq!(inbound.sender_name, "bob@im.wechat");
        assert_eq!(inbound.message_id, "wx-9");
        assert_eq!(inbound.timestamp_ms, Some(1_700_000_000_999));
        assert_eq!(inbound.text, "hello bot\n[image]\n[voice]");
        assert_eq!(inbound.reply_quote, None);
        assert!(inbound.addressed);
        assert_eq!(inbound.stored_content(), "hello bot\n[image]\n[voice]");
        assert_eq!(
            get_cached_context_token("weixin.translate-polled", "bob@im.wechat").as_deref(),
            Some("ctx-polled")
        );

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn test_translate_enforces_allow_list_and_fills_missing_message_id() {
        let root = unique_temp_dir();
        let mut runtime = test_runtime("weixin.translate-allow", &root);
        runtime.allowed_user_ids = vec!["alice@im.wechat".to_string()];
        let normalized = |sender: &str| NormalizedWeixinInbound {
            sender: sender.to_string(),
            text: "hi".to_string(),
            message_id: String::new(),
            timestamp_ms: None,
            timestamp: None,
            context_token: "ctx".to_string(),
            items: Vec::new(),
            reply_quote: None,
        };

        let cfg = Config::test_defaults();
        assert!(
            translate_weixin_inbound(&cfg, &runtime, normalized("mallory@im.wechat"))
                .await
                .is_none()
        );
        // A rejected sender's context token is not kept.
        assert_eq!(
            get_cached_context_token("weixin.translate-allow", "mallory@im.wechat"),
            None
        );

        let inbound = translate_weixin_inbound(&cfg, &runtime, normalized("alice@im.wechat"))
            .await
            .unwrap();
        assert!(uuid::Uuid::parse_str(&inbound.message_id).is_ok());
        assert_eq!(inbound.timestamp_ms, None);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn test_weixin_sender_allowed() {
        assert!(weixin_sender_allowed(&[], "anyone"));
        let allowed = vec!["alice".to_string(), "bob".to_string()];
        assert!(weixin_sender_allowed(&allowed, "bob"));
        assert!(!weixin_sender_allowed(&allowed, "carol"));
    }

    #[test]
    fn test_weixin_inbound_timestamp_ms_prefers_numeric_field() {
        assert_eq!(weixin_inbound_timestamp_ms(Some(5), Some("9")), Some(5));
        assert_eq!(
            weixin_inbound_timestamp_ms(None, Some(" 1700000000000 ")),
            Some(1_700_000_000_000)
        );
        assert_eq!(weixin_inbound_timestamp_ms(None, Some("yesterday")), None);
        assert_eq!(weixin_inbound_timestamp_ms(None, None), None);
    }

    #[test]
    fn test_weixin_reply_quote_extraction() {
        let text_item =
            |text: &str, reference: Option<WeixinWebhookRefMessage>| WeixinWebhookMessageItem {
                r#type: 1,
                text_item: Some(WeixinWebhookTextItem {
                    text: text.to_string(),
                }),
                ref_msg: reference,
                ..Default::default()
            };
        let reference = |title: &str, desc: &str, name: &str| WeixinWebhookRefMessage {
            title: title.to_string(),
            desc: desc.to_string(),
            display_name: name.to_string(),
        };

        // `desc` wins over `title`; a blank author is dropped.
        assert_eq!(
            weixin_reply_quote(&[text_item("why?", Some(reference("title", " full ", " ")))]),
            Some(ReplyQuote {
                author: None,
                text: "full".to_string(),
            })
        );
        assert_eq!(
            weixin_reply_quote(&[text_item("why?", Some(reference("title", "", "Bob")))]),
            Some(ReplyQuote {
                author: Some("Bob".to_string()),
                text: "title".to_string(),
            })
        );
        // No quote without referenced content, without text, or on a
        // non-text item.
        assert_eq!(
            weixin_reply_quote(&[text_item("why?", Some(reference("", " ", "Bob")))]),
            None
        );
        assert_eq!(
            weixin_reply_quote(&[text_item("  ", Some(reference("title", "", "")))]),
            None
        );
        assert_eq!(weixin_reply_quote(&[text_item("plain", None)]), None);
        let mut image = text_item("x", Some(reference("title", "", "")));
        image.r#type = 2;
        assert_eq!(weixin_reply_quote(&[image]), None);

        // The summary no longer embeds the quote: the pipeline prepends it.
        assert_eq!(
            summarize_weixin_items(&[text_item("why?", Some(reference("title", "", "Bob")))]),
            "why?"
        );
    }

    #[test]
    fn test_lookup_typing_ticket_honors_ttl_and_backoff() {
        let entry = |ticket: &str, next_fetch_at_ms: u64| TypingTicketCacheEntry {
            typing_ticket: ticket.to_string(),
            next_fetch_at_ms,
            retry_delay_ms: CONFIG_CACHE_INITIAL_RETRY_MS,
        };
        assert_eq!(lookup_typing_ticket(None, 10), TypingTicketLookup::Fetch);
        assert_eq!(
            lookup_typing_ticket(Some(&entry("t1", 100)), 99),
            TypingTicketLookup::Cached("t1".to_string())
        );
        assert_eq!(
            lookup_typing_ticket(Some(&entry("t1", 100)), 100),
            TypingTicketLookup::Fetch
        );
        // A recent miss is not retried on every typing refresh.
        assert_eq!(
            lookup_typing_ticket(Some(&entry("", 100)), 99),
            TypingTicketLookup::Backoff
        );
        assert_eq!(
            lookup_typing_ticket(Some(&entry("", 100)), 100),
            TypingTicketLookup::Fetch
        );
    }

    #[test]
    fn test_record_typing_ticket_miss_doubles_the_delay_up_to_the_cap() {
        let mut entries = HashMap::new();
        record_typing_ticket_miss(&mut entries, "k".to_string(), 1_000);
        let entry = entries.get("k").unwrap();
        assert_eq!(entry.typing_ticket, "");
        assert_eq!(
            entry.next_fetch_at_ms,
            1_000 + CONFIG_CACHE_INITIAL_RETRY_MS
        );
        assert_eq!(entry.retry_delay_ms, CONFIG_CACHE_INITIAL_RETRY_MS * 2);

        record_typing_ticket_miss(&mut entries, "k".to_string(), 10_000);
        let entry = entries.get("k").unwrap();
        assert_eq!(
            entry.next_fetch_at_ms,
            10_000 + CONFIG_CACHE_INITIAL_RETRY_MS * 2
        );

        for _ in 0..40 {
            record_typing_ticket_miss(&mut entries, "k".to_string(), 10_000);
        }
        assert_eq!(
            entries.get("k").unwrap().retry_delay_ms,
            CONFIG_CACHE_MAX_RETRY_MS
        );

        // An expired ticket survives a failed refresh.
        entries.insert(
            "stale".to_string(),
            TypingTicketCacheEntry {
                typing_ticket: "old".to_string(),
                next_fetch_at_ms: 0,
                retry_delay_ms: CONFIG_CACHE_INITIAL_RETRY_MS,
            },
        );
        record_typing_ticket_miss(&mut entries, "stale".to_string(), 50);
        assert_eq!(
            lookup_typing_ticket(entries.get("stale"), 51),
            TypingTicketLookup::Cached("old".to_string())
        );
    }

    #[test]
    fn test_chunk_client_id() {
        assert_eq!(chunk_client_id("delivery-1:2", 0, 1), "delivery-1:2");
        assert_eq!(chunk_client_id("delivery-1:2", 0, 3), "delivery-1:2:1");
        assert_eq!(chunk_client_id("delivery-1:2", 2, 3), "delivery-1:2:3");
    }

    #[test]
    fn test_request_body_builders() {
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(
            build_text_message_body("alice@im.wechat", "hi **there**", "ctx-1", "cid-1"),
            serde_json::json!({
                "msg": {
                    "from_user_id": "",
                    "to_user_id": "alice@im.wechat",
                    "client_id": "cid-1",
                    "message_type": 2,
                    "message_state": 2,
                    "item_list": [{
                        "type": 1,
                        "text_item": { "text": "hi **there**", "content_type": "markdown" }
                    }],
                    "context_token": "ctx-1"
                },
                "base_info": { "channel_version": version }
            })
        );

        let file_item = WeixinWebhookMessageItem {
            r#type: 4,
            file_item: Some(WeixinWebhookFileItem {
                file_name: "a.pdf".to_string(),
                len: "12".to_string(),
                media: Some(WeixinCdnMedia {
                    encrypt_query_param: "enc".to_string(),
                    aes_key: "a2V5".to_string(),
                    encrypt_type: 1,
                }),
            }),
            ..Default::default()
        };
        let body = build_item_message_body("bob", serde_json::json!(file_item), "ctx-2", "cid-2");
        assert_eq!(body["msg"]["to_user_id"], "bob");
        assert_eq!(body["msg"]["client_id"], "cid-2");
        assert_eq!(body["msg"]["context_token"], "ctx-2");
        assert_eq!(body["msg"]["message_type"], MSG_TYPE_BOT);
        assert_eq!(body["msg"]["item_list"].as_array().unwrap().len(), 1);
        let item = &body["msg"]["item_list"][0];
        assert_eq!(item["type"], 4);
        assert_eq!(item["file_item"]["file_name"], "a.pdf");
        assert_eq!(item["file_item"]["len"], "12");
        assert_eq!(item["file_item"]["media"]["encrypt_query_param"], "enc");
        assert_eq!(item["file_item"]["media"]["aes_key"], "a2V5");

        assert_eq!(
            build_send_typing_body("alice", "ticket", TYPING_STATUS_CANCEL),
            serde_json::json!({
                "ilink_user_id": "alice",
                "typing_ticket": "ticket",
                "status": 2,
                "base_info": { "channel_version": version }
            })
        );
        assert_eq!(
            build_get_config_body("alice", Some("ctx"))["context_token"],
            "ctx"
        );
        assert!(build_get_config_body("alice", Some("  "))["context_token"].is_null());
        assert!(build_get_config_body("alice", None)["context_token"].is_null());
        assert_eq!(
            build_get_updates_body("buf-1"),
            serde_json::json!({
                "get_updates_buf": "buf-1",
                "base_info": { "channel_version": version }
            })
        );
        assert_eq!(
            build_get_upload_url_body(&GetUploadUrlRequest {
                filekey: "fk",
                media_type: 3,
                to_user_id: "alice",
                rawsize: 10,
                rawfilemd5: "md5",
                filesize: 16,
                aeskey_hex: "00ff",
            }),
            serde_json::json!({
                "filekey": "fk",
                "media_type": 3,
                "to_user_id": "alice",
                "rawsize": 10,
                "rawfilemd5": "md5",
                "filesize": 16,
                "no_need_thumb": true,
                "aeskey": "00ff",
                "base_info": { "channel_version": version }
            })
        );
    }

    #[test]
    fn test_descriptor_builds_one_runtime_per_account() {
        let mut cfg = Config::test_defaults();
        cfg.data_dir = unique_temp_dir().to_string_lossy().to_string();
        cfg.channels = serde_yaml::from_str(
            r#"
weixin:
  enabled: true
  default_account: ops
  accounts:
    main:
      enabled: true
    ops:
      enabled: true
      model: "gpt-4.1"
"#,
        )
        .unwrap();

        assert_eq!(DESCRIPTOR.declaration(), &capabilities::WEIXIN);
        let runtimes = DESCRIPTOR.build(&cfg).unwrap();
        let names: Vec<&str> = runtimes.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["weixin.main", "weixin"]);
        assert_eq!(runtimes[0].model, None);
        assert_eq!(runtimes[1].model.as_deref(), Some("gpt-4.1"));
        assert_eq!(runtimes[0].summary, "Weixin adapter 'weixin.main'");
        for runtime in &runtimes {
            assert_eq!(runtime.adapter.name(), runtime.name);
            assert_eq!(
                runtime.adapter.capabilities(),
                capabilities::WEIXIN.capabilities
            );
            assert_eq!(
                runtime.adapter.chat_type_routes(),
                vec![("weixin_dm", ConversationKind::Private)]
            );
        }

        let _ = fs::remove_dir_all(cfg.data_dir);
    }

    #[tokio::test]
    async fn test_send_reply_fails_without_context_token() {
        let root = unique_temp_dir();
        let adapter = WeixinAdapter::from_runtime(&test_runtime("weixin.reply-no-token", &root));
        let err = adapter
            .send_reply("user@im.wechat", "hello", &OutboundContext::default())
            .await
            .unwrap_err();
        assert!(err.contains("context_token"), "{err}");
        let _ = fs::remove_dir_all(root);
    }

    type RecordedCalls = Arc<Mutex<Vec<(&'static str, serde_json::Value)>>>;

    /// A stand-in for the ilink API that records every request body.
    fn mock_ilink_api(calls: RecordedCalls) -> Router {
        let record = |endpoint: &'static str, reply: serde_json::Value| {
            let calls = calls.clone();
            axum::routing::post(move |Json(body): Json<serde_json::Value>| {
                let calls = calls.clone();
                let reply = reply.clone();
                async move {
                    calls.lock().unwrap().push((endpoint, body));
                    Json(reply)
                }
            })
        };
        Router::new()
            .route(
                "/ilink/bot/getconfig",
                record(
                    "getconfig",
                    serde_json::json!({ "ret": 0, "typing_ticket": "ticket-1" }),
                ),
            )
            .route(
                "/ilink/bot/sendtyping",
                record("sendtyping", serde_json::json!({ "ret": 0 })),
            )
            .route(
                "/ilink/bot/sendmessage",
                record("sendmessage", serde_json::json!({ "ret": 0 })),
            )
    }

    #[tokio::test]
    async fn test_adapter_typing_and_reply_requests_against_mock_api() {
        let calls: RecordedCalls = Arc::new(Mutex::new(Vec::new()));
        let (addr, handle) = spawn_test_server(mock_ilink_api(calls.clone())).await;

        let root = unique_temp_dir();
        let runtime = test_runtime("weixin.mock-outbound", &root);
        save_account_data(
            &root,
            "default",
            &StoredWeixinAccount {
                token: "bot-token".to_string(),
                base_url: format!("http://{addr}"),
                ..Default::default()
            },
        )
        .unwrap();
        persist_context_token(&runtime, "alice@im.wechat", "ctx-a").unwrap();
        let adapter = WeixinAdapter::from_runtime(&runtime);
        let ctx = OutboundContext::default();
        let take = || std::mem::take(&mut *calls.lock().unwrap());

        // The pipeline refreshes typing every few seconds: one getconfig,
        // then only sendtyping.
        adapter.send_typing("alice@im.wechat", &ctx).await.unwrap();
        adapter.send_typing("alice@im.wechat", &ctx).await.unwrap();
        let recorded = take();
        let endpoints: Vec<&str> = recorded.iter().map(|(endpoint, _)| *endpoint).collect();
        assert_eq!(endpoints, ["getconfig", "sendtyping", "sendtyping"]);
        assert_eq!(recorded[0].1["ilink_user_id"], "alice@im.wechat");
        assert_eq!(recorded[0].1["context_token"], "ctx-a");
        assert_eq!(recorded[1].1["typing_ticket"], "ticket-1");
        assert_eq!(recorded[1].1["status"], TYPING_STATUS_TYPING);

        // The reply cancels typing first, then sends one item per 2048 bytes.
        let line = format!("{}\n", "x".repeat(99));
        let reply = line.repeat(30);
        adapter
            .send_reply("alice@im.wechat", &reply, &ctx)
            .await
            .unwrap();
        let recorded = take();
        let endpoints: Vec<&str> = recorded.iter().map(|(endpoint, _)| *endpoint).collect();
        assert_eq!(endpoints, ["sendtyping", "sendmessage", "sendmessage"]);
        assert_eq!(recorded[0].1["status"], TYPING_STATUS_CANCEL);
        assert_eq!(recorded[0].1["typing_ticket"], "ticket-1");
        let texts: Vec<&str> = recorded[1..]
            .iter()
            .map(|(_, body)| {
                body["msg"]["item_list"][0]["text_item"]["text"]
                    .as_str()
                    .unwrap()
            })
            .collect();
        assert!(texts.iter().all(|text| text.len() <= WEIXIN_TEXT_MAX_LEN));
        assert_eq!(texts.concat(), reply);
        let client_ids: Vec<&str> = recorded[1..]
            .iter()
            .map(|(_, body)| body["msg"]["client_id"].as_str().unwrap())
            .collect();
        assert_ne!(client_ids[0], client_ids[1]);
        assert!(client_ids[0].starts_with("microclaw-weixin:"));
        for (_, body) in &recorded[1..] {
            assert_eq!(body["msg"]["to_user_id"], "alice@im.wechat");
            assert_eq!(body["msg"]["context_token"], "ctx-a");
        }

        // No typing indicator is shown now, so the next reply sends no cancel.
        adapter
            .send_reply("alice@im.wechat", "short", &ctx)
            .await
            .unwrap();
        let recorded = take();
        let endpoints: Vec<&str> = recorded.iter().map(|(endpoint, _)| *endpoint).collect();
        assert_eq!(endpoints, ["sendmessage"]);

        // A chunk passes its idempotency key to the platform as client_id.
        adapter
            .send_text_chunk("alice@im.wechat", "chunk", "delivery-9:1")
            .await
            .unwrap();
        let recorded = take();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].1["msg"]["client_id"], "delivery-9:1");

        handle.abort();
        let _ = fs::remove_dir_all(root);
    }
}
