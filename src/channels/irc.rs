use std::path::Path;
use std::sync::Arc;

use native_tls::TlsConnector as NativeTlsConnector;
use serde::Deserialize;
use tokio::io::{split, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, RwLock};
use tokio_native_tls::TlsConnector as TokioTlsConnector;
use tracing::{error, info, warn};

use crate::channels::capabilities;
use crate::channels::inbound::{process_inbound, InboundMessage};
use crate::channels::registry::{ChannelDescriptor, ChannelRuntime};
use crate::runtime::AppState;
use crate::setup_def::{ChannelFieldDef, DynamicChannelDef};
use microclaw::engine::channel::ConversationKind;
use microclaw::engine::channel_adapter::{ChannelAdapter, ChannelCapabilities};
use microclaw::protocol::text::floor_char_boundary;

/// Longest text sent in one `PRIVMSG`. An IRC line is at most 512 bytes
/// including the prefix the server adds, the command and the target.
const IRC_MAX_TEXT_LEN: usize = 380;

pub const SETUP_DEF: DynamicChannelDef = DynamicChannelDef {
    name: "irc",
    presence_keys: &["server", "nick", "channels"],
    fields: &[
        ChannelFieldDef {
            yaml_key: "server",
            label: "[experimental] IRC server (host or IP)",
            default: "",
            secret: false,
            required: true,
        },
        ChannelFieldDef {
            yaml_key: "port",
            label: "IRC port (default 6667)",
            default: "6667",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "nick",
            label: "IRC bot nick",
            default: "",
            secret: false,
            required: true,
        },
        ChannelFieldDef {
            yaml_key: "username",
            label: "IRC username (optional)",
            default: "",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "real_name",
            label: "IRC real name (optional)",
            default: "MicroClaw",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "channels",
            label: "IRC channels csv (e.g. #general,#ops)",
            default: "",
            secret: false,
            required: true,
        },
        ChannelFieldDef {
            yaml_key: "password",
            label: "IRC server password (optional)",
            default: "",
            secret: true,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "mention_required",
            label: "IRC mention required in channels (true/false)",
            default: "true",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "tls",
            label: "IRC TLS enabled (true/false)",
            default: "false",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "tls_server_name",
            label: "IRC TLS server name (optional)",
            default: "",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "tls_danger_accept_invalid_certs",
            label: "IRC TLS accept invalid certs (true/false)",
            default: "false",
            secret: false,
            required: false,
        },
        ChannelFieldDef {
            yaml_key: "model",
            label: "IRC bot model override (optional)",
            default: "",
            secret: false,
            required: false,
        },
    ],
};

fn default_irc_port() -> String {
    "6667".into()
}

fn default_irc_mention_required() -> String {
    "true".into()
}
fn default_irc_tls() -> String {
    "false".into()
}
fn default_irc_tls_danger_accept_invalid_certs() -> String {
    "false".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct IrcChannelConfig {
    pub server: String,
    #[serde(default = "default_irc_port")]
    pub port: String,
    pub nick: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub real_name: String,
    #[serde(default)]
    pub channels: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default = "default_irc_mention_required")]
    pub mention_required: String,
    #[serde(default = "default_irc_tls")]
    pub tls: String,
    #[serde(default)]
    pub tls_server_name: String,
    #[serde(default = "default_irc_tls_danger_accept_invalid_certs")]
    pub tls_danger_accept_invalid_certs: String,
}

impl IrcChannelConfig {
    fn port_u16(&self) -> u16 {
        self.port.trim().parse::<u16>().unwrap_or(6667)
    }

    fn username_or_nick(&self) -> String {
        let username = self.username.trim();
        if username.is_empty() {
            self.nick.trim().to_string()
        } else {
            username.to_string()
        }
    }

    fn real_name_or_default(&self) -> String {
        let real_name = self.real_name.trim();
        if real_name.is_empty() {
            "MicroClaw".to_string()
        } else {
            real_name.to_string()
        }
    }

    fn channel_list(&self) -> Vec<String> {
        self.channels
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string)
            .collect()
    }

    fn mention_required_bool(&self) -> bool {
        parse_bool_str(&self.mention_required, true)
    }

    fn tls_enabled(&self) -> bool {
        parse_bool_str(&self.tls, false)
    }

    fn tls_server_name_or_server(&self) -> String {
        let name = self.tls_server_name.trim();
        if name.is_empty() {
            self.server.trim().to_string()
        } else {
            name.to_string()
        }
    }

    fn tls_danger_accept_invalid_certs_bool(&self) -> bool {
        parse_bool_str(&self.tls_danger_accept_invalid_certs, false)
    }
}

pub struct IrcAdapter {
    command_tx: Arc<RwLock<Option<mpsc::UnboundedSender<String>>>>,
    message_max_len: usize,
}

impl IrcAdapter {
    pub fn new(message_max_len: usize) -> Self {
        Self {
            command_tx: Arc::new(RwLock::new(None)),
            message_max_len,
        }
    }

    async fn set_command_tx(&self, tx: mpsc::UnboundedSender<String>) {
        *self.command_tx.write().await = Some(tx);
    }

    async fn clear_command_tx(&self) {
        *self.command_tx.write().await = None;
    }

    async fn send_raw(&self, line: String) -> Result<(), String> {
        let tx = self.command_tx.read().await.clone();
        let Some(tx) = tx else {
            return Err("IRC adapter is not connected".to_string());
        };
        tx.send(line)
            .map_err(|_| "IRC connection writer is not available".to_string())
    }
}

#[async_trait::async_trait]
impl ChannelAdapter for IrcAdapter {
    fn name(&self) -> &str {
        "irc"
    }

    fn capabilities(&self) -> ChannelCapabilities {
        capabilities::IRC.capabilities
    }

    fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)> {
        vec![
            ("irc_group", ConversationKind::Group),
            ("irc_dm", ConversationKind::Private),
        ]
    }

    /// Tool and scheduler sends are stored as one outbox row per native
    /// message, so a retry resumes at the message that failed.
    fn text_chunk_limit_bytes(&self) -> Option<usize> {
        Some(self.message_max_len.max(32))
    }

    async fn send_text(&self, external_chat_id: &str, text: &str) -> Result<(), String> {
        let sanitized = sanitize_irc_text(text);
        for chunk in split_irc_text(&sanitized, self.message_max_len.max(32)) {
            self.send_raw(format!("PRIVMSG {} :{}", external_chat_id, chunk))
                .await?;
        }
        Ok(())
    }

    async fn send_reply_tracked(
        &self,
        external_chat_id: &str,
        text: &str,
        _ctx: &microclaw::engine::channel_adapter::OutboundContext,
        _delivery_id: &str,
    ) -> Result<(), microclaw::engine::channel_adapter::PartialDelivery> {
        let parts = split_irc_text(&sanitize_irc_text(text), self.message_max_len.max(32));
        microclaw::engine::channel_adapter::send_parts_in_order(parts, |_, part| async move {
            self.send_raw(format!("PRIVMSG {} :{}", external_chat_id, part))
                .await
        })
        .await
    }

    async fn send_attachment(
        &self,
        _external_chat_id: &str,
        _file_path: &Path,
        _caption: Option<&str>,
    ) -> Result<String, String> {
        Err("attachments not supported for irc".to_string())
    }
}

/// Registry entry: one runtime when a server and a nick are configured. The
/// `experimental: true` opt-in is enforced by the registry before `build`.
pub struct IrcChannel;

pub static DESCRIPTOR: IrcChannel = IrcChannel;

impl ChannelDescriptor for IrcChannel {
    fn declaration(&self) -> &'static capabilities::ChannelDeclaration {
        &capabilities::IRC
    }

    fn build(&self, config: &crate::config::Config) -> Result<Vec<ChannelRuntime>, String> {
        let Some(cfg) = config.channel_config::<IrcChannelConfig>("irc") else {
            return Ok(Vec::new());
        };
        if cfg.server.trim().is_empty() || cfg.nick.trim().is_empty() {
            return Ok(Vec::new());
        }
        let adapter = Arc::new(IrcAdapter::new(IRC_MAX_TEXT_LEN));
        let connection = adapter.clone();
        Ok(vec![ChannelRuntime::new(
            "irc",
            adapter,
            "IRC bot (experimental)",
            move |state| async move { start_irc_bot(state, connection).await },
        )
        .with_model(cfg.model)])
    }
}

pub async fn start_irc_bot(app_state: Arc<AppState>, adapter: Arc<IrcAdapter>) {
    let cfg: IrcChannelConfig = match app_state.config.channel_config("irc") {
        Some(c) => c,
        None => {
            error!("IRC channel not configured");
            return;
        }
    };

    let server = cfg.server.trim().to_string();
    let nick = cfg.nick.trim().to_string();
    if server.is_empty() || nick.is_empty() {
        error!("IRC channel requires non-empty server and nick");
        return;
    }

    let reconnect_delay = std::time::Duration::from_secs(5);
    loop {
        if let Err(e) = run_irc_connection(app_state.clone(), adapter.clone(), cfg.clone()).await {
            warn!("IRC connection ended: {e}");
        }
        adapter.clear_command_tx().await;
        tokio::time::sleep(reconnect_delay).await;
    }
}

async fn run_irc_connection(
    app_state: Arc<AppState>,
    adapter: Arc<IrcAdapter>,
    cfg: IrcChannelConfig,
) -> Result<(), String> {
    let addr = format!("{}:{}", cfg.server.trim(), cfg.port_u16());
    info!(
        "IRC: connecting to {} ({})",
        addr,
        if cfg.tls_enabled() { "tls" } else { "plain" }
    );
    let tcp_stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| format!("IRC connect failed for {addr}: {e}"))?;

    let stream: BoxedIo = if cfg.tls_enabled() {
        let mut builder = NativeTlsConnector::builder();
        builder.danger_accept_invalid_certs(cfg.tls_danger_accept_invalid_certs_bool());
        let connector = builder
            .build()
            .map_err(|e| format!("IRC TLS connector init failed: {e}"))?;
        let connector = TokioTlsConnector::from(connector);
        let server_name = cfg.tls_server_name_or_server();
        let tls_stream = connector
            .connect(&server_name, tcp_stream)
            .await
            .map_err(|e| format!("IRC TLS handshake failed: {e}"))?;
        Box::new(tls_stream)
    } else {
        Box::new(tcp_stream)
    };

    let (read_half, mut write_half) = split(stream);
    let mut lines = BufReader::new(read_half).lines();

    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    adapter.set_command_tx(tx.clone()).await;

    let writer = tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            write_half
                .write_all(line.as_bytes())
                .await
                .map_err(|e| format!("IRC write failed: {e}"))?;
            write_half
                .write_all(b"\r\n")
                .await
                .map_err(|e| format!("IRC write failed: {e}"))?;
        }
        Ok::<(), String>(())
    });

    if let Some(pass) = cfg
        .password
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let _ = tx.send(format!("PASS {pass}"));
    }
    let _ = tx.send(format!("NICK {}", cfg.nick.trim()));
    let _ = tx.send(format!(
        "USER {} 0 * :{}",
        cfg.username_or_nick(),
        sanitize_irc_text(&cfg.real_name_or_default())
    ));

    let bot_username = app_state.config.bot_username_for_channel("irc");
    let mut joined_channels = false;
    while let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
        let line = line.trim_end_matches('\r').to_string();

        if let Some(payload) = line.strip_prefix("PING ") {
            let _ = tx.send(format!("PONG {payload}"));
            continue;
        }

        let Some(msg) = parse_irc_line(&line) else {
            continue;
        };

        if msg.command == "001" && !joined_channels {
            joined_channels = true;
            for channel in cfg.channel_list() {
                let _ = tx.send(format!("JOIN {channel}"));
            }
            continue;
        }

        if msg.command == "433" {
            return Err("IRC nick already in use".to_string());
        }

        if msg.command != "PRIVMSG" {
            continue;
        }

        let Some(prefix) = msg.prefix else {
            continue;
        };
        let Some(sender_nick) = nick_from_prefix(prefix) else {
            continue;
        };
        if sender_nick.eq_ignore_ascii_case(cfg.nick.trim()) {
            continue;
        }

        let Some(target) = msg.params.first().copied() else {
            continue;
        };
        let text = msg.trailing.unwrap_or("").trim().to_string();
        if text.is_empty() {
            continue;
        }

        let inbound = translate_irc_privmsg(&cfg, &bot_username, sender_nick, target, &text);
        let state = app_state.clone();
        tokio::spawn(async move {
            process_inbound(state, inbound).await;
        });
    }

    drop(tx);
    match writer.await {
        Ok(Ok(())) => Err("IRC read stream ended".to_string()),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(format!("IRC writer join error: {e}")),
    }
}

type BoxedIo = Box<dyn AsyncReadWrite + Unpin + Send>;
trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

/// Translate one IRC `PRIVMSG` into the channel-neutral inbound message.
///
/// A message to a channel target (`#room`) is a group chat addressed to the
/// bot only when it mentions the nick (unless `mention_required` is off); a
/// message to the bot's own nick is a private chat with the sender. IRC has
/// no message ids or timestamps, so there is nothing to dedupe on.
fn translate_irc_privmsg(
    cfg: &IrcChannelConfig,
    bot_username: &str,
    sender_nick: &str,
    target: &str,
    text: &str,
) -> InboundMessage {
    let is_group = is_irc_channel_target(target);
    let external_chat_id = if is_group { target } else { sender_nick };
    let addressed =
        !is_group || !cfg.mention_required_bool() || is_irc_mention(text, cfg.nick.trim());
    InboundMessage {
        chat_kind: if is_group {
            ConversationKind::Group
        } else {
            ConversationKind::Private
        },
        chat_title: Some(format!("irc-{external_chat_id}")),
        sender_id: Some(sender_nick.to_string()),
        addressed,
        bot_username: bot_username.to_string(),
        ..InboundMessage::text_message(
            "irc",
            external_chat_id,
            if is_group { "irc_group" } else { "irc_dm" },
            sender_nick,
            "",
            text.trim(),
        )
    }
}

fn parse_bool_str(raw: &str, default_value: bool) -> bool {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => default_value,
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => default_value,
    }
}

fn sanitize_irc_text(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\r' | '\n' | '\0' => ' ',
            _ => c,
        })
        .collect()
}

fn split_irc_text(text: &str, max_len: usize) -> Vec<String> {
    if text.len() <= max_len {
        return vec![text.to_string()];
    }

    let mut chunks = Vec::new();
    let mut remaining = text;
    while !remaining.is_empty() {
        if remaining.len() <= max_len {
            chunks.push(remaining.to_string());
            break;
        }

        let boundary = floor_char_boundary(remaining, max_len.min(remaining.len()));
        let candidate = &remaining[..boundary];
        let split_at = candidate
            .rfind('\n')
            .or_else(|| candidate.rfind(char::is_whitespace))
            .filter(|idx| *idx > 0)
            .unwrap_or(boundary);

        let chunk = remaining[..split_at]
            .trim_end_matches(char::is_whitespace)
            .to_string();
        if !chunk.is_empty() {
            chunks.push(chunk);
        }

        remaining = remaining[split_at..].trim_start_matches(char::is_whitespace);
    }

    chunks
}

fn is_irc_channel_target(target: &str) -> bool {
    target.starts_with(['#', '&', '+', '!'])
}

fn is_irc_mention(text: &str, nick: &str) -> bool {
    let n = nick.trim().to_ascii_lowercase();
    if n.is_empty() {
        return false;
    }
    let t = text.trim().to_ascii_lowercase();
    t.starts_with(&format!("{n}:"))
        || t.starts_with(&format!("{n},"))
        || t == n
        || t.contains(&format!("@{n}"))
        || t.contains(&n)
}

struct ParsedIrcMessage<'a> {
    prefix: Option<&'a str>,
    command: &'a str,
    params: Vec<&'a str>,
    trailing: Option<&'a str>,
}

fn parse_irc_line(line: &str) -> Option<ParsedIrcMessage<'_>> {
    let mut rest = line.trim();
    if rest.is_empty() {
        return None;
    }

    let mut prefix = None;
    if let Some(body) = rest.strip_prefix(':') {
        let space = body.find(' ')?;
        prefix = Some(&body[..space]);
        rest = body[space + 1..].trim_start();
    }

    let (head, trailing) = if let Some(idx) = rest.find(" :") {
        (&rest[..idx], Some(&rest[idx + 2..]))
    } else {
        (rest, None)
    };

    let mut it = head.split_whitespace();
    let command = it.next()?;
    let params = it.collect::<Vec<_>>();

    Some(ParsedIrcMessage {
        prefix,
        command,
        params,
        trailing,
    })
}

fn nick_from_prefix(prefix: &str) -> Option<&str> {
    let nick = prefix.split('!').next().unwrap_or(prefix).trim();
    if nick.is_empty() {
        None
    } else {
        Some(nick)
    }
}

/// Contract-test fixture: a sample platform event run through this channel's
/// own translation (see `channels/contract_tests.rs`).
#[cfg(test)]
pub(crate) fn contract_inbound(
    sample: &crate::channels::contract_tests::ContractSample,
) -> Option<InboundMessage> {
    use crate::channels::contract_tests::BOT_NAME;
    let cfg: IrcChannelConfig =
        serde_yaml::from_str(&format!("server: irc.example.invalid\nnick: {BOT_NAME}\n"))
            .expect("irc config");
    let text = if sample.group && sample.mention {
        format!("{BOT_NAME}: {}", sample.text)
    } else {
        sample.text.clone()
    };
    let target = if sample.group { "#team" } else { BOT_NAME };
    Some(translate_irc_privmsg(
        &cfg, BOT_NAME, "alice", target, &text,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_irc_line_privmsg() {
        let parsed = parse_irc_line(":alice!u@h PRIVMSG #room :hello world").unwrap();
        assert_eq!(parsed.command, "PRIVMSG");
        assert_eq!(parsed.params, vec!["#room"]);
        assert_eq!(parsed.trailing, Some("hello world"));
        assert_eq!(parsed.prefix, Some("alice!u@h"));
    }

    #[test]
    fn test_nick_from_prefix() {
        assert_eq!(nick_from_prefix("alice!u@h"), Some("alice"));
        assert_eq!(nick_from_prefix("server"), Some("server"));
    }

    #[test]
    fn test_split_irc_text_prefers_word_boundary() {
        let input = "alpha beta gamma delta epsilon";
        let chunks = split_irc_text(input, 12);
        assert_eq!(chunks, vec!["alpha beta", "gamma delta", "epsilon"]);
    }

    #[test]
    fn test_split_irc_text_falls_back_to_hard_split_for_long_word() {
        let input = "supercalifragilisticexpialidocious";
        let chunks = split_irc_text(input, 8);
        assert_eq!(
            chunks,
            vec!["supercal", "ifragili", "sticexpi", "alidocio", "us"]
        );
    }

    fn irc_config(yaml: &str) -> IrcChannelConfig {
        serde_yaml::from_str(yaml).expect("irc config")
    }

    #[test]
    fn config_ignores_the_experimental_opt_in_key() {
        let cfg = irc_config("experimental: true\nserver: irc.example.invalid\nnick: claw\n");
        assert_eq!(cfg.server, "irc.example.invalid");
        assert_eq!(cfg.nick, "claw");
        assert!(cfg.mention_required_bool());
    }

    #[test]
    fn setup_labels_mark_the_channel_experimental() {
        assert!(SETUP_DEF.fields[0].label.starts_with("[experimental] "));
    }

    #[test]
    fn adapter_declares_the_table_capabilities() {
        let adapter = IrcAdapter::new(IRC_MAX_TEXT_LEN);
        assert_eq!(adapter.capabilities(), capabilities::IRC.capabilities);
        assert_eq!(
            capabilities::IRC.capabilities.max_text_len,
            Some(IRC_MAX_TEXT_LEN)
        );
    }

    #[test]
    fn translate_channel_message_with_a_mention() {
        let cfg = irc_config("server: s\nnick: Claw\n");
        let msg = translate_irc_privmsg(&cfg, "claw-bot", "alice", "#room", " claw: hello ");
        assert_eq!(msg.channel, "irc");
        assert_eq!(msg.external_chat_id, "#room");
        assert_eq!(msg.chat_kind, ConversationKind::Group);
        assert_eq!(msg.db_chat_type, "irc_group");
        assert_eq!(msg.chat_title.as_deref(), Some("irc-#room"));
        assert_eq!(msg.sender_id.as_deref(), Some("alice"));
        assert_eq!(msg.sender_name, "alice");
        assert_eq!(msg.message_id, "");
        assert_eq!(msg.timestamp_ms, None);
        assert_eq!(msg.text, "claw: hello");
        assert!(msg.addressed);
        assert_eq!(msg.thread, None);
        assert_eq!(msg.fallback_chat_id, None);
        assert_eq!(msg.bot_username, "claw-bot");
    }

    #[test]
    fn translate_channel_message_without_a_mention_is_not_addressed() {
        let cfg = irc_config("server: s\nnick: claw\n");
        let msg = translate_irc_privmsg(&cfg, "claw", "alice", "#room", "lunch?");
        assert!(!msg.addressed);

        let cfg = irc_config("server: s\nnick: claw\nmention_required: \"false\"\n");
        let msg = translate_irc_privmsg(&cfg, "claw", "alice", "#room", "lunch?");
        assert!(msg.addressed);
    }

    #[test]
    fn translate_private_message_replies_to_the_sender() {
        let cfg = irc_config("server: s\nnick: claw\n");
        let msg = translate_irc_privmsg(&cfg, "claw", "alice", "claw", "hi");
        assert_eq!(msg.external_chat_id, "alice");
        assert_eq!(msg.chat_kind, ConversationKind::Private);
        assert_eq!(msg.db_chat_type, "irc_dm");
        assert_eq!(msg.chat_title.as_deref(), Some("irc-alice"));
        assert!(msg.addressed);
    }

    #[tokio::test]
    async fn send_text_splits_at_the_adapter_limit_and_strips_newlines() {
        let adapter = IrcAdapter::new(32);
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        adapter.set_command_tx(tx).await;
        adapter
            .send_text("#room", "alpha beta gamma delta\nepsilon zeta eta theta")
            .await
            .unwrap();
        adapter.clear_command_tx().await;
        let mut lines = Vec::new();
        while let Some(line) = rx.recv().await {
            lines.push(line);
        }
        assert_eq!(
            lines,
            [
                "PRIVMSG #room :alpha beta gamma delta epsilon",
                "PRIVMSG #room :zeta eta theta"
            ]
        );
        assert!(adapter.send_text("#room", "x").await.is_err());
    }
}
