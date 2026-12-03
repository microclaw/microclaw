use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;

use crate::engine::internal::channels::channel::ConversationKind;

/// What a channel can do. The inbound pipeline drives progress updates,
/// approval prompts and diff messages from this declaration instead of
/// per-channel code, and the published capability matrix is generated from
/// the same values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChannelCapabilities {
    /// A sent message can be edited in place (`edit_text`).
    pub edit_message: bool,
    /// Interactive buttons or cards (`send_buttons` / `answer_button`).
    pub buttons: bool,
    /// File attachments (`send_attachment`).
    pub send_file: bool,
    /// Threads or topics: a reply can be routed into the inbound thread.
    pub threads: bool,
    /// The quoted message of an inbound reply is forwarded to the agent.
    pub reply_quote: bool,
    /// A "typing…" indicator (`send_typing`).
    pub typing_indicator: bool,
    /// A message can be pinned and unpinned (`pin` / `unpin`).
    pub pin: bool,
    /// `send_text_chunk` passes the idempotency key to the platform, so a
    /// retried chunk is not delivered twice.
    pub idempotent_send: bool,
    /// Longest text accepted in one native message, as the platform counts
    /// it. `None` = no practical limit.
    pub max_text_len: Option<usize>,
}

/// Where an outbound action belongs inside a chat: the thread/topic the
/// inbound message arrived in and the message it answers. Both are the
/// platform's own identifiers, opaque to the pipeline.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundContext {
    pub thread: Option<String>,
    pub reply_to_message_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonStyle {
    Primary,
    Success,
    Danger,
}

/// One button of an interactive prompt. `id` comes back verbatim in the
/// platform's button callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelButton {
    pub id: String,
    pub label: String,
    pub style: ButtonStyle,
}

/// The platform handle of a button tap, used to acknowledge it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ButtonTapHandle {
    pub external_chat_id: String,
    /// The message that carried the buttons, when the platform reports it.
    pub message_id: Option<String>,
    /// Platform callback token (Telegram callback query id, Discord
    /// `interaction_id:token`, Slack `response_url`, …).
    pub callback_token: Option<String>,
}

/// One part of a reply that was split for the platform, and whether the
/// platform accepted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyPart {
    pub text: String,
    pub delivered: bool,
}

/// A reply that did not fully reach the platform: every part in order, with
/// what arrived. The pipeline stores the parts in the delivery outbox so a
/// retry sends only the missing ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialDelivery {
    pub error: String,
    pub parts: Vec<ReplyPart>,
}

impl PartialDelivery {
    /// The whole reply as one undelivered part (a channel that does not
    /// split, or does not know how far it got).
    pub fn nothing_delivered(text: &str, error: String) -> Self {
        Self {
            error,
            parts: vec![ReplyPart {
                text: text.to_string(),
                delivered: false,
            }],
        }
    }

    pub fn delivered_parts(&self) -> usize {
        self.parts.iter().filter(|part| part.delivered).count()
    }
}

/// Send `parts` in order with `send(index, part)`, stopping at the first
/// failure so the parts stay in order, and report what arrived.
pub async fn send_parts_in_order<F, Fut>(
    parts: Vec<String>,
    mut send: F,
) -> Result<(), PartialDelivery>
where
    F: FnMut(usize, String) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    for index in 0..parts.len() {
        if let Err(error) = send(index, parts[index].clone()).await {
            return Err(PartialDelivery {
                error,
                parts: parts
                    .into_iter()
                    .enumerate()
                    .map(|(i, text)| ReplyPart {
                        text,
                        delivered: i < index,
                    })
                    .collect(),
            });
        }
    }
    Ok(())
}

fn unsupported(adapter: &str, action: &str) -> String {
    format!("{action} is not supported for {adapter}")
}

#[async_trait]
pub trait ChannelAdapter: Send + Sync {
    /// Unique name: "telegram", "discord", "slack", "web"
    fn name(&self) -> &str;

    /// What this channel can do. An optional action below is only called
    /// when the matching capability is declared.
    fn capabilities(&self) -> ChannelCapabilities {
        ChannelCapabilities::default()
    }

    /// DB chat_type strings this adapter handles + whether each is private/group.
    fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)>;

    /// Whether this channel stores messages only (no external delivery). Web = true.
    fn is_local_only(&self) -> bool {
        false
    }

    /// Whether chats on this channel can operate on other chats. Web = false.
    fn allows_cross_chat(&self) -> bool {
        true
    }

    /// Send text to external chat. Called by deliver_and_store_bot_message.
    async fn send_text(&self, external_chat_id: &str, text: &str) -> Result<(), String>;

    /// Maximum UTF-8 byte length for one native text item. When present, the
    /// shared delivery pipeline persists and sends chunks independently.
    fn text_chunk_limit_bytes(&self) -> Option<usize> {
        None
    }

    /// Optional pacing between consecutive chunks of one logical message.
    fn text_chunk_delay(&self) -> Option<std::time::Duration> {
        None
    }

    /// Send one already-split chunk. Channels with native idempotency support
    /// should use `idempotency_key` as their request/client message id.
    async fn send_text_chunk(
        &self,
        external_chat_id: &str,
        text: &str,
        _idempotency_key: &str,
    ) -> Result<(), String> {
        self.send_text(external_chat_id, text).await
    }

    /// Send file attachment. Default: not supported.
    async fn send_attachment(
        &self,
        _external_chat_id: &str,
        _file_path: &Path,
        _caption: Option<&str>,
    ) -> Result<String, String> {
        Err(format!("attachments not supported for {}", self.name()))
    }

    /// Deliver a finished agent reply into the conversation the inbound
    /// message came from (thread, reply-to, platform formatting, splitting).
    /// `Err` means at least one part did not reach the platform; the caller
    /// queues the reply in the delivery outbox.
    async fn send_reply(
        &self,
        external_chat_id: &str,
        text: &str,
        _ctx: &OutboundContext,
    ) -> Result<(), String> {
        self.send_text(external_chat_id, text).await
    }

    /// `send_reply`, reporting on failure which parts of a split reply did
    /// arrive. A channel with a text limit implements this (usually with
    /// [`send_parts_in_order`]) so the outbox resumes at the failed part
    /// instead of sending the delivered ones again. Part `n` (1-based) has
    /// the idempotency key `{delivery_id}:{n}`, the same key the outbox
    /// passes to `send_text_chunk` when it retries that part. Default: all
    /// or nothing.
    async fn send_reply_tracked(
        &self,
        external_chat_id: &str,
        text: &str,
        ctx: &OutboundContext,
        _delivery_id: &str,
    ) -> Result<(), PartialDelivery> {
        self.send_reply(external_chat_id, text, ctx)
            .await
            .map_err(|error| PartialDelivery::nothing_delivered(text, error))
    }

    /// Send one short plain message (command reply, progress line, notice)
    /// and return the platform message id when the channel can edit it later.
    async fn send_notice(
        &self,
        external_chat_id: &str,
        text: &str,
        _ctx: &OutboundContext,
    ) -> Result<Option<String>, String> {
        self.send_text(external_chat_id, text).await.map(|_| None)
    }

    /// Replace the text of a message sent by `send_notice` / `send_buttons`.
    /// Capability: `edit_message`.
    async fn edit_text(
        &self,
        _external_chat_id: &str,
        _message_id: &str,
        _text: &str,
    ) -> Result<(), String> {
        Err(unsupported(self.name(), "edit_text"))
    }

    /// How many times the platform lets one message be edited, when it
    /// limits that. The pipeline keeps the last edit for the final state.
    fn max_edits_per_message(&self) -> Option<u32> {
        None
    }

    /// Send `text` with one row of buttons. Capability: `buttons`.
    async fn send_buttons(
        &self,
        _external_chat_id: &str,
        _text: &str,
        _buttons: &[ChannelButton],
        _ctx: &OutboundContext,
    ) -> Result<Option<String>, String> {
        Err(unsupported(self.name(), "send_buttons"))
    }

    /// Acknowledge a button tap: stop the platform's spinner and replace the
    /// button message with `ack_text` so it cannot be tapped twice.
    /// Capability: `buttons`.
    async fn answer_button(&self, _tap: &ButtonTapHandle, _ack_text: &str) -> Result<(), String> {
        Ok(())
    }

    /// Show the typing indicator once; the pipeline repeats the call while a
    /// turn runs. Capability: `typing_indicator`.
    async fn send_typing(
        &self,
        _external_chat_id: &str,
        _ctx: &OutboundContext,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Pin a message without notifying. Capability: `pin`.
    async fn pin(&self, _external_chat_id: &str, _message_id: &str) -> Result<(), String> {
        Err(unsupported(self.name(), "pin"))
    }

    /// Unpin a message pinned by `pin`. Capability: `pin`.
    async fn unpin(&self, _external_chat_id: &str, _message_id: &str) -> Result<(), String> {
        Err(unsupported(self.name(), "unpin"))
    }

    /// Send a synthesized voice reply (voice round-trip). Default: a plain
    /// file attachment.
    async fn send_voice(
        &self,
        external_chat_id: &str,
        audio_path: &Path,
        _ctx: &OutboundContext,
    ) -> Result<(), String> {
        self.send_attachment(external_chat_id, audio_path, None)
            .await
            .map(|_| ())
    }

    /// Deliver the final reply as a platform-native streamed message while
    /// draining the turn's replayed events. `None` = this channel does not
    /// stream, and the pipeline calls `send_reply`.
    async fn send_reply_streaming(
        &self,
        _external_chat_id: &str,
        _text: &str,
        _ctx: &OutboundContext,
        _events: &mut tokio::sync::mpsc::UnboundedReceiver<crate::engine::agent_engine::AgentEvent>,
    ) -> Option<Result<(), String>> {
        None
    }
}

/// A message the runtime itself puts in front of a chat's main agent, for
/// example the result of a background sub-agent run. The host answers it
/// through the same turn queue a user message takes (folded into a running
/// turn, or its own turn whose reply is delivered normally).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatFollowUp {
    /// Channel name the chat lives on (`ToolAuthContext::caller_channel`).
    pub channel: String,
    pub chat_id: i64,
    /// Sender label stored with the message. Never a person's name: the
    /// message is not attributed to a member (no sender record).
    pub sender_name: String,
    /// What the main agent is asked to look at.
    pub content: String,
    /// The person the follow-up answers (the requester of the work), if
    /// known. The turn acts for them.
    pub sender_id: Option<String>,
    /// The requester was not an operator: operator-only tools stay refused.
    pub restricted: bool,
}

/// `ChatFollowUp::sender_name` of a finished sub-agent run's report.
pub const SUBAGENT_REPORT_SENDER: &str = "sub-agent report";

/// Host callback that answers a [`ChatFollowUp`]. It must not block: spawn
/// the work.
pub type FollowUpHandler = Arc<dyn Fn(ChatFollowUp) + Send + Sync>;

/// Host callback that delivers a watchdog alert to chats (the Server sends
/// it to the chat and the control chat, with buttons). It must not block:
/// spawn the work. The `i64` is how often the alert fired in its window.
pub type AlertHandler = Arc<dyn Fn(crate::engine::alerts::Alert, i64) + Send + Sync>;

#[derive(Default)]
pub struct ChannelRegistry {
    adapters: HashMap<String, Arc<dyn ChannelAdapter>>,
    /// Set once by the host that can run follow-up turns (the Server).
    follow_up: std::sync::OnceLock<FollowUpHandler>,
    /// Set once by the host that delivers watchdog alerts to chats.
    alert: std::sync::OnceLock<AlertHandler>,
    /// "slack_dm" -> "slack", "telegram_private" -> "telegram", etc.
    type_to_channel: HashMap<String, String>,
    /// "slack_dm" -> Private, "group" -> Group, etc.
    type_to_conversation: HashMap<String, ConversationKind>,
    /// Outbound message guardrail mode, applied in
    /// `deliver_and_store_bot_message`. Set once at startup; defaults to `Off`.
    output_guardrail: crate::protocol::redact::OutputGuardrailMode,
}

impl ChannelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the outbound message guardrail mode (applied at delivery).
    pub fn set_output_guardrail(&mut self, mode: crate::protocol::redact::OutputGuardrailMode) {
        self.output_guardrail = mode;
    }

    /// The configured outbound guardrail mode.
    pub fn output_guardrail(&self) -> crate::protocol::redact::OutputGuardrailMode {
        self.output_guardrail
    }

    pub fn register(&mut self, adapter: Arc<dyn ChannelAdapter>) {
        let name = adapter.name().to_string();
        for (chat_type, kind) in adapter.chat_type_routes() {
            self.type_to_channel
                .insert(chat_type.to_string(), name.clone());
            self.type_to_conversation
                .insert(chat_type.to_string(), kind);
        }
        self.adapters.insert(name, adapter);
    }

    pub fn get(&self, name: &str) -> Option<&Arc<dyn ChannelAdapter>> {
        self.adapters.get(name)
    }

    /// Resolve only the channel name and conversation kind (without needing the adapter).
    pub fn resolve_routing(&self, db_chat_type: &str) -> Option<(&str, ConversationKind)> {
        let channel_name = self.type_to_channel.get(db_chat_type)?;
        let kind = self.type_to_conversation.get(db_chat_type)?;
        Some((channel_name.as_str(), *kind))
    }

    /// Install the host's follow-up handler. Only the first call wins;
    /// returns whether this one did.
    pub fn set_follow_up_handler(&self, handler: FollowUpHandler) -> bool {
        self.follow_up.set(handler).is_ok()
    }

    /// Install the host's alert handler. Only the first call wins.
    pub fn set_alert_handler(&self, handler: AlertHandler) -> bool {
        self.alert.set(handler).is_ok()
    }

    /// Hand an alert to the host. Returns `false` when no handler is
    /// installed (the alert is then only logged and stored).
    pub fn dispatch_alert(&self, alert: crate::engine::alerts::Alert, count: i64) -> bool {
        match self.alert.get() {
            Some(handler) => {
                handler(alert, count);
                true
            }
            None => false,
        }
    }

    /// Hand a follow-up to the host. Returns `false` when no host handler is
    /// installed (an embedded runtime without chat channels).
    pub fn dispatch_follow_up(&self, follow_up: ChatFollowUp) -> bool {
        match self.follow_up.get() {
            Some(handler) => {
                handler(follow_up);
                true
            }
            None => false,
        }
    }
}
