//! The one inbound pipeline.
//!
//! A channel adapter does two things: it translates a platform event into an
//! [`InboundMessage`] and it implements the outbound actions of
//! [`ChannelAdapter`]. Everything between — duplicate and pre-start drops,
//! slash commands, chat resolution, storage, group mention gating, the turn
//! queue, the typing indicator, the agent run with its event tap, the
//! progress heartbeat, file-diff messages, the approval prompt, final reply
//! delivery with the outbox fallback, bot-message storage and the
//! queued-message rerun (which delivers its reply the same way) — happens
//! here, once, for every channel.
//!
//! Progress updates, approval buttons and diff messages are driven by the
//! adapter's declared [`ChannelCapabilities`], never by the channel's name.

use std::sync::Arc;
use std::time::Duration;

use tracing::{debug, error, info, warn};

use crate::agent_engine::{
    process_with_agent_with_events_guarded, should_suppress_user_error, AgentEvent,
    AgentRequestContext,
};
use crate::channels::event_tap::{
    mid_turn_injection_ack_text, progress_updates_settings, DiffEmit, EventTap, InjectionAck,
    ProgressConfig, ProgressEmit, TapOptions,
};
use crate::channels::startup_guard::{
    should_drop_pre_start_message, should_drop_recent_duplicate_message,
};
use crate::chat_commands::{
    handle_chat_command_from, is_slash_command, maybe_handle_plugin_command,
    unknown_command_response,
};
use crate::chat_turn_queue::PendingMessage;
use crate::runtime::AppState;
use crate::tools::ToolAuthContext;
use microclaw::engine::channel::ConversationKind;
use microclaw::engine::channel_adapter::{
    ButtonStyle, ButtonTapHandle, ChannelAdapter, ChannelButton, ChannelCapabilities, ChatFollowUp,
    OutboundContext, SUBAGENT_REPORT_SENDER,
};
use microclaw::engine::storage::db::{call_blocking, StoredMessage};
use microclaw::engine::turn_scope::{TurnActor, TurnScope};

/// Senders of messages queued behind a running turn, per chat: the rerun
/// that answers them acts for the last sender, and as a non-operator when
/// any of them is one (`operators`).
static QUEUED_SENDERS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(String, i64), TurnActor>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn note_queued_sender(channel: &str, chat_id: i64, actor: &TurnActor) {
    let mut map = QUEUED_SENDERS.lock().unwrap_or_else(|e| e.into_inner());
    let entry = map
        .entry((channel.to_string(), chat_id))
        .or_insert_with(|| TurnActor::operator(None));
    entry.sender_id = actor.sender_id.clone();
    entry.operator = entry.operator && actor.operator;
}

fn take_queued_actor(channel: &str, chat_id: i64) -> Option<TurnActor> {
    QUEUED_SENDERS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(channel.to_string(), chat_id))
}

/// Append the usage footer to a reply so that it stays in the last chunk
/// when the channel splits long replies (`max_text_len`).
fn with_usage_footer(reply: &str, footer: &str, max_text_len: Option<usize>) -> String {
    let full = microclaw::engine::budget::append_footer(reply, footer);
    let Some(max) = max_text_len else {
        return full;
    };
    let chunks = microclaw::protocol::text::split_text(reply.trim_end(), max);
    let last = chunks.last().map(String::len).unwrap_or(0);
    let tail = full.len() - reply.trim_end().len();
    if last + tail <= max {
        full
    } else {
        // The last chunk is full: keep the footer on one line right after
        // it rather than on a blank-line-separated chunk of its own.
        format!("{}\n— {footer}", reply.trim_end())
    }
}

/// Seconds between typing-indicator refreshes while a turn runs.
const TYPING_REFRESH_SECS: u64 = 4;

/// Sent when a turn ends without any visible text.
pub const EMPTY_REPLY_FALLBACK: &str =
    "I couldn't produce a visible reply after an automatic retry. Please try again.";

/// An image the model should see with this message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundImage {
    pub base64: String,
    pub media_type: String,
}

/// A file that arrived with the message and was saved for the agent's tools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundAttachment {
    pub file_name: String,
    pub mime_type: Option<String>,
    pub size_bytes: u64,
    /// Where the adapter saved the file, if it did.
    pub saved_path: Option<String>,
}

/// The message an inbound message replies to (reply-quote forwarding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyQuote {
    pub author: Option<String>,
    pub text: String,
}

/// What the pipeline should do with a message after storing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InboundDisposition {
    /// Store it and, when the bot is addressed, answer it.
    #[default]
    Process,
    /// Store it for context only (for example a group outside the
    /// allow-list). Never answered, slash commands included.
    StoreOnly,
}

/// A channel-neutral inbound message. Adapters build one per platform event
/// and hand it to [`process_inbound`].
#[derive(Debug, Clone)]
pub struct InboundMessage {
    /// Channel instance name, as registered in the `ChannelRegistry`
    /// (`telegram`, `telegram.ops`, `webhook.dingtalk`, …).
    pub channel: String,
    /// The platform's chat identifier (what outbound actions address).
    pub external_chat_id: String,
    pub chat_kind: ConversationKind,
    /// DB `chat_type` string, one of the adapter's `chat_type_routes`.
    pub db_chat_type: String,
    pub chat_title: Option<String>,
    pub sender_id: Option<String>,
    pub sender_name: String,
    /// The platform's message id. Empty = no dedupe by id is possible.
    pub message_id: String,
    /// Platform send time in epoch milliseconds (pre-start drop check).
    pub timestamp_ms: Option<i64>,
    pub text: String,
    pub images: Vec<InboundImage>,
    pub attachments: Vec<InboundAttachment>,
    pub reply_quote: Option<ReplyQuote>,
    /// Whether the bot was addressed: always true in private chats; in
    /// groups a mention, a reply to the bot, or the channel's no-mention
    /// setting.
    pub addressed: bool,
    /// Raw thread/topic id the message arrived in, if any.
    pub thread: Option<String>,
    /// The text is a voice transcription (enables the voice round-trip and
    /// skips reply-quote prefixing).
    pub voice: bool,
    pub disposition: InboundDisposition,
    /// Internal chat id used when chat resolution fails (legacy numeric
    /// platforms). `None` = give up on a resolution failure.
    pub fallback_chat_id: Option<i64>,
    /// Name the bot's replies are stored under.
    pub bot_username: String,
}

impl InboundMessage {
    /// A private-chat text message with every optional field empty.
    pub fn text_message(
        channel: impl Into<String>,
        external_chat_id: impl Into<String>,
        db_chat_type: impl Into<String>,
        sender_name: impl Into<String>,
        message_id: impl Into<String>,
        text: impl Into<String>,
    ) -> Self {
        Self {
            channel: channel.into(),
            external_chat_id: external_chat_id.into(),
            chat_kind: ConversationKind::Private,
            db_chat_type: db_chat_type.into(),
            chat_title: None,
            sender_id: None,
            sender_name: sender_name.into(),
            message_id: message_id.into(),
            timestamp_ms: None,
            text: text.into(),
            images: Vec::new(),
            attachments: Vec::new(),
            reply_quote: None,
            addressed: true,
            thread: None,
            voice: false,
            disposition: InboundDisposition::Process,
            fallback_chat_id: None,
            bot_username: String::new(),
        }
    }

    /// The text stored in chat history (and therefore what the agent reads):
    /// the message text with image / saved-document markers in front.
    pub fn stored_content(&self) -> String {
        let text = &self.text;
        if !self.images.is_empty() {
            return if text.trim().is_empty() {
                "[image]".to_string()
            } else {
                format!("[image] {text}")
            };
        }
        if let Some(path) = self
            .attachments
            .iter()
            .find_map(|a| a.saved_path.as_deref())
        {
            return if text.trim().is_empty() {
                format!("[document] saved_path={path}")
            } else {
                format!("[document] saved_path={path} {text}")
            };
        }
        text.clone()
    }

    fn has_content(&self) -> bool {
        !self.text.trim().is_empty()
            || !self.images.is_empty()
            || self.attachments.iter().any(|a| a.saved_path.is_some())
    }
}

/// What the pipeline did with an inbound message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundOutcome {
    /// Older than the channel's start time.
    DroppedPreStart,
    /// Same message id seen recently, or already stored.
    DroppedDuplicate,
    /// Nothing to process (no text, image or file).
    DroppedEmpty,
    /// No adapter is registered under the message's channel name, or the
    /// chat could not be resolved.
    Unroutable,
    /// A slash command was answered; nothing reached the agent.
    CommandAnswered,
    /// Stored for context, not answered (not addressed, or store-only).
    StoredOnly,
    /// Routed to a focused sub-agent run.
    RoutedToSubagent,
    /// A turn is already running for the chat; the message was queued.
    Queued,
    /// The agent ran and its reply was delivered and stored.
    Replied,
    /// The agent ran; the final reply was suppressed because `send_message`
    /// already delivered the output.
    ReplySuppressed,
    /// The agent ran; delivery failed and the reply went to the outbox.
    ReplyQueuedToOutbox,
    /// The agent turn failed.
    Failed,
}

fn base_channel(channel: &str) -> &str {
    channel.split('.').next().unwrap_or(channel)
}

/// Callback id of approval button `choice` (1 approve once, 2 always, 3
/// deny) for a chat. Short enough for Telegram's 64-byte callback data.
pub fn approval_button_id(
    choice: usize,
    internal_chat_id: i64,
    chat_kind: ConversationKind,
) -> String {
    let code = if chat_kind == ConversationKind::Private {
        "p"
    } else {
        "g"
    };
    format!("apv:{choice}:{internal_chat_id}:{code}")
}

/// Parse an approval button id into `(choice, internal chat id, chat kind)`.
pub fn parse_approval_button_id(id: &str) -> Option<(usize, i64, ConversationKind)> {
    let rest = id.strip_prefix("apv:")?;
    let mut parts = rest.splitn(3, ':');
    let choice = match parts.next()? {
        "1" => 1,
        "2" => 2,
        "3" => 3,
        _ => return None,
    };
    let chat_id = parts.next()?.parse::<i64>().ok()?;
    let kind = if parts.next().unwrap_or("p") == "p" {
        ConversationKind::Private
    } else {
        ConversationKind::Group
    };
    Some((choice, chat_id, kind))
}

/// The three approval buttons for a chat, labelled in the configured
/// user-message language.
pub fn approval_buttons(
    lang: crate::config::UserMessageLanguage,
    internal_chat_id: i64,
    chat_kind: ConversationKind,
) -> Vec<ChannelButton> {
    let styles = [
        ButtonStyle::Success,
        ButtonStyle::Primary,
        ButtonStyle::Danger,
    ];
    crate::messages::approval_button_labels(lang)
        .into_iter()
        .zip(styles)
        .enumerate()
        .map(|(i, (label, style))| ChannelButton {
            id: approval_button_id(i + 1, internal_chat_id, chat_kind),
            label,
            style,
        })
        .collect()
}

async fn store_bot_message(state: &AppState, chat_id: i64, sender: &str, content: String) {
    let bot_msg = StoredMessage {
        id: uuid::Uuid::new_v4().to_string(),
        chat_id,
        sender_name: sender.to_string(),
        content,
        is_from_bot: true,
        timestamp: chrono::Utc::now().to_rfc3339(),
    };
    let _ = call_blocking(state.db.clone(), move |db| db.store_message(&bot_msg)).await;
}

/// Everything one outbound action needs: the adapter, the chat and where in
/// the chat the reply belongs.
#[derive(Clone)]
struct Outbound {
    adapter: Arc<dyn ChannelAdapter>,
    channel: String,
    external_chat_id: String,
    thread: Option<String>,
}

impl Outbound {
    fn in_thread(&self) -> OutboundContext {
        OutboundContext {
            thread: self.thread.clone(),
            reply_to_message_id: None,
        }
    }

    /// Where the answer to a message goes. In a group it quotes the message it
    /// answers, so people can tell which question it belongs to; in a private
    /// chat that quote only repeats what the person just wrote, so it is left out.
    fn answering(&self, kind: ConversationKind, message_id: Option<&str>) -> OutboundContext {
        if kind == ConversationKind::Private {
            self.in_thread()
        } else {
            self.replying_to(message_id)
        }
    }

    fn replying_to(&self, message_id: Option<&str>) -> OutboundContext {
        OutboundContext {
            thread: self.thread.clone(),
            reply_to_message_id: message_id
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned),
        }
    }

    async fn notice(&self, text: &str, ctx: &OutboundContext) -> Option<String> {
        match self
            .adapter
            .send_notice(&self.external_chat_id, text, ctx)
            .await
        {
            Ok(id) => id,
            Err(e) => {
                warn!("{}: send failed: {e}", self.channel);
                None
            }
        }
    }
}

/// Deliver a finished reply: send it, then store it in history; when the
/// send fails queue it in the delivery outbox (which stores it on success).
/// Returns whether the platform accepted it.
async fn deliver_final_reply(
    state: &AppState,
    out: &Outbound,
    chat_id: i64,
    bot_username: &str,
    response: String,
    ctx: &OutboundContext,
    footer: Option<&str>,
) -> bool {
    let delivery_id = format!("delivery-{}", uuid::Uuid::new_v4());
    // The footer is shown, never stored: the model must not read it back.
    let shown = match footer {
        Some(footer) => {
            with_usage_footer(&response, footer, out.adapter.capabilities().max_text_len)
        }
        None => response.clone(),
    };
    match out
        .adapter
        .send_reply_tracked(&out.external_chat_id, &shown, ctx, &delivery_id)
        .await
    {
        Ok(()) => {
            store_bot_message(state, chat_id, bot_username, response).await;
            true
        }
        Err(partial) => {
            warn!(
                "{}: final reply delivery failed for chat {chat_id} after {} of {} part(s); \
                 the rest is queued to the outbox: {}",
                out.channel,
                partial.delivered_parts(),
                partial.parts.len(),
                partial.error
            );
            // One outbox row per part, the delivered ones marked so: the
            // retry resumes at the part that failed.
            let channel_name = out.channel.clone();
            let _ = call_blocking(state.db.clone(), move |db| {
                let parts: Vec<(String, bool)> = partial
                    .parts
                    .into_iter()
                    .map(|part| (part.text, part.delivered))
                    .collect();
                db.enqueue_partial_outbox_delivery(
                    &delivery_id,
                    chat_id,
                    &channel_name,
                    &response,
                    &parts,
                    &partial.error,
                )
            })
            .await;
            false
        }
    }
}

/// Follow an approval prompt with buttons when the channel has them. The
/// prompt text itself already lists the numbered options, so a channel
/// without buttons needs nothing more: the user types `1`, `2` or `3`.
async fn offer_approval_buttons(
    state: &AppState,
    out: &Outbound,
    caps: ChannelCapabilities,
    chat_id: i64,
    chat_kind: ConversationKind,
) {
    if !caps.buttons {
        return;
    }
    let lang = crate::messages::chat_language(&state.config, state.db.clone(), chat_id).await;
    let buttons = approval_buttons(lang, chat_id, chat_kind);
    if let Err(e) = out
        .adapter
        .send_buttons(
            &out.external_chat_id,
            crate::messages::approval_buttons_hint(lang),
            &buttons,
            &out.in_thread(),
        )
        .await
    {
        warn!("{}: approval buttons send failed: {e}", out.channel);
    }
}

fn progress_emitter(out: &Outbound, caps: ChannelCapabilities, pin: bool) -> ProgressEmit {
    let out = out.clone();
    let pin = pin && caps.pin;
    // The progress message id and how many edits it has had.
    let slot: Arc<tokio::sync::Mutex<Option<(String, u32)>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    // Keep one edit in reserve for the terminal state.
    let edit_budget = out
        .adapter
        .max_edits_per_message()
        .map(|max| max.saturating_sub(1));
    Box::new(move |text, terminal| {
        let out = out.clone();
        let slot = slot.clone();
        Box::pin(async move {
            let mut slot = slot.lock().await;
            match slot.as_mut() {
                Some((message_id, edits)) => {
                    let message_id = message_id.as_str();
                    if terminal || edit_budget.is_none_or(|budget| *edits < budget) {
                        match out
                            .adapter
                            .edit_text(&out.external_chat_id, message_id, &text)
                            .await
                        {
                            Ok(()) => *edits += 1,
                            Err(e) => warn!("{}: progress edit failed: {e}", out.channel),
                        }
                    }
                    // Clear the pin once the turn is done so the status line
                    // does not linger at the top of the chat.
                    if terminal && pin {
                        if let Err(e) = out.adapter.unpin(&out.external_chat_id, message_id).await {
                            warn!("{}: progress unpin failed: {e}", out.channel);
                        }
                    }
                }
                None => {
                    match out
                        .adapter
                        .send_notice(&out.external_chat_id, &text, &out.in_thread())
                        .await
                    {
                        Ok(Some(message_id)) => {
                            if pin && !terminal {
                                if let Err(e) =
                                    out.adapter.pin(&out.external_chat_id, &message_id).await
                                {
                                    warn!("{}: progress pin failed: {e}", out.channel);
                                }
                            }
                            *slot = Some((message_id, 0));
                        }
                        Ok(None) => warn!(
                            "{}: progress message has no id; it cannot be edited",
                            out.channel
                        ),
                        Err(e) => warn!("{}: progress send failed: {e}", out.channel),
                    }
                }
            }
        })
    })
}

/// Tap options for one interactive turn, built from the channel's
/// capabilities and its `progress_updates` settings.
fn tap_options(
    state: &AppState,
    out: &Outbound,
    caps: ChannelCapabilities,
    chat_id: i64,
    is_private: bool,
) -> TapOptions {
    let on_inject: Option<InjectionAck> = if state.config.mid_turn_injection_echo {
        let out = out.clone();
        let queue = state.chat_turn_queue.clone();
        Some(Box::new(move |count| {
            let out = out.clone();
            let queue = queue.clone();
            Box::pin(async move {
                // The queued notice already told the user their message
                // will be handled with this turn.
                if queue.queued_ack_sent(&out.channel, chat_id).await {
                    return;
                }
                out.notice(&mid_turn_injection_ack_text(count), &out.in_thread())
                    .await;
            })
        }))
    } else {
        None
    };

    let settings = progress_updates_settings(&state.config, base_channel(&out.channel));
    let opted_in = settings.enabled && (is_private || settings.groups);

    // The heartbeat edits one message in place; a channel that cannot edit
    // gets no heartbeat rather than a stream of new messages.
    let progress: Option<(ProgressConfig, ProgressEmit)> = if opted_in && caps.edit_message {
        Some((settings.config, progress_emitter(out, caps, settings.pin)))
    } else {
        None
    };

    // File-edit diffs ride the same opt-in as the heartbeat so a channel
    // that wants a quiet chat stays quiet.
    let on_diff: Option<DiffEmit> = if state.config.file_diffs_in_chat && opted_in {
        let out = out.clone();
        Some(Box::new(move |text| {
            let out = out.clone();
            Box::pin(async move {
                out.notice(&text, &out.in_thread()).await;
            })
        }))
    } else {
        None
    };

    TapOptions {
        on_inject,
        progress,
        on_diff,
        max_iterations: state.config.max_tool_iterations,
    }
}

async fn resolve_chat(state: &AppState, msg: &InboundMessage) -> Option<i64> {
    let channel = msg.channel.clone();
    let external = msg.external_chat_id.clone();
    let title = msg.chat_title.clone();
    let chat_type = msg.db_chat_type.clone();
    match call_blocking(state.db.clone(), move |db| {
        db.resolve_or_create_chat_id(&channel, &external, title.as_deref(), &chat_type)
    })
    .await
    {
        Ok(id) => Some(id),
        Err(e) => {
            if msg.fallback_chat_id.is_none() {
                error!(
                    "{}: failed to resolve chat for {}: {e}",
                    msg.channel, msg.external_chat_id
                );
            }
            msg.fallback_chat_id
        }
    }
}

/// Run one inbound message through the pipeline.
pub async fn process_inbound(state: Arc<AppState>, mut msg: InboundMessage) -> InboundOutcome {
    let Some(adapter) = state.channel_registry.get(&msg.channel).cloned() else {
        error!("inbound message for unregistered channel '{}'", msg.channel);
        return InboundOutcome::Unroutable;
    };
    let caps = adapter.capabilities();
    let out = Outbound {
        adapter,
        channel: msg.channel.clone(),
        external_chat_id: msg.external_chat_id.clone(),
        thread: msg.thread.clone(),
    };

    debug!(
        "inbound channel={} message_id={} chat={} kind={:?} addressed={} text_preview={}",
        msg.channel,
        msg.message_id,
        msg.external_chat_id,
        msg.chat_kind,
        msg.addressed,
        msg.text.chars().take(80).collect::<String>()
    );

    // 1. Drop what must never be handled twice or late.
    if should_drop_pre_start_message(&msg.channel, &msg.message_id, msg.timestamp_ms) {
        return InboundOutcome::DroppedPreStart;
    }
    if should_drop_recent_duplicate_message(&msg.channel, &msg.message_id) {
        return InboundOutcome::DroppedDuplicate;
    }

    // 2. Slash commands are answered here and never reach the agent or the
    //    chat history.
    if is_slash_command(&msg.text) {
        if msg.disposition == InboundDisposition::StoreOnly
            || (!msg.addressed && !state.config.allow_group_slash_without_mention)
        {
            return InboundOutcome::StoredOnly;
        }
        let Some(chat_id) = resolve_chat(&state, &msg).await else {
            return InboundOutcome::Unroutable;
        };
        let reply = match handle_chat_command_from(
            &state,
            chat_id,
            &msg.channel,
            &msg.text,
            msg.sender_id.as_deref(),
            Some(&msg.sender_name),
        )
        .await
        {
            Some(reply) => reply,
            None => {
                match maybe_handle_plugin_command(&state.config, &msg.text, chat_id, &msg.channel)
                    .await
                {
                    Some(reply) => reply,
                    None => unknown_command_response(),
                }
            }
        };
        out.notice(&reply, &out.in_thread()).await;
        return InboundOutcome::CommandAnswered;
    }

    if !msg.has_content() {
        return InboundOutcome::DroppedEmpty;
    }

    // 3. Reply-quote forwarding: prepend the referenced content so a terse
    //    follow-up keeps its referent after the original left the window.
    if !msg.voice {
        if let Some(quote) = msg.reply_quote.as_ref() {
            if let Some(prefix) = microclaw::protocol::text::quoted_context_prefix(
                quote.author.as_deref(),
                &quote.text,
            ) {
                msg.text = format!("{prefix}{}", msg.text);
            }
        }
    }

    // 4. Resolve the chat and store the message. Every message is stored,
    //    whether or not the bot answers it: that is the group catch-up.
    let Some(chat_id) = resolve_chat(&state, &msg).await else {
        return InboundOutcome::Unroutable;
    };
    {
        let title = msg.chat_title.clone();
        let chat_type = msg.db_chat_type.clone();
        let _ = call_blocking(state.db.clone(), move |db| {
            db.upsert_chat(chat_id, title.as_deref(), &chat_type)
        })
        .await;
    }
    let stored_content = msg.stored_content();
    let stored = StoredMessage {
        id: if msg.message_id.trim().is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            msg.message_id.clone()
        },
        chat_id,
        sender_name: msg.sender_name.clone(),
        content: stored_content.clone(),
        is_from_bot: false,
        timestamp: chrono::Utc::now().to_rfc3339(),
    };
    let stored_id = stored.id.clone();
    // The stable sender id owns this member's memories in a shared chat.
    let sender_key =
        microclaw::engine::storage::db::stable_sender_key(&msg.channel, msg.sender_id.as_deref());
    let channel_name = msg.channel.clone();
    let stored_result = call_blocking(state.db.clone(), move |db| {
        let inserted = db.store_message_if_new(&stored)?;
        if let (true, Some(key)) = (inserted, sender_key.as_deref()) {
            // A missing sender record only narrows memory scoping for this
            // message; it must never cost the user their reply.
            if let Err(e) = db.record_message_sender(stored.chat_id, &stored.id, key) {
                warn!(
                    "{channel_name}: could not record the sender of message {}: {e}",
                    stored.id
                );
            }
        }
        Ok::<_, microclaw::protocol::error::MicroClawError>(inserted)
    })
    .await;
    let inserted = match stored_result {
        Ok(inserted) => inserted,
        Err(e) => {
            // Storage failed: answer anyway rather than misreport a duplicate.
            warn!(
                "{}: could not store message chat_id={chat_id} message_id={}: {e}",
                msg.channel, msg.message_id
            );
            true
        }
    };
    if !inserted {
        info!(
            "{}: skipping duplicate message chat_id={chat_id} message_id={}",
            msg.channel, msg.message_id
        );
        return InboundOutcome::DroppedDuplicate;
    }

    // 5. Group mention gating.
    if msg.disposition == InboundDisposition::StoreOnly || !msg.addressed {
        debug!(
            "{}: stored without answering message_id={} (not addressed or store-only)",
            msg.channel, msg.message_id
        );
        return InboundOutcome::StoredOnly;
    }

    let bot_username = if msg.bot_username.trim().is_empty() {
        state.config.bot_username_for_channel(&msg.channel)
    } else {
        msg.bot_username.clone()
    };
    let reply_ctx = out.answering(msg.chat_kind, Some(&msg.message_id));

    // 6. A chat focused on a sub-agent run forwards the message to that run.
    if state.config.subagents.thread_bound_routing_enabled {
        let focused =
            match call_blocking(state.db.clone(), move |db| db.get_subagent_focus(chat_id)).await {
                Ok(v) => v,
                Err(e) => {
                    warn!(
                        "{}: focused-run lookup failed for chat {chat_id}: {e}",
                        msg.channel
                    );
                    None
                }
            };
        if focused.is_some() {
            let auth = ToolAuthContext {
                caller_channel: msg.channel.clone(),
                caller_chat_id: chat_id,
                principal: format!("channel:{}", base_channel(&msg.channel)),
                control_chat_ids: state.config.control_chat_ids.clone(),
                env_files: Vec::new(),
                sender_id: msg.sender_id.clone(),
                restricted: !state
                    .config
                    .is_operator(&msg.channel, msg.sender_id.as_deref()),
            };
            let routed = state
                .tools
                .execute_with_auth(
                    "subagents_send",
                    serde_json::json!({ "message": stored_content, "chat_id": chat_id }),
                    &auth,
                )
                .await;
            if !routed.is_error {
                let route_ack = serde_json::from_str::<serde_json::Value>(&routed.content)
                    .ok()
                    .and_then(|v| {
                        v.get("run_id")
                            .and_then(|id| id.as_str())
                            .map(|id| format!("Routed to focused subagent run `{id}`."))
                    })
                    .unwrap_or_else(|| "Routed to focused subagent continuation run.".to_string());
                let _ = out
                    .adapter
                    .send_reply(&out.external_chat_id, &route_ack, &reply_ctx)
                    .await;
                store_bot_message(&state, chat_id, &bot_username, route_ack).await;
                return InboundOutcome::RoutedToSubagent;
            }
            warn!(
                "{}: focused subagent routing failed for chat {chat_id}: {}",
                msg.channel, routed.content
            );
        }
    }

    // 7. One turn per chat: start it, or queue the message behind the
    //    running one (it is already stored, so the rerun picks it up).
    let actor = TurnActor::for_sender(&state.config, &msg.channel, msg.sender_id.as_deref());
    let turn_guard = match state
        .chat_turn_queue
        .try_start_or_enqueue(
            &msg.channel,
            chat_id,
            PendingMessage {
                sender_name: msg.sender_name.clone(),
                content: stored_content.clone(),
                message_id: stored_id,
                timestamp: chrono::Utc::now().to_rfc3339(),
            },
        )
        .await
    {
        Some(guard) => guard,
        None => {
            info!(
                "{}: message queued (chat busy): chat_id={chat_id}, message_id={}",
                msg.channel, msg.message_id
            );
            note_queued_sender(&msg.channel, chat_id, &actor);
            // Tell the sender at once that the message was seen; once per
            // turn, so a burst of messages gets a single notice.
            if state.config.queued_message_ack
                && state
                    .chat_turn_queue
                    .claim_queued_ack(&msg.channel, chat_id)
                    .await
            {
                let chinese = crate::task_notify::chat_speaks_chinese(&state, chat_id).await;
                out.notice(queued_ack_text(chinese), &reply_ctx).await;
            }
            return InboundOutcome::Queued;
        }
    };

    info!(
        "{}: processing message from {} in chat {chat_id}: {}",
        msg.channel,
        msg.sender_name,
        msg.text.chars().take(100).collect::<String>()
    );

    // 8-12. Run the turn and deliver its reply.
    let turn = TurnRequest {
        chat_id,
        chat_kind: msg.chat_kind,
        bot_username,
        reply_ctx,
        image: msg
            .images
            .first()
            .map(|img| (img.base64.clone(), img.media_type.clone())),
        voice: msg.voice,
        actor,
    };
    let outcome = run_turn_and_deliver(&state, &out, caps, &turn, Some(turn_guard)).await;

    // 13. Messages queued during this run get their own turn, delivered the
    //     same way.
    spawn_rerun_for_pending(state, out, caps, turn);
    outcome
}

/// What one agent turn needs besides the chat it runs in.
struct TurnRequest {
    chat_id: i64,
    chat_kind: ConversationKind,
    bot_username: String,
    /// Thread and message the final reply answers.
    reply_ctx: OutboundContext,
    image: Option<(String, String)>,
    /// The message was a voice message: answer with speech as well.
    voice: bool,
    /// The sender the turn acts for (per-sender tool policy, audit).
    actor: TurnActor,
}

/// Run one agent turn for a chat and deliver what it produced: typing
/// indicator, event tap (progress, diffs), the final reply with the outbox
/// fallback, approval buttons and the voice round-trip. Used for the turn an
/// inbound message starts and for the rerun that answers queued messages.
/// `turn_guard: None` waits for the chat's turn lock.
async fn run_turn_and_deliver(
    state: &Arc<AppState>,
    out: &Outbound,
    caps: ChannelCapabilities,
    turn: &TurnRequest,
    turn_guard: Option<crate::chat_turn_queue::TurnGuard>,
) -> InboundOutcome {
    let chat_id = turn.chat_id;
    // Hold the chat's turn lock before opening the turn scope, so the scope
    // can only belong to this turn.
    let turn_guard = match turn_guard {
        Some(guard) => Some(guard),
        None => state.chat_turn_queue.acquire(&out.channel, chat_id).await,
    };
    let usage_watermark = microclaw::engine::budget::usage_watermark(state.db.clone()).await;
    let _scope = microclaw::engine::turn_scope::enter(
        &out.channel,
        chat_id,
        TurnScope {
            actor: turn.actor.clone(),
            usage_watermark,
            ..Default::default()
        },
    );
    // Typing indicator for as long as the turn runs.
    let typing = caps.typing_indicator.then(|| {
        let out = out.clone();
        tokio::spawn(async move {
            let ctx = out.in_thread();
            loop {
                let _ = out.adapter.send_typing(&out.external_chat_id, &ctx).await;
                tokio::time::sleep(Duration::from_secs(TYPING_REFRESH_SECS)).await;
            }
        })
    });
    let stop_typing = || {
        if let Some(handle) = typing.as_ref() {
            handle.abort();
        }
    };

    // Run the agent with a live event tap.
    let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel::<AgentEvent>();
    let mut tap = EventTap::spawn_with_options(
        event_rx,
        tap_options(
            state,
            out,
            caps,
            chat_id,
            turn.chat_kind == ConversationKind::Private,
        ),
    );
    let chat_type = turn.chat_kind.as_agent_chat_type();
    let result = process_with_agent_with_events_guarded(
        state,
        AgentRequestContext {
            caller_channel: &out.channel,
            chat_id,
            chat_type,
        },
        None,
        turn.image.clone(),
        Some(&event_tx),
        turn_guard,
    )
    .await;
    stop_typing();
    // Close the local sender before reading the tail, or the replay loop
    // would never end.
    drop(event_tx);

    let outcome = match result {
        Ok(response) => {
            let response_for_voice = response.clone();
            // Usage footer (`usage_footer`): every model call of this turn.
            let footer = microclaw::engine::budget::turn_footer(
                &state.config,
                state.db.clone(),
                &out.channel,
                chat_id,
                usage_watermark,
            )
            .await
            .map(|(line, _)| line);

            // Final reply. A channel with native streaming consumes the
            //     replayed events itself.
            let mut streamed = false;
            if !response.is_empty() {
                let shown = match footer.as_deref() {
                    Some(footer) => with_usage_footer(&response, footer, caps.max_text_len),
                    None => response.clone(),
                };
                match out
                    .adapter
                    .send_reply_streaming(
                        &out.external_chat_id,
                        &shown,
                        &turn.reply_ctx,
                        &mut tap.replay_rx,
                    )
                    .await
                {
                    Some(Ok(())) => {
                        streamed = true;
                        store_bot_message(state, chat_id, &turn.bot_username, response.clone())
                            .await;
                    }
                    Some(Err(e)) => {
                        warn!(
                            "{}: streaming failed, falling back to regular send: {e}",
                            out.channel
                        );
                    }
                    None => {}
                }
            }
            while tap.replay_rx.recv().await.is_some() {}
            let tap_result = tap.join.await.unwrap_or_default();
            // A crisis reply or first-contact notice in front of a repeated
            // answer is still owed to the chat.
            let response = if streamed || tap_result.approval_requested {
                response
            } else {
                tap_result.without_repeated_answer(response)
            };

            let outcome = if streamed {
                InboundOutcome::Replied
            // A stopped run was already answered by whoever stopped it
            // (`/stop`, the Stop button): the engine's own "aborted" line
            // would be a second, English-only notice.
            } else if response == microclaw::engine::run_control::STOPPED_TEXT {
                InboundOutcome::ReplySuppressed
            // A final reply that only repeats what `send_message` already
            // delivered is not sent a second time. Anything else is the rest
            // of the answer and is shown. An approval prompt is the turn's
            // question to the person: it is always shown.
            } else if !tap_result.approval_requested
                && tap_result.final_reply_repeats_sent_text(&response)
            {
                info!(
                    "{}: not sending the final response for chat {chat_id} again: send_message already delivered the same text",
                    out.channel
                );
                InboundOutcome::ReplySuppressed
            } else if !response.is_empty() {
                if deliver_final_reply(
                    state,
                    out,
                    chat_id,
                    &turn.bot_username,
                    response,
                    &turn.reply_ctx,
                    footer.as_deref(),
                )
                .await
                {
                    InboundOutcome::Replied
                } else {
                    InboundOutcome::ReplyQueuedToOutbox
                }
            } else {
                let _ = out
                    .adapter
                    .send_reply(&out.external_chat_id, EMPTY_REPLY_FALLBACK, &turn.reply_ctx)
                    .await;
                store_bot_message(
                    state,
                    chat_id,
                    &turn.bot_username,
                    EMPTY_REPLY_FALLBACK.to_string(),
                )
                .await;
                InboundOutcome::Replied
            };

            // The turn paused on a high-risk tool: offer buttons. A tap
            //     re-enters through `process_button_tap`.
            if tap_result.approval_requested {
                offer_approval_buttons(state, out, caps, chat_id, turn.chat_kind).await;
            }

            // Voice round-trip: a voice message gets a spoken reply.
            if turn.voice
                && crate::voice::round_trip_enabled(&state.config)
                && !response_for_voice.trim().is_empty()
            {
                match crate::voice::synth_speech_to_temp(&state.config, &response_for_voice).await {
                    Ok(audio_path) => {
                        if let Err(e) = out
                            .adapter
                            .send_voice(&out.external_chat_id, &audio_path, &out.in_thread())
                            .await
                        {
                            warn!("{}: voice round-trip send failed: {e}", out.channel);
                        }
                        let _ = tokio::fs::remove_file(&audio_path).await;
                    }
                    Err(e) => warn!("{}: voice round-trip synth failed: {e}", out.channel),
                }
            }
            outcome
        }
        Err(e) => {
            while tap.replay_rx.recv().await.is_some() {}
            let _ = tap.join.await;
            error!("{}: error processing message: {e}", out.channel);
            out.notice(&turn_error_notice(&e), &turn.reply_ctx).await;
            InboundOutcome::Failed
        }
    };
    outcome
}

/// What the chat is told when a turn fails. A network error towards the
/// model provider carries the request URL, so it is replaced by a plain
/// sentence; saying nothing would leave the person waiting for a reply.
fn turn_error_notice(error: &anyhow::Error) -> String {
    if should_suppress_user_error(error) {
        "I could not reach the model service just now, so this message was not answered. \
         Please send it again in a moment."
            .to_string()
    } else {
        format!("Error: {error}")
    }
}

/// Answer the messages that were queued while a turn ran. They are already
/// stored; each pass drains the queue, runs one more turn and delivers its
/// reply through [`run_turn_and_deliver`] (so a failed send lands in the
/// outbox like any other reply). Loops until nothing is queued.
fn spawn_rerun_for_pending(
    state: Arc<AppState>,
    out: Outbound,
    caps: ChannelCapabilities,
    first: TurnRequest,
) {
    tokio::spawn(
        async move { while answer_pending_once(&state, &out, caps, &first, None).await {} },
    );
}

/// Messages the runtime queued itself (sub-agent reports, steering) have no
/// platform message id to quote.
fn is_runtime_message(msg: &PendingMessage) -> bool {
    msg.sender_name == SUBAGENT_REPORT_SENDER || msg.sender_name == "runtime"
}

/// Drain what is queued for the chat and answer it in one turn. `false`
/// when nothing was queued.
async fn answer_pending_once(
    state: &Arc<AppState>,
    out: &Outbound,
    caps: ChannelCapabilities,
    first: &TurnRequest,
    turn_guard: Option<crate::chat_turn_queue::TurnGuard>,
) -> bool {
    let chat_id = first.chat_id;
    let pending = state
        .chat_turn_queue
        .drain_pending(&out.channel, chat_id)
        .await;
    if pending.is_empty() {
        return false;
    }
    info!(
        "{}: answering {} message(s) queued during the last turn: chat_id={chat_id}",
        out.channel,
        pending.len()
    );
    // The queued messages were stored while the previous turn ran, so they
    // are older than the session it saved. Move them after it, or the
    // resumed session would not see them as new.
    let ids: Vec<String> = pending.iter().map(|m| m.message_id.clone()).collect();
    if let Err(e) = call_blocking(state.db.clone(), move |db| {
        db.restamp_messages_as_new(chat_id, &ids)
    })
    .await
    {
        warn!(
            "{}: could not mark queued messages as new for chat {chat_id}: {e}",
            out.channel
        );
    }
    // Quote the newest message a person sent, if any.
    let reply_ctx = match pending.iter().rev().find(|m| !is_runtime_message(m)) {
        Some(last) => out.answering(first.chat_kind, Some(&last.message_id)),
        None => out.in_thread(),
    };
    let turn = TurnRequest {
        chat_id,
        chat_kind: first.chat_kind,
        bot_username: first.bot_username.clone(),
        reply_ctx,
        image: None,
        voice: false,
        actor: take_queued_actor(&out.channel, chat_id).unwrap_or_else(|| first.actor.clone()),
    };
    run_turn_and_deliver(state, out, caps, &turn, turn_guard).await;
    true
}

/// Notice sent once per turn when a message has to wait behind it
/// (`queued_message_ack`).
pub fn queued_ack_text(chinese: bool) -> &'static str {
    if chinese {
        "收到，正在处理上一条，稍后一并回复。"
    } else {
        "Got it — still working on the previous message; I'll answer this one along with it."
    }
}

/// Route runtime follow-ups (a finished sub-agent run's report) from the
/// engine to [`process_follow_up`]. Called once at boot, after the state
/// exists; the handler holds the state weakly.
pub fn install_follow_up_handler(state: &Arc<AppState>) {
    let weak = Arc::downgrade(state);
    let handle = tokio::runtime::Handle::current();
    state
        .channel_registry
        .set_follow_up_handler(Arc::new(move |follow_up: ChatFollowUp| {
            if let Some(state) = weak.upgrade() {
                handle.spawn(async move {
                    process_follow_up(state, follow_up).await;
                });
            }
        }));
}

/// Put a runtime follow-up in front of the chat's main agent, the way a
/// queued user message is: folded into the running turn at its next tool
/// boundary, or answered by a turn of its own whose reply goes through the
/// normal delivery (usage footer, outbox). The message is stored without a
/// sender record (no member owns it), and the turn acts for the person the
/// follow-up answers, as a non-operator unless they are one.
pub async fn process_follow_up(state: Arc<AppState>, follow_up: ChatFollowUp) -> InboundOutcome {
    let Some(adapter) = state.channel_registry.get(&follow_up.channel).cloned() else {
        warn!(
            "follow-up for unregistered channel '{}' (chat {}) dropped",
            follow_up.channel, follow_up.chat_id
        );
        return InboundOutcome::Unroutable;
    };
    let chat_id = follow_up.chat_id;
    let channel = follow_up.channel.clone();
    let stored = StoredMessage {
        id: uuid::Uuid::new_v4().to_string(),
        chat_id,
        sender_name: follow_up.sender_name.clone(),
        content: follow_up.content.clone(),
        is_from_bot: false,
        timestamp: chrono::Utc::now().to_rfc3339(),
    };
    let pending = PendingMessage {
        sender_name: stored.sender_name.clone(),
        content: stored.content.clone(),
        message_id: stored.id.clone(),
        timestamp: stored.timestamp.clone(),
    };
    if let Err(e) = call_blocking(state.db.clone(), move |db| db.store_message(&stored)).await {
        error!("{channel}: could not store a follow-up for chat {chat_id}: {e}");
        return InboundOutcome::Failed;
    }
    let actor = TurnActor {
        sender_id: follow_up.sender_id.clone(),
        operator: !follow_up.restricted
            && state
                .config
                .is_operator(&channel, follow_up.sender_id.as_deref()),
    };

    let turn_guard = match state
        .chat_turn_queue
        .try_start_or_enqueue(&channel, chat_id, pending)
        .await
    {
        Some(guard) => guard,
        None => {
            // A turn is running: it folds the follow-up in at its next tool
            // boundary; if it ends first, a turn runs for it afterwards.
            note_queued_sender(&channel, chat_id, &actor);
            info!("{channel}: follow-up queued (chat busy): chat_id={chat_id}");
            let state = state.clone();
            tokio::spawn(async move {
                let Some(guard) = wait_for_turn(&state, &channel, chat_id).await else {
                    return;
                };
                if adapter.is_local_only() {
                    let pending = state.chat_turn_queue.drain_pending(&channel, chat_id).await;
                    if pending.is_empty() {
                        return;
                    }
                    let ids: Vec<String> = pending.iter().map(|m| m.message_id.clone()).collect();
                    let _ = call_blocking(state.db.clone(), move |db| {
                        db.restamp_messages_as_new(chat_id, &ids)
                    })
                    .await;
                    let actor = take_queued_actor(&channel, chat_id).unwrap_or(actor);
                    run_local_follow_up_turn(&state, &channel, chat_id, actor, guard).await;
                } else if let Some((out, turn)) =
                    follow_up_turn_request(&state, adapter, &channel, chat_id, actor).await
                {
                    let caps = out.adapter.capabilities();
                    if answer_pending_once(&state, &out, caps, &turn, Some(guard)).await {
                        spawn_rerun_for_pending(state, out, caps, turn);
                    }
                }
            });
            return InboundOutcome::Queued;
        }
    };

    if adapter.is_local_only() {
        return run_local_follow_up_turn(&state, &channel, chat_id, actor, turn_guard).await;
    }
    let Some((out, turn)) = follow_up_turn_request(&state, adapter, &channel, chat_id, actor).await
    else {
        return InboundOutcome::Unroutable;
    };
    let caps = out.adapter.capabilities();
    let outcome = run_turn_and_deliver(&state, &out, caps, &turn, Some(turn_guard)).await;
    spawn_rerun_for_pending(state, out, caps, turn);
    outcome
}

/// Wait until no turn runs in the chat and take its turn lock. Gives up
/// after an hour (the queued follow-up then waits for the next message).
async fn wait_for_turn(
    state: &Arc<AppState>,
    channel: &str,
    chat_id: i64,
) -> Option<crate::chat_turn_queue::TurnGuard> {
    let guard = state.chat_turn_queue.acquire(channel, chat_id).await;
    if guard.is_none() {
        warn!("{channel}: chat {chat_id} stayed busy for an hour; a queued follow-up waits for the next turn");
    }
    guard
}

/// Where and as whom a follow-up turn on a chat channel answers.
async fn follow_up_turn_request(
    state: &Arc<AppState>,
    adapter: Arc<dyn ChannelAdapter>,
    channel: &str,
    chat_id: i64,
    actor: TurnActor,
) -> Option<(Outbound, TurnRequest)> {
    let routing = match microclaw::engine::channel::get_required_chat_routing(
        &state.channel_registry,
        state.db.clone(),
        chat_id,
    )
    .await
    {
        Ok(routing) => routing,
        Err(e) => {
            warn!("{channel}: follow-up for chat {chat_id} has no route: {e}");
            return None;
        }
    };
    let external_chat_id =
        call_blocking(state.db.clone(), move |db| db.get_chat_external_id(chat_id))
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| chat_id.to_string());
    let out = Outbound {
        adapter,
        channel: channel.to_string(),
        external_chat_id,
        thread: None,
    };
    let turn = TurnRequest {
        chat_id,
        chat_kind: routing.conversation,
        bot_username: state.config.bot_username_for_channel(channel),
        reply_ctx: out.in_thread(),
        image: None,
        voice: false,
        actor,
    };
    Some((out, turn))
}

/// A follow-up turn on a local-only channel (the web console): run the agent
/// and store the reply, which the console shows with the chat history.
async fn run_local_follow_up_turn(
    state: &Arc<AppState>,
    channel: &str,
    chat_id: i64,
    actor: TurnActor,
    turn_guard: crate::chat_turn_queue::TurnGuard,
) -> InboundOutcome {
    let chat_type = match microclaw::engine::channel::get_required_chat_routing(
        &state.channel_registry,
        state.db.clone(),
        chat_id,
    )
    .await
    {
        Ok(routing) => routing.conversation.as_agent_chat_type(),
        Err(e) => {
            warn!("{channel}: follow-up for chat {chat_id} has no route: {e}");
            return InboundOutcome::Unroutable;
        }
    };
    let usage_watermark = microclaw::engine::budget::usage_watermark(state.db.clone()).await;
    let _scope = microclaw::engine::turn_scope::enter(
        channel,
        chat_id,
        TurnScope {
            actor,
            usage_watermark,
            ..Default::default()
        },
    );
    let result = process_with_agent_with_events_guarded(
        state,
        AgentRequestContext {
            caller_channel: channel,
            chat_id,
            chat_type,
        },
        None,
        None,
        None,
        Some(turn_guard),
    )
    .await;
    match result {
        Ok(response) if response.trim().is_empty() => InboundOutcome::Replied,
        Ok(response) => {
            let bot_username = state.config.bot_username_for_channel(channel);
            match microclaw::engine::channel::deliver_and_store_bot_message(
                &state.channel_registry,
                state.db.clone(),
                &bot_username,
                chat_id,
                &response,
            )
            .await
            {
                Ok(()) => InboundOutcome::Replied,
                Err(e) => {
                    warn!("{channel}: follow-up reply for chat {chat_id} not stored: {e}");
                    InboundOutcome::Failed
                }
            }
        }
        Err(e) => {
            error!("{channel}: follow-up turn failed for chat {chat_id}: {e}");
            InboundOutcome::Failed
        }
    }
}

/// A tap on an interactive button, translated by the adapter.
#[derive(Debug, Clone)]
pub struct ButtonTap {
    pub channel: String,
    /// The button id exactly as sent in `ChannelButton::id`.
    pub button_id: String,
    pub clicker_name: String,
    /// Platform id of the person who tapped (the same id the adapter puts
    /// in `InboundMessage::sender_id`). Only an operator may approve.
    pub clicker_id: Option<String>,
    pub handle: ButtonTapHandle,
    pub thread: Option<String>,
    pub bot_username: String,
}

/// Handle a button tap. Alert buttons (Stop / mute) go to
/// `alert_notify`; an approval button is acknowledged, stored as a synthetic
/// `1`/`2`/`3` user reply and answered by a turn, so the pending-approval parsing
/// decides exactly as if the number had been typed. Returns `false` when the
/// button is not one of ours.
pub async fn process_button_tap(state: Arc<AppState>, tap: ButtonTap) -> bool {
    if crate::alert_notify::process_alert_button(
        &state,
        &tap.channel,
        &tap.button_id,
        tap.clicker_id.as_deref(),
        &tap.handle,
    )
    .await
    {
        return true;
    }
    if crate::approval_notify::parse_approval_button_id(&tap.button_id).is_some() {
        let (channel, external) = (tap.channel.clone(), tap.handle.external_chat_id.clone());
        let chat_id = call_blocking(state.db.clone(), move |db| {
            db.find_chat_id(&channel, &external)
        })
        .await
        .ok()
        .flatten();
        let Some(chat_id) = chat_id else {
            return false;
        };
        return crate::approval_notify::process_approval_button(
            &state,
            &tap.channel,
            chat_id,
            &tap.button_id,
            tap.clicker_id.as_deref(),
            &tap.handle,
        )
        .await;
    }
    let Some((choice, chat_id, chat_kind)) = parse_approval_button_id(&tap.button_id) else {
        return false;
    };
    let Some(adapter) = state.channel_registry.get(&tap.channel).cloned() else {
        error!("button tap for unregistered channel '{}'", tap.channel);
        return false;
    };
    let caps = adapter.capabilities();
    let out = Outbound {
        adapter,
        channel: tap.channel.clone(),
        external_chat_id: tap.handle.external_chat_id.clone(),
        thread: tap.thread.clone(),
    };

    let lang = crate::messages::chat_language(&state.config, state.db.clone(), chat_id).await;
    // Only an operator may answer an approval (`operators`).
    let actor = TurnActor::for_sender(&state.config, &tap.channel, tap.clicker_id.as_deref());
    if !actor.operator {
        info!(
            "{}: approval button tap by non-operator {:?} ignored",
            tap.channel, tap.clicker_id
        );
        if let Err(e) = out
            .adapter
            .answer_button(&tap.handle, crate::messages::operator_only_approval(lang))
            .await
        {
            warn!("{}: approval ack failed: {e}", tap.channel);
        }
        return true;
    }
    let labels = crate::messages::approval_button_labels(lang);
    let ack = crate::messages::approval_choice_ack(lang, &labels[choice - 1]);
    if let Err(e) = out.adapter.answer_button(&tap.handle, &ack).await {
        warn!("{}: approval ack failed: {e}", tap.channel);
    }

    let stored = StoredMessage {
        id: uuid::Uuid::new_v4().to_string(),
        chat_id,
        sender_name: tap.clicker_name.clone(),
        content: choice.to_string(),
        is_from_bot: false,
        timestamp: chrono::Utc::now().to_rfc3339(),
    };
    let tap_key =
        microclaw::engine::storage::db::stable_sender_key(&tap.channel, tap.clicker_id.as_deref());
    let _ = call_blocking(state.db.clone(), move |db| {
        db.store_message(&stored)?;
        if let Some(key) = tap_key.as_deref() {
            db.record_message_sender(stored.chat_id, &stored.id, key)?;
        }
        Ok::<_, microclaw::protocol::error::MicroClawError>(())
    })
    .await;

    let bot_username = if tap.bot_username.trim().is_empty() {
        state.config.bot_username_for_channel(&tap.channel)
    } else {
        tap.bot_username.clone()
    };

    // The engine consumes the pending-approval marker and reads the stored
    // reply.
    let Some(turn_guard) = state.chat_turn_queue.acquire(&tap.channel, chat_id).await else {
        // Another turn held the chat the whole time; running next to it
        // would overwrite its session. The stored choice is read by the
        // next turn.
        warn!(
            "{}: chat {chat_id} stayed busy; the button choice waits for the next turn",
            tap.channel
        );
        return true;
    };
    let usage_watermark = microclaw::engine::budget::usage_watermark(state.db.clone()).await;
    let _scope = microclaw::engine::turn_scope::enter(
        &tap.channel,
        chat_id,
        TurnScope {
            actor,
            usage_watermark,
            ..Default::default()
        },
    );
    let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel::<AgentEvent>();
    let mut event_tap = EventTap::spawn(event_rx, None);
    let result = process_with_agent_with_events_guarded(
        &state,
        AgentRequestContext {
            caller_channel: &tap.channel,
            chat_id,
            chat_type: chat_kind.as_agent_chat_type(),
        },
        None,
        None,
        Some(&event_tx),
        Some(turn_guard),
    )
    .await;
    drop(event_tx);
    while event_tap.replay_rx.recv().await.is_some() {}
    let tap_result = event_tap.join.await.unwrap_or_default();

    match result {
        Ok(response) => {
            let response = if tap_result.approval_requested {
                response
            } else {
                tap_result.without_repeated_answer(response)
            };
            if response == microclaw::engine::run_control::STOPPED_TEXT {
                // Whoever stopped the run has already said so.
            } else if response.trim().is_empty() {
                // As in the main path: a turn never ends in silence.
                if !tap_result.approval_requested && tap_result.sent_texts.is_empty() {
                    out.notice(EMPTY_REPLY_FALLBACK, &out.in_thread()).await;
                    store_bot_message(
                        &state,
                        chat_id,
                        &bot_username,
                        EMPTY_REPLY_FALLBACK.to_string(),
                    )
                    .await;
                }
            } else if tap_result.approval_requested
                || !tap_result.final_reply_repeats_sent_text(&response)
            {
                let footer = microclaw::engine::budget::turn_footer(
                    &state.config,
                    state.db.clone(),
                    &tap.channel,
                    chat_id,
                    usage_watermark,
                )
                .await
                .map(|(line, _)| line);
                deliver_final_reply(
                    &state,
                    &out,
                    chat_id,
                    &bot_username,
                    response,
                    &out.in_thread(),
                    footer.as_deref(),
                )
                .await;
            }
            // A denied approval can pause the turn again: offer buttons again.
            if tap_result.approval_requested {
                offer_approval_buttons(&state, &out, caps, chat_id, chat_kind).await;
            }
        }
        Err(e) => {
            error!("{}: approval callback turn failed: {e}", tap.channel);
            out.notice(&turn_error_notice(&e), &out.in_thread()).await;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On the web console (a local-only channel) a sub-agent report runs a
    /// turn and the main agent's reply is stored in the chat history.
    #[tokio::test]
    async fn web_follow_up_runs_a_turn_and_stores_the_reply() {
        use crate::web::test_prelude::{test_state, DummyLlm};
        let state = test_state(Box::new(DummyLlm));
        let chat_id = state
            .db
            .resolve_or_create_chat_id("web", "follow-up-web", Some("follow-up-web"), "web")
            .unwrap();
        let outcome = process_follow_up(
            state.clone(),
            ChatFollowUp {
                channel: "web".into(),
                chat_id,
                sender_name: SUBAGENT_REPORT_SENDER.into(),
                content: "[sub-agent x finished: completed]\nall done".into(),
                sender_id: None,
                restricted: false,
            },
        )
        .await;
        assert_eq!(outcome, InboundOutcome::Replied);
        let messages = state.db.get_all_messages(chat_id).unwrap();
        assert!(messages
            .iter()
            .any(|m| !m.is_from_bot && m.sender_name == SUBAGENT_REPORT_SENDER));
        assert!(messages
            .iter()
            .any(|m| m.is_from_bot && m.content.contains("hello from llm")));
    }

    #[test]
    fn queued_notice_follows_the_chat_language() {
        assert!(queued_ack_text(true).contains("收到"));
        assert!(queued_ack_text(false).starts_with("Got it"));
    }

    #[test]
    fn approval_button_ids_round_trip() {
        for kind in [ConversationKind::Private, ConversationKind::Group] {
            for choice in 1..=3 {
                let id = approval_button_id(choice, -100123, kind);
                assert!(id.len() <= 64, "must fit Telegram callback data");
                assert_eq!(parse_approval_button_id(&id), Some((choice, -100123, kind)));
            }
        }
        assert_eq!(
            approval_button_id(1, 42, ConversationKind::Private),
            "apv:1:42:p"
        );
        assert_eq!(parse_approval_button_id("apv:4:42:p"), None);
        assert_eq!(parse_approval_button_id("apv:1:nope:p"), None);
        assert_eq!(parse_approval_button_id("other:1:42:p"), None);
        // A missing chat-kind code means private, as the old callbacks did.
        assert_eq!(
            parse_approval_button_id("apv:2:42"),
            Some((2, 42, ConversationKind::Private))
        );
    }

    #[test]
    fn stored_content_marks_images_and_saved_documents() {
        let mut msg = InboundMessage::text_message("c", "1", "t", "alice", "m1", "hello");
        assert_eq!(msg.stored_content(), "hello");

        msg.images.push(InboundImage {
            base64: "AA==".into(),
            media_type: "image/png".into(),
        });
        assert_eq!(msg.stored_content(), "[image] hello");
        msg.text.clear();
        assert_eq!(msg.stored_content(), "[image]");

        msg.images.clear();
        msg.attachments.push(InboundAttachment {
            file_name: "a.txt".into(),
            mime_type: None,
            size_bytes: 3,
            saved_path: Some("/tmp/a.txt".into()),
        });
        assert_eq!(msg.stored_content(), "[document] saved_path=/tmp/a.txt");
        msg.text = "note".into();
        assert_eq!(
            msg.stored_content(),
            "[document] saved_path=/tmp/a.txt note"
        );
    }

    #[test]
    fn base_channel_strips_the_account_suffix() {
        assert_eq!(base_channel("telegram"), "telegram");
        assert_eq!(base_channel("telegram.ops"), "telegram");
        assert_eq!(base_channel("webhook.dingtalk"), "webhook");
    }
}
