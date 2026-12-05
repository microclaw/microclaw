//! Inbound contract tests: one harness, every channel.
//!
//! Each channel contributes a fixture that feeds a sample platform event
//! through the channel's own translation code and returns the
//! `InboundMessage` it produced. The harness then runs that message through
//! the real pipeline against a recording adapter that declares the
//! channel's capability set, and checks the same contract for all of them:
//!
//! - a duplicate message is dropped
//! - a message older than the channel's start is dropped
//! - a slash command is answered and never reaches the agent
//! - a group message that does not address the bot is not answered
//! - the final reply is suppressed after `send_message`
//! - an approval prompt is followed by buttons when the capability exists,
//!   and stays a text prompt otherwise
//! - the progress heartbeat edits one message in place when edit is supported
//! - a failed send lands in the delivery outbox
//! - a message that arrives while a turn runs gets its own delivered reply
//! - a split reply that fails part-way is resumed at the failed part

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::json;

use crate::channels::capabilities::ChannelDeclaration;
use crate::channels::inbound::{
    install_follow_up_handler, parse_approval_button_id, process_button_tap, process_follow_up,
    process_inbound, queued_ack_text, ButtonTap, InboundMessage, InboundOutcome,
};
use crate::channels::startup_guard::mark_channel_started;
use crate::config::Config;
use crate::llm::LlmProvider;
use crate::runtime::AppState;
use microclaw::engine::channel::ConversationKind;
use microclaw::engine::channel_adapter::{
    send_parts_in_order, ButtonTapHandle, ChannelAdapter, ChannelButton, ChannelCapabilities,
    ChannelRegistry, ChatFollowUp, OutboundContext, PartialDelivery, SUBAGENT_REPORT_SENDER,
};
use microclaw::engine::storage::db::Database;
use microclaw::protocol::error::MicroClawError;
use microclaw::protocol::llm_types::{
    ContentBlock, Message, MessageContent, MessagesResponse, ResponseContentBlock, ToolDefinition,
};

/// The platform event a fixture should produce.
pub(crate) struct ContractSample {
    /// Unique per test run; fixtures derive the platform message id from it.
    pub seq: u32,
    pub text: String,
    pub group: bool,
    /// Group only: whether the message mentions the bot.
    pub mention: bool,
    pub timestamp_ms: i64,
}

/// Name every fixture gives the bot, so mentions can be written.
pub(crate) const BOT_NAME: &str = "clawbot";

fn next_seq() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let base = NEXT.load(Ordering::SeqCst);
    if base == 0 {
        // Start somewhere random so reruns in one process never collide.
        let seed = (uuid::Uuid::new_v4().as_u128() % 1_000_000) as u32 + 1_000;
        let _ = NEXT.compare_exchange(0, seed, Ordering::SeqCst, Ordering::SeqCst);
    }
    NEXT.fetch_add(1, Ordering::SeqCst)
}

// ---------------------------------------------------------------------------
// Fake outbound
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Sent {
    /// `send_text` / `send_text_chunk` (tools and the outbox use these).
    Text(String),
    Reply(String),
    Notice {
        id: Option<String>,
        text: String,
    },
    Edit {
        id: String,
        text: String,
    },
    Buttons {
        text: String,
        ids: Vec<String>,
    },
    AnswerButton {
        message_id: Option<String>,
        ack: String,
    },
    Typing,
}

struct RecordingAdapter {
    name: String,
    caps: ChannelCapabilities,
    chat_types: Vec<(String, ConversationKind)>,
    log: Mutex<Vec<Sent>>,
    fail_replies: AtomicBool,
    /// Split replies into parts of at most this many bytes (0 = whole).
    part_limit: AtomicUsize,
    /// Fail the n-th (1-based) reply part once (0 = none).
    fail_part_once: AtomicUsize,
    /// `send_text` refuses exactly this text (what an outbox retry sends).
    fail_text: Mutex<Option<String>>,
    next_id: AtomicUsize,
}

impl RecordingAdapter {
    fn record(&self, sent: Sent) {
        self.log.lock().unwrap().push(sent);
    }

    fn sent(&self) -> Vec<Sent> {
        self.log.lock().unwrap().clone()
    }

    fn message_id(&self) -> Option<String> {
        // Only a channel that can edit hands out message ids.
        self.caps
            .edit_message
            .then(|| format!("sent-{}", self.next_id.fetch_add(1, Ordering::SeqCst) + 1))
    }
}

#[async_trait::async_trait]
impl ChannelAdapter for RecordingAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ChannelCapabilities {
        self.caps
    }

    fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)> {
        self.chat_types
            .iter()
            .map(|(t, k)| (t.as_str(), *k))
            .collect()
    }

    async fn send_text(&self, _chat: &str, text: &str) -> Result<(), String> {
        if self.fail_text.lock().unwrap().as_deref() == Some(text) {
            return Err("platform refused the text".to_string());
        }
        self.record(Sent::Text(text.to_string()));
        Ok(())
    }

    async fn send_reply(
        &self,
        _chat: &str,
        text: &str,
        _ctx: &OutboundContext,
    ) -> Result<(), String> {
        if self.fail_replies.load(Ordering::SeqCst) {
            return Err("platform is down".to_string());
        }
        self.record(Sent::Reply(text.to_string()));
        Ok(())
    }

    async fn send_reply_tracked(
        &self,
        chat: &str,
        text: &str,
        ctx: &OutboundContext,
        _delivery_id: &str,
    ) -> Result<(), PartialDelivery> {
        let limit = self.part_limit.load(Ordering::SeqCst);
        if limit == 0 {
            return self
                .send_reply(chat, text, ctx)
                .await
                .map_err(|e| PartialDelivery::nothing_delivered(text, e));
        }
        let parts = microclaw::protocol::text::split_text(text, limit);
        send_parts_in_order(parts, |index, part| async move {
            if self
                .fail_part_once
                .compare_exchange(index + 1, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Err(format!("platform refused part {}", index + 1));
            }
            self.record(Sent::Reply(part));
            Ok(())
        })
        .await
    }

    async fn send_notice(
        &self,
        _chat: &str,
        text: &str,
        _ctx: &OutboundContext,
    ) -> Result<Option<String>, String> {
        let id = self.message_id();
        self.record(Sent::Notice {
            id: id.clone(),
            text: text.to_string(),
        });
        Ok(id)
    }

    async fn edit_text(&self, _chat: &str, message_id: &str, text: &str) -> Result<(), String> {
        assert!(self.caps.edit_message, "edit_text without the capability");
        self.record(Sent::Edit {
            id: message_id.to_string(),
            text: text.to_string(),
        });
        Ok(())
    }

    async fn send_buttons(
        &self,
        _chat: &str,
        text: &str,
        buttons: &[ChannelButton],
        _ctx: &OutboundContext,
    ) -> Result<Option<String>, String> {
        assert!(self.caps.buttons, "send_buttons without the capability");
        self.record(Sent::Buttons {
            text: text.to_string(),
            ids: buttons.iter().map(|b| b.id.clone()).collect(),
        });
        Ok(Some("buttons-1".to_string()))
    }

    async fn answer_button(&self, tap: &ButtonTapHandle, ack_text: &str) -> Result<(), String> {
        self.record(Sent::AnswerButton {
            message_id: tap.message_id.clone(),
            ack: ack_text.to_string(),
        });
        Ok(())
    }

    async fn send_typing(&self, _chat: &str, _ctx: &OutboundContext) -> Result<(), String> {
        assert!(
            self.caps.typing_indicator,
            "send_typing without the capability"
        );
        self.record(Sent::Typing);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Scripted model
// ---------------------------------------------------------------------------

/// One model response of a planned turn (`Script::Plan`).
#[derive(Clone, Debug)]
pub(crate) enum Planned {
    /// Call `send_message` with this text.
    Send(String),
    /// Write this text and call a harmless tool in the same step.
    Aside(String),
    /// End the turn with this text.
    Final(String),
    /// End the turn with no visible text.
    Empty,
    /// End the turn with this text, cut off at the output limit.
    CutOff(String),
    /// Call this tool with this input.
    Tool(&'static str, serde_json::Value),
    /// Note the message being answered in `seen`, wait for a gate permit,
    /// then end the turn with this text.
    Gated(String),
}

#[derive(Clone)]
pub(crate) enum Script {
    /// Answer every model call that offers tools with the next planned
    /// response; an exhausted plan answers `plan exhausted`.
    Plan(Arc<Mutex<std::collections::VecDeque<Planned>>>),
    /// Answer with text.
    Reply,
    /// Call `send_message`, then answer with different text.
    SendMessageThenReply,
    /// Call `send_message` with the text of the final answer, then answer.
    SendMessageSameAsReply,
    /// Call a high-risk tool (`bash`), then answer with text.
    HighRiskTool,
    /// Wait at the gate, then answer with `reply N` (N counts the turns).
    GatedReply,
    /// Answer with three lines (`LONG_REPLY`).
    LongReply,
}

/// Three lines; with a 12-byte part limit each line is its own part.
const LONG_REPLY: &str = "part one..\npart two..\npart three";

struct ScriptedLlm {
    script: Script,
    calls: Arc<AtomicUsize>,
    /// `GatedReply` takes one permit per turn.
    gate: Arc<tokio::sync::Semaphore>,
    /// The newest user message each agent turn was asked to answer.
    seen: Arc<Mutex<Vec<String>>>,
}

fn last_user_text(messages: &[Message]) -> String {
    messages
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .map(|m| match &m.content {
            MessageContent::Text(text) => text.clone(),
            MessageContent::Blocks(blocks) => blocks
                .iter()
                .filter_map(|b| match b {
                    ContentBlock::Text { text } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n"),
        })
        .unwrap_or_default()
}

fn has_tool_result(messages: &[Message]) -> bool {
    messages.iter().any(|m| match &m.content {
        MessageContent::Blocks(blocks) => blocks
            .iter()
            .any(|b| matches!(b, ContentBlock::ToolResult { .. })),
        _ => false,
    })
}

#[async_trait::async_trait]
impl LlmProvider for ScriptedLlm {
    async fn send_message(
        &self,
        _system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let tool_use = |name: &str, input: serde_json::Value| MessagesResponse {
            content: vec![ResponseContentBlock::ToolUse {
                id: format!("call-{name}"),
                name: name.to_string(),
                input,
                thought_signature: None,
            }],
            stop_reason: Some("tool_use".into()),
            usage: None,
        };
        if let (Script::Plan(plan), true) = (&self.script, tools.is_some()) {
            let call = self.calls.load(Ordering::SeqCst);
            let text_block = |text: String| ResponseContentBlock::Text { text };
            let end = |text: String, reason: &str| MessagesResponse {
                content: vec![text_block(text)],
                stop_reason: Some(reason.into()),
                usage: None,
            };
            let next = plan.lock().unwrap().pop_front();
            if let Some(Planned::Gated(text)) = next {
                self.seen.lock().unwrap().push(last_user_text(&messages));
                self.gate.acquire().await.expect("gate stays open").forget();
                return Ok(end(text, "end_turn"));
            }
            return Ok(match next {
                None | Some(Planned::Gated(_)) => end("plan exhausted".into(), "end_turn"),
                Some(Planned::Final(text)) => end(text, "end_turn"),
                Some(Planned::CutOff(text)) => end(text, "max_tokens"),
                Some(Planned::Empty) => end(String::new(), "end_turn"),
                Some(Planned::Send(text)) => MessagesResponse {
                    content: vec![ResponseContentBlock::ToolUse {
                        id: format!("plan-send-{call}"),
                        name: "send_message".into(),
                        input: json!({ "text": text }),
                        thought_signature: None,
                    }],
                    stop_reason: Some("tool_use".into()),
                    usage: None,
                },
                Some(Planned::Tool(name, input)) => MessagesResponse {
                    content: vec![ResponseContentBlock::ToolUse {
                        id: format!("plan-call-{call}"),
                        name: name.into(),
                        input,
                        thought_signature: None,
                    }],
                    stop_reason: Some("tool_use".into()),
                    usage: None,
                },
                Some(Planned::Aside(text)) => MessagesResponse {
                    content: vec![
                        text_block(text),
                        ResponseContentBlock::ToolUse {
                            id: format!("plan-tool-{call}"),
                            name: "get_current_time".into(),
                            input: json!({}),
                            thought_signature: None,
                        },
                    ],
                    stop_reason: Some("tool_use".into()),
                    usage: None,
                },
            });
        }
        // Side calls without tools (titles, reviewers) just get text.
        if tools.is_some() && !has_tool_result(&messages) {
            match &self.script {
                Script::Plan(_) => {}
                Script::Reply => {}
                Script::LongReply => {
                    return Ok(MessagesResponse {
                        content: vec![ResponseContentBlock::Text {
                            text: LONG_REPLY.into(),
                        }],
                        stop_reason: Some("end_turn".into()),
                        usage: None,
                    })
                }
                Script::SendMessageThenReply => {
                    return Ok(tool_use("send_message", json!({"text": "sent by tool"})))
                }
                Script::SendMessageSameAsReply => {
                    return Ok(tool_use(
                        "send_message",
                        json!({"text": "reply from agent"}),
                    ))
                }
                Script::HighRiskTool => {
                    return Ok(tool_use("bash", json!({"command": "echo contract"})))
                }
                Script::GatedReply => {
                    let turn = {
                        let mut seen = self.seen.lock().unwrap();
                        seen.push(last_user_text(&messages));
                        seen.len()
                    };
                    self.gate.acquire().await.expect("gate stays open").forget();
                    return Ok(MessagesResponse {
                        content: vec![ResponseContentBlock::Text {
                            text: format!("reply {turn}"),
                        }],
                        stop_reason: Some("end_turn".into()),
                        usage: None,
                    });
                }
            }
        }
        Ok(MessagesResponse {
            content: vec![ResponseContentBlock::Text {
                text: "reply from agent".into(),
            }],
            stop_reason: Some("end_turn".into()),
            usage: Some(microclaw::protocol::llm_types::Usage {
                input_tokens: 1200,
                output_tokens: 34,
                cache_read_input_tokens: 1000,
                cache_creation_input_tokens: 0,
            }),
        })
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// One channel under contract.
struct ChannelCase {
    declaration: &'static ChannelDeclaration,
    chat_types: &'static [(&'static str, ConversationKind)],
    /// The platform gives every message an id, so duplicates can be told.
    has_message_ids: bool,
    /// The platform timestamps messages, so stale ones can be told.
    has_timestamps: bool,
    /// What the channel does with a group message that does not address the
    /// bot. `None` = the channel has no group conversations.
    unaddressed_group: Option<Unaddressed>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Unaddressed {
    /// Stored for group catch-up, not answered.
    Stored,
}

struct Harness {
    case: &'static ChannelCase,
    state: Arc<AppState>,
    adapter: Arc<RecordingAdapter>,
    llm_calls: Arc<AtomicUsize>,
    gate: Arc<tokio::sync::Semaphore>,
    seen: Arc<Mutex<Vec<String>>>,
    channel: String,
    _dir: tempfile::TempDir,
}

/// An `AppState` whose model is a script and whose only channel is
/// `adapter`. The contract harness uses it with the recording adapter; the
/// platform stand-in tests use it with a channel's real adapter.
pub(crate) struct ScriptedState {
    pub state: Arc<AppState>,
    pub llm_calls: Arc<AtomicUsize>,
    /// `Script::GatedReply` takes one permit per turn.
    pub gate: Arc<tokio::sync::Semaphore>,
    pub seen: Arc<Mutex<Vec<String>>>,
}

pub(crate) fn scripted_state(
    cfg: &Config,
    adapter: Arc<dyn ChannelAdapter>,
    script: Script,
) -> ScriptedState {
    let runtime_dir = cfg.runtime_data_dir();
    std::fs::create_dir_all(&runtime_dir).unwrap();
    let mut registry = ChannelRegistry::new();
    registry.register(adapter);
    let channel_registry = Arc::new(registry);

    let db = Arc::new(Database::new(&runtime_dir).unwrap());
    let memory_backend = Arc::new(crate::memory_backend::MemoryBackend::local_only(db.clone()));
    let llm_calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let llm: Box<dyn LlmProvider> = Box::new(ScriptedLlm {
        script,
        calls: llm_calls.clone(),
        gate: gate.clone(),
        seen: seen.clone(),
    });
    let state = Arc::new(AppState {
        config: cfg.clone(),
        channel_registry: channel_registry.clone(),
        db: db.clone(),
        memory: Arc::new(crate::memory::MemoryManager::new(&runtime_dir)),
        skills: Arc::new(crate::skills::SkillManager::from_skills_dir(
            &cfg.skills_data_dir(),
        )),
        hooks: Arc::new(crate::hooks::HookManager::for_tests()),
        llm: Arc::from(llm),
        llm_provider_overrides: Arc::new(tokio::sync::RwLock::new(Default::default())),
        llm_model_overrides: Arc::new(tokio::sync::RwLock::new(Default::default())),
        embedding: None,
        memory_backend: memory_backend.clone(),
        tools: Arc::new(crate::tools::ToolRegistry::new(
            cfg,
            channel_registry,
            db,
            memory_backend,
        )),
        chat_turn_queue: Arc::new(crate::chat_turn_queue::ChatTurnQueue::new(20)),
        skill_review_queue: crate::skill_review::build_skill_review_channel().0,
        metric_exporter: None,
        trace_exporter: None,
        log_exporter: None,
    });
    ScriptedState {
        state,
        llm_calls,
        gate,
        seen,
    }
}

impl Harness {
    fn new(
        case: &'static ChannelCase,
        script: Script,
        configure: impl FnOnce(&mut Config, &str),
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = case.declaration.name;
        // A unique instance name keeps the process-wide duplicate and
        // start-time guards of parallel tests apart.
        let channel = format!("{base}.ct{}", next_seq());

        let mut cfg = Config::test_defaults();
        cfg.telegram_bot_token = String::new();
        cfg.data_dir = dir.path().to_string_lossy().to_string();
        cfg.working_dir = dir.path().join("tmp").to_string_lossy().to_string();
        cfg.working_dir_isolation = crate::config::WorkingDirIsolation::Shared;
        configure(&mut cfg, &channel);
        let runtime_dir = cfg.runtime_data_dir();
        std::fs::create_dir_all(&runtime_dir).unwrap();

        let adapter = Arc::new(RecordingAdapter {
            name: channel.clone(),
            caps: case.declaration.capabilities,
            chat_types: case
                .chat_types
                .iter()
                .map(|(t, k)| (t.to_string(), *k))
                .collect(),
            log: Mutex::new(Vec::new()),
            fail_replies: AtomicBool::new(false),
            part_limit: AtomicUsize::new(0),
            fail_part_once: AtomicUsize::new(0),
            fail_text: Mutex::new(None),
            next_id: AtomicUsize::new(0),
        });
        let ScriptedState {
            state,
            llm_calls,
            gate,
            seen,
        } = scripted_state(&cfg, adapter.clone(), script);
        Harness {
            case,
            state,
            adapter,
            llm_calls,
            gate,
            seen,
            channel,
            _dir: dir,
        }
    }

    fn base(&self) -> &'static str {
        self.case.declaration.name
    }

    /// Run the channel's own translation on a sample event.
    async fn translate(&self, text: &str, group: bool, mention: bool) -> Option<InboundMessage> {
        self.translate_at(text, group, mention, chrono::Utc::now().timestamp_millis())
            .await
    }

    async fn translate_at(
        &self,
        text: &str,
        group: bool,
        mention: bool,
        timestamp_ms: i64,
    ) -> Option<InboundMessage> {
        let sample = ContractSample {
            seq: next_seq(),
            text: text.to_string(),
            group,
            mention,
            timestamp_ms,
        };
        let mut msg = fixture(self.base(), &self.state, self._dir.path(), &sample).await?;
        assert!(
            msg.channel == self.base() || msg.channel.starts_with(&format!("{}.", self.base())),
            "{}: translation produced channel '{}'",
            self.base(),
            msg.channel
        );
        assert!(
            self.case
                .chat_types
                .iter()
                .any(|(t, k)| *t == msg.db_chat_type && *k == msg.chat_kind),
            "{}: chat type '{}' / {:?} is not routed by the adapter",
            self.base(),
            msg.db_chat_type,
            msg.chat_kind
        );
        msg.channel = self.channel.clone();
        Some(msg)
    }

    async fn private(&self, text: &str) -> InboundMessage {
        self.translate(text, false, false)
            .await
            .expect("every channel has private chats")
    }

    async fn run(&self, msg: InboundMessage) -> InboundOutcome {
        process_inbound(self.state.clone(), msg).await
    }

    fn calls(&self) -> usize {
        self.llm_calls.load(Ordering::SeqCst)
    }

    fn replies(&self) -> Vec<String> {
        self.adapter
            .sent()
            .into_iter()
            .filter_map(|s| match s {
                Sent::Reply(text) => Some(text),
                _ => None,
            })
            .collect()
    }

    fn stored(&self, msg: &InboundMessage) -> Vec<(String, bool)> {
        let Ok(chat_id) = self.state.db.resolve_or_create_chat_id(
            &msg.channel,
            &msg.external_chat_id,
            None,
            &msg.db_chat_type,
        ) else {
            return Vec::new();
        };
        self.state
            .db
            .get_all_messages(chat_id)
            .unwrap()
            .into_iter()
            .map(|m| (m.content, m.is_from_bot))
            .collect()
    }
}

/// Feed a sample through the channel's own translation code.
async fn fixture(
    base: &str,
    state: &Arc<AppState>,
    scratch: &Path,
    sample: &ContractSample,
) -> Option<InboundMessage> {
    let _ = (state, scratch);
    match base {
        #[cfg(feature = "channel-telegram")]
        "telegram" => crate::channels::telegram::contract_inbound(state, sample).await,
        #[cfg(feature = "channel-discord")]
        "discord" => crate::channels::discord::contract_inbound(sample),
        #[cfg(feature = "channel-slack")]
        "slack" => crate::channels::slack::contract_inbound(sample),
        #[cfg(feature = "channel-webhook")]
        "webhook" => crate::channels::webhook::contract_inbound(scratch, sample),
        other => panic!("no contract fixture for channel '{other}'"),
    }
}

// --- the contract ----------------------------------------------------------

async fn duplicate_message_is_dropped(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::Reply, |_, _| {});
    let msg = h.private("hello").await;
    if !case.has_message_ids {
        // No platform message id: nothing to dedupe on, and the channel must
        // say so by leaving the id empty.
        assert_eq!(msg.message_id, "", "{}", h.base());
        return;
    }
    assert_ne!(msg.message_id, "", "{}", h.base());
    assert_eq!(h.run(msg.clone()).await, InboundOutcome::Replied);
    assert_eq!(h.run(msg.clone()).await, InboundOutcome::DroppedDuplicate);
    assert_eq!(h.replies(), ["reply from agent"], "{}", h.base());
    assert_eq!(h.calls(), 1);
    let user_rows = h.stored(&msg).iter().filter(|(_, bot)| !bot).count();
    assert_eq!(user_rows, 1, "{}: stored once", h.base());
}

async fn pre_start_message_is_dropped(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::Reply, |_, _| {});
    let an_hour_ago = chrono::Utc::now().timestamp_millis() - 3_600_000;
    let stale = h
        .translate_at("from before the restart", false, false, an_hour_ago)
        .await
        .expect("private message");
    mark_channel_started(&h.channel);
    if !case.has_timestamps {
        assert_eq!(stale.timestamp_ms, None, "{}", h.base());
        return;
    }
    assert!(
        stale
            .timestamp_ms
            .is_some_and(|ts| (ts - an_hour_ago).abs() < 1_000),
        "{}: translation must carry the platform timestamp",
        h.base()
    );
    assert_eq!(h.run(stale.clone()).await, InboundOutcome::DroppedPreStart);
    assert!(h.adapter.sent().is_empty());
    assert_eq!(h.calls(), 0);
    assert!(h.stored(&stale).is_empty(), "{}: not stored", h.base());

    // A message sent after the start is processed. (Some platforms stamp
    // messages in whole seconds, hence the margin.)
    let soon = chrono::Utc::now().timestamp_millis() + 2_000;
    let fresh = h
        .translate_at("after the restart", false, false, soon)
        .await
        .expect("private message");
    assert_eq!(h.run(fresh).await, InboundOutcome::Replied);
}

async fn slash_command_is_answered_without_the_agent(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::Reply, |_, _| {});
    let msg = h.private("/help").await;
    assert_eq!(h.run(msg.clone()).await, InboundOutcome::CommandAnswered);
    assert_eq!(h.calls(), 0, "{}: the agent must not run", h.base());
    let notices: Vec<String> = h
        .adapter
        .sent()
        .into_iter()
        .filter_map(|s| match s {
            Sent::Notice { text, .. } => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(notices.len(), 1, "{}", h.base());
    assert!(
        notices[0].contains("/status"),
        "{}: {}",
        h.base(),
        notices[0]
    );
    assert!(h.replies().is_empty());
    assert!(
        h.stored(&msg).is_empty(),
        "{}: commands are not history",
        h.base()
    );

    let unknown = h.private("/definitely-not-a-command").await;
    assert_eq!(h.run(unknown).await, InboundOutcome::CommandAnswered);
    assert_eq!(h.calls(), 0);
}

async fn unaddressed_group_message_is_not_answered(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::Reply, |_, _| {});
    let Some(expected) = case.unaddressed_group else {
        assert!(
            h.translate("chatter", true, false).await.is_none(),
            "{}: declared to have no group chats",
            h.base()
        );
        return;
    };
    match h
        .translate("just chatting among ourselves", true, false)
        .await
    {
        Some(msg) => {
            assert_eq!(expected, Unaddressed::Stored, "{}", h.base());
            assert_eq!(msg.chat_kind, ConversationKind::Group);
            assert!(!msg.addressed, "{}", h.base());
            assert_eq!(h.run(msg.clone()).await, InboundOutcome::StoredOnly);
            assert_eq!(
                h.stored(&msg),
                [("just chatting among ourselves".to_string(), false)],
                "{}: stored for catch-up",
                h.base()
            );
        }
        None => panic!("{}: an adapter must not drop group chatter", h.base()),
    }
    assert!(h.adapter.sent().is_empty(), "{}: nothing is sent", h.base());
    assert_eq!(h.calls(), 0);

    // The same group answers once the bot is mentioned.
    let addressed = h
        .translate("what do you think?", true, true)
        .await
        .expect("mentioned group message");
    assert!(addressed.addressed, "{}", h.base());
    assert_eq!(h.run(addressed).await, InboundOutcome::Replied);
    assert_eq!(h.replies(), ["reply from agent"]);
}

async fn final_reply_is_suppressed_when_it_repeats_send_message(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::SendMessageSameAsReply, |_, _| {});
    let msg = h.private("tell me through the tool").await;
    let outcome = h.run(msg.clone()).await;
    let sent = h.adapter.sent();
    assert_eq!(outcome, InboundOutcome::ReplySuppressed, "{}", h.base());
    assert!(
        sent.contains(&Sent::Text("reply from agent".into())),
        "{}: send_message delivers through the adapter: {sent:?}",
        h.base()
    );
    assert!(h.replies().is_empty(), "{}: no second copy", h.base());
    assert_eq!(h.calls(), 2);
}

/// `send_message` sent a first part; the final reply is the rest of the
/// answer and must reach the chat.
async fn final_reply_is_delivered_after_a_different_send_message(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::SendMessageThenReply, |_, _| {});
    let msg = h.private("tell me in two parts").await;
    let outcome = h.run(msg.clone()).await;
    let sent = h.adapter.sent();
    assert_eq!(outcome, InboundOutcome::Replied, "{}", h.base());
    assert!(
        sent.contains(&Sent::Text("sent by tool".into())),
        "{}: send_message delivers through the adapter: {sent:?}",
        h.base()
    );
    assert_eq!(h.replies(), ["reply from agent"], "{}", h.base());
    assert_eq!(h.calls(), 2);
}

async fn approval_prompt_uses_buttons_only_when_the_channel_has_them(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::HighRiskTool, |cfg, channel| {
        cfg.high_risk_tool_user_confirmation_required = true;
        cfg.approval_channels.push(channel.to_string());
    });
    let msg = h.private("run something risky").await;
    assert_eq!(h.run(msg.clone()).await, InboundOutcome::Replied);

    // The prompt itself is always text with the numbered options.
    let replies = h.replies();
    assert_eq!(replies.len(), 1, "{}", h.base());
    assert!(
        replies[0].contains("waiting for your confirmation"),
        "{}",
        replies[0]
    );
    assert!(replies[0].contains("reply \"1\""), "{}", replies[0]);

    let buttons: Vec<Vec<String>> = h
        .adapter
        .sent()
        .into_iter()
        .filter_map(|s| match s {
            Sent::Buttons { ids, .. } => Some(ids),
            _ => None,
        })
        .collect();
    if !case.declaration.capabilities.buttons {
        assert!(buttons.is_empty(), "{}: text prompt only", h.base());
        return;
    }
    assert_eq!(buttons.len(), 1, "{}: one button row", h.base());
    let ids = &buttons[0];
    assert_eq!(ids.len(), 3);
    let (choice, chat_id, kind) = parse_approval_button_id(&ids[2]).expect("button id");
    assert_eq!((choice, kind), (3, ConversationKind::Private));

    // A tap re-enters the pipeline as the synthetic "3" reply.
    let calls_before = h.calls();
    let handled = process_button_tap(
        h.state.clone(),
        ButtonTap {
            channel: h.channel.clone(),
            button_id: ids[2].clone(),
            clicker_name: "alice".into(),
            clicker_id: Some("alice".into()),
            handle: ButtonTapHandle {
                external_chat_id: msg.external_chat_id.clone(),
                message_id: Some("buttons-1".into()),
                callback_token: None,
            },
            thread: None,
            bot_username: BOT_NAME.into(),
        },
    )
    .await;
    assert!(handled);
    assert!(
        h.adapter.sent().iter().any(|s| matches!(
            s,
            Sent::AnswerButton { message_id: Some(id), ack } if id == "buttons-1" && ack.contains("Deny")
        )),
        "{}: the tap is acknowledged",
        h.base()
    );
    let history = h.state.db.get_all_messages(chat_id).unwrap();
    assert!(
        history.iter().any(|m| m.content == "3" && !m.is_from_bot),
        "{}: the choice is stored as a user reply",
        h.base()
    );
    assert!(h.calls() > calls_before, "{}: a turn runs", h.base());

    // A button that is not ours is ignored.
    let foreign = ButtonTap {
        channel: h.channel.clone(),
        button_id: "someone-elses-button".into(),
        clicker_name: "alice".into(),
        clicker_id: Some("alice".into()),
        handle: ButtonTapHandle::default(),
        thread: None,
        bot_username: BOT_NAME.into(),
    };
    assert!(!process_button_tap(h.state.clone(), foreign).await);
}

async fn progress_heartbeat_edits_in_place_when_edit_is_supported(case: &'static ChannelCase) {
    let base = case.declaration.name;
    let h = Harness::new(case, Script::Reply, |cfg, _| {
        cfg.channels.insert(
            base.to_string(),
            serde_yaml::from_str(
                "progress_updates:\n  enabled: true\n  min_turn_seconds: 0\n  update_interval_seconds: 5\n",
            )
            .unwrap(),
        );
    });
    let msg = h.private("do the long thing").await;
    assert_eq!(h.run(msg).await, InboundOutcome::Replied);

    let sent = h.adapter.sent();
    let notices: Vec<&Sent> = sent
        .iter()
        .filter(|s| matches!(s, Sent::Notice { .. }))
        .collect();
    let edits: Vec<&Sent> = sent
        .iter()
        .filter(|s| matches!(s, Sent::Edit { .. }))
        .collect();
    if !case.declaration.capabilities.edit_message {
        assert!(
            notices.is_empty(),
            "{base}: no heartbeat without edit: {sent:?}"
        );
        assert!(edits.is_empty());
        return;
    }
    // One progress message, then edits of that same message, ending "Done".
    let [Sent::Notice {
        id: Some(progress_id),
        text,
    }] = notices.as_slice()
    else {
        panic!("{base}: expected exactly one progress message: {sent:?}");
    };
    assert!(text.contains("Working"), "{text}");
    assert!(!edits.is_empty(), "{base}: {sent:?}");
    for edit in &edits {
        let Sent::Edit { id, .. } = edit else {
            unreachable!()
        };
        assert_eq!(id, progress_id, "{base}: edits target the progress message");
    }
    let Some(Sent::Edit { text: last, .. }) = edits.last() else {
        unreachable!()
    };
    assert_eq!(last, crate::channels::event_tap::progress_done_text());
    assert_eq!(h.replies(), ["reply from agent"]);
}

async fn failed_send_lands_in_the_outbox(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::Reply, |_, _| {});
    h.adapter.fail_replies.store(true, Ordering::SeqCst);
    let msg = h.private("answer me").await;
    assert_eq!(h.state.db.count_outbox_pending().unwrap(), 0);
    assert_eq!(
        h.run(msg.clone()).await,
        InboundOutcome::ReplyQueuedToOutbox
    );
    assert_eq!(
        h.state.db.count_outbox_pending().unwrap(),
        1,
        "{}",
        h.base()
    );
    assert!(h.replies().is_empty());
    // Not in history yet: the outbox stores it once it is delivered.
    assert!(
        h.stored(&msg).iter().all(|(_, from_bot)| !from_bot),
        "{}",
        h.base()
    );
}

/// The outbox gives up on a reply: the chat gets a short notice, and a note
/// for the model's next turn says the reply was never seen.
async fn a_reply_the_outbox_gives_up_on_is_reported(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::Reply, |_, _| {});
    let base = h.base();
    h.adapter.fail_replies.store(true, Ordering::SeqCst);
    *h.adapter.fail_text.lock().unwrap() = Some("reply from agent".to_string());
    let msg = h.private("answer me").await;
    assert_eq!(
        h.run(msg.clone()).await,
        InboundOutcome::ReplyQueuedToOutbox,
        "{base}"
    );

    // One attempt short of the limit, due now.
    let due = chrono::Utc::now().to_rfc3339();
    let rows = h.state.db.list_due_outbox_messages(&due, 10).unwrap();
    assert_eq!(rows.len(), 1, "{base}");
    h.state
        .db
        .mark_outbox_retry(rows[0].id, 7, Some("2000-01-01T00:00:00Z"), "down", false)
        .unwrap();
    crate::outbox::flush_outbox_once(&h.state, 50).await;

    assert_eq!(h.state.db.count_outbox_pending().unwrap(), 0, "{base}");
    let notices: Vec<String> = h
        .adapter
        .sent()
        .into_iter()
        .filter_map(|s| match s {
            Sent::Text(text) => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(notices.len(), 1, "{base}: one notice, {notices:?}");
    assert!(
        notices[0].contains("could not be delivered"),
        "{base}: {notices:?}"
    );
    let stored = h.stored(&msg);
    assert!(
        stored.iter().any(|(content, from_bot)| !from_bot
            && content.starts_with("[undelivered reply]")
            && content.contains("reply from agent")),
        "{base}: the model is told on its next turn: {stored:?}"
    );

    // Giving up is reported once.
    crate::outbox::flush_outbox_once(&h.state, 50).await;
    let texts = h
        .adapter
        .sent()
        .iter()
        .filter(|s| matches!(s, Sent::Text(_)))
        .count();
    assert_eq!(texts, 1, "{base}");
}

/// A reply split into three parts whose second part fails: the first part
/// is not sent again, the outbox sends exactly parts two and three, and the
/// whole reply is stored in history once.
async fn partial_reply_resumes_at_the_failed_part(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::LongReply, |_, _| {});
    let base = h.base();
    h.adapter.part_limit.store(12, Ordering::SeqCst);
    h.adapter.fail_part_once.store(2, Ordering::SeqCst);
    let msg = h.private("tell me everything").await;

    assert_eq!(
        h.run(msg.clone()).await,
        InboundOutcome::ReplyQueuedToOutbox,
        "{base}"
    );
    assert_eq!(h.replies(), ["part one..\n"], "{base}: only part 1 arrived");
    assert_eq!(
        h.state.db.count_outbox_pending().unwrap(),
        2,
        "{base}: parts 2 and 3 are queued, part 1 is recorded as delivered"
    );
    assert!(
        h.stored(&msg).iter().all(|(_, from_bot)| !from_bot),
        "{base}: not in history until every part is out"
    );

    crate::outbox::flush_outbox_once(&h.state, 50).await;

    let retried: Vec<String> = h
        .adapter
        .sent()
        .into_iter()
        .filter_map(|s| match s {
            Sent::Text(text) => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(
        retried,
        ["part two..\n", "part three"],
        "{base}: the retry sends parts 2 and 3 only, in order"
    );
    assert_eq!(
        h.replies(),
        ["part one..\n"],
        "{base}: part 1 is not repeated"
    );
    assert_eq!(h.state.db.count_outbox_pending().unwrap(), 0, "{base}");
    let from_bot: Vec<String> = h
        .stored(&msg)
        .into_iter()
        .filter_map(|(content, from_bot)| from_bot.then_some(content))
        .collect();
    assert_eq!(from_bot, [LONG_REPLY], "{base}: stored once, whole");

    // Nothing is left to send on the next tick.
    crate::outbox::flush_outbox_once(&h.state, 50).await;
    assert_eq!(h.adapter.sent().len(), 3 + typing_count(&h), "{base}");
}

fn typing_count(h: &Harness) -> usize {
    h.adapter
        .sent()
        .iter()
        .filter(|s| matches!(s, Sent::Typing))
        .count()
}

/// Poll until `done()` or fail with `what` after ten seconds.
async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..400 {
        if done() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// A message that arrives while a turn is running is queued; once the turn
/// ends it gets its own turn, and that turn's reply is delivered like any
/// other (and falls back to the outbox when the send fails).
async fn queued_message_gets_its_own_delivered_reply(case: &'static ChannelCase) {
    for failing_platform in [false, true] {
        let h = Harness::new(case, Script::GatedReply, |cfg, _| {
            // With injection on, a message that arrives early enough is
            // folded into the running turn instead; the rerun under test
            // answers the ones that arrive after the last injection point.
            cfg.enable_mid_turn_injection = false;
        });
        let base = h.base();
        let first = h.private("first question").await;
        let second = h.private("second question").await;
        assert_eq!(first.external_chat_id, second.external_chat_id, "{base}");

        let running = tokio::spawn(process_inbound(h.state.clone(), first.clone()));
        eventually("the first turn to reach the model", || {
            h.seen.lock().unwrap().len() == 1
        })
        .await;
        assert_eq!(
            h.run(second.clone()).await,
            InboundOutcome::Queued,
            "{base}"
        );
        assert!(h.replies().is_empty(), "{base}");

        h.adapter
            .fail_replies
            .store(failing_platform, Ordering::SeqCst);
        h.gate.add_permits(8);
        let first_outcome = running.await.unwrap();

        if failing_platform {
            assert_eq!(first_outcome, InboundOutcome::ReplyQueuedToOutbox, "{base}");
            eventually("both replies to be queued in the outbox", || {
                h.state.db.count_outbox_pending().unwrap() == 2
            })
            .await;
            assert!(h.replies().is_empty(), "{base}");
        } else {
            assert_eq!(first_outcome, InboundOutcome::Replied, "{base}");
            eventually("the reply to the queued message", || h.replies().len() == 2).await;
            assert_eq!(h.replies(), ["reply 1", "reply 2"], "{base}");
            assert_eq!(h.state.db.count_outbox_pending().unwrap(), 0, "{base}");
            // A reply is stored after it is sent, so wait for the second one to
            // land instead of reading the history the moment it was delivered.
            let stored_replies = || -> Vec<String> {
                h.stored(&second)
                    .into_iter()
                    .filter_map(|(content, from_bot)| from_bot.then_some(content))
                    .collect()
            };
            eventually("both replies stored", || stored_replies().len() == 2).await;
            assert_eq!(
                stored_replies(),
                ["reply 1", "reply 2"],
                "{base}: stored replies"
            );
        }

        // The second turn was asked the queued question, exactly once.
        let seen = h.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{base}: {seen:?}");
        assert!(seen[0].contains("first question"), "{base}: {seen:?}");
        assert!(seen[1].contains("second question"), "{base}: {seen:?}");
        assert!(!seen[1].contains("first question"), "{base}: {seen:?}");
    }
}

async fn typing_indicator_follows_the_capability(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::Reply, |_, _| {});
    let msg = h.private("hello").await;
    assert_eq!(h.run(msg).await, InboundOutcome::Replied);
    // The adapter panics on `send_typing` without the capability; with it,
    // the indicator is shown at least once per turn (the task may not have
    // been polled on a very fast turn, so only the negative is strict).
    if !case.declaration.capabilities.typing_indicator {
        assert!(!h.adapter.sent().contains(&Sent::Typing), "{}", h.base());
    }
}

// --- 1.1: operators, usage footer, budgets ----------------------------------

/// Audit rows of a channel instance (written in the background).
async fn audit_rows(
    h: &Harness,
    want: usize,
) -> Vec<microclaw::engine::storage::db::ToolCallAuditRecord> {
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = h
            .state
            .db
            .list_tool_call_audit(&microclaw::engine::storage::db::ToolCallAuditQuery {
                channel: Some(h.channel.clone()),
                limit: 100,
                ..Default::default()
            })
            .unwrap();
        if rows.len() >= want {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    rows
}

async fn non_operator_is_refused_high_risk_tools_and_told_why(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::HighRiskTool, |cfg, channel| {
        cfg.high_risk_tool_user_confirmation_required = true;
        cfg.approval_channels.push(channel.to_string());
        cfg.operators
            .insert(channel.to_string(), vec!["the-operator".into()]);
    });
    let mut msg = h.private("run something risky").await;
    msg.sender_id = Some("mallory".into());
    assert_eq!(h.run(msg).await, InboundOutcome::Replied);

    // No approval prompt and no buttons: the call was refused outright and
    // the model answered after reading the refusal.
    let replies = h.replies();
    assert!(
        !replies
            .iter()
            .any(|r| r.contains("waiting for your confirmation")),
        "{}: {replies:?}",
        h.base()
    );
    assert!(
        replies.iter().any(|r| r.contains("reply from agent")),
        "{}: {replies:?}",
        h.base()
    );
    assert!(
        !h.adapter
            .sent()
            .iter()
            .any(|s| matches!(s, Sent::Buttons { .. })),
        "{}",
        h.base()
    );
    let rows = audit_rows(&h, 1).await;
    assert!(
        rows.iter().any(|r| r.tool == "bash"
            && r.outcome == "denied_operator"
            && r.sender_id.as_deref() == Some("mallory")),
        "{}: {rows:?}",
        h.base()
    );
}

async fn operator_keeps_the_approval_prompt(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::HighRiskTool, |cfg, channel| {
        cfg.high_risk_tool_user_confirmation_required = true;
        cfg.approval_channels.push(channel.to_string());
        cfg.operators
            .insert(channel.to_string(), vec!["the-operator".into()]);
    });
    let mut msg = h.private("run something risky").await;
    msg.sender_id = Some("the-operator".into());
    assert_eq!(h.run(msg).await, InboundOutcome::Replied);
    let replies = h.replies();
    assert!(
        replies[0].contains("waiting for your confirmation"),
        "{}: {replies:?}",
        h.base()
    );
    let rows = audit_rows(&h, 1).await;
    assert!(
        rows.iter().any(|r| r.tool == "bash"
            && r.outcome == "approval_required"
            && r.sender_id.as_deref() == Some("the-operator")),
        "{}: {rows:?}",
        h.base()
    );
}

async fn only_an_operator_may_tap_an_approval_button(case: &'static ChannelCase) {
    if !case.declaration.capabilities.buttons {
        return;
    }
    let h = Harness::new(case, Script::Reply, |cfg, channel| {
        cfg.operators
            .insert(channel.to_string(), vec!["the-operator".into()]);
    });
    let msg = h.private("hello").await;
    assert_eq!(h.run(msg.clone()).await, InboundOutcome::Replied);
    let chat_id = h
        .state
        .db
        .resolve_or_create_chat_id(&msg.channel, &msg.external_chat_id, None, &msg.db_chat_type)
        .unwrap();
    let calls_before = h.calls();
    let tap = |clicker: &str| ButtonTap {
        channel: h.channel.clone(),
        button_id: crate::channels::inbound::approval_button_id(
            1,
            chat_id,
            ConversationKind::Private,
        ),
        clicker_name: clicker.into(),
        clicker_id: Some(clicker.into()),
        handle: ButtonTapHandle {
            external_chat_id: msg.external_chat_id.clone(),
            message_id: Some("buttons-9".into()),
            callback_token: None,
        },
        thread: None,
        bot_username: BOT_NAME.into(),
    };
    assert!(process_button_tap(h.state.clone(), tap("mallory")).await);
    assert!(
        h.adapter.sent().iter().any(|s| matches!(
            s,
            Sent::AnswerButton { ack, .. } if ack.contains("Only an operator")
        )),
        "{}: the tap is answered with the refusal",
        h.base()
    );
    let history = h.state.db.get_all_messages(chat_id).unwrap();
    assert!(
        !history.iter().any(|m| m.content == "1" && !m.is_from_bot),
        "{}: a non-operator's choice is not stored",
        h.base()
    );
    assert_eq!(h.calls(), calls_before, "{}: no turn runs", h.base());
}

async fn usage_footer_is_shown_but_not_stored(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::Reply, |cfg, _| {
        cfg.usage_footer = crate::config::UsageFooterMode::Tokens;
    });
    let msg = h.private("hello").await;
    assert_eq!(h.run(msg.clone()).await, InboundOutcome::Replied);
    let replies = h.replies();
    let last = replies.last().expect("a reply");
    assert!(
        last.contains("reply from agent")
            && last
                .trim_end()
                .ends_with("1,200 in · 34 out · 1,000 cached tokens"),
        "{}: {last:?}",
        h.base()
    );
    let stored = h.stored(&msg);
    assert!(
        stored
            .iter()
            .any(|(text, bot)| *bot && text == "reply from agent"),
        "{}: the stored reply has no footer: {stored:?}",
        h.base()
    );
}

async fn turn_over_a_budget_is_refused_with_a_message(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::Reply, |cfg, _| {
        cfg.budgets.daily_tokens = 1;
    });
    h.state
        .db
        .log_llm_usage(1, "elsewhere", "p", "m", 5, 5, "agent_loop")
        .unwrap();
    let msg = h.private("hello").await;
    let calls_before = h.calls();
    assert_eq!(h.run(msg).await, InboundOutcome::Replied);
    let replies = h.replies();
    assert!(
        replies.iter().any(|r| r.contains("Usage limit reached")),
        "{}: {replies:?}",
        h.base()
    );
    assert_eq!(h.calls(), calls_before, "{}: no model call", h.base());
}

// --- 1.1.1: queued notice, sub-agent reports --------------------------------

fn notices(h: &Harness) -> Vec<String> {
    h.adapter
        .sent()
        .into_iter()
        .filter_map(|s| match s {
            Sent::Notice { text, .. } => Some(text),
            _ => None,
        })
        .collect()
}

fn chat_of(h: &Harness, msg: &InboundMessage) -> i64 {
    h.state
        .db
        .resolve_or_create_chat_id(&msg.channel, &msg.external_chat_id, None, &msg.db_chat_type)
        .unwrap()
}

fn report(h: &Harness, chat_id: i64, sender_id: Option<String>, restricted: bool) -> ChatFollowUp {
    ChatFollowUp {
        channel: h.channel.clone(),
        chat_id,
        sender_name: SUBAGENT_REPORT_SENDER.to_string(),
        content: "[sub-agent research (run-1) finished: completed]\nThe answer is 42.".into(),
        sender_id,
        restricted,
    }
}

/// A message that has to wait behind a running turn is acknowledged at once,
/// once per turn however many arrive, in the chat's language.
async fn queued_message_gets_one_immediate_notice(case: &'static ChannelCase) {
    for (first_text, later, chinese) in [
        (
            "first question",
            ["second question", "third question"],
            false,
        ),
        ("第一个问题", ["第二个问题", "第三个问题"], true),
    ] {
        let h = Harness::new(case, Script::GatedReply, |cfg, _| {
            cfg.enable_mid_turn_injection = false;
        });
        let base = h.base();
        let first = h.private(first_text).await;
        let running = tokio::spawn(process_inbound(h.state.clone(), first));
        eventually("the first turn to reach the model", || {
            h.seen.lock().unwrap().len() == 1
        })
        .await;
        for text in later {
            let msg = h.private(text).await;
            assert_eq!(h.run(msg).await, InboundOutcome::Queued, "{base}");
        }
        let expected = queued_ack_text(chinese);
        let acks: Vec<String> = notices(&h).into_iter().filter(|n| n == expected).collect();
        assert_eq!(acks.len(), 1, "{base}: {:?}", notices(&h));
        assert!(h.replies().is_empty(), "{base}");

        h.gate.add_permits(8);
        running.await.unwrap();
        eventually("the queued messages answered", || h.replies().len() == 2).await;
        assert_eq!(
            notices(&h).iter().filter(|n| *n == expected).count(),
            1,
            "{base}: no second notice"
        );
    }
}

/// A finished sub-agent run's report reaches the chat's main agent, which
/// writes the reply; the reply is delivered like any other. The report is
/// stored without a sender record, and no "queued" notice goes out for it.
async fn subagent_report_is_answered_by_the_main_agent(case: &'static ChannelCase) {
    let h = Harness::new(case, Script::GatedReply, |_, _| {});
    let base = h.base();
    h.gate.add_permits(8);
    let msg = h.private("hello").await;
    let chat_id = chat_of(&h, &msg);
    install_follow_up_handler(&h.state);
    assert!(h.state.channel_registry.dispatch_follow_up(report(
        &h,
        chat_id,
        msg.sender_id.clone(),
        false
    )));

    eventually("the reply about the report", || h.replies().len() == 1).await;
    assert_eq!(h.replies(), ["reply 1"], "{base}");
    let seen = h.seen.lock().unwrap().clone();
    assert!(
        seen[0].contains("finished: completed") && seen[0].contains("The answer is 42."),
        "{base}: {seen:?}"
    );
    let stored = h.state.db.get_all_messages(chat_id).unwrap();
    let report_row = stored
        .iter()
        .find(|m| m.content.contains("finished: completed"))
        .expect("report stored");
    assert!(!report_row.is_from_bot, "{base}");
    assert_eq!(report_row.sender_name, SUBAGENT_REPORT_SENDER, "{base}");
    assert!(
        h.state
            .db
            .message_sender_keys(chat_id, std::slice::from_ref(&report_row.id))
            .unwrap()
            .is_empty(),
        "{base}: the report must not be attributed to a member"
    );
    assert!(notices(&h).is_empty(), "{base}: {:?}", notices(&h));
}

/// A report that arrives while a turn runs is folded into it (mid-turn
/// injection, without the user-facing "folding it in" echo), or answered by
/// a turn of its own right after it.
async fn subagent_report_behind_a_running_turn_is_answered_after_it(case: &'static ChannelCase) {
    for inject in [false, true] {
        let h = Harness::new(case, Script::GatedReply, |cfg, _| {
            cfg.enable_mid_turn_injection = inject;
        });
        let base = h.base();
        let first = h.private("first question").await;
        let chat_id = chat_of(&h, &first);
        let running = tokio::spawn(process_inbound(h.state.clone(), first.clone()));
        eventually("the first turn to reach the model", || {
            h.seen.lock().unwrap().len() == 1
        })
        .await;
        assert_eq!(
            process_follow_up(h.state.clone(), report(&h, chat_id, None, false)).await,
            InboundOutcome::Queued,
            "{base}"
        );
        h.gate.add_permits(8);
        running.await.unwrap();

        if inject {
            // Folded into the running turn: one reply, written after the
            // model saw the report.
            eventually("the folded reply", || h.replies().len() == 1).await;
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            assert_eq!(h.replies(), ["reply 2"], "{base}");
        } else {
            eventually("the reply to the report", || h.replies().len() == 2).await;
            assert_eq!(h.replies(), ["reply 1", "reply 2"], "{base}");
        }
        let seen = h.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{base}: {seen:?}");
        assert!(seen[1].contains("finished: completed"), "{base}: {seen:?}");
        assert!(
            !notices(&h).iter().any(|n| n.contains("follow-up")),
            "{base}: a runtime report is not echoed as the user's follow-up: {:?}",
            notices(&h)
        );
    }
}

/// The turn that answers a report acts for the person who started the run,
/// and fails closed: a requester who was not an operator, or an unknown one
/// on a channel with an operator list, cannot run operator-only tools.
async fn subagent_report_turn_acts_for_the_requester_fail_closed(case: &'static ChannelCase) {
    for (sender, restricted, outcome) in [
        (Some("the-operator"), true, "denied_operator"),
        (None, false, "denied_operator"),
        (Some("the-operator"), false, "approval_required"),
    ] {
        let h = Harness::new(case, Script::HighRiskTool, |cfg, channel| {
            cfg.high_risk_tool_user_confirmation_required = true;
            cfg.approval_channels.push(channel.to_string());
            cfg.operators
                .insert(channel.to_string(), vec!["the-operator".into()]);
        });
        let base = h.base();
        let msg = h.private("unused").await;
        let chat_id = chat_of(&h, &msg);
        let follow_up = report(&h, chat_id, sender.map(str::to_string), restricted);
        assert_eq!(
            process_follow_up(h.state.clone(), follow_up).await,
            InboundOutcome::Replied,
            "{base}"
        );
        let rows = audit_rows(&h, 1).await;
        assert!(
            rows.iter().any(|r| r.tool == "bash"
                && r.outcome == outcome
                && r.sender_id.as_deref() == sender),
            "{base} ({sender:?}, restricted={restricted}): {rows:?}"
        );
    }
}

// --- the channels ----------------------------------------------------------

mod invariant;
mod scheduled;

macro_rules! contract {
    ($module:ident, $feature:literal, $case:expr) => {
        #[cfg(feature = $feature)]
        mod $module {
            use super::*;

            static CASE: ChannelCase = $case;

            #[test]
            fn recording_adapter_has_the_declared_capabilities() {
                // The real adapter is checked against the same declaration in
                // its own module; this ties the harness to it.
                assert_eq!(
                    crate::channels::registry::descriptor(CASE.declaration.name)
                        .expect("registered")
                        .capabilities(),
                    CASE.declaration.capabilities
                );
            }

            #[tokio::test]
            async fn delivery_invariant_holds_for_generated_turns() {
                super::invariant::holds_for_generated_turns(&CASE).await;
            }

            #[tokio::test]
            async fn scheduled_run_that_sends_its_answer_delivers_it_once() {
                super::scheduled::run_that_sends_its_answer_delivers_it_once(&CASE).await;
            }

            #[tokio::test]
            async fn scheduled_run_delivers_tool_text_and_a_different_answer() {
                super::scheduled::run_delivers_tool_text_and_a_different_answer(&CASE).await;
            }

            #[tokio::test]
            async fn scheduled_run_whose_answer_is_refused_is_delivered_later() {
                super::scheduled::run_whose_answer_is_refused_is_delivered_later(&CASE).await;
            }

            #[tokio::test]
            async fn scheduled_run_sees_its_own_task_in_the_list() {
                super::scheduled::run_sees_its_own_task_in_the_list(&CASE).await;
            }

            #[tokio::test]
            async fn scheduled_run_waits_for_the_turn_in_its_chat() {
                super::scheduled::run_waits_for_the_turn_in_its_chat(&CASE).await;
            }

            #[tokio::test]
            async fn messages_and_tasks_at_once_keep_one_whole_session() {
                super::scheduled::messages_and_tasks_at_once_keep_one_whole_session(&CASE).await;
            }

            #[tokio::test]
            async fn duplicate_message_is_dropped() {
                super::duplicate_message_is_dropped(&CASE).await;
            }

            #[tokio::test]
            async fn pre_start_message_is_dropped() {
                super::pre_start_message_is_dropped(&CASE).await;
            }

            #[tokio::test]
            async fn slash_command_is_answered_without_the_agent() {
                super::slash_command_is_answered_without_the_agent(&CASE).await;
            }

            #[tokio::test]
            async fn unaddressed_group_message_is_not_answered() {
                super::unaddressed_group_message_is_not_answered(&CASE).await;
            }

            #[tokio::test]
            async fn final_reply_is_suppressed_when_it_repeats_send_message() {
                super::final_reply_is_suppressed_when_it_repeats_send_message(&CASE).await;
            }

            #[tokio::test]
            async fn final_reply_is_delivered_after_a_different_send_message() {
                super::final_reply_is_delivered_after_a_different_send_message(&CASE).await;
            }

            #[tokio::test]
            async fn approval_prompt_uses_buttons_only_when_the_channel_has_them() {
                super::approval_prompt_uses_buttons_only_when_the_channel_has_them(&CASE).await;
            }

            #[tokio::test]
            async fn progress_heartbeat_edits_in_place_when_edit_is_supported() {
                super::progress_heartbeat_edits_in_place_when_edit_is_supported(&CASE).await;
            }

            #[tokio::test]
            async fn failed_send_lands_in_the_outbox() {
                super::failed_send_lands_in_the_outbox(&CASE).await;
            }

            #[tokio::test]
            async fn a_reply_the_outbox_gives_up_on_is_reported() {
                super::a_reply_the_outbox_gives_up_on_is_reported(&CASE).await;
            }

            #[tokio::test]
            async fn partial_reply_resumes_at_the_failed_part() {
                super::partial_reply_resumes_at_the_failed_part(&CASE).await;
            }

            #[tokio::test]
            async fn queued_message_gets_its_own_delivered_reply() {
                super::queued_message_gets_its_own_delivered_reply(&CASE).await;
            }

            #[tokio::test]
            async fn typing_indicator_follows_the_capability() {
                super::typing_indicator_follows_the_capability(&CASE).await;
            }

            #[tokio::test]
            async fn non_operator_is_refused_high_risk_tools_and_told_why() {
                super::non_operator_is_refused_high_risk_tools_and_told_why(&CASE).await;
            }

            #[tokio::test]
            async fn operator_keeps_the_approval_prompt() {
                super::operator_keeps_the_approval_prompt(&CASE).await;
            }

            #[tokio::test]
            async fn only_an_operator_may_tap_an_approval_button() {
                super::only_an_operator_may_tap_an_approval_button(&CASE).await;
            }

            #[tokio::test]
            async fn usage_footer_is_shown_but_not_stored() {
                super::usage_footer_is_shown_but_not_stored(&CASE).await;
            }

            #[tokio::test]
            async fn turn_over_a_budget_is_refused_with_a_message() {
                super::turn_over_a_budget_is_refused_with_a_message(&CASE).await;
            }

            #[tokio::test]
            async fn queued_message_gets_one_immediate_notice() {
                super::queued_message_gets_one_immediate_notice(&CASE).await;
            }

            #[tokio::test]
            async fn subagent_report_is_answered_by_the_main_agent() {
                super::subagent_report_is_answered_by_the_main_agent(&CASE).await;
            }

            #[tokio::test]
            async fn subagent_report_behind_a_running_turn_is_answered_after_it() {
                super::subagent_report_behind_a_running_turn_is_answered_after_it(&CASE).await;
            }

            #[tokio::test]
            async fn subagent_report_turn_acts_for_the_requester_fail_closed() {
                super::subagent_report_turn_acts_for_the_requester_fail_closed(&CASE).await;
            }
        }
    };
}

use crate::channels::capabilities as caps;
use ConversationKind::{Group, Private};

contract!(
    telegram,
    "channel-telegram",
    ChannelCase {
        declaration: &caps::TELEGRAM,
        chat_types: &[
            ("telegram_private", Private),
            ("telegram_group", Group),
            ("telegram_supergroup", Group),
        ],
        has_message_ids: true,
        has_timestamps: true,
        unaddressed_group: Some(Unaddressed::Stored),
    }
);

contract!(
    discord,
    "channel-discord",
    ChannelCase {
        declaration: &caps::DISCORD,
        // Discord keeps one chat type; the conversation kind comes from the
        // message (server channel or direct message).
        chat_types: &[("discord", Private), ("discord", Group)],
        has_message_ids: true,
        has_timestamps: true,
        unaddressed_group: Some(Unaddressed::Stored),
    }
);

contract!(
    slack,
    "channel-slack",
    ChannelCase {
        declaration: &caps::SLACK,
        chat_types: &[("slack_dm", Private), ("slack", Group)],
        has_message_ids: true,
        has_timestamps: true,
        unaddressed_group: Some(Unaddressed::Stored),
    }
);

contract!(
    webhook,
    "channel-webhook",
    ChannelCase {
        declaration: &caps::WEBHOOK,
        chat_types: &[("webhook_dm", Private), ("webhook_group", Group)],
        has_message_ids: true,
        has_timestamps: true,
        unaddressed_group: Some(Unaddressed::Stored),
    }
);
