//! Shared plumbing of the replay suites: the model under test (a live
//! provider or a deterministic offline model), a usage-recording wrapper,
//! a channel adapter that records what the bot sent, a fresh Server state
//! per case, token/cost accounting and the report renderers.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::Serialize;
use tokio::sync::mpsc::UnboundedSender;

use crate::config::Config;
use crate::llm::LlmProvider;
use crate::provider_matrix::Target;
use crate::runtime::AppState;
use microclaw::engine::channel::ConversationKind;
use microclaw::engine::channel_adapter::{
    ButtonTapHandle, ChannelAdapter, ChannelButton, ChannelCapabilities, ChannelRegistry,
    OutboundContext,
};
use microclaw::protocol::error::MicroClawError;
use microclaw::protocol::llm_types::{
    ContentBlock, Message, MessageContent, MessagesResponse, ResponseContentBlock, ToolDefinition,
    Usage,
};

/// Version of the JSON report layout.
pub const REPORT_SCHEMA_VERSION: u32 = 1;
/// Channel name the replay cases talk through.
pub const EVAL_CHANNEL: &str = "evalchat";
/// The bot's name in the eval channel (group messages mention it).
pub const EVAL_BOT_NAME: &str = "clawbot";

// ---------------------------------------------------------------------------
// Model under test
// ---------------------------------------------------------------------------

/// A model a deterministic offline run answers with: given the request,
/// return the response. Used instead of a provider when `--offline` is set.
pub type OfflineModel =
    Arc<dyn Fn(&str, &[Message], Option<&[ToolDefinition]>) -> MessagesResponse + Send + Sync>;

/// Which model a suite runs against.
#[derive(Clone)]
pub enum ModelUnderTest {
    Live { target: Box<Target>, key: String },
    Offline,
}

impl ModelUnderTest {
    pub fn label(&self) -> String {
        match self {
            ModelUnderTest::Live { target, .. } => {
                format!("{} / {}", target.provider, target.model)
            }
            ModelUnderTest::Offline => "offline (scripted, deterministic)".to_string(),
        }
    }

    pub fn model(&self) -> String {
        match self {
            ModelUnderTest::Live { target, .. } => target.model.clone(),
            ModelUnderTest::Offline => "offline".to_string(),
        }
    }

    pub fn is_offline(&self) -> bool {
        matches!(self, ModelUnderTest::Offline)
    }
}

/// A Server configuration for the model under test, with its data in
/// `data_dir`.
pub fn eval_config(model: &ModelUnderTest, data_dir: &Path) -> anyhow::Result<Config> {
    let mut config = Config::embedded_defaults()?;
    config.embedder.ignore_env = true;
    match model {
        ModelUnderTest::Live { target, key } => {
            config.llm_provider = target.provider.clone();
            config.model = target.model.clone();
            config.api_key = key.clone();
            config.llm_base_url = target.base_url.clone();
        }
        ModelUnderTest::Offline => {
            config.llm_provider = "openai".into();
            config.model = "offline".into();
            config.api_key = "offline".into();
        }
    }
    config.fallback_model = None;
    config.data_dir = data_dir.to_string_lossy().into_owned();
    config.working_dir = data_dir.join("working_dir").to_string_lossy().into_owned();
    config.bot_username = EVAL_BOT_NAME.into();
    // Background learning loops would add requests unrelated to the case.
    config.reflector_enabled = false;
    config.validate_embedded()?;
    Ok(config)
}

// ---------------------------------------------------------------------------
// Usage recording
// ---------------------------------------------------------------------------

/// One model request as the provider reported it.
#[derive(Debug, Clone, Default)]
pub struct CallRecord {
    pub input: u64,
    pub output: u64,
    pub cached: u64,
    /// Tools the response asked to run.
    pub tools: Vec<String>,
    /// The request was a compaction summary, not an agent step.
    pub summary: bool,
    /// Text of the request's last user message (with its `<turn_context>`).
    pub last_user_text: String,
}

pub type CallLog = Arc<Mutex<Vec<CallRecord>>>;

pub fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Rough token count used for the offline model's usage.
fn estimate_request_tokens(system: &str, messages: &[Message]) -> u64 {
    let text = serde_json::to_string(messages).unwrap_or_default();
    ((system.len() + text.len()) / 4) as u64
}

enum Inner {
    Live(Box<dyn LlmProvider>),
    Offline(OfflineModel),
}

/// Pass-through around the model under test that notes each request's usage
/// and the tools it asked for.
pub struct RecordingLlm {
    inner: Inner,
    log: CallLog,
}

impl RecordingLlm {
    pub fn new(
        model: &ModelUnderTest,
        config: &Config,
        offline: Option<OfflineModel>,
        log: CallLog,
    ) -> Self {
        let inner = match (model, offline) {
            (ModelUnderTest::Offline, Some(offline)) => Inner::Offline(offline),
            (ModelUnderTest::Offline, None) => {
                Inner::Offline(Arc::new(|_, _, _| text_response("OK.")))
            }
            (ModelUnderTest::Live { .. }, _) => Inner::Live(crate::llm::create_provider(config)),
        };
        Self { inner, log }
    }

    fn note(
        &self,
        system: &str,
        last_user_text: String,
        result: &Result<MessagesResponse, MicroClawError>,
    ) {
        let Ok(response) = result else {
            lock(&self.log).push(CallRecord {
                last_user_text,
                ..CallRecord::default()
            });
            return;
        };
        let usage = response.usage.unwrap_or_default();
        let tools = response
            .content
            .iter()
            .filter_map(|block| match block {
                ResponseContentBlock::ToolUse { name, .. } => Some(name.clone()),
                _ => None,
            })
            .collect();
        lock(&self.log).push(CallRecord {
            input: u64::from(usage.input_tokens),
            output: u64::from(usage.output_tokens),
            cached: u64::from(usage.cache_read_input_tokens),
            tools,
            summary: system == microclaw::engine::context_window::SUMMARY_SYSTEM_PROMPT,
            last_user_text,
        });
    }

    async fn call(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
        text_tx: Option<&UnboundedSender<String>>,
        model_override: Option<&str>,
    ) -> Result<MessagesResponse, MicroClawError> {
        let last_user_text = last_user_text(&messages);
        let result = match &self.inner {
            Inner::Live(provider) => {
                provider
                    .send_message_stream_with_model(
                        system,
                        messages,
                        tools,
                        text_tx,
                        model_override,
                    )
                    .await
            }
            Inner::Offline(model) => {
                let mut response = model(system, &messages, tools.as_deref());
                if response.usage.is_none() {
                    let output = response
                        .content
                        .iter()
                        .map(|block| match block {
                            ResponseContentBlock::Text { text } => text.len() / 4,
                            ResponseContentBlock::ToolUse { input, .. } => {
                                input.to_string().len() / 4 + 8
                            }
                            ResponseContentBlock::Other => 0,
                        })
                        .sum::<usize>() as u32;
                    response.usage = Some(Usage {
                        input_tokens: estimate_request_tokens(system, &messages) as u32,
                        output_tokens: output.max(1),
                        ..Usage::default()
                    });
                }
                if let Some(tx) = text_tx {
                    for block in &response.content {
                        if let ResponseContentBlock::Text { text } = block {
                            let _ = tx.send(text.clone());
                        }
                    }
                }
                Ok(response)
            }
        };
        self.note(system, last_user_text, &result);
        result
    }
}

fn last_user_text(messages: &[Message]) -> String {
    let Some(last) = messages.iter().rev().find(|m| m.role == "user") else {
        return String::new();
    };
    match &last.content {
        MessageContent::Text(text) => text.clone(),
        MessageContent::Blocks(blocks) => blocks
            .iter()
            .filter_map(|b| match b {
                ContentBlock::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

#[async_trait]
impl LlmProvider for RecordingLlm {
    async fn send_message(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        self.call(system, messages, tools, None, None).await
    }

    async fn send_message_with_model(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
        model_override: Option<&str>,
    ) -> Result<MessagesResponse, MicroClawError> {
        self.call(system, messages, tools, None, model_override)
            .await
    }

    async fn send_message_stream(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
        text_tx: Option<&UnboundedSender<String>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        self.call(system, messages, tools, text_tx, None).await
    }

    async fn send_message_stream_with_model(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
        text_tx: Option<&UnboundedSender<String>>,
        model_override: Option<&str>,
    ) -> Result<MessagesResponse, MicroClawError> {
        self.call(system, messages, tools, text_tx, model_override)
            .await
    }
}

/// A final text answer.
pub fn text_response(text: &str) -> MessagesResponse {
    MessagesResponse {
        content: vec![ResponseContentBlock::Text {
            text: text.to_string(),
        }],
        stop_reason: Some("end_turn".into()),
        usage: None,
    }
}

/// A response that asks to run one tool.
pub fn tool_response(name: &str, input: serde_json::Value) -> MessagesResponse {
    MessagesResponse {
        content: vec![ResponseContentBlock::ToolUse {
            id: format!("call_{}", uuid::Uuid::new_v4().simple()),
            name: name.to_string(),
            input,
            thought_signature: None,
        }],
        stop_reason: Some("tool_use".into()),
        usage: None,
    }
}

/// The text of a request message (text and tool-result blocks).
pub fn message_text(message: &Message) -> String {
    match &message.content {
        MessageContent::Text(text) => text.clone(),
        MessageContent::Blocks(blocks) => blocks
            .iter()
            .filter_map(|block| match block {
                microclaw::protocol::llm_types::ContentBlock::Text { text } => Some(text.clone()),
                microclaw::protocol::llm_types::ContentBlock::ToolResult { content, .. } => {
                    Some(content.clone())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

/// Usage totals of a slice of the call log.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct UsageTotals {
    pub requests: u64,
    pub input_tokens: u64,
    pub cached_tokens: u64,
    pub output_tokens: u64,
}

impl UsageTotals {
    pub fn of(records: &[CallRecord]) -> Self {
        let mut totals = Self::default();
        for record in records {
            totals.requests += 1;
            totals.input_tokens += record.input;
            totals.cached_tokens += record.cached;
            totals.output_tokens += record.output;
        }
        totals
    }

    pub fn total_tokens(&self) -> u64 {
        self.input_tokens + self.output_tokens
    }

    pub fn add(&mut self, other: UsageTotals) {
        self.requests += other.requests;
        self.input_tokens += other.input_tokens;
        self.cached_tokens += other.cached_tokens;
        self.output_tokens += other.output_tokens;
    }
}

/// List prices in USD per million tokens.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Price {
    pub input: f64,
    pub cached_input: f64,
    pub output: f64,
}

/// Built-in list prices for the estimate. DeepSeek's API price (cache miss
/// $0.28, cache hit $0.028, output $0.42 per million tokens) applies to its
/// chat, reasoner and V4 models alike. Unknown models get no cost.
pub fn default_price(model: &str) -> Option<Price> {
    let model = model.to_ascii_lowercase();
    model.starts_with("deepseek").then_some(Price {
        input: 0.28,
        cached_input: 0.028,
        output: 0.42,
    })
}

pub fn estimate_cost(usage: &UsageTotals, price: Option<Price>) -> Option<f64> {
    let price = price?;
    let uncached = usage.input_tokens.saturating_sub(usage.cached_tokens) as f64;
    Some(
        (uncached * price.input
            + usage.cached_tokens as f64 * price.cached_input
            + usage.output_tokens as f64 * price.output)
            / 1_000_000.0,
    )
}

// ---------------------------------------------------------------------------
// Recording channel adapter
// ---------------------------------------------------------------------------

/// Something the bot sent to the eval channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    /// A reply or plain text (`send_text`, `send_reply`, `send_message`).
    Text { chat: String, text: String },
    /// A notice (command answers, approval prompts).
    Notice { chat: String, text: String },
    /// Interactive buttons (approval).
    Buttons {
        chat: String,
        text: String,
        ids: Vec<String>,
    },
}

/// The eval channel: private and group chats, buttons, no message edits.
pub struct EvalAdapter {
    log: Mutex<Vec<Sent>>,
}

impl EvalAdapter {
    pub fn new() -> Self {
        Self {
            log: Mutex::new(Vec::new()),
        }
    }

    pub fn sent(&self) -> Vec<Sent> {
        lock(&self.log).clone()
    }

    fn push(&self, sent: Sent) {
        lock(&self.log).push(sent);
    }
}

impl Default for EvalAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ChannelAdapter for EvalAdapter {
    fn name(&self) -> &str {
        EVAL_CHANNEL
    }

    fn capabilities(&self) -> ChannelCapabilities {
        ChannelCapabilities {
            buttons: true,
            reply_quote: true,
            ..ChannelCapabilities::default()
        }
    }

    fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)> {
        vec![
            ("evalchat_private", ConversationKind::Private),
            ("evalchat_group", ConversationKind::Group),
        ]
    }

    async fn send_text(&self, external_chat_id: &str, text: &str) -> Result<(), String> {
        self.push(Sent::Text {
            chat: external_chat_id.to_string(),
            text: text.to_string(),
        });
        Ok(())
    }

    async fn send_notice(
        &self,
        external_chat_id: &str,
        text: &str,
        _ctx: &OutboundContext,
    ) -> Result<Option<String>, String> {
        self.push(Sent::Notice {
            chat: external_chat_id.to_string(),
            text: text.to_string(),
        });
        Ok(None)
    }

    async fn send_buttons(
        &self,
        external_chat_id: &str,
        text: &str,
        buttons: &[ChannelButton],
        _ctx: &OutboundContext,
    ) -> Result<Option<String>, String> {
        self.push(Sent::Buttons {
            chat: external_chat_id.to_string(),
            text: text.to_string(),
            ids: buttons.iter().map(|b| b.id.clone()).collect(),
        });
        Ok(None)
    }

    async fn answer_button(&self, _tap: &ButtonTapHandle, _ack_text: &str) -> Result<(), String> {
        Ok(())
    }
}

/// A fresh Server state over `config`: built-in skills, an empty database,
/// the eval channel and the model under test.
pub async fn build_state(
    config: Config,
    llm: RecordingLlm,
    adapter: Arc<EvalAdapter>,
) -> anyhow::Result<Arc<AppState>> {
    let runtime_dir = config.runtime_data_dir();
    let skills_dir = config.skills_data_dir();
    std::fs::create_dir_all(&runtime_dir)?;
    std::fs::create_dir_all(&config.working_dir)?;
    crate::builtin_skills::ensure_builtin_skills(Path::new(&skills_dir))?;
    let db = Arc::new(crate::db::Database::new(&runtime_dir)?);
    let mut registry = ChannelRegistry::new();
    registry.register(adapter);
    let channel_registry = Arc::new(registry);
    let memory_backend = Arc::new(crate::memory_backend::MemoryBackend::local_only(db.clone()));
    let tools = crate::tools::ToolRegistry::new(
        &config,
        channel_registry.clone(),
        db.clone(),
        memory_backend.clone(),
    );
    Ok(Arc::new(AppState {
        channel_registry,
        db: db.clone(),
        memory: Arc::new(crate::memory::MemoryManager::new(&runtime_dir)),
        skills: Arc::new(crate::skills::SkillManager::from_skills_and_runtime(
            &skills_dir,
            &runtime_dir,
        )),
        hooks: Arc::new(crate::hooks::HookManager::from_config(&config).with_db(db)),
        llm: Arc::new(llm),
        llm_provider_overrides: Arc::new(tokio::sync::RwLock::new(Default::default())),
        llm_model_overrides: Arc::new(tokio::sync::RwLock::new(Default::default())),
        embedding: None,
        memory_backend,
        tools: Arc::new(tools),
        chat_turn_queue: Arc::new(crate::chat_turn_queue::ChatTurnQueue::new(
            config.chat_turn_queue_max_pending,
        )),
        skill_review_queue: crate::skill_review::build_skill_review_channel().0,
        metric_exporter: None,
        trace_exporter: None,
        log_exporter: None,
        config,
    }))
}

/// A scratch directory removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(label: &str) -> anyhow::Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "microclaw-eval-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A queue of scripted offline responses; an empty queue answers "OK.".
#[derive(Clone, Default)]
pub struct Script(pub Arc<Mutex<VecDeque<MessagesResponse>>>);

impl Script {
    pub fn push(&self, response: MessagesResponse) {
        lock(&self.0).push_back(response);
    }

    pub fn clear(&self) {
        lock(&self.0).clear();
    }

    pub fn next(&self) -> MessagesResponse {
        lock(&self.0)
            .pop_front()
            .unwrap_or_else(|| text_response("OK."))
    }
}

// ---------------------------------------------------------------------------
// Transcripts
// ---------------------------------------------------------------------------

/// Directory for full conversation transcripts (`MICROCLAW_EVAL_TRANSCRIPTS`),
/// read by people reviewing a live run; unset = no transcripts.
pub fn transcript_dir() -> Option<PathBuf> {
    std::env::var_os("MICROCLAW_EVAL_TRANSCRIPTS")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Append one replay step (what the user said, what the bot sent).
pub fn append_transcript(out: &mut String, label: &str, step: &super::replay::Step, sent: &[Sent]) {
    use std::fmt::Write as _;
    let said = match (&step.text, step.tap) {
        (Some(text), _) => text.clone(),
        (None, Some(n)) => format!("[taps button {n}]"),
        (None, None) => String::new(),
    };
    let _ = writeln!(
        out,
        "### {label} ({}, {})\n\n**{}:** {said}\n",
        step.chat, step.sender, step.sender
    );
    for s in sent {
        match s {
            Sent::Text { text, .. } => {
                let _ = writeln!(out, "**bot:** {text}\n");
            }
            Sent::Notice { text, .. } => {
                let _ = writeln!(out, "**bot (notice):** {text}\n");
            }
            Sent::Buttons { .. } => {
                let _ = writeln!(out, "**bot:** [approval buttons]\n");
            }
        }
    }
}

/// Write a case transcript when `MICROCLAW_EVAL_TRANSCRIPTS` is set.
pub fn write_transcript(case_id: &str, body: &str) {
    if let Some(dir) = transcript_dir() {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(
            dir.join(format!("{case_id}.md")),
            format!("# {case_id}\n\n{body}"),
        );
    }
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

/// One named, machine-checked expectation.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

impl Check {
    pub fn new(name: impl Into<String>, passed: bool, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            passed,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CaseReport {
    pub id: String,
    pub category: String,
    pub title: String,
    /// Every check held.
    pub passed: bool,
    /// Share of checks that held.
    pub score: f64,
    pub checks: Vec<Check>,
    pub usage: UsageTotals,
    /// Input + output tokens of the whole case.
    pub tokens_per_task: u64,
    pub cost_usd: Option<f64>,
    pub latency_ms: u64,
    /// The case could not run (setup error); counted as failed.
    pub error: Option<String>,
}

impl CaseReport {
    #[allow(clippy::too_many_arguments)]
    pub fn finish(
        id: &str,
        category: &str,
        title: &str,
        checks: Vec<Check>,
        usage: UsageTotals,
        price: Option<Price>,
        latency_ms: u64,
        error: Option<String>,
    ) -> Self {
        let held = checks.iter().filter(|c| c.passed).count();
        let score = if checks.is_empty() {
            0.0
        } else {
            held as f64 / checks.len() as f64
        };
        Self {
            id: id.to_string(),
            category: category.to_string(),
            title: title.to_string(),
            passed: error.is_none() && !checks.is_empty() && held == checks.len(),
            score: if error.is_some() { 0.0 } else { score },
            checks,
            tokens_per_task: usage.total_tokens(),
            cost_usd: estimate_cost(&usage, price),
            usage,
            latency_ms,
            error,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SuiteReport {
    pub schema_version: u32,
    pub suite: String,
    pub generated_at: String,
    pub microclaw_version: String,
    pub model: String,
    pub offline: bool,
    pub price: Option<Price>,
    /// Effective settings worth knowing when reading the numbers.
    pub settings: Vec<(String, String)>,
    pub cases: Vec<CaseReport>,
    pub totals: UsageTotals,
    pub cost_usd: Option<f64>,
    /// Mean of the case scores.
    pub score: f64,
    pub passed: usize,
}

impl SuiteReport {
    pub fn new(
        suite: &str,
        model: &ModelUnderTest,
        price: Option<Price>,
        settings: Vec<(String, String)>,
        cases: Vec<CaseReport>,
    ) -> Self {
        let mut totals = UsageTotals::default();
        for case in &cases {
            totals.add(case.usage);
        }
        let score = if cases.is_empty() {
            0.0
        } else {
            cases.iter().map(|c| c.score).sum::<f64>() / cases.len() as f64
        };
        Self {
            schema_version: REPORT_SCHEMA_VERSION,
            suite: suite.to_string(),
            generated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            microclaw_version: env!("CARGO_PKG_VERSION").to_string(),
            model: model.label(),
            offline: model.is_offline(),
            price,
            settings,
            cost_usd: estimate_cost(&totals, price),
            passed: cases.iter().filter(|c| c.passed).count(),
            totals,
            score,
            cases,
        }
    }
}

fn md_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '|' | '{' | '}' | '<' | '>' => {
                out.push('\\');
                out.push(ch);
            }
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn fmt_cost(cost: Option<f64>) -> String {
    cost.map_or_else(|| "—".to_string(), |c| format!("${c:.4}"))
}

fn fmt_ratio(part: u64, whole: u64) -> String {
    if whole == 0 {
        "—".to_string()
    } else {
        format!("{:.0}%", part as f64 * 100.0 / whole as f64)
    }
}

/// Markdown report: a summary line, the score table, then the failed checks.
pub fn render_markdown(report: &SuiteReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Generated {} by `microclaw eval {}` (MicroClaw {}) against {}. Score {:.0}% ({} of {} cases passed); {} tokens over {} requests ({} cached), estimated cost {}.\n\n",
        report.generated_at,
        report.suite,
        report.microclaw_version,
        md_escape(&report.model),
        report.score * 100.0,
        report.passed,
        report.cases.len(),
        report.totals.total_tokens(),
        report.totals.requests,
        fmt_ratio(report.totals.cached_tokens, report.totals.input_tokens),
        fmt_cost(report.cost_usd),
    ));
    if !report.settings.is_empty() {
        out.push_str("Settings: ");
        out.push_str(
            &report
                .settings
                .iter()
                .map(|(k, v)| format!("`{k}: {v}`"))
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push_str(".\n\n");
    }
    out.push_str("| Case | Category | Result | Checks | Requests | Input | Cached | Output | Tokens per task | Est. cost | Latency |\n");
    out.push_str("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for case in &report.cases {
        let held = case.checks.iter().filter(|c| c.passed).count();
        out.push_str(&format!(
            "| `{}` | {} | {} | {}/{} | {} | {} | {} | {} | {} | {} | {:.1} s |\n",
            case.id,
            md_escape(&case.category),
            if case.passed { "pass" } else { "fail" },
            held,
            case.checks.len(),
            case.usage.requests,
            case.usage.input_tokens,
            fmt_ratio(case.usage.cached_tokens, case.usage.input_tokens),
            case.usage.output_tokens,
            case.tokens_per_task,
            fmt_cost(case.cost_usd),
            case.latency_ms as f64 / 1000.0,
        ));
    }
    out.push_str(&format!(
        "| **Total** | | {}/{} | | {} | {} | {} | {} | {} | {} | |\n",
        report.passed,
        report.cases.len(),
        report.totals.requests,
        report.totals.input_tokens,
        fmt_ratio(report.totals.cached_tokens, report.totals.input_tokens),
        report.totals.output_tokens,
        report.totals.total_tokens(),
        fmt_cost(report.cost_usd),
    ));
    let failed: Vec<_> = report
        .cases
        .iter()
        .flat_map(|case| {
            let error = case
                .error
                .as_ref()
                .map(|e| (case.id.clone(), "setup".to_string(), e.clone()));
            error.into_iter().chain(
                case.checks
                    .iter()
                    .filter(|c| !c.passed)
                    .map(|c| (case.id.clone(), c.name.clone(), c.detail.clone())),
            )
        })
        .collect();
    if !failed.is_empty() {
        out.push_str("\nFailed checks:\n\n");
        for (case, check, detail) in failed {
            out.push_str(&format!(
                "- `{case}` / `{check}`: {}\n",
                md_escape(&super::clip(&detail, 300))
            ));
        }
    }
    out
}

/// Plain-text report for the terminal.
pub fn render_text(report: &SuiteReport) -> String {
    let mut out = format!(
        "microclaw eval {} — {} — score {:.0}% ({}/{} cases)\n",
        report.suite,
        report.model,
        report.score * 100.0,
        report.passed,
        report.cases.len()
    );
    for case in &report.cases {
        out.push_str(&format!(
            "{} {:<34} {:>3.0}%  {:>7} tokens ({} cached) {:>3} req  {}\n",
            if case.passed { "PASS" } else { "FAIL" },
            case.id,
            case.score * 100.0,
            case.tokens_per_task,
            case.usage.cached_tokens,
            case.usage.requests,
            fmt_cost(case.cost_usd)
        ));
        if let Some(error) = &case.error {
            out.push_str(&format!("    - setup: {error}\n"));
        }
        for check in case.checks.iter().filter(|c| !c.passed) {
            out.push_str(&format!(
                "    - {}: {}\n",
                check.name,
                super::clip(&check.detail, 240)
            ));
        }
    }
    out.push_str(&format!(
        "total: {} tokens ({} cached) over {} requests, estimated cost {}\n",
        report.totals.total_tokens(),
        report.totals.cached_tokens,
        report.totals.requests,
        fmt_cost(report.cost_usd)
    ));
    out
}
