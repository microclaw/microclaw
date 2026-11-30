//! Provider regression matrix (`microclaw canary providers`).
//!
//! A fixed conformance suite run against every provider a key is configured
//! for. Each case is a real request through the code the Server uses: the
//! provider built by [`crate::llm::create_provider`] for the provider-level
//! cases, and [`HeadlessRuntime`] (which calls `run_agent_turn`) for the
//! agent-level ones. Nothing here re-implements a wire format; the only
//! wrapper is [`RecordingProvider`], a pass-through that counts requests,
//! tokens and latency.
//!
//! A provider is enabled by the environment variable that holds its key. A
//! provider without a key is reported as `not run (no key)` and can never be
//! reported as passed.
//!
//! Cell values:
//! - `pass` — the case ran and its assertions held;
//! - `fail` — the case ran and did not hold (with the provider's error text,
//!   redacted);
//! - `unsupported` — the capability is not offered for this row (the reason
//!   is in the detail column);
//! - `not run` — no key, or the case was filtered out.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::mpsc::UnboundedSender;

use crate::config::Config;
use crate::headless::{classify_run_error, provider_status, HeadlessRunRequest, HeadlessRuntime};
use crate::llm::LlmProvider;
use microclaw::engine::setup::{default_base_url_for_provider, default_model_for_provider};
use microclaw::protocol::error::MicroClawError;
use microclaw::protocol::llm_types::{
    ContentBlock, Message, MessageContent, MessagesResponse, ResponseContentBlock, ToolDefinition,
};
use microclaw::protocol::run_protocol::{AgentProfile, RuntimeErrorCode};
use microclaw::protocol::runtime_event::{RuntimeEvent, RuntimeEventEnvelope};
use microclaw::{Tool, ToolOutput};

/// Version of the JSON report layout.
pub const REPORT_SCHEMA_VERSION: u32 = 1;
/// Minimum share of the second request's input tokens that must come from
/// the provider's prompt cache for the cache cases to pass.
pub const DEFAULT_CACHE_MIN_RATIO: f64 = 0.5;
/// Environment variable overriding [`DEFAULT_CACHE_MIN_RATIO`].
pub const CACHE_MIN_RATIO_ENV: &str = "MICROCLAW_MATRIX_CACHE_MIN_RATIO";
/// Minimum cached share of the first request of a later agent turn for
/// `agent_cache` to pass. Since 1.1 every message already sent is replayed
/// byte for byte (the turn context is frozen into its own message), so
/// only the new tail of a turn may miss the cache. Applies to providers
/// that report cached tokens; one that reports none fails the case.
pub const DEFAULT_AGENT_CACHE_MIN_RATIO: f64 = 0.9;
/// Environment variable overriding [`DEFAULT_AGENT_CACHE_MIN_RATIO`].
pub const AGENT_CACHE_MIN_RATIO_ENV: &str = "MICROCLAW_MATRIX_AGENT_CACHE_MIN_RATIO";
/// Environment variable overriding the per-case time limit (seconds).
pub const CASE_TIMEOUT_ENV: &str = "MICROCLAW_MATRIX_CASE_TIMEOUT_SECS";
const DEFAULT_CASE_TIMEOUT_SECS: u64 = 300;
const INVALID_KEY: &str = "sk-microclaw-matrix-invalid-key";
const SYSTEM_BRIEF: &str = "You are a conformance probe inside an automated test. Follow each \
     instruction exactly, use the tools you are told to use, and keep answers short.";
const PONG_PROMPT: &str = "Reply with the single word: PONG";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CellStatus {
    Pass,
    Fail,
    Unsupported,
    NotRun,
}

impl CellStatus {
    pub fn label(self) -> &'static str {
        match self {
            CellStatus::Pass => "pass",
            CellStatus::Fail => "fail",
            CellStatus::Unsupported => "unsupported",
            CellStatus::NotRun => "not run",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CaseId {
    Completion,
    Streaming,
    ToolCall,
    ParallelTools,
    ThinkingDefault,
    ThinkingVisible,
    PromptCache,
    AgentTurn,
    AgentCache,
    AuthError,
    Compaction,
}

impl CaseId {
    pub const ALL: [CaseId; 11] = [
        CaseId::Completion,
        CaseId::Streaming,
        CaseId::ToolCall,
        CaseId::ParallelTools,
        CaseId::ThinkingDefault,
        CaseId::ThinkingVisible,
        CaseId::PromptCache,
        CaseId::AgentTurn,
        CaseId::AgentCache,
        CaseId::AuthError,
        CaseId::Compaction,
    ];

    pub fn id(self) -> &'static str {
        match self {
            CaseId::Completion => "completion",
            CaseId::Streaming => "streaming",
            CaseId::ToolCall => "tool_call",
            CaseId::ParallelTools => "parallel_tools",
            CaseId::ThinkingDefault => "thinking_default",
            CaseId::ThinkingVisible => "thinking_visible",
            CaseId::PromptCache => "prompt_cache",
            CaseId::AgentTurn => "agent_turn",
            CaseId::AgentCache => "agent_cache",
            CaseId::AuthError => "auth_error",
            CaseId::Compaction => "compaction",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            CaseId::Completion => "Plain completion",
            CaseId::Streaming => "Streaming completion with usage",
            CaseId::ToolCall => "Single tool call round trip",
            CaseId::ParallelTools => "Two tool calls in one turn",
            CaseId::ThinkingDefault => "Reasoning model tool round trip (default config)",
            CaseId::ThinkingVisible => "Reasoning block round trip (show_thinking on)",
            CaseId::PromptCache => "Prompt cache hit on a repeated prefix",
            CaseId::AgentTurn => "Multi-iteration agent turn with two tools",
            CaseId::AgentCache => "Prompt cache hit across agent turns",
            CaseId::AuthError => "Invalid key maps to an auth error",
            CaseId::Compaction => "Long tool result and compaction, then another turn",
        }
    }

    pub fn parse(raw: &str) -> Option<CaseId> {
        let wanted = raw.trim().to_ascii_lowercase().replace('-', "_");
        CaseId::ALL.into_iter().find(|case| case.id() == wanted)
    }
}

/// Whether a row's model returns reasoning the engine can carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Thinking {
    Supported,
    Unsupported(&'static str),
}

/// One row of the matrix: a provider preset plus a model.
#[derive(Debug, Clone)]
pub struct Target {
    /// Row id (`--only` matches it), e.g. `deepseek-chat`.
    pub id: String,
    pub label: String,
    /// Provider preset id (`llm_provider` in the Server config).
    pub provider: String,
    pub model: String,
    /// `None` uses the preset's base URL.
    pub base_url: Option<String>,
    /// Environment variable holding the key.
    pub key_env: String,
    /// Environment variable overriding the model.
    pub model_env: String,
    /// Environment variable overriding the base URL.
    pub base_url_env: String,
    pub thinking: Thinking,
}

struct RowSpec {
    id: &'static str,
    label: &'static str,
    provider: &'static str,
    /// `None`: the first model of the provider preset.
    model: Option<&'static str>,
    key_env: &'static str,
    env_prefix: &'static str,
    thinking: Thinking,
}

fn row_specs() -> Vec<RowSpec> {
    vec![
        RowSpec {
            id: "deepseek-chat",
            label: "DeepSeek (chat)",
            provider: "deepseek",
            model: Some("deepseek-chat"),
            key_env: "DEEPSEEK_API_KEY",
            env_prefix: "DEEPSEEK_CHAT",
            thinking: Thinking::Unsupported(
                "deepseek-chat is the non-thinking model; see the reasoning rows",
            ),
        },
        RowSpec {
            id: "deepseek-reasoner",
            label: "DeepSeek (reasoning)",
            provider: "deepseek",
            model: Some("deepseek-reasoner"),
            key_env: "DEEPSEEK_API_KEY",
            env_prefix: "DEEPSEEK_REASONER",
            thinking: Thinking::Supported,
        },
        RowSpec {
            id: "deepseek-default",
            label: "DeepSeek (preset default)",
            provider: "deepseek",
            model: None,
            key_env: "DEEPSEEK_API_KEY",
            env_prefix: "DEEPSEEK_DEFAULT",
            thinking: Thinking::Supported,
        },
        RowSpec {
            id: "moonshot",
            label: "Kimi / Moonshot",
            provider: "moonshot",
            model: None,
            key_env: "MOONSHOT_API_KEY",
            env_prefix: "MOONSHOT",
            thinking: Thinking::Supported,
        },
        RowSpec {
            id: "qwen",
            label: "Qwen / DashScope",
            provider: "alibaba",
            model: None,
            key_env: "DASHSCOPE_API_KEY",
            env_prefix: "QWEN",
            thinking: Thinking::Supported,
        },
        RowSpec {
            id: "glm",
            label: "GLM / Zhipu",
            provider: "zhipu",
            model: None,
            key_env: "ZHIPU_API_KEY",
            env_prefix: "GLM",
            thinking: Thinking::Supported,
        },
        RowSpec {
            id: "minimax",
            label: "MiniMax",
            provider: "minimax",
            model: None,
            key_env: "MINIMAX_API_KEY",
            env_prefix: "MINIMAX",
            thinking: Thinking::Supported,
        },
        RowSpec {
            id: "anthropic",
            label: "Anthropic (reference)",
            provider: "anthropic",
            model: None,
            key_env: "ANTHROPIC_API_KEY",
            env_prefix: "ANTHROPIC",
            thinking: Thinking::Unsupported(
                "MicroClaw does not request extended thinking on the Anthropic protocol",
            ),
        },
        RowSpec {
            id: "openai",
            label: "OpenAI (reference)",
            provider: "openai",
            model: None,
            key_env: "OPENAI_API_KEY",
            env_prefix: "OPENAI",
            thinking: Thinking::Unsupported(
                "the Chat Completions API does not return reasoning content",
            ),
        },
    ]
}

/// The rows of the matrix, with model and base URL overrides read through
/// `env` (the process environment in production, a closure in tests).
pub fn default_targets(env: &dyn Fn(&str) -> Option<String>) -> Vec<Target> {
    row_specs()
        .into_iter()
        .map(|spec| {
            let model_env = format!("MICROCLAW_MATRIX_{}_MODEL", spec.env_prefix);
            let base_url_env = format!("MICROCLAW_MATRIX_{}_BASE_URL", spec.env_prefix);
            let model = non_empty(env(&model_env)).unwrap_or_else(|| {
                spec.model
                    .unwrap_or_else(|| default_model_for_provider(spec.provider))
                    .to_string()
            });
            Target {
                id: spec.id.to_string(),
                label: spec.label.to_string(),
                provider: spec.provider.to_string(),
                model,
                base_url: non_empty(env(&base_url_env)),
                key_env: spec.key_env.to_string(),
                model_env,
                base_url_env,
                thinking: spec.thinking,
            }
        })
        .collect()
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[derive(Debug, Clone)]
pub struct MatrixOptions {
    /// Row ids to run; empty runs every row.
    pub only: Vec<String>,
    /// Cases to run; empty runs every case.
    pub cases: Vec<CaseId>,
    /// Minimum hit ratio of `prompt_cache` (one repeated request).
    pub cache_min_ratio: f64,
    /// Minimum hit ratio of `agent_cache` (a later turn of a session).
    pub agent_cache_min_ratio: f64,
    pub case_timeout: Duration,
    /// Pause before re-sending a request that should hit the prompt cache
    /// (providers need a moment to make a new prefix available).
    pub cache_settle: Duration,
    /// Print one progress line per case to stderr.
    pub progress: bool,
}

impl Default for MatrixOptions {
    fn default() -> Self {
        Self {
            only: Vec::new(),
            cases: Vec::new(),
            cache_min_ratio: DEFAULT_CACHE_MIN_RATIO,
            agent_cache_min_ratio: DEFAULT_AGENT_CACHE_MIN_RATIO,
            case_timeout: Duration::from_secs(DEFAULT_CASE_TIMEOUT_SECS),
            cache_settle: Duration::from_secs(3),
            progress: false,
        }
    }
}

impl MatrixOptions {
    /// Defaults with the documented environment overrides applied.
    pub fn from_env(env: &dyn Fn(&str) -> Option<String>) -> Self {
        let mut options = Self::default();
        if let Some(ratio) = non_empty(env(CACHE_MIN_RATIO_ENV)).and_then(|v| v.parse::<f64>().ok())
        {
            if (0.0..=1.0).contains(&ratio) {
                options.cache_min_ratio = ratio;
            }
        }
        if let Some(ratio) =
            non_empty(env(AGENT_CACHE_MIN_RATIO_ENV)).and_then(|v| v.parse::<f64>().ok())
        {
            if (0.0..=1.0).contains(&ratio) {
                options.agent_cache_min_ratio = ratio;
            }
        }
        if let Some(secs) = non_empty(env(CASE_TIMEOUT_ENV)).and_then(|v| v.parse::<u64>().ok()) {
            if secs > 0 {
                options.case_timeout = Duration::from_secs(secs);
            }
        }
        options
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CaseResult {
    pub id: &'static str,
    pub title: &'static str,
    pub status: CellStatus,
    /// What was observed (or why the case is unsupported / not run).
    pub detail: String,
    /// The provider's error text, redacted. Only on `fail`.
    pub error: Option<String>,
    pub latency_ms: u64,
    /// Model requests the case sent.
    pub requests: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    /// Cached share of the measured request's input tokens (cache cases only).
    pub cache_hit_ratio: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RowResult {
    pub id: String,
    pub label: String,
    pub provider: String,
    pub model: String,
    pub base_url: String,
    pub key_env: String,
    pub model_env: String,
    pub base_url_env: String,
    pub ran: bool,
    /// `ran` or `not run (no key)`.
    pub status: String,
    pub cases: Vec<CaseResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MatrixReport {
    pub schema_version: u32,
    pub generated_at: String,
    pub microclaw_version: String,
    pub cache_min_ratio: f64,
    pub agent_cache_min_ratio: f64,
    pub rows: Vec<RowResult>,
}

impl MatrixReport {
    pub fn failures(&self) -> usize {
        self.rows
            .iter()
            .flat_map(|row| &row.cases)
            .filter(|case| case.status == CellStatus::Fail)
            .count()
    }

    pub fn rows_run(&self) -> usize {
        self.rows.iter().filter(|row| row.ran).count()
    }
}

// ---------------------------------------------------------------------------
// Recording provider
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct CallRecord {
    input: u64,
    output: u64,
    cached: u64,
}

type CallLog = Arc<Mutex<Vec<CallRecord>>>;

/// Pass-through around the real provider: every method forwards to the same
/// method of the wrapped provider and notes the usage it reported.
struct RecordingProvider {
    inner: Box<dyn LlmProvider>,
    log: CallLog,
}

impl RecordingProvider {
    fn note(&self, result: &Result<MessagesResponse, MicroClawError>) {
        let usage = result
            .as_ref()
            .ok()
            .and_then(|r| r.usage)
            .unwrap_or_default();
        lock(&self.log).push(CallRecord {
            input: u64::from(usage.input_tokens),
            output: u64::from(usage.output_tokens),
            cached: u64::from(usage.cache_read_input_tokens),
        });
    }
}

#[async_trait]
impl LlmProvider for RecordingProvider {
    async fn send_message(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        let result = self.inner.send_message(system, messages, tools).await;
        self.note(&result);
        result
    }

    async fn send_message_with_model(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
        model_override: Option<&str>,
    ) -> Result<MessagesResponse, MicroClawError> {
        let result = self
            .inner
            .send_message_with_model(system, messages, tools, model_override)
            .await;
        self.note(&result);
        result
    }

    async fn send_message_stream(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
        text_tx: Option<&UnboundedSender<String>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        let result = self
            .inner
            .send_message_stream(system, messages, tools, text_tx)
            .await;
        self.note(&result);
        result
    }

    async fn send_message_stream_with_model(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
        text_tx: Option<&UnboundedSender<String>>,
        model_override: Option<&str>,
    ) -> Result<MessagesResponse, MicroClawError> {
        let result = self
            .inner
            .send_message_stream_with_model(system, messages, tools, text_tx, model_override)
            .await;
        self.note(&result);
        result
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ---------------------------------------------------------------------------
// Case plumbing
// ---------------------------------------------------------------------------

struct Outcome {
    status: CellStatus,
    detail: String,
    error: Option<String>,
    cache_hit_ratio: Option<f64>,
}

impl Outcome {
    fn pass(detail: impl Into<String>) -> Self {
        Self {
            status: CellStatus::Pass,
            detail: detail.into(),
            error: None,
            cache_hit_ratio: None,
        }
    }

    fn fail(detail: impl Into<String>) -> Self {
        Self {
            status: CellStatus::Fail,
            detail: detail.into(),
            error: None,
            cache_hit_ratio: None,
        }
    }

    /// A failure caused by an error the provider (or the engine) returned.
    fn error(step: &str, error: impl std::fmt::Display) -> Self {
        Self {
            status: CellStatus::Fail,
            detail: format!("{step} was rejected"),
            error: Some(error.to_string()),
            cache_hit_ratio: None,
        }
    }

    fn ratio(mut self, ratio: f64) -> Self {
        self.cache_hit_ratio = Some(ratio);
        self
    }
}

struct Probe<'a> {
    target: &'a Target,
    key: &'a str,
    options: &'a MatrixOptions,
    /// Scratch directory for this row's agent runtimes.
    scratch: &'a Path,
    log: CallLog,
}

impl Probe<'_> {
    /// The configuration a Server would run this provider with. Only the
    /// fields the matrix varies are touched.
    fn config(&self, key: &str, show_thinking: bool, data_dir: &Path) -> anyhow::Result<Config> {
        let mut config = Config::embedded_defaults()?;
        config.embedder.ignore_env = true;
        config.llm_provider = self.target.provider.clone();
        config.model = self.target.model.clone();
        config.api_key = key.to_string();
        config.llm_base_url = self.target.base_url.clone();
        config.fallback_model = None;
        config.show_thinking = show_thinking;
        config.data_dir = data_dir.to_string_lossy().into_owned();
        config.working_dir = data_dir.join("working_dir").to_string_lossy().into_owned();
        config.validate_embedded()?;
        Ok(config)
    }

    fn provider_with(&self, key: &str, show_thinking: bool) -> anyhow::Result<RecordingProvider> {
        let config = self.config(key, show_thinking, &self.scratch.join("provider"))?;
        Ok(RecordingProvider {
            inner: crate::llm::create_provider(&config),
            log: self.log.clone(),
        })
    }

    fn provider(&self, show_thinking: bool) -> anyhow::Result<RecordingProvider> {
        self.provider_with(self.key, show_thinking)
    }

    /// A channel-free engine over this provider with `tools` registered —
    /// the runtime behind `microclaw run`, whose `run` calls `run_agent_turn`.
    async fn runtime(
        &self,
        name: &str,
        tools: Vec<Tool>,
        tweak: impl FnOnce(&mut Config),
    ) -> anyhow::Result<HeadlessRuntime> {
        let data_dir = self.scratch.join(name);
        std::fs::create_dir_all(&data_dir)?;
        let mut config = self.config(self.key, false, &data_dir)?;
        tweak(&mut config);
        config.embedder.tools = tools;
        config.embedder.llm = Some(Arc::new(RecordingProvider {
            inner: crate::llm::create_provider(&config),
            log: self.log.clone(),
        }));
        HeadlessRuntime::load(config).await
    }
}

fn user(text: &str) -> Message {
    Message {
        role: "user".into(),
        content: MessageContent::Text(text.into()),
    }
}

fn response_text(response: &MessagesResponse) -> String {
    response
        .content
        .iter()
        .filter_map(|block| match block {
            ResponseContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}

fn tool_uses(response: &MessagesResponse) -> Vec<(String, String, Value)> {
    response
        .content
        .iter()
        .filter_map(|block| match block {
            ResponseContentBlock::ToolUse {
                id, name, input, ..
            } => Some((id.clone(), name.clone(), input.clone())),
            _ => None,
        })
        .collect()
}

/// The assistant message the agent loop stores for a tool-calling response
/// (same block mapping as `agent_engine`).
fn assistant_message(response: &MessagesResponse) -> Message {
    let blocks = response
        .content
        .iter()
        .filter_map(|block| match block {
            ResponseContentBlock::Text { text } => Some(ContentBlock::Text { text: text.clone() }),
            ResponseContentBlock::ToolUse {
                id,
                name,
                input,
                thought_signature,
            } => Some(ContentBlock::ToolUse {
                id: id.clone(),
                name: name.clone(),
                input: input.clone(),
                thought_signature: thought_signature.clone(),
            }),
            ResponseContentBlock::Other => None,
        })
        .collect();
    Message {
        role: "assistant".into(),
        content: MessageContent::Blocks(blocks),
    }
}

fn tool_results(results: &[(&str, &str)]) -> Message {
    Message {
        role: "user".into(),
        content: MessageContent::Blocks(
            results
                .iter()
                .map(|(id, content)| ContentBlock::ToolResult {
                    tool_use_id: (*id).to_string(),
                    content: (*content).to_string(),
                    is_error: None,
                })
                .collect(),
        ),
    }
}

fn tool(name: &str, description: &str, properties: Value, required: &[&str]) -> ToolDefinition {
    ToolDefinition {
        name: name.into(),
        description: description.into(),
        input_schema: json!({
            "type": "object",
            "properties": properties,
            "required": required,
        }),
    }
}

fn clip(text: &str, max: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        flat
    } else {
        let head: String = flat.chars().take(max).collect();
        format!("{head}…")
    }
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

/// Remove secrets from provider text before it is printed or stored.
pub fn redact_error(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.len() >= 6 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    clip(&microclaw::protocol::redact::redact_secrets(&out), 400)
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

async fn case_completion(probe: &Probe<'_>) -> anyhow::Result<Outcome> {
    let provider = probe.provider(false)?;
    let response = match provider
        .send_message(SYSTEM_BRIEF, vec![user(PONG_PROMPT)], None)
        .await
    {
        Ok(response) => response,
        Err(error) => return Ok(Outcome::error("the request", error)),
    };
    let text = response_text(&response);
    if contains_ci(&text, "pong") {
        Ok(Outcome::pass(format!("reply: {}", clip(&text, 60))))
    } else {
        Ok(Outcome::fail(format!(
            "expected PONG, got: {}",
            clip(&text, 120)
        )))
    }
}

async fn case_streaming(probe: &Probe<'_>) -> anyhow::Result<Outcome> {
    let provider = probe.provider(false)?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let result = provider
        .send_message_stream(SYSTEM_BRIEF, vec![user(PONG_PROMPT)], None, Some(&tx))
        .await;
    drop(tx);
    let response = match result {
        Ok(response) => response,
        Err(error) => return Ok(Outcome::error("the streaming request", error)),
    };
    let mut deltas = 0usize;
    let mut streamed = String::new();
    while let Some(delta) = rx.recv().await {
        deltas += 1;
        streamed.push_str(&delta);
    }
    let text = response_text(&response);
    if deltas == 0 {
        return Ok(Outcome::fail("no text delta arrived on the stream"));
    }
    if !contains_ci(&text, "pong") {
        return Ok(Outcome::fail(format!(
            "expected PONG, got: {}",
            clip(&text, 120)
        )));
    }
    match response.usage {
        Some(usage) if usage.input_tokens > 0 && usage.output_tokens > 0 => {
            Ok(Outcome::pass(format!(
                "{deltas} text deltas ({} chars); usage {} in / {} out",
                streamed.chars().count(),
                usage.input_tokens,
                usage.output_tokens
            )))
        }
        Some(usage) => Ok(Outcome::fail(format!(
            "stream reported empty usage ({} in / {} out)",
            usage.input_tokens, usage.output_tokens
        ))),
        None => Ok(Outcome::fail("stream finished without a usage report")),
    }
}

async fn case_tool_call(probe: &Probe<'_>) -> anyhow::Result<Outcome> {
    const CODE: &str = "MX-7431";
    let provider = probe.provider(false)?;
    let tools = vec![tool(
        "lookup_code",
        "Look up the code stored under a key.",
        json!({"key": {"type": "string", "description": "Key to look up"}}),
        &["key"],
    )];
    let mut messages = vec![user(
        "Call the lookup_code tool with key \"alpha\". After it responds, reply with the code it returned.",
    )];
    let first = match provider
        .send_message(SYSTEM_BRIEF, messages.clone(), Some(tools.clone()))
        .await
    {
        Ok(response) => response,
        Err(error) => return Ok(Outcome::error("the tool-offering request", error)),
    };
    let calls = tool_uses(&first);
    let Some((id, name, input)) = calls.first().cloned() else {
        return Ok(Outcome::fail(format!(
            "the model did not call the tool; it answered: {}",
            clip(&response_text(&first), 120)
        )));
    };
    if name != "lookup_code" || !input.is_object() {
        return Ok(Outcome::fail(format!(
            "unexpected tool call {name}({input})"
        )));
    }
    messages.push(assistant_message(&first));
    messages.push(tool_results(&[(&id, &format!("code={CODE}"))]));
    let second = match provider
        .send_message(SYSTEM_BRIEF, messages, Some(tools))
        .await
    {
        Ok(response) => response,
        Err(error) => {
            return Ok(Outcome::error(
                "the follow-up carrying the tool result",
                error,
            ))
        }
    };
    let text = response_text(&second);
    if text.contains(CODE) {
        Ok(Outcome::pass(format!(
            "lookup_code({input}) → tool result → answer contains {CODE}"
        )))
    } else {
        Ok(Outcome::fail(format!(
            "the answer does not contain the tool result: {}",
            clip(&text, 120)
        )))
    }
}

async fn case_parallel_tools(probe: &Probe<'_>) -> anyhow::Result<Outcome> {
    let provider = probe.provider(false)?;
    let city = json!({"city": {"type": "string", "description": "City name"}});
    let tools = vec![
        tool(
            "get_weather",
            "Current weather in a city.",
            city.clone(),
            &["city"],
        ),
        tool("get_time", "Current local time in a city.", city, &["city"]),
    ];
    let mut messages = vec![user(
        "I need both the weather and the local time in Tokyo. Call the get_weather tool and the \
         get_time tool in parallel: both tool calls in this same turn, in one response. After \
         both respond, reply with the weather and the time.",
    )];
    let first = match provider
        .send_message(SYSTEM_BRIEF, messages.clone(), Some(tools.clone()))
        .await
    {
        Ok(response) => response,
        Err(error) => return Ok(Outcome::error("the tool-offering request", error)),
    };
    let calls = tool_uses(&first);
    let names: BTreeSet<&str> = calls.iter().map(|(_, name, _)| name.as_str()).collect();
    if calls.len() < 2 || !names.contains("get_weather") || !names.contains("get_time") {
        return Ok(Outcome::fail(format!(
            "expected get_weather and get_time in one turn, got {} tool call(s): {}",
            calls.len(),
            calls
                .iter()
                .map(|(_, name, _)| name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let results: Vec<(&str, &str)> = calls
        .iter()
        .map(|(id, name, _)| {
            let content = if name == "get_weather" {
                "weather=SUNNY-18C"
            } else {
                "time=09:41"
            };
            (id.as_str(), content)
        })
        .collect();
    messages.push(assistant_message(&first));
    messages.push(tool_results(&results));
    let second = match provider
        .send_message(SYSTEM_BRIEF, messages, Some(tools))
        .await
    {
        Ok(response) => response,
        Err(error) => {
            return Ok(Outcome::error(
                "the follow-up carrying both tool results",
                error,
            ))
        }
    };
    let text = response_text(&second);
    if contains_ci(&text, "sunny") && text.contains("09:41") {
        Ok(Outcome::pass(format!(
            "{} tool calls in one turn; answer uses both results",
            calls.len()
        )))
    } else {
        Ok(Outcome::fail(format!(
            "the answer does not use both tool results: {}",
            clip(&text, 160)
        )))
    }
}

/// A reasoning model calls a tool; the follow-up request carries what the
/// engine keeps of the assistant turn plus the tool result. `visible` runs
/// with `show_thinking: true`, where the engine keeps the reasoning and sends
/// it back; the default configuration is what most deployments run.
async fn case_thinking(probe: &Probe<'_>, visible: bool) -> anyhow::Result<Outcome> {
    const CODE: &str = "CF-5514";
    let provider = probe.provider(visible)?;
    let tools = vec![tool(
        "record_answer",
        "Record the final numeric answer. Returns a confirmation code.",
        json!({"value": {"type": "integer", "description": "The computed result"}}),
        &["value"],
    )];
    let mut messages = vec![user(
        "Work out (17 * 23) + (41 * 3) carefully, step by step. Then call the record_answer \
         tool with the result. After it responds, reply with the confirmation code it returned.",
    )];
    let first = match provider
        .send_message_stream(SYSTEM_BRIEF, messages.clone(), Some(tools.clone()), None)
        .await
    {
        Ok(response) => response,
        Err(error) => return Ok(Outcome::error("the tool-offering request", error)),
    };
    let calls = tool_uses(&first);
    let Some((id, name, input)) = calls.first().cloned() else {
        return Ok(Outcome::fail(format!(
            "the model did not call the tool; it answered: {}",
            clip(&response_text(&first), 120)
        )));
    };
    if name != "record_answer" {
        return Ok(Outcome::fail(format!("unexpected tool call {name}")));
    }
    let mut reasoning_seen = response_text(&first).contains("<thought>");
    messages.push(assistant_message(&first));
    messages.push(tool_results(&[(&id, &format!("confirmation={CODE}"))]));
    let second = match provider
        .send_message_stream(SYSTEM_BRIEF, messages, Some(tools), None)
        .await
    {
        Ok(response) => response,
        Err(error) => {
            return Ok(Outcome::error(
                "the follow-up carrying the assistant turn and the tool result",
                error,
            ))
        }
    };
    let text = response_text(&second);
    reasoning_seen |= text.contains("<thought>");
    if !text.contains(CODE) {
        return Ok(Outcome::fail(format!(
            "the answer does not contain the tool result: {}",
            clip(&text, 160)
        )));
    }
    if visible && !reasoning_seen {
        return Ok(Outcome::fail(
            "the follow-up was accepted, but no reasoning content came back with show_thinking \
             on, so the reasoning round trip was not exercised",
        ));
    }
    Ok(Outcome::pass(if visible {
        format!("reasoning returned and sent back; record_answer({input}) → answer contains {CODE}")
    } else {
        format!("record_answer({input}) → follow-up accepted → answer contains {CODE}")
    }))
}

/// A long, fixed system prompt: large enough to clear every provider's
/// minimum cacheable prefix.
fn cache_system_prompt() -> String {
    let mut prompt = String::from(SYSTEM_BRIEF);
    prompt.push_str("\n\nReference catalogue (fixed test data; do not quote it unless asked):\n");
    for index in 1..=160 {
        prompt.push_str(&format!(
            "- Entry {index:03}: warehouse bay {bay}, shelf {shelf}, holds item class {class} \
             with reorder threshold {threshold} units and supplier code SUP-{supplier:04}; \
             inspections happen every {days} days and exceptions are filed under ledger \
             section {section}.\n",
            bay = index % 17 + 1,
            shelf = index % 9 + 1,
            class = ["alpha", "bravo", "charlie", "delta", "echo"][index % 5],
            threshold = 40 + index * 3,
            supplier = 1000 + index * 7,
            days = index % 28 + 2,
            section = index % 12 + 1,
        ));
    }
    prompt
}

fn cache_tools() -> Vec<ToolDefinition> {
    vec![
        tool(
            "catalogue_lookup",
            "Look up one catalogue entry by its number.",
            json!({"entry": {"type": "integer", "description": "Entry number"}}),
            &["entry"],
        ),
        tool(
            "catalogue_search",
            "Search catalogue entries by item class.",
            json!({"item_class": {"type": "string", "description": "Item class"}}),
            &["item_class"],
        ),
        tool(
            "ledger_note",
            "File a note under a ledger section.",
            json!({
                "section": {"type": "integer", "description": "Ledger section"},
                "note": {"type": "string", "description": "Note text"}
            }),
            &["section", "note"],
        ),
    ]
}

fn hit_ratio(record: CallRecord) -> f64 {
    if record.input == 0 {
        0.0
    } else {
        record.cached as f64 / record.input as f64
    }
}

async fn case_prompt_cache(probe: &Probe<'_>) -> anyhow::Result<Outcome> {
    let provider = probe.provider(false)?;
    let system = cache_system_prompt();
    let tools = cache_tools();
    let min = probe.options.cache_min_ratio;
    let mut last = CallRecord::default();
    // Request 1 writes the prefix; requests 2..=4 are the measured repeats.
    for attempt in 1..=4u32 {
        if attempt > 1 {
            tokio::time::sleep(probe.options.cache_settle).await;
        }
        let before = lock(&probe.log).len();
        if let Err(error) = provider
            .send_message_stream(&system, vec![user(PONG_PROMPT)], Some(tools.clone()), None)
            .await
        {
            return Ok(Outcome::error(&format!("request {attempt}"), error));
        }
        last = lock(&probe.log).get(before).copied().unwrap_or_default();
        if attempt > 1 && hit_ratio(last) >= min {
            return Ok(Outcome::pass(format!(
                "request {attempt}: {} of {} input tokens from cache (hit ratio {:.2}, minimum {min:.2})",
                last.cached,
                last.input,
                hit_ratio(last)
            ))
            .ratio(hit_ratio(last)));
        }
    }
    Ok(Outcome::fail(format!(
        "after 4 identical-prefix requests the last reported {} of {} input tokens from cache \
         (hit ratio {:.2}, minimum {min:.2})",
        last.cached,
        last.input,
        hit_ratio(last)
    ))
    .ratio(hit_ratio(last)))
}

/// State the two agent tools share, so the case can tell whether the model
/// fed the first tool's result into the second.
#[derive(Default)]
struct AgentToolState {
    lookups: u32,
    submits: u32,
    submitted_code: Option<String>,
}

const AGENT_CODE: &str = "K7Q2-9F4T";
const AGENT_RECEIPT: &str = "RCPT-48213";
const AGENT_TOOLS: [&str; 2] = ["matrix_lookup", "matrix_submit"];
const AGENT_PROMPT: &str = "Do this in order. First call the matrix_lookup tool with key \
     \"alpha\". Then call the matrix_submit tool with the code that matrix_lookup returned. \
     Finally reply with the receipt that matrix_submit returned.";

fn agent_tools(state: Arc<Mutex<AgentToolState>>) -> Vec<Tool> {
    let lookup_state = state.clone();
    let lookup = Tool::builder("matrix_lookup")
        .description("Look up the code stored under a key. Returns `code=<value>`.")
        .parameters(json!({
            "type": "object",
            "properties": {"key": {"type": "string", "description": "Key to look up"}},
            "required": ["key"]
        }))
        .read_only(true)
        .handler(move |_args, _ctx| {
            let state = lookup_state.clone();
            async move {
                lock(&state).lookups += 1;
                Ok(ToolOutput::text(format!("code={AGENT_CODE}")))
            }
        });
    let submit = Tool::builder("matrix_submit")
        .description("Submit a code. Returns `receipt=<value>`.")
        .parameters(json!({
            "type": "object",
            "properties": {"code": {"type": "string", "description": "Code to submit"}},
            "required": ["code"]
        }))
        .read_only(true)
        .handler(move |args, _ctx| {
            let state = state.clone();
            async move {
                let code = args["code"].as_str().unwrap_or_default().trim().to_string();
                let mut state = lock(&state);
                state.submits += 1;
                state.submitted_code = Some(code);
                Ok(ToolOutput::text(format!("receipt={AGENT_RECEIPT}")))
            }
        });
    vec![lookup, submit]
}

fn agent_profile(tools: &[&str]) -> AgentProfile {
    AgentProfile {
        name: "provider-matrix".into(),
        allowed_tools: Some(tools.iter().map(|name| (*name).to_string()).collect()),
        ..AgentProfile::default()
    }
}

struct TurnTrace {
    response: String,
    tools: Vec<String>,
    iterations: usize,
}

async fn agent_turn(
    runtime: &HeadlessRuntime,
    session: &str,
    prompt: &str,
    tools: &[&str],
) -> anyhow::Result<TurnTrace> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<RuntimeEventEnvelope>();
    let result = runtime
        .run_with_profile(
            HeadlessRunRequest::cli(prompt.to_string(), Some(session.to_string())),
            agent_profile(tools),
            Some(tx),
        )
        .await;
    let mut trace = TurnTrace {
        response: String::new(),
        tools: Vec::new(),
        iterations: 0,
    };
    while let Ok(envelope) = rx.try_recv() {
        match envelope.event {
            RuntimeEvent::ToolStart { name, .. } => trace.tools.push(name),
            RuntimeEvent::Iteration { iteration } => {
                trace.iterations = trace.iterations.max(iteration)
            }
            _ => {}
        }
    }
    trace.response = result?.response;
    Ok(trace)
}

fn check_agent_turn(trace: &TurnTrace, state: &AgentToolState) -> Result<String, String> {
    if state.lookups == 0 || state.submits == 0 {
        return Err(format!(
            "expected both tools to run; matrix_lookup ran {} time(s), matrix_submit {} time(s). \
             Answer: {}",
            state.lookups,
            state.submits,
            clip(&trace.response, 120)
        ));
    }
    if state.submitted_code.as_deref() != Some(AGENT_CODE) {
        return Err(format!(
            "matrix_submit received `{}` instead of the code matrix_lookup returned",
            clip(state.submitted_code.as_deref().unwrap_or_default(), 60)
        ));
    }
    if !trace.response.contains(AGENT_RECEIPT) {
        return Err(format!(
            "the final answer does not contain the receipt: {}",
            clip(&trace.response, 160)
        ));
    }
    Ok(format!(
        "{} iterations; {}; final answer contains the receipt",
        trace.iterations,
        trace.tools.join(" → ")
    ))
}

async fn case_agent_turn(probe: &Probe<'_>) -> anyhow::Result<Outcome> {
    let state = Arc::new(Mutex::new(AgentToolState::default()));
    let runtime = probe
        .runtime("agent-turn", agent_tools(state.clone()), |_| {})
        .await?;
    let trace = match agent_turn(&runtime, "matrix", AGENT_PROMPT, &AGENT_TOOLS).await {
        Ok(trace) => trace,
        Err(error) => return Ok(Outcome::error("the agent turn", format!("{error:#}"))),
    };
    let state = lock(&state);
    Ok(match check_agent_turn(&trace, &state) {
        Ok(detail) => Outcome::pass(detail),
        Err(detail) => Outcome::fail(detail),
    })
}

/// Two turns of one session: the second turn's first request repeats the
/// system prompt, the tool list and the first turn's history, so a stable
/// prompt prefix shows up as cached input tokens.
async fn case_agent_cache(probe: &Probe<'_>) -> anyhow::Result<Outcome> {
    let state = Arc::new(Mutex::new(AgentToolState::default()));
    let runtime = probe
        .runtime("agent-cache", agent_tools(state), |_| {})
        .await?;
    if let Err(error) = agent_turn(&runtime, "matrix", AGENT_PROMPT, &AGENT_TOOLS).await {
        return Ok(Outcome::error("the first agent turn", format!("{error:#}")));
    }
    let min = probe.options.agent_cache_min_ratio;
    let mut last = CallRecord::default();
    let mut earlier: Vec<String> = Vec::new();
    for attempt in 2..=4u32 {
        tokio::time::sleep(probe.options.cache_settle).await;
        let before = lock(&probe.log).len();
        if let Err(error) = agent_turn(&runtime, "matrix", PONG_PROMPT, &AGENT_TOOLS).await {
            return Ok(Outcome::error(
                &format!("agent turn {attempt}"),
                format!("{error:#}"),
            ));
        }
        last = lock(&probe.log).get(before).copied().unwrap_or_default();
        if hit_ratio(last) >= min {
            let before = if earlier.is_empty() {
                String::new()
            } else {
                format!(" (earlier turns: {})", earlier.join(", "))
            };
            return Ok(Outcome::pass(format!(
                "turn {attempt}, first request: {} of {} input tokens from cache (hit ratio \
                 {:.2}, minimum {min:.2}){before}",
                last.cached,
                last.input,
                hit_ratio(last)
            ))
            .ratio(hit_ratio(last)));
        }
        earlier.push(format!(
            "turn {attempt} {}/{} = {:.2}",
            last.cached,
            last.input,
            hit_ratio(last)
        ));
    }
    Ok(Outcome::fail(format!(
        "the engine's prompt prefix was not served from cache: turn 4's first request reported \
         {} of {} input tokens cached (hit ratio {:.2}, minimum {min:.2}); {}",
        last.cached,
        last.input,
        hit_ratio(last),
        earlier.join(", ")
    ))
    .ratio(hit_ratio(last)))
}

async fn case_auth_error(probe: &Probe<'_>) -> anyhow::Result<Outcome> {
    let provider = probe.provider_with(INVALID_KEY, false)?;
    let plain = provider
        .send_message(SYSTEM_BRIEF, vec![user(PONG_PROMPT)], None)
        .await;
    let stream = provider
        .send_message_stream(SYSTEM_BRIEF, vec![user(PONG_PROMPT)], None, None)
        .await;
    let mut statuses = Vec::new();
    for (path, result) in [("non-streaming", plain), ("streaming", stream)] {
        let error = match result {
            Ok(_) => {
                return Ok(Outcome::fail(format!(
                    "the {path} request with an invalid key was accepted"
                )))
            }
            Err(error) => anyhow::Error::new(error),
        };
        let classified = classify_run_error(&error);
        let status = provider_status(&classified.message);
        let is_auth = classified.code == RuntimeErrorCode::Provider
            && !classified.retryable
            && matches!(status, Some(401 | 403));
        if !is_auth {
            return Ok(Outcome {
                status: CellStatus::Fail,
                detail: format!(
                    "the {path} path classified an invalid key as code={:?} retryable={} \
                     status={status:?}; expected a non-retryable provider error with HTTP 401/403",
                    classified.code, classified.retryable
                ),
                error: Some(classified.message),
                cache_hit_ratio: None,
            });
        }
        statuses.push(status.unwrap_or_default());
    }
    Ok(Outcome::pass(format!(
        "invalid key → provider error, HTTP {} (non-streaming) / HTTP {} (streaming), not retryable",
        statuses[0], statuses[1]
    )))
}

fn report_tool() -> Tool {
    Tool::builder("matrix_report")
        .description("Fetch the long inspection report. The first line is `report_id=<value>`.")
        .read_only(true)
        .handler(|_args, _ctx| async move {
            let mut report = String::from("report_id=RP-2207\n");
            for line in 1..=900 {
                report.push_str(&format!(
                    "line {line:04}: bay {} inspected, {} items counted, no exceptions filed.\n",
                    line % 17 + 1,
                    100 + line * 3
                ));
            }
            Ok(ToolOutput::text(report))
        })
}

async fn case_compaction(probe: &Probe<'_>) -> anyhow::Result<Outcome> {
    // Compaction by message count (`compact_keep_recent_tokens: 0`), so that
    // a two-turn session has something older than the kept tail to summarize.
    let runtime = probe
        .runtime("compaction", vec![report_tool()], |config| {
            config.compact_keep_recent_tokens = 0;
        })
        .await?;
    let tools = ["matrix_report"];
    let first = match agent_turn(
        &runtime,
        "matrix",
        "Call the matrix_report tool, then reply with the report_id from its first line.",
        &tools,
    )
    .await
    {
        Ok(trace) => trace,
        Err(error) => {
            return Ok(Outcome::error(
                "the turn with the long tool result",
                format!("{error:#}"),
            ))
        }
    };
    if let Err(error) = agent_turn(&runtime, "matrix", PONG_PROMPT, &tools).await {
        return Ok(Outcome::error(
            "the turn after the long tool result",
            format!("{error:#}"),
        ));
    }
    if !first.tools.iter().any(|name| name == "matrix_report") {
        return Ok(Outcome::fail(format!(
            "the model did not call matrix_report; it answered: {}",
            clip(&first.response, 120)
        )));
    }
    if !first.response.contains("RP-2207") {
        return Ok(Outcome::fail(format!(
            "the answer does not contain the report id: {}",
            clip(&first.response, 160)
        )));
    }
    let compaction = match runtime
        .compact_session(crate::headless::HEADLESS_CHANNEL, "matrix", 2, None)
        .await
    {
        Ok(compaction) => compaction,
        Err(error) => return Ok(Outcome::error("compaction", format!("{error:#}"))),
    };
    if compaction.method != "summarized" {
        return Ok(Outcome::fail(format!(
            "expected the older history to be summarized by the model; compaction method was \
             `{}` ({} → {} messages){}",
            compaction.method,
            compaction.messages_before,
            compaction.messages_after,
            if compaction.method == "fallback" {
                ": the summary request failed and the engine used a mechanical digest"
            } else {
                ""
            }
        )));
    }
    let second = match agent_turn(&runtime, "matrix", PONG_PROMPT, &tools).await {
        Ok(trace) => trace,
        Err(error) => {
            return Ok(Outcome::error(
                "the turn after compaction",
                format!("{error:#}"),
            ))
        }
    };
    if !contains_ci(&second.response, "pong") {
        return Ok(Outcome::fail(format!(
            "the turn after compaction answered: {}",
            clip(&second.response, 120)
        )));
    }
    Ok(Outcome::pass(format!(
        "long tool result answered; compaction {} ({} → {} messages, {} → {} tokens); next turn \
         answered",
        compaction.method,
        compaction.messages_before,
        compaction.messages_after,
        compaction.tokens_before,
        compaction.tokens_after
    )))
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

fn blank_case(case: CaseId, status: CellStatus, detail: &str) -> CaseResult {
    CaseResult {
        id: case.id(),
        title: case.title(),
        status,
        detail: detail.to_string(),
        error: None,
        latency_ms: 0,
        requests: 0,
        input_tokens: 0,
        output_tokens: 0,
        cached_tokens: 0,
        cache_hit_ratio: None,
    }
}

async fn run_case(case: CaseId, probe: &Probe<'_>) -> CaseResult {
    if matches!(case, CaseId::ThinkingDefault | CaseId::ThinkingVisible) {
        if let Thinking::Unsupported(reason) = &probe.target.thinking {
            return blank_case(case, CellStatus::Unsupported, reason);
        }
    }
    lock(&probe.log).clear();
    let started = Instant::now();
    let future = async {
        match case {
            CaseId::Completion => case_completion(probe).await,
            CaseId::Streaming => case_streaming(probe).await,
            CaseId::ToolCall => case_tool_call(probe).await,
            CaseId::ParallelTools => case_parallel_tools(probe).await,
            CaseId::ThinkingDefault => case_thinking(probe, false).await,
            CaseId::ThinkingVisible => case_thinking(probe, true).await,
            CaseId::PromptCache => case_prompt_cache(probe).await,
            CaseId::AgentTurn => case_agent_turn(probe).await,
            CaseId::AgentCache => case_agent_cache(probe).await,
            CaseId::AuthError => case_auth_error(probe).await,
            CaseId::Compaction => case_compaction(probe).await,
        }
    };
    let outcome = match tokio::time::timeout(probe.options.case_timeout, future).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(error)) => Outcome::error("the harness setup", format!("{error:#}")),
        Err(_) => Outcome::fail(format!(
            "timed out after {} s",
            probe.options.case_timeout.as_secs()
        )),
    };
    let latency_ms = started.elapsed().as_millis() as u64;
    let records = lock(&probe.log).clone();
    let secrets = [probe.key, INVALID_KEY];
    CaseResult {
        id: case.id(),
        title: case.title(),
        status: outcome.status,
        detail: redact_error(&outcome.detail, &secrets),
        error: outcome.error.map(|error| redact_error(&error, &secrets)),
        latency_ms,
        requests: records.len() as u32,
        input_tokens: records.iter().map(|r| r.input).sum(),
        output_tokens: records.iter().map(|r| r.output).sum(),
        cached_tokens: records.iter().map(|r| r.cached).sum(),
        cache_hit_ratio: outcome.cache_hit_ratio,
    }
}

fn row_shell(target: &Target) -> RowResult {
    RowResult {
        id: target.id.clone(),
        label: target.label.clone(),
        provider: target.provider.clone(),
        model: target.model.clone(),
        base_url: target
            .base_url
            .clone()
            .or_else(|| default_base_url_for_provider(&target.provider).map(str::to_string))
            .unwrap_or_else(|| "(provider default)".to_string()),
        key_env: target.key_env.clone(),
        model_env: target.model_env.clone(),
        base_url_env: target.base_url_env.clone(),
        ran: false,
        status: String::new(),
        cases: Vec::new(),
    }
}

/// Run the suite for one row. `key: None` yields a `not run (no key)` row.
pub async fn run_target(target: &Target, key: Option<&str>, options: &MatrixOptions) -> RowResult {
    let mut row = row_shell(target);
    let Some(key) = key.map(str::trim).filter(|key| !key.is_empty()) else {
        row.status = "not run (no key)".to_string();
        row.cases = CaseId::ALL
            .into_iter()
            .map(|case| blank_case(case, CellStatus::NotRun, "no key"))
            .collect();
        return row;
    };
    row.ran = true;
    row.status = "ran".to_string();
    let scratch = std::env::temp_dir().join(format!(
        "microclaw-provider-matrix-{}-{}",
        target.id,
        uuid::Uuid::new_v4()
    ));
    if let Err(error) = std::fs::create_dir_all(&scratch) {
        row.cases = CaseId::ALL
            .into_iter()
            .map(|case| {
                let mut result = blank_case(case, CellStatus::Fail, "could not create scratch dir");
                result.error = Some(error.to_string());
                result
            })
            .collect();
        return row;
    }
    let probe = Probe {
        target,
        key,
        options,
        scratch: &scratch,
        log: Arc::new(Mutex::new(Vec::new())),
    };
    for case in CaseId::ALL {
        if !options.cases.is_empty() && !options.cases.contains(&case) {
            row.cases
                .push(blank_case(case, CellStatus::NotRun, "not selected"));
            continue;
        }
        let result = run_case(case, &probe).await;
        if options.progress {
            eprintln!(
                "[{}] {:<17} {:<11} {:>7} ms{}",
                target.id,
                result.id,
                result.status.label(),
                result.latency_ms,
                result
                    .error
                    .as_deref()
                    .map(|error| format!("  {error}"))
                    .unwrap_or_default()
            );
        }
        row.cases.push(result);
    }
    let _ = std::fs::remove_dir_all(&scratch);
    row
}

/// Run every selected row. Keys are read through `env`.
pub async fn run_matrix(
    targets: &[Target],
    env: &dyn Fn(&str) -> Option<String>,
    options: &MatrixOptions,
) -> MatrixReport {
    let mut rows = Vec::new();
    for target in targets {
        if !options.only.is_empty() && !options.only.iter().any(|id| id == &target.id) {
            continue;
        }
        let key = non_empty(env(&target.key_env));
        if options.progress {
            match &key {
                Some(_) => eprintln!("[{}] {} / {}", target.id, target.provider, target.model),
                None => eprintln!("[{}] not run (no key in {})", target.id, target.key_env),
            }
        }
        rows.push(run_target(target, key.as_deref(), options).await);
    }
    MatrixReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        microclaw_version: env!("CARGO_PKG_VERSION").to_string(),
        cache_min_ratio: options.cache_min_ratio,
        agent_cache_min_ratio: options.agent_cache_min_ratio,
        rows,
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn fmt_ratio(ratio: Option<f64>) -> String {
    ratio.map_or_else(|| "—".to_string(), |r| format!("{:.0}%", r * 100.0))
}

/// Escape text for a Markdown table cell. Braces and angle brackets are
/// escaped as well, so the report can be pasted into an MDX page.
fn md_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '|' | '{' | '}' | '<' | '>' => {
                out.push('\\');
                out.push(ch);
            }
            '\n' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

/// Text for a code span inside a table cell.
fn md_code(text: &str) -> String {
    text.replace('`', "'")
        .replace('|', "\\|")
        .replace('\n', " ")
}

/// Markdown report: the summary matrix, then one table per row that ran.
pub fn render_markdown(report: &MatrixReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Generated {} by `microclaw canary providers` (MicroClaw {}). `prompt_cache` passes at a hit ratio of at least {:.0}%, `agent_cache` at {:.0}%.\n\n",
        report.generated_at,
        report.microclaw_version,
        report.cache_min_ratio * 100.0,
        report.agent_cache_min_ratio * 100.0
    ));
    out.push_str("| Row | Model | Status |");
    for case in CaseId::ALL {
        out.push_str(&format!(" `{}` |", case.id()));
    }
    out.push_str("\n| --- | --- | --- |");
    for _ in CaseId::ALL {
        out.push_str(" --- |");
    }
    out.push('\n');
    for row in &report.rows {
        out.push_str(&format!(
            "| {} (`{}`) | `{}` | {} |",
            md_escape(&row.label),
            row.id,
            md_escape(&row.model),
            row.status
        ));
        for case in &row.cases {
            out.push_str(&format!(" {} |", case.status.label()));
        }
        out.push('\n');
    }
    for row in report.rows.iter().filter(|row| row.ran) {
        out.push_str(&format!(
            "\n#### {} — `{}` at `{}`\n\n",
            md_escape(&row.label),
            md_escape(&row.model),
            md_escape(&row.base_url)
        ));
        out.push_str(
            "| Case | Result | Latency | Requests | Input tokens | Output tokens | Cached tokens | Cache hit | Detail |\n",
        );
        out.push_str("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n");
        for case in &row.cases {
            let mut detail = md_escape(&case.detail);
            if let Some(error) = &case.error {
                detail.push_str(&format!(" Provider error: `{}`", md_code(error)));
            }
            out.push_str(&format!(
                "| `{}` | {} | {} ms | {} | {} | {} | {} | {} | {} |\n",
                case.id,
                case.status.label(),
                case.latency_ms,
                case.requests,
                case.input_tokens,
                case.output_tokens,
                case.cached_tokens,
                fmt_ratio(case.cache_hit_ratio),
                detail
            ));
        }
    }
    out
}

/// Terminal report: one line per row, then the cases of each row that ran.
pub fn render_text(report: &MatrixReport) -> String {
    let mut out = format!(
        "Provider regression matrix — MicroClaw {} — {}\n\n",
        report.microclaw_version, report.generated_at
    );
    for row in &report.rows {
        out.push_str(&format!(
            "{:<18} {:<24} {}\n",
            row.id, row.model, row.status
        ));
        if !row.ran {
            continue;
        }
        for case in &row.cases {
            out.push_str(&format!(
                "  {:<17} {:<11} {:>7} ms  req {:<2} in {:<6} out {:<5} cached {:<6} hit {:<4}  {}\n",
                case.id,
                case.status.label(),
                case.latency_ms,
                case.requests,
                case.input_tokens,
                case.output_tokens,
                case.cached_tokens,
                fmt_ratio(case.cache_hit_ratio),
                case.detail
            ));
            if let Some(error) = &case.error {
                out.push_str(&format!("      provider error: {error}\n"));
            }
        }
    }
    let ran = report.rows_run();
    out.push_str(&format!(
        "\n{} of {} rows ran; {} failing cell(s). Rows without a key are `not run (no key)`, never passed.\n",
        ran,
        report.rows.len(),
        report.failures()
    ));
    out
}

/// CLI arguments of `microclaw canary providers`.
#[derive(Debug, Clone, Default)]
pub struct ProvidersArgs {
    pub json: bool,
    pub markdown: Option<PathBuf>,
    pub only: Vec<String>,
    pub cases: Vec<String>,
}

/// Entry point of `microclaw canary providers`. Exit code 0 unless a cell
/// failed (rows without a key do not fail the run) or the arguments are
/// invalid (2).
pub async fn run_providers_cli(args: ProvidersArgs) -> i32 {
    let env = |name: &str| std::env::var(name).ok();
    let mut options = MatrixOptions::from_env(&env);
    options.progress = true;
    let targets = default_targets(&env);
    for id in &args.only {
        if !targets.iter().any(|target| &target.id == id) {
            eprintln!(
                "unknown row `{id}`; rows: {}",
                targets
                    .iter()
                    .map(|target| target.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            return 2;
        }
    }
    options.only = args.only.clone();
    for raw in &args.cases {
        match CaseId::parse(raw) {
            Some(case) => options.cases.push(case),
            None => {
                eprintln!(
                    "unknown case `{raw}`; cases: {}",
                    CaseId::ALL
                        .iter()
                        .map(|case| case.id())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                return 2;
            }
        }
    }
    let report = run_matrix(&targets, &env, &options).await;
    if let Some(path) = &args.markdown {
        if let Err(error) = std::fs::write(path, render_markdown(&report)) {
            eprintln!("could not write {}: {error}", path.display());
            return 2;
        }
    }
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
        );
    } else {
        print!("{}", render_text(&report));
    }
    if report.failures() > 0 {
        1
    } else {
        0
    }
}

#[cfg(test)]
#[path = "provider_matrix_tests.rs"]
mod tests;
