//! Headless one-shot mode: `microclaw run -p "<prompt>"`.
//!
//! Runs a single prompt through the shared agent loop without starting any
//! channel, prints the final reply to stdout, and exits non-zero on failure
//! — the scripting/CI entry point (grok-build's headless mode equivalent).
//! Runs share the `headless` channel; `--session <name>` selects a named
//! chat so consecutive runs can keep conversation context.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use tokio::sync::{mpsc, RwLock};

use crate::engine::agent_engine::{run_agent_turn, AgentEvent, AgentRequestContext, AgentTurn};
use crate::engine::chat_turn_queue::PendingMessage;
use crate::engine::config::Config;
use crate::engine::hooks::HookManager;
use crate::engine::internal::channels::channel_adapter::ChannelRegistry;
use crate::engine::internal::storage::db::{call_blocking, Database, StoredMessage};
use crate::engine::memory::MemoryManager;
use crate::engine::memory_backend::MemoryBackend;
use crate::engine::runtime::AppState;
use crate::engine::skill_management::{archive_skill, install_skill, SkillInstallOutcome};
use crate::engine::skills::{SkillAvailability, SkillManager};
use crate::engine::tools::ToolRegistry;
use crate::engine::{embedding, llm};
use crate::protocol::run_protocol::{
    AgentProfile, RunRequest, RuntimeCapabilities, RuntimeControl, RuntimeError, RuntimeErrorCode,
    SessionId,
};
use crate::protocol::runtime_event::RuntimeEventEnvelope;
use crate::runtime::{ExecutionContext, ExecutionResult, RunExecutor};

pub const HEADLESS_CHANNEL: &str = "headless";
/// `RunRequest::metadata` key: `true` makes gated tool calls wait in-run for
/// `RuntimeControl::ResolveApproval` (see [`crate::engine::approval_broker`]).
pub const INTERACTIVE_APPROVALS_KEY: &str = "interactive_approvals";

#[derive(Debug, Clone)]
pub struct HeadlessRunRequest {
    pub prompt: String,
    pub session: Option<String>,
    pub sender_name: String,
    pub run_id: Option<String>,
    pub caller_channel: String,
    /// `(base64, media type)` image attached to the prompt.
    pub image: Option<(String, String)>,
}

impl HeadlessRunRequest {
    pub fn cli(prompt: String, session: Option<String>) -> Self {
        Self {
            prompt,
            session,
            sender_name: "cli".into(),
            run_id: None,
            caller_channel: HEADLESS_CHANNEL.into(),
            image: None,
        }
    }
}

/// `RunRequest::metadata` key carrying an image for the prompt:
/// `{"media_type": "image/png", "data": "<base64>"}`.
pub const IMAGE_KEY: &str = "image";

fn image_from_metadata(
    metadata: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Option<(String, String)> {
    let image = metadata.get(IMAGE_KEY)?;
    let data = image.get("data")?.as_str()?.to_string();
    let media_type = image.get("media_type")?.as_str()?.to_string();
    (!data.is_empty() && media_type.starts_with("image/")).then_some((data, media_type))
}

#[derive(Debug, Clone)]
pub struct HeadlessRunResult {
    pub run_id: String,
    pub chat_id: i64,
    pub response: String,
}

/// One stored message of an embedded session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessSessionMessage {
    /// `true` for the agent's replies, `false` for user prompts.
    pub from_agent: bool,
    pub content: String,
    pub timestamp: String,
}

/// One filesystem checkpoint of a session's working directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessCheckpoint {
    pub commit: String,
    pub label: String,
    pub timestamp: String,
}

/// Token usage of one session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeadlessUsage {
    pub requests: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    /// `(model, requests, input_tokens, output_tokens)`, largest first.
    pub by_model: Vec<(String, i64, i64, i64)>,
}

/// A point in a session's conversation, taken with
/// [`HeadlessRuntime::session_mark`] and returned to with
/// [`HeadlessRuntime::rewind_session_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionMark {
    /// Messages in the conversation at that point.
    pub messages: usize,
    /// Fingerprint of those messages; a later compaction changes it.
    pub fingerprint: u64,
}

/// Fingerprint of a conversation prefix (stable within one process).
fn conversation_fingerprint(messages: &[serde_json::Value]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for message in messages {
        message.to_string().hash(&mut hasher);
    }
    hasher.finish()
}

/// Result of compacting a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessCompaction {
    pub messages_before: usize,
    pub messages_after: usize,
    pub tokens_before: usize,
    pub tokens_after: usize,
    /// `none`, `pruned`, `summarized` or `fallback`.
    pub method: String,
}

/// How full a session's context is (see [`HeadlessRuntime::context_usage`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessContextUsage {
    pub model: String,
    pub window: usize,
    pub reserved_output: usize,
    /// Tokens at which automatic compaction starts (0: disabled).
    pub auto_compact_threshold: usize,
    /// Input tokens of the session's last request, as reported by the
    /// provider (system prompt, tools and messages).
    pub last_request_tokens: Option<usize>,
    /// Estimated tokens of the stored conversation, by kind.
    pub conversation: crate::engine::context_window::ContextBreakdown,
    /// How long the provider keeps this session's prompt cache, when it is
    /// one whose cache the engine marks (Anthropic: `anthropic_prompt_cache_ttl`).
    pub prompt_cache_ttl: Option<std::time::Duration>,
}

/// Lifetime of an Anthropic prompt cache written with `ttl` (`"5m"` or `"1h"`).
pub fn anthropic_cache_ttl(ttl: &str) -> std::time::Duration {
    if ttl.trim() == "1h" {
        std::time::Duration::from_secs(3600)
    } else {
        std::time::Duration::from_secs(300)
    }
}

impl HeadlessContextUsage {
    /// Tokens the next request will carry: the last measured request, or
    /// the conversation estimate when there is none yet.
    pub fn used(&self) -> usize {
        self.last_request_tokens
            .unwrap_or_else(|| self.conversation.total())
            .max(self.conversation.total())
    }
}

/// UI-neutral projection of one durable Subagent run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessSubagentRun {
    pub run_id: String,
    pub parent_run_id: Option<String>,
    pub depth: u32,
    pub label: Option<String>,
    pub task: String,
    pub status: String,
    pub progress: Option<String>,
    pub result: Option<String>,
    pub error: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub cancel_requested: bool,
}

/// Reusable application service for one-shot tasks.
///
/// It owns the existing provider-neutral Agent Engine state but starts no
/// channel, Web server, or scheduler. Both `microclaw run` and SDK hosts call this
/// service instead of assembling or copying an Agent Loop.
#[derive(Clone)]
pub struct HeadlessRuntime {
    state: Arc<AppState>,
}

/// Adapter from the existing shared Agent Engine to the embeddable Runtime contract.
///
/// This is intentionally channel-free: the caller selects the logical channel used for policy,
/// persistence, cancellation, and steering. Product UIs consume the engine rather than
/// calling the Agent Engine directly.
pub struct HeadlessRunExecutor {
    runtime: HeadlessRuntime,
    caller_channel: String,
    run_timeout: Option<std::time::Duration>,
}

impl HeadlessRunExecutor {
    pub fn new(runtime: HeadlessRuntime, caller_channel: impl Into<String>) -> Self {
        Self {
            runtime,
            caller_channel: caller_channel.into(),
            run_timeout: None,
        }
    }

    /// Stop a run that takes longer than `timeout` and report it as timed out.
    pub fn with_run_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.run_timeout = timeout;
        self
    }
}

#[async_trait::async_trait]
impl RunExecutor for HeadlessRunExecutor {
    async fn execute(
        &self,
        profile: AgentProfile,
        request: RunRequest,
        mut context: ExecutionContext,
    ) -> Result<ExecutionResult, RuntimeError> {
        let session = request
            .session_id
            .clone()
            .unwrap_or_else(|| SessionId::new("default"));
        // Opt-in in-run approvals: while this guard lives, gated tool calls
        // wait for `RuntimeControl::ResolveApproval` instead of ending the
        // run with a text prompt.
        let interactive_approvals = request
            .metadata
            .get(INTERACTIVE_APPROVALS_KEY)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let approval_chat_id = if interactive_approvals {
            Some(
                self.runtime
                    .resolve_session_chat_id(session.as_str())
                    .await
                    .map_err(runtime_internal_error)?,
            )
        } else {
            None
        };
        let _approval_broker = approval_chat_id
            .map(|chat_id| crate::engine::approval_broker::register(&self.caller_channel, chat_id));
        let (legacy_event_tx, mut legacy_event_rx) = mpsc::unbounded_channel();
        let run = self.runtime.run_with_profile(
            HeadlessRunRequest {
                image: image_from_metadata(&request.metadata),
                prompt: request.prompt,
                session: Some(session.to_string()),
                sender_name: self.caller_channel.clone(),
                run_id: Some(context.run_id().to_string()),
                caller_channel: self.caller_channel.clone(),
            },
            profile,
            Some(legacy_event_tx),
        );
        tokio::pin!(run);
        let deadline = async {
            match self.run_timeout {
                Some(limit) => tokio::time::sleep(limit).await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(deadline);

        let result = loop {
            tokio::select! {
                result = &mut run => break result,
                _ = &mut deadline => {
                    let limit = self.run_timeout.unwrap_or_default();
                    let _ = self.runtime
                        .cancel_session_for_channel(&self.caller_channel, session.as_str())
                        .await;
                    return Err(RuntimeError {
                        code: RuntimeErrorCode::TimedOut,
                        message: format!("the run exceeded its time limit of {} s", limit.as_secs_f64()),
                        retryable: false,
                    });
                }
                event = legacy_event_rx.recv() => {
                    if let Some(envelope) = event {
                        forward_runtime_event(&context, envelope.event)?;
                    }
                }
                control = context.next_control_request() => {
                    if let Some(control) = control {
                        match control.control().clone() {
                        RuntimeControl::Cancel { .. } => {
                            let cancelled = self.runtime
                                .cancel_session_for_channel(&self.caller_channel, session.as_str())
                                .await
                                .map_err(runtime_internal_error)?;
                            if cancelled > 0 {
                                control.accept();
                            } else {
                                control.reject(RuntimeError {
                                    code: RuntimeErrorCode::Unavailable,
                                    message: "the run finished before cancellation was accepted".into(),
                                    retryable: false,
                                });
                            }
                        }
                        RuntimeControl::Steer { message, .. } => {
                            let accepted = self.runtime
                                .steer_session_for_channel(
                                    &self.caller_channel,
                                    session.as_str(),
                                    &message,
                                )
                                .await
                                .map_err(runtime_internal_error)?;
                            if accepted {
                                control.accept();
                            } else {
                                control.reject(RuntimeError {
                                    code: RuntimeErrorCode::Unavailable,
                                    message: "the run finished before the update could be queued".into(),
                                    retryable: false,
                                });
                            }
                        }
                        RuntimeControl::ResolveApproval { approval_id, decision, .. } => {
                            let Some(chat_id) = approval_chat_id else {
                                control.reject(RuntimeError {
                                    code: RuntimeErrorCode::Unavailable,
                                    message: format!(
                                        "in-run approvals are off for this run; set request metadata `{INTERACTIVE_APPROVALS_KEY}: true`"
                                    ),
                                    retryable: false,
                                });
                                continue;
                            };
                            let Some(decision) = crate::engine::approval_broker::ApprovalDecision::parse(&decision) else {
                                control.reject(RuntimeError {
                                    code: RuntimeErrorCode::InvalidRequest,
                                    message: format!(
                                        "unknown approval decision `{decision}` (use 1/approve, 2/always, 3/deny or defer)"
                                    ),
                                    retryable: false,
                                });
                                continue;
                            };
                            if crate::engine::approval_broker::resolve(
                                &self.caller_channel,
                                chat_id,
                                &approval_id,
                                decision,
                            ) {
                                control.accept();
                            } else {
                                control.reject(RuntimeError {
                                    code: RuntimeErrorCode::Unavailable,
                                    message: format!("no pending approval `{approval_id}`"),
                                    retryable: false,
                                });
                            }
                        }
                        }
                    }
                }
            }
        }
        .map_err(|error| classify_run_error(&error))?;

        while let Ok(envelope) = legacy_event_rx.try_recv() {
            forward_runtime_event(&context, envelope.event)?;
        }

        // The agent loop reports an aborted turn through its stop notice; give the run
        // the status a host can match on.
        if result.response == crate::engine::run_control::STOPPED_TEXT {
            return Err(RuntimeError {
                code: RuntimeErrorCode::Cancelled,
                message: result.response,
                retryable: false,
            });
        }

        let mut output = ExecutionResult::new(session, result.response);
        output.metadata.insert(
            "chat_id".into(),
            serde_json::Value::Number(result.chat_id.into()),
        );
        Ok(output)
    }

    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            streaming: true,
            cancellation: true,
            steering: true,
            approvals: true,
            skills: true,
            subagents: true,
            remote_workers: false,
        }
    }
}

fn forward_runtime_event(
    context: &ExecutionContext,
    event: crate::protocol::runtime_event::RuntimeEvent,
) -> Result<(), RuntimeError> {
    if matches!(
        event,
        crate::protocol::runtime_event::RuntimeEvent::FinalResponse { .. }
            | crate::protocol::runtime_event::RuntimeEvent::Cancelled { .. }
    ) {
        return Ok(());
    }
    context.emit(event)
}

fn runtime_internal_error(error: impl std::fmt::Display) -> RuntimeError {
    RuntimeError {
        code: RuntimeErrorCode::Internal,
        message: error.to_string(),
        retryable: false,
    }
}

/// HTTP status in a provider error message of the form `HTTP <status>: …`.
pub fn provider_status(message: &str) -> Option<u16> {
    let rest = &message[message.find("HTTP ")? + 5..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits
        .parse()
        .ok()
        .filter(|status| (100..600).contains(status))
}

/// A `budgets.*` limit refused a headless run or stopped it between two model
/// calls; the message names the limit (1.3).
#[derive(Debug, Clone)]
pub struct BudgetExceeded(pub String);

impl std::fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BudgetExceeded {}

/// Classify a failed run so that hosts can react to the category instead of the text.
pub fn classify_run_error(error: &anyhow::Error) -> RuntimeError {
    use crate::protocol::error::MicroClawError;
    let message = error.to_string();
    if error.downcast_ref::<BudgetExceeded>().is_some() {
        return RuntimeError {
            code: RuntimeErrorCode::BudgetExceeded,
            message,
            retryable: false,
        };
    }
    let (code, retryable) = match error.downcast_ref::<MicroClawError>() {
        Some(MicroClawError::LlmApi(_)) => (
            RuntimeErrorCode::Provider,
            provider_status(&message)
                .is_none_or(|status| status == 408 || status == 429 || status >= 500),
        ),
        Some(MicroClawError::RateLimited) => (RuntimeErrorCode::Provider, true),
        Some(MicroClawError::Http(http)) => (
            RuntimeErrorCode::Provider,
            http.is_timeout() || http.is_connect(),
        ),
        Some(MicroClawError::Database(_)) => (RuntimeErrorCode::Storage, false),
        Some(MicroClawError::Config(_)) => (RuntimeErrorCode::Configuration, false),
        Some(MicroClawError::ToolExecution(_)) => (RuntimeErrorCode::Tool, false),
        _ if error.downcast_ref::<rusqlite::Error>().is_some() => {
            (RuntimeErrorCode::Storage, false)
        }
        // The agent loop flattens some provider errors to text before they get here;
        // recognise them by the `MicroClawError` display prefixes.
        _ if message.contains("LLM API error:") => (
            RuntimeErrorCode::Provider,
            provider_status(&message)
                .is_none_or(|status| status == 408 || status == 429 || status >= 500),
        ),
        _ if message.contains("Rate limited, retry after backoff") => {
            (RuntimeErrorCode::Provider, true)
        }
        _ if message.contains("Database error:") => (RuntimeErrorCode::Storage, false),
        _ if message.contains("Config error:") => (RuntimeErrorCode::Configuration, false),
        _ => (RuntimeErrorCode::Internal, false),
    };
    RuntimeError {
        code,
        message,
        retryable,
    }
}

impl HeadlessRuntime {
    /// Return the Skills visible to this runtime, including availability diagnostics when
    /// requested. Embedding facades use this to present a catalog without exposing runtime state.
    pub fn skill_catalog(&self, include_unavailable: bool) -> Vec<SkillAvailability> {
        self.state
            .skills
            .discover_skills_with_status(include_unavailable)
    }

    /// Invalidate cached integrity verdicts and rebuild the runtime's Skill catalog.
    pub fn reload_skill_catalog(&self, include_unavailable: bool) -> Vec<SkillAvailability> {
        self.state.skills.reload();
        self.skill_catalog(include_unavailable)
    }

    /// Change runtime-scoped Skill enablement without rewriting the Skill package.
    pub fn set_skill_enabled(&self, name: &str, enabled: bool) -> Result<(), String> {
        self.state.skills.set_enabled(name, enabled)?;
        self.state.skills.reload();
        Ok(())
    }

    /// Install or update a Skill through the shared governed package path.
    pub async fn install_skill(&self, reference: &str) -> Result<SkillInstallOutcome, String> {
        install_skill(&self.state.config, &self.state.skills, reference).await
    }

    /// Recoverably remove a Skill and return its archive location.
    pub fn archive_skill(&self, name: &str) -> Result<std::path::PathBuf, String> {
        archive_skill(&self.state.skills, name)
    }

    /// List durable Subagent runs belonging to a named embedded session.
    pub fn subagent_runs(
        &self,
        session: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<HeadlessSubagentRun>> {
        let external_chat_id = format!("headless:{}", session.trim());
        let Some(chat_id) = self
            .state
            .db
            .find_chat_id(HEADLESS_CHANNEL, &external_chat_id)?
        else {
            return Ok(Vec::new());
        };
        Ok(self
            .state
            .db
            .list_subagent_runs(chat_id, limit.clamp(1, 1_000))?
            .into_iter()
            .map(|run| HeadlessSubagentRun {
                run_id: run.run_id,
                parent_run_id: run.parent_run_id,
                depth: run.depth.max(0) as u32,
                label: run.label,
                task: run.task,
                status: run.status,
                progress: run.progress_text,
                result: run.result_text,
                error: run.error_text,
                created_at: run.created_at,
                started_at: run.started_at,
                finished_at: run.finished_at,
                cancel_requested: run.cancel_requested,
            })
            .collect())
    }

    /// The most recent `limit` stored messages of a named embedded session,
    /// oldest first: user prompts (including steering) and final replies.
    /// Empty for a session that never ran.
    pub fn session_messages(
        &self,
        session: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<HeadlessSessionMessage>> {
        let external_chat_id = format!("headless:{}", session.trim());
        let Some(chat_id) = self
            .state
            .db
            .find_chat_id(HEADLESS_CHANNEL, &external_chat_id)?
        else {
            return Ok(Vec::new());
        };
        Ok(self
            .state
            .db
            .get_recent_messages(chat_id, limit.clamp(1, 10_000))?
            .into_iter()
            .map(|message| HeadlessSessionMessage {
                from_agent: message.is_from_bot,
                content: message.content,
                timestamp: message.timestamp,
            })
            .collect())
    }

    async fn existing_session_chat_id(&self, session: &str) -> anyhow::Result<Option<i64>> {
        let external_chat_id = format!("headless:{}", session.trim());
        let db = self.state.db.clone();
        Ok(call_blocking(db, move |db| {
            db.find_chat_id(HEADLESS_CHANNEL, &external_chat_id)
        })
        .await?)
    }

    fn checkpoint_paths(
        &self,
        channel: &str,
        chat_id: i64,
    ) -> anyhow::Result<(std::path::PathBuf, std::path::PathBuf)> {
        if !self.state.config.checkpoints_enabled {
            anyhow::bail!("checkpoints are disabled for this runtime");
        }
        let working_dir = crate::engine::internal::tool_runtime::runtime::working_dir_for_context(
            Path::new(&self.state.config.working_dir),
            self.state.config.working_dir_isolation,
            channel,
            chat_id,
        );
        let shadow_root = std::path::PathBuf::from(&self.state.config.data_dir).join("checkpoints");
        let shadow_repo = crate::engine::checkpoint::shadow_repo_path(&shadow_root, &working_dir);
        Ok((shadow_repo, working_dir))
    }

    /// Snapshot the session's working directory now and return the checkpoint
    /// that holds its current state (a new one, or the latest when nothing
    /// changed since). Requires `checkpoints_enabled`.
    pub async fn checkpoint_session(
        &self,
        channel: &str,
        session: &str,
        label: &str,
    ) -> anyhow::Result<Option<HeadlessCheckpoint>> {
        let chat_id = self.resolve_session_chat_id(session).await?;
        let (shadow_repo, working_dir) = self.checkpoint_paths(channel, chat_id)?;
        crate::engine::checkpoint::snapshot(&shadow_repo, &working_dir, label)
            .await
            .map_err(anyhow::Error::msg)?;
        Ok(
            crate::engine::checkpoint::list(&shadow_repo, &working_dir, 1)
                .await
                .map_err(anyhow::Error::msg)?
                .into_iter()
                .next()
                .map(|c| HeadlessCheckpoint {
                    commit: c.commit,
                    label: c.label,
                    timestamp: c.timestamp,
                }),
        )
    }

    /// Recent checkpoints of the session's working directory, newest first.
    pub async fn session_checkpoints(
        &self,
        channel: &str,
        session: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<HeadlessCheckpoint>> {
        let chat_id = self.resolve_session_chat_id(session).await?;
        let (shadow_repo, working_dir) = self.checkpoint_paths(channel, chat_id)?;
        Ok(
            crate::engine::checkpoint::list(&shadow_repo, &working_dir, limit.clamp(1, 500))
                .await
                .map_err(anyhow::Error::msg)?
                .into_iter()
                .map(|c| HeadlessCheckpoint {
                    commit: c.commit,
                    label: c.label,
                    timestamp: c.timestamp,
                })
                .collect(),
        )
    }

    /// Restore the session's working directory to `commit`. The current
    /// state is checkpointed first, so a restore can itself be undone.
    pub async fn restore_session_checkpoint(
        &self,
        channel: &str,
        session: &str,
        commit: &str,
    ) -> anyhow::Result<Option<HeadlessCheckpoint>> {
        let before = self
            .checkpoint_session(channel, session, &format!("before restoring {commit}"))
            .await?;
        let chat_id = self.resolve_session_chat_id(session).await?;
        let (shadow_repo, working_dir) = self.checkpoint_paths(channel, chat_id)?;
        crate::engine::checkpoint::restore(&shadow_repo, &working_dir, commit)
            .await
            .map_err(anyhow::Error::msg)?;
        Ok(before)
    }

    /// Token usage recorded for a session.
    pub async fn session_usage(&self, session: &str) -> anyhow::Result<HeadlessUsage> {
        let Some(chat_id) = self.existing_session_chat_id(session).await? else {
            return Ok(HeadlessUsage::default());
        };
        let db = self.state.db.clone();
        Ok(call_blocking(db, move |db| {
            let summary = db.get_llm_usage_summary(Some(chat_id))?;
            let by_model = db
                .get_llm_usage_by_model(Some(chat_id), None, Some(20))?
                .into_iter()
                .map(|m| (m.model, m.requests, m.input_tokens, m.output_tokens))
                .collect();
            Ok::<_, crate::protocol::error::MicroClawError>(HeadlessUsage {
                requests: summary.requests,
                input_tokens: summary.input_tokens,
                output_tokens: summary.output_tokens,
                by_model,
            })
        })
        .await?)
    }

    /// The model the next run of this session uses.
    pub async fn session_model(&self, channel: &str, session: &str) -> anyhow::Result<String> {
        let chat_id = self.resolve_session_chat_id(session).await?;
        Ok(
            crate::engine::agent_engine::resolve_effective_provider_and_model(
                &self.state,
                channel,
                chat_id,
            )
            .await
            .1,
        )
    }

    /// Override the model for one session (`None` clears the override).
    /// Runtime-only, like `/model here`. Returns the effective model.
    pub async fn set_session_model(
        &self,
        channel: &str,
        session: &str,
        model: Option<&str>,
    ) -> anyhow::Result<String> {
        let chat_id = self.resolve_session_chat_id(session).await?;
        let key = crate::engine::chat_commands::chat_scoped_override_key(channel, chat_id);
        {
            let mut overrides = self.state.llm_model_overrides.write().await;
            match model {
                Some(model) => {
                    let model = crate::engine::config::normalize_model_name(model)
                        .ok_or_else(|| anyhow::anyhow!("invalid model name `{model}`"))?;
                    overrides.insert(key, model);
                }
                None => {
                    overrides.remove(&key);
                }
            }
        }
        self.session_model(channel, session).await
    }

    /// The current end of a session's conversation, to return to later with
    /// [`Self::rewind_session_to`].
    pub async fn session_mark(&self, session: &str) -> anyhow::Result<SessionMark> {
        let Some(chat_id) = self.existing_session_chat_id(session).await? else {
            return Ok(SessionMark {
                messages: 0,
                fingerprint: conversation_fingerprint(&[]),
            });
        };
        let db = self.state.db.clone();
        let json = call_blocking(db, move |db| db.load_session(chat_id)).await?;
        let messages: Vec<serde_json::Value> = match json {
            Some((json, _)) => serde_json::from_str(&json)?,
            None => Vec::new(),
        };
        Ok(SessionMark {
            messages: messages.len(),
            fingerprint: conversation_fingerprint(&messages),
        })
    }

    /// Cut a session's conversation back to `mark`, dropping everything
    /// after it (the whole conversation is archived first). Fails when the
    /// conversation no longer starts with what it held at the mark, for
    /// example after a compaction. Returns how many messages were removed.
    pub async fn rewind_session_to(
        &self,
        channel: &str,
        session: &str,
        mark: &SessionMark,
    ) -> anyhow::Result<usize> {
        let Some(chat_id) = self.existing_session_chat_id(session).await? else {
            anyhow::bail!("session `{session}` has no conversation");
        };
        let db = self.state.db.clone();
        let json = call_blocking(db, move |db| db.load_session(chat_id)).await?;
        let mut values: Vec<serde_json::Value> = match json {
            Some((json, _)) => serde_json::from_str(&json)?,
            None => Vec::new(),
        };
        if values.len() < mark.messages
            || conversation_fingerprint(&values[..mark.messages]) != mark.fingerprint
        {
            anyhow::bail!(
                "the conversation was compacted or changed since that point, so it cannot be cut back there"
            );
        }
        let removed = values.len() - mark.messages;
        if removed == 0 {
            return Ok(0);
        }
        if let Ok(messages) = serde_json::from_value::<Vec<crate::protocol::llm_types::Message>>(
            serde_json::Value::Array(values.clone()),
        ) {
            crate::engine::agent_engine::archive_conversation(
                &self.state.config.data_dir,
                channel,
                chat_id,
                &messages,
            );
        }
        values.truncate(mark.messages);
        let json = serde_json::to_string(&values)?;
        let db = self.state.db.clone();
        call_blocking(db, move |db| db.save_session(chat_id, &json)).await?;
        Ok(removed)
    }

    /// Summarize older messages of a session now (the same compaction a long
    /// session gets automatically, but always summarizing). `focus` steers
    /// what the summary keeps.
    pub async fn compact_session(
        &self,
        channel: &str,
        session: &str,
        keep_recent: usize,
        focus: Option<&str>,
    ) -> anyhow::Result<HeadlessCompaction> {
        let Some(chat_id) = self.existing_session_chat_id(session).await? else {
            anyhow::bail!("session `{session}` has no conversation yet");
        };
        let db = self.state.db.clone();
        let Some((json, _)) = call_blocking(db, move |db| db.load_session(chat_id)).await? else {
            anyhow::bail!("session `{session}` has no conversation yet");
        };
        let messages: Vec<crate::protocol::llm_types::Message> = serde_json::from_str(&json)?;
        let before = messages.len();
        crate::engine::agent_engine::archive_conversation(
            &self.state.config.data_dir,
            channel,
            chat_id,
            &messages,
        );
        let outcome = crate::engine::agent_engine::compact_conversation(
            &self.state,
            channel,
            chat_id,
            &messages,
            crate::engine::agent_engine::CompactOptions {
                keep_recent: keep_recent.max(2),
                focus: focus.map(str::to_string),
                force_summary: true,
                target_tokens: None,
                between_turns: true,
            },
        )
        .await;
        if outcome.changed() {
            let json = serde_json::to_string(&outcome.messages)?;
            let db = self.state.db.clone();
            call_blocking(db, move |db| db.save_session(chat_id, &json)).await?;
        }
        Ok(HeadlessCompaction {
            messages_before: before,
            messages_after: outcome.messages.len(),
            tokens_before: outcome.tokens_before,
            tokens_after: outcome.tokens_after,
            method: outcome.method.to_string(),
        })
    }

    /// How full a session's context is: the model's window and compaction
    /// threshold, the last request's size and where the conversation's
    /// tokens go.
    pub async fn context_usage(
        &self,
        channel: &str,
        session: &str,
    ) -> anyhow::Result<HeadlessContextUsage> {
        let chat_id = self.resolve_session_chat_id(session).await?;
        let (profile, model, _) =
            crate::engine::agent_engine::resolve_effective_provider_and_model(
                &self.state,
                channel,
                chat_id,
            )
            .await;
        let budget =
            crate::engine::context_window::ContextBudget::for_model(&self.state.config, &model);
        let prompt_cache_ttl = profile
            .provider
            .trim()
            .eq_ignore_ascii_case("anthropic")
            .then(|| anthropic_cache_ttl(&self.state.config.anthropic_prompt_cache_ttl));
        let mut usage = HeadlessContextUsage {
            model: model.clone(),
            window: budget.window,
            reserved_output: budget.reserved_output,
            auto_compact_threshold: budget.threshold,
            last_request_tokens: None,
            conversation: Default::default(),
            prompt_cache_ttl,
        };
        let Some(chat_id) = self.existing_session_chat_id(session).await? else {
            return Ok(usage);
        };
        let db = self.state.db.clone();
        let (stored, latest) = call_blocking(db, move |db| {
            Ok::<_, crate::protocol::error::MicroClawError>((
                db.load_session(chat_id)?,
                db.latest_agent_request(chat_id)?,
            ))
        })
        .await?;
        if let Some((json, _)) = stored {
            let messages: Vec<crate::protocol::llm_types::Message> =
                serde_json::from_str(&json).unwrap_or_default();
            usage.conversation = crate::engine::context_window::breakdown(&messages);
        }
        usage.last_request_tokens = latest
            .filter(|(_, last_model)| last_model == &model)
            .map(|(tokens, _)| tokens.max(0) as usize);
        Ok(usage)
    }

    /// Copy a session's conversation (agent context and stored messages)
    /// into a new session. Fails when `to` already has a conversation.
    pub async fn fork_session(&self, from: &str, to: &str) -> anyhow::Result<()> {
        let Some(from_id) = self.existing_session_chat_id(from).await? else {
            anyhow::bail!("session `{from}` has no conversation to fork");
        };
        let to_id = self.resolve_session_chat_id(to).await?;
        let parent_key = format!("headless:{}", from.trim());
        let db = self.state.db.clone();
        call_blocking(db, move |db| {
            if db.load_session(to_id)?.is_some() {
                return Err(crate::protocol::error::MicroClawError::Config(
                    "the target session already has a conversation".into(),
                ));
            }
            for message in db.get_all_messages(from_id)? {
                db.store_message(&StoredMessage {
                    id: uuid::Uuid::new_v4().to_string(),
                    chat_id: to_id,
                    ..message
                })?;
            }
            if let Some((json, _)) = db.load_session(from_id)? {
                let fork_point = serde_json::from_str::<Vec<serde_json::Value>>(&json)
                    .map(|m| m.len() as i64)
                    .ok();
                db.save_session_with_meta(to_id, &json, Some(&parent_key), fork_point, None)?;
            }
            Ok(())
        })
        .await?;
        Ok(())
    }

    /// Start session `to` from a summary of session `from` focused on
    /// `goal` (the original session is unchanged). Returns the estimated
    /// tokens of the seeded context.
    pub async fn handoff_session(
        &self,
        channel: &str,
        from: &str,
        to: &str,
        goal: &str,
    ) -> anyhow::Result<usize> {
        let Some(from_id) = self.existing_session_chat_id(from).await? else {
            anyhow::bail!("session `{from}` has no conversation to hand off");
        };
        let db = self.state.db.clone();
        let Some((json, _)) = call_blocking(db, move |db| db.load_session(from_id)).await? else {
            anyhow::bail!("session `{from}` has no conversation to hand off");
        };
        let messages: Vec<crate::protocol::llm_types::Message> = serde_json::from_str(&json)?;
        let to_id = self.resolve_session_chat_id(to).await?;
        let previous = crate::engine::context_window::previous_summary(&messages);
        let focus = format!(
            "Only what matters for the next task: {}. Leave out finished work that does not affect it.",
            goal.trim()
        );
        let mut summary = previous.clone();
        for chunk in crate::engine::context_window::chunk_text(
            &crate::engine::context_window::render_for_summary(&messages),
            60_000,
        ) {
            let request = crate::engine::context_window::summary_request(
                summary.as_deref(),
                &chunk,
                Some(&focus),
                self.state.config.compact_instructions.as_deref(),
            );
            match crate::engine::agent_engine::summarize_once(
                &self.state,
                channel,
                from_id,
                request,
            )
            .await
            {
                Ok(text) if !text.trim().is_empty() => summary = Some(text),
                _ => {
                    summary = Some(crate::engine::context_window::fallback_summary(&messages));
                    break;
                }
            }
        }
        let summary =
            summary.unwrap_or_else(|| crate::engine::context_window::fallback_summary(&messages));
        let mut text = crate::engine::context_window::summary_message_text(&summary, &messages);
        text.push_str(&format!(
            "\n## Next task\n{}\n(This session was started from a handoff of session `{}`.)\n",
            goal.trim(),
            from.trim()
        ));
        let seeded = vec![
            crate::protocol::llm_types::Message {
                role: "user".into(),
                content: crate::protocol::llm_types::MessageContent::Text(text),
            },
            crate::protocol::llm_types::Message {
                role: "assistant".into(),
                content: crate::protocol::llm_types::MessageContent::Text(
                    "Understood. I have the handoff summary and the next task.".into(),
                ),
            },
        ];
        let tokens = crate::engine::context_window::estimate_messages_tokens(&seeded);
        let json = serde_json::to_string(&seeded)?;
        let parent_key = format!("headless:{}", from.trim());
        let db = self.state.db.clone();
        call_blocking(db, move |db| {
            if db.load_session(to_id)?.is_some() {
                return Err(crate::protocol::error::MicroClawError::Config(
                    "the target session already has a conversation".into(),
                ));
            }
            db.save_session_with_meta(to_id, &json, Some(&parent_key), None, None)
        })
        .await?;
        Ok(tokens)
    }

    /// Persist and promptly signal cancellation for one Subagent owned by the session.
    pub fn cancel_subagent(&self, session: &str, run_id: &str) -> anyhow::Result<bool> {
        let external_chat_id = format!("headless:{}", session.trim());
        let Some(chat_id) = self
            .state
            .db
            .find_chat_id(HEADLESS_CHANNEL, &external_chat_id)?
        else {
            return Ok(false);
        };
        Ok(crate::engine::tools::subagents::request_subagent_cancel(
            &self.state.config,
            &self.state.db,
            chat_id,
            run_id,
        )?)
    }

    /// The process-registry key of a named session, or `None` when the
    /// session never ran (or this runtime has no process registry).
    fn process_session(
        &self,
        caller_channel: &str,
        session: &str,
    ) -> anyhow::Result<
        Option<(
            std::sync::Arc<crate::engine::tools::background_process::ProcessRegistry>,
            String,
        )>,
    > {
        let Some(processes) = self.state.tools.processes() else {
            return Ok(None);
        };
        let external_chat_id = format!("headless:{}", session.trim());
        let Some(chat_id) = self
            .state
            .db
            .find_chat_id(HEADLESS_CHANNEL, &external_chat_id)?
        else {
            return Ok(None);
        };
        Ok(Some((
            processes,
            crate::engine::tools::background_process::session_key_for(caller_channel, chat_id),
        )))
    }

    /// Background shell processes of a session, oldest first.
    pub fn background_jobs(
        &self,
        caller_channel: &str,
        session: &str,
    ) -> anyhow::Result<Vec<crate::engine::tools::background_process::BackgroundJob>> {
        Ok(self
            .process_session(caller_channel, session)?
            .map(|(processes, key)| processes.jobs(&key))
            .unwrap_or_default())
    }

    /// Move the session's running foreground shell commands to the
    /// background. Returns their ids.
    pub fn detach_foreground_commands(
        &self,
        caller_channel: &str,
        session: &str,
    ) -> anyhow::Result<Vec<String>> {
        Ok(self
            .process_session(caller_channel, session)?
            .map(|(processes, key)| processes.detach_foreground(&key))
            .unwrap_or_default())
    }

    /// The last `max_bytes` of a background process's output.
    pub fn background_job_output(
        &self,
        caller_channel: &str,
        session: &str,
        id: &str,
        max_bytes: usize,
    ) -> anyhow::Result<String> {
        let (processes, key) = self
            .process_session(caller_channel, session)?
            .ok_or_else(|| anyhow::anyhow!("no background processes in this session"))?;
        processes
            .output_tail(&key, id, max_bytes)
            .map_err(|e| anyhow::anyhow!(e))
    }

    /// Stop a background process. Returns its status line.
    pub async fn kill_background_job(
        &self,
        caller_channel: &str,
        session: &str,
        id: &str,
    ) -> anyhow::Result<String> {
        let (processes, key) = self
            .process_session(caller_channel, session)?
            .ok_or_else(|| anyhow::anyhow!("no background processes in this session"))?;
        processes
            .kill(&key, id)
            .await
            .map_err(|e| anyhow::anyhow!(e))
    }

    /// Names of the tools this runtime offers, sorted.
    pub fn tool_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .state
            .tools
            .definitions()
            .into_iter()
            .map(|definition| definition.name)
            .collect();
        names.sort();
        names
    }

    /// Embedder tools whose name is already taken (see `ToolRegistry::custom_tool_conflicts`).
    pub fn custom_tool_conflicts(&self) -> Vec<String> {
        self.state.tools.custom_tool_conflicts()
    }

    /// `(mode, local OS sandbox name, runtime available)` of the shell sandbox.
    pub fn sandbox_state(
        &self,
    ) -> (
        crate::engine::internal::tool_runtime::sandbox::SandboxMode,
        Option<&'static str>,
        bool,
    ) {
        self.state.tools.sandbox_state()
    }

    /// Name of the container runtime or sandbox backend selected by the configuration.
    pub fn sandbox_backend_config(&self) -> crate::engine::config::SandboxBackend {
        self.state.config.sandbox.backend
    }

    /// Build a standalone runtime from a loaded product config.
    ///
    /// This is the Code/headless bootstrap path. It intentionally initializes
    /// no chat adapters, Web routes, scheduler, or gateway.
    pub async fn load(mut config: Config) -> anyhow::Result<Self> {
        let data_root = config.data_root_dir();
        let runtime_data_dir = config.runtime_data_dir();
        let skills_data_dir = config.skills_data_dir();
        crate::engine::builtin_skills::ensure_builtin_skills(Path::new(&skills_data_dir))?;

        let db = Database::new(&runtime_data_dir)?;
        let memory = MemoryManager::new(&runtime_data_dir);
        let skills = SkillManager::from_skills_and_runtime(&skills_data_dir, &runtime_data_dir)
            .with_config_verification(&config);
        let mut mcp_paths = crate::engine::mcp::collect_config_paths(&data_root);
        mcp_paths.extend(
            config
                .extra_mcp_configs
                .iter()
                .map(std::path::PathBuf::from),
        );
        let mcp_manager = crate::engine::mcp::McpManager::from_sources(
            &mcp_paths,
            &config.embedder.mcp_servers,
            config.mcp_request_timeout_secs(),
        )
        .await;

        config.data_dir = runtime_data_dir;
        config.skills_dir = Some(skills_data_dir);
        Ok(Self::new(config, db, memory, skills, mcp_manager))
    }

    pub fn new(
        config: Config,
        db: Database,
        memory: MemoryManager,
        skills: SkillManager,
        mcp_manager: crate::engine::mcp::McpManager,
    ) -> Self {
        let db = Arc::new(db);
        let llm: Arc<dyn llm::LlmProvider> = match config.embedder.llm.clone() {
            Some(double) => double,
            None => Arc::from(llm::create_provider(&config)),
        };
        let embedding = embedding::create_provider(&config);
        let channel_registry = Arc::new(ChannelRegistry::new());

        if let Err(e) = crate::engine::memory_backend::attach_configured_store(&db, &config) {
            tracing::error!("memory store: {e}");
        }
        let memory_backend = Arc::new(MemoryBackend::new(db.clone(), &config.data_dir));
        let mut tools = ToolRegistry::new(
            &config,
            channel_registry.clone(),
            db.clone(),
            memory_backend.clone(),
        );
        tools.register_mcp_tools(&mcp_manager);

        let chat_turn_queue = Arc::new(crate::engine::chat_turn_queue::ChatTurnQueue::new(
            config.chat_turn_queue_max_pending,
        ));
        let (skill_review_queue, _skill_review_worker) =
            crate::engine::skill_review::build_skill_review_channel();
        let state = Arc::new(AppState {
            config: config.clone(),
            channel_registry,
            db: db.clone(),
            memory: {
                memory.attach_store(db.clone());
                Arc::new(memory)
            },
            skills: Arc::new(skills),
            hooks: Arc::new(HookManager::from_config(&config).with_db(db.clone())),
            llm,
            llm_provider_overrides: Arc::new(RwLock::new(HashMap::new())),
            llm_model_overrides: Arc::new(RwLock::new(HashMap::new())),
            embedding,
            memory_backend,
            tools: Arc::new(tools),
            chat_turn_queue,
            skill_review_queue,
            metric_exporter: None,
            trace_exporter: None,
            log_exporter: None,
        });
        Self { state }
    }

    /// Build the public embeddable Runtime over this configured Agent Engine.
    pub fn into_embedded_runtime(
        self,
        caller_channel: impl Into<String>,
        max_concurrent_runs: usize,
    ) -> Result<crate::runtime::Runtime, crate::runtime::RuntimeBuildError> {
        self.into_embedded_runtime_with(caller_channel, max_concurrent_runs, None)
    }

    /// [`Self::into_embedded_runtime`] with a time limit per run.
    pub fn into_embedded_runtime_with(
        self,
        caller_channel: impl Into<String>,
        max_concurrent_runs: usize,
        run_timeout: Option<std::time::Duration>,
    ) -> Result<crate::runtime::Runtime, crate::runtime::RuntimeBuildError> {
        crate::runtime::Runtime::builder()
            .executor(HeadlessRunExecutor::new(self, caller_channel).with_run_timeout(run_timeout))
            .max_concurrent_runs(max_concurrent_runs)
            .build()
    }

    pub async fn run(
        &self,
        request: HeadlessRunRequest,
        event_tx: Option<mpsc::UnboundedSender<RuntimeEventEnvelope>>,
    ) -> anyhow::Result<HeadlessRunResult> {
        self.run_with_profile(request, AgentProfile::default(), event_tx)
            .await
    }

    pub async fn run_with_profile(
        &self,
        request: HeadlessRunRequest,
        profile: AgentProfile,
        event_tx: Option<mpsc::UnboundedSender<RuntimeEventEnvelope>>,
    ) -> anyhow::Result<HeadlessRunResult> {
        let session_name = request
            .session
            .clone()
            .unwrap_or_else(|| "default".to_string());
        let chat_id = self.resolve_session_chat_id(&session_name).await?;
        let caller_channel = request.caller_channel;

        let stored = StoredMessage {
            id: uuid::Uuid::new_v4().to_string(),
            chat_id,
            sender_name: request.sender_name,
            content: request.prompt,
            is_from_bot: false,
            timestamp: chrono::Utc::now().to_rfc3339(),
        };
        let _ = call_blocking(self.state.db.clone(), move |db| db.store_message(&stored)).await;

        let run_id = request
            .run_id
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let (raw_event_tx, bridge) = match event_tx {
            Some(envelope_tx) => {
                let (raw_tx, raw_rx) = mpsc::unbounded_channel();
                let bridge = spawn_event_envelope_bridge(run_id.clone(), raw_rx, envelope_tx);
                (Some(raw_tx), Some(bridge))
            }
            None => (None, None),
        };
        // With budgets set, open the turn scope so that a refusal or a
        // mid-turn stop ends the run as `BudgetExceeded` instead of a reply.
        // The actor is what the loop would derive without a scope.
        let budget_scope = if self.state.config.budgets.any() {
            let usage_watermark =
                call_blocking(self.state.db.clone(), |db| db.llm_usage_watermark())
                    .await
                    .unwrap_or(0);
            Some(crate::engine::turn_scope::enter(
                &caller_channel,
                chat_id,
                crate::engine::turn_scope::TurnScope {
                    actor: crate::engine::turn_scope::actor_for(
                        &self.state.config,
                        &caller_channel,
                        chat_id,
                    ),
                    usage_watermark,
                    ..Default::default()
                },
            ))
        } else {
            None
        };
        let response = run_agent_turn(
            &self.state,
            AgentTurn::new(AgentRequestContext {
                caller_channel: &caller_channel,
                chat_id,
                chat_type: "private",
            })
            .events(raw_event_tx.as_ref())
            .profile(profile)
            .image(request.image.clone()),
        )
        .await;
        drop(raw_event_tx);
        if let Some(bridge) = bridge {
            bridge.await?;
        }
        let response = response?;
        if let Some(stop) = budget_scope.and_then(|guard| guard.budget_stop()) {
            return Err(BudgetExceeded(stop).into());
        }

        let bot_msg = StoredMessage {
            id: uuid::Uuid::new_v4().to_string(),
            chat_id,
            sender_name: "microclaw".to_string(),
            content: response.clone(),
            is_from_bot: true,
            timestamp: chrono::Utc::now().to_rfc3339(),
        };
        let _ = call_blocking(self.state.db.clone(), move |db| db.store_message(&bot_msg)).await;

        Ok(HeadlessRunResult {
            run_id,
            chat_id,
            response,
        })
    }

    async fn cancel_session_for_channel(
        &self,
        channel: &str,
        session: &str,
    ) -> anyhow::Result<usize> {
        let chat_id = self.resolve_session_chat_id(session).await?;
        Ok(crate::engine::run_control::abort_runs(channel, chat_id).await)
    }

    async fn steer_session_for_channel(
        &self,
        channel: &str,
        session: &str,
        content: &str,
    ) -> anyhow::Result<bool> {
        let content = content.trim();
        if content.is_empty() {
            anyhow::bail!("steering update must not be empty");
        }
        let chat_id = self.resolve_session_chat_id(session).await?;
        let message_id = uuid::Uuid::new_v4().to_string();
        let timestamp = chrono::Utc::now().to_rfc3339();
        let pending = PendingMessage {
            sender_name: channel.to_string(),
            content: content.to_string(),
            message_id: message_id.clone(),
            timestamp: timestamp.clone(),
        };
        if !self
            .state
            .chat_turn_queue
            .enqueue_if_busy(channel, chat_id, pending)
            .await
        {
            return Ok(false);
        }

        let stored = StoredMessage {
            id: message_id,
            chat_id,
            sender_name: channel.to_string(),
            content: content.to_string(),
            is_from_bot: false,
            timestamp,
        };
        call_blocking(self.state.db.clone(), move |db| db.store_message(&stored)).await?;
        Ok(true)
    }

    async fn resolve_session_chat_id(&self, session: &str) -> anyhow::Result<i64> {
        let external_chat_id = format!("headless:{session}");
        let title = format!("headless-{session}");
        Ok(call_blocking(self.state.db.clone(), move |db| {
            db.resolve_or_create_chat_id(
                HEADLESS_CHANNEL,
                &external_chat_id,
                Some(&title),
                "headless",
            )
        })
        .await?)
    }
}

fn spawn_event_envelope_bridge(
    run_id: String,
    mut raw_rx: mpsc::UnboundedReceiver<AgentEvent>,
    envelope_tx: mpsc::UnboundedSender<RuntimeEventEnvelope>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut sequence = 0_u64;
        while let Some(event) = raw_rx.recv().await {
            sequence = sequence.saturating_add(1);
            if envelope_tx
                .send(RuntimeEventEnvelope::new(&run_id, sequence, event))
                .is_err()
            {
                break;
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run_once(
    config: Config,
    db: Database,
    memory: MemoryManager,
    skills: SkillManager,
    mcp_manager: crate::engine::mcp::McpManager,
    prompt: String,
    session: Option<String>,
    json: bool,
) -> anyhow::Result<i32> {
    let runtime = HeadlessRuntime::new(config, db, memory, skills, mcp_manager)
        .into_embedded_runtime(HEADLESS_CHANNEL, 1)?;
    let mut request = RunRequest::new(prompt);
    request.session_id = session.map(SessionId::new);
    let result = runtime
        .agent(AgentProfile {
            name: "MicroClaw CLI".into(),
            ..AgentProfile::default()
        })
        .run(request)
        .result()
        .await;

    match result {
        Ok(result) => {
            let chat_id = result
                .metadata
                .get("chat_id")
                .and_then(serde_json::Value::as_i64);
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "response": result.final_text,
                        "chat_id": chat_id,
                        "run_id": result.run_id.to_string(),
                    })
                );
            } else {
                println!("{}", result.final_text);
            }
            Ok(0)
        }
        Err(e) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "error": e.to_string()})
                );
            } else {
                eprintln!("Error: {e}");
            }
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::config::WorkingDirIsolation;
    use crate::engine::llm::LlmProvider;
    use crate::protocol::error::MicroClawError;
    use crate::protocol::llm_types::{
        Message, MessagesResponse, ResponseContentBlock, ToolDefinition,
    };
    use crate::protocol::runtime_event::RuntimeEvent;

    /// Caller channel of an embedding host in these tests.
    const TEST_CHANNEL: &str = "embedded";

    fn embedded_request(
        prompt: String,
        session: Option<String>,
        run_id: String,
    ) -> HeadlessRunRequest {
        HeadlessRunRequest {
            prompt,
            session,
            sender_name: TEST_CHANNEL.into(),
            run_id: Some(run_id),
            caller_channel: TEST_CHANNEL.into(),
            image: None,
        }
    }

    static RUNTIME_TEST_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

    struct FakeLlm;

    struct SlowLlm;

    struct CapturingLlm {
        system_prompt: Arc<std::sync::Mutex<String>>,
    }

    struct ToolCapturingLlm {
        tools: Arc<std::sync::Mutex<Vec<String>>>,
    }

    struct SteeringLlm {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        first_call_started: Arc<tokio::sync::Notify>,
        saw_update: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for FakeLlm {
        async fn send_message(
            &self,
            _system: &str,
            _messages: Vec<Message>,
            _tools: Option<Vec<ToolDefinition>>,
        ) -> Result<MessagesResponse, MicroClawError> {
            Ok(MessagesResponse {
                content: vec![ResponseContentBlock::Text {
                    text: "real agent loop response".into(),
                }],
                stop_reason: Some("end_turn".into()),
                usage: None,
            })
        }
    }

    #[async_trait::async_trait]
    impl LlmProvider for SlowLlm {
        async fn send_message(
            &self,
            _system: &str,
            _messages: Vec<Message>,
            _tools: Option<Vec<ToolDefinition>>,
        ) -> Result<MessagesResponse, MicroClawError> {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            unreachable!("the cancellation test must stop the pending model call")
        }
    }

    #[async_trait::async_trait]
    impl LlmProvider for CapturingLlm {
        async fn send_message(
            &self,
            system: &str,
            _messages: Vec<Message>,
            _tools: Option<Vec<ToolDefinition>>,
        ) -> Result<MessagesResponse, MicroClawError> {
            *self.system_prompt.lock().unwrap() = system.to_string();
            Ok(MessagesResponse {
                content: vec![ResponseContentBlock::Text {
                    text: "profile applied".into(),
                }],
                stop_reason: Some("end_turn".into()),
                usage: None,
            })
        }
    }

    #[async_trait::async_trait]
    impl LlmProvider for ToolCapturingLlm {
        async fn send_message(
            &self,
            _system: &str,
            _messages: Vec<Message>,
            tools: Option<Vec<ToolDefinition>>,
        ) -> Result<MessagesResponse, MicroClawError> {
            *self.tools.lock().unwrap() = tools
                .unwrap_or_default()
                .into_iter()
                .map(|tool| tool.name)
                .collect();
            Ok(MessagesResponse {
                content: vec![ResponseContentBlock::Text {
                    text: "policy applied".into(),
                }],
                stop_reason: Some("end_turn".into()),
                usage: None,
            })
        }
    }

    #[async_trait::async_trait]
    impl LlmProvider for SteeringLlm {
        async fn send_message(
            &self,
            _system: &str,
            messages: Vec<Message>,
            _tools: Option<Vec<ToolDefinition>>,
        ) -> Result<MessagesResponse, MicroClawError> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                self.first_call_started.notify_one();
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                return Ok(MessagesResponse {
                    content: vec![ResponseContentBlock::ToolUse {
                        id: "todo-read-1".into(),
                        name: "todo_read".into(),
                        input: serde_json::json!({}),
                        thought_signature: None,
                    }],
                    stop_reason: Some("tool_use".into()),
                    usage: None,
                });
            }
            let rendered = format!("{messages:?}");
            self.saw_update.store(
                rendered.contains("Focus on the parser first"),
                std::sync::atomic::Ordering::SeqCst,
            );
            Ok(MessagesResponse {
                content: vec![ResponseContentBlock::Text {
                    text: "steering applied".into(),
                }],
                stop_reason: Some("end_turn".into()),
                usage: None,
            })
        }
    }

    fn runtime_with_fake_llm(base: &Path) -> HeadlessRuntime {
        runtime_with_llm(base, Box::new(FakeLlm))
    }

    fn runtime_with_llm(base: &Path, llm: Box<dyn LlmProvider>) -> HeadlessRuntime {
        let runtime_dir = base.join("runtime");
        std::fs::create_dir_all(&runtime_dir).unwrap();
        let mut config = Config::test_defaults();
        config.data_dir = runtime_dir.display().to_string();
        config.working_dir = base.display().to_string();
        config.working_dir_isolation = WorkingDirIsolation::Shared;
        // The host declares its channel as one that asks before high-risk tools.
        config.approval_channels.push(TEST_CHANNEL.into());
        let runtime_dir = runtime_dir.display().to_string();
        let db = Arc::new(Database::new(&runtime_dir).unwrap());
        let memory_backend = Arc::new(MemoryBackend::local_only(db.clone()));
        let channel_registry = Arc::new(ChannelRegistry::new());
        HeadlessRuntime {
            state: Arc::new(AppState {
                config: config.clone(),
                channel_registry: channel_registry.clone(),
                db: db.clone(),
                memory: Arc::new(MemoryManager::new(&runtime_dir)),
                skills: Arc::new(SkillManager::from_skills_dir(&config.skills_data_dir())),
                hooks: Arc::new(HookManager::from_config(&config)),
                llm: Arc::from(llm),
                llm_provider_overrides: Arc::new(RwLock::new(HashMap::new())),
                llm_model_overrides: Arc::new(RwLock::new(HashMap::new())),
                embedding: None,
                memory_backend: memory_backend.clone(),
                tools: Arc::new(ToolRegistry::new(
                    &config,
                    channel_registry,
                    db,
                    memory_backend,
                )),
                chat_turn_queue: Arc::new(crate::engine::chat_turn_queue::ChatTurnQueue::new(20)),
                skill_review_queue: crate::engine::skill_review::build_skill_review_channel().0,
                metric_exporter: None,
                trace_exporter: None,
                log_exporter: None,
            }),
        }
    }

    #[tokio::test]
    async fn event_bridge_adds_stable_run_id_and_monotonic_sequence() {
        let (raw_tx, raw_rx) = mpsc::unbounded_channel();
        let (envelope_tx, mut envelope_rx) = mpsc::unbounded_channel();
        let bridge = spawn_event_envelope_bridge("work-run-1".into(), raw_rx, envelope_tx);

        raw_tx
            .send(RuntimeEvent::Iteration { iteration: 1 })
            .unwrap();
        raw_tx
            .send(RuntimeEvent::FinalResponse {
                text: "done".into(),
            })
            .unwrap();
        drop(raw_tx);
        bridge.await.unwrap();

        let first = envelope_rx.recv().await.unwrap();
        let second = envelope_rx.recv().await.unwrap();
        assert_eq!(first.run_id, "work-run-1");
        assert_eq!(first.sequence, 1);
        assert_eq!(second.run_id, "work-run-1");
        assert_eq!(second.sequence, 2);
        assert!(envelope_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn reusable_runtime_executes_real_agent_loop_and_emits_envelopes() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let runtime = runtime_with_fake_llm(directory.path());
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();

        let result = runtime
            .run(
                embedded_request(
                    "answer through the shared loop".into(),
                    Some("work-test".into()),
                    "work-run-test".into(),
                ),
                Some(event_tx),
            )
            .await
            .unwrap();
        let mut events = Vec::new();
        while let Some(event) = event_rx.recv().await {
            events.push(event);
        }

        assert_eq!(result.run_id, "work-run-test");
        assert_eq!(result.response, "real agent loop response");
        assert!(!events.is_empty());
        assert!(events.iter().enumerate().all(|(index, envelope)| {
            envelope.run_id == "work-run-test" && envelope.sequence == index as u64 + 1
        }));
        assert!(events.iter().any(|envelope| matches!(
            envelope.event,
            RuntimeEvent::FinalResponse { ref text } if text == "real agent loop response"
        )));
    }

    #[tokio::test]
    async fn durable_subagents_are_observable_and_cancellable_through_headless_runtime() {
        use crate::engine::storage::db::subagents::CreateSubagentRunParams;

        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let runtime = runtime_with_fake_llm(directory.path());
        let chat_id = runtime
            .resolve_session_chat_id("sdk-session")
            .await
            .unwrap();
        runtime
            .state
            .db
            .create_subagent_run(CreateSubagentRunParams {
                run_id: "delegated-1",
                parent_run_id: Some("main-1"),
                depth: 1,
                token_budget: 10_000,
                chat_id,
                caller_channel: HEADLESS_CHANNEL,
                task: "inspect the parser",
                context: "",
                provider: "test",
                model: "test",
                label: Some("parser review"),
            })
            .unwrap();

        let tasks = runtime.subagent_runs("sdk-session", 20).unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].parent_run_id.as_deref(), Some("main-1"));
        assert_eq!(tasks[0].depth, 1);
        assert_eq!(tasks[0].label.as_deref(), Some("parser review"));
        assert!(runtime
            .cancel_subagent("sdk-session", "delegated-1")
            .unwrap());
        assert!(runtime.subagent_runs("sdk-session", 20).unwrap()[0].cancel_requested);
    }

    #[tokio::test]
    async fn embedded_agent_profile_applies_prompt_and_selected_skills() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let headless = runtime_with_llm(
            directory.path(),
            Box::new(CapturingLlm {
                system_prompt: captured.clone(),
            }),
        );
        let skill_dir = headless.state.skills.skills_dir().join("rust-review");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: rust-review\ndescription: Review Rust\n---\nCHECK_AGENT_SKILL_BODY\n",
        )
        .unwrap();
        let runtime = headless.into_embedded_runtime(TEST_CHANNEL, 1).unwrap();
        let profile = AgentProfile {
            name: "reviewer".into(),
            system_prompt: Some("CHECK_AGENT_PROFILE_PROMPT".into()),
            skills: vec!["rust-review".into()],
            ..AgentProfile::default()
        };

        let result = runtime
            .agent(profile)
            .run(RunRequest::new("review this crate"))
            .result()
            .await
            .unwrap();

        assert_eq!(result.final_text, "profile applied");
        let system = captured.lock().unwrap();
        assert!(system.contains("CHECK_AGENT_PROFILE_PROMPT"), "{system}");
        assert!(system.contains("CHECK_AGENT_SKILL_BODY"), "{system}");
    }

    #[tokio::test]
    async fn embedded_read_only_profile_hides_mutating_tools() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let runtime = runtime_with_llm(
            directory.path(),
            Box::new(ToolCapturingLlm {
                tools: captured.clone(),
            }),
        )
        .into_embedded_runtime(TEST_CHANNEL, 1)
        .unwrap();
        let profile = AgentProfile {
            name: "reviewer".into(),
            tool_policy: crate::protocol::run_protocol::ToolPolicy::ReadOnly,
            ..AgentProfile::default()
        };

        runtime
            .agent(profile)
            .run(RunRequest::new("inspect this project"))
            .result()
            .await
            .unwrap();

        let tools = captured.lock().unwrap();
        assert!(tools.iter().any(|name| name == "read_file"), "{tools:?}");
        assert!(!tools.iter().any(|name| name == "write_file"), "{tools:?}");
        assert!(!tools.iter().any(|name| name == "bash"), "{tools:?}");
    }

    #[tokio::test]
    async fn cancelling_a_headless_session_stops_the_real_agent_loop() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let runtime = Arc::new(runtime_with_llm(directory.path(), Box::new(SlowLlm)));
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let running_runtime = runtime.clone();
        let run = tokio::spawn(async move {
            running_runtime
                .run(
                    embedded_request(
                        "wait for cancellation".into(),
                        Some("cancel-test".into()),
                        "cancel-run-test".into(),
                    ),
                    Some(event_tx),
                )
                .await
        });

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if runtime
                    .cancel_session_for_channel(TEST_CHANNEL, "cancel-test")
                    .await
                    .unwrap()
                    > 0
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("run should register for cancellation");

        let result = tokio::time::timeout(std::time::Duration::from_secs(5), run)
            .await
            .expect("cancelled run should finish promptly")
            .unwrap()
            .unwrap();
        assert_eq!(result.response, crate::engine::run_control::STOPPED_TEXT);

        let mut cancelled = false;
        while let Some(envelope) = event_rx.recv().await {
            cancelled |= matches!(envelope.event, RuntimeEvent::Cancelled { .. });
        }
        assert!(cancelled);
    }

    #[tokio::test]
    async fn steering_uses_the_active_agent_turn_queue() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let runtime = runtime_with_fake_llm(directory.path());
        let chat_id = runtime.resolve_session_chat_id("steer-test").await.unwrap();
        let turn = runtime
            .state
            .chat_turn_queue
            .acquire(HEADLESS_CHANNEL, chat_id)
            .await
            .unwrap();

        assert!(runtime
            .steer_session_for_channel(HEADLESS_CHANNEL, "steer-test", "Focus on the parser first")
            .await
            .unwrap());
        let pending = runtime
            .state
            .chat_turn_queue
            .drain_pending(HEADLESS_CHANNEL, chat_id)
            .await;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].sender_name, HEADLESS_CHANNEL);
        assert_eq!(pending[0].content, "Focus on the parser first");
        drop(turn);

        assert!(!runtime
            .steer_session_for_channel(HEADLESS_CHANNEL, "steer-test", "This run is already idle")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn steering_reaches_the_real_agent_loop_after_a_tool_breakpoint() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first_call_started = Arc::new(tokio::sync::Notify::new());
        let saw_update = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let runtime = Arc::new(runtime_with_llm(
            directory.path(),
            Box::new(SteeringLlm {
                calls: calls.clone(),
                first_call_started: first_call_started.clone(),
                saw_update: saw_update.clone(),
            }),
        ));
        let running_runtime = runtime.clone();
        let run = tokio::spawn(async move {
            running_runtime
                .run(
                    embedded_request(
                        "Start with the whole task".into(),
                        Some("live-steer".into()),
                        "live-steer-run".into(),
                    ),
                    None,
                )
                .await
        });

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            first_call_started.notified(),
        )
        .await
        .expect("first model call should start");
        assert!(runtime
            .steer_session_for_channel(TEST_CHANNEL, "live-steer", "Focus on the parser first")
            .await
            .unwrap());
        let result = run.await.unwrap().unwrap();

        assert_eq!(result.response, "steering applied");
        assert!(calls.load(std::sync::atomic::Ordering::SeqCst) >= 2);
        assert!(saw_update.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// Calls `bash` once, then reports what the tool result said.
    struct ApprovalLlm {
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for ApprovalLlm {
        async fn send_message(
            &self,
            _system: &str,
            messages: Vec<Message>,
            _tools: Option<Vec<ToolDefinition>>,
        ) -> Result<MessagesResponse, MicroClawError> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                return Ok(MessagesResponse {
                    content: vec![ResponseContentBlock::ToolUse {
                        id: "bash-1".into(),
                        name: "bash".into(),
                        input: serde_json::json!({"command": "echo in-run-ok"}),
                        thought_signature: None,
                    }],
                    stop_reason: Some("tool_use".into()),
                    usage: None,
                });
            }
            let rendered = format!("{messages:?}");
            let text = if rendered.contains("[approval_granted]") {
                "saw grant"
            } else if rendered.contains("[approval_denied]") {
                "saw text denial"
            } else if rendered.contains("denied this bash call") {
                "saw denial"
            } else if rendered.contains("in-run-ok") {
                "saw output"
            } else {
                "saw nothing"
            };
            Ok(MessagesResponse {
                content: vec![ResponseContentBlock::Text { text: text.into() }],
                stop_reason: Some("end_turn".into()),
                usage: None,
            })
        }
    }

    async fn run_with_in_run_answer(session: &str, answer: Option<&str>) -> (String, usize) {
        let directory = tempfile::tempdir().unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let engine = runtime_with_llm(
            directory.path(),
            Box::new(ApprovalLlm {
                calls: calls.clone(),
            }),
        );
        let runtime = engine.into_embedded_runtime(TEST_CHANNEL, 1).unwrap();
        let mut request = RunRequest::new("run the command");
        request.session_id = Some(SessionId::new(session));
        if answer.is_some() {
            request.metadata.insert(
                INTERACTIVE_APPROVALS_KEY.into(),
                serde_json::Value::Bool(true),
            );
        }
        let mut run = runtime.agent(AgentProfile::default()).run(request);
        let controller = run.controller();
        let mut approvals = 0;
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while let Some(envelope) = run.next_event().await {
                if let RuntimeEvent::ApprovalRequired { approval_id, .. } = envelope.event {
                    approvals += 1;
                    // Only the in-run request has a waiter; a deferral is
                    // followed by the text-path card.
                    if let Some(answer) = answer.filter(|_| approvals == 1) {
                        controller
                            .resolve_approval_confirmed(approval_id, answer)
                            .await
                            .unwrap();
                    }
                }
            }
        })
        .await
        .expect("run should finish");
        let result = run.result().await.unwrap();
        (result.final_text, approvals)
    }

    #[tokio::test]
    async fn in_run_approval_continues_the_same_run() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let (text, approvals) = run_with_in_run_answer("in-run-approve", Some("1")).await;
        assert_eq!(approvals, 1);
        assert_eq!(text, "saw output");
    }

    #[tokio::test]
    async fn in_run_denial_reaches_the_model_without_running_the_tool() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let (text, approvals) = run_with_in_run_answer("in-run-deny", Some("deny")).await;
        assert_eq!(approvals, 1);
        assert_eq!(text, "saw denial");
    }

    #[tokio::test]
    async fn a_deferred_approval_ends_the_run_with_the_text_prompt() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let (text, approvals) = run_with_in_run_answer("in-run-defer", Some("defer")).await;
        // The in-run request, then the text-path card that ends the run.
        assert_eq!(approvals, 2);
        assert!(text.contains("bash"), "{text}");
    }

    #[tokio::test]
    async fn without_the_opt_in_an_approval_still_ends_the_run() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let (text, approvals) = run_with_in_run_answer("text-approval", None).await;
        assert_eq!(approvals, 1);
        assert!(text.contains("bash"), "{text}");
        assert!(!crate::engine::approval_broker::is_registered(
            TEST_CHANNEL,
            1
        ));
    }

    /// A run without in-run approvals pauses; the next prompt in the same
    /// session answers the card.
    async fn answer_text_approval(session: &str, reply: &str) -> String {
        let directory = tempfile::tempdir().unwrap();
        let engine = runtime_with_llm(
            directory.path(),
            Box::new(ApprovalLlm {
                calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }),
        );
        let runtime = engine.into_embedded_runtime(TEST_CHANNEL, 1).unwrap();
        for prompt in ["run the command", reply] {
            let mut request = RunRequest::new(prompt);
            request.session_id = Some(SessionId::new(session));
            let mut run = runtime.agent(AgentProfile::default()).run(request);
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                while run.next_event().await.is_some() {}
            })
            .await
            .expect("run should finish");
            let result = run.result().await.unwrap();
            if prompt == reply {
                return result.final_text;
            }
        }
        unreachable!()
    }

    #[tokio::test]
    async fn a_text_approval_reply_is_spelled_out_for_the_model() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        assert_eq!(answer_text_approval("text-approve", "1").await, "saw grant");
    }

    #[tokio::test]
    async fn a_text_denial_reply_is_spelled_out_for_the_model() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        assert_eq!(
            answer_text_approval("text-deny", "3").await,
            "saw text denial"
        );
    }

    #[tokio::test]
    async fn rewinding_a_session_cuts_the_conversation_back_to_a_mark() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let runtime = runtime_with_fake_llm(directory.path());
        let empty = runtime.session_mark("s").await.unwrap();
        assert_eq!(empty.messages, 0);
        runtime
            .run(
                embedded_request("first".into(), Some("s".into()), "r1".into()),
                None,
            )
            .await
            .unwrap();
        let after_first = runtime.session_mark("s").await.unwrap();
        assert!(after_first.messages >= 2);
        runtime
            .run(
                embedded_request("second".into(), Some("s".into()), "r2".into()),
                None,
            )
            .await
            .unwrap();
        let removed = runtime
            .rewind_session_to(TEST_CHANNEL, "s", &after_first)
            .await
            .unwrap();
        assert!(removed >= 2, "removed {removed}");
        assert_eq!(runtime.session_mark("s").await.unwrap(), after_first);
        // Rewinding to the same point again changes nothing.
        assert_eq!(
            runtime
                .rewind_session_to(TEST_CHANNEL, "s", &after_first)
                .await
                .unwrap(),
            0
        );
        // A mark whose prefix no longer matches (as after a compaction) is refused.
        let stale = SessionMark {
            messages: after_first.messages,
            fingerprint: after_first.fingerprint ^ 1,
        };
        assert!(runtime
            .rewind_session_to(TEST_CHANNEL, "s", &stale)
            .await
            .is_err());
        // Back to the very start.
        runtime
            .rewind_session_to(TEST_CHANNEL, "s", &empty)
            .await
            .unwrap();
        assert_eq!(runtime.session_mark("s").await.unwrap().messages, 0);
    }

    #[tokio::test]
    async fn sessions_fork_switch_models_and_compact() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let runtime = runtime_with_fake_llm(directory.path());
        runtime
            .run(
                embedded_request("first".into(), Some("orig".into()), "r1".into()),
                None,
            )
            .await
            .unwrap();
        runtime.fork_session("orig", "copy").await.unwrap();
        let copied = runtime.session_messages("copy", 10).unwrap();
        assert_eq!(copied.len(), 2);
        assert_eq!(copied[0].content, "first");
        assert!(runtime.fork_session("orig", "copy").await.is_err());
        assert!(runtime.fork_session("missing", "x").await.is_err());

        let default_model = runtime.session_model(TEST_CHANNEL, "copy").await.unwrap();
        assert_eq!(
            runtime
                .set_session_model(TEST_CHANNEL, "copy", Some("other-model"))
                .await
                .unwrap(),
            "other-model"
        );
        assert_eq!(
            runtime.session_model(TEST_CHANNEL, "orig").await.unwrap(),
            default_model
        );
        assert_eq!(
            runtime
                .set_session_model(TEST_CHANNEL, "copy", None)
                .await
                .unwrap(),
            default_model
        );

        let short = runtime
            .compact_session(TEST_CHANNEL, "orig", 8, None)
            .await
            .unwrap();
        assert_eq!(short.messages_before, short.messages_after);
        assert!(runtime
            .compact_session(TEST_CHANNEL, "never-ran", 8, None)
            .await
            .is_err());
    }

    /// Answers agent turns with a fixed reply and summarization requests
    /// with a structured summary (or an error when `fail_summaries`).
    struct SummarizingLlm {
        summary_requests: Arc<std::sync::Mutex<Vec<String>>>,
        fail_summaries: bool,
    }

    #[async_trait::async_trait]
    impl LlmProvider for SummarizingLlm {
        async fn send_message(
            &self,
            system: &str,
            messages: Vec<Message>,
            _tools: Option<Vec<ToolDefinition>>,
        ) -> Result<MessagesResponse, MicroClawError> {
            let text = if system == crate::engine::context_window::SUMMARY_SYSTEM_PROMPT {
                let request = messages
                    .iter()
                    .map(crate::engine::agent_engine::message_to_text)
                    .collect::<Vec<_>>()
                    .join("\n");
                self.summary_requests.lock().unwrap().push(request);
                if self.fail_summaries {
                    return Err(MicroClawError::LlmApi("summarizer down".into()));
                }
                "## Goal and constraints\nSUMMARY-OK".to_string()
            } else {
                "done".to_string()
            };
            Ok(MessagesResponse {
                content: vec![ResponseContentBlock::Text { text }],
                stop_reason: Some("end_turn".into()),
                usage: None,
            })
        }
    }

    async fn run_turns(runtime: &HeadlessRuntime, session: &str, prompts: &[String]) {
        for (index, prompt) in prompts.iter().enumerate() {
            runtime
                .run(
                    embedded_request(
                        prompt.clone(),
                        Some(session.into()),
                        format!("{session}-{index}"),
                    ),
                    None,
                )
                .await
                .unwrap();
        }
    }

    fn stored_session(runtime: &HeadlessRuntime, session: &str) -> Vec<Message> {
        let chat_id = runtime
            .state
            .db
            .find_chat_id(HEADLESS_CHANNEL, &format!("headless:{session}"))
            .ok()
            .flatten()
            .expect("session chat");
        let (json, _) = runtime.state.db.load_session(chat_id).unwrap().unwrap();
        serde_json::from_str(&json).unwrap()
    }

    #[test]
    fn anthropic_cache_lifetimes() {
        assert_eq!(anthropic_cache_ttl("5m").as_secs(), 300);
        assert_eq!(anthropic_cache_ttl("1h").as_secs(), 3600);
        assert_eq!(anthropic_cache_ttl("weird").as_secs(), 300);
    }

    #[tokio::test]
    async fn manual_compaction_summarizes_with_focus_and_keeps_user_words() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let runtime = runtime_with_llm(
            directory.path(),
            Box::new(SummarizingLlm {
                summary_requests: requests.clone(),
                fail_summaries: false,
            }),
        );
        let mut prompts = vec!["Rule: always use pnpm, never npm.".to_string()];
        prompts.extend((0..5).map(|i| format!("step {i}")));
        run_turns(&runtime, "long", &prompts).await;

        let usage = runtime.context_usage(TEST_CHANNEL, "long").await.unwrap();
        assert_eq!(usage.conversation.messages, 12);
        assert!(usage.window > 0 && usage.auto_compact_threshold > 0);
        // Anthropic (the test default) reports the prompt cache lifetime.
        assert_eq!(
            usage.prompt_cache_ttl,
            Some(std::time::Duration::from_secs(300))
        );

        let compaction = runtime
            .compact_session(TEST_CHANNEL, "long", 2, Some("the package manager"))
            .await
            .unwrap();
        assert_eq!(compaction.method, "summarized");
        assert!(compaction.messages_after < compaction.messages_before);
        let request = requests.lock().unwrap().last().cloned().unwrap();
        assert!(request.contains("the package manager"), "{request}");
        assert!(request.contains("## Goal and constraints"));

        let stored = stored_session(&runtime, "long");
        let first = crate::engine::agent_engine::message_to_text(&stored[0]);
        assert!(first.starts_with(crate::engine::context_window::SUMMARY_MARKER));
        assert!(first.contains("SUMMARY-OK"));
        assert!(first.contains("always use pnpm, never npm."), "{first}");

        // A second compaction builds on the first summary.
        run_turns(
            &runtime,
            "long",
            &["step 9".to_string(), "step 10".to_string()],
        )
        .await;
        runtime
            .compact_session(TEST_CHANNEL, "long", 2, None)
            .await
            .unwrap();
        let request = requests.lock().unwrap().last().cloned().unwrap();
        assert!(request.contains("The summary so far"), "{request}");
        assert!(request.contains("SUMMARY-OK"));
    }

    #[tokio::test]
    async fn handoff_seeds_a_new_session_from_a_focused_summary() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let runtime = runtime_with_llm(
            directory.path(),
            Box::new(SummarizingLlm {
                summary_requests: requests.clone(),
                fail_summaries: false,
            }),
        );
        run_turns(
            &runtime,
            "src",
            &["Use tabs in the Makefile.".to_string(), "step".to_string()],
        )
        .await;
        runtime
            .handoff_session(TEST_CHANNEL, "src", "next", "add a release target")
            .await
            .unwrap();
        let request = requests.lock().unwrap().last().cloned().unwrap();
        assert!(request.contains("add a release target"));
        let seeded = stored_session(&runtime, "next");
        assert_eq!(seeded.len(), 2);
        let text = crate::engine::agent_engine::message_to_text(&seeded[0]);
        assert!(
            text.contains("## Next task\nadd a release target"),
            "{text}"
        );
        assert!(text.contains("Use tabs in the Makefile."));
        // The source session is unchanged and the target cannot be reused.
        assert_eq!(stored_session(&runtime, "src").len(), 4);
        assert!(runtime
            .handoff_session(TEST_CHANNEL, "src", "next", "again")
            .await
            .is_err());
    }

    /// Saves a checkpoint, takes a useless step, rewinds with a note, then
    /// answers; records the messages it was shown on its last call.
    struct RewindingLlm {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        last_seen: Arc<std::sync::Mutex<Vec<Message>>>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for RewindingLlm {
        async fn send_message(
            &self,
            _system: &str,
            messages: Vec<Message>,
            _tools: Option<Vec<ToolDefinition>>,
        ) -> Result<MessagesResponse, MicroClawError> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *self.last_seen.lock().unwrap() = messages;
            let tool = |id: &str, name: &str, input: serde_json::Value| MessagesResponse {
                content: vec![ResponseContentBlock::ToolUse {
                    id: id.into(),
                    name: name.into(),
                    input,
                    thought_signature: None,
                }],
                stop_reason: Some("tool_use".into()),
                usage: None,
            };
            Ok(match call {
                0 => tool("n1", "context_note", serde_json::json!({"note": "start"})),
                1 => tool("g1", "glob", serde_json::json!({"pattern": "**/*.nothing"})),
                2 => tool(
                    "r1",
                    "rewind_context",
                    serde_json::json!({"checkpoint": "cp-1", "note": "glob found nothing"}),
                ),
                _ => MessagesResponse {
                    content: vec![ResponseContentBlock::Text {
                        text: "done".into(),
                    }],
                    stop_reason: Some("end_turn".into()),
                    usage: None,
                },
            })
        }
    }

    #[tokio::test]
    async fn rewind_context_drops_steps_after_the_checkpoint() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let last_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut runtime = runtime_with_llm(
            directory.path(),
            Box::new(RewindingLlm {
                calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                last_seen: last_seen.clone(),
            }),
        );
        Arc::get_mut(&mut runtime.state)
            .unwrap()
            .config
            .context_tools = true;
        let result = runtime
            .run(
                embedded_request("find it".into(), Some("rw".into()), "rw-1".into()),
                None,
            )
            .await
            .unwrap();
        assert!(result.response.contains("done"), "{}", result.response);
        let seen = last_seen.lock().unwrap().clone();
        let text: Vec<String> = seen
            .iter()
            .map(crate::engine::agent_engine::message_to_text)
            .collect();
        let joined = text.join("\n");
        assert!(
            !joined.contains("[tool_use: glob("),
            "the glob step should be gone: {joined}"
        );
        assert!(
            joined.contains("Note from your later self: glob found nothing"),
            "{joined}"
        );
        assert!(joined.contains("Checkpoint cp-1 saved"));
    }

    #[tokio::test]
    async fn an_attached_image_reaches_the_model() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let last_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let runtime = runtime_with_llm(
            directory.path(),
            Box::new(RewindingLlm {
                // Starting past the scripted tool calls: answer directly.
                calls: Arc::new(std::sync::atomic::AtomicUsize::new(3)),
                last_seen: last_seen.clone(),
            }),
        );
        let mut request =
            embedded_request("what is this?".into(), Some("img".into()), "img-1".into());
        request.image = Some(("iVBORw==".into(), "image/png".into()));
        runtime.run(request, None).await.unwrap();
        let seen = last_seen.lock().unwrap().clone();
        let has_image = seen.iter().any(|m| match &m.content {
            crate::protocol::llm_types::MessageContent::Blocks(blocks) => blocks.iter().any(|b| {
                matches!(b, crate::protocol::llm_types::ContentBlock::Image { source } if source.media_type == "image/png")
            }),
            crate::protocol::llm_types::MessageContent::Text(_) => false,
        });
        assert!(has_image, "{seen:?}");
        assert_eq!(
            image_from_metadata(&std::collections::BTreeMap::from([(
                IMAGE_KEY.to_string(),
                serde_json::json!({"media_type": "image/png", "data": "x"})
            )])),
            Some(("x".to_string(), "image/png".to_string()))
        );
    }

    #[tokio::test]
    async fn failed_summaries_fall_back_to_a_digest_instead_of_dropping_history() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let runtime = runtime_with_llm(
            directory.path(),
            Box::new(SummarizingLlm {
                summary_requests: Arc::new(std::sync::Mutex::new(Vec::new())),
                fail_summaries: true,
            }),
        );
        let mut prompts = vec!["Never touch the public API.".to_string()];
        prompts.extend((0..4).map(|i| format!("step {i}")));
        run_turns(&runtime, "fb", &prompts).await;
        let compaction = runtime
            .compact_session(TEST_CHANNEL, "fb", 2, None)
            .await
            .unwrap();
        assert_eq!(compaction.method, "fallback");
        let first =
            crate::engine::agent_engine::message_to_text(&stored_session(&runtime, "fb")[0]);
        assert!(first.contains("Never touch the public API."), "{first}");
        assert!(first.contains("mechanical digest"), "{first}");
    }

    #[tokio::test]
    async fn sessions_compact_automatically_by_tokens() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let mut runtime = runtime_with_llm(
            directory.path(),
            Box::new(SummarizingLlm {
                summary_requests: Arc::new(std::sync::Mutex::new(Vec::new())),
                fail_summaries: false,
            }),
        );
        {
            let config = &mut Arc::get_mut(&mut runtime.state).unwrap().config;
            config.max_session_messages = 0;
            config.model_context_window = 6_000;
            config.max_tokens = 500;
            config.compact_keep_recent_tokens = 300;
        }
        // Each prompt is ~500 tokens; the window fills after a few turns.
        let prompts: Vec<String> = (0..8)
            .map(|i| format!("turn {i}: {}", "lorem ipsum dolor ".repeat(110)))
            .collect();
        run_turns(&runtime, "auto", &prompts).await;
        let stored = stored_session(&runtime, "auto");
        assert!(
            crate::engine::context_window::is_summary_message(&stored[0]),
            "expected an automatic summary, got {} messages",
            stored.len()
        );
        assert!(stored.len() < 16);
    }

    #[tokio::test]
    async fn session_checkpoints_restore_the_workspace() {
        let _guard = RUNTIME_TEST_LOCK.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let mut runtime = runtime_with_fake_llm(directory.path());
        Arc::get_mut(&mut runtime.state)
            .unwrap()
            .config
            .checkpoints_enabled = true;
        let workspace = directory.path().join("shared");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(workspace.join("a.txt"), "one").unwrap();

        let first = runtime
            .checkpoint_session(TEST_CHANNEL, "cp", "start")
            .await
            .unwrap()
            .unwrap();
        // Nothing changed: the same checkpoint comes back.
        let again = runtime
            .checkpoint_session(TEST_CHANNEL, "cp", "again")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again.commit, first.commit);

        std::fs::write(workspace.join("a.txt"), "two").unwrap();
        std::fs::write(workspace.join("b.txt"), "new").unwrap();
        let before = runtime
            .restore_session_checkpoint(TEST_CHANNEL, "cp", &first.commit)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(workspace.join("a.txt")).unwrap(),
            "one"
        );
        assert!(!workspace.join("b.txt").exists());
        // The state before the restore was kept and can be restored too.
        runtime
            .restore_session_checkpoint(TEST_CHANNEL, "cp", &before.commit)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(workspace.join("a.txt")).unwrap(),
            "two"
        );
        assert!(workspace.join("b.txt").exists());
        assert!(
            runtime
                .session_checkpoints(TEST_CHANNEL, "cp", 10)
                .await
                .unwrap()
                .len()
                >= 3
        );
    }
}
