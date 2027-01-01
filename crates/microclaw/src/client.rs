//! [`MicroClaw`], the entry point of the embedding API, and the agents created from it.

use std::sync::{Arc, RwLock};

use serde_json::Value;

use crate::error::Error;
use crate::protocol::run_protocol::{AgentId, AgentProfile, RunRequest, ToolPolicy};
use crate::runtime::{AgentHandle, RunHandle, Runtime};
use crate::types::SkillCatalog;
#[cfg(any(feature = "engine", test))]
use crate::types::SkillSummary;

#[cfg(feature = "engine")]
use crate::options::SandboxBackend;
#[cfg(feature = "engine")]
use crate::types::{
    BackgroundJob, Checkpoint, CompactionMethod, ContextUsage, DelegatedTask, ModelUsage,
    SessionCompaction, SessionMark, SessionMessage, SessionMessageRole, SessionUsage,
    SkillInstallResult, SkillRemovalResult,
};
#[cfg(feature = "engine")]
use std::path::{Path, PathBuf};

/// `RunRequest::metadata` key that turns on in-run approvals for one run.
///
/// Set it to `true` and a tool call that needs a person pauses the run: the engine emits
/// `RuntimeEvent::ApprovalRequired` and waits for
/// `RunController::resolve_approval_confirmed(approval_id, "1" | "2" | "3")` (approve once,
/// always allow the tool in this session, deny). Without it the run ends with a text prompt
/// and the next message of the session answers it.
pub const INTERACTIVE_APPROVALS: &str = "interactive_approvals";

/// `RunRequest::metadata` key for an image attached to the prompt:
/// `{"media_type": "image/png", "data": "<base64>"}`. See [`image_metadata`].
pub const IMAGE_METADATA: &str = "image";

/// The [`IMAGE_METADATA`] value for an image: `media_type` such as `image/png` and the
/// base64-encoded bytes.
///
/// ```
/// use microclaw::{image_metadata, RunRequest, IMAGE_METADATA};
///
/// let request = RunRequest::new("What is in this picture?")
///     .with_metadata(IMAGE_METADATA, image_metadata("image/png", "aGVsbG8="));
/// assert!(request.metadata.contains_key(IMAGE_METADATA));
/// ```
pub fn image_metadata(media_type: impl Into<String>, base64_data: impl Into<String>) -> Value {
    serde_json::json!({ "media_type": media_type.into(), "data": base64_data.into() })
}

/// A temporary data directory removed when the last [`MicroClaw`] clone is dropped.
#[cfg(feature = "engine")]
#[derive(Debug)]
pub(crate) struct TempStorage {
    path: PathBuf,
}

#[cfg(feature = "engine")]
impl TempStorage {
    pub(crate) fn create() -> std::io::Result<Self> {
        let path = std::env::temp_dir().join(format!("microclaw-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(feature = "engine")]
impl Drop for TempStorage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(feature = "engine")]
pub(crate) fn skill_catalog(skills: Vec<crate::engine::skills::SkillAvailability>) -> SkillCatalog {
    SkillCatalog::new(skills.into_iter().map(|skill| {
        let enabled = skill.reason.as_deref() != Some("Skill is disabled for this runtime.");
        let mut summary = SkillSummary::new(skill.meta.name, skill.meta.description);
        summary.source = skill.meta.source;
        summary.version = skill.meta.version;
        summary.enabled = enabled;
        summary.available = skill.available;
        summary.unavailable_reason = skill.reason;
        summary
    }))
}

/// A configured, embeddable MicroClaw runtime. Cheap to clone; build one and share it.
///
/// With the default `standard` feature it is built by [`MicroClaw::builder`] and owns an Agent
/// Engine: model provider, tools, sessions, Skills and storage. With only the `runtime`
/// feature it wraps a host-provided [`RunExecutor`](crate::RunExecutor) through
/// [`MicroClaw::from_runtime`].
#[derive(Clone)]
pub struct MicroClaw {
    pub(crate) runtime: Runtime,
    pub(crate) skills: Arc<RwLock<SkillCatalog>>,
    #[cfg(feature = "engine")]
    pub(crate) engine: Option<crate::engine::headless::HeadlessRuntime>,
    /// Caller channel of the engine runtime (policy and override scope).
    #[cfg(feature = "engine")]
    pub(crate) caller_channel: String,
    #[cfg(feature = "engine")]
    pub(crate) _temp_storage: Option<Arc<TempStorage>>,
}

impl std::fmt::Debug for MicroClaw {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MicroClaw")
            .field("stats", &self.runtime.stats())
            .finish_non_exhaustive()
    }
}

impl MicroClaw {
    /// Wrap a [`Runtime`] built around the host's own [`RunExecutor`](crate::RunExecutor).
    /// Session, Skill-management and checkpoint methods are not available on such a value and
    /// return [`Error::Unavailable`].
    pub fn from_runtime(runtime: Runtime) -> Self {
        Self {
            runtime,
            skills: Arc::new(RwLock::new(SkillCatalog::default())),
            #[cfg(feature = "engine")]
            engine: None,
            #[cfg(feature = "engine")]
            caller_channel: String::new(),
            #[cfg(feature = "engine")]
            _temp_storage: None,
        }
    }

    /// Attach a host-provided Skill catalog to a custom Runtime, so that
    /// [`AgentBuilder::skill`] can check names against it.
    pub fn with_skill_catalog(mut self, skills: SkillCatalog) -> Self {
        self.skills = Arc::new(RwLock::new(skills));
        self
    }

    /// Configure an Agent Engine entirely in code. Nothing is read from a configuration file
    /// or from the environment. See [`MicroClawBuilder`](crate::MicroClawBuilder).
    #[cfg(feature = "engine")]
    pub fn builder() -> crate::MicroClawBuilder {
        crate::MicroClawBuilder::in_code()
    }

    /// Start from a MicroClaw YAML configuration file; builder setters override it. The
    /// Server's requirement of an enabled channel does not apply.
    #[cfg(feature = "engine")]
    pub fn builder_from_config_file(path: impl Into<PathBuf>) -> crate::MicroClawBuilder {
        crate::MicroClawBuilder::from_config_file(path)
    }

    /// Start from the configuration file MicroClaw's normal discovery finds: the path in the
    /// `MICROCLAW_CONFIG` environment variable, else `microclaw.config.yaml` /
    /// `microclaw.config.yml` in the current directory. This is the only constructor that
    /// reads the environment for configuration.
    #[cfg(feature = "engine")]
    pub fn builder_from_environment() -> crate::MicroClawBuilder {
        crate::MicroClawBuilder::from_environment()
    }

    /// The underlying [`Runtime`]: capabilities, statistics and shutdown.
    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    /// Stop accepting runs and wait until active and queued runs have finished.
    pub async fn shutdown(&self) {
        self.runtime.shutdown().await;
    }

    /// The Skills known to this runtime, as of the last (re)load.
    pub fn skills(&self) -> SkillCatalog {
        self.skills
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// Start describing an agent. Finish with [`AgentBuilder::build`].
    pub fn agent(&self, name: impl Into<String>) -> AgentBuilder<'_> {
        AgentBuilder {
            microclaw: self,
            profile: AgentProfile::new(name),
        }
    }
}

#[cfg(feature = "engine")]
impl MicroClaw {
    fn engine(&self) -> Result<&crate::engine::headless::HeadlessRuntime, Error> {
        self.engine.as_ref().ok_or_else(Error::no_engine)
    }

    /// The caller channel this runtime was built with.
    pub fn caller_channel(&self) -> &str {
        &self.caller_channel
    }

    /// Names of all tools the runtime offers (built-in, MCP, plugin and custom), sorted.
    /// An agent may see fewer: see [`AgentBuilder::tool_policy`] and
    /// [`AgentBuilder::allow_tools`].
    pub fn tool_names(&self) -> Result<Vec<String>, Error> {
        Ok(self.engine()?.tool_names())
    }

    /// The mechanism that confines the agent's shell commands right now.
    /// [`SandboxBackend::None`] means that nothing confines them: no sandbox was requested, or
    /// none is available. Commands then run on the host, or are refused when the configuration
    /// does not allow that.
    pub fn sandbox_backend(&self) -> Result<SandboxBackend, Error> {
        use crate::engine::config::SandboxBackend as Configured;
        use crate::engine::tool_runtime::sandbox::SandboxMode;
        let engine = self.engine()?;
        let (mode, local, runtime_available) = engine.sandbox_state();
        Ok(match (mode, local) {
            (SandboxMode::Off, _) => SandboxBackend::None,
            // MXC is configured but cannot run: commands are refused.
            (_, Some(_)) if !runtime_available => SandboxBackend::None,
            (SandboxMode::All | SandboxMode::Auto, Some(name)) => {
                SandboxBackend::from_local_name(name)
            }
            (SandboxMode::All | SandboxMode::Auto, None) => {
                if runtime_available && engine.sandbox_backend_config() != Configured::Local {
                    SandboxBackend::Container
                } else {
                    SandboxBackend::None
                }
            }
        })
    }

    // ---- Skills ----

    /// Reload Skills from disk and return the current catalog.
    pub fn reload_skills(&self) -> Result<SkillCatalog, Error> {
        let catalog = skill_catalog(self.engine()?.reload_skill_catalog(true));
        *self
            .skills
            .write()
            .unwrap_or_else(|error| error.into_inner()) = catalog.clone();
        Ok(catalog)
    }

    /// Enable or disable one installed Skill for this runtime.
    pub fn set_skill_enabled(
        &self,
        name: impl AsRef<str>,
        enabled: bool,
    ) -> Result<SkillCatalog, Error> {
        self.engine()?
            .set_skill_enabled(name.as_ref(), enabled)
            .map_err(Error::skill)?;
        self.reload_skills()
    }

    /// Install or update a Skill from a local directory, a GitHub reference or ClawHub, and
    /// refresh the catalog. Remote references download code: install only what you trust.
    pub async fn install_skill(
        &self,
        reference: impl AsRef<str>,
    ) -> Result<SkillInstallResult, Error> {
        let outcome = self
            .engine()?
            .install_skill(reference.as_ref())
            .await
            .map_err(Error::skill)?;
        Ok(SkillInstallResult {
            message: outcome.message,
            warnings: outcome.warnings,
            skills: self.reload_skills()?,
        })
    }

    /// Import a Skill from a local directory containing `SKILL.md`.
    pub async fn install_local_skill(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<SkillInstallResult, Error> {
        let reference = path.as_ref().to_string_lossy().into_owned();
        self.install_skill(reference).await
    }

    /// Remove one Skill by moving it into the managed archive directory.
    pub fn remove_skill(&self, name: impl AsRef<str>) -> Result<SkillRemovalResult, Error> {
        let archived_at = self
            .engine()?
            .archive_skill(name.as_ref())
            .map_err(Error::skill)?;
        Ok(SkillRemovalResult {
            archived_at,
            skills: self.reload_skills()?,
        })
    }

    // ---- delegated tasks ----

    /// The most recent `limit` tasks the main agent delegated to sub-agents in a session.
    pub fn delegated_tasks(
        &self,
        session: impl AsRef<str>,
        limit: usize,
    ) -> Result<Vec<DelegatedTask>, Error> {
        self.engine()?
            .subagent_runs(session.as_ref(), limit)
            .map(|runs| {
                runs.into_iter()
                    .map(|run| DelegatedTask {
                        run_id: run.run_id,
                        parent_run_id: run.parent_run_id,
                        depth: run.depth,
                        label: run.label,
                        task: run.task,
                        status: run.status.into(),
                        progress: run.progress,
                        result: run.result,
                        error: run.error,
                        created_at: run.created_at,
                        started_at: run.started_at,
                        finished_at: run.finished_at,
                        cancel_requested: run.cancel_requested,
                    })
                    .collect()
            })
            .map_err(Error::from_engine)
    }

    /// Cancel one active delegated task of a session. Returns whether a task was cancelled.
    pub fn cancel_delegated_task(
        &self,
        session: impl AsRef<str>,
        run_id: impl AsRef<str>,
    ) -> Result<bool, Error> {
        self.engine()?
            .cancel_subagent(session.as_ref(), run_id.as_ref())
            .map_err(Error::from_engine)
    }

    // ---- sessions ----

    /// The most recent `limit` messages of a session, oldest first: user prompts (including
    /// steering updates) and the agent's final replies. Use it to show history when resuming
    /// a session. Empty when the session never ran.
    pub fn session_messages(
        &self,
        session: impl AsRef<str>,
        limit: usize,
    ) -> Result<Vec<SessionMessage>, Error> {
        self.engine()?
            .session_messages(session.as_ref(), limit)
            .map(|messages| {
                messages
                    .into_iter()
                    .map(|message| SessionMessage {
                        role: if message.from_agent {
                            SessionMessageRole::Agent
                        } else {
                            SessionMessageRole::User
                        },
                        content: message.content,
                        timestamp: message.timestamp,
                    })
                    .collect()
            })
            .map_err(Error::from_engine)
    }

    /// Token usage recorded for a session.
    pub async fn session_usage(&self, session: impl AsRef<str>) -> Result<SessionUsage, Error> {
        self.engine()?
            .session_usage(session.as_ref())
            .await
            .map(|usage| SessionUsage {
                requests: usage.requests,
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
                by_model: usage
                    .by_model
                    .into_iter()
                    .map(
                        |(model, requests, input_tokens, output_tokens)| ModelUsage {
                            model,
                            requests,
                            input_tokens,
                            output_tokens,
                        },
                    )
                    .collect(),
            })
            .map_err(Error::from_engine)
    }

    /// The model the next run of a session uses.
    pub async fn session_model(&self, session: impl AsRef<str>) -> Result<String, Error> {
        self.engine()?
            .session_model(&self.caller_channel, session.as_ref())
            .await
            .map_err(Error::from_engine)
    }

    /// Use another model for one session (`None` returns to the configured one). The override
    /// lives as long as this runtime. Returns the effective model.
    pub async fn set_session_model(
        &self,
        session: impl AsRef<str>,
        model: Option<&str>,
    ) -> Result<String, Error> {
        self.engine()?
            .set_session_model(&self.caller_channel, session.as_ref(), model)
            .await
            .map_err(Error::from_session_operation)
    }

    /// How full a session's context is.
    pub async fn context_usage(&self, session: impl AsRef<str>) -> Result<ContextUsage, Error> {
        self.engine()?
            .context_usage(&self.caller_channel, session.as_ref())
            .await
            .map(|usage| ContextUsage {
                used_tokens: usage.used(),
                model: usage.model,
                window: usage.window,
                reserved_output: usage.reserved_output,
                auto_compact_threshold: usage.auto_compact_threshold,
                last_request_tokens: usage.last_request_tokens,
                summary_tokens: usage.conversation.summary,
                user_tokens: usage.conversation.user_text,
                assistant_tokens: usage.conversation.assistant_text,
                tool_call_tokens: usage.conversation.tool_calls,
                tool_result_tokens: usage.conversation.tool_results,
                image_tokens: usage.conversation.images,
                messages: usage.conversation.messages,
                prompt_cache_ttl: usage.prompt_cache_ttl,
            })
            .map_err(Error::from_engine)
    }

    /// Summarize a session's older messages now, keeping the last `keep_recent` messages
    /// verbatim. `focus` tells the summarizer what matters (for example "the parser
    /// refactor"). A session that is already small is left alone
    /// ([`CompactionMethod::None`]).
    pub async fn compact_session(
        &self,
        session: impl AsRef<str>,
        keep_recent: usize,
        focus: Option<&str>,
    ) -> Result<SessionCompaction, Error> {
        self.engine()?
            .compact_session(&self.caller_channel, session.as_ref(), keep_recent, focus)
            .await
            .map(|compaction| SessionCompaction {
                messages_before: compaction.messages_before,
                messages_after: compaction.messages_after,
                tokens_before: compaction.tokens_before,
                tokens_after: compaction.tokens_after,
                method: CompactionMethod::parse(&compaction.method),
            })
            .map_err(Error::from_session_operation)
    }

    /// Start session `to` from a summary of session `from`, focused on the next `goal`.
    /// `from` is unchanged; `to` must not exist yet. Returns the estimated tokens of the
    /// seeded context.
    pub async fn handoff_session(
        &self,
        from: impl AsRef<str>,
        to: impl AsRef<str>,
        goal: &str,
    ) -> Result<usize, Error> {
        self.engine()?
            .handoff_session(&self.caller_channel, from.as_ref(), to.as_ref(), goal)
            .await
            .map_err(Error::from_session_operation)
    }

    /// Copy a session's conversation into a new session `to`. Fails when `from` never ran or
    /// `to` already exists.
    pub async fn fork_session(
        &self,
        from: impl AsRef<str>,
        to: impl AsRef<str>,
    ) -> Result<(), Error> {
        self.engine()?
            .fork_session(from.as_ref(), to.as_ref())
            .await
            .map_err(Error::from_session_operation)
    }

    /// The current end of a session's conversation. Pass it to [`Self::rewind_session`]
    /// later to drop everything said after it.
    pub async fn session_mark(&self, session: impl AsRef<str>) -> Result<SessionMark, Error> {
        self.engine()?
            .session_mark(session.as_ref())
            .await
            .map(|mark| SessionMark {
                messages: mark.messages,
                fingerprint: mark.fingerprint,
            })
            .map_err(Error::from_engine)
    }

    /// Cut a session's conversation back to a [`SessionMark`]. The whole conversation is
    /// archived first. Fails when the conversation was compacted since the mark. Returns how
    /// many messages were removed.
    pub async fn rewind_session(
        &self,
        session: impl AsRef<str>,
        mark: &SessionMark,
    ) -> Result<usize, Error> {
        self.engine()?
            .rewind_session_to(
                &self.caller_channel,
                session.as_ref(),
                &crate::engine::headless::SessionMark {
                    messages: mark.messages,
                    fingerprint: mark.fingerprint,
                },
            )
            .await
            .map_err(Error::from_session_operation)
    }

    // ---- checkpoints ----

    /// Snapshot the session's working directory now and return the checkpoint that holds its
    /// state: a new one, or the latest when nothing changed since. Fails with
    /// [`Error::InvalidRequest`] when checkpoints are off
    /// ([`MicroClawBuilder::checkpoints`](crate::MicroClawBuilder::checkpoints)).
    pub async fn checkpoint(
        &self,
        session: impl AsRef<str>,
        label: impl AsRef<str>,
    ) -> Result<Option<Checkpoint>, Error> {
        self.engine()?
            .checkpoint_session(&self.caller_channel, session.as_ref(), label.as_ref())
            .await
            .map(|checkpoint| checkpoint.map(into_checkpoint))
            .map_err(Error::from_session_operation)
    }

    /// Recent checkpoints of a session's working directory, newest first.
    pub async fn checkpoints(
        &self,
        session: impl AsRef<str>,
        limit: usize,
    ) -> Result<Vec<Checkpoint>, Error> {
        self.engine()?
            .session_checkpoints(&self.caller_channel, session.as_ref(), limit)
            .await
            .map(|list| list.into_iter().map(into_checkpoint).collect())
            .map_err(Error::from_session_operation)
    }

    /// Restore the working directory to a checkpoint. The current state is checkpointed first
    /// and returned, so the restore can be undone.
    pub async fn restore_checkpoint(
        &self,
        session: impl AsRef<str>,
        commit: impl AsRef<str>,
    ) -> Result<Option<Checkpoint>, Error> {
        self.engine()?
            .restore_session_checkpoint(&self.caller_channel, session.as_ref(), commit.as_ref())
            .await
            .map(|checkpoint| checkpoint.map(into_checkpoint))
            .map_err(Error::from_session_operation)
    }

    // ---- background shell commands ----

    /// Background shell commands of a session, oldest first.
    pub fn background_jobs(&self, session: impl AsRef<str>) -> Result<Vec<BackgroundJob>, Error> {
        self.engine()?
            .background_jobs(&self.caller_channel, session.as_ref())
            .map(|jobs| {
                jobs.into_iter()
                    .map(|job| BackgroundJob {
                        id: job.id,
                        command: job.command,
                        started_at: job.started_at.to_rfc3339(),
                        exit_code: job.exit_code,
                    })
                    .collect()
            })
            .map_err(Error::from_engine)
    }

    /// Move the shell commands a session is running in the foreground to the background; the
    /// agent gets their ids and carries on. Returns the ids (empty when no command was
    /// running). Works while a run is in progress; needs
    /// [`MicroClawBuilder::detachable_commands`](crate::MicroClawBuilder::detachable_commands).
    pub fn background_running_commands(
        &self,
        session: impl AsRef<str>,
    ) -> Result<Vec<String>, Error> {
        self.engine()?
            .detach_foreground_commands(&self.caller_channel, session.as_ref())
            .map_err(Error::from_engine)
    }

    /// The last `max_bytes` of a background command's output.
    pub fn background_job_output(
        &self,
        session: impl AsRef<str>,
        id: impl AsRef<str>,
        max_bytes: usize,
    ) -> Result<String, Error> {
        self.engine()?
            .background_job_output(
                &self.caller_channel,
                session.as_ref(),
                id.as_ref(),
                max_bytes,
            )
            .map_err(Error::from_session_operation)
    }

    /// Stop a background command. Returns its status line.
    pub async fn kill_background_job(
        &self,
        session: impl AsRef<str>,
        id: impl AsRef<str>,
    ) -> Result<String, Error> {
        self.engine()?
            .kill_background_job(&self.caller_channel, session.as_ref(), id.as_ref())
            .await
            .map_err(Error::from_session_operation)
    }
}

#[cfg(feature = "engine")]
fn into_checkpoint(checkpoint: crate::engine::headless::HeadlessCheckpoint) -> Checkpoint {
    Checkpoint {
        commit: checkpoint.commit,
        label: checkpoint.label,
        timestamp: checkpoint.timestamp,
    }
}

/// Describes an agent: identity, prompt, Skills and tool access. Created by
/// [`MicroClaw::agent`].
#[must_use = "an agent builder does nothing until `build` is called"]
pub struct AgentBuilder<'a> {
    microclaw: &'a MicroClaw,
    profile: AgentProfile,
}

impl AgentBuilder<'_> {
    /// A host-chosen identifier for the agent.
    pub fn id(mut self, id: impl Into<AgentId>) -> Self {
        self.profile.id = Some(id.into());
        self
    }

    /// Replace the runtime's default identity in the system prompt.
    pub fn system_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.profile.system_prompt = Some(prompt.into());
        self
    }

    /// Activate one Skill for the agent. [`build`](Self::build) fails when it is not available.
    pub fn skill(mut self, name: impl Into<String>) -> Self {
        self.profile.skills.push(name.into());
        self
    }

    /// Activate several Skills.
    pub fn skills<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.profile
            .skills
            .extend(names.into_iter().map(Into::into));
        self
    }

    /// The class of tools the agent is offered. [`ToolPolicy::RuntimeDefault`] by default.
    pub fn tool_policy(mut self, policy: ToolPolicy) -> Self {
        self.profile.tool_policy = policy;
        self
    }

    /// Offer the agent only these tools (exact names, built-in or custom), on top of what
    /// its [`tool_policy`](Self::tool_policy) removes. A call to any other tool is answered
    /// with a tool error. Calling this again adds to the list.
    pub fn allow_tools<I, S>(mut self, tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.profile
            .allowed_tools
            .get_or_insert_with(Vec::new)
            .extend(tools.into_iter().map(Into::into));
        self
    }

    /// Never offer the agent these tools (exact names). Wins over
    /// [`allow_tools`](Self::allow_tools).
    pub fn deny_tools<I, S>(mut self, tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.profile
            .denied_tools
            .extend(tools.into_iter().map(Into::into));
        self
    }

    /// Attach free-form data for the executor.
    pub fn metadata(mut self, key: impl Into<String>, value: Value) -> Self {
        self.profile.metadata.insert(key.into(), value);
        self
    }

    /// Check the description and return the agent.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRequest`] for an empty name, [`Error::SkillUnavailable`] for a Skill
    /// that is not available in this runtime.
    pub fn build(mut self) -> Result<Agent, Error> {
        self.profile.name = self.profile.name.trim().to_owned();
        if self.profile.name.is_empty() {
            return Err(Error::invalid_request("agent name must not be empty"));
        }
        self.profile.skills.sort();
        self.profile.skills.dedup();
        for name in &self.profile.skills {
            let available = self
                .microclaw
                .skills()
                .find(name)
                .is_some_and(|skill| skill.available);
            if !available {
                return Err(Error::SkillUnavailable { name: name.clone() });
            }
        }
        Ok(Agent {
            handle: self.microclaw.runtime.agent(self.profile),
        })
    }
}

/// A reusable agent with a fixed identity, prompt, Skills and tool access. Cheap to clone.
#[derive(Clone)]
pub struct Agent {
    handle: AgentHandle,
}

impl Agent {
    /// The agent's profile.
    pub fn profile(&self) -> &AgentProfile {
        self.handle.profile()
    }

    /// Start a run in the `default` session. Must be called inside a Tokio runtime.
    pub fn run(&self, prompt: impl Into<String>) -> RunHandle {
        self.handle.run(RunRequest::new(prompt))
    }

    /// Start a run in a named session; runs with the same session share history.
    pub fn run_in_session(
        &self,
        session: impl Into<crate::SessionId>,
        prompt: impl Into<String>,
    ) -> RunHandle {
        self.handle.run(RunRequest::new(prompt).session(session))
    }

    /// Start a run from a full [`RunRequest`] (session, metadata, run id).
    pub fn run_request(&self, request: RunRequest) -> RunHandle {
        self.handle.run(request)
    }
}

impl std::fmt::Debug for Agent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Agent")
            .field("profile", self.handle.profile())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;

    use super::*;
    use crate::runtime::{ExecutionContext, ExecutionResult, RunExecutor};
    use crate::{ErrorKind, RuntimeError};

    struct Echo;

    #[async_trait]
    impl RunExecutor for Echo {
        async fn execute(
            &self,
            _profile: AgentProfile,
            request: RunRequest,
            _context: ExecutionContext,
        ) -> Result<ExecutionResult, RuntimeError> {
            Ok(ExecutionResult::new("sdk-test", request.prompt))
        }
    }

    fn test_sdk(skills: Vec<SkillSummary>) -> MicroClaw {
        MicroClaw::from_runtime(Runtime::builder().executor(Echo).build().unwrap())
            .with_skill_catalog(SkillCatalog::new(skills))
    }

    #[tokio::test]
    async fn agent_builder_creates_a_reusable_agent() {
        let sdk = test_sdk(vec![SkillSummary::new("review", "Review code")]);
        let agent = sdk
            .agent(" reviewer ")
            .id("agent-1")
            .skill("review")
            .skill("review")
            .allow_tools(["read_file"])
            .deny_tools(["bash"])
            .build()
            .unwrap();

        assert_eq!(agent.profile().name, "reviewer");
        assert_eq!(agent.profile().skills, vec!["review"]);
        assert!(agent.profile().permits_tool("read_file"));
        assert!(!agent.profile().permits_tool("bash"));
        assert!(!agent.profile().permits_tool("grep"));
        assert_eq!(
            agent.run("hello").result().await.unwrap().final_text,
            "hello"
        );
    }

    #[test]
    fn agent_builder_rejects_unknown_or_unavailable_skills() {
        let sdk = test_sdk(Vec::new());
        let error = sdk.agent("reviewer").skill("missing").build().unwrap_err();
        assert!(matches!(error, Error::SkillUnavailable { name, .. } if name == "missing"));
    }

    #[test]
    fn an_empty_agent_name_is_an_invalid_request() {
        let error = test_sdk(Vec::new()).agent("  ").build().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidRequest);
        assert!(!error.is_retryable());
    }

    #[cfg(feature = "engine")]
    #[test]
    fn metadata_keys_match_the_engine() {
        assert_eq!(
            INTERACTIVE_APPROVALS,
            crate::engine::headless::INTERACTIVE_APPROVALS_KEY
        );
        assert_eq!(IMAGE_METADATA, crate::engine::headless::IMAGE_KEY);
    }

    #[cfg(feature = "engine")]
    #[test]
    fn engine_methods_report_a_missing_engine() {
        let sdk = test_sdk(Vec::new());
        assert_eq!(
            sdk.session_messages("s", 10).unwrap_err().kind(),
            ErrorKind::Unavailable
        );
        assert_eq!(sdk.tool_names().unwrap_err().kind(), ErrorKind::Unavailable);
    }
}
