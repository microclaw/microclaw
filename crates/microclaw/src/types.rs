//! Plain data returned by (and passed to) the embedding API.

use std::path::PathBuf;
use std::time::Duration;

/// A snapshot of the working directory taken by [`MicroClaw::checkpoint`](crate::MicroClaw::checkpoint)
/// or automatically before the agent edits files.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Checkpoint {
    /// Abbreviated commit id; pass it to
    /// [`MicroClaw::restore_checkpoint`](crate::MicroClaw::restore_checkpoint).
    pub commit: String,
    /// The label given when the checkpoint was taken.
    pub label: String,
    /// When it was taken (RFC 3339).
    pub timestamp: String,
}

/// Token usage recorded for one session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionUsage {
    /// Model requests made.
    pub requests: i64,
    /// Input tokens across all requests.
    pub input_tokens: i64,
    /// Output tokens across all requests.
    pub output_tokens: i64,
    /// The same numbers per model, largest first.
    pub by_model: Vec<ModelUsage>,
}

/// Token usage of one model within a session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ModelUsage {
    /// Model name.
    pub model: String,
    /// Requests made to it.
    pub requests: i64,
    /// Input tokens.
    pub input_tokens: i64,
    /// Output tokens.
    pub output_tokens: i64,
}

/// How a compaction reduced a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompactionMethod {
    /// Nothing needed to change.
    None,
    /// Old tool outputs were cleared; no summary was written.
    Pruned,
    /// Older messages were replaced by a model-written summary.
    Summarized,
    /// The summarizer failed and a mechanical digest was used instead.
    Fallback,
}

impl CompactionMethod {
    #[cfg(feature = "engine")]
    pub(crate) fn parse(method: &str) -> Self {
        match method {
            "pruned" => Self::Pruned,
            "summarized" => Self::Summarized,
            "fallback" => Self::Fallback,
            _ => Self::None,
        }
    }
}

/// Result of [`MicroClaw::compact_session`](crate::MicroClaw::compact_session).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionCompaction {
    /// Messages before.
    pub messages_before: usize,
    /// Messages after.
    pub messages_after: usize,
    /// Estimated tokens before.
    pub tokens_before: usize,
    /// Estimated tokens after.
    pub tokens_after: usize,
    /// What was done.
    pub method: CompactionMethod,
}

/// How full a session's context is. Token counts are estimates unless noted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContextUsage {
    /// The model the next run of the session uses.
    pub model: String,
    /// The model's context window in tokens.
    pub window: usize,
    /// Tokens kept free for the reply.
    pub reserved_output: usize,
    /// Tokens at which automatic compaction starts (0: disabled).
    pub auto_compact_threshold: usize,
    /// Tokens the next request carries (measured when a request was already made).
    pub used_tokens: usize,
    /// Input tokens of the last request, as reported by the provider.
    pub last_request_tokens: Option<usize>,
    /// Tokens of compaction summaries.
    pub summary_tokens: usize,
    /// Tokens of user messages.
    pub user_tokens: usize,
    /// Tokens of assistant text.
    pub assistant_tokens: usize,
    /// Tokens of tool calls.
    pub tool_call_tokens: usize,
    /// Tokens of tool results.
    pub tool_result_tokens: usize,
    /// Tokens of attached images.
    pub image_tokens: usize,
    /// Messages in the stored conversation.
    pub messages: usize,
    /// How long the provider keeps this session's prompt cache, when the engine marks cache
    /// breakpoints for it (Anthropic); `None` otherwise.
    pub prompt_cache_ttl: Option<Duration>,
}

impl ContextUsage {
    /// Share of the usable window (window minus the output reserve) in use, 0 to 100.
    pub fn percent_used(&self) -> u8 {
        let usable = self.window.saturating_sub(self.reserved_output).max(1);
        ((self.used_tokens * 100) / usable).min(100) as u8
    }
}

/// Who wrote a [`SessionMessage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SessionMessageRole {
    /// The user (prompts and steering updates).
    User,
    /// The agent (final replies).
    Agent,
}

/// One stored message of a session ([`MicroClaw::session_messages`](crate::MicroClaw::session_messages)).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionMessage {
    /// Who wrote it.
    pub role: SessionMessageRole,
    /// The text.
    pub content: String,
    /// When it was stored (RFC 3339).
    pub timestamp: String,
}

/// A point in a session's conversation, taken with
/// [`MicroClaw::session_mark`](crate::MicroClaw::session_mark) and returned to with
/// [`MicroClaw::rewind_session`](crate::MicroClaw::rewind_session). Valid within the process
/// that took it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionMark {
    pub(crate) messages: usize,
    pub(crate) fingerprint: u64,
}

impl SessionMark {
    /// Messages in the conversation at that point.
    pub fn messages(&self) -> usize {
        self.messages
    }
}

/// A shell command running (or finished) in the background of a session: started by the
/// agent with `run_in_background`, or moved there with
/// [`MicroClaw::background_running_commands`](crate::MicroClaw::background_running_commands).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BackgroundJob {
    /// Identifier within the session.
    pub id: String,
    /// The command line.
    pub command: String,
    /// When it started (RFC 3339).
    pub started_at: String,
    /// Exit code; `None` while the command runs.
    pub exit_code: Option<i32>,
}

/// One discovered Skill and whether an agent can use it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SkillSummary {
    /// The Skill's name, as agents select it.
    pub name: String,
    /// What it is for.
    pub description: String,
    /// Where it was found (a directory or package source).
    pub source: String,
    /// Its declared version.
    pub version: Option<String>,
    /// `false` when the host disabled it for this runtime.
    pub enabled: bool,
    /// Whether an agent can activate it now.
    pub available: bool,
    /// Why it is not available, when it is not.
    pub unavailable_reason: Option<String>,
}

impl SkillSummary {
    /// An enabled, available Skill with no version (for host-provided catalogs).
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            source: "host".into(),
            version: None,
            enabled: true,
            available: true,
            unavailable_reason: None,
        }
    }
}

/// A snapshot of the Skills a runtime knows.
#[derive(Debug, Clone, Default)]
pub struct SkillCatalog {
    skills: Vec<SkillSummary>,
}

impl SkillCatalog {
    /// A catalog of the given Skills.
    pub fn new(skills: impl IntoIterator<Item = SkillSummary>) -> Self {
        Self {
            skills: skills.into_iter().collect(),
        }
    }

    /// Every Skill, available or not.
    pub fn all(&self) -> &[SkillSummary] {
        &self.skills
    }

    /// The Skills an agent can activate.
    pub fn available(&self) -> impl Iterator<Item = &SkillSummary> {
        self.skills.iter().filter(|skill| skill.available)
    }

    /// The Skill called `name`, if it was discovered.
    pub fn find(&self, name: &str) -> Option<&SkillSummary> {
        self.skills.iter().find(|skill| skill.name == name)
    }
}

/// Result of installing or updating a Skill.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SkillInstallResult {
    /// What was installed.
    pub message: String,
    /// Problems that did not stop the installation.
    pub warnings: Vec<String>,
    /// The catalog after the installation.
    pub skills: SkillCatalog,
}

/// Result of removing a Skill. The Skill is moved to an archive directory, not deleted.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SkillRemovalResult {
    /// Where the Skill was moved.
    pub archived_at: PathBuf,
    /// The catalog after the removal.
    pub skills: SkillCatalog,
}

/// A task the main agent delegated to a sub-agent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DelegatedTask {
    /// The sub-agent's run id.
    pub run_id: String,
    /// The run that delegated it.
    pub parent_run_id: Option<String>,
    /// Nesting depth (1 for a direct delegation).
    pub depth: u32,
    /// Short label chosen by the agent.
    pub label: Option<String>,
    /// The task text.
    pub task: String,
    /// Where the task is in its lifecycle.
    pub status: DelegatedTaskStatus,
    /// Latest progress note.
    pub progress: Option<String>,
    /// The result, once completed.
    pub result: Option<String>,
    /// The error, if it failed.
    pub error: Option<String>,
    /// When it was created (RFC 3339).
    pub created_at: String,
    /// When it started (RFC 3339).
    pub started_at: Option<String>,
    /// When it finished (RFC 3339).
    pub finished_at: Option<String>,
    /// Whether cancellation was requested.
    pub cancel_requested: bool,
}

/// Lifecycle state of a [`DelegatedTask`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DelegatedTaskStatus {
    /// Recorded, not yet queued.
    Accepted,
    /// Waiting for a sub-agent slot.
    Queued,
    /// The sub-agent is working.
    Running,
    /// Finished with a result.
    Completed,
    /// Finished with an error.
    Failed,
    /// Stopped on request.
    Cancelled,
    /// Stopped because it used up its token or time budget.
    BudgetExceeded,
    /// Interrupted by a restart of the process.
    Interrupted,
    /// A state this version of the library does not know.
    Unknown(String),
}

impl DelegatedTaskStatus {
    /// The state as the engine stores it.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Accepted => "accepted",
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::BudgetExceeded => "budget_exceeded",
            Self::Interrupted => "interrupted",
            Self::Unknown(status) => status,
        }
    }

    /// `true` once the task can no longer change state.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Failed
                | Self::Cancelled
                | Self::BudgetExceeded
                | Self::Interrupted
        )
    }
}

impl From<String> for DelegatedTaskStatus {
    fn from(status: String) -> Self {
        match status.as_str() {
            "accepted" => Self::Accepted,
            "queued" => Self::Queued,
            "running" => Self::Running,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "cancelled" | "canceled" => Self::Cancelled,
            "budget_exceeded" => Self::BudgetExceeded,
            "interrupted" => Self::Interrupted,
            _ => Self::Unknown(status),
        }
    }
}

/// A model provider the Agent Engine knows, with its default endpoint and suggested models
/// (for setup screens).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ModelProvider {
    /// The value to pass to [`MicroClawBuilder::provider`](crate::MicroClawBuilder::provider).
    pub id: &'static str,
    /// Display name.
    pub label: &'static str,
    /// The endpoint used when no base URL is set.
    pub default_base_url: &'static str,
    /// Suggested model names.
    pub models: &'static [&'static str],
}
