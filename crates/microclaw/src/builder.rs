//! [`MicroClawBuilder`]: assemble an Agent Engine in code, from a file, or from the
//! environment.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::client::{skill_catalog, MicroClaw, TempStorage};
use crate::error::Error;
use crate::options::{
    ApprovalMode, Budget, McpServer, PluginSources, SandboxBackend, ShellSandbox, SubagentAccess,
    ToolResultLimit, WorkingDirLayout,
};
use crate::tool::{invalid_tool_name, Tool, ToolRisk};
use crate::tool_gate::ToolGate;

#[derive(Debug, Clone)]
enum ConfigSource {
    Code,
    File(PathBuf),
    Discover,
}

#[derive(Debug, Clone)]
enum Storage {
    Directory(PathBuf),
    Temporary,
}

/// Builds a [`MicroClaw`] backed by the Agent Engine.
///
/// Start with [`MicroClaw::builder`] to configure everything in code. No file is read and no
/// environment variable is consulted for the configuration: the host passes the provider, the
/// key and the storage location explicitly.
///
/// ```no_run
/// # async fn demo() -> microclaw::Result<()> {
/// use microclaw::{ApprovalMode, MicroClaw};
///
/// let microclaw = MicroClaw::builder()
///     .provider("anthropic")
///     .model("claude-sonnet-4-5")
///     .api_key("sk-…")
///     .data_dir("/var/lib/my-app/agent")
///     .caller_channel("my-app")
///     .approvals(ApprovalMode::HighRisk)
///     .build()
///     .await?;
/// # Ok(())
/// # }
/// ```
///
/// [`MicroClaw::builder_from_config_file`] and [`MicroClaw::builder_from_environment`] start
/// from a MicroClaw YAML configuration instead; every setter then overrides the file.
///
/// # Defaults of a runtime configured in code
///
/// | Setting | Default | Setter |
/// |---|---|---|
/// | Provider, model | none: required | [`provider`](Self::provider), [`model`](Self::model) |
/// | API key | empty (accepted only by local providers such as `ollama`) | [`api_key`](Self::api_key) |
/// | Storage | none: required | [`data_dir`](Self::data_dir) or [`temporary_storage`](Self::temporary_storage) |
/// | Working directory | `<data dir>/working_dir` | [`working_dir`](Self::working_dir) |
/// | Working directory layout | one sub-directory per session | [`working_dir_layout`](Self::working_dir_layout) |
/// | Caller channel | `embedded-app` | [`caller_channel`](Self::caller_channel) |
/// | Approvals | ask before high-risk tool calls | [`approvals`](Self::approvals) |
/// | Sub-agents | full sub-agent tool set | [`subagents`](Self::subagents) |
/// | Shell sandbox | off | [`shell_sandbox`](Self::shell_sandbox) |
/// | Concurrent runs | 4 | [`max_concurrent_runs`](Self::max_concurrent_runs) |
/// | Tool iterations per run | 100 | [`max_tool_iterations`](Self::max_tool_iterations) |
/// | Built-in tool timeout | 30 s | [`tool_timeout`](Self::tool_timeout) |
/// | MCP request timeout | 120 s | [`mcp_request_timeout`](Self::mcp_request_timeout) |
/// | Run time limit | none | [`run_timeout`](Self::run_timeout) |
/// | Compaction | after 40 stored messages | [`max_session_messages`](Self::max_session_messages) |
///
/// # What `workspace` changes
///
/// [`workspace`](Self::workspace) is a preset for pointing the agent at a project directory.
/// It is exactly these calls, each of which can be made (or overridden afterwards) on its own:
///
/// | Setting | Chat default | `workspace(path)` | Setter |
/// |---|---|---|---|
/// | Working directory | `<data dir>/working_dir` | `path` | [`working_dir`](Self::working_dir) |
/// | Layout | one sub-directory per session | sessions work directly in `path` | [`working_dir_layout`](Self::working_dir_layout) |
/// | Checkpoints | off | on (a shadow git snapshot per turn; needs `git`) | [`checkpoints`](Self::checkpoints) |
/// | Compaction trigger | 40 stored messages | token budget of the model's context window | [`max_session_messages`](Self::max_session_messages) |
/// | Verbatim tail kept by compaction | last 20 messages | last 24,000 tokens | [`compact_keep_recent_tokens`](Self::compact_keep_recent_tokens) |
/// | Tool result shown in full up to | 4,000 characters | 60,000 characters | [`tool_result_limit`](Self::tool_result_limit) |
/// | `explore` tool (read-only helper agent) | off | on | [`explore_tool`](Self::explore_tool) |
/// | Context budget hint in each request | off | on | [`context_budget_hint`](Self::context_budget_hint) |
/// | Foreground commands can be moved to the background | no | yes | [`detachable_commands`](Self::detachable_commands) |
///
/// `workspace` does not change approvals, sub-agent access or the shell sandbox.
#[must_use = "a builder does nothing until `build` is awaited"]
pub struct MicroClawBuilder {
    source: ConfigSource,
    provider: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
    base_url: Option<String>,
    max_tokens: Option<u32>,
    storage: Option<Storage>,
    skills_dir: Option<PathBuf>,
    working_dir: Option<PathBuf>,
    working_dir_layout: Option<WorkingDirLayout>,
    checkpoints: Option<bool>,
    max_session_messages: Option<usize>,
    compact_keep_recent_tokens: Option<usize>,
    explore_tool: Option<bool>,
    context_budget_hint: Option<bool>,
    detachable_commands: Option<bool>,
    tool_result_limit: Option<ToolResultLimit>,
    budget: Option<Budget>,
    caller_channel: String,
    approvals: Option<ApprovalMode>,
    subagents: Option<SubagentAccess>,
    max_concurrent_runs: usize,
    shell_sandbox: Option<ShellSandbox>,
    allow_unsandboxed_fallback: bool,
    command_reviewer: Option<Option<String>>,
    compact_instructions: Option<String>,
    context_window: Option<usize>,
    context_tools: Option<bool>,
    project_agents_dir: Option<PathBuf>,
    plugin_sources: PluginSources,
    mcp_servers: Vec<McpServer>,
    tool_gate: Option<Arc<dyn ToolGate>>,
    tools: Vec<Tool>,
    allowed_tools: Vec<String>,
    denied_tools: Vec<String>,
    max_tool_risk: Option<ToolRisk>,
    summary_model: Option<String>,
    subagent_model: Option<String>,
    max_tool_iterations: Option<usize>,
    tool_timeout: Option<Duration>,
    tool_timeouts: Vec<(String, Duration)>,
    mcp_request_timeout: Option<Duration>,
    run_timeout: Option<Duration>,
    #[cfg(feature = "test-support")]
    model_double: Option<crate::testing::ScriptedModel>,
}

impl std::fmt::Debug for MicroClawBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The API key is deliberately left out.
        f.debug_struct("MicroClawBuilder")
            .field("source", &self.source)
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field("caller_channel", &self.caller_channel)
            .field(
                "tools",
                &self.tools.iter().map(Tool::name).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl MicroClawBuilder {
    fn with_source(source: ConfigSource) -> Self {
        Self {
            source,
            provider: None,
            model: None,
            api_key: None,
            base_url: None,
            max_tokens: None,
            storage: None,
            skills_dir: None,
            working_dir: None,
            working_dir_layout: None,
            checkpoints: None,
            max_session_messages: None,
            compact_keep_recent_tokens: None,
            explore_tool: None,
            context_budget_hint: None,
            detachable_commands: None,
            tool_result_limit: None,
            budget: None,
            caller_channel: "embedded-app".into(),
            approvals: None,
            subagents: None,
            max_concurrent_runs: 4,
            shell_sandbox: None,
            allow_unsandboxed_fallback: false,
            command_reviewer: None,
            compact_instructions: None,
            context_window: None,
            context_tools: None,
            project_agents_dir: None,
            plugin_sources: PluginSources::default(),
            mcp_servers: Vec::new(),
            tool_gate: None,
            tools: Vec::new(),
            allowed_tools: Vec::new(),
            denied_tools: Vec::new(),
            max_tool_risk: None,
            summary_model: None,
            subagent_model: None,
            max_tool_iterations: None,
            tool_timeout: None,
            tool_timeouts: Vec::new(),
            mcp_request_timeout: None,
            run_timeout: None,
            #[cfg(feature = "test-support")]
            model_double: None,
        }
    }

    pub(crate) fn in_code() -> Self {
        Self::with_source(ConfigSource::Code)
    }

    pub(crate) fn from_config_file(path: impl Into<PathBuf>) -> Self {
        Self::with_source(ConfigSource::File(path.into()))
    }

    pub(crate) fn from_environment() -> Self {
        Self::with_source(ConfigSource::Discover)
    }

    // ---- model provider ----

    /// The model provider: `anthropic`, `openai`, `deepseek`, `ollama`, … (see
    /// [`model_providers`](crate::model_providers)). Any other id is treated as an
    /// OpenAI-compatible endpoint and needs a [`base_url`](Self::base_url).
    pub fn provider(mut self, provider: impl Into<String>) -> Self {
        self.provider = Some(provider.into());
        self
    }

    /// The model name, as the provider spells it.
    pub fn model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// The provider API key. It stays in memory; nothing writes it to disk.
    pub fn api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    /// Endpoint of the provider API, for OpenAI-compatible services and proxies.
    pub fn base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = Some(url.into());
        self
    }

    /// Maximum tokens of one model reply (8,192 by default).
    pub fn max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = Some(max_tokens);
        self
    }

    /// Model for compaction summaries and handoffs. Defaults to the main model.
    pub fn summary_model(mut self, model: impl Into<String>) -> Self {
        self.summary_model = Some(model.into()).filter(|model| !model.trim().is_empty());
        self
    }

    /// Model for sub-agents and the `explore` tool, on the same provider. Defaults to the
    /// main model; a project agent's own `model` still wins.
    pub fn subagent_model(mut self, model: impl Into<String>) -> Self {
        self.subagent_model = Some(model.into()).filter(|model| !model.trim().is_empty());
        self
    }

    // ---- storage ----

    /// Keep sessions, memory, Skills and checkpoints under this directory. It is created if
    /// missing. The SQLite database lives at `<dir>/runtime/microclaw.db`.
    pub fn data_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.storage = Some(Storage::Directory(path.into()));
        self
    }

    /// Keep all state in a fresh directory under the system temp directory and delete it
    /// when the last clone of the [`MicroClaw`] is dropped. For tests, demos and one-shot jobs.
    /// Keep a `MicroClaw` clone alive for as long as its agents run.
    pub fn temporary_storage(mut self) -> Self {
        self.storage = Some(Storage::Temporary);
        self
    }

    /// Directory of installed Skills. Defaults to `<data dir>/skills`.
    pub fn skills_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.skills_dir = Some(path.into());
        self
    }

    // ---- working directory ----

    /// Where file and shell tools work. Defaults to `<data dir>/working_dir`.
    pub fn working_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.working_dir = Some(path.into());
        self
    }

    /// How sessions share the working directory. One sub-directory per session by default.
    pub fn working_dir_layout(mut self, layout: WorkingDirLayout) -> Self {
        self.working_dir_layout = Some(layout);
        self
    }

    /// Snapshot the working directory at the start of every turn (a shadow git repository
    /// outside the directory; needs `git` on `PATH`) so
    /// [`MicroClaw::restore_checkpoint`] can undo the agent's changes. Off by default.
    pub fn checkpoints(mut self, enabled: bool) -> Self {
        self.checkpoints = Some(enabled);
        self
    }

    /// Point the agent at a project directory: a preset of nine settings for coding work.
    /// See [the table in the type documentation](Self#what-workspace-changes). Setters called
    /// after `workspace` override the preset.
    pub fn workspace(self, path: impl Into<PathBuf>) -> Self {
        self.working_dir(path)
            .working_dir_layout(WorkingDirLayout::Direct)
            .checkpoints(true)
            .max_session_messages(0)
            .compact_keep_recent_tokens(24_000)
            .tool_result_limit(ToolResultLimit::workspace())
            .explore_tool(true)
            .context_budget_hint(true)
            .detachable_commands(true)
    }

    // ---- context ----

    /// Compact a session once it holds more than this many messages. `0` switches to
    /// compaction by tokens: the conversation is reduced when it nears the model's context
    /// window. 40 by default.
    pub fn max_session_messages(mut self, messages: usize) -> Self {
        self.max_session_messages = Some(messages);
        self
    }

    /// Keep this many of the most recent tokens verbatim when compacting. `0` keeps the last
    /// 20 messages instead (the default).
    pub fn compact_keep_recent_tokens(mut self, tokens: usize) -> Self {
        self.compact_keep_recent_tokens = Some(tokens);
        self
    }

    /// Extra instructions for compaction summaries: what a summary of this host's sessions
    /// must keep.
    pub fn compact_instructions(mut self, instructions: impl Into<String>) -> Self {
        self.compact_instructions =
            Some(instructions.into()).filter(|instructions| !instructions.trim().is_empty());
        self
    }

    /// Treat the model's context window as this many tokens, overriding the built-in table
    /// (200,000 when the model is unknown).
    pub fn context_window(mut self, tokens: usize) -> Self {
        self.context_window = Some(tokens).filter(|tokens| *tokens > 0);
        self
    }

    /// Token and cost limits for runs, sessions and the day; see [`Budget`]. A run past a
    /// limit fails with [`Error::BudgetExceeded`]. No limits by default.
    pub fn budget(mut self, budget: Budget) -> Self {
        self.budget = Some(budget);
        self
    }

    /// How much of a tool result the model sees before it is shortened.
    /// [`ToolResultLimit::chat`] by default.
    pub fn tool_result_limit(mut self, limit: ToolResultLimit) -> Self {
        self.tool_result_limit = Some(limit);
        self
    }

    /// Offer the read-only `explore` tool, a helper agent that searches the working
    /// directory without filling the main context. Off by default.
    pub fn explore_tool(mut self, enabled: bool) -> Self {
        self.explore_tool = Some(enabled);
        self
    }

    /// Tell the model how full its context is on every request. Off by default.
    pub fn context_budget_hint(mut self, enabled: bool) -> Self {
        self.context_budget_hint = Some(enabled);
        self
    }

    /// Offer the model `context_note` and `rewind_context` (experimental). Off by default.
    pub fn context_tools(mut self, enabled: bool) -> Self {
        self.context_tools = Some(enabled);
        self
    }

    /// Run foreground shell commands so that
    /// [`MicroClaw::background_running_commands`] can move a running one to the background.
    /// Off by default.
    pub fn detachable_commands(mut self, enabled: bool) -> Self {
        self.detachable_commands = Some(enabled);
        self
    }

    // ---- caller, approvals, sub-agents ----

    /// The logical channel this host's runs are recorded under. It scopes approvals,
    /// sub-agent access, per-session model overrides and audit entries. `embedded-app` by
    /// default. No name is special to the engine.
    pub fn caller_channel(mut self, channel: impl Into<String>) -> Self {
        self.caller_channel = channel.into();
        self
    }

    /// When tool calls wait for a person. A runtime configured in code asks before
    /// high-risk calls ([`ApprovalMode::HighRisk`]); one loaded from a file keeps the file's
    /// `approval_channels` unless this is called.
    pub fn approvals(mut self, mode: ApprovalMode) -> Self {
        self.approvals = Some(mode);
        self
    }

    /// What sub-agents may do. [`SubagentAccess::Full`] by default.
    pub fn subagents(mut self, access: SubagentAccess) -> Self {
        self.subagents = Some(access);
        self
    }

    /// Have a model annotate every approval request with a one-line verdict (`SAFE` /
    /// `CAUTION` / `DANGEROUS …`), delivered as the `advisory` of `ApprovalRequired`.
    /// `None` uses the main model. Off unless called.
    pub fn command_reviewer(mut self, model: Option<String>) -> Self {
        self.command_reviewer = Some(model);
        self
    }

    // ---- tools ----

    /// Register a custom tool. See [`Tool`].
    ///
    /// [`build`](Self::build) fails with [`Error::Configuration`] when the name is invalid,
    /// registered twice, or already used by a built-in, MCP or plugin tool.
    pub fn tool(mut self, tool: Tool) -> Self {
        self.tools.push(tool);
        self
    }

    /// Register several custom tools.
    pub fn tools(mut self, tools: impl IntoIterator<Item = Tool>) -> Self {
        self.tools.extend(tools);
        self
    }

    /// Consult `gate` before and after every tool call (main agent and sub-agents). See
    /// [`ToolGate`].
    pub fn tool_gate(mut self, gate: Arc<dyn ToolGate>) -> Self {
        self.tool_gate = Some(gate);
        self
    }

    /// Restrict the whole runtime to these tools (names; `*` and trailing wildcards such as
    /// `mcp_*` work). Other tools are not offered and cannot be called. Per-agent limits go
    /// on [`AgentBuilder::allow_tools`](crate::AgentBuilder::allow_tools).
    pub fn allow_tools<I, S>(mut self, tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tools.extend(tools.into_iter().map(Into::into));
        self
    }

    /// Remove these tools from the whole runtime (names; wildcards as in
    /// [`allow_tools`](Self::allow_tools)). A denied tool stays denied even when allowed.
    pub fn deny_tools<I, S>(mut self, tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.denied_tools.extend(tools.into_iter().map(Into::into));
        self
    }

    /// Remove every tool riskier than `risk` from the runtime.
    pub fn max_tool_risk(mut self, risk: ToolRisk) -> Self {
        self.max_tool_risk = Some(risk);
        self
    }

    /// Stop a run after this many model calls. 100 by default.
    pub fn max_tool_iterations(mut self, iterations: usize) -> Self {
        self.max_tool_iterations = Some(iterations);
        self
    }

    /// Time limit for one call of a built-in tool (30 seconds by default). Custom tools set
    /// their own with [`ToolBuilder::timeout`](crate::ToolBuilder::timeout).
    pub fn tool_timeout(mut self, timeout: Duration) -> Self {
        self.tool_timeout = Some(timeout);
        self
    }

    /// Time limit for one built-in tool, by name (for example `bash`).
    pub fn tool_timeout_for(mut self, tool: impl Into<String>, timeout: Duration) -> Self {
        self.tool_timeouts.push((tool.into(), timeout));
        self
    }

    /// Time limit for one request to an MCP server (120 seconds by default).
    pub fn mcp_request_timeout(mut self, timeout: Duration) -> Self {
        self.mcp_request_timeout = Some(timeout);
        self
    }

    /// Stop a run that takes longer than this. The run ends with
    /// [`RunStatus::TimedOut`](crate::RunStatus::TimedOut). No limit by default.
    pub fn run_timeout(mut self, timeout: Duration) -> Self {
        self.run_timeout = Some(timeout);
        self
    }

    /// How many runs execute at once; further runs queue. 4 by default.
    pub fn max_concurrent_runs(mut self, max: usize) -> Self {
        self.max_concurrent_runs = max;
        self
    }

    // ---- sandbox ----

    /// Confine the agent's shell commands. Off by default.
    ///
    /// Asking for [`ShellSandbox::workspace_write`] on a machine without a working OS
    /// sandbox makes [`build`](Self::build) fail with [`Error::SandboxUnavailable`]; it never
    /// silently runs commands unconfined. Check [`MicroClaw::sandbox_backend`] to see what
    /// is active.
    pub fn shell_sandbox(mut self, sandbox: ShellSandbox) -> Self {
        self.shell_sandbox = Some(sandbox);
        self
    }

    /// Accept running shell commands on the host when the requested sandbox is not
    /// available, instead of failing [`build`](Self::build). `false` by default.
    /// [`MicroClaw::sandbox_backend`] then reports [`SandboxBackend::None`].
    pub fn allow_unsandboxed_fallback(mut self, allow: bool) -> Self {
        self.allow_unsandboxed_fallback = allow;
        self
    }

    // ---- skills, plugins, MCP ----

    /// Directory of project agent definitions (`<name>.md`) for the `explore` tool. Only
    /// pass directories you trust.
    pub fn project_agents_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.project_agents_dir = Some(dir.into());
        self
    }

    /// Agents, Skills and MCP configuration files contributed by host plugins. Only pass
    /// sources you trust: their MCP servers run as commands.
    pub fn plugin_sources(mut self, sources: PluginSources) -> Self {
        self.plugin_sources = sources;
        self
    }

    /// Connect an MCP server declared in code. A server that cannot be reached within 30
    /// seconds is skipped with a warning in the log; its tools are then missing from
    /// [`MicroClaw::tool_names`].
    pub fn mcp_server(mut self, server: McpServer) -> Self {
        self.mcp_servers.push(server);
        self
    }

    /// Answer model calls from a script instead of a provider (tests). The provider, model
    /// and API key become optional: they default to `scripted`, `scripted-model` and a
    /// placeholder.
    #[cfg(feature = "test-support")]
    pub fn scripted_model(mut self, model: crate::testing::ScriptedModel) -> Self {
        self.model_double = Some(model);
        self
    }

    /// `value` when a scripted model stands in for the provider.
    fn scripted_default(&self, value: &str) -> Option<String> {
        #[cfg(feature = "test-support")]
        if self.model_double.is_some() {
            return Some(value.to_string());
        }
        let _ = value;
        None
    }

    /// Validate the configuration, open storage, connect MCP servers and return the runtime.
    ///
    /// # Errors
    ///
    /// - [`Error::Configuration`]: a required setting is missing, the provider settings are
    ///   invalid, the configuration file cannot be read, or a custom tool name is invalid or
    ///   already taken.
    /// - [`Error::SandboxUnavailable`]: a shell sandbox was requested and the machine has none.
    /// - [`Error::Storage`]: the data directory or database cannot be opened.
    pub async fn build(self) -> Result<MicroClaw, Error> {
        use crate::engine::config::{Config, SandboxBackend as EngineBackend, SandboxMode};
        use crate::engine::headless::HeadlessRuntime;

        let config_error = |error: crate::protocol::error::MicroClawError| match error {
            crate::protocol::error::MicroClawError::Config(message) => {
                Error::configuration(message)
            }
            other => Error::Configuration {
                message: other.to_string(),
                source: Some(Box::new(other)),
            },
        };

        self.validate_tools()?;
        if self.caller_channel.trim().is_empty() {
            return Err(Error::configuration("the caller channel must not be empty"));
        }

        let in_code = matches!(self.source, ConfigSource::Code);
        let mut config = match &self.source {
            ConfigSource::Code => {
                let mut config = Config::embedded_defaults().map_err(config_error)?;
                config.embedder.ignore_env = true;
                config.llm_provider = self
                    .provider
                    .clone()
                    .or_else(|| self.scripted_default("scripted"))
                    .ok_or_else(|| {
                        Error::configuration("no model provider: call `provider(…)` on the builder")
                    })?;
                config.model = self
                    .model
                    .clone()
                    .or_else(|| self.scripted_default("scripted-model"))
                    .ok_or_else(|| {
                        Error::configuration("no model: call `model(…)` on the builder")
                    })?;
                config
            }
            ConfigSource::File(path) => {
                Config::load_from_path_for_headless(Path::new(path)).map_err(config_error)?
            }
            ConfigSource::Discover => {
                let path = Config::resolve_config_path()
                    .map_err(config_error)?
                    .ok_or_else(|| {
                        Error::configuration(
                            "no MicroClaw configuration file found (set MICROCLAW_CONFIG or create microclaw.config.yaml)",
                        )
                    })?;
                Config::load_from_path_for_headless(&path).map_err(config_error)?
            }
        };
        if !in_code {
            if let Some(provider) = &self.provider {
                config.llm_provider = provider.clone();
            }
            if let Some(model) = &self.model {
                config.model = model.clone();
            }
        }
        if let Some(api_key) = &self.api_key {
            config.api_key = api_key.clone();
        }
        if let Some(base_url) = &self.base_url {
            config.llm_base_url = Some(base_url.clone());
        }
        if let Some(max_tokens) = self.max_tokens {
            config.max_tokens = max_tokens;
        }

        // Storage.
        let mut temp_storage = None;
        match &self.storage {
            Some(Storage::Directory(path)) => {
                config.data_dir = path.to_string_lossy().into_owned();
            }
            Some(Storage::Temporary) => {
                let storage = TempStorage::create().map_err(|error| Error::Storage {
                    message: format!("could not create temporary storage: {error}"),
                    source: Some(Box::new(error)),
                })?;
                config.data_dir = storage.path().to_string_lossy().into_owned();
                temp_storage = Some(Arc::new(storage));
            }
            None if in_code => {
                return Err(Error::configuration(
                    "no storage: call `data_dir(…)` or `temporary_storage()` on the builder",
                ));
            }
            None => {}
        }
        if in_code {
            // The working directory follows the data directory unless the host places it
            // elsewhere.
            config.working_dir = Path::new(&config.data_dir)
                .join("working_dir")
                .to_string_lossy()
                .into_owned();
        }
        if let Some(path) = &self.skills_dir {
            config.skills_dir = Some(path.to_string_lossy().into_owned());
        }

        // Working directory and context.
        if let Some(path) = &self.working_dir {
            config.working_dir = path.to_string_lossy().into_owned();
        }
        if let Some(layout) = self.working_dir_layout {
            config.working_dir_isolation = match layout {
                WorkingDirLayout::Direct => crate::engine::config::WorkingDirIsolation::Direct,
                WorkingDirLayout::Shared => crate::engine::config::WorkingDirIsolation::Shared,
                WorkingDirLayout::PerSession => crate::engine::config::WorkingDirIsolation::Chat,
            };
        }
        if let Some(enabled) = self.checkpoints {
            config.checkpoints_enabled = enabled;
        }
        if let Some(messages) = self.max_session_messages {
            config.max_session_messages = messages;
        }
        if let Some(tokens) = self.compact_keep_recent_tokens {
            config.compact_keep_recent_tokens = tokens;
        }
        if let Some(budget) = self.budget {
            let b = &mut config.budgets;
            b.per_turn_tokens = budget.per_run_tokens;
            b.per_turn_cost_usd = budget.per_run_cost_usd;
            b.per_session_tokens = budget.per_session_tokens;
            b.per_session_cost_usd = budget.per_session_cost_usd;
            b.per_chat_daily_tokens = budget.per_session_daily_tokens;
            b.per_chat_daily_cost_usd = budget.per_session_daily_cost_usd;
            b.daily_tokens = budget.daily_tokens;
            b.daily_cost_usd = budget.daily_cost_usd;
            b.exempt_control_chats = false;
        }
        if let Some(limit) = self.tool_result_limit {
            config.tool_result_truncation_threshold_chars = limit.threshold_chars;
            config.tool_result_truncation_head_chars = limit.head_chars;
            config.tool_result_truncation_tail_chars = limit.tail_chars;
        }
        if let Some(enabled) = self.explore_tool {
            config.explore_tool = enabled;
        }
        if let Some(enabled) = self.context_budget_hint {
            config.context_budget_hint = enabled;
        }
        if let Some(enabled) = self.detachable_commands {
            config.detachable_foreground_commands = enabled;
        }
        if let Some(enabled) = self.context_tools {
            config.context_tools = enabled;
        }
        if self.compact_instructions.is_some() {
            config.compact_instructions = self.compact_instructions.clone();
        }
        if let Some(window) = self.context_window {
            config.model_context_window = window;
            let model = config.model.clone();
            config.model_context_windows.insert(model, window);
        }

        // Plugins, agents, MCP.
        if let Some(dir) = &self.project_agents_dir {
            config.project_agents_dir = Some(dir.to_string_lossy().into_owned());
        }
        let lossy = |paths: &[PathBuf]| -> Vec<String> {
            paths
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect()
        };
        config
            .extra_agents_dirs
            .extend(lossy(&self.plugin_sources.agents_dirs));
        config
            .extra_skills_dirs
            .extend(lossy(&self.plugin_sources.skills_dirs));
        config
            .extra_mcp_configs
            .extend(lossy(&self.plugin_sources.mcp_configs));
        config.embedder.mcp_servers = self
            .mcp_servers
            .iter()
            .map(|server| {
                (
                    server.name.clone(),
                    serde_json::Value::Object(server.config.clone()),
                )
            })
            .collect();

        // Models.
        if let Some(model) = &self.subagent_model {
            config.aux_models.subagent = Some(model.clone());
        }
        if let Some(model) = &self.summary_model {
            config.aux_models.compaction = Some(model.clone());
        }
        if let Some(model) = &self.command_reviewer {
            config.aux_models.approval_reviewer = Some(
                model
                    .clone()
                    .filter(|model| !model.trim().is_empty())
                    .unwrap_or_else(|| config.model.clone()),
            );
        }

        // Tools and limits.
        config.embedder.tools = self.tools.clone();
        if let Some(gate) = &self.tool_gate {
            config.tool_gate = crate::engine::tool_gate::ToolGateHandle::new(gate.clone());
        }
        if !self.allowed_tools.is_empty()
            || !self.denied_tools.is_empty()
            || self.max_tool_risk.is_some()
        {
            config.tool_policy.mode = crate::engine::tool_guardrails::ToolPolicyMode::Block;
            config
                .tool_policy
                .allow_tools
                .extend(self.allowed_tools.iter().cloned());
            config
                .tool_policy
                .deny_tools
                .extend(self.denied_tools.iter().cloned());
            if let Some(risk) = self.max_tool_risk {
                config.tool_policy.max_risk = Some(match risk {
                    ToolRisk::Low => crate::engine::tools::ToolRisk::Low,
                    ToolRisk::Medium => crate::engine::tools::ToolRisk::Medium,
                    ToolRisk::High => crate::engine::tools::ToolRisk::High,
                });
            }
        }
        if let Some(iterations) = self.max_tool_iterations {
            if iterations == 0 {
                return Err(Error::configuration(
                    "max_tool_iterations must be greater than 0",
                ));
            }
            config.max_tool_iterations = iterations;
        }
        if let Some(timeout) = self.tool_timeout {
            config.default_tool_timeout_secs = timeout.as_secs().max(1);
        }
        for (tool, timeout) in &self.tool_timeouts {
            config
                .tool_timeout_overrides
                .insert(tool.trim().to_ascii_lowercase(), timeout.as_secs().max(1));
        }
        if let Some(timeout) = self.mcp_request_timeout {
            config.default_mcp_request_timeout_secs = timeout.as_secs().max(1);
        }

        // Approvals and sub-agents are declared per caller channel; no name is built in.
        let channel = self.caller_channel.clone();
        let approvals = self.approvals.or(in_code.then_some(ApprovalMode::HighRisk));
        match approvals {
            Some(ApprovalMode::HighRisk) => {
                config.high_risk_tool_user_confirmation_required = true;
                if !config.approval_channels.contains(&channel) {
                    config.approval_channels.push(channel.clone());
                }
            }
            Some(ApprovalMode::Never) => {
                config.high_risk_tool_user_confirmation_required = false;
                config.approval_channels.retain(|name| name != &channel);
            }
            None => {}
        }
        match self.subagents {
            Some(SubagentAccess::ReadOnly) => {
                if !config.read_only_subagent_channels.contains(&channel) {
                    config.read_only_subagent_channels.push(channel.clone());
                }
            }
            Some(SubagentAccess::Full) => {
                config
                    .read_only_subagent_channels
                    .retain(|name| name != &channel);
            }
            None => {}
        }

        // Shell sandbox: never fall back silently.
        match &self.shell_sandbox {
            Some(sandbox) if sandbox.is_off() => {
                config.sandbox.mode = SandboxMode::Off;
            }
            Some(sandbox) => {
                if crate::engine::tool_runtime::local_sandbox::detect().is_some() {
                    config.sandbox.mode = SandboxMode::All;
                    config.sandbox.backend = EngineBackend::Local;
                    config.sandbox.no_network = !sandbox.network;
                    config.sandbox.require_runtime = true;
                    config.sandbox.writable_roots = lossy(&sandbox.writable_roots);
                } else if self.allow_unsandboxed_fallback {
                    tracing::warn!(
                        "no OS sandbox on this machine; shell commands run unconfined \
                         (allow_unsandboxed_fallback)"
                    );
                    config.sandbox.mode = SandboxMode::Off;
                } else {
                    return Err(Error::SandboxUnavailable {
                        reason: format!(
                            "this machine has no working OS sandbox ({}); install one, or call \
                             `allow_unsandboxed_fallback(true)` to run shell commands unconfined",
                            if cfg!(target_os = "linux") {
                                "bubblewrap or Landlock"
                            } else if cfg!(target_os = "macos") {
                                "Seatbelt, /usr/bin/sandbox-exec"
                            } else {
                                "none is supported on this operating system"
                            }
                        ),
                    });
                }
            }
            None if in_code => {
                config.sandbox.mode = SandboxMode::Off;
            }
            None => {}
        }

        #[cfg(feature = "test-support")]
        if let Some(model) = &self.model_double {
            config.embedder.llm = Some(model.provider());
            if config.api_key.is_empty() {
                // No provider is contacted, so no key is needed; satisfy validation.
                config.api_key = "scripted-model".into();
            }
        }

        if in_code {
            config.validate_embedded().map_err(config_error)?;
        }

        let engine =
            HeadlessRuntime::load(config).await.map_err(|error| {
                match Error::from_engine(error) {
                    Error::Internal { message, source } => Error::Storage {
                        message: format!("could not initialize the Agent Engine: {message}"),
                        source,
                    },
                    other => other,
                }
            })?;
        let conflicts = engine.custom_tool_conflicts();
        if !conflicts.is_empty() {
            return Err(Error::configuration(format!(
                "custom tool name already in use by another tool: {}",
                conflicts.join(", ")
            )));
        }
        let skills = skill_catalog(engine.skill_catalog(true));
        let runtime = engine.clone().into_embedded_runtime_with(
            self.caller_channel.clone(),
            self.max_concurrent_runs,
            self.run_timeout,
        )?;
        Ok(MicroClaw {
            runtime,
            skills: Arc::new(RwLock::new(skills)),
            engine: Some(engine),
            caller_channel: self.caller_channel,
            _temp_storage: temp_storage,
        })
    }

    fn validate_tools(&self) -> Result<(), Error> {
        let mut seen = std::collections::HashSet::new();
        for tool in &self.tools {
            if let Some(problem) = invalid_tool_name(tool.name()) {
                return Err(Error::configuration(format!(
                    "invalid custom tool name `{}`: {problem}",
                    tool.name()
                )));
            }
            if !seen.insert(tool.name().to_ascii_lowercase()) {
                return Err(Error::configuration(format!(
                    "custom tool `{}` is registered twice",
                    tool.name()
                )));
            }
            if !tool.parameters().is_object() {
                return Err(Error::configuration(format!(
                    "custom tool `{}`: the parameters schema must be a JSON object",
                    tool.name()
                )));
            }
        }
        let mut servers = std::collections::HashSet::new();
        for server in &self.mcp_servers {
            if server.name.trim().is_empty() || !servers.insert(server.name.clone()) {
                return Err(Error::configuration(format!(
                    "MCP server name `{}` is empty or declared twice",
                    server.name
                )));
            }
        }
        Ok(())
    }
}

/// The OS sandbox this machine offers for [`ShellSandbox::workspace_write`]:
/// [`SandboxBackend::Seatbelt`] on macOS, [`SandboxBackend::Bubblewrap`] or
/// [`SandboxBackend::Landlock`] on Linux, otherwise [`SandboxBackend::None`].
///
/// The probe runs once per process. The environment variable `MICROCLAW_LOCAL_SANDBOX`
/// (`bubblewrap`, `landlock` or `none`) overrides it.
pub fn available_sandbox() -> SandboxBackend {
    crate::engine::tool_runtime::local_sandbox::detect()
        .map(|kind| SandboxBackend::from_local_name(kind.name()))
        .unwrap_or(SandboxBackend::None)
}

/// The model providers the Agent Engine knows by name.
pub fn model_providers() -> Vec<crate::types::ModelProvider> {
    crate::engine::setup::provider_catalog()
        .map(|entry| crate::types::ModelProvider {
            id: entry.id,
            label: entry.label,
            default_base_url: entry.default_base_url,
            models: entry.models,
        })
        .collect()
}

/// Check a MicroClaw YAML configuration file for use by an embedding host, without starting
/// anything. A delivery channel is not required.
pub fn validate_config_file(path: impl AsRef<Path>) -> Result<(), Error> {
    crate::engine::config::Config::load_from_path_for_headless(path.as_ref())
        .map(|_| ())
        .map_err(|error| Error::Configuration {
            message: error.to_string(),
            source: Some(Box::new(error)),
        })
}
