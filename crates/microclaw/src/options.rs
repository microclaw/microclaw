//! Choices a host makes when it builds an Agent Engine: approvals, sub-agent access, the shell
//! sandbox, working-directory layout, MCP servers and plugin sources.

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{json, Map, Value};

/// When a tool call waits for a person.
///
/// A waiting call shows up as a `RuntimeEvent::ApprovalRequired` event when the run opted in
/// with [`INTERACTIVE_APPROVALS`](crate::INTERACTIVE_APPROVALS); otherwise the run ends with a
/// prompt and the next message of the session (`1`, `2` or `3`) answers it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ApprovalMode {
    /// Ask before every high-risk tool call (shell commands,
    /// [`ToolRisk::High`](crate::ToolRisk::High) custom tools, MCP servers marked
    /// [`McpTrust::Sandboxed`]) and whenever the [`ToolGate`](crate::ToolGate) answers `Ask`.
    /// The default for a runtime configured in code.
    #[default]
    HighRisk,
    /// Never ask. High-risk tools run as soon as the model calls them and a
    /// [`ToolGate`](crate::ToolGate) `Ask` is treated as `Allow`; only a tool policy or a
    /// gate `Deny` stops a call. Choose this for unattended hosts that confine the agent by
    /// other means (a sandbox, a restricted tool set).
    Never,
}

/// What sub-agents started by the main agent may do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubagentAccess {
    /// Sub-agents get the engine's sub-agent tool set, including file writes and shell
    /// commands. The default.
    #[default]
    Full,
    /// Sub-agents may only read, search and report; changes stay with the main agent.
    ReadOnly,
}

/// How the working directory is shared between sessions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WorkingDirLayout {
    /// Every session works directly in the working directory. Use this to point the agent at
    /// a project checkout.
    Direct,
    /// Every session works in the `shared/` sub-directory.
    Shared,
    /// Each session gets its own sub-directory (`chat/<channel>/<id>/`). The default.
    #[default]
    PerSession,
}

/// How shell commands of the agent are confined. Build one with [`ShellSandbox::off`] or
/// [`ShellSandbox::workspace_write`] and pass it to
/// [`MicroClawBuilder::shell_sandbox`](crate::MicroClawBuilder::shell_sandbox).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellSandbox {
    pub(crate) enabled: bool,
    pub(crate) network: bool,
    pub(crate) writable_roots: Vec<PathBuf>,
}

impl ShellSandbox {
    /// Run commands directly on the host.
    pub fn off() -> Self {
        Self {
            enabled: false,
            network: true,
            writable_roots: Vec::new(),
        }
    }

    /// Run commands under the operating system's sandbox: bubblewrap (or Landlock) on Linux,
    /// Seatbelt on macOS. Commands may read the machine except credential directories
    /// (`~/.ssh`, `~/.aws`, `~/.microclaw`, …; Landlock cannot hide them) and write only
    /// the working directory, the temp directory, common tool caches and the roots added
    /// with [`Self::writable_root`]. Network access is off until [`Self::network`] turns it on.
    ///
    /// When the machine has no working OS sandbox,
    /// [`MicroClawBuilder::build`](crate::MicroClawBuilder::build) fails with
    /// [`Error::SandboxUnavailable`](crate::Error::SandboxUnavailable) unless
    /// [`allow_unsandboxed_fallback`](crate::MicroClawBuilder::allow_unsandboxed_fallback)
    /// was set.
    pub fn workspace_write() -> Self {
        Self {
            enabled: true,
            network: false,
            writable_roots: Vec::new(),
        }
    }

    /// Allow or deny network access for sandboxed commands.
    pub fn network(mut self, allowed: bool) -> Self {
        self.network = allowed;
        self
    }

    /// Let sandboxed commands write one more directory.
    pub fn writable_root(mut self, path: impl Into<PathBuf>) -> Self {
        self.writable_roots.push(path.into());
        self
    }

    /// `true` for [`ShellSandbox::off`].
    pub fn is_off(&self) -> bool {
        !self.enabled
    }
}

/// The mechanism that confines shell commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SandboxBackend {
    /// No sandbox: commands run on the host, or are refused when the configured sandbox
    /// cannot run and the host is not allowed.
    None,
    /// macOS Seatbelt (`sandbox-exec`).
    Seatbelt,
    /// Linux bubblewrap (`bwrap`).
    Bubblewrap,
    /// Linux Landlock: confines writes (and TCP on newer kernels) but cannot hide
    /// directories from reads.
    Landlock,
    /// A container runtime (Docker or Podman) selected in a configuration file.
    Container,
    /// Microsoft MXC on Windows, selected in a configuration file (`sandbox.backend: mxc`).
    Mxc,
}

impl SandboxBackend {
    /// Lower-case name: `none`, `seatbelt`, `bubblewrap`, `landlock`, `container` or `mxc`.
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Seatbelt => "seatbelt",
            Self::Bubblewrap => "bubblewrap",
            Self::Landlock => "landlock",
            Self::Container => "container",
            Self::Mxc => "mxc",
        }
    }

    /// `true` when commands are confined by something.
    pub fn is_sandboxed(self) -> bool {
        !matches!(self, Self::None)
    }

    pub(crate) fn from_local_name(name: &str) -> Self {
        match name {
            "seatbelt" => Self::Seatbelt,
            "bubblewrap" => Self::Bubblewrap,
            "landlock" => Self::Landlock,
            "mxc" => Self::Mxc,
            _ => Self::None,
        }
    }
}

impl std::fmt::Display for SandboxBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// How much of a tool result the model sees before it is shortened to a head and a tail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolResultLimit {
    pub(crate) threshold_chars: usize,
    pub(crate) head_chars: usize,
    pub(crate) tail_chars: usize,
}

impl ToolResultLimit {
    /// Results longer than `threshold_chars` are cut to their first `head_chars` and last
    /// `tail_chars` characters.
    pub fn new(threshold_chars: usize, head_chars: usize, tail_chars: usize) -> Self {
        Self {
            threshold_chars,
            head_chars,
            tail_chars,
        }
    }

    /// The chat default: 4,000 characters, shortened to 1,500 + 500.
    pub fn chat() -> Self {
        Self::new(4_000, 1_500, 500)
    }

    /// The coding default: 60,000 characters (whole source files), shortened to
    /// 40,000 + 10,000. Old results are pruned from the context later instead.
    pub fn workspace() -> Self {
        Self::new(60_000, 40_000, 10_000)
    }
}

/// Token and cost limits for the runs of one [`MicroClaw`](crate::MicroClaw) (1.3).
///
/// A run that would start past a limit fails with
/// [`Error::BudgetExceeded`](crate::Error::BudgetExceeded) before the model is called; a run
/// that crosses a limit is stopped at the next step boundary (every tool call that ran keeps
/// its result in the session) and fails the same way. Usage is the provider's reported
/// tokens, stored with the session. Cost limits count only models with a known price (the
/// built-in list); usage of other models counts for token limits only. A day is a calendar
/// day in the system timezone. A limit of `0` is off.
///
/// ```
/// use microclaw::Budget;
/// let budget = Budget::new()
///     .per_run_tokens(50_000)
///     .per_session_daily_tokens(400_000)
///     .daily_cost_usd(20.0);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Budget {
    pub(crate) per_run_tokens: i64,
    pub(crate) per_run_cost_usd: f64,
    pub(crate) per_session_tokens: i64,
    pub(crate) per_session_cost_usd: f64,
    pub(crate) per_session_daily_tokens: i64,
    pub(crate) per_session_daily_cost_usd: f64,
    pub(crate) daily_tokens: i64,
    pub(crate) daily_cost_usd: f64,
}

impl Budget {
    /// No limits.
    pub fn new() -> Self {
        Self::default()
    }

    /// Tokens one run may use.
    pub fn per_run_tokens(mut self, tokens: u64) -> Self {
        self.per_run_tokens = clamp_tokens(tokens);
        self
    }

    /// US dollars one run may spend.
    pub fn per_run_cost_usd(mut self, usd: f64) -> Self {
        self.per_run_cost_usd = usd.max(0.0);
        self
    }

    /// Tokens one session may use from its first run on.
    pub fn per_session_tokens(mut self, tokens: u64) -> Self {
        self.per_session_tokens = clamp_tokens(tokens);
        self
    }

    /// US dollars one session may spend from its first run on.
    pub fn per_session_cost_usd(mut self, usd: f64) -> Self {
        self.per_session_cost_usd = usd.max(0.0);
        self
    }

    /// Tokens one session may use per calendar day.
    pub fn per_session_daily_tokens(mut self, tokens: u64) -> Self {
        self.per_session_daily_tokens = clamp_tokens(tokens);
        self
    }

    /// US dollars one session may spend per calendar day.
    pub fn per_session_daily_cost_usd(mut self, usd: f64) -> Self {
        self.per_session_daily_cost_usd = usd.max(0.0);
        self
    }

    /// Tokens all sessions together may use per calendar day.
    pub fn daily_tokens(mut self, tokens: u64) -> Self {
        self.daily_tokens = clamp_tokens(tokens);
        self
    }

    /// US dollars all sessions together may spend per calendar day.
    pub fn daily_cost_usd(mut self, usd: f64) -> Self {
        self.daily_cost_usd = usd.max(0.0);
        self
    }
}

fn clamp_tokens(tokens: u64) -> i64 {
    i64::try_from(tokens).unwrap_or(i64::MAX)
}

/// How much an MCP server's tools are trusted. Maps onto tool risk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum McpTrust {
    /// Low risk: passes a low-risk tool policy.
    Trusted,
    /// Medium risk. The default.
    #[default]
    Limited,
    /// High risk: every call needs an approval where approvals are required.
    Sandboxed,
}

/// An MCP server declared in code
/// ([`MicroClawBuilder::mcp_server`](crate::MicroClawBuilder::mcp_server)). Its tools are
/// offered to the agent as `mcp_<server>_<tool>`.
///
/// Only declare servers you trust: a stdio server is a command run on this machine.
#[derive(Debug, Clone, PartialEq)]
pub struct McpServer {
    pub(crate) name: String,
    pub(crate) config: Map<String, Value>,
}

impl McpServer {
    /// A server started as a child process that speaks MCP over stdio.
    pub fn stdio(name: impl Into<String>, command: impl Into<String>) -> Self {
        let mut config = Map::new();
        config.insert("transport".into(), json!("stdio"));
        config.insert("command".into(), json!(command.into()));
        config.insert("args".into(), json!([]));
        config.insert("env".into(), json!({}));
        Self {
            name: name.into(),
            config,
        }
    }

    /// A server reached over streamable HTTP.
    pub fn http(name: impl Into<String>, url: impl Into<String>) -> Self {
        let mut config = Map::new();
        config.insert("transport".into(), json!("streamable_http"));
        config.insert("endpoint".into(), json!(url.into()));
        config.insert("headers".into(), json!({}));
        Self {
            name: name.into(),
            config,
        }
    }

    /// The server's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Append one command-line argument (stdio servers).
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        if let Some(Value::Array(args)) = self.config.get_mut("args") {
            args.push(json!(arg.into()));
        }
        self
    }

    /// Append command-line arguments (stdio servers).
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for arg in args {
            self = self.arg(arg);
        }
        self
    }

    /// Set an environment variable for the server process (stdio servers).
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        if let Some(Value::Object(env)) = self.config.get_mut("env") {
            env.insert(key.into(), json!(value.into()));
        }
        self
    }

    /// Send an HTTP header with every request (HTTP servers), for example `Authorization`.
    pub fn header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        if let Some(Value::Object(headers)) = self.config.get_mut("headers") {
            headers.insert(key.into(), json!(value.into()));
        }
        self
    }

    /// How much the server's tools are trusted. [`McpTrust::Limited`] by default.
    pub fn trust(mut self, trust: McpTrust) -> Self {
        let tier = match trust {
            McpTrust::Trusted => "trusted",
            McpTrust::Limited => "limited",
            McpTrust::Sandboxed => "sandboxed",
        };
        self.config.insert("trust".into(), json!(tier));
        self
    }

    /// Time limit for one request to this server (at least one second).
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.config.insert(
            "request_timeout_secs".into(),
            json!(timeout.as_secs().max(1)),
        );
        self
    }
}

/// What host plugins add to an engine: directories of agent definitions and Skills, and MCP
/// configuration files (`mcp.json` format). Earlier sources win on a name clash, and the
/// engine's own agents and Skills win over all of them.
///
/// Only pass sources you trust: their MCP servers run as commands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PluginSources {
    /// Directories of agent definitions (`<name>.md`) for the `explore` tool.
    pub agents_dirs: Vec<PathBuf>,
    /// Directories of Skills (one sub-directory with a `SKILL.md` per Skill).
    pub skills_dirs: Vec<PathBuf>,
    /// MCP configuration files.
    pub mcp_configs: Vec<PathBuf>,
}

impl PluginSources {
    /// No sources.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a directory of agent definitions.
    pub fn agents_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.agents_dirs.push(dir.into());
        self
    }

    /// Add a directory of Skills.
    pub fn skills_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.skills_dirs.push(dir.into());
        self
    }

    /// Add an MCP configuration file.
    pub fn mcp_config(mut self, file: impl Into<PathBuf>) -> Self {
        self.mcp_configs.push(file.into());
        self
    }
}
