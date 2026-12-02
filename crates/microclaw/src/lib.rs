//! Embed MicroClaw agents in a Rust application.
//!
//! MicroClaw is an agent runtime: a provider-neutral agent loop with built-in tools (files,
//! shell, web, memory), Skills, MCP servers, sub-agents, human approvals, checkpoints, an OS
//! shell sandbox and SQLite-backed sessions. This crate is the same engine that runs inside
//! the MicroClaw Server, behind a small facade. Your application keeps ownership of the
//! process, the UI and the tools it adds.
//!
//! # Quick start
//!
//! ```no_run
//! use microclaw::{MicroClaw, Tool, ToolOutput};
//! use serde_json::json;
//!
//! #[tokio::main]
//! async fn main() -> microclaw::Result<()> {
//!     let weather = Tool::builder("get_weather")
//!         .description("Current weather for a city.")
//!         .parameters(json!({
//!             "type": "object",
//!             "properties": { "city": { "type": "string" } },
//!             "required": ["city"]
//!         }))
//!         .read_only(true)
//!         .handler(|args, _ctx| async move {
//!             Ok(ToolOutput::text(format!("Sunny in {}", args["city"])))
//!         });
//!
//!     let microclaw = MicroClaw::builder()
//!         .provider("anthropic")
//!         .model("claude-sonnet-4-5")
//!         .api_key(std::env::var("ANTHROPIC_API_KEY").unwrap_or_default())
//!         .data_dir("./agent-data")
//!         .tool(weather)
//!         .build()
//!         .await?;
//!
//!     let agent = microclaw.agent("assistant").build()?;
//!     let mut run = agent.run("What is the weather in Paris?");
//!     while let Some(envelope) = run.next_event().await {
//!         println!("{:?}", envelope.event);
//!     }
//!     println!("{}", run.result().await?.final_text);
//!     microclaw.shutdown().await;
//!     Ok(())
//! }
//! ```
//!
//! # Feature presets
//!
//! | Feature | Adds | Dependencies |
//! |---|---|---|
//! | `minimal` | [`protocol`]: requests, results, events, controls and the Worker wire frames | `serde`, `serde_json` and four small crates; no async runtime |
//! | `runtime` | [`Runtime`], [`RunExecutor`], [`MicroClaw::from_runtime`], [`Agent`], [`LocalWorker`], [`RemoteWorker`]: MicroClaw's run lifecycle around an executor you write | adds Tokio |
//! | `standard` (default) | The Agent Engine: [`MicroClaw::builder`], providers, built-in and custom [`Tool`]s, sessions, Skills, MCP, approvals, checkpoints, the shell sandbox | adds `reqwest`, bundled SQLite, `rmcp` |
//! | `full` | `standard` + `remote-worker` + `document-tools` + `otel` + `acp` | adds Typst, OpenTelemetry, `agent-client-protocol`, `tokio-tungstenite` |
//!
//! Individual features: `remote-worker` (WebSocket Worker client and host), `document-tools`
//! (the `render_pdf` tool), `otel` (OTLP export), `acp` (sub-agents that run an external ACP
//! agent), `sqlite-vec` (vector memory search), `journald` (Linux journal logging) and
//! `test-support` (`microclaw::testing`: a scripted model for tests).
//!
//! `server-internals` and `cli` exist for the MicroClaw Server. They expose engine modules
//! that are **not** part of this crate's API and are exempt from every promise below.
//!
//! # Tokio
//!
//! Everything from `runtime` upward needs a Tokio runtime with the time driver; the engine
//! (`standard`) also spawns tasks and blocking work, so use the multi-threaded runtime.
//! [`Agent::run`] must be called from inside the runtime. Dropping a [`RunHandle`] does not
//! stop its run: cancel it, or call [`MicroClaw::shutdown`] to drain.
//!
//! # Storage
//!
//! The engine keeps sessions, usage, memory and audit records in a SQLite database
//! (`<data dir>/runtime/microclaw.db`), Skills in `<data dir>/skills`, and checkpoints in a
//! shadow git repository under the data directory. Choose the directory with
//! [`MicroClawBuilder::data_dir`], or use [`MicroClawBuilder::temporary_storage`] for state
//! that is deleted when the runtime is dropped. On first start the engine copies its built-in
//! Skills into the Skills directory. Use one data directory from one process at a time. The
//! schema is migrated forward automatically when a newer version of the crate opens an older
//! directory; do not open a directory with a version older than the one that last wrote it.
//!
//! Run control and approvals are keyed by caller channel and session name. Two runtimes in
//! one process (as in tests) should use different
//! [caller channels](MicroClawBuilder::caller_channel).
//!
//! # Errors
//!
//! Builder and session methods return [`Error`], a `#[non_exhaustive]` enum whose variants
//! say what kind of thing went wrong. A run reports failure through [`RunResult::status`] and
//! [`RunResult::error`] (a [`RuntimeError`] with a [`RuntimeErrorCode`]); `Error` converts
//! from it, so `?` works on both.
//!
//! # Stability
//!
//! From 1.0.0 this crate follows semantic versioning for everything reachable **without**
//! the `server-internals` and `cli` features:
//!
//! - Breaking changes to public items only happen in a new major version. CI runs
//!   `cargo semver-checks` against the last release on every pull request.
//! - Types marked `#[non_exhaustive]` gain variants and fields in minor versions. Match with
//!   a wildcard arm; build structs through their constructors.
//! - Deprecated items keep working for at least two minor versions before a major version
//!   removes them, and the deprecation note names the replacement.
//! - The minimum supported Rust version (currently 1.93) only rises in a minor version, never
//!   in a patch version, and is always at least two stable releases behind the newest.
//! - The serialized form of the [`protocol`] types and the on-disk state are compatible
//!   within a major version (state is migrated forward, see *Storage*).
//! - The exact wording of error messages, of text sent to the model, and of log lines is not
//!   part of the API.

#![cfg_attr(not(feature = "server-internals"), warn(missing_docs))]
#![cfg_attr(
    not(feature = "server-internals"),
    warn(rustdoc::broken_intra_doc_links)
)]

pub mod protocol;

/// The Agent Engine.
///
/// Internal to this crate. The `server-internals` feature makes it reachable for the MicroClaw
/// Server only: everything under this module is exempt from semver and may change in any release.
#[cfg(all(feature = "engine", feature = "server-internals"))]
#[doc(hidden)]
pub mod engine;

/// The Agent Engine (crate-private without the `server-internals` feature).
// `dead_code` is already allowed inside the module; the re-exports only the Server consumes
// are unused when the module is private.
#[cfg(all(feature = "engine", not(feature = "server-internals")))]
#[allow(unused_imports)]
pub(crate) mod engine;

pub use crate::protocol::run_protocol::{
    validate_worker_protocol_version, AgentId, AgentProfile, CallerContext, RunId, RunRequest,
    RunResult, RunStatus, RuntimeCapabilities, RuntimeControl, RuntimeError, RuntimeErrorCode,
    SessionId, ToolPolicy, WorkerCommand, WorkerDescriptor, WorkerFrame, WorkerHealth,
    WorkerHealthStatus, WorkerId, WORKER_PROTOCOL_VERSION,
};
pub use crate::protocol::runtime_event::{
    RuntimeApprovalDecision, RuntimeApprovalOption, RuntimeApprovalOptionKind, RuntimeEvent,
    RuntimeEventEnvelope, RuntimePlanStep, RuntimePlanStepStatus, RuntimeProcessKind,
};

#[cfg(feature = "runtime")]
mod client;
#[cfg(feature = "runtime")]
mod error;
#[cfg(feature = "runtime")]
mod runtime;
#[cfg(feature = "runtime")]
mod types;

#[cfg(feature = "runtime")]
pub use crate::client::{
    image_metadata, Agent, AgentBuilder, MicroClaw, IMAGE_METADATA, INTERACTIVE_APPROVALS,
};
#[cfg(feature = "runtime")]
pub use crate::error::{BoxError, Error, ErrorKind, Result};
#[cfg(feature = "runtime")]
pub use crate::runtime::{
    AgentHandle, ControlRequest, ExecutionContext, ExecutionResult, LocalWorker, RemoteWorker,
    RemoteWorkerOptions, RunController, RunExecutor, RunHandle, Runtime, RuntimeBuildError,
    RuntimeBuilder, RuntimeStats, Worker, WorkerConnection, WorkerTransport,
};
#[cfg(feature = "runtime")]
pub use crate::types::{
    BackgroundJob, Checkpoint, CompactionMethod, ContextUsage, DelegatedTask, DelegatedTaskStatus,
    ModelProvider, ModelUsage, SessionCompaction, SessionMark, SessionMessage, SessionMessageRole,
    SessionUsage, SkillCatalog, SkillInstallResult, SkillRemovalResult, SkillSummary,
};
/// The attribute for implementing this crate's async traits ([`RunExecutor`], [`Worker`],
/// [`ToolGate`], …), re-exported from the `async-trait` crate.
#[cfg(feature = "runtime")]
pub use async_trait::async_trait;

#[cfg(feature = "remote-worker")]
pub use crate::runtime::websocket::{WebSocketWorkerTransport, WorkerHost};

#[cfg(feature = "engine")]
mod builder;
#[cfg(feature = "engine")]
mod options;
#[cfg(feature = "engine")]
mod tool;
#[cfg(feature = "engine")]
mod tool_gate;

#[cfg(feature = "engine")]
pub use crate::builder::{
    available_sandbox, model_providers, validate_config_file, MicroClawBuilder,
};
#[cfg(feature = "engine")]
pub use crate::options::{
    ApprovalMode, Budget, McpServer, McpTrust, PluginSources, SandboxBackend, ShellSandbox,
    SubagentAccess, ToolResultLimit, WorkingDirLayout,
};
#[cfg(feature = "engine")]
pub use crate::tool::{
    Tool, ToolBuilder, ToolContext, ToolError, ToolFuture, ToolOutput, ToolRisk,
};
#[cfg(feature = "engine")]
pub use crate::tool_gate::{
    ToolGate, ToolGateCall, ToolGateDecision, ToolGateOutcome, ToolGateResult,
};

#[cfg(feature = "test-support")]
pub mod testing;
