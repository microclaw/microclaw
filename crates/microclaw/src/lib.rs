//! Stable facade for embedding MicroClaw in Rust applications.
//!
//! `minimal` exposes protocol contracts only, `standard` adds the embeddable runtime, and
//! `full` adds configuration-driven Agent Engine construction and Skill discovery.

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

#[cfg(feature = "standard")]
mod runtime_api;
#[cfg(feature = "standard")]
pub use runtime_api::*;
