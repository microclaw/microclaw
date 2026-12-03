//! Concrete, channel-independent MicroClaw Agent Engine services.
//!
//! This module is the provider-neutral loop and its default services. It is crate-private unless
//! the `server-internals` feature is enabled; that feature exists only for the MicroClaw Server
//! and is exempt from semver.

// Some public helpers are consumed only by the Server, so they are intentionally not all
// reachable from this crate's own entry points.
#![allow(dead_code)]

mod internal;

pub mod channel {
    pub use crate::engine::internal::channels::channel::*;
}

pub mod channel_adapter {
    pub use crate::engine::internal::channels::channel_adapter::*;
    pub use crate::engine::internal::channels::removed::*;
}

pub mod observability {
    pub use crate::engine::internal::observability::*;
}

pub mod storage {
    pub use crate::engine::internal::storage::*;
}

pub mod tool_runtime {
    pub use crate::engine::internal::tool_runtime::*;
}

#[cfg(feature = "remote-worker")]
pub mod worker {
    pub use crate::runtime::websocket::*;
}

pub mod a2a;
#[cfg(feature = "acp")]
pub mod acp_subagent;
#[cfg(not(feature = "acp"))]
#[path = "acp_subagent_stub.rs"]
pub mod acp_subagent;
pub mod affect;
pub mod agent_engine;
pub mod agent_runs;
#[cfg(all(test, feature = "acp"))]
mod agent_runs_e2e_tests;
pub mod agent_workspace;
pub mod alerts;
pub mod approval_broker;
pub mod budget;
pub mod chat_commands;
pub mod chat_timezone;
pub mod chat_turn_queue;
pub mod checkpoint;
pub mod clawhub;
pub mod codex_auth;
pub mod completion_contract;
pub mod config;
pub mod config_persistence;
pub mod context_references;
pub mod context_window;
pub mod dreaming;
pub mod embedder;
pub mod embedding;
pub mod expression;
pub mod external_approvals;
pub mod headless;
pub mod hooks;
pub mod http_client;
pub mod identity_link;
pub mod inner_life;
pub mod lang;
pub mod learning_foundry;
pub mod llm;
pub mod mcp;
pub mod memory_backend;
pub mod memory_commands;
#[cfg(test)]
mod memory_scoping_tests;
pub mod memory_service;
pub mod messages;
pub mod mood;
pub mod onboarding;
pub mod persona;
pub mod plugins;
pub mod proactive;
pub mod process_tree;
pub mod prompt_cache;
pub mod relationship;
pub mod roles;
pub mod run_control;
pub mod safety;
pub mod schedule_lifecycle;
pub mod setup;
pub mod setup_def;
pub mod skill_audit;
pub mod skill_management;
pub mod skill_review;
pub mod skills;
pub mod subdirectory_hints;
pub mod supervision;
pub mod tool_executor;
pub mod tool_gate;
pub mod tool_guardrails;
pub mod tools;
pub mod trust_report;
pub mod turn_context;
pub mod turn_recovery;
pub mod turn_scope;
pub mod voice;

pub mod channels;
pub mod runtime;

pub mod error {
    pub use crate::protocol::error::*;
}
pub mod llm_types {
    pub use crate::protocol::llm_types::*;
}
#[cfg(feature = "remote-worker")]
pub use crate::runtime::websocket::{WebSocketWorkerTransport, WorkerHost};
pub use crate::runtime::{
    AgentHandle, ControlRequest, ExecutionContext, ExecutionResult, LocalWorker, RemoteWorker,
    RemoteWorkerOptions, RunController, RunExecutor, RunHandle, Runtime, RuntimeBuildError,
    RuntimeBuilder, RuntimeStats, Worker, WorkerConnection, WorkerTransport,
};
pub use internal::app::builtin_skills;
pub use internal::app::logging;
pub use internal::app::transcribe;
pub use internal::storage::memory;

#[cfg(test)]
pub mod test_support {
    use std::sync::{Mutex, MutexGuard, OnceLock};

    pub fn env_lock() -> MutexGuard<'static, ()> {
        static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        ENV_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .expect("env lock poisoned")
    }
}
