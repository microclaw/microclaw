pub mod acp;
pub mod alert_notify;
pub mod approval_notify;
pub mod canary;
pub mod channels;
pub mod doctor;
pub mod eval;
pub mod gateway;
pub mod inner_life;
pub mod outbox;
pub mod provider_matrix;
pub mod runtime;
pub mod scheduler;
pub mod setup;
pub mod task_notify;
pub mod tls;
pub mod upgrade;
pub mod web;

pub use microclaw::engine::{
    a2a, acp_subagent, agent_engine, alerts, chat_commands, chat_turn_queue, checkpoint, clawhub,
    codex_auth, completion_contract, config, config_persistence, context_references, embedding,
    headless, hooks, http_client, learning_foundry, llm, mcp, memory_backend, memory_service,
    messages, mood, plugins, prompt_cache, relationship, run_control, schedule_lifecycle,
    setup_def, skill_audit, skill_review, skills, subdirectory_hints, supervision, tool_executor,
    tool_guardrails, tools, trust_report, turn_recovery, voice,
};

/// Whether this build embeds the React operator console. Server builds enable
/// it by default; builds that do not serve the console can disable it.
pub const EMBEDDED_WEB_UI_ENABLED: bool = cfg!(feature = "embedded-web-ui");

#[cfg(feature = "channel-discord")]
pub use channels::discord;
#[cfg(feature = "channel-telegram")]
pub use channels::telegram;
pub use microclaw::engine::builtin_skills;
pub use microclaw::engine::channel;
pub use microclaw::engine::channel_adapter;
pub use microclaw::engine::logging;
pub use microclaw::engine::storage::db;
pub use microclaw::engine::storage::memory;
pub use microclaw::engine::storage::memory_quality;
pub use microclaw::engine::tool_runtime::sandbox;
pub use microclaw::engine::transcribe;
pub use microclaw::protocol::error;
pub use microclaw::protocol::llm_types;
pub use microclaw::protocol::text;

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
