//! Who a running turn is for, and what its usage counts against.
//!
//! A caller that knows the sender of a turn (the inbound channel pipeline,
//! the scheduler) opens a [`TurnScope`] for the chat after it holds the
//! chat's turn lock and keeps the returned guard for the length of the run.
//! Turns of one chat never overlap, so `(channel, chat_id)` identifies the
//! scope. The agent loop reads it to build the tool auth context (per-sender
//! tool policy) and to enforce budgets; sub-agents copy the sender from their
//! parent's auth context, so they keep it after the turn ends.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use crate::engine::config::Config;

/// The sender behind a turn.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TurnActor {
    /// Platform sender id, when known.
    pub sender_id: Option<String>,
    /// Operators keep every tool (approvals still apply); non-operators
    /// cannot trigger high-risk tools.
    pub operator: bool,
}

impl TurnActor {
    pub fn operator(sender_id: Option<String>) -> Self {
        Self {
            sender_id,
            operator: true,
        }
    }

    /// The actor for a message from `sender_id` on `channel`, per the
    /// configured operator lists.
    pub fn for_sender(config: &Config, channel: &str, sender_id: Option<&str>) -> Self {
        Self {
            sender_id: sender_id.map(str::to_string),
            operator: config.is_operator(channel, sender_id),
        }
    }
}

/// What a turn is, for budgets and the usage footer.
#[derive(Clone, Debug, Default)]
pub struct TurnScope {
    pub actor: TurnActor,
    /// A scheduled task run (per-task-run budget).
    pub task_id: Option<i64>,
    /// Highest `llm_usage_logs` id when the scope opened; usage after it is
    /// this turn's.
    pub usage_watermark: i64,
    /// Set when a budget refused or stopped the turn (the message shown).
    pub budget_stop: Arc<Mutex<Option<String>>>,
}

type Key = (String, i64);

static SCOPES: LazyLock<Mutex<HashMap<Key, TurnScope>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn scopes() -> std::sync::MutexGuard<'static, HashMap<Key, TurnScope>> {
    SCOPES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Removes the scope when dropped (only the one it opened).
pub struct ScopeGuard {
    key: Key,
    stop: Arc<Mutex<Option<String>>>,
}

impl ScopeGuard {
    /// The budget message that refused or stopped the turn, if any.
    pub fn budget_stop(&self) -> Option<String> {
        self.stop.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        let mut map = scopes();
        if map
            .get(&self.key)
            .is_some_and(|s| Arc::ptr_eq(&s.budget_stop, &self.stop))
        {
            map.remove(&self.key);
        }
    }
}

/// Open the scope of the turn about to run in a chat.
pub fn enter(channel: &str, chat_id: i64, scope: TurnScope) -> ScopeGuard {
    let key = (channel.to_string(), chat_id);
    let stop = scope.budget_stop.clone();
    scopes().insert(key.clone(), scope);
    ScopeGuard { key, stop }
}

/// The open scope of a chat, if any.
pub fn current(channel: &str, chat_id: i64) -> Option<TurnScope> {
    scopes().get(&(channel.to_string(), chat_id)).cloned()
}

/// The actor the tools of a turn in this chat run as. Without an open scope
/// (startup recovery, an embedding host) a channel with an operator list
/// fails closed — the sender is unknown, so no high-risk tools — and every
/// other channel keeps today's behaviour.
pub fn actor_for(config: &Config, channel: &str, chat_id: i64) -> TurnActor {
    if let Some(scope) = current(channel, chat_id) {
        return scope.actor;
    }
    TurnActor {
        sender_id: None,
        operator: config.operators_for(channel).is_none(),
    }
}

/// Record that a budget refused or stopped the open turn of a chat.
pub fn note_budget_stop(channel: &str, chat_id: i64, message: &str) {
    if let Some(scope) = scopes().get(&(channel.to_string(), chat_id)) {
        *scope.budget_stop.lock().unwrap_or_else(|e| e.into_inner()) = Some(message.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_lives_as_long_as_its_guard() {
        let guard = enter(
            "webhook.t1",
            -9001,
            TurnScope {
                actor: TurnActor {
                    sender_id: Some("bob".into()),
                    operator: false,
                },
                ..Default::default()
            },
        );
        let config: Config = serde_yaml::from_str("{}").unwrap();
        assert!(!actor_for(&config, "webhook.t1", -9001).operator);
        note_budget_stop("webhook.t1", -9001, "over");
        assert_eq!(guard.budget_stop().as_deref(), Some("over"));
        drop(guard);
        assert!(current("webhook.t1", -9001).is_none());
        // No scope, no operator list: unrestricted.
        assert!(actor_for(&config, "webhook.t1", -9001).operator);
        // No scope, operator list configured: fail closed.
        let config: Config = serde_yaml::from_str("operators:\n  webhook.t1: [alice]\n").unwrap();
        assert!(!actor_for(&config, "webhook.t1", -9001).operator);
    }
}
