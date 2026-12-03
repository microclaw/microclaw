use super::*;

/// Opt-in post-edit self-recheck (one review pass after file-modifying
/// turns, before the reply finalizes).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SelfRecheckConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Custom prompt template; `{{USER}}` and `{{RESULT}}` placeholders are
    /// replaced with the original request and the draft reply.
    #[serde(default)]
    pub prompt: Option<String>,
}

pub(crate) fn default_token_budget_exempt_control_chats() -> bool {
    true
}

/// Per-chat token spend cap. Counters Hermes-style "week-3 bill" drift:
/// once a chat's rolling-24h total (input+output, all request kinds) hits
/// `daily_per_chat`, new turns are refused with a notice until usage rolls
/// out of the window. 0 (default) = unlimited; control chats exempt by
/// default so operators can always reach the bot.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenBudgetConfig {
    /// Total tokens (input+output) allowed per chat per rolling 24h. 0 = off.
    #[serde(default)]
    pub daily_per_chat: i64,
    #[serde(default = "default_token_budget_exempt_control_chats")]
    pub exempt_control_chats: bool,
}

impl Default for TokenBudgetConfig {
    fn default() -> Self {
        Self {
            daily_per_chat: 0,
            exempt_control_chats: default_token_budget_exempt_control_chats(),
        }
    }
}

impl TokenBudgetConfig {
    /// True when a chat that has already spent `used` tokens in the window
    /// must be refused a new turn.
    pub fn blocks(&self, is_control_chat: bool, used: i64) -> bool {
        if self.daily_per_chat <= 0 {
            return false;
        }
        if self.exempt_control_chats && is_control_chat {
            return false;
        }
        used >= self.daily_per_chat
    }
}

pub(crate) fn default_alerts_enabled() -> bool {
    true
}

pub(crate) fn default_alerts_interval_secs() -> u64 {
    60
}

pub(crate) fn default_alerts_cooldown_secs() -> u64 {
    3600
}

pub(crate) fn default_alerts_restart_storm_threshold() -> u64 {
    5
}

pub(crate) fn default_alerts_tokens_per_minute() -> i64 {
    300_000
}

pub(crate) fn default_alerts_daily_tokens() -> i64 {
    20_000_000
}

pub(crate) fn default_alerts_daily_cost_usd() -> f64 {
    20.0
}

/// The watchdog (1.4). Nothing here stops work by itself (`budgets.*` do
/// that): an alert goes to the chat it is about and to the control chat
/// (`task_failure_fallback_chat_id`, else the first control chat), with Stop
/// and "mute today" buttons where the channel has buttons, and to
/// `webhook_url` when one is set. Signals: one chat's token burn per minute,
/// all chats' tokens and cost per day, a sub-agent run without progress
/// (`subagents.stall_timeout_secs`), a run repeating the same tool calls,
/// and runtime health (scheduler dead-letter growth, provider down,
/// supervised-loop restart storm). `0` turns a threshold off. On by default.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlertsConfig {
    #[serde(default = "default_alerts_enabled")]
    pub enabled: bool,
    /// Optional webhook that also receives every alert (JSON body: class,
    /// chat_id, run_id, message, generated_at).
    #[serde(default)]
    pub webhook_url: String,
    /// Seconds between watchdog polls. Default: 60 (min 10).
    #[serde(default = "default_alerts_interval_secs")]
    pub interval_secs: u64,
    /// The same alert for the same chat is sent at most once per this many
    /// seconds; repeats in between are counted. Default: 3600.
    #[serde(default = "default_alerts_cooldown_secs")]
    pub cooldown_secs: u64,
    /// Supervised-loop restarts within one poll interval that count as a
    /// storm. Default: 5.
    #[serde(default = "default_alerts_restart_storm_threshold")]
    pub restart_storm_threshold: u64,
    /// One chat's model tokens within one poll interval, scaled to a minute
    /// (main turn and sub-agents together). Default: 300000.
    #[serde(default = "default_alerts_tokens_per_minute")]
    pub tokens_per_minute: i64,
    /// All chats together per calendar day (configured timezone). Default:
    /// 20000000.
    #[serde(default = "default_alerts_daily_tokens")]
    pub daily_tokens: i64,
    /// All chats together per day, for models with a known price. Default: 20.
    #[serde(default = "default_alerts_daily_cost_usd")]
    pub daily_cost_usd: f64,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: default_alerts_enabled(),
            webhook_url: String::new(),
            interval_secs: default_alerts_interval_secs(),
            cooldown_secs: default_alerts_cooldown_secs(),
            restart_storm_threshold: default_alerts_restart_storm_threshold(),
            tokens_per_minute: default_alerts_tokens_per_minute(),
            daily_tokens: default_alerts_daily_tokens(),
            daily_cost_usd: default_alerts_daily_cost_usd(),
        }
    }
}

pub(crate) fn default_trust_report_interval_days() -> u64 {
    7
}

/// Opt-in periodic "trust report": a digest of what the agent actually did
/// — task runs, contract verdicts, token spend, guardrail interventions,
/// delivery/recovery health — delivered to every control chat. OFF by
/// default. Built entirely from data MicroClaw already records (usage
/// ledger, contract events, tamper-evident audit chain), so enabling it
/// costs no extra LLM calls.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrustReportConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Days between reports. Default: 7.
    #[serde(default = "default_trust_report_interval_days")]
    pub interval_days: u64,
}

impl Default for TrustReportConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_days: default_trust_report_interval_days(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_budget_disabled_never_blocks() {
        let cfg = TokenBudgetConfig::default();
        assert!(!cfg.blocks(false, i64::MAX));
        assert!(!cfg.blocks(true, i64::MAX));
    }

    #[test]
    fn token_budget_blocks_at_cap_but_exempts_control_chats() {
        let cfg = TokenBudgetConfig {
            daily_per_chat: 1000,
            exempt_control_chats: true,
        };
        assert!(!cfg.blocks(false, 999));
        assert!(cfg.blocks(false, 1000));
        assert!(cfg.blocks(false, 5000));
        // Control chat exempt by default
        assert!(!cfg.blocks(true, 5000));
        // ...unless exemption is turned off
        let strict = TokenBudgetConfig {
            daily_per_chat: 1000,
            exempt_control_chats: false,
        };
        assert!(strict.blocks(true, 1000));
    }
}
