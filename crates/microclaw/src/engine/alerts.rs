//! The watchdog (1.4): alerts instead of limits.
//!
//! Work is not capped by step counts, token caps or wall-clock timeouts
//! (`budgets.*` remain as opt-in hard limits). Instead the watchdog reports
//! the extreme cases so a person can stop them:
//!
//! - one chat burning tokens fast (`alerts.tokens_per_minute`),
//! - all chats past a daily token or cost level (`alerts.daily_*`),
//! - a sub-agent run with no progress (`subagents.stall_timeout_secs`),
//! - a run repeating the same tool calls,
//! - runtime health: scheduler dead-letter growth, provider down, a
//!   supervised-loop restart storm, budget refusals.
//!
//! Every alert is stored (`alerts` table, counted while it repeats inside
//! `alerts.cooldown_secs`), handed to the host through
//! [`ChannelRegistry::dispatch_alert`] (the Server posts it to the chat and the
//! control chat with Stop / mute buttons), and POSTed to `alerts.webhook_url`
//! when one is set. `/alerts mute` silences a chat for the rest of the day.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tracing::{info, warn};

use crate::engine::config::{AlertsConfig, Config};
use crate::engine::internal::channels::channel_adapter::ChannelRegistry;
use crate::engine::internal::storage::db::{call_blocking, AlertDecision, Database, UsageWindow};
use crate::engine::runtime::AppState;

/// Alert classes. Stored as `alerts.kind` and sent as `class` to the webhook.
pub const CLASS_BURN_RATE: &str = "burn_rate";
pub const CLASS_DAILY_TOKENS: &str = "daily_tokens";
pub const CLASS_DAILY_COST: &str = "daily_cost";
pub const CLASS_STALLED: &str = "stalled";
pub const CLASS_LOOPING: &str = "looping";
pub const CLASS_DLQ_GROWTH: &str = "dlq_growth";
pub const CLASS_PROVIDER_DOWN: &str = "provider_down";
pub const CLASS_BUDGET_EXHAUSTION: &str = "budget_exhaustion";
pub const CLASS_RESTART_STORM: &str = "restart_storm";
pub const CLASS_MEMORY_STORE: &str = "memory_store";

/// Runtime meta key that mutes a chat's alerts until the stored local date
/// has passed. Chat 0 holds the global alerts.
pub fn mute_key(chat_id: i64) -> String {
    format!("alerts_muted:{chat_id}")
}

/// Turns refused because a budget was exhausted, since process start.
static BUDGET_REFUSALS: AtomicU64 = AtomicU64::new(0);

pub fn note_budget_refusal() {
    BUDGET_REFUSALS.fetch_add(1, Ordering::Relaxed);
}

pub fn budget_refusal_count() -> u64 {
    BUDGET_REFUSALS.load(Ordering::Relaxed)
}

/// When a run last made progress (a model reply or a finished tool call),
/// shared between the run and whoever watches it. While the run waits for
/// a person ([`ProgressStamp::hold`]) it counts as making progress.
#[derive(Clone, Debug)]
pub struct ProgressStamp(Arc<AtomicI64>, Arc<std::sync::atomic::AtomicUsize>);

impl Default for ProgressStamp {
    fn default() -> Self {
        Self::new()
    }
}

impl ProgressStamp {
    pub fn new() -> Self {
        Self(
            Arc::new(AtomicI64::new(chrono::Utc::now().timestamp())),
            Arc::default(),
        )
    }

    pub fn touch(&self) {
        self.0
            .store(chrono::Utc::now().timestamp(), Ordering::Relaxed);
    }

    /// Seconds since the last progress (0 while held).
    pub fn idle_secs(&self) -> u64 {
        if self.1.load(Ordering::Relaxed) > 0 {
            return 0;
        }
        (chrono::Utc::now().timestamp() - self.0.load(Ordering::Relaxed)).max(0) as u64
    }

    /// The run is waiting for a person (an approval): not stalled until the
    /// returned guard is dropped.
    pub fn hold(&self) -> ProgressHold {
        self.1.fetch_add(1, Ordering::Relaxed);
        ProgressHold(self.clone())
    }
}

/// See [`ProgressStamp::hold`].
pub struct ProgressHold(ProgressStamp);

impl Drop for ProgressHold {
    fn drop(&mut self) {
        self.0 .1.fetch_sub(1, Ordering::Relaxed);
        self.0.touch();
    }
}

/// One alert. `chat_id` 0 = not about one chat (runtime health, daily
/// totals): it goes to the control chat only.
#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    pub class: &'static str,
    pub chat_id: i64,
    pub run_id: Option<String>,
    /// English text.
    pub message: String,
    /// Chinese text, for chats that speak Chinese.
    pub message_zh: String,
}

impl Alert {
    pub fn global(class: &'static str, message: String, message_zh: String) -> Self {
        Self {
            class,
            chat_id: 0,
            run_id: None,
            message,
            message_zh,
        }
    }

    pub fn for_chat(
        class: &'static str,
        chat_id: i64,
        message: String,
        message_zh: String,
    ) -> Self {
        Self {
            class,
            chat_id,
            run_id: None,
            message,
            message_zh,
        }
    }

    pub fn with_run(mut self, run_id: impl Into<String>) -> Self {
        self.run_id = Some(run_id.into());
        self
    }

    /// Daily alerts are quiet until the next local day, not for the cooldown.
    fn is_daily(&self) -> bool {
        matches!(self.class, CLASS_DAILY_TOKENS | CLASS_DAILY_COST)
    }

    /// A stalled run: no progress for `idle_secs`.
    pub fn stalled(chat_id: i64, run_id: &str, idle_secs: u64, cancel_after_secs: u64) -> Self {
        Self::for_chat(
            CLASS_STALLED,
            chat_id,
            format!(
                "Sub-agent run {run_id} has made no progress for {} min. It will be stopped \
                 if nothing happens in the next {} min.",
                idle_secs / 60,
                cancel_after_secs.saturating_sub(idle_secs) / 60
            ),
            format!(
                "子任务 {run_id} 已经 {} 分钟没有进展。再过 {} 分钟仍无进展将自动停止。",
                idle_secs / 60,
                cancel_after_secs.saturating_sub(idle_secs) / 60
            ),
        )
        .with_run(run_id)
    }

    /// A run that repeated the same tool calls `times` times and was stopped.
    pub fn looping(chat_id: i64, run_id: Option<&str>, times: usize, calls: &str) -> Self {
        let alert = Self::for_chat(
            CLASS_LOOPING,
            chat_id,
            format!("A run repeated the same tool calls {times} times in a row and was stopped: {calls}"),
            format!("一次运行连续 {times} 次重复相同的工具调用，已停止：{calls}"),
        );
        match run_id {
            Some(run_id) => alert.with_run(run_id),
            None => alert,
        }
    }
}

/// Local calendar date in the configured timezone (`YYYY-MM-DD`).
pub fn local_date(config: &Config) -> String {
    let tz: chrono_tz::Tz = config.timezone.parse().unwrap_or(chrono_tz::UTC);
    chrono::Utc::now()
        .with_timezone(&tz)
        .date_naive()
        .to_string()
}

/// Whether `/alerts mute` silenced this chat for today.
pub async fn is_muted(config: &Config, db: Arc<Database>, chat_id: i64) -> bool {
    let key = mute_key(chat_id);
    let today = local_date(config);
    matches!(
        call_blocking(db, move |db| db.get_runtime_meta(&key)).await,
        Ok(Some(date)) if date == today
    )
}

/// Mute (`true`) or unmute a chat's alerts for the rest of the local day.
pub async fn set_muted(
    config: &Config,
    db: Arc<Database>,
    chat_id: i64,
    muted: bool,
) -> Result<(), String> {
    let key = mute_key(chat_id);
    let today = local_date(config);
    call_blocking(db, move |db| {
        if muted {
            db.set_runtime_meta(&key, &today)
        } else {
            db.delete_runtime_meta(&key).map(|_| ())
        }
    })
    .await
    .map_err(|e| e.to_string())
}

/// Record an alert and, unless it repeats inside its quiet window or the
/// chat muted alerts today, hand it to the host and the webhook. Returns the
/// stored decision (`None` when alerts are off or the store failed).
pub async fn raise(
    config: &Config,
    db: Arc<Database>,
    registry: Option<&ChannelRegistry>,
    alert: Alert,
) -> Option<AlertDecision> {
    warn!(
        class = alert.class,
        chat_id = alert.chat_id,
        run_id = alert.run_id.as_deref().unwrap_or(""),
        "watchdog: {}",
        alert.message
    );
    let cfg = &config.alerts;
    if !cfg.enabled {
        return None;
    }
    let now = chrono::Utc::now();
    let quiet_since = if alert.is_daily() {
        crate::engine::budget::day_start_utc(config)
    } else {
        (now - chrono::Duration::seconds(cfg.cooldown_secs.min(i64::MAX as u64) as i64))
            .to_rfc3339()
    };
    let now = now.to_rfc3339();
    let decision = {
        let alert = alert.clone();
        call_blocking(db.clone(), move |db| {
            db.record_alert(
                alert.class,
                alert.chat_id,
                alert.run_id.as_deref(),
                &alert.message,
                &now,
                &quiet_since,
            )
        })
        .await
    };
    let decision = match decision {
        Ok(decision) => decision,
        Err(e) => {
            warn!("watchdog: could not store alert: {e}");
            return None;
        }
    };
    if !decision.notify || is_muted(config, db.clone(), alert.chat_id).await {
        return Some(decision);
    }
    if !cfg.webhook_url.trim().is_empty() {
        post_webhook(cfg.webhook_url.clone(), db.clone(), alert.clone());
    }
    if let Some(registry) = registry {
        registry.dispatch_alert(alert, decision.count);
    }
    Some(decision)
}

/// POST one alert to the webhook in the background; every attempt goes to
/// the audit chain (`kind = "alert"`).
fn post_webhook(url: String, db: Arc<Database>, alert: Alert) {
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .user_agent(format!(
                "{}/alerts",
                crate::engine::http_client::default_llm_user_agent()
            ))
            .redirect(crate::engine::internal::tool_runtime::url_safety::ssrf_redirect_policy(3))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let body = json!({
            "source": "microclaw",
            "class": alert.class,
            "chat_id": alert.chat_id,
            "run_id": alert.run_id,
            "message": alert.message,
            "generated_at": chrono::Utc::now().to_rfc3339(),
        });
        let outcome = match client
            .post(&url)
            .json(&body)
            .timeout(Duration::from_secs(10))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => Ok(()),
            Ok(resp) => Err(format!("webhook returned HTTP {}", resp.status())),
            Err(err) => Err(format!("webhook POST failed: {err}")),
        };
        let (status, detail) = match &outcome {
            Ok(()) => ("sent".to_string(), alert.message.clone()),
            Err(err) => {
                warn!("alerts: {err} (class {})", alert.class);
                ("error".to_string(), format!("{}: {err}", alert.message))
            }
        };
        let class = alert.class;
        let _ = call_blocking(db, move |db| {
            db.log_audit_event("alert", "alerts_loop", class, None, &status, Some(&detail))
        })
        .await;
    });
}

/// One poll's worth of health numbers.
#[derive(Debug, Clone, Default)]
pub struct HealthSample {
    pub dlq_pending: i64,
    pub restarts_total: u64,
    pub budget_refusals: u64,
    pub provider_consecutive_failures: u64,
    pub provider_breaker_open: bool,
}

/// The previous sample, for deltas.
#[derive(Default)]
pub struct AlertLoopState {
    prev: Option<HealthSample>,
}

/// Consecutive provider failures that count as "provider down". Matches the
/// circuit-breaker threshold in `llm.rs`.
const PROVIDER_DOWN_FAILURES: u64 = 4;

/// Pure health policy: compare the current sample against the previous one.
/// The first poll only establishes a baseline. Repeats are counted by
/// [`raise`], not here.
pub fn evaluate_health(
    loop_state: &mut AlertLoopState,
    sample: &HealthSample,
    cfg: &AlertsConfig,
) -> Vec<Alert> {
    let Some(prev) = loop_state.prev.replace(sample.clone()) else {
        return Vec::new();
    };

    let mut alerts = Vec::new();
    if sample.dlq_pending > prev.dlq_pending {
        alerts.push(Alert::global(
            CLASS_DLQ_GROWTH,
            format!(
                "Scheduler dead-letter queue grew from {} to {} unreplayed entries.",
                prev.dlq_pending, sample.dlq_pending
            ),
            format!(
                "定时任务死信队列从 {} 条增加到 {} 条未重放。",
                prev.dlq_pending, sample.dlq_pending
            ),
        ));
    }
    if sample.provider_breaker_open
        || sample.provider_consecutive_failures >= PROVIDER_DOWN_FAILURES
    {
        let breaker = if sample.provider_breaker_open {
            ", circuit breaker open"
        } else {
            ""
        };
        alerts.push(Alert::global(
            CLASS_PROVIDER_DOWN,
            format!(
                "LLM provider is failing: {} consecutive failure(s){breaker}.",
                sample.provider_consecutive_failures
            ),
            format!(
                "模型服务连续失败 {} 次{}。",
                sample.provider_consecutive_failures,
                if sample.provider_breaker_open {
                    "，已熔断"
                } else {
                    ""
                }
            ),
        ));
    }
    if sample.budget_refusals > prev.budget_refusals {
        let n = sample.budget_refusals - prev.budget_refusals;
        alerts.push(Alert::global(
            CLASS_BUDGET_EXHAUSTION,
            format!("{n} turn(s) refused since the last check because a budget is exhausted."),
            format!("上次检查以来有 {n} 轮因预算用尽被拒绝。"),
        ));
    }
    let restart_delta = sample.restarts_total.saturating_sub(prev.restarts_total);
    if cfg.restart_storm_threshold > 0 && restart_delta >= cfg.restart_storm_threshold {
        alerts.push(Alert::global(
            CLASS_RESTART_STORM,
            format!("{restart_delta} supervised-loop restart(s) within one check interval."),
            format!("一个检查周期内后台循环重启了 {restart_delta} 次。"),
        ));
    }
    alerts
}

/// The window the burn rate is measured over: the poll interval, but never
/// less than a minute.
fn burn_window_secs(interval_secs: u64) -> u64 {
    interval_secs.max(60)
}

/// Token burn per chat over the last `interval_secs` (at least a minute)
/// and today's totals.
pub async fn usage_alerts(config: &Config, db: Arc<Database>, interval_secs: u64) -> Vec<Alert> {
    let cfg = &config.alerts;
    let mut alerts = Vec::new();
    // Usage is logged once per model call, when it ends. A window shorter
    // than a minute would scale one large call up (a 17k-token call inside a
    // 10 s window read as 100k tokens per minute), so never measure less.
    let interval_secs = burn_window_secs(interval_secs);
    if cfg.tokens_per_minute > 0 {
        let since =
            (chrono::Utc::now() - chrono::Duration::seconds(interval_secs as i64)).to_rfc3339();
        let chats = call_blocking(db.clone(), move |db| db.usage_top_chats(&since, 20))
            .await
            .unwrap_or_default();
        for chat in chats {
            let per_minute = chat.total_tokens.saturating_mul(60) / interval_secs as i64;
            if per_minute > cfg.tokens_per_minute {
                alerts.push(Alert::for_chat(
                    CLASS_BURN_RATE,
                    chat.chat_id,
                    format!(
                        "This chat is using about {} tokens per minute (alert level {}).",
                        crate::engine::budget::group_digits(per_minute),
                        crate::engine::budget::group_digits(cfg.tokens_per_minute)
                    ),
                    format!(
                        "这个聊天每分钟约消耗 {} token（报警线 {}）。",
                        crate::engine::budget::group_digits(per_minute),
                        crate::engine::budget::group_digits(cfg.tokens_per_minute)
                    ),
                ));
            }
        }
    }
    if cfg.daily_tokens > 0 || cfg.daily_cost_usd > 0.0 {
        let window = UsageWindow {
            chat_id: None,
            since: Some(crate::engine::budget::day_start_utc(config)),
            after_id: None,
        };
        if let Ok(totals) = crate::engine::budget::window_totals(config, db, window).await {
            let tokens = totals.total_tokens();
            if cfg.daily_tokens > 0 && tokens > cfg.daily_tokens {
                alerts.push(Alert::global(
                    CLASS_DAILY_TOKENS,
                    format!(
                        "Today's model usage is {} tokens (alert level {}).",
                        crate::engine::budget::group_digits(tokens),
                        crate::engine::budget::group_digits(cfg.daily_tokens)
                    ),
                    format!(
                        "今天已用 {} token（报警线 {}）。",
                        crate::engine::budget::group_digits(tokens),
                        crate::engine::budget::group_digits(cfg.daily_tokens)
                    ),
                ));
            }
            if cfg.daily_cost_usd > 0.0 && totals.cost_usd > cfg.daily_cost_usd {
                alerts.push(Alert::global(
                    CLASS_DAILY_COST,
                    format!(
                        "Today's model cost is {} (alert level {}).",
                        crate::engine::budget::format_usd(totals.cost_usd),
                        crate::engine::budget::format_usd(cfg.daily_cost_usd)
                    ),
                    format!(
                        "今天的模型费用已到 {}（报警线 {}）。",
                        crate::engine::budget::format_usd(totals.cost_usd),
                        crate::engine::budget::format_usd(cfg.daily_cost_usd)
                    ),
                ));
            }
        }
    }
    alerts
}

async fn gather_sample(state: &Arc<AppState>) -> HealthSample {
    let dlq_pending = call_blocking(state.db.clone(), |db| db.count_scheduled_task_dlq(false))
        .await
        .unwrap_or_else(|err| {
            warn!("alerts: failed to count scheduler DLQ: {err}");
            0
        });
    let restarts_total = crate::engine::supervision::restart_counts()
        .into_iter()
        .map(|(_, count)| count)
        .sum();
    let provider = crate::engine::llm::provider_failover_snapshot();
    HealthSample {
        dlq_pending,
        restarts_total,
        budget_refusals: budget_refusal_count(),
        provider_consecutive_failures: provider.consecutive_failures,
        provider_breaker_open: provider.breaker_open,
    }
}

/// One poll: health and usage. Returns how many alerts were raised.
pub async fn run_alerts_once(state: &Arc<AppState>, loop_state: &mut AlertLoopState) -> usize {
    let cfg = &state.config.alerts;
    let sample = gather_sample(state).await;
    let mut alerts = evaluate_health(loop_state, &sample, cfg);
    alerts.extend(usage_alerts(&state.config, state.db.clone(), cfg.interval_secs.max(10)).await);
    alerts.extend(memory_store_upkeep(state).await);
    let raised = alerts.len();
    for alert in alerts {
        raise(
            &state.config,
            state.db.clone(),
            Some(&state.channel_registry),
            alert,
        )
        .await;
    }
    // Keep a month of alert history.
    let cutoff = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339();
    let _ = call_blocking(state.db.clone(), move |db| db.prune_alerts(&cutoff)).await;
    raised
}

/// Memory store upkeep: when the store answers, write the queued memories;
/// when it does not, an alert. Only probes a remote store or a non-empty queue.
pub async fn memory_store_upkeep(state: &Arc<AppState>) -> Option<Alert> {
    let backend = &state.memory_backend;
    let queued = backend.queued_writes().await.unwrap_or(0);
    let name = backend.backend_name();
    if name == "sqlite" && queued == 0 {
        return None;
    }
    match backend.run_startup_health_check().await {
        Ok(()) => {
            if queued > 0 {
                if let Err(e) = backend.replay_queue().await {
                    warn!("memory store: replaying queued writes failed: {e}");
                }
            }
            None
        }
        Err(e) => Some(Alert::global(
            CLASS_MEMORY_STORE,
            format!(
                "The memory store ({name}) is unreachable: {e}. {queued} new memories are queued \
                 and written when it is back; replies go on without recalled memories."
            ),
            format!(
                "记忆库（{name}）连不上：{e}。已有 {queued} 条新记忆排队，恢复后自动写入；\
                 在此之前回复不带回忆。"
            ),
        )),
    }
}

/// Spawn the supervised watchdog loop. With `alerts.enabled: false` only the
/// memory store upkeep runs (queued memories still get written).
pub fn spawn_alerts(state: Arc<AppState>) {
    let cfg = state.config.alerts.clone();
    if !cfg.enabled {
        info!("alerts: disabled (alerts.enabled=false)");
        crate::engine::supervision::spawn_supervised("memory_store_upkeep", move || {
            let state = state.clone();
            async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(60));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    let _ = memory_store_upkeep(&state).await;
                }
            }
        });
        return;
    }
    crate::engine::supervision::spawn_supervised("alerts", move || {
        let state = state.clone();
        let interval_secs = cfg.interval_secs.max(10);
        async move {
            let mut loop_state = AlertLoopState::default();
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            info!("alerts: watchdog started (every {interval_secs}s)");
            loop {
                ticker.tick().await;
                run_alerts_once(&state, &mut loop_state).await;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> AlertsConfig {
        AlertsConfig::default()
    }

    #[test]
    fn burn_rate_is_never_measured_over_less_than_a_minute() {
        // One model call's usage is logged at once; a 10 s poll must not
        // extrapolate it to six times its size.
        assert_eq!(burn_window_secs(10), 60);
        assert_eq!(burn_window_secs(60), 60);
        assert_eq!(burn_window_secs(300), 300);
    }

    #[test]
    fn first_poll_is_baseline_only() {
        let mut state = AlertLoopState::default();
        let sample = HealthSample {
            dlq_pending: 10,
            provider_breaker_open: true,
            ..Default::default()
        };
        assert!(evaluate_health(&mut state, &sample, &cfg()).is_empty());
    }

    #[test]
    fn dlq_growth_and_budget_delta_alert() {
        let mut state = AlertLoopState::default();
        evaluate_health(&mut state, &HealthSample::default(), &cfg());
        let grown = HealthSample {
            dlq_pending: 3,
            budget_refusals: 2,
            ..Default::default()
        };
        let classes: Vec<_> = evaluate_health(&mut state, &grown, &cfg())
            .iter()
            .map(|a| a.class)
            .collect();
        assert_eq!(classes, vec![CLASS_DLQ_GROWTH, CLASS_BUDGET_EXHAUSTION]);
        // No further growth, no alert.
        assert!(evaluate_health(&mut state, &grown, &cfg()).is_empty());
    }

    #[test]
    fn provider_down_requires_breaker_or_threshold() {
        let mut state = AlertLoopState::default();
        evaluate_health(&mut state, &HealthSample::default(), &cfg());
        let flaky = HealthSample {
            provider_consecutive_failures: 2,
            ..Default::default()
        };
        assert!(evaluate_health(&mut state, &flaky, &cfg()).is_empty());
        let down = HealthSample {
            provider_consecutive_failures: PROVIDER_DOWN_FAILURES,
            ..Default::default()
        };
        let alerts = evaluate_health(&mut state, &down, &cfg());
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].class, CLASS_PROVIDER_DOWN);
        assert_eq!(alerts[0].chat_id, 0);
    }

    #[test]
    fn restart_storm_uses_delta_and_threshold() {
        let mut state = AlertLoopState::default();
        evaluate_health(
            &mut state,
            &HealthSample {
                restarts_total: 100,
                ..Default::default()
            },
            &cfg(),
        );
        let calm = HealthSample {
            restarts_total: 103,
            ..Default::default()
        };
        assert!(evaluate_health(&mut state, &calm, &cfg()).is_empty());
        let storm = HealthSample {
            restarts_total: 109,
            ..Default::default()
        };
        let alerts = evaluate_health(&mut state, &storm, &cfg());
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].class, CLASS_RESTART_STORM);
    }

    #[test]
    fn progress_stamp_counts_idle_seconds() {
        let stamp = ProgressStamp::new();
        assert!(stamp.idle_secs() <= 1);
        stamp
            .0
            .store(chrono::Utc::now().timestamp() - 120, Ordering::Relaxed);
        assert!(stamp.idle_secs() >= 119);
        stamp.touch();
        assert!(stamp.idle_secs() <= 1);
    }

    #[tokio::test]
    async fn raise_stores_counts_and_respects_mute() {
        let (db, dir) = crate::engine::internal::storage::db::test_support::test_db();
        let db = Arc::new(db);
        let config = crate::engine::config::test_prelude::test_config();
        let registry = ChannelRegistry::new();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = seen.clone();
        registry.set_alert_handler(Arc::new(move |alert: Alert, count| {
            sink.lock()
                .unwrap()
                .push((alert.class, alert.chat_id, count));
        }));

        let looping = || Alert::looping(5, Some("run-1"), 6, "bash(ls)");
        let first = raise(&config, db.clone(), Some(&registry), looping())
            .await
            .unwrap();
        assert!(first.notify);
        let second = raise(&config, db.clone(), Some(&registry), looping())
            .await
            .unwrap();
        assert!(!second.notify);
        assert_eq!(second.count, 2);
        assert_eq!(seen.lock().unwrap().len(), 1);

        // A muted chat still stores the alert but nobody is told.
        set_muted(&config, db.clone(), 6, true).await.unwrap();
        assert!(is_muted(&config, db.clone(), 6).await);
        let muted = raise(
            &config,
            db.clone(),
            Some(&registry),
            Alert::stalled(6, "run-2", 600, 1200),
        )
        .await
        .unwrap();
        assert!(muted.notify);
        assert_eq!(seen.lock().unwrap().len(), 1);
        set_muted(&config, db.clone(), 6, false).await.unwrap();
        assert!(!is_muted(&config, db.clone(), 6).await);

        let mut off = config.clone();
        off.alerts.enabled = false;
        assert!(raise(&off, db.clone(), Some(&registry), looping())
            .await
            .is_none());
        crate::engine::internal::storage::db::test_support::cleanup(&dir);
    }
}
