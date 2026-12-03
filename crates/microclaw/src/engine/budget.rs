//! Usage accounting for the 1.1 usage footer and budgets: token totals and
//! estimated cost of a window of `llm_usage_logs`, the budget checks run
//! before a turn and at every iteration boundary, the footer line and the
//! `/usage` report.

use std::sync::Arc;

use crate::engine::config::{Config, UsageFooterMode, UserMessageLanguage};
use crate::engine::internal::storage::db::{call_blocking, Database, UsageBucket, UsageWindow};
use crate::engine::turn_scope::TurnScope;

/// Token totals of a usage window and their estimated cost.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UsageTotals {
    pub requests: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    /// Estimated cost of the priced part.
    pub cost_usd: f64,
    /// Tokens of models without a known price (not in `cost_usd`).
    pub unpriced_tokens: i64,
}

impl UsageTotals {
    pub fn total_tokens(&self) -> i64 {
        self.input_tokens + self.output_tokens
    }

    /// Whether every request in the window had a known price.
    pub fn fully_priced(&self) -> bool {
        self.unpriced_tokens == 0
    }

    pub fn from_buckets(config: &Config, buckets: &[UsageBucket]) -> Self {
        let mut out = Self::default();
        for b in buckets {
            out.requests += b.requests;
            out.input_tokens += b.input_tokens;
            out.output_tokens += b.output_tokens;
            out.cached_tokens += b.cache_read_tokens;
            match config.resolve_model_price(&b.provider, &b.model) {
                Some(price) => {
                    out.cost_usd +=
                        price.cost_usd(b.input_tokens, b.output_tokens, b.cache_read_tokens)
                }
                None => out.unpriced_tokens += b.input_tokens + b.output_tokens,
            }
        }
        out
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "requests": self.requests,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cached_tokens": self.cached_tokens,
            "total_tokens": self.total_tokens(),
            "cost_usd": if self.requests > 0 && self.unpriced_tokens < self.total_tokens() {
                serde_json::json!(round_cost(self.cost_usd))
            } else {
                serde_json::Value::Null
            },
            "fully_priced": self.fully_priced(),
        })
    }
}

fn round_cost(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

/// Add up a usage window.
pub async fn window_totals(
    config: &Config,
    db: Arc<Database>,
    window: UsageWindow,
) -> Result<UsageTotals, String> {
    let buckets = call_blocking(db, move |db| db.usage_buckets(&window))
        .await
        .map_err(|e| e.to_string())?;
    Ok(UsageTotals::from_buckets(config, &buckets))
}

/// Highest usage row id (a turn's usage is everything after it).
pub async fn usage_watermark(db: Arc<Database>) -> i64 {
    call_blocking(db, |db| db.llm_usage_watermark())
        .await
        .unwrap_or(0)
}

/// Midnight today in the configured timezone, as an RFC 3339 UTC string.
pub fn day_start_utc(config: &Config) -> String {
    let tz: chrono_tz::Tz = config.timezone.parse().unwrap_or(chrono_tz::UTC);
    let now = chrono::Utc::now().with_timezone(&tz);
    let midnight = now
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .and_then(|naive| naive.and_local_timezone(tz).earliest())
        .map(|t| t.with_timezone(&chrono::Utc))
        .unwrap_or_else(|| chrono::Utc::now() - chrono::Duration::hours(24));
    midnight.to_rfc3339()
}

fn session_key(chat_id: i64) -> String {
    format!("usage_session_start:{chat_id}")
}

/// Usage-row watermark where the chat's current session started. A chat
/// without a stored session (new, or after `/reset`) starts a new one now.
async fn session_watermark(db: Arc<Database>, chat_id: i64, restart_if_new: bool) -> i64 {
    call_blocking(db, move |db| {
        let key = session_key(chat_id);
        let stored = db
            .get_runtime_meta(&key)?
            .and_then(|v| v.parse::<i64>().ok());
        let fresh = restart_if_new && !db.session_exists(chat_id)?;
        match stored {
            Some(mark) if !fresh => Ok(mark),
            _ => {
                let mark = db.llm_usage_watermark()?;
                db.set_runtime_meta(&key, &mark.to_string())?;
                Ok::<_, crate::protocol::error::MicroClawError>(mark)
            }
        }
    })
    .await
    .unwrap_or(0)
}

/// When a budget is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetPhase {
    /// Before the turn starts: refuse it.
    BeforeTurn,
    /// At an iteration boundary: stop it.
    MidTurn,
}

/// One limit and how far usage is.
#[derive(Clone, Debug, PartialEq)]
pub struct BudgetLine {
    /// `daily`, `chat_daily`, `session`, `turn` or `task_run`.
    pub scope: &'static str,
    /// `tokens` or `cost_usd`.
    pub unit: &'static str,
    pub used: f64,
    pub limit: f64,
}

impl BudgetLine {
    pub fn exceeded(&self) -> bool {
        self.limit > 0.0 && self.used >= self.limit
    }

    pub fn remaining(&self) -> f64 {
        (self.limit - self.used).max(0.0)
    }

    fn describe(&self) -> String {
        let what = match self.scope {
            "daily" => "daily budget (all chats)",
            "chat_daily" => "daily budget for this chat",
            "session" => "budget for this session",
            "turn" => "budget for one turn",
            _ => "budget for this task run",
        };
        format!(
            "{what}: {} of {} used",
            fmt_amount(self.unit, self.used),
            fmt_amount(self.unit, self.limit)
        )
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "scope": self.scope,
            "unit": self.unit,
            "used": if self.unit == "tokens" { serde_json::json!(self.used as i64) } else { serde_json::json!(round_cost(self.used)) },
            "limit": if self.unit == "tokens" { serde_json::json!(self.limit as i64) } else { serde_json::json!(self.limit) },
            "remaining": if self.unit == "tokens" { serde_json::json!(self.remaining() as i64) } else { serde_json::json!(round_cost(self.remaining())) },
            "exceeded": self.exceeded(),
        })
    }
}

fn fmt_amount(unit: &str, v: f64) -> String {
    if unit == "tokens" {
        group_digits(v as i64)
    } else {
        format_usd(v)
    }
}

/// `12345` → `12,345`.
pub fn group_digits(n: i64) -> String {
    let s = n.abs().to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 {
        format!("-{out}")
    } else {
        out
    }
}

/// Dollars with enough precision for small per-turn amounts.
pub fn format_usd(v: f64) -> String {
    if v >= 1.0 {
        format!("${v:.2}")
    } else if v >= 0.01 {
        format!("${v:.3}")
    } else {
        format!("${v:.4}")
    }
}

/// Every configured limit that applies to a turn in this chat, with current
/// usage. `scope` narrows the task-run limit (only a task run has one).
pub async fn budget_lines(
    config: &Config,
    db: Arc<Database>,
    chat_id: Option<i64>,
    scope: Option<&TurnScope>,
    phase: BudgetPhase,
) -> Vec<BudgetLine> {
    let b = &config.budgets;
    let mut lines = Vec::new();
    if !b.any() {
        return lines;
    }
    let day = day_start_utc(config);
    let mut push = |scope: &'static str, totals: &UsageTotals, tokens: i64, cost: f64| {
        if tokens > 0 {
            lines.push(BudgetLine {
                scope,
                unit: "tokens",
                used: totals.total_tokens() as f64,
                limit: tokens as f64,
            });
        }
        if cost > 0.0 {
            lines.push(BudgetLine {
                scope,
                unit: "cost_usd",
                used: totals.cost_usd,
                limit: cost,
            });
        }
    };
    if b.daily_tokens > 0 || b.daily_cost_usd > 0.0 {
        if let Ok(t) = window_totals(
            config,
            db.clone(),
            UsageWindow {
                since: Some(day.clone()),
                ..Default::default()
            },
        )
        .await
        {
            push("daily", &t, b.daily_tokens, b.daily_cost_usd);
        }
    }
    let Some(chat_id) = chat_id else {
        return lines;
    };
    let exempt = b.exempt_control_chats && config.is_control_chat(chat_id);
    if !exempt && (b.per_chat_daily_tokens > 0 || b.per_chat_daily_cost_usd > 0.0) {
        if let Ok(t) = window_totals(
            config,
            db.clone(),
            UsageWindow {
                chat_id: Some(chat_id),
                since: Some(day.clone()),
                ..Default::default()
            },
        )
        .await
        {
            push(
                "chat_daily",
                &t,
                b.per_chat_daily_tokens,
                b.per_chat_daily_cost_usd,
            );
        }
    }
    let task_id = scope.and_then(|s| s.task_id);
    if !exempt && task_id.is_none() && (b.per_session_tokens > 0 || b.per_session_cost_usd > 0.0) {
        let mark = session_watermark(db.clone(), chat_id, phase == BudgetPhase::BeforeTurn).await;
        if let Ok(t) = window_totals(
            config,
            db.clone(),
            UsageWindow {
                chat_id: Some(chat_id),
                after_id: Some(mark),
                ..Default::default()
            },
        )
        .await
        {
            push("session", &t, b.per_session_tokens, b.per_session_cost_usd);
        }
    }
    if let (None, Some(scope)) = (task_id, scope) {
        if !exempt && (b.per_turn_tokens > 0 || b.per_turn_cost_usd > 0.0) {
            if let Ok(t) = window_totals(
                config,
                db.clone(),
                UsageWindow {
                    chat_id: Some(chat_id),
                    after_id: Some(scope.usage_watermark),
                    ..Default::default()
                },
            )
            .await
            {
                push("turn", &t, b.per_turn_tokens, b.per_turn_cost_usd);
            }
        }
    }
    if let (Some(_), Some(scope)) = (task_id, scope) {
        if b.per_task_run_tokens > 0 || b.per_task_run_cost_usd > 0.0 {
            if let Ok(t) = window_totals(
                config,
                db.clone(),
                UsageWindow {
                    chat_id: Some(chat_id),
                    after_id: Some(scope.usage_watermark),
                    ..Default::default()
                },
            )
            .await
            {
                push(
                    "task_run",
                    &t,
                    b.per_task_run_tokens,
                    b.per_task_run_cost_usd,
                );
            }
        }
    }
    lines
}

/// Prefix of every budget refusal or stop message (stable; callers match it).
pub const BUDGET_MESSAGE_PREFIX: &str = "[budget] ";

/// The message for a crossed limit.
pub fn budget_message(lang: UserMessageLanguage, line: &BudgetLine, phase: BudgetPhase) -> String {
    let en = match phase {
        BudgetPhase::BeforeTurn => format!(
            "Usage limit reached, so I'm not starting this turn — {}.",
            line.describe()
        ),
        BudgetPhase::MidTurn => format!(
            "I stopped here because a usage limit was reached during this turn — {}.",
            line.describe()
        ),
    };
    let zh = match phase {
        BudgetPhase::BeforeTurn => "已达到用量上限，本轮不再开始。",
        BudgetPhase::MidTurn => "本轮执行中达到用量上限，已在此停止。",
    };
    let body = match lang {
        UserMessageLanguage::Zh => format!("{zh}（{}）", line.describe()),
        UserMessageLanguage::Bilingual => format!("{en}\n{zh}"),
        _ => en,
    };
    format!("{BUDGET_MESSAGE_PREFIX}{body}")
}

/// The first crossed limit for a turn in this chat, as the message to show.
pub async fn check(
    config: &Config,
    db: Arc<Database>,
    chat_id: i64,
    scope: Option<&TurnScope>,
    phase: BudgetPhase,
) -> Option<String> {
    if !config.budgets.any() {
        return None;
    }
    let lines = budget_lines(config, db.clone(), Some(chat_id), scope, phase).await;
    let line = lines.iter().find(|l| l.exceeded())?;
    let lang = crate::engine::messages::chat_language(config, db, chat_id).await;
    Some(budget_message(lang, line, phase))
}

/// The agent loop's budget check: the open turn scope of the chat (if any)
/// decides the task-run limit; a crossed limit is noted on the scope (the
/// scheduler reads it) and in the audit trail, and its message returned.
pub async fn check_turn(
    state: &crate::engine::runtime::AppState,
    channel: &str,
    chat_id: i64,
    phase: BudgetPhase,
) -> Option<String> {
    let scope = crate::engine::turn_scope::current(channel, chat_id);
    if phase == BudgetPhase::BeforeTurn && scope.as_ref().is_none_or(|s| s.task_id.is_none()) {
        // Mark where the chat's session starts even without a session budget,
        // so `/usage` can report "this session" from the first turn on.
        session_watermark(state.db.clone(), chat_id, true).await;
    }
    if !state.config.budgets.any() {
        return None;
    }
    let text = check(
        &state.config,
        state.db.clone(),
        chat_id,
        scope.as_ref(),
        phase,
    )
    .await?;
    tracing::warn!(chat_id, channel, ?phase, "budget limit reached: {text}");
    crate::engine::turn_scope::note_budget_stop(channel, chat_id, &text);
    crate::engine::alerts::note_budget_refusal();
    if state.config.tool_audit.enabled {
        let record = crate::engine::internal::storage::db::ToolCallAuditRecord {
            channel: channel.to_string(),
            chat_id,
            session_key: Some(format!("{channel}:{chat_id}")),
            sender_id: scope.as_ref().and_then(|s| s.actor.sender_id.clone()),
            principal: if scope.as_ref().is_some_and(|s| s.task_id.is_some()) {
                "scheduler".into()
            } else {
                "main".into()
            },
            tool: "(turn)".into(),
            risk: "low".into(),
            outcome: "budget".into(),
            detail: Some(text.clone()),
            ..Default::default()
        };
        let _ = call_blocking(state.db.clone(), move |db| {
            db.record_tool_call_audit(&record)
        })
        .await;
    }
    Some(text)
}

/// The footer line for a finished turn, or `None` when the mode is off or
/// the turn used no model.
pub fn footer_line(mode: UsageFooterMode, totals: &UsageTotals) -> Option<String> {
    if mode == UsageFooterMode::Off || totals.requests == 0 {
        return None;
    }
    let mut line = format!(
        "{} in · {} out",
        group_digits(totals.input_tokens),
        group_digits(totals.output_tokens)
    );
    if totals.cached_tokens > 0 {
        line.push_str(&format!(" · {} cached", group_digits(totals.cached_tokens)));
    }
    line.push_str(" tokens");
    if mode == UsageFooterMode::Cost && totals.unpriced_tokens < totals.total_tokens() {
        let approx = if totals.fully_priced() { "≈" } else { "≥" };
        line.push_str(&format!(" · {approx} {}", format_usd(totals.cost_usd)));
    }
    Some(line)
}

/// The footer appended to a reply text: a blank line, then the usage line
/// in italics-free plain text so every channel renders it.
pub fn append_footer(reply: &str, footer: &str) -> String {
    format!("{}\n\n— {footer}", reply.trim_end())
}

/// Usage of the turn that started after `watermark` in a chat, for the
/// footer (every model call of the turn in the chat, sub-agents included).
pub async fn turn_footer(
    config: &Config,
    db: Arc<Database>,
    channel: &str,
    chat_id: i64,
    watermark: i64,
) -> Option<(String, UsageTotals)> {
    let mode = config.usage_footer_for(channel);
    if mode == UsageFooterMode::Off {
        return None;
    }
    let totals = window_totals(
        config,
        db,
        UsageWindow {
            chat_id: Some(chat_id),
            after_id: Some(watermark),
            ..Default::default()
        },
    )
    .await
    .ok()?;
    footer_line(mode, &totals).map(|line| (line, totals))
}

/// The `/usage` chat command: today across all chats, today in this chat,
/// this session, and what is left of every configured limit.
pub async fn usage_report(config: &Config, db: Arc<Database>, chat_id: i64) -> String {
    let day = day_start_utc(config);
    let fmt = |t: &UsageTotals| {
        let mut s = format!(
            "{} tokens ({} in / {} out",
            group_digits(t.total_tokens()),
            group_digits(t.input_tokens),
            group_digits(t.output_tokens)
        );
        if t.cached_tokens > 0 {
            s.push_str(&format!(" / {} cached", group_digits(t.cached_tokens)));
        }
        s.push(')');
        if t.requests > 0 && t.unpriced_tokens < t.total_tokens() {
            let approx = if t.fully_priced() { "≈" } else { "≥" };
            s.push_str(&format!(", {approx} {}", format_usd(t.cost_usd)));
        }
        s
    };
    let today_all = window_totals(
        config,
        db.clone(),
        UsageWindow {
            since: Some(day.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap_or_default();
    let today_chat = window_totals(
        config,
        db.clone(),
        UsageWindow {
            chat_id: Some(chat_id),
            since: Some(day),
            ..Default::default()
        },
    )
    .await
    .unwrap_or_default();
    let mark = session_watermark(db.clone(), chat_id, false).await;
    let session = window_totals(
        config,
        db.clone(),
        UsageWindow {
            chat_id: Some(chat_id),
            after_id: Some(mark),
            ..Default::default()
        },
    )
    .await
    .unwrap_or_default();
    let mut out = format!(
        "Usage\nToday (all chats): {}\nToday (this chat): {}\nThis session: {}",
        fmt(&today_all),
        fmt(&today_chat),
        fmt(&session)
    );
    let lines = budget_lines(config, db, Some(chat_id), None, BudgetPhase::MidTurn).await;
    if lines.is_empty() {
        out.push_str("\nBudgets: none configured");
    } else {
        out.push_str("\nBudgets:");
        for l in &lines {
            let label = match l.scope {
                "daily" => "daily (all chats)",
                "chat_daily" => "daily (this chat)",
                "session" => "this session",
                "turn" => "per turn",
                _ => "per task run",
            };
            out.push_str(&format!(
                "\n- {label}: {} left of {}{}",
                fmt_amount(l.unit, l.remaining()),
                fmt_amount(l.unit, l.limit),
                if l.exceeded() { " (reached)" } else { "" }
            ));
        }
        if config.budgets.per_task_run_tokens > 0 || config.budgets.per_task_run_cost_usd > 0.0 {
            let mut parts = Vec::new();
            if config.budgets.per_task_run_tokens > 0 {
                parts.push(format!(
                    "{} tokens",
                    group_digits(config.budgets.per_task_run_tokens)
                ));
            }
            if config.budgets.per_task_run_cost_usd > 0.0 {
                parts.push(format_usd(config.budgets.per_task_run_cost_usd));
            }
            out.push_str(&format!(
                "\n- each scheduled task run: {}",
                parts.join(" / ")
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::internal::storage::db::test_support::*;

    fn config(yaml: &str) -> Config {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn footer_shows_tokens_and_cost_only_when_priced() {
        let mut t = UsageTotals {
            requests: 2,
            input_tokens: 12_345,
            output_tokens: 678,
            cached_tokens: 10_000,
            cost_usd: 0.00123,
            unpriced_tokens: 0,
        };
        assert_eq!(footer_line(UsageFooterMode::Off, &t), None);
        assert_eq!(
            footer_line(UsageFooterMode::Tokens, &t).unwrap(),
            "12,345 in · 678 out · 10,000 cached tokens"
        );
        assert_eq!(
            footer_line(UsageFooterMode::Cost, &t).unwrap(),
            "12,345 in · 678 out · 10,000 cached tokens · ≈ $0.0012"
        );
        t.unpriced_tokens = t.total_tokens();
        t.cost_usd = 0.0;
        assert_eq!(
            footer_line(UsageFooterMode::Cost, &t).unwrap(),
            "12,345 in · 678 out · 10,000 cached tokens",
            "unknown model: tokens only"
        );
        assert!(append_footer("hi\n", "x").ends_with("hi\n\n— x"));
    }

    #[tokio::test]
    async fn chat_daily_and_task_budgets_are_enforced() {
        let (db, dir) = test_db();
        let db = Arc::new(db);
        let cfg = config(
            "budgets:\n  per_chat_daily_tokens: 100\n  per_task_run_tokens: 50\nmodel_prices:\n  - model: m\n    input_per_million_usd: 1\n    output_per_million_usd: 1\n",
        );
        assert!(check(&cfg, db.clone(), 5, None, BudgetPhase::BeforeTurn)
            .await
            .is_none());
        let mark = db.llm_usage_watermark().unwrap();
        db.log_llm_usage(5, "web", "p", "m", 40, 20, "agent_loop")
            .unwrap();
        let task = TurnScope {
            task_id: Some(1),
            usage_watermark: mark,
            ..Default::default()
        };
        let msg = check(&cfg, db.clone(), 5, Some(&task), BudgetPhase::MidTurn)
            .await
            .unwrap();
        assert!(msg.starts_with(BUDGET_MESSAGE_PREFIX));
        assert!(msg.contains("task run"), "{msg}");
        db.log_llm_usage(5, "web", "p", "m", 40, 20, "agent_loop")
            .unwrap();
        let msg = check(&cfg, db.clone(), 5, None, BudgetPhase::BeforeTurn)
            .await
            .unwrap();
        assert!(msg.contains("this chat"), "{msg}");
        // Another chat is untouched.
        assert!(check(&cfg, db.clone(), 6, None, BudgetPhase::BeforeTurn)
            .await
            .is_none());
        let report = usage_report(&cfg, db.clone(), 5).await;
        assert!(report.contains("Today (this chat): 120 tokens"), "{report}");
        assert!(report.contains("(reached)"), "{report}");
        cleanup(&dir);
    }

    #[tokio::test]
    async fn session_budget_restarts_after_reset() {
        let (db, dir) = test_db();
        let db = Arc::new(db);
        let cfg = config("budgets:\n  per_session_tokens: 10\n");
        assert!(check(&cfg, db.clone(), 9, None, BudgetPhase::BeforeTurn)
            .await
            .is_none());
        db.save_session(9, "[]").unwrap();
        db.log_llm_usage(9, "web", "p", "m", 20, 0, "agent_loop")
            .unwrap();
        assert!(check(&cfg, db.clone(), 9, None, BudgetPhase::BeforeTurn)
            .await
            .is_some());
        db.delete_session(9).unwrap();
        assert!(check(&cfg, db.clone(), 9, None, BudgetPhase::BeforeTurn)
            .await
            .is_none());
        cleanup(&dir);
    }

    #[tokio::test]
    async fn usage_report_counts_the_session_without_a_session_budget() {
        let (db, dir) = test_db();
        let db = Arc::new(db);
        let cfg = config("");
        // What check_turn does before every turn, budgets or not.
        session_watermark(db.clone(), 11, true).await;
        db.save_session(11, "[]").unwrap();
        db.log_llm_usage(11, "telegram", "p", "m", 30, 5, "agent_loop")
            .unwrap();
        let report = usage_report(&cfg, db.clone(), 11).await;
        assert!(report.contains("This session: 35 tokens"), "{report}");
        cleanup(&dir);
    }

    #[test]
    fn digits_and_dollars() {
        assert_eq!(group_digits(0), "0");
        assert_eq!(group_digits(1_234_567), "1,234,567");
        assert_eq!(format_usd(0.00042), "$0.0004");
        assert_eq!(format_usd(0.5), "$0.500");
        assert_eq!(format_usd(12.0), "$12.00");
    }
}
