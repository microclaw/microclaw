//! 1.1 usage and audit routes: `GET /api/v1/usage/summary` (today's usage,
//! the busiest chats and every configured budget with what is left) and
//! `GET /api/v1/audit/tool-calls` (the per-tool-call audit trail).

use super::*;
use microclaw::engine::budget::{self, BudgetPhase, UsageTotals};
use microclaw::engine::storage::db::{ToolCallAuditQuery, UsageWindow};

#[derive(Debug, Deserialize, Default)]
pub(crate) struct UsageSummaryQuery {
    /// Narrow the per-chat lines to one chat (also accepts a session key).
    pub(crate) session_key: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct ToolAuditQueryParams {
    pub(crate) sender: Option<String>,
    pub(crate) tool: Option<String>,
    pub(crate) outcome: Option<String>,
    pub(crate) channel: Option<String>,
    pub(crate) chat_id: Option<i64>,
    /// RFC 3339 lower bound (inclusive).
    pub(crate) since: Option<String>,
    /// RFC 3339 upper bound (exclusive).
    pub(crate) until: Option<String>,
    /// Page backwards from this row id.
    pub(crate) before_id: Option<i64>,
    pub(crate) limit: Option<usize>,
}

fn parse_bound(value: Option<String>, name: &str) -> Result<Option<String>, (StatusCode, String)> {
    match value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        None => Ok(None),
        Some(v) => chrono::DateTime::parse_from_rfc3339(&v)
            .map(|t| Some(t.with_timezone(&chrono::Utc).to_rfc3339()))
            .map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("{name} must be an RFC 3339 timestamp"),
                )
            }),
    }
}

pub(crate) async fn api_usage_summary(
    headers: HeaderMap,
    State(state): State<WebState>,
    Query(query): Query<UsageSummaryQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    require_scope(&state, &headers, AuthScope::Read).await?;
    let config = &state.app_state.config;
    let db = state.app_state.db.clone();
    let day = budget::day_start_utc(config);

    let today = budget::window_totals(
        config,
        db.clone(),
        UsageWindow {
            since: Some(day.clone()),
            ..Default::default()
        },
    )
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let chat_id = match query
        .session_key
        .as_deref()
        .filter(|k| !k.trim().is_empty())
    {
        Some(key) => {
            // A session that has no chat yet simply has no per-chat lines.
            let key = normalize_session_key(Some(key));
            resolve_chat_id_for_session_key_read(&state, &key)
                .await
                .ok()
        }
        None => None,
    };
    let chat_today = match chat_id {
        Some(id) => Some(
            budget::window_totals(
                config,
                db.clone(),
                UsageWindow {
                    chat_id: Some(id),
                    since: Some(day.clone()),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?,
        ),
        None => None,
    };

    let since = day.clone();
    let top = call_blocking(db.clone(), move |db| db.usage_top_chats(&since, 5))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let lines = budget::budget_lines(config, db.clone(), chat_id, None, BudgetPhase::MidTurn).await;
    let since = day.clone();
    let outcomes = call_blocking(db, move |db| db.count_tool_call_outcomes_since(&since))
        .await
        .unwrap_or_default();

    let b = &config.budgets;
    Ok(Json(json!({
        "ok": true,
        "day_start": day,
        "timezone": config.timezone,
        "usage_footer": config.usage_footer,
        "today": today.to_json(),
        "chat": chat_id.map(|id| json!({
            "chat_id": id,
            "today": chat_today.unwrap_or_else(UsageTotals::default).to_json(),
        })),
        "top_chats": top.into_iter().map(|chat| json!({
            "chat_id": chat.chat_id,
            "title": chat.title,
            "channel": chat.channel,
            "total_tokens": chat.total_tokens,
        })).collect::<Vec<_>>(),
        "budgets": {
            "configured": b.any(),
            "limits": {
                "daily_tokens": b.daily_tokens,
                "daily_cost_usd": b.daily_cost_usd,
                "per_chat_daily_tokens": b.per_chat_daily_tokens,
                "per_chat_daily_cost_usd": b.per_chat_daily_cost_usd,
                "per_session_tokens": b.per_session_tokens,
                "per_session_cost_usd": b.per_session_cost_usd,
                "per_turn_tokens": b.per_turn_tokens,
                "per_turn_cost_usd": b.per_turn_cost_usd,
                "per_task_run_tokens": b.per_task_run_tokens,
                "per_task_run_cost_usd": b.per_task_run_cost_usd,
            },
            "lines": lines.iter().map(|l| l.to_json()).collect::<Vec<_>>(),
        },
        "tool_calls_today": outcomes.into_iter().map(|(outcome, count)| json!({
            "outcome": outcome,
            "count": count,
        })).collect::<Vec<_>>(),
    })))
}

pub(crate) async fn api_audit_tool_calls(
    headers: HeaderMap,
    State(state): State<WebState>,
    Query(query): Query<ToolAuditQueryParams>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    require_scope(&state, &headers, AuthScope::Admin).await?;
    let filter = ToolCallAuditQuery {
        sender_id: query.sender.map(|v| v.trim().to_string()),
        tool: query.tool.map(|v| v.trim().to_string()),
        outcome: query.outcome.map(|v| v.trim().to_string()),
        channel: query.channel.map(|v| v.trim().to_string()),
        chat_id: query.chat_id,
        since: parse_bound(query.since, "since")?,
        until: parse_bound(query.until, "until")?,
        before_id: query.before_id,
        limit: query.limit.unwrap_or(100).clamp(1, 500),
    };
    let limit = filter.limit;
    let rows = call_blocking(state.app_state.db.clone(), move |db| {
        db.list_tool_call_audit(&filter)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let next_before_id = (rows.len() == limit)
        .then(|| rows.last().map(|r| r.id))
        .flatten();
    Ok(Json(json!({
        "ok": true,
        "retention_days": state.app_state.config.tool_audit.retention_days,
        "enabled": state.app_state.config.tool_audit.enabled,
        "calls": rows.iter().map(|r| json!({
            "id": r.id,
            "created_at": r.created_at,
            "channel": r.channel,
            "chat_id": r.chat_id,
            "session_key": r.session_key,
            "sender_id": r.sender_id,
            "principal": r.principal,
            "tool": r.tool,
            "risk": r.risk,
            "outcome": r.outcome,
            "detail": r.detail,
            "duration_ms": r.duration_ms,
        })).collect::<Vec<_>>(),
        "next_before_id": next_before_id,
    })))
}

#[derive(Debug, Deserialize)]
pub(crate) struct AlertsQueryParams {
    pub chat_id: Option<i64>,
    pub limit: Option<usize>,
}

/// `GET /api/v1/alerts` (1.4): watchdog alerts, most recent first.
pub(crate) async fn api_alerts(
    headers: HeaderMap,
    State(state): State<WebState>,
    Query(query): Query<AlertsQueryParams>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    require_scope(&state, &headers, AuthScope::Admin).await?;
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let chat_id = query.chat_id;
    let rows = call_blocking(state.app_state.db.clone(), move |db| {
        db.list_alerts(chat_id, limit)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let cfg = &state.app_state.config.alerts;
    Ok(Json(json!({
        "ok": true,
        "enabled": cfg.enabled,
        "thresholds": {
            "tokens_per_minute": cfg.tokens_per_minute,
            "daily_tokens": cfg.daily_tokens,
            "daily_cost_usd": cfg.daily_cost_usd,
            "stall_timeout_secs": state.app_state.config.subagents.stall_timeout_secs,
            "cooldown_secs": cfg.cooldown_secs,
        },
        "alerts": rows,
    })))
}
