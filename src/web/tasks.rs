//! Scheduled-task management endpoints for the web panel.
//!
//! Read side exposes the same lifecycle picture as the `list_scheduled_tasks`
//! chat tool (cadence description, run progress, deadline, contract flag,
//! humanized countdown); write side supports pause / resume / cancel with
//! explicit status-transition validation so the panel can never wedge the
//! scheduler into an unknown state.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::web::{middleware::AuthScope, require_scope, WebState};
use microclaw::engine::storage::db::{call_blocking, ScheduledTask};

#[derive(Debug, Deserialize)]
pub struct ListTasksQuery {
    /// Filter to one status ("active", "paused", "completed", "cancelled",
    /// "failed", "running"). Omit for all.
    pub status: Option<String>,
    pub chat_id: Option<i64>,
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct TaskView {
    id: i64,
    chat_id: i64,
    prompt: String,
    schedule_type: String,
    schedule_value: String,
    timezone: String,
    status: String,
    next_run: String,
    next_run_in: Option<String>,
    last_run: Option<String>,
    created_at: String,
    cadence: String,
    run_count: i64,
    max_runs: Option<i64>,
    not_after: Option<String>,
    has_contract: bool,
    /// `agent` (LLM turn over `prompt`) or `exec` (shell command, no LLM).
    kind: String,
    /// The shell command of an `exec` task (`prompt` holds the same text).
    command: Option<String>,
    /// Failed runs in a row; 0 when the last run succeeded.
    consecutive_failures: i64,
}

fn task_view(task: ScheduledTask, now: chrono::DateTime<chrono::Utc>) -> TaskView {
    let cadence =
        crate::schedule_lifecycle::describe_schedule(&task.schedule_type, &task.schedule_value);
    let next_run_in = if task.status == "active" {
        crate::schedule_lifecycle::humanize_until(now, &task.next_run)
    } else {
        None
    };
    let command =
        (task.kind == microclaw::engine::storage::db::TASK_KIND_EXEC).then(|| task.prompt.clone());
    TaskView {
        kind: task.kind,
        command,
        consecutive_failures: task.consecutive_failures,
        id: task.id,
        chat_id: task.chat_id,
        prompt: task.prompt,
        schedule_type: task.schedule_type,
        schedule_value: task.schedule_value,
        timezone: task.timezone,
        status: task.status,
        next_run: task.next_run,
        next_run_in,
        last_run: task.last_run,
        created_at: task.created_at,
        cadence,
        run_count: task.run_count,
        max_runs: task.max_runs,
        not_after: task.not_after,
        has_contract: task
            .exit_criteria
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false),
    }
}

pub async fn api_list_tasks(
    headers: HeaderMap,
    Query(query): Query<ListTasksQuery>,
    State(state): State<WebState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_scope(&state, &headers, AuthScope::Read).await?;

    let limit = query.limit.unwrap_or(200).min(1000);
    let status = query.status.clone();
    let chat_id = query.chat_id;
    let tasks = call_blocking(state.app_state.db.clone(), move |db| {
        db.list_scheduled_tasks(status.as_deref(), limit)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let now = chrono::Utc::now();
    let views: Vec<TaskView> = tasks
        .into_iter()
        .filter(|t| chat_id.is_none_or(|c| t.chat_id == c))
        .map(|t| task_view(t, now))
        .collect();

    Ok(Json(json!({ "ok": true, "tasks": views })))
}

pub async fn api_task_runs(
    headers: HeaderMap,
    Path(task_id): Path<i64>,
    State(state): State<WebState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_scope(&state, &headers, AuthScope::Read).await?;

    let (task, logs) = call_blocking(state.app_state.db.clone(), move |db| {
        let task = db.get_scheduled_task(task_id)?;
        let logs = db.get_task_run_logs(task_id, 50)?;
        Ok::<_, microclaw::protocol::error::MicroClawError>((task, logs))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let Some(task) = task else {
        return Err((StatusCode::NOT_FOUND, "Task not found".into()));
    };

    let runs: Vec<serde_json::Value> = logs
        .into_iter()
        .map(|l| {
            json!({
                "id": l.id,
                "started_at": l.started_at,
                "finished_at": l.finished_at,
                "duration_ms": l.duration_ms,
                "success": l.success,
                "result_summary": l.result_summary,
                "status": l.status,
                "delivery_status": l.delivery_status,
                "delivery_id": l.delivery_id,
                "error": l.error,
                "kind": l.kind,
                "input_tokens": l.input_tokens,
                "output_tokens": l.output_tokens,
                "llm_requests": l.llm_requests,
            })
        })
        .collect();

    Ok(Json(json!({
        "ok": true,
        "task": task_view(task, chrono::Utc::now()),
        "runs": runs,
    })))
}

/// Body of `POST /api/v1/tasks`. The fields mirror the `schedule_task` tool,
/// which does the validation and the write.
#[derive(Debug, Deserialize)]
pub struct CreateTaskRequest {
    /// Web session the task reports to. Give this or `chat_id`.
    pub session_key: Option<String>,
    /// Any known chat (for example a Telegram chat) the task reports to.
    pub chat_id: Option<i64>,
    /// `agent` (default) or `exec`.
    pub kind: Option<String>,
    pub prompt: Option<String>,
    /// Shell command for `kind: "exec"`.
    pub command: Option<String>,
    pub schedule_type: String,
    pub schedule_value: String,
    pub timezone: Option<String>,
    pub max_runs: Option<i64>,
    pub not_after: Option<String>,
    pub exit_criteria: Option<serde_json::Value>,
}

fn is_exec_kind(kind: Option<&str>, command: Option<&str>) -> bool {
    kind == Some("exec")
        || (kind.is_none_or(str::is_empty) && command.is_some_and(|c| !c.trim().is_empty()))
}

/// Scope check for writes that put a shell command on the schedule: the same
/// right an operator needs to approve a `bash` call.
fn require_exec_rights(
    identity: &crate::web::middleware::AuthIdentity,
) -> Result<(), (StatusCode, String)> {
    if identity.allows(AuthScope::Approvals) || identity.allows(AuthScope::Admin) {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            "an exec task runs a shell command: the operator.approvals scope is required".into(),
        ))
    }
}

async fn tool_auth_for_chat(
    state: &WebState,
    chat_id: i64,
) -> microclaw::engine::tool_runtime::runtime::ToolAuthContext {
    let channel = microclaw::engine::channel::get_chat_routing(
        &state.app_state.channel_registry,
        state.app_state.db.clone(),
        chat_id,
    )
    .await
    .ok()
    .flatten()
    .map(|r| r.channel_name)
    .unwrap_or_else(|| "web".to_string());
    microclaw::engine::tool_runtime::runtime::ToolAuthContext {
        caller_channel: channel,
        caller_chat_id: chat_id,
        principal: "operator".to_string(),
        control_chat_ids: state.app_state.config.control_chat_ids.clone(),
        env_files: Vec::new(),
        sender_id: None,
        restricted: false,
    }
}

/// `POST /api/v1/tasks` — create a scheduled task. The request goes through
/// the `schedule_task` tool, so validation, tool policy and the risk rating
/// are the ones a chat request gets. An `exec` task needs the
/// `operator.approvals` scope; holding it is the approval.
pub async fn api_create_task(
    headers: HeaderMap,
    State(state): State<WebState>,
    Json(body): Json<CreateTaskRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let identity = require_scope(&state, &headers, AuthScope::Write).await?;
    let exec = is_exec_kind(body.kind.as_deref(), body.command.as_deref());
    if exec {
        require_exec_rights(&identity)?;
    }
    let chat_id = match (body.chat_id, body.session_key.as_deref()) {
        (Some(chat_id), _) => {
            let known = call_blocking(state.app_state.db.clone(), move |db| {
                db.get_chat_type(chat_id)
            })
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .is_some();
            if !known {
                return Err((StatusCode::NOT_FOUND, "chat not found".into()));
            }
            chat_id
        }
        (None, Some(key)) if !key.trim().is_empty() => {
            crate::web::resolve_chat_id_for_session_key(&state, key.trim()).await?
        }
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                "session_key or chat_id is required".into(),
            ))
        }
    };

    let mut input = json!({
        "chat_id": chat_id,
        "schedule_type": body.schedule_type,
        "schedule_value": body.schedule_value,
    });
    let fields = input.as_object_mut().expect("object literal");
    if let Some(kind) = body.kind.filter(|k| !k.is_empty()) {
        fields.insert("kind".into(), json!(kind));
    }
    if let Some(prompt) = body.prompt {
        fields.insert("prompt".into(), json!(prompt));
    }
    if let Some(command) = body.command {
        fields.insert("command".into(), json!(command));
    }
    if let Some(timezone) = body.timezone.filter(|t| !t.trim().is_empty()) {
        fields.insert("timezone".into(), json!(timezone));
    }
    if let Some(max_runs) = body.max_runs {
        fields.insert("max_runs".into(), json!(max_runs));
    }
    if let Some(not_after) = body.not_after {
        fields.insert("not_after".into(), json!(not_after));
    }
    if let Some(exit_criteria) = body.exit_criteria.filter(|v| !v.is_null()) {
        fields.insert("exit_criteria".into(), exit_criteria);
    }
    if exec {
        fields.insert(
            microclaw::engine::tool_runtime::runtime::HIGH_RISK_APPROVED_KEY.into(),
            json!(true),
        );
    }

    let auth = tool_auth_for_chat(&state, chat_id).await;
    let result = state
        .app_state
        .tools
        .execute_with_auth("schedule_task", input, &auth)
        .await;
    if result.is_error {
        let status = match result.error_type.as_deref() {
            Some("tool_policy_blocked" | "tool_gate_denied" | "approval_required") => {
                StatusCode::FORBIDDEN
            }
            _ => StatusCode::BAD_REQUEST,
        };
        return Err((status, result.content));
    }
    let task_id = result
        .content
        .strip_prefix("Task #")
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|id| id.parse::<i64>().ok());
    let task = match task_id {
        Some(task_id) => call_blocking(state.app_state.db.clone(), move |db| {
            db.get_scheduled_task(task_id)
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        None => None,
    };
    crate::web::audit_log(
        &state,
        "operator",
        &identity.actor,
        if exec {
            "task.create_exec"
        } else {
            "task.create"
        },
        task_id.map(|id| id.to_string()).as_deref(),
        "ok",
        None,
    )
    .await;
    Ok(Json(json!({
        "ok": true,
        "task": task.map(|t| task_view(t, chrono::Utc::now())),
        "message": result.content,
    })))
}

/// Body of `PATCH /api/v1/tasks/:id`. Absent fields are left alone;
/// `max_runs: null` / `not_after: null` remove the limit.
#[derive(Debug, Deserialize)]
pub struct UpdateTaskRequest {
    pub prompt: Option<String>,
    pub command: Option<String>,
    pub schedule_type: Option<String>,
    pub schedule_value: Option<String>,
    pub timezone: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub max_runs: Option<Option<i64>>,
    #[serde(default, deserialize_with = "present")]
    pub not_after: Option<Option<String>>,
}

/// Tell an explicit `null` (`Some(None)`) from an absent field (`None`).
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// `PATCH /api/v1/tasks/:id` — change a task's prompt/command, schedule or
/// limits. The kind cannot change; editing an exec command needs the
/// `operator.approvals` scope. Retired tasks cannot be edited.
pub async fn api_update_task(
    headers: HeaderMap,
    Path(task_id): Path<i64>,
    State(state): State<WebState>,
    Json(body): Json<UpdateTaskRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let identity = require_scope(&state, &headers, AuthScope::Write).await?;
    let task = call_blocking(state.app_state.db.clone(), move |db| {
        db.get_scheduled_task(task_id)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .ok_or((StatusCode::NOT_FOUND, "Task not found".to_string()))?;
    if !matches!(task.status.as_str(), "active" | "paused") {
        return Err((
            StatusCode::CONFLICT,
            format!("cannot edit a task in status '{}'", task.status),
        ));
    }
    let is_exec = task.kind == microclaw::engine::storage::db::TASK_KIND_EXEC;
    let new_text = if is_exec {
        if body.prompt.is_some() {
            return Err((
                StatusCode::BAD_REQUEST,
                "this is an exec task: send `command`, not `prompt`".into(),
            ));
        }
        body.command
    } else {
        if body.command.is_some() {
            return Err((
                StatusCode::BAD_REQUEST,
                "this is an agent task: send `prompt`, not `command` (the kind cannot change)"
                    .into(),
            ));
        }
        body.prompt
    };
    if let Some(text) = &new_text {
        if text.trim().is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "prompt/command must not be empty".into(),
            ));
        }
        if is_exec {
            require_exec_rights(&identity)?;
        }
    }
    let timezone = body.timezone.filter(|t| !t.trim().is_empty());
    let schedule = if body.schedule_type.is_some() || body.schedule_value.is_some() {
        let schedule_type = body
            .schedule_type
            .unwrap_or_else(|| task.schedule_type.clone());
        let schedule_value = body
            .schedule_value
            .unwrap_or_else(|| task.schedule_value.clone());
        let tz = timezone
            .clone()
            .filter(|t| !t.is_empty())
            .or_else(|| Some(task.timezone.clone()).filter(|t| !t.is_empty()))
            .unwrap_or_else(|| state.app_state.config.timezone.clone());
        let next_run = microclaw::engine::tools::schedule::first_run_for_schedule(
            &schedule_type,
            &schedule_value,
            &tz,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        Some((schedule_type, schedule_value, next_run))
    } else {
        None
    };
    if let Some(Some(max_runs)) = body.max_runs {
        if max_runs < 1 {
            return Err((
                StatusCode::BAD_REQUEST,
                "max_runs must be a positive integer".into(),
            ));
        }
    }
    let not_after = match body.not_after {
        Some(Some(raw)) => {
            let parsed = chrono::DateTime::parse_from_rfc3339(&raw).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("not_after must be an ISO 8601 timestamp: {e}"),
                )
            })?;
            Some(Some(parsed.with_timezone(&chrono::Utc).to_rfc3339()))
        }
        other => other,
    };
    let max_runs = body.max_runs;
    let updated = call_blocking(state.app_state.db.clone(), move |db| {
        db.update_scheduled_task(
            task_id,
            new_text.as_deref(),
            schedule
                .as_ref()
                .map(|(t, v, n)| (t.as_str(), v.as_str(), n.as_str())),
            timezone.as_deref(),
            max_runs,
            not_after.as_ref().map(|v| v.as_deref()),
        )?;
        db.get_scheduled_task(task_id)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::web::audit_log(
        &state,
        "operator",
        &identity.actor,
        "task.update",
        Some(&task_id.to_string()),
        "ok",
        None,
    )
    .await;
    Ok(Json(json!({
        "ok": true,
        "task": updated.map(|t| task_view(t, chrono::Utc::now())),
    })))
}

/// `DELETE /api/v1/tasks/:id` — remove a task and its run history. A task
/// the scheduler is running right now cannot be deleted; cancel it first.
pub async fn api_delete_task(
    headers: HeaderMap,
    Path(task_id): Path<i64>,
    State(state): State<WebState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let identity = require_scope(&state, &headers, AuthScope::Write).await?;
    let outcome = call_blocking(state.app_state.db.clone(), move |db| {
        let Some(task) = db.get_scheduled_task(task_id)? else {
            return Ok::<_, microclaw::protocol::error::MicroClawError>(None);
        };
        if task.status == "running" {
            return Ok(Some(false));
        }
        db.delete_task(task_id)?;
        Ok(Some(true))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    match outcome {
        None => Err((StatusCode::NOT_FOUND, "Task not found".into())),
        Some(false) => Err((
            StatusCode::CONFLICT,
            "the task is running right now; try again when the run has finished".into(),
        )),
        Some(true) => {
            crate::web::audit_log(
                &state,
                "operator",
                &identity.actor,
                "task.delete",
                Some(&task_id.to_string()),
                "ok",
                None,
            )
            .await;
            Ok(Json(
                json!({ "ok": true, "task_id": task_id, "deleted": true }),
            ))
        }
    }
}

/// Allowed panel-driven status transitions. Everything else is rejected so
/// the web UI cannot resurrect retired tasks or fight the scheduler over a
/// task it has already claimed (`running` rows are only touched by the
/// scheduler and crash recovery).
fn validate_transition(current: &str, action: &str) -> Result<&'static str, String> {
    match (current, action) {
        ("active", "pause") => Ok("paused"),
        ("paused", "resume") => Ok("active"),
        ("active", "cancel") | ("paused", "cancel") => Ok("cancelled"),
        _ => Err(format!("cannot {action} a task in status '{current}'")),
    }
}

pub async fn api_task_action(
    headers: HeaderMap,
    Path((task_id, action)): Path<(i64, String)>,
    State(state): State<WebState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_scope(&state, &headers, AuthScope::Write).await?;

    if !matches!(action.as_str(), "pause" | "resume" | "cancel") {
        return Err((StatusCode::NOT_FOUND, "Unknown task action".into()));
    }

    let action_for_db = action.clone();
    let outcome = call_blocking(state.app_state.db.clone(), move |db| {
        let Some(task) = db.get_scheduled_task(task_id)? else {
            return Ok::<_, microclaw::protocol::error::MicroClawError>(None);
        };
        match validate_transition(&task.status, &action_for_db) {
            Ok(new_status) => {
                db.update_task_status(task_id, new_status)?;
                Ok(Some(Ok(new_status.to_string())))
            }
            Err(reason) => Ok(Some(Err(reason))),
        }
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    match outcome {
        None => Err((StatusCode::NOT_FOUND, "Task not found".into())),
        Some(Err(reason)) => Err((StatusCode::CONFLICT, reason)),
        Some(Ok(new_status)) => Ok(Json(json!({
            "ok": true,
            "task_id": task_id,
            "status": new_status,
        }))),
    }
}

#[cfg(test)]
mod tests {
    use super::validate_transition;

    #[test]
    fn transitions_follow_lifecycle_rules() {
        assert_eq!(validate_transition("active", "pause"), Ok("paused"));
        assert_eq!(validate_transition("paused", "resume"), Ok("active"));
        assert_eq!(validate_transition("active", "cancel"), Ok("cancelled"));
        assert_eq!(validate_transition("paused", "cancel"), Ok("cancelled"));
    }

    #[test]
    fn retired_and_scheduler_owned_states_are_immutable() {
        for status in ["completed", "cancelled", "failed", "running"] {
            for action in ["pause", "resume", "cancel"] {
                assert!(
                    validate_transition(status, action).is_err(),
                    "{action} must be rejected for status {status}"
                );
            }
        }
        // Redundant/no-op transitions are also rejected explicitly.
        assert!(validate_transition("active", "resume").is_err());
        assert!(validate_transition("paused", "pause").is_err());
    }
}
