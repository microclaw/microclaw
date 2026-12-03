//! Inner-life endpoints (1.2): the dream log (with undo), the agenda and the
//! proactive decision log.
//!
//! Operator routes: they see every chat. Reads need the `read` scope,
//! changes need `write` and are written to the audit log. The dream log is
//! for people to inspect; it is never a memory source.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::web::{audit_log, middleware::AuthScope, require_scope, WebState};
use microclaw::engine::storage::db::call_blocking;

type ApiResult = Result<Json<Value>, (StatusCode, String)>;

fn internal(e: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

#[derive(Debug, Default, Deserialize)]
pub struct ChatListQuery {
    pub chat_id: Option<i64>,
    pub limit: Option<usize>,
    pub include_closed: Option<bool>,
}

pub async fn api_list_dreams(
    headers: HeaderMap,
    State(state): State<WebState>,
    Query(q): Query<ChatListQuery>,
) -> ApiResult {
    require_scope(&state, &headers, AuthScope::Read).await?;
    let limit = q.limit.unwrap_or(20).clamp(1, 200);
    let runs = call_blocking(state.app_state.db.clone(), move |db| {
        db.list_dream_runs(q.chat_id, limit)
    })
    .await
    .map_err(internal)?;
    let runs: Vec<Value> = runs
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "chat_id": r.chat_id,
                "started_at": r.started_at,
                "finished_at": r.finished_at,
                "status": r.status,
                "model": r.model,
                "input_tokens": r.input_tokens,
                "output_tokens": r.output_tokens,
                "memories_seen": r.memories_seen,
                "summary": r.summary,
                "error": r.error,
                "undone_at": r.undone_at,
                "changes": r.changes,
                "described": r.changes.iter()
                    .map(microclaw::engine::inner_life::describe_change)
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(json!({ "ok": true, "dreams": runs })))
}

pub async fn api_undo_dream(
    headers: HeaderMap,
    Path(id): Path<i64>,
    State(state): State<WebState>,
) -> ApiResult {
    let identity = require_scope(&state, &headers, AuthScope::Write).await?;
    let reversed = call_blocking(state.app_state.db.clone(), move |db| {
        db.undo_dream_run(id, None)
    })
    .await
    .map_err(internal)?;
    let Some(reversed) = reversed else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("dream {id} not found or already undone"),
        ));
    };
    audit_log(
        &state,
        "operator",
        &identity.actor,
        "dream.undo",
        Some(&id.to_string()),
        "ok",
        Some(&format!("{reversed} change(s) reversed")),
    )
    .await;
    Ok(Json(json!({ "ok": true, "id": id, "reversed": reversed })))
}

pub async fn api_list_agenda(
    headers: HeaderMap,
    State(state): State<WebState>,
    Query(q): Query<ChatListQuery>,
) -> ApiResult {
    require_scope(&state, &headers, AuthScope::Read).await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let include_closed = q.include_closed.unwrap_or(false);
    let items = call_blocking(state.app_state.db.clone(), move |db| {
        db.list_agenda_items(q.chat_id, include_closed, limit)
    })
    .await
    .map_err(internal)?;
    Ok(Json(json!({ "ok": true, "items": items })))
}

#[derive(Debug, Default, Deserialize)]
pub struct AgendaPatch {
    /// `open`, `done` or `dropped`.
    pub status: Option<String>,
    pub content: Option<String>,
    /// RFC 3339; an empty string clears it.
    pub due_at: Option<String>,
}

pub async fn api_update_agenda(
    headers: HeaderMap,
    Path(id): Path<i64>,
    State(state): State<WebState>,
    Json(patch): Json<AgendaPatch>,
) -> ApiResult {
    let identity = require_scope(&state, &headers, AuthScope::Write).await?;
    if let Some(status) = patch.status.as_deref() {
        if !matches!(status, "open" | "done" | "dropped") {
            return Err((
                StatusCode::BAD_REQUEST,
                "status must be open, done or dropped".into(),
            ));
        }
    }
    let content = patch.content.as_deref().map(str::trim).map(str::to_string);
    if content
        .as_deref()
        .is_some_and(|c| c.is_empty() || c.chars().count() > 500)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "content must be 1 to 500 characters".into(),
        ));
    }
    let due_at: Option<Option<String>> = match patch.due_at.as_deref().map(str::trim) {
        None => None,
        Some("") => Some(None),
        Some(d) => match chrono::DateTime::parse_from_rfc3339(d) {
            Ok(t) => Some(Some(t.with_timezone(&chrono::Utc).to_rfc3339())),
            Err(_) => {
                return Err((StatusCode::BAD_REQUEST, "due_at must be RFC 3339".into()));
            }
        },
    };
    let status = patch.status.clone();
    let changed = call_blocking(state.app_state.db.clone(), move |db| {
        if db.get_agenda_item(id)?.is_none() {
            return Ok(false);
        }
        if let Some(s) = status.as_deref() {
            db.set_agenda_status(id, None, s)?;
        }
        db.update_agenda_item(
            id,
            None,
            content.as_deref(),
            due_at.as_ref().map(|d| d.as_deref()),
        )?;
        Ok::<_, microclaw::protocol::error::MicroClawError>(true)
    })
    .await
    .map_err(internal)?;
    if !changed {
        return Err((StatusCode::NOT_FOUND, format!("agenda item {id} not found")));
    }
    audit_log(
        &state,
        "operator",
        &identity.actor,
        "agenda.update",
        Some(&id.to_string()),
        "ok",
        patch.status.as_deref(),
    )
    .await;
    let item = call_blocking(state.app_state.db.clone(), move |db| db.get_agenda_item(id))
        .await
        .map_err(internal)?;
    Ok(Json(json!({ "ok": true, "item": item })))
}

pub async fn api_list_proactive_logs(
    headers: HeaderMap,
    State(state): State<WebState>,
    Query(q): Query<ChatListQuery>,
) -> ApiResult {
    require_scope(&state, &headers, AuthScope::Read).await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let logs = call_blocking(state.app_state.db.clone(), move |db| {
        db.list_proactive_logs(q.chat_id, limit)
    })
    .await
    .map_err(internal)?;
    Ok(Json(json!({ "ok": true, "logs": logs })))
}

#[derive(Debug, Default, Deserialize)]
pub struct RoleQuery {
    pub chat_id: Option<i64>,
}

/// `GET /api/v1/roles?chat_id=`: every role, and the chat's current one.
pub async fn api_list_roles(
    headers: HeaderMap,
    State(state): State<WebState>,
    Query(q): Query<RoleQuery>,
) -> ApiResult {
    require_scope(&state, &headers, AuthScope::Read).await?;
    let config = &state.app_state.config;
    let roles: Vec<Value> = microclaw::engine::roles::list_roles(config)
        .iter()
        .map(|r| {
            json!({
                "name": r.name,
                "title": r.title,
                "title_en": r.title_en,
                "description": r.description,
                "built_in": r.built_in,
                "proactive": r.proactive,
                "dreaming": r.dreaming,
            })
        })
        .collect();
    let current = q
        .chat_id
        .and_then(|chat_id| microclaw::engine::roles::active_role(config, chat_id))
        .map(|r| r.name);
    Ok(Json(
        json!({ "ok": true, "roles": roles, "current": current }),
    ))
}

#[derive(Debug, Default, Deserialize)]
pub struct RoleUpdate {
    /// Role name; null or empty = default persona.
    pub role: Option<String>,
}

/// `PUT /api/v1/chats/:chat_id/role`: switch a chat's role (as `/role use`).
pub async fn api_set_chat_role(
    headers: HeaderMap,
    Path(chat_id): Path<i64>,
    State(state): State<WebState>,
    Json(update): Json<RoleUpdate>,
) -> ApiResult {
    let identity = require_scope(&state, &headers, AuthScope::Write).await?;
    let config = state.app_state.config.clone();
    let wanted = update.role.clone();
    let applied =
        call_blocking(state.app_state.db.clone(), move |db| {
            Ok::<_, microclaw::protocol::error::MicroClawError>(
                microclaw::engine::roles::apply_role(&config, db, chat_id, wanted.as_deref()),
            )
        })
        .await
        .map_err(internal)?
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let (role, switches) = match applied {
        Some((role, notes)) => (Some(role.name), notes),
        None => (None, Vec::new()),
    };
    audit_log(
        &state,
        "operator",
        &identity.actor,
        "role.set",
        Some(&chat_id.to_string()),
        "ok",
        Some(role.as_deref().unwrap_or("default")),
    )
    .await;
    Ok(Json(
        json!({ "ok": true, "chat_id": chat_id, "role": role, "switches": switches }),
    ))
}
