//! Pending in-run approvals over HTTP.
//!
//! A streamed chat run started with `"interactive_approvals": true` does not
//! end when a tool needs a human: it waits in the approval broker. These two
//! endpoints list what is waiting and answer it, so a console can show an
//! approvals inbox across sessions instead of only the card inside one chat.
//! Runs started without the flag keep the text path (the run ends with a
//! prompt and the next message `1`/`2`/`3` answers it) and never appear here.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::Deserialize;
use serde_json::json;

use crate::web::{audit_log, middleware::AuthScope, require_scope, WebState};
use microclaw::engine::approval_broker::{self, ApprovalDecision};
use microclaw::engine::storage::db::call_blocking;

/// `GET /api/v1/approvals` — every approval a run is waiting on.
pub async fn api_list_approvals(
    headers: HeaderMap,
    State(state): State<WebState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_scope(&state, &headers, AuthScope::Read).await?;
    let mut approvals = Vec::new();
    for pending in approval_broker::list_pending() {
        let chat_id = pending.chat_id;
        let session_key = call_blocking(state.app_state.db.clone(), move |db| {
            db.get_chat_external_id(chat_id)
        })
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| format!("chat:{chat_id}"));
        let summary = match &pending.info.preview {
            Some(preview) if !preview.trim().is_empty() => {
                format!("{}: {}", pending.info.tool, preview.trim())
            }
            _ => pending.info.tool.clone(),
        };
        approvals.push(json!({
            "id": pending.approval_id,
            "session_key": session_key,
            "chat_id": chat_id,
            "channel": pending.channel,
            "tool": pending.info.tool,
            "summary": summary,
            "preview": pending.info.preview,
            "created_at": pending.info.created_at,
            "options": pending
                .info
                .options
                .iter()
                .map(|(value, label)| json!({ "value": value, "label": label }))
                .collect::<Vec<_>>(),
        }));
    }
    Ok(Json(json!({ "ok": true, "approvals": approvals })))
}

#[derive(Debug, Deserialize)]
pub struct ResolveApprovalRequest {
    /// `approve` (once), `always` or `deny`; the card values `1`/`2`/`3`
    /// are accepted too.
    pub decision: String,
}

/// `POST /api/v1/approvals/:id` — answer one pending approval.
pub async fn api_resolve_approval(
    headers: HeaderMap,
    Path(approval_id): Path<String>,
    State(state): State<WebState>,
    Json(body): Json<ResolveApprovalRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let identity = require_scope(&state, &headers, AuthScope::Write).await?;
    let decision = match ApprovalDecision::parse(&body.decision) {
        Some(ApprovalDecision::Defer) | None => {
            return Err((
                StatusCode::BAD_REQUEST,
                "decision must be one of: approve, always, deny".into(),
            ))
        }
        Some(decision) => decision,
    };
    let Some((channel, chat_id)) = approval_broker::resolve_by_id(&approval_id, decision) else {
        return Err((
            StatusCode::NOT_FOUND,
            "no pending approval with this id (already answered, or the run ended)".into(),
        ));
    };
    let label = match decision {
        ApprovalDecision::ApproveOnce => "approve",
        ApprovalDecision::ApproveAlways => "always",
        ApprovalDecision::Deny => "deny",
        ApprovalDecision::Defer => "defer",
    };
    audit_log(
        &state,
        "operator",
        &identity.actor,
        "approval.resolve",
        Some(&format!("{channel}:{chat_id}:{approval_id}")),
        "ok",
        Some(label),
    )
    .await;
    Ok(Json(json!({
        "ok": true,
        "id": approval_id,
        "decision": label,
        "chat_id": chat_id,
    })))
}
