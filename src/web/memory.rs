//! Memory transparency endpoints (`/api/v1/memory`): list and search
//! memories with their provenance, read one, correct it, delete it, and list
//! the records context compaction leaves behind.
//!
//! These are operator routes: they see every chat. Read routes need the
//! `read` scope, changes need `write` and are written to the audit log.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::web::{
    audit_log, middleware::AuthScope, normalize_session_key, require_scope,
    resolve_chat_id_for_session_key_read, WebState,
};
use microclaw::engine::storage::db::{
    call_blocking, CompactionRecord, MemoryListFilter, MemoryRecord, MemoryScope,
};

type ApiResult = Result<Json<Value>, (StatusCode, String)>;

fn internal(e: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

#[derive(Debug, Default, Deserialize)]
pub struct ListMemoryQuery {
    /// Case-insensitive text search.
    pub q: Option<String>,
    /// Only this chat (plus global memories).
    pub chat_id: Option<i64>,
    /// Resolve the chat from a Web session key instead of `chat_id`.
    pub session_key: Option<String>,
    /// `global` = only global memories.
    pub scope: Option<String>,
    /// Exact owner (stable sender key `<channel>:<sender id>`); empty =
    /// chat-wide only.
    pub sender: Option<String>,
    /// With `chat_id`: what this member (stable sender key) is shown in a
    /// shared chat.
    pub visible_to: Option<String>,
    pub category: Option<String>,
    pub source: Option<String>,
    pub include_archived: Option<bool>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

fn memory_json(record: &MemoryRecord) -> Value {
    let m = &record.memory;
    let scope = match (m.chat_id, m.sender.as_deref()) {
        (None, _) => "global",
        (Some(_), Some(owner)) if !owner.trim().is_empty() => "sender",
        _ => "chat",
    };
    json!({
        "id": m.id,
        "content": m.content,
        "category": m.category,
        "scope": scope,
        "chat_id": m.chat_id,
        "chat_title": record.chat_title,
        "chat_type": record.chat_type,
        "channel": record.chat_channel,
        "external_chat_id": record.external_chat_id,
        "sender": m.sender,
        "sender_name": m.sender_name,
        "source": m.source,
        "origin_message_id": m.origin_message_id,
        "origin_detail": m.origin_detail,
        "confidence": m.confidence,
        "created_at": m.created_at,
        "updated_at": m.updated_at,
        "last_seen_at": m.last_seen_at,
        "last_recalled_at": m.last_recalled_at,
        "recall_count": m.recall_count,
        "is_archived": m.is_archived,
        "archived_at": m.archived_at,
        "expires_at": m.expires_at,
    })
}

fn compaction_json(r: &CompactionRecord, with_detail: bool) -> Value {
    let summarized: Value = serde_json::from_str(&r.summarized_json).unwrap_or(json!([]));
    let reinjected: Value = serde_json::from_str(&r.reinjected_json).unwrap_or(json!({}));
    let mut value = json!({
        "id": r.id,
        "chat_id": r.chat_id,
        "channel": r.channel,
        "created_at": r.created_at,
        "method": r.method,
        "messages_summarized": r.messages_summarized,
        "messages_kept": r.messages_kept,
        "tokens_before": r.tokens_before,
        "tokens_after": r.tokens_after,
        "summary": r.summary,
        "reinjected": reinjected,
    });
    if with_detail {
        value["summarized"] = summarized;
    }
    value
}

pub async fn api_list_memory(
    headers: HeaderMap,
    State(state): State<WebState>,
    Query(query): Query<ListMemoryQuery>,
) -> ApiResult {
    require_scope(&state, &headers, AuthScope::Read).await?;
    let global_only = query
        .scope
        .as_deref()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("global"));
    let chat_id = match (query.chat_id, query.session_key.as_deref()) {
        (Some(id), _) => Some(id),
        (None, Some(key)) if !key.trim().is_empty() => {
            let key = normalize_session_key(Some(key));
            Some(resolve_chat_id_for_session_key_read(&state, &key).await?)
        }
        _ => None,
    };
    let scope = match (chat_id, query.visible_to.as_deref()) {
        (Some(chat), Some(member)) => {
            let shared = call_blocking(state.app_state.db.clone(), move |db| {
                db.chat_is_shared(chat)
            })
            .await
            .map_err(internal)?;
            shared.then(|| MemoryScope::shared_for(Some(member)))
        }
        _ => None,
    };
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let filter = MemoryListFilter {
        chat_id,
        global_only,
        sender: query.sender.clone(),
        scope,
        query: query.q.clone(),
        category: query.category.clone(),
        source: query.source.clone(),
        include_archived: query.include_archived.unwrap_or(false),
        limit,
        offset,
    };
    let (rows, total) = call_blocking(state.app_state.db.clone(), move |db| {
        db.list_memory_records(&filter)
    })
    .await
    .map_err(internal)?;
    Ok(Json(json!({
        "ok": true,
        "total": total,
        "limit": limit,
        "offset": offset,
        "memories": rows.iter().map(memory_json).collect::<Vec<_>>(),
    })))
}

pub async fn api_get_memory(
    headers: HeaderMap,
    Path(id): Path<i64>,
    State(state): State<WebState>,
) -> ApiResult {
    require_scope(&state, &headers, AuthScope::Read).await?;
    let detail = call_blocking(state.app_state.db.clone(), move |db| {
        let Some(record) = db.get_memory_record(id)? else {
            return Ok(None);
        };
        let m = &record.memory;
        let origin_message = match (m.chat_id, m.origin_message_id.as_deref()) {
            (Some(chat), Some(msg)) => db.get_chat_message(chat, msg)?,
            _ => None,
        };
        let reflector_run = m
            .origin_detail
            .as_deref()
            .and_then(|d| d.strip_prefix("reflector run #"))
            .and_then(|n| n.trim().parse::<i64>().ok())
            .map(|run| db.get_memory_reflector_run(run))
            .transpose()?
            .flatten();
        let recall = db.get_last_memory_recall(id)?;
        let edges = db.get_memory_supersede_edges(id)?;
        Ok::<_, microclaw::protocol::error::MicroClawError>(Some((
            record,
            origin_message,
            reflector_run,
            recall,
            edges,
        )))
    })
    .await
    .map_err(internal)?;
    let Some((record, origin, run, recall, edges)) = detail else {
        return Err((StatusCode::NOT_FOUND, format!("memory {id} not found")));
    };
    Ok(Json(json!({
        "ok": true,
        "memory": memory_json(&record),
        "provenance": {
            "origin_message": origin.map(|m| json!({
                "id": m.id,
                "sender_name": m.sender_name,
                "content": m.content.chars().take(500).collect::<String>(),
                "timestamp": m.timestamp,
            })),
            "reflector_run": run.map(|r| json!({
                "id": r.id,
                "started_at": r.started_at,
                "finished_at": r.finished_at,
                "extracted_count": r.extracted_count,
                "inserted_count": r.inserted_count,
                "updated_count": r.updated_count,
                "skipped_count": r.skipped_count,
                "dedup_method": r.dedup_method,
            })),
            "last_recall": recall.map(|r| json!({
                "id": r.id,
                "chat_id": r.chat_id,
                "created_at": r.created_at,
                "retrieval_method": r.retrieval_method,
                "candidate_count": r.candidate_count,
                "selected_count": r.selected_count,
                "message_id": r.message_id,
                "sender": r.sender,
                "sender_name": r.sender_name,
            })),
            "supersedes": edges.iter().filter(|e| e.to_memory_id == id).map(|e| json!({
                "memory_id": e.from_memory_id,
                "reason": e.reason,
                "created_at": e.created_at,
            })).collect::<Vec<_>>(),
            "superseded_by": edges.iter().filter(|e| e.from_memory_id == id).map(|e| json!({
                "memory_id": e.to_memory_id,
                "reason": e.reason,
                "created_at": e.created_at,
            })).collect::<Vec<_>>(),
        },
    })))
}

#[derive(Debug, Deserialize)]
pub struct UpdateMemoryRequest {
    pub content: Option<String>,
    pub category: Option<String>,
    /// `true` = chat-wide (no owner).
    pub chat_wide: Option<bool>,
    /// Stable sender key of the new owner (`<channel>:<sender id>`).
    pub sender: Option<String>,
    /// Display label for that owner.
    pub sender_name: Option<String>,
}

pub async fn api_update_memory(
    headers: HeaderMap,
    Path(id): Path<i64>,
    State(state): State<WebState>,
    Json(body): Json<UpdateMemoryRequest>,
) -> ApiResult {
    let identity = require_scope(&state, &headers, AuthScope::Write).await?;
    let content = match body.content.as_deref() {
        Some(text) => Some(
            microclaw::engine::storage::memory_quality::normalize_memory_content(text, 300)
                .ok_or((StatusCode::BAD_REQUEST, "content must not be empty".into()))?,
        ),
        None => None,
    };
    let category = match body
        .category
        .as_deref()
        .map(|c| c.trim().to_ascii_uppercase())
    {
        Some(c) if matches!(c.as_str(), "PROFILE" | "KNOWLEDGE" | "EVENT" | "RAPPORT") => Some(c),
        Some(other) => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("category must be PROFILE, KNOWLEDGE, EVENT or RAPPORT, got {other:?}"),
            ))
        }
        None => None,
    };
    if content.is_none() && category.is_none() && body.chat_wide.is_none() && body.sender.is_none()
    {
        return Err((StatusCode::BAD_REQUEST, "nothing to change".into()));
    }
    let actor = identity.actor.clone();
    let updated = call_blocking(state.app_state.db.clone(), move |db| {
        let Some(existing) = db.get_memory_record(id)? else {
            return Ok(None);
        };
        let detail = format!("edited in the Web console by {actor}");
        let content = content.unwrap_or_else(|| existing.memory.content.clone());
        let content = microclaw::protocol::redact::redact(&content);
        db.correct_memory(id, &content, category.as_deref(), &detail)?;
        if body.chat_wide == Some(true) {
            db.set_memory_sender(id, None, None)?;
        } else if let Some(sender) = body.sender.as_deref() {
            db.set_memory_sender(id, Some(sender), body.sender_name.as_deref())?;
        }
        db.get_memory_record(id)
    })
    .await
    .map_err(internal)?;
    let Some(record) = updated else {
        return Err((StatusCode::NOT_FOUND, format!("memory {id} not found")));
    };
    audit_log(
        &state,
        "operator",
        &identity.actor,
        "memory.update",
        Some(&id.to_string()),
        "ok",
        None,
    )
    .await;
    Ok(Json(json!({ "ok": true, "memory": memory_json(&record) })))
}

pub async fn api_delete_memory(
    headers: HeaderMap,
    Path(id): Path<i64>,
    State(state): State<WebState>,
) -> ApiResult {
    let identity = require_scope(&state, &headers, AuthScope::Write).await?;
    let removed = call_blocking(state.app_state.db.clone(), move |db| db.forget_memory(id))
        .await
        .map_err(internal)?;
    if !removed {
        return Err((StatusCode::NOT_FOUND, format!("memory {id} not found")));
    }
    audit_log(
        &state,
        "operator",
        &identity.actor,
        "memory.delete",
        Some(&id.to_string()),
        "ok",
        None,
    )
    .await;
    Ok(Json(json!({ "ok": true, "id": id, "deleted": true })))
}

#[derive(Debug, Default, Deserialize)]
pub struct ListCompactionsQuery {
    pub chat_id: Option<i64>,
    pub session_key: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

pub async fn api_list_compactions(
    headers: HeaderMap,
    State(state): State<WebState>,
    Query(query): Query<ListCompactionsQuery>,
) -> ApiResult {
    require_scope(&state, &headers, AuthScope::Read).await?;
    let chat_id = match (query.chat_id, query.session_key.as_deref()) {
        (Some(id), _) => Some(id),
        (None, Some(key)) if !key.trim().is_empty() => {
            let key = normalize_session_key(Some(key));
            Some(resolve_chat_id_for_session_key_read(&state, &key).await?)
        }
        _ => None,
    };
    let limit = query.limit.unwrap_or(20).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let (rows, total) = call_blocking(state.app_state.db.clone(), move |db| {
        db.list_compaction_records(chat_id, limit, offset)
    })
    .await
    .map_err(internal)?;
    Ok(Json(json!({
        "ok": true,
        "total": total,
        "limit": limit,
        "offset": offset,
        "compactions": rows.iter().map(|r| compaction_json(r, false)).collect::<Vec<_>>(),
    })))
}

pub async fn api_get_compaction(
    headers: HeaderMap,
    Path(id): Path<i64>,
    State(state): State<WebState>,
) -> ApiResult {
    require_scope(&state, &headers, AuthScope::Read).await?;
    let record = call_blocking(state.app_state.db.clone(), move |db| {
        db.get_compaction_record(id)
    })
    .await
    .map_err(internal)?
    .ok_or((StatusCode::NOT_FOUND, format!("compaction {id} not found")))?;
    Ok(Json(
        json!({ "ok": true, "compaction": compaction_json(&record, true) }),
    ))
}

#[cfg(test)]
mod tests {
    use crate::web::test_prelude::*;
    use crate::web::{build_router, WebLimits};
    use microclaw::engine::storage::db::{MemoryProvenance, NewCompactionRecord, StoredMessage};

    async fn call(
        app: &axum::Router,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder().method(method).uri(uri);
        let body = match body {
            Some(v) => {
                req = req.header("content-type", "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn memory_routes_list_show_provenance_edit_and_delete() {
        let web_state = test_web_state(Box::new(DummyLlm), WebLimits::default());
        let db = web_state.app_state.db.clone();
        let chat = unique_test_chat_id();
        let (alice, bob) = call_blocking(db.clone(), move |d| {
            d.upsert_chat(chat, Some("team"), "webhook_group")?;
            d.store_message(&StoredMessage {
                id: "m-alice".into(),
                chat_id: chat,
                sender_name: "alice".into(),
                content: "I am vegetarian".into(),
                is_from_bot: false,
                timestamp: chrono::Utc::now().to_rfc3339(),
            })?;
            let alice = d.insert_memory(Some(chat), "alice is vegetarian", "PROFILE")?;
            d.annotate_memory(
                alice,
                &MemoryProvenance {
                    sender: Some("webhook.team:alice-id".into()),
                    sender_name: Some("alice".into()),
                    origin_message_id: Some("m-alice".into()),
                    origin_detail: Some("reflector run #7".into()),
                },
                true,
            )?;
            let bob = d.insert_memory(Some(chat), "deploys happen on Friday", "KNOWLEDGE")?;
            d.record_memory_recall(
                chat,
                "layered",
                2,
                &[alice],
                1,
                30,
                Some("m-alice"),
                Some("webhook.team:alice-id"),
                Some("alice"),
            )?;
            d.insert_compaction_record(&NewCompactionRecord {
                chat_id: chat,
                channel: "web".into(),
                method: "summarized".into(),
                messages_summarized: 3,
                messages_kept: 2,
                tokens_before: 900,
                tokens_after: 200,
                summary: "planning".into(),
                summarized_json: r#"[{"role":"user","excerpt":"hi"}]"#.into(),
                reinjected_json: r#"{"user_messages":["hi"],"files":[]}"#.into(),
            })?;
            Ok::<_, MicroClawError>((alice, bob))
        })
        .await
        .unwrap();
        let app = build_router(web_state);

        let (status, v) = call(&app, "GET", &format!("/api/v1/memory?chat_id={chat}"), None).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 2);
        let (_, v) = call(
            &app,
            "GET",
            &format!("/api/v1/memory?chat_id={chat}&q=friday"),
            None,
        )
        .await;
        assert_eq!(v["total"], 1);
        assert_eq!(v["memories"][0]["id"], bob);
        assert_eq!(v["memories"][0]["scope"], "chat");
        // What bob is shown in the shared chat: not alice's memory.
        let (_, v) = call(
            &app,
            "GET",
            &format!("/api/v1/memory?chat_id={chat}&visible_to=webhook.team:bob-id"),
            None,
        )
        .await;
        assert_eq!(v["total"], 1);

        let (status, v) = call(&app, "GET", &format!("/api/v1/memory/{alice}"), None).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["memory"]["sender"], "webhook.team:alice-id");
        assert_eq!(v["memory"]["sender_name"], "alice");
        assert_eq!(v["memory"]["scope"], "sender");
        assert_eq!(v["memory"]["recall_count"], 1);
        assert_eq!(
            v["provenance"]["origin_message"]["content"],
            "I am vegetarian"
        );
        assert_eq!(v["provenance"]["last_recall"]["sender_name"], "alice");

        let (status, v) = call(
            &app,
            "PATCH",
            &format!("/api/v1/memory/{alice}"),
            Some(json!({"content": "alice eats fish now", "chat_wide": true})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["memory"]["content"], "alice eats fish now");
        assert_eq!(v["memory"]["source"], "user_fix");
        assert!(v["memory"]["sender"].is_null());
        let (status, _) = call(
            &app,
            "PATCH",
            &format!("/api/v1/memory/{alice}"),
            Some(json!({"category": "nope"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = call(&app, "DELETE", &format!("/api/v1/memory/{alice}"), None).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(&app, "GET", &format!("/api/v1/memory/{alice}"), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, v) = call(
            &app,
            "GET",
            &format!("/api/v1/memory/compactions?chat_id={chat}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1);
        assert_eq!(v["compactions"][0]["reinjected"]["user_messages"][0], "hi");
        let id = v["compactions"][0]["id"].as_i64().unwrap();
        let (status, v) = call(
            &app,
            "GET",
            &format!("/api/v1/memory/compactions/{id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["compaction"]["summarized"][0]["excerpt"], "hi");
    }
}
