//! HTTP tests for the task write endpoints and the approvals inbox.

use super::*;
use crate::web::test_prelude::*;
use microclaw::engine::approval_broker::{self, ApprovalDecision, PendingApprovalInfo};

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "text": String::from_utf8_lossy(&bytes).to_string() }));
    (status, value)
}

async fn app_with_keys() -> (Router, WebState) {
    let web_state = test_web_state(Box::new(DummyLlm), WebLimits::default());
    seed_test_api_key_with_scopes(
        &web_state,
        "writer-key",
        &["operator.read".to_string(), "operator.write".to_string()],
    )
    .await;
    seed_test_api_key_with_scopes(
        &web_state,
        "approver-key",
        &[
            "operator.read".to_string(),
            "operator.write".to_string(),
            "operator.approvals".to_string(),
        ],
    )
    .await;
    seed_test_api_key_with_scopes(&web_state, "reader-key", &["operator.read".to_string()]).await;
    (build_router(web_state.clone()), web_state)
}

#[tokio::test]
async fn create_update_and_delete_a_prompt_task() {
    let (app, _state) = app_with_keys().await;
    let (status, created) = call(
        &app,
        "POST",
        "/api/v1/tasks",
        "writer-key",
        Some(json!({
            "session_key": "ops",
            "prompt": "summarise the day",
            "schedule_type": "cron",
            "schedule_value": "0 0 9 * * *",
            "timezone": "UTC",
            "max_runs": 5
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["task"]["id"].as_i64().unwrap();
    assert_eq!(created["task"]["kind"], "agent");
    assert_eq!(created["task"]["command"], serde_json::Value::Null);
    assert_eq!(created["task"]["max_runs"], 5);

    // Same validation as the schedule tool.
    let (status, bad) = call(
        &app,
        "POST",
        "/api/v1/tasks",
        "writer-key",
        Some(json!({
            "session_key": "ops",
            "prompt": "x",
            "schedule_type": "cron",
            "schedule_value": "not a cron"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/tasks",
        "reader-key",
        Some(json!({"session_key":"ops","prompt":"x","schedule_type":"cron","schedule_value":"0 0 9 * * *"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, updated) = call(
        &app,
        "PATCH",
        &format!("/api/v1/tasks/{id}"),
        "writer-key",
        Some(json!({
            "prompt": "summarise the week",
            "schedule_value": "0 30 8 * * 1",
            "max_runs": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["task"]["prompt"], "summarise the week");
    assert_eq!(updated["task"]["schedule_value"], "0 30 8 * * 1");
    assert_eq!(updated["task"]["max_runs"], serde_json::Value::Null);

    let (status, wrong) = call(
        &app,
        "PATCH",
        &format!("/api/v1/tasks/{id}"),
        "writer-key",
        Some(json!({ "command": "echo hi" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{wrong}");
    let (status, _) = call(
        &app,
        "PATCH",
        &format!("/api/v1/tasks/{id}"),
        "writer-key",
        Some(json!({ "schedule_value": "nope" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, runs) = call(
        &app,
        "GET",
        &format!("/api/v1/tasks/{id}/runs"),
        "reader-key",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(runs["runs"], json!([]));

    let (status, deleted) = call(
        &app,
        "DELETE",
        &format!("/api/v1/tasks/{id}"),
        "writer-key",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    let (status, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/tasks/{id}"),
        "writer-key",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn exec_task_needs_the_approvals_scope_and_reports_its_runs() {
    let (app, state) = app_with_keys().await;
    let body = json!({
        "session_key": "ops",
        "kind": "exec",
        "command": "echo from-api",
        "schedule_type": "cron",
        "schedule_value": "0 * * * * *"
    });
    let (status, refused) = call(
        &app,
        "POST",
        "/api/v1/tasks",
        "writer-key",
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert!(refused["text"]
        .as_str()
        .unwrap()
        .contains("operator.approvals"));

    let (status, created) = call(&app, "POST", "/api/v1/tasks", "approver-key", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let id = created["task"]["id"].as_i64().unwrap();
    assert_eq!(created["task"]["kind"], "exec");
    assert_eq!(created["task"]["command"], "echo from-api");

    // Editing the command is also an approval-level change.
    let (status, _) = call(
        &app,
        "PATCH",
        &format!("/api/v1/tasks/{id}"),
        "writer-key",
        Some(json!({ "command": "echo changed" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A run shows up through the runs endpoint with the 1.0 state fields.
    let db = state.app_state.db.clone();
    let chat_id = created["task"]["chat_id"].as_i64().unwrap();
    call_blocking(db, move |db| {
        let now = chrono::Utc::now().to_rfc3339();
        let run = db.start_task_run(id, chat_id, "exec", &now)?;
        db.finish_task_run(
            run,
            &now,
            12,
            &microclaw::engine::storage::db::TaskRunOutcome {
                success: true,
                result_summary: Some("from-api".into()),
                delivery_status: "delivered".into(),
                ..Default::default()
            },
        )?;
        Ok(())
    })
    .await
    .unwrap();
    let (_, runs) = call(
        &app,
        "GET",
        &format!("/api/v1/tasks/{id}/runs"),
        "reader-key",
        None,
    )
    .await;
    let run = &runs["runs"][0];
    assert_eq!(run["status"], "succeeded");
    assert_eq!(run["delivery_status"], "delivered");
    assert_eq!(run["kind"], "exec");
    assert_eq!(run["input_tokens"], 0);
    assert_eq!(run["output_tokens"], 0);
    assert_eq!(run["llm_requests"], 0);
    assert_eq!(run["success"], true);
}

#[tokio::test]
async fn pending_approvals_are_listed_and_resolved_over_http() {
    let (app, state) = app_with_keys().await;
    let chat_id = unique_test_chat_id();
    call_blocking(state.app_state.db.clone(), move |db| {
        db.upsert_chat(chat_id, Some("approval-session"), "web")
    })
    .await
    .unwrap();
    let _guard = approval_broker::register("web", chat_id);
    let approval_id = format!("approval-{chat_id}");
    let receiver = approval_broker::open("web", chat_id, &approval_id).unwrap();
    approval_broker::describe(
        "web",
        chat_id,
        &approval_id,
        PendingApprovalInfo {
            tool: "bash".into(),
            preview: Some("rm -rf build".into()),
            options: vec![
                ("1".into(), "Approve once".into()),
                ("2".into(), "Always allow".into()),
                ("3".into(), "Deny".into()),
            ],
            created_at: chrono::Utc::now().to_rfc3339(),
        },
    );

    let (status, listed) = call(&app, "GET", "/api/v1/approvals", "reader-key", None).await;
    assert_eq!(status, StatusCode::OK);
    let entry = listed["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == approval_id.as_str())
        .expect("pending approval listed")
        .clone();
    assert_eq!(entry["tool"], "bash");
    assert_eq!(entry["summary"], "bash: rm -rf build");
    assert_eq!(entry["chat_id"], chat_id);
    assert_eq!(entry["options"].as_array().unwrap().len(), 3);
    assert!(entry["created_at"].as_str().unwrap().contains('T'));
    assert!(entry["session_key"].is_string());

    let uri = format!("/api/v1/approvals/{approval_id}");
    let (status, _) = call(
        &app,
        "POST",
        &uri,
        "reader-key",
        Some(json!({"decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read scope cannot resolve");
    let (status, _) = call(
        &app,
        "POST",
        &uri,
        "writer-key",
        Some(json!({"decision": "maybe"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, resolved) = call(
        &app,
        "POST",
        &uri,
        "writer-key",
        Some(json!({"decision": "deny"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resolved}");
    assert_eq!(resolved["decision"], "deny");
    assert_eq!(receiver.await.unwrap(), ApprovalDecision::Deny);

    let (status, _) = call(
        &app,
        "POST",
        &uri,
        "writer-key",
        Some(json!({"decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "answered approvals are gone");
    let (_, listed) = call(&app, "GET", "/api/v1/approvals", "reader-key", None).await;
    assert!(!listed["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["id"] == approval_id.as_str()));
}
