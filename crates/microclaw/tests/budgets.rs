//! Token budgets through the public API (1.3): a run past a limit fails with
//! `ErrorKind::BudgetExceeded`, before the model is called or at the next step boundary.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use common::{builder, drain};
use microclaw::testing::ScriptedModel;
use microclaw::{Budget, Error, ErrorKind, RunRequest, RunStatus, Tool, ToolOutput};
use serde_json::json;

fn lookup(calls: Arc<AtomicUsize>) -> Tool {
    Tool::builder("lookup_order")
        .description("Look up an order by id.")
        .parameters(json!({
            "type": "object",
            "properties": { "order_id": { "type": "string" } },
            "required": ["order_id"]
        }))
        .read_only(true)
        .handler(move |args, _ctx| {
            let calls = calls.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(ToolOutput::text(format!(
                    "order {} shipped",
                    args["order_id"].as_str().unwrap_or_default()
                )))
            }
        })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_over_its_token_limit_stops_after_the_running_step() {
    // Every scripted call reports about a quarter of the prompt's characters as input
    // tokens, so the first call alone is far past 100 tokens.
    let model = ScriptedModel::new()
        .tool_call("lookup_order", json!({"order_id": "A1"}))
        .reply("Order A1 has shipped.");
    let calls = Arc::new(AtomicUsize::new(0));
    let microclaw = builder(&model)
        .tool(lookup(calls.clone()))
        .budget(Budget::new().per_run_tokens(100))
        .build()
        .await
        .unwrap();
    let agent = microclaw.agent("support").build().unwrap();

    let (_, result) = drain(agent.run("Where is order A1?")).await;

    assert_eq!(result.status, RunStatus::Failed);
    let error = Error::from(result.error.unwrap());
    assert_eq!(error.kind(), ErrorKind::BudgetExceeded);
    assert!(!error.is_retryable());
    assert!(error.to_string().contains("budget for one turn"), "{error}");
    // The tool call that was running finished; the model was not called again.
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(model.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_past_its_limit_is_refused_before_the_model_is_called() {
    let model = ScriptedModel::new().reply("Hello!").reply("unused");
    let microclaw = builder(&model)
        .budget(Budget::new().per_session_tokens(1))
        .build()
        .await
        .unwrap();
    let agent = microclaw.agent("support").build().unwrap();

    // The first run starts with nothing used and finishes in one model call.
    let (_, first) = drain(agent.run_request(RunRequest::new("Hi").session("s1"))).await;
    assert_eq!(first.status, RunStatus::Completed, "{:?}", first.error);
    assert_eq!(first.final_text, "Hello!");

    // The second run in that session is refused without a model call.
    let (_, second) = drain(agent.run_request(RunRequest::new("Again").session("s1"))).await;
    assert_eq!(second.status, RunStatus::Failed);
    let error = Error::from(second.error.unwrap());
    assert_eq!(error.kind(), ErrorKind::BudgetExceeded);
    assert!(
        error.to_string().contains("budget for this session"),
        "{error}"
    );
    assert_eq!(model.requests().len(), 1);

    // Another session has its own budget.
    let (_, other) = drain(agent.run_request(RunRequest::new("Hi").session("s2"))).await;
    assert_eq!(other.status, RunStatus::Completed, "{:?}", other.error);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_budget_runs_are_not_limited() {
    let model = ScriptedModel::new()
        .tool_call("lookup_order", json!({"order_id": "A1"}))
        .reply("Order A1 has shipped.");
    let calls = Arc::new(AtomicUsize::new(0));
    let microclaw = builder(&model)
        .tool(lookup(calls.clone()))
        .build()
        .await
        .unwrap();
    let agent = microclaw.agent("support").build().unwrap();
    let (_, result) = drain(agent.run("Where is order A1?")).await;
    assert_eq!(result.status, RunStatus::Completed, "{:?}", result.error);
    assert_eq!(model.requests().len(), 2);
}
