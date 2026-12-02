//! The refund desk example's policy, tested offline: `ScriptedModel` plays the model, the
//! test plays the supervisor. Shows how a host tests its governance without a model key.

mod common;

#[path = "../examples/refund_desk/policy.rs"]
#[allow(dead_code)]
mod policy;

use common::{builder, interactive, tool_error_types};
use microclaw::testing::ScriptedModel;
use microclaw::{RunStatus, RuntimeEvent};
use serde_json::json;

/// Run one customer message in which the model asks for `refund`, answering any approval
/// request with `supervisor`. Returns (events, approval requests, final text).
async fn desk(
    orders: &policy::Orders,
    refund: serde_json::Value,
    supervisor: Option<&str>,
) -> (Vec<RuntimeEvent>, usize, String, ScriptedModel) {
    let model = ScriptedModel::new()
        .tool_call("lookup_order", json!({"order_id": refund["order_id"]}))
        .tool_call("refund_payment", refund)
        .reply("Done.");
    let microclaw = policy::governed(builder(&model), orders)
        .build()
        .await
        .unwrap();
    let agent = microclaw.agent("refund-desk").build().unwrap();
    let mut run = agent.run_request(interactive("Refund please", "customer"));
    let controller = run.controller();
    let mut events = Vec::new();
    let mut approvals = 0;
    while let Some(envelope) = run.next_event().await {
        if let RuntimeEvent::ApprovalRequired { approval_id, .. } = &envelope.event {
            approvals += 1;
            controller
                .resolve_approval_confirmed(
                    approval_id.clone(),
                    supervisor.expect("no approval was expected"),
                )
                .await
                .unwrap();
        }
        events.push(envelope.event);
    }
    let result = run.result().await.unwrap();
    assert_eq!(result.status, RunStatus::Completed, "{:?}", result.error);
    microclaw.shutdown().await;
    (events, approvals, result.final_text, model)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_small_refund_goes_through_without_asking() {
    let orders = policy::Orders::sample();
    let (events, approvals, _, model) = desk(
        &orders,
        json!({"order_id": "A100", "amount_usd": 12.0}),
        None,
    )
    .await;
    assert_eq!(approvals, 0);
    assert_eq!(tool_error_types(&events, "refund_payment"), vec![None]);
    assert_eq!(orders.get("A100").unwrap().refunded_usd, 12.0);
    // The desk offers its two tools and nothing that touches the machine.
    let first = &model.requests()[0];
    assert!(first.offers_tool("lookup_order") && first.offers_tool("refund_payment"));
    assert!(!first.offers_tool("bash") && !first.offers_tool("write_file"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_medium_refund_waits_for_the_supervisor() {
    let refund = json!({"order_id": "A200", "amount_usd": 85.0});

    let approved = policy::Orders::sample();
    let (events, approvals, _, _) = desk(&approved, refund.clone(), Some("1")).await;
    assert_eq!(approvals, 1);
    assert_eq!(tool_error_types(&events, "refund_payment"), vec![None]);
    assert_eq!(approved.get("A200").unwrap().refunded_usd, 85.0);

    let denied = policy::Orders::sample();
    let (events, approvals, _, model) = desk(&denied, refund, Some("3")).await;
    assert_eq!(approvals, 1);
    assert_eq!(
        tool_error_types(&events, "refund_payment"),
        vec![Some("approval_denied".to_string())]
    );
    assert_eq!(denied.get("A200").unwrap().refunded_usd, 0.0);
    // The model is told the refund did not happen.
    let after = model.requests().pop().unwrap();
    assert!(after.tool_results().last().unwrap().is_error);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_refund_is_refused_by_the_policy() {
    let orders = policy::Orders::sample();
    let (events, approvals, _, model) = desk(
        &orders,
        json!({"order_id": "A300", "amount_usd": 420.0}),
        None,
    )
    .await;
    assert_eq!(approvals, 0);
    assert_eq!(
        tool_error_types(&events, "refund_payment"),
        vec![Some("tool_gate_denied".to_string())]
    );
    assert_eq!(orders.get("A300").unwrap().refunded_usd, 0.0);
    let refused = model
        .requests()
        .pop()
        .unwrap()
        .tool_results()
        .pop()
        .unwrap();
    assert!(
        refused.content.contains("need a human agent"),
        "{refused:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tool_itself_refuses_more_than_was_paid() {
    // Under the auto-approve limit, so only the tool's own check stands in the way.
    let orders = policy::Orders::sample();
    let (events, _, _, _) = desk(
        &orders,
        json!({"order_id": "A100", "amount_usd": 15.0}),
        None,
    )
    .await;
    assert_eq!(
        tool_error_types(&events, "refund_payment"),
        vec![Some("tool_error".to_string())]
    );
    assert_eq!(orders.get("A100").unwrap().refunded_usd, 0.0);
}
