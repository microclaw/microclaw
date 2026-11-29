//! Custom tool registration through the public API: what a host can rely on when the model
//! calls its tools.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::{builder, drain, interactive, tool_error_types};
use microclaw::testing::ScriptedModel;
use microclaw::{
    async_trait, ApprovalMode, ErrorKind, RunStatus, RuntimeEvent, Tool, ToolContext, ToolError,
    ToolGate, ToolGateCall, ToolGateOutcome, ToolGateResult, ToolOutput, ToolPolicy, ToolRisk,
};
use serde_json::json;

fn weather_schema() -> serde_json::Value {
    json!({
        "type": "object",
        "properties": { "city": { "type": "string" } },
        "required": ["city"],
        "additionalProperties": false
    })
}

/// A weather tool that counts how often its handler ran.
fn weather(calls: Arc<AtomicUsize>) -> Tool {
    Tool::builder("get_weather")
        .description("Current weather for a city.")
        .parameters(weather_schema())
        .read_only(true)
        .handler(move |args, _ctx| {
            let calls = calls.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let city = args["city"].as_str().unwrap_or_default();
                Ok(ToolOutput::text(format!("Sunny, 21 C in {city}")))
            }
        })
}

#[tokio::test(flavor = "multi_thread")]
async fn the_model_calls_a_custom_tool_and_sees_its_result() {
    let model = ScriptedModel::new()
        .tool_call("get_weather", json!({"city": "Paris"}))
        .reply("It is sunny in Paris.");
    let calls = Arc::new(AtomicUsize::new(0));
    let microclaw = builder(&model)
        .tool(weather(calls.clone()))
        .build()
        .await
        .unwrap();
    assert!(microclaw
        .tool_names()
        .unwrap()
        .contains(&"get_weather".to_string()));

    let agent = microclaw.agent("assistant").build().unwrap();
    let (events, result) = drain(agent.run("Weather in Paris?")).await;

    assert_eq!(result.status, RunStatus::Completed);
    assert_eq!(result.final_text, "It is sunny in Paris.");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(model.requests()[0].offers_tool("get_weather"));
    let seen = model.tool_results();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].content, "Sunny, 21 C in Paris");
    assert!(!seen[0].is_error);
    assert!(events.iter().any(|event| matches!(
        event,
        RuntimeEvent::ToolStart { name, input, .. } if name == "get_weather" && input["city"] == "Paris"
    )));
    assert_eq!(tool_error_types(&events, "get_weather"), vec![None]);
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_arguments_go_back_to_the_model_and_the_run_continues() {
    let model = ScriptedModel::new()
        .tool_call("get_weather", json!({"town": "Paris"}))
        .tool_call("get_weather", json!({"city": 7}))
        .tool_call("get_weather", json!({"city": "Paris"}))
        .reply("Sunny after two corrections.");
    let calls = Arc::new(AtomicUsize::new(0));
    let microclaw = builder(&model)
        .tool(weather(calls.clone()))
        .build()
        .await
        .unwrap();

    let (events, result) = drain(microclaw.agent("a").build().unwrap().run("Weather?")).await;

    assert_eq!(result.status, RunStatus::Completed);
    assert_eq!(result.final_text, "Sunny after two corrections.");
    // The handler only ran for the valid call.
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        tool_error_types(&events, "get_weather"),
        vec![
            Some("invalid_arguments".to_string()),
            Some("invalid_arguments".to_string()),
            None
        ]
    );
    // The model was told what was wrong each time.
    let second_request = &model.requests()[1];
    let first_error = &second_request.tool_results()[0];
    assert!(first_error.is_error);
    assert!(
        first_error.content.contains("required field `city`"),
        "{}",
        first_error.content
    );
    let third_request = &model.requests()[2];
    assert!(third_request
        .tool_results()
        .iter()
        .any(|result| result.is_error && result.content.contains("must be of type string")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handler_error_becomes_a_tool_error() {
    let model = ScriptedModel::new()
        .tool_call("lookup_order", json!({"id": "A-1"}))
        .reply("I could not find that order.");
    let lookup = Tool::builder("lookup_order")
        .description("Look up an order.")
        .parameters(json!({"type": "object", "properties": {"id": {"type": "string"}}}))
        .handler(|_args, _ctx| async move {
            Err(ToolError::new("order service is down; try again later"))
        });
    let microclaw = builder(&model).tool(lookup).build().await.unwrap();

    let (events, result) = drain(microclaw.agent("a").build().unwrap().run("Order A-1?")).await;

    assert_eq!(result.status, RunStatus::Completed);
    assert_eq!(result.final_text, "I could not find that order.");
    assert_eq!(
        tool_error_types(&events, "lookup_order"),
        vec![Some("tool_error".to_string())]
    );
    let seen = model.tool_results();
    assert!(seen[0].is_error);
    assert_eq!(seen[0].content, "order service is down; try again later");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panicking_handler_does_not_take_down_the_runtime() {
    let model = ScriptedModel::new()
        .tool_call("explode", json!({}))
        .reply("The tool failed, sorry.")
        .tool_call("get_weather", json!({"city": "Oslo"}))
        .reply("Second run works.");
    let calls = Arc::new(AtomicUsize::new(0));
    let explode = Tool::builder("explode")
        .description("Always panics.")
        .handler(|_args, _ctx| async move {
            if true {
                panic!("handler bug");
            }
            Ok(ToolOutput::text("unreachable"))
        });
    let microclaw = builder(&model)
        .tool(explode)
        .tool(weather(calls.clone()))
        .build()
        .await
        .unwrap();
    let agent = microclaw.agent("a").build().unwrap();

    let (events, result) = drain(agent.run("Go")).await;
    assert_eq!(result.status, RunStatus::Completed);
    assert_eq!(result.final_text, "The tool failed, sorry.");
    assert_eq!(
        tool_error_types(&events, "explode"),
        vec![Some("tool_panicked".to_string())]
    );
    assert!(model.requests()[1].tool_results()[0]
        .content
        .contains("handler bug"));

    // The same runtime keeps serving runs.
    let (_, second) = drain(agent.run_in_session("second", "Weather in Oslo?")).await;
    assert_eq!(second.status, RunStatus::Completed);
    assert_eq!(second.final_text, "Second run works.");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_handler_is_stopped_at_its_time_limit() {
    let model = ScriptedModel::new()
        .tool_call("slow", json!({}))
        .reply("It took too long.");
    let saw_cancel = Arc::new(AtomicUsize::new(0));
    let flag = saw_cancel.clone();
    let slow = Tool::builder("slow")
        .description("Sleeps for a minute.")
        .timeout(Duration::from_millis(150))
        .handler(move |_args, ctx: ToolContext| {
            let flag = flag.clone();
            async move {
                tokio::select! {
                    _ = ctx.cancelled() => { flag.fetch_add(1, Ordering::SeqCst); }
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                }
                Ok(ToolOutput::text("finished"))
            }
        });
    let microclaw = builder(&model).tool(slow).build().await.unwrap();

    let started = std::time::Instant::now();
    let (events, result) = drain(microclaw.agent("a").build().unwrap().run("Go")).await;

    assert!(started.elapsed() < Duration::from_secs(20));
    assert_eq!(result.status, RunStatus::Completed);
    assert_eq!(
        tool_error_types(&events, "slow"),
        vec![Some("tool_timeout".to_string())]
    );
    assert!(model.tool_results()[0].is_error);
    // The handler was told to stop.
    for _ in 0..100 {
        if saw_cancel.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(saw_cancel.load(Ordering::SeqCst), 1);
}

#[derive(serde::Deserialize)]
struct Transfer {
    to: String,
    amount: u32,
}

#[tokio::test(flavor = "multi_thread")]
async fn typed_handlers_receive_deserialized_arguments_and_the_call_context() {
    let model = ScriptedModel::new()
        .tool_call("transfer", json!({"to": "ada", "amount": 5}))
        .tool_call("transfer", json!({"to": "ada", "amount": -5}))
        .reply("Done.");
    let seen_context = Arc::new(std::sync::Mutex::new(None));
    let captured = seen_context.clone();
    let transfer = Tool::builder("transfer")
        .description("Send credits.")
        .parameters(json!({
            "type": "object",
            "properties": {"to": {"type": "string"}, "amount": {"type": "integer"}},
            "required": ["to", "amount"]
        }))
        .risk(ToolRisk::Medium)
        .typed_handler(move |args: Transfer, ctx: ToolContext| {
            let captured = captured.clone();
            async move {
                *captured.lock().unwrap() = Some((
                    ctx.tool_name().to_string(),
                    ctx.session_id().map(|id| id.to_string()),
                    ctx.caller_channel().to_string(),
                    ctx.principal().to_string(),
                    ctx.is_cancelled(),
                ));
                Ok(ToolOutput::text(format!(
                    "sent {} to {}",
                    args.amount, args.to
                )))
            }
        });
    let channel = common::unique_channel();
    let microclaw = builder(&model)
        .caller_channel(channel.clone())
        .tool(transfer)
        .build()
        .await
        .unwrap();

    let agent = microclaw.agent("a").build().unwrap();
    let (events, result) = drain(agent.run_in_session("billing", "Send 5 to ada")).await;

    assert_eq!(result.status, RunStatus::Completed);
    assert_eq!(result.session_id.as_str(), "billing");
    // The schema accepts -5 as an integer; `u32` does not, and that is a tool error too.
    assert_eq!(
        tool_error_types(&events, "transfer"),
        vec![None, Some("tool_error".to_string())]
    );
    assert_eq!(
        model.requests()[1].tool_results()[0].content,
        "sent 5 to ada"
    );
    let context = seen_context.lock().unwrap().clone().unwrap();
    assert_eq!(
        context,
        (
            "transfer".to_string(),
            Some("billing".to_string()),
            channel,
            "main".to_string(),
            false
        )
    );
}

fn refund(calls: Arc<AtomicUsize>) -> Tool {
    Tool::builder("refund_payment")
        .description("Refund a payment.")
        .parameters(json!({
            "type": "object",
            "properties": {"payment": {"type": "string"}},
            "required": ["payment"]
        }))
        .risk(ToolRisk::High)
        .handler(move |args, _ctx| {
            let calls = calls.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(ToolOutput::text(format!("refunded {}", args["payment"])))
            }
        })
}

/// Run one prompt that makes the model call `refund_payment`, answering the approval
/// request with `decision`. Returns (handler calls, approval requests seen, final text).
async fn run_refund(mode: ApprovalMode, decision: Option<&str>) -> (usize, usize, String) {
    let model = ScriptedModel::new()
        .tool_call("refund_payment", json!({"payment": "p-1"}))
        .reply("Handled.");
    let calls = Arc::new(AtomicUsize::new(0));
    let microclaw = builder(&model)
        .approvals(mode)
        .tool(refund(calls.clone()))
        .build()
        .await
        .unwrap();
    let agent = microclaw.agent("a").build().unwrap();
    let mut run = agent.run_request(interactive("Refund p-1", "s"));
    let controller = run.controller();
    let mut approvals = 0;
    while let Some(envelope) = run.next_event().await {
        if let RuntimeEvent::ApprovalRequired {
            approval_id,
            tool,
            options,
            ..
        } = envelope.event
        {
            approvals += 1;
            assert_eq!(tool, "refund_payment");
            assert!(options.iter().any(|option| option.value == "1"));
            controller
                .resolve_approval_confirmed(approval_id, decision.expect("an answer was planned"))
                .await
                .unwrap();
        }
    }
    let result = run.result().await.unwrap();
    assert_eq!(result.status, RunStatus::Completed);
    (calls.load(Ordering::SeqCst), approvals, result.final_text)
}

#[tokio::test(flavor = "multi_thread")]
async fn high_risk_tools_follow_the_approval_policy() {
    // Approved: the handler runs once.
    assert_eq!(
        run_refund(ApprovalMode::HighRisk, Some("1")).await,
        (1, 1, "Handled.".to_string())
    );
    // Denied: the handler never runs and the model is told.
    assert_eq!(
        run_refund(ApprovalMode::HighRisk, Some("3")).await,
        (0, 1, "Handled.".to_string())
    );
    // No approvals for this host: the tool runs without asking.
    assert_eq!(
        run_refund(ApprovalMode::Never, None).await,
        (1, 0, "Handled.".to_string())
    );
}

struct Rules {
    seen: std::sync::Mutex<Vec<String>>,
}

#[async_trait]
impl ToolGate for Rules {
    async fn before(&self, call: &ToolGateCall<'_>) -> ToolGateOutcome {
        self.seen
            .lock()
            .unwrap()
            .push(format!("{}:{}", call.tool, call.input));
        match (call.tool, call.input["city"].as_str()) {
            ("get_weather", Some("Atlantis")) => ToolGateOutcome::deny("no such place"),
            ("get_weather", Some("paris")) => {
                ToolGateOutcome::allow().with_updated_input(json!({"city": "Paris"}))
            }
            ("refund_payment", _) => ToolGateOutcome::approve(),
            _ => ToolGateOutcome::allow(),
        }
    }

    async fn after(&self, call: &ToolGateCall<'_>, result: &ToolGateResult<'_>) -> Option<String> {
        (call.tool == "get_weather" && !result.is_error).then(|| "(source: test station)".into())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tool_gate_sees_custom_tools() {
    let model = ScriptedModel::new()
        .tool_call("get_weather", json!({"city": "Atlantis"}))
        .tool_call("get_weather", json!({"city": "paris"}))
        .tool_call("refund_payment", json!({"payment": "p-9"}))
        .reply("Finished.");
    let weather_calls = Arc::new(AtomicUsize::new(0));
    let refund_calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Rules {
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let microclaw = builder(&model)
        .approvals(ApprovalMode::HighRisk)
        .tool(weather(weather_calls.clone()))
        .tool(refund(refund_calls.clone()))
        .tool_gate(gate.clone())
        .build()
        .await
        .unwrap();

    let (events, result) = drain(
        microclaw
            .agent("a")
            .build()
            .unwrap()
            .run_request(interactive("Go", "gate")),
    )
    .await;

    assert_eq!(result.status, RunStatus::Completed);
    // Denied by the gate, then allowed with corrected input and annotated afterwards.
    assert_eq!(
        tool_error_types(&events, "get_weather"),
        vec![Some("tool_gate_denied".to_string()), None]
    );
    assert_eq!(weather_calls.load(Ordering::SeqCst), 1);
    let after_weather = &model.requests()[2];
    let weather_result = after_weather.tool_results().pop().unwrap();
    assert!(
        weather_result.content.contains("in Paris"),
        "{weather_result:?}"
    );
    assert!(weather_result.content.contains("(source: test station)"));
    // `Approve` lets the high-risk tool run without an approval request.
    assert_eq!(refund_calls.load(Ordering::SeqCst), 1);
    assert!(!events
        .iter()
        .any(|event| matches!(event, RuntimeEvent::ApprovalRequired { .. })));
    assert_eq!(gate.seen.lock().unwrap().len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn agents_can_be_limited_to_some_tools() {
    let model = ScriptedModel::new()
        .reply("read-only agent done")
        .tool_call("refund_payment", json!({"payment": "p-2"}))
        .reply("limited agent done")
        .reply("denied agent done");
    let weather_calls = Arc::new(AtomicUsize::new(0));
    let refund_calls = Arc::new(AtomicUsize::new(0));
    let microclaw = builder(&model)
        .approvals(ApprovalMode::Never)
        .tool(weather(weather_calls))
        .tool(refund(refund_calls.clone()))
        .build()
        .await
        .unwrap();

    // A read-only agent keeps the read-only custom tool and loses the other one.
    let reader = microclaw
        .agent("reader")
        .tool_policy(ToolPolicy::ReadOnly)
        .build()
        .unwrap();
    drain(reader.run_in_session("r", "hi")).await;
    let offered = model.last_request().unwrap();
    assert!(offered.offers_tool("get_weather"));
    assert!(!offered.offers_tool("refund_payment"));
    assert!(!offered.offers_tool("bash"));

    // An allow list offers exactly those tools; a call to another one is refused.
    let limited = microclaw
        .agent("limited")
        .allow_tools(["get_weather"])
        .build()
        .unwrap();
    let (_, result) = drain(limited.run_in_session("l", "refund p-2")).await;
    assert_eq!(result.final_text, "limited agent done");
    let first = &model.requests()[1];
    assert_eq!(first.tools, vec!["get_weather".to_string()]);
    let refusal = model.last_request().unwrap().tool_results().pop().unwrap();
    assert!(refusal.is_error);
    assert!(refusal
        .content
        .contains("not available to this Agent Profile"));
    assert_eq!(refund_calls.load(Ordering::SeqCst), 0);

    // A deny list removes single tools and keeps the rest.
    let denied = microclaw
        .agent("denied")
        .deny_tools(["get_weather", "bash"])
        .build()
        .unwrap();
    drain(denied.run_in_session("d", "hi")).await;
    let offered = model.last_request().unwrap();
    assert!(!offered.offers_tool("get_weather"));
    assert!(!offered.offers_tool("bash"));
    assert!(offered.offers_tool("refund_payment"));
    assert!(offered.offers_tool("read_file"));
}

#[tokio::test(flavor = "multi_thread")]
async fn runtime_wide_tool_limits_apply_to_custom_tools() {
    let model = ScriptedModel::new().reply("ok");
    let microclaw = builder(&model)
        .tool(weather(Arc::new(AtomicUsize::new(0))))
        .tool(refund(Arc::new(AtomicUsize::new(0))))
        .max_tool_risk(ToolRisk::Medium)
        .deny_tools(["web_*"])
        .build()
        .await
        .unwrap();
    drain(microclaw.agent("a").build().unwrap().run("hi")).await;
    let offered = model.last_request().unwrap();
    assert!(offered.offers_tool("get_weather"));
    assert!(
        !offered.offers_tool("refund_payment"),
        "high risk is over the limit"
    );
    assert!(!offered.offers_tool("bash"));
    assert!(!offered.offers_tool("web_search"));
    assert!(offered.offers_tool("read_file"));
}

#[tokio::test(flavor = "multi_thread")]
async fn tool_names_that_clash_or_are_malformed_are_rejected_at_build() {
    let noop = |name: &str| {
        Tool::builder(name)
            .description("test")
            .handler(|_args, _ctx| async move { Ok(ToolOutput::text("ok")) })
    };
    for (tools, expected) in [
        (vec![noop("bash")], "already in use"),
        (vec![noop("read_file")], "already in use"),
        (vec![noop("Read_File")], "already in use"),
        (vec![noop("mine"), noop("mine")], "registered twice"),
        (vec![noop("has space")], "invalid custom tool name"),
        (vec![noop("mcp_fake_tool")], "reserved"),
        (vec![noop("")], "invalid custom tool name"),
    ] {
        let model = ScriptedModel::new();
        let error = builder(&model).tools(tools).build().await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration, "{error}");
        assert!(error.to_string().contains(expected), "{error}");
    }
    // A fresh name is fine.
    builder(&ScriptedModel::new())
        .tool(noop("my_app_search"))
        .build()
        .await
        .unwrap();
}
