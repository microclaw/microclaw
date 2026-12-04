---
id: sdk-governed-agent
title: "End to end: a governed agent in a Rust program"
description: One complete example that puts an agent inside a Rust program with its own tools, a policy the host enforces, human approvals, token and cost limits, and offline tests.
---

# End to end: a governed agent in a Rust program

This page walks through one complete program, the refund desk. It is an
agent that answers customers of a small shop. It can look orders up and refund
them, and the program around it decides what it may do:

| Concern | Who decides | How |
|---|---|---|
| What the agent can do at all | the host | its own tools, and `allow_tools` so nothing else is offered |
| Which calls run, wait or are refused | the host | a [`ToolGate`](./sdk-tools#the-tool-gate) that reads the arguments |
| Calls in between | a person | in-run [approvals](./sdk-tools#approvals) |
| What it may spend | the host | a [`Budget`](#budgets) per run, per customer and per day |
| Whether all of that holds | CI | tests with `ScriptedModel`, no model key needed |

The source is in the repository:
[`examples/refund_desk/`](https://github.com/microclaw/microclaw/tree/main/crates/microclaw/examples/refund_desk)
(`main.rs` is the program, `policy.rs` the governed part) and
[`tests/refund_desk.rs`](https://github.com/microclaw/microclaw/blob/main/crates/microclaw/tests/refund_desk.rs).
Run it with:

```sh
ANTHROPIC_API_KEY=... cargo run -p microclaw --example refund_desk
```

## 1. The host's tools

The orders live in the host application. The agent reaches them only through
two tools: `lookup_order`, which is read-only, and `refund_payment`, which is
high risk. The tool checks what only it can know, so it refuses to refund
more than was paid, whatever the model asks for:

```rust
Tool::builder("refund_payment")
    .description("Refund part or all of an order's payment to the customer.")
    .parameters(json!({
        "type": "object",
        "properties": {
            "order_id": { "type": "string" },
            "amount_usd": { "type": "number", "exclusiveMinimum": 0 }
        },
        "required": ["order_id", "amount_usd"],
        "additionalProperties": false
    }))
    .risk(ToolRisk::High)
    .handler(move |args, _ctx| { /* orders.refund(id, amount) or ToolError */ })
```

Arguments that do not match the schema never reach the handler. The model
gets an `invalid_arguments` error and can try again. The runtime enforces
`type`, `properties`, `required`, `items`, `enum` and
`additionalProperties: false`. Other keywords, such as `exclusiveMinimum`
here, are sent to the model as a hint and are not enforced, so the handler
and the gate still check the amount.

## 2. The policy, before any tool runs

The gate sees every call with its arguments before the tool runs, and gives
one of four answers:

```rust
pub struct RefundPolicy;

#[async_trait]
impl ToolGate for RefundPolicy {
    async fn before(&self, call: &ToolGateCall<'_>) -> ToolGateOutcome {
        if call.tool != "refund_payment" {
            return ToolGateOutcome::allow();
        }
        let amount = call.input["amount_usd"].as_f64().unwrap_or(f64::MAX);
        if amount > 200.0 {
            ToolGateOutcome::deny("refunds above 200 USD need a human agent; \
                                   tell the customer their case is handed over")
        } else if amount <= 20.0 {
            ToolGateOutcome::approve()          // runs without asking
        } else {
            ToolGateOutcome::ask(format!("refund of {amount:.2} USD"))
        }
    }
}
```

The amounts are decided in code, not in the prompt. A model that tries a
larger refund gets the denial reason back as the tool result and tells the
customer. The refund does not happen.

## 3. Put it together

```rust
pub fn governed(builder: MicroClawBuilder, orders: &Orders) -> MicroClawBuilder {
    builder
        .tools(tools(orders))
        .tool_gate(Arc::new(RefundPolicy))
        .approvals(ApprovalMode::HighRisk)
        .allow_tools(["lookup_order", "refund_payment"])
        .budget(
            Budget::new()
                .per_run_tokens(60_000)
                .per_session_daily_tokens(300_000)
                .daily_cost_usd(10.0),
        )
}
```

`allow_tools` removes everything else. The desk has no shell, no file access
and no web search, so the model is never offered them.

## 4. The run loop and the person who approves

Each customer message is one run in that customer's session. The run asks for
in-run approvals, so a medium refund pauses the run until someone answers:

```rust
let request = RunRequest::new(line)
    .session("customer-42")
    .with_metadata(INTERACTIVE_APPROVALS, json!(true));
let mut run = agent.run_request(request);
let controller = run.controller();
while let Some(envelope) = run.next_event().await {
    if let RuntimeEvent::ApprovalRequired { approval_id, preview, .. } = envelope.event {
        // show `preview` to a supervisor; "1" approve, "3" deny
        controller.resolve_approval_confirmed(approval_id, answer).await?;
    }
}
let result = run.result().await?;
```

In a web service the same loop forwards `ApprovalRequired` to the supervisor's
screen and calls `resolve_approval_confirmed` from the button handler. See the
[`axum_service`](https://github.com/microclaw/microclaw/blob/main/crates/microclaw/examples/axum_service.rs)
example.

## Budgets

`MicroClawBuilder::budget` (1.3) sets token and cost limits:

| Method | Counts |
|---|---|
| `per_run_tokens` / `per_run_cost_usd` | one run |
| `per_session_tokens` / `per_session_cost_usd` | one session, from its first run |
| `per_session_daily_tokens` / `per_session_daily_cost_usd` | one session, per calendar day |
| `daily_tokens` / `daily_cost_usd` | all sessions together, per calendar day |

When a limit has been reached, a new run is refused before the model is called.
When a run crosses a limit, it stops at the next step boundary: every tool call
that ran keeps its result in the session, and the model is not called again.
Both end the run as failed, with `ErrorKind::BudgetExceeded`:

```rust
match (result.status, result.error) {
    (RunStatus::Completed, _) => reply(result.final_text),
    (_, Some(error)) if Error::from(error.clone()).kind() == ErrorKind::BudgetExceeded => {
        hand_over_to_a_person()
    }
    (_, error) => report(error),
}
```

Usage is what the provider reports and is stored with the session. Cost limits
count only models with a known price. Usage of any other model still counts
toward the token limits. Budgets come from the same engine as the Server's
[`budgets.*`](./usage-and-budgets) settings, where `per_run_*` is
`budgets.per_turn_*`.

## 5. Test the policy without a model

`ScriptedModel` (feature `test-support`) plays the model, and the test plays
the supervisor. The test imports the example's `policy.rs`, so it checks the
policy that ships:

```rust
#[path = "../examples/refund_desk/policy.rs"]
mod policy;

#[tokio::test(flavor = "multi_thread")]
async fn a_large_refund_is_refused_by_the_policy() {
    let orders = policy::Orders::sample();
    let model = ScriptedModel::new()
        .tool_call("refund_payment", json!({"order_id": "A300", "amount_usd": 420.0}))
        .reply("Done.");
    let microclaw = policy::governed(MicroClaw::builder().scripted_model(model.clone()), &orders)
        .temporary_storage()
        .build()
        .await
        .unwrap();
    // … run it, then:
    assert_eq!(orders.get("A300").unwrap().refunded_usd, 0.0);
}
```

The four tests in `tests/refund_desk.rs` cover each path the policy allows:
- A small refund runs without asking.
- A medium refund waits for the supervisor, then runs or is denied.
- A large refund is refused by the gate.
- The tool itself refuses to refund more than was paid.

`tests/budgets.rs` covers the two ways a budget ends a run. Run them with:

```sh
cargo test -p microclaw --features test-support --test refund_desk --test budgets
```

## Logging what the agent did

Every tool call appears in the run's events: a `ToolStart`, then a `ToolResult`
whose `error_type` says what happened, for example `tool_gate_denied`,
`approval_denied`, `invalid_arguments` or `tool_error`. Write these to the
application's own audit log. A gate's `after` hook sees each result as well.
With `data_dir` instead of `temporary_storage`, sessions and budget usage
survive a restart.
