---
id: sdk-tools
title: Custom tools, approvals, and the tool gate
description: Register your own tools with a MicroClaw agent, decide when a person must approve a call, and filter calls with a tool gate.
---

# Custom tools, approvals, and the tool gate

A tool is a function of your application that the model can call. MicroClaw
offers it to the model next to the built-in tools and routes every call
through one choke point, so tool policy, the tool gate and the approval policy
apply to your tools exactly as they apply to `bash` or `read_file`.

## Register a tool

```rust
use microclaw::{MicroClaw, Tool, ToolError, ToolOutput};
use serde_json::json;

let stock = Tool::builder("stock_level")
    .description("Units in stock for a product SKU.")
    .parameters(json!({
        "type": "object",
        "properties": { "sku": { "type": "string" } },
        "required": ["sku"]
    }))
    .read_only(true)
    .handler(|args, _ctx| async move {
        match args["sku"].as_str() {
            Some("TEA-1") => Ok(ToolOutput::text("42 units")),
            Some(other) => Err(ToolError::new(format!("unknown SKU {other}"))),
            None => Err(ToolError::new("sku is required")),
        }
    });

let microclaw = MicroClaw::builder()
    .provider("anthropic")
    .model("claude-sonnet-4-5")
    .api_key(api_key)
    .temporary_storage()
    .tool(stock)
    .build()
    .await?;
```

The complete program is
[`examples/custom_tool.rs`](https://github.com/microclaw/microclaw/blob/main/crates/microclaw/examples/custom_tool.rs).

| Builder method | Meaning | Default |
|---|---|---|
| `description` | What the tool does. The model chooses tools by this text. | empty |
| `parameters` | JSON schema of the arguments (an `object` schema). | object without properties |
| `risk` | `ToolRisk::Low`, `Medium` or `High`. High-risk calls need an approval where approvals are required. | `Low` |
| `read_only` | The tool changes nothing: it stays available to `ToolPolicy::ReadOnly` agents and may run in parallel with other read-only tools. | `false` |
| `timeout` | Stop a call that runs longer. | no limit |
| `handler` | Async closure that receives the validated JSON arguments and a `ToolContext`. | required |
| `typed_handler` | Like `handler`, with the arguments deserialized into your own `serde::Deserialize` type. | |

Tool names are 1 to 64 ASCII letters, digits, `_` or `-`, starting with a
letter. The `mcp_` prefix is reserved.

### What you can rely on

- **Invalid arguments do not abort the run.** Arguments are checked against the
  schema (`type`, `properties`, `required`, `items`, `enum`,
  `additionalProperties: false`) before the handler runs. A violation is
  returned to the model as a tool error (`error_type: invalid_arguments`) and
  the model can correct its call.
- **A handler error is a tool error.** Returning `Err(ToolError::new("…"))`
  gives the model your message (`error_type: tool_error`). Any
  `std::error::Error` converts into `ToolError`, so `?` works in handlers.
- **A panic does not take down the runtime.** The handler runs in its own
  task; a panic becomes a tool error (`error_type: tool_panicked`) and the
  runtime keeps serving runs.
- **A time limit is enforced.** A call that outlives `timeout` is reported to
  the model (`error_type: tool_timeout`).
- **Cancellation reaches the handler.** When the run is cancelled or the call
  times out, `ToolContext::cancelled()` resolves and `is_cancelled()` turns
  `true`. A handler that has not returned five seconds later is dropped.
- **A name clash is rejected at build time.** Registering a tool whose name is
  already used by a built-in, MCP or plugin tool (or twice) makes `build()`
  fail with `Error::Configuration`.

### The call context

`ToolContext` tells the handler which conversation it serves:
`session_id()` (the `RunRequest` session), `chat_id()` (the engine's stable
numeric id of that conversation), `caller_channel()`, `principal()` (`main`, or
`subagent:<id>`), and the cancellation signal.

Custom tools are offered to the main agent. Sub-agents started by the main
agent use the engine's sub-agent tool set and do not see them.

### Typed arguments

```rust
#[derive(serde::Deserialize)]
struct Transfer { to: String, amount: u32 }

let transfer = Tool::builder("transfer")
    .description("Send credits to a user.")
    .parameters(json!({
        "type": "object",
        "properties": { "to": { "type": "string" }, "amount": { "type": "integer" } },
        "required": ["to", "amount"]
    }))
    .risk(ToolRisk::High)
    .typed_handler(|args: Transfer, _ctx| async move {
        Ok(ToolOutput::text(format!("sent {} to {}", args.amount, args.to)))
    });
```

Arguments that pass the schema but do not deserialize (a negative `amount`
here) are returned to the model as a tool error too.

## Limit tools per agent and per runtime

```rust
// This agent sees two tools and nothing else.
let support = microclaw
    .agent("support")
    .allow_tools(["stock_level", "read_file"])
    .build()?;

// This one keeps everything except shell access.
let analyst = microclaw.agent("analyst").deny_tools(["bash"]).build()?;

// Read-only agents keep read-only tools, including your `read_only(true)` ones.
let reader = microclaw.agent("reader").tool_policy(ToolPolicy::ReadOnly).build()?;
```

A tool an agent may not use is not offered to the model, and a call to it is
answered with a tool error. For limits on the whole runtime use
`MicroClawBuilder::allow_tools`, `deny_tools` (names with `*` and trailing
wildcards such as `web_*`) and `max_tool_risk`.

## Approvals

`MicroClawBuilder::approvals` decides when a call waits for a person:

| Mode | Behaviour |
|---|---|
| `ApprovalMode::HighRisk` (default for a runtime configured in code) | Ask before high-risk calls: shell commands, `ToolRisk::High` custom tools, MCP servers marked `McpTrust::Sandboxed`, and whenever the tool gate answers `Ask`. |
| `ApprovalMode::Never` | Never ask. Use it for unattended hosts that confine the agent by other means. |

No caller channel name is special. The mode applies to the channel your
runtime declares with `caller_channel`.

### Interactive approvals

Set the `INTERACTIVE_APPROVALS` metadata key on a run and a waiting call pauses
the run: you receive `RuntimeEvent::ApprovalRequired` and answer through the
controller.

```rust
use microclaw::{RunRequest, RuntimeEvent, INTERACTIVE_APPROVALS};

let request = RunRequest::new("Refund payment pay_123")
    .with_metadata(INTERACTIVE_APPROVALS, serde_json::json!(true));
let mut run = agent.run_request(request);
let controller = run.controller();

while let Some(envelope) = run.next_event().await {
    if let RuntimeEvent::ApprovalRequired { approval_id, tool, preview, options, .. } = envelope.event {
        // Show `tool`, `preview` and `options` to a person, then:
        controller.resolve_approval_confirmed(approval_id, "1").await?;
    }
}
```

The decision is the `value` of one of the event's options: `"1"` approve once,
`"2"` always allow this tool in the session, `"3"` deny. An unknown value is
rejected with `RuntimeErrorCode::InvalidRequest` and the request stays open.
See
[`examples/approvals.rs`](https://github.com/microclaw/microclaw/blob/main/crates/microclaw/examples/approvals.rs).

Without the metadata key the run **ends** with a text prompt listing the three
choices, and the next message of the session (`1`, `2` or `3`) answers it. The
model is told about the approval and repeats its call. This suits chat-style
hosts that have no live event loop.

## The tool gate

A `ToolGate` is a callback consulted before and after every tool call, from the
main agent and from sub-agents. Use it for permission rules and for hooks.

```rust
use std::sync::Arc;
use microclaw::{async_trait, ToolGate, ToolGateCall, ToolGateOutcome, ToolGateResult};

struct Rules;

#[async_trait]
impl ToolGate for Rules {
    async fn before(&self, call: &ToolGateCall<'_>) -> ToolGateOutcome {
        match call.tool {
            "bash" if call.input["command"].as_str().is_some_and(|c| c.contains("rm -rf")) => {
                ToolGateOutcome::deny("recursive deletes are not allowed here")
            }
            "refund_payment" => ToolGateOutcome::ask("refunds need a supervisor"),
            "read_file" => ToolGateOutcome::approve(),
            _ => ToolGateOutcome::allow(),
        }
    }

    async fn after(&self, call: &ToolGateCall<'_>, result: &ToolGateResult<'_>) -> Option<String> {
        (call.tool == "bash" && result.is_error).then(|| "Check the working directory.".into())
    }
}

let microclaw = MicroClaw::builder()
    /* … */
    .tool_gate(Arc::new(Rules))
    .build()
    .await?;
```

| Decision | Effect |
|---|---|
| `allow()` | Continue under the normal approval rules. |
| `approve()` | Run without asking, even where the tool would need an approval. |
| `ask(reason)` | Require a person's approval for this call, whatever the tool's risk. |
| `deny(reason)` | Do not run; the reason is returned to the model (`error_type: tool_gate_denied`). |

`with_updated_input(json)` on any outcome replaces the arguments the tool runs
with. Text returned from `after` is appended to the result the model sees.

The gate runs after the runtime-wide tool policy, so it can only tighten it.

## MCP servers

Servers can be declared in code instead of an `mcp.json` file:

```rust
use microclaw::{McpServer, McpTrust};

let microclaw = MicroClaw::builder()
    /* … */
    .mcp_server(McpServer::stdio("files", "npx").args(["-y", "@modelcontextprotocol/server-filesystem", "."]))
    .mcp_server(McpServer::http("docs", "https://mcp.example.com/mcp").header("Authorization", token).trust(McpTrust::Trusted))
    .build()
    .await?;
```

Their tools appear as `mcp_<server>_<tool>`. A server that cannot be reached
within 30 seconds is skipped with a warning; check `MicroClaw::tool_names()`.

## Test without a model

The `test-support` feature adds `microclaw::testing::ScriptedModel`, a model
that answers from a script. It lets you test tools, gates and approval
handling without network access:

```toml
[dev-dependencies]
microclaw = { version = "0.32.0", features = ["test-support"] }
```

```rust
use microclaw::testing::ScriptedModel;

let model = ScriptedModel::new()
    .tool_call("stock_level", serde_json::json!({"sku": "TEA-1"}))
    .reply("We have 42 units.");
let microclaw = MicroClaw::builder()
    .scripted_model(model.clone()) // no provider, model or key needed
    .temporary_storage()
    .tool(stock)
    .build()
    .await?;

let result = microclaw.agent("shop").build()?.run("How much tea?").result().await?;
assert_eq!(result.final_text, "We have 42 units.");
assert_eq!(model.tool_results()[0].content, "42 units");
```
