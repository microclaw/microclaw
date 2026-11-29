# MicroClaw

`microclaw` embeds the MicroClaw Agent Engine in a Rust application: a provider-neutral agent
loop with built-in tools (files, shell, web, memory), your own tools, Skills, MCP servers,
sub-agents, human approvals, checkpoints, an OS shell sandbox and SQLite-backed sessions. It is
the same engine that runs inside the MicroClaw Server, behind a small facade, without Server,
channel or Web code in your dependency graph.

```toml
[dependencies]
microclaw = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
serde_json = "1"
```

```rust,no_run
use microclaw::{MicroClaw, Tool, ToolOutput};
use serde_json::json;

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
// A function of your application the agent can call.
let weather = Tool::builder("get_weather")
    .description("Current weather for a city.")
    .parameters(json!({
        "type": "object",
        "properties": { "city": { "type": "string" } },
        "required": ["city"]
    }))
    .read_only(true)
    .handler(|args, _ctx| async move {
        Ok(ToolOutput::text(format!("Sunny in {}", args["city"])))
    });

// Everything is configured in code: no file, no environment variable.
let microclaw = MicroClaw::builder()
    .provider("anthropic")
    .model("claude-sonnet-4-5")
    .api_key(std::env::var("ANTHROPIC_API_KEY")?)
    .data_dir("./agent-data")
    .tool(weather)
    .build()
    .await?;

let agent = microclaw.agent("assistant").build()?;
let result = agent.run("What is the weather in Paris?").result().await?;
println!("{}", result.final_text);
microclaw.shutdown().await;
# Ok(())
# }
```

## Feature presets

| Feature | Use it when | Crates in the tree |
|---|---|---|
| `minimal` | You only exchange MicroClaw run data: requests, results, events, controls, Worker frames. No async runtime. | 20 |
| `runtime` | You write the executor yourself and want MicroClaw's run lifecycle (`Runtime`, `RunExecutor`, Agent and Run handles, Workers). Needs Tokio. | 29 |
| `standard` (default) | You want the Agent Engine: `MicroClaw::builder()`, providers, tools, sessions, Skills, MCP, approvals, checkpoints, sandbox. | 208 |
| `full` | You also want remote Workers over WebSocket, PDF rendering, OpenTelemetry export and ACP sub-agents. | 481 |

Other features: `remote-worker`, `document-tools`, `otel`, `acp`, `sqlite-vec`, `journald`, and
`test-support` (a scripted model for tests). `server-internals` and `cli` exist for the MicroClaw
Server; they are not part of the public API and are exempt from semver.

The minimum supported Rust version is 1.93. Everything from `runtime` upward needs a Tokio
runtime; the engine needs the multi-threaded one.

## What you get

- **Custom tools.** `Tool::builder(name)…handler(…)`. Arguments are validated against your JSON
  schema; invalid arguments, handler errors, panics and timeouts are returned to the model as
  tool errors and the run continues.
- **Approvals.** High-risk tool calls (shell commands, your `ToolRisk::High` tools) wait for a
  person: in-run through `RuntimeEvent::ApprovalRequired`, or as a prompt the next message
  answers. A `ToolGate` adds your own allow / ask / deny rules for every tool call.
- **Events and controls.** A `RunHandle` streams ordered events and resolves to one terminal
  `RunResult`; a cloneable `RunController` cancels, steers and answers approvals.
- **Sessions.** Named conversations that survive restarts; history, fork, rewind, compaction,
  handoff, context and usage accounting, image input.
- **Workspaces.** Point the agent at a project directory, confine its shell commands with
  Seatbelt, bubblewrap or Landlock, and undo its changes with checkpoints. A requested sandbox
  is never dropped silently: `build()` fails with `Error::SandboxUnavailable` instead.
- **Skills, MCP servers and plugins**, discovered from directories or declared in code.
- **Structured errors.** `Error` is a `#[non_exhaustive]` enum (configuration, provider with
  HTTP status and retryability, tool, sandbox unavailable, storage, cancelled, timeout,
  approval denied, …) with `source()`.
- **Tests without a network.** `microclaw::testing::ScriptedModel` answers model calls from a
  script.

## Examples

Each example in [`examples/`](https://github.com/microclaw/microclaw/tree/main/crates/microclaw/examples)
compiles in CI:

| Example | Shows |
|---|---|
| `custom_tool` | Registering a tool (under 40 lines) |
| `streaming_events` | Driving a UI from the event stream |
| `approvals` | A human approval round trip inside one run |
| `cancellation` | Stopping a run and telling cancelled from finished |
| `workspace_sandbox` | A project workspace with the OS sandbox |
| `axum_service` | Serving an agent from an axum web service with server-sent events |
| `sessions` | Resume, history, fork, rewind, compact |
| `checkpoints` | Snapshot and restore the working directory |
| `configured_skilled_agent`, `managed_skills`, `delegated_tasks` | Starting from a YAML file, managing Skills, listing sub-agent tasks |
| `custom_executor` | The `runtime` feature with your own executor |
| `minimal_protocol` | The protocol types alone |

## Stability

From 1.0.0 the crate follows semantic versioning for everything reachable without the
`server-internals` and `cli` features. Types marked `#[non_exhaustive]` gain variants and fields
in minor versions; deprecated items keep working for at least two minor versions; the minimum
supported Rust version only rises in a minor version. CI runs `cargo semver-checks` on every pull
request. The complete public surface is listed in
[`docs/operations/sdk-public-api-1.0.md`](https://github.com/microclaw/microclaw/blob/main/docs/operations/sdk-public-api-1.0.md).

## Guides

- [SDK overview and migration from `microclaw-sdk` 0.31](https://microclaw.org/docs/sdk)
- [Quickstart](https://microclaw.org/docs/sdk-quickstart)
- [Agents, runs, events, and controls](https://microclaw.org/docs/sdk-concepts)
- [Custom tools, approvals, and the tool gate](https://microclaw.org/docs/sdk-tools)
- [Sessions, context, and images](https://microclaw.org/docs/sdk-sessions)
- [Workspaces, sandbox, and checkpoints](https://microclaw.org/docs/sdk-workspace)
- [Skills in embedded applications](https://microclaw.org/docs/sdk-skills)
- [Main Agent delegation](https://microclaw.org/docs/sdk-delegation)
- [Local and remote Workers](https://microclaw.org/docs/sdk-workers)
- [Features and dependency weight](https://microclaw.org/docs/sdk-features)
