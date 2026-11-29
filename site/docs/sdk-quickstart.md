---
id: sdk-quickstart
title: SDK quickstart
description: Run a MicroClaw agent from a Rust application and consume its result.
---

# SDK quickstart

This path embeds the MicroClaw Agent Engine and keeps configuration in your
application: no configuration file and no MicroClaw environment variable is
needed. It requires Rust 1.93 or newer and a multi-threaded Tokio runtime.

## 1. Add dependencies

```toml title="Cargo.toml"
[dependencies]
microclaw = { version = "0.32.0" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
serde_json = "1"
```

The default feature set (`standard`) contains the Agent Engine. See
[Features and dependency weight](./sdk-features) for the other presets.

## 2. Configure and run an Agent

```rust title="src/main.rs"
use microclaw::MicroClaw;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let microclaw = MicroClaw::builder()
        .provider("openai")
        .model("gpt-5")
        .api_key(std::env::var("OPENAI_API_KEY")?)
        .data_dir("./agent-data")
        .caller_channel("my-rust-app")
        .build()
        .await?;

    let agent = microclaw
        .agent("assistant")
        .system_prompt("Be concise.")
        .build()?;

    let result = agent.run("Summarize what you can do in two sentences.").result().await?;
    println!("{}", result.final_text);
    microclaw.shutdown().await;
    Ok(())
}
```

Set `OPENAI_API_KEY`, then run the application with `cargo run`. The API key
stays owned by the host application: the builder reads nothing from the
environment, and the key is never written to disk.

`data_dir` is where sessions, memory, Skills, and checkpoints live. Use
`.temporary_storage()` instead for tests and one-shot jobs. Any
OpenAI-compatible service works with `.provider(...)` plus `.base_url(...)`;
`microclaw::model_providers()` lists the providers known by name.

## 3. Stream progress

Keep the `RunHandle` mutable and read events before taking its terminal result:

```rust
use microclaw::RuntimeEvent;

let mut run = agent.run("What day is it today?");
while let Some(envelope) = run.next_event().await {
    match envelope.event {
        RuntimeEvent::TextDelta { delta } => print!("{delta}"),
        RuntimeEvent::ToolStart { name, .. } => eprintln!("[tool] {name}"),
        _ => {} // new event kinds arrive in minor versions
    }
}
let result = run.result().await?;
```

Events are ordered by `sequence`. Treat `RunResult` as the authoritative
terminal outcome; events are the live projection for a UI, log, or protocol.

## 4. Add a tool of your own

```rust
use microclaw::{Tool, ToolOutput};
use serde_json::json;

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

let microclaw = MicroClaw::builder()
    /* provider, model, api_key, data_dir as above */
    .tool(weather)
    .build()
    .await?;
```

[Custom tools, approvals, and the tool gate](./sdk-tools) covers validation,
errors, risk levels, and human approval.

## Integration checklist

A first integration is complete when the host application can:

- build one `MicroClaw` value and reuse it rather than rebuilding per request;
- create an Agent with an explicit name and tool access;
- consume ordered events for live progress and use `RunResult` for completion;
- classify failures through `RunStatus`, `RuntimeErrorCode`, and `Error`
  instead of matching text;
- cancel an active run and shut the runtime down cleanly.

## Defaults worth knowing

| Setting | Default for a runtime built in code |
|---|---|
| Approvals | The agent asks before high-risk tool calls (shell commands). A run that needs an approval ends with a prompt unless it opted in to [interactive approvals](./sdk-tools#interactive-approvals). Use `.approvals(ApprovalMode::Never)` for unattended hosts. |
| Shell sandbox | Off. Turn it on with `.shell_sandbox(ShellSandbox::workspace_write())`. |
| Working directory | `<data dir>/working_dir`, one sub-directory per session. Use `.workspace(path)` for a project. |
| Concurrent runs | 4; further runs queue. |

## YAML configuration instead

Applications that already use a MicroClaw configuration file can load it:

```rust
let microclaw = MicroClaw::builder_from_config_file("microclaw.config.yaml")
    .caller_channel("my-rust-app")
    .build()
    .await?;
```

Builder setters override the file. `MicroClaw::builder_from_environment()`
follows MicroClaw's configuration discovery (`MICROCLAW_CONFIG`, then
`microclaw.config.yaml` in the current directory); it is the only constructor
that reads the environment. A file used this way does not need an enabled
channel.

## Common failures

| Symptom | What to check |
|---|---|
| `Error::Configuration` from `build()` | A missing provider, model, key, or storage setting; a custom tool name that is already taken. |
| `Error::SandboxUnavailable` from `build()` | A shell sandbox was requested and this machine has none. See [the sandbox section](./sdk-workspace#shell-sandbox). |
| `RunStatus::Failed` with `RuntimeErrorCode::Provider` | Provider reachability or credentials; retry only when `retryable` is true. |
| The final text is an approval prompt | A high-risk tool needs a person. Answer in the session, opt in to interactive approvals, or change the approval mode. |
| A Skill is listed but unavailable | Read its catalog diagnostic; install its dependency or enable it before starting the run. |
| Shutdown does not finish immediately | It waits for active runs: cancel them first if they should not complete. |
