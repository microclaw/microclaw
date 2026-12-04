---
id: sdk-concepts
title: Agents, runs, and controls
description: Understand the stable lifecycle contracts exposed by the microclaw crate.
---

# Agents, runs, and controls

The SDK separates reusable Agent configuration from one execution attempt.
This keeps identity and policy stable while allowing many independent runs.

## Lifecycle

```text
MicroClaw runtime
  └─ Agent (an AgentProfile)
       └─ RunRequest
            ├─ ordered RuntimeEventEnvelope stream
            ├─ RunController commands
            └─ one terminal RunResult or RuntimeError
```

### Runtime

`MicroClaw` owns the configured runtime and the discovered Skill catalog. Build
it once and reuse it. `max_concurrent_runs` bounds execution admitted by that
runtime; it is not a request timeout.

### Agent

An Agent has an `AgentProfile`: name, optional system prompt, selected Skills,
a tool policy, and optional allow and deny lists of tools. Build separate
Agents when identities or tool access differ:

```rust
let reviewer = microclaw
    .agent("reviewer")
    .system_prompt("Review changes and explain concrete risks.")
    .tool_policy(ToolPolicy::ReadOnly)
    .deny_tools(["web_search"])
    .build()?;
```

### Run

Calling `agent.run(...)` creates a `RunHandle`. A run has its own ID, request,
session identity, ordered events, controls, status, and terminal result. The
same Agent can start multiple runs subject to runtime capacity. Use
`agent.run_in_session(session, prompt)` to continue a named conversation; see
[Sessions](./sdk-sessions). Dropping a `RunHandle` does not stop its run.

## Events and terminal results

Use runtime events for progressive UI and observability: text deltas, plans,
tool activity, approval requests, process updates, and lifecycle changes. Store
the sequence number when projecting events so duplicate delivery can be ignored.

Do not reconstruct the final answer from text deltas. Await `RunResult`, which
contains the authoritative final text, session ID, and terminal status.

`RuntimeEvent` is `#[non_exhaustive]`: new event kinds arrive in minor
versions, so always keep a wildcard arm in a `match`.

## Controls

Clone `run.controller()` before moving the handle into an event-consumer task.
The controller can:

- cancel work;
- steer an active run with additional input;
- answer an approval request using one of the options emitted by the runtime.

The plain methods (`cancel`, `steer`, `resolve_approval`) send the request and
return. The `_confirmed` variants wait until the engine accepted it, and fail
with `RuntimeErrorCode::Unavailable` when the run had already finished. A
cancelled run ends with `RunStatus::Cancelled`; a run that exceeds
`MicroClawBuilder::run_timeout` ends with `RunStatus::TimedOut`.

```rust
let mut run = agent.run("Write a long report.");
let controller = run.controller();
tokio::spawn(async move {
    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    let _ = controller.cancel_confirmed().await;
});
while let Some(envelope) = run.next_event().await { /* render */ }
match run.result().await?.status {
    RunStatus::Cancelled => println!("stopped"),
    RunStatus::Completed => println!("done"),
    other => println!("{other:?}"),
}
```

Approval requests and their answers are described in
[Custom tools, approvals, and the tool gate](./sdk-tools#approvals).

## Error handling

Builder, Agent and session methods return `microclaw::Error`, a
`#[non_exhaustive]` enum with one variant per kind of failure:
`Configuration`, `Provider { status, retryable, .. }`, `Tool`,
`SandboxUnavailable`, `Storage`, `Cancelled`, `Timeout`, `BudgetExceeded`,
`ApprovalDenied`, `InvalidRequest`, `SkillUnavailable`, `Unavailable`, and
`Internal`.
`Error::kind()` gives a coarse `ErrorKind`, `is_retryable()` says whether
trying again can help, and `source()` exposes the underlying cause.

A run reports failure in its result, not as an `Err`: check
`RunResult::status` and `RunResult::error`, a serializable `RuntimeError` with
a `RuntimeErrorCode`. `Error` converts from `RuntimeError`, so one `match`
covers both:

```rust
use microclaw::{Error, RunStatus};

let result = agent.run("hello").result().await?;
if result.status == RunStatus::Failed {
    match Error::from(result.error.expect("failed runs carry an error")) {
        Error::Provider { status: Some(429), .. } => { /* back off and retry */ }
        Error::Provider { retryable: true, .. } => { /* retry */ }
        other => return Err(other.into()),
    }
}
```

Ordinary tool failures are not run failures: they are returned to the model,
which usually recovers. Display messages to operators, but branch on the
variant or code instead of parsing strings.

## Shutdown

Call `MicroClaw::shutdown().await` to stop accepting new work and wait for active
and queued runs to drain. Runs started afterwards fail with a retryable
`Unavailable` error. A `LocalWorker` also exposes `wait_for_idle()` when
the host manages Worker availability separately. See [Workers](./sdk-workers).
