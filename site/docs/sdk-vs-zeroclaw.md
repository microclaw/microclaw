---
id: sdk-vs-zeroclaw
title: MicroClaw SDK and ZeroClaw as Rust libraries
description: A factual comparison of the two Rust agent runtimes for one use, embedding an agent in your own Rust program, as of December 2026.
---

# MicroClaw SDK and ZeroClaw as Rust libraries

[ZeroClaw](https://github.com/zeroclaw-labs/zeroclaw) is the other widely used
agent runtime written in Rust. It is a strong product and a much bigger
project than MicroClaw. This page compares the two for one use only: putting
an agent inside a Rust program you own. It does not compare them as chat bots
or assistants.

The ZeroClaw facts are as of 2026-12-02: ZeroClaw 0.9.0 (released
2026-11-12, repository at commit `cdb3e93e`). The MicroClaw column was written
for 1.3.0 and checked again against 1.8.1. ZeroClaw moves fast. If
something here is out of date, please
[open an issue](https://github.com/microclaw/microclaw/issues).

## At a glance

| | MicroClaw SDK | ZeroClaw |
|---|---|---|
| What you depend on | one crate, [`microclaw`](https://crates.io/crates/microclaw), with features `minimal` < `runtime` < `standard` < `full` | 24 library crates at 0.9.0. `zeroclaw` is the umbrella crate; the agent loop is in `zeroclaw-runtime`. |
| Positioned as | a library with a semver promise, plus a Server built on it | "a **product**, not a library ecosystem" ([FND-001 §4.4.1](https://github.com/zeroclaw-labs/zeroclaw/blob/master/docs/book/src/foundations/fnd-001-intentional-architecture.md)) |
| API stability | semver since 1.0.0; the [public API](https://github.com/microclaw/microclaw/blob/main/docs/operations/sdk-public-api-1.0.md) is listed and checked by `cargo-semver-checks` in CI; removals are deprecated for two minor releases first | the runtime, tools and API crates are "Experimental": "No stability guarantee. May break in PATCH releases." ([agent guidelines](https://github.com/zeroclaw-labs/zeroclaw/blob/master/docs/book/src/contributing/agent-guidelines.md)) |
| Embedding guide | [quickstart](./sdk-quickstart), [end-to-end example](./sdk-governed-agent), 14 compiled examples | none found; the runtime composition entry point is a [proposal](https://github.com/zeroclaw-labs/zeroclaw/blob/master/docs/book/src/architecture/runtime-composition.md) |
| License, MSRV | MIT; Rust 1.93, edition 2021 | MIT or Apache-2.0; Rust 1.96, edition 2024 |

## What an embedding host gets

| Need | MicroClaw SDK | ZeroClaw 0.9 |
|---|---|---|
| Your own tools in Rust | `Tool::builder(...)` with a JSON Schema the runtime checks before your handler runs, risk level, timeouts | implement the `Tool` trait in `zeroclaw-api`; also WASM tool plugins |
| Allow, ask or deny each call in host code | `ToolGate` with `allow` / `approve` / `ask` / `deny` and rewritten arguments, plus an `after` hook | hook trait: `before_tool_call` continues (possibly rewritten) or cancels |
| A person approves risky calls | in-run approvals: the run pauses on `ApprovalRequired` and the host answers with `resolve_approval_confirmed` from its own UI | approval per risk profile (`supervised` by default), through a channel, the CLI or ACP; a host-supplied approval UI was not verified |
| Token and cost limits | `Budget`: tokens or USD per run, per session, per session per day, per day ([1.3](./sdk-governed-agent#budgets)) | daily and monthly USD limits, actions per hour; a per-turn token cap was not verified |
| Tests without a model | `microclaw::testing::ScriptedModel`: script replies and tool calls, inspect every request | `zeroclaw-eval` replays scripted responses for evals; no exported mock provider |
| Run control | a `RunHandle` with an event stream, cancel, steer, and a typed `RunResult` / `Error` with `ErrorKind` | `turn`, `run_single`, and `turn_streamed` with `TurnEvent`s and a cancellation token |
| Sessions | persisted in SQLite with compaction, checkpoints and handoff | `SessionBackend` in `zeroclaw-infra`; wiring it from a library caller was not verified |
| Shell sandbox | bubblewrap or Landlock (Linux), Seatbelt (macOS), or a container; `build()` fails if the sandbox you asked for is missing | Landlock, Firejail, Bubblewrap, Docker or Seatbelt; Landlock and Bubblewrap are not in the default features |
| MCP | client, servers added with `McpServer` and a trust level | client, tools granted per agent |

Both runtimes can do the core job: a Rust host can supply tools, see each
call before it runs, stream events and limit spending.

## Where each one fits

ZeroClaw fits if you want the ZeroClaw product itself: its gateway, channels,
WASM plugins, hardware support and a much larger community. You can also use
its crates directly and follow its releases closely, accepting that the
runtime API may change in any release until its 1.0.

The MicroClaw SDK fits if the agent is one part of your own service and you
want:
- One dependency whose API does not break within a major version.
- Governance in host code: a gate, approvals in your own UI, and budgets that end a run with a typed error.
- Tests of that governance that run in CI without a model key.

The [refund desk](./sdk-governed-agent) example shows all three in about 300
lines.

## How this page is kept honest

Every ZeroClaw fact links to its source or is marked "not verified". We
compared documented features and public APIs. We did not run benchmarks, so
this page makes no performance claims. Corrections are welcome.
