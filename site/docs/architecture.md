---
id: architecture
title: Architecture - Core Principles
sidebar_position: 9
---

This section explains how MicroClaw supports two products without forking
agent behavior. The always-on Server and third-party Rust applications both
enter the same Agent Engine through stable SDK and Runtime boundaries.

## Design goals

- Platform-agnostic agent core: conversation and tool behavior is not coupled to Server channel handlers or any UI.
- Two consumers, one execution model: the Server and embedded applications use the same providers, tools, policy, checkpoints, and runtime events.
- Safe-by-default execution: tool risk levels, approvals for high-risk tools, an OS sandbox for shell commands when one is available.
- Durable state: sessions, messages, tasks, and memory persisted in SQLite (long-term memory optionally in Postgres).
- Native Rust distribution: the Server is one standalone binary, `microclaw`.
- Embeddability: applications use a small Rust facade without importing Server, Web, or channel code.
- Extensibility: MCP tools, local Skills, built-in tools, and an embedder's own tools, with clear boundaries.

## Layers

```mermaid
flowchart TB
  server["MicroClaw Server<br/>package microclaw-server, src/<br/>channels, web, scheduler, setup, ACP"]
  app["Your Rust application"]

  subgraph crate["crate microclaw (crates/microclaw)"]
    facade["facade (crate root)<br/>MicroClaw, MicroClawBuilder, AgentBuilder,<br/>Tool, ToolGate, Error"]
    runtime["runtime/ (feature runtime)<br/>Runtime, RunExecutor, RunHandle,<br/>RunController, Workers"]
    engine["engine/ (feature engine)<br/>agent loop, LLM providers, tools, Skills,<br/>MCP, hooks, memory, storage, sandbox"]
    protocol["protocol/ (always compiled)<br/>run_protocol, runtime_event"]
    facade --> runtime
    facade --> engine
    runtime --> protocol
    engine --> protocol
  end

  server -- "feature server-internals<br/>(direct access to the engine)" --> engine
  app -- "public API (semver)" --> facade

  engine --> db[("SQLite, schema v50<br/>optional Postgres memory store")]
  engine --> ext["LLM providers (Anthropic,<br/>OpenAI-compatible), MCP servers"]
```

The Server reaches the engine modules directly; `server-internals` exists only
for it and is exempt from semver. An embedded application builds a client with
`MicroClaw::builder()`, creates an agent from an `AgentProfile`, submits a
`RunRequest`, and reads ordered `RuntimeEvent`s and a final `RunResult`.

## One Server turn

```mermaid
flowchart TB
  chat["Telegram / Discord / Slack / webhook<br/>adapter: src/channels/NAME.rs<br/>translates the event into InboundMessage"]
  web["Web UI and HTTP API<br/>src/web/, routes under /api/v1<br/>own SSE run path"]
  other["scheduler, ACP server"]

  chat --> inbound["channels::inbound::process_inbound<br/>drop checks, slash commands, storage,<br/>mention gating, turn queue, typing"]

  inbound --> turn
  web --> turn
  other --> turn

  turn["engine/agent_engine.rs: run_agent_turn<br/>load session, recall memory, compact context"]
  turn --> llm["LLM provider (engine/llm/)"]
  llm -- "tool_use" --> tools["ToolRegistry::execute_with_auth<br/>risk, approval, sandbox, audit"]
  tools -- "tool result" --> llm
  llm -- "final text" --> out["save session, deliver the reply<br/>channel adapter; delivery outbox on a failed send"]
```

All entry points call the same loop: the `process_with_agent*` functions are
shorthands for `run_agent_turn`. The loop repeats provider call and tool
execution up to `max_tool_iterations`. `microclaw run -p` and the SDK enter the
same function through the engine's `HeadlessRuntime`.

## Core modules

All library code lives in one crate, `microclaw` (`crates/microclaw`), the only package published to crates.io:

- `microclaw::protocol` (`crates/microclaw/src/protocol/`): Agent, Run, Worker, and event contracts (`run_protocol`, `runtime_event`). Always compiled.
- runtime (`crates/microclaw/src/runtime/`, feature `runtime`): `Runtime`, `RunExecutor`, `RunHandle`, `RunController`, and Workers. Needs only Tokio. Its types are exported at the crate root. The WebSocket Worker is behind `remote-worker`.
- `microclaw::engine` (`crates/microclaw/src/engine/`, feature `engine`): the provider-neutral agent loop (`agent_engine.rs`), `llm/`, `tools/`, `config/`, Skills, MCP, hooks, memory, and under `internal/` storage, the tool runtime (risk, sandbox, path guard), channel traits, and observability. Private to the crate; the `server-internals` feature exposes it to the MicroClaw Server only.
- crate root (`lib.rs`, `client.rs`, `builder.rs`, `options.rs`, `tool.rs`, `tool_gate.rs`, `error.rs`, `types.rs`): the supported embedding facade. Feature presets: `minimal` (protocol) < `runtime` < `standard` (default, the engine) < `full`.
- root `src/` (package `microclaw-server`, binary `microclaw`, not published): CLI, setup, Web UI and HTTP API, channel adapters and the inbound pipeline, scheduler, delivery outbox, ACP server, upgrade. `src/lib.rs` re-exports engine modules under their old paths (for example `crate::agent_engine`).

## Product boundaries

| Boundary | MicroClaw Server | `microclaw` crate application | Shared core |
|---|---|---|---|
| Primary role | Always-on service and delivery hub | Agent behavior inside your own product | Agent execution and policy |
| Interface | Chat adapters (Telegram, Discord, Slack, webhook), Web UI, HTTP/SSE/WebSocket, A2A, ACP | Rust API: `AgentProfile`, `RunRequest`, events, controls | Provider-neutral messages and runtime events |
| Lifecycle | Long-running channels, schedules, background tasks | Owned by the host application | Cancellation, checkpoints, tool loop |
| Data | `~/.microclaw` by default (`data_dir`) | A data directory the host chooses | SQLite-backed storage |
| Platform | macOS, Linux, Windows | Wherever Rust 1.93+ builds | One Rust crate |

## Recommended reading order

1. [Context Lifecycle](./architecture-context)
2. [Embed MicroClaw in Rust](./sdk)
3. [Skills Architecture](./architecture-skills)
4. [MCP Architecture](./architecture-mcp)
5. [Channels and Gateway](./architecture-channels)

## Execution policy layer

Each tool has an execution policy tag (`ToolExecutionPolicy` in
`engine/internal/tool_runtime/runtime.rs`):

- `host-only`
- `sandbox-only`
- `dual`

Current assignment:

- `bash`: `dual` (runs in the sandbox when one is active, otherwise on the host)
- every other tool, including `write_file`, `edit_file`, and `apply_patch`: `host-only`

The policy is checked before execution, together with the risk and approval checks.
