---
id: architecture
title: Architecture - Core Principles
sidebar_position: 9
---

This section explains how MicroClaw supports two products without forking
agent behavior. The always-on Server and third-party Rust applications both
enter the same Agent Engine through stable SDK and Runtime boundaries.

## Design goals

- Platform-agnostic agent core: conversation + tool behavior is not coupled to Server channel handlers or any UI.
- Multiple consumers, one execution model: Server and embedded applications consume the same provider-neutral requests, tools, policy, checkpoints, and runtime events.
- Safe-by-default execution: tool permissions, risk levels, and explicit approval for dangerous operations.
- Durable state: sessions, messages, tasks, and memory persisted in SQLite/filesystem.
- Native Rust distribution: Server remains a predictable standalone service.
- Embeddability: applications use a small Rust facade without importing Server, Web, channel, or desktop UI code.
- Extensibility: MCP tools + local Skills + built-in tools, with clear boundaries.

## High-level runtime flow

```text
Server / third-party Rust applications
                     |
        microclaw (crate-root facade)
                     |
              microclaw::engine
       Agent Loop + providers + Skills
       tools + policy + memory + MCP
       runtime + Worker + persistence
                     |
             microclaw::protocol
```

Server translates channel ingress and delivery at its adapters. Embedded applications create an `AgentProfile`, submit a
`RunRequest`, and consume the same ordered events and terminal `RunResult`.

## Core modules

All library code lives in one crate, `microclaw` (`crates/microclaw`), the only package published to crates.io:

- `microclaw::protocol` (`src/protocol/`): stable Agent, Run, Worker, error, LLM, and event contracts. Always compiled.
- `microclaw::engine` (`src/engine/`): the concrete provider-neutral Agent Loop plus runtime, Worker, persistence, channels, observability, Skills, hooks, memory, and tool implementation. Compiled with the `engine` cargo feature and private to the crate; the `server-internals` feature exposes it to the MicroClaw Server only and is exempt from semver.
- crate root (`src/lib.rs` and the facade modules beside it): supported embedding facade; `minimal`, `standard`, and `full` are cargo features.
- root `src/` (package `microclaw-server`, binary `microclaw`, not published): Server CLI, Web/API, scheduler, gateway, and concrete channel assembly; it re-exports Engine modules temporarily for source compatibility.

## Product boundaries

| Boundary | MicroClaw Server | `microclaw` crate application | Shared core |
|---|---|---|---|
| Primary role | Always-on service and delivery hub | Agent behavior inside your own product | Agent execution and policy |
| Interface | Chat adapters, Web UI, HTTP/SSE/WebSocket, A2A/ACP | Rust API: `AgentProfile`, `RunRequest`, events, controls | Provider-neutral messages and runtime events |
| Lifecycle | Long-running channels, schedules, background tasks | Owned by the host application | Recovery, cancellation, checkpoints, tool loop |
| Data | `~/.microclaw` | A data directory the host chooses | SQLite-backed storage |
| Platform | macOS, Linux, Windows | Wherever Rust 1.93+ builds | Portable Rust crates |

## Recommended reading order

1. [Context Lifecycle](./architecture-context)
2. [Embed MicroClaw in Rust](./sdk)
3. [Skills Architecture](./architecture-skills)
4. [MCP Architecture](./architecture-mcp)
5. [Channels and Gateway](./architecture-channels)

## Execution policy layer

Tool runtime includes an explicit execution policy tag:
- `host-only`
- `sandbox-only`
- `dual`

Current baseline:
- `bash`: `dual`
- file mutation tools (`write_file`, `edit_file`): `host-only`

Policy is evaluated before execution and combined with risk/approval checks.
