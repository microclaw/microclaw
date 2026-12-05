---
id: sdk-features
title: Features and dependency weight
description: Select a MicroClaw library feature preset and understand what each one compiles.
---

# Features and dependency weight

Applications depend on one crate, `microclaw`. Its cargo features control how
much implementation enters the dependency graph while preserving the same
public run protocol.

## Presets

| Preset | Contains | Crates in the tree | Clean debug build |
|---|---|---|---|
| `minimal` | Protocol types only (`microclaw::protocol`, re-exported at the crate root) | 20 | 3 s |
| `runtime` | `minimal` + `Runtime`, `RunExecutor`, Agent and Run handles, `LocalWorker`, `RemoteWorker` | 29 | 3 s |
| `standard` (default) | `runtime` + the Agent Engine: `MicroClaw::builder()`, providers, tools, sessions, Skills, MCP, approvals, checkpoints, shell sandbox | 208 | 26 s |
| `full` | `standard` + `remote-worker` + `document-tools` + `otel` + `acp` + `sqlite-vec` + `memory-postgres` | 481 | 45 s |

The numbers were measured for 1.0.0 on a 12-core Apple-silicon Mac with
`cargo build` from an empty target directory, and with
`cargo tree -e normal --prefix none | sort -u | wc -l`. They have not been
measured again since; `full` has gained features after 1.0.0 (`memory-postgres`
in 1.4), so its numbers are a lower bound. CI
(`scripts/ci/check_runtime_boundaries.sh`) fails when the `minimal`, `runtime`
or `standard` tree grows past its recorded bound, when Tokio, Reqwest, SQLite,
Typst or OpenTelemetry appear in the `minimal` tree, and when Typst,
OpenTelemetry, ACP or the WebSocket transport appear in the `standard` tree.

## Feature recipes

### The Agent Engine (default)

```toml
microclaw = { version = "1.8.4" }
```

Providers, built-in and custom tools, memory, Skills, MCP, hooks, sub-agents,
sessions and the shell sandbox.

### Protocol only

```toml
microclaw = { version = "1.8.4", default-features = false, features = ["minimal"] }
```

The request, result, event, control, and Worker wire types, with no async
runtime. `Runtime`, `Agent`, and `RunExecutor` are **not** part of `minimal`;
add `runtime` for them.

### Your own executor, with a remote Worker transport

```toml
microclaw = { version = "1.8.4", default-features = false, features = ["runtime", "remote-worker"] }
```

For a control-plane application that submits work to another process, or a
host that implements `RunExecutor` itself. Tokio is the only heavy dependency.

## Optional features

| Feature | Adds | In `full` |
|---|---|---|
| `remote-worker` | `WebSocketWorkerTransport` and `WorkerHost` (`tokio-tungstenite`, `rustls`) | yes |
| `document-tools` | The `render_pdf` tool (Typst) | yes |
| `otel` | OTLP export of traces, metrics and logs, configured in the `observability` section of a configuration file | yes |
| `acp` | Sub-agents that run an external Agent Client Protocol agent | yes |
| `sqlite-vec` | Vector search for memory | yes |
| `memory-postgres` | Long-term memory in Postgres (`memory.backend: postgres` in a configuration file), with pgvector for semantic recall | yes |
| `journald` | Logging to the systemd journal | no |
| `test-support` | `microclaw::testing::ScriptedModel`, a scripted model for tests | no |

Without `otel`, a configured `observability` section is ignored. Without
`acp`, a sub-agent that targets an ACP runtime fails with a message naming the
missing feature. Without `document-tools`, the `render_pdf` tool is not
offered.

## Not part of the public API

The `server-internals` and `cli` features expose the Agent Engine modules and
command-line parsers to the MicroClaw Server. They are exempt from semver and
may change in any release; do not enable them in applications.

## Crate layout

| Module | Responsibility |
|---|---|
| crate root | The application-facing API: `MicroClaw`, `MicroClawBuilder`, `Tool`, `ToolGate`, `Agent`, `Runtime`, `Error`, data types |
| `microclaw::protocol` | Serializable run protocol and events (always compiled) |
| `microclaw::testing` | Test doubles (`test-support`) |
| Agent Engine (internal) | Persistence, tools, providers, sandbox; compiled by `standard` and above, not nameable from outside |

The 0.x crates `microclaw-core`, `microclaw-engine`, and `microclaw-sdk` are
deprecated. See
[Migrating from `microclaw-sdk` 0.31](./embedding-rust.md#migrating-from-microclaw-sdk-031).
