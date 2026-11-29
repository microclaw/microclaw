---
id: sdk-features
title: Features and crate boundaries
description: Select a MicroClaw SDK feature preset and understand the supported crate boundaries.
---

# Features and crate boundaries

Applications depend on one crate, `microclaw`. Its feature presets
control how much implementation enters the dependency graph while preserving
the same public run protocol.

## Feature recipes

### Complete embedded Agent Engine

```toml
microclaw = { version = "0.32.0", features = ["full"] }
```

Use this for providers, tools, memory, Skills, MCP, hooks, Subagents, and Worker
transport in one host.

### Protocol-only integration

```toml
microclaw = {
  version = "0.32.0",
  default-features = false,
  features = ["minimal"]
}
```

Use the stable request, result, event, control, and Worker wire contracts without
compiling the Agent Engine or any of its dependencies. Add `standard` when the host
also needs `Runtime`, `Agent`, and `RunExecutor`.

The `minimal` graph excludes the Agent Engine, Reqwest, SQLite, Tokio, Typst, and
OpenTelemetry. The `standard` graph also excludes the Typst/PDF renderer; `full`
enables the `document-tools` feature.

### Runtime plus remote Worker transport

```toml
microclaw = {
  version = "0.32.0",
  default-features = false,
  features = ["standard", "remote-worker"]
}
```

Use this for a control-plane application that submits work to another process.

## Published crate topology

From 1.0.0, crates.io carries one supported crate, `microclaw`. It has three layers:

| Module | Responsibility |
|---|---|
| crate root | Supported application-facing facade |
| `microclaw::protocol` | Stable run protocol, events, shared errors, and utilities (always compiled) |
| Agent Engine (internal) | Persistence, tools, channels, runtime, and Worker implementation; compiled by `standard` and above, not part of the public API |

The `server-internals` feature exposes the Engine modules to the MicroClaw
Server. It is exempt from semver; do not enable it in applications.

The 0.x crates `microclaw-core`, `microclaw-engine`, and `microclaw-sdk` are
deprecated: replace them with `microclaw` and change `use microclaw_sdk::…`
to `use microclaw::…`.
