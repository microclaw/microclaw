---
id: developer-guide
title: Developer Guide
sidebar_position: 10
---

This guide summarizes the internal structure and extension points.

## Quick start

```sh
git clone https://github.com/microclaw/microclaw.git
cd microclaw
cargo run -- setup     # question-by-question setup; writes microclaw.config.yaml
cargo run -- start
```

You can also copy `microclaw.config.example.yaml` to `microclaw.config.yaml`
and edit it by hand.

## Project structure

The workspace has two packages: the library crate `microclaw` (the SDK, which
contains the Agent Engine) and the root package `microclaw-server` (the
`microclaw` binary).

```text
crates/microclaw/            # The one library crate (published as `microclaw`)
    src/lib.rs               # Public embedding facade (with client.rs, builder.rs,
                             #   options.rs, tool.rs, tool_gate.rs, error.rs, types.rs)
    src/protocol/            # Run protocol and runtime events (always compiled)
    src/runtime/             # Runtime, RunExecutor, RunHandle, Workers (feature `runtime`)
    src/engine/              # The Agent Engine (feature `engine`)
        agent_engine.rs      #   agent loop: run_agent_turn
        llm/                 #   provider adapters (Anthropic, OpenAI-compatible), key pool
        tools/               #   built-in tools; registry in tools/mod.rs
        config/              #   config structs, defaults, versioning
        skills.rs, mcp.rs, hooks.rs, memory_service.rs, context_window.rs, headless.rs
        internal/storage/db/ #   SQLite schema (schema.rs) and query modules
        internal/tool_runtime/ # Tool trait, risk, approval policy, sandbox, path guard
    skills/built-in/         # Built-in skills, embedded in the binary
    tests/                   # Public-API tests (need --features test-support)

src/                         # Server package `microclaw-server`, binary `microclaw`
    main.rs                  # CLI entry point
    runtime.rs               # Builds AppState, starts channels and background loops
    setup/                   # `microclaw setup`
    channels/inbound.rs      # The one inbound pipeline
    channels/registry.rs     # Static table of channels
    channels/telegram.rs     # Telegram adapter
    channels/discord.rs      # Discord adapter
    channels/slack.rs        # Slack adapter (Socket Mode)
    channels/webhook.rs      # Generic webhook adapter
    web/                     # HTTP API (/api/v1), SSE, WebSocket, auth
    scheduler.rs             # Scheduled tasks + memory reflector loops
    outbox.rs                # Delivery outbox
    acp.rs                   # ACP server (`microclaw acp`)
    upgrade.rs               # `microclaw upgrade`

web/                         # Web UI (React + Vite), embedded into the binary
site/                        # This documentation site (not part of the binary)
tests/                       # Server integration tests
```

Inside the Server, `src/lib.rs` re-exports engine modules, so
`crate::agent_engine`, `crate::tools`, `crate::llm`, `crate::config` and
`crate::db` in Server code point into `crates/microclaw/src/engine/`.

## Key types

| Type | Location | Description |
|---|---|---|
| `AppState` | `microclaw::engine::runtime` (built in `src/runtime.rs`) | Shared state for all adapters |
| `Database` | `microclaw::engine::storage::db` | SQLite wrapper with `Mutex<Connection>` |
| `ToolRegistry` | `crates/microclaw/src/engine/tools/mod.rs` | `Vec<Box<dyn Tool>>` dispatch; `execute_with_auth` applies risk, approval and audit |
| `Tool` / `ToolResult` | `microclaw::engine::tool_runtime::runtime` | Tool trait + result/auth primitives |
| `LlmProvider` | `crates/microclaw/src/engine/llm/mod.rs` | Provider abstraction for Anthropic and OpenAI-compatible APIs |
| `InboundMessage` | `src/channels/inbound.rs` | What a channel adapter hands to the inbound pipeline |

The `microclaw::engine::…` paths are visible only with the crate's
`server-internals` feature, which the Server enables.

## LLM provider conventions

- Keep `crates/microclaw/src/engine/llm/` model-agnostic: do not branch on specific model names.
- Encode provider-specific behavior as capability flags (for example reasoning-field bridging or optional request params), then branch on capabilities.
- Add provider/model presets in setup/config surfaces, but keep request/translation logic in `engine/llm/` driven by capabilities.
- Add tests for capability combinations rather than individual model name strings.

## Adding a new tool

1. Create `crates/microclaw/src/engine/tools/my_tool.rs`
2. Implement the `Tool` trait from `microclaw::engine::tool_runtime::runtime`
3. Add `pub mod my_tool;` to `crates/microclaw/src/engine/tools/mod.rs`
4. Register it in `ToolRegistry::new()`

If your tool needs shared state (for example `Arc<Database>`), add a constructor and pass it in at registration time.

An application that embeds the SDK does not edit the engine: it registers its own tools with `MicroClawBuilder::tool` (see [SDK tools](./sdk-tools)).

## Debugging

```sh
RUST_LOG=debug cargo run -- start
RUST_LOG=microclaw=debug cargo run -- start
```

## Build

```sh
cargo build                              # every channel, MCP included
cargo build --release                    # release mode
cargo run -- start
```

Each chat channel is a cargo feature (`channel-telegram`, `channel-discord`,
`channel-slack`, `channel-webhook`), all on by default. The Web channel is
always built. To leave channels out:

```sh
cargo build --no-default-features --features embedded-web-ui,channel-telegram
```

The Web UI is embedded from `web/dist/`; rebuild it with
`npm --prefix web run build` after changing `web/`.

## Checks

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test                                            # Server package
cargo test -p microclaw --features full,test-support  # library crate
```


## Extension tutorial

For a step-by-step extension workflow, see: [Skills + MCP Tutorial](./skills-mcp-tutorial).
