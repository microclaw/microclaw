# AGENTS.md

This file is the repository-level guide for coding agents working on MicroClaw. Keep it focused on architecture, change boundaries, and verification. User-facing setup and feature documentation belongs in `README.md`, `README_CN.md`, or `docs/`.

## Project at a glance

MicroClaw is a Rust agent runtime with one channel-independent agent loop and adapters for chat, web, and agent protocols. It ships as two products that share one Agent Engine: the Server (root package `microclaw-server`, binary `microclaw`, not published) and the SDK (`crates/microclaw`, the only library crate, published as `microclaw`). Channels: Telegram, Discord, Slack, Web, and a generic webhook channel. It supports multi-step tool use, resumable sessions, context compaction, scheduled work, file and SQLite memory, skills, plugins, MCP tools, ClawHub, subagents, hooks, and observability.

The main architectural boundaries are:

- `crates/microclaw/src/engine/agent_engine.rs`: conversation and tool-use loop
- `crates/microclaw/src/engine/llm/`: provider-independent LLM interface and provider translation
- `src/runtime.rs`: application assembly and channel startup
- `crates/microclaw/src/engine/tools/`: built-in tool implementations and registration
- `src/channels/`: ingress and egress adapters
- `src/web/`: HTTP, SSE, WebSocket, auth, and management APIs (every operator route is under `/api/v1`)
- `crates/microclaw/`: the library crate: protocol contracts, the Agent Engine, the runtime/Worker layer, and the embedding facade

Do not duplicate the agent loop or provider logic in a channel adapter. Channel-specific code should translate messages and delivery events at the boundary, then call shared runtime behavior.

## Technology

- Rust 2021, Tokio, clap
- axum API and React UI in `web/`
- SQLite via rusqlite
- teloxide for Telegram and serenity for Discord
- native Anthropic and OpenAI-compatible LLM providers behind a shared abstraction
- MCP via `rmcp`; agent interoperability via A2A and ACP

The repository pins Rust in `rust-toolchain.toml`. Use that toolchain rather than silently changing it.

## Repository map

### Server (`src/`)

- `main.rs`: CLI definitions and command dispatch
- `lib.rs`: Server library root; re-exports the engine modules the Server uses
- `runtime.rs`: Server wiring (`AppState` assembly), provider/tool initialization, channel boot
- `setup/`, `doctor.rs`, `upgrade.rs`: question-by-question setup, diagnostics, and config/schema upgrade with backups
- `channels/`: the inbound pipeline (`inbound.rs`), the channel registry (`registry.rs`), the capability declarations (`capabilities.rs`), the event tap, and the Telegram, Discord, Slack and generic webhook adapters
- `web/`: web routes (`server.rs` `route_table()`), auth, sessions, streaming, tasks, skills, memory, governance, metrics, pairing, and WebSockets
- `scheduler.rs`, `task_notify.rs`, `outbox.rs`, `inner_life.rs`, `alert_notify.rs`, `approval_notify.rs`: background loops, failure notices, delivery outbox, and operator notifications
- `acp.rs`: ACP stdio server
- `gateway.rs`: service install/start/stop
- `provider_matrix.rs`, `canary.rs`, `eval.rs` + `eval/`: provider conformance suite, canaries, and trajectory evals

### Library crate (`crates/microclaw`)

Published to crates.io as `microclaw`. Feature tiers: `minimal` (protocol) < `runtime` < `standard` (default, = `engine`) < `full`; `server-internals` and `cli` are Server-only and exempt from semver.

- crate root (`lib.rs`, `client.rs`, `builder.rs`, `options.rs`, `tool.rs`, `tool_gate.rs`, `error.rs`, `types.rs`, `testing.rs`): the public embedding facade
- `src/protocol/`: run protocol and runtime events, plus shared errors, LLM types, text utilities, diff, redaction, and injection scanning (always compiled)
- `src/runtime/`: `Runtime`, `RunExecutor`, run handles, and Workers (feature `runtime`)
- `src/engine/`: the Agent Engine (feature `engine`; crate-private unless `server-internals` is enabled)
  - `agent_engine.rs`: session recovery, prompt construction, compaction, LLM/tool loop, and persistence
  - `llm/`, `prompt_cache.rs`, `completion_contract.rs`: model providers, caching, and completion guarantees
  - `tool_executor.rs`, `tool_guardrails.rs`, `tool_gate.rs`, `tools/`: tool execution, policy checks, and built-ins
  - `config/`, `config_persistence.rs`: configuration types, defaults, key versioning, and comment-preserving saves
  - `skills.rs`, `skill_audit.rs`, `skill_review.rs`, `plugins.rs`: skill and plugin discovery, activation, and governance
  - `mcp.rs`, `clawhub/`: external tool federation and ClawHub lifecycle
  - `memory_backend.rs`, `memory_service.rs`, `embedding.rs`, `relationship.rs`, `mood.rs`, `persona.rs`: memory and personalization services
  - `dreaming.rs`, `inner_life.rs`, `proactive.rs`, `roles.rs`, `safety.rs`: inner life, roles, and safety rules
  - `schedule_lifecycle.rs`, `supervision.rs`, `run_control.rs`, `turn_recovery.rs`, `checkpoint.rs`: background work and reliability
  - `chat_turn_queue.rs`, `chat_commands.rs`, `turn_scope.rs`, `budget.rs`: request lifecycle, chat control, actor scope, and budgets
  - `a2a.rs`, `acp_subagent.rs`, `agent_runs.rs`, `agent_workspace.rs`, `external_approvals.rs`: agent-to-agent protocols and external coding agents
  - `hooks.rs`: hook discovery, policy, runtime, and CLI
  - `headless.rs`: the channel-free runtime behind `microclaw run` and the SDK
  - `internal/storage/` (SQLite schema and query modules under `db/`, memory documents), `internal/tool_runtime/` (risk, auth, sandbox, path guard), `internal/channels/`, `internal/observability/`, `internal/clawhub/`
- `tests/`: public-API tests (need `--features test-support`)

### Other important directories

- `web/`: React web client
- `crates/microclaw/skills/built-in/` (root `skills/built-in` is a link to it): bundled skills; each skill has a `SKILL.md`
- `crates/microclaw/roles/built-in/`: bundled roles; each role has a `ROLE.md`
- `hooks/`: example/runtime hooks; each hook has a `HOOK.md`
- `site/`: landing page and documentation site; not part of the binary
- `docs/`: design notes, operations, security, RFCs, roadmaps, and generated references
- `tests/`: Server integration tests, upgrade fixtures, and the out-of-workspace SDK consumer (`tests/sdk-consumer/`)
- `scripts/`: documentation, release, packaging, and smoke-test helpers
- `packaging/`, `snap/`, `nix/`: distribution assets

## Where changes belong

- Put channel-neutral behavior in the shared agent/runtime layers or the one inbound pipeline (`src/channels/inbound.rs`), not in a channel adapter; drive per-channel differences from the declared `ChannelCapabilities`, never from the channel name.
- Put reusable storage logic under `microclaw::engine::storage` (`crates/microclaw/src/engine/internal/storage/`); schema migrations live in `db/schema.rs` as frozen version blocks: append a new block, never edit an old one.
- Define every public SDK type at the crate root or in `protocol`, never in `engine`; after an intended public API change run `scripts/sdk_public_api.sh > docs/operations/sdk-public-api-1.0.md` and `scripts/ci/check_sdk_semver.sh`.
- Put reusable tool execution and safety primitives under `microclaw::engine::tool_runtime`; built-in tools remain in `crates/microclaw/src/engine/tools/`.
- Keep protocol transport details in `a2a`, `acp`, `mcp`, or channel modules and convert them to shared internal types at the boundary.
- When adding config, update the config type, defaults/setup path, example YAML, self-check behavior when relevant, and generated config documentation. Unknown keys are load errors; a removed key goes into `REMOVED_KEYS` (`config/versioning.rs`) with its replacement.
- When adding a tool, register it through `crates/microclaw/src/engine/tools/mod.rs`, include its risk/auth behavior, add tests, and regenerate tool docs.
- When adding a web API, put it under `/api/v1` in `route_table()` (`src/web/server.rs`), update `src/web/api_v1_routes.snapshot`, and consider authentication scope, audit logging, streaming/replay semantics, and matching web-client types.
- When changing session or task lifecycle, check recovery, concurrency, cancellation, persistence, and all channel delivery paths.

## Agent loop invariants

The single entry is `agent_engine.rs:run_agent_turn(state, AgentTurn)`; the `process_with_agent*` functions are shorthands. The high-level flow is:

1. Handle explicit memory requests such as `remember ...` or `记住...` when the fast path applies.
2. Resume a stored session or rebuild context from chat history.
3. Build the system prompt from the memory documents, structured memory, active skills, and runtime context.
4. Compact context when configured limits are exceeded.
5. Call the selected provider with the common message and tool schema.
6. Execute tool calls through the registry, guardrails, hooks, and authorization context; append results and continue.
7. Persist the completed turn/session and deliver the final response.

Preserve provider-neutral message semantics and tool-call/result pairing. A provider-specific workaround must not leak into channel code or stored history unless the shared format explicitly requires it.

## Memory and persistence

The AGENTS.md / USER.md memory documents are rows in the memory store (`memory_documents`; scopes `global`, `bot:<channel>`, `chat:<channel>:<chat_id>`, `user:<channel>:<chat_id>`). Files left by an older version under `<data_dir>/runtime/groups/` are imported on first read and renamed `*.imported`.

Structured memory is stored in the memory store (SQLite by default, Postgres with `memory.backend: postgres`) and includes lifecycle, confidence, source, deduplication, and supersession data. Relevant observability includes reflector runs and injection logs.

Database changes must:

- be backward-compatible through the schema migration mechanism;
- preserve existing configured `data_dir`, `skills_dir`, and `working_dir` behavior;
- include migration and query tests;
- avoid destructive rewrites of user data.

The default skills directory is `<data_dir>/skills`; `skills_dir` can override it. The ClawHub lockfile is `<data_dir>/clawhub.lock.json`.

## Hooks and tool safety

Hooks live at `hooks/<name>/HOOK.md` (under `<data_dir>` or the working directory); the specification is `docs/hooks/HOOK.md`. Supported events are `BeforeLLMCall`, `BeforeToolCall`, and `AfterToolCall`, with `allow`, `block`, or structured `modify` outcomes, plus the observational `AfterTurn`.

Treat filesystem access, shell execution, network fetches, browser control, outbound messaging, and credential-bearing operations as security-sensitive. Use the existing sandbox, path guards, URL safety checks, approval/risk gates, redaction, and audit mechanisms instead of creating parallel checks.

## Generated documentation

The following references are generated from source and must not be hand-edited:

- `docs/generated/tools.md`
- `docs/generated/provider-matrix.md`
- `docs/generated/config-defaults.md`
- `docs/generated/channel-capabilities.md`
- matching generated pages under `site/docs/`

Regenerate the files in this repository with:

```sh
node scripts/generate_docs_artifacts.mjs
```

Check this repository for drift with:

```sh
node scripts/generate_docs_artifacts.mjs --check
```

The public documentation site is versioned under `site/`, so generated references in `docs/` and `site/docs/` are updated and checked together. If `node` is not on `PATH`, report that limitation rather than editing generated files manually.

## Verification

Run the smallest relevant checks while iterating, then broaden according to the affected surface:

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
npm --prefix web run build
node scripts/generate_docs_artifacts.mjs --check --no-website
```

Useful focused forms include `cargo test <test_name>`, `cargo test -p microclaw --features test-support`, and `cargo check -p <crate>`.

For documentation-only changes, at minimum verify local links, commands, file paths, generated-doc drift, and parity between `README.md` and `README_CN.md` where the content is shared.

## Documentation conventions

- `README.md` and `README_CN.md`: installation, quick start, configuration overview, and user-facing capabilities
- `DEVELOP.md` and `CONTRIBUTING.md`: contributor workflow and project policy
- `docs/operations/`: deployment and operational procedures
- `docs/security/`: threat model, execution model, and audits
- `docs/rfcs/`: durable architectural decisions
- `docs/roadmap/`: forward-looking plans; label status and date assumptions clearly
- `docs/reports/`: point-in-time findings; include the report date

Use repository-relative links in Markdown. Avoid copying large configuration or feature lists across several files; link to one canonical document instead. Mark historical plans as superseded or completed rather than letting them read as current instructions.

## Working conventions

- Preserve unrelated user changes in a dirty worktree.
- Prefer small, reviewable changes with tests near the affected module.
- Do not commit secrets, tokens, local database files, or generated runtime state.
- Keep English and Chinese README behaviorally aligned when changing shared user-facing facts.
- Update `CHANGELOG.md` for user-visible changes according to the release policy.
- The public documentation site lives in `site/` and is committed with the main repository. Deploy it from that directory after the source commit is pushed.
