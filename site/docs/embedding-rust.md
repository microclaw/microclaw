---
id: embedding-rust
title: Rust SDK overview
description: Choose the right MicroClaw library feature set and embed the shared Agent Engine in a Rust application.
slug: /sdk
---

# Rust SDK overview

The `microclaw` crate is the supported library for embedding MicroClaw in another Rust
application. It is the same Agent Engine that runs inside the MicroClaw Server, behind a
small facade: your application keeps ownership of the process, the UI, and the
tools it adds. Server, Web, and channel adapter code stay out of your dependency
graph.

:::info[Current distribution]
From 1.0.0 the library is published on crates.io as the single crate `microclaw`; the 0.x crates `microclaw-core`, `microclaw-engine`, and `microclaw-sdk` (last released at `0.31.0`) are deprecated in favour of it. See [Migrating from `microclaw-sdk` 0.31](#migrating-from-microclaw-sdk-031).
:::

## Decide whether the SDK is the right entry point

| Choose | When you need | What owns the process |
|---|---|---|
| MicroClaw Server | Channels, Web/API access, schedules, and an always-on service | MicroClaw |
| `microclaw` crate | Agent behavior inside your own Rust product or service | Your application |

Both paths converge on the same provider-neutral Agent Engine. The SDK is
not a second or simplified agent loop.

## Choose a feature set

| Feature | What it provides | Typical host |
|---|---|---|
| `minimal` | The protocol types only: requests, results, events, controls, and Worker wire frames. No async runtime. | A client or service that exchanges MicroClaw run data |
| `runtime` | `Runtime`, `RunExecutor`, Agent and Run handles, `LocalWorker`, `RemoteWorker`: MicroClaw's run lifecycle around an executor you write. Needs Tokio; does not compile the Agent Engine. | An application that owns execution but wants MicroClaw's orchestration semantics |
| `standard` (default) | The Agent Engine: `MicroClaw::builder()`, providers, built-in and custom tools, sessions, Skills, MCP, approvals, checkpoints, the OS shell sandbox | A product embedding a complete agent |
| `full` | `standard` plus `remote-worker` (WebSocket Worker client and host), `document-tools` (PDF rendering), `otel` (OTLP export), `acp` (sub-agents that run an external ACP agent), `sqlite-vec` (vector search for memory), and `memory-postgres` (long-term memory in Postgres) | A host that needs every optional subsystem |

For a first integration, use the default (`standard`). `RunExecutor` and
`Runtime` are not part of `minimal`; they need `runtime` or above.
[Features and dependency weight](./sdk-features) has the measured cost of each
preset.

## Supported public surface

- `MicroClaw` and `MicroClawBuilder` configure a runtime in code: provider,
  storage, working directory, tools, approvals, sandbox, limits.
- `Tool` registers your own functions as tools; `ToolGate` filters every tool
  call; `Budget` sets token and cost limits.
- `AgentBuilder` and `Agent` describe reusable agents with a prompt, Skills,
  and tool access.
- `RunHandle` streams ordered `RuntimeEventEnvelope` values and resolves to one
  terminal `RunResult`. `RunController` cancels, steers, and answers approvals.
- Session methods resume, fork, rewind, compact, and hand off conversations;
  checkpoint methods snapshot and restore the working directory.
- `SkillCatalog` reports discovered Skills and why unavailable ones cannot be
  activated.
- `LocalWorker` and `RemoteWorker` share the same `Worker` contract.
- `Error` (structured, `#[non_exhaustive]`) and `RuntimeErrorCode` let hosts
  react to failures without parsing messages.

The complete list of public items that 1.0 commits to is in
[`docs/operations/sdk-public-api-1.0.md`](https://github.com/microclaw/microclaw/blob/main/docs/operations/sdk-public-api-1.0.md).

## Stability

From 1.0.0 the crate follows semantic versioning for everything reachable
without the `server-internals` and `cli` features (those two exist for the
MicroClaw Server and are exempt):

- Breaking changes to public items only happen in a new major version. CI runs
  `cargo semver-checks` against the last release on every pull request.
- Types marked `#[non_exhaustive]` gain variants and fields in minor versions:
  match enums with a wildcard arm and build structs through their constructors.
- Deprecated items keep working for at least two minor versions.
- The minimum supported Rust version (1.93 today) only rises in a minor
  version and stays at least two stable releases behind the newest.
- On-disk state is migrated forward automatically within a major version.

## Integration path

1. Complete the [SDK quickstart](./sdk-quickstart).
2. Learn the [Agent, Run, event, and control model](./sdk-concepts).
3. Register [custom tools and handle approvals](./sdk-tools).
4. Use [sessions](./sdk-sessions) and, for coding hosts,
   [workspaces, the sandbox, and checkpoints](./sdk-workspace).
5. Add governed capabilities with [Skills](./sdk-skills).
6. Move execution behind [local or remote Workers](./sdk-workers) only when
   process isolation, capacity, or deployment topology requires it.

The repository contains
[compiling examples](https://github.com/microclaw/microclaw/tree/main/crates/microclaw/examples)
(custom tool, event streaming, approvals, cancellation, workspace and sandbox,
an axum web service, sessions, checkpoints, the
[refund desk](./sdk-governed-agent)) and a standalone downstream-consumer
fixture used by CI.

## Migrating from `microclaw-sdk` 0.31

1.0.0 is the one planned break. The list below covers every renamed or removed
item of the 0.31 `microclaw-sdk` API.

### Dependency and paths

| 0.31 | 1.0 |
|---|---|
| `microclaw-sdk = { version = "0.31", features = ["full"] }` | `microclaw = "1"` (the default `standard` feature now contains the Agent Engine) |
| `microclaw-sdk` with `standard` and your own `RunExecutor` | `microclaw = { version = "1", default-features = false, features = ["runtime"] }` |
| `microclaw-sdk` with `remote-worker` | `features = ["runtime", "remote-worker"]`, or `full` |
| `microclaw-core` | `microclaw = { version = "1", default-features = false, features = ["minimal"] }` |
| `microclaw-engine` | no replacement: the engine is internal |
| `use microclaw_sdk::X` | `use microclaw::X` |
| `use microclaw_core::run_protocol::X` / `runtime_event::X` | `use microclaw::X` (or `microclaw::protocol::…`) |
| `microclaw_core::{error, llm_types, text, diff, redact, injection_scan}` | removed from the public API |

### Feature presets

| 0.31 | 1.0 |
|---|---|
| `standard`: `Runtime` + `RunExecutor` (compiled the whole engine anyway) | `runtime` for that; `standard` is now the Agent Engine |
| `full`: the configured Agent Engine | `standard` (default). `full` adds the optional features (`remote-worker`, `document-tools`, `otel`, `acp`, …) |
| `remote-worker` implied `standard` | `remote-worker` implies only `runtime` |
| OpenTelemetry, ACP sub-agents and PDF rendering always compiled | opt in with `otel`, `acp`, `document-tools` (or `full`) |

### Building a runtime

| 0.31 | 1.0 |
|---|---|
| `MicroClaw::configure(FullRuntimeConfig::new(p, m, key).base_url(u))` | `MicroClaw::builder().provider(p).model(m).api_key(key).base_url(u)` plus `.data_dir(path)` or `.temporary_storage()` (storage is now required) |
| `FullRuntimeConfig` | removed |
| `MicroClaw::builder(path)` | `MicroClaw::builder_from_config_file(path)` |
| `MicroClawBuilder::from_config_file` / `from_environment` / `from_runtime_config` | `MicroClaw::builder_from_config_file` / `builder_from_environment` / `builder` |
| `.compact_instructions(Option<String>)`, `.context_window(Option<usize>)`, `.project_agents_dir(Option<PathBuf>)`, `.summary_model(Option<String>)`, `.subagent_model(Option<String>)` | the same setters take the value directly; do not call them to leave a setting unset |
| `PluginSources { agents_dirs, skills_dirs, mcp_configs }` literal | `PluginSources::new().agents_dir(…).skills_dir(…).mcp_config(…)`; sources are added to those of a configuration file instead of replacing them |
| `.workspace(path)` changed context settings only where the configuration still had defaults | `.workspace(path)` always applies its nine documented settings; call individual setters afterwards to override |
| `ShellSandbox::Off` | `ShellSandbox::off()` |
| `ShellSandbox::WorkspaceWrite { network, writable_roots }` | `ShellSandbox::workspace_write().network(bool).writable_root(path)` |
| sandbox silently off when the OS has none | `build()` returns `Error::SandboxUnavailable`; opt in with `.allow_unsandboxed_fallback(true)` |
| `local_sandbox() -> Option<&'static str>` | `available_sandbox() -> SandboxBackend`; `MicroClaw::sandbox_backend()` reports the active one |
| caller channel `code` got in-run approvals and read-only sub-agents | no channel name is special: `.approvals(ApprovalMode::HighRisk)` and `.subagents(SubagentAccess::ReadOnly)` |
| high-risk tools ran without asking on any other channel | a runtime configured in code asks before high-risk tools; `.approvals(ApprovalMode::Never)` restores the old behaviour |
| no way to add a tool | `Tool::builder(…)` + `.tool(tool)` |

### Errors

| 0.31 | 1.0 |
|---|---|
| `SdkError` | `Error` (`#[non_exhaustive]`, implements `source()`); `microclaw::Result<T>` |
| `SdkErrorCode`, `SdkError::code()` | `ErrorKind`, `Error::kind()` |
| `SdkError::retryable()` | `Error::is_retryable()` |
| `SdkError::Configuration(String)` | `Error::Configuration { message, .. }` |
| `SdkError::Initialization(String)` | `Error::Configuration`, `Error::Storage` or `Error::SandboxUnavailable`, depending on the cause |
| `SdkError::Runtime(String)` | `Error::InvalidRequest`, `Error::Unavailable`, `Error::Storage`, `Error::Provider` or `Error::Internal` |
| `SdkError::EmptyAgentName` | `Error::InvalidRequest { .. }` |
| `SdkError::SkillUnavailable(String)` | `Error::SkillUnavailable { name, .. }` |
| `SdkError::SkillManagement(String)` | `Error::InvalidRequest { .. }` |
| every failed run had `RuntimeErrorCode::Internal` | failed runs carry `Provider` (with `retryable`), `Storage`, `Configuration`, `Tool` or `Internal`; `Error::from(runtime_error)` adds the HTTP status |
| a cancelled run ended `Completed` with the text `Current run aborted.` | `RunStatus::Cancelled` with `RuntimeErrorCode::Cancelled` |

### Sessions and data types

| 0.31 | 1.0 |
|---|---|
| `compact_session(session, keep_recent) -> (usize, usize)` and `compact_session_with(session, keep_recent, focus)` | `compact_session(session, keep_recent, focus) -> SessionCompaction` |
| `SessionCompaction::method: String` | `CompactionMethod` enum |
| `checkpoint(…)` errored with `SdkError::Runtime` when checkpoints were off | `Error::InvalidRequest` |
| struct literals for `SkillSummary`, `Checkpoint`, `SessionUsage`, `ContextUsage`, `DelegatedTask`, … | these are `#[non_exhaustive]`; hosts build `SkillSummary::new(name, description)` and read the others |
| `IMAGE_METADATA` / `INTERACTIVE_APPROVALS` | unchanged; `image_metadata(media_type, base64)` builds the image value |
| — | new: `Agent::run_in_session`, `MicroClaw::shutdown`, `MicroClaw::tool_names`, `DelegatedTaskStatus::Interrupted` |

### Protocol types

| 0.31 | 1.0 |
|---|---|
| `AgentProfile { name, ..Default::default() }` | `AgentProfile::new(name)`, then set public fields |
| `RunRequest { .. }` literal | `RunRequest::new(prompt).session(id).with_metadata(key, value)` |
| `RuntimeError { code, message, retryable }` literal | `RuntimeError::new(code, message).with_retryable(bool)` |
| `RuntimeCapabilities { streaming: true, .. }` literal | `let mut c = RuntimeCapabilities::default(); c.streaming = true;` |
| `WorkerDescriptor { .. }` / `WorkerHealth { .. }` literals | `WorkerDescriptor::new(id, name)` / `WorkerHealth::new(id, status, observed_at)` |
| exhaustive `match` on `RuntimeEvent`, `RunStatus`, `RuntimeErrorCode`, `ToolPolicy`, `RuntimeControl`, `WorkerCommand`, `WorkerFrame`, … | these enums are `#[non_exhaustive]`: add a wildcard arm |
| `ToolGateOutcome { decision, updated_input }` literal | `ToolGateOutcome::allow()` / `approve()` / `ask(reason)` / `deny(reason)` / `with(decision)`, `.with_updated_input(json)` |
| `ExecutionResult { .. }` literal | `ExecutionResult::new(session, text)`, then set `metadata` |
| `#[async_trait]` from the `async-trait` crate | also re-exported as `microclaw::async_trait` |
