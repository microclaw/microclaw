# MicroClaw

MicroClaw is a Rust multi-platform chat bot with a channel-agnostic core and platform adapters. Supported channels: Telegram, Discord, Slack, Feishu/Lark, Weixin, Web and a generic webhook channel; IRC is experimental. It provides agentic tool execution, web search, scheduled tasks, and persistent memory. Inspired by [nanoclaw](https://github.com/gavrielc/nanoclaw/) (TypeScript/WhatsApp), incorporating some of its design ideas.

## Tech stack

Rust 2021, Tokio, teloxide 0.17, serenity 0.12, provider-agnostic LLM runtime (Anthropic + OpenAI-compatible), SQLite (rusqlite bundled), cron crate for scheduling.

## Directory overview

- `src/` -- Rust source for the bot binary
- `web/` -- Built-in Web UI (React + Vite). Compiled to `web/dist/` and embedded into the Rust binary via `include_dir!`. This is the chat interface and settings panel served by microclaw itself at runtime.
- `site/` -- Landing page and documentation site. It is versioned with this repository but is not part of the microclaw binary. Changes here have no effect on the bot runtime.

## Project layout

Products (both share one Agent Engine): **MicroClaw** (Server, the root package `microclaw-server`, binary `microclaw`, lib `microclaw_server`, not published) and **MicroClaw SDK** (`crates/microclaw`, the only library crate, published as `microclaw`). MicroClaw Code (`mccode`) was removed in 0.32.0.

- `crates/microclaw/src/protocol/` -- module `microclaw::protocol`, always compiled; public contracts `run_protocol` and `runtime_event` (enums/structs that grow are `#[non_exhaustive]` for embedders only, via `cfg_attr(not(feature = "server-internals"), …)`); `error`, `llm_types`, `text`, `diff`, `redact`, `injection_scan` are `pub` only with `server-internals`
- `crates/microclaw/src/engine/` -- module `microclaw::engine` (cargo feature `engine`; `pub(crate)` by default, `#[doc(hidden)] pub` with `server-internals`, which is semver-exempt and only for the Server); built-in skills embed from `crates/microclaw/skills/built-in`; the Agent Engine: `agent_engine.rs` (agent loop), `tool_executor.rs`, `config/`, `llm/` (anthropic, openai, oai_translate, key_pool, sse, stream, resilience), `tools/` (built-in tools; registry in `tools/mod.rs`), `internal/storage/db/` (SQLite schema + query modules), `internal/tool_runtime/` (risk, auth, sandbox, path guard), `headless.rs`, `skills.rs`, `mcp.rs`, `hooks.rs`, `memory*.rs`
- `crates/microclaw/src/lib.rs` + `client.rs` (`MicroClaw`, `AgentBuilder`, session/checkpoint methods), `builder.rs` (`MicroClawBuilder`), `options.rs` (`ApprovalMode`, `SubagentAccess`, `ShellSandbox`, `McpServer`, …), `tool.rs` (custom `Tool`), `tool_gate.rs`, `error.rs` (`Error`), `types.rs`, `testing.rs` (`ScriptedModel`, feature `test-support`) -- the embedding facade at the crate root; every public type is defined here or in `protocol`, never in `engine` (`#![warn(missing_docs)]`; the 1.0 surface is listed in `docs/operations/sdk-public-api-1.0.md`, regenerate with `scripts/sdk_public_api.sh`)
- `crates/microclaw/src/runtime/` -- `Runtime`, `RunExecutor`, `RunHandle`, `RunController`, Workers (`websocket.rs` behind `remote-worker`); feature `runtime`, needs only Tokio
- Library features: `minimal` (protocol) < `runtime` < `standard` (default, = `engine`) < `full` (`remote-worker` + `document-tools` + `otel` + `acp`); `server-internals` and `cli` (clap parsers for `microclaw hooks` / `skill`) are Server-only and semver-exempt; the Server enables `server-internals`, `document-tools`, `otel`, `acp`, `cli`. `scripts/ci/check_runtime_boundaries.sh` bounds the crate count of `minimal`/`runtime`/`standard`
- `crates/microclaw/tests/` -- public-API tests (need `--features test-support`); `tests/sdk-consumer/` -- out-of-workspace consumer run once per preset
- `src/main.rs` -- Server CLI entry point
- `src/runtime.rs` -- Server wiring (`AppState`), provider/tool initialization, channel boot
- `src/setup/` -- interactive Server setup wizard
- `src/web/` -- web API routes and streaming (state, server, dto, api_* route groups, pairing)
- `src/channels/` -- `inbound.rs` (the one inbound pipeline), `registry.rs` (`ChannelDescriptor` + static `CHANNELS` table), `capabilities.rs` (declarations: name, tier, capability set), `contract_tests.rs` (shared contract tests) and one adapter per channel (`telegram`, `discord`, `slack`, `feishu`, `weixin`, `webhook`, `irc`); each native channel is a cargo feature `channel-<name>`
- `src/scheduler.rs` -- background scheduler + memory reflector loops; `src/outbox.rs` -- delivery outbox; `src/acp.rs` -- ACP server

## Key patterns

- **Agentic loop**: single entry `agent_engine.rs:run_agent_turn(state, AgentTurn)` (the `process_with_agent*` functions are shorthands): call provider -> if tool_use -> execute -> loop (up to `max_tool_iterations`)
- **Session resume**: full `Vec<Message>` (including tool_use/tool_result blocks) persisted in `sessions` table; on next invocation, loaded and appended with new user messages. `/reset` clears session.
- **Context compaction**: when session messages exceed `max_session_messages`, older messages are summarized and replaced with a compact summary + recent messages kept verbatim
- **Sub-agents**: `sessions_spawn` (`engine/tools/subagents.rs`) starts a background run on the process-lifetime `TASK_RUNTIME` and returns `accepted` with a `run_id` at once; runs are rows in `subagent_runs`, managed with `subagents_list` / `_info` / `_kill` / `_focus` / `_send` / `_log`, fanned out by `subagents_orchestrate` (`wait` defaults false); a run uses a restricted tool set, inherits the parent's `sender_id` / `restricted`, and is bounded by `subagents.*` (concurrency, depth, token budget, `run_timeout_secs`). When a top-level run ends, `report_to_parent` (`subagents.report_to_parent`, default true) passes a labelled, clipped `[sub-agent <label> finished: <status>]` result to `ChannelRegistry::dispatch_follow_up` (`ChatFollowUp`, `SUBAGENT_REPORT_SENDER`); the Server's handler (`inbound::install_follow_up_handler` → `process_follow_up`) stores it without a sender record and queues it like a user message (folded mid-turn, or its own turn acting for the requester, fail-closed for operator-only tools; web runs a local turn) so the main agent writes the reply. Runs an orchestrate `wait=true` call collects (`__quiet_until_collected`) and runs `/stop` cancelled (`cancel_chat_subagents`) stay quiet. `announce_to_chat` (default false) additionally posts the raw status notice
- **Tool trait**: `name()`, `definition()` (JSON Schema), `execute(serde_json::Value) -> ToolResult`
- **Shared state**: `AppState` in `Arc`, tools hold `Bot` / `Arc<Database>` as needed
- **Group catch-up**: `db.get_messages_since_last_bot_response()` loads all messages since bot's last reply
- **Scheduler**: `tokio::spawn` loop, polls DB for due tasks, calls `process_with_agent` with `override_prompt`; every run opens a `task_run_logs` row as `running` and closes it once as `succeeded`/`failed` with a `delivery_status` (`none`/`pending`/`delivered`/`delivery_failed`) and token counts; failures, restart-interrupted runs and exhausted outbox deliveries go through `src/task_notify.rs` (first failure, then at most hourly with a count, then "recovered"; fallback chat `task_failure_fallback_chat_id` / first control chat); `kind = exec` tasks run their command through `ToolRegistry::execute_with_auth("bash")` with no LLM call, and a `schedule_task` exec request is rated like `bash` at creation
- **HTTP API**: every operator route is under `/api/v1` (`route_table()` in `src/web/server.rs`; snapshot `src/web/api_v1_routes.snapshot`, map `docs/operations/api-v1-route-map.md`); `/api/v1` only grows; unversioned `/api/*` answers 410
- **Default password**: `helloworld` logs in only from a loopback peer without forwarding headers (`request_is_local` in `src/web/auth.rs`); `MICROCLAW_WEB_PASSWORD` sets the password at startup while none of the operator's own is stored
- **Config keys**: `config/versioning.rs` — `version: 1`, unknown keys (top-level via the serialized key set, nested via `serde_ignored`) and `REMOVED_KEYS` are load errors; `MOVED_KEYS` (0.31 flat channel keys `telegram_bot_token`, `bot_username`, `allowed_groups`, `discord_*`, `llm_providers`, plus channel-level `llm_provider`) still load from a file without `version`, are refused in a `version: 1` file, are `skip_serializing`, and are rewritten to `channels.<name>.*` / `provider_presets` by `upgrade --migrate` (`move_flat_keys` in `src/upgrade.rs`, text kept via `config_persistence::rewrite_config_text`); wizard, Web console and `PUT /api/v1/config` use only the nested form
- **Upgrade**: `src/upgrade.rs` — `microclaw upgrade --dry-run|--migrate|--rollback`; backups (`VACUUM INTO` + config) in `<data_dir>/backups/` before any schema migration, also at startup; schema baseline is v44 (0.31.0), current v47 (1.1: v46 usage+audit, v47 memory), older or newer databases are refused in `Database::new`; `tests/upgrade_from_031.rs` runs against `tests/fixtures/upgrade-0.31/`
- **Typing**: spawned task sends typing action every 4s, aborted when response is ready
- **Usage footer + budgets (1.1)**: `engine/budget.rs` adds up `llm_usage_logs` windows (`usage_buckets`, cached tokens in `cache_read_tokens`) and prices them with `Config::resolve_model_price` (`model_prices` with optional `provider` / `cached_input_per_million_usd`, then `BUILTIN_MODEL_PRICES` in `config/usage.rs`; unknown = tokens only); `usage_footer` (per channel `channels.<name>.usage_footer`) is appended by `inbound::deliver_final_reply` to the shown text only (never stored), web gets it as `usage` on the run's `done` event; `budgets.*` are checked by `budget::check_turn` before a turn and at each iteration boundary in `agent_engine` (message prefix `[budget] `), scheduler runs over budget end `failed` with `budget: …`; `/usage` = `budget::usage_report`
- **Turn scope (1.1)**: `engine/turn_scope.rs` — the inbound pipeline, button taps and the scheduler open a `TurnScope` (actor = sender + operator flag, task id, usage watermark) after taking the chat's turn lock; `agent_engine` reads it into `ToolAuthContext.sender_id` / `restricted`; without a scope a channel with an operator list fails closed
- **Operators (1.1)**: `channels.<name>.operators` / top-level `operators` (`Config::operators_for`, never for web); `ToolRegistry::execute_with_auth` refuses `operator_only_tool`s for `restricted` callers with `operator_required`; sub-agents copy `sender_id`/`restricted` from the parent auth, ACP sub-agents are refused, scheduled tasks record `created_by` / `created_by_operator` (`TaskCreator`), approval replies/buttons from non-operators deny; `doctor` + self-check warn via `channels_without_operators`
- **Tool-call audit (1.1)**: every `execute_with_auth` call writes a `tool_call_audit` row (`audit_outcome`; `denied_user` from `tools::record_user_denial`); `tool_audit.retention_days` pruned hourly by the scheduler; `GET /api/v1/audit/tool-calls` and the Activity list (`web/src/system/activity.tsx`)
- **Approval policy**: `approval_channels` (default web; control chats always) decides which callers need a human for high-risk tools (`ApprovalPolicy` in `tool_runtime/runtime.rs`, enforced in `ToolRegistry::execute_with_auth`); `read_only_subagent_channels` (default none) limits sub-agents to read-only tools; no channel name is special — an embedding host adds its own caller channel with `MicroClawBuilder::approvals(ApprovalMode)` / `subagents(SubagentAccess)`; in-run approvals (`approval_broker`) accept approve/always/deny/defer
- **Local OS sandbox**: `sandbox.backend: local` (`internal/tool_runtime/local_sandbox.rs`) wraps shell commands with bubblewrap (Linux) or Seatbelt (macOS): read-only root, writable workspace/temp/tool caches/`writable_roots`, credential dirs hidden, `--unshare-net` / network deny when `no_network`; Landlock fallback (`tool_runtime/landlock.rs`, applied in `pre_exec`) when bwrap is unavailable; `SandboxRouter::local()` also wraps `run_in_background`
- **Path guard**: sensitive paths (.ssh, .aws, .env, credentials, etc.) are blocked in file tools via `path_guard` module
- **One inbound pipeline**: an adapter only translates a platform event into `InboundMessage` and implements outbound `ChannelAdapter` actions; `channels::inbound::process_inbound` does the rest once (drop checks, slash commands, storage, mention gating, turn queue (a queued message gets one immediate notice per turn, `queued_message_ack`, localized via `task_notify::chat_speaks_chinese`), typing, agent run with event tap, progress heartbeat, diff messages, approval buttons, reply delivery with outbox fallback, queued rerun). Progress, approval buttons and diffs are driven by the adapter's declared `ChannelCapabilities` (`edit_message`, `buttons`, …), never by channel name. Web keeps its own SSE run path
- **Channel registry and tiers**: `src/channels/registry.rs` `CHANNELS` is iterated by `runtime.rs` (build, register, start) and by the web server (webhook routes); supported: telegram, discord, slack, feishu, weixin, web, webhook; experimental: irc (needs `experimental: true`); a removed channel section (the one list is `REMOVED_CHANNELS` in the engine's `internal/channels/removed.rs`: dingtalk, qq, whatsapp, signal, nostr, email, imessage, matrix) fails config load and `upgrade --dry-run` prints the equivalent `channels.webhook.accounts.<name>`; IRC is configured flat under `channels.irc` (one connection, no `accounts`), which is what the wizard writes; the capability matrix (`docs/generated/channel-capabilities.md`) is generated from `capabilities.rs` by `scripts/generate_docs_artifacts.mjs`
- **Generic webhook channel**: `channels.webhook.accounts.<name>` (`src/channels/webhook.rs`): inbound `POST /api/v1/channels/webhook/<name>/messages` with a required token (constant-time compare), outbound `POST` to `outbound_url` or `outbound_command` (message in env + stdin, never on the command line)
- **SOUL.md**: optional personality file injected into system prompt. Loaded from `soul_path` config, `data_dir/SOUL.md`, or `./SOUL.md`. Per-chat overrides via `data_dir/runtime/groups/{chat_id}/SOUL.md`
- **Event tap + progress heartbeat**: non-web channels consume `AgentEvent`s concurrently with the agent loop via `EventTap` (`src/channels/event_tap.rs`); every channel that declares `edit_message` (Telegram, Discord, Slack, Feishu) can opt into a throttled edit-in-place heartbeat (`channels.<name>.progress_updates`) with a percent bar (explicit `report_progress` calls win over an iteration/elapsed estimator), a live sub-agent count, and optional message pinning (`pin`, channels that declare `pin`: Telegram, Feishu)
- **File-edit diffs**: `edit_file`/`write_file` attach a unified diff (`microclaw::protocol::diff`, `+N -M` stats, `diff_max_lines` cap) to `ToolResult::metadata`; `tool_executor` forwards it as `AgentEvent::FileDiff` → web SSE + ```diff chat messages behind the progress opt-in (`file_diffs_in_chat`)
- **Interactive approval buttons**: the `ApprovalRequired` option card renders as buttons on every channel that declares `buttons`: Telegram (inline keyboard + callback), Discord (components + interaction), Slack (Block Kit + Socket Mode `interactive` envelopes), Feishu (interactive card + `card.action.trigger`) and web; a tap goes through `inbound::process_button_tap`, which stores a synthetic "1"/"2"/"3" reply and re-enters the text approval-parsing path; channels without buttons (Weixin, webhook, IRC) keep the text prompt
- **Reply-quote forwarding**: replying to an earlier message prepends `[quoted from <author>: …]` (shared `quoted_context_prefix` helper, applied by the pipeline from `InboundMessage.reply_quote`) on Telegram/Discord/Feishu/Weixin/webhook
- **Context management**: `context_window.rs` (pure: per-model windows, token estimates, tool-output pruning, token split, structured summary prompt, fallback digest) driven by `agent_engine::compact_conversation`: pre-turn (tokens vs `ContextBudget`, or `max_session_messages` when > 0), mid-turn pressure (last observed input tokens, at most 2 per turn) and overflow-retry compaction; prune old tool results first, then incremental structured summary that re-injects the user's words and changed files; summarizer failure → mechanical digest; emits `RuntimeEvent::ContextCompacted`; `HeadlessRuntime::context_usage` / SDK `context_usage` back `/context`; the SDK `workspace` builder switches to token-based compaction, larger tool-result inlining, `explore_tool` and `context_budget_hint`; `context_note`/`rewind_context` (opt-in `context_tools`) are handled inside the loop, not the registry; `tools/explore.rs` is a synchronous read-only helper (ReadOnly class, runs in parallel) with project agents from `project_agents_dir`; `HeadlessRuntime::handoff_session` seeds a new session from a focused summary
- **Plan mode**: `/plan` (or ACP session mode "plan") restricts the loop to read-only tools and presents a plan; an approving reply executes it with the full toolset
- **Self-recheck**: opt-in (`self_recheck.enabled`) one-pass post-edit review before finalizing; hooks gained an observational `AfterTurn` event
- **Headless CLI**: `microclaw run -p "<prompt>" [--session <name>] [--json]` runs one prompt without channels (`src/headless.rs`)
- **Provider regression matrix**: `microclaw canary providers [--only rows] [--cases ids] [--json] [--markdown file]` (`src/provider_matrix.rs`) runs a fixed conformance suite (completion, streaming, tool calls, reasoning round trip, prompt cache, agent turn, auth error mapping, compaction) against each provider whose key env var is set, through `create_provider` and `HeadlessRuntime`; rows without a key are `not run (no key)`; offline tests use a mock OpenAI-compatible server (`src/provider_matrix_tests.rs`); `.github/workflows/provider-matrix.yml` attaches the reports to releases; results in `site/docs/provider-matrix.md`
- **API key rotation**: `api_keys` (top-level or per provider profile) forms a round-robin pool rotated on 401/403/429 (`KeyPool` in `src/llm/key_pool.rs`)
- **Per-chat model override**: `/model here <name>` / `/provider here <alias>` scope overrides to one chat (runtime-only, key `channel#chat_id`)
- **Interrupted-turn recovery**: interactive turns are tracked in the `active_turns` table (with a rolling `progress_text` checkpoint per tool iteration); on restart `src/turn_recovery.rs` notifies chats whose turn was killed mid-run — including how far it got — and retires orphaned sub-agent runs as `interrupted`
- **Server device pairing**: `src/web/pairing.rs` mints single-use codes (in-memory `PairingHub`) and trades them for hashed device tokens in `paired_devices` (schema v44, `db/pairing.rs`); `middleware.rs` resolves them to `device:<id>` actors with read+write scopes; `POST /api/v1/runs/:run_id/cancel` is the HTTP twin of WS `chat.abort`.
- **Embedder custom tools**: `microclaw::Tool` (facade `tool.rs`) travels in `Config::embedder` (`engine/embedder.rs`, never serialized; also inline MCP servers and the test model double) and is run by `engine/tools/custom.rs` (`CustomToolAdapter`: schema validation → `invalid_arguments`, handler error → `tool_error`, panic → `tool_panicked`, `tool_timeout`, cancellation flag + 5 s grace); registered last in `ToolRegistry::new` with a risk override, main agent only; `ToolRegistry::custom_tool_conflicts` makes `build()` reject a taken name; `concurrency_class` / `is_workspace_tool` / `concurrency_overrides` on the registry honour `read_only`; `AgentProfile::allowed_tools` / `denied_tools` filter the catalog and the call in `agent_engine.rs`
- **Embedded configuration**: `MicroClaw::builder()` assembles `Config::embedded_defaults()` (no web channel) and calls `Config::validate_embedded()`, which shares `normalize_and_validate` with the Server but does not require a channel; `ShellSandbox::workspace_write()` without an OS sandbox fails `build()` with `Error::SandboxUnavailable` unless `allow_unsandboxed_fallback(true)`; run failures are classified by `headless::classify_run_error`
- **Embedder tool gate**: the `ToolGate` trait (facade `crates/microclaw/src/tool_gate.rs`; engine handle in `engine/tool_gate.rs`, consulted in `ToolRegistry::execute_with_auth`, set via SDK `MicroClawBuilder::tool_gate`) lets an SDK host allow, ask or deny each tool call; `ToolPolicy::ReadOnly` / `ToolPolicy::WorkspaceWrite` (`is_workspace_tool`), SDK `checkpoint`/`restore_checkpoint`, `ShellSandbox` and `plugin_sources` (engine `extra_agents_dirs` / `extra_skills_dirs` / `extra_mcp_configs`) are the other workspace-host hooks
- **Coding tool primitives**: `apply_patch` (`tools/apply_patch.rs`, Codex-style `*** Begin Patch` envelope, all-or-nothing, multi-file `file_diffs` metadata); `glob`/`grep` walk via `tools/workspace_walk.rs` (gitignore-aware); `tools/file_state.rs` `FileStateTable` (shared by a registry's read/write/edit tools) is the stale-read guard; `bash` `run_in_background` + `bash_output`/`bash_input`/`bash_kill` use the registry-owned `ProcessRegistry` (`tools/background_process.rs`), which kills its processes on drop
- **Memory transparency + sender scoping (1.1)**: schema v47 gives `memories` an owner (`sender` = stable key `<channel>:<sender id>` from `stable_sender_key`, never a display name; `sender_name` is a label; NULL = chat-wide; IRC/web/ACP and id-less senders are always chat-wide; inbound records each message's key in `message_senders`), provenance (`origin_message_id`, `origin_detail`) and recall stamps (`last_recalled_at`, `last_recall_id`, `recall_count`); `memory_injection_logs` records the injected ids, message and member; `compaction_records` keeps what `compact_conversation` summarized (one `memory_service::record_compaction` call). `memory_service::begin_memory_turn` (called once per turn at the recall site in `agent_engine.rs`; sender id from `turn_scope`, else `message_senders`) records who the turn answers in runtime meta `memory_turn:<chat>`; recall (`build_db_memory_context_for_turn`), the chat AGENTS.md (`build_memory_context_for`, `## Person:` filter), `write_memory`, `structured_memory_*` and the explicit "remember" path all use that `MemoryTurn`/`MemoryScope` (`db/memory_records.rs`): in a shared chat only chat-wide memories and the answered member's own; private chats unscoped. The reflector attributes facts (`ReflectorAttribution`, `apply_reflector_extractions_attributed`) and never dedups/supersedes across owners. `/memory` (`engine/memory_commands.rs`, routed via `handle_chat_command_from` with the sender name) and `/api/v1/memory*` (`src/web/memory.rs`) inspect, fix and forget; the Web System page mounts `web/src/system/memory-section.tsx`; tests in `engine/memory_scoping_tests.rs`
- **Delivery outbox**: final replies whose channel send fails are queued in `outbox_messages` and redelivered with backoff by `src/outbox.rs` (supervised loop); depth surfaces in the web Governance tab

## Build & run

```sh
cargo build
cargo run -- start    # requires config.yaml with at least one enabled channel plus model credentials
cargo run -- setup    # interactive setup wizard to create config.yaml
cargo run -- help
```

Web UI browser smoke test (Playwright, `web/e2e/`; needs `cargo build` first):
`npm --prefix web run e2e` — boots the built binary with a web-only config and
types/sends in the real embedded composer. See `docs/operations/web-ui.md`.

## Configuration

MicroClaw uses `microclaw.config.yaml` (or `.yml`) for configuration. Override the path with `MICROCLAW_CONFIG` env var. See `microclaw.config.example.yaml` for all available fields.

## Soul (personality customization)

MicroClaw supports a `SOUL.md` file that defines the bot's personality, voice, values, and working style. The file content is injected into the system prompt, replacing the default "helpful AI assistant" identity.

**Loading priority** (first match wins):
1. `soul_path` in config (explicit path)
2. `<data_dir>/SOUL.md`
3. `./SOUL.md` (project root, ships with the repo as the default soul)

**Per-chat override**: place a `SOUL.md` at `<data_dir>/runtime/groups/<chat_id>/SOUL.md` to give a specific chat a different personality.

**Presets**: `examples/soul/group-concise.md` ships a group-chat-tuned soul (short replies, match the asker's language, no markdown walls) for busy groups.

**Implementation**: `load_soul_content()` and `build_system_prompt()` in `src/agent_engine.rs`. The soul content is wrapped in `<soul>` XML tags in the system prompt.

## Adding a tool

Built-in (engine) tool:

1. Create `crates/microclaw/src/engine/tools/my_tool.rs` implementing the `Tool` trait
2. Add `pub mod my_tool;` to `crates/microclaw/src/engine/tools/mod.rs`
3. Register in `ToolRegistry::new()` with `Box::new(my_tool::MyTool::new(...))`

An embedding host does not touch the engine: it registers `microclaw::Tool::builder(...)` with `MicroClawBuilder::tool` (see `site/docs/sdk-tools.md`).

## Changing the library's public API

The facade without `server-internals` is under semver from 1.0.0. Additions only on `#[non_exhaustive]` types; deprecate for two minors before removing. After an intended change run `scripts/sdk_public_api.sh > docs/operations/sdk-public-api-1.0.md` (CI diffs it) and `scripts/ci/check_sdk_semver.sh`. Test through the public API in `crates/microclaw/tests/` with `microclaw::testing::ScriptedModel`.

## Database

Core persistence is the engine's `Database` wrapper over SQLite. The query layer lives in `crates/microclaw/src/engine/internal/storage/db/` as domain modules (chats, sessions, tasks, subagents, memory, learning/{experience,skills,tracks}, auth, audit, outbox, turns, tool_cache, meta, usage) that each contribute an `impl Database` block behind the single facade; `schema.rs` holds the versioned migrations (frozen text — append new version blocks, never edit old ones).

## Important conventions

- All timestamps are ISO 8601 / RFC 3339 strings
- Cron expressions use 6-field format (sec min hour dom month dow)
- Messages are stored for all chats regardless of whether bot responds
- In groups, bot only responds to @mentions
- Consecutive same-role messages are merged before sending to the configured LLM provider
- Responses > 4096 chars are split at newline boundaries (Telegram), > 2000 chars for Discord, > 4000 chars for Slack/Feishu
