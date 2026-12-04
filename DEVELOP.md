# MicroClaw Developer Guide

## Quick start

```sh
git clone <repo-url>
cd microclaw
cargo run -- setup        # question-by-question; writes microclaw.config.yaml
# or: cp microclaw.config.example.yaml microclaw.config.yaml and edit it
cargo run -- start
```

## Prerequisites

- Rust 1.93+ (2021 edition); the toolchain is pinned in `rust-toolchain.toml`
- Node.js 22 or 24 for Web UI and documentation builds
- At least one enabled channel (Telegram bot token from @BotFather, Discord bot token from Discord Developer Portal, Slack app/bot tokens, a generic webhook account, or the Web UI)
- A model provider API key (Anthropic or OpenAI-compatible)

No other runtime dependencies. SQLite is bundled via `rusqlite`.

## Project structure

```
crates/
    microclaw/               # The one library crate (published as `microclaw`)
        src/lib.rs           # Public embedding facade (client.rs, builder.rs, options.rs, tool.rs, ...)
        src/protocol/        # Run protocol, runtime events, shared error/types/text modules
        src/runtime/         # Runtime, RunExecutor, run handles, Workers
        src/engine/          # Agent Engine (crate-private without `server-internals`)
            agent_engine.rs  # Shared agent loop (run_agent_turn / process_with_agent)
            llm/             # Provider adapters (Anthropic, OpenAI-compatible)
            tools/           # Built-in tools + registry assembly (tools/mod.rs)
            config/          # Config types, defaults, key versioning
            internal/storage/db/    # SQLite schema + query modules
            internal/tool_runtime/  # Tool trait, risk, auth, sandbox, path guard

src/                         # The Server (package `microclaw-server`, binary `microclaw`)
    main.rs                  # CLI entrypoint
    runtime.rs               # Runtime bootstrap + channel startup
    web/                     # Web API (/api/v1) + stream endpoints
    scheduler.rs             # Scheduler + memory reflector loops
    channels/inbound.rs      # The one inbound pipeline
    channels/registry.rs     # Channel table (CHANNELS)
    channels/*.rs            # Adapters (Telegram/Discord/Slack/webhook)
    setup/                   # `microclaw setup`

web/                         # React Web UI, embedded into the binary
site/                        # Landing page + documentation site (not part of the binary)
```

## Architecture overview

### Data flow

```
Platform message (via adapter)
       |
       v
    Store in SQLite (message + chat metadata)
       |
       v
    Determine response: private=always, group=@mention only
       |
       v
    Start typing indicator (tokio::spawn, every 4s)
       |
       v
    Load session or history:
       - Try loading saved session (full message state with tool blocks)
       - If session exists: append new user messages since last save
       - If no session: fall back to DB history
           - Private: last N messages
           - Group: all messages since last bot response (catch-up)
       |
       v
    Build system prompt (bot identity + memory context + chat_id)
       |
       v
    Compact if needed (messages > max_session_messages, or context tokens over budget):
       - Prune old tool results, then summarize old messages via configured model provider
       - Keep recent messages verbatim
       |
       v
    Agentic loop (up to max_tool_iterations; 0, the default, = no limit):
       1. Call provider API with messages + tool definitions
       2. If stop_reason == "tool_use" -> execute tools -> append results -> loop
       3. If stop_reason == "end_turn" -> extract text -> return
       |
       v
    Strip image base64 data, save session to SQLite
       |
       v
    Abort typing indicator
       |
       v
    Send response (split at channel limits: Telegram 4096 / Discord 2000 / Slack 4000)
       |
       v
    Store bot response in SQLite
```

The same core loop is reused across adapters, and the steps around it (storage, mention gating, typing, reply delivery) run once in `channels::inbound::process_inbound`. Adding a new platform should primarily require a new ingress/egress adapter that maps platform events into `InboundMessage`. The Web channel keeps its own SSE run path.

### Key types

| Type | Location | Description |
|------|----------|-------------|
| `AppState` | `microclaw::engine::runtime` (assembled in `src/runtime.rs`) | Shared runtime state for all adapters |
| `Database` | `microclaw::engine::storage::db` | SQLite wrapper with `Mutex<Connection>` |
| `ToolRegistry` | `microclaw::engine::tools` (`tools/mod.rs`) | Holds all `Box<dyn Tool>`, dispatches by name |
| `Tool` trait | `microclaw::engine::tool_runtime::runtime` | `name()`, `definition()`, `execute()` |
| `LlmProvider` | `microclaw::engine::llm` (`llm/mod.rs`) | Provider abstraction for Anthropic and OpenAI-compatible APIs |
| `MemoryManager` | `microclaw::engine::storage::memory` | AGENTS.md / USER.md memory document reader/writer |
| `InboundMessage` | `src/channels/inbound.rs` | Channel-neutral inbound message built by an adapter |

### Shared state

`AppState` is wrapped in `Arc` and shared:
- Telegram handler has `Arc<AppState>` via dptree dependencies
- Discord handler has `Arc<AppState>` via serenity event handler state
- Scheduler gets `Arc<AppState>` at spawn time
- Tools that need the `ChannelRegistry` or `Database` hold their own arcs (passed at construction)

### Multi-chat permission model

- `control_chat_ids` in `microclaw.config.yaml` defines privileged chats.
- Tool execution receives trusted caller context from the agent loop (not from model-provided args).
- Non-control chats can only operate on their own `chat_id`.
- Control chats can perform cross-chat actions.
- `write_memory` with `scope: "global"` is restricted to control chats.
- Enforcement currently applies to `send_message`, scheduler tools, `export_chat`, `todo_*`, and chat-scoped memory operations.
- `operators` / `channels.<name>.operators` list the senders who may use operator-only tools; other senders in the same chat are restricted.

### Database tables

The core tables are listed below with their main columns; the full schema (currently v50) is in `crates/microclaw/src/engine/internal/storage/db/schema.rs`.

**chats:**
| Column | Type | Description |
|--------|------|-------------|
| chat_id | INTEGER PK | Internal chat ID |
| chat_title | TEXT | Chat title (nullable) |
| chat_type | TEXT | Channel-specific type, e.g. "private" or "group" |
| last_message_time | TEXT | ISO 8601 timestamp |
| channel | TEXT | Channel instance name |
| external_chat_id | TEXT | The platform's chat identifier |

**messages:**
| Column | Type | Description |
|--------|------|-------------|
| id | TEXT | Message ID (PK with chat_id) |
| chat_id | INTEGER | Internal chat ID |
| sender_name | TEXT | Username or first name |
| content | TEXT | Message text |
| is_from_bot | INTEGER | 0 or 1 |
| timestamp | TEXT | ISO 8601 timestamp |

**scheduled_tasks:**
| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PK | Auto-increment task ID |
| chat_id | INTEGER | Target chat for results |
| prompt | TEXT | Instruction to execute |
| schedule_type | TEXT | "cron" or "once" |
| schedule_value | TEXT | Cron expression or ISO timestamp |
| timezone | TEXT | IANA timezone of the cron expression |
| next_run | TEXT | Next scheduled execution time |
| last_run | TEXT | Last execution time (nullable) |
| status | TEXT | "active", "paused", "completed", "cancelled", "failed" |
| created_at | TEXT | Creation timestamp |
| kind | TEXT | Agent prompt or `exec` (shell command, no LLM call) |
| run_count / max_runs / not_after | | Lifecycle limits; a task retires as "completed" |
| created_by / created_by_operator | | Who created the task |

**sessions:**
| Column | Type | Description |
|--------|------|-------------|
| chat_id | INTEGER PK | Internal chat ID |
| messages_json | TEXT | Serialized Vec<Message> JSON (full conversation state) |
| updated_at | TEXT | ISO 8601 timestamp of last save |
| parent_session_key / fork_point | | Session fork lineage (nullable) |

**task_run_logs:**
| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PK | Auto-increment log ID |
| task_id | INTEGER | Associated scheduled task |
| chat_id | INTEGER | Chat the task ran in |
| started_at | TEXT | Run start timestamp |
| finished_at | TEXT | Run end timestamp |
| duration_ms | INTEGER | Run duration in milliseconds |
| success | INTEGER | 0 or 1 |
| result_summary | TEXT | Summary of run result (nullable) |
| status | TEXT | "running", then "succeeded" or "failed" |
| delivery_status | TEXT | "none", "pending", "delivered", "delivery_failed" |
| input_tokens / output_tokens | INTEGER | Token counts of the run |

## Adding a new tool

1. Create `crates/microclaw/src/engine/tools/my_tool.rs`:

```rust
use async_trait::async_trait;
use serde_json::json;
use crate::engine::tools::{schema_object, Tool, ToolResult};
use crate::protocol::llm_types::ToolDefinition;

pub struct MyTool;

#[async_trait]
impl Tool for MyTool {
    fn name(&self) -> &str {
        "my_tool"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "my_tool".into(),
            description: "What this tool does".into(),
            input_schema: schema_object(
                json!({
                    "param1": {
                        "type": "string",
                        "description": "Description of param1"
                    }
                }),
                &["param1"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let param1 = match input.get("param1").and_then(|v| v.as_str()) {
            Some(p) => p,
            None => return ToolResult::error("Missing param1".into()),
        };
        // Do work...
        ToolResult::success(format!("Result: {param1}"))
    }
}
```

2. Add `pub mod my_tool;` to `crates/microclaw/src/engine/tools/mod.rs`

3. Register in `ToolRegistry::new()`:
```rust
Box::new(my_tool::MyTool),
```

If your tool needs shared state (like `Arc<ChannelRegistry>` or `Arc<Database>`), add a constructor:
```rust
pub struct MyTool {
    db: Arc<Database>,
}

impl MyTool {
    pub fn new(db: Arc<Database>) -> Self {
        MyTool { db }
    }
}
```

And pass it in `ToolRegistry::new()`:
```rust
Box::new(my_tool::MyTool::new(db.clone())),
```

Regenerate the tool reference afterwards (`node scripts/generate_docs_artifacts.mjs`). An embedding host does not touch the engine: it registers a `microclaw::Tool` with `MicroClawBuilder::tool`.

## Adding a new platform adapter

The core agent flow and the inbound pipeline are already shared. New platform support is an adapter around them; for a platform that can speak HTTP, the generic webhook channel (`channels.webhook.accounts.<name>`) needs no code at all.

1. Add `src/channels/<platform>.rs` with a cargo feature `channel-<platform>`, and declare its name and capability set in `src/channels/capabilities.rs`.
2. Translate each platform event into an `InboundMessage` (`src/channels/inbound.rs`) and hand it to `process_inbound`:
   - channel instance name and the platform's `external_chat_id` (kept stable across restarts)
   - chat kind / `db_chat_type` (`private`/`group`-like semantics)
   - sender id and display name
   - text, images, attachments, reply quote, `addressed` (mention semantics for groups)
3. Implement the outbound `ChannelAdapter` actions (`send_text`, attachments, and whatever the declared capabilities promise: `edit_message`, `buttons`, ...) with the platform's length splitting policy.
4. Implement `ChannelDescriptor` (build runtimes from `channels.<platform>` config, optional webhook routes) and add it to `CHANNELS` in `src/channels/registry.rs`.
5. Do not branch on the channel name in shared code: progress updates, approval buttons and diffs are driven by the declared `ChannelCapabilities`.
6. Run the shared contract tests (`src/channels/contract_tests.rs`) against the adapter and regenerate the capability matrix (`node scripts/generate_docs_artifacts.mjs`).
7. Add end-to-end tests to `TEST.md` mirroring existing platform suites (DM/private, group mention, reset, limits, failure handling).

## Scheduler internals

The scheduler is a `tokio::spawn` task started from `src/runtime.rs` (`scheduler::spawn_scheduler`). Every 60 seconds, aligned to the minute, it:

1. Queries `scheduled_tasks` for rows where `status = 'active' AND next_run <= NOW()`
2. For each due task, opens a `task_run_logs` row as `running` and calls `process_with_agent()` with `override_prompt = Some(task.prompt)` (`kind = exec` tasks run their command through the `bash` tool with no LLM call)
3. Sends the agent's response to the task's `chat_id` (through the delivery outbox when the channel send fails) and closes the run log as `succeeded` or `failed`
4. For cron tasks: computes next run from the cron expression and updates the row
5. For one-shot tasks: sets `status = 'completed'`

Cron expressions use the `cron` crate's 6-field format: `sec min hour dom month dow`.

## Debugging

```sh
# Verbose logging
RUST_LOG=debug cargo run -- start

# Just microclaw logs
RUST_LOG=microclaw=debug cargo run -- start

# Check database directly
sqlite3 microclaw.data/runtime/microclaw.db
sqlite> SELECT * FROM messages ORDER BY timestamp DESC LIMIT 10;
sqlite> SELECT * FROM scheduled_tasks;
sqlite> SELECT * FROM chats;
```

## Common tasks

| Task | How |
|------|-----|
| Change the model | Set `model` in `microclaw.config.yaml` based on `llm_provider`, or send `/model <name>` |
| Increase context window | Set `max_history_messages: 100` in `microclaw.config.yaml` (uses more tokens) |
| Limit tool iterations | Set `max_tool_iterations: 200` in `microclaw.config.yaml` (default `0` = no limit) |
| Inspect or reset memory | `/memory`, `/memory forget <id>` in the chat (memory lives in the database, not in files) |
| Reset all data | Delete the `microclaw.data/` directory |
| Tune compaction threshold | Set `max_session_messages: 60` in `microclaw.config.yaml` (higher = more context before compaction) |
| Keep more recent messages | Set `compact_keep_recent: 30` in `microclaw.config.yaml` (more recent messages kept verbatim) |
| Reset a chat session | Send `/reset` in the chat, or: `sqlite3 microclaw.data/runtime/microclaw.db "DELETE FROM sessions WHERE chat_id=XXXX;"` |
| Cancel all scheduled tasks | `sqlite3 microclaw.data/runtime/microclaw.db "UPDATE scheduled_tasks SET status='cancelled' WHERE status='active';"` |

## Build

```sh
cargo build              # Dev build (fast compile, slow runtime)
cargo build --release    # Release build (slow compile, fast runtime)
cargo run -- start       # Run dev build
cargo run -- help        # Show CLI help
```

The release binary is fully self-contained -- no runtime dependencies, no database server (Postgres is optional, for the memory store), no config files beyond `microclaw.config.yaml`. The Web UI is embedded from `web/dist/`: `build.rs` runs the npm build when `web/` changed (set `MICROCLAW_SKIP_WEB_BUILD` to use an existing `web/dist/` as it is).

## Dependencies

| Crate | Version | Purpose |
|-------|---------|---------|
| teloxide | 0.17 | Telegram Bot API |
| serenity | 0.12 | Discord Gateway/API |
| axum | 0.7 | Web API, SSE and WebSocket server |
| rmcp | 3.9 | MCP client |
| tokio | 1 | Async runtime |
| reqwest | 0.12 | HTTP client (Anthropic API, web fetch/search) |
| rusqlite | 0.41 | SQLite (bundled) |
| serde / serde_json | 1 | Serialization |
| async-trait | 0.1 | Async trait support |
| chrono | 0.4 | Date/time handling |
| cron | 0.15 | Cron expression parsing |
| urlencoding | 2 | URL encoding for web search |
| regex | 1 | Regex for grep tool and HTML parsing |
| glob | 0.3 | File pattern matching |
| uuid | 1 | Message ID generation |
| thiserror | 2 | Error derive macro |
| anyhow | 1 | Error propagation |
| tracing | 0.1 | Logging |
