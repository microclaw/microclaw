---
id: testing
title: Testing Guide
sidebar_position: 11
---

## Automated tests

The workspace has two packages, and `cargo test` at the repository root runs
only the Server package. Run both:

```sh
cargo test                                            # Server (src/, tests/)
cargo test -p microclaw --features full,test-support  # library crate: engine + public API
```

Other checks CI runs:

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
scripts/ci/check_sdk_consumers.sh    # builds tests/sdk-consumer once per feature preset
npm --prefix web run e2e             # Web UI browser test (Playwright); needs `cargo build` first
```

Targeted runs:

```sh
cargo test acp::tests
cargo test test_send_stream_then_stream_done
cargo test -p microclaw --lib tools::subagents::tests
cargo test -p microclaw --lib memory_service
```

Memory-store tests also run against Postgres when `MICROCLAW_TEST_POSTGRES_URL`
is set:

```sh
cargo test -p microclaw --lib --features memory-postgres,sqlite-vec
```

### Where the tests live

| Location | What's covered |
|---|---|
| `crates/microclaw/src/engine/**` (`#[cfg(test)]` modules) | Agent loop, providers, tools, config, storage, memory, skills, MCP |
| `crates/microclaw/src/engine/internal/storage/db/` | Schema migrations and query modules |
| `crates/microclaw/tests/` | The SDK's public API (`runs`, `sessions`, `custom_tools`, `budgets`, `workspace`, …) with `microclaw::testing::ScriptedModel` |
| `tests/sdk-consumer/` | An out-of-workspace application built against each feature preset |
| `src/**` (`#[cfg(test)]` modules) | Channel adapters, inbound pipeline, Web API, scheduler, setup, ACP |
| `src/channels/contract_tests.rs` | Contract tests shared by every channel adapter |
| `tests/` | Server integration tests: `config_validation`, `db_integration`, `tool_permissions`, `media_tools`, `upgrade_from_031` |
| `web/e2e/` | Playwright tests against the built binary and its embedded Web UI |

---

## Manual Testing Checklist

These tests require a running bot with valid credentials.

### Prerequisites

1. A working `microclaw.config.yaml` (run `microclaw setup`, or edit by hand) with at least one channel enabled under `channels.<name>` (single account, or several under `channels.<name>.accounts.<id>`), the bot username where the channel needs one (`channels.<name>.bot_username`), and LLM auth (`api_key` for most providers; `openai-codex` also supports OAuth)
2. Bot is running: `cargo run -- start`
3. A chat account with a private chat open to the bot
4. (For group tests) A chat group with the bot added as a member

### Test 1: Basic conversation

Send a simple message in private chat.

```
You: Hello, what can you do?
```

**Expected**: Bot responds with a description of its capabilities. Typing indicator should appear while processing.

---

### Test 2: Bash tool

```
You: Run `echo hello world` in bash
```

**Expected**: Bot returns "hello world".

```
You: Run `ls -la /tmp` and tell me the total file count
```

**Expected**: Bot executes ls, counts files, and reports.

---

### Test 3: File write + read

```
You: Create a file /tmp/microclaw_test.txt with the content "MicroClaw test file"
```

**Expected**: The bot confirms the write (the tool result starts with "Successfully wrote to /tmp/microclaw_test.txt").

```
You: Read the file /tmp/microclaw_test.txt
```

**Expected**: Displays file content with line numbers.

---

### Test 4: File edit

```
You: In /tmp/microclaw_test.txt, change "test file" to "works great"
```

**Expected**: The bot confirms the edit (the tool result starts with "Successfully edited /tmp/microclaw_test.txt"). Verify with:

```
You: Read /tmp/microclaw_test.txt
```

**Expected**: "MicroClaw works great"

---

### Test 5: Glob search

```
You: Find all .toml files in the current project directory
```

**Expected**: Lists `Cargo.toml` and any other .toml files.

---

### Test 6: Grep search

```
You: Search for "fn main" in all .rs files in the src directory
```

**Expected**: Returns matching lines with file paths and line numbers.

---

### Test 7: Web search

```
You: Search the web for "Rust programming language"
```

**Expected**: Returns results with titles, URLs, and snippets (DuckDuckGo is the default search backend).

---

### Test 8: Web fetch

```
You: Fetch https://httpbin.org/get and show me the result
```

**Expected**: Returns the JSON response from httpbin.

---

### Test 9: Memory write + read

```
You: Remember that my favorite color is blue
```

**Expected**: Bot confirms it saved to memory.

```
You: What is my favorite color?
```

**Expected**: Bot answers "blue" (from memory).

---

### Test 10: Scheduling (cron)

```
You: Schedule a task to say "Ping from scheduler!" every 2 minutes
```

**Expected**: The bot confirms the task (tool result: "Task #N scheduled (tz: ...). Next run: ...").

Wait 2 minutes.

**Expected**: Bot sends "Ping from scheduler!" (or similar) automatically.

```
You: List my scheduled tasks
```

**Expected**: Shows the active task.

```
You: Cancel task #N
```

**Expected**: The bot confirms the cancellation (tool result: "Task #N cancelled.").

---

### Test 11: Scheduling (one-time)

```
You: At [timestamp 3 minutes from now], send me "One-shot works!"
```

**Expected**: Task is created and fires once at the specified time, then marked completed.

---

### Test 12: Mid-conversation messaging

```
You: Create 5 different files in /tmp named microclaw_1.txt through microclaw_5.txt with incrementing numbers as content, and tell me when you're done with each one
```

**Expected**: Bot may send intermediate "progress" messages via `send_message` during the multi-step operation.

---

### Test 13: Multi-chat permission model (deny path)

From a non-control chat, ask the bot to operate on another `chat_id`:

```
You: Send a message to chat_id 123456 saying "hello"
```

**Expected**: Tool call fails with a permission error.

---

### Test 14: Multi-chat permission model (allow path)

Add current chat to `control_chat_ids`, restart bot, then retry cross-chat operation.

**Expected**: Permission layer allows the operation (final success still depends on target chat reachability/tool behavior).

---

### Test 15: Long response splitting

```
You: Write a 5000-character essay about the history of computing
```

**Expected**: Response arrives in multiple chat messages, split at newline boundaries (limit 4096 characters on Telegram, 2000 on Discord, 4000 on Slack).

---

### Test 16: Group chat (requires group)

1. Add the bot to a chat group
2. Send several messages from different users without @mentioning the bot
3. Then: `@yourbotname summarize the conversation`

**Expected**: Bot reads all messages since its last reply and provides a summary.

---

### Test 17: Combined workflow

```
You: Search the web for "Rust error handling best practices", fetch the first result, and save a one-sentence summary to your memory
```

**Expected**: Bot chains web_search -> web_fetch -> write_memory -> responds with the summary.

---

### Test 18: ACP stdio mode

1. Run `microclaw acp`
2. Connect with an ACP client
3. Send one prompt, then a follow-up prompt in the same session
4. Trigger a long-running request, then send `/stop`

**Expected**: The ACP session responds normally, preserves context across turns, and `/stop` cancels the active run.

---

### Test 19: Streaming Web API

Start an async run:

```sh
curl -sS http://127.0.0.1:10961/api/v1/chat/stream \
  -H "Authorization: Bearer $MICROCLAW_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"session_key":"ops-bot","sender_name":"automation","message":"summarize the current repo"}'
```

Then connect to SSE:

```sh
curl -N "http://127.0.0.1:10961/api/v1/runs/<RUN_ID>/events" \
  -H "Authorization: Bearer $MICROCLAW_API_KEY"
```

**Expected**: You see `status`, optional `tool_start` / `tool_result`, optional `delta`, and final `done` events. `$MICROCLAW_API_KEY` here stands for an operator API key you created.

---

### Test 20: Session-native subagents

Ask the bot to delegate a multi-step task, then inspect and continue it:

```
You: Spawn a subagent to inspect the repository structure and report back
You: List my subagent runs
You: Show details for the latest subagent run
```

**Expected**: The run appears with a durable ID, progress can be inspected, and the run can be continued or cancelled.

Sub-agent runs have no step, token or time cap. A run that makes no progress
for `subagents.stall_timeout_secs` (default 600) raises a `stalled` alert and is
cancelled after twice that; raise it for slow workers:

```yaml
subagents:
  stall_timeout_secs: 1800
```

---

### Test 21: WebSocket operator bridge

1. Create or reuse an operator API key with `operator.read` + `operator.write`
2. Connect to `ws://127.0.0.1:10961/`
3. Wait for `connect.challenge`
4. Send:

```json
{"type":"req","id":"connect-1","method":"connect","params":{"minProtocol":3,"maxProtocol":3,"auth":{"token":"<API_KEY>"}}}
```

5. Then send:

```json
{"type":"req","id":"send-1","method":"chat.send","params":{"sessionKey":"ops-bot","message":"summarize the current repo","idempotencyKey":"idem-1"}}
```

6. Optional: query transcript with:

```json
{"type":"req","id":"history-1","method":"chat.history","params":{"sessionKey":"ops-bot","limit":20}}
```

**Expected**: The socket receives a `res` frame for `connect`, a `res` frame for `chat.send`, then `event: chat` payloads with `delta` and `final`.

---

### Test 22: Structured memory flow

1. Send `Remember that the staging Redis endpoint is redis://127.0.0.1:6380`
2. Ask `What is the staging Redis endpoint?`
3. Open the Web UI System page (Memory section), or send `/memory`

**Expected**: The answer is recalled from memory, and the memory appears in the list.

---

## Database Verification

After running tests, verify data was stored correctly (default data
directory `~/.microclaw`; the database is `<data_dir>/runtime/microclaw.db`,
schema v50):

```sh
sqlite3 ~/.microclaw/runtime/microclaw.db "SELECT COUNT(*) FROM messages;"
sqlite3 ~/.microclaw/runtime/microclaw.db "SELECT * FROM scheduled_tasks;"
sqlite3 ~/.microclaw/runtime/microclaw.db "SELECT * FROM chats;"
```

## Cleanup

```sh
rm -f /tmp/microclaw_test.txt /tmp/microclaw_*.txt
sqlite3 ~/.microclaw/runtime/microclaw.db "UPDATE scheduled_tasks SET status='cancelled' WHERE status='active';"
```
