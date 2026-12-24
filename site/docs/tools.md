---
id: tools
title: Tools Reference
sidebar_position: 6
---

MicroClaw exposes built-in tools to LLM through JSON Schema definitions (plus optional MCP-federated tools). LLM selects and calls tools automatically based on your request.

For anti-drift, this page is complemented by the generated source-of-truth at [Generated Tools](./generated-tools), produced from code by `scripts/generate_docs_artifacts.mjs` (currently **70 built-in tools**; `clawhub_search` and `clawhub_install` are registered on top of those while `clawhub_agent_tools_enabled` is on, and `render_pdf` needs a build with document tools, which the Server has). The curated table below highlights the most-used tools; the generated page is authoritative for the full set.

Skill workflows are provided by local `SKILL.md` files — MicroClaw ships **45 factory-ready built-in skills** (see [Skills](./skills)) and loads them through `activate_skill`.

## Tool List (Curated)

| # | Tool | Category | Description |
|---|---|---|---|
| 1 | `bash` | Shell | Execute shell commands with configurable timeout; `run_in_background` with `bash_output` / `bash_input` / `bash_kill` for long-running processes |
| 2 | `browser` | Web | Headless browser automation via agent-browser CLI |
| 3 | `read_file` | File I/O | Read files with line numbers, optional offset/limit |
| 4 | `write_file` | File I/O | Create or overwrite files (auto-creates directories) |
| 5 | `edit_file` | File I/O | Find-and-replace with uniqueness validation (`replace_all`, several `edits` in one call) |
| -- | `apply_patch` | File I/O | Add, delete, move and edit several files in one all-or-nothing patch |
| 6 | `glob` | Search | Find files by glob pattern (`**/*.rs`) |
| 7 | `grep` | Search | Regex search across file contents |
| 8 | `read_memory` | Memory | Read persistent AGENTS.md memory |
| 9 | `write_memory` | Memory | Write persistent AGENTS.md memory |
| 10 | `web_search` | Web | Search via DuckDuckGo by default, or another configured provider (top 8 results by default) |
| 11 | `web_fetch` | Web | Fetch a URL and return plain text (max 20KB) |
| 12 | `send_message` | chat | Send text mid-conversation; supports file attachments for Telegram/Discord/Slack |
| -- | `deep_research` | Web | Multi-source web research in one call |
| -- | `get_current_time` / `compare_time` | Compute | Current time in a timezone; compare two timestamps |
| -- | `session_search` | Search | Cross-conversation full-text recall (SQLite FTS5) |
| -- | `generate_image` | Media | Text-to-image via OpenAI-compatible `/images` |
| -- | `describe_image` | Media | Vision description via a vision-capable model |
| -- | `text_to_speech` | Media | TTS via OpenAI-compatible `/audio/speech` |
| -- | `transcribe_audio` | Media | STT via OpenAI-compatible `/audio/transcriptions` |
| -- | `fetch_artifact` | Runtime | Slice into an oversized tool result stashed by id |
| -- | `clarify` | chat | Ask a structured up-to-4-choice clarifying question |
| -- | `calculate` | Compute | Exact arithmetic without LLM mental math |
| -- | `osv_check` | Security | Query osv.dev for dependency advisories |
| -- | `insights` | Observability | Usage summary over a trailing window |
| -- | `knowledge_graph_query` / `knowledge_graph_add` | Memory | Query / add temporal knowledge-graph triples |
| 13 | `schedule_task` | Scheduler | Create a recurring (`cron`), one-time (`once`) or randomly timed (`random`) task; `kind: exec` runs a shell command without the model |
| 14 | `list_scheduled_tasks` | Scheduler | List active/paused tasks for a chat |
| 15 | `pause_scheduled_task` | Scheduler | Pause a scheduled task |
| 16 | `resume_scheduled_task` | Scheduler | Resume a paused task |
| 17 | `cancel_scheduled_task` | Scheduler | Cancel a scheduled task |
| 18 | `get_task_history` | Scheduler | View execution history for a task |
| -- | `list_scheduled_task_dlq` / `replay_scheduled_task_dlq` | Scheduler | List failed runs in the dead-letter queue; queue them to run again |
| -- | `agenda` | Planning | The chat's agenda: intents, watches, open loops (see [inner life](./inner-life.md#agenda)) |
| 19 | `export_chat` | chat | Export chat history to markdown |
| 20 | `sessions_spawn` | Agent | Spawn an async sub-agent run; accepts a `specialist` profile and a human `label`, returns immediately; the result comes back to the main agent as a report when the run ends. `runtime: "acp"` runs an [external coding agent](./acp.md) |
| -- | `report_progress` | Agent | Sub-agent-only: emit a throttled `📊 [label] (n%)` mid-run progress update |
| -- | `consult_specialist` | Agent | Sub-agent-only: get an inline expert opinion from a different specialist (single round, no tools, no recursion) |
| -- | `subagents_orchestrate` | Agent | Fan out a set of worker sub-agents (`wait` defaults to false: results arrive later as reports) |
| 21 | `subagents_list` | Agent | List sub-agent runs for the current chat (with labels + latest progress) |
| 22 | `subagents_info` | Agent | Inspect one sub-agent run by run_id or label |
| 23 | `subagents_kill` | Agent | Cancel one run (by run_id or label) or all active runs in the chat |
| 24 | `subagents_focus` | Agent | Focus the chat on a specific sub-agent run |
| 25 | `subagents_unfocus` | Agent | Clear focused sub-agent binding |
| 26 | `subagents_focused` | Agent | Show current focused sub-agent run |
| 27 | `subagents_send` | Agent | Send a message to a run (`run`, default the focused one): a running external agent is steered, otherwise follow-up work starts as a continuation run |
| -- | `subagents_merge` | Agent | High risk: merge the branches of finished external-agent runs into the repository |
| 28 | `subagents_log` | Agent | Read timeline events for one sub-agent run |
| 29 | `subagents_retry_announces` | Agent | Retry pending completion announces (control chats) |
| 30 | `activate_skill` | Skills | Load specialized local skill instructions |
| 31 | `sync_skills` | Skills | Sync a skill from a GitHub repository into the skills directory with normalized metadata |
| -- | `skill_manage` | Skills | Create, edit, patch, delete or roll back agent-written skills |
| -- | `clawhub_search` / `clawhub_install` | Skills | Search and install [ClawHub](./clawhub.md) skills |
| 32 | `todo_read` | Planning | Read persistent todo list for a chat |
| 33 | `todo_write` | Planning | Write/replace persistent todo list for a chat |
| 34 | `structured_memory_search` | Memory | Search structured memories (keyword, optional archived include) |
| 35 | `structured_memory_delete` | Memory | Archive a structured memory by ID (soft delete) |
| 36 | `structured_memory_update` | Memory | Update structured memory content/category by ID |
| -- | `explore` | Agent | Read-only helper that investigates the workspace and returns a summary (when `explore_tool` is on) |

---

## Detailed Parameters

## Permission model

Tool calls are authorized by caller chat:

- Non-control chats can only operate on their own `chat_id`
- Control chats (`control_chat_ids`) can operate across chats
- Global memory writes (`write_memory` with `scope = "global"`) require control-chat privileges

This applies to `send_message`, scheduler tools, `export_chat`, `todo_*`, and chat-scoped memory access.

Tool calls are also rated by risk (Low / Medium / High; `bash` and `subagents_merge` are High). On a channel with an operator list (`operators`), only operators can trigger High-risk tools, file writes (`write_file`, `edit_file`, `apply_patch`), background-process control, `sync_skills` and `a2a_send`. High-risk calls ask for approval on the channels in `approval_channels` (default: web) and in control chats. Every call is written to the tool-call audit log.

### Specialist sub-agents

`sessions_spawn` can route a task to a **specialist profile** — a preset persona — instead of a single generic worker. The main agent stays light in the foreground and dispatches the right expert in the background:

```json
{ "specialist": "mathematician", "label": "prove convergence", "task": "…" }
```

| Specialist | Focus |
|---|---|
| `generalist` | default all-rounder |
| `mathematician` | step-by-step derivation, verifies numbers with code (`bash`) |
| `illustrator` | turns the brief into a strong prompt and calls `generate_image` |
| `researcher` | multi-source `web_search` / `web_fetch`, cross-checks, cites |
| `coder` | reads code, makes the smallest change, runs tests |
| `writer` | structured writing and editing, tone and length control |
| `analyst` | loads data, computes with code, reports the numbers |

A specialist changes only the sub-agent's instructions. Every sub-agent gets the same restricted tool set (shell, file tools, search, web, `read_memory`, `structured_memory_search`, `session_search`, `describe_image`, `generate_image`, `report_progress`, `consult_specialist`); it cannot send messages, write memory or schedule tasks. Runs have no step, token or time cap by default (a `token_budget` can be passed for one run): they are bounded by `subagents.*` concurrency and depth, and a run with no progress for `subagents.stall_timeout_secs` (600) raises an alert and, after twice that long, is cancelled.

Within a run, a sub-agent can call `report_progress` to post a throttled mid-run update, and `consult_specialist` to get an inline opinion from a *different* specialist (single LLM round, no tools, no recursion, no chat side effects). Concurrent runs carry human `label`s, so they can be inspected or cancelled by name.

### bash

Execute a shell command.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `command` | string | Yes | The bash command to execute |
| `timeout_secs` | integer | No | Timeout in seconds. Default: `tool_timeout_overrides.bash`, else `default_tool_timeout_secs` when you changed it, else 120 (since 1.8.2; a tool with a longer built-in timeout keeps it while `default_tool_timeout_secs` is left at 30). The model may ask for up to `max_bash_timeout_secs` (600) |
| `run_in_background` | boolean | No | Start the command in the background and return a process id; read it with `bash_output`, write to it with `bash_input`, stop it with `bash_kill` |
| `sandbox` | boolean | No | `false` asks to run this one command outside the sandbox; `sandbox.unsandboxed_requests` decides (`approval` by default) |

**Behavior**: Returns stdout + stderr. Output truncated at 30,000 characters. Non-zero exit codes are reported as errors. `bash` is a High-risk tool: it is for operators only on channels with an operator list, and needs approval where the approval policy applies.

---

### browser

Headless browser automation via [agent-browser](https://github.com/vercel-labs/agent-browser) CLI. Requires `agent-browser` to be installed (see [Installation](/docs/installation#optional-browser-automation)).

| Parameter | Type | Required | Description |
|---|---|---|---|
| `command` | string | Yes | The agent-browser command to run |
| `timeout_secs` | integer | No | Timeout in seconds (default: `tool_timeout_overrides.browser`, else `default_tool_timeout_secs`, 30) |

**Commands by category**:

| Category | Commands |
|---|---|
| Navigation | `open <url>`, `back`, `forward`, `reload`, `close` |
| Snapshot | `snapshot` (`-i` interactive only, `-c` compact) |
| Interaction | `click`, `dblclick`, `fill`, `type`, `press`, `hover`, `select`, `check`, `uncheck`, `upload`, `drag` |
| Data extraction | `get text/html/value/attr/title/url/count/box <sel>` |
| State checks | `is visible/enabled/checked <sel>` |
| Screenshot/PDF | `screenshot [path]` (`--full` for full page), `pdf <path>` |
| JavaScript | `eval <js>` |
| Cookies | `cookies`, `cookies set <name> <val>`, `cookies clear` |
| Storage | `storage local [key]`, `storage local set <k> <v>`, `storage local clear` (same for `session`) |
| Tabs | `tab`, `tab new [url]`, `tab <n>`, `tab close [n]` |
| Frames | `frame <sel>`, `frame main` |
| Dialogs | `dialog accept [text]`, `dialog dismiss` |
| Viewport | `set viewport <w> <h>`, `set device <name>`, `set media dark/light` |
| Network | `network route <url>` (`--abort`, `--body <json>`), `network requests` |
| Wait | `wait <sel\|ms\|--text\|--url\|--load\|--fn>` |
| Auth state | `state save <path>`, `state load <path>` |
| Semantic find | `find role/text/label/placeholder <value> <action> [input]` |
| Scrolling | `scroll <dir> [px]`, `scrollintoview <sel>` |

**State persistence**: Browser state persists at two levels:

- **Within a conversation** (`--session`): cookies, page state, and tabs stay alive across tool calls
- **Across conversations** (`--profile`): cookies, localStorage, IndexedDB, and login sessions are saved to disk per chat at `<data_dir>/groups/<chat_id>/browser-profile/`

Output truncated at 30,000 characters. Always run `snapshot -i` after navigation or interaction to see the updated page state.

**Safety**: `browser` is a Medium-risk, side-effecting tool (it runs page scripts, writes files and keeps logins), so plan mode and read-only sub-agents do not get it. Files it uploads or writes go through the path guard. `open` / `tab new` targets must be `http(s)` and are screened like `web_fetch` URLs: loopback, private-network and link-local addresses are refused unless `browser_allow_private_network: true` (for testing a local dev server); cloud metadata endpoints are always refused. Redirects and links followed inside a page are not screened.

---

### read_file

Read file content with line numbers.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `path` | string | Yes | File path to read |
| `offset` | integer | No | Line number to start from (1-based) |
| `limit` | integer | No | Maximum lines to read (default: 2000) |

**Output format**: `{line_number}\t{content}` per line.

---

### write_file

Create or overwrite a file.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `path` | string | Yes | File path to write |
| `content` | string | Yes | Content to write |

**Behavior**: Creates parent directories automatically if they don't exist.

---

### edit_file

Replace an exact string in a file.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `path` | string | Yes | File path to edit |
| `old_string` | string | For a single edit | String to find (must be unique unless `replace_all`) |
| `new_string` | string | For a single edit | Replacement string |
| `replace_all` | boolean | No | Replace every exact occurrence (default false) |
| `edits` | array | No | Several `{old_string, new_string, replace_all?}` replacements applied in order; all succeed or the file is left unchanged |

**Validation**: Fails if `old_string` is not found, or appears more than once without `replace_all`. An exact match is tried first; if there is none, a whitespace-, escape- and quote-tolerant match is tried and the result says which one matched. The file must have been read first and not changed since (stale-read guard). The result carries a unified diff.

---

### glob

Find files matching a glob pattern.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `pattern` | string | Yes | Glob pattern (e.g., `**/*.rs`, `src/*.ts`) |
| `path` | string | No | Base directory (default: current directory) |
| `include_ignored` | boolean | No | Also match hidden files and files excluded by `.gitignore` / `.ignore` (default false) |

**Behavior**: Results sorted alphabetically. Truncated at 500 matches. Relative patterns respect `.gitignore` / `.ignore` and skip hidden, `node_modules` and `target` directories.

---

### grep

Search file contents with regex.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `pattern` | string | Yes | Regex pattern to search for |
| `path` | string | No | File or directory (default: current directory) |
| `glob` | string | No | Glob filter for filenames (e.g., `*.rs`) |
| `include_ignored` | boolean | No | Also search files excluded by `.gitignore` / `.ignore` (default false) |

**Behavior**: Recursively searches directories. Respects `.gitignore` / `.ignore` and skips hidden directories (`.git`, `.hidden`), `node_modules`, and `target`. Results truncated at 500 matches. Max 10,000 files scanned.

---

### read_memory

Read a persistent memory document (AGENTS.md; see [Memory](./memory.md)).

| Parameter | Type | Required | Description |
|---|---|---|---|
| `scope` | string | Yes | `"global"`, `"bot"`, or `"chat"` |
| `chat_id` | integer | For chat scope | Chat ID for chat-scoped memory |

---

### write_memory

Write a persistent memory document (AGENTS.md).

| Parameter | Type | Required | Description |
|---|---|---|---|
| `scope` | string | Yes | `"global"`, `"bot"`, or `"chat"` |
| `chat_id` | integer | For chat scope | Chat ID for chat-scoped memory |
| `content` | string | Yes | Content to write (`global`/`bot` replace the full document; `chat` updates the latest sender's section when available) |
| `ttl_days` | number | No | The structured memory row expires (is archived) after this many days |
| `shared` | boolean | No | Chat scope in a group: `true` when the fact is about the whole group. By default the memory belongs to the member being answered |

---

### structured_memory_search

Search structured memories in the memory store.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `query` | string | No | Keyword query; empty lists recent visible memories |
| `limit` | integer | No | Max results (default 10, max 50) |
| `include_archived` | boolean | No | Include archived memories (default false) |

---

### structured_memory_delete

Archive a structured memory by ID (soft delete).

| Parameter | Type | Required | Description |
|---|---|---|---|
| `id` | integer | Yes | Memory row ID |

---

### structured_memory_update

Update structured memory content/category in place.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `id` | integer | Yes | Memory row ID |
| `content` | string | Yes | New content (max 300 characters) |
| `category` | string | No | `PROFILE` / `KNOWLEDGE` / `EVENT` / `RAPPORT` |

---

### web_search

Search the web: DuckDuckGo by default, or SearXNG, Brave, Tavily, Keenable, SpecStream, AI/ML API or SearchApi when configured.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `query` | string | Yes | Search query |
| `timeout_secs` | integer | No | Timeout in seconds (default `default_tool_timeout_secs`, 30) |

**Returns**: The top results (8 by default) with title, URL, and snippet.

---

### web_fetch

Fetch a URL and return plain text.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `url` | string | Yes | URL to fetch |
| `timeout_secs` | integer | No | Timeout in seconds (default `default_tool_timeout_secs`, 30) |

**Behavior**: Strips HTML tags, scripts and styles, collapses whitespace, truncates at 20KB. Follows up to 5 redirects; each redirect target is checked like the first URL.

---

### send_message

Send a chat message mid-conversation.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `chat_id` | integer | Yes | Chat ID to send to |
| `text` | string | No | Message text |
| `attachment_path` | string | No | Local file to upload. A relative path is looked up in the chat's workspace, then in its `tmp/` folder |
| `caption` | string | No | Optional caption for attachment |

**Validation**: You must provide `text` and/or `attachment_path`.

**Notes**:
- `attachment_path` supports Telegram / Discord / Slack targets; Web and webhook targets take text only
- Sensitive paths (`.ssh`, `.aws`, `.env`, credentials, …) are refused by the path guard
- A Web chat target appends the text to the local Web conversation

---

### schedule_task

Create a scheduled task.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `chat_id` | integer | Yes | Chat ID for results |
| `prompt` | string | For `kind: agent` | Prompt to execute at scheduled time |
| `kind` | string | No | `"agent"` (default) or `"exec"` (run `command`, no model call) |
| `command` | string | For `kind: exec` | Shell command; runs like the `bash` tool and is approved like it when the task is created |
| `schedule_type` | string | Yes | `"cron"`, `"once"` or `"random"` |
| `schedule_value` | string | Yes | `cron`: 6-field expression; `once`: ISO 8601 timestamp; `random`: a duration window such as `2h..3d` |
| `timezone` | string | No | IANA timezone (default: the chat's timezone) |
| `max_runs` | integer | No | Retire the task after this many runs |
| `not_after` | string | No | ISO 8601 deadline after which the task retires |
| `exit_criteria` | array | No | Checks verified after each run; a run that fails them is recorded as failed |

See [Scheduler](./scheduler.md).

---

### list_scheduled_tasks

List tasks for a chat.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `chat_id` | integer | Yes | Chat ID to list tasks for |

**Returns**: Active and paused tasks with ID, status, prompt, schedule, and next run time.

---

### pause_scheduled_task / resume_scheduled_task / cancel_scheduled_task

Manage a scheduled task by ID.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `task_id` | integer | Yes | Task ID to pause/resume/cancel |

---

## Adding a New Tool

1. Create `crates/microclaw/src/engine/tools/my_tool.rs` implementing the `Tool` trait:
   - `name()` — tool name string
   - `definition()` — `ToolDefinition` with JSON Schema
   - `execute(input)` — async execution returning `ToolResult`
2. Add `pub mod my_tool;` to `crates/microclaw/src/engine/tools/mod.rs`
3. Register in `ToolRegistry::new()` with `Box::new(my_tool::MyTool::new(...))`

Trait note: the engine's `Tool` and `ToolResult` live in `crates/microclaw/src/engine/internal/tool_runtime/runtime.rs`, which also holds the risk table (`tool_risk`): add your tool there if it is not Low risk.

If your tool needs shared state (channel registry, database), add a constructor that accepts the dependency.

An application that embeds the SDK does not touch the engine: it registers `microclaw::Tool::builder(...)` with `MicroClawBuilder::tool` (see [SDK tools](./sdk-tools.md)).
