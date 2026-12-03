# HTTP API route map: 0.31 → 1.0 (`/api/v1`)

MicroClaw 1.0 serves the operator API only under `/api/v1`. The unversioned
paths of 0.31 are gone; there is no alias period. This table is the complete
old → new mapping. The machine-checked list of what the server registers is
`src/web/api_v1_routes.snapshot` (test `route_contract_matches_snapshot`); this
document must be updated together with it.

## Rules

- Every operator/API route is `/api/v1/<resource>…`. `/api/v1` only grows;
  a breaking change will ship as `/api/v2`.
- Request and response bodies, query parameters, auth headers
  (`Authorization: Bearer …`, session cookie + `x-csrf-token`) and scopes are
  **unchanged** unless the Notes column says otherwise.
- Any other request under `/api` (and the old `/hooks/agent`, `/hooks/wake`)
  answers **`410 Gone`** with a JSON body:

  ```json
  {
    "ok": false,
    "error": "api_version_required",
    "message": "/api/chat is not served: unversioned API paths were removed in MicroClaw 1.0. Use the /api/v1 routes; the old-to-new route map is in the upgrade guide.",
    "api_base": "/api/v1",
    "docs": "https://microclaw.org/docs/upgrade-1.0#api-clients"
  }
  ```

  An unknown path *inside* `/api/v1` answers `404` with
  `{"ok": false, "error": "not_found", …}`.

## Unversioned on purpose (unchanged)

| Method | Path | Why it stays |
|---|---|---|
| GET | `/` | Web UI shell. The same path upgrades to the **WebSocket gateway**; the gateway negotiates its own protocol version in the `connect` request (`minProtocol`/`maxProtocol`, currently `3`), so it is not under `/api/v1`. |
| GET | `/health` | Liveness probe for load balancers and Docker health checks. |
| GET | `/assets/*file`, `/icon.png`, `/favicon.ico` | Static assets. |
| GET | `/.well-known/agent.json` | A2A agent card at its well-known location. |
| * | channel webhook paths (for example the Feishu `webhook_path`) | Inbound channel webhooks are configured per channel and called by the platform. |

## Collapsed duplicates

| Kept | Removed aliases |
|---|---|
| `POST /api/v1/chat` | `POST /api/send`, `POST /api/chat` |
| `POST /api/v1/chat/stream` | `POST /api/send_stream`, `POST /api/chat_stream` |
| `POST /api/v1/hooks/agent` | `POST /hooks/agent`, `POST /api/hooks/agent` |
| `POST /api/v1/hooks/wake` | `POST /hooks/wake`, `POST /api/hooks/wake` |

## Full table

### Health and auth

| Method | 0.31 path | 1.0 path | Notes |
|---|---|---|---|
| GET | `/api/health` | `/api/v1/health` | |
| GET | `/api/auth/status` | `/api/v1/auth/status` | |
| POST | `/api/auth/login` | `/api/v1/auth/login` | New `403` with `"error": "default_password_local_only"` when the default password is still in effect and the request is not from loopback (or carries `X-Forwarded-For`, `Forwarded` or `X-Real-IP`). |
| POST | `/api/auth/logout` | `/api/v1/auth/logout` | |
| POST | `/api/auth/password` | `/api/v1/auth/password` | |
| GET | `/api/auth/api_keys` | `/api/v1/auth/api_keys` | |
| POST | `/api/auth/api_keys` | `/api/v1/auth/api_keys` | |
| DELETE | `/api/auth/api_keys/:id` | `/api/v1/auth/api_keys/:id` | |
| POST | `/api/auth/api_keys/:id/rotate` | `/api/v1/auth/api_keys/:id/rotate` | |

### Device pairing

| Method | 0.31 path | 1.0 path | Notes |
|---|---|---|---|
| POST | `/api/pairing/codes` | `/api/v1/pairing/codes` | |
| POST | `/api/pairing/claim` | `/api/v1/pairing/claim` | |
| GET | `/api/pairing/devices` | `/api/v1/pairing/devices` | |
| DELETE | `/api/pairing/devices/:id` | `/api/v1/pairing/devices/:id` | |
| GET | `/api/pairing/whoami` | `/api/v1/pairing/whoami` | |

### Config

| Method | 0.31 path | 1.0 path | Notes |
|---|---|---|---|
| GET | `/api/config` | `/api/v1/config` | ID lists (`control_chat_ids`; `allowed_channels`, `allowed_groups`, `allowed_user_ids` inside `channels`) are returned as **strings**. The 0.31 flat channel keys are never returned, and `PUT` rejects them with `400`. `api_keys` pools are masked like `api_key`. |
| PUT | `/api/config` | `/api/v1/config` | Body semantics are now defined: absent = unchanged; `null` = remove the key (was: no way to clear); `"***"` in a secret = keep the stored value (was: stored literally in provider presets); a secret omitted from a wholly replaced section is kept; nested keys are written at the right place (was: column 0). ID lists accept integers or digit strings. `400` if the result would not load. |
| GET | `/api/config/self_check` | `/api/v1/config/self_check` | |

### Sessions

| Method | 0.31 path | 1.0 path | Notes |
|---|---|---|---|
| GET | `/api/sessions` | `/api/v1/sessions` | |
| GET | `/api/sessions/tree` | `/api/v1/sessions/tree` | |
| POST | `/api/sessions/fork` | `/api/v1/sessions/fork` | |
| GET | `/api/history` | `/api/v1/sessions/history` | Same query (`session_key`, `limit`). |
| POST | `/api/reset` | `/api/v1/sessions/reset` | Same body (`{"session_key": …}`). |
| POST | `/api/delete_session` | `/api/v1/sessions/delete` | Same body (`{"session_key": …}`). |

### Chat and runs

| Method | 0.31 path | 1.0 path | Notes |
|---|---|---|---|
| POST | `/api/send` | `/api/v1/chat` | Synchronous reply. |
| POST | `/api/chat` | `/api/v1/chat` | Alias removed. |
| POST | `/api/send_stream` | `/api/v1/chat/stream` | Returns `{"run_id": …}`; read events from the run. New optional body field `interactive_approvals: true` (see Approvals). |
| POST | `/api/chat_stream` | `/api/v1/chat/stream` | Alias removed. |
| GET | `/api/stream?run_id=<id>&last_event_id=<n>` | `/api/v1/runs/:run_id/events?last_event_id=<n>` | **SSE.** `run_id` moved from the query string into the path; `last_event_id` stays a query parameter. Event names and payloads unchanged. |
| GET | `/api/run_status?run_id=<id>` | `/api/v1/runs/:run_id` | `run_id` moved into the path. Response unchanged. |
| POST | `/api/runs/:run_id/cancel` | `/api/v1/runs/:run_id/cancel` | |

### Hooks and A2A

| Method | 0.31 path | 1.0 path | Notes |
|---|---|---|---|
| POST | `/hooks/agent` | `/api/v1/hooks/agent` | |
| POST | `/api/hooks/agent` | `/api/v1/hooks/agent` | |
| POST | `/hooks/wake` | `/api/v1/hooks/wake` | |
| POST | `/api/hooks/wake` | `/api/v1/hooks/wake` | |
| GET | `/api/a2a/agent-card` | `/api/v1/a2a/agent-card` | `/.well-known/agent.json` still serves the same card; its `endpoints` now list the `/api/v1` URLs. |
| POST | `/api/a2a/message` | `/api/v1/a2a/message` | The `a2a_send` tool calls this path on peers, so both sides of an A2A link must run 1.0. |

### Scheduled tasks

| Method | 0.31 path | 1.0 path | Notes |
|---|---|---|---|
| GET | `/api/tasks` | `/api/v1/tasks` | Each task gains `kind` (`agent` or `exec`), `command`, `consecutive_failures`. |
| POST | — | `/api/v1/tasks` | **New.** Create a task. Body: `session_key` or `chat_id`; `schedule_type`, `schedule_value`; optional `timezone`, `max_runs`, `not_after`; `prompt` (`kind: "agent"`, default; optional `exit_criteria`) or `command` with `kind: "exec"`. Validated by the `schedule_task` tool. `exec` needs the `operator.approvals` scope (or admin). Returns `{ok, task, message}`. |
| PATCH | — | `/api/v1/tasks/:id` | **New.** Change `prompt` (agent) or `command` (exec; needs `operator.approvals`), `schedule_type`/`schedule_value`, `timezone`, `max_runs`, `not_after` (`null` clears a limit). `409` for a retired task. |
| DELETE | — | `/api/v1/tasks/:id` | **New.** Delete a task. `409` while it is running. |
| GET | `/api/tasks/:id/runs` | `/api/v1/tasks/:id/runs` | Each run gains `status` (`running`, `succeeded`, `failed`), `delivery_status` (`none`, `pending`, `delivered`, `delivery_failed`), `delivery_id`, `error`, `kind`, `input_tokens`, `output_tokens`, `llm_requests`. `success` is kept. |
| POST | `/api/tasks/:id/:action` | `/api/v1/tasks/:id/:action` | `action` is `pause`, `resume` or `cancel`. |

### Approvals

| Method | 0.31 path | 1.0 path | Notes |
|---|---|---|---|
| GET | — | `/api/v1/approvals` | **New.** Pending in-run approvals (scope `operator.read`): `{ok, approvals: [{id, session_key, chat_id, channel, tool, summary, preview, created_at, options: [{value, label}]}]}`. Only runs started with `"interactive_approvals": true` on `POST /api/v1/chat/stream` wait in-run; others keep the text path. |
| POST | — | `/api/v1/approvals/:id` | **New.** Resolve (scope `operator.write`). Body `{"decision": "approve" \| "always" \| "deny"}`. `404` if already answered or the run ended. |

### Skills

| Method | 0.31 path | 1.0 path | Notes |
|---|---|---|---|
| GET | `/api/skills` | `/api/v1/skills` | |
| POST | `/api/skills/:name/enable` | `/api/v1/skills/:name/enable` | |
| POST | `/api/skills/:name/disable` | `/api/v1/skills/:name/disable` | |

### Audit, usage, governance, metrics

| Method | 0.31 path | 1.0 path | Notes |
|---|---|---|---|
| GET | `/api/audit` | `/api/v1/audit` | |
| GET | `/api/usage` | `/api/v1/usage` | |
| GET | — | `/api/v1/usage/summary` | 1.1: today's usage, busiest chats, budgets with what is left. |
| GET | — | `/api/v1/audit/tool-calls` | 1.1: per-tool-call audit trail; filters `sender`, `tool`, `outcome`, `channel`, `chat_id`, `since`, `until`, `before_id`, `limit`. Admin scope. |
| GET | — | `/api/v1/alerts` | 1.4: watchdog alerts (burn rate, daily totals, stalled and looping runs, runtime health), most recent first, with the thresholds; filters `chat_id`, `limit`. Admin scope. |
| GET | `/api/governance` | `/api/v1/governance` | |
| GET | `/api/metrics` | `/api/v1/metrics` | |
| GET | `/api/metrics/summary` | `/api/v1/metrics/summary` | |
| GET | `/api/metrics/history` | `/api/v1/metrics/history` | |
| GET | `/api/subagents/observability` | `/api/v1/subagents/observability` | |
| GET | `/api/memory_observability` | `/api/v1/memory/observability` | Renamed into the `memory` resource. |

### Learning

| Method | 0.31 path | 1.0 path | Notes |
|---|---|---|---|
| GET | `/api/learning_observability` | `/api/v1/learning/observability` | Renamed into the `learning` resource. |
| POST | `/api/learning/feedback` | `/api/v1/learning/feedback` | |
| POST | `/api/learning/recovery_trial` | `/api/v1/learning/recovery_trial` | |
| POST | `/api/learning/candidates` | `/api/v1/learning/candidates` | |
| POST | `/api/learning/candidates/promote` | `/api/v1/learning/candidates/promote` | |
| POST | `/api/learning/shadow_observations` | `/api/v1/learning/shadow_observations` | |
| POST | `/api/learning/tracks/candidates/promote` | `/api/v1/learning/tracks/candidates/promote` | |
| POST | `/api/learning/tracks/candidates/evaluate` | `/api/v1/learning/tracks/candidates/evaluate` | |
| POST | `/api/learning/archive` | `/api/v1/learning/archive` | |
| POST | `/api/learning/rollback` | `/api/v1/learning/rollback` | |
| GET | `/api/learning/experiences` | `/api/v1/learning/experiences` | |
| GET | `/api/learning/experiences/:run_id` | `/api/v1/learning/experiences/:run_id` | |
| GET | `/api/learning/policy` | `/api/v1/learning/policy` | |
| PUT | `/api/learning/policy` | `/api/v1/learning/policy` | |

### Removed before 1.0 (not in `/api/v1`)

| Method | 0.31 path | 1.0 | Notes |
|---|---|---|---|
| * | `/api/code/*` | — | MicroClaw Code was removed; these answer `410` like any other unversioned path. |

## Added in 1.1

New routes only; nothing above changed.

### Memory (1.1)

Operator routes over every chat's memories. Reads need the `read` scope,
changes need `write` and are written to the audit log (`memory.update`,
`memory.delete`).

| Method | Path | Notes |
|---|---|---|
| GET | `/api/v1/memory` | List and search. Query: `q` (text), `chat_id` or `session_key` (that chat plus global memories), `scope=global`, `sender` (exact owner as a stable sender key `<channel>:<sender id>`, e.g. `telegram:123`; empty = chat-wide only), `visible_to` (stable sender key; with a chat: what that member is shown in a shared chat), `category`, `source`, `include_archived`, `limit` (≤ 200), `offset`. Returns `{ok, total, limit, offset, memories: [...]}`; each memory carries `scope` (`global` / `chat` / `sender`), `sender` (stable sender key), `sender_name` (display label only), `source`, `origin_message_id`, `origin_detail`, `confidence`, `created_at`, `updated_at`, `last_recalled_at`, `recall_count`, the chat's channel and title. |
| GET | `/api/v1/memory/:id` | One memory with `provenance`: `origin_message` (sender, text, time), `reflector_run`, `last_recall` (when, which message and member it answered, how many memories were used), `supersedes`, `superseded_by`. `404` if unknown. |
| PATCH | `/api/v1/memory/:id` | Body `{content?, category?, chat_wide?, sender?, sender_name?}` (`sender` is a stable sender key). A content change is a user correction (`source: user_fix`, confidence ≥ 0.95). `chat_wide: true` removes the owner; `sender` sets one. `400` for an empty text, an unknown category or an empty body. |
| DELETE | `/api/v1/memory/:id` | Deletes the memory for good (row, supersede edges, vector). |
| GET | `/api/v1/memory/compactions` | What context compaction summarized, newest first. Query: `chat_id` or `session_key`, `limit` (≤ 200), `offset`. Each record: `method`, `messages_summarized`, `messages_kept`, `tokens_before`, `tokens_after`, `summary`, `reinjected` (`user_messages`, `files`). |
| GET | `/api/v1/memory/compactions/:id` | One record, plus `summarized`: `{role, excerpt}` for every summarized message. |

### Inner life (1.2)

Dreams, the agenda and proactive decisions, over every chat. Reads need
`read`; changes need `write` and are audited (`dream.undo`, `agenda.update`).
The dream log is for people; it is never a memory source.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/v1/memory/dreams` | Dream runs, newest first. Query: `chat_id`, `limit` (≤ 200). Each run: `status` (`applied`, `nothing`, `refused`, `failed`, `skipped_budget`, `running`), `model`, `input_tokens`, `output_tokens`, `memories_seen`, `summary`, `error`, `undone_at`, `changes` (`archive` / `rewrite` / `open_loop` / `close_loop`, with the text replaced) and `described` (one line per change). |
| POST | `/api/v1/memory/dreams/:id/undo` | Reverses a run: archived memories come back, rewritten ones get their old text unless edited since, opened loops are dropped, closed ones reopened. `404` if unknown or already undone. |
| GET | `/api/v1/agenda` | Agenda items (`open_loop`, `intent`, `watch`), open first. Query: `chat_id`, `include_closed`, `limit` (≤ 500). |
| PATCH | `/api/v1/agenda/:id` | Body `{status?, content?, due_at?}`; `status` is `open`, `done` or `dropped`; `due_at` is RFC 3339, `""` clears it. |
| GET | `/api/v1/proactive/logs` | Proactive decisions, newest first, silent ones included. Query: `chat_id`, `limit` (≤ 500). Each: `trigger` (`agenda_due`, `watch`, `group`, `idle`), `decision` (`spoke`, `silent`, `skipped_budget`, `skipped_rate`, `failed`), `motive`, `reason`, `agenda_item_id`, `tokens`. |
| GET | `/api/v1/roles` | 1.4: every role (built-in and `<data_dir>/roles/`): `name`, `title`, `title_en`, `description`, `built_in`, `proactive`, `dreaming`; `current` is the role of `chat_id` (query) or null. Read scope. |
| PUT | `/api/v1/chats/:chat_id/role` | 1.4: body `{role}` (name or title; null / `""` = default persona), as `/role use`; also applies the role's proactive / dreaming switches (`switches`). `400` for an unknown role. Write scope, audited `role.set`. |

## WebSocket gateway

The gateway is reached by a WebSocket upgrade on `GET /` and is unchanged. It
is versioned by its own handshake (`connect` with `minProtocol`/`maxProtocol`;
the server speaks protocol `3`), independently of `/api/v1`.

## Changing this contract

1. Add the route in `src/web/server.rs` (`route_table`).
2. `MICROCLAW_UPDATE_ROUTE_SNAPSHOT=1 cargo test -p microclaw-server route_contract`
   and commit `src/web/api_v1_routes.snapshot`.
3. Update this table. Removing or changing an existing `/api/v1` route is a
   breaking change and must not happen within 1.x.
