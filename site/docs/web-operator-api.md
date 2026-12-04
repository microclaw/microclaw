---
id: web-operator-api
title: Web Operator API
sidebar_position: 6
---

This page summarizes the Web control-plane APIs and observability settings.

All operator routes live under `/api/v1`; that prefix only grows within 1.x.
Unversioned `/api/...` paths from 0.31 answer `410 Gone` with a pointer to
`/api/v1`. The complete list, with the 0.31 path of each route, is the
[API v1 route map](https://github.com/microclaw/microclaw/blob/main/docs/operations/api-v1-route-map.md).

## Scheduled tasks

- `GET /api/v1/tasks?status=&chat_id=&limit=`
- `POST /api/v1/tasks` — create. Body: `session_key` or `chat_id`, `schedule_type` (`cron` / `once` / `random`), `schedule_value`, optional `timezone`, `max_runs`, `not_after`, and either `prompt` (`kind: "agent"`, default; optional `exit_criteria`) or `command` with `kind: "exec"` (runs in the sandboxed shell, no LLM call; needs the `operator.approvals` scope). Validation is the `schedule_task` tool's.
- `PATCH /api/v1/tasks/:id` — change `prompt` or `command`, `schedule_type` / `schedule_value`, `timezone`, `max_runs`, `not_after` (`null` removes a limit). The kind cannot change.
- `DELETE /api/v1/tasks/:id`
- `POST /api/v1/tasks/:id/pause|resume|cancel`
- `GET /api/v1/tasks/:id/runs` — each run has `status` (`running`, `succeeded`, `failed`), `delivery_status` (`none`, `pending`, `delivered`, `delivery_failed`), `error`, `kind`, `input_tokens`, `output_tokens`, `llm_requests`.

## Approvals

`POST /api/v1/chat/stream` with `"interactive_approvals": true` keeps the run
open when a tool call needs a human, instead of ending it with a text prompt.

- `GET /api/v1/approvals` (scope `operator.read`) — pending approvals:
  `id`, `session_key`, `chat_id`, `channel`, `tool`, `summary`, `preview`,
  `created_at`, `options` (`value`/`label`).
- `POST /api/v1/approvals/:id` (scope `operator.write`) — body
  `{"decision": "approve" | "always" | "deny"}`. `404` when it was already
  answered or the run ended.

Runs started without the flag keep the text path: the next message `1`, `2`
or `3` answers the prompt.

## Config writes

`PUT /api/v1/config` takes a partial object:

- an **absent** field is unchanged;
- **`null`** removes the key from the file (top-level or nested), so the
  setting falls back to its default; a request that would leave the config
  unloadable is rejected with `400` and nothing is written;
- **`"***"`** in a secret field (what `GET` returns) keeps the stored value;
  a secret omitted from a section that is replaced as a whole
  (`provider_presets`, `a2a_peers`, …) is kept as well;
- ID lists (`control_chat_ids`, and `allowed_channels`, `allowed_groups`,
  `allowed_user_ids` inside `channel_configs`) accept JSON integers or digit
  strings and are returned by `GET` as strings, so 64-bit IDs survive
  JavaScript;
- channel settings are sent nested (`channel_configs.<name>.*`,
  `provider_presets`); a 0.31 flat field such as `telegram_bot_token` or
  `discord_allowed_channels` is rejected with `400` naming the nested field;
- nested keys are written in place with the file's indentation and comments
  kept; saving the same body twice changes nothing.

## Authentication

MicroClaw Web supports:

- Session cookie login (`POST /api/v1/auth/login`, `POST /api/v1/auth/logout`)
- Scoped API keys (`/api/v1/auth/api_keys`)

Password bootstrap behavior:

- If no operator password exists at startup, MicroClaw initializes the default password `helloworld`. It is accepted only from the machine itself: a loopback peer, no proxy forwarding header (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `Via`, …) and, when the request has a `Host` or `Origin` header, a loopback name in it; any other login is refused with `403` `default_password_local_only` until you set your own (`microclaw web password <new>`, `microclaw setup`, or `MICROCLAW_WEB_PASSWORD` at startup). See [Upgrading to 1.0](./upgrade-1.0.md#default-password).
- `GET /api/v1/auth/status` includes `has_password`, `authenticated`, and `using_default_password`.
- Login attempts are throttled per client: after 5 within a minute the answer is `429`.
- CLI helpers:
  - `microclaw web` (show usage)
  - `microclaw web password <value>` (min 8 characters)
  - `microclaw web password-generate`
  - `microclaw web password-clear`

Available scopes:

- `operator.read`
- `operator.write`
- `operator.admin`
- `operator.approvals`

## Session APIs

- `GET /api/v1/sessions`
- `GET /api/v1/sessions/history?session_key=<key>`
- `POST /api/v1/sessions/reset`
- `POST /api/v1/sessions/delete`
- `POST /api/v1/sessions/fork`
- `GET /api/v1/sessions/tree`

## HTTP Hook Trigger APIs

- `POST /api/v1/hooks/agent`
- `POST /api/v1/hooks/wake`

These endpoints are designed for webhook/automation ingress and use a dedicated
token (`channels.web.hooks_token`) rather than operator API key scopes.

For request payloads, session key policy, and examples, see
[HTTP Hook Trigger](/docs/http-hook-trigger).

## Streaming Chat APIs

- `POST /api/v1/chat/stream`
- `GET /api/v1/runs/<id>` (run status)
- `GET /api/v1/runs/<id>/events` (SSE; `?last_event_id=<n>` replays from there)
- `POST /api/v1/runs/<id>/cancel`
- `POST /api/v1/chat` (waits for the reply instead of streaming)
- `GET /` with WebSocket upgrade (Mission Control-compatible bridge)

`POST /api/v1/chat/stream` starts an async run and returns a `run_id`. Consume progress, tool events, deltas, and final output with SSE from `GET /api/v1/runs/:run_id/events`.

Request shape:

```json
{
  "session_key": "ops-bot",
  "sender_name": "automation",
  "message": "Summarize the latest incidents"
}
```

Accepted response shape:

```json
{
  "ok": true,
  "run_id": "6f4c2b1d-...",
  "session_key": "ops-bot",
  "chat_id": 123
}
```

Typical SSE event types:

- `status`
- `tool_start`
- `tool_result`
- `delta`
- `done` (carries `response` and `usage`)
- `aborted` (the run was cancelled; carries the partial `text`)
- `error`

A run can be read by the actor that started it, or with the `operator.admin` scope.

## Mission Control WebSocket Bridge

MicroClaw exposes an OpenClaw-style WebSocket bridge at `GET /`.
Use the root path for WebSocket upgrade requests; the bridge is not mounted at `/ws`.

It is intended for Mission Control-style operators that expect:

- a `connect.challenge` event on socket open
- a `connect` request frame
- `chat.send` request/response flow
- live `chat` events for `delta`, `final`, and `error`
- `chat.history` reads for session transcripts
- session lifecycle controls (`session_delete`, `sessions_send`, `sessions_kill`, `sessions_spawn`)
- per-session settings writes (`session_setThinking`, `session_setVerbose`, `session_setReasoning`, `session_setLabel`)

Current hello payload advertises these methods:

- `health`
- `status`
- `chat.send`
- `chat.history`
- `chat.abort`
- `sessions.delete`
- `sessions.send`
- `sessions.kill`
- `sessions.spawn`
- `sessions.setThinking`
- `sessions.setVerbose`
- `sessions.setReasoning`
- `sessions.setLabel`
- `sessions.list`
- `agents.list`
- `models.list`
- `config.get`
- `node.list`

The underscore names used in the examples below (`session_delete`,
`sessions_send`, `sessions_kill`, `sessions_spawn`, `session_setThinking`,
`session_setVerbose`, `session_setReasoning`, `session_setLabel`) are accepted
as aliases of the dotted ones.

Example connect frame:

```json
{
  "type": "req",
  "id": "connect-1",
  "method": "connect",
  "params": {
    "minProtocol": 3,
    "maxProtocol": 3,
    "auth": { "token": "mc_..." }
  }
}
```

Example `chat.send`:

```json
{
  "type": "req",
  "id": "send-1",
  "method": "chat.send",
  "params": {
    "sessionKey": "ops-bot",
    "message": "Summarize the latest incidents",
    "idempotencyKey": "idem-1"
  }
}
```

Example `chat` event:

```json
{
  "type": "event",
  "event": "chat",
  "payload": {
    "runId": "6f4c2b1d-...",
    "sessionKey": "ops-bot",
    "seq": 1,
    "state": "final",
    "message": {
      "role": "assistant",
      "content": [{ "type": "text", "text": "..." }]
    }
  }
}
```

Example `sessions_spawn`:

```json
{
  "type": "req",
  "id": "spawn-1",
  "method": "sessions_spawn",
  "params": {
    "task": "Summarize active incidents",
    "label": "Incidents"
  }
}
```

Example `session_setLabel`:

```json
{
  "type": "req",
  "id": "label-1",
  "method": "session_setLabel",
  "params": {
    "sessionKey": "ops-bot",
    "label": "Ops"
  }
}
```

Behavior notes:

- `sessions_send` returns a `runId` immediately and then emits `chat` events, including a terminal `state: "final"` event for normal messages.
- `sessions_spawn` can persist an initial label before the async run starts.
- `session_set*` updates only the provided field and returns the stored merged settings object.
- Session labels are included in session listings.
- `sessions_send` control payloads are acknowledged but not yet enforced as runtime controls.

## Gateway CLI Helper

MicroClaw ships a local bridge client for smoke tests and automation:

```sh
MICROCLAW_GATEWAY_TOKEN=mc_... microclaw gateway call health
MICROCLAW_GATEWAY_TOKEN=mc_... microclaw gateway call status
MICROCLAW_GATEWAY_TOKEN=mc_... microclaw gateway call session_setLabel \
  --params '{"sessionKey":"ops-bot","label":"Ops"}'
MICROCLAW_GATEWAY_TOKEN=mc_... microclaw gateway call sessions_send \
  --params '{"sessionKey":"ops-bot","message":"status summary"}'
```

Connection resolution:

- URL env vars: `MICROCLAW_GATEWAY_URL`, `OPENCLAW_GATEWAY_URL`, `GATEWAY_URL`
- Host/port env vars: `MICROCLAW_GATEWAY_HOST`, `OPENCLAW_GATEWAY_HOST`, `GATEWAY_HOST`, `MICROCLAW_GATEWAY_PORT`, `OPENCLAW_GATEWAY_PORT`, `GATEWAY_PORT`
- Token env vars: `MICROCLAW_GATEWAY_TOKEN`, `OPENCLAW_GATEWAY_TOKEN`, `GATEWAY_TOKEN`, `MICROCLAW_API_KEY`

If no explicit URL is set, the CLI falls back to `ws://127.0.0.1:<web_port>/`.

## Config APIs

- `GET /api/v1/config`
- `PUT /api/v1/config`
- `GET /api/v1/config/self_check`

`GET /api/v1/config` returns:
- redacted `config` payload
- `soul_files`: discovered `*.md` filenames from `./souls` and `<data_dir>/souls` (used by Web Settings per-bot `soul_path` picker)
- `requires_restart`

## Metrics APIs

- `GET /api/v1/metrics`
- `GET /api/v1/metrics/summary`
- `GET /api/v1/metrics/history?minutes=1440&limit=2000`

Metrics history is persisted in SQLite and trimmed by `channels.web.metrics_history_retention_days` (default 30).

## OTLP Export

Optional OTLP/HTTP protobuf export. The settings are a top-level
`observability` section (not under `channels`):

```yaml
observability:
  service_name: "microclaw"
  # otlp_headers:                # optional headers sent with every export
  #   authorization: "Bearer <token>"
  otlp_enabled: true             # metrics
  otlp_endpoint: "http://127.0.0.1:4318/v1/metrics"
  otlp_export_interval_seconds: 15   # 1-300
  otlp_tracing_enabled: true     # traces
  otlp_tracing_endpoint: "http://127.0.0.1:4318/v1/traces"
  otlp_logs_enabled: true        # logs
  otlp_logs_endpoint: "http://127.0.0.1:4318/v1/logs"
```

Metrics are exported by a periodic reader every
`otlp_export_interval_seconds`. Traces are batched; the queue can be tuned
with `otlp_tracing_max_queue_size`, `otlp_tracing_max_export_batch_size` and
`otlp_tracing_scheduled_delay_ms`. Langfuse and AgentOps adapters
(`langfuse_*`, `agentops_*` keys) are described in the example config.

## Config Self-check

`GET /api/v1/config/self_check` returns startup risk warnings and `risk_level` (`none` / `medium` / `high`) to quickly spot unsafe settings.

Current checks include:

- enabled channels without an operator list (`channel_operators_missing`), no operator password, a non-loopback `web_host`
- sandbox posture and runtime availability
- high-risk tool confirmation posture
- ACP subagent runtime issues such as bad `default_target`, missing worker commands, enabled `auto_approve`, and a target without `permission_mode`
- web fetch validation posture
- web request-rate settings that drift above typical safe defaults
- memory store reachability, reflector and scheduler health
