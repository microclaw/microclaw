---
id: http-hook-trigger
title: HTTP Hook Trigger
sidebar_position: 7
---

This page documents the webhook-style HTTP trigger surface for external automation.

Use this when you want CI jobs, webhook handlers, or cron scripts to trigger MicroClaw runs without opening Web UI.

## Endpoints

- `POST /api/v1/hooks/agent`
- `POST /api/v1/hooks/wake`

## Hook Authentication

`/api/v1/hooks/*` endpoints use a dedicated token from `channels.web.hooks_token`.

Accepted auth headers:

- `Authorization: Bearer <token>` (recommended)
- `x-openclaw-token: <token>`
- `x-microclaw-hook-token: <token>`

The unversioned paths `/hooks/agent` and `/hooks/wake` (and `/api/hooks/*`) from 0.31 answer `410 Gone` and name `/api/v1`.

## Configuration

```yaml
channels:
  web:
    hooks_token: "replace-with-secret"
    hooks_default_session_key: "hook:ingress"
    hooks_allow_request_session_key: false
    hooks_allowed_session_key_prefixes: ["hook:"]
```

### Session key policy

- By default, request `sessionKey` is blocked (`hooks_allow_request_session_key: false`).
- If enabled, `hooks_allowed_session_key_prefixes` can restrict allowed values.
- If request `sessionKey` is missing, MicroClaw uses `hooks_default_session_key` (default `hook:ingress`).

## `POST /api/v1/hooks/agent`

OpenClaw-style payload shape is supported:

```json
{
  "message": "Summarize inbox",
  "name": "Email",
  "sessionKey": "hook:email:msg-123"
}
```

Behavior:

- `message` is required.
- `senderName` is optional; `name` is used as the sender when it is absent.
- accepted requests start an async run and return `run_id`.

Use `GET /api/v1/runs/<id>/events` to consume events. That route is an operator route: it does not accept the hook token. A run started by a hook belongs to the hook actor, so reading it needs an API key (or session) with the `operator.admin` scope.

## `POST /api/v1/hooks/wake`

Payload:

```json
{
  "text": "New email received",
  "mode": "now"
}
```

- `text` is required. It is stored as `System event: <text>`.
- `sessionKey` and `senderName` are optional (sender default `webhook-system`).
- `mode` is optional:
  - `now` (default): starts async run immediately.
  - `next-heartbeat`: only stores the system-event message in the session; no run starts, and the next turn in that session sees it.
  - any other value: `400`.

## Examples

```bash
curl -sS http://127.0.0.1:10961/api/v1/hooks/agent \
  -H "Authorization: Bearer $MICROCLAW_HOOKS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"message":"Summarize inbox","name":"Email"}'
```

```bash
curl -sS http://127.0.0.1:10961/api/v1/hooks/wake \
  -H "Authorization: Bearer $MICROCLAW_HOOKS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"text":"New email received","mode":"next-heartbeat"}'
```

## Troubleshooting

- `401 unauthorized`: missing or invalid hook token.
- `503 hooks token is not configured`: set `channels.web.hooks_token`.
- `400 session key override is disabled`: request passed `sessionKey` while overrides are off.
- `400 session key is not allowed by configured prefixes`: request key failed prefix policy.
- `410 Gone`: the request went to an unversioned path (`/hooks/agent`, `/api/hooks/agent`, …); use `/api/v1/hooks/*`.
