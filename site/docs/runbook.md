---
id: runbook
title: Operations Runbook
sidebar_position: 23
---

Use this page for quick operator triage. The full repository reference lives in [`docs/operations/runbook.md`](https://github.com/microclaw/microclaw/blob/main/docs/operations/runbook.md).

## Auth checks

- `401 unauthorized`:
  - verify `Authorization: Bearer <api-key>` or the `mc_session` cookie
  - inspect scopes with `GET /api/v1/auth/api_keys`
- Safety review:
  - run `GET /api/v1/config/self_check`
  - fix `severity: high` warnings first
- `403` with `default_password_local_only`:
  - the default password `helloworld` works only from the machine itself; set one with `microclaw web password <new>` or `MICROCLAW_WEB_PASSWORD`
- `410 Gone`:
  - the client calls an unversioned `/api/...` path; every operator route is under `/api/v1`
- Login throttling (`429`):
  - wait a minute and retry

## Gateway bridge checks

- The Mission Control-compatible WebSocket bridge is served from `GET /` with WebSocket upgrade.
- Quick smoke:

```sh
MICROCLAW_GATEWAY_TOKEN=... microclaw gateway call health
MICROCLAW_GATEWAY_TOKEN=... microclaw gateway call status
MICROCLAW_GATEWAY_TOKEN=... microclaw gateway call sessions_send \
  --params '{"sessionKey":"main","message":"status summary"}'
```

- Supported operator methods (the dotted names `sessions.delete`, `sessions.setLabel`, … are the advertised ones; the underscore names below are aliases):
  - `health`, `status`, `chat.send`, `chat.history`, `chat.abort`
  - `session_delete`, `sessions_send`, `sessions_kill`, `sessions_spawn`
  - `session_setThinking`, `session_setVerbose`, `session_setReasoning`, `session_setLabel`
- Expected live events:
  - `connect.challenge`
  - `chat`
  - `tick`

## Session controls

- Session tree: `GET /api/v1/sessions/tree`
- Fork session: `POST /api/v1/sessions/fork`
- Delete session: Web API `POST /api/v1/sessions/delete` or bridge `session_delete`
- Kill active run: bridge `sessions_kill` or `chat.abort`, HTTP `POST /api/v1/runs/:run_id/cancel`, or `/stop` in the chat
- Persist per-session label/settings:
  - `session_setLabel`
  - `session_setThinking`
  - `session_setVerbose`
  - `session_setReasoning`

## Metrics and SLOs

- Snapshot: `GET /api/v1/metrics`
- History: `GET /api/v1/metrics/history?minutes=60`
- Summary/SLOs: `GET /api/v1/metrics/summary`
- OTLP gaps:
  - check that the top-level `observability` section has `otlp_enabled: true` and an `otlp_endpoint`, and that the endpoint is reachable
- Watchdog alerts (stalled runs, token burn, restart storms, memory store): `GET /api/v1/alerts`, `/alerts` in the chat

## Upgrade and config checks

- `microclaw config check` validates the config file (unknown and removed keys are load errors)
- `microclaw upgrade --dry-run` reports what upgrading changes; `--migrate` backs up and applies; `--rollback` restores the newest backup (see [Upgrading to 1.0](./upgrade-1.0))
- `microclaw doctor` runs the preflight checks (`doctor sandbox` names the active sandbox mechanism)

## Stability checks

- Local smoke: `scripts/ci/stability_smoke.sh`
- CI job: `Stability Smoke`
- When SLO burn alerts fire:
  - freeze non-critical feature merges
  - assign an incident owner
  - prepare rollback or hotfix if user impact continues
