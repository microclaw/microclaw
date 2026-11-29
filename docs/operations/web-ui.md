# Local Web UI and Gateway

MicroClaw serves a local management UI and API when `web_enabled: true`. The default address is:

```text
http://127.0.0.1:10961
```

The UI is a compact operator console. It reads sessions from the same SQLite store used by chat channels. Sessions originating on non-Web channels remain read-only in the Web UI by default.

## First sign-in

If no operator password exists, MicroClaw starts on the temporary default password `helloworld`. The sign-in screen says so, and after signing in with it the console offers to replace it (you can skip; the offer returns on each load until the password is changed, and System → Password changes it at any time). The password can also be managed from the CLI:

```sh
microclaw web
microclaw web password <value>
microclaw web password-generate
microclaw web password-clear
```

Changing or clearing the password revokes existing Web login sessions.

## The four pages

The console is designed for a phone first (375px wide, single column, bottom navigation bar, 44px touch targets, safe-area insets) and is the same layout widened on desktop: from 1024px the navigation becomes a narrow left rail and the chat keeps a session list beside the thread.

| Page | What it does |
|---|---|
| **Chat** | Session list (new session, refresh, clear context, delete), streamed replies, tool-call cards with their arguments and result, file diffs, the approval card for high-risk tools (approve once / always allow / deny), and a stop button that cancels the running turn on the Server. A message sent while a turn is running is posted at once and answered after it. |
| **Tasks** | The approvals inbox, and every scheduled task across chats. **New task** creates a prompt task or a direct-exec command (no model call) on a cron or one-time schedule; a task can be edited, paused, resumed, cancelled and deleted. Each run shows its state (`running` / `succeeded` / `failed`), delivery state, token counts and error. |
| **Channels & Model** | The global provider, model and API key, provider profiles and embedding settings; enable and configure Telegram, Discord, Slack, Feishu / Lark, Weixin, Web, the generic webhook channel (named accounts: inbound token, outbound URL or command) and IRC (experimental, with its `experimental: true` opt-in switch). Save writes `microclaw.config.yaml`; restart to apply. Only the sections you edited are sent. |
| **System** | Version, config self-check with warnings and security posture, appearance, operator password and sign-out, paired devices, API keys, a small usage card for the current session, and a read-only listing of the remaining settings (runtime limits, memory, sandbox, tool and egress policy, A2A, …) that points at the config file. Skills can be switched on and off here. |

Anything not listed is edited in the config file. The Governance and Learning panels of earlier versions are gone from the UI; their data is still served by `GET /api/v1/governance` and the `/api/v1/learning/*` routes.

## Approvals

The console starts its chat runs with `"interactive_approvals": true`, so a run that reaches a high-risk tool call waits on the Server instead of ending with a numbered text prompt. The Tasks page polls `GET /api/v1/approvals` every few seconds and lists every waiting approval from any session the operator may see, including one raised in another browser or by a run this tab is no longer reading; a dot on the Tasks entry of the navigation shows that something is waiting. The card in the chat thread and the card in the inbox answer the same way, with `POST /api/v1/approvals/:id` (`approve`, `always`, `deny`). When it is answered anywhere, the run continues and the card disappears everywhere.

A run started without the flag (another API client) still ends with the text prompt. The console then shows the card instead of the numbered list and answers by sending the option number as the next message. Approvals raised in chat channels such as Telegram are answered there.

## Editing channels

- The channel list is `CHANNELS` in `web/src/config/schema.ts`, the only list in the console; a browser test compares it with the generated [capability matrix](../generated/channel-capabilities.md).
- Channel settings are read and written in their nested form only: `channels.<name>.*` and `provider_presets`.
- Emptying a field that had a value sends an explicit `null`, which removes the key from the file. A blank secret keeps the stored value; *Remove the stored …* under a secret removes it. Removing an account removes its key.
- Numeric platform ids (Discord channel ids, Telegram user and group ids) stay strings from the form to the request: a snowflake does not fit a JavaScript number.
- Webhook accounts live under `channels.webhook.accounts.<name>`; the name is part of the inbound URL (`POST /api/v1/channels/webhook/<name>/messages`). The form refuses an account without a token, or with both or neither of `outbound_url` and `outbound_command`, as the Server would at start.
- IRC cannot be saved without its experimental opt-in.

## Dark and light

There are exactly two modes. The default follows the system (`prefers-color-scheme`); the toggle in every page header switches between them and the choice is remembered in the browser (System → Appearance → *System* clears it). There is no theme-colour picker.

The stylesheet declares `color-scheme: light dark` and builds on CSS system colours (`Canvas`, `CanvasText`, `Field`, `ButtonFace`, `GrayText`); surfaces, borders and hover states are derived from them with `color-mix()`, so dark mode sits on the system window background rather than a custom colour. Browsers resolve the system colours slightly differently; Safari on macOS in dark mode is the reference.

## Developing the UI

The source is in `web/` (React + Vite, no component library). `npm --prefix web run build` type-checks and writes `web/dist`, which the Rust build embeds. `npm --prefix web run dev` serves the UI with hot reload and proxies the API to a running Server (`MICROCLAW_DEV_SERVER`, default `http://127.0.0.1:10961`).

Every backend path the UI calls is defined in `web/src/api/paths.ts` behind one `API_PREFIX` constant.

## Bind address and exposure

The default loopback bind is intended for local access. Before binding to a non-loopback interface:

1. Set a strong operator password and scoped API keys.
2. Put TLS and appropriate network access control in front of the service.
3. Review the [secure runtime](../security/secure-runtime.md) and [Web security audit](../security/audit-2026-07-web-ui-clawhub.md).
4. Keep hook tokens separate from operator API keys.

Relevant top-level settings include `web_enabled`, `web_host`, and `web_port`. Use the [generated config defaults](../generated/config-defaults.md) and [`microclaw.config.example.yaml`](../../microclaw.config.example.yaml) for current values.

## HTTP, SSE, and hooks

The Web surface supports synchronous chat, asynchronous runs with SSE replay, and OpenClaw-compatible hooks. The canonical operations guide for payloads, authentication, session routing, and curl examples is [HTTP request triggers](http-hook-trigger.md).

Common entry points include:

- `POST /api/v1/chat` for a synchronous run
- `POST /api/v1/chat/stream` for an asynchronous run
- `GET /api/v1/runs/<id>/events` for SSE replay
- `POST /api/v1/hooks/agent` for an authenticated agent hook
- `POST /api/v1/hooks/wake` for a system-event wake trigger

Web API calls that mutate state require an API key with the appropriate scope. `/api/v1/hooks/*` uses the dedicated `channels.web.hooks_token` setting and rejects requests when no hook token is configured.

## WebSocket gateway

The OpenClaw Mission Control-compatible bridge upgrades WebSocket connections at `GET /`.

The basic handshake is:

1. Connect to `ws://127.0.0.1:10961/`.
2. Wait for `connect.challenge`.
3. Send a `connect` request with the operator API key in `params.auth.token`.
4. Use bridge methods such as `chat.send`, `chat.history`, `sessions.list`, `sessions.send`, `sessions.spawn`, `sessions.kill`, `models.list`, and `config.get`.
5. Consume `chat` events until a terminal `final` or `error` event arrives.

For a quick local check:

```sh
MICROCLAW_GATEWAY_TOKEN=mc_... microclaw gateway call health
MICROCLAW_GATEWAY_TOKEN=mc_... microclaw gateway call status
```

Connection settings can be supplied with `MICROCLAW_GATEWAY_URL`, `MICROCLAW_GATEWAY_HOST`, `MICROCLAW_GATEWAY_PORT`, and `MICROCLAW_GATEWAY_TOKEN`. OpenClaw-compatible aliases are also supported.

## Concurrency behavior

Web streamed runs, scheduled jobs, reflector passes, and session-native subagents use separate async lanes. Each chat still serializes turns, while safe read-only tool calls can run in parallel waves inside a turn. Mid-turn user messages can be injected into the active loop when enabled.

See [Concurrency and responsiveness](concurrency-and-responsiveness.md) for limits and tuning.

## Browser tests

`web/e2e/` holds a Playwright suite that runs against the real embedded
bundle rather than a Vite dev server. Each test boots `microclaw start` from
the built binary with a generated web-only config (scratch `data_dir`, free
port, default password). Every spec runs in two Chromium projects: a phone
viewport (375x812, touch) and desktop (1280x800). The layout, navigation and
dark/light specs (`console.spec.ts`) also run in WebKit at both sizes
(`webkit-phone`, `webkit-desktop`): Safari on macOS is the visual reference.

Specs that need real turns set `test.use({ scriptedModel: true })`: the
Server is then pointed at a scripted OpenAI-compatible model
(`fixtures/mock-model.ts`) that asks for a `bash` call on `run: <command>`
and echoes anything else, so approvals and queued messages are exercised end
to end with no provider key.

It covers signing in with the default password and skipping or completing the
change prompt; typing, sending and reloading with history (the regression that
shipped unnoticed in v0.8.0 through v0.10.0, issue #517: `Maximum update depth
exceeded` on the first keystroke); all four pages with no horizontal overflow
and no clipped control; the bottom bar / left rail; dark, light and the
remembered toggle on the system background. Against the real Server, with no
stubbed route: an approval raised in one browser, listed and approved on the
Tasks page of a second one; denying in the thread; an approval that survives a
reload; a message queued behind a running turn; creating a prompt task and a
command task from the form, editing and deleting; pause / resume / cancel of a
task created over HTTP; an exec task that really runs (state, delivery, 0
tokens); saving channel fields to the config file, including 19-digit Discord
ids, a key removed by emptying its field, and a webhook account added, edited
and removed. It fails on any uncaught browser error.

Still replayed through stubbed routes, because the scripted model cannot
produce them on demand: a file diff, a provider error, a stream that never
ends (the stop button), the text-path approval prompt, and the run list of a
task with a failed run and a failed delivery.

```sh
cargo build                                   # the test drives target/debug/microclaw
npm --prefix web/e2e ci                       # first time only
npm --prefix web/e2e run install-browser      # first time only: downloads Chromium and WebKit
npm --prefix web run e2e                      # same as: npm --prefix web/e2e test
```

Point `MICROCLAW_BIN` at another binary to test a release build. In CI the
`Web UI Browser Smoke` job downloads the binary built by the ubuntu Rust job
and runs `scripts/ci/web_e2e.sh --no-build`; a failed run uploads the
Playwright report and traces as the `web-e2e-report` artifact.

Two manual scripts in `web/e2e/scripts/` need a running Server with a working
model key. Both read the operator password from `MICROCLAW_WEB_PASSWORD`
(default: the loopback default password) and write to
`web/e2e/screenshots-1.0/` (git-ignored) unless given another directory:

```sh
node web/e2e/scripts/screenshots.mjs <baseURL> [outDir] [--no-approval]
node web/e2e/scripts/live-check.mjs <baseURL> [outDir] [--viewport=375|1280]
```

`screenshots.mjs` captures the four pages at 375px and 1280px in both modes,
plus Tasks with a pending approval and the new-task form
(`tasks-approval-newtask-*`) and Channels & Model with the webhook form
(`channels-webhook-*`). `live-check.mjs` sends two messages back to back and
waits for both answers, has a shell command approved from a second browser
context on the Tasks page, creates an exec task from the form and waits for
its run, and saves a webhook account (name, generated token and inbound path
are written to `live-check-webhook.json` in the output directory).

## Troubleshooting

- Run `microclaw doctor` before changing configuration.
- Check `microclaw gateway status --json` for service state.
- Use `microclaw gateway logs 200` for recent service logs.
- If hooks return `503`, configure `channels.web.hooks_token` and restart.
- If a container cannot reach a host-side dependency, remember that `127.0.0.1` refers to the container itself.

The broader recovery and backup workflow is in the [operations runbook](runbook.md).
