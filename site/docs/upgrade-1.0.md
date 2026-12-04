---
id: upgrade-1.0
title: Upgrading from 0.31 to 1.0
sidebar_position: 3
---

MicroClaw 1.0 is a breaking release with no deprecation release before it:
everything below changes at once. The upgrade tooling carries the migration,
so start with the preview.

:::note
1.0 upgrades from **0.31.0**. An older installation must be upgraded to
0.31.0 first (see [below-baseline](#below-baseline)).
:::

## Step by step

1. **Install 1.0** (`microclaw upgrade`, the install script, Homebrew, Docker
   image — the same way you installed 0.31). Do not start it yet.
2. **Preview**, next to your config file (or with `--config <path>`):

   ```sh
   microclaw upgrade --dry-run
   ```

   Nothing is changed. The exit code is `0` (nothing to do), `1` (action
   needed) or `2` (this data directory cannot be upgraded). Add `--json` for a
   machine-readable report. Each finding is printed with an id in brackets —
   `[config-keys]`, `[default-password]`, … — and a link to the heading of the
   same name on this page.
3. **Apply the automatic part**:

   ```sh
   microclaw upgrade --migrate
   ```

   This takes a [backup](#backups), rewrites the config where the fix is
   mechanical, runs the database migrations, and prints what is still open.
4. **Fix what is left by hand** (removed channels, unknown keys, the operator
   password, API clients), then run `microclaw upgrade --dry-run` again until
   it says `nothing to do`.
5. **Start**: `microclaw start` (or restart the service).
6. If something is wrong: [`microclaw upgrade --rollback`](#rollback).

You may skip step 3 and just start 1.0: a config without removed keys loads
as it is, and the first start takes the same automatic backup before it
migrates the database. A config with removed or unknown keys is refused at
start with the list of keys and their fixes.

## What each finding means

### Database migration {#database-migration}

`[database-migration] Database schema v44 -> v50`

0.31.0 wrote schema v44. 1.0 added v45 (scheduled-task kinds, a state for
every run, delivery status, token counts, failure-notice counters); later
releases added v46 (usage and audit, 1.1), v47 (memory owners, 1.1), v48
(dreams, agenda, proactive logs, 1.2), v49 (alerts, memory store, linked
identities, pending approvals, 1.4) and v50 (agent workspaces, 1.6). The
current release writes v50; the finding names the version your database is
at. The migration runs in `upgrade --migrate` or at the first start, always
after an automatic backup. Nothing to do by hand.

### Data directory older than 0.31 {#below-baseline}

`[below-baseline]` — exit code `2`.

1.0 only contains the migrations from the 0.31.0 schema onward. A data
directory with an older schema is refused without being touched. Install
0.31.0, start it once so it migrates the data, then upgrade again:

```sh
curl -fsSL https://microclaw.org/install.sh | MICROCLAW_VERSION=0.31.0 bash
# Windows (PowerShell):
$env:MICROCLAW_VERSION='0.31.0'; iwr https://microclaw.org/install.ps1 -UseBasicParsing | iex
```

### Data directory written by a newer version {#newer-data}

`[newer-data]` — exit code `2`.

The database has a schema this binary does not know (you downgraded the
binary). Install the newer version again, or restore a backup with
`microclaw upgrade --rollback`.

### Removed and renamed config keys {#config-keys}

`[config-keys] N config key(s) removed or renamed in this version`

These 0.31.0 keys are not accepted by 1.0. Loading a config that contains one
fails with a message naming the key and its replacement.

| 0.31 key | 1.0 | What `--migrate` does |
|---|---|---|
| `timezone` | `override_timezone` | Comments the line out. 0.31 read `timezone` but ignored it and used the system timezone, so nothing changes. Set `override_timezone: "<IANA name>"` if you want to pin one. |
| `web_auth_token` | removed | Comments the line out. It was ignored since operator passwords exist. Use `microclaw web password <new>` and API keys (Web console → System). |
| `channels.web.auth_token` | removed | Comments the line out (same as above). |
| `interjection` (removed in 1.3) | `proactive.group_interjection` | Nothing: loading fails until you delete the section. Set `proactive.enabled: true` and `proactive.group_interjection: true` for the same behaviour behind a motive check and a cost cap. |
| `idle_checkin` (removed in 1.3) | `proactive.idle_checkin_hours` | Nothing: loading fails until you delete the section. Set `proactive.enabled: true` and `proactive.idle_checkin_hours: <hours>`. |
| `subagents.run_timeout_secs` (removed in 1.4) | `subagents.stall_timeout_secs` | Comments the line out (until then loading fails). A sub-agent now runs until it is done; it is stopped only when it makes no progress for `stall_timeout_secs` (default 600; an alert first, cancelled after twice that). |
| `subagents.max_tokens_per_run` (removed in 1.4) | `token_budget` on `sessions_spawn`, `budgets.*` | Comments the line out. Sub-agents have no token cap; watchdog alerts (`alerts.*`) report fast spending, and `budgets.*` stays an optional hard limit. |
| `subagents.max_children_per_run` (removed in 1.4) | `subagents.max_concurrent` | Comments the line out. Concurrency is bounded by `max_concurrent` / `max_active_per_chat`. |
| `subagents.orchestrate_max_workers` (removed in 1.4) | `subagents.max_active_per_chat` | Comments the line out. `subagents_orchestrate` runs up to `max_active_per_chat` workers. |
| `channels.<name>.model: <provider preset alias>` (also under `accounts.<id>`) | `channels.<name>.provider_preset: <alias>` | Rewrites the key. 0.31 guessed this at load time; 1.0 reads `model` as a model name only. |

In-code migrations older than 0.31 that are gone with them:

- the move of `groups/`, `logs/`, `uploads/` and `hooks_state.json` from the
  data directory root into `runtime/`, and of `<data_dir>/skills` into the
  skills directory (both date from February 2026; a 0.31 data directory
  already has the new layout).

The 0.31 flat channel keys moved into their sections. A file **without**
`version` (a 0.31 file) still loads them, so an unmigrated install keeps
running; a `version: 1` file that has one is refused with the replacement
named. `--migrate` moves them, and `microclaw setup`, the Web console and
`PUT /api/v1/config` read and write only the nested form (the API answers
`400` for a flat field and names the nested one):

| 0.31 key | 1.0 | What `--migrate` does |
|---|---|---|
| `telegram_bot_token` | `channels.telegram.bot_token` | Moves the value. |
| `allowed_groups` | `channels.telegram.allowed_groups` | Moves the value. |
| `discord_bot_token` | `channels.discord.bot_token` | Moves the value. |
| `discord_allowed_channels` | `channels.discord.allowed_channels` | Moves the value. |
| `discord_no_mention` | `channels.discord.no_mention` | Moves the value. |
| `bot_username` | `channels.<name>.bot_username` | Copies it to every channel (and channel account) that has no name of its own — it was the default for all of them — then removes it. |
| `llm_providers` | `provider_presets` | Renames the section; an alias already in `provider_presets` wins key by key. |
| `channels.<name>.llm_provider` (also under `accounts.<id>`) | `channels.<name>.provider_preset` | Renames the key. |

0.31 used the flat Telegram and Discord keys only while `channels:` was
empty. So with an empty `channels:` the new sections are written
`enabled: true` (nothing changes); with a non-empty one a flat token was not
in effect and its section is written `enabled: false` — set it to `true` to
use it. A flat key without its token (for example `allowed_groups` with no
`telegram_bot_token`) did nothing and is deleted. Before and after:

```yaml
# 0.31
telegram_bot_token: "123:abc"
bot_username: "my_bot"
allowed_groups: [-1001234567890]
llm_providers:
  fast: { provider: openai, default_model: gpt-4o-mini }

# 1.0 (after `microclaw upgrade --migrate`)
version: 1
provider_presets:
  fast: { provider: openai, default_model: gpt-4o-mini }
channels:
  telegram:
    enabled: true
    bot_token: "123:abc"
    allowed_groups: [-1001234567890]
    bot_username: "my_bot"
  web:
    bot_username: "my_bot"
```

### Unknown config keys {#unknown-config-keys}

`[unknown-config-keys] N unknown config key(s)`

Before 1.0 an unknown key (usually a typo) was silently ignored, so the
setting you thought you had was not in effect. In 1.0 an unknown key —
top-level or nested — is a load error that names the key, where it is, and
the closest valid key:

```text
unknown key `no_netwrk` in `sandbox`: not a config key — did you mean `no_network`?
```

Correct the name or delete the line. `--migrate` does not touch these: only
you know what was meant. Keys inside `channels.<name>` are validated by the
channel itself.

### Config version {#config-version}

`[config-version] Config has no version (0.31-style file)`

1.0 configs carry `version: 1` at the top. A file without it still loads
(with the same key checks). `--migrate` adds the line; `microclaw setup` and
the example file write it. A `version` this binary does not know is refused.

### Removed channels {#removed-channels}

`[removed-channels] N configured channel(s) no longer exist: …`

The DingTalk, QQ, WhatsApp, Signal, Nostr and Email bridge adapters and the
iMessage adapter are removed (Matrix already went in 0.28). A config that
still has one of these sections fails at load. Remove the section from
`channels:`, or move it to the generic
[`webhook` channel](./channel-setup-webhook): the six bridge adapters never
talked to the platform themselves, so the bridge you already run keeps
working with two changed calls.

The dry run prints, for each removed section, the
`channels.webhook.accounts.<name>` block built from your own settings
(tokens are referred to by their old key, not printed). `--migrate` does not
do this step: the inbound path and header change, so your bridge has to
change with it.

Before and after, for a QQ bridge:

```yaml
# 0.31
channels:
  qq:
    enabled: true
    webhook_token: "s3cret"
    send_command: "qq-send --to \"$MICROCLAW_QQ_TARGET\" \"$MICROCLAW_QQ_TEXT\""
    allowed_user_ids: "10001,10002"

# 1.0
channels:
  webhook:
    accounts:
      qq:
        token: "s3cret"
        outbound_command: "qq-send --to \"$MICROCLAW_WEBHOOK_CHAT_ID\" \"$MICROCLAW_WEBHOOK_TEXT\""
        allowed_senders: ["10001", "10002"]
```

| Removed channel | 0.31 keys | In `channels.webhook.accounts.<name>` |
|---|---|---|
| `dingtalk` | `webhook_token`, `robot_webhook_url` | `token`; `outbound_url` of a bridge that posts to the robot webhook |
| `qq`, `signal` | `webhook_token`, `send_command`, `allowed_user_ids` / `allowed_numbers` | `token`, `outbound_command`, `allowed_senders` |
| `nostr` | `webhook_token`, `publish_command`, `allowed_pubkeys` | `token`, `outbound_command`, `allowed_senders` |
| `email` | `webhook_token`, `sendmail_path`, `from_address`, `allowed_senders` | `token`; `outbound_command` (a script that calls `sendmail`); `allowed_senders` |
| `whatsapp` | `webhook_verify_token`, `access_token`, `phone_number_id` | `token`; `outbound_url` of a bridge that calls the WhatsApp Cloud API |
| `imessage` | `service` | no replacement in the Server |
| `weixin` (removed in 1.1.1) | `webhook_token`, `allowed_user_ids`, `accounts.<id>`, `base_url`, `cdn_base_url` | `token`, `allowed_senders`; `outbound_url` of a bridge that logs in to the Weixin iLink bot API, polls for messages and sends replies. Each account becomes `weixin-<id>` |
| `irc` (removed in 1.1.1) | `server`, `port`, `nick`, `channels`, `password`, `tls`, `mention_required`, `experimental` | `token`; `outbound_url` of an IRC bot that joins your channels and relays lines both ways. Mention filtering moves into the bridge |
| `feishu` (removed in 1.8.0) | `app_id`, `app_secret`, `domain`, `connection_mode`, `allowed_chats`, `webhook_path`, `verification_token`, `encrypt_key`, `topic_mode`, `ack_reaction`, `accounts.<id>` | `token`; `outbound_url` of a bridge that receives Feishu events and sends replies with the Feishu Open API. Chat filtering moves into the bridge |

**Weixin and IRC (1.1.1).** Both channels were removed in 1.1.1: Weixin's
iLink bot API is closed and could not be tested automatically, and IRC had
no users. Unlike the 1.0 bridge channels they talked to the platform
themselves, so the replacement needs a small bridge you run. A config with
`channels.weixin` or `channels.irc` (including IRC's `experimental: true`)
fails to load; the dry run prints the webhook account to start from. For
IRC it also prints the server, port, TLS setting, nick and channels your
bridge has to connect to:

```yaml
# 1.1.0
channels:
  irc:
    enabled: true
    experimental: true
    server: "irc.example.com"
    nick: "microclaw"
    channels: "#general"

# 1.1.1
channels:
  webhook:
    accounts:
      irc:
        token: "<choose a long random secret>"
        outbound_url: "<URL of your bridge>"
# your bridge connects to irc.example.com:6667 (tls: false) as microclaw and joins #general
```

**Feishu / Lark (1.8.0).** The channel was removed in 1.8.0. Nobody on the project could test it against a live tenant any more, and an adapter that is not tested breaks without anyone noticing. A config with `channels.feishu` fails to load; the dry run prints the webhook account to start from. Through the webhook channel a reply is one text message: approval prompts are text (reply `1` / `2` / `3`), and there are no progress edits, pinned messages, reactions or files.

What changes for the bridge:

- **Inbound**: `POST /api/v1/channels/webhook/<name>/messages` with
  `Authorization: Bearer <token>` (or `X-Webhook-Token`) and the documented
  JSON body, instead of `/qq/events`, `/signal/messages`, … with
  `x-<channel>-webhook-token`. The token is now required.
- **Outbound commands** get the reply in `MICROCLAW_WEBHOOK_TEXT` and the
  chat in `MICROCLAW_WEBHOOK_CHAT_ID` (and on stdin) instead of
  `MICROCLAW_<CHANNEL>_TEXT` / `_TARGET`.
- **History**: the channel is now named `webhook.<name>`, so the new account
  starts new chats; the old chats stay in the database, readable in the Web
  console.

The full protocol is in
[Generic Webhook Channel](./channel-setup-webhook#migrating-from-the-removed-channels).

### No config file {#no-config}

`[no-config]` — informational.

The check looked at `MICROCLAW_CONFIG` and `./microclaw.config.yaml` (or
`.yml`). Run it from the directory that holds your config, or pass
`--config <path>`.

### Default password {#default-password}

`[default-password] The Web console still uses the default password …`

The default password `helloworld` stays, so a new install can sign in at
once at `http://127.0.0.1:10961`. From 1.0 it is accepted **only from the
machine itself**:

- the TCP peer must be a loopback address, **and**
- the request must carry no proxy forwarding header (`X-Forwarded-For`,
  `Forwarded`, `X-Real-IP`, `X-Forwarded-Host`, `Via`, `CF-Connecting-IP` and
  the like; a reverse proxy on the same host looks like loopback
  otherwise), **and**
- a `Host` or `Origin` header, when present, must name a loopback host
  (`localhost`, `127.0.0.1`, `[::1]`), so a page on another site cannot use
  it through the browser.

Any other login while the default password is in effect is refused with
`403` and `"error": "default_password_local_only"`. A password you set
yourself works from anywhere, exactly as before.

The finding is an action when `web_host` is not a loopback address (Docker,
NAS, VPS), informational otherwise. Set a password in one of three ways:

| Way | When |
|---|---|
| `microclaw web password <new>` (or `microclaw web password-generate`) | On the server. Min 8 characters; revokes Web sessions. |
| `microclaw setup` → Storage section, "Web console password" (or `microclaw setup --yes --web-password-env <VAR>`) | While (re)configuring. |
| `MICROCLAW_WEB_PASSWORD=<new>` in the environment | Containers. Read at startup and stored only while no password of your own is stored (none, or still the default); it never overrides a password set later. |

At startup one log line says which case applies; with a non-loopback
`web_host` and no password it is a warning.

Sessions created with the default password before the upgrade stay valid
until they expire or you set a password (which revokes them).

### API clients {#api-clients}

`[api-clients] HTTP API clients must switch to /api/v1` — informational,
shown while the installation is coming from 0.31.

All operator routes moved under `/api/v1`. The duplicate aliases are gone:
`/api/send` and `/api/chat` are `POST /api/v1/chat`; `/api/send_stream` and
`/api/chat_stream` are `POST /api/v1/chat/stream`; `/hooks/agent`,
`/hooks/wake` and their `/api/hooks/*` twins are `POST /api/v1/hooks/agent`
and `POST /api/v1/hooks/wake`. A request to an old path gets `410 Gone` with
a JSON body that names `/api/v1`.

The complete old → new table (method, old path, new path, notes), including
the SSE, WebSocket and auth endpoints, is the
[API v1 route map](https://github.com/microclaw/microclaw/blob/main/docs/operations/api-v1-route-map.md).
Three shapes changed, not only the prefix:

- `GET /api/stream?run_id=<id>` → `GET /api/v1/runs/<id>/events`
- `GET /api/run_status?run_id=<id>` → `GET /api/v1/runs/<id>`
- `/api/history`, `/api/reset`, `/api/delete_session` →
  `/api/v1/sessions/history`, `/api/v1/sessions/reset`,
  `/api/v1/sessions/delete`

Unversioned on purpose: `/health`, `/.well-known/agent.json`, static assets,
channel webhooks, and the WebSocket gateway on `/` (it negotiates its own
protocol version). A2A peers call `/api/v1/a2a/message`, so both ends of an
A2A link must run 1.0.

New in `/api/v1` (see the route map for bodies):

- `POST /api/v1/tasks`, `PATCH /api/v1/tasks/:id`, `DELETE /api/v1/tasks/:id`
- `GET /api/v1/approvals`, `POST /api/v1/approvals/:id` for runs started with
  `"interactive_approvals": true`
- `PUT /api/v1/config`: an absent field is unchanged, `null` removes a key,
  the mask `"***"` keeps the stored secret, ID lists accept strings and are
  returned as strings

### Scheduled tasks {#scheduled-tasks}

`[scheduled-tasks]` — informational.

Every scheduled run now ends in exactly one recorded state, and a failure is
never silent.

| | 0.31 | 1.0 |
|---|---|---|
| Run state | `success: true/false` | `status`: `running` → `succeeded` or `failed`; `success` is kept |
| Delivery | folded into the summary text | `delivery_status`: `none`, `pending` (queued for retry), `delivered`, `delivery_failed` |
| A run errors | an error message in the chat on every failure | one short notice at the first failure, then at most one per hour with the number of failures, then a "recovered" notice |
| The reply cannot be delivered | retried by the outbox; after the last attempt only a log line | the run becomes `delivery_failed` and a notice goes to the task's chat and, if that chat is unreachable, to the fallback chat |
| Restart in the middle of a run | no run recorded | the run is closed as `failed` ("interrupted"), reported, and the task runs again |
| Overdue after downtime | runs once at startup | unchanged: one catch-up run, next run computed from now |

The fallback chat is `task_failure_fallback_chat_id`, or the first entry of
`control_chat_ids`. Runs are listed at `GET /api/v1/tasks/:id/runs` with
`status`, `delivery_status`, `error`, `kind`, `input_tokens`, `output_tokens`
and `llm_requests`. Runs recorded by 0.31 get `succeeded`/`failed` from their
old success flag.

New: **direct-exec tasks** (`kind: "exec"`) run a shell command on schedule
through the same sandboxed shell path as the `bash` tool and post its output,
without calling the model (0 tokens). Creating one is approved like a shell
command: in chat through the usual approval prompt, over HTTP with the
`operator.approvals` scope.

## Backups {#backups}

Before any schema migration or config rewrite — in `upgrade --migrate` and at
a normal start — MicroClaw writes
`<data_dir>/backups/<timestamp>-<from>-to-<to>/` with:

- `microclaw.db`: a consistent copy made with SQLite's `VACUUM INTO` (safe
  while the database is in use; no `-wal`/`-shm` files),
- `config.yaml`: your config file as it was,
- `manifest.json`: versions, schema versions and checksums.

The newest three are kept; change that with `upgrade_backup_keep`. List them
with `microclaw upgrade --list-backups`. If the backup cannot be written, the
migration does not run.

## Rollback {#rollback}

```sh
microclaw upgrade --rollback            # newest backup
microclaw upgrade --rollback <backup>   # a named one
```

Stop MicroClaw first. The command verifies the backup's checksums, checks
that the running binary can open the backup's schema, then restores the
database and the config to where they were. It prints the install command for
the version the backup came from, for example:

```sh
curl -fsSL https://microclaw.org/install.sh | MICROCLAW_VERSION=0.31.0 bash
```

Install that version before starting again: a 1.0 binary would migrate the
restored 0.31 data once more. If the running binary cannot open the backup's
schema, nothing is restored and the same install command is shown.

Data written after the backup (messages, runs) is not in it.

## Other changes

### `microclaw doctor`

`microclaw doctor` (and `doctor sandbox`, both with `--json`) has a "Shell
sandbox" line that names the active mechanism: Seatbelt, bubblewrap,
Landlock, Docker, Podman, or none. On Windows it states that there is no
OS-level sandbox and names the alternatives: the Docker backend and approval
mode.

### Channels

Supported: Telegram, Discord, Slack, Web and the generic
[`webhook` channel](./channel-setup-webhook). The removed ones, including
Weixin and IRC (removed in 1.1.1) and Feishu / Lark (removed in 1.8.0), are
covered [above](#removed-channels).

- **One inbound pipeline.** Every channel now goes through the same steps
  (duplicate drop, slash commands, storage, group mention gating, turn
  queue, typing, run, heartbeat, approvals, delivery with the outbox). What
  you may notice:
  - slash commands are not answered in a Telegram group that is not in
    `allowed_groups`, and command replies go to the topic they were sent in.
- **Declared capabilities.** Progress heartbeats, approval buttons and diff
  messages appear only where the channel can do them (webhook: no
  heartbeat, text approvals). The
  [capability matrix](./generated-channel-capabilities) lists them.
- **A cargo feature per channel** (`channel-telegram`, `channel-discord`,
  `channel-slack`, `channel-webhook`; all on by default). Only matters if you build from source
  with `--no-default-features`: a config that enables a channel the build
  lacks fails at start.

### Library: one crate, `microclaw` {#library}

Only for Rust programs that embed MicroClaw. `microclaw-core`,
`microclaw-engine` and `microclaw-sdk` are merged into one crate,
`microclaw`; the three old crates get a final, empty deprecation release
that points to `microclaw`. In short:

- **Dependency**: `microclaw = "1"` (the default `standard` feature is the
  Agent Engine). `default-features = false` with `runtime` gives `Runtime`
  and `RunExecutor` without the engine, `minimal` the protocol types only;
  `otel`, `acp`, `document-tools` and `remote-worker` are opt-in (`full`
  has all four).
- **Imports**: `microclaw_sdk::X` → `microclaw::X`; `microclaw_core::…` →
  `microclaw::protocol::…`. `microclaw-engine` has no replacement: the
  engine is internal.
- **Building**: `MicroClaw::configure(FullRuntimeConfig::…)` →
  `MicroClaw::builder().provider(…).model(…).api_key(…)` plus `.data_dir(…)`
  or `.temporary_storage()`; `MicroClaw::builder(path)` →
  `builder_from_config_file(path)`.
- **Errors**: `SdkError` → `Error`, a `#[non_exhaustive]` enum with
  `kind()`, `is_retryable()` and `source()`; a cancelled run ends with
  `RunStatus::Cancelled`.
- **Behaviour**: a requested shell sandbox that the machine lacks makes
  `build()` fail (`Error::SandboxUnavailable`) unless you call
  `.allow_unsandboxed_fallback(true)`; a runtime configured in code asks
  before high-risk tools (`.approvals(ApprovalMode::Never)` for the old
  behaviour); no caller channel name (such as `code`) is special any more.
- **New**: custom tools (`Tool::builder(…)` + `.tool(…)`), per-agent tool
  lists, `microclaw::testing::ScriptedModel`.
- Protocol structs and enums that will grow are `#[non_exhaustive]`: use
  their constructors and add a wildcard `match` arm.

The complete old → new table is
[Migrating from `microclaw-sdk` 0.31](./embedding-rust.md#migrating-from-microclaw-sdk-031).

### Web console {#web-console}

The console is rebuilt as four pages, designed for a phone first (bottom
navigation at 375px, a left rail and a session list beside the chat from
1024px):

| Page | What is there |
|---|---|
| **Chat** | sessions, streamed replies, tool cards, file diffs, the approval card in the thread, a stop button that cancels the run on the Server; a message sent during a run is answered after it |
| **Tasks** | the approvals inbox (every waiting approval, from any browser), and all scheduled tasks: create (prompt or direct-exec command), edit, pause, resume, cancel, delete, run history |
| **Channels & Model** | provider, model, key, provider presets, embeddings; every supported channel including webhook accounts |
| **System** | version, config check, security posture, appearance, password, paired devices, API keys, Skills, usage, a read-only view of the other settings |

What moved or went away:

- The 13-tab settings dialog is gone: its channel and model settings are on
  **Channels & Model**, access settings (password, API keys, paired devices)
  on **System**. Settings without a form (runtime limits, memory, sandbox,
  tool and egress policy, A2A, …) are shown read-only on **System** and are
  edited in the config file.
- The **Usage**, **Governance** and **Learning** panels are removed from the
  UI. Their data is still served by `GET /api/v1/governance` and
  `/api/v1/learning/*`; the current session's usage is a card on **System**.
- The console reads and writes channel settings only in their nested form
  (`channels.<name>.*`, `provider_presets`); see
  [config keys](#config-keys).
- **Dark and light** only, following the system by default, with a toggle
  in every page header that is remembered per browser (System → Appearance
  → *System* forgets it). The theme-colour picker is gone.
