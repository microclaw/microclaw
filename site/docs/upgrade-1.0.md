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

`[database-migration] Database schema v44 -> v45`

0.31.0 wrote schema v44. 1.0 adds v45 (scheduled-task kinds, a state for
every run, delivery status, token counts, failure-notice counters). The
migration runs in `upgrade --migrate` or at the first start, always after an
automatic backup. Nothing to do by hand.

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
| `channels.<name>.model: <provider preset alias>` (also under `accounts.<id>`) | `channels.<name>.provider_preset: <alias>` | Rewrites the key. 0.31 guessed this at load time; 1.0 reads `model` as a model name only. |

In-code migrations older than 0.31 that are gone with them:

- the move of `groups/`, `logs/`, `uploads/` and `hooks_state.json` from the
  data directory root into `runtime/`, and of `<data_dir>/skills` into the
  skills directory (both date from February 2026; a 0.31 data directory
  already has the new layout).

The 0.31 flat channel keys moved into their sections. A file **without**
`version` (a 0.31 file) still loads them, so an unmigrated install keeps
running; a `version: 1` file that has one is refused with the replacement
named. `--migrate` moves them, and the setup wizard, the Web console and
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
  fast: { provider: openai, model: gpt-4o-mini }

# 1.0 (after `microclaw upgrade --migrate`)
version: 1
provider_presets:
  fast: { provider: openai, model: gpt-4o-mini }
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
(with the same key checks). `--migrate` adds the line; the setup wizard and
the example file write it. A `version` this binary does not know is refused.

### Removed channels {#removed-channels}

`[removed-channels] N configured channel(s) no longer exist: …`

The DingTalk, QQ, WhatsApp, Signal, Nostr and Email bridge adapters and the
iMessage adapter are removed. Remove the section from `channels:`, or move it
to the generic `webhook` channel.

> **Placeholder — owned by the channels work:** the `channels.webhook`
> config, the inbound/outbound protocol and a per-channel mapping from the
> old sections will be documented here.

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
- the request must carry none of `X-Forwarded-For`, `Forwarded`, `X-Real-IP`
  (a reverse proxy on the same host looks like loopback otherwise).

Any other login while the default password is in effect is refused with
`403` and `"error": "default_password_local_only"`. A password you set
yourself works from anywhere, exactly as before.

The finding is an action when `web_host` is not a loopback address (Docker,
NAS, VPS), informational otherwise. Set a password in one of three ways:

| Way | When |
|---|---|
| `microclaw web password <new>` (or `microclaw web password-generate`) | On the server. Min 8 characters; revokes Web sessions. |
| `microclaw setup` → "Web operator password" | While (re)configuring. |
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

> **Placeholder — owned by the channels work:** the unified inbound
> pipeline, the capability matrix and the `webhook` channel.

### SDK: one crate, `microclaw`

> **Placeholder — owned by the SDK work:** dependency and import changes,
> `SdkError`, presets as features, custom tool registration. See
> [docs/releases/upgrade-guide.md](https://github.com/microclaw/microclaw/blob/main/docs/releases/upgrade-guide.md)
> for the crate merge.

### Web console

> **Placeholder — owned by the Web work:** the four pages, the phone layout,
> light and dark.
