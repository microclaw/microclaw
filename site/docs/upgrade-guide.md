---
id: upgrade-guide
title: Upgrade Guide
sidebar_position: 24
---

Use this guide for upgrading a running installation between 1.x releases.
Coming from 0.31, follow [Upgrading from 0.31 to 1.0](./upgrade-1.0), which
explains every finding the upgrade check can print. See also the
[PR and Release Checklist](./release-checklist).

## Before upgrading

1. Install the new binary or image, but do not start it yet.
2. Run the preview next to your config file (or with `--config <path>`):

   ```sh
   microclaw upgrade --dry-run
   ```

   Nothing is changed. Exit code `0` means nothing to do, `1` action needed,
   `2` this data directory cannot be upgraded. `--json` prints the report as
   JSON.
3. Record the running version, in case you roll back.

A backup is taken for you: before any schema migration or config rewrite,
MicroClaw writes `<data_dir>/backups/<timestamp>-<from>-to-<to>/` with a
consistent copy of `microclaw.db`, your config file and a manifest (the
newest three are kept; `upgrade_backup_keep` changes that). If the backup
cannot be written, the migration does not run.

## Upgrading

```sh
microclaw upgrade --migrate   # back up, rewrite the config where the fix is mechanical, migrate the database
microclaw start               # or restart the service
```

You may skip `--migrate` and just start the new version: the first start
takes the same backup and migrates the database. A config with removed or
unknown keys, or with a removed channel section, is refused at start with the
reason.

## What changed in 1.x

| Release | Database schema | What to check |
|---|---|---|
| 1.0 | v45 | Config `version: 1`, nested channel keys, `/api/v1`, removed bridge channels; see [Upgrading to 1.0](./upgrade-1.0). |
| 1.1 | v46, v47 | Operators (`channels.<name>.operators`), tool-call audit, usage footer and budgets. Weixin and IRC removed in 1.1.1. |
| 1.2 | v48 | Dreaming, agenda, proactive loop. |
| 1.3 | — | The top-level `interjection` and `idle_checkin` sections are removed keys; use `proactive.*`. |
| 1.4 | v49 | `sandbox.mode` defaults to `auto`; `subagents.run_timeout_secs`, `max_tokens_per_run`, `max_children_per_run` and `orchestrate_max_workers` are removed keys; memory documents move into the memory store. |
| 1.6 | v50 | External coding agents (`agent_workspaces`). |
| 1.8.0 | — | The Feishu / Lark channel is removed. |

The schema baseline is v44 (0.31.0) and the current schema is v50. A database
older than v44 or newer than this binary knows is refused without being
touched.

### 1.8.0: Feishu / Lark removed

A config that still has a `channels.feishu` section does not load.
`microclaw start` and `microclaw config check` print the reason, and
`microclaw upgrade --dry-run` prints the `channels.webhook.accounts.feishu`
block to start from. Delete the section to run without Feishu, or keep it
through the [generic webhook channel](./channel-setup-webhook#migrating-from-the-removed-channels)
with a small bridge you run (MicroClaw does not ship one). A bridged Feishu
gets text replies and text approval prompts; there are no buttons, progress
edits, pins, reactions or files. Feishu chats, messages and memories already
in the database are kept. The legacy `show_progress` switch went with it.

## Post-upgrade validation

1. Check `GET /api/v1/health` (or the unversioned liveness probe `GET /health`).
2. Check `GET /api/v1/auth/status`.
3. Check `GET /api/v1/sessions/tree`.
4. Check `GET /api/v1/metrics`.
5. Check `GET /api/v1/config/self_check` and resolve `high` warnings.
6. Run `microclaw doctor`.
7. Start a long-running chat request, send `/stop`, and verify it is aborted.
8. Verify `/reset` still clears session context and chat history.

Unversioned `/api/...` paths answer `410 Gone`; every operator route is under
`/api/v1`.

## Rollback

```sh
microclaw upgrade --list-backups
microclaw upgrade --rollback            # newest backup
microclaw upgrade --rollback <backup>   # a named one
```

1. Stop the new process.
2. Run the rollback. It verifies the backup's checksums, restores the
   database and the config, and prints the install command for the version
   the backup came from.
3. Install that version, start it, and verify health, authentication and
   sessions.

Data written after the backup is not in it. Do not partially reverse
migration SQL by hand.
