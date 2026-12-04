---
id: permissions
title: Multi-Chat Permissions
sidebar_position: 5
---

MicroClaw uses a chat-scoped authorization model for tool calls.

## Model

- Non-control chats can only operate on their own `chat_id`
- Control chats can operate across chats
- Global memory writes (`write_memory` with `scope: "global"`) require control-chat privileges

Enforced tools:

- `send_message`
- Scheduler tools (`schedule_task`, `list_scheduled_tasks`, `pause_scheduled_task`, `resume_scheduled_task`, `cancel_scheduled_task`, `get_task_history`)
- `export_chat`
- `todo_read` / `todo_write`
- chat-scoped memory operations (`read_memory`/`write_memory` with `scope: "chat"`)

## Configure control chats

Add `control_chat_ids` to `microclaw.config.yaml`:

```yaml
control_chat_ids: [123456789, 987654321]
```

Then restart:

```sh
microclaw start
```

## Find chat IDs

If chats already have messages stored, query SQLite:

```sh
sqlite3 ~/.microclaw/runtime/microclaw.db \
  "SELECT chat_id, chat_title, chat_type, last_message_time FROM chats ORDER BY last_message_time DESC;"
```

Use the `chat_id` values from this output in `control_chat_ids`.

## Quick verification

From a non-control chat:

1. Ask the bot to send a message to a different `chat_id`
2. Expected: permission error

From a control chat:

1. Repeat the same cross-chat request
2. Expected: permission layer allows execution (final success depends on target chat reachability/tool behavior)

## Operators (per-sender tool policy)

In a shared bot everyone who can message it can ask for anything. Give each
channel an operator list and only those senders can trigger the risky tools:

```yaml
channels:
  telegram:
    operators: ["123456789"]          # Telegram user ids
  discord:
    operators: ["987654321098765432"] # Discord user ids
  webhook:
    accounts:
      ops:
        operators: [alice]            # the sender_id your bridge posts
# or, for any channel instance:
operators:
  slack: [U012ABCDEF]
  webhook.ops: [alice]
```

A sender id is the platform id the adapter reads for the message: the
Telegram user id, the Discord user id, the Slack user id, the webhook `sender_id`. All
lists that apply to a channel instance are merged; an empty list means
nobody is an operator.

**A non-operator**, in groups and in private chats, cannot trigger:

- `bash` and anything else rated high risk (`tool_risk_overrides` included),
- file writes: `write_file`, `edit_file`, `apply_patch`,
- background-process control: `bash_input`, `bash_kill`,
- exec scheduling: `schedule_task` with `kind: exec` (rated like `bash`),
- `a2a_send` (delegation to peer agents) and `sync_skills`,
- a sub-agent on the ACP runtime (`sessions_spawn` with `runtime: acp`),
- operator actions in the chat: `/sandbox on|off`, the `/agents` actions (`merge`, `tell`, `stop`, `discard`), the **Stop** / **Mute today** buttons on alerts, and answers to an external agent's permission request.

Sensitive paths (`.ssh`, `.aws`, `.env`, credentials) are blocked for every
sender by the path guard. The refused call does not run; the model gets a
tool error saying the sender is not an operator, so it answers with a short
explanation instead of going silent. Everything else (search, reading files,
memory, scheduling an agent task) works as before.

**Operators** keep today's behaviour, approvals included: on a channel in
`approval_channels` (or in a control chat) a high-risk call still waits for
an approval.

The same sender follows the work it starts:

| Path | Behaviour |
|---|---|
| Sub-agents (`sessions_spawn`, `explore`) | Carry the sender of the parent turn, also after that turn ended. |
| ACP sub-agents | Refused for a non-operator (the external agent runs its own tools). |
| Approval replies | Only an operator may approve. A non-operator's `1`/`2` reply resolves the pause as a denial, and records no "always allow". |
| Approval buttons | A tap by a non-operator is answered with "Only an operator can approve this." and nothing runs. |
| Queued messages | The rerun that answers them is restricted when any queued sender is a non-operator. |
| Scheduled tasks | The task records who created it; every run acts for that sender, judged against today's list. Tasks created before 1.1 or from the console keep operator rights. |
| Web console and `/api/v1` | Authenticated operators; `channels.web` has no operator list. |
| Restart recovery | A resumed turn on a channel with an operator list runs without high-risk tools (the sender is not known). |

Without any operator list everyone who can message the bot may use every tool, but `microclaw doctor` and the
Web config self-check (`channel_operators_missing`) warn about every enabled
channel that has none.

## Audit trail

Every tool call is recorded: time, channel, chat, session, sender,
principal (`main`, `scheduler`, `subagent:<id>`), tool, risk, outcome and
duration. Outcomes:

| Outcome | Meaning |
|---|---|
| `allowed` | Ran without needing an approval. |
| `approved` | Ran after an approval (once, standing grant, or embedder gate). |
| `approval_required` | Paused for an approval. |
| `denied_operator` | Refused: the sender is not an operator. |
| `denied_policy` | Refused by `tool_policy`, egress policy, execution policy, a tool gate or a read-only principal. |
| `denied_user` | A person denied the paused call. |
| `budget` | A [budget](./usage-and-budgets) refused or stopped the turn (tool `(turn)`). |

```yaml
tool_audit:
  enabled: true        # default
  retention_days: 90   # default; 0 keeps rows forever
```

Read it on the Web System page (**Activity**, filter by sender, tool and
outcome) or from `GET /api/v1/audit/tool-calls` (admin scope) with the query
parameters `sender`, `tool`, `outcome`, `channel`, `chat_id`, `since`,
`until` (RFC 3339), `before_id` and `limit` (default 100, max 500). The
response carries `next_before_id` for the next page.

## Notes

- This is authorization at tool execution time, using trusted caller context from runtime.
- It does not sandbox host command/file access by itself. Shell commands run in the OS sandbox by default (`sandbox.mode: auto`, see [Configuration](./configuration#sandbox)); keep the host deployment locked down all the same.
- To inspect sandbox posture and execution policy state in Web UI, open the **System** page (config check, **Security posture**); the same data is `GET /api/v1/config/self_check`.
