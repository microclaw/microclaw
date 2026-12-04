---
id: commands
title: Slash Commands
sidebar_position: 6
---

MicroClaw supports the following slash commands in chat channels.

Supported channels: Telegram, Discord, Slack, generic webhook. The Web console accepts the same commands in its message box.

## Commands

| Command | Description |
|---|---|
| `/help` | List the commands (`/commands` and `/?` do the same). |
| `/clear` | Clear current chat context (session + chat history) but keep scheduled tasks for that chat. |
| `/reset` | Clear current chat context (session + chat history) and remove scheduled tasks for that chat. |
| `/reset memory` | Clear current chat memory (the chat memory document + structured memories) without clearing conversation or tasks. |
| `/plan`, `/plan off` | Plan mode: the bot researches with read-only tools and presents a plan; an approving reply runs it. `/plan off` leaves plan mode. |
| `/approvals`, `/approvals clear` | List this chat's standing tool approvals (given with "always" on an approval prompt), or revoke them all. |
| `/timezone [Area/City\|reset]` | Show or set this chat's timezone for reminders and the clock. |
| `/user [clear]` | Show the USER.md profile kept for this chat, or clear it so it is rebuilt. |
| `/persona [reset]` | The SOUL in use, traits, humour, the bot's current mood and the last style line; `reset` puts the mood back to its baseline. See [Persona](./persona.md). |
| `/dream [on\|off\|now\|log\|undo <run>]` | Dreaming in this chat: switch it on or off, dream now, list recent dreams with what each changed, or undo one. See [Inner life](./inner-life.md). |
| `/agenda [all\|done <id>\|drop <id>]` | What the bot means to do in this chat: open loops, its own intents and watches. |
| `/proactive [on\|off\|log]` | Whether the bot may speak first here; `log` lists its recent decisions, including why it stayed quiet. |
| `/memory` | List the most recent memories this chat can see. In a group, you see chat-wide memories and your own, never another member's. |
| `/memory search <text>` | Memories containing `<text>`. |
| `/memory why <id>` | Where a memory came from (tool call, reflector run or "remember" request, and the message that led to it), when it was last recalled and into which turn, and what it replaced. |
| `/memory fix <id> <text>` | Replace a memory's text (recorded as a user correction). |
| `/memory forget <id>` | Delete a memory for good. Global memories can only be changed from a control chat. |
| `/memory status` | Where memory is stored (SQLite or Postgres), whether it is reachable, and how many new memories wait to be written. |
| `/role [list\|use <name>\|off]` | The role used in this chat (life assistant, study buddy, writing partner or your own). See [Roles](./roles.md). |
| `/link`, `/link <code>`, `/link list` | Link your accounts on other channels so memory follows you. See [Linked accounts](./identity-link.md). |
| `/unlink [<account>]` | Unlink this account, or another of yours. |
| `/sandbox [on\|off]` | Whether shell commands in this chat run in the sandbox. Changing it is for operators and is audited. |
| `/alerts [mute\|unmute]` | Recent watchdog alerts in this chat; mute them for today. |
| `/answer <id> <n>` | Answer an external agent's permission request on a channel without buttons (operators). See [ACP](./acp.md). |
| `/agents [diff\|merge\|tell\|stop\|discard]` | Background agents: who is running, tokens used, who waits for an approval, branches waiting to be merged. `merge`, `tell`, `stop` and `discard` are for operators. See [ACP](./acp.md#agents). |
| `/stop` | Abort the active run in the current chat and its background sub-agent runs; the reply says how many. Does not clear session or chat history. |
| `/skills` | List all currently available skills discovered by runtime. |
| `/rewind` | List the most recent filesystem checkpoints for the current chat (newest first). Requires `checkpoints_enabled: true`. |
| `/rewind <commit>` | Restore the chat's working directory to the given checkpoint hash. Hash must be 4–64 hex chars. |
| `/reload-skills` | Re-check installed skills (ClawHub integrity) and report how many are available. Skills are read from disk on every turn, so edits apply without it. |
| `/learn` | Distill this session into a reusable skill. Control chats only. |
| `/learning [run_id\|journal]` | Show the evidence of a learning run, or the self-learning journal. |
| `/archive` | Archive the current session as a markdown conversation file. |
| `/usage` | Usage today across all chats, today in this chat and in this session, and what is left of each configured budget. |
| `/usage detail` | The longer usage and memory statistics for the current chat. |
| `/log [N] [keyword]` | Tail the last N log lines (default 100, max 300), optionally filtered by a keyword. Only in a control chat (`control_chat_ids`). |
| `/status` | Show current provider/model (effective for this bot account) and current-chat status summary. |
| `/providers` | List configured provider profiles and indicate the active one. |
| `/provider` | Show current provider/model. `/provider <profile>` switches the current bot account to that provider profile and persists it to config. `/provider reset` clears the current bot account override. `/provider here <profile>` sets it for this chat only, until restart or `/provider here reset`. |
| `/models` | List configured models for the active provider. `/models api` fetches the live provider model list when supported. |
| `/model` | Show current provider/model. `/model <name>` switches the current bot account model override and persists it to config. `/model reset` clears the current bot account override. `/model here <name>` sets it for this chat only, until restart or `/model here reset`. |

## Notes

- Any input starting with `/` is treated as a command. Leading spaces are ignored, which matters on Slack: Slack keeps a message that starts with `/` for itself, so write ` /usage` (space first) or `@YourBot /usage` there.
- Inputs with leading mentions before slash are also treated as commands (for example `@bot /status`, `<@U123> /status`).
- Commands are matched exactly (for example, `/reset`).
- Chat commands such as `/reset`, `/clear`, `/stop`, `/usage`, and `/archive` are scoped to the current chat conversation.
- `/provider` and `/model` are scoped to the current bot account, not all bots on the same channel type.
- Slash command inputs are not appended to agent conversation history/session context.
- Unknown slash commands return `Unknown command.` on chat channels.
- `/stop` only aborts in-flight work for the current chat; it does not clear context.
- In group/server/channel chats, slash commands are mention-gated by default: mention the bot first (`@bot /status`), or on Telegram use `/status@yourbot`.
- To disable mention-gating for group slash commands, set `allow_group_slash_without_mention: true`.
- `/archive` is manual; automatic archive may also happen before context compaction.
- `/provider` and `/model` changes are persisted into `microclaw.config.yaml` for the current bot/account, so they survive restart. The `here` forms are kept in memory only.
- After a provider or model change (bot-wide or `/model here` / `/provider here` for one chat), the next turn in that chat tells the model that it changed, so the bot can say so if someone asks why it sounds different.
- In Telegram groups, `/command@yourbot` works like `/command` (the `@yourbot` suffix Telegram adds is dropped).
- `/dream`, `/agenda`, `/proactive` and `/persona` answer in the language of the user's latest message in the chat (Chinese or English).
