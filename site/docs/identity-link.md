---
id: identity-link
title: Linked accounts
sidebar_position: 8
---

One person often talks to the bot from several places: Telegram on the
phone, Slack at work, Discord with friends. Each account has its own stable
key (`<channel>:<sender id>`), so by default the bot knows them as different
people. `/link` ties the accounts of one person together, so what the bot
remembers about them follows them.

## Linking

1. In a **private chat** with the bot on the first account, send `/link`.
   The bot answers with a one-time code (8 characters, valid 10 minutes).
2. From the other account, send `/link <code>` to the bot.
3. The two accounts now belong to one person. The first chat gets a notice
   naming the new account, with `/unlink <account>` to undo it if that was
   not you.

A code is used once. `/link` is refused in a group: whoever sees a code
could link their own account to yours. An account that sends 5 wrong codes
within 10 minutes has to wait. Codes are kept in memory only, so a restart
cancels them.

More accounts can join the same person; linking two accounts that already
belong to different people merges them.

| Command | What it does |
|---|---|
| `/link` | Get a one-time code (private chats only) |
| `/link <code>` | Link this account with the one that asked for the code |
| `/link list` | The accounts linked to this one |
| `/unlink` | Remove this account from its person |
| `/unlink <account>` | Remove another of your accounts (e.g. `slack:U123`) |

The web console and ACP have no stable sender id, so they cannot be linked.

## What linking changes

- **Private chats:** recall includes everything in the chat, plus the
  person's own memories from all their linked accounts, including memories
  they own in groups.
- **Groups:** the rule does not change. A turn sees the chat-wide memories of
  that group and the answered person's own memories in that group; memories
  owned by any of their linked accounts count as theirs. Nothing from their
  private chats or other groups is recalled in a group.
- Since 1.4 a memory written in a private chat is owned by the sender, so it
  can follow them. Older private-chat memories have no owner and stay with
  their chat.
- `/memory` in a group treats memories of the linked accounts as yours.

Linking does not share rights: `operators` are still checked per channel, so
being an operator on Telegram does not make the linked Slack account one.

Every link and unlink is written to the audit log (kind `identity`, actor =
the account that sent the command, target = the other account). The links
live in the memory store (`persons`, `person_links`), so they move with
`microclaw memory migrate`.
