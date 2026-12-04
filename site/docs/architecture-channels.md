---
id: architecture-channels
title: Architecture - Channels and Gateway
sidebar_position: 13
---

Every channel shares one agent and one inbound pipeline. A channel adapter
does exactly two things: it translates a platform event into a
channel-neutral message, and it implements the outbound actions the platform
supports. Everything in between is done once, in the core.

## Channels

Telegram, Discord, Slack, Web and the
[generic webhook](./channel-setup-webhook). Every channel is covered by the
inbound contract tests and by the 1.x compatibility promise. Other platforms
(including Weixin and IRC, removed in 1.1.1, and Feishu / Lark, removed in
1.8.0) connect through the webhook
channel and a small bridge.

What each channel can do is declared in code and published as the
[capability matrix](./generated-channel-capabilities).

## The pieces

| Piece | Where | What it is |
|---|---|---|
| Declarations | `src/channels/capabilities.rs` | One `ChannelDeclaration` per channel: name, cargo feature, `ChannelCapabilities`. The single source for the adapter, the registry and the published matrix. |
| Adapter contract | `crates/microclaw/src/engine/internal/channels/channel_adapter.rs` | `ChannelAdapter`: `send_text`, `send_attachment`, and the optional actions `send_reply`, `send_notice`, `edit_text`, `send_buttons`, `answer_button`, `send_typing`, `pin` / `unpin`, `send_voice`, `send_reply_streaming`. An optional action is only called when the matching capability is declared. |
| Inbound pipeline | `src/channels/inbound.rs` | `InboundMessage`, `process_inbound`, `ButtonTap`, `process_button_tap`. |
| Registry | `src/channels/registry.rs` | `ChannelDescriptor` (`declaration`, `build(config) -> runtimes`, `webhook_routes`) and the static `CHANNELS` table. `src/runtime.rs` iterates the table to build, register and start every enabled channel. |
| Outbound routing | `crates/microclaw/src/engine/internal/channels/channel_adapter.rs`, `channel.rs` | `ChannelRegistry` (adapters by channel name, in `channel_adapter.rs`); chat routing lookup, `deliver_and_store_bot_message` and the sending of delivery outbox rows (in `channel.rs`). |

## The flow

```mermaid
flowchart TB
  tg["Telegram"] --> a1["adapter"]
  dc["Discord"] --> a2["adapter"]
  sl["Slack"] --> a3["adapter"]
  wh["webhook<br/>POST /api/v1/channels/webhook/NAME/messages"] --> a4["adapter"]
  a1 --> inb["process_inbound<br/>src/channels/inbound.rs"]
  a2 --> inb
  a3 --> inb
  a4 --> inb
  web["Web console<br/>own SSE run path"] --> agent
  inb --> agent["Agent Engine<br/>run_agent_turn"]
  agent --> outb["reply through the same adapter<br/>(send_reply, buttons, edits, files)"]
  outb -. "failed send" .-> box["delivery outbox<br/>retried with backoff"]
```

An adapter only translates: a platform event becomes an `InboundMessage`, and
the pipeline's outbound calls become platform API calls. The Web console keeps
its own run path because it streams events to the browser.

## What the pipeline does

`process_inbound` runs every message through the same steps:

1. Drop a message older than the channel's start, or one whose id was seen
   recently.
2. Answer a slash command directly. It never reaches the agent or the chat
   history. In a group the command must address the bot, unless
   `allow_group_slash_without_mention` is set.
3. Add the quoted message of a reply as context.
4. Resolve the chat and store the message. A group message is stored whether
   or not the bot answers it; that is how the bot catches up when it is
   mentioned later. (The Slack adapter is the exception: it does not hand
   unaddressed channel messages to the pipeline, so they are not stored.)
5. Stop unless the bot is addressed (always true in private chats).
6. Forward the message to a focused sub-agent run, if the chat has one.
7. Start a turn, or queue the message behind the running one. A queued
   message gets one short notice per turn (`queued_message_ack`).
8. Show the typing indicator while the turn runs (capability *typing*).
9. Run the agent with a live event tap: mid-turn acknowledgements, the
   progress heartbeat (capability *edit message*), file-diff messages.
10. Deliver the final reply with `send_reply`, unless the agent already
    delivered its answer as text with the `send_message` tool (a
    `send_message` call that only sent a file, or that failed, does not
    count, and an approval prompt is always shown). A failed send goes to
    the delivery outbox and is retried with backoff.
11. If the turn paused on a high-risk tool, follow the text prompt with
    approval buttons (capability *buttons*). On a channel without buttons the
    prompt stays text and the user answers `1`, `2` or `3`.
12. Start a new turn for messages that were queued in the meantime.

The prompt offers three choices: `1` approve once, `2` always for this chat,
`3` deny. A button tap comes back through `process_button_tap`: it
acknowledges the tap (`answer_button`), stores the choice as a synthetic `1` /
`2` / `3` reply and runs a turn, so a tap and a typed number take the same
path. On a channel with an `operators` list, a tap by anyone else is refused.
The same entry point also routes alert buttons and the buttons of an external
agent's permission request.

The Web channel is the exception: a browser run is an SSE stream with its own
approval and diff rendering (`src/web/`), so it is in the registry but does
not use `process_inbound`.

## Adding a channel

1. Add a `ChannelDeclaration` to `src/channels/capabilities.rs` and list it in
   `ALL`. Declare only what the platform can do.
2. Write `src/channels/<name>.rs`: config structs, a translation function
   from the platform event to `InboundMessage` (keep it pure where you can),
   the `ChannelAdapter` implementation, and a `ChannelDescriptor` with a
   `DESCRIPTOR` static.
3. Add a `channel-<name>` cargo feature and one line in the `CHANNELS` table.
4. Add a fixture and a `contract!` entry in `src/channels/contract_tests.rs`.
   The same contract tests then run for the new channel.
5. Run `node scripts/generate_docs_artifacts.mjs` to regenerate the matrix.

If the platform is reachable over plain HTTP from a script, consider the
[generic webhook channel](./channel-setup-webhook) first: it needs no Rust.

## Building without a channel

Each channel is a cargo feature of the Server package, all on by default:

```bash
cargo build -p microclaw-server --no-default-features \
  --features embedded-web-ui,channel-telegram
```

`teloxide` is only compiled with `channel-telegram`, `serenity` only with
`channel-discord`. A config that enables a channel the build does not include
fails at startup with a message naming the feature.
