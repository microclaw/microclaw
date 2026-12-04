---
id: channel-setup
title: Channel Setup
sidebar_position: 4
---

This section provides detailed setup guides per channel.

## What You Will Get

Each channel guide includes:

- token/credential provisioning
- account-based bot setup
- multi-bot setup
- verification checklist
- official external links

## Channel Guides

- [Telegram](./channel-setup-telegram)
- [Discord](./channel-setup-discord)
- [Slack](./channel-setup-slack)
- [Generic webhook](./channel-setup-webhook): any other platform, through a small bridge you run
- Web UI (below)

DingTalk, QQ, WhatsApp, Signal, Nostr, Email and iMessage were removed in
1.0.0, Weixin and IRC in 1.1.1, Feishu / Lark in 1.8.0. A config that still has one of those
sections fails at load, and `microclaw upgrade --dry-run` prints the webhook
account that replaces it; see
[Migrating from the removed channels](./channel-setup-webhook#migrating-from-the-removed-channels).

## What each channel can do

The [channel capability matrix](./generated-channel-capabilities) lists, per
channel: message editing (progress heartbeat), buttons (approval prompts),
files, threads, reply quotes, typing indicator, pinning, idempotent sends and
the text length limit. It is generated from the declarations in
`src/channels/capabilities.rs`, the same values the runtime uses.

Three features follow from those capabilities on every channel:

- **Progress heartbeat**: on channels that can edit a message, opt in with
  `channels.<name>.progress_updates.enabled: true`. That covers private
  chats; add `groups: true` under `progress_updates` for group chats too.
- **Approval prompts**: the prompt offers three choices: approve once, always
  for this chat, or deny. They are buttons where the channel has them
  (Telegram, Discord, Slack, Web); on the webhook channel the prompt is text
  answered with `1`, `2` or `3`. A typed `1`, `2` or `3` also works on the
  channels with buttons. When the channel has an `operators` list, only an
  operator's answer counts.
- **File-diff messages**: sent as ```` ```diff ```` messages when
  `file_diffs_in_chat` is on (the default) and the chat gets the progress
  heartbeat (`progress_updates` as above).

## Web UI

Web UI does not require token or bot-account setup.
Web UI operator auth uses password login.

Use normal startup and open your local web address from runtime logs.

```bash
microclaw start
```

Default local address:

- `http://127.0.0.1:10961`

Web password notes:

- If no operator password exists, the temporary default password is `helloworld`. It only works from the same machine (a loopback connection without proxy forwarding headers).
- To set a password at startup instead, set the `MICROCLAW_WEB_PASSWORD` environment variable; it is used while you have not stored a password of your own.
- After signing in with the default password, the UI prompts you to change it (you can skip for now).
- CLI helpers:
  - `microclaw web` (show usage)
  - `microclaw web password <value>`
  - `microclaw web password-generate`
  - `microclaw web password-clear`

## Before You Start

1. Prepare `microclaw.config.yaml`. `microclaw setup` writes it for you and checks Telegram, Discord and Slack credentials with the platform while you answer; see [Setup](./setup).
2. Configure LLM keys (`llm_provider`, `api_key`, `model`).
3. If channel/bot-specific LLM routing is needed, define reusable `provider_presets` profiles and point `channels.<name>.provider_preset` or `channels.<name>.accounts.<id>.provider_preset` at them.
4. Restart MicroClaw after channel config changes.
