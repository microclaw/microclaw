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
- QR login where applicable
- verification checklist
- official external links

## Channel Guides

Supported:

- [Telegram](./channel-setup-telegram)
- [Discord](./channel-setup-discord)
- [Slack](./channel-setup-slack)
- [Feishu / Lark](./channel-setup-feishu-lark)
- [Weixin](./channel-setup-weixin)
- [Generic webhook](./channel-setup-webhook): any other platform, through a small bridge you run
- Web UI (below)

Experimental:

- [IRC](./channel-setup-irc): must be enabled with `experimental: true`; may change or be removed in a minor release

DingTalk, QQ, WhatsApp, Signal, Nostr, Email and iMessage were removed in
1.0.0. A config that still has one of those sections fails at load; see
[Migrating from the removed channels](./channel-setup-webhook#migrating-from-the-removed-channels).

## What each channel can do

The [channel capability matrix](./generated-channel-capabilities) lists, per
channel: message editing (progress heartbeat), buttons (approval prompts),
files, threads, reply quotes, typing indicator, pinning, idempotent sends and
the text length limit. It is generated from the declarations in
`src/channels/capabilities.rs`, the same values the runtime uses.

Three features follow from those capabilities on every channel:

- **Progress heartbeat**: on channels that can edit a message, opt in with
  `channels.<name>.progress_updates.enabled: true`.
- **Approval prompts**: buttons where the channel has them, otherwise a text
  prompt answered with `1`, `2` or `3`.
- **File-diff messages**: sent as ```` ```diff ```` messages when
  `file_diffs_in_chat` is on and the channel's `progress_updates` is enabled.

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

- If no operator password exists, MicroClaw initializes a temporary default password: `helloworld`.
- After signing in, the UI prompts you to change the default password (you can skip temporarily).
- CLI helpers:
  - `microclaw web` (show usage)
  - `microclaw web password <value>`
  - `microclaw web password-generate`
  - `microclaw web password-clear`

## Before You Start

1. Prepare `microclaw.config.yaml`.
2. Configure LLM keys (`llm_provider`, `api_key`, `model`).
3. If channel/bot-specific LLM routing is needed, define reusable `provider_presets` profiles and point `channels.<name>.provider_preset` or `channels.<name>.accounts.<id>.provider_preset` at them.
4. Restart MicroClaw after channel config changes.
