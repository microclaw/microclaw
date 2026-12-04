---
id: channel-setup-telegram
title: Channel Setup - Telegram
---

## Official Links

- [BotFather](https://t.me/BotFather)
- [Telegram Bot API docs](https://core.telegram.org/bots/api)
- [Privacy mode (`/setprivacy`)](https://core.telegram.org/bots/features#privacy-mode)

## Token Provisioning

1. Open BotFather and run `/newbot`.
2. Set bot display name and username (must end with `bot`).
3. Copy the HTTP API token (`123456:ABC...`).
4. For groups: run `/setprivacy` → **Disable**, or make the bot a group admin. With privacy mode on (the BotFather default), Telegram sends a bot in a group only `/commands` and replies to its own messages; an `@mention` never reaches it, so the bot looks dead in the group. MicroClaw logs a warning at startup when privacy mode is on. A privacy change applies to groups the bot joins afterwards: remove and re-add it to existing groups.

`microclaw setup` checks the token with Telegram and shows the bot's name. It then asks you to send the bot one private message; the account that writes is offered as the owner and, once you confirm, written to `operators.telegram`.

## Using the bot in Telegram

- **Private chat:** write to the bot; it answers every message.
- **Group:** the bot answers only when it is addressed: an `@yourbot` mention or a reply to one of its messages. Other group messages are stored so the bot has the context when it is mentioned later.
- **Commands in a group:** send `/usage@yourbot` (the form Telegram's command menu inserts) or mention the bot first (`@yourbot /usage`). A bare `/usage` in a group is ignored unless `allow_group_slash_without_mention: true` is set.
- **Approval prompts** come with three inline buttons: approve once, always for this chat, deny.

## Account-based Setup

```yaml
channels:
  telegram:
    enabled: true
    default_account: "main"
    # Optional: treat each Telegram topic/thread as an isolated chat
    topic_routing:
      enabled: true
    accounts:
      main:
        enabled: true
        bot_token: "123456:ABC-DEF1234..."
        bot_username: "my_microclaw_main_bot"
      support:
        enabled: true
        bot_token: "987654:XYZ-DEF9999..."
        bot_username: "my_microclaw_support_bot"
        # Optional per-account override (falls back to channels.telegram.topic_routing.enabled)
        # topic_routing:
        #   enabled: false
        # Optional per-account group allowlist (replaces channels.telegram.allowed_groups).
        # Messages from other groups are stored but never answered.
        # allowed_groups: [-1001234567890]
        # Optional per-account DM sender allowlist (Telegram user IDs),
        # added to channels.telegram.allowed_user_ids
        # allowed_user_ids: [123456789]
```

Notes:

- Each account runs as an independent Telegram bot in the same MicroClaw process.
- `bot_username` must not include `@`. At startup MicroClaw asks Telegram for the bot's real username and uses that for mention detection.
- Mention the specific bot username that should answer in group chats.
- When topic routing is enabled, topic messages are persisted with `external_chat_id=<chat_id>:<thread_id>` so each topic keeps an independent session.
- For group chats with multi-token multi-bot, configure each bot in BotFather:
  - `Bot Settings -> Allow Groups`: enabled
  - `Bot Settings -> Group Privacy`: disabled (`/setprivacy` -> `Disable`)

## Verify

1. `microclaw start`
2. DM each bot: `/skills`
3. In a group, mention each bot and verify replies. Then try a command: `/skills@yourbot`.

## Quick Troubleshooting

- Bot replies in DM but not group: privacy mode is probably on (see step 4 and the startup warning); `/command@yourbot` and replies to the bot still work in that state.
- Token rotated in BotFather: update token and restart MicroClaw.
