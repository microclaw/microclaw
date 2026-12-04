---
id: channel-setup-discord
title: Channel Setup - Discord
---

## Official Links

- [Discord Developer Portal](https://discord.com/developers/applications)
- [Discord developer docs](https://discord.com/developers/docs/intro)
- [Privileged intents docs](https://discord.com/developers/docs/topics/gateway#privileged-intents)

## Token Provisioning

1. Create a Discord application.
2. Add a Bot under **Bot**.
3. Copy bot token (**Reset Token** if needed).
4. In **OAuth2 -> URL Generator**, select the scope `bot`. MicroClaw registers no Discord application commands, so `applications.commands` is not needed.
5. Grant minimum permissions: `View Channels`, `Send Messages`, `Read Message History`, plus `Attach Files` if the bot should send files.
6. Open generated URL and invite bot to your target server.
7. Enable **Message Content Intent** under **Bot -> Privileged Gateway Intents**.

`microclaw setup` checks the token with Discord and shows the bot's name. It also warns when Message Content Intent is off, prints an invite link when the bot is in no server yet, and looks up the owner's user id you type so a mistyped id is caught.

## Using the bot in Discord

- **Direct message:** write to the bot; it answers every message.
- **Server channel:** mention the bot (`@YourBot hello`). Messages that do not mention it are stored for context and not answered, unless the account sets `no_mention: true`.
- **Commands:** MicroClaw commands are plain messages, not Discord application commands. In a DM send `/skills`; in a server channel mention the bot first (`@YourBot /skills`).
- **Approval prompts** come with three buttons (message components): approve once, always for this chat, deny.

## Account-based Setup

```yaml
channels:
  discord:
    enabled: true
    default_account: "main"
    accounts:
      main:
        enabled: true
        bot_token: "DISCORD_TOKEN_MAIN"
      ops:
        enabled: true
        bot_token: "DISCORD_TOKEN_OPS"
        # Optional: reply without mention in guild channels
        no_mention: true
        # Optional per-account channel allowlist. Messages in any other
        # channel are ignored, direct messages included (a DM has its own
        # channel id).
        # allowed_channels: [123456789012345678]
```

Notes:

- Each token maps to one Discord bot application.
- With Message Content Intent off, Discord refuses the first connection (`4014`). MicroClaw logs a warning and connects again without the intent; direct messages and mentions still work, other server messages arrive with empty text and are skipped. Turn the intent on.
- Image attachments (up to 4 per message, 10 MB each) are shown to the model when the message addresses the bot; a message with only an image is answered too.
- `allowed_channels` limits server channels only; a direct message always reaches the bot.
- A Discord thread has its own channel id, so it is a separate chat with its own session.

## Verify

1. `microclaw start`
2. Mention bot in guild channel: `@bot /skills`
3. Validate each configured account.

## Quick Troubleshooting

- Online but silent: verify bot permissions, that you mentioned the bot, and `allowed_channels` if set.
- `4014 Disallowed intent(s)` or "message content is empty" in the log: enable Message Content Intent and restart.
