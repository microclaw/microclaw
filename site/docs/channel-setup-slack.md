---
id: channel-setup-slack
title: Channel Setup - Slack
---

## Official Links

- [Slack app dashboard](https://api.slack.com/apps)
- [Socket Mode guide](https://api.slack.com/apis/connections/socket)
- [OAuth scopes reference](https://api.slack.com/scopes)
- [Event subscriptions](https://api.slack.com/apis/connections/events-api)

## Token Provisioning

1. Create app from scratch in target workspace.
2. Enable **Socket Mode**.
3. Create app token (`xapp-...`) with `connections:write`.
4. Under **OAuth & Permissions**, add bot scopes:
   - `chat:write`
   - `channels:history`
   - `groups:history`
   - `im:history`
   - `mpim:history`
   - `app_mentions:read`
   - `files:write` (the bot sends files)
   - `files:read` (the bot reads images and audio clips you send it)
5. Install app to workspace and copy bot token (`xoxb-...`). After any later scope change, reinstall the app so the token gets the new scopes.
6. Enable events (**Event Subscriptions**) and add bot events:
   - `message.channels`
   - `message.groups`
   - `message.im`
   - `message.mpim`
   - `app_mention`
7. Allow direct messages: under **App Home -> Show Tabs**, turn on the **Messages Tab** and tick "Allow users to send Slash commands and messages from the messages tab". Without it the message box in the bot's DM is disabled.
8. Turn on **Interactivity & Shortcuts -> Interactivity**. Approval buttons need it. With Socket Mode on, no Request URL is asked for.

## Using the bot in Slack

- **Direct message:** open the app under **Apps** and write to it (needs step 7).
- **Channel:** invite it first (`/invite @YourBot`), then mention it: `@YourBot hello`. In a group DM the bot also needs a mention.
- **Threads:** a mention inside a thread is answered in that thread, and each thread is its own chat with its own session.
- **No catch-up in channels:** unlike Telegram and Discord, channel messages that do not mention the bot are not stored, so the bot does not see earlier channel talk when it is mentioned later.
- **Commands:** Slack keeps every message that starts with `/` for its own commands and answers "not a valid command". Put a space before the slash (` /usage`, ` /skills`), or in a channel mention the bot first (`@YourBot /usage`).
- **Approval prompts** come with three Block Kit buttons: approve once, always for this chat, deny (needs step 8). Typing `1`, `2` or `3` works as well.
- **Files:** the bot uploads with Slack's current upload calls (`files.getUploadURLExternal` and `files.completeUploadExternal`), which need the `files:write` scope. An empty file cannot be sent.

`microclaw setup` checks both tokens with Slack (the bot token with `auth.test`, the app-level token by opening a Socket Mode connection). It also names which of these scopes the bot token lacks: `chat:write`, `app_mentions:read`, `im:history`, `channels:history`, `files:write`. The other scopes in the list above are not checked by setup.

## Account-based Setup

```yaml
channels:
  slack:
    enabled: true
    default_account: "main"
    accounts:
      main:
        enabled: true
        bot_token: "xoxb-main..."
        app_token: "xapp-main..."
      support:
        enabled: true
        bot_token: "xoxb-support..."
        app_token: "xapp-support..."
        # Optional per-account channel filter (channel ids). Messages in
        # any other channel are ignored, direct messages included.
        # allowed_channels: ["C123ABC456"]
```

Notes:

- One bot identity = one `xoxb` + one `xapp` pair.
- Multi-account is useful for env separation (`prod`, `staging`, `support`).

## Verify

1. `microclaw start`
2. DM each bot ` /skills` (with the leading space; see Commands above).
3. Test `@mention` in allowed channels.
