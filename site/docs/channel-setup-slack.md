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
   - `files:read` (the bot reads files you send it)
5. Install app to workspace and copy bot token (`xoxb-...`).
6. Enable events and add bot events:
   - `message.channels`
   - `message.groups`
   - `message.im`
   - `message.mpim`
   - `app_mention`

## Using the bot in Slack

- **Direct message:** open the app under **Apps** and write to it.
- **Channel:** invite it first (`/invite @YourBot`), then mention it: `@YourBot hello`.
- **Commands:** Slack keeps every message that starts with `/` for its own commands and answers "not a valid command". Put a space before the slash (` /usage`, ` /skills`), or in a channel mention the bot first (`@YourBot /usage`).
- **Files:** the bot uploads with Slack's current upload calls (`files.getUploadURLExternal` and `files.completeUploadExternal`), which need the `files:write` scope. An empty file cannot be sent.

`microclaw setup` checks both tokens with Slack (the bot token with `auth.test`, the app-level token by opening a Socket Mode connection) and names the scopes above that the bot token lacks.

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
        # Optional per-account channel filter
        # allowed_channels: ["C123ABC456"]
```

Notes:

- One bot identity = one `xoxb` + one `xapp` pair.
- Multi-account is useful for env separation (`prod`, `staging`, `support`).

## Verify

1. `microclaw start`
2. DM each bot `/skills`
3. Test `@mention` in allowed channels.
