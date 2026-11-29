---
id: channel-setup-irc
title: Channel Setup - IRC
---

:::caution Experimental
IRC is an experimental channel. It is not covered by the 1.x compatibility
promise and may change or be removed in a minor release. It has to be opted
into: set `experimental: true` under `channels.irc`, otherwise MicroClaw
refuses to start with a message saying so. IRC has no message edit, buttons,
files, threads or typing indicator (see the
[capability matrix](./generated-channel-capabilities)): there is no progress
heartbeat and approval prompts are plain text.
:::

## Official Links

- [IRC protocol RFC 1459](https://www.rfc-editor.org/rfc/rfc1459)
- [Example network docs (Libera.Chat)](https://libera.chat/guides/connect)

## Server Provisioning

1. Confirm IRC host/port and auth requirements.
2. Reserve bot nick.
3. Choose channels to auto-join (comma-separated).
4. If required, prepare TLS settings.

## Single-bot Setup

IRC currently does not use API tokens.

All settings sit directly under `channels.irc` (one connection per config;
there is no `accounts` map). `microclaw setup` writes this layout, including
`experimental: true`, and asks for one IRC bot only.

```yaml
channels:
  irc:
    enabled: true
    experimental: true   # required: IRC is an experimental channel
    server: "irc.example.com"
    port: "6667"
    nick: "microclaw"
    channels: "#general,#ops"
    # Optional
    # username: "microclaw"
    # real_name: "MicroClaw"
    # password: ""
    # mention_required: "true"
    # tls: "false"
    # tls_server_name: ""
    # tls_danger_accept_invalid_certs: "false"
```

## Multi-token Multi-bot

Native `channels.irc.accounts` is not available in current baseline.

Recommended approach:

1. Run multiple MicroClaw instances.
2. Give each instance a unique `nick` and config file.
3. Split channel coverage by process.

## Verify

1. `microclaw start`
2. Mention bot in channel and send `/skills`
3. Confirm mention-triggered reply.
