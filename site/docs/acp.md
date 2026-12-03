---
id: acp
title: ACP Stdio Mode
sidebar_position: 8
---

MicroClaw can run as an Agent Client Protocol (ACP) server over stdio.

Use this mode when you want a local tool or editor integration to talk to MicroClaw as a sessioned chat runtime without going through Telegram, Discord, Slack, or the Web UI.

This page covers the **ACP server** entry point. It is different from the ACP-backed **subagent runtime** used by `sessions_spawn(runtime="acp")`.

## Start ACP mode

```sh
microclaw acp
```

The process stays attached to stdio and serves ACP until the client disconnects or the process exits.

## What ACP mode gives you

- One shared MicroClaw runtime behind ACP stdio transport
- Sessioned chat behavior, including resumed context by session key
- The same tool loop used by normal chat surfaces
- Slash command support for `/stop` to cancel the current in-flight run

## Typical use cases

- local editor or IDE integrations
- terminal agents that want a stdio chat backend
- thin local wrappers around the MicroClaw runtime

## Runtime behavior

- ACP mode uses the normal MicroClaw config file and provider setup
- conversations are persisted like other channels
- each ACP session is mapped into MicroClaw chat/session storage
- cancellation is supported through `/stop`

## ACP-backed Subagents

MicroClaw can also use ACP as an **external worker runtime** for subagents. This is separate from `microclaw acp`.

Enable it in config:

```yaml
subagents:
  acp:
    enabled: true
    command: codex
    args: ["--model", "gpt-5.4"]
```

Then use `sessions_spawn` with `runtime="acp"` to run one background subagent through that external ACP agent process.

If you want multiple ACP workers, define named targets:

```yaml
subagents:
  acp:
    enabled: true
    default_target: "reviewer"
    targets:
      reviewer:
        enabled: true
        command: codex
        args: ["--model", "gpt-5.4"]
      fast-fix:
        enabled: true
        command: codex
        args: ["--model", "gpt-5.3-codex"]
        auto_approve: false
```

Selection rules:

- `runtime="acp"` uses `subagents.acp.default_target` when it is set
- otherwise it uses the inline `subagents.acp.command` worker when configured
- if neither exists and only one named target is enabled, that target is selected automatically
- if multiple named targets are enabled, pass `runtime_target`

Current behavior:

- the parent chat still uses the normal MicroClaw lifecycle (`sessions_spawn`, `subagents_list`, `subagents_info`, `subagents_kill`, `subagents_log`)
- each ACP run gets the chat working directory as its session workspace
- ACP file read/write and terminal methods are exposed to the external agent inside that workspace
- `subagents_send` inherits the runtime and `runtime_target` from the focused ACP run
- `subagents_log` records ACP permission, plan, tool-call, file, and terminal events
- ACP permission requests go to the chat unless the target sets `auto_approve: true` (default `false`, see below)
- the external agent is not put in MicroClaw's shell sandbox by default: it brings its own, and nesting them often breaks it. Set `sandbox: true` on a target to run it under the OS sandbox anyway (the `sandbox.*` policy: write the working directory, temp and `sandbox.writable_roots`, credential directories hidden, network allowed so it can reach its model API). Inherited credential variables are withheld, so put the agent's API key in the target's `env` or `sandbox.credential_env_allowlist`, and add its own state directory (for example `~/.claude`) to `sandbox.writable_roots`. Without an OS sandbox on the machine such a target refuses to start
- stopping a run (`/stop`, `subagents_kill`, a stall) kills the agent's whole process tree: a process group on Unix, a Job Object with kill-on-close on Windows, so shells, test runners and language servers it started go too

### Permission requests in the chat

When the external agent asks permission (write a file, run a command), the
request goes to the chat that started the run:

- On channels with buttons (Telegram, Discord, Slack, Feishu, Web) it arrives
  as a message with one button per option the agent offered (for example
  Allow / Allow always / Reject). Elsewhere (webhook) the options are
  numbered and answered with `/answer <id> <n>`.
- Only an operator may answer (`operators`; any member when the channel has no
  operator list). An answer counts once; a second tap is told the request was
  already answered.
- A request not answered within 30 minutes is denied, and the agent gets its
  reject option.
- While the run waits for an answer, the stall watchdog does not count it as
  stalled.
- Requests are stored in `pending_approvals`. The agent that asked lives in
  this process only, so after a restart unanswered requests are closed as
  `interrupted`; a late tap answers that nothing was approved.
- Set `auto_approve: true` on a target to approve its requests without
  asking (the old behavior); the config self-check warns about it. Hosts
  without a chat (SDK, `microclaw run`) deny the requests.
- The chat only sees what the agent asks. Agents with their own permission
  modes decide most actions themselves: the Claude Code adapter
  (`claude-agent-acp`) starts in Claude Code's `auto` mode when no
  `permissions.defaultMode` is set, so writes and fetches it judges safe
  never reach the chat. To have it ask for each one, set
  `{"permissions": {"defaultMode": "default"}}` in `.claude/settings.json`
  of the chat working directory (the run's workspace) or in the agent's
  user settings.

## Quick verification

Before testing ACP, make sure your config is valid:

```sh
microclaw doctor
```

If the Web control plane is enabled, also check `GET /api/v1/config/self_check`. It reports ACP warnings such as:

- invalid `subagents.acp.default_target`
- missing ACP worker commands on the host
- `auto_approve` being enabled on the selected target

Then start ACP:

```sh
microclaw acp
```

Recommended validation flow:

1. open a session from your ACP client
2. send a normal prompt and confirm you get a reply
3. send a second prompt in the same session and confirm context is preserved
4. start a long-running request, then issue `/stop`
5. reconnect and confirm the runtime still accepts new requests

For ACP-backed subagents, also validate:

1. run one `sessions_spawn` with `runtime="acp"`
2. if you use named workers, run one with `runtime_target`
3. inspect the run with `subagents_info` or `subagents_log`
4. focus the run, then continue it with `subagents_send` and confirm the target is preserved

## When not to use ACP mode

Use `microclaw start` instead if you want:

- Telegram / Discord / Slack / Feishu / webhook / Web adapters
- Web UI and Web operator APIs
- webhook-triggered automation endpoints

ACP mode is specifically the stdio server entry point.
