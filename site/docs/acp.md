---
id: acp
title: "ACP: Server Mode and External Coding Agents"
sidebar_position: 8
---

MicroClaw can run as an Agent Client Protocol (ACP) server over stdio.

Use this mode when you want a local tool or editor integration to talk to MicroClaw as a sessioned chat runtime without going through Telegram, Discord, Slack, or the Web UI.

This page covers both uses of ACP: MicroClaw as an **ACP server** (`microclaw acp`), and external coding agents such as Claude Code run as **ACP sub-agents** through `sessions_spawn(runtime="acp")` (from [ACP-backed Subagents](#acp-backed-subagents) on). The two are independent.

## Start ACP mode

```sh
microclaw acp
```

The process stays attached to stdio and serves ACP until the client disconnects or the process exits.

## What ACP mode gives you

- One shared MicroClaw runtime behind ACP stdio transport
- Sessioned chat behavior, including resumed context by session key
- The same tool loop used by normal chat surfaces
- Cancelling the current run with ACP `session/cancel` or the `/stop` command
- Loading an earlier session with its history (`session/load`)
- A `plan` session mode (`session/set_mode`): read-only tools and a plan to approve, like `/plan` in a chat
- Chat commands such as `/status`, `/usage`, `/model`, `/skills`, `/reset`

## Typical use cases

- local editor or IDE integrations
- terminal agents that want a stdio chat backend
- thin local wrappers around the MicroClaw runtime

## Runtime behavior

- ACP mode uses the normal MicroClaw config file and provider setup
- conversations are persisted like other channels
- each ACP session is mapped into MicroClaw chat/session storage
- cancellation is supported through `session/cancel` and `/stop`
- there is no stable sender id, so memories written here are chat-wide and the session cannot be [linked](./identity-link.md) to other accounts

## ACP-backed Subagents

MicroClaw can also use ACP as an **external worker runtime** for subagents. This is separate from `microclaw acp`.

Enable it in config:

```yaml
subagents:
  acp:
    enabled: true
    command: npx
    args: ["-y", "@agentclientprotocol/claude-agent-acp"]
```

`command` must start a program that speaks ACP on stdio (an ACP adapter of the agent, not the agent's normal CLI).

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
        command: npx
        args: ["-y", "@agentclientprotocol/claude-agent-acp"]
        permission_mode: plan
      fast-fix:
        enabled: true
        command: npx
        args: ["-y", "@agentclientprotocol/claude-agent-acp"]
        permission_mode: default
        auto_approve: false
```

Selection rules:

- `runtime="acp"` uses `subagents.acp.default_target` when it is set
- otherwise it uses the inline `subagents.acp.command` worker when configured
- if neither exists and only one named target is enabled, that target is selected automatically
- if multiple named targets are enabled, pass `runtime_target`
- an explicit `runtime_target` always wins

Current behavior:

- the parent chat still uses the normal MicroClaw lifecycle (`sessions_spawn`, `subagents_list`, `subagents_info`, `subagents_kill`, `subagents_log`); when the run ends its result goes back to the main agent, which writes the reply
- each ACP run gets the chat working directory as its session workspace, or its own git worktree when the target has a `repo` (see below)
- like other sub-agents, a run has no step, token or time cap by default; a run with no progress for `subagents.stall_timeout_secs` (600) raises an alert and, after twice that long, is cancelled
- ACP file read/write and terminal methods are exposed to the external agent inside that workspace
- `subagents_send` steers a running ACP run (see [Steering](#steering-a-running-agent)); for a finished one it starts a continuation run with the same runtime and `runtime_target`
- `subagents_log` records ACP permission, plan, tool-call, file, and terminal events
- ACP permission requests go to the chat unless the target sets `auto_approve: true` (default `false`, see below)
- the external agent is not put in MicroClaw's shell sandbox by default: it brings its own, and nesting them often breaks it. Set `sandbox: true` on a target to run it under the OS sandbox anyway (the `sandbox.*` policy: write the working directory, temp and `sandbox.writable_roots`, credential directories hidden, network allowed so it can reach its model API). Inherited credential variables are withheld, so put the agent's API key in the target's `env` or `sandbox.credential_env_allowlist`, and add its own state directory (for example `~/.claude`) to `sandbox.writable_roots`. Without an OS sandbox on the machine such a target refuses to start
- stopping a run (`/stop`, `subagents_kill`, a stall) kills the agent's whole process tree: a process group on Unix, a Job Object with kill-on-close on Windows, so shells, test runners and language servers it started go too

### Permission requests in the chat

When the external agent asks permission (write a file, run a command), the
request goes to the chat that started the run:

- On channels with buttons (Telegram, Discord, Slack, Web) it arrives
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
  modes decide most actions themselves: the Claude Code adapter starts in
  Claude Code's `auto` mode, so writes and fetches it judges safe never
  reach the chat. Set `permission_mode: default` on the target to have it
  ask (see [Permission mode](#permission-mode)).

## Coding agents: one branch per run

From 1.6 an ACP target can be a coding agent that works on a git repository
while you manage it from the chat. Tested with Claude Code through
`@agentclientprotocol/claude-agent-acp` (the older package name
`@zed-industries/claude-agent-acp` is deprecated).

```yaml
subagents:
  progress_reports: true          # post what a running agent is doing
  acp:
    enabled: true
    default_target: claude
    targets:
      claude:
        enabled: true
        command: npx
        args: ["-y", "@agentclientprotocol/claude-agent-acp"]
        permission_mode: default  # the agent asks before it writes or runs a command
        repo: ~/code/my-project   # each run gets its own worktree and branch
        test_command: "cargo test"  # run after each merged branch
```

### Permission mode

`permission_mode` is the agent's own mode, by the id the agent reports. After
opening the session MicroClaw sets it with ACP `session/set_mode`. If the
agent does not offer that mode the run does not start, and the error lists
the modes it does offer.

| Agent | Modes | Starts in |
|---|---|---|
| Claude Code | `default`, `acceptEdits`, `plan`, `auto`, `bypassPermissions` | `auto` |
| Codex (`codex-acp`) | `read-only`, `auto`, `full-access` | the mode in your Codex config |

Without `permission_mode` the agent keeps its starting mode. Claude Code in
`auto` writes files and runs commands without asking, so the chat is never
asked; with `default` every file write and every command with side effects
arrives as a permission request (read-only commands such as `ls` or `git
status` do not). `microclaw doctor` and the config self-check warn about a
target without `permission_mode`.

Codex: the adapter accepts `session/set_mode`, but approvals after a mode
switch have not been tested by us yet. Treat a Codex target as experimental.

### Worktrees and file scope

With `repo` set, every run gets a git worktree under `<data_dir>/worktrees/`
on a new branch `microclaw/<id>`, cut from the repository's current HEAD. The
repository's own checkout is not touched until a branch is merged.

- `sessions_spawn(runtime="acp", files=[…])` declares what the run may change:
  files, directories or globs relative to the repository.
- Two runs may write at the same time only when their scopes do not overlap.
  A run without `files` claims the whole repository, so it runs alone.
- When a run ends, whatever the agent left uncommitted is committed on its
  branch (author "MicroClaw"). The result names the branch, the changed files
  and the line counts, and lists any file changed outside the scope.
- A run that changed nothing has its worktree and branch removed.
- With `subagents.acp.diff_in_chat` (default on) the branch, the change count
  and the diff (cut to `diff_max_lines`) are posted to the chat.

### /agents

| Command | What it does |
|---|---|
| `/agents` | Running agents with what each is doing, tokens used, and who waits for an approval; branches waiting to be merged; the last finished runs |
| `/agents diff <id>` | The branch's diff |
| `/agents merge [id…] [--force]` | Merge finished branches in the order given (all of them, oldest first, when no id is given) |
| `/agents tell <id> <text>` | Give a running agent a new instruction |
| `/agents stop <id>` | Stop a run |
| `/agents discard <id>` | Delete a finished branch and its worktree |

`<id>` is the short id `/agents` shows, a run id, or a label. Looking is open
to the chat; merge, tell, stop and discard are for operators and are written
to the audit log.

### Merging

`/agents merge` (and the `subagents_merge` tool, which is high-risk and needs
approval) merges on an integration branch in a separate worktree:

1. Each branch is merged in order (`git merge --no-ff`).
2. After each merge the target's `test_command` runs there (time limit
   `test_timeout_secs`, default 1800). If it fails, that merge is taken back
   out and the branch stays as it was.
3. A branch with a conflict is left out; so is a branch that changed files
   outside its scope, unless `--force`.
4. The repository's checked-out branch is fast-forwarded to the result only
   when it is clean and has not moved since the merge began. Otherwise it is
   left alone and the result stays on `microclaw/merge-<id>` for you to merge.

`test_command` is written by the operator in the config and runs on the host,
outside the shell sandbox. Without one, the report says no tests ran.

### Read-only review

`sessions_spawn(runtime="acp", read_only=true)` starts a run that may read and
analyse but not change anything; `review_of="<run>"` points it at a finished
run's worktree. The run uses `read_only_mode` (default: `permission_mode`),
every permission request is refused without asking the chat, and the agent
cannot write files through MicroClaw. A read-only run needs a mode in which
the agent asks before writing; without one it does not start.

### Steering a running agent

`/agents tell <id> <text>` or the `subagents_send` tool interrupts the agent's
current step (ACP `session/cancel`) and sends your text as the next prompt in
the same session, so the agent keeps its context. A permission request it was
waiting on is closed as refused.

### Tokens

The agent reports its token use when a turn ends; cache reads are not
counted. `/agents` shows the total per run. A `token_budget` on such a run is
checked at the end of the turn: a run over its budget is marked so in its
result, it is not cut off mid-turn.

### After a restart

The agent's process ends with MicroClaw. At the next start, a run that was
cut off is started again in the same worktree, with the agent's session
resumed (ACP `session/resume`, or `session/load`), and the chat is told. If
the session cannot be resumed, the run stays `interrupted`, what the agent had
written is committed on its branch, and the chat is told that too.
`subagents.acp.resume_after_restart: false` turns the resume off. Permission
requests from before the restart are closed; the resumed agent asks again.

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
4. send it a follow-up with `subagents_send` and confirm the target is preserved

## When not to use ACP mode

Use `microclaw start` instead if you want:

- Telegram / Discord / Slack / webhook / Web adapters
- Web UI and Web operator APIs

`microclaw acp` is specifically the stdio server entry point. ACP sub-agents work under `microclaw start`.
