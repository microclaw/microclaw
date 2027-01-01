---
id: sdk-workspace
title: Workspaces, sandbox, and checkpoints
description: Point a MicroClaw agent at a project directory, confine its shell commands with the OS sandbox, undo its changes with checkpoints, and add plugin sources.
---

# Workspaces, sandbox, and checkpoints

By default an embedded agent works in a private directory under the data
directory, one sub-directory per session. To let it work on a project, give it
a workspace.

## The `workspace` preset

`MicroClawBuilder::workspace(path)` is a preset for coding work. It is exactly
the nine calls in this table; each can be made on its own, and a setter called
after `workspace` overrides the preset.

| Setting | Chat default | `workspace(path)` | Setter |
|---|---|---|---|
| Working directory | `<data dir>/working_dir` | `path` | `working_dir(path)` |
| Layout | one sub-directory per session | sessions work directly in `path` | `working_dir_layout(WorkingDirLayout::Direct)` |
| Checkpoints | off | on | `checkpoints(true)` |
| Compaction trigger | 40 stored messages | token budget of the context window | `max_session_messages(0)` |
| Verbatim tail kept by compaction | last 20 messages | last 24,000 tokens | `compact_keep_recent_tokens(24_000)` |
| Tool result shown in full up to | 4,000 characters | 60,000 characters | `tool_result_limit(ToolResultLimit::workspace())` |
| `explore` tool (read-only helper agent) | off | on | `explore_tool(true)` |
| Context budget hint in each request | off | on | `context_budget_hint(true)` |
| Foreground commands can be moved to the background | no | yes | `detachable_commands(true)` |

`workspace` does not change approvals, sub-agent access or the shell sandbox.
Choose those explicitly:

```rust
use microclaw::{ApprovalMode, MicroClaw, ShellSandbox, SubagentAccess};

let microclaw = MicroClaw::builder()
    .provider("anthropic")
    .model("claude-sonnet-4-5")
    .api_key(api_key)
    .data_dir("./agent-data")
    .workspace("/path/to/project")
    .shell_sandbox(ShellSandbox::workspace_write())
    .approvals(ApprovalMode::HighRisk)
    .subagents(SubagentAccess::ReadOnly)
    .build()
    .await?;
```

`SubagentAccess::ReadOnly` keeps all writes with the main agent: sub-agents
may read, search and report only.

## Shell sandbox

`shell_sandbox(ShellSandbox::workspace_write())` runs the agent's shell
commands under the operating system's sandbox:

| Platform | Backend | Notes |
|---|---|---|
| macOS | Seatbelt (`sandbox-exec`) | |
| Linux | bubblewrap (`bwrap`) | probed by running it once |
| Linux without bubblewrap | Landlock | confines writes; cannot hide directories from reads |
| Windows | none | a configuration file can select MXC (`sandbox.backend: mxc`); when it cannot run, commands are refused and `sandbox_backend()` reports `None` |

Sandboxed commands may read the machine except credential directories
(`~/.ssh`, `~/.aws`, `~/.microclaw`, …) and write only the working directory,
the temp directory, common tool caches, and directories added with
`.writable_root(path)`. Network access is off unless `.network(true)`.

**A requested sandbox is never dropped silently.** When the machine has no
working OS sandbox, `build()` fails with `Error::SandboxUnavailable`. Decide
in your code what to do:

```rust
use microclaw::{available_sandbox, Error, SandboxBackend};

match builder.shell_sandbox(ShellSandbox::workspace_write()).build().await {
    Ok(microclaw) => {
        // What is actually confining commands right now:
        assert_ne!(microclaw.sandbox_backend()?, SandboxBackend::None);
    }
    Err(Error::SandboxUnavailable { reason, .. }) => {
        eprintln!("no sandbox: {reason}");
    }
    Err(other) => return Err(other.into()),
}
```

- `available_sandbox()` tells you before building what this machine offers.
- `allow_unsandboxed_fallback(true)` is the explicit opt-in to run commands on
  the host when no sandbox is available. `sandbox_backend()` then reports
  `SandboxBackend::None`.
- `ShellSandbox::off()` (the default) runs commands on the host.

Running commands in the background (`run_in_background`) is available when the
sandbox is off or is the OS sandbox.

## Checkpoints

With checkpoints on, the engine snapshots the working directory at the start
of every turn into a shadow git repository under the data directory. The
project's own `.git` is not touched; `git` must be on `PATH`.

```rust
// A named snapshot of the current state.
let before = microclaw.checkpoint("refactor", "before the agent").await?;

agent.run_in_session("refactor", "Rename the config module.").result().await?;

for checkpoint in microclaw.checkpoints("refactor", 10).await? {
    println!("{} {} {}", checkpoint.commit, checkpoint.timestamp, checkpoint.label);
}

// Undo. The state being replaced is checkpointed first and returned,
// so the restore can itself be undone.
if let Some(before) = before {
    let redo = microclaw.restore_checkpoint("refactor", &before.commit).await?;
}
```

During a run, `RuntimeEvent::CheckpointCreated` reports automatic snapshots and
`RuntimeEvent::FileDiff` reports each file change with a unified diff. Calling
a checkpoint method while checkpoints are off fails with
`Error::InvalidRequest`. Checkpoints restore files, not the conversation; pair
them with [`rewind_session`](./sdk-sessions#rewind) to undo both.

## Background commands

A shell command the agent starts with `run_in_background` keeps running after
the run that started it. List, read and stop such jobs per session:

```rust
for job in microclaw.background_jobs("dev")? {
    println!("{} {} exit={:?}", job.id, job.command, job.exit_code);
    let tail = microclaw.background_job_output("dev", &job.id, 4096)?;
    if job.exit_code.is_none() {
        microclaw.kill_background_job("dev", &job.id).await?;
    }
}
```

With `detachable_commands(true)` (part of the `workspace` preset),
`background_running_commands(session)` moves the commands a session is running
in the foreground to the background while the run is in progress, for a UI's
"continue in background" button. The agent is told the job ids and carries on.
Background jobs belong to the runtime: they are stopped when it is dropped.

## Plugin sources

`plugin_sources` adds agent definitions, Skills and MCP configuration files
that ship with your application or its plugins:

```rust
use microclaw::PluginSources;

let microclaw = MicroClaw::builder()
    /* … */
    .plugin_sources(
        PluginSources::new()
            .skills_dir("./plugins/release/skills")
            .agents_dir("./plugins/release/agents")
            .mcp_config("./plugins/release/mcp.json"),
    )
    .build()
    .await?;
```

- A Skills directory holds one sub-directory with a `SKILL.md` per Skill. The
  Skills appear in `microclaw.skills()` and can be selected with
  `AgentBuilder::skill`.
- An agents directory holds `<name>.md` definitions for the `explore` tool.
- An MCP file uses the `mcp.json` format; its servers are connected at build
  time.

Earlier sources win on a name clash, and the engine's own agents and Skills
win over all of them. Only pass sources you trust: an MCP server is a command
that runs on this machine.

Examples:
[`workspace_sandbox.rs`](https://github.com/microclaw/microclaw/blob/main/crates/microclaw/examples/workspace_sandbox.rs),
[`checkpoints.rs`](https://github.com/microclaw/microclaw/blob/main/crates/microclaw/examples/checkpoints.rs).
