# MicroClaw

<img src="icon.png" alt="MicroClaw logo" width="56" align="right" />

[English](README.md) · [简体中文](README_CN.md) · [हिन्दी](docs/i18n/README.hi.md) · [Español](docs/i18n/README.es.md) · [العربية](docs/i18n/README.ar.md) · [Français](docs/i18n/README.fr.md) · [বাংলা](docs/i18n/README.bn.md) · [Português](docs/i18n/README.pt.md) · [Bahasa Indonesia](docs/i18n/README.id.md) · [اردو](docs/i18n/README.ur.md)

> [!IMPORTANT]
> For production use, choose the [`stable`](https://github.com/microclaw/microclaw/tree/stable) branch. `main` moves quickly and may include breaking changes.

[![Website](https://img.shields.io/badge/Website-microclaw.org-blue)](https://microclaw.org)
[![Latest release](https://img.shields.io/github/v/release/microclaw/microclaw?label=release)](https://github.com/microclaw/microclaw/releases/latest)
[![Discord](https://img.shields.io/badge/Discord-Join-5865F2?logo=discord&logoColor=white)](https://discord.gg/eGzEaP6TzR)
[![Reddit](https://img.shields.io/badge/Reddit-r%2Fmicroclaw-FF4500?logo=reddit&logoColor=white)](https://www.reddit.com/r/microclaw/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

<p align="center">
  <img src="screenshots/headline.png" alt="MicroClaw" width="92%" />
</p>

<p align="center">
  <strong>One embeddable Rust agent core: a Server and an SDK.</strong><br />
  Run MicroClaw Server, or embed the same Agent Engine in your own Rust application.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#embed-microclaw-in-rust">Rust SDK</a> ·
  <a href="#why-microclaw">Why MicroClaw</a> ·
  <a href="#capabilities">Capabilities</a> ·
  <a href="#documentation">Documentation</a>
</p>

MicroClaw is a self-hosted Rust agent platform with two products that share one Agent Engine. **MicroClaw Server** (`microclaw`) runs continuously for chat channels, Web, APIs, scheduling, and automation. The **`microclaw` crate** (MicroClaw SDK) lets other Rust applications run the same channel-independent Agent Engine, tools, policy, memory, skills, and runtime events.

It is designed for work that lasts longer than one request: multi-step tool use, resumable sessions, durable delivery, persistent memory, scheduled tasks, and governed extensions all run in the same runtime.

| Entry point | Best for | Availability |
|---|---|---|
| MicroClaw Server | Always-on agents, chat channels, Web/API access, scheduled work, and remote automation | macOS, Linux, and Windows |
| `microclaw` crate (SDK) | Embedding the same Agent Engine, Skills, events, controls, and Workers in a Rust application | Rust 1.93+; `minimal`, `runtime`, `standard` (default), and `full` feature sets |

<p align="center">
  <img src="screenshots/screenshot1.png" alt="MicroClaw conversation view" width="45%" />
  &nbsp;&nbsp;
  <img src="screenshots/screenshot2.png" alt="MicroClaw management view" width="45%" />
</p>

## Quick start

Choose the path that matches what you are building:

| I want to… | Start here |
|---|---|
| Run an always-on agent service | Install MicroClaw Server below |
| Add agents to an existing Rust application | Follow the [SDK quickstart](site/docs/sdk-quickstart.md) |

Install MicroClaw Server on macOS or Linux:

```sh
curl -fsSL https://microclaw.org/install.sh | bash
```

On Windows PowerShell:

```powershell
iwr https://microclaw.org/install.ps1 -UseBasicParsing | iex
```

Configure and start:

```sh
microclaw doctor
microclaw setup
microclaw start
```

Then open [http://127.0.0.1:10961](http://127.0.0.1:10961).

The latest release is **v1.8.7** ([downloads](https://github.com/microclaw/microclaw/releases/tag/v1.8.7)): security fixes in `serde_json` (RUSTSEC-2026-0649, -0650, -0659), and AI/ML API as a model provider preset and `web_search` backend. 1.8.6: editing a file with Chinese (or other multi-byte) text no longer ends the turn with an error, a bug inside one tool is reported to the model instead of ending the turn, and weekly scheduled tasks use the standard cron weekday numbers (0 or 7 = Sunday, 1 = Monday). 1.8.5: scheduled tasks that duplicated themselves. A task is now listed while it runs, so a run no longer takes its own task for missing and schedules a second copy; a pause or cancel made during a run stays, and resuming a running task no longer starts it twice. 1.8.3: replies that went missing. A final reply is no longer dropped after `send_message` sent a first message, two turns no longer run in one chat at the same time, a reply that could not be delivered is reported instead of lost, generated skills with a `:` in the description load again, and `microclaw gateway restart` works on a running macOS service. 1.8.2: fixes from checking every documentation page against the code. Discord shows image attachments to the model, a mention in a Telegram photo caption counts, Slack keeps channel talk for catch-up, `allowed_channels` no longer drops direct messages, and `bash` gets its intended 120 s default. 1.8.1: a reply is no longer lost when the bot also sends a file in the same turn (found in a live Telegram group test). 1.8.0 removed the Feishu / Lark channel (`microclaw upgrade --dry-run` prints the webhook account that replaces it), so MicroClaw talks to Telegram, Discord, Slack, the Web console and the generic webhook channel; Slack file sending works again (Slack retired the old upload call), and setup checks both Slack tokens and names missing scopes. 1.7.1 made setup check a Discord bot beyond its token (Message Content Intent, an invite link when it is in no server, the owner's user id) and `microclaw setup --yes` can turn Discord on. 1.7.0 rebuilt `microclaw setup` as a short conversation: it asks which model and where you want to chat, checks each answer against the real service, makes you the bot's owner when you send it one Telegram message, and edits an existing config in place when run again; the bot then asks in its first private chat what it should be called and how it should talk; `microclaw setup --yes` does the same from flags ([docs](https://microclaw.org/docs/setup)). 1.6 brought external coding agents (Claude Code) managed from the chat, each run on its own git branch with the agent's permission mode set by MicroClaw; several agents in parallel with declared file scopes; `/agents` to see, steer, stop and merge them, with tests after each merge; read-only review runs; and runs that resume after a restart ([docs](https://microclaw.org/docs/acp)). 1.5 brought notices, approval prompts and the `/stop` reply follow each chat's language; the Stop button on an alert leaves a record in the chat; a model can no longer approve its own high-risk tool call; Linux binaries run on Debian 12 and Ubuntu 22.04; and two new release checks (`microclaw eval subagent`, an install check on fresh Linux machines). 1.4 brought long-term memory in one store, SQLite or Postgres with pgvector, that queues writes instead of losing them and never deletes on its own (`microclaw memory migrate`); `/link` so one person's accounts on several channels share their memory; roles such as a life assistant, study buddy and writing partner (`/role`); external coding agents (ACP) that ask the chat before they act; sub-agents without artificial caps, watched by alerts; and the shell sandbox on by default. 1.3.0 was the SDK release: token and cost budgets for embedded agents (`MicroClawBuilder::budget`, `ErrorKind::BudgetExceeded`), an [end-to-end example](https://microclaw.org/docs/sdk-governed-agent) of a governed agent in a Rust program with offline tests, `microclaw skill validate` for the Agent Skills spec, and a [comparison with ZeroClaw](https://microclaw.org/docs/sdk-vs-zeroclaw) as a library; the legacy `interjection` / `idle_checkin` loops are gone. 1.2.6 came from the bot's first live run as a Telegram group admin: a group question nobody answers gets a second look after ten minutes, watches no longer fire on the message that set them up and are not rate limited, proactive replies use the chat's language, command replies come in Chinese or English, and the bot is told when the model behind a chat changed. 1.2.5 came from a few hours on a real Telegram bot and every eval suite on Claude as well as DeepSeek: commands now work in Telegram groups (the `@botname` suffix), a startup warning explains BotFather privacy mode, dreams see the bot's own replies and no longer mix up loops, proactive turns cost about half as much, and a live-eval workflow ([results](https://microclaw.org/docs/eval)). 1.2.3 measured the persona: `microclaw eval persona` replays four 40-turn conversations with the persona on and off and has a judge model score drift, flattery and a blind comparison (on DeepSeek: no drift, no false claim flattered, much less annoying and as human-like as the plain prompt, [results](https://microclaw.org/docs/eval#the-persona-suite)), plus two small fixes to the self-reflection safety line. 1.2.2 was the first live runs of the 1.2 inner life against a real model and the fixes they called for: due reminders now actually fire (the motive check gets the clock), dreams no longer re-add the same open loops, the crisis reply never makes up a hotline number, and two new eval suites (`microclaw eval dream`, `microclaw eval proactive`, [results](https://microclaw.org/docs/eval)). 1.2.1 was a security patch for the `browser` tool and Feishu upload paths. 1.2.0 added a governed inner life: opt-in dreaming that tidies memory while a chat is quiet (guardrailed, logged, undoable), an agenda of things the bot means to do, and opt-in proactive turns behind a cheap motive check and a per-chat cost cap (`/dream`, `/agenda`, `/proactive`, [docs](https://microclaw.org/docs/inner-life)). It also adds AI disclosure and crisis handling above the persona, and fixes ten issues from a security sweep. 1.1.2 added the persona layer: optional `persona:` frontmatter in `SOUL.md`, per-turn variation in how replies sound, an opt-in mood of the bot's own and running jokes it remembers (`/persona`, [docs](https://microclaw.org/docs/persona)). 1.1.1 was a patch on 1.1.0 from live channel testing: per-chat timezones for reminders, sub-agent results that come back through the main agent, an immediate notice when you write during a running task, bounded waits, approval lists that cover every bot account, and a tighter local sandbox. It also removes the Weixin and IRC channels: `microclaw upgrade --dry-run` prints the webhook account that replaces them. 1.1.0 made the always-on agent smarter, cheaper and safer to share: a stable cross-turn prompt cache, memories you can inspect, fix and forget with `/memory`, sender-scoped memories in group chats, an optional usage footer and budgets, operator lists and a tool-call audit trail. The Rust library is [`microclaw`](https://crates.io/crates/microclaw) 1.8.6. Coming from 0.31, read the [upgrade guide](https://microclaw.org/docs/upgrade-1.0). See the [changelog](CHANGELOG.md).

For Homebrew, Docker, source builds, Linux compatibility, upgrades, and service installation, see the [getting-started guide](docs/getting-started.md).

## Why MicroClaw

- **One core, two products.** Server and SDK applications share the same Agent Engine, provider layer, tools, memory, policy, and recovery model.
- **An embeddable Rust SDK.** Applications can use stable Agent, Run, event, control, and Worker contracts without depending on Server, Web, channel, or desktop UI code.
- **Execution that can continue.** Sessions, safe tool boundaries, scheduled work, and outbound delivery survive process restarts.
- **Provider freedom.** Use native Anthropic or a broad set of OpenAI-compatible and local providers through one internal message model.
- **Extensible by design.** Add skills, MCP servers, plugins, hooks, tools, or channel adapters without replacing the core runtime.
- **Operable on modest infrastructure.** A Rust service and embedded SQLite keep deployment straightforward; no separate vector database or service mesh is required.
- **Safety is part of execution.** Tool risk gates, scoped grants, egress controls, sandboxing, redaction, and audit trails use shared enforcement points.

### Reliability you can verify

| When this happens | MicroClaw's guarantee | Check it with |
|---|---|---|
| A reply exceeds a channel limit | The reply is accepted durably, split into ordered chunks, and retried without losing boundary bytes | `microclaw doctor delivery` |
| The process stops between model and tool steps | A provider-neutral checkpoint resumes completed work without replaying finished tool results | `/status` or Web Governance |
| A write-capable tool is interrupted | Recovery stops at uncertain side effects and asks for verification instead of blindly replaying the call | Recovery audit events |
| A channel is unavailable | Task completion and message delivery remain separate, so the result can stay queued for retry | Task history and delivery diagnostics |

Read the [durable coworker guide](docs/operations/durable-coworker.md) and [reliability proof report](docs/reports/reliability-differentiation-2026-07.md) for the concrete recovery model. Every release publishes a machine-readable [reliability scorecard](docs/reports/reliability/README.md) as a release asset — reproduce it locally with `scripts/ci/reliability_scorecard.sh`.

## How it works

Every message follows the same flow:

1. Resume session state and load relevant memory, skills, and runtime context.
2. Call the selected model using provider-neutral messages and tool definitions.
3. Execute tools through shared guardrails, hooks, and authorization checks.
4. Continue until completion, then persist the turn and deliver the result durably.

<p align="center">
  <img src="docs/assets/readme/microclaw-architecture.svg" alt="MicroClaw architecture overview" width="96%" />
</p>

Server channel adapters translate ingress and delivery events only. Embedded applications consume the same runtime events through the `microclaw` crate. Neither carries a separate agent loop or provider implementation.

## Embed MicroClaw in Rust

The `microclaw` crate exposes the shared run lifecycle to other Rust applications. Its default
`standard` feature set contains the Agent Engine with Skills, tools, MCP, memory, hooks, Subagents,
and Local Worker support without pulling in the Server, Web console, or concrete channel adapters.

```toml
[dependencies]
microclaw = { version = "1.8.7" }
```

```rust
use microclaw::MicroClaw;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let microclaw = MicroClaw::builder()
        .provider("openai")
        .model("gpt-5")
        .api_key(std::env::var("OPENAI_API_KEY")?)
        .data_dir("./agent-data")
        .build()
        .await?;
    let result = microclaw.agent("assistant").build()?.run("Plan this task").result().await?;
    println!("{}", result.final_text);
    Ok(())
}
```

`MicroClaw::builder()` configures everything in code (no file, no environment variable);
`MicroClaw::builder_from_config_file` starts from a YAML configuration. Register your own tools with
`Tool::builder`, inspect the Skill catalog, build an Agent with selected Skills, and consume ordered
runtime events plus the terminal `RunResult`. See the compiling
[examples](crates/microclaw/examples) and
the [SDK quickstart](site/docs/sdk-quickstart.md), [concept guide](site/docs/sdk-concepts.md),
[custom tools guide](site/docs/sdk-tools.md), [Skills guide](site/docs/sdk-skills.md), and
[Worker guide](site/docs/sdk-workers.md). From 1.0.0 the library is published on crates.io as the single crate `microclaw`; the 0.x crates `microclaw-core`, `microclaw-engine`, and `microclaw-sdk` (last released at `0.31.0`) are deprecated in favour of it ([migration list](site/docs/embedding-rust.md#migrating-from-microclaw-sdk-031)).

## Capabilities

| Area | What is included | Go deeper |
|---|---|---|
| Agent execution | Multi-step tools, parallel read-only waves, planning, progress updates, completion contracts, and subagents | [Tool catalog](docs/generated/tools.md), [completion contracts](docs/completion-contracts.md) |
| Continuity | Resumable sessions, context compaction, checkpoints, durable outbound delivery, scheduling, and cancellation | [Concurrency](docs/operations/concurrency-and-responsiveness.md), [task lifecycle](docs/scheduled-task-lifecycle.md) |
| Memory and learning | A memory store in SQLite or Postgres + pgvector (queued writes when it is down, `memory migrate` between them), semantic recall, temporal knowledge graph, accounts linked across channels with `/link`, experience evidence, and governed skill evolution | [Long-horizon learning](docs/long-horizon-learning.md), [Learning Foundry](docs/learning-foundry.md) |
| Extension | Skills, manifest plugins, hooks, MCP, ClawHub, A2A, ACP, and switchable roles (`/role`: life assistant, study buddy, writing partner, or your own) | [Plugins](docs/plugins/overview.md), [MCP](docs/integrations/mcp.md), [ClawHub](docs/clawhub/overview.md), [A2A](docs/a2a.md) |
| Interfaces | Rust SDK, local Web UI, HTTP/SSE/WebSocket APIs, chat adapters, and agent protocols | [SDK](crates/microclaw/README.md), [Web UI](docs/operations/web-ui.md), [HTTP triggers](docs/operations/http-hook-trigger.md), [ACP](docs/operations/acp-stdio.md) |
| Safety and operations | Tool approvals, external coding agents' permission requests answered with chat buttons, scoped capability grants, shell sandbox on by default (Seatbelt, bubblewrap/Landlock, or Docker), watchdog alerts, egress policy, secret redaction, metrics, traces, and diagnostics | [Execution model](docs/security/execution-model.md), [secure runtime](docs/security/secure-runtime.md), [runbook](docs/operations/runbook.md) |

### Channels and providers

Supported channels: Telegram, Discord, Slack, Web, and a generic webhook channel for any other platform (including Weixin and IRC, removed as native channels in 1.1.1) through a small bridge. What each channel can do is in the [capability matrix](docs/generated/channel-capabilities.md).

Anthropic has a native provider path. OpenAI, OpenAI Codex, OpenRouter, Ollama, Google, DeepSeek, local servers, and many other services use the shared OpenAI-compatible path. The [generated provider matrix](docs/generated/provider-matrix.md) is the source of truth for current IDs, protocols, defaults, and models.

## Install options

| Method | Best for | Command or guide |
|---|---|---|
| Installer | Fastest macOS/Linux setup | `curl -fsSL https://microclaw.org/install.sh \| bash` |
| PowerShell | Fastest Windows setup | `iwr https://microclaw.org/install.ps1 -UseBasicParsing \| iex` |
| Homebrew | Managed macOS upgrades | `brew tap microclaw/tap && brew install microclaw` |
| Container | Isolated deployment | `ghcr.io/microclaw/microclaw:latest` |
| Source | Development or custom features | `cargo build --release` |

The prebuilt Linux binary has glibc and OpenSSL requirements. Read [Getting started](docs/getting-started.md) before installing on an older distribution.

MicroClaw Server is supported on macOS, Linux, and Windows.

## Documentation

Start with the [documentation map](docs/README.md). It separates everyday use, extension, operations, security, architecture, and contributor material so this page can remain a focused project entry point.

| Need | Canonical source |
|---|---|
| Install, configure, and run | [Getting started](docs/getting-started.md) |
| Embed the Agent Engine in Rust | [SDK guide](crates/microclaw/README.md) and [compiling examples](crates/microclaw/examples) |
| Publish the Rust SDK crates | [Rust SDK release runbook](docs/operations/rust-sdk-release.md) |
| Browse examples | [Cookbook](docs/cookbook.md) |
| See every built-in tool | [Generated tool catalog](docs/generated/tools.md) |
| Review config defaults | [Generated config defaults](docs/generated/config-defaults.md) and [`microclaw.config.example.yaml`](microclaw.config.example.yaml) |
| Operate the runtime | [Operations runbook](docs/operations/runbook.md) |
| Deploy the secure runtime | [Security guide](docs/security/secure-runtime.md) |
| Build or contribute | [Development guide](DEVELOP.md) and [contribution guide](CONTRIBUTING.md) |
| Test changes | [Test guide](TEST.md) |
| Review releases | [Changelog](CHANGELOG.md), [upgrading from 0.31 to 1.0](site/docs/upgrade-1.0.md) and [upgrade guide](docs/releases/upgrade-guide.md) |

Localized README files cover the project overview and quick start. The English technical documentation remains the canonical source so commands and configuration facts have one maintainable home. See the [translation policy](docs/i18n/README.md).

## Community and contributing

Questions and ideas are welcome on [Discord](https://discord.gg/eGzEaP6TzR) and [Reddit](https://www.reddit.com/r/microclaw/). For bugs and code changes, read [CONTRIBUTING.md](CONTRIBUTING.md) before opening an issue or pull request. Security reports should follow [SECURITY.md](SECURITY.md).

## Star history

[![Star History Chart](https://star-history.dera.page/svg?repos=microclaw/microclaw&type=Date)](https://star-history.dera.page/#microclaw/microclaw&Date)

## Contributors

Thanks to everyone who has contributed to MicroClaw.

[![Contributors](https://contrib.rocks/image?repo=microclaw/microclaw)](https://github.com/microclaw/microclaw/graphs/contributors)

## License

[MIT](LICENSE)
