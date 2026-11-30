---
slug: /microclaw-1-0-back-to-the-core
title: "MicroClaw 1.0: Back to the Core"
authors: [microclaw]
tags: [release, architecture, runtime, rust]
description: "Why MicroClaw 1.0 drops the desktop apps and the MicroClaw Code coding agent, merges three SDK crates into one, and puts the effort back into what MicroClaw was built to be: an always-on agent that keeps getting smarter."
---

MicroClaw 1.0 is out. It is the first stable release, and it is smaller than the version before it.

Over the last year this project grew in several directions at once. 1.0 is the result of looking at where that effort actually went, keeping what worked, and removing what did not. This post explains the thinking behind it.

{/* truncate */}

## Two desktop apps that were not worth it

MicroClaw has had a desktop app twice. First there was MicroClaw Work, a signed and notarized macOS app. Later, MicroClaw Code got a GPUI desktop preview.

Neither earned its place. A desktop app looks like a natural next step for an agent, but it brings a lot with it: code signing, notarization, installers, a separate toolchain and lockfile, and a second user interface that has to keep up with every change in the engine. That work landed on a very small team, and the apps themselves were not that pleasant to use day to day. The places where people actually reached MicroClaw were a chat app and a browser.

So 1.0 has no desktop app. The built-in Web console stays, and it was rebuilt instead: four pages (Chat, Tasks, Channels & Model, System), designed for a phone first, with dark and light modes on the system colours. The bundle went from about 2 MB to under 500 KB. Opening `http://127.0.0.1:10961` on a laptop, or on a phone pointed at a NAS, is still the quickest way in.

## MicroClaw Code, and why it is gone

The bigger decision was MicroClaw Code (`mccode`), a terminal coding agent that shipped from 0.20 to 0.31. It had real strengths: an OS sandbox on by default, automatic verification after edits with failures handed back to the agent, LSP diagnostics, Zed integration over ACP. On paper it compared well.

In practice, it was not as good as Claude Code or Codex, and it was not going to be. Those tools ship almost every day, with large teams behind them. Every week spent catching up on their features was a week not spent on MicroClaw itself, and the download numbers said the same thing: a few dozen per release across all platforms, against several hundred for the Server.

MicroClaw Code is removed in 1.0: the binary, the desktop preview, the website pages and the installers, about sixty thousand lines in all. The work was not wasted, though. Much of what it needed went into the shared engine and stays there: workspace tool policies, checkpoints, the tool gate, the local OS sandbox, token-based context compaction, `apply_patch`, background commands. Server users and SDK users keep all of it.

## Back to the original idea

MicroClaw started as an agent that lives in your chat apps, remembers you, runs tasks on a schedule, and gets things done with tools. That is where 1.0 puts the effort, and most of it went into reliability rather than new features:

- **Channels share one pipeline.** Every message, from any channel, goes through the same inbound path: deduplication, commands, storage, the agent run, progress updates, approval buttons, delivery with retries. Channels declare what they can do, and the shared code does the rest. Feishu now has the same progress updates and approval buttons as Telegram. Six thin bridge adapters were replaced by one documented webhook channel.
- **Scheduled tasks never fail silently.** Every run ends in a recorded state. A failure posts a short notice in the chat, rate-limited so a broken task does not spam you. There is also a task kind that runs a command directly, with no model call and no tokens.
- **Upgrades are safe.** `microclaw upgrade --dry-run` shows what will change in your configuration and data before anything happens. The real upgrade takes a backup first, and `--rollback` restores it.
- **A stable API.** The HTTP API now lives under `/api/v1`, and later versions keep it compatible.

The next steps continue in the same direction: making MicroClaw smarter where it counts. That means better memory (knowing what it remembers and why), better use of context and the prompt cache, broader testing against the model providers people actually use, and an OS sandbox on Windows.

## One crate instead of three

The Rust SDK used to be three published crates: `microclaw-core`, `microclaw-engine` and `microclaw-sdk`. The split looked clean, but it had a cost. Every type that crossed a crate boundary became public, so three crates had to keep a stable API instead of one, and someone embedding MicroClaw had to understand how the three related.

In 1.0 there is one crate, [`microclaw`](https://crates.io/crates/microclaw):

```toml
[dependencies]
microclaw = "1"
```

The engine is now an internal module. The public API is only what the facade exposes, and it is checked for semver compatibility on every pull request. The presets remain features: `minimal` (protocol types only), `runtime`, `standard`, `full`. The old crate names now carry a short notice pointing to the new one.

The SDK also gained what it was missing most: you can register your own tools, configure everything in code without a YAML file, and get structured errors back. When a sandbox is requested but not available, `build()` returns an error instead of quietly running without one.

The rule behind all of this is simple: do not design for more than you need. Three crates were more structure than the project needed, and so were two desktop apps and a second product.

## What comes next

1.0 makes MicroClaw smaller so it can keep improving. The Server and the SDK will keep getting better, one careful step at a time, and that is where all the effort goes now.

If you are on 0.31, start with `microclaw upgrade --dry-run` and the [upgrade guide](/docs/upgrade-1.0). The full list of changes is in the [changelog](https://github.com/microclaw/microclaw/blob/main/CHANGELOG.md), and the release is on [GitHub](https://github.com/microclaw/microclaw/releases/tag/v1.0.0).
