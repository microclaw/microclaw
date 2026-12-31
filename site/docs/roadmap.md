---
id: roadmap
title: Project Direction
sidebar_position: 15
---

# Project direction

MicroClaw develops around a small set of durable priorities instead of promising a fixed feature calendar.

## Current baseline

MicroClaw ships two products on one execution model. MicroClaw Server is the deployable Agent Runtime for macOS, Linux and Windows, with five channels: Telegram, Discord, Slack, the built-in Web console and a generic webhook channel. The `microclaw` crate (MicroClaw SDK) embeds the same Agent Engine in other Rust applications; it is the one published crate and has followed semantic versioning since 1.0.0. The current release is 1.8.1.

Removed along the way, so that work goes into these two products: MicroClaw Code (`mccode`) and its desktop app (shipped 0.20 to 0.31, removed before 1.0.0), the Matrix channel and the `microclaw-full` build (0.28.0), the Weixin and IRC channels (1.1.1), and the Feishu / Lark channel (1.8.0). The generic webhook channel is the way to connect a platform that has no built-in adapter.

## Active priorities

- Keep the SDK a stable way to embed the engine: a semver-checked public
  API, documented feature presets, and the workspace features built for coding
  hosts (workspace tools, checkpoints, tool gate, local OS sandbox,
  token-based compaction).
- Preserve Server support, channels, APIs, scheduling, Web management,
  security boundaries, and recovery on macOS, Linux, and Windows.
- Drive external coding agents from chat (ACP sub-agents in their own git
  worktrees, with approvals, steering and merge). The first parts shipped in
  1.5 to 1.7; it is still the active plan in `docs/roadmap`.
- Close the Windows gap: shell commands on Windows have an OS sandbox only with
  the separate MXC opt-in (`sandbox.backend: mxc`).
- Keep Server and SDK applications on one provider-neutral Agent Engine.

## Design constraints

MicroClaw does not pursue channel count for its own sake, require a vector database as a core dependency, or allow extensions to bypass runtime governance. New work should strengthen the shared runtime rather than introduce channel-specific agent loops.

Release plans and delivery records, each marked active, delivered or
superseded, are indexed in
[docs/roadmap](https://github.com/microclaw/microclaw/blob/main/docs/roadmap/README.md).
Shipped behavior is documented in the main guides, the
[changelog](https://github.com/microclaw/microclaw/blob/main/CHANGELOG.md) and the
[release notes](https://github.com/microclaw/microclaw/releases).
