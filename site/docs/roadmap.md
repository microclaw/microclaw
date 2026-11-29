---
id: roadmap
title: Project Direction
sidebar_position: 15
---

# Project direction

MicroClaw develops around a small set of durable priorities instead of promising a fixed feature calendar.

## Current baseline

MicroClaw ships two products on one execution model. MicroClaw Server is the supported cross-platform, deployable Agent Runtime. The `microclaw` crate (MicroClaw SDK) embeds the same Agent Engine in other Rust applications. MicroClaw Code (`mccode`), the terminal coding agent shipped from 0.20 to 0.31, was removed on `main` after 0.31.0 so that work goes into these two.

## Active priorities

- Keep the SDK a stable way to embed the engine: semver-checked public
  crates, documented presets, and the workspace features built for coding
  hosts (workspace tools, checkpoints, tool gate, local OS sandbox,
  token-based compaction).
- Preserve Server support, channels, APIs, scheduling, Web management,
  security boundaries, and recovery on macOS, Linux, and Windows.
- Close the Windows gap: an OS sandbox for shell commands on Windows.
- Keep Server and SDK applications on one provider-neutral Agent Engine.

## Design constraints

MicroClaw does not pursue channel count for its own sake, require a vector database as a core dependency, or allow extensions to bypass runtime governance. New work should strengthen the shared runtime rather than introduce channel-specific agent loops.

The next release line is a breaking **1.0.0**; its scope, release gates and the
stability promises that follow are in the
[1.0.0 plan](https://github.com/microclaw/microclaw/blob/main/docs/roadmap/v1.0.0-plan-cn.md).
Release plans and delivery records are indexed in
[docs/roadmap](https://github.com/microclaw/microclaw/blob/main/docs/roadmap/README.md).
Shipped behavior is documented in the main guides and
[release notes](https://github.com/microclaw/microclaw/releases).
