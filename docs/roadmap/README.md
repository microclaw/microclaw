# Roadmap documents — index

These files accumulate; without a status column a reader cannot tell a delivered
plan from an aspirational one. When an entry is marked `Active`, it is the only
current execution plan. Everything marked `Delivered` or `Superseded` is kept
for history — do not pick work from it without checking whether a newer active
plan exists first.

| Document | Status | Notes |
|---|---|---|
| [`coding-agent-orchestration-roadmap-cn.md`](./coding-agent-orchestration-roadmap-cn.md) | Active (rewritten 2026-12-03) | 1.5–1.7: MicroClaw drives external coding agents from chat. 1.5 daily-use fixes found in the 1.4 live tests, a real server install, sub-agent eval; 1.6 one external writer (per-target permission mode, worktree per run, diffs in chat, `/agents`, Claude Code only), 1.6.x Codex and steering; 1.7 parallel agents with ordered merge, review agent, tree budgets, run resume. Hierarchy, cloud agents and the Windows MXC sandbox wait for usage data. Research: [`../reports/coding-agent-orchestration-2026-12-cn.md`](../reports/coding-agent-orchestration-2026-12-cn.md). |
| [`personal-advisors-design-cn.md`](./personal-advisors-design-cn.md) | Design (not scheduled) | Personal advisor team: life planner as coordinator plus career, life chores, finance (budgeting only) and emotional support (not therapy); v1 as 5 Telegram bot accounts for the author's own use; memory as a shared "patient file" with shared / domain / sealed layers; similar products and compliance notes. |
| [`v1.4.0-plan-cn.md`](./v1.4.0-plan-cn.md) | Delivered (1.4.0) | 1.4: sub-agents and the main loop without artificial caps, alerts instead (burn rate, stall, loop); long-term memory store (default SQLite, optional Postgres + pgvector, memory MCP backend removed, no silent fallback, never auto-deleted, cross-channel identity); sandbox `auto` by default with per-call and per-chat opt-out; roles; chat approvals for external ACP agents. |
| [`inner-life-roadmap-cn.md`](./inner-life-roadmap-cn.md) | Delivered through 1.3.0 | Human-like MicroClaw after 1.1.2, revised by the claw landscape study ([`../reports/claw-landscape-2026-11-cn.md`](../reports/claw-landscape-2026-11-cn.md)): 1.1.3 real-model validation, AI disclosure and crisis handling, security sweep over six recurring bug classes; 1.2.0 narrowed dreaming (consolidation, open loops, dream log) with guardrails; 1.3.0 event-driven, silent-by-default proactivity; SDK push shipped in 1.3.0; OpenClaw/Hermes import dropped; cross-channel identity moved into the coding-agent roadmap. |
| [`inner-life-p1-plan-cn.md`](./inner-life-p1-plan-cn.md) | Delivered (1.1.2) | Persona layer P1: SOUL frontmatter, per-turn expression knobs, the bot's own mood, RAPPORT running jokes, `/persona`. |
| [`v1.1.0-plan-cn.md`](./v1.1.0-plan-cn.md) | Delivered (1.1.0) | 1.1: smarter (stable cross-turn prompt cache, memory transparency and `/memory`, compaction fact retention, replay eval set), cheaper and visible (usage footer, budgets, tokens-per-task), safer shared bots (per-sender tool policy, audit, sender-scoped memory). |
| [`v1.0.0-plan-cn.md`](./v1.0.0-plan-cn.md) | Delivered (1.0.0) | Breaking 1.0.0 for Server + SDK: one published crate `microclaw` (core, engine and sdk merged; Server package renamed `microclaw-server`), structured errors, real feature presets, custom tools; one inbound channel pipeline with capability declarations and a generic webhook channel; `/api/v1`, channel tiers, versioned config; release gates (scheduler failure notices, safe upgrade, Feishu parity, Windows in PR CI, provider matrix, SDK docs/tests); no 0.x feature releases in between: main goes straight to 1.0.0, with no release candidate. Research: [`../reports/server-sdk-research-2026-11-cn.md`](../reports/server-sdk-research-2026-11-cn.md). |
| [`v0.32.0-plan.md`](./v0.32.0-plan.md) | Merged, not released | MicroClaw Code (`mccode`), its desktop app and the Server's `/api/code/*` endpoints removed; the project continues as Server + SDK. The `mccode-*` plans and the Code proposal were deleted with it (see git history before 0.32.0). |
| [`v0.31.0-plan.md`](./v0.31.0-plan.md) | Delivered | MicroClaw Code 0.31 (N5–N7): private project memory with Claude Code / Codex import, Claude Code–compatible plugins (`mccode plugin …`), idle compaction before the prompt cache expires; desktop app M1 preview. |
| [`v0.30.0-plan.md`](./v0.30.0-plan.md) | Delivered | MicroClaw Code 0.30 (N1–N4): Ctrl+B and `/jobs`, `/rewind` of files and conversation, `model.roles.subagent` and project agents in `sessions_spawn` with a `tools` list, `permissions.reviewer: approve`. |
| [`v0.29.1-plan.md`](./v0.29.1-plan.md) | Delivered | `openai-codex` refreshes its OAuth token before every request and after a 401, instead of only at startup. |
| [`v0.29.0-plan.md`](./v0.29.0-plan.md) | Delivered | `/goal` in Zed and `mccode -p` with one shared loop (`--until`, `--rounds`); Zed gains `/btw`, `/check`, `/diff`, `/rewind`, `/status`, `/export`, `/init`. |
| [`v0.28.0-plan.md`](./v0.28.0-plan.md) | Delivered | Matrix channel and `microclaw-full` removed; SQLite 3.54 (RUSTSEC-2026-0459), `rmcp` 3.9 (RUSTSEC-2026-0462), `openssl` 0.10.82 (RUSTSEC-2026-0463). |
| [`v0.27.1-plan.md`](./v0.27.1-plan.md) | Delivered | Fixes from testing with Anthropic: prompt-cache tokens count as input, real model names only in the model pickers, and `mccode acp` approval titles, run errors and tool titles. |
| [`v0.27.0-plan.md`](./v0.27.0-plan.md) | Delivered | MicroClaw Code in Zed: a first-class `mccode acp` (modes, models, real diffs, permission cards, checks, thread history) and Zed-first website and docs. |
| [`v0.26.0-plan.md`](./v0.26.0-plan.md) | Delivered | MicroClaw Code as a separate product: `~/.mccode`, `MCCODE_*` variables only, no shared model configuration or environment with the Server, no compatibility shims. |
| [`v0.25.0-plan.md`](./v0.25.0-plan.md) | Delivered | MicroClaw Code interaction and configuration release (planned 0.24–0.26 in one): themeable TUI, queue vs steer, layered settings with allow/ask/deny rules, Claude-compatible hooks, approvals in chat channels, per-turn receipts, hunk review. |
| [`v0.23.1-plan.md`](./v0.23.1-plan.md) | Delivered | First real-model (DeepSeek) test pass over MicroClaw Code: approval resume, compaction on small windows, LSP, images, export, worktree hints. |
| [`v0.23.0-plan.md`](./v0.23.0-plan.md) | Delivered | Context engine, model-managed context and the 0.21–0.23 MicroClaw Code features in one release. |
| [`v0.20.0-plan.md`](./v0.20.0-plan.md) | Delivered | First MicroClaw Code (`mccode`) release: terminal coding agent, OS sandbox, verification, ACP/MCP, separate packages and install scripts. |
| [`v0.11.1-plan.md`](./v0.11.1-plan.md) | Delivered | Security patch: global `tool_policy.allow_tools` is a real allowlist with wildcards, the tool catalog is filtered by policy, and doctor / config check flag an empty policy. |
| [`v0.11.0-plan.md`](./v0.11.0-plan.md) | Delivered | Web UI dependency release: `@assistant-ui/react` 0.15 without the tap pin, tool-call cards with arguments, Playwright browser smoke test in CI. |
| [`v0.10.1-plan.md`](./v0.10.1-plan.md) | Delivered | Web UI hotfix: pin `@assistant-ui/tap` to 0.9.12 so the composer no longer crashes on the first keystroke (#517). |
| [`v0.9.0-plan.md`](./v0.9.0-plan.md) | Delivered | Dependency release shipped: matrix-sdk 0.19 with rustls TLS, rusqlite 0.40, Rust 1.96 toolchain. |
| [`v0.8.0-plan.md`](./v0.8.0-plan.md) | Delivered | Multi-user hardening release shipped: governance file guard for file tools, `write_memory` row dedup, Telegram partial-quote forwarding. |
| [`v0.7.0-plan.md`](./v0.7.0-plan.md) | Delivered | Prompt-cache stability release shipped: byte-stable prompt prefix, request-time turn context, and prompt-cache usage accounting. |
| [`next-direction-2026-08.md`](./next-direction-2026-08.md) | Superseded | Full-tree health review; open maintenance findings remain useful inputs to the active product direction. |
| [`db-decomposition-plan.md`](./db-decomposition-plan.md) | Delivered | Split `db.rs` (17k lines / 237 methods) into domain modules behind the same facade; shipped in 0.5.0. |
| [`v0.4.0-plan.md`](./v0.4.0-plan.md) | Delivered | v0.4.0 shipped 2026-08-07; exit criteria met, `v0.4-lts` branch cut. |
| [`v0.3.0-completion-and-v0.4.0-kickoff.md`](./v0.3.0-completion-and-v0.4.0-kickoff.md) | Delivered | Superseded by the v0.4.0 plan. |
| [`v0.3.0-self-improving-runtime.md`](./v0.3.0-self-improving-runtime.md) | Delivered | v0.3.0 workstream. |
| [`non-web-channel-progress-events-plan.md`](./non-web-channel-progress-events-plan.md) | Delivered | Shipped as the event tap + progress heartbeat. |
| [`feature-completion-pr-plan.md`](./feature-completion-pr-plan.md) | Delivered | Per-PR checklist still referenced by other docs. |
| [`feature-completion-tracking-board.md`](./feature-completion-tracking-board.md) | Reference | Standing per-PR checklist. |
| [`stability-usability-roadmap-2026-q3.md`](./stability-usability-roadmap-2026-q3.md) | Superseded | Folded into the v0.4.0 plan. |
| [`stability-tracking-board-2026-q1.md`](./stability-tracking-board-2026-q1.md) | Historical | Q1 2026 board. |
| [`durable-secure-runtime-2026-07.md`](./durable-secure-runtime-2026-07.md) | Historical | Design input to v0.4.0. |
| [`capability-deepening-2026-h2.md`](./capability-deepening-2026-h2.md) | Aspirational | Not scheduled; ideas only. |
| [`competitive-landscape-and-direction-2026-h2.md`](./competitive-landscape-and-direction-2026-h2.md) | Reference | Positioning, not a work plan. |
| [`competitive-intel-update-2026-08.md`](./competitive-intel-update-2026-08.md) | Reference | Latest competitive scan. |
| [`competitive-intel-update-2026-07.md`](./competitive-intel-update-2026-07.md) | Historical | Previous scan. |
| [`../roadmaps/sandbox-adoption-plan-2026-02.md`](../roadmaps/sandbox-adoption-plan-2026-02.md) | Delivered | Sandbox shipped; note the singular `roadmaps/` directory is legacy. |

## Conventions

- One `Active` document at a time. When a new plan opens, mark the previous one
  `Delivered` or `Superseded` in the same commit.
- The public-facing roadmap lives at [`site/docs/roadmap.md`](../../site/docs/roadmap.md).
  It is what visitors read, so it must not carry shipped work as future work.
