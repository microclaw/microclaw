---
id: architecture-context
title: Architecture - Context Lifecycle
sidebar_position: 10
---

Context quality determines agent quality. MicroClaw uses layered context management to keep long conversations useful and bounded.

## Context layers

- **Live turn context:** latest user input + immediate tool outputs.
- **Session history:** persisted conversation blocks (including tool_use/tool_result).
- **Compacted summary context:** when session grows beyond threshold.
- **Memory documents:** `AGENTS.md` / `USER.md` text at global, bot, chat and user scope (written by the `write_memory` tool; stored as `memory_documents` rows in the memory store).
- **Structured memories:** rows in the `memories` table, extracted by the background Reflector or saved on an explicit "remember". In a shared chat a turn sees only chat-wide memories and those owned by the member it answers.

## Lifecycle

```mermaid
flowchart TB
  sessions[("sessions table")] --> load["Load saved messages"]
  messages[("messages table")] --> append["Append user messages newer than<br/>the session's updated_at"]
  load --> append
  memory[("memory store")] --> prompt["Build the system prompt:<br/>memory documents + recalled memories"]
  append --> prompt
  prompt --> compact["Compact if over the token budget<br/>or max_session_messages"]
  compact --> loop["Tool loop: provider call and tool execution<br/>(may compact again under context pressure or on overflow)"]
  loop --> save["Save messages (images stripped)"]
  save --> sessions
```

1. Load the session from the `sessions` table when one exists (`run_agent_turn` in `crates/microclaw/src/engine/agent_engine.rs`).
2. Append user messages stored since the session's `updated_at`.
3. Inject memory context: memory documents (`AGENTS.md`) and structured memories from the memory store.
4. Compact older messages when the conversation is over the model's token budget, or over `max_session_messages` (default `40`; `0` turns the count trigger off).
5. Run the tool loop, then persist the updated session.

Structured memory injection is budgeted by `memory_token_budget` (default `1500`, estimated as `content.len()/4 + 10` per memory). When budget is hit, remaining rows are omitted and a summary suffix is appended.

## Background Reflector

Runs independently of the main chat loop every `reflector_interval_mins` (default 15 min). For each chat it tracks a cursor in `memory_reflector_state`, processes only unseen messages, calls the LLM to extract structured facts, validates categories, deduplicates, and persists to the `memories` table. This decouples memory extraction from model attention while avoiding repeated scans.

Dedup mode:

- semantic mode: `sqlite-vec` cargo feature (on by default in the Server) + a configured embedding provider
- fallback mode: Jaccard similarity

See [Memory System](./memory) for details.

## Compaction strategy

Before each model call the conversation is measured against the model's
context window (`context_window.rs`: known models by name,
`model_context_window(s)` overrides, the reply reserve subtracted). Compaction
starts at `context_pressure_compact_pct` (at most 90%) of that budget, when a
chat exceeds `max_session_messages`, or after a provider "context length
exceeded" error, and runs in stages:

1. **Prune** (no model call): older tool outputs are replaced by a one-line
   stub naming the call; the newest `prune_protect_tokens` of tool output stay,
   and pruning only happens when it frees at least `prune_minimum_tokens`, so
   the provider's prompt cache is not invalidated for small gains. A
   `read_file` result superseded by a later read of the same file is always
   replaced. Spilled outputs keep their `fetch_artifact` id.
2. **Summarize**: if still over budget, older history (everything before the
   kept tail of `compact_keep_recent` messages or `compact_keep_recent_tokens`
   tokens, always starting on a plain user message) is summarized into fixed
   sections: goal and constraints, decisions, files and state, errors and
   fixes, plan, verification, next step. The previous summary is updated
   incrementally; long histories are summarized in chunks.
3. **Re-inject**: the summary message also carries the user's own earlier
   messages verbatim and the files changed, so constraints survive.
4. **Fallback**: if the summarizer fails, a mechanical digest (earlier
   summary, user requests, files changed, last commands) replaces the history
   instead of dropping it. A turn stops compacting after two attempts that
   cannot reduce further.

Every compaction archives the full conversation first and emits a
`context_compacted` runtime event. Images are stripped before session
persistence.

## Structured-memory retrieval modes

At prompt build time, structured memories are ordered by:

- semantic KNN (`sqlite-vec` on SQLite, pgvector on Postgres, plus a configured embedding provider)
- fallback keyword relevance scoring (CJK-aware tokenizer) with recency tie-break

If the memory store is unreachable, recall is skipped for the turn and the
reply goes on without recalled memories (see [Memory](memory.md#memory-store)).

## Sub-agent inheritance and isolation

- Sub-agent runs use a restricted tool registry via `ToolRegistry::new_sub_agent`.
- Session-native async runs are created with `sessions_spawn` and managed with `subagents_*` tools.
- Spawn depth is bounded by `subagents.max_spawn_depth` and defaults to `2`.
- Child runs do not receive the full side-effect surface from the main agent registry.

- A child run inherits the parent's `sender_id` and `restricted` flag, so operator-only tools stay refused for non-operators.

## Debugging context behavior

Use:

- `RUST_LOG=debug cargo run -- start`
- Web stream/tool events for per-iteration tool traces.
- `microclaw doctor` for environment/dependency issues that often masquerade as context problems.
