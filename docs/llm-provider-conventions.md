# LLM Provider Conventions

This project keeps `src/llm.rs` model-agnostic.

## Rules

- Do not branch on specific model name strings in provider send/translation paths.
- Represent provider-specific behavior as capability flags and branch on capabilities.
- Keep provider/model presets in setup/config surfaces; keep `llm.rs` focused on protocol translation and runtime behavior.
- Document reusable LLM profiles as `provider_presets.<id>` plus channel/account `provider_preset` references.
- Do not document or reintroduce legacy `llm_providers` config as a user-facing path.
- Write tests around capability combinations rather than model-name cases.
- For OpenAI-compatible tool calling, treat wire-format variance as protocol compatibility work:
  - Accept `tool_calls[*].index` as optional in streaming deltas; when absent, fall back to array position.
  - Accept `tool_calls[*].function.arguments` as either JSON string or JSON object/value.
  - Do not keep `stop_reason=tool_use` unless at least one parsed `ToolUse` block exists.
- Keep runtime diagnostics explicit:
  - `agent_engine` iteration logs should include `tool_calls` when `stop_reason="tool_use"`.
  - If `stop_reason="tool_use"` but no tool calls are parsed, log a warning and end the turn safely.
  - An error the provider describes in its error body is reported as `HTTP <status>: <detail>` (`provider_error_text`). The status is what `classify_run_error` uses to tell a terminal failure (401 bad key, 400 rejected request) from a retryable one.
- Verify provider behaviour with `microclaw canary providers` (see `site/docs/provider-matrix.md`); fix a failing cell in the provider code, not in the harness.

## Why

- Reduces model-churn edits in core runtime code.
- Makes behavior portable across providers exposing similar capabilities.
- Keeps compatibility logic explicit, testable, and easier to maintain.
