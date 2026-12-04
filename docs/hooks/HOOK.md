# HOOK.md Specification

Each hook lives under:

```
hooks/<hook-name>/HOOK.md
hooks/<hook-name>/<script files>
```

Hooks are discovered in `<data_dir>/hooks/` and in `./hooks/` (relative to the working directory of the process).

`HOOK.md` must start with YAML frontmatter:

```md
---
name: block-bash
description: Block bash tool usage
events: [BeforeToolCall, AfterToolCall]
command: "sh hook.sh"
enabled: true
timeout_ms: 1500
priority: 100
---

Free-form notes for maintainers.
```

## Fields

- `name` (optional): hook id. Defaults to folder name.
- `description` (optional): human-readable summary.
- `events` (required): supported values:
  - `BeforeLLMCall`
  - `BeforeToolCall`
  - `AfterToolCall`
  - `AfterTurn` (fires once when an interactive turn is final; observational)
- `command` (required): shell command executed in hook folder (`sh -lc`, `cmd /C` on Windows), with `MICROCLAW_HOOK_EVENT` and `MICROCLAW_HOOK_NAME` set.
- `enabled` (optional, default `true`): default enable state.
- `timeout_ms` (optional, default `1500`): execution timeout, clamped to 10-120000.
- `priority` (optional, default `100`): lower runs first.

## Hook I/O Contract

Hook runtime writes one JSON object to stdin. Every payload has `event`, `chat_id` and `caller_channel`:

- `BeforeLLMCall`: includes `system_prompt`, `iteration`, message/tool counts (`messages_len`, `tools_len`).
- `BeforeToolCall`: includes `iteration`, `tool_name` and `tool_input`.
- `AfterToolCall`: includes `iteration`, `tool_name`, `tool_input`, and tool `result` (`content`, `is_error`, `status_code`, `bytes`, `duration_ms`, `error_type`).
- `AfterTurn`: includes `iterations`, `tools_used` and `response_preview`.

Hook command must print JSON to stdout:

```json
{"action":"allow"}
```

```json
{"action":"block","reason":"policy blocked"}
```

```json
{"action":"modify","patch":{"system_prompt":"..."}}
```

Empty stdout counts as `allow`. A hook that exits non-zero, times out or prints no parseable JSON is logged and skipped. The outcome of an `AfterTurn` hook is ignored.

## Modify Patch Fields

- `BeforeLLMCall`:
  - `system_prompt` (string)
- `BeforeToolCall`:
  - `tool_input` (object)
- `AfterToolCall`:
  - `content` (string)
  - `is_error` (bool)
  - `error_type` (string)
  - `status_code` (number)

## CLI

- `microclaw hooks list`
- `microclaw hooks info <name>`
- `microclaw hooks enable <name>`
- `microclaw hooks disable <name>`

Enable/disable state is persisted in:

`<data_dir>/runtime/hooks_state.json`

## Runtime Switches

Optional channel config:

```yaml
channels:
  hooks:
    enabled: true
    max_input_bytes: 131072
    max_output_bytes: 65536
```
