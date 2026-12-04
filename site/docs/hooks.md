---
id: hooks
title: Hooks Spec
sidebar_position: 21
---

A hook is a folder with a `HOOK.md` (YAML frontmatter: `events`, `command`, optional `name`, `description`, `enabled`, `timeout_ms`, `priority`) and its script files. Hooks are discovered in `<data_dir>/hooks/<name>/` and in `./hooks/<name>/`.

Events:

- `BeforeLLMCall`
- `BeforeToolCall`
- `AfterToolCall`
- `AfterTurn` (fires once when an interactive turn is final, before delivery; observational, a `block` is ignored)

The hook command gets one JSON object on stdin and prints its outcome as JSON on stdout:

- `allow`
- `block` (with a `reason`)
- `modify` (structured fields only, in `patch`)

Manage hooks from the command line; the enabled/disabled state is kept in `<data_dir>/runtime/hooks_state.json`:

```sh
microclaw hooks list
microclaw hooks info <name>
microclaw hooks enable <name>
microclaw hooks disable <name>
```

Primary spec lives in [`docs/hooks/HOOK.md`](https://github.com/microclaw/microclaw/blob/main/docs/hooks/HOOK.md).
