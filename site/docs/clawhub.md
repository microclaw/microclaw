---
id: clawhub
title: ClawHub
sidebar_position: 20
---

MicroClaw includes ClawHub skill-registry integration.

## Capabilities

- CLI: `microclaw skill search <query>`, `install <slug> [--force]`, `list`, `inspect <slug>`
- Agent tools: `clawhub_search`, `clawhub_install` (registered while `clawhub_agent_tools_enabled` is on)
- Managed lockfile for reproducible skill installs; `microclaw skill verify` checks installed ClawHub skills against the hashes in it and exits non-zero on a mismatch (`/reload-skills` re-runs the check in a chat)
- Local skills diagnostics: `microclaw skill available [--all]`, `microclaw skill audit` (duplicates, stale and thin skills; read-only) and `microclaw skill validate <dir>` (Agent Skills spec check, see [Skills](./skills.md))

## Storage

- Skills: `<skills_dir>` (defaults to `<data_dir>/skills`, with `data_dir` default `~/.microclaw`)
- Lockfile: `<data_dir>/clawhub.lock.json` (default `~/.microclaw/clawhub.lock.json`)

Compatibility:
- Existing configured paths are preserved.
- Only when paths are not configured, new defaults apply.

## Configuration

```yaml
clawhub_registry: "https://clawhub.ai"
clawhub_token: ""
clawhub_agent_tools_enabled: true
clawhub_skip_security_warnings: false
clawhub_verify_on_load: block   # block | warn | off
```

`clawhub_verify_on_load` checks every installed ClawHub skill against its lockfile hash when skills load. With `block` (default) a skill that was changed after install is unavailable until it is reinstalled; `warn` only logs; `off` skips the check.

## References

- Internal design note: `docs/clawhub/overview.md`
- Generated defaults: [Generated Config Defaults](./generated-config-defaults)
