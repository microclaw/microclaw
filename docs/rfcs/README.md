# RFC Index

This directory holds the MicroClaw RFCs. RFCs 0001-0004 came out of the feature-completion program; later ones cover sub-agents, the plugin host and the embeddable SDK. An RFC records the design at the time it was written (see its `Status` line); current behavior is described by the guides under `site/docs/` and by the code.

## Scope

- Auth and authorization model uplift
- Hooks platform MVP
- Session forking data/API model
- Metrics and tracing naming standard
- Session-native subagents runtime model
- TypeScript plugin host and its runtime decision
- Embeddable runtime, SDK and Worker boundary

## RFCs

- `0001-authn-authz-model.md`
- `0002-hooks-event-model.md`
- `0003-session-fork-model.md`
- `0004-metrics-naming.md`
- `0005-subagents-runtime-v1.md`
- `0006-typescript-plugin-host.md`
- `0007-plugin-host-runtime-decision.md`
- `0008-embeddable-runtime-sdk-worker.md`

## Status Lifecycle

- `Draft` / `Proposed`: open for comments
- `Accepted`: implementation approved
- `In Progress`: at least one implementation PR merged
- `Implemented`: all planned PRs merged and validated
- `Superseded`: replaced by newer RFC

## Review Checklist

- Problem statement is concrete
- Backward compatibility is defined
- Migration and rollback are explicit
- Test strategy and lint/CI gates are explicit
- Security impact is reviewed
