---
id: security-policy
title: Security Policy
sidebar_position: 13
---

MicroClaw currently supports security fixes for the latest release on `main` and the most recent prior tagged release.

## Supported Versions

| Version line | Status |
| --- | --- |
| `main` / next release | supported |
| latest tagged release | supported |
| older releases | best effort only |

If a vulnerability requires coordinated disclosure, maintainers may patch `main` first and then decide whether the latest tagged release also receives a backport.

## Reporting a Vulnerability

Do not open a public GitHub issue for suspected security vulnerabilities.

Report privately by email to `atomsprout@gmail.com`, or open a GitHub Security Advisory draft, with:

- affected version or commit SHA
- impact summary
- reproduction steps or proof of concept
- any known mitigations

## Response Targets

- Initial acknowledgement: within 3 business days
- Triage decision: within 7 business days
- Status update cadence: at least every 7 business days while the issue is active

These are targets, not guarantees, but they define the expected maintainer operating standard.

## Disclosure Process

1. Maintainers reproduce and assess severity.
2. A fix is prepared privately when practical.
3. Supported versions are patched or an upgrade-only advisory is issued.
4. A public advisory is published after a fix or mitigation is available.

## Security Baseline

Security-sensitive areas for this repository include:

- tool execution, approvals, and sandbox routing
- operator checks on shared chat channels
- auth, API keys, device pairing, and web session handling
- file/path guard enforcement
- scheduler replay and cross-chat authorization
- MCP transport and remote tool integration
- the generic webhook channel (inbound token, outbound command)

Changes in these areas should include tests, rollback notes, and user-visible documentation updates.
