---
id: release-checklist
title: PR & Release Checklist
sidebar_position: 13
---

Last reviewed: 2026-12-04 (MicroClaw 1.8.1)

Use this checklist before merge and release. The ordered commands, with what
each step proves and how to undo it, are in the
[release runbook](https://github.com/microclaw/microclaw/blob/main/docs/releases/release-1.0.0-runbook.md);
it was written for 1.0.0 and the same sequence is used for every 1.x release.

## PR Readiness

- [ ] Scope is clear and limited to intended feature set.
- [ ] PR description includes motivation, behavior changes, and rollback notes.
- [ ] Linked issue/PR references are present (`Fixes #...` or related PR IDs).
- [ ] `CHANGELOG.md` updated when release-visible behavior changes.
- [ ] Migration impact reviewed (new schema version block appended, `microclaw upgrade` paths, `tests/upgrade_from_031.rs`).
- [ ] API contract changes documented (new/changed `/api/v1` routes, request/response fields; `/api/v1` only grows).
- [ ] Library public API changes are intended: `scripts/sdk_public_api.sh` output matches `docs/operations/sdk-public-api-1.0.md`, and `scripts/ci/check_sdk_semver.sh` passes.
- [ ] Security-sensitive paths reviewed (auth scope, CSRF, audit events).
- [ ] Governance/support docs updated when policy or support expectations changed (`SECURITY.md`, `SUPPORT.md`, `docs/releases/release-policy.md`).
- [ ] Docs updated in both `docs/` and `site/docs/` when user-facing behavior changes.

## Required Validation

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `npm --prefix web run build`
- [ ] `npm --prefix web run e2e` after a Web UI change (needs `cargo build` first)
- [ ] `npm --prefix site run build` (fails on broken links)
- [ ] `node scripts/generate_docs_artifacts.mjs --check`
- [ ] `cargo audit`
- [ ] `cargo deny check advisories bans licenses` (run `cargo deny check advisories` in `tests/sdk-consumer` too: it has its own lockfile)

## Release Steps

- [ ] Version bump: `scripts/bump_version.sh <version>`, then the hand edits it lists (the "latest release" lines, the dated `CHANGELOG.md` heading); `scripts/ci/check_version_alignment.sh` passes.
- [ ] The release commit is on `main` and its CI run is green.
- [ ] `scripts/trigger_release.sh --sha <commit> --dry-run`, then the same with `--wait`: it creates the `v<version>` tag and starts the Release Assets workflow (Linux and Windows archives, container image, `SHA256SUMS.txt`, GitHub release with the changelog section as notes).
- [ ] `scripts/release_macos_local.sh --tag v<version>` on an Apple Silicon Mac, from a clean checkout of the tag: checks, builds and uploads the two macOS archives and adds them to `SHA256SUMS.txt`.
- [ ] Library crate: run the `publish-sdk-crates.yml` workflow for the tag, first with `dry_run=true`, then with `confirm=publish` (`microclaw` on crates.io; check docs.rs).
- [ ] Homebrew tap: `scripts/release_finalize.sh` (`--dry-run` first). Do not re-run Release Assets afterwards: rebuilt archives have new checksums.
- [ ] `stable` branch moved to the tag commit.
- [ ] Website deployed from the tag (it serves `install.sh` and `install.ps1`).
- [ ] Provider matrix reports attached to the release (`provider-matrix.yml`).

## Release Gate

- [ ] Upgrade test from the 0.31 baseline (schema v44) with real sample data: `microclaw upgrade --dry-run`, `--migrate`, start, `--rollback`.
- [ ] Auth flows verified (session login/logout, API key scopes).
- [ ] Session fork flows verified (`/api/v1/sessions/fork`, `/api/v1/sessions/tree`).
- [ ] Hook runtime sanity verified (`microclaw hooks list/info/enable/disable`).
- [ ] Metrics pipeline verified (`/api/v1/metrics`, `/api/v1/metrics/history`, OTLP export if enabled).
- [ ] Config self-check reviewed (`/api/v1/config/self_check`) with no unaccepted `high` warnings.
- [ ] The five archives are present and checksummed: Linux x86_64 and arm64, macOS x86_64 and arm64, Windows x86_64.
- [ ] Official container image tags are published and pull successfully (`ghcr.io/microclaw/microclaw`, Docker Hub mirror if enabled).
- [ ] Install check: the `install-smoke.yml` workflow with `source_build=true` before tagging, and with `version=<version>` after the release (installs the published archives on Debian 12, Debian 13 and Ubuntu 24.04, and as a `systemd --user` service).

Nix packaging is not part of a release: the nixpkgs submission is paused.

## Rollback Prep

- [ ] Snapshot/backup current SQLite DB (`microclaw upgrade --migrate` and startup also write one to `<data_dir>/backups/` before a schema migration).
- [ ] Keep previous binary/image available for rollback.
- [ ] Record release commit SHA and config diff.
