# PR and Release Checklist

Last reviewed: 2026-12-04 (MicroClaw 1.8.1)

## PR Readiness

- [ ] Scope is clear and limited to intended feature set.
- [ ] PR description includes motivation, behavior changes, and rollback notes.
- [ ] Linked issue/PR references are present (`Fixes #...` or related PR IDs).
- [ ] `CHANGELOG.md` updated when release-visible behavior changes.
- [ ] Migration impact reviewed (new schema version block appended, `microclaw upgrade` paths, `tests/upgrade_from_031.rs`).
- [ ] API contract changes documented (new/changed `/api/v1` routes, request/response fields; `/api/v1` only grows; `src/web/api_v1_routes.snapshot` updated).
- [ ] Library public API changes are intended: `scripts/sdk_public_api.sh` output matches `docs/operations/sdk-public-api-1.0.md`, and `scripts/ci/check_sdk_semver.sh` passes.
- [ ] Security-sensitive paths reviewed (auth scope, CSRF, audit events).
- [ ] Governance/support docs updated when policy or support expectations changed (`SECURITY.md`, `SUPPORT.md`, `docs/releases/release-policy.md`).
- [ ] Docs updated in both `docs/` and `site/docs/` when user-facing behavior changes.

## Required Validation

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `npm --prefix web run build`
- [ ] `npm --prefix site run build`
- [ ] `node scripts/generate_docs_artifacts.mjs --check`
- [ ] `cargo audit`
- [ ] `cargo deny check advisories bans licenses`

## Release Gate

- [ ] Upgrade test from the 0.31 baseline (schema v44) with real sample data: `microclaw upgrade --dry-run`, `--migrate`, start, `--rollback`.
- [ ] Auth flows verified (session login/logout, API key scopes).
- [ ] Session fork flows verified (`/api/v1/sessions/fork`, `/api/v1/sessions/tree`).
- [ ] Hook runtime sanity verified (`microclaw hooks list/info/enable/disable`).
- [ ] Metrics pipeline verified (`/api/v1/metrics`, `/api/v1/metrics/history`, OTLP export if enabled).
- [ ] Config self-check reviewed (`/api/v1/config/self_check`) with no unaccepted `high` warnings.
- [ ] The five archives are present and checksummed (`SHA256SUMS.txt`): Linux x86_64 and arm64, macOS x86_64 and arm64 (uploaded by `scripts/release_macos_local.sh`), Windows x86_64.
- [ ] Official container image tags are published and pull successfully (`ghcr.io/microclaw/microclaw`, Docker Hub mirror if enabled).
- [ ] `nix build .#microclaw` passes (Linux required; Darwin strongly recommended).

The nixpkgs submission is paused (`docs/releases/nixpkgs-upstream-guide.md`); nothing to update there per release.

## Rollback Prep

- [ ] Snapshot/backup current SQLite DB (`microclaw upgrade --migrate` and startup also write one to `<data_dir>/backups/` before a schema migration).
- [ ] Keep previous binary/image available for rollback.
- [ ] Record release commit SHA and config diff.
