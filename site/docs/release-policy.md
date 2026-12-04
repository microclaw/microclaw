---
id: release-policy
title: Release Policy
sidebar_position: 15
---

## Release Shape

MicroClaw releases from tagged commits on `main` (`v<version>`). One tag covers
both products: the Server archives and container image, and the `microclaw`
library crate on crates.io, always at the same version. The Server package
itself is not published to crates.io.

Each release should have:

- green required CI jobs on the release commit
- release notes taken from the version's `CHANGELOG.md` section
- packaged binaries for supported platforms, with `SHA256SUMS.txt`
- official container images for Linux (`linux/amd64`, `linux/arm64`)
- the `microclaw` crate at the same version on crates.io
- the Homebrew formula and the `stable` branch moved to the release
- upgrade notes when migrations or config changes are involved
- rollback instructions recorded in the PR or release checklist

## How a release is made

1. `scripts/bump_version.sh <version>` moves the mechanical version strings; the changelog heading and the "latest release" lines are edited by hand. `scripts/ci/check_version_alignment.sh` checks the result.
2. `scripts/trigger_release.sh --sha <commit>` checks that the commit is on `main` with green CI, creates the tag, and starts the Release Assets workflow, which builds the Linux and Windows archives and the container image and creates the GitHub release.
3. `scripts/release_macos_local.sh --tag v<version>` builds and uploads the two macOS archives from an Apple Silicon Mac (since 1.2.5 macOS is not built on GitHub runners).
4. The `publish-sdk-crates.yml` workflow checks the public API against the last release with `cargo semver-checks` and publishes the `microclaw` crate.
5. `scripts/release_finalize.sh` updates the Homebrew tap; the `stable` branch is moved to the tag; the website, which serves the install scripts, is deployed from the tag.
6. The `install-smoke.yml` workflow installs the published archives on fresh Linux machines and checks that the Server answers.

The [PR & Release Checklist](./release-checklist) lists the checks around these steps.

## Supported Platforms

Current release asset target set:

- Linux x86_64 (glibc 2.35 or newer)
- Linux arm64 (glibc 2.35 or newer)
- macOS x86_64
- macOS arm64
- Windows x86_64

If a target is temporarily missing, the release notes should say so explicitly.

## Release Gates

Release candidates should satisfy:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `npm --prefix web run build`
- `npm --prefix site run build`
- `node scripts/generate_docs_artifacts.mjs --check`
- security dependency audit (`cargo audit`, `cargo deny check advisories bans licenses`)
- library public API unchanged or changed on purpose (`scripts/ci/check_sdk_semver.sh`)
- release asset packaging smoke
- container image build/publish smoke

## Versioning

The library's public API (everything reachable without the `server-internals` and `cli` features) follows semantic versioning since 1.0.0: breaking changes only in a new major version, deprecated items kept for at least two minor versions. For the Server, `/api/v1` only grows, and a removed configuration key or channel fails at load with a message that names its replacement instead of being ignored.

## Rollback Standard

Every release should preserve:

- previous binary or package availability
- DB backup instructions
- the release commit SHA
- the effective config diff or migration note

A published crates.io version cannot be removed; a broken one is yanked and followed by a patch release.

If request success, scheduler recoverability, or auth boundaries regress, pause release rollout and revert to the last known good release.
