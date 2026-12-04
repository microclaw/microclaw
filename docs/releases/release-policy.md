# Release Policy

## Release Shape

MicroClaw releases from tagged commits on `main` (`v<version>`). One tag covers both products: the Server archives and container image, and the `microclaw` library crate on crates.io, at the same version. The Server package itself is not published to crates.io.

Each release should have:

- green required CI jobs
- release notes taken from the version's `CHANGELOG.md` section
- packaged binaries for supported platforms, with `SHA256SUMS.txt`
- official container images for Linux (`linux/amd64`, `linux/arm64`)
- the `microclaw` crate at the same version on crates.io
- upgrade notes when migrations or config changes are involved
- rollback instructions recorded in the PR or release checklist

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

## Rollback Standard

Every release should preserve:

- previous binary or package availability
- DB backup instructions
- the release commit SHA
- the effective config diff or migration note

If request success, scheduler recoverability, or auth boundaries regress, pause release rollout and revert to the last known good release.
