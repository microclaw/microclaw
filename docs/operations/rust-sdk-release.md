# Rust SDK release

The public Rust SDK is one crate, `microclaw` (`crates/microclaw`). Publish it
from an immutable release tag. The Server package (`microclaw-server`) uses
`publish = false`. The 0.x crates `microclaw-core`, `microclaw-engine`, and
`microclaw-sdk` are deprecated and no longer published from this repository.

## One-time repository setup

1. Create a GitHub environment named `crates-io` and require maintainer
   approval for deployments.
2. Add `CARGO_REGISTRY_TOKEN` as an environment secret. Prefer a scoped
   crates.io token owned by the MicroClaw release account.
3. `scripts/publish_sdk_crates.sh` publishes exactly one crate, `microclaw`.

## Before tagging

Run the normal CI and the local publication preflight:

```sh
scripts/ci/check_runtime_boundaries.sh
scripts/ci/check_sdk_consumers.sh
cargo test -p microclaw --features full,test-support
RUSTDOCFLAGS="-D warnings" cargo doc -p microclaw --no-deps --features full,test-support
scripts/publish_sdk_crates.sh --check
```

The public surface that 1.0 commits to is listed in
[`sdk-public-api-1.0.md`](./sdk-public-api-1.0.md). Regenerate it when the
public API changes on purpose:

```sh
scripts/sdk_public_api.sh > docs/operations/sdk-public-api-1.0.md
```

### API compatibility

The **Library API** job in `ci.yml` runs `cargo semver-checks` on every pull
request, for the default feature set and for `full`, never with
`server-internals` or `cli` (both are exempt from semver). The baseline is the
newest `microclaw` release on crates.io that is 1.0.0 or later. Until 1.0.0 is
published there is no baseline (crates.io only has an empty `0.0.1`
placeholder) and the job reports that and passes; from the first 1.x release
on, a pull request that breaks the public API fails unless it also bumps the
major version.

Rules for changing the public API after 1.0.0:

- Additions are minor releases. New enum variants and struct fields are only
  additive on `#[non_exhaustive]` types.
- To remove or rename an item, deprecate it first (`#[deprecated(since, note)]`
  naming the replacement) and keep it for at least two minor releases. Removal
  needs a major release.
- Raising the minimum supported Rust version (`rust-version` in the workspace
  manifest) is a minor release, never a patch, and stays at least two stable
  releases behind the newest toolchain.
- A database schema change appends a migration to
  `crates/microclaw/src/engine/internal/storage/db/schema.rs`; existing
  migrations are never edited.

The `microclaw` crate and the Server package must have the same version (the
Server depends on `microclaw` with an exact `=` requirement). Record
user-visible changes in `CHANGELOG.md`.

## Publish

1. Create the reviewed release tag with the **Tag Release** workflow.
2. Wait for required CI on the tagged commit.
3. Run **Publish Rust SDK Crate** with the exact tag and SDK version, and type
   `publish` in the confirmation input.
4. Approve the protected `crates-io` environment deployment.

The workflow validates the tag and version, checks public API compatibility
against the latest crates.io release with default features only (the
`server-internals` feature is exempt from semver and is never checked), then
publishes `microclaw`. The first release has no SemVer baseline and explicitly
skips that comparison.

Publication is resumable. crates.io versions are immutable, so a retry skips
a version that is already present.

## Verify

After the workflow succeeds, create a new project outside this repository and
resolve the registry release rather than a path dependency:

```toml
[dependencies]
microclaw = { version = "0.32.0" }
```

Run `cargo check`, open the matching docs.rs build, and confirm the release
notes point to the SDK guide and Worker compatibility notes.
