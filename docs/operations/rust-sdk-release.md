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
scripts/ci/check_sdk_consumers.sh
scripts/publish_sdk_crates.sh --check
```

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
microclaw = { version = "0.32.0", features = ["full"] }
```

Run `cargo check`, open the matching docs.rs build, and confirm the release
notes point to the SDK guide and Worker compatibility notes.
