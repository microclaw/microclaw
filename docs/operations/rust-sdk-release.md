# Publishing the `microclaw` crate

MicroClaw publishes **one** crate to crates.io: `microclaw` (`crates/microclaw`), the
embeddable library. It is published from the same tag as the Server release (`v1.0.0`),
never from a separate tag.

| Package | Where | Published |
|---|---|---|
| `microclaw` | `crates/microclaw` | crates.io, by the **Publish Rust Library Crate** workflow |
| `microclaw-server` | repository root (binary `microclaw`) | never (`publish = false`); ships as release archives, container image, Homebrew formula |
| `microclaw-core`, `microclaw-engine`, `microclaw-sdk` | `packaging/deprecated-crates/` | once, version `0.32.0`: a deprecation notice that points to `microclaw` |

The step-by-step commands for the 1.0.0 release, including this crate, are in
[`docs/releases/release-1.0.0-runbook.md`](../releases/release-1.0.0-runbook.md). This
page explains the publishing machinery and the rules for changing the public API.

## One-time repository setup

1. A GitHub environment named `crates-io`. Add required reviewers if a second person
   should approve each publication.
2. `CARGO_REGISTRY_TOKEN` as a secret of that environment: a crates.io API token of an
   owner of the crates (today the only owner of all four names is `everettjf`).

### The token must be allowed to publish `microclaw`

The token in use was created when the published crates were `microclaw-core`,
`microclaw-engine` and `microclaw-sdk`. crates.io tokens can be restricted to endpoint
scopes and to crate name patterns, and a token restricted to those three names is refused
for `microclaw` with `403 Forbidden`. GitHub does not show a secret's value, so the
token's scopes cannot be read from CI; check them where the token was created:

1. Sign in to crates.io as the token's owner and open **Account Settings → API Tokens**
   (<https://crates.io/settings/tokens>).
2. Find the token used by CI. Its row shows **Scopes** and **Crates**.
   - **Crates** must be empty (all crates) or include `microclaw` (a pattern such as
     `microclaw*` covers all four names; `microclaw-*` does **not** match `microclaw`).
   - **Scopes** must include `publish-update`. `microclaw` already exists on crates.io as
     a `0.0.1` placeholder, so `publish-new` is not needed for it. The three deprecation
     crates also only need `publish-update`.
3. If the token does not qualify, or you cannot tell which token CI uses, create a new
   one: scopes `publish-update` (add `yank` if the yank workflow should keep working),
   crates `microclaw*`, with an expiry date. Store it as `CARGO_REGISTRY_TOKEN` in the
   `crates-io` environment (**Settings → Environments → crates-io**) and revoke the old
   token.

Nothing uploads before the token is used, so a wrong token costs one failed workflow run:
the publish step fails with 403 and prints this explanation. Do not work around a 403 by
publishing from a laptop without saying so; fix the secret and re-run the workflow (it is
resumable).

## What the workflow does

**Publish Rust Library Crate** (`.github/workflows/publish-sdk-crates.yml`) takes a tag,
the expected version, and `confirm = publish`. With `dry_run = true` it stops before the
upload and needs no confirmation.

1. Checks out the tag and verifies that the tag, the `microclaw` version and the
   `microclaw-server` version are the same.
2. `scripts/ci/check_sdk_semver.sh`: `cargo semver-checks` against the newest published
   `microclaw` that is 1.0.0 or later, with the default features and with `full`. For the
   1.0.0 release there is no such baseline (crates.io only has the `0.0.1` placeholder);
   the script says so and passes.
3. `scripts/publish_sdk_crates.sh --check`:
   - neither the default features, nor a preset, nor `[package.metadata.docs.rs]` enables
     `server-internals` or `cli`;
   - the packaged file list contains the built-in Skills, `README.md` and `LICENSE`, and
     nothing outside the crate; the README has no repository-relative links;
   - `cargo publish --dry-run` builds the packaged crate on its own;
   - the archive is under the 10 MB crates.io limit (about 0.96 MB at the time of writing);
   - `cargo doc` with the docs.rs feature set passes with `-D warnings`.
4. Builds the downstream-consumer application against the packaged archive, once per
   preset (`minimal`, `runtime`, `standard`, `full`).
5. `scripts/publish_sdk_crates.sh --execute`: `cargo publish -p microclaw --locked`. A
   version that is already on crates.io is skipped, so a failed run can be re-run.
6. `scripts/ci/check_sdk_registry_release.sh <version>`: the same application, now with
   `microclaw = "=<version>"` resolved from crates.io, built and run for all four presets.
7. Reports the docs.rs build (information only; docs.rs builds asynchronously).

## Before tagging

CI runs all of this on every pull request (the **Library API** job and the Ubuntu job).
To run the publication checks locally:

```sh
scripts/ci/check_runtime_boundaries.sh
scripts/ci/check_sdk_consumers.sh
cargo test -p microclaw --features full,test-support
scripts/ci/check_sdk_semver.sh
scripts/publish_sdk_crates.sh --check
scripts/ci/check_sdk_registry_release.sh "$(cargo metadata --no-deps --format-version 1 \
  | jq -r '.packages[] | select(.name == "microclaw") | .version')" \
  --package-dir target/package/microclaw-*/
```

`MICROCLAW_PUBLISH_CHECK_FAST=1 scripts/publish_sdk_crates.sh` runs only the packaging and
feature checks (a few seconds).

The public surface that 1.0 commits to is listed in
[`sdk-public-api-1.0.md`](./sdk-public-api-1.0.md). Regenerate it when the public API
changes on purpose:

```sh
scripts/sdk_public_api.sh > docs/operations/sdk-public-api-1.0.md
```

## API compatibility

The **Library API** job in `ci.yml` runs `cargo semver-checks` on every pull request, for
the default feature set and for `full`, never with `server-internals` or `cli` (both are
exempt from semver). The baseline is the newest `microclaw` release on crates.io that is
1.0.0 or later. Until 1.0.0 is published there is no baseline and the job reports that
and passes; from the first 1.x release on, a pull request that breaks the public API
fails unless it also bumps the major version.

Rules for changing the public API after 1.0.0:

- Additions are minor releases. New enum variants and struct fields are only additive on
  `#[non_exhaustive]` types.
- To remove or rename an item, deprecate it first (`#[deprecated(since, note)]` naming the
  replacement) and keep it for at least two minor releases. Removal needs a major release.
- Raising the minimum supported Rust version (`rust-version` in the workspace manifest) is
  a minor release, never a patch, and stays at least two stable releases behind the newest
  toolchain.
- A database schema change appends a migration to
  `crates/microclaw/src/engine/internal/storage/db/schema.rs`; existing migrations are
  never edited.

The `microclaw` crate and the Server package always have the same version (the Server
depends on `microclaw` with an exact `=` requirement). Record user-visible changes in
`CHANGELOG.md`.

## The three old crate names

`microclaw-core`, `microclaw-engine` and `microclaw-sdk` stop at `0.31.0`. Each gets one
more release, `0.32.0`, from `packaging/deprecated-crates/<name>/`: no code, no
dependencies, a crate-level `#![deprecated]` attribute, and a README and crate docs that
give the replacement dependency line and link to the migration section of the SDK guide.

```sh
scripts/publish_deprecated_crates.sh             # dry run: package, build, docs
scripts/publish_deprecated_crates.sh --execute   # CI only; needs microclaw 1.0.0 on crates.io
```

Publish them with the **Publish Deprecated Crate Notices** workflow after `microclaw`
1.0.0 is live: the notices tell people to depend on `microclaw = "1"`, so that version has
to exist first, and the script refuses to run before it does. Do not yank the old
versions; existing lockfiles keep working and `cargo` shows nothing for a yanked crate
except a resolution failure.

## Verify

The workflow's last steps are the verification. To repeat it by hand, in a new directory
outside this repository:

```toml
[dependencies]
microclaw = { version = "0.32.0" }
```

Run `cargo build`, then open <https://docs.rs/microclaw> and check that the build for the
version succeeded and that `server-internals` items are not documented.

## Undo

A crates.io version cannot be deleted or replaced. If a published version is broken:

1. Yank it with the **Yank Rust SDK Crates** workflow (`version`, `crates = microclaw`,
   `confirm = yank`). Yanking stops new resolutions; existing lockfiles keep working.
2. Fix forward and publish the next patch version. Never reuse a version number.
