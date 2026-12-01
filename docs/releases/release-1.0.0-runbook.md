# MicroClaw 1.0.0 release runbook

The ordered commands for releasing 1.0.0, what each step proves, and how to undo it.
Written 2026-11-29 against `dev/v1.0.0`; the last release is `v0.31.0`. There is no
0.32.0 release and no release candidate: the next tag is `v1.0.0`, cut from `main`.

Run everything from a clean checkout of the repository root. The shell examples are bash;
in zsh wrap multi-file loops in `bash -c`.

```sh
export VERSION=1.0.0
export TAG=v$VERSION
export REPO=microclaw/microclaw
```

## What gets published

| # | Artifact | Where | Published by |
|---|---|---|---|
| 1 | Git tag `v1.0.0` | GitHub | `scripts/trigger_release.sh` → **Tag Release** workflow |
| 2 | Server archives `microclaw-1.0.0-<target>.{tar.gz,zip}` (5 targets), reliability scorecard, `SHA256SUMS.txt`, release notes | GitHub release | **Release Assets** workflow |
| 3 | Container image `1.0.0`, `1.0`, `1`, `latest` (amd64 + arm64) | `ghcr.io/microclaw/microclaw`, Docker Hub mirror when its secrets are set | **Release Assets** workflow |
| 4 | Library crate `microclaw` 1.0.0 | crates.io, docs.rs | **Publish Rust Library Crate** workflow |
| 5 | Deprecation releases `microclaw-core`, `microclaw-engine`, `microclaw-sdk` 0.32.0 | crates.io | **Publish Deprecated Crate Notices** workflow |
| 6 | Provider matrix (DeepSeek, Kimi, Qwen, GLM, MiniMax) | attached to the release | **provider-matrix** workflow |
| 7 | Homebrew formula `microclaw` (and removal of the `mccode` formula) | `microclaw/homebrew-tap` | `scripts/release_finalize.sh` |
| 8 | `stable` branch → `v1.0.0` | GitHub | `git push` |
| 9 | Website and the `install.sh` / `install.ps1` it serves | microclaw.org (`gh-pages` of `microclaw/microclaw.github.io`) | `npm run deploy` in `site/` |

Not part of this release: there is no `mccode` archive, no Work DMG, no `sdk-v…` tag, and
the nixpkgs submission stays paused (the flake in this repository is built by CI).

Steps 1–3 are one command. Step 4 must finish before step 5. Steps 4–9 are independent of
each other apart from that, and step 7 can run while step 4 is in progress. **Do not
re-run the Release Assets workflow after step 7**: rebuilt archives have new checksums and
the formula would point at the old ones (if you must, run step 7 again afterwards).

## 0. Before the release pull request

All of these are read-only or local.

```sh
git fetch origin --tags
df -h .                        # a release build adds ~10 GB; below 25 GB free, delete target/debug/incremental
git tag --list 'v0.32*' 'v1*'  # must print nothing: no stale tag may sit between v0.31.0 and v1.0.0
cargo deny check advisories    # new RustSec advisories land between releases; fix before merging
```

Built-in skill hashes: `crates/microclaw/src/engine/internal/app/builtin_legacy_hashes.rs`
lists every built-in skill file as shipped by the releases before 1.1.1, so their installs
(which have no `.builtin-manifest.json`) still get updated built-ins. Later releases write
the manifest, so the table does not grow per release. Check it is intact, and once the
`v1.1.0` tag is fetched, switch the second ref from `42aca872` to `v1.1.0` (same built-in
content, so the file only changes in its header line):

```sh
scripts/generate_builtin_legacy_hashes.sh --check v1.0.0 42aca872
```

The crates.io token is the one thing that cannot be tested without publishing. Check it
now (see [The crates.io token](#the-cratesio-token)); a token scoped to the three old
crate names fails step 4 with `403`.

## 1. Version bump

`scripts/bump_version.sh` edits the mechanical places, line by line. It never runs
`cargo update` or `npm install` (both would move third-party versions) and never rewrites a
whole lockfile.

```sh
scripts/bump_version.sh $VERSION --check   # list what would change
scripts/bump_version.sh $VERSION
```

Files it changes (17):

| File | What |
|---|---|
| `Cargo.toml` | `[package] version`; the two `microclaw = { version = "=…" }` pins (`[dependencies]`, `[dev-dependencies]`) |
| `crates/microclaw/Cargo.toml` | `[package] version` |
| `Cargo.lock` | the `microclaw` and `microclaw-server` entries |
| `tests/sdk-consumer/Cargo.lock` | the `microclaw` entry |
| `web/package.json`, `site/package.json` | `version` |
| `web/package-lock.json`, `site/package-lock.json` | the two root `version` lines of each |
| `flake.nix`, `nix/nixpkgs/package.nix` | `version = "…";` of the microclaw package |
| `README.md`, `README_CN.md` | the `microclaw = { version = "…" }` snippet |
| `site/docs/sdk-quickstart.md`, `site/docs/sdk-features.md` (3), `site/docs/sdk-workers.md`, `site/docs/sdk-tools.md` | the same snippet |
| `docs/operations/rust-sdk-release.md` | the same snippet |

Files to edit by hand (4):

| File | What |
|---|---|
| `README.md` | the paragraph that starts "The latest release is": name **v1.0.0**, link `releases/tag/v1.0.0`, say crates.io has `microclaw` 1.0.0, drop "not released" |
| `README_CN.md` | the same paragraph (`最新发布版本为 **v1.0.0**`) |
| `site/docs/overview.md` | "The latest release is **v1.0.0**" |
| `CHANGELOG.md` | change `## Unreleased (1.0.0)` to `## 1.0.0 - <YYYY-MM-DD>` (UTC) and remove the "0.32.0 was merged but never released" sentence if it no longer reads well; the release notes are this section |

Leave alone:

- `packaging/deprecated-crates/*` stay at `0.32.0`. That is their real version.
- `web/e2e/package.json` (a private test package with its own version).
- `scripts/ci/check_version_alignment.sh`: `unreleased_versions=("0.32.0")` stays; it is
  what makes the release-only checks start with 1.0.0.
- Historical mentions of `0.31.0` / `0.32.0` in `docs/roadmap`, `docs/reports`,
  `CHANGELOG.md`, the upgrade guides and the `tests/fixtures/upgrade-0.31` fixture.

Then let the checks find anything that was missed. `check_version_alignment.sh` reports
every mismatch in one run; for a released version it also requires the "latest release"
lines, the dated changelog section, and no `**Placeholder` left in `site/docs`.

```sh
scripts/ci/check_version_alignment.sh
cargo metadata --locked --format-version 1 >/dev/null
cargo metadata --locked --format-version 1 --manifest-path tests/sdk-consumer/Cargo.toml >/dev/null
scripts/release_notes.sh $VERSION | head     # the release notes, as they will be published
node scripts/generate_docs_artifacts.mjs --check
scripts/ci/test_release_assets.sh && scripts/ci/test_install_script.sh
MICROCLAW_PUBLISH_CHECK_FAST=1 scripts/publish_sdk_crates.sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

At the time of writing `site/docs/upgrade-1.0.md` still has four `**Placeholder` blocks
(channels ×2, SDK, Web console). The alignment check fails on them once the version is
1.0.0: they have to be written before the release pull request can go green.

## 2. Pull request and merge

`main` still has the pre-1.0 layout; the release goes in as the merge of `dev/v1.0.0`
with the version bump on top.

```sh
git switch dev/v1.0.0 && git pull --ff-only
git switch -c release/v$VERSION
# … step 1 …
git commit -am "release: MicroClaw $VERSION"
git push -u origin release/v$VERSION
gh pr create --base main --title "release: MicroClaw $VERSION" --body-file <(scripts/release_notes.sh $VERSION)
gh pr checks --watch
```

CI runs only for pull requests into `main` and pushes to `main`, so this pull request is
the first time the whole workflow set runs on the merged tree. Wait for **CI** and
**Extended CI** to finish. The release gate (step 3) requires these CI jobs on the merge
commit: `Web And Docs Build (node 22)`, `Web And Docs Build (node 24)`, `Docker Build`,
`Security Audit`, `Rust (ubuntu-latest)`, `Rust (windows-latest)`,
`Library API`, `Stability Smoke`.

Since 1.2.5 macOS is not built or checked on GitHub (its macOS arm64 runners were rarely
available): after the release workflow has created the release, run
`scripts/release_macos_local.sh --tag vX.Y.Z` on an Apple Silicon Mac from a clean checkout
of the tag. It runs the former `Rust (macos-latest)` checks, builds the two macOS archives,
uploads them and adds them to `SHA256SUMS.txt`; `release_finalize.sh` waits for them.

The repository has no required checks and auto-merge is off: `gh pr merge --auto` merges
**immediately**, pending checks or not. Merge only after the checks are green.

```sh
cargo deny check advisories                     # again, right before merging
gh pr merge --merge                             # or --squash; then:
git switch main && git pull --ff-only
export RELEASE_SHA=$(git rev-parse HEAD)
```

Undo: revert the merge with a new pull request. Nothing has been published yet.

## 3. Tag, archives, container image

```sh
set -o pipefail
scripts/trigger_release.sh --sha $RELEASE_SHA --dry-run     # every check, no tag, no dispatch
scripts/trigger_release.sh --sha $RELEASE_SHA --wait 2>&1 | tee tmp/trigger-release-$VERSION.log
```

`set -o pipefail` matters when the output is piped: without it a failed release exits 0.

What it does, and what refuses to continue:

1. Reads the version from the **release commit** (`Cargo.toml` → `microclaw-server`, and
   `crates/microclaw/Cargo.toml`); both must be 1.0.0. Requires a `## 1.0.0 - <date>`
   section in that commit's `CHANGELOG.md`.
2. The commit must be on `origin/main`, and the **CI** run for it must have succeeded
   (it waits up to 30 minutes; `--ci-timeout <minutes>` to change).
3. Dispatches **Tag Release** (`tag=v1.0.0`, `sha=…`), which refuses a tag that does not
   match the two manifests at that commit. A tag pushed by a workflow does not start
   other workflows, so the script then
4. dispatches **Release Assets** (`tag=v1.0.0`) and, with `--wait`, follows it (60–90
   minutes: it first waits for the required CI jobs on the tag commit).

**Release Assets** per target (`linux-x86_64`, `linux-arm64`, `macos-x86_64`,
`macos-arm64`, `windows-x86_64`): builds the web bundle, then
`cargo build --release --locked -p microclaw-server --bin microclaw`; checks the glibc
floor (2.39) on Linux and the architecture of the cross-compiled Intel macOS binary;
runs `microclaw --version` (must report 1.0.0) and `microclaw doctor --json`; packs
`microclaw-1.0.0-<asset-triple>.tar.gz` (`.zip` on Windows) containing the single binary.
It builds and pushes the container image per architecture and joins them into one
manifest, runs the reliability scorecard, checks the artifact set with
`scripts/ci/check_release_assets.sh` (exactly five archives and the two scorecard files;
an `mccode` archive would fail it), writes `SHA256SUMS.txt`, creates the GitHub release
with the notes from `CHANGELOG.md`, and uploads.

Check the result:

```sh
gh release view $TAG --repo $REPO --json assets,isPrerelease --jq '{isPrerelease, assets: [.assets[].name]}'
gh release list --repo $REPO --limit 2 --json tagName,isLatest          # v1.0.0 is the latest
gh release view $TAG --repo $REPO --json body --jq .body | head -20     # the changelog section, not a PR list
docker buildx imagetools inspect ghcr.io/microclaw/microclaw:$VERSION   # two platforms
```

Expected assets: `microclaw-1.0.0-aarch64-apple-darwin.tar.gz`,
`microclaw-1.0.0-aarch64-linux-gnu.tar.gz`, `microclaw-1.0.0-x86_64-apple-darwin.tar.gz`,
`microclaw-1.0.0-x86_64-linux-gnu.tar.gz`, `microclaw-1.0.0-x86_64-windows-msvc.zip`,
`reliability-scorecard-v1.0.0.json`, `reliability-scorecard-v1.0.0.md`, `SHA256SUMS.txt`.

If the notes need a correction, edit the changelog section in a follow-up commit and
apply it without re-running the build:

```sh
scripts/release_notes.sh $VERSION > tmp/notes-$VERSION.md
gh release edit $TAG --repo $REPO --notes-file tmp/notes-$VERSION.md
```

Known failure modes:

- `trigger_release.sh` fails with HTTP 500 on a dispatch: run it again. It is safe to
  re-run at any point (an existing tag at the same commit is accepted; an existing tag at
  another commit is refused).
- A required CI job failed on the merge commit (a new advisory, a flaky browser test):
  `gh run rerun <id> --failed`, or fix in a second pull request and release **that**
  merge commit. No tag exists yet at this point.
- A macOS job is cancelled with "not acquired by Runner": `gh run rerun <id> --failed`
  re-runs it and the upload job.
- A fix to the workflow file itself needs no new tag: Release Assets is read from `main`
  and checks out the tag. Merge the fix, then
  `gh workflow run release-assets.yml --repo $REPO -f tag=$TAG`.
- `gh workflow run release-assets.yml -f tag=$TAG -f dry_run=true` builds and checks the
  five binaries and publishes nothing.

Undo: before anything else was published (steps 4–9 not started) the release can be
withdrawn: `gh release delete $TAG --repo $REPO --cleanup-tag --yes`, then point `latest`
back with `gh release edit v0.31.0 --repo $REPO --latest` and retag the container
(`docker buildx imagetools create --tag ghcr.io/microclaw/microclaw:latest ghcr.io/microclaw/microclaw:0.31.0`).
Once the crate is on crates.io the version number is spent: do not delete the tag, fix
forward with 1.0.1.

## 4. crates.io: `microclaw` 1.0.0

Rehearse on the tag first; this uploads nothing and needs no confirmation:

```sh
gh workflow run publish-sdk-crates.yml --repo $REPO -f tag=$TAG -f version=$VERSION -f dry_run=true
gh run watch "$(gh run list --repo $REPO --workflow publish-sdk-crates.yml --limit 1 --json databaseId --jq '.[0].databaseId')" --exit-status
```

Then publish:

```sh
gh workflow run publish-sdk-crates.yml --repo $REPO -f tag=$TAG -f version=$VERSION -f confirm=publish
gh run watch "$(gh run list --repo $REPO --workflow publish-sdk-crates.yml --limit 1 --json databaseId --jq '.[0].databaseId')" --exit-status
```

The workflow: validates tag and versions; runs `cargo semver-checks` (for 1.0.0 there is
no baseline: crates.io only has the empty `0.0.1` placeholder, and the check says so and
passes); runs the publication preflight (package contents, no `server-internals` / `cli`
in the defaults or on docs.rs, a build of the packaged crate, docs with `-D warnings`);
builds the consumer application against the packaged archive for `minimal`, `runtime`,
`standard`, `full`; publishes; then builds the same application against
`microclaw = "=1.0.0"` **from crates.io** for the four presets; and reports the docs.rs
build. Details: [`docs/operations/rust-sdk-release.md`](../operations/rust-sdk-release.md).

Check: <https://crates.io/crates/microclaw/1.0.0>, <https://docs.rs/microclaw/1.0.0>
(the docs.rs build can take 10–30 minutes; `server-internals` items must not appear).

### The crates.io token

`CARGO_REGISTRY_TOKEN` (environment `crates-io`) was created for `microclaw-core`,
`microclaw-engine` and `microclaw-sdk`. If it is restricted to those names it cannot
publish `microclaw`, and the workflow fails at the upload with `403 Forbidden` after all
checks passed (nothing is published in that case).

How to check, before step 3 if possible: sign in to crates.io as the token's owner
(`everettjf` is the only owner of all four crates), open
<https://crates.io/settings/tokens> and read the token's **Scopes** and **Crates**.
It needs scope `publish-update` and either no crate restriction or one that matches
`microclaw` (`microclaw*` matches all four names; `microclaw-*` does not match
`microclaw`).

What to do if it does not qualify, or if step 4 returns 403: create a new token with
scopes `publish-update` (and `yank`), crates `microclaw*`, and an expiry; store it as
`CARGO_REGISTRY_TOKEN` in **Settings → Environments → crates-io**; revoke the old one;
re-run the workflow (it is resumable and skips a version that is already published).
Publishing from a laptop instead is a deliberate decision for the maintainer to make, not
a fallback to take silently.

Undo: a crates.io version cannot be removed. If 1.0.0 is broken, yank it
(`gh workflow run yank-sdk-crates.yml --repo $REPO -f version=$VERSION -f crates=microclaw -f confirm=yank`)
and publish 1.0.1.

## 5. crates.io: deprecation releases of the old names

Only after step 4: the notices tell people to depend on `microclaw = "1"`, and the script
refuses to publish until crates.io serves `microclaw` 1.0.0.

```sh
scripts/publish_deprecated_crates.sh     # local dry run of the three crates
gh workflow run publish-deprecated-crates.yml --repo $REPO -f ref=$TAG -f mode=dry-run
gh workflow run publish-deprecated-crates.yml --repo $REPO -f ref=$TAG -f mode=publish -f confirm=publish
```

It publishes `microclaw-core`, `microclaw-engine` and `microclaw-sdk` at `0.32.0` from
`packaging/deprecated-crates/`. The same token question applies, in the other direction:
a new token restricted to exactly `microclaw` could not publish these. `microclaw*` covers
both.

Check: <https://crates.io/crates/microclaw-sdk> shows the deprecation README and
`0.32.0` as the newest version. Do **not** yank `0.31.0` and older.

Undo: yank the notices
(`gh workflow run yank-sdk-crates.yml --repo $REPO -f version=0.32.0 -f crates="microclaw-core microclaw-engine microclaw-sdk" -f confirm=yank`);
`0.31.0` becomes the newest resolvable version again.

## 6. Provider matrix

The 1.0 gate G5 asks for a table of tool calls, thinking blocks and cache hits for
DeepSeek, Kimi, Qwen, GLM and MiniMax with every release. It is produced by the
`provider-matrix.yml` workflow, which needs the provider API keys as repository secrets.

```sh
gh workflow view provider-matrix.yml --repo $REPO --yaml | sed -n '1,40p'   # inputs
gh workflow run provider-matrix.yml --repo $REPO --ref main                 # add -f inputs as listed
gh run watch "$(gh run list --repo $REPO --workflow provider-matrix.yml --limit 1 --json databaseId --jq '.[0].databaseId')" --exit-status
```

Attach its result to the release next to the scorecard (`gh release upload $TAG <file>`)
and add the file's checksum line to `SHA256SUMS.txt` (`--clobber`). This runbook was
written before that workflow was merged: confirm its input names and output file with
the first command.

Undo: `gh release delete-asset $TAG <file>`.

## 7. Homebrew tap

```sh
scripts/release_finalize.sh --dry-run \
  --repo-dir "$PWD" \
  --tap-dir "$PWD/tmp/homebrew-tap" \
  --tap-repo microclaw/homebrew-tap \
  --formula-path Formula/microclaw.rb \
  --github-repo $REPO \
  --new-version $VERSION \
  --tag $TAG \
  --tarball-name microclaw-$VERSION-aarch64-apple-darwin.tar.gz
```

The dry run reads the two macOS archive digests from the release, clones the tap, writes
the formula and prints the staged diff. Expected: `Formula/microclaw.rb` moves to the
1.0.0 URLs and checksums, `Formula/mccode.rb` is deleted (MicroClaw Code has no
successor, so there is no rename entry). Run the same command without `--dry-run` to
commit and push.

The script uses the commit the tag points at, leaves the notes of an existing release
alone, removes only MicroClaw's own casks from the shared tap, and can be re-run (it
commits nothing when the formula is already current). It resets `tmp/homebrew-tap` itself.
`scripts/release_homebrew.sh` (and `deploy.sh`, which calls it) is retired and now only
prints a pointer to this runbook: it used to bump the patch version and push to `main`.

Check, on a Mac:

```sh
brew update && brew upgrade microclaw || brew install microclaw/tap/microclaw
microclaw --version      # microclaw 1.0.0
brew info mccode 2>&1 | head -2   # no longer in the tap
```

Undo: in a checkout of `microclaw/homebrew-tap`, `git revert <commit> && git push`. That
restores the 0.31.0 formula and `mccode.rb`.

## 8. `stable` branch

```sh
git fetch origin tag $TAG
git push origin "$TAG^{commit}:refs/heads/stable"
git ls-remote origin refs/heads/stable refs/tags/$TAG   # same commit
```

The first push sometimes fails transiently; retry. From 1.0.0 on `stable` follows the
newest 1.x release. If a 0.31.x security patch is ever needed, branch it from the
`v0.31.0` tag.

Undo: `git fetch origin tag v0.31.0 && git push --force origin "v0.31.0^{commit}:refs/heads/stable"`.

## 9. Website

microclaw.org serves `site/static/install.sh` and `install.ps1`: they are what
`curl -fsSL https://microclaw.org/install.sh | bash` and the rollback command printed by
`microclaw upgrade` run. `scripts/ci/test_install_script.sh` fails CI when they differ
from the root files, so the release commit has the current ones.

Deploy from a clean worktree of the release commit, not from a working tree:

```sh
SITE_WT="$PWD/tmp/site-deploy-$VERSION"
git worktree add --detach "$SITE_WT" $TAG
cd "$SITE_WT/site"
npm ci && npm run build
grep -o "v$VERSION" build/docs/overview.html | head -1           # must print v1.0.0
grep -c 'MICROCLAW_VERSION' build/install.sh build/install.ps1   # both non-zero
grep -c 'id=default-password' build/docs/upgrade-1.0.html        # non-zero (the built HTML has unquoted attributes)
grep -c 'id=migrating-from-microclaw-sdk-031' build/docs/sdk.html # non-zero
USE_SSH=true GIT_SSH_COMMAND="ssh -o ServerAliveInterval=15 -o ServerAliveCountMax=4" npm run deploy -- --skip-build
cd - && git worktree remove "$SITE_WT"
```

The built page is `build/docs/overview.html` (not `overview/index.html`). The anchors
checked above are linked from the Server's own messages
(`https://microclaw.org/docs/upgrade-1.0#default-password`, `#api-clients`).

Check: <https://microclaw.org/docs/overview> names v1.0.0;
`curl -fsSL https://microclaw.org/install.sh | grep -c MICROCLAW_VERSION` is non-zero;
<https://microclaw.org/docs/sdk#migrating-from-microclaw-sdk-031> opens the migration
section the deprecation crates link to.

Undo: deploy the previous site the same way from `v0.31.0` (`git worktree add --detach … v0.31.0`).
Note that the 0.31.0 `install.sh` has no `MICROCLAW_VERSION` pin.

## 10. Post-release verification

A fresh install in a scratch home, without touching the real one:

```sh
SCRATCH="$(mktemp -d)"
env HOME="$SCRATCH/home" MICROCLAW_INSTALL_DIR="$SCRATCH/bin" MICROCLAW_INSTALL_SKIP_RUN=1 \
  bash -c 'mkdir -p "$HOME" && curl -fsSL https://microclaw.org/install.sh | bash'
"$SCRATCH/bin/microclaw" --version                       # microclaw 1.0.0
env HOME="$SCRATCH/home" "$SCRATCH/bin/microclaw" doctor --json | jq '.checks | length'
```

The rollback path that `microclaw upgrade --rollback` documents: the pin must install
0.31.0 from the 0.31.0 asset names (that release also has `mccode-*` archives, which must
not be picked).

```sh
env HOME="$SCRATCH/home" MICROCLAW_INSTALL_DIR="$SCRATCH/bin031" MICROCLAW_INSTALL_SKIP_RUN=1 MICROCLAW_VERSION=0.31.0 \
  bash -c 'curl -fsSL https://microclaw.org/install.sh | bash'
"$SCRATCH/bin031/microclaw" --version                    # microclaw 0.31.0
```

Checksums of what was downloaded:

```sh
gh release download $TAG --repo $REPO --dir "$SCRATCH/dl"
(cd "$SCRATCH/dl" && shasum -a 256 -c SHA256SUMS.txt)
```

The library from crates.io, in a new project outside the repository:

```sh
cargo new --bin "$SCRATCH/embed" && cd "$SCRATCH/embed"
cargo add microclaw@$VERSION
cargo build
cargo add microclaw@$VERSION --no-default-features --features minimal && cargo build
cd -
```

Homebrew: `brew install microclaw/tap/microclaw && microclaw --version` (step 7).

Container: `docker run --rm ghcr.io/microclaw/microclaw:$VERSION --version`.

Windows, in PowerShell on a Windows machine (the largest group of installs):

```powershell
$env:MICROCLAW_INSTALL_SKIP_RUN = '1'
iwr https://microclaw.org/install.ps1 -UseBasicParsing | iex
microclaw --version
microclaw doctor
```

An upgrade of a real 0.31 installation is gate G2 and is done on the maintainer's own
data before the release, not after: `microclaw upgrade --dry-run`, `--migrate`, start,
`--rollback`.

Last, record the delivery evidence (links to the release, the workflow runs, crates.io,
the tap commit) in `docs/roadmap/v1.0.0-plan-cn.md` and the roadmap README, in a small
pull request.

## Rollback summary

| Step | Reversible | How |
|---|---|---|
| 1–2 bump, merge | yes | revert pull request |
| 3 tag, archives, image | until step 4 | `gh release delete v1.0.0 --cleanup-tag`; `gh release edit v0.31.0 --latest`; retag the image `latest` to `0.31.0` |
| 4 `microclaw` on crates.io | no | yank 1.0.0, publish 1.0.1 |
| 5 deprecation releases | partly | yank the three `0.32.0` versions |
| 6 provider matrix | yes | delete the release asset |
| 7 Homebrew | yes | `git revert` in the tap |
| 8 `stable` | yes | push the `v0.31.0` commit back |
| 9 website | yes | redeploy from `v0.31.0` |

For users, the way back from 1.0.0 is `microclaw upgrade --rollback` (restores the backup
taken by `--migrate`) followed by the pinned installer:
`curl -fsSL https://microclaw.org/install.sh | MICROCLAW_VERSION=0.31.0 bash`
(`$env:MICROCLAW_VERSION='0.31.0'; iwr https://microclaw.org/install.ps1 -UseBasicParsing | iex`
on Windows). Keep the `v0.31.0` release and its assets in place.

## What was verified when this runbook was written

Run on macOS (arm64) on 2026-11-29 against `dev/v1.0.0`, version still 0.32.0:

- `cargo build --release --locked -p microclaw-server --bin microclaw`; the host archive
  packed as the workflow packs it; `microclaw --version` and `microclaw doctor --json` run
  from the unpacked archive.
- The version bump, `check_version_alignment.sh`, `trigger_release.sh` (dry run and full
  run), and the tag/version guards of the two workflows, in a throwaway clone at 1.0.0
  with a local origin and a recording stand-in for `gh`.
- `release_finalize.sh --dry-run` against the real `v0.31.0` release: the generated
  formula is identical to the one in the tap.
- `cargo publish -p microclaw --dry-run`, the publication preflight, the consumer
  application against the packaged archive for the four presets, and the three
  deprecation crates' dry runs.
- `install.sh` asset selection against the real 0.31.0 release and a 1.0.0 asset set.

Not verified here, first exercised by the release itself or by CI on the release pull
request: the Linux, Windows and Intel macOS builds; the container build (no Docker on the
machine); `nix build`; the actual uploads; the crates.io token.
