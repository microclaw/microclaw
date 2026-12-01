#!/usr/bin/env bash
# Check, build and upload the two macOS release archives from an Apple Silicon Mac.
#
#   scripts/release_macos_local.sh --tag v1.2.5            # checks, build, upload
#   scripts/release_macos_local.sh --tag v1.2.5 --skip-checks
#   scripts/release_macos_local.sh --tag v1.2.5 --dry-run  # checks and build only
#
# GitHub's macOS arm64 runners were rarely available ("job was not acquired by
# Runner"), which failed CI and blocked releases, so since 1.2.5 the macOS part
# of a release runs here. It does what the `Rust (macos-latest)` CI job and the
# macOS legs of release-assets.yml did:
#
#   1. clippy, the test suite and the Seatbelt sandbox tests (skip with --skip-checks);
#   2. release builds for aarch64-apple-darwin (native) and x86_64-apple-darwin (cross);
#   3. architecture and `--version` smoke checks (the Intel binary under Rosetta, if installed);
#   4. microclaw-<version>-<triple>.tar.gz, uploaded to the GitHub release of the tag
#      (which the release workflow creates), and their lines added to SHA256SUMS.txt.
#
# Run it from a clean checkout of the tag commit, after `trigger_release.sh` has
# created the release (or while it runs: the upload waits for the release).
# scripts/release_finalize.sh waits for these archives before it updates the tap.
set -euo pipefail

TAG=""
REPO="microclaw/microclaw"
SKIP_CHECKS=0
DRY_RUN=0
RELEASE_WAIT_SECONDS="${RELEASE_WAIT_SECONDS:-5400}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag) TAG="${2:-}"; shift 2 ;;
    --repo) REPO="${2:-}"; shift 2 ;;
    --skip-checks) SKIP_CHECKS=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) sed -n '2,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$ ]]; then
  echo "usage: $0 --tag vX.Y.Z [--repo owner/name] [--skip-checks] [--dry-run]" >&2
  exit 2
fi
VERSION="${TAG#v}"

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
  echo "this script builds both macOS archives and needs an Apple Silicon Mac" >&2
  exit 1
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

head_sha="$(command git rev-parse HEAD)"
tag_sha="$(command git rev-parse --verify -q "${TAG}^{commit}" || true)"
if [[ -z "$tag_sha" ]]; then
  command git fetch -q origin tag "$TAG" 2>/dev/null || true
  tag_sha="$(command git rev-parse --verify -q "${TAG}^{commit}" || true)"
fi
if [[ "$head_sha" != "$tag_sha" ]]; then
  echo "HEAD ($head_sha) is not the commit of $TAG (${tag_sha:-not found}); check out the tag first" >&2
  exit 1
fi
if [[ -n "$(command git status --porcelain --untracked-files=no)" ]]; then
  echo "the working tree has uncommitted changes; build from a clean checkout" >&2
  exit 1
fi

if [[ "$SKIP_CHECKS" -eq 0 ]]; then
  echo "== macOS checks (the former Rust (macos-latest) CI job)"
  cargo clippy --all-targets -- -D warnings
  cargo test
  cargo test -p microclaw --features test-support --test workspace --test sandbox_unavailable
fi

echo "== web assets"
npm --prefix web ci
npm --prefix web run build

echo "== release builds"
rustup target add x86_64-apple-darwin >/dev/null
cargo build --release --locked -p microclaw-server --bin microclaw
cargo build --release --locked -p microclaw-server --bin microclaw --target x86_64-apple-darwin

arm_bin="target/release/microclaw"
x86_bin="target/x86_64-apple-darwin/release/microclaw"
[[ "$(lipo -archs "$arm_bin")" == "arm64" ]] || { echo "$arm_bin is not arm64" >&2; exit 1; }
[[ "$(lipo -archs "$x86_bin")" == "x86_64" ]] || { echo "$x86_bin is not x86_64" >&2; exit 1; }
reported="$("$arm_bin" --version)"
[[ "$reported" == *"$VERSION"* ]] || { echo "$arm_bin reports '$reported', expected $VERSION" >&2; exit 1; }
if arch -x86_64 /usr/bin/true 2>/dev/null; then
  reported="$(arch -x86_64 "$x86_bin" --version)"
  [[ "$reported" == *"$VERSION"* ]] || { echo "$x86_bin reports '$reported', expected $VERSION" >&2; exit 1; }
else
  echo "Rosetta unavailable; skipped running $x86_bin"
fi

dist="$(mktemp -d "${TMPDIR:-/tmp}/microclaw-macos-${VERSION}.XXXXXX")"
trap 'rm -rf "$dist"' EXIT
arm_asset="microclaw-${VERSION}-aarch64-apple-darwin.tar.gz"
x86_asset="microclaw-${VERSION}-x86_64-apple-darwin.tar.gz"
tar -czf "$dist/$arm_asset" -C "$(dirname "$arm_bin")" microclaw
tar -czf "$dist/$x86_asset" -C "$(dirname "$x86_bin")" microclaw
(cd "$dist" && shasum -a 256 -- "$arm_asset" "$x86_asset")

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "dry run: built $arm_asset and $x86_asset; nothing uploaded"
  exit 0
fi

echo "== waiting for the GitHub release $TAG"
elapsed=0
until gh release view "$TAG" --repo "$REPO" --json assets -q '.assets[].name' 2>/dev/null | grep -qx "SHA256SUMS.txt"; do
  if [[ "$elapsed" -ge "$RELEASE_WAIT_SECONDS" ]]; then
    echo "timed out waiting for release $TAG with SHA256SUMS.txt" >&2
    exit 1
  fi
  sleep 30
  elapsed=$((elapsed + 30))
done

echo "== upload"
gh release upload "$TAG" "$dist/$arm_asset" "$dist/$x86_asset" --repo "$REPO" --clobber
gh release download "$TAG" --repo "$REPO" --pattern SHA256SUMS.txt --dir "$dist" --clobber
grep -v -e "  ${arm_asset}\$" -e "  ${x86_asset}\$" "$dist/SHA256SUMS.txt" > "$dist/SHA256SUMS.new" || true
(cd "$dist" && shasum -a 256 -- "$arm_asset" "$x86_asset") >> "$dist/SHA256SUMS.new"
sort -k2 "$dist/SHA256SUMS.new" > "$dist/SHA256SUMS.txt"
gh release upload "$TAG" "$dist/SHA256SUMS.txt" --repo "$REPO" --clobber
echo "Uploaded $arm_asset and $x86_asset to $TAG and updated SHA256SUMS.txt."
