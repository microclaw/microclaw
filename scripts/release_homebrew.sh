#!/bin/bash
# Retired. This script used to bump the patch version in Cargo.toml, build locally, push
# the bump to the default branch and then update the Homebrew tap.
#
# It cannot work with the current layout: the version lives in two manifests that pin each
# other exactly (`microclaw-server` at the root and `crates/microclaw`), in two Cargo
# lockfiles, the npm packages, the nix files and the documentation, and releases are cut
# from a reviewed pull request, not from a local push.
#
# Use instead:
#   scripts/bump_version.sh <version>        the mechanical version bump
#   scripts/trigger_release.sh --sha <sha>   tag + release archives + container image
#   scripts/release_finalize.sh ...          the Homebrew tap, for an existing release
#
# The full sequence is in docs/releases/release-1.0.0-runbook.md.
set -euo pipefail

cat >&2 <<'EOF'
scripts/release_homebrew.sh is retired: it bumped one of several version strings and
pushed straight to the default branch.

Follow docs/releases/release-1.0.0-runbook.md:
  scripts/bump_version.sh <version>
  scripts/trigger_release.sh --sha <merge commit> --wait
  scripts/release_finalize.sh --dry-run ...   (Homebrew tap)
EOF
exit 1
