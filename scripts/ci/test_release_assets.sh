#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixture_dir="$(mktemp -d "${TMPDIR:-/tmp}/microclaw-release-assets.XXXXXX")"
trap 'rm -rf "$fixture_dir"' EXIT

tag="v9.8.7"
version="${tag#v}"
assets=(
  "microclaw-${version}-aarch64-linux-gnu.tar.gz"
  "microclaw-${version}-x86_64-linux-gnu.tar.gz"
  "microclaw-${version}-x86_64-windows-msvc.zip"
  "reliability-scorecard-${tag}.json"
  "reliability-scorecard-${tag}.md"
)

for asset in "${assets[@]}"; do
  touch "${fixture_dir}/${asset}"
done

"${repo_root}/scripts/ci/check_release_assets.sh" "$fixture_dir" "$tag"

rm "${fixture_dir}/${assets[0]}"
if "${repo_root}/scripts/ci/check_release_assets.sh" "$fixture_dir" "$tag" >/dev/null 2>&1; then
  echo "missing artifact was incorrectly accepted" >&2
  exit 1
fi
touch "${fixture_dir}/${assets[0]}"

touch "${fixture_dir}/internal.dockerbuild"
if "${repo_root}/scripts/ci/check_release_assets.sh" "$fixture_dir" "$tag" >/dev/null 2>&1; then
  echo "unexpected artifact was incorrectly accepted" >&2
  exit 1
fi
rm "${fixture_dir}/internal.dockerbuild"

# The macOS archives are uploaded locally, never by the workflow.
touch "${fixture_dir}/microclaw-${version}-aarch64-apple-darwin.tar.gz"
if "${repo_root}/scripts/ci/check_release_assets.sh" "$fixture_dir" "$tag" >/dev/null 2>&1; then
  echo "a macOS archive in the workflow set was incorrectly accepted" >&2
  exit 1
fi
rm "${fixture_dir}/microclaw-${version}-aarch64-apple-darwin.tar.gz"

# MicroClaw Code was removed in 1.0.0: an `mccode` archive must not ship again.
touch "${fixture_dir}/mccode-${version}-x86_64-linux-gnu.tar.gz"
if "${repo_root}/scripts/ci/check_release_assets.sh" "$fixture_dir" "$tag" >/dev/null 2>&1; then
  echo "an mccode archive was incorrectly accepted" >&2
  exit 1
fi
rm "${fixture_dir}/mccode-${version}-x86_64-linux-gnu.tar.gz"

# An archive of another version is not this release's archive.
touch "${fixture_dir}/microclaw-0.31.0-x86_64-linux-gnu.tar.gz"
if "${repo_root}/scripts/ci/check_release_assets.sh" "$fixture_dir" "$tag" >/dev/null 2>&1; then
  echo "an archive of another version was incorrectly accepted" >&2
  exit 1
fi
rm "${fixture_dir}/microclaw-0.31.0-x86_64-linux-gnu.tar.gz"

# The 1.0.0 tag itself, and a tag that is not a release tag.
v1_dir="$(mktemp -d "${TMPDIR:-/tmp}/microclaw-release-assets-v1.XXXXXX")"
trap 'rm -rf "$fixture_dir" "$v1_dir"' EXIT
for asset in "${assets[@]}"; do
  touch "${v1_dir}/$(printf '%s' "$asset" | sed "s/${version}/1.0.0/g")"
done
"${repo_root}/scripts/ci/check_release_assets.sh" "$v1_dir" "v1.0.0"
if "${repo_root}/scripts/ci/check_release_assets.sh" "$v1_dir" "1.0.0" >/dev/null 2>&1; then
  echo "a tag without the leading v was incorrectly accepted" >&2
  exit 1
fi

echo "release artifact manifest tests passed"
