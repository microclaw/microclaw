#!/usr/bin/env bash
# Every place that carries the release version must carry the same one.
#
# The version of the Server package (`microclaw-server`, root Cargo.toml) is the reference.
# The check reports every mismatch it finds (it does not stop at the first), so one run
# after a version bump lists all the spots that were missed. `scripts/bump_version.sh`
# performs the mechanical part of a bump; the list of files is in
# docs/releases/release-1.0.0-runbook.md.
#
# A version listed in `unreleased_versions` was merged but never released: for it the
# public pages still name the previous release as "latest", so the release-only checks
# (latest-release lines, changelog section, no placeholders in the docs) are skipped.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

unreleased_versions=("0.32.0")

problems=0
problem() {
  echo "version alignment: $*" >&2
  problems=$((problems + 1))
}

metadata="$(cargo metadata --no-deps --format-version 1)"
release_version="$(jq -r '.packages[] | select(.name == "microclaw-server") | .version' <<<"$metadata")"
if [[ -z "$release_version" || "$release_version" == "null" ]]; then
  echo "version alignment: the workspace has no microclaw-server package" >&2
  exit 1
fi

released=1
for unreleased in "${unreleased_versions[@]}"; do
  if [[ "$release_version" == "$unreleased" ]]; then
    released=0
  fi
done

# --- Rust packages -------------------------------------------------------------------

# `microclaw-server` (the Server, not published) and `microclaw` (the library, published).
for package in microclaw-server microclaw; do
  version="$(jq -r --arg package "$package" \
    '.packages[] | select(.name == $package) | .version' <<<"$metadata")"
  if [[ -z "$version" || "$version" == "null" ]]; then
    problem "missing release package: $package"
  elif [[ "$version" != "$release_version" ]]; then
    problem "$package is $version; expected $release_version"
  fi
done

# The Server pins the library exactly, once as a dependency and once as a dev-dependency.
pin_count="$(grep -Ec "^microclaw = \{ version = \"=${release_version//./\\.}\", path = \"crates/microclaw\"" Cargo.toml || true)"
if [[ "$pin_count" != "2" ]]; then
  problem "Cargo.toml pins the microclaw library to =$release_version in $pin_count place(s); expected 2 ([dependencies] and [dev-dependencies])"
fi

# The version of a `[[package]]` entry in a Cargo lockfile.
lock_version() {
  awk -v name="$2" '
    $0 == "[[package]]" { in_package = 0 }
    $0 == "name = \"" name "\"" { in_package = 1; next }
    in_package && /^version = / { gsub(/^version = "|"$/, ""); print; exit }
  ' "$1"
}

for entry in "Cargo.lock:microclaw-server" "Cargo.lock:microclaw" "tests/sdk-consumer/Cargo.lock:microclaw"; do
  lockfile="${entry%%:*}"
  package="${entry##*:}"
  version="$(lock_version "$lockfile" "$package")"
  if [[ "$version" != "$release_version" ]]; then
    problem "$lockfile has $package at ${version:-no version}; expected $release_version"
  fi
done

# --- Web UI and site packages ---------------------------------------------------------

for package_dir in web site; do
  version="$(jq -r '.version' "$package_dir/package.json")"
  if [[ "$version" != "$release_version" ]]; then
    problem "$package_dir/package.json is $version; expected $release_version"
  fi
  # npm writes the root version twice into the lockfile.
  for query in '.version' '.packages[""].version'; do
    version="$(jq -r "$query" "$package_dir/package-lock.json")"
    if [[ "$version" != "$release_version" ]]; then
      problem "$package_dir/package-lock.json $query is $version; expected $release_version"
    fi
  done
done

# --- Packaging ------------------------------------------------------------------------

# The flake builds this tree; the nixpkgs template is copied upstream by
# scripts/update-nixpkgs.sh. Both name the version of the package they build.
for nix_file in flake.nix nix/nixpkgs/package.nix; do
  if ! grep -Fq "version = \"$release_version\";" "$nix_file"; then
    problem "$nix_file does not set version = \"$release_version\";"
  fi
done

# --- Public installation snippets -----------------------------------------------------

# These counts cover every user-facing Cargo.toml example that names the `microclaw`
# library crate with a full version.
sdk_doc_snippets=(
  "README.md:1"
  "README_CN.md:1"
  "site/docs/sdk-quickstart.md:1"
  "site/docs/sdk-features.md:3"
  "site/docs/sdk-workers.md:1"
  "site/docs/sdk-tools.md:1"
  "docs/operations/rust-sdk-release.md:1"
)

for snippet in "${sdk_doc_snippets[@]}"; do
  file="${snippet%:*}"
  expected_count="${snippet##*:}"
  actual_count="$(grep -Foc "version = \"$release_version\"" "$file" || true)"
  if [[ "$actual_count" != "$expected_count" ]]; then
    problem "$file has $actual_count current SDK version snippet(s); expected $expected_count for $release_version"
  fi
done

# Any other tracked Markdown page that gives a full version for the `microclaw` crate must
# give the current one (a snippet added to a page that is not in the list above). History
# and planning documents are exempt, and so is the release runbook, which names the
# version it was written for.
while IFS= read -r hit; do
  [[ -n "$hit" ]] || continue
  problem "stale SDK version snippet: $hit"
done < <(
  git grep -n -E 'microclaw = (\{ version = )?"=?[0-9]+\.[0-9]+\.[0-9]+[^"]*"' -- '*.md' '*.mdx' \
    ':!CHANGELOG.md' ':!docs/roadmap' ':!docs/reports' ':!docs/releases' ':!site/blog' \
    ':!packaging/deprecated-crates' \
    | grep -Fv "\"$release_version\"" || true
)

# --- Release-only checks --------------------------------------------------------------

if [[ "$released" -eq 1 ]]; then
  latest_lines=(
    "README.md:The latest release is **v$release_version**"
    "README_CN.md:最新发布版本为 **v$release_version**"
    "site/docs/overview.md:The latest release is **v$release_version**"
  )
  for entry in "${latest_lines[@]}"; do
    file="${entry%%:*}"
    expected="${entry#*:}"
    if ! grep -Fq "$expected" "$file"; then
      problem "$file does not say: $expected"
    fi
  done
  for file in README.md README_CN.md; do
    if ! grep -Fq "releases/tag/v$release_version" "$file"; then
      problem "$file does not link to releases/tag/v$release_version"
    fi
  done
  # The line that names the latest release must not still describe an unreleased tree.
  for file in README.md README_CN.md site/docs/overview.md; do
    if grep -E 'latest release is|最新发布版本为' "$file" | grep -Eqi 'not released|unreleased|未发布'; then
      problem "$file still describes an unreleased version next to the latest release"
    fi
  done

  # The release notes are the changelog section of the version.
  if ! scripts/release_notes.sh "$release_version" >/dev/null 2>&1; then
    problem "CHANGELOG.md has no dated section for $release_version (expected a heading like '## $release_version - <date>')"
  fi

  # Unfinished documentation must not ship in a release.
  while IFS= read -r hit; do
    [[ -n "$hit" ]] || continue
    problem "placeholder left in the published docs: $hit"
  done < <(git grep -n -F '**Placeholder' -- site/docs README.md README_CN.md | cut -c1-160 || true)
else
  # Unreleased: the public pages still have to name the version `main` is at.
  for file in README.md README_CN.md site/docs/overview.md; do
    if ! grep -Fq "v$release_version" "$file"; then
      problem "$file does not mention v$release_version"
    fi
  done
fi

if [[ "$problems" -ne 0 ]]; then
  echo "version alignment: $problems problem(s) for $release_version" >&2
  exit 1
fi

if [[ "$released" -eq 1 ]]; then
  echo "Server, library, UI packages, packaging and public release pages are aligned at $release_version."
else
  echo "Server, library, UI packages, packaging and public snippets are aligned at $release_version (not a released version: release-only checks skipped)."
fi
