#!/usr/bin/env bash
# Move every mechanical version string from the current version to a new one.
#
#   scripts/bump_version.sh 1.0.0            # edit the files
#   scripts/bump_version.sh 1.0.0 --check    # only list what would change
#
# It edits, line by line and only where the line is known to carry the release version:
#
#   Cargo.toml                         [package] version, and the two `microclaw = { version = "=…" }` pins
#   crates/microclaw/Cargo.toml        [package] version
#   Cargo.lock                         the `microclaw` and `microclaw-server` entries
#   tests/sdk-consumer/Cargo.lock      the `microclaw` entry
#   web/package.json, site/package.json
#   web/package-lock.json, site/package-lock.json   the two root `version` lines
#   flake.nix, nix/nixpkgs/package.nix
#   README.md, README_CN.md, site/docs/sdk-*.md, docs/operations/rust-sdk-release.md
#                                      `microclaw = { version = "…" }` snippets
#
# It never runs `cargo update` or `npm install` (both move third-party versions) and never
# rewrites a lockfile wholesale (`"node": ">=0.10.0"` ranges look like versions too).
#
# It does NOT write prose. After it, edit by hand and then run
# scripts/ci/check_version_alignment.sh, which lists anything still missing:
#
#   README.md, README_CN.md, site/docs/overview.md   the "latest release" paragraph
#   CHANGELOG.md                                     `## <version> - <date>` heading
#   packaging/deprecated-crates/                     NOT bumped: those crates stay at 0.32.0
set -euo pipefail

new_version=""
check_only=0
for arg in "$@"; do
  case "$arg" in
    --check) check_only=1 ;;
    -h|--help)
      sed -n '2,27p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      if [[ -n "$new_version" ]]; then
        echo "usage: $0 <new-version> [--check]" >&2
        exit 2
      fi
      new_version="${arg#v}"
      ;;
  esac
done
if ! [[ "$new_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$ ]]; then
  echo "usage: $0 <new-version> [--check]" >&2
  exit 2
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

old_version="$(awk '
  /^\[package\][[:space:]]*$/ { in_package = 1; next }
  /^\[/ { in_package = 0 }
  in_package && /^version[[:space:]]*=/ {
    gsub(/^version[[:space:]]*=[[:space:]]*"|"[[:space:]]*$/, "")
    print
    exit
  }
' Cargo.toml)"
if [[ -z "$old_version" ]]; then
  echo "could not read the current version from Cargo.toml" >&2
  exit 1
fi
if [[ "$old_version" == "$new_version" ]]; then
  echo "Cargo.toml is already at $new_version" >&2
  exit 1
fi

changed_files=0

# Rewrite a file with an awk program that receives `old` and `new`; the program must set
# `changed` to the number of lines it rewrote and print every line.
rewrite() {
  local file="$1"
  local expected="$2"
  local program="$3"
  local tmp count
  tmp="$(mktemp)"
  count="$(awk -v old="$old_version" -v new="$new_version" "$program"'
    END { print changed + 0 > "/dev/stderr" }' "$file" 2>&1 >"$tmp")"
  if [[ "$count" != "$expected" ]]; then
    rm -f "$tmp"
    echo "$file: expected to change $expected line(s), found $count; nothing was written to it" >&2
    return 1
  fi
  if [[ "$check_only" -eq 1 ]]; then
    echo "would change $count line(s) in $file"
    rm -f "$tmp"
  else
    cat "$tmp" > "$file"
    rm -f "$tmp"
    echo "changed $count line(s) in $file"
  fi
  changed_files=$((changed_files + 1))
}

# A literal (not regex) replacement of the first `from` on a line.
awk_replace='
  function replace_literal(line, from, to,    at) {
    at = index(line, from)
    if (at == 0) { return line }
    return substr(line, 1, at - 1) to substr(line, at + length(from))
  }
'

# [package] version of a Cargo manifest.
manifest_program="$awk_replace"'
  /^\[package\][[:space:]]*$/ { in_package = 1; print; next }
  /^\[/ { in_package = 0 }
  in_package && /^version[[:space:]]*=/ && index($0, "\"" old "\"") {
    print replace_literal($0, "\"" old "\"", "\"" new "\""); changed++; next
  }
'

# Root manifest: the [package] version plus the exact library pins.
root_manifest_program="$manifest_program"'
  /^microclaw = \{ version = "=/ && index($0, "\"=" old "\"") {
    print replace_literal($0, "\"=" old "\"", "\"=" new "\""); changed++; next
  }
  { print }
'
rewrite Cargo.toml 3 "$root_manifest_program"
rewrite crates/microclaw/Cargo.toml 1 "$manifest_program"'{ print }'

# Lockfile entries of our own packages only.
lock_program="$awk_replace"'
  $0 == "[[package]]" { ours = 0 }
  $0 == "name = \"microclaw\"" || $0 == "name = \"microclaw-server\"" { ours = 1; print; next }
  ours && $0 == "version = \"" old "\"" { print "version = \"" new "\""; changed++; ours = 0; next }
  { print }
'
rewrite Cargo.lock 2 "$lock_program"
rewrite tests/sdk-consumer/Cargo.lock 1 "$lock_program"

# package.json: the top-level "version" (the first one in the file).
package_json_program="$awk_replace"'
  !done && /^  "version": "/ && index($0, "\"" old "\"") {
    print replace_literal($0, "\"" old "\"", "\"" new "\""); changed++; done = 1; next
  }
  { print }
'
# package-lock.json: the top-level "version" and the one of the root package (`"": {`).
package_lock_program="$awk_replace"'
  /^  "version": "/ && !top && index($0, "\"" old "\"") {
    print replace_literal($0, "\"" old "\"", "\"" new "\""); changed++; top = 1; next
  }
  /^    "": \{/ { in_root = 1 }
  in_root && /^      "version": "/ && index($0, "\"" old "\"") {
    print replace_literal($0, "\"" old "\"", "\"" new "\""); changed++; in_root = 0; next
  }
  /^    \},?$/ { in_root = 0 }
  { print }
'
for package_dir in web site; do
  rewrite "$package_dir/package.json" 1 "$package_json_program"
  rewrite "$package_dir/package-lock.json" 2 "$package_lock_program"
done

# Nix: `version = "<old>";` of the microclaw package (the web-assets helper derivation in
# flake.nix has its own fixed version).
nix_program="$awk_replace"'
  index($0, "version = \"" old "\";") {
    print replace_literal($0, "version = \"" old "\";", "version = \"" new "\";"); changed++; next
  }
  { print }
'
rewrite flake.nix 1 "$nix_program"
rewrite nix/nixpkgs/package.nix 1 "$nix_program"

# Installation snippets: lines that name the `microclaw` crate with the old version.
snippet_program="$awk_replace"'
  /^microclaw = \{ version = "/ && index($0, "version = \"" old "\"") {
    print replace_literal($0, "version = \"" old "\"", "version = \"" new "\""); changed++; next
  }
  { print }
'
rewrite README.md 1 "$snippet_program"
rewrite README_CN.md 1 "$snippet_program"
rewrite site/docs/sdk-quickstart.md 1 "$snippet_program"
rewrite site/docs/sdk-features.md 3 "$snippet_program"
rewrite site/docs/sdk-workers.md 1 "$snippet_program"
rewrite site/docs/sdk-tools.md 1 "$snippet_program"
rewrite docs/operations/rust-sdk-release.md 1 "$snippet_program"

echo
if [[ "$check_only" -eq 1 ]]; then
  echo "$changed_files file(s) would move from $old_version to $new_version."
else
  echo "$changed_files file(s) moved from $old_version to $new_version."
fi
cat <<EOF
Still to do by hand:
  - README.md, README_CN.md, site/docs/overview.md: the "latest release" paragraph
    (name v$new_version, link releases/tag/v$new_version, drop any "not released" wording)
  - CHANGELOG.md: turn the unreleased heading into "## $new_version - $(date -u +%Y-%m-%d)"
  - scripts/ci/check_version_alignment.sh: remove a version from unreleased_versions only
    if it is being released after all
Then run: scripts/ci/check_version_alignment.sh && cargo metadata --locked --format-version 1 >/dev/null
EOF
