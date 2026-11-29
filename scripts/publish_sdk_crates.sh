#!/usr/bin/env bash
# Check or publish the one published crate, `microclaw` (crates/microclaw).
#
#   scripts/publish_sdk_crates.sh            # --check (default): everything short of uploading
#   scripts/publish_sdk_crates.sh --execute  # publish to crates.io (protected workflow only)
#
# The Server package (`microclaw-server`) is never published. The three pre-1.0 crate
# names get a final deprecation release from scripts/publish_deprecated_crates.sh.
#
# --check proves the package is self-contained and safe to publish:
#   - the library and the Server package carry the same version;
#   - neither the default features nor the docs.rs feature set enable `server-internals`
#     or `cli` (both are Server-only and exempt from semver);
#   - the packaged file list has the built-in Skills, the README and the LICENSE, and
#     nothing outside the crate;
#   - the README has no link that only works inside the repository;
#   - the .crate archive is under the crates.io size limit;
#   - `cargo publish --dry-run` builds the packaged crate on its own, outside the workspace;
#   - the docs build with the docs.rs feature set and `-D warnings`.
# Set MICROCLAW_PUBLISH_CHECK_FAST=1 to skip the two builds (packaging checks only).
set -euo pipefail

mode="${1:---check}"
if [[ "${mode}" != "--check" && "${mode}" != "--execute" ]]; then
  echo "usage: $0 [--check|--execute]" >&2
  exit 2
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

crate_name="microclaw"
# crates.io rejects archives above 10 MB.
max_crate_bytes=$((10 * 1024 * 1024))

crates_io_curl=(
  curl
  --fail
  --silent
  --location
  --user-agent "microclaw-release/1.0 (https://github.com/microclaw/microclaw)"
)

fail() {
  echo "publish check: $*" >&2
  exit 1
}

metadata="$(cargo metadata --no-deps --format-version 1)"
package="$(jq -c --arg name "$crate_name" '.packages[] | select(.name == $name)' <<<"$metadata")"
if [[ -z "$package" ]]; then
  fail "the workspace has no package named $crate_name"
fi
workspace_version="$(jq -r '.version' <<<"$package")"
server_version="$(jq -r '.packages[] | select(.name == "microclaw-server") | .version' <<<"$metadata")"
if [[ "$server_version" != "$workspace_version" ]]; then
  fail "$crate_name is $workspace_version but microclaw-server is ${server_version:-missing}"
fi
if [[ "$(jq -r '.publish | if . == null then "any" else (. | length | tostring) end' <<<"$package")" == "0" ]]; then
  fail "$crate_name has publish = false"
fi
if [[ "$(jq -r '.packages[] | select(.name == "microclaw-server") | .publish | length' <<<"$metadata")" != "0" ]]; then
  fail "microclaw-server must keep publish = false"
fi

# --- Feature hygiene -------------------------------------------------------------------

# Every feature reachable from a feature list, following `feature -> [features]` edges.
feature_closure() {
  jq -r --argjson start "$1" '
    .features as $features
    | def closure(seen; todo):
        if (todo | length) == 0 then seen
        else
          (todo[0]) as $name
          | if (seen | index($name)) then closure(seen; todo[1:])
            else closure(seen + [$name]; todo[1:] + (($features[$name] // []) | map(select(startswith("dep:") | not) | select(contains("/") | not))))
            end
        end;
      closure([]; $start) | .[]' <<<"$package"
}

docs_rs_features="$(jq -c '.metadata.docs.rs.features // []' <<<"$package")"
for forbidden in server-internals cli; do
  if feature_closure '["default"]' | grep -Fxq "$forbidden"; then
    fail "the default features enable \`$forbidden\`, which is Server-only"
  fi
  if feature_closure "$docs_rs_features" | grep -Fxq "$forbidden"; then
    fail "[package.metadata.docs.rs] enables \`$forbidden\`; it must not be documented as public API"
  fi
  for preset in minimal runtime standard full; do
    if feature_closure "[\"$preset\"]" | grep -Fxq "$forbidden"; then
      fail "the \`$preset\` preset enables \`$forbidden\`, which is Server-only"
    fi
  done
done
if [[ "$(jq -r '.metadata.docs.rs.all_features // .metadata.docs.rs."all-features" // false' <<<"$package")" == "true" ]]; then
  fail "[package.metadata.docs.rs] uses all-features, which would document \`server-internals\`"
fi
if [[ "$docs_rs_features" == "[]" ]]; then
  fail "[package.metadata.docs.rs] lists no features; docs.rs would build the defaults only"
fi

# --- Package contents ------------------------------------------------------------------

crate_dir="$(dirname "$(jq -r '.manifest_path' <<<"$package")")"
file_list="$(cargo package -p "$crate_name" --locked --allow-dirty --list)"

for required in Cargo.toml Cargo.toml.orig Cargo.lock README.md src/lib.rs; do
  if ! grep -Fxq "$required" <<<"$file_list"; then
    fail "the package does not contain $required"
  fi
done
skill_files="$(grep -c '^skills/built-in/.*/SKILL\.md$' <<<"$file_list" || true)"
source_skill_files="$(find "$crate_dir/skills/built-in" -name SKILL.md | wc -l | tr -d ' ')"
if [[ "$skill_files" -eq 0 || "$skill_files" != "$source_skill_files" ]]; then
  fail "the package has $skill_files built-in SKILL.md files; the source tree has $source_skill_files"
fi
if grep -Eq '^(\.\./|/)' <<<"$file_list"; then
  fail "the package lists a path outside the crate directory"
fi
if ! grep -Fxq LICENSE <<<"$file_list"; then
  fail "the package does not contain LICENSE (the MIT text has to travel with the archive)"
fi
if ! cmp -s "$crate_dir/LICENSE" LICENSE; then
  fail "crates/microclaw/LICENSE differs from the repository LICENSE"
fi

# The packaged manifest must not point at anything in the repository.
packaged_manifest_paths="$(
  sed -n 's/^[[:space:]]*path[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$crate_dir/Cargo.toml" \
    | grep -E '^(\.\./|/)' || true
)"
if [[ -n "$packaged_manifest_paths" ]]; then
  fail "crates/microclaw/Cargo.toml has a path outside the crate: $packaged_manifest_paths"
fi

# Source that reaches outside the crate (`include_str!("../../../README.md")`, a Skills
# directory at the repository root) builds in the workspace and breaks once published.
if grep -rnE '(include_str|include_bytes|include_dir|include)!\([^)]*CARGO_MANIFEST_DIR[^)]*"/\.\./' "$crate_dir/src" >/dev/null; then
  fail "the crate includes a file from outside its own directory"
fi

# crates.io renders the README from the archive: a relative link only works on GitHub.
readme="$crate_dir/$(jq -r '.readme // "README.md"' <<<"$package")"
relative_links="$(
  grep -oE '\]\([^)]+\)' "$readme" \
    | sed -E 's/^\]\(//; s/\)$//' \
    | grep -Ev '^(https?:|mailto:|#)' || true
)"
if [[ -n "$relative_links" ]]; then
  fail "crates/microclaw/README.md has links that do not work on crates.io: $(tr '\n' ' ' <<<"$relative_links")"
fi

if [[ "${MICROCLAW_PUBLISH_CHECK_FAST:-0}" == "1" && "${mode}" == "--check" ]]; then
  echo "Package contents and features of $crate_name $workspace_version are valid (builds skipped)."
  exit 0
fi

check_archive_size() {
  local archive size
  # `cargo package` leaves the archive in target/package; `cargo publish` (also with
  # --dry-run) leaves it in target/package/tmp-crate.
  archive=""
  for candidate in \
    "${CARGO_TARGET_DIR:-target}/package/${crate_name}-${workspace_version}.crate" \
    "${CARGO_TARGET_DIR:-target}/package/tmp-crate/${crate_name}-${workspace_version}.crate"; do
    if [[ -f "$candidate" ]]; then
      archive="$candidate"
    fi
  done
  if [[ -z "$archive" ]]; then
    fail "the packaged archive ${crate_name}-${workspace_version}.crate was not found under target/package"
  fi
  size="$(wc -c < "$archive" | tr -d ' ')"
  echo "$(basename "$archive"): $size bytes (limit $max_crate_bytes)"
  if (( size > max_crate_bytes )); then
    fail "the archive is $size bytes; crates.io accepts at most $max_crate_bytes"
  fi
}

if [[ "${mode}" == "--check" ]]; then
  # Packages the crate, unpacks it under target/package and builds it there with its
  # default features: the same thing `cargo publish` does before uploading.
  cargo publish -p "$crate_name" --locked --allow-dirty --dry-run
  check_archive_size

  # docs.rs builds exactly this feature set.
  docs_features="$(jq -r 'join(",")' <<<"$docs_rs_features")"
  RUSTDOCFLAGS="-D warnings" cargo doc -p "$crate_name" --locked --no-deps --features "$docs_features"

  echo "$crate_name $workspace_version is ready to publish."
  echo "Run with --execute only from the protected publication workflow."
  exit 0
fi

if [[ -z "${CARGO_REGISTRY_TOKEN:-}" ]]; then
  echo "CARGO_REGISTRY_TOKEN is required" >&2
  exit 1
fi

if "${crates_io_curl[@]}" "https://crates.io/api/v1/crates/${crate_name}/${workspace_version}" >/dev/null; then
  echo "${crate_name} ${workspace_version} is already published; nothing to do"
  exit 0
fi

publish_log="$(mktemp)"
trap 'rm -f "$publish_log"' EXIT
published=0
for attempt in 1 2 3; do
  set +e
  cargo publish -p "${crate_name}" --locked 2>&1 | tee "${publish_log}"
  publish_status="${PIPESTATUS[0]}"
  set -e

  if [[ "${publish_status}" == "0" ]]; then
    published=1
    break
  fi
  if grep -q "429 Too Many Requests" "${publish_log}" && [[ "${attempt}" != "3" ]]; then
    echo "crates.io rate limit reached; waiting 10 minutes before retrying ${crate_name}"
    sleep 600
    continue
  fi
  if grep -Eq "403 Forbidden|does not have permission|not allowed to publish|invalid (API )?token" "${publish_log}"; then
    echo "::error::crates.io refused the token for ${crate_name}." >&2
    echo "The CARGO_REGISTRY_TOKEN of the crates-io environment may be scoped to the old crate" >&2
    echo "names (microclaw-core, microclaw-engine, microclaw-sdk). It needs the publish-update" >&2
    echo "scope for the crate \`microclaw\`. See docs/operations/rust-sdk-release.md." >&2
  fi
  exit "${publish_status}"
done
if [[ "$published" -ne 1 ]]; then
  exit 1
fi
check_archive_size

for attempt in $(seq 1 30); do
  if "${crates_io_curl[@]}" "https://crates.io/api/v1/crates/${crate_name}/${workspace_version}" >/dev/null; then
    break
  fi
  if [[ "${attempt}" == "30" ]]; then
    echo "timed out waiting for ${crate_name} ${workspace_version} to reach crates.io" >&2
    exit 1
  fi
  sleep 10
done

echo "Published ${crate_name} ${workspace_version}."
