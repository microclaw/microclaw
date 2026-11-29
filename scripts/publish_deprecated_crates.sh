#!/usr/bin/env bash
# Publish the final, deprecated releases of the three pre-1.0 crate names.
#
#   scripts/publish_deprecated_crates.sh             # dry run (default): package and verify
#   scripts/publish_deprecated_crates.sh --execute   # publish to crates.io
#
# `microclaw-core`, `microclaw-engine` and `microclaw-sdk` each get one last release,
# 0.32.0, that contains only a deprecation notice pointing to the `microclaw` crate
# (packaging/deprecated-crates/). They are published once, after `microclaw` 1.0.0 is on
# crates.io: the notice tells people to depend on a version that has to exist.
#
# --execute needs CARGO_REGISTRY_TOKEN with the `publish-update` scope for the three crate
# names, and refuses to run until crates.io serves `microclaw` >= 1.0.0 (override the
# required version with MICROCLAW_REPLACEMENT_VERSION, for a rehearsal only). A version
# that is already on crates.io is skipped, so the script can be re-run.
set -euo pipefail

mode="${1:---dry-run}"
if [[ "$mode" != "--dry-run" && "$mode" != "--execute" ]]; then
  echo "usage: $0 [--dry-run|--execute]" >&2
  exit 2
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crates_dir="$repo_root/packaging/deprecated-crates"
# Leaf first is not required (the crates have no dependencies); this is the old
# dependency order, kept so the three appear on crates.io in a familiar sequence.
crates=(microclaw-core microclaw-engine microclaw-sdk)
deprecated_version="0.32.0"
replacement_version="${MICROCLAW_REPLACEMENT_VERSION:-1.0.0}"

crates_io_curl=(
  curl
  --fail
  --silent
  --location
  --user-agent "microclaw-release/1.0 (https://github.com/microclaw/microclaw)"
)

# Build output goes outside the source directories so that nothing is left in the tree.
target_dir="${CARGO_TARGET_DIR:-$repo_root/target}/deprecated-crates"

manifest_field() {
  # manifest_field <crate> <jq filter on the package>
  cargo metadata --no-deps --format-version 1 \
    --manifest-path "$crates_dir/$1/Cargo.toml" | jq -r ".packages[0] | $2"
}

for crate_name in "${crates[@]}"; do
  manifest="$crates_dir/$crate_name/Cargo.toml"
  if [[ ! -f "$manifest" ]]; then
    echo "missing deprecated crate: $manifest" >&2
    exit 1
  fi
  name="$(manifest_field "$crate_name" '.name')"
  version="$(manifest_field "$crate_name" '.version')"
  dependency_count="$(manifest_field "$crate_name" '.dependencies | length')"
  if [[ "$name" != "$crate_name" ]]; then
    echo "$manifest declares package $name; expected $crate_name" >&2
    exit 1
  fi
  if [[ "$version" != "$deprecated_version" ]]; then
    echo "$crate_name is $version; the deprecation release is $deprecated_version" >&2
    exit 1
  fi
  if [[ "$dependency_count" != "0" ]]; then
    echo "$crate_name has $dependency_count dependencies; a deprecation release has none" >&2
    exit 1
  fi
  # The notice must name the replacement in the three places people read it.
  for file in README.md src/lib.rs; do
    if ! grep -q 'microclaw = ' "$crates_dir/$crate_name/$file"; then
      echo "$crate_name/$file does not give the replacement dependency line" >&2
      exit 1
    fi
    if ! grep -Fq 'https://microclaw.org/docs/sdk#migrating-from-microclaw-sdk-031' "$crates_dir/$crate_name/$file"; then
      echo "$crate_name/$file does not link to the migration section" >&2
      exit 1
    fi
  done
  if ! grep -q '^#!\[deprecated(' "$crates_dir/$crate_name/src/lib.rs"; then
    echo "$crate_name/src/lib.rs has no crate-level #![deprecated] attribute" >&2
    exit 1
  fi
done

if [[ "$mode" == "--dry-run" ]]; then
  for crate_name in "${crates[@]}"; do
    echo "== $crate_name $deprecated_version (dry run)"
    (
      cd "$crates_dir/$crate_name"
      cargo package --list --allow-dirty --target-dir "$target_dir"
      RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --quiet --target-dir "$target_dir"
      cargo publish --dry-run --allow-dirty --target-dir "$target_dir"
    )
  done
  echo "The three deprecation crates package and build at $deprecated_version."
  echo "Run with --execute, after microclaw $replacement_version is on crates.io, to publish them."
  exit 0
fi

if [[ -z "${CARGO_REGISTRY_TOKEN:-}" ]]; then
  echo "CARGO_REGISTRY_TOKEN is required" >&2
  exit 1
fi

# The notice sends people to `microclaw = "1"`: that release has to exist first.
if ! "${crates_io_curl[@]}" "https://crates.io/api/v1/crates/microclaw/$replacement_version" \
  | jq -e '.version.yanked == false' >/dev/null; then
  echo "microclaw $replacement_version is not on crates.io (or is yanked)." >&2
  echo "Publish the microclaw crate first; the deprecation notices point to it." >&2
  exit 1
fi

publish_crate() {
  local crate_name="$1"
  local publish_log publish_status attempt
  publish_log="$(mktemp)"
  for attempt in 1 2 3; do
    set +e
    (cd "$crates_dir/$crate_name" && cargo publish --target-dir "$target_dir") 2>&1 | tee "$publish_log"
    publish_status="${PIPESTATUS[0]}"
    set -e
    if [[ "$publish_status" == "0" ]]; then
      rm -f "$publish_log"
      return 0
    fi
    if grep -q "429 Too Many Requests" "$publish_log" && [[ "$attempt" != "3" ]]; then
      echo "crates.io rate limit reached; waiting 10 minutes before retrying $crate_name"
      sleep 600
      continue
    fi
    rm -f "$publish_log"
    return "$publish_status"
  done
}

for crate_name in "${crates[@]}"; do
  if "${crates_io_curl[@]}" "https://crates.io/api/v1/crates/$crate_name/$deprecated_version" >/dev/null; then
    echo "$crate_name $deprecated_version is already published; skipping"
    continue
  fi
  publish_crate "$crate_name"
  for attempt in $(seq 1 30); do
    if "${crates_io_curl[@]}" "https://crates.io/api/v1/crates/$crate_name/$deprecated_version" >/dev/null; then
      break
    fi
    if [[ "$attempt" == "30" ]]; then
      echo "timed out waiting for $crate_name $deprecated_version to reach crates.io" >&2
      exit 1
    fi
    sleep 10
  done
done

echo "Published the deprecation releases: ${crates[*]} $deprecated_version."
