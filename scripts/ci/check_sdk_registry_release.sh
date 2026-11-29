#!/usr/bin/env bash
# Post-publish verification: build a scratch application against `microclaw = "=<version>"`
# from crates.io, once per feature preset (`minimal`, `runtime`, `standard`, `full`).
#
#   scripts/ci/check_sdk_registry_release.sh 1.0.0
#
# The application is the downstream-consumer fixture (tests/sdk-consumer) with its path
# dependency replaced by the registry version, copied to a temporary directory so that
# nothing of this workspace (lockfile, features, patches) reaches the build.
#
# Rehearsal before a release, without crates.io: build the same scratch application
# against a packaged archive that `cargo package` unpacked.
#
#   cargo package -p microclaw --locked --allow-dirty
#   scripts/ci/check_sdk_registry_release.sh 1.0.0 --package-dir target/package/microclaw-1.0.0
set -euo pipefail

version="${1:-}"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$ ]]; then
  echo "usage: $0 VERSION [--package-dir DIR]" >&2
  exit 2
fi
shift
package_dir=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --package-dir)
      package_dir="${2:?--package-dir requires a directory}"
      shift 2
      ;;
    *)
      echo "usage: $0 VERSION [--package-dir DIR]" >&2
      exit 2
      ;;
  esac
done

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixture="$repo_root/tests/sdk-consumer"

if [[ -n "$package_dir" ]]; then
  package_dir="$(cd "$package_dir" && pwd)"
  packaged_version="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$package_dir/Cargo.toml" | head -n 1)"
  if [[ "$packaged_version" != "$version" ]]; then
    echo "$package_dir is microclaw $packaged_version; expected $version" >&2
    exit 1
  fi
  dependency="microclaw = { version = \"=${version}\", path = \"${package_dir}\", default-features = false }"
  source_label="the packaged archive at $package_dir"
else
  dependency="microclaw = { version = \"=${version}\", default-features = false }"
  source_label="crates.io"
fi

consumer_dir="$(mktemp -d)"
trap 'rm -rf "$consumer_dir"' EXIT
mkdir -p "$consumer_dir/src"
cp "$fixture/src/main.rs" "$consumer_dir/src/main.rs"

# The fixture manifest with exactly one line changed: the `microclaw` dependency.
awk -v dependency="$dependency" '
  /^microclaw = \{ path = / { print dependency; replaced++; next }
  { print }
  END { if (replaced != 1) { exit 3 } }
' "$fixture/Cargo.toml" > "$consumer_dir/Cargo.toml" || {
  echo "tests/sdk-consumer/Cargo.toml no longer has the expected microclaw path dependency line" >&2
  exit 1
}
if grep -q 'path = "\.\./' "$consumer_dir/Cargo.toml"; then
  echo "the scratch manifest still points into the repository" >&2
  exit 1
fi

manifest="$consumer_dir/Cargo.toml"

if [[ -z "$package_dir" ]]; then
  # A freshly published version can take a few minutes to appear in the crates.io index
  # that cargo reads, so wait for it before building.
  attempts="${SDK_REGISTRY_WAIT_ATTEMPTS:-30}"
  for attempt in $(seq 1 "$attempts"); do
    if cargo generate-lockfile --quiet --manifest-path "$manifest" 2>/dev/null; then
      break
    fi
    if [[ "$attempt" -eq "$attempts" ]]; then
      echo "microclaw ${version} is still not resolvable from crates.io" >&2
      cargo generate-lockfile --manifest-path "$manifest"
      exit 1
    fi
    echo "Waiting for microclaw ${version} in the crates.io index (${attempt}/${attempts})"
    sleep 20
  done
else
  cargo generate-lockfile --quiet --manifest-path "$manifest"
fi

resolved="$(cargo metadata --format-version 1 --manifest-path "$manifest" \
  | jq -r '.packages[] | select(.name == "microclaw") | "\(.version) \(.source // "path")"')"
echo "Resolved microclaw: $resolved"
if [[ "${resolved%% *}" != "$version" ]]; then
  echo "the scratch application resolved microclaw ${resolved%% *}; expected $version" >&2
  exit 1
fi
if [[ -z "$package_dir" && "$resolved" != *"registry+https://github.com/rust-lang/crates.io-index"* ]]; then
  echo "microclaw was not resolved from crates.io: $resolved" >&2
  exit 1
fi

# One shared target directory keeps the four builds from recompiling common dependencies.
export CARGO_TARGET_DIR="${SDK_REGISTRY_TARGET_DIR:-$consumer_dir/target}"
for preset in minimal runtime standard full; do
  echo "== registry consumer: ${preset}"
  cargo run --quiet --manifest-path "$manifest" --no-default-features --features "$preset"
done

echo "Verified microclaw ${version} from ${source_label} with the minimal, runtime, standard and full presets."
