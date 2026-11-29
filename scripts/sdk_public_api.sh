#!/usr/bin/env bash
# Print the public API of the `microclaw` library as Markdown (or its item count).
#
#   scripts/sdk_public_api.sh > docs/operations/sdk-public-api-1.0.md
#   scripts/sdk_public_api.sh --count
#   scripts/sdk_public_api.sh --features standard --count
#
# Uses rustdoc's JSON output, which needs RUSTC_BOOTSTRAP=1 on a stable toolchain. The
# `server-internals` and `cli` features are never enabled: they are not part of the API.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

features="full,test-support"
passthrough=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --features) features="$2"; shift 2 ;;
    *) passthrough+=("$1"); shift ;;
  esac
done

target_dir="${CARGO_TARGET_DIR:-target}/sdk-public-api"
RUSTC_BOOTSTRAP=1 cargo rustdoc -p microclaw --lib --no-default-features --features "$features" \
  --target-dir "$target_dir" --quiet -- -Z unstable-options --output-format json >&2
python3 scripts/sdk_public_api.py "$target_dir/doc/microclaw.json" ${passthrough[@]+"${passthrough[@]}"}
