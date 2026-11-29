#!/usr/bin/env bash
# Build and run the downstream-consumer fixture once per feature preset. The fixture lives
# outside the workspace, so it sees the library exactly as an embedding host does. `--locked`:
# a dependency change in the library must come with tests/sdk-consumer/Cargo.lock updated.
set -euo pipefail

manifest="tests/sdk-consumer/Cargo.toml"
for preset in minimal runtime standard full; do
  echo "== sdk-consumer: ${preset}"
  cargo run --quiet --locked --manifest-path "${manifest}" --no-default-features --features "${preset}"
done
