#!/usr/bin/env bash
# Fail when the public API of the `microclaw` library breaks compatibility with the last
# published release without a major version bump.
#
# Checked twice: with default features and with `full`. `server-internals` and `cli` are
# exempt from semver and are never part of the checked surface, so `--all-features` must
# not be used here.
#
# The baseline is the newest non-yanked `microclaw` release on crates.io that is 1.0.0 or
# later. Before 1.0.0 is published there is none (crates.io only carries an empty 0.0.1
# placeholder): the check then reports that and passes. From the first 1.x release on it
# is enforced on every pull request.
#
# Override the baseline with MICROCLAW_SEMVER_BASELINE=<version>.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

baseline="${MICROCLAW_SEMVER_BASELINE:-}"
if [[ -z "$baseline" ]]; then
  # A failed request is an error, not "no baseline": a network problem must not turn the
  # check into a silent pass.
  versions_json="$(curl --fail --silent --show-error --location \
    --user-agent "microclaw-ci (https://github.com/microclaw/microclaw)" \
    "https://crates.io/api/v1/crates/microclaw")"
  baseline="$(jq -r '
    [ .versions[]
      | select(.yanked | not)
      | .num
      | select(test("^[1-9][0-9]*\\.[0-9]+\\.[0-9]+$")) ]
    | sort_by(split(".") | map(tonumber))
    | last // empty' <<<"$versions_json")"
fi

if [[ -z "$baseline" ]]; then
  echo "No published microclaw release >= 1.0.0 on crates.io yet: there is no API baseline."
  echo "Skipping cargo semver-checks. This is expected until 1.0.0 is published."
  exit 0
fi

echo "Checking the microclaw public API against ${baseline}"
cargo semver-checks --package microclaw --baseline-version "$baseline" --default-features
cargo semver-checks --package microclaw --baseline-version "$baseline" \
  --only-explicit-features --features full
