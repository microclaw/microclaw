#!/usr/bin/env bash
# Guard the dependency weight of the library's feature presets.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

# Plain `cargo tree` output: CI sets CARGO_TERM_COLOR=always, and colour codes would
# hide the ` (*)` duplicate markers from the filters below and inflate the counts.
export CARGO_TERM_COLOR=never

# Upper bounds for the number of crates in a preset's normal dependency tree, counted for
# every target at once (`cargo tree -e normal --target all --prefix none | sort -u | wc -l`,
# the library itself included), so the count is the same on Linux, macOS and Windows.
# Measured for 1.0.0: minimal 20, runtime 30, standard 250. Raise a bound only on purpose,
# in the same change that adds the dependency, and say why in the pull request.
max_minimal_crates=24
max_runtime_crates=40
max_standard_crates=260

tree() {
  cargo tree -p microclaw --no-default-features --features "$1" -e normal --prefix none \
    | sed 's/ (\*)$//' | sort -u
}

has_crate() {
  cut -d' ' -f1 | grep -Fxq "$1"
}

# The presets are cargo features of the single library crate `microclaw`.
for preset in minimal runtime standard full; do
  cargo test -p microclaw --no-default-features --features "$preset" --lib --examples
done

# `minimal` is protocol-only: no async runtime and no Agent Engine dependency.
minimal_tree="$(tree minimal)"
for forbidden in tokio async-trait reqwest rusqlite typst opentelemetry rmcp; do
  if has_crate "$forbidden" <<<"$minimal_tree"; then
    printf 'microclaw minimal must not depend on %s\n' "$forbidden" >&2
    exit 1
  fi
done

# `runtime` is the run lifecycle around a host executor: Tokio, but no Agent Engine.
runtime_tree="$(tree runtime)"
for forbidden in reqwest rusqlite rmcp typst opentelemetry serde_yaml; do
  if has_crate "$forbidden" <<<"$runtime_tree"; then
    printf 'microclaw runtime must not depend on %s\n' "$forbidden" >&2
    exit 1
  fi
done

# `standard` is the Agent Engine without the optional subsystems: PDF rendering (Typst),
# OpenTelemetry, ACP, the WebSocket Worker transport, and the Server's command-line parser.
standard_tree="$(tree standard)"
for forbidden in typst typst-pdf typst-layout pulldown-cmark opentelemetry opentelemetry_sdk \
  opentelemetry-otlp opentelemetry-proto prost agent-client-protocol tokio-tungstenite clap \
  qrcode; do
  if has_crate "$forbidden" <<<"$standard_tree"; then
    printf 'microclaw standard must not depend on %s\n' "$forbidden" >&2
    exit 1
  fi
done

check_bound() {
  local preset="$1" max="$3" count
  count="$(cargo tree -p microclaw --no-default-features --features "$preset" -e normal \
    --target all --prefix none | sed 's/ (\*)$//' | sort -u | wc -l | tr -d ' ')"
  printf 'microclaw %s: %s crates (limit %s)\n' "$preset" "$count" "$max"
  if (( count > max )); then
    printf 'microclaw %s grew to %s crates; the limit is %s. See the comment at the top of %s.\n' \
      "$preset" "$count" "$max" "${BASH_SOURCE[0]}" >&2
    exit 1
  fi
}
check_bound minimal "$minimal_tree" "$max_minimal_crates"
check_bound runtime "$runtime_tree" "$max_runtime_crates"
check_bound standard "$standard_tree" "$max_standard_crates"

# `full` must not pull in the Server-only pieces either.
full_tree="$(tree full)"
for forbidden in clap qrcode; do
  if has_crate "$forbidden" <<<"$full_tree"; then
    printf 'microclaw full must not depend on %s\n' "$forbidden" >&2
    exit 1
  fi
done

library_tree="$(cargo tree -p microclaw -e normal --all-features --prefix none)"
if printf '%s\n' "$library_tree" | has_crate microclaw-server; then
  printf 'microclaw must not depend on the Server package\n' >&2
  exit 1
fi

library_direct_tree="$(cargo tree -p microclaw -e normal --all-features --depth 1 --prefix none)"
for forbidden in microclaw-server axum teloxide serenity; do
  if printf '%s\n' "$library_direct_tree" | has_crate "$forbidden"; then
    printf 'microclaw must not directly depend on product/UI package %s\n' "$forbidden" >&2
    exit 1
  fi
done
