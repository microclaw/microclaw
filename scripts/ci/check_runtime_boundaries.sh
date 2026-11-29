#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

# The presets are cargo features of the single library crate `microclaw`.
for preset in minimal standard full; do
  cargo test -p microclaw --no-default-features --features "$preset" --lib --examples
done

# `minimal` is protocol-only: no Agent Engine dependency may leak into its tree.
minimal_tree="$(cargo tree -p microclaw --no-default-features --features minimal -e normal --prefix none)"
for forbidden in tokio reqwest rusqlite typst opentelemetry; do
  if printf '%s\n' "$minimal_tree" | cut -d' ' -f1 | grep -Fxq "$forbidden"; then
    printf 'microclaw minimal must not depend on %s\n' "$forbidden" >&2
    exit 1
  fi
done

standard_tree="$(cargo tree -p microclaw --no-default-features --features standard -e normal --prefix none)"
for forbidden in typst typst-pdf typst-layout; do
  if printf '%s\n' "$standard_tree" | cut -d' ' -f1 | grep -Fxq "$forbidden"; then
    printf 'microclaw standard must not depend on %s\n' "$forbidden" >&2
    exit 1
  fi
done

library_tree="$(cargo tree -p microclaw -e normal --all-features --prefix none)"
if printf '%s\n' "$library_tree" | cut -d' ' -f1 | grep -Fxq microclaw-server; then
  printf 'microclaw must not depend on the Server package\n' >&2
  exit 1
fi

library_direct_tree="$(cargo tree -p microclaw -e normal --all-features --depth 1 --prefix none)"
for forbidden in microclaw-server axum teloxide serenity; do
  if printf '%s\n' "$library_direct_tree" | cut -d' ' -f1 | grep -Fxq "$forbidden"; then
    printf 'microclaw must not directly depend on product/UI package %s\n' "$forbidden" >&2
    exit 1
  fi
done
