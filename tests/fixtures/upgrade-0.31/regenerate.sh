#!/usr/bin/env bash
# Rebuild tests/fixtures/upgrade-0.31/microclaw.db: a data directory as
# MicroClaw 0.31.0 leaves it. The schema is created by the real 0.31.0 binary
# (never by current code); the rows come from seed.sql.
#
#   ./regenerate.sh                      # builds v0.31.0 from the git tag (10+ minutes)
#   ./regenerate.sh /path/to/microclaw   # uses an existing 0.31.0 binary
#
# Needs: git, cargo, sqlite3. Commit the resulting microclaw.db.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${1:-}"

if [ -z "$BIN" ]; then
  REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
  SRC="$(mktemp -d)"
  git -C "$REPO" archive v0.31.0 | tar -x -C "$SRC"
  # The binary embeds web/dist; an empty shell is enough for this purpose.
  mkdir -p "$SRC/web/dist/assets"
  printf '<!doctype html><title>fixture</title>' > "$SRC/web/dist/index.html"
  : > "$SRC/web/dist/assets/app.js"
  cp "$REPO/icon.png" "$SRC/web/dist/icon.png"
  (cd "$SRC" && MICROCLAW_SKIP_WEB_BUILD=1 cargo build -p microclaw --bin microclaw)
  BIN="$SRC/target/debug/microclaw"
fi

case "$("$BIN" version)" in
  *0.31.0*) ;;
  *) echo "expected a 0.31.0 binary, got: $("$BIN" version)" >&2; exit 1 ;;
esac

WORK="$(mktemp -d)"
cp "$HERE/microclaw.config.yaml" "$WORK/"
cd "$WORK"
export MICROCLAW_CONFIG="$WORK/microclaw.config.yaml"

# Opening the database with 0.31.0 creates its schema (v44). Setting and then
# clearing a password leaves the fresh-install state: no operator password.
"$BIN" web password fixture-temporary-password >/dev/null
"$BIN" web password-clear >/dev/null

DB="$WORK/microclaw.data/runtime/microclaw.db"
sqlite3 "$DB" < "$HERE/seed.sql"
sqlite3 "$DB" "DELETE FROM audit_logs; DELETE FROM auth_sessions;"
sqlite3 "$DB" "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE; VACUUM;" >/dev/null

echo "schema version: $(sqlite3 "$DB" "SELECT value FROM db_meta WHERE key='schema_version'")"
cp "$DB" "$HERE/microclaw.db"
echo "wrote $HERE/microclaw.db ($(wc -c < "$HERE/microclaw.db") bytes)"
