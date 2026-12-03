#!/usr/bin/env bash
# Checks an installed `microclaw` binary on a fresh machine.
#   install_smoke.sh foreground   start it by hand with a web-only config
#   install_smoke.sh service      install the systemd --user service
# In both modes the Server must answer GET /api/v1/health and `doctor` must
# finish. Used by .github/workflows/install-smoke.yml.
set -euo pipefail

MODE="${1:-foreground}"
PORT="${MICROCLAW_SMOKE_PORT:-18981}"
ROOT="$(mktemp -d)"
export MICROCLAW_CONFIG="$ROOT/microclaw.config.yaml"

cat >"$MICROCLAW_CONFIG" <<YAML
version: 1
llm_provider: "anthropic"
api_key: "sk-ant-install-smoke-placeholder"
model: "claude-sonnet-5-5"
data_dir: "$ROOT/data"
working_dir: "$ROOT/work"
web_host: "127.0.0.1"
web_port: $PORT
channels:
  web:
    enabled: true
YAML

wait_for_health() {
  for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:$PORT/api/v1/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

microclaw --version
cd "$ROOT"
# doctor reports findings with its exit code; here it only has to run.
microclaw doctor || echo "doctor exit code: $?"

case "$MODE" in
  foreground)
    microclaw start >"$ROOT/server.log" 2>&1 &
    pid=$!
    trap 'kill "$pid" 2>/dev/null || true' EXIT
    if ! wait_for_health; then
      echo "server did not answer /api/v1/health" >&2
      cat "$ROOT/server.log" >&2
      exit 1
    fi
    echo "health ok (foreground)"
    ;;
  service)
    trap 'microclaw gateway uninstall || true' EXIT
    microclaw gateway install --force
    if ! wait_for_health; then
      echo "service did not answer /api/v1/health" >&2
      microclaw gateway status || true
      microclaw gateway logs 100 || true
      exit 1
    fi
    echo "health ok (service)"
    microclaw gateway status
    microclaw gateway restart
    sleep 2
    wait_for_health || { echo "no health after restart" >&2; microclaw gateway logs 100 || true; exit 1; }
    echo "health ok after restart"
    microclaw gateway stop
    sleep 2
    if curl -fsS "http://127.0.0.1:$PORT/api/v1/health" >/dev/null 2>&1; then
      echo "server still answers after gateway stop" >&2
      exit 1
    fi
    echo "stopped"
    ;;
  *)
    echo "usage: install_smoke.sh foreground|service" >&2
    exit 2
    ;;
esac
