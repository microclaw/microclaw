#!/usr/bin/env bash
set -euo pipefail

REPO="${MICROCLAW_REPO:-microclaw/microclaw}"
BIN_NAME="microclaw"
# MICROCLAW_VERSION=0.31.0 installs that release instead of the latest one
# (used to go back after `microclaw upgrade --rollback`).
if [ -n "${MICROCLAW_VERSION:-}" ]; then
  PINNED_VERSION="${MICROCLAW_VERSION#v}"
  case "$PINNED_VERSION" in
    *[!0-9A-Za-z.+-]*|"")
      printf 'Error: MICROCLAW_VERSION is not a version: %s\n' "$MICROCLAW_VERSION" >&2
      exit 1
      ;;
  esac
  API_URL="https://api.github.com/repos/${REPO}/releases/tags/v${PINNED_VERSION}"
  RELEASE_LABEL="release v${PINNED_VERSION}"
else
  PINNED_VERSION=""
  API_URL="https://api.github.com/repos/${REPO}/releases/latest"
  RELEASE_LABEL="the latest GitHub release"
fi
SKIP_RUN="${MICROCLAW_INSTALL_SKIP_RUN:-0}"

log() {
  printf '%s\n' "$*"
}

err() {
  printf 'Error: %s\n' "$*" >&2
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

print_help() {
  cat <<'EOF'
Usage: install.sh [--skip-run]

Options:
  --skip-run   Do not run 'microclaw --version' after install.

Environment:
  MICROCLAW_VERSION       Install this release (for example 1.0.0 or 0.31.0) instead of
                          the latest one.
  MICROCLAW_INSTALL_DIR   Directory to install the binary into.
  MICROCLAW_REPO          GitHub repository to install from (default microclaw/microclaw).
  GITHUB_TOKEN, GH_TOKEN  Sent to the GitHub API when set (avoids the rate limit that
                          shared addresses run into: "error: 403").
EOF
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --full)
        # The full variant (Matrix channel) was removed in 0.28.0.
        log "--full is no longer needed: there is one MicroClaw build"
        ;;
      --skip-run)
        SKIP_RUN=1
        ;;
      -h|--help)
        print_help
        exit 0
        ;;
      *)
        err "Unknown argument: $1"
        print_help >&2
        exit 1
        ;;
    esac
    shift
  done
}

should_skip_run() {
  # Bash 3.2 (default on macOS) does not support `${var,,}`.
  local skip_run_normalized
  skip_run_normalized="$(printf '%s' "$SKIP_RUN" | tr '[:upper:]' '[:lower:]')"
  case "$skip_run_normalized" in
    1|true|yes)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

detect_os() {
  case "$(uname -s)" in
    Darwin) echo "darwin" ;;
    Linux) echo "linux" ;;
    *)
      err "Unsupported OS: $(uname -s)"
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "x86_64" ;;
    arm64|aarch64) echo "aarch64" ;;
    *)
      err "Unsupported architecture: $(uname -m)"
      exit 1
      ;;
  esac
}

detect_install_dir() {
  if [ -n "${MICROCLAW_INSTALL_DIR:-}" ]; then
    echo "$MICROCLAW_INSTALL_DIR"
    return
  fi
  if [ -w "/usr/local/bin" ]; then
    echo "/usr/local/bin"
    return
  fi
  if [ -d "$HOME/.local/bin" ] || mkdir -p "$HOME/.local/bin" 2>/dev/null; then
    echo "$HOME/.local/bin"
    return
  fi
  echo "/usr/local/bin"
}

download_release_json() {
  # GitHub allows 60 unauthenticated API requests an hour per address, which a
  # shared address (a cloud server, CI) can use up. A token in GITHUB_TOKEN or
  # GH_TOKEN is sent when present.
  local token="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
  if need_cmd curl; then
    if [ -n "$token" ]; then
      curl -fsSL -H "Authorization: Bearer $token" "$API_URL"
    else
      curl -fsSL "$API_URL"
    fi
  elif need_cmd wget; then
    if [ -n "$token" ]; then
      wget -qO- --header="Authorization: Bearer $token" "$API_URL"
    else
      wget -qO- "$API_URL"
    fi
  else
    err "Neither curl nor wget is available"
    exit 1
  fi
}

extract_asset_url() {
  # Match assets like:
  #   microclaw-0.0.5-aarch64-apple-darwin.tar.gz
  local release_json="$1"
  local os="$2"
  local arch="$3"
  local os_regex arch_regex asset_prefix

  asset_prefix="${BIN_NAME}"

  case "$os" in
    darwin) os_regex="apple-darwin|darwin" ;;
    linux) os_regex="linux-gnu|linux-musl|linux" ;;
    *)
      err "Unsupported OS for release matching: $os"
      return 1
      ;;
  esac

  case "$arch" in
    x86_64) arch_regex="x86_64|amd64" ;;
    aarch64) arch_regex="aarch64|arm64" ;;
    *)
      err "Unsupported architecture for release matching: $arch"
      return 1
      ;;
  esac

  printf '%s\n' "$release_json" \
    | grep -Eo 'https://[^"]+' \
    | grep '/releases/download/' \
    | grep -E "/${asset_prefix}-[0-9]+\.[0-9]+\.[0-9]+-.*(apple-darwin|linux-gnu|linux-musl|windows-msvc)\.(tar\.gz|zip)$" \
    | grep -Ei "(${arch_regex}).*(${os_regex})|(${os_regex}).*(${arch_regex})" \
    | head -n1
}

download_file() {
  local url="$1"
  local output="$2"
  if need_cmd curl; then
    curl -fL "$url" -o "$output"
  else
    wget -O "$output" "$url"
  fi
}

install_from_archive() {
  local archive="$1"
  local install_dir="$2"
  local tmpdir="$3"
  local extracted=0

  case "$archive" in
    *.tar.gz|*.tgz)
      tar -xzf "$archive" -C "$tmpdir"
      extracted=1
      ;;
    *.zip)
      if ! need_cmd unzip; then
        err "unzip is required to extract zip archives"
        return 1
      fi
      unzip -q "$archive" -d "$tmpdir"
      extracted=1
      ;;
  esac

  if [ "$extracted" -eq 0 ]; then
    # Fallback: detect by content if extension is missing/changed.
    if tar -tzf "$archive" >/dev/null 2>&1; then
      tar -xzf "$archive" -C "$tmpdir"
      extracted=1
    elif need_cmd unzip && unzip -tq "$archive" >/dev/null 2>&1; then
      unzip -q "$archive" -d "$tmpdir"
      extracted=1
    fi
  fi

  if [ "$extracted" -eq 0 ]; then
    err "Unknown archive format: $archive"
    return 1
  fi

  local bin_path
  bin_path="$(find "$tmpdir" -type f -name "$BIN_NAME" | head -n1)"
  if [ -z "$bin_path" ]; then
    err "Could not find '$BIN_NAME' in archive"
    return 1
  fi

  chmod +x "$bin_path"
  local target_path tmp_target
  target_path="$install_dir/$BIN_NAME"
  tmp_target="$install_dir/.${BIN_NAME}.tmp.$$"
  if [ -w "$install_dir" ]; then
    cp "$bin_path" "$tmp_target"
    chmod +x "$tmp_target"
    mv -f "$tmp_target" "$target_path"
  else
    if need_cmd sudo; then
      sudo cp "$bin_path" "$tmp_target"
      sudo chmod +x "$tmp_target"
      sudo mv -f "$tmp_target" "$target_path"
    else
      err "No write permission for $install_dir and sudo not available"
      return 1
    fi
  fi
}

main() {
  local os arch install_dir release_json asset_url tmpdir archive asset_filename had_existing_bin

  parse_args "$@"

  os="$(detect_os)"
  arch="$(detect_arch)"
  install_dir="$(detect_install_dir)"
  had_existing_bin=0
  if need_cmd "${BIN_NAME}"; then
    had_existing_bin=1
  fi

  log "Installing ${BIN_NAME} for ${os}/${arch}..."
  if ! release_json="$(download_release_json)"; then
    err "Could not read ${RELEASE_LABEL} of ${REPO} (${API_URL})."
    err "If the error above is 403, this address has used up GitHub's hourly limit for requests without a token: wait an hour, or set GITHUB_TOKEN and run again."
    if [ -n "$PINNED_VERSION" ]; then
      err "Check that v${PINNED_VERSION} exists: https://github.com/${REPO}/releases"
    fi
    exit 1
  fi
  asset_url="$(extract_asset_url "$release_json" "$os" "$arch" || true)"
  if [ -z "$asset_url" ]; then
    err "No prebuilt binary found for ${os}/${arch} in ${RELEASE_LABEL}."
    err "Use a separate install method instead:"
    err "  Homebrew (macOS): brew tap microclaw/tap && brew install microclaw"
    err "  Build from source: https://github.com/${REPO}"
    exit 1
  fi

  tmpdir="$(mktemp -d)"
  trap 'if [ -n "${tmpdir:-}" ]; then rm -rf "$tmpdir"; fi' EXIT
  asset_filename="${asset_url##*/}"
  asset_filename="${asset_filename%%\?*}"
  if [ -z "$asset_filename" ] || [ "$asset_filename" = "$asset_url" ]; then
    asset_filename="${BIN_NAME}.archive"
  fi
  archive="$tmpdir/$asset_filename"
  log "Downloading: $asset_url"
  download_file "$asset_url" "$archive"
  install_from_archive "$archive" "$install_dir" "$tmpdir"

  log ""
  log "Installed ${BIN_NAME}."
  if [ "$install_dir" = "$HOME/.local/bin" ]; then
    log "Make sure '$HOME/.local/bin' is in PATH."
    log "Example: export PATH=\"\$HOME/.local/bin:\$PATH\""
  fi
  if should_skip_run; then
    log "Skipping the version check (--skip-run)."
  elif [ "$had_existing_bin" -eq 1 ]; then
    log "Upgrade done. If the background service is installed, restart it: ${BIN_NAME} gateway restart"
  elif need_cmd "${BIN_NAME}"; then
    if ! "${BIN_NAME}" --version; then
      err "${BIN_NAME} did not start. Try running: ${BIN_NAME} --version"
    fi
    log ""
    log "Next: run '${BIN_NAME} setup' to connect a model and a chat channel."
  else
    log "Could not find '${BIN_NAME}' in PATH."
    log "Add this directory to PATH: ${install_dir}"
    if [ "$install_dir" = "$HOME/.local/bin" ]; then
      log "Example: export PATH=\"\$HOME/.local/bin:\$PATH\""
    fi
    log "Then run: ${install_dir}/${BIN_NAME} setup"
  fi
}

# MICROCLAW_INSTALL_SOURCE_ONLY=1 lets a test source this file for its functions.
if [ "${MICROCLAW_INSTALL_SOURCE_ONLY:-0}" != "1" ]; then
  main "$@"
fi
