#!/usr/bin/env bash
# Tests for install.sh that need no network: release-asset selection for every supported
# platform, for the 1.x asset set and for the 0.31.0 one (which also carried `mccode-*`
# archives), and the MICROCLAW_VERSION pin.
#
# `MICROCLAW_VERSION=0.31.0` must keep working after 1.0.0: it is the rollback path that
# `microclaw upgrade --rollback` prints.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
install_script="${repo_root}/install.sh"

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

# The part of a GitHub release API answer install.sh reads: the asset download URLs.
release_json() {
  local version="$1"
  shift
  local base="https://github.com/microclaw/microclaw/releases/download/v${version}"
  local name
  printf '{"tag_name":"v%s","assets":[' "$version"
  local first=1
  for name in "$@"; do
    [[ $first -eq 1 ]] || printf ','
    first=0
    printf '{"name":"%s","browser_download_url":"%s/%s"}' "$name" "$base" "$name"
  done
  printf ']}\n'
}

assets_for() {
  local version="$1"
  local prefix="$2"
  printf '%s\n' \
    "${prefix}-${version}-aarch64-apple-darwin.tar.gz" \
    "${prefix}-${version}-aarch64-linux-gnu.tar.gz" \
    "${prefix}-${version}-x86_64-apple-darwin.tar.gz" \
    "${prefix}-${version}-x86_64-linux-gnu.tar.gz" \
    "${prefix}-${version}-x86_64-windows-msvc.zip"
}

select_asset() {
  local json="$1"
  local os="$2"
  local arch="$3"
  (
    export MICROCLAW_INSTALL_SOURCE_ONLY=1
    unset MICROCLAW_VERSION
    # shellcheck source=/dev/null
    source "$install_script"
    extract_asset_url "$json" "$os" "$arch" || true
  )
}

check_selection() {
  local label="$1"
  local json="$2"
  local version="$3"
  local os arch triple expected actual
  for os in darwin linux; do
    for arch in x86_64 aarch64; do
      if [[ "$os" == "darwin" ]]; then
        triple="${arch}-apple-darwin"
      else
        triple="${arch}-linux-gnu"
      fi
      expected="https://github.com/microclaw/microclaw/releases/download/v${version}/microclaw-${version}-${triple}.tar.gz"
      actual="$(select_asset "$json" "$os" "$arch")"
      if [[ "$actual" != "$expected" ]]; then
        fail "$label $os/$arch selected '${actual}', expected '${expected}'"
      fi
    done
  done
}

# 1.x: microclaw archives, the scorecard and the checksum file.
mapfile_compat() {
  # Bash 3.2 (macOS) has no mapfile.
  local line
  result=()
  while IFS= read -r line; do
    result+=("$line")
  done
}

mapfile_compat < <(assets_for 1.0.0 microclaw)
v1_assets=("${result[@]}" "reliability-scorecard-v1.0.0.json" "reliability-scorecard-v1.0.0.md" "SHA256SUMS.txt")
check_selection "1.0.0" "$(release_json 1.0.0 "${v1_assets[@]}")" 1.0.0

# 0.31.0: `mccode-*` archives sort before the `microclaw-*` ones and must never be picked.
mapfile_compat < <(assets_for 0.31.0 mccode)
old_assets=("${result[@]}")
mapfile_compat < <(assets_for 0.31.0 microclaw)
old_assets+=("${result[@]}" "reliability-scorecard-v0.31.0.json" "reliability-scorecard-v0.31.0.md" "SHA256SUMS.txt")
check_selection "0.31.0" "$(release_json 0.31.0 "${old_assets[@]}")" 0.31.0

# A two-digit major must still match (`10.2.13`).
mapfile_compat < <(assets_for 10.2.13 microclaw)
check_selection "10.2.13" "$(release_json 10.2.13 "${result[@]}")" 10.2.13

# A release without an archive for the platform selects nothing.
only_windows="$(release_json 1.0.0 "microclaw-1.0.0-x86_64-windows-msvc.zip")"
if [[ -n "$(select_asset "$only_windows" linux x86_64)" ]]; then
  fail "a release with only a Windows archive selected an asset for linux/x86_64"
fi

# The pin: with and without the leading `v`, and never the "latest" endpoint.
api_url_for() {
  (
    export MICROCLAW_INSTALL_SOURCE_ONLY=1
    if [[ -n "$1" ]]; then
      export MICROCLAW_VERSION="$1"
    else
      unset MICROCLAW_VERSION
    fi
    # shellcheck source=/dev/null
    source "$install_script"
    printf '%s' "$API_URL"
  )
}

api_base="https://api.github.com/repos/microclaw/microclaw/releases"
[[ "$(api_url_for "")" == "${api_base}/latest" ]] || fail "unpinned install does not use releases/latest"
[[ "$(api_url_for 0.31.0)" == "${api_base}/tags/v0.31.0" ]] || fail "MICROCLAW_VERSION=0.31.0 does not resolve to tags/v0.31.0"
[[ "$(api_url_for v1.0.0)" == "${api_base}/tags/v1.0.0" ]] || fail "MICROCLAW_VERSION=v1.0.0 does not resolve to tags/v1.0.0"
if (api_url_for "1.0.0/../../latest") >/dev/null 2>&1; then
  fail "a MICROCLAW_VERSION with path characters was accepted"
fi

# install.ps1 uses the same asset names; keep its two patterns anchored on `microclaw-`.
if ! grep -Fq "\$prefix-[0-9]+\\.[0-9]+\\.[0-9]+-\$arch-windows-msvc\\.zip\$" "${repo_root}/install.ps1"; then
  fail "install.ps1 no longer matches microclaw-<version>-<arch>-windows-msvc.zip"
fi
for script in install.ps1 install.sh; do
  if ! grep -q 'MICROCLAW_VERSION' "${repo_root}/${script}"; then
    fail "${script} does not honour MICROCLAW_VERSION"
  fi
done

# microclaw.org serves the copies under site/static (that is what the documented
# `curl -fsSL https://microclaw.org/install.sh | bash` runs), so they must be identical.
for script in install.sh install.ps1 uninstall.sh uninstall.ps1; do
  if ! cmp -s "${repo_root}/${script}" "${repo_root}/site/static/${script}"; then
    fail "site/static/${script} differs from ${script}; copy the root file over it"
  fi
done

if [[ "$failures" -ne 0 ]]; then
  echo "${failures} install script check(s) failed" >&2
  exit 1
fi
echo "install script tests passed"
