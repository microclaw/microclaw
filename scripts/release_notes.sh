#!/usr/bin/env bash
# Print the CHANGELOG.md section of one release, for use as GitHub release notes.
#
#   scripts/release_notes.sh 1.0.0 > notes.md
#   scripts/release_notes.sh v1.0.0 --changelog path/to/CHANGELOG.md
#
# A section starts at a second-level heading that names the version, in either of the
# forms the changelog uses (`## 1.0.0 - 2026-12-01`, `## [1.0.0] - 2026-12-01`), and ends
# at the next second-level heading. `## Unreleased (1.0.0)` is deliberately not accepted:
# a release must have a dated section of its own.
#
# Exit status: 0 with the section on stdout, 3 when the changelog has no section for the
# version (callers fall back to generated notes or stop), 2 on a usage error.
set -euo pipefail

version=""
changelog=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --changelog)
      changelog="${2:?--changelog requires a path}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      if [[ -n "$version" ]]; then
        echo "usage: $0 <version> [--changelog <path>]" >&2
        exit 2
      fi
      version="$1"
      shift
      ;;
  esac
done

version="${version#v}"
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$ ]]; then
  echo "usage: $0 <version> [--changelog <path>]" >&2
  exit 2
fi
if [[ -z "$changelog" ]]; then
  changelog="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/CHANGELOG.md"
fi
if [[ ! -f "$changelog" ]]; then
  echo "changelog not found: $changelog" >&2
  exit 2
fi

section="$(
  awk -v version="$version" '
    /^## / {
      if (printing) { exit }
      heading = $0
      sub(/^## +/, "", heading)
      # `1.0.0`, `[1.0.0]`, optionally followed by ` - <date>`.
      if (heading == version || heading == "[" version "]" ||
          index(heading, version " ") == 1 || index(heading, "[" version "] ") == 1 ||
          index(heading, "[" version "]") == 1 && length(heading) == length(version) + 2) {
        printing = 1
      }
      next
    }
    printing { print }
  ' "$changelog"
)"

# Trim leading and trailing blank lines.
section="$(printf '%s\n' "$section" | awk '
  NF { seen = 1 }
  seen { lines[++count] = $0 }
  END {
    while (count > 0 && lines[count] ~ /^[[:space:]]*$/) { count-- }
    for (i = 1; i <= count; i++) { print lines[i] }
  }
')"

if [[ -z "$section" ]]; then
  echo "CHANGELOG.md has no section for $version" >&2
  exit 3
fi

printf '%s\n' "$section"
