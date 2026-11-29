#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/trigger_release.sh [options]

Options:
  --version <version>        Release version (default: the microclaw-server package
                             version in Cargo.toml at the release commit)
  --repo <owner/name>        GitHub repository (default: current gh repository)
  --sha <commit>             Commit to release (default: HEAD)
  --wait                     Wait for all release assets and container images
  --ci-timeout <minutes>     CI wait timeout (default: 30)
  --dry-run                  Run every check (versions, changelog, origin/main, CI) and
                             print the dispatches, but create no tag and start no workflow
  --skip-changelog-check     Do not require a CHANGELOG.md section for the version
  -h, --help                 Show this help

The version is read from the release commit, not from the working tree: the Server
package (root Cargo.toml, package microclaw-server) and the library crate
(crates/microclaw/Cargo.toml, package microclaw) must both carry it.
EOF
}

version=""
repository=""
sha="HEAD"
wait_for_release=false
ci_timeout_minutes=30
dry_run=false
check_changelog=true

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      version="${2:?--version requires a value}"
      shift 2
      ;;
    --repo)
      repository="${2:?--repo requires a value}"
      shift 2
      ;;
    --sha)
      sha="${2:?--sha requires a value}"
      shift 2
      ;;
    --wait)
      wait_for_release=true
      shift
      ;;
    --ci-timeout)
      ci_timeout_minutes="${2:?--ci-timeout requires a value}"
      shift 2
      ;;
    --dry-run)
      dry_run=true
      shift
      ;;
    --skip-changelog-check)
      check_changelog=false
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

for command in git gh; do
  if ! command -v "$command" >/dev/null 2>&1; then
    echo "Required command is not available: $command" >&2
    exit 1
  fi
done

if ! [[ "$ci_timeout_minutes" =~ ^[1-9][0-9]*$ ]]; then
  echo "--ci-timeout must be a positive integer" >&2
  exit 2
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if [[ -n "$(git status --porcelain)" ]]; then
  echo "The worktree must be clean before a release" >&2
  exit 1
fi

resolved_sha="$(git rev-parse "$sha")"
if [[ -z "$repository" ]]; then
  repository="$(gh repo view --json nameWithOwner --jq '.nameWithOwner')"
fi

# The [package] version of a manifest as it is in the release commit. The root manifest
# also has a [workspace.package] table and dependency tables, so only the [package] table
# is read.
manifest_version_at() {
  local commit="$1"
  local path="$2"
  if ! git cat-file -e "$commit:$path" 2>/dev/null; then
    echo "$path does not exist in $commit: the release commit must have the Server package at the repository root and the library in crates/microclaw" >&2
    return 1
  fi
  git show "$commit:$path" | awk '
    /^\[package\][[:space:]]*$/ { in_package = 1; next }
    /^\[/ { in_package = 0 }
    in_package && /^version[[:space:]]*=/ {
      gsub(/^version[[:space:]]*=[[:space:]]*"|"[[:space:]]*$/, "")
      print
      exit
    }
  '
}

manifest_version="$(manifest_version_at "$resolved_sha" Cargo.toml)"
if [[ -z "$manifest_version" ]]; then
  echo "Unable to read the microclaw-server package version from Cargo.toml at $resolved_sha" >&2
  exit 1
fi
library_version="$(manifest_version_at "$resolved_sha" crates/microclaw/Cargo.toml)"
if [[ "$library_version" != "$manifest_version" ]]; then
  echo "crates/microclaw is ${library_version:-unreadable} but the Server package is $manifest_version at $resolved_sha" >&2
  exit 1
fi
if [[ -z "$version" ]]; then
  version="$manifest_version"
fi
version="${version#v}"
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$ ]]; then
  echo "Invalid semantic version: $version" >&2
  exit 2
fi
if [[ "$version" != "$manifest_version" ]]; then
  echo "Requested version $version does not match Cargo.toml version $manifest_version at $resolved_sha" >&2
  exit 1
fi
if [[ "$check_changelog" == true ]]; then
  changelog_copy="$(mktemp)"
  trap 'rm -f "$changelog_copy"' EXIT
  git show "$resolved_sha:CHANGELOG.md" > "$changelog_copy"
  if ! scripts/release_notes.sh "$version" --changelog "$changelog_copy" >/dev/null; then
    echo "Add a dated '## $version - <date>' section to CHANGELOG.md (the release notes are taken from it)," >&2
    echo "or pass --skip-changelog-check to release with generated notes." >&2
    exit 1
  fi
fi
tag="v$version"

git fetch origin main --tags
if ! git merge-base --is-ancestor "$resolved_sha" origin/main; then
  echo "Release commit $resolved_sha is not present on origin/main" >&2
  exit 1
fi
gh auth status

latest_run_field() {
  local workflow="$1"
  local commit="$2"
  local field="$3"
  local output=""
  local attempt
  for attempt in 1 2 3 4 5; do
    if output="$(gh run list \
      --repo "$repository" \
      --workflow "$workflow" \
      --limit 20 \
      --json databaseId,headSha,status,conclusion,createdAt,url \
      --jq ".[] | select(.headSha == \"$commit\") | .$field" 2>/dev/null | head -n 1)"; then
      printf '%s' "$output"
      return 0
    fi
    echo "Unable to list $workflow runs (attempt $attempt/5); retrying in 3 seconds" >&2
    sleep 3
  done
  echo "Unable to list workflow runs for $workflow after retries" >&2
  return 1
}

# A workflow_dispatch run reports the head of the branch it was dispatched on, not the
# commit named in its inputs, so it cannot be found by commit. Find it as the newest
# dispatched run of that workflow created at or after the moment of the dispatch.
dispatched_run_field() {
  local workflow="$1"
  local since="$2"
  local field="$3"
  local output=""
  local attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if output="$(gh run list \
      --repo "$repository" \
      --workflow "$workflow" \
      --event workflow_dispatch \
      --limit 20 \
      --json databaseId,status,conclusion,createdAt,url \
      --jq "[.[] | select(.createdAt >= \"$since\")] | sort_by(.createdAt) | last | .$field // empty" 2>/dev/null)" \
      && [[ -n "$output" ]]; then
      printf '%s' "$output"
      return 0
    fi
    sleep 3
  done
  return 0
}

utc_now() {
  date -u +%Y-%m-%dT%H:%M:%SZ
}

wait_for_ci() {
  local commit="$1"
  local timeout_seconds=$((ci_timeout_minutes * 60))
  local elapsed=0
  while (( elapsed < timeout_seconds )); do
    local run_id status conclusion url
    run_id="$(latest_run_field ci.yml "$commit" databaseId)"
    if [[ -z "$run_id" ]]; then
      echo "Waiting for CI run for $commit ..."
    else
      status="$(latest_run_field ci.yml "$commit" status)"
      conclusion="$(latest_run_field ci.yml "$commit" conclusion)"
      url="$(latest_run_field ci.yml "$commit" url)"
      if [[ "$status" == "completed" ]]; then
        if [[ "$conclusion" != "success" ]]; then
          echo "CI did not pass: $url ($conclusion)" >&2
          exit 1
        fi
        echo "CI passed: $url"
        return 0
      fi
      echo "Waiting for CI: $url ($status)"
    fi
    sleep 15
    elapsed=$((elapsed + 15))
  done
  echo "Timed out waiting for CI after $ci_timeout_minutes minutes" >&2
  exit 1
}

wait_for_ci "$resolved_sha"

if [[ "$dry_run" == true ]]; then
  echo "Dry run: $tag would be created at $resolved_sha in $repository."
  if git show-ref --verify --quiet "refs/tags/$tag"; then
    echo "  (the tag already exists; the tag workflow would be skipped)"
  else
    echo "  gh workflow run tag-release.yml --repo $repository -f tag=$tag -f sha=$resolved_sha"
  fi
  echo "  gh workflow run release-assets.yml --repo $repository -f tag=$tag"
  echo "Nothing was created or dispatched."
  exit 0
fi

if git show-ref --verify --quiet "refs/tags/$tag"; then
  tagged_sha="$(git rev-list -n 1 "refs/tags/$tag")"
  if [[ "$tagged_sha" != "$resolved_sha" ]]; then
    echo "Tag $tag already exists at $tagged_sha, not at the release commit $resolved_sha" >&2
    exit 1
  fi
  echo "Tag already exists: $tag"
else
  echo "Creating $tag at $resolved_sha ..."
  dispatched_at="$(utc_now)"
  gh workflow run tag-release.yml \
    --repo "$repository" \
    -f "tag=$tag" \
    -f "sha=$resolved_sha"
  tag_run_id="$(dispatched_run_field tag-release.yml "$dispatched_at" databaseId)"
  if [[ -z "$tag_run_id" ]]; then
    echo "Tag workflow was dispatched but its run could not be found" >&2
    exit 1
  fi
  gh run watch "$tag_run_id" --repo "$repository" --exit-status
fi

echo "Triggering multi-platform assets for $tag ..."
dispatched_at="$(utc_now)"
gh workflow run release-assets.yml --repo "$repository" -f "tag=$tag"
release_run_id="$(dispatched_run_field release-assets.yml "$dispatched_at" databaseId)"
if [[ -z "$release_run_id" ]]; then
  echo "Release workflow was dispatched but its run could not be found" >&2
  exit 1
fi
release_url="$(dispatched_run_field release-assets.yml "$dispatched_at" url)"
echo "Release workflow: $release_url"

if [[ "$wait_for_release" == true ]]; then
  gh run watch "$release_run_id" --repo "$repository" --exit-status
  gh release view "$tag" --repo "$repository"
else
  echo "Use --wait to wait for all Windows, macOS, Linux, container, and release assets."
fi
