#!/bin/bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/release_finalize.sh --repo-dir <path> --tap-dir <path> --tap-repo <owner/repo> \
    --formula-path <path> --github-repo <owner/repo> --new-version <version> --tag <tag> \
    --tarball-name <name> [--dry-run]

Updates the Homebrew tap formula for an existing release (and, when the tag does not
exist yet, cuts the tag and the GitHub release first).

  --dry-run   Needs the release to exist. Reads the release asset digests, clones the tap,
              writes the formula and prints the resulting diff; waits for no CI, creates
              and edits nothing on GitHub and pushes nothing.
EOF
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

current_branch() {
  local branch
  branch="$(git symbolic-ref --quiet --short HEAD || true)"
  if [ -z "$branch" ]; then
    echo "Detached HEAD is not supported for release push" >&2
    exit 1
  fi
  echo "$branch"
}

sync_rebase_and_push() {
  local remote="${1:-origin}"
  local branch
  branch="$(current_branch)"

  echo "Syncing $remote/$branch before push..."
  git fetch "$remote" "$branch"
  if git show-ref --verify --quiet "refs/remotes/$remote/$branch"; then
    git rebase "$remote/$branch"
  fi

  if git rev-parse --abbrev-ref --symbolic-full-name "@{u}" >/dev/null 2>&1; then
    git push "$remote" "$branch"
  else
    git push -u "$remote" "$branch"
  fi
}

wait_for_ci_success() {
  local github_repo="$1"
  local commit_sha="$2"
  local timeout_seconds="${CI_WAIT_TIMEOUT_SECONDS:-6000}"
  local interval_seconds="${CI_WAIT_INTERVAL_SECONDS:-20}"
  local elapsed=0
  local required_jobs_json='["Web And Docs Build (node 22)","Web And Docs Build (node 24)","Docker Build","Security Audit","Rust (ubuntu-latest)","Rust (macos-latest)","Rust (windows-latest)","Library API","Stability Smoke"]'
  local required_job_count

  required_job_count="$(jq -r 'length' <<<"$required_jobs_json")"

  echo "Waiting for required CI jobs on commit: $commit_sha"
  while [ "$elapsed" -lt "$timeout_seconds" ]; do
    local run_id
    run_id="$(
      gh run list \
        --repo "$github_repo" \
        --workflow "CI" \
        --commit "$commit_sha" \
        --json databaseId,status,createdAt \
        --jq 'sort_by(.createdAt) | reverse | .[0].databaseId'
    )"

    if [ -z "$run_id" ] || [ "$run_id" = "null" ]; then
      echo "CI run not found yet for commit $commit_sha."
      sleep "$interval_seconds"
      elapsed=$((elapsed + interval_seconds))
      continue
    fi

    local jobs_json
    jobs_json="$(
      gh run view "$run_id" \
        --repo "$github_repo" \
        --json jobs
    )"

    local failed_job
    failed_job="$(
      jq -r --argjson required "$required_jobs_json" '
        .jobs
        | map(select(.name as $name | $required | index($name)))
        | map(select(.conclusion == "failure"
                  or .conclusion == "cancelled"
                  or .conclusion == "timed_out"
                  or .conclusion == "action_required"
                  or .conclusion == "startup_failure"
                  or .conclusion == "stale"))
        | first
        | if . == null then empty else "\(.name) \(.url)" end
      ' <<<"$jobs_json"
    )"

    if [ -n "$failed_job" ]; then
      echo "Required CI job failed for commit $commit_sha: $failed_job" >&2
      return 1
    fi

    local completed_required_count
    completed_required_count="$(
      jq -r --argjson required "$required_jobs_json" '
        .jobs
        | map(select(.name as $name | $required | index($name)))
        | map(select(.conclusion == "success"))
        | length
      ' <<<"$jobs_json"
    )"

    if [ "$completed_required_count" -eq "$required_job_count" ]; then
      echo "Required CI jobs succeeded. Run id: $run_id"
      return 0
    fi

    echo "CI not successful yet. Slept ${elapsed}s/${timeout_seconds}s."
    sleep "$interval_seconds"
    elapsed=$((elapsed + interval_seconds))
  done

  echo "Timed out waiting for required CI jobs after ${timeout_seconds}s." >&2
  return 1
}

wait_for_release_asset_ready() {
  local github_repo="$1"
  local tag="$2"
  local asset_name="$3"
  local timeout_seconds="${RELEASE_ASSETS_WAIT_TIMEOUT_SECONDS:-7200}"
  local interval_seconds="${RELEASE_ASSETS_WAIT_INTERVAL_SECONDS:-20}"
  local elapsed=0

  echo "Waiting for release asset on tag: $tag ($asset_name)"
  while [ "$elapsed" -lt "$timeout_seconds" ]; do
    local digest
    digest="$(
      gh release view "$tag" \
        --repo "$github_repo" \
        --json assets \
        | jq -r --arg asset_name "$asset_name" '.assets[] | select(.name == $asset_name) | .digest'
    )"

    if [ -n "$digest" ] && [ "$digest" != "null" ]; then
      echo "Release asset is available: $asset_name"
      return 0
    fi

    local runs_json
    runs_json="$(
      gh run list \
        --repo "$github_repo" \
        --workflow "Release Assets" \
        --branch "$tag" \
        --json databaseId,status,conclusion,createdAt,url
    )"

    local run_id
    run_id="$(jq -r 'sort_by(.createdAt) | reverse | .[0].databaseId // empty' <<<"$runs_json")"

    if [ -z "$run_id" ]; then
      echo "Release Assets run not found yet for tag $tag."
      sleep "$interval_seconds"
      elapsed=$((elapsed + interval_seconds))
      continue
    fi

    local jobs_json
    jobs_json="$(
      gh run view "$run_id" \
        --repo "$github_repo" \
        --json jobs
    )"

    local failed_job
    failed_job="$(
      jq -r '
        .jobs
        | map(select(
            (.name | startswith("Build "))
            or .name == "Upload to GitHub Release"
            or .name == "Verify CI Passed"
          ))
        | map(select(
            .conclusion == "failure"
            or .conclusion == "cancelled"
            or .conclusion == "timed_out"
            or .conclusion == "action_required"
            or .conclusion == "startup_failure"
            or .conclusion == "stale"
          ))
        | first
        | if . == null then empty else "\(.name) \(.url)" end
      ' <<<"$jobs_json"
    )"

    if [ -n "$failed_job" ]; then
      echo "Release asset build failed for tag $tag: $failed_job" >&2
      return 1
    fi

    local run_status
    run_status="$(jq -r 'sort_by(.createdAt) | reverse | .[0].status' <<<"$runs_json")"
    echo "Release asset not ready yet (${run_status:-unknown}). Slept ${elapsed}s/${timeout_seconds}s."
    sleep "$interval_seconds"
    elapsed=$((elapsed + interval_seconds))
  done

  echo "Timed out waiting for release asset after ${timeout_seconds}s: $asset_name" >&2
  return 1
}

release_asset_sha256() {
  local github_repo="$1"
  local tag="$2"
  local asset_name="$3"
  local digest

  digest="$(
    gh release view "$tag" \
      --repo "$github_repo" \
      --json assets \
      | jq -r --arg asset_name "$asset_name" '.assets[] | select(.name == $asset_name) | .digest'
  )"

  if [ -z "$digest" ] || [ "$digest" = "null" ]; then
    echo "Unable to find digest for release asset: $asset_name" >&2
    return 1
  fi

  echo "${digest#sha256:}"
}

homebrew_macos_asset_name() {
  local version="$1"
  local arch="$2"
  echo "microclaw-${version}-${arch}-apple-darwin.tar.gz"
}

previous_release_tag() {
  local current_tag="$1"
  git tag --list 'v*' --sort=-version:refname | awk -v current="$current_tag" '$0 != current { print; exit }'
}

write_generated_release_notes() {
  local repo="$1"
  local tag="$2"
  local previous_tag="$3"
  local notes_file="$4"
  local args=(
    gh api -X POST "repos/$repo/releases/generate-notes"
    -f "tag_name=$tag"
  )

  if [ -n "$previous_tag" ]; then
    args+=(-f "previous_tag_name=$previous_tag")
  fi

  "${args[@]}" --jq '.body' > "$notes_file"
}

REPO_DIR=""
TAP_DIR=""
TAP_REPO=""
FORMULA_PATH=""
GITHUB_REPO=""
NEW_VERSION=""
TAG=""
TARBALL_NAME=""
DRY_RUN=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo-dir) REPO_DIR="$2"; shift 2 ;;
    --tap-dir) TAP_DIR="$2"; shift 2 ;;
    --tap-repo) TAP_REPO="$2"; shift 2 ;;
    --formula-path) FORMULA_PATH="$2"; shift 2 ;;
    --github-repo) GITHUB_REPO="$2"; shift 2 ;;
    --new-version) NEW_VERSION="$2"; shift 2 ;;
    --tag) TAG="$2"; shift 2 ;;
    --tarball-name) TARBALL_NAME="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

for required in REPO_DIR TAP_DIR TAP_REPO FORMULA_PATH GITHUB_REPO NEW_VERSION TAG TARBALL_NAME; do
  if [ -z "${!required}" ]; then
    echo "Missing required argument: $required" >&2
    usage >&2
    exit 1
  fi
done

if [ "$TAG" != "v$NEW_VERSION" ]; then
  echo "--tag $TAG does not match --new-version $NEW_VERSION (expected v$NEW_VERSION)" >&2
  exit 1
fi

require_cmd gh
require_cmd git
require_cmd jq

if ! gh auth status >/dev/null 2>&1; then
  echo "GitHub CLI not authenticated. Run: gh auth login" >&2
  exit 1
fi

cd "$REPO_DIR"
REPO_DIR="$(pwd)"

# The release commit is the one the tag points at. Only when the tag does not exist yet
# (the script is used to cut the release itself) is it the checked-out commit.
TAG_ON_ORIGIN=0
REMOTE_TAG_SHA="$(git ls-remote --tags origin "refs/tags/$TAG" "refs/tags/$TAG^{}" | awk 'END { print $1 }')"
if [ -n "$REMOTE_TAG_SHA" ]; then
  TAG_ON_ORIGIN=1
  RELEASE_COMMIT_SHA="$REMOTE_TAG_SHA"
  echo "Tag already exists on origin: $TAG -> $RELEASE_COMMIT_SHA"
else
  RELEASE_COMMIT_SHA="$(git rev-parse HEAD)"
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "Dry run: no CI wait, no tag, no release edit, no push to the tap."
  if [ "$TAG_ON_ORIGIN" -ne 1 ]; then
    echo "Dry run needs an existing release tag on origin: $TAG" >&2
    exit 1
  fi
else
  if ! wait_for_ci_success "$GITHUB_REPO" "$RELEASE_COMMIT_SHA"; then
    exit 1
  fi

  if [ "$TAG_ON_ORIGIN" -ne 1 ]; then
    if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
      echo "Tag already exists locally: $TAG"
    else
      git tag "$TAG" "$RELEASE_COMMIT_SHA"
      echo "Created local tag: $TAG -> $RELEASE_COMMIT_SHA"
    fi
    git push origin "refs/tags/$TAG"
    echo "Pushed tag: $TAG"
  fi

  # The Release Assets workflow writes the notes from CHANGELOG.md. An existing release
  # keeps the notes it has (they may have been edited by hand); a release is only
  # created here when the workflow has not created it yet.
  if gh release view "$TAG" --repo "$GITHUB_REPO" >/dev/null 2>&1; then
    echo "Release $TAG exists. Its notes are left as they are."
  else
    RELEASE_NOTES_FILE="$(mktemp)"
    trap 'rm -f "$RELEASE_NOTES_FILE"' EXIT
    if git show "$RELEASE_COMMIT_SHA:CHANGELOG.md" > "$RELEASE_NOTES_FILE.changelog" 2>/dev/null \
      && "$REPO_DIR/scripts/release_notes.sh" "$NEW_VERSION" --changelog "$RELEASE_NOTES_FILE.changelog" > "$RELEASE_NOTES_FILE"; then
      echo "Release notes taken from CHANGELOG.md."
    else
      PREV_TAG="$(previous_release_tag "$TAG")"
      echo "CHANGELOG.md has no section for $NEW_VERSION; generating notes from ${PREV_TAG:-the start}..$TAG"
      write_generated_release_notes "$GITHUB_REPO" "$TAG" "$PREV_TAG" "$RELEASE_NOTES_FILE"
    fi
    rm -f "$RELEASE_NOTES_FILE.changelog"
    echo "Release $TAG does not exist. Creating it."
    gh release create "$TAG" \
      --repo "$GITHUB_REPO" \
      -t "$TAG" \
      --notes-file "$RELEASE_NOTES_FILE"
  fi
fi

if ! wait_for_release_asset_ready "$GITHUB_REPO" "$TAG" "$TARBALL_NAME"; then
  exit 1
fi

HOMEBREW_ARM64_TARBALL_NAME="$(homebrew_macos_asset_name "$NEW_VERSION" "aarch64")"
HOMEBREW_X86_64_TARBALL_NAME="$(homebrew_macos_asset_name "$NEW_VERSION" "x86_64")"

if ! wait_for_release_asset_ready "$GITHUB_REPO" "$TAG" "$HOMEBREW_ARM64_TARBALL_NAME"; then
  exit 1
fi

if ! wait_for_release_asset_ready "$GITHUB_REPO" "$TAG" "$HOMEBREW_X86_64_TARBALL_NAME"; then
  exit 1
fi

HOMEBREW_ARM64_SHA256="$(release_asset_sha256 "$GITHUB_REPO" "$TAG" "$HOMEBREW_ARM64_TARBALL_NAME")"
HOMEBREW_X86_64_SHA256="$(release_asset_sha256 "$GITHUB_REPO" "$TAG" "$HOMEBREW_X86_64_TARBALL_NAME")"
echo "Official Homebrew arm64 SHA256: $HOMEBREW_ARM64_SHA256"
echo "Official Homebrew x86_64 SHA256: $HOMEBREW_X86_64_SHA256"

echo "Resetting tap workspace: $TAP_DIR"
rm -rf "$TAP_DIR"
mkdir -p "$(dirname "$TAP_DIR")"
echo "Cloning tap repo..."
git clone "https://github.com/$TAP_REPO.git" "$TAP_DIR"

cd "$TAP_DIR"
mkdir -p Formula

cat > "$FORMULA_PATH" << RUBY
class Microclaw < Formula
  desc "Self-hosted Rust agent runtime with tools, memory, and scheduling"
  homepage "https://github.com/$GITHUB_REPO"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/$GITHUB_REPO/releases/download/$TAG/$HOMEBREW_ARM64_TARBALL_NAME"
      sha256 "$HOMEBREW_ARM64_SHA256"
    else
      url "https://github.com/$GITHUB_REPO/releases/download/$TAG/$HOMEBREW_X86_64_TARBALL_NAME"
      sha256 "$HOMEBREW_X86_64_SHA256"
    end
  end

  def install
    bin.install "microclaw"
  end

  test do
    assert_match "MicroClaw", shell_output("#{bin}/microclaw help")
  end
end
RUBY

# The full variant (Matrix channel) was removed in 0.28.0. Retire its formula
# and let `brew update` migrate existing installs to microclaw.
FORMULA_FULL_PATH="$(dirname "$FORMULA_PATH")/microclaw-full.rb"
if [ -f "$FORMULA_FULL_PATH" ]; then
  git rm -q -- "$FORMULA_FULL_PATH"
fi
cat > formula_renames.json << 'JSON'
{
  "microclaw-full": "microclaw"
}
JSON

# MicroClaw Code (mccode) was removed in 0.32.0. Retire its formula; it has
# no successor, so there is no rename entry.
FORMULA_MCCODE_PATH="$(dirname "$FORMULA_PATH")/mccode.rb"
if [ -f "$FORMULA_MCCODE_PATH" ]; then
  git rm -q -- "$FORMULA_MCCODE_PATH"
fi

git add -- "$FORMULA_PATH" formula_renames.json
# MicroClaw publishes formulas only: retire its own casks (the Work app was removed after
# 0.11.1). Casks of other products that share the tap are left alone.
for cask in Casks/microclaw*.rb; do
  if [ -f "$cask" ]; then
    git rm -q -- "$cask"
  fi
done

if [ "$DRY_RUN" -eq 1 ]; then
  echo ""
  echo "Dry run: formula written to $TAP_DIR/$FORMULA_PATH"
  echo "----- staged tap changes -----"
  git --no-pager diff --cached --stat
  git --no-pager diff --cached -- "$FORMULA_PATH"
  echo "----- end (nothing committed or pushed) -----"
  exit 0
fi

if git diff --cached --quiet; then
  echo "The tap already has the $NEW_VERSION formula; nothing to commit."
else
  git commit -m "microclaw homebrew release $NEW_VERSION"
  sync_rebase_and_push origin
fi

echo ""
echo "Done! Released $TAG and updated Homebrew tap."
echo ""
echo "Users can install with:"
echo "  brew tap microclaw/tap"
echo "  brew install microclaw"

