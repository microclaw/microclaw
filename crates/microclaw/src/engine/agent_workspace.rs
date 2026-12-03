//! Git worktrees for external coding agents (1.6).
//!
//! A run on an ACP target with a `repo` works in its own worktree on its own
//! branch, so two agents never write the same checkout. This module holds the
//! git plumbing only: create a worktree, record what the agent changed, check
//! the changes against the declared file scope, and merge finished branches
//! one after another on an integration branch. Everything here is
//! synchronous and shells out to `git`; callers run it on a blocking thread.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Branch prefix for everything this module creates.
pub const BRANCH_PREFIX: &str = "microclaw/";

/// One run's checkout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    pub repo: PathBuf,
    pub worktree: PathBuf,
    pub branch: String,
    pub base_commit: String,
}

/// What a run left on its branch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangeSummary {
    pub head_commit: String,
    pub files: Vec<String>,
    pub insertions: i64,
    pub deletions: i64,
}

impl ChangeSummary {
    /// `3 files, +40 -12`.
    pub fn stat_line(&self) -> String {
        format!(
            "{} file{}, +{} -{}",
            self.files.len(),
            if self.files.len() == 1 { "" } else { "s" },
            self.insertions,
            self.deletions
        )
    }
}

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        // Never wait on a terminal prompt or an editor.
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_EDITOR", "true")
        .output()
        .map_err(|e| format!("could not run git: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout)
            .trim_end()
            .to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        Err(format!(
            "git {} failed: {}",
            args.first().copied().unwrap_or(""),
            if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            }
        ))
    }
}

/// The identity used for commits this module makes (the agent's leftover
/// changes, merge commits). The repository's own identity is not touched.
const IDENTITY: [&str; 4] = [
    "-c",
    "user.name=MicroClaw",
    "-c",
    "user.email=microclaw@localhost",
];

fn git_as_us(dir: &Path, args: &[&str]) -> Result<String, String> {
    let mut all: Vec<&str> = IDENTITY.to_vec();
    all.extend_from_slice(args);
    git(dir, &all)
}

/// The top of the work tree `path` is in, if it is in one.
pub fn repo_root(path: &Path) -> Option<PathBuf> {
    git(path, &["rev-parse", "--show-toplevel"])
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// True when the checkout has uncommitted changes (tracked or untracked).
pub fn is_dirty(path: &Path) -> Result<bool, String> {
    Ok(!git(path, &["status", "--porcelain"])?.is_empty())
}

pub fn head_commit(path: &Path) -> Result<String, String> {
    git(path, &["rev-parse", "HEAD"])
}

/// The short id shown in the chat (`/agents`), also the worktree directory
/// and branch suffix.
pub fn display_id(run_id: &str) -> String {
    let tail = run_id.rsplit('-').next().unwrap_or(run_id);
    let cleaned: String = run_id
        .strip_prefix("subrun-")
        .unwrap_or(run_id)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(10)
        .collect();
    if cleaned.is_empty() {
        tail.to_string()
    } else {
        cleaned
    }
}

/// Create the run's worktree at `<root>/<short id>` on a new branch
/// `microclaw/<short id>` cut from the repository's current HEAD.
pub fn create(repo: &Path, root: &Path, run_id: &str) -> Result<Workspace, String> {
    let repo = repo_root(repo).ok_or_else(|| {
        format!(
            "{} is not a git repository (an ACP target's `repo` must be one)",
            repo.display()
        )
    })?;
    let base_commit = head_commit(&repo).map_err(|_| {
        format!(
            "{} has no commit yet; commit something first",
            repo.display()
        )
    })?;
    std::fs::create_dir_all(root)
        .map_err(|e| format!("could not create {}: {e}", root.display()))?;
    let id = display_id(run_id);
    let worktree = root.join(&id);
    let branch = format!("{BRANCH_PREFIX}{id}");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            &branch,
            &worktree.to_string_lossy(),
            &base_commit,
        ],
    )?;
    Ok(Workspace {
        repo,
        worktree,
        branch,
        base_commit,
    })
}

/// Commit whatever the agent left uncommitted, then report everything on
/// the branch since `base_commit`.
pub fn finalize(ws: &Workspace, message: &str) -> Result<ChangeSummary, String> {
    if is_dirty(&ws.worktree)? {
        git(&ws.worktree, &["add", "-A"])?;
        // `add -A` can leave nothing staged (only ignored files changed).
        if git(&ws.worktree, &["diff", "--cached", "--quiet"]).is_err() {
            git_as_us(&ws.worktree, &["commit", "--no-verify", "-m", message])?;
        }
    }
    summarize(ws)
}

/// Changes on the branch since `base_commit`, without committing anything.
pub fn summarize(ws: &Workspace) -> Result<ChangeSummary, String> {
    let head = head_commit(&ws.worktree)?;
    let range = format!("{}..{}", ws.base_commit, head);
    let numstat = git(&ws.worktree, &["diff", "--numstat", "-z", &range])?;
    let mut summary = ChangeSummary {
        head_commit: head,
        ..Default::default()
    };
    // `-z` numstat: "ins\tdel\tpath\0", and for renames "ins\tdel\t\0old\0new\0".
    let mut parts = numstat.split('\0').filter(|p| !p.is_empty()).peekable();
    while let Some(entry) = parts.next() {
        let mut cols = entry.splitn(3, '\t');
        let ins = cols.next().unwrap_or("0");
        let del = cols.next().unwrap_or("0");
        let path = cols.next().unwrap_or("");
        summary.insertions += ins.parse::<i64>().unwrap_or(0);
        summary.deletions += del.parse::<i64>().unwrap_or(0);
        if path.is_empty() {
            // Rename: both names count as touched.
            if let Some(old) = parts.next() {
                summary.files.push(old.to_string());
            }
            if let Some(new) = parts.next() {
                summary.files.push(new.to_string());
            }
        } else {
            summary.files.push(path.to_string());
        }
    }
    summary.files.sort();
    summary.files.dedup();
    Ok(summary)
}

/// The branch's diff against its base, cut to `max_lines` lines.
pub fn diff(ws: &Workspace, max_lines: usize) -> Result<String, String> {
    let head = git(&ws.repo, &["rev-parse", &ws.branch])?;
    let range = format!("{}..{}", ws.base_commit, head);
    let text = git(&ws.repo, &["diff", "--no-color", &range])?;
    let total = text.lines().count();
    if total <= max_lines {
        return Ok(text);
    }
    let mut cut: String = text.lines().take(max_lines).collect::<Vec<_>>().join("\n");
    cut.push_str(&format!("\n… {} more lines", total - max_lines));
    Ok(cut)
}

/// Remove the worktree; with `delete_branch` the branch goes too (only do
/// that for a branch that was merged or held nothing).
pub fn remove(ws: &Workspace, delete_branch: bool) -> Result<(), String> {
    if ws.worktree.exists() {
        git(
            &ws.repo,
            &[
                "worktree",
                "remove",
                "--force",
                &ws.worktree.to_string_lossy(),
            ],
        )?;
    }
    let _ = git(&ws.repo, &["worktree", "prune"]);
    if delete_branch {
        git(&ws.repo, &["branch", "-D", &ws.branch])?;
    }
    Ok(())
}

// --- per-run options and steering ---------------------------------------

/// How one external-agent run differs from the target's defaults.
#[derive(Debug, Clone, Default)]
pub struct AcpRunOptions {
    /// The run's worktree; `None` uses the chat working directory.
    pub working_dir: Option<PathBuf>,
    /// A review run: the target's read-only mode, every permission request
    /// refused, no file writes through the client.
    pub read_only: bool,
    /// Continue this agent session (after a restart) instead of opening a
    /// new one.
    pub resume_session: Option<String>,
}

type SteerSender = tokio::sync::mpsc::UnboundedSender<String>;

fn steer_table() -> &'static std::sync::Mutex<std::collections::HashMap<String, SteerSender>> {
    static TABLE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, SteerSender>>,
    > = std::sync::OnceLock::new();
    TABLE.get_or_init(Default::default)
}

/// A running external-agent run listens here for mid-run instructions.
/// Dropping the guard closes the inbox.
pub struct SteerInbox {
    run_id: String,
    pub messages: tokio::sync::mpsc::UnboundedReceiver<String>,
}

impl Drop for SteerInbox {
    fn drop(&mut self) {
        if let Ok(mut table) = steer_table().lock() {
            table.remove(&self.run_id);
        }
    }
}

pub fn open_steer_inbox(run_id: &str) -> SteerInbox {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    if let Ok(mut table) = steer_table().lock() {
        table.insert(run_id.to_string(), tx);
    }
    SteerInbox {
        run_id: run_id.to_string(),
        messages: rx,
    }
}

/// Hand a mid-run instruction to a running external agent. False when the
/// run is not listening (finished, not an external agent, another process).
pub fn steer(run_id: &str, message: &str) -> bool {
    steer_table()
        .lock()
        .ok()
        .and_then(|table| table.get(run_id).cloned())
        .map(|tx| tx.send(message.to_string()).is_ok())
        .unwrap_or(false)
}

// --- file scope ---------------------------------------------------------

fn normalize_scope_entry(entry: &str) -> String {
    entry
        .trim()
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

/// Clean a declared scope: trimmed, repo-relative, no empties, no `..`.
pub fn normalize_scope(scope: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for entry in scope {
        let entry = normalize_scope_entry(entry);
        if entry.is_empty() {
            continue;
        }
        if entry.split('/').any(|part| part == "..") {
            return Err(format!("file scope entry '{entry}' leaves the repository"));
        }
        out.push(entry);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn is_glob(entry: &str) -> bool {
    entry.contains(['*', '?', '['])
}

/// The literal directory part of an entry (before the first wildcard).
fn literal_prefix(entry: &str) -> &str {
    let end = entry.find(['*', '?', '[']).unwrap_or(entry.len());
    entry[..end].trim_end_matches('/')
}

fn under(path: &str, dir: &str) -> bool {
    dir.is_empty() || path == dir || path.starts_with(&format!("{dir}/"))
}

/// Does `file` (repo-relative) fall inside the scope? An empty scope is the
/// whole repository. An entry is a file, a directory, or a glob (`**` spans
/// directories).
pub fn in_scope(scope: &[String], file: &str) -> bool {
    if scope.is_empty() {
        return true;
    }
    scope.iter().any(|entry| {
        if is_glob(entry) {
            glob::Pattern::new(entry)
                .map(|p| {
                    p.matches_with(
                        file,
                        glob::MatchOptions {
                            case_sensitive: true,
                            require_literal_separator: true,
                            require_literal_leading_dot: false,
                        },
                    )
                })
                .unwrap_or(false)
        } else {
            under(file, entry.trim_end_matches('/'))
        }
    })
}

/// Files outside the declared scope.
pub fn out_of_scope(scope: &[String], files: &[String]) -> Vec<String> {
    files
        .iter()
        .filter(|f| !in_scope(scope, f))
        .cloned()
        .collect()
}

/// Could two scopes name the same file? Errs on the side of "yes": globs are
/// compared by their literal directory part. An empty scope overlaps
/// everything.
pub fn scopes_overlap(a: &[String], b: &[String]) -> bool {
    if a.is_empty() || b.is_empty() {
        return true;
    }
    a.iter().any(|x| {
        b.iter().any(|y| {
            let (px, py) = (literal_prefix(x), literal_prefix(y));
            under(px, py) || under(py, px)
        })
    })
}

// --- ordered merge ------------------------------------------------------

/// An integration branch that finished run branches are merged into, one at
/// a time, in their own worktree. The repository's checkout is touched only
/// by [`Integration::land`].
#[derive(Debug, Clone)]
pub struct Integration {
    pub repo: PathBuf,
    pub worktree: PathBuf,
    pub branch: String,
    pub base_commit: String,
}

/// Outcome of merging one branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    Merged,
    /// Nothing on the branch that the integration branch lacks.
    NothingToMerge,
    /// Conflicting files; the merge was aborted.
    Conflict(Vec<String>),
}

/// What [`Integration::land`] did with the repository's checkout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Landing {
    /// The checked-out branch was fast-forwarded to the integration branch.
    FastForwarded { branch: String, commit: String },
    /// The checkout was left alone; the result stays on the integration branch.
    LeftOnBranch { branch: String, reason: String },
}

impl Integration {
    pub fn begin(repo: &Path, root: &Path, merge_id: &str) -> Result<Self, String> {
        let repo =
            repo_root(repo).ok_or_else(|| format!("{} is not a git repository", repo.display()))?;
        let base_commit = head_commit(&repo)?;
        std::fs::create_dir_all(root)
            .map_err(|e| format!("could not create {}: {e}", root.display()))?;
        let worktree = root.join(format!("merge-{merge_id}"));
        let branch = format!("{BRANCH_PREFIX}merge-{merge_id}");
        git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                &branch,
                &worktree.to_string_lossy(),
                &base_commit,
            ],
        )?;
        Ok(Self {
            repo,
            worktree,
            branch,
            base_commit,
        })
    }

    /// Merge one run branch. A conflict is aborted and reported.
    pub fn merge(&self, branch: &str, label: &str) -> Result<MergeOutcome, String> {
        let before = head_commit(&self.worktree)?;
        let message = format!("Merge {branch} ({label})");
        match git_as_us(
            &self.worktree,
            &["merge", "--no-ff", "--no-edit", "-m", &message, branch],
        ) {
            Ok(_) => {
                if head_commit(&self.worktree)? == before {
                    Ok(MergeOutcome::NothingToMerge)
                } else {
                    Ok(MergeOutcome::Merged)
                }
            }
            Err(err) => {
                let conflicted = git(&self.worktree, &["diff", "--name-only", "--diff-filter=U"])
                    .unwrap_or_default();
                let _ = git(&self.worktree, &["merge", "--abort"]);
                if conflicted.is_empty() {
                    return Err(err);
                }
                Ok(MergeOutcome::Conflict(
                    conflicted.lines().map(str::to_string).collect(),
                ))
            }
        }
    }

    /// Take the last merge back out (its tests failed).
    pub fn undo_last(&self) -> Result<(), String> {
        git(&self.worktree, &["reset", "--hard", "HEAD~1"]).map(|_| ())
    }

    pub fn head(&self) -> Result<String, String> {
        head_commit(&self.worktree)
    }

    /// Bring the result to the repository's checked-out branch, but only as
    /// a fast-forward of a clean checkout that has not moved since
    /// [`Integration::begin`]. Otherwise the result stays on the integration
    /// branch for a person to merge.
    pub fn land(&self) -> Result<Landing, String> {
        let head = self.head()?;
        let stay = |reason: &str| {
            Ok(Landing::LeftOnBranch {
                branch: self.branch.clone(),
                reason: reason.to_string(),
            })
        };
        if head == self.base_commit {
            return stay("nothing was merged");
        }
        if head_commit(&self.repo)? != self.base_commit {
            return stay("the repository moved while the merge ran");
        }
        if is_dirty(&self.repo)? {
            return stay("the repository has uncommitted changes");
        }
        let current =
            git(&self.repo, &["symbolic-ref", "--short", "-q", "HEAD"]).unwrap_or_default();
        if current.is_empty() {
            return stay("the repository is on a detached HEAD");
        }
        git(&self.repo, &["merge", "--ff-only", &self.branch])?;
        Ok(Landing::FastForwarded {
            branch: current,
            commit: head,
        })
    }

    /// Remove the integration worktree; the branch goes too when its result
    /// landed (or nothing was merged).
    pub fn finish(&self, delete_branch: bool) {
        let _ = git(
            &self.repo,
            &[
                "worktree",
                "remove",
                "--force",
                &self.worktree.to_string_lossy(),
            ],
        );
        let _ = git(&self.repo, &["worktree", "prune"]);
        if delete_branch {
            let _ = git(&self.repo, &["branch", "-D", &self.branch]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_repo() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]).unwrap();
        std::fs::write(repo.join("src/a.txt"), "a\n").unwrap();
        std::fs::write(repo.join("src/b.txt"), "b\n").unwrap();
        git(&repo, &["add", "-A"]).unwrap();
        git_as_us(&repo, &["commit", "-q", "-m", "init"]).unwrap();
        let repo = repo_root(&repo).unwrap();
        (dir, repo)
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_run_works_on_its_own_branch_and_its_changes_are_recorded() {
        let (dir, repo) = init_repo();
        let root = dir.path().join("wt");
        let ws = create(&repo, &root, "subrun-1234abcd-ffff").unwrap();
        assert!(ws.branch.starts_with("microclaw/1234abcd"));
        std::fs::write(ws.worktree.join("src/a.txt"), "a\nmore\n").unwrap();
        std::fs::write(ws.worktree.join("new.txt"), "n\n").unwrap();
        let summary = finalize(&ws, "run").unwrap();
        assert_eq!(summary.files, strings(&["new.txt", "src/a.txt"]));
        assert_eq!((summary.insertions, summary.deletions), (2, 0));
        // The repository's own checkout did not change.
        assert_eq!(
            std::fs::read_to_string(repo.join("src/a.txt")).unwrap(),
            "a\n"
        );
        assert!(!is_dirty(&repo).unwrap());
        assert!(diff(&ws, 500).unwrap().contains("+more"));
        assert!(diff(&ws, 3).unwrap().contains("more lines"));
        remove(&ws, true).unwrap();
        assert!(!ws.worktree.exists());
    }

    #[test]
    fn a_run_that_changes_nothing_has_an_empty_summary() {
        let (dir, repo) = init_repo();
        let ws = create(&repo, &dir.path().join("wt"), "subrun-empty000").unwrap();
        let summary = finalize(&ws, "run").unwrap();
        assert!(summary.files.is_empty());
        assert_eq!(summary.head_commit, ws.base_commit);
    }

    #[test]
    fn scope_covers_files_directories_and_globs() {
        let scope = normalize_scope(&strings(&["./src/web/", "docs/*.md", "Cargo.toml"])).unwrap();
        assert!(in_scope(&scope, "src/web/api/x.rs"));
        assert!(in_scope(&scope, "docs/a.md"));
        assert!(!in_scope(&scope, "docs/deep/a.md"));
        assert!(in_scope(&scope, "Cargo.toml"));
        assert!(!in_scope(&scope, "src/webhook.rs"));
        assert!(in_scope(&[], "anything"));
        assert_eq!(
            out_of_scope(&scope, &strings(&["src/web/a.rs", "README.md"])),
            strings(&["README.md"])
        );
        assert!(normalize_scope(&strings(&["../etc"])).is_err());
    }

    #[test]
    fn overlapping_scopes_are_detected() {
        let web = strings(&["src/web"]);
        assert!(scopes_overlap(&web, &strings(&["src/web/api/**"])));
        assert!(scopes_overlap(&web, &strings(&["src"])));
        assert!(!scopes_overlap(&web, &strings(&["src/webhook.rs", "docs"])));
        assert!(scopes_overlap(&web, &[]));
        // A glob is compared by its directory part.
        assert!(scopes_overlap(
            &strings(&["src/*.rs"]),
            &strings(&["src/web"])
        ));
    }

    #[test]
    fn branches_merge_in_order_and_a_conflict_is_left_out() {
        let (dir, repo) = init_repo();
        let root = dir.path().join("wt");
        let one = create(&repo, &root, "subrun-one00000").unwrap();
        std::fs::write(one.worktree.join("src/a.txt"), "a from one\n").unwrap();
        finalize(&one, "one").unwrap();
        let two = create(&repo, &root, "subrun-two00000").unwrap();
        std::fs::write(two.worktree.join("src/b.txt"), "b from two\n").unwrap();
        finalize(&two, "two").unwrap();
        let three = create(&repo, &root, "subrun-three000").unwrap();
        std::fs::write(three.worktree.join("src/a.txt"), "a from three\n").unwrap();
        finalize(&three, "three").unwrap();

        let merge = Integration::begin(&repo, &root, "t1").unwrap();
        assert_eq!(
            merge.merge(&one.branch, "one").unwrap(),
            MergeOutcome::Merged
        );
        assert_eq!(
            merge.merge(&two.branch, "two").unwrap(),
            MergeOutcome::Merged
        );
        assert_eq!(
            merge.merge(&three.branch, "three").unwrap(),
            MergeOutcome::Conflict(strings(&["src/a.txt"]))
        );
        assert_eq!(
            merge.merge(&one.branch, "again").unwrap(),
            MergeOutcome::NothingToMerge
        );
        let landing = merge.land().unwrap();
        assert!(matches!(landing, Landing::FastForwarded { ref branch, .. } if branch == "main"));
        merge.finish(true);
        assert_eq!(
            std::fs::read_to_string(repo.join("src/a.txt")).unwrap(),
            "a from one\n"
        );
        assert_eq!(
            std::fs::read_to_string(repo.join("src/b.txt")).unwrap(),
            "b from two\n"
        );
    }

    #[test]
    fn a_failed_merge_can_be_taken_back_and_a_dirty_checkout_is_left_alone() {
        let (dir, repo) = init_repo();
        let root = dir.path().join("wt");
        let one = create(&repo, &root, "subrun-one00000").unwrap();
        std::fs::write(one.worktree.join("src/a.txt"), "broken\n").unwrap();
        finalize(&one, "one").unwrap();
        let two = create(&repo, &root, "subrun-two00000").unwrap();
        std::fs::write(two.worktree.join("src/b.txt"), "fine\n").unwrap();
        finalize(&two, "two").unwrap();

        let merge = Integration::begin(&repo, &root, "t2").unwrap();
        assert_eq!(
            merge.merge(&one.branch, "one").unwrap(),
            MergeOutcome::Merged
        );
        merge.undo_last().unwrap();
        assert_eq!(merge.head().unwrap(), merge.base_commit);
        assert_eq!(
            merge.merge(&two.branch, "two").unwrap(),
            MergeOutcome::Merged
        );

        std::fs::write(repo.join("scratch.txt"), "local work\n").unwrap();
        let landing = merge.land().unwrap();
        assert!(matches!(landing, Landing::LeftOnBranch { .. }));
        assert_eq!(
            std::fs::read_to_string(repo.join("src/b.txt")).unwrap(),
            "b\n"
        );
        merge.finish(false);
        // The result is still there on the integration branch.
        assert!(git(&repo, &["rev-parse", &merge.branch]).is_ok());
    }
}
