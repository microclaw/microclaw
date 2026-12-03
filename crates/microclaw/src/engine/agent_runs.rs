//! External coding-agent runs as the chat sees them (1.6): the worktree a
//! run gets when it starts, what it left when it ends, the ordered merge of
//! finished branches, and the `/agents` command.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::engine::agent_workspace::{
    self as ws, AcpRunOptions, ChangeSummary, Integration, Landing, MergeOutcome, Workspace,
};
use crate::engine::config::{Config, ResolvedSubagentAcpTargetConfig};
use crate::engine::internal::storage::db::{
    call_blocking, AgentWorkspaceRecord, Database, SubagentRunRecord,
};

/// Where run worktrees live: `<data_dir>/worktrees`.
pub fn worktrees_root(config: &Config) -> PathBuf {
    config.data_root_dir().join("worktrees")
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("git task failed: {e}"))?
}

/// What `sessions_spawn` asks for on an ACP run.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceRequest {
    pub run_id: String,
    pub chat_id: i64,
    /// Declared file scope (files, directories, globs; repo-relative).
    pub files: Vec<String>,
    pub read_only: bool,
    /// Review another run's branch: work in its worktree, read-only.
    pub review_of: Option<String>,
    /// Continue the run a restart cut off (its run id).
    pub resume_of: Option<String>,
}

/// A started run's workspace.
#[derive(Debug, Clone)]
pub struct PreparedWorkspace {
    pub options: AcpRunOptions,
    /// The worktree this run owns (writers only).
    pub owned: Option<Workspace>,
    pub scope: Vec<String>,
    /// The worktree a review run borrows.
    pub borrowed: Option<PathBuf>,
    run_id: String,
}

fn expand(path: &str) -> PathBuf {
    PathBuf::from(shellexpand::tilde(path.trim()).into_owned())
}

fn workspace_of(rec: &AgentWorkspaceRecord) -> Workspace {
    Workspace {
        repo: PathBuf::from(&rec.repo),
        worktree: PathBuf::from(&rec.worktree),
        branch: rec.branch.clone(),
        base_commit: rec.base_commit.clone(),
    }
}

fn blank_record(
    req: &WorkspaceRequest,
    target: &ResolvedSubagentAcpTargetConfig,
) -> AgentWorkspaceRecord {
    AgentWorkspaceRecord {
        run_id: req.run_id.clone(),
        chat_id: req.chat_id,
        target: target.name.clone().unwrap_or_default(),
        repo: String::new(),
        worktree: String::new(),
        branch: String::new(),
        base_commit: String::new(),
        head_commit: None,
        scope: Vec::new(),
        read_only: req.read_only,
        session_id: None,
        state: "active".into(),
        files: Vec::new(),
        insertions: 0,
        deletions: 0,
        out_of_scope: Vec::new(),
        created_at: String::new(),
        updated_at: String::new(),
    }
}

/// Set up the run's workspace before the agent starts. Errors go back to
/// whoever asked for the run.
pub async fn prepare(
    config: &Config,
    db: Arc<Database>,
    target: &ResolvedSubagentAcpTargetConfig,
    req: WorkspaceRequest,
) -> Result<PreparedWorkspace, String> {
    let mut record = blank_record(&req, target);
    let mut prepared = PreparedWorkspace {
        options: AcpRunOptions {
            read_only: req.read_only,
            ..Default::default()
        },
        owned: None,
        scope: Vec::new(),
        borrowed: None,
        run_id: req.run_id.clone(),
    };

    if let Some(old_run) = req.resume_of.clone() {
        // The run a restart cut off: same worktree, same branch, same
        // agent session.
        let old = call_blocking(db.clone(), move |db| db.get_agent_workspace(&old_run))
            .await
            .map_err(|e| e.to_string())?
            .ok_or("the interrupted run has no saved workspace")?;
        let session = old
            .session_id
            .clone()
            .ok_or("the interrupted run had not opened an agent session yet")?;
        prepared.options.resume_session = Some(session);
        prepared.options.read_only = old.read_only;
        record.read_only = old.read_only;
        if !old.worktree.is_empty() {
            let dir = PathBuf::from(&old.worktree);
            if !dir.exists() {
                return Err(format!("the worktree {} is gone", dir.display()));
            }
            prepared.options.working_dir = Some(dir);
        }
        if !old.repo.is_empty() && !old.read_only {
            let owned = workspace_of(&old);
            record.repo = old.repo.clone();
            record.worktree = old.worktree.clone();
            record.branch = old.branch.clone();
            record.base_commit = old.base_commit.clone();
            record.scope = old.scope.clone();
            prepared.scope = old.scope.clone();
            prepared.owned = Some(owned);
        } else if !old.worktree.is_empty() {
            record.worktree = old.worktree.clone();
            prepared.borrowed = Some(PathBuf::from(&old.worktree));
        }
        let old_id = old.run_id.clone();
        let _ = call_blocking(db.clone(), move |db| {
            db.set_agent_workspace_state(&old_id, "resumed")
        })
        .await;
    } else if let Some(reviewed) = req.review_of.clone() {
        let chat_id = req.chat_id;
        let reviewed_id = resolve_run(db.clone(), chat_id, &reviewed)
            .await?
            .ok_or_else(|| format!("no run '{reviewed}' in this chat"))?;
        let rid = reviewed_id.clone();
        let other = call_blocking(db.clone(), move |db| db.get_agent_workspace(&rid))
            .await
            .map_err(|e| e.to_string())?
            .filter(|w| !w.repo.is_empty() && !w.read_only)
            .ok_or_else(|| format!("run {reviewed_id} has no branch to review"))?;
        if other.state == "active" {
            return Err(format!(
                "run {reviewed_id} is still writing; review it when it has finished"
            ));
        }
        let dir = PathBuf::from(&other.worktree);
        if !dir.exists() {
            return Err(format!(
                "the worktree of run {reviewed_id} is gone (merged or discarded)"
            ));
        }
        prepared.options.read_only = true;
        prepared.options.working_dir = Some(dir.clone());
        prepared.borrowed = Some(dir);
        record.read_only = true;
        record.worktree = other.worktree.clone();
    } else if let Some(repo) = target.repo.as_deref().filter(|r| !r.trim().is_empty()) {
        let repo = expand(repo);
        if req.read_only {
            // A read-only run reads the repository as it is.
            let root = blocking({
                let repo = repo.clone();
                move || {
                    ws::repo_root(&repo)
                        .ok_or_else(|| format!("{} is not a git repository", repo.display()))
                }
            })
            .await?;
            prepared.options.working_dir = Some(root.clone());
            record.worktree = root.to_string_lossy().to_string();
        } else {
            let scope = ws::normalize_scope(&req.files)?;
            let root = blocking({
                let repo = repo.clone();
                move || {
                    ws::repo_root(&repo)
                        .ok_or_else(|| format!("{} is not a git repository", repo.display()))
                }
            })
            .await?;
            let repo_key = root.to_string_lossy().to_string();
            // One writer per set of files.
            let writers = call_blocking(db.clone(), {
                let repo_key = repo_key.clone();
                move |db| db.list_active_writers_in_repo(&repo_key)
            })
            .await
            .map_err(|e| e.to_string())?;
            if let Some(clash) = writers
                .iter()
                .find(|w| ws::scopes_overlap(&w.scope, &scope))
            {
                return Err(format!(
                    "run {} is already writing {} in this repository; give this run a `files` \
                     scope that does not overlap, or wait for that run",
                    clash.run_id,
                    if clash.scope.is_empty() {
                        "the whole repository (it declared no `files`)".to_string()
                    } else {
                        clash.scope.join(", ")
                    }
                ));
            }
            let created = blocking({
                let root = root.clone();
                let wt_root = worktrees_root(config);
                let run_id = req.run_id.clone();
                move || ws::create(&root, &wt_root, &run_id)
            })
            .await?;
            record.repo = repo_key;
            record.worktree = created.worktree.to_string_lossy().to_string();
            record.branch = created.branch.clone();
            record.base_commit = created.base_commit.clone();
            record.scope = scope.clone();
            prepared.options.working_dir = Some(created.worktree.clone());
            prepared.scope = scope;
            prepared.owned = Some(created);
        }
    } else if !req.files.is_empty() {
        return Err(
            "`files` needs an ACP target with a `repo` (subagents.acp.targets.<name>.repo)".into(),
        );
    } else if req.read_only {
        // No repository: a read-only run in the chat working directory.
    }

    call_blocking(db, move |db| db.insert_agent_workspace(&record))
        .await
        .map_err(|e| e.to_string())?;
    Ok(prepared)
}

/// The part of the task prompt that tells the agent about its workspace.
pub fn prompt_note(prepared: &PreparedWorkspace) -> String {
    let mut note = String::new();
    if let Some(owned) = &prepared.owned {
        note.push_str(&format!(
            "\n\nYou are working in a git worktree of the repository on your own branch `{}`. \
             Commit your work on this branch; do not switch branches, push, or touch other \
             worktrees.",
            owned.branch
        ));
        if !prepared.scope.is_empty() {
            note.push_str(&format!(
                " Change only these paths (other agents may be working elsewhere in the \
                 repository at the same time): {}.",
                prepared.scope.join(", ")
            ));
        }
    } else if prepared.options.read_only {
        note.push_str(
            "\n\nThis is a read-only run: read and analyse, do not change any file. Requests \
             to write or to run commands that need approval are refused.",
        );
    }
    note
}

/// Close the run's workspace and describe what it left. Returns text to
/// append to the run's result (empty when there is nothing to say).
pub async fn conclude(db: Arc<Database>, prepared: &PreparedWorkspace, task: &str) -> String {
    let run_id = prepared.run_id.clone();
    if let Some(dir) = prepared.borrowed.clone() {
        // A reviewer must leave the borrowed worktree as it found it.
        let dirty = blocking({
            let dir = dir.clone();
            move || ws::is_dirty(&dir)
        })
        .await
        .unwrap_or(false);
        let mut note = String::new();
        if dirty && dir.join(".git").exists() && prepared.options.resume_session.is_none() {
            note = "\n\n[workspace] The read-only run left uncommitted changes in the reviewed \
                    worktree; they were not committed."
                .to_string();
        }
        let _ = call_blocking(db, move |db| {
            db.finish_agent_workspace(&run_id, "closed", None, &[], 0, 0, &[])
        })
        .await;
        return note;
    }
    let Some(owned) = prepared.owned.clone() else {
        let _ = call_blocking(db, move |db| {
            db.finish_agent_workspace(&run_id, "closed", None, &[], 0, 0, &[])
        })
        .await;
        return String::new();
    };

    let message = format!(
        "{}\n\nLeft uncommitted by the agent; committed by MicroClaw (run {}).",
        task.lines()
            .next()
            .unwrap_or("agent work")
            .chars()
            .take(72)
            .collect::<String>(),
        prepared.run_id
    );
    let summary = blocking({
        let owned = owned.clone();
        move || ws::finalize(&owned, &message)
    })
    .await;
    let summary = match summary {
        Ok(summary) => summary,
        Err(err) => {
            let _ = call_blocking(db, move |db| {
                db.finish_agent_workspace(&run_id, "finished", None, &[], 0, 0, &[])
            })
            .await;
            return format!(
                "\n\n[workspace] Could not record the changes on branch {}: {err}",
                owned.branch
            );
        }
    };
    if summary.files.is_empty() {
        let _ = blocking({
            let owned = owned.clone();
            move || ws::remove(&owned, true)
        })
        .await;
        let _ = call_blocking(db, move |db| {
            db.finish_agent_workspace(&run_id, "empty", None, &[], 0, 0, &[])
        })
        .await;
        return "\n\n[workspace] The run changed no files; its worktree and branch were removed."
            .to_string();
    }
    let outside = ws::out_of_scope(&prepared.scope, &summary.files);
    {
        let summary = summary.clone();
        let outside = outside.clone();
        let _ = call_blocking(db, move |db| {
            db.finish_agent_workspace(
                &run_id,
                "finished",
                Some(&summary.head_commit),
                &summary.files,
                summary.insertions,
                summary.deletions,
                &outside,
            )
        })
        .await;
    }
    workspace_note(&prepared.run_id, &owned.branch, &summary, &outside)
}

fn workspace_note(
    run_id: &str,
    branch: &str,
    summary: &ChangeSummary,
    outside: &[String],
) -> String {
    let mut note = format!(
        "\n\n[workspace] Branch {branch}: {}.\nFiles: {}",
        summary.stat_line(),
        clip_list(&summary.files, 20)
    );
    if !outside.is_empty() {
        note.push_str(&format!(
            "\nOUTSIDE THE DECLARED SCOPE: {} (the merge refuses this branch unless forced).",
            clip_list(outside, 20)
        ));
    }
    note.push_str(&format!(
        "\nNot merged yet. `/agents diff {id}` shows the diff, `/agents merge {id}` merges it \
         (an operator decides).",
        id = ws::display_id(run_id)
    ));
    note
}

fn clip_list(items: &[String], max: usize) -> String {
    if items.len() <= max {
        items.join(", ")
    } else {
        format!("{}, … {} more", items[..max].join(", "), items.len() - max)
    }
}

/// A run by id, label, or the short id `/agents` shows.
pub async fn resolve_run(
    db: Arc<Database>,
    chat_id: i64,
    reference: &str,
) -> Result<Option<String>, String> {
    let reference = reference.trim().to_string();
    if reference.is_empty() {
        return Ok(None);
    }
    let exact = call_blocking(db.clone(), {
        let reference = reference.clone();
        move |db| db.resolve_subagent_run_id(chat_id, &reference)
    })
    .await
    .map_err(|e| e.to_string())?;
    if exact.is_some() {
        return Ok(exact);
    }
    let runs = call_blocking(db, move |db| db.list_subagent_runs(chat_id, 200))
        .await
        .map_err(|e| e.to_string())?;
    let matches: Vec<&SubagentRunRecord> = runs
        .iter()
        .filter(|r| ws::display_id(&r.run_id) == reference || r.run_id.contains(&reference))
        .collect();
    match matches.as_slice() {
        [one] => Ok(Some(one.run_id.clone())),
        [] => Ok(None),
        _ => Err(format!("'{reference}' matches more than one run")),
    }
}

// --- what the chat sees while a run goes --------------------------------

async fn post(
    config: &Config,
    registry: &crate::engine::internal::channels::channel_adapter::ChannelRegistry,
    db: Arc<Database>,
    caller_channel: &str,
    chat_id: i64,
    text: &str,
) {
    let bot_username = config.bot_username_for_channel(caller_channel);
    if let Err(e) = crate::engine::internal::channels::channel::deliver_and_store_bot_message(
        registry,
        db,
        &bot_username,
        chat_id,
        text,
    )
    .await
    {
        tracing::warn!("external agent notice to chat {chat_id} failed: {e}");
    }
}

/// While an external agent runs, post what it is doing (its latest tool
/// call or plan step) at most every `subagents.progress_min_interval_secs`,
/// and only when it changed. On with `subagents.progress_reports`. Abort the
/// returned task when the run ends.
pub fn spawn_progress_reports(
    config: &Config,
    registry: Arc<crate::engine::internal::channels::channel_adapter::ChannelRegistry>,
    db: Arc<Database>,
    caller_channel: String,
    chat_id: i64,
    run_id: String,
) -> Option<tokio::task::JoinHandle<()>> {
    if !config.subagents.progress_reports {
        return None;
    }
    let config = config.clone();
    let every = std::time::Duration::from_secs(config.subagents.progress_min_interval_secs.max(15));
    Some(tokio::spawn(async move {
        let mut last = String::new();
        loop {
            tokio::time::sleep(every).await;
            let rid = run_id.clone();
            let Some(run) = call_blocking(db.clone(), move |db| db.get_subagent_run(&rid, chat_id))
                .await
                .ok()
                .flatten()
            else {
                return;
            };
            if !is_active(&run.status) {
                return;
            }
            let Some(doing) = run
                .progress_text
                .filter(|p| !p.trim().is_empty() && *p != last)
            else {
                continue;
            };
            let name = run
                .label
                .filter(|l| !l.trim().is_empty())
                .unwrap_or_else(|| ws::display_id(&run_id));
            let text = format!(
                "📊 [{name}] {}",
                doing.chars().take(200).collect::<String>()
            );
            post(
                &config,
                &registry,
                db.clone(),
                &caller_channel,
                chat_id,
                &text,
            )
            .await;
            last = doing;
        }
    }))
}

/// Post a finished writer's branch, change count and diff to the chat
/// (`subagents.acp.diff_in_chat`).
pub async fn post_diff(
    config: &Config,
    registry: &crate::engine::internal::channels::channel_adapter::ChannelRegistry,
    db: Arc<Database>,
    caller_channel: &str,
    chat_id: i64,
    run_id: &str,
) {
    if !config.subagents.acp.diff_in_chat {
        return;
    }
    let rid = run_id.to_string();
    let Some(rec) = call_blocking(db.clone(), move |db| db.get_agent_workspace(&rid))
        .await
        .ok()
        .flatten()
        .filter(|w| w.state == "finished" && !w.branch.is_empty() && !w.files.is_empty())
    else {
        return;
    };
    let max_lines = config.diff_max_lines.max(20);
    let owned = workspace_of(&rec);
    let Ok(diff) = blocking(move || ws::diff(&owned, max_lines)).await else {
        return;
    };
    let mut text = format!(
        "🌿 {} · {} · {} file{}, +{} -{}",
        ws::display_id(run_id),
        rec.branch,
        rec.files.len(),
        if rec.files.len() == 1 { "" } else { "s" },
        rec.insertions,
        rec.deletions
    );
    if !rec.out_of_scope.is_empty() {
        text.push_str(&format!(
            "\n⚠ outside its scope: {}",
            clip_list(&rec.out_of_scope, 8)
        ));
    }
    text.push_str(&format!("\n```diff\n{diff}\n```"));
    post(config, registry, db, caller_channel, chat_id, &text).await;
}

// --- ordered merge ------------------------------------------------------

/// One branch in a merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeItem {
    pub run_id: String,
    pub branch: String,
    pub merged: bool,
    /// `merged`, `nothing to merge`, `conflict in …`, `tests failed`, `skipped: …`.
    pub outcome: String,
    /// The end of the test output when the tests failed.
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MergeReport {
    pub items: Vec<MergeItem>,
    pub landing: Option<Landing>,
    pub test_command: Option<String>,
}

fn merge_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(Default::default)
}

async fn run_test_command(dir: &Path, command: &str, timeout_secs: u64) -> (bool, String) {
    #[cfg(unix)]
    let mut cmd = {
        let mut c = tokio::process::Command::new("sh");
        c.arg("-c").arg(command);
        c
    };
    #[cfg(not(unix))]
    let mut cmd = {
        let mut c = tokio::process::Command::new("cmd");
        c.arg("/C").arg(command);
        c
    };
    cmd.current_dir(dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    crate::engine::process_tree::prepare(&mut cmd);
    let child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => return (false, format!("could not start the test command: {e}")),
    };
    let _tree = crate::engine::process_tree::ProcessTree::attach(&child);
    let waited = tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs.max(1)),
        child.wait_with_output(),
    )
    .await;
    match waited {
        Ok(Ok(output)) => {
            let mut text = String::from_utf8_lossy(&output.stdout).to_string();
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            (output.status.success(), tail_lines(&text, 20))
        }
        Ok(Err(e)) => (false, format!("the test command failed to run: {e}")),
        Err(_) => (
            false,
            format!("the test command did not finish in {timeout_secs} s"),
        ),
    }
}

fn tail_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].join("\n")
}

/// Merge finished run branches one after another on an integration branch,
/// run the target's `test_command` after each, take a failing merge back
/// out, then fast-forward the repository's checkout if it is clean and has
/// not moved. `refs` empty = every finished branch of the chat, oldest first.
pub async fn merge_runs(
    config: &Config,
    db: Arc<Database>,
    chat_id: i64,
    refs: &[String],
    force: bool,
) -> Result<MergeReport, String> {
    let _guard = merge_lock().lock().await;
    let mut records: Vec<AgentWorkspaceRecord> = Vec::new();
    if refs.is_empty() {
        let mut all = call_blocking(db.clone(), move |db| {
            db.list_agent_workspaces_for_chat(chat_id, 200)
        })
        .await
        .map_err(|e| e.to_string())?;
        all.reverse();
        records.extend(
            all.into_iter()
                .filter(|w| w.state == "finished" && !w.read_only && !w.repo.is_empty()),
        );
        if records.is_empty() {
            return Err("no finished branch is waiting to be merged in this chat".into());
        }
    } else {
        for reference in refs {
            let run_id = resolve_run(db.clone(), chat_id, reference)
                .await?
                .ok_or_else(|| format!("no run '{reference}' in this chat"))?;
            let rid = run_id.clone();
            let rec = call_blocking(db.clone(), move |db| db.get_agent_workspace(&rid))
                .await
                .map_err(|e| e.to_string())?
                .filter(|w| w.chat_id == chat_id && !w.repo.is_empty() && !w.read_only)
                .ok_or_else(|| format!("run {run_id} has no branch"))?;
            if rec.state != "finished" {
                return Err(format!(
                    "run {run_id} cannot be merged: its branch is {}",
                    rec.state
                ));
            }
            records.push(rec);
        }
    }
    let repo = records[0].repo.clone();
    if records.iter().any(|r| r.repo != repo) {
        return Err("these runs belong to different repositories; merge them separately".into());
    }
    let target = config
        .subagents
        .acp
        .resolve_target(Some(records[0].target.as_str()).filter(|t| !t.is_empty()))
        .ok();
    let test_command = target
        .as_ref()
        .and_then(|t| t.test_command.clone())
        .filter(|c| !c.trim().is_empty());
    let test_timeout = target.as_ref().map(|t| t.test_timeout_secs).unwrap_or(1800);

    let merge_id: String = uuid::Uuid::new_v4().simple().to_string()[..8].to_string();
    let integration = blocking({
        let repo = PathBuf::from(&repo);
        let root = worktrees_root(config);
        move || Integration::begin(&repo, &root, &merge_id)
    })
    .await?;

    let mut items = Vec::new();
    for rec in &records {
        let mut item = MergeItem {
            run_id: rec.run_id.clone(),
            branch: rec.branch.clone(),
            merged: false,
            outcome: String::new(),
            detail: None,
        };
        if !rec.out_of_scope.is_empty() && !force {
            item.outcome = format!(
                "skipped: it changed files outside its scope ({})",
                clip_list(&rec.out_of_scope, 8)
            );
            items.push(item);
            continue;
        }
        let outcome = blocking({
            let integration = integration.clone();
            let branch = rec.branch.clone();
            let label = ws::display_id(&rec.run_id);
            move || integration.merge(&branch, &label)
        })
        .await;
        match outcome {
            Ok(MergeOutcome::Merged) => {
                if let Some(command) = test_command.as_deref() {
                    let (passed, output) =
                        run_test_command(&integration.worktree, command, test_timeout).await;
                    if !passed {
                        let undone = blocking({
                            let integration = integration.clone();
                            move || integration.undo_last()
                        })
                        .await;
                        if let Err(e) = undone {
                            integration.finish(false);
                            return Err(format!("could not take a failed merge back out: {e}"));
                        }
                        item.outcome = "tests failed, merge taken back out".into();
                        item.detail = Some(output);
                        items.push(item);
                        continue;
                    }
                }
                item.merged = true;
                item.outcome = if test_command.is_some() {
                    "merged, tests pass".into()
                } else {
                    "merged".into()
                };
            }
            Ok(MergeOutcome::NothingToMerge) => item.outcome = "nothing to merge".into(),
            Ok(MergeOutcome::Conflict(files)) => {
                item.outcome = format!("conflict in {}, left out", clip_list(&files, 8));
            }
            Err(e) => item.outcome = format!("failed: {e}"),
        }
        items.push(item);
    }

    let landing = blocking({
        let integration = integration.clone();
        move || integration.land()
    })
    .await
    .unwrap_or_else(|e| Landing::LeftOnBranch {
        branch: integration.branch.clone(),
        reason: e,
    });
    let landed = matches!(landing, Landing::FastForwarded { .. });
    let nothing = !items.iter().any(|i| i.merged);
    {
        let integration = integration.clone();
        let _ = tokio::task::spawn_blocking(move || integration.finish(landed || nothing)).await;
    }
    for (rec, item) in records.iter().zip(items.iter()) {
        if !item.merged {
            continue;
        }
        let owned = workspace_of(rec);
        let _ = blocking(move || ws::remove(&owned, landed)).await;
        let rid = rec.run_id.clone();
        let _ = call_blocking(db.clone(), move |db| {
            db.set_agent_workspace_state(&rid, "merged")
        })
        .await;
    }
    Ok(MergeReport {
        items,
        landing: (!nothing).then_some(landing),
        test_command,
    })
}

pub fn merge_report_text(report: &MergeReport, chinese: bool) -> String {
    let mut out = String::new();
    for item in &report.items {
        out.push_str(&format!(
            "{} {} ({}): {}\n",
            if item.merged { "✓" } else { "✗" },
            ws::display_id(&item.run_id),
            item.branch,
            item.outcome
        ));
        if let Some(detail) = &item.detail {
            out.push_str(&format!("```\n{detail}\n```\n"));
        }
    }
    match &report.landing {
        Some(Landing::FastForwarded { branch, commit }) => out.push_str(&if chinese {
            format!("已快进到 {branch}（{}）。", &commit[..commit.len().min(8)])
        } else {
            format!("Fast-forwarded {branch} to {}.", &commit[..commit.len().min(8)])
        }),
        Some(Landing::LeftOnBranch { branch, reason }) => out.push_str(&if chinese {
            format!("没有动仓库的当前分支（{reason}）。合并结果在分支 {branch} 上。")
        } else {
            format!("The repository's checkout was left alone ({reason}). The result is on branch {branch}.")
        }),
        None => out.push_str(if chinese {
            "没有合并任何分支。"
        } else {
            "Nothing was merged."
        }),
    }
    if report.test_command.is_none() && report.items.iter().any(|i| i.merged) {
        out.push_str(if chinese {
            "\n没有配置 test_command，合并后没有跑测试。"
        } else {
            "\nNo test_command is configured, so no tests ran after the merge."
        });
    }
    out
}

// --- /agents ------------------------------------------------------------

fn elapsed(run: &SubagentRunRecord) -> String {
    let start = run.started_at.as_deref().unwrap_or(&run.created_at);
    let Ok(start) = chrono::DateTime::parse_from_rfc3339(start) else {
        return String::new();
    };
    let end = run
        .finished_at
        .as_deref()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&chrono::Utc))
        .unwrap_or_else(chrono::Utc::now);
    let secs = (end - start.with_timezone(&chrono::Utc))
        .num_seconds()
        .max(0);
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    }
}

fn tokens_text(n: i64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn is_active(status: &str) -> bool {
    matches!(status, "accepted" | "queued" | "running")
}

/// The overview: who is running, what each is doing, what it has spent,
/// who waits for an approval, which branches wait to be merged.
pub async fn overview(db: Arc<Database>, chat_id: i64, chinese: bool) -> String {
    let runs = call_blocking(db.clone(), move |db| db.list_subagent_runs(chat_id, 60))
        .await
        .unwrap_or_default();
    let workspaces: HashMap<String, AgentWorkspaceRecord> = call_blocking(db.clone(), move |db| {
        db.list_agent_workspaces_for_chat(chat_id, 200)
    })
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|w| (w.run_id.clone(), w))
    .collect();
    let waiting = call_blocking(db.clone(), move |db| db.pending_approval_counts(chat_id))
        .await
        .unwrap_or_default();

    let mut active = Vec::new();
    let mut branches = Vec::new();
    let mut recent = Vec::new();
    for run in &runs {
        let workspace = workspaces.get(&run.run_id);
        if is_active(&run.status) {
            active.push((run, workspace));
        } else if workspace.is_some_and(|w| w.state == "finished" && !w.repo.is_empty()) {
            branches.push((run, workspace));
        } else if recent.len() < 5 {
            recent.push((run, workspace));
        }
    }
    if active.is_empty() && branches.is_empty() && recent.is_empty() {
        return if chinese {
            "这个聊天里还没有后台 agent。".into()
        } else {
            "No background agents in this chat yet.".into()
        };
    }

    let line = |run: &SubagentRunRecord, workspace: Option<&AgentWorkspaceRecord>| {
        let name = run
            .label
            .clone()
            .filter(|l| !l.trim().is_empty())
            .unwrap_or_else(|| run.task.chars().take(40).collect());
        let agent = match run.provider.strip_prefix("acp") {
            Some(rest) => rest.trim_start_matches(':').to_string(),
            None => String::new(),
        };
        let mut text = format!("• {} {}", ws::display_id(&run.run_id), name);
        if run.provider.starts_with("acp") {
            text.push_str(&format!(
                " [{}]",
                if agent.is_empty() {
                    "acp"
                } else {
                    agent.as_str()
                }
            ));
        }
        text.push_str(&format!(" · {} · {}", run.status, elapsed(run)));
        if run.total_tokens > 0 {
            text.push_str(&format!(" · {} tokens", tokens_text(run.total_tokens)));
            if run.token_budget > 0 {
                text.push_str(&format!(" / {}", tokens_text(run.token_budget)));
            }
        }
        if let Some(w) = workspace {
            if w.read_only {
                text.push_str(if chinese {
                    " · 只读"
                } else {
                    " · read-only"
                });
            }
            if !w.branch.is_empty() {
                text.push_str(&format!(" · {}", w.branch));
                if !w.files.is_empty() {
                    text.push_str(&format!(
                        " ({} file{}, +{} -{})",
                        w.files.len(),
                        if w.files.len() == 1 { "" } else { "s" },
                        w.insertions,
                        w.deletions
                    ));
                }
                if !w.out_of_scope.is_empty() {
                    text.push_str(if chinese {
                        " ⚠ 改了范围外的文件"
                    } else {
                        " ⚠ out of scope"
                    });
                }
                if w.state == "merged" {
                    text.push_str(if chinese {
                        " · 已合并"
                    } else {
                        " · merged"
                    });
                }
            }
        }
        if let Some(n) = waiting.get(&run.run_id).filter(|n| **n > 0) {
            text.push_str(&if chinese {
                format!(" · 🔐 等待 {n} 个审批")
            } else {
                format!(
                    " · 🔐 waiting for {n} approval{}",
                    if *n == 1 { "" } else { "s" }
                )
            });
        }
        if is_active(&run.status) {
            if let Some(doing) = run
                .progress_text
                .as_deref()
                .filter(|p| !p.trim().is_empty())
            {
                text.push_str(&format!(
                    "\n    {}",
                    doing.chars().take(120).collect::<String>()
                ));
            }
        }
        text
    };

    let mut out = String::new();
    let mut section =
        |title: &str, rows: &[(&SubagentRunRecord, Option<&AgentWorkspaceRecord>)]| {
            if rows.is_empty() {
                return;
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(title);
            out.push('\n');
            for (run, workspace) in rows {
                out.push_str(&line(run, *workspace));
                out.push('\n');
            }
        };
    section(if chinese { "正在运行" } else { "Running" }, &active);
    section(
        if chinese {
            "等待合并的分支"
        } else {
            "Branches waiting to be merged"
        },
        &branches,
    );
    section(
        if chinese {
            "最近结束"
        } else {
            "Recently finished"
        },
        &recent,
    );
    let spent: i64 = active.iter().map(|(r, _)| r.total_tokens).sum::<i64>()
        + branches.iter().map(|(r, _)| r.total_tokens).sum::<i64>();
    if spent > 0 {
        out.push_str(&if chinese {
            format!(
                "\n以上运行中和待合并的共用了 {} tokens。\n",
                tokens_text(spent)
            )
        } else {
            format!(
                "\nRunning and unmerged work has used {} tokens.\n",
                tokens_text(spent)
            )
        });
    }
    out.push_str(if chinese {
        "\n/agents diff <id> · merge [id…] · tell <id> <话> · stop <id> · discard <id>"
    } else {
        "\n/agents diff <id> · merge [id…] · tell <id> <text> · stop <id> · discard <id>"
    });
    out
}

/// `/agents …`. Looking is open to the chat; merge, tell, stop and discard
/// are for operators.
pub async fn handle_agents_command(
    state: &crate::engine::runtime::AppState,
    chat_id: i64,
    caller_channel: &str,
    args: &str,
    sender_id: Option<&str>,
) -> String {
    let db = state.db.clone();
    let chinese = crate::engine::messages::chat_speaks_chinese(db.clone(), chat_id).await;
    let mut words = args.split_whitespace();
    let sub = words.next().unwrap_or("");
    let rest: Vec<String> = words.map(str::to_string).collect();
    let operator = state.config.is_operator(caller_channel, sender_id);
    let operators_only = || -> String {
        if chinese {
            "只有管理员可以这样做。".into()
        } else {
            "Only an operator can do that.".into()
        }
    };
    let audit = |action: &'static str, target: String| {
        let db = db.clone();
        let actor = format!("{caller_channel}:{}", sender_id.unwrap_or("unknown"));
        async move {
            let _ = call_blocking(db, move |db| {
                db.log_audit_event("agents", &actor, action, Some(&target), "ok", None)
                    .map(|_| ())
            })
            .await;
        }
    };
    match sub {
        "" | "list" => overview(db, chat_id, chinese).await,
        "diff" => {
            let Some(reference) = rest.first() else {
                return "Usage: /agents diff <id>".into();
            };
            let run_id = match resolve_run(db.clone(), chat_id, reference).await {
                Ok(Some(id)) => id,
                Ok(None) => return format!("No run '{reference}' in this chat."),
                Err(e) => return e,
            };
            let rid = run_id.clone();
            let Some(rec) = call_blocking(db.clone(), move |db| db.get_agent_workspace(&rid))
                .await
                .ok()
                .flatten()
                .filter(|w| !w.branch.is_empty())
            else {
                return format!("Run {} has no branch.", ws::display_id(&run_id));
            };
            let max_lines = state.config.diff_max_lines.max(20);
            let owned = workspace_of(&rec);
            match blocking(move || ws::diff(&owned, max_lines)).await {
                Ok(diff) if diff.trim().is_empty() => {
                    format!("Branch {} has no changes against its base.", rec.branch)
                }
                Ok(diff) => format!(
                    "{} · {} file{}, +{} -{}\n```diff\n{diff}\n```",
                    rec.branch,
                    rec.files.len(),
                    if rec.files.len() == 1 { "" } else { "s" },
                    rec.insertions,
                    rec.deletions
                ),
                Err(e) => format!("Could not read the diff: {e}"),
            }
        }
        "merge" => {
            if !operator {
                return operators_only();
            }
            let force = rest.iter().any(|w| w == "--force");
            let refs: Vec<String> = rest.into_iter().filter(|w| w != "--force").collect();
            audit("merge", refs.join(" ")).await;
            match merge_runs(&state.config, db, chat_id, &refs, force).await {
                Ok(report) => merge_report_text(&report, chinese),
                Err(e) => e,
            }
        }
        "tell" => {
            if !operator {
                return operators_only();
            }
            let Some(reference) = rest.first() else {
                return "Usage: /agents tell <id> <text>".into();
            };
            let message = rest[1..].join(" ");
            if message.trim().is_empty() {
                return "Usage: /agents tell <id> <text>".into();
            }
            let run_id = match resolve_run(db.clone(), chat_id, reference).await {
                Ok(Some(id)) => id,
                Ok(None) => return format!("No run '{reference}' in this chat."),
                Err(e) => return e,
            };
            audit("tell", run_id.clone()).await;
            if ws::steer(&run_id, &message) {
                if chinese {
                    format!("已转给 {}。它会停下当前这一步，按新的指示继续。", ws::display_id(&run_id))
                } else {
                    format!(
                        "Passed on to {}. It stops its current step and goes on with the new instruction.",
                        ws::display_id(&run_id)
                    )
                }
            } else if chinese {
                "这个运行不是正在运行的外部 agent，无法中途引导。".into()
            } else {
                "That run is not a running external agent, so it cannot be steered.".into()
            }
        }
        "stop" => {
            if !operator {
                return operators_only();
            }
            let Some(reference) = rest.first() else {
                return "Usage: /agents stop <id>".into();
            };
            let run_id = match resolve_run(db.clone(), chat_id, reference).await {
                Ok(Some(id)) => id,
                Ok(None) => return format!("No run '{reference}' in this chat."),
                Err(e) => return e,
            };
            audit("stop", run_id.clone()).await;
            let stopped = {
                let config = state.config.clone();
                let rid = run_id.clone();
                call_blocking(db, move |db| {
                    crate::engine::tools::subagents::request_subagent_cancel(
                        &config, db, chat_id, &rid,
                    )
                })
                .await
            };
            match stopped {
                Ok(true) => {
                    if chinese {
                        format!("已停止 {}。", ws::display_id(&run_id))
                    } else {
                        format!("Stopped {}.", ws::display_id(&run_id))
                    }
                }
                Ok(false) => {
                    if chinese {
                        "这个运行已经结束了。".into()
                    } else {
                        "That run has already ended.".into()
                    }
                }
                Err(e) => e.to_string(),
            }
        }
        "discard" => {
            if !operator {
                return operators_only();
            }
            let Some(reference) = rest.first() else {
                return "Usage: /agents discard <id>".into();
            };
            let run_id = match resolve_run(db.clone(), chat_id, reference).await {
                Ok(Some(id)) => id,
                Ok(None) => return format!("No run '{reference}' in this chat."),
                Err(e) => return e,
            };
            let rid = run_id.clone();
            let Some(rec) = call_blocking(db.clone(), move |db| db.get_agent_workspace(&rid))
                .await
                .ok()
                .flatten()
                .filter(|w| !w.repo.is_empty() && !w.read_only)
            else {
                return format!("Run {} has no branch.", ws::display_id(&run_id));
            };
            if rec.state != "finished" {
                return format!(
                    "Run {} cannot be discarded: its branch is {}.",
                    ws::display_id(&run_id),
                    rec.state
                );
            }
            audit("discard", run_id.clone()).await;
            let owned = workspace_of(&rec);
            match blocking(move || ws::remove(&owned, true)).await {
                Ok(()) => {
                    let rid = run_id.clone();
                    let _ = call_blocking(db, move |db| {
                        db.set_agent_workspace_state(&rid, "discarded")
                    })
                    .await;
                    if chinese {
                        format!("已丢弃分支 {} 和它的 worktree。", rec.branch)
                    } else {
                        format!("Discarded branch {} and its worktree.", rec.branch)
                    }
                }
                Err(e) => format!("Could not discard it: {e}"),
            }
        }
        _ => "Usage: /agents [diff <id> | merge [id…] [--force] | tell <id> <text> | stop <id> | discard <id>]".into(),
    }
}

// --- after a restart ----------------------------------------------------

/// An external-agent run a restart cut off, and what can be done about it.
#[derive(Debug, Clone)]
pub struct InterruptedRun {
    pub run: SubagentRunRecord,
    pub workspace: AgentWorkspaceRecord,
    /// The agent session can be resumed (a session id was saved).
    pub resumable: bool,
}

/// External-agent runs whose workspace is still `active` although their run
/// is no longer running (call after orphaned runs were retired at boot).
/// Workspaces that cannot be resumed are closed here, keeping whatever the
/// agent had written on its branch.
pub async fn interrupted_runs(db: Arc<Database>) -> Vec<InterruptedRun> {
    let active = call_blocking(db.clone(), |db| db.list_active_agent_workspaces())
        .await
        .unwrap_or_default();
    let mut out = Vec::new();
    for workspace in active {
        let (rid, chat_id) = (workspace.run_id.clone(), workspace.chat_id);
        let Some(run) = call_blocking(db.clone(), move |db| db.get_subagent_run(&rid, chat_id))
            .await
            .ok()
            .flatten()
        else {
            let rid = workspace.run_id.clone();
            let _ = call_blocking(db.clone(), move |db| {
                db.set_agent_workspace_state(&rid, "closed")
            })
            .await;
            continue;
        };
        if is_active(&run.status) {
            continue;
        }
        let resumable = workspace.session_id.is_some()
            && (workspace.worktree.is_empty() || Path::new(&workspace.worktree).exists());
        out.push(InterruptedRun {
            run,
            workspace,
            resumable,
        });
    }
    out
}

/// Close an interrupted run's workspace without resuming: commit what the
/// agent had written so the branch can still be looked at or merged.
pub async fn close_interrupted(db: Arc<Database>, item: &InterruptedRun) -> String {
    let prepared = PreparedWorkspace {
        options: AcpRunOptions::default(),
        owned: (!item.workspace.repo.is_empty() && !item.workspace.read_only)
            .then(|| workspace_of(&item.workspace)),
        scope: item.workspace.scope.clone(),
        borrowed: None,
        run_id: item.workspace.run_id.clone(),
    };
    conclude(db, &prepared, &item.run.task).await
}

/// At boot, after orphaned runs were retired: pick up every external-agent
/// run the restart cut off. A run whose agent session was saved is started
/// again in the same worktree with the session resumed; any other is closed
/// with what it had written kept on its branch. Either way the chat is told.
pub async fn recover_after_restart(state: &crate::engine::runtime::AppState) {
    let db = state.db.clone();
    for item in interrupted_runs(db.clone()).await {
        let chat_id = item.run.chat_id;
        let chinese = crate::engine::messages::chat_speaks_chinese(db.clone(), chat_id).await;
        let name = item
            .run
            .label
            .clone()
            .filter(|l| !l.trim().is_empty())
            .unwrap_or_else(|| ws::display_id(&item.run.run_id));
        let mut resumed: Result<String, String> = Err(if chinese {
            "它的会话没有保存下来".to_string()
        } else {
            "its session was not saved".to_string()
        });
        if item.resumable && !state.config.subagents.acp.resume_after_restart {
            resumed = Err(if chinese {
                "配置里关闭了重启后恢复".to_string()
            } else {
                "resuming after a restart is turned off".to_string()
            });
        } else if item.resumable {
            let tool = crate::engine::tools::subagents::SessionsSpawnTool::new(
                &state.config,
                db.clone(),
                state.channel_registry.clone(),
            );
            let mut input = serde_json::json!({
                "task": item.run.task,
                "context": item.run.context,
                "label": name,
                "runtime": "acp",
                "__microclaw_auth": {
                    "caller_channel": item.run.caller_channel,
                    "caller_chat_id": chat_id,
                    "control_chat_ids": [],
                    "env_files": [],
                },
            });
            input[crate::engine::tools::subagents::RESUME_OF_KEY] =
                serde_json::json!(item.run.run_id);
            if !item.workspace.target.is_empty() {
                input["runtime_target"] = serde_json::json!(item.workspace.target);
            }
            if item.run.token_budget > 0 {
                input["token_budget"] =
                    serde_json::json!((item.run.token_budget - item.run.total_tokens).max(2_000));
            }
            use crate::engine::tools::Tool as _;
            let result = tool.execute(input).await;
            resumed = if result.is_error {
                Err(result.content)
            } else {
                Ok(serde_json::from_str::<serde_json::Value>(&result.content)
                    .ok()
                    .and_then(|v| v.get("run_id").and_then(|r| r.as_str()).map(str::to_string))
                    .unwrap_or_default())
            };
        }
        let notice = match resumed {
            Ok(new_run) => {
                tracing::info!(
                    "Startup recovery: resumed external agent run {} as {new_run}",
                    item.run.run_id
                );
                if chinese {
                    format!(
                        "🔄 MicroClaw 重启了。后台任务「{name}」已在原来的工作区和会话里继续（{}）。",
                        ws::display_id(&new_run)
                    )
                } else {
                    format!(
                        "🔄 MicroClaw was restarted. Background task \"{name}\" goes on in its old workspace and session ({}).",
                        ws::display_id(&new_run)
                    )
                }
            }
            Err(reason) => {
                // Not resumable: keep what it wrote, say so.
                let note = close_interrupted(db.clone(), &item).await;
                tracing::warn!(
                    "Startup recovery: external agent run {} not resumed: {reason}",
                    item.run.run_id
                );
                if chinese {
                    format!(
                        "⚠️ MicroClaw 重启了，后台任务「{name}」被中断，没有能恢复（{reason}）。{}",
                        note.trim()
                    )
                } else {
                    format!(
                        "⚠️ MicroClaw was restarted and background task \"{name}\" was interrupted; it could not be resumed ({reason}). {}",
                        note.trim()
                    )
                }
            }
        };
        let bot_username = state
            .config
            .bot_username_for_channel(&item.run.caller_channel);
        if let Err(e) = crate::engine::internal::channels::channel::deliver_and_store_bot_message(
            state.channel_registry.as_ref(),
            db.clone(),
            &bot_username,
            chat_id,
            &notice,
        )
        .await
        {
            tracing::warn!("Startup recovery: could not tell chat {chat_id} about a run: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let ok = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "git {args:?}");
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        repo: PathBuf,
        config: Config,
        db: Arc<Database>,
    }

    fn fixture(test_command: Option<&str>) -> (Fixture, ResolvedSubagentAcpTargetConfig) {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]);
        std::fs::write(repo.join("src/a.txt"), "a\n").unwrap();
        std::fs::write(repo.join("src/b.txt"), "b\n").unwrap();
        git(&repo, &["add", "-A"]);
        git(&repo, &["commit", "-q", "-m", "init"]);
        let data = dir.path().join("data");
        let mut config = Config::test_defaults();
        config.data_dir = data.to_string_lossy().to_string();
        let target_cfg = crate::engine::config::SubagentAcpTargetConfig {
            enabled: true,
            command: "agent".into(),
            repo: Some(repo.to_string_lossy().to_string()),
            test_command: test_command.map(str::to_string),
            ..Default::default()
        };
        config.subagents.acp.default_target.enabled = true;
        config
            .subagents
            .acp
            .targets
            .insert("coder".into(), target_cfg);
        let target = config.subagents.acp.resolve_target(Some("coder")).unwrap();
        let db = Arc::new(Database::new(data.to_str().unwrap()).unwrap());
        (
            Fixture {
                _dir: dir,
                repo,
                config,
                db,
            },
            target,
        )
    }

    async fn start(
        fx: &Fixture,
        target: &ResolvedSubagentAcpTargetConfig,
        run_id: &str,
        files: &[&str],
    ) -> Result<PreparedWorkspace, String> {
        prepare(
            &fx.config,
            fx.db.clone(),
            target,
            WorkspaceRequest {
                run_id: run_id.into(),
                chat_id: 1,
                files: files.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
        )
        .await
    }

    #[tokio::test]
    async fn two_writers_need_scopes_that_do_not_overlap() {
        let (fx, target) = fixture(None);
        let one = start(&fx, &target, "subrun-aaaa1111", &["src/a.txt"])
            .await
            .unwrap();
        let clash = start(&fx, &target, "subrun-bbbb2222", &["src"])
            .await
            .unwrap_err();
        assert!(clash.contains("already writing"), "{clash}");
        let unscoped = start(&fx, &target, "subrun-cccc3333", &[])
            .await
            .unwrap_err();
        assert!(unscoped.contains("already writing"), "{unscoped}");
        let two = start(&fx, &target, "subrun-dddd4444", &["src/b.txt"])
            .await
            .unwrap();
        assert_ne!(one.owned.unwrap().worktree, two.owned.unwrap().worktree);
    }

    #[tokio::test]
    async fn a_finished_run_reports_its_branch_and_out_of_scope_files() {
        let (fx, target) = fixture(None);
        let run = start(&fx, &target, "subrun-aaaa1111", &["src/a.txt"])
            .await
            .unwrap();
        let wt = run.owned.clone().unwrap().worktree;
        std::fs::write(wt.join("src/a.txt"), "changed\n").unwrap();
        std::fs::write(wt.join("src/b.txt"), "also changed\n").unwrap();
        let note = conclude(fx.db.clone(), &run, "edit a").await;
        assert!(note.contains("2 files"), "{note}");
        assert!(
            note.contains("OUTSIDE THE DECLARED SCOPE: src/b.txt"),
            "{note}"
        );
        let rec = fx
            .db
            .get_agent_workspace("subrun-aaaa1111")
            .unwrap()
            .unwrap();
        assert_eq!(rec.state, "finished");
        // Out of scope: the merge leaves it out unless forced.
        let report = merge_runs(&fx.config, fx.db.clone(), 1, &[], false)
            .await
            .unwrap();
        assert!(!report.items[0].merged);
        assert!(report.items[0].outcome.starts_with("skipped"));
        let report = merge_runs(&fx.config, fx.db.clone(), 1, &[], true)
            .await
            .unwrap();
        assert!(report.items[0].merged);
        assert_eq!(
            std::fs::read_to_string(fx.repo.join("src/b.txt")).unwrap(),
            "also changed\n"
        );
    }

    #[tokio::test]
    async fn a_run_without_changes_leaves_no_branch() {
        let (fx, target) = fixture(None);
        let run = start(&fx, &target, "subrun-aaaa1111", &[]).await.unwrap();
        let owned = run.owned.clone().unwrap();
        let note = conclude(fx.db.clone(), &run, "nothing").await;
        assert!(note.contains("changed no files"));
        assert!(!owned.worktree.exists());
        let rec = fx
            .db
            .get_agent_workspace("subrun-aaaa1111")
            .unwrap()
            .unwrap();
        assert_eq!(rec.state, "empty");
    }

    #[tokio::test]
    async fn three_branches_merge_in_order_and_failing_tests_take_one_back_out() {
        // The tests fail as soon as b.txt says "broken".
        let (fx, target) = fixture(Some("! grep -q broken src/b.txt"));
        let mut runs = Vec::new();
        for (id, file, text) in [
            ("subrun-aaaa1111", "src/a.txt", "from one\n"),
            ("subrun-bbbb2222", "src/b.txt", "broken\n"),
            ("subrun-cccc3333", "src/c.txt", "from three\n"),
        ] {
            let run = start(&fx, &target, id, &[file]).await.unwrap();
            std::fs::write(run.owned.clone().unwrap().worktree.join(file), text).unwrap();
            runs.push(run);
        }
        for run in &runs {
            conclude(fx.db.clone(), run, "work").await;
        }
        let report = merge_runs(&fx.config, fx.db.clone(), 1, &[], false)
            .await
            .unwrap();
        let merged: Vec<bool> = report.items.iter().map(|i| i.merged).collect();
        assert_eq!(merged, vec![true, false, true]);
        assert!(report.items[1].outcome.contains("tests failed"));
        assert!(matches!(
            report.landing,
            Some(Landing::FastForwarded { .. })
        ));
        assert_eq!(
            std::fs::read_to_string(fx.repo.join("src/a.txt")).unwrap(),
            "from one\n"
        );
        assert_eq!(
            std::fs::read_to_string(fx.repo.join("src/b.txt")).unwrap(),
            "b\n"
        );
        assert_eq!(
            std::fs::read_to_string(fx.repo.join("src/c.txt")).unwrap(),
            "from three\n"
        );
        // The failed branch is still there to fix or discard.
        let failed = fx
            .db
            .get_agent_workspace("subrun-bbbb2222")
            .unwrap()
            .unwrap();
        assert_eq!(failed.state, "finished");
        assert!(Path::new(&failed.worktree).exists());
        let text = merge_report_text(&report, false);
        assert!(text.contains("Fast-forwarded main"), "{text}");
    }

    #[tokio::test]
    async fn a_review_run_borrows_the_finished_worktree_read_only() {
        let (fx, target) = fixture(None);
        let run = start(&fx, &target, "subrun-aaaa1111", &[]).await.unwrap();
        let wt = run.owned.clone().unwrap().worktree;
        // Not while the writer is still going.
        fx.db
            .create_subagent_run(
                crate::engine::internal::storage::db::CreateSubagentRunParams {
                    run_id: "subrun-aaaa1111",
                    parent_run_id: None,
                    depth: 1,
                    token_budget: 0,
                    chat_id: 1,
                    caller_channel: "web",
                    task: "t",
                    context: "",
                    provider: "acp:coder",
                    model: "m",
                    label: Some("writer"),
                },
            )
            .unwrap();
        let review = |id: &'static str| WorkspaceRequest {
            run_id: id.into(),
            chat_id: 1,
            review_of: Some("writer".into()),
            ..Default::default()
        };
        let early = prepare(
            &fx.config,
            fx.db.clone(),
            &target,
            review("subrun-rrrr0000"),
        )
        .await
        .unwrap_err();
        assert!(early.contains("still writing"), "{early}");
        std::fs::write(wt.join("src/a.txt"), "changed\n").unwrap();
        conclude(fx.db.clone(), &run, "edit").await;
        let reviewer = prepare(
            &fx.config,
            fx.db.clone(),
            &target,
            review("subrun-rrrr1111"),
        )
        .await
        .unwrap();
        assert!(reviewer.options.read_only);
        assert_eq!(reviewer.options.working_dir.as_deref(), Some(wt.as_path()));
        assert!(prompt_note(&reviewer).contains("read-only"));
        assert_eq!(conclude(fx.db.clone(), &reviewer, "review").await, "");
    }
}
