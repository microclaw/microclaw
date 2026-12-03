//! External-agent runs end to end against a scripted ACP agent
//! (`tests/support/fake_acp_agent.py`). Skipped where `python3` is missing.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use serde_json::json;

use crate::engine::acp_subagent::{run_acp_subagent_task, AcpSubagentTaskParams};
use crate::engine::agent_workspace::{steer, AcpRunOptions};
use crate::engine::config::{Config, SubagentAcpTargetConfig};
use crate::engine::internal::channels::channel_adapter::ChannelRegistry;
use crate::engine::internal::storage::db::Database;
use crate::engine::tools::subagents::SessionsSpawnTool;
use crate::engine::tools::{Tool, ToolAuthContext};

fn python() -> Option<&'static str> {
    ["python3", "python"].into_iter().find(|bin| {
        std::process::Command::new(bin)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

struct Fixture {
    dir: tempfile::TempDir,
    config: Config,
    db: Arc<Database>,
    repo: PathBuf,
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A config with one ACP target `coder` that runs the scripted agent.
fn fixture(edit: impl FnOnce(&mut SubagentAcpTargetConfig, &Path)) -> Option<Fixture> {
    let python = python()?;
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    std::fs::write(repo.join("src/a.txt"), "a\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    let data = dir.path().join("data");
    let mut config = Config::test_defaults();
    config.data_dir = data.to_string_lossy().to_string();
    config.working_dir = dir.path().join("work").to_string_lossy().to_string();
    config.subagents.stall_timeout_secs = 0;
    config.subagents.report_to_parent = false;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/fake_acp_agent.py");
    let mut target = SubagentAcpTargetConfig {
        enabled: true,
        command: python.to_string(),
        args: vec![script.to_string_lossy().to_string()],
        auto_approve: true,
        ..Default::default()
    };
    target.env.insert(
        "FAKE_ACP_LOG".into(),
        dir.path().join("agent.log").to_string_lossy().to_string(),
    );
    edit(&mut target, &repo);
    config.subagents.acp.default_target.enabled = true;
    config.subagents.acp.targets.insert("coder".into(), target);
    let db = Arc::new(Database::new(data.to_str().unwrap()).unwrap());
    Some(Fixture {
        dir,
        config,
        db,
        repo,
    })
}

fn auth() -> ToolAuthContext {
    ToolAuthContext {
        caller_channel: "web".into(),
        caller_chat_id: 1,
        principal: "test".into(),
        control_chat_ids: vec![],
        env_files: vec![],
        sender_id: None,
        restricted: false,
    }
}

/// Run the agent directly (no spawn tool) in `dir`.
async fn run_direct(
    fx: &Fixture,
    run_id: &str,
    task: &str,
    options: AcpRunOptions,
) -> Result<(String, String, i64, i64), String> {
    let target = fx
        .config
        .subagents
        .acp
        .resolve_target(Some("coder"))
        .unwrap();
    run_acp_subagent_task(AcpSubagentTaskParams {
        config: fx.config.clone(),
        db: fx.db.clone(),
        auth_context: auth(),
        run_id: run_id.to_string(),
        task: task.to_string(),
        context: String::new(),
        local_cancel: Arc::new(AtomicBool::new(false)),
        target,
        progress: crate::engine::alerts::ProgressStamp::new(),
        options,
    })
    .await
}

fn in_dir(fx: &Fixture, name: &str) -> AcpRunOptions {
    let dir = fx.dir.path().join(name);
    std::fs::create_dir_all(&dir).unwrap();
    AcpRunOptions {
        working_dir: Some(dir),
        ..Default::default()
    }
}

#[tokio::test]
async fn the_agent_is_put_in_the_configured_permission_mode() {
    let Some(fx) = fixture(|t, _| t.permission_mode = Some("default".into())) else {
        return;
    };
    let options = in_dir(&fx, "w1");
    let dir = options.working_dir.clone().unwrap();
    let (text, _, input, output) = run_direct(&fx, "run-mode", "WRITE out.txt hello", options)
        .await
        .unwrap();
    // The agent started in `auto`; we set `default`, so it asked before
    // writing, and the target's auto_approve said yes.
    assert!(text.contains("mode=default"), "{text}");
    assert!(
        text.contains("permission requested: Write out.txt"),
        "{text}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("out.txt")).unwrap(),
        "hello\n"
    );
    assert_eq!((input, output), (1000, 500));
}

#[tokio::test]
async fn without_a_configured_mode_the_agent_keeps_its_own() {
    let Some(fx) = fixture(|_, _| {}) else {
        return;
    };
    let (text, ..) = run_direct(&fx, "run-auto", "WRITE out.txt hello", in_dir(&fx, "w2"))
        .await
        .unwrap();
    assert!(text.contains("mode=auto"), "{text}");
    assert!(!text.contains("permission requested"), "{text}");
}

#[tokio::test]
async fn a_mode_the_agent_does_not_offer_stops_the_run_before_it_starts() {
    let Some(fx) = fixture(|t, _| t.permission_mode = Some("manual".into())) else {
        return;
    };
    let err = run_direct(&fx, "run-bad", "WRITE out.txt hello", in_dir(&fx, "w3"))
        .await
        .unwrap_err();
    assert!(
        err.contains("does not offer permission mode 'manual'"),
        "{err}"
    );
    assert!(err.contains("default, auto, plan"), "{err}");
    assert!(!fx.dir.path().join("w3/out.txt").exists());
}

#[tokio::test]
async fn a_read_only_run_cannot_write() {
    let Some(fx) = fixture(|t, _| {
        t.permission_mode = Some("auto".into());
        t.read_only_mode = Some("default".into());
    }) else {
        return;
    };
    let mut options = in_dir(&fx, "w4");
    options.read_only = true;
    let dir = options.working_dir.clone().unwrap();
    let (text, ..) = run_direct(&fx, "run-ro", "WRITE out.txt hello\nSAY looked", options)
        .await
        .unwrap();
    assert!(text.contains("mode=default"), "{text}");
    assert!(text.contains("refused out.txt"), "{text}");
    assert!(!dir.join("out.txt").exists());

    // Without a mode in which the agent asks, a read-only run is refused.
    let Some(fx) = fixture(|_, _| {}) else {
        return;
    };
    let mut options = in_dir(&fx, "w5");
    options.read_only = true;
    let err = run_direct(&fx, "run-ro2", "SAY hi", options)
        .await
        .unwrap_err();
    assert!(err.contains("read_only_mode"), "{err}");
}

#[tokio::test]
async fn a_running_agent_can_be_steered() {
    let Some(fx) = fixture(|_, _| {}) else {
        return;
    };
    let options = in_dir(&fx, "w6");
    let dir = options.working_dir.clone().unwrap();
    let steerer = tokio::spawn(async {
        // Wait until the run listens, then redirect it.
        for _ in 0..200 {
            if steer("run-steer", "WRITE steered.txt changed course") {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    });
    let started = std::time::Instant::now();
    let (text, ..) = run_direct(&fx, "run-steer", "SLEEP 60", options)
        .await
        .unwrap();
    assert!(
        steerer.await.unwrap(),
        "the run never listened for steering"
    );
    assert!(
        started.elapsed().as_secs() < 30,
        "the sleep was not interrupted"
    );
    assert!(text.contains("wrote steered.txt"), "{text}");
    assert_eq!(
        std::fs::read_to_string(dir.join("steered.txt")).unwrap(),
        "changed course\n"
    );
    // The inbox is gone when the run ends.
    assert!(!steer("run-steer", "too late"));
}

#[tokio::test]
async fn a_saved_session_is_resumed_instead_of_starting_over() {
    let Some(fx) = fixture(|t, _| t.permission_mode = Some("default".into())) else {
        return;
    };
    let mut options = in_dir(&fx, "w7");
    options.resume_session = Some("fake-session-1".into());
    let (text, ..) = run_direct(&fx, "run-resume", "SAY carrying on", options)
        .await
        .unwrap();
    assert!(text.contains("resumed=true"), "{text}");
    assert!(text.contains("mode=default"), "{text}");
    let log = std::fs::read_to_string(fx.dir.path().join("agent.log")).unwrap();
    assert!(log.contains("session/resume"), "{log}");
    assert!(!log.contains("session/new"), "{log}");
    assert!(log.contains("restarted while you were working"), "{log}");
}

async fn spawn(fx: &Fixture, input: serde_json::Value) -> Result<serde_json::Value, String> {
    let tool = SessionsSpawnTool::new(&fx.config, fx.db.clone(), Arc::new(ChannelRegistry::new()));
    let mut input = input;
    input["runtime"] = json!("acp");
    input["runtime_target"] = json!("coder");
    input["__microclaw_auth"] = json!({"caller_channel": "web", "caller_chat_id": 1});
    let result = tool.execute(input).await;
    if result.is_error {
        Err(result.content)
    } else {
        Ok(serde_json::from_str(&result.content).unwrap())
    }
}

async fn finished(
    fx: &Fixture,
    run_id: &str,
) -> crate::engine::internal::storage::db::SubagentRunRecord {
    for _ in 0..600 {
        let run = fx.db.get_subagent_run(run_id, 1).unwrap().unwrap();
        if !matches!(run.status.as_str(), "accepted" | "queued" | "running") {
            return run;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("run {run_id} did not finish");
}

#[tokio::test]
async fn two_spawned_writers_work_on_their_own_branches_and_merge_in_order() {
    let Some(fx) = fixture(|t, repo| {
        t.permission_mode = Some("default".into());
        t.repo = Some(repo.to_string_lossy().to_string());
        t.test_command = Some("test -f src/one.txt".into());
    }) else {
        return;
    };
    let one = spawn(
        &fx,
        json!({"task": "WRITE src/one.txt first", "label": "one", "files": ["src/one.txt"]}),
    )
    .await
    .unwrap();
    assert!(one["workspace"]["branch"]
        .as_str()
        .unwrap()
        .starts_with("microclaw/"));
    // Same scope while the first is going: refused (if it is still going).
    let two = spawn(
        &fx,
        json!({"task": "WRITE src/two.txt second\nWRITE README.md stray", "label": "two", "files": ["src/two.txt"]}),
    )
    .await
    .unwrap();
    let one_run = finished(&fx, one["run_id"].as_str().unwrap()).await;
    let two_run = finished(&fx, two["run_id"].as_str().unwrap()).await;
    assert_eq!(one_run.status, "completed", "{:?}", one_run.error_text);
    assert_eq!(one_run.total_tokens, 1500);
    let one_text = one_run.result_text.unwrap();
    assert!(
        one_text.contains("[workspace] Branch microclaw/"),
        "{one_text}"
    );
    assert!(one_text.contains("1 file, +1 -0"), "{one_text}");
    let two_text = two_run.result_text.unwrap();
    assert!(
        two_text.contains("OUTSIDE THE DECLARED SCOPE: README.md"),
        "{two_text}"
    );
    // Nothing reached the repository's checkout yet.
    assert!(!fx.repo.join("src/one.txt").exists());

    let overview = crate::engine::agent_runs::overview(fx.db.clone(), 1, false).await;
    assert!(
        overview.contains("Branches waiting to be merged"),
        "{overview}"
    );
    assert!(overview.contains("one [coder]"), "{overview}");
    assert!(overview.contains("out of scope"), "{overview}");

    // The out-of-scope branch is skipped; forced, both merge in order and
    // the tests pass after each.
    let report = crate::engine::agent_runs::merge_runs(&fx.config, fx.db.clone(), 1, &[], false)
        .await
        .unwrap();
    assert_eq!(
        report.items.iter().map(|i| i.merged).collect::<Vec<_>>(),
        vec![true, false]
    );
    assert!(fx.repo.join("src/one.txt").exists());
    let report = crate::engine::agent_runs::merge_runs(
        &fx.config,
        fx.db.clone(),
        1,
        &["two".to_string()],
        true,
    )
    .await
    .unwrap();
    assert!(report.items[0].merged, "{:?}", report.items);
    assert!(fx.repo.join("src/two.txt").exists());
    assert_eq!(git(&fx.repo, &["status", "--porcelain"]), "");
    assert_eq!(git(&fx.repo, &["branch", "--list", "microclaw/*"]), "");
}

#[tokio::test]
async fn a_review_run_reads_a_finished_branch_and_cannot_change_it() {
    let Some(fx) = fixture(|t, repo| {
        t.permission_mode = Some("default".into());
        t.repo = Some(repo.to_string_lossy().to_string());
    }) else {
        return;
    };
    let writer = spawn(
        &fx,
        json!({"task": "WRITE src/new.txt work", "label": "writer"}),
    )
    .await
    .unwrap();
    finished(&fx, writer["run_id"].as_str().unwrap()).await;
    let review = spawn(
        &fx,
        json!({"task": "WRITE src/new.txt vandalism\nSAY looks fine", "label": "review", "review_of": "writer"}),
    )
    .await
    .unwrap();
    let run = finished(&fx, review["run_id"].as_str().unwrap()).await;
    assert_eq!(run.status, "completed", "{:?}", run.error_text);
    let text = run.result_text.unwrap();
    assert!(text.contains("refused src/new.txt"), "{text}");
    let branch = writer["workspace"]["branch"].as_str().unwrap();
    assert_eq!(
        git(&fx.repo, &["show", &format!("{branch}:src/new.txt")]),
        "work"
    );
}

#[tokio::test]
async fn an_interrupted_run_is_found_after_a_restart_and_resumed_in_its_worktree() {
    let Some(fx) = fixture(|t, repo| {
        t.permission_mode = Some("default".into());
        t.repo = Some(repo.to_string_lossy().to_string());
    }) else {
        return;
    };
    // A run that was going when the process died: its run row was retired
    // as interrupted at boot, its workspace is still `active`.
    let started = spawn(&fx, json!({"task": "SLEEP 600", "label": "long job"}))
        .await
        .unwrap();
    let run_id = started["run_id"].as_str().unwrap().to_string();
    for _ in 0..200 {
        let saved = fx.db.get_agent_workspace(&run_id).unwrap().unwrap();
        if saved.session_id.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let before = fx.db.get_agent_workspace(&run_id).unwrap().unwrap();
    assert_eq!(before.session_id.as_deref(), Some("fake-session-1"));
    // Simulate the crash: the row is retired without the run's own cleanup.
    {
        let conn = fx.db.lock_conn();
        conn.execute(
            "UPDATE subagent_runs SET status='interrupted', finished_at=created_at WHERE run_id=?1",
            rusqlite::params![run_id],
        )
        .unwrap();
    }
    let found = crate::engine::agent_runs::interrupted_runs(fx.db.clone()).await;
    assert_eq!(found.len(), 1);
    assert!(found[0].resumable);

    // What boot recovery sends: the same task with the resume key.
    let mut input = json!({"task": "WRITE src/done.txt finished", "label": "long job"});
    input[crate::engine::tools::subagents::RESUME_OF_KEY] = json!(run_id);
    let resumed = spawn(&fx, input).await.unwrap();
    let new_id = resumed["run_id"].as_str().unwrap();
    assert_eq!(
        resumed["workspace"]["branch"].as_str(),
        Some(before.branch.as_str())
    );
    let run = finished(&fx, new_id).await;
    assert_eq!(run.status, "completed", "{:?}", run.error_text);
    let text = run.result_text.unwrap();
    assert!(text.contains("resumed=true"), "{text}");
    assert_eq!(
        git(
            &fx.repo,
            &["show", &format!("{}:src/done.txt", before.branch)]
        ),
        "finished"
    );
    assert_eq!(
        fx.db.get_agent_workspace(&run_id).unwrap().unwrap().state,
        "resumed"
    );
    // Stop the first (still sleeping) agent process of this test.
    let _ =
        crate::engine::tools::subagents::request_subagent_cancel(&fx.config, &fx.db, 1, &run_id);
}
