//! Working directory, shell sandbox, checkpoints, background commands and plugin sources
//! through the public API.

mod common;

use std::path::Path;
use std::time::Duration;

use common::{builder, drain};
use microclaw::testing::ScriptedModel;
use microclaw::{
    available_sandbox, ApprovalMode, ErrorKind, PluginSources, RunStatus, RuntimeEvent,
    SandboxBackend, ShellSandbox, WorkingDirLayout,
};
use serde_json::json;

fn bash_outputs(events: &[RuntimeEvent]) -> Vec<(bool, String)> {
    events
        .iter()
        .filter_map(|event| match event {
            RuntimeEvent::ToolResult {
                name,
                is_error,
                preview,
                ..
            } if name == "bash" => Some((*is_error, preview.clone())),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sandboxed_workspace_confines_shell_writes() {
    let workspace = tempfile::tempdir().unwrap();
    // A directory that is neither the workspace nor the system temp directory.
    let outside = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let outside_file = outside.path().join("escaped.txt");
    let model = ScriptedModel::new()
        .tool_call(
            "bash",
            json!({"command": "echo inside > inside.txt && cat inside.txt"}),
        )
        .tool_call(
            "bash",
            json!({"command": format!("echo escaped > '{}'", outside_file.display())}),
        )
        .reply("done");
    let configured = builder(&model)
        .workspace(workspace.path())
        .approvals(ApprovalMode::Never)
        .shell_sandbox(ShellSandbox::workspace_write());

    if available_sandbox() == SandboxBackend::None {
        // No OS sandbox here (for example Windows): asking for one is an error, not a
        // silent downgrade.
        let error = configured.build().await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::SandboxUnavailable);
        return;
    }

    let microclaw = configured.build().await.unwrap();
    let backend = microclaw.sandbox_backend().unwrap();
    assert_eq!(backend, available_sandbox());
    assert!(backend.is_sandboxed());
    assert!(["seatbelt", "bubblewrap", "landlock"].contains(&backend.name()));

    let (events, result) = drain(microclaw.agent("coder").build().unwrap().run("write")).await;
    assert_eq!(result.status, RunStatus::Completed);
    let outputs = bash_outputs(&events);
    assert_eq!(outputs.len(), 2, "{outputs:?}");
    assert!(
        !outputs[0].0,
        "writing inside the workspace works: {outputs:?}"
    );
    assert!(outputs[0].1.contains("inside"));
    assert_eq!(
        std::fs::read_to_string(workspace.path().join("inside.txt"))
            .unwrap()
            .trim(),
        "inside"
    );
    assert!(outputs[1].0, "writing outside is refused: {outputs:?}");
    assert!(!outside_file.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_sandbox_request_commands_run_on_the_host() {
    let model = ScriptedModel::new();
    let off = builder(&model)
        .shell_sandbox(ShellSandbox::off())
        .build()
        .await
        .unwrap();
    assert_eq!(off.sandbox_backend().unwrap(), SandboxBackend::None);
    let default = builder(&model).build().await.unwrap();
    assert_eq!(default.sandbox_backend().unwrap(), SandboxBackend::None);
    assert!(!default.sandbox_backend().unwrap().is_sandboxed());
}

fn write_file_call(path: &str, content: &str) -> (String, serde_json::Value) {
    (
        "write_file".to_string(),
        json!({"path": path, "content": content}),
    )
}

fn git_available() -> bool {
    std::process::Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

#[tokio::test(flavor = "multi_thread")]
async fn checkpoints_restore_the_workspace() {
    if !git_available() {
        eprintln!("skipping: git is not installed");
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let file = workspace.path().join("notes.txt");
    std::fs::write(&file, "original\n").unwrap();
    let (name, args) = write_file_call("notes.txt", "changed by the agent\n");
    let model = ScriptedModel::new().tool_call(name, args).reply("edited");
    let microclaw = builder(&model)
        .workspace(workspace.path())
        .approvals(ApprovalMode::Never)
        .build()
        .await
        .unwrap();
    let agent = microclaw.agent("coder").build().unwrap();

    // Session "cp" exists once it ran; take a checkpoint of the untouched workspace.
    drain(agent.run_in_session("cp", "hello")).await;
    let model = model
        .tool_call(
            "write_file",
            json!({"path": "notes.txt", "content": "second edit\n"}),
        )
        .reply("edited again");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "changed by the agent\n"
    );
    let before_second = microclaw
        .checkpoint("cp", "before second edit")
        .await
        .unwrap()
        .expect("checkpoints are on in a workspace");
    assert_eq!(before_second.label, "before second edit");
    assert!(!before_second.commit.is_empty());

    drain(agent.run_in_session("cp", "edit again")).await;
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "second edit\n");
    let listed = microclaw.checkpoints("cp", 10).await.unwrap();
    assert!(listed.iter().any(|c| c.commit == before_second.commit));

    // Restoring returns a checkpoint of the state it replaced, so it can be undone.
    let undo = microclaw
        .restore_checkpoint("cp", &before_second.commit)
        .await
        .unwrap()
        .expect("the replaced state is checkpointed");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "changed by the agent\n"
    );
    microclaw
        .restore_checkpoint("cp", &undo.commit)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "second edit\n");
    drop(model);
}

#[tokio::test(flavor = "multi_thread")]
async fn working_directory_settings_are_individually_settable() {
    let dir = tempfile::tempdir().unwrap();
    let (name, args) = write_file_call("out.txt", "direct");
    let model = ScriptedModel::new().tool_call(name, args).reply("ok");
    // Only two of the `workspace` settings: the directory and the layout.
    let microclaw = builder(&model)
        .working_dir(dir.path())
        .working_dir_layout(WorkingDirLayout::Direct)
        .approvals(ApprovalMode::Never)
        .build()
        .await
        .unwrap();
    drain(
        microclaw
            .agent("a")
            .build()
            .unwrap()
            .run_in_session("w", "write"),
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(dir.path().join("out.txt")).unwrap(),
        "direct"
    );
    // Checkpoints were not switched on, and `explore` is not offered.
    let off = microclaw.checkpoint("w", "x").await.unwrap_err();
    assert_eq!(off.kind(), ErrorKind::InvalidRequest, "{off}");
    assert!(!model.requests()[0].offers_tool("explore"));

    // The default layout gives each session its own sub-directory.
    let dir = tempfile::tempdir().unwrap();
    let (name, args) = write_file_call("out.txt", "per session");
    let model = ScriptedModel::new().tool_call(name, args).reply("ok");
    let microclaw = builder(&model)
        .working_dir(dir.path())
        .approvals(ApprovalMode::Never)
        .build()
        .await
        .unwrap();
    drain(
        microclaw
            .agent("a")
            .build()
            .unwrap()
            .run_in_session("w", "write"),
    )
    .await;
    assert!(!dir.path().join("out.txt").exists());
    assert!(find_file(&dir.path().join("chat"), "out.txt"));

    // The preset switches the coding tools on.
    let dir = tempfile::tempdir().unwrap();
    let model = ScriptedModel::new().reply("ok");
    let microclaw = builder(&model).workspace(dir.path()).build().await.unwrap();
    drain(microclaw.agent("a").build().unwrap().run("hi")).await;
    assert!(model.requests()[0].offers_tool("explore"));
}

fn find_file(dir: &Path, name: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            find_file(&path, name)
        } else {
            path.file_name().is_some_and(|file| file == name)
        }
    })
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn background_jobs_can_be_listed_read_and_stopped() {
    let workspace = tempfile::tempdir().unwrap();
    let model = ScriptedModel::new()
        .tool_call(
            "bash",
            json!({"command": "echo started; sleep 60", "run_in_background": true}),
        )
        .reply("server is running in the background");
    let microclaw = builder(&model)
        .workspace(workspace.path())
        .approvals(ApprovalMode::Never)
        .build()
        .await
        .unwrap();
    assert!(microclaw.background_jobs("never-ran").unwrap().is_empty());

    let (_, result) = drain(
        microclaw
            .agent("coder")
            .build()
            .unwrap()
            .run_in_session("bg", "start the server"),
    )
    .await;
    assert_eq!(result.status, RunStatus::Completed);

    let jobs = microclaw.background_jobs("bg").unwrap();
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert!(jobs[0].command.contains("sleep 60"));
    assert_eq!(jobs[0].exit_code, None);

    let mut output = String::new();
    for _ in 0..100 {
        output = microclaw
            .background_job_output("bg", &jobs[0].id, 4096)
            .unwrap();
        if output.contains("started") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(output.contains("started"), "{output}");

    microclaw
        .kill_background_job("bg", &jobs[0].id)
        .await
        .unwrap();
    let mut stopped = false;
    for _ in 0..100 {
        if microclaw.background_jobs("bg").unwrap()[0]
            .exit_code
            .is_some()
        {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(stopped, "the job has an exit code after it was killed");
    assert_eq!(
        microclaw
            .background_job_output("bg", "no-such-job", 10)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidRequest
    );
    // Nothing is running in the foreground between runs.
    assert!(microclaw
        .background_running_commands("bg")
        .unwrap()
        .is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn plugin_sources_add_skills() {
    let plugins = tempfile::tempdir().unwrap();
    let skill = plugins.path().join("skills").join("release-notes");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(
        skill.join("SKILL.md"),
        "---\nname: release-notes\ndescription: Write release notes from a changelog.\n---\nList user-visible changes first.\n",
    )
    .unwrap();
    let model = ScriptedModel::new().reply("notes written");
    let microclaw = builder(&model)
        .plugin_sources(
            PluginSources::new()
                .skills_dir(plugins.path().join("skills"))
                .agents_dir(plugins.path().join("agents"))
                .mcp_config(plugins.path().join("missing-mcp.json")),
        )
        .build()
        .await
        .unwrap();

    let catalog = microclaw.skills();
    let found = catalog
        .find("release-notes")
        .expect("the plugin skill is discovered");
    assert!(found.available && found.enabled);
    assert_eq!(found.description, "Write release notes from a changelog.");

    // An agent can select it, and its instructions reach the model.
    let agent = microclaw
        .agent("writer")
        .skill("release-notes")
        .build()
        .unwrap();
    drain(agent.run("write the notes")).await;
    assert!(model
        .last_request()
        .unwrap()
        .system
        .contains("List user-visible changes first."));

    // Skills can be switched off and on again at run time.
    let disabled = microclaw.set_skill_enabled("release-notes", false).unwrap();
    assert!(!disabled.find("release-notes").unwrap().available);
    let unavailable = microclaw.agent("writer").skill("release-notes").build();
    assert_eq!(unavailable.unwrap_err().kind(), ErrorKind::SkillUnavailable);
    let enabled = microclaw.set_skill_enabled("release-notes", true).unwrap();
    assert!(enabled.find("release-notes").unwrap().available);
}
