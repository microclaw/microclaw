//! A requested shell sandbox that the machine cannot provide is an error, never a silent
//! downgrade. This file is its own test binary because the sandbox probe runs once per
//! process: `MICROCLAW_LOCAL_SANDBOX=none` makes the probe report that there is none.

mod common;

use common::{builder, drain, tool_error_types};
use microclaw::testing::ScriptedModel;
use microclaw::{
    available_sandbox, ApprovalMode, Error, ErrorKind, MicroClaw, SandboxBackend, ShellSandbox,
};

#[tokio::test(flavor = "multi_thread")]
async fn build_fails_unless_the_host_allows_the_fallback() {
    std::env::set_var("MICROCLAW_LOCAL_SANDBOX", "none");
    assert_eq!(available_sandbox(), SandboxBackend::None);
    let model = ScriptedModel::new();
    let workspace = tempfile::tempdir().unwrap();

    let refused = builder(&model)
        .workspace(workspace.path())
        .shell_sandbox(ShellSandbox::workspace_write().network(true))
        .build()
        .await;
    let error = refused.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::SandboxUnavailable);
    assert!(matches!(&error, Error::SandboxUnavailable { reason, .. } if !reason.is_empty()));
    assert!(
        error.to_string().contains("allow_unsandboxed_fallback"),
        "{error}"
    );
    assert!(!error.is_retryable());

    // The explicit opt-in builds, and the runtime says that nothing confines commands.
    let unconfined = builder(&model)
        .workspace(workspace.path())
        .shell_sandbox(ShellSandbox::workspace_write())
        .allow_unsandboxed_fallback(true)
        .build()
        .await
        .unwrap();
    assert_eq!(unconfined.sandbox_backend().unwrap(), SandboxBackend::None);

    // Turning the sandbox off never fails.
    let off = builder(&model)
        .shell_sandbox(ShellSandbox::off())
        .build()
        .await
        .unwrap();
    assert_eq!(off.sandbox_backend().unwrap(), SandboxBackend::None);
}

/// `sandbox.backend: mxc` in a configuration file, where MXC cannot run: commands are
/// refused, also with `require_runtime: false`, and the runtime does not claim a sandbox.
#[tokio::test(flavor = "multi_thread")]
async fn an_mxc_that_cannot_run_is_not_reported_as_a_sandbox() {
    std::env::remove_var("MXC_BIN_DIR");
    let directory = tempfile::tempdir().unwrap();
    let workspace = directory.path().join("workspace");
    let path = directory.path().join("agent.yaml");
    for mode in ["all", "auto"] {
        std::fs::write(
            &path,
            format!(
                "llm_provider: ollama\nmodel: from-file\napi_key: \"\"\nweb_enabled: false\n\
                 data_dir: '{}'\nsandbox:\n  mode: {mode}\n  backend: mxc\n  require_runtime: false\n",
                directory.path().join("data").display()
            ),
        )
        .unwrap();
        let model = ScriptedModel::new()
            .tool_call("bash", serde_json::json!({"command": "echo x > ran.txt"}))
            .reply("done");
        let microclaw = MicroClaw::builder_from_config_file(&path)
            .scripted_model(model.clone())
            .caller_channel(common::unique_channel())
            .workspace(&workspace)
            .approvals(ApprovalMode::Never)
            .build()
            .await
            .unwrap();
        let backend = microclaw.sandbox_backend().unwrap();
        assert_eq!(backend, SandboxBackend::None, "{mode}");
        assert!(!backend.is_sandboxed());

        let (events, _) = drain(microclaw.agent("a").build().unwrap().run("go")).await;
        assert_eq!(
            tool_error_types(&events, "bash"),
            [Some("spawn_error".to_string())],
            "{mode}"
        );
        assert!(!workspace.join("ran.txt").exists());
    }
}
