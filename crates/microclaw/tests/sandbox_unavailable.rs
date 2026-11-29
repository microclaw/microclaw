//! A requested shell sandbox that the machine cannot provide is an error, never a silent
//! downgrade. This file is its own test binary because the sandbox probe runs once per
//! process: `MICROCLAW_LOCAL_SANDBOX=none` makes the probe report that there is none.

mod common;

use common::builder;
use microclaw::testing::ScriptedModel;
use microclaw::{available_sandbox, Error, ErrorKind, SandboxBackend, ShellSandbox};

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
