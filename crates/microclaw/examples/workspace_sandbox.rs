//! Point the agent at a project directory and confine its shell commands with the operating
//! system's sandbox.
//! Run: ANTHROPIC_API_KEY=… cargo run -p microclaw --example workspace_sandbox -- /path/to/project

use microclaw::{
    available_sandbox, ApprovalMode, Error, MicroClaw, SandboxBackend, ShellSandbox, ToolPolicy,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let project = std::env::args().nth(1).unwrap_or_else(|| ".".into());
    println!("OS sandbox on this machine: {}", available_sandbox());

    let built = MicroClaw::builder()
        .provider("anthropic")
        .model("claude-sonnet-4-5")
        .api_key(std::env::var("ANTHROPIC_API_KEY")?)
        .temporary_storage()
        // Work directly in the project, with checkpoints and coding-sized context settings.
        .workspace(&project)
        // Commands may write the project and temp directories only, without network.
        .shell_sandbox(ShellSandbox::workspace_write().network(false))
        // Inside the sandbox, let commands run without asking.
        .approvals(ApprovalMode::Never)
        .build()
        .await;
    let microclaw = match built {
        Ok(microclaw) => microclaw,
        // Never a silent downgrade: decide here whether to go on unconfined.
        Err(Error::SandboxUnavailable { reason, .. }) => {
            eprintln!("refusing to run unconfined: {reason}");
            return Ok(());
        }
        Err(other) => return Err(other.into()),
    };
    assert_ne!(microclaw.sandbox_backend()?, SandboxBackend::None);
    println!("shell commands run under {}", microclaw.sandbox_backend()?);

    let agent = microclaw
        .agent("maintainer")
        .tool_policy(ToolPolicy::WorkspaceWrite)
        .build()?;
    let result = agent
        .run("Run the test suite and summarize any failures.")
        .result()
        .await?;
    println!("{}", result.final_text);
    microclaw.shutdown().await;
    Ok(())
}
