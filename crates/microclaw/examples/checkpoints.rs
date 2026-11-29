//! Snapshot a project before the agent changes it, and undo the changes afterwards.
//! Needs `git` on PATH. The snapshots live in a shadow repository under the data directory;
//! the project's own `.git` is not touched.
//! Run: ANTHROPIC_API_KEY=… cargo run -p microclaw --example checkpoints -- /path/to/project

use microclaw::{ApprovalMode, MicroClaw, RuntimeEvent, ToolPolicy};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let project = std::env::args().nth(1).unwrap_or_else(|| ".".into());
    let microclaw = MicroClaw::builder()
        .provider("anthropic")
        .model("claude-sonnet-4-5")
        .api_key(std::env::var("ANTHROPIC_API_KEY")?)
        .data_dir("./agent-data")
        .workspace(&project) // switches checkpoints on
        .approvals(ApprovalMode::Never)
        .build()
        .await?;
    let agent = microclaw
        .agent("refactorer")
        .tool_policy(ToolPolicy::WorkspaceWrite)
        .build()?;

    // A named checkpoint of the state before the agent starts.
    let before = microclaw.checkpoint("refactor", "before the agent").await?;

    let mut run = agent.run_in_session("refactor", "Add a CONTRIBUTING.md with three short rules.");
    while let Some(envelope) = run.next_event().await {
        match envelope.event {
            // The engine also checkpoints on its own at the start of a turn.
            RuntimeEvent::CheckpointCreated { commit, label } => {
                println!("checkpoint {commit} ({label})");
            }
            RuntimeEvent::FileDiff {
                path,
                added,
                removed,
                ..
            } => println!("changed {path} (+{added} -{removed})"),
            _ => {}
        }
    }
    println!("{}", run.result().await?.final_text);

    for checkpoint in microclaw.checkpoints("refactor", 10).await? {
        println!(
            "{} {} {}",
            checkpoint.commit, checkpoint.timestamp, checkpoint.label
        );
    }

    // Undo everything the agent did. The state being replaced is checkpointed too, so the
    // restore itself can be undone with the returned checkpoint.
    if let Some(before) = before {
        let redo = microclaw
            .restore_checkpoint("refactor", &before.commit)
            .await?;
        println!(
            "restored {}; redo with {:?}",
            before.commit,
            redo.map(|c| c.commit)
        );
    }
    microclaw.shutdown().await;
    Ok(())
}
