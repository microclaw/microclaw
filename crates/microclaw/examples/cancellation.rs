//! Stop a run from another task (a Stop button, Ctrl-C, a deadline) and tell a cancelled
//! run from a finished one.
//! Run: ANTHROPIC_API_KEY=… cargo run -p microclaw --example cancellation

use std::time::Duration;

use microclaw::{MicroClaw, RunStatus, RuntimeEvent};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let microclaw = MicroClaw::builder()
        .provider("anthropic")
        .model("claude-sonnet-4-5")
        .api_key(std::env::var("ANTHROPIC_API_KEY")?)
        .temporary_storage()
        .run_timeout(Duration::from_secs(300)) // a hard limit for every run
        .build()
        .await?;
    let agent = microclaw.agent("writer").build()?;

    let mut run = agent.run("Write a 2,000 word essay about tide pools.");
    // The controller is cloneable and independent of the event stream.
    let controller = run.controller();
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
        // `cancel_confirmed` returns once the engine accepted the request; it fails with
        // `Unavailable` when the run had already finished.
        if let Err(error) = controller.cancel_confirmed().await {
            eprintln!("nothing to cancel: {error}");
        }
    });

    while let Some(envelope) = run.next_event().await {
        if let RuntimeEvent::TextDelta { delta } = envelope.event {
            print!("{delta}");
        }
    }
    let result = run.result().await?;
    match result.status {
        RunStatus::Cancelled => println!("\n[stopped by the user]"),
        RunStatus::TimedOut => println!("\n[stopped at the time limit]"),
        RunStatus::Completed => println!("\n[finished]"),
        other => println!("\n[{other:?}: {:?}]", result.error),
    }
    // The session is intact: the next run in it continues the conversation.
    microclaw.shutdown().await;
    Ok(())
}
