//! Drive a UI from the event stream of a run: print text as it arrives, show tool activity,
//! and take the terminal result at the end.
//! Run: ANTHROPIC_API_KEY=… cargo run -p microclaw --example streaming_events

use std::io::Write;

use microclaw::{MicroClaw, RunStatus, RuntimeEvent};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let microclaw = MicroClaw::builder()
        .provider("anthropic")
        .model("claude-sonnet-4-5")
        .api_key(std::env::var("ANTHROPIC_API_KEY")?)
        .temporary_storage()
        .build()
        .await?;
    let agent = microclaw.agent("assistant").build()?;

    let mut run = agent.run("What day of the week is it today? Use a tool to check.");
    let mut stdout = std::io::stdout();
    while let Some(envelope) = run.next_event().await {
        // `RuntimeEvent` gains variants over time: always keep the wildcard arm.
        match envelope.event {
            RuntimeEvent::TextDelta { delta } => {
                write!(stdout, "{delta}")?;
                stdout.flush()?;
            }
            RuntimeEvent::ToolStart { name, input, .. } => {
                eprintln!("\n[tool] {name} {input}");
            }
            RuntimeEvent::ToolResult {
                name,
                is_error,
                duration_ms,
                ..
            } => {
                let outcome = if is_error { "failed" } else { "ok" };
                eprintln!("[tool] {name} {outcome} in {duration_ms} ms");
            }
            RuntimeEvent::ContextCompacted { method, .. } => {
                eprintln!("[context compacted: {method}]");
            }
            _ => {}
        }
    }

    // Events are the live view; the result is the authoritative outcome.
    let result = run.result().await?;
    match result.status {
        RunStatus::Completed => println!(),
        status => eprintln!("\nrun ended as {status:?}: {:?}", result.error),
    }
    microclaw.shutdown().await;
    Ok(())
}
