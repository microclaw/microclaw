//! Work with sessions: resume a conversation, read its history, fork it, rewind it and
//! compact it.
//! Run: ANTHROPIC_API_KEY=… cargo run -p microclaw --example sessions

use microclaw::MicroClaw;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let microclaw = MicroClaw::builder()
        .provider("anthropic")
        .model("claude-sonnet-4-5")
        .api_key(std::env::var("ANTHROPIC_API_KEY")?)
        // A real directory: sessions survive a restart of the process.
        .data_dir("./agent-data")
        .build()
        .await?;
    let agent = microclaw.agent("planner").build()?;

    // Resume: runs with the same session id share history.
    agent
        .run_in_session("trip", "I am planning three days in Lisbon in May.")
        .result()
        .await?;
    let mark = microclaw.session_mark("trip").await?;
    let reply = agent
        .run_in_session("trip", "Suggest a plan for day one.")
        .result()
        .await?;
    println!("{}\n", reply.final_text);

    // History, for a UI that reopens the conversation.
    for message in microclaw.session_messages("trip", 20)? {
        println!("{:?}: {:.60}", message.role, message.content);
    }

    // Fork: explore an alternative without touching the original.
    microclaw.fork_session("trip", "trip-porto").await?;
    agent
        .run_in_session("trip-porto", "Actually, what if I went to Porto instead?")
        .result()
        .await?;

    // Rewind: drop everything said after the mark.
    let removed = microclaw.rewind_session("trip", &mark).await?;
    println!("\nrewound {removed} messages");

    // Context accounting and manual compaction.
    let usage = microclaw.context_usage("trip-porto").await?;
    println!(
        "{} of {} tokens ({}%)",
        usage.used_tokens,
        usage.window,
        usage.percent_used()
    );
    let compaction = microclaw
        .compact_session("trip-porto", 2, Some("the travel dates and the city"))
        .await?;
    println!(
        "compacted {} -> {} messages ({:?})",
        compaction.messages_before, compaction.messages_after, compaction.method
    );

    let spent = microclaw.session_usage("trip").await?;
    println!(
        "{} requests, {} tokens in, {} out",
        spent.requests, spent.input_tokens, spent.output_tokens
    );
    microclaw.shutdown().await;
    Ok(())
}
