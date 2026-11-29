//! Serve an agent from an axum web service: one shared runtime, one session per
//! conversation id, events streamed to the client as server-sent events.
//! Run: ANTHROPIC_API_KEY=… cargo run -p microclaw --example axum_service
//! Try: curl -N -X POST localhost:3000/chat/alice -d 'What can you do?'

use std::convert::Infallible;

use axum::extract::{Path, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::post;
use axum::Router;
use microclaw::{Agent, MicroClaw, RuntimeEvent};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Build once at startup and share: the runtime queues runs above its concurrency limit.
    let microclaw = MicroClaw::builder()
        .provider("anthropic")
        .model("claude-sonnet-4-5")
        .api_key(std::env::var("ANTHROPIC_API_KEY")?)
        .data_dir("./agent-data")
        .caller_channel("web-api")
        .max_concurrent_runs(8)
        // A server has nobody to approve shell commands: take the risky tools away instead.
        .deny_tools(["bash", "write_file", "edit_file", "apply_patch"])
        .build()
        .await?;
    let agent = microclaw.agent("assistant").build()?;

    let app = Router::new()
        .route("/chat/:conversation", post(chat))
        .with_state(agent);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    // Let active runs finish before the process exits.
    microclaw.shutdown().await;
    Ok(())
}

async fn chat(
    State(agent): State<Agent>,
    Path(conversation): Path<String>,
    prompt: String,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    // Runs with the same session id share history.
    let run = agent.run_in_session(conversation, prompt);
    let stream = futures_util::stream::unfold(Some(run), |state| async move {
        let mut run = state?;
        loop {
            match run.next_event().await {
                Some(envelope) => {
                    if let RuntimeEvent::TextDelta { delta } = envelope.event {
                        return Some((Ok(Event::default().event("delta").data(delta)), Some(run)));
                    }
                }
                // The stream is over: send the terminal status and stop.
                None => {
                    let status = match run.result().await {
                        Ok(result) => format!("{:?}", result.status),
                        Err(error) => error.to_string(),
                    };
                    return Some((Ok(Event::default().event("done").data(status)), None));
                }
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}
