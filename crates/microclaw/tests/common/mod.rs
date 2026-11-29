//! Shared helpers for the public-API tests. Everything here uses only what an embedding
//! host can reach: the crate root and `microclaw::testing`.
#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};

use microclaw::testing::ScriptedModel;
use microclaw::{
    MicroClaw, MicroClawBuilder, RunHandle, RunRequest, RunResult, RuntimeEvent,
    INTERACTIVE_APPROVALS,
};

static NEXT_CHANNEL: AtomicUsize = AtomicUsize::new(1);

/// A caller channel no other runtime of this test process uses. Run control and approvals
/// are keyed by caller channel and session, so runtimes that share a process get their own.
pub fn unique_channel() -> String {
    format!("test-host-{}", NEXT_CHANNEL.fetch_add(1, Ordering::Relaxed))
}

/// A builder configured purely in code, answering from `model`, with throw-away storage.
pub fn builder(model: &ScriptedModel) -> MicroClawBuilder {
    MicroClaw::builder()
        .provider("scripted")
        .model("scripted-model")
        .api_key("not-a-real-key")
        .scripted_model(model.clone())
        .temporary_storage()
        .caller_channel(unique_channel())
}

/// A run request that pauses in-run for approvals.
pub fn interactive(prompt: &str, session: &str) -> RunRequest {
    RunRequest::new(prompt)
        .session(session)
        .with_metadata(INTERACTIVE_APPROVALS, serde_json::json!(true))
}

/// Read a run to its end and return its events and result.
pub async fn drain(mut run: RunHandle) -> (Vec<RuntimeEvent>, RunResult) {
    let mut events = Vec::new();
    while let Some(envelope) = run.next_event().await {
        events.push(envelope.event);
    }
    let result = run.result().await.expect("the run has a terminal result");
    (events, result)
}

/// The `error_type` of every `ToolResult` event for `tool`.
pub fn tool_error_types(events: &[RuntimeEvent], tool: &str) -> Vec<Option<String>> {
    events
        .iter()
        .filter_map(|event| match event {
            RuntimeEvent::ToolResult {
                name, error_type, ..
            } if name == tool => Some(error_type.clone()),
            _ => None,
        })
        .collect()
}
