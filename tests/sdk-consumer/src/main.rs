#[cfg(any(feature = "standard", feature = "full"))]
use async_trait::async_trait;
#[cfg(any(feature = "standard", feature = "full"))]
use microclaw::{
    AgentProfile, ExecutionContext, ExecutionResult, MicroClaw, RunExecutor, RunRequest, Runtime,
    RuntimeError,
};

#[cfg(any(feature = "standard", feature = "full"))]
struct ConsumerExecutor;

#[cfg(any(feature = "standard", feature = "full"))]
#[async_trait]
impl RunExecutor for ConsumerExecutor {
    async fn execute(
        &self,
        _profile: AgentProfile,
        request: RunRequest,
        _context: ExecutionContext,
    ) -> Result<ExecutionResult, RuntimeError> {
        Ok(ExecutionResult::new("consumer-session", request.prompt))
    }
}

#[cfg(feature = "minimal")]
fn main() {
    let request = microclaw::RunRequest::new("hello");
    assert_eq!(request.prompt, "hello");
    assert!(microclaw::WORKER_PROTOCOL_VERSION > 0);
}

#[cfg(any(feature = "standard", feature = "full"))]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = Runtime::builder().executor(ConsumerExecutor).build()?;
    let microclaw = MicroClaw::from_runtime(runtime);
    let result = microclaw
        .agent("consumer")
        .build()?
        .run("hello")
        .result()
        .await?;
    assert_eq!(result.final_text, "hello");

    #[cfg(feature = "full")]
    {
        let _config = microclaw::FullRuntimeConfig::new("anthropic", "model", "key")
            .base_url("https://example.com");
        let _transport = microclaw::WebSocketWorkerTransport::new("wss://example.com/worker")
            .bearer_token("token");
    }
    Ok(())
}
