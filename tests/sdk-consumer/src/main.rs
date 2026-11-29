//! A downstream application that depends on `microclaw` by path, outside the workspace.
//! CI builds and runs it once per feature preset, so the public API is exercised exactly as
//! an embedding host sees it: no `server-internals`, no workspace feature unification.

/// `minimal`: the protocol types, with no async runtime.
fn protocol_only() {
    let request = microclaw::RunRequest::new("hello").session("s-1");
    assert_eq!(request.prompt, "hello");
    assert_eq!(request.session_id.as_ref().map(|id| id.as_str()), Some("s-1"));
    assert!(microclaw::WORKER_PROTOCOL_VERSION > 0);
    let profile = microclaw::AgentProfile::new("consumer");
    assert!(profile.permits_tool("anything"));
}

#[cfg(feature = "runtime")]
mod with_runtime {
    use microclaw::{
        async_trait, AgentProfile, ExecutionContext, ExecutionResult, MicroClaw, RunExecutor,
        RunRequest, RunStatus, Runtime, RuntimeError,
    };

    struct ConsumerExecutor;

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

    /// `runtime`: MicroClaw's run lifecycle around the host's own executor.
    pub async fn custom_executor() -> Result<(), Box<dyn std::error::Error>> {
        let runtime = Runtime::builder().executor(ConsumerExecutor).build()?;
        let microclaw = MicroClaw::from_runtime(runtime);
        let result = microclaw
            .agent("consumer")
            .build()?
            .run("hello")
            .result()
            .await?;
        assert_eq!(result.status, RunStatus::Completed);
        assert_eq!(result.final_text, "hello");
        microclaw.shutdown().await;
        Ok(())
    }
}

#[cfg(feature = "standard")]
mod with_engine {
    use microclaw::{
        ApprovalMode, Error, ErrorKind, MicroClaw, ShellSandbox, Tool, ToolOutput, ToolRisk,
    };

    /// `standard`: an Agent Engine built in code with a custom tool. A local provider is
    /// named but never contacted: nothing here needs the network.
    pub async fn engine_with_custom_tool() -> Result<(), Box<dyn std::error::Error>> {
        let lookup = Tool::builder("consumer_lookup")
            .description("Look up a record of the consumer application.")
            .parameters(serde_json::json!({
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }))
            .risk(ToolRisk::Low)
            .read_only(true)
            .handler(|args, _ctx| async move {
                Ok(ToolOutput::text(format!("record {}", args["id"])))
            });
        let microclaw = MicroClaw::builder()
            .provider("ollama")
            .model("llama3")
            .temporary_storage()
            .caller_channel("sdk-consumer")
            .approvals(ApprovalMode::HighRisk)
            .shell_sandbox(ShellSandbox::off())
            .tool(lookup)
            .build()
            .await?;
        assert!(microclaw
            .tool_names()?
            .contains(&"consumer_lookup".to_string()));
        assert!(!microclaw.sandbox_backend()?.is_sandboxed());
        assert!(microclaw.session_messages("never-ran", 10)?.is_empty());

        // A name that is already taken is a configuration error.
        let clash = Tool::builder("bash")
            .handler(|_args, _ctx| async move { Ok(ToolOutput::text("no")) });
        let error: Error = MicroClaw::builder()
            .provider("ollama")
            .model("llama3")
            .temporary_storage()
            .tool(clash)
            .build()
            .await
            .expect_err("a built-in tool name must be rejected");
        assert_eq!(error.kind(), ErrorKind::Configuration);
        microclaw.shutdown().await;
        Ok(())
    }
}

#[cfg(not(feature = "runtime"))]
fn main() {
    protocol_only();
}

#[cfg(feature = "runtime")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    protocol_only();
    with_runtime::custom_executor().await?;
    #[cfg(feature = "standard")]
    with_engine::engine_with_custom_tool().await?;
    #[cfg(feature = "full")]
    {
        let _transport = microclaw::WebSocketWorkerTransport::new("wss://example.com/worker")
            .bearer_token("token");
    }
    Ok(())
}
