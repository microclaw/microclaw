//! Ask a person before the agent runs a high-risk tool, and continue the same run with the
//! answer.
//! Run: ANTHROPIC_API_KEY=… cargo run -p microclaw --example approvals

use microclaw::{
    ApprovalMode, MicroClaw, RunRequest, RuntimeEvent, Tool, ToolOutput, ToolRisk,
    INTERACTIVE_APPROVALS,
};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let refund = Tool::builder("refund_payment")
        .description("Refund a payment to the customer.")
        .parameters(json!({
            "type": "object",
            "properties": { "payment_id": { "type": "string" } },
            "required": ["payment_id"]
        }))
        .risk(ToolRisk::High) // high-risk calls wait for a person
        .handler(|args, _ctx| async move {
            Ok(ToolOutput::text(format!("refunded {}", args["payment_id"])))
        });

    let microclaw = MicroClaw::builder()
        .provider("anthropic")
        .model("claude-sonnet-4-5")
        .api_key(std::env::var("ANTHROPIC_API_KEY")?)
        .temporary_storage()
        .approvals(ApprovalMode::HighRisk)
        .tool(refund)
        .build()
        .await?;
    let agent = microclaw.agent("support").build()?;

    // Opt this run in to in-run approvals: the run pauses instead of ending with a prompt.
    let request = RunRequest::new("Refund payment pay_123, the customer was charged twice.")
        .with_metadata(INTERACTIVE_APPROVALS, json!(true));
    let mut run = agent.run_request(request);
    let controller = run.controller();

    while let Some(envelope) = run.next_event().await {
        if let RuntimeEvent::ApprovalRequired {
            approval_id,
            tool,
            preview,
            options,
            ..
        } = envelope.event
        {
            println!(
                "The agent wants to call `{tool}`: {}",
                preview.unwrap_or_default()
            );
            for option in &options {
                println!("  {} = {}", option.value, option.label);
            }
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            // "1" approve once, "2" always allow in this session, "3" deny.
            controller
                .resolve_approval_confirmed(approval_id, answer.trim())
                .await?;
        }
    }
    println!("{}", run.result().await?.final_text);
    microclaw.shutdown().await;
    Ok(())
}
