//! Register a function of your application as a tool the agent can call.
//! Run: ANTHROPIC_API_KEY=… cargo run -p microclaw --example custom_tool

use microclaw::{MicroClaw, Tool, ToolError, ToolOutput};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let stock = Tool::builder("stock_level")
        .description("Units in stock for a product SKU.")
        .parameters(json!({
            "type": "object",
            "properties": { "sku": { "type": "string" } },
            "required": ["sku"]
        }))
        .read_only(true)
        .handler(|args, _ctx| async move {
            match args["sku"].as_str() {
                Some("TEA-1") => Ok(ToolOutput::text("42 units")),
                Some(other) => Err(ToolError::new(format!("unknown SKU {other}"))),
                None => Err(ToolError::new("sku is required")),
            }
        });

    let microclaw = MicroClaw::builder()
        .provider("anthropic")
        .model("claude-sonnet-4-5")
        .api_key(std::env::var("ANTHROPIC_API_KEY")?)
        .temporary_storage()
        .tool(stock)
        .build()
        .await?;

    let agent = microclaw.agent("shop-assistant").build()?;
    let result = agent.run("How much TEA-1 do we have?").result().await?;
    println!("{}", result.final_text);
    microclaw.shutdown().await;
    Ok(())
}
