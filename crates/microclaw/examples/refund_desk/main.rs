//! A governed refund desk: an agent embedded in a Rust program, with the host's own tools,
//! a refund policy the host enforces before any tool runs, a person who approves the
//! refunds in between, and token and cost limits. The policy lives in `policy.rs`;
//! `tests/refund_desk.rs` tests it offline with `ScriptedModel`.
//!
//! Run: ANTHROPIC_API_KEY=… cargo run -p microclaw --example refund_desk
//! Then type as the customer, for example "Please refund the lamp from order A200, it
//! arrived broken". Approval requests are answered at the `supervisor>` prompt.

mod policy;

use std::io::{BufRead, Write};

use microclaw::{ErrorKind, MicroClaw, RunRequest, RunStatus, RuntimeEvent, INTERACTIVE_APPROVALS};
use serde_json::json;

const INSTRUCTIONS: &str = "You are the refund desk of a small online shop. Look an order \
up before you refund it, refund only what the customer asks for and never more than was \
paid, and say plainly when a refund was refused or handed over to a person.";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let orders = policy::Orders::sample();
    let builder = MicroClaw::builder()
        .provider("anthropic")
        .model("claude-sonnet-5-5")
        .api_key(std::env::var("ANTHROPIC_API_KEY")?)
        .temporary_storage();
    let microclaw = policy::governed(builder, &orders).build().await?;
    let agent = microclaw
        .agent("refund-desk")
        .system_prompt(INSTRUCTIONS)
        .build()?;

    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    loop {
        print!("customer> ");
        std::io::stdout().flush()?;
        let Some(line) = lines.next().transpose()? else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }

        // One session per customer keeps the conversation and the per-customer budget.
        let request = RunRequest::new(line)
            .session("customer-42")
            .with_metadata(INTERACTIVE_APPROVALS, json!(true));
        let mut run = agent.run_request(request);
        let controller = run.controller();
        while let Some(envelope) = run.next_event().await {
            match envelope.event {
                RuntimeEvent::ToolStart { name, .. } => println!("  [tool] {name}"),
                RuntimeEvent::ApprovalRequired {
                    approval_id,
                    preview,
                    options,
                    ..
                } => {
                    println!("  [approval] {}", preview.unwrap_or_default());
                    for option in &options {
                        println!("    {} = {}", option.value, option.label);
                    }
                    print!("supervisor> ");
                    std::io::stdout().flush()?;
                    let answer = lines.next().transpose()?.unwrap_or_else(|| "3".into());
                    controller
                        .resolve_approval_confirmed(approval_id, answer.trim())
                        .await?;
                }
                _ => {}
            }
        }

        let result = run.result().await?;
        match (result.status, result.error) {
            (RunStatus::Completed, _) => println!("desk> {}", result.final_text),
            (_, Some(error)) => {
                let error = microclaw::Error::from(error);
                if error.kind() == ErrorKind::BudgetExceeded {
                    println!("desk> (limit reached, a person will follow up) {error}");
                } else {
                    println!("desk> (failed) {error}");
                }
            }
            (status, None) => println!("desk> (run ended: {status:?})"),
        }
    }

    for id in ["A100", "A200", "A300"] {
        if let Some(order) = orders.get(id) {
            println!(
                "{id}: refunded {:.2} of {:.2} USD",
                order.refunded_usd, order.paid_usd
            );
        }
    }
    microclaw.shutdown().await;
    Ok(())
}
