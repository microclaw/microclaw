//! List the tasks the main agent delegated to sub-agents in a session.
//! Run: cargo run -p microclaw --example delegated_tasks -- microclaw.config.yaml my-session

use microclaw::MicroClaw;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "microclaw.config.yaml".into());
    let microclaw = MicroClaw::builder_from_config_file(config_path)
        .build()
        .await?;
    let session = std::env::args().nth(2).unwrap_or_else(|| "default".into());

    for task in microclaw.delegated_tasks(session, 100)? {
        println!(
            "{} [{}] {}",
            task.label.as_deref().unwrap_or(&task.run_id),
            task.status.as_str(),
            task.progress.as_deref().unwrap_or(&task.task),
        );
    }
    Ok(())
}
