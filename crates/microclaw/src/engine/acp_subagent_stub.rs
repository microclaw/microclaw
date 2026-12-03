//! Stand-in for the ACP sub-agent runtime, compiled when the `acp` feature is off.
//!
//! Configuration that names an ACP target still loads; a sub-agent run that would use it fails
//! with a message that names the missing feature.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::engine::config::{Config, ResolvedSubagentAcpTargetConfig};
use crate::engine::internal::storage::db::Database;
use crate::engine::tools::ToolAuthContext;

const ACP_RUNTIME_PROVIDER: &str = "acp";

pub struct AcpSubagentTaskParams {
    pub config: Config,
    pub db: Arc<Database>,
    pub auth_context: ToolAuthContext,
    pub run_id: String,
    pub task: String,
    pub context: String,
    pub local_cancel: Arc<AtomicBool>,
    pub target: ResolvedSubagentAcpTargetConfig,
    /// Touched on every notification from the agent (the stall watch).
    pub progress: crate::engine::alerts::ProgressStamp,
    pub options: crate::engine::agent_workspace::AcpRunOptions,
}

pub async fn run_acp_subagent_task(
    _params: AcpSubagentTaskParams,
) -> Result<(String, String, i64, i64), String> {
    Err(
        "ACP sub-agents are not available: this build of microclaw was compiled without the `acp` feature"
            .into(),
    )
}

pub fn acp_runtime_model(target: &ResolvedSubagentAcpTargetConfig) -> String {
    target.model_label()
}

pub fn acp_runtime_provider(target_name: Option<&str>) -> String {
    match target_name.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) => format!("{ACP_RUNTIME_PROVIDER}:{name}"),
        None => ACP_RUNTIME_PROVIDER.to_string(),
    }
}

pub fn acp_runtime_target_from_provider(provider: &str) -> Option<String> {
    provider
        .strip_prefix(&format!("{ACP_RUNTIME_PROVIDER}:"))
        .map(ToOwned::to_owned)
        .filter(|name| !name.trim().is_empty())
}
