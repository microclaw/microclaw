use std::path::{Path, PathBuf};

use crate::protocol::llm_types::ToolDefinition;
use async_trait::async_trait;
use serde_json::json;

use crate::engine::internal::tool_runtime::sandbox::SandboxMode;
use crate::engine::internal::tool_runtime::types::WorkingDirIsolation;

pub struct ToolResult {
    pub content: String,
    pub is_error: bool,
    pub status_code: Option<i32>,
    pub bytes: usize,
    pub duration_ms: Option<u128>,
    pub error_type: Option<String>,
    pub metadata: Option<serde_json::Value>,
}

impl ToolResult {
    pub fn success(content: String) -> Self {
        let bytes = content.len();
        ToolResult {
            content,
            is_error: false,
            status_code: Some(0),
            bytes,
            duration_ms: None,
            error_type: None,
            metadata: None,
        }
    }

    pub fn error(content: String) -> Self {
        let bytes = content.len();
        ToolResult {
            content,
            is_error: true,
            status_code: Some(1),
            bytes,
            duration_ms: None,
            error_type: Some("tool_error".to_string()),
            metadata: None,
        }
    }

    pub fn with_status_code(mut self, status_code: i32) -> Self {
        self.status_code = Some(status_code);
        self
    }

    pub fn with_error_type(mut self, error_type: impl Into<String>) -> Self {
        self.error_type = Some(error_type.into());
        self
    }

    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = Some(metadata);
        self
    }
}

/// Declaration order is the risk ordering (Low < Medium < High) — the derived
/// `Ord` is relied on by the tool-policy `max_risk` comparison.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum ToolRisk {
    Low,
    Medium,
    High,
}

impl ToolRisk {
    pub fn as_str(&self) -> &'static str {
        match self {
            ToolRisk::Low => "low",
            ToolRisk::Medium => "medium",
            ToolRisk::High => "high",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolExecutionPolicy {
    HostOnly,
    SandboxOnly,
    Dual,
}

impl ToolExecutionPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            ToolExecutionPolicy::HostOnly => "host-only",
            ToolExecutionPolicy::SandboxOnly => "sandbox-only",
            ToolExecutionPolicy::Dual => "dual",
        }
    }
}

pub fn tool_risk(name: &str) -> ToolRisk {
    match name {
        // `subagents_merge` changes the repository's checked-out branch and
        // runs the configured test command.
        "bash" | "subagents_merge" => ToolRisk::High,
        "write_file"
        | "edit_file"
        | "apply_patch"
        | "bash_kill"
        | "bash_input"
        | "write_memory"
        | "a2a_send"
        | "send_message"
        | "sync_skills"
        | "schedule_task"
        | "pause_scheduled_task"
        | "resume_scheduled_task"
        | "cancel_scheduled_task"
        | "replay_scheduled_task_dlq"
        | "structured_memory_delete"
        | "structured_memory_update"
        | "agenda"
        | "complete_onboarding"
        // Runs page scripts, writes screenshots and state files, rewrites
        // network routes, and keeps logins across chats: not read-only.
        | "browser" => ToolRisk::Medium,
        // MCP tools are external code with unknown side effects; rating them
        // Low would let them sail under a `max_risk` policy that blocks
        // built-in write tools. Medium matches their SideEffect concurrency
        // default.
        name if name.starts_with("mcp_") => ToolRisk::Medium,
        _ => ToolRisk::Low,
    }
}

/// Classification for parallel tool execution within a single agent turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolConcurrencyClass {
    /// Safe to run concurrently with any other ReadOnly tool.
    ReadOnly,
    /// Has side effects — must run sequentially with respect to other SideEffect/Exclusive tools.
    SideEffect,
    /// Must run completely alone in its own execution wave (e.g., bash, activate_skill).
    Exclusive,
}

/// Tools offered to an Agent Profile with `ToolPolicy::WorkspaceWrite`: everything
/// read-only plus the tools that change files or run commands in the workspace,
/// planning helpers and operator-configured MCP tools. Tools that reach outside
/// the workspace (channel delivery, scheduling, A2A, media generation, skill and
/// memory management) are excluded.
pub fn is_workspace_tool(name: &str) -> bool {
    tool_concurrency_class(name) == ToolConcurrencyClass::ReadOnly
        || name.starts_with("mcp_")
        || name.starts_with("subagents_")
        || matches!(
            name,
            "write_file"
                | "edit_file"
                | "apply_patch"
                | "bash"
                | "bash_kill"
                | "bash_input"
                | "todo_write"
                | "clarify"
                | "activate_skill"
                | "report_progress"
                | "sessions_spawn"
                | "session_search"
                | "osv_check"
                | "describe_image"
                | "consult_specialist"
        )
}

/// Returns the concurrency class for a built-in tool.
/// MCP tools (prefixed with `mcp_`) default to `SideEffect`.
/// Callers may override via `tool_concurrency_overrides` config.
pub fn tool_concurrency_class(name: &str) -> ToolConcurrencyClass {
    match name {
        // Read-only tools: safe to parallelize
        "read_file"
        | "glob"
        | "grep"
        | "web_fetch"
        | "web_search"
        | "deep_research"
        | "get_current_time"
        | "compare_time"
        | "calculate"
        | "read_memory"
        | "structured_memory_search"
        | "todo_read"
        | "export_chat"
        | "a2a_list_peers"
        | "list_scheduled_tasks"
        | "get_scheduled_task_history"
        | "list_scheduled_task_dlq"
        | "subagents_list"
        | "subagents_info"
        | "subagents_focused"
        | "subagents_log"
        | "bash_output"
        | "explore"
        | "fetch_artifact" => ToolConcurrencyClass::ReadOnly,
        // Exclusive tools: must run alone
        "bash" | "activate_skill" | "sessions_spawn" => ToolConcurrencyClass::Exclusive,
        // MCP tools: default to SideEffect (unknown external effects)
        _ if name.starts_with("mcp_") => ToolConcurrencyClass::SideEffect,
        // All other tools with side effects
        "write_file"
        | "edit_file"
        | "apply_patch"
        | "bash_input"
        | "write_memory"
        | "send_message"
        | "a2a_send"
        | "schedule_task"
        | "pause_scheduled_task"
        | "resume_scheduled_task"
        | "cancel_scheduled_task"
        | "replay_scheduled_task_dlq"
        | "structured_memory_update"
        | "structured_memory_delete"
        | "todo_write"
        | "sync_skills"
        | "subagents_send"
        | "subagents_merge"
        | "subagents_focus"
        | "subagents_unfocus"
        | "subagents_kill"
        | "subagents_retry_announces"
        | "subagents_orchestrate" => ToolConcurrencyClass::SideEffect,
        // Unknown tools: conservative default
        _ => ToolConcurrencyClass::SideEffect,
    }
}

/// Parse a concurrency class from a config string.
pub fn parse_concurrency_class(s: &str) -> Option<ToolConcurrencyClass> {
    match s.to_ascii_lowercase().as_str() {
        "read_only" | "readonly" => Some(ToolConcurrencyClass::ReadOnly),
        "side_effect" | "sideeffect" => Some(ToolConcurrencyClass::SideEffect),
        "exclusive" => Some(ToolConcurrencyClass::Exclusive),
        _ => None,
    }
}

pub fn tool_execution_policy(name: &str) -> ToolExecutionPolicy {
    match name {
        "bash" => ToolExecutionPolicy::Dual,
        "write_file" | "edit_file" | "apply_patch" => ToolExecutionPolicy::HostOnly,
        _ => ToolExecutionPolicy::HostOnly,
    }
}

pub fn validate_execution_policy(
    name: &str,
    sandbox_mode: SandboxMode,
    sandbox_runtime_available: bool,
) -> Result<(), String> {
    let policy = tool_execution_policy(name);
    match policy {
        ToolExecutionPolicy::HostOnly => Ok(()),
        ToolExecutionPolicy::SandboxOnly => {
            if sandbox_mode != SandboxMode::Off && sandbox_runtime_available {
                Ok(())
            } else {
                Err(format!(
                    "Tool '{name}' requires sandbox runtime (policy: {}). Turn the sandbox on (`sandbox.mode`) and make sure its backend is available (`microclaw doctor sandbox`).",
                    policy.as_str()
                ))
            }
        }
        ToolExecutionPolicy::Dual => {
            if sandbox_mode == SandboxMode::All && !sandbox_runtime_available {
                // Allowed by current fallback behavior, but explicit for observability.
                tracing::warn!(
                    tool = name,
                    policy = policy.as_str(),
                    "sandbox configured but runtime unavailable; falling back to host execution"
                );
            }
            Ok(())
        }
    }
}

#[derive(Clone, Debug)]
pub struct ToolAuthContext {
    pub caller_channel: String,
    pub caller_chat_id: i64,
    /// Stable authorization principal (`main`, `scheduler`, or
    /// `subagent:<run-id>`). Tool grants can match this value or a trailing
    /// wildcard such as `subagent:*`.
    pub principal: String,
    pub control_chat_ids: Vec<i64>,
    pub env_files: Vec<String>,
    /// Platform sender whose message started the turn, when known. Carried
    /// into sub-agents so the audit trail and the per-sender tool policy
    /// follow delegated work.
    pub sender_id: Option<String>,
    /// The sender is not an operator of a channel that has an operator
    /// list: high-risk tools are refused (`operators`).
    pub restricted: bool,
}

impl ToolAuthContext {
    pub fn is_control_chat(&self) -> bool {
        self.control_chat_ids.contains(&self.caller_chat_id)
    }

    pub fn can_access_chat(&self, target_chat_id: i64) -> bool {
        self.is_control_chat() || self.caller_chat_id == target_chat_id
    }
}

const AUTH_CONTEXT_KEY: &str = "__microclaw_auth";

pub fn auth_context_from_input(input: &serde_json::Value) -> Option<ToolAuthContext> {
    let ctx = input.get(AUTH_CONTEXT_KEY)?;
    let caller_channel = ctx
        .get("caller_channel")
        .and_then(|v| v.as_str())
        .unwrap_or("telegram")
        .to_string();
    let caller_chat_id = ctx.get("caller_chat_id")?.as_i64()?;
    let control_chat_ids = ctx
        .get("control_chat_ids")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_i64()).collect())
        .unwrap_or_default();
    let principal = ctx
        .get("principal")
        .and_then(|v| v.as_str())
        .unwrap_or("main")
        .to_string();
    let env_files = ctx
        .get("env_files")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Some(ToolAuthContext {
        caller_channel,
        caller_chat_id,
        principal,
        control_chat_ids,
        env_files,
        sender_id: ctx
            .get("sender_id")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        restricted: ctx
            .get("restricted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    })
}

pub fn authorize_chat_access(input: &serde_json::Value, target_chat_id: i64) -> Result<(), String> {
    if let Some(auth) = auth_context_from_input(input) {
        if !auth.can_access_chat(target_chat_id) {
            return Err(format!(
                "Permission denied: chat {} cannot operate on chat {}",
                auth.caller_chat_id, target_chat_id
            ));
        }
    }
    Ok(())
}

pub fn inject_auth_context(input: serde_json::Value, auth: &ToolAuthContext) -> serde_json::Value {
    let mut obj = match input {
        serde_json::Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    let mut auth_val = json!({
        "caller_channel": auth.caller_channel,
        "caller_chat_id": auth.caller_chat_id,
        "principal": auth.principal,
        "control_chat_ids": auth.control_chat_ids,
    });
    if !auth.env_files.is_empty() {
        auth_val["env_files"] = json!(auth.env_files);
    }
    if let Some(sender) = &auth.sender_id {
        auth_val["sender_id"] = json!(sender);
    }
    if auth.restricted {
        auth_val["restricted"] = json!(true);
    }
    obj.insert(AUTH_CONTEXT_KEY.to_string(), auth_val);
    serde_json::Value::Object(obj)
}

#[async_trait]
pub trait Tool: Send + Sync {
    fn name(&self) -> &str;
    fn definition(&self) -> ToolDefinition;
    async fn execute(&self, input: serde_json::Value) -> ToolResult;
}

pub fn resolve_tool_path(working_dir: &Path, path: &str) -> PathBuf {
    let candidate = PathBuf::from(path);
    if candidate.is_absolute() {
        candidate
    } else {
        working_dir.join(candidate)
    }
}

fn sanitize_channel_segment(channel: &str) -> String {
    let mut out = String::with_capacity(channel.len());
    for c in channel.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

pub fn chat_working_dir(base_working_dir: &Path, channel: &str, chat_id: i64) -> PathBuf {
    let chat_segment = if chat_id < 0 {
        format!("neg{}", chat_id.unsigned_abs())
    } else {
        chat_id.to_string()
    };
    base_working_dir
        .join("chat")
        .join(sanitize_channel_segment(channel))
        .join(chat_segment)
}

pub fn working_dir_for_context(
    base_working_dir: &Path,
    isolation: WorkingDirIsolation,
    channel: &str,
    chat_id: i64,
) -> PathBuf {
    match isolation {
        WorkingDirIsolation::Direct => base_working_dir.to_path_buf(),
        WorkingDirIsolation::Shared => base_working_dir.join("shared"),
        WorkingDirIsolation::Chat => chat_working_dir(base_working_dir, channel, chat_id),
    }
}

pub fn resolve_tool_working_dir(
    base_working_dir: &Path,
    isolation: WorkingDirIsolation,
    input: &serde_json::Value,
) -> PathBuf {
    let resolved = match isolation {
        WorkingDirIsolation::Direct => base_working_dir.to_path_buf(),
        WorkingDirIsolation::Shared => base_working_dir.join("shared"),
        WorkingDirIsolation::Chat => auth_context_from_input(input)
            .map(|auth| {
                chat_working_dir(base_working_dir, &auth.caller_channel, auth.caller_chat_id)
            })
            .unwrap_or_else(|| base_working_dir.join("shared")),
    };
    let _ = std::fs::create_dir_all(&resolved);
    resolved
}

/// Which callers must get a human's approval before a high-risk tool runs.
/// Built from `approval_channels` in the configuration; control chats always
/// need approval. This is the only place that decides it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPolicy {
    channels: Vec<String>,
}

impl Default for ApprovalPolicy {
    fn default() -> Self {
        Self::new(["web"])
    }
}

impl ApprovalPolicy {
    pub fn new<I, S>(channels: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            channels: channels.into_iter().map(Into::into).collect(),
        }
    }

    pub fn requires_approval(&self, risk: ToolRisk, auth: &ToolAuthContext) -> bool {
        risk == ToolRisk::High
            && (auth.is_control_chat() || channel_listed(&self.channels, &auth.caller_channel))
    }
}

/// Whether a per-channel list names `channel`. A bot account runs as
/// `<channel>.<account>` (`telegram.support`, `webhook.alpha`); listing the
/// channel covers every account, listing `<channel>.<account>` only that one.
pub fn channel_listed(list: &[String], channel: &str) -> bool {
    let base = channel.split_once('.').map(|(base, _)| base);
    list.iter()
        .map(|entry| entry.trim())
        .any(|entry| entry == channel || Some(entry) == base)
}

/// Input marker injected after explicit operator approval so a high-risk
/// tool (or an in-tool gate like bash dangerous patterns / sandboxed A2A
/// peers) executes on retry. Shared across crates so a rename can't silently
/// desync the producers and consumers.
pub const HIGH_RISK_APPROVED_KEY: &str = "__microclaw_high_risk_approved";

/// Ask for approval when `policy` requires it for a tool of this `risk`.
/// Remove the engine's own keys (`__microclaw_*`: the approval marker, the
/// auth context; `__subagent_*`: the run's depth and budget) from tool
/// arguments a model wrote. The engine adds them
/// itself after a person approved; a model that writes the marker must not
/// approve its own call.
pub fn strip_reserved_input_keys(input: &mut serde_json::Value) {
    if let serde_json::Value::Object(map) = input {
        map.retain(|key, _| !key.starts_with("__microclaw_") && !key.starts_with("__subagent_"));
    }
}

pub fn require_high_risk_approval_with_policy(
    policy: &ApprovalPolicy,
    name: &str,
    risk: ToolRisk,
    auth: &ToolAuthContext,
    input: &serde_json::Value,
) -> Option<ToolResult> {
    if !policy.requires_approval(risk, auth) {
        return None;
    }
    approval_gate(name, risk, auth, input)
}

fn approval_gate(
    name: &str,
    risk: ToolRisk,
    auth: &ToolAuthContext,
    input: &serde_json::Value,
) -> Option<ToolResult> {
    let approved = input
        .get(HIGH_RISK_APPROVED_KEY)
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if approved {
        tracing::warn!(
            tool = name,
            channel = auth.caller_channel.as_str(),
            chat_id = auth.caller_chat_id,
            "Executing high-risk tool with explicit approval marker"
        );
        None
    } else {
        Some(
            ToolResult::error(format!(
                "Approval required for high-risk tool '{name}' (risk: {}). A person has to approve it; nothing in the tool arguments can.",
                risk.as_str(),
            ))
            .with_error_type("approval_required"),
        )
    }
}

pub fn schema_object(properties: serde_json::Value, required: &[&str]) -> serde_json::Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_listed_channel_covers_its_bot_accounts() {
        let list = vec!["webhook".to_string(), "telegram.support".to_string()];
        assert!(super::channel_listed(&list, "webhook"));
        assert!(super::channel_listed(&list, "webhook.alpha"));
        assert!(super::channel_listed(&list, "telegram.support"));
        assert!(!super::channel_listed(&list, "telegram"));
        assert!(!super::channel_listed(&list, "telegram.sales"));
        assert!(!super::channel_listed(&list, "web"));
    }

    use super::*;

    #[test]
    fn workspace_tool_set_keeps_coding_tools_and_drops_outbound_ones() {
        for name in [
            "read_file",
            "grep",
            "glob",
            "edit_file",
            "apply_patch",
            "write_file",
            "bash",
            "bash_output",
            "bash_kill",
            "todo_write",
            "mcp_github_search",
            "subagents_list",
        ] {
            assert!(is_workspace_tool(name), "{name} should be a workspace tool");
        }
        for name in [
            "send_message",
            "schedule_task",
            "a2a_send",
            "generate_image",
            "write_memory",
            "sync_skills",
            "text_to_speech",
        ] {
            assert!(
                !is_workspace_tool(name),
                "{name} should not be a workspace tool"
            );
        }
    }

    #[test]
    fn test_tool_execution_policy_levels() {
        assert_eq!(tool_execution_policy("bash"), ToolExecutionPolicy::Dual);
        assert_eq!(
            tool_execution_policy("write_file"),
            ToolExecutionPolicy::HostOnly
        );
        assert_eq!(
            tool_execution_policy("read_file"),
            ToolExecutionPolicy::HostOnly
        );
    }

    #[test]
    fn test_validate_execution_policy_dual_allows_fallback() {
        let ok = validate_execution_policy("bash", SandboxMode::All, false);
        assert!(ok.is_ok());
    }

    #[test]
    fn approval_policy_follows_configured_channels() {
        let auth = |channel: &str| ToolAuthContext {
            caller_channel: channel.into(),
            caller_chat_id: 42,
            principal: "main".into(),
            control_chat_ids: Vec::new(),
            env_files: Vec::new(),
            sender_id: None,
            restricted: false,
        };
        let policy = ApprovalPolicy::new(["discord"]);
        assert!(policy.requires_approval(ToolRisk::High, &auth("discord")));
        assert!(!policy.requires_approval(ToolRisk::High, &auth("code")));
        assert!(!policy.requires_approval(ToolRisk::Medium, &auth("discord")));
        let mut control = auth("telegram");
        control.control_chat_ids = vec![control.caller_chat_id];
        assert!(policy.requires_approval(ToolRisk::High, &control));
        assert!(ApprovalPolicy::default().requires_approval(ToolRisk::High, &auth("web")));
    }

    #[test]
    fn browser_is_not_a_read_only_tool() {
        // Plan mode and read-only sub-agents only get ReadOnly tools.
        assert_eq!(tool_risk("browser"), ToolRisk::Medium);
        assert_eq!(
            tool_concurrency_class("browser"),
            ToolConcurrencyClass::SideEffect
        );
        assert!(!is_workspace_tool("browser"));
    }

    #[test]
    fn web_requires_high_risk_approval_but_cli_headless_remains_noninteractive() {
        let require = |name: &str, auth: &ToolAuthContext| {
            require_high_risk_approval_with_policy(
                &ApprovalPolicy::default(),
                name,
                tool_risk(name),
                auth,
                &json!({}),
            )
        };
        let auth = |channel: &str| ToolAuthContext {
            caller_channel: channel.into(),
            caller_chat_id: 42,
            principal: "main".into(),
            control_chat_ids: Vec::new(),
            env_files: Vec::new(),
            sender_id: None,
            restricted: false,
        };

        assert!(require("bash", &auth("web")).is_some());
        // No channel name is special: an embedder's channel asks only when it is listed.
        assert!(require("bash", &auth("code")).is_none());
        assert!(require("bash", &auth("headless")).is_none());
    }
}
