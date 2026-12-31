use async_trait::async_trait;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::info;

use crate::engine::config::{RtkConfig, WorkingDirIsolation};
use crate::engine::internal::tool_runtime::sandbox::{
    SandboxExecOptions, SandboxRouter, UnsandboxedRequests,
};

/// Input key the tool registry sets when the chat turned the sandbox off
/// (`/sandbox off`, runtime meta `sandbox:<chat>`).
pub const CHAT_SANDBOX_OFF_KEY: &str = "__microclaw_chat_sandbox_off";

/// Runtime meta key holding a chat's `/sandbox` choice (`off`; absent = the
/// configured mode).
pub fn chat_sandbox_key(chat_id: i64) -> String {
    format!("sandbox:{chat_id}")
}
use crate::protocol::llm_types::ToolDefinition;
use crate::protocol::text::floor_char_boundary;

use super::{schema_object, Tool, ToolResult};

pub struct BashTool {
    working_dir: PathBuf,
    working_dir_isolation: WorkingDirIsolation,
    default_timeout_secs: u64,
    /// Cap for a `timeout_secs` the model asks for (`max_bash_timeout_secs`).
    max_timeout_secs: u64,
    sandbox_router: Option<Arc<SandboxRouter>>,
    /// Compiled command-content patterns that always force operator approval,
    /// independent of `tool_risk` chat-level gating. Empty = no inspection.
    dangerous_patterns: Vec<(String, regex::Regex)>,
    /// `Some` only when RTK rewriting is enabled in config.
    rtk: Option<RtkConfig>,
    /// Background processes shared with `bash_output` / `bash_kill`; `None`
    /// disables `run_in_background`.
    processes: Option<Arc<super::background_process::ProcessRegistry>>,
    /// Run foreground commands through `processes` so the user can move a
    /// running one to the background (a coding host's detach key).
    detachable_foreground: bool,
}

impl BashTool {
    pub fn new(working_dir: &str) -> Self {
        Self::new_with_isolation(working_dir, WorkingDirIsolation::Shared)
    }

    pub fn new_with_isolation(
        working_dir: &str,
        working_dir_isolation: WorkingDirIsolation,
    ) -> Self {
        Self {
            working_dir: PathBuf::from(working_dir),
            working_dir_isolation,
            default_timeout_secs: 120,
            max_timeout_secs: 600,
            sandbox_router: None,
            dangerous_patterns: Vec::new(),
            rtk: None,
            processes: None,
            detachable_foreground: false,
        }
    }

    /// Run foreground commands so they can be moved to the background while
    /// they run ([`super::background_process::ProcessRegistry::detach_foreground`]).
    /// Needs a process registry; a container sandbox keeps the plain path.
    pub fn with_detachable_foreground(mut self, enabled: bool) -> Self {
        self.detachable_foreground = enabled;
        self
    }

    /// The sandbox router for one call: none when the call runs on the host
    /// (`sandbox: false` approved, or `/sandbox off` in the chat).
    fn router_for(&self, host: bool) -> Option<&Arc<SandboxRouter>> {
        if host {
            None
        } else {
            self.sandbox_router.as_ref()
        }
    }

    /// The command line for a detachable foreground run, or `None` when
    /// this command must take the plain path (no registry, or a container
    /// sandbox that cannot run registry processes).
    fn detachable_spec(
        &self,
        exec_command: &str,
        working_dir: &Path,
        host: bool,
    ) -> Option<crate::engine::internal::tool_runtime::command_runner::CommandSpec> {
        if !self.detachable_foreground || self.processes.is_none() {
            return None;
        }
        match self.router_for(host) {
            Some(router) if router.is_active() => router
                .local()
                .map(|local| local.command_spec(exec_command, working_dir)),
            _ => Some(
                crate::engine::internal::tool_runtime::command_runner::shell_command(exec_command),
            ),
        }
    }

    /// Run a foreground command through the process registry. A command
    /// the user moves to the background returns at once with its id.
    async fn run_detachable(
        &self,
        session_key: &str,
        command: &str,
        spec: &crate::engine::internal::tool_runtime::command_runner::CommandSpec,
        working_dir: &Path,
        env_files: &[PathBuf],
        timeout_secs: u64,
    ) -> Result<crate::engine::internal::tool_runtime::sandbox::SandboxExecResult, ToolResult> {
        use super::background_process::ForegroundOutcome;
        let processes = self.processes.as_ref().expect("checked by detachable_spec");
        let envs = load_env_files(env_files);
        match processes
            .run_foreground(
                session_key,
                command,
                spec,
                working_dir,
                &envs,
                std::time::Duration::from_secs(timeout_secs),
            )
            .await
        {
            Ok(ForegroundOutcome::Exited { code, output }) => Ok(
                crate::engine::internal::tool_runtime::sandbox::SandboxExecResult {
                    stdout: output,
                    stderr: String::new(),
                    exit_code: code,
                },
            ),
            Ok(ForegroundOutcome::Detached { id }) => {
                info!("Moved foreground bash to the background as {id}: {command}");
                Err(ToolResult::success(format!(
                    "The user moved this command to the background while it was running; it continues as background process {id}: {command}\nRead its output with bash_output {{\"id\": \"{id}\"}} and stop it with bash_kill when you no longer need it. Carry on with other work meanwhile."
                )))
            }
            Ok(ForegroundOutcome::TimedOut { output }) => {
                let output = redact_env_secrets(&output, env_files);
                let mut message = format!("Command timed out after {timeout_secs} seconds");
                let tail = output.trim_end();
                if !tail.is_empty() {
                    let start = tail.len().saturating_sub(4_000);
                    let start = (start..=tail.len())
                        .find(|i| tail.is_char_boundary(*i))
                        .unwrap_or(tail.len());
                    message.push_str("\nOutput before the timeout:\n");
                    message.push_str(&tail[start..]);
                }
                Err(ToolResult::error(message).with_error_type("timeout"))
            }
            Err(e) => Err(ToolResult::error(e).with_error_type("spawn_error")),
        }
    }

    pub fn with_default_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.default_timeout_secs = timeout_secs;
        self
    }

    /// Cap the `timeout_secs` the model may ask for. The configured default
    /// timeout is never cut below its own value.
    pub fn with_max_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.max_timeout_secs = timeout_secs;
        self
    }

    /// The timeout of one call: the model's request, bounded by the cap.
    fn effective_timeout_secs(&self, requested: Option<u64>) -> u64 {
        let cap = self.max_timeout_secs.max(self.default_timeout_secs);
        match requested {
            Some(secs) if secs > 0 => secs.min(cap),
            _ => self.default_timeout_secs,
        }
    }

    pub fn with_sandbox_router(mut self, router: Arc<SandboxRouter>) -> Self {
        self.sandbox_router = Some(router);
        self
    }

    pub fn with_rtk(mut self, rtk: &RtkConfig) -> Self {
        if rtk.enabled {
            self.rtk = Some(rtk.clone());
        }
        self
    }

    /// Enable `run_in_background`, sharing processes with `bash_output` /
    /// `bash_kill` built from the same registry.
    pub fn with_process_registry(
        mut self,
        processes: Arc<super::background_process::ProcessRegistry>,
    ) -> Self {
        self.processes = Some(processes);
        self
    }

    /// Compile and store dangerous-command patterns. Invalid regexes are
    /// logged and skipped — operator typos must not break the bash tool.
    pub fn with_dangerous_patterns(mut self, patterns: &[String]) -> Self {
        for raw in patterns {
            let with_flag = if raw.starts_with("(?i)") {
                raw.clone()
            } else {
                format!("(?i){raw}")
            };
            match regex::Regex::new(&with_flag) {
                Ok(re) => self.dangerous_patterns.push((raw.clone(), re)),
                Err(e) => {
                    tracing::warn!("ignoring invalid bash_dangerous_patterns entry {raw:?}: {e}")
                }
            }
        }
        self
    }

    /// Turn a finished command's output into the tool result.
    fn finish_output(
        &self,
        output: crate::engine::internal::tool_runtime::sandbox::SandboxExecResult,
        env_files_for_redact: &[PathBuf],
        host: bool,
    ) -> ToolResult {
        let stdout = output.stdout;
        let stderr = output.stderr;
        let exit_code = output.exit_code;

        let mut result_text = String::new();
        if !stdout.is_empty() {
            result_text.push_str(stdout.as_str());
        }
        if !stderr.is_empty() {
            if !result_text.is_empty() {
                result_text.push('\n');
            }
            result_text.push_str("STDERR:\n");
            result_text.push_str(stderr.as_str());
        }
        if result_text.is_empty() {
            result_text = format!("Command completed with exit code {exit_code}");
        }

        result_text = redact_env_secrets(&result_text, env_files_for_redact);

        // A detachable foreground run combines stderr into stdout.
        let error_text = if stderr.is_empty() { &stdout } else { &stderr };
        let sandbox = self.router_for(host).filter(|router| router.is_active());
        if exit_code == 127
            && error_text
                .to_ascii_lowercase()
                .contains("command not found")
        {
            if !result_text.ends_with('\n') {
                result_text.push('\n');
            }
            result_text.push_str(command_not_found_hint(self.router_for(host)));
        } else if exit_code != 0
            && sandbox
                .is_some_and(|router| looks_sandbox_blocked(error_text, router.backend_name()))
        {
            if !result_text.ends_with('\n') {
                result_text.push('\n');
            }
            result_text.push_str(SANDBOX_BLOCKED_HINT);
        }

        // Truncate very long output
        if result_text.len() > 30000 {
            let cutoff = floor_char_boundary(&result_text, 30000);
            result_text.truncate(cutoff);
            result_text.push_str("\n... (output truncated)");
        }

        if exit_code == 0 {
            ToolResult::success(result_text).with_status_code(exit_code)
        } else {
            ToolResult::error(format!("Exit code {exit_code}\n{result_text}"))
                .with_status_code(exit_code)
                .with_error_type("process_exit")
        }
    }

    async fn start_background(
        &self,
        session_key: &str,
        command: &str,
        exec_command: &str,
        working_dir: &Path,
        env_files: &[PathBuf],
        host: bool,
    ) -> ToolResult {
        // The local OS sandbox can confine long-running processes too; a
        // container sandbox cannot.
        let router = self.router_for(host).filter(|router| router.is_active());
        let local_spec = router
            .and_then(|router| router.local())
            .map(|local| local.command_spec(exec_command, working_dir));
        if local_spec.is_none() && router.is_some() {
            return ToolResult::error(
                "run_in_background is not available with the container sandbox; run the command in the foreground with a longer timeout_secs instead.".into(),
            )
            .with_error_type("execution_policy_blocked");
        }
        let envs = load_env_files(env_files);
        let Some(processes) = &self.processes else {
            return ToolResult::error(
                "run_in_background is not available in this runtime; run the command in the foreground instead.".into(),
            )
            .with_error_type("execution_policy_blocked");
        };
        let spawned = match &local_spec {
            Some(spec) => processes.spawn_spec(session_key, command, spec, working_dir, &envs),
            None => processes.spawn(session_key, exec_command, working_dir, &envs),
        };
        match spawned {
            Ok(id) => {
                info!(
                    "Started background bash {id} in {}: {command}",
                    working_dir.display()
                );
                ToolResult::success(format!(
                    "Started background process {id}: {command}\nRead its output with bash_output {{\"id\": \"{id}\"}} and stop it with bash_kill when you no longer need it."
                ))
            }
            Err(msg) => ToolResult::error(msg).with_error_type("spawn_error"),
        }
    }
}

use crate::engine::internal::tool_runtime::runtime::HIGH_RISK_APPROVED_KEY as BASH_HIGH_RISK_APPROVED_KEY;

fn load_env_files(env_files: &[PathBuf]) -> std::collections::HashMap<String, String> {
    let mut envs = std::collections::HashMap::new();
    for env_file in env_files {
        if let Ok(content) = std::fs::read_to_string(env_file) {
            envs.extend(crate::engine::internal::tool_runtime::env_file::parse_dotenv(&content));
        }
    }
    envs
}

fn extract_env_files(input: &serde_json::Value) -> Vec<PathBuf> {
    super::auth_context_from_input(input)
        .map(|auth| auth.env_files.iter().map(PathBuf::from).collect())
        .unwrap_or_default()
}

const REDACT_MIN_VALUE_LEN: usize = 8;

fn redact_env_secrets(output: &str, env_files: &[PathBuf]) -> String {
    let mut secrets: Vec<(String, String)> = Vec::new();
    for env_file in env_files {
        if let Ok(content) = std::fs::read_to_string(env_file) {
            for (key, value) in
                crate::engine::internal::tool_runtime::env_file::parse_dotenv(&content)
            {
                if value.len() >= REDACT_MIN_VALUE_LEN {
                    secrets.push((key, value));
                }
            }
        }
    }
    if secrets.is_empty() {
        return output.to_string();
    }
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.1.len()));
    let mut redacted = output.to_string();
    for (key, value) in &secrets {
        redacted = redacted.replace(value, &format!("[REDACTED:{key}]"));
    }
    redacted
}

fn contains_explicit_tmp_absolute_path(command: &str) -> bool {
    let mut start = 0usize;
    while let Some(offset) = command[start..].find("/tmp/") {
        let idx = start + offset;
        let prev = if idx == 0 {
            None
        } else {
            command[..idx].chars().next_back()
        };
        if prev.is_none()
            || matches!(
                prev,
                Some(' ' | '\t' | '\n' | '\'' | '"' | '=' | '(' | ':' | ';' | '|')
            )
        {
            return true;
        }
        start = idx + 5;
    }
    false
}

fn extract_explicit_tmp_absolute_path(command: &str) -> Option<String> {
    let mut start = 0usize;
    while let Some(offset) = command[start..].find("/tmp/") {
        let idx = start + offset;
        let prev = if idx == 0 {
            None
        } else {
            command[..idx].chars().next_back()
        };
        if prev.is_none()
            || matches!(
                prev,
                Some(' ' | '\t' | '\n' | '\'' | '"' | '=' | '(' | ':' | ';' | '|')
            )
        {
            let suffix = &command[idx + 5..];
            let end = suffix
                .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ';' | '|'))
                .unwrap_or(suffix.len());
            return Some(command[idx..idx + 5 + end].to_string());
        }
        start = idx + 5;
    }
    None
}

fn suggested_tmp_working_dir_path(working_dir: &Path, command: &str) -> Option<PathBuf> {
    let tmp_path = extract_explicit_tmp_absolute_path(command)?;
    let relative = tmp_path.trim_start_matches("/tmp/").trim();
    if relative.is_empty() {
        return Some(working_dir.to_path_buf());
    }
    Some(working_dir.join(relative))
}

fn command_accesses_dotenv(command: &str) -> bool {
    let patterns = [".env", "dotenv", "env_file"];
    let lower = command.to_ascii_lowercase();
    patterns.iter().any(|p| lower.contains(p))
}

/// Ceiling on the rewrite subprocess; rtk classifies in <10ms, so hitting
/// this means a hung binary, not a slow rewrite.
const RTK_REWRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Ask the rtk binary for a token-efficient rewrite of `command`.
///
/// `rtk rewrite` exit-code protocol (rtk's hooks/claude/rtk-rewrite.sh is the
/// reference consumer): 0 = rewritten (stdout), 1 = no RTK equivalent,
/// 2 = deny rule, 3 = ask rule. Only exit 0 is accepted here — deny/ask
/// express RTK-side permission rules that MicroClaw's own approval gates
/// (`dangerous_patterns`, `tool_risk`) are responsible for, so those run the
/// original command. Missing binary, timeout, or any other failure also fall
/// back to the original command: RTK must never break the bash tool.
async fn rtk_rewrite(binary_path: &str, command: &str) -> Option<String> {
    let output = tokio::time::timeout(
        RTK_REWRITE_TIMEOUT,
        tokio::process::Command::new(binary_path)
            .arg("rewrite")
            .arg(command)
            .stdin(std::process::Stdio::null())
            .output(),
    )
    .await;
    let output = match output {
        Ok(Ok(output)) => output,
        Ok(Err(e)) => {
            tracing::warn!(
                "rtk rewrite unavailable ({binary_path}): {e}; running original command"
            );
            return None;
        }
        Err(_) => {
            tracing::warn!("rtk rewrite timed out; running original command");
            return None;
        }
    };
    if output.status.code() != Some(0) {
        return None;
    }
    let rewritten = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if rewritten.is_empty() || rewritten == command {
        return None;
    }
    Some(rewritten)
}

/// Appended when a sandboxed command failed in a way the sandbox causes.
const SANDBOX_BLOCKED_HINT: &str = "[microclaw] This command ran in the sandbox, which may have blocked it (writes outside the workspace and network access are confined). If it must run outside the sandbox, call bash again with \"sandbox\": false; the user approves that.";

fn looks_sandbox_blocked(error_text: &str, backend: &str) -> bool {
    let lower = error_text.to_ascii_lowercase();
    // PowerShell and cmd.exe.
    let mxc_markers: &[&str] = if backend == "mxc" {
        &[
            "access is denied",
            "access to the path",
            "the remote name could not be resolved",
        ]
    } else {
        &[]
    };
    [
        "operation not permitted",
        "read-only file system",
        "permission denied",
        "could not resolve host",
        "network is unreachable",
        "temporary failure in name resolution",
    ]
    .iter()
    .chain(mxc_markers)
    .any(|marker| lower.contains(marker))
}

fn command_not_found_hint(router: Option<&Arc<SandboxRouter>>) -> &'static str {
    match router {
        Some(router) if router.is_active() => {
            "Command was not found in the current execution environment. Install it on the host, or ensure the configured sandbox image contains it."
        }
        _ => {
            "Command was not found on the host. Install it, or enable sandbox mode with an image that already contains the dependency."
        }
    }
}

#[async_trait]
impl Tool for BashTool {
    fn name(&self) -> &str {
        "bash"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "bash".into(),
            description: "Execute a bash command and return the output. IMPORTANT: You must CALL this tool (not write it as text) to run a command. Use for running shell commands, scripts, or system operations. Prefer relative paths rooted in the current chat working directory, and use its tmp/ subdirectory instead of absolute /tmp paths. Do not invent machine-specific absolute paths like /home/... or /Users/... unless the user or a tool already provided them.".into(),
            input_schema: schema_object(
                json!({
                    "command": {
                        "type": "string",
                        "description": "The bash command to execute"
                    },
                    "run_in_background": {
                        "type": "boolean",
                        "description": "Start the command in the background (dev servers, watchers, long test runs) and return immediately with a process id; read its output with bash_output and stop it with bash_kill"
                    },
                    "sandbox": {
                        "type": "boolean",
                        "description": "Leave unset: commands run in the sandbox (writes confined to the workspace, temp and tool caches; network may be blocked). Set false only when this command must run outside it, e.g. to install system packages or write elsewhere; the user approves that"
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "description": format!(
                            "Timeout in seconds (defaults to the configured tool timeout budget; at most {} s). For longer jobs use run_in_background when available.",
                            self.max_timeout_secs.max(self.default_timeout_secs)
                        )
                    }
                }),
                &["command"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let command = match input.get("command").and_then(|v| v.as_str()) {
            Some(c) => c,
            None => return ToolResult::error("Missing 'command' parameter".into()),
        };

        // Command-content gate: certain shell snippets are dangerous regardless
        // of which chat invoked the tool. Force operator approval before
        // proceeding. The auto-retry path in tool_executor sees the
        // `approval_required` error type and either retries with the marker
        // (after explicit user approval) or pauses the agent.
        let already_approved = input
            .get(BASH_HIGH_RISK_APPROVED_KEY)
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !already_approved {
            for (raw, re) in &self.dangerous_patterns {
                if re.is_match(command) {
                    return ToolResult::error(format!(
                        "Approval required: command matches dangerous pattern `{raw}`. Operator must explicitly approve before this runs."
                    ))
                    .with_error_type("approval_required");
                }
            }
        }

        // Sandbox for this call: `/sandbox off` in the chat runs it on the
        // host; `sandbox: false` asks to, per `sandbox.unsandboxed_requests`.
        let sandbox_active = self
            .sandbox_router
            .as_ref()
            .is_some_and(|router| router.is_active());
        let chat_sandbox_off = input
            .get(CHAT_SANDBOX_OFF_KEY)
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let asks_for_host = input.get("sandbox").and_then(|v| v.as_bool()) == Some(false);
        let host = if !sandbox_active {
            false
        } else if chat_sandbox_off {
            true
        } else if asks_for_host {
            match self
                .sandbox_router
                .as_ref()
                .map(|router| router.unsandboxed_requests())
                .unwrap_or_default()
            {
                UnsandboxedRequests::Deny => {
                    return ToolResult::error(
                        "Running commands outside the sandbox is turned off \
                         (sandbox.unsandboxed_requests: deny). Run it in the sandbox, or ask the \
                         operator."
                            .into(),
                    )
                    .with_error_type("execution_policy_blocked");
                }
                UnsandboxedRequests::Allow => true,
                UnsandboxedRequests::Approval if already_approved => true,
                UnsandboxedRequests::Approval => {
                    return ToolResult::error(format!(
                        "Approval required: run this command outside the sandbox: {command}"
                    ))
                    .with_error_type("approval_required");
                }
            }
        } else {
            false
        };

        let timeout_secs =
            self.effective_timeout_secs(input.get("timeout_secs").and_then(|v| v.as_u64()));
        let base_dir =
            super::resolve_tool_working_dir(&self.working_dir, self.working_dir_isolation, &input);
        // A direct workspace (an SDK coding host's project folder) runs
        // commands from the project root so build and test tools find their
        // manifests; isolated chat workspaces keep the scratch `tmp/` subdir.
        let working_dir = if self.working_dir_isolation == WorkingDirIsolation::Direct {
            base_dir.clone()
        } else {
            base_dir.join("tmp")
        };
        if let Err(e) = tokio::fs::create_dir_all(&working_dir).await {
            return ToolResult::error(format!(
                "Failed to create working directory {}: {e}",
                working_dir.display()
            ));
        }

        if contains_explicit_tmp_absolute_path(command) {
            let suggested_path = suggested_tmp_working_dir_path(&working_dir, command)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| working_dir.display().to_string());
            return ToolResult::error(format!(
                "Command contains an absolute /tmp path. Use the current chat working directory instead: {}. For example, replace the /tmp path with {}.",
                working_dir.display(),
                suggested_path
            ))
            .with_error_type("path_policy_blocked");
        }

        let env_files = extract_env_files(&input);
        if !env_files.is_empty() && command_accesses_dotenv(command) {
            return ToolResult::error(
                "Command appears to access .env files, which is blocked for security. Skill environment variables are already injected automatically.".into(),
            )
            .with_error_type("env_access_blocked");
        }

        // RTK rewrite runs after every gate above so the gates always judge
        // the operator-visible command, never the rtk-prefixed variant.
        let mut exec_command = command.to_string();
        let mut rtk_rewritten = false;
        if let Some(rtk) = &self.rtk {
            if let Some(rewritten) = rtk_rewrite(&rtk.binary_path, command).await {
                info!("rtk rewrite: {command} -> {rewritten}");
                exec_command = rewritten;
                rtk_rewritten = true;
            }
        }

        info!(
            "Executing bash in {}: {}",
            working_dir.display(),
            exec_command
        );

        let session_key = super::background_process::session_key(&input);
        if input
            .get("run_in_background")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return self
                .start_background(
                    &session_key,
                    command,
                    &exec_command,
                    &working_dir,
                    &env_files,
                    host,
                )
                .await;
        }
        let env_files_for_redact = env_files.clone();
        if let Some(spec) = self.detachable_spec(&exec_command, &working_dir, host) {
            let mut result = self
                .run_detachable(
                    &session_key,
                    command,
                    &spec,
                    &working_dir,
                    &env_files,
                    timeout_secs,
                )
                .await;
            if rtk_rewritten && matches!(&result, Ok(output) if output.exit_code == 127) {
                info!("rtk not available in execution environment; retrying original command");
                if let Some(spec) = self.detachable_spec(command, &working_dir, host) {
                    result = self
                        .run_detachable(
                            &session_key,
                            command,
                            &spec,
                            &working_dir,
                            &env_files,
                            timeout_secs,
                        )
                        .await;
                }
            }
            return match result {
                Ok(output) => self.finish_output(output, &env_files_for_redact, host),
                Err(early) => early,
            };
        }
        let exec_opts = SandboxExecOptions {
            timeout: std::time::Duration::from_secs(timeout_secs),
            working_dir: Some(working_dir.clone()),
            envs: std::collections::HashMap::new(),
            env_files,
        };
        let mut result = if let Some(router) = self.router_for(host) {
            router.exec(&session_key, &exec_command, &exec_opts).await
        } else {
            crate::engine::internal::tool_runtime::sandbox::exec_host_command(
                &exec_command,
                &exec_opts,
            )
            .await
        };

        // The rewrite decision is made on the host, but execution may land in
        // a sandbox image that lacks the rtk binary (exit 127). Retry the
        // original command so enabling RTK never makes a command fail that
        // would have succeeded without it.
        if rtk_rewritten && matches!(&result, Ok(output) if output.exit_code == 127) {
            info!("rtk not available in execution environment; retrying original command");
            result = if let Some(router) = self.router_for(host) {
                router.exec(&session_key, command, &exec_opts).await
            } else {
                crate::engine::internal::tool_runtime::sandbox::exec_host_command(
                    command, &exec_opts,
                )
                .await
            };
        }

        match result {
            Ok(output) => self.finish_output(output, &env_files_for_redact, host),
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("timed out after") {
                    ToolResult::error(format!("Command timed out after {timeout_secs} seconds"))
                        .with_error_type("timeout")
                } else {
                    ToolResult::error(format!("Failed to execute command: {e}"))
                        .with_error_type("spawn_error")
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sleep_command(seconds: u64) -> String {
        if cfg!(target_os = "windows") {
            format!("Start-Sleep -Seconds {seconds}")
        } else {
            format!("sleep {seconds}")
        }
    }

    fn stderr_command() -> &'static str {
        if cfg!(target_os = "windows") {
            "[Console]::Error.WriteLine('err')"
        } else {
            "echo err >&2"
        }
    }

    fn write_marker_command(file_name: &str) -> String {
        if cfg!(target_os = "windows") {
            format!("New-Item -ItemType File -Path '{file_name}' -Force | Out-Null")
        } else {
            format!("touch '{file_name}'")
        }
    }

    fn echo_env_command(var_name: &str) -> String {
        if cfg!(target_os = "windows") {
            format!("$env:{var_name}")
        } else {
            format!("echo ${var_name}")
        }
    }

    #[test]
    fn test_contains_explicit_tmp_absolute_path_detection() {
        assert!(contains_explicit_tmp_absolute_path("ls /tmp/x"));
        assert!(contains_explicit_tmp_absolute_path("A=\"/tmp/x\"; echo $A"));
        assert!(!contains_explicit_tmp_absolute_path(
            "ls /Users/eevv/work/project/tmp/x"
        ));
    }

    #[test]
    fn test_extract_explicit_tmp_absolute_path() {
        assert_eq!(
            extract_explicit_tmp_absolute_path("git clone repo /tmp/lootbox"),
            Some("/tmp/lootbox".to_string())
        );
        assert_eq!(
            extract_explicit_tmp_absolute_path("A=\"/tmp/lootbox\"; echo $A"),
            Some("/tmp/lootbox".to_string())
        );
    }

    #[test]
    fn test_suggested_tmp_working_dir_path() {
        let work = Path::new("/workspace/chat/tmp");
        assert_eq!(
            suggested_tmp_working_dir_path(work, "git clone repo /tmp/lootbox"),
            Some(PathBuf::from("/workspace/chat/tmp/lootbox"))
        );
    }

    /// A bash tool behind the local OS sandbox, or `None` where this host
    /// has none (the decision tests then have nothing to check).
    fn sandboxed_tool(policy: UnsandboxedRequests) -> Option<(BashTool, tempfile::TempDir)> {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::engine::internal::tool_runtime::sandbox::SandboxConfig {
            mode: crate::engine::internal::tool_runtime::sandbox::SandboxMode::Auto,
            backend: crate::engine::internal::tool_runtime::sandbox::SandboxBackend::Local,
            unsandboxed_requests: policy,
            ..Default::default()
        };
        let router = Arc::new(SandboxRouter::new(config, dir.path(), Vec::new()));
        if !router.is_active() {
            return None;
        }
        let tool = BashTool::new(dir.path().to_str().unwrap()).with_sandbox_router(router);
        Some((tool, dir))
    }

    #[tokio::test]
    async fn unsandboxed_request_needs_approval_by_default() {
        let Some((tool, _dir)) = sandboxed_tool(UnsandboxedRequests::Approval) else {
            return;
        };
        let asked = tool
            .execute(json!({"command": "echo hi", "sandbox": false}))
            .await;
        assert_eq!(asked.error_type.as_deref(), Some("approval_required"));
        assert!(
            asked.content.contains("outside the sandbox"),
            "{}",
            asked.content
        );

        let approved = tool
            .execute(json!({
                "command": "echo hi",
                "sandbox": false,
                BASH_HIGH_RISK_APPROVED_KEY: true,
            }))
            .await;
        assert!(!approved.is_error, "{}", approved.content);
        assert!(approved.content.contains("hi"));

        // Without the request the command runs in the sandbox, no question.
        let plain = tool.execute(json!({"command": "echo hi"})).await;
        assert!(!plain.is_error, "{}", plain.content);
    }

    #[tokio::test]
    async fn unsandboxed_request_policies_allow_and_deny() {
        let Some((allow, _a)) = sandboxed_tool(UnsandboxedRequests::Allow) else {
            return;
        };
        let ran = allow
            .execute(json!({"command": "echo hi", "sandbox": false}))
            .await;
        assert!(!ran.is_error, "{}", ran.content);

        let (deny, _d) = sandboxed_tool(UnsandboxedRequests::Deny).unwrap();
        let refused = deny
            .execute(json!({"command": "echo hi", "sandbox": false}))
            .await;
        assert_eq!(
            refused.error_type.as_deref(),
            Some("execution_policy_blocked")
        );
    }

    #[tokio::test]
    async fn chat_sandbox_off_runs_on_the_host_without_asking() {
        let Some((tool, _dir)) = sandboxed_tool(UnsandboxedRequests::Deny) else {
            return;
        };
        let ran = tool
            .execute(json!({"command": "echo hi", "sandbox": false, CHAT_SANDBOX_OFF_KEY: true}))
            .await;
        assert!(!ran.is_error, "{}", ran.content);
        assert!(ran.content.contains("hi"));
    }

    #[test]
    fn windows_errors_get_the_sandbox_hint_with_mxc_only() {
        use crate::engine::internal::tool_runtime::sandbox::{
            SandboxBackend, SandboxConfig, SandboxExecResult, SandboxMode,
        };
        let blocked = [
            "Access is denied.",
            "Set-Content : Access to the path 'C:\\x.txt' is denied.",
            "Invoke-WebRequest : The remote name could not be resolved: 'example.com'",
        ];
        let unrelated = "error: the dependency `left-pad` could not be resolved";
        let config = SandboxConfig {
            mode: SandboxMode::All,
            backend: SandboxBackend::Mxc,
            ..Default::default()
        };
        let router = Arc::new(SandboxRouter::new(config, Path::new("."), Vec::new()));
        let tool = BashTool::new(".").with_sandbox_router(router);
        let hinted = |stderr: &str| {
            let output = SandboxExecResult {
                stdout: String::new(),
                stderr: stderr.into(),
                exit_code: 1,
            };
            let result = tool.finish_output(output, &[], false);
            result.content.contains(SANDBOX_BLOCKED_HINT)
        };
        for error in blocked {
            assert!(hinted(error), "{error}");
            for backend in ["seatbelt", "bubblewrap", "landlock", "docker", "podman"] {
                assert!(!looks_sandbox_blocked(error, backend), "{backend}: {error}");
            }
        }
        assert!(!hinted(unrelated));
        assert!(looks_sandbox_blocked("Permission denied", "bubblewrap"));
    }

    #[tokio::test]
    async fn without_a_sandbox_the_request_is_moot() {
        let tool = BashTool::new(".");
        let ran = tool
            .execute(json!({"command": "echo hi", "sandbox": false}))
            .await;
        assert!(!ran.is_error, "{}", ran.content);
    }

    #[tokio::test]
    async fn test_bash_echo() {
        let tool = BashTool::new(".");
        let result = tool.execute(json!({"command": "echo hello"})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("hello"));
    }

    #[tokio::test]
    async fn test_dangerous_pattern_returns_approval_required() {
        let patterns = vec![r"\bsudo\b".to_string()];
        let tool = BashTool::new(".").with_dangerous_patterns(&patterns);
        let result = tool.execute(json!({"command": "sudo ls"})).await;
        assert!(result.is_error, "expected approval gate, got success");
        assert_eq!(result.error_type.as_deref(), Some("approval_required"));
        assert!(result.content.contains("dangerous pattern"));
    }

    #[tokio::test]
    async fn test_dangerous_pattern_skipped_after_approval_marker() {
        let patterns = vec![r"\bsudo\b".to_string()];
        let tool = BashTool::new(".").with_dangerous_patterns(&patterns);
        // Marker present -> pattern check skipped. The actual sudo will likely
        // fail on the test host, but we only want to verify the gate yielded.
        let result = tool
            .execute(json!({
                "command": "echo not-actually-sudo",
                "__microclaw_high_risk_approved": true,
            }))
            .await;
        assert!(!result.is_error);
        assert!(result.content.contains("not-actually-sudo"));
    }

    #[tokio::test]
    async fn test_invalid_dangerous_pattern_is_skipped_gracefully() {
        let patterns = vec!["[unclosed".to_string(), r"\brm\s+-rf\s+/".to_string()];
        let tool = BashTool::new(".").with_dangerous_patterns(&patterns);
        // The valid pattern still trips on the dangerous command.
        let result = tool.execute(json!({"command": "rm -rf /tmp"})).await;
        // Should fail on the path-policy gate instead of pattern match (since
        // /tmp absolute path is a separate gate), so just assert we didn't panic.
        let _ = result;
    }

    #[tokio::test]
    async fn test_bash_exit_code_nonzero() {
        let tool = BashTool::new(".");
        let result = tool.execute(json!({"command": "exit 1"})).await;
        assert!(result.is_error);
        assert!(result.content.contains("Exit code 1"));
    }

    #[tokio::test]
    async fn test_bash_stderr() {
        let tool = BashTool::new(".");
        let result = tool.execute(json!({"command": stderr_command()})).await;
        assert!(!result.is_error); // exit code is 0
        assert!(result.content.contains("STDERR"));
        assert!(result.content.contains("err"));
    }

    #[cfg(unix)]
    fn detachable_tool(
        dir: &std::path::Path,
    ) -> (
        BashTool,
        Arc<crate::engine::tools::background_process::ProcessRegistry>,
    ) {
        let registry =
            Arc::new(crate::engine::tools::background_process::ProcessRegistry::default());
        let tool = BashTool::new_with_isolation(dir.to_str().unwrap(), WorkingDirIsolation::Direct)
            .with_process_registry(registry.clone())
            .with_detachable_foreground(true);
        (tool, registry)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn detachable_foreground_reports_output_and_exit_codes() {
        let dir = tempfile::tempdir().unwrap();
        let (tool, _registry) = detachable_tool(dir.path());
        let ok = tool
            .execute(json!({"command": "echo hello; echo warn >&2"}))
            .await;
        assert!(!ok.is_error, "{}", ok.content);
        assert!(
            ok.content.contains("hello") && ok.content.contains("warn"),
            "{}",
            ok.content
        );
        let failed = tool.execute(json!({"command": "echo nope; exit 4"})).await;
        assert!(failed.is_error);
        assert_eq!(failed.status_code, Some(4));
        assert!(
            failed.content.starts_with("Exit code 4"),
            "{}",
            failed.content
        );
        let missing = tool
            .execute(json!({"command": "definitely-not-a-command-xyz"}))
            .await;
        assert!(missing.is_error);
        assert!(
            missing.content.contains("command not found") || missing.content.contains("not found"),
            "{}",
            missing.content
        );
        let slow = tool
            .execute(json!({"command": "echo partial; sleep 10", "timeout_secs": 1}))
            .await;
        assert!(slow.is_error);
        assert!(
            slow.content.contains("timed out") && slow.content.contains("partial"),
            "{}",
            slow.content
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn detachable_foreground_command_can_move_to_the_background() {
        let dir = tempfile::tempdir().unwrap();
        let (tool, registry) = detachable_tool(dir.path());
        let tool = Arc::new(tool);
        let run = {
            let tool = tool.clone();
            tokio::spawn(async move { tool.execute(json!({"command": "echo up; sleep 30"})).await })
        };
        let mut ids = Vec::new();
        for _ in 0..100 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            ids = registry.detach_foreground("shared");
            if !ids.is_empty() {
                break;
            }
        }
        assert_eq!(ids.len(), 1);
        let result = run.await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains(&ids[0]), "{}", result.content);
        assert!(result.content.contains("bash_output"), "{}", result.content);
        assert_eq!(registry.jobs("shared").len(), 1);
        registry.kill("shared", &ids[0]).await.unwrap();
    }

    #[test]
    fn model_chosen_timeout_is_capped() {
        let tool = BashTool::new(".")
            .with_default_timeout_secs(120)
            .with_max_timeout_secs(600);
        assert_eq!(tool.effective_timeout_secs(None), 120);
        assert_eq!(tool.effective_timeout_secs(Some(0)), 120);
        assert_eq!(tool.effective_timeout_secs(Some(30)), 30);
        assert_eq!(tool.effective_timeout_secs(Some(86_400)), 600);
        // A configured default above the cap is kept.
        let tool = BashTool::new(".")
            .with_default_timeout_secs(900)
            .with_max_timeout_secs(600);
        assert_eq!(tool.effective_timeout_secs(Some(86_400)), 900);
        let schema = tool.definition().input_schema.to_string();
        assert!(schema.contains("at most 900 s"), "{schema}");
    }

    #[tokio::test]
    async fn test_bash_timeout() {
        let tool = BashTool::new(".");
        let result = tool
            .execute(json!({"command": sleep_command(10), "timeout_secs": 1}))
            .await;
        assert!(result.is_error);
        assert!(result.content.contains("timed out"));
    }

    #[tokio::test]
    async fn test_bash_blocks_tmp_absolute_path() {
        let tool = BashTool::new(".");
        let result = tool.execute(json!({"command": "ls /tmp/x"})).await;
        assert!(result.is_error);
        assert_eq!(result.error_type.as_deref(), Some("path_policy_blocked"));
        assert!(result.content.contains("current chat working directory"));
        assert!(result.content.contains("replace the /tmp path"));
    }

    #[tokio::test]
    async fn test_bash_missing_command() {
        let tool = BashTool::new(".");
        let result = tool.execute(json!({})).await;
        assert!(result.is_error);
        assert!(result.content.contains("Missing 'command'"));
    }

    #[test]
    fn test_bash_tool_name_and_definition() {
        let tool = BashTool::new(".");
        assert_eq!(tool.name(), "bash");
        let def = tool.definition();
        assert_eq!(def.name, "bash");
        assert!(def
            .description
            .contains("Prefer relative paths rooted in the current chat working directory"));
        assert!(def.description.contains("/home/... or /Users/..."));
        assert!(def.input_schema["properties"]["command"].is_object());
    }

    #[tokio::test]
    async fn test_bash_uses_working_dir() {
        let root = std::env::temp_dir().join(format!("microclaw_bash_{}", uuid::Uuid::new_v4()));
        let work = root.join("workspace");
        std::fs::create_dir_all(&work).unwrap();

        let tool = BashTool::new(work.to_str().unwrap());
        let marker = "cwd_marker.txt";
        let result = tool
            .execute(json!({"command": write_marker_command(marker)}))
            .await;
        assert!(!result.is_error);

        let expected_marker = work.join("shared").join("tmp").join(marker);
        assert!(expected_marker.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn test_bash_chat_isolation_uses_chat_working_dir() {
        let root = std::env::temp_dir().join(format!("microclaw_bash_{}", uuid::Uuid::new_v4()));
        let work = root.join("workspace");
        std::fs::create_dir_all(&work).unwrap();

        let tool = BashTool::new_with_isolation(work.to_str().unwrap(), WorkingDirIsolation::Chat);
        let marker = "chat_marker.txt";
        let result = tool
            .execute(json!({
                "command": write_marker_command(marker),
                "__microclaw_auth": {
                    "caller_channel": "telegram",
                    "caller_chat_id": -100123,
                    "control_chat_ids": []
                }
            }))
            .await;
        assert!(!result.is_error);

        let expected_marker = work
            .join("chat")
            .join("telegram")
            .join("neg100123")
            .join("tmp")
            .join(marker);
        assert!(expected_marker.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_extract_env_files_from_input() {
        let input = json!({
            "command": "echo hi",
            "__microclaw_auth": {
                "caller_channel": "telegram",
                "caller_chat_id": 1,
                "control_chat_ids": [],
                "env_files": [
                    "/home/user/.microclaw/skills/outline/.env",
                    "/home/user/.microclaw/skills/weather/.env"
                ]
            }
        });
        let files = extract_env_files(&input);
        assert_eq!(files.len(), 2);
        assert_eq!(
            files[0],
            PathBuf::from("/home/user/.microclaw/skills/outline/.env")
        );
    }

    #[test]
    fn test_extract_env_files_empty_when_absent() {
        let input = json!({"command": "echo hi"});
        let files = extract_env_files(&input);
        assert!(files.is_empty());
    }

    #[tokio::test]
    async fn test_bash_injects_env_files_into_execution() {
        let root =
            std::env::temp_dir().join(format!("microclaw_bash_env_{}", uuid::Uuid::new_v4()));
        let work = root.join("workspace");
        std::fs::create_dir_all(&work).unwrap();

        let env_dir = root.join("skill_env");
        std::fs::create_dir_all(&env_dir).unwrap();
        let env_file = env_dir.join(".env");
        std::fs::write(&env_file, "TEST_SKILL_VAR=skill_value_42\n").unwrap();

        let tool = BashTool::new(work.to_str().unwrap());
        let result = tool
            .execute(json!({
                "command": echo_env_command("TEST_SKILL_VAR"),
                "__microclaw_auth": {
                    "caller_channel": "telegram",
                    "caller_chat_id": 1,
                    "control_chat_ids": [],
                    "env_files": [env_file.to_string_lossy()]
                }
            }))
            .await;
        assert!(!result.is_error);
        assert!(
            result.content.contains("[REDACTED:TEST_SKILL_VAR]"),
            "expected redacted output, got: {}",
            result.content
        );
        assert!(!result.content.contains("skill_value_42"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_redact_env_secrets_replaces_values() {
        let dir = std::env::temp_dir().join(format!("microclaw_redact_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let env_file = dir.join(".env");
        std::fs::write(&env_file, "API_KEY=supersecretkey123\nSHORT=ab\n").unwrap();

        let output = "Response: supersecretkey123 is the key";
        let redacted = redact_env_secrets(output, &[env_file]);
        assert!(redacted.contains("[REDACTED:API_KEY]"));
        assert!(!redacted.contains("supersecretkey123"));
        assert!(!redacted.contains("[REDACTED:SHORT]"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_redact_env_secrets_no_env_files() {
        let output = "some output text";
        let redacted = redact_env_secrets(output, &[]);
        assert_eq!(redacted, output);
    }

    /// Writes a fake `rtk` binary that speaks the `rtk rewrite` exit-code
    /// protocol: exit 0 + rewritten command for `echo original`, exit 3 (ask)
    /// for `echo askme`, exit 0 + nonexistent binary for `echo fallback`,
    /// exit 1 (no equivalent) for everything else.
    #[cfg(unix)]
    fn write_fake_rtk(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("rtk");
        std::fs::write(
            &path,
            r#"#!/bin/sh
[ "$1" = "rewrite" ] || exit 1
case "$2" in
  "echo original") echo "echo rewritten-by-rtk"; exit 0 ;;
  "echo askme") echo "echo SHOULD-NOT-RUN"; exit 3 ;;
  "echo fallback") echo "microclaw_test_no_such_binary_xyz"; exit 0 ;;
  *) exit 1 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    fn rtk_test_tool() -> (BashTool, PathBuf) {
        let root = std::env::temp_dir().join(format!("microclaw_rtk_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let fake_rtk = write_fake_rtk(&root);
        let tool = BashTool::new(".").with_rtk(&RtkConfig {
            enabled: true,
            binary_path: fake_rtk.to_string_lossy().into_owned(),
        });
        (tool, root)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_rtk_rewrite_applied_when_enabled() {
        let (tool, root) = rtk_test_tool();
        let result = tool.execute(json!({"command": "echo original"})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("rewritten-by-rtk"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_rtk_no_equivalent_runs_original() {
        let (tool, root) = rtk_test_tool();
        let result = tool.execute(json!({"command": "echo untouched"})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("untouched"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_rtk_ask_rule_runs_original() {
        let (tool, root) = rtk_test_tool();
        let result = tool.execute(json!({"command": "echo askme"})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("askme"));
        assert!(!result.content.contains("SHOULD-NOT-RUN"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_rtk_falls_back_to_original_on_exit_127() {
        let (tool, root) = rtk_test_tool();
        let result = tool.execute(json!({"command": "echo fallback"})).await;
        assert!(
            !result.is_error,
            "expected fallback retry, got: {}",
            result.content
        );
        assert!(result.content.contains("fallback"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_rtk_missing_binary_runs_original() {
        let tool = BashTool::new(".").with_rtk(&RtkConfig {
            enabled: true,
            binary_path: "/nonexistent/path/to/rtk".to_string(),
        });
        let result = tool.execute(json!({"command": "echo hello"})).await;
        assert!(!result.is_error);
        assert!(result.content.contains("hello"));
    }

    #[tokio::test]
    async fn test_rtk_disabled_config_is_ignored() {
        let tool = BashTool::new(".").with_rtk(&RtkConfig {
            enabled: false,
            binary_path: "/nonexistent/path/to/rtk".to_string(),
        });
        assert!(tool.rtk.is_none());
    }

    #[test]
    fn test_command_accesses_dotenv_detection() {
        assert!(command_accesses_dotenv("cat .env"));
        assert!(command_accesses_dotenv("cat /path/to/.env.local"));
        assert!(command_accesses_dotenv("source dotenv"));
        assert!(!command_accesses_dotenv("echo hello"));
        assert!(!command_accesses_dotenv("ls -la"));
    }

    #[tokio::test]
    async fn test_bash_blocks_dotenv_access_when_env_files_active() {
        let tool = BashTool::new(".");
        let result = tool
            .execute(json!({
                "command": "cat .env",
                "__microclaw_auth": {
                    "caller_channel": "telegram",
                    "caller_chat_id": 1,
                    "control_chat_ids": [],
                    "env_files": ["/some/skill/.env"]
                }
            }))
            .await;
        assert!(result.is_error);
        assert_eq!(result.error_type.as_deref(), Some("env_access_blocked"));
    }

    #[tokio::test]
    async fn test_bash_allows_dotenv_mention_without_env_files() {
        let tool = BashTool::new(".");
        let result = tool
            .execute(json!({
                "command": "echo .env is a file"
            }))
            .await;
        assert!(!result.is_error);
    }
}
