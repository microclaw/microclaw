use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use agent_client_protocol::{
    self as acp, Agent as _, Client, ClientCapabilities, ClientSideConnection,
    FileSystemCapabilities, InitializeRequest, ProtocolVersion, RequestPermissionOutcome,
    SelectedPermissionOutcome,
};
use async_trait::async_trait;
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

use crate::engine::config::{Config, ResolvedSubagentAcpTargetConfig};
use crate::engine::internal::storage::db::{call_blocking, Database};
use crate::engine::tools::{resolve_tool_working_dir, ToolAuthContext};
use crate::protocol::text::floor_char_boundary;

const ACP_RUNTIME_PROVIDER: &str = "acp";
const ACP_AGENT_STDERR_LIMIT_BYTES: usize = 16 * 1024;
const ACP_TERMINAL_OUTPUT_LIMIT_BYTES: usize = 256 * 1024;
const ACP_CANCEL_POLL_MS: u64 = 350;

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
    /// Worktree, read-only run, session to resume.
    pub options: crate::engine::agent_workspace::AcpRunOptions,
}

#[derive(Default)]
struct RetainedText {
    text: String,
    truncated: bool,
}

#[derive(Default)]
struct TranscriptState {
    message_text: String,
    notes: Vec<String>,
}

struct TerminalSession {
    child: Mutex<tokio::process::Child>,
    /// The terminal command and whatever it started; killed with it.
    tree: std::sync::Mutex<crate::engine::process_tree::ProcessTree>,
    output: Arc<Mutex<RetainedText>>,
    exit_status: Mutex<Option<acp::TerminalExitStatus>>,
}

impl TerminalSession {
    async fn output_response(&self) -> Result<acp::TerminalOutputResponse, acp::Error> {
        let exit_status = self.try_refresh_exit_status().await?;
        let output = self.output.lock().await;
        Ok(
            acp::TerminalOutputResponse::new(output.text.clone(), output.truncated)
                .exit_status(exit_status),
        )
    }

    async fn try_refresh_exit_status(&self) -> Result<Option<acp::TerminalExitStatus>, acp::Error> {
        if let Some(existing) = self.exit_status.lock().await.clone() {
            return Ok(Some(existing));
        }
        let maybe_status = {
            let mut child = self.child.lock().await;
            child.try_wait().map_err(internal_error)?
        };
        if let Some(status) = maybe_status {
            let mapped = map_exit_status(status);
            *self.exit_status.lock().await = Some(mapped.clone());
            Ok(Some(mapped))
        } else {
            Ok(None)
        }
    }

    async fn wait_for_exit(&self) -> Result<acp::WaitForTerminalExitResponse, acp::Error> {
        if let Some(existing) = self.exit_status.lock().await.clone() {
            return Ok(acp::WaitForTerminalExitResponse::new(existing));
        }
        let status = {
            let mut child = self.child.lock().await;
            child.wait().await.map_err(internal_error)?
        };
        let mapped = map_exit_status(status);
        *self.exit_status.lock().await = Some(mapped.clone());
        Ok(acp::WaitForTerminalExitResponse::new(mapped))
    }

    async fn kill(&self) -> Result<(), acp::Error> {
        if self.exit_status.lock().await.is_some() {
            return Ok(());
        }
        let status = {
            let mut child = self.child.lock().await;
            let _ = child.start_kill();
            self.tree.lock().unwrap_or_else(|e| e.into_inner()).kill();
            child.wait().await.map_err(internal_error)?
        };
        *self.exit_status.lock().await = Some(map_exit_status(status));
        Ok(())
    }
}

#[derive(Clone)]
struct AcpSessionClient {
    working_dir: PathBuf,
    auto_approve: bool,
    db: Arc<Database>,
    run_id: String,
    transcript: Arc<Mutex<TranscriptState>>,
    terminals: Arc<Mutex<HashMap<String, Arc<TerminalSession>>>>,
    progress: crate::engine::alerts::ProgressStamp,
    /// Where permission requests go when `auto_approve` is off.
    ask: Option<AskChat>,
    /// A review run: refuse every permission request and client file write.
    read_only: bool,
    /// While an old session is being loaded the agent replays its history;
    /// none of that belongs in this run's transcript.
    muted: Arc<AtomicBool>,
}

/// The chat that answers an ACP agent's permission requests.
#[derive(Clone)]
struct AskChat {
    chat_id: i64,
    caller_channel: String,
    agent: String,
}

impl AcpSessionClient {
    fn new(working_dir: PathBuf, auto_approve: bool, db: Arc<Database>, run_id: String) -> Self {
        Self {
            working_dir,
            auto_approve,
            db,
            run_id,
            transcript: Arc::new(Mutex::new(TranscriptState::default())),
            terminals: Arc::new(Mutex::new(HashMap::new())),
            progress: crate::engine::alerts::ProgressStamp::new(),
            ask: None,
            read_only: false,
            muted: Arc::new(AtomicBool::new(false)),
        }
    }

    fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// What the agent is doing now, for `/agents` and `subagents_info`.
    async fn note_progress(&self, text: String) {
        let db = self.db.clone();
        let run_id = self.run_id.clone();
        let _ = call_blocking(db, move |db| db.record_subagent_progress(&run_id, &text)).await;
    }

    fn with_ask(mut self, chat_id: i64, caller_channel: &str, agent: &str) -> Self {
        self.ask = Some(AskChat {
            chat_id,
            caller_channel: caller_channel.to_string(),
            agent: agent.to_string(),
        });
        self
    }

    fn with_progress(mut self, progress: crate::engine::alerts::ProgressStamp) -> Self {
        self.progress = progress;
        self
    }

    async fn final_text(&self) -> String {
        let transcript = self.transcript.lock().await;
        if transcript.message_text.trim().is_empty() {
            transcript.notes.join("\n")
        } else if transcript.notes.is_empty() {
            transcript.message_text.clone()
        } else {
            format!(
                "{}\n\n{}",
                transcript.message_text,
                transcript.notes.join("\n")
            )
        }
    }

    async fn kill_all_terminals(&self) {
        let sessions = {
            let guard = self.terminals.lock().await;
            guard.values().cloned().collect::<Vec<_>>()
        };
        for session in sessions {
            let _ = session.kill().await;
        }
    }

    async fn append_note(&self, note: String) {
        if note.trim().is_empty() {
            return;
        }
        self.transcript.lock().await.notes.push(note);
    }

    async fn log_event(&self, event_type: &str, detail: Option<String>) {
        let db = self.db.clone();
        let run_id = self.run_id.clone();
        let event_type = event_type.to_string();
        let _ = call_blocking(db, move |db| {
            db.append_subagent_event(&run_id, &event_type, detail.as_deref())
        })
        .await;
    }
}

#[async_trait(?Send)]
impl Client for AcpSessionClient {
    async fn request_permission(
        &self,
        args: acp::RequestPermissionRequest,
    ) -> Result<acp::RequestPermissionResponse, acp::Error> {
        let title = args
            .tool_call
            .fields
            .title
            .clone()
            .unwrap_or_else(|| "ACP tool call".to_string());
        self.append_note(format!("[acp] permission requested: {title}"))
            .await;
        self.log_event("acp_permission_requested", Some(format!("title={title}")))
            .await;

        let reject = args.options.iter().find(|opt| {
            matches!(
                opt.kind,
                acp::PermissionOptionKind::RejectOnce | acp::PermissionOptionKind::RejectAlways
            )
        });
        let preferred = if self.read_only {
            self.log_event(
                "acp_permission_refused",
                Some(format!("read-only run: {title}")),
            )
            .await;
            reject
        } else if self.auto_approve {
            args.options
                .iter()
                .find(|opt| {
                    matches!(
                        opt.kind,
                        acp::PermissionOptionKind::AllowOnce
                            | acp::PermissionOptionKind::AllowAlways
                    )
                })
                .or_else(|| args.options.first())
        } else if let Some(ask) = self.ask.clone() {
            // Ask the chat; the stall watch waits with us.
            let _hold = self.progress.hold();
            let options = args
                .options
                .iter()
                .map(|opt| crate::engine::external_approvals::ApprovalOption {
                    id: opt.option_id.0.to_string(),
                    label: opt.name.clone(),
                    allows: matches!(
                        opt.kind,
                        acp::PermissionOptionKind::AllowOnce
                            | acp::PermissionOptionKind::AllowAlways
                    ),
                })
                .collect();
            let chosen = crate::engine::external_approvals::request(
                self.db.clone(),
                ask.chat_id,
                &ask.caller_channel,
                Some(&self.run_id),
                &ask.agent,
                &title,
                options,
                crate::engine::external_approvals::DEFAULT_TTL,
            )
            .await;
            self.log_event(
                "acp_permission_answered",
                Some(format!("choice={}", chosen.as_deref().unwrap_or("denied"))),
            )
            .await;
            match chosen {
                Some(id) => args.options.iter().find(|opt| *opt.option_id.0 == *id),
                None => reject,
            }
        } else {
            reject
        };

        let Some(selected) = preferred else {
            return Ok(acp::RequestPermissionResponse::new(
                RequestPermissionOutcome::Cancelled,
            ));
        };
        self.log_event(
            "acp_permission_selected",
            Some(format!("option_id={}", selected.option_id.0)),
        )
        .await;

        Ok(acp::RequestPermissionResponse::new(
            RequestPermissionOutcome::Selected(SelectedPermissionOutcome::new(
                selected.option_id.clone(),
            )),
        ))
    }

    async fn session_notification(&self, args: acp::SessionNotification) -> Result<(), acp::Error> {
        self.progress.touch();
        if self.muted.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        match args.update {
            acp::SessionUpdate::AgentMessageChunk(chunk) => {
                if let acp::ContentBlock::Text(text) = chunk.content {
                    self.transcript
                        .lock()
                        .await
                        .message_text
                        .push_str(&text.text);
                }
            }
            acp::SessionUpdate::ToolCall(tool_call) => {
                let title = if tool_call.title.trim().is_empty() {
                    format!("{:?}", tool_call.kind)
                } else {
                    tool_call.title
                };
                self.append_note(format!("[acp] tool call: {title}")).await;
                self.log_event("acp_tool_call", Some(format!("title={title}")))
                    .await;
                self.note_progress(
                    title
                        .lines()
                        .next()
                        .unwrap_or("")
                        .chars()
                        .take(160)
                        .collect(),
                )
                .await;
            }
            acp::SessionUpdate::ToolCallUpdate(update) => {
                let title = update
                    .fields
                    .title
                    .clone()
                    .unwrap_or_else(|| update.tool_call_id.0.to_string());
                // The first notice of a tool call often has a placeholder
                // title ("Terminal"); the update carries the real one.
                if let Some(real) = update.fields.title.clone().filter(|t| !t.trim().is_empty()) {
                    self.note_progress(
                        real.lines()
                            .next()
                            .unwrap_or("")
                            .chars()
                            .take(160)
                            .collect(),
                    )
                    .await;
                }
                if let Some(status) = update.fields.status {
                    self.append_note(format!("[acp] tool update: {title} ({status:?})"))
                        .await;
                    self.log_event(
                        "acp_tool_update",
                        Some(format!("title={title} status={status:?}")),
                    )
                    .await;
                }
            }
            acp::SessionUpdate::Plan(plan) if !plan.entries.is_empty() => {
                let items = plan
                    .entries
                    .iter()
                    .map(|entry| entry.content.as_str())
                    .collect::<Vec<_>>()
                    .join(" | ");
                self.append_note(format!("[acp] plan: {items}")).await;
                self.log_event("acp_plan", Some(items)).await;
                // The step in progress, as "(2/5) …".
                let total = plan.entries.len();
                if let Some((index, entry)) = plan
                    .entries
                    .iter()
                    .enumerate()
                    .find(|(_, e)| matches!(e.status, acp::PlanEntryStatus::InProgress))
                {
                    self.note_progress(format!("({}/{total}) {}", index + 1, entry.content))
                        .await;
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn write_text_file(
        &self,
        args: acp::WriteTextFileRequest,
    ) -> Result<acp::WriteTextFileResponse, acp::Error> {
        if self.read_only {
            self.log_event(
                "acp_write_refused",
                Some(format!("read-only run: {}", args.path.display())),
            )
            .await;
            return Err(acp::Error::invalid_params().data(json!("this is a read-only run")));
        }
        let path = resolve_client_path(&self.working_dir, &args.path)?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(internal_error)?;
        }
        tokio::fs::write(path, args.content)
            .await
            .map_err(internal_error)?;
        self.log_event(
            "acp_write_text_file",
            Some(format!("path={}", args.path.display())),
        )
        .await;
        Ok(acp::WriteTextFileResponse::new())
    }

    async fn read_text_file(
        &self,
        args: acp::ReadTextFileRequest,
    ) -> Result<acp::ReadTextFileResponse, acp::Error> {
        let path = resolve_client_path(&self.working_dir, &args.path)?;
        let content = tokio::fs::read_to_string(path)
            .await
            .map_err(internal_error)?;
        let selected = slice_lines(&content, args.line, args.limit);
        self.log_event(
            "acp_read_text_file",
            Some(format!("path={}", args.path.display())),
        )
        .await;
        Ok(acp::ReadTextFileResponse::new(selected))
    }

    async fn create_terminal(
        &self,
        args: acp::CreateTerminalRequest,
    ) -> Result<acp::CreateTerminalResponse, acp::Error> {
        let cwd = match args.cwd {
            Some(path) => resolve_client_path(&self.working_dir, &path)?,
            None => self.working_dir.clone(),
        };
        let terminal_id = format!("acp-term-{}", uuid::Uuid::new_v4());
        let output_limit = args
            .output_byte_limit
            .map(|value| value as usize)
            .unwrap_or(ACP_TERMINAL_OUTPUT_LIMIT_BYTES)
            .clamp(1024, ACP_TERMINAL_OUTPUT_LIMIT_BYTES);
        let mut cmd = tokio::process::Command::new(&args.command);
        cmd.args(&args.args)
            .current_dir(&cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for env in args.env {
            cmd.env(env.name, env.value);
        }
        crate::engine::process_tree::prepare(&mut cmd);
        let mut child = cmd.spawn().map_err(internal_error)?;
        let tree = crate::engine::process_tree::ProcessTree::attach(&child);
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let session = Arc::new(TerminalSession {
            child: Mutex::new(child),
            tree: std::sync::Mutex::new(tree),
            output: Arc::new(Mutex::new(RetainedText::default())),
            exit_status: Mutex::new(None),
        });

        if let Some(stdout) = stdout {
            tokio::spawn(read_pipe_into_output(
                stdout,
                session.output.clone(),
                output_limit,
            ));
        }
        if let Some(stderr) = stderr {
            tokio::spawn(read_pipe_into_output(
                stderr,
                session.output.clone(),
                output_limit,
            ));
        }

        self.terminals
            .lock()
            .await
            .insert(terminal_id.clone(), session);
        self.log_event(
            "acp_create_terminal",
            Some(format!("command={} cwd={}", args.command, cwd.display())),
        )
        .await;
        Ok(acp::CreateTerminalResponse::new(terminal_id))
    }

    async fn terminal_output(
        &self,
        args: acp::TerminalOutputRequest,
    ) -> Result<acp::TerminalOutputResponse, acp::Error> {
        let session = self
            .terminals
            .lock()
            .await
            .get(args.terminal_id.0.as_ref())
            .cloned()
            .ok_or_else(acp::Error::invalid_params)?;
        session.output_response().await
    }

    async fn release_terminal(
        &self,
        args: acp::ReleaseTerminalRequest,
    ) -> Result<acp::ReleaseTerminalResponse, acp::Error> {
        if let Some(session) = self
            .terminals
            .lock()
            .await
            .remove(args.terminal_id.0.as_ref())
        {
            let _ = session.kill().await;
        }
        self.log_event(
            "acp_release_terminal",
            Some(format!("terminal_id={}", args.terminal_id.0)),
        )
        .await;
        Ok(acp::ReleaseTerminalResponse::new())
    }

    async fn wait_for_terminal_exit(
        &self,
        args: acp::WaitForTerminalExitRequest,
    ) -> Result<acp::WaitForTerminalExitResponse, acp::Error> {
        let session = self
            .terminals
            .lock()
            .await
            .get(args.terminal_id.0.as_ref())
            .cloned()
            .ok_or_else(acp::Error::invalid_params)?;
        let response = session.wait_for_exit().await?;
        self.log_event(
            "acp_wait_terminal_exit",
            Some(format!("terminal_id={}", args.terminal_id.0)),
        )
        .await;
        Ok(response)
    }

    async fn kill_terminal(
        &self,
        args: acp::KillTerminalRequest,
    ) -> Result<acp::KillTerminalResponse, acp::Error> {
        let session = self
            .terminals
            .lock()
            .await
            .get(args.terminal_id.0.as_ref())
            .cloned()
            .ok_or_else(acp::Error::invalid_params)?;
        session.kill().await?;
        self.log_event(
            "acp_kill_terminal",
            Some(format!("terminal_id={}", args.terminal_id.0)),
        )
        .await;
        Ok(acp::KillTerminalResponse::new())
    }
}

pub async fn run_acp_subagent_task(
    params: AcpSubagentTaskParams,
) -> Result<(String, String, i64, i64), String> {
    tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("Failed creating ACP runtime: {e}"))?;
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(run_acp_subagent_task_inner(params)))
    })
    .await
    .map_err(|e| format!("ACP runtime join failed: {e}"))?
}

/// The agent's command under the OS sandbox (`targets.<name>.sandbox`):
/// the `sandbox.*` policy with network allowed (the agent calls its own
/// model API). Variables set in the target's `env` are passed; inherited
/// credential-like ones are withheld as for shell commands.
fn sandboxed_agent_command(
    config: &Config,
    command: &str,
    args: &[String],
    working_dir: &std::path::Path,
) -> Result<tokio::process::Command, String> {
    use crate::engine::internal::tool_runtime::command_runner::{build_command, CommandSpec};
    use crate::engine::internal::tool_runtime::local_sandbox::{detect, wrap, LocalPolicy};
    let kind = detect().ok_or_else(|| {
        "ACP target has `sandbox: true` but this machine has no OS sandbox \
         (Seatbelt, bubblewrap or Landlock); refusing to run it unsandboxed"
            .to_string()
    })?;
    let mut extra: Vec<PathBuf> = config
        .sandbox
        .writable_roots
        .iter()
        .map(|p| PathBuf::from(shellexpand::tilde(p).into_owned()))
        .collect();
    // In a git worktree the commit data lives in the main repository's
    // `.git`; without it the agent could edit but not commit.
    if let Ok(output) = std::process::Command::new("git")
        .arg("-C")
        .arg(working_dir)
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .output()
    {
        let git_dir = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if output.status.success() && !git_dir.is_empty() {
            extra.push(PathBuf::from(git_dir));
        }
    }
    let policy = LocalPolicy::for_workspace(working_dir, &extra, true)
        .with_env_allowlist(&config.sandbox.credential_env_allowlist);
    let spec = CommandSpec {
        program: command.to_string(),
        args: args.to_vec(),
        landlock: None,
        mxc: None,
        env_filter: None,
    };
    Ok(build_command(
        &wrap(kind, &policy, &spec, working_dir),
        Some(working_dir),
    ))
}

async fn run_acp_subagent_task_inner(
    params: AcpSubagentTaskParams,
) -> Result<(String, String, i64, i64), String> {
    let working_dir = match params.options.working_dir.clone() {
        Some(dir) => dir,
        None => resolve_session_working_dir(&params.config, &params.auth_context)
            .map_err(|e| format!("Failed resolving ACP working directory: {e}"))?,
    };
    tokio::fs::create_dir_all(&working_dir)
        .await
        .map_err(|e| format!("Failed creating ACP working directory: {e}"))?;

    let command = params.target.command.clone();
    if command.trim().is_empty() {
        return Err("ACP runtime target command is empty".into());
    }

    let mut child = if params.target.sandbox {
        sandboxed_agent_command(&params.config, &command, &params.target.args, &working_dir)?
    } else {
        let mut cmd = tokio::process::Command::new(&command);
        cmd.args(&params.target.args);
        cmd
    };
    child
        .current_dir(&working_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env("MICROCLAW_SUBAGENT_RUN_ID", &params.run_id)
        .env(
            "MICROCLAW_SUBAGENT_CHAT_ID",
            params.auth_context.caller_chat_id.to_string(),
        )
        .env(
            "MICROCLAW_SUBAGENT_WORKDIR",
            working_dir.display().to_string(),
        );
    if let Some(target_name) = params.target.name.as_deref() {
        child.env("MICROCLAW_SUBAGENT_RUNTIME_TARGET", target_name);
    }
    for (key, value) in &params.target.env {
        child.env(key, value);
    }

    crate::engine::process_tree::prepare(&mut child);
    let mut child = child
        .spawn()
        .map_err(|e| format!("Failed spawning ACP agent command '{command}': {e}"))?;
    // Kills the agent's own children (shells, test runners, language
    // servers) on every way out of this function.
    let _process_tree = crate::engine::process_tree::ProcessTree::attach(&child);
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "ACP agent stdin pipe unavailable".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "ACP agent stdout pipe unavailable".to_string())?;
    let stderr = child.stderr.take();
    let stderr_capture = Arc::new(Mutex::new(RetainedText::default()));
    if let Some(stderr) = stderr {
        tokio::spawn(read_pipe_into_output(
            stderr,
            stderr_capture.clone(),
            ACP_AGENT_STDERR_LIMIT_BYTES,
        ));
    }

    let client = Arc::new(
        AcpSessionClient::new(
            working_dir.clone(),
            params.target.auto_approve,
            params.db.clone(),
            params.run_id.clone(),
        )
        .with_progress(params.progress.clone())
        .with_ask(
            params.auth_context.caller_chat_id,
            &params.auth_context.caller_channel,
            params.target.name.as_deref().unwrap_or("external agent"),
        )
        .read_only(params.options.read_only),
    );
    let prompt_text = if params.context.is_empty() {
        params.task.clone()
    } else {
        format!("Context: {}\n\nTask: {}", params.context, params.task)
    };

    let db = params.db.clone();
    let run_id = params.run_id.clone();
    let local_cancel = params.local_cancel.clone();
    let (conn, handle_io) = ClientSideConnection::new(
        client.clone(),
        stdin.compat_write(),
        stdout.compat(),
        |fut| {
            tokio::task::spawn_local(fut);
        },
    );
    let io_handle = tokio::task::spawn_local(handle_io);

    let init = conn
        .initialize(
            InitializeRequest::new(ProtocolVersion::V1)
                .client_info(
                    acp::Implementation::new("microclaw-acp-client", env!("CARGO_PKG_VERSION"))
                        .title("MicroClaw ACP Client"),
                )
                .client_capabilities(
                    ClientCapabilities::new()
                        .fs(FileSystemCapabilities::new()
                            .read_text_file(true)
                            .write_text_file(!params.options.read_only))
                        .terminal(true),
                ),
        )
        .await
        .map_err(|e| format!("ACP initialize failed: {e}"))?;

    // A new session, or the one a restart cut off.
    let (session_id, modes, resumed) = match params.options.resume_session.as_deref() {
        Some(old) => {
            let old_id = acp::SessionId::new(old.to_string());
            let caps = &init.agent_capabilities;
            if caps.session_capabilities.resume.is_some() {
                let resumed = conn
                    .resume_session(acp::ResumeSessionRequest::new(
                        old_id.clone(),
                        working_dir.clone(),
                    ))
                    .await
                    .map_err(|e| format!("ACP resume_session failed: {e}"))?;
                (old_id, resumed.modes, true)
            } else if caps.load_session {
                client
                    .muted
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                let loaded = conn
                    .load_session(acp::LoadSessionRequest::new(
                        old_id.clone(),
                        working_dir.clone(),
                    ))
                    .await;
                client
                    .muted
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                let loaded = loaded.map_err(|e| format!("ACP load_session failed: {e}"))?;
                (old_id, loaded.modes, true)
            } else {
                return Err("this agent cannot resume a session".to_string());
            }
        }
        None => {
            let session = conn
                .new_session(acp::NewSessionRequest::new(working_dir.clone()))
                .await
                .map_err(|e| format!("ACP new_session failed: {e}"))?;
            (session.session_id, session.modes, false)
        }
    };
    {
        // Kept for resuming after a restart.
        let run_id = run_id.clone();
        let sid = session_id.0.to_string();
        let _ = call_blocking(db.clone(), move |db| {
            db.set_agent_workspace_session(&run_id, &sid)
        })
        .await;
    }

    // The agent's permission mode is ours to set: left alone, Claude Code
    // starts in `auto` and decides most writes itself, so the chat is never
    // asked.
    let wanted_mode = if params.options.read_only {
        params
            .target
            .read_only_mode
            .clone()
            .or_else(|| params.target.permission_mode.clone())
    } else {
        params.target.permission_mode.clone()
    };
    if let Some(mode) = wanted_mode
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        let (current, offered): (Option<String>, Vec<String>) = match &modes {
            Some(state) => (
                Some(state.current_mode_id.0.to_string()),
                state
                    .available_modes
                    .iter()
                    .map(|m| m.id.0.to_string())
                    .collect(),
            ),
            None => (None, Vec::new()),
        };
        // A resumed session may not list its modes again; a new one must.
        if !(offered.iter().any(|m| m == mode) || (resumed && modes.is_none())) {
            let _ = terminate_child_process(&mut child).await;
            io_handle.abort();
            return Err(format!(
                "ACP agent does not offer permission mode '{mode}' (it offers: {}); \
                 fix `permission_mode` on the target",
                if offered.is_empty() {
                    "none".to_string()
                } else {
                    offered.join(", ")
                }
            ));
        }
        if current.as_deref() != Some(mode) {
            if let Err(e) = conn
                .set_session_mode(acp::SetSessionModeRequest::new(
                    session_id.clone(),
                    acp::SessionModeId::new(mode.to_string()),
                ))
                .await
            {
                let _ = terminate_child_process(&mut child).await;
                io_handle.abort();
                return Err(format!("ACP set_session_mode('{mode}') failed: {e}"));
            }
        }
        client
            .log_event("acp_mode", Some(format!("mode={mode}")))
            .await;
    } else if params.options.read_only {
        let _ = terminate_child_process(&mut child).await;
        io_handle.abort();
        return Err(
            "a read-only run needs `read_only_mode` or `permission_mode` on the ACP target \
             (a mode in which the agent asks before it writes)"
                .to_string(),
        );
    }

    let mut steer = crate::engine::agent_workspace::open_steer_inbox(&run_id);
    let mut input_tokens = 0_i64;
    let mut output_tokens = 0_i64;
    let mut next_prompt = Some(if resumed {
        format!(
            "MicroClaw was restarted while you were working on this task, and your session \
             was resumed. Check what is already done in the working directory, then finish \
             the task.\n\nThe task:\n{prompt_text}"
        )
    } else {
        prompt_text
    });

    while let Some(text) = next_prompt.take() {
        let prompt_future = conn.prompt(acp::PromptRequest::new(
            session_id.clone(),
            vec![text.into()],
        ));
        tokio::pin!(prompt_future);
        let mut steered: Option<String> = None;
        loop {
            tokio::select! {
                prompt_result = &mut prompt_future => {
                    match prompt_result {
                        Ok(response) => {
                            if let Some(usage) = response.usage {
                                // Session totals, so the latest value wins.
                                // Cache reads are left out: a long session
                                // re-reads its whole context every step and
                                // they would dwarf the real work.
                                input_tokens = (usage.input_tokens
                                    + usage.cached_write_tokens.unwrap_or(0)) as i64;
                                output_tokens = usage.output_tokens as i64;
                            }
                        }
                        // A turn we cancelled to steer may end as an error.
                        Err(_) if steered.is_some() => {}
                        Err(e) => return Err(format!("ACP prompt failed: {e}")),
                    }
                    break;
                }
                Some(message) = steer.messages.recv(), if steered.is_none() => {
                    // Stop the current turn; the session keeps its context
                    // and the instruction becomes the next prompt.
                    client
                        .log_event("acp_steer", Some(message.chars().take(200).collect()))
                        .await;
                    // A request the agent is waiting on is no longer the
                    // question.
                    crate::engine::external_approvals::withdraw_for_run(db.clone(), &run_id)
                        .await;
                    let _ = conn.cancel(acp::CancelNotification::new(session_id.clone())).await;
                    steered = Some(message);
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(ACP_CANCEL_POLL_MS)) => {
                    if crate::engine::tools::subagents::is_cancelled(db.clone(), &run_id, &local_cancel).await? {
                        let _ = conn.cancel(acp::CancelNotification::new(session_id.clone())).await;
                        client.kill_all_terminals().await;
                        let _ = terminate_child_process(&mut child).await;
                        io_handle.abort();
                        return Err("cancelled".to_string());
                    }
                }
            }
        }
        if let Some(message) = steered {
            next_prompt = Some(format!(
                "New instruction from the person you work for (your previous turn was \
                 interrupted to deliver it; keep the work you have done):\n\n{message}"
            ));
        }
    }
    drop(steer);

    client.kill_all_terminals().await;
    let _ = terminate_child_process(&mut child).await;
    io_handle.abort();

    let source = client.final_text().await;
    let stderr_text = stderr_capture.lock().await.text.clone();
    if source.trim().is_empty() && !stderr_text.trim().is_empty() {
        return Err(format!(
            "ACP agent produced no response. stderr:\n{stderr_text}"
        ));
    }
    let source = if source.trim().is_empty() {
        "(sub-agent produced no output)".to_string()
    } else {
        source
    };
    let (final_text, artifact_json) =
        crate::engine::tools::subagents::normalize_subagent_artifact_payload(&source);
    Ok((final_text, artifact_json, input_tokens, output_tokens))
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

fn resolve_session_working_dir(
    config: &Config,
    auth_context: &ToolAuthContext,
) -> Result<PathBuf, std::io::Error> {
    let input = json!({
        "__microclaw_auth": {
            "caller_channel": auth_context.caller_channel,
            "caller_chat_id": auth_context.caller_chat_id,
            "control_chat_ids": auth_context.control_chat_ids,
            "env_files": auth_context.env_files,
        }
    });
    let path = resolve_tool_working_dir(
        Path::new(&config.working_dir),
        config.working_dir_isolation,
        &input,
    );
    std::fs::create_dir_all(&path)?;
    Ok(path)
}

fn resolve_client_path(root: &Path, requested: &Path) -> Result<PathBuf, acp::Error> {
    let raw_root = normalize_path(root);
    let root = std::fs::canonicalize(root).map_err(internal_error)?;
    let requested = normalize_path(requested);
    let candidate = if requested.is_absolute() {
        if let Ok(relative) = requested.strip_prefix(&root) {
            root.join(relative)
        } else if let Ok(relative) = requested.strip_prefix(&raw_root) {
            root.join(relative)
        } else {
            return Err(acp::Error::invalid_params());
        }
    } else {
        root.join(requested)
    };
    let resolved = std::fs::canonicalize(&candidate).unwrap_or_else(|_| normalize_path(&candidate));
    if !resolved.starts_with(&root) {
        return Err(acp::Error::invalid_params());
    }
    let path_str = resolved.to_string_lossy().to_string();
    if let Err(msg) = crate::engine::internal::tool_runtime::path_guard::check_path(&path_str) {
        let mut err = acp::Error::invalid_request();
        err.message = msg;
        return Err(err);
    }
    Ok(resolved)
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            std::path::Component::RootDir => normalized.push(Path::new("/")),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::Normal(part) => normalized.push(part),
        }
    }
    normalized
}

fn slice_lines(content: &str, line: Option<u32>, limit: Option<u32>) -> String {
    let lines: Vec<&str> = content.lines().collect();
    let start = line.unwrap_or(1).saturating_sub(1) as usize;
    let max = limit.unwrap_or(lines.len() as u32).max(1) as usize;
    let end = (start + max).min(lines.len());
    lines[start.min(lines.len())..end].join("\n")
}

async fn read_pipe_into_output<R>(mut reader: R, output: Arc<Mutex<RetainedText>>, limit: usize)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buf = [0_u8; 4096];
    loop {
        let read = match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        let chunk = String::from_utf8_lossy(&buf[..read]).into_owned();
        let mut retained = output.lock().await;
        retained.text.push_str(&chunk);
        truncate_retained_text(&mut retained, limit);
    }
}

fn truncate_retained_text(output: &mut RetainedText, limit: usize) {
    if output.text.len() <= limit {
        return;
    }
    output.truncated = true;
    let overflow = output.text.len().saturating_sub(limit);
    let boundary = floor_char_boundary(&output.text, overflow);
    output.text.replace_range(..boundary, "");
}

fn map_exit_status(status: std::process::ExitStatus) -> acp::TerminalExitStatus {
    #[cfg(unix)]
    let mapped = {
        use std::os::unix::process::ExitStatusExt;
        acp::TerminalExitStatus::new().signal(status.signal().map(|signal| signal.to_string()))
    };
    #[cfg(not(unix))]
    let mapped = acp::TerminalExitStatus::new();
    mapped.exit_code(status.code().map(|code| code as u32))
}

async fn terminate_child_process(child: &mut tokio::process::Child) -> Result<(), std::io::Error> {
    match child.try_wait()? {
        Some(_) => Ok(()),
        None => {
            let _ = child.start_kill();
            let _ = child.wait().await?;
            Ok(())
        }
    }
}

fn internal_error(err: impl std::fmt::Display) -> acp::Error {
    let mut error = acp::Error::internal_error();
    error.message = err.to_string();
    error
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> Arc<Database> {
        let dir = std::env::temp_dir().join(format!(
            "microclaw_acp_subagent_test_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Arc::new(Database::new(dir.to_str().unwrap()).unwrap())
    }

    #[cfg(unix)]
    fn test_terminal_command() -> (&'static str, Vec<String>) {
        ("/bin/sh", vec!["-c".into(), "printf 'hello'".into()])
    }

    #[cfg(windows)]
    fn test_terminal_command() -> (&'static str, Vec<String>) {
        ("cmd.exe", vec!["/C".into(), "echo hello".into()])
    }

    #[tokio::test]
    async fn test_acp_client_read_write_stays_inside_workdir() {
        let root =
            std::env::temp_dir().join(format!("microclaw_acp_client_{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&root).await.unwrap();
        let client = AcpSessionClient::new(root.clone(), true, test_db(), "run-1".into());
        let session_id = acp::SessionId::new("test-session");

        client
            .write_text_file(acp::WriteTextFileRequest::new(
                session_id.clone(),
                root.join("notes/todo.txt"),
                "hello",
            ))
            .await
            .unwrap();
        let read = client
            .read_text_file(acp::ReadTextFileRequest::new(
                session_id.clone(),
                root.join("notes/todo.txt"),
            ))
            .await
            .unwrap();
        assert_eq!(read.content, "hello");

        let err = client
            .read_text_file(acp::ReadTextFileRequest::new(
                session_id,
                PathBuf::from("/etc/hosts"),
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code, acp::Error::invalid_params().code);
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[tokio::test]
    async fn test_acp_client_terminal_lifecycle() {
        let root =
            std::env::temp_dir().join(format!("microclaw_acp_term_{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&root).await.unwrap();
        let client = AcpSessionClient::new(root.clone(), true, test_db(), "run-2".into());
        let session_id = acp::SessionId::new("test-session");
        let (command, args) = test_terminal_command();

        let created = client
            .create_terminal(
                acp::CreateTerminalRequest::new(session_id.clone(), command).args(args),
            )
            .await
            .unwrap();
        let waited = client
            .wait_for_terminal_exit(acp::WaitForTerminalExitRequest::new(
                session_id.clone(),
                created.terminal_id.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(waited.exit_status.exit_code, Some(0));

        let output = client
            .terminal_output(acp::TerminalOutputRequest::new(
                session_id.clone(),
                created.terminal_id.clone(),
            ))
            .await
            .unwrap();
        assert!(output.output.contains("hello"));

        client
            .release_terminal(acp::ReleaseTerminalRequest::new(
                session_id,
                created.terminal_id,
            ))
            .await
            .unwrap();
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[tokio::test]
    async fn test_permission_auto_approve_prefers_allow() {
        let client = AcpSessionClient::new(std::env::temp_dir(), true, test_db(), "run-3".into());
        let session_id = acp::SessionId::new("test-session");
        let response = client
            .request_permission(acp::RequestPermissionRequest::new(
                session_id,
                acp::ToolCallUpdate::new(
                    "tool-1",
                    acp::ToolCallUpdateFields::new().title("Run terminal".to_string()),
                ),
                vec![
                    acp::PermissionOption::new(
                        "reject",
                        "Reject",
                        acp::PermissionOptionKind::RejectOnce,
                    ),
                    acp::PermissionOption::new(
                        "allow",
                        "Allow",
                        acp::PermissionOptionKind::AllowOnce,
                    ),
                ],
            ))
            .await
            .unwrap();
        let RequestPermissionOutcome::Selected(selected) = response.outcome else {
            panic!("expected selected permission outcome");
        };
        assert_eq!(selected.option_id.0.as_ref(), "allow");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_sandboxed_agent_writes_its_workspace_only() {
        if crate::engine::internal::tool_runtime::local_sandbox::detect().is_none() {
            return;
        }
        let ws = tempfile::tempdir().unwrap();
        let outside = std::env::var("HOME").unwrap() + "/.microclaw-acp-sandbox-probe";
        let _ = std::fs::remove_file(&outside);
        let script = format!("echo ok > inside.txt; echo no > {outside}");
        let mut cmd = sandboxed_agent_command(
            &Config::test_defaults(),
            "/bin/sh",
            &["-c".to_string(), script],
            ws.path(),
        )
        .unwrap();
        let _ = cmd.current_dir(ws.path()).status().await.unwrap();
        assert!(ws.path().join("inside.txt").exists());
        let escaped = std::path::Path::new(&outside).exists();
        let _ = std::fs::remove_file(&outside);
        assert!(!escaped, "the sandboxed agent wrote outside its workspace");
    }

    #[test]
    fn test_acp_runtime_provider_round_trips_target_name() {
        let provider = acp_runtime_provider(Some("worker"));
        assert_eq!(provider, "acp:worker");
        assert_eq!(
            acp_runtime_target_from_provider(&provider).as_deref(),
            Some("worker")
        );
        assert_eq!(acp_runtime_target_from_provider("acp"), None);
    }
}
