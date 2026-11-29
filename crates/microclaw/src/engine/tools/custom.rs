//! Adapter that runs an embedder's [`crate::tool::Tool`] as an engine tool.
//!
//! The adapter is where the guarantees of the public tool API are kept: arguments are
//! validated before the handler runs, handler errors and panics become tool errors, a time
//! limit is enforced, and the handler is stopped when the call is abandoned.

use std::sync::Arc;

use async_trait::async_trait;

use crate::engine::internal::storage::db::{call_blocking, Database};
use crate::engine::internal::tool_runtime::runtime::{auth_context_from_input, Tool, ToolResult};
use crate::protocol::llm_types::ToolDefinition;
use crate::protocol::run_protocol::SessionId;
use crate::tool::{validate_arguments, CancelFlag, ToolContext, ToolError, ToolOutput};

pub struct CustomToolAdapter {
    tool: crate::tool::Tool,
    db: Arc<Database>,
}

impl CustomToolAdapter {
    pub fn new(tool: crate::tool::Tool, db: Arc<Database>) -> Self {
        Self { tool, db }
    }

    /// The session name behind an engine chat id, for chats created by an embedded runtime.
    async fn session_id(&self, chat_id: i64) -> Option<SessionId> {
        let external = call_blocking(self.db.clone(), move |db| db.get_chat_external_id(chat_id))
            .await
            .ok()
            .flatten()?;
        external
            .strip_prefix("headless:")
            .map(|session| SessionId::new(session.to_string()))
    }
}

/// How long a handler may keep running after its call was abandoned or timed out.
const CANCEL_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Stops the handler task when the call is abandoned (run cancelled, turn dropped) or
/// times out: the cancellation flag is raised at once, and a handler that has not returned
/// after [`CANCEL_GRACE`] is aborted.
struct StopOnDrop {
    handle: Option<tokio::task::JoinHandle<Result<ToolOutput, ToolError>>>,
    cancel: Arc<CancelFlag>,
}

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        let Some(mut handle) = self.handle.take() else {
            return;
        };
        if handle.is_finished() {
            return;
        }
        self.cancel.cancel();
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    if tokio::time::timeout(CANCEL_GRACE, &mut handle)
                        .await
                        .is_err()
                    {
                        handle.abort();
                    }
                });
            }
            Err(_) => handle.abort(),
        }
    }
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "no message".to_string()
    }
}

#[async_trait]
impl Tool for CustomToolAdapter {
    fn name(&self) -> &str {
        &self.tool.name
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: self.tool.name.clone(),
            description: self.tool.description.clone(),
            input_schema: self.tool.parameters.clone(),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let name = self.tool.name.clone();
        let auth = auth_context_from_input(&input);
        let mut args = crate::engine::tool_gate::public_input(&input);
        if args.is_null() {
            args = serde_json::json!({});
        }
        if let Err(violation) = validate_arguments(&self.tool.parameters, &args) {
            return ToolResult::error(format!(
                "Invalid arguments for `{name}`: {violation}. Correct the arguments and call the tool again."
            ))
            .with_error_type("invalid_arguments");
        }

        let chat_id = auth.as_ref().map(|auth| auth.caller_chat_id).unwrap_or(0);
        let cancel = Arc::new(CancelFlag::default());
        let context = ToolContext {
            tool: name.clone(),
            session_id: self.session_id(chat_id).await,
            chat_id,
            caller_channel: auth
                .as_ref()
                .map(|auth| auth.caller_channel.clone())
                .unwrap_or_default(),
            principal: auth
                .as_ref()
                .map(|auth| auth.principal.clone())
                .unwrap_or_else(|| "main".to_string()),
            cancel: cancel.clone(),
        };

        // The handler runs in its own task so that a panic is contained in a `JoinError`.
        let handler = self.tool.handler.clone();
        let mut task = StopOnDrop {
            handle: Some(tokio::spawn(async move { handler(args, context).await })),
            cancel,
        };
        let handle = task
            .handle
            .as_mut()
            .expect("the handle is present until drop");
        let joined = match self.tool.timeout {
            Some(limit) => match tokio::time::timeout(limit, &mut *handle).await {
                Ok(joined) => joined,
                Err(_) => {
                    // `task` is dropped on return: the flag is raised and the handler is
                    // given the grace period.
                    return ToolResult::error(format!(
                        "Tool `{name}` did not finish within {} ms and was stopped.",
                        limit.as_millis()
                    ))
                    .with_error_type("tool_timeout");
                }
            },
            None => handle.await,
        };
        match joined {
            Ok(Ok(output)) => ToolResult::success(output.into_content()),
            Ok(Err(error)) => {
                ToolResult::error(error.message().to_string()).with_error_type("tool_error")
            }
            Err(join) if join.is_panic() => {
                let message = panic_message(join.into_panic());
                tracing::error!(tool = %name, %message, "custom tool handler panicked");
                ToolResult::error(format!(
                    "Tool `{name}` failed with an internal error ({message}). Do not retry it unchanged."
                ))
                .with_error_type("tool_panicked")
            }
            Err(_) => ToolResult::error(format!("Tool `{name}` was cancelled."))
                .with_error_type("tool_cancelled"),
        }
    }
}
