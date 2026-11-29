//! Test doubles for hosts that embed MicroClaw (feature `test-support`).
//!
//! [`ScriptedModel`] stands in for the model provider, so a host can test its tools, gates,
//! approval handling and UI event loop without network access or an API key:
//!
//! ```
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> microclaw::Result<()> {
//! use microclaw::testing::ScriptedModel;
//! use microclaw::{MicroClaw, Tool, ToolOutput};
//! use serde_json::json;
//!
//! let model = ScriptedModel::new()
//!     .tool_call("add", json!({"a": 2, "b": 3}))
//!     .reply("The sum is 5.");
//! let add = Tool::builder("add")
//!     .description("Add two integers.")
//!     .parameters(json!({
//!         "type": "object",
//!         "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}},
//!         "required": ["a", "b"]
//!     }))
//!     .handler(|args, _| async move {
//!         let sum = args["a"].as_i64().unwrap_or(0) + args["b"].as_i64().unwrap_or(0);
//!         Ok(ToolOutput::text(sum.to_string()))
//!     });
//! let microclaw = MicroClaw::builder()
//!     .provider("scripted")
//!     .model("scripted")
//!     .scripted_model(model.clone())
//!     .temporary_storage()
//!     .tool(add)
//!     .build()
//!     .await?;
//!
//! let result = microclaw.agent("calc").build()?.run("2 + 3?").result().await?;
//! assert_eq!(result.final_text, "The sum is 5.");
//! assert_eq!(model.tool_results()[0].content, "5");
//! # Ok(())
//! # }
//! ```

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::engine::llm::LlmProvider;
use crate::protocol::error::MicroClawError;
use crate::protocol::llm_types::{Message, MessagesResponse, ResponseContentBlock, ToolDefinition};

#[derive(Debug, Clone)]
enum Step {
    Reply(String),
    ToolCalls(Vec<(String, Value)>),
    Error(String),
    Hang,
}

#[derive(Debug, Default)]
struct Inner {
    steps: Mutex<VecDeque<Step>>,
    requests: Mutex<Vec<ModelRequest>>,
    calls: Mutex<u64>,
}

/// One request the engine sent to the model.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ModelRequest {
    /// The system prompt.
    pub system: String,
    /// The conversation, in the engine's provider-neutral JSON form: objects with a `role`
    /// and a `content` that is a string or a list of typed blocks (`text`, `image`,
    /// `tool_use`, `tool_result`).
    pub messages: Vec<Value>,
    /// Names of the tools offered with the request.
    pub tools: Vec<String>,
}

impl ModelRequest {
    /// `true` when the request offered the tool called `name`.
    pub fn offers_tool(&self, name: &str) -> bool {
        self.tools.iter().any(|tool| tool == name)
    }

    /// `true` when a message carries an image block.
    pub fn has_image(&self) -> bool {
        self.blocks().any(|block| block["type"] == "image")
    }

    /// The tool results in the conversation, oldest first.
    pub fn tool_results(&self) -> Vec<ToolResultSeen> {
        self.blocks()
            .filter(|block| block["type"] == "tool_result")
            .map(|block| ToolResultSeen {
                tool_use_id: block["tool_use_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                content: block["content"].as_str().unwrap_or_default().to_string(),
                is_error: block["is_error"].as_bool().unwrap_or(false),
            })
            .collect()
    }

    /// All text of the conversation (message strings and `text` blocks), joined by newlines.
    pub fn text(&self) -> String {
        let mut parts = Vec::new();
        for message in &self.messages {
            match &message["content"] {
                Value::String(text) => parts.push(text.clone()),
                Value::Array(blocks) => {
                    for block in blocks {
                        if let Some(text) = block["text"].as_str() {
                            parts.push(text.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        parts.join("\n")
    }

    fn blocks(&self) -> impl Iterator<Item = &Value> {
        self.messages
            .iter()
            .filter_map(|message| message["content"].as_array())
            .flatten()
    }
}

/// A tool result as the model saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ToolResultSeen {
    /// Id of the tool call it answers (`call-1`, `call-2`, … for scripted calls).
    pub tool_use_id: String,
    /// The text the model received.
    pub content: String,
    /// Whether it was a tool error.
    pub is_error: bool,
}

/// A model provider that answers from a script instead of calling a service.
///
/// Every model call of the engine consumes one step, in order: the agent loop's calls, and
/// also the summarizer calls of [`compact_session`](crate::MicroClaw::compact_session) and
/// [`handoff_session`](crate::MicroClaw::handoff_session). When the script is used up, each
/// further call is answered with the text `done`. Clones share the script and the recorded
/// requests.
#[derive(Debug, Clone, Default)]
pub struct ScriptedModel {
    inner: Arc<Inner>,
}

impl ScriptedModel {
    /// An empty script.
    pub fn new() -> Self {
        Self::default()
    }

    fn push(self, step: Step) -> Self {
        self.inner
            .steps
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push_back(step);
        self
    }

    /// Next step: the model answers with `text`, which ends the run.
    pub fn reply(self, text: impl Into<String>) -> Self {
        self.push(Step::Reply(text.into()))
    }

    /// Next step: the model calls one tool with `arguments`.
    pub fn tool_call(self, name: impl Into<String>, arguments: Value) -> Self {
        self.push(Step::ToolCalls(vec![(name.into(), arguments)]))
    }

    /// Next step: the model calls several tools in one turn.
    pub fn tool_calls<I, S>(self, calls: I) -> Self
    where
        I: IntoIterator<Item = (S, Value)>,
        S: Into<String>,
    {
        self.push(Step::ToolCalls(
            calls
                .into_iter()
                .map(|(name, arguments)| (name.into(), arguments))
                .collect(),
        ))
    }

    /// Next step: the provider fails with `message`. Use the form `HTTP 503: …` to give the
    /// failure a status.
    pub fn error(self, message: impl Into<String>) -> Self {
        self.push(Step::Error(message.into()))
    }

    /// Next step: the model never answers (for cancellation and time-limit tests).
    pub fn hang(self) -> Self {
        self.push(Step::Hang)
    }

    /// Every request received so far, oldest first.
    pub fn requests(&self) -> Vec<ModelRequest> {
        self.inner
            .requests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// The most recent request.
    pub fn last_request(&self) -> Option<ModelRequest> {
        self.requests().pop()
    }

    /// The tool results of the most recent request, oldest first.
    pub fn tool_results(&self) -> Vec<ToolResultSeen> {
        self.last_request()
            .map(|request| request.tool_results())
            .unwrap_or_default()
    }

    /// Steps not yet consumed.
    pub fn remaining_steps(&self) -> usize {
        self.inner
            .steps
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .len()
    }

    pub(crate) fn provider(&self) -> Arc<dyn LlmProvider> {
        Arc::new(self.clone())
    }
}

#[async_trait::async_trait]
impl LlmProvider for ScriptedModel {
    async fn send_message(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        let input_chars: usize = system.len()
            + messages
                .iter()
                .map(|message| serde_json::to_string(message).map_or(0, |json| json.len()))
                .sum::<usize>();
        // Report plausible token counts (about four characters per token) so that usage and
        // context accounting can be exercised.
        let usage = |output: &str| {
            Some(crate::protocol::llm_types::Usage {
                input_tokens: (input_chars / 4) as u32,
                output_tokens: (output.len() / 4).max(1) as u32,
                cache_read_input_tokens: 0,
                cache_creation_input_tokens: 0,
            })
        };
        let request = ModelRequest {
            system: system.to_string(),
            messages: messages
                .iter()
                .map(|message| serde_json::to_value(message).unwrap_or(Value::Null))
                .collect(),
            tools: tools
                .unwrap_or_default()
                .into_iter()
                .map(|tool| tool.name)
                .collect(),
        };
        self.inner
            .requests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(request);
        let step = self
            .inner
            .steps
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .pop_front()
            .unwrap_or_else(|| Step::Reply("done".into()));
        match step {
            Step::Reply(text) => Ok(MessagesResponse {
                usage: usage(&text),
                content: vec![ResponseContentBlock::Text { text }],
                stop_reason: Some("end_turn".into()),
            }),
            Step::ToolCalls(calls) => {
                let mut counter = self
                    .inner
                    .calls
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                let content = calls
                    .into_iter()
                    .map(|(name, input)| {
                        *counter += 1;
                        ResponseContentBlock::ToolUse {
                            id: format!("call-{}", *counter),
                            name,
                            input,
                            thought_signature: None,
                        }
                    })
                    .collect();
                Ok(MessagesResponse {
                    content,
                    stop_reason: Some("tool_use".into()),
                    usage: usage("tool call"),
                })
            }
            Step::Error(message) => Err(MicroClawError::LlmApi(message)),
            Step::Hang => std::future::pending().await,
        }
    }
}
