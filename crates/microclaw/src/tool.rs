//! Custom tools: functions of the host application that the agent can call.
//!
//! Build a [`Tool`] with [`Tool::builder`] and register it with
//! [`MicroClawBuilder::tool`](crate::MicroClawBuilder::tool). The Agent Engine offers it to the
//! model next to the built-in tools and routes every call through the same choke point: tool
//! policy, the [`ToolGate`](crate::ToolGate), and the approval policy all apply.
//!
//! What a host can rely on:
//!
//! - Arguments are checked against the tool's JSON schema before the handler runs. Invalid
//!   arguments are returned to the model as a tool error; the run continues.
//! - A handler that returns `Err` produces a tool error the model can read and react to.
//! - A handler that panics produces a tool error; the runtime and the run keep going.
//! - A handler that outlives its [`timeout`](ToolBuilder::timeout) is reported to the model
//!   as a tool error and stopped.
//! - When the run is cancelled (or the call times out) [`ToolContext::cancelled`] resolves
//!   and [`ToolContext::is_cancelled`] turns `true`. A handler that has not returned five
//!   seconds later is dropped at its next `.await`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::protocol::run_protocol::SessionId;

/// How much damage a tool call can do. Decides whether a call needs a human approval
/// (see [`ApprovalMode`](crate::ApprovalMode)) and whether a `max_risk` tool policy blocks it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToolRisk {
    /// Reads or computes; nothing outside the process changes.
    #[default]
    Low,
    /// Changes state that is easy to inspect or undo.
    Medium,
    /// Can cause loss or reach outside the application (payments, deletions, shell access).
    /// Calls need an approval wherever the approval policy asks for one.
    High,
}

/// The text a tool returns to the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    content: String,
}

impl ToolOutput {
    /// A plain-text result.
    pub fn text(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
        }
    }

    /// A result serialized as JSON text.
    pub fn json(value: &impl serde::Serialize) -> Result<Self, ToolError> {
        serde_json::to_string(value)
            .map(Self::text)
            .map_err(ToolError::from)
    }

    /// The text returned to the model.
    pub fn content(&self) -> &str {
        &self.content
    }

    pub(crate) fn into_content(self) -> String {
        self.content
    }
}

impl From<String> for ToolOutput {
    fn from(content: String) -> Self {
        Self::text(content)
    }
}

impl From<&str> for ToolOutput {
    fn from(content: &str) -> Self {
        Self::text(content)
    }
}

/// A failed tool call. The message is returned to the model as a tool error, so write it for
/// the model: say what went wrong and what would work.
///
/// Any `std::error::Error` converts into it, so `?` works inside a handler.
pub struct ToolError {
    message: String,
}

impl ToolError {
    /// A tool error with a message for the model.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// The message returned to the model.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Debug for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolError")
            .field("message", &self.message)
            .finish()
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl<E> From<E> for ToolError
where
    E: std::error::Error,
{
    fn from(error: E) -> Self {
        Self::new(error.to_string())
    }
}

/// Shared cancellation flag of one tool call.
#[derive(Debug, Default)]
pub(crate) struct CancelFlag {
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl CancelFlag {
    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
}

/// What a handler knows about the call it serves.
#[derive(Debug, Clone)]
pub struct ToolContext {
    pub(crate) tool: String,
    pub(crate) session_id: Option<SessionId>,
    pub(crate) chat_id: i64,
    pub(crate) caller_channel: String,
    pub(crate) principal: String,
    pub(crate) cancel: Arc<CancelFlag>,
}

impl ToolContext {
    /// Name of the tool being called.
    pub fn tool_name(&self) -> &str {
        &self.tool
    }

    /// The session the run belongs to (`RunRequest::session_id`), when the engine can resolve it.
    pub fn session_id(&self) -> Option<&SessionId> {
        self.session_id.as_ref()
    }

    /// The engine's numeric id of the session's conversation. Stable for the life of the
    /// data directory; useful as a key for per-conversation host state.
    pub fn chat_id(&self) -> i64 {
        self.chat_id
    }

    /// The caller channel the runtime was built with
    /// ([`MicroClawBuilder::caller_channel`](crate::MicroClawBuilder::caller_channel)).
    pub fn caller_channel(&self) -> &str {
        &self.caller_channel
    }

    /// `main` for the main agent, `subagent:<run id>` for a sub-agent.
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// `true` once the run was cancelled or the call timed out.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.cancelled.load(Ordering::SeqCst)
    }

    /// Resolves when the run is cancelled or the call times out. Use it in `tokio::select!`
    /// to stop work and release resources; a handler that is still running five seconds
    /// later is dropped.
    pub async fn cancelled(&self) {
        loop {
            let notified = self.cancel.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// The boxed future a tool handler returns.
pub type ToolFuture = Pin<Box<dyn Future<Output = Result<ToolOutput, ToolError>> + Send>>;

type Handler = Arc<dyn Fn(Value, ToolContext) -> ToolFuture + Send + Sync>;

/// A tool of the host application, ready to register with
/// [`MicroClawBuilder::tool`](crate::MicroClawBuilder::tool).
///
/// ```
/// use microclaw::{Tool, ToolOutput, ToolRisk};
/// use serde_json::json;
///
/// let weather = Tool::builder("get_weather")
///     .description("Current weather for a city.")
///     .parameters(json!({
///         "type": "object",
///         "properties": { "city": { "type": "string" } },
///         "required": ["city"]
///     }))
///     .read_only(true)
///     .risk(ToolRisk::Low)
///     .handler(|args, _ctx| async move {
///         let city = args["city"].as_str().unwrap_or_default();
///         Ok(ToolOutput::text(format!("Sunny in {city}")))
///     });
/// assert_eq!(weather.name(), "get_weather");
/// ```
#[derive(Clone)]
pub struct Tool {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) parameters: Value,
    pub(crate) risk: ToolRisk,
    pub(crate) read_only: bool,
    pub(crate) timeout: Option<Duration>,
    pub(crate) handler: Handler,
}

impl Tool {
    /// Start describing a tool. `name` is what the model calls: 1 to 64 characters, ASCII
    /// letters, digits, `_` and `-`, starting with a letter. Names of built-in tools and the
    /// `mcp_` prefix are reserved; a clash is rejected by
    /// [`MicroClawBuilder::build`](crate::MicroClawBuilder::build).
    pub fn builder(name: impl Into<String>) -> ToolBuilder {
        ToolBuilder {
            name: name.into(),
            description: String::new(),
            parameters: serde_json::json!({ "type": "object", "properties": {} }),
            risk: ToolRisk::Low,
            read_only: false,
            timeout: None,
        }
    }

    /// The name the model calls.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The description shown to the model.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// The JSON schema of the arguments.
    pub fn parameters(&self) -> &Value {
        &self.parameters
    }

    /// The declared risk level.
    pub fn risk(&self) -> ToolRisk {
        self.risk
    }

    /// Whether the tool only reads (see [`ToolBuilder::read_only`]).
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// The per-call time limit, if one was set.
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }
}

impl fmt::Debug for Tool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tool")
            .field("name", &self.name)
            .field("risk", &self.risk)
            .field("read_only", &self.read_only)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// Describes a [`Tool`]; finish with [`handler`](Self::handler) or
/// [`typed_handler`](Self::typed_handler).
#[derive(Debug, Clone)]
#[must_use = "a tool builder does nothing until `handler` or `typed_handler` is called"]
pub struct ToolBuilder {
    name: String,
    description: String,
    parameters: Value,
    risk: ToolRisk,
    read_only: bool,
    timeout: Option<Duration>,
}

impl ToolBuilder {
    /// What the tool does and when to use it. The model chooses tools by this text.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// JSON schema of the arguments (an `object` schema). Calls are validated against the
    /// keywords `type`, `properties`, `required`, `items`, `enum` and
    /// `additionalProperties: false`; other keywords are passed to the model but not enforced.
    /// Defaults to an object without properties.
    pub fn parameters(mut self, schema: Value) -> Self {
        self.parameters = schema;
        self
    }

    /// Risk level; [`ToolRisk::Low`] by default. A [`ToolRisk::High`] tool needs a human
    /// approval wherever the runtime's [`ApprovalMode`](crate::ApprovalMode) asks for one.
    pub fn risk(mut self, risk: ToolRisk) -> Self {
        self.risk = risk;
        self
    }

    /// Declare that the tool changes nothing. Read-only tools stay available to agents with
    /// [`ToolPolicy::ReadOnly`](crate::ToolPolicy::ReadOnly) and in plan mode, and may run in
    /// parallel with other read-only tools. `false` by default.
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Stop a call that runs longer than `timeout` and report it to the model as a tool
    /// error. No limit by default.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Finish with a handler that receives the validated JSON arguments.
    pub fn handler<F, Fut>(self, handler: F) -> Tool
    where
        F: Fn(Value, ToolContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<ToolOutput, ToolError>> + Send + 'static,
    {
        Tool {
            name: self.name,
            description: self.description,
            parameters: self.parameters,
            risk: self.risk,
            read_only: self.read_only,
            timeout: self.timeout,
            handler: Arc::new(move |args, ctx| Box::pin(handler(args, ctx))),
        }
    }

    /// Finish with a handler that receives the arguments deserialized into `A`
    /// (any `serde::Deserialize` type). Arguments that do not deserialize are returned to
    /// the model as a tool error, like a schema violation.
    pub fn typed_handler<A, F, Fut>(self, handler: F) -> Tool
    where
        A: DeserializeOwned + Send + 'static,
        F: Fn(A, ToolContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<ToolOutput, ToolError>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        self.handler(move |args, ctx| {
            let handler = handler.clone();
            async move {
                let typed: A = serde_json::from_value(args)
                    .map_err(|error| ToolError::new(format!("invalid arguments: {error}")))?;
                handler(typed, ctx).await
            }
        })
    }
}

/// Why a tool name is not acceptable, or `None` when it is.
pub(crate) fn invalid_tool_name(name: &str) -> Option<&'static str> {
    let mut chars = name.chars();
    match chars.next() {
        None => return Some("the name is empty"),
        Some(first) if !first.is_ascii_alphabetic() => {
            return Some("the name must start with an ASCII letter")
        }
        Some(_) => {}
    }
    if name.len() > 64 {
        return Some("the name is longer than 64 characters");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Some("the name may only contain ASCII letters, digits, `_` and `-`");
    }
    if name.starts_with("mcp_") {
        return Some("the `mcp_` prefix is reserved for MCP server tools");
    }
    None
}

/// Check `value` against the supported subset of JSON Schema. Returns the first violation,
/// worded for the model.
pub(crate) fn validate_arguments(schema: &Value, value: &Value) -> Result<(), String> {
    validate_at(schema, value, "arguments")
}

fn type_matches(expected: &str, value: &Value) -> bool {
    match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "number" => value.is_number(),
        "integer" => {
            value.is_i64()
                || value.is_u64()
                || value.as_f64().is_some_and(|number| number.fract() == 0.0)
        }
        // Unknown type keyword: do not reject what we cannot judge.
        _ => true,
    }
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn validate_at(schema: &Value, value: &Value, path: &str) -> Result<(), String> {
    let Some(schema) = schema.as_object() else {
        return Ok(());
    };
    match schema.get("type") {
        Some(Value::String(expected)) if !type_matches(expected, value) => {
            return Err(format!(
                "{path} must be of type {expected}, got {}",
                json_type_name(value)
            ));
        }
        Some(Value::Array(options))
            if !options
                .iter()
                .filter_map(Value::as_str)
                .any(|expected| type_matches(expected, value)) =>
        {
            return Err(format!(
                "{path} has the wrong type ({})",
                json_type_name(value)
            ));
        }
        _ => {}
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !allowed.contains(value) {
            return Err(format!(
                "{path} must be one of {}",
                Value::Array(allowed.clone())
            ));
        }
    }
    if let Some(object) = value.as_object() {
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for key in required.iter().filter_map(Value::as_str) {
                if !object.contains_key(key) {
                    return Err(format!("{path} is missing the required field `{key}`"));
                }
            }
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        if let Some(properties) = properties {
            for (key, child) in properties {
                if let Some(child_value) = object.get(key) {
                    validate_at(child, child_value, &format!("{path}.{key}"))?;
                }
            }
        }
        if schema.get("additionalProperties") == Some(&Value::Bool(false)) {
            for key in object.keys() {
                if !properties.is_some_and(|properties| properties.contains_key(key)) {
                    return Err(format!("{path} has an unknown field `{key}`"));
                }
            }
        }
    }
    if let (Some(items), Some(array)) = (schema.get("items"), value.as_array()) {
        for (index, item) in array.iter().enumerate() {
            validate_at(items, item, &format!("{path}[{index}]"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn schema_subset_reports_the_first_violation() {
        let schema = json!({
            "type": "object",
            "properties": {
                "city": { "type": "string" },
                "days": { "type": "integer" },
                "unit": { "enum": ["c", "f"] },
                "tags": { "type": "array", "items": { "type": "string" } }
            },
            "required": ["city"],
            "additionalProperties": false
        });
        assert!(validate_arguments(&schema, &json!({"city": "Paris", "days": 3})).is_ok());
        assert!(validate_arguments(&schema, &json!({"city": "Paris", "days": 3.0})).is_ok());
        let missing = validate_arguments(&schema, &json!({})).unwrap_err();
        assert!(missing.contains("required field `city`"), "{missing}");
        let wrong = validate_arguments(&schema, &json!({"city": 7})).unwrap_err();
        assert!(
            wrong.contains("arguments.city must be of type string"),
            "{wrong}"
        );
        let fraction = validate_arguments(&schema, &json!({"city": "x", "days": 1.5})).unwrap_err();
        assert!(fraction.contains("integer"), "{fraction}");
        let unit = validate_arguments(&schema, &json!({"city": "x", "unit": "k"})).unwrap_err();
        assert!(unit.contains("must be one of"), "{unit}");
        let item =
            validate_arguments(&schema, &json!({"city": "x", "tags": ["a", 1]})).unwrap_err();
        assert!(item.contains("arguments.tags[1]"), "{item}");
        let extra = validate_arguments(&schema, &json!({"city": "x", "zip": "1"})).unwrap_err();
        assert!(extra.contains("unknown field `zip`"), "{extra}");
        assert!(validate_arguments(&schema, &json!("text")).is_err());
    }

    #[test]
    fn tool_names_are_checked() {
        assert!(invalid_tool_name("get_weather").is_none());
        assert!(invalid_tool_name("lookup-order2").is_none());
        assert!(invalid_tool_name("").is_some());
        assert!(invalid_tool_name("1st").is_some());
        assert!(invalid_tool_name("has space").is_some());
        assert!(invalid_tool_name("mcp_server_tool").is_some());
        assert!(invalid_tool_name(&"a".repeat(65)).is_some());
    }

    #[test]
    fn std_errors_convert_into_tool_errors() {
        fn parse(text: &str) -> Result<i64, ToolError> {
            Ok(text.parse::<i64>()?)
        }
        assert_eq!(parse("7").unwrap(), 7);
        assert!(parse("x").unwrap_err().message().contains("invalid digit"));
    }
}
