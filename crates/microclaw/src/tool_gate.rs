//! A host callback consulted before and after every tool call. See [`ToolGate`].

use async_trait::async_trait;
use serde_json::Value;

/// One tool call as seen by the gate.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ToolGateCall<'a> {
    /// Name of the tool.
    pub tool: &'a str,
    /// The arguments chosen by the model.
    pub input: &'a Value,
    /// Caller channel of the run.
    pub caller_channel: &'a str,
    /// `main` for the main agent, otherwise the principal (`subagent:<id>`).
    pub principal: &'a str,
    /// The engine's numeric id of the conversation.
    pub chat_id: i64,
    /// A person already approved this call (the retry after an approval).
    pub approved: bool,
}

/// What to do with a tool call.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ToolGateDecision {
    /// Let the call continue under the normal approval rules: a high-risk tool still asks
    /// where approvals are required.
    Allow,
    /// Let the call run without asking anyone, even where the tool would normally need an
    /// approval (an explicit allow rule).
    Approve {
        /// The rule that allowed it, for the log.
        rule: Option<String>,
    },
    /// Require a person's approval for this call, whatever the tool's risk. It goes through
    /// the same approval flow as high-risk tools.
    Ask {
        /// Why, shown with the approval request.
        reason: Option<String>,
    },
    /// Refuse the call. It is not executed and the reason is returned to the model.
    Deny {
        /// Why, returned to the model.
        reason: String,
    },
}

/// A decision plus an optional replacement for the tool arguments.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ToolGateOutcome {
    /// What to do with the call.
    pub decision: ToolGateDecision,
    /// Arguments to run the tool with instead of the model's.
    pub updated_input: Option<Value>,
}

impl ToolGateOutcome {
    /// [`ToolGateDecision::Allow`] with the arguments unchanged.
    pub fn allow() -> Self {
        Self::with(ToolGateDecision::Allow)
    }

    /// [`ToolGateDecision::Approve`] with the arguments unchanged.
    pub fn approve() -> Self {
        Self::with(ToolGateDecision::Approve { rule: None })
    }

    /// [`ToolGateDecision::Ask`] with a reason.
    pub fn ask(reason: impl Into<String>) -> Self {
        Self::with(ToolGateDecision::Ask {
            reason: Some(reason.into()),
        })
    }

    /// [`ToolGateDecision::Deny`] with a reason for the model.
    pub fn deny(reason: impl Into<String>) -> Self {
        Self::with(ToolGateDecision::Deny {
            reason: reason.into(),
        })
    }

    /// The given decision with the arguments unchanged.
    pub fn with(decision: ToolGateDecision) -> Self {
        Self {
            decision,
            updated_input: None,
        }
    }

    /// Run the tool with `input` instead of the model's arguments.
    pub fn with_updated_input(mut self, input: Value) -> Self {
        self.updated_input = Some(input);
        self
    }
}

/// The tool result as seen by [`ToolGate::after`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ToolGateResult<'a> {
    /// The text the model receives.
    pub content: &'a str,
    /// Whether it is a tool error.
    pub is_error: bool,
    /// Machine-readable error class, when there is one.
    pub error_type: Option<&'a str>,
}

/// Host callback around every tool call: permission rules and hooks.
///
/// Register one with [`MicroClawBuilder::tool_gate`](crate::MicroClawBuilder::tool_gate). It
/// runs at the engine's single tool choke point, after the configured tool policy and egress
/// checks (so it can only tighten them) and before the approval policy, and it sees built-in
/// tools, MCP tools and custom [`Tool`](crate::Tool)s from the main agent and from
/// sub-agents. [`ToolGateDecision`] lists what a gate can decide.
///
/// ```
/// use microclaw::{async_trait, ToolGate, ToolGateCall, ToolGateOutcome};
///
/// struct NoShell;
///
/// #[async_trait]
/// impl ToolGate for NoShell {
///     async fn before(&self, call: &ToolGateCall<'_>) -> ToolGateOutcome {
///         match call.tool {
///             "bash" => ToolGateOutcome::deny("shell access is switched off in this app"),
///             "refund_payment" => ToolGateOutcome::ask("refunds need a supervisor"),
///             _ => ToolGateOutcome::allow(),
///         }
///     }
/// }
/// ```
#[async_trait]
pub trait ToolGate: Send + Sync {
    /// Decide on a call before it runs.
    async fn before(&self, call: &ToolGateCall<'_>) -> ToolGateOutcome;

    /// Observe a finished call. Returned text is appended to the tool result
    /// the model sees (extra context, for example from a post-tool hook).
    async fn after(
        &self,
        _call: &ToolGateCall<'_>,
        _result: &ToolGateResult<'_>,
    ) -> Option<String> {
        None
    }
}
