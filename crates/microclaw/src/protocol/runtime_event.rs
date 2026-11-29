//! Provider-neutral runtime events shared by Server, SDK hosts, and headless clients.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Progress of one step of the agent's plan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(not(feature = "server-internals"), non_exhaustive)]
pub enum RuntimePlanStepStatus {
    /// Not started.
    #[default]
    Pending,
    /// Being worked on.
    InProgress,
    /// Done.
    Completed,
}

/// One step of the agent's plan ([`RuntimeEvent::PlanUpdated`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePlanStep {
    /// What the step does.
    pub title: String,
    /// How far it is.
    pub status: RuntimePlanStepStatus,
}

/// Visual weight a UI should give an approval option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(not(feature = "server-internals"), non_exhaustive)]
pub enum RuntimeApprovalOptionKind {
    /// The default action.
    Primary,
    /// An alternative action.
    Secondary,
    /// A refusal or destructive action.
    Danger,
}

/// What choosing an approval option means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(not(feature = "server-internals"), non_exhaustive)]
pub enum RuntimeApprovalDecision {
    /// The tool call runs.
    Approve,
    /// The tool call is refused.
    Deny,
}

/// One choice offered by [`RuntimeEvent::ApprovalRequired`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeApprovalOption {
    /// The value to send back as the approval decision.
    pub value: String,
    /// Text for a button.
    pub label: String,
    /// Visual weight.
    pub kind: RuntimeApprovalOptionKind,
    /// Whether the option lets the call run.
    pub decision: RuntimeApprovalDecision,
}

/// What kind of process produced a [`RuntimeEvent::ProcessOutput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(not(feature = "server-internals"), non_exhaustive)]
pub enum RuntimeProcessKind {
    /// A shell command the agent ran.
    Command,
    /// A verification check run for the agent.
    Verification,
}

/// An observable event emitted by the shared agent runtime.
///
/// Keep provider-specific payloads behind the runtime boundary. Consumers
/// should be able to project this stream without knowing which LLM produced it.
///
/// New variants are added in minor releases: always keep a wildcard arm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[cfg_attr(not(feature = "server-internals"), non_exhaustive)]
pub enum RuntimeEvent {
    /// The agent starts another model call.
    Iteration {
        /// 1-based iteration within the run.
        iteration: usize,
    },
    /// A tool call starts.
    ToolStart {
        /// Identifies the call; the matching `ToolResult` carries the same id.
        call_id: String,
        /// Tool name.
        name: String,
        /// Arguments chosen by the model.
        input: Value,
    },
    /// A tool call finished.
    ToolResult {
        /// The call this result belongs to.
        call_id: String,
        /// Tool name.
        name: String,
        /// Whether the model receives a tool error.
        is_error: bool,
        /// Shortened result text.
        preview: String,
        /// How long the call took.
        duration_ms: u64,
        /// Exit status for tools that have one (0 is success).
        status_code: Option<i32>,
        /// Size of the full result.
        bytes: usize,
        /// Machine-readable error class, such as `invalid_arguments`, `tool_error`,
        /// `tool_panicked`, `tool_timeout`, `approval_required` or `tool_gate_denied`.
        error_type: Option<String>,
    },
    /// A piece of the answer as the model writes it.
    TextDelta {
        /// The new text.
        delta: String,
    },
    /// A group of tool calls starts (calls in a wave may run in parallel).
    ToolWaveStart {
        /// 1-based wave within the iteration.
        wave: usize,
        /// Number of calls in the wave.
        tool_count: usize,
    },
    /// A group of tool calls finished.
    ToolWaveComplete {
        /// The wave that finished.
        wave: usize,
    },
    /// The run was cancelled.
    Cancelled {
        /// The stop notice shown instead of an answer.
        final_text: String,
    },
    /// The complete final answer.
    FinalResponse {
        /// The answer.
        text: String,
    },
    /// User updates were inserted into the running conversation.
    MidTurnInjection {
        /// Number of messages inserted.
        count: usize,
    },
    /// A file tool changed a file.
    FileDiff {
        /// The file.
        path: String,
        /// Unified diff of the change.
        diff: String,
        /// Lines added.
        added: usize,
        /// Lines removed.
        removed: usize,
        /// Whether the diff was cut to the configured line limit.
        truncated: bool,
    },
    /// A sub-agent started.
    SubagentStarted {
        /// The sub-agent's run id.
        run_id: String,
        /// Its label.
        label: String,
    },
    /// A sub-agent finished.
    SubagentFinished {
        /// The sub-agent's run id.
        run_id: String,
        /// Its terminal status.
        status: String,
    },
    /// A tool call waits for a person. Answer with `RunController::resolve_approval`.
    ApprovalRequired {
        /// Identifies the request.
        approval_id: String,
        /// The tool that wants to run.
        tool: String,
        /// What it would do, when a preview is available.
        preview: Option<String>,
        /// The choices to offer.
        options: Vec<RuntimeApprovalOption>,
        /// A reviewer model's one-line verdict, when one is configured.
        advisory: Option<String>,
    },
    /// The working directory was checkpointed.
    CheckpointCreated {
        /// Abbreviated commit id of the checkpoint.
        commit: String,
        /// Its label.
        label: String,
    },
    /// The agent's plan changed.
    PlanUpdated {
        /// The whole plan.
        steps: Vec<RuntimePlanStep>,
    },
    /// The conversation was reduced to fit the model's context window.
    /// `method` is `pruned` (old tool outputs cleared), `summarized` or
    /// `fallback` (mechanical digest after the summarizer failed).
    ContextCompacted {
        /// How the conversation was reduced.
        method: String,
        /// What started it: `context_budget`, `message_count`, `context_pressure`,
        /// `context_overflow` or `model`.
        trigger: String,
        /// Estimated tokens before.
        tokens_before: u64,
        /// Estimated tokens after.
        tokens_after: u64,
        /// Messages before.
        messages_before: usize,
        /// Messages after.
        messages_after: usize,
        /// How long compaction took.
        duration_ms: u64,
    },
    /// Output of a process run for the agent.
    ProcessOutput {
        /// The tool call that ran it.
        call_id: String,
        /// The command line.
        command: String,
        /// Captured output.
        output: String,
        /// Exit code, when the process ended.
        exit_code: Option<i32>,
        /// How long it ran.
        duration_ms: u64,
        /// Whether the output was cut.
        truncated: bool,
        /// What kind of process it was.
        kind: RuntimeProcessKind,
    },
}

/// Versioned transport envelope for replayable runtime event streams.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(not(feature = "server-internals"), non_exhaustive)]
pub struct RuntimeEventEnvelope {
    /// Version of the event schema ([`Self::SCHEMA_VERSION`] when produced by this build).
    pub schema_version: u32,
    /// The run the event belongs to.
    pub run_id: String,
    /// Position in the run's stream, starting at 1 and increasing by 1.
    pub sequence: u64,
    /// The event.
    pub event: RuntimeEvent,
}

impl RuntimeEventEnvelope {
    /// Event schema version written by this build.
    pub const SCHEMA_VERSION: u32 = 7;

    /// Wrap an event with its run id and sequence number.
    pub fn new(run_id: impl Into<String>, sequence: u64, event: RuntimeEvent) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            run_id: run_id.into(),
            sequence,
            event,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_round_trips_as_tagged_json() {
        let expected = RuntimeEventEnvelope::new(
            "run-1",
            7,
            RuntimeEvent::ToolStart {
                call_id: "call-1".into(),
                name: "read_file".into(),
                input: serde_json::json!({"path": "README.md"}),
            },
        );

        let json = serde_json::to_string(&expected).expect("serialize runtime event");
        assert!(json.contains("\"type\":\"tool_start\""));
        let actual: RuntimeEventEnvelope =
            serde_json::from_str(&json).expect("deserialize runtime event");
        assert_eq!(actual, expected);
    }

    #[test]
    fn plan_update_round_trips_with_step_statuses() {
        let expected = RuntimeEventEnvelope::new(
            "run-plan",
            2,
            RuntimeEvent::PlanUpdated {
                steps: vec![
                    RuntimePlanStep {
                        title: "Inspect the workspace".into(),
                        status: RuntimePlanStepStatus::Completed,
                    },
                    RuntimePlanStep {
                        title: "Implement the change".into(),
                        status: RuntimePlanStepStatus::InProgress,
                    },
                ],
            },
        );
        let json = serde_json::to_string(&expected).expect("serialize plan update");
        let actual: RuntimeEventEnvelope =
            serde_json::from_str(&json).expect("deserialize plan update");
        assert_eq!(actual, expected);
    }

    #[test]
    fn approval_options_round_trip_with_stable_values_and_intent() {
        let expected = RuntimeEventEnvelope::new(
            "run-approval",
            3,
            RuntimeEvent::ApprovalRequired {
                approval_id: "approval-1".into(),
                tool: "bash".into(),
                preview: Some("cargo test".into()),
                options: vec![RuntimeApprovalOption {
                    value: "3".into(),
                    label: "Deny".into(),
                    kind: RuntimeApprovalOptionKind::Danger,
                    decision: RuntimeApprovalDecision::Deny,
                }],
                advisory: Some("Review command scope".into()),
            },
        );
        let json = serde_json::to_string(&expected).expect("serialize approval event");
        let actual: RuntimeEventEnvelope =
            serde_json::from_str(&json).expect("deserialize approval event");
        assert_eq!(actual, expected);
    }

    #[test]
    fn process_output_round_trips_as_bounded_execution_evidence() {
        let expected = RuntimeEventEnvelope::new(
            "run-process",
            4,
            RuntimeEvent::ProcessOutput {
                call_id: "bash-1".into(),
                command: "cargo test".into(),
                output: "test result: ok".into(),
                exit_code: Some(0),
                duration_ms: 250,
                truncated: false,
                kind: RuntimeProcessKind::Verification,
            },
        );
        let json = serde_json::to_string(&expected).expect("serialize process output");
        let actual: RuntimeEventEnvelope =
            serde_json::from_str(&json).expect("deserialize process output");
        assert_eq!(actual, expected);
    }

    #[test]
    fn tool_result_duration_is_json_transport_safe() {
        let expected = RuntimeEventEnvelope::new(
            "run-tool",
            5,
            RuntimeEvent::ToolResult {
                call_id: "call-1".into(),
                name: "bash".into(),
                is_error: false,
                preview: "ok".into(),
                duration_ms: u64::MAX,
                status_code: Some(0),
                bytes: 2,
                error_type: None,
            },
        );
        let json = serde_json::to_string(&expected).expect("serialize tool result");
        let actual: RuntimeEventEnvelope =
            serde_json::from_str(&json).expect("deserialize tool result");
        assert_eq!(actual, expected);
    }
}
