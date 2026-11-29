//! Inert stand-ins for the OTLP exporters, compiled when the `otel` feature is off.
//!
//! No exporter can be constructed (`from_observability` always returns `None`), so the span and
//! metric call sites in the Agent Engine cost one `Option` check.

pub mod semconv {
    pub const GEN_AI_OPERATION_NAME: &str = "gen_ai.operation.name";
    pub const GEN_AI_REQUEST_MODEL: &str = "gen_ai.request.model";
    pub const GEN_AI_SYSTEM: &str = "gen_ai.system";
    pub const GEN_AI_USAGE_INPUT_TOKENS: &str = "gen_ai.usage.input_tokens";
    pub const GEN_AI_USAGE_OUTPUT_TOKENS: &str = "gen_ai.usage.output_tokens";
    pub const USER_ID: &str = "user.id";
}

pub mod traces {
    use std::sync::Arc;

    /// Attribute of a span that is never exported.
    #[derive(Debug, Clone)]
    pub struct KeyValue;

    #[derive(Debug, Clone, Default)]
    pub struct Status {
        pub message: String,
        pub code: i32,
    }

    #[derive(Debug, Clone)]
    pub struct SpanData {
        pub trace_id: Vec<u8>,
        pub span_id: Vec<u8>,
        pub parent_span_id: Vec<u8>,
        pub name: String,
        pub start_time_unix_nano: u64,
        pub end_time_unix_nano: u64,
        pub attributes: Vec<KeyValue>,
        pub status: Option<Status>,
        pub kind: i32,
    }

    #[derive(Clone)]
    pub struct OtlpTraceExporter(());

    impl OtlpTraceExporter {
        pub fn from_observability(_observability: Option<&serde_yaml::Value>) -> Option<Arc<Self>> {
            None
        }

        pub fn send_span(&self, _span: SpanData) {}
    }

    pub fn new_trace_id() -> Vec<u8> {
        uuid::Uuid::new_v4().as_bytes().to_vec()
    }

    pub fn new_span_id() -> Vec<u8> {
        uuid::Uuid::new_v4().as_bytes()[0..8].to_vec()
    }

    pub fn now_unix_nano() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
    }

    pub fn kv(_key: &str, _value: &str) -> KeyValue {
        KeyValue
    }

    pub fn kv_int(_key: &str, _value: i64) -> KeyValue {
        KeyValue
    }
}

pub mod metrics {
    use std::sync::Arc;

    #[derive(Debug, Clone)]
    pub struct OtlpMetricSnapshot {
        pub timestamp_unix_nano: u64,
        pub http_requests: i64,
        pub llm_completions: i64,
        pub llm_input_tokens: i64,
        pub llm_output_tokens: i64,
        pub tool_executions: i64,
        pub mcp_calls: i64,
        pub mcp_rate_limited_rejections: i64,
        pub mcp_bulkhead_rejections: i64,
        pub mcp_circuit_open_rejections: i64,
        pub active_sessions: i64,
    }

    #[derive(Clone)]
    pub struct OtlpMetricExporter(());

    impl OtlpMetricExporter {
        pub fn from_observability(_observability: Option<&serde_yaml::Value>) -> Option<Arc<Self>> {
            None
        }

        pub fn enqueue_metrics(&self, _snapshot: OtlpMetricSnapshot) -> Result<(), String> {
            Ok(())
        }
    }
}

pub mod logs {
    use std::sync::Arc;

    #[derive(Clone)]
    pub struct OtlpLogExporter(());

    impl OtlpLogExporter {
        pub fn from_observability(_observability: Option<&serde_yaml::Value>) -> Option<Arc<Self>> {
            None
        }
    }
}
