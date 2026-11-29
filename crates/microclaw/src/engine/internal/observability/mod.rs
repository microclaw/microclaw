//! Telemetry export. The OTLP exporters need the `otel` feature; without it the same names
//! resolve to inert stand-ins so the Agent Engine compiles without OpenTelemetry.

#[cfg(feature = "otel")]
pub mod adapters;
#[cfg(feature = "otel")]
pub mod logs;
#[cfg(feature = "otel")]
pub mod metrics;
#[cfg(feature = "otel")]
pub mod sdk;
#[cfg(feature = "otel")]
pub mod traces;

#[cfg(feature = "otel")]
pub mod semconv {
    pub use opentelemetry_semantic_conventions::attribute::{
        GEN_AI_OPERATION_NAME, GEN_AI_REQUEST_MODEL, GEN_AI_SYSTEM, GEN_AI_USAGE_INPUT_TOKENS,
        GEN_AI_USAGE_OUTPUT_TOKENS, USER_ID,
    };
}

#[cfg(not(feature = "otel"))]
mod noop;
#[cfg(not(feature = "otel"))]
pub use noop::{logs, metrics, semconv, traces};
