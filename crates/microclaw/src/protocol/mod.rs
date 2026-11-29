//! Provider-neutral contracts shared by every way of running MicroClaw: embedded runtimes,
//! local Workers and remote Workers.
//!
//! [`run_protocol`] holds requests, results, identifiers, controls and the Worker wire frames;
//! [`runtime_event`] holds the event stream of a run. Everything here is plain `serde` data
//! with no async runtime, database or provider dependency, and is compiled by every feature
//! preset including `minimal`. The items are re-exported at the crate root.

pub mod run_protocol;
pub mod runtime_event;

/// Helpers shared by the Agent Engine and the MicroClaw Server. They are public only with the
/// semver-exempt `server-internals` feature.
macro_rules! internal_modules {
    ($($name:ident),* $(,)?) => {
        $(
            #[cfg(feature = "server-internals")]
            #[doc(hidden)]
            pub mod $name;
            #[cfg(not(feature = "server-internals"))]
            #[allow(dead_code, unused_imports)]
            pub(crate) mod $name;
        )*
    };
}

internal_modules!(diff, error, injection_scan, llm_types, redact, text);
