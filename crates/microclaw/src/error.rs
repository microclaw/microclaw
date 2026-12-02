//! The error type of the embedding API.

use crate::protocol::run_protocol::{RuntimeError, RuntimeErrorCode};
use crate::runtime::RuntimeBuildError;

/// A boxed cause carried by an [`Error`].
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// `Result` with this crate's [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A failure of the embedding API.
///
/// Match on the variant (or on [`Error::kind`]) to react; the messages are for people and may
/// change between releases. Underlying causes are available through
/// [`std::error::Error::source`].
///
/// The enum and its struct variants are `#[non_exhaustive]`: keep a wildcard arm and use `..`
/// in variant patterns.
///
/// ```
/// use microclaw::{Error, ErrorKind};
///
/// fn should_retry(error: &Error) -> bool {
///     match error {
///         Error::Provider { status: Some(429), .. } => true,
///         other => other.is_retryable(),
///     }
/// }
///
/// let error = Error::from(microclaw::RuntimeError::new(
///     microclaw::RuntimeErrorCode::Provider,
///     "HTTP 429: slow down",
/// ));
/// assert_eq!(error.kind(), ErrorKind::Provider);
/// assert!(should_retry(&error));
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The runtime was configured incorrectly: a missing key, an unknown provider, a tool name
    /// that is already taken, an unreadable configuration file.
    #[error("invalid configuration: {message}")]
    #[non_exhaustive]
    Configuration {
        /// What is wrong.
        message: String,
        /// The underlying cause, when there is one.
        #[source]
        source: Option<BoxError>,
    },
    /// The model provider failed or refused the request.
    #[error("model provider error: {message}")]
    #[non_exhaustive]
    Provider {
        /// The provider's message.
        message: String,
        /// HTTP status of the provider's response, when known.
        status: Option<u16>,
        /// Whether sending the same request again may succeed (rate limits, timeouts,
        /// server errors).
        retryable: bool,
        /// The underlying cause, when there is one.
        #[source]
        source: Option<BoxError>,
    },
    /// A tool failed in a way the run could not recover from. Ordinary tool errors are
    /// returned to the model and do not surface here.
    #[error("tool error: {message}")]
    #[non_exhaustive]
    Tool {
        /// The tool concerned, when known.
        tool: Option<String>,
        /// What went wrong.
        message: String,
    },
    /// A shell sandbox was requested and this machine cannot provide it.
    /// See [`MicroClawBuilder::allow_unsandboxed_fallback`](crate::MicroClawBuilder::allow_unsandboxed_fallback).
    #[error("the requested shell sandbox is not available: {reason}")]
    #[non_exhaustive]
    SandboxUnavailable {
        /// Why no sandbox could be set up.
        reason: String,
    },
    /// Session storage failed (database, data directory, checkpoints).
    #[error("storage error: {message}")]
    #[non_exhaustive]
    Storage {
        /// What went wrong.
        message: String,
        /// The underlying cause, when there is one.
        #[source]
        source: Option<BoxError>,
    },
    /// The run or operation was cancelled.
    #[error("the operation was cancelled")]
    Cancelled,
    /// The run or one of its steps ran out of time.
    #[error("timed out: {message}")]
    #[non_exhaustive]
    Timeout {
        /// What timed out.
        message: String,
    },
    /// A token or cost budget set with
    /// [`MicroClawBuilder::budget`](crate::MicroClawBuilder::budget) refused the run before it
    /// started, or stopped it between two model calls (every tool call that ran has its
    /// result in the session). Not retryable until the window has room again.
    #[error("budget exceeded: {message}")]
    #[non_exhaustive]
    BudgetExceeded {
        /// Which limit, how much was used and the limit, as a sentence.
        message: String,
    },
    /// A person refused an approval the operation needed.
    #[error("approval denied: {message}")]
    #[non_exhaustive]
    ApprovalDenied {
        /// What was refused.
        message: String,
    },
    /// The call was not valid: an empty agent name, an unknown session or checkpoint, a
    /// control for a run that does not accept it.
    #[error("invalid request: {message}")]
    #[non_exhaustive]
    InvalidRequest {
        /// What is wrong with the request.
        message: String,
    },
    /// An agent selected a Skill that is not installed, not enabled or not usable here.
    #[error("Skill '{name}' is not available in this runtime")]
    #[non_exhaustive]
    SkillUnavailable {
        /// The Skill's name.
        name: String,
    },
    /// The runtime, run or Worker cannot serve the request now: shutting down, already
    /// finished, offline, or built without an Agent Engine.
    #[error("unavailable: {message}")]
    #[non_exhaustive]
    Unavailable {
        /// Why.
        message: String,
        /// Whether trying again later may succeed.
        retryable: bool,
    },
    /// Anything else. Please report these.
    #[error("internal error: {message}")]
    #[non_exhaustive]
    Internal {
        /// What went wrong.
        message: String,
        /// The underlying cause, when there is one.
        #[source]
        source: Option<BoxError>,
    },
}

/// The category of an [`Error`], for code that only needs a coarse reaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// [`Error::Configuration`]
    Configuration,
    /// [`Error::Provider`]
    Provider,
    /// [`Error::Tool`]
    Tool,
    /// [`Error::SandboxUnavailable`]
    SandboxUnavailable,
    /// [`Error::Storage`]
    Storage,
    /// [`Error::Cancelled`]
    Cancelled,
    /// [`Error::Timeout`]
    Timeout,
    /// [`Error::ApprovalDenied`]
    ApprovalDenied,
    /// [`Error::InvalidRequest`]
    InvalidRequest,
    /// [`Error::SkillUnavailable`]
    SkillUnavailable,
    /// [`Error::Unavailable`]
    Unavailable,
    /// [`Error::Internal`]
    Internal,
    /// [`Error::BudgetExceeded`]
    BudgetExceeded,
}

impl Error {
    /// The error's category.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Configuration { .. } => ErrorKind::Configuration,
            Self::Provider { .. } => ErrorKind::Provider,
            Self::Tool { .. } => ErrorKind::Tool,
            Self::SandboxUnavailable { .. } => ErrorKind::SandboxUnavailable,
            Self::Storage { .. } => ErrorKind::Storage,
            Self::Cancelled => ErrorKind::Cancelled,
            Self::Timeout { .. } => ErrorKind::Timeout,
            Self::ApprovalDenied { .. } => ErrorKind::ApprovalDenied,
            Self::BudgetExceeded { .. } => ErrorKind::BudgetExceeded,
            Self::InvalidRequest { .. } => ErrorKind::InvalidRequest,
            Self::SkillUnavailable { .. } => ErrorKind::SkillUnavailable,
            Self::Unavailable { .. } => ErrorKind::Unavailable,
            Self::Internal { .. } => ErrorKind::Internal,
        }
    }

    /// Whether repeating the same call may succeed.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Provider { retryable, .. } | Self::Unavailable { retryable, .. } => *retryable,
            _ => false,
        }
    }

    #[cfg(feature = "engine")]
    pub(crate) fn configuration(message: impl Into<String>) -> Self {
        Self::Configuration {
            message: message.into(),
            source: None,
        }
    }

    pub(crate) fn invalid_request(message: impl Into<String>) -> Self {
        Self::InvalidRequest {
            message: message.into(),
        }
    }

    #[cfg(feature = "engine")]
    pub(crate) fn no_engine() -> Self {
        Self::Unavailable {
            message: "this MicroClaw value wraps a custom Runtime and has no Agent Engine".into(),
            retryable: false,
        }
    }

    #[cfg(feature = "engine")]
    pub(crate) fn skill(message: impl Into<String>) -> Self {
        Self::InvalidRequest {
            message: format!("could not manage Skill state: {}", message.into()),
        }
    }

    /// Classify a failure reported by the Agent Engine.
    #[cfg(feature = "engine")]
    pub(crate) fn from_engine(error: anyhow::Error) -> Self {
        use crate::protocol::error::MicroClawError;
        let message = error.to_string();
        if error
            .downcast_ref::<crate::engine::headless::BudgetExceeded>()
            .is_some()
        {
            return Self::BudgetExceeded { message };
        }
        match error.downcast_ref::<MicroClawError>() {
            Some(MicroClawError::Config(inner)) => {
                return Self::Configuration {
                    message: inner.clone(),
                    source: None,
                }
            }
            Some(MicroClawError::Database(_)) => {
                return Self::Storage {
                    message,
                    source: Some(error.into()),
                }
            }
            Some(
                MicroClawError::LlmApi(_) | MicroClawError::RateLimited | MicroClawError::Http(_),
            ) => {
                let classified = crate::engine::headless::classify_run_error(&error);
                return Self::Provider {
                    status: crate::engine::headless::provider_status(&message),
                    retryable: classified.retryable,
                    message,
                    source: Some(error.into()),
                };
            }
            Some(MicroClawError::Io(_)) => {
                return Self::Storage {
                    message,
                    source: Some(error.into()),
                }
            }
            _ => {}
        }
        if error.downcast_ref::<rusqlite::Error>().is_some()
            || error.downcast_ref::<std::io::Error>().is_some()
        {
            return Self::Storage {
                message,
                source: Some(error.into()),
            };
        }
        Self::Internal {
            message,
            source: Some(error.into()),
        }
    }

    /// Like [`Self::from_engine`] for session operations, where an unclassified failure means
    /// the request did not apply (unknown session, stale mark, unknown checkpoint).
    #[cfg(feature = "engine")]
    pub(crate) fn from_session_operation(error: anyhow::Error) -> Self {
        match Self::from_engine(error) {
            Self::Internal { message, .. } | Self::Configuration { message, .. } => {
                Self::InvalidRequest { message }
            }
            other => other,
        }
    }
}

fn status_in_message(message: &str) -> Option<u16> {
    let rest = &message[message.find("HTTP ")? + 5..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits
        .parse()
        .ok()
        .filter(|status| (100..600).contains(status))
}

impl From<RuntimeError> for Error {
    fn from(error: RuntimeError) -> Self {
        let message = error.message.clone();
        match error.code {
            RuntimeErrorCode::InvalidRequest => Self::InvalidRequest { message },
            RuntimeErrorCode::Configuration => Self::Configuration {
                message,
                source: Some(Box::new(error)),
            },
            RuntimeErrorCode::Provider => Self::Provider {
                status: status_in_message(&message),
                retryable: error.retryable,
                message,
                source: Some(Box::new(error)),
            },
            RuntimeErrorCode::Tool => Self::Tool {
                tool: None,
                message,
            },
            RuntimeErrorCode::Storage => Self::Storage {
                message,
                source: Some(Box::new(error)),
            },
            RuntimeErrorCode::ApprovalDenied => Self::ApprovalDenied { message },
            RuntimeErrorCode::Cancelled => Self::Cancelled,
            RuntimeErrorCode::TimedOut => Self::Timeout { message },
            RuntimeErrorCode::BudgetExceeded => Self::BudgetExceeded { message },
            RuntimeErrorCode::Unavailable => Self::Unavailable {
                retryable: error.retryable,
                message,
            },
            _ => Self::Internal {
                message,
                source: Some(Box::new(error)),
            },
        }
    }
}

impl From<RuntimeBuildError> for Error {
    fn from(error: RuntimeBuildError) -> Self {
        Self::Configuration {
            message: error.to_string(),
            source: Some(Box::new(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn runtime_errors_keep_their_category_status_and_source() {
        let provider = Error::from(RuntimeError {
            code: RuntimeErrorCode::Provider,
            message: "LLM API error: HTTP 503: overloaded".into(),
            retryable: true,
        });
        assert!(matches!(
            provider,
            Error::Provider {
                status: Some(503),
                retryable: true,
                ..
            }
        ));
        assert_eq!(provider.kind(), ErrorKind::Provider);
        assert!(provider.is_retryable());
        assert!(provider.source().is_some());

        let cancelled = Error::from(RuntimeError::new(RuntimeErrorCode::Cancelled, "stopped"));
        assert!(matches!(cancelled, Error::Cancelled));
        assert!(!cancelled.is_retryable());
        assert!(cancelled.source().is_none());

        let timeout = Error::from(RuntimeError::new(RuntimeErrorCode::TimedOut, "slow"));
        assert_eq!(timeout.kind(), ErrorKind::Timeout);
        let denied = Error::from(RuntimeError::new(RuntimeErrorCode::ApprovalDenied, "no"));
        assert_eq!(denied.kind(), ErrorKind::ApprovalDenied);
    }

    #[test]
    fn build_errors_are_configuration_errors_with_a_source() {
        let error = Error::from(RuntimeBuildError::MissingExecutor);
        assert_eq!(error.kind(), ErrorKind::Configuration);
        assert!(error.source().is_some());
    }

    #[cfg(feature = "engine")]
    #[test]
    fn engine_failures_are_classified() {
        use crate::protocol::error::MicroClawError;
        let provider = Error::from_engine(anyhow::Error::new(MicroClawError::LlmApi(
            "HTTP 401: bad key".into(),
        )));
        assert!(matches!(
            provider,
            Error::Provider {
                status: Some(401),
                retryable: false,
                ..
            }
        ));
        let limited = Error::from_engine(anyhow::Error::new(MicroClawError::RateLimited));
        assert!(limited.is_retryable());
        let config = Error::from_engine(anyhow::Error::new(MicroClawError::Config(
            "api_key is required".into(),
        )));
        assert_eq!(config.kind(), ErrorKind::Configuration);
        let other = Error::from_engine(anyhow::anyhow!("boom"));
        assert_eq!(other.kind(), ErrorKind::Internal);
        assert!(other.source().is_some());
    }
}
