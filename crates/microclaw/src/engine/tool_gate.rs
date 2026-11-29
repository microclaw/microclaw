//! Engine side of the embedder tool gate: the handle stored in the configuration and the
//! helpers that keep internal `__microclaw_*` keys away from the host callback. The public
//! contract lives in [`crate::tool_gate`].

use std::fmt;
use std::sync::Arc;

use serde_json::Value;

pub use crate::tool_gate::{
    ToolGate, ToolGateCall, ToolGateDecision, ToolGateOutcome, ToolGateResult,
};

/// Shared, optional gate stored in the configuration (not serialized).
#[derive(Clone, Default)]
pub struct ToolGateHandle(pub Option<Arc<dyn ToolGate>>);

impl ToolGateHandle {
    pub fn new(gate: Arc<dyn ToolGate>) -> Self {
        Self(Some(gate))
    }

    pub fn get(&self) -> Option<&Arc<dyn ToolGate>> {
        self.0.as_ref()
    }
}

impl fmt::Debug for ToolGateHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "ToolGateHandle(Some)"
        } else {
            "ToolGateHandle(None)"
        })
    }
}

/// Copy of `input` without internal `__microclaw_*` keys.
pub fn public_input(input: &Value) -> Value {
    match input {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, _)| !k.starts_with("__microclaw"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Re-attach the internal keys of `original` to a gate-supplied input.
pub fn merge_internal_keys(original: &Value, updated: Value) -> Value {
    match (original, updated) {
        (Value::Object(orig), Value::Object(mut new)) => {
            for (k, v) in orig {
                if k.starts_with("__microclaw") {
                    new.insert(k.clone(), v.clone());
                }
            }
            Value::Object(new)
        }
        (_, updated) => updated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strips_and_restores_internal_keys() {
        let input = json!({"command": "ls", "__microclaw_auth": {"x": 1}});
        assert_eq!(public_input(&input), json!({"command": "ls"}));
        let merged = merge_internal_keys(&input, json!({"command": "ls -la"}));
        assert_eq!(merged["command"], "ls -la");
        assert_eq!(merged["__microclaw_auth"]["x"], 1);
    }
}
