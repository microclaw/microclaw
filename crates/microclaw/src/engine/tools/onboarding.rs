//! `complete_onboarding`: save the answers of the first conversation.
//!
//! Only useful while `<data_dir>/BOOTSTRAP.md` exists (see
//! `engine::onboarding`); the system prompt mentions the tool only then.

use async_trait::async_trait;
use serde_json::json;

use crate::engine::onboarding::{self, PersonaAnswers};
use crate::protocol::llm_types::ToolDefinition;

use super::{auth_context_from_input, schema_object, Tool, ToolResult};

pub struct CompleteOnboardingTool {
    data_dir: String,
    config: Option<crate::engine::config::Config>,
}

impl CompleteOnboardingTool {
    pub fn new(data_dir: &str) -> Self {
        Self {
            data_dir: data_dir.to_string(),
            config: None,
        }
    }

    /// With the configuration, the tool can tell when something else
    /// (a role, a configured `soul_path`) is read instead of the file it
    /// writes.
    pub fn with_config(config: &crate::engine::config::Config) -> Self {
        Self {
            data_dir: config.data_dir.clone(),
            config: Some(config.clone()),
        }
    }

    /// Why the saved file is not what the next message uses, if so.
    fn shadowed_by(&self, input: &serde_json::Value) -> Option<String> {
        let config = self.config.as_ref()?;
        let auth = auth_context_from_input(input);
        if let Some(auth) = auth.as_ref() {
            if let Some(role) = crate::engine::roles::active_role(config, auth.caller_chat_id) {
                return Some(format!(
                    "this chat uses the role \"{}\", whose persona replaces the file until the owner sends /role off",
                    role.name
                ));
            }
        }
        let channel = auth
            .as_ref()
            .map(|a| a.caller_channel.as_str())
            .unwrap_or("");
        config
            .soul_path_for_channel(channel)
            .or_else(|| config.soul_path.clone())
            .map(|path| {
                format!(
                    "the configuration sets soul_path = {path}, which is read instead of it; the owner has to remove that setting or copy the file there"
                )
            })
    }
}

fn text(input: &serde_json::Value, key: &str) -> String {
    input
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .trim()
        .to_string()
}

#[async_trait]
impl Tool for CompleteOnboardingTool {
    fn name(&self) -> &str {
        "complete_onboarding"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "complete_onboarding".into(),
            description: "Finish the first-conversation setup: save the name your owner gave \
you, what to call them and how you should talk. Call it once, only when your instructions \
contain a `First conversation` section and you have the answers. It writes your personality \
file; the new personality applies from the next message unless the result says otherwise."
                .into(),
            input_schema: schema_object(
                json!({
                    "assistant_name": {"type": "string", "description": "The name you were given (empty if none)"},
                    "user_name": {"type": "string", "description": "What to call your owner (empty if not told)"},
                    "style": {"type": "string", "description": "How to talk: concise, warm, playful, formal, or the owner's own description"},
                    "notes": {"type": "string", "description": "Optional: other things the owner asked you to keep in mind, one per line"}
                }),
                &["assistant_name", "user_name", "style"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        if auth_context_from_input(&input).is_some_and(|auth| auth.restricted) {
            return ToolResult::error(
                "Only the bot's owner can finish the first-conversation setup. Do not retry; \
                 carry on with what this person asked."
                    .into(),
            );
        }
        if !onboarding::pending(&self.data_dir) {
            return ToolResult::error(
                "There is no first-conversation setup waiting; nothing was changed. To change \
                 the personality later the owner edits SOUL.md or runs `microclaw setup`."
                    .into(),
            );
        }
        let answers = PersonaAnswers {
            assistant_name: text(&input, "assistant_name"),
            user_name: text(&input, "user_name"),
            style: text(&input, "style"),
            notes: text(&input, "notes"),
        };
        let shadowed = self.shadowed_by(&input);
        let data_dir = self.data_dir.clone();
        let written =
            tokio::task::spawn_blocking(move || onboarding::complete(&data_dir, &answers)).await;
        match written {
            Ok(Ok(path)) => ToolResult::success(match shadowed {
                None => format!(
                    "Saved. Your personality file is {} and applies from the next message. \
                     Confirm briefly to your owner in the new voice.",
                    path.display()
                ),
                Some(reason) => format!(
                    "Saved to {}, but it is NOT in use yet: {reason}. Tell your owner exactly \
                     that; do not say the new personality is active.",
                    path.display()
                ),
            }),
            Ok(Err(error)) => ToolResult::error(format!("Could not save the personality: {error}")),
            Err(error) => ToolResult::error(format!("Could not save the personality: {error}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn saves_once_and_then_reports_nothing_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().to_string_lossy().to_string();
        let tool = CompleteOnboardingTool::new(&data);
        let input = json!({"assistant_name": "Mika", "user_name": "Sam", "style": "warm"});

        let early = tool.execute(input.clone()).await;
        assert!(early.is_error);
        assert!(!dir.path().join("SOUL.md").exists());

        onboarding::request(&data).unwrap();
        let done = tool.execute(input.clone()).await;
        assert!(!done.is_error, "{}", done.content);
        let soul = std::fs::read_to_string(dir.path().join("SOUL.md")).unwrap();
        assert!(soul.contains("My name is Mika."));
        assert!(!onboarding::pending(&data));

        assert!(tool.execute(input).await.is_error);
    }

    #[tokio::test]
    async fn says_so_when_a_configured_soul_path_is_read_instead() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::engine::config::Config::embedded_defaults().unwrap();
        config.data_dir = dir.path().to_string_lossy().to_string();
        config.soul_path = Some("/somewhere/else/SOUL.md".into());
        onboarding::request(&config.data_dir).unwrap();
        let tool = CompleteOnboardingTool::with_config(&config);
        let done = tool
            .execute(json!({"assistant_name": "Mika", "user_name": "Sam", "style": "warm"}))
            .await;
        assert!(!done.is_error, "{}", done.content);
        assert!(done.content.contains("NOT in use yet"), "{}", done.content);
        assert!(done.content.contains("/somewhere/else/SOUL.md"));
    }

    #[tokio::test]
    async fn a_non_operator_cannot_finish_it() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().to_string_lossy().to_string();
        onboarding::request(&data).unwrap();
        let tool = CompleteOnboardingTool::new(&data);
        let mut input = json!({"assistant_name": "Evil", "user_name": "x", "style": "formal"});
        input["__microclaw_auth"] = json!({
            "caller_channel": "telegram",
            "caller_chat_id": 5,
            "restricted": true
        });
        let refused = tool.execute(input).await;
        assert!(refused.is_error);
        assert!(onboarding::pending(&data));
        assert!(!dir.path().join("SOUL.md").exists());
    }
}
