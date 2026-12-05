use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;
use tracing::{info, warn};

use super::{authorize_chat_access, schema_object, Tool, ToolResult};
use crate::engine::config::WorkingDirIsolation;
use crate::engine::internal::channels::channel::{
    deliver_and_store_bot_message_with_status, enforce_channel_policy, get_required_chat_routing,
    DeliveryOutcome,
};
use crate::engine::internal::channels::channel_adapter::ChannelRegistry;
use crate::engine::internal::storage::db::{call_blocking, Database, StoredMessage};
use crate::protocol::llm_types::ToolDefinition;

/// What the model is told about a text send. A queued message has not
/// reached the chat yet, and sending it again would deliver it twice.
fn text_outcome_message(outcome: &DeliveryOutcome) -> String {
    match outcome {
        DeliveryOutcome::Delivered => "Message sent successfully.".to_string(),
        DeliveryOutcome::Queued { .. } => "The message could not be delivered right now. It is \
             queued and will be retried automatically, so it may arrive late: do not send it \
             again, and do not tell the user it has arrived."
            .to_string(),
    }
}

pub struct SendMessageTool {
    registry: Arc<ChannelRegistry>,
    db: Arc<Database>,
    default_bot_username: String,
    channel_bot_usernames: std::collections::HashMap<String, String>,
    /// Where the chat's file tools work; `None` keeps relative attachment
    /// paths relative to the process.
    workspace: Option<(PathBuf, WorkingDirIsolation)>,
}

impl SendMessageTool {
    pub fn new(
        registry: Arc<ChannelRegistry>,
        db: Arc<Database>,
        default_bot_username: String,
        channel_bot_usernames: std::collections::HashMap<String, String>,
    ) -> Self {
        SendMessageTool {
            registry,
            db,
            default_bot_username,
            channel_bot_usernames,
            workspace: None,
        }
    }

    /// Resolve relative attachment paths the way the chat's file tools do.
    pub fn with_working_dir(mut self, working_dir: &str, isolation: WorkingDirIsolation) -> Self {
        self.workspace = Some((PathBuf::from(working_dir), isolation));
        self
    }

    /// The file an `attachment_path` names. A relative path is looked up in
    /// the chat's workspace and then in its `tmp/` folder, where `bash`
    /// commands run.
    fn attachment_file(&self, path: &str, input: &serde_json::Value) -> PathBuf {
        let given = PathBuf::from(path);
        if given.is_absolute() {
            return given;
        }
        let Some((root, isolation)) = self.workspace.as_ref() else {
            return given;
        };
        let base = super::resolve_tool_working_dir(root, *isolation, input);
        let direct = base.join(&given);
        if direct.is_file() {
            return direct;
        }
        let scratch = base.join("tmp").join(&given);
        if scratch.is_file() {
            scratch
        } else {
            direct
        }
    }

    fn bot_username_for_channel(&self, channel_name: &str) -> String {
        self.channel_bot_usernames
            .get(channel_name)
            .cloned()
            .unwrap_or_else(|| self.default_bot_username.clone())
    }

    async fn store_bot_message(
        &self,
        chat_id: i64,
        sender_name: String,
        content: String,
    ) -> Result<(), String> {
        let msg = StoredMessage {
            id: uuid::Uuid::new_v4().to_string(),
            chat_id,
            sender_name,
            content,
            is_from_bot: true,
            timestamp: chrono::Utc::now().to_rfc3339(),
        };
        call_blocking(self.db.clone(), move |db| db.store_message(&msg))
            .await
            .map_err(|e| format!("Failed to store sent message: {e}"))
    }

    async fn resolve_external_chat_id(&self, chat_id: i64) -> Result<String, String> {
        let external = call_blocking(self.db.clone(), move |db| db.get_chat_external_id(chat_id))
            .await
            .map_err(|e| format!("Failed to resolve external chat id: {e}"))?;
        Ok(external.unwrap_or_else(|| chat_id.to_string()))
    }
}

#[async_trait]
impl Tool for SendMessageTool {
    fn name(&self) -> &str {
        "send_message"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "send_message".into(),
            description: "Send a message mid-conversation. Supports text for all channels, and attachments for Telegram/Discord/Slack via attachment_path.".into(),
            input_schema: schema_object(
                json!({
                    "chat_id": {
                        "type": "integer",
                        "description": "The target chat ID"
                    },
                    "text": {
                        "type": "string",
                        "description": "The message text to send"
                    },
                    "attachment_path": {
                        "type": "string",
                        "description": "Optional local file path to send as an attachment"
                    },
                    "caption": {
                        "type": "string",
                        "description": "Optional caption used when sending attachment"
                    }
                }),
                &["chat_id"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let chat_id = match input.get("chat_id").and_then(|v| v.as_i64()) {
            Some(id) => id,
            None => return ToolResult::error("Missing required parameter: chat_id".into()),
        };
        let text = input
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let attachment_path = input
            .get("attachment_path")
            .and_then(|v| v.as_str())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let caption = input
            .get("caption")
            .and_then(|v| v.as_str())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        if text.is_empty() && attachment_path.is_none() {
            return ToolResult::error("Provide text and/or attachment_path".into());
        }

        info!(
            "send_message start: chat_id={}, has_text={}, has_attachment={}",
            chat_id,
            !text.is_empty(),
            attachment_path.is_some()
        );

        if let Err(e) = authorize_chat_access(&input, chat_id) {
            return ToolResult::error(e);
        }

        if let Err(e) =
            enforce_channel_policy(&self.registry, self.db.clone(), &input, chat_id).await
        {
            return ToolResult::error(e);
        }

        if let Some(path) = attachment_path {
            let routing =
                match get_required_chat_routing(&self.registry, self.db.clone(), chat_id).await {
                    Ok(v) => v,
                    Err(e) => return ToolResult::error(e),
                };
            info!(
                "send_message attachment routing: chat_id={}, channel={}, path={}",
                chat_id, routing.channel_name, path
            );

            let file_path = self.attachment_file(&path, &input);
            if let Err(msg) = crate::engine::internal::tool_runtime::path_guard::check_path(
                &file_path.to_string_lossy(),
            ) {
                return ToolResult::error(msg);
            }
            if !file_path.is_file() {
                warn!(
                    "send_message attachment missing: chat_id={}, path={}, current_dir={}",
                    chat_id,
                    file_path.display(),
                    std::env::current_dir()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|_| "<unknown>".to_string())
                );
                return ToolResult::error(format!(
                    "attachment_path not found or not a file: {path}"
                ));
            }

            // With a caption, `text` is a message of its own: it is sent
            // after the file instead of being dropped.
            let text_after_file = (caption.is_some() && !text.is_empty()).then(|| text.clone());
            let used_caption = caption.or_else(|| {
                if text.is_empty() {
                    None
                } else {
                    Some(text.clone())
                }
            });

            let adapter = match self.registry.get(&routing.channel_name) {
                Some(a) => a,
                None => {
                    return ToolResult::error(format!(
                        "No adapter registered for channel '{}'",
                        routing.channel_name
                    ))
                }
            };

            let external_chat_id = match self.resolve_external_chat_id(chat_id).await {
                Ok(v) => v,
                Err(e) => return ToolResult::error(e),
            };

            let send_result = adapter
                .send_attachment(&external_chat_id, &file_path, used_caption.as_deref())
                .await;

            match send_result {
                Ok(content) => {
                    info!(
                        "send_message attachment sent: chat_id={}, path={}",
                        chat_id,
                        file_path.display()
                    );
                    let sender_name = self.bot_username_for_channel(&routing.channel_name);
                    if let Err(e) = self
                        .store_bot_message(chat_id, sender_name.clone(), content)
                        .await
                    {
                        warn!(
                            "send_message store_bot_message failed: chat_id={}, error={}",
                            chat_id, e
                        );
                        return ToolResult::error(e);
                    }
                    if let Some(text) = text_after_file {
                        return match deliver_and_store_bot_message_with_status(
                            &self.registry,
                            self.db.clone(),
                            &sender_name,
                            chat_id,
                            &text,
                        )
                        .await
                        {
                            Ok(outcome) => ToolResult::success(format!(
                                "Attachment sent successfully. {}",
                                text_outcome_message(&outcome)
                            )),
                            Err(e) => ToolResult::error(format!(
                                "The attachment was sent, but the text was not: {e}"
                            )),
                        };
                    }
                    ToolResult::success("Attachment sent successfully.".into())
                }
                Err(e) => {
                    warn!(
                        "send_message attachment delivery failed: chat_id={}, path={}, error={}",
                        chat_id,
                        file_path.display(),
                        e
                    );
                    ToolResult::error(e)
                }
            }
        } else {
            let sender_name =
                match get_required_chat_routing(&self.registry, self.db.clone(), chat_id).await {
                    Ok(routing) => self.bot_username_for_channel(&routing.channel_name),
                    Err(_) => self.default_bot_username.clone(),
                };
            match deliver_and_store_bot_message_with_status(
                &self.registry,
                self.db.clone(),
                &sender_name,
                chat_id,
                &text,
            )
            .await
            {
                Ok(outcome) => {
                    info!(
                        "send_message text {}: chat_id={}",
                        if matches!(outcome, DeliveryOutcome::Delivered) {
                            "sent"
                        } else {
                            "queued for retry"
                        },
                        chat_id
                    );
                    ToolResult::success(text_outcome_message(&outcome))
                }
                Err(e) => {
                    warn!(
                        "send_message text delivery failed: chat_id={}, error={}",
                        chat_id, e
                    );
                    ToolResult::error(e)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::internal::channels::channel::ConversationKind;
    use crate::engine::internal::channels::channel_adapter::ChannelAdapter;
    use crate::engine::internal::channels::channel_adapter::ChannelRegistry;
    use serde_json::json;
    use std::path::Path;

    fn test_db() -> (Arc<Database>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("microclaw_sendmsg_{}", uuid::Uuid::new_v4()));
        let db = Arc::new(Database::new(dir.to_str().unwrap()).unwrap());
        (db, dir)
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    fn test_registry() -> Arc<ChannelRegistry> {
        let mut registry = ChannelRegistry::new();
        registry.register(Arc::new(LocalOnlyAdapter { name: "web".into() }));
        Arc::new(registry)
    }

    struct LocalOnlyAdapter {
        name: String,
    }

    #[async_trait::async_trait]
    impl ChannelAdapter for LocalOnlyAdapter {
        fn name(&self) -> &str {
            &self.name
        }

        fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)> {
            match self.name.as_str() {
                "web" => vec![("web", ConversationKind::Private)],
                "telegram" | "telegram.sales" => vec![("private", ConversationKind::Private)],
                _ => Vec::new(),
            }
        }

        fn is_local_only(&self) -> bool {
            self.name == "web"
        }

        fn allows_cross_chat(&self) -> bool {
            self.name != "web"
        }

        async fn send_text(&self, _external_chat_id: &str, _text: &str) -> Result<(), String> {
            Ok(())
        }

        async fn send_attachment(
            &self,
            _external_chat_id: &str,
            _file_path: &Path,
            _caption: Option<&str>,
        ) -> Result<String, String> {
            if self.name == "web" {
                Err("attachments not supported for web".to_string())
            } else {
                Ok("attachment".to_string())
            }
        }
    }

    #[tokio::test]
    async fn test_send_message_permission_denied_before_network() {
        let (db, dir) = test_db();
        let tool = SendMessageTool::new(
            test_registry(),
            db,
            "bot".into(),
            std::collections::HashMap::new(),
        );
        let result = tool
            .execute(json!({
                "chat_id": 200,
                "text": "hello",
                "__microclaw_auth": {
                    "caller_chat_id": 100,
                    "control_chat_ids": []
                }
            }))
            .await;
        assert!(result.is_error);
        assert!(result.content.contains("Permission denied"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_send_message_web_target_writes_to_db() {
        let (db, dir) = test_db();
        db.upsert_chat(999, Some("web-main"), "web").unwrap();

        let tool = SendMessageTool::new(
            test_registry(),
            db.clone(),
            "bot".into(),
            std::collections::HashMap::new(),
        );
        let result = tool
            .execute(json!({
                "chat_id": 999,
                "text": "hello web",
                "__microclaw_auth": {
                    "caller_chat_id": 999,
                    "control_chat_ids": []
                }
            }))
            .await;
        assert!(!result.is_error, "{}", result.content);

        let all = db.get_all_messages(999).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].content, "hello web");
        assert!(all[0].is_from_bot);
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_send_message_uses_channel_account_sender_name() {
        let (db, dir) = test_db();
        let chat_id = db
            .resolve_or_create_chat_id("telegram.sales", "9001", Some("sales"), "private")
            .unwrap();

        let mut registry = ChannelRegistry::new();
        registry.register(Arc::new(LocalOnlyAdapter {
            name: "telegram.sales".to_string(),
        }));
        let registry = Arc::new(registry);

        let mut channel_usernames = std::collections::HashMap::new();
        channel_usernames.insert("telegram.sales".to_string(), "sales_bot".to_string());
        let tool = SendMessageTool::new(
            registry,
            db.clone(),
            "default_bot".into(),
            channel_usernames,
        );
        let result = tool
            .execute(json!({
                "chat_id": chat_id,
                "text": "hello",
                "__microclaw_auth": {
                    "caller_chat_id": chat_id,
                    "control_chat_ids": []
                }
            }))
            .await;
        assert!(!result.is_error, "{}", result.content);
        let all = db.get_all_messages(chat_id).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].sender_name, "sales_bot");
        assert_eq!(all[0].content, "hello");
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_send_message_web_caller_cross_chat_denied() {
        let (db, dir) = test_db();
        db.upsert_chat(100, Some("web-main"), "web").unwrap();
        db.upsert_chat(200, Some("tg"), "private").unwrap();

        // Need telegram adapter registered for "private" chat type
        let mut registry = ChannelRegistry::new();
        registry.register(Arc::new(LocalOnlyAdapter { name: "web".into() }));
        registry.register(Arc::new(LocalOnlyAdapter {
            name: "telegram".into(),
        }));
        let registry = Arc::new(registry);

        let tool =
            SendMessageTool::new(registry, db, "bot".into(), std::collections::HashMap::new());
        let result = tool
            .execute(json!({
                "chat_id": 200,
                "text": "hello",
                "__microclaw_auth": {
                    "caller_chat_id": 100,
                    "control_chat_ids": [100]
                }
            }))
            .await;
        assert!(result.is_error);
        assert!(result
            .content
            .contains("web chats cannot operate on other chats"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_send_message_requires_text_or_attachment() {
        let (db, dir) = test_db();
        let tool = SendMessageTool::new(
            test_registry(),
            db,
            "bot".into(),
            std::collections::HashMap::new(),
        );
        let result = tool
            .execute(json!({
                "chat_id": 999,
                "text": "   "
            }))
            .await;
        assert!(result.is_error);
        assert!(result
            .content
            .contains("Provide text and/or attachment_path"));
        cleanup(&dir);
    }

    #[tokio::test]
    async fn test_send_attachment_non_telegram_rejected_without_network() {
        let (db, dir) = test_db();
        db.upsert_chat(999, Some("web-main"), "web").unwrap();

        let attachment = dir.join("sample.txt");
        std::fs::write(&attachment, "hello").unwrap();

        let tool = SendMessageTool::new(
            test_registry(),
            db,
            "bot".into(),
            std::collections::HashMap::new(),
        );
        let result = tool
            .execute(json!({
                "chat_id": 999,
                "attachment_path": attachment.to_string_lossy(),
                "caption": "test"
            }))
            .await;
        assert!(result.is_error);
        assert!(result.content.contains("not supported for web"));
        cleanup(&dir);
    }
    fn registry_with(name: &str) -> Arc<ChannelRegistry> {
        let mut registry = ChannelRegistry::new();
        registry.register(Arc::new(LocalOnlyAdapter { name: name.into() }));
        Arc::new(registry)
    }

    #[tokio::test]
    async fn a_relative_attachment_is_found_in_the_chat_workspace_and_its_tmp_folder() {
        let (db, dir) = test_db();
        db.upsert_chat(7, Some("tg-7"), "private").unwrap();
        let work = dir.join("work");
        let tool = SendMessageTool::new(
            registry_with("telegram"),
            db,
            "bot".into(),
            std::collections::HashMap::new(),
        )
        .with_working_dir(&work.to_string_lossy(), WorkingDirIsolation::Shared);

        let base = crate::engine::tools::resolve_tool_working_dir(
            &work,
            WorkingDirIsolation::Shared,
            &json!({}),
        );
        std::fs::create_dir_all(base.join("tmp")).unwrap();
        std::fs::write(base.join("report.txt"), "a").unwrap();
        std::fs::write(base.join("tmp").join("scratch.txt"), "b").unwrap();

        for name in ["report.txt", "scratch.txt"] {
            let result = tool
                .execute(json!({ "chat_id": 7, "attachment_path": name }))
                .await;
            assert!(!result.is_error, "{name}: {}", result.content);
        }
        let missing = tool
            .execute(json!({ "chat_id": 7, "attachment_path": "nope.txt" }))
            .await;
        assert!(missing.is_error);
        assert!(missing.content.contains("not found"), "{}", missing.content);
        cleanup(&dir);
    }

    #[tokio::test]
    async fn a_sensitive_file_is_not_sent_as_an_attachment() {
        let (db, dir) = test_db();
        db.upsert_chat(7, Some("tg-7"), "private").unwrap();
        let secret = dir.join(".ssh").join("id_rsa");
        std::fs::create_dir_all(secret.parent().unwrap()).unwrap();
        std::fs::write(&secret, "key").unwrap();
        let tool = SendMessageTool::new(
            registry_with("telegram"),
            db,
            "bot".into(),
            std::collections::HashMap::new(),
        );
        let result = tool
            .execute(json!({ "chat_id": 7, "attachment_path": secret.to_string_lossy() }))
            .await;
        assert!(result.is_error, "{}", result.content);
        cleanup(&dir);
    }
}
