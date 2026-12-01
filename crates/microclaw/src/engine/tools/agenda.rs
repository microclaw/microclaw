//! `agenda`: the bot's own list of things it means to do in a chat (1.2).
//!
//! Items are intents ("ask how the launch went on Friday"), watches ("when
//! someone mentions the release, remind them of the checklist") and the
//! open loops a dream found. Proactive turns (`proactive.*`) act on due
//! items and fired watches; users see and edit the list with `/agenda`, the
//! Web System page and `/api/v1/agenda`.

use async_trait::async_trait;
use serde_json::json;
use std::sync::Arc;

use crate::engine::internal::storage::db::{
    call_blocking, Database, NewAgendaItem, AGENDA_INTENT, AGENDA_WATCH,
};
use crate::protocol::llm_types::ToolDefinition;

use super::{auth_context_from_input, authorize_chat_access, schema_object, Tool, ToolResult};

pub struct AgendaTool {
    db: Arc<Database>,
}

impl AgendaTool {
    pub fn new(db: Arc<Database>) -> Self {
        Self { db }
    }
}

const MAX_OPEN_ITEMS_PER_CHAT: usize = 50;

/// A due intent this close to an active scheduled task is the same reminder.
const DUPLICATE_WINDOW_MINS: i64 = 15;

enum AddOutcome {
    Added(i64),
    Full,
    Covered(i64),
}

fn parse_utc(raw: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|t| t.with_timezone(&chrono::Utc))
}

#[async_trait]
impl Tool for AgendaTool {
    fn name(&self) -> &str {
        "agenda"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "agenda".into(),
            description: "Your own agenda for this chat: things you intend to do later. \
'add' an intent (with an optional due time, RFC 3339) or a watch (`watch_pattern`: a word or \
phrase; when it comes up in the chat you get a chance to act on `content`); 'list' the open \
items; 'done' or 'drop' an item by id. Only add what the user would welcome; the user can see \
and edit this list. Proactive follow-ups only happen where the operator enabled them. A reminder \
the user asked for at a set time belongs in schedule_task, not here; never both for the same \
moment."
                .into(),
            input_schema: schema_object(
                json!({
                    "action": {"type": "string", "enum": ["add", "list", "done", "drop"]},
                    "chat_id": {"type": "integer", "description": "The chat ID"},
                    "kind": {"type": "string", "enum": ["intent", "watch"], "description": "For add (default intent)"},
                    "content": {"type": "string", "description": "For add: what you mean to do"},
                    "due_at": {"type": "string", "description": "For add (intent): RFC 3339 time it becomes due"},
                    "watch_pattern": {"type": "string", "description": "For add (watch): word or phrase that fires it"},
                    "id": {"type": "integer", "description": "For done/drop"}
                }),
                &["action", "chat_id"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let Some(chat_id) = input.get("chat_id").and_then(|v| v.as_i64()) else {
            return ToolResult::error("Missing 'chat_id' parameter".into());
        };
        if let Err(e) = authorize_chat_access(&input, chat_id) {
            return ToolResult::error(e);
        }
        let action = input.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let text = |k: &str| {
            input
                .get(k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        match action {
            "list" => {
                let items = call_blocking(self.db.clone(), move |db| {
                    db.list_agenda_items(Some(chat_id), false, 50)
                })
                .await;
                match items {
                    Ok(items) if items.is_empty() => ToolResult::success("Agenda is empty.".into()),
                    Ok(items) => ToolResult::success(
                        items
                            .iter()
                            .map(|i| {
                                let mut line = format!("#{} [{}] {}", i.id, i.kind, i.content);
                                if let Some(p) = &i.watch_pattern {
                                    line.push_str(&format!(" (when \"{p}\" comes up)"));
                                }
                                if let Some(d) = &i.due_at {
                                    line.push_str(&format!(" (due {d})"));
                                }
                                line
                            })
                            .collect::<Vec<_>>()
                            .join("\n"),
                    ),
                    Err(e) => ToolResult::error(e.to_string()),
                }
            }
            "add" => {
                let Some(content) = text("content") else {
                    return ToolResult::error("'content' is required for add".into());
                };
                if content.chars().count() > 500 {
                    return ToolResult::error("'content' is longer than 500 characters".into());
                }
                let kind = match text("kind").as_deref() {
                    None | Some("intent") => AGENDA_INTENT,
                    Some("watch") => AGENDA_WATCH,
                    Some(other) => {
                        return ToolResult::error(format!("unknown kind '{other}'"));
                    }
                };
                let watch_pattern = text("watch_pattern");
                if kind == AGENDA_WATCH
                    && watch_pattern
                        .as_deref()
                        .is_none_or(|p| p.chars().count() < 2 || p.chars().count() > 80)
                {
                    return ToolResult::error(
                        "a watch needs 'watch_pattern' (2 to 80 characters)".into(),
                    );
                }
                let due_at = match text("due_at") {
                    None => None,
                    Some(d) => match chrono::DateTime::parse_from_rfc3339(&d) {
                        Ok(t) => Some(t.with_timezone(&chrono::Utc).to_rfc3339()),
                        Err(_) => {
                            return ToolResult::error(format!("'due_at' is not RFC 3339: {d}"))
                        }
                    },
                };
                let sender = auth_context_from_input(&input).and_then(|a| {
                    crate::engine::internal::storage::db::stable_sender_key(
                        &a.caller_channel,
                        a.sender_id.as_deref(),
                    )
                });
                let item = NewAgendaItem {
                    chat_id,
                    kind: kind.into(),
                    content,
                    sender,
                    watch_pattern: if kind == AGENDA_WATCH {
                        watch_pattern
                    } else {
                        None
                    },
                    due_at,
                    origin: "tool".into(),
                    source_message_id: None,
                };
                let res = call_blocking(self.db.clone(), move |db| {
                    let open =
                        db.list_agenda_items(Some(chat_id), false, MAX_OPEN_ITEMS_PER_CHAT)?;
                    if open.len() >= MAX_OPEN_ITEMS_PER_CHAT {
                        return Ok(AddOutcome::Full);
                    }
                    // 1.2.5: a live model scheduled a reminder and added an
                    // agenda intent for the same moment, so the user would
                    // have been pinged twice.
                    if let Some(due) = item.due_at.as_deref().and_then(parse_utc) {
                        let covering = db.get_tasks_for_chat(chat_id)?.into_iter().find(|t| {
                            t.status == "active"
                                && parse_utc(&t.next_run).is_some_and(|run| {
                                    (run - due).num_minutes().abs() <= DUPLICATE_WINDOW_MINS
                                })
                        });
                        if let Some(task) = covering {
                            return Ok(AddOutcome::Covered(task.id));
                        }
                    }
                    db.insert_agenda_item(&item).map(AddOutcome::Added)
                })
                .await;
                match res {
                    Ok(AddOutcome::Added(id)) => {
                        ToolResult::success(format!("Added agenda item #{id}."))
                    }
                    Ok(AddOutcome::Full) => ToolResult::error(format!(
                        "this chat already has {MAX_OPEN_ITEMS_PER_CHAT} open items; finish or drop some first"
                    )),
                    Ok(AddOutcome::Covered(task)) => ToolResult::error(format!(
                        "scheduled task #{task} already runs within {DUPLICATE_WINDOW_MINS} minutes of that time; \
                         it covers this, so no agenda item was added"
                    )),
                    Err(e) => ToolResult::error(e.to_string()),
                }
            }
            "done" | "drop" => {
                let Some(id) = input.get("id").and_then(|v| v.as_i64()) else {
                    return ToolResult::error("'id' is required".into());
                };
                let status = if action == "done" { "done" } else { "dropped" };
                match call_blocking(self.db.clone(), move |db| {
                    db.set_agenda_status(id, Some(chat_id), status)
                })
                .await
                {
                    Ok(true) => ToolResult::success(format!("Agenda item #{id} marked {status}.")),
                    Ok(false) => ToolResult::error(format!("no agenda item #{id} in this chat")),
                    Err(e) => ToolResult::error(e.to_string()),
                }
            }
            other => ToolResult::error(format!("unknown action '{other}'")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::internal::storage::db::test_support::{cleanup, test_db};

    #[tokio::test]
    async fn add_list_done_and_scoping() {
        let (db, dir) = test_db();
        let tool = AgendaTool::new(Arc::new(db));
        let add = tool
            .execute(json!({"action": "add", "chat_id": 4, "kind": "watch",
                "content": "remind them of the checklist", "watch_pattern": "release"}))
            .await;
        assert!(!add.is_error, "{}", add.content);
        let bad = tool
            .execute(json!({"action": "add", "chat_id": 4, "kind": "watch", "content": "x"}))
            .await;
        assert!(bad.is_error);
        let due = tool
            .execute(
                json!({"action": "add", "chat_id": 4, "content": "ask about launch",
                "due_at": "2026-12-01T09:00:00+08:00"}),
            )
            .await;
        assert!(!due.is_error, "{}", due.content);
        let list = tool.execute(json!({"action": "list", "chat_id": 4})).await;
        assert!(
            list.content.contains("when \"release\" comes up"),
            "{}",
            list.content
        );
        assert!(
            list.content.contains("due 2026-12-01T01:00:00+00:00"),
            "{}",
            list.content
        );
        // Another chat cannot close it.
        let other = tool
            .execute(json!({"action": "done", "chat_id": 5, "id": 1}))
            .await;
        assert!(other.is_error);
        let done = tool
            .execute(json!({"action": "done", "chat_id": 4, "id": 1}))
            .await;
        assert!(!done.is_error, "{}", done.content);
        cleanup(&dir);
    }

    #[tokio::test]
    async fn an_intent_covered_by_a_scheduled_reminder_is_not_added() {
        let (db, dir) = test_db();
        let db = Arc::new(db);
        db.create_scheduled_task(
            7,
            "check whether they took a break",
            "once",
            "2026-12-01T10:57:00-08:00",
            "2026-12-01T18:57:00+00:00",
        )
        .unwrap();
        let tool = AgendaTool::new(db.clone());
        let dup = tool
            .execute(
                json!({"action": "add", "chat_id": 7, "content": "check on them",
                "due_at": "2026-12-01T18:57:30+00:00"}),
            )
            .await;
        assert!(dup.is_error, "{}", dup.content);
        assert!(dup.content.contains("scheduled task #1"), "{}", dup.content);
        // Far from any reminder: added.
        let later = tool
            .execute(
                json!({"action": "add", "chat_id": 7, "content": "ask about the launch",
                "due_at": "2026-12-02T18:57:00+00:00"}),
            )
            .await;
        assert!(!later.is_error, "{}", later.content);
        cleanup(&dir);
    }
}
