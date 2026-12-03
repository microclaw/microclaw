//! Memory transparency: sender scoping, provenance, recall tracking and
//! compaction records (schema v47).

use super::*;

/// Which memories a turn may see (sender scoping in shared chats).
///
/// In a shared (group) chat a memory that belongs to one member is only
/// recalled when that member is the one being answered; chat-wide memories
/// (`sender` NULL) are visible to everyone. In a private chat everything in
/// the chat is visible.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryScope {
    /// The chat is shared by several people.
    pub shared: bool,
    /// The member being answered (`None` in a shared chat = nobody's
    /// personal memories, only chat-wide ones).
    pub sender: Option<String>,
    /// The answered person's other sender keys (linked with `/link`).
    pub linked: Vec<String>,
}

impl MemoryScope {
    /// No sender filter (private chats, operator views).
    pub fn unscoped() -> Self {
        Self::default()
    }

    /// Sender-scoped view of a shared chat.
    pub fn shared_for(sender: Option<&str>) -> Self {
        Self {
            shared: true,
            sender: normalize_sender(sender),
            linked: Vec::new(),
        }
    }

    /// A private chat with the person whose key is `sender`: everything in
    /// the chat, plus that person's own memories from their other chats.
    pub fn private_for(sender: Option<&str>) -> Self {
        Self {
            shared: false,
            sender: normalize_sender(sender),
            linked: Vec::new(),
        }
    }

    /// Add the person's other identities.
    pub fn with_linked(mut self, linked: Vec<String>) -> Self {
        let own = self.sender.clone();
        self.linked = linked
            .into_iter()
            .filter(|k| Some(k) != own.as_ref())
            .collect();
        self
    }

    /// The answered person's keys: the sender and every linked identity.
    pub fn owners(&self) -> Vec<String> {
        self.sender
            .iter()
            .chain(self.linked.iter())
            .cloned()
            .collect()
    }

    /// Whether `memory` (a memory of the current chat) is visible here.
    pub fn allows(&self, memory: &Memory) -> bool {
        if !self.shared {
            return true;
        }
        match normalize_sender(memory.sender.as_deref()) {
            None => true,
            Some(owner) => self.owners().contains(&owner),
        }
    }

    /// `{alias}sender IN (…)` over the owner keys, bound into `values`.
    fn owners_in(&self, alias: &str, values: &mut Vec<SqlValue>) -> Option<String> {
        let owners = self.owners();
        if owners.is_empty() {
            return None;
        }
        let params: Vec<String> = owners
            .into_iter()
            .map(|k| {
                values.push(SqlValue::from(k));
                format!("?{}", values.len())
            })
            .collect();
        Some(format!("{alias}sender IN ({})", params.join(", ")))
    }

    /// Owner condition of a shared chat (None when not shared): chat-wide
    /// memories and the answered person's own.
    fn sender_condition(&self, alias: &str, values: &mut Vec<SqlValue>) -> Option<String> {
        if !self.shared {
            return None;
        }
        let chat_wide = format!("{alias}sender IS NULL OR TRIM({alias}sender) = ''");
        Some(match self.owners_in(alias, values) {
            Some(mine) => format!("({chat_wide} OR {mine})"),
            None => format!("({chat_wide})"),
        })
    }

    /// Which rows a recall may read, given the chat bound at `?{chat_param}`:
    /// the chat and global memories (owner-filtered in a shared chat), and
    /// in a private chat also the person's own memories from other chats.
    /// Shared chats never pull memories from elsewhere.
    fn recall_condition(
        &self,
        alias: &str,
        chat_param: usize,
        values: &mut Vec<SqlValue>,
    ) -> String {
        let chat = format!("{alias}chat_id = ?{chat_param} OR {alias}chat_id IS NULL");
        if self.shared {
            let owner = self
                .sender_condition(alias, values)
                .expect("shared scope has a sender condition");
            return format!("({chat}) AND {owner}");
        }
        match self.owners_in(alias, values) {
            Some(mine) => format!("({chat} OR {mine})"),
            None => format!("({chat})"),
        }
    }
}

/// The stable owner key for a sender: `<channel>:<platform sender id>`.
///
/// Display names are not unique and anyone can change theirs, so a memory
/// is owned by the platform's sender id. `None` when the channel has no
/// stable id: no id given, and the web console and ACP (their callers are
/// operators). Such senders get chat-wide memories.
pub fn stable_sender_key(channel: &str, sender_id: Option<&str>) -> Option<String> {
    let channel = channel.trim();
    let id = sender_id.map(str::trim).filter(|s| !s.is_empty())?;
    let base = channel.split('.').next().unwrap_or(channel);
    if channel.is_empty() || matches!(base, "web" | "acp") {
        return None;
    }
    Some(format!("{channel}:{id}"))
}

/// Trimmed, non-empty sender name.
pub fn normalize_sender(sender: Option<&str>) -> Option<String> {
    sender
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Where a memory came from: written when the memory is created or
/// rewritten, shown by `/memory why` and the memory API.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryProvenance {
    /// Stable key of the member the memory belongs to (`None` = chat-wide).
    pub sender: Option<String>,
    /// That member's display name (label only).
    pub sender_name: Option<String>,
    /// The user message that led to the write.
    pub origin_message_id: Option<String>,
    /// Human-readable reason: tool call, reflector run, command.
    pub origin_detail: Option<String>,
}

/// A memory with the chat it belongs to, for listings.
#[derive(Debug, Clone)]
pub struct MemoryRecord {
    pub memory: Memory,
    pub chat_channel: Option<String>,
    pub external_chat_id: Option<String>,
    pub chat_title: Option<String>,
    pub chat_type: Option<String>,
}

/// Filter for [`Database::list_memory_records`].
#[derive(Debug, Clone, Default)]
pub struct MemoryListFilter {
    /// Memories of this chat plus global ones.
    pub chat_id: Option<i64>,
    /// Only global memories (chat_id NULL).
    pub global_only: bool,
    /// Exact owner; `Some("")` = chat-wide only.
    pub sender: Option<String>,
    /// Restrict to what this scope may see.
    pub scope: Option<MemoryScope>,
    /// Case-insensitive substring of the content.
    pub query: Option<String>,
    pub category: Option<String>,
    pub source: Option<String>,
    pub include_archived: bool,
    pub limit: usize,
    pub offset: usize,
}

/// One recall event: which memories went into which turn.
#[derive(Debug, Clone)]
pub struct MemoryRecall {
    pub id: i64,
    pub chat_id: i64,
    pub created_at: String,
    pub retrieval_method: String,
    pub candidate_count: i64,
    pub selected_count: i64,
    pub memory_ids: Vec<i64>,
    /// The user message the turn answered.
    pub message_id: Option<String>,
    /// Stable key of the member answered.
    pub sender: Option<String>,
    /// Their display name (label only).
    pub sender_name: Option<String>,
}

/// A `memory_supersede_edges` row.
#[derive(Debug, Clone)]
pub struct MemorySupersedeEdge {
    pub from_memory_id: i64,
    pub to_memory_id: i64,
    pub reason: Option<String>,
    pub created_at: String,
}

/// What a context compaction did, stored for inspection.
#[derive(Debug, Clone, Default)]
pub struct NewCompactionRecord {
    pub chat_id: i64,
    pub channel: String,
    pub method: String,
    pub messages_summarized: usize,
    pub messages_kept: usize,
    pub tokens_before: usize,
    pub tokens_after: usize,
    pub summary: String,
    /// JSON array of `{role, excerpt}` for every summarized message.
    pub summarized_json: String,
    /// JSON object `{user_messages: [...], files: [...]}` re-injected
    /// verbatim next to the summary.
    pub reinjected_json: String,
}

/// A stored compaction record.
#[derive(Debug, Clone)]
pub struct CompactionRecord {
    pub id: i64,
    pub chat_id: i64,
    pub channel: String,
    pub created_at: String,
    pub method: String,
    pub messages_summarized: i64,
    pub messages_kept: i64,
    pub tokens_before: i64,
    pub tokens_after: i64,
    pub summary: String,
    pub summarized_json: String,
    pub reinjected_json: String,
}

/// DB `chat_type` values that are always shared by several people.
const SHARED_CHAT_TYPES: &[&str] = &[
    "group",
    "supergroup",
    "channel",
    "telegram_group",
    "telegram_supergroup",
    "telegram_channel",
    "feishu_group",
    "irc_group",
    "slack",
    "webhook_group",
];

/// `true` for a DB `chat_type` that is shared by several people.
pub fn is_shared_chat_type(chat_type: &str) -> bool {
    SHARED_CHAT_TYPES.contains(&chat_type.trim())
}

fn compaction_from_row(row: &SqlRow) -> Result<CompactionRecord, MicroClawError> {
    Ok(CompactionRecord {
        id: row.get(0)?,
        chat_id: row.get(1)?,
        channel: row.get(2)?,
        created_at: row.get(3)?,
        method: row.get(4)?,
        messages_summarized: row.get(5)?,
        messages_kept: row.get(6)?,
        tokens_before: row.get(7)?,
        tokens_after: row.get(8)?,
        summary: row.get(9)?,
        summarized_json: row.get(10)?,
        reinjected_json: row.get(11)?,
    })
}

const COMPACTION_COLUMNS: &str = "id, chat_id, channel, created_at, method, messages_summarized, \
     messages_kept, tokens_before, tokens_after, summary, summarized_json, reinjected_json";

/// A memory-store row of [`record_select`]: the memory plus its own
/// `chat_channel` / `external_chat_id` (the chat columns are merged in from
/// the local database by [`Database::attach_chats`]).
fn record_parts_from_row(
    row: &SqlRow,
) -> Result<(Memory, Option<String>, Option<String>), MicroClawError> {
    Ok((memory_from_sql_row(row)?, row.get(19)?, row.get(20)?))
}

fn record_select() -> String {
    let columns = MEMORY_COLUMNS
        .split(',')
        .map(|c| format!("m.{}", c.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    format!("SELECT {columns}, m.chat_channel, m.external_chat_id FROM memories m")
}

fn stored_message_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    Ok(StoredMessage {
        id: row.get(0)?,
        chat_id: row.get(1)?,
        sender_name: row.get(2)?,
        content: row.get(3)?,
        is_from_bot: row.get::<_, i64>(4)? != 0,
        timestamp: row.get(5)?,
    })
}

impl Database {
    /// Merge each memory with the local `chats` row of its chat (title,
    /// type, and channel / external id when the memory has none).
    fn attach_chats(
        &self,
        parts: Vec<(Memory, Option<String>, Option<String>)>,
    ) -> Result<Vec<MemoryRecord>, MicroClawError> {
        type ChatCols = (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        );
        let mut chats: std::collections::HashMap<i64, ChatCols> = std::collections::HashMap::new();
        {
            let conn = self.lock_conn();
            let mut stmt = conn.prepare_cached(
                "SELECT channel, external_chat_id, chat_title, chat_type
                 FROM chats WHERE chat_id = ?1",
            )?;
            for (memory, _, _) in &parts {
                let Some(cid) = memory.chat_id else { continue };
                if chats.contains_key(&cid) {
                    continue;
                }
                if let Some(cols) = stmt
                    .query_row(params![cid], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                    })
                    .optional()?
                {
                    chats.insert(cid, cols);
                }
            }
        }
        Ok(parts
            .into_iter()
            .map(|(memory, chat_channel, external_chat_id)| {
                let chat = memory.chat_id.and_then(|cid| chats.get(&cid));
                MemoryRecord {
                    chat_channel: chat_channel.or_else(|| chat.and_then(|c| c.0.clone())),
                    external_chat_id: external_chat_id.or_else(|| chat.and_then(|c| c.1.clone())),
                    chat_title: chat.and_then(|c| c.2.clone()),
                    chat_type: chat.and_then(|c| c.3.clone()),
                    memory,
                }
            })
            .collect())
    }

    /// Record who a memory belongs to and why it was written. `set_sender`
    /// also overwrites the owner (creation, explicit re-scoping); otherwise
    /// only the origin fields that are `Some` are replaced.
    pub fn annotate_memory(
        &self,
        id: i64,
        provenance: &MemoryProvenance,
        set_sender: bool,
    ) -> Result<bool, MicroClawError> {
        let sender = normalize_sender(provenance.sender.as_deref());
        let sender_name = sender
            .as_ref()
            .and_then(|_| normalize_sender(provenance.sender_name.as_deref()));
        let origin_message_id = provenance.origin_message_id.clone();
        let origin_detail = provenance.origin_detail.clone();
        let rows = self.memory(move |tx| {
            if set_sender {
                tx.execute(
                    "UPDATE memories
                     SET sender = ?1,
                         sender_name = ?5,
                         origin_message_id = COALESCE(?2, origin_message_id),
                         origin_detail = COALESCE(?3, origin_detail)
                     WHERE id = ?4",
                    sqlp![sender, origin_message_id, origin_detail, id, sender_name],
                )
            } else {
                tx.execute(
                    "UPDATE memories
                     SET origin_message_id = COALESCE(?1, origin_message_id),
                         origin_detail = COALESCE(?2, origin_detail)
                     WHERE id = ?3",
                    sqlp![origin_message_id, origin_detail, id],
                )
            }
        })?;
        Ok(rows > 0)
    }

    /// Set the same `origin_detail` on several memories (the reflector names
    /// its run once the run row exists).
    pub fn set_memories_origin_detail(
        &self,
        ids: &[i64],
        detail: &str,
    ) -> Result<usize, MicroClawError> {
        self.memory(|tx| {
            let mut changed = 0usize;
            for id in ids {
                changed += tx.execute(
                    "UPDATE memories SET origin_detail = ?1 WHERE id = ?2",
                    sqlp![detail, *id],
                )?;
            }
            Ok(changed)
        })
    }

    /// Memories for prompt injection, filtered by `scope`.
    pub fn get_memories_for_context_scoped(
        &self,
        chat_id: i64,
        limit: usize,
        scope: &MemoryScope,
    ) -> Result<Vec<Memory>, MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        let mut values = vec![
            SqlValue::from(chat_id),
            SqlValue::from(limit),
            SqlValue::from(now),
        ];
        let rows = scope.recall_condition("", 1, &mut values);
        let sql = format!(
            "SELECT {MEMORY_COLUMNS}
             FROM memories
             WHERE {rows}
               AND is_archived = 0
               AND confidence >= 0.45
               AND (expires_at IS NULL OR expires_at > ?3)
             ORDER BY updated_at DESC LIMIT ?2"
        );
        self.memory(move |tx| {
            tx.query(&sql, &values)?
                .iter()
                .map(memory_from_sql_row)
                .collect()
        })
    }

    /// Keyword search filtered by `scope`.
    pub fn search_memories_scoped(
        &self,
        chat_id: i64,
        query: &str,
        limit: usize,
        include_archived: bool,
        broad_recall: bool,
        scope: &MemoryScope,
    ) -> Result<Vec<Memory>, MicroClawError> {
        let pattern = format!("%{}%", query.to_lowercase());
        let now = chrono::Utc::now().to_rfc3339();
        let mut values = vec![
            SqlValue::from(chat_id),
            SqlValue::from(pattern),
            SqlValue::from(limit),
            SqlValue::from(now),
        ];
        let rows = scope.recall_condition("", 1, &mut values);
        let mut sql = format!(
            "SELECT {MEMORY_COLUMNS}
             FROM memories
             WHERE {rows}
               AND LOWER(content) LIKE ?2
               AND (expires_at IS NULL OR expires_at > ?4)"
        );
        if !include_archived {
            sql.push_str(" AND is_archived = 0");
        }
        if !broad_recall {
            sql.push_str(" AND confidence >= 0.45");
        }
        sql.push_str(" ORDER BY confidence DESC, updated_at DESC LIMIT ?3");
        self.memory(move |tx| {
            tx.query(&sql, &values)?
                .iter()
                .map(memory_from_sql_row)
                .collect()
        })
    }

    /// Memories with their chat, for `/memory` and the memory API.
    /// Returns the page and the total number of matches.
    pub fn list_memory_records(
        &self,
        filter: &MemoryListFilter,
    ) -> Result<(Vec<MemoryRecord>, i64), MicroClawError> {
        let mut conds: Vec<String> = Vec::new();
        let mut values: Vec<SqlValue> = Vec::new();
        fn bind(values: &mut Vec<SqlValue>, v: SqlValue) -> usize {
            values.push(v);
            values.len()
        }
        if filter.global_only {
            conds.push("m.chat_id IS NULL".into());
        } else if let Some(chat_id) = filter.chat_id {
            let i = bind(&mut values, chat_id.into());
            conds.push(format!("(m.chat_id = ?{i} OR m.chat_id IS NULL)"));
        }
        if let Some(sender) = filter.sender.as_deref() {
            match normalize_sender(Some(sender)) {
                None => conds.push("(m.sender IS NULL OR TRIM(m.sender) = '')".into()),
                Some(sender) => {
                    let i = bind(&mut values, sender.into());
                    conds.push(format!("m.sender = ?{i}"));
                }
            }
        }
        if let Some(scope) = filter.scope.as_ref() {
            if let Some(cond) = scope.sender_condition("m.", &mut values) {
                conds.push(cond);
            }
        }
        if let Some(q) = filter
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
        {
            let i = bind(&mut values, format!("%{}%", q.to_lowercase()).into());
            conds.push(format!("LOWER(m.content) LIKE ?{i}"));
        }
        if let Some(category) = filter
            .category
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
        {
            let i = bind(&mut values, category.to_ascii_uppercase().into());
            conds.push(format!("m.category = ?{i}"));
        }
        if let Some(source) = filter
            .source
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
        {
            let i = bind(&mut values, source.to_string().into());
            conds.push(format!("m.source = ?{i}"));
        }
        if !filter.include_archived {
            conds.push("m.is_archived = 0".into());
        }
        let where_sql = if conds.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conds.join(" AND "))
        };
        let limit = filter.limit.clamp(1, 500);
        let offset = filter.offset;
        let count_sql = format!("SELECT COUNT(*) FROM memories m{where_sql}");
        let page_sql = format!(
            "{}{where_sql} ORDER BY m.updated_at DESC, m.id DESC LIMIT {limit} OFFSET {offset}",
            record_select()
        );
        let (parts, total) = self.memory(move |tx| {
            let total: i64 = query_value(tx, &count_sql, &values)?.unwrap_or(0);
            let parts = tx
                .query(&page_sql, &values)?
                .iter()
                .map(record_parts_from_row)
                .collect::<Result<Vec<_>, _>>()?;
            Ok((parts, total))
        })?;
        Ok((self.attach_chats(parts)?, total))
    }

    /// One memory with its chat.
    pub fn get_memory_record(&self, id: i64) -> Result<Option<MemoryRecord>, MicroClawError> {
        let sql = format!("{} WHERE m.id = ?1", record_select());
        let parts = self.memory(move |tx| {
            tx.query_opt(&sql, sqlp![id])?
                .as_ref()
                .map(record_parts_from_row)
                .transpose()
        })?;
        match parts {
            Some(parts) => Ok(self.attach_chats(vec![parts])?.into_iter().next()),
            None => Ok(None),
        }
    }

    /// Remove a memory for good: the row, its supersede edges and its
    /// vector. Returns false when no such memory exists.
    pub fn forget_memory(&self, id: i64) -> Result<bool, MicroClawError> {
        let rows = self.memory(|tx| {
            // Postgres: `memory_embeddings` rows go with the memory
            // (ON DELETE CASCADE).
            let rows = tx.execute("DELETE FROM memories WHERE id = ?1", sqlp![id])?;
            tx.execute(
                "DELETE FROM memory_supersede_edges WHERE from_memory_id = ?1 OR to_memory_id = ?1",
                sqlp![id],
            )?;
            if !tx.is_postgres() {
                let has_vec = tx
                    .query_opt(
                        "SELECT 1 FROM sqlite_master WHERE name = 'memories_vec'",
                        &[],
                    )?
                    .is_some();
                if has_vec {
                    // The vec0 module is only loaded with the sqlite-vec
                    // feature; a failure here leaves an orphan vector that
                    // never matches a row.
                    let _ = tx.execute("DELETE FROM memories_vec WHERE rowid = ?1", sqlp![id]);
                }
            }
            Ok(rows)
        })?;
        Ok(rows > 0)
    }

    /// Rewrite a memory's text as a user correction: confidence at least
    /// 0.95, source `user_fix`, unarchived, the old embedding dropped.
    pub fn correct_memory(
        &self,
        id: i64,
        content: &str,
        category: Option<&str>,
        detail: &str,
    ) -> Result<bool, MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        let rows = self.memory(|tx| {
            tx.execute(
                "UPDATE memories
                 SET content = ?1,
                     category = COALESCE(?2, category),
                     updated_at = ?3,
                     embedding_model = NULL,
                     confidence = CASE WHEN confidence > 0.95 THEN confidence ELSE 0.95 END,
                     source = 'user_fix',
                     origin_detail = ?4,
                     last_seen_at = ?3,
                     is_archived = 0,
                     archived_at = NULL
                 WHERE id = ?5",
                sqlp![content, category, now, detail, id],
            )
        })?;
        Ok(rows > 0)
    }

    /// Change who a memory belongs to (`None` = chat-wide). `sender` is
    /// the stable key, `sender_name` a display label.
    pub fn set_memory_sender(
        &self,
        id: i64,
        sender: Option<&str>,
        sender_name: Option<&str>,
    ) -> Result<bool, MicroClawError> {
        let sender = normalize_sender(sender);
        let name = sender.as_ref().and_then(|_| normalize_sender(sender_name));
        let now = chrono::Utc::now().to_rfc3339();
        let rows = self.memory(move |tx| {
            tx.execute(
                "UPDATE memories SET sender = ?1, sender_name = ?4, updated_at = ?2 WHERE id = ?3",
                sqlp![sender, now, id, name],
            )
        })?;
        Ok(rows > 0)
    }

    /// Log one recall (which memories went into which turn) and stamp the
    /// recalled memories. Returns the recall id.
    #[allow(clippy::too_many_arguments)]
    pub fn record_memory_recall(
        &self,
        chat_id: i64,
        retrieval_method: &str,
        candidate_count: usize,
        memory_ids: &[i64],
        omitted_count: usize,
        tokens_est: usize,
        message_id: Option<&str>,
        sender: Option<&str>,
        sender_name: Option<&str>,
    ) -> Result<i64, MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        let ids_json = serde_json::to_string(memory_ids)?;
        self.memory(|tx| {
            let recall_id = tx.insert_id(
                "INSERT INTO memory_injection_logs
                    (chat_id, created_at, retrieval_method, candidate_count, selected_count,
                     omitted_count, tokens_est, memory_ids, message_id, sender, sender_name)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 RETURNING id",
                sqlp![
                    chat_id,
                    &now,
                    retrieval_method,
                    candidate_count,
                    memory_ids.len(),
                    omitted_count,
                    tokens_est,
                    &ids_json,
                    message_id,
                    sender,
                    sender_name
                ],
            )?;
            for id in memory_ids {
                tx.execute(
                    "UPDATE memories
                     SET last_recalled_at = ?1, last_recall_id = ?2,
                         recall_count = COALESCE(recall_count, 0) + 1
                     WHERE id = ?3",
                    sqlp![&now, recall_id, *id],
                )?;
            }
            Ok(recall_id)
        })
    }

    /// The most recent recall that included memory `id`.
    pub fn get_last_memory_recall(&self, id: i64) -> Result<Option<MemoryRecall>, MicroClawError> {
        self.memory(|tx| {
            let recall_id: Option<i64> = query_value::<Option<i64>>(
                tx,
                "SELECT last_recall_id FROM memories WHERE id = ?1",
                sqlp![id],
            )?
            .flatten();
            let Some(recall_id) = recall_id else {
                return Ok(None);
            };
            let Some(row) = tx.query_opt(
                "SELECT id, chat_id, created_at, retrieval_method, candidate_count, selected_count,
                        memory_ids, message_id, sender, sender_name
                 FROM memory_injection_logs WHERE id = ?1",
                sqlp![recall_id],
            )?
            else {
                return Ok(None);
            };
            let ids: Option<String> = row.get(6)?;
            Ok(Some(MemoryRecall {
                id: row.get(0)?,
                chat_id: row.get(1)?,
                created_at: row.get(2)?,
                retrieval_method: row.get(3)?,
                candidate_count: row.get(4)?,
                selected_count: row.get(5)?,
                memory_ids: ids
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default(),
                message_id: row.get(7)?,
                sender: row.get(8)?,
                sender_name: row.get(9)?,
            }))
        })
    }

    /// Supersede edges that touch memory `id`, oldest first.
    pub fn get_memory_supersede_edges(
        &self,
        id: i64,
    ) -> Result<Vec<MemorySupersedeEdge>, MicroClawError> {
        self.memory(|tx| {
            tx.query(
                "SELECT from_memory_id, to_memory_id, reason, created_at
                 FROM memory_supersede_edges
                 WHERE from_memory_id = ?1 OR to_memory_id = ?1
                 ORDER BY created_at ASC, id ASC",
                sqlp![id],
            )?
            .iter()
            .map(|row| {
                Ok(MemorySupersedeEdge {
                    from_memory_id: row.get(0)?,
                    to_memory_id: row.get(1)?,
                    reason: row.get(2)?,
                    created_at: row.get(3)?,
                })
            })
            .collect()
        })
    }

    /// One reflector run by id.
    pub fn get_memory_reflector_run(
        &self,
        id: i64,
    ) -> Result<Option<MemoryReflectorRun>, MicroClawError> {
        self.memory(|tx| {
            tx.query_opt(
                "SELECT id, chat_id, started_at, finished_at, extracted_count, inserted_count,
                        updated_count, skipped_count, dedup_method, parse_ok, error_text
                 FROM memory_reflector_runs WHERE id = ?1",
                sqlp![id],
            )?
            .map(|row| {
                Ok(MemoryReflectorRun {
                    id: row.get(0)?,
                    chat_id: row.get(1)?,
                    started_at: row.get(2)?,
                    finished_at: row.get(3)?,
                    extracted_count: row.get(4)?,
                    inserted_count: row.get(5)?,
                    updated_count: row.get(6)?,
                    skipped_count: row.get(7)?,
                    dedup_method: row.get(8)?,
                    parse_ok: row.get(9)?,
                    error_text: row.get(10)?,
                })
            })
            .transpose()
        })
    }

    /// A stored message by its id within a chat.
    pub fn get_chat_message(
        &self,
        chat_id: i64,
        message_id: &str,
    ) -> Result<Option<StoredMessage>, MicroClawError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id, chat_id, sender_name, content, is_from_bot, timestamp
             FROM messages WHERE chat_id = ?1 AND id = ?2",
            params![chat_id, message_id],
            stored_message_from_row,
        )
        .optional()
        .map_err(Into::into)
    }

    /// The latest message a person (not the bot) sent in a chat, skipping
    /// slash commands: the message the current turn answers.
    pub fn latest_user_message(
        &self,
        chat_id: i64,
    ) -> Result<Option<StoredMessage>, MicroClawError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id, chat_id, sender_name, content, is_from_bot, timestamp
             FROM messages
             WHERE chat_id = ?1 AND is_from_bot = 0 AND LTRIM(content) NOT LIKE '/%'
             ORDER BY timestamp DESC, rowid DESC
             LIMIT 1",
            params![chat_id],
            stored_message_from_row,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Whether a chat is shared by several people: a group chat type, or
    /// more than one person has written in it recently.
    pub fn chat_is_shared(&self, chat_id: i64) -> Result<bool, MicroClawError> {
        let conn = self.lock_conn();
        let chat_type: Option<String> = conn
            .query_row(
                "SELECT chat_type FROM chats WHERE chat_id = ?1",
                params![chat_id],
                |row| row.get(0),
            )
            .optional()?;
        if chat_type.as_deref().is_some_and(is_shared_chat_type) {
            return Ok(true);
        }
        // Several people: count stable sender ids where known (a rename is
        // not a second person), display names otherwise.
        let senders: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT who) FROM
                (SELECT COALESCE(s.sender_key, 'name:' || m.sender_name) AS who
                 FROM messages m
                 LEFT JOIN message_senders s ON s.chat_id = m.chat_id AND s.message_id = m.id
                 WHERE m.chat_id = ?1 AND m.is_from_bot = 0
                 ORDER BY m.timestamp DESC LIMIT 500)",
            params![chat_id],
            |row| row.get(0),
        )?;
        Ok(senders > 1)
    }

    /// Remember the stable sender key of a stored message.
    pub fn record_message_sender(
        &self,
        chat_id: i64,
        message_id: &str,
        sender_key: &str,
    ) -> Result<(), MicroClawError> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT OR REPLACE INTO message_senders (chat_id, message_id, sender_key)
             VALUES (?1, ?2, ?3)",
            params![chat_id, message_id, sender_key],
        )?;
        Ok(())
    }

    /// Stable sender keys of the given messages of a chat (those that have one).
    pub fn message_sender_keys(
        &self,
        chat_id: i64,
        message_ids: &[String],
    ) -> Result<std::collections::HashMap<String, String>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT sender_key FROM message_senders WHERE chat_id = ?1 AND message_id = ?2",
        )?;
        let mut out = std::collections::HashMap::new();
        for id in message_ids {
            if let Some(key) = stmt
                .query_row(params![chat_id, id], |row| row.get::<_, String>(0))
                .optional()?
            {
                out.insert(id.clone(), key);
            }
        }
        Ok(out)
    }

    /// Store what a compaction summarized. Returns the record id.
    pub fn insert_compaction_record(
        &self,
        record: &NewCompactionRecord,
    ) -> Result<i64, MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        self.memory(|tx| {
            tx.insert_id(
                "INSERT INTO compaction_records
                    (chat_id, channel, created_at, method, messages_summarized, messages_kept,
                     tokens_before, tokens_after, summary, summarized_json, reinjected_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 RETURNING id",
                sqlp![
                    record.chat_id,
                    &record.channel,
                    now,
                    &record.method,
                    record.messages_summarized,
                    record.messages_kept,
                    record.tokens_before,
                    record.tokens_after,
                    &record.summary,
                    &record.summarized_json,
                    &record.reinjected_json
                ],
            )
        })
    }

    /// Compaction records, newest first, optionally for one chat. Returns
    /// the page and the total.
    pub fn list_compaction_records(
        &self,
        chat_id: Option<i64>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<CompactionRecord>, i64), MicroClawError> {
        let limit = limit.clamp(1, 200) as i64;
        let offset = offset as i64;
        self.memory(|tx| {
            let (total, rows) = if let Some(cid) = chat_id {
                let total = query_value::<i64>(
                    tx,
                    "SELECT COUNT(*) FROM compaction_records WHERE chat_id = ?1",
                    sqlp![cid],
                )?;
                let rows = tx.query(
                    &format!(
                        "SELECT {COMPACTION_COLUMNS} FROM compaction_records WHERE chat_id = ?1
                         ORDER BY created_at DESC, id DESC LIMIT ?2 OFFSET ?3"
                    ),
                    sqlp![cid, limit, offset],
                )?;
                (total, rows)
            } else {
                let total = query_value::<i64>(tx, "SELECT COUNT(*) FROM compaction_records", &[])?;
                let rows = tx.query(
                    &format!(
                        "SELECT {COMPACTION_COLUMNS} FROM compaction_records
                         ORDER BY created_at DESC, id DESC LIMIT ?1 OFFSET ?2"
                    ),
                    sqlp![limit, offset],
                )?;
                (total, rows)
            };
            let rows = rows
                .iter()
                .map(compaction_from_row)
                .collect::<Result<Vec<_>, _>>()?;
            Ok((rows, total.unwrap_or(0)))
        })
    }

    /// One compaction record.
    pub fn get_compaction_record(
        &self,
        id: i64,
    ) -> Result<Option<CompactionRecord>, MicroClawError> {
        self.memory(|tx| {
            tx.query_opt(
                &format!("SELECT {COMPACTION_COLUMNS} FROM compaction_records WHERE id = ?1"),
                sqlp![id],
            )?
            .as_ref()
            .map(compaction_from_row)
            .transpose()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::internal::storage::db::test_support::*;

    fn msg(id: &str, chat_id: i64, sender: &str, content: &str, ts: &str) -> StoredMessage {
        StoredMessage {
            id: id.into(),
            chat_id,
            sender_name: sender.into(),
            content: content.into(),
            is_from_bot: false,
            timestamp: ts.into(),
        }
    }

    #[test]
    fn scoped_context_hides_other_members_memories_in_shared_chats() {
        let (db, dir) = test_db();
        let alice = db
            .insert_memory(Some(5), "Alice is vegetarian", "PROFILE")
            .unwrap();
        let bob = db
            .insert_memory(Some(5), "Bob is allergic to nuts", "PROFILE")
            .unwrap();
        let shared = db
            .insert_memory(Some(5), "Standup is at 10:00", "KNOWLEDGE")
            .unwrap();
        for (id, sender) in [(alice, "alice"), (bob, "bob")] {
            db.annotate_memory(
                id,
                &MemoryProvenance {
                    sender: Some(sender.into()),
                    ..Default::default()
                },
                true,
            )
            .unwrap();
        }
        let ids = |scope: &MemoryScope| {
            let mut v: Vec<i64> = db
                .get_memories_for_context_scoped(5, 50, scope)
                .unwrap()
                .into_iter()
                .map(|m| m.id)
                .collect();
            v.sort();
            v
        };
        assert_eq!(ids(&MemoryScope::unscoped()), vec![alice, bob, shared]);
        assert_eq!(
            ids(&MemoryScope::shared_for(Some("bob"))),
            vec![bob, shared]
        );
        assert_eq!(ids(&MemoryScope::shared_for(None)), vec![shared]);
        let found = db
            .search_memories_scoped(
                5,
                "is",
                50,
                false,
                true,
                &MemoryScope::shared_for(Some("alice")),
            )
            .unwrap();
        assert!(found.iter().all(|m| m.id != bob));
        assert!(found.iter().any(|m| m.id == alice));

        let (rows, total) = db
            .list_memory_records(&MemoryListFilter {
                chat_id: Some(5),
                scope: Some(MemoryScope::shared_for(Some("alice"))),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 2);
        assert!(rows.iter().all(|r| r.memory.id != bob));
        cleanup(&dir);
    }

    #[test]
    fn recall_is_recorded_per_memory() {
        let (db, dir) = test_db();
        let a = db.insert_memory(Some(5), "fact one", "KNOWLEDGE").unwrap();
        let b = db.insert_memory(Some(5), "fact two", "KNOWLEDGE").unwrap();
        let recall = db
            .record_memory_recall(
                5,
                "layered",
                2,
                &[a],
                1,
                40,
                Some("m-1"),
                Some("webhook:alice-id"),
                Some("alice"),
            )
            .unwrap();
        let m = db.get_memory_by_id(a).unwrap().unwrap();
        assert_eq!(m.recall_count, 1);
        assert!(m.last_recalled_at.is_some());
        let last = db.get_last_memory_recall(a).unwrap().unwrap();
        assert_eq!(last.id, recall);
        assert_eq!(last.memory_ids, vec![a]);
        assert_eq!(last.message_id.as_deref(), Some("m-1"));
        assert!(db.get_last_memory_recall(b).unwrap().is_none());
        cleanup(&dir);
    }

    #[test]
    fn forget_and_correct() {
        let (db, dir) = test_db();
        let a = db
            .insert_memory(Some(5), "wrong fact", "KNOWLEDGE")
            .unwrap();
        assert!(db
            .correct_memory(a, "right fact", None, "/memory fix")
            .unwrap());
        let m = db.get_memory_by_id(a).unwrap().unwrap();
        assert_eq!(m.content, "right fact");
        assert_eq!(m.source, "user_fix");
        assert!(m.confidence >= 0.95);
        assert!(db.forget_memory(a).unwrap());
        assert!(db.get_memory_by_id(a).unwrap().is_none());
        assert!(!db.forget_memory(a).unwrap());
        cleanup(&dir);
    }

    #[test]
    fn shared_chat_detection_and_latest_user_message() {
        let (db, dir) = test_db();
        db.upsert_chat(1, Some("dm"), "private").unwrap();
        db.upsert_chat(2, Some("team"), "webhook_group").unwrap();
        db.store_message(&msg("a1", 1, "alice", "hi", "2026-01-01T00:00:01Z"))
            .unwrap();
        db.store_message(&msg("a2", 1, "alice", "/memory", "2026-01-01T00:00:02Z"))
            .unwrap();
        assert!(!db.chat_is_shared(1).unwrap());
        assert!(db.chat_is_shared(2).unwrap());
        assert_eq!(db.latest_user_message(1).unwrap().unwrap().id, "a1");
        db.store_message(&msg("b1", 1, "bob", "hey", "2026-01-01T00:00:03Z"))
            .unwrap();
        assert!(db.chat_is_shared(1).unwrap(), "two people wrote here");
        assert_eq!(
            db.get_chat_message(1, "b1").unwrap().unwrap().sender_name,
            "bob"
        );
        cleanup(&dir);
    }

    #[test]
    fn compaction_records_round_trip() {
        let (db, dir) = test_db();
        let id = db
            .insert_compaction_record(&NewCompactionRecord {
                chat_id: 9,
                channel: "web".into(),
                method: "summarized".into(),
                messages_summarized: 12,
                messages_kept: 4,
                tokens_before: 9000,
                tokens_after: 1200,
                summary: "The user is planning a trip.".into(),
                summarized_json: "[]".into(),
                reinjected_json: "{}".into(),
            })
            .unwrap();
        let (rows, total) = db.list_compaction_records(Some(9), 10, 0).unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows[0].id, id);
        assert_eq!(db.list_compaction_records(Some(8), 10, 0).unwrap().1, 0);
        assert_eq!(
            db.get_compaction_record(id)
                .unwrap()
                .unwrap()
                .messages_summarized,
            12
        );
        cleanup(&dir);
    }

    #[test]
    fn stable_sender_keys_only_for_channels_with_stable_ids() {
        assert_eq!(
            stable_sender_key("telegram", Some("123")).as_deref(),
            Some("telegram:123")
        );
        assert_eq!(
            stable_sender_key("webhook.team", Some(" u-1 ")).as_deref(),
            Some("webhook.team:u-1")
        );
        // Operator consoles and unknown senders fall back to chat-wide.
        assert_eq!(stable_sender_key("web", Some("web-user")), None);
        assert_eq!(stable_sender_key("acp", Some("x")), None);
        assert_eq!(stable_sender_key("discord", None), None);
        assert_eq!(stable_sender_key("discord", Some("  ")), None);
    }

    #[test]
    fn a_rename_is_not_a_second_person() {
        let (db, dir) = test_db();
        db.upsert_chat(3, Some("dm"), "private").unwrap();
        db.store_message(&msg("x1", 3, "alice", "hi", "2026-01-01T00:00:01Z"))
            .unwrap();
        db.record_message_sender(3, "x1", "telegram:1").unwrap();
        db.store_message(&msg("x2", 3, "Ally", "hi again", "2026-01-01T00:00:02Z"))
            .unwrap();
        db.record_message_sender(3, "x2", "telegram:1").unwrap();
        assert!(!db.chat_is_shared(3).unwrap());
        cleanup(&dir);
    }

    #[cfg(feature = "memory-postgres")]
    #[test]
    fn postgres_memory_records_round_trip() {
        use crate::engine::internal::storage::db::memstore::tests::postgres_test_db;
        let Some((_dir, db)) = postgres_test_db() else {
            return;
        };
        db.upsert_chat(5, Some("team"), "webhook_group").unwrap();
        let insert = |content: &str, chat_id: Option<i64>| {
            let content = content.to_string();
            db.memory(move |tx| {
                tx.insert_id(
                    "INSERT INTO memories (chat_id, content, category, created_at, updated_at,
                        confidence, source, last_seen_at)
                     VALUES (?1, ?2, 'PROFILE', ?3, ?3, 0.8, 'test', ?3) RETURNING id",
                    sqlp![chat_id, content, chrono::Utc::now().to_rfc3339()],
                )
            })
            .unwrap()
        };
        let alice = insert("Alice is vegetarian", Some(5));
        let bob = insert("Bob is allergic to nuts", Some(5));
        let global = insert("Standup is at 10:00", None);
        for (id, sender) in [(alice, "webhook:alice"), (bob, "webhook:bob")] {
            assert!(db
                .annotate_memory(
                    id,
                    &MemoryProvenance {
                        sender: Some(sender.into()),
                        sender_name: Some(sender.trim_start_matches("webhook:").into()),
                        origin_message_id: Some("m-1".into()),
                        origin_detail: Some("test".into()),
                    },
                    true,
                )
                .unwrap());
        }
        db.set_memories_origin_detail(&[alice], "reflector run 1")
            .unwrap();

        let scope = MemoryScope::shared_for(Some("webhook:alice"));
        let mut ids: Vec<i64> = db
            .get_memories_for_context_scoped(5, 50, &scope)
            .unwrap()
            .into_iter()
            .map(|m| m.id)
            .collect();
        ids.sort();
        assert_eq!(ids, vec![alice, global]);
        let found = db
            .search_memories_scoped(5, "IS", 50, false, false, &scope)
            .unwrap();
        assert!(found.iter().any(|m| m.id == alice));
        assert!(found.iter().all(|m| m.id != bob));

        let (rows, total) = db
            .list_memory_records(&MemoryListFilter {
                chat_id: Some(5),
                scope: Some(scope.clone()),
                query: Some("vegetarian".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows[0].memory.id, alice);
        assert_eq!(rows[0].chat_title.as_deref(), Some("team"));
        assert_eq!(rows[0].chat_type.as_deref(), Some("webhook_group"));
        assert_eq!(
            rows[0].memory.origin_detail.as_deref(),
            Some("reflector run 1")
        );
        assert_eq!(
            db.list_memory_records(&MemoryListFilter {
                sender: Some(String::new()),
                limit: 10,
                ..Default::default()
            })
            .unwrap()
            .1,
            1
        );

        let recall = db
            .record_memory_recall(
                5,
                "layered",
                3,
                &[alice, global],
                1,
                40,
                Some("m-2"),
                Some("webhook:alice"),
                Some("alice"),
            )
            .unwrap();
        let last = db.get_last_memory_recall(alice).unwrap().unwrap();
        assert_eq!(last.id, recall);
        assert_eq!(last.memory_ids, vec![alice, global]);
        assert_eq!(last.sender.as_deref(), Some("webhook:alice"));
        assert!(db.get_last_memory_recall(bob).unwrap().is_none());
        let record = db.get_memory_record(alice).unwrap().unwrap();
        assert_eq!(record.memory.recall_count, 1);
        assert!(record.memory.last_recalled_at.is_some());

        assert!(db
            .correct_memory(
                bob,
                "Bob is allergic to peanuts",
                Some("knowledge"),
                "/memory fix"
            )
            .unwrap());
        let bob_record = db.get_memory_record(bob).unwrap().unwrap().memory;
        assert_eq!(bob_record.content, "Bob is allergic to peanuts");
        assert_eq!(bob_record.source, "user_fix");
        assert!((bob_record.confidence - 0.95).abs() < 1e-9);
        assert!(db.set_memory_sender(bob, None, Some("bob")).unwrap());
        assert!(db
            .get_memory_record(bob)
            .unwrap()
            .unwrap()
            .memory
            .sender
            .is_none());
        assert!(db.forget_memory(bob).unwrap());
        assert!(db.get_memory_record(bob).unwrap().is_none());
        assert!(!db.forget_memory(bob).unwrap());
        assert!(db.get_memory_supersede_edges(bob).unwrap().is_empty());
        assert!(db.get_memory_reflector_run(1).unwrap().is_none());

        let cid = db
            .insert_compaction_record(&NewCompactionRecord {
                chat_id: 5,
                channel: "webhook".into(),
                method: "summarized".into(),
                messages_summarized: 12,
                messages_kept: 4,
                tokens_before: 9000,
                tokens_after: 1200,
                summary: "Planning a trip.".into(),
                summarized_json: "[]".into(),
                reinjected_json: "{}".into(),
            })
            .unwrap();
        let (records, total) = db.list_compaction_records(Some(5), 10, 0).unwrap();
        assert_eq!(total, 1);
        assert_eq!(records[0].id, cid);
        assert_eq!(db.list_compaction_records(None, 10, 0).unwrap().1, 1);
        assert_eq!(
            db.get_compaction_record(cid).unwrap().unwrap().tokens_after,
            1200
        );

        assert!(db.delete_chat_data(5).unwrap());
        assert!(db.get_memory_record(alice).unwrap().is_none());
        assert!(db.get_memory_record(global).unwrap().is_some());
        assert_eq!(db.list_compaction_records(Some(5), 10, 0).unwrap().1, 0);
    }
}
