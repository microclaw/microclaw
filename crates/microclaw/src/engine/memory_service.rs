use std::sync::Arc;

use anyhow::Result;
use tracing::info;

use crate::engine::agent_engine::is_slash_command_text;
use crate::engine::embedding::EmbeddingProvider;
use crate::engine::internal::storage::db::{
    call_blocking, stable_sender_key, Database, KgTriple, Memory, MemoryProvenance, MemoryScope,
    NewCompactionRecord,
};
use crate::engine::internal::storage::memory_quality;
use crate::engine::memory_backend::MemoryBackend;
use crate::engine::runtime::AppState;

/// Category of running jokes, nicknames and shared bits (`persona.rapport_memory`).
pub const RAPPORT_CATEGORY: &str = "RAPPORT";

pub struct ReflectorApplyOutcome {
    pub inserted: usize,
    pub updated: usize,
    pub skipped: usize,
    pub dedup_method: &'static str,
    /// Memories this run inserted or rewrote (for provenance).
    pub memory_ids: Vec<i64>,
    /// Personal facts dropped because a shared chat gave no owner for them.
    pub unattributed: usize,
}

/// Who a turn answers, for memory scoping and provenance.
///
/// Recorded once per turn by [`begin_memory_turn`] (runtime meta
/// `memory_turn:<chat_id>`) so memory tools that run during the turn write
/// with the same owner and origin message, even when another member's
/// message is stored while the turn runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemoryTurn {
    /// The chat is shared by several people (group).
    pub shared: bool,
    /// Stable key of the person being answered (`<channel>:<sender id>`;
    /// `None` for scheduled and system turns and for channels without a
    /// stable sender id).
    pub sender: Option<String>,
    /// Their display name (label only, never used for access).
    #[serde(default)]
    pub sender_name: Option<String>,
    /// The user message being answered.
    pub message_id: Option<String>,
    /// The person's other sender keys (linked with `/link`).
    #[serde(default)]
    pub linked: Vec<String>,
}

impl MemoryTurn {
    /// The recall scope for this turn.
    pub fn scope(&self) -> MemoryScope {
        let scope = if self.shared {
            MemoryScope::shared_for(self.sender.as_deref())
        } else {
            MemoryScope::private_for(self.sender.as_deref())
        };
        scope.with_linked(self.linked.clone())
    }

    /// Provenance for a memory written during this turn: owned by the
    /// person answered (so it follows them to their other chats and stays
    /// theirs if the chat becomes shared); `chat_wide` writes never are.
    pub fn provenance(&self, detail: impl Into<String>, chat_wide: bool) -> MemoryProvenance {
        MemoryProvenance {
            sender: if chat_wide { None } else { self.sender.clone() },
            sender_name: self.sender_name.clone(),
            origin_message_id: self.message_id.clone(),
            origin_detail: Some(detail.into()),
        }
    }

    /// The person filter for per-person file memory (`## Person:` sections
    /// of a chat AGENTS.md, matched on the stable key): only in shared chats.
    pub fn person_filter(&self) -> Option<Option<&str>> {
        self.shared.then_some(self.sender.as_deref())
    }
}

fn memory_turn_key(chat_id: i64) -> String {
    format!("memory_turn:{chat_id}")
}

/// Work out who the turn answers and remember it for the memory tools.
/// `user_turn` is false for scheduled / system turns, which answer nobody
/// in particular (in a shared chat they only see chat-wide memories).
pub(crate) async fn begin_memory_turn(
    db: &Arc<Database>,
    caller_channel: &str,
    chat_id: i64,
    chat_type: &str,
    user_turn: bool,
) -> MemoryTurn {
    let group_turn = chat_type == "group";
    // The channel pipeline records the platform sender id of the turn.
    let scope_sender = crate::engine::turn_scope::current(caller_channel, chat_id)
        .and_then(|scope| scope.actor.sender_id)
        .and_then(|id| stable_sender_key(caller_channel, Some(&id)));
    let turn = call_blocking(db.clone(), move |db| {
        let shared = group_turn || db.chat_is_shared(chat_id)?;
        let mut turn = if user_turn {
            turn_from_latest_message(db, chat_id, shared)?
        } else {
            MemoryTurn {
                shared,
                ..Default::default()
            }
        };
        if user_turn && scope_sender.is_some() {
            turn.sender = scope_sender;
        }
        if let Some(sender) = turn.sender.clone() {
            turn.linked = db.person_keys_for(&sender)?.into_iter().skip(1).collect();
        }
        if let Ok(json) = serde_json::to_string(&turn) {
            db.set_runtime_meta(&memory_turn_key(chat_id), &json)?;
        }
        Ok::<_, crate::protocol::error::MicroClawError>(turn)
    })
    .await;
    turn.unwrap_or_else(|_| MemoryTurn {
        shared: group_turn,
        ..Default::default()
    })
}

/// The turn a memory write belongs to: the one [`begin_memory_turn`]
/// recorded, or (outside a turn) the latest user message of the chat.
pub fn current_memory_turn(db: &Database, chat_id: i64) -> MemoryTurn {
    if let Ok(Some(json)) = db.get_runtime_meta(&memory_turn_key(chat_id)) {
        if let Ok(turn) = serde_json::from_str::<MemoryTurn>(&json) {
            return turn;
        }
    }
    let shared = db.chat_is_shared(chat_id).unwrap_or(false);
    turn_from_latest_message(db, chat_id, shared).unwrap_or(MemoryTurn {
        shared,
        ..Default::default()
    })
}

/// The turn answering the latest user message: its stable sender key (from
/// `message_senders`; none for channels without a stable id) and name.
fn turn_from_latest_message(
    db: &Database,
    chat_id: i64,
    shared: bool,
) -> Result<MemoryTurn, crate::protocol::error::MicroClawError> {
    let latest = db.latest_user_message(chat_id)?;
    let key = match latest.as_ref() {
        Some(m) => db
            .message_sender_keys(chat_id, std::slice::from_ref(&m.id))?
            .remove(&m.id),
        None => None,
    };
    let linked = match key.as_deref() {
        Some(k) => db.person_keys_for(k)?.into_iter().skip(1).collect(),
        None => Vec::new(),
    };
    Ok(MemoryTurn {
        shared,
        sender: key,
        sender_name: latest
            .as_ref()
            .map(|m| m.sender_name.trim().to_string())
            .filter(|s| !s.is_empty()),
        message_id: latest.map(|m| m.id),
        linked,
    })
}

/// One person in a reflected batch.
#[derive(Debug, Clone, Default)]
pub struct ReflectorSpeaker {
    /// Unique label the reflector model sees (`alice`, or `alice (2)` when
    /// two people share a display name).
    pub label: String,
    /// Display name.
    pub name: String,
    /// Stable sender key; `None` for channels without stable ids.
    pub key: Option<String>,
    /// Their latest message in the batch.
    pub latest_message_id: String,
}

/// How the reflector attributes extracted facts to people.
#[derive(Debug, Clone, Default)]
pub struct ReflectorAttribution {
    /// Distinct people who wrote in the reflected batch, in order.
    pub speakers: Vec<ReflectorSpeaker>,
    /// Message id -> index into `speakers`.
    by_message: std::collections::HashMap<String, usize>,
    /// Latest message id in the batch.
    pub latest_message_id: Option<String>,
    /// The chat is shared (group type or several writers).
    pub shared: bool,
}

impl ReflectorAttribution {
    /// Attribution from the batch of messages the reflector read and the
    /// stable sender keys of those messages (`message id -> key`).
    pub fn from_messages(
        messages: &[crate::engine::internal::storage::db::StoredMessage],
        sender_keys: &std::collections::HashMap<String, String>,
        shared_chat: bool,
    ) -> Self {
        let mut out = Self::default();
        for m in messages {
            if m.is_from_bot {
                continue;
            }
            let name = m.sender_name.trim();
            if name.is_empty() {
                continue;
            }
            let key = sender_keys.get(&m.id).cloned();
            let idx = match out.speakers.iter().position(|sp| match (&sp.key, &key) {
                (Some(a), Some(b)) => a == b,
                (None, None) => sp.name == name,
                _ => false,
            }) {
                Some(idx) => idx,
                None => {
                    let same_name = out.speakers.iter().filter(|sp| sp.name == name).count();
                    out.speakers.push(ReflectorSpeaker {
                        label: if same_name == 0 {
                            name.to_string()
                        } else {
                            format!("{name} ({})", same_name + 1)
                        },
                        name: name.to_string(),
                        key,
                        latest_message_id: m.id.clone(),
                    });
                    out.speakers.len() - 1
                }
            };
            out.speakers[idx].latest_message_id = m.id.clone();
            out.by_message.insert(m.id.clone(), idx);
            out.latest_message_id = Some(m.id.clone());
        }
        out.shared = shared_chat || out.speakers.len() > 1;
        out
    }

    /// Labels of the speakers, for the reflector prompt.
    pub fn labels(&self) -> Vec<String> {
        self.speakers.iter().map(|sp| sp.label.clone()).collect()
    }

    /// The label a message's author is shown under.
    pub fn label_for_message(&self, message_id: &str, fallback: &str) -> String {
        self.by_message
            .get(message_id)
            .map(|idx| self.speakers[*idx].label.clone())
            .unwrap_or_else(|| fallback.to_string())
    }

    /// Owner for one extracted item: `Ok(Some(speaker))` personal,
    /// `Ok(None)` chat-wide, `Err(())` a personal fact in a shared chat
    /// with no usable owner (dropped rather than shared with everyone).
    /// A speaker without a stable id (web, ACP, no sender id) cannot own a
    /// memory, so facts about them are chat-wide.
    #[allow(clippy::result_unit_err)]
    pub fn owner_for(
        &self,
        item: &serde_json::Value,
        category: &str,
    ) -> Result<Option<&ReflectorSpeaker>, ()> {
        // A one-to-one chat has nobody to keep a memory from.
        if !self.shared {
            return Ok(None);
        }
        let shared_flag = item.get("shared").and_then(|v| v.as_bool()) == Some(true)
            || item.get("scope").and_then(|v| v.as_str()).is_some_and(|s| {
                s.eq_ignore_ascii_case("chat") || s.eq_ignore_ascii_case("shared")
            });
        if shared_flag {
            return Ok(None);
        }
        let named = item
            .get("sender")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let speaker = match named {
            Some(named) => self
                .speakers
                .iter()
                .find(|sp| sp.label == named)
                .or_else(|| {
                    let mut by_name = self
                        .speakers
                        .iter()
                        .filter(|sp| sp.label.eq_ignore_ascii_case(named));
                    match (by_name.next(), by_name.next()) {
                        (Some(one), None) => Some(one),
                        _ => None,
                    }
                }),
            None => None,
        }
        .or_else(|| (self.speakers.len() == 1).then(|| &self.speakers[0]));
        match speaker {
            Some(sp) if sp.key.is_some() => Ok(Some(sp)),
            Some(_) => Ok(None),
            None if category == "PROFILE" => Err(()),
            None => Ok(None),
        }
    }

    fn origin_for(&self, owner: Option<&ReflectorSpeaker>) -> Option<String> {
        owner
            .map(|sp| sp.latest_message_id.clone())
            .or_else(|| self.latest_message_id.clone())
    }
}

fn same_owner(a: Option<&str>, b: Option<&str>) -> bool {
    fn norm(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|s| !s.is_empty())
    }
    norm(a) == norm(b)
}

/// Store what a compaction summarized so it can be inspected later
/// (`GET /api/v1/memory/compactions`). Best-effort: a failure is logged.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_compaction(
    db: &Arc<Database>,
    caller_channel: &str,
    chat_id: i64,
    summarized: &[crate::protocol::llm_types::Message],
    messages_kept: usize,
    summary: &str,
    method: &str,
    tokens_before: usize,
    tokens_after: usize,
) {
    let record = compaction_record(
        caller_channel,
        chat_id,
        summarized,
        messages_kept,
        summary,
        method,
        tokens_before,
        tokens_after,
    );
    if let Err(e) = call_blocking(db.clone(), move |db| db.insert_compaction_record(&record)).await
    {
        tracing::warn!("could not store the compaction record for chat {chat_id}: {e}");
    }
}

/// The record [`record_compaction`] stores (pure, for tests).
#[allow(clippy::too_many_arguments)]
pub(crate) fn compaction_record(
    caller_channel: &str,
    chat_id: i64,
    summarized: &[crate::protocol::llm_types::Message],
    messages_kept: usize,
    summary: &str,
    method: &str,
    tokens_before: usize,
    tokens_after: usize,
) -> NewCompactionRecord {
    use crate::engine::context_window as cw;
    const EXCERPT_CHARS: usize = 160;
    const MAX_LISTED: usize = 400;
    let mut listed: Vec<serde_json::Value> = summarized
        .iter()
        .map(|m| {
            let text = crate::engine::agent_engine::message_to_text(m);
            let mut excerpt: String = text.chars().take(EXCERPT_CHARS).collect();
            if text.chars().count() > EXCERPT_CHARS {
                excerpt.push('…');
            }
            serde_json::json!({ "role": m.role, "excerpt": excerpt })
        })
        .collect();
    if listed.len() > MAX_LISTED {
        let dropped = listed.len() - MAX_LISTED;
        listed.drain(..dropped);
        listed.insert(
            0,
            serde_json::json!({ "role": "note", "excerpt": format!("{dropped} older messages not listed") }),
        );
    }
    let reinjected = serde_json::json!({
        "user_messages": cw::recent_user_requests(summarized, 3_000),
        "files": cw::touched_files(summarized),
    });
    NewCompactionRecord {
        chat_id,
        channel: caller_channel.to_string(),
        method: method.to_string(),
        messages_summarized: summarized.len(),
        messages_kept,
        tokens_before,
        tokens_after,
        summary: crate::protocol::redact::redact(summary.trim()),
        summarized_json: crate::protocol::redact::redact(
            &serde_json::Value::Array(listed).to_string(),
        ),
        reinjected_json: crate::protocol::redact::redact(&reinjected.to_string()),
    }
}

fn jaccard_similarity_ratio(a: &str, b: &str) -> f64 {
    use std::collections::HashSet;
    let a_words: HashSet<&str> = a.split_whitespace().collect();
    let b_words: HashSet<&str> = b.split_whitespace().collect();
    let intersection = a_words.intersection(&b_words).count();
    let union = a_words.len() + b_words.len() - intersection;
    if union == 0 {
        1.0
    } else {
        intersection as f64 / union as f64
    }
}

pub(crate) fn tokenize_for_relevance(text: &str) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();

    for token in text
        .split_whitespace()
        .map(|w| {
            w.chars()
                .filter(|c| c.is_alphanumeric())
                .collect::<String>()
                .to_lowercase()
        })
        .filter(|w| w.len() > 1)
    {
        out.insert(token);
    }

    let cjk_chars: Vec<char> = text.chars().filter(|c| is_cjk(*c)).collect();
    if cjk_chars.len() >= 2 {
        for pair in cjk_chars.windows(2) {
            let gram: String = pair.iter().collect();
            out.insert(gram);
        }
    } else if cjk_chars.len() == 1 {
        out.insert(cjk_chars[0].to_string());
    }

    out
}

fn score_relevance_with_cache(
    content: &str,
    query_tokens: &std::collections::HashSet<String>,
) -> usize {
    if query_tokens.is_empty() {
        return 0;
    }
    let content_tokens = tokenize_for_relevance(content);
    content_tokens
        .iter()
        .filter(|t| query_tokens.contains(*t))
        .count()
}

fn is_cjk(c: char) -> bool {
    matches!(
        c as u32,
        0x4E00..=0x9FFF
            | 0x3400..=0x4DBF
            | 0x20000..=0x2A6DF
            | 0x2A700..=0x2B73F
            | 0x2B740..=0x2B81F
            | 0x2B820..=0x2CEAF
            | 0xF900..=0xFAFF
            | 0x2F800..=0x2FA1F
    )
}

pub fn jaccard_similar(a: &str, b: &str, threshold: f64) -> bool {
    use std::collections::HashSet;
    let a_words: HashSet<&str> = a.split_whitespace().collect();
    let b_words: HashSet<&str> = b.split_whitespace().collect();
    let intersection = a_words.intersection(&b_words).count();
    let union = a_words.len() + b_words.len() - intersection;
    if union == 0 {
        return true;
    }
    intersection as f64 / union as f64 >= threshold
}

/// A minimal view of a memory for sleep-time consolidation.
#[derive(Debug, Clone)]
pub struct ConsolidationItem {
    pub id: i64,
    pub content: String,
    pub category: String,
}

/// Select near-duplicate memories to archive during a sleep-time consolidation pass.
///
/// `items` must be pre-sorted **best-first** (e.g. highest confidence / most recent
/// first): the first member of each duplicate group is kept and later same-category
/// near-duplicates are archived. PROFILE memories are always kept (they describe the
/// user's identity). Returns the ids to archive, capped at `max`.
pub fn select_duplicate_memories_to_archive(
    items: &[ConsolidationItem],
    threshold: f64,
    max: usize,
) -> Vec<i64> {
    let threshold = threshold.clamp(0.5, 1.0);
    let mut kept: Vec<&ConsolidationItem> = Vec::new();
    let mut archive: Vec<i64> = Vec::new();
    for it in items {
        if it.category == "PROFILE" {
            kept.push(it);
            continue;
        }
        let is_dup = kept.iter().any(|k| {
            k.category == it.category && jaccard_similar(&k.content, &it.content, threshold)
        });
        if is_dup {
            archive.push(it.id);
            if archive.len() >= max {
                break;
            }
        } else {
            kept.push(it);
        }
    }
    archive
}

fn should_merge_duplicate(
    existing: &Memory,
    incoming_content: &str,
    incoming_category: &str,
) -> bool {
    if existing.is_archived {
        return true;
    }
    if existing.content.eq_ignore_ascii_case(incoming_content) {
        return false;
    }
    if incoming_category == "PROFILE" && existing.category != "PROFILE" {
        return true;
    }
    incoming_content.len() > existing.content.len() + 8
}

fn is_corrective_action_item(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    let trimmed = lower.trim();
    trimmed.starts_with("todo:")
        || trimmed.starts_with("todo ")
        || trimmed.contains(" ensure ")
        || trimmed.starts_with("ensure ")
}

fn looks_like_broken_behavior_fact(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    let broken_cues = [
        "tool calls were broken",
        "typed tool calls as text",
        "posted as text",
        "authentication error",
        "auth fails",
        "not following instructions",
        "isn't following instructions",
        "failed",
        "broke ",
        "was broken",
        "error on",
    ];
    broken_cues.iter().any(|cue| lower.contains(cue))
}

pub fn should_skip_memory_poisoning_risk(content: &str) -> bool {
    looks_like_broken_behavior_fact(content) && !is_corrective_action_item(content)
}

#[cfg(feature = "sqlite-vec")]
pub async fn upsert_memory_embedding(
    state: &Arc<AppState>,
    memory_id: i64,
    content: &str,
) -> Result<(), ()> {
    let provider = match &state.embedding {
        Some(p) => p,
        None => return Ok(()),
    };
    upsert_memory_embedding_with_provider(state.db.clone(), provider, memory_id, content).await
}

#[cfg(feature = "sqlite-vec")]
async fn upsert_memory_embedding_with_provider(
    db: Arc<Database>,
    provider: &Arc<dyn EmbeddingProvider>,
    memory_id: i64,
    content: &str,
) -> Result<(), ()> {
    let model_name = provider.model().to_string();
    let embedding = provider.embed(content).await.map_err(|_| ())?;
    call_blocking(db, move |db| {
        db.upsert_memory_vec(memory_id, &embedding)?;
        db.update_memory_embedding_model(memory_id, &model_name)?;
        Ok(())
    })
    .await
    .map_err(|_| ())
}

/// The "remember that …" shortcut: save the fact without a model call and
/// answer in the user's language. The exchange (the user's message and this
/// reply) is written into the chat's session like a normal turn, so the next
/// turn does not see the message as unanswered.
pub(crate) async fn maybe_handle_explicit_memory_command(
    state: &AppState,
    chat_id: i64,
    override_prompt: Option<&str>,
    image_data: Option<(String, String)>,
) -> Result<Option<String>> {
    let reply = explicit_memory_reply(state, chat_id, override_prompt, image_data).await?;
    if let Some(reply) = reply.as_deref() {
        record_shortcut_exchange(&state.db, chat_id, reply).await;
    }
    Ok(reply)
}

/// Localized replies of the "remember" shortcut: Chinese when the user wrote
/// in a CJK script, English otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShortcutLang {
    Zh,
    En,
}

impl ShortcutLang {
    pub(crate) fn of(text: &str) -> Self {
        if text.chars().any(is_cjk) {
            Self::Zh
        } else {
            Self::En
        }
    }

    fn saved(self, id: i64, content: &str) -> String {
        match self {
            Self::Zh => format!("记住了（#{id}）：{content}"),
            Self::En => format!("Noted. Saved memory #{id}: {content}"),
        }
    }

    fn saved_later(self, content: &str) -> String {
        match self {
            Self::Zh => format!("记住了：{content}（记忆库暂时连不上，恢复后自动保存）"),
            Self::En => format!(
                "Noted: {content} (the memory store is unreachable; it is saved as soon as it is back)"
            ),
        }
    }

    fn updated(self, id: i64, content: &str) -> String {
        match self {
            Self::Zh => format!("记住了，已更新（#{id}）：{content}"),
            Self::En => format!("Noted. Updated memory #{id}: {content}"),
        }
    }

    fn superseded(self, from: i64, id: i64, content: &str) -> String {
        match self {
            Self::Zh => format!("记住了，已替换 #{from}（#{id}）：{content}"),
            Self::En => format!("Noted. Superseded memory #{from} with #{id}: {content}"),
        }
    }

    fn too_vague(self) -> String {
        match self {
            Self::Zh => "这条太笼统，我没有记下。请说一个具体的事实。".to_string(),
            Self::En => {
                "I skipped saving that memory because it looked too vague. Please send a specific fact."
                    .to_string()
            }
        }
    }
}

/// Append the shortcut exchange to the session: every user message stored
/// since the session was saved, then `reply` as the assistant's answer. A
/// chat without a session is left alone: its next turn is built from the
/// stored history, which already holds both messages.
pub(crate) async fn record_shortcut_exchange(db: &Arc<Database>, chat_id: i64, reply: &str) {
    use crate::protocol::llm_types::{Message, MessageContent};
    let reply = reply.to_string();
    let result = call_blocking(db.clone(), move |db| {
        let Some((json, updated_at)) = db.load_session(chat_id)? else {
            return Ok(());
        };
        let mut messages: Vec<Message> = serde_json::from_str(&json).unwrap_or_default();
        if messages.is_empty() {
            return Ok(());
        }
        let mut user_text = String::new();
        for m in db.get_new_user_messages_since(chat_id, &updated_at)? {
            if is_slash_command_text(&m.content) {
                continue;
            }
            if !user_text.is_empty() {
                user_text.push('\n');
            }
            user_text.push_str(&crate::engine::agent_engine::format_user_message(
                &m.sender_name,
                &m.content,
                Some(&m.timestamp),
            ));
        }
        if user_text.is_empty() {
            return Ok(());
        }
        match messages.last_mut() {
            Some(last) if last.role == "user" => {
                if let MessageContent::Text(t) = &mut last.content {
                    t.push('\n');
                    t.push_str(&user_text);
                } else {
                    messages.push(Message {
                        role: "user".into(),
                        content: MessageContent::Text(user_text),
                    });
                }
            }
            _ => messages.push(Message {
                role: "user".into(),
                content: MessageContent::Text(user_text),
            }),
        }
        messages.push(Message {
            role: "assistant".into(),
            content: MessageContent::Text(reply),
        });
        let json = serde_json::to_string(&messages)?;
        db.save_session(chat_id, &json)
    })
    .await;
    if let Err(e) = result {
        tracing::warn!("could not record the memory shortcut in chat {chat_id}'s session: {e}");
    }
}

async fn explicit_memory_reply(
    state: &AppState,
    chat_id: i64,
    override_prompt: Option<&str>,
    image_data: Option<(String, String)>,
) -> Result<Option<String>> {
    if override_prompt.is_some() || image_data.is_some() {
        return Ok(None);
    }

    let latest_user = call_blocking(state.db.clone(), move |db| {
        db.get_recent_messages(chat_id, 10)
    })
    .await?;
    let Some(last_user) = latest_user
        .into_iter()
        .rev()
        .find(|m| !m.is_from_bot && !is_slash_command_text(&m.content))
    else {
        return Ok(None);
    };
    let last_user_text = last_user.content.clone();
    let lang = ShortcutLang::of(&last_user_text);

    let Some(explicit_content) = memory_quality::extract_explicit_memory_command(&last_user_text)
    else {
        return Ok(None);
    };
    if !memory_quality::memory_quality_ok(&explicit_content) {
        return Ok(Some(lang.too_vague()));
    }

    // "Remember ..." is about the person who said it: in a shared chat the
    // memory is theirs, and only their own memories are deduplicated or
    // superseded by it.
    let message_id = last_user.id.clone();
    let (shared, sender_key) = call_blocking(state.db.clone(), move |db| {
        let shared = db.chat_is_shared(chat_id)?;
        let key = db
            .message_sender_keys(chat_id, std::slice::from_ref(&message_id))?
            .remove(&message_id);
        Ok::<_, crate::protocol::error::MicroClawError>((shared, key))
    })
    .await
    .unwrap_or((false, None));
    let turn = MemoryTurn {
        shared,
        sender: sender_key,
        sender_name: Some(last_user.sender_name.trim().to_string()).filter(|s| !s.is_empty()),
        message_id: Some(last_user.id.clone()),
        linked: Vec::new(),
    };
    let existing: Vec<Memory> = state
        .memory_backend
        .get_all_memories_for_chat(Some(chat_id))
        .await?
        .into_iter()
        .filter(|m| !shared || same_owner(m.sender.as_deref(), turn.sender.as_deref()))
        .collect();
    let explicit_topic = memory_quality::memory_topic_key(&explicit_content);
    if let Some(dup) = existing.iter().find(|m| {
        !m.is_archived
            && (m.content.eq_ignore_ascii_case(&explicit_content)
                || jaccard_similarity_ratio(&m.content, &explicit_content) >= 0.55)
    }) {
        let memory_id = dup.id;
        let content_for_update = explicit_content.clone();
        let _ = state
            .memory_backend
            .update_memory_with_metadata(
                memory_id,
                &content_for_update,
                "KNOWLEDGE",
                0.95,
                "explicit",
            )
            .await;
        let _ = state
            .memory_backend
            .annotate_memory(
                memory_id,
                &turn.provenance("\"remember that …\" in chat (no model call)", false),
                false,
            )
            .await;
        return Ok(Some(lang.updated(memory_id, &explicit_content)));
    }

    if let Some(conflict) = existing.iter().find(|m| {
        !m.is_archived
            && m.category == "KNOWLEDGE"
            && memory_quality::memory_topic_key(&m.content) == explicit_topic
            && !m.content.eq_ignore_ascii_case(&explicit_content)
    }) {
        let from_id = conflict.id;
        let new_content = explicit_content.clone();
        let superseded_id = state
            .memory_backend
            .supersede_memory(
                from_id,
                &new_content,
                "KNOWLEDGE",
                "explicit_conflict",
                0.95,
                Some("explicit_topic_conflict"),
            )
            .await?;
        let _ = state
            .memory_backend
            .annotate_memory(
                superseded_id,
                &turn.provenance(
                    format!("\"remember that …\" in chat, replaced #{from_id}"),
                    false,
                ),
                false,
            )
            .await;
        return Ok(Some(lang.superseded(
            from_id,
            superseded_id,
            &explicit_content,
        )));
    }

    let content_for_insert = explicit_content.clone();
    let remembered = state
        .memory_backend
        .remember(
            Some(chat_id),
            &content_for_insert,
            "KNOWLEDGE",
            "explicit",
            0.95,
            &turn.provenance("\"remember that …\" in chat (no model call)", false),
        )
        .await?;
    let Some(inserted_id) = remembered.id() else {
        return Ok(Some(lang.saved_later(&explicit_content)));
    };

    #[cfg(feature = "sqlite-vec")]
    {
        if let Some(provider) = &state.embedding {
            let _ = upsert_memory_embedding_with_provider(
                state.db.clone(),
                provider,
                inserted_id,
                &explicit_content,
            )
            .await;
        }
    }

    Ok(Some(lang.saved(inserted_id, &explicit_content)))
}

/// Sanitize a query string for memory retrieval.
///
/// AI agents sometimes prepend system prompts or tool definitions to user messages,
/// which destroys embedding quality for semantic search. This sanitizer extracts the
/// likely user intent by:
/// Effective ranking score for a memory: `confidence` × recency-decay.
/// PROFILE memories are exempted (they describe the user, not transient state)
/// and a non-positive `half_life_days` disables decay entirely.
fn effective_memory_score(
    m: &Memory,
    now: chrono::DateTime<chrono::Utc>,
    half_life_days: f64,
) -> f64 {
    if m.category == "PROFILE" || half_life_days <= 0.0 {
        return m.confidence;
    }
    let parsed = chrono::DateTime::parse_from_rfc3339(&m.last_seen_at)
        .or_else(|_| chrono::DateTime::parse_from_rfc3339(&m.updated_at));
    let last_seen = match parsed {
        Ok(t) => t.with_timezone(&chrono::Utc),
        Err(_) => return m.confidence,
    };
    let age_days = (now - last_seen).num_seconds().max(0) as f64 / 86_400.0;
    let decay = 0.5_f64.powf(age_days / half_life_days);
    m.confidence * decay
}

/// 1. Detecting and stripping common system prompt patterns
/// 2. Extracting the last meaningful sentence (most likely to be the actual query)
/// 3. Truncating overly long queries that are likely contaminated
fn sanitize_memory_query(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() < 200 {
        // Short queries are unlikely to contain system prompt contamination
        return trimmed.to_string();
    }

    // Check for system prompt contamination markers
    let lower = trimmed.to_ascii_lowercase();
    let contamination_markers = [
        "you are a",
        "you are an",
        "your role is",
        "system prompt",
        "instructions:",
        "<system>",
        "tool_use",
        "tool_result",
        "[scheduler]:",
        "as an ai assistant",
    ];
    let is_contaminated = contamination_markers.iter().any(|m| lower.contains(m));

    if !is_contaminated {
        // Not contaminated, but still truncate if very long
        if trimmed.len() > 500 {
            return trimmed.chars().take(500).collect();
        }
        return trimmed.to_string();
    }

    // Strategy: extract the last meaningful sentence (tail extraction)
    // Split on sentence boundaries and take the last non-trivial one
    let sentences: Vec<&str> = trimmed
        .split(['.', '?', '!', '\n'])
        .map(|s| s.trim())
        .filter(|s| s.len() > 10)
        .collect();

    if let Some(last) = sentences.last() {
        return last.chars().take(300).collect();
    }

    // Fallback: take the last 200 chars
    let start = trimmed
        .char_indices()
        .rev()
        .nth(199)
        .map(|(i, _)| i)
        .unwrap_or(0);
    trimmed[start..].to_string()
}

/// Find which knowledge-graph entities a query mentions, to seed graph-augmented
/// retrieval. Uses case-insensitive substring matching (so multi-word entities
/// like "New York" are caught), prefers longer entities first (`entities` is
/// pre-sorted longest-first by the storage layer), and ignores 1-2 char entities
/// to avoid noise. Bounded to `max_seeds`.
fn extract_kg_seeds(query: &str, entities: &[String], max_seeds: usize) -> Vec<String> {
    let q = query.to_lowercase();
    if q.trim().is_empty() {
        return Vec::new();
    }
    let mut seeds: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for ent in entities {
        if seeds.len() >= max_seeds {
            break;
        }
        let lc = ent.to_lowercase();
        if lc.chars().count() < 3 {
            continue;
        }
        if q.contains(&lc) && seen.insert(lc) {
            seeds.push(ent.clone());
        }
    }
    seeds
}

/// Render a connected-facts block from graph-expanded triples, skipping triples
/// whose meaning is already covered by an injected memory line so the block adds
/// genuinely new, multi-hop context rather than repeating L0-L2.
fn render_graph_section(triples: &[KgTriple], already_injected: &str) -> String {
    let injected_lc = already_injected.to_lowercase();
    let mut lines = String::new();
    for t in triples {
        // Cheap redundancy guard: if both endpoints already appear together in an
        // injected memory line, the relationship is probably already stated.
        let subj_lc = t.subject.to_lowercase();
        let obj_lc = t.object.to_lowercase();
        if injected_lc.contains(&subj_lc) && injected_lc.contains(&obj_lc) {
            continue;
        }
        lines.push_str(&format!("{} —[{}]→ {}\n", t.subject, t.predicate, t.object));
    }
    lines
}

/// Build structured memory context using a 4-layer memory stack:
///
/// - **L0 (Identity)**: PROFILE memories — always loaded first. These define who the user is.
///   Budget: up to 20% of total. Cost: ~100-200 tokens typically.
/// - **L1 (Essential)**: Highest-confidence, most-recently-seen memories across all categories.
///   These are the "essential story" — durable facts the agent should always know.
///   Budget: up to 30% of total. Cost: ~300-500 tokens.
/// - **L2 (Relevance)**: Query-relevant memories via semantic/keyword ranking.
///   Loaded based on what the user is currently asking about.
///   Budget: remaining tokens. Cost: variable.
/// - **Connected**: Graph-augmented facts reached by expanding the temporal
///   knowledge graph from entities the query mentions (1-2 hops). Surfaces
///   multi-hop context the flat memory layers miss. Bounded and query-gated.
/// - **L3 (Deep Search)**: Not injected here — available via `structured_memory_search` tool
///   for on-demand deep retrieval when the agent needs more context.
#[cfg(test)]
#[expect(clippy::too_many_arguments)]
pub(crate) async fn build_db_memory_context(
    memory_backend: &Arc<MemoryBackend>,
    db: &Arc<Database>,
    embedding: Option<&Arc<dyn EmbeddingProvider>>,
    chat_id: i64,
    query: &str,
    token_budget: usize,
    l0_identity_pct: usize,
    l1_essential_pct: usize,
    recency_half_life_days: f64,
    graph_recall_enabled: bool,
    graph_max_hops: usize,
    graph_max_triples: usize,
) -> String {
    build_db_memory_context_for_turn(
        memory_backend,
        db,
        embedding,
        chat_id,
        query,
        &MemoryRecallBudget {
            token_budget,
            l0_identity_pct,
            l1_essential_pct,
            recency_half_life_days,
            graph_recall_enabled,
            graph_max_hops,
            graph_max_triples,
        },
        &MemoryTurn::default(),
    )
    .await
}

/// Budget knobs of the layered memory recall (from the config).
#[derive(Debug, Clone)]
pub(crate) struct MemoryRecallBudget {
    pub token_budget: usize,
    pub l0_identity_pct: usize,
    pub l1_essential_pct: usize,
    pub recency_half_life_days: f64,
    pub graph_recall_enabled: bool,
    pub graph_max_hops: usize,
    pub graph_max_triples: usize,
}

impl MemoryRecallBudget {
    pub(crate) fn from_config(config: &crate::engine::config::Config) -> Self {
        Self {
            token_budget: config.memory_token_budget,
            l0_identity_pct: config.memory_l0_identity_pct,
            l1_essential_pct: config.memory_l1_essential_pct,
            recency_half_life_days: config.memory_recency_half_life_days,
            graph_recall_enabled: config.memory_graph_recall_enabled,
            graph_max_hops: config.memory_graph_max_hops,
            graph_max_triples: config.memory_graph_max_triples,
        }
    }
}

/// Scope label shown to the model next to a recalled memory.
fn memory_scope_label(m: &Memory) -> String {
    match (m.chat_id, m.sender.as_deref().map(str::trim)) {
        (None, _) => "global".to_string(),
        (Some(_), Some(owner)) if !owner.is_empty() => {
            format!("about {}", m.sender_name.as_deref().unwrap_or(owner))
        }
        _ => "chat".to_string(),
    }
}

/// Up to `limit` running jokes (RAPPORT memories of this chat that `turn` may
/// see), strongest first, as lines for the turn context. Logged like any
/// other recall so `/memory` shows when a joke was brought back.
pub(crate) async fn build_rapport_context_for_turn(
    memory_backend: &Arc<MemoryBackend>,
    db: &Arc<Database>,
    chat_id: i64,
    turn: &MemoryTurn,
    limit: usize,
    recency_half_life_days: f64,
) -> String {
    let scope = turn.scope();
    let Ok(memories) = memory_backend
        .get_memories_for_context_scoped(chat_id, 100, &scope)
        .await
    else {
        return String::new();
    };
    let now = chrono::Utc::now();
    let mut jokes: Vec<&Memory> = memories
        .iter()
        .filter(|m| m.category == RAPPORT_CATEGORY && m.chat_id == Some(chat_id) && !m.is_archived)
        .collect();
    if jokes.is_empty() {
        return String::new();
    }
    let candidate_count = jokes.len();
    jokes.sort_by(|a, b| {
        let sa = effective_memory_score(a, now, recency_half_life_days);
        let sb = effective_memory_score(b, now, recency_half_life_days);
        sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
    });
    jokes.truncate(limit);
    let mut out = String::new();
    for m in &jokes {
        out.push_str(&format!(
            "- [RAPPORT] [{}] {}\n",
            memory_scope_label(m),
            m.content
        ));
    }
    let ids: Vec<i64> = jokes.iter().map(|m| m.id).collect();
    let omitted = candidate_count - ids.len();
    let tokens = out.len() / 4;
    let message_id = turn.message_id.clone();
    let sender = turn.sender.clone();
    let sender_name = turn.sender_name.clone();
    let _ = call_blocking(db.clone(), move |d| {
        d.record_memory_recall(
            chat_id,
            "rapport",
            candidate_count,
            &ids,
            omitted,
            tokens,
            message_id.as_deref(),
            sender.as_deref(),
            sender_name.as_deref(),
        )
        .map(|_| ())
    })
    .await;
    out
}

/// The layered memory recall for one turn: only memories `turn` may see
/// (sender scoping in shared chats), and the recall is logged with the ids
/// and the message it answered.
pub(crate) async fn build_db_memory_context_for_turn(
    memory_backend: &Arc<MemoryBackend>,
    db: &Arc<Database>,
    embedding: Option<&Arc<dyn EmbeddingProvider>>,
    chat_id: i64,
    query: &str,
    budget_cfg: &MemoryRecallBudget,
    turn: &MemoryTurn,
) -> String {
    let MemoryRecallBudget {
        token_budget,
        l0_identity_pct,
        l1_essential_pct,
        recency_half_life_days,
        graph_recall_enabled,
        graph_max_hops,
        graph_max_triples,
    } = budget_cfg.clone();
    let scope = turn.scope();
    let query = &sanitize_memory_query(query);
    let memories = match memory_backend
        .get_memories_for_context_scoped(chat_id, 100, &scope)
        .await
    {
        Ok(m) => m,
        Err(e) => {
            // No silent fallback: the turn goes on without recalled memories
            // and the watchdog raises a `memory_store` alert.
            tracing::warn!("memory recall skipped for chat {chat_id}: {e}");
            return String::new();
        }
    };
    // Running jokes are recalled separately, only on turns where humour fits
    // (`build_rapport_context_for_turn`).
    let memories: Vec<Memory> = memories
        .into_iter()
        .filter(|m| m.category != RAPPORT_CATEGORY)
        .collect();

    if memories.is_empty() {
        return String::new();
    }

    let budget = token_budget.max(1);
    // Clamp percentages to sane range; remaining goes to L2 relevance
    let l0_pct = l0_identity_pct.min(50);
    let l1_pct = l1_essential_pct.min(50);
    let mut used_tokens = 0usize;
    let mut out = String::from("<structured_memories>\n");
    let mut injected_ids: std::collections::HashSet<i64> = std::collections::HashSet::new();

    // ── L0: Identity (PROFILE memories, up to l0_pct% of budget) ──
    let l0_budget = budget * l0_pct / 100;
    let mut profile_memories: Vec<&Memory> = memories
        .iter()
        .filter(|m| m.category == "PROFILE" && !m.is_archived)
        .collect();
    // Sort profiles by confidence desc, then recency
    profile_memories.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    if !profile_memories.is_empty() {
        out.push_str("# Identity\n");
        for m in &profile_memories {
            let est = (m.content.len() / 4) + 10;
            if used_tokens + est > l0_budget && !injected_ids.is_empty() {
                break;
            }
            used_tokens += est;
            injected_ids.insert(m.id);
            out.push_str(&format!(
                "[PROFILE] [{}] {}\n",
                memory_scope_label(m),
                m.content
            ));
        }
    }

    // ── L1: Essential Story (highest-confidence memories, up to l1_pct% of budget) ──
    let l1_budget = used_tokens + (budget * l1_pct / 100);
    let now = chrono::Utc::now();
    let mut essential: Vec<&Memory> = memories
        .iter()
        .filter(|m| !m.is_archived && !injected_ids.contains(&m.id))
        .collect();
    // Score by confidence × recency-decay (PROFILE memories don't decay; everyone
    // else loses half their weight per `recency_half_life_days`). The decay
    // pulls stale tactical facts down so durable knowledge floats.
    essential.sort_by(|a, b| {
        let sa = effective_memory_score(a, now, recency_half_life_days);
        let sb = effective_memory_score(b, now, recency_half_life_days);
        sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut l1_count = 0usize;
    if !essential.is_empty() {
        out.push_str("# Essential\n");
        for m in &essential {
            let est = (m.content.len() / 4) + 10;
            if used_tokens + est > l1_budget {
                break;
            }
            used_tokens += est;
            injected_ids.insert(m.id);
            l1_count += 1;
            out.push_str(&format!(
                "[{}] [{}] {}\n",
                m.category,
                memory_scope_label(m),
                m.content
            ));
        }
    }

    // ── L2: Relevance-ranked (query-dependent, fills remaining budget) ──
    // Build relevance-ordered list from memories not yet injected
    let remaining: Vec<&Memory> = memories
        .iter()
        .filter(|m| !injected_ids.contains(&m.id) && !m.is_archived)
        .collect();

    if !remaining.is_empty() {
        let mut relevance_ordered: Vec<&Memory> = Vec::new();

        #[cfg(feature = "sqlite-vec")]
        let mut retrieval_method = if memory_supports_local_semantic_ranking(memory_backend) {
            "keyword"
        } else {
            "provider"
        };
        #[cfg(not(feature = "sqlite-vec"))]
        let retrieval_method = "keyword";

        #[cfg(feature = "sqlite-vec")]
        {
            if let Some(provider) = embedding {
                if memory_supports_local_semantic_ranking(memory_backend)
                    && !query.trim().is_empty()
                {
                    if let Ok(query_vec) = provider.embed(query).await {
                        let knn_result = call_blocking(db.clone(), move |db| {
                            db.knn_memories(chat_id, &query_vec, 20)
                        })
                        .await;
                        if let Ok(knn_rows) = knn_result {
                            let by_id: std::collections::HashMap<i64, &&Memory> =
                                remaining.iter().map(|m| (m.id, m)).collect();
                            for (id, _) in knn_rows {
                                if let Some(mem) = by_id.get(&id) {
                                    relevance_ordered.push(**mem);
                                }
                            }
                            if !relevance_ordered.is_empty() {
                                retrieval_method = "knn";
                            }
                        }
                    }
                }
            }
        }

        #[cfg(not(feature = "sqlite-vec"))]
        {
            let _ = embedding;
        }

        if relevance_ordered.is_empty() {
            let query_tokens = tokenize_for_relevance(query);
            let mut scored: Vec<(usize, usize, &&Memory)> = remaining
                .iter()
                .enumerate()
                .map(|(idx, m)| {
                    (
                        score_relevance_with_cache(&m.content, &query_tokens),
                        idx,
                        m,
                    )
                })
                .collect();
            if !query.is_empty() {
                scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            }
            relevance_ordered = scored.into_iter().map(|(_, _, m)| *m).collect();
        }

        let mut l2_count = 0usize;
        let mut l2_omitted = 0usize;
        if !relevance_ordered.is_empty() {
            out.push_str("# Relevant\n");
        }
        for (idx, m) in relevance_ordered.iter().enumerate() {
            let est = (m.content.len() / 4) + 10;
            if used_tokens + est > budget {
                l2_omitted = relevance_ordered.len().saturating_sub(idx);
                break;
            }
            used_tokens += est;
            injected_ids.insert(m.id);
            l2_count += 1;
            out.push_str(&format!(
                "[{}] [{}] {}\n",
                m.category,
                memory_scope_label(m),
                m.content
            ));
        }

        if l2_omitted > 0 {
            out.push_str(&format!(
                "(+{l2_omitted} memories available via structured_memory_search tool)\n"
            ));
        }

        let _ = retrieval_method;
        let _ = l1_count;
        let _ = l2_count;
    }

    // ── Connected: graph-augmented retrieval over the temporal knowledge graph ──
    // Seed from entities the query mentions, expand a couple of hops over the KG,
    // and surface connected facts the flat L0-L2 layers miss (multi-hop context).
    // Local-only: no embeddings, no LLM, bounded by triple count and token budget.
    if graph_recall_enabled && graph_max_triples > 0 && !query.trim().is_empty() && !scope.shared {
        let q = query.to_string();
        let entities = call_blocking(db.clone(), move |d| {
            d.kg_distinct_entities(Some(chat_id), 500)
        })
        .await
        .unwrap_or_default();
        let seeds = extract_kg_seeds(&q, &entities, 8);
        if !seeds.is_empty() {
            let hops = graph_max_hops.clamp(1, 3);
            let max_triples = graph_max_triples;
            let triples = call_blocking(db.clone(), move |d| {
                d.kg_neighborhood(Some(chat_id), &seeds, hops, max_triples)
            })
            .await
            .unwrap_or_default();
            if !triples.is_empty() {
                let section = render_graph_section(&triples, &out);
                let est = (section.len() / 4) + 12;
                if !section.trim().is_empty() && used_tokens + est <= budget {
                    out.push_str("# Connected\n");
                    out.push_str(&section);
                    used_tokens += est;
                }
            }
        }
    }

    out.push_str("</structured_memories>\n");

    let candidate_count = memories.len();
    let selected_count = injected_ids.len();
    let omitted = candidate_count.saturating_sub(selected_count);
    let mut recalled: Vec<i64> = injected_ids.iter().copied().collect();
    recalled.sort_unstable();
    let message_id = turn.message_id.clone();
    let sender = turn.sender.clone();
    let sender_name = turn.sender_name.clone();
    let _ = call_blocking(db.clone(), move |d| {
        d.record_memory_recall(
            chat_id,
            "layered",
            candidate_count,
            &recalled,
            omitted,
            used_tokens,
            message_id.as_deref(),
            sender.as_deref(),
            sender_name.as_deref(),
        )
        .map(|_| ())
    })
    .await;
    info!(
        "Memory injection (4-layer): chat {} -> {}/{} memories (L0:identity + L1:essential + L2:relevant), tokens_est={}, omitted={}",
        chat_id, selected_count, candidate_count, used_tokens, omitted
    );
    out
}

/// Split a rendered `<structured_memories>` block into the part that is stable
/// for a chat and the part that is ranked against the current user query.
///
/// `Identity` and `Essential` are the same from turn to turn, so they can live
/// in the cached system-prompt prefix. `Relevant` and `Connected` are selected
/// by scoring the current query, so they change on every question and must go
/// into the per-turn context block instead.
///
/// Returns `(stable, query_scoped)`; either side may be empty.
pub(crate) fn split_db_memory_context(rendered: &str) -> (String, String) {
    const OPEN_TAG: &str = "<structured_memories>\n";
    const CLOSE_TAG: &str = "</structured_memories>\n";
    // First query-scoped section marker wins; either can appear without the other.
    const MARKERS: [&str; 2] = ["# Relevant\n", "# Connected\n"];

    if !rendered.starts_with(OPEN_TAG) {
        // Unrecognized shape: keep it all on the stable side rather than
        // dropping context the model was relying on.
        return (rendered.to_string(), String::new());
    }

    let body_start = OPEN_TAG.len();
    let body_end = rendered
        .strip_suffix(CLOSE_TAG)
        .map(|body| body.len())
        .unwrap_or(rendered.len());
    if body_start >= body_end {
        return (rendered.to_string(), String::new());
    }
    let body = &rendered[body_start..body_end];

    let split_at = MARKERS
        .iter()
        .filter_map(|marker| body.find(marker).map(|idx| (idx, marker.len())))
        .min_by_key(|(idx, _)| *idx);

    match split_at {
        Some((idx, _)) => (
            format!("{OPEN_TAG}{}{CLOSE_TAG}", &body[..idx]),
            body[idx..].to_string(),
        ),
        None => (rendered.to_string(), String::new()),
    }
}

/// Apply reflector output with each fact attributed to the person it is
/// about. Deduplication and supersession only ever compare memories of the
/// same owner, so one member's statement never rewrites another's memory.
pub async fn apply_reflector_extractions_attributed(
    state: &Arc<AppState>,
    chat_id: i64,
    existing: &[Memory],
    extracted: &[serde_json::Value],
    attribution: &ReflectorAttribution,
) -> ReflectorApplyOutcome {
    let mut memory_ids: Vec<i64> = Vec::new();
    let mut unattributed = 0usize;
    let mut owners: std::collections::HashMap<i64, Option<String>> =
        existing.iter().map(|m| (m.id, m.sender.clone())).collect();
    let mut inserted = 0usize;
    let mut updated = 0usize;
    let mut skipped = 0usize;
    #[cfg(feature = "sqlite-vec")]
    let dedup_method = if state.embedding.is_some() {
        "semantic"
    } else {
        "jaccard"
    };
    #[cfg(not(feature = "sqlite-vec"))]
    let dedup_method = "jaccard";

    let mut seen_contents: Vec<(i64, String)> =
        existing.iter().map(|m| (m.id, m.content.clone())).collect();
    let existing_by_id: std::collections::HashMap<i64, &Memory> =
        existing.iter().map(|m| (m.id, m)).collect();
    // Topic keys are per owner: "likes tea" from one member and "likes
    // coffee" from another are two memories, not a conflict.
    let owner_key = |owner: Option<&str>| owner.map(str::trim).unwrap_or("").to_string();
    let mut topic_latest: std::collections::HashMap<(String, String), i64> = existing
        .iter()
        .filter(|m| !m.is_archived)
        .map(|m| {
            (
                (
                    owner_key(m.sender.as_deref()),
                    memory_quality::memory_topic_key(&m.content),
                ),
                m.id,
            )
        })
        .collect();

    for item in extracted {
        let content = match item.get("content").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => continue,
        };
        let category = item
            .get("category")
            .and_then(|v| v.as_str())
            .unwrap_or("KNOWLEDGE")
            .to_ascii_uppercase();
        if !matches!(
            category.as_str(),
            "PROFILE" | "KNOWLEDGE" | "EVENT" | "RAPPORT"
        ) {
            continue;
        }
        let content = match memory_quality::normalize_memory_content(content, 180) {
            Some(c) => c,
            None => continue,
        };
        // Strip credentials / PII before the row is persisted, deduped by
        // topic key, or shipped to the embedding model. Reflector-extracted
        // memories quote conversation content verbatim; without this gate a
        // user pasting an API key into chat would land that key in
        // long-lived memory and any downstream embedding store.
        let content = crate::protocol::redact::redact(&content);
        if should_skip_memory_poisoning_risk(&content) {
            skipped += 1;
            continue;
        }
        if !memory_quality::memory_quality_ok(&content) {
            continue;
        }
        let speaker = match attribution.owner_for(item, &category) {
            Ok(speaker) => speaker,
            Err(()) => {
                unattributed += 1;
                skipped += 1;
                continue;
            }
        };
        let owner: Option<String> = speaker.and_then(|sp| sp.key.clone());
        let owner_ref = owner.as_deref();
        let provenance = MemoryProvenance {
            sender: owner.clone(),
            sender_name: speaker.map(|sp| sp.name.clone()),
            origin_message_id: attribution.origin_for(speaker),
            origin_detail: Some("reflector".to_string()),
        };
        let same_owner_id = |id: i64, owners: &std::collections::HashMap<i64, Option<String>>| {
            owners
                .get(&id)
                .is_some_and(|o| same_owner(o.as_deref(), owner_ref))
        };

        let supersedes_id = item.get("supersedes_id").and_then(|v| v.as_i64());
        if let Some(sid) = supersedes_id {
            if existing.iter().any(|m| m.id == sid) && same_owner_id(sid, &owners) {
                let content = content.to_string();
                let category = category.to_string();
                let db_content = content.clone();
                if state
                    .memory_backend
                    .update_memory_with_metadata(sid, &db_content, &category, 0.78, "reflector")
                    .await
                    .is_ok()
                {
                    updated += 1;
                    let _ = state
                        .memory_backend
                        .annotate_memory(sid, &provenance, false)
                        .await;
                    memory_ids.push(sid);
                    #[cfg(feature = "sqlite-vec")]
                    {
                        let _ = upsert_memory_embedding(state, sid, &content).await;
                    }
                    seen_contents.push((sid, content));
                }
                continue;
            }
        }

        let topic_key = (
            owner_key(owner_ref),
            memory_quality::memory_topic_key(&content),
        );
        if let Some(prev_id) = topic_latest.get(&topic_key).copied() {
            if let Some(prev) = existing_by_id.get(&prev_id) {
                if !prev.content.eq_ignore_ascii_case(&content)
                    && !jaccard_similar(&prev.content, &content, 0.85)
                {
                    let new_content = content.to_string();
                    let new_category = category.to_string();
                    if let Ok(new_id) = state
                        .memory_backend
                        .supersede_memory(
                            prev_id,
                            &new_content,
                            &new_category,
                            "reflector_conflict",
                            0.74,
                            Some("topic_conflict"),
                        )
                        .await
                    {
                        updated += 1;
                        let _ = state
                            .memory_backend
                            .annotate_memory(new_id, &provenance, true)
                            .await;
                        owners.insert(new_id, owner.clone());
                        memory_ids.push(new_id);
                        #[cfg(feature = "sqlite-vec")]
                        {
                            let _ = upsert_memory_embedding(state, new_id, &content).await;
                        }
                        topic_latest.insert(topic_key, new_id);
                        seen_contents.push((new_id, content));
                        continue;
                    }
                }
            }
        }

        let duplicate_id = {
            #[cfg(feature = "sqlite-vec")]
            {
                if let Some(provider) = &state.embedding {
                    if let Ok(query_vec) = provider.embed(&content).await {
                        let nearest = call_blocking(state.db.clone(), move |db| {
                            db.knn_memories(chat_id, &query_vec, 1)
                        })
                        .await
                        .ok()
                        .and_then(|rows| rows.first().copied());
                        nearest.and_then(|(id, dist)| {
                            (dist < 0.15 && same_owner_id(id, &owners)).then_some(id)
                        })
                    } else {
                        seen_contents
                            .iter()
                            .find(|(id, existing)| {
                                same_owner_id(*id, &owners)
                                    && jaccard_similar(existing, &content, 0.5)
                            })
                            .map(|(id, _)| *id)
                    }
                } else {
                    seen_contents
                        .iter()
                        .find(|(id, existing)| {
                            same_owner_id(*id, &owners) && jaccard_similar(existing, &content, 0.5)
                        })
                        .map(|(id, _)| *id)
                }
            }
            #[cfg(not(feature = "sqlite-vec"))]
            {
                seen_contents
                    .iter()
                    .find(|(id, existing)| {
                        same_owner_id(*id, &owners) && jaccard_similar(existing, &content, 0.5)
                    })
                    .map(|(id, _)| *id)
            }
        };
        if let Some(dup_id) = duplicate_id {
            if let Some(existing_mem) = existing_by_id.get(&dup_id) {
                if should_merge_duplicate(existing_mem, &content, &category) {
                    let update_content = content.to_string();
                    let update_category = category.to_string();
                    if state
                        .memory_backend
                        .update_memory_with_metadata(
                            dup_id,
                            &update_content,
                            &update_category,
                            0.70,
                            "reflector",
                        )
                        .await
                        .is_ok()
                    {
                        updated += 1;
                        let _ = state
                            .memory_backend
                            .annotate_memory(dup_id, &provenance, false)
                            .await;
                        memory_ids.push(dup_id);
                    } else {
                        skipped += 1;
                    }
                } else {
                    let _ = state
                        .memory_backend
                        .touch_memory_last_seen(dup_id, Some(0.55))
                        .await;
                    skipped += 1;
                }
            } else {
                skipped += 1;
            }
            continue;
        }

        let content = content.to_string();
        let db_content = content.clone();
        let category = category.to_string();
        let inserted_id = state
            .memory_backend
            .insert_memory_with_metadata(Some(chat_id), &db_content, &category, "reflector", 0.68)
            .await
            .ok();
        if let Some(memory_id) = inserted_id {
            inserted += 1;
            let _ = state
                .memory_backend
                .annotate_memory(memory_id, &provenance, true)
                .await;
            owners.insert(memory_id, owner.clone());
            memory_ids.push(memory_id);
            #[cfg(feature = "sqlite-vec")]
            {
                let _ = upsert_memory_embedding(state, memory_id, &content).await;
            }
            #[cfg(not(feature = "sqlite-vec"))]
            let _ = memory_id;
            seen_contents.push((memory_id, content));
            topic_latest.insert(topic_key, memory_id);
        }
    }

    ReflectorApplyOutcome {
        inserted,
        updated,
        skipped,
        dedup_method,
        memory_ids,
        unattributed,
    }
}

#[cfg(feature = "sqlite-vec")]
pub(crate) fn memory_supports_local_semantic_ranking(memory_backend: &MemoryBackend) -> bool {
    memory_backend.supports_local_semantic_ranking()
}

#[cfg(test)]
mod split_context_tests {
    use super::split_db_memory_context;

    #[test]
    fn splits_relevant_layer_out_of_the_stable_prefix() {
        let rendered = "<structured_memories>\n# Identity\n[PROFILE] [global] Ada\n# Essential\n[FACT] [chat] tea\n# Relevant\n[PREFERENCE] [chat] likes earl grey\n</structured_memories>\n";
        let (stable, volatile) = split_db_memory_context(rendered);
        assert!(stable.contains("# Identity"));
        assert!(stable.contains("# Essential"));
        assert!(!stable.contains("# Relevant"));
        assert!(!stable.contains("earl grey"));
        assert!(volatile.contains("# Relevant"));
        assert!(volatile.contains("earl grey"));
        // Both halves stay well-formed for the model.
        assert!(stable.starts_with("<structured_memories>"));
        assert!(stable.trim_end().ends_with("</structured_memories>"));
    }

    #[test]
    fn splits_graph_section_when_no_relevant_layer() {
        let rendered =
            "<structured_memories>\n# Essential\n[FACT] [chat] tea\n# Connected\n- a -> b\n</structured_memories>\n";
        let (stable, volatile) = split_db_memory_context(rendered);
        assert!(!stable.contains("# Connected"));
        assert!(!stable.contains("a -> b"));
        assert!(volatile.contains("# Connected"));
    }

    #[test]
    fn keeps_everything_stable_when_no_query_layers_present() {
        let rendered =
            "<structured_memories>\n# Identity\n[PROFILE] [global] Ada\n</structured_memories>\n";
        let (stable, volatile) = split_db_memory_context(rendered);
        assert_eq!(stable, rendered);
        assert!(volatile.is_empty());
    }

    #[test]
    fn unrecognized_shape_is_preserved_whole() {
        let rendered = "not a structured block at all";
        let (stable, volatile) = split_db_memory_context(rendered);
        assert_eq!(stable, rendered);
        assert!(volatile.is_empty());
    }
}

#[cfg(test)]
mod recency_tests {
    use super::effective_memory_score;
    use crate::engine::internal::storage::db::Memory;

    fn mk(category: &str, last_seen: &str, confidence: f64) -> Memory {
        Memory {
            id: 1,
            chat_id: Some(1),
            content: "x".into(),
            category: category.into(),
            created_at: last_seen.into(),
            updated_at: last_seen.into(),
            embedding_model: None,
            confidence,
            source: "test".into(),
            last_seen_at: last_seen.into(),
            is_archived: false,
            archived_at: None,
            expires_at: None,
            ..Default::default()
        }
    }

    #[test]
    fn profile_memories_are_immune_to_decay() {
        let now = chrono::Utc::now();
        let stale = (now - chrono::Duration::days(365)).to_rfc3339();
        let m = mk("PROFILE", &stale, 0.9);
        assert!((effective_memory_score(&m, now, 30.0) - 0.9).abs() < 1e-9);
    }

    #[test]
    fn knowledge_memories_decay_by_half_per_half_life() {
        let now = chrono::Utc::now();
        let half_life = 30.0;
        let one_half = (now - chrono::Duration::days(30)).to_rfc3339();
        let m = mk("KNOWLEDGE", &one_half, 1.0);
        let s = effective_memory_score(&m, now, half_life);
        assert!((s - 0.5).abs() < 0.01, "expected ~0.5, got {s}");
    }

    #[test]
    fn zero_half_life_disables_decay() {
        let now = chrono::Utc::now();
        let stale = (now - chrono::Duration::days(365)).to_rfc3339();
        let m = mk("EVENT", &stale, 0.7);
        assert!((effective_memory_score(&m, now, 0.0) - 0.7).abs() < 1e-9);
    }
}

#[cfg(test)]
mod consolidation_tests {
    use super::{select_duplicate_memories_to_archive, ConsolidationItem};

    fn item(id: i64, content: &str, category: &str) -> ConsolidationItem {
        ConsolidationItem {
            id,
            content: content.into(),
            category: category.into(),
        }
    }

    #[test]
    fn archives_near_duplicate_keeping_first() {
        let items = vec![
            item(
                1,
                "user prefers concise replies and bullet points",
                "KNOWLEDGE",
            ),
            item(
                2,
                "user prefers concise replies and bullet points please",
                "KNOWLEDGE",
            ),
            item(3, "user lives in Berlin", "KNOWLEDGE"),
        ];
        let archived = select_duplicate_memories_to_archive(&items, 0.7, 20);
        assert_eq!(
            archived,
            vec![2],
            "only the later near-duplicate is archived"
        );
    }

    #[test]
    fn never_archives_profile() {
        let items = vec![
            item(1, "name is Alex", "PROFILE"),
            item(2, "name is Alex", "PROFILE"),
        ];
        let archived = select_duplicate_memories_to_archive(&items, 0.7, 20);
        assert!(archived.is_empty(), "PROFILE memories are always kept");
    }

    #[test]
    fn different_categories_are_not_duplicates() {
        let items = vec![
            item(1, "shipping the release today", "EVENT"),
            item(2, "shipping the release today", "KNOWLEDGE"),
        ];
        let archived = select_duplicate_memories_to_archive(&items, 0.7, 20);
        assert!(archived.is_empty());
    }

    #[test]
    fn respects_max_cap() {
        let items = vec![
            item(1, "alpha beta gamma delta", "KNOWLEDGE"),
            item(2, "alpha beta gamma delta", "KNOWLEDGE"),
            item(3, "alpha beta gamma delta", "KNOWLEDGE"),
        ];
        let archived = select_duplicate_memories_to_archive(&items, 0.7, 1);
        assert_eq!(archived.len(), 1, "cap limits archives per pass");
    }

    #[test]
    fn distinct_memories_are_kept() {
        let items = vec![
            item(1, "user is a rust developer", "KNOWLEDGE"),
            item(2, "user enjoys hiking on weekends", "KNOWLEDGE"),
        ];
        let archived = select_duplicate_memories_to_archive(&items, 0.82, 20);
        assert!(archived.is_empty());
    }
}

#[cfg(test)]
mod graph_recall_tests {
    use super::{extract_kg_seeds, render_graph_section};
    use crate::engine::internal::storage::db::KgTriple;

    fn triple(subject: &str, predicate: &str, object: &str) -> KgTriple {
        KgTriple {
            id: 1,
            subject: subject.into(),
            predicate: predicate.into(),
            object: object.into(),
            chat_id: Some(1),
            valid_from: "2026-01-01T00:00:00Z".into(),
            valid_to: None,
            confidence: 0.9,
            source: "test".into(),
            source_memory_id: None,
            created_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn seeds_match_multiword_entities_case_insensitively() {
        let entities = vec![
            "New York".to_string(),
            "Acme".to_string(),
            "Go".to_string(), // too short → ignored
        ];
        let seeds = extract_kg_seeds("Does acme still have an office in new york?", &entities, 8);
        assert!(seeds.contains(&"New York".to_string()));
        assert!(seeds.contains(&"Acme".to_string()));
        assert!(!seeds.iter().any(|s| s == "Go"));
    }

    #[test]
    fn empty_query_yields_no_seeds() {
        let entities = vec!["Acme".to_string()];
        assert!(extract_kg_seeds("   ", &entities, 8).is_empty());
    }

    #[test]
    fn graph_section_skips_already_stated_relationships() {
        let triples = vec![
            triple("Acme", "located_in", "Berlin"),
            triple("Bob", "manages", "Acme"),
        ];
        // The first relationship is already spelled out in an injected memory; the
        // second (Bob→Acme) is new and should survive.
        let injected = "[KNOWLEDGE] [chat] Acme is located_in Berlin\n";
        let section = render_graph_section(&triples, injected);
        assert!(!section.contains("Berlin"));
        assert!(section.contains("Bob"));
        assert!(section.contains("Acme"));
    }
}
