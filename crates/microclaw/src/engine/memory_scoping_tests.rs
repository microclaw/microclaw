//! P3: sender-scoped memory in shared chats, end to end through a real
//! agent turn. A memory about one group member must not reach the model
//! when another member is being answered (the #501 class of cross-user
//! leaks). These tests failed before memory recall was scoped by sender:
//! the 1.0 recall injected every memory of the chat into every turn.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::engine::agent_engine::{process_with_agent, AgentRequestContext};
use crate::engine::config::{Config, WorkingDirIsolation};
use crate::engine::internal::channels::channel::ConversationKind;
use crate::engine::internal::channels::channel_adapter::{ChannelAdapter, ChannelRegistry};
use crate::engine::internal::storage::db::{Database, MemoryProvenance, StoredMessage};
use crate::engine::llm::LlmProvider;
use crate::engine::memory::MemoryManager;
use crate::engine::memory_backend::MemoryBackend;
use crate::engine::runtime::AppState;
use crate::engine::skills::SkillManager;
use crate::engine::tools::ToolRegistry;
use crate::protocol::error::MicroClawError;
use crate::protocol::llm_types::{Message, MessagesResponse, ResponseContentBlock, ToolDefinition};

struct GroupAdapter;

#[async_trait]
impl ChannelAdapter for GroupAdapter {
    fn name(&self) -> &str {
        "webhook"
    }

    fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)> {
        vec![("webhook_group", ConversationKind::Group)]
    }

    async fn send_text(&self, _external_chat_id: &str, _text: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Records every system prompt and message list the agent sends.
#[derive(Clone, Default)]
struct RecordingLlm {
    seen: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl LlmProvider for RecordingLlm {
    async fn send_message(
        &self,
        system: &str,
        messages: Vec<Message>,
        _tools: Option<Vec<ToolDefinition>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        let mut request = system.to_string();
        for m in &messages {
            request.push('\n');
            request.push_str(&crate::engine::agent_engine::message_to_text(m));
        }
        self.seen.lock().unwrap().push(request);
        Ok(MessagesResponse {
            content: vec![ResponseContentBlock::Text { text: "ok".into() }],
            stop_reason: Some("end_turn".into()),
            usage: None,
        })
    }
}

fn state_with(base: &std::path::Path, llm: RecordingLlm) -> Arc<AppState> {
    let runtime_dir = base.join("runtime");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    let mut cfg = Config::test_defaults();
    cfg.data_dir = base.to_string_lossy().to_string();
    cfg.working_dir = base.join("tmp").to_string_lossy().to_string();
    cfg.working_dir_isolation = WorkingDirIsolation::Shared;
    cfg.web_port = 3900;
    let db = Arc::new(Database::new(runtime_dir.to_str().unwrap()).unwrap());
    let memory_backend = Arc::new(MemoryBackend::local_only(db.clone()));
    let mut registry = ChannelRegistry::new();
    registry.register(Arc::new(GroupAdapter));
    let channel_registry = Arc::new(registry);
    Arc::new(AppState {
        config: cfg.clone(),
        channel_registry: channel_registry.clone(),
        db: db.clone(),
        memory: Arc::new(MemoryManager::new(runtime_dir.to_str().unwrap())),
        skills: Arc::new(SkillManager::from_skills_dir(&cfg.skills_data_dir())),
        hooks: Arc::new(crate::engine::hooks::HookManager::from_config(&cfg)),
        llm: Arc::new(llm),
        llm_provider_overrides: Arc::new(tokio::sync::RwLock::new(Default::default())),
        llm_model_overrides: Arc::new(tokio::sync::RwLock::new(Default::default())),
        embedding: None,
        memory_backend: memory_backend.clone(),
        tools: Arc::new(ToolRegistry::new(
            &cfg,
            channel_registry,
            db,
            memory_backend,
        )),
        chat_turn_queue: Arc::new(crate::engine::chat_turn_queue::ChatTurnQueue::new(20)),
        skill_review_queue: crate::engine::skill_review::build_skill_review_channel().0,
        metric_exporter: None,
        trace_exporter: None,
        log_exporter: None,
    })
}

fn say(db: &Database, chat_id: i64, id: &str, sender: &str, text: &str) {
    db.store_message(&StoredMessage {
        id: id.into(),
        chat_id,
        sender_name: sender.into(),
        content: text.into(),
        is_from_bot: false,
        timestamp: chrono::Utc::now().to_rfc3339(),
    })
    .unwrap();
}

fn remember(db: &Database, chat_id: i64, sender: Option<&str>, text: &str, category: &str) -> i64 {
    let id = db.insert_memory(Some(chat_id), text, category).unwrap();
    db.annotate_memory(
        id,
        &MemoryProvenance {
            sender: sender.map(str::to_string),
            ..Default::default()
        },
        true,
    )
    .unwrap();
    id
}

const CHAT: i64 = 4242;
const ALICE_SECRET: &str = "Alice is being treated for insomnia";
const BOB_FACT: &str = "Bob prefers answers in German";
const GROUP_FACT: &str = "The team standup is at 10:00";

async fn group_turn(state: &AppState) {
    process_with_agent(
        state,
        AgentRequestContext {
            caller_channel: "webhook",
            chat_id: CHAT,
            chat_type: "group",
        },
        None,
        None,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_members_memory_is_not_recalled_when_answering_another_member() {
    let dir = std::env::temp_dir().join(format!("mc_p3_{}", uuid::Uuid::new_v4()));
    let llm = RecordingLlm::default();
    let state = state_with(&dir, llm.clone());
    state
        .db
        .upsert_chat(CHAT, Some("household"), "webhook_group")
        .unwrap();
    remember(&state.db, CHAT, Some("alice"), ALICE_SECRET, "PROFILE");
    remember(&state.db, CHAT, Some("bob"), BOB_FACT, "PROFILE");
    remember(&state.db, CHAT, None, GROUP_FACT, "KNOWLEDGE");

    // Bob asks a question: the model sees Bob's and the group's memories,
    // never Alice's.
    say(
        &state.db,
        CHAT,
        "m-1",
        "bob",
        "@bot what do you know about me?",
    );
    group_turn(&state).await;
    let seen = llm.seen.lock().unwrap().clone();
    let request = seen.last().expect("the model was called");
    assert!(request.contains(BOB_FACT), "bob's own memory is recalled");
    assert!(request.contains(GROUP_FACT), "chat-wide memory is recalled");
    assert!(
        !request.contains(ALICE_SECRET),
        "alice's memory leaked into a turn answering bob"
    );

    // Alice asks: hers is recalled, Bob's is not.
    say(&state.db, CHAT, "m-2", "alice", "@bot and about me?");
    group_turn(&state).await;
    let seen = llm.seen.lock().unwrap().clone();
    let request = seen.last().unwrap();
    assert!(request.contains(ALICE_SECRET));
    assert!(!request.contains(BOB_FACT), "bob's memory leaked to alice");

    // The recall is recorded against the memory and the message it served.
    let alice_mem = state
        .db
        .get_all_memories_for_chat(Some(CHAT))
        .unwrap()
        .into_iter()
        .find(|m| m.content == ALICE_SECRET)
        .unwrap();
    assert_eq!(alice_mem.recall_count, 1);
    let recall = state
        .db
        .get_last_memory_recall(alice_mem.id)
        .unwrap()
        .unwrap();
    assert_eq!(recall.message_id.as_deref(), Some("m-2"));
    assert_eq!(recall.sender.as_deref(), Some("alice"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn per_person_sections_of_the_chat_memory_file_stay_with_their_person() {
    let dir = std::env::temp_dir().join(format!("mc_p3_{}", uuid::Uuid::new_v4()));
    let llm = RecordingLlm::default();
    let state = state_with(&dir, llm.clone());
    state
        .db
        .upsert_chat(CHAT, Some("household"), "webhook_group")
        .unwrap();
    state
        .memory
        .write_chat_memory(
            "webhook",
            CHAT,
            &format!(
                "Shared notes\n## Person: alice\n{ALICE_SECRET}\n## Person: bob\n{BOB_FACT}\n"
            ),
        )
        .unwrap();
    say(&state.db, CHAT, "m-1", "bob", "@bot hi");
    group_turn(&state).await;
    let request = llm.seen.lock().unwrap().last().unwrap().clone();
    assert!(request.contains(BOB_FACT));
    assert!(request.contains("Shared notes"));
    assert!(
        !request.contains(ALICE_SECRET),
        "alice's AGENTS.md section leaked into a turn answering bob"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn private_chats_keep_recalling_everything() {
    let dir = std::env::temp_dir().join(format!("mc_p3_{}", uuid::Uuid::new_v4()));
    let llm = RecordingLlm::default();
    let state = state_with(&dir, llm.clone());
    state.db.upsert_chat(77, Some("dm"), "webhook_dm").unwrap();
    // A memory written under an older display name is still recalled in a
    // one-to-one chat.
    remember(&state.db, 77, Some("al"), ALICE_SECRET, "PROFILE");
    say(&state.db, 77, "m-1", "alice", "hello");
    process_with_agent(
        &state,
        AgentRequestContext {
            caller_channel: "webhook",
            chat_id: 77,
            chat_type: "private",
        },
        None,
        None,
    )
    .await
    .unwrap();
    let request = llm.seen.lock().unwrap().last().unwrap().clone();
    assert!(request.contains(ALICE_SECRET));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_reflector_attributes_facts_and_never_crosses_owners() {
    use crate::engine::memory_service::{
        apply_reflector_extractions_attributed, ReflectorAttribution,
    };
    let dir = std::env::temp_dir().join(format!("mc_p3_{}", uuid::Uuid::new_v4()));
    let state = state_with(&dir, RecordingLlm::default());
    state
        .db
        .upsert_chat(CHAT, Some("household"), "webhook_group")
        .unwrap();
    say(&state.db, CHAT, "a1", "alice", "I only drink green tea");
    say(&state.db, CHAT, "b1", "bob", "I only drink black coffee");
    let messages = state.db.get_recent_messages(CHAT, 10).unwrap();
    let attribution = ReflectorAttribution::from_messages(&messages, true);
    assert_eq!(attribution.senders, vec!["alice", "bob"]);
    let alice_tea = remember(
        &state.db,
        CHAT,
        Some("alice"),
        "Alice only drinks green tea",
        "PROFILE",
    );
    let existing = state.db.get_all_memories_for_chat(Some(CHAT)).unwrap();
    let extracted = vec![
        // Bob's fact, pointing (wrongly) at Alice's memory to supersede.
        serde_json::json!({"content": "Bob only drinks black coffee", "category": "PROFILE", "sender": "BOB", "supersedes_id": alice_tea}),
        serde_json::json!({"content": "The household shops on Saturdays", "category": "KNOWLEDGE", "shared": true}),
        // A personal fact nobody owns in a shared chat is dropped.
        serde_json::json!({"content": "Prefers to be called by a nickname", "category": "PROFILE"}),
    ];
    let outcome =
        apply_reflector_extractions_attributed(&state, CHAT, &existing, &extracted, &attribution)
            .await;
    assert_eq!(outcome.unattributed, 1);
    assert_eq!(outcome.memory_ids.len(), 2);
    let all = state.db.get_all_memories_for_chat(Some(CHAT)).unwrap();
    let alice = all.iter().find(|m| m.id == alice_tea).unwrap();
    assert!(
        !alice.is_archived,
        "bob's statement must not supersede alice's memory"
    );
    assert_eq!(alice.content, "Alice only drinks green tea");
    let bob = all
        .iter()
        .find(|m| m.content.contains("black coffee"))
        .unwrap();
    assert_eq!(bob.sender.as_deref(), Some("bob"));
    assert_eq!(bob.origin_message_id.as_deref(), Some("b1"));
    let shops = all
        .iter()
        .find(|m| m.content.contains("Saturdays"))
        .unwrap();
    assert_eq!(shops.sender, None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn memory_command_lists_explains_fixes_and_forgets_within_scope() {
    use crate::engine::memory_commands::handle_memory_command;
    let dir = std::env::temp_dir().join(format!("mc_p3_{}", uuid::Uuid::new_v4()));
    let state = state_with(&dir, RecordingLlm::default());
    state
        .db
        .upsert_chat(CHAT, Some("household"), "webhook_group")
        .unwrap();
    say(&state.db, CHAT, "a1", "alice", "remember I sleep badly");
    let alice = remember(&state.db, CHAT, Some("alice"), ALICE_SECRET, "PROFILE");
    state
        .db
        .annotate_memory(
            alice,
            &MemoryProvenance {
                origin_message_id: Some("a1".into()),
                origin_detail: Some("write_memory tool call (chat scope)".into()),
                ..Default::default()
            },
            false,
        )
        .unwrap();
    let group = remember(&state.db, CHAT, None, GROUP_FACT, "KNOWLEDGE");

    let for_bob = handle_memory_command(&state, CHAT, "", Some("bob")).await;
    assert!(for_bob.contains(GROUP_FACT), "{for_bob}");
    assert!(!for_bob.contains("insomnia"), "{for_bob}");
    assert!(
        for_bob.contains("1 personal memory of other members not shown"),
        "{for_bob}"
    );
    let for_alice = handle_memory_command(&state, CHAT, "search insomnia", Some("alice")).await;
    assert!(
        for_alice.contains(&format!("#{alice} [PROFILE · you]")),
        "{for_alice}"
    );

    // Bob cannot read, fix or forget Alice's memory by id.
    for args in [
        format!("why {alice}"),
        format!("fix {alice} nothing"),
        format!("forget {alice}"),
    ] {
        let reply = handle_memory_command(&state, CHAT, &args, Some("bob")).await;
        assert_eq!(reply, format!("No memory #{alice} in this chat."), "{args}");
    }

    let why = handle_memory_command(&state, CHAT, &format!("why {alice}"), Some("alice")).await;
    assert!(why.contains("write_memory tool call"), "{why}");
    assert!(why.contains("From message: alice"), "{why}");
    assert!(why.contains("Never recalled"), "{why}");

    let fixed = handle_memory_command(
        &state,
        CHAT,
        &format!("fix {group} The team standup is at 09:30"),
        Some("bob"),
    )
    .await;
    assert!(
        fixed.starts_with(&format!("Fixed memory #{group}")),
        "{fixed}"
    );
    let m = state.db.get_memory_by_id(group).unwrap().unwrap();
    assert_eq!(m.content, "The team standup is at 09:30");
    assert_eq!(m.origin_detail.as_deref(), Some("/memory fix by bob"));

    let gone = handle_memory_command(&state, CHAT, &format!("forget {alice}"), Some("alice")).await;
    assert!(
        gone.starts_with(&format!("Forgot memory #{alice}")),
        "{gone}"
    );
    assert!(state.db.get_memory_by_id(alice).unwrap().is_none());
    assert!(handle_memory_command(&state, CHAT, "nonsense", None)
        .await
        .starts_with("Usage:"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn compaction_record_lists_summarized_messages_and_reinjected_words() {
    use crate::protocol::llm_types::MessageContent;
    let messages = vec![
        Message {
            role: "user".into(),
            content: MessageContent::Text("Please plan a trip to Kyoto in May".into()),
        },
        Message {
            role: "assistant".into(),
            content: MessageContent::Text("Here is a plan".into()),
        },
    ];
    let record = crate::engine::memory_service::compaction_record(
        "web",
        5,
        &messages,
        4,
        "Planning a Kyoto trip.",
        "summarized",
        5000,
        800,
    );
    assert_eq!(record.messages_summarized, 2);
    assert_eq!(record.messages_kept, 4);
    let listed: serde_json::Value = serde_json::from_str(&record.summarized_json).unwrap();
    assert_eq!(listed[0]["role"], "user");
    assert!(listed[0]["excerpt"].as_str().unwrap().contains("Kyoto"));
    let reinjected: serde_json::Value = serde_json::from_str(&record.reinjected_json).unwrap();
    assert!(reinjected["user_messages"][0]
        .as_str()
        .unwrap()
        .contains("Kyoto"));
}
