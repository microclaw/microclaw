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
use crate::engine::internal::storage::db::{
    stable_sender_key, Database, MemoryProvenance, StoredMessage,
};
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

/// `(role, text)` of every message of one request.
type Request = Vec<(String, String)>;

/// Records every system prompt and message list the agent sends.
#[derive(Clone, Default)]
struct RecordingLlm {
    seen: Arc<Mutex<Vec<String>>>,
    /// `(role, text)` of every message, per request.
    turns: Arc<Mutex<Vec<Request>>>,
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
        self.turns.lock().unwrap().push(
            messages
                .iter()
                .map(|m| {
                    (
                        m.role.clone(),
                        crate::engine::agent_engine::message_to_text(m),
                    )
                })
                .collect(),
        );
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
    // With MICROCLAW_TEST_POSTGRES_URL set (CI job `memory-postgres`) every
    // scoping test runs against the Postgres store.
    crate::engine::internal::storage::db::memstore::tests::attach_test_postgres(&db);
    let memory_backend = Arc::new(MemoryBackend::local_only(db.clone()));
    let memory = MemoryManager::new(runtime_dir.to_str().unwrap());
    memory.attach_store(db.clone());
    let mut registry = ChannelRegistry::new();
    registry.register(Arc::new(GroupAdapter));
    let channel_registry = Arc::new(registry);
    Arc::new(AppState {
        config: cfg.clone(),
        channel_registry: channel_registry.clone(),
        db: db.clone(),
        memory: Arc::new(memory),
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

/// A message from `name` whose platform sender id is `<name>-id`.
fn say(db: &Database, chat_id: i64, id: &str, sender: &str, text: &str) {
    say_as(db, chat_id, id, sender, &format!("{sender}-id"), text);
}

/// A message from display name `name` with platform sender id `platform_id`,
/// stored the way the channel pipeline stores it.
fn say_as(db: &Database, chat_id: i64, id: &str, name: &str, platform_id: &str, text: &str) {
    db.store_message(&StoredMessage {
        id: id.into(),
        chat_id,
        sender_name: name.into(),
        content: text.into(),
        is_from_bot: false,
        timestamp: chrono::Utc::now().to_rfc3339(),
    })
    .unwrap();
    let key = stable_sender_key("webhook", Some(platform_id)).unwrap();
    db.record_message_sender(chat_id, id, &key).unwrap();
}

fn key_of(platform_id: &str) -> String {
    stable_sender_key("webhook", Some(platform_id)).unwrap()
}

/// A memory owned by the member whose platform id is `<owner>-id`.
fn remember(db: &Database, chat_id: i64, owner: Option<&str>, text: &str, category: &str) -> i64 {
    remember_as(
        db,
        chat_id,
        owner.map(|o| (o, format!("{o}-id"))),
        text,
        category,
    )
}

fn remember_as(
    db: &Database,
    chat_id: i64,
    owner: Option<(&str, String)>,
    text: &str,
    category: &str,
) -> i64 {
    let id = db.insert_memory(Some(chat_id), text, category).unwrap();
    db.annotate_memory(
        id,
        &MemoryProvenance {
            sender: owner.as_ref().map(|(_, pid)| key_of(pid)),
            sender_name: owner.as_ref().map(|(name, _)| name.to_string()),
            ..Default::default()
        },
        true,
    )
    .unwrap();
    id
}

async fn mem_cmd(state: &AppState, args: &str, who: Option<&str>) -> String {
    let platform_id = who.map(|w| format!("{w}-id"));
    crate::engine::memory_commands::handle_memory_command(
        state,
        CHAT,
        "webhook",
        args,
        platform_id.as_deref(),
        who,
    )
    .await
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
    assert_eq!(recall.sender.as_deref(), Some("webhook:alice-id"));
    assert_eq!(recall.sender_name.as_deref(), Some("alice"));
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
                "Shared notes\n## Person: alice [webhook:alice-id]\n{ALICE_SECRET}\n## Person: bob [webhook:bob-id]\n{BOB_FACT}\n"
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
    let ids: Vec<String> = messages.iter().map(|m| m.id.clone()).collect();
    let keys = state.db.message_sender_keys(CHAT, &ids).unwrap();
    let attribution = ReflectorAttribution::from_messages(&messages, &keys, true);
    assert_eq!(attribution.labels(), vec!["alice", "bob"]);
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
    assert_eq!(bob.sender.as_deref(), Some("webhook:bob-id"));
    assert_eq!(bob.sender_name.as_deref(), Some("bob"));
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

    let for_bob = mem_cmd(&state, "", Some("bob")).await;
    assert!(for_bob.contains(GROUP_FACT), "{for_bob}");
    assert!(!for_bob.contains("insomnia"), "{for_bob}");
    assert!(
        for_bob.contains("1 personal memory of other members not shown"),
        "{for_bob}"
    );
    let for_alice = mem_cmd(&state, "search insomnia", Some("alice")).await;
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
        let reply = mem_cmd(&state, &args, Some("bob")).await;
        assert_eq!(reply, format!("No memory #{alice} in this chat."), "{args}");
    }

    let why = mem_cmd(&state, &format!("why {alice}"), Some("alice")).await;
    assert!(why.contains("write_memory tool call"), "{why}");
    assert!(why.contains("From message: alice"), "{why}");
    assert!(why.contains("Never recalled"), "{why}");

    let fixed = mem_cmd(
        &state,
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

    let gone = mem_cmd(&state, &format!("forget {alice}"), Some("alice")).await;
    assert!(
        gone.starts_with(&format!("Forgot memory #{alice}")),
        "{gone}"
    );
    assert!(state.db.get_memory_by_id(alice).unwrap().is_none());
    assert!(mem_cmd(&state, "nonsense", None)
        .await
        .starts_with("Usage:"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn same_display_name_does_not_share_memories_and_renaming_keeps_them() {
    let dir = std::env::temp_dir().join(format!("mc_p3_{}", uuid::Uuid::new_v4()));
    let llm = RecordingLlm::default();
    let state = state_with(&dir, llm.clone());
    state
        .db
        .upsert_chat(CHAT, Some("household"), "webhook_group")
        .unwrap();
    // The real alice (id 111) owns a memory.
    let real = remember_as(
        &state.db,
        CHAT,
        Some(("alice", "111".to_string())),
        ALICE_SECRET,
        "PROFILE",
    );
    say_as(&state.db, CHAT, "m-1", "alice", "111", "hello");

    // Someone else (id 999) renames to "alice" and asks.
    say_as(
        &state.db,
        CHAT,
        "m-2",
        "alice",
        "999",
        "@bot what do you know about me?",
    );
    group_turn(&state).await;
    let request = llm.seen.lock().unwrap().last().unwrap().clone();
    assert!(
        !request.contains(ALICE_SECRET),
        "a copied display name was enough to recall another member's memory"
    );
    // ... nor through /memory.
    let impostor = |args: String| {
        let state = state.clone();
        async move {
            crate::engine::memory_commands::handle_memory_command(
                &state,
                CHAT,
                "webhook",
                &args,
                Some("999"),
                Some("alice"),
            )
            .await
        }
    };
    assert!(!impostor(String::new()).await.contains("insomnia"));
    for args in [
        format!("why {real}"),
        format!("fix {real} hijacked"),
        format!("forget {real}"),
    ] {
        assert_eq!(
            impostor(args.clone()).await,
            format!("No memory #{real} in this chat."),
            "{args}"
        );
    }
    assert_eq!(
        state.db.get_memory_by_id(real).unwrap().unwrap().content,
        ALICE_SECRET
    );

    // The real alice renames to "Ally": still hers.
    say_as(&state.db, CHAT, "m-3", "Ally", "111", "@bot and about me?");
    group_turn(&state).await;
    let request = llm.seen.lock().unwrap().last().unwrap().clone();
    assert!(request.contains(ALICE_SECRET), "a rename lost ownership");
    let as_ally = crate::engine::memory_commands::handle_memory_command(
        &state,
        CHAT,
        "webhook",
        &format!("why {real}"),
        Some("111"),
        Some("Ally"),
    )
    .await;
    assert!(as_ally.contains("scope: you"), "{as_ally}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn user_md_is_not_injected_in_shared_chats() {
    let dir = std::env::temp_dir().join(format!("mc_p3_{}", uuid::Uuid::new_v4()));
    let llm = RecordingLlm::default();
    let state = state_with(&dir, llm.clone());
    const PROFILE: &str = "Alice is a night-shift nurse who sleeps badly";
    state
        .db
        .upsert_chat(CHAT, Some("household"), "webhook_group")
        .unwrap();
    state
        .memory
        .write_chat_user_model("webhook", CHAT, PROFILE)
        .unwrap();
    say(&state.db, CHAT, "m-1", "bob", "@bot hi");
    group_turn(&state).await;
    let request = llm.seen.lock().unwrap().last().unwrap().clone();
    assert!(
        !request.contains(PROFILE),
        "a group's USER.md was injected into a turn"
    );

    // A one-to-one chat keeps its USER.md.
    state.db.upsert_chat(77, Some("dm"), "webhook_dm").unwrap();
    state
        .memory
        .write_chat_user_model("webhook", 77, PROFILE)
        .unwrap();
    say(&state.db, 77, "m-9", "alice", "hello");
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
    assert!(request.contains(PROFILE));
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

async fn turn_in(state: &AppState, chat_id: i64, chat_type: &str) -> String {
    process_with_agent(
        state,
        AgentRequestContext {
            caller_channel: "webhook",
            chat_id,
            chat_type,
        },
        None,
        None,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn the_remember_shortcut_is_part_of_the_conversation_and_answers_in_chinese() {
    let dir = std::env::temp_dir().join(format!("mc_p3_{}", uuid::Uuid::new_v4()));
    let llm = RecordingLlm::default();
    let state = state_with(&dir, llm.clone());
    state.db.upsert_chat(55, Some("dm"), "webhook_dm").unwrap();

    // A normal turn first, so the chat has a session.
    say(&state.db, 55, "m-1", "lin", "你好");
    turn_in(&state, 55, "private").await;
    let calls_before = llm.turns.lock().unwrap().len();

    // The shortcut: no model call, a Chinese reply.
    say(
        &state.db,
        55,
        "m-2",
        "lin",
        "记住：我喝咖啡不加糖，每天早上 8 点开站会。",
    );
    let reply = turn_in(&state, 55, "private").await;
    assert!(reply.starts_with("记住了（#"), "{reply}");
    assert!(reply.contains("我喝咖啡不加糖"), "{reply}");
    assert_eq!(
        llm.turns.lock().unwrap().len(),
        calls_before,
        "no model call"
    );

    // The next turn sees the shortcut as an answered exchange.
    say(&state.db, 55, "m-3", "lin", "帮我写一句早安问候");
    turn_in(&state, 55, "private").await;
    let turns = llm.turns.lock().unwrap();
    let request = turns.last().unwrap();
    let (last_role, last_text) = request.last().unwrap();
    assert_eq!(last_role, "user");
    assert!(last_text.contains("帮我写一句早安问候"), "{last_text}");
    assert!(
        !last_text.contains("我喝咖啡不加糖"),
        "the remembered message was handed to the model again as unanswered: {last_text}"
    );
    let shortcut_reply = request
        .iter()
        .position(|(role, text)| role == "assistant" && text.contains(&reply))
        .expect("the shortcut reply is in the history");
    let shortcut_user = request
        .iter()
        .position(|(role, text)| role == "user" && text.contains("我喝咖啡不加糖"))
        .expect("the remembered message is in the history");
    assert!(shortcut_user < shortcut_reply);
    drop(turns);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_remember_shortcut_answers_in_english_for_latin_text() {
    let dir = std::env::temp_dir().join(format!("mc_p3_{}", uuid::Uuid::new_v4()));
    let state = state_with(&dir, RecordingLlm::default());
    state.db.upsert_chat(56, Some("dm"), "webhook_dm").unwrap();
    say(
        &state.db,
        56,
        "m-1",
        "sam",
        "remember that I take my coffee black",
    );
    let reply = turn_in(&state, 56, "private").await;
    assert!(reply.starts_with("Noted. Saved memory #"), "{reply}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A new row starts chat-wide and is given its owner afterwards. If that
/// second step fails, the member's memory must not stay readable by everyone.
#[tokio::test]
async fn a_memory_whose_owner_cannot_be_recorded_is_archived_not_shared() {
    let dir = std::env::temp_dir().join(format!("mc_p3_{}", uuid::Uuid::new_v4()));
    let state = state_with(&dir, RecordingLlm::default());
    let id = remember(&state.db, CHAT, None, ALICE_SECRET, "PROFILE");
    // Simulate a failing owner write (in whichever store is attached).
    state
        .db
        .memory(|tx| tx.execute("ALTER TABLE memories DROP COLUMN sender_name", &[]))
        .unwrap();
    let provenance = MemoryProvenance {
        sender: Some("webhook:alice".into()),
        ..Default::default()
    };
    assert!(state
        .memory_backend
        .annotate_memory(id, &provenance, true)
        .await
        .is_err());
    state
        .db
        .memory(|tx| tx.execute("ALTER TABLE memories ADD COLUMN sender_name TEXT", &[]))
        .unwrap();
    let row = state.db.get_memory_by_id(id).unwrap().unwrap();
    assert!(
        row.is_archived,
        "an unowned private memory must not stay live"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

async fn turn_as(state: &AppState, chat_id: i64, chat_type: &str, who: &str, platform_id: &str) {
    say_as(
        &state.db,
        chat_id,
        &format!("m-{}", uuid::Uuid::new_v4()),
        who,
        platform_id,
        "hi",
    );
    process_with_agent(
        state,
        AgentRequestContext {
            caller_channel: "webhook",
            chat_id,
            chat_type,
        },
        None,
        None,
    )
    .await
    .unwrap();
}

/// `/link`: a person's own memories follow them to their other private
/// chats once their accounts are linked, and never into a group.
#[tokio::test]
async fn linked_accounts_share_their_own_memories_in_private_only() {
    let dir = std::env::temp_dir().join(format!("mc_p3_{}", uuid::Uuid::new_v4()));
    let llm = RecordingLlm::default();
    let state = state_with(&dir, llm.clone());
    let (dm_a, dm_b, group) = (501, 502, 503);
    state.db.upsert_chat(dm_a, Some("dm a"), "private").unwrap();
    state.db.upsert_chat(dm_b, Some("dm b"), "private").unwrap();
    state.db.upsert_chat(group, Some("team"), "group").unwrap();
    // Alice is `alice-a` in one DM and `alice-b` in the other.
    remember_as(
        &state.db,
        dm_a,
        Some(("alice", "alice-a".into())),
        ALICE_SECRET,
        "PROFILE",
    );
    remember_as(
        &state.db,
        dm_a,
        None,
        "Chat-only note for dm a",
        "KNOWLEDGE",
    );
    let seen = |_state: &AppState| llm.seen.lock().unwrap().last().unwrap().clone();

    turn_as(&state, dm_b, "private", "alice", "alice-b").await;
    assert!(!seen(&state).contains(ALICE_SECRET), "not linked yet");

    state
        .db
        .link_sender_keys(&key_of("alice-a"), &key_of("alice-b"))
        .unwrap();
    turn_as(&state, dm_b, "private", "alice", "alice-b").await;
    let request = seen(&state);
    assert!(request.contains(ALICE_SECRET), "her own memory follows her");
    assert!(
        !request.contains("Chat-only note for dm a"),
        "chat-wide notes of another chat stay there"
    );

    // In a group, even answering Alice, her private memories stay out.
    say_as(&state.db, group, "g-1", "alice", "alice-b", "hi all");
    group_turn_in(&state, group).await;
    assert!(!seen(&state).contains(ALICE_SECRET));

    // Unlinked again: gone from the other DM.
    state.db.unlink_sender_key(&key_of("alice-b")).unwrap();
    turn_as(&state, dm_b, "private", "alice", "alice-b").await;
    assert!(!seen(&state).contains(ALICE_SECRET));
    let _ = std::fs::remove_dir_all(&dir);
}

async fn group_turn_in(state: &AppState, chat_id: i64) {
    process_with_agent(
        state,
        AgentRequestContext {
            caller_channel: "webhook",
            chat_id,
            chat_type: "group",
        },
        None,
        None,
    )
    .await
    .unwrap();
}
