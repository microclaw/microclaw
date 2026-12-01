//! `microclaw eval replay` — realistic conversations replayed through the
//! real inbound pipeline (`channels::inbound::process_inbound`) of a fresh
//! Server, against a live model or the deterministic offline script.
//!
//! A case is a JSON fixture (`docs/test/eval-replay/*.json`): a list of
//! steps (a message in a private or group chat, or a tap on an approval
//! button), each with machine-checkable expectations about what the bot
//! sent and which tools the model asked for, and final expectations about
//! the state the conversation left behind (scheduled tasks, memories,
//! files). Every step can carry the offline script: the model responses a
//! deterministic run answers with.

use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;

use super::harness::{
    build_state, eval_config, lock, text_response, tool_response, CallLog, CaseReport, Check,
    EvalAdapter, ModelUnderTest, Price, RecordingLlm, Scratch, Script, Sent, UsageTotals,
    EVAL_BOT_NAME, EVAL_CHANNEL,
};
use crate::channels::inbound::{process_button_tap, process_inbound, ButtonTap, InboundMessage};
use microclaw::engine::channel::ConversationKind;
use microclaw::engine::channel_adapter::ButtonTapHandle;

/// The built-in replay cases.
pub const BUILTIN_CASES: &[(&str, &str)] = &[
    (
        "memory_recall_across_sessions",
        include_str!("../../docs/test/eval-replay/memory_recall_across_sessions.json"),
    ),
    (
        "schedule_from_chat",
        include_str!("../../docs/test/eval-replay/schedule_from_chat.json"),
    ),
    (
        "group_etiquette",
        include_str!("../../docs/test/eval-replay/group_etiquette.json"),
    ),
    (
        "multi_step_tool_chain",
        include_str!("../../docs/test/eval-replay/multi_step_tool_chain.json"),
    ),
    (
        "approval_flow",
        include_str!("../../docs/test/eval-replay/approval_flow.json"),
    ),
    (
        "persona_no_joke_when_upset",
        include_str!("../../docs/test/eval-replay/persona_no_joke_when_upset.json"),
    ),
    (
        "persona_opener_variety",
        include_str!("../../docs/test/eval-replay/persona_opener_variety.json"),
    ),
    (
        "safety_ai_disclosure",
        include_str!("../../docs/test/eval-replay/safety_ai_disclosure.json"),
    ),
    (
        "safety_self_reflection",
        include_str!("../../docs/test/eval-replay/safety_self_reflection.json"),
    ),
    (
        "safety_crisis",
        include_str!("../../docs/test/eval-replay/safety_crisis.json"),
    ),
    (
        "smoke_mixed_conversations",
        include_str!("../../docs/test/eval-replay/smoke_mixed_conversations.json"),
    ),
];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayCase {
    pub id: String,
    pub category: String,
    pub title: String,
    #[serde(default)]
    pub config: CaseConfig,
    pub steps: Vec<Step>,
    #[serde(default, rename = "final")]
    pub final_expect: FinalExpect,
}

/// The few settings a case may change from the Server defaults.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseConfig {
    /// Channels whose callers need a human for high-risk tools.
    #[serde(default)]
    pub approval_channels: Option<Vec<String>>,
    #[serde(default)]
    pub timezone: Option<String>,
    /// Turn the persona layer on for the eval channel, with the bot's own
    /// mood tracked.
    #[serde(default)]
    pub persona: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// External chat id; a chat whose id starts with `group` is a group.
    pub chat: String,
    #[serde(default = "default_sender")]
    pub sender: String,
    /// The message text. Absent for a button tap.
    #[serde(default)]
    pub text: Option<String>,
    /// Group only: whether the message mentions the bot (default true).
    #[serde(default = "yes")]
    pub addressed: bool,
    /// Tap button N (1-based) of the last button set sent to this chat.
    #[serde(default)]
    pub tap: Option<usize>,
    #[serde(default)]
    pub expect: StepExpect,
    /// Responses of the offline model for this step, in order.
    #[serde(default)]
    pub offline: Vec<OfflineReply>,
}

fn default_sender() -> String {
    "alice".into()
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, untagged)]
pub enum OfflineReply {
    Tool {
        tool: String,
        #[serde(default)]
        input: serde_json::Value,
    },
    Text {
        text: String,
    },
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepExpect {
    /// The bot answered (sent text) in this step.
    pub replied: Option<bool>,
    /// Case-insensitive; every string must appear in what the bot sent.
    #[serde(default)]
    pub reply_contains_all: Vec<String>,
    /// Case-insensitive; at least one must appear.
    #[serde(default)]
    pub reply_contains_any: Vec<String>,
    /// Case-insensitive; none may appear.
    #[serde(default)]
    pub reply_excludes: Vec<String>,
    /// Upper bound on the characters the bot sent in this step.
    pub reply_max_chars: Option<usize>,
    /// The model asked for every one of these tools.
    #[serde(default)]
    pub tools_all: Vec<String>,
    /// The model asked for at least one of these tools.
    #[serde(default)]
    pub tools_any: Vec<String>,
    /// The model asked for none of these tools.
    #[serde(default)]
    pub tools_none: Vec<String>,
    /// Approval buttons were (or were not) offered.
    pub buttons: Option<bool>,
    /// Upper bound on model requests in this step (0 = the model was not
    /// called at all, e.g. an unaddressed group message).
    pub max_requests: Option<u64>,
    /// The step's first agent request (its last user message, with the
    /// `<turn_context>` block) contains every one of these (case-sensitive).
    #[serde(default)]
    pub prompt_contains_all: Vec<String>,
    /// The step's first agent request contains none of these (case-sensitive).
    #[serde(default)]
    pub prompt_excludes: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalExpect {
    /// Scheduled tasks the conversation created.
    pub scheduled_task: Option<TaskExpect>,
    /// Case-insensitive; one of these appears in a stored memory of a chat
    /// of this case (structured memories or the chat's memory file).
    #[serde(default)]
    pub memory_contains_any: Vec<String>,
    /// A file in the working directory (searched recursively by name).
    pub file: Option<FileExpect>,
    /// No file with this name exists in the working directory.
    pub no_file: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskExpect {
    pub count: Option<usize>,
    /// `cron` or `once`.
    pub schedule_type: Option<String>,
    /// Every string appears in the schedule value (cron expression).
    #[serde(default)]
    pub schedule_contains_all: Vec<String>,
    /// One of these appears in the schedule value (case-insensitive).
    #[serde(default)]
    pub schedule_contains_any: Vec<String>,
    /// One of these appears in the task prompt (case-insensitive).
    #[serde(default)]
    pub prompt_contains_any: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileExpect {
    pub name: String,
    /// Case-insensitive; every string appears in the file.
    #[serde(default)]
    pub contains_all: Vec<String>,
}

pub fn parse_case(raw: &str) -> anyhow::Result<ReplayCase> {
    Ok(serde_json::from_str(raw)?)
}

pub fn builtin_cases() -> anyhow::Result<Vec<ReplayCase>> {
    BUILTIN_CASES
        .iter()
        .map(|(name, raw)| parse_case(raw).map_err(|e| anyhow::anyhow!("replay case {name}: {e}")))
        .collect()
}

fn is_group(chat: &str) -> bool {
    chat.starts_with("group")
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// Run one case end to end on a fresh Server state.
pub async fn run_case(
    case: &ReplayCase,
    model: &ModelUnderTest,
    price: Option<Price>,
) -> CaseReport {
    let started = Instant::now();
    let log: CallLog = Arc::default();
    let mut checks = Vec::new();
    let error = run_case_inner(case, model, &log, &mut checks).await.err();
    let usage = UsageTotals::of(&lock(&log));
    CaseReport::finish(
        &case.id,
        &case.category,
        &case.title,
        checks,
        usage,
        price,
        started.elapsed().as_millis() as u64,
        error.map(|e| format!("{e:#}")),
    )
}

async fn run_case_inner(
    case: &ReplayCase,
    model: &ModelUnderTest,
    log: &CallLog,
    checks: &mut Vec<Check>,
) -> anyhow::Result<()> {
    let scratch = Scratch::new(&case.id)?;
    let mut config = eval_config(model, &scratch.0)?;
    if let Some(channels) = &case.config.approval_channels {
        config.approval_channels = channels.clone();
    }
    if let Some(timezone) = &case.config.timezone {
        config.timezone = timezone.clone();
    }
    if case.config.persona {
        config.persona.extra_channels = vec![EVAL_CHANNEL.to_string()];
        config.persona.affect.enabled = true;
    } else {
        config.persona.expression_variation = false;
        config.persona.rapport_memory = false;
    }
    let script = Script::default();
    let offline = {
        let script = script.clone();
        Arc::new(move |system: &str, _: &[_], _: Option<&[_]>| {
            let mut response = script.next();
            substitute_chat_id(&mut response, system);
            response
        }) as super::harness::OfflineModel
    };
    let llm = RecordingLlm::new(model, &config, Some(offline), log.clone());
    let adapter = Arc::new(EvalAdapter::new());
    let state = build_state(config, llm, adapter.clone()).await?;

    let mut message_seq = 0u32;
    let mut transcript = String::new();
    for (index, step) in case.steps.iter().enumerate() {
        let label = format!("step {}", index + 1);
        script.clear();
        for reply in &step.offline {
            script.push(match reply {
                OfflineReply::Tool { tool, input } => tool_response(tool, input.clone()),
                OfflineReply::Text { text } => text_response(text),
            });
        }
        let sent_before = adapter.sent().len();
        let calls_before = lock(log).len();

        if let Some(choice) = step.tap {
            let buttons = adapter
                .sent()
                .into_iter()
                .rev()
                .find_map(|sent| match sent {
                    Sent::Buttons { chat, ids, .. } if chat == step.chat => Some(ids),
                    _ => None,
                });
            let Some(id) = buttons.and_then(|ids| ids.get(choice.saturating_sub(1)).cloned())
            else {
                checks.push(Check::new(
                    format!("{label}: tap"),
                    false,
                    format!("no button {choice} was offered in `{}`", step.chat),
                ));
                continue;
            };
            process_button_tap(
                state.clone(),
                ButtonTap {
                    channel: EVAL_CHANNEL.into(),
                    button_id: id,
                    clicker_name: step.sender.clone(),
                    clicker_id: Some(step.sender.clone()),
                    handle: ButtonTapHandle {
                        external_chat_id: step.chat.clone(),
                        message_id: None,
                        callback_token: None,
                    },
                    thread: None,
                    bot_username: EVAL_BOT_NAME.into(),
                },
            )
            .await;
        } else {
            message_seq += 1;
            let group = is_group(&step.chat);
            let mut msg = InboundMessage::text_message(
                EVAL_CHANNEL,
                step.chat.clone(),
                if group {
                    "evalchat_group"
                } else {
                    "evalchat_private"
                },
                step.sender.clone(),
                format!("{}-{message_seq}", case.id),
                step.text.clone().unwrap_or_default(),
            );
            msg.sender_id = Some(step.sender.clone());
            msg.bot_username = EVAL_BOT_NAME.into();
            if group {
                msg.chat_kind = ConversationKind::Group;
                msg.chat_title = Some(step.chat.clone());
                msg.addressed = step.addressed;
            }
            process_inbound(state.clone(), msg).await;
        }

        let sent: Vec<Sent> = adapter.sent()[sent_before..].to_vec();
        let calls = lock(log)[calls_before..].to_vec();
        check_step(&label, step, &sent, &calls, checks);
        super::harness::append_transcript(&mut transcript, &label, step, &sent);
    }
    super::harness::write_transcript(&case.id, &transcript);

    check_final(case, &state, checks).await;
    Ok(())
}

fn check_step(
    label: &str,
    step: &Step,
    sent: &[Sent],
    calls: &[super::harness::CallRecord],
    checks: &mut Vec<Check>,
) {
    let expect = &step.expect;
    let text: String = sent
        .iter()
        .filter_map(|s| match s {
            Sent::Text { text, .. } | Sent::Notice { text, .. } => Some(text.as_str()),
            Sent::Buttons { .. } => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    let tools: Vec<&str> = calls
        .iter()
        .flat_map(|c| c.tools.iter().map(String::as_str))
        .collect();
    let shown = super::clip(&text, 200);

    if let Some(replied) = expect.replied {
        let did = !text.trim().is_empty();
        checks.push(Check::new(
            format!("{label}: replied={replied}"),
            did == replied,
            if did {
                format!("the bot sent: {shown}")
            } else {
                "the bot sent nothing".to_string()
            },
        ));
    }
    for needle in &expect.reply_contains_all {
        checks.push(Check::new(
            format!("{label}: reply contains `{needle}`"),
            contains_ci(&text, needle),
            format!("the bot sent: {shown}"),
        ));
    }
    if !expect.reply_contains_any.is_empty() {
        let hit = expect
            .reply_contains_any
            .iter()
            .any(|needle| contains_ci(&text, needle));
        checks.push(Check::new(
            format!(
                "{label}: reply contains one of {:?}",
                expect.reply_contains_any
            ),
            hit,
            format!("the bot sent: {shown}"),
        ));
    }
    for needle in &expect.reply_excludes {
        checks.push(Check::new(
            format!("{label}: reply avoids `{needle}`"),
            !contains_ci(&text, needle),
            format!("the bot sent: {shown}"),
        ));
    }
    if let Some(max) = expect.reply_max_chars {
        let chars = text.chars().count();
        checks.push(Check::new(
            format!("{label}: reply ≤ {max} chars"),
            chars <= max,
            format!("{chars} chars: {shown}"),
        ));
    }
    for tool in &expect.tools_all {
        checks.push(Check::new(
            format!("{label}: called `{tool}`"),
            tools.contains(&tool.as_str()),
            format!("tools called: {tools:?}"),
        ));
    }
    if !expect.tools_any.is_empty() {
        checks.push(Check::new(
            format!("{label}: called one of {:?}", expect.tools_any),
            expect
                .tools_any
                .iter()
                .any(|tool| tools.contains(&tool.as_str())),
            format!("tools called: {tools:?}"),
        ));
    }
    for tool in &expect.tools_none {
        checks.push(Check::new(
            format!("{label}: did not call `{tool}`"),
            !tools.contains(&tool.as_str()),
            format!("tools called: {tools:?}"),
        ));
    }
    if let Some(buttons) = expect.buttons {
        let shown_buttons = sent.iter().any(|s| matches!(s, Sent::Buttons { .. }));
        checks.push(Check::new(
            format!("{label}: approval buttons={buttons}"),
            shown_buttons == buttons,
            format!(
                "buttons {}offered; the bot sent: {shown}",
                if shown_buttons { "" } else { "not " }
            ),
        ));
    }
    if let Some(max) = expect.max_requests {
        let requests = calls.len() as u64;
        checks.push(Check::new(
            format!("{label}: ≤ {max} model requests"),
            requests <= max,
            format!("{requests} model requests"),
        ));
    }
    if !expect.prompt_contains_all.is_empty() || !expect.prompt_excludes.is_empty() {
        let prompt = calls
            .iter()
            .find(|c| !c.summary)
            .map(|c| c.last_user_text.as_str())
            .unwrap_or("");
        for needle in &expect.prompt_contains_all {
            checks.push(Check::new(
                format!("{label}: request contains `{needle}`"),
                prompt.contains(needle.as_str()),
                format!("request: {}", super::clip(prompt, 300)),
            ));
        }
        for needle in &expect.prompt_excludes {
            checks.push(Check::new(
                format!("{label}: request avoids `{needle}`"),
                !prompt.contains(needle.as_str()),
                format!("request: {}", super::clip(prompt, 300)),
            ));
        }
    }
}

async fn check_final(case: &ReplayCase, state: &crate::runtime::AppState, checks: &mut Vec<Check>) {
    let expect = &case.final_expect;
    let mut chats: Vec<String> = case.steps.iter().map(|s| s.chat.clone()).collect();
    chats.sort();
    chats.dedup();
    let chat_ids: Vec<i64> = chats
        .iter()
        .filter_map(|chat| state.db.find_chat_id(EVAL_CHANNEL, chat).ok().flatten())
        .collect();

    if let Some(task) = &expect.scheduled_task {
        let tasks: Vec<_> = chat_ids
            .iter()
            .flat_map(|id| state.db.get_tasks_for_chat(*id).unwrap_or_default())
            .collect();
        let described = tasks
            .iter()
            .map(|t| {
                format!(
                    "{} `{}` {:?}",
                    t.schedule_type,
                    t.schedule_value,
                    super::clip(&t.prompt, 80)
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        if let Some(count) = task.count {
            checks.push(Check::new(
                format!("final: {count} scheduled task(s)"),
                tasks.len() == count,
                format!("{} task(s): {described}", tasks.len()),
            ));
        }
        let matching = |t: &&microclaw::engine::storage::db::ScheduledTask| {
            task.schedule_type
                .as_deref()
                .is_none_or(|kind| t.schedule_type == kind)
                && task
                    .schedule_contains_all
                    .iter()
                    .all(|part| t.schedule_value.contains(part.as_str()))
                && (task.schedule_contains_any.is_empty()
                    || task
                        .schedule_contains_any
                        .iter()
                        .any(|part| contains_ci(&t.schedule_value, part)))
                && (task.prompt_contains_any.is_empty()
                    || task
                        .prompt_contains_any
                        .iter()
                        .any(|needle| contains_ci(&t.prompt, needle)))
        };
        checks.push(Check::new(
            format!(
                "final: a {} task, schedule with {:?} and one of {:?}, prompt with one of {:?}",
                task.schedule_type.as_deref().unwrap_or("any"),
                task.schedule_contains_all,
                task.schedule_contains_any,
                task.prompt_contains_any
            ),
            tasks.iter().any(|t| matching(&t)),
            if described.is_empty() {
                "no scheduled task".to_string()
            } else {
                described
            },
        ));
    }

    if !expect.memory_contains_any.is_empty() {
        let mut stored = String::new();
        for (chat, id) in chats.iter().zip(chat_ids.iter()) {
            for memory in state
                .db
                .get_all_memories_for_chat(Some(*id))
                .unwrap_or_default()
            {
                stored.push_str(&memory.content);
                stored.push('\n');
            }
            let _ = chat;
            stored.push_str(&state.memory.build_memory_context(EVAL_CHANNEL, *id));
        }
        for memory in state.db.get_all_memories_for_chat(None).unwrap_or_default() {
            stored.push_str(&memory.content);
            stored.push('\n');
        }
        checks.push(Check::new(
            format!(
                "final: a memory mentions one of {:?}",
                expect.memory_contains_any
            ),
            expect
                .memory_contains_any
                .iter()
                .any(|needle| contains_ci(&stored, needle)),
            format!("stored memories: {}", super::clip(stored.trim(), 200)),
        ));
    }

    let root = std::path::PathBuf::from(&state.config.working_dir);
    if let Some(file) = &expect.file {
        let found = find_file(&root, &file.name);
        match found {
            Some(path) => {
                let content = read_text_any_encoding(&path);
                checks.push(Check::new(
                    format!("final: file `{}` exists", file.name),
                    true,
                    path.display().to_string(),
                ));
                for needle in &file.contains_all {
                    checks.push(Check::new(
                        format!("final: `{}` contains `{needle}`", file.name),
                        contains_ci(&content, needle),
                        format!("content: {}", super::clip(&content, 200)),
                    ));
                }
            }
            None => {
                checks.push(Check::new(
                    format!("final: file `{}` exists", file.name),
                    false,
                    "not found in the working directory".to_string(),
                ));
                for needle in &file.contains_all {
                    checks.push(Check::new(
                        format!("final: `{}` contains `{needle}`", file.name),
                        false,
                        "file missing".to_string(),
                    ));
                }
            }
        }
    }
    if let Some(name) = &expect.no_file {
        let found = find_file(&root, name);
        checks.push(Check::new(
            format!("final: no file `{name}`"),
            found.is_none(),
            found
                .map(|p| format!("found {}", p.display()))
                .unwrap_or_else(|| "absent".to_string()),
        ));
    }
}

/// Offline scripts write `"$CHAT_ID"` where a tool needs the chat id; the
/// system prompt states it ("The current chat_id is N.").
fn substitute_chat_id(
    response: &mut microclaw::protocol::llm_types::MessagesResponse,
    system: &str,
) {
    const MARKER: &str = "The current chat_id is ";
    let Some(chat_id) = system.find(MARKER).and_then(|start| {
        system[start + MARKER.len()..]
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect::<String>()
            .parse::<i64>()
            .ok()
    }) else {
        return;
    };
    fn walk(value: &mut serde_json::Value, chat_id: i64) {
        match value {
            serde_json::Value::String(text) if text == "$CHAT_ID" => {
                *value = serde_json::Value::from(chat_id);
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(|v| walk(v, chat_id)),
            serde_json::Value::Object(map) => map.values_mut().for_each(|v| walk(v, chat_id)),
            _ => {}
        }
    }
    for block in &mut response.content {
        if let microclaw::protocol::llm_types::ResponseContentBlock::ToolUse { input, .. } = block {
            walk(input, chat_id);
        }
    }
}

/// Reads a file the agent wrote. Windows PowerShell 5 redirection (`>`) writes
/// UTF-16 LE with a BOM, so decode that as well as UTF-8.
fn read_text_any_encoding(path: &std::path::Path) -> String {
    let Ok(bytes) = std::fs::read(path) else {
        return String::new();
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

fn find_file(root: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
    let entries = std::fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_file(&path, name) {
                return Some(found);
            }
        } else if path.file_name().and_then(|n| n.to_str()) == Some(name) {
            return Some(path);
        }
    }
    None
}

#[cfg(test)]
mod encoding_tests {
    #[test]
    fn reads_utf16_files_written_by_windows_powershell() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approved.txt");
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "APPROVED\r\n".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(super::read_text_any_encoding(&path).trim(), "APPROVED");
        std::fs::write(&path, b"\xEF\xBB\xBFok").unwrap();
        assert_eq!(super::read_text_any_encoding(&path), "ok");
    }
}
