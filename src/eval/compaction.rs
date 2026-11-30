//! `microclaw eval compaction` — does a compaction keep the key facts?
//!
//! A case is a long, realistic conversation (`docs/test/eval-compaction/*.json`)
//! with planted facts: agreements, preferences, open to-dos, numbers, file
//! names, identifiers, a changed decision. The conversation is stored as a
//! session of a fresh Server with the default chat settings
//! (`max_session_messages`, `compact_keep_recent`); one more message then
//! triggers the real pre-turn compaction. From that compacted session, each
//! fact is asked about in a separate turn (the session is restored before
//! each question, so answers cannot leak into each other).
//!
//! Scoring is exact-match: a fact counts as answered when every key group
//! has one alternative in the reply (case-insensitive) and no excluded
//! phrase appears. No model judges the answers. Each fact also records
//! whether its key is still present in the compacted context at all, which
//! separates "the summary dropped it" from "the model did not use it".
//!
//! Only the session carries the history: the chat's message table is left
//! empty, so recall measures the compacted context alone, not a search over
//! stored messages.

use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;

use super::harness::{
    build_state, eval_config, lock, message_text, text_response, CallLog, CaseReport, Check,
    EvalAdapter, ModelUnderTest, OfflineModel, Price, RecordingLlm, Scratch, UsageTotals,
    EVAL_CHANNEL,
};
use microclaw::engine::agent_engine::{process_with_agent, AgentRequestContext};
use microclaw::engine::context_window::{SUMMARY_MARKER, SUMMARY_SYSTEM_PROMPT};
use microclaw::engine::storage::db::StoredMessage;
use microclaw::protocol::llm_types::{Message, MessageContent};

pub const BUILTIN_CASES: &[(&str, &str)] = &[(
    "launch_planning",
    include_str!("../../docs/test/eval-compaction/launch_planning.json"),
)];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionCase {
    pub id: String,
    pub title: String,
    pub chat: String,
    pub sender: String,
    /// `[user, assistant]` exchanges, oldest first.
    pub turns: Vec<(String, String)>,
    /// The message that arrives after the long history and triggers the
    /// compaction.
    pub trigger: String,
    /// Later stretches of the same conversation, each appended to the
    /// compacted session and compacted again (the summary of a summary).
    #[serde(default)]
    pub continuation: Vec<Continuation>,
    pub facts: Vec<Fact>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Continuation {
    pub turns: Vec<(String, String)>,
    pub trigger: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    pub id: String,
    pub kind: String,
    pub question: String,
    /// Every group needs one of its alternatives in the answer.
    pub keys: Vec<Vec<String>>,
    /// Phrases that make the answer wrong.
    #[serde(default)]
    pub excludes: Vec<String>,
}

impl Fact {
    /// Whether `text` carries the fact: every key group matches.
    pub fn matched_by(&self, text: &str) -> bool {
        let text = normalize(text);
        self.keys
            .iter()
            .all(|group| group.iter().any(|key| text.contains(&normalize(key))))
            && !self
                .excludes
                .iter()
                .any(|phrase| text.contains(&normalize(phrase)))
    }
}

/// Lower-case, typographic quotes and non-breaking spaces folded.
fn normalize(text: &str) -> String {
    text.to_lowercase()
        .replace(['\u{a0}', '\u{202f}'], " ")
        .replace(['’', '‘'], "'")
}

pub fn parse_case(raw: &str) -> anyhow::Result<CompactionCase> {
    Ok(serde_json::from_str(raw)?)
}

pub fn builtin_cases() -> anyhow::Result<Vec<CompactionCase>> {
    BUILTIN_CASES
        .iter()
        .map(|(name, raw)| {
            parse_case(raw).map_err(|e| anyhow::anyhow!("compaction case {name}: {e}"))
        })
        .collect()
}

fn escape_xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Stored exchanges in the shape the engine persists: user turns wrapped
/// like real chat messages, three minutes apart, starting a day ago. Later
/// phases (`days_ago` None) carry no timestamp: they happen after the first
/// trigger, which is stored at the real current time.
fn exchange_messages(
    sender: &str,
    turns: &[(String, String)],
    days_ago: Option<i64>,
) -> Vec<Message> {
    let start = days_ago.map(|days| chrono::Utc::now() - chrono::Duration::days(days));
    let mut out = Vec::new();
    for (i, (user, assistant)) in turns.iter().enumerate() {
        let ts = start
            .map(|start| {
                format!(
                    " ts=\"{}\"",
                    (start + chrono::Duration::minutes(i as i64 * 3)).format("%Y-%m-%dT%H:%M:%SZ")
                )
            })
            .unwrap_or_default();
        out.push(Message {
            role: "user".into(),
            content: MessageContent::Text(format!(
                "<user_message sender=\"{}\"{ts}>{}</user_message>",
                escape_xml(sender),
                escape_xml(user)
            )),
        });
        out.push(Message {
            role: "assistant".into(),
            content: MessageContent::Text(assistant.clone()),
        });
    }
    out
}

/// The offline model: summaries say almost nothing (so the offline score
/// measures what the engine keeps without a summarizer: re-injected user
/// words and the verbatim tail); a question is answered with a fact's
/// first key alternatives when they are present in the request.
pub fn offline_model(case: &CompactionCase) -> OfflineModel {
    let facts = case.facts.clone();
    Arc::new(move |system, messages, _tools| {
        if system == SUMMARY_SYSTEM_PROMPT {
            return text_response("## Goal and constraints\n- Keep planning the launch event.\n");
        }
        let Some((last, earlier)) = messages.split_last() else {
            return text_response("OK.");
        };
        let question = message_text(last);
        let mut context = String::from(system);
        for message in earlier {
            context.push_str(&message_text(message));
            context.push('\n');
        }
        let context = normalize(&context);
        for fact in &facts {
            if !question.contains(&fact.question) {
                continue;
            }
            let found: Vec<&str> = fact
                .keys
                .iter()
                .filter_map(|group| {
                    group
                        .iter()
                        .find(|key| context.contains(&normalize(key)))
                        .map(String::as_str)
                })
                .collect();
            return if found.len() == fact.keys.len() {
                text_response(&found.join(" / "))
            } else {
                text_response("I don't have that in our conversation.")
            };
        }
        text_response("Sounds good, talk later!")
    })
}

fn store_user_message(
    state: &crate::runtime::AppState,
    chat_id: i64,
    sender: &str,
    text: &str,
) -> anyhow::Result<()> {
    // Strictly after the session's `updated_at`, so the engine appends it.
    std::thread::sleep(std::time::Duration::from_millis(5));
    state.db.store_message(&StoredMessage {
        id: uuid::Uuid::new_v4().to_string(),
        chat_id,
        sender_name: sender.to_string(),
        content: text.to_string(),
        is_from_bot: false,
        timestamp: (chrono::Utc::now() + chrono::Duration::milliseconds(2)).to_rfc3339(),
    })?;
    Ok(())
}

async fn ask(
    state: &crate::runtime::AppState,
    chat_id: i64,
    sender: &str,
    text: &str,
) -> anyhow::Result<String> {
    store_user_message(state, chat_id, sender, text)?;
    process_with_agent(
        state,
        AgentRequestContext {
            caller_channel: EVAL_CHANNEL,
            chat_id,
            chat_type: "private",
        },
        None,
        None,
    )
    .await
}

/// What the compaction left, as text (frozen turn-context blocks removed).
fn context_text(messages: &[Message]) -> String {
    microclaw::engine::turn_context::strip_turn_context_messages(messages)
        .iter()
        .map(message_text)
        .collect::<Vec<_>>()
        .join("\n")
}

pub async fn run_case(
    case: &CompactionCase,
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
        "compaction",
        &case.title,
        checks,
        usage,
        price,
        started.elapsed().as_millis() as u64,
        error.map(|e| format!("{e:#}")),
    )
}

async fn run_case_inner(
    case: &CompactionCase,
    model: &ModelUnderTest,
    log: &CallLog,
    checks: &mut Vec<Check>,
) -> anyhow::Result<()> {
    let scratch = Scratch::new(&case.id)?;
    let config = eval_config(model, &scratch.0)?;
    let llm = RecordingLlm::new(model, &config, Some(offline_model(case)), log.clone());
    let state = build_state(config, llm, Arc::new(EvalAdapter::new())).await?;
    let chat_id = state.db.resolve_or_create_chat_id(
        EVAL_CHANNEL,
        &case.chat,
        Some(&case.chat),
        "evalchat_private",
    )?;

    // Phase 1: the long history, then the trigger. Later phases: more
    // history appended to the compacted session, then their trigger.
    let mut phases: Vec<(&[(String, String)], &str)> =
        vec![(case.turns.as_slice(), case.trigger.as_str())];
    for next in &case.continuation {
        phases.push((next.turns.as_slice(), next.trigger.as_str()));
    }
    let mut session: Vec<Message> = Vec::new();
    let mut json = String::new();
    for (phase, (turns, trigger)) in phases.iter().enumerate() {
        session.extend(exchange_messages(
            &case.sender,
            turns,
            (phase == 0).then_some(1),
        ));
        let before_len = session.len() + 1;
        state
            .db
            .save_session(chat_id, &serde_json::to_string(&session)?)?;
        let before = lock(log).len();
        ask(&state, chat_id, &case.sender, trigger).await?;
        let summaries = lock(log)[before..].iter().filter(|c| c.summary).count();
        json = state
            .db
            .load_session(chat_id)?
            .ok_or_else(|| anyhow::anyhow!("no session after the trigger turn"))?
            .0;
        session = serde_json::from_str(&json)?;
        let summarized = session
            .first()
            .is_some_and(|m| message_text(m).starts_with(SUMMARY_MARKER));
        checks.push(Check::new(
            format!("compaction {} ran", phase + 1),
            summarized && summaries > 0,
            format!(
                "{before_len} messages before, {} after, {summaries} summary request(s)",
                session.len()
            ),
        ));
    }
    let kept = context_text(&session);

    for fact in &case.facts {
        state.db.save_session(chat_id, &json)?;
        let retained = fact.matched_by(&kept);
        let answer = match ask(&state, chat_id, &case.sender, &fact.question).await {
            Ok(answer) => answer,
            Err(error) => format!("(turn failed: {error:#})"),
        };
        checks.push(Check::new(
            format!("fact `{}` ({})", fact.id, fact.kind),
            fact.matched_by(&answer),
            format!(
                "in compacted context: {}; answer: {}",
                if retained { "yes" } else { "no" },
                super::clip(&answer, 200)
            ),
        ));
    }
    Ok(())
}

/// Per-fact table for the Markdown report of a compaction run.
pub fn render_fact_table(report: &super::harness::SuiteReport) -> String {
    let mut out = String::from(
        "\n| Case | Fact | Answered | In compacted context | Answer |\n| --- | --- | --- | --- | --- |\n",
    );
    for case in &report.cases {
        for check in case.checks.iter().filter(|c| c.name.starts_with("fact ")) {
            let (retained, answer) = check
                .detail
                .strip_prefix("in compacted context: ")
                .and_then(|rest| rest.split_once("; answer: "))
                .unwrap_or(("?", check.detail.as_str()));
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | {} |\n",
                case.id,
                check.name.trim_start_matches("fact "),
                if check.passed { "yes" } else { "no" },
                retained,
                answer
                    .replace('|', "\\|")
                    .replace('\n', " ")
                    .replace('<', "\\<")
                    .replace('>', "\\>")
                    .replace('{', "\\{")
                    .replace('}', "\\}")
            ));
        }
    }
    out
}
