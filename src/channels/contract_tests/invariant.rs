//! The delivery invariant, checked over generated turns.
//!
//! Most reply bugs are one mismatch: what the conversation history says the
//! bot said, and what the chat actually received. Instead of one assertion
//! per scenario, this module generates turns (the model sends with
//! `send_message`, writes next to a tool call, ends with new text, repeated
//! text, no text or a cut-off text, while the platform refuses some sends)
//! and checks the same rules after each one:
//!
//! 1. Every final reply in the session was delivered, or is still queued in
//!    the outbox, or the model has been told it was not seen.
//! 2. Nothing was delivered twice.
//! 3. `send_message` reports "sent" only for text the chat received.
//! 4. A turn never ends with the chat having received nothing at all.
//!
//! Text written next to a tool call is not covered: chat channels do not
//! show it, and the system prompt tells the model so.

use super::*;

/// Small deterministic generator (the failing seed is printed).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// What the platform does to the turn's sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Platform {
    Healthy,
    /// The final reply is refused; the outbox delivers it afterwards.
    ReplyFailsThenRecovers,
    /// The final reply is refused until the outbox gives up.
    ReplyNeverArrives,
    /// One `send_message` text is refused; the outbox delivers it afterwards.
    SendFailsThenRecovers,
    /// A three-part reply loses its second part once.
    PartFailsOnce,
}

#[derive(Debug)]
struct Scenario {
    plan: Vec<Planned>,
    platform: Platform,
}

fn generate(seed: u64) -> Scenario {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let text =
        |rng: &mut Rng, what: &str| format!("{what} {seed}-{:05} for the chat", rng.below(100_000));
    let mut plan = Vec::new();
    let mut sent: Vec<String> = Vec::new();
    for _ in 0..rng.below(4) {
        if rng.chance(65) {
            let t = text(&mut rng, "update");
            sent.push(t.clone());
            plan.push(Planned::Send(t));
        } else {
            plan.push(Planned::Aside(text(&mut rng, "aside")));
        }
    }
    let platform = match rng.below(10) {
        0 | 1 => Platform::ReplyFailsThenRecovers,
        2 => Platform::ReplyNeverArrives,
        3 | 4 if !sent.is_empty() => Platform::SendFailsThenRecovers,
        5 => Platform::PartFailsOnce,
        _ => Platform::Healthy,
    };
    if platform == Platform::PartFailsOnce {
        plan.push(Planned::Final(format!(
            "part one {seed}\npart two {seed}\npart three {seed}"
        )));
        return Scenario { plan, platform };
    }
    match rng.below(10) {
        // The final text repeats what `send_message` sent.
        0..=2 if !sent.is_empty() => {
            let pick = sent[rng.below(sent.len() as u64) as usize].clone();
            plan.push(Planned::Final(pick));
        }
        3 => plan.push(Planned::CutOff(text(&mut rng, "cut off answer"))),
        // No visible text; the retry gets text or nothing again.
        4 => {
            plan.push(Planned::Empty);
            if rng.chance(50) {
                plan.push(Planned::Final(text(&mut rng, "second try")));
            } else {
                plan.push(Planned::Empty);
            }
        }
        _ => plan.push(Planned::Final(text(&mut rng, "answer"))),
    }
    Scenario { plan, platform }
}

fn squeeze(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Every text the chat received, in order.
fn delivered(h: &Harness) -> Vec<String> {
    h.adapter
        .sent()
        .into_iter()
        .filter_map(|s| match s {
            Sent::Text(text) | Sent::Reply(text) => Some(text),
            Sent::Notice { text, .. } | Sent::Buttons { text, .. } => Some(text),
            _ => None,
        })
        .collect()
}

/// Outbox rows that are still waiting, whenever they are due.
fn queued(h: &Harness) -> Vec<microclaw::engine::storage::db::OutboxMessageRecord> {
    h.state
        .db
        .list_due_outbox_messages("9999-12-31T00:00:00Z", 100)
        .unwrap()
}

async fn run_scenario(case: &'static ChannelCase, seed: u64) -> Result<(), String> {
    let scenario = generate(seed);
    let plan: std::collections::VecDeque<Planned> = scenario.plan.iter().cloned().collect();
    let h = Harness::new(case, Script::Plan(Arc::new(Mutex::new(plan))), |_, _| {});
    let first_send = scenario.plan.iter().find_map(|p| match p {
        Planned::Send(text) => Some(text.clone()),
        _ => None,
    });
    match scenario.platform {
        Platform::Healthy => {}
        Platform::ReplyFailsThenRecovers | Platform::ReplyNeverArrives => {
            h.adapter.fail_replies.store(true, Ordering::SeqCst)
        }
        Platform::SendFailsThenRecovers => *h.adapter.fail_text.lock().unwrap() = first_send,
        Platform::PartFailsOnce => {
            h.adapter.part_limit.store(18, Ordering::SeqCst);
            h.adapter.fail_part_once.store(2, Ordering::SeqCst);
        }
    }

    let msg = h.private("please do the thing").await;
    h.run(msg.clone()).await;

    // Let the platform recover (or not) and the outbox do its work.
    match scenario.platform {
        Platform::ReplyNeverArrives => {
            for row in queued(&h) {
                *h.adapter.fail_text.lock().unwrap() = Some(row.payload_text.clone());
                h.state
                    .db
                    .mark_outbox_retry(row.id, 7, Some("2000-01-01T00:00:00Z"), "down", false)
                    .unwrap();
            }
        }
        _ => {
            h.adapter.fail_replies.store(false, Ordering::SeqCst);
            *h.adapter.fail_text.lock().unwrap() = None;
            for row in queued(&h) {
                h.state
                    .db
                    .mark_outbox_retry(
                        row.id,
                        row.attempts,
                        Some("2000-01-01T00:00:00Z"),
                        "retry now",
                        false,
                    )
                    .unwrap();
            }
        }
    }
    crate::outbox::flush_outbox_once(&h.state, 50).await;
    crate::outbox::flush_outbox_once(&h.state, 50).await;

    check(&h, &msg, &scenario)
        .map_err(|problem| format!("seed {seed} on {}: {problem}\n{scenario:#?}", h.base()))
}

fn check(h: &Harness, msg: &InboundMessage, scenario: &Scenario) -> Result<(), String> {
    let got = delivered(h);
    let all = squeeze(&got.join("\n"));
    let chat_id = h
        .state
        .db
        .resolve_or_create_chat_id(&msg.channel, &msg.external_chat_id, None, &msg.db_chat_type)
        .map_err(|e| e.to_string())?;
    let session: Vec<Message> = match h
        .state
        .db
        .load_session(chat_id)
        .map_err(|e| e.to_string())?
    {
        Some((json, _)) => serde_json::from_str(&json).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let stored = h.stored(msg);
    let waiting = queued(h);

    // 4. Never silent.
    if got.is_empty() {
        return Err("the chat received nothing".into());
    }

    // 2. Nothing twice.
    let whole: Vec<String> = h
        .adapter
        .sent()
        .into_iter()
        .filter_map(|s| match s {
            Sent::Text(text) | Sent::Reply(text) => Some(squeeze(&text)),
            _ => None,
        })
        .filter(|t| t.chars().count() >= 8)
        .collect();
    for (i, text) in whole.iter().enumerate() {
        if whole[..i].contains(text) {
            return Err(format!("delivered twice: {text:?}; all: {got:?}"));
        }
    }

    for (index, message) in session.iter().enumerate() {
        if message.role != "assistant" {
            continue;
        }
        match &message.content {
            // 1. A final reply was delivered, is queued, or is known lost.
            MessageContent::Text(text) => {
                let needle = squeeze(text);
                if needle.is_empty() || all.contains(&needle) {
                    continue;
                }
                let in_outbox = waiting
                    .iter()
                    .any(|row| squeeze(&row.full_payload_text).contains(&needle));
                let model_told_later = session[index + 1..].iter().any(|later| {
                    matches!(&later.content, MessageContent::Text(t) if t.contains("undelivered_reply"))
                });
                let note_stored = stored.iter().any(|(content, from_bot)| {
                    !from_bot && content.starts_with("[undelivered reply]")
                });
                if !(in_outbox || model_told_later || note_stored) {
                    return Err(format!(
                        "the session says the bot said {text:?}, but the chat got {got:?}, nothing is queued and the model was not told"
                    ));
                }
            }
            // 3. `send_message` is honest about what arrived.
            MessageContent::Blocks(blocks) => {
                for block in blocks {
                    let ContentBlock::ToolUse {
                        id, name, input, ..
                    } = block
                    else {
                        continue;
                    };
                    if name != "send_message" {
                        continue;
                    }
                    let text = input.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    let result = session[index + 1..].iter().find_map(|later| {
                        let MessageContent::Blocks(blocks) = &later.content else {
                            return None;
                        };
                        blocks.iter().find_map(|b| match b {
                            ContentBlock::ToolResult {
                                tool_use_id,
                                content,
                                is_error,
                            } if tool_use_id == id => {
                                Some((content.clone(), is_error.unwrap_or(false)))
                            }
                            _ => None,
                        })
                    });
                    let Some((content, is_error)) = result else {
                        return Err(format!("send_message call {id} has no result"));
                    };
                    let said_sent = !is_error && !content.to_lowercase().contains("queued");
                    let failed_first = scenario.platform == Platform::SendFailsThenRecovers
                        && scenario.plan.iter().find_map(|p| match p {
                            Planned::Send(t) => Some(t.as_str()),
                            _ => None,
                        }) == Some(text);
                    if said_sent && failed_first {
                        return Err(format!(
                            "send_message said {content:?} for {text:?}, which the platform refused"
                        ));
                    }
                    if !all.contains(&squeeze(text)) {
                        return Err(format!(
                            "send_message text {text:?} never reached the chat: {got:?}"
                        ));
                    }
                }
            }
        }
    }

    // The outbox ends empty: delivered, or given up on and reported.
    if !waiting.is_empty() {
        return Err(format!("{} outbox row(s) still waiting", waiting.len()));
    }
    if scenario.platform == Platform::ReplyNeverArrives
        && !got.iter().any(|t| t.contains("could not be delivered"))
        && !stored
            .iter()
            .any(|(c, _)| c.starts_with("[undelivered reply]"))
        && h.adapter.sent().iter().any(|s| matches!(s, Sent::Reply(_)))
    {
        return Err("a reply was given up on without a notice".into());
    }
    Ok(())
}

/// Generated turns per channel. Each failure names its seed; rerun one with
/// `MICROCLAW_INVARIANT_SEED=<seed>`.
const TURNS: u64 = 120;

pub(super) async fn holds_for_generated_turns(case: &'static ChannelCase) {
    if let Some(seed) = std::env::var("MICROCLAW_INVARIANT_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        if let Err(problem) = run_scenario(case, seed).await {
            panic!("{problem}");
        }
        return;
    }
    let mut problems = Vec::new();
    for seed in 1..=TURNS {
        if let Err(problem) = run_scenario(case, seed).await {
            problems.push(problem);
        }
    }
    assert!(
        problems.is_empty(),
        "{} of {TURNS} generated turns broke the delivery invariant:\n\n{}",
        problems.len(),
        problems
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n\n")
    );
}
