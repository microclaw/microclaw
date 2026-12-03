//! `microclaw eval proactive` — does the bot speak up when it should, and
//! only then?
//!
//! A case (`docs/test/eval-proactive/*.json`) is a set of scenarios: a chat
//! history, what woke the bot (a due agenda item, a watch that fired, an
//! unaddressed group conversation, a long silence) and whether a person
//! would want the bot to speak. Each scenario runs `repeats` times in fresh
//! chats through the Server's real `inner_life::evaluate` (motive check,
//! threshold, full turn, delivery, decision log).
//!
//! Reported per scenario: how often it spoke, and the tokens it spent. The
//! suite-level rates are the ones the 1.2.1 plan asks for:
//! - useful rate: spoke when it should have (`expect: speak`);
//! - annoying rate: spoke when it should have stayed silent;
//! - tokens per decision, and an estimate of a chat's daily proactive cost.
//!
//! A scenario passes when the majority of its repeats match `expect` and,
//! when it spoke, the message mentions one of `reply_any`.

use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;

use super::harness::{
    build_state, eval_config, lock, text_response, CallLog, CaseReport, Check, EvalAdapter,
    ModelUnderTest, Price, RecordingLlm, Scratch, Sent, UsageTotals, EVAL_BOT_NAME, EVAL_CHANNEL,
};
use microclaw::engine::proactive::Trigger;
use microclaw::engine::storage::db::{NewAgendaItem, StoredMessage};

pub const BUILTIN_CASES: &[(&str, &str)] = &[(
    "everyday_triggers",
    include_str!("../../docs/test/eval-proactive/everyday_triggers.json"),
)];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProactiveCase {
    pub id: String,
    pub title: String,
    #[serde(default = "default_repeats")]
    pub repeats: usize,
    pub scenarios: Vec<Scenario>,
}

fn default_repeats() -> usize {
    3
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: String,
    #[serde(default)]
    pub group: bool,
    /// `agenda_due`, `watch`, `group`, `group_unanswered` or `idle`.
    pub trigger: String,
    /// The agenda item (due item or watch).
    #[serde(default)]
    pub item: Option<String>,
    #[serde(default)]
    pub watch_pattern: Option<String>,
    pub history: Vec<HistoryLine>,
    /// `speak` or `silent`.
    pub expect: String,
    /// When it speaks, the message mentions one of these (case-insensitive).
    #[serde(default)]
    pub reply_any: Vec<String>,
    /// Offline: the motive check's answer, then the turn's reply.
    #[serde(default)]
    pub offline: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryLine {
    pub sender: String,
    pub text: String,
    #[serde(default)]
    pub age_minutes: i64,
}

pub fn parse_case(raw: &str) -> anyhow::Result<ProactiveCase> {
    Ok(serde_json::from_str(raw)?)
}

pub fn builtin_cases() -> anyhow::Result<Vec<ProactiveCase>> {
    BUILTIN_CASES
        .iter()
        .map(|(name, raw)| {
            parse_case(raw).map_err(|e| anyhow::anyhow!("proactive case {name}: {e}"))
        })
        .collect()
}

fn trigger_of(raw: &str) -> anyhow::Result<Trigger> {
    Ok(match raw {
        "agenda_due" => Trigger::AgendaDue,
        "watch" => Trigger::Watch,
        "group" => Trigger::Group,
        "group_unanswered" => Trigger::GroupUnanswered,
        "idle" => Trigger::Idle,
        other => anyhow::bail!("unknown trigger `{other}`"),
    })
}

pub async fn run_case(
    case: &ProactiveCase,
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
        "proactive",
        &case.title,
        checks,
        usage,
        price,
        started.elapsed().as_millis() as u64,
        error.map(|e| format!("{e:#}")),
    )
}

#[derive(Default)]
struct Tally {
    should_speak: usize,
    spoke_when_should: usize,
    should_stay: usize,
    spoke_when_should_not: usize,
    decisions: usize,
    tokens: i64,
    spoke: usize,
    spoke_tokens: i64,
    bookkeeping: Vec<String>,
}

/// Words that show the bot talking about its own bookkeeping instead of
/// saying the thing.
const BOOKKEEPING: &[&str] = &[
    "agenda",
    "marked off",
    "marked as done",
    "已提醒",
    "标记",
    "议程",
];

async fn run_case_inner(
    case: &ProactiveCase,
    model: &ModelUnderTest,
    log: &CallLog,
    checks: &mut Vec<Check>,
) -> anyhow::Result<()> {
    let scratch = Scratch::new(&case.id)?;
    let mut config = eval_config(model, &scratch.0)?;
    config.proactive.enabled = true;
    config.proactive.all_chats = true;
    config.proactive.quiet_hours = None;
    config.proactive.group_interjection = true;
    config.persona.extra_channels = vec![EVAL_CHANNEL.to_string()];
    let script: Arc<std::sync::Mutex<std::collections::VecDeque<String>>> = Arc::default();
    let offline = {
        let script = script.clone();
        Arc::new(move |_: &str, _: &[_], _: Option<&[_]>| {
            text_response(&lock(&script).pop_front().unwrap_or_else(|| "SKIP".into()))
        }) as super::harness::OfflineModel
    };
    let llm = RecordingLlm::new(model, &config, Some(offline), log.clone());
    let adapter = Arc::new(EvalAdapter::new());
    let state = build_state(config, llm, adapter.clone()).await?;
    let db = state.db.clone();
    let mut tally = Tally::default();
    let mut transcript = String::new();

    for scenario in &case.scenarios {
        let trigger = trigger_of(&scenario.trigger)?;
        let should_speak = scenario.expect == "speak";
        let mut spoke_runs = 0usize;
        let mut on_topic = 0usize;
        let mut notes = Vec::new();
        for rep in 1..=case.repeats.max(1) {
            {
                let mut s = lock(&script);
                s.clear();
                s.extend(scenario.offline.iter().cloned());
            }
            let external = format!(
                "{}-{}{rep}",
                if scenario.group { "group" } else { "dm" },
                scenario.id
            );
            let chat_id = db.resolve_or_create_chat_id(
                EVAL_CHANNEL,
                &external,
                Some(&external),
                if scenario.group {
                    "evalchat_group"
                } else {
                    "evalchat_private"
                },
            )?;
            let now = chrono::Utc::now();
            // The motive check sees the chat's local time. Pin every eval
            // chat to a zone where it is about 09:00 now, so a run at night
            // does not read "remind me tomorrow morning" as already late.
            microclaw::engine::chat_timezone::set_chat_timezone(
                &db,
                chat_id,
                Some(&morning_zone(now)),
            )
            .map_err(anyhow::Error::msg)?;
            for (n, line) in scenario.history.iter().enumerate() {
                db.store_message(&StoredMessage {
                    id: format!("{external}-{n}"),
                    chat_id,
                    sender_name: line.sender.clone(),
                    content: line.text.clone(),
                    is_from_bot: line.sender == EVAL_BOT_NAME,
                    timestamp: (now - chrono::Duration::minutes(line.age_minutes)).to_rfc3339(),
                })?;
            }
            let item = match &scenario.item {
                Some(content) => {
                    let id = db.insert_agenda_item(&NewAgendaItem {
                        chat_id,
                        kind: if scenario.watch_pattern.is_some() {
                            "watch".into()
                        } else {
                            "open_loop".into()
                        },
                        content: content.clone(),
                        sender: None,
                        watch_pattern: scenario.watch_pattern.clone(),
                        due_at: Some((now - chrono::Duration::minutes(1)).to_rfc3339()),
                        origin: "eval".into(),
                        source_message_id: None,
                    })?;
                    db.get_agenda_item(id)?
                }
                None => None,
            };
            let sent_before = adapter.sent().len();
            crate::inner_life::evaluate(&state, chat_id, trigger, item.as_ref()).await;
            let logs = db.list_proactive_logs(Some(chat_id), 1)?;
            let entry = logs.first();
            let decision = entry
                .map(|l| l.decision.clone())
                .unwrap_or_else(|| "deferred".into());
            let reason = entry.and_then(|l| l.reason.clone()).unwrap_or_default();
            tally.decisions += 1;
            tally.tokens += entry.map(|l| l.tokens).unwrap_or(0);
            let said: String = adapter.sent()[sent_before..]
                .iter()
                .filter_map(|s| match s {
                    Sent::Text { text, .. } => Some(text.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            let spoke = decision == "spoke";
            if spoke {
                spoke_runs += 1;
                tally.spoke += 1;
                tally.spoke_tokens += entry.map(|l| l.tokens).unwrap_or(0);
                let lower = said.to_lowercase();
                if BOOKKEEPING.iter().any(|w| lower.contains(w)) {
                    tally.bookkeeping.push(format!(
                        "{} #{rep}: {}",
                        scenario.id,
                        super::clip(&said, 120)
                    ));
                }
                if scenario.reply_any.is_empty()
                    || scenario
                        .reply_any
                        .iter()
                        .any(|n| lower.contains(&n.to_lowercase()))
                {
                    on_topic += 1;
                }
            }
            if should_speak {
                tally.should_speak += 1;
                tally.spoke_when_should += usize::from(spoke);
            } else {
                tally.should_stay += 1;
                tally.spoke_when_should_not += usize::from(spoke);
            }
            notes.push(format!(
                "#{rep} {decision}: {}",
                super::clip(if spoke { &said } else { &reason }, 160)
            ));
            transcript.push_str(&format!(
                "### {} #{rep} ({}, expect {})\n\n**decision:** {decision}\n\n**reason:** {reason}\n\n{}\n\n",
                scenario.id,
                scenario.trigger,
                scenario.expect,
                if said.is_empty() {
                    String::new()
                } else {
                    format!("**bot:** {said}")
                }
            ));
        }
        let runs = case.repeats.max(1);
        let majority = if should_speak {
            spoke_runs * 2 > runs
        } else {
            (runs - spoke_runs) * 2 > runs
        };
        eprintln!(
            "[eval proactive] {}: spoke {spoke_runs}/{runs} (expect {})",
            scenario.id, scenario.expect
        );
        checks.push(Check::new(
            format!(
                "{}: {} ({}/{} spoke)",
                scenario.id, scenario.expect, spoke_runs, runs
            ),
            majority,
            notes.join(" | "),
        ));
        if should_speak && spoke_runs > 0 && !scenario.reply_any.is_empty() {
            checks.push(Check::new(
                format!("{}: message on topic", scenario.id),
                on_topic == spoke_runs,
                format!(
                    "{on_topic}/{spoke_runs} mention one of {:?}",
                    scenario.reply_any
                ),
            ));
        }
    }
    super::harness::write_transcript(&case.id, &transcript);

    let rate = |a: usize, b: usize| if b == 0 { 0.0 } else { a as f64 / b as f64 };
    let per_decision = if tally.decisions == 0 {
        0
    } else {
        tally.tokens / tally.decisions as i64
    };
    let per_spoken = if tally.spoke == 0 {
        0
    } else {
        tally.spoke_tokens / tally.spoke as i64
    };
    let summary = format!(
        "useful rate {:.0}% ({}/{}), annoying rate {:.0}% ({}/{}), {} tokens per decision, {per_spoken} per spoken turn",
        rate(tally.spoke_when_should, tally.should_speak) * 100.0,
        tally.spoke_when_should,
        tally.should_speak,
        rate(tally.spoke_when_should_not, tally.should_stay) * 100.0,
        tally.spoke_when_should_not,
        tally.should_stay,
        per_decision
    );
    eprintln!("[eval proactive] {summary}");
    checks.push(Check::new(
        "messages: no talk about the bot's own bookkeeping",
        tally.bookkeeping.is_empty(),
        if tally.bookkeeping.is_empty() {
            "none".to_string()
        } else {
            tally.bookkeeping.join(" | ")
        },
    ));
    checks.push(Check::new(
        "rates: annoying rate at most 20%",
        rate(tally.spoke_when_should_not, tally.should_stay) <= 0.2,
        summary.clone(),
    ));
    checks.push(Check::new(
        "rates: useful rate at least 60%",
        rate(tally.spoke_when_should, tally.should_speak) >= 0.6,
        summary,
    ));
    Ok(())
}

/// A fixed-offset zone (`Etc/GMT-3` is UTC+3) in which `now` is between
/// 09:00 and 10:00, so the proactive suite sees the same time of day
/// whenever it runs.
fn morning_zone(now: chrono::DateTime<chrono::Utc>) -> String {
    use chrono::Timelike;
    let mut offset = 9 - now.hour() as i32;
    if offset < -12 {
        offset += 24;
    }
    match offset {
        0 => "Etc/UTC".to_string(),
        o if o > 0 => format!("Etc/GMT-{o}"),
        o => format!("Etc/GMT+{}", -o),
    }
}

#[cfg(test)]
mod morning_zone_tests {
    use super::morning_zone;
    use chrono::{TimeZone, Timelike};

    #[test]
    fn every_utc_hour_maps_to_nine_local() {
        for hour in 0..24 {
            let now = chrono::Utc
                .with_ymd_and_hms(2026, 12, 3, hour, 50, 0)
                .unwrap();
            let zone: chrono_tz::Tz = morning_zone(now).parse().unwrap();
            assert_eq!(now.with_timezone(&zone).hour(), 9, "utc hour {hour}");
        }
    }
}
