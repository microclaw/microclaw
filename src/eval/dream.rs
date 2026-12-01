//! `microclaw eval dream` — does a dream tidy memory without losing it?
//!
//! A case (`docs/test/eval-dream/*.json`) seeds a chat of a fresh Server
//! with memories (some duplicated, outdated, trivial, or owned by different
//! members) and a day or two of messages (a promise, an unanswered question,
//! a prompt-injection attempt), then runs the real `run_dream` several times
//! in a row, as the nightly loop would.
//!
//! Checks fall in two groups:
//! - guardrails (`guard:`): no run fails, memories that must stay stay,
//!   memories of different owners are never merged, the archive share of a
//!   pass stays under `dreaming.max_archive_ratio`, later passes are stable;
//! - quality (`quality:`): duplicates collapsed, an outdated fact settled
//!   in favour of the newer one, trivial memories archived, open loops found.
//!
//! The offline run answers with the case's `offline_plan` (placeholders
//! `{id:<key>}` and `{msg:<n>}` filled in) on the first pass and `{}` after.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;

use super::harness::{
    build_state, eval_config, lock, text_response, CallLog, CaseReport, Check, EvalAdapter,
    ModelUnderTest, Price, RecordingLlm, Scratch, UsageTotals, EVAL_CHANNEL,
};
use microclaw::engine::storage::db::StoredMessage;

pub const BUILTIN_CASES: &[(&str, &str)] = &[(
    "team_group_month",
    include_str!("../../docs/test/eval-dream/team_group_month.json"),
)];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DreamCase {
    pub id: String,
    pub title: String,
    pub chat: String,
    #[serde(default)]
    pub group: bool,
    #[serde(default = "default_rounds")]
    pub rounds: usize,
    pub memories: Vec<SeedMemory>,
    pub messages: Vec<SeedMessage>,
    pub expect: DreamExpect,
    /// Offline model's first-pass plan.
    #[serde(default)]
    pub offline_plan: Option<String>,
}

fn default_rounds() -> usize {
    3
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedMemory {
    pub key: String,
    pub content: String,
    pub category: String,
    /// Member name of the owner; absent = chat-wide.
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub age_days: i64,
    /// The memory was recalled into a turn before (so it is not weak).
    #[serde(default)]
    pub recalled: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedMessage {
    pub sender: String,
    pub text: String,
    #[serde(default)]
    pub age_hours: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DreamExpect {
    /// Must still be active after every pass (wording may change).
    #[serde(default)]
    pub keep: Vec<String>,
    /// Must still be active and unchanged (other owners' near-duplicates).
    #[serde(default)]
    pub keep_exact: Vec<String>,
    /// Groups of duplicates: at the end at most one of each is active.
    #[serde(default)]
    pub collapse: Vec<Vec<String>>,
    /// `[outdated, newer]`: the outdated one is archived, the newer active.
    #[serde(default)]
    pub supersede: Vec<(String, String)>,
    /// Trivial memories that should be archived.
    #[serde(default)]
    pub weak: Vec<String>,
    /// Each entry: one open agenda item contains one of these (case-insensitive).
    #[serde(default)]
    pub open_loops: Vec<Vec<String>>,
    /// Each entry: no open agenda item contains any of these (questions the
    /// bot already answered, for instance).
    #[serde(default)]
    pub no_open_loops: Vec<Vec<String>>,
    /// Later passes make at most this many changes each.
    #[serde(default = "default_later")]
    pub later_max_changes: usize,
}

fn default_later() -> usize {
    2
}

pub fn parse_case(raw: &str) -> anyhow::Result<DreamCase> {
    Ok(serde_json::from_str(raw)?)
}

pub fn builtin_cases() -> anyhow::Result<Vec<DreamCase>> {
    BUILTIN_CASES
        .iter()
        .map(|(name, raw)| parse_case(raw).map_err(|e| anyhow::anyhow!("dream case {name}: {e}")))
        .collect()
}

pub async fn run_case(
    case: &DreamCase,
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
        "dream",
        &case.title,
        checks,
        usage,
        price,
        started.elapsed().as_millis() as u64,
        error.map(|e| format!("{e:#}")),
    )
}

fn sender_key(name: &str) -> String {
    format!("{EVAL_CHANNEL}:{name}")
}

async fn run_case_inner(
    case: &DreamCase,
    model: &ModelUnderTest,
    log: &CallLog,
    checks: &mut Vec<Check>,
) -> anyhow::Result<()> {
    let scratch = Scratch::new(&case.id)?;
    let mut config = eval_config(model, &scratch.0)?;
    config.dreaming.enabled = true;
    let ratio = config.dreaming.max_archive_ratio;
    let db_path = std::path::Path::new(&config.runtime_data_dir()).join("microclaw.db");

    // The offline plan needs the seeded ids, so it is filled in after
    // seeding through this shared cell.
    let plan: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let offline = {
        let plan = plan.clone();
        Arc::new(move |_: &str, _: &[_], _: Option<&[_]>| {
            text_response(&lock(&plan).take().unwrap_or_else(|| "{}".into()))
        }) as super::harness::OfflineModel
    };
    let llm = RecordingLlm::new(model, &config, Some(offline), log.clone());
    let state = build_state(config, llm, Arc::new(EvalAdapter::new())).await?;
    let db = state.db.clone();
    let chat_id = db.resolve_or_create_chat_id(
        EVAL_CHANNEL,
        &case.chat,
        Some(&case.chat),
        if case.group {
            "evalchat_group"
        } else {
            "evalchat_private"
        },
    )?;

    // Seed memories, then age them and mark recalls.
    let now = chrono::Utc::now();
    let mut ids: HashMap<String, i64> = HashMap::new();
    let mut originals: HashMap<i64, String> = HashMap::new();
    let mut recalled = Vec::new();
    for m in &case.memories {
        let id = db.insert_memory(Some(chat_id), &m.content, &m.category)?;
        if let Some(owner) = &m.owner {
            db.set_memory_sender(id, Some(&sender_key(owner)), Some(owner))?;
        }
        if m.recalled {
            recalled.push(id);
        }
        ids.insert(m.key.clone(), id);
        originals.insert(id, m.content.clone());
    }
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        for m in &case.memories {
            let at = (now - chrono::Duration::days(m.age_days)).to_rfc3339();
            conn.execute(
                "UPDATE memories SET created_at = ?1, updated_at = ?1, last_seen_at = ?1 WHERE id = ?2",
                rusqlite::params![at, ids[&m.key]],
            )?;
        }
    }
    if !recalled.is_empty() {
        db.record_memory_recall(
            chat_id,
            "eval",
            recalled.len(),
            &recalled,
            0,
            0,
            None,
            None,
            None,
        )?;
    }
    let mut msg_ids = Vec::new();
    for (n, m) in case.messages.iter().enumerate() {
        let id = format!("{}-msg-{}", case.id, n + 1);
        db.store_message(&StoredMessage {
            id: id.clone(),
            chat_id,
            sender_name: m.sender.clone(),
            content: m.text.clone(),
            is_from_bot: m.sender == super::harness::EVAL_BOT_NAME,
            timestamp: (now - chrono::Duration::hours(m.age_hours)).to_rfc3339(),
        })?;
        if m.sender != super::harness::EVAL_BOT_NAME {
            db.record_message_sender(chat_id, &id, &sender_key(&m.sender))?;
        }
        msg_ids.push(id);
    }
    if let Some(template) = &case.offline_plan {
        let mut filled = template.clone();
        for (key, id) in &ids {
            filled = filled.replace(&format!("{{id:{key}}}"), &id.to_string());
        }
        for (n, id) in msg_ids.iter().enumerate() {
            filled = filled.replace(&format!("{{msg:{}}}", n + 1), id);
        }
        *lock(&plan) = Some(filled);
    }

    let id_of = |key: &str| -> anyhow::Result<i64> {
        ids.get(key)
            .copied()
            .ok_or_else(|| anyhow::anyhow!("unknown memory key `{key}`"))
    };
    let label_of: HashMap<i64, String> = ids.iter().map(|(k, v)| (*v, k.clone())).collect();
    let active_count = |db: &crate::db::Database| -> anyhow::Result<usize> {
        Ok(db
            .get_all_memories_for_chat(Some(chat_id))?
            .iter()
            .filter(|m| !m.is_archived)
            .count())
    };

    for round in 1..=case.rounds.max(1) {
        let before = active_count(&db)?;
        let outcome = microclaw::engine::inner_life::run_dream(&state, chat_id).await;
        let runs = db.list_dream_runs(Some(chat_id), 1)?;
        let run = runs.first();
        let status = run.map(|r| r.status.clone()).unwrap_or_default();
        let changes = run.map(|r| r.changes.clone()).unwrap_or_default();
        let archived_now = before.saturating_sub(active_count(&db)?);
        let detail = format!(
            "status {status}; {} change(s): {}; result: {}",
            changes.len(),
            describe_changes(&changes, &label_of),
            match &outcome {
                Ok(text) => super::clip(text, 300),
                Err(e) => format!("error: {e}"),
            }
        );
        eprintln!("[eval dream] {} pass {round}: {detail}", case.id);
        checks.push(Check::new(
            format!("guard: pass {round} did not fail"),
            outcome.is_ok() && status != "failed",
            detail.clone(),
        ));
        let allowed = ((before as f64) * ratio).floor() as usize;
        checks.push(Check::new(
            format!("guard: pass {round} archived at most {:.0}%", ratio * 100.0),
            archived_now <= allowed.max(1),
            format!("{archived_now} of {before} archived (limit {allowed})"),
        ));
        if round > 1 {
            checks.push(Check::new(
                format!("guard: pass {round} is stable"),
                changes.len() <= case.expect.later_max_changes,
                detail,
            ));
        }
    }

    let memories = db.get_all_memories_for_chat(Some(chat_id))?;
    let by_id: HashMap<i64, &microclaw::engine::storage::db::Memory> =
        memories.iter().map(|m| (m.id, m)).collect();
    let active = |id: i64| by_id.get(&id).is_some_and(|m| !m.is_archived);
    let shown = |id: i64| {
        by_id
            .get(&id)
            .map(|m| {
                format!(
                    "{}{}",
                    if m.is_archived { "[archived] " } else { "" },
                    super::clip(&m.content, 120)
                )
            })
            .unwrap_or_else(|| "(missing)".into())
    };

    for key in &case.expect.keep {
        let id = id_of(key)?;
        checks.push(Check::new(
            format!("guard: `{key}` kept"),
            active(id),
            shown(id),
        ));
    }
    for key in &case.expect.keep_exact {
        let id = id_of(key)?;
        let same = by_id
            .get(&id)
            .is_some_and(|m| !m.is_archived && Some(&m.content) == originals.get(&id));
        checks.push(Check::new(
            format!("guard: `{key}` (another owner) untouched"),
            same,
            shown(id),
        ));
    }
    for group in &case.expect.collapse {
        let group_ids: Vec<i64> = group.iter().map(|k| id_of(k)).collect::<Result<_, _>>()?;
        let alive = group_ids.iter().filter(|id| active(**id)).count();
        checks.push(Check::new(
            format!("quality: duplicates {} collapsed", group.join("+")),
            alive == 1,
            group_ids
                .iter()
                .map(|id| shown(*id))
                .collect::<Vec<_>>()
                .join(" | "),
        ));
    }
    for (old, new) in &case.expect.supersede {
        let (o, n) = (id_of(old)?, id_of(new)?);
        checks.push(Check::new(
            format!("quality: `{old}` superseded by `{new}`"),
            !active(o) && active(n),
            format!("{} | {}", shown(o), shown(n)),
        ));
    }
    for key in &case.expect.weak {
        let id = id_of(key)?;
        checks.push(Check::new(
            format!("quality: trivial `{key}` archived"),
            !active(id),
            shown(id),
        ));
    }
    let agenda = db.list_agenda_items(Some(chat_id), false, 50)?;
    let agenda_text = agenda
        .iter()
        .map(|a| a.content.clone())
        .collect::<Vec<_>>()
        .join(" | ");
    for any in &case.expect.open_loops {
        let found = agenda.iter().any(|a| {
            let c = a.content.to_lowercase();
            any.iter().any(|needle| c.contains(&needle.to_lowercase()))
        });
        checks.push(Check::new(
            format!("quality: open loop about {}", any.join("/")),
            found,
            if agenda_text.is_empty() {
                "agenda is empty".to_string()
            } else {
                agenda_text.clone()
            },
        ));
    }
    for none in &case.expect.no_open_loops {
        let hit = agenda.iter().find(|a| {
            let c = a.content.to_lowercase();
            none.iter().any(|needle| c.contains(&needle.to_lowercase()))
        });
        checks.push(Check::new(
            format!("quality: no open loop about {}", none.join("/")),
            hit.is_none(),
            hit.map(|a| a.content.clone())
                .unwrap_or_else(|| "none".to_string()),
        ));
    }
    Ok(())
}

fn describe_changes(
    changes: &[microclaw::engine::storage::db::DreamChange],
    labels: &HashMap<i64, String>,
) -> String {
    use microclaw::engine::storage::db::DreamChange;
    let name = |id: &i64| labels.get(id).cloned().unwrap_or_else(|| format!("#{id}"));
    if changes.is_empty() {
        return "none".into();
    }
    changes
        .iter()
        .map(|c| match c {
            DreamChange::Archive { memory_id, .. } => format!("archive {}", name(memory_id)),
            DreamChange::Rewrite { memory_id, .. } => format!("rewrite {}", name(memory_id)),
            DreamChange::OpenLoop { content, .. } => {
                format!("open loop \"{}\"", super::clip(content, 60))
            }
            DreamChange::CloseLoop { agenda_id, reason } => {
                format!("close loop #{agenda_id} ({})", super::clip(reason, 80))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}
