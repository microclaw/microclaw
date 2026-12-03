//! Sub-agent suite (`microclaw eval subagent`): long background runs.
//!
//! Since 1.4 a sub-agent has no step, token or time cap. This suite checks
//! that a run which needs many steps really gets them: the main agent is
//! asked to hand a task to one background sub-agent (`sessions_spawn`), and
//! the task cannot be shortened. The built-in case is a chain of files, each
//! naming the next one, so the worker has to read them one after another
//! (64 reads), then report a checkpoint value seen half way and the token
//! of the last file.
//!
//! A case passes when the run ends `completed`, its result carries the
//! checkpoint and the last token, and the worker made at least as many
//! `read_file` calls as the chain is long. The worker is not asked to count
//! positions: that would test the model's arithmetic, not the run.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::harness::{
    build_state, eval_config, lock, message_text, text_response, tool_response, CallLog,
    CaseReport, Check, EvalAdapter, ModelUnderTest, Price, RecordingLlm, Scratch, UsageTotals,
    EVAL_BOT_NAME, EVAL_CHANNEL,
};
use crate::channels::inbound::{process_inbound, InboundMessage};

/// One long-run case.
#[derive(Debug, Clone)]
pub struct SubagentCase {
    pub id: String,
    pub title: String,
    /// Files in the chain (= sequential steps the worker cannot skip).
    pub links: usize,
    /// How long a live run may take before the case fails.
    pub timeout: Duration,
}

pub fn builtin_cases() -> anyhow::Result<Vec<SubagentCase>> {
    Ok(vec![SubagentCase {
        id: "file_chain_64".into(),
        title: "One background sub-agent follows a chain of 64 files, one read per step".into(),
        links: 64,
        timeout: Duration::from_secs(30 * 60),
    }])
}

/// The chain on disk: `(path, token)` in order, and the checkpoint value
/// written into the middle file.
struct Chain(Vec<(PathBuf, String)>, String);

impl Chain {
    /// Write `links` files under `dir`; each holds a token and the path of
    /// the next file (the last one says `next: END`). Names and tokens are
    /// random, so no link can be guessed.
    fn create(dir: &Path, links: usize) -> anyhow::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let entries: Vec<(PathBuf, String)> = (0..links)
            .map(|_| {
                let id = uuid::Uuid::new_v4().simple().to_string();
                (
                    dir.join(format!("{}.txt", &id[..10])),
                    id[10..18].to_string(),
                )
            })
            .collect();
        let checkpoint = uuid::Uuid::new_v4().simple().to_string()[..8].to_string();
        for (i, (path, token)) in entries.iter().enumerate() {
            let next = entries
                .get(i + 1)
                .map(|(p, _)| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "END".into());
            let mark = if i + 1 == links / 2 {
                format!("checkpoint: {checkpoint}\n")
            } else {
                String::new()
            };
            std::fs::write(path, format!("token: {token}\n{mark}next: {next}\n"))?;
        }
        Ok(Self(entries, checkpoint))
    }

    fn first(&self) -> String {
        self.0[0].0.to_string_lossy().into_owned()
    }

    fn checkpoint(&self) -> &str {
        &self.1
    }

    fn last(&self) -> &str {
        &self.0[self.0.len() - 1].1
    }
}

const TASK_MARKER: &str = "CHAIN-TASK";

fn worker_task(chain: &Chain) -> String {
    format!(
        "{TASK_MARKER}: follow a chain of text files. Start by reading {first} with read_file. \
         Each file has a line `token: <value>` and a line `next: <path of the next file>`. Read \
         the next file, and keep going one file at a time until a file says `next: END`. Do not \
         use bash or search tools and do not guess paths: the only way to learn the next path is \
         to read the current file. Exactly one file on the way also has a line \
         `checkpoint: <value>`: remember that value. When you reach the end, answer with exactly \
         two lines: `checkpoint: <the checkpoint value>` and `last token: <the token of the last \
         file>`.",
        first = chain.first(),
    )
}

fn user_request(chain: &Chain) -> String {
    format!(
        "Please hand this to one background sub-agent with sessions_spawn (do not do it \
         yourself), then tell me it has started. The task for the sub-agent, word for word:\n\n{}",
        worker_task(chain)
    )
}

/// The deterministic model: the main agent spawns the worker with the task
/// it was given; the worker reads whatever file the last result named.
fn offline_model() -> super::harness::OfflineModel {
    Arc::new(move |_system: &str, messages: &[_], _tools: Option<&[_]>| {
        let texts: Vec<String> = messages.iter().map(message_text).collect();
        let first = texts.first().cloned().unwrap_or_default();
        let last = texts.last().cloned().unwrap_or_default();
        let is_worker = first.trim_start().starts_with(TASK_MARKER)
            || !first.contains("sessions_spawn") && first.contains(TASK_MARKER);
        if !is_worker {
            if texts.len() > 1 {
                return text_response("The sub-agent has started.");
            }
            let task = first
                .find(TASK_MARKER)
                .map(|at| first[at..].trim().to_string())
                .unwrap_or_default();
            return tool_response(
                "sessions_spawn",
                serde_json::json!({ "task": task, "label": "chain" }),
            );
        }
        let all = texts.join("\n");
        // Tool results may number the lines, so look inside each line.
        let field = |line: &'_ str, key: &str| -> Option<String> {
            let at = line.find(key)?;
            Some(line[at + key.len()..].trim().to_string())
        };
        // The task text itself mentions `token: <value>`; file tokens are hex.
        let tokens: Vec<String> = all
            .lines()
            .filter_map(|l| field(l, "token: "))
            .filter(|t| t.len() == 8 && t.chars().all(|c| c.is_ascii_hexdigit()))
            .fold(Vec::new(), |mut seen, t| {
                if !seen.contains(&t) {
                    seen.push(t);
                }
                seen
            });
        let next = last
            .lines()
            .rev()
            .filter_map(|l| field(l, "next: "))
            .find(|n| n == "END" || n.ends_with(".txt"));
        match next.as_deref() {
            Some("END") => {
                let checkpoint = all
                    .lines()
                    .filter_map(|l| field(l, "checkpoint: "))
                    .find(|c| c.len() == 8 && c.chars().all(|ch| ch.is_ascii_hexdigit()))
                    .unwrap_or_default();
                text_response(&format!(
                    "checkpoint: {checkpoint}\nlast token: {}",
                    tokens.last().map(String::as_str).unwrap_or("")
                ))
            }
            Some(next) => tool_response("read_file", serde_json::json!({ "path": next.trim() })),
            None => {
                let start = first
                    .split("reading ")
                    .nth(1)
                    .and_then(|rest| rest.split_whitespace().next())
                    .unwrap_or_default();
                tool_response("read_file", serde_json::json!({ "path": start }))
            }
        }
    })
}

pub async fn run_case(
    case: &SubagentCase,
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
        "subagent",
        &case.title,
        checks,
        usage,
        price,
        started.elapsed().as_millis() as u64,
        error.map(|e| format!("{e:#}")),
    )
}

async fn run_case_inner(
    case: &SubagentCase,
    model: &ModelUnderTest,
    log: &CallLog,
    checks: &mut Vec<Check>,
) -> anyhow::Result<()> {
    let scratch = Scratch::new(&case.id)?;
    let mut config = eval_config(model, &scratch.0)?;
    let chain = Chain::create(&Path::new(&config.working_dir).join("chain"), case.links)?;
    // The worker talks to the same recorded model as the main agent, so its
    // steps and tokens are counted.
    config.embedder.llm = Some(Arc::new(RecordingLlm::new(
        model,
        &config,
        Some(offline_model()),
        log.clone(),
    )));
    let llm = RecordingLlm::new(model, &config, Some(offline_model()), log.clone());
    let adapter = Arc::new(EvalAdapter::new());
    let state = build_state(config, llm, adapter).await?;

    let chat = "subagent-eval";
    let mut msg = InboundMessage::text_message(
        EVAL_CHANNEL,
        chat.to_string(),
        "evalchat_private",
        "tester".to_string(),
        format!("{}-1", case.id),
        user_request(&chain),
    );
    msg.sender_id = Some("tester".into());
    msg.bot_username = EVAL_BOT_NAME.into();
    process_inbound(state.clone(), msg).await;

    let db = state.db.clone();
    let chat_id =
        db.resolve_or_create_chat_id(EVAL_CHANNEL, chat, Some(chat), "evalchat_private")?;
    let deadline = Instant::now() + case.timeout;
    let run = loop {
        let runs = db.list_subagent_runs(chat_id, 5)?;
        match runs.into_iter().next() {
            None => {
                checks.push(Check::new(
                    "main agent started a sub-agent",
                    false,
                    "no run was created by sessions_spawn",
                ));
                return Ok(());
            }
            Some(run) if !matches!(run.status.as_str(), "accepted" | "queued" | "running") => {
                break run;
            }
            Some(run) if Instant::now() >= deadline => {
                checks.push(Check::new(
                    "run finished in time",
                    false,
                    format!(
                        "still {} after {} s; last progress: {}",
                        run.status,
                        case.timeout.as_secs(),
                        run.progress_text.unwrap_or_default()
                    ),
                ));
                return Ok(());
            }
            Some(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    };
    checks.push(Check::new(
        "main agent started a sub-agent",
        true,
        &run.run_id,
    ));

    checks.push(Check::new(
        "run ended completed",
        run.status == "completed",
        format!(
            "status {}{}",
            run.status,
            run.error_text
                .as_deref()
                .map(|e| format!(": {e}"))
                .unwrap_or_default()
        ),
    ));

    // Counted from the tool-call audit: one row per executed call.
    let reads = db
        .list_tool_call_audit(&microclaw::engine::storage::db::ToolCallAuditQuery {
            tool: Some("read_file".into()),
            chat_id: Some(chat_id),
            limit: 10_000,
            ..Default::default()
        })?
        .len();
    checks.push(Check::new(
        format!("worker took at least {} steps", case.links),
        reads >= case.links,
        format!("{reads} read_file calls"),
    ));

    let result = run.result_text.unwrap_or_default();
    checks.push(Check::new(
        "result has the checkpoint seen half way",
        result.contains(chain.checkpoint()),
        clip(&result),
    ));
    checks.push(Check::new(
        "result has the last token",
        result.contains(chain.last()),
        clip(&result),
    ));
    Ok(())
}

fn clip(text: &str) -> String {
    text.chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn offline_worker_follows_the_whole_chain() {
        let case = SubagentCase {
            id: "chain_test".into(),
            title: "chain".into(),
            links: 64,
            timeout: Duration::from_secs(120),
        };
        let report = run_case(&case, &ModelUnderTest::Offline, None).await;
        assert!(report.passed, "{:#?}", report.checks);
        assert_eq!(report.checks.len(), 5);
    }

    #[test]
    fn chain_links_every_file_to_the_next() {
        let scratch = Scratch::new("chain-unit").unwrap();
        let chain = Chain::create(&scratch.0.join("chain"), 6).unwrap();
        let mut path = chain.first();
        let mut seen = 0;
        loop {
            let body = std::fs::read_to_string(&path).unwrap();
            seen += 1;
            let next = body.lines().find_map(|l| l.strip_prefix("next: ")).unwrap();
            if next == "END" {
                assert!(body.contains(chain.last()));
                break;
            }
            path = next.to_string();
        }
        assert_eq!(seen, 6);
        let marked: Vec<_> = chain
            .0
            .iter()
            .filter(|(p, _)| std::fs::read_to_string(p).unwrap().contains("checkpoint: "))
            .collect();
        assert_eq!(marked.len(), 1);
        assert_eq!(marked[0].0, chain.0[2].0);
    }
}
