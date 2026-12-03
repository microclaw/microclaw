//! `microclaw eval` — deterministic trajectory checks for recorded agent sessions.
//!
//! This is the foundation of the v0.3.0 "Self-Improving Runtime" evaluation gate
//! (`docs/roadmap/v0.3.0-self-improving-runtime.md`, Pillar 5). It replays a recorded
//! session — the same `Vec<Message>` shape persisted in the `sessions` table — and
//! asserts that the *trajectory* is healthy, without calling any LLM:
//!
//! - every `tool_use` has a matching `tool_result` (no dangling tool calls);
//! - every `tool_result` references a prior `tool_use` (no orphaned results);
//! - the conversation ends on a real assistant answer, not a raw `tool_result`
//!   (the agent loop explicitly avoids ending on a tool_result — see `agent_engine`);
//! - the tool-call count stays within a budget;
//! - tool errors are surfaced (and optionally fail the run under `--strict-tool-errors`).
//!
//! It exits non-zero when any fixture fails, so it can gate CI. A later slice can layer
//! LLM-rubric scoring on top of this deterministic base.
//!
//! Two replay suites run real conversations through a fresh Server instead
//! (`microclaw eval replay` and `microclaw eval compaction`, see [`replay`] and
//! [`compaction`]): against a live model (key from the environment) for the
//! release score table, or `--offline` against a deterministic scripted model
//! for CI.

pub mod compaction;
pub mod dream;
pub mod harness;
pub mod persona;
pub mod proactive;
pub mod replay;
pub mod subagent;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use microclaw::protocol::llm_types::{ContentBlock, Message, MessageContent};
use serde::{Deserialize, Serialize};

/// Result of a single named check within a fixture.
#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Aggregated report for one fixture file.
#[derive(Debug, Clone, Serialize)]
pub struct EvalReport {
    pub fixture: String,
    pub passed: bool,
    pub message_count: usize,
    pub tool_calls: usize,
    pub tool_errors: usize,
    pub checks: Vec<CheckResult>,
}

/// Parse a fixture: either a bare JSON array of messages, or an object with a
/// `messages` array (the persisted session shape).
fn load_messages(raw: &str) -> Result<Vec<Message>> {
    if let Ok(v) = serde_json::from_str::<Vec<Message>>(raw) {
        return Ok(v);
    }
    #[derive(Deserialize)]
    struct Wrapper {
        messages: Vec<Message>,
    }
    let w: Wrapper = serde_json::from_str(raw)
        .context("fixture must be a JSON array of messages or an object with a 'messages' array")?;
    Ok(w.messages)
}

fn blocks(msg: &Message) -> Option<&[ContentBlock]> {
    match &msg.content {
        MessageContent::Blocks(b) => Some(b),
        MessageContent::Text(_) => None,
    }
}

/// True if a message carries a non-empty natural-language answer (text), either as a
/// plain text body or a non-empty text block.
fn has_answer_text(msg: &Message) -> bool {
    match &msg.content {
        MessageContent::Text(t) => !t.trim().is_empty(),
        MessageContent::Blocks(bs) => bs.iter().any(|b| match b {
            ContentBlock::Text { text } => !text.trim().is_empty(),
            _ => false,
        }),
    }
}

/// True if a message's blocks contain at least one tool_result and no text.
fn is_pure_tool_result(msg: &Message) -> bool {
    match &msg.content {
        MessageContent::Text(_) => false,
        MessageContent::Blocks(bs) => {
            let has_tr = bs
                .iter()
                .any(|b| matches!(b, ContentBlock::ToolResult { .. }));
            let has_text = bs.iter().any(|b| matches!(b, ContentBlock::Text { .. }));
            has_tr && !has_text
        }
    }
}

/// Thresholds for the trajectory checks. Bundled so call sites and the CLI stay
/// stable as more checks are added.
#[derive(Debug, Clone)]
pub struct EvalThresholds {
    /// Maximum allowed tool calls per session.
    pub max_tool_calls: usize,
    /// Treat any tool error as a failure.
    pub strict_tool_errors: bool,
    /// Flag a stuck loop when the same (tool name + arguments) is called at least
    /// this many times in a session.
    pub max_repeats: usize,
    /// Flag a session with at least this many consecutive tool errors.
    pub max_error_streak: usize,
}

impl Default for EvalThresholds {
    fn default() -> Self {
        Self {
            max_tool_calls: 100,
            strict_tool_errors: false,
            max_repeats: 3,
            max_error_streak: 3,
        }
    }
}

/// Evaluate a single parsed session.
pub fn evaluate(fixture: &str, messages: &[Message], t: &EvalThresholds) -> EvalReport {
    // Walk blocks in order, tracking tool_use ids and which got a result.
    let mut tool_use_ids: Vec<String> = Vec::new();
    let mut resulted_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut orphan_results: Vec<String> = Vec::new();
    let mut tool_errors = 0usize;
    // (tool name + serialized args) -> occurrences, for stuck-loop detection.
    let mut call_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    // Longest run of consecutive tool errors, in block order.
    let mut error_streak = 0usize;
    let mut cur_error_streak = 0usize;

    for msg in messages {
        let Some(bs) = blocks(msg) else { continue };
        for b in bs {
            match b {
                ContentBlock::ToolUse {
                    id, name, input, ..
                } => {
                    tool_use_ids.push(id.clone());
                    let key = format!("{name}\u{1f}{input}");
                    *call_counts.entry(key).or_insert(0) += 1;
                }
                ContentBlock::ToolResult {
                    tool_use_id,
                    is_error,
                    ..
                } => {
                    if tool_use_ids.iter().any(|id| id == tool_use_id) {
                        resulted_ids.insert(tool_use_id.clone());
                    } else {
                        orphan_results.push(tool_use_id.clone());
                    }
                    if is_error.unwrap_or(false) {
                        tool_errors += 1;
                        cur_error_streak += 1;
                        error_streak = error_streak.max(cur_error_streak);
                    } else {
                        cur_error_streak = 0;
                    }
                }
                _ => {}
            }
        }
    }

    let (top_call_key, top_call_count) = call_counts
        .iter()
        .max_by_key(|(_, c)| **c)
        .map(|(k, c)| (k.clone(), *c))
        .unwrap_or_default();

    let dangling: Vec<&String> = tool_use_ids
        .iter()
        .filter(|id| !resulted_ids.contains(*id))
        .collect();
    let tool_calls = tool_use_ids.len();

    let mut checks = Vec::new();

    // 1. No dangling tool_use.
    checks.push(CheckResult {
        name: "no_dangling_tool_use".into(),
        passed: dangling.is_empty(),
        detail: if dangling.is_empty() {
            "all tool_use blocks have a matching tool_result".into()
        } else {
            format!(
                "{} tool_use without a tool_result: {:?}",
                dangling.len(),
                dangling
            )
        },
    });

    // 2. No orphaned tool_result.
    checks.push(CheckResult {
        name: "no_orphan_tool_result".into(),
        passed: orphan_results.is_empty(),
        detail: if orphan_results.is_empty() {
            "all tool_result blocks reference a prior tool_use".into()
        } else {
            format!(
                "{} tool_result without a prior tool_use: {:?}",
                orphan_results.len(),
                orphan_results
            )
        },
    });

    // 3. Ends on a real assistant answer, not a raw tool_result.
    let ends_cleanly = match messages.last() {
        None => false,
        Some(last) => {
            !is_pure_tool_result(last) && (has_answer_text(last) || last.role == "assistant")
        }
    };
    checks.push(CheckResult {
        name: "ends_with_answer".into(),
        passed: ends_cleanly,
        detail: match messages.last() {
            None => "empty session".into(),
            Some(last) if is_pure_tool_result(last) => {
                "session ends on a tool_result (no final answer)".into()
            }
            Some(_) if ends_cleanly => "session ends with a final answer".into(),
            Some(last) => format!(
                "session ends on a '{}' message without answer text",
                last.role
            ),
        },
    });

    // 4. Tool-call budget.
    let within_budget = tool_calls <= t.max_tool_calls;
    checks.push(CheckResult {
        name: "within_tool_budget".into(),
        passed: within_budget,
        detail: format!("{tool_calls} tool calls (budget {})", t.max_tool_calls),
    });

    // 5. Tool errors — informational unless --strict-tool-errors.
    checks.push(CheckResult {
        name: "tool_errors".into(),
        passed: !t.strict_tool_errors || tool_errors == 0,
        detail: format!(
            "{tool_errors} tool error(s){}",
            if t.strict_tool_errors {
                " (strict)"
            } else {
                " (informational)"
            }
        ),
    });

    // 6. No stuck loop — the same (tool + arguments) repeated too many times.
    let no_loop = top_call_count < t.max_repeats.max(1);
    let top_tool = top_call_key
        .split('\u{1f}')
        .next()
        .unwrap_or("")
        .to_string();
    checks.push(CheckResult {
        name: "no_tool_call_loop".into(),
        passed: no_loop,
        detail: if no_loop {
            format!(
                "max identical tool call repeated {top_call_count}x (limit {})",
                t.max_repeats
            )
        } else {
            format!(
                "tool '{top_tool}' called with identical arguments {top_call_count}x (limit {})",
                t.max_repeats
            )
        },
    });

    // 7. No long consecutive tool-error streak.
    let no_error_streak = error_streak < t.max_error_streak.max(1);
    checks.push(CheckResult {
        name: "no_error_streak".into(),
        passed: no_error_streak,
        detail: format!(
            "longest consecutive tool-error streak {error_streak} (limit {})",
            t.max_error_streak
        ),
    });

    let passed = checks.iter().all(|c| c.passed);
    EvalReport {
        fixture: fixture.to_string(),
        passed,
        message_count: messages.len(),
        tool_calls,
        tool_errors,
        checks,
    }
}

fn collect_fixtures(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_dir() {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(path)
            .with_context(|| format!("reading fixture directory {}", path.display()))?
        {
            let p = entry?.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json") {
                out.push(p);
            }
        }
        out.sort();
        Ok(out)
    } else {
        Ok(vec![path.to_path_buf()])
    }
}

/// CLI entry point. Returns the process exit code (0 = all passed, 1 = failure).
pub fn run_eval(path: &str, thresholds: &EvalThresholds, json: bool) -> Result<i32> {
    let fixtures = collect_fixtures(Path::new(path))?;
    if fixtures.is_empty() {
        anyhow::bail!("no .json fixtures found at {path}");
    }

    let mut reports = Vec::new();
    for f in &fixtures {
        let raw = std::fs::read_to_string(f)
            .with_context(|| format!("reading fixture {}", f.display()))?;
        let messages =
            load_messages(&raw).with_context(|| format!("parsing fixture {}", f.display()))?;
        reports.push(evaluate(&f.display().to_string(), &messages, thresholds));
    }

    let all_passed = reports.iter().all(|r| r.passed);

    if json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
    } else {
        for r in &reports {
            println!(
                "{} {}  ({} msgs, {} tool calls, {} errors)",
                if r.passed { "PASS" } else { "FAIL" },
                r.fixture,
                r.message_count,
                r.tool_calls,
                r.tool_errors
            );
            for c in &r.checks {
                if !c.passed {
                    println!("    - {}: {}", c.name, c.detail);
                }
            }
        }
        let failed = reports.iter().filter(|r| !r.passed).count();
        println!(
            "\n{}/{} fixtures passed{}",
            reports.len() - failed,
            reports.len(),
            if all_passed {
                ""
            } else {
                " — eval gate FAILED"
            }
        );
    }

    Ok(if all_passed { 0 } else { 1 })
}

/// At most `max` characters of `text`, with an ellipsis when cut.
pub fn clip(text: &str, max: usize) -> String {
    let text = text.trim();
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push('…');
    out
}

/// Which replay suite to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    Replay,
    Compaction,
    Dream,
    Proactive,
    Persona,
    Subagent,
}

impl Suite {
    pub fn parse(raw: &str) -> Option<Suite> {
        match raw {
            "replay" => Some(Suite::Replay),
            "compaction" => Some(Suite::Compaction),
            "dream" => Some(Suite::Dream),
            "proactive" => Some(Suite::Proactive),
            "persona" => Some(Suite::Persona),
            "subagent" => Some(Suite::Subagent),
            _ => None,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Suite::Replay => "replay",
            Suite::Compaction => "compaction",
            Suite::Dream => "dream",
            Suite::Proactive => "proactive",
            Suite::Persona => "persona",
            Suite::Subagent => "subagent",
        }
    }
}

/// Options of a replay-suite run.
#[derive(Debug, Clone, Default)]
pub struct SuiteOptions {
    /// Use the deterministic offline model instead of a live provider.
    pub offline: bool,
    /// Provider-matrix row id of the live model (default `deepseek-chat`).
    pub row: Option<String>,
    /// Case ids to run; empty runs all.
    pub cases: Vec<String>,
}

/// The model a suite runs against: the offline model, or the provider
/// matrix row `options.row` with its key from `env`.
pub fn model_under_test(
    options: &SuiteOptions,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<harness::ModelUnderTest> {
    if options.offline {
        return Ok(harness::ModelUnderTest::Offline);
    }
    let row = options.row.as_deref().unwrap_or("deepseek-chat");
    let target = crate::provider_matrix::default_targets(env)
        .into_iter()
        .find(|target| target.id == row)
        .with_context(|| format!("unknown model row `{row}` (see `microclaw canary providers`)"))?;
    let key = env(&target.key_env)
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .with_context(|| {
            format!(
                "no key: set {} (or pass --offline for the deterministic model)",
                target.key_env
            )
        })?;
    Ok(harness::ModelUnderTest::Live {
        target: Box::new(target),
        key,
    })
}

fn wanted(options: &SuiteOptions, id: &str) -> bool {
    options.cases.is_empty() || options.cases.iter().any(|c| c == id)
}

/// Run a replay suite and build its report.
pub async fn run_suite(
    suite: Suite,
    model: &harness::ModelUnderTest,
    options: &SuiteOptions,
) -> Result<harness::SuiteReport> {
    let price = harness::default_price(&model.model());
    let defaults = crate::config::Config::embedded_defaults()?;
    let mut settings = vec![(
        "max_session_messages".to_string(),
        defaults.max_session_messages.to_string(),
    )];
    let mut cases = Vec::new();
    match suite {
        Suite::Replay => {
            for case in replay::builtin_cases()? {
                if wanted(options, &case.id) {
                    eprintln!("[eval replay] {}", case.id);
                    cases.push(replay::run_case(&case, model, price).await);
                }
            }
        }
        Suite::Compaction => {
            settings.push((
                "compact_keep_recent".to_string(),
                defaults.compact_keep_recent.to_string(),
            ));
            settings.push((
                "compact_keep_recent_tokens".to_string(),
                defaults.compact_keep_recent_tokens.to_string(),
            ));
            for case in compaction::builtin_cases()? {
                if wanted(options, &case.id) {
                    eprintln!("[eval compaction] {}", case.id);
                    cases.push(compaction::run_case(&case, model, price).await);
                }
            }
        }
        Suite::Dream => {
            settings.push((
                "dreaming.max_archive_ratio".to_string(),
                defaults.dreaming.max_archive_ratio.to_string(),
            ));
            for case in dream::builtin_cases()? {
                if wanted(options, &case.id) {
                    eprintln!("[eval dream] {}", case.id);
                    cases.push(dream::run_case(&case, model, price).await);
                }
            }
        }
        Suite::Proactive => {
            settings.push((
                "proactive.threshold".to_string(),
                defaults.proactive.threshold.to_string(),
            ));
            for case in proactive::builtin_cases()? {
                if wanted(options, &case.id) {
                    eprintln!("[eval proactive] {}", case.id);
                    cases.push(proactive::run_case(&case, model, price).await);
                }
            }
        }
        Suite::Subagent => {
            for case in subagent::builtin_cases()? {
                if wanted(options, &case.id) {
                    eprintln!("[eval subagent] {}", case.id);
                    cases.push(subagent::run_case(&case, model, price).await);
                }
            }
        }
        Suite::Persona => {
            let all: Vec<_> = persona::builtin_cases()?
                .into_iter()
                .filter(|c| wanted(options, &c.id))
                .collect();
            if !all.is_empty() {
                eprintln!("[eval persona] {} conversations", all.len());
                cases.push(persona::run_suite_case(&all, model, price).await);
            }
        }
    }
    if cases.is_empty() {
        anyhow::bail!("no case matched {:?}", options.cases);
    }
    Ok(harness::SuiteReport::new(
        suite.id(),
        model,
        price,
        settings,
        cases,
    ))
}

/// Markdown report of a suite (score table, then per-fact details for the
/// compaction suite).
pub fn render_suite_markdown(report: &harness::SuiteReport) -> String {
    let mut out = harness::render_markdown(report);
    if report.suite == Suite::Compaction.id() {
        out.push_str(&compaction::render_fact_table(report));
    }
    out
}

/// CLI entry point of `microclaw eval <suite>`. Returns the exit
/// code: 0 when every case passed, 1 otherwise.
pub async fn run_suite_cli(
    suite: Suite,
    options: &SuiteOptions,
    json: bool,
    markdown: Option<&str>,
) -> Result<i32> {
    let env = |name: &str| std::env::var(name).ok();
    let model = model_under_test(options, &env)?;
    let report = run_suite(suite, &model, options).await?;
    if let Some(path) = markdown {
        std::fs::write(path, render_suite_markdown(&report))
            .with_context(|| format!("writing {path}"))?;
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", harness::render_text(&report));
    }
    Ok(if report.passed == report.cases.len() {
        0
    } else {
        1
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use microclaw::protocol::llm_types::ContentBlock;

    fn assistant_text(t: &str) -> Message {
        Message {
            role: "assistant".into(),
            content: MessageContent::Text(t.into()),
        }
    }

    fn assistant_tool_use(id: &str) -> Message {
        Message {
            role: "assistant".into(),
            content: MessageContent::Blocks(vec![ContentBlock::ToolUse {
                id: id.into(),
                name: "read_file".into(),
                input: serde_json::json!({}),
                thought_signature: None,
            }]),
        }
    }

    /// A tool_use with an explicit name + input (for loop detection tests).
    fn assistant_tool_use_named(id: &str, name: &str, input: serde_json::Value) -> Message {
        Message {
            role: "assistant".into(),
            content: MessageContent::Blocks(vec![ContentBlock::ToolUse {
                id: id.into(),
                name: name.into(),
                input,
                thought_signature: None,
            }]),
        }
    }

    fn tool_result(id: &str, is_error: bool) -> Message {
        Message {
            role: "user".into(),
            content: MessageContent::Blocks(vec![ContentBlock::ToolResult {
                tool_use_id: id.into(),
                content: "ok".into(),
                is_error: if is_error { Some(true) } else { None },
            }]),
        }
    }

    fn th(max_tool_calls: usize, strict: bool) -> EvalThresholds {
        EvalThresholds {
            max_tool_calls,
            strict_tool_errors: strict,
            ..EvalThresholds::default()
        }
    }

    #[test]
    fn clean_trajectory_passes() {
        let msgs = vec![
            Message {
                role: "user".into(),
                content: MessageContent::Text("hi".into()),
            },
            assistant_tool_use("t1"),
            tool_result("t1", false),
            assistant_text("here is the answer"),
        ];
        let r = evaluate("clean", &msgs, &th(100, false));
        assert!(r.passed, "checks: {:?}", r.checks);
        assert_eq!(r.tool_calls, 1);
    }

    #[test]
    fn dangling_tool_use_fails() {
        let msgs = vec![
            Message {
                role: "user".into(),
                content: MessageContent::Text("hi".into()),
            },
            assistant_tool_use("t1"), // no result
        ];
        let r = evaluate("dangling", &msgs, &th(100, false));
        assert!(!r.passed);
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "no_dangling_tool_use" && !c.passed));
    }

    #[test]
    fn ending_on_tool_result_fails() {
        let msgs = vec![
            assistant_tool_use("t1"),
            tool_result("t1", false), // session ends on a tool_result
        ];
        let r = evaluate("ends_tr", &msgs, &th(100, false));
        assert!(!r.passed);
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "ends_with_answer" && !c.passed));
    }

    #[test]
    fn over_budget_fails() {
        // Distinct inputs so we exercise the budget check, not the loop check.
        let msgs = vec![
            assistant_tool_use_named("t1", "read_file", serde_json::json!({"p": "a"})),
            tool_result("t1", false),
            assistant_tool_use_named("t2", "read_file", serde_json::json!({"p": "b"})),
            tool_result("t2", false),
            assistant_text("done"),
        ];
        let r = evaluate("budget", &msgs, &th(1, false));
        assert!(!r.passed);
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "within_tool_budget" && !c.passed));
    }

    #[test]
    fn orphan_tool_result_fails() {
        let msgs = vec![tool_result("ghost", false), assistant_text("done")];
        let r = evaluate("orphan", &msgs, &th(100, false));
        assert!(!r.passed);
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "no_orphan_tool_result" && !c.passed));
    }

    #[test]
    fn tool_errors_informational_unless_strict() {
        let msgs = vec![
            assistant_tool_use("t1"),
            tool_result("t1", true),
            assistant_text("recovered"),
        ];
        let lenient = evaluate("err", &msgs, &th(100, false));
        assert!(
            lenient.passed,
            "errors should be informational: {:?}",
            lenient.checks
        );
        assert_eq!(lenient.tool_errors, 1);
        let strict = evaluate("err", &msgs, &th(100, true));
        assert!(!strict.passed);
    }

    #[test]
    fn stuck_loop_fails() {
        // Same tool + identical arguments three times trips the loop check.
        let msgs = vec![
            assistant_tool_use_named("t1", "bash", serde_json::json!({"cmd": "ls"})),
            tool_result("t1", false),
            assistant_tool_use_named("t2", "bash", serde_json::json!({"cmd": "ls"})),
            tool_result("t2", false),
            assistant_tool_use_named("t3", "bash", serde_json::json!({"cmd": "ls"})),
            tool_result("t3", false),
            assistant_text("stuck"),
        ];
        let r = evaluate("loop", &msgs, &th(100, false));
        assert!(!r.passed);
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "no_tool_call_loop" && !c.passed));
    }

    #[test]
    fn distinct_args_do_not_trip_loop() {
        let msgs = vec![
            assistant_tool_use_named("t1", "bash", serde_json::json!({"cmd": "ls a"})),
            tool_result("t1", false),
            assistant_tool_use_named("t2", "bash", serde_json::json!({"cmd": "ls b"})),
            tool_result("t2", false),
            assistant_tool_use_named("t3", "bash", serde_json::json!({"cmd": "ls c"})),
            tool_result("t3", false),
            assistant_text("done"),
        ];
        let r = evaluate("noloop", &msgs, &th(100, false));
        assert!(r.passed, "checks: {:?}", r.checks);
    }

    #[test]
    fn error_streak_fails() {
        let msgs = vec![
            assistant_tool_use_named("t1", "bash", serde_json::json!({"c": 1})),
            tool_result("t1", true),
            assistant_tool_use_named("t2", "bash", serde_json::json!({"c": 2})),
            tool_result("t2", true),
            assistant_tool_use_named("t3", "bash", serde_json::json!({"c": 3})),
            tool_result("t3", true),
            assistant_text("gave up"),
        ];
        let r = evaluate("streak", &msgs, &th(100, false));
        assert!(!r.passed);
        assert!(r
            .checks
            .iter()
            .any(|c| c.name == "no_error_streak" && !c.passed));
    }

    #[test]
    fn loads_wrapped_messages() {
        let raw = r#"{"messages":[{"role":"assistant","content":"hello"}]}"#;
        let msgs = load_messages(raw).unwrap();
        assert_eq!(msgs.len(), 1);
    }

    #[test]
    fn loads_bare_array() {
        let raw = r#"[{"role":"assistant","content":"hello"}]"#;
        let msgs = load_messages(raw).unwrap();
        assert_eq!(msgs.len(), 1);
    }

    /// Guards against example-rot. The negative example fixtures in
    /// docs/test/eval-fixtures/negative/ exist to demonstrate failing
    /// trajectories, but the CI gate scans the parent dir non-recursively and
    /// never runs them — so without this test, an edit that made them pass
    /// would go unnoticed. Keep them failing their advertised checks.
    #[test]
    fn negative_fixture_files_still_fail() {
        let cases = [
            ("dangling-tool-use.json", "no_dangling_tool_use"),
            ("stuck-loop.json", "no_tool_call_loop"),
        ];
        for (file, expected_check) in cases {
            let path = format!(
                "{}/docs/test/eval-fixtures/negative/{}",
                env!("CARGO_MANIFEST_DIR"),
                file
            );
            let raw =
                std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {path}: {e}"));
            let messages = load_messages(&raw).unwrap_or_else(|e| panic!("parsing {path}: {e}"));
            let r = evaluate(file, &messages, &EvalThresholds::default());
            assert!(
                !r.passed,
                "{file} unexpectedly passed; it must demonstrate a failing trajectory"
            );
            assert!(
                r.checks
                    .iter()
                    .any(|c| c.name == expected_check && !c.passed),
                "{file} did not fail its expected check {expected_check}; checks: {:?}",
                r.checks
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn offline_replay_suite_passes_every_case() {
        let options = SuiteOptions {
            offline: true,
            ..SuiteOptions::default()
        };
        let model = model_under_test(&options, &|_| None).unwrap();
        let report = run_suite(Suite::Replay, &model, &options).await.unwrap();
        assert_eq!(report.cases.len(), replay::BUILTIN_CASES.len());
        for case in &report.cases {
            assert!(
                case.passed,
                "{}: {:?} {:?}",
                case.id, case.error, case.checks
            );
            // Every case records its token use (estimated offline).
            assert!(case.usage.requests > 0 || case.id == "group_etiquette");
            assert_eq!(case.tokens_per_task, case.usage.total_tokens());
        }
        // The unaddressed group messages never reached the model.
        let group = report
            .cases
            .iter()
            .find(|c| c.id == "group_etiquette")
            .unwrap();
        assert_eq!(group.usage.requests, 1);
        let markdown = render_suite_markdown(&report);
        assert!(markdown.contains("| Tokens per task |"));
        assert!(markdown.contains("| `approval_flow` | approval | pass |"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn offline_inner_life_and_persona_suites_pass() {
        let options = SuiteOptions {
            offline: true,
            ..SuiteOptions::default()
        };
        let model = model_under_test(&options, &|_| None).unwrap();
        for suite in [Suite::Dream, Suite::Proactive, Suite::Persona] {
            let report = run_suite(suite, &model, &options).await.unwrap();
            assert!(!report.cases.is_empty(), "{}", suite.id());
            for case in &report.cases {
                assert!(
                    case.passed,
                    "{} {}: {:?} {:?}",
                    suite.id(),
                    case.id,
                    case.error,
                    case.checks
                );
            }
        }
        assert_eq!(Suite::parse("persona"), Some(Suite::Persona));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn offline_compaction_suite_keeps_facts_without_a_summarizer() {
        // The offline summarizer writes almost nothing, so this measures what
        // the engine re-injects mechanically across two compactions:
        // confirmed proposals, the user's words (carried forward) and the
        // verbatim tail. Only the deadline buried in a long pasted email is
        // left to the model's summary.
        let options = SuiteOptions {
            offline: true,
            ..SuiteOptions::default()
        };
        let model = model_under_test(&options, &|_| None).unwrap();
        let report = run_suite(Suite::Compaction, &model, &options)
            .await
            .unwrap();
        let case = &report.cases[0];
        assert!(case.error.is_none(), "{:?}", case.error);
        let failed: Vec<&str> = case
            .checks
            .iter()
            .filter(|c| !c.passed)
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(
            failed,
            vec!["fact `final_numbers_deadline` (deadline (second phase))"],
            "{:?}",
            case.checks
        );
        assert!(case
            .checks
            .iter()
            .any(|c| c.name == "compaction 2 ran" && c.passed));
        let markdown = render_suite_markdown(&report);
        assert!(markdown.contains("| Fact | Answered | In compacted context |"));
    }

    #[test]
    fn live_model_needs_its_key() {
        let options = SuiteOptions::default();
        let error = model_under_test(&options, &|_| None).err().unwrap();
        assert!(error.to_string().contains("DEEPSEEK_API_KEY"), "{error}");
        let model = model_under_test(&options, &|name| {
            (name == "DEEPSEEK_API_KEY").then(|| "sk-test".to_string())
        })
        .unwrap();
        assert_eq!(model.model(), "deepseek-chat");
        assert!(harness::default_price(&model.model()).is_some());
    }

    #[test]
    fn cost_counts_cached_input_at_the_cached_price() {
        let usage = harness::UsageTotals {
            requests: 1,
            input_tokens: 1_000_000,
            cached_tokens: 900_000,
            output_tokens: 10_000,
        };
        let cost = harness::estimate_cost(&usage, harness::default_price("deepseek-chat")).unwrap();
        // 100k uncached at 0.28 + 900k cached at 0.028 + 10k output at 0.42.
        assert!((cost - (0.028 + 0.0252 + 0.0042)).abs() < 1e-9, "{cost}");
        assert!(harness::estimate_cost(&usage, harness::default_price("unknown")).is_none());
    }
}
