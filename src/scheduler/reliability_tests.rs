//! Scheduled runs never fail silently: every run ends in one recorded state,
//! failures and exhausted deliveries produce a rate-limited notice, and a
//! direct-exec task runs without touching the LLM.

use microclaw::engine::storage::db::StoredMessage;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use super::*;
use crate::web::test_prelude::{test_config_template, test_state_with_adapters};
use microclaw::engine::channel_adapter::ChannelAdapter;
use microclaw::engine::storage::db::{
    FailureNotice, ScheduledTask, TaskRunLog, TASK_KIND_AGENT, TASK_KIND_EXEC,
};
use microclaw::protocol::error::MicroClawError;
use microclaw::protocol::llm_types::{MessagesResponse, ToolDefinition, Usage};

const WEB_CHAT: i64 = 9001;
const FLAKY_CHAT: i64 = 9002;
const FALLBACK_CHAT: i64 = 9003;

/// LLM that fails while `fail` is set, counts every call, and reports usage.
struct SwitchLlm {
    fail: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl crate::llm::LlmProvider for SwitchLlm {
    async fn send_message(
        &self,
        _system: &str,
        _messages: Vec<Message>,
        _tools: Option<Vec<ToolDefinition>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(MicroClawError::LlmApi("provider is down (injected)".into()));
        }
        Ok(MessagesResponse {
            content: vec![ResponseContentBlock::Text {
                text: "report ready".into(),
            }],
            stop_reason: Some("end_turn".into()),
            usage: Some(Usage {
                input_tokens: 11,
                output_tokens: 7,
                ..Default::default()
            }),
        })
    }

    async fn send_message_stream(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
        _text_tx: Option<&tokio::sync::mpsc::UnboundedSender<String>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        self.send_message(system, messages, tools).await
    }
}

/// Remote channel whose sends always fail.
struct FlakyAdapter;

#[async_trait::async_trait]
impl ChannelAdapter for FlakyAdapter {
    fn name(&self) -> &str {
        "flaky"
    }

    fn chat_type_routes(&self) -> Vec<(&str, ConversationKind)> {
        vec![("flaky", ConversationKind::Private)]
    }

    async fn send_text(&self, _external_chat_id: &str, _text: &str) -> Result<(), String> {
        Err("flaky channel is down (injected)".to_string())
    }
}

struct Harness {
    state: Arc<AppState>,
    fail: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
}

fn harness(configure: impl FnOnce(&mut crate::config::Config)) -> Harness {
    let fail = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let mut cfg = test_config_template();
    // The scheduler's own shell runs are not interactive; keep the sandbox
    // and approval defaults of a plain install.
    configure(&mut cfg);
    let state = test_state_with_adapters(
        Box::new(SwitchLlm {
            fail: fail.clone(),
            calls: calls.clone(),
        }),
        cfg,
        vec![Arc::new(FlakyAdapter) as Arc<dyn ChannelAdapter>],
    );
    state
        .db
        .upsert_chat(WEB_CHAT, Some("tasks"), "web")
        .unwrap();
    state
        .db
        .upsert_chat(FLAKY_CHAT, Some("far"), "flaky")
        .unwrap();
    state
        .db
        .upsert_chat(FALLBACK_CHAT, Some("ops"), "web")
        .unwrap();
    Harness { state, fail, calls }
}

impl Harness {
    fn add_task(&self, kind: &str, chat_id: i64, text: &str) -> i64 {
        let due = (Utc::now() - chrono::Duration::minutes(1)).to_rfc3339();
        self.state
            .db
            .create_scheduled_task_of_kind(
                kind,
                chat_id,
                text,
                "cron",
                "0 * * * * *",
                "UTC",
                &due,
                None,
                None,
                None,
            )
            .unwrap()
    }

    /// Make the task due again and run one scheduler poll.
    async fn run(&self, task_id: i64) {
        self.set_task_sql(
            task_id,
            "next_run = ?1, status = 'active'",
            &(Utc::now() - chrono::Duration::minutes(1)).to_rfc3339(),
        );
        run_due_tasks(&self.state).await;
    }

    fn raw(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(
            std::path::Path::new(&self.state.config.runtime_data_dir()).join("microclaw.db"),
        )
        .unwrap()
    }

    fn set_task_sql(&self, task_id: i64, assignment: &str, value: &str) {
        self.raw()
            .execute(
                &format!("UPDATE scheduled_tasks SET {assignment} WHERE id = ?2"),
                rusqlite::params![value, task_id],
            )
            .unwrap();
    }

    fn runs(&self, task_id: i64) -> Vec<TaskRunLog> {
        self.state.db.get_task_run_logs(task_id, 50).unwrap()
    }

    fn task(&self, task_id: i64) -> ScheduledTask {
        self.state.db.get_task_by_id(task_id).unwrap().unwrap()
    }

    fn bot_messages(&self, chat_id: i64) -> Vec<String> {
        self.state
            .db
            .get_all_messages(chat_id)
            .unwrap()
            .into_iter()
            .filter(|m| m.is_from_bot)
            .map(|m| m.content)
            .collect()
    }

    fn notices(&self, chat_id: i64) -> Vec<String> {
        self.bot_messages(chat_id)
            .into_iter()
            .filter(|m| m.starts_with("Scheduled task #"))
            .collect()
    }

    fn usage_rows(&self) -> i64 {
        self.raw()
            .query_row("SELECT COUNT(*) FROM llm_usage_logs", [], |row| row.get(0))
            .unwrap()
    }
}

#[tokio::test]
async fn agent_run_that_succeeds_is_recorded_succeeded_and_delivered() {
    let h = harness(|_| {});
    let task = h.add_task(TASK_KIND_AGENT, WEB_CHAT, "write the report");
    h.run(task).await;

    let runs = h.runs(task);
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, "succeeded");
    assert!(runs[0].success);
    assert_eq!(runs[0].delivery_status, "delivered");
    assert_eq!(runs[0].kind, "agent");
    assert_eq!(runs[0].error, None);
    assert_eq!(
        (
            runs[0].input_tokens,
            runs[0].output_tokens,
            runs[0].llm_requests
        ),
        (11, 7, 1)
    );
    assert!(h
        .bot_messages(WEB_CHAT)
        .iter()
        .any(|m| m.contains("report ready")));
    assert!(h.notices(WEB_CHAT).is_empty());
    assert_eq!(h.task(task).status, "active");
}

#[tokio::test]
async fn agent_run_that_errors_is_recorded_failed_and_reported_in_the_chat() {
    let h = harness(|_| {});
    h.fail.store(true, Ordering::SeqCst);
    let task = h.add_task(TASK_KIND_AGENT, WEB_CHAT, "write the report");
    h.run(task).await;

    let runs = h.runs(task);
    assert_eq!(runs.len(), 1, "exactly one run record");
    assert_eq!(runs[0].status, "failed");
    assert!(!runs[0].success);
    assert_eq!(runs[0].delivery_status, "none");
    assert!(runs[0]
        .error
        .as_deref()
        .unwrap()
        .contains("provider is down"));

    let notices = h.notices(WEB_CHAT);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].starts_with(&format!("Scheduled task #{task} failed:")));
    assert!(notices[0].contains("provider is down"));
    assert_eq!(h.task(task).consecutive_failures, 1);
    assert_eq!(h.state.db.count_scheduled_task_dlq(false).unwrap(), 1);
}

#[tokio::test]
async fn notices_are_written_in_chinese_for_a_chat_that_speaks_chinese() {
    let h = harness(|_| {});
    h.state
        .db
        .store_message(&StoredMessage {
            id: "zh-1".into(),
            chat_id: WEB_CHAT,
            sender_name: "user".into(),
            content: "每天早上帮我写日报".into(),
            is_from_bot: false,
            timestamp: Utc::now().to_rfc3339(),
        })
        .unwrap();
    h.fail.store(true, Ordering::SeqCst);
    let task = h.add_task(TASK_KIND_AGENT, WEB_CHAT, "write the report");
    h.run(task).await;
    let notices: Vec<String> = h
        .bot_messages(WEB_CHAT)
        .into_iter()
        .filter(|m| m.starts_with("定时任务 #"))
        .collect();
    assert_eq!(notices.len(), 1, "{:?}", h.bot_messages(WEB_CHAT));
    assert!(
        notices[0].starts_with(&format!("定时任务 #{task} 执行失败：")),
        "{}",
        notices[0]
    );
    assert!(notices[0].contains("provider is down"));

    h.fail.store(false, Ordering::SeqCst);
    h.run(task).await;
    assert!(h
        .bot_messages(WEB_CHAT)
        .iter()
        .any(|m| m.contains(&format!("定时任务 #{task} 已恢复正常"))));
}

#[tokio::test]
async fn failure_notices_are_rate_limited_then_summarised_then_recovery_is_announced() {
    let h = harness(|_| {});
    h.fail.store(true, Ordering::SeqCst);
    let task = h.add_task(TASK_KIND_AGENT, WEB_CHAT, "write the report");

    // A task failing on every poll: one notice, not four.
    for _ in 0..4 {
        h.run(task).await;
    }
    assert_eq!(h.runs(task).len(), 4);
    assert!(h.runs(task).iter().all(|r| r.status == "failed"));
    assert_eq!(h.notices(WEB_CHAT).len(), 1);
    assert_eq!(h.task(task).consecutive_failures, 4);

    // An hour later the next failure produces one summary with the count of
    // failures since the first notice (3 suppressed + this one).
    h.set_task_sql(
        task,
        "last_failure_notice_at = ?1",
        &(Utc::now() - chrono::Duration::minutes(61)).to_rfc3339(),
    );
    h.run(task).await;
    let notices = h.notices(WEB_CHAT);
    assert_eq!(notices.len(), 2, "{notices:?}");
    assert!(notices[1].contains("still failing"));
    assert!(notices[1].contains("4 failed run(s)"), "{}", notices[1]);

    // And quiet again inside the new hour.
    h.run(task).await;
    assert_eq!(h.notices(WEB_CHAT).len(), 2);

    // The first success afterwards is announced once.
    h.fail.store(false, Ordering::SeqCst);
    h.run(task).await;
    let notices = h.notices(WEB_CHAT);
    assert_eq!(notices.len(), 3, "{notices:?}");
    assert!(notices[2].contains("recovered after 6 failed run(s)"));
    assert_eq!(h.task(task).consecutive_failures, 0);
    h.run(task).await;
    assert_eq!(h.notices(WEB_CHAT).len(), 3, "no notice for a healthy task");
}

#[test]
fn failure_notice_decision_is_first_then_suppressed_then_repeat() {
    let h = harness(|_| {});
    let task = h.add_task(TASK_KIND_AGENT, WEB_CHAT, "x");
    let t0 = Utc::now();
    let db = &h.state.db;
    assert_eq!(
        db.record_task_failure(task, t0).unwrap(),
        FailureNotice::First
    );
    for minute in 1..60 {
        assert_eq!(
            db.record_task_failure(task, t0 + chrono::Duration::minutes(minute))
                .unwrap(),
            FailureNotice::Suppressed
        );
    }
    assert_eq!(
        db.record_task_failure(task, t0 + chrono::Duration::minutes(60))
            .unwrap(),
        FailureNotice::Repeat { failures: 60 }
    );
    assert_eq!(
        db.record_task_failure(task, t0 + chrono::Duration::minutes(61))
            .unwrap(),
        FailureNotice::Suppressed
    );
    assert_eq!(db.record_task_recovery(task).unwrap(), 62);
    assert_eq!(db.record_task_recovery(task).unwrap(), 0);
    assert_eq!(
        db.record_task_failure(task, t0).unwrap(),
        FailureNotice::First
    );
}

#[tokio::test]
async fn direct_exec_task_posts_command_output_with_zero_llm_usage() {
    let h = harness(|cfg| cfg.high_risk_tool_user_confirmation_required = true);
    let task = h.add_task(TASK_KIND_EXEC, WEB_CHAT, "echo hi-from-exec");
    let usage_before = h.usage_rows();
    h.run(task).await;

    let runs = h.runs(task);
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, "succeeded", "{:?}", runs[0]);
    assert_eq!(runs[0].kind, "exec");
    assert_eq!(runs[0].delivery_status, "delivered");
    assert_eq!(
        (
            runs[0].input_tokens,
            runs[0].output_tokens,
            runs[0].llm_requests
        ),
        (0, 0, 0)
    );
    assert_eq!(
        h.calls.load(Ordering::SeqCst),
        0,
        "the LLM must not be called"
    );
    assert_eq!(h.usage_rows(), usage_before, "no LLM usage may be logged");
    assert!(h
        .bot_messages(WEB_CHAT)
        .iter()
        .any(|m| m.contains("hi-from-exec")));
}

#[tokio::test]
async fn direct_exec_task_with_a_failing_command_is_failed_and_reported() {
    let h = harness(|_| {});
    let task = h.add_task(TASK_KIND_EXEC, WEB_CHAT, "echo broken-output && exit 3");
    h.run(task).await;

    let runs = h.runs(task);
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, "failed");
    assert_eq!(runs[0].kind, "exec");
    assert!(runs[0].error.as_deref().unwrap().contains("command failed"));
    assert_eq!(h.calls.load(Ordering::SeqCst), 0);
    let notices = h.notices(WEB_CHAT);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].contains("failed"));
}

#[tokio::test]
async fn reply_that_cannot_be_delivered_ends_delivery_failed_and_reaches_the_fallback_chat() {
    let h = harness(|cfg| cfg.task_failure_fallback_chat_id = Some(FALLBACK_CHAT));
    let task = h.add_task(TASK_KIND_AGENT, FLAKY_CHAT, "write the report");
    h.run(task).await;

    // The run itself worked; its reply is waiting in the outbox.
    let run = h.runs(task).remove(0);
    assert_eq!(run.status, "succeeded");
    assert_eq!(run.delivery_status, "pending");
    let delivery_id = run.delivery_id.clone().expect("queued delivery id");
    assert!(h.notices(FALLBACK_CHAT).is_empty());
    assert_eq!(
        crate::task_notify::settle_task_run_deliveries(&h.state).await,
        0,
        "nothing final yet"
    );

    // The outbox gives up (what `flush_outbox_once` does after its last attempt).
    let far = (Utc::now() + chrono::Duration::days(1)).to_rfc3339();
    let chunks = h.state.db.list_due_outbox_messages(&far, 10).unwrap();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].delivery_id, delivery_id);
    h.state
        .db
        .mark_outbox_retry(chunks[0].id, 8, None, "flaky channel is down", true)
        .unwrap();
    crate::outbox::flush_outbox_once(&h.state, 10).await;

    let run = h.runs(task).remove(0);
    assert_eq!(run.status, "succeeded", "the run state does not change");
    assert_eq!(run.delivery_status, "delivery_failed");
    let notices = h.notices(FALLBACK_CHAT);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].contains("could not be delivered"));
    assert!(notices[0].contains(&FLAKY_CHAT.to_string()));
    assert!(notices[0].contains("flaky channel is down"));

    // Settling again changes nothing and sends nothing.
    assert_eq!(
        crate::task_notify::settle_task_run_deliveries(&h.state).await,
        0
    );
    assert_eq!(h.notices(FALLBACK_CHAT).len(), 1);
}

#[tokio::test]
async fn queued_reply_that_is_later_delivered_ends_delivered() {
    let h = harness(|_| {});
    let task = h.add_task(TASK_KIND_AGENT, FLAKY_CHAT, "write the report");
    h.run(task).await;
    let far = (Utc::now() + chrono::Duration::days(1)).to_rfc3339();
    let chunks = h.state.db.list_due_outbox_messages(&far, 10).unwrap();
    h.state.db.mark_outbox_sending(chunks[0].id).unwrap();
    h.state.db.mark_outbox_delivered(chunks[0].id).unwrap();
    h.state
        .db
        .finalize_outbound_delivery(&chunks[0].delivery_id, "bot")
        .unwrap();
    assert_eq!(
        crate::task_notify::settle_task_run_deliveries(&h.state).await,
        1
    );
    assert_eq!(h.runs(task)[0].delivery_status, "delivered");
}

#[tokio::test]
async fn failure_in_an_unreachable_chat_is_relayed_to_the_fallback_chat() {
    let h = harness(|cfg| cfg.control_chat_ids = vec![FALLBACK_CHAT]);
    h.fail.store(true, Ordering::SeqCst);
    let task = h.add_task(TASK_KIND_AGENT, FLAKY_CHAT, "write the report");
    h.run(task).await;

    assert_eq!(h.runs(task)[0].status, "failed");
    let notices = h.notices(FALLBACK_CHAT);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].contains(&format!("Scheduled task #{task} failed")));
    assert!(notices[0].contains(&format!("Chat {FLAKY_CHAT} could not be reached")));
}

#[tokio::test]
async fn run_interrupted_by_a_restart_is_closed_failed_reported_and_run_again() {
    let h = harness(|_| {});
    let task = h.add_task(TASK_KIND_AGENT, WEB_CHAT, "write the report");
    // The previous process claimed the task and opened a run, then died.
    let now = Utc::now().to_rfc3339();
    assert_eq!(h.state.db.claim_due_tasks(&now, 10).unwrap().len(), 1);
    let run_id = h
        .state
        .db
        .start_task_run(task, WEB_CHAT, TASK_KIND_AGENT, &now)
        .unwrap();
    assert_eq!(h.task(task).status, "running");

    // Startup sequence of the scheduler.
    assert_eq!(h.state.db.recover_running_tasks().unwrap(), 1);
    recover_interrupted_runs(&h.state).await;

    let interrupted = h.state.db.get_task_run(run_id).unwrap().unwrap();
    assert_eq!(interrupted.status, "failed");
    assert!(interrupted.error.unwrap().contains("interrupted"));
    assert_eq!(h.notices(WEB_CHAT).len(), 1);
    assert!(h.notices(WEB_CHAT)[0].contains("restarted"));

    // The overdue task runs again on the first poll and recovers.
    run_due_tasks(&h.state).await;
    let runs = h.runs(task);
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].status, "succeeded");
    assert!(runs.iter().all(|r| r.status != "running"));
    assert!(h.notices(WEB_CHAT)[1].contains("recovered after 1 failed run(s)"));
}

#[tokio::test]
async fn task_overdue_after_downtime_runs_once_and_is_rescheduled_from_now() {
    let h = harness(|_| {});
    let task = h.add_task(TASK_KIND_AGENT, WEB_CHAT, "write the report");
    // Three days of missed every-minute firings.
    h.set_task_sql(
        task,
        "next_run = ?1",
        &(Utc::now() - chrono::Duration::days(3)).to_rfc3339(),
    );
    run_due_tasks(&h.state).await;
    run_due_tasks(&h.state).await;

    assert_eq!(
        h.runs(task).len(),
        1,
        "one catch-up run, not one per missed firing"
    );
    let next = chrono::DateTime::parse_from_rfc3339(&h.task(task).next_run).unwrap();
    assert!(next.with_timezone(&Utc) > Utc::now());
}

fn tool_auth(
    channel: &str,
    chat_id: i64,
) -> microclaw::engine::tool_runtime::runtime::ToolAuthContext {
    microclaw::engine::tool_runtime::runtime::ToolAuthContext {
        caller_channel: channel.to_string(),
        caller_chat_id: chat_id,
        principal: "user".to_string(),
        control_chat_ids: Vec::new(),
        env_files: Vec::new(),
        sender_id: None,
        restricted: false,
    }
}

#[tokio::test]
async fn scheduling_a_command_is_gated_like_a_shell_command() {
    let h = harness(|cfg| cfg.high_risk_tool_user_confirmation_required = true);
    let exec = |command: &str| {
        serde_json::json!({
            "chat_id": WEB_CHAT,
            "kind": "exec",
            "command": command,
            "schedule_type": "cron",
            "schedule_value": "0 * * * * *",
        })
    };
    // On an approval channel (web) the request needs a human, exactly like
    // an interactive bash call there.
    let auth = tool_auth("web", WEB_CHAT);
    let bash = h
        .state
        .tools
        .execute_with_auth("bash", serde_json::json!({"command": "echo hi"}), &auth)
        .await;
    assert_eq!(bash.error_type.as_deref(), Some("approval_required"));
    let blocked = h
        .state
        .tools
        .execute_with_auth("schedule_task", exec("echo hi"), &auth)
        .await;
    assert_eq!(blocked.error_type.as_deref(), Some("approval_required"));
    assert!(h.state.db.get_tasks_for_chat(WEB_CHAT).unwrap().is_empty());

    // An ordinary prompt task is not gated.
    let agent = h
        .state
        .tools
        .execute_with_auth(
            "schedule_task",
            serde_json::json!({
                "chat_id": WEB_CHAT,
                "prompt": "say hi",
                "schedule_type": "cron",
                "schedule_value": "0 * * * * *",
            }),
            &auth,
        )
        .await;
    assert!(!agent.is_error, "{}", agent.content);

    // After approval the task is created with kind exec.
    let mut approved = exec("echo hi");
    approved[microclaw::engine::tool_runtime::runtime::HIGH_RISK_APPROVED_KEY] =
        serde_json::Value::Bool(true);
    let created = h
        .state
        .tools
        .execute_with_auth("schedule_task", approved, &auth)
        .await;
    assert!(!created.is_error, "{}", created.content);
    let tasks = h.state.db.get_tasks_for_chat(WEB_CHAT).unwrap();
    let exec_task = tasks.iter().find(|t| t.kind == "exec").unwrap();
    assert_eq!(exec_task.prompt, "echo hi");

    // A missing command is rejected.
    let mut empty = exec("");
    empty[microclaw::engine::tool_runtime::runtime::HIGH_RISK_APPROVED_KEY] =
        serde_json::Value::Bool(true);
    let rejected = h
        .state
        .tools
        .execute_with_auth("schedule_task", empty, &auth)
        .await;
    assert!(rejected.is_error);
    assert!(rejected.content.contains("command"));
}

#[tokio::test]
async fn scheduling_a_dangerous_command_needs_approval_on_any_channel() {
    let h = harness(|cfg| {
        cfg.high_risk_tool_user_confirmation_required = true;
        cfg.bash_dangerous_patterns = vec![r"rm\s+-rf".to_string()];
    });
    let auth = tool_auth("flaky", FLAKY_CHAT);
    let input = serde_json::json!({
        "chat_id": FLAKY_CHAT,
        "kind": "exec",
        "command": "rm -rf ./cache",
        "schedule_type": "cron",
        "schedule_value": "0 * * * * *",
    });
    let result = h
        .state
        .tools
        .execute_with_auth("schedule_task", input, &auth)
        .await;
    assert_eq!(result.error_type.as_deref(), Some("approval_required"));
    assert!(result.content.contains("dangerous pattern"));
    assert!(h
        .state
        .db
        .get_tasks_for_chat(FLAKY_CHAT)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn task_run_over_its_budget_is_failed_with_reason_budget_and_reported() {
    // The daily limit is already spent, so the run is refused before any
    // model call, recorded failed with reason `budget` and reported.
    // Its own chat: turn scopes are per (channel, chat) process-wide.
    const BUDGET_CHAT: i64 = 9010;
    let h = harness(|cfg| cfg.budgets.daily_tokens = 10);
    h.state
        .db
        .upsert_chat(BUDGET_CHAT, Some("budget"), "web")
        .unwrap();
    h.state
        .db
        .log_llm_usage(BUDGET_CHAT, "web", "p", "m", 20, 0, "agent_loop")
        .unwrap();
    let task = h.add_task(TASK_KIND_AGENT, BUDGET_CHAT, "write the report");
    h.run(task).await;

    let runs = h.runs(task);
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, "failed", "{:?}", runs[0]);
    let error = runs[0].error.as_deref().unwrap();
    assert!(error.starts_with("budget:"), "{error}");
    assert_eq!(
        h.calls.load(Ordering::SeqCst),
        0,
        "no model call over budget"
    );
    let notices = h.notices(BUDGET_CHAT);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].contains("budget"), "{}", notices[0]);
    assert!(
        !h.bot_messages(BUDGET_CHAT)
            .iter()
            .any(|m| m.starts_with(microclaw::engine::budget::BUDGET_MESSAGE_PREFIX)),
        "the refusal itself is not delivered as the task's output"
    );
}

#[test]
fn task_created_by_a_non_operator_runs_without_high_risk_tools() {
    use microclaw::engine::storage::db::TaskCreator;
    let mut cfg = test_config_template();
    cfg.operators
        .insert("webhook.ops".into(), vec!["alice".into()]);
    let non_op = TaskCreator {
        sender_id: Some("bob".into()),
        operator: Some(false),
    };
    assert!(!task_actor_for(&cfg, "webhook.ops", &non_op).operator);
    // An operator removed from the list since loses the rights too.
    let was_op = TaskCreator {
        sender_id: Some("carol".into()),
        operator: Some(true),
    };
    assert!(!task_actor_for(&cfg, "webhook.ops", &was_op).operator);
    let op = TaskCreator {
        sender_id: Some("alice".into()),
        operator: Some(true),
    };
    assert!(task_actor_for(&cfg, "webhook.ops", &op).operator);
    // Unknown creator (before 1.1, operator console): today's rights.
    assert!(task_actor_for(&cfg, "webhook.ops", &TaskCreator::default()).operator);
}

#[tokio::test]
async fn schedule_task_records_a_non_operator_creator_and_its_run_is_restricted() {
    let h = harness(|_| {});
    let mut auth = tool_auth("web", WEB_CHAT);
    auth.sender_id = Some("bob".into());
    auth.restricted = true;
    let result = h
        .state
        .tools
        .execute_with_auth(
            "schedule_task",
            serde_json::json!({
                "prompt": "summarise the news",
                "schedule_type": "once",
                "schedule_value": (Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
                "chat_id": WEB_CHAT,
            }),
            &auth,
        )
        .await;
    assert!(!result.is_error, "{}", result.content);
    let task = h
        .state
        .db
        .get_tasks_for_chat(WEB_CHAT)
        .unwrap()
        .last()
        .unwrap()
        .clone();
    let creator = h.state.db.get_task_creator(task.id).unwrap();
    assert_eq!(creator.sender_id.as_deref(), Some("bob"));
    assert_eq!(creator.operator, Some(false));
    let actor = task_actor(&h.state, &task, "web").await;
    assert!(
        !actor.operator,
        "the unattended run keeps the creator's restriction"
    );
}

/// Only text a successful `send_message` call put into the task's own chat
/// counts as already delivered.
#[test]
fn run_send_summary_keeps_successful_same_chat_sends() {
    use crate::agent_engine::AgentEvent;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let call = |id: &str, input: serde_json::Value, is_error: bool| {
        tx.send(AgentEvent::ToolStart {
            call_id: id.into(),
            name: "send_message".into(),
            input,
        })
        .unwrap();
        tx.send(AgentEvent::ToolResult {
            call_id: id.into(),
            name: "send_message".into(),
            is_error,
            preview: String::new(),
            duration_ms: 1,
            status_code: None,
            bytes: 0,
            error_type: None,
        })
        .unwrap();
    };
    call(
        "a",
        serde_json::json!({"chat_id": WEB_CHAT, "text": "here"}),
        false,
    );
    call("b", serde_json::json!({"text": "no chat id"}), false);
    call(
        "c",
        serde_json::json!({"chat_id": FLAKY_CHAT, "text": "elsewhere"}),
        false,
    );
    call(
        "d",
        serde_json::json!({"chat_id": WEB_CHAT, "text": "failed"}),
        true,
    );

    tx.send(AgentEvent::FinalResponse {
        text: "here".into(),
    })
    .unwrap();

    let sent = run_send_summary(&mut rx, WEB_CHAT);
    assert_eq!(sent.sent_texts, ["here", "no chat id"]);
    assert!(sent.final_reply_repeats_sent_text("here"));
    assert!(!sent.final_reply_repeats_sent_text("something the chat has not seen yet"));
    // A notice in front of the repeated answer is what is left to send.
    assert_eq!(
        sent.without_repeated_answer("First-contact notice.\n\nhere".into()),
        "First-contact notice."
    );
}
