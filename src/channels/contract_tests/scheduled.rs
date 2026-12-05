//! Scheduled runs and chat messages in the same chat, end to end: the real
//! scheduler poll, the inbound pipeline and the outbox, with a scripted
//! model and the recording adapter.
//!
//! What must hold: a run's answer reaches the chat once; a run never starts
//! while a turn is running in its chat; and whatever arrives at the same
//! time, the chat's session ends up with every message and every answer.

use std::time::Duration;

use super::*;

fn plan(steps: Vec<Planned>) -> Script {
    Script::Plan(Arc::new(Mutex::new(steps.into_iter().collect())))
}

fn chat_id(h: &Harness, msg: &InboundMessage) -> i64 {
    h.state
        .db
        .resolve_or_create_chat_id(&msg.channel, &msg.external_chat_id, None, &msg.db_chat_type)
        .unwrap()
}

/// A task in the chat of `msg`, due now.
fn add_task(h: &Harness, msg: &InboundMessage, prompt: &str) -> i64 {
    let due = (chrono::Utc::now() - chrono::Duration::minutes(1)).to_rfc3339();
    h.state
        .db
        .create_scheduled_task(chat_id(h, msg), prompt, "cron", "0 0 0 1 1 *", &due)
        .unwrap()
}

/// Every whole text the chat received (tool sends, replies, outbox), in order.
fn texts(h: &Harness) -> Vec<String> {
    h.adapter
        .sent()
        .into_iter()
        .filter_map(|s| match s {
            Sent::Text(text) | Sent::Reply(text) => Some(text),
            _ => None,
        })
        .collect()
}

fn count(h: &Harness, text: &str) -> usize {
    texts(h).iter().filter(|t| t.contains(text)).count()
}

/// The chat's session as one string.
fn session_text(h: &Harness, msg: &InboundMessage) -> String {
    h.state
        .db
        .load_session(chat_id(h, msg))
        .unwrap()
        .map(|(json, _)| json)
        .unwrap_or_default()
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..600 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for: {what}");
}

async fn drain_outbox(h: &Harness) {
    for _ in 0..3 {
        for row in h
            .state
            .db
            .list_due_outbox_messages("9999-12-31T00:00:00Z", 100)
            .unwrap()
        {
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
        crate::outbox::flush_outbox_once(&h.state, 50).await;
    }
}

/// 1.8.3: the answer went out a second time when the run ended with the
/// text it had already sent with `send_message`.
pub(super) async fn run_that_sends_its_answer_delivers_it_once(case: &'static ChannelCase) {
    let h = Harness::new(
        case,
        plan(vec![
            Planned::Send("the morning report".into()),
            Planned::Final("the morning report".into()),
        ]),
        |_, _| {},
    );
    let msg = h.private("unused").await;
    let task = add_task(&h, &msg, "write the morning report");
    crate::scheduler::run_due_tasks(&h.state).await;

    assert_eq!(
        count(&h, "the morning report"),
        1,
        "{}: {:?}",
        h.base(),
        texts(&h)
    );
    let runs = h.state.db.get_task_run_logs(task, 10).unwrap();
    assert_eq!(runs.len(), 1, "{}", h.base());
    assert_eq!(
        runs[0].status,
        "succeeded",
        "{}: {:?}",
        h.base(),
        runs[0].error
    );
}

pub(super) async fn run_delivers_tool_text_and_a_different_answer(case: &'static ChannelCase) {
    let h = Harness::new(
        case,
        plan(vec![
            Planned::Send("part one of the report".into()),
            Planned::Final("and the closing summary".into()),
        ]),
        |_, _| {},
    );
    let msg = h.private("unused").await;
    add_task(&h, &msg, "write the report");
    crate::scheduler::run_due_tasks(&h.state).await;

    let got = texts(&h);
    assert_eq!(
        count(&h, "part one of the report"),
        1,
        "{}: {got:?}",
        h.base()
    );
    assert_eq!(
        count(&h, "and the closing summary"),
        1,
        "{}: {got:?}",
        h.base()
    );
    let first = got.iter().position(|t| t.contains("part one")).unwrap();
    let second = got
        .iter()
        .position(|t| t.contains("closing summary"))
        .unwrap();
    assert!(first < second, "{}: {got:?}", h.base());
}

pub(super) async fn run_whose_answer_is_refused_is_delivered_later(case: &'static ChannelCase) {
    let answer = "the report nobody could receive";
    let h = Harness::new(case, plan(vec![Planned::Final(answer.into())]), |_, _| {});
    let msg = h.private("unused").await;
    let task = add_task(&h, &msg, "write the report");
    *h.adapter.fail_text.lock().unwrap() = Some(answer.to_string());
    crate::scheduler::run_due_tasks(&h.state).await;

    assert_eq!(count(&h, answer), 0, "{}", h.base());
    let run = &h.state.db.get_task_run_logs(task, 10).unwrap()[0];
    assert_eq!(
        run.delivery_status,
        "pending",
        "{}: {:?}",
        h.base(),
        run.error
    );

    *h.adapter.fail_text.lock().unwrap() = None;
    drain_outbox(&h).await;
    assert_eq!(count(&h, answer), 1, "{}: {:?}", h.base(), texts(&h));
    let run = &h.state.db.get_task_run_logs(task, 10).unwrap()[0];
    assert_eq!(run.delivery_status, "delivered", "{}", h.base());
}

/// 1.8.3: a run started while a turn was running in its chat, and whichever
/// finished last overwrote the other's session.
pub(super) async fn run_waits_for_the_turn_in_its_chat(case: &'static ChannelCase) {
    let h = Arc::new(Harness::new(
        case,
        plan(vec![
            Planned::Gated("the answer to the chat message".into()),
            Planned::Final("the scheduled report".into()),
        ]),
        |_, _| {},
    ));
    let msg = h.private("a question that takes a while").await;
    let turn = {
        let (h, msg) = (h.clone(), msg.clone());
        tokio::spawn(async move { h.run(msg).await })
    };
    until("the chat turn to reach the model", || {
        h.seen.lock().unwrap().len() == 1
    })
    .await;

    let task = add_task(&h, &msg, "write the scheduled report");
    let poll = {
        let h = h.clone();
        tokio::spawn(async move { crate::scheduler::run_due_tasks(&h.state).await })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        h.calls(),
        1,
        "{}: the run started during the turn",
        h.base()
    );
    assert_eq!(count(&h, "the scheduled report"), 0, "{}", h.base());

    h.gate.add_permits(1);
    turn.await.unwrap();
    poll.await.unwrap();

    let got = texts(&h);
    assert_eq!(
        count(&h, "the answer to the chat message"),
        1,
        "{}: {got:?}",
        h.base()
    );
    assert_eq!(
        count(&h, "the scheduled report"),
        1,
        "{}: {got:?}",
        h.base()
    );
    let chat = got.iter().position(|t| t.contains("chat message")).unwrap();
    let report = got
        .iter()
        .position(|t| t.contains("scheduled report"))
        .unwrap();
    assert!(chat < report, "{}: {got:?}", h.base());
    let run = &h.state.db.get_task_run_logs(task, 10).unwrap()[0];
    assert_eq!(run.status, "succeeded", "{}: {:?}", h.base(), run.error);

    let session = session_text(&h, &msg);
    for kept in [
        "a question that takes a while",
        "the answer to the chat message",
        "the scheduled report",
    ] {
        assert!(
            session.contains(kept),
            "{}: session lost {kept:?}",
            h.base()
        );
    }
}

/// Five messages and two task runs want one chat at the same moment. Each
/// answer the chat receives arrives once, and the session holds every
/// message and every answer: no turn overwrote another's.
pub(super) async fn messages_and_tasks_at_once_keep_one_whole_session(case: &'static ChannelCase) {
    let answers: Vec<String> = (1..=8)
        .map(|n| format!("answer number {n} of the plan"))
        .collect();
    let h = Arc::new(Harness::new(
        case,
        plan(answers.iter().cloned().map(Planned::Final).collect()),
        |cfg, _| {
            // Each queued message gets its own turn instead of being folded
            // into the running one: more turns, more chances to collide.
            cfg.enable_mid_turn_injection = false;
        },
    ));
    let questions: Vec<String> = (1..=5)
        .map(|n| format!("question number {n} from the user"))
        .collect();
    let first = h.private(&questions[0]).await;
    add_task(&h, &first, "first scheduled job");
    add_task(&h, &first, "second scheduled job");

    let mut work = tokio::task::JoinSet::new();
    for question in &questions {
        let msg = h.private(question).await;
        let h = h.clone();
        work.spawn(async move {
            h.run(msg).await;
        });
    }
    {
        let h = h.clone();
        work.spawn(async move { crate::scheduler::run_due_tasks(&h.state).await });
    }
    while let Some(done) = work.join_next().await {
        done.unwrap();
    }
    drain_outbox(&h).await;

    let got = texts(&h);
    let session = session_text(&h, &first);
    let mut delivered = 0;
    for answer in &answers {
        let times = count(&h, answer);
        assert!(
            times <= 1,
            "{}: {answer:?} delivered {times} times: {got:?}",
            h.base()
        );
        if times == 1 {
            delivered += 1;
            assert!(
                session.contains(answer.as_str()),
                "{}: session lost {answer:?}",
                h.base()
            );
        }
    }
    assert_eq!(count(&h, "plan exhausted"), 0, "{}: {got:?}", h.base());
    // Two task runs plus at least one turn for the messages.
    assert!(
        delivered >= 3,
        "{}: only {delivered} answers: {got:?}",
        h.base()
    );
    assert_eq!(
        h.calls(),
        delivered,
        "{}: a model answer went nowhere: {got:?}",
        h.base()
    );
    for question in &questions {
        assert!(
            session.contains(question.as_str()),
            "{}: session lost {question:?}",
            h.base()
        );
    }
    for job in ["first scheduled job", "second scheduled job"] {
        assert!(session.contains(job), "{}: session lost {job:?}", h.base());
    }
}

/// 1.8.4: a run that listed the chat's tasks did not see its own (it is
/// `running` meanwhile), concluded the task was gone and scheduled a copy.
pub(super) async fn run_sees_its_own_task_in_the_list(case: &'static ChannelCase) {
    let steps = Arc::new(Mutex::new(std::collections::VecDeque::new()));
    let h = Harness::new(case, Script::Plan(steps.clone()), |_, _| {});
    let msg = h.private("unused").await;
    let chat = chat_id(&h, &msg);
    let task = add_task(&h, &msg, "the daily lesson");
    *steps.lock().unwrap() = vec![
        Planned::Tool("list_scheduled_tasks", json!({ "chat_id": chat })),
        Planned::Tool("resume_scheduled_task", json!({ "task_id": task })),
        Planned::Final("lesson sent".into()),
    ]
    .into();
    crate::scheduler::run_due_tasks(&h.state).await;

    let session = session_text(&h, &msg);
    assert!(
        session.contains(&format!("#{task} [running]")) && session.contains("in progress"),
        "{}: the run did not see its own task: {session}",
        h.base()
    );
    assert!(
        session.contains("nothing to resume"),
        "{}: {session}",
        h.base()
    );
    let after = h.state.db.get_task_by_id(task).unwrap().unwrap();
    assert_eq!(after.status, "active", "{}", h.base());
    assert_eq!(after.run_count, 1, "{}: the task ran once", h.base());
    assert_eq!(h.state.db.get_task_run_logs(task, 10).unwrap().len(), 1);
}
