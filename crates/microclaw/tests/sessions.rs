//! Sessions through the public API: resume, history, fork, rewind, compaction, handoff,
//! context and usage accounting, per-session models and image input.

mod common;

use common::{builder, drain};
use microclaw::testing::ScriptedModel;
use microclaw::{
    image_metadata, CompactionMethod, ErrorKind, MicroClaw, RunRequest, RunStatus,
    SessionMessageRole, IMAGE_METADATA,
};

async fn runtime(model: &ScriptedModel) -> MicroClaw {
    builder(model).build().await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_resumes_with_its_history_and_other_sessions_stay_separate() {
    let model = ScriptedModel::new()
        .reply("Nice to meet you, Ada.")
        .reply("Your name is Ada.")
        .reply("I do not know your name.");
    let microclaw = runtime(&model).await;
    let agent = microclaw.agent("assistant").build().unwrap();

    drain(agent.run_in_session("ada", "My name is Ada.")).await;
    let (_, second) = drain(agent.run_in_session("ada", "What is my name?")).await;
    assert_eq!(second.final_text, "Your name is Ada.");
    assert_eq!(second.session_id.as_str(), "ada");
    let resumed = model.last_request().unwrap().text();
    assert!(resumed.contains("My name is Ada."), "{resumed}");
    assert!(resumed.contains("Nice to meet you, Ada."));

    drain(agent.run_in_session("someone-else", "What is my name?")).await;
    let other = model.last_request().unwrap().text();
    assert!(!other.contains("My name is Ada."), "{other}");

    let history = microclaw.session_messages("ada", 10).unwrap();
    let rendered: Vec<(SessionMessageRole, &str)> = history
        .iter()
        .map(|message| (message.role, message.content.as_str()))
        .collect();
    assert_eq!(
        rendered,
        vec![
            (SessionMessageRole::User, "My name is Ada."),
            (SessionMessageRole::Agent, "Nice to meet you, Ada."),
            (SessionMessageRole::User, "What is my name?"),
            (SessionMessageRole::Agent, "Your name is Ada."),
        ]
    );
    assert!(microclaw
        .session_messages("never-ran", 10)
        .unwrap()
        .is_empty());

    let usage = microclaw.session_usage("ada").await.unwrap();
    assert_eq!(usage.requests, 2);
    assert!(usage.input_tokens > 0 && usage.output_tokens > 0);
    assert_eq!(usage.by_model.len(), 1);
    assert_eq!(usage.by_model[0].model, "scripted-model");
}

#[tokio::test(flavor = "multi_thread")]
async fn fork_session_copies_a_conversation() {
    let model = ScriptedModel::new()
        .reply("first answer")
        .reply("fork answer");
    let microclaw = runtime(&model).await;
    let agent = microclaw.agent("assistant").build().unwrap();
    drain(agent.run_in_session("orig", "first question")).await;

    microclaw.fork_session("orig", "copy").await.unwrap();
    let copied = microclaw.session_messages("copy", 10).unwrap();
    assert_eq!(copied.len(), 2);
    assert_eq!(copied[0].content, "first question");

    // The fork continues on its own; the original is untouched.
    drain(agent.run_in_session("copy", "follow-up in the fork")).await;
    assert!(model
        .last_request()
        .unwrap()
        .text()
        .contains("first question"));
    assert_eq!(microclaw.session_messages("copy", 10).unwrap().len(), 4);
    assert_eq!(microclaw.session_messages("orig", 10).unwrap().len(), 2);

    // An existing target and an unknown source are refused.
    let exists = microclaw.fork_session("orig", "copy").await.unwrap_err();
    assert_eq!(exists.kind(), ErrorKind::InvalidRequest, "{exists}");
    let missing = microclaw.fork_session("missing", "x").await.unwrap_err();
    assert_eq!(missing.kind(), ErrorKind::InvalidRequest, "{missing}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rewind_session_drops_what_was_said_after_a_mark() {
    let model = ScriptedModel::new()
        .reply("one")
        .reply("two")
        .reply("three");
    let microclaw = runtime(&model).await;
    let agent = microclaw.agent("assistant").build().unwrap();

    drain(agent.run_in_session("s", "keep this")).await;
    let mark = microclaw.session_mark("s").await.unwrap();
    assert_eq!(mark.messages(), 2);
    drain(agent.run_in_session("s", "forget this detour")).await;

    let removed = microclaw.rewind_session("s", &mark).await.unwrap();
    assert_eq!(removed, 2);
    drain(agent.run_in_session("s", "continue")).await;
    let after = model.last_request().unwrap().text();
    assert!(after.contains("keep this"));
    assert!(!after.contains("forget this detour"), "{after}");

    // A mark from another conversation state no longer applies.
    let stale = microclaw.rewind_session("s", &mark).await;
    assert!(stale.is_ok(), "rewinding to a still-valid mark works again");
    let other = microclaw.session_mark("never-ran").await.unwrap();
    assert_eq!(other.messages(), 0);
}

const SUMMARY: &str =
    "## Goal and constraints\nUse pnpm, never npm.\n\n## Progress\nSteps 0-4 done.";

#[tokio::test(flavor = "multi_thread")]
async fn compact_session_summarizes_and_context_usage_reports_the_effect() {
    let mut model = ScriptedModel::new();
    for index in 0..6 {
        model = model.reply(format!("ANSWER-{index}"));
    }
    let microclaw = runtime(&model).await;
    let agent = microclaw.agent("assistant").build().unwrap();
    drain(agent.run_in_session("long", "Rule: always use pnpm, never npm.")).await;
    for index in 0..5 {
        drain(agent.run_in_session("long", format!("step {index}"))).await;
    }

    let before = microclaw.context_usage("long").await.unwrap();
    assert_eq!(before.model, "scripted-model");
    assert_eq!(before.messages, 12);
    assert!(before.window > 0);
    assert!(before.used_tokens > 0);
    assert!(before.user_tokens > 0 && before.assistant_tokens > 0);
    assert!(before.last_request_tokens.is_some());
    assert!(before.percent_used() <= 100);

    // A small session is left alone.
    let untouched = microclaw.compact_session("long", 50, None).await.unwrap();
    assert_eq!(untouched.method, CompactionMethod::None);
    assert_eq!(untouched.messages_before, untouched.messages_after);

    // The next model call is the summarizer; script its answer.
    let model = model.reply(SUMMARY);
    let compaction = microclaw
        .compact_session("long", 2, Some("the package manager"))
        .await
        .unwrap();
    assert_eq!(compaction.method, CompactionMethod::Summarized);
    assert_eq!(compaction.messages_before, 12);
    assert!(compaction.messages_after < compaction.messages_before);
    assert!(compaction.tokens_before > 0);
    let summarizer_request = model.last_request().unwrap().text();
    assert!(
        summarizer_request.contains("the package manager"),
        "{summarizer_request}"
    );

    let after = microclaw.context_usage("long").await.unwrap();
    assert_eq!(after.messages, compaction.messages_after);
    assert!(after.summary_tokens > 0);

    // The next run sees the summary and the user's own words, not the old replies; the
    // most recent exchange is kept verbatim.
    let model = model.reply("still pnpm");
    drain(agent.run_in_session("long", "which package manager?")).await;
    let next = model.last_request().unwrap().text();
    assert!(next.contains("Use pnpm, never npm."), "{next}");
    assert!(next.contains("Rule: always use pnpm, never npm."), "{next}");
    assert!(!next.contains("ANSWER-1"), "{next}");
    assert!(next.contains("ANSWER-5"), "{next}");

    let never_ran = microclaw.compact_session("never-ran", 2, None).await;
    assert_eq!(never_ran.unwrap_err().kind(), ErrorKind::InvalidRequest);
}

#[tokio::test(flavor = "multi_thread")]
async fn handoff_session_seeds_a_new_session_from_a_focused_summary() {
    let model = ScriptedModel::new()
        .reply("ACK-TABS")
        .reply("ACK-BUILD")
        .reply(
            "## Goal and constraints\nUse tabs in the Makefile.\n\n## Next\nAdd a release target.",
        )
        .reply("release target added");
    let microclaw = runtime(&model).await;
    let agent = microclaw.agent("assistant").build().unwrap();
    drain(agent.run_in_session("src", "Use tabs in the Makefile.")).await;
    drain(agent.run_in_session("src", "Add a build target.")).await;

    let seeded_tokens = microclaw
        .handoff_session("src", "next", "add a release target")
        .await
        .unwrap();
    assert!(seeded_tokens > 0);
    assert!(model
        .last_request()
        .unwrap()
        .text()
        .contains("add a release target"));
    // The source is unchanged.
    assert_eq!(microclaw.session_messages("src", 10).unwrap().len(), 4);

    drain(agent.run_in_session("next", "go on")).await;
    let continued = model.last_request().unwrap().text();
    assert!(
        continued.contains("Use tabs in the Makefile."),
        "{continued}"
    );
    assert!(continued.contains("add a release target"), "{continued}");
    assert!(!continued.contains("ACK-BUILD"), "{continued}");

    let again = microclaw.handoff_session("src", "next", "again").await;
    assert_eq!(again.unwrap_err().kind(), ErrorKind::InvalidRequest);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_can_use_another_model() {
    let model = ScriptedModel::new();
    let microclaw = runtime(&model).await;
    assert_eq!(
        microclaw.session_model("s").await.unwrap(),
        "scripted-model"
    );
    assert_eq!(
        microclaw
            .set_session_model("s", Some("scripted-large"))
            .await
            .unwrap(),
        "scripted-large"
    );
    assert_eq!(
        microclaw.session_model("s").await.unwrap(),
        "scripted-large"
    );
    assert_eq!(
        microclaw.session_model("other").await.unwrap(),
        "scripted-model"
    );
    assert_eq!(
        microclaw.set_session_model("s", None).await.unwrap(),
        "scripted-model"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_attached_image_reaches_the_model() {
    let model = ScriptedModel::new()
        .reply("A red square.")
        .reply("No image.");
    let microclaw = runtime(&model).await;
    let agent = microclaw.agent("assistant").build().unwrap();

    // A 1x1 PNG.
    let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
    let request = RunRequest::new("What is in this picture?")
        .session("vision")
        .with_metadata(IMAGE_METADATA, image_metadata("image/png", png));
    let (_, result) = drain(agent.run_request(request)).await;
    assert_eq!(result.status, RunStatus::Completed);
    assert_eq!(result.final_text, "A red square.");
    let seen = model.last_request().unwrap();
    assert!(seen.has_image());
    assert!(seen.text().contains("What is in this picture?"));

    drain(agent.run_in_session("text-only", "hello")).await;
    assert!(!model.last_request().unwrap().has_image());
}
