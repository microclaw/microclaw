//! The real Slack and Discord adapters against local stand-ins for their
//! HTTP APIs, driven through the inbound pipeline with a scripted model.
//!
//! Both platforms deliver events over a websocket, which is not stood in
//! for: a message enters at `process_inbound`, exactly where the adapter's
//! event handler hands it over. Everything the bot says goes out through the
//! real adapter to the stand-in, which records it and can refuse it.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use super::contract_tests::{scripted_state, Planned, Script, ScriptedState};
use super::inbound::{process_inbound, InboundMessage};
use microclaw::engine::channel_adapter::ChannelAdapter;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Platform {
    Slack,
    Discord,
}

const BOTH: [Platform; 2] = [Platform::Slack, Platform::Discord];

impl Platform {
    fn chat(self) -> &'static str {
        match self {
            Platform::Slack => "D0STANDIN",
            Platform::Discord => "424242",
        }
    }

    fn chat_type(self) -> &'static str {
        match self {
            Platform::Slack => "slack_dm",
            Platform::Discord => "discord",
        }
    }

    /// Whether the request posts a message, and its text.
    fn posted_text(self, path: &str, body: &Value) -> Option<String> {
        let (is_post, field) = match self {
            Platform::Slack => (path == "/chat.postMessage", "text"),
            Platform::Discord => (path.ends_with("/messages"), "content"),
        };
        is_post.then(|| body[field].as_str().unwrap_or("").to_string())
    }

    /// The platform's way of saying "not now".
    fn refusal(self) -> (u16, Value) {
        match self {
            // Slack answers 200 with `ok: false` for most failures.
            Platform::Slack => (200, json!({"ok": false, "error": "ratelimited"})),
            Platform::Discord => (
                429,
                json!({"message": "You are being rate limited.", "retry_after": 0.5, "global": false}),
            ),
        }
    }
}

type Refusal = Box<dyn FnMut(&str) -> bool + Send>;

#[derive(Clone)]
struct FakeApi {
    platform: Platform,
    base: String,
    /// Texts of accepted message posts, in order.
    delivered: Arc<Mutex<Vec<String>>>,
    /// Every message post, refused ones included.
    attempts: Arc<Mutex<Vec<String>>>,
    /// Target (Slack `channel` field, Discord path) of each accepted post.
    targets: Arc<Mutex<Vec<String>>>,
    /// Asked with the text of each message post.
    refuse: Arc<Mutex<Option<Refusal>>>,
    next_id: Arc<AtomicU32>,
}

impl FakeApi {
    async fn start(platform: Platform) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake = FakeApi {
            platform,
            base: format!("http://{}", listener.local_addr().unwrap()),
            delivered: Default::default(),
            attempts: Default::default(),
            targets: Default::default(),
            refuse: Default::default(),
            next_id: Arc::new(AtomicU32::new(7000)),
        };
        let handler = {
            let fake = fake.clone();
            move |uri: axum::http::Uri, body: axum::body::Bytes| {
                let fake = fake.clone();
                async move { fake.answer(uri.path(), &body) }
            }
        };
        let app = axum::Router::new().fallback(handler);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        fake
    }

    fn answer(&self, path: &str, body: &[u8]) -> (axum::http::StatusCode, axum::Json<Value>) {
        let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let fine = match self.platform {
            Platform::Slack => json!({"ok": true, "ts": format!("1700000000.{id:06}")}),
            Platform::Discord => json!({"id": id.to_string()}),
        };
        let Some(text) = self.platform.posted_text(path, &body) else {
            return (axum::http::StatusCode::OK, axum::Json(fine));
        };
        self.attempts.lock().unwrap().push(text.clone());
        let refused = self
            .refuse
            .lock()
            .unwrap()
            .as_mut()
            .is_some_and(|refuse| refuse(&text));
        if refused {
            let (status, response) = self.platform.refusal();
            return (
                axum::http::StatusCode::from_u16(status).unwrap(),
                axum::Json(response),
            );
        }
        self.delivered.lock().unwrap().push(text);
        self.targets.lock().unwrap().push(match self.platform {
            Platform::Slack => body["channel"].as_str().unwrap_or("").to_string(),
            Platform::Discord => path.to_string(),
        });
        (axum::http::StatusCode::OK, axum::Json(fine))
    }

    fn refuse_when(&self, refuse: impl FnMut(&str) -> bool + Send + 'static) {
        *self.refuse.lock().unwrap() = Some(Box::new(refuse));
    }

    fn delivered(&self) -> Vec<String> {
        self.delivered.lock().unwrap().clone()
    }
}

struct Rig {
    platform: Platform,
    api: FakeApi,
    scripted: ScriptedState,
    channel: String,
    max_len: usize,
    next_message: AtomicU32,
    _dir: tempfile::TempDir,
}

impl Rig {
    async fn start(platform: Platform, script: Script) -> Rig {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let api = FakeApi::start(platform).await;
        let dir = tempfile::tempdir().unwrap();
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let (channel, adapter): (String, Arc<dyn ChannelAdapter>) = match platform {
            Platform::Slack => {
                let name = format!("slack.standin{n}");
                let adapter = super::slack::SlackAdapter::new(name.clone(), "xoxb-standin".into())
                    .with_api_base(api.base.clone());
                (name, Arc::new(adapter))
            }
            Platform::Discord => {
                let name = format!("discord.standin{n}");
                let adapter = super::discord::DiscordAdapter::new(name.clone(), "standin".into())
                    .with_api_base(api.base.clone());
                (name, Arc::new(adapter))
            }
        };
        let max_len = adapter.capabilities().max_text_len.unwrap();
        let mut cfg = crate::config::Config::test_defaults();
        cfg.data_dir = dir.path().to_string_lossy().to_string();
        cfg.working_dir = dir.path().join("tmp").to_string_lossy().to_string();
        cfg.working_dir_isolation = crate::config::WorkingDirIsolation::Shared;
        let scripted = scripted_state(&cfg, adapter, script);
        Rig {
            platform,
            api,
            scripted,
            channel,
            max_len,
            next_message: AtomicU32::new(1),
            _dir: dir,
        }
    }

    async fn user_says(&self, text: &str) {
        let id = self.next_message.fetch_add(1, Ordering::SeqCst);
        let msg = InboundMessage::text_message(
            self.channel.clone(),
            self.platform.chat(),
            self.platform.chat_type(),
            "alice",
            format!("m{id}"),
            text,
        );
        process_inbound(self.scripted.state.clone(), msg).await;
    }

    fn outbox_waiting(&self) -> usize {
        self.scripted
            .state
            .db
            .list_due_outbox_messages("9999-12-31T00:00:00Z", 100)
            .unwrap()
            .len()
    }

    /// Make every waiting outbox row due and run one outbox pass.
    async fn flush_outbox(&self) {
        let db = &self.scripted.state.db;
        for row in db
            .list_due_outbox_messages("9999-12-31T00:00:00Z", 100)
            .unwrap()
        {
            db.mark_outbox_retry(
                row.id,
                row.attempts,
                Some("2000-01-01T00:00:00Z"),
                "retry now",
                false,
            )
            .unwrap();
        }
        crate::outbox::flush_outbox_once(&self.scripted.state, 50).await;
    }
}

fn plan(steps: Vec<Planned>) -> Script {
    Script::Plan(Arc::new(Mutex::new(steps.into_iter().collect())))
}

fn squeeze(text: &str) -> String {
    text.split_whitespace().collect()
}

/// A reply of at least three messages on either platform.
fn long_reply() -> String {
    (0..260)
        .map(|n| format!("line {n} of a long answer that the bot writes out in full\n"))
        .collect()
}

#[tokio::test]
async fn a_reply_reaches_the_chat_it_answers() {
    for platform in BOTH {
        let rig = Rig::start(platform, Script::Reply).await;
        rig.user_says("hello").await;
        assert_eq!(rig.api.delivered(), ["reply from agent"], "{platform:?}");
        let target = rig.api.targets.lock().unwrap()[0].clone();
        assert!(target.contains(platform.chat()), "{platform:?}: {target}");
        assert_eq!(rig.outbox_waiting(), 0, "{platform:?}");
    }
}

#[tokio::test]
async fn a_refused_reply_is_delivered_once_when_the_platform_recovers() {
    for platform in BOTH {
        let rig = Rig::start(platform, Script::Reply).await;
        let down = Arc::new(AtomicBool::new(true));
        let flag = down.clone();
        rig.api.refuse_when(move |_| flag.load(Ordering::SeqCst));
        rig.user_says("hello").await;
        assert!(rig.api.delivered().is_empty(), "{platform:?}");
        assert_eq!(rig.outbox_waiting(), 1, "{platform:?}");

        down.store(false, Ordering::SeqCst);
        rig.flush_outbox().await;
        rig.flush_outbox().await;
        assert_eq!(rig.api.delivered(), ["reply from agent"], "{platform:?}");
        assert_eq!(rig.outbox_waiting(), 0, "{platform:?}");
    }
}

#[tokio::test]
async fn a_long_reply_arrives_whole_in_ordered_parts() {
    for platform in BOTH {
        let long = long_reply();
        let rig = Rig::start(platform, plan(vec![Planned::Final(long.clone())])).await;
        rig.user_says("everything please").await;
        let parts = rig.api.delivered();
        assert!(parts.len() >= 3, "{platform:?}: {} parts", parts.len());
        for part in &parts {
            assert!(part.chars().count() <= rig.max_len, "{platform:?}");
        }
        assert_eq!(squeeze(&parts.join("\n")), squeeze(&long), "{platform:?}");
    }
}

/// A part in the middle is refused once: the parts before it are not sent
/// again, the rest follow in order.
#[tokio::test]
async fn a_reply_refused_halfway_resumes_at_the_part_that_failed() {
    for platform in BOTH {
        let long = long_reply();
        let rig = Rig::start(platform, plan(vec![Planned::Final(long.clone())])).await;
        let mut posts = 0;
        rig.api.refuse_when(move |_| {
            posts += 1;
            posts == 2
        });
        rig.user_says("everything please").await;
        assert_eq!(
            rig.api.delivered().len(),
            1,
            "{platform:?}: stops at the failure"
        );
        assert!(rig.outbox_waiting() >= 1, "{platform:?}");

        for _ in 0..6 {
            rig.flush_outbox().await;
        }
        let parts = rig.api.delivered();
        assert_eq!(squeeze(&parts.join("\n")), squeeze(&long), "{platform:?}");
        assert_eq!(rig.outbox_waiting(), 0, "{platform:?}");
    }
}

#[tokio::test]
async fn text_sent_by_the_tool_and_a_different_final_reply_both_arrive() {
    for platform in BOTH {
        let rig = Rig::start(
            platform,
            plan(vec![
                Planned::Send("a first bubble".into()),
                Planned::Final("the rest of the answer".into()),
            ]),
        )
        .await;
        rig.user_says("go").await;
        assert_eq!(
            rig.api.delivered(),
            ["a first bubble", "the rest of the answer"],
            "{platform:?}"
        );
    }
}

/// The final reply repeats what `send_message` already put in the chat.
#[tokio::test]
async fn an_answer_already_sent_by_the_tool_is_not_sent_twice() {
    for platform in BOTH {
        let rig = Rig::start(
            platform,
            plan(vec![
                Planned::Send("the whole answer".into()),
                Planned::Final("the whole answer".into()),
            ]),
        )
        .await;
        rig.user_says("go").await;
        assert_eq!(rig.api.delivered(), ["the whole answer"], "{platform:?}");
    }
}

/// `send_message` text the platform refuses is queued and arrives once.
#[tokio::test]
async fn refused_tool_text_is_queued_and_arrives_once() {
    for platform in BOTH {
        let rig = Rig::start(
            platform,
            plan(vec![
                Planned::Send("a first bubble".into()),
                Planned::Final("the rest of the answer".into()),
            ]),
        )
        .await;
        let mut refused = false;
        rig.api.refuse_when(move |text| {
            let now = text == "a first bubble" && !refused;
            refused |= now;
            now
        });
        rig.user_says("go").await;
        for _ in 0..3 {
            rig.flush_outbox().await;
        }
        let mut delivered = rig.api.delivered();
        delivered.sort();
        assert_eq!(
            delivered,
            ["a first bubble", "the rest of the answer"],
            "{platform:?}"
        );
        assert_eq!(rig.outbox_waiting(), 0, "{platform:?}");
    }
}
