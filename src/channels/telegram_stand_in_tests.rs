//! The real Telegram adapter and dispatcher against a local stand-in for the
//! Bot API.
//!
//! The channel contract tests replace the adapter with a recorder, so the
//! code that talks to Telegram (the update dispatcher, `sendMessage` with its
//! Markdown fallback, splitting, the streaming edits) never ran in a test.
//! Here a small HTTP server answers the Bot API methods the bot uses, hands
//! out updates through `getUpdates`, records every call and can refuse calls
//! the way Telegram does (400, 429).

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use super::*;
use crate::channels::contract_tests::{scripted_state, Planned, Script, ScriptedState};
use crate::channels::inbound::queued_ack_text;

const CHAT: i64 = 4242;

/// Decides whether a call is refused: `Some((http status, body))`.
type Refusal = Box<dyn FnMut(&str, &Value) -> Option<(u16, Value)> + Send>;

#[derive(Clone)]
struct FakeTelegram {
    base: String,
    /// Every call except `getUpdates`, refused ones included.
    calls: Arc<Mutex<Vec<(String, Value)>>>,
    /// Texts of the `sendMessage` calls that were accepted.
    delivered: Arc<Mutex<Vec<String>>>,
    updates: Arc<Mutex<Vec<Value>>>,
    refuse: Arc<Mutex<Option<Refusal>>>,
    next_message_id: Arc<AtomicI64>,
    next_update_id: Arc<AtomicI64>,
}

fn bot_message(id: i64, chat_id: i64, text: &str) -> Value {
    json!({
        "message_id": id,
        "date": chrono::Utc::now().timestamp(),
        "chat": {"id": chat_id, "type": "private", "first_name": "Alice"},
        "from": {"id": 999, "is_bot": true, "first_name": "Claw", "username": "clawbot"},
        "text": text,
    })
}

impl FakeTelegram {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake = FakeTelegram {
            base: format!("http://{}", listener.local_addr().unwrap()),
            calls: Default::default(),
            delivered: Default::default(),
            updates: Default::default(),
            refuse: Default::default(),
            next_message_id: Arc::new(AtomicI64::new(1000)),
            next_update_id: Arc::new(AtomicI64::new(1)),
        };
        let handler = {
            let fake = fake.clone();
            move |axum::extract::Path((_bot, method)): axum::extract::Path<(String, String)>,
                  body: axum::body::Bytes| {
                let fake = fake.clone();
                async move { fake.answer(&method, &body).await }
            }
        };
        let app = axum::Router::new().route("/:bot/:method", axum::routing::any(handler));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        fake
    }

    async fn answer(
        &self,
        method: &str,
        body: &[u8],
    ) -> (axum::http::StatusCode, axum::Json<Value>) {
        let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let ok = |result: Value| {
            (
                axum::http::StatusCode::OK,
                axum::Json(json!({"ok": true, "result": result})),
            )
        };
        if method.eq_ignore_ascii_case("getUpdates") {
            let offset = body.get("offset").and_then(Value::as_i64).unwrap_or(0);
            for _ in 0..10 {
                let pending: Vec<Value> = {
                    let mut updates = self.updates.lock().unwrap();
                    updates.retain(|u| u["update_id"].as_i64().unwrap_or(0) >= offset);
                    updates.clone()
                };
                if !pending.is_empty() {
                    return ok(Value::Array(pending));
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            return ok(json!([]));
        }
        self.calls
            .lock()
            .unwrap()
            .push((method.to_string(), body.clone()));
        let refusal = self
            .refuse
            .lock()
            .unwrap()
            .as_mut()
            .and_then(|refuse| refuse(method, &body));
        if let Some((status, response)) = refusal {
            return (
                axum::http::StatusCode::from_u16(status).unwrap(),
                axum::Json(response),
            );
        }
        let chat_id = body.get("chat_id").and_then(Value::as_i64).unwrap_or(CHAT);
        let text = body.get("text").and_then(Value::as_str).unwrap_or("");
        match method.to_ascii_lowercase().as_str() {
            "getme" => ok(json!({
                "id": 999, "is_bot": true, "first_name": "Claw", "username": "clawbot",
                "can_join_groups": true, "can_read_all_group_messages": true,
                "supports_inline_queries": false, "can_connect_to_business": false,
                "has_main_web_app": false,
            })),
            "sendmessage" => {
                self.delivered.lock().unwrap().push(text.to_string());
                let id = self.next_message_id.fetch_add(1, Ordering::SeqCst);
                ok(bot_message(id, chat_id, text))
            }
            "editmessagetext" => {
                let id = body.get("message_id").and_then(Value::as_i64).unwrap_or(0);
                ok(bot_message(id, chat_id, text))
            }
            _ => ok(json!(true)),
        }
    }

    /// A private text message from the user arrives.
    fn user_says(&self, text: &str) {
        let update_id = self.next_update_id.fetch_add(1, Ordering::SeqCst);
        self.updates.lock().unwrap().push(json!({
            "update_id": update_id,
            "message": {
                "message_id": update_id + 500,
                // The channel drops messages older than its own start.
                "date": chrono::Utc::now().timestamp() + 2,
                "chat": {"id": CHAT, "type": "private", "first_name": "Alice"},
                "from": {"id": CHAT, "is_bot": false, "first_name": "Alice", "username": "alice"},
                "text": text,
            }
        }));
    }

    fn refuse_when(
        &self,
        refuse: impl FnMut(&str, &Value) -> Option<(u16, Value)> + Send + 'static,
    ) {
        *self.refuse.lock().unwrap() = Some(Box::new(refuse));
    }

    fn delivered(&self) -> Vec<String> {
        self.delivered.lock().unwrap().clone()
    }

    fn calls_of(&self, method: &str) -> Vec<Value> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| m.eq_ignore_ascii_case(method))
            .map(|(_, body)| body.clone())
            .collect()
    }
}

fn bad_request(description: &str) -> (u16, Value) {
    (
        400,
        json!({"ok": false, "error_code": 400, "description": format!("Bad Request: {description}")}),
    )
}

/// A running bot: stand-in API, real adapter, real dispatcher, scripted model.
struct Rig {
    api: FakeTelegram,
    scripted: ScriptedState,
    bot_task: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.bot_task.abort();
    }
}

impl Rig {
    async fn start(script: Script, streaming: bool) -> Rig {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let api = FakeTelegram::start().await;
        let dir = tempfile::tempdir().unwrap();
        // A unique channel name keeps the process-wide duplicate and
        // start-time guards of parallel tests apart.
        let channel = format!(
            "telegram.standin{}-{}",
            NEXT.fetch_add(1, Ordering::SeqCst),
            uuid::Uuid::new_v4().simple()
        );
        let mut cfg = crate::config::Config::test_defaults();
        cfg.telegram_bot_token = String::new();
        cfg.data_dir = dir.path().to_string_lossy().to_string();
        cfg.working_dir = dir.path().join("tmp").to_string_lossy().to_string();
        cfg.working_dir_isolation = crate::config::WorkingDirIsolation::Shared;

        let bot = Bot::new("123456:STANDIN").set_api_url(api.base.parse().unwrap());
        let mut tg_cfg: TelegramChannelConfig = serde_json::from_value(json!({})).unwrap();
        tg_cfg.streaming.enabled = streaming;
        tg_cfg.streaming.edit_interval_ms = 1;
        let adapter = Arc::new(TelegramAdapter::new(
            channel.clone(),
            bot.clone(),
            tg_cfg.clone(),
        ));
        let scripted = scripted_state(&cfg, adapter, script);
        let ctx = TelegramRuntimeContext {
            channel_name: channel,
            bot_username: "clawbot".into(),
            bot_user_id: Some(999),
            allowed_groups: Vec::new(),
            allowed_user_ids: Vec::new(),
            model: None,
            streaming: tg_cfg.streaming.clone(),
            topic_routing_enabled: false,
        };
        let state = scripted.state.clone();
        let bot_task = tokio::spawn(async move {
            let _ = start_telegram_bot(state, bot, ctx).await;
        });
        Rig {
            api,
            scripted,
            bot_task,
            _dir: dir,
        }
    }

    /// Poll until `done()`; fail with `what` and the calls seen after 15 s.
    async fn until(&self, what: &str, mut done: impl FnMut(&Rig) -> bool) {
        for _ in 0..600 {
            if done(self) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "timed out waiting for: {what}\ndelivered: {:#?}\ncalls: {:#?}",
            self.api.delivered(),
            self.api.calls.lock().unwrap()
        );
    }

    fn delivered_count(&self, text: &str) -> usize {
        self.api.delivered().iter().filter(|t| *t == text).count()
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

#[tokio::test]
async fn a_message_is_answered_through_the_real_adapter() {
    let rig = Rig::start(Script::Reply, false).await;
    rig.api.user_says("hello");
    rig.until("the reply", |r| r.delivered_count("reply from agent") == 1)
        .await;
    let sent = rig.api.calls_of("sendMessage");
    assert_eq!(sent[0]["chat_id"], json!(CHAT));
}

/// 1.8.3: the dispatcher handed over one update per chat at a time, so a
/// message sent during a turn was only looked at after the turn.
#[tokio::test]
async fn a_message_during_a_running_turn_is_acknowledged_at_once() {
    let rig = Rig::start(Script::GatedReply, false).await;
    rig.api.user_says("first");
    rig.until("the first turn to reach the model", |r| {
        r.scripted.seen.lock().unwrap().len() == 1
    })
    .await;

    rig.api.user_says("second");
    rig.until("the queued notice while the turn still runs", |r| {
        r.delivered_count(queued_ack_text(false)) == 1
    })
    .await;
    assert_eq!(
        rig.delivered_count("reply 1"),
        0,
        "the first turn is still running"
    );

    // The second message is folded into the running turn: the model is told
    // its first reply was not shown and writes one reply for both.
    rig.scripted.gate.add_permits(4);
    rig.until("the answer that covers both", |r| {
        r.delivered_count("reply 2") == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        rig.api.delivered(),
        [queued_ack_text(false), "reply 2"],
        "the notice first, then one answer"
    );
}

/// 1.8.3: `/stop` reached the pipeline only after the turn it should stop,
/// and the stopped turn then added its own "aborted" line.
#[tokio::test]
async fn stop_ends_a_running_turn_and_is_answered_once() {
    let rig = Rig::start(Script::GatedReply, false).await;
    rig.api.user_says("a long task");
    rig.until("the turn to reach the model", |r| {
        r.scripted.seen.lock().unwrap().len() == 1
    })
    .await;

    rig.api.user_says("/stop");
    rig.until("the stop reply", |r| !r.api.delivered().is_empty())
        .await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let delivered = rig.api.delivered();
    assert_eq!(delivered.len(), 1, "one reply to /stop: {delivered:?}");
    assert!(
        !delivered[0].contains(microclaw::engine::run_control::STOPPED_TEXT),
        "{delivered:?}"
    );
    assert_eq!(
        rig.delivered_count("reply 1"),
        0,
        "the stopped turn sends nothing"
    );
}

/// 1.8.3: a `sendMessage` Telegram refused was recorded as delivered.
#[tokio::test]
async fn a_refused_reply_is_queued_and_delivered_once_when_telegram_recovers() {
    let rig = Rig::start(Script::Reply, false).await;
    let down = Arc::new(AtomicBool::new(true));
    let flag = down.clone();
    rig.api.refuse_when(move |method, _| {
        // Not a 5xx: teloxide sleeps ten seconds on each of those.
        (flag.load(Ordering::SeqCst) && method.eq_ignore_ascii_case("sendMessage"))
            .then(|| bad_request("chat not found"))
    });
    rig.api.user_says("hello");
    rig.until("the reply to land in the outbox", |r| {
        r.outbox_waiting() == 1
    })
    .await;
    assert!(rig.api.delivered().is_empty());

    down.store(false, Ordering::SeqCst);
    rig.flush_outbox().await;
    assert_eq!(rig.delivered_count("reply from agent"), 1);
    assert_eq!(rig.outbox_waiting(), 0);
    rig.flush_outbox().await;
    assert_eq!(rig.delivered_count("reply from agent"), 1, "not sent again");
}

#[tokio::test]
async fn a_reply_longer_than_one_message_arrives_in_parts() {
    let line = "a line of the long answer that the bot writes\n";
    let long: String = line.repeat(4096 * 2 / line.len() + 20);
    let rig = Rig::start(plan(vec![Planned::Final(long.clone())]), false).await;
    rig.api.user_says("tell me everything");
    let squeeze = |t: &str| t.split_whitespace().collect::<String>();
    let want = squeeze(&long);
    rig.until("every part", |r| {
        squeeze(&r.api.delivered().join("\n")) == want
    })
    .await;
    let parts = rig.api.delivered();
    assert!(parts.len() >= 3, "{} parts", parts.len());
    for part in &parts {
        assert!(part.encode_utf16().count() <= TELEGRAM_MAX_LEN);
    }
}

/// A rate limit (429) on the reply must not lose it or send it twice.
#[tokio::test]
async fn a_rate_limited_reply_arrives_exactly_once() {
    let rig = Rig::start(Script::Reply, false).await;
    let mut refused = 0;
    rig.api.refuse_when(move |method, _| {
        if method.eq_ignore_ascii_case("sendMessage") && refused < 2 {
            refused += 1;
            return Some((
                429,
                json!({"ok": false, "error_code": 429,
                       "description": "Too Many Requests: retry after 1",
                       "parameters": {"retry_after": 1}}),
            ));
        }
        None
    });
    rig.api.user_says("hello");
    rig.until("the reply to arrive or to be queued", |r| {
        r.delivered_count("reply from agent") == 1 || r.outbox_waiting() == 1
    })
    .await;
    rig.flush_outbox().await;
    rig.flush_outbox().await;
    assert_eq!(rig.delivered_count("reply from agent"), 1);
    assert_eq!(rig.outbox_waiting(), 0);
}

/// `send_message` text, then a different final text: both arrive, in order.
#[tokio::test]
async fn text_sent_by_the_tool_and_a_different_final_reply_both_arrive() {
    let rig = Rig::start(
        plan(vec![
            Planned::Send("a first bubble".into()),
            Planned::Final("the rest of the answer".into()),
        ]),
        false,
    )
    .await;
    rig.api.user_says("go");
    rig.until("both messages", |r| r.api.delivered().len() == 2)
        .await;
    assert_eq!(
        rig.api.delivered(),
        ["a first bubble", "the rest of the answer"]
    );
}

#[tokio::test]
async fn a_streamed_reply_ends_as_one_edited_message() {
    let rig = Rig::start(Script::Reply, true).await;
    rig.api.user_says("hello");
    rig.until("the final edit", |r| {
        r.api
            .calls_of("editMessageText")
            .iter()
            .any(|body| body["text"] == json!("reply from agent"))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        rig.delivered_count("reply from agent"),
        0,
        "the reply is the edited placeholder, not a second message"
    );
    assert!(rig.api.calls_of("deleteMessage").is_empty());
}

/// 1.8.3: a failed last edit left the placeholder and counted as delivered.
#[tokio::test]
async fn a_streamed_reply_whose_last_edit_fails_is_sent_the_regular_way() {
    let rig = Rig::start(Script::Reply, true).await;
    rig.api.refuse_when(|method, _| {
        method
            .eq_ignore_ascii_case("editMessageText")
            .then(|| bad_request("can't parse entities"))
    });
    rig.api.user_says("hello");
    rig.until("the reply as a regular message", |r| {
        r.delivered_count("reply from agent") == 1
    })
    .await;
    assert_eq!(
        rig.api.calls_of("deleteMessage").len(),
        1,
        "the placeholder is removed"
    );
}

#[tokio::test]
async fn a_streamed_reply_too_long_for_one_message_is_sent_in_parts() {
    let line = "a line of the long streamed answer from the bot\n";
    let long: String = line.repeat(4096 / line.len() + 30);
    let rig = Rig::start(plan(vec![Planned::Final(long.clone())]), true).await;
    rig.api.user_says("tell me everything");
    let squeeze = |t: &str| t.split_whitespace().collect::<String>();
    let want = squeeze(&long);
    rig.until("the whole reply in regular messages", |r| {
        let parts: Vec<String> = r
            .api
            .delivered()
            .into_iter()
            .filter(|t| t.contains("long streamed answer"))
            .collect();
        squeeze(&parts.join("\n")) == want
    })
    .await;
    assert_eq!(rig.api.calls_of("deleteMessage").len(), 1);
}

/// An edit Telegram answers with "message is not modified" is a success.
#[tokio::test]
async fn an_unchanged_last_edit_is_not_treated_as_a_failure() {
    let rig = Rig::start(Script::Reply, true).await;
    rig.api.refuse_when(|method, body| {
        (method.eq_ignore_ascii_case("editMessageText") && body["text"] == json!("reply from agent"))
            .then(|| bad_request("message is not modified: specified new message content and reply markup are exactly the same as a current content and reply markup of the message"))
    });
    rig.api.user_says("hello");
    rig.until("the final edit attempt", |r| {
        !r.api.calls_of("editMessageText").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(rig.api.calls_of("deleteMessage").is_empty());
    assert_eq!(rig.delivered_count("reply from agent"), 0, "no second copy");
}
