//! Whole runs of setup against local stand-ins for the model provider and
//! the Telegram API: scripted answers in, files on disk out.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::term::scripted;
use super::*;

const GOOD_KEY: &str = "sk-live-0123456789abcdef";
const GOOD_TOKEN: &str = "424242:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// A Discord bot that is new: Message Content intent off, in no server.
const NEW_DISCORD_TOKEN: &str = "discord-token-of-a-new-bot";
/// A Discord bot that is ready: intent on, in one server.
const READY_DISCORD_TOKEN: &str = "discord-token-of-a-ready-bot";
const DISCORD_OWNER: &str = "112233445566778899";

#[derive(Clone, Default)]
struct Calls {
    updates: Arc<AtomicUsize>,
    chats: Arc<AtomicUsize>,
}

/// A local server that answers like an OpenAI-compatible provider and like
/// the Telegram Bot API.
struct Stand {
    addr: SocketAddr,
    calls: Calls,
}

impl Stand {
    fn start() -> Self {
        let calls = Calls::default();
        let state = calls.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let app = Router::new()
                    .route("/v1/chat/completions", post(chat))
                    .route("/bot:token/:method", get(telegram))
                    .route("/users/@me", get(discord_me))
                    .route("/users/@me/guilds", get(discord_guilds))
                    .route("/users/:id", get(discord_user))
                    .route("/applications/@me", get(discord_app))
                    .route("/auth.test", post(slack_auth_test))
                    .route("/apps.connections.open", post(slack_connections_open))
                    .with_state(state);
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(listener.local_addr().unwrap()).unwrap();
                axum::serve(listener, app).await.unwrap();
            });
        });
        Self {
            addr: rx.recv().unwrap(),
            calls,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

async fn chat(
    State(calls): State<Calls>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    calls.chats.fetch_add(1, Ordering::SeqCst);
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if auth != format!("Bearer {GOOD_KEY}") {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": {"message": "Incorrect API key provided"}})),
        );
    }
    if body["model"] == "no-such-model" {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"message": "The model `no-such-model` does not exist"}})),
        );
    }
    (
        StatusCode::OK,
        Json(json!({"choices": [{"message": {"role": "assistant", "content": "hi"}}]})),
    )
}

async fn telegram(
    State(calls): State<Calls>,
    UrlPath((token, method)): UrlPath<(String, String)>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Json<Value> {
    if token != GOOD_TOKEN {
        return Json(json!({"ok": false, "description": "Unauthorized"}));
    }
    match method.as_str() {
        "getMe" => Json(json!({"ok": true, "result": {"id": 424242, "username": "claw_test_bot"}})),
        "getUpdates" => {
            let n = calls.updates.fetch_add(1, Ordering::SeqCst);
            let offset: i64 = query
                .get("offset")
                .and_then(|o| o.parse().ok())
                .unwrap_or(0);
            // An old message waits in the queue; the owner writes after
            // setup starts listening (third poll).
            let old = json!({"update_id": 10, "message": {
                "chat": {"id": 1, "type": "private"},
                "from": {"id": 1, "first_name": "Stranger", "is_bot": false}, "text": "old"}});
            let group = json!({"update_id": 11, "message": {
                "chat": {"id": -5, "type": "group"},
                "from": {"id": 2, "first_name": "Groupie", "is_bot": false}, "text": "hey"}});
            let owner = json!({"update_id": 12, "message": {
                "chat": {"id": 777, "type": "private"},
                "from": {"id": 777, "first_name": "Ada", "last_name": "L", "username": "ada", "is_bot": false},
                "text": "hello"}});
            let result = if offset == -1 {
                vec![old]
            } else if n < 2 {
                vec![]
            } else {
                [group, owner]
                    .into_iter()
                    .filter(|u| u["update_id"].as_i64().unwrap() >= offset)
                    .collect()
            };
            Json(json!({"ok": true, "result": result}))
        }
        _ => Json(json!({"ok": false, "description": "unknown method"})),
    }
}

/// The Discord token of the request, when it is one the stand-in knows.
fn discord_token(headers: &HeaderMap) -> Result<&'static str, (StatusCode, Json<Value>)> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    [NEW_DISCORD_TOKEN, READY_DISCORD_TOKEN]
        .into_iter()
        .find(|token| auth == format!("Bot {token}"))
        .ok_or((
            StatusCode::UNAUTHORIZED,
            Json(json!({"message": "401: Unauthorized", "code": 0})),
        ))
}

type DiscordReply = Result<Json<Value>, (StatusCode, Json<Value>)>;

/// A Slack bot token with every scope the bot needs.
const SLACK_BOT_TOKEN: &str = "xoxb-full-scopes";
/// A Slack bot token that can only post.
const THIN_SLACK_BOT_TOKEN: &str = "xoxb-thin-scopes";
const SLACK_APP_TOKEN: &str = "xapp-good";

fn bearer(headers: &HeaderMap) -> String {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_string()
}

async fn slack_auth_test(headers: HeaderMap) -> ([(&'static str, &'static str); 1], Json<Value>) {
    let scopes = match bearer(&headers).as_str() {
        SLACK_BOT_TOKEN => {
            "chat:write,app_mentions:read,files:write,files:read,channels:history,groups:history,mpim:history,im:history"
        }
        THIN_SLACK_BOT_TOKEN => "chat:write",
        _ => {
            return (
                [("x-oauth-scopes", "")],
                Json(json!({"ok": false, "error": "invalid_auth"})),
            )
        }
    };
    (
        [("x-oauth-scopes", scopes)],
        Json(json!({"ok": true, "user": "clawbot", "team": "Test Team"})),
    )
}

async fn slack_connections_open(headers: HeaderMap) -> Json<Value> {
    let token = bearer(&headers);
    Json(if token == SLACK_APP_TOKEN {
        json!({"ok": true, "url": "wss://example.invalid/link"})
    } else if token.starts_with("xoxb-") {
        json!({"ok": false, "error": "not_allowed_token_type"})
    } else {
        json!({"ok": false, "error": "invalid_auth"})
    })
}

async fn discord_me(headers: HeaderMap) -> DiscordReply {
    discord_token(&headers)?;
    Ok(Json(json!({"id": "900", "username": "ClawTestBot"})))
}

async fn discord_app(headers: HeaderMap) -> DiscordReply {
    let ready = discord_token(&headers)? == READY_DISCORD_TOKEN;
    let flags: u64 = if ready { 1 << 19 } else { 0 };
    Ok(Json(json!({"id": "900100200300", "flags": flags})))
}

async fn discord_guilds(headers: HeaderMap) -> DiscordReply {
    let ready = discord_token(&headers)? == READY_DISCORD_TOKEN;
    Ok(Json(if ready {
        json!([{"id": "1", "name": "home"}])
    } else {
        json!([])
    }))
}

async fn discord_user(headers: HeaderMap, UrlPath(id): UrlPath<String>) -> DiscordReply {
    discord_token(&headers)?;
    if id == DISCORD_OWNER {
        Ok(Json(
            json!({"id": id, "username": "ada", "global_name": "Ada L"}),
        ))
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(json!({"message": "Unknown User", "code": 10013})),
        ))
    }
}

fn no_env(_: &str) -> Option<String> {
    None
}

fn world<'a>(stand: &Stand, check: flow::ModelCheck<'a>) -> World<'a> {
    World {
        endpoints: verify::Endpoints {
            telegram: stand.url(),
            discord: stand.url(),
            slack: stand.url(),
        },
        env: &no_env,
        logins: false,
        verify: true,
        model_check: check,
        cwd: std::env::temp_dir(),
        agents: Vec::new(),
        is_new: false,
        claim_wait: Duration::from_secs(20),
    }
}

fn options_in(dir: &Path) -> SetupOptions {
    SetupOptions {
        data_dir: Some(dir.join("data").to_string_lossy().to_string()),
        lang: Some("en".into()),
        ..SetupOptions::default()
    }
}

fn out<R: std::io::BufRead>(ui: term::LineUi<R, Vec<u8>>) -> String {
    String::from_utf8(ui.into_output()).unwrap()
}

/// The model check the tests use: the real one, pointed at the stand-in
/// through the draft's base URL.
fn checked(draft: &Draft) -> Result<String, String> {
    flow::live_model_check(draft)
}

#[test]
fn first_run_with_custom_provider_telegram_and_owner_claim() {
    let stand = Stand::start();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    let mut world = world(&stand, &checked);
    let script = [
        "",                             // quick start
        "custom",                       // provider (by name)
        "sk-wrong-000000000000",        // key that the provider refuses
        &format!("{}/v1", stand.url()), // base URL
        "test-model",                   // model
        "1",                            // failure menu: enter the key again
        GOOD_KEY,                       // key
        "",                             // base URL kept
        "",                             // model kept
        "1,2",                          // web + telegram
        GOOD_TOKEN,                     // bot token
        "",                             // "Make Ada the owner?" yes
        "",                             // review: save and finish
        "3",                            // what next: not now
    ]
    .join("\n")
        + "\n";
    let mut ui = scripted(&script);
    let result = setup_with(&mut ui, &options_in(dir.path()), &path, &mut world);
    let text = out(ui);
    let result = result.unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert_eq!(
        result,
        SetupResult {
            saved: true,
            after: After::Nothing,
            cancelled: false,
        },
        "{text}"
    );

    assert!(text.contains("Incorrect API key provided"), "{text}");
    assert!(text.contains("test-model answered."), "{text}");
    assert!(
        text.contains("Telegram accepted the credentials: @claw_test_bot"),
        "{text}"
    );
    assert!(
        text.contains("Make Ada L (@ada, id 777) the owner?"),
        "{text}"
    );
    assert!(text.contains("https://t.me/claw_test_bot"), "{text}");
    assert!(text.contains("helloworld"), "{text}");
    assert!(!text.contains(GOOD_KEY), "the key is never echoed:\n{text}");
    assert!(
        !text.contains(GOOD_TOKEN),
        "the token is never echoed:\n{text}"
    );
    assert!(
        !text.contains("Stranger"),
        "an old message is not the owner:\n{text}"
    );

    let config = Config::load_from_path(&path).unwrap();
    assert_eq!(config.llm_provider, "custom");
    assert_eq!(config.api_key, GOOD_KEY);
    assert_eq!(config.model, "test-model");
    assert_eq!(
        config.llm_base_url.as_deref(),
        Some(format!("{}/v1", stand.url()).as_str())
    );
    assert!(config.channel_enabled("web"));
    assert!(config.channel_enabled("telegram"));
    assert_eq!(config.operators_for("telegram"), Some(vec!["777".into()]));
    let file = std::fs::read_to_string(&path).unwrap();
    assert!(file.contains("bot_username: claw_test_bot"), "{file}");
    assert!(file.lines().count() < 40, "{file}");

    // The personality is left for the first chat.
    assert!(onboarding::pending(
        &dir.path().join("data").to_string_lossy()
    ));
    assert!(text.contains("In your first private chat"), "{text}");
    assert!(stand.calls.chats.load(Ordering::SeqCst) >= 2);
}

#[test]
fn editing_changes_one_thing_and_keeps_the_rest() {
    let stand = Stand::start();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    let data = dir.path().join("data");
    std::fs::write(
        &path,
        format!(
            "version: 1\n# hand-written note\nllm_provider: custom\napi_key: {GOOD_KEY}\n\
             llm_base_url: {}/v1\nmodel: test-model\nmax_tokens: 2048\ndata_dir: {}\n\
             channels:\n  web:\n    enabled: true\n",
            stand.url(),
            data.display()
        ),
    )
    .unwrap();
    let mut world = world(&stand, &checked);

    // Nothing touched: the review's default is "finish", and the file stays.
    let before = std::fs::read_to_string(&path).unwrap();
    let mut ui = scripted("\n");
    let result = setup_with(&mut ui, &SetupOptions::default(), &path, &mut world).unwrap();
    let text = out(ui);
    assert!(!result.saved, "{text}");
    assert!(text.contains("Nothing changed."), "{text}");
    assert!(text.contains("Finish (nothing changed)"), "{text}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    assert!(!dir.path().join("microclaw.config.backups").exists());

    // Model section: keep provider, keep key, keep URL, a model that does
    // not exist is refused by the provider, pick another, then save.
    let script = [
        "1",             // review: Model
        "",              // keep custom
        "",              // key: Enter keeps it
        "",              // base URL kept
        "no-such-model", // model
        "2",             // failure menu: choose another model
        "better-model",  // model
        "",              // review: save
        "",              // what next: nothing
    ]
    .join("\n")
        + "\n";
    let mut ui = scripted(&script);
    let result = setup_with(&mut ui, &SetupOptions::default(), &path, &mut world);
    let text = out(ui);
    let result = result.unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert!(result.saved, "{text}");
    assert!(text.contains("does not exist"), "{text}");
    assert!(text.contains("Previous version kept at"), "{text}");
    let file = std::fs::read_to_string(&path).unwrap();
    assert!(file.contains("# hand-written note"), "{file}");
    assert!(file.contains("max_tokens: 2048"), "{file}");
    assert!(file.contains("model: better-model"), "{file}");
    assert!(file.contains(GOOD_KEY), "{file}");
    assert!(dir.path().join("microclaw.config.backups").is_dir());
    // An edit does not start the first-chat questions on its own.
    assert!(!onboarding::pending(&data.to_string_lossy()));
}

#[test]
fn unattended_run_from_flags() {
    let stand = Stand::start();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    let mut world = world(&stand, &checked);
    let key_var = "MICROCLAW_SETUP_TEST_KEY_A";
    let token_var = "MICROCLAW_SETUP_TEST_TOKEN_A";
    let password_var = "MICROCLAW_SETUP_TEST_PASSWORD_A";
    std::env::set_var(key_var, GOOD_KEY);
    std::env::set_var(token_var, GOOD_TOKEN);
    std::env::set_var(password_var, "correct horse battery");
    let options = SetupOptions {
        yes: true,
        provider: Some("custom".into()),
        api_key_env: Some(key_var.into()),
        base_url: Some(format!("{}/v1", stand.url())),
        model: Some("test-model".into()),
        telegram_token_env: Some(token_var.into()),
        operators: vec!["telegram=777".into(), "telegram=778".into()],
        web_password_env: Some(password_var.into()),
        persona: Some("warm".into()),
        ..options_in(dir.path())
    };
    let mut ui = scripted("");
    let result = setup_with(&mut ui, &options, &path, &mut world).unwrap();
    assert!(result.saved);
    assert_eq!(out(ui), "", "no question is asked with --yes");

    let config = Config::load_from_path(&path).unwrap();
    assert_eq!(config.model, "test-model");
    assert_eq!(
        config.operators_for("telegram"),
        Some(vec!["777".into(), "778".into()])
    );
    let data = dir.path().join("data");
    let soul = std::fs::read_to_string(data.join("SOUL.md")).unwrap();
    assert!(soul.contains("warm and patient"), "{soul}");
    assert!(!onboarding::pending(&data.to_string_lossy()));
    let db = crate::db::Database::new(&config.runtime_data_dir()).unwrap();
    let hash = db
        .get_auth_password_hash()
        .unwrap()
        .expect("password stored");
    assert!(hash.len() > 20);
    assert!(!crate::web::is_default_password_hash(&hash));
    assert!(!std::fs::read_to_string(&path)
        .unwrap()
        .contains("correct horse"));
}

#[test]
fn unattended_run_reports_what_is_missing_and_writes_nothing() {
    let stand = Stand::start();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    let mut world = world(&stand, &checked);
    let mut options = SetupOptions {
        yes: true,
        ..options_in(dir.path())
    };

    let error = setup_with(&mut scripted(""), &options, &path, &mut world).unwrap_err();
    assert!(error.to_string().contains("No model provider"), "{error}");

    options.provider = Some("openai".into());
    let error = setup_with(&mut scripted(""), &options, &path, &mut world).unwrap_err();
    assert!(error.to_string().contains("no API key"), "{error}");

    options.provider = Some("nonsense".into());
    let error = setup_with(&mut scripted(""), &options, &path, &mut world).unwrap_err();
    assert!(error.to_string().contains("Unknown provider"), "{error}");

    // A key the provider refuses stops the run unless --no-verify.
    let key_var = "MICROCLAW_SETUP_TEST_KEY_B";
    std::env::set_var(key_var, "sk-refused-0000000000");
    options.provider = Some("custom".into());
    options.api_key_env = Some(key_var.into());
    options.base_url = Some(format!("{}/v1", stand.url()));
    let error = setup_with(&mut scripted(""), &options, &path, &mut world).unwrap_err();
    assert!(error.to_string().contains("Incorrect API key"), "{error}");
    assert!(!path.exists());

    world.verify = false;
    assert!(
        setup_with(&mut scripted(""), &options, &path, &mut world)
            .unwrap()
            .saved
    );
    assert!(path.exists());
}

#[test]
fn a_file_setup_cannot_read_is_left_alone() {
    let stand = Stand::start();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    let mut world = world(&stand, &checked);
    for (content, expect) in [
        ("llm_provider: openai\napi_key: k\n", "upgrade --migrate"),
        ("version: 1\nllm_provider: [unclosed\n", "not valid YAML"),
        ("version: 1\nno_such_setting: 1\n", "no_such_setting"),
    ] {
        std::fs::write(&path, content).unwrap();
        let error = setup_with(
            &mut scripted("\n\n\n"),
            &SetupOptions::default(),
            &path,
            &mut world,
        )
        .unwrap_err();
        assert!(error.to_string().contains(expect), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
    }
}

#[test]
fn cancelling_saves_nothing() {
    let stand = Stand::start();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    let mut world = world(&stand, &checked);
    // The input ends in the middle of the model step.
    let mut ui = scripted("\ncustom\n");
    let result = setup_with(&mut ui, &options_in(dir.path()), &path, &mut world).unwrap();
    assert!(!result.saved);
    assert!(out(ui).contains("nothing was saved"));
    assert!(!path.exists());
    assert!(!dir.path().join("data").exists());
}

#[test]
fn chinese_prompts_when_chosen_at_the_start() {
    let stand = Stand::start();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    let mut world = world(&stand, &checked);
    world.verify = false;
    let options = SetupOptions {
        lang: None,
        ..options_in(dir.path())
    };
    // language 2 = 中文; quick start; ollama; URL; model; web only; save; later.
    let mut ui = scripted("2\n\nollama\n\n\n\n\n3\n");
    let result = setup_with(&mut ui, &options, &path, &mut world);
    let text = out(ui);
    assert!(
        result.unwrap_or_else(|e| panic!("{e}\n{text}")).saved,
        "{text}"
    );
    assert!(text.contains("Language / 语言"), "{text}");
    assert!(
        text.contains("机器人用哪个模型") || text.contains("模型服务商"),
        "{text}"
    );
    assert!(text.contains("已保存"), "{text}");
    let config = Config::load_from_path(&path).unwrap();
    assert_eq!(config.llm_provider, "ollama");
}

#[test]
fn telegram_checks_report_the_platform_reason() {
    let stand = Stand::start();
    let endpoints = verify::Endpoints {
        telegram: stand.url(),
        discord: stand.url(),
        slack: stand.url(),
    };
    assert_eq!(
        verify::telegram_me(&endpoints, GOOD_TOKEN).as_deref(),
        Ok("claw_test_bot")
    );
    assert_eq!(
        verify::telegram_me(&endpoints, "1:wrong").unwrap_err(),
        "Unauthorized"
    );
    assert_eq!(verify::telegram_next_offset(&endpoints, GOOD_TOKEN), Ok(11));
    let dead = verify::Endpoints {
        telegram: "http://127.0.0.1:9".into(),
        ..endpoints
    };
    let error = verify::telegram_me(&dead, GOOD_TOKEN).unwrap_err();
    assert!(!error.contains(GOOD_TOKEN), "{error}");
}

#[test]
fn discord_token_intent_invite_link_and_owner_lookup() {
    let stand = Stand::start();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    let mut world = world(&stand, &checked);
    let script = [
        "",                             // quick start
        "custom",                       // provider
        GOOD_KEY,                       // key
        &format!("{}/v1", stand.url()), // base URL
        "test-model",                   // model
        "3",                            // discord only
        "not-a-token",                  // refused
        "1",                            // enter it again
        NEW_DISCORD_TOKEN,              // accepted
        "12345",                        // an id Discord does not know
        DISCORD_OWNER,                  // the owner
        "",                             // review: save and finish
        "3",                            // what next: not now
    ]
    .join("\n")
        + "\n";
    let mut ui = scripted(&script);
    let result = setup_with(&mut ui, &options_in(dir.path()), &path, &mut world);
    let text = out(ui);
    let result = result.unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert!(result.saved, "{text}");

    assert!(
        text.contains("Discord refused the credentials: 401: Unauthorized"),
        "{text}"
    );
    assert!(
        text.contains("Discord accepted the credentials: ClawTestBot"),
        "{text}"
    );
    assert!(text.contains("Message Content Intent is off"), "{text}");
    assert!(
        text.contains("https://discord.com/oauth2/authorize?client_id=900100200300&scope=bot&permissions=274878024768"),
        "{text}"
    );
    assert!(
        text.contains("Discord knows no user with this id"),
        "{text}"
    );
    assert!(
        text.contains(&format!("Discord owner: Ada L ({DISCORD_OWNER})")),
        "{text}"
    );
    assert!(!text.contains(NEW_DISCORD_TOKEN), "{text}");

    let config = Config::load_from_path(&path).unwrap();
    assert_eq!(
        config.operators_for("discord"),
        Some(vec![DISCORD_OWNER.to_string()])
    );
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains(NEW_DISCORD_TOKEN), "{saved}");
    assert!(saved.contains("web_enabled: false"), "{saved}");
}

#[test]
fn a_ready_discord_bot_gets_no_warning() {
    let stand = Stand::start();
    let endpoints = verify::Endpoints {
        telegram: stand.url(),
        discord: stand.url(),
        slack: stand.url(),
    };
    let ready = verify::discord_app(&endpoints, READY_DISCORD_TOKEN).unwrap();
    assert!(ready.message_content && ready.in_a_server, "{ready:?}");
    let new = verify::discord_app(&endpoints, NEW_DISCORD_TOKEN).unwrap();
    assert!(!new.message_content && !new.in_a_server, "{new:?}");
    assert_eq!(
        verify::discord_app(&endpoints, "wrong").unwrap_err(),
        "401: Unauthorized"
    );
    assert_eq!(
        verify::discord_user(&endpoints, READY_DISCORD_TOKEN, DISCORD_OWNER),
        Ok(Some("Ada L".to_string()))
    );
    assert_eq!(
        verify::discord_user(&endpoints, READY_DISCORD_TOKEN, "1"),
        Ok(None)
    );
    // Unreachable Discord: the lookup fails, it does not say "no such user".
    let dead = verify::Endpoints {
        discord: "http://127.0.0.1:9".into(),
        ..endpoints
    };
    assert!(verify::discord_user(&dead, READY_DISCORD_TOKEN, DISCORD_OWNER).is_err());
}

#[test]
fn unattended_run_with_a_discord_token() {
    let stand = Stand::start();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    let mut world = world(&stand, &checked);
    let key_var = "MICROCLAW_SETUP_TEST_KEY_D";
    let token_var = "MICROCLAW_SETUP_TEST_DISCORD_D";
    std::env::set_var(key_var, GOOD_KEY);
    std::env::set_var(token_var, READY_DISCORD_TOKEN);
    let options = SetupOptions {
        yes: true,
        provider: Some("custom".into()),
        api_key_env: Some(key_var.into()),
        base_url: Some(format!("{}/v1", stand.url())),
        model: Some("test-model".into()),
        discord_token_env: Some(token_var.into()),
        operators: vec![format!("discord={DISCORD_OWNER}")],
        ..options_in(dir.path())
    };
    let mut ui = scripted("");
    let result = setup_with(&mut ui, &options, &path, &mut world).unwrap();
    assert!(result.saved);
    let config = Config::load_from_path(&path).unwrap();
    assert_eq!(
        config.operators_for("discord"),
        Some(vec![DISCORD_OWNER.to_string()])
    );
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains(READY_DISCORD_TOKEN));

    // A token Discord refuses stops the run and writes nothing new.
    std::env::set_var(token_var, "refused-token");
    let other = dir.path().join("other.config.yaml");
    let mut ui = scripted("");
    let error = setup_with(&mut ui, &options, &other, &mut world).unwrap_err();
    assert!(
        error.to_string().contains("Discord refused the bot token"),
        "{error}"
    );
    assert!(!other.exists());
}

#[test]
fn slack_tokens_are_both_checked_and_missing_scopes_are_named() {
    let stand = Stand::start();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    let mut world = world(&stand, &checked);
    let script = [
        "",                             // quick start
        "custom",                       // provider
        GOOD_KEY,                       // key
        &format!("{}/v1", stand.url()), // base URL
        "test-model",                   // model
        "4",                            // slack only
        THIN_SLACK_BOT_TOKEN,           // accepted by Slack
        "xapp-revoked",                 // refused
        "1",                            // enter them again
        THIN_SLACK_BOT_TOKEN,
        SLACK_APP_TOKEN,
        "U0OWNER", // the owner
        "",        // review: save and finish
        "3",       // what next: not now
    ]
    .join("\n")
        + "\n";
    let mut ui = scripted(&script);
    let result = setup_with(&mut ui, &options_in(dir.path()), &path, &mut world);
    let text = out(ui);
    let result = result.unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert!(result.saved, "{text}");

    assert!(
        text.contains("Slack refused the credentials: app-level token: invalid_auth"),
        "{text}"
    );
    assert!(
        text.contains("Slack accepted the credentials: clawbot @ Test Team"),
        "{text}"
    );
    assert!(
        text.contains(
            "lacks these scopes: app_mentions:read, im:history, channels:history, groups:history, mpim:history, files:write, files:read"
        ),
        "{text}"
    );
    assert!(!text.contains(SLACK_APP_TOKEN), "{text}");
    let config = Config::load_from_path(&path).unwrap();
    assert_eq!(
        config.operators_for("slack"),
        Some(vec!["U0OWNER".to_string()])
    );
}

#[test]
fn unattended_run_with_slack_tokens() {
    let stand = Stand::start();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    let mut world = world(&stand, &checked);
    let key_var = "MICROCLAW_SETUP_TEST_KEY_S";
    let bot_var = "MICROCLAW_SETUP_TEST_SLACK_BOT";
    let app_var = "MICROCLAW_SETUP_TEST_SLACK_APP";
    std::env::set_var(key_var, GOOD_KEY);
    std::env::set_var(bot_var, SLACK_BOT_TOKEN);
    std::env::set_var(app_var, SLACK_APP_TOKEN);
    let options = SetupOptions {
        yes: true,
        provider: Some("custom".into()),
        api_key_env: Some(key_var.into()),
        base_url: Some(format!("{}/v1", stand.url())),
        model: Some("test-model".into()),
        slack_bot_token_env: Some(bot_var.into()),
        slack_app_token_env: Some(app_var.into()),
        operators: vec!["slack=U0OWNER".into()],
        ..options_in(dir.path())
    };
    let mut ui = scripted("");
    let result = setup_with(&mut ui, &options, &path, &mut world).unwrap();
    assert!(result.saved);
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains(SLACK_BOT_TOKEN) && saved.contains(SLACK_APP_TOKEN));
    let config = Config::load_from_path(&path).unwrap();
    assert_eq!(
        config.operators_for("slack"),
        Some(vec!["U0OWNER".to_string()])
    );

    // The bot token in place of the app-level token stops the run.
    std::env::set_var(app_var, SLACK_BOT_TOKEN);
    let other = dir.path().join("other.config.yaml");
    let mut ui = scripted("");
    let error = setup_with(&mut ui, &options, &other, &mut world).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Slack refused the app-level token: not_allowed_token_type"),
        "{error}"
    );
    assert!(!other.exists());

    // One token without the other is a usage error.
    let half = SetupOptions {
        slack_app_token_env: None,
        ..options
    };
    let mut ui = scripted("");
    let error = setup_with(&mut ui, &half, &other, &mut world).unwrap_err();
    assert!(
        error.to_string().contains("Slack needs both tokens"),
        "{error}"
    );
}

#[test]
fn enable_sandbox_rewrites_only_the_sandbox_section() {
    let _guard = crate::test_support::env_lock();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("microclaw.config.yaml");
    std::fs::write(
        &path,
        "version: 1\n# note\nllm_provider: ollama\nchannels:\n  web:\n    enabled: true\n",
    )
    .unwrap();
    let previous = std::env::var("MICROCLAW_CONFIG").ok();
    std::env::set_var("MICROCLAW_CONFIG", &path);
    let saved = enable_sandbox_in_config();
    match previous {
        Some(value) => std::env::set_var("MICROCLAW_CONFIG", value),
        None => std::env::remove_var("MICROCLAW_CONFIG"),
    }
    saved.unwrap();
    let file = std::fs::read_to_string(&path).unwrap();
    assert!(file.contains("# note"), "{file}");
    let config = Config::load_from_path(&path).unwrap();
    assert_eq!(config.sandbox.mode, SandboxMode::All);
}
