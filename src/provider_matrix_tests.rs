//! Offline tests for the provider matrix harness.
//!
//! The suite runs unmodified against a local HTTP server that speaks the
//! OpenAI-compatible wire format (`/chat/completions`, JSON and SSE). The
//! server can imitate the failure modes the matrix exists to catch — a
//! follow-up rejected for a missing `reasoning_content`, a provider that
//! never reports cached tokens, an invalid key answered with the wrong
//! status — so each test proves the corresponding cell turns `fail`.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};

use super::*;

const MOCK_KEY: &str = "mock-key-0123456789";

#[derive(Clone, Copy)]
struct Behaviour {
    /// Return `reasoning_content` with every answer (a thinking model).
    reasoning: bool,
    /// Reject an assistant tool-call message that lacks `reasoning_content`
    /// (the strict thinking-mode contract).
    require_reasoning_content: bool,
    /// Report cached tokens for a prefix seen before.
    report_cache: bool,
    /// Status answered to a wrong key.
    bad_key_status: u16,
}

impl Behaviour {
    fn healthy() -> Self {
        Self {
            reasoning: true,
            require_reasoning_content: false,
            report_cache: true,
            bad_key_status: 401,
        }
    }
}

struct Mock {
    behaviour: Behaviour,
    /// Prompts of earlier requests (tools, then each message), for prefix
    /// caching.
    seen_prompts: Mutex<Vec<String>>,
    requests: Mutex<Vec<Value>>,
    next_call: AtomicU64,
}

fn error_body(message: &str, kind: &str) -> Value {
    json!({"error": {"message": message, "type": kind, "param": null, "code": "invalid_request_error"}})
}

fn message_text(message: &Value) -> String {
    match &message["content"] {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|part| part["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Arguments for a tool call: integers get 514, strings get the value of the
/// latest `key=value` tool result of this turn (or `alpha`).
fn mock_arguments(tool: &Value, previous_result: Option<&str>) -> String {
    let mut args = serde_json::Map::new();
    let properties = tool["function"]["parameters"]["properties"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    for (name, schema) in properties {
        let value = if schema["type"] == "integer" {
            json!(514)
        } else {
            let carried = previous_result
                .and_then(|result| result.split_once('='))
                .and_then(|(_, value)| value.split_whitespace().next())
                .unwrap_or("alpha");
            json!(carried)
        };
        args.insert(name, value);
    }
    Value::Object(args).to_string()
}

async fn chat_completions(
    State(mock): State<Arc<Mock>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let authorization = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    if authorization != format!("Bearer {MOCK_KEY}") {
        let status = StatusCode::from_u16(mock.behaviour.bad_key_status).unwrap();
        // Echo the credential, as some providers do: the harness must redact it.
        let message = format!("Authentication Fails, Your api key: {authorization} is invalid");
        return (status, Json(error_body(&message, "authentication_error"))).into_response();
    }
    lock(&mock.requests).push(body.clone());

    let messages = body["messages"].as_array().cloned().unwrap_or_default();
    if mock.behaviour.require_reasoning_content {
        for (index, message) in messages.iter().enumerate() {
            let has_calls = message["tool_calls"]
                .as_array()
                .is_some_and(|calls| !calls.is_empty());
            if message["role"] == "assistant"
                && has_calls
                && message.get("reasoning_content").is_none_or(Value::is_null)
            {
                let text = format!(
                    "Missing `reasoning_content` field in the assistant message at message index {index}"
                );
                return (
                    StatusCode::BAD_REQUEST,
                    Json(error_body(&text, "invalid_request_error")),
                )
                    .into_response();
            }
        }
    }

    // Decide the answer from the turn so far.
    let last_user = messages.iter().rposition(|m| m["role"] == "user");
    let user_text = last_user
        .map(|index| message_text(&messages[index]))
        .unwrap_or_default();
    let turn = &messages[last_user.map_or(0, |index| index + 1)..];
    let tools = body["tools"].as_array().cloned().unwrap_or_default();
    let mut wanted: Vec<(usize, &Value)> = tools
        .iter()
        .filter_map(|tool| {
            let name = tool["function"]["name"].as_str()?;
            user_text.find(name).map(|position| (position, tool))
        })
        .collect();
    wanted.sort_by_key(|(position, _)| *position);
    let called: HashSet<String> = turn
        .iter()
        .flat_map(|m| m["tool_calls"].as_array().cloned().unwrap_or_default())
        .filter_map(|call| call["function"]["name"].as_str().map(str::to_string))
        .collect();
    let tool_outputs: Vec<String> = turn
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(message_text)
        .collect();
    let mut pending: Vec<&Value> = wanted
        .into_iter()
        .map(|(_, tool)| tool)
        .filter(|tool| !called.contains(tool["function"]["name"].as_str().unwrap_or_default()))
        .collect();
    if !user_text.contains("in parallel") {
        pending.truncate(1);
    }
    let calls: Vec<Value> = pending
        .iter()
        .enumerate()
        .map(|(index, tool)| {
            let id = mock.next_call.fetch_add(1, Ordering::Relaxed);
            json!({
                "index": index,
                "id": format!("call_mock_{id}"),
                "type": "function",
                "function": {
                    "name": tool["function"]["name"],
                    "arguments": mock_arguments(tool, tool_outputs.last().map(String::as_str)),
                }
            })
        })
        .collect();
    let content = if !calls.is_empty() {
        None
    } else if !tool_outputs.is_empty() {
        let clipped: Vec<String> = tool_outputs
            .iter()
            .map(|output| output.chars().take(300).collect())
            .collect();
        Some(format!("Done: {}", clipped.join(" | ")))
    } else {
        Some("PONG".to_string())
    };
    let reasoning = mock
        .behaviour
        .reasoning
        .then(|| "17 * 23 = 391, 41 * 3 = 123, total 514.".to_string());

    // Usage: about four characters per token; the longest prefix this
    // prompt (tools, then every message in order) shares with an earlier
    // request counts as cached, like the providers' prefix caches.
    let mut prompt = body["tools"].to_string();
    for message in &messages {
        prompt.push_str(&message.to_string());
    }
    let shared = {
        let mut seen = lock(&mock.seen_prompts);
        let shared = seen
            .iter()
            .map(|earlier| {
                earlier
                    .bytes()
                    .zip(prompt.bytes())
                    .take_while(|(a, b)| a == b)
                    .count()
            })
            .max()
            .unwrap_or(0);
        seen.push(prompt.clone());
        shared
    };
    let prompt_tokens = prompt.len() / 4 + 8;
    let cached_tokens = if mock.behaviour.report_cache {
        (shared / 4).min(prompt_tokens)
    } else {
        0
    };
    let usage = json!({
        "prompt_tokens": prompt_tokens,
        "completion_tokens": 12,
        "total_tokens": prompt_tokens + 12,
        "prompt_tokens_details": {"cached_tokens": cached_tokens},
    });
    let finish_reason = if calls.is_empty() {
        "stop"
    } else {
        "tool_calls"
    };

    if body["stream"] == true {
        let mut chunks: Vec<Value> = Vec::new();
        let delta = |delta: Value| json!({"choices": [{"index": 0, "delta": delta, "finish_reason": null}]});
        chunks.push(delta(json!({"role": "assistant"})));
        if let Some(reasoning) = &reasoning {
            chunks.push(delta(json!({"reasoning_content": reasoning})));
        }
        if let Some(content) = &content {
            let middle = content
                .char_indices()
                .nth(content.chars().count() / 2)
                .map_or(0, |(index, _)| index);
            chunks.push(delta(json!({"content": &content[..middle]})));
            chunks.push(delta(json!({"content": &content[middle..]})));
        }
        for call in &calls {
            chunks.push(delta(json!({"tool_calls": [call]})));
        }
        chunks
            .push(json!({"choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}]}));
        if body["stream_options"]["include_usage"] == true {
            chunks.push(json!({"choices": [], "usage": usage}));
        }
        let mut sse = String::new();
        for chunk in chunks {
            sse.push_str(&format!("data: {chunk}\n\n"));
        }
        sse.push_str("data: [DONE]\n\n");
        return ([("content-type", "text/event-stream")], sse).into_response();
    }

    let mut message = json!({"role": "assistant", "content": content});
    if let Some(reasoning) = reasoning {
        message["reasoning_content"] = json!(reasoning);
    }
    if !calls.is_empty() {
        message["tool_calls"] = json!(calls);
    }
    Json(json!({
        "id": "mock",
        "object": "chat.completion",
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": usage,
    }))
    .into_response()
}

/// Start the mock; returns its base URL and shared state.
async fn serve(behaviour: Behaviour) -> (String, Arc<Mock>) {
    let mock = Arc::new(Mock {
        behaviour,
        seen_prompts: Mutex::new(Vec::new()),
        requests: Mutex::new(Vec::new()),
        next_call: AtomicU64::new(1),
    });
    let app = Router::new()
        .route("/v1/chat/completions", post(chat_completions))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}/v1"), mock)
}

fn target(base_url: &str, thinking: Thinking) -> Target {
    Target {
        id: "mock".into(),
        label: "Mock provider".into(),
        provider: "deepseek".into(),
        model: "mock-reasoner".into(),
        base_url: Some(base_url.to_string()),
        key_env: "MOCK_API_KEY".into(),
        model_env: "MICROCLAW_MATRIX_MOCK_MODEL".into(),
        base_url_env: "MICROCLAW_MATRIX_MOCK_BASE_URL".into(),
        thinking,
    }
}

fn options(cases: &[CaseId]) -> MatrixOptions {
    MatrixOptions {
        cases: cases.to_vec(),
        cache_settle: Duration::from_millis(0),
        case_timeout: Duration::from_secs(60),
        ..MatrixOptions::default()
    }
}

fn cell(row: &RowResult, case: CaseId) -> &CaseResult {
    row.cases
        .iter()
        .find(|result| result.id == case.id())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn healthy_provider_passes_every_case() {
    let (base_url, mock) = serve(Behaviour::healthy()).await;
    let row = run_target(
        &target(&base_url, Thinking::Supported),
        Some(MOCK_KEY),
        &options(&[]),
    )
    .await;

    assert!(row.ran);
    assert_eq!(row.status, "ran");
    assert_eq!(row.cases.len(), CaseId::ALL.len());
    for case in &row.cases {
        assert_eq!(
            case.status,
            CellStatus::Pass,
            "{}: {} {:?}",
            case.id,
            case.detail,
            case.error
        );
        assert!(case.requests > 0, "{} sent no request", case.id);
    }
    // Usage is taken from what the provider reported, per case.
    let streaming = cell(&row, CaseId::Streaming);
    assert_eq!(streaming.requests, 1);
    assert!(streaming.input_tokens > 0 && streaming.output_tokens > 0);
    let cache = cell(&row, CaseId::PromptCache);
    assert_eq!(cache.requests, 2, "the second request already hit");
    assert!(cache.cache_hit_ratio.unwrap() > 0.9, "{:?}", cache);
    assert!(cache.cached_tokens > 0);
    // The agent turn went through the agent loop: three model requests, two
    // tool executions, and the engine's own system prompt.
    let agent = cell(&row, CaseId::AgentTurn);
    assert_eq!(agent.requests, 3, "{}", agent.detail);
    assert!(agent.detail.contains("matrix_lookup → matrix_submit"));
    // Every message already sent is replayed byte for byte, so a later
    // turn misses the cache only for its new tail.
    let agent_cache = cell(&row, CaseId::AgentCache);
    assert!(
        agent_cache.cache_hit_ratio.unwrap() >= DEFAULT_AGENT_CACHE_MIN_RATIO,
        "{:?}",
        agent_cache
    );
    assert!(cell(&row, CaseId::Compaction)
        .detail
        .contains("compaction summarized"));
    // Every request reached the mock through the engine's OpenAI-compatible
    // provider: the reasoning bridge sends `reasoning_content` back when
    // `show_thinking` is on.
    let requests = lock(&mock.requests);
    assert!(requests.iter().any(|request| {
        request["messages"].as_array().is_some_and(|messages| {
            messages.iter().any(|m| {
                m["role"] == "assistant"
                    && m["tool_calls"].is_array()
                    && m["reasoning_content"]
                        .as_str()
                        .is_some_and(|text| text.contains("total 514"))
            })
        })
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_follow_up_without_reasoning_content_is_detected() {
    let (base_url, _mock) = serve(Behaviour {
        require_reasoning_content: true,
        ..Behaviour::healthy()
    })
    .await;
    let row = run_target(
        &target(&base_url, Thinking::Supported),
        Some(MOCK_KEY),
        &options(&[CaseId::ThinkingDefault, CaseId::ThinkingVisible]),
    )
    .await;

    // Default configuration: the engine does not carry the reasoning, the
    // provider rejects the follow-up, and the cell says so with its text.
    let default = cell(&row, CaseId::ThinkingDefault);
    assert_eq!(default.status, CellStatus::Fail);
    assert!(default.detail.contains("follow-up"), "{}", default.detail);
    let error = default.error.as_deref().unwrap();
    assert!(error.contains("Missing `reasoning_content`"), "{error}");
    assert!(error.contains("HTTP 400"), "{error}");
    assert_eq!(default.requests, 2);
    // With `show_thinking` the engine sends the reasoning back and passes.
    let visible = cell(&row, CaseId::ThinkingVisible);
    assert_eq!(visible.status, CellStatus::Pass, "{:?}", visible);
    // Cases that were filtered out are not reported as passed.
    assert_eq!(cell(&row, CaseId::Completion).status, CellStatus::NotRun);
    assert_eq!(cell(&row, CaseId::Completion).requests, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_that_reports_no_cached_tokens_is_detected() {
    let (base_url, _mock) = serve(Behaviour {
        report_cache: false,
        ..Behaviour::healthy()
    })
    .await;
    let row = run_target(
        &target(&base_url, Thinking::Supported),
        Some(MOCK_KEY),
        &options(&[CaseId::PromptCache, CaseId::AgentCache]),
    )
    .await;

    for case in [CaseId::PromptCache, CaseId::AgentCache] {
        let result = cell(&row, case);
        assert_eq!(result.status, CellStatus::Fail, "{:?}", result);
        assert_eq!(result.cache_hit_ratio, Some(0.0));
        assert_eq!(result.cached_tokens, 0);
        assert!(
            result.detail.contains("hit ratio 0.00"),
            "{}",
            result.detail
        );
        assert!(result.input_tokens > 0);
    }
    // The prompt-cache case retried before giving up.
    assert_eq!(cell(&row, CaseId::PromptCache).requests, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn low_cache_ratio_fails_against_the_configured_minimum() {
    let (base_url, _mock) = serve(Behaviour::healthy()).await;
    let mut options = options(&[CaseId::AgentCache]);
    // A later turn's new message (with its own turn context) is never
    // cached, so the hit ratio stays below 100%: a minimum of 100% must fail.
    options.agent_cache_min_ratio = 1.0;
    let row = run_target(
        &target(&base_url, Thinking::Supported),
        Some(MOCK_KEY),
        &options,
    )
    .await;
    let result = cell(&row, CaseId::AgentCache);
    assert_eq!(result.status, CellStatus::Fail, "{:?}", result);
    let ratio = result.cache_hit_ratio.unwrap();
    assert!(ratio > 0.3 && ratio < 1.0, "{ratio}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_key_answered_with_the_wrong_status_is_detected_and_redacted() {
    let (base_url, _mock) = serve(Behaviour {
        bad_key_status: 400,
        ..Behaviour::healthy()
    })
    .await;
    let row = run_target(
        &target(&base_url, Thinking::Supported),
        Some(MOCK_KEY),
        &options(&[CaseId::AuthError]),
    )
    .await;
    let result = cell(&row, CaseId::AuthError);
    assert_eq!(result.status, CellStatus::Fail);
    assert!(
        result.detail.contains("status=Some(400)"),
        "{}",
        result.detail
    );
    // The mock echoed the key it was sent; the report must not carry it.
    let error = result.error.as_deref().unwrap();
    assert!(error.contains("Authentication Fails"), "{error}");
    assert!(error.contains("[REDACTED]"), "{error}");
    assert!(!error.contains(INVALID_KEY), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_key_maps_to_a_terminal_auth_error() {
    let (base_url, _mock) = serve(Behaviour::healthy()).await;
    let row = run_target(
        &target(&base_url, Thinking::Supported),
        Some(MOCK_KEY),
        &options(&[CaseId::AuthError]),
    )
    .await;
    let result = cell(&row, CaseId::AuthError);
    assert_eq!(result.status, CellStatus::Pass, "{:?}", result);
    assert!(result.detail.contains("HTTP 401"), "{}", result.detail);
    assert_eq!(result.requests, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn thinking_cases_are_unsupported_for_rows_without_reasoning() {
    let (base_url, mock) = serve(Behaviour::healthy()).await;
    let row = run_target(
        &target(&base_url, Thinking::Unsupported("no reasoning here")),
        Some(MOCK_KEY),
        &options(&[CaseId::ThinkingDefault, CaseId::ThinkingVisible]),
    )
    .await;
    for case in [CaseId::ThinkingDefault, CaseId::ThinkingVisible] {
        let result = cell(&row, case);
        assert_eq!(result.status, CellStatus::Unsupported);
        assert_eq!(result.detail, "no reasoning here");
        assert_eq!(result.requests, 0);
    }
    assert!(lock(&mock.requests).is_empty());
}

#[tokio::test]
async fn a_row_without_a_key_is_not_run_and_never_passes() {
    let no_env = |_: &str| None;
    let targets = default_targets(&no_env);
    let report = run_matrix(&targets, &no_env, &MatrixOptions::default()).await;

    assert_eq!(report.rows.len(), targets.len());
    assert_eq!(report.rows_run(), 0);
    assert_eq!(report.failures(), 0);
    for row in &report.rows {
        assert!(!row.ran);
        assert_eq!(row.status, "not run (no key)");
        assert_eq!(row.cases.len(), CaseId::ALL.len());
        for case in &row.cases {
            assert_eq!(case.status, CellStatus::NotRun);
            assert_eq!(case.requests, 0);
        }
    }
    let markdown = render_markdown(&report);
    assert_eq!(
        markdown.matches("not run (no key)").count(),
        targets.len(),
        "{markdown}"
    );
    assert!(!markdown.contains(" pass |"), "{markdown}");
    assert!(!render_text(&report).contains("pass "));
    // An empty or blank key is the same as no key.
    let blank = |_: &str| Some("   ".to_string());
    let report = run_matrix(&targets, &blank, &MatrixOptions::default()).await;
    assert_eq!(report.rows_run(), 0);
}

#[test]
fn default_targets_cover_the_required_providers() {
    let no_env = |_: &str| None;
    let targets = default_targets(&no_env);
    let ids: Vec<&str> = targets.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "deepseek-chat",
            "deepseek-reasoner",
            "deepseek-default",
            "moonshot",
            "qwen",
            "glm",
            "minimax",
            "anthropic",
            "openai"
        ]
    );
    let by_id = |id: &str| targets.iter().find(|t| t.id == id).unwrap();
    assert_eq!(by_id("deepseek-chat").model, "deepseek-chat");
    assert_eq!(by_id("deepseek-chat").key_env, "DEEPSEEK_API_KEY");
    assert_eq!(by_id("deepseek-reasoner").thinking, Thinking::Supported);
    // Preset rows take the preset's first model and base URL.
    for (id, provider, key_env) in [
        ("deepseek-default", "deepseek", "DEEPSEEK_API_KEY"),
        ("moonshot", "moonshot", "MOONSHOT_API_KEY"),
        ("qwen", "alibaba", "DASHSCOPE_API_KEY"),
        ("glm", "zhipu", "ZHIPU_API_KEY"),
        ("minimax", "minimax", "MINIMAX_API_KEY"),
        ("anthropic", "anthropic", "ANTHROPIC_API_KEY"),
        ("openai", "openai", "OPENAI_API_KEY"),
    ] {
        let target = by_id(id);
        assert_eq!(target.provider, provider);
        assert_eq!(target.key_env, key_env);
        assert_eq!(target.model, default_model_for_provider(provider));
        assert!(target.base_url.is_none());
    }
    assert!(row_shell(by_id("glm")).base_url.contains("bigmodel.cn"));

    let overrides = |name: &str| match name {
        "MICROCLAW_MATRIX_GLM_MODEL" => Some("glm-test".to_string()),
        "MICROCLAW_MATRIX_GLM_BASE_URL" => Some("https://example.test/v4".to_string()),
        _ => None,
    };
    let targets = default_targets(&overrides);
    let glm = targets.iter().find(|t| t.id == "glm").unwrap();
    assert_eq!(glm.model, "glm-test");
    assert_eq!(glm.base_url.as_deref(), Some("https://example.test/v4"));
}

#[test]
fn options_read_the_documented_environment_overrides() {
    let env = |name: &str| match name {
        CACHE_MIN_RATIO_ENV => Some("0.8".to_string()),
        CASE_TIMEOUT_ENV => Some("45".to_string()),
        _ => None,
    };
    let options = MatrixOptions::from_env(&env);
    assert_eq!(options.cache_min_ratio, 0.8);
    assert_eq!(options.case_timeout, Duration::from_secs(45));
    let bad = |_: &str| Some("nonsense".to_string());
    let options = MatrixOptions::from_env(&bad);
    assert_eq!(options.cache_min_ratio, DEFAULT_CACHE_MIN_RATIO);
}

#[test]
fn case_ids_parse_and_are_unique() {
    let ids: HashSet<&str> = CaseId::ALL.iter().map(|case| case.id()).collect();
    assert_eq!(ids.len(), CaseId::ALL.len());
    assert_eq!(CaseId::parse("tool-call"), Some(CaseId::ToolCall));
    assert_eq!(CaseId::parse(" PROMPT_CACHE "), Some(CaseId::PromptCache));
    assert_eq!(CaseId::parse("nope"), None);
}

#[test]
fn redact_error_removes_keys_and_bounds_length() {
    let text = format!("bad key {MOCK_KEY} and sk-abcdefghijklmnopqrstuvwxyz012345");
    let redacted = redact_error(&text, &[MOCK_KEY]);
    assert!(!redacted.contains(MOCK_KEY));
    assert!(
        !redacted.contains("sk-abcdefghijklmnopqrstuvwxyz012345"),
        "{redacted}"
    );
    let long = "x".repeat(2000);
    assert!(redact_error(&long, &[]).chars().count() <= 401);
}

#[test]
fn reports_render_as_markdown_text_and_json() {
    let no_env = |_: &str| None;
    let targets = default_targets(&no_env);
    let mut ran = row_shell(&targets[0]);
    ran.ran = true;
    ran.status = "ran".into();
    ran.cases = CaseId::ALL
        .into_iter()
        .map(|case| {
            let mut result = blank_case(case, CellStatus::Pass, "ok | fine");
            result.latency_ms = 120;
            result.requests = 2;
            result.input_tokens = 1000;
            result.output_tokens = 20;
            result
        })
        .collect();
    ran.cases[2].status = CellStatus::Fail;
    ran.cases[2].error = Some("HTTP 400: nope".into());
    ran.cases[4].status = CellStatus::Unsupported;
    ran.cases[6].cached_tokens = 980;
    ran.cases[6].cache_hit_ratio = Some(0.98);
    let mut skipped = row_shell(&targets[3]);
    skipped.status = "not run (no key)".into();
    skipped.cases = CaseId::ALL
        .into_iter()
        .map(|case| blank_case(case, CellStatus::NotRun, "no key"))
        .collect();
    let report = MatrixReport {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: "2026-11-29T00:00:00Z".into(),
        microclaw_version: "1.0.0".into(),
        cache_min_ratio: 0.5,
        agent_cache_min_ratio: 0.9,
        rows: vec![ran, skipped],
    };
    assert_eq!(report.failures(), 1);
    assert_eq!(report.rows_run(), 1);

    let markdown = render_markdown(&report);
    assert!(markdown.contains(
        "| DeepSeek (chat) (`deepseek-chat`) | `deepseek-chat` | ran | pass | pass | fail | pass | unsupported |"
    ), "{markdown}");
    assert!(markdown.contains("| Kimi / Moonshot (`moonshot`) |"));
    assert!(markdown.contains("| not run (no key) | not run | not run |"));
    assert!(markdown.contains("| `prompt_cache` | pass | 120 ms | 2 | 1000 | 20 | 980 | 98% |"));
    assert!(markdown.contains("ok \\| fine Provider error: `HTTP 400: nope`"));
    // Cells are safe to paste into an MDX page.
    assert_eq!(md_escape("f({\"a\":1}) <b>"), "f(\\{\"a\":1\\}) \\<b\\>");
    assert_eq!(md_code("a `b` | c"), "a 'b' \\| c");
    // Only the row that ran gets a detail table.
    assert_eq!(markdown.matches("\n#### ").count(), 1);

    let text = render_text(&report);
    assert!(text.contains("1 of 2 rows ran; 1 failing cell(s)."));
    assert!(text.contains("provider error: HTTP 400: nope"));

    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["rows"][0]["cases"][2]["status"], "fail");
    assert_eq!(json["rows"][0]["cases"][4]["status"], "unsupported");
    assert_eq!(json["rows"][1]["status"], "not run (no key)");
    assert_eq!(json["rows"][1]["cases"][0]["status"], "not_run");
    assert_eq!(json["rows"][0]["cases"][6]["cache_hit_ratio"], 0.98);
    assert_eq!(json["rows"][0]["key_env"], "DEEPSEEK_API_KEY");
}
