use super::*;

pub struct AnthropicProvider {
    http: reqwest::Client,
    timeouts: LlmTimeouts,
    key_pool: KeyPool,
    model: String,
    max_tokens: u32,
    base_url: String,
    prompt_cache_enabled: bool,
    prompt_cache_ttl: String,
    /// Server-side clearing of old tool results (Anthropic context editing,
    /// beta): `(trigger_tokens, keep_tool_uses)`.
    context_editing: Option<(usize, usize)>,
}

/// Beta flag for Anthropic context editing.
const CONTEXT_MANAGEMENT_BETA: &str = "context-management-2025-06-27";

/// `context_management` for Anthropic context editing: clear older tool
/// results on the server once the prompt passes `trigger` tokens, keeping the
/// newest `keep` tool uses.
fn context_management_body(trigger: usize, keep: usize) -> serde_json::Value {
    json!({
        "edits": [{
            "type": "clear_tool_uses_20250919",
            "trigger": {"type": "input_tokens", "value": trigger},
            "keep": {"type": "tool_uses", "value": keep},
            "clear_at_least": {"type": "input_tokens", "value": 10_000}
        }]
    })
}

impl AnthropicProvider {
    pub fn new(config: &Config) -> Self {
        let timeouts = LlmTimeouts::from_config(config);
        AnthropicProvider {
            http: timeouts.client_builder().build().unwrap_or_else(|e| {
                warn!("Failed to build LLM HTTP client with timeouts: {e}");
                reqwest::Client::new()
            }),
            timeouts,
            key_pool: KeyPool::new(&config.api_key, &config.api_keys),
            model: config.model.clone(),
            max_tokens: config.max_tokens,
            base_url: resolve_anthropic_messages_url(config.llm_base_url.as_deref().unwrap_or("")),
            prompt_cache_enabled: config.anthropic_prompt_cache_enabled,
            prompt_cache_ttl: config.anthropic_prompt_cache_ttl.clone(),
            context_editing: config.anthropic_context_editing.then(|| {
                let budget =
                    crate::engine::context_window::ContextBudget::for_model(config, &config.model);
                let trigger = if budget.enabled() {
                    budget.threshold * 3 / 4
                } else {
                    100_000
                };
                (trigger.max(10_000), 6)
            }),
        }
    }

    /// Headers and body additions for server-side context editing.
    fn extra_headers(&self) -> reqwest::header::HeaderMap {
        let mut headers = reqwest::header::HeaderMap::new();
        if self.context_editing.is_some() {
            headers.insert(
                "anthropic-beta",
                reqwest::header::HeaderValue::from_static(CONTEXT_MANAGEMENT_BETA),
            );
        }
        headers
    }

    /// Serialize the request and, if prompt caching is enabled, mutate the
    /// JSON body to add cache_control breakpoints.
    fn build_request_body(
        &self,
        request: &MessagesRequest,
    ) -> Result<serde_json::Value, MicroClawError> {
        let mut body = serde_json::to_value(request).map_err(|e| {
            MicroClawError::LlmApi(format!("failed to serialize Anthropic request: {e}"))
        })?;
        if self.prompt_cache_enabled {
            crate::engine::prompt_cache::apply_anthropic_prompt_cache(
                &mut body,
                &self.prompt_cache_ttl,
            );
        }
        if let Some((trigger, keep)) = self.context_editing {
            body["context_management"] = context_management_body(trigger, keep);
        }
        Ok(body)
    }

    async fn send_message_stream_single_pass(
        &self,
        request: &MessagesRequest,
        text_tx: Option<&UnboundedSender<String>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        let mut streamed_request = request.clone();
        streamed_request.stream = Some(true);

        debug!(
            provider = "anthropic",
            model = %request.model,
            url = %self.base_url,
            messages_count = request.messages.len(),
            "Sending LLM stream request"
        );

        let body = self.build_request_body(&streamed_request)?;
        let response = self
            .timeouts
            .stream_step(
                self.http
                    .post(&self.base_url)
                    .header("x-api-key", self.key_pool.current())
                    .header("anthropic-version", "2023-06-01")
                    .header("content-type", "application/json")
                    .headers(self.extra_headers())
                    .json(&body)
                    .send(),
            )
            .await??;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            if let Ok(api_err) = serde_json::from_str::<AnthropicApiError>(&body) {
                return Err(MicroClawError::LlmApi(provider_error_text(
                    status.as_u16(),
                    &format!("{}: {}", api_err.error.error_type, api_err.error.message),
                )));
            }
            return Err(MicroClawError::LlmApi(format!("HTTP {status}: {body}")));
        }

        let mut byte_stream = response.bytes_stream();
        let mut sse = SseEventParser::default();
        let mut stop_reason: Option<String> = None;
        let mut usage: Option<Usage> = None;
        let mut text_blocks: std::collections::HashMap<usize, String> =
            std::collections::HashMap::new();
        let mut tool_blocks: std::collections::HashMap<usize, StreamToolUseBlock> =
            std::collections::HashMap::new();
        let mut ordered_indexes: Vec<usize> = Vec::new();

        'outer: while let Some(chunk_res) = self.timeouts.stream_step(byte_stream.next()).await? {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(_) => break,
            };
            for data in sse.push_chunk(chunk.as_ref()) {
                if data == "[DONE]" {
                    break 'outer;
                }
                process_anthropic_stream_event(
                    &data,
                    text_tx,
                    &mut stop_reason,
                    &mut usage,
                    &mut text_blocks,
                    &mut tool_blocks,
                    &mut ordered_indexes,
                );
            }
        }
        for data in sse.finish() {
            if data == "[DONE]" {
                break;
            }
            process_anthropic_stream_event(
                &data,
                text_tx,
                &mut stop_reason,
                &mut usage,
                &mut text_blocks,
                &mut tool_blocks,
                &mut ordered_indexes,
            );
        }

        Ok(build_stream_response(
            ordered_indexes,
            text_blocks,
            tool_blocks,
            stop_reason,
            usage,
        ))
    }
}

pub(crate) fn resolve_anthropic_messages_url(configured_base: &str) -> String {
    let trimmed = configured_base.trim().trim_end_matches('/').to_string();
    if trimmed.is_empty() {
        return "https://api.anthropic.com/v1/messages".to_string();
    }
    if trimmed.ends_with("/v1/messages") {
        return trimmed;
    }
    format!("{trimmed}/v1/messages")
}

pub(crate) fn process_anthropic_stream_event(
    data: &str,
    text_tx: Option<&UnboundedSender<String>>,
    stop_reason: &mut Option<String>,
    usage: &mut Option<Usage>,
    text_blocks: &mut std::collections::HashMap<usize, String>,
    tool_blocks: &mut std::collections::HashMap<usize, StreamToolUseBlock>,
    ordered_indexes: &mut Vec<usize>,
) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(data) else {
        return;
    };

    let event_type = v.get("type").and_then(|t| t.as_str()).unwrap_or_default();
    match event_type {
        "content_block_start" => {
            if let Some(index) = v
                .get("index")
                .and_then(|i| i.as_u64())
                .and_then(|i| usize::try_from(i).ok())
            {
                if !ordered_indexes.contains(&index) {
                    ordered_indexes.push(index);
                }
                if let Some(block) = v.get("content_block") {
                    match block.get("type").and_then(|t| t.as_str()) {
                        Some("text") => {
                            let text = block
                                .get("text")
                                .and_then(|t| t.as_str())
                                .unwrap_or_default()
                                .to_string();
                            text_blocks.insert(index, text);
                        }
                        Some("tool_use") => {
                            let id = block
                                .get("id")
                                .and_then(|s| s.as_str())
                                .unwrap_or_default()
                                .to_string();
                            let name = block
                                .get("name")
                                .and_then(|s| s.as_str())
                                .unwrap_or_default()
                                .to_string();
                            let input = block.get("input").cloned().unwrap_or_else(|| json!({}));
                            let input_json = if input.is_object()
                                && input.as_object().is_some_and(|m| m.is_empty())
                            {
                                String::new()
                            } else {
                                serde_json::to_string(&input).unwrap_or_else(|_| "{}".to_string())
                            };
                            tool_blocks.insert(
                                index,
                                StreamToolUseBlock {
                                    id,
                                    name,
                                    input_json,
                                    thought_signature: None,
                                },
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
        "content_block_delta" => {
            let Some(index) = v
                .get("index")
                .and_then(|i| i.as_u64())
                .and_then(|i| usize::try_from(i).ok())
            else {
                return;
            };
            let Some(delta) = v.get("delta") else {
                return;
            };
            match delta.get("type").and_then(|t| t.as_str()) {
                Some("text_delta") => {
                    let piece = delta
                        .get("text")
                        .and_then(|t| t.as_str())
                        .unwrap_or_default();
                    if !piece.is_empty() {
                        text_blocks.entry(index).or_default().push_str(piece);
                        if let Some(tx) = text_tx {
                            let _ = tx.send(piece.to_string());
                        }
                    }
                }
                Some("input_json_delta") => {
                    let piece = delta
                        .get("partial_json")
                        .and_then(|t| t.as_str())
                        .unwrap_or_default();
                    if !piece.is_empty() {
                        tool_blocks
                            .entry(index)
                            .or_default()
                            .input_json
                            .push_str(piece);
                    }
                }
                _ => {}
            }
        }
        "message_delta" => {
            if let Some(reason) = v
                .get("delta")
                .and_then(|d| d.get("stop_reason"))
                .and_then(|s| s.as_str())
            {
                *stop_reason = Some(reason.to_string());
            }
            // The final usage repeats the input counts in newer API versions;
            // older ones send only `output_tokens`, which must not wipe the
            // input counts from `message_start`.
            if let Some(u) = v.get("usage") {
                match usage_from_json(u) {
                    Some(full) => *usage = Some(full),
                    None => {
                        if let (Some(current), Some(output)) =
                            (usage.as_mut(), u.get("output_tokens").and_then(json_u64))
                        {
                            current.output_tokens = u32::try_from(output).unwrap_or(u32::MAX);
                        }
                    }
                }
            }
        }
        "message_start" => {
            if let Some(u) = v.get("message").and_then(|m| m.get("usage")) {
                *usage = usage_from_json(u);
            }
        }
        _ => {}
    }
}

/// Anthropic's `input_tokens` leaves out the prompt-cache reads and writes;
/// add them so `input_tokens` is the whole prompt, as with OpenAI-compatible
/// providers (see [`usage_from_json`]).
pub(crate) fn count_cached_input(usage: &mut Usage) {
    usage.input_tokens = usage
        .input_tokens
        .saturating_add(usage.cache_read_input_tokens)
        .saturating_add(usage.cache_creation_input_tokens);
}

#[derive(Debug, Deserialize)]
pub(crate) struct AnthropicApiError {
    error: AnthropicApiErrorDetail,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AnthropicApiErrorDetail {
    message: String,
    #[serde(rename = "type")]
    error_type: String,
}

#[async_trait]
impl LlmProvider for AnthropicProvider {
    async fn send_message(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        self.send_message_with_model(system, messages, tools, None)
            .await
    }

    async fn send_message_with_model(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
        model_override: Option<&str>,
    ) -> Result<MessagesResponse, MicroClawError> {
        let messages = sanitize_messages(messages);
        let model = resolve_request_model("anthropic", &self.model, model_override);

        let request = MessagesRequest {
            model,
            max_tokens: self.max_tokens,
            system: system.to_string(),
            messages,
            tools,
            stream: None,
        };

        let mut retries = 0u32;
        let max_retries = 3;
        let body = self.build_request_body(&request)?;

        loop {
            let send_result = self
                .timeouts
                .bound_request(
                    self.http
                        .post(&self.base_url)
                        .header("x-api-key", self.key_pool.current())
                        .header("anthropic-version", "2023-06-01")
                        .header("content-type", "application/json")
                        .headers(self.extra_headers())
                        .json(&body),
                )
                .send()
                .await;
            let response = match send_result {
                Ok(r) => r,
                Err(e) if is_retryable_transport_error(&e) && retries < max_retries => {
                    retries += 1;
                    let delay = retry_backoff(retries, None);
                    warn!(
                        "LLM transport error ({e}), retrying in {delay:?} (attempt {retries}/{max_retries})"
                    );
                    tokio::time::sleep(delay).await;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };

            let status = response.status();

            if status.is_success() {
                let body = response.text().await?;
                let mut parsed: MessagesResponse = serde_json::from_str(&body).map_err(|e| {
                    MicroClawError::LlmApi(format!("Failed to parse response: {e}\nBody: {body}"))
                })?;
                if let Some(usage) = parsed.usage.as_mut() {
                    count_cached_input(usage);
                }
                return Ok(parsed);
            }

            let rotated = is_key_rotation_status(status.as_u16())
                && retries < max_retries
                && self.key_pool.advance();
            if rotated {
                warn!(
                    "Auth/rate-limit error (HTTP {status}); rotated to next API key ({} in pool)",
                    self.key_pool.len()
                );
            }
            if (is_retryable_status(status.as_u16()) || rotated) && retries < max_retries {
                retries += 1;
                let retry_after = parse_retry_after(response.headers());
                let delay = if rotated && !is_retryable_status(status.as_u16()) {
                    std::time::Duration::from_millis(200)
                } else {
                    retry_backoff(retries, retry_after)
                };
                warn!(
                    "Transient LLM error (HTTP {status}), retrying in {delay:?} (attempt {retries}/{max_retries})"
                );
                tokio::time::sleep(delay).await;
                continue;
            }

            let body = response.text().await.unwrap_or_default();
            if let Ok(api_err) = serde_json::from_str::<AnthropicApiError>(&body) {
                return Err(MicroClawError::LlmApi(provider_error_text(
                    status.as_u16(),
                    &format!("{}: {}", api_err.error.error_type, api_err.error.message),
                )));
            }
            return Err(MicroClawError::LlmApi(format!("HTTP {status}: {body}")));
        }
    }

    async fn send_message_stream(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
        text_tx: Option<&UnboundedSender<String>>,
    ) -> Result<MessagesResponse, MicroClawError> {
        self.send_message_stream_with_model(system, messages, tools, text_tx, None)
            .await
    }

    async fn send_message_stream_with_model(
        &self,
        system: &str,
        messages: Vec<Message>,
        tools: Option<Vec<ToolDefinition>>,
        text_tx: Option<&UnboundedSender<String>>,
        model_override: Option<&str>,
    ) -> Result<MessagesResponse, MicroClawError> {
        let messages = sanitize_messages(messages);
        let model = resolve_request_model("anthropic", &self.model, model_override);
        let request = MessagesRequest {
            model,
            max_tokens: self.max_tokens,
            system: system.to_string(),
            messages,
            tools,
            stream: Some(true),
        };

        self.send_message_stream_single_pass(&request, text_tx)
            .await
    }
}

// ---------------------------------------------------------------------------
// OpenAI-compatible provider  (OpenAI, OpenRouter, DeepSeek, Groq, Ollama …)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use crate::engine::llm::test_prelude::*;

    fn feed(events: &[serde_json::Value]) -> Option<Usage> {
        let mut stop = None;
        let mut usage = None;
        let mut texts = std::collections::HashMap::new();
        let mut tools = std::collections::HashMap::new();
        let mut order = Vec::new();
        for event in events {
            process_anthropic_stream_event(
                &event.to_string(),
                None,
                &mut stop,
                &mut usage,
                &mut texts,
                &mut tools,
                &mut order,
            );
        }
        usage
    }

    #[test]
    fn stream_usage_counts_cached_prompt_tokens_as_input() {
        let usage = feed(&[
            serde_json::json!({"type": "message_start", "message": {"usage": {
                "input_tokens": 14,
                "cache_read_input_tokens": 9000,
                "cache_creation_input_tokens": 500,
                "output_tokens": 1
            }}}),
            serde_json::json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                "usage": {"output_tokens": 120}}),
        ])
        .expect("usage");
        assert_eq!(usage.input_tokens, 9514);
        assert_eq!(usage.output_tokens, 120);
        assert_eq!(usage.cache_read_input_tokens, 9000);
    }

    #[test]
    fn stream_usage_takes_a_full_final_usage() {
        let usage = feed(&[
            serde_json::json!({"type": "message_start", "message": {"usage": {
                "input_tokens": 14, "output_tokens": 1
            }}}),
            serde_json::json!({"type": "message_delta", "usage": {
                "input_tokens": 14,
                "cache_read_input_tokens": 9000,
                "cache_creation_input_tokens": 0,
                "output_tokens": 120
            }}),
        ])
        .expect("usage");
        assert_eq!(usage.input_tokens, 9014);
        assert_eq!(usage.output_tokens, 120);
    }

    #[test]
    fn non_streamed_usage_counts_cached_prompt_tokens_as_input() {
        let mut parsed: MessagesResponse = serde_json::from_value(serde_json::json!({
            "content": [],
            "stop_reason": "end_turn",
            "usage": {
                "input_tokens": 10,
                "output_tokens": 5,
                "cache_read_input_tokens": 300,
                "cache_creation_input_tokens": 40
            }
        }))
        .unwrap();
        count_cached_input(parsed.usage.as_mut().unwrap());
        assert_eq!(parsed.usage.unwrap().input_tokens, 350);
    }

    #[test]
    fn test_resolve_anthropic_messages_url_defaults() {
        let url = resolve_anthropic_messages_url("");
        assert_eq!(url, "https://api.anthropic.com/v1/messages");
    }

    #[test]
    fn test_resolve_anthropic_messages_url_accepts_full_messages_path() {
        let url = resolve_anthropic_messages_url("http://127.0.0.1:3000/api/v1/messages");
        assert_eq!(url, "http://127.0.0.1:3000/api/v1/messages");
    }

    #[test]
    fn test_resolve_anthropic_messages_url_appends_messages_path_for_prefix_base() {
        let url = resolve_anthropic_messages_url("http://127.0.0.1:3000/api/");
        assert_eq!(url, "http://127.0.0.1:3000/api/v1/messages");
    }
}

#[cfg(test)]
mod context_editing_tests {
    use super::*;

    /// Regression (provider matrix): a rejected key came back as
    /// `authentication_error: …` with no HTTP status, so
    /// `classify_run_error` called it retryable.
    #[tokio::test]
    async fn auth_error_keeps_http_status() {
        use crate::engine::codex_auth::tests::serve_responses;
        use crate::engine::headless::{classify_run_error, provider_status};
        use crate::protocol::run_protocol::RuntimeErrorCode;

        let body = r#"{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}"#;
        for stream in [false, true] {
            let (url, _requests) = serve_responses(vec![(401, body.into())]);
            let mut config = Config::test_defaults();
            config.llm_provider = "anthropic".into();
            config.model = "claude-sonnet-4-5".into();
            config.llm_base_url = Some(url);
            let provider = AnthropicProvider::new(&config);
            let messages = vec![Message {
                role: "user".into(),
                content: MessageContent::Text("hi".into()),
            }];
            let result = if stream {
                provider.send_message_stream("", messages, None, None).await
            } else {
                provider.send_message("", messages, None).await
            };
            let error = result.expect_err("a 401 must be an error");
            let text = error.to_string();
            assert!(
                text.contains("HTTP 401: authentication_error"),
                "stream={stream}: {text}"
            );

            let classified = classify_run_error(&anyhow::Error::new(error));
            assert_eq!(classified.code, RuntimeErrorCode::Provider);
            assert!(
                !classified.retryable,
                "stream={stream}: a bad key is terminal"
            );
            assert_eq!(provider_status(&classified.message), Some(401));
        }
    }

    #[test]
    fn context_editing_is_opt_in_and_shapes_the_request() {
        let mut config = Config::test_defaults();
        config.llm_provider = "anthropic".into();
        config.model = "claude-sonnet-4-5".into();
        let provider = AnthropicProvider::new(&config);
        assert!(provider.extra_headers().is_empty());
        let request = MessagesRequest {
            model: config.model.clone(),
            max_tokens: 100,
            system: String::new(),
            messages: vec![],
            tools: None,
            stream: None,
        };
        let body = provider.build_request_body(&request).unwrap();
        assert!(body.get("context_management").is_none());

        config.anthropic_context_editing = true;
        let provider = AnthropicProvider::new(&config);
        assert_eq!(
            provider.extra_headers().get("anthropic-beta").unwrap(),
            CONTEXT_MANAGEMENT_BETA
        );
        let body = provider.build_request_body(&request).unwrap();
        let edit = &body["context_management"]["edits"][0];
        assert_eq!(edit["type"], "clear_tool_uses_20250919");
        assert!(edit["trigger"]["value"].as_u64().unwrap() >= 10_000);
    }
}
