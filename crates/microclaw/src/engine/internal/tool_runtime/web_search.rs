use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::engine::internal::tool_runtime::web_html::{extract_ddg_results, SearchItem};

fn http_client(timeout_secs: u64) -> reqwest::Client {
    static CLIENTS: OnceLock<Mutex<HashMap<u64, reqwest::Client>>> = OnceLock::new();
    let cache = CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(client) = cache.get(&timeout_secs) {
        return client.clone();
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("MicroClaw/1.0")
        .build()
        .expect("failed to build HTTP client");
    cache.insert(timeout_secs, client.clone());
    client
}

/// Selectable web-search backend. DuckDuckGo (HTML scrape, no key) is the
/// default and the fallback whenever a richer backend is selected but missing
/// its credentials/endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SearchBackend {
    #[default]
    Duckduckgo,
    /// Self-hosted SearXNG instance (`{base}/search?format=json`). Ideal for a
    /// $5 VPS: no API key, no rate limit, fully local.
    Searxng,
    /// Brave Search API (`X-Subscription-Token`).
    Brave,
    /// Tavily research API (`POST /search`).
    Tavily,
    /// Keenable web search (`POST /v1/search`). Works without an API key on
    /// the rate-limited public endpoint; `keenable_api_key` raises limits.
    Keenable,
    /// SpecStream Search API (`GET /v1/web-search`, Bearer key).
    Specstream,
    /// AI/ML API Toolbox (`POST https://tools.aimlapi.com/v1/tools/run` with
    /// the `web/search` tool, Bearer key; the same key as the `aimlapi` LLM
    /// provider).
    Aimlapi,
    /// SearchApi Google results (`GET /api/v1/search?engine=google`, Bearer
    /// key).
    Searchapi,
}

fn default_search_max_results() -> usize {
    8
}

/// Configuration for the pluggable web-search provider. Defaults preserve the
/// historical behavior exactly (DuckDuckGo, 8 results), so existing
/// deployments see no change until they opt into a backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchProviderConfig {
    #[serde(default)]
    pub backend: SearchBackend,
    /// Base URL of a SearXNG instance, e.g. `http://127.0.0.1:8888`.
    #[serde(default)]
    pub searxng_base_url: String,
    #[serde(default)]
    pub brave_api_key: String,
    #[serde(default)]
    pub tavily_api_key: String,
    /// Optional: Keenable works key-free; a key switches to the keyed endpoint.
    #[serde(default)]
    pub keenable_api_key: String,
    #[serde(default)]
    pub specstream_api_key: String,
    #[serde(default)]
    pub aimlapi_api_key: String,
    #[serde(default)]
    pub searchapi_api_key: String,
    #[serde(default = "default_search_max_results")]
    pub max_results: usize,
}

impl Default for SearchProviderConfig {
    fn default() -> Self {
        Self {
            backend: SearchBackend::default(),
            searxng_base_url: String::new(),
            brave_api_key: String::new(),
            tavily_api_key: String::new(),
            keenable_api_key: String::new(),
            specstream_api_key: String::new(),
            aimlapi_api_key: String::new(),
            searchapi_api_key: String::new(),
            max_results: default_search_max_results(),
        }
    }
}

impl SearchProviderConfig {
    pub fn normalize(&mut self) {
        self.searxng_base_url = self
            .searxng_base_url
            .trim()
            .trim_end_matches('/')
            .to_string();
        self.brave_api_key = self.brave_api_key.trim().to_string();
        self.tavily_api_key = self.tavily_api_key.trim().to_string();
        self.keenable_api_key = self.keenable_api_key.trim().to_string();
        self.specstream_api_key = self.specstream_api_key.trim().to_string();
        self.aimlapi_api_key = self.aimlapi_api_key.trim().to_string();
        self.searchapi_api_key = self.searchapi_api_key.trim().to_string();
        if self.max_results == 0 {
            self.max_results = default_search_max_results();
        }
        self.max_results = self.max_results.min(20);
    }

    /// The backend that will actually be used, downgrading to DuckDuckGo when
    /// the selected backend lacks the credentials/endpoint it needs. This keeps
    /// search working (degraded) instead of hard-failing on a misconfiguration.
    pub fn effective_backend(&self) -> SearchBackend {
        match self.backend {
            SearchBackend::Searxng if self.searxng_base_url.trim().is_empty() => {
                SearchBackend::Duckduckgo
            }
            SearchBackend::Brave if self.brave_api_key.trim().is_empty() => {
                SearchBackend::Duckduckgo
            }
            SearchBackend::Tavily if self.tavily_api_key.trim().is_empty() => {
                SearchBackend::Duckduckgo
            }
            SearchBackend::Specstream if self.specstream_api_key.trim().is_empty() => {
                SearchBackend::Duckduckgo
            }
            SearchBackend::Aimlapi if self.aimlapi_api_key.trim().is_empty() => {
                SearchBackend::Duckduckgo
            }
            SearchBackend::Searchapi if self.searchapi_api_key.trim().is_empty() => {
                SearchBackend::Duckduckgo
            }
            other => other,
        }
    }
}

/// Render structured hits into the numbered text block the agent consumes.
pub fn format_search_hits(hits: &[SearchItem]) -> String {
    let mut output = String::new();
    for (i, item) in hits.iter().enumerate() {
        let site = item
            .source_site
            .as_deref()
            .map(|site| format!(" ({site})"))
            .unwrap_or_default();
        output.push_str(&format!(
            "{}. {}{}\n   {}\n   {}\n\n",
            i + 1,
            item.title,
            site,
            item.url,
            item.snippet
        ));
    }
    output
}

/// Run a search via the configured provider and return structured hits,
/// transparently falling back to DuckDuckGo when the provider is misconfigured.
pub async fn search_with_provider(
    query: &str,
    config: &SearchProviderConfig,
    timeout_secs: u64,
) -> Result<Vec<SearchItem>, String> {
    let max = config.max_results.clamp(1, 20);
    let t = timeout_secs.max(1);
    match config.effective_backend() {
        SearchBackend::Duckduckgo => ddg_hits(query, t, max).await,
        SearchBackend::Searxng => searxng_hits(query, &config.searxng_base_url, t, max).await,
        SearchBackend::Brave => brave_hits(query, &config.brave_api_key, t, max).await,
        SearchBackend::Tavily => tavily_hits(query, &config.tavily_api_key, t, max).await,
        SearchBackend::Keenable => keenable_hits(query, &config.keenable_api_key, t, max).await,
        SearchBackend::Specstream => {
            specstream_hits(query, &config.specstream_api_key, t, max).await
        }
        SearchBackend::Aimlapi => aimlapi_hits(query, &config.aimlapi_api_key, t, max).await,
        SearchBackend::Searchapi => searchapi_hits(query, &config.searchapi_api_key, t, max).await,
    }
}

async fn ddg_hits(query: &str, timeout_secs: u64, max: usize) -> Result<Vec<SearchItem>, String> {
    let encoded = urlencoding::encode(query);
    let url = format!("https://html.duckduckgo.com/html/?q={encoded}");
    let client = http_client(timeout_secs);
    let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let body = resp.text().await.map_err(|e| e.to_string())?;
    Ok(extract_ddg_results(&body, max))
}

#[derive(Deserialize)]
struct SearxResponse {
    #[serde(default)]
    results: Vec<SearxResult>,
}

#[derive(Deserialize)]
struct SearxResult {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    content: String,
}

async fn searxng_hits(
    query: &str,
    base_url: &str,
    timeout_secs: u64,
    max: usize,
) -> Result<Vec<SearchItem>, String> {
    let encoded = urlencoding::encode(query);
    let url = format!("{base_url}/search?q={encoded}&format=json");
    let client = http_client(timeout_secs);
    let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let parsed: SearxResponse = resp.json().await.map_err(|e| e.to_string())?;
    Ok(parsed
        .results
        .into_iter()
        .filter(|r| !r.url.is_empty())
        .take(max)
        .map(|r| SearchItem {
            title: r.title,
            url: r.url,
            snippet: r.content,
            source_site: None,
        })
        .collect())
}

#[derive(Deserialize)]
struct BraveResponse {
    #[serde(default)]
    web: Option<BraveWeb>,
}

#[derive(Deserialize)]
struct BraveWeb {
    #[serde(default)]
    results: Vec<BraveResult>,
}

#[derive(Deserialize)]
struct BraveResult {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    description: String,
}

async fn brave_hits(
    query: &str,
    api_key: &str,
    timeout_secs: u64,
    max: usize,
) -> Result<Vec<SearchItem>, String> {
    let encoded = urlencoding::encode(query);
    let url = format!("https://api.search.brave.com/res/v1/web/search?q={encoded}&count={max}");
    let client = http_client(timeout_secs);
    let resp = client
        .get(&url)
        .header("Accept", "application/json")
        .header("X-Subscription-Token", api_key)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let parsed: BraveResponse = resp.json().await.map_err(|e| e.to_string())?;
    Ok(parsed
        .web
        .map(|w| w.results)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| !r.url.is_empty())
        .take(max)
        .map(|r| SearchItem {
            title: r.title,
            url: r.url,
            snippet: r.description,
            source_site: None,
        })
        .collect())
}

#[derive(Serialize)]
struct TavilyRequest<'a> {
    api_key: &'a str,
    query: &'a str,
    max_results: usize,
}

#[derive(Deserialize)]
struct TavilyResponse {
    #[serde(default)]
    results: Vec<TavilyResult>,
}

#[derive(Deserialize)]
struct TavilyResult {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    content: String,
}

async fn tavily_hits(
    query: &str,
    api_key: &str,
    timeout_secs: u64,
    max: usize,
) -> Result<Vec<SearchItem>, String> {
    let client = http_client(timeout_secs);
    let resp = client
        .post("https://api.tavily.com/search")
        .json(&TavilyRequest {
            api_key,
            query,
            max_results: max,
        })
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let parsed: TavilyResponse = resp.json().await.map_err(|e| e.to_string())?;
    Ok(parsed
        .results
        .into_iter()
        .filter(|r| !r.url.is_empty())
        .take(max)
        .map(|r| SearchItem {
            title: r.title,
            url: r.url,
            snippet: r.content,
            source_site: None,
        })
        .collect())
}

#[derive(Serialize)]
struct KeenableRequest<'a> {
    query: &'a str,
    max_results: usize,
}

#[derive(Deserialize)]
struct KeenableResponse {
    #[serde(default)]
    results: Vec<KeenableResult>,
}

#[derive(Deserialize)]
struct KeenableResult {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    snippet: String,
    #[serde(default)]
    description: String,
}

fn keenable_request(
    client: &reqwest::Client,
    query: &str,
    api_key: &str,
    max: usize,
) -> reqwest::RequestBuilder {
    let api_key = api_key.trim();
    let builder = if api_key.is_empty() {
        client
            .post("https://api.keenable.ai/v1/search/public")
            .header("X-Keenable-Title", "MicroClaw")
    } else {
        client
            .post("https://api.keenable.ai/v1/search")
            .header("X-API-Key", api_key)
    };
    builder.json(&KeenableRequest {
        query,
        max_results: max,
    })
}

async fn keenable_hits(
    query: &str,
    api_key: &str,
    timeout_secs: u64,
    max: usize,
) -> Result<Vec<SearchItem>, String> {
    let client = http_client(timeout_secs);
    let resp = keenable_request(&client, query, api_key, max)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let parsed: KeenableResponse = resp.json().await.map_err(|e| e.to_string())?;
    Ok(parsed
        .results
        .into_iter()
        .filter(|r| !r.url.is_empty())
        .take(max)
        .map(|r| SearchItem {
            title: r.title,
            url: r.url,
            snippet: if r.snippet.trim().is_empty() {
                r.description
            } else {
                r.snippet
            },
            source_site: None,
        })
        .collect())
}

#[derive(Deserialize)]
struct SpecstreamResponse {
    data: SpecstreamData,
}

#[derive(Deserialize)]
struct SpecstreamData {
    #[serde(default)]
    sources: Vec<SpecstreamSource>,
}

#[derive(Deserialize)]
struct SpecstreamSource {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    snippet: String,
}

fn specstream_request(
    client: &reqwest::Client,
    query: &str,
    api_key: &str,
    max: usize,
) -> reqwest::RequestBuilder {
    let encoded = urlencoding::encode(query);
    let url = format!("https://api.specstream.ai/v1/web-search?q={encoded}&num={max}&speed=fast");
    client.get(&url).bearer_auth(api_key.trim())
}

async fn specstream_hits(
    query: &str,
    api_key: &str,
    timeout_secs: u64,
    max: usize,
) -> Result<Vec<SearchItem>, String> {
    let client = http_client(timeout_secs);
    let resp = specstream_request(&client, query, api_key, max)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let parsed: SpecstreamResponse = resp.json().await.map_err(|e| e.to_string())?;
    Ok(parsed
        .data
        .sources
        .into_iter()
        .filter(|r| !r.url.is_empty())
        .take(max)
        .map(|r| SearchItem {
            title: r.title,
            url: r.url,
            snippet: r.snippet,
            source_site: None,
        })
        .collect())
}

const AIMLAPI_TOOLS_HOST: &str = "tools.aimlapi.com";

/// Redirects are followed only within `tools.aimlapi.com` over HTTPS, so the
/// Bearer key is never replayed to another host.
fn aimlapi_redirect_allowed(url: &reqwest::Url) -> bool {
    url.scheme() == "https" && url.host_str() == Some(AIMLAPI_TOOLS_HOST)
}

fn aimlapi_http_client(timeout_secs: u64) -> reqwest::Client {
    static CLIENTS: OnceLock<Mutex<HashMap<u64, reqwest::Client>>> = OnceLock::new();
    let cache = CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(client) = cache.get(&timeout_secs) {
        return client.clone();
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 || !aimlapi_redirect_allowed(attempt.url()) {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .user_agent("MicroClaw/1.0")
        .build()
        .expect("failed to build HTTP client");
    cache.insert(timeout_secs, client.clone());
    client
}

#[derive(Serialize)]
struct AimlapiRunRequest<'a> {
    tool: &'static str,
    input: AimlapiSearchInput<'a>,
}

#[derive(Serialize)]
struct AimlapiSearchInput<'a> {
    query: &'a str,
    max_results: usize,
}

#[derive(Deserialize)]
struct AimlapiRunResponse {
    #[serde(default)]
    is_error: bool,
    #[serde(default)]
    status: String,
    #[serde(default)]
    output: Option<AimlapiSearchOutput>,
}

#[derive(Deserialize)]
struct AimlapiSearchOutput {
    #[serde(default)]
    results: Vec<AimlapiSearchResult>,
}

#[derive(Deserialize)]
struct AimlapiSearchResult {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    snippet: String,
}

fn aimlapi_request(
    client: &reqwest::Client,
    query: &str,
    api_key: &str,
    max: usize,
) -> reqwest::RequestBuilder {
    client
        .post(format!("https://{AIMLAPI_TOOLS_HOST}/v1/tools/run"))
        .bearer_auth(api_key.trim())
        .json(&AimlapiRunRequest {
            tool: "web/search",
            input: AimlapiSearchInput {
                query,
                max_results: max,
            },
        })
}

fn aimlapi_parse_hits(parsed: AimlapiRunResponse, max: usize) -> Result<Vec<SearchItem>, String> {
    if parsed.is_error {
        return Err(format!("AI/ML API tool run failed ({})", parsed.status));
    }
    Ok(parsed
        .output
        .map(|o| o.results)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| !r.url.is_empty())
        .take(max)
        .map(|r| SearchItem {
            title: r.title,
            url: r.url,
            snippet: r.snippet,
            source_site: None,
        })
        .collect())
}

async fn aimlapi_hits(
    query: &str,
    api_key: &str,
    timeout_secs: u64,
    max: usize,
) -> Result<Vec<SearchItem>, String> {
    let client = aimlapi_http_client(timeout_secs);
    let resp = aimlapi_request(&client, query, api_key, max)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let parsed: AimlapiRunResponse = resp.json().await.map_err(|e| e.to_string())?;
    aimlapi_parse_hits(parsed, max)
}

#[derive(Deserialize)]
struct SearchapiResponse {
    #[serde(default)]
    search_metadata: Option<SearchapiMetadata>,
    #[serde(default)]
    error: Option<serde_json::Value>,
    #[serde(default)]
    organic_results: Option<Vec<SearchapiResult>>,
}

#[derive(Deserialize)]
struct SearchapiMetadata {
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct SearchapiResult {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    link: Option<String>,
    #[serde(default)]
    snippet: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

impl SearchapiResult {
    /// The publisher's host, or its name when the row has no `domain`. The name
    /// can carry an author ("Medium · Jane"), which is not part of the site.
    fn site(&self) -> Option<String> {
        let name = self.source.as_deref().and_then(|s| s.split(" · ").next());
        [self.domain.as_deref(), name]
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|site| !site.is_empty())
            .map(str::to_string)
    }
}

/// The `error` text SearchApi sends when Google has nothing for the query.
const SEARCHAPI_NO_RESULTS: &str = "Google didn't return any results.";

/// Whether `url` is a Google redirect. Its host is not the publisher's, and
/// fetching it usually returns a Google page instead of the publisher's.
pub fn is_google_redirect(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| {
        matches!(u.host_str(), Some("google.com" | "www.google.com"))
            && matches!(u.path(), "/goto" | "/url")
    })
}

fn searchapi_request(
    client: &reqwest::Client,
    query: &str,
    api_key: &str,
) -> Result<reqwest::RequestBuilder, String> {
    let api_key = api_key.trim();
    if !api_key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("searchapi_api_key has characters an HTTP header cannot carry".into());
    }
    let encoded = urlencoding::encode(query);
    let url = format!("https://www.searchapi.io/api/v1/search?engine=google&q={encoded}");
    Ok(client.get(&url).bearer_auth(api_key))
}

fn searchapi_parse_hits(parsed: SearchapiResponse, max: usize) -> Result<Vec<SearchItem>, String> {
    match parsed.error {
        Some(error) if error.as_str() == Some(SEARCHAPI_NO_RESULTS) => return Ok(Vec::new()),
        Some(_) => return Err("SearchApi reported a failed search".into()),
        None => {}
    }
    let status = parsed.search_metadata.and_then(|m| m.status);
    if status.as_deref().is_some_and(|s| s != "Success") {
        return Err("SearchApi did not complete the search".into());
    }
    let rows = match parsed.organic_results {
        Some(rows) => rows,
        // A finished search without organic results has no list at all.
        None if status.is_some() => return Ok(Vec::new()),
        None => return Err("unexpected SearchApi response".into()),
    };
    let had_rows = !rows.is_empty();
    let hits: Vec<SearchItem> = rows
        .into_iter()
        .filter_map(|r| {
            let site = r.site();
            let url = r.link.filter(|link| !link.trim().is_empty())?;
            let source_site = site.filter(|_| is_google_redirect(&url));
            Some(SearchItem {
                title: r.title.unwrap_or_default(),
                url,
                snippet: r.snippet.unwrap_or_default(),
                source_site,
            })
        })
        .take(max)
        .collect();
    if had_rows && hits.is_empty() {
        return Err("SearchApi returned results without links".into());
    }
    Ok(hits)
}

async fn searchapi_hits(
    query: &str,
    api_key: &str,
    timeout_secs: u64,
    max: usize,
) -> Result<Vec<SearchItem>, String> {
    let client = http_client(timeout_secs);
    let resp = searchapi_request(&client, query, api_key)?
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let parsed: SearchapiResponse = resp.json().await.map_err(|e| e.to_string())?;
    searchapi_parse_hits(parsed, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_backend_is_duckduckgo() {
        let cfg = SearchProviderConfig::default();
        assert_eq!(cfg.backend, SearchBackend::Duckduckgo);
        assert_eq!(cfg.effective_backend(), SearchBackend::Duckduckgo);
        assert_eq!(cfg.max_results, 8);
    }

    #[test]
    fn effective_backend_downgrades_when_unconfigured() {
        let cfg = SearchProviderConfig {
            backend: SearchBackend::Searxng,
            ..Default::default()
        };
        assert_eq!(cfg.effective_backend(), SearchBackend::Duckduckgo);

        let cfg = SearchProviderConfig {
            backend: SearchBackend::Brave,
            ..Default::default()
        };
        assert_eq!(cfg.effective_backend(), SearchBackend::Duckduckgo);

        let cfg = SearchProviderConfig {
            backend: SearchBackend::Tavily,
            tavily_api_key: "tvly-xxx".into(),
            ..Default::default()
        };
        assert_eq!(cfg.effective_backend(), SearchBackend::Tavily);
    }

    #[test]
    fn keenable_works_without_a_key() {
        let cfg = SearchProviderConfig {
            backend: SearchBackend::Keenable,
            ..Default::default()
        };
        assert_eq!(cfg.effective_backend(), SearchBackend::Keenable);

        let client = reqwest::Client::new();
        let req = keenable_request(&client, "rust", "", 5).build().unwrap();
        assert_eq!(
            req.url().as_str(),
            "https://api.keenable.ai/v1/search/public"
        );
        assert_eq!(req.headers().get("X-Keenable-Title").unwrap(), "MicroClaw");

        let req = keenable_request(&client, "rust", " kn-test ", 5)
            .build()
            .unwrap();
        assert_eq!(req.url().as_str(), "https://api.keenable.ai/v1/search");
        assert_eq!(req.headers().get("X-API-Key").unwrap(), "kn-test");
    }

    #[test]
    fn specstream_needs_a_key() {
        let cfg = SearchProviderConfig {
            backend: SearchBackend::Specstream,
            ..Default::default()
        };
        assert_eq!(cfg.effective_backend(), SearchBackend::Duckduckgo);

        let cfg = SearchProviderConfig {
            backend: SearchBackend::Specstream,
            specstream_api_key: "ss-test".into(),
            ..Default::default()
        };
        assert_eq!(cfg.effective_backend(), SearchBackend::Specstream);

        let client = reqwest::Client::new();
        let req = specstream_request(&client, "rust async", " ss-test ", 5)
            .build()
            .unwrap();
        assert_eq!(
            req.url().as_str(),
            "https://api.specstream.ai/v1/web-search?q=rust%20async&num=5&speed=fast"
        );
        assert_eq!(
            req.headers().get("Authorization").unwrap(),
            "Bearer ss-test"
        );
    }

    #[test]
    fn specstream_reply_reads_data_sources() {
        let body = r#"{"data": {"query": "rust", "sources": [
            {"url": "https://www.rust-lang.org/", "title": "Rust", "site": "rust-lang.org",
             "snippet": "A language empowering everyone.", "cited": false,
             "published": "2026-10-30"},
            {"url": "", "title": "no url", "site": "", "snippet": "", "cited": false}
        ]}}"#;
        let parsed: SpecstreamResponse = serde_json::from_str(body).unwrap();
        let sources = parsed.data.sources;
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0].url, "https://www.rust-lang.org/");
        assert_eq!(sources[0].title, "Rust");
        assert_eq!(sources[0].snippet, "A language empowering everyone.");
    }

    #[test]
    fn aimlapi_needs_a_key() {
        let cfg = SearchProviderConfig {
            backend: SearchBackend::Aimlapi,
            ..Default::default()
        };
        assert_eq!(cfg.effective_backend(), SearchBackend::Duckduckgo);

        let cfg: SearchProviderConfig =
            serde_json::from_str(r#"{"backend": "aimlapi", "aimlapi_api_key": "aiml-test"}"#)
                .unwrap();
        assert_eq!(cfg.effective_backend(), SearchBackend::Aimlapi);
    }

    #[test]
    fn aimlapi_request_goes_to_the_toolbox_host_only() {
        let client = reqwest::Client::new();
        let req = aimlapi_request(&client, "rust async", " aiml-test ", 5)
            .build()
            .unwrap();
        assert_eq!(req.method(), reqwest::Method::POST);
        assert_eq!(req.url().as_str(), "https://tools.aimlapi.com/v1/tools/run");
        assert_eq!(
            req.headers().get("Authorization").unwrap(),
            "Bearer aiml-test"
        );
        let body: serde_json::Value =
            serde_json::from_slice(req.body().unwrap().as_bytes().unwrap()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "tool": "web/search",
                "input": {"query": "rust async", "max_results": 5}
            })
        );
    }

    #[test]
    fn aimlapi_redirects_stay_on_the_toolbox_host() {
        let ok = |u: &str| aimlapi_redirect_allowed(&reqwest::Url::parse(u).unwrap());
        assert!(ok("https://tools.aimlapi.com/v1/tools/run"));
        assert!(!ok("http://tools.aimlapi.com/v1/tools/run"));
        assert!(!ok("https://api.aimlapi.com/v1/tools/run"));
        assert!(!ok("https://tools.aimlapi.com.evil.example/v1/tools/run"));
        assert!(!ok("https://evil.example/?h=tools.aimlapi.com"));
    }

    #[tokio::test]
    async fn aimlapi_key_is_not_sent_to_a_redirect_target() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // `other` stands in for a foreign host; it records anything it receives.
        let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other_url = format!("http://{}/steal", other.local_addr().unwrap());
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_url = format!("http://{}/v1/tools/run", first.local_addr().unwrap());

        tokio::spawn(async move {
            let (mut sock, _) = first.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let reply = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {other_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(reply.as_bytes()).await;
        });
        let seen = tokio::spawn(async move {
            let accepted =
                tokio::time::timeout(std::time::Duration::from_secs(2), other.accept()).await;
            let Ok(Ok((mut sock, _))) = accepted else {
                return None;
            };
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            Some(String::from_utf8_lossy(&buf[..n]).to_string())
        });

        let client = aimlapi_http_client(5);
        let resp = client
            .post(&first_url)
            .bearer_auth("aiml-test")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 307);
        assert_eq!(seen.await.unwrap(), None, "redirect target was contacted");
    }

    #[test]
    fn aimlapi_reply_reads_output_results() {
        let body = r#"{"id": "R1", "tool": "web/search", "status": "completed",
            "is_error": false, "output": {"results": [
            {"url": "https://rust-lang.org/", "title": "Rust", "snippet": "Fast and reliable."},
            {"url": "", "title": "no url", "snippet": ""},
            {"url": "https://doc.rust-lang.org/", "title": "Docs", "snippet": "Docs",
             "published_at": "2026-12-02T11:40:34.000Z"}
        ]}, "cost": {"actual_usd": 0.0091}}"#;
        let parsed: AimlapiRunResponse = serde_json::from_str(body).unwrap();
        let hits = aimlapi_parse_hits(parsed, 5).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].url, "https://rust-lang.org/");
        assert_eq!(hits[0].title, "Rust");
        assert_eq!(hits[0].snippet, "Fast and reliable.");

        let failed: AimlapiRunResponse =
            serde_json::from_str(r#"{"status": "failed", "is_error": true, "output": null}"#)
                .unwrap();
        assert!(aimlapi_parse_hits(failed, 5).is_err());
    }

    #[test]
    fn searchapi_needs_a_key() {
        let cfg = SearchProviderConfig {
            backend: SearchBackend::Searchapi,
            ..Default::default()
        };
        assert_eq!(cfg.effective_backend(), SearchBackend::Duckduckgo);

        let mut cfg: SearchProviderConfig =
            serde_json::from_str(r#"{"backend": "searchapi", "searchapi_api_key": " sa-test "}"#)
                .unwrap();
        cfg.normalize();
        assert_eq!(cfg.searchapi_api_key, "sa-test");
        assert_eq!(cfg.effective_backend(), SearchBackend::Searchapi);
    }

    #[test]
    fn searchapi_request_sends_the_key_only_in_the_header() {
        let client = reqwest::Client::new();
        let req = searchapi_request(&client, "rust & async", " sa-test ")
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(req.method(), reqwest::Method::GET);
        assert_eq!(
            req.url().as_str(),
            "https://www.searchapi.io/api/v1/search?engine=google&q=rust%20%26%20async"
        );
        assert_eq!(
            req.headers().get("Authorization").unwrap(),
            "Bearer sa-test"
        );

        for bad in ["sa\ntest", "sa-tést"] {
            let err = searchapi_request(&client, "rust", bad).unwrap_err();
            assert!(!err.contains(bad), "{err}");
        }
    }

    fn searchapi_parse(body: &str, max: usize) -> Result<Vec<SearchItem>, String> {
        searchapi_parse_hits(serde_json::from_str(body).unwrap(), max)
    }

    #[test]
    fn searchapi_names_the_site_behind_a_redirect() {
        let body = r#"{"search_metadata": {"status": "Success"}, "organic_results": [
            {"title": "Rust", "link": "https://rust-lang.org/", "domain": "rust-lang.org",
             "snippet": "Fast and reliable."},
            {"title": "Tokio", "link": "https://www.google.com/goto?url=abc",
             "domain": "tokio.rs", "snippet": "An async runtime."},
            {"title": "No site", "link": "https://www.google.com/goto?url=def"},
            {"title": "No link", "snippet": "dropped"},
            {"title": "Fourth", "link": "https://d.example/", "source": "D"},
            {"title": "Post", "link": "https://www.google.com/goto?url=ghi",
             "domain": "", "source": "Medium · Jane"}
        ]}"#;
        let hits = searchapi_parse(body, 3).unwrap();
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].source_site, None);
        assert_eq!(hits[1].source_site.as_deref(), Some("tokio.rs"));
        assert_eq!(hits[2].source_site, None);
        assert_eq!(hits[2].snippet, "");
        let all = searchapi_parse(body, 20).unwrap();
        assert_eq!(all.len(), 5);
        assert_eq!(all[3].source_site, None);
        assert_eq!(all[4].source_site.as_deref(), Some("Medium"));

        let out = format_search_hits(&hits);
        assert!(out.contains("1. Rust\n   https://rust-lang.org/\n   Fast and reliable.\n"));
        assert!(out.contains("2. Tokio (tokio.rs)\n   https://www.google.com/goto?url=abc\n"));
        assert!(out.contains("3. No site\n"));
    }

    #[test]
    fn searchapi_tells_no_results_from_failures() {
        for empty in [
            r#"{"error": "Google didn't return any results."}"#,
            r#"{"search_metadata": {"status": "Success"}}"#,
            r#"{"search_metadata": {"status": "Success"}, "organic_results": []}"#,
            r#"{"organic_results": []}"#,
        ] {
            assert!(searchapi_parse(empty, 5).unwrap().is_empty(), "{empty}");
        }
        for failed in [
            r#"{"error": "upstream detail", "organic_results": [{"link": "https://a.example"}]}"#,
            r#"{"search_metadata": {"status": "Processing"}, "organic_results": []}"#,
            r#"{"search_metadata": {}}"#,
            r#"{}"#,
            r#"{"search_metadata": {"status": "Success"}, "organic_results": [{"title": "x"}]}"#,
        ] {
            let err = searchapi_parse(failed, 5).unwrap_err();
            assert!(!err.contains("upstream detail"), "{err}");
        }
    }

    #[test]
    fn google_redirects_are_matched_by_host_and_path() {
        assert!(is_google_redirect("https://www.google.com/goto?url=abc"));
        assert!(is_google_redirect("https://google.com/url?q=abc"));
        assert!(!is_google_redirect("https://www.google.com/maps"));
        assert!(!is_google_redirect("https://google.com.example/goto?url=a"));
        assert!(!is_google_redirect("https://a.example/goto?u=google.com"));
    }

    #[test]
    fn normalize_trims_and_bounds() {
        let mut cfg = SearchProviderConfig {
            backend: SearchBackend::Searxng,
            searxng_base_url: "  http://localhost:8888/  ".into(),
            brave_api_key: "  k  ".into(),
            max_results: 0,
            ..Default::default()
        };
        cfg.normalize();
        assert_eq!(cfg.searxng_base_url, "http://localhost:8888");
        assert_eq!(cfg.brave_api_key, "k");
        assert_eq!(cfg.max_results, 8);
        assert_eq!(cfg.effective_backend(), SearchBackend::Searxng);
    }

    #[test]
    fn format_hits_numbers_results() {
        let hits = vec![
            SearchItem {
                title: "A".into(),
                url: "https://a.example".into(),
                snippet: "sa".into(),
                source_site: None,
            },
            SearchItem {
                title: "B".into(),
                url: "https://b.example".into(),
                snippet: "sb".into(),
                source_site: None,
            },
        ];
        let out = format_search_hits(&hits);
        assert!(out.contains("1. A"));
        assert!(out.contains("2. B"));
        assert!(out.contains("https://a.example"));
    }
}
