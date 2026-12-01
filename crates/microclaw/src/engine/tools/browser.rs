use std::path::PathBuf;

use async_trait::async_trait;
use serde_json::json;
use tracing::info;

use crate::engine::internal::tool_runtime::command_runner::agent_browser_program;
use crate::protocol::llm_types::ToolDefinition;
use crate::protocol::text::floor_char_boundary;

use super::{auth_context_from_input, schema_object, Tool, ToolResult};

pub struct BrowserTool {
    data_dir: PathBuf,
    default_timeout_secs: u64,
    allow_private_network: bool,
}

fn split_browser_command(command: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for ch in command.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }

        if ch == '\\' {
            escaped = true;
            continue;
        }

        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }

        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }

        if ch.is_whitespace() {
            if !current.is_empty() {
                args.push(current.clone());
                current.clear();
            }
            continue;
        }

        current.push(ch);
    }

    if escaped {
        current.push('\\');
    }
    if quote.is_some() {
        return Err("unclosed quote".into());
    }
    if !current.is_empty() {
        args.push(current);
    }
    Ok(args)
}

/// The local file paths a browser command reads or writes: `upload <sel>
/// <files…>`, `screenshot [path]`, `pdf <path>`, `state save|load <path>`.
fn browser_file_args(args: &[String]) -> Vec<&str> {
    fn non_flags(rest: &[String]) -> Vec<&str> {
        rest.iter()
            .map(String::as_str)
            .filter(|a| !a.starts_with('-'))
            .collect()
    }
    match args.first().map(String::as_str) {
        Some("upload") => args.get(2..).map(non_flags).unwrap_or_default(),
        Some("screenshot") | Some("pdf") => args.get(1..).map(non_flags).unwrap_or_default(),
        Some("state") if matches!(args.get(1).map(String::as_str), Some("save" | "load")) => {
            args.get(2..).map(non_flags).unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

/// The browser runs outside the file tools, so the same path guard applies
/// to the files it uploads or writes (no `~/.ssh/id_rsa` upload, no
/// symlinked target).
fn check_browser_file_args(args: &[String]) -> Result<(), String> {
    for path in browser_file_args(args) {
        let expanded = shellexpand::tilde(path).into_owned();
        crate::engine::internal::tool_runtime::path_guard::check_path(&expanded)?;
    }
    Ok(())
}

/// The URL a navigation command (`open <url>`, `tab new <url>`) goes to.
fn browser_nav_url(args: &[String]) -> Option<&str> {
    fn first_non_flag(rest: &[String]) -> Option<&str> {
        rest.iter()
            .map(String::as_str)
            .find(|a| !a.starts_with('-'))
    }
    match args.first().map(String::as_str) {
        Some("open" | "goto" | "navigate") => args.get(1..).and_then(first_non_flag),
        Some("tab") if args.get(1).map(String::as_str) == Some("new") => {
            args.get(2..).and_then(first_non_flag)
        }
        _ => None,
    }
}

/// Screen a navigation target like a `web_fetch` URL: only http(s) (and
/// `about:blank`), never cloud metadata hosts, and no loopback / private /
/// link-local address unless `allow_private` (local dev servers).
/// Redirects and links followed inside the page are not covered: the
/// browser resolves those itself.
fn check_browser_nav_url(raw: &str, allow_private: bool) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok(());
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let url = reqwest::Url::parse(&with_scheme).map_err(|e| format!("invalid URL '{raw}': {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "browser navigation to '{}:' URLs is not allowed",
            url.scheme()
        ));
    }
    use crate::engine::internal::tool_runtime::url_safety;
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if url_safety::is_metadata_host(&host) {
        return Err(format!(
            "URL host '{host}' points at an internal metadata endpoint"
        ));
    }
    if allow_private {
        return Ok(());
    }
    url_safety::check_url_private_ip(&url)
        .map_err(|e| format!("{e}. Set browser_allow_private_network: true to test local servers."))
}

impl BrowserTool {
    pub fn new(data_dir: &str) -> Self {
        BrowserTool {
            data_dir: PathBuf::from(data_dir).join("groups"),
            default_timeout_secs: 30,
            allow_private_network: false,
        }
    }

    /// `browser_allow_private_network`: let navigation reach loopback and
    /// private addresses (cloud metadata hosts stay blocked).
    pub fn with_private_network(mut self, allow: bool) -> Self {
        self.allow_private_network = allow;
        self
    }

    pub fn with_default_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.default_timeout_secs = timeout_secs;
        self
    }

    fn profile_path(&self, chat_id: i64) -> PathBuf {
        self.data_dir
            .join(chat_id.to_string())
            .join("browser-profile")
    }

    fn session_name_for_chat(chat_id: i64) -> String {
        let normalized = if chat_id < 0 {
            format!("neg{}", chat_id.unsigned_abs())
        } else {
            chat_id.to_string()
        };
        format!("microclaw-chat-{normalized}")
    }
}

#[async_trait]
impl Tool for BrowserTool {
    fn name(&self) -> &str {
        "browser"
    }

    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "browser".into(),
            description: "Headless browser automation via agent-browser CLI. Browser state (cookies, localStorage, login sessions) persists across calls and across conversations.\n\n\
                ## Basic workflow\n\
                1. `open <url>` — navigate to a URL\n\
                2. `snapshot -i` — get interactive elements with refs (@e1, @e2, ...)\n\
                3. `click @e1` / `fill @e2 \"text\"` — interact with elements\n\
                4. `get text @e3` — extract text content\n\
                5. Always run `snapshot -i` after navigation or interaction to see updated state\n\n\
                ## All available commands\n\
                **Navigation**: open, back, forward, reload, close\n\
                **Interaction**: click, dblclick, fill, type, press, hover, select, check, uncheck, upload, drag\n\
                **Scrolling**: scroll <dir> [px], scrollintoview <sel>\n\
                **Data extraction**: get text/html/value/attr/title/url/count/box <sel>\n\
                **State checks**: is visible/enabled/checked <sel>\n\
                **Snapshot**: snapshot (-i for interactive only, -c for compact)\n\
                **Screenshot/PDF**: screenshot [path] (--full for full page), pdf <path>\n\
                **JavaScript**: eval <js>\n\
                **Cookies**: cookies, cookies set <name> <val>, cookies clear\n\
                **Storage**: storage local [key], storage local set <k> <v>, storage local clear (same for session)\n\
                **Tabs**: tab, tab new [url], tab <n>, tab close [n]\n\
                **Frames**: frame <sel>, frame main\n\
                **Dialogs**: dialog accept [text], dialog dismiss\n\
                **Viewport**: set viewport <w> <h>, set device <name>, set media dark/light\n\
                **Network**: network route <url> [--abort|--body <json>], network requests\n\
                **Wait**: wait <sel|ms|--text|--url|--load|--fn>\n\
                **Auth state**: state save <path>, state load <path>\n\
                **Semantic find**: find role/text/label/placeholder <value> <action> [input]".into(),
            input_schema: schema_object(
                json!({
                    "command": {
                        "type": "string",
                        "description": "The agent-browser command to run (e.g. `open https://example.com`, `snapshot -i`, `fill @e2 \"hello\"`)"
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "description": "Timeout in seconds (defaults to configured tool timeout budget)"
                    }
                }),
                &["command"],
            ),
        }
    }

    async fn execute(&self, input: serde_json::Value) -> ToolResult {
        let command = match input.get("command").and_then(|v| v.as_str()) {
            Some(c) => c,
            None => return ToolResult::error("Missing 'command' parameter".into()),
        };

        let timeout_secs = input
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(self.default_timeout_secs);

        let auth = auth_context_from_input(&input);

        let session_name = auth
            .as_ref()
            .map(|auth| Self::session_name_for_chat(auth.caller_chat_id))
            .unwrap_or_else(|| "microclaw".to_string());

        let mut args = vec!["--session".to_string(), session_name];
        if let Some(auth) = auth.as_ref() {
            let path = self.profile_path(auth.caller_chat_id);
            args.push("--profile".to_string());
            args.push(path.to_string_lossy().to_string());
        }

        let command_args = match split_browser_command(command) {
            Ok(parts) if !parts.is_empty() => parts,
            Ok(_) => return ToolResult::error("Empty browser command".into()),
            Err(e) => {
                return ToolResult::error(format!(
                    "Invalid browser command syntax (quote parsing failed): {e}"
                ));
            }
        };
        if let Err(e) = check_browser_file_args(&command_args) {
            return ToolResult::error(e).with_error_type("path_policy_blocked");
        }
        if let Some(url) = browser_nav_url(&command_args) {
            if let Err(e) = check_browser_nav_url(url, self.allow_private_network) {
                return ToolResult::error(e).with_error_type("url_policy_blocked");
            }
        }
        args.extend(command_args);

        let program = agent_browser_program();
        info!("Executing browser command via '{}'", program);

        let mut cmd = tokio::process::Command::new(&program);
        cmd.args(&args);
        for secret in
            crate::engine::internal::tool_runtime::command_runner::inherited_server_secrets()
        {
            cmd.env_remove(secret);
        }
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), cmd.output()).await;

        match result {
            Ok(Ok(output)) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let exit_code = output.status.code().unwrap_or(-1);

                let mut result_text = String::new();
                if !stdout.is_empty() {
                    result_text.push_str(&stdout);
                }
                if !stderr.is_empty() {
                    if !result_text.is_empty() {
                        result_text.push('\n');
                    }
                    result_text.push_str("STDERR:\n");
                    result_text.push_str(&stderr);
                }
                if result_text.is_empty() {
                    result_text = format!("Command completed with exit code {exit_code}");
                }

                // Truncate very long output
                if result_text.len() > 30000 {
                    let cutoff = floor_char_boundary(&result_text, 30000);
                    result_text.truncate(cutoff);
                    result_text.push_str("\n... (output truncated)");
                }

                if exit_code == 0 {
                    ToolResult::success(result_text).with_status_code(exit_code)
                } else {
                    ToolResult::error(format!("Exit code {exit_code}\n{result_text}"))
                        .with_status_code(exit_code)
                        .with_error_type("process_exit")
                }
            }
            Ok(Err(e)) => ToolResult::error(format!("Failed to execute agent-browser: {e}"))
                .with_error_type("spawn_error"),
            Err(_) => ToolResult::error(format!(
                "Browser command timed out after {timeout_secs} seconds"
            ))
            .with_error_type("timeout"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn browser_file_arguments_go_through_the_path_guard() {
        let args = |c: &str| split_browser_command(c).unwrap();
        assert!(check_browser_file_args(&args("upload @e1 /home/u/.ssh/id_rsa")).is_err());
        assert!(check_browser_file_args(&args("screenshot --full /srv/app/.env")).is_err());
        assert!(check_browser_file_args(&args("state load /home/u/.aws/credentials")).is_err());
        assert!(check_browser_file_args(&args("upload @e1 ./report.pdf")).is_ok());
        assert!(check_browser_file_args(&args("open https://example.com/.env")).is_ok());
        assert!(check_browser_file_args(&args("fill @e2 \"~/.ssh/id_rsa\"")).is_ok());
    }

    #[test]
    fn navigation_targets_are_screened() {
        let args = |c: &str| split_browser_command(c).unwrap();
        assert_eq!(
            browser_nav_url(&args("open http://x.test")),
            Some("http://x.test")
        );
        assert_eq!(
            browser_nav_url(&args("tab new --bg http://x.test")),
            Some("http://x.test")
        );
        assert_eq!(browser_nav_url(&args("snapshot -i")), None);
        for blocked in [
            "http://localhost:3000",
            "127.0.0.1:8080",
            "http://[::1]/",
            "http://169.254.169.254/latest/meta-data",
            "http://2130706433/",
            "http://10.0.0.5",
            "file:///etc/passwd",
            "javascript:alert(1)",
        ] {
            assert!(check_browser_nav_url(blocked, false).is_err(), "{blocked}");
        }
        assert!(check_browser_nav_url("about:blank", false).is_ok());
        assert!(check_browser_nav_url("http://127.0.0.1:5173", true).is_ok());
        assert!(check_browser_nav_url("http://169.254.169.254/", true).is_err());
        assert!(check_browser_nav_url("http://metadata.google.internal/", true).is_err());
    }

    #[test]
    fn test_split_browser_command() {
        let args = split_browser_command("fill @e2 \"hello world\"").unwrap();
        assert_eq!(args, vec!["fill", "@e2", "hello world"]);
    }

    #[test]
    fn test_split_browser_command_unclosed_quote() {
        let err = split_browser_command("open \"https://example.com").unwrap_err();
        assert!(err.contains("unclosed quote"));
    }

    #[test]
    fn test_browser_tool_name_and_definition() {
        let tool = BrowserTool::new("/tmp/test-data");
        assert_eq!(tool.name(), "browser");
        let def = tool.definition();
        assert_eq!(def.name, "browser");
        assert!(def.description.contains("agent-browser"));
        assert!(def.description.contains("cookies"));
        assert!(def.description.contains("eval"));
        assert!(def.description.contains("pdf"));
        assert!(def.input_schema["properties"]["command"].is_object());
        assert!(def.input_schema["properties"]["timeout_secs"].is_object());
    }

    #[test]
    fn test_browser_profile_path() {
        let tool = BrowserTool::new("/tmp/test-data");
        let path = tool.profile_path(12345);
        assert_eq!(
            path,
            PathBuf::from("/tmp/test-data/groups/12345/browser-profile")
        );
    }

    #[test]
    fn test_browser_session_name_for_chat() {
        assert_eq!(
            BrowserTool::session_name_for_chat(12345),
            "microclaw-chat-12345"
        );
        assert_eq!(
            BrowserTool::session_name_for_chat(-100987),
            "microclaw-chat-neg100987"
        );
    }

    #[tokio::test]
    async fn test_browser_missing_command() {
        let tool = BrowserTool::new("/tmp/test-data");
        let result = tool.execute(json!({})).await;
        assert!(result.is_error);
        assert!(result.content.contains("Missing 'command'"));
    }
}
