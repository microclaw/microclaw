//! What setup can find out on its own, so the first answers are already
//! filled in: API keys in the environment, logins of other tools, coding
//! agents on PATH, the project in the current directory.

use std::path::{Path, PathBuf};

use crate::codex_auth::{codex_auth_file_has_access_token, qwen_oauth_file_has_access_token};

/// Environment variables that usually hold a provider's API key, first match
/// wins. Providers not listed use `<ID>_API_KEY`.
const KEY_ENV: &[(&str, &[&str])] = &[
    ("anthropic", &["ANTHROPIC_API_KEY"]),
    ("openai", &["OPENAI_API_KEY"]),
    ("deepseek", &["DEEPSEEK_API_KEY"]),
    ("openrouter", &["OPENROUTER_API_KEY"]),
    ("google", &["GEMINI_API_KEY", "GOOGLE_API_KEY"]),
    ("groq", &["GROQ_API_KEY"]),
    ("mistral", &["MISTRAL_API_KEY"]),
    ("xai", &["XAI_API_KEY"]),
    ("moonshot", &["MOONSHOT_API_KEY"]),
    ("zhipu", &["ZHIPU_API_KEY", "ZAI_API_KEY"]),
    ("minimax", &["MINIMAX_API_KEY"]),
    ("alibaba", &["DASHSCOPE_API_KEY"]),
    ("aliyun-bailian", &["DASHSCOPE_API_KEY"]),
    ("volcengine", &["ARK_API_KEY", "VOLCENGINE_API_KEY"]),
    ("together", &["TOGETHER_API_KEY"]),
    ("fireworks", &["FIREWORKS_API_KEY"]),
    ("cerebras", &["CEREBRAS_API_KEY"]),
    ("cohere", &["COHERE_API_KEY"]),
    ("deepinfra", &["DEEPINFRA_API_KEY"]),
    ("nvidia", &["NVIDIA_API_KEY"]),
    ("huggingface", &["HF_TOKEN", "HUGGINGFACE_API_KEY"]),
    ("stepfun", &["STEPFUN_API_KEY"]),
    ("tencent", &["HUNYUAN_API_KEY", "TENCENT_API_KEY"]),
    ("qianfan", &["QIANFAN_API_KEY"]),
    ("venice", &["VENICE_API_KEY"]),
    ("aimlapi", &["AIMLAPI_API_KEY"]),
    ("aiapi-network", &["AIAPI_NETWORK_API_KEY"]),
];

/// Providers shown first in the list, in this order.
pub(crate) const POPULAR: &[&str] = &[
    "anthropic",
    "openai",
    "deepseek",
    "google",
    "openrouter",
    "moonshot",
    "zhipu",
    "ollama",
];

/// How setup reads the environment (replaced in tests).
pub(crate) type EnvLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

pub(crate) fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Names of the variables that may hold `provider`'s key.
pub(crate) fn key_env_names(provider: &str) -> Vec<String> {
    let id = provider.to_ascii_lowercase();
    if let Some((_, names)) = KEY_ENV.iter().find(|(p, _)| *p == id) {
        return names.iter().map(|n| n.to_string()).collect();
    }
    let upper: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    vec![format!("{upper}_API_KEY")]
}

/// The first non-empty key variable for `provider`: `(variable, value)`.
pub(crate) fn key_in_env(provider: &str, env: EnvLookup<'_>) -> Option<(String, String)> {
    key_env_names(provider).into_iter().find_map(|name| {
        env(&name)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(|v| (name, v))
    })
}

/// A way to reach a model that needs no typing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadyProvider {
    pub provider: String,
    /// Where the credential comes from, for display.
    pub source: String,
    /// The key itself; empty for login-based providers.
    pub key: String,
}

/// Every provider that could work right now, most likely first.
pub(crate) fn ready_providers(env: EnvLookup<'_>, look_for_logins: bool) -> Vec<ReadyProvider> {
    let mut found = Vec::new();
    for provider in POPULAR {
        if let Some((name, key)) = key_in_env(provider, env) {
            found.push(ReadyProvider {
                provider: provider.to_string(),
                source: name,
                key,
            });
        }
    }
    for (provider, _) in KEY_ENV {
        if found
            .iter()
            .any(|f: &ReadyProvider| f.provider == *provider)
        {
            continue;
        }
        // Two ids share DASHSCOPE_API_KEY; offer it once.
        if let Some((name, key)) = key_in_env(provider, env) {
            if found.iter().any(|f| f.source == name) {
                continue;
            }
            found.push(ReadyProvider {
                provider: provider.to_string(),
                source: name,
                key,
            });
        }
    }
    if look_for_logins {
        if codex_auth_file_has_access_token().unwrap_or(false) {
            found.push(ReadyProvider {
                provider: "openai-codex".into(),
                source: "Codex login (~/.codex)".into(),
                key: String::new(),
            });
        }
        if qwen_oauth_file_has_access_token().unwrap_or(false) {
            found.push(ReadyProvider {
                provider: "qwen-portal".into(),
                source: "Qwen login (~/.qwen)".into(),
                key: String::new(),
            });
        }
    }
    found
}

/// Is `program` an executable on PATH?
pub(crate) fn on_path(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let extensions: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT".into())
            .split(';')
            .map(|e| e.to_string())
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&path) {
        for ext in &extensions {
            let candidate = dir.join(format!("{program}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// A coding agent MicroClaw can drive over ACP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CodingAgent {
    /// Target name written to the config.
    pub name: &'static str,
    pub label: &'static str,
    pub command: &'static str,
    pub args: &'static [&'static str],
    /// The mode in which the agent asks before it writes.
    pub permission_mode: &'static str,
    pub experimental: bool,
}

pub(crate) const CLAUDE_CODE: CodingAgent = CodingAgent {
    name: "claude",
    label: "Claude Code",
    command: "npx",
    args: &["-y", "@agentclientprotocol/claude-agent-acp"],
    permission_mode: "default",
    experimental: false,
};

pub(crate) const CODEX: CodingAgent = CodingAgent {
    name: "codex",
    label: "Codex",
    command: "npx",
    args: &["-y", "@zed-industries/codex-acp"],
    permission_mode: "auto",
    experimental: true,
};

/// Coding agents installed on this machine. Both adapters start through
/// `npx`, so without it nothing is offered.
pub(crate) fn coding_agents() -> Vec<CodingAgent> {
    if on_path("npx").is_none() {
        return Vec::new();
    }
    let mut found = Vec::new();
    if on_path("claude").is_some() {
        found.push(CLAUDE_CODE);
    }
    if on_path("codex").is_some() {
        found.push(CODEX);
    }
    found
}

/// The top of the git checkout that contains `dir`, if any.
pub(crate) fn git_root(dir: &Path) -> Option<PathBuf> {
    let mut at = Some(dir);
    while let Some(d) = at {
        if d.join(".git").exists() {
            return Some(d.to_path_buf());
        }
        at = d.parent();
    }
    None
}

/// The usual test command of the project in `repo`, by its build files.
pub(crate) fn guess_test_command(repo: &Path) -> &'static str {
    if repo.join("Cargo.toml").exists() {
        "cargo test"
    } else if repo.join("package.json").exists() {
        "npm test"
    } else if repo.join("go.mod").exists() {
        "go test ./..."
    } else if repo.join("pyproject.toml").exists() || repo.join("pytest.ini").exists() {
        "pytest"
    } else if repo.join("Makefile").exists() {
        "make test"
    } else {
        ""
    }
}

/// `~` and `~/…` expanded to the home directory.
pub(crate) fn expand_home(path: &str) -> PathBuf {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    match (path, home) {
        ("~", Some(home)) => PathBuf::from(home),
        (p, Some(home)) if p.starts_with("~/") || p.starts_with("~\\") => {
            PathBuf::from(home).join(&p[2..])
        }
        _ => PathBuf::from(path),
    }
}

/// The home directory written as `~` again, for display and for the config.
pub(crate) fn tilde(path: &Path) -> String {
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let home = PathBuf::from(home);
        if let Ok(rest) = path.strip_prefix(&home) {
            if rest.as_os_str().is_empty() {
                return "~".into();
            }
            return format!("~/{}", rest.to_string_lossy().replace('\\', "/"));
        }
    }
    path.to_string_lossy().to_string()
}

/// Where a new install keeps its data.
pub(crate) fn default_data_dir() -> String {
    if std::env::var("SNAP").is_ok() {
        if let Ok(snap_user_common) = std::env::var("SNAP_USER_COMMON") {
            return snap_user_common;
        }
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))
        .map(|p| p.join(".microclaw"))
        .unwrap_or_else(|| PathBuf::from(".microclaw"))
        .to_string_lossy()
        .to_string()
}

/// The machine's time zone as an IANA name, or `UTC`.
pub(crate) fn system_timezone() -> String {
    iana_time_zone::get_timezone()
        .ok()
        .filter(|tz| tz.parse::<chrono_tz::Tz>().is_ok())
        .unwrap_or_else(|| "UTC".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_variables_follow_the_table_then_the_id() {
        assert_eq!(key_env_names("anthropic"), vec!["ANTHROPIC_API_KEY"]);
        assert_eq!(
            key_env_names("google"),
            vec!["GEMINI_API_KEY", "GOOGLE_API_KEY"]
        );
        assert_eq!(
            key_env_names("vercel-ai-gateway"),
            vec!["VERCEL_AI_GATEWAY_API_KEY"]
        );
    }

    #[test]
    fn ready_providers_lists_popular_first_and_skips_blank_values() {
        let env = |name: &str| match name {
            "DEEPSEEK_API_KEY" => Some("sk-deep".to_string()),
            "ANTHROPIC_API_KEY" => Some("  ".to_string()),
            "GROQ_API_KEY" => Some("gsk".to_string()),
            "DASHSCOPE_API_KEY" => Some("ds".to_string()),
            _ => None,
        };
        let found = ready_providers(&env, false);
        let ids: Vec<&str> = found.iter().map(|f| f.provider.as_str()).collect();
        assert_eq!(ids, vec!["deepseek", "groq", "alibaba"]);
        assert_eq!(found[0].source, "DEEPSEEK_API_KEY");
        assert_eq!(found[0].key, "sk-deep");
    }

    #[test]
    fn aimlapi_key_is_detected_after_other_providers() {
        let env = |name: &str| match name {
            "AIMLAPI_API_KEY" => Some("aiml-test".to_string()),
            _ => None,
        };
        let found = ready_providers(&env, false);
        let ids: Vec<&str> = found.iter().map(|f| f.provider.as_str()).collect();
        assert_eq!(ids, vec!["aimlapi"]);
        assert_eq!(found[0].source, "AIMLAPI_API_KEY");

        // A key for another provider keeps its place in front.
        let env = |name: &str| match name {
            "AIMLAPI_API_KEY" => Some("aiml-test".to_string()),
            "OPENAI_API_KEY" => Some("sk-test".to_string()),
            _ => None,
        };
        let found = ready_providers(&env, false);
        let ids: Vec<&str> = found.iter().map(|f| f.provider.as_str()).collect();
        assert_eq!(ids, vec!["openai", "aimlapi"]);
    }

    #[test]
    fn aiapi_network_key_is_detected_after_other_providers() {
        let env = |name: &str| match name {
            "AIAPI_NETWORK_API_KEY" => Some("aiapi-test".to_string()),
            _ => None,
        };
        let found = ready_providers(&env, false);
        let ids: Vec<&str> = found.iter().map(|f| f.provider.as_str()).collect();
        assert_eq!(ids, vec!["aiapi-network"]);
        assert_eq!(found[0].source, "AIAPI_NETWORK_API_KEY");

        // A key for another provider keeps its place in front.
        let env = |name: &str| match name {
            "AIAPI_NETWORK_API_KEY" => Some("aiapi-test".to_string()),
            "OPENAI_API_KEY" => Some("sk-test".to_string()),
            _ => None,
        };
        let found = ready_providers(&env, false);
        let ids: Vec<&str> = found.iter().map(|f| f.provider.as_str()).collect();
        assert_eq!(ids, vec!["openai", "aiapi-network"]);
    }

    #[test]
    fn git_root_and_test_command_guess() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("proj");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join("src/deep")).unwrap();
        assert_eq!(git_root(&repo.join("src/deep")), Some(repo.clone()));
        assert_eq!(guess_test_command(&repo), "");
        std::fs::write(repo.join("Cargo.toml"), "").unwrap();
        assert_eq!(guess_test_command(&repo), "cargo test");
    }

    #[test]
    fn home_expands_and_folds_back() {
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
        let Some(home) = home else { return };
        let home = PathBuf::from(home);
        assert_eq!(expand_home("~/code/x"), home.join("code/x"));
        assert_eq!(expand_home("~"), home);
        assert_eq!(expand_home("/abs"), PathBuf::from("/abs"));
        assert_eq!(tilde(&home.join("code/x")), "~/code/x");
    }
}
