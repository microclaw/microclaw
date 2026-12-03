use super::*;
use microclaw::engine::tool_runtime::runtime::{tool_execution_policy, tool_risk};
use microclaw::engine::tool_runtime::sandbox::{
    runtime_available_for_backend, selected_runtime_cli,
};

fn effective_data_root_dir(config: &crate::config::Config) -> std::path::PathBuf {
    let data_dir = std::path::PathBuf::from(&config.data_dir);
    let is_runtime_dir = data_dir
        .file_name()
        .and_then(|v| v.to_str())
        .map(|v| v == "runtime")
        .unwrap_or(false);
    if is_runtime_dir {
        data_dir.parent().unwrap_or(&data_dir).to_path_buf()
    } else {
        data_dir
    }
}

fn list_available_soul_files(config: &crate::config::Config) -> Vec<String> {
    let mut out = Vec::new();
    let data_root_dir = effective_data_root_dir(config);

    let configured = std::path::PathBuf::from(config.souls_data_dir());
    let mut roots = vec![
        configured.clone(),
        std::path::PathBuf::from("souls"),
        data_root_dir.join("souls"),
    ];
    if configured.is_relative() {
        roots.push(data_root_dir.join(configured));
    }

    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let is_md = path
                .extension()
                .and_then(|v| v.to_str())
                .map(|ext| ext.eq_ignore_ascii_case("md"))
                .unwrap_or(false);
            if !is_md {
                continue;
            }
            let Some(name) = path.file_name().and_then(|v| v.to_str()) else {
                continue;
            };
            if !out.iter().any(|v| v == name) {
                out.push(name.to_string());
            }
        }
    }

    out.sort();
    out
}

fn command_available(command: &str) -> bool {
    let command = command.trim();
    if command.is_empty() {
        return false;
    }
    if command.contains(std::path::MAIN_SEPARATOR) || command.starts_with('.') {
        return std::path::Path::new(command).is_file();
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    #[cfg(target_os = "windows")]
    let candidates: Vec<String> = {
        let exts = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        let ext_list: Vec<String> = exts
            .split(';')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let mut out = vec![command.to_string()];
        let lower = command.to_ascii_lowercase();
        if !ext_list.iter().any(|ext| lower.ends_with(ext)) {
            for ext in ext_list {
                out.push(format!("{command}{ext}"));
            }
        }
        out
    };
    #[cfg(not(target_os = "windows"))]
    let candidates: Vec<String> = vec![command.to_string()];

    for base in std::env::split_paths(&path_var) {
        for candidate in &candidates {
            if base.join(candidate).is_file() {
                return true;
            }
        }
    }
    false
}

/// Merge one channel field from a request into the stored channel config.
/// Mappings merge key by key, a nested `null` removes its key, anything else
/// replaces the stored value. Masked secrets are resolved before this runs
/// (`unmask_json_secrets`).
fn merge_yaml_value(target: &mut serde_yaml::Value, incoming: &serde_yaml::Value) {
    match incoming {
        serde_yaml::Value::Mapping(incoming_map) => {
            if !target.is_mapping() {
                *target = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
            }
            let Some(target_map) = target.as_mapping_mut() else {
                return;
            };
            for (k, v) in incoming_map {
                if v.is_null() {
                    target_map.shift_remove(k);
                    continue;
                }
                let entry = target_map
                    .entry(k.clone())
                    .or_insert(serde_yaml::Value::Null);
                merge_yaml_value(entry, v);
            }
        }
        _ => {
            *target = incoming.clone();
        }
    }
}

/// Request fields that are top-level keys of the config file under the same
/// name. An explicit `null` for one of them removes that key from the file.
const DIRECT_CONFIG_KEYS: &[&str] = &[
    "llm_provider",
    "api_key",
    "model",
    "llm_base_url",
    "llm_user_agent",
    "provider_presets",
    "max_tokens",
    "max_tool_iterations",
    "openai_compat_body_overrides",
    "openai_compat_body_overrides_by_provider",
    "openai_compat_body_overrides_by_model",
    "max_document_size_mb",
    "memory_token_budget",
    "embedding_provider",
    "embedding_api_key",
    "embedding_base_url",
    "embedding_model",
    "embedding_dim",
    "souls_dir",
    "working_dir_isolation",
    "high_risk_tool_user_confirmation_required",
    "reflector_enabled",
    "reflector_interval_mins",
    "tool_policy",
    "egress_policy",
    "token_budget",
    "heartbeat",
    "alerts",
    "trust_report",
    "show_thinking",
    "web_enabled",
    "web_host",
    "web_port",
    "web_max_inflight_per_session",
    "web_max_requests_per_window",
    "web_rate_window_seconds",
    "web_run_history_limit",
    "web_session_idle_ttl_seconds",
];

/// Request fields stored under `a2a.<name>` in the file.
const A2A_CONFIG_KEYS: &[&str] = &[
    "enabled",
    "public_base_url",
    "agent_name",
    "agent_description",
    "shared_tokens",
    "peers",
];

/// `<channel>_bot_username` request fields, stored as
/// `channels.<channel>.bot_username`.
const CHANNEL_BOT_USERNAME_KEYS: &[(&str, &str)] = &[
    ("telegram_bot_username", "telegram"),
    ("discord_bot_username", "discord"),
    ("slack_bot_username", "slack"),
    ("feishu_bot_username", "feishu"),
    ("web_bot_username", "web"),
];

/// Sections a request replaces wholesale. A secret the request leaves out of
/// one of these keeps its stored value.
const WHOLESALE_SECTIONS: &[&str] = &[
    "provider_presets",
    "a2a_peers",
    "tool_policy",
    "egress_policy",
    "token_budget",
    "heartbeat",
    "alerts",
    "trust_report",
];

/// Where the stored counterpart of a request field lives in the serialized
/// config, and the key name that decides whether the field itself is a secret.
fn stored_counterpart<'a>(
    stored: &'a serde_json::Value,
    request_key: &'a str,
) -> (Option<&'a serde_json::Value>, &'a str) {
    match request_key {
        "a2a_shared_tokens" => (stored.pointer("/a2a/shared_tokens"), "shared_tokens"),
        "a2a_peers" => (stored.pointer("/a2a/peers"), "peers"),
        "channel_configs" => (stored.get("channels"), "channels"),
        _ => (stored.get(request_key), request_key),
    }
}

fn config_path(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| part.to_string()).collect()
}

fn remove_by_path(value: &mut serde_yaml::Value, path: &[String]) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    let Some(map) = value.as_mapping_mut() else {
        return;
    };
    if rest.is_empty() {
        map.shift_remove(first.as_str());
    } else if let Some(child) = map.get_mut(first.as_str()) {
        remove_by_path(child, rest);
    }
}

/// Check that the config still loads once `removals` are gone from the file,
/// so that clearing a required key is refused instead of bricking the next
/// start.
fn validate_after_removals(cfg: &Config, removals: &[Vec<String>]) -> Result<(), String> {
    if removals.is_empty() {
        return Ok(());
    }
    let mut value = serde_yaml::to_value(cfg).map_err(|e| e.to_string())?;
    for path in removals {
        remove_by_path(&mut value, path);
    }
    let mut reloaded: Config = serde_yaml::from_value(value).map_err(|e| e.to_string())?;
    reloaded.post_deserialize().map_err(|e| e.to_string())
}

pub(super) async fn api_get_config(
    headers: HeaderMap,
    State(state): State<WebState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    require_scope(&state, &headers, AuthScope::Read).await?;

    let config_for_display =
        crate::config::Config::load().unwrap_or_else(|_| state.app_state.config.clone());
    let path = config_path_for_save()?;
    Ok(Json(json!({
        "ok": true,
        "path": path,
        "config": redact_config(&config_for_display),
        "soul_files": list_available_soul_files(&config_for_display),
        "requires_restart": true
    })))
}

pub(super) async fn api_config_self_check(
    headers: HeaderMap,
    State(state): State<WebState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    require_scope(&state, &headers, AuthScope::Read).await?;

    let mut warnings = Vec::<ConfigWarning>::new();
    let has_password = call_blocking(state.app_state.db.clone(), |db| db.get_auth_password_hash())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .is_some();
    let since_24h = (chrono::Utc::now() - chrono::Duration::hours(24)).to_rfc3339();
    let (task_runs_24h, task_success_24h) = call_blocking(state.app_state.db.clone(), {
        let since = since_24h.clone();
        move |db| db.get_task_run_summary_since(Some(&since))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let reflector_observability = call_blocking(state.app_state.db.clone(), move |db| {
        db.get_memory_observability_summary(None)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    // The probes spawn processes (`docker info`, a test `bwrap` run): keep
    // them off the async workers and never let them hold up the page.
    let backend = state.app_state.config.sandbox.backend;
    let (sandbox_runtime_available, sandbox_runtime_cli) = tokio::time::timeout(
        std::time::Duration::from_secs(12),
        tokio::task::spawn_blocking(move || {
            (
                runtime_available_for_backend(backend),
                selected_runtime_cli(backend),
            )
        }),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or((false, None));
    let sandbox_mode = match state.app_state.config.sandbox.mode {
        crate::config::SandboxMode::All => "all",
        crate::config::SandboxMode::Off => "off",
        crate::config::SandboxMode::Auto => "auto",
    };
    let execution_policy_items = [
        "bash",
        "read_file",
        "write_file",
        "edit_file",
        "glob",
        "grep",
    ]
    .iter()
    .map(|tool| {
        json!({
            "tool": tool,
            "risk": tool_risk(tool).as_str(),
            "policy": tool_execution_policy(tool).as_str()
        })
    })
    .collect::<Vec<_>>();
    let mount_allowlist_path = state
        .app_state
        .config
        .sandbox
        .mount_allowlist_path
        .as_ref()
        .map(std::path::PathBuf::from)
        .or_else(default_mount_allowlist_path);
    let mount_allowlist_status = mount_allowlist_path.as_ref().map(|p| {
        let has_entries = std::fs::read_to_string(p)
            .ok()
            .map(|s| {
                s.lines()
                    .map(str::trim)
                    .any(|line| !line.is_empty() && !line.starts_with('#'))
            })
            .unwrap_or(false);
        json!({
            "path": p,
            "exists": p.exists(),
            "has_entries": has_entries
        })
    });
    let memory_backend_health = state.app_state.memory_backend.health();

    let open_channels = state.app_state.config.channels_without_operators();
    if !open_channels.is_empty() {
        warnings.push(ConfigWarning {
            code: "channel_operators_missing",
            severity: "medium",
            message: format!(
                "No `operators` list on {}: every sender, in groups too, can trigger shell \
                 commands and file writes. Set `channels.<name>.operators` to your sender ids.",
                open_channels.join(", ")
            ),
        });
    }
    if !has_password {
        warnings.push(ConfigWarning {
            code: "auth_password_not_configured",
            severity: "high",
            message: "Operator password is not configured.".to_string(),
        });
    }
    if !matches!(
        state.app_state.config.web_host.as_str(),
        "127.0.0.1" | "localhost" | "::1"
    ) {
        warnings.push(ConfigWarning {
            code: "web_host_not_loopback",
            severity: "medium",
            message: format!(
                "Web server host is '{}', verify network exposure and upstream protections.",
                state.app_state.config.web_host
            ),
        });
    }
    if matches!(
        state.app_state.config.sandbox.mode,
        crate::config::SandboxMode::Off
    ) {
        warnings.push(ConfigWarning {
            code: "sandbox_disabled",
            severity: "medium",
            message: "Sandbox is disabled; bash tool executes on host by default.".to_string(),
        });
    } else if !sandbox_runtime_available {
        let auto = state.app_state.config.sandbox.mode == crate::config::SandboxMode::Auto;
        warnings.push(ConfigWarning {
            code: "sandbox_runtime_unavailable",
            severity: if !auto && state.app_state.config.sandbox.require_runtime {
                "high"
            } else {
                "medium"
            },
            message: if auto {
                "Sandbox mode is auto but no sandbox backend (bubblewrap, Seatbelt, Docker) is available here; shell commands run on the host."
                    .to_string()
            } else {
                "Sandbox is enabled but no sandbox backend is available; execution may fall back to host."
                    .to_string()
            },
        });
    }
    if !state
        .app_state
        .config
        .high_risk_tool_user_confirmation_required
    {
        warnings.push(ConfigWarning {
            code: "high_risk_tool_auto_approved",
            severity: "high",
            message:
                "High-risk tool confirmation is disabled; risky actions can execute without an explicit user approval boundary."
                    .to_string(),
        });
    }
    if state.app_state.config.egress_policy.mode == crate::config::EgressPolicyMode::Off {
        warnings.push(ConfigWarning {
            code: "egress_policy_disabled",
            severity: "medium",
            message:
                "Outbound destination policy is disabled; agent-controlled HTTP targets are not centrally restricted."
                    .to_string(),
        });
    }
    if state.app_state.config.tool_policy.grants_mode == crate::tool_guardrails::ToolPolicyMode::Off
    {
        warnings.push(ConfigWarning {
            code: "tool_capability_grants_disabled",
            severity: "medium",
            message:
                "Per-chat and per-principal capability grants are disabled; only the global tool policy applies."
                    .to_string(),
        });
    }
    if !state.app_state.config.sandbox.no_network {
        warnings.push(ConfigWarning {
            code: "sandbox_network_enabled",
            severity: "high",
            message:
                "Sandbox networking is enabled; command egress is not constrained by the container boundary."
                    .to_string(),
        });
    }
    if state.app_state.config.subagents.acp.default_target.enabled {
        let acp = &state.app_state.config.subagents.acp;
        if let Some(default_target) = acp.default_target_name.as_deref() {
            if !acp.targets.contains_key(default_target) {
                warnings.push(ConfigWarning {
                    code: "acp_default_target_missing",
                    severity: "high",
                    message: format!(
                        "subagents.acp.default_target '{}' does not match any configured target.",
                        default_target
                    ),
                });
            }
        }
        match acp.resolve_target(None) {
            Ok(target) => {
                if target.auto_approve {
                    warnings.push(ConfigWarning {
                        code: "acp_target_auto_approve_enabled",
                        severity: "high",
                        message: format!(
                            "ACP subagent runtime auto-approves permission requests for target '{}'.",
                            target.name.as_deref().unwrap_or("default")
                        ),
                    });
                }
                if !command_available(&target.command) {
                    warnings.push(ConfigWarning {
                        code: "acp_target_command_missing",
                        severity: "high",
                        message: format!(
                            "ACP subagent command '{}' for target '{}' is not executable from this host.",
                            target.command,
                            target.name.as_deref().unwrap_or("default")
                        ),
                    });
                }
            }
            Err(err) => warnings.push(ConfigWarning {
                code: "acp_runtime_misconfigured",
                severity: "high",
                message: err,
            }),
        }
        for (name, target) in state
            .app_state
            .config
            .subagents
            .acp
            .targets
            .iter()
            .filter(|(_, target)| target.enabled)
        {
            if target
                .permission_mode
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
                && !target.auto_approve
            {
                warnings.push(ConfigWarning {
                    code: "acp_target_permission_mode_unset",
                    severity: "medium",
                    message: format!(
                        "ACP target '{name}' has no permission_mode: the agent keeps its own starting mode (Claude Code starts in `auto` and decides most writes itself), so the chat may never be asked. Set permission_mode (Claude Code: `default`; Codex: `read-only` or `auto`)."
                    ),
                });
            }
            if let Some(repo) = target.repo.as_deref().filter(|r| !r.trim().is_empty()) {
                let path = std::path::PathBuf::from(shellexpand::tilde(repo.trim()).into_owned());
                if microclaw::engine::agent_workspace::repo_root(&path).is_none() {
                    warnings.push(ConfigWarning {
                        code: "acp_target_repo_not_git",
                        severity: "high",
                        message: format!(
                            "ACP target '{name}': repo '{repo}' is not a git repository; runs on this target will not start."
                        ),
                    });
                }
            }
            if !command_available(&target.command) {
                warnings.push(ConfigWarning {
                    code: "acp_named_target_command_missing",
                    severity: "high",
                    message: format!(
                        "ACP named target '{}' command '{}' is not executable from this host.",
                        name, target.command
                    ),
                });
            }
            if target.auto_approve {
                warnings.push(ConfigWarning {
                    code: "acp_named_target_auto_approve_enabled",
                    severity: "high",
                    message: format!(
                        "ACP named target '{}' auto-approves permission requests.",
                        name
                    ),
                });
            }
        }
    }
    if mount_allowlist_status
        .as_ref()
        .and_then(|m| m.get("exists"))
        .and_then(|v| v.as_bool())
        != Some(true)
    {
        warnings.push(ConfigWarning {
            code: "sandbox_mount_allowlist_missing",
            severity: "medium",
            message: "Sandbox mount allowlist file is missing; define explicit allowed roots."
                .to_string(),
        });
    }
    if !state.app_state.config.web_fetch_validation.enabled {
        warnings.push(ConfigWarning {
            code: "web_fetch_content_validation_disabled",
            severity: "high",
            message:
                "web_fetch content validation is disabled; prompt-injection patterns in fetched content will not be screened."
                    .to_string(),
        });
    } else if !state.app_state.config.web_fetch_validation.strict_mode {
        warnings.push(ConfigWarning {
            code: "web_fetch_content_validation_non_strict",
            severity: "medium",
            message:
                "web_fetch content validation is not in strict mode; suspicious content may be allowed through."
                    .to_string(),
        });
    }
    if !state.app_state.config.web_fetch_url_validation.enabled {
        warnings.push(ConfigWarning {
            code: "web_fetch_url_validation_disabled",
            severity: "high",
            message:
                "web_fetch URL validation is disabled; requests can target any host allowed by network reachability."
                    .to_string(),
        });
    }
    if state.app_state.config.web_max_requests_per_window > 200 {
        warnings.push(ConfigWarning {
            code: "web_rate_limit_too_high",
            severity: "medium",
            message: format!(
                "web_max_requests_per_window is {}, which is higher than typical safe defaults.",
                state.app_state.config.web_max_requests_per_window
            ),
        });
    }
    if state.app_state.config.web_max_inflight_per_session > 10 {
        warnings.push(ConfigWarning {
            code: "web_inflight_limit_too_high",
            severity: "medium",
            message: format!(
                "web_max_inflight_per_session is {}, which may amplify overload impact.",
                state.app_state.config.web_max_inflight_per_session
            ),
        });
    }
    if state.app_state.config.web_rate_window_seconds <= 2
        && state.app_state.config.web_max_requests_per_window >= 20
    {
        warnings.push(ConfigWarning {
            code: "web_rate_window_too_small_for_limit",
            severity: "medium",
            message: format!(
                "web_rate_window_seconds={} with web_max_requests_per_window={} can allow burst spikes.",
                state.app_state.config.web_rate_window_seconds,
                state.app_state.config.web_max_requests_per_window
            ),
        });
    }
    if state.app_state.config.web_session_idle_ttl_seconds < 30 {
        warnings.push(ConfigWarning {
            code: "web_session_idle_ttl_too_low",
            severity: "medium",
            message: format!(
                "web_session_idle_ttl_seconds={} may cause frequent session lock churn.",
                state.app_state.config.web_session_idle_ttl_seconds
            ),
        });
    }
    if state.app_state.config.max_session_messages <= state.app_state.config.compact_keep_recent {
        warnings.push(ConfigWarning {
            code: "compaction_threshold_not_effective",
            severity: "medium",
            message: format!(
                "max_session_messages={} and compact_keep_recent={} make compaction ineffective.",
                state.app_state.config.max_session_messages,
                state.app_state.config.compact_keep_recent
            ),
        });
    }
    if state.app_state.config.memory_token_budget < 400 {
        warnings.push(ConfigWarning {
            code: "memory_token_budget_low",
            severity: "medium",
            message: format!(
                "memory_token_budget={} may reduce memory recall quality for long tasks.",
                state.app_state.config.memory_token_budget
            ),
        });
    }
    if !state.app_state.config.reflector_enabled {
        warnings.push(ConfigWarning {
            code: "reflector_disabled",
            severity: "medium",
            message:
                "Memory reflector is disabled; durable facts may not be extracted automatically."
                    .to_string(),
        });
    } else if state.app_state.config.reflector_interval_mins < 5 {
        warnings.push(ConfigWarning {
            code: "reflector_interval_too_low",
            severity: "medium",
            message: format!(
                "reflector_interval_mins={} may cause unnecessary LLM cost and churn.",
                state.app_state.config.reflector_interval_mins
            ),
        });
    } else if state.app_state.config.reflector_interval_mins > 240 {
        warnings.push(ConfigWarning {
            code: "reflector_interval_too_high",
            severity: "medium",
            message: format!(
                "reflector_interval_mins={} may delay memory freshness significantly.",
                state.app_state.config.reflector_interval_mins
            ),
        });
    }
    let task_failed_24h = (task_runs_24h - task_success_24h).max(0);
    if task_runs_24h >= 5 && task_failed_24h * 2 >= task_runs_24h {
        warnings.push(ConfigWarning {
            code: "scheduler_failure_rate_high",
            severity: "high",
            message: format!(
                "Scheduler failure rate is high in last 24h ({task_failed_24h}/{task_runs_24h} failed)."
            ),
        });
    }
    if state.app_state.config.reflector_enabled && reflector_observability.reflector_runs_24h == 0 {
        warnings.push(ConfigWarning {
            code: "reflector_no_recent_runs",
            severity: "medium",
            message: "Reflector is enabled but recorded 0 runs in the last 24h.".to_string(),
        });
    }
    if !memory_backend_health.ok {
        warnings.push(ConfigWarning {
            code: "memory_store_unavailable",
            severity: "high",
            message: format!(
                "Memory store ({}) is failing ({} in a row){}; new memories are queued and \
                 recall is skipped until it is back.",
                memory_backend_health.backend,
                memory_backend_health.consecutive_failures,
                memory_backend_health
                    .last_error
                    .as_deref()
                    .map(|m| format!(": {m}"))
                    .unwrap_or_default()
            ),
        });
    }

    if let Some(hooks) = state
        .app_state
        .config
        .channels
        .get("hooks")
        .and_then(|v| v.as_mapping())
    {
        let enabled = hooks
            .get(serde_yaml::Value::String("enabled".to_string()))
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if enabled {
            let max_input_bytes = hooks
                .get(serde_yaml::Value::String("max_input_bytes".to_string()))
                .and_then(|v| v.as_u64())
                .unwrap_or(128 * 1024);
            let max_output_bytes = hooks
                .get(serde_yaml::Value::String("max_output_bytes".to_string()))
                .and_then(|v| v.as_u64())
                .unwrap_or(64 * 1024);
            if max_input_bytes > 2 * 1024 * 1024 {
                warnings.push(ConfigWarning {
                    code: "hooks_max_input_bytes_too_high",
                    severity: "medium",
                    message: format!(
                        "hooks.max_input_bytes={} may increase memory pressure.",
                        max_input_bytes
                    ),
                });
            }
            if max_output_bytes > 1024 * 1024 {
                warnings.push(ConfigWarning {
                    code: "hooks_max_output_bytes_too_high",
                    severity: "medium",
                    message: format!(
                        "hooks.max_output_bytes={} may increase output handling risk.",
                        max_output_bytes
                    ),
                });
            }
        }
    }

    if let Some(obs) = state
        .app_state
        .config
        .channels
        .get("observability")
        .and_then(|v| v.as_mapping())
    {
        let otlp_enabled = obs
            .get(serde_yaml::Value::String("otlp_enabled".to_string()))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if otlp_enabled {
            let endpoint = obs
                .get(serde_yaml::Value::String("otlp_endpoint".to_string()))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if endpoint.is_empty() {
                warnings.push(ConfigWarning {
                    code: "otlp_enabled_without_endpoint",
                    severity: "high",
                    message: "OTLP export is enabled but otlp_endpoint is missing.".to_string(),
                });
            }
            let queue_capacity = obs
                .get(serde_yaml::Value::String("otlp_queue_capacity".to_string()))
                .and_then(|v| v.as_u64())
                .unwrap_or(256);
            if queue_capacity < 16 {
                warnings.push(ConfigWarning {
                    code: "otlp_queue_capacity_low",
                    severity: "medium",
                    message: format!(
                        "otlp_queue_capacity={} may drop snapshots during burst traffic.",
                        queue_capacity
                    ),
                });
            }
            let retry_attempts = obs
                .get(serde_yaml::Value::String(
                    "otlp_retry_max_attempts".to_string(),
                ))
                .and_then(|v| v.as_u64())
                .unwrap_or(3);
            if retry_attempts <= 1 {
                warnings.push(ConfigWarning {
                    code: "otlp_retry_attempts_too_low",
                    severity: "medium",
                    message:
                        "otlp_retry_max_attempts <= 1 may drop data during short network blips."
                            .to_string(),
                });
            }
        }
    }

    let risk_level = if warnings.iter().any(|w| w.severity == "high") {
        "high"
    } else if warnings.iter().any(|w| w.severity == "medium") {
        "medium"
    } else {
        "none"
    };
    Ok(Json(json!({
        "ok": true,
        "security_posture": {
            "sandbox_mode": sandbox_mode,
            "sandbox_runtime_available": sandbox_runtime_available,
            "sandbox_runtime_cli": sandbox_runtime_cli,
            "sandbox_backend": format!("{:?}", state.app_state.config.sandbox.backend).to_lowercase(),
            "sandbox_require_runtime": state.app_state.config.sandbox.require_runtime,
            "sandbox_no_network": state.app_state.config.sandbox.no_network,
            "sandbox_credential_env_allowlist": state.app_state.config.sandbox.credential_env_allowlist,
            "egress_policy_mode": state.app_state.config.egress_policy.mode,
            "tool_grants_mode": state.app_state.config.tool_policy.grants_mode,
            "execution_policies": execution_policy_items,
            "mount_allowlist": mount_allowlist_status
        },
        "risk_level": risk_level,
        "warning_count": warnings.len(),
        "warnings": warnings
    })))
}

fn default_mount_allowlist_path() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(std::path::PathBuf::from))?;
    Some(home.join(".microclaw/sandbox-mount-allowlist.txt"))
}

pub(super) async fn api_update_config(
    headers: HeaderMap,
    State(state): State<WebState>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    metrics_http_inc(&state).await;
    let identity = require_scope(&state, &headers, AuthScope::Admin).await?;

    let path = config_path_for_save()?;
    let cfg_before_update =
        crate::config::Config::load().unwrap_or_else(|_| state.app_state.config.clone());
    let ConfigUpdate {
        config: cfg,
        removals,
    } = build_config_update(&cfg_before_update, body)?;

    crate::config_persistence::save_config_delta_with_removals(
        &path,
        &cfg_before_update,
        &cfg,
        &removals,
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    audit_log(
        &state,
        "operator",
        &identity.actor,
        "config.update",
        Some(&path.to_string_lossy()),
        "ok",
        None,
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "path": path,
        "requires_restart": true
    })))
}

/// The outcome of a config update request: the config to persist and the
/// file keys (paths from the document root) to remove.
struct ConfigUpdate {
    config: Config,
    removals: Vec<Vec<String>>,
}

/// Turn a `PUT /api/v1/config` body into the updated config plus the file keys
/// to remove.
///
/// Field semantics, for every field:
/// - absent: unchanged;
/// - `null`: remove the key from the file (the setting falls back to its
///   default);
/// - `"***"` in a secret field (anything `GET /api/v1/config` masks): keep the
///   stored secret; in a secret list, each `"***"` keeps the stored entry at
///   that position;
/// - ID lists take integers or strings of digits.
fn build_config_update(
    before: &Config,
    body: serde_json::Value,
) -> Result<ConfigUpdate, (StatusCode, String)> {
    let bad_request = |message: String| (StatusCode::BAD_REQUEST, message);
    let serde_json::Value::Object(mut fields) = body else {
        return Err(bad_request(
            "config update must be a JSON object".to_string(),
        ));
    };
    let mut cfg = before.clone();

    // The 0.31 flat channel fields are gone from the API: a silently ignored
    // field would look like a saved setting.
    for moved in crate::config::MOVED_KEYS {
        if fields.contains_key(moved.path) {
            let field = match moved.replacement.strip_prefix("channels.") {
                Some(rest) => format!("channel_configs.{rest}"),
                None => moved.replacement.to_string(),
            };
            return Err(bad_request(format!(
                "`{}` is not a config field in 1.0: send `{field}` instead",
                moved.path
            )));
        }
    }

    // Explicit nulls: remove the key instead of changing its value.
    let mut removals: Vec<Vec<String>> = Vec::new();
    let cleared: Vec<String> = fields
        .iter()
        .filter(|(_, value)| value.is_null())
        .map(|(key, _)| key.clone())
        .collect();
    for key in &cleared {
        fields.remove(key);
        if let Some((_, channel)) = CHANNEL_BOT_USERNAME_KEYS
            .iter()
            .find(|(field, _)| field == key)
        {
            if let Some(map) = cfg
                .channels
                .get_mut(*channel)
                .and_then(|v| v.as_mapping_mut())
            {
                map.shift_remove("bot_username");
            }
        } else if let Some(a2a_key) = key
            .strip_prefix("a2a_")
            .filter(|rest| A2A_CONFIG_KEYS.contains(rest))
        {
            removals.push(config_path(&["a2a", a2a_key]));
        } else if key == "sandbox_credential_env_allowlist" {
            removals.push(config_path(&["sandbox", "credential_env_allowlist"]));
        } else if DIRECT_CONFIG_KEYS.contains(&key.as_str()) {
            removals.push(config_path(&[key]));
        }
        // Unknown fields and `channel_configs: null` are ignored, like any
        // other unknown field.
    }

    // ID lists: integers or digit strings in, integers on disk.
    let mut cleared_channels: Vec<String> = Vec::new();
    if let Some(serde_json::Value::Object(channels)) = fields.get_mut("channel_configs") {
        channels.retain(|name, value| {
            if value.is_null() {
                cleared_channels.push(name.clone());
            }
            !value.is_null()
        });
        for (name, value) in channels.iter_mut() {
            normalize_id_lists(value, numeric_id_list_keys(name))
                .map_err(|e| bad_request(format!("channel_configs.{name}: {e}")))?;
        }
    }

    // Provider aliases are stored trimmed and lower-cased; match them the same
    // way so a preset finds its stored secrets.
    if let Some(serde_json::Value::Object(presets)) = fields.get_mut("provider_presets") {
        *presets = std::mem::take(presets)
            .into_iter()
            .filter(|(_, preset)| !preset.is_null())
            .map(|(alias, preset)| (alias.trim().to_ascii_lowercase(), preset))
            .collect();
    }

    // Secrets: the mirror image of the masking done by GET.
    let stored = serde_yaml::to_value(before)
        .map(|yaml| yaml_to_json_value(&yaml))
        .unwrap_or_else(|_| json!({}));
    fields.retain(|key, value| {
        let (stored_value, secret_key) = stored_counterpart(&stored, key);
        unmask_json_secrets(value, stored_value, Some(secret_key))
    });
    for section in WHOLESALE_SECTIONS {
        if let (Some(request), (Some(stored_value), _)) = (
            fields.get_mut(*section),
            stored_counterpart(&stored, section),
        ) {
            keep_absent_secrets(request, stored_value);
        }
    }
    // A null inside a preset clears that field (after the step above, so an
    // explicit null is not mistaken for "absent").
    if let Some(serde_json::Value::Object(presets)) = fields.get_mut("provider_presets") {
        for preset in presets.values_mut() {
            if let Some(preset_fields) = preset.as_object_mut() {
                preset_fields.retain(|_, value| !value.is_null());
            }
        }
    }

    let body: UpdateConfigRequest = serde_json::from_value(serde_json::Value::Object(fields))
        .map_err(|e| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("invalid config update: {e}"),
            )
        })?;

    if let Some(v) = body.llm_provider {
        cfg.llm_provider = v;
    }
    if let Some(v) = body.api_key {
        cfg.api_key = v;
    }
    if let Some(v) = body.model {
        cfg.model = v;
    }
    if let Some(v) = body.llm_base_url {
        cfg.llm_base_url = v;
    }
    if let Some(v) = body.llm_user_agent {
        cfg.llm_user_agent = v.unwrap_or_default();
    }
    if let Some(v) = body.provider_presets {
        cfg.provider_presets = v;
    }
    if let Some(v) = body.max_tokens {
        cfg.max_tokens = v;
    }
    if let Some(v) = body.max_tool_iterations {
        cfg.max_tool_iterations = v;
    }
    if let Some(v) = body.openai_compat_body_overrides {
        cfg.openai_compat_body_overrides = v;
    }
    if let Some(v) = body.openai_compat_body_overrides_by_provider {
        cfg.openai_compat_body_overrides_by_provider = v;
    }
    if let Some(v) = body.openai_compat_body_overrides_by_model {
        cfg.openai_compat_body_overrides_by_model = v;
    }
    if let Some(v) = body.max_document_size_mb {
        cfg.max_document_size_mb = v;
    }
    if let Some(v) = body.memory_token_budget {
        cfg.memory_token_budget = v;
    }
    if let Some(v) = body.embedding_provider {
        cfg.embedding_provider = v;
    }
    if let Some(v) = body.embedding_api_key {
        cfg.embedding_api_key = v;
    }
    if let Some(v) = body.embedding_base_url {
        cfg.embedding_base_url = v;
    }
    if let Some(v) = body.embedding_model {
        cfg.embedding_model = v;
    }
    if let Some(v) = body.embedding_dim {
        cfg.embedding_dim = v;
    }
    if let Some(v) = body.a2a_enabled {
        cfg.a2a.enabled = v;
    }
    if let Some(v) = body.a2a_public_base_url {
        cfg.a2a.public_base_url = v.and_then(|s| {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });
    }
    if let Some(v) = body.a2a_agent_name {
        cfg.a2a.agent_name = v.and_then(|s| {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });
    }
    if let Some(v) = body.a2a_agent_description {
        cfg.a2a.agent_description = v.and_then(|s| {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });
    }
    if let Some(v) = body.a2a_shared_tokens {
        cfg.a2a.shared_tokens = v;
    }
    if let Some(v) = body.a2a_peers {
        cfg.a2a.peers = v;
    }
    if let Some(v) = body.souls_dir {
        cfg.souls_dir = v.and_then(|s| {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });
    }
    if let Some(v) = body.working_dir_isolation {
        cfg.working_dir_isolation = v;
    }
    if let Some(v) = body.high_risk_tool_user_confirmation_required {
        cfg.high_risk_tool_user_confirmation_required = v;
    }
    let mut set_channel_bot_username = |channel: &str, value: Option<&str>| {
        if let Some(v) = value.map(str::trim) {
            if v.is_empty() {
                return;
            }
            let entry = cfg
                .channels
                .entry(channel.to_string())
                .or_insert_with(|| serde_yaml::Value::Mapping(Default::default()));
            if let Some(map) = entry.as_mapping_mut() {
                map.insert(
                    serde_yaml::Value::String("bot_username".to_string()),
                    serde_yaml::Value::String(v.to_string()),
                );
            }
        }
    };
    set_channel_bot_username("telegram", body.telegram_bot_username.as_deref());
    set_channel_bot_username("discord", body.discord_bot_username.as_deref());
    set_channel_bot_username("slack", body.slack_bot_username.as_deref());
    set_channel_bot_username("feishu", body.feishu_bot_username.as_deref());
    set_channel_bot_username("web", body.web_bot_username.as_deref());

    if let Some(channel_configs) = body.channel_configs {
        for (channel_name, channel_fields) in channel_configs {
            let existing = cfg.channels.get(&channel_name);
            let existed = existing.is_some();
            let mut map = match existing {
                None | Some(serde_yaml::Value::Null) => serde_yaml::Mapping::new(),
                Some(serde_yaml::Value::Mapping(map)) => map.clone(),
                // Not a mapping: leave it alone rather than overwrite it.
                Some(_) => continue,
            };
            for (field_key, json_val) in channel_fields {
                if json_val.is_null() {
                    map.shift_remove(field_key.as_str());
                    continue;
                }
                if json_val.as_str().is_some_and(|s| s.trim().is_empty()) {
                    continue;
                }
                let target = map
                    .entry(serde_yaml::Value::String(field_key))
                    .or_insert(serde_yaml::Value::Null);
                merge_yaml_value(target, &json_to_yaml_value(&json_val));
            }
            // A request that sets nothing must not create an empty channel.
            if existed || !map.is_empty() {
                cfg.channels
                    .insert(channel_name, serde_yaml::Value::Mapping(map));
            }
        }
    }
    for channel_name in cleared_channels {
        cfg.channels.remove(&channel_name);
    }

    if let Some(v) = body.reflector_enabled {
        cfg.reflector_enabled = v;
    }
    if let Some(v) = body.reflector_interval_mins {
        cfg.reflector_interval_mins = v;
    }

    // Governance surface: whole-section replace (the panel always submits the
    // full section it edited, so partial-merge semantics aren't needed).
    if let Some(v) = body.tool_policy {
        cfg.tool_policy = v;
    }
    if let Some(v) = body.egress_policy {
        cfg.egress_policy = v;
    }
    if let Some(v) = body.sandbox_credential_env_allowlist {
        cfg.sandbox.credential_env_allowlist = v;
    }
    if let Some(v) = body.token_budget {
        cfg.token_budget = v;
    }
    if let Some(v) = body.heartbeat {
        cfg.heartbeat = v;
    }
    if let Some(mut v) = body.alerts {
        // Blank webhook_url means "keep the stored value" — the governance
        // snapshot deliberately never echoes the URL back (it may embed a
        // token), so the panel cannot round-trip it. Clearing the URL is a
        // config-file operation.
        if v.webhook_url.trim().is_empty() {
            v.webhook_url = cfg.alerts.webhook_url.clone();
        }
        cfg.alerts = v;
    }
    if let Some(v) = body.trust_report {
        cfg.trust_report = v;
    }

    if let Some(v) = body.show_thinking {
        cfg.show_thinking = v;
    }
    if let Some(v) = body.web_enabled {
        cfg.web_enabled = v;
    }
    if let Some(v) = body.web_host {
        cfg.web_host = v;
    }
    if let Some(v) = body.web_port {
        cfg.web_port = v;
    }
    if let Some(v) = body.web_max_inflight_per_session {
        cfg.web_max_inflight_per_session = v;
    }
    if let Some(v) = body.web_max_requests_per_window {
        cfg.web_max_requests_per_window = v;
    }
    if let Some(v) = body.web_rate_window_seconds {
        cfg.web_rate_window_seconds = v;
    }
    if let Some(v) = body.web_run_history_limit {
        cfg.web_run_history_limit = v;
    }
    if let Some(v) = body.web_session_idle_ttl_seconds {
        cfg.web_session_idle_ttl_seconds = v;
    }

    if let Err(e) = cfg.post_deserialize() {
        return Err(bad_request(e.to_string()));
    }
    validate_after_removals(&cfg, &removals).map_err(|e| {
        bad_request(format!(
            "config would be invalid without the cleared keys: {e}"
        ))
    })?;

    Ok(ConfigUpdate {
        config: cfg,
        removals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_persistence::save_config_delta_with_removals;

    const BASE: &str = r#"# main config
llm_provider: anthropic
api_key: top-secret # do not share
channels:
  web:
    # served on loopback
    enabled: true
"#;

    fn load(yaml: &str) -> Config {
        let mut cfg: Config = serde_yaml::from_str(yaml).expect("parse config");
        cfg.post_deserialize().expect("normalize config");
        cfg
    }

    fn yaml(text: &str) -> serde_yaml::Value {
        serde_yaml::from_str(text).expect("valid yaml")
    }

    /// What the endpoint does to a config file holding `original`, minus the
    /// HTTP and auth plumbing. Returns the new file text.
    fn try_put(original: &str, body: serde_json::Value) -> Result<String, (StatusCode, String)> {
        let path = std::env::temp_dir().join(format!(
            "microclaw-web-config-{}.yaml",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, original).expect("write config");
        let before = load(original);
        let result = build_config_update(&before, body).map(
            |ConfigUpdate {
                 config: after,
                 removals,
             }| {
                save_config_delta_with_removals(&path, &before, &after, &removals).expect("save");
                std::fs::read_to_string(&path).expect("read config")
            },
        );
        let _ = std::fs::remove_file(&path);
        if let Ok(saved) = &result {
            serde_yaml::from_str::<serde_yaml::Value>(saved)
                .unwrap_or_else(|e| panic!("saved file is not valid YAML ({e}):\n{saved}"));
        }
        result
    }

    /// Apply the body, check that applying it again changes nothing, and
    /// return the new file text.
    fn put(original: &str, body: serde_json::Value) -> String {
        let saved = try_put(original, body.clone()).expect("update accepted");
        let again = try_put(&saved, body).expect("repeated update accepted");
        assert_eq!(again, saved, "repeating the request changed the file");
        saved
    }

    #[test]
    fn test_web_bot_username_is_written_under_its_channel() {
        let saved = put(BASE, json!({"web_bot_username": "claw"}));
        assert_eq!(
            saved,
            r#"# main config
llm_provider: anthropic
api_key: top-secret # do not share
channels:
  web:
    # served on loopback
    enabled: true
    bot_username: claw
"#
        );
    }

    #[test]
    fn test_channel_configs_create_a_nested_channel() {
        let saved = put(
            BASE,
            json!({"channel_configs": {"telegram": {"bot_username": "x"}}}),
        );
        assert_eq!(
            saved,
            r#"# main config
llm_provider: anthropic
api_key: top-secret # do not share
channels:
  web:
    # served on loopback
    enabled: true
  telegram:
    bot_username: x
"#
        );
    }

    #[test]
    fn test_provider_presets_are_nested_and_not_duplicated() {
        let body = json!({"provider_presets": {"p1": {
            "provider": "openai",
            "api_key": "sk-one",
            "default_model": "gpt-a",
            "models": ["gpt-b", "gpt-a"]
        }}});
        let saved = put(BASE, body);
        assert_eq!(
            yaml(&saved),
            yaml(
                r#"
llm_provider: anthropic
api_key: top-secret
channels:
  web:
    enabled: true
provider_presets:
  p1:
    provider: openai
    api_key: sk-one
    api_keys: []
    default_model: gpt-a
    models: [gpt-a, gpt-b]
"#
            )
        );
        assert!(saved.contains("\nprovider_presets:\n  p1:\n    provider: openai\n"));
        assert!(!saved.contains("llm_providers"), "{saved}");
        assert!(saved.contains("# served on loopback"));
    }

    const WITH_PRESET: &str = r#"llm_provider: anthropic
api_key: top-secret
embedding_api_key: embed-secret
provider_presets:
  p1:
    provider: openai
    api_key: sk-one # primary
    api_keys:
      - pool-a
      - pool-b
    default_model: gpt-a
channels:
  web:
    enabled: true
  telegram:
    enabled: true
    bot_token: "123:abc"
    accounts:
      main:
        bot_token: "456:def"
"#;

    #[test]
    fn test_absent_or_masked_preset_secrets_keep_the_stored_value() {
        // Absent secrets.
        let saved = put(
            WITH_PRESET,
            json!({"provider_presets": {"p1": {"provider": "openai", "default_model": "gpt-b"}}}),
        );
        assert_eq!(saved, WITH_PRESET.replace("gpt-a", "gpt-b"));

        // The masks exactly as GET returns them.
        let mut masked = redact_config(&load(WITH_PRESET))["provider_presets"].clone();
        assert_eq!(masked["p1"]["api_key"], json!("***"));
        assert_eq!(masked["p1"]["api_keys"], json!(["***", "***"]));
        masked["p1"]["default_model"] = json!("gpt-b");
        let saved = put(WITH_PRESET, json!({"provider_presets": masked}));
        assert_eq!(saved, WITH_PRESET.replace("gpt-a", "gpt-b"));
        assert!(!saved.contains("***"));
    }

    #[test]
    fn test_new_and_null_preset_secrets_replace_and_remove() {
        let saved = put(
            WITH_PRESET,
            json!({"provider_presets": {"P1": {
                "provider": "openai",
                "default_model": "gpt-a",
                "api_key": "sk-two",
                "api_keys": ["***", "pool-c"]
            }}}),
        );
        assert!(saved.contains("    api_key: sk-two # primary\n"), "{saved}");
        let parsed = yaml(&saved);
        assert_eq!(
            parsed["provider_presets"]["p1"]["api_keys"],
            yaml("[pool-a, pool-c]")
        );

        let saved = put(
            WITH_PRESET,
            json!({"provider_presets": {"p1": {
                "provider": "openai",
                "default_model": "gpt-a",
                "api_key": null,
                "api_keys": null
            }}}),
        );
        let parsed = yaml(&saved);
        let p1 = parsed["provider_presets"]["p1"]
            .as_mapping()
            .expect("preset");
        assert!(!p1.contains_key("api_key"), "{saved}");
        assert_eq!(p1["api_keys"], yaml("[]"));
        assert!(!saved.contains("sk-one") && !saved.contains("pool-a"));

        // A preset that is left out of the map, or null, is removed.
        for body in [
            json!({"provider_presets": {}}),
            json!({"provider_presets": {"p1": null}}),
        ] {
            let saved = put(WITH_PRESET, body);
            assert_eq!(yaml(&saved)["provider_presets"], yaml("{}"), "{saved}");
        }
    }

    #[test]
    fn test_masked_secrets_elsewhere_are_never_stored_literally() {
        let saved = put(
            WITH_PRESET,
            json!({
                "api_key": "***",
                "embedding_api_key": "***",
                "a2a_shared_tokens": ["***"],
                "channel_configs": {"telegram": {
                    "bot_token": "***",
                    "app_secret": "***",
                    "accounts": {"main": {"bot_token": "***"}}
                }}
            }),
        );
        assert_eq!(saved, WITH_PRESET);

        // A real value still replaces the stored one.
        let saved = put(
            WITH_PRESET,
            json!({
                "embedding_api_key": "embed-two",
                "channel_configs": {"telegram": {"accounts": {"main": {"bot_token": "789:ghi"}}}}
            }),
        );
        assert_eq!(
            saved,
            WITH_PRESET
                .replace("embed-secret", "embed-two")
                .replace("456:def", "789:ghi")
        );
    }

    #[test]
    fn test_null_removes_top_level_and_nested_keys() {
        let original = r#"llm_provider: anthropic
api_key: top-secret
# custom endpoint
llm_base_url: https://example.invalid/v1
embedding_api_key: embed-secret
a2a:
  agent_name: claw
  enabled: true
channels:
  web:
    enabled: true
    bot_username: claw
  telegram:
    enabled: true
    bot_token: "123:abc"
    bot_username: tg
    accounts:
      main:
        bot_token: "456:def"
        model: gpt-a
  slack:
    enabled: false
"#;
        let saved = put(
            original,
            json!({
                "llm_base_url": null,
                "embedding_api_key": null,
                "a2a_agent_name": null,
                "web_bot_username": null,
                "souls_dir": null,
                "channel_configs": {
                    "telegram": {
                        "bot_username": null,
                        "accounts": {"main": {"model": null, "bot_token": null}}
                    },
                    "slack": null
                }
            }),
        );
        assert_eq!(
            saved,
            r#"llm_provider: anthropic
api_key: top-secret
# custom endpoint
a2a:
  enabled: true
channels:
  web:
    enabled: true
  telegram:
    enabled: true
    bot_token: "123:abc"
    accounts:
      main: {}
"#
        );
    }

    #[test]
    fn test_clearing_a_required_key_is_rejected() {
        let (status, message) =
            try_put(BASE, json!({"api_key": null})).expect_err("api_key is required");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(message.contains("api_key"), "{message}");
    }

    #[test]
    fn test_absent_and_blank_fields_keep_their_meaning() {
        // Absent: nothing changes at all.
        assert_eq!(put(WITH_PRESET, json!({})), WITH_PRESET);
        // Blank strings in channel fields and bot usernames are ignored.
        let saved = put(
            WITH_PRESET,
            json!({
                "web_bot_username": "  ",
                "channel_configs": {
                    "telegram": {"bot_token": "", "bot_username": " "},
                    "feishu": {"app_id": ""}
                }
            }),
        );
        assert_eq!(saved, WITH_PRESET);
    }

    #[test]
    fn test_flat_channel_fields_are_rejected_with_the_nested_field_named() {
        for (field, value, nested) in [
            (
                "telegram_bot_token",
                json!("t"),
                "channel_configs.telegram.bot_token",
            ),
            (
                "bot_username",
                json!("b"),
                "channel_configs.<name>.bot_username",
            ),
            (
                "allowed_groups",
                json!([1]),
                "channel_configs.telegram.allowed_groups",
            ),
            (
                "discord_bot_token",
                json!("d"),
                "channel_configs.discord.bot_token",
            ),
            (
                "discord_allowed_channels",
                json!(["1"]),
                "channel_configs.discord.allowed_channels",
            ),
            (
                "discord_no_mention",
                json!(true),
                "channel_configs.discord.no_mention",
            ),
            ("llm_providers", json!({}), "provider_presets"),
        ] {
            let (status, message) = try_put(BASE, json!({ field: value })).expect_err("rejected");
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field}");
            assert!(
                message.contains(field) && message.contains(nested),
                "{message}"
            );
        }
        // GET never shows them either, even for a 0.31-style file that has them.
        let shown = redact_config(&load(&format!(
            "{BASE}telegram_bot_token: tok\nbot_username: b\nallowed_groups: [1]\ndiscord_bot_token: d\ndiscord_allowed_channels: [2]\ndiscord_no_mention: true\n"
        )));
        for moved in crate::config::MOVED_KEYS {
            assert!(shown.get(moved.path).is_none(), "{}", moved.path);
        }
    }

    #[test]
    fn test_discord_ids_accept_strings_and_keep_full_precision() {
        let saved = put(
            BASE,
            json!({
                "channel_configs": {
                    "discord": {
                        "allowed_channels": ["9007199254740993", "18446744073709551615"],
                        "accounts": {"main": {"bot_token": "tok", "allowed_channels": ["1234567890123456789"]}}
                    },
                    "telegram": {"allowed_groups": ["-1001234567890"], "allowed_user_ids": [7, "8"]},
                    "slack": {"allowed_channels": ["12345", "C0ABCDEF"]}
                }
            }),
        );
        let parsed = yaml(&saved);
        assert_eq!(
            parsed["channels"]["discord"]["allowed_channels"],
            yaml("[9007199254740993, 18446744073709551615]")
        );
        assert_eq!(
            parsed["channels"]["telegram"],
            yaml("allowed_groups: [-1001234567890]\nallowed_user_ids: [7, 8]\n")
        );
        // Textual ids of other channels stay strings.
        assert_eq!(
            parsed["channels"]["slack"]["allowed_channels"],
            yaml("['12345', C0ABCDEF]")
        );

        // The channel config reads them, and GET shows them as strings.
        let reloaded = load(&saved);
        let discord: crate::channels::discord::DiscordChannelConfig =
            serde_yaml::from_value(reloaded.channels["discord"].clone()).expect("discord config");
        assert_eq!(
            discord.allowed_channels,
            vec![9007199254740993, 18446744073709551615]
        );
        assert_eq!(
            discord.accounts["main"].allowed_channels,
            vec![1234567890123456789]
        );
        let shown = redact_config(&reloaded);
        assert_eq!(
            shown["channels"]["discord"]["allowed_channels"],
            json!(["9007199254740993", "18446744073709551615"])
        );
        assert_eq!(
            shown["channels"]["telegram"]["allowed_groups"],
            json!(["-1001234567890"])
        );

        // What GET returned can be sent straight back.
        let again = try_put(
            &saved,
            json!({
                "channel_configs": {"discord": {
                    "allowed_channels": shown["channels"]["discord"]["allowed_channels"]
                }}
            }),
        )
        .expect("round trip");
        assert_eq!(again, saved);
    }

    #[test]
    fn test_discord_config_reads_string_ids_from_yaml() {
        let discord: crate::channels::discord::DiscordChannelConfig = serde_yaml::from_str(
            "bot_token: tok\nallowed_channels: ['1234567890123456789', 5]\naccounts:\n  a:\n    bot_token: t\n    allowed_channels: [\"18446744073709551615\"]\n",
        )
        .expect("string ids");
        assert_eq!(discord.allowed_channels, vec![1234567890123456789, 5]);
        assert_eq!(
            discord.accounts["a"].allowed_channels,
            vec![18446744073709551615]
        );
    }

    #[test]
    fn test_invalid_ids_and_bodies_are_rejected() {
        for body in [
            json!({"channel_configs": {"discord": {"allowed_channels": ["12ab"]}}}),
            json!({"channel_configs": {"discord": {"allowed_channels": [1.5]}}}),
            json!({"channel_configs": {"discord": {"allowed_channels": "123"}}}),
            json!({"channel_configs": {"discord": {"allowed_channels": ["nope"]}}}),
            json!(["not", "an", "object"]),
        ] {
            let (status, _) = try_put(BASE, body.clone()).expect_err("rejected");
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
        let (status, _) = try_put(BASE, json!({"max_tokens": "many"})).expect_err("rejected");
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
}
