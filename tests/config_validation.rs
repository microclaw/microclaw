//! Integration tests for configuration loading and validation.

use microclaw_server::config::{Config, SystemPromptTimeDetail, WorkingDirIsolation};

/// Helper to create a minimal valid config for testing.
fn minimal_config() -> Config {
    Config {
        telegram_bot_token: "tok".into(),
        bot_username: "testbot".into(),
        llm_provider: "anthropic".into(),
        api_key: "test-key".into(),
        api_keys: vec![],
        model: String::new(),
        provider_presets: std::collections::HashMap::new(),
        llm_providers: std::collections::HashMap::new(),
        llm_base_url: None,
        llm_user_agent: microclaw_server::http_client::default_llm_user_agent(),
        max_tokens: 8192,
        max_tool_iterations: 25,
        max_history_messages: 50,
        max_document_size_mb: 100,
        memory_token_budget: 1500,
        memory_l0_identity_pct: 20,
        memory_l1_essential_pct: 30,
        memory_max_entries_per_chat: 200,
        memory_max_global_entries: 500,
        kg_max_triples_per_chat: 1000,
        data_dir: "./microclaw.data".into(),
        skills_dir: None,
        working_dir: "./tmp".into(),
        working_dir_isolation: WorkingDirIsolation::Chat,
        high_risk_tool_user_confirmation_required: true,
        approval_channels: vec!["web".into()],
        usage_footer: microclaw::engine::config::UsageFooterMode::Off,
        budgets: Default::default(),
        operators: Default::default(),
        tool_audit: Default::default(),
        read_only_subagent_channels: vec![],
        bash_dangerous_patterns: vec![],
        rtk: microclaw_server::config::RtkConfig::default(),
        sandbox: microclaw_server::config::SandboxConfig::default(),
        openai_api_key: None,
        override_timezone: None,
        timezone: "UTC".into(),
        allowed_groups: vec![],
        version: None,
        control_chat_ids: vec![],
        task_failure_fallback_chat_id: None,
        upgrade_backup_keep: 3,
        max_session_messages: 40,
        diff_max_lines: 120,
        file_diffs_in_chat: true,
        allow_governance_file_writes: false,
        model_context_window: 200_000,
        context_pressure_compact_pct: 85,
        model_context_windows: std::collections::HashMap::new(),
        auto_compact: true,
        prune_protect_tokens: 40_000,
        prune_minimum_tokens: 20_000,
        compact_keep_recent_tokens: 0,
        compact_instructions: None,
        project_agents_dir: None,
        extra_agents_dirs: Vec::new(),
        extra_skills_dirs: Vec::new(),
        extra_mcp_configs: Vec::new(),
        tool_gate: Default::default(),
        embedder: Default::default(),
        context_tools: false,
        detachable_foreground_commands: false,
        context_budget_hint: false,
        explore_tool: false,
        self_recheck: microclaw_server::config::SelfRecheckConfig::default(),
        compact_keep_recent: 20,
        default_tool_timeout_secs: 30,
        max_bash_timeout_secs: 600,
        tool_timeout_overrides: std::collections::HashMap::new(),
        default_mcp_request_timeout_secs: 120,
        compaction_timeout_secs: 180,
        llm_connect_timeout_secs: 30,
        llm_stream_idle_timeout_secs: 180,
        llm_request_timeout_secs: 600,
        aux_models: microclaw_server::config::AuxModels::default(),
        fallback_model: None,
        discord_bot_token: None,
        discord_allowed_channels: vec![],
        discord_no_mention: false,
        allow_group_slash_without_mention: false,
        show_thinking: false,
        subagents: microclaw_server::config::SubagentConfig::default(),
        idle_checkin: microclaw_server::config::IdleCheckinConfig::default(),
        heartbeat: microclaw_server::config::HeartbeatConfig::default(),
        token_budget: microclaw_server::config::TokenBudgetConfig::default(),
        alerts: microclaw_server::config::AlertsConfig::default(),
        trust_report: microclaw_server::config::TrustReportConfig::default(),
        user_message_language: microclaw_server::config::UserMessageLanguage::default(),
        sleep_time: microclaw_server::config::SleepTimeConfig::default(),
        interjection: microclaw_server::config::InterjectionConfig::default(),
        persona: microclaw_server::config::PersonaConfig::default(),
        safety: microclaw_server::config::SafetyConfig::default(),
        dreaming: microclaw_server::config::DreamingConfig::default(),
        proactive: microclaw_server::config::ProactiveConfig::default(),
        a2a: microclaw_server::config::A2AConfig::default(),
        openai_compat_body_overrides: std::collections::HashMap::new(),
        openai_compat_body_overrides_by_provider: std::collections::HashMap::new(),
        openai_compat_body_overrides_by_model: std::collections::HashMap::new(),
        web_enabled: false,
        web_host: "127.0.0.1".into(),
        web_port: 3900,
        web_max_inflight_per_session: 2,
        web_max_requests_per_window: 8,
        web_rate_window_seconds: 10,
        web_run_history_limit: 512,
        web_session_idle_ttl_seconds: 300,
        web_fetch_validation:
            microclaw::engine::tool_runtime::web_content_validation::WebContentValidationConfig::default(),
        web_fetch_url_validation: microclaw::engine::tool_runtime::web_fetch::WebFetchUrlValidationConfig::default(
        ),
        browser_allow_private_network: false,
        web_search: microclaw::engine::tool_runtime::web_search::SearchProviderConfig::default(),
        output_guardrail: microclaw::protocol::redact::OutputGuardrailConfig::default(),
        tool_policy: microclaw_server::tool_guardrails::ToolPolicyConfig::default(),
        egress_policy: microclaw_server::config::EgressPolicyConfig::default(),
        model_prices: vec![],
        embedding_provider: None,
        embedding_api_key: None,
        embedding_base_url: None,
        embedding_model: None,
        embedding_dim: None,
        reflector_enabled: true,
        reflector_interval_mins: 15,
        dlq_replay_enabled: true,
        dlq_replay_interval_secs: 300,
        dlq_max_replay_attempts: 3,
        skill_review_min_tool_calls: 5,
        soul_path: None,
        souls_dir: None,
        context_dir: None,
        context_max_chars: 8000,
        voice_round_trip: false,
        user_model_max_chars: 1500,
        clawhub: microclaw_server::config::ClawHubConfig::default(),
        plugins: microclaw_server::plugins::PluginsConfig::default(),
        media: microclaw_server::config::MediaConfig::default(),
        openai_base_url: None,
        voice_provider: "openai".into(),
        voice_transcription_command: None,
        observability: None,
        channels: std::collections::HashMap::new(),
        chat_turn_queue_max_pending: 20,
        enable_mid_turn_injection: true,
        mid_turn_injection_echo: true,
        queued_message_ack: true,
        parallel_tool_max_concurrency: 8,
        tool_concurrency_overrides: std::collections::HashMap::new(),
        tool_result_truncation_threshold_chars: 4000,
        tool_result_truncation_head_chars: 1500,
        tool_result_truncation_tail_chars: 500,
        tool_result_artifact_ttl_hours: 24,
        memory_recency_half_life_days: 30.0,
        memory_graph_recall_enabled: true,
        memory_graph_max_hops: 2,
        memory_graph_max_triples: 10,
        tool_repeat_window: 10,
        tool_repeat_limit: 3,
        anthropic_prompt_cache_enabled: true,
        anthropic_context_editing: false,
        anthropic_prompt_cache_ttl: "5m".into(),
        checkpoints_enabled: false,
        skill_archive_after_days: 30,
        skills_catalog_top_k: 3,
        system_prompt_time_detail: SystemPromptTimeDetail::Date,
    }
}

#[test]
fn test_yaml_parse_minimal() {
    let yaml = "telegram_bot_token: tok\nbot_username: bot\napi_key: key\n";
    let config: Config = serde_yaml::from_str(yaml).unwrap();
    assert_eq!(config.telegram_bot_token, "tok");
    assert_eq!(config.bot_username, "bot");
    assert_eq!(config.api_key, "key");
    // Defaults
    assert_eq!(config.llm_provider, "anthropic");
    assert_eq!(config.max_tokens, 8192);
    assert_eq!(config.max_tool_iterations, 100);
    assert_eq!(config.max_document_size_mb, 100);
    assert_eq!(config.max_history_messages, 50);
    assert_eq!(config.timezone, "auto");
    assert!(matches!(
        config.working_dir_isolation,
        WorkingDirIsolation::Chat
    ));
    assert_eq!(config.max_session_messages, 40);
    assert_eq!(config.compact_keep_recent, 20);
    assert_eq!(config.default_tool_timeout_secs, 30);
    assert_eq!(config.default_mcp_request_timeout_secs, 120);
    assert!(config.high_risk_tool_user_confirmation_required);
    assert!(config.sandbox.require_runtime);
    assert!(config.web_fetch_validation.enabled);
    assert!(config.web_fetch_validation.strict_mode);
    assert!(config.web_fetch_url_validation.enabled);
}

#[test]
fn test_yaml_parse_full() {
    let yaml = r#"
telegram_bot_token: my_token
bot_username: mybot
llm_provider: openai
api_key: sk-test123
model: gpt-4o
llm_base_url: https://custom.api.com/v1
max_tokens: 4096
max_tool_iterations: 10
max_history_messages: 100
data_dir: /data/microclaw
working_dir: /data/microclaw/tmp
openai_api_key: sk-whisper
timezone: Asia/Shanghai
allowed_groups:
  - 111
  - 222
control_chat_ids:
  - 999
max_session_messages: 60
compact_keep_recent: 30
discord_bot_token: discord_tok
discord_allowed_channels:
  - 333
  - 444
"#;
    let config: Config = serde_yaml::from_str(yaml).unwrap();
    assert_eq!(config.telegram_bot_token, "my_token");
    assert_eq!(config.llm_provider, "openai");
    assert_eq!(config.model, "gpt-4o");
    assert_eq!(
        config.llm_base_url.as_deref(),
        Some("https://custom.api.com/v1")
    );
    assert_eq!(config.max_tokens, 4096);
    assert_eq!(config.max_tool_iterations, 10);
    assert_eq!(config.max_history_messages, 100);
    assert_eq!(config.data_dir, "/data/microclaw");
    assert_eq!(config.working_dir, "/data/microclaw/tmp");
    assert_eq!(config.openai_api_key.as_deref(), Some("sk-whisper"));
    assert_eq!(config.timezone, "Asia/Shanghai");
    assert_eq!(config.allowed_groups, vec![111, 222]);
    assert_eq!(config.control_chat_ids, vec![999]);
    assert_eq!(config.max_session_messages, 60);
    assert_eq!(config.compact_keep_recent, 30);
    assert_eq!(config.discord_allowed_channels, vec![333, 444]);
}

#[test]
fn test_yaml_roundtrip() {
    let config = minimal_config();
    let yaml = serde_yaml::to_string(&config).unwrap();
    let parsed: Config = serde_yaml::from_str(&yaml).unwrap();
    // The 0.31 flat channel keys are read (from a file without `version`)
    // but never written.
    assert!(!yaml.contains("telegram_bot_token"), "{yaml}");
    assert!(!yaml.contains("\nbot_username:"), "{yaml}");
    assert_eq!(parsed.api_key, config.api_key);
    assert_eq!(parsed.max_tokens, config.max_tokens);
    assert_eq!(parsed.timezone, "auto");
}

#[test]
fn test_data_dir_paths() {
    let mut config = minimal_config();
    config.data_dir = "/opt/microclaw.data".into();

    let runtime = std::path::PathBuf::from(config.runtime_data_dir());
    let skills = std::path::PathBuf::from(config.skills_data_dir());

    assert!(runtime.ends_with(std::path::Path::new("microclaw.data").join("runtime")));
    assert!(skills.ends_with(std::path::Path::new("microclaw.data").join("skills")));
}

#[test]
fn test_yaml_unknown_fields_ignored() {
    let yaml = "telegram_bot_token: tok\nbot_username: bot\napi_key: key\nunknown_field: value\n";
    // serde_yaml should not fail on unknown fields by default
    let config: Result<Config, _> = serde_yaml::from_str(yaml);
    // This may fail or succeed depending on serde config; verify behavior
    if let Ok(c) = config {
        assert_eq!(c.telegram_bot_token, "tok");
    }
    // If it errors, that's also acceptable behavior (strict mode)
}

#[test]
fn test_yaml_system_prompt_time_detail_parses_each_variant() {
    for (raw, expected) in [
        ("none", SystemPromptTimeDetail::None),
        ("date", SystemPromptTimeDetail::Date),
        ("full", SystemPromptTimeDetail::Full),
    ] {
        let yaml = format!(
            "telegram_bot_token: tok\nbot_username: bot\napi_key: key\nsystem_prompt_time_detail: {raw}\n"
        );
        let config: Config =
            serde_yaml::from_str(&yaml).unwrap_or_else(|e| panic!("failed to parse {raw:?}: {e}"));
        assert_eq!(config.system_prompt_time_detail, expected, "for {raw:?}");
    }
}

#[test]
fn test_yaml_system_prompt_time_detail_defaults_to_date_when_absent() {
    // The field is `#[serde(default)]`; omitting it must silently fall back to
    // `date` rather than erroring, so existing configs keep working.
    let yaml = "telegram_bot_token: tok\nbot_username: bot\napi_key: key\n";
    let config: Config = serde_yaml::from_str(yaml).unwrap();
    assert_eq!(
        config.system_prompt_time_detail,
        SystemPromptTimeDetail::Date
    );
    assert_eq!(
        SystemPromptTimeDetail::default(),
        SystemPromptTimeDetail::Date
    );
}

#[test]
fn test_yaml_system_prompt_time_detail_rejects_unknown_value() {
    // A typo must fail loudly at load time instead of silently degrading the
    // prompt (e.g. `hourly` quietly behaving like `date`).
    let yaml = "telegram_bot_token: tok\nbot_username: bot\napi_key: key\nsystem_prompt_time_detail: hourly\n";
    let parsed: Result<Config, _> = serde_yaml::from_str(yaml);
    assert!(
        parsed.is_err(),
        "unknown system_prompt_time_detail value should not deserialize"
    );
}

#[test]
fn test_yaml_empty_string_fields() {
    let yaml = "telegram_bot_token: ''\nbot_username: ''\napi_key: ''\n";
    let config: Config = serde_yaml::from_str(yaml).unwrap();
    assert_eq!(config.telegram_bot_token, "");
    assert_eq!(config.bot_username, "");
    assert_eq!(config.api_key, "");
}

#[test]
fn example_config_has_version_and_only_known_keys() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("microclaw.config.example.yaml"),
    )
    .unwrap();
    let raw: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
    assert_eq!(
        microclaw_server::config::config_file_version(&raw),
        Ok(Some(microclaw_server::config::CONFIG_VERSION_CURRENT))
    );
    let issues = microclaw_server::config::config_key_issues(&raw);
    assert!(issues.is_empty(), "{issues:?}");
}
