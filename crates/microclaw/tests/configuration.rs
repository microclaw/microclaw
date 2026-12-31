//! Building a runtime: configuration in code, from a file, validation errors, storage.

mod common;

use std::error::Error as _;

use common::{builder, drain};
use microclaw::testing::ScriptedModel;
use microclaw::{
    model_providers, validate_config_file, Error, ErrorKind, McpServer, McpTrust, MicroClaw,
};

/// Serializes the tests that change process environment variables.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread")]
async fn missing_settings_are_configuration_errors() {
    let no_provider = MicroClaw::builder()
        .model("m")
        .temporary_storage()
        .build()
        .await;
    let error = no_provider.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(error.to_string().contains("provider"), "{error}");

    let no_model = MicroClaw::builder()
        .provider("anthropic")
        .temporary_storage()
        .build()
        .await;
    assert!(no_model.unwrap_err().to_string().contains("no model"));

    let no_storage = MicroClaw::builder()
        .provider("anthropic")
        .model("m")
        .api_key("k")
        .build()
        .await;
    let error = no_storage.unwrap_err();
    assert!(matches!(error, Error::Configuration { .. }));
    assert!(error.to_string().contains("temporary_storage"), "{error}");

    let no_key = MicroClaw::builder()
        .provider("anthropic")
        .model("m")
        .temporary_storage()
        .build()
        .await;
    let error = no_key.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(error.to_string().contains("api_key"), "{error}");

    // A local provider needs no key.
    MicroClaw::builder()
        .provider("ollama")
        .model("llama3")
        .temporary_storage()
        .build()
        .await
        .unwrap();

    let no_slots = builder(&ScriptedModel::new())
        .max_concurrent_runs(0)
        .build()
        .await;
    assert_eq!(no_slots.unwrap_err().kind(), ErrorKind::Configuration);
    let no_channel = builder(&ScriptedModel::new())
        .caller_channel(" ")
        .build()
        .await;
    assert_eq!(no_channel.unwrap_err().kind(), ErrorKind::Configuration);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_runtime_built_in_code_ignores_configuration_from_the_environment() {
    let _guard = ENV_LOCK.lock().await;
    let elsewhere = tempfile::tempdir().unwrap();
    let env_skill = elsewhere.path().join("env-skill");
    std::fs::create_dir_all(&env_skill).unwrap();
    std::fs::write(
        env_skill.join("SKILL.md"),
        "---\nname: env-skill\ndescription: Must not be picked up.\n---\nNo.\n",
    )
    .unwrap();
    // Variables the MicroClaw Server honours. A host that configures in code is not
    // affected by them.
    std::env::set_var("MICROCLAW_CONFIG", elsewhere.path().join("missing.yaml"));
    std::env::set_var("MICROCLAW_SKILLS_DIR", elsewhere.path());

    let model = ScriptedModel::new().reply("configured in code");
    let built = builder(&model).build().await;
    let from_environment = MicroClaw::builder_from_environment()
        .temporary_storage()
        .build()
        .await;
    std::env::remove_var("MICROCLAW_CONFIG");
    std::env::remove_var("MICROCLAW_SKILLS_DIR");

    let microclaw = built.unwrap();
    assert!(microclaw.skills().find("env-skill").is_none());
    let (_, result) = drain(microclaw.agent("a").build().unwrap().run("hi")).await;
    assert_eq!(result.final_text, "configured in code");
    // Only the constructor that asks for the environment reads it.
    let error = from_environment.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(error.to_string().contains("missing.yaml"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_yaml_file_configures_a_runtime_without_any_channel() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("agent.yaml");
    std::fs::write(
        &path,
        format!(
            "llm_provider: ollama\nmodel: from-file\napi_key: \"\"\nweb_enabled: false\ndata_dir: {}\n",
            directory.path().join("data").display()
        ),
    )
    .unwrap();
    validate_config_file(&path).unwrap();

    let model = ScriptedModel::new().reply("from a file");
    let microclaw = MicroClaw::builder_from_config_file(&path)
        .scripted_model(model.clone())
        .caller_channel(common::unique_channel())
        .model("overridden-in-code")
        .build()
        .await
        .unwrap();
    assert_eq!(
        microclaw.session_model("s").await.unwrap(),
        "overridden-in-code"
    );
    let (_, result) = drain(microclaw.agent("a").build().unwrap().run("hi")).await;
    assert_eq!(result.final_text, "from a file");
    assert!(directory.path().join("data").exists());

    std::fs::write(&path, "llm_provider: [not, a, string]\n").unwrap();
    let error = validate_config_file(&path).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(
        error.source().is_some(),
        "the parse error is kept as the source"
    );
    let missing = MicroClaw::builder_from_config_file(directory.path().join("nope.yaml"))
        .build()
        .await;
    assert_eq!(missing.unwrap_err().kind(), ErrorKind::Configuration);
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_persist_in_the_data_directory() {
    let data = tempfile::tempdir().unwrap();
    let channel = common::unique_channel();
    let model = ScriptedModel::new().reply("stored").reply("I remember.");
    {
        let microclaw = builder(&model)
            .data_dir(data.path())
            .caller_channel(channel.clone())
            .build()
            .await
            .unwrap();
        drain(
            microclaw
                .agent("a")
                .build()
                .unwrap()
                .run_in_session("kept", "remember 42"),
        )
        .await;
        microclaw.shutdown().await;
    }
    assert!(data.path().join("runtime").join("microclaw.db").exists());

    let microclaw = builder(&model)
        .data_dir(data.path())
        .caller_channel(channel)
        .build()
        .await
        .unwrap();
    assert_eq!(microclaw.session_messages("kept", 10).unwrap().len(), 2);
    drain(
        microclaw
            .agent("a")
            .build()
            .unwrap()
            .run_in_session("kept", "what number?"),
    )
    .await;
    assert!(model.last_request().unwrap().text().contains("remember 42"));
}

#[tokio::test(flavor = "multi_thread")]
async fn limits_and_mcp_servers_can_be_declared_in_code() {
    let model = ScriptedModel::new()
        .tool_call("get_current_time", serde_json::json!({}))
        .tool_call("get_current_time", serde_json::json!({}))
        .tool_call("get_current_time", serde_json::json!({}))
        .reply("never reached");
    let microclaw = builder(&model)
        .max_tool_iterations(2)
        .tool_timeout(std::time::Duration::from_secs(5))
        .tool_timeout_for("bash", std::time::Duration::from_secs(2))
        .mcp_request_timeout(std::time::Duration::from_secs(3))
        .context_window(50_000)
        // A server that cannot start is skipped; the runtime still builds.
        .mcp_server(
            McpServer::stdio("broken", "/nonexistent/mcp-server-binary")
                .arg("--stdio")
                .env("TOKEN", "t")
                .trust(McpTrust::Sandboxed),
        )
        .build()
        .await
        .unwrap();
    assert!(!microclaw
        .tool_names()
        .unwrap()
        .iter()
        .any(|name| name.starts_with("mcp_")));
    assert_eq!(microclaw.context_usage("s").await.unwrap().window, 50_000);

    // The iteration limit ends the run after two model calls.
    let (_, result) = drain(microclaw.agent("a").build().unwrap().run("loop")).await;
    assert_eq!(model.requests().len(), 2);
    assert_ne!(result.final_text, "never reached");

    let duplicate = builder(&ScriptedModel::new())
        .mcp_server(McpServer::http("docs", "http://127.0.0.1:9/mcp"))
        .mcp_server(McpServer::http("docs", "http://127.0.0.1:9/mcp"))
        .build()
        .await;
    assert_eq!(duplicate.unwrap_err().kind(), ErrorKind::Configuration);
    // 0 = no limit.
    assert!(builder(&ScriptedModel::new())
        .max_tool_iterations(0)
        .build()
        .await
        .is_ok());
}

#[test]
fn the_provider_catalog_lists_known_providers() {
    let providers = model_providers();
    for id in [
        "anthropic",
        "openai",
        "ollama",
        "deepseek",
        "aimlapi",
        "aiapi-network",
    ] {
        assert!(providers.iter().any(|provider| provider.id == id), "{id}");
    }
    assert!(providers.iter().all(|provider| !provider.label.is_empty()));
}
