use std::sync::Arc;
use std::time::Duration;

use anyhow::anyhow;
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::channels::registry::{
    channel_names_for_help, prepare_channels, spawn_guarded, start_channels, PreparedChannels,
};
use crate::chat_turn_queue::ChatTurnQueue;
use crate::config::Config;
use crate::hooks::HookManager;
use crate::memory::MemoryManager;
use crate::memory_backend::MemoryBackend;
use crate::skills::SkillManager;
use crate::tools::ToolRegistry;
use microclaw::engine::observability::logs::OtlpLogExporter;
use microclaw::engine::observability::metrics::OtlpMetricExporter;
use microclaw::engine::observability::traces::OtlpTraceExporter;
use microclaw::engine::storage::db::Database;

pub use microclaw::engine::runtime::AppState;

pub async fn run(
    config: Config,
    db: Database,
    memory: MemoryManager,
    skills: SkillManager,
    mcp_manager: crate::mcp::McpManager,
) -> anyhow::Result<()> {
    // Windows has no OS sandbox: refuse `sandbox.mode: all` without Docker
    // rather than running shell commands unconfined.
    microclaw::engine::tool_runtime::sandbox::startup_check(&config.sandbox)
        .map_err(|e| anyhow!(e))?;
    let db = Arc::new(db);
    let llm = crate::llm::create_provider(&config);
    let embedding = crate::embedding::create_provider(&config);
    #[cfg(feature = "sqlite-vec")]
    {
        let dim = embedding
            .as_ref()
            .map(|e| e.dimension())
            .or(config.embedding_dim)
            .unwrap_or(1536);
        if let Err(e) = db.prepare_vector_index(dim) {
            warn!("Failed to initialize sqlite-vec index: {e}");
        }
    }

    // Build every enabled channel from the registry table: one outbound
    // adapter per instance, registered under its channel name, plus the
    // inbound task to start once the shared state exists.
    let PreparedChannels {
        mut registry,
        model_overrides: llm_model_overrides,
        runtimes: channel_runtimes,
    } = prepare_channels(&config).map_err(|e| anyhow!(e))?;
    registry.set_output_guardrail(config.output_guardrail.mode);
    let channel_registry = Arc::new(registry);

    let memory_backend = Arc::new(MemoryBackend::new(
        db.clone(),
        crate::memory_backend::MemoryMcpClient::discover(&mcp_manager),
        &config.data_dir,
    ));
    let tools = ToolRegistry::new(
        &config,
        channel_registry.clone(),
        db.clone(),
        memory_backend.clone(),
    );
    let mut tools = tools;

    // Server trust tier → effective tool risk at the policy/approval choke
    // points. `limited` (the default) keeps the historical uniform-medium
    // behavior for MCP tools. Shared by the ACP boot path too.
    tools.register_mcp_tools(&mcp_manager);

    let hooks = Arc::new(HookManager::from_config(&config).with_db(db.clone()));
    let llm_provider_overrides = config.llm_provider_overrides();

    let metric_exporter = OtlpMetricExporter::from_observability(config.observability.as_ref());
    let trace_exporter = OtlpTraceExporter::from_observability(config.observability.as_ref());
    let log_exporter = OtlpLogExporter::from_observability(config.observability.as_ref());

    let chat_turn_queue = Arc::new(ChatTurnQueue::new(config.chat_turn_queue_max_pending));

    let (skill_review_queue, skill_review_worker) =
        crate::skill_review::build_skill_review_channel();

    let state = Arc::new(AppState {
        config,
        channel_registry,
        db,
        memory: Arc::new(memory),
        skills: Arc::new(skills),
        hooks,
        llm: Arc::from(llm),
        llm_provider_overrides: Arc::new(RwLock::new(llm_provider_overrides)),
        llm_model_overrides: Arc::new(RwLock::new(llm_model_overrides)),
        embedding,
        memory_backend,
        tools: Arc::new(tools),
        chat_turn_queue,
        skill_review_queue,
        metric_exporter,
        trace_exporter,
        log_exporter,
    });

    // Sub-agent results go back through the chat's main agent.
    crate::channels::inbound::install_follow_up_handler(&state);

    if let Err(err) = state.memory_backend.run_startup_health_check().await {
        warn!(
            "Memory backend startup health check failed; SQLite fallback remains enabled. err={}",
            err
        );
    }

    {
        let recovery_state = state.clone();
        spawn_guarded("interrupted_turn_recovery".to_string(), async move {
            crate::turn_recovery::run_startup_recovery(recovery_state).await;
        });
    }
    crate::outbox::spawn_outbox_flush(state.clone());
    crate::alerts::spawn_alerts(state.clone());
    crate::trust_report::spawn_trust_report(state.clone());
    crate::scheduler::spawn_scheduler(state.clone());
    crate::scheduler::spawn_dlq_replay(state.clone());
    crate::scheduler::spawn_reflector(state.clone());
    crate::scheduler::spawn_task_standup(state.clone());
    // The 1.2 proactive loop covers the older interjection and idle
    // check-in loops (`proactive.group_interjection`,
    // `proactive.idle_checkin_hours`) with a motive check and a cost cap.
    if state.config.proactive.enabled {
        if state.config.interjection.enabled || state.config.idle_checkin.enabled {
            tracing::warn!(
                "proactive.enabled replaces interjection/idle_checkin; those loops are not started \
                 (use proactive.group_interjection / proactive.idle_checkin_hours)"
            );
        }
    } else {
        crate::scheduler::spawn_idle_checkin(state.clone());
        crate::scheduler::spawn_interjection(state.clone());
    }
    crate::scheduler::spawn_heartbeat(state.clone());
    crate::scheduler::spawn_memory_consolidation(state.clone());
    crate::inner_life::spawn_dreaming(state.clone());
    crate::inner_life::spawn_proactive(state.clone());
    crate::learning_foundry::spawn_learning_foundry(state.clone());
    {
        let review_state = state.clone();
        spawn_guarded("skill_review_worker".to_string(), async move {
            crate::skill_review::spawn_skill_review_worker(review_state, skill_review_worker).await;
        });
    }
    if state.config.subagents.announce_to_chat {
        let relay_state = state.clone();
        spawn_guarded("subagents_announce_relay".to_string(), async move {
            let interval_secs = relay_state.config.subagents.announce_relay_interval_secs;
            let first_processed = crate::tools::subagents::flush_pending_announces_once(
                &relay_state.config,
                relay_state.channel_registry.clone(),
                relay_state.db.clone(),
                50,
            )
            .await;
            if first_processed > 0 {
                info!(
                    processed = first_processed,
                    "Recovered pending subagent announcements on startup"
                );
            }
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            loop {
                ticker.tick().await;
                let processed = crate::tools::subagents::flush_pending_announces_once(
                    &relay_state.config,
                    relay_state.channel_registry.clone(),
                    relay_state.db.clone(),
                    50,
                )
                .await;
                if processed > 0 {
                    info!(
                        processed,
                        "Flushed pending subagent announcements from relay"
                    );
                }
            }
        });
    }

    if start_channels(&state, channel_runtimes) > 0 {
        info!("Runtime active; waiting for Ctrl-C");
        tokio::signal::ctrl_c()
            .await
            .map_err(|e| anyhow!("Failed to listen for Ctrl-C: {e}"))?;
        Ok(())
    } else {
        Err(anyhow!(
            "No channel is enabled. Configure `channels.<name>` for one of: {}.",
            channel_names_for_help()
        ))
    }
}
