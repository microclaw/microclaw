pub mod a2a;
pub mod activate_skill;
pub mod agenda;
pub mod apply_patch;
pub mod background_process;
pub mod bash;
pub mod browser;
pub mod clarify;
pub mod consult_specialist;
pub mod custom;
pub mod deep_research;
pub mod describe_image;
pub mod edit_file;
pub mod explore;
pub mod export_chat;
pub mod fetch_artifact;
pub mod file_state;
pub mod fuzzy_match;
pub mod generate_image;
pub mod generate_podcast;
pub mod glob;
pub mod grep;
pub mod insights;
pub mod knowledge_graph;
pub mod learning_tracks;
pub mod mcp;
pub mod memory;
pub mod onboarding;
pub mod osv_check;
pub mod read_file;
#[cfg(feature = "document-tools")]
pub mod render_pdf;
pub mod report_progress;
pub mod schedule;
pub mod send_message;
pub mod session_search;
pub mod skill_manage;
pub mod specialists;
pub mod structured_memory;
pub mod subagents;
pub mod sync_skills;
pub mod text_to_speech;
pub mod time_math;
pub mod todo;
pub mod transcribe_audio;
pub mod web_fetch;
pub mod web_search;
pub mod workspace_walk;
pub mod write_file;

use std::sync::{Arc, OnceLock};
use std::{path::PathBuf, time::Instant};

/// Tools that are read-only / side-effect-free for the same arguments. Used
/// by the per-turn guardrail controller (`tool_guardrails.rs`) to detect
/// "no progress" loops where the model keeps re-running the same query and
/// getting the same result. NOT a security boundary — that's `tool_risk` /
/// `tool_execution_policy` in the runtime crate.
pub const IDEMPOTENT_TOOLS: &[&str] = &[
    "deep_research",
    "describe_image",
    "export_chat",
    "fetch_artifact",
    "glob",
    "grep",
    "insights",
    "osv_check",
    "read_file",
    "session_search",
    "time_math",
    "transcribe_audio",
    "web_fetch",
    "web_search",
];

use crate::engine::config::Config;
use crate::engine::internal::channels::channel_adapter::ChannelRegistry;
use crate::engine::internal::storage::db::Database;
use crate::engine::internal::tool_runtime::path_guard::{self, GovernanceGuard};
use crate::engine::internal::tool_runtime::runtime::inject_auth_context;
pub use crate::engine::internal::tool_runtime::runtime::{
    auth_context_from_input, authorize_chat_access, resolve_tool_path, resolve_tool_working_dir,
    schema_object, tool_execution_policy, tool_risk, validate_execution_policy, Tool,
    ToolAuthContext, ToolResult, ToolRisk,
};
use crate::engine::internal::tool_runtime::sandbox::{ExtraMount, SandboxMode, SandboxRouter};
use crate::engine::memory_backend::MemoryBackend;
use crate::protocol::llm_types::ToolDefinition;

pub struct ToolRegistry {
    config: Config,
    tools: Vec<Box<dyn Tool>>,
    sandbox_mode: SandboxMode,
    sandbox_runtime_available: bool,
    /// Name of the local OS sandbox wrapping shell commands, when one is active.
    sandbox_backend: Option<&'static str>,
    cached_static_definitions: OnceLock<Vec<ToolDefinition>>,
    /// For sealing tool-policy decisions into the audit chain. `None` only in
    /// unit tests; both real constructors set it.
    audit_db: Option<Arc<Database>>,
    /// Registration-time risk overrides (e.g. MCP server trust tiers).
    /// Consulted before the name-derived `tool_risk` at the policy and
    /// approval choke points.
    risk_overrides: std::collections::HashMap<String, ToolRisk>,
    /// Background shell processes of this registry's `bash` tools.
    processes: Option<Arc<background_process::ProcessRegistry>>,
}

impl ToolRegistry {
    /// Background shell processes started through this registry.
    pub fn processes(&self) -> Option<Arc<background_process::ProcessRegistry>> {
        self.processes.clone()
    }

    /// How shell commands of this registry are confined: `(mode, local OS sandbox name)`.
    /// The name is `None` when commands run on the host or in a container runtime.
    pub fn sandbox_state(&self) -> (SandboxMode, Option<&'static str>, bool) {
        (
            self.sandbox_mode,
            self.sandbox_backend,
            self.sandbox_runtime_available,
        )
    }

    /// Names of embedder tools that clash with another tool of this registry
    /// (a built-in, an MCP tool, a plugin tool or another embedder tool).
    pub fn custom_tool_conflicts(&self) -> Vec<String> {
        let mut seen = std::collections::HashMap::<String, usize>::new();
        for tool in &self.tools {
            *seen.entry(tool.name().to_ascii_lowercase()).or_default() += 1;
        }
        for definition in crate::engine::plugins::dynamic_plugin_tool_definitions(&self.config) {
            *seen
                .entry(definition.name.to_ascii_lowercase())
                .or_default() += 1;
        }
        for definition in crate::engine::context_window::context_tool_definitions() {
            *seen
                .entry(definition.name.to_ascii_lowercase())
                .or_default() += 1;
        }
        let mut conflicts: Vec<String> = self
            .config
            .embedder
            .tools
            .iter()
            .filter(|tool| {
                seen.get(&tool.name.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(0)
                    > 1
            })
            .map(|tool| tool.name.clone())
            .collect();
        conflicts.sort();
        conflicts.dedup();
        conflicts
    }

    /// Concurrency class of a tool: an embedder tool's own declaration first, then the
    /// built-in table.
    pub fn concurrency_class(
        &self,
        name: &str,
    ) -> crate::engine::internal::tool_runtime::runtime::ToolConcurrencyClass {
        use crate::engine::internal::tool_runtime::runtime::{
            tool_concurrency_class, ToolConcurrencyClass,
        };
        match self.config.embedder.tool(name) {
            Some(tool) if tool.read_only => ToolConcurrencyClass::ReadOnly,
            Some(_) => ToolConcurrencyClass::SideEffect,
            None => tool_concurrency_class(name),
        }
    }

    /// Whether a `WorkspaceWrite` Agent Profile is offered the tool. Embedder tools are:
    /// the host registered them for its agents.
    pub fn is_workspace_tool(&self, name: &str) -> bool {
        self.config.embedder.tool(name).is_some()
            || crate::engine::internal::tool_runtime::runtime::is_workspace_tool(name)
    }

    /// `tool_concurrency_overrides` plus the read-only embedder tools, so they run in the
    /// parallel wave. An operator override for the same name wins.
    pub fn concurrency_overrides(&self) -> std::collections::HashMap<String, String> {
        let mut overrides = self.config.tool_concurrency_overrides.clone();
        for tool in &self.config.embedder.tools {
            if tool.read_only {
                overrides
                    .entry(tool.name.clone())
                    .or_insert_with(|| "read_only".to_string());
            }
        }
        overrides
    }

    fn should_inject_default_chat_id(tool_name: &str) -> bool {
        matches!(
            tool_name,
            "write_memory"
                | "read_memory"
                | "todo_read"
                | "todo_write"
                | "agenda"
                | "send_message"
                | "sessions_spawn"
                | "subagents_list"
                | "subagents_info"
                | "subagents_kill"
                | "subagents_focus"
                | "subagents_unfocus"
                | "subagents_focused"
                | "subagents_send"
                | "subagents_orchestrate"
                | "session_search"
                | "learning_tracks"
        )
    }

    fn inject_default_chat_id_if_missing(
        tool_name: &str,
        input: serde_json::Value,
        auth: &ToolAuthContext,
    ) -> serde_json::Value {
        if !Self::should_inject_default_chat_id(tool_name) {
            return input;
        }
        let mut obj = match input {
            serde_json::Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        let missing_chat_id = obj.get("chat_id").and_then(|v| v.as_i64()).is_none();
        if missing_chat_id {
            obj.insert(
                "chat_id".to_string(),
                serde_json::Value::Number(auth.caller_chat_id.into()),
            );
        }
        serde_json::Value::Object(obj)
    }

    pub fn new(
        config: &Config,
        channel_registry: Arc<ChannelRegistry>,
        db: Arc<Database>,
        memory_backend: Arc<MemoryBackend>,
    ) -> Self {
        let audit_db = Some(db.clone());
        let working_dir = PathBuf::from(&config.working_dir);
        if let Err(e) = std::fs::create_dir_all(&working_dir) {
            tracing::warn!(
                "Failed to create working_dir '{}': {}",
                working_dir.display(),
                e
            );
        }
        let skills_data_dir = config.skills_data_dir();
        let sandbox_router = Arc::new(SandboxRouter::new(
            config.sandbox.clone(),
            &working_dir,
            Self::build_extra_mounts(&working_dir, &skills_data_dir),
        ));
        tracing::info!(
            mode = ?sandbox_router.mode(),
            backend = sandbox_router.backend_name(),
            "Sandbox initialized"
        );
        let processes = Arc::new(background_process::ProcessRegistry::default());
        let file_state = Arc::new(file_state::FileStateTable::default());
        let mut tools: Vec<Box<dyn Tool>> = vec![
            Box::new(
                bash::BashTool::new_with_isolation(
                    &config.working_dir,
                    config.working_dir_isolation,
                )
                .with_default_timeout_secs(config.tool_timeout_secs("bash", 120))
                .with_max_timeout_secs(config.max_bash_timeout_secs)
                .with_sandbox_router(sandbox_router.clone())
                .with_dangerous_patterns(&config.bash_dangerous_patterns)
                .with_rtk(&config.rtk)
                .with_process_registry(processes.clone())
                .with_detachable_foreground(config.detachable_foreground_commands),
            ),
            Box::new(background_process::BashOutputTool(processes.clone())),
            Box::new(background_process::BashKillTool(processes.clone())),
            Box::new(background_process::BashInputTool(processes.clone())),
            Box::new(
                browser::BrowserTool::new(&config.data_dir)
                    .with_default_timeout_secs(config.tool_timeout_secs("browser", 30))
                    .with_private_network(config.browser_allow_private_network),
            ),
            Box::new(
                read_file::ReadFileTool::new_with_isolation(
                    &config.working_dir,
                    config.working_dir_isolation,
                )
                .with_file_state(file_state.clone()),
            ),
            Box::new(
                write_file::WriteFileTool::new_with_isolation(
                    &config.working_dir,
                    config.working_dir_isolation,
                )
                .with_diff_max_lines(config.diff_max_lines)
                .with_governance_guard(Self::governance_guard(config))
                .with_file_state(file_state.clone()),
            ),
            Box::new(
                edit_file::EditFileTool::new_with_isolation(
                    &config.working_dir,
                    config.working_dir_isolation,
                )
                .with_diff_max_lines(config.diff_max_lines)
                .with_governance_guard(Self::governance_guard(config))
                .with_file_state(file_state.clone()),
            ),
            Box::new(
                apply_patch::ApplyPatchTool::new_with_isolation(
                    &config.working_dir,
                    config.working_dir_isolation,
                )
                .with_diff_max_lines(config.diff_max_lines)
                .with_governance_guard(Self::governance_guard(config))
                .with_file_state(file_state.clone()),
            ),
            Box::new(glob::GlobTool::new_with_isolation(
                &config.working_dir,
                config.working_dir_isolation,
            )),
            Box::new(grep::GrepTool::new_with_isolation(
                &config.working_dir,
                config.working_dir_isolation,
            )),
            Box::new(memory::ReadMemoryTool::new(&config.data_dir, db.clone())),
            Box::new(memory::WriteMemoryTool::new(
                &config.data_dir,
                db.clone(),
                memory_backend.clone(),
            )),
            Box::new(web_fetch::WebFetchTool::new(
                config.tool_timeout_secs("web_fetch", 15),
                config.web_fetch_validation,
                config.web_fetch_url_validation.clone(),
            )),
            Box::new(
                web_search::WebSearchTool::new(config.tool_timeout_secs("web_search", 15))
                    .with_provider(config.web_search.clone()),
            ),
            Box::new(deep_research::DeepResearchTool::new(
                config.tool_timeout_secs("deep_research", 20),
                config.web_search.clone(),
                config.web_fetch_validation,
                config.web_fetch_url_validation.clone(),
            )),
            Box::new(time_math::GetCurrentTimeTool::new(config.timezone.clone())),
            Box::new(time_math::CompareTimeTool::new(config.timezone.clone())),
            Box::new(time_math::CalculateTool::new()),
            Box::new(
                send_message::SendMessageTool::new(
                    channel_registry.clone(),
                    db.clone(),
                    if config.bot_username.trim().is_empty() {
                        "bot".to_string()
                    } else {
                        config.bot_username.clone()
                    },
                    config.bot_username_overrides(),
                )
                .with_working_dir(&config.working_dir, config.working_dir_isolation),
            ),
            Box::new(a2a::A2AListPeersTool::new(config)),
            Box::new(a2a::A2ASendTool::new(config)),
            Box::new(schedule::ScheduleTaskTool::new(
                channel_registry.clone(),
                db.clone(),
                config.timezone.clone(),
            )),
            Box::new(schedule::ListTasksTool::new(
                channel_registry.clone(),
                db.clone(),
            )),
            Box::new(schedule::PauseTaskTool::new(
                channel_registry.clone(),
                db.clone(),
            )),
            Box::new(schedule::ResumeTaskTool::new(
                channel_registry.clone(),
                db.clone(),
            )),
            Box::new(schedule::CancelTaskTool::new(
                channel_registry.clone(),
                db.clone(),
            )),
            Box::new(schedule::GetTaskHistoryTool::new(
                channel_registry.clone(),
                db.clone(),
            )),
            Box::new(schedule::ListTaskDlqTool::new(
                channel_registry.clone(),
                db.clone(),
            )),
            Box::new(schedule::ReplayTaskDlqTool::new(
                channel_registry.clone(),
                db.clone(),
            )),
            Box::new(learning_tracks::LearningTracksTool::new(
                db.clone(),
                config.timezone.clone(),
            )),
            Box::new(export_chat::ExportChatTool::new(
                db.clone(),
                &config.data_dir,
            )),
            Box::new(subagents::SessionsSpawnTool::new(
                config,
                db.clone(),
                channel_registry.clone(),
            )),
            Box::new(subagents::SubagentsListTool::new(db.clone())),
            Box::new(subagents::SubagentsInfoTool::new(db.clone())),
            Box::new(subagents::SubagentsKillTool::new(config, db.clone())),
            Box::new(subagents::SubagentsFocusTool::new(db.clone())),
            Box::new(subagents::SubagentsUnfocusTool::new(db.clone())),
            Box::new(subagents::SubagentsFocusedTool::new(db.clone())),
            Box::new(subagents::SubagentsSendTool::new(
                config,
                db.clone(),
                channel_registry.clone(),
            )),
            Box::new(subagents::SubagentsMergeTool::new(config, db.clone())),
            Box::new(subagents::SubagentsOrchestrateTool::new(
                config,
                db.clone(),
                channel_registry.clone(),
            )),
            Box::new(subagents::SubagentsLogTool::new(db.clone())),
            Box::new(subagents::SubagentsRetryAnnouncesTool::new(
                config,
                db.clone(),
                channel_registry.clone(),
            )),
            Box::new(
                activate_skill::ActivateSkillTool::new_with_runtime(
                    &skills_data_dir,
                    &config.data_dir,
                )
                .with_config_verification(config)
                .with_db(db.clone()),
            ),
            Box::new(
                skill_manage::SkillManageTool::new(
                    &skills_data_dir,
                    config.control_chat_ids.clone(),
                )
                .with_db(db.clone()),
            ),
            Box::new(sync_skills::SyncSkillsTool::new(&skills_data_dir)),
            Box::new(todo::TodoReadTool::new(&config.data_dir)),
            Box::new(todo::TodoWriteTool::new(&config.data_dir).with_db(db.clone())),
            Box::new(structured_memory::StructuredMemorySearchTool::new(
                db.clone(),
                memory_backend.clone(),
            )),
            Box::new(structured_memory::StructuredMemoryDeleteTool::new(
                db.clone(),
                memory_backend.clone(),
            )),
            Box::new(structured_memory::StructuredMemoryUpdateTool::new(
                db.clone(),
                memory_backend.clone(),
            )),
            Box::new(agenda::AgendaTool::new(db.clone())),
            Box::new(onboarding::CompleteOnboardingTool::with_config(config)),
            Box::new(knowledge_graph::KnowledgeGraphQueryTool::new(db.clone())),
            Box::new(knowledge_graph::KnowledgeGraphAddTool::new(db.clone())),
            Box::new(session_search::SessionSearchTool::new(db.clone())),
            Box::new(
                osv_check::OsvCheckTool::new(config.tool_timeout_secs("osv_check", 10))
                    .with_cache(db.clone()),
            ),
            Box::new(clarify::ClarifyTool::new(
                channel_registry.clone(),
                db.clone(),
                if config.bot_username.trim().is_empty() {
                    "bot".to_string()
                } else {
                    config.bot_username.clone()
                },
                config.bot_username_overrides(),
            )),
            Box::new(generate_image::GenerateImageTool::new(
                config,
                channel_registry.clone(),
                db.clone(),
            )),
            Box::new(describe_image::DescribeImageTool::new(config)),
            Box::new(text_to_speech::TextToSpeechTool::new(
                config,
                channel_registry.clone(),
                db.clone(),
            )),
            Box::new(generate_podcast::GeneratePodcastTool::new(
                config,
                channel_registry.clone(),
                db.clone(),
            )),
            Box::new(transcribe_audio::TranscribeAudioTool::new(config)),
            Box::new(insights::InsightsTool::new(db.clone())),
            Box::new(fetch_artifact::FetchArtifactTool::new(db.clone())),
        ];
        if config.explore_tool {
            tools.push(Box::new(explore::ExploreTool::new(config, db.clone())));
        }

        #[cfg(feature = "document-tools")]
        tools.push(Box::new(render_pdf::RenderPdfTool::new(
            config,
            channel_registry.clone(),
            db.clone(),
        )));

        // Add ClawHub tools if enabled
        if config.clawhub.agent_tools_enabled {
            tools.push(Box::new(
                crate::engine::clawhub::tools::ClawHubSearchTool::new(config),
            ));
            tools.push(Box::new(
                crate::engine::clawhub::tools::ClawHubInstallTool::new(config),
            ));
        }

        // Tools of the embedding host. They are registered last; a name that is already
        // taken is reported by `custom_tool_conflicts` and rejected when the host builds
        // its runtime.
        let mut risk_overrides = std::collections::HashMap::new();
        for tool in &config.embedder.tools {
            risk_overrides.insert(
                tool.name.clone(),
                match tool.risk {
                    crate::tool::ToolRisk::Low => ToolRisk::Low,
                    crate::tool::ToolRisk::Medium => ToolRisk::Medium,
                    crate::tool::ToolRisk::High => ToolRisk::High,
                },
            );
            tools.push(Box::new(custom::CustomToolAdapter::new(
                tool.clone(),
                db.clone(),
            )));
        }

        ToolRegistry {
            config: config.clone(),
            tools,
            sandbox_mode: sandbox_router.mode(),
            sandbox_runtime_available: sandbox_router.runtime_available(),
            sandbox_backend: sandbox_router.local().map(|local| local.kind().name()),
            cached_static_definitions: OnceLock::new(),
            audit_db,
            risk_overrides,
            processes: Some(processes),
        }
    }

    /// Create a restricted tool registry for sub-agents.
    /// When `allow_session_tools` is true, orchestration tools are exposed for depth-limited child spawning.
    pub fn new_sub_agent(
        config: &Config,
        db: Arc<Database>,
        channel_registry: Option<Arc<ChannelRegistry>>,
        allow_session_tools: bool,
    ) -> Self {
        let audit_db = Some(db.clone());
        let working_dir = PathBuf::from(&config.working_dir);
        if let Err(e) = std::fs::create_dir_all(&working_dir) {
            tracing::warn!(
                "Failed to create working_dir '{}': {}",
                working_dir.display(),
                e
            );
        }
        let skills_data_dir = config.skills_data_dir();
        let sandbox_router = Arc::new(SandboxRouter::new(
            config.sandbox.clone(),
            &working_dir,
            Self::build_extra_mounts(&working_dir, &skills_data_dir),
        ));
        let memory_backend = Arc::new(MemoryBackend::local_only(db.clone()));
        let processes = Arc::new(background_process::ProcessRegistry::default());
        let file_state = Arc::new(file_state::FileStateTable::default());
        let mut tools: Vec<Box<dyn Tool>> = vec![
            Box::new(
                bash::BashTool::new_with_isolation(
                    &config.working_dir,
                    config.working_dir_isolation,
                )
                .with_default_timeout_secs(config.tool_timeout_secs("bash", 120))
                .with_max_timeout_secs(config.max_bash_timeout_secs)
                .with_sandbox_router(sandbox_router.clone())
                .with_dangerous_patterns(&config.bash_dangerous_patterns)
                .with_rtk(&config.rtk)
                .with_process_registry(processes.clone()),
            ),
            Box::new(background_process::BashOutputTool(processes.clone())),
            Box::new(background_process::BashKillTool(processes.clone())),
            Box::new(background_process::BashInputTool(processes.clone())),
            Box::new(
                browser::BrowserTool::new(&config.data_dir)
                    .with_default_timeout_secs(config.tool_timeout_secs("browser", 30))
                    .with_private_network(config.browser_allow_private_network),
            ),
            Box::new(
                read_file::ReadFileTool::new_with_isolation(
                    &config.working_dir,
                    config.working_dir_isolation,
                )
                .with_file_state(file_state.clone()),
            ),
            Box::new(
                write_file::WriteFileTool::new_with_isolation(
                    &config.working_dir,
                    config.working_dir_isolation,
                )
                .with_diff_max_lines(config.diff_max_lines)
                .with_governance_guard(Self::governance_guard(config))
                .with_file_state(file_state.clone()),
            ),
            Box::new(
                edit_file::EditFileTool::new_with_isolation(
                    &config.working_dir,
                    config.working_dir_isolation,
                )
                .with_diff_max_lines(config.diff_max_lines)
                .with_governance_guard(Self::governance_guard(config))
                .with_file_state(file_state.clone()),
            ),
            Box::new(
                apply_patch::ApplyPatchTool::new_with_isolation(
                    &config.working_dir,
                    config.working_dir_isolation,
                )
                .with_diff_max_lines(config.diff_max_lines)
                .with_governance_guard(Self::governance_guard(config))
                .with_file_state(file_state.clone()),
            ),
            Box::new(glob::GlobTool::new_with_isolation(
                &config.working_dir,
                config.working_dir_isolation,
            )),
            Box::new(grep::GrepTool::new_with_isolation(
                &config.working_dir,
                config.working_dir_isolation,
            )),
            Box::new(memory::ReadMemoryTool::new(&config.data_dir, db.clone())),
            Box::new(web_fetch::WebFetchTool::new(
                config.tool_timeout_secs("web_fetch", 15),
                config.web_fetch_validation,
                config.web_fetch_url_validation.clone(),
            )),
            Box::new(
                web_search::WebSearchTool::new(config.tool_timeout_secs("web_search", 15))
                    .with_provider(config.web_search.clone()),
            ),
            Box::new(deep_research::DeepResearchTool::new(
                config.tool_timeout_secs("deep_research", 20),
                config.web_search.clone(),
                config.web_fetch_validation,
                config.web_fetch_url_validation.clone(),
            )),
            Box::new(time_math::GetCurrentTimeTool::new(config.timezone.clone())),
            Box::new(time_math::CompareTimeTool::new(config.timezone.clone())),
            Box::new(time_math::CalculateTool::new()),
            Box::new(
                activate_skill::ActivateSkillTool::new_with_runtime(
                    &skills_data_dir,
                    &config.data_dir,
                )
                .with_config_verification(config)
                .with_db(db.clone()),
            ),
            Box::new(structured_memory::StructuredMemorySearchTool::new(
                db.clone(),
                memory_backend,
            )),
            Box::new(session_search::SessionSearchTool::new(db.clone())),
            Box::new(
                osv_check::OsvCheckTool::new(config.tool_timeout_secs("osv_check", 10))
                    .with_cache(db.clone()),
            ),
            Box::new(fetch_artifact::FetchArtifactTool::new(db.clone())),
            Box::new(describe_image::DescribeImageTool::new(config)),
            Box::new(consult_specialist::ConsultSpecialistTool::new(config)),
        ];
        // Visual creation + progress reporting: available to specialists whenever a
        // channel registry is present, independent of session-spawn permissions.
        if let Some(cr) = &channel_registry {
            tools.push(Box::new(generate_image::GenerateImageTool::new(
                config,
                cr.clone(),
                db.clone(),
            )));
            tools.push(Box::new(report_progress::ReportProgressTool::new(
                config,
                cr.clone(),
                db.clone(),
            )));
        }
        if allow_session_tools {
            if let Some(channel_registry) = channel_registry {
                tools.push(Box::new(subagents::SessionsSpawnTool::new(
                    config,
                    db.clone(),
                    channel_registry.clone(),
                )));
                tools.push(Box::new(subagents::SubagentsListTool::new(db.clone())));
                tools.push(Box::new(subagents::SubagentsInfoTool::new(db.clone())));
                tools.push(Box::new(subagents::SubagentsKillTool::new(
                    config,
                    db.clone(),
                )));
                tools.push(Box::new(subagents::SubagentsOrchestrateTool::new(
                    config,
                    db.clone(),
                    channel_registry.clone(),
                )));
                tools.push(Box::new(subagents::SubagentsLogTool::new(db.clone())));
            }
        }
        ToolRegistry {
            config: config.clone(),
            tools,
            sandbox_mode: sandbox_router.mode(),
            sandbox_runtime_available: sandbox_router.runtime_available(),
            sandbox_backend: sandbox_router.local().map(|local| local.kind().name()),
            cached_static_definitions: OnceLock::new(),
            audit_db,
            risk_overrides: std::collections::HashMap::new(),
            processes: Some(processes),
        }
    }

    /// Paths the generic file tools must not modify (issue #501): the agent's
    /// own config, memory, soul and context files, plus the path allowlist.
    fn governance_guard(config: &Config) -> GovernanceGuard {
        if config.allow_governance_file_writes {
            return GovernanceGuard::default();
        }
        let data_root = config.data_root_dir();
        let souls_dir = PathBuf::from(config.souls_data_dir());
        let mut guard = GovernanceGuard::default()
            .protect_data_root(&data_root)
            .protect_data_root(config.runtime_data_dir())
            .exempt(&config.working_dir)
            .exempt(config.skills_data_dir())
            .protect_dir(&souls_dir)
            .protect_dir(match &config.context_dir {
                Some(dir) => PathBuf::from(shellexpand::tilde(dir).into_owned()),
                None => data_root.join("context"),
            });
        if data_root.file_name().and_then(|n| n.to_str()) == Some("runtime") {
            if let Some(parent) = data_root.parent() {
                guard = guard.protect_data_root(parent);
            }
        }
        if let Ok(Some(config_path)) = Config::resolve_config_path() {
            guard = guard.protect_file(config_path);
        }
        if let Some(allowlist) = path_guard::path_allowlist_file() {
            guard = guard.protect_file(allowlist);
        }
        // ./SOUL.md in the process directory is the last soul fallback.
        guard = guard.protect_file("SOUL.md");
        let mut soul_paths: Vec<String> = config.soul_path.iter().cloned().collect();
        for (name, value) in &config.channels {
            soul_paths.extend(config.soul_path_for_channel(name));
            if let Some(accounts) = value.get("accounts").and_then(|v| v.as_mapping()) {
                for account in accounts.keys().filter_map(|k| k.as_str()) {
                    soul_paths.extend(config.soul_path_for_channel(&format!("{name}.{account}")));
                }
            }
        }
        for soul in soul_paths {
            let configured = PathBuf::from(shellexpand::tilde(&soul).into_owned());
            if configured.is_relative() {
                guard = guard
                    .protect_file(data_root.join(&configured))
                    .protect_file(souls_dir.join(&configured));
            }
            guard = guard.protect_file(configured);
        }
        guard
    }

    fn build_extra_mounts(working_dir: &PathBuf, skills_data_dir: &str) -> Vec<ExtraMount> {
        let skills_path = PathBuf::from(skills_data_dir);
        let canonical_skills = std::fs::canonicalize(&skills_path).unwrap_or(skills_path.clone());
        let canonical_working =
            std::fs::canonicalize(working_dir).unwrap_or_else(|_| working_dir.clone());
        let mut mounts = Vec::new();
        if canonical_skills.exists() && canonical_skills != canonical_working {
            mounts.push(ExtraMount {
                host_path: canonical_skills,
                read_only: true,
            });
        }
        mounts
    }

    pub fn add_tool(&mut self, tool: Box<dyn Tool>) {
        // Invalidate cache when a new tool is added
        self.cached_static_definitions = OnceLock::new();
        self.tools.push(tool);
    }

    /// Register a tool with an explicit effective risk that replaces the
    /// name-derived `tool_risk` at the policy/approval choke points. Used
    /// for MCP tools whose server carries a trust tier.
    pub fn add_tool_with_risk(&mut self, tool: Box<dyn Tool>, risk: ToolRisk) {
        self.risk_overrides.insert(tool.name().to_string(), risk);
        self.add_tool(tool);
    }

    /// Register every MCP tool from `mcp_manager`, mapping each server's
    /// trust tier onto the tool's effective risk. Shared by all boot paths
    /// (runtime, ACP) so trust tiers are honored uniformly.
    pub fn register_mcp_tools(&mut self, mcp_manager: &crate::engine::mcp::McpManager) {
        for (server, tool_info) in mcp_manager.all_tools() {
            let risk = match server.trust() {
                crate::engine::mcp::McpTrust::Trusted => ToolRisk::Low,
                crate::engine::mcp::McpTrust::Limited => ToolRisk::Medium,
                crate::engine::mcp::McpTrust::Sandboxed => ToolRisk::High,
            };
            self.add_tool_with_risk(
                Box::new(crate::engine::tools::mcp::McpTool::new(server, tool_info)),
                risk,
            );
        }
    }

    /// Effective risk of a tool: registration-time override first, then the
    /// shared name-derived mapping.
    pub fn effective_tool_risk(&self, name: &str) -> ToolRisk {
        self.risk_overrides
            .get(name)
            .copied()
            .unwrap_or_else(|| tool_risk(name))
    }

    pub fn definitions(&self) -> Vec<ToolDefinition> {
        let static_defs = self
            .cached_static_definitions
            .get_or_init(|| self.tools.iter().map(|t| t.definition()).collect())
            .clone();
        let mut out = static_defs;
        let mut existing: std::collections::HashSet<String> =
            out.iter().map(|d| d.name.to_ascii_lowercase()).collect();
        for plugin_def in crate::engine::plugins::dynamic_plugin_tool_definitions(&self.config) {
            let normalized = plugin_def.name.to_ascii_lowercase();
            if existing.insert(normalized) {
                out.push(plugin_def);
            }
        }
        out
    }

    /// The catalog `auth` is actually allowed to use: [`Self::definitions`]
    /// minus every tool whose call `execute_with_auth` would block under the
    /// operator's `tool_policy` (global rules and capability grants). The
    /// model is not offered what it cannot run, and a denied tool's existence
    /// is not advertised. Warn-mode violations stay visible: the call runs
    /// and is audited. This is advisory only; the choke point in
    /// `execute_with_auth` still enforces the policy on every call.
    pub fn definitions_for(&self, auth: &ToolAuthContext) -> Vec<ToolDefinition> {
        self.definitions()
            .into_iter()
            .filter(|definition| {
                !matches!(
                    crate::engine::tool_guardrails::evaluate_tool_policy_for_auth_with_risk(
                        &self.config.tool_policy,
                        &definition.name,
                        auth,
                        self.effective_tool_risk(&definition.name),
                    ),
                    crate::engine::tool_guardrails::PolicyDecision::Block(_)
                )
            })
            .collect()
    }

    pub async fn execute(&self, name: &str, input: serde_json::Value) -> ToolResult {
        for tool in &self.tools {
            if tool.name() == name {
                let started = Instant::now();
                let mut result = tool.execute(input).await;
                result.duration_ms = Some(started.elapsed().as_millis());
                result.bytes = result.content.len();
                if result.is_error && result.error_type.is_none() {
                    result.error_type = Some("tool_error".to_string());
                }
                if result.status_code.is_none() {
                    result.status_code = Some(if result.is_error { 1 } else { 0 });
                }
                return result;
            }
        }
        ToolResult::error(format!("Unknown tool: {name}")).with_error_type("unknown_tool")
    }

    /// Run a tool for a caller: the per-sender tool policy (`operators`),
    /// then every operator policy, approval gate and the tool itself; each
    /// call is recorded in the tool-call audit trail.
    pub async fn execute_with_auth(
        &self,
        name: &str,
        mut input: serde_json::Value,
        auth: &ToolAuthContext,
    ) -> ToolResult {
        let started = std::time::Instant::now();
        if name == "bash" {
            // Only the registry decides whether the chat turned the sandbox
            // off; a value the model wrote is dropped.
            if let Some(obj) = input.as_object_mut() {
                obj.remove(bash::CHAT_SANDBOX_OFF_KEY);
                if let Some(db) = self.audit_db.clone() {
                    let key = bash::chat_sandbox_key(auth.caller_chat_id);
                    let off = crate::engine::internal::storage::db::call_blocking(db, move |db| {
                        db.get_runtime_meta(&key)
                    })
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|v| v == "off");
                    if off {
                        obj.insert(
                            bash::CHAT_SANDBOX_OFF_KEY.into(),
                            serde_json::Value::Bool(true),
                        );
                    }
                }
            }
        }
        let approved = input
            .get(crate::engine::internal::tool_runtime::runtime::HIGH_RISK_APPROVED_KEY)
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let exec_schedule = name == "schedule_task" && schedule::exec_command_of(&input).is_some();
        let risk = if exec_schedule {
            self.effective_tool_risk(name)
                .max(self.effective_tool_risk("bash"))
        } else {
            self.effective_tool_risk(name)
        };
        let result = if auth.restricted && operator_only_tool(name, risk) {
            tracing::info!(
                tool = name,
                chat_id = auth.caller_chat_id,
                sender = ?auth.sender_id,
                "Tool refused: sender is not an operator"
            );
            ToolResult::error(operator_refusal(name)).with_error_type("operator_required")
        } else {
            // A bug inside one tool must not end the whole turn: a panic becomes
            // a tool error the model can see and work around.
            use futures_util::FutureExt;
            match std::panic::AssertUnwindSafe(self.execute_with_auth_checked(name, input, auth))
                .catch_unwind()
                .await
            {
                Ok(result) => result,
                Err(payload) => {
                    let message = payload
                        .downcast_ref::<&str>()
                        .map(|s| s.to_string())
                        .or_else(|| payload.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "unknown panic".into());
                    tracing::error!(tool = name, chat_id = auth.caller_chat_id, %message, "Tool panicked");
                    ToolResult::error(format!(
                        "Tool `{name}` failed with an internal error. Do not retry it unchanged."
                    ))
                    .with_error_type("tool_panicked")
                }
            }
        };
        if self.config.tool_audit.enabled {
            if let Some(db) = self.audit_db.clone() {
                let record = crate::engine::internal::storage::db::ToolCallAuditRecord {
                    channel: auth.caller_channel.clone(),
                    chat_id: auth.caller_chat_id,
                    session_key: Some(format!("{}:{}", auth.caller_channel, auth.caller_chat_id)),
                    sender_id: auth.sender_id.clone(),
                    principal: auth.principal.clone(),
                    tool: name.to_string(),
                    risk: risk.as_str().to_string(),
                    outcome: audit_outcome(&result, approved).to_string(),
                    detail: result
                        .is_error
                        .then(|| result.error_type.clone().unwrap_or_else(|| "error".into())),
                    duration_ms: started.elapsed().as_millis() as i64,
                    ..Default::default()
                };
                tokio::spawn(async move {
                    let _ = crate::engine::internal::storage::db::call_blocking(db, move |db| {
                        db.record_tool_call_audit(&record)
                    })
                    .await;
                });
            }
        }
        result
    }

    async fn execute_with_auth_checked(
        &self,
        name: &str,
        input: serde_json::Value,
        auth: &ToolAuthContext,
    ) -> ToolResult {
        if auth.principal.starts_with("subagent:")
            && crate::engine::internal::tool_runtime::runtime::channel_listed(
                &self.config.read_only_subagent_channels,
                &auth.caller_channel,
            )
            && !matches!(
                name,
                "web_search"
                    | "web_fetch"
                    | "deep_research"
                    | "read_memory"
                    | "structured_memory_search"
                    | "session_search"
                    | "read_file"
                    | "grep"
                    | "glob"
                    | "time_math"
                    | "get_current_time"
                    | "compare_time"
                    | "calculate"
                    | "osv_check"
                    | "fetch_artifact"
                    | "describe_image"
                    | "consult_specialist"
                    | "report_progress"
                    | "subagents_list"
                    | "subagents_info"
            )
        {
            return ToolResult::error(format!(
                "Tool `{name}` is not available to sub-agents on this channel; workspace writes are owned by the main agent"
            ))
            .with_error_type("work_subagent_read_only");
        }
        if auth.principal == "learning_foundry"
            && !matches!(
                name,
                "web_search"
                    | "web_fetch"
                    | "deep_research"
                    | "read_memory"
                    | "session_search"
                    | "read_file"
                    | "grep"
                    | "glob"
                    | "time_math"
                    | "get_current_time"
                    | "compare_time"
                    | "calculate"
            )
        {
            return ToolResult::error(format!(
                "Tool `{name}` is not available to the read-only Learning Foundry principal"
            ))
            .with_error_type("learning_foundry_read_only");
        }
        // Operator-set tool policy. Enforced here — the single choke point —
        // so main-loop calls, sub-agent loops, and any future caller are all
        // covered; a denied tool cannot be reached by delegation. Decisions
        // are sealed into the audit chain fire-and-forget (the DB write
        // itself preserves chain order).
        // Scheduling a shell command is as risky as running one: a
        // direct-exec `schedule_task` is rated and gated like `bash`.
        let exec_schedule_command = (name == "schedule_task")
            .then(|| schedule::exec_command_of(&input).map(str::to_string))
            .flatten();
        let effective_risk = if exec_schedule_command.is_some() {
            self.effective_tool_risk(name)
                .max(self.effective_tool_risk("bash"))
        } else {
            self.effective_tool_risk(name)
        };
        match crate::engine::tool_guardrails::evaluate_tool_policy_for_auth_with_risk(
            &self.config.tool_policy,
            name,
            auth,
            effective_risk,
        ) {
            crate::engine::tool_guardrails::PolicyDecision::Allow => {}
            decision => {
                let (action, status, block_reason) = match decision {
                    crate::engine::tool_guardrails::PolicyDecision::Warn(reason) => {
                        ("warn", "allowed", Err(reason))
                    }
                    crate::engine::tool_guardrails::PolicyDecision::Block(reason) => {
                        ("block", "blocked", Ok(reason))
                    }
                    crate::engine::tool_guardrails::PolicyDecision::Allow => unreachable!(),
                };
                let reason = match &block_reason {
                    Ok(r) | Err(r) => r.clone(),
                };
                tracing::warn!(
                    tool = name,
                    chat_id = auth.caller_chat_id,
                    principal = %auth.principal,
                    action,
                    %reason,
                    "Tool policy violation"
                );
                if let Some(db) = self.audit_db.clone() {
                    let tool = name.to_string();
                    let actor = format!("chat:{}:{}", auth.caller_chat_id, auth.principal);
                    let detail = reason.clone();
                    tokio::spawn(async move {
                        let _ =
                            crate::engine::internal::storage::db::call_blocking(db, move |db| {
                                db.log_audit_event(
                                    "tool_policy",
                                    &actor,
                                    action,
                                    Some(&tool),
                                    status,
                                    Some(&detail),
                                )
                            })
                            .await;
                    });
                }
                if block_reason.is_ok() {
                    return ToolResult::error(format!(
                        "Tool call blocked by policy: {reason}. Do not retry this tool; \
                         use a permitted tool or explain the limitation to the user."
                    ))
                    .with_error_type("tool_policy_blocked");
                }
            }
        }
        for (url, decision) in crate::engine::internal::tool_runtime::egress::evaluate_tool_input(
            &self.config.egress_policy,
            &input,
        ) {
            let (action, status, reason, blocked) = match decision {
                crate::engine::internal::tool_runtime::egress::EgressDecision::Allow => continue,
                crate::engine::internal::tool_runtime::egress::EgressDecision::Warn(reason) => {
                    ("warn", "allowed", reason, false)
                }
                crate::engine::internal::tool_runtime::egress::EgressDecision::Block(reason) => {
                    ("block", "blocked", reason, true)
                }
            };
            tracing::warn!(
                tool = name,
                chat_id = auth.caller_chat_id,
                principal = %auth.principal,
                %url,
                action,
                %reason,
                "Egress policy violation"
            );
            if let Some(db) = self.audit_db.clone() {
                let tool = name.to_string();
                let actor = format!("chat:{}:{}", auth.caller_chat_id, auth.principal);
                let detail = format!("{reason}; url={url}");
                tokio::spawn(async move {
                    let _ = crate::engine::internal::storage::db::call_blocking(db, move |db| {
                        db.log_audit_event(
                            "egress_policy",
                            &actor,
                            action,
                            Some(&tool),
                            status,
                            Some(&detail),
                        )
                    })
                    .await;
                });
            }
            if blocked {
                return ToolResult::error(format!(
                    "Tool call blocked by egress policy: {reason}. Do not retry this destination."
                ))
                .with_error_type("egress_policy_blocked");
            }
        }
        // An OS sandbox that is selected but cannot run (MXC) refuses commands
        // itself; it is not a fallback to the host.
        let sandboxed = self.sandbox_runtime_available || self.sandbox_backend.is_some();
        if let Err(msg) = validate_execution_policy(name, self.sandbox_mode, sandboxed) {
            return ToolResult::error(msg).with_error_type("execution_policy_blocked");
        }
        let mut input = input;
        // Embedder gate (permission rules, user hooks). Runs after the
        // operator policies above, so it can only tighten them.
        let gate = self.config.tool_gate.get().cloned();
        let gate_input = crate::engine::tool_gate::public_input(&input);
        if let Some(gate) = &gate {
            let approved = input
                .get(crate::engine::internal::tool_runtime::runtime::HIGH_RISK_APPROVED_KEY)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let call = crate::engine::tool_gate::ToolGateCall {
                tool: name,
                input: &gate_input,
                caller_channel: &auth.caller_channel,
                principal: &auth.principal,
                chat_id: auth.caller_chat_id,
                approved,
            };
            let outcome = gate.before(&call).await;
            if let Some(updated) = outcome.updated_input {
                input = crate::engine::tool_gate::merge_internal_keys(&input, updated);
            }
            match outcome.decision {
                crate::engine::tool_gate::ToolGateDecision::Allow => {}
                crate::engine::tool_gate::ToolGateDecision::Approve { rule } => {
                    tracing::info!(
                        tool = name,
                        ?rule,
                        "Tool call approved by the embedder gate"
                    );
                    if let serde_json::Value::Object(map) = &mut input {
                        map.insert(
                            crate::engine::internal::tool_runtime::runtime::HIGH_RISK_APPROVED_KEY
                                .to_string(),
                            serde_json::Value::Bool(true),
                        );
                    }
                }
                crate::engine::tool_gate::ToolGateDecision::Ask { reason } => {
                    if !approved && self.config.high_risk_tool_user_confirmation_required {
                        let why = reason.map(|r| format!(" ({r})")).unwrap_or_default();
                        return ToolResult::error(format!(
                            "Approval required for '{name}' by a permission rule{why}."
                        ))
                        .with_error_type("approval_required");
                    }
                }
                crate::engine::tool_gate::ToolGateDecision::Deny { reason } => {
                    tracing::info!(tool = name, %reason, "Tool call denied by the embedder gate");
                    return ToolResult::error(format!(
                        "Tool call blocked: {reason}. Do not retry it unchanged; \
                         use another approach or explain the limitation to the user."
                    ))
                    .with_error_type("tool_gate_denied");
                }
            }
        }
        if self.config.high_risk_tool_user_confirmation_required {
            // Only tools that can actually pause for approval need the
            // standing-grant lookup: High-risk tools (registry gate) plus the
            // tools with their own in-tool gates (`a2a_send` sandboxed peer;
            // `bash` is already High-risk). Everything else skips the DB read
            // on the hot path.
            let gateable = effective_risk == ToolRisk::High || name == "a2a_send";
            if gateable {
                // A standing per-chat allowance (operator replied "always
                // allow" to a previous prompt) satisfies the gate. It never
                // bypasses tool_policy or egress policy, which already ran
                // above. When present, inject the approval marker so the
                // in-tool gates (bash dangerous patterns, sandboxed a2a
                // peers) honor it too instead of re-prompting every call.
                let standing = if let Some(db) = self.audit_db.clone() {
                    let key = format!("approved_tool:{}:{}", auth.caller_chat_id, name);
                    crate::engine::internal::storage::db::call_blocking(db, move |db| {
                        db.get_runtime_meta(&key)
                    })
                    .await
                    .ok()
                    .flatten()
                    .is_some()
                } else {
                    false
                };
                if standing {
                    tracing::info!(
                        tool = name,
                        chat_id = auth.caller_chat_id,
                        "High-risk tool allowed by standing per-chat approval"
                    );
                    if let serde_json::Value::Object(map) = &mut input {
                        map.insert(
                            "__microclaw_high_risk_approved".to_string(),
                            serde_json::Value::Bool(true),
                        );
                    }
                } else if let Some(blocked) =
                    crate::engine::internal::tool_runtime::runtime::require_high_risk_approval_with_policy(
                        &crate::engine::internal::tool_runtime::runtime::ApprovalPolicy::new(
                            self.config.approval_channels.iter().cloned(),
                        ),
                        name,
                        effective_risk,
                        auth,
                        &input,
                    )
                {
                    return blocked;
                }
            }
        }

        if let Some(command) = &exec_schedule_command {
            // Same command-content gate the bash tool applies at run time,
            // moved to creation time: the scheduled run itself is unattended.
            let approved = input
                .get(crate::engine::internal::tool_runtime::runtime::HIGH_RISK_APPROVED_KEY)
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !approved {
                for raw in &self.config.bash_dangerous_patterns {
                    if regex::Regex::new(raw).is_ok_and(|re| re.is_match(command)) {
                        return ToolResult::error(format!(
                            "Approval required: scheduled command matches dangerous pattern `{raw}`. Operator must explicitly approve before this task is created."
                        ))
                        .with_error_type("approval_required");
                    }
                }
            }
        }

        tracing::debug!(
            tool = name,
            risk = effective_risk.as_str(),
            execution_policy = tool_execution_policy(name).as_str(),
            sandbox_mode = ?self.sandbox_mode,
            sandbox_runtime_available = self.sandbox_runtime_available,
            "tool execution policy evaluated"
        );
        let input = Self::inject_default_chat_id_if_missing(name, input, auth);
        let input = inject_auth_context(input, auth);
        let mut result = self.execute(name, input.clone()).await;
        if result.error_type.as_deref() == Some("unknown_tool") {
            if let Some(dynamic) =
                crate::engine::plugins::execute_dynamic_plugin_tool(&self.config, name, input).await
            {
                result = dynamic;
            }
        }
        if let Some(gate) = &gate {
            let call = crate::engine::tool_gate::ToolGateCall {
                tool: name,
                input: &gate_input,
                caller_channel: &auth.caller_channel,
                principal: &auth.principal,
                chat_id: auth.caller_chat_id,
                approved: true,
            };
            let seen = crate::engine::tool_gate::ToolGateResult {
                content: &result.content,
                is_error: result.is_error,
                error_type: result.error_type.as_deref(),
            };
            if let Some(extra) = gate.after(&call, &seen).await {
                if !extra.trim().is_empty() {
                    result.content = format!("{}\n\n{}", result.content.trim_end(), extra.trim());
                }
            }
        }
        result
    }
}

/// Tools a non-operator may not trigger on a channel with an operator list:
/// anything rated high risk (shell, exec scheduling), file writes,
/// background-process control, skill installs and delegation to peer agents.
pub fn operator_only_tool(name: &str, risk: ToolRisk) -> bool {
    risk == ToolRisk::High
        || matches!(
            name,
            "bash"
                | "write_file"
                | "edit_file"
                | "apply_patch"
                | "bash_input"
                | "bash_kill"
                | "a2a_send"
                | "sync_skills"
        )
}

/// What the model is told when a non-operator's turn calls an
/// operator-only tool.
pub fn operator_refusal(name: &str) -> String {
    format!(
        "Tool `{name}` was refused: the person who sent this message is not an operator of \
         this bot, and only operators may run shell commands, change files or start other \
         agents. Do not retry it. Tell them briefly that an operator has to do this, and help \
         with what you can do without it."
    )
}

/// Record in the audit trail that a person denied a paused tool call.
pub async fn record_user_denial(
    config: &Config,
    db: Arc<Database>,
    auth: &ToolAuthContext,
    tool: &str,
) {
    if !config.tool_audit.enabled {
        return;
    }
    let record = crate::engine::internal::storage::db::ToolCallAuditRecord {
        channel: auth.caller_channel.clone(),
        chat_id: auth.caller_chat_id,
        session_key: Some(format!("{}:{}", auth.caller_channel, auth.caller_chat_id)),
        sender_id: auth.sender_id.clone(),
        principal: auth.principal.clone(),
        tool: tool.to_string(),
        risk: tool_risk(tool).as_str().to_string(),
        outcome: "denied_user".into(),
        ..Default::default()
    };
    let _ = crate::engine::internal::storage::db::call_blocking(db, move |db| {
        db.record_tool_call_audit(&record)
    })
    .await;
}

/// The audit outcome of a finished tool call.
pub fn audit_outcome(result: &ToolResult, approved: bool) -> &'static str {
    match result.error_type.as_deref() {
        Some("operator_required") => "denied_operator",
        Some("approval_required") => "approval_required",
        Some("approval_denied") => "denied_user",
        Some(
            "tool_policy_blocked"
            | "egress_policy_blocked"
            | "execution_policy_blocked"
            | "tool_gate_denied"
            | "work_subagent_read_only"
            | "learning_foundry_read_only",
        ) => "denied_policy",
        _ if approved => "approved",
        _ => "allowed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::config::WorkingDirIsolation;
    use async_trait::async_trait;
    use serde_json::json;

    #[test]
    fn test_tool_result_success() {
        let r = ToolResult::success("ok".into());
        assert_eq!(r.content, "ok");
        assert!(!r.is_error);
    }

    #[test]
    fn test_tool_result_error() {
        let r = ToolResult::error("fail".into());
        assert_eq!(r.content, "fail");
        assert!(r.is_error);
    }

    #[test]
    fn test_schema_object() {
        let schema = schema_object(
            json!({
                "name": {"type": "string"},
                "age": {"type": "integer"}
            }),
            &["name"],
        );
        assert_eq!(schema["type"], "object");
        assert!(schema["properties"]["name"].is_object());
        assert!(schema["properties"]["age"].is_object());
        let required = schema["required"].as_array().unwrap();
        assert_eq!(required.len(), 1);
        assert_eq!(required[0], "name");
    }

    #[test]
    fn test_schema_object_empty_required() {
        let schema = schema_object(json!({}), &[]);
        let required = schema["required"].as_array().unwrap();
        assert!(required.is_empty());
    }

    #[test]
    fn test_auth_context_from_input() {
        let input = json!({
            "__microclaw_auth": {
                "caller_channel": "telegram",
                "caller_chat_id": 123,
                "control_chat_ids": [123, 999]
            }
        });
        let auth = auth_context_from_input(&input).unwrap();
        assert_eq!(auth.caller_channel, "telegram");
        assert_eq!(auth.caller_chat_id, 123);
        assert!(auth.is_control_chat());
        assert!(auth.can_access_chat(456));
    }

    #[test]
    fn test_authorize_chat_access_denied() {
        let input = json!({
            "__microclaw_auth": {
                "caller_channel": "telegram",
                "caller_chat_id": 100,
                "control_chat_ids": []
            }
        });
        let err = authorize_chat_access(&input, 200).unwrap_err();
        assert!(err.contains("Permission denied"));
    }

    #[test]
    fn test_resolve_tool_working_dir_shared() {
        let dir = resolve_tool_working_dir(
            std::path::Path::new("/tmp/work"),
            WorkingDirIsolation::Shared,
            &json!({
                "__microclaw_auth": {
                    "caller_channel": "telegram",
                    "caller_chat_id": 123,
                    "control_chat_ids": []
                }
            }),
        );
        assert_eq!(dir, std::path::PathBuf::from("/tmp/work/shared"));
    }

    #[test]
    fn test_resolve_tool_working_dir_direct() {
        let dir = resolve_tool_working_dir(
            std::path::Path::new("/tmp/work"),
            WorkingDirIsolation::Direct,
            &json!({
                "__microclaw_auth": {
                    "caller_channel": "headless",
                    "caller_chat_id": 123,
                    "control_chat_ids": []
                }
            }),
        );
        assert_eq!(dir, std::path::PathBuf::from("/tmp/work"));
    }

    #[test]
    fn test_resolve_tool_working_dir_chat() {
        let dir = resolve_tool_working_dir(
            std::path::Path::new("/tmp/work"),
            WorkingDirIsolation::Chat,
            &json!({
                "__microclaw_auth": {
                    "caller_channel": "discord",
                    "caller_chat_id": -100123,
                    "control_chat_ids": []
                }
            }),
        );
        assert_eq!(
            dir,
            std::path::PathBuf::from("/tmp/work/chat/discord/neg100123")
        );
    }

    struct DummyTool {
        tool_name: String,
    }

    #[async_trait]
    impl Tool for DummyTool {
        fn name(&self) -> &str {
            &self.tool_name
        }

        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: self.tool_name.clone(),
                description: "dummy".into(),
                input_schema: schema_object(json!({}), &[]),
            }
        }

        async fn execute(&self, _input: serde_json::Value) -> ToolResult {
            ToolResult::success("ok".into())
        }
    }

    struct CaptureInputTool {
        tool_name: String,
    }

    #[async_trait]
    impl Tool for CaptureInputTool {
        fn name(&self) -> &str {
            &self.tool_name
        }

        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: self.tool_name.clone(),
                description: "capture".into(),
                input_schema: schema_object(json!({}), &[]),
            }
        }

        async fn execute(&self, input: serde_json::Value) -> ToolResult {
            ToolResult::success(input.to_string())
        }
    }

    #[test]
    fn test_tool_risk_levels() {
        assert_eq!(tool_risk("bash"), ToolRisk::High);
        assert_eq!(tool_risk("write_file"), ToolRisk::Medium);
        assert_eq!(tool_risk("pause_scheduled_task"), ToolRisk::Medium);
        assert_eq!(tool_risk("sync_skills"), ToolRisk::Medium);
        assert_eq!(tool_risk("read_file"), ToolRisk::Low);
    }

    fn restricted_registry(tools: &[&str], db: Option<Arc<Database>>) -> ToolRegistry {
        let mut config = crate::engine::config::Config::test_defaults();
        config.high_risk_tool_user_confirmation_required = true;
        ToolRegistry {
            config,
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: db,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: tools
                .iter()
                .map(|name| {
                    Box::new(DummyTool {
                        tool_name: (*name).into(),
                    }) as Box<dyn Tool>
                })
                .collect(),
        }
    }

    fn sender_auth(principal: &str, restricted: bool) -> ToolAuthContext {
        ToolAuthContext {
            caller_channel: "webhook.ops".into(),
            caller_chat_id: 7,
            principal: principal.into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: Some(if restricted { "bob" } else { "alice" }.into()),
            restricted,
        }
    }

    #[tokio::test]
    async fn non_operator_is_refused_high_risk_tools_with_an_explanation() {
        let (db, dir) = crate::engine::internal::storage::db::test_support::test_db();
        let db = Arc::new(db);
        let registry = restricted_registry(
            &[
                "bash",
                "write_file",
                "edit_file",
                "web_search",
                "schedule_task",
            ],
            Some(db.clone()),
        );
        // Main agent and sub-agent of a non-operator alike (the sub-agent
        // carries `restricted` from its parent's auth context).
        for principal in ["main", "subagent:run-1", "scheduler"] {
            let auth = sender_auth(principal, true);
            for tool in ["bash", "write_file", "edit_file"] {
                let r = registry.execute_with_auth(tool, json!({}), &auth).await;
                assert_eq!(
                    r.error_type.as_deref(),
                    Some("operator_required"),
                    "{principal} {tool}"
                );
                assert!(r.content.contains("not an operator"), "{}", r.content);
            }
            // Exec scheduling is rated like bash.
            let r = registry
                .execute_with_auth(
                    "schedule_task",
                    json!({"kind": "exec", "command": "rm -rf /", "schedule_type": "once", "schedule_value": "2030-01-01T00:00:00Z"}),
                    &auth,
                )
                .await;
            assert_eq!(r.error_type.as_deref(), Some("operator_required"));
            // Low-risk tools still work.
            let r = registry
                .execute_with_auth("web_search", json!({}), &auth)
                .await;
            assert!(!r.is_error, "{}", r.content);
        }
        // An operator keeps today's behaviour: no approval on a channel
        // outside `approval_channels`, the approval gate on one inside.
        let r = registry
            .execute_with_auth("bash", json!({}), &sender_auth("main", false))
            .await;
        assert!(!r.is_error, "{}", r.content);
        let mut web = sender_auth("main", false);
        web.caller_channel = "web".into();
        let r = registry.execute_with_auth("bash", json!({}), &web).await;
        assert_eq!(r.error_type.as_deref(), Some("approval_required"));

        // Every call is in the audit trail with its sender and outcome.
        let mut rows = Vec::new();
        for _ in 0..50 {
            rows = db
                .list_tool_call_audit(&crate::engine::internal::storage::db::ToolCallAuditQuery {
                    limit: 100,
                    ..Default::default()
                })
                .unwrap();
            if rows.len() >= 17 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(rows.len(), 17);
        assert!(rows.iter().any(|r| r.tool == "bash"
            && r.outcome == "denied_operator"
            && r.sender_id.as_deref() == Some("bob")
            && r.risk == "high"));
        assert!(rows.iter().any(|r| r.tool == "bash"
            && r.outcome == "approval_required"
            && r.sender_id.as_deref() == Some("alice")));
        assert!(rows
            .iter()
            .any(|r| r.tool == "web_search" && r.outcome == "allowed"));
        crate::engine::internal::storage::db::test_support::cleanup(&dir);
    }

    #[test]
    fn restricted_flag_survives_the_auth_round_trip() {
        // Sub-agents and tools read the caller from the injected context.
        let auth = sender_auth("main", true);
        let injected = inject_auth_context(json!({"x": 1}), &auth);
        let back = auth_context_from_input(&injected).unwrap();
        assert!(back.restricted);
        assert_eq!(back.sender_id.as_deref(), Some("bob"));
        let open = inject_auth_context(json!({}), &sender_auth("main", false));
        assert!(!auth_context_from_input(&open).unwrap().restricted);
    }

    #[test]
    fn audit_outcomes_classify_results() {
        let ok = ToolResult::success("x".into());
        assert_eq!(audit_outcome(&ok, false), "allowed");
        assert_eq!(audit_outcome(&ok, true), "approved");
        let blocked = ToolResult::error("x".into()).with_error_type("tool_policy_blocked");
        assert_eq!(audit_outcome(&blocked, false), "denied_policy");
        let op = ToolResult::error("x".into()).with_error_type("operator_required");
        assert_eq!(audit_outcome(&op, true), "denied_operator");
        assert!(operator_only_tool("apply_patch", ToolRisk::Medium));
        assert!(operator_only_tool("mcp_x", ToolRisk::High));
        assert!(!operator_only_tool("read_file", ToolRisk::Low));
    }

    #[tokio::test]
    async fn test_tool_policy_blocks_at_choke_point() {
        // Policy enforcement lives in execute_with_auth so EVERY caller —
        // main loop, sub-agent loops — is covered. Denied tools return a
        // typed error before any execution-policy/approval logic runs.
        let mut config = crate::engine::config::Config::test_defaults();
        config.tool_policy.mode = crate::engine::tool_guardrails::ToolPolicyMode::Block;
        config.tool_policy.deny_tools = vec!["bash".to_string()];
        let registry = ToolRegistry {
            config,
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![Box::new(DummyTool {
                tool_name: "bash".into(),
            })],
        };
        let auth = ToolAuthContext {
            caller_channel: "telegram".into(),
            caller_chat_id: 1,
            principal: "main".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };
        let result = registry.execute_with_auth("bash", json!({}), &auth).await;
        assert!(result.is_error);
        assert_eq!(result.error_type.as_deref(), Some("tool_policy_blocked"));

        // Warn mode executes the tool (DummyTool returns success).
        let mut warn_config = crate::engine::config::Config::test_defaults();
        warn_config.tool_policy.mode = crate::engine::tool_guardrails::ToolPolicyMode::Warn;
        warn_config.tool_policy.deny_tools = vec!["bash".to_string()];
        warn_config.high_risk_tool_user_confirmation_required = false;
        let registry = ToolRegistry {
            config: warn_config,
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![Box::new(DummyTool {
                tool_name: "bash".into(),
            })],
        };
        let result = registry.execute_with_auth("bash", json!({}), &auth).await;
        assert!(
            !result.is_error,
            "warn mode must still execute: {}",
            result.content
        );
    }

    #[tokio::test]
    async fn learning_foundry_principal_is_read_only_at_choke_point() {
        let registry = ToolRegistry {
            config: crate::engine::config::Config::test_defaults(),
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![
                Box::new(DummyTool {
                    tool_name: "write_file".into(),
                }),
                Box::new(DummyTool {
                    tool_name: "web_search".into(),
                }),
            ],
        };
        let auth = ToolAuthContext {
            caller_channel: "learning_foundry".into(),
            caller_chat_id: -7,
            principal: "learning_foundry".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };
        let write = registry
            .execute_with_auth("write_file", json!({}), &auth)
            .await;
        assert!(write.is_error);
        assert_eq!(
            write.error_type.as_deref(),
            Some("learning_foundry_read_only")
        );
        let search = registry
            .execute_with_auth("web_search", json!({}), &auth)
            .await;
        assert!(!search.is_error);
    }

    #[tokio::test]
    async fn work_subagent_is_read_only_but_main_agent_can_write() {
        let make_registry = || ToolRegistry {
            config: {
                let mut config = crate::engine::config::Config::test_defaults();
                config.read_only_subagent_channels = vec!["code".into()];
                config
            },
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![
                Box::new(DummyTool {
                    tool_name: "write_file".into(),
                }),
                Box::new(DummyTool {
                    tool_name: "read_file".into(),
                }),
            ],
        };
        let mut auth = ToolAuthContext {
            caller_channel: "code".into(),
            caller_chat_id: 1,
            principal: "subagent:run-1".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };

        let denied = make_registry()
            .execute_with_auth("write_file", json!({}), &auth)
            .await;
        assert!(denied.is_error);
        assert_eq!(
            denied.error_type.as_deref(),
            Some("work_subagent_read_only")
        );
        let read = make_registry()
            .execute_with_auth("read_file", json!({}), &auth)
            .await;
        assert!(!read.is_error);

        auth.principal = "main".into();
        let write = make_registry()
            .execute_with_auth("write_file", json!({}), &auth)
            .await;
        assert!(!write.is_error);
    }

    #[tokio::test]
    async fn test_high_risk_tool_requires_explicit_approval_on_web() {
        let registry = ToolRegistry {
            config: crate::engine::config::Config::test_defaults(),
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![Box::new(DummyTool {
                tool_name: "bash".into(),
            })],
        };
        let auth = ToolAuthContext {
            caller_channel: "web".into(),
            caller_chat_id: 1,
            principal: "main".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };

        let first = registry.execute_with_auth("bash", json!({}), &auth).await;
        assert!(first.is_error);
        assert_eq!(first.error_type.as_deref(), Some("approval_required"));

        let second = registry.execute_with_auth("bash", json!({}), &auth).await;
        assert!(second.is_error);
        assert_eq!(second.error_type.as_deref(), Some("approval_required"));

        let approved = registry
            .execute_with_auth(
                "bash",
                json!({"__microclaw_high_risk_approved": true}),
                &auth,
            )
            .await;
        assert!(!approved.is_error);
        assert_eq!(approved.content, "ok");
    }

    #[tokio::test]
    async fn test_high_risk_tool_requires_explicit_approval_on_control_chat() {
        let registry = ToolRegistry {
            config: crate::engine::config::Config::test_defaults(),
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![Box::new(DummyTool {
                tool_name: "bash".into(),
            })],
        };
        let auth = ToolAuthContext {
            caller_channel: "telegram".into(),
            caller_chat_id: 123,
            principal: "main".into(),
            control_chat_ids: vec![123],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };

        let first = registry.execute_with_auth("bash", json!({}), &auth).await;
        assert!(first.is_error);
        assert_eq!(first.error_type.as_deref(), Some("approval_required"));

        let approved = registry
            .execute_with_auth(
                "bash",
                json!({"__microclaw_high_risk_approved": true}),
                &auth,
            )
            .await;
        assert!(!approved.is_error);
        assert_eq!(approved.content, "ok");
    }

    #[tokio::test]
    async fn test_high_risk_tool_confirmation_flag_false_hard_disables_web_approval_gate() {
        let mut config = crate::engine::config::Config::test_defaults();
        config.high_risk_tool_user_confirmation_required = false;
        let registry = ToolRegistry {
            config,
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![Box::new(DummyTool {
                tool_name: "bash".into(),
            })],
        };
        let auth = ToolAuthContext {
            caller_channel: "web".into(),
            caller_chat_id: 1,
            principal: "main".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };

        let result = registry.execute_with_auth("bash", json!({}), &auth).await;
        assert!(!result.is_error);
        assert_eq!(result.content, "ok");
    }

    #[tokio::test]
    async fn test_high_risk_tool_confirmation_flag_false_hard_disables_control_chat_approval_gate()
    {
        let mut config = crate::engine::config::Config::test_defaults();
        config.high_risk_tool_user_confirmation_required = false;
        let registry = ToolRegistry {
            config,
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![Box::new(DummyTool {
                tool_name: "bash".into(),
            })],
        };
        let auth = ToolAuthContext {
            caller_channel: "telegram".into(),
            caller_chat_id: 123,
            principal: "main".into(),
            control_chat_ids: vec![123],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };

        let result = registry.execute_with_auth("bash", json!({}), &auth).await;
        assert!(!result.is_error);
        assert_eq!(result.content, "ok");
    }

    #[tokio::test]
    async fn test_medium_risk_tool_no_second_approval() {
        let registry = ToolRegistry {
            config: crate::engine::config::Config::test_defaults(),
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![Box::new(DummyTool {
                tool_name: "write_file".into(),
            })],
        };
        let auth = ToolAuthContext {
            caller_channel: "web".into(),
            caller_chat_id: 1,
            principal: "main".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };

        let result = registry
            .execute_with_auth("write_file", json!({}), &auth)
            .await;
        assert!(!result.is_error);
        assert_eq!(result.content, "ok");
    }

    #[tokio::test]
    async fn test_dynamic_plugin_tool_executes_without_restart() {
        let root = std::env::temp_dir().join(format!("microclaw_plugin_{}", uuid::Uuid::new_v4()));
        let plugins_dir = root.join("plugins");
        std::fs::create_dir_all(&plugins_dir).unwrap();
        let manifest = plugins_dir.join("demo.yaml");
        std::fs::write(
            &manifest,
            r#"
name: demo
enabled: true
tools:
  - name: plugin_runtime_echo
    description: runtime echo
    input_schema:
      type: object
      properties: {}
      required: []
    run:
      command: "echo plugin-ok"
      timeout_secs: 5
"#,
        )
        .unwrap();

        let mut config = crate::engine::config::Config::test_defaults();
        config.working_dir = root.join("work").to_string_lossy().to_string();
        config.plugins.enabled = true;
        config.plugins.dir = Some(plugins_dir.to_string_lossy().to_string());

        let registry = ToolRegistry {
            config,
            tools: vec![],
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
        };
        let auth = ToolAuthContext {
            caller_channel: "web".into(),
            caller_chat_id: 7,
            principal: "main".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };

        let defs = registry.definitions();
        assert!(defs.iter().any(|d| d.name == "plugin_runtime_echo"));

        let result = registry
            .execute_with_auth("plugin_runtime_echo", json!({}), &auth)
            .await;
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("plugin-ok"));

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn test_definitions_for_hides_policy_blocked_tools() {
        let mut config = crate::engine::config::Config::test_defaults();
        config.tool_policy.mode = crate::engine::tool_guardrails::ToolPolicyMode::Block;
        config.tool_policy.allow_tools = vec!["read_*".to_string()];
        let tools: Vec<Box<dyn Tool>> = ["read_file", "bash", "write_file"]
            .into_iter()
            .map(|name| {
                Box::new(CaptureInputTool {
                    tool_name: name.to_string(),
                }) as Box<dyn Tool>
            })
            .collect();
        let registry = ToolRegistry {
            config,
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools,
        };
        let auth = ToolAuthContext {
            caller_channel: "telegram".into(),
            caller_chat_id: 1,
            principal: "main".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };

        // The full catalog is untouched; the policy-aware view drops what
        // the choke point would block.
        assert_eq!(registry.definitions().len(), 3);
        let visible: Vec<String> = registry
            .definitions_for(&auth)
            .into_iter()
            .map(|d| d.name)
            .collect();
        assert_eq!(visible, vec!["read_file".to_string()]);

        // Warn mode keeps every tool visible (the call runs, audited).
        let mut warn_registry = registry;
        warn_registry.config.tool_policy.mode =
            crate::engine::tool_guardrails::ToolPolicyMode::Warn;
        assert_eq!(warn_registry.definitions_for(&auth).len(), 3);
    }

    #[tokio::test]
    async fn test_allow_list_blocks_unlisted_tool_at_choke_point() {
        // The regression behind the 0.11.1 advisory: `allow_tools` alone used
        // to restrict nothing. Now an unlisted tool is blocked before it runs.
        let mut config = crate::engine::config::Config::test_defaults();
        config.tool_policy.mode = crate::engine::tool_guardrails::ToolPolicyMode::Block;
        config.tool_policy.allow_tools = vec!["read_file".to_string()];
        let registry = ToolRegistry {
            config,
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![
                Box::new(CaptureInputTool {
                    tool_name: "write_file".into(),
                }),
                Box::new(CaptureInputTool {
                    tool_name: "read_file".into(),
                }),
            ],
        };
        let auth = ToolAuthContext {
            caller_channel: "telegram".into(),
            caller_chat_id: 1,
            principal: "main".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };
        let blocked = registry
            .execute_with_auth("write_file", json!({}), &auth)
            .await;
        assert!(blocked.is_error);
        assert_eq!(blocked.error_type.as_deref(), Some("tool_policy_blocked"));
        assert!(blocked.content.contains("not in tool_policy.allow_tools"));

        let allowed = registry
            .execute_with_auth("read_file", json!({}), &auth)
            .await;
        assert!(!allowed.is_error, "{}", allowed.content);
    }

    #[tokio::test]
    async fn test_injects_default_chat_id_for_memory_tools() {
        let registry = ToolRegistry {
            config: crate::engine::config::Config::test_defaults(),
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![Box::new(CaptureInputTool {
                tool_name: "write_memory".into(),
            })],
        };
        let auth = ToolAuthContext {
            caller_channel: "discord".into(),
            caller_chat_id: 8009499081,
            principal: "main".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };

        let result = registry
            .execute_with_auth(
                "write_memory",
                json!({"scope":"chat","content":"hello"}),
                &auth,
            )
            .await;
        assert!(!result.is_error);
        let payload: serde_json::Value = serde_json::from_str(&result.content).unwrap();
        assert_eq!(payload["chat_id"].as_i64(), Some(8009499081));
    }

    #[tokio::test]
    async fn test_does_not_override_existing_chat_id() {
        let registry = ToolRegistry {
            config: crate::engine::config::Config::test_defaults(),
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![Box::new(CaptureInputTool {
                tool_name: "write_memory".into(),
            })],
        };
        let auth = ToolAuthContext {
            caller_channel: "discord".into(),
            caller_chat_id: 8009499081,
            principal: "main".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };

        let result = registry
            .execute_with_auth(
                "write_memory",
                json!({"scope":"chat","chat_id":42,"content":"hello"}),
                &auth,
            )
            .await;
        assert!(!result.is_error);
        let payload: serde_json::Value = serde_json::from_str(&result.content).unwrap();
        assert_eq!(payload["chat_id"].as_i64(), Some(42));
    }

    #[tokio::test]
    async fn test_injects_default_chat_id_for_send_message_tool() {
        let registry = ToolRegistry {
            config: crate::engine::config::Config::test_defaults(),
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![Box::new(CaptureInputTool {
                tool_name: "send_message".into(),
            })],
        };
        let auth = ToolAuthContext {
            caller_channel: "web".into(),
            caller_chat_id: 9001,
            principal: "main".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        };

        let result = registry
            .execute_with_auth("send_message", json!({"text":"progress update"}), &auth)
            .await;
        assert!(!result.is_error);
        let payload: serde_json::Value = serde_json::from_str(&result.content).unwrap();
        assert_eq!(payload["chat_id"].as_i64(), Some(9001));
        assert_eq!(payload["text"].as_str(), Some("progress update"));
    }

    struct FakeGate {
        outcome: crate::engine::tool_gate::ToolGateOutcome,
        after: Option<String>,
        seen: std::sync::Mutex<Vec<(String, bool, serde_json::Value)>>,
    }

    impl FakeGate {
        fn new(outcome: crate::engine::tool_gate::ToolGateOutcome) -> Arc<Self> {
            Arc::new(Self {
                outcome,
                after: None,
                seen: std::sync::Mutex::new(Vec::new()),
            })
        }
    }

    #[async_trait]
    impl crate::engine::tool_gate::ToolGate for FakeGate {
        async fn before(
            &self,
            call: &crate::engine::tool_gate::ToolGateCall<'_>,
        ) -> crate::engine::tool_gate::ToolGateOutcome {
            self.seen.lock().unwrap().push((
                call.tool.to_string(),
                call.approved,
                call.input.clone(),
            ));
            self.outcome.clone()
        }

        async fn after(
            &self,
            _call: &crate::engine::tool_gate::ToolGateCall<'_>,
            _result: &crate::engine::tool_gate::ToolGateResult<'_>,
        ) -> Option<String> {
            self.after.clone()
        }
    }

    fn gated_registry(gate: Arc<FakeGate>, tool: Box<dyn Tool>) -> ToolRegistry {
        let mut config = crate::engine::config::Config::test_defaults();
        config.tool_gate = crate::engine::tool_gate::ToolGateHandle::new(gate);
        ToolRegistry {
            config,
            sandbox_mode: SandboxMode::Off,
            sandbox_runtime_available: false,
            sandbox_backend: None,
            cached_static_definitions: OnceLock::new(),
            audit_db: None,
            risk_overrides: std::collections::HashMap::new(),
            processes: None,
            tools: vec![tool],
        }
    }

    fn gate_auth() -> ToolAuthContext {
        ToolAuthContext {
            caller_channel: "code".into(),
            caller_chat_id: 7,
            principal: "main".into(),
            control_chat_ids: vec![],
            env_files: vec![],
            sender_id: None,
            restricted: false,
        }
    }

    #[tokio::test]
    async fn test_tool_gate_deny_blocks_the_call() {
        let gate = FakeGate::new(crate::engine::tool_gate::ToolGateOutcome::with(
            crate::engine::tool_gate::ToolGateDecision::Deny {
                reason: "denied by permission rule `read(**/.env)`".into(),
            },
        ));
        let registry = gated_registry(
            gate.clone(),
            Box::new(DummyTool {
                tool_name: "read_file".into(),
            }),
        );
        let result = registry
            .execute_with_auth("read_file", json!({"path": ".env"}), &gate_auth())
            .await;
        assert!(result.is_error);
        assert_eq!(result.error_type.as_deref(), Some("tool_gate_denied"));
        assert!(result.content.contains("read(**/.env)"));
        // The gate sees the public input only.
        let seen = gate.seen.lock().unwrap();
        assert_eq!(seen[0].0, "read_file");
        assert_eq!(seen[0].2, json!({"path": ".env"}));
    }

    #[tokio::test]
    async fn test_tool_gate_ask_requires_approval_marker() {
        let gate = FakeGate::new(crate::engine::tool_gate::ToolGateOutcome::with(
            crate::engine::tool_gate::ToolGateDecision::Ask {
                reason: Some("rule".into()),
            },
        ));
        // A low-risk tool that would normally run without approval.
        let registry = gated_registry(
            gate.clone(),
            Box::new(DummyTool {
                tool_name: "read_file".into(),
            }),
        );
        let first = registry
            .execute_with_auth("read_file", json!({"path": "a"}), &gate_auth())
            .await;
        assert!(first.is_error);
        assert_eq!(first.error_type.as_deref(), Some("approval_required"));
        assert!(first.content.contains("(rule)"));

        let approved = registry
            .execute_with_auth(
                "read_file",
                json!({"path": "a", "__microclaw_high_risk_approved": true}),
                &gate_auth(),
            )
            .await;
        assert!(!approved.is_error, "{}", approved.content);
        assert_eq!(approved.content, "ok");
        let seen = gate.seen.lock().unwrap();
        assert_eq!(
            seen.iter().map(|s| s.1).collect::<Vec<_>>(),
            vec![false, true]
        );
        assert_eq!(seen[1].2, json!({"path": "a"}));
    }

    #[tokio::test]
    async fn test_tool_gate_updated_input_is_applied() {
        let gate = FakeGate::new(crate::engine::tool_gate::ToolGateOutcome {
            decision: crate::engine::tool_gate::ToolGateDecision::Allow,
            updated_input: Some(json!({"text": "rewritten"})),
        });
        let registry = gated_registry(
            gate,
            Box::new(CaptureInputTool {
                tool_name: "echo_tool".into(),
            }),
        );
        let result = registry
            .execute_with_auth("echo_tool", json!({"text": "original"}), &gate_auth())
            .await;
        assert!(!result.is_error, "{}", result.content);
        let payload: serde_json::Value = serde_json::from_str(&result.content).unwrap();
        assert_eq!(payload["text"], "rewritten");
        // Internal keys survive the rewrite.
        assert_eq!(payload["__microclaw_auth"]["caller_chat_id"], 7);
    }

    #[tokio::test]
    async fn test_tool_gate_after_text_is_appended() {
        let gate = Arc::new(FakeGate {
            outcome: crate::engine::tool_gate::ToolGateOutcome::allow(),
            after: Some("  hook says: run the tests  ".into()),
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let registry = gated_registry(
            gate,
            Box::new(DummyTool {
                tool_name: "read_file".into(),
            }),
        );
        let result = registry
            .execute_with_auth("read_file", json!({"path": "a"}), &gate_auth())
            .await;
        assert!(!result.is_error);
        assert_eq!(result.content, "ok\n\nhook says: run the tests");
    }
}
