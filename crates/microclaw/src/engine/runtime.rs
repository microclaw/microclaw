use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::RwLock;

use crate::engine::config::Config;
use crate::engine::embedding::EmbeddingProvider;
use crate::engine::hooks::HookManager;
use crate::engine::internal::channels::channel_adapter::ChannelRegistry;
use crate::engine::internal::observability::logs::OtlpLogExporter;
use crate::engine::internal::observability::metrics::OtlpMetricExporter;
use crate::engine::internal::observability::traces::OtlpTraceExporter;
use crate::engine::internal::storage::db::Database;
use crate::engine::llm::LlmProvider;
use crate::engine::memory::MemoryManager;
use crate::engine::memory_backend::MemoryBackend;
use crate::engine::skills::SkillManager;
use crate::engine::tools::ToolRegistry;

#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub channel_registry: Arc<ChannelRegistry>,
    pub db: Arc<Database>,
    pub memory: Arc<MemoryManager>,
    pub skills: Arc<SkillManager>,
    pub hooks: Arc<HookManager>,
    pub llm: Arc<dyn LlmProvider>,
    pub llm_provider_overrides: Arc<RwLock<HashMap<String, String>>>,
    pub llm_model_overrides: Arc<RwLock<HashMap<String, String>>>,
    pub embedding: Option<Arc<dyn EmbeddingProvider>>,
    pub memory_backend: Arc<MemoryBackend>,
    pub tools: Arc<ToolRegistry>,
    pub chat_turn_queue: Arc<crate::engine::chat_turn_queue::ChatTurnQueue>,
    pub skill_review_queue: crate::engine::skill_review::SkillReviewQueue,
    pub metric_exporter: Option<Arc<OtlpMetricExporter>>,
    pub trace_exporter: Option<Arc<OtlpTraceExporter>>,
    pub log_exporter: Option<Arc<OtlpLogExporter>>,
}
pub use crate::engine::internal::runtime::*;
