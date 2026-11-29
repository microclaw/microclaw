//! What an embedding host adds to an engine in code: custom tools, MCP servers declared
//! without a file, and (for tests) a replacement model provider.
//!
//! Carried in [`Config::embedder`](crate::engine::config::Config) next to the tool gate. It is
//! never read from or written to a configuration file.

use std::fmt;
use std::sync::Arc;

use crate::engine::llm::LlmProvider;

#[derive(Clone, Default)]
pub struct EmbedderExtensions {
    /// Custom tools registered with `MicroClawBuilder::tool`.
    pub tools: Vec<crate::tool::Tool>,
    /// MCP servers declared in code: `(name, server configuration)` in the `mcp.json`
    /// per-server shape. They override servers of the same name from files.
    pub mcp_servers: Vec<(String, serde_json::Value)>,
    /// Replaces the provider built from the configuration (test doubles).
    pub llm: Option<Arc<dyn LlmProvider>>,
    /// The configuration was assembled in code: Server override variables such as
    /// `MICROCLAW_SKILLS_DIR` are not consulted.
    pub ignore_env: bool,
}

impl EmbedderExtensions {
    /// The custom tool registered under `name`, if any.
    pub fn tool(&self, name: &str) -> Option<&crate::tool::Tool> {
        self.tools.iter().find(|tool| tool.name == name)
    }
}

impl fmt::Debug for EmbedderExtensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbedderExtensions")
            .field(
                "tools",
                &self.tools.iter().map(|tool| &tool.name).collect::<Vec<_>>(),
            )
            .field(
                "mcp_servers",
                &self
                    .mcp_servers
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
            .field("llm", &self.llm.is_some())
            .field("ignore_env", &self.ignore_env)
            .finish()
    }
}
