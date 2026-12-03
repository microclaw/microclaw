use super::*;

pub(crate) fn default_subagent_max_concurrent() -> usize {
    8
}

pub(crate) fn default_subagent_max_active_per_chat() -> usize {
    8
}

pub(crate) fn default_subagent_stall_timeout_secs() -> u64 {
    600
}

pub(crate) fn default_subagent_announce() -> bool {
    false
}

pub(crate) fn default_subagent_report_to_parent() -> bool {
    true
}

pub(crate) fn default_subagent_progress_min_interval_secs() -> u64 {
    45
}

pub(crate) fn default_subagent_max_spawn_depth() -> usize {
    2
}

pub(crate) fn default_subagent_thread_bound_routing_enabled() -> bool {
    true
}

pub(crate) fn default_subagent_announce_relay_interval_secs() -> u64 {
    15
}

pub(crate) fn default_subagent_acp_auto_approve() -> bool {
    false
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubagentAcpTargetConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default = "default_subagent_acp_auto_approve")]
    pub auto_approve: bool,
    /// Run the agent under the OS sandbox (`sandbox.*` policy, network
    /// allowed). Off by default: coding agents bring their own sandbox and
    /// nesting two often breaks them.
    #[serde(default)]
    pub sandbox: bool,
    /// The agent's own permission mode, by the id the agent reports
    /// (Claude Code: `default`, `acceptEdits`, `plan`, `auto`,
    /// `bypassPermissions`; Codex: `read-only`, `auto`, `full-access`). Set
    /// on every new session with ACP `session/set_mode`; a run does not
    /// start when the agent does not offer the mode. Unset: the agent's own
    /// starting mode.
    #[serde(default)]
    pub permission_mode: Option<String>,
    /// The mode for read-only (review) runs. Defaults to `permission_mode`.
    /// In a read-only run every permission request is refused without
    /// asking the chat.
    #[serde(default)]
    pub read_only_mode: Option<String>,
    /// A git repository this agent works on. When set, every run gets its
    /// own worktree (under `<data_dir>/worktrees/`) on its own branch
    /// `microclaw/<run>`; the repository's checkout is not touched until
    /// the branch is merged.
    #[serde(default)]
    pub repo: Option<String>,
    /// Shell command run in the integration worktree after each merged
    /// branch (`/agents merge`); a non-zero exit takes that merge back out.
    #[serde(default)]
    pub test_command: Option<String>,
    /// Time limit for `test_command`, seconds. Default: 1800.
    #[serde(default = "default_subagent_acp_test_timeout_secs")]
    pub test_timeout_secs: u64,
}

fn default_subagent_acp_test_timeout_secs() -> u64 {
    1800
}

impl Default for SubagentAcpTargetConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            command: String::new(),
            args: Vec::new(),
            env: HashMap::new(),
            auto_approve: default_subagent_acp_auto_approve(),
            sandbox: false,
            permission_mode: None,
            read_only_mode: None,
            repo: None,
            test_command: None,
            test_timeout_secs: default_subagent_acp_test_timeout_secs(),
        }
    }
}

impl SubagentAcpTargetConfig {
    pub(crate) fn normalize(&mut self) {
        self.command = self.command.trim().to_string();
        self.args = self
            .args
            .drain(..)
            .map(|arg| arg.trim().to_string())
            .filter(|arg| !arg.is_empty())
            .collect();
        self.env = self
            .env
            .drain()
            .filter_map(|(key, value)| {
                let normalized = key.trim().to_string();
                if normalized.is_empty() {
                    None
                } else {
                    Some((normalized, value))
                }
            })
            .collect();
    }

    fn command_label(&self) -> String {
        if self.command.trim().is_empty() {
            "acp".to_string()
        } else {
            Path::new(&self.command)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("acp")
                .to_string()
        }
    }
}

#[derive(Clone, Debug)]
pub struct ResolvedSubagentAcpTargetConfig {
    pub name: Option<String>,
    pub command: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub auto_approve: bool,
    pub sandbox: bool,
    pub permission_mode: Option<String>,
    pub read_only_mode: Option<String>,
    pub repo: Option<String>,
    pub test_command: Option<String>,
    pub test_timeout_secs: u64,
}

impl ResolvedSubagentAcpTargetConfig {
    pub fn model_label(&self) -> String {
        if let Some(name) = self.name.as_deref() {
            format!(
                "{name}/{}",
                SubagentAcpTargetConfig {
                    enabled: true,
                    command: self.command.clone(),
                    args: self.args.clone(),
                    env: self.env.clone(),
                    auto_approve: self.auto_approve,
                    sandbox: self.sandbox,
                    ..SubagentAcpTargetConfig::default()
                }
                .command_label()
            )
        } else {
            SubagentAcpTargetConfig {
                enabled: true,
                command: self.command.clone(),
                args: self.args.clone(),
                env: self.env.clone(),
                auto_approve: self.auto_approve,
                sandbox: self.sandbox,
                ..SubagentAcpTargetConfig::default()
            }
            .command_label()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubagentAcpConfig {
    #[serde(flatten)]
    pub default_target: SubagentAcpTargetConfig,
    #[serde(default, rename = "default_target")]
    pub default_target_name: Option<String>,
    #[serde(default)]
    pub targets: HashMap<String, SubagentAcpTargetConfig>,
    /// When a run on a target with a `repo` ends with changes, post its
    /// branch, change count and diff (cut to `diff_max_lines`) to the chat.
    /// Default: true.
    #[serde(default = "default_true_flag")]
    pub diff_in_chat: bool,
    /// After a restart, continue external-agent runs that were cut off, in
    /// their saved session and worktree. Off: they are reported as
    /// interrupted and their work so far stays on the branch. Default: true.
    #[serde(default = "default_true_flag")]
    pub resume_after_restart: bool,
}

fn default_true_flag() -> bool {
    true
}

impl Default for SubagentAcpConfig {
    fn default() -> Self {
        Self {
            default_target: SubagentAcpTargetConfig::default(),
            default_target_name: None,
            targets: HashMap::new(),
            diff_in_chat: true,
            resume_after_restart: true,
        }
    }
}

impl SubagentAcpConfig {
    pub(crate) fn normalize(&mut self) {
        self.default_target.normalize();
        self.default_target_name = self
            .default_target_name
            .take()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty());
        self.targets = self
            .targets
            .drain()
            .filter_map(|(key, mut value)| {
                let normalized = key.trim().to_string();
                if normalized.is_empty() {
                    return None;
                }
                value.normalize();
                Some((normalized, value))
            })
            .collect();
    }

    pub fn resolve_target(
        &self,
        requested_target: Option<&str>,
    ) -> Result<ResolvedSubagentAcpTargetConfig, String> {
        let requested_target = requested_target
            .map(str::trim)
            .filter(|target| !target.is_empty());
        if let Some(name) = requested_target {
            return self.resolve_named_target(name);
        }
        if let Some(name) = self.default_target_name.as_deref() {
            return self.resolve_named_target(name);
        }
        if !self.default_target.command.trim().is_empty() {
            return Ok(ResolvedSubagentAcpTargetConfig {
                name: None,
                command: self.default_target.command.clone(),
                args: self.default_target.args.clone(),
                env: self.default_target.env.clone(),
                auto_approve: self.default_target.auto_approve,
                sandbox: self.default_target.sandbox,
                permission_mode: self.default_target.permission_mode.clone(),
                read_only_mode: self.default_target.read_only_mode.clone(),
                repo: self.default_target.repo.clone(),
                test_command: self.default_target.test_command.clone(),
                test_timeout_secs: self.default_target.test_timeout_secs,
            });
        }

        let mut enabled_targets = self
            .targets
            .iter()
            .filter(|(_, target)| target.enabled)
            .collect::<Vec<_>>();
        enabled_targets.sort_by_key(|(name, _)| *name);
        match enabled_targets.as_slice() {
            [] => Err(
                "ACP runtime is enabled but no command is configured. Set subagents.acp.command or add an enabled target under subagents.acp.targets."
                    .into(),
            ),
            [(name, _)] => self.resolve_named_target(name),
            _ => Err(
                "ACP runtime has multiple enabled named targets. Set runtime_target or subagents.acp.default_target."
                    .into(),
            ),
        }
    }

    fn resolve_named_target(
        &self,
        target_name: &str,
    ) -> Result<ResolvedSubagentAcpTargetConfig, String> {
        let target = self.targets.get(target_name).ok_or_else(|| {
            format!(
                "Unknown ACP runtime target '{target_name}'. Configure it under subagents.acp.targets."
            )
        })?;
        if !target.enabled {
            return Err(format!(
                "ACP runtime target '{target_name}' is disabled. Enable it under subagents.acp.targets.{target_name}.enabled."
            ));
        }
        if target.command.trim().is_empty() {
            return Err(format!(
                "ACP runtime target '{target_name}' is enabled but command is empty."
            ));
        }
        Ok(ResolvedSubagentAcpTargetConfig {
            name: Some(target_name.to_string()),
            command: target.command.clone(),
            args: target.args.clone(),
            env: target.env.clone(),
            auto_approve: target.auto_approve,
            sandbox: target.sandbox,
            permission_mode: target.permission_mode.clone(),
            read_only_mode: target.read_only_mode.clone(),
            repo: target.repo.clone(),
            test_command: target.test_command.clone(),
            test_timeout_secs: target.test_timeout_secs,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubagentConfig {
    #[serde(default = "default_subagent_max_concurrent")]
    pub max_concurrent: usize,
    #[serde(default = "default_subagent_max_active_per_chat")]
    pub max_active_per_chat: usize,
    /// A run with no model reply and no finished tool call for this long is
    /// stalled: an alert goes out, and after twice this long the run is
    /// cancelled. 0 disables the check. There is no limit on steps, tokens or
    /// total time. Default: 600.
    #[serde(default = "default_subagent_stall_timeout_secs")]
    pub stall_timeout_secs: u64,
    #[serde(default = "default_subagent_announce")]
    pub announce_to_chat: bool,
    /// When a top-level run ends, hand its result to the chat's main agent
    /// as a follow-up message (folded into a running turn, or its own turn),
    /// so the main agent writes the reply. Default: true.
    #[serde(default = "default_subagent_report_to_parent")]
    pub report_to_parent: bool,
    #[serde(default)]
    pub fan_in_summary: bool,
    #[serde(default)]
    pub progress_reports: bool,
    #[serde(default = "default_subagent_progress_min_interval_secs")]
    pub progress_min_interval_secs: u64,
    #[serde(default = "default_subagent_max_spawn_depth")]
    pub max_spawn_depth: usize,
    #[serde(default = "default_subagent_thread_bound_routing_enabled")]
    pub thread_bound_routing_enabled: bool,
    #[serde(default = "default_subagent_announce_relay_interval_secs")]
    pub announce_relay_interval_secs: u64,
    #[serde(default)]
    pub acp: SubagentAcpConfig,
    #[serde(default)]
    pub standup: SubagentStandupConfig,
}

impl Default for SubagentConfig {
    fn default() -> Self {
        Self {
            max_concurrent: default_subagent_max_concurrent(),
            max_active_per_chat: default_subagent_max_active_per_chat(),
            stall_timeout_secs: default_subagent_stall_timeout_secs(),
            announce_to_chat: default_subagent_announce(),
            report_to_parent: default_subagent_report_to_parent(),
            fan_in_summary: false,
            progress_reports: false,
            progress_min_interval_secs: default_subagent_progress_min_interval_secs(),
            max_spawn_depth: default_subagent_max_spawn_depth(),
            thread_bound_routing_enabled: default_subagent_thread_bound_routing_enabled(),
            announce_relay_interval_secs: default_subagent_announce_relay_interval_secs(),
            acp: SubagentAcpConfig::default(),
            standup: SubagentStandupConfig::default(),
        }
    }
}

pub(crate) fn default_subagent_standup_interval_secs() -> u64 {
    1800
}

/// Proactive task-standup: periodically post a one-line status for tasks that
/// have been running a while. Off by default — it sends unprompted messages.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubagentStandupConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_subagent_standup_interval_secs")]
    pub interval_secs: u64,
}

impl Default for SubagentStandupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: default_subagent_standup_interval_secs(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_subagent_acp_resolve_named_target() {
        let mut acp = SubagentAcpConfig::default();
        acp.default_target.enabled = true;
        acp.default_target.command = "codex".into();
        acp.targets.insert(
            "fast".into(),
            SubagentAcpTargetConfig {
                enabled: true,
                command: "claude-code".into(),
                args: vec!["--dangerously-skip-permissions".into()],
                env: HashMap::new(),
                auto_approve: false,
                sandbox: false,
                ..Default::default()
            },
        );
        acp.normalize();

        let resolved = acp.resolve_target(Some("fast")).unwrap();
        assert_eq!(resolved.name.as_deref(), Some("fast"));
        assert_eq!(resolved.command, "claude-code");
        assert_eq!(
            resolved.args,
            vec!["--dangerously-skip-permissions".to_string()]
        );
        assert!(!resolved.auto_approve);
    }

    #[test]
    fn test_subagent_acp_resolve_requires_target_when_multiple_named_workers() {
        let mut acp = SubagentAcpConfig::default();
        acp.default_target.command.clear();
        acp.targets.insert(
            "one".into(),
            SubagentAcpTargetConfig {
                enabled: true,
                command: "codex".into(),
                ..SubagentAcpTargetConfig::default()
            },
        );
        acp.targets.insert(
            "two".into(),
            SubagentAcpTargetConfig {
                enabled: true,
                command: "claude-code".into(),
                ..SubagentAcpTargetConfig::default()
            },
        );
        acp.normalize();

        let err = acp.resolve_target(None).unwrap_err();
        assert!(err.contains("multiple enabled named targets"));
    }
}
