//! The answers setup collects, and how they are read from and written to a
//! `Config`. Only the settings setup asks about are touched; everything else
//! in an existing file stays as it is.

use std::collections::BTreeMap;
use std::path::Path;

use serde_yaml::{Mapping, Value};

use crate::codex_auth::provider_allows_empty_api_key;
use crate::config::{Config, SubagentAcpTargetConfig};
use microclaw::engine::setup::{default_model_for_provider, find_provider_preset};
use microclaw::protocol::error::MicroClawError;

use super::detect;
use super::term::{mask, Lang};

/// What setup needs to know about one chat platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Platform {
    pub name: &'static str,
    pub label: &'static str,
    /// Credential fields: `(yaml key, secret)`.
    pub fields: &'static [(&'static str, bool)],
}

pub(crate) const TELEGRAM: Platform = Platform {
    name: "telegram",
    label: "Telegram",
    fields: &[("bot_token", true)],
};
pub(crate) const DISCORD: Platform = Platform {
    name: "discord",
    label: "Discord",
    fields: &[("bot_token", true)],
};
pub(crate) const SLACK: Platform = Platform {
    name: "slack",
    label: "Slack",
    fields: &[("bot_token", true), ("app_token", true)],
};
pub(crate) const FEISHU: Platform = Platform {
    name: "feishu",
    label: "Feishu / Lark",
    fields: &[("app_id", false), ("app_secret", true), ("domain", false)],
};

pub(crate) const PLATFORMS: &[Platform] = &[TELEGRAM, DISCORD, SLACK, FEISHU];

/// One chat platform's answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ChannelDraft {
    pub enabled: bool,
    pub fields: BTreeMap<String, String>,
    pub operators: Vec<String>,
    /// The section has several accounts; setup only switches it on or off
    /// and leaves the accounts to the file or the Web console.
    pub multi_account: bool,
    /// What the platform said the credentials belong to (`@name`), when checked.
    pub identity: String,
}

impl ChannelDraft {
    pub(crate) fn field(&self, key: &str) -> &str {
        self.fields.get(key).map(String::as_str).unwrap_or("")
    }

    pub(crate) fn set(&mut self, key: &str, value: impl Into<String>) {
        self.fields.insert(key.to_string(), value.into());
    }
}

/// How the bot talks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Style {
    Concise,
    Warm,
    Playful,
    Formal,
}

impl Style {
    pub(crate) const ALL: [Style; 4] = [Style::Concise, Style::Warm, Style::Playful, Style::Formal];

    pub(crate) fn id(self) -> &'static str {
        match self {
            Style::Concise => "concise",
            Style::Warm => "warm",
            Style::Playful => "playful",
            Style::Formal => "formal",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|s| s.id().eq_ignore_ascii_case(raw.trim()))
    }

    pub(crate) fn label(self, lang: Lang) -> &'static str {
        match self {
            Style::Concise => lang.pick("Direct and brief", "直接、简短"),
            Style::Warm => lang.pick("Warm and patient", "温和、耐心"),
            Style::Playful => lang.pick("Playful, with humor", "活泼、带点幽默"),
            Style::Formal => lang.pick("Formal and precise", "正式、严谨"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PersonaAnswers {
    pub bot_name: String,
    pub user_name: String,
    pub style: Style,
}

/// What to do about the bot's personality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Persona {
    /// Leave whatever is there.
    Keep,
    /// The bot asks in the first conversation.
    AskInChat,
    /// Written now from these answers.
    Written(PersonaAnswers),
}

/// A coding agent target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentDraft {
    pub name: String,
    pub label: String,
    pub command: String,
    pub args: Vec<String>,
    pub permission_mode: String,
    pub repo: String,
    pub test_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Draft {
    pub provider: String,
    pub api_key: String,
    pub base_url: String,
    pub model: String,
    /// The provider's reply to the test request, once it passed.
    pub model_checked: bool,

    pub web: bool,
    pub web_host: String,
    pub web_port: u16,
    /// A new Web console password to store (never read back).
    pub web_password: Option<String>,

    pub channels: BTreeMap<String, ChannelDraft>,

    pub persona: Persona,
    /// `Some` = write this target and make it the default; `None` = leave
    /// the ACP section alone.
    pub agent: Option<AgentDraft>,
    /// Switch external coding agents off.
    pub agent_off: bool,
    /// What the config already has, for the review line.
    pub agent_current: String,

    pub data_dir: String,
    pub timezone: String,
}

fn yaml_string(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn yaml_string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_sequence)
        .map(|seq| {
            seq.iter()
                .map(|v| yaml_string(Some(v)))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

impl Draft {
    /// The answers a config already holds. For a new install pass the
    /// defaults (`Draft::fresh`).
    pub(crate) fn from_config(config: &Config) -> Self {
        let mut channels = BTreeMap::new();
        for platform in PLATFORMS {
            let section = config.channels.get(platform.name);
            let mut draft = ChannelDraft {
                enabled: section.is_some() && config.channel_enabled(platform.name),
                ..ChannelDraft::default()
            };
            if let Some(section) = section {
                for (key, _) in platform.fields {
                    let value = yaml_string(section.get(*key));
                    if !value.is_empty() {
                        draft.set(key, value);
                    }
                }
                draft.multi_account = section
                    .get("accounts")
                    .and_then(Value::as_mapping)
                    .map(|m| !m.is_empty())
                    .unwrap_or(false);
                if platform.name == "telegram" {
                    let username = yaml_string(section.get("bot_username"));
                    if !username.is_empty() {
                        draft.identity = format!("@{}", username.trim_start_matches('@'));
                    }
                }
                draft.operators = yaml_string_list(section.get("operators"));
            }
            for id in config.operators.get(platform.name).into_iter().flatten() {
                let id = id.trim();
                if !id.is_empty() && !draft.operators.iter().any(|x| x == id) {
                    draft.operators.push(id.to_string());
                }
            }
            channels.insert(platform.name.to_string(), draft);
        }

        let acp = &config.subagents.acp;
        let agent_current = if acp.default_target.enabled {
            let name = acp
                .default_target_name
                .clone()
                .or_else(|| acp.targets.keys().next().cloned())
                .unwrap_or_else(|| acp.default_target.command.clone());
            let repo = acp
                .default_target_name
                .as_ref()
                .and_then(|n| acp.targets.get(n))
                .and_then(|t| t.repo.clone())
                .unwrap_or_default();
            if repo.is_empty() {
                name
            } else {
                format!("{name} → {repo}")
            }
        } else {
            String::new()
        };

        Self {
            provider: config.llm_provider.trim().to_string(),
            api_key: config.api_key.trim().to_string(),
            base_url: config.llm_base_url.clone().unwrap_or_default(),
            model: config.model.trim().to_string(),
            model_checked: false,
            web: config.channel_enabled("web"),
            web_host: config.web_host.clone(),
            web_port: config.web_port,
            web_password: None,
            channels,
            persona: Persona::Keep,
            agent: None,
            agent_off: false,
            agent_current,
            data_dir: config.data_dir.clone(),
            timezone: config
                .override_timezone
                .clone()
                .filter(|tz| !tz.trim().is_empty())
                .unwrap_or_else(|| "auto".to_string()),
        }
    }

    /// The starting point of a new install.
    pub(crate) fn fresh(config: &Config) -> Self {
        let mut draft = Self::from_config(config);
        draft.provider.clear();
        draft.api_key.clear();
        draft.model.clear();
        draft.web = true;
        draft.persona = Persona::AskInChat;
        draft.data_dir = detect::default_data_dir();
        draft
    }

    pub(crate) fn channel(&self, name: &str) -> &ChannelDraft {
        static EMPTY: std::sync::OnceLock<ChannelDraft> = std::sync::OnceLock::new();
        self.channels
            .get(name)
            .unwrap_or_else(|| EMPTY.get_or_init(ChannelDraft::default))
    }

    pub(crate) fn channel_mut(&mut self, name: &str) -> &mut ChannelDraft {
        self.channels.entry(name.to_string()).or_default()
    }

    /// The model that will be used (the provider's default when none is set).
    pub(crate) fn effective_model(&self) -> String {
        if self.model.trim().is_empty() {
            default_model_for_provider(&self.provider).to_string()
        } else {
            self.model.trim().to_string()
        }
    }

    pub(crate) fn provider_label(&self) -> String {
        find_provider_preset(&self.provider)
            .map(|p| p.label.to_string())
            .unwrap_or_else(|| self.provider.clone())
    }

    pub(crate) fn enabled_platforms(&self) -> Vec<&'static Platform> {
        PLATFORMS
            .iter()
            .filter(|p| self.channel(p.name).enabled)
            .collect()
    }

    /// Reasons this draft cannot be saved yet, in the operator's words.
    pub(crate) fn problems(&self, lang: Lang) -> Vec<String> {
        let mut problems = Vec::new();
        if self.provider.trim().is_empty() {
            problems.push(
                lang.pick("No model provider chosen.", "还没有选择模型服务商。")
                    .to_string(),
            );
        } else if self.api_key.trim().is_empty() && !provider_allows_empty_api_key(&self.provider) {
            problems.push(
                lang.pick(
                    "The model provider has no API key.",
                    "模型服务商还没有 API key。",
                )
                .to_string(),
            );
        }
        if !self.web && self.enabled_platforms().is_empty() {
            problems.push(
                lang.pick(
                    "No way to talk to the bot: turn on the Web console or a chat app.",
                    "没有可以和机器人对话的入口：请开启 Web 控制台或一个聊天应用。",
                )
                .to_string(),
            );
        }
        for platform in self.enabled_platforms() {
            let channel = self.channel(platform.name);
            if channel.multi_account {
                continue;
            }
            for (key, _) in platform.fields {
                if *key == "domain" {
                    continue;
                }
                if channel.field(key).is_empty() {
                    problems.push(format!(
                        "{}: {} {}",
                        platform.label,
                        key,
                        lang.pick("is missing.", "未填写。")
                    ));
                }
            }
        }
        problems
    }

    /// One line per section for the review screen: `(section, value)`.
    pub(crate) fn summary(&self, lang: Lang) -> Vec<(String, String)> {
        let model = if self.provider.is_empty() {
            lang.pick("not set", "未设置").to_string()
        } else {
            let key = if self.api_key.is_empty() {
                if provider_allows_empty_api_key(&self.provider) {
                    lang.pick("no key needed", "无需 key").to_string()
                } else {
                    lang.pick("no key", "无 key").to_string()
                }
            } else {
                format!("key {}", mask(&self.api_key))
            };
            let checked = if self.model_checked {
                lang.pick(" · tested", " · 已测试")
            } else {
                ""
            };
            format!(
                "{} · {} · {key}{checked}",
                self.provider_label(),
                self.effective_model()
            )
        };

        let mut apps = Vec::new();
        if self.web {
            apps.push(format!("Web (http://{}:{})", self.web_host, self.web_port));
        }
        for platform in self.enabled_platforms() {
            let channel = self.channel(platform.name);
            let mut text = platform.label.to_string();
            if !channel.identity.is_empty() {
                text.push_str(&format!(" {}", channel.identity));
            }
            if channel.multi_account {
                text.push_str(lang.pick(" (several accounts)", "（多个账号）"));
            } else if channel.operators.is_empty() {
                text.push_str(lang.pick(" (no owner set)", "（未设置主人）"));
            } else {
                text.push_str(&format!(
                    " ({} {})",
                    lang.pick("owner", "主人"),
                    channel.operators.join(", ")
                ));
            }
            apps.push(text);
        }
        let apps = if apps.is_empty() {
            lang.pick("none", "无").to_string()
        } else {
            apps.join(", ")
        };

        let persona = match &self.persona {
            Persona::Keep => lang.pick("unchanged", "保持不变").to_string(),
            Persona::AskInChat => lang
                .pick(
                    "the bot asks in your first chat",
                    "第一次对话时由机器人来问",
                )
                .to_string(),
            Persona::Written(answers) => format!(
                "{} · {}",
                if answers.bot_name.is_empty() {
                    lang.pick("no name", "未取名")
                } else {
                    answers.bot_name.as_str()
                },
                answers.style.label(lang)
            ),
        };

        let agent = if let Some(agent) = &self.agent {
            if agent.repo.is_empty() {
                agent.label.clone()
            } else {
                format!("{} → {}", agent.label, agent.repo)
            }
        } else if self.agent_off || self.agent_current.is_empty() {
            lang.pick("none", "无").to_string()
        } else {
            self.agent_current.clone()
        };

        let timezone = if self.timezone == "auto" {
            format!("auto ({})", detect::system_timezone())
        } else {
            self.timezone.clone()
        };
        let storage = format!(
            "{} · {timezone}",
            detect::tilde(&detect::expand_home(&self.data_dir)),
        );

        vec![
            (lang.pick("Model", "模型").to_string(), model),
            (lang.pick("Chat apps", "聊天入口").to_string(), apps),
            (lang.pick("Personality", "人格").to_string(), persona),
            (lang.pick("Coding agent", "编程 agent").to_string(), agent),
            (lang.pick("Storage", "存储").to_string(), storage),
        ]
    }

    /// Write the answers into `config`.
    pub(crate) fn apply(&self, config: &mut Config) {
        config.llm_provider = self.provider.trim().to_string();
        config.api_key = self.api_key.trim().to_string();
        config.model = self.model.trim().to_string();
        config.llm_base_url = Some(self.base_url.trim().to_string()).filter(|u| !u.is_empty());

        config.web_enabled = self.web;
        config.web_host = self.web_host.clone();
        config.web_port = self.web_port;
        set_channel_enabled(config, "web", self.web, true);

        for platform in PLATFORMS {
            let draft = self.channel(platform.name);
            let exists = config.channels.contains_key(platform.name);
            if !draft.enabled && !exists {
                continue;
            }
            set_channel_enabled(config, platform.name, draft.enabled, false);
            if !draft.enabled || draft.multi_account {
                continue;
            }
            let section = channel_section(config, platform.name);
            for (key, _) in platform.fields {
                let value = draft.field(key);
                let key_value = Value::String(key.to_string());
                if value.is_empty() {
                    if *key != "domain" {
                        section.remove(&key_value);
                    }
                } else {
                    section.insert(key_value, Value::String(value.to_string()));
                }
            }
            if platform.name == "telegram" && !draft.identity.is_empty() {
                section.insert(
                    Value::String("bot_username".into()),
                    Value::String(draft.identity.trim_start_matches('@').to_string()),
                );
            }
            let in_section = section.contains_key(Value::String("operators".into()));
            if in_section {
                section.insert(
                    Value::String("operators".into()),
                    Value::Sequence(
                        draft
                            .operators
                            .iter()
                            .map(|id| Value::String(id.clone()))
                            .collect(),
                    ),
                );
            } else if draft.operators.is_empty() {
                config.operators.remove(platform.name);
            } else {
                config
                    .operators
                    .insert(platform.name.to_string(), draft.operators.clone());
            }
        }

        if let Some(agent) = &self.agent {
            let acp = &mut config.subagents.acp;
            acp.default_target.enabled = true;
            let target = acp.targets.entry(agent.name.clone()).or_default();
            *target = SubagentAcpTargetConfig {
                enabled: true,
                command: agent.command.clone(),
                args: agent.args.clone(),
                permission_mode: Some(agent.permission_mode.clone()).filter(|m| !m.is_empty()),
                repo: Some(agent.repo.clone()).filter(|r| !r.is_empty()),
                test_command: Some(agent.test_command.clone()).filter(|t| !t.is_empty()),
                env: std::mem::take(&mut target.env),
                ..SubagentAcpTargetConfig::default()
            };
            acp.default_target_name = Some(agent.name.clone());
        } else if self.agent_off {
            config.subagents.acp.default_target.enabled = false;
        }

        config.data_dir = self.data_dir.trim().to_string();
        config.override_timezone =
            Some(self.timezone.trim().to_string()).filter(|tz| !tz.is_empty() && tz != "auto");
    }
}

fn channel_section<'a>(config: &'a mut Config, name: &str) -> &'a mut Mapping {
    let entry = config
        .channels
        .entry(name.to_string())
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    if !entry.is_mapping() {
        *entry = Value::Mapping(Mapping::new());
    }
    entry.as_mapping_mut().expect("just made a mapping")
}

/// Set `channels.<name>.enabled`. A switched-off channel that has no section
/// gets one only when `always` (the web channel is on by default, so "off"
/// has to be written down).
fn set_channel_enabled(config: &mut Config, name: &str, enabled: bool, always: bool) {
    if !enabled && !always && !config.channels.contains_key(name) {
        return;
    }
    channel_section(config, name).insert(Value::String("enabled".into()), Value::Bool(enabled));
}

/// What a new config file starts with. The three model lines are there so
/// they stay at the top, in this order, once they are filled in.
pub(crate) const NEW_FILE_SEED: &str = "\
# MicroClaw configuration, written by `microclaw setup`.
# Run `microclaw setup` again to change these answers. Every other setting is
# described in https://microclaw.org/docs/configuration and can be added here
# or changed in the Web console.
version: 1
llm_provider: anthropic
api_key: \"\"
# Empty = the provider's default model.
model: \"\"
";

impl Draft {
    /// Keys of a coding-agent target that only repeat the defaults: left
    /// out of the file so the section shows what was chosen.
    fn default_valued_keys(&self, after: &Config) -> Vec<Vec<String>> {
        let Some(agent) = &self.agent else {
            return Vec::new();
        };
        let Some(target) = after.subagents.acp.targets.get(&agent.name) else {
            return Vec::new();
        };
        let defaults = SubagentAcpTargetConfig::default();
        let mut keys = Vec::new();
        if target.env.is_empty() {
            keys.push("env");
        }
        if !target.sandbox {
            keys.push("sandbox");
        }
        if target.read_only_mode.is_none() {
            keys.push("read_only_mode");
        }
        if target.repo.is_none() {
            keys.push("repo");
        }
        if target.test_command.is_none() {
            keys.push("test_command");
        }
        if target.test_timeout_secs == defaults.test_timeout_secs {
            keys.push("test_timeout_secs");
        }
        keys.into_iter()
            .map(|key| {
                ["subagents", "acp", "targets", agent.name.as_str(), key]
                    .iter()
                    .map(|part| part.to_string())
                    .collect()
            })
            .collect()
    }

    /// Save `after` (this draft applied to `before`) to `path`, keeping the
    /// comments and unrelated settings of an existing file. A new file gets
    /// a short header and only what differs from the defaults.
    pub(crate) fn save(
        &self,
        path: &Path,
        before: &Config,
        after: &Config,
    ) -> Result<(), MicroClawError> {
        if !path.exists() {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(path, NEW_FILE_SEED)?;
        }
        crate::config_persistence::save_config_delta_preserving_comments(path, before, after)?;
        // A second pass: a section written whole in the first one still
        // carries its default-valued keys.
        let removals = self.default_valued_keys(after);
        if !removals.is_empty() {
            crate::config_persistence::save_config_delta_with_removals(
                path, after, after, &removals,
            )?;
        }
        restrict_permissions(path);
        Ok(())
    }
}

/// The file holds an API key and bot tokens: readable by its owner only.
fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// The defaults a new install starts from (nothing is read from disk).
pub(crate) fn default_config() -> Result<Config, MicroClawError> {
    serde_yaml::from_str::<Config>(NEW_FILE_SEED)
        .map_err(|error| MicroClawError::Config(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled() -> Draft {
        let mut draft = Draft::fresh(&default_config().unwrap());
        draft.provider = "deepseek".into();
        draft.api_key = "sk-deepseek-0123456789".into();
        draft.data_dir = "/srv/claw".into();
        draft.timezone = "Asia/Shanghai".into();
        let telegram = draft.channel_mut("telegram");
        telegram.enabled = true;
        telegram.set("bot_token", "123456:ABCDEF");
        telegram.identity = "@claw_bot".into();
        telegram.operators = vec!["42".into()];
        draft
    }

    #[test]
    fn a_new_file_holds_only_the_answers_and_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("microclaw.config.yaml");
        let before = default_config().unwrap();
        let mut after = before.clone();
        let draft = filled();
        draft.apply(&mut after);
        draft.save(&path, &before, &after).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("# MicroClaw configuration"), "{text}");
        assert!(text.contains("llm_provider: deepseek"), "{text}");
        let at = |needle: &str| text.find(needle).unwrap_or(usize::MAX);
        assert!(
            at("llm_provider:") < at("api_key:") && at("api_key:") < at("model:"),
            "{text}"
        );
        assert!(text.contains("bot_token: 123456:ABCDEF"), "{text}");
        assert!(text.contains("bot_username: claw_bot"), "{text}");
        assert!(
            text.lines().count() < 40,
            "a new file stays short, got:\n{text}"
        );

        let loaded = Config::load_from_path_for_headless(&path).unwrap();
        assert_eq!(loaded.llm_provider, "deepseek");
        assert_eq!(loaded.api_key, "sk-deepseek-0123456789");
        assert!(loaded.channel_enabled("telegram"));
        assert!(loaded.channel_enabled("web"));
        assert_eq!(loaded.operators_for("telegram"), Some(vec!["42".into()]));
        assert_eq!(loaded.data_dir, "/srv/claw");
        assert_eq!(loaded.timezone, "Asia/Shanghai");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn an_existing_file_keeps_comments_and_other_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("microclaw.config.yaml");
        std::fs::write(
            &path,
            "version: 1\n# my provider\nllm_provider: anthropic\napi_key: sk-old-000000000000\n\
             max_tokens: 4096   # keep me\nchannels:\n  web:\n    enabled: true\n  telegram:\n    \
             enabled: true\n    bot_token: \"1:OLD\"\n    allowed_groups: [7]\n",
        )
        .unwrap();
        let before = Config::load_from_path_for_headless(&path).unwrap();
        let mut draft = Draft::from_config(&before);
        assert_eq!(draft.provider, "anthropic");
        assert_eq!(draft.channel("telegram").field("bot_token"), "1:OLD");
        assert!(draft.channel("telegram").enabled);

        draft.model = "claude-sonnet-4-5".into();
        draft.channel_mut("telegram").set("bot_token", "2:NEW");
        draft.channel_mut("telegram").operators = vec!["99".into()];
        let mut after = before.clone();
        draft.apply(&mut after);
        draft.save(&path, &before, &after).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("# my provider"), "{text}");
        assert!(text.contains("# keep me"), "{text}");
        assert!(text.contains("allowed_groups: [7]"), "{text}");
        assert!(text.contains("2:NEW"), "{text}");
        assert!(!text.contains("1:OLD"), "{text}");
        let loaded = Config::load_from_path_for_headless(&path).unwrap();
        assert_eq!(loaded.model, "claude-sonnet-4-5");
        assert_eq!(loaded.max_tokens, 4096);
        assert_eq!(loaded.operators_for("telegram"), Some(vec!["99".into()]));
    }

    #[test]
    fn unchanged_answers_leave_the_file_byte_for_byte() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("microclaw.config.yaml");
        let original = "version: 1\nllm_provider: openai\napi_key: sk-keep-000000000000\n\
                        model: gpt-5.2\nchannels:\n  web:\n    enabled: true\n";
        std::fs::write(&path, original).unwrap();
        let before = Config::load_from_path_for_headless(&path).unwrap();
        let mut after = before.clone();
        let draft = Draft::from_config(&before);
        draft.apply(&mut after);
        draft.save(&path, &before, &after).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn several_accounts_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("microclaw.config.yaml");
        std::fs::write(
            &path,
            "version: 1\nllm_provider: openai\napi_key: sk-keep-000000000000\nchannels:\n  \
             telegram:\n    enabled: true\n    default_account: main\n    accounts:\n      \
             main:\n        bot_token: \"1:A\"\n      second:\n        bot_token: \"2:B\"\n",
        )
        .unwrap();
        let before = Config::load_from_path_for_headless(&path).unwrap();
        let mut draft = Draft::from_config(&before);
        assert!(draft.channel("telegram").multi_account);
        assert!(draft.problems(Lang::En).is_empty());
        draft.channel_mut("telegram").enabled = false;
        let mut after = before.clone();
        draft.apply(&mut after);
        draft.save(&path, &before, &after).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("1:A") && text.contains("2:B"), "{text}");
        assert!(text.contains("enabled: false"), "{text}");
    }

    #[test]
    fn problems_name_what_is_missing() {
        let mut draft = Draft::fresh(&default_config().unwrap());
        assert_eq!(draft.problems(Lang::En).len(), 1);
        draft.provider = "ollama".into();
        assert!(draft.problems(Lang::En).is_empty());
        draft.provider = "openai".into();
        assert!(draft.problems(Lang::En)[0].contains("API key"));
        draft.api_key = "sk-x".into();
        draft.web = false;
        assert!(draft.problems(Lang::En)[0].contains("No way to talk"));
        draft.channel_mut("slack").enabled = true;
        let problems = draft.problems(Lang::En);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("Slack: bot_token"));
    }

    #[test]
    fn coding_agent_target_is_written_with_its_permission_mode() {
        let before = default_config().unwrap();
        let mut draft = filled();
        draft.agent = Some(AgentDraft {
            name: "claude".into(),
            label: "Claude Code".into(),
            command: "npx".into(),
            args: vec!["-y".into(), "@agentclientprotocol/claude-agent-acp".into()],
            permission_mode: "default".into(),
            repo: "~/code/app".into(),
            test_command: "cargo test".into(),
        });
        let mut after = before.clone();
        draft.apply(&mut after);
        let acp = &after.subagents.acp;
        assert!(acp.default_target.enabled);
        assert_eq!(acp.default_target_name.as_deref(), Some("claude"));
        let target = &acp.targets["claude"];
        assert_eq!(target.permission_mode.as_deref(), Some("default"));
        assert_eq!(target.repo.as_deref(), Some("~/code/app"));
        assert!(!target.auto_approve);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("microclaw.config.yaml");
        draft.save(&path, &before, &after).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("permission_mode: default"), "{text}");
        assert!(text.contains("auto_approve: false"), "{text}");
        for noise in [
            "env:",
            "read_only_mode",
            "test_timeout_secs",
            "sandbox: false",
        ] {
            assert!(!text.contains(noise), "{noise} in:\n{text}");
        }
        let loaded = Config::load_from_path_for_headless(&path).unwrap();
        assert_eq!(
            loaded.subagents.acp.targets["claude"]
                .test_command
                .as_deref(),
            Some("cargo test")
        );
    }

    #[test]
    fn summary_masks_the_key() {
        let lines = filled().summary(Lang::En);
        assert!(lines[0].1.contains("sk-d…6789"), "{:?}", lines[0]);
        assert!(!lines[0].1.contains("0123456"));
        assert!(lines[1].1.contains("Telegram @claw_bot (owner 42)"));
    }
}
