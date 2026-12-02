//! Usage footer, budgets, per-sender tool policy (`operators`) and the
//! tool-call audit trail settings (1.1).

use super::*;

/// What the line appended to each final reply shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageFooterMode {
    /// No footer (default).
    #[default]
    Off,
    /// Input / output / cached tokens of the turn.
    Tokens,
    /// Tokens plus the estimated cost, when the model has a known price.
    Cost,
}

impl UsageFooterMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" | "false" | "none" => Some(Self::Off),
            "tokens" | "true" | "on" => Some(Self::Tokens),
            "cost" => Some(Self::Cost),
            _ => None,
        }
    }
}

pub(crate) fn default_budgets_exempt_control_chats() -> bool {
    true
}

/// Token and cost limits. `0` turns a limit off. Days are calendar days in
/// the configured timezone. Costs are in USD and only count usage of models
/// with a known price (`model_prices` or the built-in table).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BudgetsConfig {
    /// All chats together, per day.
    #[serde(default)]
    pub daily_tokens: i64,
    #[serde(default)]
    pub daily_cost_usd: f64,
    /// One chat, per day.
    #[serde(default)]
    pub per_chat_daily_tokens: i64,
    #[serde(default)]
    pub per_chat_daily_cost_usd: f64,
    /// One chat session, from its start (or last `/reset`).
    #[serde(default)]
    pub per_session_tokens: i64,
    #[serde(default)]
    pub per_session_cost_usd: f64,
    /// One interactive turn (one SDK run): checked between model calls, so
    /// a turn stops at the first iteration boundary past the limit (1.3).
    #[serde(default)]
    pub per_turn_tokens: i64,
    #[serde(default)]
    pub per_turn_cost_usd: f64,
    /// One run of a scheduled task.
    #[serde(default)]
    pub per_task_run_tokens: i64,
    #[serde(default)]
    pub per_task_run_cost_usd: f64,
    /// Control chats skip the per-chat and per-session limits (the global
    /// daily limits still apply). Default true.
    #[serde(default = "default_budgets_exempt_control_chats")]
    pub exempt_control_chats: bool,
}

impl Default for BudgetsConfig {
    fn default() -> Self {
        Self {
            daily_tokens: 0,
            daily_cost_usd: 0.0,
            per_chat_daily_tokens: 0,
            per_chat_daily_cost_usd: 0.0,
            per_session_tokens: 0,
            per_session_cost_usd: 0.0,
            per_turn_tokens: 0,
            per_turn_cost_usd: 0.0,
            per_task_run_tokens: 0,
            per_task_run_cost_usd: 0.0,
            exempt_control_chats: default_budgets_exempt_control_chats(),
        }
    }
}

impl BudgetsConfig {
    /// Whether any limit is set.
    pub fn any(&self) -> bool {
        self.daily_tokens > 0
            || self.daily_cost_usd > 0.0
            || self.per_chat_daily_tokens > 0
            || self.per_chat_daily_cost_usd > 0.0
            || self.per_session_tokens > 0
            || self.per_session_cost_usd > 0.0
            || self.per_turn_tokens > 0
            || self.per_turn_cost_usd > 0.0
            || self.per_task_run_tokens > 0
            || self.per_task_run_cost_usd > 0.0
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("daily_tokens", self.daily_tokens),
            ("per_chat_daily_tokens", self.per_chat_daily_tokens),
            ("per_session_tokens", self.per_session_tokens),
            ("per_task_run_tokens", self.per_task_run_tokens),
        ] {
            if value < 0 {
                return Err(format!("budgets.{name} must be >= 0"));
            }
        }
        for (name, value) in [
            ("daily_cost_usd", self.daily_cost_usd),
            ("per_chat_daily_cost_usd", self.per_chat_daily_cost_usd),
            ("per_session_cost_usd", self.per_session_cost_usd),
            ("per_task_run_cost_usd", self.per_task_run_cost_usd),
        ] {
            if !(value.is_finite() && value >= 0.0) {
                return Err(format!("budgets.{name} must be >= 0"));
            }
        }
        Ok(())
    }
}

pub(crate) fn default_tool_audit_enabled() -> bool {
    true
}

pub(crate) fn default_tool_audit_retention_days() -> u32 {
    90
}

/// The per-tool-call audit trail (`/api/v1/audit/tool-calls`, the Activity
/// list on the Web System page).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolAuditConfig {
    #[serde(default = "default_tool_audit_enabled")]
    pub enabled: bool,
    /// Rows older than this are deleted. `0` keeps them forever.
    #[serde(default = "default_tool_audit_retention_days")]
    pub retention_days: u32,
}

impl Default for ToolAuditConfig {
    fn default() -> Self {
        Self {
            enabled: default_tool_audit_enabled(),
            retention_days: default_tool_audit_retention_days(),
        }
    }
}

/// A price resolved for one provider/model.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ResolvedPrice {
    pub input_per_million_usd: f64,
    pub output_per_million_usd: f64,
    /// Cached prompt tokens; `None` = billed as normal input.
    pub cached_input_per_million_usd: Option<f64>,
}

impl ResolvedPrice {
    /// Estimated cost of a request; `input_tokens` includes the cached part.
    pub fn cost_usd(&self, input_tokens: i64, output_tokens: i64, cached_tokens: i64) -> f64 {
        let cached = cached_tokens.clamp(0, input_tokens.max(0));
        let uncached = input_tokens.max(0) - cached;
        let cached_rate = self
            .cached_input_per_million_usd
            .unwrap_or(self.input_per_million_usd);
        (uncached as f64 * self.input_per_million_usd
            + cached as f64 * cached_rate
            + output_tokens.max(0) as f64 * self.output_per_million_usd)
            / 1_000_000.0
    }
}

/// Built-in list prices (USD per million tokens: input, output, cached
/// input) for model ids whose public price is known. Anything not here and
/// not in `model_prices` shows tokens only.
pub(crate) const BUILTIN_MODEL_PRICES: &[(&str, f64, f64, Option<f64>)] = &[
    ("claude-fable-5-2", 8.0, 40.0, Some(0.20)),
    ("claude-opus-5-5", 4.0, 20.0, Some(0.20)),
    ("claude-opus-5", 5.0, 25.0, None),
    ("claude-opus-4-8", 5.0, 25.0, Some(0.50)),
    ("claude-opus-4-7", 5.0, 25.0, Some(0.50)),
    ("claude-opus-4-6", 5.0, 25.0, Some(0.50)),
    ("claude-sonnet-5-5", 2.0, 10.0, Some(0.10)),
    ("claude-sonnet-5", 2.0, 10.0, None),
    ("claude-sonnet-4-6", 3.0, 15.0, Some(0.30)),
    ("claude-haiku-4-5", 1.0, 5.0, Some(0.10)),
    ("gpt-4o", 2.50, 10.0, Some(1.25)),
    ("gpt-4o-mini", 0.15, 0.60, Some(0.075)),
];

/// A model id matches a table key exactly or as `<key>-<date suffix>`.
fn model_matches(key: &str, model: &str) -> bool {
    let model = model.trim();
    if model.eq_ignore_ascii_case(key) {
        return true;
    }
    let lower = model.to_ascii_lowercase();
    let key = key.to_ascii_lowercase();
    lower
        .strip_prefix(&key)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

impl Config {
    /// The usage footer mode for a channel instance (`telegram`,
    /// `webhook.ops`): `channels.<base>.accounts.<name>.usage_footer`, then
    /// `channels.<base>.usage_footer`, then the top-level `usage_footer`.
    pub fn usage_footer_for(&self, channel: &str) -> UsageFooterMode {
        let (base, account) = split_channel(channel);
        let section = self.channels.get(base);
        let read = |v: Option<&serde_yaml::Value>| {
            v.and_then(|v| v.get("usage_footer")).and_then(|v| match v {
                serde_yaml::Value::String(s) => UsageFooterMode::parse(s),
                serde_yaml::Value::Bool(b) => Some(if *b {
                    UsageFooterMode::Tokens
                } else {
                    UsageFooterMode::Off
                }),
                _ => None,
            })
        };
        let account_section = account.and_then(|name| {
            section
                .and_then(|s| s.get("accounts"))
                .and_then(|a| a.get(name))
        });
        read(account_section)
            .or_else(|| read(section))
            .unwrap_or(self.usage_footer)
    }

    /// The operator sender ids for a channel instance, or `None` when no
    /// operator list is configured for it (today's behaviour: every sender
    /// may use every tool). Lists from `operators.<instance>`,
    /// `operators.<base>`, `channels.<base>.operators` and
    /// `channels.<base>.accounts.<name>.operators` are merged. The web
    /// channel never has one: its callers are authenticated operators.
    pub fn operators_for(&self, channel: &str) -> Option<Vec<String>> {
        let (base, account) = split_channel(channel);
        if base == "web" {
            return None;
        }
        let mut found = false;
        let mut ids: Vec<String> = Vec::new();
        let mut add = |list: &[String]| {
            found = true;
            for id in list {
                let id = id.trim();
                if !id.is_empty() && !ids.iter().any(|x| x == id) {
                    ids.push(id.to_string());
                }
            }
        };
        if let Some(list) = self.operators.get(channel) {
            add(list);
        }
        if account.is_some() {
            if let Some(list) = self.operators.get(base) {
                add(list);
            }
        }
        let section = self.channels.get(base);
        let yaml_list = |v: Option<&serde_yaml::Value>| -> Option<Vec<String>> {
            let seq = v?.get("operators")?.as_sequence()?;
            Some(
                seq.iter()
                    .filter_map(|x| match x {
                        serde_yaml::Value::String(s) => Some(s.clone()),
                        serde_yaml::Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    })
                    .collect(),
            )
        };
        if let Some(list) = yaml_list(section) {
            add(&list);
        }
        if let Some(name) = account {
            let acct = section
                .and_then(|s| s.get("accounts"))
                .and_then(|a| a.get(name));
            if let Some(list) = yaml_list(acct) {
                add(&list);
            }
        }
        found.then_some(ids)
    }

    /// Whether `sender_id` is an operator on `channel`. `None` from
    /// [`Self::operators_for`] means everyone is.
    pub fn is_operator(&self, channel: &str, sender_id: Option<&str>) -> bool {
        match self.operators_for(channel) {
            None => true,
            Some(ids) => sender_id
                .map(str::trim)
                .is_some_and(|s| !s.is_empty() && ids.iter().any(|id| id == s)),
        }
    }

    /// The price of a model: a `model_prices` entry with the same provider
    /// and model, then one with the model only, then `*`, then the built-in
    /// list prices. `None` = unknown (the footer shows tokens only).
    pub fn resolve_model_price(&self, provider: &str, model: &str) -> Option<ResolvedPrice> {
        let provider = provider.trim();
        let from_entry = |p: &ModelPrice| ResolvedPrice {
            input_per_million_usd: p.input_per_million_usd,
            output_per_million_usd: p.output_per_million_usd,
            cached_input_per_million_usd: p.cached_input_per_million_usd,
        };
        let with_provider = self.model_prices.iter().find(|p| {
            p.provider
                .as_deref()
                .is_some_and(|pp| pp.trim().eq_ignore_ascii_case(provider))
                && model_matches(&p.model, model)
        });
        let model_only = || {
            self.model_prices
                .iter()
                .find(|p| p.provider.is_none() && model_matches(&p.model, model))
        };
        let wildcard = || {
            self.model_prices
                .iter()
                .find(|p| p.provider.is_none() && p.model == "*")
        };
        if let Some(p) = with_provider.or_else(model_only).or_else(wildcard) {
            return Some(from_entry(p));
        }
        BUILTIN_MODEL_PRICES
            .iter()
            .find(|(key, ..)| model_matches(key, model))
            .map(|(_, input, output, cached)| ResolvedPrice {
                input_per_million_usd: *input,
                output_per_million_usd: *output,
                cached_input_per_million_usd: *cached,
            })
    }
}

impl Config {
    /// Enabled chat channels (instances such as `webhook.ops` for channels
    /// with accounts) that have no operator list, so every sender may
    /// trigger high-risk tools. `doctor` and the config self-check warn
    /// about them.
    pub fn channels_without_operators(&self) -> Vec<String> {
        let (enabled, _) = self.channel_status();
        let mut out = Vec::new();
        for base in enabled {
            if base == "web" {
                continue;
            }
            let accounts: Vec<String> = self
                .channels
                .get(base)
                .and_then(|s| s.get("accounts"))
                .and_then(|a| a.as_mapping())
                .map(|m| {
                    m.keys()
                        .filter_map(|k| k.as_str().map(|k| format!("{base}.{k}")))
                        .collect()
                })
                .unwrap_or_default();
            let instances = if accounts.is_empty() {
                vec![base.to_string()]
            } else {
                accounts
            };
            for instance in instances {
                if self.operators_for(&instance).is_none() {
                    out.push(instance);
                }
            }
        }
        out
    }
}

fn split_channel(channel: &str) -> (&str, Option<&str>) {
    match channel.split_once('.') {
        Some((base, account)) if !account.is_empty() => (base, Some(account)),
        _ => (channel, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(yaml: &str) -> Config {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn footer_mode_resolves_account_then_channel_then_global() {
        let c = cfg("usage_footer: tokens\nchannels:\n  webhook:\n    usage_footer: cost\n    accounts:\n      quiet:\n        usage_footer: off\n  telegram: {}\n");
        assert_eq!(c.usage_footer_for("telegram"), UsageFooterMode::Tokens);
        assert_eq!(c.usage_footer_for("webhook.ops"), UsageFooterMode::Cost);
        assert_eq!(c.usage_footer_for("webhook.quiet"), UsageFooterMode::Off);
        assert_eq!(cfg("{}").usage_footer_for("web"), UsageFooterMode::Off);
    }

    #[test]
    fn operators_merge_sources_and_unset_means_everyone() {
        let c = cfg("operators:\n  webhook.ops: [alice]\nchannels:\n  webhook:\n    accounts:\n      ops:\n        operators: [carol, 42]\n  telegram:\n    operators: []\n");
        let ops = c.operators_for("webhook.ops").unwrap();
        assert_eq!(ops, vec!["alice", "carol", "42"]);
        assert!(c.is_operator("webhook.ops", Some("42")));
        assert!(!c.is_operator("webhook.ops", Some("bob")));
        assert!(!c.is_operator("webhook.ops", None));
        // An empty list is configured: nobody is an operator.
        assert_eq!(c.operators_for("telegram"), Some(vec![]));
        assert!(!c.is_operator("telegram", Some("x")));
        // Unset: everyone (backwards compatible); web never restricts.
        assert!(c.is_operator("discord", None));
        assert_eq!(c.operators_for("web"), None);
    }

    #[test]
    fn prices_resolve_config_before_builtin_and_unknown_is_none() {
        let c = cfg("model_prices:\n  - provider: deepseek\n    model: deepseek-chat\n    input_per_million_usd: 0.5\n    output_per_million_usd: 1.0\n    cached_input_per_million_usd: 0.1\n");
        let p = c.resolve_model_price("deepseek", "deepseek-chat").unwrap();
        assert_eq!(p.cached_input_per_million_usd, Some(0.1));
        assert!(c.resolve_model_price("other", "deepseek-chat").is_none());
        let opus = c
            .resolve_model_price("anthropic", "claude-opus-4-8")
            .unwrap();
        assert_eq!(opus.input_per_million_usd, 5.0);
        assert!(c
            .resolve_model_price("anthropic", "claude-haiku-4-5-20251001")
            .is_some());
        assert!(c
            .resolve_model_price("x", "claude-opus-4-8-turbo")
            .is_none());
        assert!(c.resolve_model_price("x", "mystery-model").is_none());
        // 1M uncached in, 1M out, 1M cached of 2M in.
        let cost = p.cost_usd(2_000_000, 1_000_000, 1_000_000);
        assert!((cost - (0.5 + 0.1 + 1.0)).abs() < 1e-9);
    }

    #[test]
    fn budgets_validate_rejects_negative() {
        let mut b = BudgetsConfig::default();
        assert!(!b.any());
        assert!(b.validate().is_ok());
        b.per_chat_daily_tokens = -1;
        assert!(b.validate().is_err());
    }
}
