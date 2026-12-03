//! Config format version and key validation.
//!
//! A 1.0 config carries a top-level `version: 1`; a file without it is a
//! 0.31-style config and is read the same way. In both cases a key this
//! version does not know is an error, never a silent no-op:
//!
//! - a key that existed in 0.31 and was removed or renamed gets a targeted
//!   message with its replacement ([`REMOVED_KEYS`]);
//! - any other unknown key, top-level or nested, is named with its location
//!   and the closest valid key.
//!
//! The 0.31 flat channel keys ([`MOVED_KEYS`]) are the one difference
//! between the two: a file without `version` still loads them (so
//! `microclaw upgrade --migrate` can rewrite it), a `version: 1` file that
//! has one is refused with the replacement named.
//!
//! Channel sections (`channels.<name>.*`) are owned by the channel adapters
//! and validated there; this module only knows the handful of removed keys
//! inside them.

use super::core::{known_top_level_config_keys, suggest_closest};
use super::Config;

/// Config format this version writes.
pub const CONFIG_VERSION_CURRENT: u64 = 1;

/// Section of the upgrade guide that explains config key changes.
pub const CONFIG_KEYS_DOC_URL: &str = "https://microclaw.org/docs/upgrade-1.0#config-keys";

/// What is wrong with one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigKeyIssueKind {
    /// Existed in 0.31, removed in 1.0 without a direct replacement key.
    Removed,
    /// Existed in 0.31 under this name; 1.0 uses another key.
    Renamed,
    /// Never a valid key (typo, or from a newer version).
    Unknown,
    /// The `version` value itself is not supported.
    UnsupportedVersion,
}

/// One key this version does not accept, with the fix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigKeyIssue {
    /// Dotted path of the key, for example `channels.web.auth_token`.
    pub path: String,
    pub kind: ConfigKeyIssueKind,
    /// Key to use instead, when there is one.
    pub replacement: Option<String>,
    /// What to do about it, as a sentence.
    pub fix: String,
    /// Whether `microclaw upgrade --migrate` rewrites it mechanically.
    pub auto_fixable: bool,
}

impl ConfigKeyIssue {
    /// `key` and where it sits, for example "`auth_token` in `channels.web`".
    pub fn location(&self) -> String {
        match self.path.rsplit_once('.') {
            Some((parent, key)) => format!("`{key}` in `{parent}`"),
            None => format!("`{}` (top level)", self.path),
        }
    }

    /// One-line description: what, where, and the fix.
    pub fn message(&self) -> String {
        let what = match self.kind {
            ConfigKeyIssueKind::Removed => "removed key",
            ConfigKeyIssueKind::Renamed => "renamed key",
            ConfigKeyIssueKind::Unknown => "unknown key",
            ConfigKeyIssueKind::UnsupportedVersion => "unsupported",
        };
        format!("{what} {}: {}", self.location(), self.fix)
    }
}

/// A key that existed in an earlier release and is gone now.
pub struct RemovedKey {
    /// Dotted path; a `*` segment matches any one key.
    pub path: &'static str,
    /// Replacement key, when the value simply moves.
    pub replacement: Option<&'static str>,
    pub fix: &'static str,
    pub auto_fixable: bool,
}

/// Every config key removed or renamed since 0.31.0 (1.0, and the legacy
/// proactive loops in 1.3). The upgrade guide lists the same keys; `upgrade --dry-run` reports them from this table.
pub const REMOVED_KEYS: &[RemovedKey] = &[
    RemovedKey {
        path: "timezone",
        replacement: Some("override_timezone"),
        fix: "renamed to `override_timezone` (0.31 read `timezone` but ignored it and used the \
              system timezone; set `override_timezone` to pin one, or delete the line)",
        auto_fixable: true,
    },
    RemovedKey {
        path: "web_auth_token",
        replacement: None,
        fix: "removed (it has been ignored since operator passwords were introduced); delete the \
              line, set a password with `microclaw web password <new>` and create API keys in \
              the Web console for scripts",
        auto_fixable: true,
    },
    RemovedKey {
        path: "channels.web.auth_token",
        replacement: None,
        fix: "removed (ignored since operator passwords were introduced); delete the line, set a \
              password with `microclaw web password <new>` and create API keys for scripts",
        auto_fixable: true,
    },
    RemovedKey {
        path: "interjection",
        replacement: None,
        fix: "removed in 1.3 (the 1.2 proactive loop replaces it): delete the section and set \
              `proactive.enabled: true` and `proactive.group_interjection: true` instead",
        auto_fixable: false,
    },
    RemovedKey {
        path: "idle_checkin",
        replacement: None,
        fix: "removed in 1.3 (the 1.2 proactive loop replaces it): delete the section and set \
              `proactive.enabled: true` and `proactive.idle_checkin_hours: <hours>` instead",
        auto_fixable: false,
    },
    RemovedKey {
        path: "subagents.run_timeout_secs",
        replacement: None,
        fix: "removed in 1.4: sub-agent runs have no wall-clock limit; delete the line \
              (`subagents.stall_timeout_secs`, default 600, alerts on and stops runs that make \
              no progress)",
        auto_fixable: true,
    },
    RemovedKey {
        path: "subagents.max_tokens_per_run",
        replacement: None,
        fix: "removed in 1.4: sub-agent runs have no default token cap; delete the line (the \
              watchdog `alerts.*` reports fast token burn; `budgets.*` set hard limits)",
        auto_fixable: true,
    },
    RemovedKey {
        path: "subagents.max_children_per_run",
        replacement: None,
        fix: "removed in 1.4: delete the line; `subagents.max_active_per_chat` bounds active \
              runs per chat",
        auto_fixable: true,
    },
    RemovedKey {
        path: "subagents.orchestrate_max_workers",
        replacement: None,
        fix: "removed in 1.4: delete the line; `subagents.max_active_per_chat` bounds the \
              workers of one `subagents_orchestrate` call",
        auto_fixable: true,
    },
];

/// A 0.31 top-level key whose value moved into a nested section.
pub struct MovedKey {
    /// Top-level key in a 0.31 file.
    pub path: &'static str,
    /// Where the value lives in 1.0.
    pub replacement: &'static str,
    pub fix: &'static str,
}

/// The 0.31 flat channel keys and the old name of `provider_presets`. A file
/// without `version` (0.31-style) still loads them, so that
/// `microclaw upgrade --migrate` can rewrite it; a `version: 1` file that
/// has one is refused with the replacement named. Channel-level
/// `llm_provider` (now `provider_preset`) follows the same rule and is
/// found by [`moved_key_issues`].
pub const MOVED_KEYS: &[MovedKey] = &[
    MovedKey {
        path: "telegram_bot_token",
        replacement: "channels.telegram.bot_token",
        fix: "moved to `channels.telegram.bot_token`",
    },
    MovedKey {
        path: "bot_username",
        replacement: "channels.<name>.bot_username",
        fix: "moved to `channels.<name>.bot_username` (one per channel; it was the default for \
              every channel)",
    },
    MovedKey {
        path: "allowed_groups",
        replacement: "channels.telegram.allowed_groups",
        fix: "moved to `channels.telegram.allowed_groups`",
    },
    MovedKey {
        path: "discord_bot_token",
        replacement: "channels.discord.bot_token",
        fix: "moved to `channels.discord.bot_token`",
    },
    MovedKey {
        path: "discord_allowed_channels",
        replacement: "channels.discord.allowed_channels",
        fix: "moved to `channels.discord.allowed_channels`",
    },
    MovedKey {
        path: "discord_no_mention",
        replacement: "channels.discord.no_mention",
        fix: "moved to `channels.discord.no_mention`",
    },
    MovedKey {
        path: "llm_providers",
        replacement: "provider_presets",
        fix: "renamed to `provider_presets`",
    },
];

/// Whether `name` is a 0.31 top-level key that moved (see [`MOVED_KEYS`]).
pub fn is_moved_top_level_key(name: &str) -> bool {
    MOVED_KEYS.iter().any(|moved| moved.path == name)
}

/// Every moved 0.31 key present in a raw config, whatever its `version`:
/// the flat channel keys, `llm_providers`, and `llm_provider` inside a
/// channel or channel account (now `provider_preset`). All of them are
/// rewritten by `microclaw upgrade --migrate`.
pub fn moved_key_issues(raw: &serde_yaml::Value) -> Vec<ConfigKeyIssue> {
    let mut issues = Vec::new();
    for moved in MOVED_KEYS {
        if lookup(raw, &[moved.path]).is_some() {
            issues.push(ConfigKeyIssue {
                path: moved.path.to_string(),
                kind: ConfigKeyIssueKind::Renamed,
                replacement: Some(moved.replacement.to_string()),
                fix: moved.fix.to_string(),
                auto_fixable: true,
            });
        }
    }
    let mut channel_level = |prefix: String, section: &serde_yaml::Value| {
        if lookup(section, &["llm_provider"]).is_some() {
            issues.push(ConfigKeyIssue {
                path: format!("{prefix}.llm_provider"),
                kind: ConfigKeyIssueKind::Renamed,
                replacement: Some(format!("{prefix}.provider_preset")),
                fix: "renamed to `provider_preset`".to_string(),
                auto_fixable: true,
            });
        }
    };
    if let Some(channels) = lookup(raw, &["channels"]).and_then(serde_yaml::Value::as_mapping) {
        for (name, channel) in channels {
            let Some(name) = name.as_str() else { continue };
            channel_level(format!("channels.{name}"), channel);
            if let Some(accounts) = lookup(channel, &["accounts"]).and_then(|v| v.as_mapping()) {
                for (account, cfg) in accounts {
                    if let Some(account) = account.as_str() {
                        channel_level(format!("channels.{name}.accounts.{account}"), cfg);
                    }
                }
            }
        }
    }
    issues
}

fn key(name: &str) -> serde_yaml::Value {
    serde_yaml::Value::String(name.to_string())
}

fn lookup<'a>(value: &'a serde_yaml::Value, path: &[&str]) -> Option<&'a serde_yaml::Value> {
    let mut current = value;
    for segment in path {
        current = match current {
            serde_yaml::Value::Mapping(map) => map.get(key(segment))?,
            serde_yaml::Value::Sequence(items) => items.get(segment.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

fn mapping_keys(value: Option<&serde_yaml::Value>) -> Vec<String> {
    value
        .and_then(serde_yaml::Value::as_mapping)
        .map(|map| {
            map.keys()
                .filter_map(|k| k.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// The `version` of a raw config: `Ok(None)` for a 0.31-style file.
pub fn config_file_version(raw: &serde_yaml::Value) -> Result<Option<u64>, ConfigKeyIssue> {
    let Some(value) = raw.as_mapping().and_then(|map| map.get(key("version"))) else {
        return Ok(None);
    };
    let unsupported = |fix: String| ConfigKeyIssue {
        path: "version".to_string(),
        kind: ConfigKeyIssueKind::UnsupportedVersion,
        replacement: None,
        fix,
        auto_fixable: false,
    };
    match value.as_u64() {
        Some(version) if version == CONFIG_VERSION_CURRENT => Ok(Some(version)),
        Some(version) if version > CONFIG_VERSION_CURRENT => Err(unsupported(format!(
            "config format {version} is newer than this MicroClaw understands (it reads format \
             {CONFIG_VERSION_CURRENT}); upgrade MicroClaw or use the config that matches this version"
        ))),
        _ => Err(unsupported(format!(
            "`version` must be {CONFIG_VERSION_CURRENT} (or absent for a 0.31-style file)"
        ))),
    }
}

fn removed_key_issues(raw: &serde_yaml::Value) -> Vec<ConfigKeyIssue> {
    let mut issues = Vec::new();
    for removed in REMOVED_KEYS {
        let segments: Vec<&str> = removed.path.split('.').collect();
        if lookup(raw, &segments).is_some() {
            issues.push(ConfigKeyIssue {
                path: removed.path.to_string(),
                kind: if removed.replacement.is_some() {
                    ConfigKeyIssueKind::Renamed
                } else {
                    ConfigKeyIssueKind::Removed
                },
                replacement: removed.replacement.map(str::to_string),
                fix: removed.fix.to_string(),
                auto_fixable: removed.auto_fixable,
            });
        }
    }
    // 0.31 let a channel's `model` hold a provider-preset alias and rewrote
    // it in memory. 1.0 reads `model` as a model name only.
    let presets: Vec<String> = ["provider_presets", "llm_providers"]
        .iter()
        .flat_map(|section| mapping_keys(lookup(raw, &[section])))
        .map(|alias| alias.trim().to_ascii_lowercase())
        .collect();
    if let Some(channels) = lookup(raw, &["channels"]).and_then(serde_yaml::Value::as_mapping) {
        for (name, channel) in channels {
            let Some(name) = name.as_str() else { continue };
            preset_alias_issues(&format!("channels.{name}"), channel, &presets, &mut issues);
            if let Some(accounts) = lookup(channel, &["accounts"]).and_then(|v| v.as_mapping()) {
                for (account, cfg) in accounts {
                    let Some(account) = account.as_str() else {
                        continue;
                    };
                    preset_alias_issues(
                        &format!("channels.{name}.accounts.{account}"),
                        cfg,
                        &presets,
                        &mut issues,
                    );
                }
            }
        }
    }
    issues
}

fn preset_alias_issues(
    prefix: &str,
    channel: &serde_yaml::Value,
    presets: &[String],
    issues: &mut Vec<ConfigKeyIssue>,
) {
    let Some(map) = channel.as_mapping() else {
        return;
    };
    if map.contains_key(key("provider_preset")) || map.contains_key(key("llm_provider")) {
        return;
    }
    let Some(model) = map.get(key("model")).and_then(|v| v.as_str()) else {
        return;
    };
    let alias = model.trim().to_ascii_lowercase();
    if !alias.is_empty() && presets.contains(&alias) {
        issues.push(ConfigKeyIssue {
            path: format!("{prefix}.model"),
            kind: ConfigKeyIssueKind::Renamed,
            replacement: Some(format!("{prefix}.provider_preset")),
            fix: format!(
                "`model: {model}` names a provider preset; 1.0 reads `model` as a model name \
                 only. Write `provider_preset: {alias}` instead"
            ),
            auto_fixable: true,
        });
    }
}

fn unknown_issue(path: String, candidates: &[String]) -> ConfigKeyIssue {
    let name = path.rsplit('.').next().unwrap_or(&path).to_string();
    let suggestion = suggest_closest(&name, candidates);
    let fix = match &suggestion {
        Some(best) => format!("not a config key — did you mean `{best}`?"),
        None if candidates.is_empty() => "not a config key; remove it".to_string(),
        None => {
            let mut shown: Vec<&str> = candidates.iter().map(String::as_str).take(8).collect();
            shown.sort_unstable();
            format!(
                "not a config key; remove it (keys here include: {})",
                shown.join(", ")
            )
        }
    };
    ConfigKeyIssue {
        path,
        kind: ConfigKeyIssueKind::Unknown,
        replacement: suggestion,
        fix,
        auto_fixable: false,
    }
}

/// Every key in a raw config that this version does not accept: removed and
/// renamed 0.31 keys first, then unknown keys (top-level and nested), each
/// with its location and fix. Empty when the file is clean.
pub fn config_key_issues(raw: &serde_yaml::Value) -> Vec<ConfigKeyIssue> {
    let mut issues = Vec::new();
    if let Err(issue) = config_file_version(raw) {
        issues.push(issue);
    }
    issues.extend(removed_key_issues(raw));
    // The moved keys are refused only in a file that says it is a 1.0
    // config; a 0.31-style file keeps loading them until it is migrated.
    if matches!(config_file_version(raw), Ok(Some(_))) {
        issues.extend(moved_key_issues(raw));
    }
    let Some(map) = raw.as_mapping() else {
        return issues;
    };
    let already: Vec<String> = issues.iter().map(|i| i.path.clone()).collect();

    // Top level: serde cannot report these (a flattened section swallows
    // them), so compare against the keys a `Config` serializes.
    if let Some(known) = known_top_level_config_keys() {
        let candidates: Vec<String> = known.iter().cloned().collect();
        for name in map.keys().filter_map(|k| k.as_str()) {
            if !known.contains(name)
                && !already.iter().any(|p| p == name)
                && !is_moved_top_level_key(name)
            {
                issues.push(unknown_issue(name.to_string(), &candidates));
            }
        }
    }

    // Nested: let serde tell us which keys no struct consumed. Free-form
    // sections (`channels`, maps, raw YAML values) consume everything, so
    // they are never reported from here.
    let mut ignored: Vec<String> = Vec::new();
    let parsed: Result<Config, _> = serde_ignored::deserialize(raw.clone(), |path| {
        ignored.push(path.to_string());
    });
    let Ok(parsed) = parsed else {
        // A type error is reported by the normal load path with line/column.
        return issues;
    };
    let parsed_value = serde_yaml::to_value(&parsed).ok();
    let default_value = serde_yaml::from_str::<Config>("{}")
        .ok()
        .and_then(|config| serde_yaml::to_value(&config).ok());
    for path in ignored {
        if !path.contains('.') || already.contains(&path) {
            continue;
        }
        let segments: Vec<&str> = path.split('.').collect();
        let parent = &segments[..segments.len() - 1];
        let mut candidates = mapping_keys(default_value.as_ref().and_then(|v| lookup(v, parent)));
        for name in mapping_keys(parsed_value.as_ref().and_then(|v| lookup(v, parent))) {
            if !candidates.contains(&name) {
                candidates.push(name);
            }
        }
        issues.push(unknown_issue(path, &candidates));
    }
    issues
}

/// Error text for a config that has unaccepted keys, or `None` when clean.
pub fn config_key_error(path_str: &str, raw: &serde_yaml::Value) -> Option<String> {
    let issues = config_key_issues(raw);
    if issues.is_empty() {
        return None;
    }
    let mut text = format!(
        "{path_str} has {} key(s) this version does not accept:\n",
        issues.len()
    );
    for issue in &issues {
        text.push_str(&format!("  - {}\n", issue.message()));
    }
    text.push_str(&format!(
        "\n  Run `microclaw upgrade --dry-run` to see everything an upgrade from 0.31 needs, and \
         `microclaw upgrade --migrate` to apply the mechanical fixes.\n  Guide: {CONFIG_KEYS_DOC_URL}"
    ));
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issues(yaml: &str) -> Vec<ConfigKeyIssue> {
        config_key_issues(&serde_yaml::from_str(yaml).unwrap())
    }

    #[test]
    fn clean_configs_with_and_without_version_have_no_issues() {
        for yaml in [
            "api_key: k\nmodel: m\n",
            "version: 1\napi_key: k\noverride_timezone: UTC\n",
            "version: 1\nchannels:\n  web:\n    enabled: true\n    anything_the_adapter_reads: 1\n",
            "provider_presets:\n  fast:\n    provider: openai\n    api_key: k\n    models: [a]\n",
        ] {
            assert_eq!(issues(yaml), vec![], "{yaml}");
        }
    }

    #[test]
    fn unknown_top_level_key_names_the_closest_key() {
        let found = issues("max_tool_iterationz: 5\n");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, ConfigKeyIssueKind::Unknown);
        assert_eq!(found[0].path, "max_tool_iterationz");
        assert_eq!(found[0].replacement.as_deref(), Some("max_tool_iterations"));
        let message = found[0].message();
        assert!(
            message.contains("`max_tool_iterationz` (top level)"),
            "{message}"
        );
        assert!(
            message.contains("did you mean `max_tool_iterations`"),
            "{message}"
        );
    }

    #[test]
    fn unknown_nested_key_names_its_location_and_the_closest_key() {
        let found = issues("sandbox:\n  no_network: true\n  no_netwrk: true\n");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, "sandbox.no_netwrk");
        assert_eq!(found[0].replacement.as_deref(), Some("no_network"));
        let message = found[0].message();
        assert!(message.contains("`no_netwrk` in `sandbox`"), "{message}");
        assert!(message.contains("did you mean `no_network`"), "{message}");
    }

    #[test]
    fn unknown_key_without_a_close_match_lists_valid_keys() {
        let found = issues("sandbox:\n  zzzzzzzz: 1\n");
        assert_eq!(found.len(), 1);
        assert!(found[0].replacement.is_none());
        assert!(
            found[0].fix.contains("keys here include"),
            "{}",
            found[0].fix
        );
    }

    #[test]
    fn legacy_proactive_loops_are_removed_keys() {
        let found = issues("interjection:\n  enabled: true\nidle_checkin:\n  enabled: true\n");
        assert_eq!(found.len(), 2, "{found:?}");
        for issue in &found {
            assert_eq!(issue.kind, ConfigKeyIssueKind::Removed);
            assert!(!issue.auto_fixable);
            assert!(
                issue.fix.contains("proactive.enabled: true"),
                "{}",
                issue.fix
            );
        }
    }

    #[test]
    fn removed_subagent_caps_are_load_errors() {
        let found = issues(
            "subagents:\n  run_timeout_secs: 900\n  max_tokens_per_run: 1\n  max_children_per_run: 2\n  orchestrate_max_workers: 3\n",
        );
        assert_eq!(found.len(), 4, "{found:?}");
        for issue in &found {
            assert_eq!(issue.kind, ConfigKeyIssueKind::Removed);
            assert!(issue.auto_fixable);
            assert!(issue.fix.contains("removed in 1.4"), "{}", issue.fix);
        }
    }

    #[test]
    fn removed_and_renamed_031_keys_get_their_replacement() {
        let found = issues(
            "timezone: Asia/Shanghai\nweb_auth_token: secret\nchannels:\n  web:\n    auth_token: x\n",
        );
        let by_path = |path: &str| found.iter().find(|i| i.path == path).unwrap().clone();
        assert_eq!(found.len(), 3, "{found:?}");
        let tz = by_path("timezone");
        assert_eq!(tz.kind, ConfigKeyIssueKind::Renamed);
        assert_eq!(tz.replacement.as_deref(), Some("override_timezone"));
        assert!(tz
            .message()
            .starts_with("renamed key `timezone` (top level)"));
        let token = by_path("web_auth_token");
        assert_eq!(token.kind, ConfigKeyIssueKind::Removed);
        assert!(token.fix.contains("microclaw web password"));
        let nested = by_path("channels.web.auth_token");
        assert!(nested.message().contains("`auth_token` in `channels.web`"));
        assert!(found.iter().all(|i| i.auto_fixable));
    }

    #[test]
    fn flat_031_channel_keys_are_refused_only_in_a_version_1_file() {
        let flat = "telegram_bot_token: tg\nbot_username: b\nallowed_groups: [1]\ndiscord_bot_token: d\ndiscord_allowed_channels: [2]\ndiscord_no_mention: true\nllm_providers:\n  fast:\n    provider: openai\nchannels:\n  slack:\n    llm_provider: fast\n";
        // 0.31-style file: accepted, so `upgrade --migrate` can rewrite it.
        assert!(issues(flat).is_empty(), "{:?}", issues(flat));

        let found = issues(&format!("version: 1\n{flat}"));
        let by_path = |path: &str| found.iter().find(|i| i.path == path).unwrap().clone();
        assert_eq!(found.len(), 8, "{found:?}");
        for (path, replacement) in [
            ("telegram_bot_token", "channels.telegram.bot_token"),
            ("allowed_groups", "channels.telegram.allowed_groups"),
            ("discord_bot_token", "channels.discord.bot_token"),
            (
                "discord_allowed_channels",
                "channels.discord.allowed_channels",
            ),
            ("discord_no_mention", "channels.discord.no_mention"),
            ("bot_username", "channels.<name>.bot_username"),
            ("llm_providers", "provider_presets"),
            (
                "channels.slack.llm_provider",
                "channels.slack.provider_preset",
            ),
        ] {
            let issue = by_path(path);
            assert_eq!(issue.replacement.as_deref(), Some(replacement), "{path}");
            let named = replacement.rsplit('.').next().unwrap();
            assert!(issue.message().contains(named), "{}", issue.message());
            assert!(issue.auto_fixable);
        }
    }

    #[test]
    fn a_version_1_file_with_a_flat_key_fails_to_load_and_a_031_file_still_runs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("microclaw.config.yaml");
        std::fs::write(
            &path,
            "version: 1\nllm_provider: anthropic\napi_key: k\ntelegram_bot_token: tg\n",
        )
        .unwrap();
        let err = crate::engine::config::Config::load_from_path(&path)
            .expect_err("refused")
            .to_string();
        assert!(err.contains("telegram_bot_token"), "{err}");
        assert!(err.contains("channels.telegram.bot_token"), "{err}");

        // The same keys without `version`: Telegram runs from them, as in 0.31.
        std::fs::write(
            &path,
            "llm_provider: anthropic\napi_key: k\ntelegram_bot_token: tg\nbot_username: b\n",
        )
        .unwrap();
        let cfg = crate::engine::config::Config::load_from_path(&path).expect("0.31 file loads");
        assert!(cfg.channel_enabled("telegram"));
    }

    #[test]
    fn channel_model_holding_a_preset_alias_is_reported() {
        let found = issues(
            "provider_presets:\n  Fast:\n    provider: openai\nchannels:\n  telegram:\n    model: fast\n    accounts:\n      a:\n        model: gpt-x\n      b:\n        model: FAST\n",
        );
        let paths: Vec<&str> = found.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "channels.telegram.model",
                "channels.telegram.accounts.b.model"
            ]
        );
        assert!(found[0].fix.contains("provider_preset: fast"));
    }

    #[test]
    fn version_must_be_supported() {
        assert_eq!(
            config_file_version(&serde_yaml::from_str("api_key: k").unwrap()),
            Ok(None)
        );
        assert_eq!(
            config_file_version(&serde_yaml::from_str("version: 1").unwrap()),
            Ok(Some(1))
        );
        for yaml in ["version: 2\n", "version: 0\n", "version: one\n"] {
            let found = issues(yaml);
            assert_eq!(found.len(), 1, "{yaml}");
            assert_eq!(found[0].kind, ConfigKeyIssueKind::UnsupportedVersion);
        }
        assert!(issues("version: 2\n")[0].fix.contains("newer"));
    }

    #[test]
    fn error_text_lists_every_issue_and_points_at_the_tooling() {
        let raw = serde_yaml::from_str("timezone: UTC\nmodle: x\n").unwrap();
        let text = config_key_error("cfg.yaml", &raw).unwrap();
        assert!(text.starts_with("cfg.yaml has 2 key(s)"), "{text}");
        assert!(text.contains("override_timezone"));
        assert!(text.contains("did you mean `model`"));
        assert!(text.contains("microclaw upgrade --dry-run"));
        assert!(text.contains(CONFIG_KEYS_DOC_URL));
        assert!(
            config_key_error("cfg.yaml", &serde_yaml::from_str("api_key: k").unwrap()).is_none()
        );
    }
}
