use super::*;

/// Convert a serde_json::Value to a serde_yaml::Value for channel config merging.
pub(crate) fn json_to_yaml_value(v: &serde_json::Value) -> serde_yaml::Value {
    match v {
        serde_json::Value::Null => serde_yaml::Value::Null,
        serde_json::Value::Bool(b) => serde_yaml::Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_yaml::Value::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                serde_yaml::Value::Number(u.into())
            } else if let Some(f) = n.as_f64() {
                serde_yaml::Value::Number(serde_yaml::Number::from(f))
            } else {
                serde_yaml::Value::Null
            }
        }
        serde_json::Value::String(s) => serde_yaml::Value::String(s.clone()),
        serde_json::Value::Array(arr) => {
            serde_yaml::Value::Sequence(arr.iter().map(json_to_yaml_value).collect())
        }
        serde_json::Value::Object(obj) => {
            let mut map = serde_yaml::Mapping::new();
            for (k, v) in obj {
                map.insert(serde_yaml::Value::String(k.clone()), json_to_yaml_value(v));
            }
            serde_yaml::Value::Mapping(map)
        }
    }
}

pub(crate) fn yaml_key_to_json_field(key: &serde_yaml::Value) -> String {
    match key {
        serde_yaml::Value::Null => "null".to_string(),
        serde_yaml::Value::Bool(value) => value.to_string(),
        serde_yaml::Value::Number(value) => value.to_string(),
        serde_yaml::Value::String(value) => value.clone(),
        other => serde_yaml::to_string(other)
            .map(|raw| raw.trim().to_string())
            .unwrap_or_else(|_| "<non-string-key>".to_string()),
    }
}

pub(crate) fn yaml_to_json_value(value: &serde_yaml::Value) -> serde_json::Value {
    match value {
        serde_yaml::Value::Null => serde_json::Value::Null,
        serde_yaml::Value::Bool(value) => serde_json::Value::Bool(*value),
        serde_yaml::Value::Number(value) => {
            if let Some(i) = value.as_i64() {
                serde_json::Value::Number(i.into())
            } else if let Some(u) = value.as_u64() {
                serde_json::Value::Number(u.into())
            } else if let Some(f) = value.as_f64() {
                serde_json::Number::from_f64(f)
                    .map(serde_json::Value::Number)
                    .unwrap_or(serde_json::Value::Null)
            } else {
                serde_json::Value::Null
            }
        }
        serde_yaml::Value::String(value) => serde_json::Value::String(value.clone()),
        serde_yaml::Value::Sequence(items) => {
            serde_json::Value::Array(items.iter().map(yaml_to_json_value).collect())
        }
        serde_yaml::Value::Mapping(map) => {
            let mut json_map = serde_json::Map::with_capacity(map.len());
            for (key, value) in map {
                json_map.insert(yaml_key_to_json_field(key), yaml_to_json_value(value));
            }
            serde_json::Value::Object(json_map)
        }
        serde_yaml::Value::Tagged(tagged) => yaml_to_json_value(&tagged.value),
    }
}

pub(crate) fn config_path_for_save() -> Result<PathBuf, (StatusCode, String)> {
    match Config::resolve_config_path() {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Ok(PathBuf::from("./microclaw.config.yaml")),
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

pub(crate) fn is_sensitive_config_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    if k.is_empty() {
        return false;
    }
    let exact = [
        "api_key",
        "api_keys",
        "openai_api_key",
        "embedding_api_key",
        "shared_tokens",
        "telegram_bot_token",
        "discord_bot_token",
        "bot_token",
        "app_token",
        "token",
        "secret",
        "password",
        "app_secret",
        "clawhub_token",
    ];
    if exact.contains(&k.as_str()) {
        return true;
    }
    k.ends_with("_token")
        || k.ends_with("_secret")
        || k.ends_with("_password")
        || k.ends_with("_api_key")
        || k.ends_with("_api_keys")
}

/// What `GET /api/v1/config` shows in place of a secret.
pub(crate) const SECRET_MASK: &str = "***";

fn is_secret_mask(value: &serde_json::Value) -> bool {
    value.as_str().is_some_and(|s| s.trim() == SECRET_MASK)
}

pub(crate) fn redact_json_secrets(value: &mut serde_json::Value, parent_key: Option<&str>) {
    if parent_key.is_some_and(is_sensitive_config_key) {
        match value {
            serde_json::Value::Array(items) => {
                for item in items {
                    *item = serde_json::Value::String(SECRET_MASK.to_string());
                }
            }
            _ => {
                *value = serde_json::Value::String(SECRET_MASK.to_string());
            }
        }
        return;
    }
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                redact_json_secrets(v, Some(k.as_str()));
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_secrets(item, parent_key);
            }
        }
        _ => {}
    }
}

/// Inverse of [`redact_json_secrets`] for a config update: wherever the
/// request still carries the mask under a secret key, put the stored value
/// back. `stored` is the unredacted counterpart of `request`.
///
/// Returns `false` when the value is a mask with nothing stored behind it; the
/// caller then drops the key, so the mask is never persisted literally.
pub(crate) fn unmask_json_secrets(
    request: &mut serde_json::Value,
    stored: Option<&serde_json::Value>,
    parent_key: Option<&str>,
) -> bool {
    if parent_key.is_some_and(is_sensitive_config_key) {
        if is_secret_mask(request) {
            return match stored {
                Some(value) if !value.is_null() => {
                    *request = value.clone();
                    true
                }
                _ => false,
            };
        }
        if let serde_json::Value::Array(items) = request {
            // Masked entries keep the stored secret at the same position;
            // anything else in the list is a new value.
            let stored_items = stored.and_then(|v| v.as_array());
            let mut restored = Vec::with_capacity(items.len());
            for (index, item) in std::mem::take(items).into_iter().enumerate() {
                if !is_secret_mask(&item) {
                    restored.push(item);
                } else if let Some(original) = stored_items.and_then(|list| list.get(index)) {
                    restored.push(original.clone());
                }
            }
            *items = restored;
        }
        return true;
    }
    match request {
        serde_json::Value::Object(map) => {
            map.retain(|key, value| {
                unmask_json_secrets(value, stored.and_then(|s| s.get(key.as_str())), Some(key))
            });
        }
        serde_json::Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                unmask_json_secrets(item, stored.and_then(|s| s.get(index)), parent_key);
            }
        }
        _ => {}
    }
    true
}

/// For sections the endpoint replaces wholesale: a secret key the request
/// leaves out keeps its stored value instead of being dropped with the rest of
/// the old section. An explicit `null` counts as present and is left alone.
pub(crate) fn keep_absent_secrets(request: &mut serde_json::Value, stored: &serde_json::Value) {
    let (Some(request_map), Some(stored_map)) = (request.as_object_mut(), stored.as_object())
    else {
        return;
    };
    for (key, stored_value) in stored_map {
        if is_sensitive_config_key(key) {
            if !request_map.contains_key(key) && !stored_value.is_null() {
                request_map.insert(key.clone(), stored_value.clone());
            }
        } else if let Some(child) = request_map.get_mut(key) {
            keep_absent_secrets(child, stored_value);
        }
    }
}

/// Keys holding lists of numeric platform IDs (Discord snowflakes, Telegram
/// chat/user ids). Snowflakes do not fit in a JS number, so the API always
/// shows these lists as strings.
pub(crate) fn is_id_list_key(key: &str) -> bool {
    matches!(
        key,
        "allowed_channels"
            | "discord_allowed_channels"
            | "allowed_groups"
            | "allowed_user_ids"
            | "control_chat_ids"
    )
}

/// ID-list keys of a channel whose config struct expects integers. Other
/// channels (Slack, Weixin, ...) use the same key names for textual ids, which
/// must stay strings on disk.
pub(crate) fn numeric_id_list_keys(channel: &str) -> &'static [&'static str] {
    match channel {
        "discord" => &["allowed_channels"],
        "telegram" => &["allowed_groups", "allowed_user_ids"],
        _ => &[],
    }
}

/// Render every integer in an ID list as a string, recursively.
pub(crate) fn stringify_id_lists(value: &mut serde_json::Value, parent_key: Option<&str>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                stringify_id_lists(child, Some(key.as_str()));
            }
        }
        serde_json::Value::Array(items) => {
            let is_id_list = parent_key.is_some_and(is_id_list_key);
            for item in items {
                match item {
                    serde_json::Value::Number(n) if is_id_list && !n.is_f64() => {
                        *item = serde_json::Value::String(n.to_string());
                    }
                    _ => stringify_id_lists(item, parent_key),
                }
            }
        }
        _ => {}
    }
}

/// Normalize an ID list from a request to JSON integers: each entry may be an
/// integer or a string of digits (optionally signed). Integers are what the
/// channel config structs read, and serde_json keeps 64-bit integers exact.
pub(crate) fn parse_id_list(value: &serde_json::Value) -> Result<serde_json::Value, String> {
    let serde_json::Value::Array(items) = value else {
        return Err("expected an array of ids".to_string());
    };
    items
        .iter()
        .map(|item| match item {
            serde_json::Value::Number(n) if !n.is_f64() => Ok(item.clone()),
            serde_json::Value::String(text) => {
                let text = text.trim();
                text.parse::<u64>()
                    .map(serde_json::Value::from)
                    .or_else(|_| text.parse::<i64>().map(serde_json::Value::from))
                    .map_err(|_| format!("invalid id '{text}'"))
            }
            other => Err(format!("invalid id {other}")),
        })
        .collect::<Result<Vec<_>, _>>()
        .map(serde_json::Value::Array)
}

/// Apply [`parse_id_list`] to the given keys anywhere inside `value`.
pub(crate) fn normalize_id_lists(
    value: &mut serde_json::Value,
    keys: &[&str],
) -> Result<(), String> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if keys.contains(&key.as_str()) && child.is_array() {
                    *child = parse_id_list(child).map_err(|e| format!("{key}: {e}"))?;
                } else {
                    normalize_id_lists(child, keys)?;
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                normalize_id_lists(item, keys)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// The config as `GET /api/v1/config` shows it: secrets masked, ID lists as
/// strings.
pub(crate) fn redact_config(config: &Config) -> serde_json::Value {
    let mut value = serde_yaml::to_value(config)
        .map(|yaml| yaml_to_json_value(&yaml))
        .unwrap_or_else(|_| json!({}));
    redact_json_secrets(&mut value, None);
    stringify_id_lists(&mut value, None);
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use crate::web::test_prelude::*;

    #[test]
    fn test_redact_config_recursively_masks_nested_and_flattened_secrets() {
        let mut cfg = test_config_template();
        cfg.clawhub.token = Some("clawhub-secret".to_string());
        cfg.a2a.shared_tokens = vec!["a2a-secret".to_string()];
        cfg.channels.insert(
            "discord".to_string(),
            serde_yaml::to_value(json!({
                "accounts": {
                    "main": {
                        "bot_token": "discord-secret-token"
                    }
                }
            }))
            .unwrap(),
        );
        let redacted = redact_config(&cfg);
        assert_eq!(
            redacted.get("clawhub_token").and_then(|v| v.as_str()),
            Some("***")
        );
        assert_eq!(
            redacted
                .pointer("/channels/discord/accounts/main/bot_token")
                .and_then(|v| v.as_str()),
            Some("***")
        );
        assert_eq!(
            redacted
                .pointer("/a2a/shared_tokens/0")
                .and_then(|v| v.as_str()),
            Some("***")
        );
        assert_eq!(
            redacted.get("max_tokens").and_then(|v| v.as_u64()),
            Some(cfg.max_tokens as u64)
        );
    }

    #[test]
    fn test_redact_config_masks_api_key_pools() {
        let mut cfg = test_config_template();
        cfg.api_keys = vec!["pool-one".to_string(), "pool-two".to_string()];
        cfg.provider_presets.insert(
            "p1".to_string(),
            LlmProviderProfile {
                api_key: Some("preset-key".to_string()),
                api_keys: vec!["preset-pool".to_string()],
                ..Default::default()
            },
        );
        let redacted = redact_config(&cfg);
        assert_eq!(redacted["api_keys"], json!(["***", "***"]));
        assert_eq!(redacted["provider_presets"]["p1"]["api_key"], json!("***"));
        assert_eq!(
            redacted["provider_presets"]["p1"]["api_keys"],
            json!(["***"])
        );
        assert!(!redacted.to_string().contains("pool-"));
    }

    #[test]
    fn test_redact_config_emits_id_lists_as_strings() {
        let mut cfg = test_config_template();
        cfg.discord_allowed_channels = vec![1234567890123456789];
        cfg.allowed_groups = vec![-1001234567890];
        cfg.control_chat_ids = vec![42];
        cfg.channels.insert(
            "discord".to_string(),
            serde_yaml::from_str(concat!(
                "allowed_channels: [1234567890123456789, '9007199254740993']\n",
                "accounts:\n  main:\n    allowed_channels: [18446744073709551615]\n",
            ))
            .unwrap(),
        );
        cfg.channels.insert(
            "telegram".to_string(),
            serde_yaml::from_str("allowed_groups: [-100123]\nallowed_user_ids: [7]\n").unwrap(),
        );
        let redacted = redact_config(&cfg);
        assert_eq!(
            redacted["discord_allowed_channels"],
            json!(["1234567890123456789"])
        );
        assert_eq!(redacted["allowed_groups"], json!(["-1001234567890"]));
        assert_eq!(redacted["control_chat_ids"], json!(["42"]));
        assert_eq!(
            redacted["channels"]["discord"]["allowed_channels"],
            json!(["1234567890123456789", "9007199254740993"])
        );
        assert_eq!(
            redacted["channels"]["discord"]["accounts"]["main"]["allowed_channels"],
            json!(["18446744073709551615"])
        );
        assert_eq!(
            redacted["channels"]["telegram"]["allowed_groups"],
            json!(["-100123"])
        );
        assert_eq!(
            redacted["channels"]["telegram"]["allowed_user_ids"],
            json!(["7"])
        );
        // Ordinary numbers are untouched.
        assert!(redacted["max_tokens"].is_number());
    }

    #[test]
    fn test_unmask_is_the_inverse_of_redact() {
        let stored = json!({
            "api_key": "top",
            "provider_presets": {
                "p1": {"api_key": "k1", "api_keys": ["a", "b"], "provider": "openai"}
            },
            "channels": {"discord": {"accounts": {"main": {"bot_token": "s3cr3t"}}}},
        });
        let mut request = stored.clone();
        redact_json_secrets(&mut request, None);
        assert!(!request.to_string().contains("s3cr3t"));
        assert!(unmask_json_secrets(&mut request, Some(&stored), None));
        assert_eq!(request, stored);

        // Mixed list: masked slots keep their stored value, new values stay,
        // and a mask with nothing behind it disappears.
        let mut request = json!({
            "api_key": "***",
            "provider_presets": {
                "p1": {"api_keys": ["***", "new", "***"]},
                "p2": {"api_key": "***", "api_keys": ["***"]}
            }
        });
        unmask_json_secrets(&mut request, Some(&stored), None);
        assert_eq!(
            request,
            json!({
                "api_key": "top",
                "provider_presets": {
                    "p1": {"api_keys": ["a", "new"]},
                    "p2": {"api_keys": []}
                }
            })
        );
    }

    #[test]
    fn test_keep_absent_secrets_fills_only_missing_secret_keys() {
        let stored = json!({"p1": {"api_key": "k1", "api_keys": ["a"], "provider": "openai"}});
        let mut request = json!({"p1": {"api_key": null}, "p2": {}});
        keep_absent_secrets(&mut request, &stored);
        assert_eq!(
            request,
            json!({"p1": {"api_key": null, "api_keys": ["a"]}, "p2": {}})
        );
    }

    #[test]
    fn test_parse_id_list_accepts_numbers_and_digit_strings() {
        let parsed = parse_id_list(&json!([
            "1234567890123456789",
            5,
            " -100123 ",
            18446744073709551615u64
        ]))
        .unwrap();
        assert_eq!(
            parsed.to_string(),
            "[1234567890123456789,5,-100123,18446744073709551615]"
        );
        assert!(parse_id_list(&json!(["12a"])).is_err());
        assert!(parse_id_list(&json!([1.5])).is_err());
        assert!(parse_id_list(&json!("1,2")).is_err());
    }

    #[test]
    fn test_redact_config_handles_non_string_yaml_mapping_keys() {
        let mut cfg = test_config_template();
        let mut inner = serde_yaml::Mapping::new();
        inner.insert(
            serde_yaml::Value::String("bot_token".to_string()),
            serde_yaml::Value::String("discord-secret-token".to_string()),
        );

        let mut outer = serde_yaml::Mapping::new();
        outer.insert(
            serde_yaml::Value::Number(42_i64.into()),
            serde_yaml::Value::Mapping(inner),
        );

        cfg.channels
            .insert("discord".to_string(), serde_yaml::Value::Mapping(outer));

        let redacted = redact_config(&cfg);
        assert_eq!(
            redacted
                .pointer("/channels/discord/42/bot_token")
                .and_then(|v| v.as_str()),
            Some("***")
        );
    }
}
