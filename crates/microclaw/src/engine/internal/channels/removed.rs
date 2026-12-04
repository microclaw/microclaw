//! Channels that no longer exist, and the error a config that still names
//! one gets at load.

/// Channels removed in 1.0.0, 1.1.1 and 1.8.0, and what replaces them.
pub const REMOVED_CHANNELS: &[&str] = &[
    "dingtalk", "qq", "whatsapp", "signal", "nostr", "email", "imessage", "matrix", "weixin",
    "irc", "feishu",
];

pub const MIGRATION_DOC: &str =
    "https://microclaw.org/docs/channel-setup-webhook#migrating-from-the-removed-channels";

/// The error shown for a config that still has a removed channel section.
pub fn removed_channel_message(name: &str) -> String {
    match name {
        "imessage" => format!(
            "channels.imessage: the iMessage channel was removed in MicroClaw 1.0.0 and has no \
             replacement in the Server. Delete the section, or drive `osascript` from a small \
             bridge behind the generic `webhook` channel. See {MIGRATION_DOC}"
        ),
        "matrix" => format!(
            "channels.matrix: the Matrix channel was removed in MicroClaw 0.28.0. Delete the \
             section, or put a bridge behind the generic `webhook` channel. See {MIGRATION_DOC}"
        ),
        "weixin" => format!(
            "channels.weixin: the Weixin (WeChat) channel was removed in MicroClaw 1.1.1. Move it \
             to the generic `webhook` channel (`channels.webhook.accounts.weixin`) with a small \
             bridge that talks to the Weixin iLink bot API and forwards messages both ways. \
             See {MIGRATION_DOC}"
        ),
        "irc" => format!(
            "channels.irc: the IRC channel was removed in MicroClaw 1.1.1. Move it to the \
             generic `webhook` channel (`channels.webhook.accounts.irc`) with a small bridge \
             that joins your IRC server and channels and forwards messages both ways. \
             See {MIGRATION_DOC}"
        ),
        "feishu" => format!(
            "channels.feishu: the Feishu / Lark channel was removed in MicroClaw 1.8.0. Move it \
             to the generic `webhook` channel (`channels.webhook.accounts.feishu`) with a small \
             bridge that receives Feishu events and sends replies through the Feishu Open API. \
             `microclaw upgrade --dry-run` prints the account to add. See {MIGRATION_DOC}"
        ),
        other => format!(
            "channels.{other}: this channel was removed in MicroClaw 1.0.0. It never talked to \
             the platform itself; move it to the generic `webhook` channel \
             (`channels.webhook.accounts.{other}`). See {MIGRATION_DOC}"
        ),
    }
}

/// `Err` when the config still configures a channel that no longer exists.
pub fn check_removed_channels<'a>(
    configured: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    let mut errors: Vec<String> = configured
        .into_iter()
        .filter(|name| REMOVED_CHANNELS.contains(name))
        .map(removed_channel_message)
        .collect();
    if errors.is_empty() {
        return Ok(());
    }
    errors.sort();
    Err(errors.join("\n"))
}

#[cfg(test)]
mod tests {
    use crate::engine::config::Config;

    #[test]
    fn a_config_file_with_a_removed_channel_fails_at_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("microclaw.config.yaml");
        std::fs::write(
            &path,
            "llm_provider: anthropic\napi_key: k\nchannels:\n  web:\n    enabled: true\n  dingtalk:\n    robot_webhook_url: https://example.invalid/hook\n",
        )
        .unwrap();
        let err = Config::load_from_path(&path)
            .expect_err("must fail")
            .to_string();
        assert!(err.contains("channels.dingtalk"), "{err}");
        assert!(err.contains("generic `webhook` channel"), "{err}");
        assert!(err.contains("channels.webhook.accounts.dingtalk"), "{err}");
        assert!(err.contains(super::MIGRATION_DOC), "{err}");

        // The same file without the removed section loads.
        std::fs::write(
            &path,
            "llm_provider: anthropic\napi_key: k\nchannels:\n  web:\n    enabled: true\n  webhook:\n    accounts:\n      dingtalk:\n        token: t\n        outbound_url: http://127.0.0.1:9/out\n",
        )
        .unwrap();
        let cfg = Config::load_from_path(&path).expect("loads");
        assert!(cfg.channel_enabled("webhook"));
    }

    #[test]
    fn a_config_file_with_the_weixin_irc_or_feishu_channel_fails_at_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("microclaw.config.yaml");
        for (name, version, section) in [
            (
                "feishu",
                "1.8.0",
                "  feishu:\n    enabled: true\n    app_id: cli_x\n    app_secret: s\n    domain: lark\n",
            ),
            (
                "weixin",
                "1.1.1",
                "  weixin:\n    enabled: true\n    webhook_token: t\n    accounts:\n      main:\n        allowed_user_ids: \"alice@im.wechat\"\n",
            ),
            (
                "irc",
                "1.1.1",
                "  irc:\n    enabled: true\n    experimental: true\n    server: irc.example.invalid\n    nick: claw\n    channels: \"#general\"\n",
            ),
        ] {
            std::fs::write(
                &path,
                format!("version: 1\nllm_provider: anthropic\napi_key: k\nchannels:\n  web:\n    enabled: true\n{section}"),
            )
            .unwrap();
            let err = Config::load_from_path(&path)
                .expect_err("must fail")
                .to_string();
            assert!(err.contains(&format!("channels.{name}:")), "{err}");
            assert!(
                err.contains(&format!("removed in MicroClaw {version}")),
                "{err}"
            );
            assert!(
                err.contains(&format!("channels.webhook.accounts.{name}")),
                "{err}"
            );
            assert!(err.contains(super::MIGRATION_DOC), "{err}");
        }
    }
}
