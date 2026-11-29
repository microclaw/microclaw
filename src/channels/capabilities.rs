//! Channel declarations: name, support tier and capability set.
//!
//! This table is the single source of truth. Each adapter returns its entry
//! from `ChannelAdapter::capabilities`, the registry reads tier and name from
//! it, and `scripts/generate_docs_artifacts.mjs` parses this file to publish
//! the capability matrix (`docs/generated/channel-capabilities.md`). Keep
//! every declaration a plain literal in the shape used below so the
//! generator can read it; `node scripts/generate_docs_artifacts.mjs --check`
//! fails in CI when the published matrix is stale.

use microclaw::engine::channel_adapter::ChannelCapabilities;

/// How much the project stands behind a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportTier {
    /// Covered by the contract tests and the 1.x compatibility promise.
    Supported,
    /// Works, but may change or be removed in a minor release. Has to be
    /// opted into with `experimental: true` in the channel's config section.
    Experimental,
}

impl SupportTier {
    pub fn as_str(self) -> &'static str {
        match self {
            SupportTier::Supported => "supported",
            SupportTier::Experimental => "experimental",
        }
    }
}

/// One channel's static declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelDeclaration {
    /// Config section under `channels:` and the base channel name.
    pub name: &'static str,
    pub label: &'static str,
    pub tier: SupportTier,
    /// Cargo feature that compiles the channel in (`None` = always built).
    pub feature: Option<&'static str>,
    pub capabilities: ChannelCapabilities,
    /// Why a capability is missing, or how it is provided. Published under
    /// the matrix.
    pub notes: &'static [&'static str],
}

pub const TELEGRAM: ChannelDeclaration = ChannelDeclaration {
    name: "telegram",
    label: "Telegram",
    tier: SupportTier::Supported,
    feature: Some("channel-telegram"),
    capabilities: ChannelCapabilities {
        edit_message: true,
        buttons: true,
        send_file: true,
        threads: true,
        reply_quote: true,
        typing_indicator: true,
        pin: true,
        idempotent_send: false,
        max_text_len: Some(4096),
    },
    notes: &[
        "Threads are forum topics; `topic_routing` gives each topic its own session.",
        "The Bot API has no idempotency key for `sendMessage`.",
    ],
};

pub const DISCORD: ChannelDeclaration = ChannelDeclaration {
    name: "discord",
    label: "Discord",
    tier: SupportTier::Supported,
    feature: Some("channel-discord"),
    capabilities: ChannelCapabilities {
        edit_message: true,
        buttons: true,
        send_file: true,
        threads: false,
        reply_quote: true,
        typing_indicator: true,
        pin: false,
        idempotent_send: false,
        max_text_len: Some(2000),
    },
    notes: &[
        "A Discord thread is its own channel id, so it is already a separate chat; there is no in-channel thread routing.",
        "Pinning and nonce-based idempotent sends exist in the Discord API but are not implemented.",
    ],
};

pub const SLACK: ChannelDeclaration = ChannelDeclaration {
    name: "slack",
    label: "Slack",
    tier: SupportTier::Supported,
    feature: Some("channel-slack"),
    capabilities: ChannelCapabilities {
        edit_message: true,
        buttons: true,
        send_file: true,
        threads: true,
        reply_quote: false,
        typing_indicator: false,
        pin: false,
        idempotent_send: false,
        max_text_len: Some(4000),
    },
    notes: &[
        "Slack has no typing indicator for bot users over the Web API.",
        "Slack has no reply-to-message outside threads, so there is no quote to forward.",
    ],
};

pub const FEISHU: ChannelDeclaration = ChannelDeclaration {
    name: "feishu",
    label: "Feishu / Lark",
    tier: SupportTier::Supported,
    feature: Some("channel-feishu"),
    capabilities: ChannelCapabilities {
        edit_message: true,
        buttons: true,
        send_file: true,
        threads: true,
        reply_quote: true,
        typing_indicator: false,
        pin: true,
        idempotent_send: true,
        max_text_len: Some(4000),
    },
    notes: &[
        "Buttons are interactive cards; taps arrive through the card-action callback (`card.action.trigger`).",
        "Feishu has no typing indicator API; set `ack_reaction: true` to acknowledge with a reaction instead.",
        "Pin and unpin use the message pin API; the app needs the pin permission in the Feishu developer console.",
    ],
};

pub const WEIXIN: ChannelDeclaration = ChannelDeclaration {
    name: "weixin",
    label: "Weixin",
    tier: SupportTier::Supported,
    feature: Some("channel-weixin"),
    capabilities: ChannelCapabilities {
        edit_message: false,
        buttons: false,
        send_file: true,
        threads: false,
        reply_quote: true,
        typing_indicator: true,
        pin: false,
        idempotent_send: true,
        max_text_len: Some(2048),
    },
    notes: &[
        "The Weixin iLink bot API cannot edit a sent message, so there is no progress heartbeat; file-diff messages are still sent when `progress_updates` is enabled.",
        "The API has no buttons or cards: approval prompts are plain text answered with `1`, `2` or `3`.",
        "Only direct chats are delivered to iLink bots, so there are no threads and nothing to pin.",
    ],
};

pub const WEB: ChannelDeclaration = ChannelDeclaration {
    name: "web",
    label: "Web",
    tier: SupportTier::Supported,
    feature: None,
    capabilities: ChannelCapabilities {
        edit_message: true,
        buttons: true,
        send_file: false,
        threads: false,
        reply_quote: false,
        typing_indicator: true,
        pin: false,
        idempotent_send: false,
        max_text_len: None,
    },
    notes: &[
        "The built-in Web UI renders streaming, approvals and diffs itself from the run event stream (SSE); it does not use adapter actions.",
        "Files the agent produces are stored in the working directory, not pushed to the browser.",
    ],
};

pub const WEBHOOK: ChannelDeclaration = ChannelDeclaration {
    name: "webhook",
    label: "Generic webhook",
    tier: SupportTier::Supported,
    feature: Some("channel-webhook"),
    capabilities: ChannelCapabilities {
        edit_message: false,
        buttons: false,
        send_file: false,
        threads: false,
        reply_quote: true,
        typing_indicator: false,
        pin: false,
        idempotent_send: true,
        max_text_len: None,
    },
    notes: &[
        "The outbound protocol is one text message per call: no edits, buttons or files. Approval prompts are plain text.",
        "Every outbound call carries an `idempotency_key` the bridge can use to drop retries.",
        "The inbound body may carry `reply_to` so the bridge can forward a quoted message.",
    ],
};

pub const IRC: ChannelDeclaration = ChannelDeclaration {
    name: "irc",
    label: "IRC",
    tier: SupportTier::Experimental,
    feature: Some("channel-irc"),
    capabilities: ChannelCapabilities {
        edit_message: false,
        buttons: false,
        send_file: false,
        threads: false,
        reply_quote: false,
        typing_indicator: false,
        pin: false,
        idempotent_send: false,
        max_text_len: Some(380),
    },
    notes: &[
        "IRC is a line protocol: no edits, buttons, files, threads or typing indicator.",
        "Experimental: enable with `experimental: true` under `channels.irc`.",
    ],
};

/// Every channel, supported tier first, in the order the docs list them.
pub const ALL: &[&ChannelDeclaration] = &[
    &TELEGRAM, &DISCORD, &SLACK, &FEISHU, &WEIXIN, &WEB, &WEBHOOK, &IRC,
];

pub use microclaw::engine::channel_adapter::{
    check_removed_channels, removed_channel_message, MIGRATION_DOC, REMOVED_CHANNELS,
};

pub fn declaration(name: &str) -> Option<&'static ChannelDeclaration> {
    ALL.iter().copied().find(|d| d.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarations_are_unique_and_tiered() {
        let mut names: Vec<&str> = ALL.iter().map(|d| d.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ALL.len());
        let supported: Vec<&str> = ALL
            .iter()
            .filter(|d| d.tier == SupportTier::Supported)
            .map(|d| d.name)
            .collect();
        assert_eq!(
            supported,
            ["telegram", "discord", "slack", "feishu", "weixin", "web", "webhook"]
        );
        assert_eq!(declaration("irc").unwrap().tier, SupportTier::Experimental);
        assert!(declaration("dingtalk").is_none());
    }

    #[test]
    fn feishu_matches_telegram_on_progress_approval_and_diff_capabilities() {
        let (tg, fs) = (TELEGRAM.capabilities, FEISHU.capabilities);
        assert_eq!(fs.edit_message, tg.edit_message);
        assert_eq!(fs.buttons, tg.buttons);
        assert_eq!(fs.send_file, tg.send_file);
        assert_eq!(fs.threads, tg.threads);
        assert_eq!(fs.reply_quote, tg.reply_quote);
    }

    #[test]
    fn removed_channels_fail_with_a_pointer_to_the_webhook_channel() {
        assert!(check_removed_channels(["telegram", "web", "webhook"]).is_ok());
        let err = check_removed_channels(["telegram", "dingtalk", "imessage"]).unwrap_err();
        assert!(err.contains("channels.dingtalk"));
        assert!(err.contains("generic `webhook` channel"));
        assert!(err.contains("channels.webhook.accounts.dingtalk"));
        assert!(err.contains("channels.imessage"));
        assert!(err.contains(MIGRATION_DOC));
    }
}
