//! Channels.
//!
//! - `capabilities` — the declaration table (name, tier, capability set).
//! - `registry` — one `ChannelDescriptor` per channel and the static table
//!   `runtime.rs` iterates.
//! - `inbound` — the one inbound pipeline every channel feeds.
//! - one module per channel: it translates platform events into
//!   `InboundMessage` and implements the outbound `ChannelAdapter` actions.
//!
//! Each native channel sits behind a cargo feature (`channel-<name>`, all on
//! by default) so a build can leave it and its dependencies out.

pub mod capabilities;
pub mod event_tap;
pub mod inbound;
pub mod registry;
pub mod startup_guard;
pub mod web_channel;

#[cfg(test)]
mod contract_tests;

#[cfg(feature = "channel-discord")]
pub mod discord;
#[cfg(feature = "channel-feishu")]
pub mod feishu;
#[cfg(feature = "channel-irc")]
pub mod irc;
#[cfg(feature = "channel-slack")]
pub mod slack;
#[cfg(feature = "channel-telegram")]
pub mod telegram;
#[cfg(feature = "channel-webhook")]
pub mod webhook;
#[cfg(feature = "channel-weixin")]
pub mod weixin;

/// `microclaw weixin …` in a build without the Weixin channel.
#[cfg(not(feature = "channel-weixin"))]
pub mod weixin {
    use crate::config::Config;

    const NOT_BUILT: &str =
        "this build of MicroClaw does not include the Weixin channel (cargo feature `channel-weixin`)";

    pub async fn login_via_cli(
        _config: &Config,
        _account_id: Option<&str>,
        _base_url_override: Option<&str>,
    ) -> Result<String, String> {
        Err(NOT_BUILT.to_string())
    }

    pub fn status_via_cli(_config: &Config, _account_id: Option<&str>) -> Result<String, String> {
        Err(NOT_BUILT.to_string())
    }

    pub fn logout_via_cli(_config: &Config, _account_id: Option<&str>) -> Result<String, String> {
        Err(NOT_BUILT.to_string())
    }
}

#[cfg(feature = "channel-discord")]
pub use discord::DiscordAdapter;
#[cfg(feature = "channel-feishu")]
pub use feishu::FeishuAdapter;
#[cfg(feature = "channel-irc")]
pub use irc::IrcAdapter;
#[cfg(feature = "channel-slack")]
pub use slack::SlackAdapter;
#[cfg(feature = "channel-telegram")]
pub use telegram::TelegramAdapter;
#[cfg(feature = "channel-webhook")]
pub use webhook::WebhookAdapter;
#[cfg(feature = "channel-weixin")]
pub use weixin::WeixinAdapter;
