//! Channels that no longer exist, and the error a config that still names
//! one gets at load.

/// Channels removed in 1.0.0 and what replaces them.
pub const REMOVED_CHANNELS: &[&str] = &[
    "dingtalk", "qq", "whatsapp", "signal", "nostr", "email", "imessage", "matrix",
];

pub const MIGRATION_DOC: &str =
    "https://microclaw.ai/docs/channel-setup-webhook#migrating-from-the-removed-channels";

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
