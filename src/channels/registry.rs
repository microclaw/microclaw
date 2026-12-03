//! The channel registry: one descriptor per channel and a static table.
//!
//! `src/runtime.rs` iterates [`CHANNELS`] to build, register and start every
//! enabled channel; the web server iterates it to mount webhook routes.
//! Adding a channel means adding a declaration in `capabilities.rs`, a
//! descriptor in the channel's module and one line in the table below.

use std::collections::HashMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Arc;

use futures_util::FutureExt;
use tracing::{info, warn};

use crate::channels::capabilities::{self, ChannelDeclaration};
use crate::config::{normalize_model_name, Config};
use crate::runtime::AppState;
use microclaw::engine::channel_adapter::{ChannelAdapter, ChannelCapabilities, ChannelRegistry};

pub type StartFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type StartFn = Box<dyn FnOnce(Arc<AppState>) -> StartFuture + Send>;

/// One running instance of a channel (a bot account, a webhook instance):
/// its outbound adapter and the task that receives its inbound events.
pub struct ChannelRuntime {
    /// Channel instance name, the key in the `ChannelRegistry`
    /// (`telegram`, `telegram.ops`, `webhook.dingtalk`).
    pub name: String,
    pub adapter: Arc<dyn ChannelAdapter>,
    /// Per-instance model override from the channel's config.
    pub model: Option<String>,
    /// One line for the startup log.
    pub summary: String,
    start: StartFn,
}

impl ChannelRuntime {
    pub fn new<F, Fut>(
        name: impl Into<String>,
        adapter: Arc<dyn ChannelAdapter>,
        summary: impl Into<String>,
        start: F,
    ) -> Self
    where
        F: FnOnce(Arc<AppState>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self {
            name: name.into(),
            adapter,
            model: None,
            summary: summary.into(),
            start: Box::new(move |state| Box::pin(start(state))),
        }
    }

    pub fn with_model(mut self, model: Option<String>) -> Self {
        self.model = model
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty());
        self
    }

    /// The inbound task. Runs until the channel stops.
    pub fn start(self, state: Arc<AppState>) -> StartFuture {
        (self.start)(state)
    }
}

/// What every channel implements once: how to build its runtimes from the
/// config, and which webhook routes it serves.
pub trait ChannelDescriptor: Sync + Send {
    /// Name, cargo feature and capability set.
    fn declaration(&self) -> &'static ChannelDeclaration;

    fn name(&self) -> &'static str {
        self.declaration().name
    }

    /// Section under `channels:` in the config file.
    fn config_section(&self) -> &'static str {
        self.declaration().name
    }

    fn capabilities(&self) -> ChannelCapabilities {
        self.declaration().capabilities
    }

    /// Build one runtime per configured instance. Called only when the
    /// channel's section is enabled. An empty list means "configured but
    /// nothing to start" (for example no bot token yet).
    fn build(&self, config: &Config) -> Result<Vec<ChannelRuntime>, String>;

    /// Mount this channel's webhook routes on the web server's router.
    fn webhook_routes(&self, router: axum::Router, _state: Arc<AppState>) -> axum::Router {
        router
    }
}

/// Every channel compiled into this build.
pub static CHANNELS: &[&dyn ChannelDescriptor] = &[
    #[cfg(feature = "channel-telegram")]
    &crate::channels::telegram::DESCRIPTOR,
    #[cfg(feature = "channel-discord")]
    &crate::channels::discord::DESCRIPTOR,
    #[cfg(feature = "channel-slack")]
    &crate::channels::slack::DESCRIPTOR,
    #[cfg(feature = "channel-feishu")]
    &crate::channels::feishu::DESCRIPTOR,
    &crate::channels::web_channel::DESCRIPTOR,
    #[cfg(feature = "channel-webhook")]
    &crate::channels::webhook::DESCRIPTOR,
];

pub fn descriptor(name: &str) -> Option<&'static dyn ChannelDescriptor> {
    CHANNELS.iter().copied().find(|d| d.name() == name)
}

/// The channels built from a config: the outbound registry, the model
/// overrides and the runtimes still to be started.
pub struct PreparedChannels {
    pub registry: ChannelRegistry,
    pub model_overrides: HashMap<String, String>,
    pub runtimes: Vec<ChannelRuntime>,
}

/// Build every enabled channel in table order.
///
/// Fails when the config names a removed channel or enables a channel this
/// build was compiled without.
pub fn prepare_channels(config: &Config) -> Result<PreparedChannels, String> {
    prepare_from(config, CHANNELS)
}

fn prepare_from(
    config: &Config,
    table: &[&'static dyn ChannelDescriptor],
) -> Result<PreparedChannels, String> {
    capabilities::check_removed_channels(config.channels.keys().map(String::as_str))?;

    for decl in capabilities::ALL {
        let compiled = table.iter().any(|d| d.name() == decl.name);
        if !compiled && config.channel_enabled(decl.name) {
            return Err(format!(
                "channels.{name} is enabled, but this build of MicroClaw does not include the \
                 {label} channel. Rebuild with the `{feature}` cargo feature or disable the section.",
                name = decl.name,
                label = decl.label,
                feature = decl.feature.unwrap_or("default"),
            ));
        }
    }

    let mut prepared = PreparedChannels {
        registry: ChannelRegistry::new(),
        model_overrides: HashMap::new(),
        runtimes: Vec::new(),
    };
    for descriptor in table {
        let section = descriptor.config_section();
        if !config.channel_enabled(section) {
            continue;
        }
        for runtime in descriptor.build(config)? {
            if let Some(model) = runtime.model.as_deref() {
                match normalize_model_name(model) {
                    Some(model) => {
                        prepared.model_overrides.insert(runtime.name.clone(), model);
                    }
                    None => warn!(
                        "Ignoring invalid model override '{}' for channel '{}'",
                        model, runtime.name
                    ),
                }
            }
            prepared.registry.register(runtime.adapter.clone());
            prepared.runtimes.push(runtime);
        }
    }
    Ok(prepared)
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        return (*msg).to_string();
    }
    if let Some(msg) = payload.downcast_ref::<String>() {
        return msg.clone();
    }
    "unknown panic payload".to_string()
}

/// Spawn a task whose panic is logged instead of taking the process down.
pub fn spawn_guarded<F>(task_name: String, future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        if let Err(payload) = AssertUnwindSafe(future).catch_unwind().await {
            warn!(
                "Task '{}' panicked; this channel task is skipped and other channels keep running. reason={}",
                task_name,
                panic_message(&*payload)
            );
        }
    });
}

/// Start every prepared runtime in its own guarded task. Returns how many
/// were started.
pub fn start_channels(state: &Arc<AppState>, runtimes: Vec<ChannelRuntime>) -> usize {
    let count = runtimes.len();
    for runtime in runtimes {
        info!("Starting {}", runtime.summary);
        let task_name = format!("channel:{}", runtime.name);
        spawn_guarded(task_name, runtime.start(state.clone()));
    }
    count
}

/// Mount the webhook routes of every compiled channel.
pub fn register_webhook_routes(mut router: axum::Router, state: Arc<AppState>) -> axum::Router {
    for descriptor in CHANNELS {
        router = descriptor.webhook_routes(router, state.clone());
    }
    router
}

/// The names shown in the "no channel is enabled" error.
pub fn channel_names_for_help() -> String {
    CHANNELS
        .iter()
        .map(|d| d.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `Discord bot adapter 'discord' as @name`, without the name when the
/// config has none (the platform reports it once the bot connects).
pub(crate) fn adapter_summary(platform: &str, channel_name: &str, bot_username: &str) -> String {
    let name = bot_username.trim().trim_start_matches('@');
    if name.is_empty() {
        format!("{platform} bot adapter '{channel_name}'")
    } else {
        format!("{platform} bot adapter '{channel_name}' as @{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with(yaml: &str) -> Config {
        let mut cfg = Config::test_defaults();
        cfg.telegram_bot_token = String::new();
        cfg.channels = serde_yaml::from_str(yaml).expect("channels yaml");
        cfg
    }

    #[test]
    fn table_matches_the_declarations() {
        for descriptor in CHANNELS {
            let decl = capabilities::declaration(descriptor.name())
                .unwrap_or_else(|| panic!("{} has no declaration", descriptor.name()));
            assert_eq!(descriptor.declaration(), decl);
            assert_eq!(descriptor.capabilities(), decl.capabilities);
        }
        #[cfg(all(
            feature = "channel-telegram",
            feature = "channel-discord",
            feature = "channel-slack",
            feature = "channel-feishu",
            feature = "channel-webhook"
        ))]
        {
            let table: Vec<&str> = CHANNELS.iter().map(|d| d.name()).collect();
            let declared: Vec<&str> = capabilities::ALL.iter().map(|d| d.name).collect();
            assert_eq!(table, declared);
        }
    }

    #[test]
    fn removed_channel_sections_fail_to_prepare() {
        let cfg = config_with("dingtalk:\n  robot_webhook_url: https://example.invalid\n");
        let err = prepare_channels(&cfg).err().expect("must fail");
        assert!(err.contains("channels.dingtalk"), "{err}");
        assert!(err.contains("webhook"), "{err}");

        // Removed in 1.1.1; IRC's old `experimental: true` opt-in does not
        // bring it back.
        for yaml in [
            "weixin:\n  enabled: true\n",
            "irc:\n  experimental: true\n  server: irc.example.invalid\n  nick: claw\n",
        ] {
            let err = prepare_channels(&config_with(yaml))
                .err()
                .expect("must fail");
            assert!(err.contains("removed in MicroClaw 1.1.1"), "{err}");
            assert!(err.contains("channels.webhook.accounts."), "{err}");
        }
    }

    #[test]
    fn a_channel_missing_from_the_build_is_an_error_not_a_silent_skip() {
        let cfg = config_with("telegram:\n  bot_token: \"123:abc\"\n");
        let err = prepare_from(&cfg, &[&crate::channels::web_channel::DESCRIPTOR])
            .err()
            .expect("must fail");
        assert!(err.contains("channel-telegram"), "{err}");
    }

    #[cfg(feature = "channel-telegram")]
    #[test]
    fn model_override_is_collected_per_instance() {
        let cfg = config_with(
            "telegram:\n  bot_token: \"123:abc\"\n  model: \"  gpt-test  \"\nweb:\n  enabled: true\n",
        );
        let prepared = prepare_channels(&cfg).expect("prepare");
        assert_eq!(
            prepared.model_overrides.get("telegram").map(String::as_str),
            Some("gpt-test")
        );
        let names: Vec<&str> = prepared.runtimes.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["telegram", "web"]);
    }
}
