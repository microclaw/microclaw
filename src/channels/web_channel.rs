//! Registry entry for the built-in Web channel.
//!
//! The Web UI keeps its own run path (`src/web/`): a browser run is an SSE
//! stream with its own approval and diff rendering, so it does not go
//! through the inbound pipeline. It is in the table so that `runtime.rs`
//! starts it like every other channel and so the webhook routes of the other
//! channels, which are served by the web server, are mounted in one place.

use std::sync::Arc;

use crate::channels::capabilities::{self, ChannelDeclaration};
use crate::channels::registry::{ChannelDescriptor, ChannelRuntime};
use crate::config::Config;
use crate::web::WebAdapter;

pub struct WebChannel;

pub static DESCRIPTOR: WebChannel = WebChannel;

impl ChannelDescriptor for WebChannel {
    fn declaration(&self) -> &'static ChannelDeclaration {
        &capabilities::WEB
    }

    fn build(&self, config: &Config) -> Result<Vec<ChannelRuntime>, String> {
        let summary = format!("Web UI server on {}:{}", config.web_host, config.web_port);
        Ok(vec![ChannelRuntime::new(
            "web",
            Arc::new(WebAdapter),
            summary,
            |state| async move {
                crate::web::start_web_server(state).await;
            },
        )])
    }
}
