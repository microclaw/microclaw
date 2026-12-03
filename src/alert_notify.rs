//! Delivery of watchdog alerts (`microclaw::engine::alerts`) to chats.
//!
//! An alert about a chat goes to that chat and to the control chat
//! (`task_failure_fallback_chat_id`, else the first control chat); an alert
//! not about one chat (runtime health, daily totals) goes to the control chat
//! only. On channels with buttons it carries Stop (stop the chat's turn and
//! its sub-agents) and "mute today"; elsewhere the text names `/stop` and
//! `/alerts mute`. Only an operator may tap the buttons.

use std::sync::Arc;

use tracing::{info, warn};

use crate::runtime::AppState;
use microclaw::engine::alerts::Alert;
use microclaw::engine::channel::get_required_chat_routing;
use microclaw::engine::channel_adapter::{
    ButtonStyle, ButtonTapHandle, ChannelButton, OutboundContext,
};
use microclaw::engine::storage::db::{call_blocking, StoredMessage};
use microclaw::engine::turn_scope::TurnActor;

const BUTTON_PREFIX: &str = "alrt:";

/// Install the handler the engine hands alerts to. Called once at boot.
pub fn install_alert_handler(state: &Arc<AppState>) {
    let weak = Arc::downgrade(state);
    let handle = tokio::runtime::Handle::current();
    state
        .channel_registry
        .set_alert_handler(Arc::new(move |alert: Alert, count: i64| {
            if let Some(state) = weak.upgrade() {
                handle.spawn(async move {
                    deliver_alert(state, alert, count).await;
                });
            }
        }));
}

/// The chats an alert goes to, its own chat first.
pub fn alert_targets(config: &crate::config::Config, alert: &Alert) -> Vec<i64> {
    let mut targets = Vec::new();
    if alert.chat_id != 0 {
        targets.push(alert.chat_id);
    }
    let control = config
        .task_failure_fallback_chat_id
        .or_else(|| config.control_chat_ids.first().copied());
    if let Some(control) = control {
        if !targets.contains(&control) {
            targets.push(control);
        }
    }
    targets
}

/// The alert text for one target chat.
pub fn alert_text(alert: &Alert, count: i64, chinese: bool, about_other_chat: bool) -> String {
    let mut text = if chinese {
        format!("⚠️ 报警：{}", alert.message_zh)
    } else {
        format!("⚠️ Alert: {}", alert.message)
    };
    if count > 1 {
        if chinese {
            text.push_str(&format!("（近期第 {count} 次）"));
        } else {
            text.push_str(&format!(" ({count} times recently)"));
        }
    }
    if about_other_chat {
        if chinese {
            text.push_str(&format!("\n聊天：{}", alert.chat_id));
        } else {
            text.push_str(&format!("\nChat: {}", alert.chat_id));
        }
    }
    let hint = match (alert.chat_id != 0, chinese) {
        (true, true) => "\n回复 /stop 停止这个聊天的运行，/alerts mute 今天不再提醒。",
        (true, false) => {
            "\nSend /stop to stop this chat's runs, /alerts mute to mute alerts for today."
        }
        (false, true) => "\n回复 /alerts mute 今天不再提醒。",
        (false, false) => "\nSend /alerts mute to mute these alerts for today.",
    };
    text.push_str(hint);
    text
}

/// Button ids: `alrt:stop:<chat>` and `alrt:mute:<chat>`.
pub fn alert_buttons(alert: &Alert, chinese: bool) -> Vec<ChannelButton> {
    let mut buttons = Vec::new();
    if alert.chat_id != 0 {
        buttons.push(ChannelButton {
            id: format!("{BUTTON_PREFIX}stop:{}", alert.chat_id),
            label: if chinese { "停止" } else { "Stop" }.to_string(),
            style: ButtonStyle::Danger,
        });
    }
    buttons.push(ChannelButton {
        id: format!("{BUTTON_PREFIX}mute:{}", alert.chat_id),
        label: if chinese {
            "今天不再提醒"
        } else {
            "Mute today"
        }
        .to_string(),
        style: ButtonStyle::Primary,
    });
    buttons
}

/// `(action, chat_id)` of an alert button, `None` for other buttons.
pub fn parse_alert_button_id(id: &str) -> Option<(&str, i64)> {
    let rest = id.strip_prefix(BUTTON_PREFIX)?;
    let (action, chat) = rest.split_once(':')?;
    if !matches!(action, "stop" | "mute") {
        return None;
    }
    Some((action, chat.parse().ok()?))
}

async fn deliver_alert(state: Arc<AppState>, alert: Alert, count: i64) {
    for target in alert_targets(&state.config, &alert) {
        let chinese = crate::task_notify::chat_speaks_chinese(&state, target).await;
        let text = alert_text(
            &alert,
            count,
            chinese,
            target != alert.chat_id && alert.chat_id != 0,
        );
        let buttons = alert_buttons(&alert, chinese);
        if let Err(e) = send_alert(&state, target, &text, &buttons).await {
            warn!("alert {} did not reach chat {target}: {e}", alert.class);
        }
    }
}

pub(crate) async fn send_alert(
    state: &Arc<AppState>,
    chat_id: i64,
    text: &str,
    buttons: &[ChannelButton],
) -> Result<(), String> {
    let routing =
        get_required_chat_routing(&state.channel_registry, state.db.clone(), chat_id).await?;
    let adapter = state
        .channel_registry
        .get(&routing.channel_name)
        .ok_or_else(|| format!("no adapter for channel '{}'", routing.channel_name))?;
    if !adapter.is_local_only() {
        let external = call_blocking(state.db.clone(), move |db| db.get_chat_external_id(chat_id))
            .await
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| chat_id.to_string());
        if adapter.capabilities().buttons && !buttons.is_empty() {
            adapter
                .send_buttons(&external, text, buttons, &OutboundContext::default())
                .await?;
        } else {
            adapter.send_text(&external, text).await?;
        }
    }
    let message = StoredMessage {
        id: uuid::Uuid::new_v4().to_string(),
        chat_id,
        sender_name: state.config.bot_username_for_channel(&routing.channel_name),
        content: text.to_string(),
        is_from_bot: true,
        timestamp: chrono::Utc::now().to_rfc3339(),
    };
    call_blocking(state.db.clone(), move |db| db.store_message(&message))
        .await
        .map_err(|e| e.to_string())
}

/// The message a tap on Stop leaves in the stopped chat.
fn stop_record(reply: &str, chinese: bool) -> String {
    if chinese {
        format!("⏹ 管理员点了报警上的“停止”。{reply}")
    } else {
        format!("⏹ An operator tapped Stop on an alert. {reply}")
    }
}

/// Handle a tap on an alert button. Returns `false` when the button is not
/// an alert button.
pub async fn process_alert_button(
    state: &Arc<AppState>,
    channel: &str,
    button_id: &str,
    clicker_id: Option<&str>,
    handle: &ButtonTapHandle,
) -> bool {
    let Some((action, chat_id)) = parse_alert_button_id(button_id) else {
        return false;
    };
    let Some(adapter) = state.channel_registry.get(channel).cloned() else {
        return true;
    };
    let chinese = crate::task_notify::chat_speaks_chinese(state, chat_id).await;
    let actor = TurnActor::for_sender(&state.config, channel, clicker_id);
    if !actor.operator {
        info!("{channel}: alert button tap by non-operator {clicker_id:?} ignored");
        let _ = adapter
            .answer_button(
                handle,
                if chinese {
                    "只有管理员可以操作报警。"
                } else {
                    "Only an operator can act on alerts."
                },
            )
            .await;
        return true;
    }
    let ack = match action {
        "stop" => {
            let target_channel =
                match get_required_chat_routing(&state.channel_registry, state.db.clone(), chat_id)
                    .await
                {
                    Ok(routing) => routing.channel_name,
                    Err(_) => channel.to_string(),
                };
            let (reply, stopped) = microclaw::engine::chat_commands::stop_chat_counted(
                state,
                &target_channel,
                chat_id,
                "alert_stop",
            )
            .await;
            // The button answer can be a toast that disappears: when runs
            // were stopped, leave that in the stopped chat as a message too.
            if stopped > 0 {
                if let Err(e) = send_alert(state, chat_id, &stop_record(&reply, chinese), &[]).await
                {
                    warn!("alert stop: no record left in chat {chat_id}: {e}");
                }
            }
            reply
        }
        _ => {
            match microclaw::engine::alerts::set_muted(
                &state.config,
                state.db.clone(),
                chat_id,
                true,
            )
            .await
            {
                Ok(()) if chinese => "今天不再提醒这个报警。".to_string(),
                Ok(()) => "Alerts muted for today.".to_string(),
                Err(e) => format!("Could not mute alerts: {e}"),
            }
        }
    };
    if let Err(e) = adapter.answer_button(handle, &ack).await {
        warn!("{channel}: alert button ack failed: {e}");
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(chat_id: i64) -> Alert {
        Alert::for_chat("burn_rate", chat_id, "fast".into(), "很快".into())
    }

    #[test]
    fn alert_goes_to_its_chat_and_the_control_chat_once() {
        let mut config = crate::config::Config::test_defaults();
        config.control_chat_ids = vec![9];
        assert_eq!(alert_targets(&config, &alert(5)), vec![5, 9]);
        assert_eq!(alert_targets(&config, &alert(9)), vec![9]);
        assert_eq!(
            alert_targets(
                &config,
                &Alert::global("daily_tokens", "a".into(), "b".into())
            ),
            vec![9]
        );
        config.control_chat_ids.clear();
        assert!(alert_targets(&config, &Alert::global("x", "a".into(), "b".into())).is_empty());
    }

    #[test]
    fn button_ids_round_trip() {
        let buttons = alert_buttons(&alert(-1001), true);
        assert_eq!(buttons.len(), 2);
        assert_eq!(parse_alert_button_id(&buttons[0].id), Some(("stop", -1001)));
        assert_eq!(parse_alert_button_id(&buttons[1].id), Some(("mute", -1001)));
        assert_eq!(parse_alert_button_id("apv:1:5:p"), None);
        assert_eq!(parse_alert_button_id("alrt:drop:5"), None);
        // A global alert has no Stop button.
        let global = alert_buttons(&Alert::global("x", "a".into(), "b".into()), false);
        assert_eq!(global.len(), 1);
        assert!(global[0].id.starts_with("alrt:mute:0"));
    }

    #[test]
    fn text_is_localized_and_names_the_commands() {
        let zh = alert_text(&alert(5), 3, true, false);
        assert!(
            zh.contains("很快") && zh.contains("第 3 次") && zh.contains("/stop"),
            "{zh}"
        );
        let en = alert_text(&alert(5), 1, false, true);
        assert!(
            en.contains("fast") && en.contains("Chat: 5") && !en.contains("times"),
            "{en}"
        );
    }
}
