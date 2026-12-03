//! External-agent permission requests (`microclaw::engine::external_approvals`)
//! posted to the chat that started the run: one button per option on
//! channels with buttons, otherwise numbered options and `/answer <id> <n>`.
//! Only an operator may answer; an answer counts once.

use std::sync::Arc;

use tracing::{info, warn};

use crate::runtime::AppState;
use microclaw::engine::channel_adapter::{ButtonStyle, ButtonTapHandle, ChannelButton};
use microclaw::engine::external_approvals::{self, ExternalApproval};
use microclaw::engine::storage::db::call_blocking;
use microclaw::engine::turn_scope::TurnActor;

const BUTTON_PREFIX: &str = "xapr:";

/// Install the notifier and close requests a previous process left open.
pub fn install_approval_notifier(state: &Arc<AppState>) {
    match external_approvals::close_interrupted(&state.db) {
        Ok(0) => {}
        Ok(n) => info!("closed {n} external-agent approval request(s) left by the previous run"),
        Err(e) => warn!("could not close old approval requests: {e}"),
    }
    let weak = Arc::downgrade(state);
    let handle = tokio::runtime::Handle::current();
    external_approvals::set_notifier(Arc::new(move |approval: ExternalApproval| {
        if let Some(state) = weak.upgrade() {
            handle.spawn(async move {
                deliver(state, approval).await;
            });
        }
    }));
}

/// Button ids: `xapr:<id>:<option number>`.
pub fn approval_buttons(a: &ExternalApproval) -> Vec<ChannelButton> {
    a.options
        .iter()
        .enumerate()
        .map(|(i, o)| ChannelButton {
            id: format!("{BUTTON_PREFIX}{}:{}", a.id, i + 1),
            label: o.label.chars().take(40).collect(),
            style: if o.allows {
                ButtonStyle::Primary
            } else {
                ButtonStyle::Danger
            },
        })
        .collect()
}

/// `(request id, option number)` of an approval button.
pub fn parse_approval_button_id(id: &str) -> Option<(&str, usize)> {
    let (req, n) = id.strip_prefix(BUTTON_PREFIX)?.rsplit_once(':')?;
    Some((req, n.parse().ok()?))
}

async fn deliver(state: Arc<AppState>, approval: ExternalApproval) {
    let chinese = crate::task_notify::chat_speaks_chinese(&state, approval.chat_id).await;
    let buttons_supported = state
        .channel_registry
        .get(&approval.caller_channel)
        .is_some_and(|a| a.capabilities().buttons);
    let text = external_approvals::request_text(&approval, chinese, buttons_supported);
    let buttons = if buttons_supported {
        approval_buttons(&approval)
    } else {
        Vec::new()
    };
    if let Err(e) = crate::alert_notify::send_alert(&state, approval.chat_id, &text, &buttons).await
    {
        warn!(
            "approval request {} did not reach chat {}: {e}",
            approval.id, approval.chat_id
        );
    }
}

/// Handle a tap on an approval button. `false` = not an approval button.
pub async fn process_approval_button(
    state: &Arc<AppState>,
    channel: &str,
    chat_id: i64,
    button_id: &str,
    clicker_id: Option<&str>,
    handle: &ButtonTapHandle,
) -> bool {
    let Some((id, choice)) = parse_approval_button_id(button_id) else {
        return false;
    };
    let Some(adapter) = state.channel_registry.get(channel).cloned() else {
        return true;
    };
    let chinese = crate::task_notify::chat_speaks_chinese(state, chat_id).await;
    let actor = TurnActor::for_sender(&state.config, channel, clicker_id);
    if !actor.operator {
        info!("{channel}: approval tap by non-operator {clicker_id:?} ignored");
        let _ = adapter
            .answer_button(
                handle,
                crate::messages::operator_only_approval(if chinese {
                    crate::config::UserMessageLanguage::Zh
                } else {
                    crate::config::UserMessageLanguage::En
                }),
            )
            .await;
        return true;
    }
    let id = id.to_string();
    let outcome = call_blocking(state.db.clone(), move |db| {
        external_approvals::answer(db, chat_id, &id, choice)
    })
    .await;
    let ack = match outcome {
        Ok(outcome) => external_approvals::outcome_text(&outcome, chinese),
        Err(e) => format!("{e}"),
    };
    if let Err(e) = adapter.answer_button(handle, &ack).await {
        warn!("{channel}: approval ack failed: {e}");
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use microclaw::engine::external_approvals::ApprovalOption;

    #[test]
    fn buttons_round_trip() {
        let a = ExternalApproval {
            id: "abc123def456".into(),
            chat_id: 1,
            caller_channel: "telegram".into(),
            run_id: None,
            agent: "claude-code".into(),
            title: "Write src/main.rs".into(),
            options: vec![
                ApprovalOption {
                    id: "allow".into(),
                    label: "Allow".into(),
                    allows: true,
                },
                ApprovalOption {
                    id: "reject".into(),
                    label: "Reject".into(),
                    allows: false,
                },
            ],
            expires_at: String::new(),
        };
        let buttons = approval_buttons(&a);
        assert_eq!(buttons.len(), 2);
        assert!(
            buttons.iter().all(|b| b.id.len() <= 64),
            "Telegram callback limit"
        );
        assert_eq!(
            parse_approval_button_id(&buttons[1].id),
            Some(("abc123def456", 2))
        );
        assert_eq!(parse_approval_button_id("alrt:stop:5"), None);
    }
}
