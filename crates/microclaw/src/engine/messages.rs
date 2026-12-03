//! Bilingual (en/zh) catalog for user-facing runtime messages.
//!
//! Refusals, approval prompts, and recovery notices are product surface,
//! not log lines — they should read like a person wrote them, in the
//! reader's language. `user_message_language` selects `auto` (default: the
//! chat's own language, see [`chat_language`]), `en`, `zh`, or `bilingual`
//! (both blocks). An unresolved `auto` renders as English.
//! Approval reply keywords are always recognized in both languages
//! regardless of the render language.

use std::sync::Arc;

use crate::engine::config::{Config, UserMessageLanguage};
use crate::engine::internal::storage::db::{call_blocking, Database};

/// Whether the people in this chat write Chinese, judged from its latest
/// messages (the bot's own are not counted).
pub async fn chat_speaks_chinese(db: Arc<Database>, chat_id: i64) -> bool {
    let recent = call_blocking(db, move |db| db.get_recent_messages(chat_id, 20))
        .await
        .unwrap_or_default();
    recent
        .iter()
        .filter(|m| !m.is_from_bot)
        .any(|m| m.content.chars().any(is_cjk))
}

fn is_cjk(c: char) -> bool {
    matches!(c, '\u{4E00}'..='\u{9FFF}' | '\u{3400}'..='\u{4DBF}')
}

/// The language runtime messages use in one chat: the configured one, or,
/// with `auto`, the chat's own (`zh` or `en`). Never returns `Auto`.
pub async fn chat_language(
    config: &Config,
    db: Arc<Database>,
    chat_id: i64,
) -> UserMessageLanguage {
    match config.user_message_language {
        UserMessageLanguage::Auto => {
            if chat_speaks_chinese(db, chat_id).await {
                UserMessageLanguage::Zh
            } else {
                UserMessageLanguage::En
            }
        }
        fixed => fixed,
    }
}

/// Structured approval prompt: what is waiting, an optional command
/// preview, an optional advisory verdict from the aux reviewer, and the
/// numbered option card.
pub fn approval_prompt(
    lang: UserMessageLanguage,
    tool_name: &str,
    preview: Option<&str>,
    advisory: Option<&str>,
) -> String {
    let preview_block = preview
        .map(|p| format!("\n\n```\n{p}\n```"))
        .unwrap_or_default();
    let advisory_en = advisory
        .map(|a| format!("\nRisk reviewer (advisory only): {a}"))
        .unwrap_or_default();
    let advisory_zh = advisory
        .map(|a| format!("\n风险复核（仅供参考）：{a}"))
        .unwrap_or_default();
    let en = format!(
        "High-risk tool '{tool_name}' is waiting for your confirmation.{preview_block}{advisory_en}\n\n\
         1. Approve once (reply \"1\" or \"approve\" / \"批准\")\n\
         2. Always allow '{tool_name}' in this chat (reply \"2\" or \"always\")\n\
         3. Deny (reply \"3\", \"deny\", or any other instruction)"
    );
    let zh = format!(
        "高风险工具 '{tool_name}' 正在等待你的确认。{preview_block}{advisory_zh}\n\n\
         1. 批准本次（回复 \"1\" 或 \"批准\"）\n\
         2. 本聊天始终允许 '{tool_name}'（回复 \"2\" 或 \"总是\"）\n\
         3. 拒绝（回复 \"3\"、\"拒绝\"，或发送其他指令）"
    );
    match lang {
        UserMessageLanguage::En | UserMessageLanguage::Auto => en,
        UserMessageLanguage::Zh => zh,
        UserMessageLanguage::Bilingual => format!("{en}\n\n{zh}"),
    }
}

/// Labels for the interactive approval buttons (approve once / always
/// allow / deny), matching the numbered option card in [`approval_prompt`].
pub fn approval_button_labels(lang: UserMessageLanguage) -> [String; 3] {
    match lang {
        UserMessageLanguage::Zh => ["✅ 批准本次".into(), "🔁 始终允许".into(), "❌ 拒绝".into()],
        _ => [
            "✅ Approve once".into(),
            "🔁 Always allow".into(),
            "❌ Deny".into(),
        ],
    }
}

/// Short prompt line shown on the interactive approval button message.
pub fn approval_buttons_hint(lang: UserMessageLanguage) -> &'static str {
    match lang {
        UserMessageLanguage::Zh => "请选择：",
        UserMessageLanguage::Bilingual => "Choose an option / 请选择：",
        UserMessageLanguage::En | UserMessageLanguage::Auto => "Choose an option:",
    }
}

/// Confirmation line the approval button message is edited to after a
/// choice is made.
pub fn approval_choice_ack(lang: UserMessageLanguage, label: &str) -> String {
    match lang {
        UserMessageLanguage::Zh => format!("已选择：{label}"),
        _ => format!("Selected: {label}"),
    }
}

/// Shown to a non-operator who taps an approval button (`operators`).
pub fn operator_only_approval(lang: UserMessageLanguage) -> &'static str {
    match lang {
        UserMessageLanguage::Zh => "只有管理员可以批准此操作。",
        UserMessageLanguage::Bilingual => {
            "Only an operator can approve this. / 只有管理员可以批准此操作。"
        }
        _ => "Only an operator can approve this.",
    }
}

/// Suffix appended after the (stable, test-guarded) budget refusal prefix.
pub fn budget_refusal_body(lang: UserMessageLanguage, used: i64, budget: i64) -> String {
    let en = format!(
        " for this chat ({used} of {budget} tokens in the last 24h). I'll be available again \
         once usage rolls out of the window. An operator can raise \
         `token_budget.daily_per_chat` in the config."
    );
    let zh = format!(
        "本聊天已用 {used} / {budget} tokens（近 24 小时）。用量滚出窗口后我会恢复可用；\
         管理员可在配置中调高 `token_budget.daily_per_chat`。"
    );
    match lang {
        UserMessageLanguage::En | UserMessageLanguage::Auto => en,
        UserMessageLanguage::Zh => format!(" — {zh}"),
        UserMessageLanguage::Bilingual => format!("{en}\n{zh}"),
    }
}

/// Notice sent when a restart interrupted a turn at an uncertain tool
/// boundary and the run was deliberately not replayed.
pub fn interruption_notice(
    lang: UserMessageLanguage,
    progress: Option<&str>,
    tool_summary: Option<&str>,
) -> String {
    let tool_summary = tool_summary.filter(|value| !value.trim().is_empty());
    let progress = progress.filter(|value| !value.trim().is_empty());

    let en = {
        let mut notice = "⚠️ I restarted while a tool operation was in progress. I did not \
                          replay it because the external side effect may already have happened."
            .to_string();
        if let Some(summary) = tool_summary {
            notice.push_str("\n\nOperation at the uncertain boundary: ");
            notice.push_str(summary);
            notice.push('.');
        }
        if let Some(progress) = progress {
            notice.push_str("\nLast durable progress: ");
            notice.push_str(progress);
            notice.push('.');
        }
        notice.push_str(
            "\n\nPlease verify the external state, then tell me to continue. This run was \
             stopped deliberately to avoid duplicating a write, message, command, or other \
             side effect.",
        );
        notice
    };
    let zh = {
        let mut notice =
            "⚠️ 我在一次工具操作进行中重启了。因为外部副作用可能已经发生，我没有重放这次操作。"
                .to_string();
        if let Some(summary) = tool_summary {
            notice.push_str("\n\n不确定边界上的操作：");
            notice.push_str(summary);
            notice.push('。');
        }
        if let Some(progress) = progress {
            notice.push_str("\n最后一次持久进度：");
            notice.push_str(progress);
            notice.push('。');
        }
        notice.push_str(
            "\n\n请先核实外部状态，然后告诉我继续。这次运行是有意停下的，以避免重复写入、发消息、执行命令等副作用。",
        );
        notice
    };
    match lang {
        UserMessageLanguage::En | UserMessageLanguage::Auto => en,
        UserMessageLanguage::Zh => zh,
        UserMessageLanguage::Bilingual => format!("{en}\n\n{zh}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db_with(messages: &[(&str, bool)]) -> (Arc<Database>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("mc_msg_lang_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::new(dir.to_str().unwrap()).unwrap();
        for (i, (content, from_bot)) in messages.iter().enumerate() {
            db.store_message(&crate::engine::internal::storage::db::StoredMessage {
                id: format!("m{i}"),
                chat_id: 7,
                sender_name: "x".into(),
                content: content.to_string(),
                is_from_bot: *from_bot,
                timestamp: format!("2026-12-03T00:00:{i:02}Z"),
            })
            .unwrap();
        }
        (Arc::new(db), dir)
    }

    #[tokio::test]
    async fn auto_language_follows_what_people_in_the_chat_write() {
        let mut config = Config::test_defaults();
        assert_eq!(config.user_message_language, UserMessageLanguage::Auto);

        let (zh, zh_dir) = db_with(&[("hello", false), ("帮我看一下", false)]);
        assert_eq!(chat_language(&config, zh, 7).await, UserMessageLanguage::Zh);

        // The bot's own Chinese does not make the chat Chinese.
        let (en, en_dir) = db_with(&[("hello", false), ("你好", true)]);
        assert_eq!(
            chat_language(&config, en.clone(), 7).await,
            UserMessageLanguage::En
        );

        // A fixed setting wins over the chat.
        config.user_message_language = UserMessageLanguage::Bilingual;
        assert_eq!(
            chat_language(&config, en, 7).await,
            UserMessageLanguage::Bilingual
        );
        let _ = std::fs::remove_dir_all(zh_dir);
        let _ = std::fs::remove_dir_all(en_dir);
    }

    #[test]
    fn approval_prompt_renders_options_in_each_language() {
        let en = approval_prompt(UserMessageLanguage::En, "bash", Some("rm -rf /tmp/x"), None);
        assert!(en.contains("1. Approve once"));
        assert!(en.contains("rm -rf /tmp/x"));
        assert!(en.contains("批准")); // zh keyword stays discoverable in en

        let zh = approval_prompt(UserMessageLanguage::Zh, "bash", None, Some("looks safe"));
        assert!(zh.contains("批准本次"));
        assert!(zh.contains("风险复核"));

        let both = approval_prompt(UserMessageLanguage::Bilingual, "bash", None, None);
        assert!(both.contains("Approve once") && both.contains("批准本次"));
    }

    #[test]
    fn budget_refusal_en_matches_historical_wording() {
        let body = budget_refusal_body(UserMessageLanguage::En, 10, 5);
        assert!(body.starts_with(" for this chat (10 of 5 tokens"));
    }
}
