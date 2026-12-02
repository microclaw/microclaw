//! The language a chat is speaking, for fixed texts the bot sends itself
//! (command replies). Two languages are told apart: Chinese and everything
//! else (English). Model replies are not affected: the model follows the user.

use crate::engine::internal::storage::db::{call_blocking, Database};
use std::sync::Arc;

/// Language of a fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Zh,
}

impl Lang {
    /// `en` or `zh`, whichever matches.
    pub fn pick<'a>(self, en: &'a str, zh: &'a str) -> &'a str {
        match self {
            Lang::En => en,
            Lang::Zh => zh,
        }
    }
}

fn is_cjk(c: char) -> bool {
    matches!(c, '\u{4E00}'..='\u{9FFF}' | '\u{3400}'..='\u{4DBF}')
}

/// The language of one text: Chinese when it has any CJK character.
pub fn of_text(text: &str) -> Lang {
    if text.chars().any(is_cjk) {
        Lang::Zh
    } else {
        Lang::En
    }
}

/// The language of the user's latest real message in the chat (not the
/// bot's, not a `/command`); English when there is none. The latest one,
/// not any recent one: a chat can switch languages (1.2.6).
pub fn latest_user_language(messages: &[(bool, String)]) -> Lang {
    messages
        .iter()
        .rev()
        .filter(|(from_bot, _)| !from_bot)
        .map(|(_, text)| text.trim())
        .find(|t| !t.is_empty() && !t.starts_with('/'))
        .map(of_text)
        .unwrap_or(Lang::En)
}

/// [`latest_user_language`] over the chat's recent stored messages.
pub async fn chat_language(db: Arc<Database>, chat_id: i64) -> Lang {
    let recent = call_blocking(db, move |db| db.get_recent_messages(chat_id, 20))
        .await
        .unwrap_or_default();
    // `get_recent_messages` is oldest first.
    let pairs: Vec<(bool, String)> = recent
        .into_iter()
        .map(|m| (m.is_from_bot, m.content))
        .collect();
    latest_user_language(&pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_latest_real_user_message_decides() {
        let m = |bot: bool, t: &str| (bot, t.to_string());
        assert_eq!(latest_user_language(&[]), Lang::En);
        assert_eq!(
            latest_user_language(&[m(false, "你好"), m(true, "hi"), m(false, "/agenda")]),
            Lang::Zh
        );
        assert_eq!(
            latest_user_language(&[m(false, "你好"), m(false, "switching to English")]),
            Lang::En
        );
        assert_eq!(
            latest_user_language(&[m(false, "hello"), m(true, "你好呀")]),
            Lang::En
        );
        assert_eq!(Lang::Zh.pick("on", "开"), "开");
    }
}
