//! `/link`: tie one person's accounts on several channels together so their
//! memories follow them (`persons` / `person_links`, see `db/persons.rs`).
//!
//! In a private chat on channel A, `/link` gives a one-time code (valid
//! 10 minutes, kept in memory only). Sending `/link <code>` from the other
//! account links the two sender keys; the first chat is told, so a code
//! that leaked can be undone with `/unlink`. `/link list` shows the linked
//! accounts, `/unlink [<account>]` removes one. Every link and unlink is in
//! the audit log. Operator rights do not travel with a link: `operators`
//! are still checked per channel.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::engine::internal::storage::db::{call_blocking, stable_sender_key};
use crate::engine::runtime::AppState;

/// How long a code can be redeemed.
pub const CODE_TTL: Duration = Duration::from_secs(10 * 60);
/// Wrong codes one account may try per [`CODE_TTL`].
const MAX_FAILED_ATTEMPTS: usize = 5;
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const CODE_LEN: usize = 8;

struct PendingLink {
    sender_key: String,
    chat_id: i64,
    expires: Instant,
}

#[derive(Default)]
struct LinkCodes {
    pending: HashMap<String, PendingLink>,
    failures: HashMap<String, Vec<Instant>>,
}

fn codes() -> &'static Mutex<LinkCodes> {
    static CODES: OnceLock<Mutex<LinkCodes>> = OnceLock::new();
    CODES.get_or_init(Default::default)
}

fn new_code() -> String {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    bytes[..CODE_LEN]
        .iter()
        .map(|b| CODE_ALPHABET[(*b as usize) % CODE_ALPHABET.len()] as char)
        .collect()
}

/// Issue a code for `sender_key` (replacing an earlier one).
fn issue(sender_key: &str, chat_id: i64) -> String {
    let mut codes = codes().lock().unwrap_or_else(|p| p.into_inner());
    let now = Instant::now();
    codes
        .pending
        .retain(|_, p| p.expires > now && p.sender_key != sender_key);
    let code = new_code();
    codes.pending.insert(
        code.clone(),
        PendingLink {
            sender_key: sender_key.to_string(),
            chat_id,
            expires: now + CODE_TTL,
        },
    );
    code
}

enum Redeem {
    Ok { sender_key: String, chat_id: i64 },
    Unknown,
    TooManyAttempts,
    Own,
}

fn redeem(code: &str, by: &str) -> Redeem {
    let mut codes = codes().lock().unwrap_or_else(|p| p.into_inner());
    let now = Instant::now();
    let failures = codes.failures.entry(by.to_string()).or_default();
    failures.retain(|t| now.duration_since(*t) < CODE_TTL);
    if failures.len() >= MAX_FAILED_ATTEMPTS {
        return Redeem::TooManyAttempts;
    }
    let code = code.trim().to_ascii_uppercase();
    match codes.pending.get(&code) {
        Some(p) if p.expires > now && p.sender_key == by => Redeem::Own,
        Some(p) if p.expires > now => {
            let p = codes.pending.remove(&code).expect("present");
            Redeem::Ok {
                sender_key: p.sender_key,
                chat_id: p.chat_id,
            }
        }
        _ => {
            codes.pending.remove(&code);
            codes.failures.entry(by.to_string()).or_default().push(now);
            Redeem::Unknown
        }
    }
}

/// `Some(args)` for `/link …` and `/unlink …` (the command name included).
pub fn link_command_args(text: &str) -> Option<(&'static str, &str)> {
    for cmd in ["/link", "/unlink"] {
        if let Some(rest) = text.strip_prefix(cmd) {
            if rest.is_empty() || rest.starts_with(' ') {
                return Some((if cmd == "/link" { "link" } else { "unlink" }, rest.trim()));
            }
        }
    }
    None
}

pub const USAGE: &str = "Link your accounts on other channels so I remember you everywhere:\n\
/link - get a one-time code (in a private chat with me)\n\
/link <code> - send this from your other account to link the two\n\
/link list - the accounts linked to this one\n\
/unlink [<account>] - unlink this account (or another of yours)";

/// Handle `/link` / `/unlink`.
pub async fn handle_link_command(
    state: &AppState,
    chat_id: i64,
    caller_channel: &str,
    command: &str,
    args: &str,
    sender_id: Option<&str>,
) -> String {
    let Some(me) = stable_sender_key(caller_channel, sender_id) else {
        return "Linking needs a channel that identifies you (Telegram, Discord, Slack, Feishu or a webhook account); the web console and ACP do not.".into();
    };
    let shared = {
        let db = state.db.clone();
        call_blocking(db, move |db| db.chat_is_shared(chat_id))
            .await
            .unwrap_or(true)
    };
    let db = state.db.clone();
    match (command, args) {
        ("link", "") => {
            if shared {
                return "Send /link in a private chat with me: anyone who sees the code could link their account to yours.".into();
            }
            let code = issue(&me, chat_id);
            format!(
                "Your link code: {code}\nSend `/link {code}` to me from your other account within 10 minutes. \
                 Keep it to yourself: whoever sends it gets linked to you."
            )
        }
        ("link", "list") => {
            let key = me.clone();
            match call_blocking(db, move |db| db.person_keys_for(&key)).await {
                Ok(keys) if keys.len() > 1 => {
                    let mut out = String::from("Accounts linked to this one:\n");
                    for k in keys.iter().skip(1) {
                        out.push_str(&format!("- {k}\n"));
                    }
                    out.push_str("Unlink one with /unlink <account>.");
                    out
                }
                Ok(_) => "This account is not linked to any other. Send /link to start.".into(),
                Err(e) => format!("Could not read linked accounts: {e}"),
            }
        }
        ("link", code) => match redeem(code, &me) {
            Redeem::TooManyAttempts => {
                "Too many wrong codes. Wait a few minutes and get a new code with /link.".into()
            }
            Redeem::Own => "That code is for this account: send it from your other account.".into(),
            Redeem::Unknown => {
                "That code is wrong or has expired. Get a new one with /link.".into()
            }
            Redeem::Ok {
                sender_key: first,
                chat_id: first_chat,
            } => {
                let (a, b) = (first.clone(), me.clone());
                if let Err(e) =
                    call_blocking(db.clone(), move |db| db.link_sender_keys(&a, &b)).await
                {
                    return format!("Linking failed: {e}");
                }
                audit(state, &me, "link", &first).await;
                let notice = format!(
                    "Your account was linked with {me}. If that was not you, send /unlink {me}."
                );
                let channel = {
                    let db = state.db.clone();
                    call_blocking(db, move |db| db.get_chat_channel(first_chat))
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or_default()
                };
                let bot = state.config.bot_username_for_channel(&channel);
                if let Err(e) =
                    crate::engine::internal::channels::channel::deliver_and_store_bot_message(
                        &state.channel_registry,
                        state.db.clone(),
                        &bot,
                        first_chat,
                        &notice,
                    )
                    .await
                {
                    tracing::warn!(chat_id = first_chat, "link notice failed: {e}");
                }
                format!("Linked with {first}. I'll remember you on both accounts now (/link list, /unlink).")
            }
        },
        ("unlink", target) => {
            let target = if target.is_empty() {
                me.clone()
            } else {
                target.to_string()
            };
            if target != me {
                let key = me.clone();
                let mine = call_blocking(db.clone(), move |db| db.person_keys_for(&key))
                    .await
                    .unwrap_or_default();
                if !mine.contains(&target) {
                    return format!("{target} is not linked to this account (/link list).");
                }
            }
            let t = target.clone();
            match call_blocking(db, move |db| db.unlink_sender_key(&t)).await {
                Ok(true) => {
                    audit(state, &me, "unlink", &target).await;
                    if target == me {
                        "This account is no longer linked to your other accounts.".into()
                    } else {
                        format!("Unlinked {target}.")
                    }
                }
                Ok(false) => "This account is not linked to any other.".into(),
                Err(e) => format!("Unlinking failed: {e}"),
            }
        }
        _ => USAGE.into(),
    }
}

async fn audit(state: &AppState, actor: &str, action: &str, target: &str) {
    let (actor, action, target) = (actor.to_string(), action.to_string(), target.to_string());
    if let Err(e) = call_blocking(state.db.clone(), move |db| {
        db.log_audit_event("identity", &actor, &action, Some(&target), "ok", None)
    })
    .await
    {
        tracing::warn!("identity audit failed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_single_use_and_rate_limited() {
        let code = issue("telegram:link-a", 1);
        assert_eq!(code.len(), CODE_LEN);
        assert!(matches!(redeem(&code, "telegram:link-a"), Redeem::Own));
        match redeem(&code.to_lowercase(), "slack:link-b") {
            Redeem::Ok {
                sender_key,
                chat_id,
            } => {
                assert_eq!((sender_key.as_str(), chat_id), ("telegram:link-a", 1))
            }
            _ => panic!("code should redeem"),
        }
        assert!(matches!(redeem(&code, "slack:link-c"), Redeem::Unknown));
        for _ in 0..MAX_FAILED_ATTEMPTS - 1 {
            assert!(matches!(
                redeem("WRONGONE", "slack:link-c"),
                Redeem::Unknown
            ));
        }
        let fresh = issue("telegram:link-d", 2);
        assert!(matches!(
            redeem(&fresh, "slack:link-c"),
            Redeem::TooManyAttempts
        ));
        // A new code replaces the account's earlier one.
        let again = issue("telegram:link-d", 2);
        assert!(matches!(redeem(&fresh, "slack:link-e"), Redeem::Unknown));
        assert!(matches!(redeem(&again, "slack:link-e"), Redeem::Ok { .. }));
    }

    #[test]
    fn command_args_parse() {
        assert_eq!(link_command_args("/link"), Some(("link", "")));
        assert_eq!(link_command_args("/link  ABC "), Some(("link", "ABC")));
        assert_eq!(
            link_command_args("/unlink slack:U1"),
            Some(("unlink", "slack:U1"))
        );
        assert_eq!(link_command_args("/linked"), None);
    }
}
