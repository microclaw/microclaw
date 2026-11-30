//! Per-chat timezone.
//!
//! The server's `timezone` is where the server runs; the people in a chat
//! may live elsewhere (a VPS in UTC, a user in Beijing). A chat can carry
//! its own IANA timezone, set with `/timezone` or saved the first time the
//! model schedules a task in an explicit timezone. The turn clock and
//! `schedule_task` use it before the server's.

use crate::engine::internal::storage::db::Database;

fn meta_key(chat_id: i64) -> String {
    format!("chat_timezone:{chat_id}")
}

/// Canonical IANA name, or `None` when the name is not a timezone.
pub fn normalize_timezone(name: &str) -> Option<String> {
    name.trim()
        .parse::<chrono_tz::Tz>()
        .ok()
        .map(|tz| tz.name().to_string())
}

/// The chat's own timezone, when one is set and still valid.
pub fn chat_timezone(db: &Database, chat_id: i64) -> Option<String> {
    db.get_runtime_meta(&meta_key(chat_id))
        .ok()
        .flatten()
        .and_then(|v| normalize_timezone(&v))
}

/// The timezone a chat's times are read in: its own, else the server's.
pub fn effective_timezone(db: &Database, chat_id: i64, server_timezone: &str) -> String {
    chat_timezone(db, chat_id).unwrap_or_else(|| server_timezone.to_string())
}

/// Set (`Some`) or clear (`None`) a chat's timezone. Returns the canonical
/// name that was stored.
pub fn set_chat_timezone(
    db: &Database,
    chat_id: i64,
    timezone: Option<&str>,
) -> Result<Option<String>, String> {
    match timezone {
        None => {
            db.delete_runtime_meta(&meta_key(chat_id))
                .map_err(|e| e.to_string())?;
            Ok(None)
        }
        Some(name) => {
            let canonical = normalize_timezone(name).ok_or_else(|| {
                format!("'{}' is not a timezone; use an IANA name like Asia/Shanghai or America/New_York.", name.trim())
            })?;
            db.set_runtime_meta(&meta_key(chat_id), &canonical)
                .map_err(|e| e.to_string())?;
            Ok(Some(canonical))
        }
    }
}

/// Reply to `/timezone [name|reset]`.
pub fn handle_timezone_command(
    db: &Database,
    chat_id: i64,
    server_timezone: &str,
    args: &str,
) -> String {
    let args = args.trim();
    if args.is_empty() {
        return match chat_timezone(db, chat_id) {
            Some(tz) => format!(
                "This chat's timezone: {tz} (server: {server_timezone}). Change it with /timezone <Area/City>, or /timezone reset."
            ),
            None => format!(
                "This chat uses the server's timezone: {server_timezone}. Set your own with /timezone <Area/City>, e.g. /timezone Asia/Shanghai."
            ),
        };
    }
    if matches!(
        args.to_ascii_lowercase().as_str(),
        "reset" | "clear" | "off"
    ) {
        return match set_chat_timezone(db, chat_id, None) {
            Ok(_) => format!("Timezone reset; this chat uses the server's: {server_timezone}."),
            Err(e) => format!("Could not reset the timezone: {e}"),
        };
    }
    match set_chat_timezone(db, chat_id, Some(args)) {
        Ok(Some(tz)) => {
            let now = chrono::Utc::now()
                .with_timezone(&tz.parse::<chrono_tz::Tz>().unwrap_or(chrono_tz::Tz::UTC))
                .format("%Y-%m-%d %H:%M");
            format!("This chat's timezone is now {tz} (local time {now}). New reminders use it; existing tasks keep theirs.")
        }
        Ok(None) => unreachable!("a set returns the stored name"),
        Err(e) => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> (Database, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("mc_chat_tz_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        (Database::new(dir.to_str().unwrap()).unwrap(), dir)
    }

    #[test]
    fn a_chat_timezone_overrides_the_server_and_can_be_reset() {
        let (db, dir) = db();
        assert_eq!(effective_timezone(&db, 7, "UTC"), "UTC");
        let reply = handle_timezone_command(&db, 7, "UTC", "Asia/Shanghai");
        assert!(reply.contains("Asia/Shanghai"), "{reply}");
        assert_eq!(effective_timezone(&db, 7, "UTC"), "Asia/Shanghai");
        assert_eq!(effective_timezone(&db, 8, "UTC"), "UTC");
        assert!(handle_timezone_command(&db, 7, "UTC", "").contains("Asia/Shanghai"));
        handle_timezone_command(&db, 7, "UTC", "reset");
        assert_eq!(effective_timezone(&db, 7, "UTC"), "UTC");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unknown_name_is_refused_and_nothing_is_stored() {
        let (db, dir) = db();
        let reply = handle_timezone_command(&db, 7, "UTC", "Beijing");
        assert!(reply.contains("not a timezone"), "{reply}");
        assert_eq!(chat_timezone(&db, 7), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
