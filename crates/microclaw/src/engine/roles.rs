//! Roles: a persona, the skills it reaches for, its proactive / dreaming
//! defaults and what it pays attention to remembering, switched per chat
//! with `/role`.
//!
//! A role is `<data_dir>/roles/<name>/ROLE.md`: YAML frontmatter (`title`,
//! `title_en`, `description`, `proactive`, `dreaming`, `memory_focus`,
//! `skills`) and a body that replaces the soul for chats using the role.
//! Three roles are built in (`life`, `study`, `writing`); a directory with
//! the same name overrides one. The chat's choice is the file
//! `<runtime>/groups/<chat_id>/ROLE` (next to the per-chat `SOUL.md`).

use std::path::{Path, PathBuf};

use crate::engine::config::Config;

const BUILT_IN: &[(&str, &str)] = &[
    ("life", include_str!("../../roles/built-in/life/ROLE.md")),
    ("study", include_str!("../../roles/built-in/study/ROLE.md")),
    (
        "writing",
        include_str!("../../roles/built-in/writing/ROLE.md"),
    ),
];

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Frontmatter {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    title_en: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    proactive: Option<Switch>,
    #[serde(default)]
    dreaming: Option<Switch>,
    #[serde(default)]
    memory_focus: Option<String>,
    #[serde(default)]
    skills: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Switch {
    On,
    Off,
}

/// One role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    /// Directory name, used by `/role use <name>`.
    pub name: String,
    pub title: String,
    pub title_en: Option<String>,
    pub description: String,
    /// The persona text (replaces the soul).
    pub persona: String,
    pub proactive: Option<bool>,
    pub dreaming: Option<bool>,
    pub memory_focus: Option<String>,
    pub skills: Vec<String>,
    pub built_in: bool,
}

impl Role {
    /// The `# Role` section of the system prompt (stable per role, so it
    /// stays in the cached prefix).
    pub fn prompt_section(&self) -> String {
        let mut out = format!("\n\n# Role: {}\n", self.title);
        if !self.description.is_empty() {
            out.push_str(&format!("{}\n", self.description));
        }
        if let Some(focus) = &self.memory_focus {
            out.push_str(&format!(
                "\nWhat to pay attention to and remember (write_memory / structured memory): {focus}\n"
            ));
        }
        if !self.skills.is_empty() {
            out.push_str(&format!(
                "\nSkills this role reaches for first: {}\n",
                self.skills.join(", ")
            ));
        }
        out
    }

    fn matches(&self, wanted: &str) -> bool {
        let w = wanted.trim().to_lowercase();
        self.name.to_lowercase() == w
            || self.title.to_lowercase() == w
            || self
                .title_en
                .as_deref()
                .is_some_and(|t| t.to_lowercase() == w)
    }
}

/// Parse a ROLE.md.
pub fn parse_role(name: &str, raw: &str, built_in: bool) -> Result<Role, String> {
    let raw = raw.trim_start_matches('\u{feff}');
    let (front, body) = match raw.strip_prefix("---") {
        Some(rest) => {
            let end = rest
                .find("\n---")
                .ok_or_else(|| "frontmatter is not closed with ---".to_string())?;
            (
                &rest[..end],
                rest[end + 4..].trim_start_matches(['\r', '\n']),
            )
        }
        None => ("", raw),
    };
    let fm: Frontmatter = if front.trim().is_empty() {
        Frontmatter::default()
    } else {
        serde_yaml::from_str(front).map_err(|e| format!("frontmatter: {e}"))?
    };
    let persona = body.trim().to_string();
    if persona.is_empty() {
        return Err("the role has no persona text after the frontmatter".into());
    }
    Ok(Role {
        name: name.to_string(),
        title: fm.title.unwrap_or_else(|| name.to_string()),
        title_en: fm.title_en,
        description: fm.description.unwrap_or_default(),
        persona,
        proactive: fm.proactive.map(|s| s == Switch::On),
        dreaming: fm.dreaming.map(|s| s == Switch::On),
        memory_focus: fm.memory_focus.filter(|s| !s.trim().is_empty()),
        skills: fm.skills,
        built_in,
    })
}

fn roles_dir(config: &Config) -> PathBuf {
    config.data_root_dir().join("roles")
}

fn choice_path(config: &Config, chat_id: i64) -> PathBuf {
    PathBuf::from(config.runtime_data_dir())
        .join("groups")
        .join(chat_id.to_string())
        .join("ROLE")
}

/// Every role: built-ins first, a user directory with the same name
/// replacing the built-in. Unreadable roles are skipped with a warning.
pub fn list_roles(config: &Config) -> Vec<Role> {
    let mut roles: Vec<Role> = BUILT_IN
        .iter()
        .filter_map(|(name, raw)| parse_role(name, raw, true).ok())
        .collect();
    let dir = roles_dir(config);
    let mut custom: Vec<(String, PathBuf)> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join("ROLE.md").is_file())
        .map(|e| {
            (
                e.file_name().to_string_lossy().to_string(),
                e.path().join("ROLE.md"),
            )
        })
        .collect();
    custom.sort();
    for (name, path) in custom {
        match std::fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|raw| parse_role(&name, &raw, false))
        {
            Ok(role) => {
                roles.retain(|r| r.name != role.name);
                roles.push(role);
            }
            Err(e) => tracing::warn!("role {} skipped: {e}", path.display()),
        }
    }
    roles
}

pub fn find_role(config: &Config, wanted: &str) -> Option<Role> {
    list_roles(config).into_iter().find(|r| r.matches(wanted))
}

/// The role a chat uses, if any.
pub fn active_role(config: &Config, chat_id: i64) -> Option<Role> {
    let name = std::fs::read_to_string(choice_path(config, chat_id)).ok()?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    find_role(config, name)
}

fn set_choice(config: &Config, chat_id: i64, name: Option<&str>) -> std::io::Result<()> {
    let path = choice_path(config, chat_id);
    match name {
        Some(name) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, name)
        }
        None => match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    }
}

/// Switch `chat_id` to the role `name` (`None` = default persona) and apply
/// the role's proactive / dreaming defaults. Returns the role and the
/// switches it set. Shared by `/role` and the web API.
pub fn apply_role(
    config: &Config,
    db: &crate::engine::internal::storage::db::Database,
    chat_id: i64,
    name: Option<&str>,
) -> Result<Option<(Role, Vec<String>)>, String> {
    let Some(name) = name.map(str::trim).filter(|n| !n.is_empty()) else {
        set_choice(config, chat_id, None)
            .map_err(|e| format!("Could not switch roles off: {e}"))?;
        return Ok(None);
    };
    let role = find_role(config, name)
        .ok_or_else(|| format!("No role called \"{name}\" (/role list)."))?;
    set_choice(config, chat_id, Some(&role.name))
        .map_err(|e| format!("Could not switch roles: {e}"))?;
    let mut notes = Vec::new();
    for (on, key, label) in [
        (
            role.proactive,
            crate::engine::inner_life::proactive_key(chat_id),
            "proactive messages",
        ),
        (
            role.dreaming,
            crate::engine::inner_life::dreaming_key(chat_id),
            "memory tidying",
        ),
    ] {
        let Some(on) = on else { continue };
        let value = if on { "on" } else { "off" };
        if db.set_runtime_meta(&key, value).is_ok() {
            notes.push(format!("{label} {value}"));
        }
    }
    Ok(Some((role, notes)))
}

/// `/role list | use <name> | off` (no argument = the current role).
pub async fn handle_role_command(
    state: &crate::engine::runtime::AppState,
    chat_id: i64,
    args: &str,
) -> String {
    let config = &state.config;
    let (cmd, rest) = args.split_once(' ').unwrap_or((args, ""));
    match cmd.trim() {
        "" => match active_role(config, chat_id) {
            Some(role) => format!(
                "Role here: {} ({}). /role off to go back to the default persona.",
                role.title, role.name
            ),
            None => "No role here. /role list shows the roles, /role use <name> picks one.".into(),
        },
        "list" => {
            let current = active_role(config, chat_id).map(|r| r.name);
            let mut out = String::from("Roles:\n");
            for role in list_roles(config) {
                let mark = if current.as_deref() == Some(role.name.as_str()) {
                    "▶ "
                } else {
                    "- "
                };
                out.push_str(&format!("{mark}{} `{}`", role.title, role.name));
                if !role.description.is_empty() {
                    out.push_str(&format!(": {}", role.description));
                }
                out.push('\n');
            }
            out.push_str(&format!(
                "/role use <name> to switch. Your own roles go in {}/<name>/ROLE.md.",
                roles_dir(config).display()
            ));
            out
        }
        "use" => {
            let wanted = rest.trim().to_string();
            let cfg = config.clone();
            match crate::engine::internal::storage::db::call_blocking(state.db.clone(), move |db| {
                Ok::<_, crate::protocol::error::MicroClawError>(apply_role(
                    &cfg,
                    db,
                    chat_id,
                    Some(&wanted),
                ))
            })
            .await
            {
                Ok(Ok(Some((role, notes)))) => {
                    let mut reply = format!("Now: {}. {}", role.title, role.description);
                    if !notes.is_empty() {
                        reply.push_str(&format!("\n({})", notes.join(", ")));
                    }
                    reply
                }
                Ok(Ok(None)) => "Back to the default persona.".into(),
                Ok(Err(e)) | Err(crate::protocol::error::MicroClawError::ToolExecution(e)) => e,
                Err(e) => e.to_string(),
            }
        }
        "off" => match set_choice(config, chat_id, None) {
            Ok(()) => "Back to the default persona.".into(),
            Err(e) => format!("Could not switch roles off: {e}"),
        },
        _ => "Usage: /role [list|use <name>|off]".into(),
    }
}

/// Check a role directory (for `doctor` and authors).
pub fn validate_role_dir(dir: &Path) -> Result<Role, String> {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| "not a directory name".to_string())?;
    let raw = std::fs::read_to_string(dir.join("ROLE.md")).map_err(|e| e.to_string())?;
    parse_role(&name, &raw, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_roles_parse() {
        for (name, raw) in BUILT_IN {
            let role = parse_role(name, raw, true).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(
                !role.persona.is_empty() && role.memory_focus.is_some(),
                "{name}"
            );
        }
        let life = parse_role("life", BUILT_IN[0].1, true).unwrap();
        assert_eq!(life.title, "生活助理");
        assert_eq!(life.proactive, Some(true));
        assert!(life.prompt_section().contains("# Role: 生活助理"));
        assert!(!life.persona.contains("memory_focus"));
    }

    #[test]
    fn bad_frontmatter_is_an_error() {
        assert!(parse_role("x", "---\nunknown_key: 1\n---\nbody", false).is_err());
        assert!(parse_role("x", "---\ntitle: X\n---\n", false).is_err());
        assert!(parse_role("x", "---\ntitle: X\nbody without end", false).is_err());
        let plain = parse_role("x", "Just a persona.", false).unwrap();
        assert_eq!((plain.title.as_str(), plain.proactive), ("x", None));
    }

    #[test]
    fn choice_per_chat_and_user_override() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::test_defaults();
        config.data_dir = dir.path().to_string_lossy().to_string();
        assert!(active_role(&config, 5).is_none());
        set_choice(&config, 5, Some("study")).unwrap();
        assert_eq!(active_role(&config, 5).unwrap().title, "学习伙伴");
        assert!(active_role(&config, 6).is_none());
        // Found by title too.
        assert_eq!(find_role(&config, "写作伙伴").unwrap().name, "writing");
        assert_eq!(find_role(&config, "life assistant").unwrap().name, "life");
        // A user directory replaces the built-in.
        let custom = dir.path().join("roles").join("study");
        std::fs::create_dir_all(&custom).unwrap();
        std::fs::write(
            custom.join("ROLE.md"),
            "---\ntitle: My tutor\n---\nBe strict.",
        )
        .unwrap();
        let role = active_role(&config, 5).unwrap();
        assert_eq!((role.title.as_str(), role.built_in), ("My tutor", false));
        assert_eq!(list_roles(&config).len(), 3);
        set_choice(&config, 5, None).unwrap();
        assert!(active_role(&config, 5).is_none());
        set_choice(&config, 5, None).unwrap();
    }
}
