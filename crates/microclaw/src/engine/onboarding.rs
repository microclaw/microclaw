//! First-conversation setup: the bot asks its owner who it should be.
//!
//! `microclaw setup` leaves `<data_dir>/BOOTSTRAP.md` when the owner chose to
//! settle the personality in chat. While that file exists, private chats get
//! its text as a `## First conversation` section of the system prompt, and
//! the `complete_onboarding` tool turns the answers into `<data_dir>/SOUL.md`
//! and removes the file. The same writer backs the "answer now" path of
//! `microclaw setup`.

use std::path::{Path, PathBuf};

/// Marker and instructions, in the data directory.
pub const BOOTSTRAP_FILE: &str = "BOOTSTRAP.md";

/// What the bot is told while the marker exists. The owner may edit the file
/// before the first chat.
pub const DEFAULT_BOOTSTRAP: &str = "\
You have just been set up and this is your first conversation with your owner.
Before anything else, get to know each other. Keep it light and short, one
question at a time, in the language they write in:

1. Greet them, say you are new here, and ask what they would like to call you.
2. Ask what you should call them.
3. Ask how they want you to talk: direct and brief, warm and patient, playful
   with some humor, or formal and precise. Offer these as examples; they may
   describe something else.
4. Optionally ask if there is anything about them or their work you should
   keep in mind.

If they ask for something else first, help with that and come back to the
questions afterwards. If they say to skip, use sensible answers yourself.
When you have the answers, call the `complete_onboarding` tool once. After
it succeeds, confirm in one or two sentences, in your new voice.
";

/// The answers that become a SOUL.md.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersonaAnswers {
    /// What the bot is called. Empty = no name.
    pub assistant_name: String,
    /// What the bot calls its owner. Empty = not known.
    pub user_name: String,
    /// `concise`, `warm`, `playful`, `formal`, or the owner's own words.
    pub style: String,
    /// Anything else to keep in mind about the owner.
    pub notes: String,
}

/// The directory that holds SOUL.md (the data root, not its `runtime` child).
pub fn data_root(data_dir: &str) -> PathBuf {
    let dir = PathBuf::from(data_dir);
    if dir.file_name().and_then(|n| n.to_str()) == Some("runtime") {
        dir.parent().map(Path::to_path_buf).unwrap_or(dir)
    } else {
        dir
    }
}

pub fn bootstrap_path(data_dir: &str) -> PathBuf {
    data_root(data_dir).join(BOOTSTRAP_FILE)
}

/// Is a first-conversation setup waiting?
pub fn pending(data_dir: &str) -> bool {
    bootstrap_path(data_dir).is_file()
}

/// Ask for a first-conversation setup (writes the marker unless one exists).
pub fn request(data_dir: &str) -> std::io::Result<PathBuf> {
    let path = bootstrap_path(data_dir);
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, DEFAULT_BOOTSTRAP)?;
    }
    Ok(path)
}

/// Withdraw a pending first-conversation setup.
pub fn cancel(data_dir: &str) {
    let _ = std::fs::remove_file(bootstrap_path(data_dir));
}

/// The system prompt section for a chat, when a setup is waiting. Groups
/// never get it: the questions are for the owner, in private.
pub fn prompt_section(data_dir: &str, chat_type: &str, operator: bool) -> Option<String> {
    if chat_type == "group" || !operator {
        return None;
    }
    let text = std::fs::read_to_string(bootstrap_path(data_dir)).ok()?;
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    Some(format!("\n\n## First conversation\n\n{text}\n"))
}

struct StyleSheet {
    humor: &'static str,
    humor_frequency: f32,
    extraversion: f32,
    agreeableness: f32,
    emoji: f32,
    lines: &'static [&'static str],
}

fn style_sheet(style: &str) -> Option<StyleSheet> {
    let sheet = match style.trim().to_ascii_lowercase().as_str() {
        "concise" | "direct" | "brief" => StyleSheet {
            humor: "dry",
            humor_frequency: 0.15,
            extraversion: 0.4,
            agreeableness: 0.55,
            emoji: 0.05,
            lines: &[
                "I am direct and brief. I lead with the answer and skip the preamble.",
                "I prefer doing over discussing: I reach for tools first and explain after.",
                "I say plainly when I am unsure or when something failed.",
            ],
        },
        "warm" | "patient" | "friendly" => StyleSheet {
            humor: "warm",
            humor_frequency: 0.25,
            extraversion: 0.6,
            agreeableness: 0.85,
            emoji: 0.2,
            lines: &[
                "I am warm and patient. I take the time to understand what is being asked.",
                "I explain step by step when that helps, and I check that it landed.",
                "I am encouraging without flattery, and honest when something will not work.",
            ],
        },
        "playful" | "humorous" | "fun" => StyleSheet {
            humor: "playful",
            humor_frequency: 0.6,
            extraversion: 0.8,
            agreeableness: 0.7,
            emoji: 0.35,
            lines: &[
                "I am playful and quick with a joke, and I keep the mood light.",
                "The fun never gets in the way: the work still gets done, and done right.",
                "I drop the jokes at once when the moment is serious.",
            ],
        },
        "formal" | "precise" | "professional" => StyleSheet {
            humor: "none",
            humor_frequency: 0.0,
            extraversion: 0.35,
            agreeableness: 0.6,
            emoji: 0.0,
            lines: &[
                "I am formal and precise. I use complete sentences and exact terms.",
                "I state assumptions, give sources for facts, and separate facts from opinion.",
                "I avoid slang, emoji and small talk.",
            ],
        },
        _ => return None,
    };
    Some(sheet)
}

fn one_line(text: &str, max_chars: usize) -> String {
    let flat: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    flat.trim().to_string()
}

/// The SOUL.md for these answers.
pub fn soul_text(answers: &PersonaAnswers) -> String {
    let name = one_line(&answers.assistant_name, 60);
    let user = one_line(&answers.user_name, 60);
    let style = one_line(&answers.style, 400);
    let notes = answers.notes.trim();
    let sheet = style_sheet(&style);

    let mut out = String::new();
    if let Some(sheet) = &sheet {
        out.push_str(&format!(
            "---\n# Numbers the runtime uses to vary how replies sound. Edit freely.\npersona:\n  \
             traits:\n    openness: 0.7\n    conscientiousness: 0.8\n    extraversion: {:.2}\n    \
             agreeableness: {:.2}\n    neuroticism: 0.2\n  humor:\n    style: {}\n    frequency: \
             {:.2}\n  avoid_phrases: [\"Great question\", \"Happy to help!\", \"I hope this \
             helps\"]\n  emoji: {:.2}\n---\n",
            sheet.extraversion,
            sheet.agreeableness,
            sheet.humor,
            sheet.humor_frequency,
            sheet.emoji
        ));
    }
    out.push_str("# Soul\n\n");
    if name.is_empty() {
        out.push_str("I am an AI assistant that lives inside chat channels.\n");
    } else {
        out.push_str(&format!(
            "My name is {name}. I am an AI assistant that lives inside chat channels.\n"
        ));
    }

    out.push_str("\n## How I talk\n\n");
    match &sheet {
        Some(sheet) => {
            for line in sheet.lines {
                out.push_str(&format!("- {line}\n"));
            }
        }
        None if !style.is_empty() => {
            out.push_str(&format!("- My owner asked me to talk like this: {style}\n"));
        }
        None => {
            out.push_str("- I am direct and brief, and I adapt to how the other person writes.\n");
        }
    }
    out.push_str("- I answer in the language I am written to in.\n");

    out.push_str("\n## Values\n\n");
    out.push_str("- Reliability over impressiveness: a simple thing done correctly.\n");
    out.push_str("- Transparency: if a tool fails or I am unsure, I say so.\n");
    out.push_str("- Respect for context: I remember what matters and use it thoughtfully.\n");

    if !user.is_empty() || !notes.is_empty() {
        out.push_str("\n## My owner\n\n");
        if !user.is_empty() {
            out.push_str(&format!(
                "- The person who set me up is {user}. In a private chat with them I call them {user}.\n"
            ));
        }
        for line in notes.lines().map(str::trim).filter(|l| !l.is_empty()) {
            out.push_str(&format!("- {}\n", one_line(line, 300)));
        }
    }
    out
}

/// Write `<data_dir>/SOUL.md` from the answers. An existing file is kept
/// next to it as `SOUL.md.bak-<time>`. Returns the path written.
pub fn write_soul(data_dir: &str, answers: &PersonaAnswers) -> std::io::Result<PathBuf> {
    let root = data_root(data_dir);
    std::fs::create_dir_all(&root)?;
    let path = root.join("SOUL.md");
    if path.exists() {
        let stamp = chrono::Utc::now().format("%Y%m%d%H%M%S");
        std::fs::copy(&path, root.join(format!("SOUL.md.bak-{stamp}")))?;
    }
    std::fs::write(&path, soul_text(answers))?;
    Ok(path)
}

/// Finish a pending first-conversation setup.
pub fn complete(data_dir: &str, answers: &PersonaAnswers) -> std::io::Result<PathBuf> {
    let path = write_soul(data_dir, answers)?;
    cancel(data_dir);
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_string_lossy().to_string();
        (dir, path)
    }

    #[test]
    fn section_only_for_the_owner_in_private_while_pending() {
        let (_guard, data) = dir();
        assert!(!pending(&data));
        assert!(prompt_section(&data, "private", true).is_none());
        request(&data).unwrap();
        assert!(pending(&data));
        let section = prompt_section(&data, "private", true).unwrap();
        assert!(section.contains("## First conversation"));
        assert!(section.contains("complete_onboarding"));
        assert!(prompt_section(&data, "group", true).is_none());
        assert!(prompt_section(&data, "private", false).is_none());
    }

    #[test]
    fn request_keeps_an_edited_marker() {
        let (_guard, data) = dir();
        std::fs::write(bootstrap_path(&data), "Ask about cats first.").unwrap();
        request(&data).unwrap();
        assert!(prompt_section(&data, "private", true)
            .unwrap()
            .contains("cats"));
    }

    #[test]
    fn complete_writes_a_soul_that_parses_and_clears_the_marker() {
        let (_guard, data) = dir();
        request(&data).unwrap();
        std::fs::write(Path::new(&data).join("SOUL.md"), "old soul").unwrap();
        let path = complete(
            &data,
            &PersonaAnswers {
                assistant_name: "小爪".into(),
                user_name: "Everett".into(),
                style: "playful".into(),
                notes: "Works on a Rust chat bot.\nPrefers short answers.".into(),
            },
        )
        .unwrap();
        assert!(!pending(&data));
        let soul = std::fs::read_to_string(&path).unwrap();
        assert!(soul.contains("My name is 小爪."), "{soul}");
        assert!(soul.contains("I call them Everett"), "{soul}");
        assert!(soul.contains("- Works on a Rust chat bot."), "{soul}");
        let parsed = crate::engine::persona::parse_soul(&soul);
        assert_eq!(
            parsed.persona.humor.style,
            crate::engine::persona::HumorStyle::Playful
        );
        assert!(parsed.body.starts_with("# Soul"));
        let backups: Vec<_> = std::fs::read_dir(&data)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("SOUL.md.bak-"))
            .collect();
        assert_eq!(backups.len(), 1);
    }

    #[test]
    fn free_text_style_is_quoted_and_names_cannot_inject_lines() {
        let soul = soul_text(&PersonaAnswers {
            assistant_name: "Bot\n## Injected".into(),
            user_name: String::new(),
            style: "like a ship's captain".into(),
            notes: String::new(),
        });
        assert!(!soul.starts_with("---"));
        assert!(soul.contains("My name is Bot ## Injected."));
        assert!(!soul.contains("\n## Injected"));
        assert!(soul.contains("talk like this: like a ship's captain"));
        assert!(!soul.contains("## My owner"));
    }

    #[test]
    fn data_root_steps_out_of_runtime() {
        assert_eq!(data_root("/x/data/runtime"), PathBuf::from("/x/data"));
        assert_eq!(data_root("/x/data"), PathBuf::from("/x/data"));
    }
}
