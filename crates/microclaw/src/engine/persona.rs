//! Structured persona: the optional YAML frontmatter of a SOUL.md.
//!
//! The prose body of SOUL.md stays the identity the model reads inside
//! `<soul>`. The frontmatter holds numbers the runtime uses: Big Five traits
//! and humour settings shape the per-turn expression knobs
//! (`engine::expression`), and `baseline_affect` is where the bot's own mood
//! (`engine::affect`) settles. The numbers themselves are never put in the
//! prompt; only `verbal_tics` and `avoid_phrases` are rendered, as two stable
//! lines in the cached prefix.
//!
//! ```markdown
//! ---
//! persona:
//!   traits: { openness: 0.7, conscientiousness: 0.8, extraversion: 0.4, agreeableness: 0.6, neuroticism: 0.2 }
//!   humor: { style: dry, frequency: 0.3 }
//!   verbal_tics: ["on it"]
//!   avoid_phrases: ["Great question"]
//!   emoji: 0.2
//!   baseline_affect: { pleasure: 0.3, arousal: 0.0, dominance: 0.2 }
//! ---
//! # Soul
//! ...
//! ```
//!
//! A SOUL.md without frontmatter gets [`Persona::default`], which reproduces
//! the behaviour from before the persona layer existed. Frontmatter that does
//! not parse is logged and ignored; the body is still used.

use serde::Deserialize;
use tracing::warn;

/// Big Five traits, each in `0.0..=1.0`.
#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
#[serde(default)]
pub struct Traits {
    pub openness: f32,
    pub conscientiousness: f32,
    pub extraversion: f32,
    pub agreeableness: f32,
    pub neuroticism: f32,
}

impl Default for Traits {
    fn default() -> Self {
        Self {
            openness: 0.5,
            conscientiousness: 0.5,
            extraversion: 0.5,
            agreeableness: 0.5,
            neuroticism: 0.5,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HumorStyle {
    #[default]
    Dry,
    Warm,
    Playful,
    None,
}

impl HumorStyle {
    pub fn label(self) -> &'static str {
        match self {
            HumorStyle::Dry => "dry, understated",
            HumorStyle::Warm => "warm, gentle",
            HumorStyle::Playful => "playful, light",
            HumorStyle::None => "none",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
#[serde(default)]
pub struct Humor {
    pub style: HumorStyle,
    /// Chance, on a turn where a joke is acceptable, that one is invited.
    pub frequency: f32,
}

impl Default for Humor {
    fn default() -> Self {
        Self {
            style: HumorStyle::Dry,
            frequency: 0.3,
        }
    }
}

/// A point in pleasure / arousal / dominance space, each in `-1.0..=1.0`.
#[derive(Clone, Copy, Debug, PartialEq, Deserialize, serde::Serialize, Default)]
#[serde(default)]
pub struct Pad {
    pub pleasure: f32,
    pub arousal: f32,
    pub dominance: f32,
}

impl Pad {
    pub fn clamped(self) -> Self {
        Self {
            pleasure: self.pleasure.clamp(-1.0, 1.0),
            arousal: self.arousal.clamp(-1.0, 1.0),
            dominance: self.dominance.clamp(-1.0, 1.0),
        }
    }

    pub fn distance(self, other: Pad) -> f32 {
        let dp = self.pleasure - other.pleasure;
        let da = self.arousal - other.arousal;
        let dd = self.dominance - other.dominance;
        (dp * dp + da * da + dd * dd).sqrt()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Persona {
    pub traits: Traits,
    pub humor: Humor,
    pub verbal_tics: Vec<String>,
    pub avoid_phrases: Vec<String>,
    /// Tendency to use emoji, `0.0..=1.0`.
    pub emoji: f32,
    pub baseline_affect: Pad,
}

impl Default for Persona {
    fn default() -> Self {
        Self {
            traits: Traits::default(),
            humor: Humor::default(),
            verbal_tics: Vec::new(),
            avoid_phrases: Vec::new(),
            emoji: 0.1,
            baseline_affect: Pad {
                pleasure: 0.2,
                arousal: 0.0,
                dominance: 0.2,
            },
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawPersona {
    traits: Option<Traits>,
    humor: Option<Humor>,
    verbal_tics: Vec<String>,
    avoid_phrases: Vec<String>,
    emoji: Option<f32>,
    baseline_affect: Option<Pad>,
}

#[derive(Deserialize)]
struct Frontmatter {
    #[serde(default)]
    persona: Option<RawPersona>,
}

const MAX_PHRASES: usize = 12;
const MAX_PHRASE_CHARS: usize = 60;

fn unit(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.5
    }
}

fn clean_phrases(list: Vec<String>) -> Vec<String> {
    list.into_iter()
        .map(|s| s.trim().chars().take(MAX_PHRASE_CHARS).collect::<String>())
        .filter(|s| !s.is_empty())
        .take(MAX_PHRASES)
        .collect()
}

impl From<RawPersona> for Persona {
    fn from(raw: RawPersona) -> Self {
        let d = Persona::default();
        let t = raw.traits.unwrap_or(d.traits);
        let h = raw.humor.unwrap_or(d.humor);
        let pad = raw.baseline_affect.unwrap_or(d.baseline_affect);
        let pad = Pad {
            pleasure: if pad.pleasure.is_finite() {
                pad.pleasure
            } else {
                0.0
            },
            arousal: if pad.arousal.is_finite() {
                pad.arousal
            } else {
                0.0
            },
            dominance: if pad.dominance.is_finite() {
                pad.dominance
            } else {
                0.0
            },
        }
        .clamped();
        Persona {
            traits: Traits {
                openness: unit(t.openness),
                conscientiousness: unit(t.conscientiousness),
                extraversion: unit(t.extraversion),
                agreeableness: unit(t.agreeableness),
                neuroticism: unit(t.neuroticism),
            },
            humor: Humor {
                style: h.style,
                frequency: unit(h.frequency),
            },
            verbal_tics: clean_phrases(raw.verbal_tics),
            avoid_phrases: clean_phrases(raw.avoid_phrases),
            emoji: raw.emoji.map(unit).unwrap_or(d.emoji),
            baseline_affect: pad,
        }
    }
}

/// Error from [`parse_soul`] when frontmatter is present but unusable.
#[derive(Debug, Clone, PartialEq)]
pub struct FrontmatterError(pub String);

/// The parts of a SOUL.md: the persona (default when there is no usable
/// frontmatter), the body the model reads, and a frontmatter error, if any.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedSoul {
    pub persona: Persona,
    pub body: String,
    pub error: Option<FrontmatterError>,
}

/// Split the `---` frontmatter off a SOUL.md.
pub fn parse_soul(raw: &str) -> ParsedSoul {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let Some((yaml, body)) = split_frontmatter(text) else {
        return ParsedSoul {
            persona: Persona::default(),
            body: raw.to_string(),
            error: None,
        };
    };
    let body = body.trim_start_matches(['\r', '\n']).to_string();
    match serde_yaml::from_str::<Frontmatter>(yaml) {
        Ok(fm) => ParsedSoul {
            persona: fm.persona.map(Persona::from).unwrap_or_default(),
            body,
            error: None,
        },
        Err(e) => ParsedSoul {
            persona: Persona::default(),
            body,
            error: Some(FrontmatterError(e.to_string())),
        },
    }
}

/// [`parse_soul`], logging a frontmatter error with the given source label.
pub fn parse_soul_logged(raw: &str, source: &str) -> ParsedSoul {
    let parsed = parse_soul(raw);
    if let Some(FrontmatterError(e)) = &parsed.error {
        warn!(source, error = %e, "SOUL.md frontmatter ignored: it does not parse");
    }
    parsed
}

fn split_frontmatter(text: &str) -> Option<(&str, &str)> {
    let rest = text
        .strip_prefix("---\n")
        .or_else(|| text.strip_prefix("---\r\n"))?;
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        if line.trim_end_matches(['\r', '\n']) == "---" {
            let yaml = &rest[..offset];
            let body = &rest[offset + line.len()..];
            return Some((yaml, body));
        }
        offset += line.len();
    }
    None
}

/// Lines for the cached system-prompt prefix (stable per SOUL), or `None`
/// when the persona has neither verbal tics nor phrases to avoid.
/// The SOUL persona in effect for a chat (per-chat SOUL first), or the
/// default persona when there is no SOUL or no frontmatter.
pub fn persona_for_chat(
    config: &crate::engine::config::Config,
    caller_channel: &str,
    chat_id: i64,
) -> Persona {
    crate::engine::agent_engine::load_soul_content(config, caller_channel, chat_id)
        .map(|raw| parse_soul(&raw).persona)
        .unwrap_or_default()
}

pub fn render_static_guidance(persona: &Persona) -> Option<String> {
    if persona.verbal_tics.is_empty() && persona.avoid_phrases.is_empty() {
        return None;
    }
    let quote = |list: &[String]| {
        list.iter()
            .map(|p| format!("\"{p}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut out = String::from("\n# Voice habits\n\n");
    if !persona.verbal_tics.is_empty() {
        out.push_str(&format!(
            "- Phrases that are yours (use one now and then, never in every reply): {}\n",
            quote(&persona.verbal_tics)
        ));
    }
    if !persona.avoid_phrases.is_empty() {
        out.push_str(&format!("- Never say: {}\n", quote(&persona.avoid_phrases)));
    }
    Some(out)
}

/// `/persona` and `/persona reset`: what the persona layer is doing in this
/// chat. Reset (the mood back to the baseline) is for operators only.
pub async fn handle_persona_command(
    state: &crate::engine::runtime::AppState,
    chat_id: i64,
    caller_channel: &str,
    args: &str,
    sender_id: Option<&str>,
) -> String {
    let cfg = &state.config.persona;
    let lang = crate::engine::lang::chat_language(state.db.clone(), chat_id).await;
    let l = |en: &'static str, zh: &'static str| lang.pick(en, zh);
    let args = args.trim();
    if args == "reset" {
        if !state.config.is_operator(caller_channel, sender_id) {
            return l(
                "Only an operator can reset my mood here.",
                "在这里只有 operator 可以重置我的情绪。",
            )
            .to_string();
        }
        let had = crate::engine::affect::reset(&state.db, chat_id).await;
        return if had {
            l(
                "Mood reset to my usual baseline.",
                "情绪已重置为平时的基线。",
            )
            .to_string()
        } else {
            l(
                "Nothing to reset: my mood is at its baseline.",
                "不用重置：情绪就在基线上。",
            )
            .to_string()
        };
    }
    if !args.is_empty() {
        return l("Usage: /persona [reset]", "用法：/persona [reset]").to_string();
    }

    let raw =
        crate::engine::agent_engine::load_soul_content(&state.config, caller_channel, chat_id);
    let parsed = raw.as_deref().map(parse_soul);
    let persona = parsed
        .as_ref()
        .map(|p| p.persona.clone())
        .unwrap_or_default();
    let mut out = String::from(l("Persona\n", "人格\n"));
    out.push_str(
        match (&raw, parsed.as_ref().and_then(|p| p.error.as_ref())) {
            (None, _) => l(
                "- SOUL: none (default identity)\n",
                "- SOUL：未设置（使用默认身份）\n",
            ),
            (Some(_), Some(_)) => l(
                "- SOUL: loaded, but its frontmatter does not parse (defaults used)\n",
                "- SOUL：已加载，但前置配置解析失败（使用默认值）\n",
            ),
            (Some(r), None) if r.trim_start().starts_with("---") => l(
                "- SOUL: loaded with persona frontmatter\n",
                "- SOUL：已加载，含人格前置配置\n",
            ),
            (Some(_), None) => l(
                "- SOUL: loaded, no frontmatter (defaults used)\n",
                "- SOUL：已加载，没有前置配置（使用默认值）\n",
            ),
        },
    );
    let t = persona.traits;
    out.push_str(&format!(
        "{} {:.1}, {} {:.1}, {} {:.1}, {} {:.1}, {} {:.1}\n",
        l("- Traits: openness", "- 性格：开放性"),
        t.openness,
        l("conscientiousness", "尽责性"),
        t.conscientiousness,
        l("extraversion", "外向性"),
        t.extraversion,
        l("agreeableness", "宜人性"),
        t.agreeableness,
        l("neuroticism", "神经质"),
        t.neuroticism
    ));
    out.push_str(&format!(
        "{} {} ({} {:.1})\n",
        l("- Humour:", "- 幽默："),
        persona.humor.style.label(),
        l("frequency", "频率"),
        persona.humor.frequency
    ));
    let on = cfg.applies_to(caller_channel);
    let flag = |b: bool| if b { l("on", "开") } else { l("off", "关") };
    out.push_str(&format!(
        "{} {} ({} {}, {} {}, {} {})\n",
        l("- Layer here:", "- 本聊天的人格层："),
        flag(on),
        l("expression", "表达变化"),
        flag(on && cfg.expression_variation),
        l("mood", "情绪"),
        flag(on && cfg.affect.enabled),
        l("running jokes", "内部梗"),
        flag(on && cfg.rapport_memory)
    ));
    if on && cfg.affect.enabled {
        match crate::engine::affect::load(&state.db, chat_id).await {
            Some(s) => {
                let now = chrono::Utc::now();
                let pad = crate::engine::affect::decay(
                    s.pad,
                    persona.baseline_affect,
                    s.updated_at,
                    now,
                    cfg.affect.half_life_hours,
                );
                let label = if pad.distance(persona.baseline_affect) < 0.1 {
                    l("at my baseline", "在基线上")
                } else {
                    crate::engine::affect::describe(pad, persona.baseline_affect)
                };
                out.push_str(&format!(
                    "{} {label} (pleasure {:+.2}, arousal {:+.2}, dominance {:+.2}; {} {})\n",
                    l("- Mood:", "- 情绪："),
                    pad.pleasure,
                    pad.arousal,
                    pad.dominance,
                    l("last change:", "最近一次变化："),
                    if s.cause.is_empty() {
                        "-"
                    } else {
                        s.cause.as_str()
                    }
                ));
            }
            None => out.push_str(l("- Mood: at my baseline\n", "- 情绪：在基线上\n")),
        }
    }
    if let Some(line) = crate::engine::expression::last_for(chat_id) {
        out.push_str(&format!(
            "{} {line}\n",
            l("- Last style:", "- 上一条回复的风格：")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soul_without_frontmatter_keeps_body_and_default_persona() {
        let raw = "# Soul\n\nI am calm.\n";
        let p = parse_soul(raw);
        assert_eq!(p.body, raw);
        assert_eq!(p.persona, Persona::default());
        assert!(p.error.is_none());
        assert!(render_static_guidance(&p.persona).is_none());
    }

    #[test]
    fn frontmatter_is_parsed_and_stripped() {
        let raw = "---\npersona:\n  traits: { extraversion: 0.9 }\n  humor: { style: playful, frequency: 0.6 }\n  verbal_tics: [\"on it\"]\n  avoid_phrases: [\"Great question\"]\n  emoji: 0.5\n  baseline_affect: { pleasure: 0.5 }\n---\n\n# Soul\nbody\n";
        let p = parse_soul(raw);
        assert!(p.error.is_none());
        assert_eq!(p.body, "# Soul\nbody\n");
        assert_eq!(p.persona.traits.extraversion, 0.9);
        assert_eq!(p.persona.traits.openness, 0.5);
        assert_eq!(p.persona.humor.style, HumorStyle::Playful);
        assert_eq!(p.persona.humor.frequency, 0.6);
        assert_eq!(p.persona.emoji, 0.5);
        assert_eq!(p.persona.baseline_affect.pleasure, 0.5);
        assert_eq!(p.persona.baseline_affect.dominance, 0.0);
        let g = render_static_guidance(&p.persona).unwrap();
        assert!(g.contains("\"on it\""));
        assert!(g.contains("Never say: \"Great question\""));
    }

    #[test]
    fn out_of_range_values_are_clamped() {
        let raw = "---\npersona:\n  traits: { neuroticism: 7 }\n  humor: { frequency: -2 }\n  emoji: 3\n  baseline_affect: { pleasure: 4, arousal: -9 }\n---\nbody";
        let p = parse_soul(raw).persona;
        assert_eq!(p.traits.neuroticism, 1.0);
        assert_eq!(p.humor.frequency, 0.0);
        assert_eq!(p.emoji, 1.0);
        assert_eq!(p.baseline_affect.pleasure, 1.0);
        assert_eq!(p.baseline_affect.arousal, -1.0);
    }

    #[test]
    fn broken_frontmatter_falls_back_but_keeps_body() {
        let raw = "---\npersona: [unclosed\n---\n# Soul\nbody";
        let p = parse_soul(raw);
        assert!(p.error.is_some());
        assert_eq!(p.persona, Persona::default());
        assert_eq!(p.body, "# Soul\nbody");
    }

    #[test]
    fn unterminated_frontmatter_is_treated_as_plain_body() {
        let raw = "---\nnot closed\n# Soul";
        let p = parse_soul(raw);
        assert_eq!(p.body, raw);
        assert!(p.error.is_none());
    }

    #[test]
    fn frontmatter_without_persona_key_is_default() {
        let p = parse_soul("---\ntitle: x\n---\nbody");
        assert!(p.error.is_none());
        assert_eq!(p.persona, Persona::default());
        assert_eq!(p.body, "body");
    }

    #[test]
    fn crlf_frontmatter_parses() {
        let p = parse_soul("---\r\npersona:\r\n  emoji: 0.4\r\n---\r\nbody");
        assert!(p.error.is_none());
        assert_eq!(p.persona.emoji, 0.4);
        assert_eq!(p.body, "body");
    }
}
