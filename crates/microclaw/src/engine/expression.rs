//! Per-turn expression knobs: how this reply should *sound* — its length,
//! how it opens, whether a joke is welcome, emoji, a verbal tic — drawn from
//! distributions shaped by the SOUL persona, the user's mood, how well the
//! bot knows the chat and its own mood.
//!
//! Aligned models collapse onto the most typical phrasing (Zhang et al.,
//! "Verbalized Sampling", ICML 2026). Raising the temperature would also make
//! tool calls less reliable, so the variation is put in the prompt instead:
//! one short line in `<turn_context>`, plus the openers of the last few
//! replies to steer away from. The knobs only shape wording; they never
//! affect which tools run or how risk is judged.
//!
//! The draw is seeded from the chat and the incoming message, so replaying a
//! conversation reproduces the same knobs (the replay eval depends on it).

use crate::engine::mood::Mood;
use crate::engine::persona::{HumorStyle, Persona};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Length {
    Terse,
    Normal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opener {
    Direct,
    AckFirst,
    Reaction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HumorKnob {
    Off,
    Allowed,
    Invited,
}

impl HumorKnob {
    pub fn allows_jokes(self) -> bool {
        !matches!(self, HumorKnob::Off)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Knobs {
    pub length: Length,
    pub opener: Opener,
    pub humor: HumorKnob,
    pub emoji: bool,
    pub tic: Option<String>,
}

/// Inputs to one draw.
pub struct KnobInputs<'a> {
    pub persona: &'a Persona,
    pub user_mood: Option<Mood>,
    pub user_text: &'a str,
    /// Stored messages in the chat (how well the bot knows it).
    pub message_count: i64,
    pub is_group: bool,
    /// The bot's own pleasure relative to its baseline, if mood is tracked.
    pub pleasure_delta: f32,
    pub seed: u64,
}

/// SplitMix64: tiny, dependency-free and good enough for a handful of draws.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, 1)`.
    fn unit(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }

    fn chance(&mut self, p: f32) -> bool {
        self.unit() < p.clamp(0.0, 1.0)
    }
}

/// A stable seed for a chat and its incoming message (FNV-1a over the text).
pub fn seed_for(chat_id: i64, message_count: i64, user_text: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |bytes: &[u8]| {
        for b in bytes {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
    };
    eat(&chat_id.to_le_bytes());
    eat(&message_count.to_le_bytes());
    eat(user_text.as_bytes());
    h
}

/// 0.0 for a new chat, 1.0 for a long one.
fn familiarity(message_count: i64) -> f32 {
    ((message_count as f32 - 20.0) / 180.0).clamp(0.0, 1.0)
}

fn asks_for_depth(text: &str) -> bool {
    let lower = text.to_lowercase();
    const CUES: &[&str] = &[
        "in detail",
        "explain",
        "write up",
        "full plan",
        "step by step",
        "详细",
        "展开",
        "解释",
        "完整",
        "方案",
        "文档",
    ];
    text.chars().count() > 200 || CUES.iter().any(|c| lower.contains(c))
}

pub fn sample(input: &KnobInputs<'_>) -> Knobs {
    let p = input.persona;
    let t = &p.traits;
    let mut rng = Rng(input.seed);
    let fam = familiarity(input.message_count);
    let tender = matches!(
        input.user_mood,
        Some(Mood::Frustrated | Mood::Sad | Mood::Confused)
    );

    let length = if matches!(input.user_mood, Some(Mood::Urgent)) {
        Length::Terse
    } else if tender || asks_for_depth(input.user_text) {
        Length::Normal
    } else if rng.chance(0.25 + 0.4 * (1.0 - t.extraversion)) {
        Length::Terse
    } else {
        Length::Normal
    };

    let opener = {
        let reaction_w = if tender || matches!(input.user_mood, Some(Mood::Urgent)) {
            0.0
        } else {
            0.1 + 0.25 * fam + 0.15 * t.extraversion
        };
        let ack_w = 0.25 + if tender { 0.2 } else { 0.0 };
        let direct_w = 0.5;
        let roll = rng.unit() * (reaction_w + ack_w + direct_w);
        if roll < direct_w {
            Opener::Direct
        } else if roll < direct_w + ack_w {
            Opener::AckFirst
        } else {
            Opener::Reaction
        }
    };

    let humor = if p.humor.style == HumorStyle::None
        || tender
        || matches!(input.user_mood, Some(Mood::Urgent))
    {
        HumorKnob::Off
    } else {
        let mut invite = p.humor.frequency * (1.0 + input.pleasure_delta.clamp(-0.5, 0.5));
        if matches!(input.user_mood, Some(Mood::Playful | Mood::Excited)) {
            invite += 0.25;
        }
        if input.is_group {
            invite *= 0.5;
        }
        invite *= 0.6 + 0.4 * fam;
        if rng.chance(invite) {
            HumorKnob::Invited
        } else {
            HumorKnob::Allowed
        }
    };

    let emoji =
        !matches!(input.user_mood, Some(Mood::Frustrated | Mood::Sad)) && rng.chance(p.emoji);

    let tic = if !p.verbal_tics.is_empty() && rng.chance(0.15) {
        let i = (rng.next_u64() % p.verbal_tics.len() as u64) as usize;
        Some(p.verbal_tics[i].clone())
    } else {
        None
    };

    Knobs {
        length,
        opener,
        humor,
        emoji,
        tic,
    }
}

const OPENER_STOPS: &[char] = &[
    ',', '.', '!', '?', ':', ';', '\n', '，', '。', '！', '？', '：', '；', '、', '—',
];

/// The opening words of a reply, as the model would recognise its own habit.
pub fn opener_of(text: &str) -> Option<String> {
    let first = text.trim_start();
    let cut = first
        .char_indices()
        .find(|(_, c)| OPENER_STOPS.contains(c))
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(first.len());
    let head: String = first[..cut].chars().take(16).collect();
    let head = head.trim().to_string();
    (!head.is_empty()).then_some(head)
}

/// Distinct openers of the most recent replies, newest first, at most `max`.
pub fn recent_openers<'a>(
    bot_replies_newest_first: impl IntoIterator<Item = &'a str>,
    max: usize,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for text in bot_replies_newest_first {
        if let Some(o) = opener_of(text) {
            if !out.contains(&o) {
                out.push(o);
            }
        }
        if out.len() >= max {
            break;
        }
    }
    out
}

pub fn render(k: &Knobs, persona: &Persona, avoid_openers: &[String]) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(
        match k.length {
            Length::Terse => "keep it short (a sentence or two) unless the task needs more",
            Length::Normal => "length as the request needs",
        }
        .to_string(),
    );
    parts.push(
        match k.opener {
            Opener::Direct => "open with the answer itself",
            Opener::AckFirst => "open with a quick, natural acknowledgement, then answer",
            Opener::Reaction => "open with a brief, genuine reaction to what they said",
        }
        .to_string(),
    );
    parts.push(match k.humor {
        HumorKnob::Off => "no jokes this time".to_string(),
        HumorKnob::Allowed => "a joke only if one fits naturally".to_string(),
        HumorKnob::Invited => format!(
            "you're in the mood for a light {} joke if it fits; kind and about the situation, not at anyone's expense",
            persona.humor.style.label()
        ),
    });
    parts.push(
        if k.emoji {
            "an emoji is fine"
        } else {
            "no emoji"
        }
        .to_string(),
    );
    if let Some(tic) = &k.tic {
        parts.push(format!("\"{tic}\" would sound like you here"));
    }
    let mut line = format!(
        "Style for this reply (follow quietly, never mention it): {}.",
        parts.join("; ")
    );
    if !avoid_openers.is_empty() {
        let list = avoid_openers
            .iter()
            .map(|o| format!("\"{o}\""))
            .collect::<Vec<_>>()
            .join(", ");
        line.push_str(&format!(
            " Your recent replies opened with {list}; open differently this time."
        ));
    }
    line
}

/// The last style line per chat, for `/persona`. In-process only.
static LAST_STYLE: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<i64, String>>> =
    std::sync::LazyLock::new(Default::default);

pub fn remember_last(chat_id: i64, line: &str) {
    if let Ok(mut map) = LAST_STYLE.lock() {
        if map.len() >= 10_000 {
            map.clear();
        }
        map.insert(chat_id, line.to_string());
    }
}

pub fn last_for(chat_id: i64) -> Option<String> {
    LAST_STYLE.lock().ok()?.get(&chat_id).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs<'a>(persona: &'a Persona, mood: Option<Mood>, seed: u64) -> KnobInputs<'a> {
        KnobInputs {
            persona,
            user_mood: mood,
            user_text: "hey, what's up",
            message_count: 100,
            is_group: false,
            pleasure_delta: 0.0,
            seed,
        }
    }

    #[test]
    fn same_seed_same_knobs() {
        let p = Persona::default();
        assert_eq!(sample(&inputs(&p, None, 42)), sample(&inputs(&p, None, 42)));
        assert_eq!(seed_for(1, 2, "x"), seed_for(1, 2, "x"));
        assert_ne!(seed_for(1, 2, "x"), seed_for(1, 3, "x"));
    }

    #[test]
    fn no_jokes_when_user_is_upset_or_hurried() {
        let p = Persona::default();
        for mood in [Mood::Frustrated, Mood::Sad, Mood::Urgent, Mood::Confused] {
            for seed in 0..200 {
                assert_eq!(sample(&inputs(&p, Some(mood), seed)).humor, HumorKnob::Off);
            }
        }
    }

    #[test]
    fn humor_style_none_never_jokes() {
        let mut p = Persona::default();
        p.humor.style = HumorStyle::None;
        p.humor.frequency = 1.0;
        assert!((0..200).all(|s| sample(&inputs(&p, None, s)).humor == HumorKnob::Off));
    }

    #[test]
    fn urgent_is_terse_and_depth_request_is_not() {
        let p = Persona::default();
        assert!(
            (0..100).all(|s| sample(&inputs(&p, Some(Mood::Urgent), s)).length == Length::Terse)
        );
        let mut i = inputs(&p, None, 0);
        i.user_text = "请详细解释一下";
        assert!((0..100).all(|s| {
            i.seed = s;
            sample(&i).length == Length::Normal
        }));
    }

    #[test]
    fn distributions_follow_traits() {
        let mut intro = Persona::default();
        intro.traits.extraversion = 0.0;
        intro.humor.frequency = 0.0;
        let mut extro = Persona::default();
        extro.traits.extraversion = 1.0;
        extro.humor.frequency = 1.0;
        let n: usize = 2000;
        let terse = |p: &Persona| {
            (0..n)
                .filter(|s| sample(&inputs(p, None, *s as u64)).length == Length::Terse)
                .count()
        };
        let invited = |p: &Persona| {
            (0..n)
                .filter(|s| sample(&inputs(p, None, *s as u64)).humor == HumorKnob::Invited)
                .count()
        };
        assert!(terse(&intro) > terse(&extro) + n / 10);
        assert_eq!(invited(&intro), 0);
        assert!(invited(&extro) > n / 3);
    }

    #[test]
    fn variation_actually_varies() {
        let p = Persona::default();
        let distinct: std::collections::HashSet<_> = (0..50)
            .map(|s| format!("{:?}", sample(&inputs(&p, None, s))))
            .collect();
        assert!(distinct.len() >= 4);
    }

    #[test]
    fn openers_are_extracted_and_deduped() {
        assert_eq!(opener_of("好的，我来看看").as_deref(), Some("好的，"));
        assert_eq!(opener_of("  Sure! Here it is").as_deref(), Some("Sure!"));
        assert_eq!(opener_of("   ").as_deref(), None);
        let got = recent_openers(["好的，A", "好的，B", "行。C", "Sure, D"], 2);
        assert_eq!(got, vec!["好的，".to_string(), "行。".to_string()]);
    }

    #[test]
    fn render_mentions_recent_openers() {
        let p = Persona::default();
        let k = sample(&inputs(&p, None, 1));
        let line = render(&k, &p, &["好的，".into()]);
        assert!(line.starts_with("Style for this reply"));
        assert!(line.contains("\"好的，\""));
    }
}
