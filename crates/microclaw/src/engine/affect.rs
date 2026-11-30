//! The bot's own mood: a point in pleasure / arousal / dominance (PAD) space,
//! kept per chat in runtime meta (`affect:<chat_id>`).
//!
//! `mood.rs` reads the *user's* tone; this is the bot's side. After each
//! interactive turn a few cheap signals (the user's thanks or complaint,
//! failed tools, a long task that went through) nudge the mood by small
//! steps; between turns it drifts back to the SOUL `baseline_affect` with a
//! configurable half-life. Only a clear departure from the baseline is shown
//! to the model, as one line in `<turn_context>` that may colour the tone.
//! It never changes what the bot decides to do.
//!
//! Everything here except [`load`] / [`store`] / [`reset`] is pure, so the
//! dynamics are tested without a database or a model.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::engine::internal::storage::db::{call_blocking, Database};
use crate::engine::mood::Mood;
use crate::engine::persona::{Pad, Traits};

/// Largest change one turn can make on one axis.
const MAX_STEP: f32 = 0.15;
/// Distance from the baseline below which nothing is rendered.
const RENDER_THRESHOLD: f32 = 0.35;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AffectState {
    pub pad: Pad,
    pub updated_at: DateTime<Utc>,
    /// Short reason for the last change, shown by `/persona`.
    #[serde(default)]
    pub cause: String,
}

/// What happened in one turn, as far as the mood is concerned.
#[derive(Clone, Debug, Default)]
pub struct TurnSignals {
    pub user_mood: Option<Mood>,
    /// The user's frustration seems aimed at the bot or its last answer.
    pub complaint_at_bot: bool,
    pub tool_calls: i64,
    pub tool_errors: i64,
    pub llm_requests: i64,
    /// The turn ended in an error.
    pub failed: bool,
}

/// Whether a frustrated message is about the bot ("you got it wrong",
/// "这回答不对") rather than about the user's own situation.
pub fn looks_like_complaint_at_bot(text: &str) -> bool {
    let lower = text.to_lowercase();
    const CUES: &[&str] = &[
        "you ",
        "you're",
        "your ",
        "u r ",
        "bot",
        "wrong answer",
        "not what i asked",
        "useless",
        "你",
        "回答",
        "答非所问",
        "没用",
        "不对",
    ];
    CUES.iter().any(|c| lower.contains(c))
}

/// Move `pad` toward `baseline` for the time elapsed since `since`.
pub fn decay(
    pad: Pad,
    baseline: Pad,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
    half_life_hours: f64,
) -> Pad {
    if half_life_hours <= 0.0 {
        return pad;
    }
    let hours = (now - since).num_seconds().max(0) as f64 / 3600.0;
    let keep = 0.5_f64.powf(hours / half_life_hours) as f32;
    Pad {
        pleasure: baseline.pleasure + (pad.pleasure - baseline.pleasure) * keep,
        arousal: baseline.arousal + (pad.arousal - baseline.arousal) * keep,
        dominance: baseline.dominance + (pad.dominance - baseline.dominance) * keep,
    }
}

/// The change one turn makes, before trait scaling and clamping, plus a
/// short cause label (empty when nothing happened).
pub fn appraise(s: &TurnSignals) -> (Pad, &'static str) {
    let mut d = Pad::default();
    let mut cause = "";
    match s.user_mood {
        Some(Mood::Grateful) => {
            d.pleasure += 0.12;
            d.arousal += 0.04;
            d.dominance += 0.06;
            cause = "thanked";
        }
        Some(Mood::Excited) => {
            d.pleasure += 0.08;
            d.arousal += 0.08;
            cause = "shared excitement";
        }
        Some(Mood::Playful) => {
            d.pleasure += 0.08;
            d.arousal += 0.05;
            cause = "banter";
        }
        Some(Mood::Frustrated) if s.complaint_at_bot => {
            d.pleasure -= 0.12;
            d.arousal += 0.08;
            d.dominance -= 0.10;
            cause = "criticised";
        }
        Some(Mood::Sad) => {
            d.pleasure -= 0.05;
            d.arousal -= 0.05;
            cause = "user was down";
        }
        _ => {}
    }
    if s.failed || s.tool_errors >= 2 {
        d.pleasure -= 0.08;
        d.arousal += 0.06;
        d.dominance -= 0.10;
        cause = "things kept failing";
    } else if s.tool_calls >= 3 && s.tool_errors == 0 && s.llm_requests >= 3 {
        d.pleasure += 0.05;
        d.dominance += 0.08;
        if cause.is_empty() {
            cause = "finished a longer task";
        }
    }
    (d, cause)
}

/// Neuroticism amplifies negative moves, extraversion amplifies arousal.
fn scale(d: Pad, t: &Traits) -> Pad {
    let neg = 0.6 + 0.8 * t.neuroticism;
    let neg_scale = |v: f32| if v < 0.0 { v * neg } else { v };
    Pad {
        pleasure: neg_scale(d.pleasure).clamp(-MAX_STEP, MAX_STEP),
        arousal: (d.arousal * (0.6 + 0.8 * t.extraversion)).clamp(-MAX_STEP, MAX_STEP),
        dominance: neg_scale(d.dominance).clamp(-MAX_STEP, MAX_STEP),
    }
}

/// The state after a turn: decay the previous state to `now`, then apply the
/// turn's signals. Returns `None` when the turn moved nothing (decay is
/// applied on read, so the stored state needs no rewrite).
pub fn update(
    prev: Option<&AffectState>,
    baseline: Pad,
    traits: &Traits,
    signals: &TurnSignals,
    now: DateTime<Utc>,
    half_life_hours: f64,
) -> Option<AffectState> {
    let (raw, cause) = appraise(signals);
    if cause.is_empty() {
        return None;
    }
    let current = prev
        .map(|p| decay(p.pad, baseline, p.updated_at, now, half_life_hours))
        .unwrap_or(baseline);
    let d = scale(raw, traits);
    Some(AffectState {
        pad: Pad {
            pleasure: current.pleasure + d.pleasure,
            arousal: current.arousal + d.arousal,
            dominance: current.dominance + d.dominance,
        }
        .clamped(),
        updated_at: now,
        cause: cause.to_string(),
    })
}

/// A plain-words label for a PAD point relative to the baseline.
pub fn describe(pad: Pad, baseline: Pad) -> &'static str {
    let p = pad.pleasure - baseline.pleasure;
    let a = pad.arousal - baseline.arousal;
    let d = pad.dominance - baseline.dominance;
    if p >= 0.0 {
        if a >= 0.1 {
            "upbeat and energised"
        } else if d >= 0.1 {
            "content and confident"
        } else {
            "in a good mood"
        }
    } else if a >= 0.1 {
        if d < 0.0 {
            "a bit rattled"
        } else {
            "a bit irritated"
        }
    } else if d < -0.05 {
        "a bit deflated"
    } else {
        "a little subdued"
    }
}

/// The `<turn_context>` line, or `None` while the mood is near the baseline.
pub fn render(
    state: &AffectState,
    baseline: Pad,
    now: DateTime<Utc>,
    half_life_hours: f64,
) -> Option<String> {
    let pad = decay(state.pad, baseline, state.updated_at, now, half_life_hours);
    if pad.distance(baseline) < RENDER_THRESHOLD {
        return None;
    }
    let label = describe(pad, baseline);
    let why = if state.cause.is_empty() {
        String::new()
    } else {
        format!(" (recently: {})", state.cause)
    };
    Some(format!(
        "Your own mood right now: {label}{why}. Let it show only lightly in your tone; never complain to the user, blame them, or let it change what you do."
    ))
}

fn meta_key(chat_id: i64) -> String {
    format!("affect:{chat_id}")
}

pub async fn load(db: &Arc<Database>, chat_id: i64) -> Option<AffectState> {
    let key = meta_key(chat_id);
    let raw = call_blocking(db.clone(), move |db| db.get_runtime_meta(&key))
        .await
        .ok()
        .flatten()?;
    serde_json::from_str(&raw).ok()
}

pub async fn store(db: &Arc<Database>, chat_id: i64, state: &AffectState) {
    let key = meta_key(chat_id);
    let Ok(raw) = serde_json::to_string(state) else {
        return;
    };
    if let Err(e) = call_blocking(db.clone(), move |db| db.set_runtime_meta(&key, &raw)).await {
        tracing::warn!(chat_id, error = %e, "could not store the bot's mood");
    }
}

/// Forget the chat's mood (back to the baseline). Returns whether one existed.
pub async fn reset(db: &Arc<Database>, chat_id: i64) -> bool {
    let key = meta_key(chat_id);
    call_blocking(db.clone(), move |db| db.delete_runtime_meta(&key))
        .await
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn base() -> Pad {
        Pad {
            pleasure: 0.2,
            arousal: 0.0,
            dominance: 0.2,
        }
    }

    #[test]
    fn decay_halves_distance_per_half_life() {
        let now = Utc::now();
        let pad = Pad {
            pleasure: 1.0,
            arousal: 0.0,
            dominance: 0.2,
        };
        let out = decay(pad, base(), now - Duration::hours(6), now, 6.0);
        assert!((out.pleasure - 0.6).abs() < 1e-3);
        let none = decay(pad, base(), now - Duration::hours(6), now, 0.0);
        assert_eq!(none, pad);
    }

    #[test]
    fn neutral_turn_without_state_stores_nothing() {
        let s = TurnSignals::default();
        assert!(update(None, base(), &Traits::default(), &s, Utc::now(), 6.0).is_none());
    }

    #[test]
    fn steps_are_bounded() {
        let traits = Traits {
            neuroticism: 1.0,
            extraversion: 1.0,
            ..Traits::default()
        };
        let s = TurnSignals {
            user_mood: Some(Mood::Frustrated),
            complaint_at_bot: true,
            tool_errors: 5,
            failed: true,
            ..Default::default()
        };
        let out = update(None, base(), &traits, &s, Utc::now(), 6.0).unwrap();
        assert!(base().pleasure - out.pad.pleasure <= MAX_STEP + 1e-6);
        assert!(out.pad.arousal <= MAX_STEP + 1e-6);
        assert_eq!(out.cause, "things kept failing");
    }

    #[test]
    fn neuroticism_amplifies_negative_moves() {
        let s = TurnSignals {
            user_mood: Some(Mood::Sad),
            ..Default::default()
        };
        let calm = Traits {
            neuroticism: 0.0,
            ..Traits::default()
        };
        let anxious = Traits {
            neuroticism: 1.0,
            ..Traits::default()
        };
        let now = Utc::now();
        let a = update(None, base(), &calm, &s, now, 6.0).unwrap();
        let b = update(None, base(), &anxious, &s, now, 6.0).unwrap();
        assert!(b.pad.pleasure < a.pad.pleasure);
    }

    #[test]
    fn repeated_failures_render_then_fade() {
        let now = Utc::now();
        let s = TurnSignals {
            tool_errors: 3,
            ..Default::default()
        };
        let mut state = None;
        for _ in 0..4 {
            state = update(state.as_ref(), base(), &Traits::default(), &s, now, 6.0);
        }
        let state = state.unwrap();
        let line = render(&state, base(), now, 6.0).expect("rendered after repeated failures");
        assert!(line.contains("things kept failing"));
        assert!(render(&state, base(), now + Duration::hours(12), 6.0).is_none());
    }

    #[test]
    fn single_thanks_stays_below_render_threshold() {
        let now = Utc::now();
        let s = TurnSignals {
            user_mood: Some(Mood::Grateful),
            ..Default::default()
        };
        let state = update(None, base(), &Traits::default(), &s, now, 6.0).unwrap();
        assert!(render(&state, base(), now, 6.0).is_none());
    }

    #[test]
    fn complaint_detection() {
        assert!(looks_like_complaint_at_bot("you got it wrong again"));
        assert!(looks_like_complaint_at_bot("你这回答不对"));
        assert!(!looks_like_complaint_at_bot("my build is broken, ugh"));
    }

    #[test]
    fn describe_labels() {
        let b = base();
        assert_eq!(
            describe(
                Pad {
                    pleasure: -0.3,
                    arousal: 0.0,
                    dominance: 0.0
                },
                b
            ),
            "a bit deflated"
        );
        assert_eq!(
            describe(
                Pad {
                    pleasure: 0.6,
                    arousal: 0.3,
                    dominance: 0.2
                },
                b
            ),
            "upbeat and energised"
        );
    }
}
