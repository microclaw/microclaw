use super::*;

pub(crate) fn default_sleep_time_idle_hours() -> u64 {
    6
}

pub(crate) fn default_sleep_time_min_interval_hours() -> u64 {
    24
}

pub(crate) fn default_sleep_time_similarity_threshold() -> f64 {
    0.82
}

pub(crate) fn default_sleep_time_max_archived_per_pass() -> usize {
    20
}

/// "Sleep-time" memory consolidation: when a chat has been idle for a while, run a
/// background, deterministic (no-LLM) pass that archives near-duplicate memories so
/// the store stops accumulating redundancy between reflector runs. PROFILE memories
/// are never touched, archiving is reversible, and the pass is capped and throttled.
/// OFF by default. First slice of the v0.3.0 "Self-Improving Runtime" sleep-time
/// consolidation (Pillar 1c).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SleepTimeConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Only consolidate a chat after this many hours with no messages.
    #[serde(default = "default_sleep_time_idle_hours")]
    pub idle_hours: u64,
    /// At most one consolidation pass per chat per this many hours.
    #[serde(default = "default_sleep_time_min_interval_hours")]
    pub min_interval_hours: u64,
    /// Jaccard similarity at/above which two same-category memories are treated as
    /// duplicates (the lower-confidence one is archived). Clamped to [0.5, 1.0].
    #[serde(default = "default_sleep_time_similarity_threshold")]
    pub similarity_threshold: f64,
    /// Safety cap on how many memories a single pass may archive per chat.
    #[serde(default = "default_sleep_time_max_archived_per_pass")]
    pub max_archived_per_pass: usize,
}

impl Default for SleepTimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            idle_hours: default_sleep_time_idle_hours(),
            min_interval_hours: default_sleep_time_min_interval_hours(),
            similarity_threshold: default_sleep_time_similarity_threshold(),
            max_archived_per_pass: default_sleep_time_max_archived_per_pass(),
        }
    }
}

pub(crate) fn default_heartbeat_interval_mins() -> u64 {
    30
}

pub(crate) fn default_heartbeat_max_chars() -> usize {
    8000
}

/// OpenClaw-style proactive heartbeat. When enabled, every `interval_mins`
/// the bot reads each chat's `runtime/groups/<chat_id>/HEARTBEAT.md` checklist
/// and runs an agent turn over it; the agent messages the chat only when
/// something on the list genuinely needs attention, otherwise stays silent.
/// OFF by default — and chats without a HEARTBEAT.md file are never touched.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeartbeatConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Minutes between heartbeat sweeps. Default: 30.
    #[serde(default = "default_heartbeat_interval_mins")]
    pub interval_mins: u64,
    /// Max characters of HEARTBEAT.md injected into the prompt. Default: 8000.
    #[serde(default = "default_heartbeat_max_chars")]
    pub max_chars: usize,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_mins: default_heartbeat_interval_mins(),
            max_chars: default_heartbeat_max_chars(),
        }
    }
}

pub(crate) fn default_idle_checkin_idle_hours() -> u64 {
    24
}

pub(crate) fn default_idle_checkin_min_interval_hours() -> u64 {
    24
}

/// Proactive "long-silence" check-in: after a chat has been quiet for a while,
/// optionally let the bot reach out IF it has something genuinely useful to say
/// (a pending follow-up, a due reminder). OFF by default — it is outward-facing
/// and uses an LLM call per idle chat.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdleCheckinConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Only consider a chat idle after this many hours with no messages.
    #[serde(default = "default_idle_checkin_idle_hours")]
    pub idle_hours: u64,
    /// At most one check-in per chat per this many hours.
    #[serde(default = "default_idle_checkin_min_interval_hours")]
    pub min_interval_hours: u64,
}

impl Default for IdleCheckinConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            idle_hours: default_idle_checkin_idle_hours(),
            min_interval_hours: default_idle_checkin_min_interval_hours(),
        }
    }
}

pub(crate) fn default_interjection_min_interval_secs() -> u64 {
    900
}

pub(crate) fn default_interjection_lookback_mins() -> u64 {
    10
}

/// "Inner thoughts" interjection: in an active group chat where the bot was NOT
/// addressed, occasionally evaluate whether it has a genuinely valuable thing to
/// say and, if so, chime in once. OFF by default — it speaks unprompted in
/// group conversations and uses an LLM call per evaluation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InterjectionConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Minimum seconds between unprompted interjections per chat.
    #[serde(default = "default_interjection_min_interval_secs")]
    pub min_interval_secs: u64,
    /// Only consider chats with non-bot messages in the last this-many minutes.
    #[serde(default = "default_interjection_lookback_mins")]
    pub lookback_mins: u64,
}

impl Default for InterjectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_interval_secs: default_interjection_min_interval_secs(),
            lookback_mins: default_interjection_lookback_mins(),
        }
    }
}

pub(crate) fn default_affect_half_life_hours() -> f64 {
    6.0
}

/// The bot's own mood (pleasure / arousal / dominance), kept per chat and
/// moved a little by what happens in a turn (thanks, complaints, failed tools,
/// a finished task); it drifts back to the SOUL baseline over time and only
/// colours the tone of replies. OFF by default.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AffectConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Hours for the mood to move halfway back to the SOUL baseline.
    #[serde(default = "default_affect_half_life_hours")]
    pub half_life_hours: f64,
}

impl Default for AffectConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            half_life_hours: default_affect_half_life_hours(),
        }
    }
}

/// Persona layer on top of SOUL.md: per-turn expression variation, the bot's
/// own mood and running jokes ("rapport" memories). Applies only to
/// interactive turns on chat channels (telegram, discord, slack, feishu, web,
/// webhook, plus `extra_channels`); never to scheduled runs, ACP, headless or
/// embedded callers unless listed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersonaConfig {
    /// Vary length, opener, humour and emoji per turn from the SOUL persona,
    /// and steer away from openers used in the last few replies.
    #[serde(default = "default_true")]
    pub expression_variation: bool,
    #[serde(default)]
    pub affect: AffectConfig,
    /// Let the reflector keep running jokes and nicknames as RAPPORT memories
    /// and recall them on turns where humour fits.
    #[serde(default = "default_true")]
    pub rapport_memory: bool,
    /// Channel instances (`telegram`, `webhook.ops`) or bases (`webhook`)
    /// where the persona layer stays off.
    #[serde(default)]
    pub disabled_channels: Vec<String>,
    /// Further caller channels that are chats (an embedding host's own chat
    /// surface, say) and should get the persona layer too.
    #[serde(default)]
    pub extra_channels: Vec<String>,
}

impl Default for PersonaConfig {
    fn default() -> Self {
        Self {
            expression_variation: true,
            affect: AffectConfig::default(),
            rapport_memory: true,
            disabled_channels: Vec::new(),
            extra_channels: Vec::new(),
        }
    }
}

/// Chat channels the persona layer may apply to.
const PERSONA_CHAT_CHANNELS: &[&str] =
    &["telegram", "discord", "slack", "feishu", "web", "webhook"];

impl PersonaConfig {
    /// Whether the persona layer applies to this caller channel instance.
    pub fn applies_to(&self, channel: &str) -> bool {
        let base = channel.split('.').next().unwrap_or(channel);
        let is_chat = PERSONA_CHAT_CHANNELS.contains(&base)
            || self
                .extra_channels
                .iter()
                .any(|c| c == channel || c == base);
        is_chat
            && !self
                .disabled_channels
                .iter()
                .any(|d| d == channel || d == base)
    }
}

/// Whether a caller channel instance is a chat surface (the built-in chat
/// channels, or one listed in `extra`).
pub fn is_chat_channel(channel: &str, extra: &[String]) -> bool {
    let base = channel.split('.').next().unwrap_or(channel);
    PERSONA_CHAT_CHANNELS.contains(&base) || extra.iter().any(|c| c == channel || c == base)
}

/// What happens when a user message shows signs of self-harm or suicide.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrisisMode {
    /// Send the fixed safety reply, then let the model answer with the
    /// persona switched off and crisis instructions in place.
    #[default]
    Guided,
    /// Send only the fixed safety reply; no model call.
    Fixed,
}

/// Crisis handling for chat turns. ON by default; cannot be shaped by
/// SOUL.md or the persona layer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrisisConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub mode: CrisisMode,
    /// Replaces the built-in safety reply (English and Chinese variants).
    #[serde(default)]
    pub reply: Option<String>,
    /// Tell the operator (task failure fallback chat, else the first control
    /// chat) that a chat showed a crisis signal. The message text is not
    /// forwarded.
    #[serde(default = "default_true")]
    pub notify_operator: bool,
    /// Further phrases (case-insensitive substrings) that count as a signal.
    #[serde(default)]
    pub extra_patterns: Vec<String>,
}

impl Default for CrisisConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: CrisisMode::Guided,
            reply: None,
            notify_operator: true,
            extra_patterns: Vec::new(),
        }
    }
}

/// Honesty and safety rules for chat turns, above SOUL.md and the persona
/// layer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SafetyConfig {
    /// Never claim to be human: a fixed system-prompt rule, plus a per-turn
    /// reminder when someone asks whether they are talking to a person.
    #[serde(default = "default_true")]
    pub ai_disclosure: bool,
    /// Optional notice prepended to the bot's first reply in each chat
    /// (e.g. "I'm an AI assistant.").
    #[serde(default)]
    pub first_contact_notice: Option<String>,
    #[serde(default)]
    pub crisis: CrisisConfig,
}

impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            ai_disclosure: true,
            first_contact_notice: None,
            crisis: CrisisConfig::default(),
        }
    }
}

fn default_dream_idle_hours() -> u64 {
    4
}
fn default_dream_min_interval_hours() -> u64 {
    20
}
fn default_dream_max_archive_ratio() -> f64 {
    0.25
}
fn default_dream_weak_after_days() -> u64 {
    30
}
fn default_dream_max_input_tokens() -> usize {
    24_000
}
fn default_dream_recent_messages() -> usize {
    200
}

/// Dreaming (1.2): when a chat has been idle, one budgeted model pass tidies
/// its memories (merge duplicates, settle conflicts, archive weak ones) and
/// collects open loops into the agenda. Every change is logged as a dream
/// run, tagged `dream:<run>` and can be undone. OFF by default; once enabled
/// it runs only in chats switched on with `/dream on` unless `all_chats`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DreamingConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Dream in every chat instead of only the ones switched on.
    #[serde(default)]
    pub all_chats: bool,
    /// Only dream after this many hours without messages.
    #[serde(default = "default_dream_idle_hours")]
    pub idle_hours: u64,
    /// At most one dream per chat per this many hours.
    #[serde(default = "default_dream_min_interval_hours")]
    pub min_interval_hours: u64,
    /// Refuse a run that would archive more than this share of the chat's
    /// active memories. Clamped to 0.0–0.5.
    #[serde(default = "default_dream_max_archive_ratio")]
    pub max_archive_ratio: f64,
    /// A memory counts as weak (may be archived as such) only if it was
    /// never recalled and is older than this many days.
    #[serde(default = "default_dream_weak_after_days")]
    pub weak_after_days: u64,
    /// Skip the run when the estimated prompt is larger than this.
    #[serde(default = "default_dream_max_input_tokens")]
    pub max_input_tokens: usize,
    /// How many recent messages the dream reads for open loops.
    #[serde(default = "default_dream_recent_messages")]
    pub recent_messages: usize,
    /// Model for the dream pass (same provider). Falls back to
    /// `aux_models.reflector`, then the main model.
    #[serde(default)]
    pub model: Option<String>,
}

impl Default for DreamingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            all_chats: false,
            idle_hours: default_dream_idle_hours(),
            min_interval_hours: default_dream_min_interval_hours(),
            max_archive_ratio: default_dream_max_archive_ratio(),
            weak_after_days: default_dream_weak_after_days(),
            max_input_tokens: default_dream_max_input_tokens(),
            recent_messages: default_dream_recent_messages(),
            model: None,
        }
    }
}

fn default_proactive_threshold() -> f64 {
    0.7
}
fn default_proactive_daily_tokens() -> i64 {
    // 1.2.2 live runs: a motive check costs about 1.5k tokens, a spoken
    // turn about 18k (system prompt and tools), so 60k allows about three
    // unprompted messages a day; 30k allowed one.
    60_000
}
fn default_proactive_min_interval_mins() -> u64 {
    60
}
fn default_proactive_tick_secs() -> u64 {
    60
}

/// Proactive turns (1.2): the bot may speak first when something happens:
/// an agenda item falls due, a watched word comes up, (opt-in) a group
/// conversation it was not addressed in, or (opt-in) a long silence. A cheap
/// motive check decides first; silence is the default and every decision,
/// silent ones too, is logged. OFF by default; once enabled it runs only in
/// chats switched on with `/proactive on` unless `all_chats`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProactiveConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub all_chats: bool,
    /// Model for the motive check (same provider). Falls back to
    /// `aux_models.reflector`, then the main model.
    #[serde(default)]
    pub evaluator_model: Option<String>,
    /// Motive (0–1) needed to speak, before the persona adjusts it
    /// (more extraverted: lower; low mood: higher).
    #[serde(default = "default_proactive_threshold")]
    pub threshold: f64,
    /// Tokens proactive work may spend per chat per day (motive checks and
    /// turns together). 0 = no cap besides `budgets`.
    #[serde(default = "default_proactive_daily_tokens")]
    pub daily_token_cap_per_chat: i64,
    /// Minimum minutes between two unprompted messages in a chat.
    #[serde(default = "default_proactive_min_interval_mins")]
    pub min_interval_mins: u64,
    /// Local quiet hours in the chat's timezone, e.g. "22:00-08:00".
    #[serde(default)]
    pub quiet_hours: Option<String>,
    /// Also consider group conversations the bot was not addressed in.
    #[serde(default)]
    pub group_interjection: bool,
    /// Consider reaching out after this many hours of silence. 0 = off.
    #[serde(default)]
    pub idle_checkin_hours: u64,
    #[serde(default = "default_proactive_tick_secs")]
    pub tick_secs: u64,
}

impl Default for ProactiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            all_chats: false,
            evaluator_model: None,
            threshold: default_proactive_threshold(),
            daily_token_cap_per_chat: default_proactive_daily_tokens(),
            min_interval_mins: default_proactive_min_interval_mins(),
            quiet_hours: None,
            group_interjection: false,
            idle_checkin_hours: 0,
            tick_secs: default_proactive_tick_secs(),
        }
    }
}

/// Parse "HH:MM-HH:MM" into minutes since midnight (start, end).
pub fn parse_quiet_hours(spec: &str) -> Option<(u32, u32)> {
    let (a, b) = spec.trim().split_once('-')?;
    let parse = |t: &str| -> Option<u32> {
        let (h, m) = t.trim().split_once(':')?;
        let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
        (h < 24 && m < 60).then_some(h * 60 + m)
    };
    Some((parse(a)?, parse(b)?))
}

/// Whether `minute` (since local midnight) falls in the quiet window, which
/// may wrap past midnight.
pub fn in_quiet_hours(window: (u32, u32), minute: u32) -> bool {
    let (start, end) = window;
    if start == end {
        false
    } else if start < end {
        minute >= start && minute < end
    } else {
        minute >= start || minute < end
    }
}

#[cfg(test)]
mod inner_life_config_tests {
    use super::*;

    #[test]
    fn quiet_hours_parse_and_wrap() {
        let w = parse_quiet_hours("22:00-08:00").unwrap();
        assert!(in_quiet_hours(w, 23 * 60));
        assert!(in_quiet_hours(w, 7 * 60 + 59));
        assert!(!in_quiet_hours(w, 8 * 60));
        assert!(!in_quiet_hours(w, 12 * 60));
        let d = parse_quiet_hours("13:00-14:30").unwrap();
        assert!(in_quiet_hours(d, 14 * 60));
        assert!(!in_quiet_hours(d, 15 * 60));
        assert!(parse_quiet_hours("25:00-01:00").is_none());
        assert!(parse_quiet_hours("nonsense").is_none());
    }

    #[test]
    fn chat_channel_ignores_persona_disable_list() {
        assert!(is_chat_channel("webhook.ops", &[]));
        assert!(!is_chat_channel("acp", &[]));
        assert!(is_chat_channel("app", &["app".to_string()]));
    }
}

#[cfg(test)]
mod persona_config_tests {
    use super::*;

    #[test]
    fn applies_to_chat_channels_only_unless_listed() {
        let mut c = PersonaConfig::default();
        assert!(c.applies_to("telegram"));
        assert!(c.applies_to("webhook.ops"));
        assert!(!c.applies_to("acp"));
        assert!(!c.applies_to("embedded-app"));
        c.extra_channels = vec!["embedded-app".into()];
        assert!(c.applies_to("embedded-app"));
        c.disabled_channels = vec!["webhook".into(), "embedded-app".into()];
        assert!(!c.applies_to("webhook.ops"));
        assert!(!c.applies_to("embedded-app"));
        assert!(c.applies_to("slack"));
    }
}
