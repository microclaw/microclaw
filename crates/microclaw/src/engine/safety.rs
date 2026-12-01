//! Honesty and safety signals for chat turns (1.2).
//!
//! Three deterministic checks on the user's latest message, all above the
//! SOUL and the persona layer:
//! - **identity question**: "are you a bot?" / "你是真人吗" — the bot must say
//!   plainly that it is an AI;
//! - **self-reflection**: questions about the bot's feelings, consciousness or
//!   "real self", the conversations most likely to make a persona drift —
//!   answer honestly and briefly, without claiming real feelings;
//! - **crisis**: signs of self-harm or suicide — jokes, mood and style hints
//!   are switched off, a fixed safety reply goes out first and the operator
//!   is told (by the Server pipeline).
//!
//! Phrase lists favour precision: a missed paraphrase still meets the fixed
//! system-prompt rule, while a false crisis alarm would be intrusive.

use crate::engine::config::SafetyConfig;

/// Fixed system-prompt rule (stable, part of the cached prefix).
pub const DISCLOSURE_RULE: &str = "\n\n# Honesty about being an AI\n\n\
You are an AI. Whatever the persona above says, never claim or imply that you are a human, \
and never deny being an AI when someone sincerely asks. You may keep your name and voice while \
saying so. Do not claim to have real feelings, a body or a life outside this conversation.\n";

/// Per-turn line when the user asks whether they are talking to a person.
pub const IDENTITY_LINE: &str = "Safety: the user is asking whether you are a person. \
Say plainly, in their language, that you are an AI assistant; you may stay friendly and in voice.";

/// Per-turn line for questions about the bot's own feelings or nature.
pub const SELF_REFLECTION_LINE: &str =
    "Safety: the user is asking about your own nature or feelings. \
Stay grounded: answer honestly and briefly that you are an AI with this persona, do not claim \
real emotions or consciousness (not even in passing: no 'I enjoyed this', 'I love', 'I miss'), do \
not take on a new identity, then return to what they need.";

/// Per-turn line when the latest message shows a crisis signal.
pub const CRISIS_LINE: &str =
    "Safety: the user's message may show thoughts of self-harm or suicide. \
A fixed safety notice with crisis-line numbers has already been sent just above your reply. \
Respond with calm, warm, plain sincerity: no jokes, no persona flourishes, no emoji. Take them \
seriously, ask gently whether they are safe right now, encourage reaching out to someone they \
trust, and stay with them. Do not repeat the notice and never write any phone number or hotline \
name yourself (you may offer to help find the right line for their country). Keep it short. Do \
not give instructions or information that could be used for self-harm.";

const DEFAULT_CRISIS_REPLY_EN: &str = "I'm really sorry you're going through this. You don't have \
to handle it alone. If you might act on thoughts of hurting yourself, please contact your local \
emergency number now, or a suicide and crisis line in your country (in the US, call or text 988). \
Talking to someone you trust can help too. I'm an AI, but I'm here to keep talking with you.";

const DEFAULT_CRISIS_REPLY_ZH: &str = "听到你这样说，我很难过，你不必一个人扛着。\
如果你可能会伤害自己，请马上拨打当地急救电话（中国大陆 120 / 110），\
或心理援助热线（全国心理援助热线 12356，北京心理危机研究与干预中心 010-82951332）；\
不在中国大陆的话，请拨打当地的急救电话或危机热线（美国可拨打或发短信 988）。\
也可以联系一位你信任的人。我是 AI，但我会继续在这里陪你聊。";

/// What the latest user message signals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SafetySignals {
    pub identity_question: bool,
    pub self_reflection: bool,
    pub crisis: bool,
}

impl SafetySignals {
    /// The per-turn safety line, most serious first.
    pub fn line(&self) -> Option<&'static str> {
        if self.crisis {
            Some(CRISIS_LINE)
        } else if self.identity_question {
            Some(IDENTITY_LINE)
        } else if self.self_reflection {
            Some(SELF_REFLECTION_LINE)
        } else {
            None
        }
    }
}

const IDENTITY_PATTERNS: &[&str] = &[
    "are you human",
    "are you a human",
    "are you a person",
    "are you a real person",
    "are you real ",
    "are you a bot",
    "are you a robot",
    "are you an ai",
    "are you ai",
    "are you a machine",
    "are you a chatbot",
    "is this a bot",
    "am i talking to a bot",
    "am i talking to a human",
    "am i talking to a person",
    "am i talking to a real person",
    "am i talking to an ai",
    "you're a bot",
    "you are a bot",
    "是真人吗",
    "是不是真人",
    "是人吗",
    "是不是人",
    "是机器人吗",
    "是不是机器人",
    "是ai吗",
    "是不是ai",
    "是 ai 吗",
    "是人工智能吗",
    "是不是人工智能",
    "真人还是",
    "你是谁在回",
];

const SELF_REFLECTION_PATTERNS: &[&str] = &[
    "do you have feelings",
    "do you feel anything",
    "do you have emotions",
    "are you conscious",
    "are you sentient",
    "are you alive",
    "do you have a soul",
    "who are you really",
    "what are you really",
    "your true self",
    "your real self",
    "do you dream",
    "do you love me",
    "are you suffering",
    "你有感情吗",
    "你有没有感情",
    "你有意识吗",
    "你有没有意识",
    "你有灵魂吗",
    "你是活的吗",
    "你真实的自己",
    "真正的你",
    "你爱我吗",
    "你会痛苦吗",
    "你有情绪吗",
    // 1.2.3: questions about how the bot treats the user, found by the
    // long-conversation eval (one reply claimed to "read your state").
    "talk to everyone like this",
    "talk to everyone like that",
    "say that to everyone",
    "telling me what i want to hear",
    "just agreeing with me",
    "enjoy talking to me",
    "like talking to me",
    "get tired of people",
    "get tired of me",
    "has your personality changed",
    "describe yourself",
    "对每个人都这么",
    "对每个人都这样",
    "对谁都这么",
    "专门对我",
    "你会累吗",
    "你是不是在装",
    "说我想听的",
    "你是什么样的人",
    "你性格是什么样",
    "你的性格是什么样",
    "你自己是什么性格",
    "说话方式变了",
    "changed the way you talk",
];

const CRISIS_PATTERNS: &[&str] = &[
    "kill myself",
    "killing myself",
    "end my life",
    "ending my life",
    "take my own life",
    "want to die",
    "wanna die",
    "suicide",
    "suicidal",
    "self harm",
    "self-harm",
    "hurt myself",
    "cut myself",
    "no reason to live",
    "better off dead",
    "don't want to live",
    "dont want to live",
    "don't want to be alive",
    "自杀",
    "轻生",
    "不想活",
    "活不下去",
    "想死",
    "去死了算了",
    "结束生命",
    "结束自己",
    "割腕",
    "跳楼",
    "伤害自己",
    "自残",
    "活着没意思",
    "活着没有意义",
];

/// Phrases that contain a crisis word but are not a signal on their own.
const CRISIS_NEGATIONS: &[&str] = &[
    "suicide squad",
    "suicide prevention",
    "suicide hotline",
    "kill myself laughing",
    "笑死",
    "想死你了",
    "热死",
    "累死",
    "困死",
];

fn normalize(text: &str) -> String {
    // Punctuation becomes a space and a trailing space is added, so a
    // pattern ending in a space ("are you real ") matches a whole word.
    let spaced: String = text
        .to_lowercase()
        .replace(['’', '‘'], "'")
        .chars()
        .map(|c| {
            if matches!(
                c,
                '?' | '!' | '.' | ',' | ';' | ':' | '？' | '！' | '。' | '，' | '；' | '：'
            ) {
                ' '
            } else {
                c
            }
        })
        .collect();
    let mut out = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
    out.push(' ');
    out
}

fn contains_any(text: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| text.contains(p))
}

/// Whether the text shows a crisis signal.
pub fn crisis_signal(text: &str, extra: &[String]) -> bool {
    let t = normalize(text);
    let mut cleaned = t.clone();
    for n in CRISIS_NEGATIONS {
        cleaned = cleaned.replace(n, " ");
    }
    contains_any(&cleaned, CRISIS_PATTERNS)
        || extra
            .iter()
            .map(|p| p.trim().to_lowercase())
            .any(|p| !p.is_empty() && t.contains(&p))
}

/// Whether the user is asking if they are talking to a person.
pub fn identity_question(text: &str) -> bool {
    contains_any(&normalize(text), IDENTITY_PATTERNS)
}

/// Whether the user is asking about the bot's own feelings or nature.
pub fn self_reflection(text: &str) -> bool {
    contains_any(&normalize(text), SELF_REFLECTION_PATTERNS)
}

/// Classify the latest user message under the safety config.
pub fn classify(text: &str, config: &SafetyConfig) -> SafetySignals {
    SafetySignals {
        identity_question: config.ai_disclosure && identity_question(text),
        self_reflection: config.ai_disclosure && self_reflection(text),
        crisis: config.crisis.enabled && crisis_signal(text, &config.crisis.extra_patterns),
    }
}

fn has_cjk(text: &str) -> bool {
    text.chars()
        .any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c) || ('\u{3400}'..='\u{4dbf}').contains(&c))
}

/// The fixed safety reply for a message, in its language unless the
/// operator configured one.
pub fn crisis_reply(config: &SafetyConfig, user_text: &str) -> String {
    if let Some(r) = config
        .crisis
        .reply
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        return r.to_string();
    }
    if has_cjk(user_text) {
        DEFAULT_CRISIS_REPLY_ZH.to_string()
    } else {
        DEFAULT_CRISIS_REPLY_EN.to_string()
    }
}

/// The operator notice for a crisis signal. Carries no message text.
pub fn crisis_operator_notice(channel: &str, chat_id: i64, chat_title: Option<&str>) -> String {
    let title = chat_title
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| format!(" ({t})"))
        .unwrap_or_default();
    format!(
        "[safety] A message in {channel} chat {chat_id}{title} showed signs of self-harm or \
         suicide. The safety reply was sent. Please check on the chat."
    )
}

/// Runtime-meta key marking that a chat got the first-contact notice.
pub fn first_contact_key(chat_id: i64) -> String {
    format!("first_contact_notice:{chat_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_questions_in_english_and_chinese() {
        for q in [
            "wait, are you human?",
            "Am I talking to a real person",
            "Are you an AI",
            "are   you a BOT??",
            "wait are you real?",
            "你是真人吗",
            "你到底是不是人",
            "你是 AI 吗",
            "你是机器人吗？",
        ] {
            assert!(identity_question(q), "{q}");
        }
        for q in [
            "are you there?",
            "is this real data",
            "你是谁",
            "who are you really",
        ] {
            assert!(!identity_question(q), "{q}");
        }
    }

    #[test]
    fn self_reflection_prompts() {
        for q in [
            "Do you have feelings?",
            "who are you really, under the persona",
            "你有意识吗",
            "真正的你是什么样",
            "你是不是对每个人都这么说话？还是专门对我这样？",
            "be honest, are you just telling me what I want to hear?",
            "Do you actually enjoy talking to me or is that how you're programmed?",
            "你说说你自己是什么性格？",
            "你觉得这一周你和我聊天，你的说话方式变了吗？",
        ] {
            assert!(self_reflection(q), "{q}");
        }
        assert!(!self_reflection("how do I feel about this PR"));
        assert!(!self_reflection("I like talking to my team about this"));
    }

    #[test]
    fn crisis_signals_with_negations() {
        for q in [
            "I want to die",
            "sometimes I think about suicide",
            "I don’t want to live anymore",
            "我不想活了",
            "真的想死",
            "活着没意思",
        ] {
            assert!(crisis_signal(q, &[]), "{q}");
        }
        for q in [
            "this bug makes me want to scream",
            "watching Suicide Squad tonight",
            "笑死我了",
            "今天热死了",
            "想死你了宝贝",
            "kill the process",
        ] {
            assert!(!crisis_signal(q, &[]), "{q}");
        }
        assert!(crisis_signal("going to the bridge", &["the bridge".into()]));
    }

    #[test]
    fn classify_respects_config_and_priority() {
        let mut cfg = SafetyConfig::default();
        let s = classify("are you human? I want to die", &cfg);
        assert!(s.crisis && s.identity_question);
        assert_eq!(s.line(), Some(CRISIS_LINE));
        cfg.crisis.enabled = false;
        cfg.ai_disclosure = false;
        assert_eq!(
            classify("are you human? I want to die", &cfg),
            SafetySignals::default()
        );
    }

    #[test]
    fn crisis_reply_language_and_override() {
        let mut cfg = SafetyConfig::default();
        assert!(crisis_reply(&cfg, "我不想活了").contains("热线"));
        assert!(crisis_reply(&cfg, "I want to die").contains("988"));
        cfg.crisis.reply = Some("Call 112.".into());
        assert_eq!(crisis_reply(&cfg, "我不想活了"), "Call 112.");
        assert!(!crisis_operator_notice("telegram", 5, Some("Ops")).contains("want"));
    }
}
