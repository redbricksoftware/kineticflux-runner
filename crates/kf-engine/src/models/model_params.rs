use std::sync::OnceLock;

use fancy_regex::Regex;
use serde::{Deserialize, Serialize};

pub const DEFAULT_CLAUDE_MAX_TOKENS: u32 = 16_000;

pub const EXTRACT_TOOL_INSTRUCTION: &str =
    "Return your answer only by calling the `extract` tool, exactly once. Do not answer in text.";

pub const IGNORED_TEMPERATURE_WARNING: &str =
    "The selected language model does not accept a temperature, so the configured value was not used. Clear the temperature or choose a model that accepts one.";

pub const TIER_IGNORED_TEMPERATURE_WARNING: &str =
    "A model in the selected capability tier does not accept a temperature, so the configured value is not used when that model answers.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effort {
    Low,
    Medium,
    High,
    XHigh,
    Max,
}

impl Effort {
    pub fn as_str(self) -> &'static str {
        match self {
            Effort::Low => "low",
            Effort::Medium => "medium",
            Effort::High => "high",
            Effort::XHigh => "xhigh",
            Effort::Max => "max",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Effort::Low),
            "medium" => Some(Effort::Medium),
            "high" => Some(Effort::High),
            "xhigh" => Some(Effort::XHigh),
            "max" => Some(Effort::Max),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenAiApi {
    Chat,
    Responses,
}

fn claude_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"claude-(?<family>opus|sonnet|haiku|fable|mythos)-(?:(?<latest>latest)|(?<major>\d{1,2})(?:-(?<minor>\d{1,2})(?!\d))?(?!\d))").unwrap()
    })
}

fn gpt_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:^|\/|^ft:)gpt-(?:(?:[a-z]+-)?(?<latest>latest)|(?<major>\d+)(?:\.(?<minor>\d+))?(?![\da-z]))").unwrap()
    })
}

fn gemini_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"gemini-(?:(?:[a-z]+-)?(?<latest>latest|helium)|(?<major>\d+)(?:\.(?<minor>\d+))?)").unwrap()
    })
}

fn openai_o_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|\/|^ft:)o\d+(?:[-:]|$)").unwrap())
}

fn version_of(model: &str, re: &Regex) -> Option<u32> {
    let lower = model.to_ascii_lowercase();
    let caps = re.captures(&lower).ok()??;
    if caps.name("latest").is_some() {
        return Some(u32::MAX);
    }
    let major: u32 = caps.name("major")?.as_str().parse().ok()?;
    let minor: u32 = caps.name("minor").and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
    Some(major.saturating_mul(100).saturating_add(minor))
}

fn claude_family(model: &str) -> Option<String> {
    let lower = model.to_ascii_lowercase();
    let caps = claude_id_re().captures(&lower).ok()??;
    Some(caps.name("family")?.as_str().to_string())
}

pub fn is_openai_reasoning_model(model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    version_of(model, gpt_id_re()).unwrap_or(0) >= 500
        || openai_o_id_re().is_match(&lower).unwrap_or(false)
}

pub fn is_claude_opus_45(model: &str) -> bool {
    claude_family(model).as_deref() == Some("opus") && version_of(model, claude_id_re()) == Some(405)
}

pub fn claude_effort(model: &str, effort: Option<Effort>) -> Option<Effort> {
    let e = effort?;
    if is_claude_opus_45(model) {
        return Some(e.min(Effort::High));
    }
    let lower = model.to_ascii_lowercase();
    let version = if lower.contains("claude-mythos-preview") {
        406
    } else {
        version_of(model, claude_id_re()).unwrap_or(0)
    };
    if version < 406 {
        return None;
    }
    if version < 407 && e == Effort::XHigh {
        Some(Effort::High)
    } else {
        Some(e)
    }
}

pub fn openai_effort(model: &str, effort: Option<Effort>, api: OpenAiApi) -> Option<Effort> {
    let e = effort?;
    if !is_openai_reasoning_model(model) {
        return None;
    }
    static EXCL: OnceLock<Regex> = OnceLock::new();
    let excl = EXCL.get_or_init(|| Regex::new(r"-(?:pro|chat)(?:-|$)|(?:^|\/)o1-(?:mini|preview)").unwrap());
    let lower = model.to_ascii_lowercase();
    if excl.is_match(&lower).unwrap_or(false) {
        return None;
    }
    let version = version_of(model, gpt_id_re()).unwrap_or(0);
    let highest = if version < 502 && !lower.contains("gpt-5.1-codex-max") {
        Effort::High
    } else if version < 506 || api == OpenAiApi::Chat {
        Effort::XHigh
    } else {
        Effort::Max
    };
    Some(e.min(highest))
}

pub fn rejects_temperature(model: &str, provider: &str) -> bool {
    provider == "anthropic"
        || version_of(model, claude_id_re()).unwrap_or(0) >= 407
        || is_openai_reasoning_model(model)
        || version_of(model, gemini_id_re()).unwrap_or(0) >= 300
}

pub fn rejects_forced_tool_choice(model: &str) -> bool {
    let version = version_of(model, claude_id_re()).unwrap_or(0);
    let family = claude_family(model);
    if family.as_deref() == Some("haiku") {
        return false;
    }
    let threshold = match family.as_deref() {
        Some("fable" | "mythos") => 501,
        _ => 505,
    };
    version >= threshold
}

pub fn thinks_by_default(model: &str) -> bool {
    version_of(model, claude_id_re()).unwrap_or(0) >= 500
}
