//! Group G7 connectors (18 vendors, 78 native steps).

pub mod bitly;
pub mod clearbit;
pub mod cohere;
pub mod constantcontact;
pub mod contentful;
pub mod drift;
pub mod eventbrite;
pub mod formstack;
pub mod front;
pub mod greenhouse;
pub mod helpscout;
pub mod huggingface;
pub mod hunter;
pub mod launchdarkly;
pub mod outreach;
pub mod salesloft;
pub mod surveymonkey;
pub mod yotpo;

use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::ConnectorStepEntry;

pub(crate) type PtAuthResult =
    Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError>;

/// Mirror Node `new URLSearchParams(cursor).toString()` when `cursor` is non-empty,
/// else serialize `first` pairs. Preserves `=` on bare keys (e.g. `cur_2` -> `cur_2=`).
pub(crate) fn url_page_query(cursor: Option<&str>, first: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    if let Some(c) = cursor.filter(|s| !s.is_empty()) {
        for (k, v) in url::form_urlencoded::parse(c.as_bytes()) {
            ser.append_pair(&k, &v);
        }
    } else {
        for &(k, v) in first {
            ser.append_pair(k, v);
        }
    }
    ser.finish()
}

/// Mirror V8 `JSON.parse` SyntaxError message shape for invalid JSON strings.
pub(crate) fn v8_json_parse_err(raw: &str) -> String {
    let trimmed = raw.trim_start_matches([' ', '\t', '\r', '\n']);
    if trimmed.is_empty() {
        return "Unexpected end of JSON input".to_string();
    }
    let leading_ws = raw.len() - trimmed.len();
    // Check if a valid JSON number prefix parses followed by trailing non-whitespace
    // (V8 parses the number first, then reports the trailing char at exact position).
    static RE_NUM: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re_num = RE_NUM
        .get_or_init(|| regex::Regex::new(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?").unwrap());
    if let Some(m) = re_num.find(trimmed) {
        let after = &trimmed[m.end()..];
        let after_trimmed = after.trim_start_matches([' ', '\t', '\r', '\n']);
        if !after_trimmed.is_empty() {
            let ws_after = after.len() - after_trimmed.len();
            let byte_pos = leading_ws + m.end() + ws_after;
            let pos = raw[..byte_pos].encode_utf16().count();
            let before = &raw[..byte_pos];
            let (line, col) = if let Some(idx) = before.rfind('\n') {
                (before.matches('\n').count() + 1, before[idx + 1..].encode_utf16().count() + 1)
            } else {
                (1, pos + 1)
            };
            return format!(
                "Unexpected non-whitespace character after JSON at position {pos} (line {line} column {col})"
            );
        }
    }
    // Check if another valid JSON value prefix parses followed by trailing non-whitespace.
    let mut de = serde_json::Deserializer::from_str(trimmed).into_iter::<serde_json::Value>();
    if let Some(Ok(_)) = de.next() {
        let rest_offset = de.byte_offset();
        let after = &trimmed[rest_offset..];
        let after_trimmed = after.trim_start_matches([' ', '\t', '\r', '\n']);
        if !after_trimmed.is_empty() {
            let ws_after = after.len() - after_trimmed.len();
            let byte_pos = leading_ws + rest_offset + ws_after;
            let pos = raw[..byte_pos].encode_utf16().count();
            let before = &raw[..byte_pos];
            let (line, col) = if let Some(idx) = before.rfind('\n') {
                (before.matches('\n').count() + 1, before[idx + 1..].encode_utf16().count() + 1)
            } else {
                (1, pos + 1)
            };
            return format!(
                "Unexpected non-whitespace character after JSON at position {pos} (line {line} column {col})"
            );
        }
    }
    // Match V8 object opening expecting property name or `}` (`{{x}}` -> position 1).
    if let Some(after_brace) = trimmed.strip_prefix('{') {
        let trimmed_after = after_brace.trim_start_matches([' ', '\t', '\r', '\n']);
        if let Some(ch) = trimmed_after.chars().next() {
            if ch != '"' && ch != '}' {
                let ws_after = after_brace.len() - trimmed_after.len();
                let byte_pos = leading_ws + 1 + ws_after;
                let pos = raw[..byte_pos].encode_utf16().count();
                let before = &raw[..byte_pos];
                let (line, col) = if let Some(idx) = before.rfind('\n') {
                    (before.matches('\n').count() + 1, before[idx + 1..].encode_utf16().count() + 1)
                } else {
                    (1, pos + 1)
                };
                return format!(
                    "Expected property name or '}}' in JSON at position {pos} (line {line} column {col})"
                );
            }
        }
    }
    // For partial keyword prefixes (`true`/`false`/`null`), V8 reports the first mismatching char.
    let mut first = trimmed.chars().next().unwrap_or(' ');
    // Match V8 reporting the bad token inside an opening array (`[x]` -> `'x'`).
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let trimmed_after = after_bracket.trim_start_matches([' ', '\t', '\r', '\n']);
        if let Some(ch) = trimmed_after.chars().next() {
            if !matches!(ch, '"' | '{' | '[' | ']' | '-' | '0'..='9' | 't' | 'f' | 'n') {
                first = ch;
            }
        }
    }
    for kw in ["true", "false", "null"] {
        if first == kw.chars().next().unwrap() {
            for (a, b) in trimmed.chars().zip(kw.chars()) {
                if a != b {
                    first = a;
                    break;
                }
            }
            break;
        }
    }
    let utf16_len = raw.encode_utf16().count();
    if utf16_len > 20 {
        let mut preview = String::new();
        let mut u = 0;
        for ch in raw.chars() {
            let w = ch.len_utf16();
            if u + w > 10 {
                break;
            }
            preview.push(ch);
            u += w;
        }
        format!("Unexpected token '{first}', \"{preview}\"... is not valid JSON")
    } else {
        format!("Unexpected token '{first}', \"{raw}\" is not valid JSON")
    }
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    let mut out = Vec::new();
    out.extend(bitly::entries());
    out.extend(clearbit::entries());
    out.extend(cohere::entries());
    out.extend(constantcontact::entries());
    out.extend(contentful::entries());
    out.extend(drift::entries());
    out.extend(eventbrite::entries());
    out.extend(formstack::entries());
    out.extend(front::entries());
    out.extend(greenhouse::entries());
    out.extend(helpscout::entries());
    out.extend(huggingface::entries());
    out.extend(hunter::entries());
    out.extend(launchdarkly::entries());
    out.extend(outreach::entries());
    out.extend(salesloft::entries());
    out.extend(surveymonkey::entries());
    out.extend(yotpo::entries());
    out
}
