use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL_NO_PAD};
use base64::Engine;
use memchr::{memchr, memchr2, memmem};
use regex::{Regex as FastRegex, RegexSet};
use regress::Regex as BacktrackRegex;
use serde_json::Value;

use crate::hash::format_js_string;

pub const MIN_SECRET_LENGTH: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub start: usize,
    pub end: usize,
}

fn letter_of(code: u32) -> Option<u8> {
    match code {
        8 => Some(b'b'),
        9 => Some(b't'),
        10 => Some(b'n'),
        12 => Some(b'f'),
        13 => Some(b'r'),
        32 => Some(b'+'),
        _ => None,
    }
}

#[inline]
fn hex_digit(raw: u8) -> Option<u32> {
    if raw < b'0' {
        return None;
    }
    let c = raw | 32;
    if (b'0'..=b'9').contains(&c) {
        Some((c - b'0') as u32)
    } else if (b'a'..=b'f').contains(&c) {
        Some((c - b'a' + 10) as u32)
    } else {
        None
    }
}

#[inline]
fn hex_at(bytes: &[u8], at: usize, count: usize) -> Option<u32> {
    if at + count > bytes.len() {
        return None;
    }
    let mut val = 0u32;
    for &raw in &bytes[at..at + count] {
        val = (val << 4) | hex_digit(raw)?;
    }
    Some(val)
}

#[inline]
fn code_at(bytes: &[u8], at: usize) -> Option<u32> {
    if bytes.get(at) == Some(&b'u') {
        hex_at(bytes, at + 1, 4)
    } else {
        None
    }
}

/// Exact port of `FoldedText` from `runner/src/engine/escaped-text.ts`.
/// Uses UTF-8 byte offsets of the original Rust `&str` in `starts`.
pub struct FoldedText<'a> {
    pub original: &'a str,
    pub bytes: Vec<u8>,
    pub starts: Vec<usize>,
}

impl<'a> FoldedText<'a> {
    pub fn new(original: &'a str) -> Self {
        let src = original.as_bytes();
        let mut bytes = Vec::with_capacity(src.len());
        let mut starts = Vec::with_capacity(src.len() + 1);
        let mut at = 0usize;
        let mut high: u32 = 0;

        while at < src.len() {
            let b = src[at];
            // Fast path for plain ASCII bytes that are neither escape starters nor high bytes.
            if b < 0x80 && b != b'\\' && b != b'%' {
                let mapped = if b <= 32 { letter_of(b as u32).unwrap_or(b) } else { b };
                bytes.push(mapped);
                starts.push(at);
                high = 0;
                at += 1;
                continue;
            }
            let start = at;
            let mut code: u32;
            if b < 0x80 {
                code = b as u32;
                at += 1;
            } else {
                let ch = original[at..].chars().next().unwrap();
                code = ch as u32;
                at += ch.len_utf8();
            }
            let mut is_byte = false;

            while code == b'\\' as u32 || code == b'%' as u32 {
                if code == b'\\' as u32 {
                    if let Some(next) = code_at(src, at) {
                        is_byte = false;
                        at += 5;
                        code = next;
                    } else if at < src.len() {
                        is_byte = false;
                        let nb = src[at];
                        if nb < 0x80 {
                            code = nb as u32;
                            at += 1;
                        } else {
                            let nc = original[at..].chars().next().unwrap();
                            code = nc as u32;
                            at += nc.len_utf8();
                        }
                    } else {
                        break;
                    }
                } else if let Some(next) = hex_at(src, at, 2) {
                    is_byte = true;
                    at += 2;
                    code = next;
                } else {
                    break;
                }
            }
            if code == b'\\' as u32 {
                break;
            }
            if is_byte || code < 0x80 {
                let mapped = letter_of(code).unwrap_or(code as u8);
                bytes.push(mapped);
                starts.push(start);
                high = 0;
                continue;
            }
            if high != 0 && (0xdc00..=0xdfff).contains(&code) {
                let combined = 0x10000 + (((high - 0xd800) << 10) | (code - 0xdc00));
                if let Some(full) = char::from_u32(combined) {
                    // Replace the 3-byte UTF-8 surrogate written previously
                    let first_start = starts
                        .len()
                        .checked_sub(3)
                        .and_then(|i| starts.get(i).copied())
                        .unwrap_or(start);
                    let new_len = bytes.len().saturating_sub(3);
                    bytes.truncate(new_len);
                    starts.truncate(new_len);
                    let mut buf = [0u8; 4];
                    let enc = full.encode_utf8(&mut buf);
                    for &eb in enc.as_bytes() {
                        bytes.push(eb);
                        starts.push(first_start);
                    }
                    high = 0;
                    continue;
                }
            }
            high = if (0xd800..=0xdbff).contains(&code) { code } else { 0 };
            if let Some(c) = char::from_u32(code) {
                let mut buf = [0u8; 4];
                let enc = c.encode_utf8(&mut buf);
                for &eb in enc.as_bytes() {
                    bytes.push(eb);
                    starts.push(start);
                }
            } else {
                // Lone surrogate fallback: emit replacement 3 bytes
                for &eb in "\u{FFFD}".as_bytes() {
                    bytes.push(eb);
                    starts.push(start);
                }
            }
        }
        starts.push(original.len());
        Self { original, bytes, starts }
    }

    pub fn place_of(&self, start: usize, len: usize) -> Place {
        let s = self.starts.get(start).copied().unwrap_or(self.original.len());
        let e = self.starts.get(start + len).copied().unwrap_or(self.original.len());
        Place { start: s, end: e }
    }

    pub fn base64_place_of(&self, start: usize, len: usize) -> Place {
        let mut s = if start > 0 && is_b64_byte(self.bytes[start - 1]) {
            start - 1
        } else {
            start
        };
        let mut e = if start + len < self.bytes.len() && is_b64_byte(self.bytes[start + len]) {
            start + len + 1
        } else {
            start + len
        };
        if s < start && self.original.as_bytes().get(self.starts[s]) == Some(&b' ') {
            s += 1;
        }
        if e > start + len && self.original.as_bytes().get(self.starts[e - 1]) == Some(&b' ') {
            e -= 1;
        }
        self.place_of(s, e - s)
    }
}

#[inline]
fn is_b64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

#[inline]
fn whole_base64_place(text: &str, p: Place) -> Place {
    let b = text.as_bytes();
    let start = if p.start > 0 && is_b64_byte(b[p.start - 1]) {
        p.start - 1
    } else {
        p.start
    };
    let end = if p.end < b.len() && is_b64_byte(b[p.end]) {
        p.end + 1
    } else {
        p.end
    };
    Place { start, end }
}

#[inline]
fn has_escape_or_pct_hex(bytes: &[u8]) -> bool {
    if memchr(b'\\', bytes).is_some() {
        return true;
    }
    let mut pos = 0usize;
    while let Some(rel) = memchr(b'%', &bytes[pos..]) {
        let i = pos + rel;
        if i + 2 < bytes.len() && bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit() {
            return true;
        }
        pos = i + 1;
    }
    false
}

pub fn fold_escapes(text: &str) -> Option<FoldedText<'_>> {
    if has_escape_or_pct_hex(text.as_bytes()) {
        Some(FoldedText::new(text))
    } else {
        None
    }
}

fn base64_forms_of(secret: &str) -> Vec<String> {
    let mut forms = HashSet::new();
    let sb = secret.as_bytes();
    for before in 0..3usize {
        let mut padded = vec![0u8; before];
        padded.extend_from_slice(sb);
        let lo = (before * 8 + 5) / 6;
        let hi = (padded.len() * 8) / 6;
        if lo < hi {
            let std_enc = B64_STD.encode(&padded);
            let url_enc = B64_URL_NO_PAD.encode(&padded);
            if hi <= std_enc.len() {
                forms.insert(std_enc[lo..hi].to_string());
            }
            if hi <= url_enc.len() {
                forms.insert(url_enc[lo..hi].to_string());
            }
        }
    }
    forms.into_iter().collect()
}

pub struct SecretForms {
    pub folded: Option<Vec<u8>>,
    pub literal: Vec<String>,
    pub base64: Vec<String>,
}

fn pct_encode_utf8(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')')
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn escaped_forms_of(secret: &str) -> SecretForms {
    let folded = FoldedText::new(secret).bytes;
    let char_count = folded.iter().filter(|&&b| !(0x80..=0xbf).contains(&b)).count();
    if char_count >= MIN_SECRET_LENGTH {
        let literal = if secret.contains(' ') {
            vec![secret.replace(' ', "+")]
        } else {
            Vec::new()
        };
        return SecretForms {
            folded: Some(folded),
            literal,
            base64: base64_forms_of(secret),
        };
    }
    let j1 = format_js_string(secret);
    let once = j1[1..j1.len() - 1].to_string();
    let j2 = format_js_string(&once);
    let twice = j2[1..j2.len() - 1].to_string();
    let pct = pct_encode_utf8(secret);
    let pct_low = pct.to_ascii_lowercase();
    let mut set = Vec::new();
    for cand in [once, twice, pct, pct_low] {
        if cand != secret && !set.contains(&cand) {
            set.push(cand);
        }
    }
    SecretForms {
        folded: None,
        literal: set,
        base64: Vec::new(),
    }
}

pub fn redact_places(text: &str, mut places: Vec<Place>) -> String {
    if places.is_empty() {
        return text.to_string();
    }
    places.sort_by_key(|p| p.start);
    let mut out = String::with_capacity(text.len());
    let mut end = 0usize;
    for p in places {
        if p.start >= end {
            out.push_str(&text[end..p.start]);
            out.push_str("[REDACTED]");
        }
        if p.end > end {
            end = p.end;
        }
    }
    out.push_str(&text[end..]);
    out
}

fn is_written(val: &str) -> bool {
    static RE: OnceLock<FastRegex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        FastRegex::new(
            r"(?i)^(?:pass|password|passwd|pwd|secret|<[^<>]*>|\*+|x{3,}|\$\{[^{}]*\}|\{\{[^{}]*\}\})$",
        )
        .unwrap()
    });
    !re.is_match(val)
}

#[inline]
fn has_letter_and_digit(val: &str) -> bool {
    val.bytes().any(|b| b.is_ascii_digit()) && val.bytes().any(|b| b.is_ascii_alphabetic())
}

fn is_token(val: &str) -> bool {
    val.len() >= 8
        && (has_letter_and_digit(val)
            || (val.len() >= 20 && !val.bytes().all(|b| b.is_ascii_lowercase())))
}

fn is_written_and_ld(val: &str) -> bool {
    is_written(val) && has_letter_and_digit(val)
}

fn min_len_10(val: &str) -> bool {
    val.len() >= 10
}

fn always_true(_: &str) -> bool {
    true
}

#[inline]
fn is_prefix_start_ok(value: &str, start: usize) -> bool {
    if start == 0 || !value.as_bytes()[start - 1].is_ascii_alphanumeric() {
        return true;
    }
    static LOOKAHEAD: OnceLock<FastRegex> = OnceLock::new();
    let re = LOOKAHEAD.get_or_init(|| {
        FastRegex::new(
            r"^[A-Za-z]{2,4}[-_.][a-z0-9_.-]{0,300}?(?:[A-Z]|[a-z][0-9]|[0-9][a-z])",
        )
        .unwrap()
    });
    re.is_match(&value[start..])
}

#[inline]
fn is_telegram_bounds_ok(bytes: &[u8], start: usize, end: usize) -> bool {
    if end < bytes.len() {
        let next = bytes[end];
        if next.is_ascii_alphanumeric() || next == b'_' || next == b'-' {
            return false;
        }
    }
    if start == 0 || !bytes[start - 1].is_ascii_alphanumeric() {
        return true;
    }
    if start >= 3 && bytes[start - 3..start].eq_ignore_ascii_case(b"bot") {
        return true;
    }
    if start >= 2
        && bytes[start - 2] == b'\\'
        && matches!(bytes[start - 1], b'n' | b'r' | b't' | b'N' | b'R' | b'T')
    {
        return true;
    }
    false
}

#[inline]
fn contains_encoded_at(bytes: &[u8]) -> bool {
    if memchr(b'@', bytes).is_some() {
        return true;
    }
    if memchr(b'%', bytes).is_none() {
        return false;
    }
    static RE: OnceLock<FastRegex> = OnceLock::new();
    RE.get_or_init(|| FastRegex::new(r"(?i)%(?:25)?40").unwrap())
        .is_match(std::str::from_utf8(bytes).unwrap_or(""))
}

enum PatternKind {
    FastPlain(FastRegex),
    FastPrefixBoundary(FastRegex),
    FastGroup1(FastRegex),
    FastTelegram(FastRegex),
    Backtrack {
        re: BacktrackRegex,
        check: fn(&str) -> bool,
        needs_at: bool,
        needs_encoded_at: bool,
    },
}

struct FastVendorMatcher {
    prefilter: RegexSet,
    patterns: Vec<PatternKind>,
}

fn vendor_matcher() -> &'static FastVendorMatcher {
    static MATCHER: OnceLock<FastVendorMatcher> = OnceLock::new();
    MATCHER.get_or_init(|| {
        let colon = r#"(?::|%(?:25)?3a)"#;
        let slash = r#"(?:\\{0,4}/|\\{1,4}u002f|%(?:25)?2f)"#;
        let scheme_end = format!(r#"{colon}{slash}{{2}}"#);
        let word = format!(r#"(?:(?!{scheme_end})[^\s"@]){{1,100}}"#);
        let port = r#"(?:\d{1,5}|\{\{[^{}]{1,100}\}\})(?:[\s/?#,;"'\\)\]}<>&|]|:\s|$)"#;
        let before_name = r#"(?:[?&#;]|\\{1,4}u0026)"#;
        let in_query = r#"(?:[^\s&#"'<>\\]|\\(?!\\{0,7}(?:u0026|["nrt])))"#;
        let before_enc_name = r#"%(?:25)?(?:3f|26|23)"#;
        let in_enc_query = r#"(?:[^\s&#"'<>\%]|%(?!(?:25)?(?:26|23|22)))"#;
        let secret_name = r#"(?:password|passwd|pwd|(?:x[_-]?)?api[_-]?key|(?:access|refresh|id|auth|oauth|session)[_-]?token|client[_-]?secret)"#;
        let token_name = r#"(?:token|sig|signature|x-amz-signature|x-amz-security-token|x-goog-signature|auth|secret)"#;

        // Mathematical linear-time supersets aligned 1-to-1 with `patterns`.
        let prefilter_specs: Vec<String> = vec![
            r#"Bearer\s+[A-Za-z0-9\-._~+/]+=*"#.into(),                                      // 0
            r#"AKIA[A-Z0-9]{16}"#.into(),                                                    // 1
            r#"sk-[A-Za-z0-9_-]{10,}"#.into(),                                               // 2
            r#"SG\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"#.into(),                          // 3
            r#"xoxb-[0-9A-Za-z-]+"#.into(),                                                  // 4
            r#"sk_live_[0-9A-Za-z]{10,}"#.into(),                                            // 5
            r#"(?:pi|seti)_[0-9A-Za-z]+_secret_[0-9A-Za-z]+"#.into(),                        // 6
            r#"xkeysib-[0-9a-f]{64}-[A-Za-z0-9]+"#.into(),                                   // 7
            format!(r#"(?i)[a-z0-9]{scheme_end}"#),                                          // 8 addr1
            r#"(?i)%(?:25)?3a(?:%(?:25)?2f){2}"#.into(),                                     // 9 addr2
            format!(r#"(?i)https?{scheme_end}"#),                                            // 10 addr3
            r#"(?i)@(?:tcp|unix)\("#.into(),                                                 // 11 go dsn
            r#"(?i)jdbc:oracle:(?:thin|oci8?):"#.into(),                                     // 12 oracle
            r#"(?i)(?:password|pwd)="#.into(),                                               // 13 sql server
            format!(r#"(?i){before_name}{secret_name}="#),                                   // 14 query secret
            format!(r#"(?i){before_name}{token_name}="#),                                    // 15 query token
            format!(r#"(?i){before_enc_name}{secret_name}%(?:25)?3d"#),                      // 16 enc query secret
            format!(r#"(?i){before_enc_name}{token_name}%(?:25)?3d"#),                       // 17 enc query token
            r#"(?i)(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{16,}"#.into(),              // 18 azure
            format!(r#"(?i)\d{{8,10}}{colon}[A-Za-z0-9_-]{{35}}"#),                          // 19 telegram
            format!(r#"(?i)hooks\.slack(?:-gov)?\.com{slash}(?:services|workflows|triggers){slash}"#), // 20 slack
            format!(r#"(?i)discord(?:app)?\.com{slash}api{slash}(?:v\d{{1,2}}{slash})?webhooks{slash}"#), // 21 discord
            format!(r#"(?i)hooks\.zapier\.com{slash}hooks{slash}(?:catch|standard){slash}"#), // 22 zapier
            format!(r#"(?i)(?:webhook\.office\.com{slash}webhookb2|outlook\.office(?:365)?\.com{slash}webhook){slash}"#), // 23 teams
        ];

        let patterns = vec![
            PatternKind::FastPlain(FastRegex::new(&prefilter_specs[0]).unwrap()),
            PatternKind::FastPlain(FastRegex::new(&prefilter_specs[1]).unwrap()),
            PatternKind::FastPrefixBoundary(FastRegex::new(&prefilter_specs[2]).unwrap()),
            PatternKind::FastPrefixBoundary(FastRegex::new(&prefilter_specs[3]).unwrap()),
            PatternKind::FastPlain(FastRegex::new(&prefilter_specs[4]).unwrap()),
            PatternKind::FastPrefixBoundary(FastRegex::new(&prefilter_specs[5]).unwrap()),
            PatternKind::FastPrefixBoundary(FastRegex::new(&prefilter_specs[6]).unwrap()),
            PatternKind::FastPlain(FastRegex::new(&prefilter_specs[7]).unwrap()),
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    &format!(
                        r#"(?<=[a-z0-9]{scheme_end}(?!\[)[^\s/?#:"]{{0,200}}:)(?!{port})((?:(?:(?!{scheme_end})[^\s"@]|"(?![,:}}\]\s]))+|{word}(?:(?<![,;.)\]}}'>]) {{1,3}}{word}){{1,8}})(?:@[^\s/?#@"',;]+)*)(?=@)"#
                    ),
                    "i",
                )
                .unwrap(),
                check: is_written,
                needs_at: true,
                needs_encoded_at: false,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    r#"(?<=[a-z0-9]%(?:25)?3a(?:%(?:25)?2f){2}[^\s/?#:"&@%]{0,200}%(?:25)?3a)((?:(?!%(?:25)?(?:2f|3f|23))[^\s"&@])+)(?=%(?:25)?40)"#,
                    "i",
                )
                .unwrap(),
                check: is_written,
                needs_at: false,
                needs_encoded_at: true,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    &format!(
                        r#"(?<=https?{scheme_end})((?:[^\s/?#:"@\\%]|%(?!(?:25)?(?:3a|40|2f))){{1,2000}})(?=(?:{colon}(?:x-oauth-basic|api_token|x)?)?(?:@|%(?:25)?40))"#
                    ),
                    "i",
                )
                .unwrap(),
                check: is_token,
                needs_at: false,
                needs_encoded_at: true,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    r#"(?<=(?:^|[\s"'`=])[^\s:@/"'`=]{1,100}:)([^\s"]{1,200})(?=@(?:tcp|unix)\()"#,
                    "i",
                )
                .unwrap(),
                check: is_written,
                needs_at: true,
                needs_encoded_at: false,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    r#"(?<=jdbc:oracle:(?:thin|oci8?):[^\s/@"']{1,100}/)([^\s@"']{1,200})(?=@)"#,
                    "i",
                )
                .unwrap(),
                check: is_written,
                needs_at: true,
                needs_encoded_at: false,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    r#"(?<=(?:sqlserver:|\b(?:server|data source|host|user id|uid|database|initial catalog)=)[^\n"'`]{0,300};\s?(?:password|pwd)=)(?:[^\s;"'`\\]|\\(?!\\{0,7}(?:["'`]|[nrt](?![^\s;"'`\\]))))+"#,
                    "i",
                )
                .unwrap(),
                check: is_written,
                needs_at: false,
                needs_encoded_at: false,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    &format!(r#"(?<={before_name}{secret_name}=){in_query}{{6,}}"#),
                    "i",
                )
                .unwrap(),
                check: is_written_and_ld,
                needs_at: false,
                needs_encoded_at: false,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    &format!(r#"(?<={before_name}{token_name}=){in_query}{{16,}}"#),
                    "i",
                )
                .unwrap(),
                check: has_letter_and_digit,
                needs_at: false,
                needs_encoded_at: false,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    &format!(r#"(?<={before_enc_name}{secret_name}%(?:25)?3d){in_enc_query}{{6,}}"#),
                    "i",
                )
                .unwrap(),
                check: is_written_and_ld,
                needs_at: false,
                needs_encoded_at: false,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    &format!(r#"(?<={before_enc_name}{token_name}%(?:25)?3d){in_enc_query}{{16,}}"#),
                    "i",
                )
                .unwrap(),
                check: has_letter_and_digit,
                needs_at: false,
                needs_encoded_at: false,
            },
            PatternKind::FastGroup1(
                FastRegex::new(r#"(?i)(?:AccountKey|SharedAccessKey)=([A-Za-z0-9+/=]{16,})"#)
                    .unwrap(),
            ),
            PatternKind::FastTelegram(FastRegex::new(&prefilter_specs[19]).unwrap()),
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    &format!(
                        r#"(?<=hooks\.slack(?:-gov)?\.com{slash}(?:services|workflows|triggers){slash})[A-Za-z0-9]+(?:{slash}[A-Za-z0-9]+){{1,6}}"#
                    ),
                    "i",
                )
                .unwrap(),
                check: min_len_10,
                needs_at: false,
                needs_encoded_at: false,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    &format!(
                        r#"(?<=discord(?:app)?\.com{slash}api{slash}(?:v\d{{1,2}}{slash})?webhooks{slash}\d{{10,25}}{slash})[A-Za-z0-9_-]{{20,}}"#
                    ),
                    "i",
                )
                .unwrap(),
                check: always_true,
                needs_at: false,
                needs_encoded_at: false,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    &format!(
                        r#"(?<=hooks\.zapier\.com{slash}hooks{slash}(?:catch|standard){slash})[A-Za-z0-9]+(?:{slash}[A-Za-z0-9]+){{1,6}}"#
                    ),
                    "i",
                )
                .unwrap(),
                check: always_true,
                needs_at: false,
                needs_encoded_at: false,
            },
            PatternKind::Backtrack {
                re: BacktrackRegex::with_flags(
                    &format!(
                        r#"(?<=(?:webhook\.office\.com{slash}webhookb2|outlook\.office(?:365)?\.com{slash}webhook){slash})(?:[^\s"'<>\\]|\\(?!\\{{0,7}}["nrt])){{20,}}"#
                    ),
                    "i",
                )
                .unwrap(),
                check: always_true,
                needs_at: false,
                needs_encoded_at: false,
            },
        ];

        FastVendorMatcher {
            prefilter: RegexSet::new(&prefilter_specs).expect("valid vendor prefilter RegexSet"),
            patterns,
        }
    })
}

fn find_vendor_pattern_places(value: &str, found: &mut Vec<Place>) {
    let matcher = vendor_matcher();
    let hits = matcher.prefilter.matches(value);
    if !hits.matched_any() {
        return;
    }
    let bytes = value.as_bytes();
    let mut has_raw_at: Option<bool> = None;
    let mut has_enc_at: Option<bool> = None;

    for idx in hits.iter() {
        match &matcher.patterns[idx] {
            PatternKind::FastPlain(re) => {
                for m in re.find_iter(value) {
                    found.push(Place { start: m.start(), end: m.end() });
                }
            }
            PatternKind::FastPrefixBoundary(re) => {
                let mut pos = 0usize;
                while let Some(m) = re.find_at(value, pos) {
                    if is_prefix_start_ok(value, m.start()) {
                        found.push(Place { start: m.start(), end: m.end() });
                        pos = m.end();
                    } else {
                        pos = m.start() + 1;
                        while pos < value.len() && !value.is_char_boundary(pos) {
                            pos += 1;
                        }
                    }
                }
            }
            PatternKind::FastGroup1(re) => {
                for cap in re.captures_iter(value) {
                    if let Some(m) = cap.get(1) {
                        found.push(Place { start: m.start(), end: m.end() });
                    }
                }
            }
            PatternKind::FastTelegram(re) => {
                let mut pos = 0usize;
                while let Some(m) = re.find_at(value, pos) {
                    if is_telegram_bounds_ok(bytes, m.start(), m.end()) {
                        found.push(Place { start: m.start(), end: m.end() });
                        pos = m.end();
                    } else {
                        let next_end = m.end();
                        if next_end < bytes.len()
                            && (bytes[next_end].is_ascii_alphanumeric()
                                || bytes[next_end] == b'_'
                                || bytes[next_end] == b'-')
                        {
                            pos = next_end;
                        } else {
                            pos = m.start() + 1;
                        }
                    }
                }
            }
            PatternKind::Backtrack {
                re,
                check,
                needs_at,
                needs_encoded_at,
            } => {
                if *needs_at {
                    let ok = *has_raw_at.get_or_insert_with(|| memchr(b'@', bytes).is_some());
                    if !ok {
                        continue;
                    }
                }
                if *needs_encoded_at {
                    let ok = *has_enc_at.get_or_insert_with(|| contains_encoded_at(bytes));
                    if !ok {
                        continue;
                    }
                }
                for m in re.find_iter(value) {
                    let matched = &value[m.start()..m.end()];
                    if check(matched) {
                        found.push(Place { start: m.start(), end: m.end() });
                    }
                }
            }
        }
    }
}

/// Precompiled immutable matcher for a set of run secrets, safe to share lock-free across tasks.
pub struct CompiledSecrets {
    raw_ac: Option<AhoCorasick>,
    raw_is_b64: Vec<bool>,
    folded_ac: Option<AhoCorasick>,
    folded_is_b64: Vec<bool>,
    single_raw_lit: Option<Box<[u8]>>,
    single_raw_b64: Vec<Box<[u8]>>,
    short_whole: HashSet<String>,
    short_quoted: Vec<String>,
    has_long: bool,
}

impl CompiledSecrets {
    pub fn empty() -> Self {
        Self {
            raw_ac: None,
            raw_is_b64: Vec::new(),
            folded_ac: None,
            folded_is_b64: Vec::new(),
            single_raw_lit: None,
            single_raw_b64: Vec::new(),
            short_whole: HashSet::new(),
            short_quoted: Vec::new(),
            has_long: false,
        }
    }

    pub fn build(long_secrets: &HashSet<String>, short_whole: &HashSet<String>) -> Self {
        let mut raw_pats: Vec<Vec<u8>> = Vec::new();
        let mut raw_is_b64: Vec<bool> = Vec::new();
        let mut folded_pats: Vec<Vec<u8>> = Vec::new();
        let mut folded_is_b64: Vec<bool> = Vec::new();
        let mut has_long = false;

        for secret in long_secrets {
            if secret.is_empty() {
                continue;
            }
            has_long = true;
            raw_pats.push(secret.as_bytes().to_vec());
            raw_is_b64.push(false);
            let forms = escaped_forms_of(secret);
            for lit in &forms.literal {
                if !lit.is_empty() {
                    raw_pats.push(lit.as_bytes().to_vec());
                    raw_is_b64.push(false);
                }
            }
            for b64 in &forms.base64 {
                if !b64.is_empty() {
                    raw_pats.push(b64.as_bytes().to_vec());
                    raw_is_b64.push(true);
                    folded_pats.push(b64.as_bytes().to_vec());
                    folded_is_b64.push(true);
                }
            }
            if let Some(fsec) = forms.folded {
                if !fsec.is_empty() {
                    folded_pats.push(fsec);
                    folded_is_b64.push(false);
                }
            }
        }

        let raw_ac = if !raw_pats.is_empty() {
            AhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .build(&raw_pats)
                .ok()
        } else {
            None
        };
        let folded_ac = if !folded_pats.is_empty() {
            AhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .build(&folded_pats)
                .ok()
        } else {
            None
        };

        let mut single_raw_lit = None;
        let mut single_raw_b64 = Vec::new();
        if long_secrets.len() == 1 {
            if let Some(only) = long_secrets.iter().next() {
                let forms = escaped_forms_of(only);
                if forms.literal.is_empty() {
                    single_raw_lit = Some(only.as_bytes().to_vec().into_boxed_slice());
                    single_raw_b64 = forms
                        .base64
                        .into_iter()
                        .map(|b| b.into_bytes().into_boxed_slice())
                        .collect();
                }
            }
        }

        let short_quoted = short_whole.iter().map(|s| format!("\"{s}\"")).collect();

        Self {
            raw_ac,
            raw_is_b64,
            folded_ac,
            folded_is_b64,
            single_raw_lit,
            single_raw_b64,
            short_whole: short_whole.clone(),
            short_quoted,
            has_long,
        }
    }

    pub fn is_empty(&self) -> bool {
        !self.has_long && self.short_whole.is_empty()
    }

    fn collect_secret_places(&self, value: &str, found: &mut Vec<Place>) {
        if !self.has_long {
            return;
        }
        let bytes = value.as_bytes();
        if let Some(ref ac) = self.raw_ac {
            for m in ac.find_overlapping_iter(bytes) {
                let p = Place { start: m.start(), end: m.end() };
                if self.raw_is_b64[m.pattern().as_usize()] {
                    found.push(whole_base64_place(value, p));
                } else {
                    found.push(p);
                }
            }
        }
        if let Some(ref fac) = self.folded_ac {
            if let Some(folded) = fold_escapes(value) {
                for m in fac.find_overlapping_iter(&folded.bytes) {
                    let pid = m.pattern().as_usize();
                    let p = if self.folded_is_b64[pid] {
                        folded.base64_place_of(m.start(), m.end() - m.start())
                    } else {
                        folded.place_of(m.start(), m.end() - m.start())
                    };
                    found.push(p);
                }
            }
        }
    }

    pub fn redact_text(&self, text: &str) -> String {
        if text.len() < MIN_SECRET_LENGTH {
            return if self.short_whole.contains(text) {
                "[REDACTED]".to_string()
            } else {
                text.to_string()
            };
        }
        let mut found = Vec::new();
        find_vendor_pattern_places(text, &mut found);
        self.collect_secret_places(text, &mut found);
        redact_places(text, found)
    }

    pub fn redact_text_only_values(&self, text: &str) -> String {
        if self.is_empty() {
            return text.to_string();
        }
        if text.len() < MIN_SECRET_LENGTH {
            return if self.short_whole.contains(text) {
                "[REDACTED]".to_string()
            } else {
                text.to_string()
            };
        }
        let mut found = Vec::new();
        self.collect_secret_places(text, &mut found);
        redact_places(text, found)
    }

    pub fn redact_value(&self, v: Value) -> Value {
        if self.is_empty() {
            return v;
        }
        match v {
            Value::String(s) => Value::String(self.redact_text_only_values(&s)),
            Value::Array(arr) => Value::Array(arr.into_iter().map(|x| self.redact_value(x)).collect()),
            Value::Object(map) => {
                Value::Object(map.into_iter().map(|(k, x)| (k, self.redact_value(x))).collect())
            }
            other => other,
        }
    }

    pub fn redact_audit_value(&self, v: Value) -> Value {
        match v {
            Value::String(s) => Value::String(self.redact_text(&s)),
            Value::Array(arr) => {
                Value::Array(arr.into_iter().map(|x| self.redact_audit_value(x)).collect())
            }
            Value::Object(map) => Value::Object(
                map.into_iter()
                    .map(|(k, x)| (k, self.redact_audit_value(x)))
                    .collect(),
            ),
            other => other,
        }
    }

    pub fn may_contain_in_json(&self, raw: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        let bytes = raw.as_bytes();
        if has_escape_or_pct_hex(bytes) {
            return true;
        }
        if let Some(ref lit) = self.single_raw_lit {
            if memmem::find(bytes, lit).is_some() {
                return true;
            }
            for b64 in &self.single_raw_b64 {
                if memmem::find(bytes, b64).is_some() {
                    return true;
                }
            }
        } else if let Some(ref ac) = self.raw_ac {
            if ac.is_match(bytes) {
                return true;
            }
        }
        for q in &self.short_quoted {
            if memmem::find(bytes, q.as_bytes()).is_some() {
                return true;
            }
        }
        false
    }

    /// Zero-AST JSON redactor matching `redact_value` semantics.
    pub fn redact_raw_json_str(&self, raw: &str) -> Option<String> {
        if !self.may_contain_in_json(raw) {
            return None;
        }
        let bytes = raw.as_bytes();
        let mut out: Option<String> = None;
        let mut last_copied = 0usize;
        let mut i = 0usize;

        while i < bytes.len() {
            let Some(rel) = memchr(b'"', &bytes[i..]) else {
                break;
            };
            i += rel;
            let str_start = i;
            i += 1;
            let mut has_escape = false;
            while i < bytes.len() {
                let Some(next_rel) = memchr2(b'\\', b'"', &bytes[i..]) else {
                    i = bytes.len();
                    break;
                };
                i += next_rel;
                let b = bytes[i];
                if b == b'\\' {
                    has_escape = true;
                    i += 1;
                    if let Some(ch) = raw[i..].chars().next() {
                        i += ch.len_utf8();
                    }
                    continue;
                }
                i += 1;
                break;
            }
            let str_end = i.min(bytes.len());
            let mut j = str_end;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            if bytes.get(j) == Some(&b':') {
                continue;
            }
            let inner = &raw[str_start + 1..str_end.saturating_sub(1)];
            let decoded: std::borrow::Cow<'_, str> = if has_escape {
                match serde_json::from_str::<String>(&raw[str_start..str_end]) {
                    Ok(s) => std::borrow::Cow::Owned(s),
                    Err(_) => continue,
                }
            } else {
                std::borrow::Cow::Borrowed(inner)
            };
            let cleaned = self.redact_text_only_values(&decoded);
            if cleaned.as_str() != decoded.as_ref() {
                let buf = out.get_or_insert_with(|| {
                    let mut s = String::with_capacity(raw.len());
                    s.push_str(&raw[..str_start]);
                    s
                });
                if last_copied > 0 && last_copied < str_start {
                    buf.push_str(&raw[last_copied..str_start]);
                } else if last_copied == 0 && buf.len() < str_start {
                    buf.push_str(&raw[buf.len()..str_start]);
                }
                buf.push_str(&format_js_string(&cleaned));
                last_copied = str_end;
            }
        }

        if let Some(mut buf) = out {
            if last_copied < bytes.len() {
                buf.push_str(&raw[last_copied..]);
            }
            Some(buf)
        } else {
            None
        }
    }
}

/// Exact port of `redactSecrets` from `runner/src/engine/content-blocks/redactor.ts`.
pub fn redact_secrets(value: &str, secret_values: &HashSet<String>) -> String {
    let mut found = Vec::new();
    find_vendor_pattern_places(value, &mut found);
    if !secret_values.is_empty() {
        let compiled = CompiledSecrets::build(secret_values, &HashSet::new());
        compiled.collect_secret_places(value, &mut found);
    }
    redact_places(value, found)
}

/// Recursively redact vendor secret prefixes and run secret values on JSON string leaves,
/// matching `redactContentBlockSecrets` used by `redactAuditPayload` in `executor.ts`.
pub fn redact_audit_value(v: Value, secret_values: &HashSet<String>) -> Value {
    let compiled = CompiledSecrets::build(secret_values, &HashSet::new());
    compiled.redact_audit_value(v)
}

/// Exact port of `SecretTexts` from `runner/src/engine/secret-texts.ts`.
#[derive(Default)]
pub struct SecretTexts {
    long_secrets: HashSet<String>,
    short_whole: HashSet<String>,
    compiled: Option<Arc<CompiledSecrets>>,
}

impl SecretTexts {
    pub fn add(&mut self, secret: &str) {
        if secret.len() >= MIN_SECRET_LENGTH && self.long_secrets.insert(secret.to_string()) {
            self.compiled = None;
        }
    }
    pub fn add_stored(&mut self, secret: &str) {
        self.insert_stored_one(secret);
        let trimmed = crate::http_guard::normalize_header_value(secret);
        if !trimmed.is_empty() && trimmed != secret {
            self.insert_stored_one(trimmed);
        }
    }
    fn insert_stored_one(&mut self, secret: &str) {
        if secret.len() >= MIN_SECRET_LENGTH {
            if self.long_secrets.insert(secret.to_string()) {
                self.compiled = None;
            }
        } else if !secret.is_empty() && self.short_whole.insert(secret.to_string()) {
            self.compiled = None;
        }
    }
    pub fn is_empty(&self) -> bool {
        self.long_secrets.is_empty() && self.short_whole.is_empty()
    }
    pub fn long_set(&self) -> &HashSet<String> {
        &self.long_secrets
    }
    pub fn snapshot(&mut self) -> Arc<CompiledSecrets> {
        if let Some(ref c) = self.compiled {
            return Arc::clone(c);
        }
        let built = Arc::new(CompiledSecrets::build(&self.long_secrets, &self.short_whole));
        self.compiled = Some(Arc::clone(&built));
        built
    }
    fn with_compiled<R>(&self, f: impl FnOnce(&CompiledSecrets) -> R) -> R {
        if let Some(ref c) = self.compiled {
            f(c.as_ref())
        } else {
            let built = CompiledSecrets::build(&self.long_secrets, &self.short_whole);
            f(&built)
        }
    }
    pub fn redact_text(&self, text: &str) -> String {
        if text.len() < MIN_SECRET_LENGTH {
            return if self.short_whole.contains(text) {
                "[REDACTED]".to_string()
            } else {
                text.to_string()
            };
        }
        self.with_compiled(|c| c.redact_text(text))
    }
    pub fn redact_text_only_values(&self, text: &str) -> String {
        if self.is_empty() {
            return text.to_string();
        }
        self.with_compiled(|c| c.redact_text_only_values(text))
    }
    pub fn redact_value(&self, v: Value) -> Value {
        if self.is_empty() {
            return v;
        }
        self.with_compiled(|c| c.redact_value(v))
    }
    pub fn redact_audit_value(&self, v: Value) -> Value {
        self.with_compiled(|c| c.redact_audit_value(v))
    }
    pub fn may_contain_in_json(&self, raw: &str) -> bool {
        self.with_compiled(|c| c.may_contain_in_json(raw))
    }
    pub fn redact_raw_json_str(&self, raw: &str) -> Option<String> {
        self.with_compiled(|c| c.redact_raw_json_str(raw))
    }
}
