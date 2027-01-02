//! Bounded-time glob matcher matching Node `runner/src/connectors/sftp/_glob.ts`.
//!
//! Keeps the set of all reached positions instead of exponential regex backtracking
//! (`runner-122-01`). Enforces `MAX_DEPTH = 20`, `MAX_RANGE = 1_000`, `MAX_WORK = 2_000_000`,
//! and yields cooperatively every `TURN_MS = 20` ms while checking `cancel_rx`.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use regex::Regex;
use tokio::sync::watch;

const MAX_DEPTH: usize = 20;
const MAX_RANGE: usize = 1_000;
const MAX_WORK: usize = 2_000_000;
const TURN_MS: u64 = 20;

enum CharTest {
    Literal(char),
    Any,
    Set {
        negated: bool,
        ranges: Vec<(u32, u32)>,
        posix: Vec<&'static str>,
    },
}

impl CharTest {
    fn matches(&self, c: char) -> bool {
        match self {
            CharTest::Literal(ch) => *ch == c,
            CharTest::Any => true,
            CharTest::Set {
                negated,
                ranges,
                posix,
            } => {
                let code = c as u32;
                let mut hit = ranges.iter().any(|&(lo, hi)| code >= lo && code <= hi);
                if !hit {
                    hit = posix.iter().any(|name| posix_matches(name, c));
                }
                hit != *negated
            }
        }
    }

    fn is_literal(&self) -> bool {
        matches!(self, CharTest::Literal(_))
    }
}

fn posix_matches(name: &str, c: char) -> bool {
    let mut buf = [0u8; 4];
    let s = c.encode_utf8(&mut buf);
    macro_rules! re_match {
        ($pat:expr) => {{
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pat).unwrap()).is_match(s)
        }};
    }
    match name {
        "alnum" => re_match!(r"^[\p{L}\p{Nl}\p{Nd}]$"),
        "alpha" => re_match!(r"^[\p{L}\p{Nl}]$"),
        "ascii" => c.is_ascii(),
        "blank" => re_match!(r"^[\p{Zs}\t]$"),
        "cntrl" => re_match!(r"^\p{Cc}$"),
        "digit" => re_match!(r"^\p{Nd}$"),
        "graph" => re_match!(r"^[^\p{Z}\p{C}]$"),
        "lower" => re_match!(r"^\p{Ll}$"),
        "print" => re_match!(r"^\P{C}$"),
        "punct" => re_match!(r"^\p{P}$"),
        "space" => re_match!(r"^[\p{Z}\t\r\n\v\f]$"),
        "upper" => re_match!(r"^\p{Lu}$"),
        "word" => re_match!(r"^[\p{L}\p{Nl}\p{Nd}\p{Pc}]$"),
        "xdigit" => c.is_ascii_hexdigit(),
        _ => false,
    }
}

enum Part {
    Char(CharTest),
    Star,
    Group { kind: char, options: Vec<Vec<Part>> },
}

pub struct GlobMatcher {
    comment: bool,
    negated: bool,
    parts: Vec<Part>,
}

impl GlobMatcher {
    pub fn compile(pattern: &str) -> Result<Self, String> {
        if pattern.starts_with('#') {
            return Ok(Self {
                comment: true,
                negated: false,
                parts: Vec::new(),
            });
        }
        let marks = pattern.bytes().take_while(|&b| b == b'!').count();
        let negated = marks % 2 == 1;
        let parts = parse(&pattern[marks..], 0, true)?;
        Ok(Self {
            comment: false,
            negated,
            parts,
        })
    }

    pub fn is_match(&self, name: &str) -> Result<bool, String> {
        if self.comment {
            return Ok(false);
        }
        let chars: Vec<char> = name.chars().collect();
        let m = matches_parts(&self.parts, &chars)?;
        Ok(m != self.negated)
    }
}

pub async fn filter_by_name<T>(
    rows: Vec<T>,
    matcher: &GlobMatcher,
    cancel_rx: &Option<watch::Receiver<bool>>,
    name_of: impl Fn(&T) -> &str,
) -> Result<Vec<T>, String> {
    let mut found = Vec::new();
    let mut started = Instant::now();
    for row in rows {
        if started.elapsed() >= Duration::from_millis(TURN_MS) {
            tokio::task::yield_now().await;
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err("sftp operation aborted".to_string());
            }
            started = Instant::now();
        }
        if matcher.is_match(name_of(&row))? {
            found.push(row);
        }
    }
    Ok(found)
}

fn parse(text: &str, depth: usize, at_start: bool) -> Result<Vec<Part>, String> {
    if depth > MAX_DEPTH {
        return Err("The pattern is nested too deeply.".to_string());
    }
    let mut parts = Vec::new();
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut idx = 0usize;
    while at_start && idx < chars.len() && text[chars[idx].0..].starts_with("**/") {
        idx += 3;
    }

    while idx < chars.len() {
        let (byte_pos, ch) = chars[idx];
        if ch == '\\' && idx + 1 < chars.len() {
            idx += 1;
            parts.push(Part::Char(CharTest::Literal(chars[idx].1)));
            idx += 1;
            continue;
        }
        if matches!(ch, '?' | '*' | '+' | '@' | '!')
            && idx + 1 < chars.len()
            && chars[idx + 1].1 == '('
        {
            if let Some(end_byte) = end_of(text, chars[idx + 1].0, '(', ')') {
                let inner_start = chars[idx + 1].0 + 1;
                let inner = &text[inner_start..end_byte];
                let raw_opts = split_top(inner, '|');
                let mut options = Vec::with_capacity(raw_opts.len());
                let begins_here = at_start && ch == '@' && parts.is_empty();
                for opt in raw_opts {
                    options.push(parse(opt, depth + 1, begins_here)?);
                }
                parts.push(Part::Group { kind: ch, options });
                while idx < chars.len() && chars[idx].0 < end_byte {
                    idx += 1;
                }
                idx += 1; // skip ')'
                continue;
            }
        }
        if ch == '{' {
            if let Some(end_byte) = end_of(text, byte_pos, '{', '}') {
                let inner = &text[byte_pos + 1..end_byte];
                let opts = split_top(inner, ',');
                let choices: Option<Vec<String>> = if opts.len() > 1 {
                    Some(opts.into_iter().map(str::to_string).collect())
                } else {
                    expand_range(inner)?
                };
                if let Some(choices) = choices {
                    let begins_here = at_start && parts.is_empty();
                    let mut options = Vec::with_capacity(choices.len());
                    for opt in choices {
                        options.push(parse(&opt, depth + 1, begins_here)?);
                    }
                    parts.push(Part::Group { kind: '@', options });
                    while idx < chars.len() && chars[idx].0 < end_byte {
                        idx += 1;
                    }
                    idx += 1; // skip '}'
                    continue;
                }
            }
        }
        if ch == '[' {
            if let Some((test, end_byte)) = parse_set(text, byte_pos) {
                parts.push(Part::Char(test));
                while idx < chars.len() && chars[idx].0 < end_byte {
                    idx += 1;
                }
                idx += 1; // skip ']'
                continue;
            }
        }
        if ch == '*' {
            parts.push(Part::Star);
        } else if ch == '?' {
            parts.push(Part::Char(CharTest::Any));
        } else {
            parts.push(Part::Char(CharTest::Literal(ch)));
        }
        idx += 1;
    }
    Ok(parts)
}

fn end_of(text: &str, start_byte: usize, open: char, close: char) -> Option<usize> {
    let mut depth = 0usize;
    let mut iter = text[start_byte..].char_indices();
    while let Some((off, c)) = iter.next() {
        if c == '\\' {
            let _ = iter.next();
        } else if c == open {
            depth += 1;
        } else if c == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(start_byte + off);
            }
        }
    }
    None
}

fn split_top(text: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut iter = text.char_indices();
    while let Some((i, c)) = iter.next() {
        if c == '\\' {
            let _ = iter.next();
        } else if c == '(' || c == '{' {
            depth += 1;
        } else if c == ')' || c == '}' {
            depth = depth.saturating_sub(1);
        } else if c == sep && depth == 0 {
            out.push(&text[start..i]);
            start = i + c.len_utf8();
        }
    }
    out.push(&text[start..]);
    out
}

fn expand_range(text: &str) -> Result<Option<Vec<String>>, String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:(-?\d+)\.\.(-?\d+)|([a-z])\.\.([a-z]))(?:\.\.(-?\d+))?$").unwrap()
    });
    let Some(caps) = re.captures(text) else {
        return Ok(None);
    };
    let step_raw: i64 = caps
        .get(5)
        .and_then(|m| m.as_str().parse::<i64>().ok())
        .unwrap_or(1)
        .abs();
    let step = step_raw.max(1);

    if let (Some(lo_m), Some(hi_m)) = (caps.get(1), caps.get(2)) {
        let lo_s = lo_m.as_str();
        let hi_s = hi_m.as_str();
        let (Ok(first), Ok(last)) = (lo_s.parse::<i64>(), hi_s.parse::<i64>()) else {
            return Ok(None);
        };
        let diff = (last - first).unsigned_abs();
        let count = (diff / step as u64).saturating_add(1);
        if count > MAX_RANGE as u64 {
            return Err(format!(
                "The pattern has a range of {count} values. The limit is {MAX_RANGE}."
            ));
        }
        let padded = lo_s.starts_with('0') && lo_s.len() > 1
            || lo_s.starts_with("-0") && lo_s.len() > 2
            || hi_s.starts_with('0') && hi_s.len() > 1
            || hi_s.starts_with("-0") && hi_s.len() > 2;
        let width = lo_s.len().max(hi_s.len());
        let dir: i64 = if last >= first { 1 } else { -1 };
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count {
            let v = first + dir * (i as i64) * step;
            if !padded {
                out.push(v.to_string());
            } else if v < 0 {
                out.push(format!("-{:0>w$}", v.unsigned_abs(), w = width.saturating_sub(1)));
            } else {
                out.push(format!("{v:0>width$}"));
            }
        }
        Ok(Some(out))
    } else if let (Some(from_m), Some(to_m)) = (caps.get(3), caps.get(4)) {
        let first = from_m.as_str().chars().next().unwrap() as i64;
        let last = to_m.as_str().chars().next().unwrap() as i64;
        let diff = (last - first).unsigned_abs();
        let count = (diff / step as u64).saturating_add(1);
        if count > MAX_RANGE as u64 {
            return Err(format!(
                "The pattern has a range of {count} values. The limit is {MAX_RANGE}."
            ));
        }
        let dir: i64 = if last >= first { 1 } else { -1 };
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count {
            let code = (first + dir * (i as i64) * step) as u32;
            if let Some(c) = char::from_u32(code) {
                out.push(format!("\\{c}"));
            }
        }
        Ok(Some(out))
    } else {
        Ok(None)
    }
}

fn parse_set(text: &str, start_byte: usize) -> Option<(CharTest, usize)> {
    let bytes = text.as_bytes();
    let mut pos = start_byte + 1;
    if pos >= bytes.len() {
        return None;
    }
    let negated = bytes[pos] == b'!' || bytes[pos] == b'^';
    if negated {
        pos += 1;
    }
    let first_pos = pos;
    let mut ranges = Vec::new();
    let mut posix = Vec::new();

    while pos < bytes.len() {
        if bytes[pos] == b']' && pos > first_pos {
            return Some((
                CharTest::Set {
                    negated,
                    ranges,
                    posix,
                },
                pos,
            ));
        }
        if text[pos..].starts_with("[:") {
            if let Some(end_rel) = text[pos + 2..].find(":]") {
                let candidate = &text[pos + 2..pos + 2 + end_rel];
                if let Some(static_name) = match candidate {
                    "alnum" => Some("alnum"),
                    "alpha" => Some("alpha"),
                    "ascii" => Some("ascii"),
                    "blank" => Some("blank"),
                    "cntrl" => Some("cntrl"),
                    "digit" => Some("digit"),
                    "graph" => Some("graph"),
                    "lower" => Some("lower"),
                    "print" => Some("print"),
                    "punct" => Some("punct"),
                    "space" => Some("space"),
                    "upper" => Some("upper"),
                    "word" => Some("word"),
                    "xdigit" => Some("xdigit"),
                    _ => None,
                } {
                    posix.push(static_name);
                    pos += 2 + end_rel + 2;
                    continue;
                }
            }
        }
        let (lo, next_pos) = read_set_char(text, pos)?;
        let mut hi = lo;
        pos = next_pos;
        if pos + 1 < bytes.len() && bytes[pos] == b'-' && bytes[pos + 1] != b']' {
            let (end_c, after_end) = read_set_char(text, pos + 1)?;
            hi = end_c;
            pos = after_end;
        }
        ranges.push((lo as u32, hi as u32));
    }
    None
}

fn read_set_char(text: &str, mut pos: usize) -> Option<(char, usize)> {
    let mut ch = text[pos..].chars().next()?;
    pos += ch.len_utf8();
    if ch == '\\' && pos < text.len() {
        ch = text[pos..].chars().next()?;
        pos += ch.len_utf8();
    }
    Some((ch, pos))
}

fn matches_parts(pattern: &[Part], name: &[char]) -> Result<bool, String> {
    let size = name.len() + 1;
    let is_hidden = name.first() == Some(&'.');
    let mut work = 0usize;

    let mut spend = || -> Result<(), String> {
        work = work.saturating_add(size);
        if work > MAX_WORK {
            Err("The pattern takes too long to match. Use a simpler one.".to_string())
        } else {
            Ok(())
        }
    };

    fn follow(
        parts: &[Part],
        start: &[bool],
        name: &[char],
        is_hidden: bool,
        spend: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<Vec<bool>, String> {
        let size = name.len() + 1;
        let mut from = start.to_vec();
        for part in parts {
            spend()?;
            let mut to = vec![false; size];
            match part {
                Part::Char(test) => {
                    for i in 0..name.len() {
                        if from[i]
                            && test.matches(name[i])
                            && (test.is_literal() || !(i == 0 && is_hidden))
                        {
                            to[i + 1] = true;
                        }
                    }
                }
                Part::Star => {
                    let mut reached = false;
                    let start_i = if is_hidden { 1 } else { 0 };
                    for i in start_i..size {
                        reached = reached || from[i];
                        if reached {
                            to[i] = true;
                        }
                    }
                }
                Part::Group { kind, options } => {
                    if *kind == '!' {
                        let start_i = if is_hidden { 1 } else { 0 };
                        for i in start_i..size {
                            if !from[i] {
                                continue;
                            }
                            let mut one = vec![false; size];
                            one[i] = true;
                            let excluded = any_opt(options, &one, name, is_hidden, spend)?;
                            for end in i..size {
                                if !excluded[end] {
                                    to[end] = true;
                                }
                            }
                        }
                    } else {
                        if *kind == '?' || *kind == '*' {
                            to.copy_from_slice(&from);
                        }
                        let mut next = from;
                        loop {
                            let found = any_opt(options, &next, name, is_hidden, spend)?;
                            let mut newly = vec![false; size];
                            let mut any_new = false;
                            for i in 0..size {
                                if found[i] && !to[i] {
                                    to[i] = true;
                                    newly[i] = true;
                                    any_new = true;
                                }
                            }
                            if !(*kind == '*' || *kind == '+') || !any_new {
                                break;
                            }
                            next = newly;
                        }
                    }
                }
            }
            from = to;
        }
        Ok(from)
    }

    fn any_opt(
        options: &[Vec<Part>],
        from: &[bool],
        name: &[char],
        is_hidden: bool,
        spend: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<Vec<bool>, String> {
        let size = name.len() + 1;
        let mut to = vec![false; size];
        for opt in options {
            let res = follow(opt, from, name, is_hidden, spend)?;
            for i in 0..size {
                if res[i] {
                    to[i] = true;
                }
            }
        }
        Ok(to)
    }

    let mut start = vec![false; size];
    start[0] = true;
    let end = follow(pattern, &start, name, is_hidden, &mut spend)?;
    Ok(end[name.len()])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_basic_and_bounds() {
        let m = GlobMatcher::compile("*.csv").unwrap();
        assert!(m.is_match("report.csv").unwrap());
        assert!(!m.is_match(".hidden.csv").unwrap());
        assert!(!m.is_match("report.txt").unwrap());

        let m_br = GlobMatcher::compile("file_{01..03}.{txt,csv}").unwrap();
        assert!(m_br.is_match("file_02.csv").unwrap());
        assert!(!m_br.is_match("file_04.txt").unwrap());

        let m_ext = GlobMatcher::compile("data.!(tmp)").unwrap();
        assert!(m_ext.is_match("data.csv").unwrap());
        assert!(!m_ext.is_match("data.tmp").unwrap());

        let m_neg = GlobMatcher::compile("!*.log").unwrap();
        assert!(m_neg.is_match("app.txt").unwrap());
        assert!(!m_neg.is_match("app.log").unwrap());

        let m_pos = GlobMatcher::compile("[[:digit:]]*.txt").unwrap();
        assert!(m_pos.is_match("7z.txt").unwrap());
        assert!(!m_pos.is_match("az.txt").unwrap());

        assert!(GlobMatcher::compile("{1..1500}").is_err());
        let deep = format!("{}a{}", "@(".repeat(25), ")".repeat(25));
        assert!(GlobMatcher::compile(&deep).is_err());
    }
}
