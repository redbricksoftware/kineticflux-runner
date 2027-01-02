//! Port of nodemailer's `addressparser/parser.js` and `MimeNode` address
//! normalization, RFC 2047 name encoding, header formatting, and envelope building.
//!
//! Keeps `lettre` strictly as the MIME/body builder receiving finished header values
//! and already-deduplicated envelope addresses so SMTP parity matches `nodemailer`.

use std::collections::HashSet;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use unicode_normalization::UnicodeNormalization;

// Token kinds matching nodemailer `addressparser/parser.js`.
const TOK_ATOM: u16 = 1;
const TOK_QUOTED: u16 = 2;
const TOK_LITERAL: u16 = 3;
const TOK_ODD: u16 = 4;
const TOK_BAD: u16 = 5;

const GAP_WSP: u8 = 1;
const GAP_COMMENT: u8 = 2;
const GAP_HARD: u8 = 4;

const AT: u16 = b'@' as u16;
const DOT: u16 = b'.' as u16;
const LT: u16 = b'<' as u16;
const GT: u16 = b'>' as u16;
const COMMA: u16 = b',' as u16;
const COLON: u16 = b':' as u16;
const SEMICOLON: u16 = b';' as u16;

fn is_special(c: char) -> bool {
    matches!(
        c,
        '(' | ')' | '<' | '>' | '[' | ']' | ':' | ';' | '@' | '\\' | ',' | '.' | '"'
    )
}

fn is_odd_char(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c as u32,
            0x0080..=0x009f
                | 0x200b
                | 0x200e
                | 0x200f
                | 0x202a..=0x202e
                | 0x2060
                | 0x2066..=0x2069
                | 0xfeff
        )
}

fn is_literal_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-')
}

fn is_default_ignorable(c: char) -> bool {
    matches!(
        c as u32,
        0x00ad
            | 0x034f
            | 0x061c
            | 0x115f..=0x1160
            | 0x17b4..=0x17b5
            | 0x180b..=0x180f
            | 0x200b..=0x200f
            | 0x202a..=0x202e
            | 0x2060..=0x206f
            | 0x3164
            | 0xfe00..=0xfe0f
            | 0xfeff
            | 0xffa0
            | 0xfff0..=0xfff8
            | 0xe0000..=0xe0fff
    )
}

fn is_dot_atom(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    let mut prev_dot = true;
    for c in text.chars() {
        let cp = c as u32;
        if cp <= 0x20 || cp == 0x7f || is_odd_char(c) {
            return false;
        }
        if c == '.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else if is_special(c) {
            return false;
        } else {
            prev_dot = false;
        }
    }
    !prev_dot
}

fn is_plain_address(addr: &str) -> bool {
    // Matches MimeNode PLAIN_ADDRESS: safe to emit without angle brackets in headers.
    !addr.is_empty()
        && !addr.chars().any(|c| {
            let cp = c as u32;
            cp <= 0x20 || cp == 0x7f || matches!(c, '"' | '(' | ')' | ',' | ':' | ';' | '<' | '>' | '[' | '\\' | ']')
        })
        && addr.matches('@').count() == 1
        && addr.split('@').all(|p| !p.is_empty())
}

pub fn quote_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedAddress {
    Mailbox { name: String, address: String },
    Group { name: String, group: Vec<ParsedAddress> },
}

#[derive(Debug, Clone)]
struct Token {
    kind: u16,
    start: usize,
    end: usize,
    gap: u8,
}

struct Tokens<'a> {
    s: &'a str,
    list: Vec<Token>,
    /// (token index comment sits in front of, byte start, byte end)
    comments: Vec<(usize, usize, usize)>,
}

impl<'a> Tokens<'a> {
    fn kind(&self, i: usize) -> u16 {
        self.list.get(i).map_or(0, |t| t.kind)
    }
    fn start(&self, i: usize) -> usize {
        self.list[i].start
    }
    fn end(&self, i: usize) -> usize {
        self.list[i].end
    }
    fn gap(&self, i: usize) -> u8 {
        self.list.get(i).map_or(0, |t| t.gap)
    }
    fn text(&self, i: usize) -> &'a str {
        &self.s[self.list[i].start..self.list[i].end]
    }
}

fn fold_length(bytes: &[u8], i: usize) -> usize {
    if bytes.get(i) == Some(&b'\r') && bytes.get(i + 1) != Some(&b'\n') {
        return 0;
    }
    let next = if bytes.get(i) == Some(&b'\r') { i + 2 } else { i + 1 };
    match bytes.get(next) {
        Some(b' ') | Some(b'\t') => next - i,
        _ => 0,
    }
}

fn skip_delimited(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let quoted = bytes[start] == b'"';
    let mut depth = 1usize;
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 1;
            if i < bytes.len() {
                let ch = s[i..].chars().next().unwrap();
                i += ch.len_utf8();
            }
            continue;
        } else if if quoted { b == b'"' } else { b == b')' } {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        } else if !quoted && b == b'(' {
            depth += 1;
        }
        i += 1;
    }
    None
}

fn skip_literal(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let skip_ws = |mut at: usize| {
        while at < bytes.len() && (bytes[at] == b' ' || bytes[at] == b'\t') {
            at += 1;
        }
        at
    };
    let from = skip_ws(start + 1);
    let mut to = from;
    while to < bytes.len() && is_literal_char(bytes[to] as char) {
        to += 1;
    }
    let close = skip_ws(to);
    if to > from && bytes.get(close) == Some(&b']') {
        Some(close + 1)
    } else {
        None
    }
}

fn has_hard_break(s: &str, from: usize, to: usize) -> bool {
    let bytes = s.as_bytes();
    let mut i = from;
    while i < to {
        let b = bytes[i];
        if b == b'\r' || b == b'\n' {
            let fold = fold_length(bytes, i);
            if fold == 0 {
                return true;
            }
            i += fold;
        } else if (b < 0x20 && b != b'\t') || b == 0x7f {
            return true;
        } else {
            i += 1;
        }
    }
    false
}

fn tokenize(s: &str) -> Tokens<'_> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut tokens = Tokens {
        s,
        list: Vec::new(),
        comments: Vec::new(),
    };
    let mut gap: u8 = 0;
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if b == b' ' || b == b'\t' {
            gap |= GAP_WSP;
            i += 1;
        } else if b == b'\r' || b == b'\n' {
            let fold = fold_length(bytes, i);
            if fold > 0 {
                gap |= GAP_WSP;
                i += fold;
            } else {
                gap |= GAP_WSP | GAP_HARD;
                i += 1;
            }
        } else if b < 0x20 || b == 0x7f {
            gap |= GAP_HARD;
            i += 1;
        } else if b == b'(' {
            match skip_delimited(s, i) {
                None => {
                    tokens.list.push(Token { kind: TOK_BAD, start: i, end: len, gap });
                    gap = 0;
                    i = len;
                }
                Some(end) => {
                    tokens.comments.push((tokens.list.len(), i, end));
                    gap |= if has_hard_break(s, i, end) {
                        GAP_COMMENT | GAP_HARD
                    } else {
                        GAP_COMMENT
                    };
                    i = end;
                }
            }
        } else if b == b'"' {
            match skip_delimited(s, i) {
                None => {
                    tokens.list.push(Token { kind: TOK_BAD, start: i, end: len, gap });
                    gap = 0;
                    i = len;
                }
                Some(end) => {
                    tokens.list.push(Token { kind: TOK_QUOTED, start: i, end, gap });
                    gap = 0;
                    i = end;
                }
            }
        } else if b == b'[' && tokens.list.last().is_some_and(|t| t.kind == AT) {
            match skip_literal(s, i) {
                None => {
                    tokens.list.push(Token { kind: b as u16, start: i, end: i + 1, gap });
                    gap = 0;
                    i += 1;
                }
                Some(end) => {
                    tokens.list.push(Token { kind: TOK_LITERAL, start: i, end, gap });
                    gap = 0;
                    i = end;
                }
            }
        } else if b < 0x80 && is_special(b as char) {
            tokens.list.push(Token { kind: b as u16, start: i, end: i + 1, gap });
            gap = 0;
            i += 1;
        } else {
            let ch = s[i..].chars().next().unwrap();
            let odd = !ch.is_ascii() && is_odd_char(ch);
            let mut end = i + ch.len_utf8();
            while end < len {
                let nb = bytes[end];
                if nb <= 0x20 || nb == 0x7f || (nb < 0x80 && is_special(nb as char)) {
                    break;
                }
                let nch = s[end..].chars().next().unwrap();
                let nodd = !nch.is_ascii() && is_odd_char(nch);
                if nodd != odd {
                    break;
                }
                end += nch.len_utf8();
            }
            tokens.list.push(Token {
                kind: if odd { TOK_ODD } else { TOK_ATOM },
                start: i,
                end,
                gap,
            });
            gap = 0;
            i = end;
        }
    }
    tokens
}

fn unquote(text: &str) -> String {
    if text.len() < 2 {
        return String::new();
    }
    let inner = &text[1..text.len() - 1];
    let mut unesc = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                unesc.push(next);
            }
        } else {
            unesc.push(c);
        }
    }
    // Remove CRLF/LF followed by space/tab, replace remaining CR/LF runs with single space,
    // strip control chars [\x00-\x08\x0b-\x1f\x7f].
    let mut out = String::with_capacity(unesc.len());
    let ub = unesc.as_bytes();
    let mut i = 0;
    while i < ub.len() {
        if ub[i] == b'\r' || ub[i] == b'\n' {
            let mut j = i;
            if ub[j] == b'\r' && ub.get(j + 1) == Some(&b'\n') {
                j += 2;
            } else {
                j += 1;
            }
            if matches!(ub.get(j), Some(b' ') | Some(b'\t')) {
                i = j;
                continue;
            }
            while j < ub.len() && (ub[j] == b'\r' || ub[j] == b'\n') {
                j += 1;
            }
            out.push(' ');
            i = j;
            continue;
        }
        let ch = unesc[i..].chars().next().unwrap();
        let cp = ch as u32;
        if cp <= 0x08 || (0x0b..=0x1f).contains(&cp) || cp == 0x7f {
            i += ch.len_utf8();
            continue;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn collapse(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_ws = false;
    for c in text.chars() {
        let cp = c as u32;
        if cp <= 0x08 || (0x0e..=0x1f).contains(&cp) || cp == 0x7f {
            continue;
        }
        if c.is_whitespace() {
            if !in_ws && !out.is_empty() {
                out.push(' ');
            }
            in_ws = true;
        } else {
            out.push(c);
            in_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn collapse_ws_in_name_part(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_ws = false;
    for c in text.chars() {
        if c.is_whitespace() {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(c);
            in_ws = false;
        }
    }
    out
}

/// Port of `changesWhenMapped` from nodemailer `addressparser/parser.js:208-221`.
fn changes_when_mapped(local: &str, domain: &str) -> bool {
    let has_non_ascii = !local.is_ascii() || !domain.is_ascii();
    if !has_non_ascii {
        return false;
    }
    let mut delimiters = String::new();
    for c in local.chars().chain(domain.chars()) {
        if !c.is_ascii() {
            for m in c.nfkc() {
                delimiters.push(m);
            }
        }
    }
    if delimiters
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '(' | ')' | ',' | ':' | ';' | '<' | '>' | '@' | '[' | '\\' | ']'))
    {
        return true;
    }
    let mut mapped_domain = String::new();
    for c in domain.chars() {
        if !c.is_ascii() {
            for m in c.nfkc() {
                if is_default_ignorable(m) {
                    continue;
                }
                if m == '\u{3002}' {
                    mapped_domain.push('.');
                } else {
                    mapped_domain.push(m);
                }
            }
        } else {
            mapped_domain.push(c);
        }
    }
    mapped_domain.starts_with('.') || mapped_domain.ends_with('.') || mapped_domain.contains("..")
}

struct AddrSpec {
    next: usize,
    local: String,
    domain: String,
    compact: bool,
    tolerated: bool,
}

struct ContentRead {
    address: String,
    lead_from: usize,
    lead_to: usize,
}

struct Brackets {
    name_to: usize,
    start: usize,
    close: usize,
    next: usize,
}

struct Parser<'a> {
    tokens: Tokens<'a>,
    comment_at: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            tokens: tokenize(s),
            comment_at: 0,
        }
    }

    fn gap_within(&self, i: usize, to: usize) -> u8 {
        if i < to { self.tokens.gap(i) } else { 0 }
    }

    fn local_part(&self, mut i: usize, to: usize) -> Option<(usize, String, u8, bool)> {
        let t = &self.tokens;
        let mut words: Vec<String> = Vec::new();
        let mut gaps: u8 = 0;
        let mut quoted = false;
        let mut doubled_dots = false;
        loop {
            let kind = if i < to { t.kind(i) } else { 0 };
            if kind == TOK_ATOM || kind == TOK_QUOTED {
                if kind == TOK_QUOTED && has_hard_break(t.s, t.start(i), t.end(i)) {
                    return None;
                }
                quoted |= kind == TOK_QUOTED;
                words.push(if kind == TOK_QUOTED {
                    unquote(t.text(i))
                } else {
                    t.text(i).to_string()
                });
                i += 1;
                gaps |= self.gap_within(i, to);
            } else if !words.is_empty() && (kind == DOT || kind == AT) {
                words.push(String::new());
                doubled_dots = true;
            } else {
                return None;
            }
            let sep = if i < to { t.kind(i) } else { 0 };
            if (sep != DOT && sep != AT) || (doubled_dots && quoted) {
                return None;
            }
            i += 1;
            gaps |= self.gap_within(i, to);
            if sep == AT {
                let local = words.join(".");
                let text = if doubled_dots || is_dot_atom(&local) {
                    local
                } else {
                    quote_string(&local)
                };
                return Some((i, text, gaps, doubled_dots));
            }
        }
    }

    fn domain(&self, mut i: usize, to: usize) -> Option<(usize, String, u8, bool)> {
        let t = &self.tokens;
        if i < to && t.kind(i) == TOK_LITERAL {
            let cleaned: String = t.text(i).chars().filter(|&c| c != ' ' && c != '\t').collect();
            return Some((i + 1, cleaned, 0, false));
        }
        let mut text = String::new();
        let mut gaps: u8 = 0;
        while i < to && t.kind(i) == TOK_ATOM {
            text.push_str(t.text(i));
            i += 1;
            if i >= to || t.kind(i) != DOT {
                return Some((i, text, gaps, false));
            }
            gaps |= t.gap(i);
            if i + 1 == to && t.gap(i) == 0 {
                return Some((to, text, gaps, true));
            }
            text.push('.');
            i += 1;
            gaps |= self.gap_within(i, to);
        }
        None
    }

    fn addr_spec(&self, from: usize, to: usize) -> Option<AddrSpec> {
        let (lnext, local, lgaps, ltol) = self.local_part(from, to)?;
        let (dnext, domain, dgaps, dtol) = self.domain(lnext, to)?;
        let gaps = lgaps | dgaps;
        let tolerated = ltol || dtol;
        if (gaps & GAP_HARD) != 0 || (tolerated && (gaps != 0 || local.starts_with('"'))) {
            return None;
        }
        Some(AddrSpec {
            next: dnext,
            local,
            domain,
            compact: gaps == 0,
            tolerated,
        })
    }

    fn trim(&self, mut from: usize, mut to: usize) -> (usize, usize) {
        while from < to && self.tokens.kind(from) == TOK_ODD {
            from += 1;
        }
        while to > from && self.tokens.kind(to - 1) == TOK_ODD {
            to -= 1;
        }
        (from, to)
    }

    fn whole(&self, from: usize, to: usize) -> Option<AddrSpec> {
        let spec = self.addr_spec(from, to)?;
        if spec.next == to && !changes_when_mapped(&spec.local, &spec.domain) {
            Some(spec)
        } else {
            None
        }
    }

    fn last_word_with_at(&self, from: usize, to: usize) -> Option<usize> {
        let t = &self.tokens;
        if to <= from {
            return None;
        }
        let mut start = to;
        loop {
            start -= 1;
            if t.kind(start) == AT {
                break;
            }
            if start == from {
                return None;
            }
        }
        while start > from
            && t.gap(start) == 0
            && matches!(t.kind(start - 1), TOK_ATOM | TOK_QUOTED | DOT)
        {
            start -= 1;
        }
        let parted = start > from && (t.gap(start) & GAP_WSP) != 0 && (t.gap(start) & GAP_HARD) == 0;
        if parted && matches!(t.kind(start - 1), TOK_ATOM | TOK_QUOTED | TOK_LITERAL) {
            Some(start)
        } else {
            None
        }
    }

    fn names_domain(&self, from: usize, to: usize) -> bool {
        (from..to).any(|i| self.tokens.kind(i) == AT && i + 1 < to)
    }

    fn only_closers(&self, mut from: usize, to: usize) -> bool {
        while from < to && self.tokens.kind(from) == GT {
            from += 1;
        }
        from == to
    }

    fn only_repeats(&self, mut from: usize, to: usize, spec: &AddrSpec) -> bool {
        while from < to {
            let Some(again) = self.addr_spec(from, to) else {
                return false;
            };
            if !again.compact || again.local != spec.local || again.domain != spec.domain {
                return false;
            }
            from = again.next;
        }
        true
    }

    fn content(&self, first: usize, end: usize) -> Option<ContentRead> {
        let (from, to) = self.trim(first, end);
        if let Some(spec) = self.whole(from, to) {
            return Some(ContentRead {
                address: format!("{}@{}", spec.local, spec.domain),
                lead_from: from,
                lead_to: from,
            });
        }
        let start = self.last_word_with_at(from, to)?;
        let last = self.whole(start, to)?;
        if !last.compact || last.tolerated {
            return None;
        }
        let address = format!("{}@{}", last.local, last.domain);
        if !self.names_domain(from, start) {
            return Some(ContentRead {
                address,
                lead_from: from,
                lead_to: start,
            });
        }
        if self.only_repeats(from, start, &last) {
            Some(ContentRead {
                address,
                lead_from: start,
                lead_to: start,
            })
        } else {
            None
        }
    }

    fn route(&self, i: usize) -> usize {
        let t = &self.tokens;
        let mut at = i;
        let mut seen = false;
        loop {
            let k = t.kind(at);
            if k == COMMA {
                at += 1;
            } else if k == AT {
                seen = true;
                at += 1;
                if t.kind(at) == TOK_LITERAL {
                    at += 1;
                } else {
                    while t.kind(at) == TOK_ATOM {
                        at += 1;
                        if t.kind(at) != DOT {
                            break;
                        }
                        at += 1;
                    }
                }
            } else {
                return if seen && k == COLON { at + 1 } else { i };
            }
        }
    }

    fn name(&self, from: usize, to: usize, brackets: bool) -> String {
        let t = &self.tokens;
        let mut out = String::new();
        for i in from..to {
            if i > from && (t.gap(i) & (GAP_WSP | GAP_COMMENT)) != 0 {
                out.push(' ');
            }
            let k = t.kind(i);
            if brackets || (k != LT && k != GT) {
                if k == TOK_QUOTED {
                    out.push_str(&unquote(t.text(i)));
                } else {
                    out.push_str(&collapse_ws_in_name_part(t.text(i)));
                }
            }
        }
        out.trim().to_string()
    }

    fn comments(&mut self, to: usize) -> String {
        let mut found = Vec::new();
        while self.comment_at < self.tokens.comments.len()
            && self.tokens.comments[self.comment_at].0 <= to
        {
            let (_, s, e) = self.tokens.comments[self.comment_at];
            let c = collapse(&unquote(&self.tokens.s[s..e]));
            if !c.is_empty() {
                found.push(c);
            }
            self.comment_at += 1;
        }
        found.join(" ")
    }

    fn source(&self, from: usize, to: usize) -> &'a str {
        let t = &self.tokens;
        let start = if from > 0 { t.end(from - 1) } else { 0 };
        let end = if to < t.list.len() { t.start(to) } else { t.s.len() };
        &t.s[start..end]
    }

    fn refuse(&self, from: usize, to: usize, comment: &str) -> ParsedAddress {
        let raw = self.source(from, to);
        if from < to && raw.contains('@') {
            return ParsedAddress::Mailbox {
                name: collapse(raw),
                address: String::new(),
            };
        }
        let n = self.name(from, to, false);
        ParsedAddress::Mailbox {
            name: if !n.is_empty() { n } else { comment.to_string() },
            address: String::new(),
        }
    }

    fn brackets(&self, from: usize, to: usize) -> Option<Brackets> {
        let t = &self.tokens;
        if to <= from {
            return None;
        }
        let mut open = to;
        loop {
            open -= 1;
            if t.kind(open) == LT {
                break;
            }
            if open == from {
                return None;
            }
        }
        let mut name_to = open;
        while name_to > from && t.kind(name_to - 1) == LT {
            name_to -= 1;
        }
        let start = self.route(open + 1);
        let mut close = start;
        while close < to && t.kind(close) != GT {
            close += 1;
        }
        let mut next = close;
        while next < to && (t.kind(next) == GT || t.kind(next) == TOK_ODD) {
            next += 1;
        }
        Some(Brackets { name_to, start, close, next })
    }

    fn bracketed(&self, b: &Brackets, from: usize, to: usize) -> Option<ContentRead> {
        if b.next < to || (b.close == to && to != self.tokens.list.len()) {
            return None;
        }
        let read = self.content(b.start, b.close)?;
        if !self.names_domain(from, b.name_to) {
            return Some(read);
        }
        let named = self.content(from, b.name_to).map(|r| r.address)?;
        if named == read.address || named == format!("'{}'", read.address) {
            Some(read)
        } else {
            None
        }
    }

    fn entry(&self, from: usize, to: usize, comment: &str) -> ParsedAddress {
        if from < to && self.tokens.kind(to - 1) == TOK_BAD {
            return self.refuse(from, to, comment);
        }
        let brackets = self.brackets(from, to);
        let read = match &brackets {
            Some(b) => self.bracketed(b, from, to),
            None => self.content(from, to),
        };
        let Some(read) = read else {
            return self.refuse(from, to, comment);
        };
        let mut words = Vec::new();
        if let Some(b) = &brackets {
            let n1 = self.name(from, b.name_to, true);
            if !n1.is_empty() {
                words.push(n1);
            }
        }
        let n2 = self.name(read.lead_from, read.lead_to, true);
        if !n2.is_empty() {
            words.push(n2);
        }
        let mut name = words.join(" ");
        if name.is_empty() {
            name = comment.to_string();
        }
        if name == read.address {
            name.clear();
        }
        ParsedAddress::Mailbox {
            name,
            address: read.address,
        }
    }

    fn list(mut self) -> Vec<ParsedAddress> {
        let count = self.tokens.list.len();
        let mut result: Vec<ParsedAddress> = Vec::new();
        let mut in_group = false;
        let mut from = 0usize;
        let mut phrase = true;
        let mut after_group = false;
        let mut fragments: Vec<String> = Vec::new();

        let mut i = 0usize;
        while i <= count {
            let kind = self.tokens.kind(i);
            if i < count {
                if kind == LT {
                    phrase = false;
                    let r = self.route(i + 1);
                    i = r; // next iteration will start at r (matches JS `i = route(i+1) - 1; continue;` + `i++`)
                    continue;
                } else if kind != COMMA && kind != SEMICOLON && (kind != COLON || !phrase) {
                    phrase = phrase && kind != AT;
                    i += 1;
                    continue;
                }
            }

            let comment = self.comments(i);
            if kind == COLON {
                fragments.clear();
                if !in_group {
                    let gname = self.name(from, i, true);
                    result.push(ParsedAddress::Group {
                        name: if !gname.is_empty() { gname } else { comment },
                        group: Vec::new(),
                    });
                    in_group = true;
                }
                after_group = false;
            } else if i > from && !result.is_empty() && self.only_closers(from, i) {
                fragments.clear();
            } else if i > from || (!comment.is_empty() && !after_group) {
                let mut entry = self.entry(from, i, &comment);
                let target = if in_group {
                    match result.last_mut() {
                        Some(ParsedAddress::Group { group, .. }) => group,
                        _ => &mut result,
                    }
                } else {
                    &mut result
                };
                if let ParsedAddress::Mailbox { name, address } = &mut entry {
                    if !address.is_empty()
                        && !name.is_empty()
                        && !fragments.is_empty()
                        && self.tokens.kind(from) != LT
                    {
                        let mut combined = fragments.clone();
                        combined.push(name.clone());
                        *name = combined.join(", ");
                        let new_len = target.len().saturating_sub(fragments.len());
                        target.truncate(new_len);
                    }
                    if !address.is_empty() || name.is_empty() || self.source(from, i).contains('@') {
                        fragments.clear();
                    } else {
                        fragments.push(name.clone());
                    }
                }
                target.push(entry);
                after_group = false;
            }
            if kind == SEMICOLON && in_group {
                in_group = false;
                fragments.clear();
                after_group = true;
            }
            from = i + 1;
            phrase = true;
            i += 1;
        }
        result
    }
}

pub fn parse_address_list(s: &str) -> Vec<ParsedAddress> {
    Parser::new(s).list()
}

/// Port of nodemailer `addressparser/parser.js:parseAddress`.
pub fn parse_address(s: &str) -> Option<(String, Option<String>)> {
    let parser = Parser::new(s);
    let count = parser.tokens.list.len();
    let bracketed = count > 2 && parser.tokens.kind(0) == LT && parser.tokens.kind(count - 1) == GT;
    let (from, to) = parser.trim(if bracketed { 1 } else { 0 }, if bracketed { count - 1 } else { count });
    if let Some(spec) = parser.whole(from, to) {
        let local = if spec.local.starts_with('"') || is_dot_atom(&spec.local) {
            spec.local
        } else {
            quote_string(&spec.local)
        };
        if local.contains('<') || local.contains('>') {
            return None;
        }
        return Some((local, Some(spec.domain)));
    }
    let bare = if from < to {
        &s[parser.tokens.start(from)..parser.tokens.end(to - 1)]
    } else {
        ""
    };
    if is_dot_atom(bare) && !changes_when_mapped(bare, "") {
        Some((bare.to_string(), None))
    } else {
        None
    }
}

fn normalize_domain(domain: &str, to_unicode: bool) -> String {
    if domain.starts_with('[') && domain.ends_with(']') {
        return domain.to_lowercase();
    }
    let ascii_res = idna::domain_to_ascii_cow(domain.as_bytes(), idna::AsciiDenyList::URL);
    if let Ok(ascii) = ascii_res {
        if !ascii.is_empty() {
            if to_unicode {
                let (uni, _err) = idna::domain_to_unicode(&ascii);
                if !uni.is_empty() {
                    return uni;
                }
            } else {
                return ascii.into_owned();
            }
        }
    }
    let lower = domain.to_lowercase();
    lower
}

/// Port of nodemailer `MimeNode._normalizeAddress`.
pub fn normalize_address(address: &str) -> Option<String> {
    let trimmed = address.trim();
    let (local, domain_opt) = parse_address(trimmed)?;
    let Some(raw_domain) = domain_opt else {
        return Some(local);
    };
    let utf8 = !local.is_ascii();
    let domain = normalize_domain(&raw_domain, utf8);
    if domain != raw_domain {
        let stable = normalize_domain(&domain, utf8) == domain;
        let combined = format!("{local}@{domain}");
        let mapped = parse_address(&combined);
        if !stable || mapped.as_ref().is_none_or(|(ml, md)| ml != &local || md.as_deref() != Some(domain.as_str())) {
            return None;
        }
    }
    Some(format!("{local}@{domain}"))
}

fn get_text_encoding(value: &str) -> char {
    let mut non_latin = 0usize;
    let mut latin = 0usize;
    for ch in value.encode_utf16() {
        if ch <= 0x08 || ch == 0x0b || ch == 0x0c || (0x0e..=0x1f).contains(&ch) || ch >= 0x80 {
            non_latin += 1;
        } else if (0x41..=0x5a).contains(&ch) || (0x61..=0x7a).contains(&ch) {
            latin += 1;
        }
    }
    if non_latin < latin { 'Q' } else { 'B' }
}

fn split_mime_encoded_string(mut s: &str, maxlen: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let maxlen = maxlen.max(12);
    while !s.is_empty() {
        let take = maxlen.min(s.len());
        let mut cur = &s[..take];
        // Back off incomplete `=X` or `=` escape at end.
        let cb = cur.as_bytes();
        if cb.last() == Some(&b'=') {
            cur = &cur[..cur.len() - 1];
        } else if cb.len() >= 2 && cb[cb.len() - 2] == b'=' && cb[cb.len() - 1].is_ascii_hexdigit() {
            cur = &cur[..cur.len() - 2];
        }
        let fallback = if !cur.is_empty() { cur } else { &s[..take] };
        while !cur.is_empty() {
            let rest = s[cur.len()..].as_bytes();
            if rest.len() >= 3
                && rest[0] == b'='
                && rest[1].is_ascii_hexdigit()
                && rest[2].is_ascii_hexdigit()
            {
                let hex_str = std::str::from_utf8(&rest[1..3]).unwrap_or("00");
                let byte_val = u8::from_str_radix(hex_str, 16).unwrap_or(0);
                if (0x80..0xc2).contains(&byte_val) && cur.len() >= 3 {
                    cur = &cur[..cur.len() - 3];
                    continue;
                }
            }
            break;
        }
        if cur.is_empty() {
            cur = fallback;
        }
        lines.push(cur.to_string());
        s = &s[cur.len()..];
    }
    lines
}

fn encode_word_rfc2047(data: &str, encoding: char, max_length: usize) -> String {
    let to_charset = "UTF-8";
    let overhead = 7 + to_charset.len(); // 12
    let mut inner_max = if max_length > overhead {
        max_length - overhead
    } else {
        max_length
    };
    if encoding == 'Q' {
        let bytes = data.as_bytes();
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for (i, &b) in bytes.iter().enumerate() {
            if b.is_ascii_alphanumeric() || matches!(b, b'!' | b'*' | b'+' | b'-' | b'/') {
                encoded.push(b as char);
            } else if b == b' ' && i + 1 < bytes.len() {
                encoded.push('_');
            } else {
                encoded.push_str(&format!("={b:02X}"));
            }
        }
        let body = if inner_max > 0 && encoded.len() > inner_max {
            split_mime_encoded_string(&encoded, inner_max)
                .join(&format!("?= =?{to_charset}?Q?"))
        } else {
            encoded
        };
        format!("=?{to_charset}?Q?{body}?=")
    } else {
        let whole_b64 = B64_STD.encode(data.as_bytes());
        if inner_max > 0 {
            inner_max = ((inner_max - (inner_max % 4)) / 4 * 3).max(3);
        }
        if inner_max > 0 && whole_b64.len() > inner_max {
            let mut parts = Vec::new();
            let mut lpart = String::new();
            for (idx, ch) in data.chars().enumerate() {
                if lpart.len() + ch.len_utf8() <= inner_max || idx == 0 {
                    lpart.push(ch);
                } else {
                    parts.push(B64_STD.encode(lpart.as_bytes()));
                    lpart.clear();
                    lpart.push(ch);
                }
            }
            if !lpart.is_empty() {
                parts.push(B64_STD.encode(lpart.as_bytes()));
            }
            let joined = parts.join(&format!("?= =?{to_charset}?B?"));
            format!("=?{to_charset}?B?{joined}?=")
        } else {
            format!("=?{to_charset}?B?{whole_b64}?=")
        }
    }
}

/// Port of nodemailer `MimeNode._encodeAddressName`.
pub fn encode_address_name(name: &str) -> String {
    if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b' ') {
        return name.to_string();
    }
    if name.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return quote_string(name);
    }
    let enc = get_text_encoding(name);
    encode_word_rfc2047(name, enc, 52)
}

fn convert_addresses(
    entries: Vec<ParsedAddress>,
    unique_list: &mut Vec<String>,
    seen: &mut HashSet<String>,
) -> String {
    let mut values = Vec::new();
    for entry in entries {
        match entry {
            ParsedAddress::Mailbox { name, address } => {
                if address.is_empty() {
                    continue;
                }
                let Some(norm) = normalize_address(&address) else {
                    continue;
                };
                if name.is_empty() {
                    if is_plain_address(&norm) {
                        values.push(norm.clone());
                    } else {
                        values.push(format!("<{norm}>"));
                    }
                } else {
                    values.push(format!("{} <{norm}>", encode_address_name(&name)));
                }
                if seen.insert(norm.clone()) {
                    unique_list.push(norm);
                }
            }
            ParsedAddress::Group { name, group } => {
                let inner = if group.is_empty() {
                    String::new()
                } else {
                    convert_addresses(group, unique_list, seen)
                        .trim()
                        .to_string()
                };
                let enc_name = encode_address_name(&name);
                let sep = if enc_name.ends_with("?=") { " " } else { "" };
                values.push(format!("{enc_name}{sep}:{inner};"));
            }
        }
    }
    values.join(", ")
}

fn collect_addresses(
    entries: &[ParsedAddress],
    list: &mut Vec<String>,
    seen: &mut HashSet<String>,
) -> Vec<String> {
    let mut refused = Vec::new();
    for entry in entries {
        match entry {
            ParsedAddress::Mailbox { name, address } => {
                if !address.is_empty() {
                    if let Some(norm) = normalize_address(address) {
                        if seen.insert(norm.clone()) {
                            list.push(norm);
                        }
                    } else if !name.is_empty() {
                        refused.push(name.clone());
                    } else {
                        refused.push(address.clone());
                    }
                } else if !name.is_empty() {
                    refused.push(name.clone());
                }
            }
            ParsedAddress::Group { group, .. } => {
                refused.extend(collect_addresses(group, list, seen));
            }
        }
    }
    refused.into_iter().filter(|t| !t.is_empty()).collect()
}

/// The refused entry that makes a sender invalid. Next to a valid address only one that was
/// meant to be an address counts, as the message would go out under the name of another author.
fn refused_sender(refused: &[String], valid: &[String]) -> Option<String> {
    if !valid.is_empty() {
        refused.iter().find(|text| text.contains('@')).cloned()
    } else {
        refused.first().cloned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSmtpAddresses {
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub from_header: String,
    pub to_header: String,
    pub cc_header: Option<String>,
    pub reply_to_header: Option<String>,
}

/// Parse, normalize, validate, and deduplicate SMTP envelope and header lines
/// using nodemailer's exact `addressparser` + `MimeNode._readEnvelope` + `checkRefusedAddresses`.
pub fn build_smtp_envelope_and_headers(
    from: &str,
    to: &str,
    cc: Option<&str>,
    bcc: Option<&str>,
    reply_to: Option<&str>,
) -> Result<PreparedSmtpAddresses, String> {
    // From
    let from_parsed = parse_address_list(from);
    let mut from_list = Vec::new();
    let from_refused = collect_addresses(&from_parsed, &mut from_list, &mut HashSet::new());
    if let Some(bad) = refused_sender(&from_refused, &from_list) {
        return Err(format!("Invalid sender {}", serde_json::to_string(&bad).unwrap_or_default()));
    }
    let mail_from = from_list
        .first()
        .cloned()
        .ok_or_else(|| "Invalid sender \"\"".to_string())?;
    let from_header = convert_addresses(from_parsed, &mut Vec::new(), &mut HashSet::new());

    // Envelope recipients: deduplicate across To, Cc, Bcc in exact order.
    let mut rcpt_to = Vec::new();
    let mut seen_rcpt = HashSet::new();
    let mut refused_rcpt = Vec::new();

    let to_parsed = parse_address_list(to);
    refused_rcpt.extend(collect_addresses(&to_parsed, &mut rcpt_to, &mut seen_rcpt));
    let to_header = convert_addresses(to_parsed, &mut Vec::new(), &mut HashSet::new());

    let cc_header = cc.map(|c| {
        let parsed = parse_address_list(c);
        refused_rcpt.extend(collect_addresses(&parsed, &mut rcpt_to, &mut seen_rcpt));
        convert_addresses(parsed, &mut Vec::new(), &mut HashSet::new())
    });

    if let Some(b) = bcc {
        let parsed = parse_address_list(b);
        refused_rcpt.extend(collect_addresses(&parsed, &mut rcpt_to, &mut seen_rcpt));
    }

    if rcpt_to.is_empty() {
        if !refused_rcpt.is_empty() {
            return Err("Can't send mail - none of the recipients is a valid address".to_string());
        }
        return Err("No recipients defined".to_string());
    }

    let reply_to_header = reply_to.map(|rt| {
        let parsed = parse_address_list(rt);
        convert_addresses(parsed, &mut Vec::new(), &mut HashSet::new())
    });

    Ok(PreparedSmtpAddresses {
        mail_from,
        rcpt_to,
        from_header,
        to_header,
        cc_header,
        reply_to_header,
    })
}
