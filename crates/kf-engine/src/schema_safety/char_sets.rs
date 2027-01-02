//! Character-set model for the check for slow patterns in JSON Schemas.
//!
//! Ported from `runner/src/components/shared/regexCharSets.ts`.
//!
//! ASCII is tracked exactly as a 128-bit bitmap. Everything above ASCII collapses
//! to one "may match some non-ASCII character" flag, so two different non-ASCII
//! atoms are conservatively treated as overlapping — a false-reject at worst.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

pub const ASCII_WORDS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CharSet {
    pub ascii: [u32; ASCII_WORDS],
    pub non_ascii: bool,
    /// Whether `ascii` is EXACTLY the real set's ASCII part, or merely a superset
    /// of it. Only complementing needs to know: complementing a superset yields a
    /// SUBSET, which would break the modelled ⊇ real invariant on the ASCII side.
    pub ascii_exact: bool,
}

pub const EMPTY_CHAR_SET: CharSet = CharSet {
    ascii: [0; ASCII_WORDS],
    non_ascii: false,
    ascii_exact: true,
};

#[inline]
fn add_code(bits: &mut [u32; ASCII_WORDS], code: u32) {
    if code < 128 {
        bits[(code >> 5) as usize] |= 1u32 << (code & 31);
    }
}

#[inline]
fn add_range(bits: &mut [u32; ASCII_WORDS], lo: u32, hi: u32) {
    if lo > hi || lo >= 128 {
        return;
    }
    let end = hi.min(127);
    for c in lo..=end {
        add_code(bits, c);
    }
}

pub fn char_set_of_code(code: u32) -> CharSet {
    let mut bits = [0u32; ASCII_WORDS];
    add_code(&mut bits, code);
    CharSet {
        ascii: bits,
        non_ascii: code >= 128,
        ascii_exact: true,
    }
}

/// "Matches anything" — the stand-in for every atom we cannot resolve statically.
/// Marked INEXACT so complementing widens rather than inverts.
pub const fn full_char_set() -> CharSet {
    CharSet {
        ascii: [0xffff_ffff; ASCII_WORDS],
        non_ascii: true,
        ascii_exact: false,
    }
}

/// Complement a set. ASCII is complemented exactly; `non_ascii` becomes
/// unconditionally true because `non_ascii` is existential ("contains at least
/// one non-ASCII character"), and the complement of an existential is not the
/// existential of the complement (`\s` matches U+00A0 and `\S` matches `é`).
pub fn negate_char_set(a: CharSet) -> CharSet {
    if !a.ascii_exact {
        return full_char_set();
    }
    let mut out = [0u32; ASCII_WORDS];
    for i in 0..ASCII_WORDS {
        out[i] = !a.ascii[i];
    }
    CharSet {
        ascii: out,
        non_ascii: true,
        ascii_exact: true,
    }
}

pub fn union_char_sets(a: CharSet, b: CharSet) -> CharSet {
    let mut out = [0u32; ASCII_WORDS];
    for i in 0..ASCII_WORDS {
        out[i] = a.ascii[i] | b.ascii[i];
    }
    CharSet {
        ascii: out,
        non_ascii: a.non_ascii || b.non_ascii,
        ascii_exact: a.ascii_exact && b.ascii_exact,
    }
}

pub fn intersect_char_sets(a: CharSet, b: CharSet) -> CharSet {
    let mut out = [0u32; ASCII_WORDS];
    for i in 0..ASCII_WORDS {
        out[i] = a.ascii[i] & b.ascii[i];
    }
    CharSet {
        ascii: out,
        non_ascii: a.non_ascii && b.non_ascii,
        ascii_exact: a.ascii_exact && b.ascii_exact,
    }
}

pub fn char_set_is_empty(a: CharSet) -> bool {
    !a.non_ascii && a.ascii.iter().all(|&w| w == 0)
}

/// The `\d`/`\w`/`\s` families and their negations; `None` for anything else.
pub fn char_set_of_escape_class(letter: char) -> Option<CharSet> {
    let mut bits = [0u32; ASCII_WORDS];
    match letter {
        'd' => {
            add_range(&mut bits, 0x30, 0x39);
            Some(CharSet {
                ascii: bits,
                non_ascii: false,
                ascii_exact: true,
            })
        }
        'w' => {
            add_range(&mut bits, 0x30, 0x39);
            add_range(&mut bits, 0x41, 0x5a);
            add_range(&mut bits, 0x61, 0x7a);
            add_code(&mut bits, 0x5f);
            Some(CharSet {
                ascii: bits,
                non_ascii: false,
                ascii_exact: true,
            })
        }
        's' => {
            for c in [0x09u32, 0x0a, 0x0b, 0x0c, 0x0d, 0x20] {
                add_code(&mut bits, c);
            }
            // U+00A0, U+2028, U+FEFF and friends are whitespace too.
            Some(CharSet {
                ascii: bits,
                non_ascii: true,
                ascii_exact: true,
            })
        }
        'D' | 'W' | 'S' => {
            let positive = char_set_of_escape_class(letter.to_ascii_lowercase())?;
            Some(negate_char_set(positive))
        }
        _ => None,
    }
}

fn char_set_of_property(source: &str) -> CharSet {
    static CACHE: OnceLock<Mutex<HashMap<String, CharSet>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(&set) = guard.get(source) {
            return set;
        }
    }
    let set = match regex::Regex::new(source) {
        Ok(re) => {
            let mut bits = [0u32; ASCII_WORDS];
            let mut buf = [0u8; 4];
            for code in 0u32..128 {
                if let Some(ch) = char::from_u32(code) {
                    if re.is_match(ch.encode_utf8(&mut buf)) {
                        add_code(&mut bits, code);
                    }
                }
            }
            CharSet {
                ascii: bits,
                non_ascii: true,
                ascii_exact: true,
            }
        }
        Err(_) => return full_char_set(),
    };
    if let Ok(mut guard) = cache.lock() {
        if guard.len() < 1_000 {
            guard.insert(source.to_string(), set);
        }
    }
    set
}

fn is_hex_slice(chars: &[char]) -> bool {
    !chars.is_empty() && chars.iter().all(|c| c.is_ascii_hexdigit())
}

/// How many `char`s the escape starting at `i` occupies.
/// Exhaustive over the JS regex escape grammar.
pub fn escape_length(pattern: &[char], i: usize) -> usize {
    let Some(&letter) = pattern.get(i + 1) else {
        return 1;
    };
    if letter == 'x' {
        return if pattern.len() >= i + 4 && is_hex_slice(&pattern[i + 2..i + 4]) {
            4
        } else {
            2
        };
    }
    if letter == 'u' {
        if pattern.get(i + 2) == Some(&'{') {
            return match pattern[i + 3..].iter().position(|&c| c == '}') {
                Some(rel) => 3 + rel + 1,
                None => 2,
            };
        }
        return if pattern.len() >= i + 6 && is_hex_slice(&pattern[i + 2..i + 6]) {
            6
        } else {
            2
        };
    }
    if letter == 'c' && pattern.get(i + 2).is_some_and(char::is_ascii_alphabetic) {
        return 3;
    }
    if letter == 'p' || letter == 'P' {
        if pattern.get(i + 2) != Some(&'{') {
            return 2;
        }
        return match pattern[i + 3..].iter().position(|&c| c == '}') {
            Some(rel) => 3 + rel + 1,
            None => 2,
        };
    }
    if letter == 'k' && pattern.get(i + 2) == Some(&'<') {
        return match pattern[i + 3..].iter().position(|&c| c == '>') {
            Some(rel) => 3 + rel + 1,
            None => 2,
        };
    }
    if letter.is_ascii_digit() {
        let mut j = i + 1;
        while j < pattern.len() && pattern[j].is_ascii_digit() {
            j += 1;
        }
        return j - i;
    }
    2.min(pattern.len().saturating_sub(i))
}

/// The characters an escape can match. TOTAL: any unmodelled form returns `full_char_set()`.
pub fn char_set_of_escape(source: &[char]) -> CharSet {
    let letter = source.get(1).copied().unwrap_or('\0');
    if let Some(cls) = char_set_of_escape_class(letter) {
        return cls;
    }
    match letter {
        'n' => return char_set_of_code(0x0a),
        'r' => return char_set_of_code(0x0d),
        't' => return char_set_of_code(0x09),
        'f' => return char_set_of_code(0x0c),
        'v' => return char_set_of_code(0x0b),
        _ => {}
    }
    // `\0` alone is NUL; `\0nn` and `\1`-`\9` are octal / backreferences.
    if letter == '0' && source.len() == 2 {
        return char_set_of_code(0);
    }
    if letter.is_ascii_digit() || letter == 'k' {
        return full_char_set();
    }
    if letter == 'x' && source.len() == 4 {
        let hex: String = source[2..4].iter().collect();
        return u32::from_str_radix(&hex, 16)
            .map(char_set_of_code)
            .unwrap_or_else(|_| full_char_set());
    }
    if letter == 'u' {
        if source.get(2) == Some(&'{') && source.last() == Some(&'}') && source.len() > 4 {
            let hex: String = source[3..source.len() - 1].iter().collect();
            return u32::from_str_radix(&hex, 16)
                .map(char_set_of_code)
                .unwrap_or_else(|_| full_char_set());
        }
        if source.len() == 6 {
            let hex: String = source[2..6].iter().collect();
            return u32::from_str_radix(&hex, 16)
                .map(char_set_of_code)
                .unwrap_or_else(|_| full_char_set());
        }
        return full_char_set();
    }
    if letter == 'c' {
        return if source.len() == 3 {
            char_set_of_code((source[2] as u32) % 32)
        } else {
            full_char_set()
        };
    }
    if letter == 'p' || letter == 'P' {
        let s: String = source.iter().collect();
        return char_set_of_property(&s);
    }
    if "^$\\.*+?()[]{}|/-".contains(letter) && source.len() >= 2 {
        return char_set_of_code(source[1] as u32);
    }
    full_char_set()
}

/// The single code point an escape denotes, or `None` when it denotes a set.
fn decoded_code_of_escape(escape: &[char]) -> Option<u32> {
    let set = char_set_of_escape(escape);
    if set.non_ascii {
        return None;
    }
    let mut found = None;
    for code in 0u32..128 {
        if (set.ascii[(code >> 5) as usize] & (1u32 << (code & 31))) != 0 {
            if found.is_some() {
                return None;
            }
            found = Some(code);
        }
    }
    found
}

/// The characters a class `[...]` can match. Empty `[]` yields empty set; `[^]` yields all.
pub fn char_set_of_class(source: &[char]) -> CharSet {
    if source.len() < 2 {
        return full_char_set();
    }
    let mut i = 1usize;
    let mut negated = false;
    if source.get(i) == Some(&'^') {
        negated = true;
        i += 1;
    }
    let end = source.len() - 1;
    let mut bits = [0u32; ASCII_WORDS];
    let mut non_ascii = false;
    let mut ascii_exact = true;

    fn read_member(
        source: &[char],
        idx: &mut usize,
        bits: &mut [u32; ASCII_WORDS],
        non_ascii: &mut bool,
        ascii_exact: &mut bool,
    ) -> Option<u32> {
        if source[*idx] == '\\' {
            let w = escape_length(source, *idx);
            let escape = &source[*idx..(*idx + w).min(source.len())];
            *idx += escape.len();
            if let Some(cls) = escape.get(1).copied().and_then(char_set_of_escape_class) {
                for k in 0..ASCII_WORDS {
                    bits[k] |= cls.ascii[k];
                }
                *non_ascii = *non_ascii || cls.non_ascii;
                *ascii_exact = *ascii_exact && cls.ascii_exact;
                return None;
            }
            let single = char_set_of_escape(escape);
            for k in 0..ASCII_WORDS {
                bits[k] |= single.ascii[k];
            }
            *non_ascii = *non_ascii || single.non_ascii;
            *ascii_exact = *ascii_exact && single.ascii_exact;
            return decoded_code_of_escape(escape);
        }
        let code = source[*idx] as u32;
        *idx += 1;
        Some(code)
    }

    while i < end {
        let Some(start_code) = read_member(source, &mut i, &mut bits, &mut non_ascii, &mut ascii_exact) else {
            continue;
        };
        if source.get(i) == Some(&'-') && i + 1 < end {
            i += 1;
            if let Some(end_code) = read_member(source, &mut i, &mut bits, &mut non_ascii, &mut ascii_exact) {
                add_range(&mut bits, start_code, end_code);
                if end_code >= 128 {
                    non_ascii = true;
                }
                continue;
            }
            add_code(&mut bits, 0x2d);
        }
        add_code(&mut bits, start_code);
        if start_code >= 128 {
            non_ascii = true;
        }
    }

    let set = CharSet {
        ascii: bits,
        non_ascii,
        ascii_exact,
    };
    if negated {
        negate_char_set(set)
    } else {
        set
    }
}
