//! JavaScript's numbers: `Number(text)`, and how `JSON.stringify` writes them. Every step and the engine use this one function: a text that
//! is a number in one place must be the same number in all others.

use serde_json::Value;

use crate::input_schema::js_trim;

/// `Number(text)`, with `None` for `NaN`. An empty or blank text is 0, as in JavaScript.
pub fn js_string_to_number(text: &str) -> Option<f64> {
    let t = js_trim(text);
    if t.is_empty() {
        return Some(0.0);
    }
    match t {
        "Infinity" | "+Infinity" => return Some(f64::INFINITY),
        "-Infinity" => return Some(f64::NEG_INFINITY),
        _ => {}
    }
    if let Some(rest) = t.strip_prefix('0') {
        let bits_per_digit = match rest.as_bytes().first() {
            Some(b'x' | b'X') => 4,
            Some(b'o' | b'O') => 3,
            Some(b'b' | b'B') => 1,
            _ => 0,
        };
        if bits_per_digit > 0 {
            return power_of_two_literal(&rest[1..], bits_per_digit);
        }
    }
    // Rust also reads words such as `inf` and `nan`. Other than those, its grammar is the same.
    if !t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')) {
        return None;
    }
    t.parse().ok()
}

/// Digits after `0x`, `0o` or `0b`, of any length, rounded to the nearest double.
fn power_of_two_literal(digits: &str, bits_per_digit: u32) -> Option<f64> {
    if digits.is_empty() {
        return None;
    }
    let mut value: u128 = 0;
    let mut dropped_bits: i32 = 0;
    let mut dropped_any = false;
    for c in digits.chars() {
        let digit = c.to_digit(1 << bits_per_digit)?;
        if value >> 120 == 0 {
            value = (value << bits_per_digit) | u128::from(digit);
        } else {
            // Far more bits than a double holds: what follows only decides a tie.
            dropped_bits = dropped_bits.saturating_add(bits_per_digit as i32);
            dropped_any |= digit != 0;
        }
    }
    Some((value | u128::from(dropped_any)) as f64 * 2f64.powi(dropped_bits))
}

/// Iterative `JSON.stringify` matching JS number formatting (`ryu_js`: `5.0` -> `"5"`,
/// `1e21` -> `"1e+21"`, `1.50` -> `"1.5"`, `-0.0` -> `"0"`), preserving object key order.
pub fn json_stringify_js(v: &Value, out: &mut String) {
    enum Tok<'a> {
        Val(&'a Value),
        Lit(&'static str),
        Key(&'a str),
    }
    let mut stack = vec![Tok::Val(v)];
    while let Some(tok) = stack.pop() {
        match tok {
            Tok::Lit(s) => out.push_str(s),
            Tok::Key(k) => {
                out.push_str(&crate::hash::format_js_string(k));
                out.push(':');
            }
            Tok::Val(cur) => match cur {
                Value::Null => out.push_str("null"),
                Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
                Value::Number(n) => {
                    if let Some(f) = n.as_f64() {
                        out.push_str(&crate::hash::format_js_number(f));
                    } else {
                        out.push_str(&n.to_string());
                    }
                }
                Value::String(s) => out.push_str(&crate::hash::format_js_string(s)),
                Value::Array(arr) => {
                    out.push('[');
                    stack.push(Tok::Lit("]"));
                    for (i, item) in arr.iter().enumerate().rev() {
                        stack.push(Tok::Val(item));
                        if i > 0 {
                            stack.push(Tok::Lit(","));
                        }
                    }
                }
                Value::Object(map) => {
                    out.push('{');
                    stack.push(Tok::Lit("}"));
                    for (i, (k, val)) in map.iter().enumerate().rev() {
                        stack.push(Tok::Val(val));
                        stack.push(Tok::Key(k.as_str()));
                        if i > 0 {
                            stack.push(Tok::Lit(","));
                        }
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::js_string_to_number as n;

    #[test]
    fn reads_what_javascript_reads() {
        for (text, want) in [
            ("", 0.0), (" \u{feff}\u{a0}\n", 0.0), ("5", 5.0), ("+5", 5.0), ("5.", 5.0), (".5", 0.5), ("-.5e1", -5.0),
            ("1e400", f64::INFINITY), ("-Infinity", f64::NEG_INFINITY), ("007", 7.0), ("0x1F", 31.0), ("0B101", 5.0), ("0o17", 15.0),
            ("0xffffffffffffffffffffffffffffffffffff", 2.2300745198530623e43),
            ("0x20000000000001", 9007199254740992.0), ("0x20000000000003", 9007199254740996.0),
        ] {
            assert_eq!(n(text), Some(want), "{text:?}");
        }
        let long = format!("0x{}", "f".repeat(300));
        assert_eq!(n(&long), Some(f64::INFINITY));
    }

    #[test]
    fn refuses_what_javascript_refuses() {
        for text in ["abc", "5px", "inf", "nan", "NaN", "infinity", "INFINITY", "0x", "0x+5", "+0x5", "-0x5", "0b2", "0o8", "1_000", "1,5", ".", "e5", "1e", "--1", "5\u{85}", "٣"] {
            assert_eq!(n(text), None, "{text:?}");
        }
    }
}

/// `parseFloat`: the number at the start of the text, or NaN.
pub fn js_parse_float(text: &str) -> f64 {
    let text = text.trim_start_matches(crate::input_schema::is_js_whitespace);
    let bytes = text.as_bytes();
    let digits = |from: usize| bytes[from..].iter().take_while(|b| b.is_ascii_digit()).count();
    let mut at = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    if text[at..].starts_with("Infinity") {
        return if bytes[0] == b'-' { f64::NEG_INFINITY } else { f64::INFINITY };
    }
    let whole = digits(at);
    at += whole;
    let mut part = 0;
    if bytes.get(at) == Some(&b'.') {
        part = digits(at + 1);
        if whole + part > 0 {
            at += 1 + part;
        }
    }
    if whole + part == 0 {
        return f64::NAN;
    }
    if matches!(bytes.get(at), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(bytes.get(at + 1), Some(b'+' | b'-')));
        let exponent = digits((at + 1 + sign).min(bytes.len()));
        if exponent > 0 {
            at += 1 + sign + exponent;
        }
    }
    text[..at].parse().unwrap_or(f64::NAN)
}

/// `parseInt(text, 10)`: the whole number at the start of the text, or NaN.
pub fn js_parse_int(text: &str) -> f64 {
    let text = text.trim_start_matches(crate::input_schema::is_js_whitespace);
    let sign = usize::from(text.starts_with(['+', '-']));
    let digits = text[sign..].bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 { f64::NAN } else { text[..sign + digits].parse().unwrap_or(f64::NAN) }
}

/// Compact JSON as `JSON.stringify(value, null, 2)` writes it.
pub fn indent_json(compact: &str) -> String {
    let mut out = String::with_capacity(compact.len() * 2);
    let mut depth = 0usize;
    let mut in_text = false;
    let mut chars = compact.chars().peekable();
    let new_line = |out: &mut String, depth: usize| {
        out.push('\n');
        out.extend(std::iter::repeat_n("  ", depth));
    };
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_text = !in_text;
                out.push(c);
            }
            '\\' => {
                out.push(c);
                out.extend(chars.next());
            }
            _ if in_text => out.push(c),
            '{' | '[' => {
                out.push(c);
                if let Some(end) = chars.next_if(|next| matches!(next, '}' | ']')) {
                    out.push(end);
                } else {
                    depth += 1;
                    new_line(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                new_line(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(c);
                new_line(&mut out, depth);
            }
            ':' => out.push_str(": "),
            _ => out.push(c),
        }
    }
    out
}

/// A key that JavaScript puts first in an object, in the order of its number.
pub(crate) fn parse_js_array_index(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v: u64 = s.parse().ok()?;
    if v < 4_294_967_295 {
        Some(v as u32)
    } else {
        None
    }
}

/// `Object.entries`: keys that are list positions first, the others as they were added.
pub fn js_entries(map: &serde_json::Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_by_key(|(key, _)| parse_js_array_index(key).map_or(u64::MAX, u64::from));
    entries
}

/// `String(value)`.
pub fn js_string(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.as_f64().map_or_else(|| n.to_string(), crate::hash::format_js_number),
        Value::String(text) => text.clone(),
        Value::Array(list) => {
            let parts: Vec<String> = list.iter().map(|v| if v.is_null() { String::new() } else { js_string(v) }).collect();
            parts.join(",")
        }
        Value::Object(_) => "[object Object]".into(),
    }
}
