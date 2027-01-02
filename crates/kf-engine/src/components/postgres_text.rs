//! Short values of Postgres in the text format, read as `pg-types` does in the Node runner (`postgres-date`,
//! `postgres-interval`, `textParsers.js`), which runs in UTC. The server belongs to the customer: any text may
//! come, and each gives a value.

use std::sync::OnceLock;

use regex::{Captures, Regex};

use crate::hash::format_js_number;
use crate::js_number::{js_parse_float, js_parse_int};
use crate::luxon_date::{date_of_day, day_number};

const DAY_MS: f64 = 86_400_000.0;
const LAST_MS: f64 = 8.64e15;
/// What `\s` is in JavaScript.
const SPACE: &str = r"[\t\n\x0B\f\r \u{a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}]";

/// Infinity and NaN are null in JSON.
fn number_json(n: f64) -> String {
    if n.is_finite() { format_js_number(n) } else { "null".into() }
}

pub fn int_json(text: &str) -> String {
    number_json(js_parse_int(text))
}

pub fn float_json(text: &str) -> String {
    number_json(js_parse_float(text))
}

/// `new Date(ms)` in JSON.
pub(super) fn date_json(ms: f64) -> String {
    if ms.is_nan() || ms.abs() > LAST_MS {
        return "null".into();
    }
    let ms = ms.trunc() as i64;
    let (year, month, day) = date_of_day(ms.div_euclid(DAY_MS as i64));
    let rest = ms.rem_euclid(DAY_MS as i64);
    let year = match year {
        0..=9999 => format!("{year:04}"),
        ..0 => format!("-{:06}", -year),
        _ => format!("+{year:06}"),
    };
    format!("\"{year}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z\"", rest / 3_600_000, rest / 60_000 % 60, rest / 1000 % 60, rest % 1000)
}

/// `Date.UTC`, and `setUTCFullYear` for the years that it takes as 1900 to 1999. Each part may be too large, and
/// then counts on: the 32nd is the first of the next month.
fn utc_ms(year: f64, month: i64, day: i64, time_ms: f64) -> f64 {
    if year.is_nan() || year.abs() > 400_000.0 {
        return f64::NAN;
    }
    let year = year as i64;
    let is_short = (0..100).contains(&year);
    let months = (if is_short { year + 1900 } else { year }) * 12 + month - 1;
    let days = day_number(months.div_euclid(12), months.rem_euclid(12) + 1, 1) + day - 1;
    let ms = days as f64 * DAY_MS + time_ms;
    if ms.abs() > LAST_MS {
        return f64::NAN;
    }
    if !is_short {
        return ms;
    }
    let (_, month, day) = date_of_day((ms / DAY_MS).floor() as i64);
    day_number(year, month, day) as f64 * DAY_MS + ms.rem_euclid(DAY_MS)
}

fn part(parts: &Captures<'_>, at: usize) -> Option<f64> {
    parts.get(at).and_then(|m| m.as_str().parse().ok())
}

/// Seconds from UTC of the part after the first space. None: it names no zone. NaN: a sign without hours.
fn zone_offset(text: &str) -> Option<f64> {
    static ZONE: OnceLock<Regex> = OnceLock::new();
    if text.ends_with("+00") {
        return Some(0.0);
    }
    let zone = ZONE.get_or_init(|| Regex::new("([Z+-])([0-9]{2})?:?([0-9]{2})?:?([0-9]{2})?").unwrap()).captures(text.split(' ').nth(1)?)?;
    if &zone[1] == "Z" {
        return Some(0.0);
    }
    let seconds = part(&zone, 2).unwrap_or(f64::NAN) * 3600.0 + part(&zone, 3).unwrap_or(0.0) * 60.0 + part(&zone, 4).unwrap_or(0.0);
    Some(if &zone[1] == "-" { -seconds } else { seconds })
}

/// A date, or a date with a time. Infinity and a text in another style are null.
pub fn date_text_json(text: &str) -> String {
    static FORMS: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (with_time, only_date) = FORMS.get_or_init(|| {
        (
            Regex::new(
                r"([0-9]+)-([0-9]{2})-([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?[^\n\r\u{2028}\u{2029}]*?( BC)?$",
            )
            .unwrap(),
            Regex::new("^([0-9]+)-([0-9]{2})-([0-9]{2})( BC)?$").unwrap(),
        )
    });
    let year_of = |parts: &Captures<'_>, era: usize| {
        let year = part(parts, 1).unwrap_or(f64::NAN);
        if parts.get(era).is_some() { 1.0 - year } else { year }
    };
    let whole = |parts: &Captures<'_>, at: usize| part(parts, at).unwrap_or(0.0) as i64;
    if let Some(parts) = with_time.captures(text) {
        let ms = parts.get(7).map_or(0.0, |m| (1000.0 * js_parse_float(m.as_str())).trunc());
        let time = ((whole(&parts, 4) * 60 + whole(&parts, 5)) * 60 + whole(&parts, 6)) * 1000;
        let at = utc_ms(year_of(&parts, 8), whole(&parts, 2), whole(&parts, 3), time as f64 + ms);
        return date_json(at - zone_offset(text).unwrap_or(0.0) * 1000.0);
    }
    match only_date.captures(text) {
        Some(parts) => date_json(utc_ms(year_of(&parts, 4), whole(&parts, 2), whole(&parts, 3), 0.0)),
        None => "null".into(),
    }
}

/// The two numbers between the first and the last character.
fn point_parts(text: &str) -> Option<String> {
    let inner = text.strip_prefix('(')?;
    let inner = inner.char_indices().next_back().map_or("", |(last, _)| &inner[..last]);
    let mut numbers = inner.split(',').map(float_json);
    let mut next = || numbers.next().unwrap_or_else(|| "null".into());
    Some(format!("\"x\":{},\"y\":{}", next(), next()))
}

pub fn point_json(text: &str) -> String {
    point_parts(text).map_or_else(|| "null".into(), |parts| format!("{{{parts}}}"))
}

/// Such as `<(1,2),3>`.
pub fn circle_json(text: &str) -> String {
    let mut chars = text.chars();
    let (first, second) = (chars.next(), chars.next());
    if first != Some('<') && second != Some('(') {
        return "null".into();
    }
    let rest = chars.as_str();
    let rest = rest.char_indices().next_back().map_or("", |(last, _)| &rest[..last]);
    let (center, radius) = match rest.find(')') {
        Some(end) => (&rest[..=end], rest[end + 1..].replace([',', ')'], "")),
        None => (rest, String::new()),
    };
    let point = point_parts(&format!("({center}")).unwrap_or_default();
    format!("{{{point},\"radius\":{}}}", float_json(&radius))
}

/// An interval in the style `postgres`. Of another style only the parts that look the same are read.
pub fn interval_json(text: &str) -> String {
    static FORM: OnceLock<Regex> = OnceLock::new();
    let form = FORM.get_or_init(|| {
        let unit = |name: &str| format!("(?:([+-]?[0-9]+){SPACE}+{name}s?)?");
        Regex::new(&format!(
            "^{}{SPACE}*{}{SPACE}*{}{SPACE}*(?:([+-])?([0-9]*):([0-9][0-9]):([0-9][0-9])\\.?([0-9]{{1,6}})?)?",
            unit("year"),
            unit("mon"),
            unit("day")
        ))
        .unwrap()
    });
    let Some(parts) = form.captures(text) else {
        return "{}".into();
    };
    let sign = if parts.get(4).is_some_and(|m| m.as_str() == "-") { -1.0 } else { 1.0 };
    let micros = parts.get(8).map(|m| format!("{:0<6}", m.as_str())).and_then(|digits| digits.parse::<f64>().ok());
    let values = [
        ("years", part(&parts, 1)),
        ("months", part(&parts, 2)),
        ("days", part(&parts, 3)),
        ("hours", part(&parts, 5).map(|n| n * sign)),
        ("minutes", part(&parts, 6).map(|n| n * sign)),
        ("seconds", part(&parts, 7).map(|n| n * sign)),
        ("milliseconds", micros.map(|n| n / 1000.0 * sign)),
    ];
    let fields: Vec<String> = values
        .iter()
        .filter_map(|(name, value)| value.filter(|n| *n != 0.0).map(|n| format!("\"{name}\":{}", number_json(n))))
        .collect();
    format!("{{{}}}", fields.join(","))
}
