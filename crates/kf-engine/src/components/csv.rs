//! CSV as the Node runner reads and writes it: the rules of Papa Parse 5.7.2 with the settings of `csv-parser` and
//! `csvSerializer`, kept in the same order so that the two can be compared. Positions are bytes here and UTF-16 units
//! there; only their order matters.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Number, Value};

use super::r2a_steps::to_js_json_compact;
use crate::hash::format_js_number;
use crate::input_schema::is_js_whitespace;
use crate::js_number::{js_entries, js_parse_float, parse_js_array_index};

/// `Papa.BAD_DELIMITERS`
const BAD_DELIMITERS: [&str; 4] = ["\r", "\n", "\"", "\u{feff}"];
/// For CSV and XLSX: as many cells as 100,000 rows of 100 columns.
pub const MAX_CELLS: usize = 10_000_000;

#[derive(Debug, Clone, PartialEq)]
pub struct CsvError {
    /// Counted from 0. Papa Parse counts the header for some errors and not for others. -1: not about a row.
    pub row: i64,
    pub message: String,
}

pub struct CsvFormat<'a> {
    /// Empty: find out.
    pub delimiter: &'a str,
    pub quote: &'a str,
    pub header: bool,
    pub dynamic_typing: bool,
}

pub struct ParsedCsv {
    pub rows: Vec<Value>,
    pub errors: Vec<CsvError>,
    /// There were more than `max_rows` lines.
    pub truncated: bool,
    /// There were more than `MAX_CELLS` cells. Node has no such limit, and needs gigabytes for so many.
    pub too_wide: bool,
}

fn find(text: &str, what: &str, from: usize) -> Option<usize> {
    text.get(from..).and_then(|rest| rest.find(what)).map(|at| from + at)
}

/// The first part of `text` that is at most `units` UTF-16 units long.
fn first_units(text: &str, units: usize) -> &str {
    if text.len() <= units {
        return text;
    }
    let mut left = units;
    for (at, c) in text.char_indices() {
        if c.len_utf16() > left {
            return &text[..at];
        }
        left -= c.len_utf16();
    }
    text
}

/// The line end of the text outside quotes.
fn guess_line_end(text: &str, quote: &str) -> &'static str {
    let text = first_units(text, 1024 * 1024);
    let mut rest = text;
    let mut plain = String::new();
    while let Some(start) = rest.find(quote) {
        let Some(length) = rest[start + quote.len()..].find(quote) else { break };
        plain.push_str(&rest[..start]);
        rest = &rest[start + 2 * quote.len() + length..];
    }
    plain.push_str(rest);

    let Some(first_return) = plain.find('\r') else { return "\n" };
    if plain.find('\n').is_some_and(|first| first < first_return) {
        return "\n";
    }
    let parts = plain.split('\r');
    let with_newline = parts.clone().filter(|part| part.starts_with('\n')).count();
    if with_newline * 2 >= parts.count() { "\r\n" } else { "\r" }
}

struct Lines<'a> {
    rows: Vec<Vec<Cow<'a, str>>>,
    errors: Vec<CsvError>,
    truncated: bool,
    cells: usize,
}

/// `Parser.parse`. `quote` is only looked at when it is a single UTF-16 unit, like there.
fn read_lines<'a>(text: &'a str, delimiter: &str, quote: &str, line_end: &str, max_rows: usize) -> Lines<'a> {
    let mut out = Lines { rows: Vec::new(), errors: Vec::new(), truncated: false, cells: 0 };
    if text.is_empty() {
        return out;
    }
    let delimiter = if delimiter.is_empty() || BAD_DELIMITERS.contains(&delimiter) { "," } else { delimiter };
    let quotes = quote.encode_utf16().count() == 1;
    let doubled = quote.repeat(2);
    let unquoted = |from: usize, to: usize| -> Cow<'a, str> {
        let part = &text[from..to];
        if part.contains(&doubled) { Cow::Owned(part.replace(&doubled, quote)) } else { Cow::Borrowed(part) }
    };
    // Length of what stands between a closing quote and the next mark, when that is only space.
    let space_until = |from: usize, mark: Option<usize>| match mark {
        Some(mark) if mark > from && text[from..mark].chars().all(is_js_whitespace) => mark - from,
        _ => 0,
    };

    let mut row: Vec<Cow<'a, str>> = Vec::new();
    let mut cursor = 0;
    let mut next_delimiter = find(text, delimiter, 0);
    let mut next_line_end = find(text, line_end, 0);
    'fields: loop {
        if out.cells > MAX_CELLS {
            return out;
        }
        if quotes && text[cursor..].starts_with(quote) {
            let mut search = cursor + quote.len();
            cursor = search;
            loop {
                let Some(close) = find(text, quote, search) else {
                    out.errors.push(CsvError { row: out.rows.len() as i64, message: "Quoted field unterminated".into() });
                    break 'fields;
                };
                let after = close + quote.len();
                if after == text.len() {
                    row.push(unquoted(cursor, close));
                    out.rows.push(row);
                    return out;
                }
                if text[after..].starts_with(quote) {
                    search = after + quote.len();
                    continue;
                }
                if next_delimiter.is_some_and(|at| at < after) {
                    next_delimiter = find(text, delimiter, after);
                }
                if next_line_end.is_some_and(|at| at < after) {
                    next_line_end = find(text, line_end, after);
                }
                let nearest = match (next_delimiter, next_line_end) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (delimiter, None) => delimiter,
                    (None, Some(_)) => None,
                };
                let end = after + space_until(after, nearest);
                if text[end..].starts_with(delimiter) {
                    row.push(unquoted(cursor, close));
                    out.cells += 1;
                    cursor = end + delimiter.len();
                    if next_delimiter.is_some_and(|at| at < cursor) {
                        next_delimiter = find(text, delimiter, cursor);
                    }
                    if next_line_end.is_some_and(|at| at < cursor) {
                        next_line_end = find(text, line_end, cursor);
                    }
                    continue 'fields;
                }
                let end = after + space_until(after, next_line_end);
                if text[end..].starts_with(line_end) {
                    row.push(unquoted(cursor, close));
                    cursor = end + line_end.len();
                    out.rows.push(std::mem::take(&mut row));
                    next_line_end = find(text, line_end, cursor);
                    if next_delimiter.is_some_and(|at| at < cursor) {
                        next_delimiter = find(text, delimiter, cursor);
                    }
                    if out.rows.len() >= max_rows {
                        out.truncated = true;
                        return out;
                    }
                    continue 'fields;
                }
                out.errors.push(CsvError { row: out.rows.len() as i64, message: "Trailing quote on quoted field is malformed".into() });
                search = after;
            }
        }
        if let Some(at) = next_delimiter.filter(|at| next_line_end.is_none_or(|end| *at < end)) {
            row.push(Cow::Borrowed(&text[cursor..at]));
            out.cells += 1;
            cursor = at + delimiter.len();
            next_delimiter = find(text, delimiter, cursor);
            continue;
        }
        let Some(at) = next_line_end else { break };
        row.push(Cow::Borrowed(&text[cursor..at]));
        cursor = at + line_end.len();
        out.rows.push(std::mem::take(&mut row));
        next_line_end = find(text, line_end, cursor);
        if out.rows.len() >= max_rows {
            out.truncated = true;
            return out;
        }
    }
    row.push(Cow::Borrowed(&text[cursor..]));
    out.rows.push(row);
    out
}

fn is_empty_line(row: &[Cow<'_, str>]) -> bool {
    row.len() == 1 && row[0].is_empty()
}

/// The delimiter that gives the most even lines. None: none gives two fields.
fn guess_delimiter(text: &str, line_end: &str) -> Option<&'static str> {
    let mut best: Option<(&'static str, usize, f64)> = None;
    for delimiter in [",", "\t", "|", ";", "\u{1e}", "\u{1f}"] {
        let lines = read_lines(text, delimiter, "\"", line_end, 10);
        let counts: Vec<usize> = lines.rows.iter().filter(|row| !is_empty_line(row)).map(Vec::len).collect();
        let uneven: usize = counts.windows(2).map(|pair| pair[0].abs_diff(pair[1])).sum();
        let average = counts.iter().sum::<usize>() as f64 / counts.len() as f64;
        if average > 1.99 && best.is_none_or(|(_, least, most)| uneven < least || (uneven == least && average > most)) {
            best = Some((delimiter, uneven, average));
        }
    }
    best.map(|(delimiter, ..)| delimiter)
}

/// `new Date(text)` in JSON, for the texts of `ISO_DATE`.
fn iso_date(text: &str) -> Value {
    let number = |from: usize, to: usize| text[from..to].parse::<u32>().unwrap_or(u32::MAX);
    let zone = text.rfind(['Z', '+', '-']).unwrap_or(text.len() - 1);
    let seconds = if zone > 16 { number(17, 19) } else { 0 };
    let fraction = text.get(20..zone).unwrap_or("");
    let millis: u32 = format!("{:0<3.3}", fraction).parse().unwrap_or(0);
    let (hour, minute) = (number(11, 13), number(14, 16));
    let offset = if text.ends_with('Z') {
        Some(0)
    } else {
        let (hours, minutes) = (number(zone + 1, zone + 3), number(zone + 4, zone + 6));
        let total = i64::from(hours * 60 + minutes);
        (hours < 24).then_some(if text.as_bytes()[zone] == b'-' { -total } else { total })
    };
    let midnight_after = hour == 24 && minute == 0 && seconds == 0 && millis == 0;
    let made = offset.and_then(|offset| {
        let (month, day) = (number(5, 7), number(8, 10));
        // The day of a month that is too short for it counts on into the next one.
        let first = chrono::NaiveDate::from_ymd_opt(number(0, 4) as i32, month, 1)?;
        if !(1..=31).contains(&day) || (hour > 23 && !midnight_after) {
            return None;
        }
        let local = first.and_hms_milli_opt(0, 0, 0, 0)?
            + chrono::Duration::days(i64::from(day) - 1)
            + chrono::Duration::milliseconds(i64::from(hour * 3_600_000 + minute * 60_000 + seconds * 1000 + millis));
        Some(local - chrono::Duration::minutes(offset))
    });
    made.map_or(Value::Null, |at| {
        let text = super::postgres_text::date_json(at.and_utc().timestamp_millis() as f64);
        Value::String(text.trim_matches('"').to_string())
    })
}

fn typed(text: &str) -> Value {
    static PATTERNS: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (number, date) = PATTERNS.get_or_init(|| {
        let day = r"[0-9]{4}-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]";
        let zone = r"([+-][0-2][0-9]:[0-5][0-9]|Z)";
        (
            Regex::new(r"^-?([0-9]+\.?|\.[0-9]+|[0-9]+\.[0-9]+)([eE][-+]?[0-9]+)?$").unwrap(),
            Regex::new(&format!(r"^{day}(:[0-5][0-9](\.[0-9]+)?)?{zone}$")).unwrap(),
        )
    });
    match text {
        "" => return Value::Null,
        "true" | "TRUE" => return Value::Bool(true),
        "false" | "FALSE" => return Value::Bool(false),
        _ => {}
    }
    if number.is_match(text.trim_matches(is_js_whitespace)) {
        let value = js_parse_float(text);
        if value.abs() < 9_007_199_254_740_992.0 {
            return if value.fract() == 0.0 { Value::from(value as i64) } else { Number::from_f64(value).map_or(Value::Null, Value::Number) };
        }
    }
    if date.is_match(text) { iso_date(text) } else { Value::String(text.to_string()) }
}

/// Gives every column a name of its own, and removes the mark at the start of a file.
fn name_columns(names: &mut [Cow<'_, str>]) {
    let mut used: HashSet<String> = names.iter().map(|name| name.to_string()).collect();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for name in names.iter_mut() {
        let own = name.strip_prefix('\u{feff}').unwrap_or(name).to_string();
        match counts.get_mut(&own) {
            None => {
                counts.insert(own.clone(), 1);
                *name = Cow::Owned(own.clone());
            }
            Some(count) => {
                let other = loop {
                    let other = format!("{own}_{count}");
                    *count += 1;
                    if !used.contains(&other) {
                        break other;
                    }
                };
                used.insert(other.clone());
                *name = Cow::Owned(other);
            }
        }
        used.insert(own);
    }
}

/// `Papa.parse` without empty lines. Reads at most `max_rows` lines and the header.
pub fn parse_csv(text: &str, format: &CsvFormat<'_>, max_rows: usize) -> ParsedCsv {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let line_end = guess_line_end(text, if format.quote.is_empty() { "\"" } else { format.quote });
    let guessed = if format.delimiter.is_empty() { Some(guess_delimiter(text, line_end)) } else { None };
    let delimiter = guessed.map_or(format.delimiter, |guess| guess.unwrap_or(","));
    let Lines { mut rows, mut errors, truncated, cells } = read_lines(text, delimiter, format.quote, line_end, max_rows + usize::from(format.header));
    if cells > MAX_CELLS {
        return ParsedCsv { rows: Vec::new(), errors, truncated, too_wide: true };
    }
    if guessed == Some(None) {
        errors.push(CsvError { row: -1, message: "Unable to auto-detect delimiting character; defaulted to ','".into() });
    }
    if format.header {
        // Of the first line, also when that is empty and the names are in a later one.
        if let Some(first) = rows.first_mut() {
            name_columns(first);
        }
    }
    rows.retain(|row| !is_empty_line(row));
    let value = |text: Cow<'_, str>| if format.dynamic_typing { typed(&text) } else { Value::String(text.into_owned()) };
    if !format.header {
        let rows = rows.into_iter().map(|row| Value::Array(row.into_iter().map(value).collect())).collect();
        return ParsedCsv { rows, errors, truncated, too_wide: false };
    }

    const EXTRA: &str = "__parsed_extra";
    let mut rows = rows.into_iter();
    let names: Vec<String> = rows.next().unwrap_or_default().into_iter().map(Cow::into_owned).collect();
    // JavaScript puts keys that are numbers first.
    let mut order: Vec<usize> = (0..names.len()).filter(|at| names[*at] != "__proto__" && names[*at] != EXTRA).collect();
    order.sort_by_key(|at| parse_js_array_index(&names[*at]).map_or(u64::MAX, u64::from));
    let extra_columns: Vec<usize> = (0..names.len()).filter(|at| names[*at] == EXTRA).collect();
    // The place of that list among the other keys.
    let extra_at = extra_columns.first().map(|first| order.iter().position(|at| at > first && parse_js_array_index(&names[*at]).is_none()).unwrap_or(order.len()));

    let mut made = Vec::with_capacity(rows.len());
    for (at, mut row) in rows.enumerate() {
        let count = row.len();
        if count != names.len() {
            let much = if count > names.len() { "many" } else { "few" };
            errors.push(CsvError { row: at as i64, message: format!("Too {much} fields: expected {} fields but parsed {count}", names.len()) });
        }
        let more = if count > names.len() { row.split_off(names.len()) } else { Vec::new() };
        let mut extra: Vec<Value> = extra_columns.iter().filter_map(|column| row.get_mut(*column).map(std::mem::take)).map(value).collect();
        extra.extend(more.into_iter().map(value));
        let mut object = Map::new();
        for (place, column) in order.iter().enumerate() {
            if extra_at == Some(place) && !extra.is_empty() {
                object.insert(EXTRA.into(), Value::Array(std::mem::take(&mut extra)));
            }
            if let Some(text) = row.get_mut(*column) {
                object.insert(names[*column].clone(), value(std::mem::take(text)));
            }
        }
        if !extra.is_empty() {
            object.insert(EXTRA.into(), Value::Array(extra));
        }
        made.push(Value::Object(object));
    }
    ParsedCsv { rows: made, errors, truncated, too_wide: false }
}

/// A text that a spreadsheet would take for a formula gets a `'` in front.
pub fn neutralize(text: &str) -> Cow<'_, str> {
    if text.starts_with(['=', '+', '-', '@', '\t', '\r']) { Cow::Owned(format!("'{text}")) } else { Cow::Borrowed(text) }
}

/// None: nothing is written, not even quotes.
fn cell(value: &Value) -> Option<Cow<'_, str>> {
    Some(match value {
        Value::Null => return None,
        Value::Bool(value) => Cow::Borrowed(if *value { "true" } else { "false" }),
        Value::Number(number) => Cow::Owned(number.as_f64().map_or_else(|| number.to_string(), format_js_number)),
        Value::String(text) => neutralize(text),
        nested => Cow::Owned(neutralize(&to_js_json_compact(nested)).into_owned()),
    })
}

/// `text.replace(quote, quote + quote)`, where a `$` in the new text has a meaning.
fn double_quotes(text: &str, quote: &str) -> String {
    if quote.is_empty() {
        return text.to_string();
    }
    let doubled = quote.repeat(2);
    if !quote.contains('$') {
        return text.replace(quote, &doubled);
    }
    let mut out = String::new();
    let mut done = 0;
    for (at, _) in text.match_indices(quote) {
        out.push_str(&text[done..at]);
        done = at + quote.len();
        let mut rest = doubled.as_str();
        while let Some(dollar) = rest.find('$') {
            out.push_str(&rest[..dollar]);
            let (insert, length) = match rest.as_bytes().get(dollar + 1) {
                Some(b'$') => ("$", 2),
                Some(b'&') => (quote, 2),
                Some(b'`') => (&text[..at], 2),
                Some(b'\'') => (&text[done..], 2),
                _ => ("$", 1),
            };
            out.push_str(insert);
            rest = &rest[dollar + length..];
        }
        out.push_str(rest);
    }
    out.push_str(&text[done..]);
    out
}

pub struct CsvLayout<'a> {
    pub delimiter: &'a str,
    pub quote: &'a str,
    pub header: bool,
    pub max_bytes: usize,
}

/// `toSafeCsv`: the columns of all rows in the order in which they first appear. The error says what is too large.
pub fn write_csv(data: &[Value], layout: &CsvLayout<'_>) -> Result<String, String> {
    let mut columns: Vec<&String> = Vec::new();
    let mut known: HashSet<&String> = HashSet::new();
    let mut widest = 1;
    for row in data {
        match row {
            Value::Object(map) => columns.extend(js_entries(map).into_iter().map(|(key, _)| key).filter(|key| known.insert(key))),
            Value::Array(list) => widest = widest.max(list.len()),
            _ => {}
        }
    }
    let has_objects = data.iter().any(Value::is_object);
    let count = if has_objects { columns.len() } else { widest };
    // Every cell takes a delimiter or line end.
    if data.len().saturating_mul(count) > layout.max_bytes.min(MAX_CELLS) {
        return Err(format!("{} rows of {count} columns", data.len()));
    }

    let delimiter = if BAD_DELIMITERS.iter().any(|bad| layout.delimiter.contains(bad)) { "," } else { layout.delimiter };
    let quote = layout.quote;
    let add_cell = |line: &mut String, text: &str| {
        let escaped = double_quotes(text, quote);
        let needs_quotes = BAD_DELIMITERS.iter().any(|bad| escaped.contains(bad))
            || escaped.contains(delimiter)
            || text.contains(quote)
            || escaped.starts_with(' ')
            || escaped.ends_with(' ');
        let around = if needs_quotes { quote } else { "" };
        line.push_str(around);
        line.push_str(&escaped);
        line.push_str(around);
    };
    let mut out = String::new();
    let mut first = true;
    let mut add_line = |cells: &mut dyn Iterator<Item = Option<Cow<'_, str>>>| {
        if !std::mem::take(&mut first) {
            out.push_str("\r\n");
        }
        for (at, text) in cells.enumerate() {
            if at > 0 {
                out.push_str(delimiter);
            }
            if let Some(text) = text {
                add_cell(&mut out, &text);
            }
        }
        if out.len() > layout.max_bytes { Err(format!("more than {} MB", layout.max_bytes / 1024 / 1024)) } else { Ok(()) }
    };
    if layout.header && !columns.is_empty() {
        add_line(&mut columns.iter().map(|name| Some(neutralize(name))))?;
    }
    for row in data {
        match row {
            Value::Object(map) => add_line(&mut columns.iter().map(|name| map.get(*name).and_then(cell)))?,
            Value::Array(list) if !has_objects => add_line(&mut list.iter().map(cell))?,
            // Beside objects, a list is one cell. What is missing stays empty.
            other => add_line(&mut std::iter::once(cell(other)).chain((1..columns.len()).map(|_| None)))?,
        }
    }
    Ok(out)
}
