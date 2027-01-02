//! The two kinds of path in the settings of a step: `dotPath.ts` and `limitedJsonPath.ts` of the Node runner.
//!
//! The second one is jsonpath-plus 11.3.1 without scripts. Its way to split a path has many rules that only its code
//! knows, so this is a port of `toPathArray`, `_trace`, `_walk` and `_slice`, in the same order.

use std::borrow::Cow;
use std::sync::OnceLock;

use fancy_regex::{Captures, Regex};
use serde_json::Value;

use crate::js_number::{js_entries, parse_js_array_index};
use crate::raw_json::{JsonKind, RawJson, RawJsonError, DEFAULT_MAX_DEPTH};

/// The names that no path may follow.
fn is_forbidden(segment: &str) -> bool {
    matches!(segment, "__proto__" | "constructor" | "prototype")
}

/// What `value[key]` is, when that is a property of its own: of an object, and the items and the `length` of a list.
fn own<'a>(value: &'a Value, key: &str) -> Option<Cow<'a, Value>> {
    match value {
        Value::Object(map) => map.get(key).map(Cow::Borrowed),
        Value::Array(list) if key == "length" => Some(Cow::Owned(list.len().into())),
        Value::Array(list) => list.get(parse_js_array_index(key)? as usize).map(Cow::Borrowed),
        _ => None,
    }
}

/// `a.b.0.c`. Without brackets. None: `undefined`.
pub fn dot_path<'a>(value: &'a Value, path: &str) -> Option<Cow<'a, Value>> {
    let mut current = Cow::Borrowed(value);
    for segment in path.split('.') {
        if is_forbidden(segment) {
            return None;
        }
        current = match current {
            Cow::Borrowed(value) => own(value, segment)?,
            // A `length`, which has nothing inside.
            Cow::Owned(_) => return None,
        };
    }
    Some(current)
}

/// `dot_path` on JSON that has not been read.
pub fn dot_path_raw(value: &RawJson, path: &str) -> Result<Option<RawJson>, RawJsonError> {
    let mut current = value.clone();
    for segment in path.split('.') {
        if is_forbidden(segment) {
            return Ok(None);
        }
        let next = match current.kind() {
            JsonKind::Object => current.get_field(segment)?,
            JsonKind::Array if segment == "length" => match current.array_len()? {
                Some(length) => Some(RawJson::from_string(length.to_string(), DEFAULT_MAX_DEPTH)?),
                None => None,
            },
            JsonKind::Array => match parse_js_array_index(segment) {
                Some(index) => current.get_index_raw(index as usize)?,
                None => None,
            },
            _ => None,
        };
        match next {
            Some(next) => current = next,
            None => return Ok(None),
        }
    }
    Ok(Some(current))
}

/// Parsing takes time that grows with the square of the length.
const MAX_PATH_LENGTH: usize = 2_000;
/// Values that a query may look at, see `limitedJsonPath.ts`.
const MAX_STEPS: f64 = 2_000_000.0;
const MAX_LEVELS: usize = 20_000_000;
const MAX_PASSED: usize = 64_000_000;
const NAME_CHARS_PER_STEP: f64 = 8.0;
const MOVED_PER_STEP: f64 = 2_048.0;
/// Values inside the results. Node gives the same value several times without a copy of it, Rust copies.
const MAX_COPIED: usize = 10_000_000;
/// A query goes down one level of the call stack for each part of the path and each level of the data.
const STACK_BYTES: usize = 64 * 1024 * 1024;

fn cost_of_keys(count: usize) -> usize {
    count * if count > 100 { 25 } else { 4 }
}

struct Patterns {
    types: Regex,
    scripts: Regex,
    unions: Regex,
    quoted: Regex,
    bounds: Regex,
    parents: Regex,
    ends: Regex,
    reference: Regex,
    slice: Regex,
    members: Regex,
}

fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let any = r"[^\n\r\u{2028}\u{2029}]";
        let space = r"[\t\n\x0B\x0C\r \u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]";
        let single = format!(r"'(?:\\{any}|[^'\\])*'");
        let double = format!(r#""(?:\\{any}|[^"\\])*""#);
        let name = format!("(?:{single}|{double})");
        let new = |pattern: &str| Regex::new(pattern).expect("a pattern of jsonpath-plus");
        Patterns {
            types: new(r"@[A-Za-z0-9_$\-]+\([^)]*\)"),
            scripts: new(&format!(r"[\['](\??\({any}*?\))[\]'](?!{any}\])")),
            unions: new(&format!(r"\[{space}*({name}(?:{space}*,{space}*{name})*){space}*\]")),
            quoted: new(r#"\[['"]([^'\]]*)['"]\]"#),
            bounds: new(r#"['"]?\.['"]?(?![^\[]*\])|\[['"]?"#),
            parents: new(r";?(\^+);?"),
            ends: new(r"(?:;\z|'?\]|'\z)"),
            reference: new(r"#([0-9]+)"),
            slice: new(r"\A(-?[0-9]*):(-?[0-9]*):?(-?[0-9]*)\z"),
            members: new(&format!(r#"'((?:\\{any}|[^'\\])*)'|"((?:\\{any}|[^"\\])*)""#)),
        }
    })
}

/// `String.replaceAll` with a pattern.
fn replace(text: &str, pattern: &Regex, mut with: impl FnMut(&Captures<'_, str>) -> String) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for found in pattern.captures_iter(text) {
        let found = found.map_err(|error| format!("The JSONPath could not be read: {error}"))?;
        let whole = found.get(0).expect("the whole match");
        out.push_str(&text[done..whole.start()]);
        out.push_str(&with(&found));
        done = whole.end();
    }
    out.push_str(&text[done..]);
    Ok(out)
}

/// `JSONPath.toPathArray`. None: a part that refers to a script or a union that is not there.
fn split_path(path: &str) -> Result<Vec<Option<String>>, String> {
    let p = patterns();
    let mut kept: Vec<String> = Vec::new();
    let text = replace(path, &p.types, |found| format!(";{};", &found[0]))?;
    let text = replace(&text, &p.scripts, |found| {
        kept.push(found[1].to_string());
        format!("[#{}]", kept.len() - 1)
    })?;
    let text = replace(&text, &p.unions, |found| {
        if !found[1].contains([',', '\\']) {
            return found[0].to_string();
        }
        kept.push(found[1].to_string());
        format!("[#{}]", kept.len() - 1)
    })?;
    let text = replace(&text, &p.quoted, |found| format!("['{}']", found[1].replace('.', "%@%").replace('~', "%%@@%%")))?;
    let text = replace(&text.replace('~', ";~;"), &p.bounds, |_| ";".into())?;
    let text = text.replace("%@%", ".").replace("%%@@%%", "~");
    let text = replace(&text, &p.parents, |found| format!(";{};", vec!["^"; found[1].len()].join(";")))?;
    // `;;;|;;`
    let mut joined = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find(";;") {
        joined.push_str(&rest[..at]);
        joined.push_str(";..;");
        rest = &rest[at + if rest[at..].starts_with(";;;") { 3 } else { 2 }..];
    }
    joined.push_str(rest);
    let text = replace(&joined, &p.ends, |_| String::new())?;
    let mut parts: Vec<Option<String>> = text
        .split(';')
        .map(|part| match p.reference.captures(part) {
            Ok(Some(found)) => found[1].parse::<usize>().ok().and_then(|at| kept.get(at).cloned()),
            _ => Some(part.to_string()),
        })
        .collect();
    if parts.len() > 1 && parts[0].as_deref() == Some("$") {
        parts.remove(0);
    }
    Ok(parts)
}

type Held<'a> = Cow<'a, Value>;

/// The name under which a value was found.
#[derive(Clone)]
enum Name<'a> {
    None,
    Text(Cow<'a, str>),
    Index(usize),
}

/// The next part of a path. The rest of it is a slice of the whole path.
#[derive(Clone, Copy)]
enum Part<'p> {
    End,
    Missing,
    Index(usize),
    Text(&'p str),
}

enum Found<'a, 'p> {
    Value(Held<'a>),
    /// `^`: go on with the rest from the value above.
    Parent { rest: &'p [Option<String>], level: usize },
}

enum Traced<'a, 'p> {
    One(Found<'a, 'p>),
    /// None: a hole that an empty result leaves. It is no result, and counts.
    Many(Vec<Option<Found<'a, 'p>>>),
}

impl<'a, 'p> Traced<'a, 'p> {
    fn add_to(self, list: &mut Vec<Option<Found<'a, 'p>>>) {
        match self {
            Traced::One(found) => list.push(Some(found)),
            Traced::Many(mut found) => list.append(&mut found),
        }
    }
}

struct Query<'q> {
    path: &'q str,
    steps: f64,
    levels: usize,
    passed: usize,
    parents: usize,
    has_parents: bool,
}

/// What a value is traced with, besides the path.
#[derive(Clone)]
struct At<'a> {
    name: Name<'a>,
    level: usize,
    /// The next part is a name also when it looks like something else.
    literal: bool,
    after_parent: bool,
}

fn first_part<'p>(path: &'p [Option<String>]) -> (Part<'p>, &'p [Option<String>]) {
    match path.split_first() {
        None => (Part::End, path),
        Some((None, rest)) => (Part::Missing, rest),
        Some((Some(text), rest)) => (Part::Text(text), rest),
    }
}

/// `own` for JSONPath, which also looks into texts. Half of an emoji becomes the replacement character.
fn own_of<'a>(value: &Held<'a>, key: &str) -> Option<Held<'a>> {
    match value {
        Cow::Borrowed(Value::String(text)) => own_of_text(text, key),
        Cow::Owned(Value::String(text)) => own_of_text(text, key),
        Cow::Borrowed(value) => own(value, key),
        Cow::Owned(_) => None,
    }
}

fn own_of_text(text: &str, key: &str) -> Option<Held<'static>> {
    if text.is_empty() {
        return None;
    }
    if key == "length" {
        return Some(Cow::Owned(text.encode_utf16().count().into()));
    }
    let unit = text.encode_utf16().nth(parse_js_array_index(key)? as usize)?;
    Some(Cow::Owned(String::from_utf16_lossy(&[unit]).into()))
}

impl Query<'_> {
    fn spend(&mut self, count: f64) -> Result<(), String> {
        self.steps += count;
        if self.steps > MAX_STEPS || self.levels > MAX_LEVELS || self.passed > MAX_PASSED {
            return Err(self.too_much());
        }
        Ok(())
    }

    fn too_much(&self) -> String {
        let start = String::from_utf16_lossy(&self.path.encode_utf16().take(100).collect::<Vec<_>>());
        format!("The JSONPath {start} needs too many steps on this data. The limit is about {MAX_STEPS} values. Use a more exact path.")
    }

    /// `_trace` of `limitedJsonPath.ts`: what the step costs.
    fn trace<'a, 'p>(&mut self, part: Part<'p>, rest: &'p [Option<String>], value: &Held<'a>, at: At<'a>) -> Result<Traced<'a, 'p>, String> {
        self.levels += at.level;
        let names = match part {
            Part::Text(text) if text.contains(['\'', '"']) => text.encode_utf16().count() as f64 / NAME_CHARS_PER_STEP,
            _ => 0.0,
        };
        self.spend(1.0 + names)?;
        let after_parent = at.after_parent;
        let found = self.follow(part, rest, value, at)?;
        match &found {
            Traced::One(Found::Parent { .. }) => self.parents += 1,
            Traced::Many(list) if after_parent && list.len() > 1 => {
                self.spend((list.len() - 1) as f64 * self.parents as f64 / MOVED_PER_STEP)?;
            }
            _ => {}
        }
        Ok(found)
    }

    fn children<'a>(&mut self, value: &Held<'a>) -> Result<Vec<(Name<'a>, Held<'a>)>, String> {
        // Something owned is a text or a number.
        let Cow::Borrowed(value) = value else { return Ok(Vec::new()) };
        let children: Vec<_> = match value {
            Value::Array(list) => {
                self.passed += list.len();
                self.spend(0.0)?;
                list.iter().enumerate().map(|(at, item)| (Name::Index(at), Cow::Borrowed(item))).collect()
            }
            Value::Object(map) => {
                self.passed += cost_of_keys(map.len());
                self.spend(0.0)?;
                js_entries(map).into_iter().map(|(key, item)| (Name::Text(Cow::Borrowed(key.as_str())), Cow::Borrowed(item))).collect()
            }
            _ => Vec::new(),
        };
        Ok(children)
    }

    /// `_trace` of jsonpath-plus.
    fn follow<'a, 'p>(&mut self, part: Part<'p>, rest: &'p [Option<String>], value: &Held<'a>, at: At<'a>) -> Result<Traced<'a, 'p>, String> {
        let mut list = Vec::new();
        let (next, after) = first_part(rest);
        let inside = |name: Name<'a>, literal: bool| At { name, level: at.level + 1, literal, after_parent: false };
        let same = |literal: bool| At { literal, after_parent: false, ..at.clone() };
        let text = match part {
            Part::End => return Ok(Traced::One(Found::Value(value.clone()))),
            Part::Index(index) => {
                if let Some(item) = own_of(value, &index.to_string()) {
                    self.trace(next, after, &item, inside(Name::Index(index), false))?.add_to(&mut list);
                }
                return self.with_parents(list, value, &at);
            }
            Part::Missing => {
                let Some(item) = own_of(value, "undefined") else {
                    return Err("Cannot read properties of undefined (reading 'indexOf')".into());
                };
                self.trace(next, after, &item, inside(Name::None, false))?.add_to(&mut list);
                return self.with_parents(list, value, &at);
            }
            Part::Text(text) => text,
        };
        let named = if at.literal { own_of(value, text) } else { None };
        if let Some(item) = named {
            self.trace(next, after, &item, inside(Name::Text(Cow::Owned(text.to_string())), false))?.add_to(&mut list);
        } else if text == "*" {
            for (name, item) in self.children(value)? {
                self.trace(next, after, &item, inside(name, true))?.add_to(&mut list);
            }
        } else if text == ".." {
            self.trace(next, after, value, same(false))?.add_to(&mut list);
            for (name, item) in self.children(value)? {
                if matches!(*item, Value::Null | Value::Object(_) | Value::Array(_)) {
                    self.trace(part, rest, &item, inside(name, false))?.add_to(&mut list);
                }
            }
        } else if text == "^" {
            self.has_parents = true;
            return Ok(Traced::One(Found::Parent { rest, level: at.level.saturating_sub(1) }));
        } else if text == "~" {
            return Ok(Traced::One(Found::Value(Cow::Owned(match at.name {
                Name::None => Value::Null,
                Name::Text(name) => Value::String(name.into_owned()),
                Name::Index(index) => index.into(),
            }))));
        } else if text == "$" {
            self.trace(next, after, value, At { name: Name::None, ..same(false) })?.add_to(&mut list);
        } else if let Ok(Some(slice)) = patterns().slice.captures(text) {
            if let Value::Array(items) = &**value {
                for index in slice_of(items.len(), [&slice[1], &slice[2], &slice[3]]) {
                    self.trace(Part::Index(index), rest, value, same(false))?.add_to(&mut list);
                }
            }
        } else if text.starts_with("?(") {
            return Err("Eval [?(expr)] prevented in JSONPath expression.".into());
        } else if text.starts_with('(') {
            return Err("Eval [(expr)] prevented in JSONPath expression.".into());
        } else if text.starts_with('@') {
            if is_of_type(text, value)? {
                return Ok(Traced::One(Found::Value(value.clone())));
            }
        } else if let Some((name, item)) = text.strip_prefix('`').and_then(|name| Some((name, own_of(value, name)?))) {
            self.trace(next, after, &item, inside(Name::Text(Cow::Owned(name.to_string())), true))?.add_to(&mut list);
        } else if text.starts_with(['\'', '"']) {
            for found in patterns().members.captures_iter(text) {
                let found = found.map_err(|error| format!("The JSONPath could not be read: {error}"))?;
                let name = without_escapes(found.get(1).or(found.get(2)).map_or("", |name| name.as_str()));
                if let Some(item) = own_of(value, &name) {
                    self.trace(next, after, &item, inside(Name::Text(Cow::Owned(name)), false))?.add_to(&mut list);
                }
            }
        } else if text.contains(',') {
            for name in text.split(',') {
                self.trace(Part::Text(name), rest, value, same(false))?.add_to(&mut list);
            }
        } else if let Some(item) = if at.literal { None } else { own_of(value, text) } {
            self.trace(next, after, &item, inside(Name::Text(Cow::Owned(text.to_string())), true))?.add_to(&mut list);
        }
        self.with_parents(list, value, &at)
    }

    /// Where a `^` came back, goes on with the rest of the path from this value.
    fn with_parents<'a, 'p>(&mut self, mut list: Vec<Option<Found<'a, 'p>>>, value: &Held<'a>, at: &At<'a>) -> Result<Traced<'a, 'p>, String> {
        if !self.has_parents || !list.iter().any(|found| matches!(found, Some(Found::Parent { .. }))) {
            return Ok(Traced::Many(list));
        }
        let mut out = Vec::with_capacity(list.len());
        for found in list.drain(..) {
            let Some(Found::Parent { rest, level }) = found else {
                out.push(found);
                continue;
            };
            let (part, after) = first_part(rest);
            match self.trace(part, after, value, At { level, literal: false, after_parent: true, name: at.name.clone() })? {
                Traced::Many(found) if found.is_empty() => out.push(None),
                found => found.add_to(&mut out),
            }
        }
        Ok(Traced::Many(out))
    }
}

/// `\'`, `\"` and `\\`
fn without_escapes(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        match chars.next_if(|next| c == '\\' && matches!(next, '\'' | '"' | '\\')) {
            Some(escaped) => out.push(escaped),
            None => out.push(c),
        }
    }
    out
}

/// The positions of `[start:end:step]`.
fn slice_of(length: usize, parts: [&str; 3]) -> Vec<usize> {
    let length = length as f64;
    // "-" is not a number. As the step it ends the slice after one item, elsewhere nothing is found with it.
    let number = |text: &str, default: f64| if text.is_empty() { default } else { text.parse().unwrap_or(f64::NAN) };
    let step = number(parts[2], 1.0);
    let forward = step > 0.0;
    let normal = |at: f64| if at < 0.0 { at + length } else { at };
    let start = normal(number(parts[0], if forward { 0.0 } else { length - 1.0 }));
    let end = normal(number(parts[1], if forward { length } else { -length - 1.0 }));
    if step == 0.0 || start.is_nan() || end.is_nan() {
        return Vec::new();
    }
    let (low, high) = if forward { (0.0, length) } else { (-1.0, length - 1.0) };
    let (mut at, to) = (start.max(low).min(high), end.max(low).min(high));
    let mut found = Vec::new();
    while if forward { at < to } else { at > to } {
        found.push(at as usize);
        at += step;
    }
    found
}

/// `@number()` and the others.
fn is_of_type(text: &str, value: &Value) -> Result<bool, String> {
    // `slice(1, indexOf('('))` and `slice(indexOf('(') + 1, lastIndexOf(')'))`, where -1 means the last character.
    let last = text.char_indices().last().map_or(0, |(at, _)| at);
    let open = text.find('(');
    let name = text.get(1..open.unwrap_or(last)).unwrap_or("");
    let argument = text.get(open.map_or(0, |at| at + 1)..text.rfind(')').unwrap_or(last)).unwrap_or("");
    if !argument.is_empty() {
        serde_json::from_str::<serde::de::IgnoredAny>(argument).map_err(|_| format!("\"{argument}\" is not valid JSON"))?;
    }
    let number = value.as_f64().filter(|_| value.is_number());
    Ok(match name {
        "scalar" => !matches!(value, Value::Object(_) | Value::Array(_)),
        "boolean" => value.is_boolean(),
        "string" => value.is_string(),
        "integer" => number.is_some_and(|number| number % 1.0 == 0.0),
        "number" => number.is_some_and(f64::is_finite),
        "object" => value.is_object() || value.is_array(),
        "array" => value.is_array(),
        "null" => value.is_null(),
        "jsonReference" => value.get("$ref").is_some(),
        "undefined" | "function" | "nonFinite" | "symbol" | "BigInt" | "Promise" => false,
        "other" => return Err("You must supply an otherTypeCallback callback option with the @other() operator.".into()),
        _ => return Err(format!("Unknown value type {name}")),
    })
}

fn count_values(value: &Value, left: &mut usize) -> bool {
    let Some(less) = left.checked_sub(1) else { return false };
    *left = less;
    match value {
        Value::Array(list) => list.iter().all(|item| count_values(item, left)),
        Value::Object(map) => map.values().all(|item| count_values(item, left)),
        _ => true,
    }
}

/// The values that a JSONPath of the user selects. Scripts and filters are not allowed.
/// None: `undefined`, which jsonpath-plus gives for an empty path and for data that counts as false.
pub fn select_json_path(path: &str, data: &Value) -> Result<Option<Vec<Value>>, String> {
    let length = path.encode_utf16().count();
    if length > MAX_PATH_LENGTH {
        return Err(format!("The JSONPath has {length} characters. The limit is {MAX_PATH_LENGTH}."));
    }
    let counts_as_false = match data {
        Value::Null => true,
        Value::Bool(value) => !value,
        Value::Number(number) => number.as_f64() == Some(0.0),
        Value::String(text) => text.is_empty(),
        _ => false,
    };
    if path.is_empty() || counts_as_false {
        return Ok(None);
    }
    let select = || {
        let parts = split_path(path)?;
        let mut query = Query { path, steps: 0.0, levels: 0, passed: 0, parents: 0, has_parents: false };
        let (part, rest) = first_part(&parts);
        let at = At { name: Name::None, level: 1, literal: false, after_parent: false };
        let found = match query.trace(part, rest, &Cow::Borrowed(data), at)? {
            Traced::One(found) => vec![Some(found)],
            Traced::Many(found) => found,
        };
        let mut left = MAX_COPIED;
        let mut values = Vec::new();
        for found in found {
            if let Some(Found::Value(value)) = found {
                if !count_values(&value, &mut left) {
                    return Err(query.too_much());
                }
                values.push(value.into_owned());
            }
        }
        Ok(Some(values))
    };
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new().name("kf-json-path".into()).stack_size(STACK_BYTES).spawn_scoped(scope, select);
        match thread.map(|thread| thread.join()) {
            Ok(Ok(found)) => found,
            _ => Err("The JSONPath could not be evaluated.".to_string()),
        }
    })
}
