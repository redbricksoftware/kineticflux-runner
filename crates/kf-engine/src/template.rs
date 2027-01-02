use std::collections::{HashMap, HashSet};

use crate::luxon_date;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::hash::{format_js_number, format_js_string};
use crate::raw_json::{RawJson, DEFAULT_MAX_DEPTH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathStep {
    Prop(String),
    Index(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterCall {
    Default(String),
    Date(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    Literal { text: String, offset: usize },
    Ref {
        node_id: String,
        path: Vec<PathStep>,
        filters: Vec<FilterCall>,
        offset: usize,
        raw: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmptyRule {
    Prose,
    Value,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    String,
    MultilineString,
    Data,
}

#[derive(Debug, Clone)]
pub struct LoopFrameRef {
    pub item: Value,
    pub index: usize,
    pub total: usize,
    pub loop_vertex_id: String,
    pub parent: Option<Box<LoopFrameRef>>,
}

#[derive(Debug, Clone)]
pub struct TemplateError {
    pub code: &'static str,
    pub node_id: String,
    pub input_name: String,
    pub message: String,
    pub variable: Option<String>,
    pub is_null: bool,
    pub is_in_filter: bool,
    pub referenced_node_id: Option<String>,
}

impl std::fmt::Display for TemplateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub struct ResolverContext<'a> {
    pub vertex_id: &'a str,
    pub input_name: &'a str,
    pub input_type: InputKind,
    pub empty_rule: Option<EmptyRule>,
    pub must_not_be_blank: bool,
    pub is_address_of_change: bool,
    pub forbidden_parts: Option<crate::value_rules::EmptyParts>,
    pub upstream_outputs: &'a HashMap<String, HashMap<String, Value>>,
    pub loop_frame: Option<&'a LoopFrameRef>,
    pub now: &'a str,
}

fn is_ident_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_' || ch == '$'
}

fn is_ident_part(ch: char) -> bool {
    is_ident_start(ch) || ch.is_ascii_digit()
}

fn is_forbidden(name: &str) -> bool {
    matches!(name, "__proto__" | "constructor" | "prototype")
}

struct Scanner<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> Scanner<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }
    fn done(&self) -> bool {
        self.pos >= self.src.len()
    }
    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }
    fn peek_at(&self, byte_delta: usize) -> Option<char> {
        self.src.get(self.pos + byte_delta..)?.chars().next()
    }
    fn advance(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.advance();
        }
    }
    fn read_identifier(&mut self) -> Option<String> {
        let first = self.peek()?;
        if !is_ident_start(first) {
            return None;
        }
        let start = self.pos;
        while let Some(c) = self.peek() {
            if is_ident_part(c) {
                self.advance();
            } else {
                break;
            }
        }
        Some(self.src[start..self.pos].to_string())
    }
    fn read_node_id(&mut self) -> Option<String> {
        let first = self.peek()?;
        if !is_ident_start(first) && !first.is_ascii_digit() && first != '-' {
            return None;
        }
        let start = self.pos;
        while let Some(c) = self.peek() {
            if is_ident_part(c) || c == '-' {
                self.advance();
            } else {
                break;
            }
        }
        if self.pos > start {
            Some(self.src[start..self.pos].to_string())
        } else {
            None
        }
    }
    fn read_non_negative_int(&mut self) -> Result<Option<usize>, &'static str> {
        match self.peek() {
            Some(c) if c.is_ascii_digit() => {}
            _ => return Ok(None),
        }
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.advance();
            } else {
                break;
            }
        }
        let s = &self.src[start..self.pos];
        if s.len() > 15 {
            return Err("Bracket index is too large (overflows safe integer range)");
        }
        Ok(s.parse::<usize>().ok())
    }
    fn read_string_literal(&mut self) -> Result<String, String> {
        let quote = match self.peek() {
            Some(q @ ('\'' | '"')) => q,
            _ => return Err("Expected quoted string literal".to_string()),
        };
        self.advance();
        let mut out = String::new();
        while let Some(ch) = self.advance() {
            if ch == '\\' {
                let Some(esc) = self.advance() else {
                    return Err("Unterminated string literal".to_string());
                };
                match esc {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else if ch == quote {
                return Ok(out);
            } else {
                out.push(ch);
            }
        }
        Err("Unterminated string literal".to_string())
    }
}

pub fn parse_template(input: &str) -> Result<Vec<Segment>, String> {
    let mut sc = Scanner::new(input);
    let mut segments = Vec::new();
    let mut lit_start = 0usize;
    let mut lit_buf = String::new();

    while !sc.done() {
        let start = sc.pos;
        if sc.peek() == Some('{') && sc.peek_at(1) == Some('{') {
            if !lit_buf.is_empty() {
                segments.push(Segment::Literal { text: std::mem::take(&mut lit_buf), offset: lit_start });
            }
            sc.advance();
            sc.advance();
            let (node_id, path, filters) = parse_ref_body(&mut sc)?;
            sc.skip_ws();
            if sc.peek() != Some('}') || sc.peek_at(1) != Some('}') {
                return Err("Expected \"}}\" to close ref expression".to_string());
            }
            sc.advance();
            sc.advance();
            let raw = input[start..sc.pos].to_string();
            segments.push(Segment::Ref { node_id, path, filters, offset: start, raw });
            lit_start = sc.pos;
        } else if let Some(ch) = sc.advance() {
            lit_buf.push(ch);
        }
    }
    if !lit_buf.is_empty() {
        segments.push(Segment::Literal { text: lit_buf, offset: lit_start });
    }
    Ok(segments)
}

fn parse_ref_body(sc: &mut Scanner<'_>) -> Result<(String, Vec<PathStep>, Vec<FilterCall>), String> {
    sc.skip_ws();
    let node_id = sc
        .read_node_id()
        .ok_or_else(|| "Expected identifier at start of ref expression".to_string())?;
    let mut path = Vec::new();
    while !sc.done() {
        match sc.peek() {
            Some('.') => {
                sc.advance();
                let prop = sc
                    .read_identifier()
                    .ok_or_else(|| "Expected property name after \".\"".to_string())?;
                if is_forbidden(&prop) {
                    return Err(format!("Property name \"{prop}\" is not allowed (prototype-pollution guard)"));
                }
                path.push(PathStep::Prop(prop));
            }
            Some('[') => {
                sc.advance();
                match sc.peek() {
                    Some('\'' | '"') => {
                        let name = sc.read_string_literal()?;
                        if is_forbidden(&name) {
                            return Err(format!("Property name \"{name}\" is not allowed (prototype-pollution guard)"));
                        }
                        if sc.peek() != Some(']') {
                            return Err("Expected \"]\" after a quoted property name".to_string());
                        }
                        sc.advance();
                        path.push(PathStep::Prop(name));
                    }
                    Some('-') => {
                        return Err("Negative bracket index is not allowed".to_string());
                    }
                    _ => {
                        let idx = sc
                            .read_non_negative_int()
                            .map_err(str::to_string)?
                            .ok_or_else(|| "Expected a non-negative integer or a quoted property name inside \"[\"".to_string())?;
                        if sc.peek() != Some(']') {
                            return Err("Expected \"]\" to close bracket index".to_string());
                        }
                        sc.advance();
                        path.push(PathStep::Index(idx));
                    }
                }
            }
            _ => break,
        }
    }
    if node_id == "now" && !path.is_empty() {
        return Err("\"now\" is a reserved date/time token and does not take a path".to_string());
    }
    let mut filters = Vec::new();
    sc.skip_ws();
    while sc.peek() == Some('|') {
        sc.advance();
        sc.skip_ws();
        let name = sc
            .read_identifier()
            .ok_or_else(|| "Expected filter name after \"|\"".to_string())?;
        if name != "default" && name != "date" {
            return Err(format!("Unknown filter \"{name}\" — supported filters: \"default\", \"date\""));
        }
        if sc.peek() != Some('(') {
            return Err("Expected \"(\" after filter name".to_string());
        }
        sc.advance();
        sc.skip_ws();
        let first = sc.read_string_literal()?;
        let mut args = vec![first];
        sc.skip_ws();
        while sc.peek() == Some(',') {
            sc.advance();
            sc.skip_ws();
            args.push(sc.read_string_literal()?);
            sc.skip_ws();
        }
        if sc.peek() != Some(')') {
            return Err("Expected \")\" to close filter argument list".to_string());
        }
        sc.advance();
        if name == "default" {
            if args.len() != 1 {
                return Err("Filter \"default\" takes exactly one argument".to_string());
            }
            filters.push(FilterCall::Default(args.remove(0)));
        } else {
            if args.len() > 2 {
                return Err("Filter \"date\" takes one or two arguments".to_string());
            }
            filters.push(FilterCall::Date(args));
        }
        sc.skip_ws();
    }
    Ok((node_id, path, filters))
}

fn format_path_steps(steps: &[PathStep]) -> String {
    let mut out = String::new();
    for (i, s) in steps.iter().enumerate() {
        match s {
            PathStep::Prop(name) => {
                let is_ident = !name.is_empty()
                    && is_ident_start(name.chars().next().unwrap())
                    && name.chars().all(is_ident_part);
                if is_ident {
                    if i > 0 {
                        out.push('.');
                    }
                    out.push_str(name);
                } else {
                    out.push('[');
                    out.push_str(&format_js_string(name));
                    out.push(']');
                }
            }
            PathStep::Index(idx) => {
                out.push('[');
                out.push_str(&idx.to_string());
                out.push(']');
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonTplKind {
    Text,
    Json,
    Ndjson,
}

struct JsonTemplate {
    kind: JsonTplKind,
    error: Option<String>,
    is_quoted: Vec<bool>,
}

struct QuoteScan {
    in_string: bool,
    escaped: bool,
}

impl QuoteScan {
    fn new() -> Self {
        Self { in_string: false, escaped: false }
    }
    fn next_ch(&mut self, ch: char) -> bool {
        if self.escaped {
            self.escaped = false;
        } else if ch == '"' {
            self.in_string = !self.in_string;
            return true;
        } else if self.in_string && ch == '\\' {
            self.escaped = true;
        }
        self.in_string
    }
    fn variable(&mut self) {
        self.escaped = false;
    }
}

fn quoted_variables(pieces: &[Option<&str>]) -> Vec<bool> {
    let mut scan = QuoteScan::new();
    pieces
        .iter()
        .map(|p| match p {
            None => {
                scan.variable();
                scan.in_string
            }
            Some(s) => {
                for ch in s.chars() {
                    scan.next_ch(ch);
                }
                false
            }
        })
        .collect()
}

fn has_more_after_closing(pieces: &[Option<&str>]) -> bool {
    let mut depth = 0isize;
    let mut closed = false;
    let mut scan = QuoteScan::new();
    for p in pieces {
        match p {
            None => {
                if closed {
                    return true;
                }
                scan.variable();
            }
            Some(s) => {
                for ch in s.chars() {
                    if closed {
                        if !ch.is_whitespace() {
                            return true;
                        }
                        continue;
                    }
                    if scan.next_ch(ch) {
                        continue;
                    }
                    if ch == '{' || ch == '[' {
                        depth += 1;
                    } else if ch == '}' || ch == ']' {
                        depth -= 1;
                        if depth == 0 {
                            closed = true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn is_meant_as_json(pieces: &[Option<&str>]) -> bool {
    let Some(start) = pieces.iter().position(|p| p.is_none() || !p.unwrap().trim().is_empty()) else {
        return false;
    };
    let Some(first_text) = pieces[start] else {
        return false;
    };
    let text = first_text.trim_start();
    let Some(open) = text.chars().next() else {
        return false;
    };
    if open != '{' && open != '[' {
        return false;
    }
    let rest = &text[1..];
    if rest.trim().is_empty() && start + 1 < pieces.len() {
        if open == '{' {
            let after_var = pieces.get(start + 2).and_then(|o| *o).unwrap_or("");
            if !after_var.trim_start().starts_with(':') {
                return false;
            }
        }
    } else if open == '{' {
        let rt = rest.trim_start();
        if !rt.starts_with('"') && !rt.starts_with('}') {
            return false;
        }
    } else {
        let rt = rest.trim_start();
        let ok = rt.starts_with('"')
            || rt.starts_with('{')
            || rt.starts_with('[')
            || rt.starts_with(']')
            || rt.starts_with("true")
            || rt.starts_with("false")
            || rt.starts_with("null")
            || rt.starts_with('-')
            || rt.chars().next().is_some_and(|c| c.is_ascii_digit());
        if !ok {
            return false;
        }
    }
    !has_more_after_closing(&pieces[start..])
}

fn lines_of<'a>(pieces: &[Option<&'a str>]) -> Vec<Vec<Option<&'a str>>> {
    let mut lines: Vec<Vec<Option<&'a str>>> = vec![Vec::new()];
    for p in pieces {
        match p {
            None => lines.last_mut().unwrap().push(None),
            Some(s) => {
                let mut parts = s.split('\n');
                if let Some(first) = parts.next() {
                    lines.last_mut().unwrap().push(Some(first));
                }
                for next in parts {
                    lines.push(vec![Some(next)]);
                }
            }
        }
    }
    lines
        .into_iter()
        .filter(|line| line.iter().any(|p| p.is_none() || !p.unwrap().trim().is_empty()))
        .collect()
}

fn trailing_odd_backslash(s: &str) -> bool {
    let count = s.bytes().rev().take_while(|&b| b == b'\\').count();
    count % 2 == 1
}

fn error_of_units(units: &[Vec<Option<&str>>]) -> Option<String> {
    for pieces in units {
        let is_q = quoted_variables(pieces);
        for (i, p) in pieces.iter().enumerate() {
            if p.is_none() && is_q[i] && i > 0 {
                if let Some(prev) = pieces[i - 1] {
                    if trailing_odd_backslash(prev) {
                        return Some("a backslash directly before a variable; write two for a backslash in the text".to_string());
                    }
                }
            }
        }
        let sample = |val: &str| -> String {
            let mut s = String::new();
            for (i, p) in pieces.iter().enumerate() {
                match p {
                    Some(t) => s.push_str(t),
                    None => s.push_str(if is_q[i] { "x" } else { val }),
                }
            }
            s
        };
        if let Err(e1) = serde_json::from_str::<Value>(&sample("\"x\"")) {
            if serde_json::from_str::<Value>(&sample("0")).is_err() {
                return Some(e1.to_string());
            }
        }
    }
    None
}

fn read_json_template(segments: &[Segment]) -> JsonTemplate {
    let pieces: Vec<Option<&str>> = segments
        .iter()
        .map(|s| match s {
            Segment::Literal { text, .. } => Some(text.as_str()),
            Segment::Ref { .. } => None,
        })
        .collect();
    let is_quoted = quoted_variables(&pieces);
    if is_meant_as_json(&pieces) {
        let error = error_of_units(&[pieces]);
        return JsonTemplate { kind: JsonTplKind::Json, error, is_quoted };
    }
    let lines = lines_of(&pieces);
    if lines.len() > 1 && lines.iter().all(|l| is_meant_as_json(l)) {
        let error = error_of_units(&lines);
        return JsonTemplate { kind: JsonTplKind::Ndjson, error, is_quoted };
    }
    JsonTemplate { kind: JsonTplKind::Text, error: None, is_quoted }
}

pub fn is_blank(s: &str) -> bool {
    !s.chars().any(|c| !crate::input_schema::is_js_whitespace(c) && !c.is_control())
}

pub fn count_dot_segments(url: &str) -> usize {
    let cleaned: String = url.chars().filter(|c| !c.is_control()).collect();
    let trimmed = crate::input_schema::js_trim(&cleaned);
    let path = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    path.split(['/', '\\'])
        .filter(|piece| {
            let low = piece.to_ascii_lowercase();
            matches!(low.as_str(), "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e.")
        })
        .count()
}

pub fn cut_of_url(pieces: &[(&str, bool)], is_address_of_change: bool) -> Option<(usize, char)> {
    let mut in_query = false;
    for (at, (text, is_typed)) in pieces.iter().enumerate() {
        if text.contains('#') {
            return if *is_typed { None } else { Some((at, '#')) };
        }
        if text.contains('?') {
            if !*is_typed && !in_query && is_address_of_change {
                return Some((at, '?'));
            }
            in_query = true;
        }
    }
    None
}

fn find_default(filters: &[FilterCall]) -> Option<&str> {
    filters.iter().find_map(|f| match f {
        FilterCall::Default(s) => Some(s.as_str()),
        _ => None,
    })
}

fn find_date(filters: &[FilterCall]) -> Option<&[String]> {
    filters.iter().find_map(|f| match f {
        FilterCall::Date(args) => Some(args.as_slice()),
        _ => None,
    })
}

fn may_be_empty(filters: &[FilterCall]) -> bool {
    find_default(filters).is_some_and(|a| crate::input_schema::js_trim(a).is_empty())
}

fn ref_of_empty_piece<'a>(segments: &'a [Segment], values: &[String], is_dn: bool) -> Option<&'a str> {
    let mut piece = String::new();
    let mut ref_raw: Option<&'a str> = None;
    let mut is_piece = false;
    let lost = |piece: &str, is_piece: bool, ref_raw: Option<&'a str>| -> Option<&'a str> {
        if is_piece && is_blank(piece) { ref_raw } else { None }
    };
    for (i, seg) in segments.iter().enumerate() {
        match seg {
            Segment::Ref { raw, filters, .. } => {
                piece.push_str(&values[i]);
                if !may_be_empty(filters) {
                    if ref_raw.is_none() {
                        ref_raw = Some(raw.as_str());
                    }
                } else {
                    piece.push('-');
                }
            }
            Segment::Literal { text, .. } => {
                for ch in text.chars() {
                    let is_query = !is_dn && (ch == '?' || ch == '#');
                    let is_end = if is_dn { matches!(ch, '/' | ',' | '+' | '=') } else { ch == '/' };
                    if !is_query && !is_end {
                        piece.push(ch);
                        continue;
                    }
                    if !is_query {
                        is_piece = true;
                    }
                    if let Some(r) = lost(&piece, is_piece, ref_raw) {
                        return Some(r);
                    }
                    if is_query {
                        return None;
                    }
                    piece.clear();
                    ref_raw = None;
                }
            }
        }
    }
    lost(&piece, is_piece, ref_raw)
}

fn is_whole_value<'a>(literal: &str, segments: &'a [Segment]) -> Option<(usize, &'a Segment)> {
    let mut found: Option<(usize, &'a Segment)> = None;
    for (i, s) in segments.iter().enumerate() {
        match s {
            Segment::Literal { text, .. } => {
                if !text.trim().is_empty() {
                    return None;
                }
            }
            Segment::Ref { .. } => {
                if found.is_some() {
                    return None;
                }
                found = Some((i, s));
            }
        }
    }
    let (idx, seg) = found?;
    if let Segment::Ref { raw, .. } = seg {
        if literal.trim() == raw {
            return Some((idx, seg));
        }
    }
    None
}

enum WalkResult<'a> {
    Found(&'a Value),
    Missing,
    ArrayProp(String),
}

fn walk_value<'a>(root: &'a Value, path: &[PathStep]) -> WalkResult<'a> {
    let mut cur = root;
    for step in path {
        match cur {
            Value::Null => return WalkResult::Missing,
            _ => {}
        }
        match step {
            PathStep::Prop(name) => {
                if is_forbidden(name) {
                    return WalkResult::Missing;
                }
                match cur {
                    Value::Array(_) => return WalkResult::ArrayProp(name.clone()),
                    Value::Object(map) => match map.get(name) {
                        Some(v) => cur = v,
                        None => return WalkResult::Missing,
                    },
                    _ => return WalkResult::Missing,
                }
            }
            PathStep::Index(idx) => match cur {
                Value::Array(arr) => match arr.get(*idx) {
                    Some(v) => cur = v,
                    None => return WalkResult::Missing,
                },
                _ => return WalkResult::Missing,
            },
        }
    }
    WalkResult::Found(cur)
}

fn loop_frame_to_value(frame: &LoopFrameRef) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("item".to_string(), frame.item.clone());
    map.insert("index".to_string(), Value::from(frame.index));
    map.insert("total".to_string(), Value::from(frame.total));
    map.insert("loopVertexId".to_string(), Value::from(frame.loop_vertex_id.clone()));
    if let Some(ref p) = frame.parent {
        map.insert("parent".to_string(), loop_frame_to_value(p));
    }
    Value::Object(map)
}

fn apply_date_filter(val: &Value, filters: &[FilterCall], node_id: &str, ctx: &ResolverContext<'_>) -> Result<Value, TemplateError> {
    let Some(args) = find_date(filters) else {
        return Ok(val.clone());
    };
    let format = args.first().map(String::as_str).unwrap_or("iso");
    let zone_str = args.get(1).map(String::as_str).unwrap_or("UTC");
    let zone = luxon_date::Zone::of(zone_str).ok_or_else(|| TemplateError {
        code: "INVALID_TIMEZONE",
        node_id: ctx.vertex_id.to_string(),
        input_name: ctx.input_name.to_string(),
        message: format!(
            "'{zone_str}' is not a valid IANA timezone (input '{}' of node '{}', ref '{node_id}')",
            ctx.input_name, ctx.vertex_id
        ),
        variable: None,
        is_null: false,
        is_in_filter: false,
        referenced_node_id: Some(node_id.to_string()),
    })?;

    let (actual_type, at) = match val {
        Value::String(s) => ("string", luxon_date::read_iso(s, chrono::Utc::now().timestamp_millis())),
        Value::Number(n) => ("number", n.as_f64()),
        Value::Array(_) => ("array", None),
        Value::Null => ("null", None),
        Value::Bool(_) => ("boolean", None),
        Value::Object(_) => ("object", None),
    };
    at.and_then(|at| luxon_date::write(at, format, &zone))
        .map(Value::String)
        .ok_or_else(|| invalid_date_err(actual_type, node_id, ctx))
}

fn invalid_date_err(actual_type: &str, node_id: &str, ctx: &ResolverContext<'_>) -> TemplateError {
    TemplateError {
        code: "INVALID_DATE_INPUT",
        node_id: ctx.vertex_id.to_string(),
        input_name: ctx.input_name.to_string(),
        message: format!(
            "value from '{node_id}' is not a date (got {actual_type}) (input '{}' of node '{}')",
            ctx.input_name, ctx.vertex_id
        ),
        variable: None,
        is_null: false,
        is_in_filter: false,
        referenced_node_id: Some(node_id.to_string()),
    }
}

fn walk_failure(res: WalkResult<'_>, node_id: &str, path: &[PathStep], ctx: &ResolverContext<'_>) -> TemplateError {
    let p_str = format_path_steps(path);
    match res {
        WalkResult::ArrayProp(prop) => TemplateError {
            code: "TEMPLATE_ARRAY_PROP_ACCESS",
            node_id: ctx.vertex_id.to_string(),
            input_name: ctx.input_name.to_string(),
            message: format!(
                "'{prop}' is not a valid path step: '{node_id}' resolved to an array, which exposes only numeric indices (path '{p_str}', input '{}' of node '{}'). Use [n] to index an element, or a 'default(...)' fallback.",
                ctx.input_name, ctx.vertex_id
            ),
            variable: None,
            is_null: false,
            is_in_filter: false,
            referenced_node_id: Some(node_id.to_string()),
        },
        _ => TemplateError {
            code: "TEMPLATE_PATH_UNRESOLVED",
            node_id: ctx.vertex_id.to_string(),
            input_name: ctx.input_name.to_string(),
            message: format!("TEMPLATE_PATH_UNRESOLVED: {p_str}"),
            variable: None,
            is_null: false,
            is_in_filter: false,
            referenced_node_id: Some(node_id.to_string()),
        },
    }
}

fn resolve_ref(node_id: &str, path: &[PathStep], filters: &[FilterCall], ctx: &ResolverContext<'_>) -> Result<Value, TemplateError> {
    if node_id == "$loop" {
        let Some(frame) = ctx.loop_frame else {
            return Err(TemplateError {
                code: "TEMPLATE_LOOP_REF_OUTSIDE_BODY",
                node_id: ctx.vertex_id.to_string(),
                input_name: ctx.input_name.to_string(),
                message: "TEMPLATE_LOOP_REF_OUTSIDE_BODY: ".to_string(),
                variable: None,
                is_null: false,
                is_in_filter: false,
                referenced_node_id: None,
            });
        };
        let root = loop_frame_to_value(frame);
        let w = walk_value(&root, path);
        match w {
            WalkResult::Found(v) => {
                if v.is_null() && find_default(filters).is_some() {
                    return Ok(Value::String(find_default(filters).unwrap().to_string()));
                }
                return apply_date_filter(v, filters, "$loop", ctx);
            }
            other => {
                if let Some(def) = find_default(filters) {
                    return Ok(Value::String(def.to_string()));
                }
                return Err(walk_failure(other, "$loop", path, ctx));
            }
        }
    }

    if node_id == "now" {
        let v = Value::String(ctx.now.to_string());
        return apply_date_filter(&v, filters, "now", ctx);
    }

    let Some(v_out) = ctx.upstream_outputs.get(node_id) else {
        if let Some(def) = find_default(filters) {
            return Ok(Value::String(def.to_string()));
        }
        return Err(TemplateError {
            code: "TEMPLATE_UNKNOWN_NODE_REF",
            node_id: ctx.vertex_id.to_string(),
            input_name: ctx.input_name.to_string(),
            message: format!("TEMPLATE_UNKNOWN_NODE_REF: "),
            variable: None,
            is_null: false,
            is_in_filter: false,
            referenced_node_id: Some(node_id.to_string()),
        });
    };

    let root = Value::Object(v_out.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
    let w = walk_value(&root, path);
    match w {
        WalkResult::Found(v) => {
            if v.is_null() && find_default(filters).is_some() {
                return Ok(Value::String(find_default(filters).unwrap().to_string()));
            }
            apply_date_filter(v, filters, node_id, ctx)
        }
        other => {
            if let Some(def) = find_default(filters) {
                return Ok(Value::String(def.to_string()));
            }
            Err(walk_failure(other, node_id, path, ctx))
        }
    }
}

fn coerce_to_string(v: &Value, path: &[PathStep], ctx: &ResolverContext<'_>) -> Result<String, TemplateError> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(format_js_number(n.as_f64().unwrap_or(f64::NAN))),
        Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        Value::Array(_) => Err(TemplateError {
            code: "TEMPLATE_OBJECT_IN_STRING",
            node_id: ctx.vertex_id.to_string(),
            input_name: ctx.input_name.to_string(),
            message: format!("TEMPLATE_OBJECT_IN_STRING: {}", format_path_steps(path)),
            variable: None,
            is_null: false,
            is_in_filter: false,
            referenced_node_id: None,
        }),
        Value::Object(_) => Err(TemplateError {
            code: "TEMPLATE_OBJECT_IN_STRING",
            node_id: ctx.vertex_id.to_string(),
            input_name: ctx.input_name.to_string(),
            message: format!("TEMPLATE_OBJECT_IN_STRING: {}", format_path_steps(path)),
            variable: None,
            is_null: false,
            is_in_filter: false,
            referenced_node_id: None,
        }),
        Value::Null => Ok(String::new()),
    }
}

fn json_string_escape_inner(s: &str) -> String {
    let quoted = format_js_string(s);
    quoted[1..quoted.len() - 1].to_string()
}

fn strip_reserved_keys(v: Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                if is_forbidden(&k) {
                    continue;
                }
                out.insert(k, strip_reserved_keys(val));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(strip_reserved_keys).collect()),
        other => other,
    }
}

fn invalid_json(problem: &str, ctx: &ResolverContext<'_>) -> String {
    format!(
        "The JSON in input '{}' of node '{}' is not valid once its variables are filled in. Put a variable that holds text in quotes: \"{{{{step.output}}}}\". ({problem})",
        ctx.input_name, ctx.vertex_id
    )
}

fn is_valid_json(text: &str) -> bool {
    RawJson::from_string(text.to_string(), DEFAULT_MAX_DEPTH).is_ok()
}

fn empty_error(raw: &str, is_null: bool, ctx: &ResolverContext<'_>) -> TemplateError {
    TemplateError {
        code: "TEMPLATE_EMPTY_VALUE",
        node_id: ctx.vertex_id.to_string(),
        input_name: ctx.input_name.to_string(),
        message: format!(
            "The variable {raw} in input '{}' of node '{}' is empty{}, so the step did not run: without the value it could work on something else. Give the variable a value or a fallback, such as default('…'). With default('') it may be empty.",
            ctx.input_name,
            ctx.vertex_id,
            if is_null { " (null)" } else { "" }
        ),
        variable: Some(raw.to_string()),
        is_null,
        is_in_filter: ctx.forbidden_parts.is_some(),
        referenced_node_id: None,
    }
}

/// What the author wrote, with an `x` for each variable.
pub fn typed_shape(literal: &str) -> String {
    parse_template(literal).map_or_else(|_| literal.to_string(), |segments| typed_text(&segments))
}

fn typed_text(segments: &[Segment]) -> String {
    segments
        .iter()
        .map(|seg| match seg {
            Segment::Literal { text, .. } => text.as_str(),
            Segment::Ref { .. } => "x",
        })
        .collect()
}

fn brings_empty_part(filters: &[FilterCall], value: &Value, is_quoted: bool, ctx: &ResolverContext<'_>) -> bool {
    let Some(forbidden) = ctx.forbidden_parts else {
        return false;
    };
    if value.as_str().is_some_and(|text| find_default(filters) == Some(text)) {
        return false;
    }
    // Outside quotes, a text can be JSON: `null`, `{}` or `[]`.
    let read = value.as_str().filter(|_| !is_quoted).and_then(|text| serde_json::from_str::<Value>(text).ok());
    crate::value_rules::has_empty_part(read.as_ref().unwrap_or(value), forbidden)
}

/// Is this variable a value in JSON that stands in a longer text, such as `Reply like {"a":{{x}}}`?
fn is_value_of_json_in_text(segments: &[Segment], i: usize) -> bool {
    static BEFORE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let (Some(Segment::Literal { text: before, .. }), Some(Segment::Literal { text: after, .. })) =
        (i.checked_sub(1).and_then(|at| segments.get(at)), segments.get(i + 1))
    else {
        return false;
    };
    BEFORE.get_or_init(|| regex::Regex::new(r#"[{,]\s*"[^"\n]*"\s*:\s*$"#).unwrap()).is_match(before)
        && crate::input_schema::js_trim(after).starts_with([',', '}'])
}

pub fn resolve_template(literal: &str, ctx: &ResolverContext<'_>) -> Result<Value, TemplateError> {
    let segments = parse_template(literal).map_err(|msg| TemplateError {
        code: "TEMPLATE_PARSE_ERROR",
        node_id: ctx.vertex_id.to_string(),
        input_name: ctx.input_name.to_string(),
        message: format!("TEMPLATE_PARSE_ERROR: {msg}"),
        variable: None,
        is_null: false,
        is_in_filter: false,
        referenced_node_id: None,
    })?;

    let rule = if ctx.input_type == InputKind::Data {
        EmptyRule::Prose
    } else {
        ctx.empty_rule.unwrap_or(EmptyRule::Strict)
    };

    let whole = is_whole_value(literal, &segments);
    if let Some((_, Segment::Ref { node_id, path, filters, raw, .. })) = whole {
        if ctx.input_type == InputKind::Data {
            let value = resolve_ref(node_id, path, filters, ctx)?;
            if brings_empty_part(filters, &value, false, ctx) {
                return Err(empty_error(raw, false, ctx));
            }
            return Ok(value);
        }
        let val = resolve_ref(node_id, path, filters, ctx)?;
        let is_null = val.is_null();
        let blank_hit = ctx.must_not_be_blank && val.as_str().is_some_and(is_blank);
        if rule == EmptyRule::Strict && (is_null || blank_hit) && !may_be_empty(filters) {
            return Err(empty_error(raw, is_null, ctx));
        }
        if is_null {
            return Ok(Value::Null);
        }
    }

    let template = if ctx.input_type == InputKind::Data {
        Some(read_json_template(&segments))
    } else {
        None
    };
    let is_text = template.as_ref().is_none_or(|t| t.kind == JsonTplKind::Text);
    if let Some(ref t) = template {
        if let Some(ref err_msg) = t.error {
            return Err(TemplateError {
                code: "TEMPLATE_JSON_PARSE_AFTER_RESOLVE",
                node_id: ctx.vertex_id.to_string(),
                input_name: ctx.input_name.to_string(),
                message: format!("Input '{}' of node '{}' begins as JSON, but is not valid JSON. Check its brackets, commas and quotes. ({err_msg})", ctx.input_name, ctx.vertex_id),
                variable: None,
                is_null: false,
                is_in_filter: false,
                referenced_node_id: None,
            });
        }
    }

    let text_json_tpl = if template.is_none() {
        Some(read_json_template(&segments))
    } else {
        None
    };
    let is_json_text = template.as_ref().or(text_json_tpl.as_ref()).is_some_and(|t| t.kind != JsonTplKind::Text && t.error.is_none());

    let mut parts = Vec::with_capacity(segments.len());
    let mut plain_parts = Vec::with_capacity(segments.len());
    let mut first_var_raw: Option<&str> = None;

    for (i, seg) in segments.iter().enumerate() {
        match seg {
            Segment::Literal { text, .. } => {
                parts.push(text.clone());
                plain_parts.push(text.clone());
            }
            Segment::Ref { node_id, path, filters, raw, .. } => {
                if first_var_raw.is_none() {
                    first_var_raw = Some(raw.as_str());
                }
                let val = resolve_ref(node_id, path, filters, ctx)?;
                let is_quoted = template.as_ref().is_some_and(|t| t.is_quoted.get(i).copied().unwrap_or(false));
                if brings_empty_part(filters, &val, is_quoted, ctx) {
                    return Err(empty_error(raw, false, ctx));
                }
                let is_empty = val.is_null();
                if is_empty && rule != EmptyRule::Prose && !is_json_text {
                    return Err(empty_error(raw, true, ctx));
                }
                let coerced = if is_empty {
                    let json = template.as_ref().or(text_json_tpl.as_ref()).filter(|_| is_json_text);
                    let is_json_value = match json {
                        Some(t) => !t.is_quoted.get(i).copied().unwrap_or(false),
                        None => is_value_of_json_in_text(&segments, i),
                    };
                    if is_json_value { "null".to_string() } else { String::new() }
                } else {
                    coerce_to_string(&val, path, ctx)?
                };
                if rule == EmptyRule::Strict && ctx.is_address_of_change && is_blank(&coerced) && !may_be_empty(filters) && !is_json_text {
                    return Err(empty_error(raw, false, ctx));
                }
                if !is_text && !is_quoted && !is_valid_json(&coerced) {
                    return Err(TemplateError {
                        code: "TEMPLATE_JSON_PARSE_AFTER_RESOLVE",
                        node_id: ctx.vertex_id.to_string(),
                        input_name: ctx.input_name.to_string(),
                        message: invalid_json(&format!("the value of {raw} is not one JSON value"), ctx),
                        variable: None,
                        is_null: false,
                        is_in_filter: false,
                        referenced_node_id: Some(node_id.to_string()),
                    });
                }
                let rendered = if is_quoted {
                    json_string_escape_inner(&coerced)
                } else if is_text {
                    coerced.clone()
                } else {
                    coerced.replace('\r', " ").replace('\n', " ")
                };
                parts.push(rendered);
                plain_parts.push(coerced);
            }
        }
    }

    if rule == EmptyRule::Strict {
        let is_dn = ctx.input_name.to_ascii_lowercase().ends_with("dn");
        if let Some(lost_raw) = ref_of_empty_piece(&segments, &plain_parts, is_dn).filter(|_| !is_json_text) {
            return Err(empty_error(lost_raw, false, ctx));
        }
        if ctx.must_not_be_blank && is_blank(&plain_parts.join("")) {
            if let Some(r) = segments.iter().find_map(|s| match s {
                Segment::Ref { raw, filters, .. } if !may_be_empty(filters) => Some(raw.as_str()),
                _ => None,
            }) {
                return Err(empty_error(r, false, ctx));
            }
        }
        if ctx.input_name == "url" && whole.is_none() {
            if let Some(var_raw) = first_var_raw {
                if count_dot_segments(&plain_parts.join("")) > count_dot_segments(&typed_text(&segments)) {
                    return Err(TemplateError {
                        code: "TEMPLATE_DOT_SEGMENT",
                        node_id: ctx.vertex_id.to_string(),
                        input_name: ctx.input_name.to_string(),
                        message: format!(
                            "The variables in input '{}' of node '{}' bring \".\" or \"..\" as a part of the path, so the address would be another one than you wrote. The request was not sent.",
                            ctx.input_name, ctx.vertex_id
                        ),
                        variable: Some(var_raw.to_string()),
                        is_null: false,
                        is_in_filter: false,
                        referenced_node_id: None,
                    });
                }
                let pieces: Vec<(&str, bool)> = plain_parts
                    .iter()
                    .enumerate()
                    .map(|(i, p)| (p.as_str(), matches!(segments[i], Segment::Literal { .. })))
                    .collect();
                if let Some((at, ch)) = cut_of_url(&pieces, ctx.is_address_of_change) {
                    let vraw = match &segments[at] {
                        Segment::Ref { raw, .. } => raw.clone(),
                        _ => String::new(),
                    };
                    return Err(TemplateError {
                        code: "TEMPLATE_URL_CUT",
                        node_id: ctx.vertex_id.to_string(),
                        input_name: ctx.input_name.to_string(),
                        message: format!(
                            "The variable {vraw} in input '{}' of node '{}' brings a \"{ch}\" into the address. {} The request was not sent. Put a value of the query into Query Parameters. In a path, the value needs {}.",
                            ctx.input_name, ctx.vertex_id,
                            if ch == '#' {
                                "The server never gets what follows a \"#\", so the address would be another one than you wrote."
                            } else {
                                "It ends the path, so the address could be another one than you wrote."
                            },
                            if ch == '#' { "%23 instead of \"#\"" } else { "%3F instead of \"?\"" }
                        ),
                        variable: Some(vraw),
                        is_null: false,
                        is_in_filter: false,
                        referenced_node_id: None,
                    });
                }
            }
        }
    }

    let concatenated = parts.join("");
    if let Some(ref t) = template {
        if t.kind == JsonTplKind::Ndjson {
            for (li, line) in concatenated.split('\n').enumerate() {
                if !line.trim().is_empty() && !is_valid_json(line) {
                    return Err(TemplateError {
                        code: "TEMPLATE_JSON_PARSE_AFTER_RESOLVE",
                        node_id: ctx.vertex_id.to_string(),
                        input_name: ctx.input_name.to_string(),
                        message: invalid_json(&format!("line {}", li + 1), ctx),
                        variable: None,
                        is_null: false,
                        is_in_filter: false,
                        referenced_node_id: None,
                    });
                }
            }
            return Ok(Value::String(concatenated));
        }
        match serde_json::from_str::<Value>(&concatenated) {
            Ok(parsed) => {
                let cleaned = strip_reserved_keys(parsed);
                if !is_text || (!cleaned.is_object() && !cleaned.is_array()) {
                    return Ok(cleaned);
                }
                return Ok(Value::String(plain_parts.join("")));
            }
            Err(e) => {
                if !is_text {
                    return Err(TemplateError {
                        code: "TEMPLATE_JSON_PARSE_AFTER_RESOLVE",
                        node_id: ctx.vertex_id.to_string(),
                        input_name: ctx.input_name.to_string(),
                        message: invalid_json(&e.to_string(), ctx),
                        variable: None,
                        is_null: false,
                        is_in_filter: false,
                        referenced_node_id: None,
                    });
                }
                return Ok(Value::String(plain_parts.join("")));
            }
        }
    }
    Ok(Value::String(concatenated))
}

/// Extract upstream vertex IDs referenced inside templates in a JSON config value.
pub fn collect_template_refs(val: &Value, out: &mut HashSet<String>) {
    match val {
        Value::String(s) if s.contains("{{") => {
            if let Ok(segs) = parse_template(s) {
                for seg in segs {
                    if let Segment::Ref { node_id, .. } = seg {
                        if node_id != "now" && node_id != "$loop" {
                            out.insert(node_id);
                        }
                    }
                }
            }
        }
        Value::Array(arr) => {
            for v in arr {
                collect_template_refs(v, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_template_refs(v, out);
            }
        }
        _ => {}
    }
}
