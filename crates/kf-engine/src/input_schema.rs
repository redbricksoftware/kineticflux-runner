//! Data-driven Zod v4 input validation engine fed directly by A11's exported
//! schema files (`crates/kf-engine/data/input_schemas_v1.json`).
//!
//! Zero per-step schema trees are written by hand: all 920 steps (including the
//! 34 live worker steps and future R4 connectors) share this one checker.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};

pub const MAX_SAFE_INT: f64 = 9_007_199_254_740_991.0;
pub const MIN_SAFE_INT: f64 = -9_007_199_254_740_991.0;

const API_POLLER_DEFAULT_INTERVAL_MS: f64 = 5_000.0;
const API_POLLER_DEFAULT_MAX_ATTEMPTS: f64 = 12.0;
const MAX_STEP_WAIT_MS: f64 = 15.0 * 60.0 * 1000.0;
const BODY_REQUIRES_POST_MESSAGE: &str =
    "body is only supported with method POST — a GET request cannot carry a body";

const BUNDLED_A11_SCHEMAS_JSON: &str = include_str!("../data/input_schemas_v1.json");

/// Single Zod-style validation issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub path: Vec<String>,
    pub message: String,
}

impl ValidationIssue {
    pub fn new(path: Vec<String>, message: impl Into<String>) -> Self {
        Self {
            path,
            message: message.into(),
        }
    }

    pub fn format_short(&self) -> String {
        if self.path.is_empty() {
            self.message.clone()
        } else {
            format!("{}: {}", self.path.join("."), self.message)
        }
    }
}

/// Exact Node error message format from `shared-dto/src/shared/errors/engine-error.ts:27`.
pub fn format_vertex_validation_error(vertex_id: &str, issues: &[ValidationIssue]) -> String {
    let joined = issues
        .iter()
        .map(|i| format!("{}: {}", i.path.join("."), i.message))
        .collect::<Vec<_>>()
        .join("; ");
    format!("Validation failed at vertex '{vertex_id}' (input): {joined}")
}

/// Zod v4 `received <type>` label for a JSON value (`None` = JS `undefined`).
fn received_type(val: Option<&Value>) -> &'static str {
    match val {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    }
}

/// JS `typeof` label (used by `core.json-transform` `merge` refinement).
fn js_typeof(val: &Value) -> &'static str {
    match val {
        Value::Null => "object",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "object",
        Value::Object(_) => "object",
    }
}

/// Exact Zod v4 UUID regex (rejects braces, `urn:uuid:`, missing dashes, wrong version/variant;
/// allows nil and max UUIDs).
pub fn is_zod_v4_uuid(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$",
        )
        .expect("valid zod v4 uuid regex")
    })
    .is_match(s)
}

/// Exact Zod v4 email regex (`z.regexes.email`).
pub fn is_zod_v4_email(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$",
        )
        .expect("valid zod v4 email regex")
    })
    .is_match(s)
}

/// Exact Zod v4 ISO 8601 datetime regex (`z.regexes.datetime({ offset: true })`).
pub fn is_zod_v4_datetime(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:(?:\d\d[2468][048]|\d\d[13579][26]|\d\d0[48]|[02468][048]00|[13579][26]00)-02-29|\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)|(?:02)-(?:0[1-9]|1\d|2[0-8])))T(?:(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|([+-](?:[01]\d|2[0-3]):[0-5]\d)))$",
        )
        .expect("valid zod v4 datetime regex")
    })
    .is_match(s)
}

/// Exact ECMAScript `String.prototype.trim()` whitespace code points (25 total).
/// Unlike Rust's `char::is_whitespace`, this includes U+FEFF (BOM) and excludes U+0085 (NEL).
pub fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'
            | '\u{000A}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000D}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

/// Trim leading and trailing whitespace using exact JavaScript `String.prototype.trim()` rules.
pub fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_whitespace)
}

/// WHATWG/Zod v4 URL check (`new URL(s)`).
pub fn is_zod_v4_url(s: &str) -> bool {
    let trimmed = js_trim(s);
    if trimmed.is_empty() {
        return false;
    }
    url::Url::parse(trimmed).is_ok()
}

fn js_array_to_string(arr: &[Value]) -> String {
    let mut out = String::new();
    for (i, item) in arr.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match item {
            Value::Null => {}
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Number(n) => {
                if n.as_f64() == Some(0.0) {
                    out.push('0');
                } else {
                    out.push_str(&n.to_string());
                }
            }
            Value::String(s) => out.push_str(s),
            Value::Array(inner) => out.push_str(&js_array_to_string(inner)),
            Value::Object(_) => out.push_str("[object Object]"),
        }
    }
    out
}

/// Exact JS `Number(v)` coercion used by Zod v4 `z.coerce.number()`.
/// Returns `f64::NAN` when JS produces `NaN`.
pub fn js_coerce_number(val: &Value) -> f64 {
    match val {
        Value::Null => 0.0,
        Value::Bool(false) => 0.0,
        Value::Bool(true) => 1.0,
        Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
        Value::String(s) => crate::js_number::js_string_to_number(s).unwrap_or(f64::NAN),
        Value::Array(arr) => js_coerce_number(&Value::String(js_array_to_string(arr))),
        Value::Object(_) => f64::NAN,
    }
}

// ── A11 JSON Schema AST ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct A11StepDoc {
    #[serde(rename = "componentId")]
    pub component_id: String,
    pub version: u64,
    pub schema: A11Node,
    #[serde(rename = "byHand", default)]
    pub by_hand: Vec<A11ByHand>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct A11ByHand {
    pub kind: String,
    pub path: String,
    #[serde(default)]
    pub canonical: String,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct A11Bound {
    pub value: f64,
    pub inclusive: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct A11Pattern {
    pub source: String,
    #[serde(default)]
    pub flags: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct A11Node {
    pub kind: String,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub nullable: bool,
    #[serde(rename = "hasDefault", default)]
    pub has_default: bool,
    #[serde(rename = "defaultValue", default)]
    pub default_value: Value,
    #[serde(default)]
    pub trim: bool,
    #[serde(default)]
    pub coerce: bool,
    #[serde(default)]
    pub int: bool,
    #[serde(default)]
    pub min: Option<A11Bound>,
    #[serde(default)]
    pub max: Option<A11Bound>,
    #[serde(rename = "minLength", default)]
    pub min_length: Option<usize>,
    #[serde(rename = "maxLength", default)]
    pub max_length: Option<usize>,
    #[serde(rename = "exactLength", default)]
    pub exact_length: Option<usize>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub pattern: Option<A11Pattern>,
    #[serde(default)]
    pub values: Option<Vec<Value>>,
    #[serde(default)]
    pub element: Option<Box<A11Node>>,
    #[serde(default)]
    pub key: Option<Box<A11Node>>,
    #[serde(default)]
    pub value: Option<Box<A11Node>>,
    #[serde(rename = "unknownFields", default)]
    pub unknown_fields: Option<String>,
    #[serde(rename = "fieldOrder", default)]
    pub field_order: Option<Vec<String>>,
    #[serde(default)]
    pub fields: Option<HashMap<String, A11Node>>,
    #[serde(default)]
    pub options: Option<Vec<A11Node>>,
    #[serde(rename = "customKind", default)]
    pub custom_kind: Option<String>,
    #[serde(default)]
    pub errors: HashMap<String, String>,
}

fn load_a11_schemas() -> &'static HashMap<String, A11StepDoc> {
    static SCHEMAS: OnceLock<HashMap<String, A11StepDoc>> = OnceLock::new();
    SCHEMAS.get_or_init(|| {
        serde_json::from_str::<HashMap<String, A11StepDoc>>(BUNDLED_A11_SCHEMAS_JSON)
            .expect("bundled A11 input_schemas_v1.json must be valid JSON")
    })
}

/// Returns the A11 schema document for `component_id`, if present.
pub fn get_step_schema(component_id: &str) -> Option<&'static A11StepDoc> {
    load_a11_schemas().get(component_id)
}

/// Returns `true` when `component_id` has a bundled A11 input schema.
pub fn has_step_schema(component_id: &str) -> bool {
    load_a11_schemas().contains_key(component_id)
}

fn http_request_v10_doc() -> &'static A11StepDoc {
    static V10: OnceLock<A11StepDoc> = OnceLock::new();
    V10.get_or_init(|| {
        let mut doc = load_a11_schemas()
            .get("kineticflux.http_request")
            .expect("kineticflux.http_request missing from A11 bundle")
            .clone();
        doc.version = 10;
        if let Some(fields) = doc.schema.fields.as_mut() {
            if let Some(conn) = fields.get_mut("connectorInstanceId") {
                conn.optional = true;
            }
        }
        doc
    })
}

fn push_path(base: &[String], seg: &str) -> Vec<String> {
    let mut p = Vec::with_capacity(base.len() + 1);
    p.extend_from_slice(base);
    p.push(seg.to_string());
    p
}

fn err_msg(node: &A11Node, key: &str, received: Option<&Value>, fallback: impl FnOnce() -> String) -> String {
    match node.errors.get(key) {
        Some(template) => template.replace("<type>", received_type(received)),
        None => fallback(),
    }
}

fn f64_to_json_value(f: f64) -> Value {
    let f = if f == 0.0 { 0.0 } else { f };
    if f.is_finite() {
        if f.fract() == 0.0 && (MIN_SAFE_INT..=MAX_SAFE_INT).contains(&f) {
            Value::Number(serde_json::Number::from(f as i64))
        } else {
            serde_json::Number::from_f64(f)
                .map(Value::Number)
                .unwrap_or(Value::Null)
        }
    } else {
        Value::Null
    }
}

fn format_bound_num(v: f64) -> String {
    if v.is_finite() && v.fract() == 0.0 && v.abs() < 1e20 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

fn matches_a11_regex(pattern: &str, flags: &str, s: &str) -> bool {
    static CACHE: OnceLock<Mutex<HashMap<(String, String), fancy_regex::Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (pattern.to_string(), flags.to_string());
    let mut guard = cache.lock().expect("a11 regex cache lock");
    let re = guard.entry(key).or_insert_with(|| {
        let mut pat = String::new();
        if flags.contains('i') {
            pat.push_str("(?i)");
        }
        if flags.contains('m') {
            pat.push_str("(?m)");
        }
        if flags.contains('s') {
            pat.push_str("(?s)");
        }
        pat.push_str(pattern);
        fancy_regex::Regex::new(&pat)
            .unwrap_or_else(|_| fancy_regex::Regex::new(r"(?!)").unwrap())
    });
    re.is_match(s).unwrap_or(false)
}

fn is_bytes_value(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if obj.len() == 1 && obj.get("$bytes").is_some_and(Value::is_string) {
        return true;
    }
    obj.get("type").and_then(Value::as_str) == Some("Buffer")
        && obj.get("data").is_some_and(Value::is_array)
}

fn is_runtime_bytes_value(v: &Value) -> bool {
    use base64::Engine;
    if is_bytes_value(v) {
        return true;
    }
    match v {
        Value::String(s) => base64::engine::general_purpose::STANDARD.decode(s).is_ok(),
        Value::Array(arr) => arr.iter().all(|item| item.as_u64().is_some_and(|n| n <= 255)),
        _ => false,
    }
}

fn is_blank_is_missing_path(doc: &A11StepDoc, path: &[String]) -> bool {
    if path.is_empty() || doc.by_hand.is_empty() {
        return false;
    }
    let joined = path.join(".");
    doc.by_hand.iter().any(|bh| {
        bh.kind == "transform"
            && bh.canonical.starts_with("blankIsMissing")
            && bh.path == joined
    })
}

/// Port of `runner/src/connectors/_textList.ts::parseTextList`.
pub fn parse_text_list(value: &str) -> Vec<String> {
    let text = js_trim(value);
    if text.starts_with('[') {
        if let Ok(Value::Array(list)) = serde_json::from_str::<Value>(text) {
            return list
                .into_iter()
                .map(|item| match item {
                    Value::String(s) => s,
                    other => serde_json::to_string(&other).unwrap_or_else(|_| other.to_string()),
                })
                .map(|s| js_trim(&s).to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    text.split(',')
        .map(|item| js_trim(item).to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_parse_text_list_path(doc: &A11StepDoc, path: &[String], opt_idx: Option<usize>) -> bool {
    if path.is_empty() || doc.by_hand.is_empty() {
        return false;
    }
    let joined = path.join(".");
    let target = match opt_idx {
        Some(i) => format!("{joined}|{i}"),
        None => joined,
    };
    doc.by_hand.iter().any(|bh| {
        bh.kind == "transform"
            && bh.canonical.starts_with("parseTextList")
            && bh.path == target
    })
}

fn format_literal_value(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| v.to_string())
}

fn json_eq_primitive(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            na.as_f64() == nb.as_f64()
        }
        _ => a == b,
    }
}

/// Core data-driven Zod v4 validator over an A11 AST node.
pub fn validate_a11_node(
    doc: &A11StepDoc,
    node: &A11Node,
    val: Option<&Value>,
    path: &[String],
    exempt_root_fields: Option<&HashSet<&str>>,
    issues: &mut Vec<ValidationIssue>,
) -> Option<Value> {
    validate_a11_node_inner(doc, node, val, path, exempt_root_fields, false, issues)
}

fn validate_a11_node_inner(
    doc: &A11StepDoc,
    node: &A11Node,
    val: Option<&Value>,
    path: &[String],
    exempt_root_fields: Option<&HashSet<&str>>,
    runtime_bytes: bool,
    issues: &mut Vec<ValidationIssue>,
) -> Option<Value> {
    // `blankIsMissing`: empty/whitespace string treated as `undefined` before default/optional.
    let val = match val {
        Some(Value::String(s)) if js_trim(s).is_empty() && is_blank_is_missing_path(doc, path) => None,
        other => other,
    };

    // Zod v4 wrapper handling: missing (`undefined`) resolves default or optional first.
    if val.is_none() {
        if node.has_default {
            return Some(node.default_value.clone());
        }
        if node.optional {
            return None;
        }
    }

    // Nullable passes `null` through verbatim (when not already handled above).
    if matches!(val, Some(Value::Null)) && node.nullable {
        return Some(Value::Null);
    }

    match node.kind.as_str() {
        "unknown" | "any" => {
            if val.is_none() && !node.optional {
                issues.push(ValidationIssue::new(
                    path.to_vec(),
                    "Invalid input: expected nonoptional, received undefined",
                ));
            }
            val.cloned()
        }
        "boolean" => {
            if !matches!(val, Some(Value::Bool(_))) {
                issues.push(ValidationIssue::new(
                    path.to_vec(),
                    err_msg(node, "type", val, || {
                        format!(
                            "Invalid input: expected boolean, received {}",
                            received_type(val)
                        )
                    }),
                ));
            }
            val.cloned()
        }
        "string" => {
            let Some(Value::String(s)) = val else {
                issues.push(ValidationIssue::new(
                    path.to_vec(),
                    err_msg(node, "type", val, || {
                        format!(
                            "Invalid input: expected string, received {}",
                            received_type(val)
                        )
                    }),
                ));
                // Zod v4 still runs `minLength`/`maxLength`/`exactLength` checks on arrays.
                if let Some(Value::Array(arr)) = val {
                    if let Some(exact) = node.exact_length {
                        if arr.len() != exact {
                            let msg = match node.errors.get("exactLength") {
                                Some(t)
                                    if !t.starts_with("Invalid length: expected string")
                                        && !t.starts_with("Too small/big: expected string") =>
                                {
                                    t.replace("<type>", received_type(val))
                                }
                                _ if arr.len() < exact => {
                                    format!("Too small: expected array to have exactly {exact} items")
                                }
                                _ => {
                                    format!("Too big: expected array to have exactly {exact} items")
                                }
                            };
                            issues.push(ValidationIssue::new(path.to_vec(), msg));
                        }
                    }
                    if let Some(lo) = node.min_length {
                        if arr.len() < lo {
                            let msg = match node.errors.get("minLength") {
                                Some(t) if !t.starts_with("Too small: expected string") => {
                                    t.replace("<type>", received_type(val))
                                }
                                _ => format!("Too small: expected array to have >={lo} items"),
                            };
                            issues.push(ValidationIssue::new(path.to_vec(), msg));
                        }
                    }
                    if let Some(hi) = node.max_length {
                        if arr.len() > hi {
                            let msg = match node.errors.get("maxLength") {
                                Some(t) if !t.starts_with("Too big: expected string") => {
                                    t.replace("<type>", received_type(val))
                                }
                                _ => format!("Too big: expected array to have <={hi} items"),
                            };
                            issues.push(ValidationIssue::new(path.to_vec(), msg));
                        }
                    }
                }
                return val.cloned();
            };

            let mut out_s = s.as_str();
            if node.trim {
                out_s = js_trim(out_s);
            }

            // Zod v4 counts Unicode code points (`[...s].length`), not UTF-16 code units.
            let char_len = out_s.chars().count();
            if let Some(exact) = node.exact_length {
                if char_len != exact {
                    let msg = match node.errors.get("exactLength") {
                        Some(t) if !t.starts_with("Too small/big: expected string") => {
                            t.replace("<type>", received_type(val))
                        }
                        _ if char_len < exact => {
                            format!("Too small: expected string to have exactly {exact} characters")
                        }
                        _ => {
                            format!("Too big: expected string to have exactly {exact} characters")
                        }
                    };
                    issues.push(ValidationIssue::new(path.to_vec(), msg));
                }
            }
            if let Some(lo) = node.min_length {
                if char_len < lo {
                    issues.push(ValidationIssue::new(
                        path.to_vec(),
                        err_msg(node, "minLength", val, || {
                            format!("Too small: expected string to have >={lo} characters")
                        }),
                    ));
                }
            }
            if let Some(hi) = node.max_length {
                if char_len > hi {
                    issues.push(ValidationIssue::new(
                        path.to_vec(),
                        err_msg(node, "maxLength", val, || {
                            format!("Too big: expected string to have <={hi} characters")
                        }),
                    ));
                }
            }
            if let Some(fmt) = node.format.as_deref() {
                match fmt {
                    "url" => {
                        if !is_zod_v4_url(out_s) {
                            issues.push(ValidationIssue::new(
                                path.to_vec(),
                                err_msg(node, "format", val, || "Invalid URL".to_string()),
                            ));
                        } else {
                            out_s = js_trim(out_s);
                        }
                    }
                    "uuid" => {
                        if !is_zod_v4_uuid(out_s) {
                            issues.push(ValidationIssue::new(
                                path.to_vec(),
                                err_msg(node, "format", val, || "Invalid UUID".to_string()),
                            ));
                        }
                    }
                    "email" => {
                        if !is_zod_v4_email(out_s) {
                            issues.push(ValidationIssue::new(
                                path.to_vec(),
                                err_msg(node, "format", val, || "Invalid email address".to_string()),
                            ));
                        }
                    }
                    "datetime" => {
                        if !is_zod_v4_datetime(out_s) {
                            issues.push(ValidationIssue::new(
                                path.to_vec(),
                                err_msg(node, "format", val, || "Invalid ISO datetime".to_string()),
                            ));
                        }
                    }
                    "regex" => {
                        if let Some(ref pat) = node.pattern {
                            if !matches_a11_regex(&pat.source, &pat.flags, out_s) {
                                issues.push(ValidationIssue::new(
                                    path.to_vec(),
                                    err_msg(node, "format", val, || {
                                        format!("Invalid string: must match pattern /{}/{}", pat.source, pat.flags)
                                    }),
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
            if is_parse_text_list_path(doc, path, None) {
                let items = parse_text_list(out_s).into_iter().map(Value::String).collect();
                Some(Value::Array(items))
            } else {
                Some(Value::String(out_s.to_string()))
            }
        }
        "number" => {
            let f = if node.coerce {
                match val {
                    None => f64::NAN,
                    Some(v) => js_coerce_number(v),
                }
            } else {
                match val {
                    Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
                    other => {
                        issues.push(ValidationIssue::new(
                            path.to_vec(),
                            err_msg(node, "type", other, || {
                                format!(
                                    "Invalid input: expected number, received {}",
                                    received_type(other)
                                )
                            }),
                        ));
                        return val.cloned();
                    }
                }
            };

            if !f.is_finite() {
                let msg = if f.is_nan() {
                    "Invalid input: expected number, received NaN"
                } else if f.is_sign_positive() {
                    "Invalid input: expected number, received Infinity"
                } else {
                    "Invalid input: expected number, received -Infinity"
                };
                issues.push(ValidationIssue::new(path.to_vec(), msg));
                return Some(f64_to_json_value(f));
            }

            let mut is_non_int_float = false;
            if node.int {
                if f > MAX_SAFE_INT {
                    issues.push(ValidationIssue::new(
                        path.to_vec(),
                        "Too big: expected int to be <=9007199254740991",
                    ));
                } else if f < MIN_SAFE_INT {
                    issues.push(ValidationIssue::new(
                        path.to_vec(),
                        "Too small: expected int to be >=-9007199254740991",
                    ));
                } else if f.fract() != 0.0 {
                    is_non_int_float = true;
                    issues.push(ValidationIssue::new(
                        path.to_vec(),
                        err_msg(node, "int", val, || {
                            "Invalid input: expected int, received number".to_string()
                        }),
                    ));
                }
            }
            if !is_non_int_float {
                if let Some(ref b) = node.min {
                    let fail = if b.inclusive { f < b.value } else { f <= b.value };
                    if fail {
                        let op = if b.inclusive { ">=" } else { ">" };
                        issues.push(ValidationIssue::new(
                            path.to_vec(),
                            err_msg(node, "min", val, || {
                                format!(
                                    "Too small: expected number to be {op}{}",
                                    format_bound_num(b.value)
                                )
                            }),
                        ));
                    }
                }
                if let Some(ref b) = node.max {
                    let fail = if b.inclusive { f > b.value } else { f >= b.value };
                    if fail {
                        let op = if b.inclusive { "<=" } else { "<" };
                        issues.push(ValidationIssue::new(
                            path.to_vec(),
                            err_msg(node, "max", val, || {
                                format!(
                                    "Too big: expected number to be {op}{}",
                                    format_bound_num(b.value)
                                )
                            }),
                        ));
                    }
                }
            }
            Some(f64_to_json_value(f))
        }
        "enum" => {
            let values = node.values.as_deref().unwrap_or(&[]);
            let matched = val.is_some_and(|v| values.iter().any(|opt| json_eq_primitive(v, opt)));
            if !matched {
                let msg = match node.errors.get("enum") {
                    Some(t) if !t.starts_with("Invalid option: expected one of") => {
                        t.replace("<type>", received_type(val))
                    }
                    _ => match node.errors.get("type") {
                        Some(t) => t.replace("<type>", received_type(val)),
                        None => err_msg(node, "enum", val, || {
                            let opts = values
                                .iter()
                                .map(format_literal_value)
                                .collect::<Vec<_>>()
                                .join("|");
                            format!("Invalid option: expected one of {opts}")
                        }),
                    },
                };
                issues.push(ValidationIssue::new(path.to_vec(), msg));
            }
            val.cloned()
        }
        "literal" => {
            let values = node.values.as_deref().unwrap_or(&[]);
            let matched = val.is_some_and(|v| values.iter().any(|opt| json_eq_primitive(v, opt)));
            if !matched {
                issues.push(ValidationIssue::new(
                    path.to_vec(),
                    err_msg(node, "literal", val, || {
                        let opts = values
                            .iter()
                            .map(format_literal_value)
                            .collect::<Vec<_>>()
                            .join("|");
                        format!("Invalid input: expected {opts}")
                    }),
                ));
            }
            val.cloned()
        }
        "array" => {
            let Some(Value::Array(arr)) = val else {
                issues.push(ValidationIssue::new(
                    path.to_vec(),
                    err_msg(node, "type", val, || {
                        format!(
                            "Invalid input: expected array, received {}",
                            received_type(val)
                        )
                    }),
                ));
                // Zod v4 still runs `minLength`/`maxLength`/`exactLength` checks on strings.
                if let Some(Value::String(s)) = val {
                    // Zod v4 counts Unicode code points (`[...s].length`), not UTF-16 code units.
                    let char_len = s.chars().count();
                    if let Some(exact) = node.exact_length {
                        if char_len != exact {
                            let msg = match node.errors.get("exactLength") {
                                Some(t) if !t.starts_with("Invalid length: expected array") => {
                                    t.replace("<type>", received_type(val))
                                }
                                _ => format!("Invalid length: expected string to have {exact} characters"),
                            };
                            issues.push(ValidationIssue::new(path.to_vec(), msg));
                        }
                    }
                    if let Some(lo) = node.min_length {
                        if char_len < lo {
                            let msg = match node.errors.get("minLength") {
                                Some(t) if !t.starts_with("Too small: expected array") => {
                                    t.replace("<type>", received_type(val))
                                }
                                _ => format!("Too small: expected string to have >={lo} characters"),
                            };
                            issues.push(ValidationIssue::new(path.to_vec(), msg));
                        }
                    }
                    if let Some(hi) = node.max_length {
                        if char_len > hi {
                            let msg = match node.errors.get("maxLength") {
                                Some(t) if !t.starts_with("Too big: expected array") => {
                                    t.replace("<type>", received_type(val))
                                }
                                _ => format!("Too big: expected string to have <={hi} characters"),
                            };
                            issues.push(ValidationIssue::new(path.to_vec(), msg));
                        }
                    }
                }
                return val.cloned();
            };
            let out = if let Some(ref elem) = node.element {
                let mut out = Vec::with_capacity(arr.len());
                for (i, item) in arr.iter().enumerate() {
                    let p = push_path(path, &i.to_string());
                    if let Some(v) = validate_a11_node_inner(doc, elem, Some(item), &p, None, runtime_bytes, issues) {
                        out.push(v);
                    }
                }
                Value::Array(out)
            } else {
                Value::Array(arr.clone())
            };
            // Zod v4 runs array length checks after validating elements.
            if let Some(lo) = node.min_length {
                if arr.len() < lo {
                    issues.push(ValidationIssue::new(
                        path.to_vec(),
                        err_msg(node, "minLength", val, || {
                            format!("Too small: expected array to have >={lo} items")
                        }),
                    ));
                }
            }
            if let Some(hi) = node.max_length {
                if arr.len() > hi {
                    issues.push(ValidationIssue::new(
                        path.to_vec(),
                        err_msg(node, "maxLength", val, || {
                            format!("Too big: expected array to have <={hi} items")
                        }),
                    ));
                }
            }
            Some(out)
        }
        "record" => {
            let Some(Value::Object(map)) = val else {
                issues.push(ValidationIssue::new(
                    path.to_vec(),
                    err_msg(node, "type", val, || {
                        format!(
                            "Invalid input: expected record, received {}",
                            received_type(val)
                        )
                    }),
                ));
                return val.cloned();
            };
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let p = push_path(path, k);
                if let Some(ref key_schema) = node.key {
                    let kv = Value::String(k.clone());
                    let _ = validate_a11_node_inner(doc, key_schema, Some(&kv), &p, None, runtime_bytes, issues);
                }
                if let Some(ref val_schema) = node.value {
                    if let Some(cv) = validate_a11_node_inner(doc, val_schema, Some(v), &p, None, runtime_bytes, issues)
                    {
                        out.insert(k.clone(), cv);
                    }
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
            Some(Value::Object(out))
        }
        "object" => {
            let Some(Value::Object(map)) = val else {
                issues.push(ValidationIssue::new(
                    path.to_vec(),
                    err_msg(node, "type", val, || {
                        format!(
                            "Invalid input: expected object, received {}",
                            received_type(val)
                        )
                    }),
                ));
                return val.cloned();
            };
            let fields = node.fields.as_ref();
            let order: Vec<&str> = match node.field_order {
                Some(ref o) => o.iter().map(String::as_str).collect(),
                None => fields
                    .map(|m| m.keys().map(String::as_str).collect())
                    .unwrap_or_default(),
            };
            let mut out = serde_json::Map::with_capacity(order.len());
            for name in &order {
                if path.is_empty()
                    && exempt_root_fields.is_some_and(|set| set.contains(name))
                {
                    if let Some(v) = map.get(*name) {
                        out.insert((*name).to_string(), v.clone());
                    }
                    continue;
                }
                if let Some(fschema) = fields.and_then(|m| m.get(*name)) {
                    let p = push_path(path, name);
                    if doc.component_id == "clickup.clickup_create_task"
                        && path.is_empty()
                        && *name == "assignees"
                    {
                        if let Some(Value::Array(arr)) = map.get(*name) {
                            let mut parsed = Vec::with_capacity(arr.len());
                            let mut bad = false;
                            for (i, elem) in arr.iter().enumerate() {
                                if elem.as_str() == Some(CLICKUP_NAN_SENTINEL) {
                                    bad = true;
                                    issues.push(ValidationIssue::new(
                                        vec!["assignees".to_string(), i.to_string()],
                                        "Invalid input: expected number, received NaN",
                                    ));
                                } else if let Some(v) = validate_a11_node_inner(
                                    doc,
                                    fschema.element.as_deref().unwrap_or(fschema),
                                    Some(elem),
                                    &push_path(&p, &i.to_string()),
                                    None,
                                    runtime_bytes,
                                    issues,
                                ) {
                                    parsed.push(v);
                                }
                            }
                            if !bad {
                                out.insert((*name).to_string(), Value::Array(parsed));
                            }
                            continue;
                        }
                    }
                    if let Some(cv) =
                        validate_a11_node_inner(doc, fschema, map.get(*name), &p, None, runtime_bytes, issues)
                    {
                        // Field-level `.refine()` runs when the field itself is validated,
                        // even if sibling fields fail.
                        if doc.component_id == "core.template-render"
                            && path.is_empty()
                            && *name == "data"
                            && !matches!(cv, Value::Null | Value::Object(_) | Value::Array(_))
                        {
                            issues.push(ValidationIssue::new(
                                p,
                                "Data must be an object, whose keys are the variables of the template, or a list",
                            ));
                        }
                        out.insert((*name).to_string(), cv);
                    }
                }
            }

            let mode = node.unknown_fields.as_deref().unwrap_or("strip");
            if mode == "passthrough" {
                for (k, v) in map {
                    if !fields.is_some_and(|m| m.contains_key(k)) {
                        out.insert(k.clone(), v.clone());
                    }
                }
            } else if mode == "strict" {
                let extra: Vec<String> = map
                    .keys()
                    .filter(|k| !fields.is_some_and(|m| m.contains_key(*k)))
                    .cloned()
                    .collect();
                if !extra.is_empty() {
                    let joined = extra
                        .iter()
                        .map(|k| format!("\"{k}\""))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let msg = err_msg(node, "unknownFields", val, || {
                        if extra.len() == 1 {
                            format!("Unrecognized key: {joined}")
                        } else {
                            format!("Unrecognized keys: {joined}")
                        }
                    });
                    issues.push(ValidationIssue::new(path.to_vec(), msg));
                }
            }
            Some(Value::Object(out))
        }
        "union" => {
            let options = node.options.as_deref().unwrap_or(&[]);
            let mut type_matched_errors: Vec<Vec<ValidationIssue>> = Vec::new();
            for (opt_idx, opt) in options.iter().enumerate() {
                let mut trial = Vec::new();
                let res = validate_a11_node_inner(doc, opt, val, path, None, runtime_bytes, &mut trial);
                if trial.is_empty() {
                    if let Some(Value::String(ref s)) = res {
                        if is_parse_text_list_path(doc, path, Some(opt_idx)) {
                            let items = parse_text_list(s).into_iter().map(Value::String).collect();
                            return Some(Value::Array(items));
                        }
                    }
                    return res;
                }
                let kind_matches = match (opt.kind.as_str(), val) {
                    ("string", Some(Value::String(_))) => true,
                    ("number", Some(Value::Number(_))) => true,
                    ("boolean", Some(Value::Bool(_))) => true,
                    ("array", Some(Value::Array(_))) => true,
                    ("object", Some(Value::Object(_))) => true,
                    ("record", Some(Value::Object(_))) => true,
                    _ => false,
                };
                if kind_matches {
                    type_matched_errors.push(trial);
                }
            }
            // In Zod v4, when a union of distinct JS types (e.g. string | number) receives a
            // value matching one branch's JS type that only fails a refinement/constraint
            // (not `invalid_type`), report that single branch's issues instead of generic union error.
            if type_matched_errors.len() == 1
                && type_matched_errors[0]
                    .iter()
                    .all(|i| !i.message.starts_with("Invalid input: expected "))
            {
                issues.extend(type_matched_errors.pop().unwrap());
            } else if !options.is_empty()
                && options.iter().all(|o| o.kind == "object")
                && !matches!(val, Some(Value::Object(_)))
                && node.errors.get("union").map(String::as_str).unwrap_or("Invalid input") == "Invalid input"
            {
                // Zod v4 z.discriminatedUnion of objects reports expected object for non-object values.
                issues.push(ValidationIssue::new(
                    path.to_vec(),
                    format!("Invalid input: expected object, received {}", received_type(val)),
                ));
            } else {
                issues.push(ValidationIssue::new(
                    path.to_vec(),
                    err_msg(node, "union", val, || "Invalid input".to_string()),
                ));
            }
            val.cloned()
        }
        "custom" => {
            if node.custom_kind.as_deref() == Some("bytes") {
                let ok = if runtime_bytes {
                    val.is_some_and(is_runtime_bytes_value)
                } else {
                    val.is_some_and(is_bytes_value)
                };
                if ok {
                    return val.cloned();
                }
                let is_instanceof = doc.component_id != "core.file-upload"
                    && doc
                        .by_hand
                        .iter()
                        .any(|bh| bh.kind == "custom" && bh.canonical.contains("instanceof"));
                let msg = if is_instanceof {
                    format!(
                        "Invalid input: expected Uint8Array, received {}",
                        received_type(val)
                    )
                } else {
                    "Invalid input".to_string()
                };
                issues.push(ValidationIssue::new(path.to_vec(), msg));
                return val.cloned();
            }
            val.cloned()
        }
        _ => val.cloned(),
    }
}

/// Checks whether a JSON value is a string containing a JSON object/array literal
/// (matching `http-request.component.ts` `superRefine` for `bodyType: "json"`).
fn is_json_text_value(v: &Value) -> bool {
    let Some(s) = v.as_str() else {
        return false;
    };
    let trimmed = js_trim(s);
    if trimmed.is_empty() {
        return false;
    }
    let first = trimmed.as_bytes()[0];
    if first != b'{' && first != b'[' {
        return false;
    }
    serde_json::from_str::<Value>(trimmed).is_ok()
}

/// Run the live-step JS `refine` / `superRefine` predicates after base A11 parsing succeeds.
fn run_live_refinements(
    component_id: &str,
    parsed: &Value,
    exempt_root_fields: Option<&HashSet<&str>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(obj) = parsed.as_object() else {
        return;
    };
    let is_exempt = |name: &str| exempt_root_fields.is_some_and(|s| s.contains(name));

    match component_id {
        "kineticflux.http_request" => {
            if is_exempt("body") {
                return;
            }
            let method = obj.get("method").and_then(Value::as_str).unwrap_or("GET");
            let body_type = obj.get("bodyType").and_then(Value::as_str).unwrap_or("none");
            if body_type == "json"
                && !matches!(method, "GET" | "HEAD")
                && obj.get("body").is_some_and(is_json_text_value)
            {
                issues.push(ValidationIssue::new(
                    vec!["body".to_string()],
                    "The body is JSON as text, which the json body type would encode a second time. Choose the raw body type and set the Content-Type header, or parse the text with JSON Transform first.",
                ));
            }
        }
        "core.merge" => {
            let mode = obj.get("mode").and_then(Value::as_str).unwrap_or("");
            if mode != "concat" {
                if !is_exempt("leftKey")
                    && !obj
                        .get("leftKey")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !js_trim(s).is_empty())
                {
                    issues.push(ValidationIssue::new(
                        vec!["leftKey".to_string()],
                        "leftKey is required when mode is not \"concat\"",
                    ));
                }
                if !is_exempt("rightKey")
                    && !obj
                        .get("rightKey")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !js_trim(s).is_empty())
                {
                    issues.push(ValidationIssue::new(
                        vec!["rightKey".to_string()],
                        "rightKey is required when mode is not \"concat\"",
                    ));
                }
            }
        }
        "core.json-transform" => {
            if obj.get("operation").and_then(Value::as_str) != Some("merge") {
                return;
            }
            for name in ["data", "secondData"] {
                if is_exempt(name) {
                    continue;
                }
                if let Some(v) = obj.get(name) {
                    if !matches!(v, Value::Null | Value::Object(_) | Value::Array(_)) {
                        issues.push(ValidationIssue::new(
                            vec![name.to_string()],
                            format!(
                                "merge needs an object or a list, got a {}. Turn JSON text into one with the parse operation first.",
                                js_typeof(v)
                            ),
                        ));
                    }
                }
            }
        }
        "core.api-poller" => {
            let method = obj.get("method").and_then(Value::as_str).unwrap_or("GET");
            if !is_exempt("body") && obj.contains_key("body") && method != "POST" {
                issues.push(ValidationIssue::new(
                    vec!["body".to_string()],
                    BODY_REQUIRES_POST_MESSAGE,
                ));
            }
            let interval_ms = obj
                .get("intervalMs")
                .and_then(Value::as_f64)
                .unwrap_or(API_POLLER_DEFAULT_INTERVAL_MS);
            let max_attempts = obj
                .get("maxAttempts")
                .and_then(Value::as_f64)
                .unwrap_or(API_POLLER_DEFAULT_MAX_ATTEMPTS);
            let wait_ms = interval_ms * (max_attempts - 1.0);
            if wait_ms > MAX_STEP_WAIT_MS {
                let mins = crate::hash::format_js_number((wait_ms / 60_000.0).ceil());
                let max_mins = (MAX_STEP_WAIT_MS / 60_000.0) as i64;
                issues.push(ValidationIssue::new(
                    vec!["maxAttempts".to_string()],
                    format!(
                        "This many attempts with this interval take {mins} minutes. The poller can wait {max_mins} minutes at most: lower maxAttempts or intervalMs, or start a flow on a schedule instead"
                    ),
                ));
            }
        }
        "core.template-render" => {
            // Field-level refine for `data` already runs inside object field validation.
        }
        "core.vector-search" => {
            let op = obj.get("operation").and_then(Value::as_str).unwrap_or("");
            if op == "query" {
                let ok = obj
                    .get("queryVector")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                if !ok && !is_exempt("queryVector") {
                    issues.push(ValidationIssue::new(
                        Vec::new(),
                        "queryVector is required for operation=query",
                    ));
                }
            }
            if op == "upsert" {
                let ok = obj
                    .get("documents")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                if !ok && !is_exempt("documents") {
                    issues.push(ValidationIssue::new(
                        Vec::new(),
                        "documents must contain at least one entry for operation=upsert",
                    ));
                }
            }
        }
        "weaviate.weaviate_search" => {
            let mode = obj
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("nearVector");
            if mode == "nearVector"
                && !is_exempt("vector")
                && !obj
                    .get("vector")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
            {
                issues.push(ValidationIssue::new(
                    Vec::new(),
                    "vector is required for nearVector mode",
                ));
            }
            if mode == "hybrid"
                && !is_exempt("query")
                && !obj
                    .get("query")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !js_trim(s).is_empty())
            {
                issues.push(ValidationIssue::new(
                    Vec::new(),
                    "query is required for hybrid mode",
                ));
            }
            if !is_exempt("certainty")
                && !is_exempt("distance")
                && obj
                    .get("certainty")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                && obj
                    .get("distance")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            {
                issues.push(ValidationIssue::new(
                    Vec::new(),
                    "certainty and distance are mutually exclusive",
                ));
            }
        }
        "qdrant.qdrant_delete_vectors" => {
            if !is_exempt("ids") && !is_exempt("filter") {
                let has_ids = obj
                    .get("ids")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                let has_filter = obj.get("filter").is_some_and(qdrant_selects_points);
                if !has_ids && !has_filter {
                    issues.push(ValidationIssue::new(
                        Vec::new(),
                        "Provide ids, or a filter with a condition at every level. Qdrant reads a filter without one as every point.",
                    ));
                }
            }
        }
        _ => {}
    }
}

/// Port of `shared-dto/src/upgrade/helpers/qdrantFilterGuard.ts::selectsPoints`.
pub fn qdrant_selects_points(filter: &Value) -> bool {
    fn list_of(v: Option<&Value>) -> Vec<&Value> {
        match v {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(arr)) => arr.iter().collect(),
            Some(other) => vec![other],
        }
    }
    fn has_value(v: &Value) -> bool {
        v.as_object()
            .is_some_and(|m| m.values().any(|x| !x.is_null()))
    }
    fn compares_with(kind: &str, value: &Value) -> bool {
        if matches!(kind, "text" | "phrase" | "text_any") {
            value
                .as_str()
                .is_some_and(|s| s.chars().any(char::is_alphanumeric))
        } else {
            value.as_array().is_none_or(|a| !a.is_empty())
        }
    }
    fn is_condition(condition: &Value) -> bool {
        let Some(map) = condition.as_object() else {
            return false;
        };
        if ["must", "should", "must_not", "min_should"]
            .iter()
            .any(|k| map.contains_key(*k))
        {
            return qdrant_selects_points(condition);
        }
        if let Some(nested) = map.get("nested").filter(|v| !v.is_null()) {
            return nested
                .as_object()
                .and_then(|n| n.get("filter"))
                .is_some_and(qdrant_selects_points);
        }
        if let Some(has_id) = map.get("has_id").filter(|v| !v.is_null()) {
            return !list_of(Some(has_id)).is_empty();
        }
        if let Some(m) = map.get("match").filter(|v| !v.is_null()) {
            return has_value(m)
                && m.as_object().is_some_and(|mm| {
                    mm.iter()
                        .all(|(k, v)| v.is_null() || compares_with(k, v))
                });
        }
        if let Some(r) = map.get("range").filter(|v| !v.is_null()) {
            return has_value(r);
        }
        if let Some(vc) = map.get("values_count").filter(|v| !v.is_null()) {
            return has_value(vc);
        }
        map.iter().any(|(k, v)| {
            !matches!(
                k.as_str(),
                "key" | "nested" | "has_id" | "match" | "range" | "values_count"
            ) && !v.is_null()
        })
    }

    let Some(map) = filter.as_object() else {
        return false;
    };
    let min_should = map.get("min_should");
    let least_obj = min_should.and_then(Value::as_object);
    if min_should.is_some_and(|v| !v.is_null()) {
        let min_count_ok = least_obj
            .and_then(|l| l.get("min_count"))
            .is_some_and(|c| match c {
                Value::Number(n) => n.as_f64().is_some_and(|f| f >= 1.0),
                Value::String(s) => js_trim(s).parse::<f64>().is_ok_and(|f| f >= 1.0),
                Value::Bool(b) => *b,
                _ => false,
            });
        let conds_non_empty = least_obj
            .and_then(|l| l.get("conditions"))
            .is_some_and(|c| !list_of(Some(c)).is_empty());
        if !(min_count_ok && conds_non_empty) {
            return false;
        }
    }
    let mut conditions = Vec::new();
    for key in ["must", "should", "must_not"] {
        conditions.extend(list_of(map.get(key)));
    }
    if let Some(l) = least_obj {
        conditions.extend(list_of(l.get("conditions")));
    }
    !conditions.is_empty() && conditions.iter().all(|c| is_condition(c))
}

const STEP_INPUT_DEFAULTS_JSON: &str = include_str!("../assets/step_input_defaults.json");

#[derive(Debug, Deserialize)]
pub(crate) struct StepInput {
    pub(crate) name: String,
    #[serde(rename = "type", default)]
    pub(crate) kind: String,
    /// The label, where it is not the name.
    #[serde(default)]
    label: Option<String>,
    /// `templateExpressions: false`: the step itself reads the braces.
    #[serde(default)]
    pub(crate) literal: bool,
    /// What an empty value means, where it is not `strict`.
    #[serde(default)]
    empty: Option<String>,
    #[serde(default)]
    pub(crate) required: bool,
    #[serde(default)]
    value: Option<Value>,
    #[serde(rename = "activeWhen", default)]
    active_when: Option<serde_json::Map<String, Value>>,
}

impl StepInput {
    pub(crate) fn label(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.name)
    }

    pub(crate) fn empty_rule(&self) -> crate::template::EmptyRule {
        match self.empty.as_deref() {
            Some("prose") => crate::template::EmptyRule::Prose,
            Some("value") => crate::template::EmptyRule::Value,
            _ => crate::template::EmptyRule::Strict,
        }
    }

    /// `inputIsActive`.
    pub(crate) fn is_active(&self, data: &serde_json::Map<String, Value>) -> bool {
        default_input_is_active(self.active_when.as_ref(), data)
    }

    pub(crate) fn has_condition(&self) -> bool {
        self.active_when.is_some()
    }
}

/// What Node's class of a step says about its inputs, exported by `export-input-defaults.mjs`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StepInputs {
    /// The name of the step that people see.
    pub(crate) name: String,
    pub(crate) inputs: Vec<StepInput>,
    #[serde(default)]
    pub(crate) read_only: bool,
    #[serde(default)]
    pub(crate) changes_at_by_method: bool,
    #[serde(default)]
    pub(crate) changes_by_filter: Vec<String>,
    #[serde(default)]
    pub(crate) deleted_paths: Vec<String>,
    #[serde(default)]
    pub(crate) never_emptied: Vec<String>,
}

pub(crate) fn step_inputs(component_id: &str) -> Option<&'static StepInputs> {
    input_defaults_map().get(component_id)
}

fn input_defaults_map() -> &'static HashMap<String, StepInputs> {
    static MAP: OnceLock<HashMap<String, StepInputs>> = OnceLock::new();
    MAP.get_or_init(|| {
        serde_json::from_str(STEP_INPUT_DEFAULTS_JSON)
            .expect("invalid step_input_defaults.json")
    })
}

fn default_input_is_active(
    active_when: Option<&serde_json::Map<String, Value>>,
    data: &serde_json::Map<String, Value>,
) -> bool {
    let Some(aw) = active_when else {
        return true;
    };
    aw.iter().all(|(k, v)| data.get(k) == Some(v))
}

/// Port of `executor.ts:2243-2250` (`unmetPrerequisite` missing-input check).
/// Evaluates `inputIsActive` against post-default `inputs`, treats `required: true` with
/// `undefined` or `""` as missing, and also flags inputs that are `undefined` and required
/// by the step's Zod `inputSchema` (optional in manifest, required in schema).
pub fn missing_manifest_required_inputs(component_id: &str, inputs: &Value) -> Vec<String> {
    let Some(StepInputs { inputs: entries, .. }) = step_inputs(component_id) else {
        return Vec::new();
    };
    let Some(obj) = inputs.as_object() else {
        return Vec::new();
    };
    let schema_fields = get_step_schema(component_id).and_then(|d| d.schema.fields.as_ref());
    let mut missing = Vec::new();
    for entry in entries {
        if !default_input_is_active(entry.active_when.as_ref(), obj) {
            continue;
        }
        let val = obj.get(&entry.name);
        let manifest_req_miss = entry.required
            && match val {
                None => true,
                Some(Value::String(s)) => s.is_empty(),
                _ => false,
            };
        let schema_req_miss = val.is_none()
            && schema_fields
                .and_then(|f| f.get(&entry.name))
                .is_some_and(|fnode| !fnode.optional && !fnode.has_default);
        if manifest_req_miss || schema_req_miss {
            missing.push(entry.name.clone());
        }
    }
    missing
}

/// Two-pass port of `shared-dto/src/upgrade/helpers/defaultInputs.ts::applyDefaultInputs`.
/// Only fills keys that are absent from `inputs` (JSON `null` is NOT `undefined`).
pub fn apply_default_inputs(component_id: &str, inputs: &Value) -> Value {
    let Some(StepInputs { inputs: entries, .. }) = step_inputs(component_id) else {
        return inputs.clone();
    };
    let Some(obj) = inputs.as_object() else {
        return inputs.clone();
    };
    let mut next: Option<serde_json::Map<String, Value>> = None;

    // Pass 1: ungated defaults (including controlling fields whose defaults gate others).
    for entry in entries {
        if entry.active_when.is_some() {
            continue;
        }
        let Some(ref def_val) = entry.value else {
            continue;
        };
        let cur = next.as_ref().unwrap_or(obj);
        if cur.contains_key(&entry.name) {
            continue;
        }
        next.get_or_insert_with(|| obj.clone())
            .insert(entry.name.clone(), def_val.clone());
    }

    // Pass 2: activeWhen-gated defaults evaluated against the running post-default map.
    for entry in entries {
        if entry.active_when.is_none() {
            continue;
        }
        let Some(ref def_val) = entry.value else {
            continue;
        };
        let is_missing = !next.as_ref().unwrap_or(obj).contains_key(&entry.name);
        if !is_missing {
            continue;
        }
        let active = default_input_is_active(
            entry.active_when.as_ref(),
            next.as_ref().unwrap_or(obj),
        );
        if !active {
            continue;
        }
        next.get_or_insert_with(|| obj.clone())
            .insert(entry.name.clone(), def_val.clone());
    }

    match next {
        Some(m) => Value::Object(m),
        None => inputs.clone(),
    }
}

/// Validate `data` against the bundled A11 schema for `component_id` (and optional `version`),
/// optionally exempting root input fields that carry an incoming error payload.
pub fn validate_step_inputs_with_exempt(
    component_id: &str,
    version: Option<u64>,
    data: &Value,
    exempt_root_fields: Option<&HashSet<&str>>,
) -> Result<Value, Vec<ValidationIssue>> {
    validate_step_inputs_inner(component_id, version, data, exempt_root_fields, false)
}

/// Runtime variant of [`validate_step_inputs_with_exempt`] that additionally accepts
/// Rust's JSON-encoded `FileHandle.bytes` representations (valid base64 string or byte array
/// `0..=255`) alongside `{"$bytes": ...}` and `{"type": "Buffer", "data": [...]}`.
pub fn validate_step_inputs_runtime(
    component_id: &str,
    version: Option<u64>,
    data: &Value,
    exempt_root_fields: Option<&HashSet<&str>>,
) -> Result<Value, Vec<ValidationIssue>> {
    validate_step_inputs_inner(component_id, version, data, exempt_root_fields, true)
}

const CLICKUP_NAN_SENTINEL: &str = "\0__kf_clickup_nan__";

fn preprocess_by_hand(component_id: &str, data: &Value) -> Option<Value> {
    let obj = data.as_object()?;
    match component_id {
        "clickup.clickup_create_task" => match obj.get("assignees") {
            Some(Value::Null) => {
                let mut m = obj.clone();
                m.remove("assignees");
                Some(Value::Object(m))
            }
            Some(Value::String(s)) => {
                let mut m = obj.clone();
                let trimmed = js_trim(s);
                let tokens: Vec<&str> = if trimmed.is_empty() {
                    Vec::new()
                } else {
                    trimmed
                        .split(',')
                        .map(js_trim)
                        .filter(|p| !p.is_empty())
                        .collect()
                };
                if tokens.is_empty() {
                    m.remove("assignees");
                    return Some(Value::Object(m));
                }
                let mut parsed = Vec::with_capacity(tokens.len());
                for tok in tokens {
                    if let Ok(n) = tok.parse::<i64>() {
                        parsed.push(Value::Number(n.into()));
                    } else if let Ok(f) = tok.parse::<f64>() {
                        if f.is_finite() {
                            if let Some(num) = serde_json::Number::from_f64(f) {
                                parsed.push(Value::Number(num));
                                continue;
                            }
                        }
                        parsed.push(Value::String(CLICKUP_NAN_SENTINEL.to_string()));
                    } else {
                        parsed.push(Value::String(CLICKUP_NAN_SENTINEL.to_string()));
                    }
                }
                m.insert("assignees".to_string(), Value::Array(parsed));
                Some(Value::Object(m))
            }
            _ => None,
        },
        "cloudflare.cloudflare_create_dns_record" => {
            let s = obj.get("data").and_then(Value::as_str)?;
            let mut m = obj.clone();
            let trimmed = js_trim(s);
            if trimmed.is_empty() {
                m.remove("data");
            } else if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                m.insert("data".to_string(), v);
            }
            Some(Value::Object(m))
        }
        _ => None,
    }
}

fn validate_step_inputs_inner(
    component_id: &str,
    version: Option<u64>,
    data: &Value,
    exempt_root_fields: Option<&HashSet<&str>>,
    runtime_bytes: bool,
) -> Result<Value, Vec<ValidationIssue>> {
    let preprocessed = preprocess_by_hand(component_id, data);
    let data = preprocessed.as_ref().unwrap_or(data);
    let doc = if component_id == "kineticflux.http_request" && version == Some(10) {
        http_request_v10_doc()
    } else {
        let Some(d) = load_a11_schemas().get(component_id) else {
            return Ok(data.clone());
        };
        d
    };

    let mut issues = Vec::new();
    let parsed = validate_a11_node_inner(
        doc,
        &doc.schema,
        Some(data),
        &[],
        exempt_root_fields,
        runtime_bytes,
        &mut issues,
    )
    .unwrap_or(Value::Null);
    let can_continue_super_refine = component_id == "core.api-poller"
        && parsed.is_object()
        && issues
            .iter()
            .all(|i| i.message.starts_with("Too big:") || i.message.starts_with("Too small:"));
    if issues.is_empty() || can_continue_super_refine {
        run_live_refinements(component_id, &parsed, exempt_root_fields, &mut issues);
    }
    if !issues.is_empty() {
        return Err(issues);
    }
    Ok(parsed)
}

/// Validate `data` against the bundled A11 schema for `component_id` (and optional `version`).
pub fn validate_step_inputs(
    component_id: &str,
    version: Option<u64>,
    data: &Value,
) -> Result<Value, Vec<ValidationIssue>> {
    validate_step_inputs_with_exempt(component_id, version, data, None)
}

// Thin delegation wrappers kept for existing callers and `r1g_input_validation::beside_node`.

pub fn validate_http_request(data: &Value) -> Result<Value, Vec<ValidationIssue>> {
    validate_step_inputs("kineticflux.http_request", Some(9), data)
}

pub fn validate_http_request_v10(data: &Value) -> Result<Value, Vec<ValidationIssue>> {
    validate_step_inputs("kineticflux.http_request", Some(10), data)
}

pub fn validate_database_query(data: &Value) -> Result<Value, Vec<ValidationIssue>> {
    validate_step_inputs("core.database-query", None, data)
}

pub fn validate_loop(data: &Value) -> Result<Value, Vec<ValidationIssue>> {
    validate_step_inputs("core.loop", None, data)
}

pub fn validate_merge(data: &Value) -> Result<Value, Vec<ValidationIssue>> {
    validate_step_inputs("core.merge", None, data)
}

pub fn validate_if_then_split(data: &Value) -> Result<Value, Vec<ValidationIssue>> {
    validate_step_inputs("core.if-then-split", None, data)
}

/// Convenience helper for tests/callers returning a single formatted message.
pub fn validate_with_vertex(
    vertex_id: &str,
    res: Result<Value, Vec<ValidationIssue>>,
) -> Result<Value, String> {
    res.map_err(|issues| format_vertex_validation_error(vertex_id, &issues))
}

#[allow(dead_code)]
fn _unused_json_marker() -> Value {
    json!(null)
}

#[cfg(test)]
mod js_trim_tests {
    use super::js_trim;

    #[test]
    fn js_trim_matches_ecmascript_bom_and_nel() {
        assert_eq!(js_trim("\u{FEFF}7"), "7");
        assert_eq!(js_trim("7\u{FEFF}"), "7");
        assert_eq!(js_trim("\u{0085}x\u{0085}"), "\u{0085}x\u{0085}");
        assert_eq!(js_trim("\u{00A0}\u{2028}\u{3000}ok\u{2029}\u{FEFF}"), "ok");
    }

    #[test]
    fn parse_text_list_matches_mailchimp_and_datadog() {
        use super::{parse_text_list, validate_step_inputs};
        use serde_json::json;

        assert_eq!(parse_text_list(""), Vec::<String>::new());
        assert_eq!(parse_text_list("  "), Vec::<String>::new());
        assert_eq!(parse_text_list("a, b , ,c"), vec!["a", "b", "c"]);
        assert_eq!(parse_text_list(r#"[1, "two", true]"#), vec!["1", "two", "true"]);
        assert_eq!(parse_text_list("[broken, x"), vec!["[broken", "x"]);

        let base = |tag: serde_json::Value| {
            json!({
                "connectorInstanceId": "c1",
                "listId": "l1",
                "email": "alice@example.com",
                "status": "subscribed",
                "changeExistingStatus": false,
                "tagList": tag,
            })
        };
        let out_empty = validate_step_inputs("mailchimp.mailchimp_add_subscriber", None, &base(json!(""))).unwrap();
        assert_eq!(out_empty["tagList"], json!([]));
        let out_space = validate_step_inputs("mailchimp.mailchimp_add_subscriber", None, &base(json!(" "))).unwrap();
        assert_eq!(out_space["tagList"], json!([]));
        let out_csv = validate_step_inputs("mailchimp.mailchimp_add_subscriber", None, &base(json!("x, y"))).unwrap();
        assert_eq!(out_csv["tagList"], json!(["x", "y"]));
        let out_arr = validate_step_inputs("mailchimp.mailchimp_add_subscriber", None, &base(json!(["already"]))).unwrap();
        assert_eq!(out_arr["tagList"], json!(["already"]));
        let out_dd = validate_step_inputs(
            "datadog.datadog_create_event",
            None,
            &json!({
                "connectorInstanceId": "c1",
                "title": "deploy",
                "text": "ok",
                "tagList": "env:prod, svc:api",
            }),
        )
        .unwrap();
        assert_eq!(out_dd["tagList"], json!(["env:prod", "svc:api"]));
    }
}
