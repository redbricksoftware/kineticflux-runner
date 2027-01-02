use std::borrow::Cow;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::watch;

use super::csv::{parse_csv, write_csv, CsvError, CsvFormat, CsvLayout, MAX_CELLS};
use crate::hash::format_js_number;
use super::predicate::matches_predicate;
use crate::js_number::parse_js_array_index;
use crate::memory_budget::MemoryBudget;
use crate::paths::dot_path;
pub use crate::paths::select_json_path;

// ── Component IDs & Metadata ─────────────────────────────────────────────────

pub const CORE_FILTER_ID: &str = "core.filter";
pub const CORE_CSV_PARSER_ID: &str = "core.csv-parser";
pub const CORE_JSON_TRANSFORM_ID: &str = "core.json-transform";
pub const CORE_TEMPLATE_RENDER_ID: &str = "core.template-render";
pub const CORE_TEXT_EXTRACT_ID: &str = "core.text-extract";
pub const CORE_DELAY_ID: &str = "core.delay";
pub const CORE_LOGGER_ID: &str = "core.logger";
pub const KINETICFLUX_CURRENT_DATE_ID: &str = "kineticflux.current_date";

pub fn is_core_step(component_id: &str) -> bool {
    matches!(
        component_id,
        CORE_FILTER_ID
            | CORE_CSV_PARSER_ID
            | CORE_JSON_TRANSFORM_ID
            | CORE_TEMPLATE_RENDER_ID
            | CORE_TEXT_EXTRACT_ID
            | CORE_DELAY_ID
            | CORE_LOGGER_ID
            | KINETICFLUX_CURRENT_DATE_ID
    )
}

pub fn component_repeat_safety(component_id: &str) -> Option<&'static str> {
    if is_core_step(component_id) {
        Some("read-only")
    } else {
        None
    }
}

pub const CORE_STEP_VERSIONS: &[(&str, u32)] = &[
    (CORE_FILTER_ID, 2),
    (CORE_CSV_PARSER_ID, 3),
    (CORE_JSON_TRANSFORM_ID, 2),
    (CORE_TEMPLATE_RENDER_ID, 3),
    (CORE_TEXT_EXTRACT_ID, 3),
    (CORE_DELAY_ID, 4),
    (CORE_LOGGER_ID, 2),
    (KINETICFLUX_CURRENT_DATE_ID, 1),
];

pub fn all_versions() -> &'static [(&'static str, u32)] {
    CORE_STEP_VERSIONS
}

pub fn component_version(component_id: &str) -> Option<u32> {
    match component_id {
        CORE_FILTER_ID => Some(2),
        CORE_CSV_PARSER_ID => Some(3),
        CORE_JSON_TRANSFORM_ID => Some(2),
        CORE_TEMPLATE_RENDER_ID => Some(3),
        CORE_TEXT_EXTRACT_ID => Some(3),
        CORE_DELAY_ID => Some(4),
        CORE_LOGGER_ID => Some(2),
        KINETICFLUX_CURRENT_DATE_ID => Some(1),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CoreStepResult {
    pub outputs: Value,
    pub warnings: Vec<String>,
    pub log_entry: Option<(String, String)>,
}

pub async fn dispatch_core_step(
    component_id: &str,
    inputs: &Value,
    cancel_rx: Option<watch::Receiver<bool>>,
    budget: Option<(Arc<MemoryBudget>, u64)>,
    schema_timeout_ms: Option<u64>,
) -> Result<CoreStepResult, String> {
    match component_id {
        CORE_FILTER_ID => {
            let out = run_filter(inputs)?;
            Ok(CoreStepResult {
                outputs: out.to_value(),
                warnings: out.warnings,
                log_entry: None,
            })
        }
        CORE_CSV_PARSER_ID => {
            let out = run_csv_parser(inputs)?;
            Ok(CoreStepResult {
                outputs: out.to_value(),
                warnings: Vec::new(),
                log_entry: None,
            })
        }
        CORE_JSON_TRANSFORM_ID => {
            let out = run_json_transform_step(inputs, cancel_rx, budget, schema_timeout_ms).await?;
            Ok(CoreStepResult {
                outputs: out.to_value(),
                warnings: Vec::new(),
                log_entry: None,
            })
        }
        CORE_TEMPLATE_RENDER_ID => {
            let out = super::template_render::run_template_render(inputs, cancel_rx, budget).await?;
            Ok(CoreStepResult {
                outputs: out.to_value(),
                warnings: Vec::new(),
                log_entry: None,
            })
        }
        CORE_TEXT_EXTRACT_ID => {
            let out = run_text_extract(inputs, cancel_rx).await?;
            Ok(CoreStepResult {
                outputs: out.to_value(),
                warnings: out.warnings,
                log_entry: None,
            })
        }
        CORE_DELAY_ID => {
            let out = run_delay(inputs, cancel_rx).await?;
            Ok(CoreStepResult {
                outputs: out.to_value(),
                warnings: Vec::new(),
                log_entry: None,
            })
        }
        CORE_LOGGER_ID => {
            let out = run_logger(inputs)?;
            let log_entry = Some(out.log_entry());
            Ok(CoreStepResult {
                outputs: out.to_value(),
                warnings: Vec::new(),
                log_entry,
            })
        }
        KINETICFLUX_CURRENT_DATE_ID => {
            let outputs = run_current_date(inputs)?;
            Ok(CoreStepResult {
                outputs,
                warnings: Vec::new(),
                log_entry: None,
            })
        }
        other => Err(format!("Unknown core step component: {other}")),
    }
}

// ── Shared Helpers ───────────────────────────────────────────────────────────

fn is_forbidden_path_segment(seg: &str) -> bool {
    matches!(seg, "__proto__" | "constructor" | "prototype")
}

fn js_typeof(v: &Value) -> &'static str {
    match v {
        Value::Null => "object",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) | Value::Object(_) => "object",
    }
}

fn input_object<'a>(inputs: &'a Value, component: &str) -> Result<&'a Map<String, Value>, String> {
    inputs
        .as_object()
        .ok_or_else(|| format!("{component}: inputs must be a JSON object"))
}

// ── 1. core.filter (v2, read-only) ───────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub struct FilterOutput {
    pub filtered: Vec<Value>,
    pub excluded: Vec<Value>,
    pub count: usize,
    pub warnings: Vec<String>,
}

impl FilterOutput {
    pub fn to_value(&self) -> Value {
        json!({
            "filtered": self.filtered,
            "excluded": self.excluded,
            "count": self.count,
        })
    }
}

pub fn run_filter(inputs: &Value) -> Result<FilterOutput, String> {
    let map = input_object(inputs, "Filter")?;
    let items = map
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| "Filter: items must be an array".to_string())?;
    let raw_preds = map
        .get("predicates")
        .and_then(Value::as_array)
        .ok_or_else(|| "Filter: predicates must be an array".to_string())?;
    if raw_preds.is_empty() {
        return Err("Filter: predicates must contain at least 1 predicate".to_string());
    }

    let mut predicates = Vec::with_capacity(raw_preds.len());
    for (idx, p) in raw_preds.iter().enumerate() {
        let obj = p
            .as_object()
            .ok_or_else(|| format!("Filter: predicate[{idx}] must be an object"))?;
        let field = obj
            .get("field")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("Filter: predicate[{idx}].field must be a string"))?;
        let operator = obj
            .get("operator")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("Filter: predicate[{idx}].operator must be a string"))?;
        if !matches!(
            operator,
            "eq" | "neq" | "contains" | "gt" | "lt" | "in" | "exists"
        ) {
            return Err(format!(
                "Filter: predicate[{idx}].operator \"{operator}\" is not valid"
            ));
        }
        predicates.push((field, operator, obj.get("value")));
    }

    let mut filtered = Vec::new();
    let mut excluded = Vec::new();
    let mut warnings = Vec::new();

    for item in items {
        let mut passes = true;
        for (field, operator, value) in &predicates {
            let found = dot_path(item, field);
            let (matches, warning) = matches_predicate("Filter", field, found.as_deref(), operator, *value);
            warnings.extend(warning);
            if !matches {
                passes = false;
                break;
            }
        }
        if passes {
            filtered.push(item.clone());
        } else {
            excluded.push(item.clone());
        }
    }

    let count = filtered.len();
    Ok(FilterOutput {
        filtered,
        excluded,
        count,
        warnings,
    })
}

// ── 2. core.csv-parser (v3, read-only) ───────────────────────────────────────

pub const CSV_SIZE_LIMIT_BYTES: usize = 25 * 1024 * 1024;
pub const CSV_MAX_ROWS: usize = 100_000;
#[derive(Debug, Clone, PartialEq)]
pub struct CsvParserOutput {
    pub result: Value,
    pub row_count: usize,
    pub errors: Vec<CsvError>,
}

impl CsvParserOutput {
    pub fn to_value(&self) -> Value {
        let errors: Vec<Value> = self.errors.iter().map(|error| json!({"row": error.row, "message": error.message})).collect();
        json!({ "result": self.result, "rowCount": self.row_count, "errors": errors })
    }
}

pub fn run_csv_parser(inputs: &Value) -> Result<CsvParserOutput, String> {
    let map = input_object(inputs, "CSV Parser")?;
    let text_of = |key: &str| map.get(key).and_then(Value::as_str);
    let flag = |key: &str, default: bool| map.get(key).and_then(Value::as_bool).unwrap_or(default);
    let operation = text_of("operation").ok_or("CSV Parser: operation must be \"parse\" or \"stringify\"")?;
    let data = map.get("data").ok_or("CSV Parser: data is required")?;
    // Typed into a text field, a tab is the two characters \ and t.
    let delimiter = text_of("delimiter").unwrap_or(",").replace("\\t", "\t");
    let quote = text_of("quoteChar").unwrap_or("\"");
    let header = flag("header", true);
    let encoding = text_of("encoding").unwrap_or("utf8");
    if !matches!(encoding, "utf8" | "latin1") {
        return Err(format!("CSV Parser: encoding must be \"utf8\" or \"latin1\", got \"{encoding}\""));
    }
    match operation {
        "parse" => csv_parse(data, encoding, &CsvFormat { delimiter: &delimiter, quote, header, dynamic_typing: flag("dynamicTyping", false) }),
        "stringify" => {
            let rows = data.as_array().ok_or_else(|| format!("CSV stringify requires data to be an array, got {}", js_typeof(data)))?;
            if rows.len() > CSV_MAX_ROWS {
                return Err(format!("CSV stringify exceeds the {CSV_MAX_ROWS} row limit (got {} rows)", rows.len()));
            }
            let layout = CsvLayout { delimiter: &delimiter, quote, header, max_bytes: CSV_SIZE_LIMIT_BYTES };
            let text = write_csv(rows, &layout).map_err(|what| format!("CSV output exceeds the 25 MB size limit ({what})"))?;
            Ok(CsvParserOutput { result: Value::String(text), row_count: rows.len(), errors: Vec::new() })
        }
        other => Err(format!("CSV Parser: operation must be \"parse\" or \"stringify\", got \"{other}\"")),
    }
}

/// The bytes of `{ data: [..] }`, as a Buffer of Node is written in JSON.
fn value_as_byte_vec(val: &Value) -> Option<Vec<u8>> {
    let bytes = val.as_object()?.get("data")?.as_array()?;
    bytes.iter().map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok())).collect()
}

fn csv_parse(data: &Value, encoding: &str, format: &CsvFormat<'_>) -> Result<CsvParserOutput, String> {
    let check = |length: usize| {
        if length > CSV_SIZE_LIMIT_BYTES {
            let megabytes = (length as f64 / 1024.0 / 1024.0).round();
            return Err(format!("CSV input exceeds the 25 MB size limit (got {megabytes} MB)"));
        }
        Ok(())
    };
    let text: Cow<'_, str> = match data {
        Value::String(text) => Cow::Borrowed(text),
        other => {
            let bytes = value_as_byte_vec(other).ok_or_else(|| format!("CSV parse requires data to be a string or Buffer, got {}", js_typeof(other)))?;
            check(bytes.len())?;
            Cow::Owned(if encoding == "latin1" { bytes.into_iter().map(char::from).collect() } else { String::from_utf8_lossy(&bytes).into_owned() })
        }
    };
    check(text.len())?;
    // One more than allowed: enough to see that there are too many.
    let parsed = parse_csv(&text, format, CSV_MAX_ROWS + 1);
    if parsed.too_wide {
        return Err(format!("CSV parse exceeds the {MAX_CELLS} cell limit"));
    }
    // Cut off with fewer rows means empty lines, which count too: what follows was not read.
    if parsed.truncated || parsed.rows.len() > CSV_MAX_ROWS {
        return Err(format!("CSV parse exceeds the {CSV_MAX_ROWS} row limit"));
    }
    Ok(CsvParserOutput { row_count: parsed.rows.len(), result: Value::Array(parsed.rows), errors: parsed.errors })
}

// ── 3. core.json-transform (v2, read-only) ───────────────────────────────────


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationErrorDetail {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonTransformOutput {
    pub result: Value,
    pub valid: bool,
    pub errors: Vec<ValidationErrorDetail>,
}

impl JsonTransformOutput {
    pub fn to_value(&self) -> Value {
        json!({
            "result": self.result,
            "valid": self.valid,
            "errors": self.errors,
        })
    }
}

/// All operations. `validate` is the only one that has to wait.
pub async fn run_json_transform_step(
    inputs: &Value,
    cancel_rx: Option<watch::Receiver<bool>>,
    budget: Option<(Arc<MemoryBudget>, u64)>,
    schema_timeout_ms: Option<u64>,
) -> Result<JsonTransformOutput, String> {
    if inputs.get("operation").and_then(Value::as_str) != Some("validate") {
        return run_json_transform(inputs);
    }
    let map = input_object(inputs, "JSON Transform")?;
    let data = map.get("data").unwrap_or(&Value::Null);
    let schema = map.get("schema").ok_or_else(|| "validate requires schema to be defined".to_string())?;
    let checked = crate::schema_validate::validate_json_schema(schema, data, schema_timeout_ms, cancel_rx, budget).await;
    let checked = checked.map_err(crate::schema_validate::SchemaValidateError::into_message)?;
    Ok(JsonTransformOutput { result: data.clone(), valid: checked.valid, errors: checked.errors })
}

/// Every operation but `validate`.
pub fn run_json_transform(inputs: &Value) -> Result<JsonTransformOutput, String> {
    let map = input_object(inputs, "JSON Transform")?;
    let operation = map
        .get("operation")
        .and_then(Value::as_str)
        .ok_or_else(|| "JSON Transform: operation is required".to_string())?;
    let data = map.get("data").unwrap_or(&Value::Null);

    match operation {
        "select" => {
            let path = map
                .get("jsonPath")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "select requires a non-empty jsonPath".to_string())?;
            let result = select_json_path(path, data)?.map_or(Value::Null, Value::Array);
            Ok(JsonTransformOutput {
                result,
                valid: true,
                errors: Vec::new(),
            })
        }
        "stringify" => {
            let pretty = map.get("pretty").and_then(Value::as_bool).unwrap_or(true);
            let mut s = String::new();
            write_js_json(data, pretty, 0, &mut s);
            Ok(JsonTransformOutput {
                result: Value::String(s),
                valid: true,
                errors: Vec::new(),
            })
        }
        "parse" => {
            let s = data
                .as_str()
                .ok_or_else(|| "parse requires data to be a string".to_string())?;
            let parsed: Value = crate::raw_json::parse_json_value_js(s)
                .map_err(|e| format!("JSON parse failed: {e}"))?;
            Ok(JsonTransformOutput {
                result: parsed,
                valid: true,
                errors: Vec::new(),
            })
        }
        "merge" => {
            let second_data = map
                .get("secondData")
                .ok_or_else(|| "merge requires secondData to be defined".to_string())?;
            for (name, val) in [("data", data), ("secondData", second_data)] {
                if !(val.is_null() || val.is_object() || val.is_array()) {
                    return Err(format!(
                        "{name}: merge needs an object or a list, got a {}. Turn JSON text into one with the parse operation first.",
                        js_typeof(val)
                    ));
                }
            }
            Ok(JsonTransformOutput {
                result: deep_merge(data, second_data),
                valid: true,
                errors: Vec::new(),
            })
        }
        other => Err(format!("Unknown operation: {other}")),
    }
}

fn deep_merge(a: &Value, b: &Value) -> Value {
    match (a, b) {
        (Value::Array(aa), Value::Array(ba)) => {
            let mut out = Vec::with_capacity(aa.len() + ba.len());
            out.extend(aa.iter().cloned());
            out.extend(ba.iter().cloned());
            Value::Array(out)
        }
        (Value::Object(am), Value::Object(bm)) => {
            let mut out = am.clone();
            for (key, val) in bm {
                if is_forbidden_path_segment(key) {
                    continue;
                }
                if let Some(existing) = am.get(key) {
                    out.insert(key.clone(), deep_merge(existing, val));
                } else {
                    out.insert(key.clone(), val.clone());
                }
            }
            Value::Object(out)
        }
        _ => b.clone(),
    }
}

fn write_js_json(val: &Value, pretty: bool, depth: usize, out: &mut String) {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                out.push_str(&format_js_number(f));
            } else {
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => {
            let escaped = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
            out.push_str(&escaped);
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if pretty {
                    out.push('\n');
                    for _ in 0..(depth + 1) {
                        out.push_str("  ");
                    }
                }
                write_js_json(item, pretty, depth + 1, out);
            }
            if pretty {
                out.push('\n');
                for _ in 0..depth {
                    out.push_str("  ");
                }
            }
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            // Match ECMAScript OrdinaryOwnPropertyKeys: canonical array-index keys ascending,
            // followed by all other keys in insertion order (preserved by serde_json/preserve_order).
            let mut idx_keys: Vec<(u32, &str, &Value)> = Vec::new();
            let mut other_keys: Vec<(&str, &Value)> = Vec::new();
            for (k, v) in map {
                if let Some(idx) = parse_js_array_index(k) {
                    idx_keys.push((idx, k.as_str(), v));
                } else {
                    other_keys.push((k.as_str(), v));
                }
            }
            idx_keys.sort_unstable_by_key(|(idx, _, _)| *idx);
            out.push('{');
            let mut first = true;
            for (_, k, v) in idx_keys.into_iter().chain(other_keys.into_iter().map(|(k, v)| (0, k, v))) {
                if !first {
                    out.push(',');
                }
                first = false;
                if pretty {
                    out.push('\n');
                    for _ in 0..(depth + 1) {
                        out.push_str("  ");
                    }
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
                out.push(':');
                if pretty {
                    out.push(' ');
                }
                write_js_json(v, pretty, depth + 1, out);
            }
            if pretty {
                out.push('\n');
                for _ in 0..depth {
                    out.push_str("  ");
                }
            }
            out.push('}');
        }
    }
}

// ── 5. core.text-extract (v3, read-only) ─────────────────────────────────────

pub const TEXT_EXTRACT_INPUT_CAP_BYTES: usize = 50 * 1024 * 1024;
pub const TEXT_EXTRACT_OUTPUT_CAP_BYTES: usize = 100 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextExtractOutput {
    pub text: String,
    pub format: String,
    pub byte_length: usize,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

impl TextExtractOutput {
    pub fn to_value(&self) -> Value {
        json!({
            "text": self.text,
            "format": self.format,
            "byteLength": self.byte_length,
            "truncated": self.truncated,
        })
    }
}

const NO_TEXT_IN_PDF: &str = "text-extract: the PDF contains no text that can be read. It may be a scan, or its fonts do not say which characters they show.";

pub async fn run_text_extract(
    inputs: &Value,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<TextExtractOutput, String> {
    let map = input_object(inputs, "Text Extract")?;
    let words = |name: &str| map.get(name).and_then(Value::as_str).filter(|value| !value.is_empty());
    let file = match map.get("file") {
        None | Some(Value::Null) => None,
        Some(file) => Some(crate::components::r2a_steps::decode_file_handle(file)?),
    };
    let mime_type = words("mimeType").or(file.as_ref().map(|file| file.mime_type.as_str())).unwrap_or("").to_string();
    let filename = words("filename").or(file.as_ref().map(|file| file.filename.as_str())).unwrap_or("").to_string();
    let max_length = match map.get("maxLength") {
        None | Some(Value::Null) => None,
        Some(length) => Some(
            length
                .as_f64()
                .filter(|length| length.fract() == 0.0 && *length >= 1.0)
                .ok_or("Text Extract: maxLength must be a whole number of at least 1")? as usize,
        ),
    };

    let (mut bytes, is_text) = match file {
        Some(file) => (file.bytes, false),
        None => text_extract_data(map.get("data"))?,
    };
    let format = match words("format").unwrap_or("auto") {
        "auto" => detect_text_format(&bytes, &mime_type, &filename, is_text),
        "pdf" => "pdf",
        "docx" => "docx",
        "html" => "html",
        "text" => "text",
        other => return Err(format!("Text Extract: unsupported format \"{other}\"")),
    };
    // Node cannot read these files when they come as Base64 in a text. Nothing else such a text can be is a PDF or a DOCX.
    if is_text && matches!(format, "pdf" | "docx") && !bytes.starts_with(b"%PDF") && !bytes.starts_with(b"PK") {
        let compact: Vec<u8> = bytes.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
        if let Ok(decoded) = B64_STD.decode(compact) {
            bytes = decoded;
        }
    }
    let byte_length = bytes.len();
    if byte_length > TEXT_EXTRACT_INPUT_CAP_BYTES {
        return Err(format!("Input exceeds {} MB cap", TEXT_EXTRACT_INPUT_CAP_BYTES / 1024 / 1024));
    }

    let op = match format {
        "pdf" => "pdf_extract",
        "docx" => "docx_extract",
        _ => "html_extract",
    };
    let mut text = if format == "text" {
        String::from_utf8(bytes).unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
    } else {
        crate::native_helper::run_document_extract(op, bytes, TEXT_EXTRACT_OUTPUT_CAP_BYTES, cancel_rx).await?
    };
    let warnings = if format == "pdf" && text.trim().is_empty() { vec![NO_TEXT_IN_PDF.to_string()] } else { Vec::new() };
    let truncated = max_length.is_some_and(|most| cut_to_utf16_length(&mut text, most));
    Ok(TextExtractOutput { text, format: format.to_string(), byte_length, truncated, warnings })
}

/// `text.slice(0, most)`, and whether that cuts something off. Half an emoji becomes `\u{FFFD}`.
fn cut_to_utf16_length(text: &mut String, most: usize) -> bool {
    let mut length = 0;
    for (at, c) in text.char_indices() {
        length += c.len_utf16();
        if length > most {
            text.truncate(at);
            if length - most < c.len_utf16() {
                text.push('\u{FFFD}');
            }
            return true;
        }
    }
    false
}

/// The bytes of the `Data` input, and whether they are a text.
fn text_extract_data(data: Option<&Value>) -> Result<(Vec<u8>, bool), String> {
    let found = match data {
        Some(Value::String(text)) => return Ok((text.as_bytes().to_vec(), true)),
        Some(Value::Object(object)) => match object.get("data") {
            Some(Value::String(inner)) if object.get("encoding").and_then(Value::as_str) == Some("base64") => {
                Some(crate::connectors::helpers::decode_base64_forgiving(inner))
            }
            _ => data.and_then(value_as_byte_vec),
        },
        _ => None,
    };
    found.map(|bytes| (bytes, false)).ok_or_else(|| "Connect a file to the File input, or give Data as text or bytes".to_string())
}

fn detect_text_format(bytes: &[u8], mime_type: &str, filename: &str, is_text: bool) -> &'static str {
    let filename = filename.to_lowercase();
    let ends = |endings: &[&str]| endings.iter().any(|ending| filename.ends_with(ending));
    if mime_type.contains("pdf") {
        "pdf"
    } else if mime_type.contains("wordprocessingml") {
        "docx"
    } else if mime_type.contains("html") {
        "html"
    } else if mime_type.starts_with("text/") {
        "text"
    } else if ends(&[".pdf"]) {
        "pdf"
    } else if ends(&[".docx"]) {
        "docx"
    } else if ends(&[".html", ".htm"]) {
        "html"
    } else if ends(&[".txt", ".md"]) {
        "text"
    } else if bytes.starts_with(b"%PDF") {
        "pdf"
    } else if bytes.len() >= 4 && bytes.starts_with(b"PK") {
        "docx"
    } else if is_text && begins_as_html(bytes) {
        "html"
    } else {
        "text"
    }
}

fn begins_as_html(text: &[u8]) -> bool {
    static BEGIN: OnceLock<Regex> = OnceLock::new();
    let begin = BEGIN.get_or_init(|| Regex::new(r"(?i)<[\s\u{FEFF}--\u{85}]*html|<!doctype html").expect("a valid pattern"));
    // 200 characters as JavaScript counts them have at most 600 bytes.
    let mut head = String::from_utf8_lossy(&text[..text.len().min(600)]).into_owned();
    cut_to_utf16_length(&mut head, 200);
    begin.is_match(&head)
}

// ── 6. core.delay (v4, read-only) ────────────────────────────────────────────

pub const MAX_DELAY_MS: u64 = 15 * 60 * 1000;

#[derive(Debug, Clone, PartialEq)]
pub struct DelayOutput {
    pub waited_ms: u64,
    pub started_at: String,
    pub resumed_at: String,
    pub passthrough: Value,
}

impl DelayOutput {
    pub fn to_value(&self) -> Value {
        json!({
            "waitedMs": self.waited_ms,
            "startedAt": self.started_at,
            "resumedAt": self.resumed_at,
            "passthrough": self.passthrough,
        })
    }
}

async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub async fn run_delay(
    inputs: &Value,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<DelayOutput, String> {
    let map = input_object(inputs, "Delay")?;
    let mode = map.get("mode").and_then(Value::as_str).unwrap_or("duration");
    if !matches!(mode, "duration" | "until") {
        return Err(format!(
            "Delay: mode must be \"duration\" or \"until\", got \"{mode}\""
        ));
    }

    let passthrough = map.get("passthrough").cloned().unwrap_or(Value::Null);
    let started_at_dt = Utc::now();

    let wait_ms: u64 = if mode == "duration" {
        let Some(dur_val) = map.get("durationMs") else {
            return Err(
                "durationMs is required (non-negative integer) for mode=duration".to_string(),
            );
        };
        let dur_i64 = if let Some(n) = dur_val.as_i64() {
            n
        } else if let Some(f) = dur_val.as_f64() {
            if !f.is_finite() || f.fract() != 0.0 || f < 0.0 {
                return Err(
                    "durationMs is required (non-negative integer) for mode=duration".to_string(),
                );
            }
            f as i64
        } else {
            return Err(
                "durationMs is required (non-negative integer) for mode=duration".to_string(),
            );
        };
        if dur_i64 < 0 {
            return Err(
                "durationMs is required (non-negative integer) for mode=duration".to_string(),
            );
        }
        let d = dur_i64 as u64;
        if d > MAX_DELAY_MS {
            return Err(format!(
                "Delay exceeds the in-process cap ({d} ms > {MAX_DELAY_MS} ms). Use a scheduler trigger for longer waits."
            ));
        }
        d
    } else {
        let until_raw = map
            .get("untilIso")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "untilIso is required for mode=until".to_string())?;
        let parsed = DateTime::parse_from_rfc3339(until_raw)
            .map_err(|_| format!("untilIso is not a valid ISO timestamp: {until_raw}"))?;
        let target_utc = parsed.with_timezone(&Utc);
        let diff_ms = (target_utc - started_at_dt).num_milliseconds();
        if diff_ms <= 0 {
            0
        } else {
            diff_ms as u64
        }
    };

    if wait_ms > MAX_DELAY_MS {
        return Err(format!(
            "Delay exceeds the in-process cap ({wait_ms} ms > {MAX_DELAY_MS} ms). Use a scheduler trigger for longer waits."
        ));
    }

    if let Some(mut rx) = cancel_rx {
        if *rx.borrow() {
            return Err("delay aborted".to_string());
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
            _ = wait_for_cancel(&mut rx) => {
                return Err("delay aborted".to_string());
            }
        }
    } else {
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    }

    let resumed_at_dt = Utc::now();
    let waited_ms = (resumed_at_dt - started_at_dt).num_milliseconds().max(0) as u64;

    Ok(DelayOutput {
        waited_ms,
        started_at: started_at_dt.to_rfc3339_opts(SecondsFormat::Millis, true),
        resumed_at: resumed_at_dt.to_rfc3339_opts(SecondsFormat::Millis, true),
        passthrough,
    })
}

// ── 7. core.logger (v2, read-only) ───────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub struct LoggerOutput {
    pub data: Value,
    pub level: String,
    pub message: String,
}

impl LoggerOutput {
    pub fn to_value(&self) -> Value {
        json!({ "data": self.data })
    }

    pub fn log_entry(&self) -> (String, String) {
        (self.level.clone(), self.message.clone())
    }
}

fn looks_like_uuid(value: &Value) -> bool {
    let Some(s) = value.as_str() else {
        return false;
    };
    static UUID_RE: OnceLock<Regex> = OnceLock::new();
    let re = UUID_RE.get_or_init(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").unwrap()
    });
    re.is_match(s)
}

fn interpolate_logger_message(message: &str, data: &Value) -> String {
    let Value::Object(_) = data else {
        return message.to_string();
    };
    static PLACEHOLDER_RE: OnceLock<Regex> = OnceLock::new();
    let re = PLACEHOLDER_RE.get_or_init(|| Regex::new(r"\{\{([\w.]+)\}\}").unwrap());

    re.replace_all(message, |caps: &regex::Captures<'_>| {
        let path = &caps[1];
        let mut cursor = data;
        for seg in path.split('.') {
            match cursor {
                Value::Object(map) => match map.get(seg) {
                    Some(next) => cursor = next,
                    None => return format!("{{{{{path}}}}}"),
                },
                _ => return format!("{{{{{path}}}}}"),
            }
        }
        match cursor {
            Value::Null => format!("{{{{{path}}}}}"),
            Value::String(s) => s.clone(),
            Value::Number(n) => format_js_number(n.as_f64().unwrap_or(f64::NAN)),
            Value::Bool(b) => {
                if *b {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            Value::Array(_) | Value::Object(_) => {
                serde_json::to_string(cursor).unwrap_or_else(|_| format!("{{{{{path}}}}}"))
            }
        }
    })
    .into_owned()
}

pub fn run_logger(inputs: &Value) -> Result<LoggerOutput, String> {
    let map = input_object(inputs, "Logger")?;
    let data = map.get("data").cloned().unwrap_or(Value::Null);
    let level = map.get("level").and_then(Value::as_str).unwrap_or("info");
    if !matches!(level, "debug" | "info" | "warn" | "error") {
        return Err(format!(
            "Logger: level must be one of debug, info, warn, error; got \"{level}\""
        ));
    }
    let message = map.get("message").and_then(Value::as_str).unwrap_or("");

    let redacted_marker = Value::String("[redacted]".to_string());
    let log_data = if looks_like_uuid(&data) {
        &redacted_marker
    } else {
        &data
    };

    let resolved_message = if message.is_empty() {
        format!("Logger: {level}")
    } else {
        interpolate_logger_message(message, log_data)
    };

    Ok(LoggerOutput {
        data,
        level: level.to_string(),
        message: resolved_message,
    })
}

// ── 8. kineticflux.current_date (v1, read-only) ──────────────────────────────

pub const CURRENT_DATE_TIMEZONES: &[&str] = &[
    "UTC",
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Los_Angeles",
    "Europe/London",
    "Europe/Paris",
    "Asia/Tokyo",
    "Asia/Singapore",
    "Australia/Sydney",
];

pub fn run_current_date(inputs: &Value) -> Result<Value, String> {
    let map = input_object(inputs, "Current Date")?;
    let timezone = map
        .get("timezone")
        .and_then(|v| if v.is_null() { None } else { v.as_str() })
        .unwrap_or("UTC");
    if !CURRENT_DATE_TIMEZONES.contains(&timezone) {
        return Err(format!(
            "Current Date: unsupported timezone \"{timezone}\". Allowed values: {}",
            CURRENT_DATE_TIMEZONES.join(", ")
        ));
    }
    Ok(json!({
        "tools": [{
            "name": "current_date",
            "timezone": timezone,
        }]
    }))
}
