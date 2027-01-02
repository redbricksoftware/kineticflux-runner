use std::collections::BTreeMap;
use crate::input_schema::js_trim;
use crate::js_number::js_string_to_number;
use std::sync::Arc;

use serde_json::{json, Map, Number, Value};

use crate::hash::format_js_number;

/// The four generic trigger steps supported in D1 (matching `runner/src/triggers/`).
pub const GENERIC_TRIGGER_VERSIONS: &[(&str, u32)] = &[
    ("generic.webhook_trigger", 1),
    ("generic.manual_trigger", 1),
    ("generic.schedule_trigger", 2),
    ("generic.flow_input_trigger", 1),
];

/// Returns `true` if `component_id` is one of the 4 generic trigger components.
pub fn is_generic_trigger(component_id: &str) -> bool {
    component_version(component_id).is_some()
}

/// Returns the live version of a generic trigger component, if supported.
pub fn component_version(component_id: &str) -> Option<u32> {
    match component_id {
        "generic.webhook_trigger" => Some(1),
        "generic.manual_trigger" => Some(1),
        "generic.schedule_trigger" => Some(2),
        "generic.flow_input_trigger" => Some(1),
        _ => None,
    }
}

/// All generic trigger `(componentId, version)` pairs.
pub fn all_generic_trigger_versions() -> &'static [(&'static str, u32)] {
    GENERIC_TRIGGER_VERSIONS
}

/// Defense-in-depth blocklist mirroring `runner/src/triggers/webhook/webhook.trigger.ts`.
/// Matched case-insensitively so `X-Api-Key`, `x-api-key`, and `X-API-KEY` are all stripped.
const AUTH_HEADER_BLOCKLIST: &[&str] = &[
    "x-api-key",
    "authorization",
    "x-kf-signature",
    "x-kf-timestamp",
];

/// Headers allowed into trigger event filters (`@kineticflux/shared-dto/src/challenges/triggerEventFilter.ts`).
/// Allowlist rather than blocklist because nobody knows the names of all cookies, keys, and signatures.
pub const FILTER_HEADERS: &[&str] = &["content-type", "x-github-event", "x-shopify-topic"];

/// Arguments passed to a trigger `acceptsEvent` predicate.
pub struct EventFilterArgs<'a> {
    pub settings: &'a Value,
    pub raw: &'a Value,
    pub headers: BTreeMap<String, Value>,
}

/// Trigger event filter matching `Trigger.acceptsEvent` in `runner/src/engine/executor.ts`.
pub type EventFilterFn = Arc<dyn Fn(&EventFilterArgs<'_>) -> bool + Send + Sync>;

/// Filter headers for trigger event filtering, keeping only allowlisted names (lowercased).
pub fn filter_headers(headers: Option<&Value>) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    let Some(Value::Object(map)) = headers else {
        return out;
    };
    for (name, value) in map {
        let lower = name.to_ascii_lowercase();
        if FILTER_HEADERS.contains(&lower.as_str()) {
            out.insert(lower, value.clone());
        }
    }
    out
}

/// Overlay seed values (a trigger payload, or the item of a loop) onto a vertex's literal config,
/// skipping reserved JavaScript keys (`runner/src/engine/executor.ts::applySeed`).
pub fn apply_seed(inputs: &mut Map<String, Value>, seed: Option<&Value>) {
    let Some(Value::Object(map)) = seed else {
        return;
    };
    for (key, value) in map {
        if key == "__proto__" || key == "constructor" || key == "prototype" {
            continue;
        }
        inputs.insert(key.clone(), value.clone());
    }
}

fn drop_auth_headers(headers: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if !AUTH_HEADER_BLOCKLIST.contains(&lower.as_str()) {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

fn validate_optional_string_record<'a>(
    inputs: &'a Map<String, Value>,
    field: &str,
) -> Result<Option<&'a Map<String, Value>>, String> {
    let Some(val) = inputs.get(field) else {
        return Ok(None);
    };
    let Some(obj) = val.as_object() else {
        return Err(format!(
            "Invalid input at '{field}': expected record of strings"
        ));
    };
    for (k, v) in obj {
        if !v.is_string() {
            return Err(format!(
                "Invalid input at '{field}.{k}': expected string"
            ));
        }
    }
    Ok(Some(obj))
}

/// Dispatch one of the 4 generic trigger components.
/// Returns a JSON object mapping output handle names to their JSON values.
pub fn execute_generic_trigger(
    component_id: &str,
    inputs: &Value,
    actor_user_id: Option<&str>,
    now_iso: &str,
) -> Result<Value, String> {
    let empty_map = Map::new();
    let map = inputs.as_object().unwrap_or(&empty_map);

    match component_id {
        "generic.webhook_trigger" => run_webhook_trigger(map),
        "generic.manual_trigger" => Ok(run_manual_trigger(actor_user_id, now_iso)),
        "generic.schedule_trigger" => Ok(run_schedule_trigger(map, now_iso)),
        "generic.flow_input_trigger" => run_flow_input_trigger(map),
        other => Err(format!("Unknown generic trigger '{other}'")),
    }
}

fn run_webhook_trigger(inputs: &Map<String, Value>) -> Result<Value, String> {
    // Zod inputSchema: { body?: unknown, headers?: Record<string, string>, query?: Record<string, string> }
    let headers_in = validate_optional_string_record(inputs, "headers")?;
    let query_in = validate_optional_string_record(inputs, "query")?;

    // Missing `body` key (JS `undefined`) falls back to authored `samplePayload`.
    // An explicit `body: null` does NOT read `samplePayload`, then `body ?? {}` turns null into `{}`.
    let body_opt: Option<Value> = if let Some(b) = inputs.get("body") {
        Some(b.clone())
    } else if let Some(sample) = inputs.get("samplePayload").and_then(Value::as_str) {
        if !sample.trim().is_empty() {
            serde_json::from_str::<Value>(sample).ok()
        } else {
            None
        }
    } else {
        None
    };

    let body = match body_opt {
        None | Some(Value::Null) => json!({}),
        Some(v) => v,
    };

    let headers = match headers_in {
        Some(h) => Value::Object(drop_auth_headers(h)),
        None => json!({}),
    };

    let query = match query_in {
        Some(q) => Value::Object(q.clone()),
        None => json!({}),
    };

    let mut out = Map::new();
    out.insert("body".to_string(), body);
    out.insert("headers".to_string(), headers);
    out.insert("query".to_string(), query);
    Ok(Value::Object(out))
}

fn run_manual_trigger(actor_user_id: Option<&str>, now_iso: &str) -> Value {
    let mut trigger = Map::new();
    trigger.insert("triggeredAt".to_string(), Value::String(now_iso.to_string()));
    trigger.insert(
        "triggeredBy".to_string(),
        Value::String(actor_user_id.unwrap_or("unknown").to_string()),
    );
    let mut out = Map::new();
    out.insert("trigger".to_string(), Value::Object(trigger));
    Value::Object(out)
}

fn run_schedule_trigger(inputs: &Map<String, Value>, now_iso: &str) -> Value {
    let scheduled_for = inputs
        .get("scheduledFor")
        .and_then(Value::as_str)
        .unwrap_or(now_iso);
    let timezone = inputs
        .get("timezone")
        .and_then(Value::as_str)
        .unwrap_or("UTC");
    let mut trigger = Map::new();
    trigger.insert(
        "scheduledFor".to_string(),
        Value::String(scheduled_for.to_string()),
    );
    trigger.insert("firedAt".to_string(), Value::String(now_iso.to_string()));
    trigger.insert("timezone".to_string(), Value::String(timezone.to_string()));
    let mut out = Map::new();
    out.insert("trigger".to_string(), Value::Object(trigger));
    Value::Object(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowIoType {
    String,
    Number,
    Boolean,
    Object,
    Array,
    Enum,
}

fn safe_flow_io_type_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Null => "[object Null]".to_string(),
        Value::Bool(_) => "[object Boolean]".to_string(),
        Value::Number(_) => "[object Number]".to_string(),
        Value::Array(_) => "[object Array]".to_string(),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

/// Port of `@kineticflux/shared-dto/src/shared/utils/flowIoToZod.ts::normalizeFlowIoType`.
pub fn normalize_flow_io_type(raw_type: Option<&Value>, field_name: &str) -> Result<FlowIoType, String> {
    if let Some(Value::String(s)) = raw_type {
        match js_trim(s).to_ascii_lowercase().as_str() {
            "string" | "text" => return Ok(FlowIoType::String),
            "number" | "int" | "integer" | "float" => return Ok(FlowIoType::Number),
            "boolean" | "bool" => return Ok(FlowIoType::Boolean),
            "object" | "json" => return Ok(FlowIoType::Object),
            "array" | "list" => return Ok(FlowIoType::Array),
            "enum" => return Ok(FlowIoType::Enum),
            _ => {}
        }
    }
    let type_str = match raw_type {
        Some(v) => safe_flow_io_type_string(v),
        None => "[object Undefined]".to_string(),
    };
    Err(format!(
        "Unknown flow I/O type '{type_str}' on field '{field_name}'"
    ))
}

fn parse_js_number_string(raw: &str) -> Option<f64> {
    // An empty text is not 0 here, and `z.number()` takes no infinity.
    if js_trim(raw).is_empty() {
        return None;
    }
    js_string_to_number(raw).filter(|n| n.is_finite())
}

fn f64_to_json_number(n: f64) -> Option<Number> {
    if !n.is_finite() {
        return None;
    }
    if n == 0.0 {
        return Some(Number::from(0));
    }
    // Written without `.0`, as JavaScript does up to 1e21. Beyond 64 bits it stays a double.
    if n.fract() == 0.0 {
        if (0.0..18_446_744_073_709_551_616.0).contains(&n) {
            return Some(Number::from(n as u64));
        }
        if n < 0.0 && n >= -9_223_372_036_854_775_808.0 {
            return Some(Number::from(n as i64));
        }
    }
    Number::from_f64(n)
}

fn coerce_flow_io_value(
    field_name: &str,
    io_type: FlowIoType,
    enum_values: &[String],
    val: &Value,
) -> Result<Value, String> {
    match io_type {
        FlowIoType::String => match val {
            Value::String(s) => Ok(Value::String(s.clone())),
            Value::Number(n) => {
                let f = n.as_f64().unwrap_or(f64::NAN);
                Ok(Value::String(format_js_number(f)))
            }
            Value::Bool(b) => Ok(Value::String(if *b { "true" } else { "false" }.to_string())),
            _ => Err(format!("Invalid input at '{field_name}': expected string")),
        },
        FlowIoType::Number => match val {
            Value::Number(n) => {
                let f = n.as_f64().ok_or_else(|| {
                    format!("Invalid input at '{field_name}': must be a number")
                })?;
                if !f.is_finite() {
                    return Err(format!("Invalid input at '{field_name}': must be a number"));
                }
                Ok(Value::Number(n.clone()))
            }
            Value::String(s) => {
                let f = parse_js_number_string(s)
                    .ok_or_else(|| format!("Invalid input at '{field_name}': must be a number"))?;
                let num = f64_to_json_number(f)
                    .ok_or_else(|| format!("Invalid input at '{field_name}': must be a number"))?;
                Ok(Value::Number(num))
            }
            _ => Err(format!("Invalid input at '{field_name}': must be a number")),
        },
        FlowIoType::Boolean => match val {
            Value::Bool(b) => Ok(Value::Bool(*b)),
            Value::String(s) => match js_trim(s).to_ascii_lowercase().as_str() {
                "true" | "1" => Ok(Value::Bool(true)),
                "false" | "0" => Ok(Value::Bool(false)),
                _ => Err(format!("Invalid input at '{field_name}': expected boolean")),
            },
            _ => Err(format!("Invalid input at '{field_name}': expected boolean")),
        },
        FlowIoType::Object => match val {
            Value::Object(m) => Ok(Value::Object(m.clone())),
            _ => Err(format!("Invalid input at '{field_name}': expected object")),
        },
        FlowIoType::Array => match val {
            Value::Array(a) => Ok(Value::Array(a.clone())),
            _ => Err(format!("Invalid input at '{field_name}': expected array")),
        },
        FlowIoType::Enum => match val {
            Value::String(s) if enum_values.iter().any(|ev| ev == s) => Ok(Value::String(s.clone())),
            _ => Err(format!(
                "Invalid input at '{field_name}': expected one of {}",
                enum_values.join("|")
            )),
        },
    }
}

/// Structured error returned by [`parse_flow_io_field`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowIoFieldError {
    /// Malformed field declaration (missing `name`, unknown `type`, or `ENUM` without `enumValues`).
    /// `unmetDeclaredFields` ignores these so `build()` reports them loudly.
    BadDeclaration(String),
    /// Runtime input value failed coercion/validation (or required value was absent).
    InvalidValue(String),
}

impl std::fmt::Display for FlowIoFieldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FlowIoFieldError::BadDeclaration(m) | FlowIoFieldError::InvalidValue(m) => {
                f.write_str(m)
            }
        }
    }
}

/// Port of `@kineticflux/shared-dto/src/shared/utils/flowIoToZod.ts::flowIoFieldToZod`.
///
/// - `value == None` represents JS `undefined` (key absent from inputs).
/// - Returns `Ok(Some(coerced))` when a value is produced (including via `field.default` `.prefault()`).
/// - Returns `Ok(None)` when `value == None`, `field.default` is absent, and `!field.required` (`.optional()`).
/// - Returns `Err(FlowIoFieldError::BadDeclaration(_))` on missing `name`, unknown `type`, or empty `enumValues`.
/// - Returns `Err(FlowIoFieldError::InvalidValue(_))` when coercion/validation fails.
pub fn parse_flow_io_field(
    field_val: &Value,
    value: Option<&Value>,
) -> Result<Option<Value>, FlowIoFieldError> {
    let field = field_val.as_object().ok_or_else(|| {
        FlowIoFieldError::BadDeclaration("Flow I/O field definition must be an object".to_string())
    })?;
    let name = field
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            FlowIoFieldError::BadDeclaration("Flow input field missing string 'name'".to_string())
        })?;
    let io_type = normalize_flow_io_type(field.get("type"), name)
        .map_err(FlowIoFieldError::BadDeclaration)?;
    let enum_values: Vec<String> = field
        .get("enumValues")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if io_type == FlowIoType::Enum && enum_values.is_empty() {
        return Err(FlowIoFieldError::BadDeclaration(format!(
            "ENUM field '{name}' has no enumValues"
        )));
    }

    let required = field
        .get("required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let default_val = field.get("default");

    match value {
        Some(v) => coerce_flow_io_value(name, io_type, &enum_values, v)
            .map(Some)
            .map_err(FlowIoFieldError::InvalidValue),
        None => match default_val {
            Some(def) => coerce_flow_io_value(name, io_type, &enum_values, def)
                .map(Some)
                .map_err(FlowIoFieldError::InvalidValue),
            None if required => Err(FlowIoFieldError::InvalidValue(format!(
                "Invalid input at '{name}': required"
            ))),
            None => Ok(None),
        },
    }
}

fn run_flow_input_trigger(inputs: &Map<String, Value>) -> Result<Value, String> {
    let declared = match inputs.get("__inputs").and_then(Value::as_array) {
        Some(arr) => arr.as_slice(),
        None => &[],
    };

    let mut out = Map::new();
    for entry in declared {
        let Some(field) = entry.as_object() else {
            continue;
        };
        let name = field
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "Flow input field missing string 'name'".to_string())?;
        if name == "__proto__" || name == "constructor" || name == "prototype" {
            continue;
        }
        // Match JS: only keys actually present on ctx.inputs are included before Zod parse;
        // absent keys fall back to `.prefault(default)` or fail if required.
        if let Some(coerced) =
            parse_flow_io_field(entry, inputs.get(name)).map_err(|e| e.to_string())?
        {
            out.insert(name.to_string(), coerced);
        }
    }

    Ok(Value::Object(out))
}
