//! Safe accessors for loosely-typed JSON returned by vendor HTTP APIs and webhooks.
//! Direct port of `@kineticflux/shared-dto/src/shared/utils/objectAccess.ts`.

use crate::input_schema::js_trim;
use serde_json::{Map, Value};
use std::sync::OnceLock;

/// View an unknown value as a string-keyed map (empty map if not an object).
pub fn as_record(value: &Value) -> &Map<String, Value> {
    static EMPTY_MAP: OnceLock<Map<String, Value>> = OnceLock::new();
    value.as_object().unwrap_or_else(|| EMPTY_MAP.get_or_init(Map::new))
}

/// Read `value[key]` safely; returns `None` for non-objects or missing keys.
pub fn prop<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    as_record(value).get(key)
}

/// View an unknown value as a slice (empty slice if not an array).
pub fn as_array(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or(&[])
}

/// Coerce an unknown value to a string, defaulting nullish/objects/arrays to `fallback`.
/// Mirrors `String(x ?? '')` in `objectAccess.ts`.
pub fn str_val(value: Option<&Value>, fallback: &str) -> String {
    match value {
        None | Some(Value::Null) => fallback.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => {
            if let Some(f) = n.as_f64() {
                crate::hash::format_js_number(f)
            } else {
                n.to_string()
            }
        }
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => fallback.to_string(),
    }
}

/// Coerce an unknown value to a number, defaulting non-numeric input to `fallback`.
pub fn num_val(value: Option<&Value>, fallback: f64) -> f64 {
    match value {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(fallback),
        Some(Value::String(s)) => {
            let t = js_trim(s);
            if t.is_empty() {
                0.0
            } else {
                t.parse::<f64>().ok().filter(|n| !n.is_nan()).unwrap_or(fallback)
            }
        }
        Some(Value::Bool(true)) => 1.0,
        Some(Value::Bool(false)) => 0.0,
        _ => fallback,
    }
}

/// An amount of money, or `None` when missing or unreadable (`0` would say nothing is owed).
pub fn amount_of(value: Option<&Value>) -> Option<f64> {
    let n = match value {
        Some(Value::String(s)) if !js_trim(s).is_empty() => js_trim(s).parse::<f64>().ok()?,
        Some(Value::Number(n)) => n.as_f64()?,
        _ => return None,
    };
    if n.is_finite() { Some(n) } else { None }
}

/// Coerce an unknown value to a boolean using JavaScript truthiness.
pub fn bool_val(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

/// Parse JSON strictly and recursively strip reserved JavaScript keys
/// (`__proto__`, `constructor`, `prototype`).
pub fn parse_json_safe(raw: &str) -> Result<Value, String> {
    let mut val = crate::raw_json::parse_json_slice_js(raw.as_bytes()).map_err(|e| e.to_string())?;
    strip_proto_keys(&mut val);
    Ok(val)
}

/// Iteratively strip `__proto__`, `constructor`, and `prototype` object keys in place
/// (uses an explicit stack so deeply nested JSON cannot overflow the thread stack).
pub fn strip_proto_keys(val: &mut Value) {
    let mut stack = vec![val];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::Object(map) => {
                map.retain(|k, _| !matches!(k.as_str(), "__proto__" | "constructor" | "prototype"));
                for v in map.values_mut() {
                    stack.push(v);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    stack.push(item);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::strip_proto_keys;
    use serde_json::{json, Map, Value};

    #[test]
    fn strip_proto_keys_handles_deep_nesting_without_stack_overflow() {
        let mut cur = json!({ "__proto__": { "polluted": true }, "ok": 1 });
        for _ in 0..500 {
            let mut m = Map::new();
            m.insert("next".to_string(), cur);
            cur = Value::Object(m);
        }
        strip_proto_keys(&mut cur);
        let mut walk = &cur;
        for _ in 0..500 {
            walk = walk.get("next").unwrap();
        }
        assert!(walk.get("__proto__").is_none());
        assert_eq!(walk.get("ok"), Some(&json!(1)));
    }
}
