//! Central runtime validator for connector step `outputSchema` definitions
//! exported from Node (`runner/dist`) via `crates/kf-proof/tools/export-output-schemas.mjs`.
//!
//! Mirrors Node's engine output check: when a connector step returns `Ok(value)`
//! that violates its declared Zod `outputSchema`, Rust rejects it as an unreadable
//! answer (`CONNECTOR_API_ERROR`, non-retryable, and `repeat_unsafe = true` for writes)
//! instead of silently passing empty/wrong-typed outputs downstream.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::Value;

use crate::connectors::helpers::ConnectorError;

const OUTPUT_SCHEMAS_JSON: &str = include_str!("../assets/connector_output_schemas.json");

struct Entry {
    vendor: String,
    display_name: String,
    schema: Value,
}

fn schema_map() -> &'static HashMap<String, Entry> {
    static MAP: OnceLock<HashMap<String, Entry>> = OnceLock::new();
    MAP.get_or_init(|| {
        let root: Value = serde_json::from_str(OUTPUT_SCHEMAS_JSON)
            .expect("invalid connector_output_schemas.json");
        let obj = root
            .as_object()
            .expect("connector_output_schemas.json root must be object");
        let mut map = HashMap::with_capacity(obj.len());
        for (cid, entry) in obj {
            let vendor = entry
                .get("vendor")
                .and_then(Value::as_str)
                .unwrap_or("connector")
                .to_string();
            let mut display_name = entry
                .get("displayName")
                .and_then(Value::as_str)
                .unwrap_or(&vendor)
                .to_string();
            if vendor == "google" {
                display_name = match cid.as_str() {
                    s if s.starts_with("google.gads_") => "Google Ads",
                    s if s.starts_with("google.ganalytics_") => "Google Analytics",
                    s if s.starts_with("google.gcal_") => "Google Calendar",
                    s if s.starts_with("google.gchat_") => "Google Chat",
                    s if s.starts_with("google.gcontacts_") => "Google Contacts",
                    s if s.starts_with("google.gdocs_") => "Google Docs",
                    s if s.starts_with("google.gdrive_") => "Google Drive",
                    s if s.starts_with("google.gmail_") => "Gmail",
                    s if s.starts_with("google.gsheets_") => "Google Sheets",
                    s if s.starts_with("google.gslides_") => "Google Slides",
                    _ => display_name.as_str(),
                }
                .to_string();
            }
            let schema = entry.get("schema").cloned().unwrap_or(Value::Null);
            map.insert(
                cid.clone(),
                Entry {
                    vendor,
                    display_name,
                    schema,
                },
            );
        }
        map
    })
}

fn matches_schema(schema: &Value, val: &Value) -> bool {
    let Some(obj) = schema.as_object() else {
        return true;
    };
    let kind = obj.get("k").and_then(Value::as_str).unwrap_or("any");
    match kind {
        "any" => true,
        "string" => val.is_string(),
        "number" => {
            let Some(n) = val.as_f64() else {
                return false;
            };
            if !n.is_finite() {
                return false;
            }
            if obj.get("safeint").and_then(Value::as_bool) == Some(true)
                && (n.fract() != 0.0 || n.abs() > 9_007_199_254_740_991.0)
            {
                return false;
            }
            if obj.get("int").and_then(Value::as_bool) == Some(true) && n.fract() != 0.0 {
                return false;
            }
            if let Some(min) = obj.get("min").and_then(Value::as_f64) {
                let excl = obj.get("minExclusive").and_then(Value::as_bool) == Some(true);
                if if excl { n <= min } else { n < min } {
                    return false;
                }
            }
            if let Some(max) = obj.get("max").and_then(Value::as_f64) {
                let excl = obj.get("maxExclusive").and_then(Value::as_bool) == Some(true);
                if if excl { n >= max } else { n > max } {
                    return false;
                }
            }
            true
        }
        "boolean" => val.is_boolean(),
        "literal" => obj
            .get("values")
            .and_then(Value::as_array)
            .is_some_and(|vs| vs.iter().any(|cand| cand == val)),
        "enum" => obj
            .get("values")
            .and_then(Value::as_array)
            .is_some_and(|vs| vs.iter().any(|cand| cand == val)),
        "nullable" => {
            if val.is_null() {
                return true;
            }
            obj.get("inner").is_none_or(|i| matches_schema(i, val))
        }
        "optional" => obj.get("inner").is_none_or(|i| matches_schema(i, val)),
        "array" => {
            let Some(arr) = val.as_array() else {
                return false;
            };
            let Some(elem) = obj.get("elem") else {
                return true;
            };
            arr.iter().all(|item| matches_schema(elem, item))
        }
        "record" => {
            let Some(map) = val.as_object() else {
                return false;
            };
            let Some(vs) = obj.get("val") else {
                return true;
            };
            map.values().all(|v| matches_schema(vs, v))
        }
        "union" => obj
            .get("options")
            .and_then(Value::as_array)
            .is_some_and(|opts| opts.iter().any(|o| matches_schema(o, val))),
        "object" => {
            let Some(map) = val.as_object() else {
                return false;
            };
            let Some(fields) = obj.get("fields").and_then(Value::as_object) else {
                return true;
            };
            for (fk, fs) in fields {
                let fk_kind = fs.get("k").and_then(Value::as_str).unwrap_or("any");
                match map.get(fk) {
                    None => {
                        if fk_kind == "optional" || fk_kind == "any" {
                            continue;
                        }
                        return false;
                    }
                    Some(v) => {
                        if !matches_schema(fs, v) {
                            return false;
                        }
                    }
                }
            }
            true
        }
        _ => true,
    }
}

/// Validate a connector step output against Node's exported Zod `outputSchema`.
/// Returns `Ok(())` when valid or when the step has no exported schema.
pub fn validate_connector_output(
    component_id: &str,
    value: &Value,
    writes: bool,
) -> Result<(), ConnectorError> {
    let Some(entry) = schema_map().get(component_id) else {
        return Ok(());
    };
    if matches_schema(&entry.schema, value) {
        return Ok(());
    }
    let message = if writes {
        crate::unreadable_answer::unreadable_answer_write_message(&entry.display_name)
    } else {
        crate::unreadable_answer::unreadable_answer_read_message(&entry.display_name, false)
    };
    let mut err = ConnectorError::plain("CONNECTOR_API_ERROR", &entry.vendor, message);
    err.retryable = false;
    err.repeat_unsafe = writes;
    Err(err)
}

#[cfg(test)]
mod tests {
    use super::matches_schema;
    use serde_json::json;

    #[test]
    fn number_safeint_bounds() {
        let s = json!({ "k": "number", "safeint": true });
        assert!(matches_schema(&s, &json!(0)));
        assert!(matches_schema(&s, &json!(-9_007_199_254_740_991i64)));
        assert!(matches_schema(&s, &json!(9_007_199_254_740_991i64)));
        assert!(!matches_schema(&s, &json!(1.5)));
        assert!(!matches_schema(&s, &json!(1e21)));
        assert!(!matches_schema(&s, &json!(9_007_199_254_740_992.0)));
        assert!(!matches_schema(&s, &json!(-9_007_199_254_740_992.0)));
    }

    #[test]
    fn number_int() {
        let s = json!({ "k": "number", "int": true });
        assert!(matches_schema(&s, &json!(0)));
        assert!(matches_schema(&s, &json!(42)));
        assert!(matches_schema(&s, &json!(-5)));
        assert!(!matches_schema(&s, &json!(1.5)));
    }

    #[test]
    fn number_min_and_min_exclusive() {
        let inc = json!({ "k": "number", "min": 1 });
        assert!(matches_schema(&inc, &json!(1)));
        assert!(!matches_schema(&inc, &json!(0.9)));

        let exc = json!({ "k": "number", "min": 1, "minExclusive": true });
        assert!(!matches_schema(&exc, &json!(1)));
        assert!(matches_schema(&exc, &json!(1.1)));
    }

    #[test]
    fn number_max_and_max_exclusive() {
        let inc = json!({ "k": "number", "max": 10 });
        assert!(matches_schema(&inc, &json!(10)));
        assert!(!matches_schema(&inc, &json!(10.1)));

        let exc = json!({ "k": "number", "max": 10, "maxExclusive": true });
        assert!(!matches_schema(&exc, &json!(10)));
        assert!(matches_schema(&exc, &json!(9.9)));
    }

    #[test]
    fn number_combined_safeint_min_zero() {
        let s = json!({ "k": "number", "safeint": true, "min": 0 });
        assert!(matches_schema(&s, &json!(0)));
        assert!(matches_schema(&s, &json!(1)));
        assert!(!matches_schema(&s, &json!(-1)));
        assert!(!matches_schema(&s, &json!(1.5)));
        assert!(!matches_schema(&s, &json!(1e21)));
    }
}
