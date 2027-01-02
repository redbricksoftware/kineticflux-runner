//! Port of `runner/src/connectors/_blankText.ts`.

use serde_json::Map;
use serde_json::Value;

use crate::input_schema::js_trim;

/// Remove named text fields whose value is empty or whitespace-only.
///
/// A text field that somebody typed into and emptied again holds `""` and looks like one
/// that was never filled. An update step must not send that: it would wipe the vendor's value.
pub fn blank_to_undefined(inputs: &Value, fields: &[&str]) -> Value {
    let Some(obj) = inputs.as_object() else {
        return inputs.clone();
    };
    let mut out = Map::with_capacity(obj.len());
    for (k, v) in obj {
        if fields.contains(&k.as_str()) {
            if let Value::String(s) = v {
                if js_trim(s).is_empty() {
                    continue;
                }
            }
        }
        out.insert(k.clone(), v.clone());
    }
    Value::Object(out)
}

/// Returns `true` when `value` is `None`, `null`, or a blank/whitespace string.
pub fn is_blank_text(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => js_trim(s).is_empty(),
        _ => false,
    }
}
