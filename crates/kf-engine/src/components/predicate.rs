//! The conditions of Filter and If/Then/Split: `components/shared/predicate.ts` of the Node runner.

use serde_json::Value;

use super::r2a_steps::to_js_json_compact;
use crate::input_schema::js_coerce_number;
use crate::js_number::js_string;
use crate::paths::dot_path_raw;
use crate::raw_json::{parse_json_value_js, JsonKind, RawJson, RawJsonError};

/// `===`. Two lists or objects are never the same one.
fn is_same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(_) | Value::Object(_), _) => false,
        _ => a == b,
    }
}

fn as_text(value: &Value) -> String {
    match value {
        Value::Array(_) | Value::Object(_) => to_js_json_compact(value),
        other => js_string(other),
    }
}

/// Whether `found`, the value at `field`, fulfils the condition. None: `undefined`. Also gives the warning for the log.
pub fn matches_predicate(caller: &str, field: &str, found: Option<&Value>, operator: &str, value: Option<&Value>) -> (bool, Option<String>) {
    let found_value = found.filter(|found| !found.is_null());
    if operator == "exists" {
        return (found_value.is_some(), None);
    }
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return (false, Some(format!("{caller}: predicate on field \"{field}\" has no value for operator \"{operator}\" — predicate evaluates false.")));
    };
    let matches = match operator {
        "eq" => found.is_some_and(|found| is_same(found, value)),
        "neq" => !found.is_some_and(|found| is_same(found, value)),
        "contains" => found_value.is_some_and(|found| as_text(found).contains(&as_text(value))),
        "gt" | "lt" => {
            let (a, b) = (found.map_or(f64::NAN, js_coerce_number), js_coerce_number(value));
            if a.is_nan() || b.is_nan() {
                return (false, Some(format!("{caller}: {operator} coercion produced NaN for field \"{field}\" — predicate evaluates false.")));
            }
            if operator == "gt" { a > b } else { a < b }
        }
        "in" => match value.as_array() {
            Some(list) => found.is_some_and(|found| list.iter().any(|item| is_same(found, item))),
            None => return (false, Some(format!("{caller}: \"in\" operator on field \"{field}\" expects value to be an array — predicate evaluates false."))),
        },
        _ => false,
    };
    (matches, None)
}

/// The condition of If/Then/Split. Only the value at `field` is read from `item`.
pub fn evaluate_predicate(item: &RawJson, field: &str, operator: &str, value: Option<&Value>) -> Result<(bool, Option<String>), RawJsonError> {
    let found = dot_path_raw(item, field)?.map(|found| {
        parse_json_value_js(found.as_str()).unwrap_or_else(|_| match found.kind() {
            // With half of an emoji in it.
            JsonKind::String => String::from_utf16_lossy(&found.decode_string_utf16().unwrap_or_default()).into(),
            _ => found.as_str().into(),
        })
    });
    Ok(matches_predicate("IfThenSplit", field, found.as_ref(), operator, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_never_matches_missing_or_null() {
        let j = RawJson::from_string(r#"{"a":null,"b":"hello world"}"#.into(), 32).unwrap();
        let needle = Value::from("null");
        assert_eq!(evaluate_predicate(&j, "a", "contains", Some(&needle)).unwrap().0, false);
        assert_eq!(evaluate_predicate(&j, "missing", "contains", Some(&needle)).unwrap().0, false);
        let hw = Value::from("world");
        assert_eq!(evaluate_predicate(&j, "b", "contains", Some(&hw)).unwrap().0, true);
    }

    #[test]
    fn numeric_eq_treats_neg_zero_and_1_0_like_js() {
        let j = RawJson::from_string(r#"{"z":-0.0,"n":1.0}"#.into(), 32).unwrap();
        let zero = Value::from(0);
        let one = Value::from(1);
        assert!(evaluate_predicate(&j, "z", "eq", Some(&zero)).unwrap().0);
        assert!(evaluate_predicate(&j, "n", "eq", Some(&one)).unwrap().0);
    }
}
