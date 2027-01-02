//! Parse a list supplied as comma-separated text or a JSON array string.
//! Direct port of `runner/src/connectors/_textList.ts`.

use serde_json::Value;

use crate::input_schema::js_trim;

pub fn parse_text_list(value: &str) -> Vec<String> {
    let text = js_trim(value);
    if text.starts_with('[') {
        if let Ok(Value::Array(list)) = serde_json::from_str::<Value>(text) {
            return list
                .into_iter()
                .map(|item| match item {
                    Value::String(s) => s,
                    other => other.to_string(),
                })
                .map(|s| js_trim(&s).to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    text.split(',')
        .map(|s| js_trim(s).to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
