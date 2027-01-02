//! What the HTTP Request step makes of its inputs and of an answer, as `http-request.component.ts` does. The request
//! itself, its repeats and its errors are in the engine, next to the protection against repeated writes.

use std::collections::HashMap;

use serde_json::{Map, Value};

use crate::hash::format_js_string;
use crate::js_number::{js_entries, js_string};
use crate::raw_json::RawJson;

/// Adds the query parameters. As with `URLSearchParams`, the query that the address has already is written anew.
pub fn url_with_query(raw: &str, params: Option<&Map<String, Value>>) -> String {
    let Some(params) = params.filter(|p| !p.is_empty()) else {
        return raw.to_string();
    };
    let Ok(mut url) = url::Url::parse(raw) else {
        return raw.to_string();
    };
    let present: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let added = js_entries(params).into_iter().map(|(name, value)| (name.clone(), js_string(value)));
    url.query_pairs_mut().clear().extend_pairs(present.into_iter().chain(added));
    url.into()
}

/// The author's headers with lowercase names. Of two that differ in case only, the later one counts.
pub fn own_headers(headers: Option<&Map<String, Value>>) -> HashMap<String, String> {
    let texts = headers.map(js_entries).unwrap_or_default().into_iter();
    texts.filter_map(|(name, value)| Some((name.to_lowercase(), value.as_str()?.to_string()))).collect()
}

/// The body to send. It sets the content type for `json` and `form-urlencoded` unless the author did; `raw` has none.
pub fn encode_body(
    method: &str,
    body_type: &str,
    body: Option<&RawJson>,
    headers: &mut HashMap<String, String>,
) -> Result<Option<String>, String> {
    if matches!(method, "GET" | "HEAD") {
        return Ok(None);
    }
    let mut set_type = |media: &str| {
        let present = headers.entry("content-type".into()).or_default();
        if present.is_empty() {
            *present = media.into();
        }
    };
    let as_json = |body: &RawJson| body.to_js_canonical_string().map_err(|e| e.to_string());
    let as_value = |body: &RawJson| body.to_value();
    match (body_type, body) {
        ("json", Some(body)) => {
            let text = as_json(body)?;
            set_type("application/json");
            Ok(Some(text))
        }
        ("raw", None) => Ok(Some(String::new())),
        ("raw", Some(body)) => Ok(Some(match body.as_str().as_bytes().first() {
            Some(b'{' | b'[') => as_json(body)?,
            _ => match as_value(body) {
                Value::Null => String::new(),
                value => js_string(&value),
            },
        })),
        ("form-urlencoded", body) => {
            let fields = match body.map(as_value) {
                None | Some(Value::Null) => Map::new(),
                Some(Value::Object(fields)) => fields,
                Some(other) => {
                    let got = match other {
                        Value::Array(_) => "an array",
                        Value::Bool(_) => "a boolean",
                        Value::Number(_) => "a number",
                        _ => "a string",
                    };
                    return Err(format!("expected an object of key/value pairs, got {got}"));
                }
            };
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.extend_pairs(js_entries(&fields).into_iter().map(|(name, value)| (name, js_string(value))));
            set_type("application/x-www-form-urlencoded");
            Ok(Some(form.finish()))
        }
        _ => Ok(None),
    }
}

/// A body as text. What is not valid UTF-8 becomes replacement characters, so that a request that the server carried
/// out never fails for it. An answer that says it is Latin-1 is read as that (Node reads that as UTF-8 too).
pub fn body_text(content_type: &str, body: &[u8]) -> String {
    let content_type = content_type.to_ascii_lowercase();
    if std::str::from_utf8(body).is_err() && (content_type.contains("iso-8859-1") || content_type.contains("latin1")) {
        return body.iter().map(|&b| char::from(b)).collect();
    }
    String::from_utf8_lossy(body).into_owned()
}

/// `/^application\/(json|.+\+json)/i`
pub fn is_json_type(content_type: &str) -> bool {
    let content_type = content_type.to_ascii_lowercase();
    content_type
        .strip_prefix("application/")
        .is_some_and(|rest| rest.starts_with("json") || rest.match_indices("+json").any(|(at, _)| at > 0))
}

/// The output of an answer, as JSON text. None: the answer says that it is JSON, and is not empty.
pub fn output_without_json(content_type: &str, text: &str) -> Option<String> {
    if !is_json_type(content_type) {
        return Some(format_js_string(text));
    }
    crate::input_schema::js_trim(text).is_empty().then(|| "null".into())
}
