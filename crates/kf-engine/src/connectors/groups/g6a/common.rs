//! Shared helpers for G6a connectors (reusing `g2::common` and `connectors/*`).

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    classify_transport_err, unreadable_answer, HttpReply,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop};
use crate::connectors::registry::ConnectorContext;
use crate::http_guard::guarded_fetch;

pub fn basic_auth(username: &str, password: &str) -> ConnectorAuth {
    let encoded = B64_STD.encode(format!("{username}:{password}"));
    ConnectorAuth::raw_authorization(format!("Basic {encoded}"))
}

pub fn redact_basic_bearer(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"(?i)Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    let s2 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    RE_AUTH
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]")
        .into_owned()
}

pub fn redact_json_field(s: &str, field: &str) -> String {
    let pat = format!(r#""{}"\s*:\s*"[^"]*""#, regex::escape(field));
    if let Ok(re) = Regex::new(&pat) {
        re.replace_all(s, format!(r#""{field}": "[REDACTED]""#))
            .into_owned()
    } else {
        s.to_string()
    }
}

/// Exact port of `runner/src/connectors/_freshErrors.ts::freshMessage`.
pub fn fresh_message(data: Option<&Value>) -> Option<String> {
    let d = data?;
    fn text(v: Option<&Value>) -> &str {
        v.and_then(Value::as_str).unwrap_or("")
    }
    let msg = text(prop(d, "message"));
    if !msg.is_empty() {
        return Some(msg.to_string());
    }
    let errors: Vec<String> = prop(d, "errors")
        .map(as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(|e| {
            let f = text(prop(e, "field"));
            let m = text(prop(e, "message"));
            match (f.is_empty(), m.is_empty()) {
                (true, true) => None,
                (false, true) => Some(f.to_string()),
                (true, false) => Some(m.to_string()),
                (false, false) => Some(format!("{f}: {m}")),
            }
        })
        .collect();
    let list = if errors.len() > 10 {
        format!(
            "{}; and {} more",
            errors[..10].join("; "),
            errors.len() - 10
        )
    } else {
        errors.join("; ")
    };
    let desc = text(prop(d, "description"));
    let joined = match (desc.is_empty(), list.is_empty()) {
        (true, true) => String::new(),
        (false, true) => desc.to_string(),
        (true, false) => list,
        (false, false) => format!("{desc} — {list}"),
    };
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

/// Fetch a full URL already validated by `CheckedHost` or guarded HTTP rules.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_url(
    vendor: &str,
    ctx: &ConnectorContext<'_>,
    url: &str,
    method: &str,
    auth: &[ConnectorAuth],
    extra_headers: &[(&str, &str)],
    body: Option<&Value>,
    raw_body: Option<Bytes>,
    timeout_ms: u64,
    writes_unsafe: bool,
    always_json_ct: bool,
) -> Result<HttpReply, ConnectorError> {
    let mut headers = HashMap::new();
    headers.insert("accept".to_string(), "application/json".to_string());
    let mut req_opts = ctx.http_opts.clone();
    req_opts.timeout = Duration::from_millis(timeout_ms);
    if ctx.cancel_rx.is_some() {
        req_opts.cancel_rx = ctx.cancel_rx.clone();
    }
    for a in auth {
        a.apply(&mut headers, &mut req_opts.credential_headers);
    }
    let body_bytes = if let Some(rb) = raw_body {
        Some(rb)
    } else if let Some(b) = body {
        headers.insert("content-type".to_string(), "application/json".to_string());
        Some(Bytes::from(
            serde_json::to_vec(b).expect("serialize json body"),
        ))
    } else if always_json_ct {
        headers.insert("content-type".to_string(), "application/json".to_string());
        None
    } else {
        None
    };
    for &(k, v) in extra_headers {
        headers.insert(k.to_ascii_lowercase(), v.to_string());
    }
    crate::connectors::groups::g8::common::assert_no_dot_segments(vendor, url)?;
    let resp = guarded_fetch(url, method, headers, body_bytes, &req_opts, ctx.witness)
        .await
        .map_err(|e| classify_transport_err(vendor, &e, writes_unsafe))?;
    let text = String::from_utf8_lossy(&resp.body).to_string();
    let json = if resp.status == 204 || resp.body.is_empty() {
        None
    } else {
        crate::raw_json::parse_json_slice_js(&resp.body).ok()
    };
    Ok(HttpReply {
        status: resp.status,
        headers: resp.headers,
        raw_body: resp.body,
        text,
        json,
    })
}

pub fn normalize_base_url(raw: &str) -> String {
    raw.trim_end_matches(['\t', '\n', '\r'])
        .trim_end_matches('/')
        .to_string()
}

pub fn require_json_reply(
    vendor: &str,
    name: &str,
    writes: bool,
    allow_204_empty_obj: bool,
    reply: &HttpReply,
) -> Result<Value, ConnectorError> {
    if reply.status == 204 || reply.status == 205 {
        return if allow_204_empty_obj {
            Ok(json!({}))
        } else {
            Err(unreadable_answer(vendor, name, writes, false))
        };
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(vendor, name, writes, true));
    }
    reply
        .json
        .clone()
        .ok_or_else(|| unreadable_answer(vendor, name, writes, false))
}

pub fn http_status_error(
    vendor: &str,
    status: u16,
    message: String,
    headers: &HashMap<String, String>,
    now_ms: i64,
    retryable_override: Option<bool>,
) -> ConnectorError {
    let (code, default_retryable) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
        429 => ("CONNECTOR_RATE_LIMITED", true),
        408 | 500..=599 => ("CONNECTOR_NETWORK_ERROR", true),
        _ => ("CONNECTOR_API_ERROR", false),
    };
    let retry_after_ms = if code == "CONNECTOR_RATE_LIMITED" {
        parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms)
    } else {
        None
    };
    let retryable = match (code, retryable_override) {
        ("CONNECTOR_AUTH_FAILED", _) => false,
        ("CONNECTOR_RATE_LIMITED", _) => true,
        (_, Some(ov)) => ov,
        _ => default_retryable,
    };
    let mut err = ConnectorError::plain(code, vendor, message);
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = retry_after_ms;
    err
}

/// Convert an `f64` to a JSON number matching JS semantics (preserve floats, use `i64` for exact ints).
pub fn f64_to_json(n: f64) -> Value {
    if !n.is_finite() {
        return json!(0);
    }
    if n.fract() == 0.0 && n >= (i64::MIN as f64) && n < (i64::MAX as f64) {
        let i = n as i64;
        if (i as f64) == n {
            return json!(i);
        }
    }
    serde_json::Number::from_f64(n)
        .map(Value::Number)
        .unwrap_or_else(|| json!(0))
}

/// Extract a whole number matching JavaScript `Number.isInteger(n)` as `i64`
/// (accepts JSON integers as well as integral floats like `5.0`).
pub fn json_whole_i64(v: &Value) -> Option<i64> {
    if let Some(i) = v.as_i64() {
        return Some(i);
    }
    let f = v.as_f64()?;
    if f.is_finite() && f.fract() == 0.0 && f >= (i64::MIN as f64) && f < 9_223_372_036_854_775_808.0 {
        Some(f as i64)
    } else {
        None
    }
}

/// Extract a non-negative whole number matching JavaScript `Number.isInteger(n)` as `u64`.
pub fn json_whole_u64(v: &Value) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    let f = v.as_f64()?;
    if f.is_finite() && f.fract() == 0.0 && f >= 0.0 && f < 18_446_744_073_709_551_616.0 {
        Some(f as u64)
    } else {
        None
    }
}

/// Iteratively normalize JSON numbers parsed by `serde_json` so integral floats (e.g. `1e3` -> `1000.0`)
/// serialize as integers matching V8 `JSON.stringify(JSON.parse(...))`.
/// Iterative so deeply nested JSON cannot overflow the stack.
pub fn normalize_js_numbers(v: &mut Value) {
    let mut stack = vec![v];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::Number(n) => {
                if n.is_f64()
                    && let Some(f) = n.as_f64()
                    && f.is_finite()
                {
                    *cur = f64_to_json(f);
                }
            }
            Value::Array(arr) => {
                stack.extend(arr.iter_mut());
            }
            Value::Object(map) => {
                stack.extend(map.values_mut());
            }
            _ => {}
        }
    }
}

/// Coerce an unknown JSON value to a JS number (default `0`), preserving floats.
pub fn js_num_val(v: Option<&Value>) -> Value {
    f64_to_json(crate::connectors::object_access::num_val(v, 0.0))
}

/// Format a JSON number value using JS `String(n)`.
pub fn js_num_str(v: &Value) -> String {
    match v {
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                crate::hash::format_js_number(f)
            } else {
                n.to_string()
            }
        }
        other => crate::connectors::object_access::str_val(Some(other), ""),
    }
}

/// Read an optional numeric input without truncating floats to `i64`.
pub fn opt_num_input(ctx: &ConnectorContext<'_>, key: &str) -> Option<Value> {
    ctx.inputs.get(key).filter(|v| v.is_number()).cloned()
}

/// Mirror JS `asRecord`: non-objects/null become `{}`, while arrays are preserved
/// so central output-schema validation catches them.
pub fn js_as_record(v: &Value) -> Value {
    if v.is_object() || v.is_array() {
        v.clone()
    } else {
        json!({})
    }
}

/// Dynamic-base-URL raw-REST passthrough delegating to `connectors::passthrough::run_passthrough_dynamic`.
/// Used for G6a vendors whose base URL comes from credentials (`connectwise`, `zendesk`).
pub async fn run_dynamic_passthrough(
    vendor: &str,
    display_name: &str,
    base_url_raw: &str,
    auth_headers: Vec<(String, String)>,
    default_headers: &[(&str, &str)],
    ctx: &ConnectorContext<'_>,
) -> Result<Value, ConnectorError> {
    crate::connectors::passthrough::run_passthrough_dynamic(
        ctx,
        vendor,
        display_name,
        base_url_raw,
        default_headers,
        None,
        auth_headers,
        Vec::new(),
    )
    .await
}
