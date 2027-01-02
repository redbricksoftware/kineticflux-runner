//! Shared helpers for G8 connectors (`svc`-managed OAuth2, region hosts, Meta, file streaming).

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    classify_transport_err, unreadable_answer, HttpReply,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::run_passthrough_dynamic;
use crate::connectors::registry::ConnectorContext;
use crate::http_guard::{guarded_fetch, HttpGuardError};

pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Match JS `retryAfterHeader != null && !Number.isNaN(Number(retryAfterHeader)) ? Number(retryAfterHeader) * 1000 : undefined`.
/// Note: `""` coerces to `0`, negative numbers are not clamped, HTTP-dates return `None`.
pub fn retry_after_num_only(header: Option<&str>) -> Option<u64> {
    let raw = header?;
    let trimmed = crate::input_schema::js_trim(raw);
    if trimmed.is_empty() {
        return Some(0);
    }
    let n = trimmed.parse::<f64>().ok()?;
    if !n.is_finite() || n < 0.0 {
        return None;
    }
    Some((n * 1000.0) as u64)
}

/// Match Pinterest `x-ratelimit-reset` epoch-seconds calculation.
pub fn parse_epoch_reset_sec(header: Option<&str>, now_ms: i64) -> Option<u64> {
    let raw = header?;
    let trimmed = crate::input_schema::js_trim(raw);
    let reset = if trimmed.is_empty() {
        0.0
    } else {
        trimmed.parse::<f64>().ok()?
    };
    if !reset.is_finite() || reset <= 0.0 {
        return None;
    }
    let now_sec = (now_ms / 1000) as f64;
    let diff = reset - now_sec;
    if diff > 0.0 {
        Some((diff * 1000.0) as u64)
    } else {
        None
    }
}

/// Direct port of `runner/src/connectors/_pathSegment.ts::hasDotSegment`.
/// Inspects a RAW URL or path (before `Url::parse` resolves dot segments away):
/// strips `\t`/`\r`/`\n`, drops query/fragment, strips `scheme://authority`, and
/// checks every `/`- or `\`-separated segment for `.`, `..`, or `%2e` variants.
pub fn has_dot_segment(raw_url: &str) -> bool {
    let cleaned: String = raw_url
        .chars()
        .filter(|&c| c != '\t' && c != '\r' && c != '\n')
        .collect();
    let without_qf = cleaned.split(['?', '#']).next().unwrap_or("");
    let path_only = if let Some(idx) = without_qf.find("://") {
        let after = &without_qf[idx + 3..];
        match after.find(['/', '\\']) {
            Some(slash) => &after[slash..],
            None => "",
        }
    } else {
        without_qf
    };
    static RE_DOT: OnceLock<Regex> = OnceLock::new();
    let re = RE_DOT.get_or_init(|| Regex::new(r"(?i)^(?:\.|%2e){1,2}$").unwrap());
    path_only.split(['/', '\\']).any(|seg| re.is_match(seg))
}

/// Direct port of `runner/src/connectors/_pathSegment.ts::assertNoDotSegments`.
pub fn assert_no_dot_segments(vendor: &str, raw_url: &str) -> Result<(), ConnectorError> {
    if has_dot_segment(raw_url) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            "The request path must not have \".\" or \"..\" as a part; no request was sent",
        ));
    }
    Ok(())
}

/// Direct port of `runner/src/connectors/_metaErrors.ts::metaStatus`.
pub fn meta_status(data: Option<&Value>, http_status: u16) -> u16 {
    let code = data
        .and_then(|d| prop(d, "error"))
        .and_then(|e| prop(e, "code"))
        .and_then(|c| c.as_i64().or_else(|| c.as_f64().map(|f| f as i64)));
    match code {
        Some(102 | 190) => 401,
        Some(4 | 17 | 32 | 341 | 613 | 80001 | 80002) => 429,
        _ => http_status,
    }
}

/// Redact `Bearer`, `Authorization:`, `access_token=`, and `"accessToken": "..."`.
pub fn redact_meta_creds(s: &str) -> String {
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    static RE_QS: OnceLock<Regex> = OnceLock::new();
    static RE_JSON: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(s, "Bearer [REDACTED]");
    let s2 = RE_AUTH
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s1, "${1}[REDACTED]");
    let s3 = RE_QS
        .get_or_init(|| Regex::new(r"(?i)access_token=[^&\s\x22]+").unwrap())
        .replace_all(&s2, "access_token=[REDACTED]");
    RE_JSON
        .get_or_init(|| Regex::new(r#""accessToken"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s3, r#""accessToken": "[REDACTED]""#)
        .into_owned()
}

/// Direct port of `runner/src/connectors/whatsapp/_redaction.ts::redactMetaTokenShape`.
pub fn redact_meta_token_shape(s: &str) -> String {
    static RE_EAA: OnceLock<Regex> = OnceLock::new();
    RE_EAA
        .get_or_init(|| Regex::new(r"\bEAA[A-Za-z0-9_-]{12,}").unwrap())
        .replace_all(s, "[REDACTED]")
        .into_owned()
}

/// Escape non-ASCII UTF-16 code units as `\uXXXX` (matches Dropbox `httpHeaderSafeJson`).
pub fn http_header_safe_json(val: &Value) -> String {
    let raw = serde_json::to_string(val).expect("serialize header json");
    let mut out = String::with_capacity(raw.len());
    for unit in raw.encode_utf16() {
        if unit >= 0x80 {
            out.push_str(&format!("\\u{unit:04x}"));
        } else {
            out.push(unit as u8 as char);
        }
    }
    out
}

/// Extract raw bytes from a file handle input (supports `{"$bytes":"..."}` and base64 strings).
pub fn file_handle_bytes(file_val: &Value) -> Option<Vec<u8>> {
    let bytes_val = file_val.get("bytes")?;
    if let Some(s) = bytes_val.get("$bytes").and_then(Value::as_str) {
        return Some(crate::connectors::helpers::decode_base64_forgiving(s));
    }
    if let Some(s) = bytes_val.as_str() {
        return Some(crate::connectors::helpers::decode_base64_forgiving(s));
    }
    None
}

/// Check if a transport/error message matches Node's `isNetworkError` substrings.
pub fn is_node_network_msg(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("fetch failed")
        || low.contains("getaddrinfo enotfound")
        || low.contains("econnrefused")
        || low.contains("etimedout")
        || low.contains("network")
}

/// Shared G8 HTTP fetch with optional `Accept`, explicit `Content-Type` control, and optional byte cap.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_g8(
    vendor: &str,
    ctx: &ConnectorContext<'_>,
    url: &str,
    method: &str,
    auth: &[ConnectorAuth],
    extra_headers: &[(&str, &str)],
    accept: Option<&str>,
    body: Option<&Value>,
    raw_body: Option<Bytes>,
    always_json_ct: bool,
    timeout_ms: u64,
    max_response_bytes: Option<usize>,
    writes_unsafe: bool,
) -> Result<HttpReply, ConnectorError> {
    let mut headers = HashMap::new();
    if let Some(a) = accept {
        headers.insert("accept".to_string(), a.to_string());
    }
    let mut req_opts = ctx.http_opts.clone();
    req_opts.timeout = Duration::from_millis(timeout_ms);
    if let Some(cap) = max_response_bytes {
        req_opts.max_response_bytes = cap;
    }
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
    let resp = guarded_fetch(url, method, headers, body_bytes, &req_opts, ctx.witness)
        .await
        .map_err(|e| classify_g8_transport_err(vendor, &e, writes_unsafe))?;
    let text = String::from_utf8_lossy(&resp.body).to_string();
    let json = if resp.status == 204 || resp.status == 205 || resp.body.is_empty() {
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

pub fn classify_g8_transport_err(
    vendor: &str,
    err: &HttpGuardError,
    writes_unsafe: bool,
) -> ConnectorError {
    classify_transport_err(vendor, err, writes_unsafe)
}

/// Port of `readJson(vendor, resp, { name, writes })` for G8 clients.
/// On 204/205: returns `Ok(None)` when `allow_204_obj` is false, `Ok(Some({}))` when true.
/// On 2xx JSON `null`: returns `Ok(Some(Value::Null))` when `!writes`, else `Err(unreadable_answer)`.
pub fn read_json_g8(
    vendor: &str,
    name: &str,
    writes: bool,
    allow_204_obj: bool,
    reply: &HttpReply,
) -> Result<Value, ConnectorError> {
    if reply.status == 204 || reply.status == 205 {
        return if allow_204_obj {
            Ok(json!({}))
        } else {
            Ok(Value::Null)
        };
    }
    let empty = crate::input_schema::js_trim(&reply.text).is_empty();
    let Some(val) = reply.json.clone() else {
        return Err(unreadable_answer(vendor, name, writes, empty));
    };
    if val.is_null() && writes {
        return Err(unreadable_answer(vendor, name, true, empty));
    }
    Ok(val)
}

/// Port of `runner/src/shared/unreadableAnswer.ts::assertDone`.
pub fn assert_done(vendor: &str, name: &str, done: bool) -> Result<(), ConnectorError> {
    if !done {
        return Err(unreadable_answer(vendor, name, true, false));
    }
    Ok(())
}

/// Port of `runner/src/shared/unreadableAnswer.ts::listOrLeftOut`.
pub fn list_or_left_out<'a>(
    vendor: &str,
    name: &str,
    answer: &'a Value,
    key: &str,
    others: &[&str],
    bare: bool,
) -> Result<&'a [Value], ConnectorError> {
    if let Some(obj) = answer.as_object()
        && !obj.contains_key(key)
    {
        let ok = if obj.is_empty() {
            bare
        } else {
            others.iter().any(|o| obj.contains_key(*o))
        };
        if ok {
            return Ok(&[]);
        }
    }
    crate::connectors::groups::g2::common::list_in(vendor, name, answer.get(key))
}

/// Port of `runner/src/connectors/_passthrough` delegation for G8 vendors.
#[allow(clippy::too_many_arguments)]
pub async fn g8_passthrough(
    ctx: &ConnectorContext<'_>,
    vendor: &str,
    display_name: &str,
    base_url: &str,
    default_headers: &[(&str, &str)],
    path_allow_pattern: Option<&str>,
    auth_headers: Vec<(String, String)>,
    auth_query: Vec<(String, String)>,
) -> Result<Value, ConnectorError> {
    let pt_display = format!("{display_name} API Request");
    run_passthrough_dynamic(
        ctx,
        vendor,
        &pt_display,
        base_url,
        default_headers,
        path_allow_pattern,
        auth_headers,
        auth_query,
    )
    .await
}

/// Safe `JSON.stringify` helper returning `Option<String>` for `vendorError`.
pub fn vendor_error_str(body: Option<&Value>, redact: fn(&str) -> String) -> Option<String> {
    let b = body?;
    if b.is_null() {
        return None;
    }
    serde_json::to_string(b).ok().map(|s| redact(&s))
}

/// Return `Some(s)` if value is a non-empty string.
pub fn non_empty_str(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// Format a `CONNECTOR_API_ERROR` / `CONNECTOR_NETWORK_ERROR` / etc. cleanly with optional status & retry-after.
pub fn make_err(
    code: &str,
    vendor: &str,
    message: String,
    status: Option<u16>,
    retryable: bool,
    retry_after_ms: Option<u64>,
) -> ConnectorError {
    let mut e = ConnectorError::plain(code, vendor, message);
    e.status = status;
    e.retryable = retryable;
    e.retry_after_ms = retry_after_ms;
    e
}

/// Port of Node `str(v, fallback='')` with `number|boolean` stringification.
pub fn js_str(v: Option<&Value>) -> String {
    crate::connectors::object_access::str_val(v, "")
}

/// Match Node `failureCode(e)` for an HTTP status (no transport error).
pub fn status_failure_code(status: u16) -> (&'static str, bool) {
    if status >= 500 || status == 408 {
        ("CONNECTOR_NETWORK_ERROR", true)
    } else {
        ("CONNECTOR_API_ERROR", false)
    }
}

/// `error_if_missing_conn` matching Node `resolveCreds` missing-instance error.
pub fn missing_conn_err(vendor: &str, ctx: &ConnectorContext<'_>) -> ConnectorError {
    let id = ctx
        .inputs
        .get("connectorInstanceId")
        .or_else(|| ctx.raw_inputs.get("connectorInstanceId"))
        .and_then(Value::as_str)
        .unwrap_or("");
    ConnectorError::plain(
        "CONNECTOR_AUTH_FAILED",
        vendor,
        format!("Connector instance not found: {id}"),
    )
}
