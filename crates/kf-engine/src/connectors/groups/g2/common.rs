//! Shared helpers for G2 Tier-1 static-host REST connectors.

use std::collections::HashMap;
use std::time::Duration;

use bytes::Bytes;
use serde_json::Value;

use crate::connectors::helpers::{
    parse_retry_after_ms_at, require_auth_type, CheckedHost, ConnectorAuth, ConnectorError,
    PathSegment,
};
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::http_guard::{guarded_fetch, HttpGuardError};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

pub fn action_entry(
    component_id: &'static str,
    version: u64,
    safety: RepeatSafety,
    f: for<'a> fn(&'a ConnectorContext<'a>) -> BoxConnectorFuture<'a>,
) -> ConnectorStepEntry {
    ConnectorStepEntry {
        component_id,
        version,
        kind: ConnectorKind::Action,
        repeat_safety: RepeatSafetyRule::Static(safety),
        event_filter: None,
        runner: ConnectorRunner::Native(f),
    }
}

pub fn req_str_input<'a>(ctx: &'a ConnectorContext<'_>, key: &str) -> &'a str {
    ctx.inputs.get(key).and_then(Value::as_str).unwrap_or("")
}

pub fn opt_str_input<'a>(ctx: &'a ConnectorContext<'_>, key: &str) -> Option<&'a str> {
    ctx.inputs.get(key).and_then(Value::as_str)
}

pub fn opt_nonempty_str<'a>(ctx: &'a ConnectorContext<'_>, key: &str) -> Option<&'a str> {
    ctx.inputs
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !crate::input_schema::js_trim(s).is_empty())
}

/// Returns `Some(s)` when present and non-empty WITHOUT trimming (matches JS `if (x)`).
pub fn opt_truthy_str<'a>(ctx: &'a ConnectorContext<'_>, key: &str) -> Option<&'a str> {
    ctx.inputs
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Returns `Some(s)` whenever the field is a string, including `""` (matches JS `x !== undefined`).
pub fn opt_present_str<'a>(ctx: &'a ConnectorContext<'_>, key: &str) -> Option<&'a str> {
    ctx.inputs.get(key).and_then(Value::as_str)
}

/// Read a JSON number as an `i64` when it represents a whole number (including `1.0`).
pub fn js_whole_i64(v: &Value) -> Option<i64> {
    if let Some(i) = v.as_i64() {
        return Some(i);
    }
    if let Some(u) = v.as_u64() {
        return i64::try_from(u).ok();
    }
    v.as_f64()
        .filter(|f| f.is_finite() && f.fract() == 0.0 && *f >= (i64::MIN as f64) && *f < 9223372036854775808.0)
        .map(|f| f as i64)
}

/// Read a JSON number as a `u64` when it represents a non-negative whole number (including `1.0`).
pub fn js_whole_u64(v: &Value) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    v.as_f64()
        .filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f < 18446744073709551616.0)
        .map(|f| f as u64)
}

pub fn opt_i64_input(ctx: &ConnectorContext<'_>, key: &str) -> Option<i64> {
    ctx.inputs.get(key).and_then(js_whole_i64)
}

pub fn opt_f64_input(ctx: &ConnectorContext<'_>, key: &str) -> Option<f64> {
    ctx.inputs.get(key).and_then(Value::as_f64)
}

pub fn opt_bool_input(ctx: &ConnectorContext<'_>, key: &str) -> Option<bool> {
    ctx.inputs.get(key).and_then(Value::as_bool)
}

pub fn cred_str<'a>(conn: &'a ResolvedConnectorCreds, field: &str) -> &'a str {
    conn.creds.get(field).and_then(Value::as_str).unwrap_or("")
}

pub fn auth_conn<'a>(
    vendor: &str,
    ctx: &'a ConnectorContext<'_>,
    expected: &[&str],
) -> Result<&'a ResolvedConnectorCreds, ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    require_auth_type(vendor, ctx.connection, conn_id, expected)
}

pub fn path_seg(vendor: &str, name: &str, value: &str) -> Result<String, ConnectorError> {
    Ok(PathSegment::new(vendor, name, value)?.as_str().to_string())
}

pub fn build_query(pairs: &[(&str, String)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

pub fn unreadable_answer(vendor: &str, name: &str, writes: bool, empty: bool) -> ConnectorError {
    if writes {
        let mut err = ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!(
                "The answer of {name} could not be read, so the request may have been carried out. Look in {name} before you run the step again."
            ),
        );
        err.repeat_unsafe = true;
        err.retryable = false;
        return err;
    }
    if empty {
        let mut err = ConnectorError::plain(
            "CONNECTOR_NETWORK_ERROR",
            vendor,
            format!("The answer of {name} could not be read: it is empty."),
        );
        err.retryable = true;
        return err;
    }
    ConnectorError::plain(
        "CONNECTOR_API_ERROR",
        vendor,
        format!(
            "The answer of {name} could not be read: it is not what {name} documents. Something between the runner and {name} may have answered instead."
        ),
    )
}

/// Port of `runner/src/shared/unreadableAnswer.ts::listIn`.
pub fn list_in<'a>(vendor: &str, name: &str, val: Option<&'a Value>) -> Result<&'a [Value], ConnectorError> {
    if matches!(val, Some(Value::Null)) {
        return Ok(&[]);
    }
    val.and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| unreadable_answer(vendor, name, false, false))
}

/// Port of `runner/src/shared/unreadableAnswer.ts::writtenId`.
/// Accepts every JSON value except missing, `null`, `""`, or non-finite numbers (`NaN`/`Infinity`).
pub fn written_id(vendor: &str, name: &str, val: Option<&Value>) -> Result<Value, ConnectorError> {
    match val {
        None | Some(Value::Null) => Err(unreadable_answer(vendor, name, true, false)),
        Some(Value::String(s)) if s.is_empty() => Err(unreadable_answer(vendor, name, true, false)),
        Some(Value::Number(n)) if !n.as_f64().is_some_and(f64::is_finite) => {
            Err(unreadable_answer(vendor, name, true, false))
        }
        Some(v) => Ok(v.clone()),
    }
}

/// Port of `runner/src/shared/unreadableAnswer.ts::foundId`.
/// Accepts every JSON value except missing, `null`, `""`, or non-finite numbers (`NaN`/`Infinity`).
pub fn found_id(vendor: &str, name: &str, val: Option<&Value>) -> Result<Value, ConnectorError> {
    match val {
        None | Some(Value::Null) => Err(unreadable_answer(vendor, name, false, false)),
        Some(Value::String(s)) if s.is_empty() => Err(unreadable_answer(vendor, name, false, false)),
        Some(Value::Number(n)) if !n.as_f64().is_some_and(f64::is_finite) => {
            Err(unreadable_answer(vendor, name, false, false))
        }
        Some(v) => Ok(v.clone()),
    }
}

pub struct HttpReply {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub raw_body: Bytes,
    pub text: String,
    pub json: Option<Value>,
}

pub async fn fetch_raw(
    vendor: &str,
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    method: &str,
    path: &str,
    auth: &[ConnectorAuth],
    extra_headers: &[(&str, &str)],
    body: Option<&Value>,
    timeout_ms: u64,
    writes_unsafe: bool,
) -> Result<HttpReply, ConnectorError> {
    fetch_raw_ct(vendor, ctx, base_url, method, path, auth, extra_headers, body, timeout_ms, writes_unsafe, true).await
}

#[allow(clippy::too_many_arguments)]
pub async fn fetch_raw_ct(
    vendor: &str,
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    method: &str,
    path: &str,
    auth: &[ConnectorAuth],
    extra_headers: &[(&str, &str)],
    body: Option<&Value>,
    timeout_ms: u64,
    writes_unsafe: bool,
    always_json_ct: bool,
) -> Result<HttpReply, ConnectorError> {
    let host = CheckedHost::from_fixed_https(vendor, base_url)?;
    let url = format!("{}{}", host.as_str(), path);
    let mut headers = HashMap::new();
    headers.insert("accept".to_string(), "application/json".to_string());
    let mut req_opts = ctx.http_opts.clone();
    req_opts.timeout = Duration::from_millis(timeout_ms);
    for a in auth {
        a.apply(&mut headers, &mut req_opts.credential_headers);
    }
    let body_bytes = if let Some(b) = body {
        headers.insert("content-type".to_string(), "application/json".to_string());
        Some(Bytes::from(serde_json::to_vec(b).expect("serialize json body")))
    } else if always_json_ct {
        headers.insert("content-type".to_string(), "application/json".to_string());
        None
    } else {
        None
    };
    for &(k, v) in extra_headers {
        headers.insert(k.to_ascii_lowercase(), v.to_string());
    }
    let resp = guarded_fetch(&url, method, headers, body_bytes, &req_opts, ctx.witness)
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

pub fn classify_transport_err(vendor: &str, err: &HttpGuardError, writes_unsafe: bool) -> ConnectorError {
    let code = if matches!(
        err,
        HttpGuardError::BlockedHost | HttpGuardError::InsecureHttp | HttpGuardError::InvalidUrl(_)
    ) {
        "CONNECTOR_API_ERROR"
    } else {
        "CONNECTOR_NETWORK_ERROR"
    };
    let mut ce = ConnectorError::plain(code, vendor, err.to_string());
    ce.retryable = !writes_unsafe
        && matches!(
            err,
            HttpGuardError::PreResponseTransport(_)
                | HttpGuardError::PostSendTransport(_)
                | HttpGuardError::Timeout(_)
        );
    ce.repeat_unsafe = writes_unsafe && !matches!(err, HttpGuardError::PreResponseTransport(_));
    ce
}

pub fn standard_http_error(
    vendor: &str,
    status: u16,
    msg: String,
    headers: &HashMap<String, String>,
    now_ms: i64,
    retryable_override: Option<bool>,
    redact: Option<fn(&str) -> String>,
) -> ConnectorError {
    let message = match redact {
        Some(r) => r(&msg),
        None => msg,
    };
    let (code, default_retryable) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
        429 => ("CONNECTOR_RATE_LIMITED", true),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", true),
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
