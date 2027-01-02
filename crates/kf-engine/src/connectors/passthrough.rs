//! Shared implementation for `{vendor}_api_request` raw-REST passthrough steps.
//! Direct port of `runner/src/connectors/_passthrough/basePassthrough.ts`.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::helpers::{parse_retry_after_ms_at, require_auth_type, ConnectorError};
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::http_guard::{guarded_fetch, HttpGuardError};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

pub const DEFAULT_TIMEOUT_SECONDS: u64 = 30;
pub const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
const ERROR_SNIPPET_CHARS: usize = 500;

const FORBIDDEN_USER_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "keep-alive",
    "te",
    "trailer",
];

const IDEMPOTENT_METHODS: &[&str] = &["GET", "PUT", "DELETE"];

pub struct PassthroughDescriptor {
    pub vendor: &'static str,
    pub display_name: &'static str,
    pub base_url: &'static str,
    pub auth_types: &'static [&'static str],
    pub default_headers: &'static [(&'static str, &'static str)],
    pub path_allow_pattern: Option<&'static str>,
    pub apply_auth:
        fn(&ResolvedConnectorCreds, &str) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError>,
}

/// Dynamic repeat-safety matching `repeatSafetyOfVendorRequest` in Node:
/// PUT counts as unsafe here: at several vendors it creates, comments or mails
/// again (Xero PUT /Invoices, Zendesk ticket comments, DocuSign resend_envelope).
/// Other methods delegate to `repeat_safety_of_http_request` with `queryParams` and `headers`.
pub fn passthrough_repeat_safety(inputs: &Value) -> RepeatSafety {
    let method = inputs
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .trim();
    if method.eq_ignore_ascii_case("PUT") {
        return RepeatSafety::Unsafe;
    }
    let mut query_url = String::from("?");
    if let Some(qp) = inputs.get("queryParams").and_then(Value::as_object) {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in qp {
            if let Some(vs) = v.as_str() {
                ser.append_pair(k, vs);
            } else {
                ser.append_pair(k, &value_to_plain_string(v));
            }
        }
        query_url.push_str(&ser.finish());
    }
    let mut hdr_map = HashMap::new();
    if let Some(hdrs) = inputs.get("headers").and_then(Value::as_object) {
        for (k, v) in hdrs {
            if let Some(vs) = v.as_str() {
                hdr_map.insert(k.clone(), vs.to_string());
            } else {
                hdr_map.insert(k.clone(), value_to_plain_string(v));
            }
        }
    }
    crate::repeat_safety::repeat_safety_of_http_request(method, &query_url, &hdr_map)
}

pub fn passthrough_entry(
    component_id: &'static str,
    version: u64,
    f: for<'a> fn(&'a ConnectorContext<'a>) -> BoxConnectorFuture<'a>,
) -> ConnectorStepEntry {
    ConnectorStepEntry {
        component_id,
        version,
        kind: ConnectorKind::Action,
        repeat_safety: RepeatSafetyRule::Dynamic(passthrough_repeat_safety),
        event_filter: None,
        runner: ConnectorRunner::Native(f),
    }
}

fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|seg| seg == "." || seg == "..")
}

/// Validate a user-supplied REST path (port of `validatePassthroughPath`).
pub fn validate_passthrough_path(
    raw_path: &str,
    vendor: &str,
    custom_pattern: Option<&str>,
) -> Result<String, ConnectorError> {
    let p = crate::input_schema::js_trim(raw_path);
    if p.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("path is required: {}", crate::hash::format_js_string(raw_path)),
        ));
    }
    let normalized = if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    };

    let allowed = if let Some(pat) = custom_pattern {
        Regex::new(pat)
            .map(|r| r.is_match(&normalized))
            .unwrap_or(false)
    } else {
        static DEFAULT_RE: OnceLock<Regex> = OnceLock::new();
        DEFAULT_RE
            .get_or_init(|| Regex::new(r"^/[A-Za-z0-9\-_./]+$").unwrap())
            .is_match(&normalized)
    };
    if !allowed {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!(
                "path contains disallowed characters: {}",
                crate::hash::format_js_string(raw_path)
            ),
        ));
    }
    if normalized.contains("//") {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!(
                "path may not contain '//' (protocol-relative host escape): {}",
                crate::hash::format_js_string(raw_path)
            ),
        ));
    }
    let lower = normalized.to_ascii_lowercase();
    if normalized.contains("..")
        || lower.contains("%2e%2e")
        || lower.contains("%2f")
        || has_dot_segment(&normalized)
    {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!(
                "path may not contain path traversal sequences: {}",
                crate::hash::format_js_string(raw_path)
            ),
        ));
    }
    Ok(normalized)
}

fn assert_https_base_url(raw_base: &str, vendor: &str) -> Result<String, ConnectorError> {
    let parsed = url::Url::parse(raw_base).map_err(|_| {
        ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            vendor,
            format!(
                "Connection base URL is not a valid URL: {}",
                crate::hash::format_js_string(raw_base)
            ),
        )
    })?;
    if parsed.scheme() != "https" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            vendor,
            format!(
                "Connection base URL must use https, got \"{}:\"",
                parsed.scheme()
            ),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            vendor,
            "Connection base URL may not embed credentials (user:pass@host)",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            vendor,
            "Connection base URL may not carry a query string or fragment",
        ));
    }
    if crate::connectors::groups::g8::common::has_dot_segment(raw_base) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            "The request path must not have \".\" or \"..\" as a part; no request was sent",
        ));
    }
    Ok(raw_base
        .trim_end_matches(['\t', '\n', '\r'])
        .trim_end_matches('/')
        .to_string())
}

fn is_json_content_type(ct: &str) -> bool {
    let lower = ct.to_ascii_lowercase();
    let media = lower.split(';').next().unwrap_or("").trim();
    media == "application/json" || (media.starts_with("application/") && media.ends_with("+json"))
}

pub(crate) fn value_to_plain_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                crate::hash::format_js_number(f)
            } else {
                n.to_string()
            }
        }
        other => other.to_string(),
    }
}

pub(crate) fn parse_passthrough_body(body: &[u8], content_type: Option<&str>) -> Value {
    if body.is_empty() {
        return Value::Null;
    }
    let text = String::from_utf8_lossy(body).to_string();
    if content_type.is_some_and(is_json_content_type) {
        if let Ok(v) = crate::raw_json::parse_json_slice_js(body) {
            return v;
        }
    }
    Value::String(text)
}

fn guard_non_idempotent_retry(mut err: ConnectorError, method: &str) -> ConnectorError {
    if err.code != "CONNECTOR_NETWORK_ERROR" {
        return err;
    }
    if IDEMPOTENT_METHODS.iter().any(|m| m.eq_ignore_ascii_case(method)) {
        return err;
    }
    err.retryable = false;
    err.repeat_unsafe = true;
    err.message = format!(
        "{} (not retried automatically: {method} is not idempotent, so a retry could duplicate the effect)",
        err.message
    );
    err
}

pub(crate) fn classify_passthrough_response(
    vendor: &str,
    display_name: &str,
    method: &str,
    path: &str,
    status: u16,
    retry_after_header: Option<&str>,
    body_text: &str,
    now_ms: i64,
) -> ConnectorError {
    let snippet: String = body_text.chars().take(ERROR_SNIPPET_CHARS).collect();
    let inner = if snippet.is_empty() {
        format!("{display_name} {method} {path} → {status}")
    } else {
        format!("{display_name} {method} {path} → {status}: {snippet}")
    };
    let msg = format!("{vendor} request failed ({status}): {inner}");
    let (code, retryable) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
        429 => ("CONNECTOR_RATE_LIMITED", true),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", true),
        _ => ("CONNECTOR_API_ERROR", false),
    };
    let retry_after_ms = if code == "CONNECTOR_RATE_LIMITED" {
        parse_retry_after_ms_at(retry_after_header, now_ms)
    } else {
        None
    };
    let err = ConnectorError {
        code: code.to_string(),
        vendor: vendor.to_string(),
        message: msg,
        retryable,
        repeat_unsafe: false,
        status: Some(status),
        retry_after_ms,
        vendor_error: None,
    };
    if code == "CONNECTOR_RATE_LIMITED" && retry_after_ms.is_some() {
        err
    } else {
        guard_non_idempotent_retry(err, method)
    }
}

pub(crate) fn classify_passthrough_transport(
    vendor: &str,
    method: &str,
    err: &HttpGuardError,
) -> ConnectorError {
    let code = if matches!(
        err,
        HttpGuardError::BlockedHost
            | HttpGuardError::InsecureHttp
            | HttpGuardError::InvalidUrl(_)
            | HttpGuardError::TooManyRedirects(_)
            | HttpGuardError::CrossOriginBodyRefused(..)
            | HttpGuardError::OtherOriginRefused(..)
            | HttpGuardError::RedirectRefused(_)
    ) {
        "CONNECTOR_API_ERROR"
    } else {
        "CONNECTOR_NETWORK_ERROR"
    };
    let retryable = matches!(
        err,
        HttpGuardError::PreResponseTransport(_)
            | HttpGuardError::PostSendTransport(_)
            | HttpGuardError::Timeout(_)
    );
    let ce = ConnectorError {
        code: code.to_string(),
        vendor: vendor.to_string(),
        message: err.to_string(),
        retryable,
        repeat_unsafe: false,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    };
    guard_non_idempotent_retry(ce, method)
}

/// Percent-encode matching JavaScript `encodeURIComponent` (spaces become `%20`, not `+`).
pub fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~' | b'!' | b'\'' | b'(' | b')' | b'*')
        {
            out.push(b as char);
        } else {
            out.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// RFC 3986 percent-encoding (matches Google/GitHub SDKs: also encodes `'`, `(`, `)`, `!`, `*`).
pub fn encode_uri_component_rfc3986(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Validate a user-supplied HTTP header name/value matching Node/undici `Headers.append`.
pub fn validate_user_header(vendor: &str, name: &str, value: &str) -> Result<(), ConnectorError> {
    for (idx, code) in name.encode_utf16().enumerate() {
        if code > 255 {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                vendor,
                format!(
                    "{vendor} request failed: Cannot convert argument to a ByteString because the character at index {idx} has a value of {code} which is greater than 255."
                ),
            ));
        }
    }
    for (idx, code) in value.encode_utf16().enumerate() {
        if code > 255 {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                vendor,
                format!(
                    "{vendor} request failed: Cannot convert argument to a ByteString because the character at index {idx} has a value of {code} which is greater than 255."
                ),
            ));
        }
    }
    let is_token_byte = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
    };
    if name.is_empty() || !name.bytes().all(is_token_byte) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{vendor} request failed: Headers.append: \"{name}\" is an invalid header name."),
        ));
    }
    let trimmed = crate::http_guard::normalize_header_value(value);
    if trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{vendor} request failed: Headers.append: \"{value}\" is an invalid header value."),
        ));
    }
    Ok(())
}

fn push_form_value(pairs: &mut Vec<(String, String)>, root: &Value) {
    let mut stack: Vec<(String, &Value)> = vec![(String::new(), root)];
    while let Some((prefix, v)) = stack.pop() {
        match v {
            Value::Null => {}
            Value::Object(map) => {
                for (k, val) in map.iter().rev() {
                    let key = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}[{k}]")
                    };
                    stack.push((key, val));
                }
            }
            Value::Array(arr) => {
                for (i, val) in arr.iter().enumerate().rev() {
                    let key = format!("{prefix}[{i}]");
                    stack.push((key, val));
                }
            }
            other => pairs.push((prefix, value_to_plain_string(other))),
        }
    }
}

pub(crate) fn encode_form_urlencoded_body(v: &Value) -> String {
    if !v.is_object() && !v.is_array() {
        return String::new();
    }
    let mut pairs = Vec::new();
    push_form_value(&mut pairs, v);
    pairs
        .into_iter()
        .map(|(k, val)| format!("{}={}", encode_uri_component(&k), encode_uri_component(&val)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Execute one passthrough request matching `basePassthrough.ts`.
pub async fn run_passthrough(
    desc: &PassthroughDescriptor,
    ctx: &ConnectorContext<'_>,
) -> Result<Value, ConnectorError> {
    run_passthrough_with_base(desc, desc.base_url, ctx).await
}

/// Execute one passthrough request using a descriptor with a runtime-resolved `base_url`.
pub async fn run_passthrough_with_base(
    desc: &PassthroughDescriptor,
    base_url: &str,
    ctx: &ConnectorContext<'_>,
) -> Result<Value, ConnectorError> {
    let inputs = ctx.inputs;
    let raw_path = inputs.get("path").and_then(Value::as_str).unwrap_or("");
    let _ = validate_passthrough_path(raw_path, desc.vendor, desc.path_allow_pattern)?;

    let conn_id = inputs
        .get("connectorInstanceId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let conn = require_auth_type(desc.vendor, ctx.connection, conn_id, desc.auth_types)?;
    let (auth_headers, auth_query) = (desc.apply_auth)(conn, desc.vendor)?;

    run_passthrough_dynamic(
        ctx,
        desc.vendor,
        desc.display_name,
        base_url,
        desc.default_headers,
        desc.path_allow_pattern,
        auth_headers,
        auth_query,
    )
    .await
}

/// Canonical passthrough runner for both static-host and runtime-resolved-host connectors.
#[allow(clippy::too_many_arguments)]
pub async fn run_passthrough_dynamic(
    ctx: &ConnectorContext<'_>,
    vendor: &str,
    display_name: &str,
    base_url: &str,
    default_headers: &[(&str, &str)],
    path_allow_pattern: Option<&str>,
    auth_headers: Vec<(String, String)>,
    auth_query: Vec<(String, String)>,
) -> Result<Value, ConnectorError> {
    let inputs = ctx.inputs;
    let method = inputs
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .trim()
        .to_ascii_uppercase();
    let raw_path = inputs.get("path").and_then(Value::as_str).unwrap_or("");
    let path = validate_passthrough_path(raw_path, vendor, path_allow_pattern)?;
    let base_url = assert_https_base_url(base_url, vendor)?;

    for (_, v) in &auth_headers {
        let trimmed = crate::http_guard::normalize_header_value(v);
        if !crate::http_guard::is_valid_header_value(trimmed) {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                vendor,
                format!(
                    "A credential of the {display_name} connection has a line break or another character that cannot be sent. Enter it again in the connection."
                ),
            ));
        }
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    for &(k, v) in default_headers {
        headers.insert(
            k.to_ascii_lowercase(),
            crate::http_guard::normalize_header_value(v).to_string(),
        );
    }
    if let Some(user_hdrs) = inputs.get("headers").and_then(Value::as_object) {
        for (k, v) in user_hdrs {
            if let Some(sv) = v.as_str() {
                validate_user_header(vendor, k, sv)?;
                let lk = k.to_ascii_lowercase();
                if FORBIDDEN_USER_HEADERS.contains(&lk.as_str()) {
                    continue;
                }
                headers.insert(lk, crate::http_guard::normalize_header_value(sv).to_string());
            }
        }
    }
    let mut req_opts = ctx.http_opts.clone();
    req_opts.cancel_rx = ctx.cancel_rx.clone();
    for (k, v) in &auth_headers {
        let lk = k.to_ascii_lowercase();
        let trimmed = crate::http_guard::normalize_header_value(v).to_string();
        headers.insert(lk.clone(), trimmed.clone());
        req_opts.credential_headers.insert(lk, trimmed);
    }

    // Body encoding matching `encodePassthroughBody`.
    let body_bytes: Option<Bytes> = if matches!(method.as_str(), "GET" | "HEAD") {
        None
    } else {
        match inputs.get("body") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                if !headers.contains_key("content-type") {
                    headers.insert("content-type".to_string(), "text/plain;charset=UTF-8".to_string());
                }
                Some(Bytes::from(s.clone().into_bytes()))
            }
            Some(other) => {
                if !headers.contains_key("content-type") {
                    headers.insert("content-type".to_string(), "application/json".to_string());
                }
                let ct = headers.get("content-type").map(String::as_str).unwrap_or("");
                let media = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
                if media == "application/x-www-form-urlencoded" {
                    Some(Bytes::from(encode_form_urlencoded_body(other).into_bytes()))
                } else {
                    let encoded = serde_json::to_vec(other).map_err(|e| {
                        ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            vendor,
                            format!("Could not encode request body as JSON ({e})."),
                        )
                    })?;
                    Some(Bytes::from(encoded))
                }
            }
        }
    };

    // Query params encoding.
    let qs = {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        if let Some(qm) = inputs
            .get("queryParams")
            .or_else(|| inputs.get("query"))
            .and_then(Value::as_object)
        {
            for (k, v) in qm {
                match v {
                    Value::Null => continue,
                    Value::Array(arr) => {
                        for el in arr {
                            if !el.is_null() {
                                ser.append_pair(k, &value_to_plain_string(el));
                            }
                        }
                    }
                    other => {
                        ser.append_pair(k, &value_to_plain_string(other));
                    }
                }
            }
        }
        for (k, v) in &auth_query {
            ser.append_pair(k, v);
        }
        ser.finish()
    };
    let url = if qs.is_empty() {
        format!("{base_url}{path}")
    } else {
        let sep = if path.contains('?') { '&' } else { '?' };
        format!("{base_url}{path}{sep}{qs}")
    };

    let timeout_secs = inputs
        .get("timeoutSeconds")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_TIMEOUT_SECONDS)
        .clamp(1, 300);
    req_opts.timeout = Duration::from_secs(timeout_secs);
    req_opts.max_response_bytes = MAX_RESPONSE_BYTES;

    let raise_on_status = inputs
        .get("raiseOnStatus")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let resp = guarded_fetch(&url, &method, headers, body_bytes, &req_opts, ctx.witness)
        .await
        .map_err(|e| classify_passthrough_transport(vendor, &method, &e))?;

    let status = resp.status;
    let body_text = String::from_utf8_lossy(&resp.body).to_string();

    if status >= 400 && raise_on_status {
        let ra = resp.headers.get("retry-after").map(String::as_str);
        return Err(classify_passthrough_response(
            vendor,
            display_name,
            &method,
            &path,
            status,
            ra,
            &body_text,
            ctx.now_ms(),
        ));
    }

    let mut out_headers = Map::with_capacity(resp.headers.len());
    for (k, v) in &resp.headers {
        out_headers.insert(k.to_ascii_lowercase(), Value::String(v.clone()));
    }
    let content_type = resp.headers.get("content-type").map(String::as_str);
    let parsed_body = parse_passthrough_body(&resp.body, content_type);

    Ok(json!({
        "status": status,
        "headers": Value::Object(out_headers),
        "body": parsed_body,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_form_urlencoded_handles_deep_nesting_without_dropping() {
        for depth in [100, 300] {
            let mut cur = json!("DEEPVALUE");
            for _ in 0..depth {
                cur = json!({ "a": cur });
            }
            let encoded = encode_form_urlencoded_body(&cur);
            let mut expected_key = "a".to_string();
            for _ in 1..depth {
                expected_key.push_str("[a]");
            }
            assert_eq!(
                encoded,
                format!("{}=DEEPVALUE", encode_uri_component(&expected_key)),
                "depth {depth}"
            );
        }
    }
}
