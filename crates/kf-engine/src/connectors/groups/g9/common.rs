//! Shared helpers for G9 connectors (18 Basic/API-key REST vendors, 78 actions).

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde_json::Value;

use crate::connectors::groups::g8::common::{
    make_err, retry_after_num_only, status_failure_code,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::str_val;

pub fn basic_auth_header(user: &str, pass: &str) -> String {
    format!("Basic {}", B64_STD.encode(format!("{user}:{pass}")))
}

pub fn basic_auth(user: &str, pass: &str) -> ConnectorAuth {
    ConnectorAuth::raw_authorization(basic_auth_header(user, pass))
}

pub fn retry_after_header_or_date(header: Option<&str>, now_ms: i64) -> Option<u64> {
    parse_retry_after_ms_at(header, now_ms)
}

/// Port of `runner/src/connectors/_subdomain.ts::assertConnectorSubdomain`.
pub fn assert_connector_subdomain<'a>(value: &'a str, label: &str) -> Result<&'a str, ConnectorError> {
    let bytes = value.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-');
    if !ok {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            "connector",
            format!(
                "Invalid {label}: expected a bare subdomain label (alphanumeric + hyphens, no dots or slashes), got: {}",
                serde_json::to_string(value).unwrap_or_else(|_| format!("{value:?}"))
            ),
        ));
    }
    Ok(value)
}

/// Port of `runner/src/connectors/_nextLink.ts::newCursor`.
pub fn new_cursor(
    vendor: &str,
    next: Option<&str>,
    asked: Option<&str>,
) -> Result<Option<String>, ConnectorError> {
    let Some(n) = next.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if asked.is_some_and(|a| a == n) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            "The answer names a page that was already read as the next page. Reading on would never end, so the step stopped.",
        ));
    }
    Ok(Some(n.to_string()))
}

/// Port of `runner/src/connectors/_nextLink.ts::cursorOfLink`.
pub fn cursor_of_link(
    vendor: &str,
    next_url: Option<&Value>,
    asked: Option<&str>,
) -> Result<Value, ConnectorError> {
    let Some(raw) = next_url.and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return Ok(Value::String(String::new()));
    };
    let parsed = url::Url::parse(raw)
        .ok()
        .and_then(|u| u.query().map(str::to_string));
    let Some(q) = parsed.filter(|s| !s.is_empty()) else {
        return Ok(Value::String(String::new()));
    };
    Ok(Value::String(
        new_cursor(vendor, Some(&q), asked)?.unwrap_or_default(),
    ))
}

/// Convert JS optional string field (`v ?? null`, coercing numbers/bools like `str()`).
pub fn opt_js_str_or_null(v: Option<&Value>) -> Value {
    match v {
        None | Some(Value::Null) => Value::Null,
        Some(val) => Value::String(str_val(Some(val), "")),
    }
}

/// Convert JS `v != null ? Number(v) : null`.
pub fn opt_js_num_or_null(v: Option<&Value>) -> Value {
    match v {
        None | Some(Value::Null) => Value::Null,
        Some(Value::Number(n)) => Value::Number(n.clone()),
        Some(Value::Bool(b)) => Value::from(if *b { 1 } else { 0 }),
        Some(Value::String(s)) => {
            let t = crate::input_schema::js_trim(s);
            if t.is_empty() {
                Value::from(0)
            } else {
                t.parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite())
                    .map(crate::connectors::groups::g6a::common::f64_to_json)
                    .unwrap_or(Value::Null)
            }
        }
        _ => Value::Null,
    }
}

/// Shared G9 HTTP error mapping matching Node `createConnectorErrorMapper`.
#[allow(clippy::too_many_arguments)]
pub fn standard_g9_error(
    vendor: &str,
    status: u16,
    msg: String,
    retry_after_hdr: Option<&str>,
    now_ms: i64,
    num_only_retry_after: bool,
    treat_5xx_as_net: bool,
    retryable_ov: Option<bool>,
) -> ConnectorError {
    match status {
        401 | 403 => make_err("CONNECTOR_AUTH_FAILED", vendor, msg, Some(status), false, None),
        404 => make_err("CONNECTOR_API_ERROR", vendor, msg, Some(status), false, None),
        429 => {
            let ra = if num_only_retry_after {
                retry_after_num_only(retry_after_hdr)
            } else {
                retry_after_header_or_date(retry_after_hdr, now_ms)
            };
            make_err("CONNECTOR_RATE_LIMITED", vendor, msg, Some(status), true, ra)
        }
        s if treat_5xx_as_net && s >= 500 => make_err(
            "CONNECTOR_NETWORK_ERROR",
            vendor,
            msg,
            Some(status),
            retryable_ov.unwrap_or(true),
            None,
        ),
        _ => {
            let (code, def_r) = status_failure_code(status);
            make_err(
                code,
                vendor,
                msg,
                Some(status),
                retryable_ov.unwrap_or(def_r),
                None,
            )
        }
    }
}

/// Format an `i64` unix-seconds timestamp as ISO-8601 UTC string with millis.
pub fn epoch_secs_to_iso(v: Option<&Value>) -> Value {
    let Some(f) = v.and_then(Value::as_f64).filter(|f| f.is_finite()) else {
        return Value::Null;
    };
    let ms = (f * 1000.0).trunc() as i64;
    match chrono::DateTime::from_timestamp_millis(ms) {
        Some(dt) => Value::String(dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
        None => Value::Null,
    }
}

/// Ensure JSON value is a non-null, non-array object (or `{}`).
pub fn as_obj_or_empty(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Object(_)) => v.cloned().unwrap(),
        _ => serde_json::json!({}),
    }
}
