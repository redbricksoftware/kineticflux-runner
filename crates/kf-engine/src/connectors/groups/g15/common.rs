//! Shared helpers for Group G15 (`azure-blob`, `azure-cosmos-db`, `gcs`).

use std::collections::HashMap;
use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use regex::Regex;

use crate::aws_sigv4::aws_hmac_sha256;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::passthrough::encode_uri_component;
use crate::http_guard::HttpGuardError;
use crate::input_schema::js_trim;

pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;
pub const FILE_HANDLE_MAX_BYTES: usize = 52_428_800; // 50 MiB

pub fn parse_clock_utc(iso: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(iso)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

/// RFC 1123 GMT date string matching JS `new Date().toUTCString()` (e.g. `Thu, 01 Jan 2026 00:00:00 GMT`).
pub fn rfc1123_from_iso(iso: &str) -> String {
    parse_clock_utc(iso)
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string()
}

/// ISO-8601 UTC timestamp with milliseconds (`2026-01-01T01:00:00.000Z`).
pub fn iso_ms(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// Truncated ISO-8601 UTC timestamp without milliseconds (`2026-01-01T01:00:00Z`).
pub fn iso_secs(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Percent-encode a value matching `URLSearchParams` (spaces become `+`).
pub fn url_search_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// `assertPathSegment` matching `runner/src/connectors/_pathSegment.ts`.
pub fn assert_path_segment<'a>(
    vendor: &str,
    field: &str,
    raw: &'a str,
) -> Result<&'a str, ConnectorError> {
    let trimmed = js_trim(raw);
    if trimmed.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{field} must not be empty; no request was sent"),
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if trimmed == "." || trimmed == ".." || lower == "%2e" || lower == "%2e%2e" {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{field} must not be \".\" or \"..\"; no request was sent"),
        ));
    }
    Ok(raw)
}

/// `assertPlainPathSegment` matching `runner/src/connectors/_pathSegment.ts`.
pub fn assert_plain_path_segment<'a>(
    vendor: &str,
    field: &str,
    raw: &'a str,
) -> Result<&'a str, ConnectorError> {
    assert_path_segment(vendor, field, raw)?;
    if raw.bytes().any(|b| b <= 0x20 || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%')) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{field} must not contain spaces or any of / \\ ? # %; no request was sent"),
        ));
    }
    Ok(raw)
}

/// Reject Cosmos DB resource IDs containing `/`, `\`, `#`, or `?` (matches `@azure/cosmos`).
pub fn assert_cosmos_resource_id(vendor: &str, raw: &str) -> Result<(), ConnectorError> {
    if raw.bytes().any(|b| matches!(b, b'/' | b'\\' | b'?' | b'#')) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            r"Illegal characters ['/', '\', '#', '?'] cannot be used in Resource ID",
        ));
    }
    Ok(())
}

/// Split on `/`, apply `encodeURIComponent` plus `'` -> `%27` per segment (matches `@azure/storage-blob`).
pub fn escape_azure_path_segments(path: &str) -> String {
    path.split('/')
        .map(|seg| encode_uri_component(seg).replace('\'', "%27"))
        .collect::<Vec<_>>()
        .join("/")
}

/// `assertPathSegments` matching `runner/src/connectors/_pathSegment.ts` (`allowEmpty: true`).
pub fn assert_path_segments(vendor: &str, field: &str, raw: &str) -> Result<(), ConnectorError> {
    if js_trim(raw).is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{field} must not be empty; no request was sent"),
        ));
    }
    for seg in raw.split('/') {
        let lower = seg.to_ascii_lowercase();
        if seg == "." || seg == ".." || lower == "%2e" || lower == "%2e%2e" {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                vendor,
                format!("{field} must not have \".\" or \"..\" as a part of the path; no request was sent"),
            ));
        }
    }
    Ok(())
}

/// Split on `/`, apply `encodeURIComponent` per segment, rejoin with `/`.
pub fn escape_path_segments(path: &str) -> String {
    path.split('/')
        .map(encode_uri_component)
        .collect::<Vec<_>>()
        .join("/")
}

/// Encode URL path matching JS `encodeURI`.
pub fn js_encode_uri(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_'
                    | b'.'
                    | b'!'
                    | b'~'
                    | b'*'
                    | b'\''
                    | b'('
                    | b')'
                    | b';'
                    | b','
                    | b'/'
                    | b'?'
                    | b':'
                    | b'@'
                    | b'&'
                    | b'='
                    | b'+'
                    | b'$'
                    | b'#'
            )
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn basename_posix(p: &str) -> &str {
    p.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or(p)
}

/// Compute Azure Blob Storage `SharedKey` `Authorization` header value.
#[allow(clippy::too_many_arguments)]
pub fn azure_shared_key_auth(
    account_name: &str,
    account_key_b64: &str,
    method: &str,
    pathname: &str,
    query_params: &[(String, String)],
    headers: &HashMap<String, String>,
) -> String {
    let h = |k: &str| -> String {
        headers
            .iter()
            .find(|(hk, _)| hk.eq_ignore_ascii_case(k))
            .map(|(_, v)| crate::http_guard::normalize_header_value(v).to_string())
            .unwrap_or_default()
    };
    let mut cl = h("content-length");
    if cl == "0" {
        cl.clear();
    }
    let mut xms: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, _)| k.to_ascii_lowercase().starts_with("x-ms-"))
        .map(|(k, v)| {
            (
                k.to_ascii_lowercase(),
                crate::http_guard::normalize_header_value(v).to_string(),
            )
        })
        .collect();
    xms.sort_by(|a, b| a.0.cmp(&b.0));
    xms.dedup_by(|a, b| a.0 == b.0);
    let mut canon_headers = String::new();
    for (k, v) in xms {
        canon_headers.push_str(&k);
        canon_headers.push(':');
        canon_headers.push_str(&v);
        canon_headers.push('\n');
    }

    let mut canon_res = format!("/{account_name}{}", if pathname.is_empty() { "/" } else { pathname });
    let mut q_sorted: Vec<(String, String)> = query_params
        .iter()
        .filter(|(k, v)| !k.is_empty() && !v.is_empty())
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect();
    q_sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in q_sorted {
        canon_res.push('\n');
        canon_res.push_str(&k);
        canon_res.push(':');
        canon_res.push_str(&v);
    }

    let string_to_sign = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}{}",
        method.to_ascii_uppercase(),
        h("content-language"),
        h("content-encoding"),
        cl,
        h("content-md5"),
        h("content-type"),
        h("date"),
        h("if-modified-since"),
        h("if-match"),
        h("if-none-match"),
        h("if-unmodified-since"),
        h("range"),
        canon_headers,
        canon_res,
    );
    let key = crate::connectors::helpers::decode_base64_forgiving(account_key_b64);
    let sig = B64_STD.encode(aws_hmac_sha256(&key, string_to_sign.as_bytes()));
    format!("SharedKey {account_name}:{sig}")
}

/// Compute Azure Cosmos DB master-key `Authorization` header (percent-encoded).
pub fn azure_cosmos_auth(
    master_key_b64: &str,
    method: &str,
    resource_type: &str,
    resource_id: &str,
    x_ms_date: &str,
) -> String {
    let text = format!(
        "{}\n{}\n{}\n{}\n\n",
        method.to_ascii_lowercase(),
        resource_type.to_ascii_lowercase(),
        resource_id,
        x_ms_date.to_ascii_lowercase(),
    );
    let key = crate::connectors::helpers::decode_base64_forgiving(master_key_b64);
    let sig = B64_STD.encode(aws_hmac_sha256(&key, text.as_bytes()));
    encode_uri_component(&format!("type=master&ver=1.0&sig={sig}"))
}

pub fn redact_azure_blob(input: &str) -> String {
    static RE_KEY: OnceLock<Regex> = OnceLock::new();
    static RE_SIG: OnceLock<Regex> = OnceLock::new();
    let s = RE_KEY
        .get_or_init(|| Regex::new(r"AccountKey=[^;]+").unwrap())
        .replace_all(input, "AccountKey=[redacted]");
    RE_SIG
        .get_or_init(|| Regex::new(r"sig=[A-Za-z0-9%]+").unwrap())
        .replace_all(&s, "sig=[redacted]")
        .into_owned()
}

pub fn redact_cosmos(input: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/=]{40,}").unwrap())
        .replace_all(input, "[REDACTED]")
        .into_owned()
}

pub fn redact_gcs(input: &str) -> String {
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_PK: OnceLock<Regex> = OnceLock::new();
    static RE_PKID: OnceLock<Regex> = OnceLock::new();
    static RE_YA: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(input, "Bearer [REDACTED]");
    let s2 = RE_PK
        .get_or_init(|| Regex::new(r#""private_key"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s1, r#""private_key":"[REDACTED]""#);
    let s3 = RE_PKID
        .get_or_init(|| Regex::new(r#""private_key_id"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s2, r#""private_key_id":"[REDACTED]""#);
    RE_YA
        .get_or_init(|| Regex::new(r"ya29\.[A-Za-z0-9._-]+").unwrap())
        .replace_all(&s3, "[REDACTED_OAUTH_TOKEN]")
        .into_owned()
}

pub fn classify_g15_transport_err(
    vendor: &str,
    err: &HttpGuardError,
    writes_unsafe: bool,
    redact: fn(&str) -> String,
) -> ConnectorError {
    let code = if matches!(
        err,
        HttpGuardError::BlockedHost
            | HttpGuardError::InsecureHttp
            | HttpGuardError::InvalidUrl(_)
            | HttpGuardError::InvalidHeader(_)
    ) {
        "CONNECTOR_API_ERROR"
    } else {
        "CONNECTOR_NETWORK_ERROR"
    };
    let pre_send = matches!(
        err,
        HttpGuardError::PreResponseTransport(_)
            | HttpGuardError::InvalidUrl(_)
            | HttpGuardError::BlockedHost
            | HttpGuardError::InsecureHttp
            | HttpGuardError::InvalidHeader(_)
    );
    let repeat_unsafe = writes_unsafe && !pre_send;
    let retryable = !repeat_unsafe
        && matches!(
            err,
            HttpGuardError::PreResponseTransport(_)
                | HttpGuardError::PostSendTransport(_)
                | HttpGuardError::Timeout(_)
        );
    ConnectorError {
        code: code.to_string(),
        vendor: vendor.to_string(),
        message: redact(&err.to_string()),
        retryable,
        repeat_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

/// Escape `\u2028` and `\u2029` inside serialized JSON string (matches `@azure/cosmos`).
pub fn escape_js_line_seps(json_str: &str) -> String {
    if !json_str.contains('\u{2028}') && !json_str.contains('\u{2029}') {
        return json_str.to_string();
    }
    json_str
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// JSON-stringify and escape non-ASCII chars as `\uXXXX` (matches `x-ms-documentdb-partitionkey`).
pub fn json_escape_non_ascii(val: &serde_json::Value) -> String {
    let raw = serde_json::to_string(val).unwrap_or_default();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if (ch as u32) < 0x80 {
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}
