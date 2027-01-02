use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::OnceLock;

use crate::http_guard::{guarded_fetch, EffectWitness, HttpGuardError, HttpGuardOptions};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorError {
    pub code: String,
    pub vendor: String,
    pub message: String,
    pub retryable: bool,
    pub repeat_unsafe: bool,
    pub status: Option<u16>,
    #[serde(rename = "retryAfterMs")]
    pub retry_after_ms: Option<u64>,
    #[serde(rename = "vendorError", skip_serializing_if = "Option::is_none")]
    pub vendor_error: Option<String>,
}

impl std::fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}:{}] {}", self.vendor, self.code, self.message)
    }
}

impl std::error::Error for ConnectorError {}

impl ConnectorError {
    pub fn plain(
        code: impl Into<String>,
        vendor: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            vendor: vendor.into(),
            message: message.into(),
            retryable: false,
            repeat_unsafe: false,
            status: None,
            retry_after_ms: None,
            vendor_error: None,
        }
    }

    pub fn unreadable(vendor: &str, display_name: &str, writes: bool, status: Option<u16>) -> Self {
        let message = if writes {
            format!(
                "The answer of {display_name} could not be read, so the request may have been carried out. Look in {display_name} before you run the step again."
            )
        } else {
            format!(
                "The answer of {display_name} could not be read: it is not what {display_name} documents."
            )
        };
        Self {
            code: "CONNECTOR_API_ERROR".to_string(),
            vendor: vendor.to_string(),
            message,
            retryable: false,
            repeat_unsafe: writes,
            status,
            retry_after_ms: None,
            vendor_error: None,
        }
    }
}

/// Validated outbound connector base URL. Private inner field prevents unguarded URLs.
#[derive(Debug, Clone)]
pub struct CheckedHost {
    base_url: String,
}

impl CheckedHost {
    pub fn from_fixed_https(vendor: &str, base_url: &str) -> Result<Self, ConnectorError> {
        let parsed = url::Url::parse(base_url)
            .map_err(|_| ConnectorError::plain("CONNECTOR_AUTH_FAILED", vendor, "invalid base URL"))?;
        if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                vendor,
                "connector base URL must use https:// with no userinfo",
            ));
        }
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    pub fn from_subdomain(
        vendor: &str,
        subdomain: &str,
        suffix: &str,
    ) -> Result<Self, ConnectorError> {
        static SUB_RE: OnceLock<Regex> = OnceLock::new();
        let re = SUB_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$").unwrap());
        if !re.is_match(subdomain) || !suffix.starts_with('.') {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                vendor,
                "invalid subdomain",
            ));
        }
        Ok(Self {
            base_url: format!("https://{subdomain}{suffix}"),
        })
    }

    pub fn from_bare_hostname(
        vendor: &str,
        label: &str,
        raw: &str,
    ) -> Result<Self, ConnectorError> {
        let trimmed = raw.trim().trim_end_matches('.');
        static HOST_RE: OnceLock<Regex> = OnceLock::new();
        let re = HOST_RE.get_or_init(|| {
            Regex::new(r"(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$").unwrap()
        });
        if trimmed.is_empty() || !re.is_match(trimmed) || trimmed.parse::<std::net::IpAddr>().is_ok() {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                vendor,
                format!("Invalid {label}: expected a bare hostname (letters, digits, hyphens, dots — no scheme, path, query, or userinfo), got: {raw}"),
            ));
        }
        Ok(Self {
            base_url: format!("https://{trimmed}"),
        })
    }

    pub fn from_normalized_domain(
        vendor: &str,
        label: &str,
        raw: &str,
    ) -> Result<Self, ConnectorError> {
        static PROTO_RE: OnceLock<Regex> = OnceLock::new();
        let re = PROTO_RE.get_or_init(|| Regex::new(r"(?i)^https?://").unwrap());
        let cleaned = re.replace(raw.trim(), "");
        let cleaned = cleaned.trim_end_matches('/');
        Self::from_bare_hostname(vendor, label, cleaned)
    }

    pub fn with_path_prefix(mut self, prefix: &str) -> Self {
        let p = prefix.trim_end_matches('/');
        if !p.is_empty() {
            if p.starts_with('/') {
                self.base_url.push_str(p);
            } else {
                self.base_url.push('/');
                self.base_url.push_str(p);
            }
        }
        self
    }

    /// Override base URL strictly for loopback/local test harnesses.
    pub fn override_for_test(base_url: &str) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.base_url
    }
}

/// Refuse a value that cannot stand for one path segment (`_pathSegment.ts::assertPathSegment`).
pub fn assert_path_segment<'a>(
    vendor: &str,
    name: &str,
    value: &'a str,
) -> Result<&'a str, ConnectorError> {
    let trimmed = crate::input_schema::js_trim(value);
    if trimmed.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{name} must not be empty; no request was sent"),
        ));
    }
    static DOT_RE: OnceLock<Regex> = OnceLock::new();
    let dot_re = DOT_RE.get_or_init(|| Regex::new(r"(?i)^(?:\.|%2e){1,2}$").unwrap());
    if dot_re.is_match(trimmed) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{name} must not be \".\" or \"..\"; no request was sent"),
        ));
    }
    Ok(value)
}

/// Port of `_pathSegment.ts::assertPlainPathSegment` (for SDKs/URLs that leave `,;[]` unencoded).
pub fn assert_plain_path_segment<'a>(
    vendor: &str,
    name: &str,
    value: &'a str,
    allow_spaces: bool,
) -> Result<&'a str, ConnectorError> {
    let text = assert_path_segment(vendor, name, value)?;
    let has_reserved = |s: &str| {
        s.chars()
            .any(|c| matches!(c, '/' | '\\' | '?' | '#' | '%') || (c as u32) <= 0x20)
    };
    if allow_spaces {
        if has_reserved(&text.replace(' ', "")) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                vendor,
                format!("{name} must not contain any of / \\ ? # %; no request was sent"),
            ));
        }
    } else if has_reserved(text) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{name} must not contain spaces or any of / \\ ? # %; no request was sent"),
        ));
    }
    Ok(text)
}

/// Port of `_pathSegment.ts::assertPathSegments`.
pub fn assert_path_segments<'a>(
    vendor: &str,
    name: &str,
    value: &'a str,
    allow_empty: bool,
) -> Result<&'a str, ConnectorError> {
    if crate::input_schema::js_trim(value).is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{name} must not be empty; no request was sent"),
        ));
    }
    static DOT_RE: OnceLock<Regex> = OnceLock::new();
    let dot_re = DOT_RE.get_or_init(|| Regex::new(r"(?i)^(?:\.|%2e){1,2}$").unwrap());
    for seg in value.split('/') {
        if seg.is_empty() {
            if !allow_empty {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    vendor,
                    format!("{name} must not have an empty part between slashes; no request was sent"),
                ));
            }
        } else if dot_re.is_match(crate::input_schema::js_trim(seg)) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                vendor,
                format!("{name} must not have \".\" or \"..\" as a part of the path; no request was sent"),
            ));
        }
    }
    Ok(value)
}

/// Port of `_pathSegment.ts::pathSegments`.
pub fn path_segments(
    vendor: &str,
    name: &str,
    value: &str,
    allow_empty: bool,
) -> Result<String, ConnectorError> {
    let checked = assert_path_segments(vendor, name, value, allow_empty)?;
    Ok(checked
        .split('/')
        .map(crate::connectors::passthrough::encode_uri_component)
        .collect::<Vec<_>>()
        .join("/"))
}

/// Validated, percent-encoded URL path segment blocking empty, `.`, `..`, and `%2e`.
#[derive(Debug, Clone)]
pub struct PathSegment(String);

impl PathSegment {
    pub fn new(vendor: &str, name: &str, value: &str) -> Result<Self, ConnectorError> {
        let checked = assert_path_segment(vendor, name, value)?;
        let mut out = String::with_capacity(checked.len());
        for b in checked.bytes() {
            if b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')')
            {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
        Ok(Self(out))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Forgiving base64 decoder mirroring Node's `Buffer.from(s, 'base64')`:
/// ignores non-base64 chars, accepts `-`/`_` URL-safe variants, stops at `=`,
/// and drops a trailing lone character when `len % 4 == 1`.
pub fn decode_base64_forgiving(s: &str) -> Vec<u8> {
    let mut vals: Vec<u8> = Vec::with_capacity(s.len());
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue,
        };
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        vals.pop();
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 1 < vals.len() {
        let a = vals[i];
        let b = vals[i + 1];
        out.push((a << 2) | (b >> 4));
        if i + 2 < vals.len() {
            let c = vals[i + 2];
            out.push(((b & 0x0f) << 4) | (c >> 2));
            if i + 3 < vals.len() {
                let d = vals[i + 3];
                out.push(((c & 0x03) << 6) | d);
            }
        }
        i += 4;
    }
    out
}

/// Extract raw bytes from a `FileHandle` (`{"handleType":"file","bytes":...}`),
/// `{"$bytes": "..."}`, `{"type":"Buffer","data":[...]}`, byte array, or data/text string.
pub fn extract_file_bytes(val: &Value) -> Vec<u8> {
    use base64::Engine as _;
    match val {
        Value::Object(obj) => {
            let inner = obj.get("bytes").unwrap_or(val);
            match inner {
                Value::Object(bobj) => {
                    if let Some(b64) = bobj.get("$bytes").and_then(Value::as_str) {
                        base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .unwrap_or_else(|_| decode_base64_forgiving(b64))
                    } else if bobj.get("type").and_then(Value::as_str) == Some("Buffer") {
                        bobj.get("data")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_u64().map(|n| n as u8))
                                    .collect()
                            })
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    }
                }
                Value::String(s) => decode_base64_forgiving(s),
                Value::Array(arr) => arr
                    .iter()
                    .filter_map(|x| x.as_u64().map(|n| n as u8))
                    .collect(),
                _ => Vec::new(),
            }
        }
        Value::String(s) => {
            if let Some(b64) = s.strip_prefix("data:") {
                let payload = b64.split_once(";base64,").map(|(_, p)| p).unwrap_or(b64);
                decode_base64_forgiving(payload)
            } else {
                s.as_bytes().to_vec()
            }
        }
        Value::Array(arr) => arr
            .iter()
            .filter_map(|x| x.as_u64().map(|n| n as u8))
            .collect(),
        _ => Vec::new(),
    }
}

/// Closed sign-in helper that sets headers and registers credential values automatically.
#[derive(Debug, Clone)]
pub enum ConnectorAuth {
    Basic { username: String, password: String },
    Bearer(String),
    Ssws(String),
    Headers(Vec<(String, String)>),
}

impl ConnectorAuth {
    pub fn raw_authorization(token: impl Into<String>) -> Self {
        Self::Headers(vec![("authorization".to_string(), token.into())])
    }

    pub fn prefixed_authorization(prefix: &str, token: &str) -> Self {
        Self::Headers(vec![("authorization".to_string(), format!("{prefix} {token}"))])
    }

    pub fn header(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self::Headers(vec![(name.into(), value.into())])
    }

    pub fn apply(&self, headers: &mut HashMap<String, String>, cred_headers: &mut HashMap<String, String>) {
        match self {
            Self::Basic { username, password } => {
                let raw = format!("{username}:{password}");
                let val = format!("Basic {}", B64_STD.encode(raw.as_bytes()));
                cred_headers.insert("authorization".to_string(), val.clone());
                headers.insert("authorization".to_string(), val);
            }
            Self::Bearer(token) => {
                let val = format!("Bearer {token}");
                cred_headers.insert("authorization".to_string(), val.clone());
                headers.insert("authorization".to_string(), val);
            }
            Self::Ssws(key) => {
                let val = format!("SSWS {key}");
                cred_headers.insert("authorization".to_string(), val.clone());
                headers.insert("authorization".to_string(), val);
            }
            Self::Headers(pairs) => {
                for (k, v) in pairs {
                    let lk = k.to_ascii_lowercase();
                    cred_headers.insert(lk.clone(), v.clone());
                    headers.insert(lk, v.clone());
                }
            }
        }
    }
}

/// Port of `src/connectors/_messageText.ts` (depth cap 10).
pub fn message_text(value: &Value) -> String {
    fn at(v: &Value, depth: usize) -> String {
        match v {
            Value::String(s) => s.clone(),
            Value::Null => "null".to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::Array(arr) => {
                if depth >= 10 {
                    return "…".to_string();
                }
                arr.iter().map(|one| at(one, depth + 1)).collect::<Vec<_>>().join(", ")
            }
            Value::Object(map) => {
                if depth >= 10 {
                    return "…".to_string();
                }
                for k in ["message", "description", "detail", "title"] {
                    if let Some(nested) = map.get(k).filter(|x| !x.is_null()) {
                        return at(nested, depth + 1);
                    }
                }
                serde_json::to_string(v).unwrap_or_else(|_| "The message cannot be shown.".to_string())
            }
        }
    }
    at(value, 0)
}

/// Parse a `Retry-After` header (non-negative seconds or RFC 7231 / RFC 2822 HTTP-date)
/// into milliseconds relative to `now_ms`.
pub fn parse_retry_after_ms_at(raw: Option<&str>, now_ms: i64) -> Option<u64> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(secs) = s.parse::<f64>() {
        if secs.is_finite() && secs >= 0.0 {
            return Some((secs * 1000.0).round() as u64);
        }
        return None;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(s) {
        let diff_ms = dt.timestamp_millis() - now_ms;
        if diff_ms > 0 {
            return Some(diff_ms as u64);
        }
        return Some(0);
    }
    None
}

/// Parse a `Retry-After` header (non-negative seconds or RFC 7231 / RFC 2822 HTTP-date)
/// into milliseconds from now.
pub fn parse_retry_after_ms(raw: Option<&str>) -> Option<u64> {
    parse_retry_after_ms_at(raw, chrono::Utc::now().timestamp_millis())
}

/// Verify a resolved connection's `authType` matches `expected`, returning the exact Node error message.
pub fn require_auth_type<'a>(
    vendor: &str,
    conn: Option<&'a crate::runtime_services::ResolvedConnectorCreds>,
    connector_instance_id: &str,
    expected: &[&str],
) -> Result<&'a crate::runtime_services::ResolvedConnectorCreds, ConnectorError> {
    let Some(c) = conn else {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            vendor,
            format!("Connector instance not found: {connector_instance_id}"),
        ));
    };
    if !expected.iter().any(|e| *e == c.auth_type) {
        let msg = if expected.len() == 1 {
            format!(
                "Expected authType {}, but connector instance resolved to {}",
                expected[0], c.auth_type
            )
        } else {
            format!(
                "Expected authType to be one of [{}], but connector instance resolved to {}",
                expected.join(", "),
                c.auth_type
            )
        };
        return Err(ConnectorError::plain("CONNECTOR_AUTH_FAILED", vendor, msg));
    }
    Ok(c)
}

pub fn parse_epoch_reset_ms(raw: Option<&str>) -> Option<u64> {
    let s = raw?.trim();
    let reset_secs: f64 = s.parse().ok()?;
    if !reset_secs.is_finite() {
        return None;
    }
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as f64;
    Some(((reset_secs - now_secs).max(0.0) * 1000.0) as u64)
}

/// Shared closed error table mapping HTTP statuses, rate-limit headers, and redaction.
pub struct ErrorTable<'a> {
    pub vendor: &'a str,
    pub default_message: &'a str,
    pub use_epoch_rate_limit_reset: bool,
    pub redact: fn(&str) -> String,
    pub extract_message: fn(Option<&Value>, u16) -> Option<String>,
}

impl<'a> ErrorTable<'a> {
    pub fn classify_http(
        &self,
        status: u16,
        body: Option<&Value>,
        headers: &HashMap<String, String>,
        writes_unsafe: bool,
    ) -> ConnectorError {
        self.classify_http_at(
            status,
            body,
            headers,
            writes_unsafe,
            chrono::Utc::now().timestamp_millis(),
        )
    }

    pub fn classify_http_at(
        &self,
        status: u16,
        body: Option<&Value>,
        headers: &HashMap<String, String>,
        writes_unsafe: bool,
        now_ms: i64,
    ) -> ConnectorError {
        let raw_msg = (self.extract_message)(body, status)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.default_message.to_string());
        let message = (self.redact)(&raw_msg);
        let vendor_error = body.and_then(|v| serde_json::to_string(v).ok()).map(|s| (self.redact)(&s));
        let retry_after =
            parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);

        let (code, mut retryable, retry_after_ms) = match status {
            401 | 403 => ("CONNECTOR_AUTH_FAILED", false, None),
            429 => {
                let ra = if self.use_epoch_rate_limit_reset {
                    parse_epoch_reset_ms(headers.get("x-rate-limit-reset").map(String::as_str))
                        .or(retry_after)
                } else {
                    retry_after
                };
                ("CONNECTOR_RATE_LIMITED", true, ra)
            }
            404 => ("CONNECTOR_API_ERROR", false, None),
            500..=599 => ("CONNECTOR_NETWORK_ERROR", true, retry_after),
            _ => ("CONNECTOR_API_ERROR", false, None),
        };

        let mut repeat_unsafe = false;
        if writes_unsafe && code != "CONNECTOR_RATE_LIMITED" && status >= 500 {
            retryable = false;
            repeat_unsafe = true;
        }

        ConnectorError {
            code: code.to_string(),
            vendor: self.vendor.to_string(),
            message,
            retryable,
            repeat_unsafe,
            status: Some(status),
            retry_after_ms,
            vendor_error,
        }
    }

    pub fn classify_transport(&self, err: &HttpGuardError, writes_unsafe: bool) -> ConnectorError {
        let message = (self.redact)(&err.to_string());
        let pre_send = matches!(
            err,
            HttpGuardError::PreResponseTransport(_)
                | HttpGuardError::InvalidUrl(_)
                | HttpGuardError::BlockedHost
                | HttpGuardError::InsecureHttp
        );
        let repeat_unsafe = writes_unsafe && !pre_send;
        ConnectorError {
            code: if matches!(err, HttpGuardError::BlockedHost | HttpGuardError::InsecureHttp | HttpGuardError::InvalidUrl(_)) {
                "CONNECTOR_API_ERROR".to_string()
            } else {
                "CONNECTOR_NETWORK_ERROR".to_string()
            },
            vendor: self.vendor.to_string(),
            message,
            retryable: !repeat_unsafe && matches!(err, HttpGuardError::PreResponseTransport(_) | HttpGuardError::PostSendTransport(_) | HttpGuardError::Timeout(_)),
            repeat_unsafe,
            status: None,
            retry_after_ms: None,
            vendor_error: None,
        }
    }
}

/// Unproven answer of a non-idempotent write. Inner JSON is private so callers
/// cannot return success without calling a proof method.
pub struct UnprovenWrite {
    vendor: String,
    display_name: String,
    status: u16,
    body: Option<Value>,
}

impl UnprovenWrite {
    /// Prove an unsafe write by requiring a non-empty string or numeric ID at `field`.
    pub fn prove_written_id(self, field: &str) -> Result<(Value, Value), ConnectorError> {
        let Some(body) = self.body else {
            return Err(ConnectorError::unreadable(&self.vendor, &self.display_name, true, Some(self.status)));
        };
        let Some(id_val) = body.get(field) else {
            return Err(ConnectorError::unreadable(&self.vendor, &self.display_name, true, Some(self.status)));
        };
        let ok = id_val.is_number() || id_val.as_str().is_some_and(|s| !s.is_empty());
        if !ok {
            return Err(ConnectorError::unreadable(&self.vendor, &self.display_name, true, Some(self.status)));
        }
        let id = id_val.clone();
        Ok((id, body))
    }
}

/// Answer of an idempotent write requiring explicit proof (`204` or expected field).
pub struct IdempotentAnswer {
    vendor: String,
    display_name: String,
    status: u16,
    body: Option<Value>,
}

impl IdempotentAnswer {
    /// Require HTTP 204 No Content (refuses HTTP 200 `{}` or unexpected bodies).
    pub fn assert_done_204(self) -> Result<(), ConnectorError> {
        if self.status == 204 {
            Ok(())
        } else {
            Err(ConnectorError::unreadable(&self.vendor, &self.display_name, true, Some(self.status)))
        }
    }

    pub fn prove_array_field(self, field: &str) -> Result<Vec<Value>, ConnectorError> {
        let Some(body) = self.body else {
            return Err(ConnectorError::unreadable(&self.vendor, &self.display_name, true, Some(self.status)));
        };
        let Some(arr) = body.get(field).and_then(Value::as_array) else {
            return Err(ConnectorError::unreadable(&self.vendor, &self.display_name, true, Some(self.status)));
        };
        Ok(arr.clone())
    }

    pub fn prove_object_field(self, field: &str) -> Result<Value, ConnectorError> {
        let Some(body) = self.body else {
            return Err(ConnectorError::unreadable(&self.vendor, &self.display_name, true, Some(self.status)));
        };
        let Some(obj) = body.get(field).filter(|v| v.is_object()) else {
            return Err(ConnectorError::unreadable(&self.vendor, &self.display_name, true, Some(self.status)));
        };
        Ok(obj.clone())
    }
}

/// Guarded connector HTTP client accepting only `CheckedHost` + validated paths.
pub struct ConnectorHttp<'a> {
    host: &'a CheckedHost,
    auth: Vec<ConnectorAuth>,
    opts: HttpGuardOptions,
    witness: &'a EffectWitness,
}

impl<'a> ConnectorHttp<'a> {
    pub fn new(
        host: &'a CheckedHost,
        auth: Vec<ConnectorAuth>,
        base_opts: &HttpGuardOptions,
        witness: &'a EffectWitness,
    ) -> Self {
        Self {
            host,
            auth,
            opts: base_opts.clone(),
            witness,
        }
    }

    async fn send_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        table: &ErrorTable<'_>,
        writes_unsafe: bool,
    ) -> Result<(u16, HashMap<String, String>, Option<Value>), ConnectorError> {
        let url = format!("{}{}", self.host.as_str(), path);
        let mut headers = HashMap::new();
        headers.insert("accept".to_string(), "application/json".to_string());
        let mut req_opts = self.opts.clone();
        req_opts.timeout = Duration::from_secs(30);
        for a in &self.auth {
            a.apply(&mut headers, &mut req_opts.credential_headers);
        }
        let body_bytes = if let Some(b) = body {
            headers.insert("content-type".to_string(), "application/json".to_string());
            Some(Bytes::from(serde_json::to_vec(b).expect("serialize request body")))
        } else {
            headers.insert("content-type".to_string(), "application/json".to_string());
            None
        };

        let resp = guarded_fetch(&url, method, headers, body_bytes, &req_opts, self.witness)
            .await
            .map_err(|e| table.classify_transport(&e, writes_unsafe))?;

        let parsed = if resp.status == 204 || resp.body.is_empty() {
            None
        } else {
            crate::raw_json::parse_json_slice_js(&resp.body).ok()
        };

        if resp.status < 200 || resp.status > 299 {
            return Err(table.classify_http(resp.status, parsed.as_ref(), &resp.headers, writes_unsafe));
        }

        Ok((resp.status, resp.headers, parsed))
    }

    /// Send a read-only GET request through the guarded HTTP client.
    pub async fn send_read(
        &self,
        path: &str,
        extra_headers: &[(String, String)],
        table: &ErrorTable<'_>,
    ) -> Result<(u16, HashMap<String, String>, Bytes, Option<Value>), ConnectorError> {
        self.send_request("GET", path, extra_headers, None, None, table, false).await
    }

    /// Send a general HTTP request through the guarded HTTP client, returning raw bytes + parsed JSON.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_request(
        &self,
        method: &str,
        path: &str,
        extra_headers: &[(String, String)],
        body_bytes: Option<Bytes>,
        content_type: Option<&str>,
        table: &ErrorTable<'_>,
        writes_unsafe: bool,
    ) -> Result<(u16, HashMap<String, String>, Bytes, Option<Value>), ConnectorError> {
        let url = format!("{}{}", self.host.as_str(), path);
        let mut headers = HashMap::new();
        headers.insert("accept".to_string(), "application/json".to_string());
        let mut req_opts = self.opts.clone();
        if req_opts.timeout == Duration::from_secs(0) {
            req_opts.timeout = Duration::from_secs(30);
        }
        for a in &self.auth {
            a.apply(&mut headers, &mut req_opts.credential_headers);
        }
        if let Some(ct) = content_type {
            headers.insert("content-type".to_string(), ct.to_string());
        } else {
            headers.insert("content-type".to_string(), "application/json".to_string());
        }
        for (k, v) in extra_headers {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }

        let resp = guarded_fetch(&url, method, headers, body_bytes, &req_opts, self.witness)
            .await
            .map_err(|e| table.classify_transport(&e, writes_unsafe))?;

        let parsed = if resp.status == 204 || resp.body.is_empty() {
            None
        } else {
            crate::raw_json::parse_json_slice_js(&resp.body).ok()
        };

        if resp.status < 200 || resp.status > 299 {
            return Err(table.classify_http(resp.status, parsed.as_ref(), &resp.headers, writes_unsafe));
        }

        Ok((resp.status, resp.headers, resp.body, parsed))
    }

    pub async fn send_write_unsafe(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        display_name: &str,
        table: &ErrorTable<'_>,
    ) -> Result<UnprovenWrite, ConnectorError> {
        let (status, _headers, parsed) = self.send_raw(method, path, body, table, true).await?;
        Ok(UnprovenWrite {
            vendor: table.vendor.to_string(),
            display_name: display_name.to_string(),
            status,
            body: parsed,
        })
    }

    pub async fn send_write_idempotent(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        display_name: &str,
        table: &ErrorTable<'_>,
    ) -> Result<IdempotentAnswer, ConnectorError> {
        let (status, _headers, parsed) = self.send_raw(method, path, body, table, false).await?;
        Ok(IdempotentAnswer {
            vendor: table.vendor.to_string(),
            display_name: display_name.to_string(),
            status,
            body: parsed,
        })
    }
}

/// Bounded pagination guard stopping on max pages, max items, max bytes, or repeated cursor.
pub struct PageLoop {
    pub max_pages: usize,
    pub max_items: usize,
    pub max_total_bytes: usize,
    pages_fetched: usize,
    items_collected: usize,
    bytes_read: usize,
    seen_cursors: HashSet<String>,
}

impl PageLoop {
    pub fn new(max_pages: usize, max_items: usize, max_total_bytes: usize) -> Self {
        Self {
            max_pages,
            max_items,
            max_total_bytes,
            pages_fetched: 0,
            items_collected: 0,
            bytes_read: 0,
            seen_cursors: HashSet::new(),
        }
    }

    pub fn record_page(&mut self, item_count: usize, page_bytes: usize, next_cursor: Option<&str>) -> bool {
        self.pages_fetched += 1;
        self.items_collected += item_count;
        self.bytes_read += page_bytes;
        if self.pages_fetched >= self.max_pages
            || self.items_collected >= self.max_items
            || self.bytes_read >= self.max_total_bytes
        {
            return false;
        }
        match next_cursor {
            Some(c) if !c.is_empty() => self.seen_cursors.insert(c.to_string()),
            _ => false,
        }
    }
}

/// What separates the parts of a request with several. Random: a file may contain any fixed text, and would end there.
pub fn new_boundary() -> String {
    format!("----kf-{}", uuid::Uuid::new_v4().simple())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_retry_after_ms_handles_seconds_and_http_dates() {
        assert_eq!(parse_retry_after_ms(None), None);
        assert_eq!(parse_retry_after_ms(Some("")), None);
        assert_eq!(parse_retry_after_ms(Some("0")), Some(0));
        assert_eq!(parse_retry_after_ms(Some("1.5")), Some(1500));
        assert_eq!(parse_retry_after_ms(Some("  2  ")), Some(2000));
        assert_eq!(parse_retry_after_ms(Some("-3")), None);
        assert_eq!(parse_retry_after_ms(Some("not-a-date")), None);
        let future = (chrono::Utc::now() + chrono::Duration::seconds(30)).to_rfc2822();
        let ms = parse_retry_after_ms(Some(&future)).expect("future HTTP-date");
        assert!(ms >= 25_000 && ms <= 31_000, "got {ms}");
        let past = "Wed, 21 Oct 2015 07:28:00 GMT";
        assert_eq!(parse_retry_after_ms(Some(past)), Some(0));
    }
}
