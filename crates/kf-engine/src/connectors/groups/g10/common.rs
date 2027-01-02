//! Shared helpers for G10 connectors (18 API-key/Zoho/vector REST vendors, 81 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::connectors::groups::g2::common::unreadable_answer;
use crate::connectors::helpers::{assert_path_segment, ConnectorError};
use crate::connectors::passthrough::encode_uri_component;
use crate::connectors::registry::ConnectorContext;

/// Strip trailing `/` characters unless immediately after `://` (matches `/(?<!\/)\/+$/`).
pub fn strip_trailing_slashes(raw: &str) -> &str {
    let trimmed = raw.trim_end_matches('/');
    // If the entire trailing slash run started right after another `/` (like `https://`), leave it.
    let run_len = raw.len() - trimmed.len();
    if run_len == 0 {
        return raw;
    }
    if let Some(scheme_end) = raw.find("://") {
        if trimmed.len() <= scheme_end + 1 {
            return raw;
        }
    }
    trimmed
}

/// Validate a tenant-supplied public HTTPS URL before calling `guarded_fetch`.
/// Matches `runner/src/engine/ssrf.ts::assertPublicUrl` for scheme & literal checks;
/// The checked address is pinned inside `guarded_fetch`.
pub fn assert_public_https_url(
    ctx: &ConnectorContext<'_>,
    raw: &str,
    label: &str,
    vendor: &str,
) -> Result<String, ConnectorError> {
    let parsed = url::Url::parse(raw).map_err(|_| {
        ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{label}: not a valid URL: {raw}"),
        )
    })?;
    if parsed.scheme() == "http" {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{label}: http not allowed. Use an address that starts with https://."),
        ));
    }
    if parsed.scheme() != "https" {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{label}: unsupported scheme \"{}:\". Use https://.", parsed.scheme()),
        ));
    }
    // Skip literal private-IP rejection only when the replay harness explicitly rewrites this origin.
    let origin = parsed.origin().ascii_serialization();
    if ctx.http_opts.test_origin_rewrites.contains_key(&origin) {
        return Ok(raw.to_string());
    }
    if let Some(host) = parsed.host_str() {
        let lower = host.to_ascii_lowercase();
        let blocked = lower == "localhost"
            || lower.ends_with(".localhost")
            || lower == "metadata.google.internal"
            || lower == "0.0.0.0"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| match ip {
                    std::net::IpAddr::V4(v4) => {
                        v4.is_loopback()
                            || v4.is_private()
                            || v4.is_link_local()
                            || v4.is_unspecified()
                            || v4.is_broadcast()
                            || v4.is_multicast()
                    }
                    std::net::IpAddr::V6(v6) => {
                        v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
                    }
                });
        if blocked {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                vendor,
                format!("{label}: blocked private or loopback address ({host})"),
            ));
        }
    }
    Ok(raw.to_string())
}

/// Port of `runner/src/connectors/_passthrough/basePassthrough.ts::assertDataPlaneHostFloor`.
pub fn assert_data_plane_host_floor(raw_value: &str, vendor: &str) -> Result<String, ConnectorError> {
    let err = |reason: &str| {
        ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!(
                "Data-plane host {reason}: {}",
                crate::hash::format_js_string(raw_value)
            ),
        )
    };
    let trimmed = crate::input_schema::js_trim(raw_value);
    if trimmed.is_empty() {
        return Err(err("is required"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("..") || lower.contains("%2e") || lower.contains("%2f") {
        return Err(err("must not contain traversal sequences"));
    }
    if trimmed.starts_with("//") {
        return Err(err("must not be protocol-relative"));
    }
    static SCHEME_RE: OnceLock<Regex> = OnceLock::new();
    let has_scheme = SCHEME_RE
        .get_or_init(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*:").unwrap())
        .is_match(trimmed)
        && !is_bare_host_port(trimmed);
    if has_scheme && !lower.starts_with("https://") {
        return Err(err("must use https"));
    }
    let candidate = if has_scheme {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = url::Url::parse(&candidate).map_err(|_| err("is not a valid host"))?;
    if parsed.scheme() != "https" {
        return Err(err("must use https"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(err("must not embed credentials (user:pass@host)"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(err("must not include a query string or fragment"));
    }
    let p = parsed.path();
    if !p.is_empty() && p != "/" {
        return Err(err("must not include a path"));
    }
    let Some(host) = parsed.host_str() else {
        return Err(err("is not a valid host"));
    };
    static DNS_LABEL_RE: OnceLock<Regex> = OnceLock::new();
    let label_re = DNS_LABEL_RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$").unwrap());
    let labels: Vec<&str> = host.split('.').collect();
    if !labels.iter().all(|l| label_re.is_match(l)) {
        return Err(err("contains invalid hostname characters"));
    }
    if labels.len() < 2 {
        return Err(err(
            "must have at least two DNS labels (a bare single-label host is not a valid data-plane host)",
        ));
    }
    let last_label = labels[labels.len() - 1];
    if host.parse::<std::net::Ipv4Addr>().is_ok()
        || last_label.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(err(
            "must not be an IP-literal host (no legitimate vendor hostname suffix is purely numeric)",
        ));
    }
    let port_str = match parsed.port() {
        Some(port) => format!(":{port}"),
        None => String::new(),
    };
    Ok(format!("https://{host}{port_str}"))
}

fn is_bare_host_port(s: &str) -> bool {
    let Some((prefix, suffix)) = s.split_once(':') else {
        return false;
    };
    !prefix.is_empty()
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit())
}

/// Port of `runner/src/connectors/_pathSegment.ts::pathSegment` using JS `encodeURIComponent`.
pub fn path_seg_js(vendor: &str, name: &str, value: &str) -> Result<String, ConnectorError> {
    let checked = assert_path_segment(vendor, name, value)?;
    Ok(encode_uri_component(checked))
}

/// Port of `runner/src/shared/unreadableAnswer.ts::unreadableAnswer` when `onlyReads` may override `writes`.
pub fn unreadable_answer_with_only_reads(
    vendor: &str,
    name: &str,
    writes: bool,
    only_reads: bool,
    empty: bool,
) -> ConnectorError {
    unreadable_answer(vendor, name, writes && !only_reads, empty)
}

/// Port of `objectAccess.amountOf(v)`: finite number (parsing non-blank string) or `null`.
pub fn amount_of(v: Option<&Value>) -> Value {
    let Some(val) = v else {
        return Value::Null;
    };
    match val {
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.is_finite() => crate::connectors::groups::g6a::common::f64_to_json(f),
            _ => Value::Null,
        },
        Value::String(s) => {
            let trimmed = crate::input_schema::js_trim(s);
            if trimmed.is_empty() {
                return Value::Null;
            }
            match trimmed.parse::<f64>() {
                Ok(f) if f.is_finite() => crate::connectors::groups::g6a::common::f64_to_json(f),
                _ => Value::Null,
            }
        }
        _ => Value::Null,
    }
}

/// Port of `runner/src/shared/unreadableAnswer.ts::assertSound`.
pub fn assert_sound(
    vendor: &str,
    name: &str,
    bytes_len: usize,
    content_type: Option<&str>,
) -> Result<(), ConnectorError> {
    static BAD_CT_RE: OnceLock<Regex> = OnceLock::new();
    let re = BAD_CT_RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:text/|application/(?:json|xhtml|xml))").unwrap()
    });
    let ct = content_type.unwrap_or("");
    if bytes_len == 0 || re.is_match(ct) {
        return Err(unreadable_answer(vendor, name, true, false));
    }
    Ok(())
}

/// Return a `Vec<Value>` from `list_in`, treating `Value::Null` as empty `vec![]`.
pub fn list_in_owned(vendor: &str, name: &str, val: Option<&Value>) -> Result<Vec<Value>, ConnectorError> {
    match val {
        Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => Ok(arr.clone()),
        _ => Err(unreadable_answer(vendor, name, false, false)),
    }
}

/// Convert `Option<&Value>` to `Value::Null` if missing/null, else clone.
pub fn opt_clone_or_null(v: Option<&Value>) -> Value {
    match v {
        None | Some(Value::Null) => Value::Null,
        Some(other) => other.clone(),
    }
}

/// Check JS truthiness of a `serde_json::Value`.
pub fn js_truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

/// Convert `opt_i64` or JS-safe integer to string without trailing `.0`.
pub fn val_to_seg_str(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => match n.as_f64() {
            Some(f) => crate::hash::format_js_number(f),
            None => n.to_string(),
        },
        Some(Value::Bool(b)) => b.to_string(),
        Some(other) => other.to_string(),
    }
}

/// Convert optional string input, deleting blank/whitespace-only strings (`blankToUndefined`).
pub fn non_blank_str_input<'a>(ctx: &'a ConnectorContext<'a>, key: &str) -> Option<&'a str> {
    ctx.inputs
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !crate::input_schema::js_trim(s).is_empty())
}

/// Format an `f64` cleanly matching JS `String(n)`.
pub fn num_or_default(v: Option<&Value>, default: f64) -> Value {
    let n = crate::connectors::object_access::num_val(v, default);
    crate::connectors::groups::g6a::common::f64_to_json(n)
}
