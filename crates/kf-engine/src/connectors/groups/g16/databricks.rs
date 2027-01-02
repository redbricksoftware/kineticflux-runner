//! Group G16 — Databricks connector (3 actions, `DATABRICKS_PAT`):
//!   - `databricks.databricks_api_request` v3 (exact Node recording parity + redirect guard)
//!   - `databricks.databricks-query` v7 (**Decision B2**: Statement Execution API, SQL warehouses only)
//!   - `databricks.databricks-insert-rows` v5 (**Decision B2**: Statement Execution API, SQL warehouses only)
//!
//! Every outgoing request goes through `guarded_fetch`. External result chunk links are
//! fetched with **ZERO `Authorization` header** and full HTTPS/SSRF/128 MiB caps.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};
use url::Url;

use super::common::{unreadable_g16, JS_MAX_SAFE_INT};
use crate::connectors::groups::g14::common::{aws_header, cred_str};
use crate::connectors::groups::g15::common::parse_clock_utc;
use crate::connectors::groups::g2::common::req_str_input;
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::helpers::{parse_retry_after_ms_at, require_auth_type, ConnectorError};
use crate::connectors::passthrough::{
    classify_passthrough_response, classify_passthrough_transport, encode_form_urlencoded_body,
    parse_passthrough_body, passthrough_entry, validate_passthrough_path, validate_user_header,
    value_to_plain_string, DEFAULT_TIMEOUT_SECONDS, MAX_RESPONSE_BYTES,
};
use crate::connectors::rate_limit_wait::{retry_jitter_unit, sleep_retry_cancellable};
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::http_guard::{guarded_fetch, GuardedResponse, HttpGuardError, RedirectCheck};
use crate::input_schema::js_trim;
use crate::repeat_safety::{repeat_safety_of_sql, RepeatSafety};

const VENDOR: &str = "databricks";
const NAME: &str = "Databricks";
const MAX_TEXT: usize = 4_000;
const MAX_BYTES: usize = 128 * 1024 * 1024;
const MAX_VALUES: usize = 10_100_000;
const MAX_GET_ATTEMPTS: usize = 4;
const REQUEST_TIMEOUT_MS: u64 = 90_000;
const CANCEL_TIMEOUT_MS: u64 = 10_000;

const WORKSPACE_DOMAINS: &[&str] = &[
    ".databricks.com",
    ".cloud.databricks.us",
    ".cloud.databricks.mil",
    ".azuredatabricks.net",
    ".databricks.azure.us",
    ".databricks.azure.cn",
];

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

fn db_query_repeat_safety(inputs: &Value) -> RepeatSafety {
    inputs
        .get("query")
        .and_then(Value::as_str)
        .map(repeat_safety_of_sql)
        .unwrap_or(RepeatSafety::Unsafe)
}

pub fn redact_databricks_secret(input: &str) -> String {
    // Redact first, then truncate so a secret spanning MAX_TEXT never leaks (31b.2).
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_DAPI: OnceLock<Regex> = OnceLock::new();
    static RE_TOKEN: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(input, "Bearer [REDACTED]");
    let s2 = RE_DAPI
        .get_or_init(|| Regex::new(r"dapi[a-zA-Z0-9]+").unwrap())
        .replace_all(&s1, "dapi[REDACTED]");
    let redacted = RE_TOKEN
        .get_or_init(|| Regex::new(r"(?i)(token\s*[=:]\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    if redacted.chars().count() > MAX_TEXT {
        let mut s: String = redacted.chars().take(MAX_TEXT).collect();
        s.push_str(" [cut]");
        s
    } else {
        redacted.into_owned()
    }
}

pub fn plain_host(host: &str) -> Option<String> {
    let trimmed = js_trim(host);
    static RE_SCHEME: OnceLock<Regex> = OnceLock::new();
    let stripped = RE_SCHEME
        .get_or_init(|| Regex::new(r"(?i)^https://").unwrap())
        .replace(trimmed, "");
    let u = Url::parse(&format!("https://{stripped}")).ok()?;
    if !u.username().is_empty()
        || u.password().is_some()
        || u.port().is_some()
        || u.path() != "/"
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return None;
    }
    u.host_str()
        .map(|h| h.trim_end_matches('.').to_string())
        .filter(|h| !h.is_empty())
}

pub fn is_workspace_host(host: Option<&str>) -> bool {
    host.is_some_and(|h| {
        WORKSPACE_DOMAINS
            .iter()
            .any(|d| h.ends_with(d) && h.len() > d.len())
    })
}

/// The host that gets the token. On an agent of the customer it can be any, such as their own proxy.
pub fn workspace_host(raw: &str, on_customer_agent: bool) -> Result<String, ConnectorError> {
    if on_customer_agent {
        let host = js_trim(raw).trim_end_matches('/');
        return Ok(host.strip_prefix("https://").unwrap_or(host).to_string());
    }
    let plain = plain_host(raw);
    if is_workspace_host(plain.as_deref()) {
        Ok(plain.unwrap())
    } else {
        let prefix: String = raw.chars().take(253).collect();
        Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "\"{prefix}\" is not an address of a Databricks workspace. Enter the Server hostname from the connection details of your SQL warehouse. A connection through a proxy of your own works only in flows that run on your own agent."
            ),
        ))
    }
}

fn decode_ascii_percent(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                let code = (h << 4) | l;
                if code < 0x80 {
                    out.push(code as u8 as char);
                    i += 3;
                    continue;
                }
            }
        }
        let ch = path[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Port of `_host.ts::refusesPath`: rejects `/driver-proxy` and `/driver-proxy-api`
/// unless followed by `[\w-]` or `.\w`.
pub fn refuses_path(path: &str) -> Option<&'static str> {
    let decoded = decode_ascii_percent(path).to_ascii_lowercase();
    let bytes = decoded.as_bytes();
    const PATS: &[&[u8]] = &[b"driver-proxy-api", b"driver-proxy"];
    for i in 0..bytes.len() {
        let at_boundary = i == 0 || bytes[i - 1] == b'/' || bytes[i - 1] == b'\\';
        if !at_boundary {
            continue;
        }
        for pat in PATS {
            if bytes[i..].starts_with(pat) {
                let end = i + pat.len();
                let next = bytes.get(end).copied();
                let next2 = bytes.get(end + 1).copied();
                let is_word_or_dash =
                    next.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                let is_dot_word =
                    next == Some(b'.') && next2.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
                if !is_word_or_dash && !is_dot_word {
                    return Some(
                        "This path leads to a program on a cluster and not to the API of Databricks. It works only in flows that run on your own agent.",
                    );
                }
            }
        }
    }
    None
}

/// Extract Databricks SQL warehouse ID under Decision B2 (SQL warehouses only; clusters refused).
pub fn extract_warehouse_id(http_path: &str) -> Result<String, ConnectorError> {
    let trimmed = js_trim(http_path);
    let stripped = trimmed.strip_prefix('/').unwrap_or(trimmed);
    let Ok(u) = Url::parse(&format!("https://x/{stripped}")) else {
        return Err(not_warehouse_err(http_path));
    };
    if u.host_str() != Some("x") {
        return Err(not_warehouse_err(http_path));
    }
    let mut normalized = u.path().to_string();
    if let Some(q) = u.query() {
        normalized.push('?');
        normalized.push_str(q);
    }
    if let Some(f) = u.fragment() {
        normalized.push('#');
        normalized.push_str(f);
    }
    static RE_WH: OnceLock<Regex> = OnceLock::new();
    if let Some(caps) = RE_WH
        .get_or_init(|| {
            Regex::new(r"^/sql/1\.0/(?:warehouses|endpoints)/([A-Za-z0-9_-]+)/?(?:\?o=\d+)?$")
                .unwrap()
        })
        .captures(&normalized)
    {
        return Ok(caps[1].to_string());
    }
    static RE_CLUSTER: OnceLock<Regex> = OnceLock::new();
    if RE_CLUSTER
        .get_or_init(|| {
            Regex::new(r"^/sql/protocolv1/o/\d+/(?:[\w.-]|%20)+/?(?:\?o=\d+)?$").unwrap()
        })
        .is_match(&normalized)
    {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Databricks cluster HTTP paths (/sql/protocolv1/...) are not supported by the Statement Execution API. Use a SQL warehouse HTTP path such as /sql/1.0/warehouses/<id>.",
        ));
    }
    Err(not_warehouse_err(http_path))
}

fn not_warehouse_err(http_path: &str) -> ConnectorError {
    let prefix: String = http_path.chars().take(200).collect();
    ConnectorError::plain(
        "CONNECTOR_AUTH_FAILED",
        VENDOR,
        format!(
            "\"{prefix}\" is not the HTTP path of a SQL warehouse or cluster. Copy the HTTP path from the Connection details of your SQL warehouse, such as /sql/1.0/warehouses/abc123def456, or from Advanced options > JDBC/ODBC of your cluster."
        ),
    )
}

pub fn escape_sql_identifier(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

pub fn quote_sql_string(text: &str) -> String {
    let escaped = text.replace('\\', "\\\\").replace('\'', "\\'");
    format!("'{escaped}'")
}

pub fn escape_sql_value(v: &Value) -> Result<String, ConnectorError> {
    Ok(match v {
        Value::Null => "NULL".to_string(),
        Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                n.to_string()
            } else {
                match n.as_f64() {
                    Some(f) if f.is_finite() => crate::hash::format_js_number(f),
                    _ => "NULL".to_string(),
                }
            }
        }
        Value::String(s) => quote_sql_string(s),
        other => {
            let s = serde_json::to_string(other).map_err(|e| {
                ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, format!("Cannot serialize SQL parameter: {e}"))
            })?;
            quote_sql_string(&s)
        }
    })
}

pub fn substitute_sql_params(sql: &str, params: &[Value]) -> Result<String, ConnectorError> {
    let chars: Vec<char> = sql.chars().collect();
    let mut out = String::with_capacity(sql.len() + params.len() * 8);
    let mut i = 0usize;
    let mut param_idx = 0usize;

    while i < chars.len() {
        let c = chars[i];
        // Raw string literal: r'...', R'...', r"...", R"..."
        if (c == 'r' || c == 'R')
            && i + 1 < chars.len()
            && (chars[i + 1] == '\'' || chars[i + 1] == '"')
            && (i == 0 || (!chars[i - 1].is_alphanumeric() && chars[i - 1] != '_'))
        {
            let q = chars[i + 1];
            out.push(c);
            out.push(q);
            i += 2;
            while i < chars.len() {
                let ch = chars[i];
                out.push(ch);
                i += 1;
                if ch == q {
                    break;
                }
            }
            continue;
        }
        // Single- or double-quoted literal/identifier
        if c == '\'' || c == '"' {
            let q = c;
            out.push(c);
            i += 1;
            while i < chars.len() {
                let ch = chars[i];
                if ch == '\\' && i + 1 < chars.len() {
                    out.push(ch);
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if ch == q && i + 1 < chars.len() && chars[i + 1] == q {
                    out.push(ch);
                    out.push(q);
                    i += 2;
                    continue;
                }
                out.push(ch);
                i += 1;
                if ch == q {
                    break;
                }
            }
            continue;
        }
        // Backtick-quoted identifier
        if c == '`' {
            out.push(c);
            i += 1;
            while i < chars.len() {
                let ch = chars[i];
                if ch == '`' && i + 1 < chars.len() && chars[i + 1] == '`' {
                    out.push('`');
                    out.push('`');
                    i += 2;
                    continue;
                }
                out.push(ch);
                i += 1;
                if ch == '`' {
                    break;
                }
            }
            continue;
        }
        // Line comment `--`
        if c == '-' && i + 1 < chars.len() && chars[i + 1] == '-' {
            while i < chars.len() && chars[i] != '\n' {
                out.push(chars[i]);
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            out.push('/');
            out.push('*');
            i += 2;
            while i < chars.len() {
                out.push(chars[i]);
                if chars[i] == '*' && i + 1 < chars.len() && chars[i + 1] == '/' {
                    out.push('/');
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if c == '?' {
            if param_idx >= params.len() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!(
                        "substituteSqlParams: more placeholders than params — SQL has at least {} placeholder(s) but only {} param(s) were supplied",
                        param_idx + 1,
                        params.len()
                    ),
                ));
            }
            out.push_str(&escape_sql_value(&params[param_idx])?);
            param_idx += 1;
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }

    if param_idx != params.len() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "substituteSqlParams: param count mismatch — {} param(s) supplied but only {} placeholder(s) found in SQL",
                params.len(),
                param_idx
            ),
        ));
    }
    Ok(out)
}

fn is_auth_msg(lower: &str) -> bool {
    [
        "unauthorized",
        "forbidden",
        "authentication",
        "invalid token",
        "token expired",
        "access denied",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_transient_msg(lower: &str) -> bool {
    [
        "econnrefused",
        "etimedout",
        "enotfound",
        "econnreset",
        "socket",
        "fetch failed",
        "network",
        "timed out",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn classify_db_transport(err: &HttpGuardError, is_write: bool) -> ConnectorError {
    match err {
        HttpGuardError::BlockedHost | HttpGuardError::InsecureHttp | HttpGuardError::InvalidUrl(_) | HttpGuardError::InvalidHeader(_) => {
            ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, redact_databricks_secret(&err.to_string()))
        }
        HttpGuardError::ResponseTooLarge(cap) => ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Databricks response exceeded {cap} byte cap (128 MB limit). Lower maxRows or select fewer columns."),
        ),
        HttpGuardError::PreResponseTransport(_) => ConnectorError {
            code: "CONNECTOR_NETWORK_ERROR".to_string(),
            vendor: VENDOR.to_string(),
            message: redact_databricks_secret(&err.to_string()),
            retryable: true,
            repeat_unsafe: false,
            status: None,
            retry_after_ms: None,
            vendor_error: None,
        },
        HttpGuardError::Cancelled => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, "Databricks query cancelled"),
        _ => ConnectorError {
            code: "CONNECTOR_NETWORK_ERROR".to_string(),
            vendor: VENDOR.to_string(),
            message: redact_databricks_secret(&err.to_string()),
            retryable: !is_write,
            repeat_unsafe: is_write,
            status: None,
            retry_after_ms: None,
            vendor_error: None,
        },
    }
}

fn classify_db_http_error(ctx: &ConnectorContext<'_>, resp: &GuardedResponse, is_write: bool) -> ConnectorError {
    let body_text = String::from_utf8_lossy(&resp.body);
    let parsed: Option<Value> = serde_json::from_str(&body_text).ok();
    let err_code = parsed
        .as_ref()
        .and_then(|v| v.get("error_code").and_then(Value::as_str))
        .map(redact_databricks_secret);
    let raw_msg = parsed
        .as_ref()
        .and_then(|v| v.get("message").and_then(Value::as_str))
        .unwrap_or(if body_text.is_empty() { "Databricks request failed" } else { &body_text });
    let lower = raw_msg.to_ascii_lowercase();
    let retry_after_ms = if resp.status == 429 {
        let ra = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
            .map(|(_, v)| v.as_str());
        let now_ms = parse_clock_utc(&(ctx.clock)()).timestamp_millis();
        parse_retry_after_ms_at(ra, now_ms)
    } else {
        None
    };
    let (code, retryable, repeat_unsafe) = match resp.status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false, false),
        429 => ("CONNECTOR_RATE_LIMITED", true, false),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", !is_write, is_write),
        _ if is_auth_msg(&lower) => ("CONNECTOR_AUTH_FAILED", false, false),
        _ => ("CONNECTOR_API_ERROR", false, false),
    };
    ConnectorError {
        code: code.to_string(),
        vendor: VENDOR.to_string(),
        message: redact_databricks_secret(raw_msg),
        retryable,
        repeat_unsafe,
        status: Some(resp.status),
        retry_after_ms,
        vendor_error: err_code,
    }
}

fn classify_db_statement_error(err_obj: Option<&Value>, is_write: bool) -> ConnectorError {
    let raw_msg = err_obj
        .and_then(|v| v.get("message").and_then(Value::as_str))
        .unwrap_or("Databricks statement failed");
    let err_code = err_obj
        .and_then(|v| v.get("error_code").and_then(Value::as_str))
        .map(redact_databricks_secret);
    let lower = raw_msg.to_ascii_lowercase();
    let (code, retryable, repeat_unsafe) = if is_auth_msg(&lower) {
        ("CONNECTOR_AUTH_FAILED", false, false)
    } else if is_transient_msg(&lower) {
        ("CONNECTOR_NETWORK_ERROR", !is_write, is_write)
    } else {
        ("CONNECTOR_API_ERROR", false, false)
    };
    ConnectorError {
        code: code.to_string(),
        vendor: VENDOR.to_string(),
        message: redact_databricks_secret(raw_msg),
        retryable,
        repeat_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error: err_code,
    }
}

fn is_cancelled(ctx: &ConnectorContext<'_>) -> bool {
    ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow())
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let inputs = ctx.inputs;
        let raw_path = inputs.get("path").and_then(Value::as_str).unwrap_or("");
        let path = validate_passthrough_path(raw_path, VENDOR, None)?;
        if let Some(msg) = refuses_path(&path).filter(|_| !ctx.http_opts.on_customer_agent) {
            return Err(ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg));
        }
        let conn_id = inputs
            .get("connectorInstanceId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let conn = require_auth_type(VENDOR, ctx.connection, conn_id, &["DATABRICKS_PAT"])?;
        let host = workspace_host(cred_str(conn, "host"), ctx.http_opts.on_customer_agent)?;
        let token = cred_str(conn, "token");
        let base_url = format!("https://{host}");
        let auth_val = format!("Bearer {token}");

        let method = inputs
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .trim()
            .to_ascii_uppercase();
        let mut headers = HashMap::new();
        headers.insert("accept".to_string(), "application/json".to_string());
        if let Some(user_hdrs) = inputs.get("headers").and_then(Value::as_object) {
            for (k, v) in user_hdrs {
                if let Some(sv) = v.as_str() {
                    validate_user_header(VENDOR, k, sv)?;
                    let lk = k.to_ascii_lowercase();
                    if FORBIDDEN_USER_HEADERS.contains(&lk.as_str()) {
                        continue;
                    }
                    headers.insert(lk, sv.to_string());
                }
            }
        }
        let mut req_opts = ctx.http_opts.clone();
        req_opts.cancel_rx = ctx.cancel_rx.clone();
        headers.insert("authorization".to_string(), auth_val.clone());
        req_opts
            .credential_headers
            .insert("authorization".to_string(), auth_val);

        let body_bytes: Option<Bytes> = if matches!(method.as_str(), "GET" | "HEAD") {
            None
        } else {
            match inputs.get("body") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => {
                    headers
                        .entry("content-type".to_string())
                        .or_insert_with(|| "text/plain;charset=UTF-8".to_string());
                    Some(Bytes::from(s.clone().into_bytes()))
                }
                Some(other) => {
                    headers
                        .entry("content-type".to_string())
                        .or_insert_with(|| "application/json".to_string());
                    let ct = headers.get("content-type").map(String::as_str).unwrap_or("");
                    let media = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
                    if media == "application/x-www-form-urlencoded" {
                        Some(Bytes::from(encode_form_urlencoded_body(other).into_bytes()))
                    } else {
                        let encoded = serde_json::to_vec(other).map_err(|e| {
                            ConnectorError::plain(
                                "CONNECTOR_API_ERROR",
                                VENDOR,
                                format!("Could not encode request body as JSON ({e})."),
                            )
                        })?;
                        Some(Bytes::from(encoded))
                    }
                }
            }
        };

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
            .and_then(crate::connectors::groups::g2::common::js_whole_u64)
            .unwrap_or(DEFAULT_TIMEOUT_SECONDS)
            .clamp(1, 300);
        req_opts.timeout = Duration::from_secs(timeout_secs);
        req_opts.max_response_bytes = MAX_RESPONSE_BYTES;
        req_opts.same_origin_only = true;
        req_opts.redirect_check = (!ctx.http_opts.on_customer_agent).then(|| RedirectCheck::new(|path| refuses_path(path).map_or(Ok(()), |why| Err(why.to_string()))));

        let resp = guarded_fetch(&url, &method, headers, body_bytes, &req_opts, ctx.witness)
            .await
            .map_err(|e| classify_passthrough_transport(VENDOR, &method, &e))?;

        let raise_on_status = inputs
            .get("raiseOnStatus")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let body_text = String::from_utf8_lossy(&resp.body).to_string();
        if resp.status >= 400 && raise_on_status {
            let ra = resp.headers.get("retry-after").map(String::as_str);
            return Err(classify_passthrough_response(
                VENDOR,
                "Databricks API Request",
                &method,
                &path,
                resp.status,
                ra,
                &body_text,
                ctx.now_ms(),
            ));
        }
        let mut out_headers = Map::with_capacity(resp.headers.len());
        for (k, v) in &resp.headers {
            out_headers.insert(k.to_ascii_lowercase(), Value::String(v.clone()));
        }
        let ct = resp.headers.get("content-type").map(String::as_str);
        let parsed_body = parse_passthrough_body(&resp.body, ct);
        Ok(json!({
            "status": resp.status,
            "headers": Value::Object(out_headers),
            "body": parsed_body,
        }))
    })
}

async fn db_api_send(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method: &str,
    url: &str,
    body: Option<Bytes>,
    is_write: bool,
    remaining_bytes: usize,
    timeout_ms: u64,
) -> Result<GuardedResponse, ConnectorError> {
    let mut headers = HashMap::new();
    headers.insert("accept".to_string(), "application/json".to_string());
    let auth_val = format!("Bearer {token}");
    headers.insert("authorization".to_string(), auth_val.clone());
    if body.is_some() {
        headers.insert("content-type".to_string(), "application/json".to_string());
    }
    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_millis(timeout_ms);
    opts.max_redirects = 0;
    opts.same_origin_only = true;
    opts.max_response_bytes = remaining_bytes.max(1);
    opts.credential_headers
        .insert("authorization".to_string(), auth_val);
    opts.cancel_rx = ctx.cancel_rx.clone();

    guarded_fetch(url, method, headers, body, &opts, ctx.witness)
        .await
        .map_err(|e| classify_db_transport(&e, is_write))
}

async fn cancel_db_statement(ctx: &ConnectorContext<'_>, base_url: &str, token: &str, stmt_id: &str) {
    let url = format!("{base_url}/api/2.0/sql/statements/{stmt_id}/cancel");
    let mut headers = HashMap::new();
    headers.insert("accept".to_string(), "application/json".to_string());
    let auth_val = format!("Bearer {token}");
    headers.insert("authorization".to_string(), auth_val.clone());
    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_millis(CANCEL_TIMEOUT_MS);
    opts.max_redirects = 0;
    opts.same_origin_only = true;
    opts.credential_headers
        .insert("authorization".to_string(), auth_val);
    opts.cancel_rx = None;
    let _ = guarded_fetch(&url, "POST", headers, None, &opts, ctx.witness).await;
}

fn is_transient_transport_err(err: &HttpGuardError) -> bool {
    matches!(
        err,
        HttpGuardError::PreResponseTransport(_)
            | HttpGuardError::PostSendTransport(_)
            | HttpGuardError::Timeout(_)
    )
}

fn cancelled_db_err(is_write: bool) -> ConnectorError {
    ConnectorError {
        code: "CONNECTOR_API_ERROR".to_string(),
        vendor: VENDOR.to_string(),
        message: "Databricks statement cancelled".to_string(),
        retryable: false,
        repeat_unsafe: is_write,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn db_get_with_retries(
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    token: &str,
    url: &str,
    stmt_id: Option<&str>,
    is_write: bool,
    max_resp_bytes: usize,
    send_auth: bool,
) -> Result<GuardedResponse, ConnectorError> {
    let mut attempt = 1usize;
    let (last_status, last_ra, last_detail): (Option<u16>, Option<u64>, String) = loop {
        let mut headers = HashMap::new();
        let mut opts = ctx.http_opts.clone();
        opts.timeout = Duration::from_millis(REQUEST_TIMEOUT_MS);
        opts.max_redirects = 0;
        opts.max_response_bytes = max_resp_bytes.max(1);
        opts.cancel_rx = ctx.cancel_rx.clone();
        if send_auth {
            headers.insert("accept".to_string(), "application/json".to_string());
            let auth_val = format!("Bearer {token}");
            headers.insert("authorization".to_string(), auth_val.clone());
            opts.same_origin_only = true;
            opts.credential_headers
                .insert("authorization".to_string(), auth_val);
        } else {
            // CRITICAL B2 SECURITY INVARIANT: NEVER send the Databricks PAT or any
            // credential header to external pre-signed storage URLs!
            opts.same_origin_only = false;
            opts.credential_headers.clear();
        }

        match guarded_fetch(url, "GET", headers, None, &opts, ctx.witness).await {
            Ok(r) => {
                if matches!(r.status, 429 | 503) {
                    let ra_ms = parse_retry_after_ms_at(
                        aws_header(&r.headers, "retry-after"),
                        ctx.now_ms(),
                    );
                    if attempt < MAX_GET_ATTEMPTS {
                        let base_ms = (500u64 * (1u64 << (attempt - 1))).min(5_000);
                        let jitter_ms = ((retry_jitter_unit(ctx) * base_ms as f64).floor()) as u64;
                        let wait_ms = jitter_ms.max(ra_ms.unwrap_or(0)).min(20_000);
                        if sleep_retry_cancellable(ctx, wait_ms).await.is_err() {
                            if let Some(sid) = stmt_id {
                                cancel_db_statement(ctx, base_url, token, sid).await;
                            }
                            return Err(cancelled_db_err(is_write));
                        }
                        attempt += 1;
                        continue;
                    }
                    break (Some(r.status), ra_ms, format!("HTTP {}", r.status));
                }
                return Ok(r);
            }
            Err(HttpGuardError::Cancelled) => {
                if let Some(sid) = stmt_id {
                    cancel_db_statement(ctx, base_url, token, sid).await;
                }
                return Err(cancelled_db_err(is_write));
            }
            Err(e) if is_transient_transport_err(&e) => {
                let detail = redact_databricks_secret(&e.to_string());
                if attempt < MAX_GET_ATTEMPTS {
                    let base_ms = (500u64 * (1u64 << (attempt - 1))).min(5_000);
                    let jitter_ms = ((retry_jitter_unit(ctx) * base_ms as f64).floor()) as u64;
                    let wait_ms = jitter_ms.min(20_000);
                    if sleep_retry_cancellable(ctx, wait_ms).await.is_err() {
                        if let Some(sid) = stmt_id {
                            cancel_db_statement(ctx, base_url, token, sid).await;
                        }
                        return Err(cancelled_db_err(is_write));
                    }
                    attempt += 1;
                    continue;
                }
                break (None, None, detail);
            }
            Err(e) => return Err(classify_db_transport(&e, is_write)),
        }
    };

    if let Some(sid) = stmt_id {
        cancel_db_statement(ctx, base_url, token, sid).await;
    }
    if is_write {
        if let Some(ref scope) = ctx.http_opts.effect_scope {
            scope.note_write_applied();
        }
    }
    Err(ConnectorError {
        code: "CONNECTOR_NETWORK_ERROR".to_string(),
        vendor: VENDOR.to_string(),
        message: format!(
            "Lost connection to Databricks while reading statement results; cancel requested, but the statement may have been carried out: {last_detail}"
        ),
        retryable: !is_write,
        repeat_unsafe: is_write,
        status: last_status,
        retry_after_ms: last_ra,
        vendor_error: None,
    })
}

/// Match `runner/src/connectors/databricks/_shared.ts::readDecimal`:
/// exact if <= 15 significant digits (ignoring leading `-`, `0`, `.` and trailing `0`),
/// OR an integer with optional `.0*` within `±JS_MAX_SAFE_INT`.
fn is_exact_decimal(s: &str) -> bool {
    let mut rest = s.strip_prefix('-').unwrap_or(s);
    rest = rest.trim_start_matches(['0', '.']);
    let digits = rest.replace('.', "");
    if digits.bytes().all(|b| b.is_ascii_digit()) && digits.trim_end_matches('0').len() <= 15 {
        return true;
    }
    let unsigned = s.strip_prefix('-').unwrap_or(s);
    let (int_part, is_int_form) = match unsigned.split_once('.') {
        Some((i, f)) => (i, f.bytes().all(|b| b == b'0')),
        None => (unsigned, true),
    };
    if is_int_form && !int_part.is_empty() && int_part.bytes().all(|b| b.is_ascii_digit()) {
        let signed = if s.starts_with('-') {
            format!("-{int_part}")
        } else {
            int_part.to_string()
        };
        if let Ok(n) = signed.parse::<i64>() {
            return (-JS_MAX_SAFE_INT..=JS_MAX_SAFE_INT).contains(&n);
        }
    }
    false
}

fn normalize_bigints_in_json(root: &mut Value) {
    let mut stack = vec![root];
    while let Some(v) = stack.pop() {
        match v {
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    if !(-JS_MAX_SAFE_INT..=JS_MAX_SAFE_INT).contains(&i) {
                        *v = Value::String(i.to_string());
                    }
                } else if let Some(u) = n.as_u64() {
                    if u > JS_MAX_SAFE_INT as u64 {
                        *v = Value::String(u.to_string());
                    }
                }
            }
            Value::Array(arr) => {
                for el in arr {
                    stack.push(el);
                }
            }
            Value::Object(map) => {
                for val in map.values_mut() {
                    stack.push(val);
                }
            }
            _ => {}
        }
    }
}

pub fn convert_db_cell(type_name: &str, raw: &Value) -> Value {
    if raw.is_null() {
        return Value::Null;
    }
    let tn = type_name.to_ascii_uppercase();
    let base_tn = tn.split('(').next().unwrap_or(&tn);
    if !raw.is_string() {
        return match base_tn {
            "BIGINT" | "LONG" => {
                let mut v = raw.clone();
                normalize_bigints_in_json(&mut v);
                v
            }
            "ARRAY" | "MAP" | "STRUCT" => {
                let mut v = raw.clone();
                normalize_bigints_in_json(&mut v);
                v
            }
            "FLOAT" | "DOUBLE" => match raw.as_f64() {
                Some(f) if f.is_finite() => f64_to_json(f),
                Some(_) => Value::Null,
                None => raw.clone(),
            },
            _ => raw.clone(),
        };
    }
    let s = raw.as_str().unwrap();
    match base_tn {
        "BOOLEAN" => {
            if s.eq_ignore_ascii_case("true") {
                Value::Bool(true)
            } else if s.eq_ignore_ascii_case("false") {
                Value::Bool(false)
            } else {
                Value::String(s.to_string())
            }
        }
        "TINYINT" | "SMALLINT" | "INT" | "INTEGER" | "BYTE" | "SHORT" => s
            .parse::<i64>()
            .map(|n| Value::Number(n.into()))
            .unwrap_or_else(|_| Value::String(s.to_string())),
        "BIGINT" | "LONG" => match s.parse::<i64>() {
            Ok(n) if (-JS_MAX_SAFE_INT..=JS_MAX_SAFE_INT).contains(&n) => Value::Number(n.into()),
            _ => Value::String(s.to_string()),
        },
        "FLOAT" | "DOUBLE" => {
            let lower = s.to_ascii_lowercase();
            if matches!(lower.as_str(), "nan" | "inf" | "+inf" | "-inf" | "infinity" | "+infinity" | "-infinity") {
                Value::Null
            } else {
                match s.parse::<f64>() {
                    Ok(f) if f.is_finite() => f64_to_json(f),
                    Ok(_) => Value::Null,
                    Err(_) => Value::String(s.to_string()),
                }
            }
        }
        "DECIMAL" => {
            if is_exact_decimal(s) {
                if let Ok(f) = s.parse::<f64>() {
                    if f.is_finite() {
                        return f64_to_json(f);
                    }
                }
            }
            Value::String(s.to_string())
        }
        "BINARY" => match B64_STD.decode(s.as_bytes()) {
            Ok(bytes) => json!({ "type": "Buffer", "data": bytes }),
            Err(_) => Value::String(s.to_string()),
        },
        "ARRAY" | "MAP" | "STRUCT" => match crate::raw_json::parse_json_slice_js(s.as_bytes()) {
            Ok(mut v) => {
                normalize_bigints_in_json(&mut v);
                v
            }
            Err(_) => Value::String(s.to_string()),
        },
        _ => Value::String(s.to_string()),
    }
}

fn normalize_db_schema_type(raw: &str) -> &str {
    match raw.to_ascii_uppercase().as_str() {
        "BYTE" => "TINYINT",
        "SHORT" => "SMALLINT",
        "LONG" => "BIGINT",
        _ => raw,
    }
}

async fn execute_statement(
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    token: &str,
    warehouse_id: &str,
    sql: &str,
    is_write: bool,
    max_rows: Option<usize>,
    collect_rows: bool,
) -> Result<(Vec<Value>, Vec<Value>), ConnectorError> {
    let mut body = Map::new();
    body.insert("warehouse_id".to_string(), json!(warehouse_id));
    body.insert("statement".to_string(), json!(sql));
    body.insert("wait_timeout".to_string(), json!("10s"));
    body.insert("on_wait_timeout".to_string(), json!("CONTINUE"));
    body.insert("format".to_string(), json!("JSON_ARRAY"));
    if collect_rows {
        body.insert("disposition".to_string(), json!("EXTERNAL_LINKS"));
        body.insert("row_limit".to_string(), json!(max_rows.unwrap_or(1000)));
        body.insert("byte_limit".to_string(), json!(MAX_BYTES));
    } else {
        body.insert("disposition".to_string(), json!("INLINE"));
    }

    let mut total_bytes = 0usize;
    let raw_body = Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap_or_default());
    let submit_url = format!("{base_url}/api/2.0/sql/statements");
    let mut resp = db_api_send(ctx, token, "POST", &submit_url, Some(raw_body), is_write, MAX_BYTES, REQUEST_TIMEOUT_MS).await?;
    let mut resp_bytes_len = resp.body.len();
    if resp.status >= 400 {
        return Err(classify_db_http_error(ctx, &resp, is_write));
    }
    let mut doc: Value = serde_json::from_slice(&resp.body)
        .map_err(|_| unreadable_g16(VENDOR, NAME, is_write, resp.body.is_empty()))?;
    let stmt_id = doc
        .get("statement_id")
        .and_then(Value::as_str)
        .map(str::to_string);

    let mut polls = 0usize;
    loop {
        let state = doc
            .get("status")
            .and_then(|s| s.get("state"))
            .and_then(Value::as_str)
            .ok_or_else(|| unreadable_g16(VENDOR, NAME, is_write, false))?;
        match state {
            "PENDING" | "RUNNING" => {
                let Some(ref sid) = stmt_id else {
                    return Err(unreadable_g16(VENDOR, NAME, is_write, false));
                };
                if is_cancelled(ctx) {
                    cancel_db_statement(ctx, base_url, token, sid).await;
                    return Err(cancelled_db_err(is_write));
                }
                let ms = (200u64 * (1u64 << polls.min(3))).min(1_000);
                if sleep_retry_cancellable(ctx, ms).await.is_err() {
                    cancel_db_statement(ctx, base_url, token, sid).await;
                    return Err(cancelled_db_err(is_write));
                }
                polls += 1;
                let poll_url = format!("{base_url}/api/2.0/sql/statements/{sid}");
                // Do not charge PENDING/RUNNING poll envelopes against result MAX_BYTES.
                resp = db_get_with_retries(
                    ctx,
                    base_url,
                    token,
                    &poll_url,
                    Some(sid),
                    is_write,
                    MAX_BYTES,
                    true,
                )
                .await?;
                resp_bytes_len = resp.body.len();
                if resp.status >= 400 {
                    return Err(classify_db_http_error(ctx, &resp, is_write));
                }
                doc = serde_json::from_slice(&resp.body)
                    .map_err(|_| unreadable_g16(VENDOR, NAME, is_write, resp.body.is_empty()))?;
            }
            "SUCCEEDED" => {
                total_bytes = total_bytes.saturating_add(resp_bytes_len);
                break;
            }
            "FAILED" => {
                return Err(classify_db_statement_error(
                    doc.get("status").and_then(|s| s.get("error")),
                    is_write,
                ));
            }
            "CANCELED" => {
                return Err(ConnectorError {
                    code: "CONNECTOR_API_ERROR".to_string(),
                    vendor: VENDOR.to_string(),
                    message: "Databricks statement was canceled".to_string(),
                    retryable: false,
                    repeat_unsafe: is_write,
                    status: None,
                    retry_after_ms: None,
                    vendor_error: None,
                });
            }
            "CLOSED" => {
                return Err(ConnectorError {
                    code: "CONNECTOR_API_ERROR".to_string(),
                    vendor: VENDOR.to_string(),
                    message: "Databricks statement was closed".to_string(),
                    retryable: false,
                    repeat_unsafe: is_write,
                    status: None,
                    retry_after_ms: None,
                    vendor_error: None,
                });
            }
            _ => return Err(unreadable_g16(VENDOR, NAME, is_write, false)),
        }
    }

    if !collect_rows {
        return Ok((Vec::new(), Vec::new()));
    }

    let mut cols: Vec<Value> = doc
        .get("manifest")
        .and_then(|m| m.get("schema"))
        .and_then(|s| s.get("columns"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    cols.sort_by_key(|c| c.get("position").and_then(Value::as_u64).unwrap_or(0));
    for c in &cols {
        if c.get("name").and_then(Value::as_str) == Some("__proto__") {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Column named \"__proto__\" is not allowed. Alias it with AS in your SQL query.",
            ));
        }
    }
    let schema_out: Vec<Value> = cols
        .iter()
        .map(|c| {
            let raw_type = c.get("type_name").and_then(Value::as_str).unwrap_or("UNKNOWN");
            json!({
                "name": c.get("name").and_then(Value::as_str).unwrap_or(""),
                "type": normalize_db_schema_type(raw_type),
            })
        })
        .collect();
    let row_limit = max_rows.unwrap_or(1000);
    let mut rows_out: Vec<Value> = Vec::new();
    let mut value_count = 0usize;

    let push_array_rows = |arr: &[Value],
                           rows_out: &mut Vec<Value>,
                           value_count: &mut usize|
     -> Result<(), ConnectorError> {
        for r in arr {
            if rows_out.len() >= row_limit {
                break;
            }
            *value_count = value_count.saturating_add(cols.len());
            if *value_count > MAX_VALUES {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "The result of Databricks has more than 10,100,000 values (rows times columns). Ask for fewer rows or columns.",
                ));
            }
            let mut obj = Map::new();
            if let Some(cells) = r.as_array() {
                for (col, cell) in cols.iter().zip(cells.iter()) {
                    let name = col.get("name").and_then(Value::as_str).unwrap_or("");
                    let tn = col.get("type_name").and_then(Value::as_str).unwrap_or("STRING");
                    obj.insert(name.to_string(), convert_db_cell(tn, cell));
                }
            }
            rows_out.push(Value::Object(obj));
        }
        Ok(())
    };

    let mut cur_result = doc.get("result").cloned();
    let mut seen_chunks = std::collections::HashSet::new();
    seen_chunks.insert(0u64);
    let mut chunks_fetched = 0usize;
    loop {
        let Some(res_obj) = cur_result.take() else {
            break;
        };
        if let Some(ci) = res_obj.get("chunk_index").and_then(Value::as_u64) {
            seen_chunks.insert(ci);
        }
        let mut next_idx: Option<u64> = None;
        if let Some(data_arr) = res_obj.get("data_array").and_then(Value::as_array) {
            chunks_fetched = chunks_fetched.saturating_add(1);
            push_array_rows(data_arr, &mut rows_out, &mut value_count)?;
        } else if let Some(links) = res_obj.get("external_links").and_then(Value::as_array) {
            next_idx = links
                .iter()
                .rev()
                .find_map(|e| e.get("next_chunk_index").and_then(Value::as_u64));
            for link_entry in links {
                if let Some(ci) = link_entry.get("chunk_index").and_then(Value::as_u64) {
                    seen_chunks.insert(ci);
                }
                if rows_out.len() >= row_limit {
                    break;
                }
                if is_cancelled(ctx) {
                    if let Some(ref sid) = stmt_id {
                        cancel_db_statement(ctx, base_url, token, sid).await;
                    }
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        "Databricks statement cancelled",
                    ));
                }
                let Some(ext_url) = link_entry.get("external_link").and_then(Value::as_str) else {
                    return Err(unreadable_g16(VENDOR, NAME, false, false));
                };
                if total_bytes >= MAX_BYTES {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        "Databricks response exceeded 128 MB cap. Lower maxRows or select fewer columns.",
                    ));
                }
                let ext_resp = db_get_with_retries(
                    ctx,
                    base_url,
                    token,
                    ext_url,
                    stmt_id.as_deref(),
                    false,
                    MAX_BYTES.saturating_sub(total_bytes),
                    false,
                )
                .await?;
                total_bytes = total_bytes.saturating_add(ext_resp.body.len());
                if ext_resp.status >= 400 {
                    return Err(classify_db_http_error(ctx, &ext_resp, false));
                }
                let chunk_rows: Vec<Value> = serde_json::from_slice(&ext_resp.body)
                    .map_err(|_| unreadable_g16(VENDOR, NAME, false, ext_resp.body.is_empty()))?;
                chunks_fetched = chunks_fetched.saturating_add(1);
                push_array_rows(&chunk_rows, &mut rows_out, &mut value_count)?;
            }
        }
        if rows_out.len() >= row_limit {
            break;
        }
        let next_idx = next_idx.or_else(|| res_obj.get("next_chunk_index").and_then(Value::as_u64));
        if let (Some(idx), Some(sid)) = (next_idx, &stmt_id) {
            if !seen_chunks.insert(idx) {
                return Err(unreadable_g16(VENDOR, NAME, false, false));
            }
            let rem = MAX_BYTES.saturating_sub(total_bytes);
            let chunk_url = format!("{base_url}/api/2.0/sql/statements/{sid}/result/chunks/{idx}");
            let cresp = db_get_with_retries(
                ctx,
                base_url,
                token,
                &chunk_url,
                Some(sid),
                false,
                rem,
                true,
            )
            .await?;
            total_bytes = total_bytes.saturating_add(cresp.body.len());
            if cresp.status >= 400 {
                return Err(classify_db_http_error(ctx, &cresp, false));
            }
            let cval: Value = serde_json::from_slice(&cresp.body)
                .map_err(|_| unreadable_g16(VENDOR, NAME, false, cresp.body.is_empty()))?;
            cur_result = Some(cval);
        }
    }

    if let Some(manifest) = doc.get("manifest") {
        let manifest_truncated = manifest
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if manifest_truncated && rows_out.len() < row_limit {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Databricks result was truncated by the server before reaching maxRows",
            ));
        }
        let manifest_total_rows = manifest.get("total_row_count").and_then(Value::as_u64);
        if let Some(total) = manifest_total_rows {
            let expected = (total as usize).min(row_limit);
            if rows_out.len() < expected {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!(
                        "Databricks result was cut short: manifest reported {total} rows (expected {expected}), got {}",
                        rows_out.len()
                    ),
                ));
            }
        } else if let Some(tc) = manifest.get("total_chunk_count").and_then(Value::as_u64) {
            if tc > 0 && (chunks_fetched as u64) < tc && rows_out.len() < row_limit {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!(
                        "Databricks result was cut short: manifest reported {tc} chunks, fetched {chunks_fetched}"
                    ),
                ));
            }
        }
    }

    Ok((rows_out, schema_out))
}

/// Connection check: a statement that reads no table.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let conn = require_auth_type(VENDOR, ctx.connection, "", &["DATABRICKS_PAT"])?;
    let host = workspace_host(cred_str(conn, "host"), ctx.http_opts.on_customer_agent)?;
    let warehouse_id = extract_warehouse_id(cred_str(conn, "httpPath"))?;
    execute_statement(ctx, &format!("https://{host}"), cred_str(conn, "token"), &warehouse_id, "SELECT 1", false, Some(1), true).await.map(|_| ())
}

fn run_query<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let raw_sql = req_str_input(ctx, "query");
        let params = ctx.inputs.get("params").and_then(Value::as_array);
        let final_sql = match params {
            Some(p) if !p.is_empty() => substitute_sql_params(raw_sql, p)?,
            _ => raw_sql.to_string(),
        };
        let max_rows = ctx
            .inputs
            .get("maxRows")
            .and_then(crate::connectors::groups::g2::common::js_whole_u64)
            .unwrap_or(1000) as usize;
        let conn_id = ctx
            .inputs
            .get("connectorInstanceId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let conn = require_auth_type(VENDOR, ctx.connection, conn_id, &["DATABRICKS_PAT"])?;
        let host = workspace_host(cred_str(conn, "host"), ctx.http_opts.on_customer_agent)?;
        let warehouse_id = extract_warehouse_id(cred_str(conn, "httpPath"))?;
        let token = cred_str(conn, "token");
        let base_url = format!("https://{host}");
        let is_write = repeat_safety_of_sql(raw_sql) != RepeatSafety::ReadOnly;
        let (rows, schema) = execute_statement(
            ctx,
            &base_url,
            token,
            &warehouse_id,
            &final_sql,
            is_write,
            Some(max_rows),
            true,
        )
        .await?;
        Ok(json!({ "rows": rows, "schema": schema }))
    })
}

fn run_insert_rows<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let catalog = req_str_input(ctx, "catalog");
        let schema = req_str_input(ctx, "schema");
        let table = req_str_input(ctx, "table");
        let rows = ctx
            .inputs
            .get("rows")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let conn_id = ctx
            .inputs
            .get("connectorInstanceId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let conn = require_auth_type(VENDOR, ctx.connection, conn_id, &["DATABRICKS_PAT"])?;
        let host = workspace_host(cred_str(conn, "host"), ctx.http_opts.on_customer_agent)?;
        let warehouse_id = extract_warehouse_id(cred_str(conn, "httpPath"))?;
        let token = cred_str(conn, "token");
        let base_url = format!("https://{host}");

        let mut cols: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for r in &rows {
            if let Some(obj) = r.as_object() {
                for k in obj.keys() {
                    if seen.insert(k.clone()) {
                        cols.push(k.clone());
                    }
                }
            }
        }
        if cols.is_empty() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot insert rows with no columns",
            ));
        }
        let qualified = format!(
            "{}.{}.{}",
            escape_sql_identifier(catalog),
            escape_sql_identifier(schema),
            escape_sql_identifier(table)
        );
        let col_list = cols
            .iter()
            .map(|c| escape_sql_identifier(c))
            .collect::<Vec<_>>()
            .join(", ");
        let mut tuples = Vec::with_capacity(rows.len());
        for r in &rows {
            let mut vals = Vec::with_capacity(cols.len());
            for c in &cols {
                let v = match r.get(c) {
                    Some(val) => escape_sql_value(val)?,
                    None => "NULL".to_string(),
                };
                vals.push(v);
            }
            tuples.push(format!("({})", vals.join(", ")));
        }
        let sql = format!("INSERT INTO {qualified} ({col_list}) VALUES {}", tuples.join(", "));
        execute_statement(ctx, &base_url, token, &warehouse_id, &sql, true, None, false).await?;
        Ok(json!({ "insertedCount": rows.len() as i64 }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("databricks.databricks_api_request", 3, run_api_request),
        ConnectorStepEntry {
            component_id: "databricks.databricks-query",
            version: 7,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(db_query_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(run_query),
        },
        ConnectorStepEntry {
            component_id: "databricks.databricks-insert-rows",
            version: 5,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Unsafe),
            event_filter: None,
            runner: ConnectorRunner::Native(run_insert_rows),
        },
    ]
}
