//! Shared AWS SigV4 transport, error classification, `readableAnswers`, XML,
//! CRC32, redaction, and idempotency helpers for Group G14.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::aws_sigv4::{self, SigV4Request};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorError};
use crate::connectors::rate_limit_wait::{retry_jitter_unit, sleep_retry_cancellable};
use crate::connectors::registry::ConnectorContext;
use crate::http_guard::{guarded_fetch, GuardedResponse, HttpGuardError};
use crate::input_schema::js_trim;
use crate::runtime_services::ResolvedConnectorCreds;

pub const AWS_TIMEOUT_MS: u64 = 30_000;
pub const S3_TIMEOUT_MS: u64 = 120_000;
pub const AWS_DEFAULT_RETRY_DELAY_BASE_MS: u64 = 100;
pub const AWS_THROTTLING_RETRY_DELAY_BASE_MS: u64 = 500;
pub const AWS_MAX_RETRY_DELAY_MS: u64 = 20_000;
pub const XML_PARSE_ERR_MSG: &str = "@aws-sdk XML parse error: unexpected content.\n  Deserialization error: to see the raw response, inspect the hidden field {error}.$response on this object.";

/// Exact port of `THROTTLING_ERROR_CODES` from `@smithy/core/dist-cjs/submodules/retry/index.js`.
pub const SMITHY_THROTTLING_ERROR_CODES: &[&str] = &[
    "BandwidthLimitExceeded",
    "EC2ThrottledException",
    "LimitExceededException",
    "PriorRequestNotComplete",
    "ProvisionedThroughputExceededException",
    "RequestLimitExceeded",
    "RequestThrottled",
    "RequestThrottledException",
    "SlowDown",
    "ThrottledException",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "TransactionInProgressException",
];

/// Exact port of `TRANSIENT_ERROR_CODES` from `@smithy/core/dist-cjs/submodules/retry/index.js`.
pub const SMITHY_TRANSIENT_ERROR_CODES: &[&str] = &[
    "TimeoutError",
    "RequestTimeout",
    "RequestTimeoutException",
];

/// Exact port of `TRANSIENT_ERROR_STATUS_CODES` from `@smithy/core/dist-cjs/submodules/retry/index.js`.
pub const SMITHY_TRANSIENT_STATUS_CODES: &[u16] = &[500, 502, 503, 504];

pub fn aws_creds<'a>(
    ctx: &'a ConnectorContext<'a>,
    expected_auth_type: &str,
) -> Result<&'a ResolvedConnectorCreds, ConnectorError> {
    let conn = ctx.connection.ok_or_else(|| {
        let id = ctx
            .raw_inputs
            .get("connectorInstanceId")
            .and_then(Value::as_str)
            .unwrap_or("");
        ConnectorError::plain(
            "",
            "connector",
            format!("Connector instance not found: {id}"),
        )
    })?;
    if conn.auth_type != expected_auth_type {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            "connector",
            format!(
                "Expected authType {expected_auth_type}, but connector instance resolved to {}",
                conn.auth_type
            ),
        ));
    }
    Ok(conn)
}

pub fn cred_str<'a>(conn: &'a ResolvedConnectorCreds, key: &str) -> &'a str {
    conn.creds
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
}

pub fn cred_opt_str<'a>(conn: &'a ResolvedConnectorCreds, key: &str) -> Option<&'a str> {
    conn.creds
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Exact port of `runner/src/connectors/_awsRedact.ts::redactAwsKey` (plus delegates
/// credential-pattern redaction to `crate::aws_sigv4::redact_aws_secrets` where appropriate).
pub fn redact_aws_key(input: &str) -> String {
    static RE_AKIA: OnceLock<Regex> = OnceLock::new();
    static RE_ENV_SECRET: OnceLock<Regex> = OnceLock::new();
    static RE_FIELD_SECRET: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_AKIA
        .get_or_init(|| Regex::new(r"AKIA[A-Z0-9]{16}").unwrap())
        .replace_all(input, "[REDACTED_KEY_ID]");
    let s2 = RE_ENV_SECRET
        .get_or_init(|| Regex::new(r"(?i)AWS_SECRET_ACCESS_KEY\s*=\s*\S+").unwrap())
        .replace_all(&s1, "AWS_SECRET_ACCESS_KEY=[REDACTED]");
    RE_FIELD_SECRET
        .get_or_init(|| Regex::new(r#"secretAccessKey['":\s]+[A-Za-z0-9/+=]{20,}"#).unwrap())
        .replace_all(&s2, "secretAccessKey=[REDACTED]")
        .into_owned()
}

pub fn redact_redshift_token(input: &str) -> String {
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    let s = redact_aws_key(input);
    RE_AUTH
        .get_or_init(|| Regex::new(r"Authorization:\s*AWS4-HMAC-SHA256\s+Credential=\S+").unwrap())
        .replace_all(&s, "Authorization: [REDACTED]")
        .into_owned()
}

pub fn redact_sns_credentials(input: &str) -> String {
    static RE_AKIA: OnceLock<Regex> = OnceLock::new();
    static RE_SECRET: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_AKIA
        .get_or_init(|| Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap())
        .replace_all(input, "[redacted-aws-access-key]");
    RE_SECRET
        .get_or_init(|| Regex::new(r"\b[A-Za-z0-9/+=]{40}\b").unwrap())
        .replace_all(&s1, "[redacted-aws-secret]")
        .into_owned()
}

/// Exact port of `unreadableAnswer` for AWS connectors (`runner/src/shared/unreadableAnswer.ts`).
pub fn unreadable_aws(vendor: &str, display_name: &str, writes: bool, empty: bool) -> ConnectorError {
    if writes {
        let mut e = ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!(
                "The answer of {display_name} could not be read, so the request may have been carried out. Look in {display_name} before you run the step again."
            ),
        );
        e.repeat_unsafe = true;
        return e;
    }
    if empty {
        let mut e = ConnectorError::plain(
            "CONNECTOR_NETWORK_ERROR",
            vendor,
            format!("The answer of {display_name} could not be read: it is empty."),
        );
        e.retryable = true;
        return e;
    }
    ConnectorError::plain(
        "CONNECTOR_API_ERROR",
        vendor,
        format!(
            "The answer of {display_name} could not be read: it is not what {display_name} documents. Something between the runner and {display_name} may have answered instead."
        ),
    )
}

pub fn strip_bom_trim_start(text: &str) -> &str {
    let s = text.strip_prefix('\u{feff}').unwrap_or(text);
    js_trim(s)
}

/// Matches `readableAnswersRaw` for `body: 'json'`.
pub fn check_json_answer(
    vendor: &str,
    display_name: &str,
    writes: bool,
    status: u16,
    text: &str,
) -> Result<(), ConnectorError> {
    if !(200..300).contains(&status) {
        return Ok(());
    }
    let start = strip_bom_trim_start(text);
    if start.starts_with('{') {
        Ok(())
    } else {
        Err(unreadable_aws(vendor, display_name, writes, start.is_empty()))
    }
}

/// Matches `readableAnswersRaw` for `body: 'xml'`:
/// `/^(?:(?:<\?[^>]*>|<!--(?:(?!-->).)*-->)\s*)*<(?:\w+:)?\w*(?:Response|Result|Error)[\s/>]/s`.
pub fn check_xml_answer(
    vendor: &str,
    display_name: &str,
    writes: bool,
    status: u16,
    text: &str,
) -> Result<(), ConnectorError> {
    if !(200..300).contains(&status) {
        return Ok(());
    }
    let start = strip_bom_trim_start(text);
    let mut rest = start;
    loop {
        if let Some(after_pi) = rest.strip_prefix("<?") {
            let Some(end) = after_pi.find('>') else {
                break;
            };
            rest = js_trim(&after_pi[end + 1..]);
        } else if let Some(after_cm) = rest.strip_prefix("<!--") {
            let Some(end) = after_cm.find("-->") else {
                break;
            };
            rest = js_trim(&after_cm[end + 3..]);
        } else {
            break;
        }
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let ok = RE
        .get_or_init(|| Regex::new(r"^<(?:\w+:)?\w*(?:Response|Result|Error)[\s/>]").unwrap())
        .is_match(rest);
    if ok {
        Ok(())
    } else {
        Err(unreadable_aws(vendor, display_name, writes, start.is_empty()))
    }
}

pub fn aws_has_field(obj: &Value, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

pub fn check_has_fields(
    vendor: &str,
    display_name: &str,
    writes: bool,
    obj: &Value,
    fields: &[&str],
) -> Result<(), ConnectorError> {
    for &f in fields {
        if !aws_has_field(obj, f) {
            return Err(unreadable_aws(vendor, display_name, writes, false));
        }
    }
    Ok(())
}

pub fn js_nullish_or(val: Option<&Value>, default: Value) -> Value {
    match val {
        None | Some(Value::Null) => default,
        Some(v) => v.clone(),
    }
}

pub fn aws_list_in(
    vendor: &str,
    display_name: &str,
    value: Option<&Value>,
) -> Result<Vec<Value>, ConnectorError> {
    match value {
        Some(Value::Array(arr)) => Ok(arr.clone()),
        _ => Err(unreadable_aws(vendor, display_name, false, false)),
    }
}

/// Exact port of `idempotencyKeyBase32Hex(key, len)` from `runner/src/connectors/_idempotency.ts`.
pub fn idempotency_key_base32_hex(input: &str, len: usize) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(len);
    for &b in digest.iter().take(len) {
        out.push(ALPHABET[(b & 0x1f) as usize] as char);
    }
    out
}

pub fn run_idempotency_key(ctx: &ConnectorContext<'_>) -> String {
    crate::connectors::idempotency::run_idempotency_key(&ctx.idempotency_context())
}

/// Standard IEEE CRC32 checksum encoded as base64 (for S3 `x-amz-checksum-crc32`).
pub fn crc32_base64(data: &[u8]) -> String {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc = !crc;
    B64_STD.encode(crc.to_be_bytes())
}

/// Extract normalized AWS error name from headers (`x-amzn-errortype` / `x-amz-errortype`),
/// XML `<Code>` (S3/SNS), or JSON `__type` / `code` / `Code` (DynamoDB/Comprehend/Kinesis/Redshift/SQS/Lambda).
pub fn extract_aws_error_name(headers: &HashMap<String, String>, body: &str) -> String {
    let header_type = headers
        .iter()
        .find(|(k, _)| {
            k.eq_ignore_ascii_case("x-amzn-errortype") || k.eq_ignore_ascii_case("x-amz-errortype")
        })
        .map(|(_, v)| v.as_str());
    if let Some(raw) = header_type {
        let name = raw
            .split('#')
            .next_back()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim();
        if !name.is_empty() {
            return name.to_string();
        }
    }
    if is_xml_body(body) {
        return xml_tag_text(body, "Code").unwrap_or_default();
    }
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let raw_type = parsed
        .as_ref()
        .and_then(|v| {
            v.get("__type")
                .or_else(|| v.get("code"))
                .or_else(|| v.get("Code"))
                .and_then(Value::as_str)
        })
        .unwrap_or("");
    raw_type
        .split('#')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

/// Port of `parseRetryAfterHeader` from `@smithy/core/dist-cjs/submodules/retry/index.js`.
/// Supports `retry-after` (seconds, RFC 7231 GMT date, or `" GMT, <secs>"`) and `x-amz-retry-after` (ms).
pub fn parse_aws_retry_after_ms(headers: &HashMap<String, String>, now_ms: i64) -> Option<u64> {
    if let Some(raw) = aws_header(headers, "retry-after") {
        let s = raw.trim();
        if let Some(idx) = s.find(" GMT, ") {
            let tail = s[idx + 6..].trim();
            if let Ok(secs) = tail.parse::<f64>() {
                if secs.is_finite() && secs >= 0.0 {
                    return Some((secs * 1000.0).ceil() as u64);
                }
            }
        }
        if let Some(ms) = parse_retry_after_ms_at(Some(s), now_ms) {
            return Some(ms);
        }
    }
    if let Some(raw_ms) = aws_header(headers, "x-amz-retry-after") {
        if let Ok(ms) = raw_ms.trim().parse::<f64>() {
            if ms.is_finite() && ms >= 0.0 {
                return Some(ms.ceil() as u64);
            }
        }
    }
    None
}

/// Port of `DefaultRetryBackoffStrategy` + `retryAfterHint` clamping from
/// `@smithy/core/dist-cjs/submodules/retry/index.js`.
pub fn aws_compute_retry_delay_ms(
    ctx: &ConnectorContext<'_>,
    is_throttling: bool,
    completed_attempts: usize,
    headers: Option<&HashMap<String, String>>,
) -> u64 {
    let base = if is_throttling {
        AWS_THROTTLING_RETRY_DELAY_BASE_MS
    } else {
        AWS_DEFAULT_RETRY_DELAY_BASE_MS
    };
    throttled_delay_ms(base, completed_attempts, retry_jitter_unit(ctx), headers.and_then(|headers| parse_aws_retry_after_ms(headers, ctx.now_ms())))
}

/// AWS refused the request for now, and did nothing.
pub fn is_throttled(answer: &crate::http_guard::GuardedResponse) -> bool {
    answer.status == 429
        || answer.status >= 300 && SMITHY_THROTTLING_ERROR_CODES.contains(&extract_aws_error_name(&answer.headers, &String::from_utf8_lossy(&answer.body)).as_str())
}

/// Attempts of the AWS SDK, the first included.
pub const AWS_MAX_ATTEMPTS: usize = 3;

/// The wait of the AWS SDK after attempt number `attempt` was throttled, for steps that are no connectors.
pub fn throttle_wait_ms(attempt: usize, headers: &HashMap<String, String>) -> u64 {
    throttled_delay_ms(AWS_THROTTLING_RETRY_DELAY_BASE_MS, attempt - 1, crate::connectors::rate_limit_wait::random_unit(), parse_aws_retry_after_ms(headers, chrono::Utc::now().timestamp_millis()))
}

fn throttled_delay_ms(base: u64, completed_attempts: usize, jitter: f64, hint_ms: Option<u64>) -> u64 {
    let exp_cap = base.saturating_mul(1u64 << completed_attempts.min(16)).min(AWS_MAX_RETRY_DELAY_MS);
    let own = (jitter * exp_cap as f64).floor() as u64;
    hint_ms.map_or(own, |hint| own.max(hint.min(own.saturating_add(5_000))).min(AWS_MAX_RETRY_DELAY_MS))
}

/// Execute a SigV4-signed AWS request with retries matching `@smithy/core`:
/// - Throttling (HTTP 429 OR `SMITHY_THROTTLING_ERROR_CODES` in header/XML/JSON, including status 400)
///   up to `max_attempts_throttle`.
/// - Transient/5xx (HTTP 5xx OR `SMITHY_TRANSIENT_ERROR_CODES` OR retryable transport error)
///   up to `max_attempts_5xx` (never when `max_attempts_5xx <= 1`, i.e. `retryOnlyWhenThrottled`).
/// - Exponential jittered backoff + `Retry-After` / `x-amz-retry-after`, aborting immediately on `cancel_rx`.
#[allow(clippy::too_many_arguments)]
pub async fn send_aws_signed(
    ctx: &ConnectorContext<'_>,
    url: &str,
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    region: &str,
    service: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Bytes,
    timeout_ms: u64,
    max_attempts_throttle: usize,
    max_attempts_5xx: usize,
    include_payload_hash_hdr: bool,
) -> Result<GuardedResponse, HttpGuardError> {
    // As the SDK: a region is one part of a host name. Anything else would lead to another host.
    if region.is_empty() || region.len() > 63 || region.starts_with('-') || region.ends_with('-') || !region.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(HttpGuardError::InvalidUrl(format!("Region not accepted: region=\"{region}\" is not a valid hostname component.")));
    }
    let parsed = url::Url::parse(url).map_err(|e| HttpGuardError::InvalidUrl(e.to_string()))?;
    let host = match parsed.port() {
        Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
        None => parsed.host_str().unwrap_or("").to_string(),
    };
    let payload_hash = aws_sigv4::sha256_hex(&body);
    let max_total = max_attempts_throttle.max(max_attempts_5xx).max(1);

    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_millis(timeout_ms);
    // As in the SDK, a redirect is an error that names itself, and an object stays packed as it was stored.
    opts.max_redirects = 0;
    opts.return_redirect_response = true;
    opts.packing = crate::http_guard::Packing::Keep;
    opts.cancel_rx = ctx.cancel_rx.clone();

    let mut attempt = 1usize;
    loop {
        let amz_date = aws_sigv4::amz_date_from_iso(&(ctx.clock)());
        let mut hdr_pairs: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 3);
        hdr_pairs.extend_from_slice(extra_headers);
        let max_hdr = format!("attempt={attempt}; max={max_total}");
        hdr_pairs.push(("amz-sdk-request", &max_hdr));
        if include_payload_hash_hdr {
            hdr_pairs.push(("x-amz-content-sha256", &payload_hash));
        }

        let headers = aws_sigv4::sign_sigv4(&SigV4Request {
            method,
            canonical_uri,
            canonical_query,
            host: &host,
            region,
            service,
            access_key_id,
            secret_access_key,
            session_token,
            amz_date: &amz_date,
            payload_hash: &payload_hash,
            extra_headers: &hdr_pairs,
        });
        let req_body = if body.is_empty() {
            None
        } else {
            Some(body.clone())
        };
        let resp = match guarded_fetch(url, method, headers, req_body, &opts, ctx.witness).await {
            Ok(r) => r,
            Err(err) => {
                let is_retryable_transport = matches!(
                    err,
                    HttpGuardError::PreResponseTransport(_)
                        | HttpGuardError::PostSendTransport(_)
                        | HttpGuardError::Timeout(_)
                );
                if is_retryable_transport && attempt < max_attempts_5xx {
                    let delay = aws_compute_retry_delay_ms(ctx, false, attempt - 1, None);
                    sleep_retry_cancellable(ctx, delay).await?;
                    attempt += 1;
                    continue;
                }
                return Err(err);
            }
        };
        if resp.status >= 300 {
            let body_text = String::from_utf8_lossy(&resp.body);
            let err_name = extract_aws_error_name(&resp.headers, &body_text);
            let is_throttling = is_throttled(&resp);
            let is_transient_or_server = SMITHY_TRANSIENT_STATUS_CODES.contains(&resp.status)
                || resp.status >= 500
                || SMITHY_TRANSIENT_ERROR_CODES.contains(&err_name.as_str());
            if is_throttling && attempt < max_attempts_throttle {
                let delay = aws_compute_retry_delay_ms(ctx, true, attempt - 1, Some(&resp.headers));
                sleep_retry_cancellable(ctx, delay).await?;
                attempt += 1;
                continue;
            }
            if is_transient_or_server && attempt < max_attempts_5xx {
                let delay = aws_compute_retry_delay_ms(ctx, false, attempt - 1, Some(&resp.headers));
                sleep_retry_cancellable(ctx, delay).await?;
                attempt += 1;
                continue;
            }
        }
        return Ok(resp);
    }
}

/// Extract AWS JSON RPC error `(name, message)` from response JSON body + headers.
pub fn parse_aws_json_error(status: u16, headers: &HashMap<String, String>, body: &str) -> (String, String) {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let header_type = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-amzn-errortype"))
        .map(|(_, v)| v.as_str());
    let raw_type = header_type
        .or_else(|| parsed.as_ref().and_then(|v| v.get("__type")).and_then(Value::as_str))
        .or_else(|| parsed.as_ref().and_then(|v| v.get("code")).and_then(Value::as_str))
        .unwrap_or("");
    let name = raw_type
        .split('#')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();
    let msg = parsed
        .as_ref()
        .and_then(|v| {
            v.get("message")
                .or_else(|| v.get("Message"))
                .and_then(Value::as_str)
        })
        .map(str::to_string)
        .unwrap_or_else(|| format!("HTTP {status}"));
    (name, msg)
}

/// Parse an AWS JSON RPC error with vendor-specific auth/throttle sets.
pub fn classify_aws_json_error(
    vendor: &str,
    status: u16,
    name: &str,
    raw_msg: &str,
    auth_names: &[&str],
    throttle_names: &[&str],
    non_retryable_names: &[&str],
    five_xx_code: &str,
    redact: fn(&str) -> String,
) -> ConnectorError {
    let msg = redact(raw_msg);
    let vendor_error = if name.is_empty() {
        None
    } else {
        Some(redact(name))
    };
    let (code, retryable) = if status == 401 || status == 403 || auth_names.contains(&name) {
        ("CONNECTOR_AUTH_FAILED", false)
    } else if status == 429
        || throttle_names.contains(&name)
        || SMITHY_THROTTLING_ERROR_CODES.contains(&name)
    {
        ("CONNECTOR_RATE_LIMITED", true)
    } else if non_retryable_names.contains(&name) {
        ("CONNECTOR_API_ERROR", false)
    } else if status >= 500 {
        (five_xx_code, true)
    } else {
        ("CONNECTOR_API_ERROR", false)
    };
    ConnectorError {
        code: code.to_string(),
        vendor: vendor.to_string(),
        message: msg,
        retryable,
        repeat_unsafe: false,
        status: Some(status),
        retry_after_ms: None,
        vendor_error,
    }
}

pub fn classify_aws_transport_err(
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

pub fn is_xml_body(text: &str) -> bool {
    let start = strip_bom_trim_start(text);
    start.starts_with('<')
}

/// Unescape standard XML entities (`&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;`, numeric refs).
pub fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.char_indices().peekable();
    while let Some((i, ch)) = chars.next() {
        if ch == '&' {
            if let Some(semi_rel) = s[i..].find(';') {
                let ent = &s[i + 1..i + semi_rel];
                let decoded = match ent {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32)
                    }
                    _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                    _ => None,
                };
                if let Some(c) = decoded {
                    out.push(c);
                    for _ in 0..semi_rel {
                        chars.next();
                    }
                    continue;
                }
            }
        }
        out.push(ch);
    }
    out
}

/// Extract text content of the first `<tag>...</tag>` occurrence in `xml` (unescaped).
pub fn xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let mut search_from = 0usize;
    while let Some(rel) = xml[search_from..].find(&open) {
        let start = search_from + rel;
        let after_name = start + open.len();
        let next_ch = xml.as_bytes().get(after_name).copied();
        if next_ch == Some(b'>') {
            let content_start = after_name + 1;
            let close = format!("</{tag}>");
            let content_end = xml[content_start..].find(&close)? + content_start;
            return Some(xml_unescape(&xml[content_start..content_end]));
        }
        if matches!(next_ch, Some(b' ' | b'\t' | b'\r' | b'\n')) {
            let gt = xml[after_name..].find('>')? + after_name;
            if xml.as_bytes().get(gt.saturating_sub(1)) == Some(&b'/') {
                return Some(String::new());
            }
            let content_start = gt + 1;
            let close = format!("</{tag}>");
            let content_end = xml[content_start..].find(&close)? + content_start;
            return Some(xml_unescape(&xml[content_start..content_end]));
        }
        if next_ch == Some(b'/') && xml.as_bytes().get(after_name + 1) == Some(&b'>') {
            return Some(String::new());
        }
        search_from = after_name;
    }
    None
}

/// Extract raw inner XML of all `<tag>...</tag>` blocks in `xml`.
pub fn xml_all_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find(&open) {
        let start = pos + rel + open.len();
        let Some(end_rel) = xml[start..].find(&close) else {
            break;
        };
        let end = start + end_rel;
        out.push(&xml[start..end]);
        pos = end + close.len();
    }
    out
}

pub fn parse_json_object_input(
    vendor: &str,
    raw: &str,
    syntax_err: &str,
    shape_err: &str,
) -> Result<Map<String, Value>, ConnectorError> {
    let mut parsed: Value = serde_json::from_str(raw)
        .map_err(|_| ConnectorError::plain("", vendor, syntax_err))?;
    crate::connectors::groups::g6a::common::normalize_js_numbers(&mut parsed);
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err(ConnectorError::plain("", vendor, shape_err)),
    }
}

pub fn aws_header<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub const STD_AWS_AUTH_ERRORS: &[&str] = &[
    "InvalidClientTokenId",
    "SignatureDoesNotMatch",
    "ExpiredTokenException",
    "ExpiredToken",
    "AccessDeniedException",
    "AuthFailure",
    "InvalidSignatureException",
    "UnrecognizedClientException",
];
