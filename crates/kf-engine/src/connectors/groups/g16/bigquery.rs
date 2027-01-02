//! Group G16 — Google BigQuery connector (3 actions, `GOOGLE_SERVICE_ACCOUNT`).
//!
//! Reuses `g12::common::sign_rs256_jwt`, `g14::common::{idempotency_key_base32_hex,
//! run_idempotency_key}`, and `g15::common::{assert_plain_path_segment, parse_clock_utc,
//! redact_gcs, DEFAULT_TIMEOUT_MS}`.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde_json::{json, Map, Value};

use super::common::{parse_safe_i64_or_string, unreadable_g16, ResultSizeTracker};
use crate::connectors::groups::g12::common::sign_rs256_jwt;
use crate::connectors::groups::g14::common::{
    aws_creds, aws_header, cred_str, idempotency_key_base32_hex, run_idempotency_key,
};
use crate::connectors::groups::g15::common::{
    assert_plain_path_segment, parse_clock_utc, redact_gcs, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g2::common::req_str_input;
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorError};
use crate::connectors::passthrough::encode_uri_component;
use crate::connectors::rate_limit_wait::{retry_jitter_unit, sleep_retry_cancellable};
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::http_guard::{guarded_fetch, GuardedResponse, HttpGuardError};
use crate::input_schema::js_trim;
use crate::repeat_safety::{repeat_safety_of_sql, RepeatSafety};

const VENDOR: &str = "bigquery";
const NAME: &str = "BigQuery";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const BQ_SCOPE: &str = "https://www.googleapis.com/auth/bigquery";
const BQ_API_BASE: &str = "https://bigquery.googleapis.com/bigquery/v2/projects";
const MAX_JOBS_PER_STEP: usize = 100;
const SEVEN_DAYS_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// Refresh Google OAuth2 access token 50 minutes after mint (10 minutes before 3600s expiry).
const TOKEN_REFRESH_SECS: i64 = 3_000;

const RATE_LIMIT_REASONS: &[&str] = &[
    "rateLimitExceeded",
    "jobRateLimitExceeded",
    "quotaExceeded",
];
const BACKEND_REASONS: &[&str] = &[
    "backendError",
    "internalError",
    "jobBackendError",
    "jobInternalError",
    "tableUnavailable",
];
const RETRY_REASONS: &[&str] = &["rateLimitExceeded", "userRateLimitExceeded", "EAI_AGAIN"];

fn bq_query_repeat_safety(inputs: &Value) -> RepeatSafety {
    let sql = inputs.get("query").and_then(Value::as_str).unwrap_or("");
    if repeat_safety_of_sql(sql) == RepeatSafety::ReadOnly {
        RepeatSafety::ReadOnly
    } else {
        RepeatSafety::Idempotent
    }
}

fn may_be_script(sql: &str) -> bool {
    let trimmed = js_trim(sql);
    let without_trailing = trimmed.strip_suffix(';').unwrap_or(trimmed);
    if without_trailing.contains(';') {
        return true;
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(?:call|begin|declare|execute)\b").unwrap())
        .is_match(sql)
}

fn assert_table_segment(raw: &str) -> Result<&str, ConnectorError> {
    let trimmed = js_trim(raw);
    if trimmed.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "table must not be empty; no request was sent",
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if trimmed == "." || trimmed == ".." || lower == "%2e" || lower == "%2e%2e" {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "table must not be \".\" or \"..\"; no request was sent",
        ));
    }
    if raw
        .bytes()
        .any(|b| b < 0x20 || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
    {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "table must not contain any of / \\ ? # %; no request was sent",
        ));
    }
    Ok(raw)
}

fn classify_bq_transport_err(err: &HttpGuardError, writes_unsafe: bool) -> ConnectorError {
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
        vendor: VENDOR.to_string(),
        message: redact_gcs(&err.to_string()),
        retryable,
        repeat_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

/// Exact port of `runner/src/connectors/bigquery/bigquery.errors.ts::wrapBigQueryError`
/// combined with `@google-cloud/common`'s `parseHttpRespBody`.
fn wrap_bq_error(
    status: Option<u16>,
    message: &str,
    errors: Option<&[Value]>,
) -> ConnectorError {
    let safe_msg = redact_gcs(message);
    let vendor_error = errors.filter(|e| !e.is_empty()).map(|arr| {
        redact_gcs(&serde_json::to_string(arr).unwrap_or_default())
    });
    let has_reason = |set: &[&str]| -> bool {
        errors.is_some_and(|arr| {
            arr.iter().any(|e| {
                e.get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(|r| set.contains(&r))
            })
        })
    };
    let (code, retryable) = if (status == Some(403) || status.is_none())
        && has_reason(RATE_LIMIT_REASONS)
    {
        ("CONNECTOR_RATE_LIMITED", true)
    } else if status.is_none()
        && errors.is_some_and(|e| !e.is_empty())
        && !has_reason(BACKEND_REASONS)
    {
        ("CONNECTOR_API_ERROR", false)
    } else {
        match status {
            Some(401 | 403) => ("CONNECTOR_AUTH_FAILED", false),
            Some(429) => ("CONNECTOR_RATE_LIMITED", true),
            Some(404) => ("CONNECTOR_API_ERROR", false),
            None => ("CONNECTOR_NETWORK_ERROR", true),
            Some(s) if s >= 500 || s == 408 => ("CONNECTOR_NETWORK_ERROR", true),
            Some(_) => ("CONNECTOR_API_ERROR", false),
        }
    };
    ConnectorError {
        code: code.to_string(),
        vendor: VENDOR.to_string(),
        message: safe_msg,
        retryable,
        repeat_unsafe: false,
        status,
        retry_after_ms: None,
        vendor_error,
    }
}

/// Mirror `@google-cloud/common::parseHttpRespBody` for HTTP >= 400 responses.
fn parse_bq_http_error(http_status: u16, body: &str) -> (Option<u16>, String, Option<Vec<Value>>, bool) {
    if let Ok(parsed) = serde_json::from_str::<Value>(body) {
        if let Some(err_val) = parsed.get("error") {
            match err_val {
                // String `error` -> status-less `ApiError(body.error)` (node recording quirk).
                Value::String(s) if !s.is_empty() => {
                    return (None, s.clone(), None, false);
                }
                Value::Object(obj) => {
                    let code = obj
                        .get("code")
                        .and_then(Value::as_u64)
                        .map(|n| n as u16)
                        .or(Some(http_status));
                    let msg = obj
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or(body)
                        .to_string();
                    let errs = obj.get("errors").and_then(Value::as_array).cloned();
                    let has_retry_reason = errs.as_ref().is_some_and(|arr| {
                        arr.iter().any(|e| {
                            e.get("reason")
                                .and_then(Value::as_str)
                                .is_some_and(|r| RETRY_REASONS.contains(&r))
                        })
                    });
                    return (code, msg, errs, has_retry_reason);
                }
                _ => {}
            }
        }
    }
    let msg = if body.is_empty() {
        format!("HTTP {http_status}")
    } else {
        body.to_string()
    };
    (Some(http_status), msg, None, false)
}

fn should_retry_bq_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

async fn mint_bq_token(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    let conn = aws_creds(ctx, "GOOGLE_SERVICE_ACCOUNT")?;
    let project_id = cred_str(conn, "projectId").to_string();
    let sa_raw = cred_str(conn, "serviceAccountJson");
    let sa: Value = serde_json::from_str(sa_raw).map_err(|_| {
        ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Invalid serviceAccountJson: failed to parse JSON",
        )
    })?;
    let sa_type = sa.get("type").and_then(Value::as_str).unwrap_or("");
    if sa_type != "service_account" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Invalid service account JSON: unsupported credential type \"{sa_type}\". Only \"service_account\" is allowed."
            ),
        ));
    }
    let client_email = sa
        .get("client_email")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                "Invalid service account JSON: missing client_email",
            )
        })?;
    let private_key = sa
        .get("private_key")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                "Invalid service account JSON: missing private_key",
            )
        })?;
    let iat = parse_clock_utc(&(ctx.clock)()).timestamp();
    let claims = json!({
        "iss": client_email,
        "scope": BQ_SCOPE,
        "aud": TOKEN_URL,
        "iat": iat,
        "exp": iat + 3600,
    });
    let jwt = sign_rs256_jwt(private_key, &claims)
        .map_err(|e| ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, redact_gcs(&e)))?;
    let body = format!(
        "grant_type={}&assertion={}",
        encode_uri_component("urn:ietf:params:oauth:grant-type:jwt-bearer"),
        encode_uri_component(&jwt),
    );
    let mut headers = HashMap::new();
    headers.insert("accept".to_string(), "application/json".to_string());
    headers.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded;charset=UTF-8".to_string(),
    );
    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
    opts.max_redirects = 0;
    opts.cancel_rx = ctx.cancel_rx.clone();

    let resp = guarded_fetch(TOKEN_URL, "POST", headers, Some(Bytes::from(body)), &opts, ctx.witness)
        .await
        .map_err(|e| classify_bq_transport_err(&e, false))?;
    let text = String::from_utf8_lossy(&resp.body);
    if resp.status >= 400 {
        let (code, msg, errs, _) = parse_bq_http_error(resp.status, &text);
        return Err(wrap_bq_error(code, &msg, errs.as_deref()));
    }
    let parsed: Value = crate::raw_json::parse_json_slice_js(&resp.body).map_err(|_| {
        ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, "Invalid OAuth2 token response")
    })?;
    let token = parsed
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                "OAuth2 token response missing access_token",
            )
        })?;
    Ok((project_id, token))
}

/// Connection check: a query that reads no table.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let (project, token) = mint_bq_token(ctx).await?;
    let url = format!("https://bigquery.googleapis.com/bigquery/v2/projects/{}/queries?prettyPrint=false", encode_bq_path_segment(&project));
    let body = json!({
        "formatOptions": { "timestampOutputFormat": "ISO8601_STRING" },
        "maxResults": 1,
        "query": "SELECT 1 AS test",
        "useLegacySql": false,
        "requestId": uuid::Uuid::new_v4().to_string(),
    });
    let resp = bq_send(ctx, &token, "POST", &url, Some(Bytes::from(body.to_string())), false, true, true).await?;
    if resp.status < 300 {
        return Ok(());
    }
    let (status, message, errors, _) = parse_bq_http_error(resp.status, &String::from_utf8_lossy(&resp.body));
    Err(wrap_bq_error(status, &message, errors.as_deref()))
}

fn is_json_content_type(headers: &HashMap<String, String>) -> bool {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .is_some_and(|(_, v)| v.to_ascii_lowercase().contains("json"))
}

fn is_cancelled(ctx: &ConnectorContext<'_>) -> bool {
    ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow())
}

struct BqTokenCache {
    project_id: String,
    token: String,
    issued_clock_secs: i64,
    issued_instant: Instant,
}

impl BqTokenCache {
    async fn new(ctx: &ConnectorContext<'_>) -> Result<Self, ConnectorError> {
        let (project_id, token) = mint_bq_token(ctx).await?;
        Ok(Self {
            project_id,
            token,
            issued_clock_secs: parse_clock_utc(&(ctx.clock)()).timestamp(),
            issued_instant: Instant::now(),
        })
    }

    async fn get_or_refresh<'a>(
        &'a mut self,
        ctx: &ConnectorContext<'_>,
    ) -> Result<&'a str, ConnectorError> {
        let now_secs = parse_clock_utc(&(ctx.clock)()).timestamp();
        if now_secs.saturating_sub(self.issued_clock_secs) >= TOKEN_REFRESH_SECS
            || self.issued_instant.elapsed() >= Duration::from_secs(TOKEN_REFRESH_SECS as u64)
        {
            let (_pid, token) = mint_bq_token(ctx).await?;
            self.token = token;
            self.issued_clock_secs = now_secs;
            self.issued_instant = Instant::now();
        }
        Ok(&self.token)
    }
}

fn is_transient_bq_transport(err: &HttpGuardError) -> bool {
    matches!(
        err,
        HttpGuardError::PreResponseTransport(_)
            | HttpGuardError::PostSendTransport(_)
            | HttpGuardError::Timeout(_)
    )
}

async fn bq_send(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method: &str,
    url: &str,
    body: Option<Bytes>,
    writes: bool,
    retry_empty_json_200: bool,
    cancellable: bool,
) -> Result<GuardedResponse, ConnectorError> {
    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
    opts.max_redirects = 0;
    opts.cancel_rx = if cancellable {
        ctx.cancel_rx.clone()
    } else {
        None
    };

    let max_attempts = 4usize; // @google-cloud/common autoRetry maxRetries = 3
    let mut attempt = 1usize;
    loop {
        let mut headers = HashMap::new();
        headers.insert("accept".to_string(), "*/*".to_string());
        headers.insert("authorization".to_string(), format!("Bearer {token}"));
        if body.is_some() {
            headers.insert("content-type".to_string(), "application/json".to_string());
        }
        let resp = match guarded_fetch(url, method, headers, body.clone(), &opts, ctx.witness).await {
            Ok(r) => r,
            Err(e) => {
                if method.eq_ignore_ascii_case("GET")
                    && is_transient_bq_transport(&e)
                    && attempt < max_attempts
                {
                    let delay_ms = (1u64 << attempt.min(6))
                        .saturating_mul(1_000)
                        .saturating_add((retry_jitter_unit(ctx) * 1_000.0).floor() as u64)
                        .min(64_000);
                    sleep_retry_cancellable(ctx, delay_ms)
                        .await
                        .map_err(|ce| classify_bq_transport_err(&ce, writes))?;
                    attempt += 1;
                    continue;
                }
                return Err(classify_bq_transport_err(&e, writes));
            }
        };
        let text = String::from_utf8_lossy(&resp.body);
        if resp.status >= 400 {
            let (_, _, _, retry_reason) = parse_bq_http_error(resp.status, &text);
            if (should_retry_bq_status(resp.status) || retry_reason) && attempt < max_attempts {
                // Matches `retry-request/index.js`: `2^retry * 1000 + floor(rand * 1000)`, capped at 64s.
                let base_ms = (1u64 << attempt.min(6))
                    .saturating_mul(1_000)
                    .saturating_add((retry_jitter_unit(ctx) * 1_000.0).floor() as u64)
                    .min(64_000);
                let ra_ms = parse_retry_after_ms_at(
                    aws_header(&resp.headers, "retry-after"),
                    ctx.now_ms(),
                )
                .unwrap_or(0);
                let delay_ms = base_ms.max(ra_ms).min(64_000);
                sleep_retry_cancellable(ctx, delay_ms)
                    .await
                    .map_err(|ce| classify_bq_transport_err(&ce, writes))?;
                attempt += 1;
                continue;
            }
            return Ok(resp);
        }
        // Quirk: `teeny-request` throws SyntaxError on HTTP 200 JSON with empty body, and
        // `retry-request` retries it 3x (4 total attempts) across all 3 BigQuery actions.
        if retry_empty_json_200
            && resp.status == 200
            && is_json_content_type(&resp.headers)
            && js_trim(&text).is_empty()
            && attempt < max_attempts
        {
            let delay_ms = (1u64 << attempt.min(6))
                .saturating_mul(1_000)
                .saturating_add((retry_jitter_unit(ctx) * 1_000.0).floor() as u64)
                .min(64_000);
            sleep_retry_cancellable(ctx, delay_ms)
                .await
                .map_err(|ce| classify_bq_transport_err(&ce, writes))?;
            attempt += 1;
            continue;
        }
        return Ok(resp);
    }
}

fn encode_bq_path_segment(s: &str) -> String {
    // Matches `@google-cloud/common/build/src/util.js::encodeURIPath`: split on `:` and
    // RFC-3986-encode each piece (`encodeWithSlashes`, encoding `!'()*` and leaving `:`).
    s.split(':')
        .map(crate::aws_sigv4::encode_uri_segment)
        .collect::<Vec<_>>()
        .join(":")
}

async fn cancel_bq_job(
    ctx: &ConnectorContext<'_>,
    token: &str,
    project_id: &str,
    job_id: &str,
    location: Option<&str>,
) {
    let loc_q = location
        .filter(|s| !s.is_empty())
        .map(|l| format!("location={}&", encode_uri_component(l)))
        .unwrap_or_default();
    let url = format!(
        "{BQ_API_BASE}/{}/jobs/{}/cancel?{loc_q}prettyPrint=false",
        encode_bq_path_segment(project_id),
        encode_bq_path_segment(job_id),
    );
    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_millis(10_000);
    opts.max_redirects = 0;
    opts.cancel_rx = None;
    let mut headers = HashMap::new();
    headers.insert("accept".to_string(), "*/*".to_string());
    headers.insert("authorization".to_string(), format!("Bearer {token}"));
    let _ = guarded_fetch(&url, "POST", headers, None, &opts, ctx.witness).await;
}

fn parse_bq_json_answer(resp: &GuardedResponse, writes: bool, empty_is_network: bool) -> Result<Value, ConnectorError> {
    let text = String::from_utf8_lossy(&resp.body);
    if resp.status == 204 {
        return Err(unreadable_g16(VENDOR, NAME, writes, empty_is_network));
    }
    if js_trim(&text).is_empty() {
        // On HTTP 200 empty JSON body (`unreadable_nothing`), `teeny-request` throws SyntaxError
        // which calls `unreadableAnswer({ writes, empty: false })` -> RB on reads, WR on writes.
        return Err(unreadable_g16(VENDOR, NAME, writes, false));
    }
    let parsed: Value = crate::raw_json::parse_json_slice_js(&resp.body)
        .map_err(|_| unreadable_g16(VENDOR, NAME, writes, false))?;
    if !parsed.is_object() {
        // `@google-cloud/common/build/src/util.js:162` does `body && util.parseHttpRespBody(body)`,
        // turning any JS-falsy JSON (`null`, `false`, `0`, `""`) into `undefined`, so
        // `assertReadableGoogleAnswer` reports `empty: true` on reads.
        let is_js_falsy = parsed.is_null()
            || parsed == Value::Bool(false)
            || parsed.as_str() == Some("")
            || parsed.as_f64() == Some(0.0);
        return Err(unreadable_g16(
            VENDOR,
            NAME,
            writes,
            empty_is_network && is_js_falsy,
        ));
    }
    Ok(parsed)
}

fn has_status_and_job_ref(obj: &Value) -> bool {
    let status_ok = obj.get("status").is_some_and(|v| !v.is_null() && v.is_object());
    let ref_ok = obj
        .get("jobReference")
        .is_some_and(|v| !v.is_null() && v.is_object());
    status_ok && ref_ok
}

fn is_job_failed(meta: &Value) -> bool {
    meta.get("status")
        .and_then(|s| s.get("state"))
        .and_then(Value::as_str)
        == Some("DONE")
        && meta
            .get("status")
            .and_then(|s| s.get("errorResult"))
            .is_some_and(|v| !v.is_null())
}

async fn find_existing_job(
    ctx: &ConnectorContext<'_>,
    token: &str,
    project_id: &str,
    job_id: &str,
) -> Result<Value, ConnectorError> {
    let get_url = format!(
        "{BQ_API_BASE}/{}/jobs/{}?prettyPrint=false",
        encode_bq_path_segment(project_id),
        encode_bq_path_segment(job_id),
    );
    let resp = bq_send(ctx, token, "GET", &get_url, None, false, true, true).await?;
    if resp.status < 400 {
        return parse_bq_json_answer(&resp, false, true);
    }
    if resp.status != 404 {
        let text = String::from_utf8_lossy(&resp.body);
        let (code, msg, errs, _) = parse_bq_http_error(resp.status, &text);
        return Err(wrap_bq_error(code, &msg, errs.as_deref()));
    }
    let min_ms = parse_clock_utc(&(ctx.clock)()).timestamp_millis() - SEVEN_DAYS_MS;
    let mut page_token: Option<String> = None;
    loop {
        let pt_q = page_token
            .as_deref()
            .map(|p| format!("&pageToken={}", encode_uri_component(p)))
            .unwrap_or_default();
        let list_url = format!(
            "{BQ_API_BASE}/{}/jobs?maxResults=1000&minCreationTime={min_ms}{pt_q}&prettyPrint=false",
            encode_bq_path_segment(project_id),
        );
        let lresp = bq_send(ctx, token, "GET", &list_url, None, false, true, true).await?;
        if lresp.status >= 400 {
            let text = String::from_utf8_lossy(&lresp.body);
            let (code, msg, errs, _) = parse_bq_http_error(lresp.status, &text);
            return Err(wrap_bq_error(code, &msg, errs.as_deref()));
        }
        let body = parse_bq_json_answer(&lresp, false, true)?;
        if let Some(jobs) = body.get("jobs").and_then(Value::as_array) {
            for j in jobs {
                let id = j.get("id").and_then(Value::as_str).unwrap_or("");
                let ref_id = j
                    .get("jobReference")
                    .and_then(|r| r.get("jobId"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if id == job_id || ref_id == job_id {
                    return Ok(j.clone());
                }
            }
        }
        page_token = body
            .get("nextPageToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if page_token.is_none() {
            break;
        }
    }
    Err(wrap_bq_error(
        None,
        "BigQuery: this step already created its job, but the job cannot be found",
        None,
    ))
}

async fn create_job_once(
    ctx: &ConnectorContext<'_>,
    token: &str,
    project_id: &str,
    config_key: &str,
    config_val: &Value,
    work_json: &str,
    writes: bool,
    can_replace_failed: bool,
) -> Result<(String, Value), ConnectorError> {
    let url = format!(
        "{BQ_API_BASE}/{}/jobs?prettyPrint=false",
        encode_bq_path_segment(project_id),
    );
    if !writes {
        let job_id = uuid::Uuid::new_v4().to_string();
        let mut cfg = Map::new();
        cfg.insert(config_key.to_string(), config_val.clone());
        let body = json!({
            "configuration": Value::Object(cfg),
            "jobReference": { "projectId": project_id, "jobId": job_id },
        });
        let raw = Bytes::from(serde_json::to_vec(&body).unwrap_or_default());
        // Create the job without aborting mid-flight so we receive `jobReference` and can
        // actively cancel the billable server-side job (RUN-BUG-019, runner-043-05).
        let resp = bq_send(ctx, token, "POST", &url, Some(raw), false, true, false).await?;
        let text = String::from_utf8_lossy(&resp.body);
        if resp.status >= 400 {
            let (code, msg, errs, _) = parse_bq_http_error(resp.status, &text);
            return Err(wrap_bq_error(code, &msg, errs.as_deref()));
        }
        let parsed = parse_bq_json_answer(&resp, false, true)?;
        if !has_status_and_job_ref(&parsed) {
            return Err(unreadable_g16(VENDOR, NAME, false, false));
        }
        return Ok((job_id, parsed));
    }

    let key = run_idempotency_key(ctx);
    let base = format!("kf_{}", idempotency_key_base32_hex(&format!("{key}:{work_json}"), 32));
    for n in 0..MAX_JOBS_PER_STEP {
        let job_id = format!("{base}_{n}");
        let mut cfg = Map::new();
        cfg.insert(config_key.to_string(), config_val.clone());
        let body = json!({
            "configuration": Value::Object(cfg),
            "jobReference": { "projectId": project_id, "jobId": job_id },
        });
        let raw = Bytes::from(serde_json::to_vec(&body).unwrap_or_default());
        // Create the job without aborting mid-flight so we receive `jobReference` and can
        // actively cancel the billable server-side job (RUN-BUG-019, runner-043-05).
        let resp = bq_send(ctx, token, "POST", &url, Some(raw), true, true, false).await?;
        if resp.status < 400 {
            let parsed = parse_bq_json_answer(&resp, true, false)?;
            if !has_status_and_job_ref(&parsed) {
                return Err(unreadable_g16(VENDOR, NAME, true, false));
            }
            return Ok((job_id, parsed));
        }
        let text = String::from_utf8_lossy(&resp.body);
        let (code, msg, errs, _) = parse_bq_http_error(resp.status, &text);
        if code == Some(409) {
            let existing = find_existing_job(ctx, token, project_id, &job_id).await?;
            if !is_job_failed(&existing) || !can_replace_failed {
                return Ok((job_id, existing));
            }
            continue;
        }
        return Err(wrap_bq_error(code, &msg, errs.as_deref()));
    }
    Err(wrap_bq_error(
        None,
        "BigQuery: this step already ran 100 jobs that failed",
        None,
    ))
}

const MAX_BQ_DEPTH: usize = 128;

fn value_to_bq_param(val: &Value) -> Result<Value, ConnectorError> {
    value_to_bq_param_at(val, 0)
}

fn value_to_bq_param_at(val: &Value, depth: usize) -> Result<Value, ConnectorError> {
    if depth > MAX_BQ_DEPTH {
        return Err(wrap_bq_error(None, "Parameter nesting depth exceeded.", None));
    }
    match val {
        Value::Bool(b) => Ok(json!({
            "parameterType": { "type": "BOOL" },
            "parameterValue": { "value": b },
        })),
        Value::Number(n) => {
            // JS `Number.isInteger(1e+21)` is true, so finite whole floats emit `INT64`.
            if n.as_i64().is_some()
                || n.as_u64().is_some()
                || n.as_f64().is_some_and(|f| f.is_finite() && f.fract() == 0.0)
            {
                Ok(json!({
                    "parameterType": { "type": "INT64" },
                    "parameterValue": { "value": n },
                }))
            } else {
                Ok(json!({
                    "parameterType": { "type": "FLOAT64" },
                    "parameterValue": { "value": n },
                }))
            }
        }
        Value::String(s) => Ok(json!({
            "parameterType": { "type": "STRING" },
            "parameterValue": { "value": s },
        })),
        Value::Array(arr) => {
            if arr.is_empty() {
                return Err(wrap_bq_error(
                    None,
                    "Parameter types must be provided for empty arrays.",
                    None,
                ));
            }
            let first = value_to_bq_param_at(&arr[0], depth + 1)?;
            let elem_type = first["parameterType"].clone();
            let mut vals = Vec::with_capacity(arr.len());
            for el in arr {
                let p = value_to_bq_param_at(el, depth + 1)?;
                vals.push(p["parameterValue"].clone());
            }
            Ok(json!({
                "parameterType": { "type": "ARRAY", "arrayType": elem_type },
                "parameterValue": { "arrayValues": vals },
            }))
        }
        Value::Object(map) => {
            let mut struct_types = Vec::with_capacity(map.len());
            let mut struct_vals = Map::new();
            for (k, v) in map {
                let p = value_to_bq_param_at(v, depth + 1)?;
                struct_types.push(json!({ "name": k, "type": p["parameterType"] }));
                struct_vals.insert(k.clone(), p["parameterValue"].clone());
            }
            Ok(json!({
                "parameterType": { "type": "STRUCT", "structTypes": struct_types },
                "parameterValue": { "structValues": struct_vals },
            }))
        }
        Value::Null => Err(wrap_bq_error(
            None,
            "Parameter types must be provided for null values via the 'types' field in query options.",
            None,
        )),
    }
}

fn convert_bq_cell(field: &Value, raw: &Value) -> Result<Value, ConnectorError> {
    enum Frame<'a> {
        Enter(&'a Value, &'a Value, bool, usize),
        BuildArray(usize),
        BuildObject(Vec<String>),
    }
    let mut stack = vec![Frame::Enter(field, raw, false, 0)];
    let mut vals: Vec<Value> = Vec::new();
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(cur_field, cur_raw, force_nullable, depth) => {
                if depth > MAX_BQ_DEPTH {
                    return Err(wrap_bq_error(None, "BigQuery result nesting depth exceeded.", None));
                }
                if cur_raw.is_null() {
                    vals.push(Value::Null);
                    continue;
                }
                let ftype = cur_field
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("STRING")
                    .to_ascii_uppercase();
                let mode = if force_nullable {
                    "NULLABLE".to_string()
                } else {
                    cur_field
                        .get("mode")
                        .and_then(Value::as_str)
                        .unwrap_or("NULLABLE")
                        .to_ascii_uppercase()
                };
                if mode == "REPEATED" {
                    if let Value::Array(arr) = cur_raw {
                        stack.push(Frame::BuildArray(arr.len()));
                        for item in arr.iter().rev() {
                            let inner = item.get("v").unwrap_or(item);
                            stack.push(Frame::Enter(cur_field, inner, true, depth + 1));
                        }
                    } else {
                        vals.push(cur_raw.clone());
                    }
                    continue;
                }
                match ftype.as_str() {
                    "INTEGER" | "INT64" => match cur_raw {
                        Value::String(s) => vals.push(parse_safe_i64_or_string(s)),
                        _ => vals.push(cur_raw.clone()),
                    },
                    "FLOAT" | "FLOAT64" => match cur_raw {
                        Value::String(s) => vals.push(
                            s.parse::<f64>()
                                .ok()
                                .and_then(serde_json::Number::from_f64)
                                .map(Value::Number)
                                .unwrap_or_else(|| cur_raw.clone()),
                        ),
                        _ => vals.push(cur_raw.clone()),
                    },
                    "BOOLEAN" | "BOOL" => match cur_raw {
                        Value::String(s) => vals.push(Value::Bool(s.eq_ignore_ascii_case("true"))),
                        Value::Bool(b) => vals.push(Value::Bool(*b)),
                        _ => vals.push(cur_raw.clone()),
                    },
                    "RECORD" | "STRUCT" => {
                        if let (Some(sub_fields), Some(cells)) = (
                            cur_field.get("fields").and_then(Value::as_array),
                            cur_raw.get("f").and_then(Value::as_array),
                        ) {
                            let pairs: Vec<(&Value, &Value)> =
                                sub_fields.iter().zip(cells.iter()).collect();
                            let keys: Vec<String> = pairs
                                .iter()
                                .map(|(sf, _)| {
                                    sf.get("name").and_then(Value::as_str).unwrap_or("").to_string()
                                })
                                .collect();
                            stack.push(Frame::BuildObject(keys));
                            for (sf, cell) in pairs.into_iter().rev() {
                                let v = cell.get("v").unwrap_or(&Value::Null);
                                stack.push(Frame::Enter(sf, v, false, depth + 1));
                            }
                        } else {
                            vals.push(cur_raw.clone());
                        }
                    }
                    "TIMESTAMP" => {
                        if let Some(s) = cur_raw.as_str() {
                            if let Ok(micros) = s.parse::<i64>() {
                                let secs = micros.div_euclid(1_000_000);
                                let rem_micros = micros.rem_euclid(1_000_000);
                                let nanos = (rem_micros * 1_000) as u32;
                                if let Some(dt) = DateTime::<Utc>::from_timestamp(secs, nanos) {
                                    let formatted = if rem_micros % 1_000 == 0 {
                                        dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
                                    } else {
                                        dt.format("%Y-%m-%dT%H:%M:%S%.9fZ").to_string()
                                    };
                                    vals.push(json!({ "value": formatted }));
                                    continue;
                                }
                            }
                            vals.push(json!({ "value": s }));
                        } else {
                            vals.push(cur_raw.clone());
                        }
                    }
                    "DATE" | "DATETIME" | "TIME" | "GEOGRAPHY" => {
                        if cur_raw.is_string() {
                            vals.push(json!({ "value": cur_raw }));
                        } else {
                            vals.push(cur_raw.clone());
                        }
                    }
                    _ => vals.push(cur_raw.clone()),
                }
            }
            Frame::BuildArray(len) => {
                let items = vals.split_off(vals.len() - len);
                vals.push(Value::Array(items));
            }
            Frame::BuildObject(keys) => {
                let items = vals.split_off(vals.len() - keys.len());
                let mut obj = Map::with_capacity(keys.len());
                for (k, v) in keys.into_iter().zip(items) {
                    obj.insert(k, v);
                }
                vals.push(Value::Object(obj));
            }
        }
    }
    Ok(vals.pop().unwrap_or(Value::Null))
}

fn check_status_errors(resp: &Value) -> Result<(), ConnectorError> {
    if let Some(errs) = resp
        .get("status")
        .and_then(|s| s.get("errors"))
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        let msg = errs[0]
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("BigQuery job failed");
        return Err(wrap_bq_error(None, msg, Some(errs)));
    }
    if let Some(er) = resp
        .get("status")
        .and_then(|s| s.get("errorResult"))
        .filter(|v| !v.is_null())
    {
        let msg = er
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("BigQuery job failed");
        let errs = vec![er.clone()];
        return Err(wrap_bq_error(None, msg, Some(&errs)));
    }
    Ok(())
}

fn run_query<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sql = req_str_input(ctx, "query");
        let max_rows = ctx
            .inputs
            .get("maxRows")
            .and_then(crate::connectors::groups::g2::common::js_whole_u64)
            .unwrap_or(1000) as usize;
        let writes = repeat_safety_of_sql(sql) != RepeatSafety::ReadOnly;
        let params_arr = ctx.inputs.get("params").and_then(Value::as_array);
        let mut q_cfg = Map::new();
        q_cfg.insert("useLegacySql".to_string(), json!(false));
        q_cfg.insert("query".to_string(), json!(sql));
        q_cfg.insert("maxResults".to_string(), json!(max_rows));
        if let Some(params) = params_arr.filter(|a| !a.is_empty()) {
            let mut qp = Vec::with_capacity(params.len());
            for p in params {
                qp.push(value_to_bq_param(p)?);
            }
            q_cfg.insert("parameterMode".to_string(), json!("positional"));
            q_cfg.insert("queryParameters".to_string(), Value::Array(qp));
        }

        let work_val = match params_arr {
            Some(p) => json!([sql, p]),
            None => json!([sql, []]),
        };
        let work_json = serde_json::to_string(&work_val).unwrap_or_default();
        let mut token_cache = BqTokenCache::new(ctx).await?;
        let project_id = token_cache.project_id.clone();
        if is_cancelled(ctx) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "BigQuery query aborted",
            ));
        }
        let can_replace = !may_be_script(sql);
        let init_token = token_cache.token.clone();
        let (client_job_id, job_resp) = create_job_once(
            ctx,
            &init_token,
            &project_id,
            "query",
            &Value::Object(q_cfg),
            &work_json,
            writes,
            can_replace,
        )
        .await?;
        check_status_errors(&job_resp)?;
        let location = job_resp
            .get("jobReference")
            .and_then(|r| r.get("location"))
            .and_then(Value::as_str)
            .map(str::to_string);

        if is_cancelled(ctx) {
            let tok = token_cache
                .get_or_refresh(ctx)
                .await
                .map(str::to_string)
                .unwrap_or_else(|_| token_cache.token.clone());
            cancel_bq_job(ctx, &tok, &project_id, &client_job_id, location.as_deref()).await;
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "BigQuery query aborted",
            ));
        }

        let loc_q = location
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|l| format!("location={}&", encode_uri_component(l)))
            .unwrap_or_default();
        let mut page_token: Option<String> = None;
        let mut rows_out: Vec<Value> = Vec::new();
        let mut schema_fields: Vec<Value> = Vec::new();
        let mut total_rows: Option<i64> = None;
        let mut size_tracker = ResultSizeTracker::new();

        loop {
            if is_cancelled(ctx) {
                let tok = token_cache
                    .get_or_refresh(ctx)
                    .await
                    .map(str::to_string)
                    .unwrap_or_else(|_| token_cache.token.clone());
                cancel_bq_job(ctx, &tok, &project_id, &client_job_id, location.as_deref()).await;
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "BigQuery query aborted",
                ));
            }
            let cur_token = token_cache.get_or_refresh(ctx).await?.to_string();
            let remaining = max_rows.saturating_sub(rows_out.len());
            let pt_q = page_token
                .as_deref()
                .map(|p| format!("&pageToken={}", encode_uri_component(p)))
                .unwrap_or_default();
            let qurl = format!(
                "{BQ_API_BASE}/{}/queries/{}?{loc_q}formatOptions.useInt64Timestamp=true&maxResults={remaining}{pt_q}&prettyPrint=false",
                encode_bq_path_segment(&project_id),
                encode_bq_path_segment(&client_job_id),
            );
            let resp = match bq_send(ctx, &cur_token, "GET", &qurl, None, false, true, true).await {
                Ok(r) => r,
                Err(mut e) => {
                    if is_cancelled(ctx) {
                        let tok = token_cache
                            .get_or_refresh(ctx)
                            .await
                            .map(str::to_string)
                            .unwrap_or_else(|_| token_cache.token.clone());
                        cancel_bq_job(ctx, &tok, &project_id, &client_job_id, location.as_deref())
                            .await;
                        return Err(ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            VENDOR,
                            "BigQuery query aborted",
                        ));
                    }
                    if e.code == "CONNECTOR_NETWORK_ERROR" {
                        let tok = token_cache
                            .get_or_refresh(ctx)
                            .await
                            .map(str::to_string)
                            .unwrap_or_else(|_| token_cache.token.clone());
                        cancel_bq_job(ctx, &tok, &project_id, &client_job_id, location.as_deref())
                            .await;
                        if writes {
                            if let Some(ref scope) = ctx.http_opts.effect_scope {
                                scope.note_write_applied();
                            }
                        }
                        e.repeat_unsafe = writes;
                        e.retryable = !writes;
                        e.message = format!(
                            "Lost connection to BigQuery while reading job results; cancel requested, but the statement may have been carried out: {}",
                            e.message
                        );
                    }
                    return Err(e);
                }
            };
            if resp.status >= 400 {
                let text = String::from_utf8_lossy(&resp.body);
                let (code, msg, errs, _) = parse_bq_http_error(resp.status, &text);
                return Err(wrap_bq_error(code, &msg, errs.as_deref()));
            }
            let body = parse_bq_json_answer(&resp, false, true)?;
            if body.get("jobComplete").and_then(Value::as_bool) == Some(false) {
                if sleep_retry_cancellable(ctx, 200).await.is_err() {
                    let tok = token_cache
                        .get_or_refresh(ctx)
                        .await
                        .map(str::to_string)
                        .unwrap_or_else(|_| token_cache.token.clone());
                    cancel_bq_job(ctx, &tok, &project_id, &client_job_id, location.as_deref())
                        .await;
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        "BigQuery query aborted",
                    ));
                }
                continue;
            }
            if schema_fields.is_empty() {
                if let Some(fields) = body
                    .get("schema")
                    .and_then(|s| s.get("fields"))
                    .and_then(Value::as_array)
                {
                    schema_fields = fields.clone();
                }
            }
            if total_rows.is_none() {
                total_rows = body.get("totalRows").and_then(|v| match v {
                    Value::String(s) => s.parse::<i64>().ok(),
                    Value::Number(n) => n.as_i64(),
                    _ => None,
                });
            }
            if let Some(raw_rows) = body.get("rows").and_then(Value::as_array) {
                for r in raw_rows {
                    if rows_out.len() >= max_rows {
                        break;
                    }
                    let mut row_obj = Map::new();
                    if let Some(cells) = r.get("f").and_then(Value::as_array) {
                        for (sf, cell) in schema_fields.iter().zip(cells.iter()) {
                            let name = sf.get("name").and_then(Value::as_str).unwrap_or("");
                            let v = cell.get("v").unwrap_or(&Value::Null);
                            row_obj.insert(name.to_string(), convert_bq_cell(sf, v)?);
                        }
                    }
                    let row_val = Value::Object(row_obj);
                    size_tracker.push_row(VENDOR, &row_val, writes)?;
                    rows_out.push(row_val);
                }
            }
            page_token = body
                .get("pageToken")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if page_token.is_none() || rows_out.len() >= max_rows {
                break;
            }
        }

        let schema_out: Vec<Value> = schema_fields
            .iter()
            .map(|f| {
                json!({
                    "name": f.get("name").and_then(Value::as_str).unwrap_or(""),
                    "type": f.get("type").and_then(Value::as_str).unwrap_or("STRING"),
                })
            })
            .collect();
        let total = total_rows.unwrap_or(rows_out.len() as i64);
        Ok(json!({
            "rows": rows_out,
            "schema": schema_out,
            "totalRows": total,
        }))
    })
}

fn run_insert_rows<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let dataset = req_str_input(ctx, "dataset");
        let table = req_str_input(ctx, "table");
        assert_plain_path_segment(VENDOR, "dataset", dataset)?;
        assert_table_segment(table)?;
        let rows = ctx
            .inputs
            .get("rows")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let inserted_count = rows.len() as i64;
        let (project_id, token) = mint_bq_token(ctx).await?;
        let url = format!(
            "{BQ_API_BASE}/{}/datasets/{}/tables/{}/insertAll?prettyPrint=false",
            encode_bq_path_segment(&project_id),
            encode_bq_path_segment(dataset),
            encode_bq_path_segment(table),
        );

        let mut pending = rows;
        let mut partial_attempt = 0usize;
        loop {
            let payload_rows: Vec<Value> = pending
                .iter()
                .map(|r| {
                    json!({
                        "json": r,
                        "insertId": uuid::Uuid::new_v4().to_string(),
                    })
                })
                .collect();
            let raw = Bytes::from(serde_json::to_vec(&json!({ "rows": payload_rows })).unwrap_or_default());
            let resp = bq_send(ctx, &token, "POST", &url, Some(raw), true, true, true).await?;
            if resp.status >= 400 {
                let text = String::from_utf8_lossy(&resp.body);
                let (code, msg, errs, _) = parse_bq_http_error(resp.status, &text);
                return Err(wrap_bq_error(code, &msg, errs.as_deref()));
            }
            let body = parse_bq_json_answer(&resp, true, false)?;
            let obj = body.as_object().unwrap();
            if !obj.is_empty() && !obj.contains_key("kind") {
                return Err(unreadable_g16(VENDOR, NAME, true, false));
            }
            let insert_errors = body
                .get("insertErrors")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty());
            let Some(errs) = insert_errors else {
                break;
            };
            let all_indexed = errs.iter().all(|ie| {
                ie.get("index")
                    .and_then(Value::as_u64)
                    .and_then(|i| pending.get(i as usize))
                    .is_some()
            });
            if partial_attempt >= 3 || !all_indexed {
                let failures: Vec<Value> = errs
                    .iter()
                    .map(|ie| {
                        let row = ie
                            .get("index")
                            .and_then(Value::as_u64)
                            .and_then(|i| pending.get(i as usize))
                            .cloned()
                            .unwrap_or(Value::Null);
                        json!({
                            "errors": ie.get("errors").cloned().unwrap_or(json!([])),
                            "row": row,
                        })
                    })
                    .collect();
                let message = if !all_indexed {
                    "BigQuery insertAll returned insertErrors without a valid row index".to_string()
                } else {
                    String::new()
                };
                return Err(ConnectorError {
                    code: "CONNECTOR_API_ERROR".to_string(),
                    vendor: VENDOR.to_string(),
                    message,
                    retryable: false,
                    repeat_unsafe: false,
                    status: None,
                    retry_after_ms: None,
                    vendor_error: Some(redact_gcs(
                        &serde_json::to_string(&failures).unwrap_or_default(),
                    )),
                });
            }
            let next_pending: Vec<Value> = errs
                .iter()
                .filter_map(|ie| {
                    let idx = ie.get("index").and_then(Value::as_u64)? as usize;
                    pending.get(idx).cloned()
                })
                .collect();
            pending = next_pending;
            partial_attempt += 1;
        }
        Ok(json!({ "insertedCount": inserted_count }))
    })
}

fn run_load_from_gcs<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let dataset = req_str_input(ctx, "dataset");
        let table = req_str_input(ctx, "table");
        let source_uri = req_str_input(ctx, "sourceUri");
        let source_format_in = req_str_input(ctx, "sourceFormat");
        let write_disposition = req_str_input(ctx, "writeDisposition");
        let source_format = if source_format_in == "JSON" {
            "NEWLINE_DELIMITED_JSON"
        } else {
            source_format_in
        };
        let mut token_cache = BqTokenCache::new(ctx).await?;
        let project_id = token_cache.project_id.clone();
        if is_cancelled(ctx) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "BigQuery load job aborted",
            ));
        }
        // Exact JS insertion field order (`destinationTable`, `sourceUris`, `sourceFormat`,
        // `writeDisposition`, `autodetect`) — critical for deterministic idempotency key hash!
        let mut dest = Map::new();
        dest.insert("projectId".to_string(), json!(project_id));
        dest.insert("datasetId".to_string(), json!(dataset));
        dest.insert("tableId".to_string(), json!(table));
        let mut load_cfg = Map::new();
        load_cfg.insert("destinationTable".to_string(), Value::Object(dest));
        load_cfg.insert("sourceUris".to_string(), json!([source_uri]));
        load_cfg.insert("sourceFormat".to_string(), json!(source_format));
        load_cfg.insert("writeDisposition".to_string(), json!(write_disposition));
        load_cfg.insert("autodetect".to_string(), json!(true));
        let load_val = Value::Object(load_cfg);
        let work_json = serde_json::to_string(&load_val).unwrap_or_default();

        let init_token = token_cache.token.clone();
        let (client_job_id, job_resp) = create_job_once(
            ctx,
            &init_token,
            &project_id,
            "load",
            &load_val,
            &work_json,
            true,
            true,
        )
        .await?;
        check_status_errors(&job_resp)?;
        let mut location = job_resp
            .get("jobReference")
            .and_then(|r| r.get("location"))
            .and_then(Value::as_str)
            .map(str::to_string);

        // Always poll GET /jobs/{clientJobId} at least once even if POST /jobs returned DONE.
        let mut load_polls = 0usize;
        loop {
            if is_cancelled(ctx) {
                let tok = token_cache
                    .get_or_refresh(ctx)
                    .await
                    .map(str::to_string)
                    .unwrap_or_else(|_| token_cache.token.clone());
                cancel_bq_job(ctx, &tok, &project_id, &client_job_id, location.as_deref()).await;
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "BigQuery load job aborted",
                ));
            }
            let cur_token = token_cache.get_or_refresh(ctx).await?.to_string();
            let loc_q = location
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|l| format!("location={}&", encode_uri_component(l)))
                .unwrap_or_default();
            let poll_url = format!(
                "{BQ_API_BASE}/{}/jobs/{}?{loc_q}prettyPrint=false",
                encode_bq_path_segment(&project_id),
                encode_bq_path_segment(&client_job_id),
            );
            let resp = match bq_send(ctx, &cur_token, "GET", &poll_url, None, false, true, true).await {
                Ok(r) => r,
                Err(mut e) => {
                    if is_cancelled(ctx) {
                        let tok = token_cache
                            .get_or_refresh(ctx)
                            .await
                            .map(str::to_string)
                            .unwrap_or_else(|_| token_cache.token.clone());
                        cancel_bq_job(ctx, &tok, &project_id, &client_job_id, location.as_deref())
                            .await;
                        return Err(ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            VENDOR,
                            "BigQuery load job aborted",
                        ));
                    }
                    if e.code == "CONNECTOR_NETWORK_ERROR" {
                        let tok = token_cache
                            .get_or_refresh(ctx)
                            .await
                            .map(str::to_string)
                            .unwrap_or_else(|_| token_cache.token.clone());
                        cancel_bq_job(ctx, &tok, &project_id, &client_job_id, location.as_deref())
                            .await;
                        if let Some(ref scope) = ctx.http_opts.effect_scope {
                            scope.note_write_applied();
                        }
                        e.repeat_unsafe = true;
                        e.retryable = false;
                        e.message = format!(
                            "Lost connection to BigQuery while polling load job; cancel requested, but the statement may have been carried out: {}",
                            e.message
                        );
                    }
                    return Err(e);
                }
            };
            if resp.status >= 400 {
                let text = String::from_utf8_lossy(&resp.body);
                let (code, msg, errs, _) = parse_bq_http_error(resp.status, &text);
                return Err(wrap_bq_error(code, &msg, errs.as_deref()));
            }
            let meta = parse_bq_json_answer(&resp, false, true)?;
            if !has_status_and_job_ref(&meta) {
                return Err(unreadable_g16(VENDOR, NAME, false, false));
            }
            if let Some(er) = meta
                .get("status")
                .and_then(|s| s.get("errorResult"))
                .filter(|v| !v.is_null())
            {
                let msg = er
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("BigQuery load job failed");
                let errs = vec![er.clone()];
                return Err(wrap_bq_error(None, msg, Some(&errs)));
            }
            if location.is_none() {
                location = meta
                    .get("jobReference")
                    .and_then(|r| r.get("location"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
            }
            let state = meta
                .get("status")
                .and_then(|s| s.get("state"))
                .and_then(Value::as_str)
                .unwrap_or("DONE");
            if state == "DONE" {
                let out_job_id = meta
                    .get("jobReference")
                    .and_then(|r| r.get("jobId"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| unreadable_g16(VENDOR, NAME, true, false))?;
                return Ok(json!({ "jobId": out_job_id, "status": state }));
            }
            let delay_ms = (200u64 * (1u64 << load_polls.min(3))).min(2_000);
            load_polls += 1;
            if sleep_retry_cancellable(ctx, delay_ms).await.is_err() {
                let tok = token_cache
                    .get_or_refresh(ctx)
                    .await
                    .map(str::to_string)
                    .unwrap_or_else(|_| token_cache.token.clone());
                cancel_bq_job(ctx, &tok, &project_id, &client_job_id, location.as_deref())
                    .await;
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "BigQuery load job aborted",
                ));
            }
        }
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        ConnectorStepEntry {
            component_id: "bigquery.bigquery-query",
            version: 5,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(bq_query_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(run_query),
        },
        ConnectorStepEntry {
            component_id: "bigquery.bigquery-insert-rows",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Unsafe),
            event_filter: None,
            runner: ConnectorRunner::Native(run_insert_rows),
        },
        ConnectorStepEntry {
            component_id: "bigquery.bigquery-load-from-gcs",
            version: 4,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Idempotent),
            event_filter: None,
            runner: ConnectorRunner::Native(run_load_from_gcs),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nest_record(depth: usize) -> (Value, Value) {
        let mut field = json!({ "name": "n", "type": "INT64" });
        let mut raw = json!("42");
        for _ in 0..depth {
            field = json!({ "name": "a", "type": "RECORD", "fields": [field] });
            raw = json!({ "f": [{ "v": raw }] });
        }
        (field, raw)
    }

    fn nest_param(depth: usize) -> Value {
        let mut cur = json!("DEEPVALUE");
        for _ in 0..depth {
            cur = json!({ "a": cur });
        }
        cur
    }

    #[test]
    fn convert_bq_cell_handles_100_levels_and_errors_over_128() {
        let (f100, r100) = nest_record(100);
        let out = convert_bq_cell(&f100, &r100).unwrap();
        let s = serde_json::to_string(&out).unwrap();
        assert!(s.contains("42"));
        assert!(!s.contains("\"42\""), "leaf INT64 was not converted");

        let (f129, r129) = nest_record(129);
        assert!(convert_bq_cell(&f129, &r129).is_err());
    }

    #[test]
    fn value_to_bq_param_handles_100_levels_and_errors_over_128() {
        assert!(value_to_bq_param(&nest_param(100)).is_ok());
        assert!(value_to_bq_param(&nest_param(129)).is_err());
    }
}
