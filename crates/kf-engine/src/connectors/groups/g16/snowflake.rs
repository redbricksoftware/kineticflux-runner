//! Group G16 — Snowflake connector (3 actions, **Decision B1**: SQL API v2, `SNOWFLAKE_KEYPAIR` only).
//!
//! Replaces `snowflake-sdk` stateful session protocol with Snowflake's documented
//! stateless SQL API v2 (`/api/v2/statements`) over `guarded_fetch` (carrying `effect_scope`).
//! Password sign-in (`SNOWFLAKE_PASSWORD`) is explicitly refused before any HTTP request.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::{DateTime, Datelike, FixedOffset, Timelike, Utc};
use flate2::read::GzDecoder;
use regex::Regex;
use serde_json::{json, Map, Value};

use super::common::{parse_safe_i64_or_string, unreadable_g16, ResultSizeTracker};
use crate::connectors::groups::g12::common::{rsa_spki_sha256_b64, sign_rs256_jwt};
use crate::connectors::groups::g14::common::{aws_header, cred_str};
use crate::connectors::groups::g15::common::parse_clock_utc;
use crate::connectors::groups::g2::common::req_str_input;
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorError};
use crate::connectors::rate_limit_wait::{retry_jitter_unit, sleep_retry_cancellable};
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::http_guard::{guarded_fetch, GuardedResponse, HttpGuardError};
use crate::input_schema::js_trim;
use crate::repeat_safety::{repeat_safety_of_sql, RepeatSafety};

const VENDOR: &str = "snowflake";
const NAME: &str = "Snowflake";
const REQUEST_TIMEOUT_MS: u64 = 90_000;
const CANCEL_TIMEOUT_MS: u64 = 10_000;
/// Refresh JWT 50 minutes after mint (10 minutes before its 3540s expiry).
const JWT_REFRESH_SECS: i64 = 3_000;
const MAX_GET_ATTEMPTS: usize = 4;
const ALLOWED_FORMATS: &[&str] = &["CSV", "JSON", "AVRO", "ORC", "PARQUET", "XML"];

fn sf_query_repeat_safety(inputs: &Value) -> RepeatSafety {
    inputs
        .get("query")
        .and_then(Value::as_str)
        .map(repeat_safety_of_sql)
        .unwrap_or(RepeatSafety::Unsafe)
}

pub fn redact_snowflake_secret(input: &str) -> String {
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_PEM: OnceLock<Regex> = OnceLock::new();
    static RE_PASS: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(input, "Bearer [REDACTED]");
    let s2 = RE_PEM
        .get_or_init(|| Regex::new(r"(?s)-----BEGIN[^-]+-----.*?-----END[^-]+-----").unwrap())
        .replace_all(&s1, "[REDACTED PEM]");
    RE_PASS
        .get_or_init(|| Regex::new(r"(?i)(password\s*[=:]\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]")
        .into_owned()
}

/// Port of `runner/src/connectors/snowflake/fileTransferGuard.ts::findFileTransferStatement`.
pub fn find_file_transfer_statement(sql: &str) -> Option<&'static str> {
    let trimmed_upper = js_trim(sql);
    let prefix3: String = trimmed_upper
        .chars()
        .take(3)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if prefix3 == "PUT" {
        return Some("PUT");
    }
    if prefix3 == "GET" {
        return Some("GET");
    }

    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut at_stmt_start = true;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comments: `-- ...` or `// ...`
        if (b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-')
            || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/')
        {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment: `/* ... */`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b';' {
            at_stmt_start = true;
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            at_stmt_start = false;
            continue;
        }
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'$' && bytes[i + 1] == b'$') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            at_stmt_start = false;
            continue;
        }
        if at_stmt_start {
            let rem = &bytes[i..];
            if rem.len() >= 3 {
                let kw3 = [
                    rem[0].to_ascii_uppercase(),
                    rem[1].to_ascii_uppercase(),
                    rem[2].to_ascii_uppercase(),
                ];
                if kw3 == *b"PUT" || kw3 == *b"GET" {
                    let after = rem.get(3).copied();
                    let word_cont = after.is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'$');
                    if !word_cont {
                        let mut j = i + 3;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        let is_assign = j + 1 < bytes.len() && bytes[j] == b':' && bytes[j + 1] == b'=';
                        if !is_assign {
                            return Some(if kw3 == *b"PUT" { "PUT" } else { "GET" });
                        }
                    }
                }
            }
            at_stmt_start = false;
        }
        i += 1;
    }
    None
}

fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn quote_literal(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "''")
}

struct SfConn {
    base_url: String,
    account_for_jwt: String,
    username: String,
    private_key: String,
    database: String,
    warehouse: String,
    schema: String,
    role: Option<String>,
}

fn validate_account(raw: &str) -> Result<(String, String), ConnectorError> {
    let acct = js_trim(raw);
    if acct.is_empty()
        || acct.starts_with('.')
        || acct.starts_with('-')
        || acct.ends_with('.')
        || acct.ends_with('-')
        || acct.contains("..")
        || !acct
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Invalid Snowflake account identifier: {acct}"),
        ));
    }
    for label in acct.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                format!("Invalid Snowflake account identifier label: {acct}"),
            ));
        }
    }
    let host_part = acct.replace('_', "-");
    let jwt_acct = if let Some(idx) = acct.to_ascii_lowercase().find(".global") {
        acct[..idx].replace('.', "-").to_ascii_uppercase()
    } else if let Some((loc, _)) = acct.split_once('.') {
        loc.to_ascii_uppercase()
    } else {
        acct.to_ascii_uppercase()
    };
    Ok((format!("https://{host_part}.snowflakecomputing.com"), jwt_acct))
}

fn resolve_sf_conn(ctx: &ConnectorContext<'_>) -> Result<SfConn, ConnectorError> {
    let conn = ctx.connection.ok_or_else(|| {
        let id = ctx
            .raw_inputs
            .get("connectorInstanceId")
            .and_then(Value::as_str)
            .unwrap_or("");
        ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Connector instance not found: {id}"),
        )
    })?;
    if conn.auth_type == "SNOWFLAKE_PASSWORD" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Password sign-in is not supported by the Snowflake SQL API. Reconnect this integration with Key Pair (SNOWFLAKE_KEYPAIR) authentication.",
        ));
    }
    if conn.auth_type != "SNOWFLAKE_KEYPAIR" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Snowflake: expected SNOWFLAKE_KEYPAIR, got {}",
                conn.auth_type
            ),
        ));
    }
    let (base_url, account_for_jwt) = validate_account(cred_str(conn, "account"))?;
    let role = conn
        .creds
        .get("role")
        .and_then(Value::as_str)
        .filter(|s| !js_trim(s).is_empty())
        .map(str::to_string);
    Ok(SfConn {
        base_url,
        account_for_jwt,
        username: cred_str(conn, "username").to_string(),
        private_key: cred_str(conn, "privateKey").to_string(),
        database: cred_str(conn, "database").to_string(),
        warehouse: cred_str(conn, "warehouse").to_string(),
        schema: cred_str(conn, "schema").to_string(),
        role,
    })
}

fn mint_sf_jwt(ctx: &ConnectorContext<'_>, conn: &SfConn) -> Result<String, ConnectorError> {
    let fp = rsa_spki_sha256_b64(&conn.private_key)
        .map_err(|e| ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, redact_snowflake_secret(&e)))?;
    let qualified = format!(
        "{}.{}",
        conn.account_for_jwt,
        conn.username.to_ascii_uppercase()
    );
    let iat = parse_clock_utc(&(ctx.clock)()).timestamp();
    let claims = json!({
        "iss": format!("{qualified}.SHA256:{fp}"),
        "sub": qualified,
        "iat": iat,
        "exp": iat + 3540,
    });
    sign_rs256_jwt(&conn.private_key, &claims)
        .map_err(|e| ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, redact_snowflake_secret(&e)))
}

fn classify_sf_transport_err(err: &HttpGuardError, writes_unsafe: bool) -> ConnectorError {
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
        message: redact_snowflake_secret(&err.to_string()),
        retryable,
        repeat_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn classify_sf_http_error(ctx: &ConnectorContext<'_>, resp: &GuardedResponse, writes: bool) -> ConnectorError {
    let body_text = String::from_utf8_lossy(&resp.body);
    let parsed: Option<Value> = serde_json::from_str(&body_text).ok();
    let raw_msg = parsed
        .as_ref()
        .and_then(|v| v.get("message").and_then(Value::as_str))
        .unwrap_or(if body_text.is_empty() { "Snowflake request failed" } else { &body_text });
    let sf_code = parsed
        .as_ref()
        .and_then(|v| v.get("code").and_then(Value::as_str))
        .unwrap_or("");
    let sql_state = parsed
        .as_ref()
        .and_then(|v| v.get("sqlState").and_then(Value::as_str))
        .unwrap_or("");
    let lower = raw_msg.to_ascii_lowercase();
    let is_auth = matches!(resp.status, 401 | 403)
        || sf_code.starts_with("390")
        || lower.contains("authentication")
        || lower.contains("incorrect username")
        || lower.contains("jwt token");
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
    let (code, retryable, repeat_unsafe) = if is_auth {
        ("CONNECTOR_AUTH_FAILED", false, false)
    } else if resp.status == 429 {
        ("CONNECTOR_RATE_LIMITED", true, false)
    } else if resp.status == 408 {
        ("CONNECTOR_NETWORK_ERROR", !writes, writes)
    } else if resp.status >= 500 {
        ("CONNECTOR_API_ERROR", !writes, writes)
    } else {
        let clean_sql_refusal = (sql_state.starts_with("22")
            || sql_state.starts_with("23")
            || sql_state.starts_with("42"))
            && !lower.contains("uncaught exception of type")
            && !lower.contains("execution error in store");
        ("CONNECTOR_API_ERROR", false, writes && !clean_sql_refusal && resp.status != 422)
    };
    let vendor_error = if !sf_code.is_empty() {
        Some(redact_snowflake_secret(sf_code))
    } else if !sql_state.is_empty() {
        Some(redact_snowflake_secret(sql_state))
    } else {
        None
    };
    ConnectorError {
        code: code.to_string(),
        vendor: VENDOR.to_string(),
        message: redact_snowflake_secret(raw_msg),
        retryable,
        repeat_unsafe,
        status: Some(resp.status),
        retry_after_ms,
        vendor_error,
    }
}

struct SfJwtCache {
    token: String,
    issued_clock_secs: i64,
    issued_instant: Instant,
}

impl SfJwtCache {
    fn new(ctx: &ConnectorContext<'_>, conn: &SfConn) -> Result<Self, ConnectorError> {
        let token = mint_sf_jwt(ctx, conn)?;
        Ok(Self {
            token,
            issued_clock_secs: parse_clock_utc(&(ctx.clock)()).timestamp(),
            issued_instant: Instant::now(),
        })
    }

    fn needs_refresh(&self, ctx: &ConnectorContext<'_>) -> bool {
        let now_secs = parse_clock_utc(&(ctx.clock)()).timestamp();
        now_secs.saturating_sub(self.issued_clock_secs) >= JWT_REFRESH_SECS
            || self.issued_instant.elapsed() >= Duration::from_secs(JWT_REFRESH_SECS as u64)
    }

    fn get_or_refresh<'a>(
        &'a mut self,
        ctx: &ConnectorContext<'_>,
        conn: &SfConn,
    ) -> Result<&'a str, ConnectorError> {
        if self.needs_refresh(ctx) {
            self.force_refresh(ctx, conn)?;
        }
        Ok(&self.token)
    }

    fn force_refresh(
        &mut self,
        ctx: &ConnectorContext<'_>,
        conn: &SfConn,
    ) -> Result<(), ConnectorError> {
        self.token = mint_sf_jwt(ctx, conn)?;
        self.issued_clock_secs = parse_clock_utc(&(ctx.clock)()).timestamp();
        self.issued_instant = Instant::now();
        Ok(())
    }
}

fn is_transient_transport_err(err: &HttpGuardError) -> bool {
    matches!(
        err,
        HttpGuardError::PreResponseTransport(_)
            | HttpGuardError::PostSendTransport(_)
            | HttpGuardError::Timeout(_)
    )
}

fn is_cancelled(ctx: &ConnectorContext<'_>) -> bool {
    ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow())
}

async fn sf_send_raw(
    ctx: &ConnectorContext<'_>,
    jwt: &str,
    method: &str,
    url: &str,
    body: Option<Bytes>,
    timeout_ms: u64,
) -> Result<GuardedResponse, HttpGuardError> {
    let mut headers = HashMap::new();
    headers.insert("accept".to_string(), "application/json".to_string());
    headers.insert("authorization".to_string(), format!("Bearer {jwt}"));
    headers.insert(
        "x-snowflake-authorization-token-type".to_string(),
        "KEYPAIR_JWT".to_string(),
    );
    headers.insert("user-agent".to_string(), "kineticflux-runner/1.0".to_string());
    if body.is_some() {
        headers.insert("content-type".to_string(), "application/json".to_string());
    }
    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_millis(timeout_ms);
    opts.max_redirects = 0;
    opts.same_origin_only = true;
    opts.credential_headers
        .insert("authorization".to_string(), format!("Bearer {jwt}"));
    opts.cancel_rx = ctx.cancel_rx.clone();

    guarded_fetch(url, method, headers, body, &opts, ctx.witness).await
}

async fn sf_send(
    ctx: &ConnectorContext<'_>,
    jwt: &str,
    method: &str,
    url: &str,
    body: Option<Bytes>,
    writes: bool,
    timeout_ms: u64,
) -> Result<GuardedResponse, ConnectorError> {
    sf_send_raw(ctx, jwt, method, url, body, timeout_ms)
        .await
        .map_err(|e| classify_sf_transport_err(&e, writes))
}

async fn cancel_sf_statement(
    ctx: &ConnectorContext<'_>,
    conn: &SfConn,
    jwt_cache: &mut SfJwtCache,
    handle: &str,
) {
    let jwt = jwt_cache
        .get_or_refresh(ctx, conn)
        .map(str::to_string)
        .unwrap_or_else(|_| jwt_cache.token.clone());
    let url = format!("{}/api/v2/statements/{handle}/cancel", conn.base_url);
    let cancel_ctx = ctx.clone_without_cancel();
    let _ = sf_send_raw(&cancel_ctx, &jwt, "POST", &url, None, CANCEL_TIMEOUT_MS).await;
}

fn cancelled_sf_err(writes: bool) -> ConnectorError {
    ConnectorError {
        code: "CONNECTOR_API_ERROR".to_string(),
        vendor: VENDOR.to_string(),
        message: "Snowflake query cancelled".to_string(),
        retryable: false,
        repeat_unsafe: writes,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn is_expired_jwt_body(body: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    lower.contains("jwt") || lower.contains("expired") || lower.contains("invalid token")
}

async fn sf_get_with_retries(
    ctx: &ConnectorContext<'_>,
    conn: &SfConn,
    jwt_cache: &mut SfJwtCache,
    url: &str,
    handle: &str,
    writes: bool,
) -> Result<GuardedResponse, ConnectorError> {
    let mut attempt = 1usize;
    let mut jwt_refreshed = false;
    let (last_status, last_ra, last_detail): (Option<u16>, Option<u64>, String) = loop {
        let jwt = jwt_cache.get_or_refresh(ctx, conn)?.to_string();
        match sf_send_raw(ctx, &jwt, "GET", url, None, REQUEST_TIMEOUT_MS).await {
            Ok(r) => {
                if r.status == 401 && !jwt_refreshed && is_expired_jwt_body(&r.body) {
                    jwt_refreshed = true;
                    jwt_cache.force_refresh(ctx, conn)?;
                    continue;
                }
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
                            cancel_sf_statement(ctx, conn, jwt_cache, handle).await;
                            return Err(cancelled_sf_err(writes));
                        }
                        attempt += 1;
                        continue;
                    }
                    break (Some(r.status), ra_ms, format!("HTTP {}", r.status));
                }
                return Ok(r);
            }
            Err(HttpGuardError::Cancelled) => {
                cancel_sf_statement(ctx, conn, jwt_cache, handle).await;
                return Err(cancelled_sf_err(writes));
            }
            Err(e) if is_transient_transport_err(&e) => {
                let detail = redact_snowflake_secret(&e.to_string());
                if attempt < MAX_GET_ATTEMPTS {
                    let base_ms = (500u64 * (1u64 << (attempt - 1))).min(5_000);
                    let jitter_ms = ((retry_jitter_unit(ctx) * base_ms as f64).floor()) as u64;
                    let wait_ms = jitter_ms.min(20_000);
                    if sleep_retry_cancellable(ctx, wait_ms).await.is_err() {
                        cancel_sf_statement(ctx, conn, jwt_cache, handle).await;
                        return Err(cancelled_sf_err(writes));
                    }
                    attempt += 1;
                    continue;
                }
                break (None, None, detail);
            }
            Err(e) => return Err(classify_sf_transport_err(&e, writes)),
        }
    };

    cancel_sf_statement(ctx, conn, jwt_cache, handle).await;
    if writes {
        if let Some(ref scope) = ctx.http_opts.effect_scope {
            scope.note_write_applied();
        }
    }
    Err(ConnectorError {
        code: "CONNECTOR_NETWORK_ERROR".to_string(),
        vendor: VENDOR.to_string(),
        message: format!(
            "Lost connection to Snowflake while reading statement results; cancel requested, but the statement may have been carried out: {last_detail}"
        ),
        retryable: !writes,
        repeat_unsafe: writes,
        status: last_status,
        retry_after_ms: last_ra,
        vendor_error: None,
    })
}

trait CtxCancelHelper {
    fn clone_without_cancel(&self) -> Self;
}

impl<'a> CtxCancelHelper for ConnectorContext<'a> {
    fn clone_without_cancel(&self) -> Self {
        Self {
            component_id: self.component_id,
            version: self.version,
            inputs: self.inputs,
            raw_inputs: self.raw_inputs,
            connection: self.connection,
            http_opts: self.http_opts,
            witness: self.witness,
            cancel_rx: None,
            clock: self.clock,
            flow_run_id: self.flow_run_id,
            vertex_id: self.vertex_id,
            loop_iteration_path: self.loop_iteration_path,
            idempotency_scope: self.idempotency_scope,
            instant_rate_limit_sleep: self.instant_rate_limit_sleep,
        }
    }
}

pub fn decode_sf_body(resp: &GuardedResponse, max_bytes: usize) -> Result<Vec<u8>, ConnectorError> {
    // `guarded_fetch` already decompresses `content-encoding: gzip` into `resp.body` while
    // leaving the header in `resp.headers`, so detect still-compressed payloads by magic bytes only.
    if resp.body.starts_with(&[0x1f, 0x8b]) {
        let cap = (max_bytes as u64).saturating_add(1);
        let mut decoder = GzDecoder::new(&resp.body[..]).take(cap);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|e| ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, format!("Failed to decompress Snowflake partition: {e}")))?;
        if out.len() > max_bytes {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Snowflake response exceeded {max_bytes} bytes cap"),
            ));
        }
        Ok(out)
    } else {
        Ok(resp.body.to_vec())
    }
}

fn bind_value_to_sf(v: &Value) -> Value {
    match v {
        Value::Null => json!({ "type": "TEXT", "value": null }),
        Value::Bool(b) => json!({ "type": "BOOLEAN", "value": if *b { "true" } else { "false" } }),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                json!({ "type": "FIXED", "value": n.to_string() })
            } else {
                let s = n
                    .as_f64()
                    .map(crate::hash::format_js_number)
                    .unwrap_or_else(|| n.to_string());
                json!({ "type": "REAL", "value": s })
            }
        }
        Value::String(s) => json!({ "type": "TEXT", "value": s }),
        other => json!({ "type": "TEXT", "value": serde_json::to_string(other).unwrap_or_default() }),
    }
}

fn build_bindings(vals: &[Value]) -> Map<String, Value> {
    let mut m = Map::new();
    for (i, v) in vals.iter().enumerate() {
        m.insert((i + 1).to_string(), bind_value_to_sf(v));
    }
    m
}

/// Snowflake session output format parameters matching `snowflake-sdk`'s `column.js`
/// and `sf_timestamp.js` defaults (with UTC as the default timezone when SQL API v2 omits `TIMEZONE`).
#[derive(Debug, Clone)]
pub struct SfFormatParams {
    pub date_output_format: String,
    pub time_output_format: String,
    pub timestamp_output_format: String,
    pub timestamp_ntz_output_format: String,
    pub timestamp_ltz_output_format: String,
    pub timestamp_tz_output_format: String,
    pub timezone: jiff::tz::TimeZone,
}

impl Default for SfFormatParams {
    fn default() -> Self {
        Self {
            date_output_format: "YYYY-MM-DD".to_string(),
            time_output_format: "HH24:MI:SS".to_string(),
            timestamp_output_format: "YYYY-MM-DD HH24:MI:SS.FF3 TZHTZM".to_string(),
            timestamp_ntz_output_format: "YYYY-MM-DD HH24:MI:SS.FF3".to_string(),
            timestamp_ltz_output_format: String::new(),
            timestamp_tz_output_format: String::new(),
            timezone: jiff::tz::TimeZone::UTC,
        }
    }
}

impl SfFormatParams {
    pub fn from_response(resp: &Value) -> Self {
        let mut out = Self::default();
        if let Some(params) = resp.get("parameters").and_then(Value::as_array) {
            for p in params {
                let Some(name) = p.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let Some(val) = p.get("value").and_then(Value::as_str) else {
                    continue;
                };
                match name.to_ascii_uppercase().as_str() {
                    "DATE_OUTPUT_FORMAT" if !val.is_empty() => out.date_output_format = val.to_string(),
                    "TIME_OUTPUT_FORMAT" if !val.is_empty() => out.time_output_format = val.to_string(),
                    "TIMESTAMP_OUTPUT_FORMAT" if !val.is_empty() => {
                        out.timestamp_output_format = val.to_string()
                    }
                    "TIMEZONE" => out.timezone = crate::luxon_date::rules_of(val).unwrap_or(jiff::tz::TimeZone::UTC),
                    "TIMESTAMP_NTZ_OUTPUT_FORMAT" => out.timestamp_ntz_output_format = val.to_string(),
                    "TIMESTAMP_LTZ_OUTPUT_FORMAT" => out.timestamp_ltz_output_format = val.to_string(),
                    "TIMESTAMP_TZ_OUTPUT_FORMAT" => out.timestamp_tz_output_format = val.to_string(),
                    _ => {}
                }
            }
        }
        out
    }
}

fn parse_epoch_secs_nanos_floor(s: &str) -> Option<(i64, u32)> {
    let (neg, rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let (secs_s, frac_s) = rest.split_once('.').unwrap_or((rest, ""));
    let abs_secs = secs_s.parse::<i64>().ok()?;
    let abs_nanos: u32 = if frac_s.is_empty() {
        0
    } else {
        let mut digits = String::with_capacity(9);
        for b in frac_s.bytes().take(9) {
            if !b.is_ascii_digit() {
                return None;
            }
            digits.push(b as char);
        }
        while digits.len() < 9 {
            digits.push('0');
        }
        digits.parse::<u32>().ok()?
    };
    if neg {
        if abs_nanos == 0 {
            Some((-abs_secs, 0))
        } else {
            Some((-abs_secs - 1, 1_000_000_000 - abs_nanos))
        }
    } else {
        Some((abs_secs, abs_nanos))
    }
}

/// Port of `snowflake-sdk`'s `sf_timestamp.js::toString` + `datetime_format_converter.js::formatTagsMap`.
fn format_sf_timestamp(secs: i64, nanos: u32, scale: u32, offset_mins: i32, fmt: &str) -> String {
    let Some(dt_utc) = DateTime::<Utc>::from_timestamp(secs, nanos) else {
        return format!("{secs}");
    };
    let tz = FixedOffset::east_opt(offset_mins.saturating_mul(60))
        .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
    let dt = dt_utc.with_timezone(&tz);
    let sign = if offset_mins >= 0 { '+' } else { '-' };
    let abs_off = offset_mins.abs();
    let off_h = abs_off / 60;
    let off_m = abs_off % 60;
    let tzh = format!("{sign}{off_h:02}");
    let tzm = format!("{off_m:02}");
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const DY: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const TAGS: &[&str] = &[
        "YYYY", "YY", "MM", "MON", "DD", "DY", "HH24", "HH12", "HH", "AM", "PM", "MI", "SS",
        "TZH:TZM", "TZHTZM", "TZH", "TZM", "FF",
    ];

    let upper = fmt.to_ascii_uppercase();
    let bytes = fmt.as_bytes();
    let ubytes = upper.as_bytes();
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut pos = 0usize;
    let mut cur_scale = scale.min(9);
    while pos < bytes.len() {
        let mut matched: Option<&str> = None;
        for tag in TAGS {
            if ubytes[pos..].starts_with(tag.as_bytes()) {
                matched = Some(tag);
                break;
            }
        }
        let Some(tag) = matched else {
            let ch = fmt[pos..].chars().next().unwrap();
            out.push(ch);
            pos += ch.len_utf8();
            continue;
        };
        match tag {
            "YYYY" => out.push_str(&format!("{:04}", dt.year())),
            "YY" => out.push_str(&format!("{:02}", dt.year().rem_euclid(100))),
            "MM" => out.push_str(&format!("{:02}", dt.month())),
            "MON" => out.push_str(MON[(dt.month().saturating_sub(1) as usize).min(11)]),
            "DD" => out.push_str(&format!("{:02}", dt.day())),
            "DY" => out.push_str(DY[dt.weekday().num_days_from_monday() as usize]),
            "HH24" | "HH" => out.push_str(&format!("{:02}", dt.hour())),
            "HH12" => {
                let h = dt.hour() % 12;
                out.push_str(&format!("{:02}", if h == 0 { 12 } else { h }));
            }
            "AM" | "PM" => out.push_str(if dt.hour() < 12 { "AM" } else { "PM" }),
            "MI" => out.push_str(&format!("{:02}", dt.minute())),
            "SS" => out.push_str(&format!("{:02}", dt.second())),
            "TZH:TZM" => out.push_str(&format!("{tzh}:{tzm}")),
            "TZHTZM" => out.push_str(&format!("{tzh}{tzm}")),
            "TZH" => out.push_str(&tzh),
            "TZM" => out.push_str(&tzm),
            "FF" => {
                let mut advance = tag.len();
                if let Some(&d) = bytes.get(pos + tag.len()) {
                    if d.is_ascii_digit() {
                        cur_scale = (d - b'0') as u32;
                        advance += 1;
                    }
                }
                if cur_scale > 0 {
                    let div = 10u32.pow(9 - cur_scale);
                    let scaled = nanos / div;
                    out.push_str(&format!("{scaled:0width$}", width = cur_scale as usize));
                }
                pos += advance;
                continue;
            }
            _ => out.push_str(tag),
        }
        pos += tag.len();
    }
    out
}

fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

fn parse_sf_f64_or_null(s: &str) -> Value {
    let lower = s.to_ascii_lowercase();
    if matches!(lower.as_str(), "nan" | "inf" | "+inf" | "-inf" | "infinity" | "+infinity" | "-infinity") {
        return Value::Null;
    }
    match s.parse::<f64>() {
        Ok(f) if f.is_finite() => f64_to_json(f),
        Ok(_) => Value::Null,
        Err(_) => Value::String(s.to_string()),
    }
}

pub fn convert_sf_cell(col: &Value, raw: &Value) -> Value {
    convert_sf_cell_with_params(col, raw, &SfFormatParams::default())
}

pub fn convert_sf_cell_with_params(col: &Value, raw: &Value, params: &SfFormatParams) -> Value {
    let Some(s) = raw.as_str() else {
        return if raw.is_null() { Value::Null } else { raw.clone() };
    };
    let ctype = col
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("text")
        .to_ascii_lowercase();
    let scale = col.get("scale").and_then(Value::as_i64).unwrap_or(0).max(0) as u32;
    match ctype.as_str() {
        "fixed" => {
            if scale == 0 {
                // Intentional safety divergence from Node: preserve > 2^53-1 integers as exact strings.
                parse_safe_i64_or_string(s)
            } else {
                parse_sf_f64_or_null(s)
            }
        }
        "real" => parse_sf_f64_or_null(s),
        "boolean" => {
            if s.eq_ignore_ascii_case("true") || s == "1" {
                Value::Bool(true)
            } else if s.eq_ignore_ascii_case("false") || s == "0" {
                Value::Bool(false)
            } else {
                Value::String(s.to_string())
            }
        }
        "variant" | "object" | "array" | "map" => {
            crate::raw_json::parse_json_slice_js(s.as_bytes())
                .unwrap_or_else(|_| Value::String(s.to_string()))
        }
        "binary" => match decode_hex_bytes(s) {
            Some(bytes) => json!({ "type": "Buffer", "data": bytes }),
            None => Value::String(s.to_string()),
        },
        "date" => {
            if let Ok(days) = s.parse::<i64>() {
                if let Some(secs) = days.checked_mul(86_400) {
                    return Value::String(format_sf_timestamp(secs, 0, 0, 0, &params.date_output_format));
                }
            }
            Value::String(s.to_string())
        }
        "time" => {
            if let Some((secs, nanos)) = parse_epoch_secs_nanos_floor(s) {
                return Value::String(format_sf_timestamp(
                    secs,
                    nanos,
                    scale,
                    0,
                    &params.time_output_format,
                ));
            }
            Value::String(s.to_string())
        }
        "timestamp_ntz" => {
            let fmt = if !params.timestamp_ntz_output_format.is_empty() {
                &params.timestamp_ntz_output_format
            } else {
                &params.timestamp_output_format
            };
            if let Some((secs, nanos)) = parse_epoch_secs_nanos_floor(s) {
                return Value::String(format_sf_timestamp(secs, nanos, scale, 0, fmt));
            }
            Value::String(s.to_string())
        }
        "timestamp_ltz" => {
            let fmt = if !params.timestamp_ltz_output_format.is_empty() {
                &params.timestamp_ltz_output_format
            } else {
                &params.timestamp_output_format
            };
            if let Some((secs, nanos)) = parse_epoch_secs_nanos_floor(s) {
                let offset = jiff::Timestamp::from_second(secs).map_or(0, |time| params.timezone.to_offset(time).seconds() / 60);
                return Value::String(format_sf_timestamp(secs, nanos, scale, offset, fmt));
            }
            Value::String(s.to_string())
        }
        "timestamp_tz" => {
            let fmt = if !params.timestamp_tz_output_format.is_empty() {
                &params.timestamp_tz_output_format
            } else {
                &params.timestamp_output_format
            };
            if let Some((ts_part, off_s)) = s.split_once(' ') {
                if let (Some((secs, nanos)), Ok(off_raw)) =
                    (parse_epoch_secs_nanos_floor(ts_part), off_s.parse::<i32>())
                {
                    if (0..=2880).contains(&off_raw) {
                        let offset_mins = off_raw - 1440;
                        return Value::String(format_sf_timestamp(
                            secs,
                            nanos,
                            scale,
                            offset_mins,
                            fmt,
                        ));
                    }
                }
            }
            Value::String(s.to_string())
        }
        _ => Value::String(s.to_string()),
    }
}

/// The bytes of a statement that are neither in a comment nor in a quoted text.
fn sql_outside_quotes(sql: &str) -> Vec<(usize, u8)> {
    let bytes = sql.as_bytes();
    let end_of = |from: usize, end: &str| sql.get(from..).and_then(|rest| rest.find(end)).map_or(bytes.len(), |at| from + at + end.len());
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        i = match &bytes[i..] {
            [b'-', b'-', ..] | [b'/', b'/', ..] => end_of(i, "\n"),
            [b'/', b'*', ..] => end_of(i + 2, "*/"),
            [b'$', b'$', ..] => end_of(i + 2, "$$"),
            [quote @ (b'\'' | b'"'), ..] => {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j] != *quote {
                    j += if bytes[j] == b'\\' && *quote == b'\'' { 2 } else { 1 };
                }
                // So that two words beside a text don't become one.
                out.push((i, b'\''));
                (j + 1).min(bytes.len())
            }
            _ => {
                out.push((i, bytes[i]));
                i + 1
            }
        };
    }
    out
}

/// `INSERT … VALUES (…)` with its values for `rows` rows: one statement, so all rows are written or none. None for any other
/// statement.
fn insert_of_rows(sql: &str, rows: usize) -> Option<String> {
    let code = sql_outside_quotes(sql);
    let text: Vec<u8> = code.iter().map(|(_, byte)| byte.to_ascii_uppercase()).collect();
    let last = text.iter().rposition(|byte| !byte.is_ascii_whitespace() && *byte != b';')?;
    if text[last] != b')' || text[..last].contains(&b';') {
        return None;
    }
    let (mut depth, mut first) = (0usize, last + 1);
    for at in (0..=last).rev() {
        match text[at] {
            b')' => depth += 1,
            b'(' => depth = depth.checked_sub(1)?,
            _ => {}
        }
        if depth == 0 {
            first = at;
            break;
        }
    }
    let before = text.get(..first)?;
    let words: Vec<&[u8]> = before.split(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))).filter(|word| !word.is_empty()).collect();
    let is_insert = words.first() == Some(&&b"INSERT"[..])
        && words.last() == Some(&&b"VALUES"[..])
        && before.iter().rev().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'S')
        && !words.iter().any(|word| [&b"SELECT"[..], b"WITH", b"ALL", b"FIRST"].contains(word))
        && !before.contains(&b'?');
    if !is_insert {
        return None;
    }
    let values = &sql[code[first].0..=code[last].0];
    Some(format!("{}{}", &sql[..code[first].0], vec![values; rows].join(", ")))
}

/// The time zone and the formats that are set for the user. The answer to a statement doesn't name them.
async fn session_formats(ctx: &ConnectorContext<'_>, conn: &SfConn, jwt_cache: &mut SfJwtCache) -> Result<SfFormatParams, ConnectorError> {
    let (rows, _) = Box::pin(execute_sf_statement(ctx, conn, jwt_cache, "SHOW PARAMETERS IN SESSION", None, false, None)).await?;
    let params: Vec<Value> = rows
        .iter()
        .filter_map(|row| Some(json!({ "name": row.get("key")?, "value": row.get("value")? })))
        .collect();
    Ok(SfFormatParams::from_response(&json!({ "parameters": params })))
}

async fn execute_sf_statement(
    ctx: &ConnectorContext<'_>,
    conn: &SfConn,
    jwt_cache: &mut SfJwtCache,
    sql: &str,
    bindings: Option<Map<String, Value>>,
    writes: bool,
    max_rows: Option<usize>,
) -> Result<(Vec<Value>, Vec<Value>), ConnectorError> {
    let req_id = uuid::Uuid::new_v4().to_string();
    let submit_url = format!("{}/api/v2/statements?requestId={req_id}", conn.base_url);
    let mut body = Map::new();
    body.insert("statement".to_string(), json!(sql));
    // Omit `"timeout"` so Snowflake's own account/session STATEMENT_TIMEOUT_IN_SECONDS applies.
    body.insert("database".to_string(), json!(conn.database));
    body.insert("schema".to_string(), json!(conn.schema));
    body.insert("warehouse".to_string(), json!(conn.warehouse));
    if let Some(ref role) = conn.role {
        body.insert("role".to_string(), json!(role));
    }
    if let Some(b) = bindings.filter(|m| !m.is_empty()) {
        body.insert("bindings".to_string(), Value::Object(b));
    }
    let raw_body = Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap_or_default());
    let max_bytes = ctx.http_opts.max_response_bytes;
    let jwt = jwt_cache.get_or_refresh(ctx, conn)?.to_string();
    let mut resp = sf_send(ctx, &jwt, "POST", &submit_url, Some(raw_body), writes, REQUEST_TIMEOUT_MS).await?;
    if resp.status >= 400 {
        return Err(classify_sf_http_error(ctx, &resp, writes));
    }
    let mut payload_bytes = decode_sf_body(&resp, max_bytes)?;
    if payload_bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(unreadable_g16(VENDOR, NAME, writes, true));
    }
    let mut parsed: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| unreadable_g16(VENDOR, NAME, writes, false))?;

    // Async 202 polling loop — no artificial poll cap; waits until done, error, or cancel.
    let mut handle = parsed
        .get("statementHandle")
        .and_then(Value::as_str)
        .map(str::to_string);
    let mut polls = 0usize;
    while resp.status == 202 {
        let Some(ref h) = handle else {
            return Err(unreadable_g16(VENDOR, NAME, writes, false));
        };
        if is_cancelled(ctx) {
            cancel_sf_statement(ctx, conn, jwt_cache, h).await;
            return Err(cancelled_sf_err(writes));
        }
        let delay_ms = (200u64 * (1u64 << polls.min(3))).min(1_000);
        if sleep_retry_cancellable(ctx, delay_ms).await.is_err() {
            cancel_sf_statement(ctx, conn, jwt_cache, h).await;
            return Err(cancelled_sf_err(writes));
        }
        polls += 1;
        let poll_url = format!("{}/api/v2/statements/{h}", conn.base_url);
        resp = sf_get_with_retries(ctx, conn, jwt_cache, &poll_url, h, writes).await?;
        if resp.status >= 400 {
            return Err(classify_sf_http_error(ctx, &resp, writes));
        }
        payload_bytes = decode_sf_body(&resp, max_bytes)?;
        if payload_bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(unreadable_g16(VENDOR, NAME, writes, true));
        }
        parsed = serde_json::from_slice(&payload_bytes)
            .map_err(|_| unreadable_g16(VENDOR, NAME, writes, false))?;
        if handle.is_none() {
            handle = parsed
                .get("statementHandle")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
    }

    let meta = parsed
        .get("resultSetMetaData")
        .ok_or_else(|| unreadable_g16(VENDOR, NAME, writes, false))?;
    let row_type = meta
        .get("rowType")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let partition_count = meta
        .get("partitionInfo")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(1);
    let data0 = parsed
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| unreadable_g16(VENDOR, NAME, writes, false))?;
    let has_times = !data0.is_empty()
        && row_type.iter().any(|column| {
            let kind = column.get("type").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
            kind == "date" || kind.starts_with("time")
        });
    let fmt_params = if has_times && parsed.get("parameters").is_none() {
        // The statement has run; without the answer the times are in UTC, and say so.
        session_formats(ctx, conn, jwt_cache).await.unwrap_or_default()
    } else {
        SfFormatParams::from_response(&parsed)
    };

    let mut rows_out: Vec<Value> = Vec::new();
    let mut size_tracker = ResultSizeTracker::new();
    let collect_page = |page_rows: &[Value],
                        rows_out: &mut Vec<Value>,
                        size_tracker: &mut ResultSizeTracker|
     -> Result<(), ConnectorError> {
        for r in page_rows {
            if max_rows.is_some_and(|lim| rows_out.len() >= lim) {
                break;
            }
            let mut obj = Map::new();
            if let Some(cells) = r.as_array() {
                for (col, cell) in row_type.iter().zip(cells.iter()) {
                    let name = col.get("name").and_then(Value::as_str).unwrap_or("");
                    obj.insert(name.to_string(), convert_sf_cell_with_params(col, cell, &fmt_params));
                }
            }
            let val = Value::Object(obj);
            size_tracker.push_row(VENDOR, &val, false)?;
            rows_out.push(val);
        }
        Ok(())
    };

    collect_page(data0, &mut rows_out, &mut size_tracker)?;

    if partition_count > 1 && max_rows.is_none_or(|lim| rows_out.len() < lim) {
        if let Some(ref h) = handle {
            for p in 1..partition_count {
                if max_rows.is_some_and(|lim| rows_out.len() >= lim) {
                    break;
                }
                if is_cancelled(ctx) {
                    cancel_sf_statement(ctx, conn, jwt_cache, h).await;
                    return Err(cancelled_sf_err(writes));
                }
                let purl = format!("{}/api/v2/statements/{h}?partition={p}", conn.base_url);
                let presp = sf_get_with_retries(ctx, conn, jwt_cache, &purl, h, writes).await?;
                if presp.status >= 400 {
                    return Err(classify_sf_http_error(ctx, &presp, writes));
                }
                let pbytes = decode_sf_body(&presp, max_bytes)?;
                let pval: Value = serde_json::from_slice(&pbytes)
                    .map_err(|_| unreadable_g16(VENDOR, NAME, writes, false))?;
                let pdata = pval
                    .get("data")
                    .and_then(Value::as_array)
                    .ok_or_else(|| unreadable_g16(VENDOR, NAME, writes, false))?;
                collect_page(pdata, &mut rows_out, &mut size_tracker)?;
            }
        }
    }

    let columns: Vec<Value> = row_type
        .iter()
        .map(|c| {
            json!({
                "name": c.get("name").and_then(Value::as_str).unwrap_or(""),
                "type": c.get("type").and_then(Value::as_str).unwrap_or(""),
            })
        })
        .collect();
    Ok((rows_out, columns))
}

/// As many rows as Snowflake takes in one `VALUES`.
const MAX_ROWS_OF_VALUES: usize = 16_384;

/// The answer to a change is one row with "number of rows …": the numbers of all its statements together.
fn add_counts(before: &[Value], mut now: Vec<Value>) -> Vec<Value> {
    if let ([Value::Object(before)], [Value::Object(now)]) = (before, now.as_mut_slice()) {
        for (name, count) in now.iter_mut().filter(|(name, _)| name.to_ascii_lowercase().starts_with("number of ")) {
            if let (Some(a), Some(b)) = (before.get(name).and_then(Value::as_i64), count.as_i64()) {
                *count = json!(a + b);
            }
        }
    }
    now
}

/// Connection check: a statement that reads no table.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let conn = resolve_sf_conn(ctx)?;
    let mut jwt_cache = SfJwtCache::new(ctx, &conn)?;
    execute_sf_statement(ctx, &conn, &mut jwt_cache, "SELECT CURRENT_VERSION()", None, false, Some(1)).await.map(|_| ())
}

fn run_query<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sql = req_str_input(ctx, "query");
        if let Some(kw) = find_file_transfer_statement(sql) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!(
                    "Snowflake {kw} statement refused: file transfer commands are not allowed on the runner"
                ),
            ));
        }
        let max_rows = ctx
            .inputs
            .get("maxRows")
            .and_then(Value::as_u64)
            .unwrap_or(10_000) as usize;
        let conn = resolve_sf_conn(ctx)?;
        let mut jwt_cache = SfJwtCache::new(ctx, &conn)?;
        let writes = repeat_safety_of_sql(sql) != RepeatSafety::ReadOnly;
        let binds = ctx.inputs.get("binds").and_then(Value::as_array);

        let is_batch = binds.is_some_and(|arr| {
            if arr.is_empty() {
                return false;
            }
            let Some(first_len) = arr[0].as_array().map(Vec::len) else {
                return false;
            };
            first_len > 0
                && arr
                    .iter()
                    .all(|r| r.as_array().is_some_and(|a| a.len() == first_len))
        });

        let (rows, columns) = if is_batch {
            // The SQL API takes one value for each `?`, and no values at all in a request with a transaction. An INSERT becomes
            // one statement for all rows. Any other statement runs once for each row, and is not taken back when a later one fails.
            let rows_binds: Vec<&Vec<Value>> = binds.into_iter().flatten().filter_map(Value::as_array).collect();
            let total = rows_binds.len();
            let in_one = if insert_of_rows(sql, 1).is_some() { MAX_ROWS_OF_VALUES } else { 1 };
            let mut done = 0usize;
            let mut last_rows: Vec<Value> = Vec::new();
            let mut last_cols = Vec::new();
            for chunk in rows_binds.chunks(in_one) {
                let statement = if in_one > 1 { insert_of_rows(sql, chunk.len()) } else { None };
                let values: Vec<Value> = chunk.iter().flat_map(|row| row.iter().cloned()).collect();
                let result = if is_cancelled(ctx) {
                    Err(cancelled_sf_err(false))
                } else {
                    execute_sf_statement(ctx, &conn, &mut jwt_cache, statement.as_deref().unwrap_or(sql), Some(build_bindings(&values)), writes, Some(max_rows)).await
                };
                let (rows, cols) = match result {
                    Ok(result) => result,
                    Err(mut e) => {
                        if done > 0 && writes {
                            e.repeat_unsafe = true;
                            e.retryable = false;
                            e.message = format!(
                                "Snowflake batch binds: {done} of {total} row(s) were already applied before row {} failed (may have been carried out): {}",
                                done + 1,
                                e.message
                            );
                        }
                        return Err(e);
                    }
                };
                if writes {
                    if let Some(ref scope) = ctx.http_opts.effect_scope {
                        scope.note_write_applied();
                    }
                }
                done += chunk.len();
                last_rows = add_counts(&last_rows, rows);
                last_cols = cols;
            }
            (last_rows, last_cols)
        } else {
            let bm = binds.filter(|a| !a.is_empty()).map(|a| build_bindings(a));
            execute_sf_statement(ctx, &conn, &mut jwt_cache, sql, bm, writes, Some(max_rows)).await?
        };
        Ok(json!({ "rows": rows, "columns": columns }))
    })
}

fn run_insert_rows<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let db = req_str_input(ctx, "database");
        let schema = req_str_input(ctx, "schema");
        let table = req_str_input(ctx, "table");
        let rows = ctx
            .inputs
            .get("rows")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let conn = resolve_sf_conn(ctx)?;
        let mut jwt_cache = SfJwtCache::new(ctx, &conn)?;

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
        let qualified = format!("{}.{}.{}", quote_ident(db), quote_ident(schema), quote_ident(table));
        let col_list = cols.iter().map(|c| quote_ident(c)).collect::<Vec<_>>().join(", ");
        let placeholders = format!("({})", vec!["?"; cols.len()].join(", "));
        let values_clause = vec![placeholders.as_str(); rows.len()].join(", ");
        let sql = format!("INSERT INTO {qualified} ({col_list}) VALUES {values_clause}");
        let mut flat = Vec::with_capacity(rows.len() * cols.len());
        for r in &rows {
            for c in &cols {
                flat.push(r.get(c).cloned().unwrap_or(Value::Null));
            }
        }
        let bm = build_bindings(&flat);
        execute_sf_statement(ctx, &conn, &mut jwt_cache, &sql, Some(bm), true, None).await?;
        Ok(json!({ "insertedCount": rows.len() as i64 }))
    })
}

fn run_copy_into<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let db = req_str_input(ctx, "database");
        let schema = req_str_input(ctx, "schema");
        let table = req_str_input(ctx, "table");
        let stage_uri = req_str_input(ctx, "stageUri");
        let fmt_raw = req_str_input(ctx, "fileFormat");
        let fmt_upper = js_trim(fmt_raw).to_ascii_uppercase();
        if !ALLOWED_FORMATS.contains(&fmt_upper.as_str()) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!(
                    "Unsupported fileFormat \"{fmt_raw}\". Allowed: CSV, JSON, AVRO, ORC, PARQUET, XML"
                ),
            ));
        }
        let conn = resolve_sf_conn(ctx)?;
        let mut jwt_cache = SfJwtCache::new(ctx, &conn)?;
        let qualified = format!("{}.{}.{}", quote_ident(db), quote_ident(schema), quote_ident(table));
        let sql = format!(
            "COPY INTO {qualified} FROM '{}' FILE_FORMAT = (TYPE = '{fmt_upper}')",
            quote_literal(stage_uri),
        );
        let (rows, _) = execute_sf_statement(ctx, &conn, &mut jwt_cache, &sql, None, true, None).await?;
        let filtered: Vec<&Value> = rows
            .iter()
            .filter(|r| {
                let st = r
                    .get("status")
                    .or_else(|| r.get("STATUS"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                !st.to_ascii_lowercase().starts_with("copy executed with 0 files")
            })
            .collect();
        let mut files_loaded = 0i64;
        let mut rows_loaded = 0i64;
        for r in &filtered {
            let st = r
                .get("status")
                .or_else(|| r.get("STATUS"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if st.eq_ignore_ascii_case("LOADED") {
                files_loaded += 1;
                let n = r
                    .get("rows_loaded")
                    .or_else(|| r.get("ROWS_LOADED"))
                    .and_then(|v| match v {
                        Value::Number(num) => num.as_i64(),
                        Value::String(s) => s.parse::<i64>().ok(),
                        _ => None,
                    })
                    .unwrap_or(0);
                rows_loaded += n;
            }
        }
        let overall = if filtered.is_empty() {
            "NO_FILES"
        } else if files_loaded as usize == filtered.len() {
            "LOADED"
        } else {
            "PARTIAL"
        };
        Ok(json!({
            "filesLoaded": files_loaded,
            "rowsLoaded": rows_loaded,
            "status": overall,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        ConnectorStepEntry {
            component_id: "snowflake.snowflake-query",
            version: 6,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(sf_query_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(run_query),
        },
        ConnectorStepEntry {
            component_id: "snowflake.snowflake-insert-rows",
            version: 4,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Unsafe),
            event_filter: None,
            runner: ConnectorRunner::Native(run_insert_rows),
        },
        ConnectorStepEntry {
            component_id: "snowflake.snowflake-copy-into",
            version: 3,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Idempotent),
            event_filter: None,
            runner: ConnectorRunner::Native(run_copy_into),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_insert_takes_many_rows_and_other_statements_do_not() {
        for (sql, expected) in [
            ("INSERT INTO t (a, b) VALUES (?, ?)", Some("INSERT INTO t (a, b) VALUES (?, ?), (?, ?)")),
            ("insert into \"my (t)\" values(lower(?), ')' /* ) */, ?) ; -- end", Some("insert into \"my (t)\" values(lower(?), ')' /* ) */, ?), (lower(?), ')' /* ) */, ?)")),
            ("INSERT INTO t SELECT * FROM VALUES (?)", None),
            ("INSERT INTO t (a) VALUES (?), (?) RETURNING", None),
            ("INSERT INTO t (a) VALUES (1), (?)", None),
            ("INSERT INTO t (a) VALUES (?); DELETE FROM t WHERE a IN (?)", None),
            ("UPDATE t SET a = (?)", None),
            ("INSERT ALL INTO t VALUES (?)", None),
            ("-- INSERT INTO t VALUES (?)", None),
            ("INSERT INTO t VALUES (?", None),
            ("", None),
            ("INSERT INTO é VALUES ('ü', ?)", Some("INSERT INTO é VALUES ('ü', ?), ('ü', ?)")),
        ] {
            assert_eq!(insert_of_rows(sql, 2).as_deref(), expected, "{sql}");
        }
    }
}
