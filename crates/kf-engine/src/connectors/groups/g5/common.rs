//! Shared helpers for Google Workspace and Google APIs (Group G5).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::connectors::groups::g2::common::{cred_str, req_str_input, unreadable_answer};
use crate::connectors::groups::g3::common::{g3_transport_err, send_g3_http};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::rate_limit_wait::{is_without_answer, sleep_retry_cancellable};
use crate::connectors::registry::ConnectorContext;
use crate::http_guard::guarded_fetch;
use crate::runtime_services::ResolvedConnectorCreds;

const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_TOKEN_EXPIRY_SAFETY_MS: i64 = 60_000;
const GOOGLE_TOKEN_DEFAULT_EXPIRES_IN_SEC: i64 = 3_600;
const GOOGLE_TOKEN_CACHE_MAX_ENTRIES: usize = 512;

fn google_scope_full(name: &str) -> String {
    if name.starts_with("https:") {
        name.to_string()
    } else {
        format!("https://www.googleapis.com/auth/{name}")
    }
}

/// Port of `_google-oauth-resolver.ts::INCLUDED_SCOPES`: broad scopes and the
/// narrower step scopes that Google accepts them for.
fn included_scopes(scope: &str) -> &'static [&'static str] {
    match scope {
        "https://www.googleapis.com/auth/calendar" => &[
            "https://www.googleapis.com/auth/calendar.events",
            "https://www.googleapis.com/auth/calendar.events.readonly",
        ],
        "https://www.googleapis.com/auth/calendar.readonly"
        | "https://www.googleapis.com/auth/calendar.events" => {
            &["https://www.googleapis.com/auth/calendar.events.readonly"]
        }
        "https://www.googleapis.com/auth/drive" => &[
            "https://www.googleapis.com/auth/drive.readonly",
            "https://www.googleapis.com/auth/drive.file",
            "https://www.googleapis.com/auth/documents",
            "https://www.googleapis.com/auth/documents.readonly",
            "https://www.googleapis.com/auth/spreadsheets",
            "https://www.googleapis.com/auth/spreadsheets.readonly",
            "https://www.googleapis.com/auth/presentations",
            "https://www.googleapis.com/auth/presentations.readonly",
        ],
        "https://www.googleapis.com/auth/drive.readonly" => &[
            "https://www.googleapis.com/auth/documents.readonly",
            "https://www.googleapis.com/auth/spreadsheets.readonly",
            "https://www.googleapis.com/auth/presentations.readonly",
        ],
        "https://www.googleapis.com/auth/documents" => {
            &["https://www.googleapis.com/auth/documents.readonly"]
        }
        "https://www.googleapis.com/auth/spreadsheets" => {
            &["https://www.googleapis.com/auth/spreadsheets.readonly"]
        }
        "https://www.googleapis.com/auth/presentations" => {
            &["https://www.googleapis.com/auth/presentations.readonly"]
        }
        "https://mail.google.com/" => &[
            "https://www.googleapis.com/auth/gmail.modify",
            "https://www.googleapis.com/auth/gmail.readonly",
            "https://www.googleapis.com/auth/gmail.send",
        ],
        "https://www.googleapis.com/auth/gmail.modify" => &[
            "https://www.googleapis.com/auth/gmail.readonly",
            "https://www.googleapis.com/auth/gmail.send",
        ],
        "https://www.googleapis.com/auth/contacts" => {
            &["https://www.googleapis.com/auth/contacts.readonly"]
        }
        "https://www.googleapis.com/auth/chat.messages" => &[
            "https://www.googleapis.com/auth/chat.messages.readonly",
            "https://www.googleapis.com/auth/chat.messages.create",
        ],
        "https://www.googleapis.com/auth/chat.spaces" => {
            &["https://www.googleapis.com/auth/chat.spaces.readonly"]
        }
        "https://www.googleapis.com/auth/analytics" => {
            &["https://www.googleapis.com/auth/analytics.readonly"]
        }
        _ => &[],
    }
}

/// Port of `_google-oauth-resolver.ts::assertGoogleOAuth2Usable`.
pub fn assert_google_oauth2_usable(
    conn: &ResolvedConnectorCreds,
    component_name: &str,
    connector_instance_id: &str,
    required_scopes: &[&str],
) -> Result<(), ConnectorError> {
    let has_access = !cred_str(conn, "accessToken").is_empty();
    let has_refresh = !cred_str(conn, "refreshToken").is_empty();
    if !has_access && !has_refresh {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            "google",
            format!(
                "{component_name}: resolver returned neither accessToken (BYO) nor refreshToken (platform) for connector-instance {connector_instance_id}"
            ),
        ));
    }

    let mut granted: HashSet<String> = HashSet::new();
    if let Some(arr) = conn.creds.get("grantedScopes").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                for &inc in included_scopes(s) {
                    granted.insert(inc.to_string());
                }
                granted.insert(s.to_string());
            }
        }
    }

    let mut missing: Vec<String> = Vec::new();
    for &req in required_scopes {
        let full_req = google_scope_full(req);
        if !granted.contains(&full_req) {
            missing.push(full_req);
        }
    }
    if !missing.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            "google",
            format!(
                "Component \"{component_name}\" requires Google scope(s) the connected account hasn't granted: {}. Re-connect the Google account in Settings → Connectors to consent to the missing permissions.",
                missing.join(", ")
            ),
        ));
    }
    Ok(())
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct GoogleTokenCacheKey {
    flow_run_id: String,
    conn_id: String,
    cred_hash: [u8; 32],
    token_origin_override: String,
}

#[derive(Clone)]
struct CachedGoogleToken {
    access_token: String,
    expires_at_ms: i64,
}

struct GoogleTokenCacheSlot {
    last_used_ms: i64,
    lock: Arc<tokio::sync::Mutex<Option<CachedGoogleToken>>>,
}

fn google_token_cache_slot(
    key: GoogleTokenCacheKey,
    now_ms: i64,
) -> Arc<tokio::sync::Mutex<Option<CachedGoogleToken>>> {
    let map_mutex = GOOGLE_TOKEN_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(slot) = map.get_mut(&key) {
        slot.last_used_ms = now_ms;
        return Arc::clone(&slot.lock);
    }
    if map.len() >= GOOGLE_TOKEN_CACHE_MAX_ENTRIES {
        // Evict the least-recently-used idle slot (never drop a slot currently locked by a mint).
        if let Some(evict_key) = map
            .iter()
            .filter(|(_, v)| Arc::strong_count(&v.lock) == 1)
            .min_by_key(|(_, v)| v.last_used_ms)
            .map(|(k, _)| k.clone())
        {
            map.remove(&evict_key);
        }
    }
    let lock = Arc::new(tokio::sync::Mutex::new(None));
    map.insert(
        key,
        GoogleTokenCacheSlot {
            last_used_ms: now_ms,
            lock: Arc::clone(&lock),
        },
    );
    lock
}

fn redact_token_detail(raw: &str, client_secret: &str, refresh_token: &str) -> String {
    // Redact first, then truncate so a secret spanning the 200-char boundary never leaks (31b.2).
    let mut out = redact_google(raw);
    if !client_secret.is_empty() {
        out = out.replace(client_secret, "[redacted]");
    }
    if !refresh_token.is_empty() {
        out = out.replace(refresh_token, "[redacted]");
    }
    out.chars().take(200).collect()
}

/// Remove any cached platform-OAuth token for `(ctx.flow_run_id, connectorInstanceId)`
/// so a subsequent retry/step after a 401 mints a fresh token (Job 31b.3).
pub fn forget_google_oauth_token(ctx: &ConnectorContext<'_>) {
    if ctx.flow_run_id.is_empty() {
        return;
    }
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    if conn_id.is_empty() {
        return;
    }
    if let Some(map_mutex) = google_token_cache_map() {
        let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|k, _| !(k.flow_run_id == ctx.flow_run_id && k.conn_id == conn_id));
    }
}

fn google_token_cache_map(
) -> Option<&'static std::sync::Mutex<HashMap<GoogleTokenCacheKey, GoogleTokenCacheSlot>>> {
    GOOGLE_TOKEN_CACHE.get()
}

static GOOGLE_TOKEN_CACHE: OnceLock<
    std::sync::Mutex<HashMap<GoogleTokenCacheKey, GoogleTokenCacheSlot>>,
> = OnceLock::new();

/// Port of `_google-oauth-resolver.ts::mintGoogleAccessToken` using `guarded_fetch`
/// with redirects disabled so `client_secret` and `refresh_token` never leave Google.
async fn mint_google_access_token(
    ctx: &ConnectorContext<'_>,
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> Result<(String, i64), ConnectorError> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", client_id)
        .append_pair("client_secret", client_secret)
        .append_pair("refresh_token", refresh_token)
        .append_pair("grant_type", "refresh_token")
        .finish();
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    let mut opts = ctx.http_opts.clone();
    opts.max_redirects = 0;
    opts.timeout = Duration::from_secs(30);
    opts.cancel_rx = ctx.cancel_rx.clone();

    let resp = guarded_fetch(
        GOOGLE_TOKEN_URL,
        "POST",
        headers,
        Some(Bytes::from(body)),
        &opts,
        ctx.witness,
    )
    .await
    .map_err(|e| g3_transport_err("google", e, false))?;

    if resp.status >= 400 {
        let text = String::from_utf8_lossy(&resp.body);
        let detail = redact_token_detail(&text, client_secret, refresh_token);
        let mut err = match resp.status {
            400 | 401 | 403 => ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                "google",
                format!("Google token refresh failed: HTTP {} {detail}", resp.status),
            ),
            429 => {
                let mut e = ConnectorError::plain(
                    "CONNECTOR_RATE_LIMITED",
                    "google",
                    format!("Google token refresh rate-limited: HTTP 429 {detail}"),
                );
                e.retryable = true;
                e.retry_after_ms = parse_retry_after_ms_at(
                    resp.headers.get("retry-after").map(String::as_str),
                    ctx.now_ms(),
                );
                e
            }
            s if s >= 500 => {
                let mut e = ConnectorError::plain(
                    "CONNECTOR_NETWORK_ERROR",
                    "google",
                    format!("Google token refresh failed: HTTP {s} {detail}"),
                );
                e.retryable = true;
                e
            }
            s => ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                "google",
                format!("Google token refresh failed: HTTP {s} {detail}"),
            ),
        };
        err.status = Some(resp.status);
        return Err(err);
    }

    let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or_else(|_| Value::Object(Default::default()));
    let access_token = parsed
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                "google",
                "Google token refresh returned no access_token",
            )
        })?
        .to_string();
    let expires_in_sec = parsed
        .get("expires_in")
        .and_then(Value::as_i64)
        .filter(|&v| v > 0)
        .unwrap_or(GOOGLE_TOKEN_DEFAULT_EXPIRES_IN_SEC);
    Ok((access_token, expires_in_sec))
}

/// Port of `_google-oauth-resolver.ts::googleOAuth2BearerToken` with a single-flight
/// per-`(flow_run_id, connector_instance_id)` cache for platform-OAuth refresh tokens.
pub async fn google_oauth2_bearer_token(
    ctx: &ConnectorContext<'_>,
    conn: &ResolvedConnectorCreds,
    component_name: &str,
    connector_instance_id: &str,
    required_scopes: &[&str],
) -> Result<String, ConnectorError> {
    assert_google_oauth2_usable(conn, component_name, connector_instance_id, required_scopes)?;

    let byo_token = cred_str(conn, "accessToken");
    if !byo_token.is_empty() {
        return Ok(byo_token.to_string());
    }

    let client_id = std::env::var("GOOGLE_CLIENT_ID").unwrap_or_default();
    let client_secret = std::env::var("GOOGLE_CLIENT_SECRET").unwrap_or_default();
    if client_id.is_empty() || client_secret.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            "google",
            "No Google OAuth client credentials available. Set GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET env vars on the runner worker for platform-OAuth Google instances.",
        ));
    }

    let refresh_token = cred_str(conn, "refreshToken");
    if refresh_token.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            "google",
            "Platform Google ConnectorInstance has no refreshToken.",
        ));
    }

    if ctx.flow_run_id.is_empty() {
        let (tok, _) = mint_google_access_token(ctx, &client_id, &client_secret, refresh_token).await?;
        return Ok(tok);
    }

    let mut hasher = Sha256::new();
    hasher.update(client_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(client_secret.as_bytes());
    hasher.update([0u8]);
    hasher.update(refresh_token.as_bytes());
    let cred_hash: [u8; 32] = hasher.finalize().into();

    let token_origin_override = ctx
        .http_opts
        .test_origin_rewrites
        .get("https://oauth2.googleapis.com")
        .cloned()
        .unwrap_or_default();
    let key = GoogleTokenCacheKey {
        flow_run_id: ctx.flow_run_id.to_string(),
        conn_id: connector_instance_id.to_string(),
        cred_hash,
        token_origin_override,
    };

    let now_ms = ctx.now_ms();
    let slot = google_token_cache_slot(key, now_ms);
    let mut guard = slot.lock().await;
    let check_now = ctx.now_ms();
    if let Some(cached) = guard.as_ref() {
        if check_now < cached.expires_at_ms - GOOGLE_TOKEN_EXPIRY_SAFETY_MS {
            return Ok(cached.access_token.clone());
        }
    }
    let (access_token, expires_in_sec) =
        mint_google_access_token(ctx, &client_id, &client_secret, refresh_token).await?;
    let minted_at = ctx.now_ms();
    *guard = Some(CachedGoogleToken {
        access_token: access_token.clone(),
        expires_at_ms: minted_at.saturating_add(expires_in_sec.saturating_mul(1_000)),
    });
    Ok(access_token)
}

pub fn redact_google(s: &str) -> String {
    static RE_JSON: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_JSON
        .get_or_init(|| Regex::new(r#""(refresh_token|access_token|client_secret)"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(s, r#""$1":"[redacted]""#);
    RE_BEARER
        .get_or_init(|| Regex::new(r"Authorization:\s*Bearer\s+[A-Za-z0-9\-._~+/]+=*").unwrap())
        .replace_all(&s1, "Authorization: Bearer [redacted]")
        .into_owned()
}

/// Resolve `GOOGLE_OAUTH2` credentials, enforce `required_scopes`, and exchange
/// platform-OAuth `refreshToken` (cached per run + connection) matching `_google-oauth-resolver.ts`.
pub async fn resolve_google_oauth<'a>(
    ctx: &'a ConnectorContext<'_>,
    vendor: &str,
    component_class: &str,
    required_scopes: &[&str],
) -> Result<(&'a ResolvedConnectorCreds, ConnectorAuth), ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    let Some(conn) = ctx.connection else {
        return Err(ConnectorError::plain(
            "ENGINE_VERTEX_FAILED",
            vendor,
            format!("Connector instance not found: {conn_id}"),
        ));
    };
    if conn.auth_type != "GOOGLE_OAUTH2" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            vendor,
            format!("{component_class}: expected GOOGLE_OAUTH2 ConnectorInstance, got {}", conn.auth_type),
        ));
    }
    let tok = google_oauth2_bearer_token(ctx, conn, component_class, &conn_id, required_scopes).await?;
    let auth = ConnectorAuth::Bearer(tok);
    Ok((conn, auth))
}

const USAGE_LIMIT_REASONS: &[&str] = &[
    "rateLimitExceeded",
    "userRateLimitExceeded",
    "quotaExceeded",
    "dailyLimitExceeded",
    "sharingRateLimitExceeded",
    "RATE_LIMIT_EXCEEDED",
];

/// Port of `_google-shared.ts::googleStatus`: map 403 usage-limit reasons to 429.
pub fn google_status(status: u16, parsed: Option<&Value>) -> u16 {
    if status != 403 {
        return status;
    }
    let Some(err_obj) = parsed.and_then(|v| prop(v, "error")) else {
        return status;
    };
    for key in ["errors", "details"] {
        if let Some(arr) = err_obj.get(key).and_then(Value::as_array) {
            for entry in arr {
                if entry
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(|r| USAGE_LIMIT_REASONS.contains(&r))
                {
                    return 429;
                }
            }
        }
    }
    status
}

pub fn wrap_google_http(
    vendor: &str,
    status: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
    now_ms: i64,
    api_err_5xx: bool,
) -> ConnectorError {
    wrap_google_http_ex(vendor, status, headers, body, now_ms, api_err_5xx, api_err_5xx || vendor == "gmail")
}

pub fn wrap_google_http_ex(
    vendor: &str,
    status: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
    now_ms: i64,
    api_err_5xx: bool,
    is_gaxios: bool,
) -> ConnectorError {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let eff_status = google_status(status, parsed.as_ref());
    let raw_msg = parsed
        .as_ref()
        .and_then(|v| {
            prop(v, "error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .or_else(|| {
                    if is_gaxios {
                        v.get("error").and_then(Value::as_str)
                    } else {
                        None
                    }
                })
        })
        .map(redact_google)
        .unwrap_or_else(|| format!("HTTP {eff_status}"));
    let mut err = match eff_status {
        401 | 403 => ConnectorError::plain("CONNECTOR_AUTH_FAILED", vendor, raw_msg),
        429 => {
            let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", vendor, raw_msg);
            e.retryable = true;
            e.retry_after_ms = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
            e
        }
        404 => ConnectorError::plain("CONNECTOR_API_ERROR", vendor, raw_msg),
        s if s >= 500 => {
            let code = if api_err_5xx {
                "CONNECTOR_API_ERROR"
            } else {
                "CONNECTOR_NETWORK_ERROR"
            };
            let mut e = ConnectorError::plain(code, vendor, raw_msg);
            e.retryable = true;
            e
        }
        _ => ConnectorError::plain("CONNECTOR_API_ERROR", vendor, raw_msg),
    };
    err.status = Some(eff_status);
    err
}

/// Issue a JSON Google API request (matching `assertReadableGoogleAnswer`).
#[allow(clippy::too_many_arguments)]
pub async fn google_json_req(
    ctx: &ConnectorContext<'_>,
    vendor: &str,
    display: &str,
    auth: &ConnectorAuth,
    method: &str,
    url: &str,
    extra_headers: HashMap<String, String>,
    body: Option<Bytes>,
    api_err_5xx: bool,
) -> Result<Value, ConnectorError> {
    let writes = !matches!(method, "GET" | "HEAD");
    let is_gaxios = api_err_5xx || vendor == "gmail";
    google_json_req_ex(
        ctx,
        vendor,
        display,
        auth,
        method,
        url,
        extra_headers,
        body,
        writes,
        is_gaxios,
        api_err_5xx,
    )
    .await
}

/// `noResponseRetries` of gaxios, the client in the SDKs of Google.
pub const GAXIOS_TRIES_WITHOUT_ANSWER: usize = 2;

/// `getNextRetryDelay` of gaxios: 100 ms, 500 ms, 1.5 s. It does not read `Retry-After`.
pub async fn wait_like_gaxios(ctx: &ConnectorContext<'_>, vendor: &str, attempt: usize) -> Result<(), ConnectorError> {
    let delay = if attempt == 0 { 100 } else { ((1u64 << attempt) - 1) * 500 };
    sleep_retry_cancellable(ctx, delay).await.map_err(|e| g3_transport_err(vendor, e, false))
}

/// Issue a JSON Google API request with explicit read/write and gaxios flags.
#[allow(clippy::too_many_arguments)]
pub async fn google_json_req_ex(
    ctx: &ConnectorContext<'_>,
    vendor: &str,
    display: &str,
    auth: &ConnectorAuth,
    method: &str,
    url: &str,
    extra_headers: HashMap<String, String>,
    body: Option<Bytes>,
    writes: bool,
    is_gaxios: bool,
    api_err_5xx: bool,
) -> Result<Value, ConnectorError> {
    let can_gaxios_retry = is_gaxios && matches!(method, "GET" | "HEAD" | "DELETE" | "PUT");
    let max_attempts = if can_gaxios_retry { 3usize } else { 0usize };
    for attempt in 0..=max_attempts {
        let mut hdrs = extra_headers.clone();
        if !hdrs.keys().any(|k| k.eq_ignore_ascii_case("accept")) {
            hdrs.insert("Accept".to_string(), "*/*".to_string());
        }
        if body.is_some() && !hdrs.keys().any(|k| k.eq_ignore_ascii_case("content-type")) {
            hdrs.insert("Content-Type".to_string(), "application/json".to_string());
        }
        let reply = match send_g3_http(ctx, method, url, hdrs, body.clone(), Some(auth)).await {
            Err(e) if can_gaxios_retry && attempt < GAXIOS_TRIES_WITHOUT_ANSWER && is_without_answer(&e) => {
                wait_like_gaxios(ctx, vendor, attempt).await?;
                continue;
            }
            answer => answer.map_err(|e| g3_transport_err(vendor, e, writes))?,
        };
        if reply.status >= 400 {
            if reply.status == 401 {
                forget_google_oauth_token(ctx);
            }
            if can_gaxios_retry
                && (matches!(reply.status, 408 | 429) || reply.status >= 500)
                && attempt < max_attempts
            {
                wait_like_gaxios(ctx, vendor, attempt).await?;
                continue;
            }
            return Err(wrap_google_http_ex(
                vendor,
                reply.status,
                &reply.headers,
                &reply.body,
                ctx.now_ms(),
                api_err_5xx,
                is_gaxios,
            ));
        }
        if method == "DELETE" && (reply.status == 204 || reply.body.is_empty()) {
            return Ok(Value::Null);
        }
        if reply.status == 204 {
            if writes {
                return Ok(Value::Null);
            }
            return Err(unreadable_answer(vendor, display, false, true));
        }
        if reply.body.is_empty() {
            return Err(unreadable_answer(vendor, display, writes, true));
        }
        let val: Value = serde_json::from_slice(&reply.body)
            .map_err(|_| unreadable_answer(vendor, display, writes, false))?;
        if method == "DELETE" && reply.status == 200 && val == Value::String(String::new()) {
            return Ok(Value::Null);
        }
        if !writes && (val.is_null() || val == Value::String(String::new())) {
            return Err(unreadable_answer(vendor, display, false, true));
        }
        if !val.is_object() {
            return Err(unreadable_answer(vendor, display, writes, false));
        }
        if method == "DELETE" && val.as_object().is_some_and(|m| !m.is_empty()) {
            return Err(unreadable_answer(vendor, display, true, false));
        }
        return Ok(val);
    }
    Err(unreadable_answer(vendor, display, writes, false))
}

pub fn g_str(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").to_string()
}

pub fn g_list<'a>(
    vendor: &str,
    display: &str,
    data: &'a Value,
    key: &str,
) -> Result<&'a Vec<Value>, ConnectorError> {
    static EMPTY: Vec<Value> = Vec::new();
    match data.get(key) {
        Some(Value::Array(a)) => Ok(a),
        None | Some(Value::Null) => Ok(&EMPTY),
        _ => Err(unreadable_answer(vendor, display, false, false)),
    }
}

/// Port of Node's `listOrLeftOut`: accept an array at `key`, `null`, or absent `key` when every
/// present key is in `allowed_others` (and at least one key is present when `!bare`).
pub fn g_list_or_left_out<'a>(
    vendor: &str,
    display: &str,
    data: &'a Value,
    key: &str,
    allowed_others: &[&str],
    bare: bool,
) -> Result<&'a Vec<Value>, ConnectorError> {
    static EMPTY: Vec<Value> = Vec::new();
    match data.get(key) {
        Some(Value::Array(a)) => Ok(a),
        Some(Value::Null) => Ok(&EMPTY),
        Some(_) => Err(unreadable_answer(vendor, display, false, false)),
        None => {
            let Some(obj) = data.as_object() else {
                return Err(unreadable_answer(vendor, display, false, false));
            };
            if obj.is_empty() {
                return if bare {
                    Ok(&EMPTY)
                } else {
                    Err(unreadable_answer(vendor, display, false, false))
                };
            }
            if obj.keys().any(|k| allowed_others.contains(&k.as_str())) {
                Ok(&EMPTY)
            } else {
                Err(unreadable_answer(vendor, display, false, false))
            }
        }
    }
}

pub fn g_written_id(vendor: &str, display: &str, v: Option<&Value>) -> Result<String, ConnectorError> {
    v.and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| unreadable_answer(vendor, display, true, false))
}

pub fn str_or_csv_list(ctx: &ConnectorContext<'_>, key: &str) -> Vec<String> {
    match ctx.inputs.get(key) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(crate::input_schema::js_trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(crate::input_schema::js_trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}
