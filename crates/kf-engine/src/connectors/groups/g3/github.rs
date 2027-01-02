//! Group G3: GitHub (9 actions, replacing `@octokit/rest` over guarded HTTP).

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::connectors::groups::g12::common::sign_rs256_jwt;
use crate::connectors::groups::g2::common::{
    action_entry, build_query, cred_str, opt_i64_input, opt_nonempty_str, path_seg,
    req_str_input,
};
use crate::connectors::groups::g3::common::{
    g3_arr, g3_str, g3_transport_err, resolve_g3_conn, send_g3_http,
};
use crate::connectors::helpers::{require_auth_type, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    encode_uri_component_rfc3986, passthrough_entry, run_passthrough_dynamic,
    validate_passthrough_path, PassthroughDescriptor,
};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::http_guard::{guarded_fetch, EffectWitness, HttpGuardError, HttpGuardOptions};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "github";
const BASE: &str = "https://api.github.com";
const GH_APP_EXPIRY_SAFETY_MS: i64 = 60_000;
const GH_APP_DEFAULT_TTL_MS: i64 = 3_600_000;
const GH_APP_CACHE_MAX_ENTRIES: usize = 512;

/// Normalize escaped `\\n` sequences in a GitHub App PEM private key to real newlines (matching Node).
pub fn normalize_github_pem(raw: &str) -> String {
    raw.replace("\\n", "\n")
}

#[derive(Debug, Clone)]
pub struct GitHubAppMintResult {
    pub token: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone)]
pub enum GitHubAppMintError {
    Jwt(String),
    InvalidInstallationId,
    Http { status: u16, message: String },
    BadBody,
    Transport { message: String, jwt: String },
}

/// Shared GitHub App JWT sign + installation token exchange used by BOTH typed steps,
/// `github_api_request` passthrough, and the `probe` credential-test adapter (Job 33.11).
/// Disables redirects so the signed App JWT never leaves `api.github.com`.
pub async fn mint_github_app_token_raw(
    app_id: &str,
    private_key: &str,
    installation_id: &str,
    http_opts: &HttpGuardOptions,
    witness: &EffectWitness,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    now_ms: i64,
) -> Result<GitHubAppMintResult, GitHubAppMintError> {
    if installation_id.is_empty() || !installation_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GitHubAppMintError::InvalidInstallationId);
    }
    let normalized_pem = normalize_github_pem(private_key);
    let now_sec = (now_ms / 1000).max(0) as u64;
    let claims = json!({
        "iat": now_sec.saturating_sub(60),
        "exp": now_sec + 600,
        "iss": app_id,
    });
    let jwt = sign_rs256_jwt(&normalized_pem, &claims)
        .map_err(|e| GitHubAppMintError::Jwt(e.replace(&normalized_pem, "[REDACTED]")))?;
    let auth_val = format!("bearer {jwt}");
    let url = format!(
        "{BASE}/app/installations/{}/access_tokens",
        encode_uri_component_rfc3986(installation_id)
    );
    let mut headers = HashMap::new();
    headers.insert("accept".to_string(), "application/vnd.github.v3+json".to_string());
    headers.insert("authorization".to_string(), auth_val.clone());
    let mut opts = http_opts.clone();
    opts.max_redirects = 0;
    opts.timeout = Duration::from_secs(30);
    opts.cancel_rx = cancel_rx;
    opts.credential_headers.insert("authorization".to_string(), auth_val);

    let resp = guarded_fetch(&url, "POST", headers, None, &opts, witness)
        .await
        .map_err(|err| {
            let msg = match err {
                HttpGuardError::Timeout(_) => "ETIMEDOUT: request timed out".to_string(),
                HttpGuardError::InvalidHeader(_) => {
                    "A header contains a line break or another character that isn't allowed.".to_string()
                }
                HttpGuardError::InvalidUrl(e) => format!("Invalid URL: {e}"),
                other => format!("fetch failed: {other}"),
            };
            GitHubAppMintError::Transport {
                message: redact_gh(&msg.replace(&jwt, "[REDACTED]")),
                jwt: jwt.clone(),
            }
        })?;
    if !(200..300).contains(&resp.status) {
        let text = String::from_utf8_lossy(&resp.body);
        let raw_msg = serde_json::from_slice::<Value>(&resp.body)
            .ok()
            .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| format!("Unknown error: {text}"));
        let clean = redact_gh(&raw_msg.replace(&jwt, "[REDACTED]"));
        return Err(GitHubAppMintError::Http {
            status: resp.status,
            message: clean,
        });
    }
    let parsed: Value = serde_json::from_slice(&resp.body).map_err(|_| GitHubAppMintError::BadBody)?;
    let Some(token) = parsed
        .get("token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return Err(GitHubAppMintError::BadBody);
    };
    let expires_at_ms = parsed
        .get("expires_at")
        .and_then(Value::as_str)
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.timestamp_millis())
        .unwrap_or_else(|| now_ms.saturating_add(GH_APP_DEFAULT_TTL_MS));
    Ok(GitHubAppMintResult { token, expires_at_ms })
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct GhAppCacheKey {
    app_id: String,
    installation_id: String,
    pem_hash: [u8; 32],
    origin_override: String,
}

struct GhAppCacheSlot {
    last_used_ms: i64,
    lock: Arc<tokio::sync::Mutex<Option<GitHubAppMintResult>>>,
}

static GH_APP_CACHE: OnceLock<std::sync::Mutex<HashMap<GhAppCacheKey, GhAppCacheSlot>>> =
    OnceLock::new();

fn gh_app_cache_key(
    app_id: &str,
    private_key: &str,
    installation_id: &str,
    http_opts: &HttpGuardOptions,
) -> GhAppCacheKey {
    let normalized = normalize_github_pem(private_key);
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    let pem_hash: [u8; 32] = hasher.finalize().into();
    let origin_override = http_opts
        .test_origin_rewrites
        .get(BASE)
        .cloned()
        .unwrap_or_default();
    GhAppCacheKey {
        app_id: app_id.to_string(),
        installation_id: installation_id.to_string(),
        pem_hash,
        origin_override,
    }
}

fn gh_app_cache_slot(
    key: GhAppCacheKey,
    now_ms: i64,
) -> Arc<tokio::sync::Mutex<Option<GitHubAppMintResult>>> {
    let map_mutex = GH_APP_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(slot) = map.get_mut(&key) {
        slot.last_used_ms = now_ms;
        return Arc::clone(&slot.lock);
    }
    if map.len() >= GH_APP_CACHE_MAX_ENTRIES
        && let Some(evict_key) = map
            .iter()
            .filter(|(_, v)| Arc::strong_count(&v.lock) == 1)
            .min_by_key(|(_, v)| v.last_used_ms)
            .map(|(k, _)| k.clone())
    {
        map.remove(&evict_key);
    }
    let lock = Arc::new(tokio::sync::Mutex::new(None));
    map.insert(
        key,
        GhAppCacheSlot {
            last_used_ms: now_ms,
            lock: Arc::clone(&lock),
        },
    );
    lock
}

/// Remove a cached GitHub App installation token after a 401 so the next call re-mints (31b.3/33.11).
pub fn forget_github_app_token(conn: &ResolvedConnectorCreds, http_opts: &HttpGuardOptions) {
    if conn.auth_type != "GITHUB_APP" {
        return;
    }
    let app_id = cred_str(conn, "appId");
    let pem = cred_str(conn, "privateKey");
    let inst_id = cred_str(conn, "installationId");
    if app_id.is_empty() || pem.is_empty() || inst_id.is_empty() {
        return;
    }
    let key = gh_app_cache_key(app_id, pem, inst_id, http_opts);
    if let Some(map_mutex) = GH_APP_CACHE.get() {
        let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&key);
    }
}

async fn resolve_github_app_token(
    ctx: &ConnectorContext<'_>,
    app_id: &str,
    private_key: &str,
    installation_id: &str,
) -> Result<String, ConnectorError> {
    let key = gh_app_cache_key(app_id, private_key, installation_id, ctx.http_opts);
    let slot = gh_app_cache_slot(key, ctx.now_ms());
    let mut guard = slot.lock().await;
    let now_ms = ctx.now_ms();
    if let Some(cached) = guard.as_ref()
        && now_ms < cached.expires_at_ms - GH_APP_EXPIRY_SAFETY_MS
    {
        return Ok(cached.token.clone());
    }
    let minted = mint_github_app_token_raw(
        app_id,
        private_key,
        installation_id,
        ctx.http_opts,
        ctx.witness,
        ctx.cancel_rx.clone(),
        now_ms,
    )
    .await
    .map_err(|err| match err {
        GitHubAppMintError::InvalidInstallationId => ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "[@octokit/auth-app] installationId option is required for installation authentication.".to_string(),
        ),
        GitHubAppMintError::Jwt(msg) => ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("GitHub App JWT signing failed: {msg}"),
        ),
        GitHubAppMintError::Http { status, message } => {
            let (code, retryable) = match status {
                401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
                429 => ("CONNECTOR_RATE_LIMITED", true),
                500..=599 => ("CONNECTOR_NETWORK_ERROR", true),
                _ => ("CONNECTOR_API_ERROR", false),
            };
            let mut e = ConnectorError::plain(
                code,
                VENDOR,
                format!("GitHub App token exchange failed: HTTP {status}: {message}"),
            );
            e.retryable = retryable;
            e.status = Some(status);
            e
        }
        GitHubAppMintError::BadBody => ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "GitHub App token exchange returned an unreadable response (missing token).".to_string(),
        ),
        GitHubAppMintError::Transport { message, .. } => {
            let mut e = ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, message);
            e.retryable = true;
            e
        }
    })?;
    let tok = minted.token.clone();
    *guard = Some(minted);
    Ok(tok)
}

fn noop_gh_pt_auth(
    _conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((Vec::new(), Vec::new()))
}

const GH_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "GitHub API Request",
    base_url: BASE,
    auth_types: &["GITHUB_PAT", "GITHUB_APP"],
    default_headers: &[
        ("Accept", "application/vnd.github+json"),
        ("X-GitHub-Api-Version", "2022-11-28"),
    ],
    path_allow_pattern: None,
    apply_auth: noop_gh_pt_auth,
};

fn redact_gh(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    static RE4: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1.get_or_init(|| Regex::new(r"github_pat_[A-Za-z0-9_]+").unwrap()).replace_all(s, "github_pat_[REDACTED]");
    let s2 = RE2.get_or_init(|| Regex::new(r"gh[pousr]_[A-Za-z0-9]+").unwrap()).replace_all(&s1, "[REDACTED_GH_TOKEN]");
    let s3 = RE3.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap()).replace_all(&s2, "Bearer [REDACTED]");
    RE4.get_or_init(|| Regex::new(r"(?i)token\s+\S+").unwrap()).replace_all(&s3, "token [REDACTED]").into_owned()
}

async fn require_gh_auth(
    ctx: &ConnectorContext<'_>,
    component_class: &str,
) -> Result<ConnectorAuth, ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    let Some(conn) = ctx.connection else {
        return Err(ConnectorError::plain(
            "ENGINE_VERTEX_FAILED",
            VENDOR,
            format!("Connector instance not found: {conn_id}"),
        ));
    };
    if conn.auth_type != "GITHUB_PAT" && conn.auth_type != "GITHUB_APP" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("{component_class}: expected GITHUB_PAT or GITHUB_APP, got {}", conn.auth_type),
        ));
    }
    if conn.auth_type == "GITHUB_PAT" {
        Ok(ConnectorAuth::raw_authorization(format!("token {}", cred_str(conn, "token"))))
    } else {
        let app_id = cred_str(conn, "appId");
        let pem = cred_str(conn, "privateKey");
        let inst_id = cred_str(conn, "installationId");
        if !app_id.is_empty() || !pem.is_empty() || !inst_id.is_empty() {
            if app_id.is_empty() || pem.is_empty() || inst_id.is_empty() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_AUTH_FAILED",
                    VENDOR,
                    "GitHub App credential requires appId, privateKey, and installationId.".to_string(),
                ));
            }
            let tok = resolve_github_app_token(ctx, app_id, pem, inst_id).await?;
            return Ok(ConnectorAuth::raw_authorization(format!("token {tok}")));
        }
        // Fallback for pre-minted token envelopes without App fields.
        let tok = cred_str(conn, "token");
        if tok.is_empty() {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                "GitHub App credential requires appId, privateKey, and installationId (or a pre-minted token).".to_string(),
            ));
        }
        Ok(ConnectorAuth::raw_authorization(format!("token {tok}")))
    }
}

fn unreadable_gh(writes: bool, empty: bool) -> ConnectorError {
    if writes {
        let mut e = ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "The answer of GitHub could not be read, so the request may have been carried out. Look at the repository before you run the step again: GitHub does not recognize a request that it gets a second time.",
        );
        e.repeat_unsafe = true;
        e.retryable = false;
        return e;
    }
    if empty {
        let mut e = ConnectorError::plain(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            "The answer of GitHub could not be read: it is empty, or the connection broke off in the middle of it.",
        );
        e.retryable = true;
        return e;
    }
    ConnectorError::plain(
        "CONNECTOR_API_ERROR",
        VENDOR,
        "The answer of GitHub could not be read: it is not what GitHub documents. Something between the runner and GitHub may have answered instead.",
    )
}

fn wrap_gh_http(status: u16, headers: &HashMap<String, String>, body: &[u8], now_ms: i64) -> ConnectorError {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let raw_msg = parsed
        .as_ref()
        .and_then(|v| v.get("message"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("HTTP {status}"));
    let msg = redact_gh(&raw_msg);
    let lower = msg.to_ascii_lowercase();
    let mut err = match status {
        401 => ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg),
        403 | 429 => {
            let secondary = lower.contains("secondary rate limit");
            let rem_zero = headers.get("x-ratelimit-remaining").is_some_and(|v| v == "0");
            let has_ra = headers.contains_key("retry-after");
            let limited = status == 429 || rem_zero || has_ra || secondary;
            let code = if limited { "CONNECTOR_RATE_LIMITED" } else { "CONNECTOR_AUTH_FAILED" };
            let mut e = ConnectorError::plain(code, VENDOR, msg);
            e.retryable = limited;
            if limited {
                let ra = headers
                    .get("retry-after")
                    .and_then(|v| v.trim().parse::<i64>().ok())
                    .map(|s| s.max(0) as u64 * 1000)
                    .or_else(|| {
                        if !rem_zero {
                            return None;
                        }
                        let reset = headers.get("x-ratelimit-reset")?.trim().parse::<i64>().ok()?;
                        let now_sec = now_ms / 1000;
                        Some((reset - now_sec).max(0) as u64 * 1000)
                    })
                    .or(if secondary { Some(60_000) } else { None });
                e.retry_after_ms = ra;
            }
            e
        }
        404 => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
        s if s >= 500 => {
            let mut e = ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, msg);
            e.retryable = true;
            e
        }
        _ => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
    };
    err.status = Some(status);
    err
}

async fn gh_fetch(
    ctx: &ConnectorContext<'_>,
    auth: &ConnectorAuth,
    method: &str,
    url: &str,
    body: Option<Bytes>,
    writes: bool,
) -> Result<(Value, HashMap<String, String>), ConnectorError> {
    let mut hdrs = HashMap::new();
    hdrs.insert("Accept".to_string(), "application/vnd.github.v3+json".to_string());
    hdrs.insert("User-Agent".to_string(), "octokit-rest.js/20.0".to_string());
    if body.is_some() {
        hdrs.insert("Content-Type".to_string(), "application/json; charset=utf-8".to_string());
    }
    let reply = send_g3_http(ctx, method, url, hdrs, body, Some(auth))
        .await
        .map_err(|e| g3_transport_err(VENDOR, e, writes))?;
    if reply.status >= 400 {
        if reply.status == 401
            && let Some(conn) = ctx.connection
        {
            forget_github_app_token(conn, ctx.http_opts);
        }
        return Err(wrap_gh_http(reply.status, &reply.headers, &reply.body, ctx.now_ms()));
    }
    if reply.status == 204 || reply.status == 205 {
        return Ok((Value::Null, reply.headers));
    }
    if reply.body.is_empty() {
        return Err(unreadable_gh(writes, true));
    }
    let val = serde_json::from_slice::<Value>(&reply.body).map_err(|_| unreadable_gh(writes, false))?;
    if !val.is_object() && !val.is_array() {
        return Err(unreadable_gh(writes, false));
    }
    Ok((val, reply.headers))
}

fn gh_path_seg(value: &str) -> Result<String, ConnectorError> {
    let checked = crate::connectors::helpers::assert_path_segments(VENDOR, "path", value, true)?;
    Ok(crate::connectors::passthrough::encode_uri_component_rfc3986(checked))
}

fn gh_seg(name: &str, value: &str) -> Result<String, ConnectorError> {
    let raw = crate::connectors::helpers::assert_path_segment(VENDOR, name, value)?;
    Ok(crate::connectors::passthrough::encode_uri_component_rfc3986(raw))
}

fn opt_str_vec(ctx: &ConnectorContext<'_>, key: &str) -> Option<Vec<String>> {
    match ctx.inputs.get(key) {
        Some(Value::Array(arr)) => {
            let v: Vec<String> = arr.iter().filter_map(Value::as_str).map(str::to_string).collect();
            Some(v)
        }
        Some(Value::String(s)) => {
            if s.is_empty() {
                None
            } else {
                let v: Vec<String> = s
                    .split(',')
                    .map(crate::input_schema::js_trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_string)
                    .collect();
                Some(v)
            }
        }
        _ => None,
    }
}

fn encode_gh_query(pairs: &[(&str, String)]) -> String {
    use crate::connectors::passthrough::encode_uri_component;
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", encode_uri_component(k), encode_uri_component(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn has_rel_next(headers: &HashMap<String, String>) -> bool {
    headers
        .get("link")
        .is_some_and(|l| l.contains(r#"rel="next""#))
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let raw_path = ctx.inputs.get("path").and_then(Value::as_str).unwrap_or("");
        let _ = validate_passthrough_path(raw_path, GH_PT.vendor, GH_PT.path_allow_pattern)?;
        let conn_id = ctx
            .inputs
            .get("connectorInstanceId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let conn = require_auth_type(GH_PT.vendor, ctx.connection, conn_id, GH_PT.auth_types)?;
        let token = if conn.auth_type == "GITHUB_PAT" {
            cred_str(conn, "token").to_string()
        } else {
            let app_id = cred_str(conn, "appId");
            let pem = cred_str(conn, "privateKey");
            let inst_id = cred_str(conn, "installationId");
            if !app_id.is_empty() || !pem.is_empty() || !inst_id.is_empty() {
                if app_id.is_empty() || pem.is_empty() || inst_id.is_empty() {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_AUTH_FAILED",
                        VENDOR,
                        "GitHub App credential requires appId, privateKey, and installationId."
                            .to_string(),
                    ));
                }
                resolve_github_app_token(ctx, app_id, pem, inst_id).await?
            } else {
                let tok = cred_str(conn, "token");
                if tok.is_empty() {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_AUTH_FAILED",
                        VENDOR,
                        "GitHub App credential requires appId, privateKey, and installationId (or a pre-minted token)."
                            .to_string(),
                    ));
                }
                tok.to_string()
            }
        };
        let auth_headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];
        let res = run_passthrough_dynamic(
            ctx,
            GH_PT.vendor,
            GH_PT.display_name,
            GH_PT.base_url,
            GH_PT.default_headers,
            GH_PT.path_allow_pattern,
            auth_headers,
            Vec::new(),
        )
        .await;
        if res.as_ref().is_err_and(|e| e.status == Some(401)) {
            forget_github_app_token(conn, ctx.http_opts);
        }
        res
    })
}

fn run_create_comment<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_gh_auth(ctx, "GitHubCreateCommentComponent").await?;
        let owner = gh_seg("owner", req_str_input(ctx, "owner"))?;
        let repo = gh_seg("repo", req_str_input(ctx, "repo"))?;
        let issue_num = opt_i64_input(ctx, "issueNumber").unwrap_or(0);
        let url = format!("{BASE}/repos/{owner}/{repo}/issues/{issue_num}/comments");
        let payload = json!({ "body": req_str_input(ctx, "body") });
        let (data, _) = gh_fetch(ctx, &auth, "POST", &url, Some(Bytes::from(serde_json::to_vec(&payload).unwrap())), true).await?;
        let Some(id) = data.get("id").filter(|v| v.is_number()) else {
            return Err(unreadable_gh(true, false));
        };
        let Some(html_url) = data.get("html_url").and_then(Value::as_str) else {
            return Err(unreadable_gh(true, false));
        };
        Ok(json!({
            "id": id,
            "url": html_url,
        }))
    })
}

fn run_create_issue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_gh_auth(ctx, "GitHubCreateIssueComponent").await?;
        let owner = gh_seg("owner", req_str_input(ctx, "owner"))?;
        let repo = gh_seg("repo", req_str_input(ctx, "repo"))?;
        let url = format!("{BASE}/repos/{owner}/{repo}/issues");
        let mut body = Map::new();
        body.insert("title".to_string(), json!(req_str_input(ctx, "title")));
        if let Some(b) = ctx.inputs.get("body").and_then(Value::as_str) {
            body.insert("body".to_string(), json!(b));
        }
        if let Some(labels) = opt_str_vec(ctx, "labels") {
            body.insert("labels".to_string(), json!(labels));
        }
        if let Some(assignees) = opt_str_vec(ctx, "assignees") {
            body.insert("assignees".to_string(), json!(assignees));
        }
        let (data, _) = gh_fetch(ctx, &auth, "POST", &url, Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())), true).await?;
        let Some(number) = data.get("number").filter(|v| v.is_number()) else {
            return Err(unreadable_gh(true, false));
        };
        let Some(html_url) = data.get("html_url").and_then(Value::as_str) else {
            return Err(unreadable_gh(true, false));
        };
        let Some(id) = data.get("id").filter(|v| v.is_number()) else {
            return Err(unreadable_gh(true, false));
        };
        Ok(json!({
            "number": number,
            "url": html_url,
            "id": id,
        }))
    })
}

fn run_update_issue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let raw_body_str = ctx
            .inputs
            .get("body")
            .and_then(Value::as_str)
            .filter(|s| !crate::input_schema::js_trim(s).is_empty());
        let clear_body = ctx.inputs.get("clearBody").and_then(Value::as_bool) == Some(true);
        if clear_body && raw_body_str.is_some() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Clear Body is on, but there is a new Body, too. Use only one of them.",
            ));
        }
        let auth = require_gh_auth(ctx, "GitHubUpdateIssueComponent").await?;
        let owner = gh_seg("owner", req_str_input(ctx, "owner"))?;
        let repo = gh_seg("repo", req_str_input(ctx, "repo"))?;
        let issue_num = opt_i64_input(ctx, "issueNumber").unwrap_or(0);
        let url = format!("{BASE}/repos/{owner}/{repo}/issues/{issue_num}");
        let mut body = Map::new();
        if let Some(s) = ctx.inputs.get("state").and_then(Value::as_str) {
            body.insert("state".to_string(), json!(s));
        }
        if let Some(t) = ctx
            .inputs
            .get("title")
            .and_then(Value::as_str)
            .filter(|s| !crate::input_schema::js_trim(s).is_empty())
        {
            body.insert("title".to_string(), json!(t));
        }
        if let Some(b) = ctx
            .inputs
            .get("body")
            .and_then(Value::as_str)
            .filter(|s| !crate::input_schema::js_trim(s).is_empty())
        {
            body.insert("body".to_string(), json!(b));
        } else if ctx.inputs.get("clearBody").and_then(Value::as_bool) == Some(true) {
            body.insert("body".to_string(), json!(""));
        }
        if let Some(labels) = ctx
            .inputs
            .get("labels")
            .filter(|v| !v.as_str().is_some_and(|s| crate::input_schema::js_trim(s).is_empty()))
            .and_then(|_| opt_str_vec(ctx, "labels"))
        {
            body.insert("labels".to_string(), json!(labels));
        }
        if let Some(assignees) = ctx
            .inputs
            .get("assignees")
            .filter(|v| !v.as_str().is_some_and(|s| crate::input_schema::js_trim(s).is_empty()))
            .and_then(|_| opt_str_vec(ctx, "assignees"))
        {
            body.insert("assignees".to_string(), json!(assignees));
        }
        let body_opt = if body.is_empty() {
            None
        } else {
            Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap()))
        };
        let (data, _) = if body_opt.is_none() {
            let mut hdrs = HashMap::new();
            hdrs.insert("Accept".to_string(), "application/vnd.github.v3+json".to_string());
            hdrs.insert("User-Agent".to_string(), "octokit-rest.js/20.0".to_string());
            hdrs.insert("Content-Type".to_string(), "text/plain;charset=UTF-8".to_string());
            let reply = send_g3_http(ctx, "PATCH", &url, hdrs, Some(Bytes::new()), Some(&auth))
                .await
                .map_err(|e| g3_transport_err(VENDOR, e, true))?;
            if reply.status >= 400 {
                if reply.status == 401
                    && let Some(conn) = ctx.connection
                {
                    forget_github_app_token(conn, ctx.http_opts);
                }
                return Err(wrap_gh_http(reply.status, &reply.headers, &reply.body, ctx.now_ms()));
            }
            if reply.status == 204 || reply.status == 205 {
                (Value::Null, reply.headers)
            } else if reply.body.is_empty() {
                return Err(unreadable_gh(true, true));
            } else {
                let val = serde_json::from_slice::<Value>(&reply.body).map_err(|_| unreadable_gh(true, false))?;
                if !val.is_object() && !val.is_array() {
                    return Err(unreadable_gh(true, false));
                }
                (val, reply.headers)
            }
        } else {
            gh_fetch(ctx, &auth, "PATCH", &url, body_opt, true).await?
        };
        let Some(number) = data.get("number").filter(|v| v.is_number()) else {
            return Err(unreadable_gh(true, false));
        };
        let Some(html_url) = data.get("html_url").and_then(Value::as_str) else {
            return Err(unreadable_gh(true, false));
        };
        Ok(json!({
            "number": number,
            "url": html_url,
        }))
    })
}

fn run_create_pr<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_gh_auth(ctx, "GitHubCreatePullRequestComponent").await?;
        let owner = gh_seg("owner", req_str_input(ctx, "owner"))?;
        let repo = gh_seg("repo", req_str_input(ctx, "repo"))?;
        let url = format!("{BASE}/repos/{owner}/{repo}/pulls");
        let mut body = Map::new();
        body.insert("title".to_string(), json!(req_str_input(ctx, "title")));
        if let Some(b) = ctx.inputs.get("body").and_then(Value::as_str) {
            body.insert("body".to_string(), json!(b));
        }
        body.insert("head".to_string(), json!(req_str_input(ctx, "head")));
        body.insert("base".to_string(), json!(req_str_input(ctx, "base")));
        let (data, _) = gh_fetch(ctx, &auth, "POST", &url, Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())), true).await?;
        let Some(number) = data.get("number").filter(|v| v.is_number()) else {
            return Err(unreadable_gh(true, false));
        };
        let Some(html_url) = data.get("html_url").and_then(Value::as_str) else {
            return Err(unreadable_gh(true, false));
        };
        let Some(id) = data.get("id").filter(|v| v.is_number()) else {
            return Err(unreadable_gh(true, false));
        };
        Ok(json!({
            "number": number,
            "url": html_url,
            "id": id,
        }))
    })
}

fn run_list_repos<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, &["GITHUB_PAT", "GITHUB_APP"]).map_err(|e| {
            if ctx.connection.is_none() {
                e
            } else {
                let auth_t = ctx.connection.map(|c| c.auth_type.as_str()).unwrap_or("");
                ConnectorError::plain(
                    "CONNECTOR_AUTH_FAILED",
                    VENDOR,
                    format!("GitHubListReposComponent: expected GITHUB_PAT or GITHUB_APP, got {auth_t}"),
                )
            }
        })?;
        let auth = require_gh_auth(ctx, "GitHubListReposComponent").await?;
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(30);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let (url, is_app_list) = if let Some(org) = opt_nonempty_str(ctx, "org") {
            let org_seg = path_seg(VENDOR, "org", org)?;
            let org_type = match opt_nonempty_str(ctx, "type") {
                Some("owner") | None => "all",
                Some(t) => t,
            };
            let qs = build_query(&[
                ("type", org_type.to_string()),
                ("per_page", per_page.to_string()),
                ("page", page.to_string()),
            ]);
            (format!("{BASE}/orgs/{org_seg}/repos?{qs}"), false)
        } else if conn.auth_type == "GITHUB_APP" {
            let qs = build_query(&[("per_page", per_page.to_string()), ("page", page.to_string())]);
            (format!("{BASE}/installation/repositories?{qs}"), true)
        } else {
            let user_type = opt_nonempty_str(ctx, "type").unwrap_or("owner");
            let qs = build_query(&[
                ("type", user_type.to_string()),
                ("per_page", per_page.to_string()),
                ("page", page.to_string()),
            ]);
            (format!("{BASE}/user/repos?{qs}"), false)
        };
        let (data, hdrs) = gh_fetch(ctx, &auth, "GET", &url, None, false).await?;
        let list_val = if is_app_list {
            prop(&data, "repositories").unwrap_or(&Value::Null)
        } else {
            &data
        };
        let raw_list = g3_arr(Some(list_val)).ok_or_else(|| unreadable_gh(false, false))?;
        let mut repos = Vec::with_capacity(raw_list.len());
        for r in raw_list {
            if r.is_null() {
                return Err(unreadable_gh(false, false));
            }
            let mut repo_obj = Map::new();
            repo_obj.insert("fullName".to_string(), json!(g3_str(prop(r, "full_name"))));
            repo_obj.insert("private".to_string(), r.get("private").cloned().unwrap_or(Value::Null));
            if let Some(u) = prop(r, "html_url") {
                repo_obj.insert("url".to_string(), u.clone());
            }
            repo_obj.insert("description".to_string(), r.get("description").cloned().unwrap_or(Value::Null));
            repos.push(Value::Object(repo_obj));
        }
        Ok(json!({ "repos": repos, "hasMore": has_rel_next(&hdrs) }))
    })
}

fn run_get_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_gh_auth(ctx, "GitHubGetFileComponent").await?;
        let owner = gh_seg("owner", req_str_input(ctx, "owner"))?;
        let repo = gh_seg("repo", req_str_input(ctx, "repo"))?;
        let path = gh_path_seg(req_str_input(ctx, "path"))?;
        let mut url = format!("{BASE}/repos/{owner}/{repo}/contents/{path}");
        if let Some(r) = crate::connectors::groups::g2::common::opt_truthy_str(ctx, "ref") {
            url.push('?');
            url.push_str(&encode_gh_query(&[("ref", r.to_string())]));
        }
        let (data, _) = gh_fetch(ctx, &auth, "GET", &url, None, false).await?;
        if data.is_array() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Path points to a directory, not a file",
            ));
        }
        let kind = match data.get("type") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Null) => "null".to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(Value::Number(n)) => n
                .as_f64()
                .map(crate::hash::format_js_number)
                .unwrap_or_else(|| n.to_string()),
            Some(Value::Array(a)) => a
                .iter()
                .map(|_| "")
                .collect::<Vec<_>>()
                .join(","),
            Some(Value::Object(_)) => "[object Object]".to_string(),
            None => "undefined".to_string(),
        };
        if kind != "file" {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Path is a {kind}, not a file"),
            ));
        }
        let encoding = data.get("encoding").cloned().unwrap_or(Value::Null);
        let sha = data.get("sha").cloned().unwrap_or(Value::Null);
        let size = data.get("size").cloned();
        if encoding.as_str() == Some("none") {
            let sha_seg = path_seg(VENDOR, "sha", sha.as_str().unwrap_or(""))?;
            let blob_url = format!("{BASE}/repos/{owner}/{repo}/git/blobs/{sha_seg}");
            let (blob, _) = gh_fetch(ctx, &auth, "GET", &blob_url, None, false).await?;
            let mut out = Map::new();
            out.insert("content".to_string(), blob.get("content").cloned().unwrap_or(Value::Null));
            out.insert("sha".to_string(), sha);
            if let Some(sz) = size {
                out.insert("size".to_string(), sz);
            }
            out.insert("encoding".to_string(), blob.get("encoding").cloned().unwrap_or(Value::Null));
            return Ok(Value::Object(out));
        }
        let mut out = Map::new();
        out.insert("content".to_string(), data.get("content").cloned().unwrap_or(Value::Null));
        out.insert("sha".to_string(), sha);
        if let Some(sz) = size {
            out.insert("size".to_string(), sz);
        }
        out.insert("encoding".to_string(), encoding);
        Ok(Value::Object(out))
    })
}

fn run_create_or_update_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_gh_auth(ctx, "GitHubCreateOrUpdateFileComponent").await?;
        let owner = gh_seg("owner", req_str_input(ctx, "owner"))?;
        let repo = gh_seg("repo", req_str_input(ctx, "repo"))?;
        let path = gh_path_seg(req_str_input(ctx, "path"))?;
        let url = format!("{BASE}/repos/{owner}/{repo}/contents/{path}");
        let encoded = B64_STD.encode(req_str_input(ctx, "content").as_bytes());
        let mut body = Map::new();
        body.insert("message".to_string(), json!(req_str_input(ctx, "message")));
        body.insert("content".to_string(), json!(encoded));
        if let Some(s) = crate::connectors::groups::g2::common::opt_truthy_str(ctx, "sha") {
            body.insert("sha".to_string(), json!(s));
        }
        if let Some(b) = opt_nonempty_str(ctx, "branch") {
            body.insert("branch".to_string(), json!(b));
        }
        let (data, _) = gh_fetch(ctx, &auth, "PUT", &url, Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())), true).await?;
        let content = prop(&data, "content");
        let sha = content.and_then(|c| c.get("sha")).and_then(Value::as_str).unwrap_or("");
        if sha.is_empty() {
            return Err(unreadable_gh(true, false));
        }
        Ok(json!({
            "sha": sha,
            "url": content.and_then(|c| c.get("html_url")).and_then(Value::as_str).unwrap_or(""),
        }))
    })
}

fn run_search_issues<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_gh_auth(ctx, "GitHubSearchIssuesComponent").await?;
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(30);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let qs = encode_gh_query(&[
            ("q", req_str_input(ctx, "query").to_string()),
            ("per_page", per_page.to_string()),
            ("page", page.to_string()),
        ])
        .replace("%2B", "+");
        let url = format!("{BASE}/search/issues?{qs}");
        let (data, _) = gh_fetch(ctx, &auth, "GET", &url, None, false).await?;
        let items = g3_arr(prop(&data, "items"))
            .ok_or_else(|| unreadable_gh(false, false))?
            .iter()
            .map(|item| {
                let mut o = Map::new();
                o.insert("number".to_string(), item.get("number").cloned().unwrap_or(Value::Null));
                if let Some(v) = prop(item, "title") {
                    o.insert("title".to_string(), v.clone());
                }
                if let Some(v) = prop(item, "state") {
                    o.insert("state".to_string(), v.clone());
                }
                if let Some(v) = prop(item, "html_url") {
                    o.insert("url".to_string(), v.clone());
                }
                if let Some(v) = prop(item, "repository_url") {
                    o.insert("repository".to_string(), v.clone());
                }
                Value::Object(o)
            })
            .collect::<Vec<_>>();
        Ok(json!({
            "totalCount": data.get("total_count").cloned().unwrap_or(Value::Null),
            "items": items,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("github.github_api_request", 1, run_api_request),
        action_entry("github.github-create-comment", 1, RepeatSafety::Unsafe, run_create_comment),
        action_entry("github.github-create-issue", 1, RepeatSafety::Unsafe, run_create_issue),
        action_entry("github.github-create-or-update-file", 2, RepeatSafety::Idempotent, run_create_or_update_file),
        action_entry("github.github-create-pull-request", 1, RepeatSafety::Unsafe, run_create_pr),
        action_entry("github.github-get-file", 2, RepeatSafety::ReadOnly, run_get_file),
        action_entry("github.github-list-repos", 2, RepeatSafety::ReadOnly, run_list_repos),
        action_entry("github.github-search-issues", 1, RepeatSafety::ReadOnly, run_search_issues),
        action_entry("github.github-update-issue", 2, RepeatSafety::Idempotent, run_update_issue),
    ]
}
