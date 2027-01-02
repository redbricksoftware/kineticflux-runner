//! Group G17 — ADP connector (2 actions: `adp_api_request` v4, `adp_tools` v1).
//!
//! Direct port of `runner/src/connectors/adp/`:
//!   - `adp_api_request`: forwards signed v2-HMAC request specs to
//!     `{SVC_INTERNAL_URL}/internal/connector-instances/:id/adp-request` so the mTLS
//!     client certificate, key, and clientSecret never leave `svc`.
//!   - `adp_tools`: preview descriptor-only catalog of 29 ADP tile groups (63 tools)
//!     loaded from `data/adp_tools_catalog.json` (exported offline from Node dist).

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};
use url::form_urlencoded;

use crate::aws_sigv4::{aws_hmac_sha256, sha256_hex};
use crate::connectors::groups::g15::common::parse_clock_utc;
use crate::connectors::groups::g7::v8_json_parse_err;
use crate::connectors::helpers::{ConnectorError, PathSegment};
use crate::connectors::passthrough::passthrough_repeat_safety;
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::http_guard::{guarded_fetch, HttpGuardError};
use crate::input_schema::js_trim;
use crate::repeat_safety::{is_refusal_status, RepeatSafety};

const VENDOR: &str = "adp";
const PAGE_SIZE_FOR_ALL: usize = 100;
const MAX_PAGINATION_ITERATIONS: usize = 1_000;
const MAX_TIMEOUT_SECONDS: u64 = 30;
const MAYBE_DONE: &str =
    "The change may have been carried out at ADP: check there before you run this again.";
const NON_COLLECTION_KEYS: &[&str] = &["meta", "links", "confirmMessage", "pagination"];

const ADP_TOOLS_CATALOG_JSON: &str = include_str!("../../../../data/adp_tools_catalog.json");

fn adp_tools_catalog() -> &'static Map<String, Value> {
    static CAT: OnceLock<Map<String, Value>> = OnceLock::new();
    CAT.get_or_init(|| {
        serde_json::from_str::<Value>(ADP_TOOLS_CATALOG_JSON)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default()
    })
}

struct EndpointDef {
    path: &'static str,
    requires_id: bool,
    limit_param: Option<&'static str>,
}

fn lookup_endpoint(name: &str) -> Option<EndpointDef> {
    match name {
        "Workers" => Some(EndpointDef {
            path: "/hr/v2/workers",
            requires_id: false,
            limit_param: None,
        }),
        "Worker Demographics" => Some(EndpointDef {
            path: "/hr/v2/worker-demographics",
            requires_id: false,
            limit_param: None,
        }),
        "Pay Statements" => Some(EndpointDef {
            path: "/payroll/v1/workers/{aoid}/pay-statements",
            requires_id: true,
            limit_param: Some("numberoflastpaydates"),
        }),
        "Pay Statements (Workforce Now)" => Some(EndpointDef {
            path: "/payroll/v1/workers/{aoid}/organizational-pay-statements",
            requires_id: true,
            limit_param: Some("numberoflastpaydates"),
        }),
        "Time Cards" => Some(EndpointDef {
            path: "/time/v2/workers/{aoid}/time-cards",
            requires_id: true,
            limit_param: None,
        }),
        "Team Time Cards" => Some(EndpointDef {
            path: "/time/v2/workers/{aoid}/team-time-cards",
            requires_id: true,
            limit_param: None,
        }),
        "Jobs (Workforce Now)" => Some(EndpointDef {
            path: "/hcm/v1/validation-tables/jobs",
            requires_id: false,
            limit_param: None,
        }),
        "Other (custom path)" => Some(EndpointDef {
            path: "",
            requires_id: false,
            limit_param: None,
        }),
        _ => None,
    }
}

fn adp_api_repeat_safety(inputs: &Value) -> RepeatSafety {
    let mut mapped = Map::new();
    if let Some(obj) = inputs.as_object() {
        for (k, v) in obj {
            mapped.insert(k.clone(), v.clone());
        }
        if let Some(qp) = obj.get("query_params") {
            mapped.insert("queryParams".to_string(), qp.clone());
        }
    }
    if passthrough_repeat_safety(&Value::Object(mapped)) == RepeatSafety::ReadOnly {
        RepeatSafety::ReadOnly
    } else {
        RepeatSafety::Unsafe
    }
}

fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|seg| seg == "." || seg == "..")
}

fn resolve_path(inputs: &Value) -> Result<String, ConnectorError> {
    let endpoint = inputs.get("endpoint").and_then(Value::as_str).unwrap_or("");
    if endpoint == "Other (custom path)" {
        let p = js_trim(inputs.get("custom_path").and_then(Value::as_str).unwrap_or(""));
        if p.is_empty() {
            return Err(ConnectorError::plain(
                "",
                VENDOR,
                "custom_path is required when endpoint is \"Other (custom path)\"",
            ));
        }
        let normalized = if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        };
        static RE_SAFE_PATH: OnceLock<Regex> = OnceLock::new();
        if !RE_SAFE_PATH
            .get_or_init(|| Regex::new(r"^/[A-Za-z0-9\-_./]+$").unwrap())
            .is_match(&normalized)
        {
            return Err(ConnectorError::plain(
                "",
                VENDOR,
                format!("custom_path contains disallowed characters: {p}"),
            ));
        }
        // RUN-SEC-037: reject `//` (protocol-relative host escape in svc `new URL(path, base)`).
        if normalized.contains("//") {
            return Err(ConnectorError::plain(
                "",
                VENDOR,
                format!("custom_path may not contain '//' (protocol-relative host escape): {p}"),
            ));
        }
        let lower = normalized.to_ascii_lowercase();
        if normalized.contains("..")
            || lower.contains("%2e%2e")
            || lower.contains("%2f")
            || has_dot_segment(&normalized)
        {
            return Err(ConnectorError::plain(
                "",
                VENDOR,
                format!("custom_path may not contain path traversal sequences: {p}"),
            ));
        }
        return Ok(normalized);
    }

    let def = lookup_endpoint(endpoint).ok_or_else(|| {
        ConnectorError::plain("", VENDOR, format!("Unknown endpoint: {endpoint}"))
    })?;
    let id = js_trim(inputs.get("resource_id").and_then(Value::as_str).unwrap_or(""));
    if def.requires_id {
        if id.is_empty() {
            return Err(ConnectorError::plain(
                "",
                VENDOR,
                format!("Endpoint \"{endpoint}\" requires a resource_id"),
            ));
        }
        let seg = PathSegment::new(VENDOR, "resource_id", id)?;
        return Ok(def.path.replace("{aoid}", seg.as_str()));
    }
    if !id.is_empty() {
        let seg = PathSegment::new(VENDOR, "resource_id", id)?;
        return Ok(format!("{}/{}", def.path, seg.as_str()));
    }
    Ok(def.path.to_string())
}

fn adp_collection_key_for_path(path: &str) -> Option<String> {
    let without_query = path.split('?').next().unwrap_or("");
    let last = without_query.split('/').rfind(|s| !s.is_empty())?;
    let mut out = String::with_capacity(last.len());
    let mut upper = false;
    for c in last.chars() {
        if c == '-' {
            upper = true;
        } else if upper && c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_uppercase());
            upper = false;
        } else {
            if upper {
                out.push('-');
                upper = false;
            }
            out.push(c);
        }
    }
    Some(out)
}

fn select_adp_collection_array<'a>(page: &'a Map<String, Value>, path: &str) -> Option<&'a Vec<Value>> {
    if let Some(key) = adp_collection_key_for_path(path) {
        if let Some(arr) = page.get(&key).and_then(Value::as_array) {
            return Some(arr);
        }
    }
    for (k, v) in page {
        if NON_COLLECTION_KEYS.contains(&k.as_str()) {
            continue;
        }
        if let Some(arr) = v.as_array() {
            return Some(arr);
        }
    }
    None
}

fn says_total_above(page: &Map<String, Value>, received: usize) -> bool {
    page.get("meta")
        .and_then(Value::as_object)
        .and_then(|m| m.get("totalNumber"))
        .and_then(Value::as_f64)
        .is_some_and(|t| t > received as f64)
}

fn says_more_follow(page: &Map<String, Value>, received: usize) -> bool {
    let comp_false = page
        .get("meta")
        .and_then(Value::as_object)
        .and_then(|m| m.get("completeIndicator"))
        .and_then(Value::as_bool)
        == Some(false);
    comp_false || says_total_above(page, received)
}

fn is_past_the_end(status_code: u16, body: Option<&Value>) -> bool {
    if status_code != 400 {
        return false;
    }
    body.and_then(Value::as_object)
        .is_some_and(|m| m.keys().any(|k| k.eq_ignore_ascii_case("confirmmessage")))
}

fn build_query_string(inputs: &Value, extra: &[(&str, String)]) -> String {
    // Match JS `URLSearchParams`: append `query_params` entries, then `set` extra entries.
    let mut pairs: Vec<(String, String)> = Vec::new();
    if let Some(qp) = inputs.get("query_params").and_then(Value::as_object) {
        for (k, v) in qp {
            let sv = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            pairs.push((k.clone(), sv));
        }
    }
    for (ek, ev) in extra {
        let mut replaced = false;
        pairs.retain_mut(|(k, v)| {
            if k == ek {
                if !replaced {
                    *v = ev.clone();
                    replaced = true;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });
        if !replaced {
            pairs.push(((*ek).to_string(), ev.clone()));
        }
    }
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(&k, &v);
    }
    ser.finish()
}

fn build_json_body(inputs: &Value, method: &str) -> Option<Value> {
    if matches!(method, "GET" | "DELETE") {
        return None;
    }
    let mut obj = Map::new();
    if let Some(rows) = inputs.get("body").and_then(Value::as_array) {
        for r in rows {
            if let Some(k) = r.get("key").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                let v = r.get("value").cloned().unwrap_or(Value::Null);
                obj.insert(k.to_string(), v);
            }
        }
    }
    Some(Value::Object(obj))
}

fn hdr_get<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn unsure_err(code: &str, reason: String) -> ConnectorError {
    ConnectorError {
        code: code.to_string(),
        vendor: VENDOR.to_string(),
        message: format!("ADP proxy: {reason}. {MAYBE_DONE}"),
        retryable: false,
        repeat_unsafe: true,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn refusal_for(header_val: Option<&str>) -> Option<(&'static str, &'static str)> {
    match header_val? {
        "credentials" => Some((
            "CONNECTOR_AUTH_FAILED",
            "ADP does not accept the credentials of this connection. Check the client ID, the client secret and the certificate.",
        )),
        "disabled" => Some(("CONNECTOR_API_ERROR", "This ADP connection is disabled.")),
        "request" => Some((
            "CONNECTOR_API_ERROR",
            "The path or method of this ADP request is not allowed.",
        )),
        _ => None,
    }
}

struct AdpProxyResponse {
    status_code: u16,
    has_body: bool,
    body: Value,
}

/// Connection check: the sign-in with the certificate, then the first worker. Steps go through svc, which has the same keys.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let bad = |message: String| ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, message);
    let creds = ctx.connection.map(|connection| &connection.creds).unwrap_or(&Value::Null);
    let field = |name: &str| creds[name].as_str().unwrap_or("").trim();
    for (name, label) in [("clientId", "client_id"), ("clientSecret", "client_secret"), ("certificatePem", "certificate_pem"), ("privateKeyPem", "private_key_pem")] {
        if field(name).is_empty() {
            return Err(bad(format!("{label} is required")));
        }
    }
    let passphrase = creds["privateKeyPassphrase"].as_str().filter(|passphrase| !passphrase.is_empty());
    let key = field("privateKeyPem");
    let is_locked = key.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") || key.lines().any(|line| line.starts_with("Proc-Type:") && line.contains("ENCRYPTED"));
    if is_locked && passphrase.is_none() {
        return Err(bad("The private key is encrypted: enter its passphrase".to_string()));
    }
    let (accounts, api) = match field("region") {
        "" | "na" => ("accounts.adp.com", "api.adp.com"),
        "eu" => ("accounts.eu.adp.com", "api.eu.adp.com"),
        other => return Err(bad(format!("Unknown ADP region \"{other}\""))),
    };
    let mut opts = ctx.http_opts.clone();
    opts.client_identity = Some(crate::client_identity::ClientIdentity::from_pem(field("certificatePem"), key, passphrase).map_err(bad)?);
    opts.max_redirects = 0;
    let lost = |e: crate::http_guard::HttpGuardError| ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, e.to_string());

    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("client_id", field("clientId"))
        .append_pair("client_secret", field("clientSecret"))
        .finish();
    let headers = HashMap::from([("content-type".to_string(), "application/x-www-form-urlencoded".to_string())]);
    let resp = guarded_fetch(&format!("https://{accounts}/auth/oauth/v2/token"), "POST", headers, Some(Bytes::from(form)), &opts, ctx.witness).await.map_err(lost)?;
    if !(200..300).contains(&resp.status) {
        return Err(bad(format!("OAuth2 token mint failed ({}) for clientId={}", resp.status, field("clientId"))));
    }
    let answer: Value = serde_json::from_slice(&resp.body).map_err(|_| bad("The answer of ADP to the sign-in could not be read".to_string()))?;
    let token = answer["access_token"].as_str().filter(|token| !token.is_empty());
    let token = token.ok_or_else(|| bad(format!("OAuth2 token response missing access_token for clientId={}", field("clientId"))))?;
    let headers = HashMap::from([("authorization".to_string(), format!("Bearer {token}")), ("accept".to_string(), "application/json".to_string())]);
    let resp = guarded_fetch(&format!("https://{api}/hr/v2/workers?$top=1"), "GET", headers, None, &opts, ctx.witness).await.map_err(lost)?;
    if (200..300).contains(&resp.status) { Ok(()) } else { Err(bad(format!("HTTP {} from /hr/v2/workers", resp.status))) }
}

async fn adp_proxy_request(
    ctx: &ConnectorContext<'_>,
    conn_id: &str,
    method: &str,
    path: &str,
    query: &str,
    body: Option<&Value>,
    timeout_seconds: f64,
) -> Result<AdpProxyResponse, ConnectorError> {
    let svc_url = std::env::var("SVC_INTERNAL_URL")
        .unwrap_or_else(|_| "http://localhost:3000".to_string())
        .trim_end_matches('/')
        .to_string();
    let token = std::env::var("SVC_INTERNAL_TOKEN").unwrap_or_default();

    let seconds = if timeout_seconds > 0.0 && timeout_seconds.is_finite() {
        timeout_seconds.min(MAX_TIMEOUT_SECONDS as f64)
    } else {
        MAX_TIMEOUT_SECONDS as f64
    };

    let enc_id = PathSegment::new(VENDOR, "connectorInstanceId", conn_id)?;
    let proxy_path = format!("/internal/connector-instances/{}/adp-request", enc_id.as_str());
    let proxy_url = format!("{svc_url}{proxy_path}");

    // Preserve exact JSON insertion order: `method`, `path`, optional `query`, optional `body`.
    let mut wire = Map::new();
    wire.insert("method".to_string(), json!(method));
    wire.insert("path".to_string(), json!(path));
    if !query.is_empty() {
        wire.insert("query".to_string(), json!(query));
    }
    if let Some(b) = body {
        wire.insert("body".to_string(), b.clone());
    }
    let body_string = serde_json::to_string(&Value::Object(wire)).unwrap_or_default();

    // v2 internal HMAC headers matching `runner/src/shared/hmacSigner.ts`.
    let ts = parse_clock_utc(&(ctx.clock)()).timestamp().to_string();
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let canonical = format!(
        "POST\n{proxy_path}\n{ts}\n{nonce}\n{}",
        sha256_hex(body_string.as_bytes())
    );
    let sig = hex::encode(aws_hmac_sha256(token.as_bytes(), canonical.as_bytes()));

    let mut headers = HashMap::new();
    headers.insert("accept".to_string(), "application/json".to_string());
    headers.insert("authorization".to_string(), format!("Bearer {token}"));
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("x-internal-nonce".to_string(), nonce);
    headers.insert("x-internal-sig-version".to_string(), "2".to_string());
    headers.insert("x-internal-signature".to_string(), sig);
    headers.insert("x-internal-timestamp".to_string(), ts);
    headers.insert("x-kf-run-id".to_string(), ctx.flow_run_id.to_string());

    // What ADP gets, not the POST to svc (Job 16b: parse real query including `_method=...`).
    let sent_url = if query.is_empty() {
        format!("https://adp.internal{path}")
    } else {
        let sep = if path.contains('?') { '&' } else { '?' };
        format!("https://adp.internal{path}{sep}{query}")
    };
    let empty_hdrs = HashMap::new();
    let writes = crate::repeat_safety::repeat_safety_of_http_request(method, &sent_url, &empty_hdrs)
        != RepeatSafety::ReadOnly;

    let scope = ctx.http_opts.effect_scope.clone();
    let kind = if writes {
        crate::repeat_safety::RequestKind::Write
    } else {
        crate::repeat_safety::RequestKind::Read
    };

    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_secs_f64(seconds.max(0.001));
    opts.max_redirects = 0;
    opts.same_origin_only = true;
    opts.allow_private_ips = true;
    opts.allow_insecure_http = svc_url.starts_with("http://");
    opts.credential_headers
        .insert("authorization".to_string(), format!("Bearer {token}"));
    opts.cancel_rx = ctx.cancel_rx.clone();
    // Job 16a: report ADP's inner status to the effect scope, not svc's outer 200 wrapper.
    opts.effect_scope = None;

    let applies = scope
        .as_ref()
        .is_some_and(|s| s.record_http_start(kind, writes));

    let resp = match guarded_fetch(
        &proxy_url,
        "POST",
        headers,
        Some(Bytes::from(body_string.into_bytes())),
        &opts,
        ctx.witness,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            if let Some(ref s) = scope {
                let ev = crate::http_guard::error_evidence_of_http_guard_error(&e);
                s.record_http_error(kind, &ev, applies);
            }
            let msg = match &e {
                HttpGuardError::PostSendTransport(m) | HttpGuardError::PreResponseTransport(m) => {
                    m.clone()
                }
                other => other.to_string(),
            };
            let pre_send = matches!(e, HttpGuardError::PreResponseTransport(_));
            if writes && !pre_send {
                return Err(unsure_err(
                    "CONNECTOR_NETWORK_ERROR",
                    format!("network error calling svc — {msg}"),
                ));
            }
            return Err(ConnectorError {
                code: "CONNECTOR_NETWORK_ERROR".to_string(),
                vendor: VENDOR.to_string(),
                message: format!("ADP proxy: network error calling svc — {msg}"),
                retryable: true,
                repeat_unsafe: false,
                status: None,
                retry_after_ms: None,
                vendor_error: None,
            });
        }
    };

    if resp.status >= 400 {
        let reached = hdr_get(&resp.headers, "x-kf-adp-reached");
        if writes {
            if resp.status >= 500 {
                if reached == Some("no") {
                    if let Some(ref s) = scope {
                        let ev = crate::repeat_safety::ErrorEvidence {
                            proven_not_applied: true,
                            is_transient_transport: true,
                            ..Default::default()
                        };
                        s.record_http_error(kind, &ev, applies);
                    }
                    return Err(ConnectorError {
                        code: "CONNECTOR_NETWORK_ERROR".to_string(),
                        vendor: VENDOR.to_string(),
                        message: format!("ADP proxy: svc answered {} before it called ADP", resp.status),
                        retryable: true,
                        repeat_unsafe: false,
                        status: None,
                        retry_after_ms: None,
                        vendor_error: None,
                    });
                }
                return Err(unsure_err(
                    "CONNECTOR_NETWORK_ERROR",
                    format!("svc answered {}", resp.status),
                ));
            } else if reached == Some("maybe")
                || (reached != Some("no") && (resp.status == 400 || !is_refusal_status(resp.status)))
            {
                return Err(unsure_err(
                    "CONNECTOR_API_ERROR",
                    format!("svc answered {}", resp.status),
                ));
            }
        }
        if let Some(ref s) = scope {
            s.record_http_status(kind, resp.status, applies);
        }
        if matches!(resp.status, 401 | 403) {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                format!(
                    "ADP proxy: svc returned {} — check SVC_INTERNAL_TOKEN or ADP connector credentials",
                    resp.status
                ),
            ));
        }
        if let Some((code, msg)) = refusal_for(hdr_get(&resp.headers, "x-kf-adp-refused")) {
            return Err(ConnectorError::plain(code, VENDOR, msg));
        }
        let code = if resp.status >= 500 {
            "CONNECTOR_NETWORK_ERROR"
        } else {
            "CONNECTOR_API_ERROR"
        };
        return Err(ConnectorError {
            code: code.to_string(),
            vendor: VENDOR.to_string(),
            message: format!(
                "ADP proxy: unexpected {} from svc proxy for connector-instance {conn_id}",
                resp.status
            ),
            retryable: resp.status >= 500,
            repeat_unsafe: false,
            status: None,
            retry_after_ms: None,
            vendor_error: None,
        });
    }

    let raw_text = String::from_utf8_lossy(&resp.body);
    let parsed: Value = match crate::raw_json::parse_json_slice_js(&resp.body) {
        Ok(v) => v,
        Err(_) => {
            let reason = v8_json_parse_err(&raw_text);
            if writes {
                return Err(unsure_err(
                    "CONNECTOR_NETWORK_ERROR",
                    format!("the answer of svc could not be read — {reason}"),
                ));
            }
            if let Some(ref s) = scope {
                s.record_http_status(kind, resp.status, applies);
            }
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                format!("ADP proxy: failed to parse JSON response from svc — {reason}"),
            ));
        }
    };

    let status_code = parsed
        .get("statusCode")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u16;
    if let Some(ref s) = scope {
        s.record_http_status(kind, status_code, applies);
    }
    let has_body = parsed.get("body").is_some();
    let body = parsed.get("body").cloned().unwrap_or(Value::Null);
    Ok(AdpProxyResponse {
        status_code,
        has_body,
        body,
    })
}

async fn fetch_once_with_status(
    ctx: &ConnectorContext<'_>,
    inputs: &Value,
    conn_id: &str,
    method: &str,
    path: &str,
    extra: &[(&str, String)],
) -> Result<AdpProxyResponse, ConnectorError> {
    let qs = build_query_string(inputs, extra);
    let body = build_json_body(inputs, method);
    let timeout = inputs.get("timeout").and_then(Value::as_f64).unwrap_or(30.0);
    let resp = adp_proxy_request(ctx, conn_id, method, path, &qs, body.as_ref(), timeout).await?;
    if resp.status_code == 401 {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "ADP API {method} {path} returned 401 after svc token re-mint — the ADP connector credentials are invalid. Reconnect the ADP connector in Settings → Connectors."
            ),
        ));
    }
    Ok(resp)
}

fn run_adp_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let inputs = ctx.inputs;
        let conn_id = inputs
            .get("connectorInstanceId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let endpoint = inputs.get("endpoint").and_then(Value::as_str).unwrap_or("");
        let method = inputs
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET");
        let result_mode = inputs
            .get("result_mode")
            .and_then(Value::as_str)
            .unwrap_or("Top 20");
        let raise_on_status = inputs
            .get("raise_on_status")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let path = resolve_path(inputs)?;
        let limit_param = lookup_endpoint(endpoint).and_then(|d| d.limit_param);

        if result_mode == "All" && method == "GET" {
            if limit_param.is_some() {
                let resp = fetch_once_with_status(ctx, inputs, conn_id, method, &path, &[]).await?;
                if resp.status_code >= 400 {
                    return Err(ConnectorError::plain(
                        "",
                        VENDOR,
                        format!("ADP API GET {path} → {}", resp.status_code),
                    ));
                }
                let arr = resp
                    .body
                    .as_object()
                    .and_then(|m| select_adp_collection_array(m, &path))
                    .cloned()
                    .unwrap_or_default();
                return Ok(json!({ "result": arr }));
            }

            let mut aggregated: Vec<Value> = Vec::new();
            let mut prev_page: Option<(Map<String, Value>, String)> = None;
            for _ in 0..MAX_PAGINATION_ITERATIONS {
                let skip = aggregated.len();
                let resp = fetch_once_with_status(
                    ctx,
                    inputs,
                    conn_id,
                    method,
                    &path,
                    &[
                        ("$top", PAGE_SIZE_FOR_ALL.to_string()),
                        ("$skip", skip.to_string()),
                    ],
                )
                .await?;
                if let Some((ref pp, _)) = prev_page {
                    if is_past_the_end(resp.status_code, Some(&resp.body))
                        && !says_total_above(pp, skip)
                    {
                        break;
                    }
                }
                if resp.status_code >= 400 {
                    return Err(ConnectorError::plain(
                        "",
                        VENDOR,
                        format!(
                            "ADP API GET {path} → {} during pagination (skip={skip})",
                            resp.status_code
                        ),
                    ));
                }
                let Some(page) = resp.body.as_object() else {
                    break;
                };
                let Some(arr) = select_adp_collection_array(page, &path) else {
                    break;
                };
                if arr.is_empty() {
                    break;
                }
                let records_json = serde_json::to_string(arr).unwrap_or_default();
                if prev_page
                    .as_ref()
                    .is_some_and(|(_, prev_rec)| prev_rec == &records_json)
                {
                    break;
                }
                let arr_len = arr.len();
                aggregated.extend(arr.iter().cloned());
                if arr_len < PAGE_SIZE_FOR_ALL && !says_more_follow(page, aggregated.len()) {
                    break;
                }
                prev_page = Some((page.clone(), records_json));
            }
            return Ok(json!({ "result": aggregated }));
        }

        let extra: Vec<(&str, String)> = if result_mode == "Top 20" && method == "GET" {
            vec![(limit_param.unwrap_or("$top"), "20".to_string())]
        } else {
            Vec::new()
        };
        let resp = fetch_once_with_status(ctx, inputs, conn_id, method, &path, &extra).await?;
        if resp.status_code >= 400 && raise_on_status {
            return Err(ConnectorError::plain(
                "",
                VENDOR,
                format!("ADP API {method} {path} → {}", resp.status_code),
            ));
        }
        if !resp.has_body {
            return Ok(json!({}));
        }
        Ok(json!({ "result": resp.body }))
    })
}

fn run_adp_tools<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let selected: Vec<String> = ctx
            .inputs
            .get("tiles")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if selected.is_empty() {
            return Ok(json!({
                "tools": [],
                "status": "No tile groups selected — agent will receive 0 ADP tools."
            }));
        }
        let catalog = adp_tools_catalog();
        let mut tools: Vec<Value> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();
        for label in &selected {
            if let Some(arr) = catalog.get(label).and_then(Value::as_array) {
                tools.extend(arr.iter().cloned());
            } else {
                skipped.push(label.clone());
            }
        }
        let ported_groups = selected.len() - skipped.len();
        let mut status = format!(
            "PREVIEW: {} ADP tool descriptor(s) from {ported_groups} tile group(s) — NOT yet callable (every invocation rejects; use adp-api-request for working ADP integration).",
            tools.len()
        );
        if !skipped.is_empty() {
            status.push_str(&format!(" Skipped (not yet ported): {}.", skipped.join(", ")));
        }
        Ok(json!({ "tools": tools, "status": status }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        ConnectorStepEntry {
            component_id: "adp.adp_api_request",
            version: 4,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(adp_api_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(run_adp_api_request),
        },
        ConnectorStepEntry {
            component_id: "adp.adp_tools",
            version: 1,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::ReadOnly),
            event_filter: None,
            runner: ConnectorRunner::Native(run_adp_tools),
        },
    ]
}
