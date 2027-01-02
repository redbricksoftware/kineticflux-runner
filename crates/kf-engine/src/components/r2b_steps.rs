use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};
use tokio::sync::watch;
use url::Url;

use crate::components::r2a_steps::{
    decode_file_handle, opt_bool, opt_str, req_str, validate_url_syntax, DecodedFileHandle,
    R2aStepError,
};
use crate::http_guard::{
    error_evidence_of_http_guard_error, error_evidence_of_http_status,
    guarded_fetch_in_scope, parse_retry_after_ms,
    validate_and_pin_url, EffectWitness, HttpGuardError, HttpGuardOptions,
    HttpWriteGuard,
};

// ── Component IDs & live versions ────────────────────────────────────────────

pub const DISCORD_MESSAGE_ID: &str = "core.discord-message";
pub const SENDGRID_SEND_EMAIL_ID: &str = "core.sendgrid-send-email";
pub const SMS_SEND_ID: &str = "core.sms-send";
pub const SMTP_SEND_EMAIL_ID: &str = "core.smtp-send-email";

const DISCORD_MAX_ERROR_BYTES: usize = 1_000;
const DISCORD_MAX_RETRY_AFTER_MS: u64 = 10_000;
const DISCORD_TIMEOUT_MS: u64 = 15_000;

const EMAIL_MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;
const SMS_REQUEST_TIMEOUT_MS: u64 = 30_000;


pub fn is_r2b_step(component_id: &str) -> bool {
    matches!(
        component_id,
        DISCORD_MESSAGE_ID | SENDGRID_SEND_EMAIL_ID | SMS_SEND_ID | SMTP_SEND_EMAIL_ID
    )
}

pub const R2B_STEP_VERSIONS: &[(&str, u32)] = &[
    (DISCORD_MESSAGE_ID, 2),
    (SENDGRID_SEND_EMAIL_ID, 2),
    (SMS_SEND_ID, 4),
    (SMTP_SEND_EMAIL_ID, 2),
];

pub fn all_versions() -> &'static [(&'static str, u32)] {
    R2B_STEP_VERSIONS
}

pub fn component_version(component_id: &str) -> Option<u32> {
    match component_id {
        DISCORD_MESSAGE_ID => Some(2),
        SENDGRID_SEND_EMAIL_ID => Some(2),
        SMS_SEND_ID => Some(4),
        SMTP_SEND_EMAIL_ID => Some(2),
        _ => None,
    }
}

pub struct R2bStepContext<'a> {
    pub flow_run_id: &'a str,
    pub organization_id: &'a str,
    pub vertex_id: &'a str,
    pub creds: &'a HashMap<String, HashMap<String, String>>,
    pub witness: &'a EffectWitness,
    pub allow_insecure_http: bool,
    pub allow_private_ips: bool,
    pub extra_ca_cert_der: Option<&'a [u8]>,
    pub cancel_rx: Option<watch::Receiver<bool>>,
    pub write_guard: Option<&'a std::sync::Arc<dyn crate::runtime_services::WriteGuard>>,
    pub credential_resolver:
        Option<&'a std::sync::Arc<dyn crate::runtime_services::CredentialResolver>>,
    pub effect_scope: Option<&'a std::sync::Arc<crate::repeat_safety::EffectScope>>,
    pub test_endpoint_overrides: Option<&'a crate::engine::TestEndpointOverrides>,
}

/// Resolve credentials via `credential_resolver` (worker runtime) or `ctx.creds` (unit/parity
/// tests) and enforce the exact `authType` (and absent-`vendor` rule for Discord) matching Node.
pub(super) async fn resolve_messaging_creds(
    ctx: &R2bStepContext<'_>,
    conn_id: &str,
    expected_auth_type: &str,
    forbid_vendor: bool,
    mismatch_msg: impl FnOnce(&str) -> String,
    missing_msg: &str,
) -> Result<HashMap<String, String>, R2bStepError> {
    if let Some(resolver) = ctx.credential_resolver {
        let resolved = resolver
            .resolve(conn_id, ctx.flow_run_id)
            .await?;
        if resolved.auth_type != expected_auth_type
            || (forbid_vendor && resolved.vendor.is_some())
        {
            return Err(R2bStepError::plain(mismatch_msg(&resolved.auth_type)));
        }
        let mut out = HashMap::new();
        if let Some(obj) = resolved.creds.as_object() {
            for (k, v) in obj {
                match v {
                    Value::String(s) => {
                        out.insert(k.clone(), s.clone());
                    }
                    Value::Number(n) => {
                        out.insert(k.clone(), n.to_string());
                    }
                    Value::Bool(b) => {
                        out.insert(k.clone(), b.to_string());
                    }
                    _ => {}
                }
            }
        }
        return Ok(out);
    }
    let Some(map) = ctx.creds.get(conn_id) else {
        return Err(R2bStepError::plain(missing_msg));
    };
    let got_auth = map
        .get("authType")
        .map(String::as_str)
        .unwrap_or("missing");
    let has_vendor = map.get("vendor").is_some_and(|s| !s.is_empty());
    if got_auth != expected_auth_type || (forbid_vendor && has_vendor) {
        return Err(R2bStepError::plain(mismatch_msg(got_auth)));
    }
    Ok(map.clone())
}

#[derive(Debug, Clone)]
pub struct R2bStepError {
    pub code: Option<&'static str>,
    pub message: String,
    pub retryable: bool,
    pub cancelled: bool,
    pub retry_after_ms: Option<u64>,
    pub taken_over: bool,
    pub evidence: crate::repeat_safety::ErrorEvidence,
}

impl From<crate::runtime_services::CredentialError> for R2bStepError {
    fn from(e: crate::runtime_services::CredentialError) -> Self {
        Self { retryable: e.may_pass, evidence: e.evidence(), ..Self::plain(e.message) }
    }
}

impl R2bStepError {
    pub(super) fn plain(msg: impl Into<String>) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable: false,
            cancelled: false,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence::default(),
        }
    }

    pub(super) fn pre_send(msg: impl Into<String>) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable: false,
            cancelled: false,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence {
                proven_not_applied: true,
                is_not_sent_connect: true,
                ..Default::default()
            },
        }
    }

    pub(super) fn post_send_lost(msg: impl Into<String>) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable: false,
            cancelled: false,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence {
                is_transient_transport: true,
                is_lost_answer: true,
                ..Default::default()
            },
        }
    }

    fn unreadable_write(vendor_name: &str, scope: Option<&std::sync::Arc<crate::repeat_safety::EffectScope>>) -> Self {
        if let Some(s) = scope {
            s.note_contacted();
        }
        Self {
            code: Some("CONNECTOR_API_ERROR"),
            message: crate::unreadable_answer::unreadable_answer_write_message(vendor_name),
            retryable: false,
            cancelled: false,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence {
                is_lost_answer: true,
                proven_not_applied: false,
                ..Default::default()
            },
        }
    }

    pub(super) fn taken_over() -> Self {
        Self {
            code: None,
            message: "another worker has taken over this run".to_string(),
            retryable: false,
            cancelled: false,
            retry_after_ms: None,
            taken_over: true,
            evidence: crate::repeat_safety::ErrorEvidence {
                proven_not_applied: true,
                ..Default::default()
            },
        }
    }

    fn http_guard(err: &HttpGuardError, msg: impl Into<String>, retryable: bool) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable,
            cancelled: matches!(err, HttpGuardError::Cancelled),
            retry_after_ms: None,
            taken_over: matches!(err, HttpGuardError::TakenOver),
            evidence: error_evidence_of_http_guard_error(err),
        }
    }

    fn http_status(
        status: u16,
        msg: impl Into<String>,
        retry_after_ms: Option<u64>,
        retryable: bool,
    ) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable,
            cancelled: false,
            retry_after_ms,
            taken_over: false,
            evidence: error_evidence_of_http_status(status),
        }
    }

    #[allow(dead_code)]
    fn retryable(msg: impl Into<String>, retry_after_ms: Option<u64>) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable: true,
            cancelled: false,
            retry_after_ms,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence {
                is_transient_transport: true,
                ..Default::default()
            },
        }
    }

    pub(super) fn cancelled(msg: impl Into<String>) -> Self {
        Self {
            code: None,
            message: msg.into(),
            retryable: false,
            cancelled: true,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence::default(),
        }
    }
}

// ── Shared helpers ───────────────────────────────────────────────────────────

pub(super) fn is_cancelled(rx: &Option<watch::Receiver<bool>>) -> bool {
    rx.as_ref().is_some_and(|r| *r.borrow())
}

async fn abortable_sleep(
    ms: u64,
    cancel_rx: &Option<watch::Receiver<bool>>,
    abort_msg: &str,
) -> Result<(), R2bStepError> {
    if is_cancelled(cancel_rx) {
        return Err(R2bStepError::cancelled(abort_msg));
    }
    if let Some(rx) = cancel_rx {
        let mut crx = rx.clone();
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(ms)) => Ok(()),
            _ = async {
                while !*crx.borrow() {
                    if crx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => Err(R2bStepError::cancelled(abort_msg)),
        }
    } else {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        Ok(())
    }
}

fn split_addresses(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(super) fn check_no_crlf(fields: &[Option<&str>]) -> Result<(), R2bStepError> {
    for f in fields.iter().flatten() {
        if f.contains('\r') || f.contains('\n') {
            return Err(R2bStepError::plain("Header field contains CR/LF"));
        }
    }
    Ok(())
}

pub(super) fn map_schema_err(e: R2aStepError) -> R2bStepError {
    R2bStepError::plain(e.message)
}

pub(super) fn collect_attachments(inputs: &Value) -> Result<Vec<(String, Vec<u8>, Option<String>)>, R2bStepError> {
    let mut out: Vec<(String, Vec<u8>, Option<String>)> = Vec::new();
    if let Some(file_val) = inputs.get("file") {
        let fh: DecodedFileHandle = decode_file_handle(file_val).map_err(R2bStepError::plain)?;
        out.push((fh.filename, fh.bytes, Some(fh.mime_type)));
    }
    if let Some(raw_arr) = inputs.get("attachments") {
        let arr = raw_arr
            .as_array()
            .ok_or_else(|| R2bStepError::plain("attachments must be an array"))?;
        for item in arr {
            let filename = req_str(item, "filename").map_err(map_schema_err)?.to_string();
            let content_type = opt_str(item, "contentType")
                .map_err(map_schema_err)?
                .map(str::to_owned);
            let bytes = match item.get("content") {
                Some(Value::String(s)) => B64_STD
                    .decode(s)
                    .map_err(|e| R2bStepError::plain(format!("attachment.content invalid base64: {e}")))?,
                Some(Value::Array(a)) => {
                    let mut v = Vec::with_capacity(a.len());
                    for b in a {
                        let n = b
                            .as_u64()
                            .filter(|&x| x <= 255)
                            .ok_or_else(|| R2bStepError::plain("attachment.content array must hold bytes"))?;
                        v.push(n as u8);
                    }
                    v
                }
                _ => return Err(R2bStepError::plain("attachment.content must be base64 string or byte array")),
            };
            out.push((filename, bytes, content_type));
        }
    }
    let total: usize = out.iter().map(|(_, b, _)| b.len()).sum();
    if total > EMAIL_MAX_ATTACHMENT_BYTES {
        return Err(R2bStepError::plain("Attachments exceed 25 MB combined"));
    }
    Ok(out)
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(&percent_encode_form_value(k));
        out.push('=');
        out.push_str(&percent_encode_form_value(v));
    }
    out
}

/// `application/x-www-form-urlencoded` encoding matching JS `URLSearchParams` (space -> `+`).
fn percent_encode_form_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_encode_form(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn extract_retry_after_ms(headers: &HashMap<String, String>) -> Option<u64> {
    parse_retry_after_ms(headers)
}

pub(super) fn scrub(msg: &str, secret: &str) -> String {
    if secret.is_empty() {
        msg.to_string()
    } else {
        msg.replace(secret, "***")
    }
}

/// Exact port of `@sendgrid/helpers/helpers/split-name-email.js`.
fn split_name_email(raw: &str) -> (String, String) {
    let Some((name, rest)) = raw.split_once('<') else {
        return (String::new(), raw.to_string());
    };
    (name.trim().to_string(), rest.replace('>', "").trim().to_string())
}

/// Exact port of `@sendgrid/helpers/classes/email-address.js` `toJSON()`.
fn sendgrid_address_json(raw: &str) -> Value {
    let (name, email) = split_name_email(raw);
    let mut obj = Map::new();
    obj.insert("email".into(), Value::String(email));
    if !name.is_empty() {
        obj.insert("name".into(), Value::String(name));
    }
    Value::Object(obj)
}

fn origin_rewrite_map(origin: &str, target: Option<&str>) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Some(t) = target {
        m.insert(origin.to_string(), t.trim_end_matches('/').to_string());
    }
    m
}

/// Parse Discord's `Retry-After` matching JS `Number(res.headers.get('retry-after') ?? '1')`:
/// finite positive number -> `secs * 1000`; anything else (including HTTP-Date strings) -> `1000`,
/// capped at `DISCORD_MAX_RETRY_AFTER_MS` (10_000 ms).
fn parse_discord_retry_after_ms(headers: &HashMap<String, String>) -> u64 {
    let raw = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .map(|(_, v)| v.trim())
        .unwrap_or("1");
    let ms = match raw.parse::<f64>() {
        Ok(secs) if secs.is_finite() && secs > 0.0 => (secs * 1000.0) as u64,
        _ => 1_000,
    };
    ms.min(DISCORD_MAX_RETRY_AFTER_MS)
}

/// Set (replace or append once) the `wait=true` query parameter, matching JS `u.searchParams.set('wait', 'true')`.
fn set_query_param(u: &mut Url, key: &str, value: &str) {
    let mut pairs: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut replaced = false;
    for (k, v) in &mut pairs {
        if k == key {
            if !replaced {
                *v = value.to_string();
                replaced = true;
            } else {
                k.clear();
            }
        }
    }
    pairs.retain(|(k, _)| !k.is_empty());
    if !replaced {
        pairs.push((key.to_string(), value.to_string()));
    }
    let mut ser = u.query_pairs_mut();
    ser.clear();
    for (k, v) in pairs {
        ser.append_pair(&k, &v);
    }
}

// ── 1. core.discord-message (v2) ─────────────────────────────────────────────

fn is_valid_discord_host(host: &str) -> bool {
    matches!(host, "discord.com" | "discordapp.com" | "canary.discord.com")
}

pub async fn run_discord_message(
    inputs: &Value,
    ctx: &R2bStepContext<'_>,
) -> Result<Value, R2bStepError> {
    static PATH_RE: OnceLock<Regex> = OnceLock::new();
    let path_re = PATH_RE.get_or_init(|| {
        Regex::new(r"^/api/(?:v\d{1,2}/)?webhooks/\d+/[A-Za-z0-9_-]+$").unwrap()
    });

    let conn_id = req_str(inputs, "discordConnection").map_err(map_schema_err)?;
    if conn_id.is_empty() {
        return Err(R2bStepError::plain("Discord connection is required."));
    }
    let content = opt_str(inputs, "content")
        .map_err(map_schema_err)?
        .filter(|s| !s.is_empty());
    let username = opt_str(inputs, "username")
        .map_err(map_schema_err)?
        .filter(|s| !s.is_empty());
    let avatar_url = opt_str(inputs, "avatarUrl")
        .map_err(map_schema_err)?
        .filter(|s| !s.is_empty());
    let tts = opt_bool(inputs, "tts").map_err(map_schema_err)?;
    let embeds = match inputs.get("embeds") {
        None => None,
        Some(Value::Array(arr)) => {
            for (i, item) in arr.iter().enumerate() {
                if !item.is_object() {
                    return Err(R2bStepError::plain(format!(
                        "embeds[{i}] must be an object"
                    )));
                }
            }
            Some(arr)
        }
        Some(_) => return Err(R2bStepError::plain("embeds must be an array of objects")),
    };

    let creds = resolve_messaging_creds(
        ctx,
        conn_id,
        "DISCORD_WEBHOOK",
        true,
        |got| format!("Discord connection resolved to authType='{got}', expected DISCORD_WEBHOOK."),
        "Discord connection is missing webhookUrl.",
    )
    .await?;
    let webhook_url = creds
        .get("webhookUrl")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| R2bStepError::plain("Discord connection is missing webhookUrl."))?;

    let mut u = Url::parse(webhook_url).map_err(|_| {
        R2bStepError::plain(
            "webhookUrl must be an https://discord.com/api/webhooks/... URL without credentials",
        )
    })?;
    let scheme_ok = u.scheme() == "https";
    let host_ok = u.host_str().is_some_and(is_valid_discord_host);
    if !scheme_ok
        || !u.username().is_empty()
        || u.password().is_some()
        || !host_ok
        || !path_re.is_match(u.path())
    {
        return Err(R2bStepError::plain(
            "webhookUrl must be an https://discord.com/api/webhooks/... URL without credentials",
        ));
    }

    if content.is_none() && embeds.is_none_or(|a| a.is_empty()) {
        return Err(R2bStepError::plain(
            "Either content or embeds must be provided",
        ));
    }
    if let Some(arr) = embeds {
        if arr.len() > 10 {
            return Err(R2bStepError::plain("Max 10 embeds per message"));
        }
    }

    let redacted_path = u.path().to_string();
    let redacted_origin = u.origin().ascii_serialization();
    set_query_param(&mut u, "wait", "true");
    let post_url = u.to_string();

    let mut body = Map::new();
    if let Some(c) = content {
        body.insert("content".into(), Value::String(c.to_string()));
    }
    if let Some(un) = username {
        body.insert("username".into(), Value::String(un.to_string()));
    }
    if let Some(av) = avatar_url {
        body.insert("avatar_url".into(), Value::String(av.to_string()));
    }
    if let Some(em) = embeds {
        body.insert("embeds".into(), Value::Array(em.clone()));
    }
    if tts == Some(true) {
        body.insert("tts".into(), Value::Bool(true));
    }
    let body_bytes = Bytes::from(serde_json::to_string(&Value::Object(body)).expect("json"));

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let discord_override = ctx
        .test_endpoint_overrides
        .and_then(|o| o.discord_base_url.as_deref());
    let opts = HttpGuardOptions {
        allow_insecure_http: false,
        allow_private_ips: false,
        max_response_bytes: 1024 * 1024,
        max_redirects: 0,
        return_redirect_response: true,
        timeout: Duration::from_millis(DISCORD_TIMEOUT_MS),
        extra_ca_cert_der: ctx.extra_ca_cert_der.map(|b| b.to_vec()),
        cancel_rx: ctx.cancel_rx.clone(),
        org_id: Some(ctx.organization_id.to_string()),
        write_guard: ctx.write_guard.map(|g| HttpWriteGuard {
            guard: std::sync::Arc::clone(g),
            vertex_id: ctx.vertex_id.to_string(),
            harmless: false,
        }),
        test_origin_rewrites: origin_rewrite_map(&redacted_origin, discord_override),
        ..HttpGuardOptions::default()
    };

    let mut resp = guarded_fetch_in_scope(
        &post_url,
        "POST",
        headers.clone(),
        Some(body_bytes.clone()),
        &opts,
        ctx.witness,
        ctx.effect_scope,
        crate::repeat_safety::RequestKind::Write,
        true,
    )
    .await
    .map_err(|e| match &e {
        HttpGuardError::TakenOver => R2bStepError::taken_over(),
        HttpGuardError::Cancelled => R2bStepError::cancelled("discord-message retry aborted"),
        HttpGuardError::TooManyRedirects(_) => {
            R2bStepError::http_guard(&e, "Discord webhook rejected redirect (3xx)", false)
        }
        other => R2bStepError::http_guard(
            &e,
            format!(
                "Discord webhook failed: {}",
                other.to_string().replace(&redacted_path, "<redacted-webhook>")
            ),
            matches!(other, HttpGuardError::PreResponseTransport(_)),
        ),
    })?;

    if resp.status == 429 {
        let wait_ms = parse_discord_retry_after_ms(&resp.headers);
        abortable_sleep(wait_ms, &ctx.cancel_rx, "discord-message retry aborted").await?;
        resp = guarded_fetch_in_scope(
            &post_url,
            "POST",
            headers,
            Some(body_bytes),
            &opts,
            ctx.witness,
            ctx.effect_scope,
            crate::repeat_safety::RequestKind::Write,
            true,
        )
        .await
        .map_err(|e| match &e {
            HttpGuardError::TakenOver => R2bStepError::taken_over(),
            HttpGuardError::Cancelled => R2bStepError::cancelled("discord-message retry aborted"),
            other => R2bStepError::http_guard(
                &e,
                format!(
                    "Discord webhook failed: {}",
                    other.to_string().replace(&redacted_path, "<redacted-webhook>")
                ),
                matches!(other, HttpGuardError::PreResponseTransport(_)),
            ),
        })?;
    }

    if (300..400).contains(&resp.status) {
        return Err(R2bStepError::http_status(
            resp.status,
            format!("Discord webhook rejected redirect ({})", resp.status),
            None,
            false,
        ));
    }
    if !(200..300).contains(&resp.status) {
        let snippet_raw = String::from_utf8_lossy(&resp.body[..resp.body.len().min(DISCORD_MAX_ERROR_BYTES)]);
        let snippet: String = snippet_raw
            .replace(&redacted_path, "<redacted-webhook>")
            .chars()
            .take(200)
            .collect();
        return Err(R2bStepError::http_status(
            resp.status,
            format!(
                "Discord webhook failed: {} {snippet} (url: {redacted_origin}<redacted-webhook>)",
                resp.status
            ),
            extract_retry_after_ms(&resp.headers),
            resp.status == 429,
        ));
    }

    let parsed: Value = serde_json::from_slice(&resp.body)
        .map_err(|_| R2bStepError::unreadable_write("Discord", ctx.effect_scope))?;
    let message_id = crate::unreadable_answer::written_id_str(
        "Discord",
        parsed.get("id").and_then(Value::as_str),
    )
    .map_err(|_| R2bStepError::unreadable_write("Discord", ctx.effect_scope))?;
    let channel_id = parsed
        .get("channel_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    Ok(json!({ "messageId": message_id, "channelId": channel_id }))
}

// ── 2. core.sendgrid-send-email (v2) ─────────────────────────────────────────

pub async fn run_sendgrid_send_email(
    inputs: &Value,
    ctx: &R2bStepContext<'_>,
) -> Result<Value, R2bStepError> {
    let conn_id = req_str(inputs, "sendgridConnection").map_err(map_schema_err)?;
    let from = req_str(inputs, "from").map_err(map_schema_err)?;
    let to = req_str(inputs, "to").map_err(map_schema_err)?;
    let subject = req_str(inputs, "subject").map_err(map_schema_err)?;
    let body = req_str(inputs, "body").map_err(map_schema_err)?;
    let cc = opt_str(inputs, "cc").map_err(map_schema_err)?.filter(|s| !s.is_empty());
    let bcc = opt_str(inputs, "bcc").map_err(map_schema_err)?.filter(|s| !s.is_empty());
    let reply_to = opt_str(inputs, "replyTo").map_err(map_schema_err)?.filter(|s| !s.is_empty());
    let html_body = opt_str(inputs, "htmlBody").map_err(map_schema_err)?.filter(|s| !s.is_empty());
    let attachments = collect_attachments(inputs)?;

    if conn_id.is_empty() {
        return Err(R2bStepError::plain("sendgridConnection is required"));
    }
    let creds = resolve_messaging_creds(
        ctx,
        conn_id,
        "SENDGRID_API_KEY",
        false,
        |got| format!("expected SENDGRID_API_KEY, got {got}"),
        "expected SENDGRID_API_KEY, got missing",
    )
    .await?;
    let api_key = creds
        .get("apiKey")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| R2bStepError::plain("SendGrid credential is missing apiKey"))?;

    check_no_crlf(&[Some(from), Some(to), cc, bcc, reply_to, Some(subject)])?;

    if is_cancelled(&ctx.cancel_rx) {
        return Err(R2bStepError::cancelled("SendGrid send aborted"));
    }

    let to_list = split_addresses(to);
    let mut pers = Map::new();
    pers.insert(
        "to".into(),
        Value::Array(to_list.iter().map(|e| sendgrid_address_json(e)).collect()),
    );
    if let Some(c) = cc {
        pers.insert(
            "cc".into(),
            Value::Array(split_addresses(c).iter().map(|e| sendgrid_address_json(e)).collect()),
        );
    }
    if let Some(b) = bcc {
        pers.insert(
            "bcc".into(),
            Value::Array(split_addresses(b).iter().map(|e| sendgrid_address_json(e)).collect()),
        );
    }

    // Match @sendgrid/mail exact JSON key order:
    // top-level: from, subject, personalizations, [attachments], content, [reply_to]
    // content item: value, type
    let mut content_arr = vec![json!({ "value": body, "type": "text/plain" })];
    if let Some(h) = html_body {
        content_arr.push(json!({ "value": h, "type": "text/html" }));
    }

    let mut mail = Map::new();
    mail.insert("from".into(), sendgrid_address_json(from));
    mail.insert("subject".into(), Value::String(subject.to_string()));
    mail.insert("personalizations".into(), Value::Array(vec![Value::Object(pers)]));
    if !attachments.is_empty() {
        mail.insert(
            "attachments".into(),
            Value::Array(
                attachments
                    .into_iter()
                    .map(|(fname, bytes, ctype)| {
                        let mut a = Map::new();
                        a.insert("filename".into(), Value::String(fname));
                        a.insert("content".into(), Value::String(B64_STD.encode(&bytes)));
                        if let Some(ct) = ctype {
                            a.insert("type".into(), Value::String(ct));
                        }
                        a.insert("disposition".into(), Value::String("attachment".into()));
                        Value::Object(a)
                    })
                    .collect(),
            ),
        );
    }
    mail.insert("content".into(), Value::Array(content_arr));
    if let Some(rt) = reply_to {
        mail.insert("reply_to".into(), sendgrid_address_json(rt));
    }

    let endpoint = "https://api.sendgrid.com/v3/mail/send";
    let sg_override = ctx
        .test_endpoint_overrides
        .and_then(|o| o.sendgrid_base_url.as_deref());

    let mut headers = HashMap::new();
    headers.insert("authorization".into(), format!("Bearer {api_key}"));
    headers.insert("content-type".into(), "application/json".into());
    let mut cred_headers = HashMap::new();
    cred_headers.insert("authorization".into(), format!("Bearer {api_key}"));

    let opts = HttpGuardOptions {
        allow_insecure_http: false,
        allow_private_ips: false,
        max_response_bytes: 1024 * 1024,
        max_redirects: 0,
        timeout: Duration::from_secs(30),
        credential_headers: cred_headers,
        extra_ca_cert_der: ctx.extra_ca_cert_der.map(|b| b.to_vec()),
        cancel_rx: ctx.cancel_rx.clone(),
        org_id: Some(ctx.organization_id.to_string()),
        write_guard: ctx.write_guard.map(|g| HttpWriteGuard {
            guard: std::sync::Arc::clone(g),
            vertex_id: ctx.vertex_id.to_string(),
            harmless: false,
        }),
        test_origin_rewrites: origin_rewrite_map("https://api.sendgrid.com", sg_override),
        ..HttpGuardOptions::default()
    };

    let body_bytes = Bytes::from(serde_json::to_string(&Value::Object(mail)).expect("json"));
    let resp = guarded_fetch_in_scope(
        endpoint,
        "POST",
        headers,
        Some(body_bytes),
        &opts,
        ctx.witness,
        ctx.effect_scope,
        crate::repeat_safety::RequestKind::Write,
        true,
    )
    .await
    .map_err(|e| match &e {
        HttpGuardError::TakenOver => R2bStepError::taken_over(),
        HttpGuardError::Cancelled => R2bStepError::cancelled("SendGrid send aborted"),
        other => R2bStepError::http_guard(
            &e,
            format!("Email send failed: {}", scrub(&other.to_string(), api_key)),
            matches!(other, HttpGuardError::PreResponseTransport(_)),
        ),
    })?;

    if !(200..300).contains(&resp.status) {
        let snippet: String = String::from_utf8_lossy(&resp.body)
            .chars()
            .take(200)
            .collect();
        return Err(R2bStepError::http_status(
            resp.status,
            format!("Email send failed: {} {}", resp.status, scrub(&snippet, api_key)),
            extract_retry_after_ms(&resp.headers),
            resp.status == 429,
        ));
    }
    if resp.status != 202 {
        return Err(R2bStepError::unreadable_write("SendGrid", ctx.effect_scope));
    }
    let message_id = crate::unreadable_answer::written_id_str(
        "SendGrid",
        resp.headers.get("x-message-id").map(String::as_str),
    )
    .map_err(|_| R2bStepError::unreadable_write("SendGrid", ctx.effect_scope))?;

    let accepted = if to_list.is_empty() {
        vec![to.to_string()]
    } else {
        to_list
    };
    Ok(json!({
        "messageId": message_id,
        "accepted": accepted,
        "rejected": [],
    }))
}

// ── 3. core.sms-send (v4) ────────────────────────────────────────────────────

fn aws_sns_sender_attribute(from: &str) -> Result<Option<(&'static str, String)>, R2bStepError> {
    static NUM_RE: OnceLock<Regex> = OnceLock::new();
    static NAME_RE: OnceLock<Regex> = OnceLock::new();
    let trimmed = from.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if NUM_RE.get_or_init(|| Regex::new(r"^\+?\d{5,14}$").unwrap()).is_match(trimmed) {
        return Ok(Some(("AWS.MM.SMS.OriginationNumber", trimmed.to_string())));
    }
    let has_letter = trimmed.bytes().any(|b| b.is_ascii_alphabetic());
    if has_letter && NAME_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9-]{3,11}$").unwrap()).is_match(trimmed) {
        return Ok(Some(("AWS.SNS.SMS.SenderID", trimmed.to_string())));
    }
    Err(R2bStepError::plain(
        "From / Sender ID is not valid for AWS SNS. Enter a phone number of your AWS account such as +15551234567, a name of 3 to 11 letters, digits and hyphens with at least one letter, or nothing.",
    ))
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

pub async fn run_sms_send(
    inputs: &Value,
    ctx: &R2bStepContext<'_>,
) -> Result<Value, R2bStepError> {
    static TWILIO_SID_RE: OnceLock<Regex> = OnceLock::new();
    let provider = req_str(inputs, "provider").map_err(map_schema_err)?;
    if provider != "twilio" && provider != "aws-sns" {
        return Err(R2bStepError::plain("provider must be twilio or aws-sns"));
    }
    let _twilio_cred_check = opt_str(inputs, "twilioCredential").map_err(map_schema_err)?;
    let _aws_cred_check = opt_str(inputs, "awsSnsCredential").map_err(map_schema_err)?;
    let to = req_str(inputs, "to").map_err(map_schema_err)?;
    if to.is_empty() {
        return Err(R2bStepError::plain("to is required"));
    }
    let body = req_str(inputs, "body").map_err(map_schema_err)?;
    if body.is_empty() {
        return Err(R2bStepError::plain("body is required"));
    }
    // Match Node zod@4.6.7 (`v4/core/checks.js:272`, `util.codePointLength`): string max length
    // is measured in Unicode code points, not UTF-16 units (so 1600 emoji pass, 1601 fail).
    if body.chars().count() > 1600 {
        return Err(R2bStepError::plain("body must be at most 1600 characters"));
    }
    let from = opt_str(inputs, "from").map_err(map_schema_err)?.filter(|s| !s.is_empty());
    let status_callback = opt_str(inputs, "statusCallback")
        .map_err(map_schema_err)?
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(cb) = status_callback {
        validate_url_syntax(cb, "statusCallback").map_err(map_schema_err)?;
    }

    if provider == "twilio" {
        let from_val = from.ok_or_else(|| {
            R2bStepError::plain("From / Sender ID is required when provider='twilio'.")
        })?;
        let cred_id = inputs
            .get("twilioCredential")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                R2bStepError::plain("Twilio credential is required when provider='twilio'.")
            })?;
        let creds = resolve_messaging_creds(
            ctx,
            cred_id,
            "TWILIO",
            false,
            |got| format!("Twilio credential resolved to authType='{got}', expected TWILIO."),
            "Twilio credential is missing accountSid or authToken.",
        )
        .await?;
        let account_sid = creds
            .get("accountSid")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| R2bStepError::plain("Twilio credential is missing accountSid or authToken."))?;
        let auth_token = creds
            .get("authToken")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| R2bStepError::plain("Twilio credential is missing accountSid or authToken."))?;

        if !TWILIO_SID_RE
            .get_or_init(|| Regex::new(r"^AC[a-zA-Z0-9]{32}$").unwrap())
            .is_match(account_sid)
        {
            return Err(R2bStepError::plain(
                "accountSid must be a Twilio Account SID (AC + 32 alphanumeric chars)",
            ));
        }

        if let Some(cb) = status_callback {
            let cb_opts = HttpGuardOptions {
                allow_insecure_http: false,
                allow_private_ips: false,
                ..HttpGuardOptions::default()
            };
            validate_and_pin_url(cb, &cb_opts)
                .await
                .map_err(|e| R2bStepError::plain(format!("statusCallback invalid: {e}")))?;
        }

        let endpoint = format!(
            "https://api.twilio.com/2010-04-01/Accounts/{}/Messages.json",
            percent_encode_form(account_sid)
        );
        let tw_override = ctx
            .test_endpoint_overrides
            .and_then(|o| o.twilio_base_url.as_deref());
        let mut pairs = vec![("To", to), ("From", from_val), ("Body", body)];
        if let Some(cb) = status_callback {
            pairs.push(("StatusCallback", cb));
        }
        let encoded = form_encode(&pairs);
        let auth_val = format!("Basic {}", B64_STD.encode(format!("{account_sid}:{auth_token}")));
        let mut headers = HashMap::new();
        headers.insert("authorization".into(), auth_val.clone());
        headers.insert("content-type".into(), "application/x-www-form-urlencoded".into());
        let mut cred_headers = HashMap::new();
        cred_headers.insert("authorization".into(), auth_val);

        let opts = HttpGuardOptions {
            allow_insecure_http: false,
            allow_private_ips: false,
            max_response_bytes: 1024 * 1024,
            max_redirects: 0,
            timeout: Duration::from_millis(SMS_REQUEST_TIMEOUT_MS),
            credential_headers: cred_headers,
            extra_ca_cert_der: ctx.extra_ca_cert_der.map(|b| b.to_vec()),
            cancel_rx: ctx.cancel_rx.clone(),
            org_id: Some(ctx.organization_id.to_string()),
            write_guard: ctx.write_guard.map(|g| HttpWriteGuard {
                guard: std::sync::Arc::clone(g),
                vertex_id: ctx.vertex_id.to_string(),
                harmless: false,
            }),
            test_origin_rewrites: origin_rewrite_map("https://api.twilio.com", tw_override),
            ..HttpGuardOptions::default()
        };

        let resp = guarded_fetch_in_scope(
            &endpoint,
            "POST",
            headers,
            Some(Bytes::from(encoded)),
            &opts,
            ctx.witness,
            ctx.effect_scope,
            crate::repeat_safety::RequestKind::Write,
            true,
        )
        .await
        .map_err(|e| match &e {
            HttpGuardError::TakenOver => R2bStepError::taken_over(),
            HttpGuardError::Cancelled => R2bStepError::cancelled("SMS send aborted"),
            other => R2bStepError::http_guard(
                &e,
                format!("Twilio SMS send failed: {}", scrub(&other.to_string(), auth_token)),
                matches!(other, HttpGuardError::PreResponseTransport(_)),
            ),
        })?;

        if !(200..300).contains(&resp.status) {
            let err_text: String = String::from_utf8_lossy(&resp.body)
                .chars()
                .take(300)
                .collect();
            let msg = format!(
                "Twilio SMS send failed: {} {}",
                resp.status,
                scrub(&err_text, auth_token)
            );
            return Err(R2bStepError::http_status(
                resp.status,
                msg,
                extract_retry_after_ms(&resp.headers),
                resp.status == 429,
            ));
        }

        let parsed: Value = serde_json::from_slice(&resp.body)
            .map_err(|_| R2bStepError::unreadable_write("Twilio", ctx.effect_scope))?;
        let sid = crate::unreadable_answer::written_id_str(
            "Twilio",
            parsed.get("sid").and_then(Value::as_str),
        )
        .map_err(|_| R2bStepError::unreadable_write("Twilio", ctx.effect_scope))?;
        return Ok(json!({
            "sid": sid,
            "status": parsed.get("status").and_then(Value::as_str).unwrap_or(""),
            "to": parsed.get("to").and_then(Value::as_str).unwrap_or(to),
            "from": parsed.get("from").and_then(Value::as_str).unwrap_or(from_val),
            "dateCreated": parsed.get("date_created").cloned().unwrap_or(Value::Null),
        }));
    }

    if provider == "aws-sns" {
        let cred_id = inputs
            .get("awsSnsCredential")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                R2bStepError::plain("AWS SNS credential is required when provider='aws-sns'.")
            })?;
        let creds = resolve_messaging_creds(
            ctx,
            cred_id,
            "AWS_SNS",
            false,
            |got| format!("AWS SNS credential resolved to authType='{got}', expected AWS_SNS."),
            "AWS SNS credential is missing accessKeyId, secretAccessKey, or region.",
        )
        .await?;
        let access_key_id = creds
            .get("accessKeyId")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| R2bStepError::plain("AWS SNS credential is missing accessKeyId, secretAccessKey, or region."))?;
        let secret_access_key = creds
            .get("secretAccessKey")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| R2bStepError::plain("AWS SNS credential is missing accessKeyId, secretAccessKey, or region."))?;
        let region = creds
            .get("region")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| R2bStepError::plain("AWS SNS credential is missing accessKeyId, secretAccessKey, or region."))?;

        let sender_attr = aws_sns_sender_attribute(from.unwrap_or(""))?;
        let mut owned_pairs: Vec<(String, String)> = vec![
            ("Action".into(), "Publish".into()),
            ("Version".into(), "2010-03-31".into()),
            ("PhoneNumber".into(), to.into()),
            ("Message".into(), body.into()),
            ("MessageAttributes.entry.1.Name".into(), "AWS.SNS.SMS.SMSType".into()),
            ("MessageAttributes.entry.1.Value.DataType".into(), "String".into()),
            ("MessageAttributes.entry.1.Value.StringValue".into(), "Transactional".into()),
        ];
        if let Some((attr_name, attr_val)) = sender_attr {
            owned_pairs.push(("MessageAttributes.entry.2.Name".into(), attr_name.into()));
            owned_pairs.push(("MessageAttributes.entry.2.Value.DataType".into(), "String".into()));
            owned_pairs.push(("MessageAttributes.entry.2.Value.StringValue".into(), attr_val));
        }
        let pair_refs: Vec<(&str, &str)> = owned_pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        // AWS SNS SigV4 canonical query/form body uses RFC 3986 percent-encoding (`%20`).
        let mut aws_encoded = String::new();
        for (i, (k, v)) in pair_refs.iter().enumerate() {
            if i > 0 {
                aws_encoded.push('&');
            }
            aws_encoded.push_str(&percent_encode_form(k));
            aws_encoded.push('=');
            aws_encoded.push_str(&percent_encode_form(v));
        }
        let encoded = aws_encoded;

        let endpoint = format!("https://sns.{region}.{}/", crate::aws_sigv4::aws_domain(region));
        let origin = format!("https://sns.{region}.{}", crate::aws_sigv4::aws_domain(region));
        let sns_override = ctx
            .test_endpoint_overrides
            .and_then(|o| o.aws_sns_endpoint.as_deref());
        let parsed_ep = Url::parse(&endpoint).map_err(|e| R2bStepError::plain(e.to_string()))?;
        let host_header = match parsed_ep.port() {
            Some(p) => format!("{}:{p}", parsed_ep.host_str().unwrap_or("")),
            None => parsed_ep.host_str().unwrap_or("").to_string(),
        };
        let payload_hash = crate::aws_sigv4::sha256_hex(encoded.as_bytes());
        // Again only when AWS refused it for now: otherwise nobody knows whether the message went out.
        let mut attempt = 1;
        let resp = loop {
            let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
            let headers = crate::aws_sigv4::sign_sigv4(&crate::aws_sigv4::SigV4Request {
                method: "POST",
                canonical_uri: parsed_ep.path(),
                canonical_query: "",
                host: &host_header,
                region,
                service: "sns",
                access_key_id,
                secret_access_key,
                session_token: None,
                amz_date: &amz_date,
                payload_hash: &payload_hash,
                extra_headers: &[("content-type", "application/x-www-form-urlencoded")],
            });
            let opts = HttpGuardOptions {
                allow_insecure_http: false,
                allow_private_ips: false,
                max_response_bytes: 1024 * 1024,
                max_redirects: 0,
                timeout: Duration::from_millis(SMS_REQUEST_TIMEOUT_MS),
                credential_headers: headers.clone(),
                extra_ca_cert_der: ctx.extra_ca_cert_der.map(|b| b.to_vec()),
                cancel_rx: ctx.cancel_rx.clone(),
                org_id: Some(ctx.organization_id.to_string()),
                write_guard: ctx.write_guard.map(|g| HttpWriteGuard {
                    guard: std::sync::Arc::clone(g),
                    vertex_id: ctx.vertex_id.to_string(),
                    harmless: false,
                }),
                test_origin_rewrites: origin_rewrite_map(&origin, sns_override),
                ..HttpGuardOptions::default()
            };

            let answer = guarded_fetch_in_scope(
                &endpoint,
                "POST",
                headers,
                Some(Bytes::from(encoded.clone())),
                &opts,
                ctx.witness,
                ctx.effect_scope,
                crate::repeat_safety::RequestKind::Write,
                true,
            )
            .await
            .map_err(|e| match &e {
                HttpGuardError::TakenOver => R2bStepError::taken_over(),
                HttpGuardError::Cancelled => R2bStepError::cancelled("SMS send aborted"),
                other => R2bStepError::http_guard(
                    &e,
                    format!("AWS SNS SMS send failed: {}", scrub(&other.to_string(), secret_access_key)),
                    matches!(other, HttpGuardError::PreResponseTransport(_)),
                ),
            })?;
            if attempt == crate::connectors::groups::g14::common::AWS_MAX_ATTEMPTS || !crate::connectors::groups::g14::common::is_throttled(&answer) {
                break answer;
            }
            let wait = crate::connectors::groups::g14::common::throttle_wait_ms(attempt, &answer.headers);
            if !crate::connectors::rate_limit_wait::sleep_unless_cancelled(Duration::from_millis(wait), ctx.cancel_rx.as_ref()).await {
                return Err(R2bStepError::cancelled("SMS send aborted"));
            }
            attempt += 1;
        };

        let xml = String::from_utf8_lossy(&resp.body).into_owned();
        if !(200..300).contains(&resp.status) {
            let msg = format!(
                "AWS SNS SMS send failed: {} {}",
                resp.status,
                scrub(&xml.chars().take(300).collect::<String>(), secret_access_key)
            );
            let retryable = crate::connectors::groups::g14::common::is_throttled(&resp);
            return Err(R2bStepError::http_status(
                resp.status,
                msg,
                extract_retry_after_ms(&resp.headers),
                retryable,
            ));
        }
        if !crate::unreadable_answer::looks_like_aws_xml(&xml) {
            return Err(R2bStepError::unreadable_write("AWS SNS", ctx.effect_scope));
        }
        let message_id = crate::unreadable_answer::written_id_str(
            "AWS SNS",
            extract_xml_tag(&xml, "MessageId").as_deref(),
        )
        .map_err(|_| R2bStepError::unreadable_write("AWS SNS", ctx.effect_scope))?
        .to_string();
        return Ok(json!({
            "sid": message_id,
            "status": "sent",
            "to": to,
            "from": from.unwrap_or(""),
            "dateCreated": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        }));
    }

    Err(R2bStepError::plain(format!(
        "Unknown provider: '{provider}'. Must be one of: twilio, aws-sns."
    )))
}

// ── Top-level dispatcher ─────────────────────────────────────────────────────

pub async fn dispatch_r2b_step(
    component_id: &str,
    inputs: &Value,
    ctx: &R2bStepContext<'_>,
) -> Result<Value, R2bStepError> {
    match component_id {
        DISCORD_MESSAGE_ID => run_discord_message(inputs, ctx).await,
        SENDGRID_SEND_EMAIL_ID => run_sendgrid_send_email(inputs, ctx).await,
        SMS_SEND_ID => run_sms_send(inputs, ctx).await,
        SMTP_SEND_EMAIL_ID => super::smtp::run_smtp_send_email(inputs, ctx).await,
        other => Err(R2bStepError::plain(format!("unknown R2b step: {other}"))),
    }
}
