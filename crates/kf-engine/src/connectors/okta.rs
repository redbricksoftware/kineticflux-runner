use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use super::helpers::{message_text, CheckedHost, ConnectorAuth, ConnectorError, ConnectorHttp, ErrorTable, PathSegment};
use crate::http_guard::{EffectWitness, HttpGuardOptions};

pub fn redact_okta_key(s: &str) -> String {
    static TOK_RE: OnceLock<Regex> = OnceLock::new();
    static SSWS_RE: OnceLock<Regex> = OnceLock::new();
    static BEARER_RE: OnceLock<Regex> = OnceLock::new();
    static AUTH_RE: OnceLock<Regex> = OnceLock::new();
    let tok = TOK_RE.get_or_init(|| Regex::new(r"00[A-Za-z0-9_-]{20,}").unwrap());
    let ssws = SSWS_RE.get_or_init(|| Regex::new(r"SSWS\s+\S+").unwrap());
    let bearer = BEARER_RE.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap());
    let auth = AUTH_RE.get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap());
    let r = tok.replace_all(s, "[redacted-okta-token]");
    let r = ssws.replace_all(&r, "SSWS [REDACTED]");
    let r = bearer.replace_all(&r, "Bearer [REDACTED]");
    auth.replace_all(&r, "${1}[REDACTED]").into_owned()
}

fn extract_okta_message(body: Option<&Value>, status: u16) -> Option<String> {
    if let Some(b) = body {
        if let Some(v) = b.get("errorSummary").filter(|x| !x.is_null()) {
            return Some(message_text(v));
        }
        if let Some(v) = b.get("message").filter(|x| !x.is_null()) {
            return Some(message_text(v));
        }
    }
    Some(format!("Okta API error: HTTP {status}"))
}

const ERROR_TABLE: ErrorTable<'static> = ErrorTable {
    vendor: "okta",
    default_message: "Okta request failed",
    use_epoch_rate_limit_reset: true,
    redact: redact_okta_key,
    extract_message: extract_okta_message,
};

pub async fn okta_assign_user_to_group(
    inputs: &Value,
    creds: &Value,
    opts: &HttpGuardOptions,
    witness: &EffectWitness,
    base_url_override: Option<&str>,
) -> Result<Value, ConnectorError> {
    let user_id = inputs.get("userId").and_then(Value::as_str).filter(|s| !s.is_empty())
        .ok_or_else(|| ConnectorError::plain("CONNECTOR_API_ERROR", "okta", "userId is required"))?;
    let group_id = inputs.get("groupId").and_then(Value::as_str).filter(|s| !s.is_empty())
        .ok_or_else(|| ConnectorError::plain("CONNECTOR_API_ERROR", "okta", "groupId is required"))?;
    let domain = creds.get("domain").and_then(Value::as_str).unwrap_or("");
    let api_key = creds.get("apiKey").and_then(Value::as_str).unwrap_or("");

    let host = match base_url_override {
        Some(u) => CheckedHost::override_for_test(u),
        None => CheckedHost::from_normalized_domain("okta", "domain", domain)?
            .with_path_prefix("/api/v1"),
    };
    let group_seg = PathSegment::new("okta", "groupId", group_id)?;
    let user_seg = PathSegment::new("okta", "userId", user_id)?;
    let http = ConnectorHttp::new(&host, vec![ConnectorAuth::Ssws(api_key.to_string())], opts, witness);

    http.send_write_idempotent(
        "PUT",
        &format!("/groups/{}/users/{}", group_seg.as_str(), user_seg.as_str()),
        None,
        "Okta",
        &ERROR_TABLE,
    )
    .await?
    .assert_done_204()?;

    Ok(json!({ "success": true }))
}
