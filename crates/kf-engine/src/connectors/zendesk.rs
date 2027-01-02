use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use super::helpers::{message_text, CheckedHost, ConnectorAuth, ConnectorError, ConnectorHttp, ErrorTable};
use crate::http_guard::{EffectWitness, HttpGuardOptions};

pub fn redact_zendesk_token(s: &str) -> String {
    static BASIC_RE: OnceLock<Regex> = OnceLock::new();
    static BEARER_RE: OnceLock<Regex> = OnceLock::new();
    static OAUTH_RE: OnceLock<Regex> = OnceLock::new();
    let basic = BASIC_RE.get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap());
    let bearer = BEARER_RE.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap());
    let oauth = OAUTH_RE.get_or_init(|| Regex::new(r"(oauth/tokens)\?[^\s]*").unwrap());
    let r = basic.replace_all(s, "Basic [REDACTED]");
    let r = bearer.replace_all(&r, "Bearer [REDACTED]");
    oauth.replace_all(&r, "$1?[REDACTED]").into_owned()
}

fn extract_zendesk_message(body: Option<&Value>, status: u16) -> Option<String> {
    if let Some(b) = body {
        let err = b.get("error");
        let err_obj = err.filter(|v| v.is_object());
        for candidate in [
            b.get("description"),
            err.filter(|v| v.is_string()),
            err_obj.and_then(|o| o.get("message")),
            err_obj.and_then(|o| o.get("title")),
        ] {
            if let Some(s) = candidate.and_then(Value::as_str).filter(|s| !s.is_empty()) {
                return Some(s.to_string());
            }
            if let Some(v) = candidate.filter(|v| !v.is_null() && !v.is_object()) {
                let t = message_text(v);
                if !t.is_empty() {
                    return Some(t);
                }
            }
        }
    }
    Some(format!("Zendesk answered with status {status}"))
}

const ERROR_TABLE: ErrorTable<'static> = ErrorTable {
    vendor: "zendesk",
    default_message: "Zendesk request failed",
    use_epoch_rate_limit_reset: false,
    redact: redact_zendesk_token,
    extract_message: extract_zendesk_message,
};

pub async fn zendesk_add_tag_to_ticket(
    inputs: &Value,
    auth_type: &str,
    creds: &Value,
    opts: &HttpGuardOptions,
    witness: &EffectWitness,
    base_url_override: Option<&str>,
) -> Result<Value, ConnectorError> {
    let ticket_id = inputs.get("ticketId").and_then(Value::as_i64)
        .ok_or_else(|| ConnectorError::plain("CONNECTOR_API_ERROR", "zendesk", "ticketId is required"))?;
    let tags = inputs.get("tags").and_then(Value::as_array).filter(|a| !a.is_empty())
        .ok_or_else(|| ConnectorError::plain("CONNECTOR_API_ERROR", "zendesk", "tags must be a non-empty array"))?;
    let mode = inputs.get("mode").and_then(Value::as_str).unwrap_or("append");

    let subdomain = creds.get("subdomain").and_then(Value::as_str).unwrap_or("");
    let auth = match auth_type {
        "ZENDESK_API_TOKEN" => ConnectorAuth::Basic {
            username: format!("{}/token", creds.get("email").and_then(Value::as_str).unwrap_or("")),
            password: creds.get("apiToken").and_then(Value::as_str).unwrap_or("").to_string(),
        },
        "ZENDESK_OAUTH2" => ConnectorAuth::Bearer(
            creds.get("accessToken").and_then(Value::as_str).unwrap_or("").to_string(),
        ),
        other => {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                "zendesk",
                format!("Expected ZENDESK_API_TOKEN or ZENDESK_OAUTH2 auth, but connector instance resolved to {other}"),
            ));
        }
    };

    let host = match base_url_override {
        Some(u) => CheckedHost::override_for_test(u),
        None => CheckedHost::from_subdomain("zendesk", subdomain, ".zendesk.com")?
            .with_path_prefix("/api/v2"),
    };
    let http = ConnectorHttp::new(&host, vec![auth], opts, witness);

    let final_tags = if mode == "append" {
        let body = json!({ "tags": tags });
        http.send_write_idempotent("PUT", &format!("/tickets/{ticket_id}/tags"), Some(&body), "Zendesk", &ERROR_TABLE)
            .await?
            .prove_array_field("tags")?
    } else {
        let body = json!({ "ticket": { "tags": tags } });
        let ticket = http
            .send_write_idempotent("PUT", &format!("/tickets/{ticket_id}"), Some(&body), "Zendesk", &ERROR_TABLE)
            .await?
            .prove_object_field("ticket")?;
        ticket.get("tags").and_then(Value::as_array).cloned().unwrap_or_default()
    };

    Ok(json!({ "ticketId": ticket_id, "tags": final_tags }))
}
