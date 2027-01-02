use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

use super::helpers::{message_text, CheckedHost, ConnectorAuth, ConnectorError, ConnectorHttp, ErrorTable};
use crate::http_guard::{EffectWitness, HttpGuardOptions};

pub fn redact_connectwise_key(s: &str) -> String {
    static BASIC_RE: OnceLock<Regex> = OnceLock::new();
    static CID_RE: OnceLock<Regex> = OnceLock::new();
    let basic = BASIC_RE.get_or_init(|| Regex::new(r"(?i)Authorization:\s*Basic\s+[A-Za-z0-9+/=]+").unwrap());
    let cid = CID_RE.get_or_init(|| Regex::new(r"(?i)clientId:\s*[^\s,}]+").unwrap());
    let r = basic.replace_all(s, "Authorization: Basic [REDACTED]");
    cid.replace_all(&r, "clientId: [REDACTED]").into_owned()
}

fn extract_connectwise_message(body: Option<&Value>, status: u16) -> Option<String> {
    if let Some(b) = body {
        if let Some(first) = b
            .get("errors")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|e| e.get("message"))
            .filter(|v| !v.is_null())
        {
            return Some(message_text(first));
        }
        if let Some(m) = b.get("message").filter(|v| !v.is_null()) {
            return Some(message_text(m));
        }
    }
    Some(format!("ConnectWise API error (HTTP {status})"))
}

const ERROR_TABLE: ErrorTable<'static> = ErrorTable {
    vendor: "connectwise",
    default_message: "ConnectWise request failed",
    use_epoch_rate_limit_reset: false,
    redact: redact_connectwise_key,
    extract_message: extract_connectwise_message,
};

pub async fn connectwise_create_ticket(
    inputs: &Value,
    creds: &Value,
    opts: &HttpGuardOptions,
    witness: &EffectWitness,
    base_url_override: Option<&str>,
) -> Result<Value, ConnectorError> {
    let summary = inputs.get("summary").and_then(Value::as_str).filter(|s| !s.is_empty())
        .ok_or_else(|| ConnectorError::plain("CONNECTOR_API_ERROR", "connectwise", "summary is required"))?;
    let company_id = inputs.get("companyId").and_then(Value::as_i64).filter(|&n| n >= 1)
        .ok_or_else(|| ConnectorError::plain("CONNECTOR_API_ERROR", "connectwise", "companyId must be a positive integer"))?;

    let client_id = creds.get("clientId").and_then(Value::as_str).unwrap_or("");
    let company = creds.get("companyId").and_then(Value::as_str).unwrap_or("");
    let public_key = creds.get("publicKey").and_then(Value::as_str).unwrap_or("");
    let private_key = creds.get("privateKey").and_then(Value::as_str).unwrap_or("");
    let site_url = creds.get("siteUrl").and_then(Value::as_str).unwrap_or("");

    let host = match base_url_override {
        Some(u) => CheckedHost::override_for_test(u),
        None => CheckedHost::from_bare_hostname("connectwise", "siteUrl", site_url)?
            .with_path_prefix("/v4_6_release/apis/3.0"),
    };
    let auth = vec![
        ConnectorAuth::Basic {
            username: format!("{company}+{public_key}"),
            password: private_key.to_string(),
        },
        ConnectorAuth::Headers(vec![("clientId".to_string(), client_id.to_string())]),
    ];

    let mut body = Map::new();
    body.insert("summary".to_string(), Value::String(summary.to_string()));
    body.insert("company".to_string(), json!({ "id": company_id }));
    if let Some(p) = inputs.get("priority").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        body.insert("priority".to_string(), json!({ "name": p }));
    }
    if let Some(s) = inputs.get("status").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        body.insert("status".to_string(), json!({ "name": s }));
    }

    let http = ConnectorHttp::new(&host, auth, opts, witness);
    let (id, ticket) = http
        .send_write_unsafe("POST", "/service/tickets", Some(&Value::Object(body)), "ConnectWise", &ERROR_TABLE)
        .await?
        .prove_written_id("id")?;

    Ok(json!({
        "id": id,
        "summary": ticket.get("summary").cloned().unwrap_or(Value::Null),
        "status": ticket.get("status").and_then(|s| s.get("name")).cloned().unwrap_or(Value::Null),
        "priority": ticket.get("priority").and_then(|p| p.get("name")).cloned().unwrap_or(Value::Null),
        "company": ticket.get("company").and_then(|c| c.get("name")).cloned().unwrap_or(Value::Null),
        "ticket": ticket,
    }))
}
