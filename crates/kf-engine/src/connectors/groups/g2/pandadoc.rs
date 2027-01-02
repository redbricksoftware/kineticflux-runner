//! PandaDoc G2 actions (4 steps).

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, fetch_raw, found_id, list_in, opt_i64_input, path_seg,
    req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_record, prop};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "pandadoc";
const BASE_URL: &str = "https://api.pandadoc.com/public/v1";
const TIMEOUT_MS: u64 = 300_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![(
            "Authorization".to_string(),
            format!("API-Key {}", cred_str(conn, "apiKey")),
        )],
        Vec::new(),
    ))
}

static PANDADOC_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "PandaDoc API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    static RE4: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)API-Key\s+\S+").unwrap())
        .replace_all(s, "API-Key [REDACTED]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    let s3 = RE3
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    RE4.get_or_init(|| Regex::new(r#""apiKey"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s3, r#""apiKey": "[REDACTED]""#)
        .into_owned()
}

fn message_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Object(_) | Value::Array(_) => serde_json::to_string(v).unwrap_or_default(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
    }
}

fn extract_error_msg(json: Option<&Value>, status: u16) -> String {
    let fallback = format!("PandaDoc API error: HTTP {status}");
    let candidates = [
        json.and_then(|j| prop(j, "detail")),
        json.and_then(|j| prop(j, "message")),
    ];
    for c in candidates.into_iter().flatten() {
        if c.is_null() {
            continue;
        }
        let txt = message_text(c);
        let t = txt.trim();
        if t != "" && t != "{}" && t != "[]" {
            return txt;
        }
    }
    if !fallback.trim().is_empty() {
        return fallback;
    }
    "PandaDoc request failed".to_string()
}

async fn pd_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::prefixed_authorization(
        "API-Key",
        cred_str(conn, "apiKey"),
    )];
    let reply = fetch_raw(
        VENDOR,
        ctx,
        BASE_URL,
        "GET",
        path,
        &auth,
        &[],
        None,
        TIMEOUT_MS,
        false,
    )
    .await?;
    if reply.status < 200 || reply.status >= 300 {
        let msg = extract_error_msg(reply.json.as_ref(), reply.status);
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact),
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    reply.json.ok_or_else(|| {
        unreadable_answer(VENDOR, "PandaDoc", false, reply.raw_body.is_empty())
    })
}

fn run_get_document<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let doc_id = path_seg(VENDOR, "documentId", req_str_input(ctx, "documentId"))?;
        let data = pd_get(ctx, &format!("/documents/{doc_id}/details")).await?;
        let doc = if data.is_array() {
            Value::Object(serde_json::Map::new())
        } else {
            Value::Object(as_record(&data).clone())
        };
        found_id(VENDOR, "PandaDoc", prop(&doc, "id"))?;
        Ok(json!({ "document": doc }))
    })
}

fn run_list_documents<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let count = opt_i64_input(ctx, "count").unwrap_or(50);
        let data = pd_get(ctx, &format!("/documents?count={count}")).await?;
        let docs = list_in(VENDOR, "PandaDoc", prop(&data, "results"))?.to_vec();
        Ok(json!({ "documents": docs }))
    })
}

fn run_list_templates<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let count = opt_i64_input(ctx, "count").unwrap_or(50);
        let data = pd_get(ctx, &format!("/templates?count={count}")).await?;
        let templates = list_in(VENDOR, "PandaDoc", prop(&data, "results"))?.to_vec();
        Ok(json!({ "templates": templates }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&PANDADOC_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("pandadoc.pandadoc_api_request", 1, run_api_request),
        action_entry("pandadoc.pandadoc_get_document", 1, RepeatSafety::ReadOnly, run_get_document),
        action_entry("pandadoc.pandadoc_list_documents", 1, RepeatSafety::ReadOnly, run_list_documents),
        action_entry("pandadoc.pandadoc_list_templates", 1, RepeatSafety::ReadOnly, run_list_templates),
    ]
}
