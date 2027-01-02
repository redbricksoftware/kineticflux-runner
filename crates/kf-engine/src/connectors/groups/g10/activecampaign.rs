//! Group G10: ActiveCampaign (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::{
    assert_public_https_url, list_in_owned, non_blank_str_input, path_seg_js,
    strip_trailing_slashes,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, req_str_input, written_id,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::standard_g9_error;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{num_val, prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "activecampaign";
const NAME: &str = "ActiveCampaign";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)Api-Token:\s*[^\s,]+").unwrap())
        .replace_all(s, "Api-Token: [REDACTED]");
    RE2.get_or_init(|| Regex::new(r"[A-Za-z0-9]{40,}").unwrap())
        .replace_all(&s1, "[REDACTED]")
        .into_owned()
}

fn base_url(account_url: &str) -> String {
    format!("{}/api/3", strip_trailing_slashes(account_url))
}

async fn ac_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let acct = cred_str(conn, "accountUrl");
    assert_public_https_url(ctx, acct, "accountUrl", VENDOR)?;
    let url = format!("{}{path}", base_url(acct));
    let auth = [ConnectorAuth::header("Api-Token", cred_str(conn, "apiKey"))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes && retryable_ov != Some(true),
    )
    .await
    .map_err(|mut e| {
        if let Some(r) = retryable_ov {
            if e.code == "CONNECTOR_NETWORK_ERROR" {
                e.retryable = r;
            }
        }
        e
    })?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("ActiveCampaign API error: HTTP {}", reply.status));
        let err = if reply.status == 422 {
            crate::connectors::groups::g8::common::make_err(
                "CONNECTOR_API_ERROR",
                VENDOR,
                redact(&msg),
                Some(422),
                false,
                None,
            )
        } else {
            standard_g9_error(
                VENDOR,
                reply.status,
                redact(&msg),
                reply.headers.get("retry-after").map(String::as_str),
                ctx.now_ms(),
                false,
                true,
                retryable_ov,
            )
        };
        return Err(err);
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = base_url(cred_str(conn, "accountUrl"));
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Api-Token".to_string(), cred_str(conn, "apiKey").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_create_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut contact = Map::new();
        contact.insert("email".to_string(), json!(req_str_input(ctx, "email")));
        for key in ["firstName", "lastName", "phone"] {
            if let Some(s) = ctx.inputs.get(key).and_then(Value::as_str) {
                contact.insert(key.to_string(), json!(s));
            }
        }
        let body = json!({ "contact": Value::Object(contact) });
        let data = ac_req(ctx, "POST", "/contacts", Some(&body), true, Some(false)).await?;
        let c = prop(&data, "contact");
        let raw_id = str_val(c.and_then(|v| prop(v, "id")), "");
        let id = written_id(VENDOR, NAME, Some(&Value::String(raw_id)))?;
        Ok(json!({
            "id": id,
            "email": str_val(c.and_then(|v| prop(v, "email")), ""),
            "firstName": str_val(c.and_then(|v| prop(v, "firstName")), ""),
            "lastName": str_val(c.and_then(|v| prop(v, "lastName")), ""),
            "createdAt": str_val(c.and_then(|v| prop(v, "cdate")), ""),
        }))
    })
}

fn run_list_contacts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = match ctx.inputs.get("limit") {
            Some(Value::Number(n)) => n.as_f64().unwrap_or(20.0),
            Some(Value::Null) | None => 20.0,
            _ => num_val(ctx.inputs.get("limit"), 20.0),
        };
        let offset = match ctx.inputs.get("offset") {
            Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
            Some(Value::Null) | None => 0.0,
            _ => num_val(ctx.inputs.get("offset"), 0.0),
        };
        let mut params = vec![
            ("limit", crate::hash::format_js_number(limit)),
            ("offset", crate::hash::format_js_number(offset)),
        ];
        if let Some(email) = ctx.inputs.get("email").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            params.push(("email", email.to_string()));
        }
        let path = format!("/contacts?{}", build_query(&params));
        let data = ac_req(ctx, "GET", &path, None, false, None).await?;
        let raw_contacts = list_in_owned(VENDOR, NAME, prop(&data, "contacts"))?;
        let contacts: Vec<Value> = raw_contacts
            .into_iter()
            .map(|c| {
                json!({
                    "id": str_val(prop(&c, "id"), ""),
                    "email": str_val(prop(&c, "email"), ""),
                    "firstName": str_val(prop(&c, "firstName"), ""),
                    "lastName": str_val(prop(&c, "lastName"), ""),
                    "phone": str_val(prop(&c, "phone"), ""),
                    "createdAt": str_val(prop(&c, "cdate"), ""),
                })
            })
            .collect();
        let total = num_val(prop(&data, "meta").and_then(|m| prop(m, "total")), 0.0);
        Ok(json!({
            "contacts": contacts,
            "totalCount": crate::connectors::groups::g6a::common::f64_to_json(total),
        }))
    })
}

fn run_update_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let cid = path_seg_js(VENDOR, "contactId", req_str_input(ctx, "contactId"))?;
        let mut contact = Map::new();
        for key in ["email", "firstName", "lastName", "phone"] {
            if let Some(s) = non_blank_str_input(ctx, key) {
                contact.insert(key.to_string(), json!(s));
            }
        }
        let body = json!({ "contact": Value::Object(contact) });
        let data = ac_req(ctx, "PUT", &format!("/contacts/{cid}"), Some(&body), true, None).await?;
        let c = prop(&data, "contact");
        let raw_id = str_val(c.and_then(|v| prop(v, "id")), "");
        let id = written_id(VENDOR, NAME, Some(&Value::String(raw_id)))?;
        Ok(json!({
            "id": id,
            "email": str_val(c.and_then(|v| prop(v, "email")), ""),
            "firstName": str_val(c.and_then(|v| prop(v, "firstName")), ""),
            "lastName": str_val(c.and_then(|v| prop(v, "lastName")), ""),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("activecampaign.activecampaign_api_request", 1, run_api_request),
        action_entry("activecampaign.activecampaign_create_contact", 1, RepeatSafety::Unsafe, run_create_contact),
        action_entry("activecampaign.activecampaign_list_contacts", 1, RepeatSafety::ReadOnly, run_list_contacts),
        action_entry("activecampaign.activecampaign_update_contact", 2, RepeatSafety::Idempotent, run_update_contact),
    ]
}
