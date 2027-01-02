//! Cloudflare G2 actions (5 steps).

use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw, list_in, opt_bool_input,
    opt_i64_input, opt_str_input, path_seg, req_str_input, standard_http_error, unreadable_answer,
    written_id,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{bool_val, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "cloudflare";
const BASE_URL: &str = "https://api.cloudflare.com/client/v4";

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "apiKey")))],
        Vec::new(),
    ))
}

static CLOUDFLARE_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Cloudflare API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

async fn cf_fetch(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    retryable_override: Option<bool>,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::Bearer(api_key.to_string())];
    let reply = fetch_raw(VENDOR, ctx, BASE_URL, method, path, &auth, &[], body, 30_000, method != "GET").await?;
    let parsed = match reply.json {
        Some(Value::Null) if method != "GET" && reply.status >= 200 && reply.status < 300 => {
            return Err(unreadable_answer(VENDOR, "Cloudflare", true, false));
        }
        Some(Value::Null) => {
            json!({ "success": false, "errors": [{ "message": format!("HTTP {}", reply.status) }] })
        }
        Some(v) => v,
        None if reply.status == 204 => {
            json!({ "success": false, "errors": [{ "message": format!("HTTP {}", reply.status) }] })
        }
        None => {
            return Err(unreadable_answer(
                VENDOR,
                "Cloudflare",
                method != "GET",
                reply.text.trim().is_empty(),
            ));
        }
    };
    if reply.status < 200 || reply.status >= 300 {
        let msg = prop(&parsed, "errors")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|e| prop(e, "message"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("Cloudflare API error: HTTP {}", reply.status));
        return Err(standard_http_error(VENDOR, reply.status, msg, &reply.headers, ctx.now_ms(), retryable_override, None));
    }
    if prop(&parsed, "success").and_then(Value::as_bool) == Some(false) {
        let msg = prop(&parsed, "errors")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|e| prop(e, "message"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| "Cloudflare API error: Cloudflare API returned success=false".to_string());
        let mut err = ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg);
        err.status = Some(reply.status);
        return Err(err);
    }
    Ok(parsed)
}

fn run_create_dns<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let rtype = req_str_input(ctx, "type").to_string();
        let content = opt_str_input(ctx, "content").filter(|s| !s.is_empty());
        let data_val: Option<Value> = match ctx.inputs.get("data") {
            Some(Value::String(s)) if !s.trim().is_empty() => serde_json::from_str(s).ok().map(|mut v| {
                crate::connectors::groups::g6a::common::normalize_js_numbers(&mut v);
                v
            }),
            Some(Value::Object(m)) => Some(Value::Object(m.clone())),
            _ => None,
        };
        if content.is_none() && data_val.is_none() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Enter the Content of the DNS record, or Data for a type such as SRV or CAA.",
            ));
        }
        let prio = opt_i64_input(ctx, "priority");
        if matches!(rtype.trim().to_ascii_uppercase().as_str(), "MX" | "URI") && prio.is_none() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("A DNS record of the type {rtype} needs a Priority."),
            ));
        }
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let zone_id = path_seg(VENDOR, "zoneId", req_str_input(ctx, "zoneId"))?;
        let mut body = Map::new();
        body.insert("type".to_string(), json!(rtype));
        body.insert("name".to_string(), json!(req_str_input(ctx, "name")));
        if let Some(c) = content {
            body.insert("content".to_string(), json!(c));
        }
        if let Some(p) = prio {
            body.insert("priority".to_string(), json!(p));
        }
        if let Some(d) = data_val {
            body.insert("data".to_string(), d);
        }
        body.insert("ttl".to_string(), json!(opt_i64_input(ctx, "ttl").unwrap_or(1)));
        body.insert("proxied".to_string(), json!(opt_bool_input(ctx, "proxied").unwrap_or(false)));
        let body_val = Value::Object(body);
        let resp = cf_fetch(ctx, &api_key, "POST", &format!("/zones/{zone_id}/dns_records"), Some(&body_val), Some(false)).await?;
        let rec = prop(&resp, "result").unwrap_or(&Value::Null);
        let id = written_id(VENDOR, "Cloudflare", prop(rec, "id"))?;
        let content_out = match prop(rec, "content") {
            None | Some(Value::Null) => json!(""),
            Some(v) => v.clone(),
        };
        Ok(json!({
            "id": id,
            "type": str_val(prop(rec, "type"), ""),
            "name": str_val(prop(rec, "name"), ""),
            "content": content_out,
            "ttl": prop(rec, "ttl").cloned().unwrap_or(Value::Null),
            "proxied": bool_val(prop(rec, "proxied")),
        }))
    })
}

fn run_get_zone<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let zone_id = path_seg(VENDOR, "zoneId", req_str_input(ctx, "zoneId"))?;
        let resp = cf_fetch(ctx, &api_key, "GET", &format!("/zones/{zone_id}"), None, None).await?;
        let z = prop(&resp, "result").ok_or_else(|| unreadable_answer(VENDOR, "Cloudflare", false, false))?;
        Ok(json!({
            "id": prop(z, "id").cloned().unwrap_or(Value::Null),
            "name": prop(z, "name").cloned().unwrap_or(Value::Null),
            "status": prop(z, "status").cloned().unwrap_or(Value::Null),
            "plan": prop(z, "plan").cloned().unwrap_or(Value::Null),
            "nameServers": prop(z, "name_servers").and_then(Value::as_array).cloned().unwrap_or_default(),
            "createdOn": prop(z, "created_on").cloned().unwrap_or(Value::Null),
            "modifiedOn": prop(z, "modified_on").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_list_dns<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let zone_id = path_seg(VENDOR, "zoneId", req_str_input(ctx, "zoneId"))?;
        let qs = build_query(&[
            ("per_page", opt_i64_input(ctx, "perPage").unwrap_or(25).to_string()),
            ("page", opt_i64_input(ctx, "page").unwrap_or(1).to_string()),
        ]);
        let resp = cf_fetch(ctx, &api_key, "GET", &format!("/zones/{zone_id}/dns_records?{qs}"), None, None).await?;
        let records: Vec<Value> = list_in(VENDOR, "Cloudflare", prop(&resp, "result"))?
            .iter()
            .map(|r| {
                json!({
                    "id": prop(r, "id").cloned().unwrap_or(Value::Null),
                    "type": prop(r, "type").cloned().unwrap_or(Value::Null),
                    "name": prop(r, "name").cloned().unwrap_or(Value::Null),
                    "content": prop(r, "content").cloned().unwrap_or(Value::Null),
                    "ttl": prop(r, "ttl").cloned().unwrap_or(Value::Null),
                    "proxied": bool_val(prop(r, "proxied")),
                })
            })
            .collect();
        let total = prop(&resp, "result_info")
            .and_then(|ri| prop(ri, "total_count"))
            .filter(|v| v.is_number())
            .cloned()
            .unwrap_or_else(|| json!(records.len()));
        Ok(json!({ "records": records, "totalCount": total }))
    })
}

fn run_list_zones<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let qs = build_query(&[
            ("per_page", opt_i64_input(ctx, "perPage").unwrap_or(25).to_string()),
            ("page", opt_i64_input(ctx, "page").unwrap_or(1).to_string()),
        ]);
        let resp = cf_fetch(ctx, &api_key, "GET", &format!("/zones?{qs}"), None, None).await?;
        let zones: Vec<Value> = list_in(VENDOR, "Cloudflare", prop(&resp, "result"))?
            .iter()
            .map(|z| {
                json!({
                    "id": prop(z, "id").cloned().unwrap_or(Value::Null),
                    "name": prop(z, "name").cloned().unwrap_or(Value::Null),
                    "status": prop(z, "status").cloned().unwrap_or(Value::Null),
                    "plan": prop(z, "plan").cloned().unwrap_or(Value::Null),
                    "nameServers": prop(z, "name_servers").and_then(Value::as_array).cloned().unwrap_or_default(),
                })
            })
            .collect();
        let total = prop(&resp, "result_info")
            .and_then(|ri| prop(ri, "total_count"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(zones.len()));
        Ok(json!({ "zones": zones, "totalCount": total }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&CLOUDFLARE_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("cloudflare.cloudflare_api_request", 1, run_api_request),
        action_entry("cloudflare.cloudflare_create_dns_record", 3, RepeatSafety::Unsafe, run_create_dns),
        action_entry("cloudflare.cloudflare_get_zone", 1, RepeatSafety::ReadOnly, run_get_zone),
        action_entry("cloudflare.cloudflare_list_dns_records", 1, RepeatSafety::ReadOnly, run_list_dns),
        action_entry("cloudflare.cloudflare_list_zones", 1, RepeatSafety::ReadOnly, run_list_zones),
    ]
}
