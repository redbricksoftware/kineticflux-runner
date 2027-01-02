//! DigitalOcean G2 actions (5 steps).

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, list_in,
    opt_i64_input, path_seg, req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_record, prop};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "digitalocean";
const BASE_URL: &str = "https://api.digitalocean.com/v2";
const TIMEOUT_MS: u64 = 300_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "apiKey")))],
        Vec::new(),
    ))
}

static DIGITALOCEAN_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "DigitalOcean API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)Bearer\s+[A-Za-z0-9_.-]+").unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

async fn do_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::Bearer(cred_str(conn, "apiKey").to_string())];
    let reply = fetch_raw_ct(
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
        false,
    )
    .await?;
    if reply.status < 200 || reply.status >= 300 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|j| prop(j, "message"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                if reply.status >= 400 {
                    format!("DigitalOcean API error: HTTP {}", reply.status)
                } else {
                    "DigitalOcean request failed".to_string()
                }
            });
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
        return Err(unreadable_answer(VENDOR, "DigitalOcean", false, false));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, "DigitalOcean", false, reply.raw_body.is_empty()))
}

fn extract_public_ipv4(droplet: &Value) -> Value {
    let v4 = prop(droplet, "networks")
        .and_then(|n| prop(n, "v4"))
        .and_then(Value::as_array);
    if let Some(arr) = v4 {
        for n in arr {
            if prop(n, "type").and_then(Value::as_str) == Some("public") {
                return prop(n, "ip_address").cloned().unwrap_or(Value::Null);
            }
        }
    }
    Value::Null
}

fn val_or_null(v: &Value, key: &str) -> Value {
    match prop(v, key) {
        Some(Value::Null) | None => Value::Null,
        Some(x) => x.clone(),
    }
}

fn val_or_empty_str(v: &Value, key: &str) -> Value {
    match prop(v, key) {
        Some(Value::Null) | None => Value::String(String::new()),
        Some(x) => x.clone(),
    }
}

fn val_or_zero(v: &Value, key: &str) -> Value {
    match prop(v, key) {
        Some(Value::Null) | None => json!(0),
        Some(x) => x.clone(),
    }
}

fn val_or_empty_obj(v: &Value, key: &str) -> Value {
    match prop(v, key) {
        Some(Value::Null) | None => json!({}),
        Some(x) => x.clone(),
    }
}

fn run_get_droplet<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = path_seg(VENDOR, "dropletId", req_str_input(ctx, "dropletId"))?;
        let raw = do_get(ctx, &format!("/droplets/{id}")).await?;
        let d = match prop(&raw, "droplet") {
            Some(Value::Null) | None => Value::Object(serde_json::Map::new()),
            Some(x) => x.clone(),
        };
        found_id(VENDOR, "DigitalOcean", prop(&d, "id"))?;
        let mut out = serde_json::Map::new();
        if let Some(v) = prop(&d, "id") {
            out.insert("id".to_string(), v.clone());
        }
        if let Some(v) = prop(&d, "name") {
            out.insert("name".to_string(), v.clone());
        }
        if let Some(v) = prop(&d, "status") {
            out.insert("status".to_string(), v.clone());
        }
        out.insert("region".to_string(), val_or_empty_obj(&d, "region"));
        out.insert("size".to_string(), val_or_empty_obj(&d, "size"));
        out.insert("networks".to_string(), val_or_empty_obj(&d, "networks"));
        out.insert("createdAt".to_string(), val_or_empty_str(&d, "created_at"));
        Ok(Value::Object(out))
    })
}

fn run_list_droplets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(25);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let qs = build_query(&[
            ("per_page", per_page.to_string()),
            ("page", page.to_string()),
        ]);
        let raw = do_get(ctx, &format!("/droplets?{qs}")).await?;
        let items = list_in(VENDOR, "DigitalOcean", prop(&raw, "droplets"))?;
        let droplets: Vec<Value> = items
            .iter()
            .map(|d| {
                let mut m = serde_json::Map::new();
                if let Some(v) = prop(d, "id") {
                    m.insert("id".to_string(), v.clone());
                }
                if let Some(v) = prop(d, "name") {
                    m.insert("name".to_string(), v.clone());
                }
                if let Some(v) = prop(d, "status") {
                    m.insert("status".to_string(), v.clone());
                }
                let region_slug = prop(d, "region")
                    .and_then(|r| prop(r, "slug"))
                    .filter(|v| !v.is_null())
                    .cloned()
                    .unwrap_or_else(|| Value::String(String::new()));
                let size_slug = prop(d, "size")
                    .and_then(|s| prop(s, "slug"))
                    .filter(|v| !v.is_null())
                    .cloned()
                    .unwrap_or_else(|| Value::String(String::new()));
                m.insert("region".to_string(), region_slug);
                m.insert("size".to_string(), size_slug);
                m.insert("ip".to_string(), extract_public_ipv4(d));
                m.insert("memory".to_string(), val_or_zero(d, "memory"));
                m.insert("vcpus".to_string(), val_or_zero(d, "vcpus"));
                m.insert("disk".to_string(), val_or_zero(d, "disk"));
                Value::Object(m)
            })
            .collect();
        let total = prop(&raw, "meta")
            .and_then(|m| prop(m, "total"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(droplets.len()));
        Ok(json!({ "droplets": droplets, "total": total }))
    })
}

fn run_list_domains<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(25);
        let qs = build_query(&[("per_page", per_page.to_string())]);
        let raw = do_get(ctx, &format!("/domains?{qs}")).await?;
        let items = list_in(VENDOR, "DigitalOcean", prop(&raw, "domains"))?;
        let domains: Vec<Value> = items
            .iter()
            .map(|d| {
                let mut m = serde_json::Map::new();
                if let Some(v) = prop(d, "name") {
                    m.insert("name".to_string(), v.clone());
                }
                m.insert("ttl".to_string(), val_or_null(d, "ttl"));
                m.insert("zoneFile".to_string(), val_or_null(d, "zone_file"));
                Value::Object(m)
            })
            .collect();
        let total = prop(&raw, "meta")
            .and_then(|m| prop(m, "total"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(domains.len()));
        Ok(json!({ "domains": domains, "total": total }))
    })
}

fn run_list_databases<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(25);
        let qs = build_query(&[("per_page", per_page.to_string())]);
        let raw = do_get(ctx, &format!("/databases?{qs}")).await?;
        let items = list_in(VENDOR, "DigitalOcean", prop(&raw, "databases"))?;
        let databases: Vec<Value> = items
            .iter()
            .map(|d| {
                let mut m = serde_json::Map::new();
                for k in ["id", "name", "engine", "version", "status", "region"] {
                    if let Some(v) = prop(d, k) {
                        m.insert(k.to_string(), v.clone());
                    }
                }
                m.insert("numNodes".to_string(), val_or_zero(d, "num_nodes"));
                let _ = as_record(d);
                Value::Object(m)
            })
            .collect();
        let total = prop(&raw, "meta")
            .and_then(|m| prop(m, "total"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(databases.len()));
        Ok(json!({ "databases": databases, "total": total }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&DIGITALOCEAN_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("digitalocean.digitalocean_api_request", 1, run_api_request),
        action_entry("digitalocean.digitalocean_get_droplet", 1, RepeatSafety::ReadOnly, run_get_droplet),
        action_entry("digitalocean.digitalocean_list_databases", 1, RepeatSafety::ReadOnly, run_list_databases),
        action_entry("digitalocean.digitalocean_list_domains", 1, RepeatSafety::ReadOnly, run_list_domains),
        action_entry("digitalocean.digitalocean_list_droplets", 1, RepeatSafety::ReadOnly, run_list_droplets),
    ]
}
