//! Webflow G2 actions (5 steps).

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, list_in,
    opt_i64_input, path_seg, req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "webflow";
const BASE_URL: &str = "https://api.webflow.com/v2";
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

static WEBFLOW_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Webflow API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)Bearer\s+[^\s"',]+"#).unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

async fn wf_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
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
            .unwrap_or_else(|| format!("Webflow API error: HTTP {}", reply.status));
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
        return Err(unreadable_answer(VENDOR, "Webflow", false, false));
    }
    reply.json.ok_or_else(|| {
        unreadable_answer(VENDOR, "Webflow", false, reply.raw_body.is_empty())
    })
}

fn val_or_null(v: &Value, key: &str) -> Value {
    match prop(v, key) {
        Some(x) if !x.is_null() => x.clone(),
        _ => Value::Null,
    }
}

fn run_get_site<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = path_seg(VENDOR, "siteId", req_str_input(ctx, "siteId"))?;
        let site = wf_get(ctx, &format!("/sites/{id}")).await?;
        found_id(VENDOR, "Webflow", prop(&site, "id"))?;
        Ok(json!({
            "id": val_or_null(&site, "id"),
            "displayName": val_or_null(&site, "displayName"),
            "shortName": val_or_null(&site, "shortName"),
            "previewUrl": val_or_null(&site, "previewUrl"),
            "createdOn": val_or_null(&site, "createdOn"),
            "lastPublished": val_or_null(&site, "lastPublished"),
        }))
    })
}

fn run_list_sites<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data = wf_get(ctx, "/sites").await?;
        let items = list_in(VENDOR, "Webflow", prop(&data, "sites"))?;
        let sites: Vec<Value> = items
            .iter()
            .map(|s| {
                json!({
                    "id": prop(s, "id").cloned().unwrap_or(Value::Null),
                    "displayName": val_or_null(s, "displayName"),
                    "shortName": val_or_null(s, "shortName"),
                    "previewUrl": val_or_null(s, "previewUrl"),
                })
            })
            .collect();
        let count = sites.len();
        Ok(json!({ "sites": sites, "count": count }))
    })
}

fn run_list_collections<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = path_seg(VENDOR, "siteId", req_str_input(ctx, "siteId"))?;
        let data = wf_get(ctx, &format!("/sites/{id}/collections")).await?;
        let items = list_in(VENDOR, "Webflow", prop(&data, "collections"))?;
        let collections: Vec<Value> = items
            .iter()
            .map(|c| {
                json!({
                    "id": prop(c, "id").cloned().unwrap_or(Value::Null),
                    "displayName": val_or_null(c, "displayName"),
                    "singularName": val_or_null(c, "singularName"),
                    "slug": val_or_null(c, "slug"),
                })
            })
            .collect();
        let count = collections.len();
        Ok(json!({ "collections": collections, "count": count }))
    })
}

fn run_list_collection_items<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = path_seg(VENDOR, "collectionId", req_str_input(ctx, "collectionId"))?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0);
        let qs = build_query(&[("limit", limit.to_string()), ("offset", offset.to_string())]);
        let data = wf_get(ctx, &format!("/collections/{id}/items?{qs}")).await?;
        let items = list_in(VENDOR, "Webflow", prop(&data, "items"))?.to_vec();
        let total = prop(&data, "pagination")
            .and_then(|p| prop(p, "total"))
            .filter(|v| v.is_number())
            .cloned()
            .unwrap_or_else(|| json!(items.len()));
        Ok(json!({ "items": items, "total": total }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&WEBFLOW_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("webflow.webflow_api_request", 1, run_api_request),
        action_entry("webflow.webflow_get_site", 1, RepeatSafety::ReadOnly, run_get_site),
        action_entry("webflow.webflow_list_collection_items", 1, RepeatSafety::ReadOnly, run_list_collection_items),
        action_entry("webflow.webflow_list_collections", 1, RepeatSafety::ReadOnly, run_list_collections),
        action_entry("webflow.webflow_list_sites", 1, RepeatSafety::ReadOnly, run_list_sites),
    ]
}
