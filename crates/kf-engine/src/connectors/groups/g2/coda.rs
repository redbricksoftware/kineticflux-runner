//! Coda G2 actions (5 steps).

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, opt_bool_input,
    opt_i64_input, opt_str_input, path_seg, req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::pagination::new_cursor;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "coda";
const BASE_URL: &str = "https://coda.io/apis/v1";

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "apiKey")))],
        Vec::new(),
    ))
}

static CODA_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Coda API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

async fn coda_get(ctx: &ConnectorContext<'_>, api_key: &str, path: &str) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::Bearer(api_key.to_string())];
    let reply = fetch_raw_ct(VENDOR, ctx, BASE_URL, "GET", path, &auth, &[], None, 30_000, false, false).await?;
    if reply.status < 200 || reply.status >= 300 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|j| prop(j, "statusMessage").or_else(|| prop(j, "error")))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("Coda API error: HTTP {}", reply.status));
        return Err(standard_http_error(VENDOR, reply.status, msg, &reply.headers, ctx.now_ms(), None, None));
    }
    reply
        .json
        .ok_or_else(|| {
            unreadable_answer(
                VENDOR,
                "Coda",
                false,
                reply.status != 204 && reply.text.trim().is_empty(),
            )
        })
}

fn run_get_doc<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let doc_id = path_seg(VENDOR, "docId", req_str_input(ctx, "docId"))?;
        let doc = coda_get(ctx, &api_key, &format!("/docs/{doc_id}")).await?;
        let id = found_id(VENDOR, "Coda", prop(&doc, "id"))?;
        Ok(json!({
            "id": id,
            "name": prop(&doc, "name").cloned().unwrap_or(Value::Null),
            "owner": prop(&doc, "owner").cloned().unwrap_or(Value::Null),
            "createdAt": prop(&doc, "createdAt").cloned().unwrap_or(Value::Null),
            "updatedAt": prop(&doc, "updatedAt").cloned().unwrap_or(Value::Null),
            "folder": prop(&doc, "folder").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_list_docs<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let mut pairs = Vec::new();
        if let Some(lim) = opt_i64_input(ctx, "limit") {
            pairs.push(("limit", lim.to_string()));
        }
        let page_token = opt_str_input(ctx, "pageToken").filter(|s| !s.is_empty());
        if let Some(pt) = page_token {
            pairs.push(("pageToken", pt.to_string()));
        }
        if let Some(q) = opt_str_input(ctx, "query").filter(|s| !s.is_empty()) {
            pairs.push(("query", q.to_string()));
        }
        let qs = build_query(&pairs);
        let path = if qs.is_empty() { "/docs".to_string() } else { format!("/docs?{qs}") };
        let res = coda_get(ctx, &api_key, &path).await?;
        let docs = prop(&res, "items")
            .and_then(Value::as_array)
            .ok_or_else(|| unreadable_answer(VENDOR, "Coda", false, false))?
            .to_vec();
        let next_raw = prop(&res, "nextPageToken");
        let next_out = match next_raw {
            None | Some(Value::Null) => Value::Null,
            Some(Value::String(s)) => {
                new_cursor(VENDOR, Some(s.as_str()), page_token)?
                    .map(|c| json!(c))
                    .unwrap_or(Value::Null)
            }
            Some(other) => other.clone(),
        };
        Ok(json!({
            "docs": docs,
            "nextPageToken": next_out,
        }))
    })
}

fn run_list_tables<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let doc_id = path_seg(VENDOR, "docId", req_str_input(ctx, "docId"))?;
        let mut pairs = Vec::new();
        if let Some(lim) = opt_i64_input(ctx, "limit") {
            pairs.push(("limit", lim.to_string()));
        }
        let page_token = opt_str_input(ctx, "pageToken").filter(|s| !s.is_empty());
        if let Some(pt) = page_token {
            pairs.push(("pageToken", pt.to_string()));
        }
        let qs = build_query(&pairs);
        let path = if qs.is_empty() {
            format!("/docs/{doc_id}/tables")
        } else {
            format!("/docs/{doc_id}/tables?{qs}")
        };
        let res = coda_get(ctx, &api_key, &path).await?;
        let tables = prop(&res, "items")
            .and_then(Value::as_array)
            .ok_or_else(|| unreadable_answer(VENDOR, "Coda", false, false))?
            .to_vec();
        let next = new_cursor(VENDOR, prop(&res, "nextPageToken").and_then(Value::as_str), page_token)?;
        Ok(json!({
            "tables": tables,
            "nextPageToken": next.map(|s| json!(s)).unwrap_or(Value::Null),
        }))
    })
}

fn run_list_rows<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let doc_id = path_seg(VENDOR, "docId", req_str_input(ctx, "docId"))?;
        let tbl = path_seg(VENDOR, "tableIdOrName", req_str_input(ctx, "tableIdOrName"))?;
        let mut pairs = Vec::new();
        if let Some(lim) = opt_i64_input(ctx, "limit") {
            pairs.push(("limit", lim.to_string()));
        }
        let page_token = opt_str_input(ctx, "pageToken").filter(|s| !s.is_empty());
        if let Some(pt) = page_token {
            pairs.push(("pageToken", pt.to_string()));
        }
        if let Some(q) = opt_str_input(ctx, "query").filter(|s| !s.is_empty()) {
            pairs.push(("query", q.to_string()));
        }
        let use_col_names = opt_bool_input(ctx, "useColumnNames") != Some(false);
        pairs.push(("useColumnNames", use_col_names.to_string()));
        let res = coda_get(
            ctx,
            &api_key,
            &format!("/docs/{doc_id}/tables/{tbl}/rows?{}", build_query(&pairs)),
        )
        .await?;
        let rows = prop(&res, "items")
            .and_then(Value::as_array)
            .ok_or_else(|| unreadable_answer(VENDOR, "Coda", false, false))?
            .to_vec();
        let next = new_cursor(VENDOR, prop(&res, "nextPageToken").and_then(Value::as_str), page_token)?;
        Ok(json!({
            "rows": rows,
            "nextPageToken": next.map(|s| json!(s)).unwrap_or(Value::Null),
        }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&CODA_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("coda.coda_api_request", 1, run_api_request),
        action_entry("coda.coda_get_doc", 1, RepeatSafety::ReadOnly, run_get_doc),
        action_entry("coda.coda_list_docs", 2, RepeatSafety::ReadOnly, run_list_docs),
        action_entry("coda.coda_list_rows", 2, RepeatSafety::ReadOnly, run_list_rows),
        action_entry("coda.coda_list_tables", 2, RepeatSafety::ReadOnly, run_list_tables),
    ]
}
