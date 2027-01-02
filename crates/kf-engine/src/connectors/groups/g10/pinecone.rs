//! Group G10: Pinecone (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::{
    assert_data_plane_host_floor, list_in_owned, non_blank_str_input, path_seg_js,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, opt_i64_input, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{as_obj_or_empty, standard_g9_error};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{num_val, prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "pinecone";
const NAME: &str = "Pinecone";
const CONTROL_BASE: &str = "https://api.pinecone.io";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap())
        .replace_all(s, "[redacted-pinecone-key]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"[A-Za-z0-9_-]{32,}").unwrap())
        .replace_all(&s1, "[redacted-pinecone-key]");
    RE3.get_or_init(|| Regex::new(r"(?i)Api-Key:\s*[^\s,]+").unwrap())
        .replace_all(&s2, "Api-Key: [redacted]")
        .into_owned()
}

async fn pc_req(
    ctx: &ConnectorContext<'_>,
    url: &str,
    method: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::header("Api-Key", cred_str(conn, "apiKey"))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        url,
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Pinecone API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

async fn describe_index_host(ctx: &ConnectorContext<'_>, index_name: &str) -> Result<String, ConnectorError> {
    let seg = path_seg_js(VENDOR, "indexName", index_name)?;
    let data = pc_req(ctx, &format!("{CONTROL_BASE}/indexes/{seg}"), "GET", None, false).await?;
    let host_s = str_val(prop(&data, "host"), "");
    found_id(VENDOR, NAME, Some(&Value::String(host_s.clone())))?;
    let url_str = if host_s.starts_with("https://") {
        host_s
    } else {
        format!("https://{host_s}")
    };
    if url::Url::parse(&url_str).is_err() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "url: not a valid URL",
        ));
    }
    Ok(url_str)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = match non_blank_str_input(ctx, "dataPlaneHost") {
            None => CONTROL_BASE.to_string(),
            Some(raw) => {
                let normalized = assert_data_plane_host_floor(raw, VENDOR)?;
                let parsed = url::Url::parse(&normalized).map_err(|_| {
                    ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, "Invalid data-plane host")
                })?;
                let hostname = parsed.host_str().unwrap_or("").to_ascii_lowercase();
                if hostname != "pinecone.io" && !hostname.ends_with(".pinecone.io") {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        format!(
                            "Data-plane host must be a *.pinecone.io host, got {}.",
                            serde_json::to_string(&hostname).unwrap_or_else(|_| format!("{hostname:?}"))
                        ),
                    ));
                }
                normalized
            }
        };
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json"), ("Content-Type", "application/json")],
            None,
            vec![("Api-Key".to_string(), cred_str(conn, "apiKey").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_list_indexes<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data = pc_req(ctx, &format!("{CONTROL_BASE}/indexes"), "GET", None, false).await?;
        let raw = prop(&data, "indexes")
            .filter(|v| !v.is_null())
            .or_else(|| prop(&data, "data"));
        let indexes: Vec<Value> = list_in_owned(VENDOR, NAME, raw)?
            .into_iter()
            .map(|idx| {
                let status_val = prop(&idx, "status");
                let state = status_val
                    .and_then(|s| prop(s, "state"))
                    .or(status_val);
                json!({
                    "name": str_val(prop(&idx, "name"), ""),
                    "dimension": f64_to_json(num_val(prop(&idx, "dimension"), 0.0)),
                    "metric": str_val(prop(&idx, "metric"), ""),
                    "host": str_val(prop(&idx, "host"), ""),
                    "status": str_val(state, ""),
                })
            })
            .collect();
        let count = indexes.len();
        Ok(json!({ "indexes": indexes, "count": count }))
    })
}

fn run_query_vectors<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let host = describe_index_host(ctx, req_str_input(ctx, "indexName")).await?;
        let mut body = Map::new();
        body.insert("vector".to_string(), ctx.inputs.get("vector").cloned().unwrap_or(json!([])));
        body.insert("topK".to_string(), json!(opt_i64_input(ctx, "topK").unwrap_or(10)));
        body.insert(
            "namespace".to_string(),
            json!(ctx.inputs.get("namespace").and_then(Value::as_str).unwrap_or("")),
        );
        body.insert(
            "includeMetadata".to_string(),
            json!(ctx.inputs.get("includeMetadata").and_then(Value::as_bool).unwrap_or(true)),
        );
        if let Some(f) = ctx.inputs.get("filter").and_then(Value::as_object) {
            if !f.is_empty() {
                body.insert("filter".to_string(), Value::Object(f.clone()));
            }
        }
        let data = pc_req(ctx, &format!("{host}/query"), "POST", Some(&Value::Object(body)), false).await?;
        let matches: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "matches"))?
            .into_iter()
            .map(|m| {
                let mut out = Map::new();
                out.insert("id".to_string(), json!(str_val(prop(&m, "id"), "")));
                out.insert("score".to_string(), f64_to_json(num_val(prop(&m, "score"), 0.0)));
                if let Some(md) = prop(&m, "metadata").filter(|v| !v.is_null()) {
                    out.insert("metadata".to_string(), as_obj_or_empty(Some(md)));
                }
                Value::Object(out)
            })
            .collect();
        Ok(json!({
            "matches": matches,
            "namespace": str_val(prop(&data, "namespace"), ""),
        }))
    })
}

fn run_upsert_vectors<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let host = describe_index_host(ctx, req_str_input(ctx, "indexName")).await?;
        let body = json!({
            "vectors": ctx.inputs.get("vectors").cloned().unwrap_or(json!([])),
            "namespace": ctx.inputs.get("namespace").and_then(Value::as_str).unwrap_or(""),
        });
        let data = pc_req(ctx, &format!("{host}/vectors/upsert"), "POST", Some(&body), true).await?;
        let upserted = written_id(VENDOR, NAME, prop(&data, "upsertedCount"))?;
        Ok(json!({ "upsertedCount": f64_to_json(num_val(Some(&upserted), 0.0)) }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("pinecone.pinecone_api_request", 1, run_api_request),
        action_entry("pinecone.pinecone_list_indexes", 1, RepeatSafety::ReadOnly, run_list_indexes),
        action_entry("pinecone.pinecone_query_vectors", 1, RepeatSafety::ReadOnly, run_query_vectors),
        action_entry("pinecone.pinecone_upsert_vectors", 1, RepeatSafety::Idempotent, run_upsert_vectors),
    ]
}
