//! Group G11: Algolia (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::{
    list_in_owned, path_seg_js, unreadable_answer_with_only_reads,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_i64_input, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::{f64_to_json, normalize_js_numbers};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{as_obj_or_empty, standard_g9_error};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{num_val, prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "algolia";
const NAME: &str = "Algolia";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)(X-Algolia-API-Key:\s*)\S+").unwrap())
        .replace_all(s, "${1}[REDACTED]");
    RE2.get_or_init(|| Regex::new(r"(?i)(apiKey=)[^&\s]+").unwrap())
        .replace_all(&s1, "${1}[REDACTED]")
        .into_owned()
}

fn assert_app_id(app_id: &str) -> Result<&str, ConnectorError> {
    let ok = !app_id.is_empty()
        && app_id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    if !ok {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Invalid Algolia Application ID — must contain uppercase letters and digits only (e.g. \"B1G2H3K4J5\"), got: {}",
                serde_json::to_string(app_id).unwrap_or_else(|_| format!("{app_id:?}"))
            ),
        ));
    }
    Ok(app_id)
}

async fn alg_req(
    ctx: &ConnectorContext<'_>,
    dsn: bool,
    method: &str,
    path: &str,
    body: Option<&Value>,
    only_reads: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let app_id = assert_app_id(cred_str(conn, "applicationId"))?;
    let host = if dsn {
        format!("https://{app_id}-dsn.algolia.net/1")
    } else {
        format!("https://{app_id}.algolia.net/1")
    };
    let auth = [
        ConnectorAuth::header("X-Algolia-Application-Id", app_id),
        ConnectorAuth::header("X-Algolia-API-Key", cred_str(conn, "apiKey")),
    ];
    let writes = method != "GET";
    // Note: Algolia save_objects leaves 5xx retryable: true (does not pass retryable: false).
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{host}{path}"),
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Algolia API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            false,
            None,
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, writes, only_reads, false));
    }
    let empty = crate::input_schema::js_trim(&reply.text).is_empty();
    let Some(val) = reply.json else {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, writes, only_reads, empty));
    };
    if val.is_null() && writes && !only_reads {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, true, false, empty));
    }
    Ok(val)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let app_id = assert_app_id(cred_str(conn, "applicationId"))?;
        let base = format!("https://{app_id}.algolia.net/1");
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
            None,
            vec![
                ("X-Algolia-Application-Id".to_string(), app_id.to_string()),
                ("X-Algolia-API-Key".to_string(), cred_str(conn, "apiKey").to_string()),
            ],
            Vec::new(),
        )
        .await
    })
}

fn run_list_indices<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data = alg_req(ctx, true, "GET", "/indexes", None, true).await?;
        let items: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "items"))?
            .into_iter()
            .map(|i| {
                let mut m = match as_obj_or_empty(Some(&i)) {
                    Value::Object(map) => map,
                    _ => Map::new(),
                };
                let n = str_val(m.get("name"), "");
                m.insert("name".to_string(), json!(n));
                Value::Object(m)
            })
            .collect();
        let count = items.len();
        Ok(json!({ "indices": items, "count": count }))
    })
}

fn run_search_index<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let idx = path_seg_js(VENDOR, "indexName", req_str_input(ctx, "indexName"))?;
        let query_in = req_str_input(ctx, "query");
        let mut body = Map::new();
        body.insert("query".to_string(), json!(query_in));
        if let Some(hpp) = opt_i64_input(ctx, "hitsPerPage") {
            body.insert("hitsPerPage".to_string(), json!(hpp));
        }
        let data = alg_req(
            ctx,
            true,
            "POST",
            &format!("/indexes/{idx}/query"),
            Some(&Value::Object(body)),
            true,
        )
        .await?;
        let hits: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "hits"))?
            .into_iter()
            .map(|h| as_obj_or_empty(Some(&h)))
            .collect();
        let nb_hits = f64_to_json(num_val(prop(&data, "nbHits"), 0.0));
        let q_out = {
            let s = str_val(prop(&data, "query"), "");
            if s.is_empty() {
                query_in.to_string()
            } else {
                s
            }
        };
        Ok(json!({ "hits": hits, "nbHits": nb_hits, "query": q_out }))
    })
}

fn run_save_objects<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let raw = req_str_input(ctx, "objects");
        let mut parsed: Value = serde_json::from_str(raw).map_err(|_| {
            let v8 = crate::connectors::groups::g7::v8_json_parse_err(raw);
            ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("AlgoliaSaveObjectsComponent: invalid objects JSON — {v8}"),
            )
        })?;
        normalize_js_numbers(&mut parsed);
        let Some(arr) = parsed.as_array() else {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "AlgoliaSaveObjectsComponent: invalid objects JSON — Objects input must be a JSON array",
            ));
        };
        for (i, item) in arr.iter().enumerate() {
            if !item.is_object() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!(
                        "AlgoliaSaveObjectsComponent: invalid objects JSON — element {} is not an object",
                        i + 1
                    ),
                ));
            }
        }
        let idx = path_seg_js(VENDOR, "indexName", req_str_input(ctx, "indexName"))?;
        let requests: Vec<Value> = arr
            .iter()
            .map(|o| json!({ "action": "addObject", "body": o }))
            .collect();
        let body = json!({ "requests": requests });
        let data = alg_req(
            ctx,
            false,
            "POST",
            &format!("/indexes/{idx}/batch"),
            Some(&body),
            false,
        )
        .await?;
        let object_ids: Vec<Value> = prop(&data, "objectIDs")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(|id| json!(str_val(Some(id), ""))).collect())
            .unwrap_or_default();
        let task_val = written_id(VENDOR, NAME, prop(&data, "taskID"))?;
        Ok(json!({
            "objectIDs": object_ids,
            "taskID": f64_to_json(num_val(Some(&task_val), 0.0)),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("algolia.algolia_api_request", 1, run_api_request),
        action_entry("algolia.algolia_list_indices", 1, RepeatSafety::ReadOnly, run_list_indices),
        action_entry("algolia.algolia_save_objects", 1, RepeatSafety::Unsafe, run_save_objects),
        action_entry("algolia.algolia_search_index", 1, RepeatSafety::ReadOnly, run_search_index),
    ]
}
