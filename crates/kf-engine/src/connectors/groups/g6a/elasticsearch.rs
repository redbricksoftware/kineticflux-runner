//! Elasticsearch native G6a actions:
//! - `elasticsearch.elasticsearch_index_document@1`
//! - `elasticsearch.elasticsearch_search@1`

use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, list_in, opt_i64_input, path_seg, req_str_input,
};
use crate::connectors::groups::g6a::common::{
    basic_auth, f64_to_json, fetch_url, http_status_error, js_as_record, js_num_val,
    normalize_base_url, redact_basic_bearer, require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{message_text, ConnectorError};
use crate::connectors::object_access::{as_record, num_val, prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "elasticsearch";
const TIMEOUT_MS: u64 = 30_000;

fn index_doc_safety(inputs: &Value) -> RepeatSafety {
    let has_id = inputs
        .get("documentId")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if has_id {
        RepeatSafety::Idempotent
    } else {
        RepeatSafety::Unsafe
    }
}

fn es_status_error(reply_status: u16, json_body: Option<&Value>, headers: &std::collections::HashMap<String, String>, now_ms: i64) -> ConnectorError {
    let msg = if let Some(es_err) = json_body.and_then(|j| prop(j, "error")) {
        if let Some(reason) = prop(es_err, "reason") {
            let err_type = prop(es_err, "type")
                .map(message_text)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "elasticsearch_error".to_string());
            format!("{err_type}: {}", message_text(reason))
        } else {
            format!("Elasticsearch API error: HTTP {reply_status}")
        }
    } else {
        format!("Elasticsearch API error: HTTP {reply_status}")
    };
    http_status_error(
        VENDOR,
        reply_status,
        redact_basic_bearer(&msg),
        headers,
        now_ms,
        None,
    )
}

fn required_text(raw: &Value, field: &str) -> Result<String, ConnectorError> {
    match prop(raw, field).and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Ok(s.to_string()),
        _ => Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("The answer has no \"{field}\", so it is not about this document"),
        )),
    }
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base_url = normalize_base_url(cred_str(conn, "baseUrl"));
        let username = cred_str(conn, "username");
        let password = cred_str(conn, "password");
        let basic = format!(
            "Basic {}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                format!("{username}:{password}").as_bytes()
            )
        );
        run_dynamic_passthrough(
            VENDOR,
            "Elasticsearch API Request",
            &base_url,
            vec![("Authorization".to_string(), basic)],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn index_document<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base_url = normalize_base_url(cred_str(conn, "baseUrl"));
        let username = cred_str(conn, "username");
        let password = cred_str(conn, "password");

        let index = req_str_input(ctx, "index");
        let doc_str = req_str_input(ctx, "document");
        let mut parsed_doc: Value = serde_json::from_str(doc_str).map_err(|_| {
            ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Document must be a valid JSON string representing an object",
            )
        })?;
        crate::connectors::groups::g6a::common::normalize_js_numbers(&mut parsed_doc);

        let idx_seg = path_seg(VENDOR, "index", index)?;
        let trimmed_id = ctx
            .inputs
            .get("documentId")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let (method, url) = if !trimmed_id.is_empty() {
            let id_seg = path_seg(VENDOR, "documentId", trimmed_id)?;
            ("PUT", format!("{base_url}/{idx_seg}/_doc/{id_seg}"))
        } else {
            ("POST", format!("{base_url}/{idx_seg}/_doc"))
        };

        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            method,
            &[basic_auth(username, password)],
            &[],
            Some(&parsed_doc),
            None,
            TIMEOUT_MS,
            method == "POST",
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(es_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let raw = require_json_reply(VENDOR, "Elasticsearch", true, true, &reply)?;
        let ver = js_num_val(prop(&raw, "_version"));
        Ok(json!({
            "_id": required_text(&raw, "_id")?,
            "_index": str_val(prop(&raw, "_index"), index),
            "result": required_text(&raw, "result")?,
            "_version": ver,
        }))
    })
}

fn search<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base_url = normalize_base_url(cred_str(conn, "baseUrl"));
        let username = cred_str(conn, "username");
        let password = cred_str(conn, "password");

        let index = req_str_input(ctx, "index");
        let query_str = req_str_input(ctx, "query");
        let mut parsed_query: Value = serde_json::from_str(query_str).map_err(|_| {
            ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Query must be a valid JSON string representing an Elasticsearch Query DSL object",
            )
        })?;
        crate::connectors::groups::g6a::common::normalize_js_numbers(&mut parsed_query);
        let size = opt_i64_input(ctx, "size").unwrap_or(10);
        let from = opt_i64_input(ctx, "from").unwrap_or(0);

        let mut body = Map::new();
        body.insert("query".to_string(), parsed_query);
        body.insert("size".to_string(), json!(size));
        body.insert("from".to_string(), json!(from));

        let idx_seg = path_seg(VENDOR, "index", index)?;
        let url = format!("{base_url}/{idx_seg}/_search");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[basic_auth(username, password)],
            &[],
            Some(&Value::Object(body)),
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(es_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let raw = require_json_reply(VENDOR, "Elasticsearch", false, false, &reply)?;
        let hits_wrapper = prop(&raw, "hits").unwrap_or(&Value::Null);
        let hits: Vec<Value> = list_in(VENDOR, "Elasticsearch", prop(hits_wrapper, "hits"))?
            .iter()
            .map(|h| {
                let mut m = as_record(h).clone();
                m.insert("_id".to_string(), Value::String(str_val(prop(h, "_id"), "")));
                m.insert(
                    "_index".to_string(),
                    Value::String(str_val(prop(h, "_index"), "")),
                );
                let score = prop(h, "_score").filter(|v| v.is_number()).cloned().unwrap_or(Value::Null);
                m.insert("_score".to_string(), score);
                if let Some(src) = prop(h, "_source") {
                    m.insert("_source".to_string(), Value::Object(as_record(src).clone()));
                }
                Value::Object(m)
            })
            .collect();
        let total = prop(hits_wrapper, "total");
        let total_hits = if total.is_some_and(Value::is_object) {
            num_val(total.and_then(|t| prop(t, "value")), 0.0)
        } else {
            num_val(total, 0.0)
        };
        let total_json = f64_to_json(total_hits);
        let took = js_num_val(prop(&raw, "took"));
        Ok(json!({
            "hits": hits,
            "totalHits": total_json,
            "took": took,
        }))
    })
}

fn delete_document<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base_url = normalize_base_url(cred_str(conn, "baseUrl"));
        let username = cred_str(conn, "username");
        let password = cred_str(conn, "password");

        let index = req_str_input(ctx, "index");
        let doc_id = req_str_input(ctx, "documentId");
        let idx_seg = path_seg(VENDOR, "index", index)?;
        let id_seg = path_seg(VENDOR, "documentId", doc_id)?;
        let url = format!("{base_url}/{idx_seg}/_doc/{id_seg}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "DELETE",
            &[basic_auth(username, password)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(es_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let data = require_json_reply(VENDOR, "Elasticsearch", true, true, &reply)?;
        let out_id = required_text(&data, "_id")?;
        let out_index = str_val(prop(&data, "_index").filter(|v| !v.is_null()), index);
        let out_result = required_text(&data, "result")?;
        Ok(json!({
            "_id": out_id,
            "_index": out_index,
            "result": out_result,
        }))
    })
}

fn list_indices<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base_url = normalize_base_url(cred_str(conn, "baseUrl"));
        let username = cred_str(conn, "username");
        let password = cred_str(conn, "password");

        let url = format!("{base_url}/_cat/indices?format=json");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(username, password)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(es_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let data = require_json_reply(VENDOR, "Elasticsearch", false, false, &reply)?;
        let indices: Vec<Value> = list_in(VENDOR, "Elasticsearch", Some(&data))?
            .iter()
            .map(js_as_record)
            .collect();
        Ok(json!({
            "indices": indices,
            "count": indices.len(),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("elasticsearch.elasticsearch_api_request", 1, api_request),
        action_entry(
            "elasticsearch.elasticsearch_delete_document",
            1,
            RepeatSafety::Idempotent,
            delete_document,
        ),
        ConnectorStepEntry {
            component_id: "elasticsearch.elasticsearch_index_document",
            version: 1,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(index_doc_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(index_document),
        },
        action_entry(
            "elasticsearch.elasticsearch_list_indices",
            1,
            RepeatSafety::ReadOnly,
            list_indices,
        ),
        action_entry(
            "elasticsearch.elasticsearch_search",
            1,
            RepeatSafety::ReadOnly,
            search,
        ),
    ]
}
