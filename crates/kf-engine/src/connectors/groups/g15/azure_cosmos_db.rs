//! Group G15 — Azure Cosmos DB connector (4 actions, `AZURE_COSMOS_KEY`).
//!
//! Uses `guarded_fetch` directly with Cosmos DB REST/query-plan wire protocol,
//! preserving `effect_scope` tracking across all 4 actions.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use super::common::{
    assert_cosmos_resource_id, assert_path_segment, azure_cosmos_auth, classify_g15_transport_err,
    escape_js_line_seps, js_encode_uri, json_escape_non_ascii, redact_cosmos, rfc1123_from_iso,
    DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g14::common::{aws_creds, aws_header, cred_str};
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::rate_limit_wait::sleep_retry_cancellable;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::http_guard::{guarded_fetch, GuardedResponse, HttpGuardError};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "azure-cosmos-db";
const NAME: &str = "Azure Cosmos DB";
const COSMOS_VERSION: &str = "2020-07-15";
const SUPPORTED_QUERY_FEATURES: &str = "NonValueAggregate,Aggregate,Distinct,MultipleOrderBy,OffsetAndLimit,OrderBy,Top,CompositeAggregate,GroupBy,MultipleAggregates,NonStreamingOrderBy,ListAndSetAggregate,CountIf,HybridSearch,WeightedRankFusion,HybridSearchSkipOrderByRewrite";

fn validate_endpoint(ep: &str) -> Result<String, ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if RE
        .get_or_init(|| {
            Regex::new(r"^https://[A-Za-z0-9][A-Za-z0-9-]{0,62}\.documents\.azure\.com(:\d{1,5})?/?$")
                .unwrap()
        })
        .is_match(ep)
    {
        Ok(ep.trim_end_matches('/').to_string())
    } else {
        let prefix: String = ep.chars().take(80).collect();
        Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Invalid Cosmos DB endpoint: must be https://<account>.documents.azure.com:443/ — got \"{prefix}\""),
        ))
    }
}

fn cosmos_conn<'a>(ctx: &'a ConnectorContext<'a>) -> Result<(String, &'a str), ConnectorError> {
    let conn = aws_creds(ctx, "AZURE_COSMOS_KEY")?;
    let ep = validate_endpoint(cred_str(conn, "endpoint"))?;
    let key = cred_str(conn, "key");
    Ok((ep, key))
}

fn unreadable_cosmos(writes: bool) -> ConnectorError {
    if writes {
        let mut e = ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "The answer of {NAME} could not be read, so the request may have been carried out. Look in {NAME} before you run the step again."
            ),
        );
        e.repeat_unsafe = true;
        e
    } else {
        ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "The answer of {NAME} could not be read: it is not what {NAME} documents. Something between the runner and {NAME} may have answered instead."
            ),
        )
    }
}

fn classify_cosmos_http_error(status: u16, body: &str) -> ConnectorError {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let msg = parsed
        .as_ref()
        .and_then(|v| v.get("message").or_else(|| v.get("Message")).and_then(Value::as_str))
        .unwrap_or(if body.is_empty() { "Cosmos DB request failed" } else { body });
    let (code, retryable) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
        404 => ("CONNECTOR_API_ERROR", false),
        429 => ("CONNECTOR_RATE_LIMITED", true),
        408 | 449 | 500 | 503 => ("CONNECTOR_NETWORK_ERROR", true),
        _ => ("CONNECTOR_API_ERROR", false),
    };
    ConnectorError {
        code: code.to_string(),
        vendor: VENDOR.to_string(),
        message: redact_cosmos(msg),
        retryable,
        repeat_unsafe: false,
        status: Some(status),
        retry_after_ms: None,
        vendor_error: None,
    }
}

const COSMOS_MAX_THROTTLE_RETRIES: usize = 9;
const COSMOS_MAX_THROTTLE_WAIT_MS: u64 = 30_000;
const COSMOS_MAX_GET_CONN_RETRIES: usize = 10;
const COSMOS_GET_CONN_RETRY_DELAY_MS: u64 = 1_000;
const COSMOS_MAX_GET_503_RETRIES: usize = 1;

fn cosmos_retry_after_ms(_ctx: &ConnectorContext<'_>, headers: &HashMap<String, String>) -> u64 {
    // Matches `@azure/cosmos` `ResourceThrottleRetryPolicy`: reads `x-ms-retry-after-ms` only
    // (does NOT read HTTP `Retry-After` date headers).
    aws_header(headers, "x-ms-retry-after-ms")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

async fn cosmos_send_once_raw(
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    master_key: &str,
    method: &str,
    path: &str,
    resource_type: &str,
    resource_id: &str,
    extra_headers: &[(&str, &str)],
    body: Option<Bytes>,
) -> Result<GuardedResponse, HttpGuardError> {
    let clean_base = base_url.trim_end_matches('/');
    let clean_base = clean_base.strip_suffix(":443").unwrap_or(clean_base);
    let url = format!("{clean_base}{path}");
    let x_ms_date = rfc1123_from_iso(&(ctx.clock)());
    let auth = azure_cosmos_auth(master_key, method, resource_type, resource_id, &x_ms_date);

    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
    opts.max_redirects = 0;
    opts.cancel_rx = ctx.cancel_rx.clone();

    let mut headers = HashMap::new();
    headers.insert("accept".to_string(), "application/json".to_string());
    headers.insert("cache-control".to_string(), "no-cache".to_string());
    headers.insert("x-ms-date".to_string(), x_ms_date);
    headers.insert("x-ms-version".to_string(), COSMOS_VERSION.to_string());
    headers.insert("authorization".to_string(), auth);
    headers.insert("x-ms-cosmos-allow-tentative-writes".to_string(), "true".to_string());
    headers.insert("x-ms-cosmos-sdk-supportedcapabilities".to_string(), "1".to_string());
    headers.insert("x-ms-documentdb-query-enablecrosspartition".to_string(), "true".to_string());
    headers.insert("x-ms-documentdb-responsecontinuationtokenlimitinkb".to_string(), "1".to_string());
    for (k, v) in extra_headers {
        headers.insert(k.to_ascii_lowercase(), (*v).to_string());
    }
    guarded_fetch(&url, method, headers, body, &opts, ctx.witness).await
}

async fn cosmos_send_once(
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    master_key: &str,
    method: &str,
    path: &str,
    resource_type: &str,
    resource_id: &str,
    extra_headers: &[(&str, &str)],
    body: Option<Bytes>,
    writes_unsafe: bool,
) -> Result<GuardedResponse, ConnectorError> {
    cosmos_send_once_raw(
        ctx,
        base_url,
        master_key,
        method,
        path,
        resource_type,
        resource_id,
        extra_headers,
        body,
    )
    .await
    .map_err(|e| classify_g15_transport_err(VENDOR, &e, writes_unsafe, redact_cosmos))
}

#[allow(clippy::too_many_arguments)]
async fn cosmos_send(
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    master_key: &str,
    method: &str,
    path: &str,
    resource_type: &str,
    resource_id: &str,
    extra_headers: &[(&str, &str)],
    body: Option<Bytes>,
    writes_unsafe: bool,
) -> Result<GuardedResponse, ConnectorError> {
    let is_get = method.eq_ignore_ascii_case("GET") && !writes_unsafe;
    let mut throttle_retries = 0usize;
    let mut cumulative_wait_ms = 0u64;
    let mut conn_retries = 0usize;
    let mut unavailable_retries = 0usize;
    loop {
        let resp = match cosmos_send_once_raw(
            ctx,
            base_url,
            master_key,
            method,
            path,
            resource_type,
            resource_id,
            extra_headers,
            body.clone(),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                // `DefaultRetryPolicy`: retry lost connections on GET reads only (up to 10 retries =
                // 11 total attempts, 1000ms wait). Never retry HTTP 200 truncated-body reads or
                // `POST /docs` / `DELETE` writes.
                let is_conn_err = match &e {
                    HttpGuardError::PreResponseTransport(_) | HttpGuardError::Timeout(_) => true,
                    HttpGuardError::PostSendTransport(msg) => !msg.contains("error reading a body"),
                    _ => false,
                };
                if is_get && is_conn_err && conn_retries < COSMOS_MAX_GET_CONN_RETRIES {
                    conn_retries += 1;
                    sleep_retry_cancellable(ctx, COSMOS_GET_CONN_RETRY_DELAY_MS)
                        .await
                        .map_err(|ce| {
                            classify_g15_transport_err(VENDOR, &ce, writes_unsafe, redact_cosmos)
                        })?;
                    continue;
                }
                return Err(classify_g15_transport_err(
                    VENDOR,
                    &e,
                    writes_unsafe,
                    redact_cosmos,
                ));
            }
        };
        // `ResourceThrottleRetryPolicy`: retry 429 up to 9 times (10 total attempts) honoring
        // `x-ms-retry-after-ms` while cumulative wait < 30s.
        if resp.status == 429
            && throttle_retries < COSMOS_MAX_THROTTLE_RETRIES
            && cumulative_wait_ms < COSMOS_MAX_THROTTLE_WAIT_MS
        {
            let wait_ms = cosmos_retry_after_ms(ctx, &resp.headers);
            throttle_retries += 1;
            cumulative_wait_ms = cumulative_wait_ms.saturating_add(wait_ms);
            sleep_retry_cancellable(ctx, wait_ms)
                .await
                .map_err(|ce| {
                    classify_g15_transport_err(VENDOR, &ce, writes_unsafe, redact_cosmos)
                })?;
            continue;
        }
        // `TimeoutFailoverRetryPolicy`: retry HTTP 503 once (2 total attempts) on GET reads only.
        if is_get && resp.status == 503 && unavailable_retries < COSMOS_MAX_GET_503_RETRIES {
            unavailable_retries += 1;
            continue;
        }
        return Ok(resp);
    }
}

async fn discover_endpoint(
    ctx: &ConnectorContext<'_>,
    account_ep: &str,
    master_key: &str,
) -> Result<String, ConnectorError> {
    let resp = cosmos_send(ctx, account_ep, master_key, "GET", "/", "", "", &[], None, false).await?;
    if resp.status >= 400 {
        let t = String::from_utf8_lossy(&resp.body);
        return Err(classify_cosmos_http_error(resp.status, &t));
    }
    let parsed: Value = crate::raw_json::parse_json_slice_js(&resp.body)
        .map_err(|_| unreadable_cosmos(false))?;
    let mut candidate: Option<String> = None;
    for field in ["writableLocations", "readableLocations"] {
        match parsed.get(field) {
            Some(Value::Array(arr)) => {
                for loc in arr {
                    let Some(obj) = loc.as_object() else {
                        // Node's `@azure/cosmos` skips non-object `writableLocations` entries
                        // when falling back to `readableLocations`, but errors on non-object
                        // `readableLocations` entries.
                        if field == "readableLocations" {
                            return Err(unreadable_cosmos(false));
                        }
                        continue;
                    };
                    if candidate.is_none()
                        && let Some(ep) = obj.get("databaseAccountEndpoint").and_then(Value::as_str)
                        && (ep.starts_with("https://") || ep.starts_with("http://"))
                        && url::Url::parse(ep).is_ok()
                    {
                        candidate = Some(ep.trim_end_matches('/').to_string());
                    }
                }
            }
            Some(_) => return Err(unreadable_cosmos(false)),
            None => {}
        }
    }
    Ok(candidate.unwrap_or_else(|| account_ep.trim_end_matches('/').to_string()))
}

fn parse_json_body(resp: &GuardedResponse, writes: bool) -> Result<Option<Value>, ConnectorError> {
    let text = String::from_utf8_lossy(&resp.body);
    if resp.status == 204 || resp.status == 304 || js_trim(&text).is_empty() {
        return Ok(None);
    }
    crate::raw_json::parse_json_slice_js(&resp.body)
        .map(Some)
        .map_err(|_| unreadable_cosmos(writes))
}

fn parse_cosmos_json_obj(raw: &str, err_syntax: &str, err_shape: &str) -> Result<serde_json::Map<String, Value>, ConnectorError> {
    let mut parsed: Value = serde_json::from_str(raw)
        .map_err(|_| ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, err_syntax))?;
    crate::connectors::groups::g6a::common::normalize_js_numbers(&mut parsed);
    match parsed {
        Value::Object(m) => Ok(m),
        _ => Err(ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, err_shape)),
    }
}

fn extract_pk_value(doc: &serde_json::Map<String, Value>, path: &str) -> Value {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    let mut cur: Option<&Value> = None;
    for (i, s) in segs.iter().enumerate() {
        if i == 0 {
            cur = doc.get(*s);
        } else {
            cur = cur.and_then(|v| v.get(*s));
        }
    }
    cur.cloned().unwrap_or(Value::Null)
}

fn parse_json_partition_key(raw: &str) -> Result<Value, ConnectorError> {
    let mut parsed: Value = serde_json::from_str(raw).map_err(|_| {
        ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Partition Key is not JSON for a text, a number, true, false, null, or a list of these.",
        )
    })?;
    crate::connectors::groups::g6a::common::normalize_js_numbers(&mut parsed);
    let levels = match parsed {
        Value::Array(arr) => arr,
        other => vec![other],
    };
    if levels.is_empty()
        || levels
            .iter()
            .any(|v| !(v.is_null() || v.is_string() || v.is_number() || v.is_boolean()))
    {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Partition Key is not JSON for a text, a number, true, false, null, or a list of these.",
        ));
    }
    Ok(Value::Array(levels))
}

/// Connection check: the list of databases.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    list_databases(ctx).await.map(|_| ())
}

fn run_list_databases<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(list_databases(ctx))
}

async fn list_databases(ctx: &ConnectorContext<'_>) -> Result<Value, ConnectorError> {
    let (ep, key) = cosmos_conn(ctx)?;
    let data_ep = discover_endpoint(ctx, &ep, key).await?;
    let mut all = Vec::new();
    let mut cont: Option<String> = None;
    loop {
        let mut extra = Vec::new();
        if let Some(ref c) = cont {
            extra.push(("x-ms-continuation", c.as_str()));
        }
        let resp = cosmos_send(ctx, &data_ep, key, "GET", "/dbs", "dbs", "", &extra, None, false).await?;
        if resp.status >= 400 {
            let t = String::from_utf8_lossy(&resp.body);
            return Err(classify_cosmos_http_error(resp.status, &t));
        }
        let body = parse_json_body(&resp, false)?;
        let arr = body
            .as_ref()
            .and_then(|v| v.get("Databases"))
            .and_then(Value::as_array)
            .ok_or_else(|| unreadable_cosmos(false))?;
        all.extend(arr.iter().cloned());
        cont = aws_header(&resp.headers, "x-ms-continuation")
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if cont.is_none() {
            break;
        }
    }
    Ok(json!({ "databases": all }))
}

fn run_list_containers<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let db_id = req_str_input(ctx, "databaseId");
        assert_path_segment(VENDOR, "databaseId", db_id)?;
        assert_cosmos_resource_id(VENDOR, db_id)?;
        let (ep, key) = cosmos_conn(ctx)?;
        let data_ep = discover_endpoint(ctx, &ep, key).await?;
        let path = format!("/dbs/{}/colls", js_encode_uri(db_id));
        let res_id = format!("dbs/{db_id}");
        let mut all = Vec::new();
        let mut cont: Option<String> = None;
        loop {
            let mut extra = Vec::new();
            if let Some(ref c) = cont {
                extra.push(("x-ms-continuation", c.as_str()));
            }
            let resp = cosmos_send(ctx, &data_ep, key, "GET", &path, "colls", &res_id, &extra, None, false).await?;
            if resp.status >= 400 {
                let t = String::from_utf8_lossy(&resp.body);
                return Err(classify_cosmos_http_error(resp.status, &t));
            }
            let body = parse_json_body(&resp, false)?;
            let arr = body
                .as_ref()
                .and_then(|v| v.get("DocumentCollections"))
                .and_then(Value::as_array)
                .ok_or_else(|| unreadable_cosmos(false))?;
            all.extend(arr.iter().cloned());
            cont = aws_header(&resp.headers, "x-ms-continuation")
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if cont.is_none() {
                break;
            }
        }
        Ok(json!({ "containers": all }))
    })
}

fn run_create_item<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let db_id = req_str_input(ctx, "databaseId");
        let col_id = req_str_input(ctx, "containerId");
        let mut item_obj = parse_cosmos_json_obj(
            req_str_input(ctx, "item"),
            "Item must be a valid JSON object string",
            "Item must be a JSON object (not an array or primitive)",
        )?;
        assert_path_segment(VENDOR, "databaseId", db_id)?;
        assert_path_segment(VENDOR, "containerId", col_id)?;
        assert_cosmos_resource_id(VENDOR, db_id)?;
        assert_cosmos_resource_id(VENDOR, col_id)?;
        let needs_id = match item_obj.get("id") {
            None => true,
            Some(Value::String(s)) => s.is_empty(),
            _ => false,
        };
        if needs_id {
            item_obj.insert("id".into(), json!(uuid::Uuid::new_v4().to_string()));
        }

        let (ep, key) = cosmos_conn(ctx)?;
        let data_ep = discover_endpoint(ctx, &ep, key).await?;
        let col_path = format!("/dbs/{}/colls/{}", js_encode_uri(db_id), js_encode_uri(col_id));
        let col_res_id = format!("dbs/{db_id}/colls/{col_id}");
        let col_resp = cosmos_send(ctx, &data_ep, key, "GET", &col_path, "colls", &col_res_id, &[], None, false).await?;
        if col_resp.status >= 400 {
            let t = String::from_utf8_lossy(&col_resp.body);
            return Err(classify_cosmos_http_error(col_resp.status, &t));
        }
        let col_meta = parse_json_body(&col_resp, false)?.unwrap_or(Value::Null);
        let pk_paths: Vec<String> = col_meta
            .get("partitionKey")
            .and_then(|pk| pk.get("paths"))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        let pk_vals: Vec<Value> = pk_paths
            .iter()
            .map(|p| extract_pk_value(&item_obj, p))
            .collect();
        let has_pk = !pk_vals.is_empty();
        let pk_hdr = json_escape_non_ascii(&Value::Array(pk_vals));

        let docs_path = format!("{col_path}/docs");
        let payload = escape_js_line_seps(&serde_json::to_string(&Value::Object(item_obj)).unwrap_or_default());
        let mut post_headers = vec![("content-type", "application/json")];
        if has_pk {
            post_headers.push(("x-ms-documentdb-partitionkey", &pk_hdr));
        }
        let resp = cosmos_send(
            ctx,
            &data_ep,
            key,
            "POST",
            &docs_path,
            "docs",
            &col_res_id,
            &post_headers,
            Some(Bytes::from(payload)),
            true,
        )
        .await?;
        if resp.status >= 400 {
            let t = String::from_utf8_lossy(&resp.body);
            return Err(classify_cosmos_http_error(resp.status, &t));
        }
        let resource = parse_json_body(&resp, true)?;
        let id_ok = resource
            .as_ref()
            .and_then(|v| v.get("id"))
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
        if !id_ok {
            return Err(unreadable_cosmos(true));
        }
        Ok(json!({ "item": resource.unwrap_or(json!({})) }))
    })
}

fn run_query_items<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let db_id = req_str_input(ctx, "databaseId");
        let col_id = req_str_input(ctx, "containerId");
        let query = req_str_input(ctx, "query");

        let (ep, key) = cosmos_conn(ctx)?;
        let params: Vec<Value> = match ctx.inputs.get("parameters").and_then(Value::as_str) {
            Some(raw) if !js_trim(raw).is_empty() => {
                let m = parse_cosmos_json_obj(
                    raw,
                    "Parameters must be a valid JSON object string",
                    "Parameters must be a JSON object (not an array or primitive)",
                )?;
                m.into_iter()
                    .map(|(k, v)| json!({ "name": k, "value": v }))
                    .collect()
            }
            _ => Vec::new(),
        };

        let pk_hdr: Option<String> = match ctx
            .inputs
            .get("partitionKey")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            Some(pk_raw) => {
                let pk_type = ctx
                    .inputs
                    .get("partitionKeyType")
                    .and_then(Value::as_str)
                    .unwrap_or("Text");
                let pk_val = if pk_type == "JSON" {
                    parse_json_partition_key(pk_raw)?
                } else {
                    json!([pk_raw])
                };
                Some(json_escape_non_ascii(&pk_val))
            }
            None => None,
        };

        let limit = ctx
            .inputs
            .get("maxItems")
            .and_then(crate::connectors::groups::g2::common::js_whole_u64)
            .unwrap_or(10_000) as usize;
        let max_item_count = limit.min(1000).to_string();

        assert_path_segment(VENDOR, "databaseId", db_id)?;
        assert_path_segment(VENDOR, "containerId", col_id)?;
        assert_cosmos_resource_id(VENDOR, db_id)?;
        assert_cosmos_resource_id(VENDOR, col_id)?;

        // SDK runs fetchQueryPlan + fetchMore concurrently -> two discovery GET / calls.
        // If discovery #1 fails with unreadable response, the SDK skips the query-plan POST
        // and still executes the query using discovery #2.
        let plan_ep = discover_endpoint(ctx, &ep, key).await.ok();
        let data_ep = discover_endpoint(ctx, &ep, key).await?;

        let docs_path = format!("/dbs/{}/colls/{}/docs", js_encode_uri(db_id), js_encode_uri(col_id));
        let col_res_id = format!("dbs/{db_id}/colls/{col_id}");
        let body_str = escape_js_line_seps(
            &serde_json::to_string(&json!({ "query": query, "parameters": params })).unwrap_or_default(),
        );
        let body_bytes = Bytes::from(body_str);

        let plan_headers = [
            ("content-type", "application/query+json"),
            ("x-ms-cosmos-is-query-plan-request", "True"),
            ("x-ms-cosmos-query-version", "1.4"),
            ("x-ms-cosmos-supported-query-features", SUPPORTED_QUERY_FEATURES),
            ("x-ms-max-item-count", max_item_count.as_str()),
        ];

        let mut items: Vec<Value> = Vec::new();
        let mut truncated = false;
        let mut cont: Option<String> = None;
        let mut first_page = true;
        loop {
            let mut extra = vec![
                ("content-type", "application/query+json"),
                ("x-ms-documentdb-isquery", "true"),
                ("x-ms-max-item-count", max_item_count.as_str()),
            ];
            if let Some(ref pk) = pk_hdr {
                extra.push(("x-ms-documentdb-partitionkey", pk.as_str()));
            }
            if let Some(ref c) = cont {
                extra.push(("x-ms-continuation", c.as_str()));
            }
            let resp = if first_page {
                first_page = false;
                // SDK fires query-plan + first query page concurrently; on 429 both retry
                // interleaved up to 9 retries (10 attempts each) honoring `x-ms-retry-after-ms`
                // and the 30s cumulative wait cap.
                let mut plan_retries = 0usize;
                let mut plan_wait_ms = 0u64;
                let mut query_retries = 0usize;
                let mut query_wait_ms = 0u64;
                let mut plan_done = plan_ep.is_none();
                let mut pending_wait_ms = 0u64;
                let last_query_resp = loop {
                    if pending_wait_ms > 0 {
                        sleep_retry_cancellable(ctx, pending_wait_ms)
                            .await
                            .map_err(|ce| {
                                classify_g15_transport_err(VENDOR, &ce, false, redact_cosmos)
                            })?;
                        pending_wait_ms = 0;
                    }
                    if !plan_done {
                        let pr = cosmos_send_once(
                            ctx,
                            plan_ep.as_deref().unwrap_or(&data_ep),
                            key,
                            "POST",
                            &docs_path,
                            "docs",
                            &col_res_id,
                            &plan_headers,
                            Some(body_bytes.clone()),
                            false,
                        )
                        .await?;
                        if pr.status == 429
                            && plan_retries < COSMOS_MAX_THROTTLE_RETRIES
                            && plan_wait_ms < COSMOS_MAX_THROTTLE_WAIT_MS
                        {
                            let w = cosmos_retry_after_ms(ctx, &pr.headers);
                            plan_retries += 1;
                            plan_wait_ms = plan_wait_ms.saturating_add(w);
                            pending_wait_ms = pending_wait_ms.max(w);
                        } else {
                            plan_done = true;
                        }
                    }
                    let qr = cosmos_send_once(
                        ctx,
                        &data_ep,
                        key,
                        "POST",
                        &docs_path,
                        "docs",
                        &col_res_id,
                        &extra,
                        Some(body_bytes.clone()),
                        false,
                    )
                    .await?;
                    if qr.status == 429
                        && query_retries < COSMOS_MAX_THROTTLE_RETRIES
                        && query_wait_ms < COSMOS_MAX_THROTTLE_WAIT_MS
                    {
                        let w = cosmos_retry_after_ms(ctx, &qr.headers);
                        query_retries += 1;
                        query_wait_ms = query_wait_ms.saturating_add(w);
                        pending_wait_ms = pending_wait_ms.max(w);
                    } else {
                        break qr;
                    }
                };
                while !plan_done {
                    let pr = cosmos_send_once(
                        ctx,
                        &data_ep,
                        key,
                        "POST",
                        &docs_path,
                        "docs",
                        &col_res_id,
                        &plan_headers,
                        Some(body_bytes.clone()),
                        false,
                    )
                    .await?;
                    if pr.status == 429
                        && plan_retries < COSMOS_MAX_THROTTLE_RETRIES
                        && plan_wait_ms < COSMOS_MAX_THROTTLE_WAIT_MS
                    {
                        let w = cosmos_retry_after_ms(ctx, &pr.headers);
                        plan_retries += 1;
                        plan_wait_ms = plan_wait_ms.saturating_add(w);
                        sleep_retry_cancellable(ctx, w)
                            .await
                            .map_err(|ce| {
                                classify_g15_transport_err(VENDOR, &ce, false, redact_cosmos)
                            })?;
                    } else {
                        plan_done = true;
                    }
                }
                last_query_resp
            } else {
                cosmos_send(
                    ctx,
                    &data_ep,
                    key,
                    "POST",
                    &docs_path,
                    "docs",
                    &col_res_id,
                    &extra,
                    Some(body_bytes.clone()),
                    false,
                )
                .await?
            };
            if resp.status >= 400 {
                let t = String::from_utf8_lossy(&resp.body);
                return Err(classify_cosmos_http_error(resp.status, &t));
            }
            let parsed = parse_json_body(&resp, false)?;
            if let Some(docs) = parsed
                .as_ref()
                .and_then(|v| v.get("Documents"))
                .and_then(Value::as_array)
            {
                for d in docs {
                    if items.len() >= limit {
                        truncated = true;
                        break;
                    }
                    items.push(d.clone());
                }
            }
            cont = aws_header(&resp.headers, "x-ms-continuation")
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if truncated || cont.is_none() {
                break;
            }
        }
        Ok(json!({ "items": items, "truncated": truncated }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("azure-cosmos-db.azure_cosmos_create_item", 1, RepeatSafety::Unsafe, run_create_item),
        action_entry("azure-cosmos-db.azure_cosmos_list_containers", 1, RepeatSafety::ReadOnly, run_list_containers),
        action_entry("azure-cosmos-db.azure_cosmos_list_databases", 1, RepeatSafety::ReadOnly, run_list_databases),
        action_entry("azure-cosmos-db.azure_cosmos_query_items", 3, RepeatSafety::ReadOnly, run_query_items),
    ]
}
