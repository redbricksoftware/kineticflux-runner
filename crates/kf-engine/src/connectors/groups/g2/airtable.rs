//! Airtable G2 actions (6 steps).

use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, build_query, cred_str, fetch_raw_ct, opt_bool_input, opt_i64_input,
    opt_str_input, path_seg, req_str_input, unreadable_answer, HttpReply,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::pagination::CursorTracker;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::rate_limit_wait::wait_out_rate_limits_inner;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "airtable";
const BASE_URL: &str = "https://api.airtable.com/v0";
const MAX_QUERY_CHARS: usize = 15_000;
const MAX_EMPTY_PAGES: usize = 100;
const TIMEOUT_MS: u64 = 300_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    let tok = if conn.auth_type == "AIRTABLE_PAT" {
        cred_str(conn, "token")
    } else {
        cred_str(conn, "accessToken")
    };
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {tok}"))],
        Vec::new(),
    ))
}

static AIRTABLE_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Airtable API Request",
    base_url: BASE_URL,
    auth_types: &["AIRTABLE_PAT", "AIRTABLE_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn airtable_token(ctx: &ConnectorContext<'_>, step_class: &str) -> Result<String, ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    let Some(c) = ctx.connection else {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Connector instance not found: {conn_id}"),
        ));
    };
    if c.auth_type != "AIRTABLE_PAT" && c.auth_type != "AIRTABLE_OAUTH2" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("{step_class}: expected AIRTABLE_PAT or AIRTABLE_OAUTH2, got {}", c.auth_type),
        ));
    }
    Ok(if c.auth_type == "AIRTABLE_PAT" {
        cred_str(c, "token").to_string()
    } else {
        cred_str(c, "accessToken").to_string()
    })
}

fn validate_base_id(base_id: &str) -> Result<(), ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if !RE.get_or_init(|| Regex::new(r"^app[a-zA-Z0-9]{14,17}$").unwrap()).is_match(base_id) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Invalid Airtable base ID: {base_id}"),
        ));
    }
    Ok(())
}

fn airtable_status_error(reply: &HttpReply, now_ms: i64) -> ConnectorError {
    let said = reply.json.as_ref().and_then(|j| prop(j, "error"));
    let msg = said.and_then(|e| prop(e, "message")).and_then(Value::as_str).unwrap_or("");
    let message = match reply.status {
        401 => "You should provide valid api key to perform this operation".to_string(),
        403 => "You are not authorized to perform this operation".to_string(),
        404 => if !msg.is_empty() { msg.to_string() } else { "Could not find what you are looking for".to_string() },
        413 => "Request body is too large".to_string(),
        422 => if !msg.is_empty() { msg.to_string() } else { "The operation cannot be processed".to_string() },
        429 => "You have made too many requests in a short period of time. Please retry your request later".to_string(),
        500 => "Try again. If the problem persists, contact support.".to_string(),
        503 => "The service is temporarily unavailable. Please retry shortly.".to_string(),
        _ => if !msg.is_empty() { msg.to_string() } else { "An unexpected error occurred".to_string() },
    };
    let (code, retryable, ra) = match reply.status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false, None),
        429 => (
            "CONNECTOR_RATE_LIMITED",
            true,
            parse_retry_after_ms_at(reply.headers.get("retry-after").map(String::as_str), now_ms),
        ),
        _ => ("CONNECTOR_API_ERROR", false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, message);
    err.retryable = retryable;
    err.status = Some(reply.status);
    err.retry_after_ms = ra;
    err
}

fn read_record(val: &Value) -> Option<Value> {
    let id = prop(val, "id").and_then(Value::as_str).filter(|s| !s.is_empty())?;
    let fields = match prop(val, "fields") {
        Some(f) if !f.is_null() => f.clone(),
        _ => Value::Object(Map::new()),
    };
    let created_time = str_val(prop(val, "createdTime"), "");
    Some(json!({
        "id": id,
        "fields": fields,
        "createdTime": created_time,
    }))
}

fn read_page(val: &Value) -> Option<(Vec<Value>, Option<String>)> {
    let found = prop(val, "records")?.as_array()?;
    let mut records = Vec::with_capacity(found.len());
    for item in found {
        records.push(read_record(item)?);
    }
    let offset = str_val(prop(val, "offset"), "");
    Some((records, if offset.is_empty() { None } else { Some(offset) }))
}

async fn send_table_req<T, R>(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    unsure: Option<&str>,
    read: R,
) -> Result<T, ConnectorError>
where
    R: Fn(&Value) -> Option<T>,
{
    let auth = [ConnectorAuth::Bearer(token.to_string())];
    wait_out_rate_limits_inner(
        || async {
            let reply = fetch_raw_ct(
                VENDOR,
                ctx,
                BASE_URL,
                method,
                path,
                &auth,
                &[],
                body,
                TIMEOUT_MS,
                unsure.is_some(),
                false,
            )
            .await?;
            if reply.status < 200 || reply.status >= 300 {
                return Err(airtable_status_error(&reply, ctx.now_ms()));
            }
            if let Some(parsed) = reply.json.as_ref().and_then(&read) {
                return Ok(parsed);
            }
            if let Some(u) = unsure {
                let mut err = ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("The answer of Airtable could not be read, so the request may have been carried out. {u}"),
                );
                err.repeat_unsafe = true;
                return Err(err);
            }
            Err(unreadable_answer(VENDOR, "Airtable", false, false))
        },
        5_000,
        false,
        ctx.cancel_rx.clone(),
        ctx.instant_rate_limit_sleep,
    )
    .await
}

fn table_prefix(ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
    let base_id = req_str_input(ctx, "baseId");
    validate_base_id(base_id)?;
    let tbl = path_seg(VENDOR, "tableIdOrName", req_str_input(ctx, "tableIdOrName"))?;
    Ok(format!("/{base_id}/{tbl}"))
}

fn run_create<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = airtable_token(ctx, "AirtableCreateRecordComponent")?;
        let prefix = table_prefix(ctx)?;
        let fields = ctx.inputs.get("fields").cloned().unwrap_or_else(|| json!({}));
        let mut body = Map::new();
        body.insert("fields".to_string(), fields);
        if opt_bool_input(ctx, "typecast") == Some(true) {
            body.insert("typecast".to_string(), Value::Bool(true));
        }
        let body_val = Value::Object(body);
        let record = send_table_req(
            ctx,
            &token,
            "POST",
            &prefix,
            Some(&body_val),
            Some("Look for the new record in the table before you run the step again: Airtable would create a second one."),
            read_record,
        )
        .await?;
        Ok(json!({ "record": record }))
    })
}

fn run_update<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = airtable_token(ctx, "AirtableUpdateRecordComponent")?;
        let prefix = table_prefix(ctx)?;
        let rec_id = path_seg(VENDOR, "recordId", req_str_input(ctx, "recordId"))?;
        let fields = ctx.inputs.get("fields").cloned().unwrap_or_else(|| json!({}));
        let mut body = Map::new();
        body.insert("fields".to_string(), fields);
        if opt_bool_input(ctx, "typecast") == Some(true) {
            body.insert("typecast".to_string(), Value::Bool(true));
        }
        let body_val = Value::Object(body);
        let record = send_table_req(
            ctx,
            &token,
            "PATCH",
            &format!("{prefix}/{rec_id}"),
            Some(&body_val),
            Some("Look at the record before you run the step again."),
            read_record,
        )
        .await?;
        Ok(json!({ "record": record }))
    })
}

fn run_get<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = airtable_token(ctx, "AirtableGetRecordComponent")?;
        let prefix = table_prefix(ctx)?;
        let rec_id = path_seg(VENDOR, "recordId", req_str_input(ctx, "recordId"))?;
        let record = send_table_req(
            ctx,
            &token,
            "GET",
            &format!("{prefix}/{rec_id}"),
            None,
            None,
            read_record,
        )
        .await?;
        Ok(json!({ "record": record }))
    })
}

fn run_delete<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = airtable_token(ctx, "AirtableDeleteRecordComponent")?;
        let prefix = table_prefix(ctx)?;
        let raw_rec_id = req_str_input(ctx, "recordId").to_string();
        let rec_id = path_seg(VENDOR, "recordId", &raw_rec_id)?;
        let deleted = send_table_req(
            ctx,
            &token,
            "DELETE",
            &format!("{prefix}/{rec_id}"),
            None,
            Some("Look whether the record is still in the table."),
            |ans| {
                if prop(ans, "deleted").and_then(Value::as_bool) == Some(true) {
                    Some(json!({ "deleted": true, "id": raw_rec_id }))
                } else {
                    None
                }
            },
        )
        .await?;
        Ok(deleted)
    })
}

fn run_list<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = airtable_token(ctx, "AirtableListRecordsComponent")?;
        let prefix = table_prefix(ctx)?;
        let max_records = opt_i64_input(ctx, "maxRecords").unwrap_or(100).max(0) as usize;
        let filter = opt_str_input(ctx, "filterByFormula").filter(|s| !s.is_empty());
        let view = opt_str_input(ctx, "view").filter(|s| !s.is_empty());
        let sort_arr = ctx.inputs.get("sort").and_then(Value::as_array);

        let mut base_pairs: Vec<(String, String)> =
            vec![("maxRecords".to_string(), max_records.to_string())];
        if let Some(f) = filter {
            base_pairs.push(("filterByFormula".to_string(), f.to_string()));
        }
        if let Some(sa) = sort_arr {
            for (i, item) in sa.iter().enumerate() {
                if let (Some(field), Some(dir)) = (
                    prop(item, "field").and_then(Value::as_str),
                    prop(item, "direction").and_then(Value::as_str),
                ) {
                    base_pairs.push((format!("sort[{i}][field]"), field.to_string()));
                    base_pairs.push((format!("sort[{i}][direction]"), dir.to_string()));
                }
            }
        }
        if let Some(v) = view {
            base_pairs.push(("view".to_string(), v.to_string()));
        }
        let first_qs = build_query(
            &base_pairs
                .iter()
                .map(|(k, v)| (k.as_str(), v.clone()))
                .collect::<Vec<_>>(),
        );
        let in_body = format!("{BASE_URL}{prefix}").len() + first_qs.len() > MAX_QUERY_CHARS;

        let mut records = Vec::new();
        let mut tracker = CursorTracker::new(VENDOR);
        let mut offset: Option<String> = None;
        let mut empty_pages = 0usize;

        loop {
            let (page_recs, next_off) = if in_body {
                let mut body = Map::new();
                body.insert("maxRecords".to_string(), json!(max_records));
                if let Some(f) = filter {
                    body.insert("filterByFormula".to_string(), json!(f));
                }
                if let Some(sa) = sort_arr.filter(|a| !a.is_empty()) {
                    body.insert("sort".to_string(), Value::Array(sa.clone()));
                }
                if let Some(v) = view {
                    body.insert("view".to_string(), json!(v));
                }
                if let Some(ref off) = offset {
                    body.insert("offset".to_string(), json!(off));
                }
                let body_val = Value::Object(body);
                send_table_req(
                    ctx,
                    &token,
                    "POST",
                    &format!("{prefix}/listRecords"),
                    Some(&body_val),
                    None,
                    read_page,
                )
                .await?
            } else {
                let mut pairs = base_pairs.clone();
                if let Some(ref off) = offset {
                    pairs.push(("offset".to_string(), off.clone()));
                }
                let qs = build_query(
                    &pairs
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.clone()))
                        .collect::<Vec<_>>(),
                );
                send_table_req(
                    ctx,
                    &token,
                    "GET",
                    &format!("{prefix}?{qs}"),
                    None,
                    None,
                    read_page,
                )
                .await?
            };
            let got_empty = page_recs.is_empty();
            for rec in page_recs {
                if records.len() == max_records {
                    break;
                }
                records.push(rec);
            }
            empty_pages = if got_empty { empty_pages + 1 } else { 0 };
            if empty_pages == MAX_EMPTY_PAGES {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!(
                        "Airtable sent {MAX_EMPTY_PAGES} pages in a row without a record and named yet another one, so the step stopped."
                    ),
                ));
            }
            match next_off {
                Some(next) if records.len() < max_records => {
                    tracker.record(&next)?;
                    offset = Some(next);
                }
                _ => break,
            }
        }
        Ok(json!({ "records": records }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&AIRTABLE_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("airtable.airtable_api_request", 1, run_api_request),
        action_entry("airtable.airtable-create-record", 2, RepeatSafety::Unsafe, run_create),
        action_entry("airtable.airtable-delete-record", 2, RepeatSafety::Idempotent, run_delete),
        action_entry("airtable.airtable-get-record", 2, RepeatSafety::ReadOnly, run_get),
        action_entry("airtable.airtable-list-records", 2, RepeatSafety::ReadOnly, run_list),
        action_entry("airtable.airtable-update-record", 2, RepeatSafety::Idempotent, run_update),
    ]
}
