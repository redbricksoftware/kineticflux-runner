//! SugarCRM connector (G12, 5 steps).
//! Port of `runner/src/connectors/sugarcrm/*`.

use serde_json::{json, Value};

use super::common::{build_qs, extract_oauth_message, numeric_retry_after_ms};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, list_in, opt_i64_input, opt_nonempty_str,
    path_seg, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::{fetch_url, js_as_record, js_num_val, normalize_base_url};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{num_val, prop};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough_dynamic};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "sugarcrm";
const NAME: &str = "SugarCRM";
const TIMEOUT_MS: u64 = 30_000;

fn api_base(instance_url: &str) -> String {
    format!("{}/rest/v11", normalize_base_url(instance_url))
}

fn wrap_error(status: u16, body: Option<&Value>, retry_after: Option<&str>) -> ConnectorError {
    let msg = extract_oauth_message(body, "SugarCRM request failed");
    let err_str = body
        .and_then(|b| prop(b, "error"))
        .and_then(Value::as_str);
    let is_auth_400 = matches!(err_str, Some("invalid_grant" | "invalid_client"));
    let (code, final_msg, retryable, ra) = match status {
        400 if is_auth_400 => (
            "CONNECTOR_AUTH_FAILED",
            format!("SugarCRM authentication failed — verify the username and password are correct. {msg}").trim().to_string(),
            false,
            None,
        ),
        401 => (
            "CONNECTOR_AUTH_FAILED",
            format!("SugarCRM authentication failed — verify the username and password are correct. {msg}").trim().to_string(),
            false,
            None,
        ),
        403 => (
            "CONNECTOR_AUTH_FAILED",
            format!("SugarCRM access denied — the user may lack required permissions. {msg}").trim().to_string(),
            false,
            None,
        ),
        404 => (
            "CONNECTOR_API_ERROR",
            format!("SugarCRM resource not found. {msg}").trim().to_string(),
            false,
            None,
        ),
        429 => (
            "CONNECTOR_RATE_LIMITED",
            msg,
            true,
            numeric_retry_after_ms(retry_after),
        ),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", msg, true, None),
        _ => ("CONNECTOR_API_ERROR", msg, false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, final_msg);
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = ra;
    err
}

async fn sugar_req(
    ctx: &ConnectorContext<'_>,
    base: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let writes = method != "GET";
    let url = format!("{base}{path}");
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &[("content-type", "application/json")],
        body,
        None,
        TIMEOUT_MS,
        writes,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(wrap_error(
            reply.status,
            reply.json.as_ref(),
            reply.headers.get("retry-after").map(String::as_str),
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SUGARCRM_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = api_base(cred_str(conn, "instanceUrl"));
        run_passthrough_dynamic(
            ctx,
            VENDOR,
            "SugarCRM API Request",
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            vec![],
        )
        .await
    })
}

fn create_record<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SUGARCRM_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = api_base(cred_str(conn, "instanceUrl"));
        let mod_seg = path_seg(VENDOR, "module", req_str_input(ctx, "module"))?;
        let fields = ctx.inputs.get("fields").cloned().unwrap_or_else(|| json!({}));
        let record = sugar_req(ctx, &base, token, "POST", &format!("/{mod_seg}"), Some(&fields)).await?;
        written_id(VENDOR, NAME, prop(&record, "id"))?;
        Ok(json!({ "record": record }))
    })
}

fn get_record<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SUGARCRM_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = api_base(cred_str(conn, "instanceUrl"));
        let mod_seg = path_seg(VENDOR, "module", req_str_input(ctx, "module"))?;
        let id_seg = path_seg(VENDOR, "id", req_str_input(ctx, "id"))?;
        let path = match opt_nonempty_str(ctx, "fields") {
            Some(f) => format!("/{mod_seg}/{id_seg}?{}", build_qs(&[("fields", f)])),
            None => format!("/{mod_seg}/{id_seg}"),
        };
        let record = sugar_req(ctx, &base, token, "GET", &path, None).await?;
        found_id(VENDOR, NAME, prop(&record, "id"))?;
        Ok(json!({ "record": record }))
    })
}

fn list_records<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SUGARCRM_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = api_base(cred_str(conn, "instanceUrl"));
        let mod_seg = path_seg(VENDOR, "module", req_str_input(ctx, "module"))?;
        let max_s = opt_i64_input(ctx, "maxNum").map(|n| n.to_string());
        let off_opt = opt_i64_input(ctx, "offset");
        let off_s = off_opt.map(|n| n.to_string());
        let mut pairs: Vec<(&str, &str)> = Vec::new();
        if let Some(ref m) = max_s {
            pairs.push(("max_num", m));
        }
        if let Some(ref o) = off_s {
            pairs.push(("offset", o));
        }
        if let Some(f) = opt_nonempty_str(ctx, "fields") {
            pairs.push(("fields", f));
        }
        let qs = build_qs(&pairs);
        let path = if qs.is_empty() {
            format!("/{mod_seg}")
        } else {
            format!("/{mod_seg}?{qs}")
        };
        let raw = sugar_req(ctx, &base, token, "GET", &path, None).await?;
        let body = js_as_record(&raw);
        let records = list_in(VENDOR, NAME, prop(&body, "records"))?;
        let next_offset = prop(&body, "next_offset")
            .and_then(Value::as_f64)
            .filter(|&n| n >= 0.0)
            .map(crate::connectors::groups::g6a::common::f64_to_json);
        let is_complete = next_offset.is_none() && off_opt.unwrap_or(0) == 0;
        let total_count = if is_complete {
            Some(json!(records.len()))
        } else {
            let count_raw =
                sugar_req(ctx, &base, token, "GET", &format!("/{mod_seg}/filter/count"), None)
                    .await?;
            let count_rec = js_as_record(&count_raw);
            let rc = prop(&count_rec, "record_count");
            if matches!(rc, None | Some(Value::Null)) || rc.and_then(Value::as_str) == Some("") {
                None
            } else {
                Some(js_num_val(rc))
            }
        };
        let mut out = serde_json::Map::new();
        out.insert("records".into(), json!(records));
        if let Some(tc) = total_count {
            out.insert("totalCount".into(), tc);
        }
        if let Some(no) = next_offset {
            out.insert("nextOffset".into(), no);
        }
        Ok(Value::Object(out))
    })
}

fn search_records<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SUGARCRM_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = api_base(cred_str(conn, "instanceUrl"));
        let mod_seg = path_seg(VENDOR, "module", req_str_input(ctx, "module"))?;
        let q = req_str_input(ctx, "query");
        let max_s = opt_i64_input(ctx, "maxNum").map(|n| n.to_string());
        let mut pairs: Vec<(&str, &str)> = vec![("q", q)];
        if let Some(ref m) = max_s {
            pairs.push(("max_num", m));
        }
        let qs = build_qs(&pairs);
        let raw = sugar_req(ctx, &base, token, "GET", &format!("/{mod_seg}?{qs}"), None).await?;
        let body = js_as_record(&raw);
        let records = list_in(VENDOR, NAME, prop(&body, "records"))?;
        let has_more = num_val(prop(&body, "next_offset"), -1.0) >= 0.0;
        let mut out = serde_json::Map::new();
        out.insert("records".into(), json!(records));
        if !has_more {
            out.insert("totalCount".into(), json!(records.len()));
        }
        out.insert("hasMore".into(), json!(has_more));
        Ok(Value::Object(out))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("sugarcrm.sugarcrm_api_request", 1, api_request),
        action_entry("sugarcrm.sugarcrm-create-record", 1, RepeatSafety::Unsafe, create_record),
        action_entry("sugarcrm.sugarcrm-get-record", 1, RepeatSafety::ReadOnly, get_record),
        action_entry("sugarcrm.sugarcrm-list-records", 2, RepeatSafety::ReadOnly, list_records),
        action_entry("sugarcrm.sugarcrm-search-records", 3, RepeatSafety::ReadOnly, search_records),
    ]
}
