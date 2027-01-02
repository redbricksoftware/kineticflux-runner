//! Domo connector (G12, 5 steps).
//! Port of `runner/src/connectors/domo/*`.

use serde_json::{json, Value};

use super::common::{
    build_qs, extract_oauth_message, found_id_any, numeric_retry_after_ms, PtAuthResult,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, fetch_raw_ct, list_in, opt_i64_input, path_seg,
    req_str_input, unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "domo";
const NAME: &str = "Domo";
const BASE: &str = "https://api.domo.com/v1";
const TIMEOUT_MS: u64 = 30_000;

fn apply_pt_auth(conn: &ResolvedConnectorCreds, _vendor: &str) -> PtAuthResult {
    let token = cred_str(conn, "accessToken");
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {token}"))],
        vec![],
    ))
}

const DOMO_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Domo API Request",
    base_url: BASE,
    auth_types: &["DOMO_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn wrap_error(status: u16, body: Option<&Value>, retry_after: Option<&str>) -> ConnectorError {
    let msg = extract_oauth_message(body, "Domo request failed");
    let is_invalid_grant = body
        .and_then(|b| prop(b, "error"))
        .and_then(Value::as_str)
        == Some("invalid_grant");
    let (code, final_msg, retryable, ra) = match status {
        400 if is_invalid_grant => (
            "CONNECTOR_AUTH_FAILED",
            format!("Domo authentication failed — verify the Client ID and Client Secret are correct. {msg}").trim().to_string(),
            false,
            None,
        ),
        401 => (
            "CONNECTOR_AUTH_FAILED",
            format!("Domo authentication failed — verify the Client ID and Client Secret are correct. {msg}").trim().to_string(),
            false,
            None,
        ),
        403 => (
            "CONNECTOR_AUTH_FAILED",
            format!("Domo access denied — the application may lack required permissions. {msg}").trim().to_string(),
            false,
            None,
        ),
        404 => (
            "CONNECTOR_API_ERROR",
            format!("Domo resource not found. {msg}").trim().to_string(),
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

async fn domo_req(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE,
        method,
        path,
        &auth,
        &[],
        body,
        TIMEOUT_MS,
        false,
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
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&DOMO_PT, ctx).await })
}

fn list_datasets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["DOMO_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50).to_string();
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0).to_string();
        let qs = build_qs(&[("limit", limit.as_str()), ("offset", offset.as_str())]);
        let resp = domo_req(ctx, token, "GET", &format!("/datasets?{qs}"), None).await?;
        let datasets = list_in(VENDOR, NAME, Some(&resp))?;
        Ok(json!({ "datasets": datasets }))
    })
}

fn get_dataset<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["DOMO_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let id = req_str_input(ctx, "datasetId");
        let seg = path_seg(VENDOR, "datasetId", id)?;
        let dataset = domo_req(ctx, token, "GET", &format!("/datasets/{seg}"), None).await?;
        found_id_any(VENDOR, NAME, prop(&dataset, "id"))?;
        Ok(json!({ "dataset": dataset }))
    })
}

fn query_dataset<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["DOMO_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let id = req_str_input(ctx, "datasetId");
        let sql = req_str_input(ctx, "sql");
        let seg = path_seg(VENDOR, "datasetId", id)?;
        let resp = domo_req(
            ctx,
            token,
            "POST",
            &format!("/datasets/query/execute/{seg}"),
            Some(&json!({ "sql": sql })),
        )
        .await?;
        let columns = list_in(VENDOR, NAME, prop(&resp, "columns"))?;
        let rows = list_in(VENDOR, NAME, prop(&resp, "rows"))?;
        let num_rows = prop(&resp, "numRows")
            .filter(|v| v.is_number())
            .cloned()
            .unwrap_or_else(|| json!(rows.len()));
        Ok(json!({
            "columns": columns,
            "rows": rows,
            "numRows": num_rows,
        }))
    })
}

fn list_users<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["DOMO_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(500).to_string();
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0).to_string();
        let qs = build_qs(&[("limit", limit.as_str()), ("offset", offset.as_str())]);
        let resp = domo_req(ctx, token, "GET", &format!("/users?{qs}"), None).await?;
        let users = list_in(VENDOR, NAME, Some(&resp))?;
        Ok(json!({ "users": users }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("domo.domo_api_request", 1, api_request),
        action_entry("domo.domo-list-datasets", 1, RepeatSafety::ReadOnly, list_datasets),
        action_entry("domo.domo-get-dataset", 1, RepeatSafety::ReadOnly, get_dataset),
        action_entry("domo.domo-query-dataset", 1, RepeatSafety::ReadOnly, query_dataset),
        action_entry("domo.domo-list-users", 1, RepeatSafety::ReadOnly, list_users),
    ]
}
