//! Group G4: Microsoft Power BI (5 actions, `MICROSOFT_OAUTH2`).

use std::collections::HashMap;
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, cred_str, opt_nonempty_str, path_seg, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g3::common::{
    g3_transport_err, resolve_g3_conn, send_g3_http,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "power-bi";
const DISPLAY: &str = "Microsoft Power BI";
const BASE: &str = "https://api.powerbi.com/v1.0/myorg";
const EXPECTED_AUTH: &[&str] = &["MICROSOFT_OAUTH2"];

fn apply_pbi_auth(
    conn: &crate::runtime_services::ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "accessToken")))],
        Vec::new(),
    ))
}

const PBI_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Microsoft Power BI API Request",
    base_url: BASE,
    auth_types: EXPECTED_AUTH,
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pbi_auth,
};

fn redact_pbi(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

fn require_pbi_auth(ctx: &ConnectorContext<'_>) -> Result<ConnectorAuth, ConnectorError> {
    let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
    let tok = cred_str(conn, "accessToken");
    if tok.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Power BI credentials missing accessToken — reconnect the Power BI connection",
        ));
    }
    Ok(ConnectorAuth::Bearer(tok.to_string()))
}

fn wrap_pbi_http(
    status: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
    now_ms: i64,
) -> ConnectorError {
    let msg = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| prop(&v, "error").and_then(|e| e.get("message")).and_then(Value::as_str).map(str::to_string))
        .map(|s| redact_pbi(&s))
        .unwrap_or_else(|| "Power BI request failed".to_string());
    let mut err = match status {
        401 | 403 => ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg),
        429 => {
            let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", VENDOR, msg);
            e.retryable = true;
            e.retry_after_ms = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
            e
        }
        404 => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
        s if s >= 500 => {
            let mut e = ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, msg);
            e.retryable = true;
            e
        }
        _ => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
    };
    err.status = Some(status);
    err
}

async fn pbi_req(
    ctx: &ConnectorContext<'_>,
    auth: &ConnectorAuth,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<Value, ConnectorError> {
    let writes = method != "GET";
    let mut hdrs = HashMap::new();
    hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    let body_bytes = body.map(|b| Bytes::from(serde_json::to_vec(&b).unwrap()));
    let reply = send_g3_http(ctx, method, &format!("{BASE}{path}"), hdrs, body_bytes, Some(auth))
        .await
        .map_err(|e| g3_transport_err(VENDOR, e, writes))?;
    if reply.status >= 400 {
        return Err(wrap_pbi_http(reply.status, &reply.headers, &reply.body, ctx.now_ms()));
    }
    if writes {
        let done = reply.status == 202 || reply.headers.contains_key("x-ms-request-id");
        if !done {
            return Err(unreadable_answer(VENDOR, DISPLAY, true, false));
        }
        return Ok(Value::Null);
    }
    if reply.status == 204 || reply.body.is_empty() {
        return Err(unreadable_answer(VENDOR, DISPLAY, false, reply.status != 204));
    }
    serde_json::from_slice::<Value>(&reply.body)
        .map_err(|_| unreadable_answer(VENDOR, DISPLAY, false, false))
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&PBI_PT, ctx).await })
}

fn run_list_workspaces<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_pbi_auth(ctx)?;
        let data = pbi_req(ctx, &auth, "GET", "/groups", None).await?;
        let items = crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, prop(&data, "value"))?.to_vec();
        Ok(json!({ "workspaces": items }))
    })
}

fn run_list_datasets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_pbi_auth(ctx)?;
        let path = if let Some(gid) = crate::connectors::groups::g2::common::opt_truthy_str(ctx, "groupId") {
            format!("/groups/{}/datasets", path_seg(VENDOR, "groupId", gid)?)
        } else {
            "/datasets".to_string()
        };
        let data = pbi_req(ctx, &auth, "GET", &path, None).await?;
        let items = crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, prop(&data, "value"))?.to_vec();
        Ok(json!({ "datasets": items }))
    })
}

fn run_list_reports<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_pbi_auth(ctx)?;
        let path = if let Some(gid) = crate::connectors::groups::g2::common::opt_truthy_str(ctx, "groupId") {
            format!("/groups/{}/reports", path_seg(VENDOR, "groupId", gid)?)
        } else {
            "/reports".to_string()
        };
        let data = pbi_req(ctx, &auth, "GET", &path, None).await?;
        let items = crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, prop(&data, "value"))?.to_vec();
        Ok(json!({ "reports": items }))
    })
}

fn run_refresh_dataset<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_pbi_auth(ctx)?;
        let did = path_seg(VENDOR, "datasetId", req_str_input(ctx, "datasetId"))?;
        let path = if let Some(gid) = opt_nonempty_str(ctx, "groupId") {
            format!("/groups/{}/datasets/{did}/refreshes", path_seg(VENDOR, "groupId", gid)?)
        } else {
            format!("/datasets/{did}/refreshes")
        };
        let body = if let Some(opt) = opt_nonempty_str(ctx, "notifyOption") {
            json!({ "notifyOption": opt })
        } else {
            json!({})
        };
        pbi_req(ctx, &auth, "POST", &path, Some(body)).await?;
        Ok(json!({ "accepted": true }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("power-bi.power_bi_api_request", 1, run_api_request),
        action_entry("power-bi.power-bi-list-datasets", 1, RepeatSafety::ReadOnly, run_list_datasets),
        action_entry("power-bi.power-bi-list-reports", 1, RepeatSafety::ReadOnly, run_list_reports),
        action_entry("power-bi.power-bi-list-workspaces", 1, RepeatSafety::ReadOnly, run_list_workspaces),
        action_entry("power-bi.power-bi-refresh-dataset", 1, RepeatSafety::Unsafe, run_refresh_dataset),
    ]
}
