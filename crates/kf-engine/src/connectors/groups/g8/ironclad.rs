//! Group G8: Ironclad (4 actions).
//! - `ironclad.ironclad_get_workflow@1`
//! - `ironclad.ironclad_list_records@1`
//! - `ironclad.ironclad_list_workflows@1`
//! - `ironclad.ironclad_api_request@1`

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input, path_seg,
    req_str_input, unreadable_answer,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, read_json_g8, status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "ironclad";
const NAME: &str = "Ironclad";

fn ironclad_base_url(environment: &str) -> String {
    let host = match environment {
        "eu" => "eu1.ironcladapp.com",
        "demo" => "demo.ironcladapp.com",
        _ => "ironcladapp.com",
    };
    format!("https://{host}/public/api/v1")
}

fn redact_bearer_quotes(s: &str) -> String {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r#"(?i)Bearer\s+[^\s"',]+"#).unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

fn wrap_ironclad_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
) -> ConnectorError {
    let raw_msg = data
        .and_then(|d| prop(d, "error").or_else(|| prop(d, "message")))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("HTTP {status}"));
    let msg = redact_bearer_quotes(&raw_msg);
    match status {
        401 | 403 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            msg,
            Some(status),
            false,
            None,
        ),
        429 => {
            let ra = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
            make_err("CONNECTOR_RATE_LIMITED", VENDOR, msg, Some(status), true, ra)
        }
        404 => make_err(
            "CONNECTOR_API_ERROR",
            VENDOR,
            msg,
            Some(status),
            false,
            None,
        ),
        _ => {
            let (code, retryable) = status_failure_code(status);
            make_err(code, VENDOR, msg, Some(status), retryable, None)
        }
    }
}

async fn ironclad_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base = ironclad_base_url(cred_str(conn, "environment"));
    let tok = cred_str(conn, "apiKey").to_string();
    let url = format!("{base}{path}");
    let auth = [ConnectorAuth::Bearer(tok)];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        "GET",
        &auth,
        &[],
        Some("application/json"),
        None,
        None,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        return Err(wrap_ironclad_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            ctx.now_ms(),
        ));
    }
    let val = read_json_g8(VENDOR, NAME, false, false, &reply)?;
    if val.is_null() {
        return Err(unreadable_answer(VENDOR, NAME, false, false));
    }
    Ok(val)
}

fn run_get_workflow<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let wf_id = path_seg(VENDOR, "workflowId", req_str_input(ctx, "workflowId"))?;
        let result = ironclad_get(ctx, &format!("/workflows/{wf_id}")).await?;
        let id = found_id(VENDOR, NAME, prop(&result, "id"))?;
        Ok(json!({
            "id": id,
            "template": prop(&result, "template").cloned().unwrap_or(Value::Null),
            "status": prop(&result, "status").cloned().unwrap_or(Value::Null),
            "attributes": prop(&result, "attributes").cloned().unwrap_or(Value::Null),
            "workflow": result,
        }))
    })
}

fn run_list_records<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page = opt_i64_input(ctx, "page").unwrap_or(0);
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(20);
        let qs = build_query(&[
            ("page", page.to_string()),
            ("pageSize", page_size.to_string()),
        ]);
        let result = ironclad_get(ctx, &format!("/records?{qs}")).await?;
        let records = list_in(VENDOR, NAME, prop(&result, "list"))?.to_vec();
        let count = prop(&result, "count")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(0));
        let out_page = prop(&result, "page")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(page));
        let out_ps = prop(&result, "pageSize")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(page_size));
        Ok(json!({
            "records": records,
            "count": count,
            "page": out_page,
            "pageSize": out_ps,
        }))
    })
}

fn run_list_workflows<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page = opt_i64_input(ctx, "page").unwrap_or(0);
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(20);
        let qs = build_query(&[
            ("page", page.to_string()),
            ("pageSize", page_size.to_string()),
        ]);
        let result = ironclad_get(ctx, &format!("/workflows?{qs}")).await?;
        let workflows = list_in(VENDOR, NAME, prop(&result, "list"))?.to_vec();
        let count = prop(&result, "count")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(0));
        let out_page = prop(&result, "page")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(page));
        let out_ps = prop(&result, "pageSize")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(page_size));
        Ok(json!({
            "workflows": workflows,
            "count": count,
            "page": out_page,
            "pageSize": out_ps,
        }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = ironclad_base_url(cred_str(conn, "environment"));
        let tok = cred_str(conn, "apiKey").to_string();
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {tok}"))],
            Vec::new(),
        )
        .await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry(
            "ironclad.ironclad_get_workflow",
            1,
            RepeatSafety::ReadOnly,
            run_get_workflow,
        ),
        action_entry(
            "ironclad.ironclad_list_records",
            1,
            RepeatSafety::ReadOnly,
            run_list_records,
        ),
        action_entry(
            "ironclad.ironclad_list_workflows",
            1,
            RepeatSafety::ReadOnly,
            run_list_workflows,
        ),
        passthrough_entry("ironclad.ironclad_api_request", 1, run_api_request),
    ]
}
