//! Paylocity connector (G12, 4 steps).
//! Port of `runner/src/connectors/paylocity/*`.

use serde_json::{json, Value};

use super::common::{build_qs, numeric_retry_after_ms, redact_auth_tokens, PtAuthResult};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, fetch_raw_ct, found_id, list_in, opt_i64_input, path_seg,
    req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::js_as_record;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "paylocity";
const NAME: &str = "Paylocity";
const BASE: &str = "https://api.paylocity.com/api/v2";
const TIMEOUT_MS: u64 = 30_000;
const MAX_EMPLOYEES: usize = 10_000;
const PAGE_SIZE: i64 = 200;
const DEFAULT_PAGE_SIZE: i64 = 25;

fn apply_pt_auth(conn: &ResolvedConnectorCreds, _vendor: &str) -> PtAuthResult {
    let token = cred_str(conn, "accessToken");
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {token}"))],
        vec![],
    ))
}

const PAYLOCITY_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Paylocity API Request",
    base_url: BASE,
    auth_types: &["PAYLOCITY_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn extract_msg(body: Option<&Value>) -> String {
    let Some(b) = body else {
        return "Paylocity request failed".to_string();
    };
    if let Some(s) = b.as_str().filter(|s| !s.is_empty()) {
        return redact_auth_tokens(s);
    }
    if let Some(arr) = b.as_array() {
        let texts: Vec<String> = arr
            .iter()
            .filter_map(|one| {
                let r = js_as_record(one);
                let f = prop(&r, "field").and_then(Value::as_str).unwrap_or("");
                let m = prop(&r, "message").and_then(Value::as_str).unwrap_or("");
                match (f.is_empty(), m.is_empty()) {
                    (true, true) => None,
                    (false, true) => Some(f.to_string()),
                    (true, false) => Some(m.to_string()),
                    (false, false) => Some(format!("{f}: {m}")),
                }
            })
            .collect();
        return if texts.is_empty() {
            "Paylocity request failed".to_string()
        } else {
            redact_auth_tokens(&texts.join("; "))
        };
    }
    if b.is_object() {
        for k in ["error_description", "Message", "message", "error"] {
            if let Some(s) = prop(b, k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                return redact_auth_tokens(s);
            }
        }
    }
    "Paylocity request failed".to_string()
}

fn wrap_error(
    status: u16,
    body: Option<&Value>,
    retry_after: Option<&str>,
    retryable_override: Option<bool>,
) -> ConnectorError {
    let msg = extract_msg(body);
    let (code, final_msg, default_retryable, ra) = match status {
        401 => (
            "CONNECTOR_AUTH_FAILED",
            format!("Paylocity authentication failed — verify that the Client ID and Client Secret are correct and that the WebLinkAPI scope is enabled. {msg}").trim().to_string(),
            false,
            None,
        ),
        403 => (
            "CONNECTOR_AUTH_FAILED",
            format!("Paylocity access denied — the application may lack required permissions or the Company ID may be incorrect. {msg}").trim().to_string(),
            false,
            None,
        ),
        404 => (
            "CONNECTOR_API_ERROR",
            format!("Paylocity resource not found — verify that the Company ID is correct (common cause of 404). {msg}").trim().to_string(),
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
    err.retryable = match code {
        "CONNECTOR_AUTH_FAILED" => false,
        "CONNECTOR_RATE_LIMITED" => true,
        _ => retryable_override.unwrap_or(default_retryable),
    };
    err.status = Some(status);
    err.retry_after_ms = ra;
    err
}

async fn pl_req(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    retryable_override: Option<bool>,
) -> Result<(Value, Option<i64>), ConnectorError> {
    let writes = method != "GET";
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
        writes,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(wrap_error(
            reply.status,
            reply.json.as_ref(),
            reply.headers.get("retry-after").map(String::as_str),
            retryable_override,
        ));
    }
    let total = reply
        .headers
        .get("x-pcty-total-count")
        .and_then(|s| s.trim().parse::<i64>().ok());
    if reply.status == 204 {
        return Ok((json!({}), total));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    }
    let val = reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))?;
    Ok((val, total))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&PAYLOCITY_PT, ctx).await })
}

fn add_employee<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["PAYLOCITY_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let company_seg = path_seg(VENDOR, "companyId", cred_str(conn, "companyId"))?;
        let emp_data = ctx
            .inputs
            .get("employeeData")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let (created, _) = pl_req(
            ctx,
            token,
            "POST",
            &format!("/companies/{company_seg}/employees"),
            Some(&emp_data),
            Some(false),
        )
        .await?;
        let emp = if let Some(arr) = created.as_array() {
            arr.first().cloned().unwrap_or(Value::Null)
        } else {
            created
        };
        super::common::written_id_any(VENDOR, NAME, prop(&emp, "employeeId"))?;
        Ok(json!({ "employee": emp }))
    })
}

fn get_employee<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["PAYLOCITY_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let company_seg = path_seg(VENDOR, "companyId", cred_str(conn, "companyId"))?;
        let emp_seg = path_seg(VENDOR, "employeeId", req_str_input(ctx, "employeeId"))?;
        let (emp, _) = pl_req(
            ctx,
            token,
            "GET",
            &format!("/companies/{company_seg}/employees/{emp_seg}"),
            None,
            None,
        )
        .await?;
        found_id(VENDOR, NAME, prop(&emp, "employeeId"))?;
        Ok(json!({ "employee": emp }))
    })
}

fn list_employees<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["PAYLOCITY_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let company_seg = path_seg(VENDOR, "companyId", cred_str(conn, "companyId"))?;
        let ps_opt = opt_i64_input(ctx, "pagesize");
        let pn_opt = opt_i64_input(ctx, "pagenumber");
        let base_path = format!("/companies/{company_seg}/employees");

        if ps_opt.is_none() && pn_opt.is_none() {
            let read = &std::sync::atomic::AtomicI64::new(0);
            let base_path = &base_path;
            let (employees, truncated) = crate::connectors::pagination::collect_pages(MAX_EMPLOYEES, |page: Option<i64>| async move {
                let page = page.unwrap_or(0);
                let qs = build_qs(&[
                    ("pagesize", &PAGE_SIZE.to_string()),
                    ("pagenumber", &page.to_string()),
                    ("includetotalcount", "true"),
                ]);
                let (val, total) = pl_req(ctx, token, "GET", &format!("{base_path}?{qs}"), None, None).await?;
                let items = list_in(VENDOR, NAME, Some(&val))?.to_vec();
                let read = read.fetch_add(items.len() as i64, std::sync::atomic::Ordering::Relaxed) + items.len() as i64;
                let is_last = items.is_empty() || total.is_some_and(|total| read >= total);
                Ok(crate::connectors::pagination::Page { items, next: (!is_last).then_some(page + 1) })
            })
            .await?;
            return Ok(json!({ "employees": employees, "truncated": truncated }));
        }

        let size = ps_opt.unwrap_or(DEFAULT_PAGE_SIZE);
        let page = pn_opt.unwrap_or(1) - 1;
        let ps_s = size.to_string();
        let pn_s = page.to_string();
        let qs = build_qs(&[
            ("pagesize", &ps_s),
            ("pagenumber", &pn_s),
            ("includetotalcount", "true"),
        ]);
        let (val, total) =
            pl_req(ctx, token, "GET", &format!("{base_path}?{qs}"), None, None).await?;
        let employees = list_in(VENDOR, NAME, Some(&val))?;
        let truncated = match total {
            Some(t) => page * size + (employees.len() as i64) < t,
            None => (employees.len() as i64) == size,
        };
        Ok(json!({ "employees": employees, "truncated": truncated }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("paylocity.paylocity_api_request", 1, api_request),
        action_entry("paylocity.paylocity-add-employee", 2, RepeatSafety::Unsafe, add_employee),
        action_entry("paylocity.paylocity-get-employee", 1, RepeatSafety::ReadOnly, get_employee),
        action_entry("paylocity.paylocity-list-employees", 3, RepeatSafety::ReadOnly, list_employees),
    ]
}
