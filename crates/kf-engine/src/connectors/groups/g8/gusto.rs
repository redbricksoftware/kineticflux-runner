//! Group G8: Gusto (5 actions).
//! - `gusto.gusto-create-employee@2`
//! - `gusto.gusto-get-employee@2`
//! - `gusto.gusto-list-employees@2`
//! - `gusto.gusto-list-payrolls@2`
//! - `gusto.gusto_api_request@2`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_bool_input,
    opt_i64_input, opt_str_input, opt_truthy_str, path_seg, req_str_input, unreadable_answer,
    written_id,
};
use crate::connectors::groups::g6a::common::redact_basic_bearer;
use crate::connectors::groups::g8::common::{
    assert_no_dot_segments, fetch_g8, g8_passthrough, js_str, make_err, non_empty_str,
    read_json_g8, retry_after_num_only, status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, as_record, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "gusto";
const NAME: &str = "Gusto";
const API_VERSION: &str = "2026-12-01";

fn gusto_base_url(environment: &str) -> &'static str {
    if environment == "demo" {
        "https://api.gusto-demo.com"
    } else {
        "https://api.gusto.com"
    }
}

fn assert_uuid(value: &str, label: &str) -> Result<String, ConnectorError> {
    static RE_UUID: OnceLock<Regex> = OnceLock::new();
    if !RE_UUID
        .get_or_init(|| {
            Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
                .unwrap()
        })
        .is_match(value)
    {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("{label} must be a Gusto UUID (8-4-4-4-12 hexadecimal), e.g. a0a1b2c3-d4e5-4f60-8718-9a0b1c2d3e4f."),
        ));
    }
    Ok(value.to_string())
}

fn extract_gusto_msg(data: Option<&Value>) -> String {
    let Some(d) = data else {
        return "Gusto request failed".to_string();
    };
    if let Some(errs) = prop(d, "errors").map(as_array).filter(|a| !a.is_empty()) {
        let joined: Vec<String> = errs
            .iter()
            .filter_map(|item| {
                let k = non_empty_str(prop(item, "error_key")).unwrap_or("");
                let m = non_empty_str(prop(item, "message")).unwrap_or("");
                match (k.is_empty(), m.is_empty()) {
                    (true, true) => None,
                    (false, false) => Some(format!("{k}: {m}")),
                    (false, true) => Some(k.to_string()),
                    (true, false) => Some(m.to_string()),
                }
            })
            .collect();
        if !joined.is_empty() {
            return redact_basic_bearer(&joined.join("; "));
        }
    }
    if let Some(s) = non_empty_str(prop(d, "error_description"))
        .or_else(|| non_empty_str(prop(d, "error")))
        .or_else(|| non_empty_str(prop(d, "message")))
    {
        return redact_basic_bearer(s);
    }
    "Gusto request failed".to_string()
}

fn wrap_gusto_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    retryable_ov: Option<bool>,
) -> ConnectorError {
    let msg = extract_gusto_msg(data);
    match status {
        401 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Gusto authentication failed — the access token is expired or revoked. Reconnect the Gusto connection. {msg}"
            )
            .trim()
            .to_string(),
            Some(status),
            false,
            None,
        ),
        403 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Gusto access denied — the connection is missing a required scope (for example employees:read or payrolls:read). {msg}"
            )
            .trim()
            .to_string(),
            Some(status),
            false,
            None,
        ),
        404 => make_err(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Gusto resource not found. {msg}").trim().to_string(),
            Some(status),
            false,
            None,
        ),
        429 => {
            let ra = retry_after_num_only(headers.get("retry-after").map(String::as_str));
            make_err("CONNECTOR_RATE_LIMITED", VENDOR, msg, Some(status), true, ra)
        }
        s if s >= 500 => make_err(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            msg,
            Some(status),
            retryable_ov.unwrap_or(true),
            None,
        ),
        _ => {
            let (code, def_r) = status_failure_code(status);
            make_err(
                code,
                VENDOR,
                msg,
                Some(status),
                retryable_ov.unwrap_or(def_r),
                None,
            )
        }
    }
}

async fn gusto_fetch(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["GUSTO_OAUTH2"])?;
    let base = gusto_base_url(cred_str(conn, "environment"));
    let tok = cred_str(conn, "accessToken").to_string();
    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    assert_no_dot_segments(VENDOR, &clean_path)?;
    let url = format!("{base}{clean_path}");
    let auth = [ConnectorAuth::Bearer(tok)];
    let writes = method != "GET";
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &[("x-gusto-api-version", API_VERSION)],
        Some("application/json"),
        body,
        None,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await
    .map_err(|mut e| {
        if let Some(ov) = retryable_ov {
            e.retryable = ov;
        }
        e
    })?;
    if reply.status >= 400 {
        return Err(wrap_gusto_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            retryable_ov,
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, writes, false));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn resolve_company(ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["GUSTO_OAUTH2"])?;
    let raw = opt_str_input(ctx, "companyUuid").unwrap_or_else(|| cred_str(conn, "companyUuid"));
    let uuid = assert_uuid(raw, "Company UUID")?;
    path_seg(VENDOR, "company", &uuid)
}

fn run_create_employee<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let company = resolve_company(ctx)?;
        let mut body = Map::new();
        body.insert("first_name".to_string(), json!(req_str_input(ctx, "firstName")));
        body.insert("last_name".to_string(), json!(req_str_input(ctx, "lastName")));
        body.insert(
            "self_onboarding".to_string(),
            json!(opt_bool_input(ctx, "selfOnboarding").unwrap_or(true)),
        );
        if let Some(email) = opt_truthy_str(ctx, "email") {
            body.insert("email".to_string(), json!(email));
        }
        if let Some(mi) = opt_truthy_str(ctx, "middleInitial") {
            body.insert("middle_initial".to_string(), json!(mi));
        }
        if let Some(pfn) = opt_truthy_str(ctx, "preferredFirstName") {
            body.insert("preferred_first_name".to_string(), json!(pfn));
        }
        let employee = gusto_fetch(
            ctx,
            "POST",
            &format!("/v1/companies/{company}/employees"),
            Some(&Value::Object(body)),
            Some(false),
        )
        .await?;
        let rec = as_record(&employee);
        let uuid = written_id(VENDOR, NAME, Some(&Value::String(js_str(rec.get("uuid")))))?;
        Ok(json!({
            "employee": employee,
            "uuid": uuid,
            "onboardingStatus": js_str(rec.get("onboarding_status")),
        }))
    })
}

fn run_get_employee<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let _ = auth_conn(VENDOR, ctx, &["GUSTO_OAUTH2"])?;
        let emp_uuid = assert_uuid(req_str_input(ctx, "employeeUuid"), "Employee UUID")?;
        let emp_seg = path_seg(VENDOR, "employeeUuid", &emp_uuid)?;
        let path = if let Some(inc) = opt_truthy_str(ctx, "include") {
            format!("/v1/employees/{emp_seg}?{}", build_query(&[("include", inc.to_string())]))
        } else {
            format!("/v1/employees/{emp_seg}")
        };
        let employee = gusto_fetch(ctx, "GET", &path, None, None).await?;
        found_id(VENDOR, NAME, prop(&employee, "uuid"))?;
        let rec = as_record(&employee);
        Ok(json!({
            "employee": employee,
            "uuid": js_str(rec.get("uuid")),
            "firstName": js_str(rec.get("first_name")),
            "lastName": js_str(rec.get("last_name")),
            "email": js_str(rec.get("email")),
            "terminated": rec.get("terminated") == Some(&Value::Bool(true)),
        }))
    })
}

fn run_list_employees<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let company = resolve_company(ctx)?;
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let per = opt_i64_input(ctx, "per").unwrap_or(25);
        let mut pairs = vec![("page", page.to_string()), ("per", per.to_string())];
        if let Some(term) = opt_bool_input(ctx, "terminated") {
            pairs.push(("terminated", term.to_string()));
        }
        if let Some(inc) = opt_truthy_str(ctx, "include") {
            pairs.push(("include", inc.to_string()));
        }
        let path = format!("/v1/companies/{company}/employees?{}", build_query(&pairs));
        let resp = gusto_fetch(ctx, "GET", &path, None, None).await?;
        let employees = list_in(VENDOR, NAME, Some(&resp))?.to_vec();
        let count = employees.len();
        Ok(json!({
            "employees": employees,
            "count": count,
        }))
    })
}

fn run_list_payrolls<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let company = resolve_company(ctx)?;
        let status = opt_str_input(ctx, "processingStatus").unwrap_or("processed");
        let ptype = opt_str_input(ctx, "payrollType").unwrap_or("regular");
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let per = opt_i64_input(ctx, "per").unwrap_or(25);
        let mut pairs = vec![
            ("processing_statuses", status.to_string()),
            ("payroll_types", ptype.to_string()),
            ("page", page.to_string()),
            ("per", per.to_string()),
        ];
        if let Some(sd) = opt_truthy_str(ctx, "startDate") {
            pairs.push(("start_date", sd.to_string()));
        }
        if let Some(ed) = opt_truthy_str(ctx, "endDate") {
            pairs.push(("end_date", ed.to_string()));
        }
        if let Some(inc) = opt_truthy_str(ctx, "include") {
            pairs.push(("include", inc.to_string()));
        }
        let path = format!("/v1/companies/{company}/payrolls?{}", build_query(&pairs));
        let resp = gusto_fetch(ctx, "GET", &path, None, None).await?;
        let payrolls = list_in(VENDOR, NAME, Some(&resp))?.to_vec();
        let count = payrolls.len();
        Ok(json!({
            "payrolls": payrolls,
            "count": count,
        }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["GUSTO_OAUTH2"])?;
        let base = gusto_base_url(cred_str(conn, "environment"));
        let tok = cred_str(conn, "accessToken").to_string();
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            base,
            &[
                ("Accept", "application/json"),
                ("X-Gusto-API-Version", API_VERSION),
            ],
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
            "gusto.gusto-create-employee",
            2,
            RepeatSafety::Unsafe,
            run_create_employee,
        ),
        action_entry(
            "gusto.gusto-get-employee",
            2,
            RepeatSafety::ReadOnly,
            run_get_employee,
        ),
        action_entry(
            "gusto.gusto-list-employees",
            2,
            RepeatSafety::ReadOnly,
            run_list_employees,
        ),
        action_entry(
            "gusto.gusto-list-payrolls",
            2,
            RepeatSafety::ReadOnly,
            run_list_payrolls,
        ),
        passthrough_entry("gusto.gusto_api_request", 2, run_api_request),
    ]
}
