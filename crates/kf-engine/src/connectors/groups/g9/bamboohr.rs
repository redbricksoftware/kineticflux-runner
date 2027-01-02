//! Group G9: BambooHR (4 actions).

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_str_input,
    opt_truthy_str, path_seg, req_str_input,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, js_str, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    as_obj_or_empty, assert_connector_subdomain, basic_auth, basic_auth_header, standard_g9_error,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "bamboohr";
const NAME: &str = "BambooHR";

fn redact(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    static RE_KEY: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    let s2 = RE_AUTH
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s1, "${1}[REDACTED]");
    RE_KEY
        .get_or_init(|| Regex::new(r#""apiKey"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s2, r#""apiKey": "[REDACTED]""#)
        .into_owned()
}

fn base_url(subdomain: &str) -> Result<String, ConnectorError> {
    let sub = assert_connector_subdomain(subdomain, "subdomain")?;
    Ok(format!("https://api.bamboohr.com/api/gateway.php/{sub}/v1"))
}

async fn bhr_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base = base_url(cred_str(conn, "subdomain"))?;
    let auth = [basic_auth(cred_str(conn, "apiKey"), "x")];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{base}{path}"),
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
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("BambooHR API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            None,
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(crate::connectors::groups::g2::common::unreadable_answer(
            VENDOR, NAME, false, false,
        ));
    }
    read_json_g8(VENDOR, NAME, false, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = base_url(cred_str(conn, "subdomain"))?;
        let hdr = basic_auth_header(cred_str(conn, "apiKey"), "x");
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_get_employee<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let seg = path_seg(VENDOR, "employeeId", req_str_input(ctx, "employeeId"))?;
        let raw_fields = opt_str_input(ctx, "fields").unwrap_or("workPhone");
        let mut seen = HashSet::new();
        let mut ordered = Vec::new();
        for f in ["firstName", "lastName", "workEmail", "department", "jobTitle", "status"] {
            if seen.insert(f.to_string()) {
                ordered.push(f.to_string());
            }
        }
        for part in raw_fields.split(',') {
            let t = crate::input_schema::js_trim(part);
            if !t.is_empty() && seen.insert(t.to_string()) {
                ordered.push(t.to_string());
            }
        }
        let qs = build_query(&[("fields", ordered.join(","))]);
        let data = bhr_get(ctx, &format!("/employees/{seg}?{qs}")).await?;
        let id = found_id(VENDOR, NAME, prop(&data, "id"))?;
        Ok(json!({
            "id": js_str(Some(&id)),
            "firstName": js_str(prop(&data, "firstName")),
            "lastName": js_str(prop(&data, "lastName")),
            "email": js_str(prop(&data, "workEmail")),
            "department": js_str(prop(&data, "department")),
            "jobTitle": js_str(prop(&data, "jobTitle")),
            "status": js_str(prop(&data, "status")),
            "employee": as_obj_or_empty(Some(&data)),
        }))
    })
}

fn run_list_employees<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data = bhr_get(ctx, "/employees/directory").await?;
        let employees: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "employees"))?
            .iter()
            .map(|e| {
                json!({
                    "id": js_str(prop(e, "id")),
                    "firstName": js_str(prop(e, "firstName")),
                    "lastName": js_str(prop(e, "lastName")),
                    "email": js_str(prop(e, "workEmail").or_else(|| prop(e, "email"))),
                    "department": js_str(prop(e, "department")),
                    "jobTitle": js_str(prop(e, "jobTitle")),
                })
            })
            .collect();
        let count = employees.len();
        Ok(json!({ "employees": employees, "count": count }))
    })
}

fn run_list_timeoff_requests<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut pairs = vec![
            ("start", req_str_input(ctx, "start").to_string()),
            ("end", req_str_input(ctx, "end").to_string()),
        ];
        if let Some(st) = opt_truthy_str(ctx, "status") {
            pairs.push(("status", st.to_string()));
        }
        let qs = build_query(&pairs);
        let data = bhr_get(ctx, &format!("/time_off/requests/?{qs}")).await?;
        let requests: Vec<Value> = list_in(VENDOR, NAME, Some(&data))?
            .iter()
            .map(|r| {
                json!({
                    "id": js_str(prop(r, "id")),
                    "employeeId": js_str(prop(r, "employeeId")),
                    "start": js_str(prop(r, "start").and_then(|s| prop(s, "date")).or_else(|| prop(r, "start"))),
                    "end": js_str(prop(r, "end").and_then(|s| prop(s, "date")).or_else(|| prop(r, "end"))),
                    "type": js_str(prop(r, "type").and_then(|t| prop(t, "name")).or_else(|| prop(r, "type"))),
                    "status": js_str(prop(r, "status").and_then(|s| prop(s, "status")).or_else(|| prop(r, "status"))),
                    "amount": js_str(prop(r, "amount").and_then(|a| prop(a, "amount")).or_else(|| prop(r, "amount"))),
                })
            })
            .collect();
        let count = requests.len();
        Ok(json!({ "requests": requests, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("bamboohr.bamboohr_api_request", 1, run_api_request),
        action_entry("bamboohr.bamboohr_get_employee", 2, RepeatSafety::ReadOnly, run_get_employee),
        action_entry("bamboohr.bamboohr_list_employees", 1, RepeatSafety::ReadOnly, run_list_employees),
        action_entry("bamboohr.bamboohr_list_timeoff_requests", 1, RepeatSafety::ReadOnly, run_list_timeoff_requests),
    ]
}
