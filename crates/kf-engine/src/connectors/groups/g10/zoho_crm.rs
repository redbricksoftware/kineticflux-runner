//! Group G10: Zoho CRM (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g10::common::{
    assert_public_https_url, js_truthy, list_in_owned, path_seg_js, strip_trailing_slashes,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_i64_input, req_str_input,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{as_obj_or_empty, standard_g9_error};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{encode_uri_component, passthrough_entry};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "zoho-crm";
const NAME: &str = "Zoho CRM";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    static RE4: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)Zoho-oauthtoken\s+\S+").unwrap())
        .replace_all(s, "Zoho-oauthtoken [REDACTED]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    let s3 = RE3
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    RE4.get_or_init(|| Regex::new(r#""accessToken"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s3, r#""accessToken": "[REDACTED]""#)
        .into_owned()
}

fn zcrm_base(creds: &Value) -> String {
    let domain = creds
        .get("apiDomain")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://www.zohoapis.com");
    format!("{}/crm/v2", strip_trailing_slashes(domain))
}

async fn zcrm_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    if let Some(d) = conn.creds.get("apiDomain").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        assert_public_https_url(ctx, d, "zoho-crm.apiDomain", VENDOR)?;
    }
    let url = format!("{}{path}", zcrm_base(&conn.creds));
    let auth = [ConnectorAuth::raw_authorization(format!(
        "Zoho-oauthtoken {}",
        cred_str(conn, "accessToken")
    ))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Zoho CRM API error: HTTP {}", reply.status));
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
    if reply.status == 204 {
        return Ok(if method == "GET" { json!({ "data": [] }) } else { json!({}) });
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = zcrm_base(&conn.creds);
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
            None,
            vec![(
                "Authorization".to_string(),
                format!("Zoho-oauthtoken {}", cred_str(conn, "accessToken")),
            )],
            Vec::new(),
        )
        .await
    })
}

fn run_create_record<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data_str = req_str_input(ctx, "data");
        let mut parsed: Value = serde_json::from_str(data_str).map_err(|_| {
            ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "ZohoCrmCreateRecordComponent: \"data\" field must be a valid JSON object",
            )
        })?;
        crate::connectors::groups::g6a::common::normalize_js_numbers(&mut parsed);
        let module = path_seg_js(VENDOR, "module", req_str_input(ctx, "module"))?;
        let body = json!({ "data": [parsed] });
        let resp = zcrm_req(ctx, "POST", &format!("/{module}"), Some(&body), true).await?;
        let first = prop(&resp, "data")
            .and_then(Value::as_array)
            .and_then(|a| a.first());
        let record = as_obj_or_empty(first);
        if prop(&record, "status").and_then(Value::as_str) != Some("success") {
            let m = {
                let s = str_val(prop(&record, "message"), "");
                if s.is_empty() { "no result".to_string() } else { s }
            };
            let suffix = match prop(&record, "code") {
                None => String::new(),
                Some(c) => format!(" ({})", str_val(Some(c), "")),
            };
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Zoho CRM did not create the record: {m}{suffix}"),
            ));
        }
        Ok(json!({ "record": record }))
    })
}

fn run_get_record<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let module = path_seg_js(VENDOR, "module", req_str_input(ctx, "module"))?;
        let rid = path_seg_js(VENDOR, "recordId", req_str_input(ctx, "recordId"))?;
        let data = zcrm_req(ctx, "GET", &format!("/{module}/{rid}"), None, false).await?;
        let items = list_in_owned(VENDOR, NAME, prop(&data, "data"))?;
        let Some(found) = items.into_iter().next() else {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Zoho CRM has no record with this ID in this module.",
            ));
        };
        if found.is_array() {
            return Err(crate::connectors::groups::g2::common::unreadable_answer(
                VENDOR, NAME, false, false,
            ));
        }
        Ok(json!({ "record": as_obj_or_empty(Some(&found)) }))
    })
}

fn run_list_records<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let module = path_seg_js(VENDOR, "module", req_str_input(ctx, "module"))?;
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(200);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let data = zcrm_req(
            ctx,
            "GET",
            &format!("/{module}?per_page={per_page}&page={page}"),
            None,
            false,
        )
        .await?;
        let records: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "data"))?
            .into_iter()
            .map(|r| as_obj_or_empty(Some(&r)))
            .collect();
        let more_records = js_truthy(prop(&data, "info").and_then(|i| prop(i, "more_records")));
        Ok(json!({ "records": records, "moreRecords": more_records }))
    })
}

fn run_search_records<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let module = path_seg_js(VENDOR, "module", req_str_input(ctx, "module"))?;
        let criteria = encode_uri_component(req_str_input(ctx, "criteria"));
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let data = zcrm_req(
            ctx,
            "GET",
            &format!("/{module}/search?criteria={criteria}&per_page=200&page={page}"),
            None,
            false,
        )
        .await?;
        let records: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "data"))?
            .into_iter()
            .map(|r| as_obj_or_empty(Some(&r)))
            .collect();
        let more_records = js_truthy(prop(&data, "info").and_then(|i| prop(i, "more_records")));
        Ok(json!({ "records": records, "moreRecords": more_records }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("zoho-crm.zoho_crm_api_request", 1, run_api_request),
        action_entry("zoho-crm.zoho_crm_create_record", 2, RepeatSafety::Unsafe, run_create_record),
        action_entry("zoho-crm.zoho_crm_get_record", 1, RepeatSafety::ReadOnly, run_get_record),
        action_entry("zoho-crm.zoho_crm_list_records", 2, RepeatSafety::ReadOnly, run_list_records),
        action_entry("zoho-crm.zoho_crm_search_records", 2, RepeatSafety::ReadOnly, run_search_records),
    ]
}
