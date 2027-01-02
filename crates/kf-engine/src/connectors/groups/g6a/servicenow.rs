//! ServiceNow native G6a actions:
//! - `servicenow.servicenow_create_incident@1`
//! - `servicenow.servicenow_update_incident@3`

use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::blank_text::blank_to_undefined;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::{
    basic_auth, fetch_url, http_status_error, redact_basic_bearer, redact_json_field,
    require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{message_text, CheckedHost, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "servicenow";
const TIMEOUT_MS: u64 = 30_000;

fn redact_sn(s: &str) -> String {
    let s = redact_basic_bearer(s);
    redact_json_field(&s, "password")
}

fn sn_status_error(
    status: u16,
    json_body: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
) -> ConnectorError {
    let msg = json_body
        .and_then(|j| {
            prop(j, "message")
                .or_else(|| prop(j, "error").and_then(|e| prop(e, "message")))
                .map(message_text)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("ServiceNow API error: {status}"));
    let redacted = redact_sn(&msg);
    let vendor_str = json_body
        .map(|j| redact_sn(&j.to_string()))
        .unwrap_or_default();
    if status == 403
        && format!("{redacted} {vendor_str}")
            .to_ascii_lowercase()
            .contains("data policy exception")
    {
        return ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, redacted);
    }
    // Note: Node `wrapServicenowError` delegates 5xx to `failureCode(e)`, returning
    // CONNECTOR_NETWORK_ERROR with retryable: true even on create_incident.
    http_status_error(VENDOR, status, redacted, headers, now_ms, None)
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let instance = cred_str(conn, "instance");
        let username = cred_str(conn, "username");
        let password = cred_str(conn, "password");
        let host = CheckedHost::from_subdomain(VENDOR, instance, ".service-now.com")?;
        let basic = format!(
            "Basic {}",
            B64_STD.encode(format!("{username}:{password}").as_bytes())
        );
        run_dynamic_passthrough(
            VENDOR,
            "ServiceNow API Request",
            host.as_str(),
            vec![("Authorization".to_string(), basic)],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn get_incident<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let instance = cred_str(conn, "instance");
        let username = cred_str(conn, "username");
        let password = cred_str(conn, "password");
        let host = CheckedHost::from_subdomain(VENDOR, instance, ".service-now.com")?;
        let sys_id_in = req_str_input(ctx, "sysId");
        let sid_seg = path_seg(VENDOR, "sysId", sys_id_in)?;

        let url = format!("{}/api/now/table/incident/{sid_seg}", host.as_str());
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(username, password)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(sn_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let raw = require_json_reply(VENDOR, "ServiceNow", false, true, &reply)?;
        let data = prop(&raw, "result").unwrap_or(&raw);
        let mut sys_id = str_val(prop(data, "sys_id"), "");
        let number = str_val(prop(data, "number"), "");
        let short_description = str_val(prop(data, "short_description"), "");
        let description = str_val(prop(data, "description"), "");
        let state = str_val(prop(data, "state"), "");
        let urgency = str_val(prop(data, "urgency"), "");
        let impact = str_val(prop(data, "impact"), "");
        let created_on = str_val(prop(data, "sys_created_on"), "");
        let updated_on = str_val(prop(data, "sys_updated_on"), "");
        let any_field = [
            &sys_id,
            &number,
            &short_description,
            &description,
            &state,
            &urgency,
            &impact,
            &created_on,
            &updated_on,
        ]
        .iter()
        .any(|s| !s.is_empty());
        if any_field && sys_id.is_empty() {
            sys_id = sys_id_in.to_string();
        }
        let sys_id_val = found_id(VENDOR, "ServiceNow", Some(&Value::String(sys_id)))?;
        Ok(json!({
            "sysId": sys_id_val,
            "number": number,
            "shortDescription": short_description,
            "description": description,
            "state": state,
            "urgency": urgency,
            "impact": impact,
            "createdOn": created_on,
            "updatedOn": updated_on,
        }))
    })
}

fn list_incidents<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let instance = cred_str(conn, "instance");
        let username = cred_str(conn, "username");
        let password = cred_str(conn, "password");
        let host = CheckedHost::from_subdomain(VENDOR, instance, ".service-now.com")?;

        let limit = opt_i64_input(ctx, "limit").unwrap_or(30);
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0);
        let mut pairs = vec![
            ("sysparm_limit", limit.to_string()),
            ("sysparm_offset", offset.to_string()),
        ];
        if let Some(q) = opt_str_input(ctx, "query").filter(|s| !s.is_empty()) {
            pairs.push(("sysparm_query", q.to_string()));
        }
        let qs = build_query(&pairs);
        let url = format!("{}/api/now/table/incident?{qs}", host.as_str());
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(username, password)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(sn_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let raw = require_json_reply(VENDOR, "ServiceNow", false, true, &reply)?;
        let incidents: Vec<Value> = list_in(VENDOR, "ServiceNow", prop(&raw, "result"))?
            .iter()
            .map(|t| {
                json!({
                    "sysId": str_val(prop(t, "sys_id"), ""),
                    "number": str_val(prop(t, "number"), ""),
                    "shortDescription": str_val(prop(t, "short_description"), ""),
                    "state": str_val(prop(t, "state"), ""),
                    "createdOn": str_val(prop(t, "sys_created_on"), ""),
                })
            })
            .collect();
        let count = incidents.len();
        Ok(json!({
            "incidents": incidents,
            "count": count,
        }))
    })
}

fn create_incident<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let instance = cred_str(conn, "instance");
        let username = cred_str(conn, "username");
        let password = cred_str(conn, "password");
        let host = CheckedHost::from_subdomain(VENDOR, instance, ".service-now.com")?;

        let mut body = Map::new();
        body.insert(
            "short_description".to_string(),
            Value::String(req_str_input(ctx, "shortDescription").to_string()),
        );
        for (input_k, api_k) in [
            ("description", "description"),
            ("urgency", "urgency"),
            ("impact", "impact"),
            ("category", "category"),
            ("assignedTo", "assigned_to"),
        ] {
            if let Some(v) = opt_str_input(ctx, input_k) {
                body.insert(api_k.to_string(), Value::String(v.to_string()));
            }
        }

        let url = format!("{}/api/now/table/incident", host.as_str());
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[basic_auth(username, password)],
            &[],
            Some(&Value::Object(body)),
            None,
            TIMEOUT_MS,
            true,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(sn_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let raw = require_json_reply(VENDOR, "ServiceNow", true, true, &reply)?;
        let data = prop(&raw, "result").unwrap_or(&raw);
        let mut sys_id = str_val(prop(data, "sys_id"), "");
        if sys_id.is_empty()
            && let Some(loc) = reply.headers.get("location")
        {
            static LOC_RE: OnceLock<Regex> = OnceLock::new();
            if let Some(cap) = LOC_RE
                .get_or_init(|| Regex::new(r"(?i)/incident/([0-9a-f]{32})$").unwrap())
                .captures(loc)
            {
                sys_id = cap[1].to_string();
            }
        }
        let sys_id_val = written_id(VENDOR, "ServiceNow", Some(&Value::String(sys_id.clone())))?;
        Ok(json!({
            "sysId": sys_id_val,
            "number": str_val(prop(data, "number"), ""),
            "shortDescription": str_val(prop(data, "short_description"), ""),
            "state": str_val(prop(data, "state"), ""),
            "createdOn": str_val(prop(data, "sys_created_on"), ""),
        }))
    })
}

fn update_incident<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let instance = cred_str(conn, "instance");
        let username = cred_str(conn, "username");
        let password = cred_str(conn, "password");
        let host = CheckedHost::from_subdomain(VENDOR, instance, ".service-now.com")?;

        let cleaned = blank_to_undefined(
            ctx.inputs,
            &[
                "shortDescription",
                "description",
                "urgency",
                "impact",
                "state",
                "assignedTo",
                "closeCode",
                "closeNotes",
            ],
        );
        let sys_id_in = req_str_input(ctx, "sysId");
        let sid_seg = path_seg(VENDOR, "sysId", sys_id_in)?;

        let mut body = Map::new();
        for (input_k, api_k) in [
            ("shortDescription", "short_description"),
            ("description", "description"),
            ("urgency", "urgency"),
            ("impact", "impact"),
            ("state", "state"),
            ("assignedTo", "assigned_to"),
            ("closeCode", "close_code"),
            ("closeNotes", "close_notes"),
        ] {
            if let Some(v) = cleaned.get(input_k).and_then(Value::as_str) {
                body.insert(api_k.to_string(), Value::String(v.to_string()));
            }
        }

        let url = format!("{}/api/now/table/incident/{sid_seg}", host.as_str());
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "PATCH",
            &[basic_auth(username, password)],
            &[],
            Some(&Value::Object(body)),
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(sn_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let raw = require_json_reply(VENDOR, "ServiceNow", true, true, &reply)?;
        let data = prop(&raw, "result").unwrap_or(&raw);
        let mut sys_id = str_val(prop(data, "sys_id"), "");
        let number = str_val(prop(data, "number"), "");
        let short_description = str_val(prop(data, "short_description"), "");
        let description = str_val(prop(data, "description"), "");
        let state = str_val(prop(data, "state"), "");
        let urgency = str_val(prop(data, "urgency"), "");
        let impact = str_val(prop(data, "impact"), "");
        let created_on = str_val(prop(data, "sys_created_on"), "");
        let updated_on = str_val(prop(data, "sys_updated_on"), "");
        let any_field = [
            &sys_id,
            &number,
            &short_description,
            &description,
            &state,
            &urgency,
            &impact,
            &created_on,
            &updated_on,
        ]
        .iter()
        .any(|s| !s.is_empty());
        if any_field && sys_id.is_empty() {
            sys_id = sys_id_in.to_string();
        }
        let sys_id_val = written_id(VENDOR, "ServiceNow", Some(&Value::String(sys_id)))?;
        Ok(json!({
            "sysId": sys_id_val,
            "number": number,
            "shortDescription": short_description,
            "description": description,
            "state": state,
            "urgency": urgency,
            "impact": impact,
            "createdOn": created_on,
            "updatedOn": updated_on,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("servicenow.servicenow_api_request", 1, api_request),
        action_entry(
            "servicenow.servicenow_create_incident",
            1,
            RepeatSafety::Unsafe,
            create_incident,
        ),
        action_entry(
            "servicenow.servicenow_get_incident",
            1,
            RepeatSafety::ReadOnly,
            get_incident,
        ),
        action_entry(
            "servicenow.servicenow_list_incidents",
            1,
            RepeatSafety::ReadOnly,
            list_incidents,
        ),
        action_entry(
            "servicenow.servicenow_update_incident",
            3,
            RepeatSafety::Idempotent,
            update_incident,
        ),
    ]
}
