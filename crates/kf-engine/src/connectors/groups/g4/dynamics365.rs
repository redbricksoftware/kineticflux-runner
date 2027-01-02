//! Group G4: Microsoft Dynamics 365 / Dataverse (5 actions, `MICROSOFT_OAUTH2`).

use std::collections::HashMap;
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, cred_str, opt_i64_input, opt_nonempty_str, path_seg, req_str_input,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g3::common::{
    dynamic_entry, g3_transport_err, resolve_g3_conn, run_dynamic_passthrough, send_g3_http,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{encode_uri_component, passthrough_repeat_safety};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "dynamics365";
const DISPLAY: &str = "Microsoft Dynamics 365";
const EXPECTED_AUTH: &[&str] = &["MICROSOFT_OAUTH2"];
const DATAVERSE_PATH_PAT: &str = r"^/[A-Za-z0-9\-_./()$'=,@]+$";

fn is_valid_dataverse_url(raw: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let Ok(u) = url::Url::parse(raw.trim()) else {
        return false;
    };
    if u.scheme() != "https" {
        return false;
    }
    let Some(host) = u.host_str() else {
        return false;
    };
    RE.get_or_init(|| Regex::new(r"^[a-z0-9_-]+(\.api)?\.crm\d*\.dynamics\.com$").unwrap())
        .is_match(host)
}

fn normalize_dataverse_url(raw: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let trimmed = raw.trim().trim_end_matches('/');
    RE.get_or_init(|| Regex::new(r"/api/data/v[0-9.]+$").unwrap())
        .replace(trimmed, "")
        .into_owned()
}

fn redact_ms(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

fn resolve_d365(ctx: &ConnectorContext<'_>) -> Result<(String, ConnectorAuth), ConnectorError> {
    let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
    let tok = cred_str(conn, "accessToken");
    if tok.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Dynamics 365 credentials missing accessToken — reconnect the Dynamics 365 connection",
        ));
    }
    let dv = cred_str(conn, "dataverseUrl");
    if dv.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Dynamics 365 credentials missing required field: dataverseUrl",
        ));
    }
    if !is_valid_dataverse_url(dv) {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "dataverseUrl must be the https URL of a Dataverse environment, such as https://yourorg.crm.dynamics.com or https://yourorg.api.crm4.dynamics.com",
        ));
    }
    let api_base = format!("{}/api/data/v9.2", normalize_dataverse_url(dv));
    Ok((api_base, ConnectorAuth::Bearer(tok.to_string())))
}

fn wrap_d365_http(
    status: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
    now_ms: i64,
) -> ConnectorError {
    let msg = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| prop(&v, "error").and_then(|e| e.get("message")).and_then(Value::as_str).map(str::to_string))
        .map(|s| redact_ms(&s))
        .unwrap_or_else(|| "Dynamics 365 request failed".to_string());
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

async fn d365_fetch(
    ctx: &ConnectorContext<'_>,
    auth: &ConnectorAuth,
    method: &str,
    url: &str,
    extra_headers: &[(&str, String)],
    body: Option<Bytes>,
    writes: bool,
) -> Result<(Value, HashMap<String, String>), ConnectorError> {
    let mut hdrs = HashMap::new();
    hdrs.insert("Accept".to_string(), "application/json".to_string());
    hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    hdrs.insert("OData-MaxVersion".to_string(), "4.0".to_string());
    hdrs.insert("OData-Version".to_string(), "4.0".to_string());
    for (k, v) in extra_headers {
        hdrs.insert((*k).to_string(), v.clone());
    }
    let reply = send_g3_http(ctx, method, url, hdrs, body, Some(auth))
        .await
        .map_err(|e| g3_transport_err(VENDOR, e, writes))?;
    if reply.status >= 400 {
        return Err(wrap_d365_http(reply.status, &reply.headers, &reply.body, ctx.now_ms()));
    }
    if reply.status == 204 || reply.body.is_empty() {
        if writes {
            return Ok((Value::Null, reply.headers));
        }
        return Err(unreadable_answer(VENDOR, DISPLAY, false, reply.status != 204));
    }
    let val = serde_json::from_slice::<Value>(&reply.body)
        .map_err(|_| unreadable_answer(VENDOR, DISPLAY, writes, false))?;
    Ok((val, reply.headers))
}

fn next_cursor_from_link(data: &Value) -> String {
    let Some(link) = data.get("@odata.nextLink").and_then(Value::as_str) else {
        return String::new();
    };
    link.split_once('?').map(|(_, q)| q.to_string()).unwrap_or_default()
}

fn build_odata_query(ctx: &ConnectorContext<'_>) -> String {
    if let Some(cur) = opt_nonempty_str(ctx, "cursor") {
        return format!("?{cur}");
    }
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    let mut has = false;
    if let Some(f) = opt_nonempty_str(ctx, "filter") {
        ser.append_pair("$filter", f);
        has = true;
    }
    if let Some(s) = opt_nonempty_str(ctx, "select") {
        ser.append_pair("$select", s);
        has = true;
    }
    if has {
        format!("?{}", ser.finish())
    } else {
        String::new()
    }
}

fn extract_entity_id(hdrs: &HashMap<String, String>) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let v = hdrs.get("odata-entityid")?;
    let caps = RE.get_or_init(|| Regex::new(r"(?i)accounts\(([^()]+)\)").unwrap()).captures(v)?;
    caps.get(1).map(|m| m.as_str().to_string()).filter(|s| !s.is_empty())
}

fn run_create_account<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (api_base, auth) = resolve_d365(ctx)?;
        let fields = ctx.inputs.get("fields").cloned().unwrap_or_else(|| json!({}));
        let (data, hdrs) = d365_fetch(
            ctx,
            &auth,
            "POST",
            &format!("{api_base}/accounts"),
            &[("Prefer", "return=representation".to_string())],
            Some(Bytes::from(serde_json::to_vec(&fields).unwrap())),
            true,
        )
        .await?;
        let accountid = if data.is_null() {
            extract_entity_id(&hdrs)
                .ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, true, false))?
                .into()
        } else {
            written_id(VENDOR, DISPLAY, prop(&data, "accountid"))?
        };
        Ok(json!({ "accountid": accountid }))
    })
}

fn run_get_account<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (api_base, auth) = resolve_d365(ctx)?;
        let aid = path_seg(VENDOR, "accountId", req_str_input(ctx, "accountId"))?;
        let qs = crate::connectors::groups::g2::common::opt_truthy_str(ctx, "select")
            .map(|s| format!("?$select={}", encode_uri_component(s)))
            .unwrap_or_default();
        let (data, _) = d365_fetch(
            ctx,
            &auth,
            "GET",
            &format!("{api_base}/accounts({aid}){qs}"),
            &[],
            None,
            false,
        )
        .await?;
        if data.is_null() {
            return Err(unreadable_answer(VENDOR, DISPLAY, false, false));
        }
        if data.get("accountid").and_then(Value::as_str).unwrap_or("").is_empty() {
            return Err(unreadable_answer(VENDOR, DISPLAY, false, false));
        }
        Ok(json!({ "account": data }))
    })
}

fn run_list_table<'a>(ctx: &'a ConnectorContext<'a>, table: &'static str, out_key: &'static str) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (api_base, auth) = resolve_d365(ctx)?;
        let qs = build_odata_query(ctx);
        let extra = opt_i64_input(ctx, "top")
            .map(|t| vec![("Prefer", format!("odata.maxpagesize={t}"))])
            .unwrap_or_default();
        let (data, _) = d365_fetch(
            ctx,
            &auth,
            "GET",
            &format!("{api_base}/{table}{qs}"),
            &extra,
            None,
            false,
        )
        .await?;
        if data.is_null() {
            return Err(unreadable_answer(VENDOR, DISPLAY, false, false));
        }
        let rows = crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, prop(&data, "value"))?.to_vec();
        let next = next_cursor_from_link(&data);
        Ok(json!({ out_key: rows, "nextCursor": next }))
    })
}

fn run_list_accounts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    run_list_table(ctx, "accounts", "accounts")
}

fn run_list_contacts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    run_list_table(ctx, "contacts", "contacts")
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (api_base, auth) = resolve_d365(ctx)?;
        let raw_path = ctx.inputs.get("path").and_then(Value::as_str).unwrap_or("");
        let _ = crate::connectors::passthrough::validate_passthrough_path(
            raw_path,
            VENDOR,
            Some(DATAVERSE_PATH_PAT),
        )?;
        run_dynamic_passthrough(
            ctx,
            VENDOR,
            "Microsoft Dynamics 365 API Request",
            &api_base,
            &[
                ("Accept", "application/json"),
                ("OData-MaxVersion", "4.0"),
                ("OData-Version", "4.0"),
            ],
            &auth,
        )
        .await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        dynamic_entry("dynamics365.dynamics365_api_request", 1, passthrough_repeat_safety, run_api_request),
        action_entry("dynamics365.dynamics365-create-account", 1, RepeatSafety::Unsafe, run_create_account),
        action_entry("dynamics365.dynamics365-get-account", 2, RepeatSafety::ReadOnly, run_get_account),
        action_entry("dynamics365.dynamics365-list-accounts", 3, RepeatSafety::ReadOnly, run_list_accounts),
        action_entry("dynamics365.dynamics365-list-contacts", 3, RepeatSafety::ReadOnly, run_list_contacts),
    ]
}
