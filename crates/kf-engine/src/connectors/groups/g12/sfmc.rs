//! Salesforce Marketing Cloud (SFMC) connector (G12, 5 steps).
//! Port of `runner/src/connectors/sfmc/*`.

use serde_json::{json, Value};

use super::common::{build_qs, numeric_retry_after_ms, redact_auth_tokens};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, list_in, opt_i64_input, path_seg, req_str_input,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::fetch_url;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough_dynamic};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "sfmc";
const NAME: &str = "Salesforce Marketing Cloud";
const TIMEOUT_MS: u64 = 30_000;

fn sfmc_base(raw: &str) -> String {
    raw.trim_end_matches('/').to_string()
}

fn extract_msg(body: Option<&Value>) -> Option<String> {
    let b = body.filter(|v| v.is_object())?;
    for k in ["message", "error_description", "error"] {
        if let Some(s) = prop(b, k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
            return Some(redact_auth_tokens(s));
        }
    }
    None
}

fn wrap_error(status: u16, body: Option<&Value>, retry_after: Option<&str>) -> ConnectorError {
    let extracted = extract_msg(body);
    let (code, msg, retryable, ra) = match status {
        401 | 403 => {
            let m = extracted.unwrap_or_else(|| "SFMC authentication failed".to_string());
            (
                "CONNECTOR_AUTH_FAILED",
                format!("SFMC access denied (HTTP {status}) — the credentials may be invalid or lack required scope. {m}").trim().to_string(),
                false,
                None,
            )
        }
        429 => (
            "CONNECTOR_RATE_LIMITED",
            extracted.unwrap_or_else(|| "SFMC rate limit exceeded".to_string()),
            true,
            numeric_retry_after_ms(retry_after),
        ),
        500..=599 => (
            "CONNECTOR_NETWORK_ERROR",
            extracted.unwrap_or_else(|| "SFMC server error".to_string()),
            true,
            None,
        ),
        _ => (
            "CONNECTOR_API_ERROR",
            extracted.unwrap_or_else(|| format!("SFMC request failed (HTTP {status})")),
            false,
            None,
        ),
    };
    let mut err = ConnectorError::plain(code, VENDOR, msg);
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = ra;
    err
}

async fn sfmc_req(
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
        let conn = auth_conn(VENDOR, ctx, &["SFMC_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = sfmc_base(cred_str(conn, "restInstanceUrl"));
        run_passthrough_dynamic(
            ctx,
            VENDOR,
            "Salesforce Marketing Cloud API Request",
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            vec![],
        )
        .await
    })
}

fn list_data_extensions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SFMC_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = sfmc_base(cred_str(conn, "restInstanceUrl"));
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(50);
        let p_s = page.to_string();
        let ps_s = page_size.to_string();
        let qs = build_qs(&[("$page", &p_s), ("$pageSize", &ps_s)]);
        let resp = sfmc_req(
            ctx,
            &base,
            token,
            "GET",
            &format!("/asset/v1/content/dataextensions?{qs}"),
            None,
        )
        .await?;
        let des = list_in(VENDOR, NAME, prop(&resp, "items"))?;
        let count = prop(&resp, "count")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(des.len()));
        let out_page = prop(&resp, "page")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(page));
        let out_ps = prop(&resp, "pageSize")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(page_size));
        Ok(json!({
            "dataExtensions": des,
            "count": count,
            "page": out_page,
            "pageSize": out_ps,
        }))
    })
}

fn send_triggered_email<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SFMC_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = sfmc_base(cred_str(conn, "restInstanceUrl"));
        let ext_key = req_str_input(ctx, "externalKey");
        let to_addr = req_str_input(ctx, "toAddress");
        let sub_key = ctx
            .inputs
            .get("subscriberKey")
            .and_then(Value::as_str)
            .unwrap_or(to_addr);
        let attrs = ctx
            .inputs
            .get("attributes")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!({}));
        let body = json!({
            "To": {
                "Address": to_addr,
                "SubscriberKey": sub_key,
                "ContactAttributes": {
                    "SubscriberAttributes": attrs,
                }
            }
        });
        let seg = path_seg(VENDOR, "externalKey", ext_key)?;
        let resp = sfmc_req(
            ctx,
            &base,
            token,
            "POST",
            &format!("/messaging/v1/messageDefinitionSends/key:{seg}/send"),
            Some(&body),
        )
        .await?;
        let resp_code = prop(&resp, "responseCode").and_then(Value::as_str);
        let mut results: Vec<&Value> = vec![&resp];
        for r in prop(&resp, "responses").map(as_array).unwrap_or(&[]) {
            results.push(r);
        }
        let mut msg_errors: Vec<&Value> = Vec::new();
        for r in &results {
            if r.is_null() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Cannot read properties of null (reading 'messageErrors')",
                ));
            }
            for me in prop(r, "messageErrors").map(as_array).unwrap_or(&[]) {
                msg_errors.push(me);
            }
        }
        let has_errors = results
            .iter()
            .any(|r| prop(r, "hasErrors") == Some(&Value::Bool(true)));
        let bad_code = resp_code.is_some_and(|c| !matches!(c, "OK" | "Accepted" | "Queued"));
        if has_errors || !msg_errors.is_empty() || bad_code {
            let formatted: Vec<String> = msg_errors
                .iter()
                .map(|e| {
                    let c = str_val(prop(e, "messageErrorCode").or_else(|| prop(e, "errorCode")), "error");
                    let m = str_val(prop(e, "messageErrorStatus").or_else(|| prop(e, "message")), "unspecified");
                    format!("{c}: {m}")
                })
                .collect();
            let detail = if !formatted.is_empty() {
                formatted.join("; ")
            } else if let Some(rc) = resp_code {
                format!("responseCode {rc}")
            } else {
                "unspecified error".to_string()
            };
            let mut err = ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Salesforce Marketing Cloud rejected the triggered send: {detail}"),
            );
            err.vendor_error = Some("triggered_send_rejected".to_string());
            return Err(err);
        }
        let has_req_id = prop(&resp, "requestId").is_some_and(|v| !v.is_null() && v != &json!(""));
        let has_responses = !prop(&resp, "responses").map(as_array).unwrap_or(&[]).is_empty();
        let has_status = prop(&resp, "status").is_some_and(|v| !v.is_null() && v != &json!(""));
        if !has_req_id && !has_responses && !has_status && resp_code.is_none() {
            return Err(unreadable_answer(VENDOR, NAME, true, false));
        }
        let status = prop(&resp, "status")
            .and_then(Value::as_str)
            .or(resp_code)
            .unwrap_or("OK");
        Ok(json!({
            "ok": true,
            "status": status,
            "responseBody": resp,
        }))
    })
}

fn trigger_journey<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SFMC_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = sfmc_base(cred_str(conn, "restInstanceUrl"));
        let mut body = serde_json::Map::new();
        body.insert("ContactKey".into(), json!(req_str_input(ctx, "contactKey")));
        body.insert(
            "EventDefinitionKey".into(),
            json!(req_str_input(ctx, "eventDefinitionKey")),
        );
        if let Some(d) = ctx.inputs.get("data").and_then(Value::as_object)
            && !d.is_empty()
        {
            body.insert("Data".into(), Value::Object(d.clone()));
        }
        let resp = sfmc_req(
            ctx,
            &base,
            token,
            "POST",
            "/interaction/v1/events",
            Some(&Value::Object(body)),
        )
        .await?;
        written_id(VENDOR, NAME, prop(&resp, "eventInstanceId"))?;
        Ok(json!({
            "ok": true,
            "responseBody": resp,
        }))
    })
}

fn upsert_data_extension_rows<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SFMC_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = sfmc_base(cred_str(conn, "restInstanceUrl"));
        let ext_key = req_str_input(ctx, "externalKey");
        let rows = ctx
            .inputs
            .get("rows")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let row_count = rows.len();
        let seg = path_seg(VENDOR, "externalKey", ext_key)?;
        let resp = sfmc_req(
            ctx,
            &base,
            token,
            "PUT",
            &format!("/data/v1/async/dataextensions/key:{seg}/rows"),
            Some(&json!({ "items": rows })),
        )
        .await?;
        let req_id = written_id(VENDOR, NAME, prop(&resp, "requestId"))?;
        let status = prop(&resp, "status")
            .and_then(Value::as_str)
            .unwrap_or("accepted");
        Ok(json!({
            "requestId": req_id,
            "status": status,
            "rowCount": row_count,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("sfmc.sfmc_api_request", 1, api_request),
        action_entry("sfmc.sfmc-list-data-extensions", 1, RepeatSafety::ReadOnly, list_data_extensions),
        action_entry("sfmc.sfmc-send-triggered-email", 2, RepeatSafety::Unsafe, send_triggered_email),
        action_entry("sfmc.sfmc-trigger-journey", 1, RepeatSafety::Unsafe, trigger_journey),
        action_entry("sfmc.sfmc-upsert-data-extension-rows", 3, RepeatSafety::Unsafe, upsert_data_extension_rows),
    ]
}
