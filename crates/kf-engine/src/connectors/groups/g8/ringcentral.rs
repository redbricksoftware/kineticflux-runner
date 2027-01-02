//! Group G8: RingCentral (5 actions).
//! - `ringcentral.ringcentral-get-extension@1`
//! - `ringcentral.ringcentral-list-call-log@2`
//! - `ringcentral.ringcentral-list-messages@2`
//! - `ringcentral.ringcentral-send-sms@1`
//! - `ringcentral.ringcentral_api_request@1`

use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_nonempty_str, opt_str_input, path_seg, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::redact_basic_bearer;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, js_str, make_err, non_empty_str, read_json_g8,
    retry_after_num_only, status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "ringcentral";
const NAME: &str = "RingCentral";

fn rc_base_url(environment: &str) -> &'static str {
    if environment == "sandbox" {
        "https://platform.devtest.ringcentral.com"
    } else {
        "https://platform.ringcentral.com"
    }
}

fn wrap_rc_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    retryable_ov: Option<bool>,
) -> ConnectorError {
    let raw_msg = data
        .and_then(|d| non_empty_str(prop(d, "error_description")).or_else(|| non_empty_str(prop(d, "message"))))
        .unwrap_or("RingCentral request failed");
    let msg = redact_basic_bearer(raw_msg);
    match status {
        401 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "RingCentral authentication failed — the access token may be expired. Reconnect via the OAuth flow. {msg}"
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
                "RingCentral access denied — the connection may lack required scopes. {msg}"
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
            format!("RingCentral resource not found. {msg}")
                .trim()
                .to_string(),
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

async fn rc_fetch(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["RINGCENTRAL_OAUTH2"])?;
    let base = rc_base_url(cred_str(conn, "environment"));
    let tok = cred_str(conn, "accessToken").to_string();
    let trimmed_path = path.strip_prefix('/').unwrap_or(path);
    let url = format!("{base}/{trimmed_path}");
    let auth = [ConnectorAuth::Bearer(tok)];
    let writes = method != "GET";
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
        return Err(wrap_rc_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            retryable_ov,
        ));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_get_extension<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = opt_str_input(ctx, "extensionId")
            .map(js_trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("~");
        let seg = path_seg(VENDOR, "id", id)?;
        let ext = rc_fetch(ctx, "GET", &format!("/restapi/v1.0/account/~/extension/{seg}"), None, None).await?;
        found_id(VENDOR, NAME, prop(&ext, "id"))?;
        Ok(json!({ "extension": ext }))
    })
}

fn run_list_call_log<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(100);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let mut pairs = vec![("perPage", per_page.to_string())];
        if page > 1 {
            pairs.push(("page", page.to_string()));
        }
        if let Some(df) = opt_nonempty_str(ctx, "dateFrom") {
            pairs.push(("dateFrom", js_trim(df).to_string()));
        }
        if let Some(dt) = opt_nonempty_str(ctx, "dateTo") {
            pairs.push(("dateTo", js_trim(dt).to_string()));
        }
        let path = format!(
            "/restapi/v1.0/account/~/extension/~/call-log?{}",
            build_query(&pairs)
        );
        let result = rc_fetch(ctx, "GET", &path, None, None).await?;
        if result.is_null() {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        }
        let records = list_in(VENDOR, NAME, prop(&result, "records"))?.to_vec();
        let total = prop(&result, "paging")
            .filter(|v| v.is_object())
            .and_then(|p| prop(p, "totalElements"))
            .filter(|v| v.is_number())
            .cloned();
        let mut out = Map::new();
        out.insert("records".to_string(), Value::Array(records));
        if let Some(t) = total {
            out.insert("totalCount".to_string(), t);
        }
        Ok(Value::Object(out))
    })
}

fn run_list_messages<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(100);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let mut pairs = vec![("perPage", per_page.to_string())];
        if page > 1 {
            pairs.push(("page", page.to_string()));
        }
        if let Some(df) = opt_nonempty_str(ctx, "dateFrom") {
            pairs.push(("dateFrom", js_trim(df).to_string()));
        }
        if let Some(dt) = opt_nonempty_str(ctx, "dateTo") {
            pairs.push(("dateTo", js_trim(dt).to_string()));
        }
        if let Some(mt) = opt_str_input(ctx, "messageType")
            .filter(|s| !s.is_empty() && *s != "All")
        {
            pairs.push(("messageType", mt.to_string()));
        }
        let path = format!(
            "/restapi/v1.0/account/~/extension/~/message-store?{}",
            build_query(&pairs)
        );
        let result = rc_fetch(ctx, "GET", &path, None, None).await?;
        if result.is_null() {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        }
        let records = list_in(VENDOR, NAME, prop(&result, "records"))?.to_vec();
        let total = prop(&result, "paging")
            .filter(|v| v.is_object())
            .and_then(|p| prop(p, "totalElements"))
            .filter(|v| v.is_number())
            .cloned();
        let mut out = Map::new();
        out.insert("records".to_string(), Value::Array(records));
        if let Some(t) = total {
            out.insert("totalCount".to_string(), t);
        }
        Ok(Value::Object(out))
    })
}

fn run_send_sms<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let body = json!({
            "from": { "phoneNumber": req_str_input(ctx, "fromPhoneNumber") },
            "to": [{ "phoneNumber": req_str_input(ctx, "toPhoneNumber") }],
            "text": req_str_input(ctx, "text"),
        });
        let result = rc_fetch(
            ctx,
            "POST",
            "/restapi/v1.0/account/~/extension/~/sms",
            Some(&body),
            Some(false),
        )
        .await?;
        let msg_id = written_id(VENDOR, NAME, Some(&Value::String(js_str(prop(&result, "id")))))?;
        let status = js_str(prop(&result, "messageStatus"));
        Ok(json!({
            "messageId": msg_id,
            "status": status,
            "message": result,
        }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["RINGCENTRAL_OAUTH2"])?;
        let base = rc_base_url(cred_str(conn, "environment"));
        let tok = cred_str(conn, "accessToken").to_string();
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            base,
            &[("Accept", "application/json")],
            Some(r"^/[A-Za-z0-9\-_.~/]+$"),
            vec![("Authorization".to_string(), format!("Bearer {tok}"))],
            Vec::new(),
        )
        .await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry(
            "ringcentral.ringcentral-get-extension",
            1,
            RepeatSafety::ReadOnly,
            run_get_extension,
        ),
        action_entry(
            "ringcentral.ringcentral-list-call-log",
            2,
            RepeatSafety::ReadOnly,
            run_list_call_log,
        ),
        action_entry(
            "ringcentral.ringcentral-list-messages",
            2,
            RepeatSafety::ReadOnly,
            run_list_messages,
        ),
        action_entry(
            "ringcentral.ringcentral-send-sms",
            1,
            RepeatSafety::Unsafe,
            run_send_sms,
        ),
        passthrough_entry("ringcentral.ringcentral_api_request", 1, run_api_request),
    ]
}
