//! Group G9: Twilio (4 actions, authType `TWILIO`).

use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, opt_i64_input, path_seg, req_str_input,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, js_str, make_err, non_empty_str, read_json_g8, status_failure_code,
    DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    basic_auth, basic_auth_header, retry_after_header_or_date,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::{num_val, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "twilio";
const NAME: &str = "Twilio";

fn redact(s: &str) -> String {
    static RE_TOK: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_TOK
        .get_or_init(|| Regex::new(r"\b[a-f0-9]{32}\b").unwrap())
        .replace_all(s, "[redacted-twilio-token]");
    RE_AUTH
        .get_or_init(|| Regex::new(r"(?i)authorization:\s*basic\s+[^\s,]+").unwrap())
        .replace_all(&s1, "authorization: basic [redacted]")
        .into_owned()
}

fn validate_account_sid(sid: &str) -> Result<(), ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if !RE
        .get_or_init(|| Regex::new(r"^AC[0-9a-fA-F]{32}$").unwrap())
        .is_match(sid)
    {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                r#"Invalid Twilio accountSid {}. Must be "AC" followed by 32 hex characters."#,
                serde_json::to_string(sid).unwrap_or_else(|_| format!("{sid:?}"))
            ),
        ));
    }
    Ok(())
}

async fn twilio_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    form_body: Option<String>,
    writes: bool,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["TWILIO"])?;
    let sid = cred_str(conn, "accountSid");
    let seg = path_seg(VENDOR, "accountSid", sid)?;
    let url = format!("https://api.twilio.com/2010-04-01/Accounts/{seg}{path}");
    let auth = [basic_auth(sid, cred_str(conn, "authToken"))];
    let (extra_hdrs, raw_body) = match form_body {
        Some(fb) => (
            vec![("content-type", "application/x-www-form-urlencoded")],
            Some(Bytes::from(fb)),
        ),
        None => (Vec::new(), None),
    };
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &extra_hdrs,
        Some("application/json"),
        None,
        raw_body,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await
    .map_err(|mut e| {
        if let Some(r) = retryable_ov {
            e.retryable = r;
        }
        e.message = redact(&e.message);
        e
    })?;
    if reply.status >= 400 {
        let raw_msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("HTTP {}", reply.status));
        let msg = redact(&raw_msg);
        return Err(match reply.status {
            401 => make_err("CONNECTOR_AUTH_FAILED", VENDOR, msg, Some(401), false, None),
            404 => make_err(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Not found: {msg}"),
                Some(404),
                false,
                None,
            ),
            429 => {
                let ra = retry_after_header_or_date(
                    reply.headers.get("retry-after").map(String::as_str),
                    ctx.now_ms(),
                );
                make_err("CONNECTOR_RATE_LIMITED", VENDOR, msg, Some(429), true, ra)
            }
            s if s >= 500 => make_err(
                "CONNECTOR_NETWORK_ERROR",
                VENDOR,
                msg,
                Some(s),
                retryable_ov.unwrap_or(true),
                None,
            ),
            s => {
                let (code, def_r) = status_failure_code(s);
                make_err(code, VENDOR, msg, Some(s), retryable_ov.unwrap_or(def_r), None)
            }
        });
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn normalize_message(msg: &Value) -> Value {
    let opt_str = |k: &str| match prop(msg, k) {
        None | Some(Value::Null) => Value::Null,
        Some(v) => Value::String(js_str(Some(v))),
    };
    let error_code = match prop(msg, "error_code") {
        None | Some(Value::Null) => Value::Null,
        Some(v) => crate::connectors::groups::g6a::common::f64_to_json(num_val(Some(v), 0.0)),
    };
    json!({
        "sid": js_str(prop(msg, "sid")),
        "status": js_str(prop(msg, "status")),
        "dateCreated": js_str(prop(msg, "date_created")),
        "dateSent": opt_str("date_sent"),
        "from": js_str(prop(msg, "from")),
        "to": js_str(prop(msg, "to")),
        "body": js_str(prop(msg, "body")),
        "direction": js_str(prop(msg, "direction")),
        "errorCode": error_code,
        "errorMessage": opt_str("error_message"),
        "price": opt_str("price"),
        "priceUnit": js_str(prop(msg, "price_unit")),
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["TWILIO"])?;
        let sid = cred_str(conn, "accountSid");
        validate_account_sid(sid)?;
        let base = format!("https://api.twilio.com/2010-04-01/Accounts/{sid}");
        let hdr = basic_auth_header(sid, cred_str(conn, "authToken"));
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[
                ("Accept", "application/json"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_send_sms<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let fb = build_query(&[
            ("To", req_str_input(ctx, "to").to_string()),
            ("From", req_str_input(ctx, "from").to_string()),
            ("Body", req_str_input(ctx, "body").to_string()),
        ]);
        let msg = twilio_req(ctx, "POST", "/Messages.json", Some(fb), true, Some(false)).await?;
        let sid_str = js_str(prop(&msg, "sid"));
        let sid = written_id(VENDOR, NAME, Some(&Value::String(sid_str)))?;
        Ok(json!({
            "messageSid": sid,
            "status": js_str(prop(&msg, "status")),
            "dateCreated": js_str(prop(&msg, "date_created")),
        }))
    })
}

fn run_get_message<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mid = path_seg(VENDOR, "messageSid", req_str_input(ctx, "messageSid"))?;
        let msg = twilio_req(ctx, "GET", &format!("/Messages/{mid}.json"), None, false, None).await?;
        let sid_truthy = match prop(&msg, "sid") {
            None | Some(Value::Null) | Some(Value::Bool(false)) => false,
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
            Some(_) => true,
        };
        if !sid_truthy {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        }
        Ok(normalize_message(&msg))
    })
}

fn run_list_messages<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(20);
        let data = twilio_req(
            ctx,
            "GET",
            &format!("/Messages.json?PageSize={limit}"),
            None,
            false,
            None,
        )
        .await?;
        let Some(raw) = prop(&data, "messages").and_then(Value::as_array) else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        let messages: Vec<Value> = raw.iter().map(normalize_message).collect();
        let count = messages.len();
        Ok(json!({ "messages": messages, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("twilio.twilio_api_request", 2, run_api_request),
        action_entry("twilio.twilio_send_sms", 1, RepeatSafety::Unsafe, run_send_sms),
        action_entry("twilio.twilio_get_message", 1, RepeatSafety::ReadOnly, run_get_message),
        action_entry("twilio.twilio_list_messages", 1, RepeatSafety::ReadOnly, run_list_messages),
    ]
}
