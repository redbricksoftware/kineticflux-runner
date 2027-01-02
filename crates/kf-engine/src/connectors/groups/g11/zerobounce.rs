//! Group G11: ZeroBounce (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g10::common::opt_clone_or_null;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::standard_g9_error;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "zerobounce";
const NAME: &str = "ZeroBounce";
const BASE: &str = "https://api.zerobounce.net/v2";

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)api_key=[^&\s]+").unwrap())
        .replace_all(s, "api_key=[REDACTED]")
        .into_owned()
}

async fn zb_get(
    ctx: &ConnectorContext<'_>,
    path: &str,
    extra_params: &[(&str, String)],
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let mut params = Vec::with_capacity(1 + extra_params.len());
    params.push(("api_key", cred_str(conn, "apiKey").to_string()));
    params.extend(extra_params.iter().cloned());
    let url = format!("{BASE}{path}?{}", build_query(&params));
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        "GET",
        &[],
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
            .and_then(|d| non_empty_str(prop(d, "error")).or_else(|| non_empty_str(prop(d, "message"))))
            .map(str::to_string)
            .unwrap_or_else(|| format!("ZeroBounce API error: HTTP {}", reply.status));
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
    let data = read_json_g8(VENDOR, NAME, false, false, &reply)?;
    if data.is_null() {
        return Err(unreadable_answer(VENDOR, NAME, false, false));
    }
    Ok(data)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            Vec::new(),
            vec![("api_key".to_string(), cred_str(conn, "apiKey").to_string())],
        )
        .await
    })
}

fn run_get_api_usage<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let result = zb_get(
            ctx,
            "/getapiusage",
            &[
                ("start_date", req_str_input(ctx, "startDate").to_string()),
                ("end_date", req_str_input(ctx, "endDate").to_string()),
            ],
        )
        .await?;
        let total_str = prop(&result, "total")
            .filter(|v| !v.is_null())
            .map(|v| match v {
                Value::String(s) => Value::String(s.clone()),
                other => Value::String(other.to_string()),
            });
        found_id(VENDOR, NAME, total_str.as_ref())?;
        Ok(json!({
            "total": opt_clone_or_null(prop(&result, "total")),
            "statusValid": opt_clone_or_null(prop(&result, "status_valid")),
            "statusInvalid": opt_clone_or_null(prop(&result, "status_invalid")),
            "statusCatchAll": opt_clone_or_null(prop(&result, "status_catch_all")),
            "statusDoNotMail": opt_clone_or_null(prop(&result, "status_do_not_mail")),
            "statusSpamtrap": opt_clone_or_null(prop(&result, "status_spamtrap")),
            "statusUnknown": opt_clone_or_null(prop(&result, "status_unknown")),
            "startDate": opt_clone_or_null(prop(&result, "start_date")),
            "endDate": opt_clone_or_null(prop(&result, "end_date")),
        }))
    })
}

fn run_get_credits<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let result = zb_get(ctx, "/getcredits", &[]).await?;
        let credits_str = prop(&result, "Credits")
            .filter(|v| !v.is_null())
            .map(|v| match v {
                Value::String(s) => Value::String(s.clone()),
                other => Value::String(other.to_string()),
            });
        found_id(VENDOR, NAME, credits_str.as_ref())?;
        let credits_num = match prop(&result, "Credits") {
            Some(Value::Number(n)) => n.as_f64().filter(|f| f.is_finite()),
            Some(Value::Bool(b)) => Some(if *b { 1.0 } else { 0.0 }),
            Some(Value::String(s)) => {
                let t = crate::input_schema::js_trim(s);
                if t.is_empty() {
                    Some(0.0)
                } else {
                    t.parse::<f64>().ok().filter(|f| f.is_finite())
                }
            }
            Some(Value::Null) | None => Some(0.0),
            _ => None,
        };
        let Some(credits_val) = credits_num else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        Ok(json!({ "credits": f64_to_json(credits_val) }))
    })
}

fn run_validate_email<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let result = zb_get(
            ctx,
            "/validate",
            &[("email", req_str_input(ctx, "email").to_string())],
        )
        .await?;
        found_id(VENDOR, NAME, prop(&result, "status"))?;
        Ok(json!({
            "status": opt_clone_or_null(prop(&result, "status")),
            "subStatus": opt_clone_or_null(prop(&result, "sub_status")),
            "freeEmail": opt_clone_or_null(prop(&result, "free_email")),
            "account": opt_clone_or_null(prop(&result, "account")),
            "domain": opt_clone_or_null(prop(&result, "domain")),
            "didYouMean": opt_clone_or_null(prop(&result, "did_you_mean")),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("zerobounce.zerobounce_api_request", 1, run_api_request),
        action_entry("zerobounce.zerobounce_get_api_usage", 1, RepeatSafety::ReadOnly, run_get_api_usage),
        action_entry("zerobounce.zerobounce_get_credits", 1, RepeatSafety::ReadOnly, run_get_credits),
        action_entry("zerobounce.zerobounce_validate_email", 1, RepeatSafety::ReadOnly, run_validate_email),
    ]
}
