//! Group G9: ChartMogul (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_str_input, opt_truthy_str, path_seg, req_str_input,
};
use crate::connectors::groups::g6a::common::js_as_record;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, js_str, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    basic_auth, basic_auth_header, new_cursor, opt_js_num_or_null, standard_g9_error,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "chartmogul";
const NAME: &str = "ChartMogul";
const BASE: &str = "https://api.chartmogul.com/v1";

fn redact(s: &str) -> String {
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_AUTH
        .get_or_init(|| Regex::new(r"(?i)Authorization:\s*Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Authorization: Basic [REDACTED]");
    RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]{20,}").unwrap())
        .replace_all(&s1, "Basic [REDACTED]")
        .into_owned()
}

async fn cmog_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [basic_auth(cred_str(conn, "apiKey"), "")];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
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
            .and_then(|d| non_empty_str(prop(d, "error")).or_else(|| non_empty_str(prop(d, "message"))))
            .map(str::to_string)
            .unwrap_or_else(|| format!("ChartMogul API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            true,
            true,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, false, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let hdr = basic_auth_header(cred_str(conn, "apiKey"), "");
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_list_customers<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let asked = opt_str_input(ctx, "cursor");
        let mut pairs = Vec::new();
        if let Some(c) = asked.filter(|s| !s.is_empty()) {
            pairs.push(("cursor", c.to_string()));
        }
        if let Some(pp) = opt_i64_input(ctx, "per_page") {
            pairs.push(("per_page", pp.to_string()));
        }
        let path = if pairs.is_empty() {
            "/customers".to_string()
        } else {
            format!("/customers?{}", build_query(&pairs))
        };
        let data = cmog_get(ctx, &path).await?;
        let entries: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "entries"))?
            .iter()
            .map(js_as_record)
            .collect();
        let has_more = prop(&data, "has_more").and_then(Value::as_bool).unwrap_or(false);
        let cur_s = js_str(prop(&data, "cursor"));
        let cursor = if has_more {
            new_cursor(VENDOR, (!cur_s.is_empty()).then_some(cur_s.as_str()), asked)?
                .map(Value::String)
                .unwrap_or(Value::Null)
        } else if cur_s.is_empty() {
            Value::Null
        } else {
            Value::String(cur_s)
        };
        Ok(json!({ "customers": entries, "cursor": cursor, "hasMore": has_more }))
    })
}

fn run_get_customer<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let seg = path_seg(VENDOR, "customerUuid", req_str_input(ctx, "customerUuid"))?;
        let c = cmog_get(ctx, &format!("/customers/{seg}")).await?;
        found_id(VENDOR, NAME, prop(&c, "uuid"))?;
        Ok(json!({
            "uuid": prop(&c, "uuid").cloned().unwrap_or(Value::Null),
            "name": prop(&c, "name").cloned().unwrap_or(Value::Null),
            "email": prop(&c, "email").cloned().unwrap_or(Value::Null),
            "status": prop(&c, "status").cloned().unwrap_or(Value::Null),
            "company": prop(&c, "company").cloned().unwrap_or(Value::Null),
            "city": prop(&c, "city").cloned().unwrap_or(Value::Null),
            "country": prop(&c, "country").cloned().unwrap_or(Value::Null),
            "mrr": opt_js_num_or_null(prop(&c, "mrr")),
            "arr": opt_js_num_or_null(prop(&c, "arr")),
            "currency": prop(&c, "currency").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_list_mrr<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut pairs = vec![
            ("start-date", req_str_input(ctx, "startDate").to_string()),
            ("end-date", req_str_input(ctx, "endDate").to_string()),
        ];
        if let Some(iv) = opt_truthy_str(ctx, "interval") {
            pairs.push(("interval", iv.to_string()));
        }
        let data = cmog_get(ctx, &format!("/metrics/mrr?{}", build_query(&pairs))).await?;
        let entries = list_in(VENDOR, NAME, prop(&data, "entries"))?.to_vec();
        let summary = prop(&data, "summary");
        Ok(json!({
            "entries": entries,
            "currentMrr": opt_js_num_or_null(summary.and_then(|s| prop(s, "current"))),
            "previousMrr": opt_js_num_or_null(summary.and_then(|s| prop(s, "previous"))),
            "percentageChange": opt_js_num_or_null(summary.and_then(|s| prop(s, "percentage-change"))),
        }))
    })
}

fn run_list_subscriptions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let seg = path_seg(VENDOR, "customerUuid", req_str_input(ctx, "customerUuid"))?;
        let asked = opt_str_input(ctx, "cursor");
        let mut pairs = Vec::new();
        if let Some(c) = asked.filter(|s| !s.is_empty()) {
            pairs.push(("cursor", c.to_string()));
        }
        if let Some(pp) = opt_i64_input(ctx, "per_page") {
            pairs.push(("per_page", pp.to_string()));
        }
        let path = if pairs.is_empty() {
            format!("/customers/{seg}/subscriptions")
        } else {
            format!("/customers/{seg}/subscriptions?{}", build_query(&pairs))
        };
        let data = cmog_get(ctx, &path).await?;
        let entries: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "entries"))?
            .iter()
            .map(js_as_record)
            .collect();
        let has_more = prop(&data, "has_more").and_then(Value::as_bool).unwrap_or(false);
        let raw_cursor = match prop(&data, "cursor") {
            Some(Value::String(s)) => Some(s.as_str()),
            _ => None,
        };
        let cursor = if has_more {
            new_cursor(VENDOR, raw_cursor, asked)?
                .map(Value::String)
                .unwrap_or_else(|| raw_cursor.map(|s| Value::String(s.to_string())).unwrap_or(Value::Null))
        } else {
            raw_cursor.map(|s| Value::String(s.to_string())).unwrap_or(Value::Null)
        };
        Ok(json!({ "subscriptions": entries, "cursor": cursor, "hasMore": has_more }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("chartmogul.chartmogul_api_request", 1, run_api_request),
        action_entry("chartmogul.chartmogul_list_customers", 2, RepeatSafety::ReadOnly, run_list_customers),
        action_entry("chartmogul.chartmogul_get_customer", 1, RepeatSafety::ReadOnly, run_get_customer),
        action_entry("chartmogul.chartmogul_list_mrr", 1, RepeatSafety::ReadOnly, run_list_mrr),
        action_entry("chartmogul.chartmogul_list_subscriptions", 1, RepeatSafety::ReadOnly, run_list_subscriptions),
    ]
}
