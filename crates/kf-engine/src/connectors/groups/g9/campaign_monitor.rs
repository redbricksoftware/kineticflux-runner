//! Group G9: Campaign Monitor (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, list_in, opt_i64_input, opt_nonempty_str, opt_str_input,
    path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::js_as_record;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    as_obj_or_empty, basic_auth, basic_auth_header, standard_g9_error,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::{num_val, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "campaign-monitor";
const NAME: &str = "Campaign Monitor";
const BASE: &str = "https://api.createsend.com/api/v3.3";

fn redact(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_KEY: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+\S+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    RE_KEY
        .get_or_init(|| Regex::new(r"(?i)api_key=[^&\s]+").unwrap())
        .replace_all(&s1, "api_key=[REDACTED]")
        .into_owned()
}

async fn cm_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [basic_auth(cred_str(conn, "apiKey"), "")];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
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
        // Capital `Message` only (matches Node `wrapCampaignMonitorError`).
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "Message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Campaign Monitor API error: HTTP {}", reply.status));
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
    read_json_g8(VENDOR, NAME, writes, false, &reply)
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

fn run_list_campaigns<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let cid = path_seg(VENDOR, "clientId", req_str_input(ctx, "clientId"))?;
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let data = cm_req(
            ctx,
            "GET",
            &format!("/clients/{cid}/campaigns.json?page={page}&pagesize=1000"),
            None,
            false,
        )
        .await?;
        let Some(results) = prop(&data, "Results").and_then(Value::as_array) else {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Campaign Monitor sent an answer without a list of campaigns.",
            ));
        };
        let campaigns: Vec<Value> = results.iter().map(|v| as_obj_or_empty(Some(v))).collect();
        let count = campaigns.len();
        Ok(json!({
            "campaigns": campaigns,
            "count": count,
            "totalCount": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "TotalNumberOfRecords"), 0.0)),
            "pageCount": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "NumberOfPages"), 0.0)),
        }))
    })
}

fn run_list_subscribers<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let lid = path_seg(VENDOR, "listId", req_str_input(ctx, "listId"))?;
        let raw_cursor = opt_str_input(ctx, "cursor").unwrap_or("");
        let page_num: f64 = if raw_cursor.is_empty() {
            1.0
        } else {
            raw_cursor.parse::<f64>().unwrap_or(f64::NAN)
        };
        if !page_num.is_finite() || page_num.fract() != 0.0 || page_num < 1.0 {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cursor must be the Next Cursor of an earlier page.",
            ));
        }
        let page = page_num as i64;
        let data = cm_req(
            ctx,
            "GET",
            &format!("/lists/{lid}/active.json?page={page}&pagesize=1000"),
            None,
            false,
        )
        .await?;
        let subs: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "Results"))?
            .iter()
            .map(js_as_record)
            .collect();
        let total = num_val(prop(&data, "TotalNumberOfRecords"), 0.0);
        let page_count = num_val(prop(&data, "NumberOfPages"), 1.0);
        let next_cursor = if (page as f64) < page_count {
            (page + 1).to_string()
        } else {
            String::new()
        };
        Ok(json!({
            "subscribers": subs,
            "count": crate::connectors::groups::g6a::common::f64_to_json(total),
            "nextCursor": next_cursor,
        }))
    })
}

fn run_create_subscriber<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let lid = path_seg(VENDOR, "listId", req_str_input(ctx, "listId"))?;
        let mut body = Map::new();
        body.insert("EmailAddress".to_string(), json!(req_str_input(ctx, "emailAddress")));
        if let Some(name) = opt_nonempty_str(ctx, "name") {
            body.insert("Name".to_string(), json!(name));
        }
        body.insert("ConsentToTrack".to_string(), json!(req_str_input(ctx, "consentToTrack")));
        let res = cm_req(
            ctx,
            "POST",
            &format!("/subscribers/{lid}.json"),
            Some(&Value::Object(body)),
            true,
        )
        .await?;
        let email_val = match &res {
            Value::String(_) => Some(&res),
            _ => None,
        };
        let email = written_id(VENDOR, NAME, email_val)?;
        Ok(json!({ "emailAddress": email }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("campaign-monitor.campaign_monitor_api_request", 1, run_api_request),
        action_entry("campaign-monitor.campaign_monitor_list_campaigns", 2, RepeatSafety::ReadOnly, run_list_campaigns),
        action_entry("campaign-monitor.campaign_monitor_list_subscribers", 2, RepeatSafety::ReadOnly, run_list_subscribers),
        action_entry("campaign-monitor.campaign_monitor_create_subscriber", 3, RepeatSafety::Unsafe, run_create_subscriber),
    ]
}
