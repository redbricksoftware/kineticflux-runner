//! Group G9: Unbounce (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_truthy_str, path_seg, req_str_input,
};
use crate::connectors::groups::g6a::common::js_as_record;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, js_str, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    as_obj_or_empty, basic_auth, basic_auth_header, opt_js_str_or_null, standard_g9_error,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "unbounce";
const NAME: &str = "Unbounce";
const BASE: &str = "https://api.unbounce.com";

fn redact(s: &str) -> String {
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_KEY: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(s, "Bearer [REDACTED]");
    let s2 = RE_BASIC
        .get_or_init(|| Regex::new(r"\bBasic\s+[A-Za-z0-9+/=]{8,}").unwrap())
        .replace_all(&s1, "Basic [REDACTED]");
    RE_KEY
        .get_or_init(|| Regex::new(r"(?i)api_key=[^&\s]+").unwrap())
        .replace_all(&s2, "api_key=[REDACTED]")
        .into_owned()
}

async fn ub_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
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
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Unbounce API error: HTTP {}", reply.status));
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
    read_json_g8(VENDOR, NAME, false, false, &reply)
}

fn total_of(entries: usize, metadata: &Value, limit: Option<i64>, offset: Option<i64>) -> Value {
    let off = offset.unwrap_or(0);
    if let Some(c) = prop(metadata, "count").and_then(Value::as_f64)
        && c > entries as f64
    {
        return crate::connectors::groups::g6a::common::f64_to_json(c);
    }
    let lim = limit.unwrap_or(50).min(1_000).max(0) as usize;
    let is_last = entries < lim;
    if is_last && (entries > 0 || off == 0) {
        Value::from(off + entries as i64)
    } else {
        Value::Null
    }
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

fn run_get_page<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let pid = path_seg(VENDOR, "pageId", req_str_input(ctx, "pageId"))?;
        let page = ub_get(ctx, &format!("/pages/{pid}")).await?;
        let id = js_str(prop(&page, "id"));
        found_id(VENDOR, NAME, Some(&Value::String(id.clone())))?;
        Ok(json!({
            "id": id,
            "name": js_str(prop(&page, "name")),
            "state": js_str(prop(&page, "state")),
            "url": js_str(prop(&page, "url")),
            "createdAt": opt_js_str_or_null(prop(&page, "created_at")),
            "publishedUrl": opt_js_str_or_null(prop(&page, "published_url")),
        }))
    })
}

fn run_list_pages<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit");
        let offset = opt_i64_input(ctx, "offset");
        let mut pairs = Vec::new();
        if let Some(l) = limit {
            pairs.push(("limit", l.to_string()));
        }
        if let Some(o) = offset {
            pairs.push(("offset", o.to_string()));
        }
        if let Some(so) = opt_truthy_str(ctx, "sort_order") {
            pairs.push(("sort_order", so.to_string()));
        }
        let path = if pairs.is_empty() {
            "/pages".to_string()
        } else {
            format!("/pages?{}", build_query(&pairs))
        };
        let raw = ub_get(ctx, &path).await?;
        let pages: Vec<Value> = list_in(VENDOR, NAME, prop(&raw, "pages"))?
            .iter()
            .map(js_as_record)
            .collect();
        let meta = as_obj_or_empty(prop(&raw, "metadata"));
        let count = pages.len();
        Ok(json!({
            "pages": pages,
            "totalCount": total_of(count, &meta, limit, offset),
            "count": count,
        }))
    })
}

fn run_list_leads<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let pid = path_seg(VENDOR, "pageId", req_str_input(ctx, "pageId"))?;
        let limit = opt_i64_input(ctx, "limit");
        let offset = opt_i64_input(ctx, "offset");
        let mut pairs = Vec::new();
        if let Some(l) = limit {
            pairs.push(("limit", l.to_string()));
        }
        if let Some(o) = offset {
            pairs.push(("offset", o.to_string()));
        }
        let path = if pairs.is_empty() {
            format!("/pages/{pid}/leads")
        } else {
            format!("/pages/{pid}/leads?{}", build_query(&pairs))
        };
        let raw = ub_get(ctx, &path).await?;
        let leads: Vec<Value> = list_in(VENDOR, NAME, prop(&raw, "leads"))?
            .iter()
            .map(js_as_record)
            .collect();
        let meta = as_obj_or_empty(prop(&raw, "metadata"));
        let count = leads.len();
        Ok(json!({
            "leads": leads,
            "totalCount": total_of(count, &meta, limit, offset),
            "count": count,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("unbounce.unbounce_api_request", 2, run_api_request),
        action_entry("unbounce.unbounce_get_page", 2, RepeatSafety::ReadOnly, run_get_page),
        action_entry("unbounce.unbounce_list_pages", 3, RepeatSafety::ReadOnly, run_list_pages),
        action_entry("unbounce.unbounce_list_leads", 3, RepeatSafety::ReadOnly, run_list_leads),
    ]
}
