//! Group G11: SerpAPI (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g10::common::opt_clone_or_null;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, opt_i64_input, req_str_input,
    unreadable_answer,
};
use crate::connectors::groups::g8::common::{
    assert_no_dot_segments, fetch_g8, g8_passthrough, non_empty_str, read_json_g8,
    DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::standard_g9_error;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "serpapi";
const NAME: &str = "SerpAPI";
const BASE: &str = "https://serpapi.com";

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)api_key=[^&\s\x22']*").unwrap())
        .replace_all(s, "api_key=[REDACTED]")
        .into_owned()
}

async fn serp_get(
    ctx: &ConnectorContext<'_>,
    path: &str,
    extra_params: &[(&str, String)],
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    assert_no_dot_segments(VENDOR, path)?;
    // SerpAPI typed client puts `api_key` FIRST in query params.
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
            .and_then(|d| non_empty_str(prop(d, "error")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("SerpAPI error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            // SerpAPI typed error mapper uses numeric-only Retry-After.
            true,
            true,
            None,
        ));
    }
    let data = read_json_g8(VENDOR, NAME, false, false, &reply)?;
    if data.is_null() {
        return Err(unreadable_answer(VENDOR, NAME, false, false));
    }
    found_id(VENDOR, NAME, prop(&data, "search_metadata"))?;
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

fn run_google_search<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut params = vec![
            ("engine", "google".to_string()),
            ("q", req_str_input(ctx, "q").to_string()),
        ];
        if let Some(n) = opt_i64_input(ctx, "num") {
            params.push(("num", n.to_string()));
        }
        if let Some(s) = opt_i64_input(ctx, "start") {
            params.push(("start", s.to_string()));
        }
        if let Some(gl) = ctx.inputs.get("gl").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            params.push(("gl", gl.to_string()));
        }
        if let Some(hl) = ctx.inputs.get("hl").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            params.push(("hl", hl.to_string()));
        }
        let data = serp_get(ctx, "/search.json", &params).await?;
        let organic = prop(&data, "organic_results")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!([]));
        let info = prop(&data, "search_information");
        Ok(json!({
            "organicResults": organic,
            "totalResults": opt_clone_or_null(info.and_then(|i| prop(i, "total_results"))),
            "searchTime": opt_clone_or_null(info.and_then(|i| prop(i, "time_taken_displayed"))),
        }))
    })
}

fn run_google_maps<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut params = vec![
            ("engine", "google_maps".to_string()),
            ("q", req_str_input(ctx, "q").to_string()),
        ];
        if let Some(ll) = ctx.inputs.get("ll").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            params.push(("ll", ll.to_string()));
        }
        if let Some(t) = ctx.inputs.get("type").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            params.push(("type", t.to_string()));
        }
        let data = serp_get(ctx, "/search.json", &params).await?;
        let local = prop(&data, "local_results")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!([]));
        Ok(json!({
            "localResults": local,
            "placeResults": opt_clone_or_null(prop(&data, "place_results")),
        }))
    })
}

fn run_bing_search<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut params = vec![
            ("engine", "bing".to_string()),
            ("q", req_str_input(ctx, "q").to_string()),
        ];
        if let Some(c) = opt_i64_input(ctx, "count") {
            params.push(("count", c.to_string()));
        }
        if let Some(f) = opt_i64_input(ctx, "first") {
            params.push(("first", f.to_string()));
        }
        let data = serp_get(ctx, "/search.json", &params).await?;
        let organic = prop(&data, "organic_results")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!([]));
        let info = prop(&data, "search_information");
        Ok(json!({
            "organicResults": organic,
            "totalResults": opt_clone_or_null(info.and_then(|i| prop(i, "total_results"))),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("serpapi.serpapi_api_request", 1, run_api_request),
        action_entry("serpapi.serpapi_bing_search", 1, RepeatSafety::ReadOnly, run_bing_search),
        action_entry("serpapi.serpapi_google_maps", 1, RepeatSafety::ReadOnly, run_google_maps),
        action_entry("serpapi.serpapi_google_search", 1, RepeatSafety::ReadOnly, run_google_search),
    ]
}
