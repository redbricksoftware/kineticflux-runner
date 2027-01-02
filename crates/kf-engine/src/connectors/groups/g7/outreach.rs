//! Outreach connector (G7, 4 steps).
//! Port of `runner/src/connectors/outreach/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, list_in,
    opt_i64_input, path_seg, standard_http_error, unreadable_answer,
};
use crate::connectors::groups::g6a::common::{js_as_record, redact_basic_bearer, redact_json_field};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "outreach";
const NAME: &str = "Outreach";
const BASE: &str = "https://api.outreach.io/api/v2";
const TIMEOUT_MS: u64 = 30_000;
const JSONAPI_CT: &str = "application/vnd.api+json";

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> super::PtAuthResult {
    let token = cred_str(conn, "accessToken");
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {token}"))],
        vec![],
    ))
}

const OUTREACH_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Outreach API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", JSONAPI_CT), ("Content-Type", JSONAPI_CT)],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_outreach(s: &str) -> String {
    let s1 = redact_basic_bearer(s);
    redact_json_field(&s1, "accessToken")
}

async fn outreach_get(
    ctx: &ConnectorContext<'_>,
    token: &str,
    path: &str,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE,
        "GET",
        path,
        &auth,
        &[("accept", JSONAPI_CT), ("content-type", JSONAPI_CT)],
        None,
        TIMEOUT_MS,
        false,
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = reply
            .json
            .as_ref()
            .and_then(|v| {
                prop(v, "message")
                    .or_else(|| prop(v, "error"))
                    .and_then(Value::as_str)
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("Outreach API error: HTTP {}", reply.status));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_outreach),
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))
}

fn flatten_item(item: &Value) -> Value {
    let mut out = serde_json::Map::new();
    let attrs = js_as_record(prop(item, "attributes").unwrap_or(&Value::Null));
    if let Some(id) = prop(item, "id") {
        out.insert("id".into(), id.clone());
    }
    if let Some(m) = attrs.as_object() {
        for (k, v) in m {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

async fn outreach_list(
    ctx: &ConnectorContext<'_>,
    token: &str,
    path: &str,
    limit: usize,
) -> Result<(Vec<Value>, bool), ConnectorError> {
    let base_url = &url::Url::parse(BASE).expect("valid base");
    crate::connectors::pagination::collect_pages(limit, |after: Option<String>| async move {
        let mut pairs = vec![("page[size]", limit.clamp(1, 200).to_string()), ("count", "false".to_string())];
        if let Some(after) = after {
            pairs.push(("page[after]", after));
        }
        let page = outreach_get(ctx, token, &format!("{path}?{}", build_query(&pairs))).await?;
        let items = list_in(VENDOR, NAME, prop(&page, "data"))?.iter().map(flatten_item).collect();
        let next = str_val(prop(&page, "links").and_then(|links| prop(links, "next")), "");
        let next = (!next.is_empty()).then(|| base_url.join(&next).ok()).flatten().and_then(|url| {
            url.query_pairs().find(|(name, _)| name == "page[after]").map(|(_, value)| value.into_owned())
        });
        Ok(crate::connectors::pagination::Page { items, next })
    })
    .await
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&OUTREACH_PT, ctx).await })
}

fn list_prospects<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let limit = opt_i64_input(ctx, "pageSize").unwrap_or(50).max(0) as usize;
        let (items, truncated) = outreach_list(ctx, token, "/prospects", limit).await?;
        Ok(json!({ "prospects": items, "truncated": truncated }))
    })
}

fn get_prospect<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let pid = match ctx.inputs.get("prospectId") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => crate::connectors::groups::g6a::common::js_num_str(&Value::Number(n.clone())),
            _ => String::new(),
        };
        let seg = path_seg(VENDOR, "prospectId", &pid)?;
        let resp = outreach_get(ctx, token, &format!("/prospects/{seg}")).await?;
        let item = prop(&resp, "data");
        found_id(VENDOR, NAME, item.and_then(|i| prop(i, "id")))?;
        let prospect = flatten_item(item.unwrap_or(&Value::Null));
        Ok(json!({ "prospect": prospect }))
    })
}

fn list_sequences<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let limit = opt_i64_input(ctx, "pageSize").unwrap_or(50).max(0) as usize;
        let (items, truncated) = outreach_list(ctx, token, "/sequences", limit).await?;
        Ok(json!({ "sequences": items, "truncated": truncated }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("outreach.outreach_api_request", 1, api_request),
        action_entry("outreach.outreach_list_prospects", 2, RepeatSafety::ReadOnly, list_prospects),
        action_entry("outreach.outreach_get_prospect", 1, RepeatSafety::ReadOnly, get_prospect),
        action_entry("outreach.outreach_list_sequences", 2, RepeatSafety::ReadOnly, list_sequences),
    ]
}
