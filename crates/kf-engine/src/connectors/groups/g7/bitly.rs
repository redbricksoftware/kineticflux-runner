//! Bitly connector (G7, 4 steps).
//! Port of `runner/src/connectors/bitly/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, list_in,
    opt_i64_input, path_seg, req_str_input, standard_http_error,
    unreadable_answer, written_id,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop};
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "bitly";
const NAME: &str = "Bitly";
const BASE: &str = "https://api-ssl.bitly.com/v4";
const TIMEOUT_MS: u64 = 30_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> super::PtAuthResult {
    let key = cred_str(conn, "apiKey");
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {key}"))],
        vec![],
    ))
}

const BITLY_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Bitly API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_bitly(s: &str) -> String {
    crate::connectors::groups::g6a::common::redact_basic_bearer(s)
}

async fn bitly_fetch(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", api_key)];
    let writes = method != "GET";
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE,
        method,
        path,
        &auth,
        &[],
        body,
        TIMEOUT_MS,
        writes,
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = reply
            .json
            .as_ref()
            .and_then(|v| {
                prop(v, "message")
                    .or_else(|| prop(v, "description"))
                    .and_then(Value::as_str)
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("Bitly API error: HTTP {}", reply.status));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_bitly),
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, writes, false));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&BITLY_PT, ctx).await })
}

fn shorten_url<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let long_url = req_str_input(ctx, "longUrl");
        let domain = ctx
            .inputs
            .get("domain")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let title = ctx
            .inputs
            .get("title")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());

        let mut body = serde_json::Map::new();
        body.insert("long_url".into(), json!(long_url));
        if let Some(d) = domain {
            body.insert("domain".into(), json!(d));
        }
        if let Some(t) = title {
            body.insert("title".into(), json!(t));
        }
        let path = if title.is_some() {
            "/bitlinks"
        } else {
            "/shorten"
        };
        let result = bitly_fetch(ctx, key, "POST", path, Some(&Value::Object(body))).await?;
        let link = written_id(VENDOR, NAME, prop(&result, "link"))?;
        Ok(json!({
            "id": prop(&result, "id").cloned().unwrap_or(Value::Null),
            "link": link,
            "longUrl": prop(&result, "long_url").cloned().unwrap_or(Value::Null),
            "title": prop(&result, "title").cloned().unwrap_or(Value::Null),
            "createdAt": prop(&result, "created_at").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn get_link<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let bitlink = req_str_input(ctx, "bitlink");
        let seg = path_seg(VENDOR, "bitlink", bitlink)?;
        let link_result = bitly_fetch(ctx, key, "GET", &format!("/bitlinks/{seg}"), None).await?;
        let clicks_result =
            bitly_fetch(ctx, key, "GET", &format!("/bitlinks/{seg}/clicks/summary"), None).await?;
        found_id(VENDOR, NAME, prop(&link_result, "id"))?;
        Ok(json!({
            "id": prop(&link_result, "id").cloned().unwrap_or(Value::Null),
            "link": prop(&link_result, "link").cloned().unwrap_or(Value::Null),
            "longUrl": prop(&link_result, "long_url").cloned().unwrap_or(Value::Null),
            "title": prop(&link_result, "title").cloned().unwrap_or(Value::Null),
            "createdAt": prop(&link_result, "created_at").cloned().unwrap_or(Value::Null),
            "clicks": prop(&clicks_result, "total_clicks").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn list_links<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let size = opt_i64_input(ctx, "size").unwrap_or(25);

        let user = bitly_fetch(ctx, key, "GET", "/user", None).await?;
        if user.is_null() {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        }
        let mut group_guid = match prop(&user, "default_group_guid") {
            None | Some(Value::Null) | Some(Value::Bool(false)) => None,
            Some(Value::String(s)) if s.is_empty() => None,
            Some(Value::Number(n)) if n.as_f64() == Some(0.0) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Number(n)) => Some(crate::connectors::groups::g12::common::val_to_str(Some(
                &Value::Number(n.clone()),
            ))),
            Some(Value::Bool(true)) | Some(Value::Array(_)) | Some(Value::Object(_)) => {
                Some(String::new())
            }
        };

        if group_guid.is_none() {
            let groups_resp = bitly_fetch(ctx, key, "GET", "/groups", None).await?;
            let groups = list_in(VENDOR, NAME, prop(&groups_resp, "groups"))?;
            let chosen = groups
                .iter()
                .find(|g| prop(g, "is_active") != Some(&Value::Bool(false)))
                .or_else(|| groups.first());
            group_guid = chosen
                .and_then(|g| prop(g, "guid"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }

        let Some(guid) = group_guid else {
            return Ok(json!({ "links": [], "count": 0 }));
        };

        let seg = path_seg(VENDOR, "groupGuid", &guid)?;
        let qs = build_query(&[("size", size.to_string())]);
        let links_resp = bitly_fetch(
            ctx,
            key,
            "GET",
            &format!("/groups/{seg}/bitlinks?{qs}"),
            None,
        )
        .await?;
        let raw_links = list_in(VENDOR, NAME, prop(&links_resp, "links"))?;
        let _ = as_array;
        let mut links: Vec<Value> = Vec::with_capacity(raw_links.len());
        for l in raw_links {
            if !l.is_object() {
                return Err(unreadable_answer(VENDOR, NAME, false, false));
            }
            links.push(json!({
                "id": prop(l, "id").cloned().unwrap_or(Value::Null),
                "link": prop(l, "link").cloned().unwrap_or(Value::Null),
                "longUrl": prop(l, "long_url").cloned().unwrap_or(Value::Null),
                "title": prop(l, "title").cloned().unwrap_or(Value::Null),
                "createdAt": prop(l, "created_at").cloned().unwrap_or(Value::Null),
            }));
        }
        let count = links.len();
        Ok(json!({ "links": links, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("bitly.bitly_api_request", 1, api_request),
        action_entry("bitly.bitly_shorten_url", 2, RepeatSafety::Unsafe, shorten_url),
        action_entry("bitly.bitly_get_link", 1, RepeatSafety::ReadOnly, get_link),
        action_entry("bitly.bitly_list_links", 2, RepeatSafety::ReadOnly, list_links),
    ]
}
