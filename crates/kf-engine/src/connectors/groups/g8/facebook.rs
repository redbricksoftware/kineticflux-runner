//! Group G8: Facebook (4 actions).
//! - `facebook.facebook_get_page@1`
//! - `facebook.facebook_list_posts@2`
//! - `facebook.facebook_post_message@1`
//! - `facebook.facebook_api_request@1`

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, list_in, opt_i64_input, opt_truthy_str, path_seg,
    req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::js_num_val;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, js_str, make_err, meta_status, read_json_g8, redact_meta_creds,
    status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "facebook";
const NAME: &str = "Facebook";
const BASE: &str = "https://graph.facebook.com/v19.0";

fn wrap_facebook_http(
    raw_status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
) -> ConnectorError {
    let status = meta_status(data, raw_status);
    let raw_msg = data
        .and_then(|d| prop(d, "error").and_then(|e| prop(e, "message")))
        .or_else(|| data.and_then(|d| prop(d, "message")))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("HTTP {raw_status}"));
    let message = redact_meta_creds(&raw_msg);
    match status {
        401 | 403 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            message,
            Some(status),
            false,
            None,
        ),
        429 => {
            let ra = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
            make_err(
                "CONNECTOR_RATE_LIMITED",
                VENDOR,
                message,
                Some(status),
                true,
                ra,
            )
        }
        404 => make_err(
            "CONNECTOR_API_ERROR",
            VENDOR,
            message,
            Some(status),
            false,
            None,
        ),
        _ => {
            let (code, retryable) = status_failure_code(raw_status);
            make_err(code, VENDOR, message, Some(raw_status), retryable, None)
        }
    }
}

fn token(ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    Ok(cred_str(conn, "accessToken").to_string())
}

async fn fb_fetch(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let tok = token(ctx)?;
    let url = format!("{BASE}{path}");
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
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        return Err(wrap_facebook_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            ctx.now_ms(),
        ));
    }
    read_json_g8(VENDOR, NAME, writes, true, &reply)
}

fn run_get_page<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page_id = path_seg(VENDOR, "pageId", req_str_input(ctx, "pageId"))?;
        let data = fb_fetch(
            ctx,
            "GET",
            &format!("/{page_id}?fields=id,name,fan_count,about,link,category"),
            None,
        )
        .await?;
        let id = js_str(prop(&data, "id"));
        found_id(VENDOR, NAME, Some(&Value::String(id.clone())))?;
        Ok(json!({
            "id": id,
            "name": js_str(prop(&data, "name")),
            "fanCount": js_num_val(prop(&data, "fan_count")),
            "about": js_str(prop(&data, "about")),
            "link": js_str(prop(&data, "link")),
            "category": js_str(prop(&data, "category")),
        }))
    })
}

fn run_list_posts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page_id = path_seg(VENDOR, "pageId", req_str_input(ctx, "pageId"))?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let fields = crate::connectors::passthrough::encode_uri_component(
            "id,message,created_time,attachments{media_type},permalink_url",
        );
        let data = fb_fetch(
            ctx,
            "GET",
            &format!("/{page_id}/posts?fields={fields}&limit={limit}"),
            None,
        )
        .await?;
        let raw_items = list_in(VENDOR, NAME, prop(&data, "data"))?;
        let posts: Vec<Value> = raw_items
            .iter()
            .map(|p| {
                let first_att = prop(p, "attachments")
                    .and_then(|a| prop(a, "data"))
                    .map(as_array)
                    .and_then(|arr| arr.first());
                let media_type = first_att
                    .map(|a| js_str(prop(a, "media_type")))
                    .unwrap_or_default();
                let post_type = if media_type.is_empty() || media_type == "link" {
                    "status"
                } else {
                    media_type.as_str()
                };
                json!({
                    "id": js_str(prop(p, "id")),
                    "message": js_str(prop(p, "message")),
                    "createdTime": js_str(prop(p, "created_time")),
                    "type": post_type,
                    "permalinkUrl": js_str(prop(p, "permalink_url")),
                })
            })
            .collect();
        let count = posts.len();
        Ok(json!({
            "posts": posts,
            "count": count,
        }))
    })
}

fn run_post_message<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page_id = path_seg(VENDOR, "pageId", req_str_input(ctx, "pageId"))?;
        let message = req_str_input(ctx, "message");
        let mut body = serde_json::Map::new();
        body.insert("message".to_string(), json!(message));
        if let Some(link) = opt_truthy_str(ctx, "link") {
            body.insert("link".to_string(), json!(link));
        }
        let data = fb_fetch(
            ctx,
            "POST",
            &format!("/{page_id}/feed"),
            Some(&Value::Object(body)),
        )
        .await?;
        let id = written_id(VENDOR, NAME, Some(&Value::String(js_str(prop(&data, "id")))))?;
        Ok(json!({ "id": id }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let tok = token(ctx)?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {tok}"))],
            Vec::new(),
        )
        .await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry(
            "facebook.facebook_get_page",
            1,
            RepeatSafety::ReadOnly,
            run_get_page,
        ),
        action_entry(
            "facebook.facebook_list_posts",
            2,
            RepeatSafety::ReadOnly,
            run_list_posts,
        ),
        action_entry(
            "facebook.facebook_post_message",
            1,
            RepeatSafety::Unsafe,
            run_post_message,
        ),
        passthrough_entry("facebook.facebook_api_request", 1, run_api_request),
    ]
}
