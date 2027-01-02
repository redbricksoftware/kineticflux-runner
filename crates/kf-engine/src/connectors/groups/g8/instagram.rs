//! Group G8: Instagram (4 actions).
//! - `instagram.instagram_get_account@1`
//! - `instagram.instagram_list_media@1`
//! - `instagram.instagram_get_media@1`
//! - `instagram.instagram_api_request@1`

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, list_in, opt_i64_input, path_seg, req_str_input,
};
use crate::connectors::groups::g6a::common::js_num_val;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, js_str, make_err, meta_status, read_json_g8, redact_meta_creds,
    status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "instagram";
const NAME: &str = "Instagram";
const BASE: &str = "https://graph.facebook.com/v19.0";

fn wrap_instagram_http(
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
            let (code, retryable) = status_failure_code(status);
            make_err(code, VENDOR, message, Some(status), retryable, None)
        }
    }
}

fn token(ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    Ok(cred_str(conn, "accessToken").to_string())
}

async fn ig_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let tok = token(ctx)?;
    let url = format!("{BASE}{path}");
    let auth = [ConnectorAuth::Bearer(tok)];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        "GET",
        &auth,
        &[],
        Some("application/json"),
        None,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        return Err(wrap_instagram_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            ctx.now_ms(),
        ));
    }
    read_json_g8(VENDOR, NAME, false, true, &reply)
}

fn run_get_account<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let ig_user_id = path_seg(VENDOR, "igUserId", req_str_input(ctx, "igUserId"))?;
        let data = ig_get(
            ctx,
            &format!("/{ig_user_id}?fields=id,username,name,biography,followers_count,follows_count,media_count,profile_picture_url"),
        )
        .await?;
        let id = js_str(prop(&data, "id"));
        found_id(VENDOR, NAME, Some(&Value::String(id.clone())))?;
        Ok(json!({
            "id": id,
            "username": js_str(prop(&data, "username")),
            "name": js_str(prop(&data, "name")),
            "biography": js_str(prop(&data, "biography")),
            "followersCount": js_num_val(prop(&data, "followers_count")),
            "followsCount": js_num_val(prop(&data, "follows_count")),
            "mediaCount": js_num_val(prop(&data, "media_count")),
            "profilePictureUrl": js_str(prop(&data, "profile_picture_url")),
        }))
    })
}

fn run_list_media<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let ig_user_id = path_seg(VENDOR, "igUserId", req_str_input(ctx, "igUserId"))?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25).min(100);
        let data = ig_get(
            ctx,
            &format!("/{ig_user_id}/media?fields=id,caption,media_type,media_url,permalink,timestamp,like_count,comments_count&limit={limit}"),
        )
        .await?;
        let raw_items = list_in(VENDOR, NAME, prop(&data, "data"))?;
        let media: Vec<Value> = raw_items
            .iter()
            .map(|m| {
                json!({
                    "id": js_str(prop(m, "id")),
                    "caption": js_str(prop(m, "caption")),
                    "mediaType": js_str(prop(m, "media_type")),
                    "mediaUrl": js_str(prop(m, "media_url")),
                    "permalink": js_str(prop(m, "permalink")),
                    "timestamp": js_str(prop(m, "timestamp")),
                    "likeCount": js_num_val(prop(m, "like_count")),
                    "commentsCount": js_num_val(prop(m, "comments_count")),
                })
            })
            .collect();
        let count = media.len();
        Ok(json!({
            "media": media,
            "count": count,
        }))
    })
}

fn run_get_media<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let media_id = path_seg(VENDOR, "mediaId", req_str_input(ctx, "mediaId"))?;
        let data = ig_get(
            ctx,
            &format!("/{media_id}?fields=id,caption,media_type,media_url,thumbnail_url,permalink,timestamp,like_count,comments_count,username"),
        )
        .await?;
        let id = js_str(prop(&data, "id"));
        found_id(VENDOR, NAME, Some(&Value::String(id.clone())))?;
        Ok(json!({
            "id": id,
            "caption": js_str(prop(&data, "caption")),
            "mediaType": js_str(prop(&data, "media_type")),
            "mediaUrl": js_str(prop(&data, "media_url")),
            "thumbnailUrl": js_str(prop(&data, "thumbnail_url")),
            "permalink": js_str(prop(&data, "permalink")),
            "timestamp": js_str(prop(&data, "timestamp")),
            "likeCount": js_num_val(prop(&data, "like_count")),
            "commentsCount": js_num_val(prop(&data, "comments_count")),
            "username": js_str(prop(&data, "username")),
        }))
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
            "instagram.instagram_get_account",
            1,
            RepeatSafety::ReadOnly,
            run_get_account,
        ),
        action_entry(
            "instagram.instagram_list_media",
            1,
            RepeatSafety::ReadOnly,
            run_list_media,
        ),
        action_entry(
            "instagram.instagram_get_media",
            1,
            RepeatSafety::ReadOnly,
            run_get_media,
        ),
        passthrough_entry("instagram.instagram_api_request", 1, run_api_request),
    ]
}
