//! Group G5: YouTube Data API v3 (3 actions, `API_KEY` via `x-goog-api-key`).

use std::collections::HashMap;

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, cred_str, opt_i64_input, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g5::common::{g_str, google_json_req};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "youtube";
const DISPLAY: &str = "YouTube";
const BASE: &str = "https://www.googleapis.com/youtube/v3";

fn require_yt_auth(ctx: &ConnectorContext<'_>) -> Result<ConnectorAuth, ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    let Some(conn) = ctx.connection else {
        return Err(ConnectorError::plain(
            "ENGINE_VERTEX_FAILED",
            VENDOR,
            format!("Connector instance not found: {conn_id}"),
        ));
    };
    if conn.auth_type != "API_KEY" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Expected authType API_KEY, but connector instance resolved to {}", conn.auth_type),
        ));
    }
    Ok(ConnectorAuth::header("x-goog-api-key", cred_str(conn, "apiKey")))
}

fn yt_headers() -> HashMap<String, String> {
    let mut h = HashMap::new();
    h.insert("Accept".to_string(), "application/json".to_string());
    h
}

fn map_search_video(item: &Value) -> Value {
    let vid = prop(item, "id").and_then(|i| i.get("videoId")).and_then(Value::as_str).unwrap_or("");
    let sn = prop(item, "snippet");
    let thumb = sn
        .and_then(|s| prop(s, "thumbnails"))
        .and_then(|t| prop(t, "high").or_else(|| prop(t, "medium")).or_else(|| prop(t, "default")))
        .and_then(|x| x.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("");
    json!({
        "videoId": vid,
        "title": g_str(sn.and_then(|s| s.get("title"))),
        "description": g_str(sn.and_then(|s| s.get("description"))),
        "channelTitle": g_str(sn.and_then(|s| s.get("channelTitle"))),
        "publishedAt": g_str(sn.and_then(|s| s.get("publishedAt"))),
        "thumbnailUrl": thumb,
    })
}

fn encode_yt_q(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn yt_err(mut e: crate::connectors::helpers::ConnectorError) -> crate::connectors::helpers::ConnectorError {
    if e.message.starts_with("HTTP ") {
        e.message = format!("YouTube API error: {}", e.message);
    }
    e
}

fn run_get_video<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_yt_auth(ctx)?;
        let vid = encode_yt_q(req_str_input(ctx, "videoId"));
        let url = format!("{BASE}/videos?part=snippet%2Cstatistics%2CcontentDetails&id={vid}");
        let data = google_json_req(ctx, VENDOR, DISPLAY, &auth, "GET", &url, yt_headers(), None, false)
            .await
            .map_err(yt_err)?;
        let items = match data.get("items") {
            Some(Value::Array(a)) => a.as_slice(),
            Some(Value::Null) => &[],
            _ => return Err(unreadable_answer(VENDOR, DISPLAY, false, false)),
        };
        let Some(v) = items.first() else {
            if matches!(data.get("items"), Some(Value::Null)) {
                return Ok(json!({
                    "id": Value::Null,
                    "title": Value::Null,
                    "description": Value::Null,
                    "channelTitle": Value::Null,
                    "publishedAt": Value::Null,
                    "viewCount": Value::Null,
                    "likeCount": Value::Null,
                    "commentCount": Value::Null,
                    "duration": Value::Null,
                }));
            }
            return Err(unreadable_answer(VENDOR, DISPLAY, false, false));
        };
        let sn = prop(v, "snippet");
        let st = prop(v, "statistics");
        let cd = prop(v, "contentDetails");
        Ok(json!({
            "id": prop(v, "id").cloned().unwrap_or(Value::Null),
            "title": sn.and_then(|s| s.get("title")).cloned().unwrap_or(Value::Null),
            "description": sn.and_then(|s| s.get("description")).cloned().unwrap_or(Value::Null),
            "channelTitle": sn.and_then(|s| s.get("channelTitle")).cloned().unwrap_or(Value::Null),
            "publishedAt": sn.and_then(|s| s.get("publishedAt")).cloned().unwrap_or(Value::Null),
            "viewCount": st.and_then(|s| s.get("viewCount")).cloned().unwrap_or(Value::Null),
            "likeCount": st.and_then(|s| s.get("likeCount")).cloned().unwrap_or(Value::Null),
            "commentCount": st.and_then(|s| s.get("commentCount")).cloned().unwrap_or(Value::Null),
            "duration": cd.and_then(|c| c.get("duration")).cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_list_channel_videos<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_yt_auth(ctx)?;
        let cid = encode_yt_q(req_str_input(ctx, "channelId"));
        let mr = opt_i64_input(ctx, "maxResults").unwrap_or(5);
        let url = format!("{BASE}/search?part=snippet&channelId={cid}&type=video&order=date&maxResults={mr}");
        let data = google_json_req(ctx, VENDOR, DISPLAY, &auth, "GET", &url, yt_headers(), None, false)
            .await
            .map_err(yt_err)?;
        let raw_items = match data.get("items") {
            Some(Value::Array(a)) => a.as_slice(),
            Some(Value::Null) => &[],
            _ => return Err(unreadable_answer(VENDOR, DISPLAY, false, false)),
        };
        let mut videos = Vec::with_capacity(raw_items.len());
        for item in raw_items {
            if item.is_null() {
                return Err(unreadable_answer(VENDOR, DISPLAY, false, false));
            }
            videos.push(map_search_video(item));
        }
        let total = match prop(&data, "pageInfo").and_then(|pi| pi.get("totalResults")) {
            Some(v) if !v.is_null() => v.clone(),
            _ => json!(videos.len()),
        };
        Ok(json!({ "videos": videos, "totalResults": total }))
    })
}

fn run_search_videos<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_yt_auth(ctx)?;
        let q = encode_yt_q(req_str_input(ctx, "query"));
        let mr = opt_i64_input(ctx, "maxResults").unwrap_or(5);
        let url = format!("{BASE}/search?part=snippet&type=video&q={q}&maxResults={mr}");
        let data = google_json_req(ctx, VENDOR, DISPLAY, &auth, "GET", &url, yt_headers(), None, false)
            .await
            .map_err(yt_err)?;
        let raw_items = match data.get("items") {
            Some(Value::Array(a)) => a.as_slice(),
            Some(Value::Null) => &[],
            _ => return Err(unreadable_answer(VENDOR, DISPLAY, false, false)),
        };
        let mut videos = Vec::with_capacity(raw_items.len());
        for item in raw_items {
            if item.is_null() {
                return Err(unreadable_answer(VENDOR, DISPLAY, false, false));
            }
            videos.push(map_search_video(item));
        }
        let total = match prop(&data, "pageInfo").and_then(|pi| pi.get("totalResults")) {
            Some(v) if !v.is_null() => v.clone(),
            _ => json!(videos.len()),
        };
        Ok(json!({ "videos": videos, "totalResults": total }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("youtube.youtube_get_video", 1, RepeatSafety::ReadOnly, run_get_video),
        action_entry("youtube.youtube_list_channel_videos", 1, RepeatSafety::ReadOnly, run_list_channel_videos),
        action_entry("youtube.youtube_search_videos", 1, RepeatSafety::ReadOnly, run_search_videos),
    ]
}
