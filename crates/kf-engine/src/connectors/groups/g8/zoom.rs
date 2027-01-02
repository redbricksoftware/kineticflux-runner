//! Group G8: Zoom (5 actions).
//! - `zoom.zoom-list-meetings@1`
//! - `zoom.zoom-create-meeting@1`
//! - `zoom.zoom-get-meeting@1`
//! - `zoom.zoom-list-recordings@1`
//! - `zoom.zoom_api_request@1`

use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_nonempty_str, opt_str_input, path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::redact_basic_bearer;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, non_empty_str, read_json_g8, retry_after_num_only,
    status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "zoom";
const NAME: &str = "Zoom";
const BASE: &str = "https://api.zoom.us/v2";

fn wrap_zoom_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    retryable_ov: Option<bool>,
) -> ConnectorError {
    let raw_msg = data
        .and_then(|d| non_empty_str(prop(d, "message")))
        .unwrap_or("Zoom request failed");
    let msg = redact_basic_bearer(raw_msg);
    match status {
        401 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Zoom authentication failed — the access token may be expired. Reconnect via the OAuth flow. {msg}"
            )
            .trim()
            .to_string(),
            Some(status),
            false,
            None,
        ),
        403 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Zoom access denied — the connection may lack required scopes. {msg}")
                .trim()
                .to_string(),
            Some(status),
            false,
            None,
        ),
        404 => make_err(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Zoom resource not found. {msg}").trim().to_string(),
            Some(status),
            false,
            None,
        ),
        429 => {
            let ra = retry_after_num_only(headers.get("retry-after").map(String::as_str));
            make_err("CONNECTOR_RATE_LIMITED", VENDOR, msg, Some(status), true, ra)
        }
        s if s >= 500 => make_err(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            msg,
            Some(status),
            retryable_ov.unwrap_or(true),
            None,
        ),
        _ => {
            let (code, def_r) = status_failure_code(status);
            make_err(
                code,
                VENDOR,
                msg,
                Some(status),
                retryable_ov.unwrap_or(def_r),
                None,
            )
        }
    }
}

fn format_date_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

async fn zoom_fetch(
    ctx: &ConnectorContext<'_>,
    component_name: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = match ctx.connection {
        Some(c) => {
            if c.auth_type != "ZOOM_OAUTH2" {
                return Err(ConnectorError::plain(
                    "CONNECTOR_AUTH_FAILED",
                    VENDOR,
                    format!("{component_name}: expected ZOOM_OAUTH2, got {}", c.auth_type),
                ));
            }
            c
        }
        None => auth_conn(VENDOR, ctx, &["ZOOM_OAUTH2"])?,
    };
    let tok = cred_str(conn, "accessToken").to_string();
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
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await
    .map_err(|mut e| {
        if let Some(ov) = retryable_ov {
            e.retryable = ov;
        }
        e
    })?;
    if reply.status >= 400 {
        return Err(wrap_zoom_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            retryable_ov,
        ));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_list_meetings<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mtype = opt_str_input(ctx, "type").unwrap_or("upcoming");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(30);
        let qs = build_query(&[("type", mtype.to_string()), ("page_size", limit.to_string())]);
        let resp = zoom_fetch(ctx, "ZoomListMeetingsComponent", "GET", &format!("/users/me/meetings?{qs}"), None, None).await?;
        let meetings = list_in(VENDOR, NAME, prop(&resp, "meetings"))?.to_vec();
        let mut out = Map::new();
        out.insert("meetings".to_string(), Value::Array(meetings));
        for k in ["next_page_token", "page_size", "total_records"] {
            if let Some(v) = prop(&resp, k) {
                out.insert(k.to_string(), v.clone());
            }
        }
        Ok(Value::Object(out))
    })
}

fn run_create_meeting<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("topic".to_string(), json!(req_str_input(ctx, "topic")));
        body.insert(
            "type".to_string(),
            json!(opt_i64_input(ctx, "meetingType").unwrap_or(2)),
        );
        body.insert(
            "start_time".to_string(),
            json!(req_str_input(ctx, "startTime")),
        );
        body.insert(
            "duration".to_string(),
            json!(opt_i64_input(ctx, "durationMinutes").unwrap_or(30)),
        );
        body.insert("timezone".to_string(), json!("UTC"));
        body.insert(
            "settings".to_string(),
            json!({
                "join_before_host": false,
                "waiting_room": true,
                "mute_upon_entry": true,
            }),
        );
        if let Some(agenda) = opt_nonempty_str(ctx, "agenda") {
            body.insert("agenda".to_string(), json!(agenda));
        }
        let meeting = zoom_fetch(
            ctx,
            "ZoomCreateMeetingComponent",
            "POST",
            "/users/me/meetings",
            Some(&Value::Object(body)),
            Some(false),
        )
        .await?;
        written_id(VENDOR, NAME, prop(&meeting, "id"))?;
        Ok(json!({ "meeting": meeting }))
    })
}

fn run_get_meeting<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mid = path_seg(VENDOR, "meetingId", req_str_input(ctx, "meetingId"))?;
        let meeting = zoom_fetch(ctx, "ZoomGetMeetingComponent", "GET", &format!("/meetings/{mid}"), None, None).await?;
        found_id(VENDOR, NAME, prop(&meeting, "id"))?;
        Ok(json!({ "meeting": meeting }))
    })
}

fn run_list_recordings<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let now_ms = ctx.now_ms();
        let to_date = opt_str_input(ctx, "to")
            .map(str::to_string)
            .unwrap_or_else(|| format_date_utc(now_ms));
        let from_date = opt_str_input(ctx, "from")
            .map(str::to_string)
            .unwrap_or_else(|| format_date_utc(now_ms - 30 * 86_400 * 1000));
        let limit = opt_i64_input(ctx, "limit").unwrap_or(30);
        let qs = build_query(&[
            ("from", from_date),
            ("to", to_date),
            ("page_size", limit.to_string()),
        ]);
        let resp = zoom_fetch(ctx, "ZoomListRecordingsComponent", "GET", &format!("/users/me/recordings?{qs}"), None, None).await?;
        let meetings = list_in(VENDOR, NAME, prop(&resp, "meetings"))?.to_vec();
        let mut out = Map::new();
        out.insert("meetings".to_string(), Value::Array(meetings));
        for k in ["next_page_token", "total_records"] {
            if let Some(v) = prop(&resp, k) {
                out.insert(k.to_string(), v.clone());
            }
        }
        Ok(Value::Object(out))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ZOOM_OAUTH2"])?;
        let tok = cred_str(conn, "accessToken").to_string();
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
            "zoom.zoom-list-meetings",
            1,
            RepeatSafety::ReadOnly,
            run_list_meetings,
        ),
        action_entry(
            "zoom.zoom-create-meeting",
            1,
            RepeatSafety::Unsafe,
            run_create_meeting,
        ),
        action_entry(
            "zoom.zoom-get-meeting",
            1,
            RepeatSafety::ReadOnly,
            run_get_meeting,
        ),
        action_entry(
            "zoom.zoom-list-recordings",
            1,
            RepeatSafety::ReadOnly,
            run_list_recordings,
        ),
        passthrough_entry("zoom.zoom_api_request", 1, run_api_request),
    ]
}
