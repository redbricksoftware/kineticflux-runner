//! Group G8: Pinterest (5 actions).
//! - `pinterest.pinterest-list-boards@1`
//! - `pinterest.pinterest-get-board@1`
//! - `pinterest.pinterest-list-pins-on-board@1`
//! - `pinterest.pinterest-create-pin@2`
//! - `pinterest.pinterest_api_request@1`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_truthy_str, path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::redact_basic_bearer;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, non_empty_str, parse_epoch_reset_sec, read_json_g8,
    status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "pinterest";
const NAME: &str = "Pinterest";
const BASE: &str = "https://api.pinterest.com/v5";

fn wrap_pinterest_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
    retryable_ov: Option<bool>,
) -> ConnectorError {
    let raw_msg = data
        .and_then(|d| non_empty_str(prop(d, "message")))
        .unwrap_or("Pinterest request failed");
    let msg = redact_basic_bearer(raw_msg);
    match status {
        401 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Pinterest authentication failed — the access token may be expired or revoked. Reconnect via the OAuth flow. {msg}"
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
            format!(
                "Pinterest access denied — the connection may lack required scopes. Reconnect with the necessary permissions. {msg}"
            )
            .trim()
            .to_string(),
            Some(status),
            false,
            None,
        ),
        429 => {
            let ra = parse_epoch_reset_sec(
                headers.get("x-ratelimit-reset").map(String::as_str),
                now_ms,
            );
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

async fn pin_fetch(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["PINTEREST_OAUTH2"])?;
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
        return Err(wrap_pinterest_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            ctx.now_ms(),
            retryable_ov,
        ));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_list_boards<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(25);
        let mut pairs = vec![("page_size", page_size.to_string())];
        if let Some(bm) = opt_truthy_str(ctx, "bookmark") {
            pairs.push(("bookmark", bm.to_string()));
        }
        let resp = pin_fetch(ctx, "GET", &format!("/boards?{}", build_query(&pairs)), None, None).await?;
        let items = list_in(VENDOR, NAME, prop(&resp, "items"))?.to_vec();
        let mut out = Map::new();
        out.insert("items".to_string(), Value::Array(items));
        if let Some(bm) = prop(&resp, "bookmark").and_then(Value::as_str) {
            out.insert("bookmark".to_string(), json!(bm));
        }
        Ok(Value::Object(out))
    })
}

fn run_get_board<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let board_id = path_seg(VENDOR, "boardId", req_str_input(ctx, "boardId"))?;
        let board = pin_fetch(ctx, "GET", &format!("/boards/{board_id}"), None, None).await?;
        found_id(VENDOR, NAME, prop(&board, "id"))?;
        Ok(json!({ "board": board }))
    })
}

fn run_list_pins_on_board<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let board_id = path_seg(VENDOR, "boardId", req_str_input(ctx, "boardId"))?;
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(25);
        let mut pairs = vec![("page_size", page_size.to_string())];
        if let Some(bm) = opt_truthy_str(ctx, "bookmark") {
            pairs.push(("bookmark", bm.to_string()));
        }
        let resp = pin_fetch(
            ctx,
            "GET",
            &format!("/boards/{board_id}/pins?{}", build_query(&pairs)),
            None,
            None,
        )
        .await?;
        let items = list_in(VENDOR, NAME, prop(&resp, "items"))?.to_vec();
        let mut out = Map::new();
        out.insert("items".to_string(), Value::Array(items));
        if let Some(bm) = prop(&resp, "bookmark").and_then(Value::as_str) {
            out.insert("bookmark".to_string(), json!(bm));
        }
        Ok(Value::Object(out))
    })
}

fn run_create_pin<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("board_id".to_string(), json!(req_str_input(ctx, "boardId")));
        body.insert(
            "media_source".to_string(),
            json!({
                "source_type": "image_url",
                "url": req_str_input(ctx, "imageUrl"),
            }),
        );
        if let Some(t) = opt_truthy_str(ctx, "title") {
            body.insert("title".to_string(), json!(t));
        }
        if let Some(d) = opt_truthy_str(ctx, "description") {
            body.insert("description".to_string(), json!(d));
        }
        if let Some(l) = opt_truthy_str(ctx, "link") {
            body.insert("link".to_string(), json!(l));
        }
        let pin = pin_fetch(ctx, "POST", "/pins", Some(&Value::Object(body)), Some(false)).await?;
        let pin_id = written_id(VENDOR, NAME, prop(&pin, "id"))?;
        let mut out = Map::new();
        out.insert("pinId".to_string(), pin_id.clone());
        if let Some(s) = pin_id.as_str() {
            static RE_PIN_ID: OnceLock<Regex> = OnceLock::new();
            if RE_PIN_ID
                .get_or_init(|| Regex::new(r"^[\w-]+$").unwrap())
                .is_match(s)
            {
                out.insert(
                    "pinUrl".to_string(),
                    json!(format!("https://www.pinterest.com/pin/{s}/")),
                );
            }
        }
        Ok(Value::Object(out))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["PINTEREST_OAUTH2"])?;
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
            "pinterest.pinterest-list-boards",
            1,
            RepeatSafety::ReadOnly,
            run_list_boards,
        ),
        action_entry(
            "pinterest.pinterest-get-board",
            1,
            RepeatSafety::ReadOnly,
            run_get_board,
        ),
        action_entry(
            "pinterest.pinterest-list-pins-on-board",
            1,
            RepeatSafety::ReadOnly,
            run_list_pins_on_board,
        ),
        action_entry(
            "pinterest.pinterest-create-pin",
            2,
            RepeatSafety::Unsafe,
            run_create_pin,
        ),
        passthrough_entry("pinterest.pinterest_api_request", 1, run_api_request),
    ]
}
