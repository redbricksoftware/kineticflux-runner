//! Group G11: Telegram (4 actions; no passthrough).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::unreadable_answer_with_only_reads;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, opt_i64_input, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, non_empty_str, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{as_obj_or_empty, standard_g9_error};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::{num_val, prop, str_val};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "telegram";
const NAME: &str = "Telegram";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"/bot[^/\s]+/").unwrap())
        .replace_all(s, "/bot[REDACTED]/");
    RE2.get_or_init(|| Regex::new(r"(?i)bot_token=[^&\s]+").unwrap())
        .replace_all(&s1, "bot_token=[REDACTED]")
        .into_owned()
}

fn assert_bot_token(token: &str) -> Result<&str, ConnectorError> {
    let ok = !token.is_empty()
        && token != "."
        && token != ".."
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if !ok {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Invalid bot token: only letters, digits, and any of . _ : - are allowed",
        ));
    }
    Ok(token)
}

async fn tg_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    only_reads: bool,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["BOT_TOKEN"])?;
    let tok = assert_bot_token(cred_str(conn, "botToken"))?;
    let url = format!("https://api.telegram.org/bot{tok}{path}");
    let writes = method != "GET";
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        method,
        &[],
        &[],
        Some("application/json"),
        body,
        None,
        method == "POST",
        DEFAULT_TIMEOUT_MS,
        None,
        writes && !only_reads && retryable_ov != Some(true),
    )
    .await
    .map_err(|mut e| {
        if let Some(r) = retryable_ov {
            if e.code == "CONNECTOR_NETWORK_ERROR" {
                e.retryable = r;
            }
        }
        e
    })?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "description")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Telegram API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            retryable_ov,
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Telegram API error: HTTP {}", reply.status),
        ));
    }
    let empty = crate::input_schema::js_trim(&reply.text).is_empty();
    let Some(data) = reply.json else {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, writes, only_reads, empty));
    };
    if prop(&data, "ok").and_then(Value::as_bool) != Some(true) {
        let desc = non_empty_str(prop(&data, "description"))
            .map(str::to_string)
            .unwrap_or_else(|| format!("HTTP {}", reply.status));
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            redact(&format!("Telegram API error: {desc}")),
        ));
    }
    Ok(prop(&data, "result").cloned().unwrap_or(Value::Null))
}

fn opt_str_or_null(v: Option<&Value>) -> Value {
    match v.filter(|x| !x.is_null()) {
        Some(x) => json!(str_val(Some(x), "")),
        None => Value::Null,
    }
}

fn run_get_chat<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let body = json!({ "chat_id": req_str_input(ctx, "chatId") });
        let chat = tg_req(ctx, "POST", "/getChat", Some(&body), true, None).await?;
        Ok(json!({
            "id": f64_to_json(num_val(prop(&chat, "id"), 0.0)),
            "type": str_val(prop(&chat, "type"), ""),
            "title": opt_str_or_null(prop(&chat, "title")),
            "username": opt_str_or_null(prop(&chat, "username")),
            "description": opt_str_or_null(prop(&chat, "description")),
        }))
    })
}

fn run_get_updates<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut params = Vec::new();
        if let Some(lim) = opt_i64_input(ctx, "limit") {
            params.push(("limit", lim.to_string()));
        }
        if let Some(off) = opt_i64_input(ctx, "offset") {
            params.push(("offset", off.to_string()));
        }
        let path = if params.is_empty() {
            "/getUpdates".to_string()
        } else {
            format!("/getUpdates?{}", build_query(&params))
        };
        let raw = tg_req(ctx, "GET", &path, None, true, None).await?;
        let updates: Vec<Value> = raw
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|u| {
                        let mut m = match as_obj_or_empty(Some(u)) {
                            Value::Object(map) => map,
                            _ => Map::new(),
                        };
                        let uid = f64_to_json(num_val(m.get("update_id"), 0.0));
                        m.insert("update_id".to_string(), uid);
                        Value::Object(m)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let count = updates.len();
        Ok(json!({ "updates": updates, "count": count }))
    })
}

fn run_send_message<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let chat_in = req_str_input(ctx, "chatId");
        let mut body = Map::new();
        body.insert("chat_id".to_string(), json!(chat_in));
        body.insert("text".to_string(), json!(req_str_input(ctx, "text")));
        if let Some(pm) = ctx.inputs.get("parseMode").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            body.insert("parse_mode".to_string(), json!(pm));
        }
        let msg = tg_req(ctx, "POST", "/sendMessage", Some(&Value::Object(body)), false, Some(false)).await?;
        let mid_val = written_id(VENDOR, NAME, prop(&msg, "message_id"))?;
        let chat_id_raw = prop(&msg, "chat").and_then(|c| prop(c, "id")).filter(|v| !v.is_null());
        let chat_out = match chat_id_raw {
            Some(v) => str_val(Some(v), ""),
            None => chat_in.to_string(),
        };
        Ok(json!({
            "messageId": f64_to_json(num_val(Some(&mid_val), 0.0)),
            "chatId": chat_out,
            "date": f64_to_json(num_val(prop(&msg, "date"), 0.0)),
        }))
    })
}

fn run_send_photo<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let chat_in = req_str_input(ctx, "chatId");
        let mut body = Map::new();
        body.insert("chat_id".to_string(), json!(chat_in));
        body.insert("photo".to_string(), json!(req_str_input(ctx, "photo")));
        if let Some(cap) = ctx.inputs.get("caption").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            body.insert("caption".to_string(), json!(cap));
        }
        let msg = tg_req(ctx, "POST", "/sendPhoto", Some(&Value::Object(body)), false, Some(false)).await?;
        let mid_val = written_id(VENDOR, NAME, prop(&msg, "message_id"))?;
        let chat_id_raw = prop(&msg, "chat").and_then(|c| prop(c, "id")).filter(|v| !v.is_null());
        let chat_out = match chat_id_raw {
            Some(v) => str_val(Some(v), ""),
            None => chat_in.to_string(),
        };
        Ok(json!({
            "messageId": f64_to_json(num_val(Some(&mid_val), 0.0)),
            "chatId": chat_out,
            "date": f64_to_json(num_val(prop(&msg, "date"), 0.0)),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("telegram.telegram_get_chat", 1, RepeatSafety::ReadOnly, run_get_chat),
        action_entry("telegram.telegram_get_updates", 1, RepeatSafety::ReadOnly, run_get_updates),
        action_entry("telegram.telegram_send_message", 1, RepeatSafety::Unsafe, run_send_message),
        action_entry("telegram.telegram_send_photo", 1, RepeatSafety::Unsafe, run_send_photo),
    ]
}
