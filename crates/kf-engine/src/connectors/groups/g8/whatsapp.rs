//! Group G8: WhatsApp (5 actions).
//! - `whatsapp.whatsapp_send_message@1`
//! - `whatsapp.whatsapp_send_template@1`
//! - `whatsapp.whatsapp_send_media@1`
//! - `whatsapp.whatsapp_mark_read@1`
//! - `whatsapp.whatsapp_api_request@1`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_bool_input, opt_str_input, opt_truthy_str, path_seg,
    req_str_input, written_id,
};
use crate::connectors::groups::g8::common::{
    assert_done, fetch_g8, g8_passthrough, js_str, make_err, read_json_g8, redact_meta_creds,
    redact_meta_token_shape, status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "whatsapp";
const NAME: &str = "WhatsApp";
const BASE: &str = "https://graph.facebook.com/v23.0";

fn redact_whatsapp(s: &str) -> String {
    redact_meta_token_shape(&redact_meta_creds(s))
}

fn wrap_whatsapp_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
) -> ConnectorError {
    let err_obj = data.and_then(|d| prop(d, "error"));
    let code_num = err_obj
        .and_then(|e| prop(e, "code"))
        .and_then(|c| c.as_i64().or_else(|| c.as_f64().map(|f| f as i64)));
    let msg_part = err_obj
        .and_then(|e| prop(e, "message"))
        .and_then(Value::as_str);
    let details_part = err_obj
        .and_then(|e| prop(e, "error_data"))
        .and_then(|d| prop(d, "details"))
        .and_then(Value::as_str);
    let combined = match (msg_part, details_part) {
        (Some(m), Some(d)) if d != m => format!("{m} — {d}"),
        (Some(m), _) => m.to_string(),
        (None, Some(d)) => d.to_string(),
        (None, None) => data
            .and_then(|d| prop(d, "message"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("HTTP {status}")),
    };
    let message = redact_whatsapp(&combined);
    if matches!(
        code_num,
        Some(4 | 80007 | 130429 | 131048 | 131056 | 133016)
    ) {
        let ra = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
        return make_err(
            "CONNECTOR_RATE_LIMITED",
            VENDOR,
            message,
            Some(status),
            true,
            ra,
        );
    }
    if matches!(code_num, Some(190 | 200 | 10 | 3)) {
        return make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            message,
            Some(status),
            false,
            None,
        );
    }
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
        _ => {
            let (code, retryable) = status_failure_code(status);
            make_err(code, VENDOR, message, Some(status), retryable, None)
        }
    }
}

fn pick_phone_number_id(ctx: &ConnectorContext<'_>, default_id: &str) -> Result<String, ConnectorError> {
    let override_id = opt_str_input(ctx, "phoneNumberId")
        .map(js_trim)
        .unwrap_or("");
    let chosen = if !override_id.is_empty() {
        override_id
    } else {
        default_id
    };
    static RE_PHONE_ID: OnceLock<Regex> = OnceLock::new();
    if !RE_PHONE_ID
        .get_or_init(|| Regex::new(r"^\d{1,32}$").unwrap())
        .is_match(chosen)
    {
        let preview: String = chosen.chars().take(64).collect();
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "Invalid WhatsApp Phone Number ID — expected a numeric Meta object id, got '{}'",
                redact_whatsapp(&preview)
            ),
        ));
    }
    path_seg(VENDOR, "phoneNumberId", chosen)
}

fn assert_recipient(value: &str) -> Result<String, ConnectorError> {
    let trimmed = js_trim(value);
    static RE_RECIP: OnceLock<Regex> = OnceLock::new();
    if !RE_RECIP
        .get_or_init(|| Regex::new(r"^\+?[0-9]{6,20}$").unwrap())
        .is_match(trimmed)
    {
        let preview: String = trimmed.chars().take(32).collect();
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Invalid recipient phone number — expected E.164 digits with an optional leading '+', got '{preview}'"),
        ));
    }
    Ok(trimmed.to_string())
}

fn to_template_parameters(val: Option<&Value>) -> Vec<String> {
    let Some(v) = val else {
        return Vec::new();
    };
    match v {
        Value::Null => Vec::new(),
        Value::String(s) => {
            if s.is_empty() {
                return Vec::new();
            }
            let trimmed = js_trim(s);
            if trimmed.starts_with('[') {
                match crate::raw_json::parse_json_slice_js(trimmed.as_bytes()) {
                    Ok(Value::Array(arr)) => extract_param_array(&arr),
                    Ok(_) => Vec::new(),
                    Err(_) => vec![trimmed.to_string()],
                }
            } else {
                vec![s.clone()]
            }
        }
        Value::Number(_) | Value::Bool(_) => vec![js_str(Some(v))],
        Value::Array(arr) => extract_param_array(arr),
        Value::Object(_) => Vec::new(),
    }
}

fn extract_param_array(arr: &[Value]) -> Vec<String> {
    arr.iter()
        .filter_map(|item| match item {
            Value::String(s) => Some(s.clone()),
            Value::Number(_) | Value::Bool(_) => Some(js_str(Some(item))),
            _ => None,
        })
        .collect()
}

fn read_send_result(data: &Value) -> Result<Value, ConnectorError> {
    let first_msg = prop(data, "messages")
        .map(as_array)
        .and_then(|a| a.first());
    let first_contact = prop(data, "contacts")
        .map(as_array)
        .and_then(|a| a.first());
    let msg_id = written_id(
        VENDOR,
        NAME,
        Some(&Value::String(
            first_msg
                .map(|m| js_str(prop(m, "id")))
                .unwrap_or_default(),
        )),
    )?;
    let wa_id = first_contact
        .map(|c| js_str(prop(c, "wa_id")))
        .unwrap_or_default();
    Ok(json!({
        "messageId": msg_id,
        "waId": wa_id,
    }))
}

async fn wa_post(
    ctx: &ConnectorContext<'_>,
    tok: &str,
    phone_id: &str,
    body: &Value,
    writes_unsafe: bool,
) -> Result<Value, ConnectorError> {
    let url = format!("{BASE}/{phone_id}/messages");
    let auth = [ConnectorAuth::Bearer(tok.to_string())];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        "POST",
        &auth,
        &[],
        Some("application/json"),
        Some(body),
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes_unsafe,
    )
    .await?;
    if reply.status >= 400 {
        return Err(wrap_whatsapp_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            ctx.now_ms(),
        ));
    }
    read_json_g8(VENDOR, NAME, true, true, &reply)
}

fn run_send_message<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let tok = cred_str(conn, "accessToken").to_string();
        let phone_id = pick_phone_number_id(ctx, cred_str(conn, "phoneNumberId"))?;
        let to = assert_recipient(req_str_input(ctx, "to"))?;
        let message = req_str_input(ctx, "message");
        let preview_url = opt_bool_input(ctx, "previewUrl") == Some(true);
        let body = json!({
            "messaging_product": "whatsapp",
            "recipient_type": "individual",
            "to": to,
            "type": "text",
            "text": {
                "preview_url": preview_url,
                "body": message,
            }
        });
        let data = wa_post(ctx, &tok, &phone_id, &body, true).await?;
        read_send_result(&data)
    })
}

fn run_send_template<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let tok = cred_str(conn, "accessToken").to_string();
        let phone_id = pick_phone_number_id(ctx, cred_str(conn, "phoneNumberId"))?;
        let to = assert_recipient(req_str_input(ctx, "to"))?;
        let template_name = req_str_input(ctx, "templateName");
        let language_code = req_str_input(ctx, "languageCode");
        let header_params = to_template_parameters(ctx.inputs.get("headerParameters"));
        let body_params = to_template_parameters(ctx.inputs.get("bodyParameters"));
        let mut components = Vec::new();
        if !header_params.is_empty() {
            let params: Vec<Value> = header_params
                .iter()
                .map(|t| json!({ "type": "text", "text": t }))
                .collect();
            components.push(json!({ "type": "header", "parameters": params }));
        }
        if !body_params.is_empty() {
            let params: Vec<Value> = body_params
                .iter()
                .map(|t| json!({ "type": "text", "text": t }))
                .collect();
            components.push(json!({ "type": "body", "parameters": params }));
        }
        let mut tpl = Map::new();
        tpl.insert("name".to_string(), json!(template_name));
        tpl.insert("language".to_string(), json!({ "code": language_code }));
        if !components.is_empty() {
            tpl.insert("components".to_string(), Value::Array(components));
        }
        let body = json!({
            "messaging_product": "whatsapp",
            "recipient_type": "individual",
            "to": to,
            "type": "template",
            "template": tpl,
        });
        let data = wa_post(ctx, &tok, &phone_id, &body, true).await?;
        read_send_result(&data)
    })
}

fn run_send_media<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let tok = cred_str(conn, "accessToken").to_string();
        let media_type = req_str_input(ctx, "mediaType");
        let media_url = opt_truthy_str(ctx, "mediaUrl");
        let media_id = opt_truthy_str(ctx, "mediaId");
        if media_url.is_some() == media_id.is_some() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Provide exactly one of Media URL or Media ID — not both, and not neither.",
            ));
        }
        let phone_id = pick_phone_number_id(ctx, cred_str(conn, "phoneNumberId"))?;
        let to = assert_recipient(req_str_input(ctx, "to"))?;
        let mut media = Map::new();
        if let Some(link) = media_url {
            media.insert("link".to_string(), json!(link));
        } else if let Some(id) = media_id {
            media.insert("id".to_string(), json!(id));
        }
        if let Some(cap) = opt_truthy_str(ctx, "caption")
            && media_type != "audio"
            && media_type != "sticker"
        {
            media.insert("caption".to_string(), json!(cap));
        }
        if let Some(fname) = opt_truthy_str(ctx, "filename")
            && media_type == "document"
        {
            media.insert("filename".to_string(), json!(fname));
        }
        let mut body = Map::new();
        body.insert("messaging_product".to_string(), json!("whatsapp"));
        body.insert("recipient_type".to_string(), json!("individual"));
        body.insert("to".to_string(), json!(to));
        body.insert("type".to_string(), json!(media_type));
        body.insert(media_type.to_string(), Value::Object(media));
        let data = wa_post(ctx, &tok, &phone_id, &Value::Object(body), true).await?;
        read_send_result(&data)
    })
}

fn run_mark_read<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let tok = cred_str(conn, "accessToken").to_string();
        let phone_id = pick_phone_number_id(ctx, cred_str(conn, "phoneNumberId"))?;
        let message_id = req_str_input(ctx, "messageId");
        let typing_indicator = opt_bool_input(ctx, "typingIndicator") == Some(true);
        let mut body = Map::new();
        body.insert("messaging_product".to_string(), json!("whatsapp"));
        body.insert("status".to_string(), json!("read"));
        body.insert("message_id".to_string(), json!(message_id));
        if typing_indicator {
            body.insert(
                "typing_indicator".to_string(),
                json!({ "type": "text" }),
            );
        }
        let data = wa_post(ctx, &tok, &phone_id, &Value::Object(body), false).await?;
        let success = prop(&data, "success");
        if success == Some(&Value::Bool(false)) {
            return Err(make_err(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "WhatsApp did not mark the message as read.".to_string(),
                None,
                false,
                None,
            ));
        }
        assert_done(VENDOR, NAME, success == Some(&Value::Bool(true)))?;
        Ok(json!({ "success": true }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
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
            "whatsapp.whatsapp_send_message",
            1,
            RepeatSafety::Unsafe,
            run_send_message,
        ),
        action_entry(
            "whatsapp.whatsapp_send_template",
            1,
            RepeatSafety::Unsafe,
            run_send_template,
        ),
        action_entry(
            "whatsapp.whatsapp_send_media",
            1,
            RepeatSafety::Unsafe,
            run_send_media,
        ),
        action_entry(
            "whatsapp.whatsapp_mark_read",
            1,
            RepeatSafety::Idempotent,
            run_mark_read,
        ),
        passthrough_entry("whatsapp.whatsapp_api_request", 1, run_api_request),
    ]
}
