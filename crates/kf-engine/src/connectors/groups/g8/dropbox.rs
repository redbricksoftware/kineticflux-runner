//! Group G8: Dropbox (5 actions).
//! - `dropbox.dropbox_upload_file@3` (dynamic repeatSafety)
//! - `dropbox.dropbox_download_file@3`
//! - `dropbox.dropbox_list_folder@1`
//! - `dropbox.dropbox_delete@2`
//! - `dropbox.dropbox_api_request@1`

use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::components::r2a_steps::FILE_HANDLE_MAX_BYTES;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, list_in, opt_bool_input, opt_i64_input, opt_str_input,
    req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, file_handle_bytes, g8_passthrough, http_header_safe_json, is_node_network_msg,
    js_str, make_err, status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_record, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "dropbox";
const NAME: &str = "Dropbox";
const RPC_BASE: &str = "https://api.dropboxapi.com/2";
const CONTENT_BASE: &str = "https://content.dropboxapi.com/2";

fn redact_dropbox(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)Authorization:\s*Bearer\s+[^\s,]+").unwrap())
        .replace_all(s, "Authorization: Bearer [REDACTED]");
    RE2.get_or_init(|| Regex::new(r"(?i)Bearer\s+[A-Za-z0-9_\-.]{20,}").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]")
        .into_owned()
}

fn download_max_bytes() -> usize {
    crate::settings::settings().dropbox_download_max_bytes
}

fn wrap_dropbox_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
) -> ConnectorError {
    let err_summary = data
        .and_then(|d| prop(d, "error_summary"))
        .and_then(Value::as_str);
    let raw_msg = err_summary
        .or_else(|| data.and_then(|d| prop(d, "message")).and_then(Value::as_str))
        .map(str::to_string)
        .unwrap_or_else(|| format!("HTTP {status}"));
    let message = redact_dropbox(&raw_msg);
    if is_node_network_msg(&message) {
        return make_err("CONNECTOR_NETWORK_ERROR", VENDOR, message, Some(status), true, None);
    }
    match status {
        401 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Invalid or revoked Dropbox access token — reconnect your Dropbox account."
                .to_string(),
            Some(status),
            false,
            None,
        ),
        409 => {
            let low = err_summary.unwrap_or("").to_ascii_lowercase();
            let msg = if low.contains("not_found") || low.contains("path/not_found") {
                format!("Dropbox path not found: {message}")
            } else {
                message
            };
            make_err("CONNECTOR_API_ERROR", VENDOR, msg, Some(status), false, None)
        }
        429 => {
            let ra = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
            make_err(
                "CONNECTOR_RATE_LIMITED",
                VENDOR,
                "Dropbox rate limit reached — retry shortly.".to_string(),
                Some(status),
                true,
                ra,
            )
        }
        400 | 403 | 404 => make_err(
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

fn upload_repeat_safety(inputs: &Value) -> RepeatSafety {
    let mode = inputs.get("mode").and_then(Value::as_str);
    let autorename = inputs.get("autorename").and_then(Value::as_bool) == Some(true);
    if mode != Some("overwrite") && autorename {
        RepeatSafety::Unsafe
    } else {
        RepeatSafety::Idempotent
    }
}

fn token(ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    Ok(cred_str(conn, "apiKey").to_string())
}

async fn dropbox_rpc(
    ctx: &ConnectorContext<'_>,
    endpoint: &str,
    body: &Value,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let tok = token(ctx)?;
    let url = format!("{RPC_BASE}/{endpoint}");
    let auth = [ConnectorAuth::Bearer(tok)];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        "POST",
        &auth,
        &[],
        None,
        Some(body),
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        return Err(wrap_dropbox_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            ctx.now_ms(),
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Ok(Value::Null);
    }
    let empty = crate::input_schema::js_trim(&reply.text).is_empty();
    let val = reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, empty))?;
    if val.is_null() && writes {
        return Err(unreadable_answer(VENDOR, NAME, true, empty));
    }
    Ok(val)
}

fn run_upload_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let tok = token(ctx)?;
        let path = req_str_input(ctx, "path");
        let mode = opt_str_input(ctx, "mode").unwrap_or("add");
        let autorename = opt_bool_input(ctx, "autorename").unwrap_or(false);
        let file_val = ctx.inputs.get("file").unwrap_or(&Value::Null);
        let bytes = file_handle_bytes(file_val).ok_or_else(|| {
            ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, "Invalid file input")
        })?;
        if bytes.len() > FILE_HANDLE_MAX_BYTES {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!(
                    "File size {} exceeds maximum {} bytes",
                    bytes.len(),
                    FILE_HANDLE_MAX_BYTES
                ),
            ));
        }
        let api_arg = http_header_safe_json(&json!({
            "path": path,
            "mode": mode,
            "autorename": autorename,
        }));
        let url = format!("{CONTENT_BASE}/files/upload");
        let auth = [ConnectorAuth::Bearer(tok)];
        let writes_unsafe = mode != "overwrite" && autorename;
        let reply = fetch_g8(
            VENDOR,
            ctx,
            &url,
            "POST",
            &auth,
            &[
                ("content-type", "application/octet-stream"),
                ("dropbox-api-arg", &api_arg),
            ],
            None,
            None,
            Some(Bytes::from(bytes)),
            false,
            DEFAULT_TIMEOUT_MS,
            None,
            writes_unsafe,
        )
        .await?;
        if reply.status >= 400 {
            return Err(wrap_dropbox_http(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        if reply.status == 204 || reply.status == 205 {
            return Err(unreadable_answer(VENDOR, NAME, true, true));
        }
        let empty = crate::input_schema::js_trim(&reply.text).is_empty();
        let data = reply
            .json
            .ok_or_else(|| unreadable_answer(VENDOR, NAME, true, empty))?;
        if data.is_null() {
            return Err(unreadable_answer(VENDOR, NAME, true, empty));
        }
        let id = written_id(VENDOR, NAME, Some(&Value::String(js_str(prop(&data, "id")))))?;
        let name = js_str(prop(&data, "name"));
        let out_path = prop(&data, "path_display")
            .filter(|v| !v.is_null())
            .or_else(|| prop(&data, "path_lower").filter(|v| !v.is_null()))
            .map(|v| js_str(Some(v)))
            .unwrap_or_else(|| path.to_string());
        let size = prop(&data, "size")
            .and_then(|v| if v.is_number() { Some(v.clone()) } else { None })
            .unwrap_or_else(|| json!(0));
        let content_hash = prop(&data, "content_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(json!({
            "id": id,
            "name": name,
            "path": out_path,
            "size": size,
            "contentHash": content_hash,
        }))
    })
}

fn run_download_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let tok = token(ctx)?;
        let path = req_str_input(ctx, "path");
        let api_arg = http_header_safe_json(&json!({ "path": path }));
        let url = format!("{CONTENT_BASE}/files/download");
        let auth = [ConnectorAuth::Bearer(tok)];
        let cap = download_max_bytes();
        let reply = fetch_g8(
            VENDOR,
            ctx,
            &url,
            "POST",
            &auth,
            &[("dropbox-api-arg", &api_arg)],
            None,
            None,
            None,
            false,
            DEFAULT_TIMEOUT_MS,
            Some(cap),
            false,
        )
        .await?;
        if reply.status >= 400 {
            return Err(wrap_dropbox_http(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        if reply.raw_body.len() > FILE_HANDLE_MAX_BYTES {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!(
                    "Downloaded file size {} exceeds maximum {} bytes",
                    reply.raw_body.len(),
                    FILE_HANDLE_MAX_BYTES
                ),
            ));
        }
        let meta = reply
            .headers
            .get("dropbox-api-result")
            .and_then(|s| crate::raw_json::parse_json_slice_js(s.as_bytes()).ok())
            .unwrap_or_else(|| json!({}));
        let name = js_str(prop(&meta, "name"));
        let size = prop(&meta, "size")
            .and_then(|v| if v.is_number() { Some(v.clone()) } else { None })
            .unwrap_or_else(|| json!(0));
        let id = js_str(prop(&meta, "id"));
        let bytes_len = reply.raw_body.len();
        let b64 = B64_STD.encode(&reply.raw_body);
        Ok(json!({
            "file": {
                "handleType": "file",
                "bytes": b64,
                "filename": name,
                "mimeType": "application/octet-stream",
                "sizeBytes": bytes_len,
            },
            "name": name,
            "size": size,
            "id": id,
        }))
    })
}

fn run_list_folder<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let path = opt_str_input(ctx, "path").unwrap_or("");
        let recursive = opt_bool_input(ctx, "recursive").unwrap_or(false);
        let limit = opt_i64_input(ctx, "limit").unwrap_or(100);
        let body = json!({
            "path": path,
            "recursive": recursive,
            "limit": limit,
        });
        let data = dropbox_rpc(ctx, "files/list_folder", &body, false).await?;
        let raw_entries = list_in(VENDOR, NAME, prop(&data, "entries"))?;
        let mut entries = Vec::with_capacity(raw_entries.len());
        for e in raw_entries {
            let mut obj = Map::new();
            obj.insert("id".to_string(), json!(js_str(prop(e, "id"))));
            obj.insert("name".to_string(), json!(js_str(prop(e, "name"))));
            let p = prop(e, "path_display")
                .filter(|v| !v.is_null())
                .or_else(|| prop(e, "path_lower").filter(|v| !v.is_null()));
            obj.insert("path".to_string(), json!(js_str(p)));
            let tag = if prop(e, ".tag").and_then(Value::as_str) == Some("folder") {
                "folder"
            } else {
                "file"
            };
            obj.insert("type".to_string(), json!(tag));
            if let Some(sz) = prop(e, "size").filter(|v| v.is_number()) {
                obj.insert("size".to_string(), sz.clone());
            }
            entries.push(Value::Object(obj));
        }
        let has_more = prop(&data, "has_more")
            .map(|v| match v {
                Value::Bool(b) => *b,
                Value::Null => false,
                Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
                Value::String(s) => !s.is_empty(),
                Value::Array(_) | Value::Object(_) => true,
            })
            .unwrap_or(false);
        let cursor = js_str(prop(&data, "cursor"));
        Ok(json!({
            "entries": entries,
            "hasMore": has_more,
            "cursor": cursor,
        }))
    })
}

fn run_delete<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let path = req_str_input(ctx, "path");
        let data = dropbox_rpc(ctx, "files/delete_v2", &json!({ "path": path }), true).await?;
        let meta = as_record(prop(&data, "metadata").filter(|v| !v.is_null()).unwrap_or(&data));
        let name_val = written_id(VENDOR, NAME, Some(&Value::String(js_str(meta.get("name")))))?;
        let out_path = meta
            .get("path_display")
            .filter(|v| !v.is_null())
            .or_else(|| meta.get("path_lower").filter(|v| !v.is_null()))
            .map(|v| js_str(Some(v)))
            .unwrap_or_else(|| path.to_string());
        let tag = if meta.get(".tag").and_then(Value::as_str) == Some("folder") {
            "folder"
        } else {
            "file"
        };
        Ok(json!({
            "name": name_val,
            "path": out_path,
            "type": tag,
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
            RPC_BASE,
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
        ConnectorStepEntry {
            component_id: "dropbox.dropbox_upload_file",
            version: 3,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(upload_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(run_upload_file),
        },
        action_entry(
            "dropbox.dropbox_download_file",
            3,
            RepeatSafety::ReadOnly,
            run_download_file,
        ),
        action_entry(
            "dropbox.dropbox_list_folder",
            1,
            RepeatSafety::ReadOnly,
            run_list_folder,
        ),
        action_entry(
            "dropbox.dropbox_delete",
            2,
            RepeatSafety::Idempotent,
            run_delete,
        ),
        passthrough_entry("dropbox.dropbox_api_request", 1, run_api_request),
    ]
}
