//! Group G3: Slack (6 actions, replacing `@slack/web-api` over guarded HTTP).

use std::collections::HashMap;
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, cred_str, opt_i64_input, opt_nonempty_str, opt_present_str, opt_str_input,
    opt_truthy_str, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g3::common::{
    g3_str, g3_transport_err, resolve_g3_conn, send_g3_http,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "slack";
const DISPLAY: &str = "Slack";
const BASE: &str = "https://slack.com/api";
const EXPECTED_AUTH: &[&str] = &["BOT_TOKEN"];

fn apply_slack_auth(
    conn: &crate::runtime_services::ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "botToken")))],
        Vec::new(),
    ))
}

const SLACK_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Slack API Request",
    base_url: BASE,
    auth_types: EXPECTED_AUTH,
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_slack_auth,
};

fn redact_slack(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)x(?:ox[a-z]|app)-[A-Za-z0-9-]+").unwrap())
        .replace_all(s, "[redacted-slack-token]")
        .into_owned()
}

fn is_auth_err_code(code: &str) -> bool {
    matches!(
        code,
        "not_authed"
            | "invalid_auth"
            | "token_revoked"
            | "token_expired"
            | "account_inactive"
            | "authentication_required"
            | "missing_scope"
            | "no_permission"
            | "org_login_required"
    )
}

fn encode_slack_form(pairs: &[(&str, String)]) -> String {
    use crate::connectors::passthrough::encode_uri_component;
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", encode_uri_component(k), encode_uri_component(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// A write only waits out a rate limit, and a read is also sent again after a network error
/// (`getClient` in `runner/src/connectors/slack/_shared.ts`).
async fn slack_call(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method_name: &str,
    form_pairs: &[(&str, String)],
    writes: bool,
) -> Result<Value, ConnectorError> {
    crate::connectors::rate_limit_wait::wait_out_rate_limits_inner(
        || slack_call_once(ctx, token, method_name, form_pairs, writes),
        1000,
        !writes,
        ctx.cancel_rx.clone(),
        ctx.instant_rate_limit_sleep,
    )
    .await
}

async fn slack_call_once(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method_name: &str,
    form_pairs: &[(&str, String)],
    writes: bool,
) -> Result<Value, ConnectorError> {
    let auth = ConnectorAuth::Bearer(token.to_string());
    let body_str = encode_slack_form(form_pairs);
    let url = format!("{BASE}/{method_name}");
    let mut hdrs = HashMap::new();
    hdrs.insert("Accept".to_string(), "application/json".to_string());
    hdrs.insert("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string());
    let reply = send_g3_http(
        ctx,
        "POST",
        &url,
        hdrs,
        Some(Bytes::from(body_str.clone().into_bytes())),
        Some(&auth),
    )
    .await
    .map_err(|e| g3_transport_err(VENDOR, e, writes))?;
    if reply.status == 429 {
        if let Some(ra_raw) = reply.headers.get("retry-after") {
            if ra_raw.trim().parse::<f64>().is_err() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("Retry header did not contain a valid timeout (url: {url}, retry-after header: {ra_raw})"),
                ));
            }
        }
        let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", VENDOR, "rate_limited");
        e.retryable = true;
        e.retry_after_ms = parse_retry_after_ms_at(reply.headers.get("retry-after").map(String::as_str), ctx.now_ms());
        e.status = Some(429);
        return Err(e);
    }
    if reply.status == 401 || reply.status == 403 {
        let mut e = ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, format!("HTTP {}", reply.status));
        e.status = Some(reply.status);
        return Err(e);
    }
    if reply.status >= 400 {
        let code = if reply.status >= 500 { "CONNECTOR_NETWORK_ERROR" } else { "CONNECTOR_API_ERROR" };
        let mut e = ConnectorError::plain(code, VENDOR, format!("HTTP {}", reply.status));
        e.retryable = reply.status >= 500;
        e.status = Some(reply.status);
        return Err(e);
    }
    if reply.body.is_empty() {
        return Err(unreadable_answer(VENDOR, DISPLAY, writes, writes));
    }
    let val: Value = serde_json::from_slice(&reply.body)
        .map_err(|_| unreadable_answer(VENDOR, DISPLAY, writes, false))?;
    if matches!(val, Value::Null) {
        let mut e = ConnectorError::plain(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            "A request error occurred: Cannot read properties of null (reading 'response_metadata')",
        );
        e.retryable = true;
        return Err(e);
    }
    if matches!(val, Value::String(_) | Value::Number(_) | Value::Bool(_)) {
        let js_type = match val {
            Value::String(_) => "string",
            Value::Number(_) => "number",
            Value::Bool(_) => "boolean",
            _ => "object",
        };
        let js_repr = match &val {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let mut e = ConnectorError::plain(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            format!("A request error occurred: Cannot create property 'response_metadata' on {js_type} '{js_repr}'"),
        );
        e.retryable = true;
        return Err(e);
    }
    if !val.is_object() {
        return Err(unreadable_answer(VENDOR, DISPLAY, writes, false));
    }
    match val.get("ok") {
        Some(Value::Bool(true)) => {}
        Some(Value::String(s)) if !s.is_empty() => {}
        Some(Value::Number(n)) if n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()) => {}
        Some(Value::Array(_)) | Some(Value::Object(_)) => {}
        _ => {
            // Falsy `ok` (false, "", 0, null, missing): require a valid single-word Slack error code.
            let Some(err_code) = val.get("error").and_then(Value::as_str).filter(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
            }) else {
                return Err(unreadable_answer(VENDOR, DISPLAY, writes, false));
            };
            let safe = redact_slack(err_code);
            let code = if is_auth_err_code(err_code) {
                "CONNECTOR_AUTH_FAILED"
            } else if err_code == "ratelimited" {
                "CONNECTOR_RATE_LIMITED"
            } else {
                "CONNECTOR_API_ERROR"
            };
            let mut e = ConnectorError::plain(code, VENDOR, safe);
            e.retryable = err_code == "ratelimited";
            if err_code == "ratelimited" {
                e.retry_after_ms = prop(&val, "response_metadata")
                    .and_then(|m| m.get("retryAfter"))
                    .and_then(Value::as_f64)
                    .filter(|n| n.is_finite())
                    .map(|s| s as u64 * 1000)
                    .or_else(|| parse_retry_after_ms_at(reply.headers.get("retry-after").map(String::as_str), ctx.now_ms()));
            }
            return Err(e);
        }
    }
    Ok(val)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&SLACK_PT, ctx).await })
}

fn run_add_reaction<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let pairs = vec![
            ("channel", req_str_input(ctx, "channel").to_string()),
            ("timestamp", req_str_input(ctx, "timestamp").to_string()),
            ("name", req_str_input(ctx, "name").to_string()),
        ];
        slack_call(ctx, cred_str(conn, "botToken"), "reactions.add", &pairs, true).await?;
        Ok(json!({ "ok": true }))
    })
}

fn run_get_user_info<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let pairs = vec![("user", req_str_input(ctx, "user").to_string())];
        let data = slack_call(ctx, cred_str(conn, "botToken"), "users.info", &pairs, false).await?;
        let user = prop(&data, "user").filter(|v| !v.is_null()).ok_or_else(|| {
            ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, "User not found in response")
        })?;
        let profile = prop(user, "profile");
        let mut out = Map::new();
        let uid = match prop(user, "id") {
            Some(v) if !v.is_null() => v.clone(),
            _ => json!(req_str_input(ctx, "user")),
        };
        out.insert("id".to_string(), uid);
        out.insert("realName".to_string(), json!(g3_str(prop(user, "real_name").or_else(|| profile.and_then(|p| p.get("real_name"))))));
        out.insert("displayName".to_string(), json!(g3_str(profile.and_then(|p| p.get("display_name")))));
        out.insert("timezone".to_string(), json!(g3_str(prop(user, "tz"))));
        out.insert("statusText".to_string(), json!(g3_str(profile.and_then(|p| p.get("status_text")))));
        out.insert("statusEmoji".to_string(), json!(g3_str(profile.and_then(|p| p.get("status_emoji")))));
        if let Some(email) = profile.and_then(|p| p.get("email")).filter(|v| !v.is_null() && v.as_str() != Some("")) {
            out.insert("email".to_string(), email.clone());
        }
        out.insert("isBot".to_string(), json!(user.get("is_bot").and_then(Value::as_bool).unwrap_or(false)));
        Ok(json!({ "user": Value::Object(out) }))
    })
}

fn run_list_channels<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let mut pairs = vec![
            ("limit", opt_i64_input(ctx, "limit").unwrap_or(100).to_string()),
        ];
        if let Some(c) = opt_truthy_str(ctx, "cursor") {
            pairs.push(("cursor", c.to_string()));
        }
        let types = opt_nonempty_str(ctx, "types").unwrap_or("public_channel,private_channel");
        pairs.push(("types", types.to_string()));
        let data = slack_call(ctx, cred_str(conn, "botToken"), "conversations.list", &pairs, false).await?;
        let raw = crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, prop(&data, "channels"))?;
        let channels: Vec<Value> = raw
            .iter()
            .map(|c| {
                json!({
                    "id": g3_str(prop(c, "id")),
                    "name": g3_str(prop(c, "name")),
                    "isPrivate": c.get("is_private").and_then(Value::as_bool).unwrap_or(false),
                    "isMember": c.get("is_member").and_then(Value::as_bool).unwrap_or(false),
                })
            })
            .collect();
        if matches!(data.get("response_metadata"), Some(Value::Null)) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of null (reading 'warnings')",
            ));
        }
        let next_cursor = prop(&data, "response_metadata")
            .and_then(|m| m.get("next_cursor"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let mut out = Map::new();
        out.insert("channels".to_string(), Value::Array(channels));
        if let Some(nc) = next_cursor {
            out.insert("nextCursor".to_string(), json!(nc));
        }
        Ok(Value::Object(out))
    })
}

fn run_post_message<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let mut pairs = vec![
            ("channel", req_str_input(ctx, "channel").to_string()),
            ("text", req_str_input(ctx, "text").to_string()),
        ];
        if let Some(t) = opt_present_str(ctx, "threadTs") {
            pairs.push(("thread_ts", t.to_string()));
        }
        if let Some(b) = ctx.inputs.get("blocks").filter(|v| !v.is_null()) {
            pairs.push(("blocks", serde_json::to_string(b).unwrap_or_default()));
        }
        let data = slack_call(ctx, cred_str(conn, "botToken"), "chat.postMessage", &pairs, true).await?;
        let ts = crate::connectors::groups::g2::common::written_id(VENDOR, DISPLAY, prop(&data, "ts"))?;
        let in_channel = req_str_input(ctx, "channel");
        let resp_channel = match prop(&data, "channel") {
            None | Some(Value::Null) => in_channel.to_string(),
            Some(v) => g3_str(Some(v)),
        };
        Ok(json!({
            "ts": ts,
            "channel": resp_channel,
        }))
    })
}

async fn upload_one_channel(
    ctx: &ConnectorContext<'_>,
    token: &str,
    filename: &str,
    file_bytes: &[u8],
    channel_id: Option<&str>,
) -> Result<(String, Option<String>), ConnectorError> {
    let get_url_data = slack_call(
        ctx,
        token,
        "files.getUploadURLExternal",
        &[
            ("filename", filename.to_string()),
            ("length", file_bytes.len().to_string()),
        ],
        true,
    )
    .await?;
    let upload_url = match prop(&get_url_data, "upload_url") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::Number(_)) | Some(Value::Bool(_)) | Some(Value::Object(_)) | Some(Value::Array(_)) => {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "url.endsWith is not a function",
            ));
        }
        _ => {
            let fid_disp = prop(&get_url_data, "file_id")
                .and_then(Value::as_str)
                .unwrap_or("undefined");
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("No upload url found for file (id: {fid_disp}, filename: {filename}"),
            ));
        }
    };
    let file_id = g3_str(prop(&get_url_data, "file_id"));
    let boundary = crate::connectors::helpers::new_boundary();
    let mut mp = Vec::new();
    mp.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    mp.extend_from_slice(
        b"Content-Disposition: form-data; name=\"body\"; filename=\"Untitled\"\r\nContent-Type: application/octet-stream\r\n\r\n",
    );
    mp.extend_from_slice(file_bytes);
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let auth = ConnectorAuth::Bearer(token.to_string());
    let mut up_hdrs = HashMap::new();
    up_hdrs.insert("Accept".to_string(), "application/json".to_string());
    up_hdrs.insert(
        "Content-Type".to_string(),
        format!("multipart/form-data; boundary={boundary}"),
    );
    let up_reply = send_g3_http(ctx, "POST", &upload_url, up_hdrs, Some(Bytes::from(mp)), Some(&auth))
        .await
        .map_err(|e| g3_transport_err(VENDOR, e, true))?;
    if up_reply.status >= 400 {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("HTTP {}", up_reply.status),
        ));
    }
    let files_meta = json!([{ "id": file_id, "title": filename }]);
    let mut complete_pairs = vec![("files", serde_json::to_string(&files_meta).unwrap())];
    if let Some(ch) = channel_id {
        complete_pairs.push(("channel_id", ch.to_string()));
        if let Some(ic) = opt_truthy_str(ctx, "initialComment") {
            complete_pairs.push(("initial_comment", ic.to_string()));
        }
        if let Some(ts) = opt_truthy_str(ctx, "threadTs") {
            complete_pairs.push(("thread_ts", ts.to_string()));
        }
    } else if let Some(ic) = opt_truthy_str(ctx, "initialComment") {
        complete_pairs.push(("initial_comment", ic.to_string()));
    }
    let complete = slack_call(ctx, token, "files.completeUploadExternal", &complete_pairs, true).await?;
    let first = prop(&complete, "files")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .filter(|v| v.is_object());
    let Some(final_id) = first.and_then(|f| f.get("id")).and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Slack files.uploadV2 returned an unexpected response shape (no uploaded file id)",
        ));
    };
    let permalink = first
        .and_then(|f| f.get("permalink"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok((final_id.to_string(), permalink))
}

fn uploaded_in_part(
    err: ConnectorError,
    channels: &[String],
    done: &[(String, Option<String>)],
) -> ConnectorError {
    let done_str = done
        .iter()
        .enumerate()
        .map(|(i, (file_id, _))| format!("{} ({file_id})", channels[i]))
        .collect::<Vec<_>>()
        .join(", ");
    let failed = &channels[done.len()];
    let later = &channels[done.len() + 1..];
    let later_clause = if later.is_empty() {
        String::new()
    } else {
        let verb = if later.len() > 1 { "were" } else { "was" };
        format!(", and {} {verb} not tried", later.join(", "))
    };
    let text = format!(
        "The file is in {done_str}. The upload to {failed} failed{later_clause}: {}",
        redact_slack(&err.message)
    );
    ConnectorError {
        code: err.code,
        vendor: VENDOR.to_string(),
        message: text,
        retryable: false,
        repeat_unsafe: true,
        status: None,
        retry_after_ms: None,
        vendor_error: err.vendor_error,
    }
}

fn file_entry_json(file_id: &str, permalink: Option<&str>) -> Value {
    let mut entry = Map::new();
    entry.insert("fileId".to_string(), json!(file_id));
    if let Some(p) = permalink {
        entry.insert("permalink".to_string(), json!(p));
    }
    Value::Object(entry)
}

fn run_upload_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let token = cred_str(conn, "botToken");
        let file_obj_name = ctx
            .inputs
            .get("file")
            .and_then(Value::as_object)
            .and_then(|o| o.get("filename"))
            .and_then(Value::as_str)
            .unwrap_or("file");
        let raw_fn = opt_str_input(ctx, "filename").unwrap_or("");
        let trimmed_fn = crate::input_schema::js_trim(raw_fn);
        let filename = if !trimmed_fn.is_empty() {
            trimmed_fn
        } else {
            file_obj_name
        };
        let file_bytes: Vec<u8> = ctx
            .inputs
            .get("file")
            .or_else(|| ctx.inputs.get("content"))
            .map(crate::connectors::helpers::extract_file_bytes)
            .unwrap_or_default();
        let channels: Vec<String> = match ctx.inputs.get("channels") {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(crate::input_schema::js_trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
            Some(Value::String(s)) => s
                .split(',')
                .map(crate::input_schema::js_trim)
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .collect(),
            _ => opt_nonempty_str(ctx, "channel")
                .map(|c| vec![c.to_string()])
                .unwrap_or_default(),
        };
        let results: Vec<(String, Option<String>)> = if channels.is_empty() {
            vec![upload_one_channel(ctx, token, filename, &file_bytes, None).await?]
        } else {
            let mut done: Vec<(String, Option<String>)> = Vec::with_capacity(channels.len());
            for ch in &channels {
                match upload_one_channel(ctx, token, filename, &file_bytes, Some(ch.as_str())).await {
                    Ok(item) => {
                        done.push(item);
                        if let Some(ref scope) = ctx.http_opts.effect_scope {
                            scope.note_write_applied();
                        }
                    }
                    Err(err) => {
                        return Err(if !done.is_empty() {
                            uploaded_in_part(err, &channels, &done)
                        } else {
                            err
                        });
                    }
                }
            }
            done
        };
        let (first_id, first_permalink) = &results[0];
        let files: Vec<Value> = results
            .iter()
            .map(|(id, p)| file_entry_json(id, p.as_deref()))
            .collect();
        let mut out = Map::new();
        out.insert("fileId".to_string(), json!(first_id));
        if let Some(p) = first_permalink {
            out.insert("permalink".to_string(), json!(p));
        }
        out.insert("files".to_string(), Value::Array(files));
        Ok(Value::Object(out))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("slack.slack_api_request", 1, run_api_request),
        action_entry("slack.slack_add_reaction", 1, RepeatSafety::Idempotent, run_add_reaction),
        action_entry("slack.slack_get_user_info", 2, RepeatSafety::ReadOnly, run_get_user_info),
        action_entry("slack.slack_list_channels", 1, RepeatSafety::ReadOnly, run_list_channels),
        action_entry("slack.slack_post_message", 2, RepeatSafety::Unsafe, run_post_message),
        action_entry("slack.slack_upload_file", 3, RepeatSafety::Unsafe, run_upload_file),
    ]
}
