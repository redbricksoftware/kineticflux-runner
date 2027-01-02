//! Group G15 — Google Cloud Storage connector (5 actions, `GOOGLE_SERVICE_ACCOUNT`).
//!
//! Reuses `g12::common::sign_rs256_jwt` for OAuth2 JWT assertion signing and
//! `g6b::mailchimp::md5_hex` for multipart upload `md5Hash`.

use std::collections::HashMap;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use serde_json::{json, Value};

use super::common::{
    assert_path_segment, assert_plain_path_segment, basename_posix, classify_g15_transport_err,
    parse_clock_utc, redact_gcs, url_search_encode, DEFAULT_TIMEOUT_MS, FILE_HANDLE_MAX_BYTES,
};
use crate::settings::settings;
use crate::connectors::groups::g12::common::sign_rs256_jwt;
use crate::connectors::groups::g14::common::{aws_creds, aws_header, cred_str};
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorError};
use crate::connectors::passthrough::encode_uri_component;
use crate::connectors::rate_limit_wait::sleep_retry_cancellable;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::http_guard::{guarded_fetch, GuardedResponse};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "gcs";
const NAME: &str = "Google Cloud Storage";
const GCS_SCOPES: &str = "https://www.googleapis.com/auth/iam https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/devstorage.full_control";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DELETE_QUERY: &str = "responseType=text&validateStatus=%28status%29+%3D%3E+%7B%0A++++++++++++++++return+%28%28status+%3E%3D+200+%26%26+status+%3C+300%29+%7C%7C+status+%3D%3D%3D+404+%7C%7C+status+%3D%3D%3D+403%29%3B%0A++++++++++++%7D";

/// `@google-cloud/storage` interpolates bucket names directly into the URL path (only characters
/// that RFC 3986/WHATWG URL path parsing encodes are percent-encoded; `,`, `;`, `+`, `&`, `[`, `]`,
/// `:`, `=` remain literal).
fn encode_gcs_bucket(bucket: &str) -> String {
    url::Url::parse(&format!("https://storage.googleapis.com/storage/v1/b/{bucket}/o"))
        .ok()
        .and_then(|u| {
            u.path()
                .strip_prefix("/storage/v1/b/")
                .and_then(|s| s.strip_suffix("/o"))
                .map(str::to_string)
        })
        .unwrap_or_else(|| encode_uri_component(bucket))
}

fn unreadable_gcs(writes: bool, empty: bool) -> ConnectorError {
    if writes {
        let mut e = ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "The answer of {NAME} could not be read, so the request may have been carried out. Look in {NAME} before you run the step again."
            ),
        );
        e.repeat_unsafe = true;
        return e;
    }
    if empty {
        let mut e = ConnectorError::plain(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            format!("The answer of {NAME} could not be read: it is empty."),
        );
        e.retryable = true;
        return e;
    }
    ConnectorError::plain(
        "CONNECTOR_API_ERROR",
        VENDOR,
        format!(
            "The answer of {NAME} could not be read: it is not what {NAME} documents. Something between the runner and {NAME} may have answered instead."
        ),
    )
}

fn classify_gcs_http_error(vendor: &str, status: u16, body: &str) -> ConnectorError {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let msg = parsed
        .as_ref()
        .and_then(|v| match v.get("error") {
            Some(Value::String(s)) => Some(s.as_str()),
            Some(Value::Object(o)) => o.get("message").and_then(Value::as_str),
            _ => v.get("message").and_then(Value::as_str),
        })
        .unwrap_or(match body {
            "" if vendor == VENDOR => "GCS request failed",
            "" => "Google refused the sign-in and gave no reason",
            said => said,
        });
    let (code, retryable) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
        429 => ("CONNECTOR_RATE_LIMITED", true),
        404 => ("CONNECTOR_API_ERROR", false),
        408 => ("CONNECTOR_NETWORK_ERROR", true),
        500..=599 => ("CONNECTOR_API_ERROR", true),
        _ => ("CONNECTOR_API_ERROR", false),
    };
    ConnectorError {
        code: code.to_string(),
        vendor: vendor.to_string(),
        message: redact_gcs(msg),
        retryable,
        repeat_unsafe: false,
        status: Some(status),
        retry_after_ms: None,
        vendor_error: None,
    }
}

/// The access token of a service account. Google's own address is used, whatever the key says.
pub async fn service_account_token(ctx: &ConnectorContext<'_>, vendor: &str, scopes: &str) -> Result<String, ConnectorError> {
    let conn = aws_creds(ctx, "GOOGLE_SERVICE_ACCOUNT")?;
    let sa_raw = cred_str(conn, "serviceAccountJson");
    let sa: Value = serde_json::from_str(sa_raw).map_err(|_| {
        ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            vendor,
            "Invalid serviceAccountJson: failed to parse JSON",
        )
    })?;
    let sa_type = sa.get("type").and_then(Value::as_str).unwrap_or("");
    if sa_type != "service_account" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            vendor,
            format!("Unsupported Google credential type: {sa_type}. Only \"service_account\" is allowed."),
        ));
    }
    let client_email = sa
        .get("client_email")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ConnectorError::plain("CONNECTOR_AUTH_FAILED", vendor, "serviceAccountJson missing client_email"))?;
    let private_key = sa
        .get("private_key")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ConnectorError::plain("CONNECTOR_AUTH_FAILED", vendor, "serviceAccountJson missing private_key"))?;

    let iat = parse_clock_utc(&(ctx.clock)()).timestamp();
    let claims = json!({
        "iss": client_email,
        "scope": scopes,
        "aud": TOKEN_URL,
        "iat": iat,
        "exp": iat + 3600,
    });
    let jwt = sign_rs256_jwt(private_key, &claims)
        .map_err(|e| ConnectorError::plain("CONNECTOR_AUTH_FAILED", vendor, redact_gcs(&e)))?;
    let body = format!(
        "grant_type={}&assertion={}",
        encode_uri_component("urn:ietf:params:oauth:grant-type:jwt-bearer"),
        encode_uri_component(&jwt),
    );
    let mut headers = HashMap::new();
    headers.insert("accept".to_string(), "application/json".to_string());
    headers.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded;charset=UTF-8".to_string(),
    );
    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
    opts.max_redirects = 0;
    opts.cancel_rx = ctx.cancel_rx.clone();

    let resp = guarded_fetch(TOKEN_URL, "POST", headers, Some(Bytes::from(body)), &opts, ctx.witness)
        .await
        .map_err(|e| classify_g15_transport_err(vendor, &e, false, redact_gcs))?;
    let text = String::from_utf8_lossy(&resp.body);
    if resp.status >= 400 {
        return Err(classify_gcs_http_error(vendor, resp.status, &text));
    }
    let parsed: Value = crate::raw_json::parse_json_slice_js(&resp.body)
        .map_err(|_| ConnectorError::plain("CONNECTOR_AUTH_FAILED", vendor, "Invalid OAuth2 token response"))?;
    parsed
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ConnectorError::plain("CONNECTOR_AUTH_FAILED", vendor, "OAuth2 token response missing access_token"))
}

/// Connection check: the first bucket of the project.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let token = mint_gcs_token(ctx).await?;
    let project = cred_str(aws_creds(ctx, "GOOGLE_SERVICE_ACCOUNT")?, "projectId");
    let url = format!("https://storage.googleapis.com/storage/v1/b?maxResults=1&project={}", url_search_encode(project));
    gcs_send(ctx, &token, "GET", &url, "application/json", &[], None, false, false).await.map(|_| ())
}

async fn mint_gcs_token(ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
    service_account_token(ctx, VENDOR, GCS_SCOPES).await
}

#[allow(clippy::too_many_arguments)]
async fn gcs_send(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method: &str,
    url: &str,
    accept: &str,
    extra_headers: &[(&str, &str)],
    body: Option<Bytes>,
    writes: bool,
    retry_read: bool,
) -> Result<GuardedResponse, ConnectorError> {
    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
    opts.max_redirects = 0;
    opts.cancel_rx = ctx.cancel_rx.clone();

    // Matches `READ_RETRY_DELAYS_MS = [1_000, 3_000]` in `runner/src/connectors/gcs/_shared.ts::tryRead`.
    const READ_RETRY_DELAYS_MS: [u64; 2] = [1_000, 3_000];
    let max_attempts = if retry_read { 3 } else { 1 };
    let mut attempt = 1usize;
    loop {
        let mut headers = HashMap::new();
        headers.insert("accept".to_string(), accept.to_string());
        headers.insert("authorization".to_string(), format!("Bearer {token}"));
        for (k, v) in extra_headers {
            headers.insert(k.to_ascii_lowercase(), (*v).to_string());
        }
        let resp = match guarded_fetch(url, method, headers, body.clone(), &opts, ctx.witness).await {
            Ok(r) => r,
            Err(e) => {
                let is_retryable_transport = matches!(
                    e,
                    crate::http_guard::HttpGuardError::PreResponseTransport(_)
                        | crate::http_guard::HttpGuardError::PostSendTransport(_)
                        | crate::http_guard::HttpGuardError::Timeout(_)
                );
                if retry_read && is_retryable_transport && attempt < max_attempts {
                    let delay_ms = READ_RETRY_DELAYS_MS[attempt - 1];
                    sleep_retry_cancellable(ctx, delay_ms)
                        .await
                        .map_err(|ce| classify_g15_transport_err(VENDOR, &ce, writes, redact_gcs))?;
                    attempt += 1;
                    continue;
                }
                return Err(classify_g15_transport_err(VENDOR, &e, writes, redact_gcs));
            }
        };
        let text = String::from_utf8_lossy(&resp.body);
        if resp.status >= 400 {
            let err = classify_gcs_http_error(VENDOR, resp.status, &text);
            if retry_read && err.retryable && attempt < max_attempts {
                let base_ms = READ_RETRY_DELAYS_MS[attempt - 1];
                let ra_ms = parse_retry_after_ms_at(
                    aws_header(&resp.headers, "retry-after"),
                    ctx.now_ms(),
                )
                .unwrap_or(0);
                let delay_ms = base_ms.max(ra_ms).min(60_000);
                sleep_retry_cancellable(ctx, delay_ms)
                    .await
                    .map_err(|ce| classify_g15_transport_err(VENDOR, &ce, writes, redact_gcs))?;
                attempt += 1;
                continue;
            }
            return Err(err);
        }
        // Retry empty 200/204 reads (mirrors `tryRead` on unreadable_nothing / unreadable_no_content).
        if retry_read
            && (resp.status == 204 || js_trim(&text).is_empty())
            && attempt < max_attempts
        {
            let delay_ms = READ_RETRY_DELAYS_MS[attempt - 1];
            sleep_retry_cancellable(ctx, delay_ms)
                .await
                .map_err(|ce| classify_g15_transport_err(VENDOR, &ce, writes, redact_gcs))?;
            attempt += 1;
            continue;
        }
        return Ok(resp);
    }
}

fn check_gcs_json_object(resp: &GuardedResponse, writes: bool) -> Result<Value, ConnectorError> {
    let text = String::from_utf8_lossy(&resp.body);
    let empty = js_trim(&text).is_empty() || resp.status == 204;
    if empty {
        return Err(unreadable_gcs(writes, true));
    }
    let parsed: Value = crate::raw_json::parse_json_slice_js(&resp.body)
        .map_err(|_| unreadable_gcs(writes, false))?;
    if !parsed.is_object() {
        return Err(unreadable_gcs(writes, false));
    }
    Ok(parsed)
}

fn run_copy<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let src_b = req_str_input(ctx, "sourceBucket");
        let src_o = req_str_input(ctx, "sourceObject");
        let dst_b = req_str_input(ctx, "destBucket");
        let dst_o = req_str_input(ctx, "destObject");
        assert_plain_path_segment(VENDOR, "sourceBucket", src_b)?;
        assert_path_segment(VENDOR, "sourceObject", src_o)?;
        assert_plain_path_segment(VENDOR, "destBucket", dst_b)?;
        assert_path_segment(VENDOR, "destObject", dst_o)?;
        let token = mint_gcs_token(ctx).await?;
        let url = format!(
            "https://storage.googleapis.com/storage/v1/b/{}/o/{}/rewriteTo/b/{}/o/{}?",
            encode_gcs_bucket(src_b),
            encode_uri_component(src_o),
            encode_gcs_bucket(dst_b),
            encode_uri_component(dst_o),
        );
        // A large object, or one that goes to another place, is copied in parts: each answer has the token for the next one.
        let mut part_url = url.clone();
        let data = loop {
            let resp = gcs_send(
                ctx,
                &token,
                "POST",
                &part_url,
                "*/*",
                &[("content-type", "application/json")],
                Some(Bytes::from_static(b"{}")),
                true,
                false,
            )
            .await?;
            let data = check_gcs_json_object(&resp, true)?;
            match data.get("rewriteToken").and_then(Value::as_str).filter(|next| !next.is_empty()) {
                Some(next) => part_url = format!("{url}rewriteToken={}", encode_uri_component(next)),
                None => break data,
            }
        };
        let resource = data
            .get("resource")
            .filter(|v| !v.is_null() && v.as_str() != Some(""))
            .ok_or_else(|| unreadable_gcs(true, false))?;
        let size = resource
            .get("size")
            .and_then(|v| match v {
                Value::String(s) => s.parse::<f64>().ok(),
                Value::Number(n) => n.as_f64(),
                _ => None,
            })
            .unwrap_or(0.0);
        Ok(json!({
            "name": dst_o,
            "bucket": dst_b,
            "size": crate::connectors::groups::g6a::common::f64_to_json(size),
        }))
    })
}

fn run_delete<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let bucket = req_str_input(ctx, "bucket");
        let obj = req_str_input(ctx, "objectName");
        assert_plain_path_segment(VENDOR, "bucket", bucket)?;
        assert_path_segment(VENDOR, "objectName", obj)?;
        let token = mint_gcs_token(ctx).await?;
        let url = format!(
            "https://storage.googleapis.com/storage/v1/b/{}/o/{}?{DELETE_QUERY}",
            encode_gcs_bucket(bucket),
            encode_uri_component(obj),
        );
        let resp = gcs_send(ctx, &token, "DELETE", &url, "application/json", &[], None, true, false).await?;
        let text = String::from_utf8_lossy(&resp.body);
        if resp.status == 204 || js_trim(&text).is_empty() {
            return Ok(json!({ "deleted": true }));
        }
        let parsed: Value = crate::raw_json::parse_json_slice_js(&resp.body)
            .map_err(|_| unreadable_gcs(true, false))?;
        if parsed.as_object().is_some_and(|m| m.is_empty()) {
            return Ok(json!({ "deleted": true }));
        }
        Err(unreadable_gcs(true, false))
    })
}

fn run_get<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let bucket = req_str_input(ctx, "bucket");
        let obj = req_str_input(ctx, "objectName");
        assert_plain_path_segment(VENDOR, "bucket", bucket)?;
        assert_path_segment(VENDOR, "objectName", obj)?;
        let token = mint_gcs_token(ctx).await?;
        let meta_url = format!(
            "https://storage.googleapis.com/storage/v1/b/{}/o/{}?",
            encode_gcs_bucket(bucket),
            encode_uri_component(obj),
        );
        let meta_resp = gcs_send(ctx, &token, "GET", &meta_url, "application/json", &[], None, false, true).await?;
        let metadata = check_gcs_json_object(&meta_resp, false)?;
        if let Some(sz) = metadata.get("size").and_then(|v| match v {
            Value::String(s) => s.parse::<usize>().ok(),
            Value::Number(n) => n.as_u64().map(|u| u as usize),
            _ => None,
        }) {
            if sz > settings().gcs_download_max_bytes {
                let mut e = ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("Object exceeds max download size of {} bytes", settings().gcs_download_max_bytes),
                );
                e.vendor_error = Some("object_too_large".to_string());
                return Err(e);
            }
        }
        let media_url = format!(
            "https://storage.googleapis.com/storage/v1/b/{}/o/{}?alt=media",
            encode_gcs_bucket(bucket),
            encode_uri_component(obj),
        );
        let media_resp = gcs_send(
            ctx,
            &token,
            "GET",
            &media_url,
            "*/*",
            &[("cache-control", "no-store")],
            None,
            false,
            true,
        )
        .await?;
        if media_resp.body.len() > settings().gcs_download_max_bytes {
            let mut e = ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Object exceeds max download size of {} bytes", settings().gcs_download_max_bytes),
            );
            e.vendor_error = Some("object_too_large".to_string());
            return Err(e);
        }
        if media_resp.body.len() > FILE_HANDLE_MAX_BYTES {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Object exceeds {FILE_HANDLE_MAX_BYTES} byte cap"),
            ));
        }
        let ct_val = metadata
            .get("contentType")
            .and_then(Value::as_str)
            .map(str::to_string);
        let mime = ct_val
            .clone()
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let size = media_resp.body.len();
        Ok(json!({
            "file": {
                "handleType": "file",
                "bytes": B64_STD.encode(&media_resp.body),
                "filename": basename_posix(obj),
                "mimeType": mime,
                "sizeBytes": size,
            },
            "contentType": ct_val.map(Value::String).unwrap_or(Value::Null),
            "metadata": metadata,
        }))
    })
}

fn run_list<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let bucket = req_str_input(ctx, "bucket");
        assert_plain_path_segment(VENDOR, "bucket", bucket)?;
        let token = mint_gcs_token(ctx).await?;
        let mut qparts = Vec::new();
        if let Some(p) = ctx.inputs.get("prefix").and_then(Value::as_str) {
            qparts.push(format!("prefix={}", url_search_encode(p)));
        }
        if let Some(d) = ctx.inputs.get("delimiter").and_then(Value::as_str) {
            qparts.push(format!("delimiter={}", url_search_encode(d)));
        }
        if let Some(m) = ctx.inputs.get("maxResults").and_then(crate::connectors::groups::g2::common::js_whole_u64) {
            qparts.push(format!("maxResults={m}"));
        }
        let page_tok = ctx
            .inputs
            .get("pageToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        if let Some(pt) = page_tok {
            qparts.push(format!("pageToken={}", url_search_encode(pt)));
        }
        qparts.push("autoPaginate=false".to_string());
        let url = format!(
            "https://storage.googleapis.com/storage/v1/b/{}/o?{}",
            encode_gcs_bucket(bucket),
            qparts.join("&"),
        );
        let resp = gcs_send(ctx, &token, "GET", &url, "*/*", &[], None, false, true).await?;
        let data = check_gcs_json_object(&resp, false)?;
        let has_known = ["items", "kind", "prefixes", "nextPageToken"]
            .iter()
            .any(|k| data.get(*k).is_some());
        if !has_known {
            return Err(unreadable_gcs(false, false));
        }
        let objects: Vec<Value> = data
            .get("items")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|it| {
                        let size = it
                            .get("size")
                            .and_then(|v| match v {
                                Value::String(s) => s.parse::<f64>().ok(),
                                Value::Number(n) => n.as_f64(),
                                _ => None,
                            })
                            .unwrap_or(0.0);
                        let updated = it
                            .get("updated")
                            .and_then(Value::as_str)
                            .unwrap_or("1970-01-01T00:00:00.000Z");
                        let ct = it
                            .get("contentType")
                            .and_then(Value::as_str)
                            .map(|s| Value::String(s.to_string()))
                            .unwrap_or(Value::Null);
                        json!({
                            "name": it.get("name").and_then(Value::as_str).unwrap_or(""),
                            "size": crate::connectors::groups::g6a::common::f64_to_json(size),
                            "updated": updated,
                            "contentType": ct,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let prefixes: Vec<Value> = data
            .get("prefixes")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter(|v| v.is_string()).cloned().collect())
            .unwrap_or_default();
        let next = data
            .get("nextPageToken")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !next.is_empty() && page_tok == Some(next) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "The answer names a page that was already read as the next page. Reading on would never end, so the step stopped.",
            ));
        }
        let mut out = serde_json::Map::new();
        out.insert("objects".into(), Value::Array(objects));
        out.insert("prefixes".into(), Value::Array(prefixes));
        out.insert("nextPageToken".into(), json!(next));
        Ok(Value::Object(out))
    })
}

fn extract_file_bytes_and_mime(val: &Value) -> (Vec<u8>, String) {
    let bytes = if let Some(b64) = val.get("bytes").and_then(|b| b.get("$bytes")).and_then(Value::as_str) {
        crate::connectors::helpers::decode_base64_forgiving(b64)
    } else if let Some(s) = val.get("bytes").and_then(Value::as_str) {
        crate::connectors::helpers::decode_base64_forgiving(s)
    } else {
        Vec::new()
    };
    let mime = val
        .get("mimeType")
        .and_then(Value::as_str)
        .unwrap_or("application/octet-stream")
        .to_string();
    (bytes, mime)
}

fn run_upload<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let bucket = req_str_input(ctx, "bucket");
        let obj = req_str_input(ctx, "objectName");
        assert_plain_path_segment(VENDOR, "bucket", bucket)?;
        assert_path_segment(VENDOR, "objectName", obj)?;
        let file = ctx.inputs.get("file").unwrap_or(&Value::Null);
        let (bytes, file_mime) = extract_file_bytes_and_mime(file);
        if bytes.len() > FILE_HANDLE_MAX_BYTES {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("File exceeds {FILE_HANDLE_MAX_BYTES} byte cap"),
            ));
        }
        let ct = ctx
            .inputs
            .get("contentType")
            .and_then(Value::as_str)
            .unwrap_or(&file_mime);
        let md5_hex = crate::connectors::groups::g6b::mailchimp::md5_hex(&bytes);
        let md5_raw = hex::decode(&md5_hex).unwrap_or_default();
        let md5_b64 = B64_STD.encode(&md5_raw);
        let token = mint_gcs_token(ctx).await?;
        let boundary = crate::connectors::helpers::new_boundary();
        let meta_json = serde_json::to_string(&json!({
            "name": obj,
            "contentType": ct,
            "md5Hash": md5_b64,
        }))
        .unwrap_or_default();
        let mut body = Vec::with_capacity(bytes.len() + meta_json.len() + 256);
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{meta_json}\r\n--{boundary}\r\nContent-Type: {ct}\r\n\r\n").as_bytes(),
        );
        body.extend_from_slice(&bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--").as_bytes());
        let mp_ct = format!("multipart/related; boundary={boundary}");
        let url = format!(
            "https://storage.googleapis.com/upload/storage/v1/b/{}/o?uploadType=multipart&name={}",
            encode_uri_component(bucket),
            url_search_encode(obj),
        );
        let size_fallback = bytes.len() as f64;
        let resp = gcs_send(
            ctx,
            &token,
            "POST",
            &url,
            "application/json",
            &[("content-type", &mp_ct)],
            Some(Bytes::from(body)),
            true,
            false,
        )
        .await?;
        let data = check_gcs_json_object(&resp, true)?;
        let generation = data
            .get("generation")
            .filter(|v| !v.is_null() && v.as_str() != Some(""))
            .cloned()
            .ok_or_else(|| unreadable_gcs(true, false))?;
        let size = data
            .get("size")
            .and_then(|v| match v {
                Value::String(s) => s.parse::<f64>().ok(),
                Value::Number(n) => n.as_f64(),
                _ => None,
            })
            .unwrap_or(size_fallback);
        Ok(json!({
            "name": obj,
            "bucket": bucket,
            "size": crate::connectors::groups::g6a::common::f64_to_json(size),
            "generation": generation,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("gcs.gcs-copy-object", 2, RepeatSafety::Idempotent, run_copy),
        action_entry("gcs.gcs-delete-object", 1, RepeatSafety::Idempotent, run_delete),
        action_entry("gcs.gcs-get-object", 2, RepeatSafety::ReadOnly, run_get),
        action_entry("gcs.gcs-list-objects", 2, RepeatSafety::ReadOnly, run_list),
        action_entry("gcs.gcs-upload-object", 2, RepeatSafety::Idempotent, run_upload),
    ]
}
