//! Group G15 — Azure Blob Storage connector (5 actions, `AZURE_BLOB_KEY`).

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use chrono::{DateTime, Duration as ChronoDuration};
use regex::Regex;
use serde_json::{json, Value};

use super::common::{
    assert_path_segment, assert_path_segments, azure_shared_key_auth, basename_posix,
    classify_g15_transport_err, escape_azure_path_segments, iso_ms, iso_secs, parse_clock_utc,
    redact_azure_blob, rfc1123_from_iso, DEFAULT_TIMEOUT_MS, FILE_HANDLE_MAX_BYTES,
};
use crate::settings::settings;
use crate::aws_sigv4::aws_hmac_sha256;
use crate::connectors::groups::g14::common::{
    aws_creds, aws_header, cred_str, is_xml_body, xml_all_blocks, xml_tag_text,
};
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorError};
use crate::connectors::passthrough::encode_uri_component;
use crate::connectors::rate_limit_wait::sleep_retry_cancellable;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::http_guard::{guarded_fetch, GuardedResponse};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "azure-blob";
const NAME: &str = "Azure Blob Storage";
const API_VERSION: &str = "2026-10-06";
const PERM_ORDER: &str = "racwdxtmeiy";

fn validate_account_name(name: &str) -> Result<(), ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if RE
        .get_or_init(|| Regex::new(r"^[a-z0-9]{3,24}$").unwrap())
        .is_match(name)
    {
        Ok(())
    } else {
        Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Invalid accountName: an Azure Storage Account name is 3-24 lowercase letters and digits only.",
        ))
    }
}

fn assert_blob_name(name: &str) -> Result<(), ConnectorError> {
    if name.is_empty() || name.len() > 1024 || name.starts_with('/') || name.contains('\0') {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Invalid blobName",
        ));
    }
    Ok(())
}

fn unreadable_azure(writes: bool) -> ConnectorError {
    if writes {
        let mut e = ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "The answer of {NAME} could not be read, so the request may have been carried out. Look in {NAME} before you run the step again."
            ),
        );
        e.repeat_unsafe = true;
        e
    } else {
        ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "The answer of {NAME} could not be read: it is not what {NAME} documents. Something between the runner and {NAME} may have answered instead."
            ),
        )
    }
}

fn classify_azure_http_error(status: u16, body: &str) -> ConnectorError {
    let msg = if is_xml_body(body) {
        xml_tag_text(body, "Message").unwrap_or_else(|| body.to_string())
    } else {
        body.to_string()
    };
    let safe = redact_azure_blob(if msg.is_empty() {
        "Azure Blob request failed"
    } else {
        &msg
    });
    let (code, retryable) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
        429 => ("CONNECTOR_RATE_LIMITED", true),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", true),
        _ => ("CONNECTOR_API_ERROR", false),
    };
    ConnectorError {
        code: code.to_string(),
        vendor: VENDOR.to_string(),
        message: safe,
        retryable,
        repeat_unsafe: false,
        status: Some(status),
        retry_after_ms: None,
        vendor_error: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn azure_send(
    ctx: &ConnectorContext<'_>,
    account: &str,
    key: &str,
    method: &str,
    pathname: &str,
    query_params: &[(String, String)],
    extra_headers: &[(&str, &str)],
    body: Bytes,
    writes_unsafe: bool,
) -> Result<GuardedResponse, ConnectorError> {
    let query = if query_params.is_empty() {
        String::new()
    } else {
        format!(
            "?{}",
            query_params
                .iter()
                .map(|(k, v)| format!("{}={}", k, encode_uri_component(v)))
                .collect::<Vec<_>>()
                .join("&")
        )
    };
    let url = format!("https://{account}.blob.core.windows.net{pathname}{query}");
    let date = rfc1123_from_iso(&(ctx.clock)());

    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
    opts.max_redirects = 0;
    opts.packing = crate::http_guard::Packing::Keep;
    opts.cancel_rx = ctx.cancel_rx.clone();

    let mut attempt = 1usize;
    loop {
        let mut headers = HashMap::new();
        headers.insert("accept".to_string(), "application/xml".to_string());
        headers.insert("x-ms-date".to_string(), date.clone());
        headers.insert("x-ms-version".to_string(), API_VERSION.to_string());
        if !body.is_empty() {
            headers.insert("content-length".to_string(), body.len().to_string());
        }
        for (k, v) in extra_headers {
            headers.insert(k.to_ascii_lowercase(), (*v).to_string());
        }
        let auth = azure_shared_key_auth(account, key, method, pathname, query_params, &headers);
        headers.insert("authorization".to_string(), auth);

        let req_body = if body.is_empty() {
            None
        } else {
            Some(body.clone())
        };
        let is_read = matches!(method, "GET" | "HEAD" | "OPTIONS");
        let resp = match guarded_fetch(&url, method, headers, req_body, &opts, ctx.witness).await {
            Ok(r) => r,
            Err(e) => {
                let is_retryable_transport = matches!(
                    e,
                    crate::http_guard::HttpGuardError::PreResponseTransport(_)
                        | crate::http_guard::HttpGuardError::PostSendTransport(_)
                        | crate::http_guard::HttpGuardError::Timeout(_)
                );
                if is_read && !writes_unsafe && is_retryable_transport && attempt < 4 {
                    let delay_ms = (((1u64 << (attempt - 1)) - 1) * 4_000).min(120_000);
                    sleep_retry_cancellable(ctx, delay_ms)
                        .await
                        .map_err(|ce| {
                            classify_g15_transport_err(VENDOR, &ce, writes_unsafe, redact_azure_blob)
                        })?;
                    attempt += 1;
                    continue;
                }
                return Err(classify_g15_transport_err(
                    VENDOR,
                    &e,
                    writes_unsafe,
                    redact_azure_blob,
                ));
            }
        };
        // Azure Storage `StorageRetryPolicy` retries 500, 503, and transient copy-source errors
        // up to 4 total attempts with `(2^(attempt-1)-1) * 4000ms` backoff (does NOT retry 429).
        let copy_src_retry = resp.status >= 400
            && aws_header(&resp.headers, "x-ms-copy-source-error-code")
                .is_some_and(|c| matches!(c, "InternalError" | "OperationTimedOut" | "ServerBusy"));
        if (matches!(resp.status, 500 | 503) || copy_src_retry) && attempt < 4 {
            let base_ms = (((1u64 << (attempt - 1)) - 1) * 4_000).min(120_000);
            let ra_ms = parse_retry_after_ms_at(
                aws_header(&resp.headers, "retry-after"),
                ctx.now_ms(),
            )
            .unwrap_or(0);
            let delay_ms = base_ms.max(ra_ms).min(120_000);
            sleep_retry_cancellable(ctx, delay_ms)
                .await
                .map_err(|ce| {
                    classify_g15_transport_err(VENDOR, &ce, writes_unsafe, redact_azure_blob)
                })?;
            attempt += 1;
            continue;
        }
        return Ok(resp);
    }
}

fn azure_conn<'a>(ctx: &'a ConnectorContext<'a>) -> Result<(&'a str, &'a str), ConnectorError> {
    let conn = aws_creds(ctx, "AZURE_BLOB_KEY")?;
    let account = cred_str(conn, "accountName");
    validate_account_name(account)?;
    let key = cred_str(conn, "accountKey");
    Ok((account, key))
}

/// Connection check: the first of the storage account's containers.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let conn = aws_creds(ctx, "AZURE_BLOB_KEY")?;
    let account = cred_str(conn, "accountName");
    validate_account_name(account)?;
    let query = [("comp".to_string(), "list".to_string()), ("maxresults".to_string(), "1".to_string())];
    let resp = azure_send(ctx, account, cred_str(conn, "accountKey"), "GET", "/", &query, &[], Bytes::new(), false).await?;
    if resp.status < 300 { Ok(()) } else { Err(classify_azure_http_error(resp.status, &String::from_utf8_lossy(&resp.body))) }
}

fn run_delete<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let container = req_str_input(ctx, "container");
        let blob_name = req_str_input(ctx, "blobName");
        assert_path_segment(VENDOR, "container", container)?;
        assert_blob_name(blob_name)?;
        assert_path_segments(VENDOR, "blobName", blob_name)?;
        let (account, key) = azure_conn(ctx)?;
        let pathname = format!(
            "/{}/{}",
            encode_uri_component(container).replace('\'', "%27"),
            escape_azure_path_segments(blob_name)
        );
        let resp = azure_send(ctx, account, key, "DELETE", &pathname, &[], &[], Bytes::new(), false).await?;
        let text = String::from_utf8_lossy(&resp.body);
        if resp.status == 202 {
            return Ok(json!({ "blobName": blob_name, "deleted": true }));
        }
        if resp.status == 404
            && is_xml_body(&text)
            && xml_tag_text(&text, "Code").as_deref() == Some("BlobNotFound")
        {
            return Ok(json!({ "blobName": blob_name, "deleted": false }));
        }
        if resp.status < 300 {
            return Err(unreadable_azure(true));
        }
        Err(classify_azure_http_error(resp.status, &text))
    })
}

fn run_download<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let container = req_str_input(ctx, "container");
        let blob_name = req_str_input(ctx, "blobName");
        assert_path_segment(VENDOR, "container", container)?;
        assert_blob_name(blob_name)?;
        assert_path_segments(VENDOR, "blobName", blob_name)?;
        let (account, key) = azure_conn(ctx)?;
        let pathname = format!(
            "/{}/{}",
            encode_uri_component(container).replace('\'', "%27"),
            escape_azure_path_segments(blob_name)
        );

        // SDK calls getProperties() twice (caller pre-check + downloadToBuffer(0, undefined)).
        let head1 = azure_send(ctx, account, key, "HEAD", &pathname, &[], &[], Bytes::new(), false).await?;
        if head1.status >= 400 {
            let t = String::from_utf8_lossy(&head1.body);
            return Err(classify_azure_http_error(head1.status, &t));
        }
        if head1.status != 200 {
            return Err(unreadable_azure(false));
        }
        let head1_len = aws_header(&head1.headers, "content-length")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        if head1_len > settings().azure_blob_download_max_bytes {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Blob exceeds maximum download size of {} bytes", settings().azure_blob_download_max_bytes),
            ));
        }
        let mime_type = aws_header(&head1.headers, "content-type")
            .filter(|s| !s.is_empty())
            .unwrap_or("application/octet-stream")
            .to_string();

        let head2 = azure_send(ctx, account, key, "HEAD", &pathname, &[], &[], Bytes::new(), false).await?;
        if head2.status >= 400 {
            let t = String::from_utf8_lossy(&head2.body);
            return Err(classify_azure_http_error(head2.status, &t));
        }
        if head2.status != 200 {
            return Err(unreadable_azure(false));
        }
        let total_len = aws_header(&head2.headers, "content-length")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(head1_len);
        let range_hdr = if total_len > 0 {
            format!("bytes=0-{}", total_len - 1)
        } else {
            "bytes=0-".to_string()
        };
        let get = azure_send(
            ctx,
            account,
            key,
            "GET",
            &pathname,
            &[],
            &[("x-ms-range", &range_hdr)],
            Bytes::new(),
            false,
        )
        .await?;
        if get.status >= 400 {
            let t = String::from_utf8_lossy(&get.body);
            return Err(classify_azure_http_error(get.status, &t));
        }
        if !matches!(get.status, 200 | 206) {
            return Err(unreadable_azure(false));
        }
        if aws_header(&get.headers, "content-length").is_none() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "File download response doesn't contain valid content length header",
            ));
        }
        if aws_header(&get.headers, "etag").filter(|s| !s.is_empty()).is_none() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "File download response doesn't contain valid etag header",
            ));
        }
        if get.body.len() > settings().azure_blob_download_max_bytes || get.body.len() > FILE_HANDLE_MAX_BYTES {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Downloaded blob exceeds maximum allowed size",
            ));
        }
        let size = get.body.len();
        Ok(json!({
            "file": {
                "handleType": "file",
                "bytes": B64_STD.encode(&get.body),
                "filename": basename_posix(blob_name),
                "mimeType": mime_type,
                "sizeBytes": size,
            },
            "blobName": blob_name,
            "mimeType": mime_type,
            "sizeBytes": size,
        }))
    })
}

fn run_list<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let container = req_str_input(ctx, "container");
        assert_path_segment(VENDOR, "container", container)?;
        let (account, key) = azure_conn(ctx)?;
        let prefix = ctx.inputs.get("prefix").and_then(Value::as_str);
        let max_results = ctx
            .inputs
            .get("maxResults")
            .and_then(crate::connectors::groups::g2::common::js_whole_u64)
            .unwrap_or(1000) as usize;
        let mut token: Option<String> = ctx
            .inputs
            .get("continuationToken")
            .and_then(Value::as_str)
            .map(js_trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut seen = HashSet::new();
        if let Some(ref t) = token {
            seen.insert(t.clone());
        }
        let mut items: Vec<Value> = Vec::new();
        let pathname = format!("/{}", encode_uri_component(container).replace('\'', "%27"));

        loop {
            let page_size = max_results.saturating_sub(items.len());
            let mut qparams = vec![("comp".to_string(), "list".to_string())];
            if let Some(p) = prefix.filter(|s| !s.is_empty()) {
                qparams.push(("prefix".to_string(), p.to_string()));
            }
            if let Some(ref m) = token {
                qparams.push(("marker".to_string(), m.clone()));
            }
            qparams.push(("maxresults".to_string(), page_size.to_string()));
            qparams.push(("restype".to_string(), "container".to_string()));

            let resp = azure_send(ctx, account, key, "GET", &pathname, &qparams, &[], Bytes::new(), false).await?;
            let text = String::from_utf8_lossy(&resp.body);
            if resp.status >= 400 {
                return Err(classify_azure_http_error(resp.status, &text));
            }
            if resp.status != 200 {
                return Err(unreadable_azure(false));
            }
            if !is_xml_body(&text) || !text.contains("<EnumerationResults") {
                if js_trim(&text).starts_with('{') {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        "Cannot read properties of undefined (reading 'blobItems')",
                    ));
                }
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Cannot read properties of undefined (reading 'segment')",
                ));
            }
            for blk in xml_all_blocks(&text, "Blob") {
                let name = xml_tag_text(blk, "Name").unwrap_or_default();
                let size = xml_tag_text(blk, "Content-Length")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let last_mod = xml_tag_text(blk, "Last-Modified")
                    .and_then(|s| DateTime::parse_from_rfc2822(&s).ok())
                    .map(|dt| iso_ms(dt.with_timezone(&chrono::Utc)))
                    .map(Value::String)
                    .unwrap_or(Value::Null);
                let ct = xml_tag_text(blk, "Content-Type")
                    .map(Value::String)
                    .unwrap_or(Value::Null);
                let etag = xml_tag_text(blk, "Etag")
                    .map(Value::String)
                    .unwrap_or(Value::Null);
                items.push(json!({
                    "name": name,
                    "size": size,
                    "lastModified": last_mod,
                    "contentType": ct,
                    "etag": etag,
                }));
            }
            token = xml_tag_text(&text, "NextMarker")
                .filter(|s| !s.is_empty());
            if let Some(ref nt) = token {
                if !seen.insert(nt.clone()) {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        "The answer names a page that was already read as the next page. Reading on would never end, so the step stopped.",
                    ));
                }
            }
            if token.is_none() || items.len() >= max_results {
                break;
            }
        }
        let count = items.len();
        Ok(json!({
            "items": items,
            "count": count,
            "nextContinuationToken": token.map(Value::String).unwrap_or(Value::Null),
        }))
    })
}

fn canonicalize_sas_perms(raw: &str) -> Result<String, ConnectorError> {
    let mut out = String::new();
    for ch in raw.chars() {
        if !PERM_ORDER.contains(ch) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Invalid permission: {ch}"),
            ));
        }
    }
    for ch in PERM_ORDER.chars() {
        if raw.contains(ch) {
            out.push(ch);
        }
    }
    Ok(out)
}

fn run_signed_url<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let container = req_str_input(ctx, "container");
        let blob_name = req_str_input(ctx, "blobName");
        assert_path_segment(VENDOR, "container", container)?;
        assert_blob_name(blob_name)?;
        assert_path_segments(VENDOR, "blobName", blob_name)?;
        let (account, key) = azure_conn(ctx)?;
        let perms_raw = ctx
            .inputs
            .get("permissions")
            .and_then(Value::as_str)
            .unwrap_or("r");
        let sp = canonicalize_sas_perms(perms_raw)?;
        let expires_in = ctx
            .inputs
            .get("expiresInSeconds")
            .and_then(crate::connectors::groups::g2::common::js_whole_i64)
            .unwrap_or(3600);
        let now = parse_clock_utc(&(ctx.clock)());
        let exp = now + ChronoDuration::seconds(expires_in);
        let se = iso_secs(exp);
        let expires_at = iso_ms(exp);
        let canon_name = format!("/blob/{account}/{container}/{blob_name}");
        let string_to_sign = format!(
            "{sp}\n\n{se}\n{canon_name}\n\n\n\n{API_VERSION}\nb\n\n\n\n\n\n\n"
        );
        let key_bytes = crate::connectors::helpers::decode_base64_forgiving(key);
        let sig = B64_STD.encode(aws_hmac_sha256(&key_bytes, string_to_sign.as_bytes()));
        let sas = format!(
            "sv={}&se={}&sr=b&sp={}&sig={}",
            encode_uri_component(API_VERSION),
            encode_uri_component(&se),
            encode_uri_component(&sp),
            encode_uri_component(&sig),
        );
        let url = format!(
            "https://{account}.blob.core.windows.net/{}/{}?{sas}",
            encode_uri_component(container).replace('\'', "%27"),
            escape_azure_path_segments(blob_name),
        );
        Ok(json!({ "url": url, "expiresAt": expires_at }))
    })
}

fn extract_bytes_and_mime(val: &Value) -> (Vec<u8>, String) {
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
        .unwrap_or("")
        .to_string();
    (bytes, mime)
}

fn run_upload<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let container = req_str_input(ctx, "container");
        let blob_name = req_str_input(ctx, "blobName");
        assert_path_segment(VENDOR, "container", container)?;
        assert_blob_name(blob_name)?;
        assert_path_segments(VENDOR, "blobName", blob_name)?;
        let file = ctx.inputs.get("file").unwrap_or(&Value::Null);
        let (bytes, file_mime) = extract_bytes_and_mime(file);
        if bytes.len() > FILE_HANDLE_MAX_BYTES {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("File exceeds maximum size of {FILE_HANDLE_MAX_BYTES} bytes"),
            ));
        }
        let (account, key) = azure_conn(ctx)?;
        let blob_ct = ctx
            .inputs
            .get("contentType")
            .and_then(Value::as_str)
            .unwrap_or(&file_mime);
        if !blob_ct.is_empty() && !crate::http_guard::is_valid_header_value(blob_ct) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Invalid contentType: header value contains disallowed characters",
            ));
        }
        let mut extra = vec![
            ("content-type", "application/octet-stream"),
            ("x-ms-blob-type", "BlockBlob"),
        ];
        if !blob_ct.is_empty() {
            extra.push(("x-ms-blob-content-type", blob_ct));
        }
        let pathname = format!(
            "/{}/{}",
            encode_uri_component(container).replace('\'', "%27"),
            escape_azure_path_segments(blob_name)
        );
        let size = bytes.len();
        let resp = azure_send(ctx, account, key, "PUT", &pathname, &[], &extra, Bytes::from(bytes), false).await?;
        let text = String::from_utf8_lossy(&resp.body);
        if resp.status >= 400 {
            return Err(classify_azure_http_error(resp.status, &text));
        }
        if resp.status != 201 {
            return Err(unreadable_azure(true));
        }
        let etag = aws_header(&resp.headers, "etag")
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null);
        let url = format!("https://{account}.blob.core.windows.net{pathname}");
        Ok(json!({
            "blobName": blob_name,
            "url": url,
            "etag": etag,
            "sizeBytes": size,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("azure-blob.azure_blob_delete", 1, RepeatSafety::Idempotent, run_delete),
        action_entry("azure-blob.azure_blob_download", 2, RepeatSafety::ReadOnly, run_download),
        action_entry("azure-blob.azure_blob_list", 2, RepeatSafety::ReadOnly, run_list),
        action_entry("azure-blob.azure_blob_signed_url", 1, RepeatSafety::ReadOnly, run_signed_url),
        action_entry("azure-blob.azure_blob_upload", 2, RepeatSafety::Idempotent, run_upload),
    ]
}
