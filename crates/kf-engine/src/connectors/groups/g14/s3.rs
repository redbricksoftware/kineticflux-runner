//! Group G14 — AWS S3 connector (5 actions, `S3_ACCESS_KEY`, REST-XML).

use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use regex::Regex;
use serde_json::{json, Value};

use super::common::{
    aws_creds, aws_header, check_xml_answer, classify_aws_transport_err, crc32_base64,
    cred_opt_str, cred_str, is_xml_body, redact_aws_key, send_aws_signed, unreadable_aws,
    xml_all_blocks, xml_tag_text, S3_TIMEOUT_MS, XML_PARSE_ERR_MSG,
};
use crate::aws_sigv4::{self, canonical_query_string, canonical_uri, encode_uri_segment};
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "s3";
const NAME: &str = "S3";
const SERVICE: &str = "s3";
const FILE_HANDLE_MAX_BYTES: usize = 52_428_800; // 50 MiB
const S3_AUTH_ERRORS: &[&str] = &[
    "AccessDenied",
    "InvalidAccessKeyId",
    "SignatureDoesNotMatch",
    "ExpiredToken",
    "InvalidToken",
];
const S3_THROTTLE_ERRORS: &[&str] = &[
    "SlowDown",
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
    "TooManyRequests",
];

fn or_undefined<'a>(v: Option<&'a str>) -> Option<&'a str> {
    v.map(js_trim).filter(|s| !s.is_empty())
}

fn assert_bucket_name(bucket: &str) -> Result<(), ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if RE
        .get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9.-]{2,62}$").unwrap())
        .is_match(bucket)
    {
        Ok(())
    } else {
        Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "S3 bucket: invalid value (bucket must match S3 naming rules)",
        ))
    }
}

fn resolve_bucket(ctx: &ConnectorContext<'_>, default_bucket: &str) -> Result<String, ConnectorError> {
    if let Some(ov) = or_undefined(ctx.inputs.get("bucket").and_then(Value::as_str)) {
        assert_bucket_name(ov)?;
        return Ok(ov.to_string());
    }
    Ok(default_bucket.to_string())
}

fn assert_s3_key(key: &str) -> Result<(), ConnectorError> {
    if key.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "S3 key: invalid value (key must be a non-empty string)",
        ));
    }
    if js_trim(key).is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "key must not be empty; no request was sent",
        ));
    }
    if key.encode_utf16().count() > 1024 || key.starts_with('/') || key.contains('\0') {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "S3 key: invalid value",
        ));
    }
    for seg in key.split('/') {
        let lower = seg.to_ascii_lowercase();
        if seg == "." || seg == ".." || lower == "%2e" || lower == "%2e%2e" {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "key must not have \".\" or \"..\" as a part of the path; no request was sent",
            ));
        }
    }
    Ok(())
}

/// Where an object or a bucket is: `(scheme, host, path, url)`, as the rules of the AWS SDK give it. The same path goes into
/// the signature. A bucket is a part of the host name only when it is one plain label; the certificate of AWS doesn't fit others.
pub(super) fn s3_url_and_path(
    endpoint: Option<&str>,
    force_path_style: bool,
    region: &str,
    bucket: &str,
    key: Option<&str>,
) -> Result<(String, String, String, String), ConnectorError> {
    let invalid = |what: &str| ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, format!("S3 {what}"));
    if bucket.ends_with("--x-s3") {
        return Err(invalid("directory buckets (S3 Express One Zone) are not supported"));
    }
    let endpoint = match endpoint {
        Some(endpoint) => endpoint.to_string(),
        None => format!("https://s3.{region}.{}", aws_sigv4::aws_domain(region)),
    };
    let endpoint = url::Url::parse(&endpoint).map_err(|_| invalid("endpoint: this is not an address"))?;
    let (scheme, Some(host)) = (endpoint.scheme(), endpoint.host()) else {
        return Err(invalid("endpoint: this is not an address"));
    };
    let in_host = !force_path_style
        && matches!(host, url::Host::Domain(_))
        && (3..=63).contains(&bucket.len())
        && !bucket.contains('.')
        && bucket.starts_with(|c: char| c.is_ascii_alphanumeric())
        && bucket.ends_with(|c: char| c.is_ascii_alphanumeric());
    let port = endpoint.port().map(|port| format!(":{port}")).unwrap_or_default();
    let base = endpoint.path().trim_end_matches('/');
    let key = key.map_or_else(|| "/".to_string(), |key| canonical_uri(key, false));
    let (host, path) = if in_host {
        (format!("{bucket}.{host}{port}"), format!("{base}{key}"))
    } else {
        (format!("{host}{port}"), format!("{base}/{bucket}{key}"))
    };
    let url = format!("{scheme}://{host}{path}");
    Ok((scheme.to_string(), host, path, url))
}

/// An answer of S3 that is not the wanted one. A redirect means that the bucket is somewhere else; the answer to `HEAD` says so
/// only in a header.
pub(super) fn s3_error(resp: &crate::http_guard::GuardedResponse) -> ConnectorError {
    let body = String::from_utf8_lossy(&resp.body);
    if !(300..400).contains(&resp.status) {
        return classify_s3_error(resp.status, &body);
    }
    let name = xml_tag_text(&body, "Code").filter(|name| is_xml_body(&body) && !name.is_empty());
    let place = match aws_header(&resp.headers, "x-amz-bucket-region").filter(|region| !region.is_empty()) {
        Some(region) => format!("the bucket is in the region {region}"),
        None => "the bucket is in another region or at another address".to_string(),
    };
    let name = name.unwrap_or_else(|| "Redirect".to_string());
    ConnectorError {
        code: "CONNECTOR_API_ERROR".to_string(),
        vendor: VENDOR.to_string(),
        message: redact_aws_key(&format!("{name}: {place} (HTTP {}). Change the region or the endpoint of the connection.", resp.status)),
        retryable: false,
        repeat_unsafe: false,
        status: Some(resp.status),
        retry_after_ms: None,
        vendor_error: Some(redact_aws_key(&name)),
    }
}

fn classify_s3_error(status: u16, body: &str) -> ConnectorError {
    let (ename, emsg) = if is_xml_body(body) {
        let code = xml_tag_text(body, "Code").unwrap_or_default();
        let msg = xml_tag_text(body, "Message").unwrap_or_else(|| format!("HTTP {status}"));
        let full = if !code.is_empty() && !msg.contains(&code) {
            format!("{code}: {msg}")
        } else {
            msg
        };
        (code, full)
    } else {
        ("Error".to_string(), format!("Error: {XML_PARSE_ERR_MSG}"))
    };
    let (code, retryable) = if status == 429
        || S3_THROTTLE_ERRORS.contains(&ename.as_str())
        || super::common::SMITHY_THROTTLING_ERROR_CODES.contains(&ename.as_str())
    {
        ("CONNECTOR_RATE_LIMITED", true)
    } else if status == 401 || status == 403 || S3_AUTH_ERRORS.contains(&ename.as_str()) {
        ("CONNECTOR_AUTH_FAILED", false)
    } else if status >= 500 || status == 408 {
        ("CONNECTOR_NETWORK_ERROR", true)
    } else {
        ("CONNECTOR_API_ERROR", false)
    };
    ConnectorError {
        code: code.to_string(),
        vendor: VENDOR.to_string(),
        message: redact_aws_key(&emsg),
        retryable,
        repeat_unsafe: false,
        status: Some(status),
        retry_after_ms: None,
        vendor_error: if ename.is_empty() {
            None
        } else {
            Some(redact_aws_key(&ename))
        },
    }
}

fn says_it_is_s3(status: u16, headers: &std::collections::HashMap<String, String>) -> bool {
    if status == 204 {
        return true;
    }
    headers.iter().any(|(k, v)| {
        let kl = k.to_ascii_lowercase();
        !v.is_empty() && (kl == "etag" || kl.starts_with("x-amz-"))
    })
}

fn s3_basename(key: &str) -> &str {
    key.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or(key)
}

pub(super) fn s3_conn_parts<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> Result<(&'a str, &'a str, &'a str, &'a str, Option<&'a str>, bool), ConnectorError> {
    let conn = aws_creds(ctx, "S3_ACCESS_KEY")?;
    let ep = cred_opt_str(conn, "endpoint");
    let fps = conn
        .creds
        .get("forcePathStyle")
        .and_then(Value::as_bool)
        .unwrap_or(ep.is_some());
    Ok((
        cred_str(conn, "accessKeyId"),
        cred_str(conn, "secretAccessKey"),
        cred_str(conn, "region"),
        cred_str(conn, "bucket"),
        ep,
        fps,
    ))
}

fn run_delete<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (ak, sk, region, def_bucket, ep, fps) = s3_conn_parts(ctx)?;
        let key = req_str_input(ctx, "key");
        assert_s3_key(key)?;
        let bucket = resolve_bucket(ctx, def_bucket)?;
        let (_, _, canon_uri, base_url) = s3_url_and_path(ep, fps, region, &bucket, Some(key))?;
        let query = "x-id=DeleteObject";
        let url = format!("{base_url}?{query}");
        let resp = send_aws_signed(
            ctx,
            &url,
            "DELETE",
            &canon_uri,
            query,
            region,
            SERVICE,
            ak,
            sk,
            None,
            &[],
            Bytes::new(),
            S3_TIMEOUT_MS,
            3,
            3,
            true,
        )
        .await
        .map_err(|e| classify_aws_transport_err(VENDOR, &e, false, redact_aws_key))?;

        let text = String::from_utf8_lossy(&resp.body).into_owned();
        if resp.status >= 300 {
            return Err(s3_error(&resp));
        }
        if !text.is_empty() || !says_it_is_s3(resp.status, &resp.headers) {
            return Err(unreadable_aws(VENDOR, NAME, true, text.is_empty()));
        }
        Ok(json!({ "deleted": true }))
    })
}

fn run_download<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (ak, sk, region, def_bucket, ep, fps) = s3_conn_parts(ctx)?;
        let key = req_str_input(ctx, "key");
        assert_s3_key(key)?;
        let bucket = resolve_bucket(ctx, def_bucket)?;
        let (_, _, canon_uri, base_url) = s3_url_and_path(ep, fps, region, &bucket, Some(key))?;

        // Step 1: HEAD
        let head = send_aws_signed(
            ctx,
            &base_url,
            "HEAD",
            &canon_uri,
            "",
            region,
            SERVICE,
            ak,
            sk,
            None,
            &[],
            Bytes::new(),
            S3_TIMEOUT_MS,
            3,
            3,
            true,
        )
        .await
        .map_err(|e| classify_aws_transport_err(VENDOR, &e, false, redact_aws_key))?;

        if head.status == 404 {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("S3 head: {key} not found"),
            ));
        }
        if head.status >= 300 {
            return Err(s3_error(&head));
        }
        let head_len = aws_header(&head.headers, "content-length")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        if head_len > FILE_HANDLE_MAX_BYTES {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("S3 object exceeds {FILE_HANDLE_MAX_BYTES} byte cap"),
            ));
        }
        let head_ct = aws_header(&head.headers, "content-type").map(str::to_string);

        // Step 2: GET (unchecked body per awsAnswers.ts)
        let query = "x-id=GetObject";
        let get_url = format!("{base_url}?{query}");
        let get = send_aws_signed(
            ctx,
            &get_url,
            "GET",
            &canon_uri,
            query,
            region,
            SERVICE,
            ak,
            sk,
            None,
            &[("x-amz-checksum-mode", "ENABLED")],
            Bytes::new(),
            S3_TIMEOUT_MS,
            3,
            3,
            true,
        )
        .await
        .map_err(|e| classify_aws_transport_err(VENDOR, &e, false, redact_aws_key))?;

        if get.status >= 300 {
            return Err(s3_error(&get));
        }
        if get.body.len() > FILE_HANDLE_MAX_BYTES {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("S3 object exceeds {FILE_HANDLE_MAX_BYTES} byte cap"),
            ));
        }
        let mime_type = or_undefined(ctx.inputs.get("mimeTypeOverride").and_then(Value::as_str))
            .map(str::to_string)
            .or_else(|| aws_header(&get.headers, "content-type").filter(|s| !s.is_empty()).map(str::to_string))
            .or(head_ct)
            .unwrap_or_else(|| "application/octet-stream".to_string());

        Ok(json!({
            "file": {
                "handleType": "file",
                "bytes": B64_STD.encode(&get.body),
                "filename": s3_basename(key),
                "mimeType": mime_type,
                "sizeBytes": get.body.len(),
            }
        }))
    })
}

fn run_list<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (ak, sk, region, def_bucket, ep, fps) = s3_conn_parts(ctx)?;
        let bucket = resolve_bucket(ctx, def_bucket)?;
        let max_keys = ctx
            .inputs
            .get("maxKeys")
            .and_then(crate::connectors::groups::g2::common::js_whole_u64)
            .unwrap_or(100);
        let mut qparams = vec![
            ("list-type".to_string(), "2".to_string()),
            ("max-keys".to_string(), max_keys.to_string()),
        ];
        if let Some(p) = ctx
            .inputs
            .get("prefix")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            qparams.push(("prefix".to_string(), p.to_string()));
        }
        if let Some(ct) = or_undefined(ctx.inputs.get("continuationToken").and_then(Value::as_str)) {
            qparams.push(("continuation-token".to_string(), ct.to_string()));
        }
        let query = canonical_query_string(&qparams);
        let (_, _, canon_uri, base_url) = s3_url_and_path(ep, fps, region, &bucket, None)?;
        let url = format!("{base_url}?{query}");
        let resp = send_aws_signed(
            ctx,
            &url,
            "GET",
            &canon_uri,
            &query,
            region,
            SERVICE,
            ak,
            sk,
            None,
            &[],
            Bytes::new(),
            S3_TIMEOUT_MS,
            3,
            3,
            true,
        )
        .await
        .map_err(|e| classify_aws_transport_err(VENDOR, &e, false, redact_aws_key))?;

        let text = String::from_utf8_lossy(&resp.body).into_owned();
        if resp.status >= 300 {
            return Err(s3_error(&resp));
        }
        check_xml_answer(VENDOR, NAME, false, resp.status, &text)?;

        let mut objects = Vec::new();
        for blk in xml_all_blocks(&text, "Contents") {
            let key = xml_tag_text(blk, "Key").unwrap_or_default();
            let size = xml_tag_text(blk, "Size")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let last_mod = xml_tag_text(blk, "LastModified")
                .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
                .map(|dt| dt.with_timezone(&Utc).format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
                .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".to_string());
            let etag = xml_tag_text(blk, "ETag").map(Value::String).unwrap_or(Value::Null);
            objects.push(json!({
                "key": key,
                "sizeBytes": size,
                "lastModified": last_mod,
                "etag": etag,
            }));
        }
        let next_token = xml_tag_text(&text, "NextContinuationToken")
            .filter(|s| !s.is_empty())
            .map(Value::String)
            .unwrap_or(Value::Null);
        let is_truncated = xml_tag_text(&text, "IsTruncated")
            .map(|s| s.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        Ok(json!({
            "objects": objects,
            "nextContinuationToken": next_token,
            "isTruncated": is_truncated,
        }))
    })
}

fn run_signed_url<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (ak, sk, region, def_bucket, ep, fps) = s3_conn_parts(ctx)?;
        let expiry = ctx
            .inputs
            .get("expirySeconds")
            .and_then(crate::connectors::groups::g2::common::js_whole_i64)
            .unwrap_or(3600);
        if !(60..=604_800).contains(&expiry) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("S3 signed URL: expirySeconds must be between 60 and 604800, got {expiry}"),
            ));
        }
        let expiry_u64 = expiry as u64;
        let key = req_str_input(ctx, "key");
        assert_s3_key(key)?;
        let bucket = resolve_bucket(ctx, def_bucket)?;
        let op = req_str_input(ctx, "operation");

        let (scheme, host, canon_uri, _) = s3_url_and_path(ep, fps, region, &bucket, Some(key))?;
        let now_iso = (ctx.clock)();
        let amz_date = aws_sigv4::amz_date_from_iso(&now_iso);
        let (method, extra_q): (&str, Vec<(String, String)>) = if op == "put" {
            (
                "PUT",
                vec![
                    ("X-Amz-Content-Sha256".into(), aws_sigv4::UNSIGNED_PAYLOAD.into()),
                    ("x-amz-checksum-crc32".into(), "AAAAAA==".into()),
                    ("x-amz-sdk-checksum-algorithm".into(), "CRC32".into()),
                    ("x-id".into(), "PutObject".into()),
                ],
            )
        } else {
            (
                "GET",
                vec![
                    ("X-Amz-Content-Sha256".into(), aws_sigv4::UNSIGNED_PAYLOAD.into()),
                    ("x-amz-checksum-mode".into(), "ENABLED".into()),
                    ("x-id".into(), "GetObject".into()),
                ],
            )
        };
        let signed_url = aws_sigv4::presign_sigv4(
            &scheme,
            &host,
            method,
            &canon_uri,
            &extra_q,
            region,
            SERVICE,
            ak,
            sk,
            None,
            &amz_date,
            expiry_u64,
            aws_sigv4::UNSIGNED_PAYLOAD,
        );
        let base_dt = DateTime::parse_from_rfc3339(&now_iso)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        let expires_at = (base_dt + ChronoDuration::seconds(expiry))
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();
        let _ = encode_uri_segment;
        Ok(json!({ "signedUrl": signed_url, "expiresAt": expires_at }))
    })
}

fn extract_file_bytes(val: &Value) -> Result<(Vec<u8>, String), ConnectorError> {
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
    Ok((bytes, mime))
}

fn run_upload<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (ak, sk, region, def_bucket, ep, fps) = s3_conn_parts(ctx)?;
        let key = req_str_input(ctx, "key");
        assert_s3_key(key)?;
        let bucket = resolve_bucket(ctx, def_bucket)?;
        let file = ctx.inputs.get("file").unwrap_or(&Value::Null);
        let (bytes, file_mime) = extract_file_bytes(file)?;
        if bytes.len() > FILE_HANDLE_MAX_BYTES {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("S3 upload exceeds {FILE_HANDLE_MAX_BYTES} byte cap"),
            ));
        }
        let ct = or_undefined(ctx.inputs.get("contentType").and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or(file_mime);
        if !crate::http_guard::is_valid_header_value(&ct) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Invalid contentType: header value contains disallowed characters",
            ));
        }
        let crc = crc32_base64(&bytes);
        let (_, _, canon_uri, base_url) = s3_url_and_path(ep, fps, region, &bucket, Some(key))?;
        let query = "x-id=PutObject";
        let url = format!("{base_url}?{query}");
        let size = bytes.len();
        let resp = send_aws_signed(
            ctx,
            &url,
            "PUT",
            &canon_uri,
            query,
            region,
            SERVICE,
            ak,
            sk,
            None,
            &[
                ("content-type", &ct),
                ("x-amz-checksum-crc32", &crc),
                ("x-amz-sdk-checksum-algorithm", "CRC32"),
            ],
            Bytes::from(bytes),
            S3_TIMEOUT_MS,
            3,
            3,
            true,
        )
        .await
        .map_err(|e| classify_aws_transport_err(VENDOR, &e, false, redact_aws_key))?;

        let text = String::from_utf8_lossy(&resp.body).into_owned();
        if resp.status >= 300 {
            return Err(s3_error(&resp));
        }
        if !text.is_empty() || !says_it_is_s3(resp.status, &resp.headers) {
            return Err(unreadable_aws(VENDOR, NAME, true, text.is_empty()));
        }
        let etag = aws_header(&resp.headers, "etag")
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null);
        let version_id = aws_header(&resp.headers, "x-amz-version-id")
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null);
        Ok(json!({
            "key": key,
            "etag": etag,
            "versionId": version_id,
            "sizeBytes": size,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("s3.s3_delete", 1, RepeatSafety::Idempotent, run_delete),
        action_entry("s3.s3_download", 2, RepeatSafety::ReadOnly, run_download),
        action_entry("s3.s3_list", 1, RepeatSafety::ReadOnly, run_list),
        action_entry("s3.s3_signed_url", 1, RepeatSafety::ReadOnly, run_signed_url),
        action_entry("s3.s3_upload", 1, RepeatSafety::Idempotent, run_upload),
    ]
}
