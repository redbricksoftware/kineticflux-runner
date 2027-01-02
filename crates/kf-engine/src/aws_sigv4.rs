//! Single shared implementation of AWS Signature Version 4 signing, query presigning,
//! canonical URI/query encoding, and AWS credential redaction.
//!
//! Used by `models::bedrock`, `components::r2b_steps`, and `connectors::groups::g14`.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use regex::Regex;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// The domain of the services of a region. China, the European sovereign cloud and the isolated regions have their own
/// (`partitions.js` of the AWS SDK).
pub fn aws_domain(region: &str) -> &'static str {
    let region = region.to_ascii_lowercase();
    let starts = |prefix: &str| region.starts_with(prefix);
    if starts("cn-") {
        "amazonaws.com.cn"
    } else if starts("eusc-") {
        "amazonaws.eu"
    } else if starts("us-iso-") {
        "c2s.ic.gov"
    } else if starts("us-isob-") {
        "sc2s.sgov.gov"
    } else if starts("eu-isoe-") {
        "cloud.adc-e.uk"
    } else if starts("us-isof-") {
        "csp.hci.ic.gov"
    } else {
        "amazonaws.com"
    }
}

/// Compute raw HMAC-SHA256 bytes.
pub fn aws_hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

/// Compute lowercase hexadecimal SHA-256 digest.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// RFC 3986 percent-encoding for AWS SigV4 URI segments and query components.
/// Leaves only unreserved characters `A-Z a-z 0-9 - _ . ~` unencoded.
pub fn encode_uri_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Encode a canonical URI path, preserving `/` separators.
/// S3 expects `double_encode = false`; most other AWS services expect `double_encode = true`
/// when segments are already percent-encoded.
pub fn canonical_uri(path: &str, double_encode: bool) -> String {
    if path.is_empty() || path == "/" {
        return "/".to_string();
    }
    let parts: Vec<String> = path
        .split('/')
        .map(|seg| {
            let once = encode_uri_segment(seg);
            if double_encode {
                encode_uri_segment(&once)
            } else {
                once
            }
        })
        .collect();
    let joined = parts.join("/");
    if joined.starts_with('/') {
        joined
    } else {
        format!("/{joined}")
    }
}

/// Build an AWS SigV4 canonical query string (RFC 3986 encoded, sorted by `(key, value)`).
pub fn canonical_query_string(params: &[(String, String)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (encode_uri_segment(k), encode_uri_segment(v)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Format an RFC 3339 / ISO-8601 timestamp into SigV4 basic format (`YYYYMMDDTHHMMSSZ`).
/// Falls back to current UTC time if `iso` cannot be parsed.
pub fn amz_date_from_iso(iso: &str) -> String {
    if let Ok(dt) = DateTime::parse_from_rfc3339(iso) {
        return dt.with_timezone(&Utc).format("%Y%m%dT%H%M%SZ").to_string();
    }
    Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

/// Derive the SigV4 signing key (`kSigning`).
pub fn signing_key(secret_access_key: &str, date_stamp: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = aws_hmac_sha256(format!("AWS4{secret_access_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = aws_hmac_sha256(&k_date, region.as_bytes());
    let k_service = aws_hmac_sha256(&k_region, service.as_bytes());
    aws_hmac_sha256(&k_service, b"aws4_request")
}

fn collapse_header_value(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut in_ws = false;
    for ch in trimmed.chars() {
        if ch == ' ' || ch == '\t' {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out
}

pub struct SigV4Request<'a> {
    pub method: &'a str,
    pub canonical_uri: &'a str,
    pub canonical_query: &'a str,
    pub host: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
    pub amz_date: &'a str,
    pub payload_hash: &'a str,
    /// Additional headers to include and sign (e.g. `content-type`, `x-amz-target`,
    /// `x-amz-content-sha256`, `x-amz-invocation-type`, etc.).
    pub extra_headers: &'a [(&'a str, &'a str)],
}

/// Sign an AWS HTTP request with Signature Version 4.
/// Returns a lowercase-keyed header map containing `authorization`, `x-amz-date`,
/// optional `x-amz-security-token`, and every entry from `extra_headers`.
pub fn sign_sigv4(req: &SigV4Request<'_>) -> HashMap<String, String> {
    let date_stamp = &req.amz_date[..8];
    let mut to_sign: BTreeMap<String, String> = BTreeMap::new();
    let mut out: HashMap<String, String> = HashMap::new();

    to_sign.insert("host".to_string(), collapse_header_value(req.host));
    to_sign.insert("x-amz-date".to_string(), req.amz_date.to_string());
    out.insert("x-amz-date".to_string(), req.amz_date.to_string());

    if let Some(tok) = req.session_token.filter(|s| !s.is_empty()) {
        let collapsed = collapse_header_value(tok);
        to_sign.insert("x-amz-security-token".to_string(), collapsed.clone());
        out.insert("x-amz-security-token".to_string(), collapsed);
    }

    for (k, v) in req.extra_headers {
        let lk = k.trim().to_ascii_lowercase();
        let val = collapse_header_value(v);
        if lk != "host" {
            out.insert(lk.clone(), val.clone());
        }
        to_sign.insert(lk, val);
    }

    let mut canonical_headers = String::new();
    let mut signed_names: Vec<&str> = Vec::with_capacity(to_sign.len());
    for (k, v) in &to_sign {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_names.push(k.as_str());
    }
    let signed_headers = signed_names.join(";");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method.to_ascii_uppercase(),
        req.canonical_uri,
        req.canonical_query,
        canonical_headers,
        signed_headers,
        req.payload_hash,
    );

    let scope = format!("{date_stamp}/{}/{}/aws4_request", req.region, req.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        req.amz_date,
        scope,
        sha256_hex(canonical_request.as_bytes()),
    );
    let k_signing = signing_key(req.secret_access_key, date_stamp, req.region, req.service);
    let signature = hex::encode(aws_hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    out.insert(
        "authorization".to_string(),
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            req.access_key_id,
        ),
    );
    out
}

/// Produce a SigV4 query-presigned URL (used by `s3.s3_signed_url`).
#[allow(clippy::too_many_arguments)]
pub fn presign_sigv4(
    scheme: &str,
    host: &str,
    method: &str,
    canonical_uri_path: &str,
    extra_query: &[(String, String)],
    region: &str,
    service: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    amz_date: &str,
    expires_seconds: u64,
    payload_hash: &str,
) -> String {
    let date_stamp = &amz_date[..8];
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let mut params: Vec<(String, String)> = extra_query.to_vec();
    params.push(("X-Amz-Algorithm".to_string(), "AWS4-HMAC-SHA256".to_string()));
    params.push((
        "X-Amz-Credential".to_string(),
        format!("{access_key_id}/{scope}"),
    ));
    params.push(("X-Amz-Date".to_string(), amz_date.to_string()));
    params.push(("X-Amz-Expires".to_string(), expires_seconds.to_string()));
    params.push(("X-Amz-SignedHeaders".to_string(), "host".to_string()));
    if let Some(tok) = session_token.filter(|s| !s.is_empty()) {
        params.push(("X-Amz-Security-Token".to_string(), tok.to_string()));
    }
    let query = canonical_query_string(&params);
    let canonical_request = format!(
        "{}\n{}\n{}\nhost:{}\n\nhost\n{}",
        method.to_ascii_uppercase(),
        canonical_uri_path,
        query,
        collapse_header_value(host),
        payload_hash,
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes()),
    );
    let k_signing = signing_key(secret_access_key, date_stamp, region, service);
    let signature = hex::encode(aws_hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    params.push(("X-Amz-Signature".to_string(), signature));
    let final_query = canonical_query_string(&params);
    format!("{scheme}://{host}{canonical_uri_path}?{final_query}")
}

/// Redact AWS credentials, session tokens, SigV4 signatures, and any explicit secret values.
pub fn redact_aws_secrets(input: &str, explicit_secrets: &[&str]) -> String {
    let mut out = input.to_string();
    for secret in explicit_secrets {
        if !secret.is_empty() && secret.len() >= 4 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    static RE_ACCESS_KEY: OnceLock<Regex> = OnceLock::new();
    static RE_QUERY_SIG: OnceLock<Regex> = OnceLock::new();
    static RE_QUERY_CRED: OnceLock<Regex> = OnceLock::new();
    static RE_QUERY_TOK: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH_CRED: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH_SIG: OnceLock<Regex> = OnceLock::new();

    out = RE_ACCESS_KEY
        .get_or_init(|| Regex::new(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b").unwrap())
        .replace_all(&out, "[REDACTED]")
        .into_owned();
    out = RE_QUERY_SIG
        .get_or_init(|| Regex::new(r#"(?i)(X-Amz-Signature=)[^&\s"']+"#).unwrap())
        .replace_all(&out, "${1}[REDACTED]")
        .into_owned();
    out = RE_QUERY_CRED
        .get_or_init(|| Regex::new(r#"(?i)(X-Amz-Credential=)[^&\s"']+"#).unwrap())
        .replace_all(&out, "${1}[REDACTED]")
        .into_owned();
    out = RE_QUERY_TOK
        .get_or_init(|| Regex::new(r#"(?i)(X-Amz-Security-Token=)[^&\s"']+"#).unwrap())
        .replace_all(&out, "${1}[REDACTED]")
        .into_owned();
    out = RE_AUTH_CRED
        .get_or_init(|| Regex::new(r"(?i)(Credential=)[^,\s]+").unwrap())
        .replace_all(&out, "${1}[REDACTED]")
        .into_owned();
    out = RE_AUTH_SIG
        .get_or_init(|| Regex::new(r"(?i)(Signature=)[0-9a-fA-F]{16,}").unwrap())
        .replace_all(&out, "${1}[REDACTED]")
        .into_owned();
    out
}
