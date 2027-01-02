//! Shared helpers for G12 connectors (reusing `g2::common`, `g6a::common`, `connectors/*`).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::connectors::groups::g2::common::unreadable_answer;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;

pub type PtAuthResult = Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError>;

pub fn redact_auth_tokens(s: &str) -> String {
    static RE_ANAPLAN: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_ANAPLAN
        .get_or_init(|| Regex::new(r"AnaplanAuthToken\s+\S+").unwrap())
        .replace_all(s, "AnaplanAuthToken [REDACTED]");
    let s2 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+\S+").unwrap())
        .replace_all(&s2, "Basic [REDACTED]")
        .into_owned()
}

pub fn numeric_retry_after_ms(raw: Option<&str>) -> Option<u64> {
    let s = raw?;
    let n = s.trim().parse::<f64>().ok()?;
    if n.is_finite() && n >= 0.0 {
        Some((n * 1000.0) as u64)
    } else {
        None
    }
}

/// Port of `runner/src/connectors/_url.ts::assertConnectorSubdomain` / hostname label check.
pub fn assert_subdomain(vendor: &str, name: &str, raw: &str) -> Result<String, ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let trimmed = crate::input_schema::js_trim(raw);
    if RE
        .get_or_init(|| Regex::new(r"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$").unwrap())
        .is_match(trimmed)
        && trimmed.len() <= 63
    {
        Ok(trimmed.to_string())
    } else {
        Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            vendor,
            format!("Invalid {name}: {}", crate::hash::format_js_string(raw)),
        ))
    }
}

/// Port of `runner/src/shared/unreadableAnswer.ts::listOrLeftOut` (rejects bare `{}`).
pub fn list_or_left_out(
    vendor: &str,
    name: &str,
    container: &Value,
    key: &str,
    others: &[&str],
) -> Result<Vec<Value>, ConnectorError> {
    if let Some(v) = prop(container, key) {
        if v.is_null() {
            return Ok(vec![]);
        }
        if let Some(arr) = v.as_array() {
            return Ok(arr.clone());
        }
        return Err(unreadable_answer(vendor, name, false, false));
    }
    let Some(obj) = container.as_object() else {
        return Err(unreadable_answer(vendor, name, false, false));
    };
    if others.iter().any(|k| obj.contains_key(*k)) {
        return Ok(vec![]);
    }
    Err(unreadable_answer(vendor, name, false, false))
}

/// Extract standard OAuth2 / REST error message from JSON body (`error_description`, `message`, `error`).
pub fn extract_oauth_message(body: Option<&Value>, fallback: &str) -> String {
    let Some(b) = body else {
        return fallback.to_string();
    };
    if let Some(s) = b.as_str().filter(|s| !s.is_empty()) {
        return redact_auth_tokens(s);
    }
    for k in ["error_description", "message", "error"] {
        if let Some(s) = prop(b, k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
            return redact_auth_tokens(s);
        }
    }
    fallback.to_string()
}

/// Build a `multipart/form-data` body for file upload (mirrors Node `FormData` / `PinnedFormData`).
pub fn build_multipart(parts: &[MultipartPart<'_>], boundary: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        match p {
            MultipartPart::Field { name, value } => {
                out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
                );
                out.extend_from_slice(value.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            MultipartPart::File {
                name,
                filename,
                content_type,
                bytes,
            } => {
                let escaped_fn = filename.replace('\r', "%0D").replace('\n', "%0A").replace('"', "%22");
                out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{name}\"; filename=\"{escaped_fn}\"\r\nContent-Type: {content_type}\r\n\r\n"
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(bytes);
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

pub enum MultipartPart<'a> {
    Field {
        name: &'a str,
        value: &'a str,
    },
    File {
        name: &'a str,
        filename: &'a str,
        content_type: &'a str,
        bytes: &'a [u8],
    },
}

/// Mirror `new URLSearchParams(params).toString()`.
pub fn build_qs(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for &(k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

/// Convert `f64` or JSON number to string matching JS `String(n)`.
pub fn val_to_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n
            .as_f64()
            .map(crate::hash::format_js_number)
            .unwrap_or_else(|| n.to_string()),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// Extract JSON response strictly matching `readJson(vendor, resp, { name, writes })`.
pub fn require_reply_json(
    vendor: &str,
    name: &str,
    writes: bool,
    allow_204: bool,
    reply: &crate::connectors::groups::g2::common::HttpReply,
) -> Result<Value, ConnectorError> {
    if reply.status == 204 || reply.status == 205 {
        return if allow_204 {
            Ok(serde_json::json!({}))
        } else {
            Err(unreadable_answer(vendor, name, writes, false))
        };
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(vendor, name, writes, true));
    }
    reply
        .json
        .clone()
        .ok_or_else(|| unreadable_answer(vendor, name, writes, false))
}

/// Read an optional string input preserving non-empty whitespace when `trim` is false.
pub fn opt_str_nonempty<'a>(
    ctx: &'a crate::connectors::registry::ConnectorContext<'_>,
    key: &str,
) -> Option<&'a str> {
    ctx.inputs
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Like `g6a::common::fetch_url`, but does NOT inject a default `Accept: application/json` header.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_no_accept(
    vendor: &str,
    ctx: &crate::connectors::registry::ConnectorContext<'_>,
    url: &str,
    method: &str,
    auth: &[crate::connectors::helpers::ConnectorAuth],
    extra_headers: &[(&str, &str)],
    body: Option<&Value>,
    raw_body: Option<bytes::Bytes>,
    timeout_ms: u64,
    writes_unsafe: bool,
) -> Result<crate::connectors::groups::g2::common::HttpReply, ConnectorError> {
    use std::collections::HashMap;
    use std::time::Duration;
    let mut headers = HashMap::new();
    let mut req_opts = ctx.http_opts.clone();
    req_opts.timeout = Duration::from_millis(timeout_ms);
    if ctx.cancel_rx.is_some() {
        req_opts.cancel_rx = ctx.cancel_rx.clone();
    }
    for a in auth {
        a.apply(&mut headers, &mut req_opts.credential_headers);
    }
    let body_bytes = if let Some(rb) = raw_body {
        Some(rb)
    } else if let Some(b) = body {
        headers.insert("content-type".to_string(), "application/json".to_string());
        Some(bytes::Bytes::from(
            serde_json::to_vec(b).expect("serialize json body"),
        ))
    } else {
        None
    };
    for &(k, v) in extra_headers {
        headers.insert(k.to_ascii_lowercase(), v.to_string());
    }
    let resp = crate::http_guard::guarded_fetch(url, method, headers, body_bytes, &req_opts, ctx.witness)
        .await
        .map_err(|e| crate::connectors::groups::g2::common::classify_transport_err(vendor, &e, writes_unsafe))?;
    let text = String::from_utf8_lossy(&resp.body).to_string();
    let json = if resp.status == 204 || resp.body.is_empty() {
        None
    } else {
        serde_json::from_slice(&resp.body).ok()
    };
    Ok(crate::connectors::groups::g2::common::HttpReply {
        status: resp.status,
        headers: resp.headers,
        text,
        raw_body: resp.body,
        json,
    })
}

/// Mirror Node `unreadableAnswer.ts::foundId` / `writtenId`: accepts ANY JSON value
/// except `undefined`, `null`, and `""` (not just string/number).
pub fn found_id_any(vendor: &str, name: &str, val: Option<&Value>) -> Result<Value, ConnectorError> {
    match val {
        None | Some(Value::Null) => Err(unreadable_answer(vendor, name, false, false)),
        Some(Value::String(s)) if s.is_empty() => Err(unreadable_answer(vendor, name, false, false)),
        Some(v) => Ok(v.clone()),
    }
}

pub fn written_id_any(vendor: &str, name: &str, val: Option<&Value>) -> Result<Value, ConnectorError> {
    match val {
        None | Some(Value::Null) => Err(unreadable_answer(vendor, name, true, false)),
        Some(Value::String(s)) if s.is_empty() => Err(unreadable_answer(vendor, name, true, false)),
        Some(v) => Ok(v.clone()),
    }
}

/// Sign an RS256 JWT (header.payload.signature in base64url no-pad) using `ring`.
#[allow(dead_code)]
pub fn sign_rs256_jwt(pem_or_der_pkcs8: &str, claims: &Value) -> Result<String, String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use ring::rand::SystemRandom;
    use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};

    let der = decode_pem_to_der(pem_or_der_pkcs8)?;
    let key_pair = RsaKeyPair::from_pkcs8(&der)
        .or_else(|_| RsaKeyPair::from_der(&der))
        .map_err(|e| format!("invalid RSA private key: {e}"))?;
    let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload_bytes = serde_json::to_vec(claims).map_err(|e| e.to_string())?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_bytes);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let rng = SystemRandom::new();
    let mut sig = vec![0u8; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
        .map_err(|e| format!("RSA signing failed: {e}"))?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Compute the base64-encoded SHA-256 fingerprint of an RSA private key's X.509
/// SubjectPublicKeyInfo (SPKI) DER encoding (used by Snowflake `KEYPAIR_JWT` `iss`).
pub fn rsa_spki_sha256_b64(pem_or_der_pkcs8: &str) -> Result<String, String> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use ring::signature::{KeyPair, RsaKeyPair};
    use sha2::{Digest, Sha256};

    fn push_der_len(out: &mut Vec<u8>, len: usize) {
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let mut tmp = Vec::new();
            let mut n = len;
            while n > 0 {
                tmp.push((n & 0xff) as u8);
                n >>= 8;
            }
            tmp.reverse();
            out.push(0x80 | (tmp.len() as u8));
            out.extend_from_slice(&tmp);
        }
    }

    let der = decode_pem_to_der(pem_or_der_pkcs8)?;
    let key_pair = RsaKeyPair::from_pkcs8(&der)
        .or_else(|_| RsaKeyPair::from_der(&der))
        .map_err(|e| format!("invalid RSA private key: {e}"))?;
    let pkcs1_pub = key_pair.public_key().as_ref();
    // AlgorithmIdentifier for rsaEncryption (OID 1.2.840.113549.1.1.1) + NULL.
    const ALG_ID: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut bit_string = Vec::with_capacity(1 + 4 + 1 + pkcs1_pub.len());
    bit_string.push(0x03);
    push_der_len(&mut bit_string, 1 + pkcs1_pub.len());
    bit_string.push(0x00);
    bit_string.extend_from_slice(pkcs1_pub);

    let mut spki = Vec::with_capacity(1 + 4 + ALG_ID.len() + bit_string.len());
    spki.push(0x30);
    push_der_len(&mut spki, ALG_ID.len() + bit_string.len());
    spki.extend_from_slice(ALG_ID);
    spki.extend_from_slice(&bit_string);

    Ok(STANDARD.encode(Sha256::digest(&spki)))
}

#[allow(dead_code)]
fn decode_pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    let b64: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    if b64.is_empty() {
        return Err("empty private key PEM".to_string());
    }
    STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| format!("invalid base64 in PEM: {e}"))
}
