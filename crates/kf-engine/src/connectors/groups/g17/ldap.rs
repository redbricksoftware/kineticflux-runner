//! Group G17 — LDAP connector (4 actions, zero new crates).
//!
//! Pure-Rust LDAPv3 (RFC 4511) ASN.1 BER client built directly on
//! `g17::pinned_socket`.
//!
//! Guarantees:
//! - Plaintext `ldap://` and embedded URL credentials (`user:pass@host`) are
//!   refused before any DNS lookup or socket egress. Only `ldaps://` (TLS) is allowed.
//! - Every TCP/TLS connection goes through `pinned_socket::connect_pinned_io`
//!   (SSRF-pinned, multi-address fallback, cancel-aware DNS/TCP/TLS, exclusive
//!   `caCert` trust when supplied, zero plaintext fallback).
//! - Pre-egress `RUN-SEC-059` guards: control characters rejected in `baseDN`,
//!   `dn`, and `filter`; balanced single parenthesized RFC 4515 filter enforced.
//! - Streaming `_replyGuard.ts` limits enforced *while reading*, BEFORE allocating
//!   any message payload: `MAX_REPLY_BYTES = 128 MiB`, `MAX_MESSAGES = 50_000`,
//!   `MAX_ELEMENTS = 2_500_000`. Indefinite lengths and non-SEQUENCE tags fail closed.
//! - Per-I/O silence timeout (`30s`; connect `10s`) raced with `ctx.cancel_rx`;
//!   cancellation immediately drops the TLS stream without waiting for Unbind.
//! - Referrals (`SearchResultReference` 0x73 and `resultCode == 10`) are NEVER
//!   followed — zero outbound connections to server-named addresses.
//! - Strict UTF-8 attribute decoding: valid UTF-8 -> string, invalid UTF-8 ->
//!   `{"$base64": "..."}`; `dn` is scalar, all other attributes are always arrays.
//! - Exact `EffectScope` write-once tracking: `note_write_started` before the first
//!   byte of Add/Modify/Delete leaves; clean refusal codes call `note_write_refused`;
//!   any disconnect/timeout/cancel/ambiguous reply after the first byte calls
//!   `note_write_applied`, sets `retryable: false, repeat_unsafe: true`, and warns
//!   that the write may have happened.
//! - `bindPassword` is redacted from every error message.

use std::sync::OnceLock;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use regex::Regex;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use crate::connectors::groups::g17::pinned_socket::{self, PinnedIo};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::memory_budget::MemoryLease;
use crate::repeat_safety::RepeatSafety;

const LDAP_CONNECT_TIMEOUT_MS: u64 = 10_000;
const LDAP_OP_TIMEOUT_MS: u64 = 30_000;
const LDAP_DEFAULT_PORT: u16 = 636;

const MAX_ENTRIES: usize = 10_000;
const PAGE_SIZE: usize = 500;

/// `_replyGuard.ts` hard limits across a single connection.
const MAX_REPLY_BYTES: usize = 128 * 1024 * 1024;
const MAX_MESSAGES: usize = 50_000;
const MAX_ELEMENTS: usize = 2_500_000;

/// RFC 2696 Simple Paged Results Control OID.
const PAGED_RESULTS_OID: &str = "1.2.840.113556.1.4.319";

// ASN.1 / LDAPv3 BER tags
const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_ENUMERATED: u8 = 0x0A;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CONSTRUCTED_BIT: u8 = 0x20;

const OP_BIND_REQUEST: u8 = 0x60;
const OP_BIND_RESPONSE: u8 = 0x61;
const OP_UNBIND_REQUEST: u8 = 0x42;
const OP_SEARCH_REQUEST: u8 = 0x63;
const OP_SEARCH_RESULT_ENTRY: u8 = 0x64;
const OP_SEARCH_RESULT_DONE: u8 = 0x65;
const OP_MODIFY_REQUEST: u8 = 0x66;
const OP_MODIFY_RESPONSE: u8 = 0x67;
const OP_ADD_REQUEST: u8 = 0x68;
const OP_ADD_RESPONSE: u8 = 0x69;
const OP_DEL_REQUEST: u8 = 0x4A;
const OP_DEL_RESPONSE: u8 = 0x6B;
const OP_SEARCH_RESULT_REFERENCE: u8 = 0x73;
const TAG_CONTROLS: u8 = 0xA0;

// LDAP result codes (RFC 4511 §4.1.9)
const CODE_SUCCESS: u32 = 0;
const CODE_OPERATIONS_ERROR: u32 = 1;
const CODE_TIME_LIMIT_EXCEEDED: u32 = 3;
const CODE_SIZE_LIMIT_EXCEEDED: u32 = 4;
const CODE_REFERRAL: u32 = 10;
const CODE_ADMIN_LIMIT_EXCEEDED: u32 = 11;
const CODE_INVALID_CREDENTIALS: u32 = 49;
const CODE_INSUFFICIENT_ACCESS: u32 = 50;
const CODE_BUSY: u32 = 51;
const CODE_UNAVAILABLE: u32 = 52;
const CODE_NO_SUCH_OBJECT: u32 = 32;
const CODE_ENTRY_ALREADY_EXISTS: u32 = 68;

// ---------------------------------------------------------------------------
// Redaction & Error Classification (`ldap.errors.ts`)
// ---------------------------------------------------------------------------

pub fn redact_ldap_secret(s: &str, bind_password: Option<&str>) -> String {
    static RE_URL: OnceLock<Regex> = OnceLock::new();
    static RE_PW: OnceLock<Regex> = OnceLock::new();
    static RE_BIND_PW: OnceLock<Regex> = OnceLock::new();
    let re_url = RE_URL.get_or_init(|| Regex::new(r"(?i)(ldaps?://)[^/@:\s]+:[^/@\s]+@").unwrap());
    let re_pw = RE_PW.get_or_init(|| Regex::new(r"(?i)(password\s*[=:]\s*)\S+").unwrap());
    let re_bind_pw = RE_BIND_PW.get_or_init(|| Regex::new(r"(?i)(bindPassword\s*[=:]\s*)\S+").unwrap());

    let mut out = if let Some(pw) = bind_password {
        if !pw.is_empty() {
            s.replace(pw, "[REDACTED]")
        } else {
            s.to_string()
        }
    } else {
        s.to_string()
    };
    out = re_url.replace_all(&out, "${1}[REDACTED]:[REDACTED]@").into_owned();
    out = re_pw.replace_all(&out, "${1}[REDACTED]").into_owned();
    re_bind_pw.replace_all(&out, "${1}[REDACTED]").into_owned()
}

fn ldap_err(
    code: &str,
    message: String,
    retryable: bool,
    repeat_unsafe: bool,
    bind_password: Option<&str>,
) -> ConnectorError {
    ConnectorError {
        code: code.to_string(),
        vendor: "ldap".to_string(),
        message: redact_ldap_secret(&message, bind_password),
        retryable,
        repeat_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn plain_err(message: impl Into<String>, bind_password: Option<&str>) -> ConnectorError {
    ConnectorError {
        code: String::new(),
        vendor: "ldap".to_string(),
        message: redact_ldap_secret(&message.into(), bind_password),
        retryable: false,
        repeat_unsafe: false,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn api_err(message: impl Into<String>, bind_password: Option<&str>) -> ConnectorError {
    ldap_err("CONNECTOR_API_ERROR", message.into(), false, false, bind_password)
}

fn net_err(message: impl Into<String>, bind_password: Option<&str>) -> ConnectorError {
    ldap_err("CONNECTOR_NETWORK_ERROR", message.into(), true, false, bind_password)
}

fn cancel_err(bind_password: Option<&str>) -> ConnectorError {
    ldap_err("CONNECTOR_NETWORK_ERROR", "ldap operation aborted".into(), true, false, bind_password)
}

fn reply_refused(reason: &str) -> ConnectorError {
    api_err(format!("The LDAP server {reason}."), None)
}

fn reply_exceeded(limit: &str) -> ConnectorError {
    reply_refused(&format!(
        "returned more than {limit}. Use a narrower filter, fewer attributes or a lower size limit"
    ))
}

fn post_send_lost_err(detail: &str, op_label: &str, bind_password: Option<&str>) -> ConnectorError {
    ldap_err(
        "CONNECTOR_API_ERROR",
        format!(
            "LDAP connection lost after {op_label} was sent; the write may have happened. {detail}"
        ),
        false,
        true,
        bind_password,
    )
}

/// Result codes that prove the directory server rejected a write WITHOUT applying it.
fn is_definitive_write_refusal(code: u32) -> bool {
    matches!(
        code,
        CODE_REFERRAL
            | 16 // noSuchAttribute
            | 17 // undefinedAttributeType
            | 18 // inappropriateMatching
            | 19 // constraintViolation
            | 20 // attributeOrValueExists
            | 21 // invalidAttributeSyntax
            | CODE_NO_SUCH_OBJECT
            | 34 // invalidDNSyntax
            | CODE_INVALID_CREDENTIALS
            | CODE_INSUFFICIENT_ACCESS
            | 53 // unwillingToPerform
            | 64 // namingViolation
            | 65 // objectClassViolation
            | 66 // notAllowedOnNonLeaf
            | 67 // notAllowedOnRDN
            | CODE_ENTRY_ALREADY_EXISTS
            | 69 // objectClassModsProhibited
    )
}

fn format_ldap_result_detail(result_code: u32, diagnostic: &str, during_bind: bool) -> String {
    let hex = format!("0x{:02x}", result_code);
    if !diagnostic.is_empty() {
        format!("{diagnostic} Code: {hex}")
    } else if during_bind && result_code == CODE_INVALID_CREDENTIALS {
        format!("Invalid credentials during a bind operation. Code: {hex}")
    } else {
        let name = match result_code {
            CODE_OPERATIONS_ERROR => "Operations error",
            CODE_TIME_LIMIT_EXCEEDED => "Time limit exceeded",
            CODE_SIZE_LIMIT_EXCEEDED => "Size limit exceeded",
            CODE_REFERRAL => "Referral",
            CODE_ADMIN_LIMIT_EXCEEDED => "Admin limit exceeded",
            CODE_NO_SUCH_OBJECT => "No such object",
            CODE_INVALID_CREDENTIALS => "Invalid credentials",
            CODE_INSUFFICIENT_ACCESS => "Insufficient access rights",
            CODE_BUSY => "Server busy",
            CODE_UNAVAILABLE => "Server unavailable",
            CODE_ENTRY_ALREADY_EXISTS => "Entry already exists",
            _ => "LDAP error",
        };
        format!("{name}. Code: {hex}")
    }
}

fn classify_ldap_result(
    result_code: u32,
    diagnostic: &str,
    during_bind: bool,
    bind_password: Option<&str>,
) -> ConnectorError {
    let detail = format_ldap_result_detail(result_code, diagnostic, during_bind);
    match result_code {
        CODE_INVALID_CREDENTIALS => ldap_err(
            "CONNECTOR_AUTH_FAILED",
            format!("LDAP authentication failed — verify the bind DN and password. {detail}"),
            false,
            false,
            bind_password,
        ),
        CODE_INSUFFICIENT_ACCESS => ldap_err(
            "CONNECTOR_AUTH_FAILED",
            format!(
                "LDAP insufficient access rights — the bind account lacks permission for this operation. {detail}"
            ),
            false,
            false,
            bind_password,
        ),
        CODE_NO_SUCH_OBJECT => api_err(
            format!("LDAP no such object — check the base DN or entry DN. {detail}"),
            bind_password,
        ),
        CODE_ENTRY_ALREADY_EXISTS => api_err(
            format!("LDAP entry already exists — a record with this DN already exists. {detail}"),
            bind_password,
        ),
        CODE_SIZE_LIMIT_EXCEEDED | CODE_TIME_LIMIT_EXCEEDED | CODE_ADMIN_LIMIT_EXCEEDED => api_err(
            format!("LDAP limit exceeded — reduce the search scope or add a sizeLimit/timeLimit. {detail}"),
            bind_password,
        ),
        CODE_BUSY | CODE_UNAVAILABLE | CODE_OPERATIONS_ERROR => net_err(
            format!("LDAP server temporarily unavailable — will retry. {detail}"),
            bind_password,
        ),
        _ => api_err(detail, bind_password),
    }
}

// ---------------------------------------------------------------------------
// EffectScope helpers
// ---------------------------------------------------------------------------

fn note_observed(ctx: &ConnectorContext<'_>) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_observed();
    }
}

fn note_write_started(ctx: &ConnectorContext<'_>) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_sdk_request(crate::repeat_safety::RequestKind::Write);
    }
}

fn note_write_refused(ctx: &ConnectorContext<'_>, code: u32) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        let http_like = u16::try_from(code).ok();
        scope.note_refusal(true, http_like);
    }
}

fn note_write_applied(ctx: &ConnectorContext<'_>) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_write_applied();
    }
}

fn is_cancelled(ctx: &ConnectorContext<'_>) -> bool {
    ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow())
}

// ---------------------------------------------------------------------------
// Checks of names and filters (`RUN-SEC-059`) & Credential Parsing
// ---------------------------------------------------------------------------

fn assert_no_control_chars(value: &str, field: &str) -> Result<(), ConnectorError> {
    if value.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err(api_err(format!("{field}: control characters are not allowed"), None));
    }
    Ok(())
}

pub fn assert_balanced_ldap_filter(filter: &str) -> Result<(), ConnectorError> {
    assert_no_control_chars(filter, "ldap.filter")?;
    if filter.is_empty() {
        return Ok(());
    }
    let bytes = filter.as_bytes();
    if bytes[0] != b'(' || bytes[bytes.len() - 1] != b')' {
        return Err(api_err(
            "ldap.filter: a filter must be wrapped in parentheses, e.g. (uid=john)",
            None,
        ));
    }
    let mut depth: isize = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth < 0 {
                return Err(api_err("ldap.filter: unbalanced parentheses", None));
            }
            if depth == 0 && i != bytes.len() - 1 {
                return Err(api_err(
                    "ldap.filter: a filter must be a single parenthesized expression; multiple top-level groups indicate filter injection — escape interpolated values with escapeLdapFilterValue() before building the filter",
                    None,
                ));
            }
        }
    }
    if depth != 0 {
        return Err(api_err("ldap.filter: unbalanced parentheses", None));
    }
    Ok(())
}

fn assert_safe_base_dn(dn: &str) -> Result<(), ConnectorError> {
    assert_no_control_chars(dn, "ldap.baseDN")
}

fn assert_safe_dn(dn: &str) -> Result<(), ConnectorError> {
    assert_no_control_chars(dn, "ldap.dn")
}

struct LdapCreds<'a> {
    host: String,
    port: u16,
    bind_dn: &'a str,
    bind_password: &'a str,
    ca_cert: Option<&'a str>,
}

fn read_creds<'a>(ctx: &'a ConnectorContext<'a>) -> Result<LdapCreds<'a>, ConnectorError> {
    let conn = ctx
        .connection
        .ok_or_else(|| plain_err("Missing LDAP connection credentials", None))?;
    let raw_url = conn
        .creds
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| plain_err("ldap.url: missing URL in LDAP credentials", None))?;
    let bind_dn = conn
        .creds
        .get("bindDN")
        .and_then(Value::as_str)
        .ok_or_else(|| plain_err("Missing bindDN in LDAP credentials", None))?;
    let bind_password = conn
        .creds
        .get("bindPassword")
        .and_then(Value::as_str)
        .ok_or_else(|| plain_err("Missing bindPassword in LDAP credentials", None))?;
    let ca_cert = conn
        .creds
        .get("caCert")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    // Refuse plaintext ldap:// — credentials would be sent in cleartext.
    if raw_url
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("ldap://"))
    {
        return Err(plain_err(
            "ldap.url: plaintext ldap:// is not allowed — use ldaps:// (TLS) to protect credentials in transit",
            Some(bind_password),
        ));
    }

    let normalized = if raw_url
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("ldaps://"))
    {
        format!("https://{}", raw_url.get(8..).unwrap_or(""))
    } else {
        raw_url.to_string()
    };
    let parsed = Url::parse(&normalized).map_err(|_| {
        plain_err(
            format!("ldap.url: unable to parse host from URL \"{raw_url}\""),
            Some(bind_password),
        )
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(plain_err(
            "ldap.url: embedded credentials (user:pass@host) are not allowed — supply bindDN and bindPassword in the credential fields instead",
            Some(bind_password),
        ));
    }
    if parsed.scheme() != "https" {
        return Err(plain_err(
            "ldap.url: host not allowed — loopback, private, link-local, and metadata addresses are blocked.",
            Some(bind_password),
        ));
    }
    let host = parsed.host_str().ok_or_else(|| {
        plain_err(
            format!("ldap.url: unable to parse host from URL \"{raw_url}\""),
            Some(bind_password),
        )
    })?;
    let bare_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_string();
    let port = parsed.port().unwrap_or(LDAP_DEFAULT_PORT);
    Ok(LdapCreds {
        host: bare_host,
        port,
        bind_dn,
        bind_password,
        ca_cert,
    })
}

fn req_str<'a>(inputs: &'a Value, key: &str) -> Result<&'a str, ConnectorError> {
    inputs
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| api_err(format!("ldap.{key}: required non-empty string"), None))
}

// ---------------------------------------------------------------------------
// Value Encoding & Decoding (`normaliseEntry`, `encodeLdapValue`)
// ---------------------------------------------------------------------------

fn is_valid_base64(text: &str) -> bool {
    if text.len() % 4 != 0 {
        return false;
    }
    let bytes = text.as_bytes();
    let mut eq_seen = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'=' {
            eq_seen += 1;
            if eq_seen > 2 || i + 1 < bytes.len() && bytes[i + 1] != b'=' {
                return false;
            }
        } else if eq_seen > 0 || !(b.is_ascii_alphanumeric() || b == b'+' || b == b'/') {
            return false;
        }
    }
    true
}

fn encode_ldap_value(value: &Value, allow_null: bool) -> Result<Option<Vec<u8>>, ConnectorError> {
    match value {
        Value::Null => {
            if allow_null {
                Ok(None)
            } else {
                Err(api_err("ldap: null value is not allowed in modify changes", None))
            }
        }
        Value::String(s) => Ok(Some(s.as_bytes().to_vec())),
        Value::Number(n) => {
            let text = if let Some(f) = n.as_f64() {
                if f.is_finite() {
                    ryu_js::Buffer::new().format(f).to_string()
                } else {
                    n.to_string()
                }
            } else {
                n.to_string()
            };
            Ok(Some(text.into_bytes()))
        }
        Value::Bool(b) => Ok(Some(if *b { b"true".to_vec() } else { b"false".to_vec() })),
        Value::Object(map) => {
            if let Some(b64_val) = map.get("$base64") {
                if let Some(b64_str) = b64_val.as_str() {
                    if map.len() == 1 || allow_null {
                        if !is_valid_base64(b64_str) {
                            return Err(api_err(
                                "ldap: the text in $base64 is no valid base64",
                                None,
                            ));
                        }
                        let raw = B64_STD.decode(b64_str.as_bytes()).map_err(|_| {
                            api_err("ldap: the text in $base64 is no valid base64", None)
                        })?;
                        return Ok(Some(raw));
                    }
                }
            }
            if !allow_null {
                return Err(api_err(
                    "ldap: unsupported value object in modify changes",
                    None,
                ));
            }
            let mut normalized = value.clone();
            crate::connectors::groups::g6a::common::normalize_js_numbers(&mut normalized);
            Ok(Some(serde_json::to_string(&normalized).unwrap_or_default().into_bytes()))
        }
        Value::Array(_) => {
            if !allow_null {
                return Err(api_err(
                    "ldap: nested arrays are not allowed in modify changes",
                    None,
                ));
            }
            let mut normalized = value.clone();
            crate::connectors::groups::g6a::common::normalize_js_numbers(&mut normalized);
            Ok(Some(serde_json::to_string(&normalized).unwrap_or_default().into_bytes()))
        }
    }
}

fn decode_ldap_value(raw: &[u8]) -> Value {
    match std::str::from_utf8(raw) {
        Ok(s) => Value::String(s.to_string()),
        Err(_) => json!({ "$base64": B64_STD.encode(raw) }),
    }
}

// ---------------------------------------------------------------------------
// ASN.1 BER Encoder / Decoder
// ---------------------------------------------------------------------------

fn ber_push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        let b = (len as u32).to_be_bytes();
        out.extend_from_slice(&b[1..4]);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn ber_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + content.len());
    out.push(tag);
    ber_push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn ber_int(tag: u8, val: i64) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let cur = bytes[start];
        let next_msb = bytes[start + 1] & 0x80;
        if (cur == 0x00 && next_msb == 0x00) || (cur == 0xFF && next_msb == 0x80) {
            start += 1;
        } else {
            break;
        }
    }
    ber_tlv(tag, &bytes[start..])
}

fn ber_bool(val: bool) -> Vec<u8> {
    ber_tlv(TAG_BOOLEAN, &[if val { 0xFF } else { 0x00 }])
}

fn ber_octet_str(bytes: &[u8]) -> Vec<u8> {
    ber_tlv(TAG_OCTET_STRING, bytes)
}

fn ber_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut content = Vec::with_capacity(total);
    for p in parts {
        content.extend_from_slice(p);
    }
    ber_tlv(TAG_SEQUENCE, &content)
}

fn ber_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut content = Vec::with_capacity(total);
    for p in parts {
        content.extend_from_slice(p);
    }
    ber_tlv(TAG_SET, &content)
}

fn wrap_ldap_message(msg_id: i64, protocol_op: Vec<u8>, controls: Option<Vec<u8>>) -> Vec<u8> {
    let mut parts = Vec::with_capacity(3);
    parts.push(ber_int(TAG_INTEGER, msg_id));
    parts.push(protocol_op);
    if let Some(ctrl) = controls {
        parts.push(ctrl);
    }
    ber_seq(&parts)
}

fn encode_paged_control(page_size: usize, cookie: &[u8]) -> Vec<u8> {
    let ctrl_val = ber_seq(&[ber_int(TAG_INTEGER, page_size as i64), ber_octet_str(cookie)]);
    let control = ber_seq(&[
        ber_octet_str(PAGED_RESULTS_OID.as_bytes()),
        ber_bool(false),
        ber_octet_str(&ctrl_val),
    ]);
    ber_tlv(TAG_CONTROLS, &control)
}

#[derive(Clone, Copy)]
struct BerElem<'a> {
    tag: u8,
    content: &'a [u8],
}

struct BerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BerReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn next_elem(&mut self) -> Result<BerElem<'a>, ConnectorError> {
        if self.pos >= self.buf.len() {
            return Err(reply_refused("sent a truncated LDAP message"));
        }
        let tag = self.buf[self.pos];
        self.pos += 1;
        let len = self.read_len()?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| reply_refused("sent a message with an invalid length"))?;
        if end > self.buf.len() {
            return Err(reply_refused("sent a truncated LDAP message"));
        }
        let content = &self.buf[self.pos..end];
        self.pos = end;
        Ok(BerElem { tag, content })
    }

    fn read_len(&mut self) -> Result<usize, ConnectorError> {
        if self.pos >= self.buf.len() {
            return Err(reply_refused("sent a message with an invalid length"));
        }
        let first = self.buf[self.pos];
        self.pos += 1;
        if first < 0x80 {
            return Ok(first as usize);
        }
        let size = (first & 0x7F) as usize;
        if size == 0 || size > 4 {
            return Err(reply_refused("sent a message with an invalid length"));
        }
        if self.pos + size > self.buf.len() {
            return Err(reply_refused("sent a message with an invalid length"));
        }
        let mut val: usize = 0;
        for _ in 0..size {
            val = (val << 8) | (self.buf[self.pos] as usize);
            self.pos += 1;
        }
        Ok(val)
    }

    fn expect_int(&mut self) -> Result<i64, ConnectorError> {
        let el = self.next_elem()?;
        if el.tag != TAG_INTEGER && el.tag != TAG_ENUMERATED {
            return Err(reply_refused("sent an unexpected integer tag"));
        }
        if el.content.is_empty() || el.content.len() > 8 {
            return Err(reply_refused("sent an invalid integer length"));
        }
        let sign = if el.content[0] & 0x80 != 0 { -1i64 } else { 0i64 };
        let mut val = sign;
        for &b in el.content {
            val = (val << 8) | (b as i64);
        }
        Ok(val)
    }

    fn expect_bytes(&mut self) -> Result<&'a [u8], ConnectorError> {
        let el = self.next_elem()?;
        if el.tag != TAG_OCTET_STRING {
            return Err(reply_refused("sent an unexpected octet string tag"));
        }
        Ok(el.content)
    }
}

/// Count BER elements inside a complete message using the exact `_replyGuard.ts` rules.
fn check_ber_length_header(buf: &[u8]) -> Result<Option<(usize, usize)>, ConnectorError> {
    if buf.is_empty() {
        return Ok(None);
    }
    if buf[0] != TAG_SEQUENCE {
        return Err(reply_refused("sent something that is not an LDAP message"));
    }
    if buf.len() < 2 {
        return Ok(None);
    }
    let first = buf[1];
    if first < 0x80 {
        let start = 2usize;
        return Ok(Some((start, start + first as usize)));
    }
    let size = (first & 0x7F) as usize;
    if size == 0 || size > 4 {
        return Err(reply_refused("sent a message with an invalid length"));
    }
    let start = 2 + size;
    if buf.len() < start {
        return Ok(None);
    }
    let mut len: usize = 0;
    for &b in &buf[2..start] {
        len = (len << 8) | (b as usize);
    }
    let end = start
        .checked_add(len)
        .ok_or_else(|| reply_refused("sent a message with an invalid length"))?;
    Ok(Some((start, end)))
}

fn count_elements_checked(message: &[u8], total_elements: &mut usize) -> Result<(), ConnectorError> {
    let mut offset = 0usize;
    while offset < message.len() {
        *total_elements = total_elements
            .checked_add(1)
            .ok_or_else(|| reply_exceeded(&format!("{MAX_ELEMENTS} values")))?;
        if *total_elements > MAX_ELEMENTS {
            return Err(reply_exceeded(&format!("{MAX_ELEMENTS} values")));
        }
        let slice = &message[offset..];
        if slice.len() < 2 {
            return Ok(());
        }
        let tag = slice[0];
        let first = slice[1];
        let (start, end) = if first < 0x80 {
            (2usize, 2usize + first as usize)
        } else {
            let size = (first & 0x7F) as usize;
            if size == 0 || size > 4 {
                return Err(reply_refused("sent a message with an invalid length"));
            }
            let s = 2 + size;
            if slice.len() < s {
                return Ok(());
            }
            let mut len: usize = 0;
            for &b in &slice[2..s] {
                len = (len << 8) | (b as usize);
            }
            let e = s
                .checked_add(len)
                .ok_or_else(|| reply_refused("sent a message with an invalid length"))?;
            (s, e)
        };
        let next = if (tag & TAG_CONSTRUCTED_BIT) != 0 {
            offset + start
        } else {
            offset + end
        };
        if next <= offset {
            return Err(reply_refused("sent a message with an invalid length"));
        }
        offset = next;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// RFC 4515 Search Filter Parser -> BER
// ---------------------------------------------------------------------------

fn unescape_filter_value(raw: &str) -> Result<Vec<u8>, ConnectorError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 2 >= bytes.len() {
                return Err(api_err("ldap.filter: incomplete escape sequence", None));
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| api_err("ldap.filter: invalid hex escape in filter", None))?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| api_err("ldap.filter: invalid hex escape in filter", None))?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

const MAX_FILTER_DEPTH: usize = 100;

fn encode_ldap_filter(filter: &str) -> Result<Vec<u8>, ConnectorError> {
    let s = if filter.is_empty() {
        "(objectClass=*)"
    } else {
        filter
    };
    let mut pos = 0usize;
    let encoded = parse_filter_node(s, &mut pos, 0)?;
    if pos != s.len() {
        return Err(api_err("ldap.filter: trailing characters after filter", None));
    }
    Ok(encoded)
}

fn parse_filter_node(s: &str, pos: &mut usize, depth: usize) -> Result<Vec<u8>, ConnectorError> {
    if depth > MAX_FILTER_DEPTH {
        return Err(api_err(
            format!("ldap.filter: filter nesting exceeds maximum depth ({MAX_FILTER_DEPTH})"),
            None,
        ));
    }
    let bytes = s.as_bytes();
    if *pos >= bytes.len() || bytes[*pos] != b'(' {
        return Err(api_err(
            "ldap.filter: a filter must be wrapped in parentheses, e.g. (uid=john)",
            None,
        ));
    }
    *pos += 1; // skip '('
    if *pos >= bytes.len() {
        return Err(api_err("ldap.filter: unbalanced parentheses", None));
    }
    match bytes[*pos] {
        b'&' | b'|' => {
            let tag = if bytes[*pos] == b'&' { 0xA0 } else { 0xA1 };
            *pos += 1;
            let mut content = Vec::new();
            let mut count = 0usize;
            while *pos < bytes.len() && bytes[*pos] == b'(' {
                content.extend_from_slice(&parse_filter_node(s, pos, depth + 1)?);
                count += 1;
            }
            if count == 0 {
                return Err(api_err("ldap.filter: logical filter group cannot be empty", None));
            }
            if *pos >= bytes.len() || bytes[*pos] != b')' {
                return Err(api_err("ldap.filter: unbalanced parentheses", None));
            }
            *pos += 1;
            Ok(ber_tlv(tag, &content))
        }
        b'!' => {
            *pos += 1;
            let inner = parse_filter_node(s, pos, depth + 1)?;
            if *pos >= bytes.len() || bytes[*pos] != b')' {
                return Err(api_err("ldap.filter: unbalanced parentheses", None));
            }
            *pos += 1;
            Ok(ber_tlv(0xA2, &inner))
        }
        _ => {
            let start = *pos;
            while *pos < bytes.len() && bytes[*pos] != b')' {
                if bytes[*pos] == b'(' {
                    return Err(api_err("ldap.filter: unexpected '(' inside filter item", None));
                }
                *pos += 1;
            }
            if *pos >= bytes.len() || bytes[*pos] != b')' {
                return Err(api_err("ldap.filter: unbalanced parentheses", None));
            }
            let item = &s[start..*pos];
            *pos += 1; // skip ')'
            encode_filter_item(item)
        }
    }
}

fn encode_filter_item(item: &str) -> Result<Vec<u8>, ConnectorError> {
    // Match ldapts FilterParser._parseExpressionFilterFromString:
    // attribute name must match ASCII ^[\w.;-]+ (or start with ':' for extensible match).
    let (attribute, remaining) = if item.starts_with(':') {
        ("", item)
    } else {
        let len = item
            .bytes()
            .take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b';' | b'-'))
            .count();
        if len == 0 {
            return Err(api_err(format!("ldap.filter: invalid attribute name: {item}"), None));
        }
        (&item[..len], &item[len..])
    };

    if remaining == "=*" && !attribute.is_empty() {
        return Ok(ber_tlv(0x87, attribute.as_bytes()));
    }
    if let Some(val_str) = remaining.strip_prefix('=') {
        if val_str.contains('*') {
            let segs: Vec<&str> = val_str.split('*').collect();
            let mut sub_items = Vec::new();
            for (idx, seg) in segs.iter().enumerate() {
                // Match ldapts SubstringFilter: skip empty initial/final,
                // keep empty `any` segments (e.g. `(cn=**)` -> `81 00`).
                if (idx == 0 || idx + 1 == segs.len()) && seg.is_empty() {
                    continue;
                }
                let decoded = unescape_filter_value(seg)?;
                let tag = if idx == 0 {
                    0x80 // initial
                } else if idx + 1 == segs.len() {
                    0x82 // final
                } else {
                    0x81 // any
                };
                sub_items.extend_from_slice(&ber_tlv(tag, &decoded));
            }
            let mut content = ber_octet_str(attribute.as_bytes());
            content.extend_from_slice(&ber_tlv(TAG_SEQUENCE, &sub_items));
            return Ok(ber_tlv(0xA4, &content));
        }
        return Ok(ber_tlv(
            0xA3,
            &[
                ber_octet_str(attribute.as_bytes()),
                ber_octet_str(&unescape_filter_value(val_str)?),
            ]
            .concat(),
        ));
    }
    if let Some(val_str) = remaining.strip_prefix(">=") {
        return Ok(ber_tlv(
            0xA5,
            &[
                ber_octet_str(attribute.as_bytes()),
                ber_octet_str(&unescape_filter_value(val_str)?),
            ]
            .concat(),
        ));
    }
    if let Some(val_str) = remaining.strip_prefix("<=") {
        return Ok(ber_tlv(
            0xA6,
            &[
                ber_octet_str(attribute.as_bytes()),
                ber_octet_str(&unescape_filter_value(val_str)?),
            ]
            .concat(),
        ));
    }
    if let Some(val_str) = remaining.strip_prefix("~=") {
        return Ok(ber_tlv(
            0xA8,
            &[
                ber_octet_str(attribute.as_bytes()),
                ber_octet_str(&unescape_filter_value(val_str)?),
            ]
            .concat(),
        ));
    }
    if let Some(after_colon) = remaining.strip_prefix(':') {
        // Match ldapts _parseExtensibleFilterFromString: [:dn][:rule]:=value
        let mut fields: Vec<&str> = after_colon.split(':').collect();
        if fields.is_empty() {
            return Err(api_err(format!("ldap.filter: invalid extensible filter: {item}"), None));
        }
        let mut dn_attrs = false;
        let mut rule_opt: Option<&str> = None;
        if fields[0].eq_ignore_ascii_case("dn") {
            dn_attrs = true;
            fields.remove(0);
        }
        if !fields.is_empty() && !fields[0].starts_with('=') {
            rule_opt = Some(fields.remove(0));
        }
        if fields.is_empty() || !fields[0].starts_with('=') {
            return Err(api_err(format!("ldap.filter: missing := in extensible filter: {item}"), None));
        }
        let joined = fields.join(":");
        let val_str = &joined[1..];
        let mut content = Vec::new();
        if let Some(rule) = rule_opt {
            if !rule.is_empty() {
                content.extend_from_slice(&ber_tlv(0x81, rule.as_bytes()));
            }
        }
        if !attribute.is_empty() {
            content.extend_from_slice(&ber_tlv(0x82, attribute.as_bytes()));
        }
        content.extend_from_slice(&ber_tlv(0x83, &unescape_filter_value(val_str)?));
        if dn_attrs {
            content.extend_from_slice(&ber_tlv(0x84, &[0xFF]));
        }
        return Ok(ber_tlv(0xA9, &content));
    }
    Err(api_err(format!("ldap.filter: invalid expression: {item}"), None))
}

// ---------------------------------------------------------------------------
// LDAP Connection (streaming BER reader + replyGuard + silence timeout)
// ---------------------------------------------------------------------------

struct LdapConn {
    io: Box<dyn PinnedIo>,
    rx_buf: Vec<u8>,
    next_msg_id: i64,
    total_bytes: usize,
    total_messages: usize,
    total_elements: usize,
    op_timeout: Duration,
    last_refusal: Option<u32>,
    last_server_response: Option<u32>,
    bind_password: String,
    lease: Option<MemoryLease>,
}

struct LdapMessage<'a> {
    msg_id: i64,
    op_tag: u8,
    op_content: &'a [u8],
    controls: Option<&'a [u8]>,
}

fn parse_ldap_message(raw: &[u8]) -> Result<LdapMessage<'_>, ConnectorError> {
    let mut top = BerReader::new(raw);
    let seq = top.next_elem()?;
    if seq.tag != TAG_SEQUENCE {
        return Err(reply_refused("sent something that is not an LDAP message"));
    }
    let mut inner = BerReader::new(seq.content);
    let msg_id = inner.expect_int()?;
    let op = inner.next_elem()?;
    let controls = if !inner.is_empty() {
        let el = inner.next_elem()?;
        if el.tag == TAG_CONTROLS {
            Some(el.content)
        } else {
            None
        }
    } else {
        None
    };
    Ok(LdapMessage {
        msg_id,
        op_tag: op.tag,
        op_content: op.content,
        controls,
    })
}

struct LdapResult {
    result_code: u32,
    diagnostic: String,
}

fn parse_ldap_result(content: &[u8]) -> Result<LdapResult, ConnectorError> {
    let mut r = BerReader::new(content);
    let code_i64 = r.expect_int()?;
    if code_i64 < 0 {
        return Err(reply_refused("sent an invalid result code"));
    }
    let _matched_dn = r.expect_bytes()?;
    let diag_bytes = r.expect_bytes()?;
    let diagnostic = String::from_utf8_lossy(diag_bytes).into_owned();
    Ok(LdapResult {
        result_code: code_i64 as u32,
        diagnostic,
    })
}

fn parse_search_entry(content: &[u8]) -> Result<Map<String, Value>, ConnectorError> {
    let mut r = BerReader::new(content);
    let dn_bytes = r.expect_bytes()?;
    let dn = String::from_utf8_lossy(dn_bytes).into_owned();
    let attrs_seq = r.next_elem()?;
    if attrs_seq.tag != TAG_SEQUENCE {
        return Err(reply_refused("sent invalid search entry attributes"));
    }
    let mut out = Map::new();
    out.insert("dn".to_string(), Value::String(dn));
    let mut attrs_r = BerReader::new(attrs_seq.content);
    while !attrs_r.is_empty() {
        let pa = attrs_r.next_elem()?;
        if pa.tag != TAG_SEQUENCE {
            return Err(reply_refused("sent invalid partial attribute"));
        }
        let mut pa_r = BerReader::new(pa.content);
        let attr_name_bytes = pa_r.expect_bytes()?;
        let attr_name = String::from_utf8_lossy(attr_name_bytes).into_owned();
        let vals_set = pa_r.next_elem()?;
        if vals_set.tag != TAG_SET {
            return Err(reply_refused("sent invalid attribute value set"));
        }
        let mut vals_r = BerReader::new(vals_set.content);
        let mut vals = Vec::new();
        while !vals_r.is_empty() {
            let v = vals_r.expect_bytes()?;
            vals.push(decode_ldap_value(v));
        }
        out.insert(attr_name, Value::Array(vals));
    }
    Ok(out)
}

fn parse_paged_cookie(controls: Option<&[u8]>) -> Option<Vec<u8>> {
    let raw = controls?;
    let mut r = BerReader::new(raw);
    while !r.is_empty() {
        let ctrl_el = r.next_elem().ok()?;
        if ctrl_el.tag != TAG_SEQUENCE {
            continue;
        }
        let mut cr = BerReader::new(ctrl_el.content);
        let oid = cr.expect_bytes().ok()?;
        if oid != PAGED_RESULTS_OID.as_bytes() {
            continue;
        }
        // Optional criticality BOOLEAN before controlValue OCTET STRING
        while !cr.is_empty() {
            let next = cr.next_elem().ok()?;
            if next.tag == TAG_OCTET_STRING {
                let mut vr = BerReader::new(next.content);
                let seq = vr.next_elem().ok()?;
                if seq.tag != TAG_SEQUENCE {
                    return None;
                }
                let mut inner = BerReader::new(seq.content);
                let _size = inner.expect_int().ok()?;
                let cookie = inner.expect_bytes().ok()?;
                return Some(cookie.to_vec());
            }
        }
    }
    None
}

fn request_type_label(op_tag: u8) -> &'static str {
    match op_tag {
        OP_BIND_REQUEST => "BindRequest (0x60)",
        OP_SEARCH_REQUEST => "SearchRequest (0x63)",
        OP_MODIFY_REQUEST => "ModifyRequest (0x66)",
        OP_ADD_REQUEST => "AddRequest (0x68)",
        OP_DEL_REQUEST => "DelRequest (0x4a)",
        _ => "LDAPRequest",
    }
}

impl LdapConn {
    fn alloc_msg_id(&mut self) -> i64 {
        let id = self.next_msg_id;
        self.next_msg_id += 1;
        id
    }

    async fn send_bytes(
        &mut self,
        ctx: &ConnectorContext<'_>,
        bytes: &[u8],
        op_tag: u8,
    ) -> Result<(), ConnectorError> {
        let pw = self.bind_password.clone();
        let res = pinned_socket::race_cancel(
            &ctx.cancel_rx,
            tokio::time::timeout(self.op_timeout, async {
                self.io.write_all(bytes).await?;
                self.io.flush().await
            }),
            || cancel_err(Some(&pw)),
        )
        .await?;
        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(net_err(
                format!(
                    "LDAP network error — check the server URL and firewall rules. {e}. Message type: {}",
                    request_type_label(op_tag)
                ),
                Some(&pw),
            )),
            Err(_) => Err(net_err(
                format!(
                    "LDAP network error — check the server URL and firewall rules. Operation timeout. Message type: {}",
                    request_type_label(op_tag)
                ),
                Some(&pw),
            )),
        }
    }

    /// Read one complete LDAPMessage from the stream, enforcing `_replyGuard.ts`
    /// caps *while reading* and before allocating the full message length.
    async fn read_message_raw(
        &mut self,
        ctx: &ConnectorContext<'_>,
        op_tag: u8,
    ) -> Result<Vec<u8>, ConnectorError> {
        let pw = self.bind_password.clone();
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            if let Some((_start, end)) = check_ber_length_header(&self.rx_buf)? {
                if end > MAX_REPLY_BYTES {
                    return Err(reply_exceeded(&format!(
                        "{} MiB",
                        MAX_REPLY_BYTES / 1024 / 1024
                    )));
                }
                if self.rx_buf.len() >= end {
                    let msg: Vec<u8> = self.rx_buf.drain(..end).collect();
                    self.total_messages = self
                        .total_messages
                        .checked_add(1)
                        .ok_or_else(|| reply_exceeded(&format!("{MAX_MESSAGES} messages")))?;
                    if self.total_messages > MAX_MESSAGES {
                        return Err(reply_exceeded(&format!("{MAX_MESSAGES} messages")));
                    }
                    count_elements_checked(&msg, &mut self.total_elements)?;
                    return Ok(msg);
                }
            }

            let read_res = pinned_socket::race_cancel(
                &ctx.cancel_rx,
                tokio::time::timeout(self.op_timeout, self.io.read(&mut chunk)),
                || cancel_err(Some(&pw)),
            )
            .await?;

            let n = match read_res {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    return Err(net_err(
                        format!(
                            "LDAP network error — check the server URL and firewall rules. {e}. Message type: {}",
                            request_type_label(op_tag)
                        ),
                        Some(&pw),
                    ));
                }
                Err(_) => {
                    return Err(net_err(
                        format!(
                            "LDAP network error — check the server URL and firewall rules. Operation timeout. Message type: {}",
                            request_type_label(op_tag)
                        ),
                        Some(&pw),
                    ));
                }
            };

            if n == 0 {
                return Err(net_err(
                    format!(
                        "LDAP network error — check the server URL and firewall rules. Connection closed before message response was received. Message type: {}",
                        request_type_label(op_tag)
                    ),
                    Some(&pw),
                ));
            }

            self.total_bytes = self
                .total_bytes
                .checked_add(n)
                .ok_or_else(|| reply_exceeded(&format!("{} MiB", MAX_REPLY_BYTES / 1024 / 1024)))?;
            if self.total_bytes > MAX_REPLY_BYTES {
                return Err(reply_exceeded(&format!(
                    "{} MiB",
                    MAX_REPLY_BYTES / 1024 / 1024
                )));
            }
            if let Some(ref mut lease) = self.lease {
                lease
                    .try_grow(n)
                    .map_err(|_| reply_exceeded(&format!("{} MiB", MAX_REPLY_BYTES / 1024 / 1024)))?;
            }
            self.rx_buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn bind(
        &mut self,
        ctx: &ConnectorContext<'_>,
        bind_dn: &str,
        bind_password: &str,
    ) -> Result<(), ConnectorError> {
        let msg_id = self.alloc_msg_id();
        let mut body = Vec::new();
        body.extend_from_slice(&ber_int(TAG_INTEGER, 3));
        body.extend_from_slice(&ber_octet_str(bind_dn.as_bytes()));
        body.extend_from_slice(&ber_tlv(0x80, bind_password.as_bytes()));
        let frame = wrap_ldap_message(msg_id, ber_tlv(OP_BIND_REQUEST, &body), None);
        self.send_bytes(ctx, &frame, OP_BIND_REQUEST).await?;
        let raw = self.read_message_raw(ctx, OP_BIND_REQUEST).await?;
        let msg = parse_ldap_message(&raw)?;
        if msg.msg_id == 0 {
            return Err(net_err(
                "LDAP network error — check the server URL and firewall rules. The LDAP server closed the connection.",
                Some(&self.bind_password),
            ));
        }
        if msg.msg_id != msg_id || msg.op_tag != OP_BIND_RESPONSE {
            return Err(reply_refused("sent an unexpected bind response"));
        }
        let res = parse_ldap_result(msg.op_content)?;
        if res.result_code != CODE_SUCCESS {
            return Err(classify_ldap_result(
                res.result_code,
                &res.diagnostic,
                true,
                Some(&self.bind_password),
            ));
        }
        Ok(())
    }

    async fn unbind_best_effort(&mut self, ctx: &ConnectorContext<'_>) {
        if is_cancelled(ctx) {
            return;
        }
        let msg_id = self.alloc_msg_id();
        let frame = wrap_ldap_message(msg_id, ber_tlv(OP_UNBIND_REQUEST, &[]), None);
        let _ = tokio::time::timeout(Duration::from_millis(2_000), async {
            let _ = self.io.write_all(&frame).await;
            let _ = self.io.flush().await;
            let _ = self.io.shutdown().await;
        })
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn search_once(
        &mut self,
        ctx: &ConnectorContext<'_>,
        base_dn: &str,
        scope: i64,
        filter_ber: &[u8],
        attrs: &[String],
        size_limit: i64,
        paged: Option<(usize, &[u8])>,
    ) -> Result<(Vec<Map<String, Value>>, u32, String, Option<Vec<u8>>), ConnectorError> {
        let msg_id = self.alloc_msg_id();
        let mut attr_bytes = Vec::new();
        for a in attrs {
            attr_bytes.extend_from_slice(&ber_octet_str(a.as_bytes()));
        }
        let mut body = Vec::new();
        body.extend_from_slice(&ber_octet_str(base_dn.as_bytes()));
        body.extend_from_slice(&ber_int(TAG_ENUMERATED, scope));
        body.extend_from_slice(&ber_int(TAG_ENUMERATED, 0)); // neverDerefAliases
        body.extend_from_slice(&ber_int(TAG_INTEGER, size_limit));
        body.extend_from_slice(&ber_int(TAG_INTEGER, 0)); // timeLimit=0
        body.extend_from_slice(&ber_bool(false)); // typesOnly=false
        body.extend_from_slice(filter_ber);
        body.extend_from_slice(&ber_tlv(TAG_SEQUENCE, &attr_bytes));

        let controls = paged.map(|(ps, cookie)| encode_paged_control(ps, cookie));
        let frame = wrap_ldap_message(msg_id, ber_tlv(OP_SEARCH_REQUEST, &body), controls);
        self.send_bytes(ctx, &frame, OP_SEARCH_REQUEST).await?;

        let mut entries = Vec::new();
        loop {
            let raw = self.read_message_raw(ctx, OP_SEARCH_REQUEST).await?;
            let msg = parse_ldap_message(&raw)?;
            if msg.msg_id == 0 {
                return Err(net_err(
                    "LDAP network error — check the server URL and firewall rules. The LDAP server closed the connection.",
                    Some(&self.bind_password),
                ));
            }
            if msg.msg_id != msg_id {
                return Err(reply_refused("sent a mismatched LDAP message ID"));
            }
            match msg.op_tag {
                OP_SEARCH_RESULT_ENTRY => {
                    entries.push(parse_search_entry(msg.op_content)?);
                }
                OP_SEARCH_RESULT_REFERENCE => {
                    // NEVER follow referrals to server-named addresses.
                    continue;
                }
                OP_SEARCH_RESULT_DONE => {
                    let res = parse_ldap_result(msg.op_content)?;
                    let cookie = parse_paged_cookie(msg.controls);
                    return Ok((entries, res.result_code, res.diagnostic, cookie));
                }
                _ => {
                    return Err(reply_refused("sent an unexpected search response tag"));
                }
            }
        }
    }
}

async fn connect_and_bind(
    ctx: &ConnectorContext<'_>,
    creds: &LdapCreds<'_>,
) -> Result<LdapConn, ConnectorError> {
    if is_cancelled(ctx) {
        return Err(cancel_err(Some(creds.bind_password)));
    }
    let pw = creds.bind_password.to_string();
    let (io, _addr) = pinned_socket::connect_pinned_io(
        ctx,
        "ldap",
        &["ldaps"],
        &creds.host,
        creds.port,
        true, // TLS only — never fall back to plaintext
        creds.ca_cert,
        Duration::from_millis(LDAP_CONNECT_TIMEOUT_MS),
        || cancel_err(Some(&pw)),
    )
    .await
    .map_err(|mut e| {
        if e.message.contains("host not allowed") {
            e.code = String::new();
            e.retryable = false;
            e.message = "ldap.url: host not allowed — loopback, private, link-local, and metadata addresses are blocked.".to_string();
        } else if e.code == "CONNECTOR_NETWORK_ERROR" && !e.message.starts_with("LDAP network error") && e.message != "ldap operation aborted" {
            e.message = redact_ldap_secret(
                &format!("LDAP network error — check the server URL and firewall rules. {}", e.message),
                Some(creds.bind_password),
            );
        } else {
            e.message = redact_ldap_secret(&e.message, Some(creds.bind_password));
        }
        e
    })?;

    let lease = ctx
        .http_opts
        .memory_budget
        .as_ref()
        .map(|(b, rid)| MemoryLease::empty(b.clone(), *rid));

    let mut conn = LdapConn {
        io,
        rx_buf: Vec::new(),
        next_msg_id: 1,
        total_bytes: 0,
        total_messages: 0,
        total_elements: 0,
        op_timeout: Duration::from_millis(LDAP_OP_TIMEOUT_MS),
        last_refusal: None,
        last_server_response: None,
        bind_password: pw,
        lease,
    };

    if is_cancelled(ctx) {
        return Err(cancel_err(Some(creds.bind_password)));
    }

    conn.bind(ctx, creds.bind_dn, creds.bind_password).await?;
    Ok(conn)
}

fn map_write_err(
    ctx: &ConnectorContext<'_>,
    conn: &LdapConn,
    sent: bool,
    is_unsafe: bool,
    op_label: &str,
    mut err: ConnectorError,
) -> ConnectorError {
    if sent {
        if let Some(rc) = conn.last_refusal {
            note_write_refused(ctx, rc);
            return err;
        }
        // Repeatable (idempotent) writes (delete, all-replace modify) may retry
        // on network loss, busy (51), or unavailable (52) — Job 23(c).
        if !is_unsafe {
            return err;
        }
        note_write_applied(ctx);
        // If the server explicitly answered (e.g., busy 51 / unavailable 52),
        // preserve Node's error message verbatim instead of claiming connection lost (Job 23d).
        if conn.last_server_response.is_some() {
            err.retryable = false;
            err.repeat_unsafe = true;
            return err;
        }
        if err.code == "CONNECTOR_NETWORK_ERROR" || err.message == "ldap operation aborted" {
            return post_send_lost_err(&err.message, op_label, Some(&conn.bind_password));
        }
        err.retryable = false;
        err.repeat_unsafe = true;
        if !err.message.contains("may have happened") {
            err.message = format!(
                "{} The write may have happened.",
                err.message.trim_end()
            );
        }
    }
    err
}

// ---------------------------------------------------------------------------
// Action 1: ldap.ldap-search (v3, ReadOnly)
// ---------------------------------------------------------------------------

fn run_search<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let base_dn = req_str(ctx.inputs, "baseDN")?;
        let filter = ctx
            .inputs
            .get("filter")
            .and_then(Value::as_str)
            .unwrap_or("(objectClass=*)");
        let scope_str = ctx
            .inputs
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("sub");
        let scope = match scope_str {
            "base" => 0i64,
            "one" => 1i64,
            "sub" => 2i64,
            _ => return Err(api_err("ldap.scope: must be one of base, one, sub", None)),
        };
        let attributes_str = ctx
            .inputs
            .get("attributes")
            .and_then(Value::as_str)
            .unwrap_or("");
        let size_limit_in = ctx
            .inputs
            .get("sizeLimit")
            .and_then(crate::connectors::groups::g6a::common::json_whole_i64)
            .unwrap_or(200);
        if !(0..=MAX_ENTRIES as i64).contains(&size_limit_in) {
            return Err(api_err(
                format!("ldap.sizeLimit: must be between 0 and {MAX_ENTRIES}"),
                None,
            ));
        }

        // RUN-SEC-059 pre-egress guards
        assert_safe_base_dn(base_dn)?;
        assert_balanced_ldap_filter(filter)?;
        let filter_ber = encode_ldap_filter(filter)?;

        let creds = read_creds(ctx)?;
        note_observed(ctx);

        let attr_list: Vec<String> = if attributes_str.is_empty() {
            Vec::new()
        } else {
            attributes_str
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        };

        let mut conn = connect_and_bind(ctx, &creds).await?;

        let wanted = if size_limit_in == 0 {
            MAX_ENTRIES
        } else {
            size_limit_in as usize
        };
        let page_size = PAGE_SIZE.min(wanted.saturating_add(1));

        let res = async {
            let mut found: Vec<Map<String, Value>> = Vec::new();
            let mut has_more = false;
            let mut cookie: Vec<u8> = Vec::new();
            let mut size_limit_hit = false;

            loop {
                let (batch, rc, diag, next_cookie) = conn
                    .search_once(
                        ctx,
                        base_dn,
                        scope,
                        &filter_ber,
                        &attr_list,
                        0,
                        Some((page_size, &cookie)),
                    )
                    .await?;
                if rc == CODE_SIZE_LIMIT_EXCEEDED {
                    size_limit_hit = true;
                    break;
                }
                if rc != CODE_SUCCESS {
                    return Err(classify_ldap_result(
                        rc,
                        &diag,
                        false,
                        Some(&conn.bind_password),
                    ));
                }
                found.extend(batch);
                if found.len() > wanted {
                    has_more = true;
                    break;
                }
                match next_cookie {
                    Some(c) if !c.is_empty() => cookie = c,
                    _ => break,
                }
            }

            if size_limit_hit {
                // OpenLDAP-style server cap across pages: fall back to non-paged search with explicit sizeLimit.
                let (batch, rc, diag, _) = conn
                    .search_once(
                        ctx,
                        base_dn,
                        scope,
                        &filter_ber,
                        &attr_list,
                        wanted as i64,
                        None,
                    )
                    .await?;
                if rc != CODE_SUCCESS && rc != CODE_SIZE_LIMIT_EXCEEDED {
                    return Err(classify_ldap_result(
                        rc,
                        &diag,
                        false,
                        Some(&conn.bind_password),
                    ));
                }
                found = batch;
                has_more = true;
            }

            found.truncate(wanted);
            // Match ldapts SearchEntry.toObject(requestAttributes): fill missing requested
            // attributes with empty arrays (case-insensitive comparison) — Job 23(b).
            if !attr_list.is_empty() {
                for entry in &mut found {
                    for req_attr in &attr_list {
                        let exists = entry
                            .keys()
                            .any(|k| k.eq_ignore_ascii_case(req_attr));
                        if !exists {
                            entry.insert(req_attr.clone(), Value::Array(Vec::new()));
                        }
                    }
                }
            }
            let entries: Vec<Value> = found.into_iter().map(Value::Object).collect();
            let count = entries.len();
            Ok(json!({
                "entries": entries,
                "count": count,
                "hasMore": has_more,
            }))
        }
        .await;

        conn.unbind_best_effort(ctx).await;
        res
    })
}

// ---------------------------------------------------------------------------
// Action 2: ldap.ldap-add-entry (v3, Unsafe)
// ---------------------------------------------------------------------------

fn run_add_entry<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let dn = req_str(ctx.inputs, "dn")?;
        let attrs_obj = ctx
            .inputs
            .get("attributes")
            .and_then(Value::as_object)
            .ok_or_else(|| api_err("ldap.attributes: must be an object", None))?;

        assert_safe_dn(dn)?;

        let mut encoded_attrs: Vec<Vec<u8>> = Vec::new();
        for (attr_name, val) in attrs_obj {
            let items: Vec<&Value> = match val {
                Value::Array(arr) => arr.iter().collect(),
                other => vec![other],
            };
            let mut vals_ber: Vec<Vec<u8>> = Vec::new();
            for item in items {
                if let Some(raw) = encode_ldap_value(item, true)? {
                    vals_ber.push(ber_octet_str(&raw));
                }
            }
            if !vals_ber.is_empty() {
                encoded_attrs.push(ber_seq(&[
                    ber_octet_str(attr_name.as_bytes()),
                    ber_set(&vals_ber),
                ]));
            }
        }

        let creds = read_creds(ctx)?;
        note_observed(ctx);
        let mut conn = connect_and_bind(ctx, &creds).await?;

        let mut body = ber_octet_str(dn.as_bytes());
        let attrs_seq = ber_seq(&encoded_attrs);
        body.extend_from_slice(&attrs_seq);
        let msg_id = conn.alloc_msg_id();
        let frame = wrap_ldap_message(msg_id, ber_tlv(OP_ADD_REQUEST, &body), None);

        let mut sent = false;
        let res = async {
            sent = true;
            note_write_started(ctx);
            conn.send_bytes(ctx, &frame, OP_ADD_REQUEST).await?;
            let raw = conn.read_message_raw(ctx, OP_ADD_REQUEST).await?;
            let msg = parse_ldap_message(&raw)?;
            if msg.msg_id == 0 {
                return Err(net_err(
                    "LDAP network error — check the server URL and firewall rules. The LDAP server closed the connection.",
                    Some(&conn.bind_password),
                ));
            }
            if msg.msg_id != msg_id || msg.op_tag != OP_ADD_RESPONSE {
                return Err(reply_refused("sent an unexpected add response"));
            }
            let r = parse_ldap_result(msg.op_content)?;
            if r.result_code != CODE_SUCCESS {
                conn.last_server_response = Some(r.result_code);
                if is_definitive_write_refusal(r.result_code) {
                    conn.last_refusal = Some(r.result_code);
                }
                return Err(classify_ldap_result(
                    r.result_code,
                    &r.diagnostic,
                    false,
                    Some(&conn.bind_password),
                ));
            }
            Ok(json!({ "success": true, "dn": dn }))
        }
        .await
        .map_err(|e| map_write_err(ctx, &conn, sent, true, "AddRequest", e));

        conn.unbind_best_effort(ctx).await;
        res
    })
}

// ---------------------------------------------------------------------------
// Action 3: ldap.ldap-modify-entry (v3, Dynamic repeatSafety)
// ---------------------------------------------------------------------------

fn modify_repeat_safety(inputs: &Value) -> RepeatSafety {
    let all_replace = inputs
        .get("changes")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .all(|c| c.get("operation").and_then(Value::as_str) == Some("replace"))
        });
    if all_replace {
        RepeatSafety::Idempotent
    } else {
        RepeatSafety::Unsafe
    }
}

fn run_modify_entry<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let dn = req_str(ctx.inputs, "dn")?;
        let changes_arr = ctx
            .inputs
            .get("changes")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| api_err("ldap.changes: must be a non-empty array", None))?;

        assert_safe_dn(dn)?;

        let mut changes_ber: Vec<Vec<u8>> = Vec::with_capacity(changes_arr.len());
        for c in changes_arr {
            let obj = c
                .as_object()
                .ok_or_else(|| api_err("ldap.changes: each change must be an object", None))?;
            let op_str = obj
                .get("operation")
                .and_then(Value::as_str)
                .ok_or_else(|| api_err("ldap.changes: missing operation", None))?;
            let op_code = match op_str {
                "add" => 0i64,
                "delete" => 1i64,
                "replace" => 2i64,
                _ => {
                    return Err(api_err(
                        "ldap.changes: operation must be add, delete, or replace",
                        None,
                    ));
                }
            };
            // Strict keys matching Node v3 z.strictObject
            for k in obj.keys() {
                if k != "operation" && k != "attribute" && k != "values" {
                    return Err(api_err(format!("ldap.changes: unrecognized key \"{k}\""), None));
                }
            }
            let attr = obj
                .get("attribute")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| api_err("ldap.changes: missing attribute", None))?;
            let vals_arr = match obj.get("values") {
                Some(Value::Array(a)) => a.as_slice(),
                None if op_str == "delete" => &[],
                _ => {
                    return Err(api_err(
                        "ldap.changes: values must be an array",
                        None,
                    ));
                }
            };
            if op_str == "add" && vals_arr.is_empty() {
                return Err(api_err("ldap.changes: add requires at least one value", None));
            }
            let mut vals_ber: Vec<Vec<u8>> = Vec::with_capacity(vals_arr.len());
            for v in vals_arr {
                if let Some(raw) = encode_ldap_value(v, false)? {
                    vals_ber.push(ber_octet_str(&raw));
                }
            }
            let modification = ber_seq(&[ber_octet_str(attr.as_bytes()), ber_set(&vals_ber)]);
            changes_ber.push(ber_seq(&[ber_int(TAG_ENUMERATED, op_code), modification]));
        }

        let creds = read_creds(ctx)?;
        note_observed(ctx);
        let mut conn = connect_and_bind(ctx, &creds).await?;

        let mut body = ber_octet_str(dn.as_bytes());
        body.extend_from_slice(&ber_seq(&changes_ber));
        let msg_id = conn.alloc_msg_id();
        let frame = wrap_ldap_message(msg_id, ber_tlv(OP_MODIFY_REQUEST, &body), None);

        let is_unsafe = modify_repeat_safety(ctx.inputs) == RepeatSafety::Unsafe;
        let mut sent = false;
        let res = async {
            sent = true;
            note_write_started(ctx);
            conn.send_bytes(ctx, &frame, OP_MODIFY_REQUEST).await?;
            let raw = conn.read_message_raw(ctx, OP_MODIFY_REQUEST).await?;
            let msg = parse_ldap_message(&raw)?;
            if msg.msg_id == 0 {
                return Err(net_err(
                    "LDAP network error — check the server URL and firewall rules. The LDAP server closed the connection.",
                    Some(&conn.bind_password),
                ));
            }
            if msg.msg_id != msg_id || msg.op_tag != OP_MODIFY_RESPONSE {
                return Err(reply_refused("sent an unexpected modify response"));
            }
            let r = parse_ldap_result(msg.op_content)?;
            if r.result_code != CODE_SUCCESS {
                conn.last_server_response = Some(r.result_code);
                if is_definitive_write_refusal(r.result_code) {
                    conn.last_refusal = Some(r.result_code);
                }
                return Err(classify_ldap_result(
                    r.result_code,
                    &r.diagnostic,
                    false,
                    Some(&conn.bind_password),
                ));
            }
            Ok(json!({ "success": true, "dn": dn }))
        }
        .await
        .map_err(|e| map_write_err(ctx, &conn, sent, is_unsafe, "ModifyRequest", e));

        conn.unbind_best_effort(ctx).await;
        res
    })
}

// ---------------------------------------------------------------------------
// Action 4: ldap.ldap-delete-entry (v1, Idempotent)
// ---------------------------------------------------------------------------

fn run_delete_entry<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let dn = req_str(ctx.inputs, "dn")?;
        assert_safe_dn(dn)?;

        let creds = read_creds(ctx)?;
        note_observed(ctx);
        let mut conn = connect_and_bind(ctx, &creds).await?;

        let msg_id = conn.alloc_msg_id();
        let frame = wrap_ldap_message(msg_id, ber_tlv(OP_DEL_REQUEST, dn.as_bytes()), None);

        let mut sent = false;
        let res = async {
            sent = true;
            note_write_started(ctx);
            conn.send_bytes(ctx, &frame, OP_DEL_REQUEST).await?;
            let raw = conn.read_message_raw(ctx, OP_DEL_REQUEST).await?;
            let msg = parse_ldap_message(&raw)?;
            if msg.msg_id == 0 {
                return Err(net_err(
                    "LDAP network error — check the server URL and firewall rules. The LDAP server closed the connection.",
                    Some(&conn.bind_password),
                ));
            }
            if msg.msg_id != msg_id || msg.op_tag != OP_DEL_RESPONSE {
                return Err(reply_refused("sent an unexpected delete response"));
            }
            let r = parse_ldap_result(msg.op_content)?;
            if r.result_code != CODE_SUCCESS {
                conn.last_server_response = Some(r.result_code);
                if is_definitive_write_refusal(r.result_code) {
                    conn.last_refusal = Some(r.result_code);
                }
                return Err(classify_ldap_result(
                    r.result_code,
                    &r.diagnostic,
                    false,
                    Some(&conn.bind_password),
                ));
            }
            Ok(json!({ "success": true, "dn": dn }))
        }
        .await
        .map_err(|e| map_write_err(ctx, &conn, sent, false, "DelRequest", e));

        conn.unbind_best_effort(ctx).await;
        res
    })
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// Probe LDAP credentials by validating the URL, connecting over pinned LDAPS,
/// performing a simple bind, and unbinding cleanly. Reuses the exact runtime
/// `read_creds` + `connect_and_bind` + `unbind_best_effort` pipeline.
pub async fn probe_ldap_credentials(
    raw_url: &str,
    bind_dn: &str,
    bind_password: &str,
    ca_cert: Option<&str>,
    allow_private_ips: bool,
    extra_ca_cert_der: Option<&[u8]>,
) -> Result<(), ConnectorError> {
    let mut creds_obj = serde_json::json!({
        "url": raw_url,
        "bindDN": bind_dn,
        "bindPassword": bind_password,
    });
    if let Some(ca) = ca_cert.filter(|s| !s.is_empty()) {
        creds_obj["caCert"] = Value::String(ca.to_string());
    }
    let conn_creds = crate::runtime_services::ResolvedConnectorCreds {
        vendor: Some("ldap".to_string()),
        auth_type: "LDAP_SIMPLE".to_string(),
        creds: creds_obj,
    };
    let http_opts = crate::http_guard::HttpGuardOptions {
        allow_private_ips,
        extra_ca_cert_der: extra_ca_cert_der.map(|b| b.to_vec()),
        ..Default::default()
    };
    let inputs = serde_json::json!({});
    let witness = crate::http_guard::EffectWitness::default();
    let clock = || String::new();
    let ctx = ConnectorContext {
        component_id: "probe.ldap",
        version: 1,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn_creds),
        http_opts: &http_opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock,
        flow_run_id: "probe",
        vertex_id: "probe",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    };
    let creds = read_creds(&ctx)?;
    let mut conn = connect_and_bind(&ctx, &creds).await?;
    conn.unbind_best_effort(&ctx).await;
    Ok(())
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        ConnectorStepEntry {
            component_id: "ldap.ldap-search",
            version: 3,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::ReadOnly),
            event_filter: None,
            runner: ConnectorRunner::Native(run_search),
        },
        ConnectorStepEntry {
            component_id: "ldap.ldap-add-entry",
            version: 3,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Unsafe),
            event_filter: None,
            runner: ConnectorRunner::Native(run_add_entry),
        },
        ConnectorStepEntry {
            component_id: "ldap.ldap-modify-entry",
            version: 3,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(modify_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(run_modify_entry),
        },
        ConnectorStepEntry {
            component_id: "ldap.ldap-delete-entry",
            version: 1,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Idempotent),
            event_filter: None,
            runner: ConnectorRunner::Native(run_delete_entry),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_guard_and_encoding() {
        assert!(assert_balanced_ldap_filter("").is_ok());
        assert!(assert_balanced_ldap_filter("(cn=alice)").is_ok());
        assert!(assert_balanced_ldap_filter("(&(objectClass=person)(cn=a*b))").is_ok());
        assert!(assert_balanced_ldap_filter("(uid=*)(uid=*)").is_err());
        assert!(assert_balanced_ldap_filter("uid=alice").is_err());
        assert!(assert_balanced_ldap_filter("(cn=alice\0)").is_err());

        let enc = encode_ldap_filter("(&(cn=a*b)(mail=*)(!(sn=Smith)))").unwrap();
        assert_eq!(enc[0], 0xA0);
        let ext = encode_ldap_filter("(member:1.2.840.113556.1.4.1941:=cn=admin,dc=example,dc=org)").unwrap();
        assert_eq!(ext[0], 0xA9);
    }

    #[test]
    fn value_codec_and_redaction() {
        assert_eq!(decode_ldap_value(b"hello"), Value::String("hello".into()));
        assert_eq!(decode_ldap_value(&[0xff, 0xfe]), json!({ "$base64": "//4=" }));
        assert_eq!(encode_ldap_value(&json!({ "$base64": "//4=" }), false).unwrap(), Some(vec![0xff, 0xfe]));
        assert!(encode_ldap_value(&json!({ "$base64": "bad!" }), false).is_err());
        assert!(encode_ldap_value(&Value::Null, false).is_err());
        assert_eq!(encode_ldap_value(&Value::Null, true).unwrap(), None);

        let r = redact_ldap_secret("bindPassword=super_secret_pw failed with super_secret_pw", Some("super_secret_pw"));
        assert!(!r.contains("super_secret_pw"));
    }

    #[test]
    fn reply_guard_header_and_elements() {
        // Non-SEQUENCE rejected
        assert!(check_ber_length_header(&[0x31, 0x00]).is_err());
        // Indefinite length rejected
        assert!(check_ber_length_header(&[0x30, 0x80]).is_err());
        // Length-of-length > 4 rejected
        assert!(check_ber_length_header(&[0x30, 0x85, 0, 0, 0, 0, 1]).is_err());
        // >128 MiB declared length parsed cleanly for pre-alloc rejection
        let (_, end) = check_ber_length_header(&[0x30, 0x84, 0x08, 0x20, 0x00, 0x00]).unwrap().unwrap();
        assert!(end > MAX_REPLY_BYTES);
    }

    #[test]
    fn modify_repeat_safety_rules() {
        assert_eq!(
            modify_repeat_safety(&json!({ "changes": [{ "operation": "replace", "attribute": "mail", "values": ["a@b.c"] }] })),
            RepeatSafety::Idempotent
        );
        assert_eq!(
            modify_repeat_safety(&json!({ "changes": [
                { "operation": "replace", "attribute": "mail", "values": ["a@b.c"] },
                { "operation": "add", "attribute": "mail", "values": ["d@e.f"] }
            ] })),
            RepeatSafety::Unsafe
        );
    }
}
