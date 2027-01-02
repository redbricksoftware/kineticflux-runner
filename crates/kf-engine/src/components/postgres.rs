use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use postgres_protocol::authentication::{self, sasl};
use postgres_protocol::message::frontend;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

use crate::components::postgres_text;
use crate::components::db_limit::{
    append_note, check_json_limits, encode_node_buffer, pg_sqlstate_proves_refusal,
    DbQueryError, LimitedStream, StreamLimitState, CHANGE_MAY_BE_APPLIED, DB_MAX_CELLS,
    DB_MAX_COLUMNS, DB_MAX_JSON_BYTES, DB_MAX_RESULTS, DB_MAX_UNRETURNED_ROWS, MAY_BE_APPLIED,
};
use crate::hash::{format_js_number, format_js_string};
use crate::http_guard::{build_tls_config, resolve_and_validate_host, EffectWitness, HttpEffect};
use crate::memory_budget::{MemoryBudget, MemoryLease};
use crate::raw_json::RawJson;
use crate::repeat_safety::{repeat_safety_of_sql, ErrorEvidence, RepeatSafety};

pub const POSTGRES_ROW_CAP: usize = 10_000;
pub const POSTGRES_MAX_BYTES: usize = 50 * 1024 * 1024;
pub const POSTGRES_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const POSTGRES_DEFAULT_QUERY_TIMEOUT_MS: u64 = 30_000;

/// Maximum dimensions of a Postgres array (`postgresValues.ts`).
const MAX_ARRAY_DIMENSIONS: usize = 6;
/// Maximum characters for short scalar values (`postgresValues.ts`).
const MAX_SHORT_VALUE_CHARS: usize = 1_000;

/// Commands that report the number of rows they changed (`postgres.client.ts`).
const CHANGES_ROWS: &[&str] = &["INSERT", "UPDATE", "DELETE", "MERGE", "COPY"];

/// Underlying Postgres transport stream (plaintext or rustls TLS).
/// `LimitedStream` wraps THIS enum so login/reply byte limits sit ABOVE TLS for both modes.
enum PgTransport {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for PgTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            PgTransport::Plain(s) => Pin::new(s).poll_read(cx, buf),
            PgTransport::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PgTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            PgTransport::Plain(s) => Pin::new(s).poll_write(cx, buf),
            PgTransport::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            PgTransport::Plain(s) => Pin::new(s).poll_flush(cx),
            PgTransport::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            PgTransport::Plain(s) => Pin::new(s).poll_shutdown(cx),
            PgTransport::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

type GuardedPgStream = BufReader<LimitedStream<PgTransport>>;

#[derive(Debug, Clone)]
pub struct PostgresQueryParams {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub user: String,
    pub password: String,
    pub sql: String,
    pub operation: String,
    pub allow_private_ips: bool,
    pub ssl: bool,
    pub extra_ca_cert_der: Option<Vec<u8>>,
    pub row_cap: usize,
    pub max_bytes: usize,
    pub parameters: Vec<serde_json::Value>,
    pub timeout_ms: u64,
    /// Otherwise 15 seconds, and never more than `timeout_ms`.
    pub connect_timeout_ms: Option<u64>,
    pub cancel_rx: Option<watch::Receiver<bool>>,
    pub memory_budget: Option<(Arc<MemoryBudget>, u64)>,
}

impl Default for PostgresQueryParams {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 5432,
            database: String::new(),
            user: String::new(),
            password: String::new(),
            sql: String::new(),
            operation: "query".to_string(),
            allow_private_ips: false,
            ssl: false,
            extra_ca_cert_der: None,
            row_cap: POSTGRES_ROW_CAP,
            max_bytes: POSTGRES_MAX_BYTES,
            parameters: Vec::new(),
            timeout_ms: POSTGRES_DEFAULT_QUERY_TIMEOUT_MS,
            connect_timeout_ms: None,
            cancel_rx: None,
            memory_budget: None,
        }
    }
}

/// Classify SQL as Read vs Write using the full `sql-repeat-safety.ts` port in `repeat_safety.rs`.
pub fn classify_sql_effect(sql: &str) -> HttpEffect {
    if repeat_safety_of_sql(sql) == RepeatSafety::ReadOnly {
        HttpEffect::Read
    } else {
        HttpEffect::Write
    }
}

/// Structured error returned by `run_postgres_query` carrying repeat-safety evidence
/// set directly at the failure site (never inferred by string-matching `message`).
#[derive(Debug, Clone)]
pub struct PostgresQueryError {
    pub message: String,
    pub cancelled: bool,
    pub evidence: ErrorEvidence,
}

impl PostgresQueryError {
    pub fn pre_connect(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            cancelled: false,
            evidence: ErrorEvidence {
                proven_not_applied: true,
                is_not_sent_connect: true,
                ..Default::default()
            },
        }
    }

    pub fn query_error(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            cancelled: false,
            evidence: ErrorEvidence::default(),
        }
    }

    pub fn refused(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            cancelled: false,
            evidence: ErrorEvidence {
                statement_refused: true,
                ..Default::default()
            },
        }
    }

    pub fn post_send_lost(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            cancelled: false,
            evidence: ErrorEvidence {
                is_transient_transport: true,
                is_lost_answer: true,
                ..Default::default()
            },
        }
    }

    pub fn cancelled() -> Self {
        Self {
            message: "Query aborted".to_string(),
            cancelled: true,
            evidence: ErrorEvidence::default(),
        }
    }
}

impl std::fmt::Display for PostgresQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PostgresQueryError {}

impl From<DbQueryError> for PostgresQueryError {
    fn from(e: DbQueryError) -> Self {
        Self {
            message: e.message,
            cancelled: e.cancelled,
            evidence: e.evidence,
        }
    }
}

// ─── Parameter Preparation (pg/lib/utils.js) ─────────────────────────────────

fn format_pg_js_number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let f = n.as_f64().unwrap_or(f64::NAN);
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f.is_sign_negative() {
            "-Infinity".to_string()
        } else {
            "Infinity".to_string()
        };
    }
    if f == 0.0 {
        return "0".to_string();
    }
    let mut buf = ryu_js::Buffer::new();
    buf.format_finite(f).to_string()
}

fn escape_pg_array_element(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn pg_array_literal(arr: &[serde_json::Value]) -> String {
    let mut out = String::from("{");
    for (i, item) in arr.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match item {
            serde_json::Value::Null => out.push_str("NULL"),
            serde_json::Value::Array(nested) => out.push_str(&pg_array_literal(nested)),
            other => {
                if let Some(s) = prepare_pg_param(other) {
                    out.push_str(&escape_pg_array_element(&s));
                } else {
                    out.push_str("NULL");
                }
            }
        }
    }
    out.push('}');
    out
}

/// Prepare a JSON parameter as Postgres text matching `pg/lib/utils.js::prepareValue`.
/// Returning `None` sends SQL `NULL`.
pub fn prepare_pg_param(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        serde_json::Value::Number(n) => Some(format_pg_js_number(n)),
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(arr) => Some(pg_array_literal(arr)),
        serde_json::Value::Object(_) => {
            Some(serde_json::to_string(v).unwrap_or_else(|_| "{}".to_string()))
        }
    }
}

// ─── Text Protocol Decoders (pg-types + postgresValues.ts) ────────────────────

fn pg_array_element_oid(oid: u32) -> Option<u32> {
    match oid {
        199 => Some(114),  // json[]
        651 => Some(25),   // cidr[]
        791 => Some(25),   // money[]
        1000 => Some(16),  // bool[]
        1001 => Some(17),  // bytea[]
        1005 => Some(21),  // int2[]
        1007 => Some(23),  // int4[]
        1008 => Some(25),  // regproc[]
        1009 => Some(25),  // text[]
        1014 => Some(25),  // char[]
        1015 => Some(25),  // varchar[]
        1016 => Some(20),  // int8[]
        1017 => Some(600), // point[]
        1021 => Some(700), // float4[]
        1022 => Some(701), // float8[]
        1028 => Some(26),  // oid[]
        1040 => Some(25),  // macaddr[]
        1041 => Some(25),  // inet[]
        1115 => Some(1114), // timestamp[]
        1182 => Some(1082), // date[]
        1183 => Some(25),   // time[]
        1185 => Some(1184), // timestamptz[]
        1187 => Some(1186), // interval[]
        1231 => Some(701),  // numeric[] -> float8 (pg-types quirk)
        1270 => Some(25),   // timetz[]
        2951 => Some(25),   // uuid[]
        3807 => Some(3802), // jsonb[]
        3907 => Some(25),   // numrange[]
        _ => None,
    }
}

fn check_short_len(raw: &str) -> Result<(), String> {
    let length = raw.encode_utf16().count();
    if length > MAX_SHORT_VALUE_CHARS {
        return Err(format!("it has {length} characters"));
    }
    Ok(())
}

fn parse_pg_bool_text(raw: &str) -> bool {
    matches!(raw, "TRUE" | "t" | "true" | "y" | "yes" | "on" | "1")
}

/// Port of `postgresValues.ts::parseBytea` (`\x` hex or octal/backslash escapes).
fn parse_pg_bytea_text(raw: &str) -> Result<Vec<u8>, String> {
    if let Some(hex_str) = raw.strip_prefix("\\x") {
        let mut out = Vec::with_capacity(hex_str.len() / 2);
        let bytes = hex_str.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            let hi = (bytes[i] as char).to_digit(16);
            let lo = (bytes[i + 1] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => out.push(((h << 4) | l) as u8),
                _ => break, // Match Node Buffer.from(hex, 'hex') stopping at first non-hex pair
            }
            i += 2;
        }
        return Ok(out);
    }
    // Convert UTF-8 string bytes as latin1 code points (matching Buffer.from(text, 'latin1')).
    let latin1: Vec<u8> = raw.encode_utf16().map(|unit| unit as u8).collect();
    let mut out = Vec::with_capacity(latin1.len());
    let mut at = 0usize;
    while at < latin1.len() {
        let mut byte = latin1[at];
        if byte == b'\\' {
            if at + 1 < latin1.len() && latin1[at + 1] == b'\\' {
                at += 1;
            } else {
                let d1 = latin1.get(at + 1).copied().and_then(octal_digit);
                let d2 = latin1.get(at + 2).copied().and_then(octal_digit);
                let d3 = latin1.get(at + 3).copied().and_then(octal_digit);
                match (d1, d2, d3) {
                    (Some(h @ 0..=3), Some(m), Some(l)) => {
                        byte = h * 64 + m * 8 + l;
                        at += 3;
                    }
                    _ => return Err("a backslash starts no escape".to_string()),
                }
            }
        }
        out.push(byte);
        at += 1;
    }
    Ok(out)
}

fn octal_digit(b: u8) -> Option<u8> {
    if (b'0'..=b'7').contains(&b) {
        Some(b - b'0')
    } else {
        None
    }
}

/// Port of `postgresValues.ts::parseArray`.
fn parse_pg_array_text(text: &str, elem_oid: u32) -> Result<String, String> {
    if text.is_empty() {
        return Ok("null".to_string());
    }
    if text.len() > DB_MAX_JSON_BYTES {
        return Err(format!("array value exceeds {DB_MAX_JSON_BYTES} byte limit"));
    }
    let bytes = text.as_bytes();
    let mut at = if text.starts_with('[') {
        match text.find('=') {
            Some(pos) => pos + 1,
            None => return Err("an array has no start".to_string()),
        }
    } else {
        0
    };
    if at >= bytes.len() || bytes[at] != b'{' {
        return Err("an array has no start".to_string());
    }

    let mut out = String::with_capacity(text.len().min(4096));
    let mut depth = 0usize;
    let mut need_comma = vec![false; MAX_ARRAY_DIMENSIONS];
    let mut needs_element = true;

    while at < bytes.len() {
        let b = bytes[at];
        if b == b'{' {
            if depth == MAX_ARRAY_DIMENSIONS {
                return Err("an array has too many dimensions".to_string());
            }
            if depth > 0 && need_comma[depth - 1] {
                out.push(',');
            }
            out.push('[');
            need_comma[depth] = false;
            depth += 1;
            at += 1;
            needs_element = true;
        } else if b == b'}' {
            if depth == 0 {
                return Err("the braces of an array do not match".to_string());
            }
            depth -= 1;
            out.push(']');
            if depth > 0 {
                need_comma[depth - 1] = true;
            }
            at += 1;
            needs_element = false;
            if depth == 0 {
                break;
            }
        } else if b == b',' {
            at += 1;
            needs_element = true;
        } else {
            if depth == 0 || !needs_element {
                return Err("an array has text between its elements".to_string());
            }
            let mut quoted = b == b'"';
            let elem_raw = if quoted {
                at += 1;
                let mut unesc = String::new();
                let mut closed = false;
                while at < bytes.len() {
                    let ch = text[at..].chars().next().unwrap();
                    let clen = ch.len_utf8();
                    if ch == '\\' {
                        at += clen;
                        if at >= bytes.len() {
                            return Err("a string has no end".to_string());
                        }
                        let next_ch = text[at..].chars().next().unwrap();
                        unesc.push(next_ch);
                        at += next_ch.len_utf8();
                    } else if ch == '"' {
                        at += clen;
                        closed = true;
                        break;
                    } else {
                        unesc.push(ch);
                        at += clen;
                    }
                }
                if !closed {
                    return Err("a string has no end".to_string());
                }
                unesc
            } else {
                let start = at;
                while at < bytes.len() && bytes[at] != b',' && bytes[at] != b'}' {
                    at += 1;
                }
                let slice = &text[start..at];
                if slice.contains('\\') {
                    quoted = true;
                    let mut unesc = String::with_capacity(slice.len());
                    let mut chars = slice.chars();
                    while let Some(ch) = chars.next() {
                        if ch == '\\' {
                            unesc.push(chars.next().unwrap_or('\\'));
                        } else {
                            unesc.push(ch);
                        }
                    }
                    unesc
                } else {
                    slice.to_string()
                }
            };

            if need_comma[depth - 1] {
                out.push(',');
            }
            if !quoted && elem_raw == "NULL" {
                out.push_str("null");
            } else {
                let encoded = decode_pg_text_value(elem_oid, &elem_raw)?;
                out.push_str(&encoded);
            }
            need_comma[depth - 1] = true;
            needs_element = false;
        }
    }

    if depth > 0 || at != bytes.len() {
        return Err("the braces of an array do not match".to_string());
    }
    Ok(out)
}

/// Decode a Postgres text-format value (non-null) into a JSON string literal, matching
/// `pg-types/lib/textParsers.js` and `runner/src/components/shared/net/postgresValues.ts`.
/// Unknown OIDs (enum, inet, cidr, money, citext, xml, vector, domains, composites, extensions)
/// are returned verbatim as JSON strings — NEVER failing after a write.
pub fn decode_pg_text_value(oid: u32, raw: &str) -> Result<String, String> {
    if let Some(elem_oid) = pg_array_element_oid(oid) {
        return parse_pg_array_text(raw, elem_oid);
    }
    match oid {
        // BYTEA (17)
        17 => {
            let bytes = parse_pg_bytea_text(raw)?;
            Ok(encode_node_buffer(&bytes))
        }
        // JSON (114), JSONB (3802)
        114 | 3802 => {
            check_json_limits(raw)?;
            let parsed = RawJson::from_string(raw.to_string(), 1_000)
                .map_err(|e| format!("invalid JSON column: {e}"))?;
            parsed
                .to_js_canonical_string()
                .map_err(|e| format!("canonicalize JSON column: {e}"))
        }
        // BOOL (16)
        16 => {
            check_short_len(raw)?;
            Ok(if parse_pg_bool_text(raw) { "true" } else { "false" }.to_string())
        }
        // INT2 (21), INT4 (23), OID (26)
        21 | 23 | 26 => {
            check_short_len(raw)?;
            Ok(postgres_text::int_json(raw))
        }
        // INT8 (20) — decimal string matching node-postgres
        20 => {
            check_short_len(raw)?;
            Ok(format_js_string(raw))
        }
        // FLOAT4 (700), FLOAT8 (701)
        700 | 701 => {
            check_short_len(raw)?;
            Ok(postgres_text::float_json(raw))
        }
        // DATE (1082), TIMESTAMP (1114), TIMESTAMPTZ (1184)
        1082 | 1114 | 1184 => {
            check_short_len(raw)?;
            Ok(postgres_text::date_text_json(raw))
        }
        // POINT (600)
        600 => {
            check_short_len(raw)?;
            Ok(postgres_text::point_json(raw))
        }
        // CIRCLE (718)
        718 => {
            check_short_len(raw)?;
            Ok(postgres_text::circle_json(raw))
        }
        // INTERVAL (1186)
        1186 => {
            check_short_len(raw)?;
            Ok(postgres_text::interval_json(raw))
        }
        // Everything else (numeric, uuid, text, varchar, bpchar, time, timetz, inet, cidr,
        // macaddr, macaddr8, money, xml, bit, varbit, citext, enum, vector, ranges, composites,
        // domains, unknown custom OIDs) returns the Postgres text representation verbatim.
        _ => Ok(format_js_string(raw)),
    }
}

// ─── Legacy Binary Decoder (kept for existing unit tests in job_d_regressions) ─

/// Decode a Postgres binary value (non-null) into a JSON string literal.
/// Retained for unit-test coverage in `job_d_regressions.rs`; runtime queries use text protocol.
pub fn decode_pg_binary_value(oid: u32, raw: &[u8]) -> Result<String, String> {
    match oid {
        16 => {
            if raw.len() != 1 {
                return Err(format!("invalid BOOL length {}", raw.len()));
            }
            Ok(if raw[0] != 0 { "true" } else { "false" }.to_string())
        }
        21 => {
            let arr: [u8; 2] = raw.try_into().map_err(|_| format!("invalid INT2 length {}", raw.len()))?;
            Ok(i16::from_be_bytes(arr).to_string())
        }
        23 => {
            let arr: [u8; 4] = raw.try_into().map_err(|_| format!("invalid INT4 length {}", raw.len()))?;
            Ok(i32::from_be_bytes(arr).to_string())
        }
        26 => {
            let arr: [u8; 4] = raw.try_into().map_err(|_| format!("invalid OID length {}", raw.len()))?;
            Ok(u32::from_be_bytes(arr).to_string())
        }
        20 => {
            let arr: [u8; 8] = raw.try_into().map_err(|_| format!("invalid INT8 length {}", raw.len()))?;
            Ok(format_js_string(&i64::from_be_bytes(arr).to_string()))
        }
        700 => {
            let arr: [u8; 4] = raw.try_into().map_err(|_| format!("invalid FLOAT4 length {}", raw.len()))?;
            let f = f32::from_be_bytes(arr);
            if !f.is_finite() {
                Ok("null".to_string())
            } else {
                let s = f.to_string();
                let as_f64 = s.parse::<f64>().unwrap_or(f as f64);
                Ok(format_js_number(as_f64))
            }
        }
        701 => {
            let arr: [u8; 8] = raw.try_into().map_err(|_| format!("invalid FLOAT8 length {}", raw.len()))?;
            let f = f64::from_be_bytes(arr);
            Ok(format_js_number(f))
        }
        1700 => {
            let s = decode_pg_numeric(raw)?;
            Ok(format_js_string(&s))
        }
        2950 => {
            if raw.len() != 16 {
                return Err(format!("invalid UUID length {}", raw.len()));
            }
            Ok(format!(
                "\"{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}\"",
                raw[0], raw[1], raw[2], raw[3],
                raw[4], raw[5],
                raw[6], raw[7],
                raw[8], raw[9],
                raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
            ))
        }
        1082 => {
            let arr: [u8; 4] = raw.try_into().map_err(|_| format!("invalid DATE length {}", raw.len()))?;
            let days = i32::from_be_bytes(arr);
            let epoch = NaiveDate::from_ymd_opt(2000, 1, 1).unwrap();
            let d = epoch
                .checked_add_signed(TimeDelta::days(days as i64))
                .ok_or_else(|| format!("DATE out of range: {days}"))?;
            Ok(format!("\"{}T00:00:00.000Z\"", d.format("%Y-%m-%d")))
        }
        1114 | 1184 => {
            let arr: [u8; 8] = raw.try_into().map_err(|_| format!("invalid TIMESTAMP length {}", raw.len()))?;
            let micros = i64::from_be_bytes(arr);
            let epoch = NaiveDate::from_ymd_opt(2000, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap();
            let dt: NaiveDateTime = epoch
                .checked_add_signed(TimeDelta::microseconds(micros))
                .ok_or_else(|| format!("TIMESTAMP out of range: {micros}"))?;
            Ok(format!("\"{}Z\"", dt.format("%Y-%m-%dT%H:%M:%S%.3f")))
        }
        17 => Ok(encode_node_buffer(raw)),
        114 => {
            let txt = std::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8 in JSON column: {e}"))?;
            let parsed = RawJson::from_string(txt.to_string(), 512).map_err(|e| format!("invalid JSON column: {e}"))?;
            parsed.to_js_canonical_string().map_err(|e| format!("canonicalize JSON column: {e}"))
        }
        3802 => {
            if raw.is_empty() || raw[0] != 1 {
                return Err("unsupported JSONB version byte".to_string());
            }
            let txt = std::str::from_utf8(&raw[1..]).map_err(|e| format!("invalid UTF-8 in JSONB column: {e}"))?;
            let parsed = RawJson::from_string(txt.to_string(), 512).map_err(|e| format!("invalid JSONB column: {e}"))?;
            parsed.to_js_canonical_string().map_err(|e| format!("canonicalize JSONB column: {e}"))
        }
        1083 => {
            let arr: [u8; 8] = raw.try_into().map_err(|_| format!("invalid TIME length {}", raw.len()))?;
            let micros = i64::from_be_bytes(arr);
            if micros < 0 {
                return Err(format!("negative TIME value: {micros}"));
            }
            let total_secs = micros / 1_000_000;
            let frac = micros % 1_000_000;
            let hh = total_secs / 3600;
            let mm = (total_secs % 3600) / 60;
            let ss = total_secs % 60;
            if frac == 0 {
                Ok(format!("\"{hh:02}:{mm:02}:{ss:02}\""))
            } else {
                let fstr = format!("{frac:06}");
                let trimmed = fstr.trim_end_matches('0');
                Ok(format!("\"{hh:02}:{mm:02}:{ss:02}.{trimmed}\""))
            }
        }
        25 | 1043 | 1042 | 19 | 142 | 705 => {
            let txt = std::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8 in text column (oid {oid}): {e}"))?;
            Ok(format_js_string(txt))
        }
        1000 | 1001 | 1005 | 1007 | 1009 | 1015 | 1016 | 1021 | 1022 | 1231 | 2951 | 199 | 3807 | 1182 | 1115 | 1185 => {
            decode_pg_array(raw)
        }
        other => Err(format!("unsupported Postgres column type OID {other}")),
    }
}

fn decode_pg_numeric(raw: &[u8]) -> Result<String, String> {
    if raw.len() < 8 {
        return Err(format!("invalid NUMERIC header length {}", raw.len()));
    }
    let ndigits = i16::from_be_bytes([raw[0], raw[1]]) as usize;
    let weight = i16::from_be_bytes([raw[2], raw[3]]) as isize;
    let sign = u16::from_be_bytes([raw[4], raw[5]]);
    let dscale = u16::from_be_bytes([raw[6], raw[7]]) as usize;

    match sign {
        0xc000 => return Ok("NaN".to_string()),
        0xd000 => return Ok("Infinity".to_string()),
        0xf000 => return Ok("-Infinity".to_string()),
        0x0000 | 0x4000 => {}
        other => return Err(format!("invalid NUMERIC sign 0x{other:04x}")),
    }
    if raw.len() < 8 + ndigits * 2 {
        return Err("truncated NUMERIC digits".to_string());
    }
    let mut digits = Vec::with_capacity(ndigits);
    for i in 0..ndigits {
        let off = 8 + i * 2;
        digits.push(u16::from_be_bytes([raw[off], raw[off + 1]]));
    }

    let mut out = String::new();
    if sign == 0x4000 {
        out.push('-');
    }

    if weight < 0 || digits.is_empty() {
        out.push('0');
    } else {
        for i in 0..=(weight as usize) {
            let d = digits.get(i).copied().unwrap_or(0);
            if i == 0 {
                out.push_str(&d.to_string());
            } else {
                out.push_str(&format!("{d:04}"));
            }
        }
    }

    if dscale > 0 {
        out.push('.');
        let mut frac = String::with_capacity(dscale + 4);
        let start_idx = if weight < 0 { 0isize } else { weight + 1 };
        if weight < -1 {
            let leading_zero_groups = (-weight - 1) as usize;
            for _ in 0..leading_zero_groups {
                if frac.len() >= dscale {
                    break;
                }
                frac.push_str("0000");
            }
        }
        let mut idx = start_idx as usize;
        while frac.len() < dscale {
            let d = digits.get(idx).copied().unwrap_or(0);
            frac.push_str(&format!("{d:04}"));
            idx += 1;
        }
        frac.truncate(dscale);
        out.push_str(&frac);
    }
    Ok(out)
}

fn decode_pg_array(raw: &[u8]) -> Result<String, String> {
    if raw.len() < 12 {
        return Err(format!("invalid array header length {}", raw.len()));
    }
    let ndim = i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let _has_null = i32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let elem_oid = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if ndim < 0 {
        return Err(format!("invalid array ndim {ndim}"));
    }
    if ndim == 0 {
        return Ok("[]".to_string());
    }
    let ndim_u = ndim as usize;
    let mut pos = 12;
    if raw.len() < pos + ndim_u * 8 {
        return Err("truncated array dimensions".to_string());
    }
    let mut dims = Vec::with_capacity(ndim_u);
    for _ in 0..ndim_u {
        let len = i32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        if len < 0 {
            return Err(format!("negative array dimension {len}"));
        }
        dims.push(len as usize);
        pos += 8;
    }

    fn read_dim(
        raw: &[u8],
        pos: &mut usize,
        dims: &[usize],
        elem_oid: u32,
        out: &mut String,
    ) -> Result<(), String> {
        let len = dims[0];
        out.push('[');
        for i in 0..len {
            if i > 0 {
                out.push(',');
            }
            if dims.len() == 1 {
                if *pos + 4 > raw.len() {
                    return Err("truncated array element length".to_string());
                }
                let elen = i32::from_be_bytes([raw[*pos], raw[*pos + 1], raw[*pos + 2], raw[*pos + 3]]);
                *pos += 4;
                if elen == -1 {
                    out.push_str("null");
                } else if elen < 0 {
                    return Err(format!("invalid array element length {elen}"));
                } else {
                    let elen_u = elen as usize;
                    if *pos + elen_u > raw.len() {
                        return Err("truncated array element bytes".to_string());
                    }
                    let encoded = if elem_oid == 1700 {
                        let s = decode_pg_numeric(&raw[*pos..*pos + elen_u])?;
                        let f = s.parse::<f64>().unwrap_or(f64::NAN);
                        format_js_number(f)
                    } else {
                        decode_pg_binary_value(elem_oid, &raw[*pos..*pos + elen_u])?
                    };
                    out.push_str(&encoded);
                    *pos += elen_u;
                }
            } else {
                read_dim(raw, pos, &dims[1..], elem_oid, out)?;
            }
        }
        out.push(']');
        Ok(())
    }

    let mut out = String::new();
    read_dim(raw, &mut pos, &dims, elem_oid, &mut out)?;
    Ok(out)
}

// ─── Postgres v3 Wire Framing, Auth & Query Execution ────────────────────────

struct PgErrorFields {
    severity: String,
    code: String,
    message: String,
    where_field: Option<String>,
}

fn parse_pg_error_fields(payload: &[u8]) -> PgErrorFields {
    let mut severity = String::new();
    let mut code = String::new();
    let mut message = String::new();
    let mut where_field = None;
    let mut i = 0;
    while i < payload.len() {
        let field_type = payload[i];
        i += 1;
        if field_type == 0 {
            break;
        }
        let start = i;
        while i < payload.len() && payload[i] != 0 {
            i += 1;
        }
        let val = String::from_utf8_lossy(&payload[start..i]).into_owned();
        if i < payload.len() {
            i += 1; // skip NUL
        }
        match field_type {
            b'S' | b'V' => {
                if severity.is_empty() {
                    severity = val;
                }
            }
            b'C' => code = val,
            b'M' => message = val,
            b'W' => where_field = Some(val),
            _ => {}
        }
    }
    PgErrorFields {
        severity,
        code,
        message,
        where_field,
    }
}

fn parse_row_description(payload: &[u8]) -> Result<Vec<(String, u32)>, String> {
    if payload.len() < 2 {
        return Err("invalid RowDescription length".to_string());
    }
    let count = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut pos = 2usize;
    let mut cols = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let name_start = pos;
        while pos < payload.len() && payload[pos] != 0 {
            pos += 1;
        }
        if pos >= payload.len() {
            return Err("unterminated column name in RowDescription".to_string());
        }
        let name = String::from_utf8_lossy(&payload[name_start..pos]).into_owned();
        pos += 1; // NUL
        if pos + 18 > payload.len() {
            return Err("truncated field metadata in RowDescription".to_string());
        }
        // table_oid (4) + col_id (2) + type_oid (4) + type_size (2) + type_mod (4) + format (2)
        let type_oid = u32::from_be_bytes([
            payload[pos + 6],
            payload[pos + 7],
            payload[pos + 8],
            payload[pos + 9],
        ]);
        pos += 18;
        cols.push((name, type_oid));
    }
    Ok(cols)
}

fn parse_command_complete(payload: &[u8]) -> (String, u64) {
    let end = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
    let tag = std::str::from_utf8(&payload[..end]).unwrap_or("");
    let command = tag.split_whitespace().next().unwrap_or("").to_string();
    let count = tag
        .split_whitespace()
        .last()
        .and_then(|tok| tok.parse::<u64>().ok())
        .unwrap_or(0);
    (command, count)
}

async fn read_pg_frame(
    stream: &mut GuardedPgStream,
    max_frame_bytes: usize,
    limit_state: &StreamLimitState,
) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await.map_err(|e| {
        limit_state
            .take_failure()
            .unwrap_or_else(|| format!("postgres read failed: {e}"))
    })?;
    let tag = hdr[0];
    let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    if len < 4 {
        return Err(format!("invalid postgres frame length: {len}"));
    }
    if (len as u64) > (max_frame_bytes as u64) {
        return Err(format!(
            "postgres frame too large ({len} bytes > {max_frame_bytes} cap)"
        ));
    }
    let body_len = (len - 4) as usize;
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        stream.read_exact(&mut body).await.map_err(|e| {
            limit_state
                .take_failure()
                .unwrap_or_else(|| format!("postgres read failed: {e}"))
        })?;
    }
    Ok((tag, body))
}

async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn upgrade_pg_tls(
    mut tcp: TcpStream,
    servername: &str,
    tls_cfg: &Arc<rustls::ClientConfig>,
) -> Result<PgTransport, PostgresQueryError> {
    let mut ssl_buf = BytesMut::with_capacity(8);
    frontend::ssl_request(&mut ssl_buf);
    tcp.write_all(&ssl_buf)
        .await
        .map_err(|e| PostgresQueryError::pre_connect(format!("postgres SSLRequest failed: {e}")))?;
    tcp.flush()
        .await
        .map_err(|e| PostgresQueryError::pre_connect(format!("postgres SSLRequest flush failed: {e}")))?;
    let mut reply = [0u8; 1];
    tcp.read_exact(&mut reply)
        .await
        .map_err(|e| PostgresQueryError::pre_connect(format!("postgres SSL reply failed: {e}")))?;
    if reply[0] != b'S' {
        return Err(PostgresQueryError::pre_connect("server does not support TLS"));
    }
    let sni_host = servername.trim_start_matches('[').trim_end_matches(']');
    let sni = ServerName::try_from(sni_host.to_string())
        .map_err(|e| PostgresQueryError::pre_connect(format!("invalid TLS server name '{servername}': {e}")))?;
    let connector = TlsConnector::from(Arc::clone(tls_cfg));
    let tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| PostgresQueryError::pre_connect(format!("postgres TLS handshake failed: {e}")))?;
    Ok(PgTransport::Tls(Box::new(tls)))
}

async fn cancel_on_pinned_ip(
    process_id: i32,
    secret_key: i32,
    target_ip: std::net::IpAddr,
    port: u16,
    servername: &str,
    tls_cfg: Option<Arc<rustls::ClientConfig>>,
) {
    if process_id == 0 && secret_key == 0 {
        return;
    }
    let Ok(Ok(tcp)) =
        tokio::time::timeout(Duration::from_secs(2), TcpStream::connect((target_ip, port))).await
    else {
        return;
    };
    let sni = servername.to_string();
    let _ = tokio::time::timeout(Duration::from_secs(2), async move {
        let mut transport = if let Some(cfg) = tls_cfg {
            match upgrade_pg_tls(tcp, &sni, &cfg).await {
                Ok(t) => t,
                Err(_) => return,
            }
        } else {
            PgTransport::Plain(tcp)
        };
        let mut buf = BytesMut::with_capacity(16);
        frontend::cancel_request(process_id, secret_key, &mut buf);
        let _ = transport.write_all(&buf).await;
        let _ = transport.flush().await;
        let _ = transport.shutdown().await;
    })
    .await;
}

async fn pg_startup_and_auth(
    stream: &mut GuardedPgStream,
    params: &PostgresQueryParams,
    max_frame_bytes: usize,
    limit_state: &StreamLimitState,
) -> Result<(i32, i32), PostgresQueryError> {
    let opts = format!("-c statement_timeout={}", params.timeout_ms.max(1));
    let mut startup_params: Vec<(&str, &str)> = vec![
        ("client_encoding", "UTF8"),
        ("user", &params.user),
        ("options", &opts),
    ];
    if !params.database.is_empty() {
        startup_params.push(("database", &params.database));
    }
    let mut buf = BytesMut::with_capacity(256);
    frontend::startup_message(startup_params, &mut buf)
        .map_err(|e| PostgresQueryError::pre_connect(format!("postgres startup encode failed: {e}")))?;
    stream
        .get_mut()
        .write_all(&buf)
        .await
        .map_err(|e| PostgresQueryError::pre_connect(format!("postgres startup send failed: {e}")))?;
    stream
        .get_mut()
        .flush()
        .await
        .map_err(|e| PostgresQueryError::pre_connect(format!("postgres startup flush failed: {e}")))?;

    let mut auth_requests = 0u32;
    let mut sasl_continues = 0u32;
    let mut scram_state: Option<sasl::ScramSha256> = None;
    let mut process_id = 0i32;
    let mut secret_key = 0i32;

    loop {
        let (tag, payload) = read_pg_frame(stream, max_frame_bytes, limit_state)
            .await
            .map_err(PostgresQueryError::pre_connect)?;
        match tag {
            b'R' => {
                if payload.len() < 4 {
                    return Err(PostgresQueryError::pre_connect("invalid postgres auth message"));
                }
                let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                match code {
                    0 => {
                        // AuthenticationOk
                    }
                    3 => {
                        // AuthenticationCleartextPassword
                        auth_requests += 1;
                        if auth_requests > 1 {
                            return Err(PostgresQueryError::pre_connect(
                                "Postgres asked for the password more than once.",
                            ));
                        }
                        let mut pbuf = BytesMut::new();
                        frontend::password_message(params.password.as_bytes(), &mut pbuf)
                            .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                        stream
                            .get_mut()
                            .write_all(&pbuf)
                            .await
                            .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                        stream
                            .get_mut()
                            .flush()
                            .await
                            .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                    }
                    5 => {
                        // AuthenticationMd5Password
                        auth_requests += 1;
                        if auth_requests > 1 {
                            return Err(PostgresQueryError::pre_connect(
                                "Postgres asked for the password more than once.",
                            ));
                        }
                        if payload.len() < 8 {
                            return Err(PostgresQueryError::pre_connect("truncated MD5 salt"));
                        }
                        let salt: [u8; 4] = [payload[4], payload[5], payload[6], payload[7]];
                        let hashed = authentication::md5_hash(
                            params.user.as_bytes(),
                            params.password.as_bytes(),
                            salt,
                        );
                        let mut pbuf = BytesMut::new();
                        frontend::password_message(hashed.as_bytes(), &mut pbuf)
                            .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                        stream
                            .get_mut()
                            .write_all(&pbuf)
                            .await
                            .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                        stream
                            .get_mut()
                            .flush()
                            .await
                            .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                    }
                    10 => {
                        // AuthenticationSASL
                        auth_requests += 1;
                        if auth_requests > 1 {
                            return Err(PostgresQueryError::pre_connect(
                                "Postgres asked for the password more than once.",
                            ));
                        }
                        let mut has_scram = false;
                        for part in payload[4..].split(|&b| b == 0) {
                            if part == sasl::SCRAM_SHA_256.as_bytes() {
                                has_scram = true;
                            }
                        }
                        if !has_scram {
                            return Err(PostgresQueryError::pre_connect(
                                "unsupported SASL authentication mechanism",
                            ));
                        }
                        let scram = sasl::ScramSha256::new(
                            params.password.as_bytes(),
                            sasl::ChannelBinding::unsupported(),
                        );
                        let mut pbuf = BytesMut::new();
                        frontend::sasl_initial_response(
                            sasl::SCRAM_SHA_256,
                            scram.message(),
                            &mut pbuf,
                        )
                        .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                        stream
                            .get_mut()
                            .write_all(&pbuf)
                            .await
                            .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                        stream
                            .get_mut()
                            .flush()
                            .await
                            .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                        scram_state = Some(scram);
                    }
                    11 => {
                        // AuthenticationSASLContinue
                        sasl_continues += 1;
                        if sasl_continues > 1 {
                            return Err(PostgresQueryError::pre_connect(
                                "Postgres asked for the password more than once.",
                            ));
                        }
                        let scram = scram_state.as_mut().ok_or_else(|| {
                            PostgresQueryError::pre_connect("unexpected SCRAM continue message")
                        })?;
                        scram
                            .update(&payload[4..])
                            .map_err(|e| PostgresQueryError::pre_connect(format!("SCRAM auth failed: {e}")))?;
                        let mut pbuf = BytesMut::new();
                        frontend::sasl_response(scram.message(), &mut pbuf)
                            .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                        stream
                            .get_mut()
                            .write_all(&pbuf)
                            .await
                            .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                        stream
                            .get_mut()
                            .flush()
                            .await
                            .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;
                    }
                    12 => {
                        // AuthenticationSASLFinal
                        let scram = scram_state.as_mut().ok_or_else(|| {
                            PostgresQueryError::pre_connect("unexpected SCRAM final message")
                        })?;
                        scram
                            .finish(&payload[4..])
                            .map_err(|e| PostgresQueryError::pre_connect(format!("SCRAM final failed: {e}")))?;
                    }
                    _ => {
                        return Err(PostgresQueryError::pre_connect(format!(
                            "unsupported postgres authentication method ({code})"
                        )));
                    }
                }
            }
            b'K' => {
                if payload.len() >= 8 {
                    process_id = i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    secret_key = i32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                }
            }
            b'S' | b'N' => {
                // ParameterStatus / NoticeResponse
            }
            b'E' => {
                let ef = parse_pg_error_fields(&payload);
                return Err(PostgresQueryError::pre_connect(format!(
                    "postgres handshake failed: {}",
                    ef.message
                )));
            }
            b'Z' => {
                limit_state.mark_login_done();
                return Ok((process_id, secret_key));
            }
            other => {
                return Err(PostgresQueryError::pre_connect(format!(
                    "unexpected postgres startup message '{}'",
                    other as char
                )));
            }
        }
    }
}

fn format_fields_json(cols: &[(String, u32)]) -> String {
    let mut s = String::from("[");
    for (idx, (name, oid)) in cols.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        s.push_str("{\"name\":");
        s.push_str(&format_js_string(name));
        s.push_str(",\"dataType\":");
        s.push_str(&format_js_string(&oid.to_string()));
        s.push('}');
    }
    s.push(']');
    s
}

/// Execute a Postgres query over our pinned TCP stream using Postgres v3 text protocol
/// (SimpleQuery for 0-parameter SQL supporting multi-statement scripts; Extended Query with
/// text params and text results for parameterized queries including pgvector and custom types).
pub async fn run_postgres_query(
    params: &PostgresQueryParams,
    witness: &EffectWitness,
) -> Result<RawJson, PostgresQueryError> {
    if params.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Err(PostgresQueryError::cancelled());
    }

    let (servername, ips, _) = resolve_and_validate_host(
        &params.host,
        params.port,
        params.allow_private_ips,
        Duration::from_secs(5),
    )
    .await
    .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?;

    let mut socket_opt = None;
    let mut connected_ip = None;
    let mut last_err = String::new();
    for &target_ip in &ips {
        match tokio::time::timeout(
            POSTGRES_CONNECT_TIMEOUT,
            TcpStream::connect((target_ip, params.port)),
        )
        .await
        {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                socket_opt = Some(s);
                connected_ip = Some(target_ip);
                break;
            }
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = "postgres connect timed out".to_string(),
        }
    }
    let socket = socket_opt
        .ok_or_else(|| PostgresQueryError::pre_connect(format!("postgres connect failed: {last_err}")))?;
    let target_ip = connected_ip.unwrap();

    let tls_cfg = if params.ssl {
        Some(
            build_tls_config(params.extra_ca_cert_der.as_deref())
                .map_err(|e| PostgresQueryError::pre_connect(e.to_string()))?,
        )
    } else {
        None
    };

    let handshake_timeout =
        params.connect_timeout_ms.map_or_else(|| POSTGRES_CONNECT_TIMEOUT.min(Duration::from_millis(params.timeout_ms.max(1))), Duration::from_millis);
    let max_frame = params.max_bytes.saturating_add(64 * 1024);
    let limit_state = StreamLimitState::new("Postgres");

    let connect_fut = async {
        let transport = if let Some(ref cfg) = tls_cfg {
            upgrade_pg_tls(socket, &servername, cfg).await?
        } else {
            PgTransport::Plain(socket)
        };
        let mut stream = BufReader::new(LimitedStream::new(transport, limit_state.clone()));
        let (pid, key) = pg_startup_and_auth(&mut stream, params, max_frame, &limit_state).await?;
        Ok::<_, PostgresQueryError>((stream, pid, key))
    };

    let (mut stream, process_id, secret_key) = if let Some(ref rx) = params.cancel_rx {
        let mut crx = rx.clone();
        tokio::select! {
            _ = wait_for_cancel(&mut crx) => return Err(PostgresQueryError::cancelled()),
            res = tokio::time::timeout(handshake_timeout, connect_fut) => {
                res.map_err(|_| PostgresQueryError::pre_connect("postgres handshake timed out"))??
            }
        }
    } else {
        tokio::time::timeout(handshake_timeout, connect_fut)
            .await
            .map_err(|_| PostgresQueryError::pre_connect("postgres handshake timed out"))??
    };

    let effect = classify_sql_effect(&params.sql);
    witness.record(
        format!("postgres://{}:{}/{}", servername, params.port, params.database),
        &params.operation,
        effect,
        None,
    );

    let is_execute = params.operation == "execute";
    let note = if is_execute {
        MAY_BE_APPLIED
    } else {
        CHANGE_MAY_BE_APPLIED
    };
    let row_cap = if is_execute {
        DB_MAX_UNRETURNED_ROWS
    } else {
        params.row_cap.max(1)
    };
    let query_timeout = Duration::from_millis(params.timeout_ms.max(1));
    let use_extended = !params.parameters.is_empty();

    let mut req_buf = BytesMut::with_capacity(params.sql.len() + 128);
    if use_extended {
        let prepared: Vec<Option<String>> = params.parameters.iter().map(prepare_pg_param).collect();
        frontend::parse("", &params.sql, std::iter::empty::<u32>(), &mut req_buf)
            .map_err(|e| PostgresQueryError::pre_connect(format!("postgres parse encode failed: {e}")))?;
        let bind_res = frontend::bind(
            "",
            "",
            std::iter::repeat_n(0i16, prepared.len()),
            prepared.iter(),
            |val, out| match val {
                Some(s) => {
                    out.extend_from_slice(s.as_bytes());
                    Ok(postgres_protocol::IsNull::No)
                }
                None => Ok(postgres_protocol::IsNull::Yes),
            },
            std::iter::once(0i16),
            &mut req_buf,
        );
        if let Err(e) = bind_res {
            let msg = match e {
                frontend::BindError::Conversion(ce) => format!("postgres bind error: {ce}"),
                frontend::BindError::Serialization(se) => format!("postgres bind encode failed: {se}"),
            };
            return Err(PostgresQueryError::pre_connect(msg));
        }
        frontend::describe(b'P', "", &mut req_buf)
            .map_err(|e| PostgresQueryError::pre_connect(format!("postgres describe encode failed: {e}")))?;
        frontend::execute("", 0, &mut req_buf)
            .map_err(|e| PostgresQueryError::pre_connect(format!("postgres execute encode failed: {e}")))?;
        frontend::sync(&mut req_buf);
    } else {
        frontend::query(&params.sql, &mut req_buf)
            .map_err(|e| PostgresQueryError::pre_connect(format!("postgres query encode failed: {e}")))?;
    }

    if let Err(e) = stream.get_mut().write_all(&req_buf).await {
        return Err(PostgresQueryError::post_send_lost(append_note(
            &format!("postgres write failed: {e}"),
            note,
        )));
    }
    if let Err(e) = stream.get_mut().flush().await {
        return Err(PostgresQueryError::post_send_lost(append_note(
            &format!("postgres flush failed: {e}"),
            note,
        )));
    }

    let deadline = tokio::time::Instant::now() + query_timeout;
    let mut lease = params
        .memory_budget
        .as_ref()
        .map(|(b, rid)| MemoryLease::empty(Arc::clone(b), *rid));

    let mut results_count = 0usize;
    let mut total_columns_count = 0usize;
    let mut total_cells_count = 0usize;
    let mut current_cols: Vec<(String, u32)> = Vec::new();
    let mut current_row_count = 0usize;
    let mut capturing_current = false;
    let mut captured_fields: Option<Vec<(String, u32)>> = None;
    let mut captured_out = String::with_capacity(256);
    captured_out.push_str("{\"rows\":[");
    let mut captured_row_count = 0usize;
    // Of the first statement: `SELECT FROM t` gives rows without columns.
    let mut empty_rows = 0usize;
    let mut command_results: Vec<(String, u64)> = Vec::new();
    let mut server_error: Option<PostgresQueryError> = None;

    let read_res: Result<(), PostgresQueryError> = async {
        loop {
            if params.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(PostgresQueryError::cancelled());
            }
            // A server that ends the connection says why first: that reason, not the lost connection, is the error.
            let frame_fut = read_pg_frame(&mut stream, max_frame, &limit_state);
            let (tag, payload) = if let Some(ref rx) = params.cancel_rx {
                let mut crx = rx.clone();
                tokio::select! {
                    _ = wait_for_cancel(&mut crx) => {
                        return Err(PostgresQueryError::cancelled());
                    }
                    r = tokio::time::timeout_at(deadline, frame_fut) => {
                        match r {
                            Ok(Ok(f)) => f,
                            Ok(Err(msg)) => return Err(server_error.take().unwrap_or_else(|| PostgresQueryError::post_send_lost(append_note(&msg, note)))),
                            Err(_) => return Err(PostgresQueryError::post_send_lost(append_note(
                                &format!("postgres query timed out after {}ms", params.timeout_ms),
                                note,
                            ))),
                        }
                    }
                }
            } else {
                match tokio::time::timeout_at(deadline, frame_fut).await {
                    Ok(Ok(f)) => f,
                    Ok(Err(msg)) => return Err(server_error.take().unwrap_or_else(|| PostgresQueryError::post_send_lost(append_note(&msg, note)))),
                    Err(_) => return Err(PostgresQueryError::post_send_lost(append_note(
                        &format!("postgres query timed out after {}ms", params.timeout_ms),
                        note,
                    ))),
                }
            };

            match tag {
                b'1' | b'2' | b'3' | b't' | b'n' | b'S' | b'N' | b'A' | b'H' | b'd' | b'c' => {
                    // ParseComplete, BindComplete, CloseComplete, ParameterDescription,
                    // NoData, ParameterStatus, NoticeResponse, NotificationResponse.
                    // And CopyOutResponse, CopyData, CopyDone: as in Node, the text of a COPY is not a result.
                }
                b'T' => {
                    // RowDescription
                    results_count += 1;
                    if results_count > DB_MAX_RESULTS {
                        return Err(PostgresQueryError::post_send_lost(append_note(
                            &format!("Postgres returned more than {DB_MAX_RESULTS} results."),
                            note,
                        )));
                    }
                    let cols = parse_row_description(&payload)
                        .map_err(|e| PostgresQueryError::post_send_lost(append_note(&e, note)))?;
                    total_columns_count = total_columns_count.saturating_add(cols.len());
                    if total_columns_count > DB_MAX_COLUMNS {
                        return Err(PostgresQueryError::post_send_lost(append_note(
                            &format!("Postgres returned more than {DB_MAX_COLUMNS} columns."),
                            note,
                        )));
                    }
                    current_row_count = 0;
                    if !is_execute && captured_fields.is_none() && !cols.is_empty() {
                        captured_fields = Some(cols.clone());
                        capturing_current = true;
                    } else {
                        capturing_current = false;
                    }
                    current_cols = cols;
                }
                b'D' => {
                    // DataRow
                    if payload.len() < 2 {
                        return Err(PostgresQueryError::post_send_lost(append_note(
                            "truncated DataRow message",
                            note,
                        )));
                    }
                    let field_count = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                    if field_count != current_cols.len() {
                        return Err(PostgresQueryError::post_send_lost(append_note(
                            &format!(
                                "Postgres sent a row of {field_count} values, with {} columns",
                                current_cols.len()
                            ),
                            note,
                        )));
                    }
                    current_row_count += 1;
                    total_cells_count = total_cells_count.saturating_add(field_count);
                    if current_row_count > row_cap {
                        let advice = if is_execute {
                            ""
                        } else {
                            " Add a LIMIT clause or raise DB_QUERY_ROW_CAP."
                        };
                        return Err(PostgresQueryError::query_error(append_note(
                            &format!("postgres query returned more than {row_cap} rows.{advice}"),
                            note,
                        )));
                    }
                    if total_cells_count > DB_MAX_CELLS {
                        return Err(PostgresQueryError::post_send_lost(append_note(
                            &format!("Postgres returned more than {DB_MAX_CELLS} values. Add a LIMIT clause or raise DB_QUERY_ROW_CAP."),
                            note,
                        )));
                    }
                    if current_cols.is_empty() && command_results.is_empty() {
                        empty_rows += 1;
                    }
                    if capturing_current {
                        if captured_row_count > 0 {
                            captured_out.push(',');
                        }
                        captured_out.push('{');
                        let mut pos = 2usize;
                        for (c_idx, (col_name, oid)) in current_cols.iter().enumerate() {
                            if c_idx > 0 {
                                captured_out.push(',');
                            }
                            captured_out.push_str(&format_js_string(col_name));
                            captured_out.push(':');
                            if pos + 4 > payload.len() {
                                return Err(PostgresQueryError::post_send_lost(append_note(
                                    "truncated DataRow column length",
                                    note,
                                )));
                            }
                            let len = i32::from_be_bytes([
                                payload[pos],
                                payload[pos + 1],
                                payload[pos + 2],
                                payload[pos + 3],
                            ]);
                            pos += 4;
                            if len == -1 {
                                captured_out.push_str("null");
                            } else if len < -1 {
                                return Err(PostgresQueryError::post_send_lost(append_note(
                                    &format!("invalid DataRow column length {len}"),
                                    note,
                                )));
                            } else {
                                let ulen = len as usize;
                                if pos + ulen > payload.len() {
                                    return Err(PostgresQueryError::post_send_lost(append_note(
                                        "truncated DataRow column bytes",
                                        note,
                                    )));
                                }
                                // Another `client_encoding` gives replacement characters, as in Node.
                                let txt = String::from_utf8_lossy(&payload[pos..pos + ulen]);
                                let encoded = decode_pg_text_value(*oid, &txt).map_err(|e| {
                                    PostgresQueryError::query_error(format!(
                                        "column '{col_name}' (oid {oid}): {e}"
                                    ))
                                })?;
                                captured_out.push_str(&encoded);
                                pos += ulen;
                            }
                            if captured_out.len() > params.max_bytes {
                                return Err(PostgresQueryError::query_error(format!(
                                    "postgres query exceeded {} bytes cap",
                                    params.max_bytes
                                )));
                            }
                            if let Some(ref mut l) = lease {
                                if captured_out.len() >= l.bytes().saturating_add(16 * 1024) {
                                    l.resize(captured_out.len())
                                        .map_err(|e| PostgresQueryError::query_error(e.to_string()))?;
                                }
                            }
                        }
                        captured_out.push('}');
                        captured_row_count += 1;
                    }
                }
                b'C' => {
                    let (cmd, count) = parse_command_complete(&payload);
                    command_results.push((cmd, count));
                    current_cols.clear();
                    capturing_current = false;
                }
                b'I' => {
                    // EmptyQueryResponse
                    command_results.push((String::new(), 0));
                    current_cols.clear();
                    capturing_current = false;
                }
                b'G' => {
                    return Err(PostgresQueryError::query_error(append_note("COPY ... FROM STDIN is not supported.", note)));
                }
                b'E' => {
                    let ef = parse_pg_error_fields(&payload);
                    let msg = format!("postgres query failed: {}", ef.message);
                    let err = if pg_sqlstate_proves_refusal(
                        &ef.code,
                        &ef.severity,
                        ef.where_field.as_deref(),
                        &params.sql,
                    ) {
                        PostgresQueryError::refused(msg)
                    } else {
                        PostgresQueryError::query_error(append_note(&msg, note))
                    };
                    if server_error.is_none() {
                        server_error = Some(err);
                    }
                }
                b'Z' => {
                    // ReadyForQuery
                    break;
                }
                other => {
                    return Err(PostgresQueryError::post_send_lost(append_note(
                        &format!("unexpected postgres message '{}'", other as char),
                        note,
                    )));
                }
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = read_res {
        // Best-effort cancel on timeout, cancel, or cap violation; never wait forever.
        cancel_on_pinned_ip(process_id, secret_key, target_ip, params.port, &servername, tls_cfg).await;
        return Err(err);
    }

    // Politely terminate connection without waiting on a slow server.
    let mut tbuf = BytesMut::with_capacity(5);
    frontend::terminate(&mut tbuf);
    let _ = tokio::time::timeout(Duration::from_millis(250), async {
        let _ = stream.get_mut().write_all(&tbuf).await;
        let _ = stream.get_mut().shutdown().await;
    })
    .await;

    if let Some(err) = server_error {
        return Err(err);
    }

    if is_execute {
        let total: u64 = if command_results.len() > 1 {
            command_results
                .iter()
                .filter(|(cmd, _)| CHANGES_ROWS.contains(&cmd.as_str()))
                .map(|(_, c)| *c)
                .sum()
        } else {
            command_results.first().map(|(_, c)| *c).unwrap_or(0)
        };
        let json = format!(r#"{{"rows":[],"rowCount":{total},"fields":[]}}"#);
        return RawJson::from_string(json, 64)
            .map_err(|e| PostgresQueryError::query_error(e.to_string()));
    }

    let fields_json = match captured_fields {
        Some(ref cols) => format_fields_json(cols),
        None => {
            captured_out.push_str(&vec!["{}"; empty_rows].join(","));
            captured_row_count = empty_rows;
            "[]".to_string()
        }
    };
    captured_out.push_str("],\"rowCount\":");
    captured_out.push_str(&captured_row_count.to_string());
    captured_out.push_str(",\"fields\":");
    captured_out.push_str(&fields_json);
    captured_out.push('}');

    if let Some(ref mut l) = lease {
        l.resize(captured_out.len())
            .map_err(|e| PostgresQueryError::query_error(e.to_string()))?;
    }
    RawJson::parse_with_lease(captured_out, 1_000, lease)
        .map_err(|e| PostgresQueryError::query_error(e.to_string()))
}
