//! Pure-Rust BSON encoder/decoder, IEEE-754-2008 BID `Decimal128`, exact Node
//! `_extendedJson.ts` validator/converter, exact Node `BSON.deserialize -> JSON.stringify`
//! serializer, and `_replyGuard.ts` + `_indexFields.ts` reply validation.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use regex::Regex;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Map, Number, Value};

use crate::connectors::helpers::ConnectorError;

pub const MB: usize = 1024 * 1024;
pub const MAX_MEMBERS: usize = 100;
pub const MAX_SCRAM_ITERATIONS: u64 = 1_000_000;
pub const MAX_QUERY_REPLY: usize = 48 * MB;
pub const MAX_OTHER_REPLY: usize = 4 * MB;
pub const MAX_HANDSHAKE_REPLY: usize = 256 * 1024;
pub const MAX_BESIDE_DOCUMENTS: usize = 256 * 1024;
pub const MAX_DOCUMENT: usize = 17 * MB;
pub const MAX_FIELDS: usize = 250_000;
pub const MAX_DECODED_DOCUMENT: usize = 200 * MB;
pub const MAX_DECODED_HANDSHAKE: usize = 16 * MB;
pub const MAX_LEVELS: usize = 200;

pub const OP_COMPRESSED: i32 = 2012;
pub const OP_MSG: i32 = 2013;
pub const HEADER_LEN: usize = 16;

const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
const MAX_DATE_MS: i64 = 8_640_000_000_000_000;

#[derive(Clone, Debug, PartialEq)]
pub enum BsonValue {
    Double(f64),
    String(String),
    Document(Vec<(String, BsonValue)>),
    Array(Vec<BsonValue>),
    Binary(u8, Vec<u8>),
    Undefined,
    ObjectId([u8; 12]),
    Bool(bool),
    DateTime(i64),
    Null,
    Regex(String, String),
    DbPointer(String, [u8; 12]),
    Code(String),
    Symbol(String),
    CodeWithScope(String, Vec<(String, BsonValue)>),
    Int32(i32),
    Timestamp { t: u32, i: u32 },
    Int64(i64),
    Decimal128([u8; 16]),
    MinKey,
    MaxKey,
}

impl BsonValue {
    pub fn as_doc(&self) -> Option<&[(String, BsonValue)]> {
        match self {
            BsonValue::Document(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[BsonValue]> {
        match self {
            BsonValue::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            BsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            BsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            BsonValue::Bool(b) => *b,
            BsonValue::Null | BsonValue::Undefined => false,
            BsonValue::Int32(n) => *n != 0,
            BsonValue::Int64(n) => *n != 0,
            BsonValue::Double(f) => *f != 0.0 && !f.is_nan(),
            BsonValue::String(s) => !s.is_empty(),
            _ => true,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            BsonValue::Double(f) => Some(*f),
            BsonValue::Int32(n) => Some(*n as f64),
            BsonValue::Int64(n) => Some(*n as f64),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            BsonValue::Int32(n) => Some(*n as i64),
            BsonValue::Int64(n) => Some(*n),
            BsonValue::Double(f) if f.is_finite() && f.fract() == 0.0 => Some(*f as i64),
            _ => None,
        }
    }

    pub fn is_integer_value(&self) -> bool {
        match self {
            BsonValue::Int32(_) | BsonValue::Int64(_) => true,
            BsonValue::Double(f) => f.is_finite() && f.fract() == 0.0,
            _ => false,
        }
    }

    pub fn is_finite_number(&self) -> bool {
        match self {
            BsonValue::Int32(_) | BsonValue::Int64(_) => true,
            BsonValue::Double(f) => f.is_finite(),
            _ => false,
        }
    }

    /// String representation matching Node `result.insertedId.toString()`.
    pub fn id_to_string(&self) -> String {
        match self {
            BsonValue::ObjectId(b) => hex::encode(b),
            BsonValue::String(s) | BsonValue::Code(s) | BsonValue::Symbol(s) => s.clone(),
            BsonValue::Int32(n) => n.to_string(),
            BsonValue::Int64(n) => n.to_string(),
            BsonValue::Double(f) => format_js_number(*f),
            BsonValue::Decimal128(b) => format_decimal128(b),
            BsonValue::Bool(b) => b.to_string(),
            BsonValue::Binary(0x04, b) if b.len() == 16 => format_uuid(b),
            BsonValue::Binary(_, b) => String::from_utf8_lossy(b).into_owned(),
            BsonValue::DateTime(ms) => format_js_date(*ms).unwrap_or_else(|| "Invalid Date".to_string()),
            BsonValue::Timestamp { t, i } => (((*t as u64) << 32) | (*i as u64)).to_string(),
            BsonValue::Null => "null".to_string(),
            BsonValue::Undefined => "undefined".to_string(),
            BsonValue::MinKey => "MinKey".to_string(),
            BsonValue::MaxKey => "MaxKey".to_string(),
            BsonValue::Document(_) => "[object Object]".to_string(),
            BsonValue::Array(a) => a.iter().map(BsonValue::id_to_string).collect::<Vec<_>>().join(","),
            BsonValue::Regex(p, o) => format!("/{p}/{o}"),
            BsonValue::DbPointer(ns, id) => format!("DBRef({ns}, {})", hex::encode(id)),
            BsonValue::CodeWithScope(c, _) => c.clone(),
        }
    }
}

pub fn doc_get<'a>(doc: &'a [(String, BsonValue)], key: &str) -> Option<&'a BsonValue> {
    doc.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

pub fn invalid_reply(problem: &str) -> ConnectorError {
    let message = format!("The MongoDB server sent an invalid reply: {problem}.");
    ConnectorError {
        code: "CONNECTOR_API_ERROR".to_string(),
        vendor: "mongodb".to_string(),
        message,
        retryable: false,
        repeat_unsafe: false,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn unreadable_value(value: &Value) -> ConnectorError {
    let s = serde_json::to_string(value).unwrap_or_default();
    let snippet: String = s.chars().take(200).collect();
    let message = format!("MongoDB cannot read this value: {snippet}");
    ConnectorError {
        code: "CONNECTOR_API_ERROR".to_string(),
        vendor: "mongodb".to_string(),
        message,
        retryable: false,
        repeat_unsafe: false,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn format_js_number(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f.is_sign_negative() { "-Infinity" } else { "Infinity" }.to_string();
    }
    if f == 0.0 {
        return "0".to_string();
    }
    let mut buf = ryu_js::Buffer::new();
    buf.format(f).to_string()
}

fn format_uuid(b: &[u8]) -> String {
    format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&b[0..4]),
        hex::encode(&b[4..6]),
        hex::encode(&b[6..8]),
        hex::encode(&b[8..10]),
        hex::encode(&b[10..16]),
    )
}

/// Generate a 12-byte MongoDB ObjectId (4-byte BE unix sec + 5 random bytes + 3-byte BE counter).
pub fn generate_object_id() -> [u8; 12] {
    static PROCESS_UNIQUE: OnceLock<[u8; 5]> = OnceLock::new();
    static COUNTER: OnceLock<AtomicU32> = OnceLock::new();

    let uniq = PROCESS_UNIQUE.get_or_init(|| {
        let mut buf = [0u8; 5];
        let rng = SystemRandom::new();
        let _ = rng.fill(&mut buf);
        buf
    });
    let counter = COUNTER.get_or_init(|| {
        let mut buf = [0u8; 4];
        let rng = SystemRandom::new();
        let _ = rng.fill(&mut buf);
        AtomicU32::new(u32::from_be_bytes(buf) & 0x00ff_ffff)
    });

    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let inc = counter.fetch_add(1, Ordering::Relaxed) & 0x00ff_ffff;

    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&secs.to_be_bytes());
    out[4..9].copy_from_slice(uniq);
    out[9] = ((inc >> 16) & 0xff) as u8;
    out[10] = ((inc >> 8) & 0xff) as u8;
    out[11] = (inc & 0xff) as u8;
    out
}

/// Exact JS `Date.prototype.toISOString()` format, returning `None` outside `±8_640_000_000_000_000`.
pub fn format_js_date(ms: i64) -> Option<String> {
    if !(-MAX_DATE_MS..=MAX_DATE_MS).contains(&ms) {
        return None;
    }
    let dt: DateTime<Utc> = DateTime::from_timestamp_millis(ms)?;
    use chrono::Datelike as _;
    use chrono::Timelike as _;
    let year = dt.year();
    let year_str = if (0..=9999).contains(&year) {
        format!("{year:04}")
    } else if year < 0 {
        format!("-{:06}", year.unsigned_abs())
    } else {
        format!("+{year:06}")
    };
    Some(format!(
        "{year_str}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.timestamp_subsec_millis(),
    ))
}

// ---------------------------------------------------------------------------
// IEEE-754-2008 BID Decimal128 (exact parity with Node `bson` Decimal128)
// ---------------------------------------------------------------------------

const DECIMAL128_BIAS: i32 = 6176;
const DECIMAL128_MIN_EXP: i32 = -6176;
const DECIMAL128_MAX_EXP: i32 = 6111;
const DECIMAL128_MAX_DIGITS: usize = 34;
const DECIMAL128_MAX_COEFF: u128 = 9_999_999_999_999_999_999_999_999_999_999_999u128; // 10^34 - 1

pub fn parse_decimal128(input: &str) -> Result<[u8; 16], String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty decimal string".to_string());
    }
    let (negative, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let sign_bit: u128 = if negative { 1u128 << 127 } else { 0 };

    if rest.eq_ignore_ascii_case("nan") {
        // Canonical quiet positive NaN matching Node bson
        let raw: u128 = 0x7c00_0000_0000_0000_0000_0000_0000_0000u128;
        return Ok(raw.to_le_bytes());
    }
    if rest.eq_ignore_ascii_case("infinity") || rest.eq_ignore_ascii_case("inf") {
        let raw: u128 = sign_bit | 0x7800_0000_0000_0000_0000_0000_0000_0000u128;
        return Ok(raw.to_le_bytes());
    }

    let (mantissa_str, exp_part) = if let Some(idx) = rest.find(['e', 'E']) {
        (&rest[..idx], Some(&rest[idx + 1..]))
    } else {
        (rest, None)
    };

    let mut exp: i64 = 0;
    if let Some(ep) = exp_part {
        exp = ep.parse::<i64>().map_err(|_| "invalid exponent".to_string())?;
    }

    let (int_part, frac_part) = if let Some(dot) = mantissa_str.find('.') {
        (&mantissa_str[..dot], &mantissa_str[dot + 1..])
    } else {
        (mantissa_str, "")
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return Err("missing digits".to_string());
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit()) || !frac_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid digit".to_string());
    }

    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);
    exp -= frac_part.len() as i64;

    // Strip leading zeros while keeping at least one digit.
    let trimmed = digits.trim_start_matches('0');
    let mut sig_digits = if trimmed.is_empty() { "0" } else { trimmed }.to_string();

    if sig_digits == "0" {
        // Clamp exponent for zero (matches IEEE 754 BID / Node bson behavior).
        let clamped_exp = exp.clamp(DECIMAL128_MIN_EXP as i64, DECIMAL128_MAX_EXP as i64) as i32;
        let biased = (clamped_exp + DECIMAL128_BIAS) as u128;
        let raw = sign_bit | (biased << 113);
        return Ok(raw.to_le_bytes());
    }

    // Clamp overly large exponent by appending trailing zeros (matching Node bson).
    while exp > DECIMAL128_MAX_EXP as i64 && sig_digits.len() < DECIMAL128_MAX_DIGITS {
        sig_digits.push('0');
        exp -= 1;
    }

    // Handle subnormal overly small exponent by stripping trailing zeros.
    while exp < DECIMAL128_MIN_EXP as i64 && sig_digits.ends_with('0') {
        sig_digits.pop();
        exp += 1;
    }

    // If more than 34 significant digits, strip trailing zeros first, then reject/round.
    while sig_digits.len() > DECIMAL128_MAX_DIGITS && sig_digits.ends_with('0') {
        sig_digits.pop();
        exp += 1;
    }

    if sig_digits.len() > DECIMAL128_MAX_DIGITS {
        return Err("Decimal128 overflow: too many significant digits".to_string());
    }
    if !(DECIMAL128_MIN_EXP as i64..=DECIMAL128_MAX_EXP as i64).contains(&exp) {
        return Err("Decimal128 exponent out of range".to_string());
    }

    let coeff: u128 = sig_digits.parse().map_err(|_| "invalid significand".to_string())?;
    if coeff > DECIMAL128_MAX_COEFF {
        return Err("Decimal128 significand overflow".to_string());
    }

    let biased = ((exp as i32) + DECIMAL128_BIAS) as u128;
    let raw = if coeff < (1u128 << 113) {
        sign_bit | (biased << 113) | coeff
    } else {
        // High combination bits = 11, then 14-bit exponent, then 111-bit low significand (implicit 100 prefix).
        sign_bit | (0b11u128 << 125) | (biased << 111) | (coeff & ((1u128 << 111) - 1))
    };
    Ok(raw.to_le_bytes())
}

pub fn format_decimal128(bytes: &[u8; 16]) -> String {
    let raw = u128::from_le_bytes(*bytes);
    let negative = (raw >> 127) != 0;
    let combo = ((raw >> 122) & 0x1f) as u8;

    let (biased_exp, coeff) = if (combo >> 3) == 0b11 {
        if combo == 0b11110 {
            return if negative { "-Infinity" } else { "Infinity" }.to_string();
        }
        if combo == 0b11111 {
            return "NaN".to_string();
        }
        let exp = ((raw >> 111) & 0x3fff) as i32;
        let significand = (1u128 << 113) | (raw & ((1u128 << 111) - 1));
        (exp, significand)
    } else {
        let exp = ((raw >> 113) & 0x3fff) as i32;
        let significand = raw & ((1u128 << 113) - 1);
        (exp, significand)
    };

    let exp = biased_exp - DECIMAL128_BIAS;
    let coeff = if coeff > DECIMAL128_MAX_COEFF { 0 } else { coeff };
    let digits = coeff.to_string();
    let adjusted_exp = exp + (digits.len() as i32) - 1;

    let mut out = String::new();
    if negative {
        out.push('-');
    }

    if exp <= 0 && adjusted_exp >= -6 {
        if exp == 0 {
            out.push_str(&digits);
        } else {
            let frac_len = (-exp) as usize;
            if digits.len() > frac_len {
                let split = digits.len() - frac_len;
                out.push_str(&digits[..split]);
                out.push('.');
                out.push_str(&digits[split..]);
            } else {
                out.push_str("0.");
                for _ in 0..(frac_len - digits.len()) {
                    out.push('0');
                }
                out.push_str(&digits);
            }
        }
    } else {
        let mut chars = digits.chars();
        if let Some(first) = chars.next() {
            out.push(first);
        }
        let rest: &str = chars.as_str();
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('E');
        if adjusted_exp >= 0 {
            out.push('+');
        }
        out.push_str(&adjusted_exp.to_string());
    }
    out
}

// ---------------------------------------------------------------------------
// Extended JSON (exact port of `_extendedJson.ts`)
// ---------------------------------------------------------------------------

fn re_oid() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)^[0-9a-f]{24}$").unwrap())
}
fn re_int() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^-?\d{1,19}$").unwrap())
}
fn re_decimal() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^(?:[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|-?Infinity|NaN)$").unwrap())
}
fn re_uuid() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$").unwrap())
}
fn re_b64() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$").unwrap())
}
fn re_subtype() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)^[0-9a-f]{1,2}$").unwrap())
}
fn re_regex_opts() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[a-z]*$").unwrap())
}
fn re_date() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"^(\d{4}-\d{2}-\d{2})(?:T(\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?)(Z|[+-]\d{2}:?\d{2}))?$")
            .unwrap()
    })
}

fn parse_extended_date_ms(s: &str) -> Option<i64> {
    let caps = re_date().captures(s)?;
    let day = caps.get(1)?.as_str();
    let naive_day = NaiveDate::parse_from_str(day, "%Y-%m-%d").ok()?;
    if format!("{naive_day:}") != day {
        return None;
    }
    if let (Some(time_m), Some(tz_m)) = (caps.get(2), caps.get(3)) {
        let time_s = time_m.as_str();
        let tz_s = tz_m.as_str();
        let normalized_tz = if tz_s == "Z" {
            "Z".to_string()
        } else if tz_s.contains(':') {
            tz_s.to_string()
        } else if let (Some(h), Some(m)) = (tz_s.get(..3), tz_s.get(3..)) {
            format!("{h}:{m}")
        } else {
            tz_s.to_string()
        };
        let norm_time = if time_s.len() == 5 {
            format!("{time_s}:00")
        } else {
            time_s.to_string()
        };
        let full = format!("{day}T{norm_time}{normalized_tz}");
        let dt = DateTime::parse_from_rfc3339(&full).ok()?;
        let ms = dt.timestamp_millis();
        (-MAX_DATE_MS..=MAX_DATE_MS).contains(&ms).then_some(ms)
    } else {
        let dt = NaiveDateTime::new(naive_day, NaiveTime::from_hms_opt(0, 0, 0)?);
        let utc = Utc.from_utc_datetime(&dt);
        Some(utc.timestamp_millis())
    }
}

fn parse_i64_decimal(s: &str) -> Option<i64> {
    if !re_int().is_match(s) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn parse_i32_decimal(s: &str) -> Option<i32> {
    let n = parse_i64_decimal(s)?;
    i32::try_from(n).ok()
}

fn as_u32_exact(v: &Value) -> Option<u32> {
    let n = v.as_number()?;
    if let Some(u) = n.as_u64() {
        return u32::try_from(u).ok();
    }
    if let Some(f) = n.as_f64() {
        if f.is_finite() && f.fract() == 0.0 && (0.0..=u32::MAX as f64).contains(&f) {
            return Some(f as u32);
        }
    }
    None
}

pub fn from_extended_json(value: &Value) -> Result<BsonValue, ConnectorError> {
    from_extended_json_at(value, 0)
}

fn from_extended_json_at(value: &Value, depth: usize) -> Result<BsonValue, ConnectorError> {
    if depth > MAX_LEVELS {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            "mongodb",
            "a document has too many levels",
        ));
    }
    match value {
        Value::Null => Ok(BsonValue::Null),
        Value::Bool(b) => Ok(BsonValue::Bool(*b)),
        Value::String(s) => Ok(BsonValue::String(s.clone())),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if let Ok(i32v) = i32::try_from(i) {
                    return Ok(BsonValue::Int32(i32v));
                }
                return Ok(BsonValue::Int64(i));
            }
            if let Some(u) = n.as_u64() {
                if let Ok(i64v) = i64::try_from(u) {
                    return Ok(BsonValue::Int64(i64v));
                }
                return Ok(BsonValue::Double(u as f64));
            }
            Ok(BsonValue::Double(n.as_f64().unwrap_or(0.0)))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(from_extended_json_at(item, depth + 1)?);
            }
            Ok(BsonValue::Array(out))
        }
        Value::Object(map) => {
            if map.len() == 1 {
                let (k, v) = map.iter().next().unwrap();
                match k.as_str() {
                    "$oid" => {
                        let s = v.as_str().ok_or_else(|| unreadable_value(value))?;
                        if !re_oid().is_match(s) {
                            return Err(unreadable_value(value));
                        }
                        let raw = hex::decode(s).map_err(|_| unreadable_value(value))?;
                        let arr: [u8; 12] = raw.try_into().map_err(|_| unreadable_value(value))?;
                        return Ok(BsonValue::ObjectId(arr));
                    }
                    "$date" => {
                        if let Some(s) = v.as_str() {
                            let ms = parse_extended_date_ms(s).ok_or_else(|| unreadable_value(value))?;
                            return Ok(BsonValue::DateTime(ms));
                        }
                        if let Some(obj) = v.as_object() {
                            if obj.len() == 1 {
                                if let Some(ls) = obj.get("$numberLong").and_then(Value::as_str) {
                                    let ms = parse_i64_decimal(ls).ok_or_else(|| unreadable_value(value))?;
                                    if !(-MAX_DATE_MS..=MAX_DATE_MS).contains(&ms) {
                                        return Err(unreadable_value(value));
                                    }
                                    return Ok(BsonValue::DateTime(ms));
                                }
                            }
                        }
                        return Err(unreadable_value(value));
                    }
                    "$numberLong" => {
                        let s = v.as_str().ok_or_else(|| unreadable_value(value))?;
                        let n = parse_i64_decimal(s).ok_or_else(|| unreadable_value(value))?;
                        return Ok(BsonValue::Int64(n));
                    }
                    "$numberInt" => {
                        let s = v.as_str().ok_or_else(|| unreadable_value(value))?;
                        let n = parse_i32_decimal(s).ok_or_else(|| unreadable_value(value))?;
                        return Ok(BsonValue::Int32(n));
                    }
                    "$numberDouble" => {
                        let s = v.as_str().ok_or_else(|| unreadable_value(value))?;
                        if !re_decimal().is_match(s) {
                            return Err(unreadable_value(value));
                        }
                        let f = match s {
                            "Infinity" => f64::INFINITY,
                            "-Infinity" => f64::NEG_INFINITY,
                            "NaN" => f64::NAN,
                            other => other.parse::<f64>().map_err(|_| unreadable_value(value))?,
                        };
                        return Ok(BsonValue::Double(f));
                    }
                    "$numberDecimal" => {
                        let s = v.as_str().ok_or_else(|| unreadable_value(value))?;
                        if !re_decimal().is_match(s) {
                            return Err(unreadable_value(value));
                        }
                        let bytes = parse_decimal128(s).map_err(|_| unreadable_value(value))?;
                        return Ok(BsonValue::Decimal128(bytes));
                    }
                    "$uuid" => {
                        let s = v.as_str().ok_or_else(|| unreadable_value(value))?;
                        if !re_uuid().is_match(s) {
                            return Err(unreadable_value(value));
                        }
                        let hex_s: String = s.chars().filter(|c| *c != '-').collect();
                        let bytes = hex::decode(hex_s).map_err(|_| unreadable_value(value))?;
                        return Ok(BsonValue::Binary(0x04, bytes));
                    }
                    "$binary" => {
                        let obj = v.as_object().ok_or_else(|| unreadable_value(value))?;
                        if obj.len() != 2 {
                            return Err(unreadable_value(value));
                        }
                        let b64 = obj.get("base64").and_then(Value::as_str).ok_or_else(|| unreadable_value(value))?;
                        let sub = obj.get("subType").and_then(Value::as_str).ok_or_else(|| unreadable_value(value))?;
                        if !re_b64().is_match(b64) || !re_subtype().is_match(sub) {
                            return Err(unreadable_value(value));
                        }
                        let bytes = B64_STD.decode(b64.as_bytes()).map_err(|_| unreadable_value(value))?;
                        let sub_u8 = u8::from_str_radix(sub, 16).map_err(|_| unreadable_value(value))?;
                        return Ok(BsonValue::Binary(sub_u8, bytes));
                    }
                    "$timestamp" => {
                        let obj = v.as_object().ok_or_else(|| unreadable_value(value))?;
                        if obj.len() != 2 {
                            return Err(unreadable_value(value));
                        }
                        let t = obj.get("t").and_then(as_u32_exact).ok_or_else(|| unreadable_value(value))?;
                        let i = obj.get("i").and_then(as_u32_exact).ok_or_else(|| unreadable_value(value))?;
                        return Ok(BsonValue::Timestamp { t, i });
                    }
                    "$regularExpression" => {
                        let obj = v.as_object().ok_or_else(|| unreadable_value(value))?;
                        if obj.len() != 2 {
                            return Err(unreadable_value(value));
                        }
                        let pattern = obj.get("pattern").and_then(Value::as_str).ok_or_else(|| unreadable_value(value))?;
                        let options = obj.get("options").and_then(Value::as_str).ok_or_else(|| unreadable_value(value))?;
                        if !re_regex_opts().is_match(options) {
                            return Err(unreadable_value(value));
                        }
                        // Node sorts regex option characters? BSON spec stores canonical alphabetical options; keep as validated or sorted.
                        return Ok(BsonValue::Regex(pattern.to_string(), options.to_string()));
                    }
                    _ => {}
                }
            }
            let mut out = Vec::with_capacity(map.len());
            for (k, v) in map {
                out.push((k.clone(), from_extended_json_at(v, depth + 1)?));
            }
            Ok(BsonValue::Document(out))
        }
    }
}

pub fn bson_to_node_json(value: &BsonValue) -> Result<Value, ConnectorError> {
    enum Frame<'a> {
        Enter(&'a BsonValue, usize),
        EnterScope(&'a [(String, BsonValue)], usize),
        BuildArray(usize),
        BuildObject(Vec<String>),
        BuildCodeWithScope(&'a str),
    }
    let mut stack = vec![Frame::Enter(value, 0)];
    let mut vals: Vec<Value> = Vec::new();
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(cur, depth) => {
                if depth > MAX_LEVELS {
                    return Err(invalid_reply("a document has too many levels"));
                }
                match cur {
                    BsonValue::Double(f) => {
                        if !f.is_finite() {
                            vals.push(Value::Null);
                        } else if *f == 0.0 {
                            // JS JSON.stringify(-0) === "0"
                            vals.push(json!(0));
                        } else if f.fract() == 0.0 && f.abs() <= MAX_SAFE_INT as f64 {
                            vals.push(json!(*f as i64));
                        } else {
                            vals.push(Number::from_f64(*f).map(Value::Number).unwrap_or(Value::Null));
                        }
                    }
                    BsonValue::String(s) | BsonValue::Code(s) | BsonValue::Symbol(s) => {
                        vals.push(Value::String(s.clone()));
                    }
                    BsonValue::Document(entries) => {
                        let keys: Vec<String> = entries.iter().map(|(k, _)| k.clone()).collect();
                        stack.push(Frame::BuildObject(keys));
                        for (_, v) in entries.iter().rev() {
                            stack.push(Frame::Enter(v, depth + 1));
                        }
                    }
                    BsonValue::Array(items) => {
                        stack.push(Frame::BuildArray(items.len()));
                        for v in items.iter().rev() {
                            stack.push(Frame::Enter(v, depth + 1));
                        }
                    }
                    BsonValue::Binary(0x04, b) if b.len() == 16 => {
                        vals.push(Value::String(format_uuid(b)));
                    }
                    BsonValue::Binary(_, b) => {
                        vals.push(Value::String(B64_STD.encode(b)));
                    }
                    BsonValue::Undefined | BsonValue::Null => vals.push(Value::Null),
                    BsonValue::ObjectId(b) => vals.push(Value::String(hex::encode(b))),
                    BsonValue::Bool(b) => vals.push(Value::Bool(*b)),
                    BsonValue::DateTime(ms) => match format_js_date(*ms) {
                        Some(s) => vals.push(Value::String(s)),
                        None => vals.push(Value::Null),
                    },
                    BsonValue::Regex(_, _) | BsonValue::MinKey | BsonValue::MaxKey => {
                        vals.push(json!({}));
                    }
                    BsonValue::DbPointer(ns, id) => {
                        vals.push(json!({ "$ref": ns, "$id": hex::encode(id) }));
                    }
                    BsonValue::CodeWithScope(code, scope) => {
                        stack.push(Frame::BuildCodeWithScope(code.as_str()));
                        stack.push(Frame::EnterScope(scope.as_slice(), depth + 1));
                    }
                    BsonValue::Int32(n) => vals.push(json!(*n)),
                    BsonValue::Int64(n) => {
                        if n.saturating_abs() <= MAX_SAFE_INT && *n != i64::MIN {
                            vals.push(json!(*n));
                        } else {
                            let high = (*n >> 32) as i32;
                            let low = *n as i32;
                            vals.push(json!({ "high": high, "low": low, "unsigned": false }));
                        }
                    }
                    BsonValue::Timestamp { t, i } => {
                        vals.push(json!({ "$timestamp": (((*t as u64) << 32) | (*i as u64)).to_string() }));
                    }
                    BsonValue::Decimal128(b) => {
                        vals.push(json!({ "$numberDecimal": format_decimal128(b) }));
                    }
                }
            }
            Frame::EnterScope(entries, depth) => {
                if depth > MAX_LEVELS {
                    return Err(invalid_reply("a document has too many levels"));
                }
                let keys: Vec<String> = entries.iter().map(|(k, _)| k.clone()).collect();
                stack.push(Frame::BuildObject(keys));
                for (_, v) in entries.iter().rev() {
                    stack.push(Frame::Enter(v, depth + 1));
                }
            }
            Frame::BuildArray(len) => {
                let items = vals.split_off(vals.len() - len);
                vals.push(Value::Array(items));
            }
            Frame::BuildObject(keys) => {
                let items = vals.split_off(vals.len() - keys.len());
                let mut m = Map::with_capacity(keys.len());
                for (k, v) in keys.into_iter().zip(items) {
                    m.insert(k, v);
                }
                vals.push(Value::Object(m));
            }
            Frame::BuildCodeWithScope(code) => {
                let scope_json = vals.pop().unwrap_or_else(|| json!({}));
                vals.push(json!({ "code": code, "scope": scope_json }));
            }
        }
    }
    Ok(vals.pop().unwrap_or(Value::Null))
}

// ---------------------------------------------------------------------------
// BSON Encoder
// ---------------------------------------------------------------------------

fn write_cstring(buf: &mut Vec<u8>, s: &str) -> Result<(), ConnectorError> {
    if s.as_bytes().contains(&0) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            "mongodb",
            "MongoDB field name or regex cannot contain a NUL byte",
        ));
    }
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    Ok(())
}

pub fn encode_document(doc: &[(String, BsonValue)]) -> Result<Vec<u8>, ConnectorError> {
    let mut out = Vec::with_capacity(64);
    encode_document_into(&mut out, doc)?;
    Ok(out)
}

fn encode_document_into(buf: &mut Vec<u8>, doc: &[(String, BsonValue)]) -> Result<(), ConnectorError> {
    let start = buf.len();
    buf.extend_from_slice(&[0u8; 4]);
    for (k, v) in doc {
        encode_element(buf, k, v)?;
    }
    buf.push(0);
    let len = buf.len() - start;
    if len > MAX_DOCUMENT {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            "mongodb",
            "MongoDB document exceeds maximum BSON size",
        ));
    }
    buf[start..start + 4].copy_from_slice(&(len as i32).to_le_bytes());
    Ok(())
}

fn encode_element(buf: &mut Vec<u8>, key: &str, val: &BsonValue) -> Result<(), ConnectorError> {
    match val {
        BsonValue::Double(f) => {
            buf.push(0x01);
            write_cstring(buf, key)?;
            buf.extend_from_slice(&f.to_le_bytes());
        }
        BsonValue::String(s) => {
            buf.push(0x02);
            write_cstring(buf, key)?;
            let len = (s.len() + 1) as i32;
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
        }
        BsonValue::Document(d) => {
            buf.push(0x03);
            write_cstring(buf, key)?;
            encode_document_into(buf, d)?;
        }
        BsonValue::Array(items) => {
            buf.push(0x04);
            write_cstring(buf, key)?;
            let start = buf.len();
            buf.extend_from_slice(&[0u8; 4]);
            for (idx, item) in items.iter().enumerate() {
                encode_element(buf, &idx.to_string(), item)?;
            }
            buf.push(0);
            let len = (buf.len() - start) as i32;
            buf[start..start + 4].copy_from_slice(&len.to_le_bytes());
        }
        BsonValue::Binary(sub, bytes) => {
            buf.push(0x05);
            write_cstring(buf, key)?;
            if *sub == 0x02 {
                buf.extend_from_slice(&((bytes.len() + 4) as i32).to_le_bytes());
                buf.push(0x02);
                buf.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
                buf.extend_from_slice(bytes);
            } else {
                buf.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
                buf.push(*sub);
                buf.extend_from_slice(bytes);
            }
        }
        BsonValue::Undefined => {
            buf.push(0x06);
            write_cstring(buf, key)?;
        }
        BsonValue::ObjectId(oid) => {
            buf.push(0x07);
            write_cstring(buf, key)?;
            buf.extend_from_slice(oid);
        }
        BsonValue::Bool(b) => {
            buf.push(0x08);
            write_cstring(buf, key)?;
            buf.push(if *b { 1 } else { 0 });
        }
        BsonValue::DateTime(ms) => {
            buf.push(0x09);
            write_cstring(buf, key)?;
            buf.extend_from_slice(&ms.to_le_bytes());
        }
        BsonValue::Null => {
            buf.push(0x0A);
            write_cstring(buf, key)?;
        }
        BsonValue::Regex(pattern, options) => {
            buf.push(0x0B);
            write_cstring(buf, key)?;
            write_cstring(buf, pattern)?;
            let mut opts: Vec<u8> = options.bytes().collect();
            opts.sort_unstable();
            if opts.contains(&0) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    "mongodb",
                    "MongoDB regex options cannot contain a NUL byte",
                ));
            }
            buf.extend_from_slice(&opts);
            buf.push(0);
        }
        BsonValue::DbPointer(ns, oid) => {
            buf.push(0x0C);
            write_cstring(buf, key)?;
            buf.extend_from_slice(&((ns.len() + 1) as i32).to_le_bytes());
            buf.extend_from_slice(ns.as_bytes());
            buf.push(0);
            buf.extend_from_slice(oid);
        }
        BsonValue::Code(s) => {
            buf.push(0x0D);
            write_cstring(buf, key)?;
            buf.extend_from_slice(&((s.len() + 1) as i32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
        }
        BsonValue::Symbol(s) => {
            buf.push(0x0E);
            write_cstring(buf, key)?;
            buf.extend_from_slice(&((s.len() + 1) as i32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
        }
        BsonValue::CodeWithScope(code, scope) => {
            buf.push(0x0F);
            write_cstring(buf, key)?;
            let start = buf.len();
            buf.extend_from_slice(&[0u8; 4]);
            buf.extend_from_slice(&((code.len() + 1) as i32).to_le_bytes());
            buf.extend_from_slice(code.as_bytes());
            buf.push(0);
            encode_document_into(buf, scope)?;
            let len = (buf.len() - start) as i32;
            buf[start..start + 4].copy_from_slice(&len.to_le_bytes());
        }
        BsonValue::Int32(n) => {
            buf.push(0x10);
            write_cstring(buf, key)?;
            buf.extend_from_slice(&n.to_le_bytes());
        }
        BsonValue::Timestamp { t, i } => {
            buf.push(0x11);
            write_cstring(buf, key)?;
            buf.extend_from_slice(&i.to_le_bytes());
            buf.extend_from_slice(&t.to_le_bytes());
        }
        BsonValue::Int64(n) => {
            buf.push(0x12);
            write_cstring(buf, key)?;
            buf.extend_from_slice(&n.to_le_bytes());
        }
        BsonValue::Decimal128(b) => {
            buf.push(0x13);
            write_cstring(buf, key)?;
            buf.extend_from_slice(b);
        }
        BsonValue::MinKey => {
            buf.push(0xFF);
            write_cstring(buf, key)?;
        }
        BsonValue::MaxKey => {
            buf.push(0x7F);
            write_cstring(buf, key)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// BSON Decoder (bounded, iterative depth guard)
// ---------------------------------------------------------------------------

fn read_i32_le(data: &[u8], off: usize) -> Option<i32> {
    let slice = data.get(off..off + 4)?;
    Some(i32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off + 4)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_i64_le(data: &[u8], off: usize) -> Option<i64> {
    let slice = data.get(off..off + 8)?;
    Some(i64::from_le_bytes(slice.try_into().ok()?))
}

pub fn decode_document(data: &[u8]) -> Result<Vec<(String, BsonValue)>, ConnectorError> {
    let (doc, next) = decode_document_at(data, 0, 1)?;
    if next != data.len() {
        return Err(invalid_reply("the message is not valid"));
    }
    Ok(doc)
}

fn decode_document_at(
    data: &[u8],
    start: usize,
    level: usize,
) -> Result<(Vec<(String, BsonValue)>, usize), ConnectorError> {
    if level > MAX_LEVELS {
        return Err(invalid_reply("a document has too many levels"));
    }
    let size = read_i32_le(data, start).ok_or_else(|| invalid_reply("the message is not valid"))?;
    if size < 5 {
        return Err(invalid_reply("the message is not valid"));
    }
    let end = start
        .checked_add(size as usize)
        .ok_or_else(|| invalid_reply("the message is not valid"))?;
    if end > data.len() || data[end - 1] != 0 {
        return Err(invalid_reply("the message is not valid"));
    }
    let mut at = start + 4;
    let body_end = end - 1;
    let mut out = Vec::new();
    while at < body_end {
        let typ = data[at];
        at += 1;
        let zero = data[at..body_end]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| invalid_reply("the message is not valid"))?;
        let key = std::str::from_utf8(&data[at..at + zero])
            .map_err(|_| invalid_reply("the message is not valid"))?
            .to_string();
        at += zero + 1;
        let (val, next) = decode_value_at(data, typ, at, body_end, level)?;
        at = next;
        out.push((key, val));
    }
    if at != body_end {
        return Err(invalid_reply("the message is not valid"));
    }
    Ok((out, end))
}

fn decode_cstring_at(data: &[u8], start: usize, end: usize) -> Result<(String, usize), ConnectorError> {
    let zero = data[start..end]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| invalid_reply("the message is not valid"))?;
    let s = std::str::from_utf8(&data[start..start + zero])
        .map_err(|_| invalid_reply("the message is not valid"))?
        .to_string();
    Ok((s, start + zero + 1))
}

fn decode_bson_str_at(data: &[u8], start: usize, end: usize) -> Result<(String, usize), ConnectorError> {
    let len = read_i32_le(data, start).ok_or_else(|| invalid_reply("the message is not valid"))?;
    if len < 1 {
        return Err(invalid_reply("the message is not valid"));
    }
    let s_start = start + 4;
    let s_end = s_start
        .checked_add(len as usize)
        .ok_or_else(|| invalid_reply("the message is not valid"))?;
    if s_end > end || data[s_end - 1] != 0 {
        return Err(invalid_reply("the message is not valid"));
    }
    let s = std::str::from_utf8(&data[s_start..s_end - 1])
        .map_err(|_| invalid_reply("the message is not valid"))?
        .to_string();
    Ok((s, s_end))
}

fn decode_value_at(
    data: &[u8],
    typ: u8,
    at: usize,
    end: usize,
    level: usize,
) -> Result<(BsonValue, usize), ConnectorError> {
    match typ {
        0x01 => {
            let slice = data.get(at..at + 8).ok_or_else(|| invalid_reply("the message is not valid"))?;
            if at + 8 > end {
                return Err(invalid_reply("the message is not valid"));
            }
            let f = f64::from_le_bytes(slice.try_into().unwrap());
            Ok((BsonValue::Double(f), at + 8))
        }
        0x02 => {
            let (s, next) = decode_bson_str_at(data, at, end)?;
            Ok((BsonValue::String(s), next))
        }
        0x03 => {
            let (d, next) = decode_document_at(data, at, level + 1)?;
            if next > end {
                return Err(invalid_reply("the message is not valid"));
            }
            Ok((BsonValue::Document(d), next))
        }
        0x04 => {
            let (d, next) = decode_document_at(data, at, level + 1)?;
            if next > end {
                return Err(invalid_reply("the message is not valid"));
            }
            let items = d.into_iter().map(|(_, v)| v).collect();
            Ok((BsonValue::Array(items), next))
        }
        0x05 => {
            let len = read_i32_le(data, at).ok_or_else(|| invalid_reply("the message is not valid"))?;
            if len < 0 {
                return Err(invalid_reply("the message is not valid"));
            }
            let sub = *data.get(at + 4).ok_or_else(|| invalid_reply("the message is not valid"))?;
            let b_start = at + 5;
            let b_end = b_start
                .checked_add(len as usize)
                .ok_or_else(|| invalid_reply("the message is not valid"))?;
            if b_end > end {
                return Err(invalid_reply("the message is not valid"));
            }
            let payload = if sub == 0x02 {
                let inner_len = read_i32_le(data, b_start).ok_or_else(|| invalid_reply("the message is not valid"))?;
                if inner_len < 0 || (inner_len as usize) + 4 != len as usize {
                    return Err(invalid_reply("the message is not valid"));
                }
                data[b_start + 4..b_end].to_vec()
            } else {
                data[b_start..b_end].to_vec()
            };
            Ok((BsonValue::Binary(sub, payload), b_end))
        }
        0x06 => Ok((BsonValue::Undefined, at)),
        0x07 => {
            if at + 12 > end {
                return Err(invalid_reply("the message is not valid"));
            }
            let arr: [u8; 12] = data[at..at + 12].try_into().unwrap();
            Ok((BsonValue::ObjectId(arr), at + 12))
        }
        0x08 => {
            let b = *data.get(at).ok_or_else(|| invalid_reply("the message is not valid"))?;
            if at + 1 > end {
                return Err(invalid_reply("the message is not valid"));
            }
            Ok((BsonValue::Bool(b != 0), at + 1))
        }
        0x09 => {
            if at + 8 > end {
                return Err(invalid_reply("the message is not valid"));
            }
            let ms = read_i64_le(data, at).ok_or_else(|| invalid_reply("the message is not valid"))?;
            Ok((BsonValue::DateTime(ms), at + 8))
        }
        0x0A => Ok((BsonValue::Null, at)),
        0x0B => {
            let (p, next1) = decode_cstring_at(data, at, end)?;
            let (o, next2) = decode_cstring_at(data, next1, end)?;
            Ok((BsonValue::Regex(p, o), next2))
        }
        0x0C => {
            let (ns, next1) = decode_bson_str_at(data, at, end)?;
            if next1 + 12 > end {
                return Err(invalid_reply("the message is not valid"));
            }
            let arr: [u8; 12] = data[next1..next1 + 12].try_into().unwrap();
            Ok((BsonValue::DbPointer(ns, arr), next1 + 12))
        }
        0x0D => {
            let (s, next) = decode_bson_str_at(data, at, end)?;
            Ok((BsonValue::Code(s), next))
        }
        0x0E => {
            let (s, next) = decode_bson_str_at(data, at, end)?;
            Ok((BsonValue::Symbol(s), next))
        }
        0x0F => {
            let total = read_i32_le(data, at).ok_or_else(|| invalid_reply("the message is not valid"))?;
            if total < 5 {
                return Err(invalid_reply("the message is not valid"));
            }
            let end_cws = at
                .checked_add(total as usize)
                .ok_or_else(|| invalid_reply("the message is not valid"))?;
            if end_cws > end {
                return Err(invalid_reply("the message is not valid"));
            }
            let (code, after_code) = decode_bson_str_at(data, at + 4, end_cws)?;
            let (scope, after_scope) = decode_document_at(data, after_code, level + 1)?;
            if after_scope != end_cws {
                return Err(invalid_reply("the message is not valid"));
            }
            Ok((BsonValue::CodeWithScope(code, scope), end_cws))
        }
        0x10 => {
            if at + 4 > end {
                return Err(invalid_reply("the message is not valid"));
            }
            let n = read_i32_le(data, at).ok_or_else(|| invalid_reply("the message is not valid"))?;
            Ok((BsonValue::Int32(n), at + 4))
        }
        0x11 => {
            if at + 8 > end {
                return Err(invalid_reply("the message is not valid"));
            }
            let i = read_u32_le(data, at).ok_or_else(|| invalid_reply("the message is not valid"))?;
            let t = read_u32_le(data, at + 4).ok_or_else(|| invalid_reply("the message is not valid"))?;
            Ok((BsonValue::Timestamp { t, i }, at + 8))
        }
        0x12 => {
            if at + 8 > end {
                return Err(invalid_reply("the message is not valid"));
            }
            let n = read_i64_le(data, at).ok_or_else(|| invalid_reply("the message is not valid"))?;
            Ok((BsonValue::Int64(n), at + 8))
        }
        0x13 => {
            if at + 16 > end {
                return Err(invalid_reply("the message is not valid"));
            }
            let arr: [u8; 16] = data[at..at + 16].try_into().unwrap();
            Ok((BsonValue::Decimal128(arr), at + 16))
        }
        0x7F => Ok((BsonValue::MaxKey, at)),
        0xFF => Ok((BsonValue::MinKey, at)),
        _ => Err(invalid_reply("the message is not valid")),
    }
}

// ---------------------------------------------------------------------------
// `_replyGuard.ts` + `_indexFields.ts` structural & memory checks
// ---------------------------------------------------------------------------

const MAX_INDEX: u64 = (u32::MAX as u64) - 1;
const MAX_GAP: i64 = 1024;
const MAX_UNCHECKED_LENGTH: i64 = 5000;
const MAX_PLAIN_FIELDS: usize = 19;

fn table_entries(used: usize) -> usize {
    let base = (used + used / 2).saturating_sub(1).max(1) as u32;
    let p2 = 1usize << (32 - base.leading_zeros());
    p2.max(4)
}

struct IndexFields {
    used: usize,
    highest: i64,
    slots: i64,
    is_table: bool,
}

impl IndexFields {
    fn new() -> Self {
        Self { used: 0, highest: -1, slots: 0, is_table: false }
    }

    fn add(&mut self, index: i64) {
        self.highest = self.highest.max(index);
        if self.is_table {
            if 6 * (table_entries(self.used) as i64) > self.highest {
                self.is_table = false;
                self.slots = self.highest + 1;
            }
        } else if index >= self.slots {
            let grown = index + 1 + (index + 1) / 2 + 16;
            let is_sparse = grown > MAX_UNCHECKED_LENGTH && 9 * (table_entries(self.used) as i64) <= grown;
            if index - self.slots >= MAX_GAP || is_sparse {
                self.is_table = true;
            } else {
                self.slots = grown;
            }
        }
        self.used += 1;
    }

    fn bytes(&self) -> usize {
        if self.is_table {
            56 + 24 * table_entries(self.used)
        } else {
            (16 + 8 * self.slots.max(0)) as usize
        }
    }
}

fn to_index(name: &[u8]) -> i64 {
    if name.is_empty() || name.len() > 10 || (name.len() > 1 && name[0] == b'0') {
        return -1;
    }
    let mut index: u64 = 0;
    for &b in name {
        if !b.is_ascii_digit() {
            return -1;
        }
        index = index * 10 + (b - b'0') as u64;
    }
    if index <= MAX_INDEX { index as i64 } else { -1 }
}

struct Shapes<'a> {
    data: &'a [u8],
    count: u32,
    slots: Vec<u32>,
    mask: u32,
}

impl<'a> Shapes<'a> {
    fn new(data: &'a [u8], document_size: usize) -> Self {
        let log = ((document_size as f64 / 8.0).max(1.0).log2().ceil() as i32).clamp(3, 16) as u32;
        let num_slots = 1usize << log;
        Self {
            data,
            count: 0,
            slots: vec![0u32; num_slots * 3],
            mask: (num_slots - 1) as u32,
        }
    }

    fn add(&mut self, shape: u32, from: usize) -> u32 {
        let mut hash = shape;
        let mut i = from;
        while i < self.data.len() && self.data[i] != 0 {
            hash = (hash ^ (self.data[i] as u32)).wrapping_mul(0x0100_0193);
            i += 1;
        }
        hash = (hash ^ (hash >> 15)).wrapping_mul(0x2c1b_3c6d);
        hash ^= hash >> 13;
        let mut slot = 0usize;
        for probe in 0u32..4 {
            slot = ((hash.wrapping_add(probe)) & self.mask) as usize * 3;
            let known = self.slots[slot + 2];
            if known == 0 {
                break;
            }
            if self.slots[slot] == shape && self.is_same_name(self.slots[slot + 1] as usize, from) {
                return known;
            }
        }
        self.count += 1;
        self.slots[slot] = shape;
        self.slots[slot + 1] = from as u32;
        self.slots[slot + 2] = self.count;
        self.count
    }

    fn is_same_name(&self, a: usize, b: usize) -> bool {
        let mut i = 0;
        loop {
            let ca = self.data.get(a + i).copied().unwrap_or(0);
            let cb = self.data.get(b + i).copied().unwrap_or(0);
            if ca != cb {
                return false;
            }
            if ca == 0 {
                return true;
            }
            i += 1;
        }
    }
}

fn skip_text(data: &[u8], from: usize, end: usize) -> Result<usize, ConnectorError> {
    let rel = data[from..end]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| invalid_reply("the message is not valid"))?;
    Ok(from + rel + 1)
}

fn skip_value(data: &[u8], typ: u8, value: usize, end: usize) -> Result<usize, ConnectorError> {
    let next = match typ {
        1 | 9 | 17 | 18 => value.checked_add(8),
        6 | 10 | 127 | 255 => Some(value),
        7 => value.checked_add(12),
        8 => value.checked_add(1),
        16 => value.checked_add(4),
        19 => value.checked_add(16),
        11 => {
            let n1 = skip_text(data, value, end)?;
            return skip_text(data, n1, end);
        }
        2 | 13 | 14 => {
            let l = read_i32_le(data, value).ok_or_else(|| invalid_reply("the message is not valid"))?;
            if l < 0 { return Err(invalid_reply("the message is not valid")); }
            value.checked_add(l as usize).and_then(|x| x.checked_add(4))
        }
        3 | 4 | 15 => {
            let l = read_i32_le(data, value).ok_or_else(|| invalid_reply("the message is not valid"))?;
            if l < 5 { return Err(invalid_reply("the message is not valid")); }
            value.checked_add(l as usize)
        }
        5 => {
            let l = read_i32_le(data, value).ok_or_else(|| invalid_reply("the message is not valid"))?;
            if l < 0 { return Err(invalid_reply("the message is not valid")); }
            value.checked_add(l as usize).and_then(|x| x.checked_add(5))
        }
        12 => {
            let l = read_i32_le(data, value).ok_or_else(|| invalid_reply("the message is not valid"))?;
            if l < 0 { return Err(invalid_reply("the message is not valid")); }
            value.checked_add(l as usize).and_then(|x| x.checked_add(16))
        }
        _ => return Err(invalid_reply("the message is not valid")),
    };
    let next = next.ok_or_else(|| invalid_reply("the message is not valid"))?;
    if next > end {
        return Err(invalid_reply("the message is not valid"));
    }
    Ok(next)
}

fn is_decoded_to_object(typ: u8) -> bool {
    matches!(typ, 5 | 9 | 11 | 12 | 13 | 14 | 15 | 17 | 19 | 127 | 255)
}

fn decoded_overhead(
    data: &[u8],
    start: usize,
    is_array: bool,
    level: usize,
    shapes: &mut Shapes<'_>,
) -> Result<usize, ConnectorError> {
    if level > MAX_LEVELS {
        return Err(invalid_reply("a document has too many levels"));
    }
    let size = read_i32_le(data, start).ok_or_else(|| invalid_reply("the message is not valid"))?;
    if size < 5 {
        return Err(invalid_reply("the message is not valid"));
    }
    let end = start + size as usize - 1;
    let mut bytes = 0usize;
    let mut at = start + 4;
    let mut shape = 0u32;
    let mut names = 0usize;
    let mut known_names = 0usize;
    let mut index_fields: Option<IndexFields> = None;
    while at < end {
        let typ = data[at];
        let name = at + 1;
        let value = skip_text(data, name, end)?;
        at = skip_value(data, typ, value, end)?;
        if is_array {
            bytes = bytes.saturating_add(8);
        } else {
            let idx = to_index(&data[name..value - 1]);
            if idx == -1 {
                let before = shapes.count;
                shape = shapes.add(shape, name);
                names += 1;
                if shapes.count == before {
                    known_names += 1;
                } else {
                    bytes = bytes.saturating_add(100);
                }
            } else {
                index_fields.get_or_insert_with(IndexFields::new).add(idx);
            }
        }
        if typ == 3 || typ == 4 {
            let sub = decoded_overhead(data, value, typ == 4, level + 1, shapes)?;
            bytes = bytes.saturating_add((if typ == 4 { 200 } else { 140 }) + sub);
        } else if typ == 7 {
            bytes = bytes.saturating_add(100);
        } else if typ == 18 {
            let high = read_i32_le(data, value + 4).unwrap_or(0);
            if high >= 0x20_0000 || high < -0x20_0000 {
                bytes = bytes.saturating_add(40);
            }
        } else if is_decoded_to_object(typ) {
            bytes = bytes.saturating_add(150);
            if typ == 15 {
                let code_len = read_i32_le(data, value + 4).unwrap_or(-1);
                if code_len < 0 {
                    return Err(invalid_reply("the message is not valid"));
                }
                let scope = value + 8 + code_len as usize;
                let scope_len = read_i32_le(data, scope).unwrap_or(-1);
                if scope < value + 8 || scope + 5 > at || scope_len < 5 || scope + scope_len as usize != at {
                    return Err(invalid_reply("the message is not valid"));
                }
                let sub = decoded_overhead(data, scope, false, level + 1, shapes)?;
                bytes = bytes.saturating_add(140 + sub);
            }
        }
    }
    let idx_bytes = index_fields.map_or(0, |f| f.bytes());
    let known_mult = if names > MAX_PLAIN_FIELDS { 56 } else { 16 };
    Ok(bytes.saturating_add(idx_bytes).saturating_add(known_names.saturating_mul(known_mult)))
}

pub fn decoded_bytes(raw_doc: &[u8]) -> Result<usize, ConnectorError> {
    let mut shapes = Shapes::new(raw_doc, raw_doc.len());
    let overhead = decoded_overhead(raw_doc, 0, false, 1, &mut shapes)?;
    Ok(raw_doc.len().saturating_add(overhead))
}

fn check_decoded_size(data: &[u8], start: usize, max: usize) -> Result<(), ConnectorError> {
    let size = read_i32_le(data, start).ok_or_else(|| invalid_reply("the message is not valid"))?;
    if size < 5 {
        return Err(invalid_reply("the message is not valid"));
    }
    let mut shapes = Shapes::new(data, size as usize);
    let est = (size as usize).saturating_add(decoded_overhead(data, start, false, 1, &mut shapes)?);
    if est > max {
        return Err(invalid_reply("a document is too complex"));
    }
    Ok(())
}

fn check_field_count(data: &[u8], start: usize, level: usize) -> Result<(), ConnectorError> {
    let size = read_i32_le(data, start).ok_or_else(|| invalid_reply("the message is not valid"))?;
    if size < 5 || start + size as usize > data.len() {
        return Err(invalid_reply("the message is not valid"));
    }
    let end = start + size as usize - 1;
    let mut at = start + 4;
    let mut count = 0usize;
    while at < end {
        if count == MAX_FIELDS {
            return Err(invalid_reply("it has too many fields"));
        }
        count += 1;
        let typ = data[at];
        let value = skip_text(data, at + 1, end)?;
        at = skip_value(data, typ, value, end)?;
        if typ == 3 || typ == 4 {
            if level < 2 {
                check_field_count(data, value, level + 1)?;
            } else if at - value > MAX_DOCUMENT {
                return Err(invalid_reply("a document is too large"));
            } else {
                check_decoded_size(data, value, MAX_DECODED_DOCUMENT)?;
            }
        }
    }
    Ok(())
}

/// Validates framing of an `OP_MSG` (or legacy `OP_REPLY`) frame and returns the raw
/// BSON document slice inside it.
pub fn check_framing(op_code: i32, msg: &[u8]) -> Result<&[u8], ConnectorError> {
    if msg.len() < HEADER_LEN {
        return Err(invalid_reply("the message is not valid"));
    }
    if op_code == OP_COMPRESSED {
        return Err(invalid_reply("it is compressed in a way that was not agreed on"));
    }
    let start = if op_code == OP_MSG {
        if msg.len() < 26 || msg[20] != 0 {
            return Err(invalid_reply("the message is not valid"));
        }
        21
    } else if op_code == 1 {
        // Legacy OP_REPLY
        if msg.len() < 41 {
            return Err(invalid_reply("the message is not valid"));
        }
        let num_returned = read_i32_le(msg, 32).unwrap_or(-1);
        if num_returned != 1 {
            return Err(invalid_reply("the message is not valid"));
        }
        36
    } else {
        return Err(invalid_reply("the message is not valid"));
    };
    let doc_len = read_i32_le(msg, start).ok_or_else(|| invalid_reply("the message is not valid"))?;
    if doc_len < 5 || start + (doc_len as usize) != msg.len() {
        return Err(invalid_reply("the message is not valid"));
    }
    let doc = &msg[start..];
    check_field_count(doc, 0, 0)?;
    Ok(doc)
}

/// Extracts `cursor.id` directly from raw BSON bytes without decoding the batch
/// documents (Job 20f: avoids double-decoding outside the memory lease).
pub fn extract_raw_cursor_id(doc: &[u8]) -> Option<i64> {
    let size = read_i32_le(doc, 0)? as usize;
    if size < 5 || size > doc.len() {
        return None;
    }
    let end = size - 1;
    let mut at = 4;
    let mut cursor_slice: Option<&[u8]> = None;
    while at < end {
        let typ = doc[at];
        let from = at + 1;
        let value = skip_text(doc, from, end).ok()?;
        at = skip_value(doc, typ, value, end).ok()?;
        if &doc[from..value - 1] == b"cursor" && typ == 3 {
            cursor_slice = Some(&doc[value..at]);
            break;
        }
    }
    let cbytes = cursor_slice?;
    let csize = read_i32_le(cbytes, 0)? as usize;
    if csize < 5 || csize > cbytes.len() {
        return None;
    }
    let cend = csize - 1;
    let mut cat = 4;
    while cat < cend {
        let typ = cbytes[cat];
        let from = cat + 1;
        let value = skip_text(cbytes, from, cend).ok()?;
        cat = skip_value(cbytes, typ, value, cend).ok()?;
        if &cbytes[from..value - 1] == b"id" {
            return match typ {
                18 => read_i64_le(cbytes, value),
                16 => read_i32_le(cbytes, value).map(|n| n as i64),
                1 => cbytes
                    .get(value..value + 8)
                    .map(|s| f64::from_le_bytes(s.try_into().unwrap()) as i64),
                _ => None,
            };
        }
    }
    None
}

/// Extracts raw byte slices of every document in `cursor.firstBatch` or `cursor.nextBatch`
/// without decoding them yet (so `collectDocuments` can account bytes/decodedBytes first).
pub fn extract_raw_batch_docs(doc: &[u8]) -> Result<Vec<&[u8]>, ConnectorError> {
    let size = read_i32_le(doc, 0).ok_or_else(|| invalid_reply("the message is not valid"))? as usize;
    let end = size - 1;
    let mut at = 4;
    let mut cursor_slice: Option<&[u8]> = None;
    while at < end {
        let typ = doc[at];
        let from = at + 1;
        let value = skip_text(doc, from, end)?;
        at = skip_value(doc, typ, value, end)?;
        if &doc[from..value - 1] == b"cursor" && typ == 3 {
            cursor_slice = Some(&doc[value..at]);
        }
    }
    let Some(cbytes) = cursor_slice else {
        return Ok(Vec::new());
    };
    let csize = read_i32_le(cbytes, 0).ok_or_else(|| invalid_reply("the message is not valid"))? as usize;
    let cend = csize - 1;
    let mut cat = 4;
    let mut batch_slice: Option<&[u8]> = None;
    while cat < cend {
        let typ = cbytes[cat];
        let from = cat + 1;
        let value = skip_text(cbytes, from, cend)?;
        cat = skip_value(cbytes, typ, value, cend)?;
        let name = &cbytes[from..value - 1];
        if (name == b"firstBatch" || name == b"nextBatch") && typ == 4 {
            batch_slice = Some(&cbytes[value..cat]);
        }
    }
    let Some(bbytes) = batch_slice else {
        return Ok(Vec::new());
    };
    let bsize = read_i32_le(bbytes, 0).ok_or_else(|| invalid_reply("the message is not valid"))? as usize;
    let bend = bsize - 1;
    let mut bat = 4;
    let mut out = Vec::new();
    while bat < bend {
        let typ = bbytes[bat];
        let value = skip_text(bbytes, bat + 1, bend)?;
        bat = skip_value(bbytes, typ, value, bend)?;
        if typ == 3 {
            out.push(&bbytes[value..bat]);
        }
    }
    Ok(out)
}

fn check_beside_documents(doc: &[u8], is_failure: bool, start: usize) -> Result<usize, ConnectorError> {
    let is_cursor = start != 0;
    let size = read_i32_le(doc, start).ok_or_else(|| invalid_reply("the message is not valid"))? as usize;
    let end = start + size - 1;
    let mut at = start + 4;
    let mut bytes = 0usize;
    let mut has_documents = false;
    while at < end {
        let typ = doc[at];
        let from = at + 1;
        let value = skip_text(doc, from, end)?;
        at = skip_value(doc, typ, value, end)?;
        let name = &doc[from..value - 1];
        if is_cursor {
            let expected = match name {
                b"id" => Some(18),
                b"ns" => Some(2),
                b"firstBatch" | b"nextBatch" => Some(4),
                b"atClusterTime" => Some(17),
                _ => None,
            };
            if let Some(exp) = expected {
                if typ != exp {
                    let ns = String::from_utf8_lossy(name);
                    return Err(invalid_reply(&format!("the field {ns} is not valid")));
                }
            }
            if name == b"firstBatch" || name == b"nextBatch" {
                if has_documents {
                    return Err(invalid_reply("the message is not valid"));
                }
                has_documents = true;
            } else {
                let is_obj_or_arr = typ == 3 || typ == 4;
                if is_obj_or_arr || !is_failure {
                    bytes = bytes.saturating_add(at - from);
                }
                if bytes > MAX_BESIDE_DOCUMENTS {
                    return Err(invalid_reply("it is too large"));
                }
                if is_obj_or_arr {
                    check_decoded_size(doc, value, MAX_DECODED_HANDSHAKE)?;
                }
            }
        } else {
            let expected = match name {
                b"cursor" | b"$clusterTime" => Some(3),
                b"operationTime" => Some(17),
                _ => None,
            };
            if let Some(exp) = expected {
                if typ != exp {
                    let ns = String::from_utf8_lossy(name);
                    return Err(invalid_reply(&format!("the field {ns} is not valid")));
                }
            }
            if name == b"cursor" {
                if has_documents {
                    return Err(invalid_reply("the message is not valid"));
                }
                has_documents = true;
                if typ == 3 {
                    bytes = bytes.saturating_add(check_beside_documents(doc, is_failure, value)?);
                }
            } else {
                let is_obj_or_arr = typ == 3 || typ == 4;
                if is_obj_or_arr || !is_failure {
                    bytes = bytes.saturating_add(at - from);
                }
                if bytes > MAX_BESIDE_DOCUMENTS {
                    return Err(invalid_reply("it is too large"));
                }
                if is_obj_or_arr {
                    check_decoded_size(doc, value, MAX_DECODED_HANDSHAKE)?;
                }
            }
        }
    }
    if bytes > MAX_BESIDE_DOCUMENTS {
        return Err(invalid_reply("it is too large"));
    }
    Ok(bytes)
}

fn is_valid_cluster_time(v: &BsonValue) -> bool {
    v.as_doc()
        .and_then(|d| doc_get(d, "clusterTime"))
        .is_some_and(|ct| matches!(ct, BsonValue::Timestamp { .. }))
}

fn is_valid_topology_version(v: &BsonValue) -> bool {
    let Some(d) = v.as_doc() else { return false };
    matches!(doc_get(d, "processId"), Some(BsonValue::ObjectId(_)))
        && doc_get(d, "counter").is_some_and(BsonValue::is_integer_value)
}

fn is_string_array(v: &BsonValue) -> bool {
    v.as_array()
        .is_some_and(|a| a.iter().all(|item| matches!(item, BsonValue::String(_))))
}

fn is_member_list(v: &BsonValue) -> bool {
    v.as_array().is_some_and(|a| {
        a.len() <= MAX_MEMBERS
            && a.iter()
                .all(|item| item.as_str().is_some_and(super::uri::is_member_address))
    })
}

fn check_scram(step: &[(String, BsonValue)]) -> Result<(), ConnectorError> {
    check_login_fields(step)?;
    if let Some(BsonValue::Binary(_, payload)) = doc_get(step, "payload") {
        let text = String::from_utf8_lossy(payload);
        for part in text.split(',') {
            if let Some(rest) = part.strip_prefix("i=") {
                let parsed = parse_js_int(rest);
                if parsed.is_none_or(|n| n > MAX_SCRAM_ITERATIONS) {
                    return Err(invalid_reply("the login iteration count is not valid"));
                }
            }
        }
    }
    Ok(())
}

/// Mimic JS `parseInt(s, 10)` returning `None` for NaN/negative.
fn parse_js_int(s: &str) -> Option<u64> {
    let s = s.trim_start();
    if s.starts_with('-') {
        return None;
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    let end = s.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    s[..end].parse::<u64>().ok()
}

fn check_field(doc: &[(String, BsonValue)], name: &str, pred: impl FnOnce(&BsonValue) -> bool) -> Result<(), ConnectorError> {
    if let Some(val) = doc_get(doc, name) {
        if !matches!(val, BsonValue::Null | BsonValue::Undefined) && !pred(val) {
            return Err(invalid_reply(&format!("the field {name} is not valid")));
        }
    }
    Ok(())
}

pub fn check_hello_fields(doc: &[(String, BsonValue)]) -> Result<(), ConnectorError> {
    check_field(doc, "hosts", is_member_list)?;
    check_field(doc, "passives", is_member_list)?;
    check_field(doc, "arbiters", is_member_list)?;
    for f in ["me", "primary", "setName", "msg"] {
        check_field(doc, f, |v| matches!(v, BsonValue::String(_)))?;
    }
    for f in ["setVersion", "minWireVersion", "maxWireVersion", "maxBsonObjectSize", "maxMessageSizeBytes", "maxWriteBatchSize", "logicalSessionTimeoutMinutes"] {
        check_field(doc, f, BsonValue::is_finite_number)?;
    }
    check_field(doc, "electionId", |v| matches!(v, BsonValue::ObjectId(_)))?;
    check_field(doc, "serviceId", |v| matches!(v, BsonValue::ObjectId(_)))?;
    check_field(doc, "connectionId", BsonValue::is_integer_value)?;
    check_field(doc, "tags", |v| v.as_doc().is_some_and(|d| d.iter().all(|(_, x)| matches!(x, BsonValue::String(_)))))?;
    check_field(doc, "lastWrite", |v| {
        v.as_doc().is_some_and(|d| match doc_get(d, "lastWriteDate") {
            None | Some(BsonValue::Null) | Some(BsonValue::Undefined) | Some(BsonValue::DateTime(_)) => true,
            _ => false,
        })
    })?;
    check_field(doc, "compression", is_string_array)?;
    check_field(doc, "saslSupportedMechs", is_string_array)?;
    check_field(doc, "speculativeAuthenticate", |v| v.as_doc().is_some())?;
    check_field(doc, "topologyVersion", is_valid_topology_version)?;
    check_field(doc, "$clusterTime", is_valid_cluster_time)?;
    check_field(doc, "operationTime", |v| matches!(v, BsonValue::Timestamp { .. }))?;
    if let Some(BsonValue::Document(sa)) = doc_get(doc, "speculativeAuthenticate") {
        check_scram(sa)?;
    }
    Ok(())
}

fn check_login_fields(doc: &[(String, BsonValue)]) -> Result<(), ConnectorError> {
    check_field(doc, "payload", |v| matches!(v, BsonValue::Binary(_, _)))?;
    check_field(doc, "conversationId", BsonValue::is_integer_value)?;
    check_field(doc, "done", |v| matches!(v, BsonValue::Bool(_)))?;
    check_field(doc, "operationTime", |v| matches!(v, BsonValue::Timestamp { .. }))?;
    Ok(())
}

fn check_write_fields(doc: &[(String, BsonValue)]) -> Result<(), ConnectorError> {
    check_field(doc, "n", BsonValue::is_finite_number)?;
    check_field(doc, "nModified", BsonValue::is_finite_number)?;
    check_field(doc, "upserted", |v| v.as_array().is_some_and(|a| a.iter().all(|x| x.as_doc().is_some())))?;
    check_field(doc, "code", BsonValue::is_finite_number)?;
    check_field(doc, "writeErrors", |v| v.as_array().is_some_and(|a| a.iter().all(|x| x.as_doc().is_some())))?;
    check_field(doc, "operationTime", |v| matches!(v, BsonValue::Timestamp { .. }))?;
    Ok(())
}

fn check_error_fields(doc: &[(String, BsonValue)]) -> Result<(), ConnectorError> {
    static RESERVED: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let reserved = RESERVED.get_or_init(|| {
        [
            "name", "stack", "cause", "errorLabelSet", "addErrorLabel", "hasErrorLabel",
            "errmsg", "code", "codeName", "errorResponse", "errorLabels",
        ]
        .into_iter()
        .collect()
    });
    check_field(doc, "code", BsonValue::is_finite_number)?;
    for f in ["codeName", "errmsg", "message", "$err"] {
        check_field(doc, f, |v| matches!(v, BsonValue::String(_)))?;
    }
    check_field(doc, "errorLabels", is_string_array)?;
    check_field(doc, "topologyVersion", is_valid_topology_version)?;
    check_field(doc, "$clusterTime", is_valid_cluster_time)?;
    check_field(doc, "operationTime", |v| matches!(v, BsonValue::Timestamp { .. }))?;
    check_field(doc, "connectionGeneration", BsonValue::is_finite_number)?;
    check_field(doc, "beforeHandshake", |v| matches!(v, BsonValue::Bool(_)))?;
    check_field(doc, "baseBackoffMS", |v| v.is_finite_number() || v.is_integer_value())?;
    check_field(doc, "retryAfterMS", |v| v.is_finite_number() || v.is_integer_value())?;
    check_field(doc, "writeErrors", |v| v.as_array().is_some())?;
    check_field(doc, "writeConcernError", |v| v.as_doc().is_some())?;
    for (k, _) in doc {
        if reserved.contains(k.as_str())
            && !matches!(k.as_str(), "errorLabels" | "errmsg" | "message" | "errorResponse" | "code" | "codeName")
        {
            return Err(invalid_reply("an error has a field that is not valid"));
        }
    }
    Ok(())
}

/// Top-level reply check matching `_replyGuard.ts::checkReply`.
/// Returns `Ok(Some(doc))` for non-query replies or failures; returns `Ok(None)` for
/// successful query replies (caller extracts raw batch docs and accounts/decodes lazily).
pub fn check_reply(
    command_name: &str,
    raw_doc: &[u8],
) -> Result<Option<Vec<(String, BsonValue)>>, ConnectorError> {
    let is_query = matches!(command_name, "find" | "getMore" | "aggregate");
    let is_hello = matches!(command_name, "hello" | "ismaster");
    let is_login = matches!(command_name, "saslStart" | "saslContinue");

    // Peek `ok` and `writeConcernError` quickly before full decode.
    let mut is_failure = false;
    let size = read_i32_le(raw_doc, 0).ok_or_else(|| invalid_reply("the message is not valid"))? as usize;
    let end = size - 1;
    let mut at = 4;
    let mut has_cluster_time = false;
    while at < end {
        let typ = raw_doc[at];
        let from = at + 1;
        let value = skip_text(raw_doc, from, end)?;
        at = skip_value(raw_doc, typ, value, end)?;
        let name = &raw_doc[from..value - 1];
        if name == b"writeConcernError" {
            is_failure = true;
        } else if name == b"ok" {
            let ok_zero = match typ {
                1 => raw_doc.get(value..value + 8).is_some_and(|s| f64::from_le_bytes(s.try_into().unwrap()) == 0.0),
                16 => read_i32_le(raw_doc, value) == Some(0),
                18 => read_i64_le(raw_doc, value) == Some(0),
                _ => false,
            };
            if ok_zero {
                is_failure = true;
            }
        } else if name == b"$clusterTime" {
            has_cluster_time = true;
        }
    }

    if is_query {
        check_beside_documents(raw_doc, is_failure, 0)?;
    }
    if !is_query || is_failure {
        if raw_doc.len() > MAX_OTHER_REPLY {
            return Err(invalid_reply("it is too large"));
        }
        let max_dec = if is_hello || is_login { MAX_DECODED_HANDSHAKE } else { MAX_DECODED_DOCUMENT };
        check_decoded_size(raw_doc, 0, max_dec)?;
    }

    if is_query && !is_failure {
        if has_cluster_time {
            // Check only $clusterTime validity without decoding the whole batch.
            let mut at = 4;
            while at < end {
                let typ = raw_doc[at];
                let from = at + 1;
                let value = skip_text(raw_doc, from, end)?;
                at = skip_value(raw_doc, typ, value, end)?;
                if &raw_doc[from..value - 1] == b"$clusterTime" {
                    let (ct_doc, _) = decode_document_at(raw_doc, value, 1)?;
                    if !is_valid_cluster_time(&BsonValue::Document(ct_doc)) {
                        return Err(invalid_reply("the field $clusterTime is not valid"));
                    }
                }
            }
        }
        return Ok(None);
    }

    let doc = decode_document(raw_doc)?;
    if has_cluster_time && doc_get(&doc, "$clusterTime").is_some_and(|v| !is_valid_cluster_time(v)) {
        return Err(invalid_reply("the field $clusterTime is not valid"));
    }
    if is_hello {
        check_hello_fields(&doc)?;
    }
    if is_login {
        check_scram(&doc)?;
    }
    if !is_hello && !is_login && !is_failure {
        check_write_fields(&doc)?;
    }
    if is_failure || doc_get(&doc, "code").is_some_and(|v| !matches!(v, BsonValue::Null | BsonValue::Undefined)) {
        check_error_fields(&doc)?;
    }
    if let Some(BsonValue::Document(wce)) = doc_get(&doc, "writeConcernError") {
        check_error_fields(wce)?;
    }
    if let Some(BsonValue::Array(wes)) = doc_get(&doc, "writeErrors") {
        for we in wes {
            if let BsonValue::Document(d) = we {
                check_error_fields(d)?;
            }
        }
    }
    Ok(Some(doc))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nest_bson(depth: usize, leaf: BsonValue) -> BsonValue {
        let mut cur = leaf;
        for _ in 0..depth {
            cur = BsonValue::Document(vec![("a".to_string(), cur)]);
        }
        cur
    }

    #[test]
    fn bson_to_node_json_handles_100_levels_and_errors_over_max_levels() {
        let d100 = nest_bson(100, BsonValue::String("DEEPVALUE".to_string()));
        let j100 = bson_to_node_json(&d100).unwrap();
        let s100 = serde_json::to_string(&j100).unwrap();
        assert!(s100.contains("DEEPVALUE"));
        assert!(!s100.contains("null"));

        let d_over = nest_bson(MAX_LEVELS + 1, BsonValue::String("DEEPVALUE".to_string()));
        assert!(bson_to_node_json(&d_over).is_err());
    }
}
