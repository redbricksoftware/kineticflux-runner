//! Weaviate connector (G13, 4 steps).
//! Port of `runner/src/connectors/weaviate/*` (REST + gRPC-Web protobuf + GraphQL fallback).

use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g12::common::found_id_any;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, list_in, path_seg, req_str_input, unreadable_answer,
    written_id,
};
use crate::connectors::groups::g6a::common::{fetch_url, js_as_record};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough_dynamic};
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "weaviate";
const NAME: &str = "Weaviate";
const TIMEOUT_MS: u64 = 30_000;
const MAX_LIMIT: i64 = 2_147_483_647;
const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
const MAX_FIELDS: usize = 2_000_000;
const MAX_DEPTH: usize = 100;
const SINGLE_VECTOR: u64 = 1;
const GRPC_UNIMPLEMENTED: i64 = 12;

const NO_SEARCH_API: &str = "This server offers neither of the two APIs for searches, gRPC-Web and GraphQL. Check the address of the connection. Weaviate has gRPC-Web from version 1.38.3 on, unless it is switched off there (grpc_web_enabled).";
const NUMBER_TOO_LARGE: &str = "An integer in the results is too large to be read exactly (beyond 9007199254740991). Leave its property out of Properties.";

const SCALAR_DATA_TYPES: &[&str] = &[
    "text", "text[]", "string", "string[]", "int", "int[]", "number", "number[]", "boolean",
    "boolean[]", "date", "date[]", "uuid", "uuid[]",
];

fn normalize_base(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        raw.to_string()
    } else {
        trimmed.to_string()
    }
}

fn redact_weaviate_key(s: &str) -> String {
    static RE_TOK: OnceLock<Regex> = OnceLock::new();
    static RE_HDR: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_TOK
        .get_or_init(|| Regex::new(r"[A-Za-z0-9_-]{32,}").unwrap())
        .replace_all(s, "[redacted-weaviate-key]");
    RE_HDR
        .get_or_init(|| Regex::new(r"(?i)Authorization:\s*Bearer\s+[^\s,]+").unwrap())
        .replace_all(&s1, "Authorization: Bearer [redacted]")
        .into_owned()
}

fn assert_graphql_identifier(value: &str, label: &str) -> Result<String, ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if RE
        .get_or_init(|| Regex::new(r"^[A-Za-z][0-9A-Za-z_]*$").unwrap())
        .is_match(value)
    {
        Ok(value.to_string())
    } else {
        Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "Invalid {label}: expected a GraphQL-safe identifier (letters, digits, underscore, starting with a letter), got: {}",
                serde_json::to_string(value).unwrap_or_default()
            ),
        ))
    }
}

fn weaviate_api_error(
    status: u16,
    text: &str,
    retry_after: Option<&str>,
    now_ms: i64,
) -> ConnectorError {
    let data: Value = if text.is_empty() {
        json!({})
    } else {
        serde_json::from_str(text).unwrap_or_else(|_| json!({ "message": text }))
    };
    let raw_msg = prop(&data, "error")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|e| prop(e, "message"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            prop(&data, "message")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_string)
        .unwrap_or_else(|| format!("Weaviate API error: HTTP {status}"));
    let msg = redact_weaviate_key(&raw_msg);
    let ve = serde_json::to_string(&data)
        .ok()
        .map(|s| redact_weaviate_key(&s));
    let (code, retryable, ra) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false, None),
        429 => (
            "CONNECTOR_RATE_LIMITED",
            true,
            parse_retry_after_ms_at(retry_after, now_ms),
        ),
        404 | 422 => ("CONNECTOR_API_ERROR", false, None),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", true, None),
        _ => ("CONNECTOR_API_ERROR", false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, msg);
    err.status = Some(status);
    err.retryable = retryable;
    err.retry_after_ms = ra;
    err.vendor_error = ve;
    err
}

fn insert_repeat_safety(inputs: &Value) -> RepeatSafety {
    if inputs
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        RepeatSafety::Idempotent
    } else {
        RepeatSafety::Unsafe
    }
}

async fn wv_fetch(
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    api_key: &str,
    path: &str,
    method: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<(u16, Value), ConnectorError> {
    let url = format!("{base_url}{path}");
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", api_key)];
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &[],
        body,
        None,
        TIMEOUT_MS,
        writes,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let ra = reply.headers.get("retry-after").map(String::as_str);
        let text = if reply.text.is_empty() {
            format!("HTTP {}", reply.status)
        } else {
            reply.text.clone()
        };
        return Err(weaviate_api_error(reply.status, &text, ra, ctx.now_ms()));
    }
    if reply.status == 204 {
        return Ok((204, json!({})));
    }
    let parsed: Value = serde_json::from_str(&reply.text).map_err(|_| {
        unreadable_answer(VENDOR, NAME, writes, reply.text.trim().is_empty())
    })?;
    Ok((reply.status, parsed))
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency protobuf encoder/decoder for Weaviate Search
// ---------------------------------------------------------------------------

fn pb_varint(buf: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        buf.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}

fn pb_tag(buf: &mut Vec<u8>, field: u64, wire: u64) {
    pb_varint(buf, (field << 3) | wire);
}

fn pb_bytes(buf: &mut Vec<u8>, field: u64, data: &[u8]) {
    pb_tag(buf, field, 2);
    pb_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn pb_string(buf: &mut Vec<u8>, field: u64, s: &str) {
    pb_bytes(buf, field, s.as_bytes());
}

fn pb_bool(buf: &mut Vec<u8>, field: u64, v: bool) {
    if v {
        pb_tag(buf, field, 0);
        pb_varint(buf, 1);
    }
}

fn pb_u32(buf: &mut Vec<u8>, field: u64, v: u32) {
    if v != 0 {
        pb_tag(buf, field, 0);
        pb_varint(buf, v as u64);
    }
}

fn pb_f32(buf: &mut Vec<u8>, field: u64, v: f32) {
    if v != 0.0 {
        pb_tag(buf, field, 5);
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

fn pb_f64(buf: &mut Vec<u8>, field: u64, v: f64) {
    pb_tag(buf, field, 1);
    buf.extend_from_slice(&v.to_le_bytes());
}

fn pb_encode_vectors_entry(vector: &[f64]) -> Vec<u8> {
    let mut vb = Vec::with_capacity(vector.len() * 4);
    for &x in vector {
        vb.extend_from_slice(&(x as f32).to_le_bytes());
    }
    let mut out = Vec::new();
    pb_bytes(&mut out, 3, &vb);
    pb_tag(&mut out, 4, 0);
    pb_varint(&mut out, SINGLE_VECTOR);
    out
}

struct GrpcSearchParams<'a> {
    class_name: &'a str,
    properties: &'a [String],
    mode: &'a str,
    vector: Option<&'a [f64]>,
    query: Option<&'a str>,
    alpha: f64,
    certainty: Option<f64>,
    distance: Option<f64>,
    limit: i64,
}

fn encode_search_request(p: &GrpcSearchParams<'_>) -> Vec<u8> {
    let mut req = Vec::new();
    // field 1: collection
    if !p.class_name.is_empty() {
        pb_string(&mut req, 1, p.class_name);
    }
    // field 20: properties { nonRefProperties: [...] }
    let mut props = Vec::new();
    for name in p.properties {
        pb_string(&mut props, 1, name);
    }
    pb_bytes(&mut req, 20, &props);
    // field 21: metadata
    let mut meta = Vec::new();
    pb_bool(&mut meta, 1, true); // uuid
    pb_bool(&mut meta, 5, p.mode == "nearVector"); // distance
    pb_bool(&mut meta, 6, p.certainty.is_some()); // certainty
    pb_bool(&mut meta, 7, p.mode == "hybrid"); // score
    pb_bytes(&mut req, 21, &meta);
    // field 30: limit
    pb_u32(&mut req, 30, p.limit as u32);
    // search clause
    if p.mode == "nearVector" {
        let mut nv = Vec::new();
        // ts-proto writes empty packed vector field 1 (`0a 00`)
        pb_bytes(&mut nv, 1, &[]);
        if let Some(c) = p.certainty {
            pb_f64(&mut nv, 2, c);
        }
        if let Some(d) = p.distance {
            pb_f64(&mut nv, 3, d);
        }
        if let Some(vec_vals) = p.vector.filter(|v| !v.is_empty()) {
            let entry = pb_encode_vectors_entry(vec_vals);
            pb_bytes(&mut nv, 9, &entry);
        }
        pb_bytes(&mut req, 43, &nv);
    } else {
        let mut hy = Vec::new();
        if let Some(q) = p.query.filter(|s| !s.is_empty()) {
            pb_string(&mut hy, 1, q);
        }
        // ts-proto writes empty packed vector field 3 (`1a 00`)
        pb_bytes(&mut hy, 3, &[]);
        pb_f32(&mut hy, 4, p.alpha as f32);
        if let Some(vec_vals) = p.vector.filter(|v| !v.is_empty()) {
            let entry = pb_encode_vectors_entry(vec_vals);
            pb_bytes(&mut hy, 21, &entry);
        }
        pb_bytes(&mut req, 41, &hy);
    }
    // fields 100, 101, 102: uses123Api, uses125Api, uses127Api
    pb_bool(&mut req, 100, true);
    pb_bool(&mut req, 101, true);
    pb_bool(&mut req, 102, true);
    // wrap in 5-byte gRPC-Web frame [0x00, len_be32, req...]
    let mut framed = Vec::with_capacity(5 + req.len());
    framed.push(0x00);
    framed.extend_from_slice(&(req.len() as u32).to_be_bytes());
    framed.extend_from_slice(&req);
    framed
}

enum PbErr {
    NotReadable,
    TooManyFields,
    SafeIntOverflow,
}

fn read_varint(bytes: &[u8], at: &mut usize) -> Result<u64, PbErr> {
    let mut val: u64 = 0;
    for shift in (0..70).step_by(7) {
        let Some(&b) = bytes.get(*at) else {
            return Err(PbErr::NotReadable);
        };
        *at += 1;
        val = val.wrapping_add(((b & 0x7f) as u64).wrapping_shl(shift as u32));
        if b < 0x80 {
            return Ok(val);
        }
    }
    Err(PbErr::NotReadable)
}

fn read_ldelim<'a>(bytes: &'a [u8], at: &mut usize, end: usize) -> Result<&'a [u8], PbErr> {
    let len = read_varint(bytes, at)? as usize;
    let to = at.checked_add(len).ok_or(PbErr::NotReadable)?;
    if to > end {
        return Err(PbErr::NotReadable);
    }
    let slice = &bytes[*at..to];
    *at = to;
    Ok(slice)
}

fn short_float(value: f32) -> Value {
    if !value.is_finite() {
        return Value::Null;
    }
    let d = value as f64;
    for digits in 1..=9 {
        let formatted = format!("{d:.prec$}", prec = digits);
        if let Ok(parsed) = formatted.parse::<f64>()
            && (parsed as f32) == value
        {
            return crate::connectors::groups::g6a::common::f64_to_json(parsed);
        }
    }
    // Fallback using exponential precision matching JS `Number(value.toPrecision(digits))`
    for digits in 1..=9 {
        let s = format!("{d:.prec$e}", prec = digits - 1);
        if let Ok(parsed) = s.parse::<f64>()
            && (parsed as f32) == value
        {
            return crate::connectors::groups::g6a::common::f64_to_json(parsed);
        }
    }
    crate::connectors::groups::g6a::common::f64_to_json(d)
}

fn exact_int(v: i64) -> Value {
    if (-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&v) {
        json!(v)
    } else {
        Value::Null
    }
}

fn assert_readable_walk(
    bytes: &[u8],
    at: &mut usize,
    end: usize,
    kind: u8,
    depth: usize,
    count: &mut usize,
) -> Result<(), PbErr> {
    // kind: 0=Reply, 1=SearchResult, 2=PropertiesResult, 3=Properties, 4=FieldEntry,
    //       5=Value, 6=ListValue, 7=ObjectValues, 8=Leaf
    if depth > MAX_DEPTH {
        return Err(PbErr::NotReadable);
    }
    while *at < end {
        *count += 1;
        if *count > MAX_FIELDS {
            return Err(PbErr::TooManyFields);
        }
        let tag = read_varint(bytes, at)?;
        let field = tag >> 3;
        let wire = tag & 7;
        let child_kind: Option<u8> = match (kind, field) {
            (0, 2) => Some(1),
            (0, 4..=6) => return Err(PbErr::NotReadable),
            (1, 1) => Some(2),
            (1, 3) => return Err(PbErr::NotReadable),
            (2, 2) => return Err(PbErr::NotReadable),
            (2, 11) => Some(3),
            (3, 1) => Some(4),
            (4, 2) => Some(5),
            (5, 4) => Some(3),
            (5, 5) => Some(6),
            (6, 4) => Some(7),
            (7, 1) => Some(3),
            _ => Some(8),
        };
        match wire {
            0 => {
                let _ = read_varint(bytes, at)?;
            }
            1 => {
                *at = at.checked_add(8).ok_or(PbErr::NotReadable)?;
                if *at > end {
                    return Err(PbErr::NotReadable);
                }
            }
            2 => {
                let len = read_varint(bytes, at)? as usize;
                let to = at.checked_add(len).ok_or(PbErr::NotReadable)?;
                if to > end {
                    return Err(PbErr::NotReadable);
                }
                if let Some(ck) = child_kind
                    && ck != 8
                {
                    assert_readable_walk(bytes, at, to, ck, depth + 1, count)?;
                }
                *at = to;
            }
            5 => {
                *at = at.checked_add(4).ok_or(PbErr::NotReadable)?;
                if *at > end {
                    return Err(PbErr::NotReadable);
                }
            }
            _ => return Err(PbErr::NotReadable),
        }
    }
    if *at != end {
        return Err(PbErr::NotReadable);
    }
    Ok(())
}

fn skip_field(bytes: &[u8], at: &mut usize, end: usize, wire: u64) -> Result<(), PbErr> {
    match wire {
        0 => {
            let _ = read_varint(bytes, at)?;
        }
        1 => {
            *at = at.checked_add(8).ok_or(PbErr::NotReadable)?;
            if *at > end {
                return Err(PbErr::NotReadable);
            }
        }
        2 => {
            let _ = read_ldelim(bytes, at, end)?;
        }
        5 => {
            *at = at.checked_add(4).ok_or(PbErr::NotReadable)?;
            if *at > end {
                return Err(PbErr::NotReadable);
            }
        }
        _ => return Err(PbErr::NotReadable),
    }
    Ok(())
}

fn read_f32(bytes: &[u8], at: &mut usize, end: usize) -> Result<f32, PbErr> {
    if *at + 4 > end {
        return Err(PbErr::NotReadable);
    }
    let arr: [u8; 4] = bytes[*at..*at + 4].try_into().unwrap();
    *at += 4;
    Ok(f32::from_le_bytes(arr))
}

fn read_f64(bytes: &[u8], at: &mut usize, end: usize) -> Result<f64, PbErr> {
    if *at + 8 > end {
        return Err(PbErr::NotReadable);
    }
    let arr: [u8; 8] = bytes[*at..*at + 8].try_into().unwrap();
    *at += 8;
    Ok(f64::from_le_bytes(arr))
}

fn decode_str_values(bytes: &[u8]) -> Result<Vec<Value>, PbErr> {
    let mut at = 0;
    let end = bytes.len();
    let mut out = Vec::new();
    while at < end {
        let tag = read_varint(bytes, &mut at)?;
        if (tag >> 3) == 1 && (tag & 7) == 2 {
            let s = read_ldelim(bytes, &mut at, end)?;
            out.push(Value::String(String::from_utf8_lossy(s).into_owned()));
        } else {
            skip_field(bytes, &mut at, end, tag & 7)?;
        }
    }
    Ok(out)
}

fn decode_bool_values(bytes: &[u8]) -> Result<Vec<Value>, PbErr> {
    let mut at = 0;
    let end = bytes.len();
    let mut out = Vec::new();
    while at < end {
        let tag = read_varint(bytes, &mut at)?;
        if (tag >> 3) == 1 && (tag & 7) == 0 {
            out.push(Value::Bool(read_varint(bytes, &mut at)? != 0));
        } else if (tag >> 3) == 1 && (tag & 7) == 2 {
            let packed = read_ldelim(bytes, &mut at, end)?;
            let mut pat = 0;
            while pat < packed.len() {
                out.push(Value::Bool(read_varint(packed, &mut pat)? != 0));
            }
        } else {
            skip_field(bytes, &mut at, end, tag & 7)?;
        }
    }
    Ok(out)
}

fn decode_list_value(bytes: &[u8]) -> Result<Value, PbErr> {
    let mut at = 0;
    let end = bytes.len();
    let mut out: Option<Vec<Value>> = None;
    while at < end {
        let tag = read_varint(bytes, &mut at)?;
        let field = tag >> 3;
        let wire = tag & 7;
        if wire != 2 {
            skip_field(bytes, &mut at, end, wire)?;
            continue;
        }
        let sub = read_ldelim(bytes, &mut at, end)?;
        match field {
            2 => {
                // NumberValues: field 1 = bytes (f64 LE packed)
                let mut sat = 0;
                let mut vals = Vec::new();
                while sat < sub.len() {
                    let st = read_varint(sub, &mut sat)?;
                    if (st >> 3) == 1 && (st & 7) == 2 {
                        let raw = read_ldelim(sub, &mut sat, sub.len())?;
                        for &chunk in raw.as_chunks::<8>().0 {
                            let f = f64::from_le_bytes(chunk);
                            vals.push(crate::connectors::groups::g6a::common::f64_to_json(f));
                        }
                    } else {
                        skip_field(sub, &mut sat, sub.len(), st & 7)?;
                    }
                }
                out = Some(vals);
            }
            3 => {
                out = Some(decode_bool_values(sub)?);
            }
            4 => {
                let mut sat = 0;
                let mut vals = Vec::new();
                while sat < sub.len() {
                    let st = read_varint(sub, &mut sat)?;
                    if (st >> 3) == 1 && (st & 7) == 2 {
                        let raw = read_ldelim(sub, &mut sat, sub.len())?;
                        vals.push(Value::Object(decode_properties(raw)?));
                    } else {
                        skip_field(sub, &mut sat, sub.len(), st & 7)?;
                    }
                }
                out = Some(vals);
            }
            5 | 6 | 8 => {
                out = Some(decode_str_values(sub)?);
            }
            7 => {
                // IntValues: field 1 = bytes (i64 LE packed)
                let mut sat = 0;
                let mut vals = Vec::new();
                while sat < sub.len() {
                    let st = read_varint(sub, &mut sat)?;
                    if (st >> 3) == 1 && (st & 7) == 2 {
                        let raw = read_ldelim(sub, &mut sat, sub.len())?;
                        for &chunk in raw.as_chunks::<8>().0 {
                            let v = i64::from_le_bytes(chunk);
                            vals.push(exact_int(v));
                        }
                    } else {
                        skip_field(sub, &mut sat, sub.len(), st & 7)?;
                    }
                }
                out = Some(vals);
            }
            _ => {}
        }
    }
    Ok(Value::Array(out.unwrap_or_default()))
}

fn decode_value(bytes: &[u8]) -> Result<Value, PbErr> {
    let mut at = 0;
    let end = bytes.len();
    let mut val = Value::Null;
    while at < end {
        let tag = read_varint(bytes, &mut at)?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 1) => {
                let f = read_f64(bytes, &mut at, end)?;
                val = crate::connectors::groups::g6a::common::f64_to_json(f);
            }
            (3, 0) => {
                val = Value::Bool(read_varint(bytes, &mut at)? != 0);
            }
            (4, 2) => {
                let sub = read_ldelim(bytes, &mut at, end)?;
                val = Value::Object(decode_properties(sub)?);
            }
            (5, 2) => {
                let sub = read_ldelim(bytes, &mut at, end)?;
                val = decode_list_value(sub)?;
            }
            (6 | 7 | 10 | 13, 2) => {
                let sub = read_ldelim(bytes, &mut at, end)?;
                val = Value::String(String::from_utf8_lossy(sub).into_owned());
            }
            (8, 0) => {
                let raw = read_varint(bytes, &mut at)? as i64;
                if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&raw) {
                    return Err(PbErr::SafeIntOverflow);
                }
                val = json!(raw);
            }
            (9, 2) => {
                let sub = read_ldelim(bytes, &mut at, end)?;
                let (mut sat, mut lon, mut lat) = (0, 0.0f32, 0.0f32);
                while sat < sub.len() {
                    let st = read_varint(sub, &mut sat)?;
                    match (st >> 3, st & 7) {
                        (1, 5) => lon = read_f32(sub, &mut sat, sub.len())?,
                        (2, 5) => lat = read_f32(sub, &mut sat, sub.len())?,
                        (_, w) => skip_field(sub, &mut sat, sub.len(), w)?,
                    }
                }
                val = json!({
                    "longitude": crate::connectors::groups::g6a::common::f64_to_json(lon as f64),
                    "latitude": crate::connectors::groups::g6a::common::f64_to_json(lat as f64),
                });
            }
            (11, 2) => {
                let sub = read_ldelim(bytes, &mut at, end)?;
                let mut sat = 0;
                let mut obj = Map::new();
                while sat < sub.len() {
                    let st = read_varint(sub, &mut sat)?;
                    match (st >> 3, st & 7) {
                        (1, 0) => {
                            let cc = read_varint(sub, &mut sat)? as i64;
                            if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&cc) {
                                return Err(PbErr::SafeIntOverflow);
                            }
                            obj.insert("countryCode".into(), json!(cc));
                        }
                        (2, 2) => {
                            let s = read_ldelim(sub, &mut sat, sub.len())?;
                            obj.insert(
                                "defaultCountry".into(),
                                Value::String(String::from_utf8_lossy(s).into_owned()),
                            );
                        }
                        (3, 2) => {
                            let s = read_ldelim(sub, &mut sat, sub.len())?;
                            obj.insert(
                                "input".into(),
                                Value::String(String::from_utf8_lossy(s).into_owned()),
                            );
                        }
                        (4, 2) => {
                            let s = read_ldelim(sub, &mut sat, sub.len())?;
                            obj.insert(
                                "internationalFormatted".into(),
                                Value::String(String::from_utf8_lossy(s).into_owned()),
                            );
                        }
                        (5, 0) => {
                            let nat = read_varint(sub, &mut sat)? as i64;
                            if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&nat) {
                                return Err(PbErr::SafeIntOverflow);
                            }
                            obj.insert("national".into(), json!(nat));
                        }
                        (6, 2) => {
                            let s = read_ldelim(sub, &mut sat, sub.len())?;
                            obj.insert(
                                "nationalFormatted".into(),
                                Value::String(String::from_utf8_lossy(s).into_owned()),
                            );
                        }
                        (7, 0) => {
                            obj.insert("valid".into(), Value::Bool(read_varint(sub, &mut sat)? != 0));
                        }
                        (_, w) => skip_field(sub, &mut sat, sub.len(), w)?,
                    }
                }
                val = Value::Object(obj);
            }
            (12, 0) => {
                let _ = read_varint(bytes, &mut at)?;
                val = Value::Null;
            }
            (_, w) => skip_field(bytes, &mut at, end, w)?,
        }
    }
    Ok(val)
}

fn decode_properties(bytes: &[u8]) -> Result<Map<String, Value>, PbErr> {
    let mut at = 0;
    let end = bytes.len();
    let mut out = Map::new();
    while at < end {
        let tag = read_varint(bytes, &mut at)?;
        if (tag >> 3) == 1 && (tag & 7) == 2 {
            let entry = read_ldelim(bytes, &mut at, end)?;
            let mut eat = 0;
            let mut k = String::new();
            let mut v = Value::Null;
            while eat < entry.len() {
                let et = read_varint(entry, &mut eat)?;
                match (et >> 3, et & 7) {
                    (1, 2) => {
                        let s = read_ldelim(entry, &mut eat, entry.len())?;
                        k = String::from_utf8_lossy(s).into_owned();
                    }
                    (2, 2) => {
                        let vb = read_ldelim(entry, &mut eat, entry.len())?;
                        v = decode_value(vb)?;
                    }
                    (_, w) => skip_field(entry, &mut eat, entry.len(), w)?,
                }
            }
            out.insert(k, v);
        } else {
            skip_field(bytes, &mut at, end, tag & 7)?;
        }
    }
    Ok(out)
}

struct DecodedMeta {
    id: String,
    distance: f32,
    distance_present: bool,
    certainty: f32,
    certainty_present: bool,
    score: f32,
    score_present: bool,
}

fn decode_metadata(bytes: &[u8]) -> Result<DecodedMeta, PbErr> {
    let mut at = 0;
    let end = bytes.len();
    let mut m = DecodedMeta {
        id: String::new(),
        distance: 0.0,
        distance_present: false,
        certainty: 0.0,
        certainty_present: false,
        score: 0.0,
        score_present: false,
    };
    while at < end {
        let tag = read_varint(bytes, &mut at)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => {
                let s = read_ldelim(bytes, &mut at, end)?;
                m.id = String::from_utf8_lossy(s).into_owned();
            }
            (7, 5) => m.distance = read_f32(bytes, &mut at, end)?,
            (8, 0) => m.distance_present = read_varint(bytes, &mut at)? != 0,
            (9, 5) => m.certainty = read_f32(bytes, &mut at, end)?,
            (10, 0) => m.certainty_present = read_varint(bytes, &mut at)? != 0,
            (11, 5) => m.score = read_f32(bytes, &mut at, end)?,
            (12, 0) => m.score_present = read_varint(bytes, &mut at)? != 0,
            (_, w) => skip_field(bytes, &mut at, end, w)?,
        }
    }
    Ok(m)
}

fn decode_search_reply(bytes: &[u8], prop_names: &[String]) -> Result<Vec<Value>, PbErr> {
    let mut at = 0;
    let mut count = 0;
    assert_readable_walk(bytes, &mut at, bytes.len(), 0, 0, &mut count)?;
    at = 0;
    let end = bytes.len();
    let mut results = Vec::new();
    while at < end {
        let tag = read_varint(bytes, &mut at)?;
        if (tag >> 3) == 2 && (tag & 7) == 2 {
            let sr = read_ldelim(bytes, &mut at, end)?;
            let mut sat = 0;
            let mut fields = Map::new();
            let mut meta: Option<DecodedMeta> = None;
            while sat < sr.len() {
                let st = read_varint(sr, &mut sat)?;
                match (st >> 3, st & 7) {
                    (1, 2) => {
                        let pr = read_ldelim(sr, &mut sat, sr.len())?;
                        let mut pat = 0;
                        while pat < pr.len() {
                            let pt = read_varint(pr, &mut pat)?;
                            if (pt >> 3) == 11 && (pt & 7) == 2 {
                                let pmap = read_ldelim(pr, &mut pat, pr.len())?;
                                fields = decode_properties(pmap)?;
                            } else {
                                skip_field(pr, &mut pat, pr.len(), pt & 7)?;
                            }
                        }
                    }
                    (2, 2) => {
                        let mb = read_ldelim(sr, &mut sat, sr.len())?;
                        meta = Some(decode_metadata(mb)?);
                    }
                    (_, w) => skip_field(sr, &mut sat, sr.len(), w)?,
                }
            }
            let mut given = Map::new();
            for name in prop_names {
                let mut chars = name.chars();
                let lower = match chars.next() {
                    Some(c) => format!("{}{}", c.to_lowercase(), chars.as_str()),
                    None => String::new(),
                };
                if let Some(v) = fields.get(name).or_else(|| fields.get(&lower)) {
                    given.insert(name.clone(), v.clone());
                }
            }
            let mut obj = Map::new();
            let (id, dist, cert, score) = match meta {
                Some(m) => (
                    m.id,
                    (m.distance_present && m.distance.is_finite()).then_some(m.distance),
                    (m.certainty_present && m.certainty.is_finite()).then_some(m.certainty),
                    (m.score_present && m.score.is_finite()).then_some(m.score),
                ),
                None => (String::new(), None, None, None),
            };
            obj.insert("id".into(), Value::String(id));
            if let Some(d) = dist {
                obj.insert("distance".into(), short_float(d));
            }
            if let Some(c) = cert {
                obj.insert("certainty".into(), short_float(c));
            }
            if let Some(s) = score {
                obj.insert("score".into(), short_float(s));
            }
            obj.insert("properties".into(), Value::Object(given));
            results.push(Value::Object(obj));
        } else {
            skip_field(bytes, &mut at, end, tag & 7)?;
        }
    }
    Ok(results)
}

fn grpc_http_status(code: i64) -> u16 {
    match code {
        4 => 503,
        5 => 404,
        7 => 403,
        8 => 429,
        14 => 503,
        16 => 401,
        _ => 422,
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((h << 4) | l) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

enum GrpcOutcome {
    Results(Vec<Value>),
    NeedGraphQL(&'static str),
    Err(ConnectorError),
}

async fn search_over_grpc_web(
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    api_key: &str,
    params: &GrpcSearchParams<'_>,
) -> GrpcOutcome {
    let url = format!("{base_url}/v1/grpc-web/weaviate.v1.Weaviate/Search");
    let framed = encode_search_request(params);
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", api_key)];
    let mut headers = std::collections::HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/grpc-web+proto".to_string(),
    );
    headers.insert("accept".to_string(), "application/grpc-web+proto".to_string());
    headers.insert("x-grpc-web".to_string(), "1".to_string());
    let mut req_opts = ctx.http_opts.clone();
    req_opts.timeout = std::time::Duration::from_millis(TIMEOUT_MS);
    if ctx.cancel_rx.is_some() {
        req_opts.cancel_rx = ctx.cancel_rx.clone();
    }
    for a in &auth {
        a.apply(&mut headers, &mut req_opts.credential_headers);
    }
    let resp = match crate::http_guard::guarded_fetch(
        &url,
        "POST",
        headers,
        Some(Bytes::from(framed)),
        &req_opts,
        ctx.witness,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return GrpcOutcome::Err(crate::connectors::groups::g2::common::classify_transport_err(
                VENDOR, &e, false,
            ));
        }
    };
    let ct = resp
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    static RE_CT: OnceLock<Regex> = OnceLock::new();
    if !RE_CT
        .get_or_init(|| Regex::new(r"(?i)^application/grpc-web(?:\+proto)?\s*(?:;|$)").unwrap())
        .is_match(ct)
    {
        if resp.status != 429 && resp.status < 500 {
            return GrpcOutcome::NeedGraphQL(NO_SEARCH_API);
        }
        let text = String::from_utf8_lossy(&resp.body);
        let ra = resp.headers.get("retry-after").map(String::as_str);
        return GrpcOutcome::Err(weaviate_api_error(resp.status, &text, ra, ctx.now_ms()));
    }

    let mut grpc_status: Option<i64> = resp
        .headers
        .get("grpc-status")
        .and_then(|s| s.trim().parse::<i64>().ok());
    let mut grpc_message: Option<String> = resp
        .headers
        .get("grpc-message")
        .map(|s| percent_decode(s));
    let mut answered = grpc_status.is_some();

    let raw = &resp.body;
    let mut at = 0usize;
    let mut data_payload: Option<Vec<u8>> = None;
    let not_readable = || {
        GrpcOutcome::Err(weaviate_api_error(
            502,
            "The answer of the server is incomplete or not readable.",
            None,
            ctx.now_ms(),
        ))
    };

    while at < raw.len() {
        if at + 5 > raw.len() {
            return not_readable();
        }
        let flag = raw[at];
        let len = u32::from_be_bytes([raw[at + 1], raw[at + 2], raw[at + 3], raw[at + 4]]) as usize;
        at += 5;
        let Some(end) = at.checked_add(len) else {
            return not_readable();
        };
        if end > raw.len() {
            return not_readable();
        }
        let chunk = &raw[at..end];
        at = end;
        if (flag & 0x80) != 0 {
            answered = true;
            let trailer_text = String::from_utf8_lossy(chunk);
            for line in trailer_text.split("\r\n") {
                if let Some((k, v)) = line.split_once(':') {
                    match k.trim().to_ascii_lowercase().as_str() {
                        "grpc-status" => {
                            if let Ok(c) = v.trim().parse::<i64>() {
                                grpc_status = Some(c);
                            }
                        }
                        "grpc-message" => {
                            grpc_message = Some(percent_decode(v.trim()));
                        }
                        _ => {}
                    }
                }
            }
        } else if flag == 0x00 {
            if let Some(ref mut buf) = data_payload {
                buf.extend_from_slice(chunk);
            } else {
                data_payload = Some(chunk.to_vec());
            }
        } else {
            return not_readable();
        }
    }

    if !answered {
        return not_readable();
    }
    let code = grpc_status.unwrap_or(0);
    if code != 0 {
        if code == GRPC_UNIMPLEMENTED {
            return GrpcOutcome::NeedGraphQL(NO_SEARCH_API);
        }
        let details = grpc_message.unwrap_or_default();
        let too_large = code == 8 && details.to_ascii_lowercase().contains("larger than max");
        static RE_UNAUTH: OnceLock<Regex> = OnceLock::new();
        let wrong_key = code == 2
            && RE_UNAUTH
                .get_or_init(|| Regex::new(r"^extract auth: unauthorized\b").unwrap())
                .is_match(&details);
        let http_st = if too_large {
            422
        } else if wrong_key {
            401
        } else {
            grpc_http_status(code)
        };
        let msg = if details.is_empty() {
            "Weaviate refused the search."
        } else {
            details.as_str()
        };
        return GrpcOutcome::Err(weaviate_api_error(http_st, msg, None, ctx.now_ms()));
    }

    let payload = data_payload.unwrap_or_default();
    match decode_search_reply(&payload, params.properties) {
        Ok(res) => GrpcOutcome::Results(res),
        Err(PbErr::SafeIntOverflow) => GrpcOutcome::NeedGraphQL(NUMBER_TOO_LARGE),
        Err(PbErr::TooManyFields) => GrpcOutcome::Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "The answer has more than {} million values. Ask for less, for example a lower limit or fewer properties.",
                MAX_FIELDS / 1_000_000
            ),
        )),
        Err(PbErr::NotReadable) => not_readable(),
    }
}

fn build_graphql_query(p: &GrpcSearchParams<'_>) -> (String, Value) {
    let field_selection = p.properties.join("\n            ");
    if p.mode == "nearVector" {
        let vec_json = serde_json::to_string(p.vector.unwrap_or(&[])).unwrap_or_else(|_| "[]".to_string());
        let var_decl = if p.certainty.is_some() {
            "($certainty: Float)"
        } else if p.distance.is_some() {
            "($distance: Float)"
        } else {
            ""
        };
        let thresh_arg = if p.certainty.is_some() {
            ", certainty: $certainty"
        } else if p.distance.is_some() {
            ", distance: $distance"
        } else {
            ""
        };
        let addl = if p.certainty.is_some() {
            "id distance certainty"
        } else {
            "id distance"
        };
        let query = format!(
            "\n      query NearVectorSearch{var_decl} {{\n        Get {{\n          {}(\n            nearVector: {{ vector: {vec_json}{thresh_arg} }}\n            limit: {}\n          ) {{\n            {field_selection}\n            _additional {{ {addl} }}\n          }}\n        }}\n      }}\n    ",
            p.class_name, p.limit
        );
        let mut vars = Map::new();
        if let Some(c) = p.certainty {
            vars.insert("certainty".into(), crate::connectors::groups::g6a::common::f64_to_json(c));
        } else if let Some(d) = p.distance {
            vars.insert("distance".into(), crate::connectors::groups::g6a::common::f64_to_json(d));
        }
        (query, Value::Object(vars))
    } else {
        let has_vec = p.vector.is_some_and(|v| !v.is_empty());
        let vec_decl = if has_vec { ", $vector: [Float!]" } else { "" };
        let vec_arg = if has_vec { ", vector: $vector" } else { "" };
        let query = format!(
            "\n    query HybridSearch($query: String!, $alpha: Float{vec_decl}) {{\n      Get {{\n        {}(\n          hybrid: {{ query: $query, alpha: $alpha{vec_arg} }}\n          limit: {}\n        ) {{\n          {field_selection}\n          _additional {{ id score }}\n        }}\n      }}\n    }}\n  ",
            p.class_name, p.limit
        );
        let mut vars = Map::new();
        vars.insert("query".into(), json!(p.query.unwrap_or("")));
        vars.insert("alpha".into(), crate::connectors::groups::g6a::common::f64_to_json(p.alpha));
        if let Some(v) = p.vector.filter(|v| !v.is_empty()) {
            vars.insert("vector".into(), json!(v));
        }
        (query, Value::Object(vars))
    }
}

fn has_no_graphql(err: &ConnectorError) -> bool {
    let st = err.status;
    st == Some(404)
        || st == Some(405)
        || (st == Some(422)
            && err
                .vendor_error
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains("graphql api is disabled")))
}

fn parse_unit_float(ctx: &ConnectorContext<'_>, key: &str) -> Result<Option<f64>, ConnectorError> {
    let Some(raw) = ctx.inputs.get(key).and_then(Value::as_str) else {
        return Ok(None);
    };
    let trimmed = crate::input_schema::js_trim(raw);
    if trimmed.is_empty() {
        return Ok(None);
    }
    static RE_NUM: OnceLock<Regex> = OnceLock::new();
    let val = RE_NUM
        .get_or_init(|| Regex::new(r"^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?").unwrap())
        .find(trimmed)
        .and_then(|m| m.as_str().parse::<f64>().ok());
    match val {
        Some(n) if !n.is_nan() => Ok(Some(n)),
        _ => Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("WeaviateSearchComponent: {key} must be a number, got \"{raw}\""),
        )),
    }
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = normalize_base(cred_str(conn, "baseUrl"));
        let key = cred_str(conn, "apiKey");
        run_passthrough_dynamic(
            ctx,
            VENDOR,
            "Weaviate API Request",
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {key}"))],
            vec![],
        )
        .await
    })
}

fn insert_object<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = normalize_base(cred_str(conn, "baseUrl"));
        let key = cred_str(conn, "apiKey");
        let class_name = req_str_input(ctx, "className");
        let properties = ctx.inputs.get("properties").cloned().unwrap_or_else(|| json!({}));
        let mut body = Map::new();
        body.insert("class".into(), json!(class_name));
        body.insert("properties".into(), properties);
        if let Some(v) = ctx.inputs.get("vector").filter(|v| v.is_array()) {
            body.insert("vector".into(), v.clone());
        }
        if let Some(id) = ctx.inputs.get("id").and_then(Value::as_str) {
            body.insert("id".into(), json!(id));
        }
        let (_, data) = wv_fetch(
            ctx,
            &base,
            key,
            "/v1/objects",
            "POST",
            Some(&Value::Object(body)),
            true,
        )
        .await?;
        let id = written_id(VENDOR, NAME, Some(&Value::String(str_val(prop(&data, "id"), ""))))?;
        Ok(json!({ "id": id }))
    })
}

fn delete_object<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = normalize_base(cred_str(conn, "baseUrl"));
        let key = cred_str(conn, "apiKey");
        let class_seg = path_seg(VENDOR, "className", req_str_input(ctx, "className"))?;
        let id_seg = path_seg(VENDOR, "id", req_str_input(ctx, "id"))?;
        let path = format!("/v1/objects/{class_seg}/{id_seg}");
        match wv_fetch(ctx, &base, key, &path, "DELETE", None, true).await {
            Ok((204, _)) => Ok(json!({ "deleted": true })),
            Ok((_, _)) => Err(unreadable_answer(VENDOR, NAME, true, false)),
            Err(e) if e.status == Some(404) => Ok(json!({ "deleted": false })),
            Err(e) => Err(e),
        }
    })
}

fn search<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = normalize_base(cred_str(conn, "baseUrl"));
        let key = cred_str(conn, "apiKey");
        let class_name_raw = req_str_input(ctx, "className");
        let mode = ctx
            .inputs
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("nearVector");
        let limit = ctx
            .inputs
            .get("limit")
            .and_then(crate::connectors::groups::g6a::common::json_whole_i64)
            .unwrap_or(10);
        let vector_vals: Option<Vec<f64>> = ctx
            .inputs
            .get("vector")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_f64).collect());
        let query_text = ctx.inputs.get("query").and_then(Value::as_str);

        let prop_names: Vec<String> = match ctx.inputs.get("properties").and_then(Value::as_str) {
            Some(raw) if !crate::input_schema::js_trim(raw).is_empty() => {
                let parsed: Value = serde_json::from_str(raw).map_err(|_| {
                    let v8_msg = crate::connectors::groups::g7::v8_json_parse_err(raw);
                    ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        format!(
                            "WeaviateSearchComponent: invalid properties input — expected JSON array of strings: {v8_msg}"
                        ),
                    )
                })?;
                let Some(arr) = parsed.as_array() else {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        "WeaviateSearchComponent: invalid properties input — expected JSON array of strings: properties must be a JSON array of strings",
                    ));
                };
                if arr.iter().any(|p| !p.is_string()) {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        "WeaviateSearchComponent: invalid properties input — expected JSON array of strings: properties must be a JSON array of strings",
                    ));
                }
                arr.iter()
                    .map(|p| p.as_str().unwrap().to_string())
                    .collect()
            }
            _ => {
                let valid_cls = assert_graphql_identifier(class_name_raw, "className")?;
                let cls_seg = path_seg(VENDOR, "className", &valid_cls)?;
                let (_, schema) =
                    wv_fetch(ctx, &base, key, &format!("/v1/schema/{cls_seg}"), "GET", None, false)
                        .await?;
                found_id_any(VENDOR, NAME, prop(&schema, "class"))?;
                let mut names = Vec::new();
                for p in prop(&schema, "properties").map(as_array).unwrap_or(&[]) {
                    let name = str_val(prop(p, "name"), "");
                    let dt = prop(p, "dataType")
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if !SCALAR_DATA_TYPES.contains(&dt) {
                        continue;
                    }
                    if name.is_empty() || assert_graphql_identifier(&name, "name").is_err() {
                        continue;
                    }
                    names.push(name);
                }
                names
            }
        };

        let alpha_in = parse_unit_float(ctx, "alpha")?;
        let certainty_in = parse_unit_float(ctx, "certainty")?;
        let distance_in = parse_unit_float(ctx, "distance")?;
        let class_name = assert_graphql_identifier(class_name_raw, "className")?;
        let mut validated_props = Vec::with_capacity(prop_names.len());
        for p in &prop_names {
            validated_props.push(assert_graphql_identifier(p, "properties entry")?);
        }
        let certainty = if mode == "nearVector" {
            certainty_in
        } else {
            None
        };
        let distance = if mode == "nearVector" {
            distance_in
        } else {
            None
        };
        if limit > MAX_LIMIT {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("WeaviateClient.searchObjects: limit must be at most {MAX_LIMIT}"),
            ));
        }
        if mode == "hybrid"
            && let Some(a) = alpha_in
            && !(0.0..=1.0).contains(&a)
        {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "WeaviateClient.searchObjects: alpha must be between 0 and 1",
            ));
        }

        let params = GrpcSearchParams {
            class_name: &class_name,
            properties: &validated_props,
            mode,
            vector: vector_vals.as_deref(),
            query: query_text,
            alpha: alpha_in.unwrap_or(0.5),
            certainty,
            distance,
            limit,
        };

        let needed_msg = match search_over_grpc_web(ctx, &base, key, &params).await {
            GrpcOutcome::Results(results) => {
                let count = results.len();
                return Ok(json!({ "results": results, "count": count }));
            }
            GrpcOutcome::Err(e) => return Err(e),
            GrpcOutcome::NeedGraphQL(msg) => msg,
        };

        let (gql_query, gql_vars) = build_graphql_query(&params);
        let gql_body = json!({ "query": gql_query, "variables": gql_vars });
        let (_, gql_raw) = match wv_fetch(ctx, &base, key, "/v1/graphql", "POST", Some(&gql_body), false).await {
            Ok(v) => v,
            Err(e) if has_no_graphql(&e) => {
                return Err(weaviate_api_error(422, needed_msg, None, ctx.now_ms()));
            }
            Err(e) => return Err(e),
        };
        if let Some(errs) = prop(&gql_raw, "errors").and_then(Value::as_array)
            && !errs.is_empty()
        {
            let first_msg = str_val(prop(&errs[0], "message"), "Unknown GraphQL error");
            let err = weaviate_api_error(
                422,
                &serde_json::to_string(&gql_raw).unwrap_or_else(|_| first_msg.clone()),
                None,
                ctx.now_ms(),
            );
            if has_no_graphql(&err) {
                return Err(weaviate_api_error(422, needed_msg, None, ctx.now_ms()));
            }
            return Err(err);
        }
        let data = prop(&gql_raw, "data").unwrap_or(&Value::Null);
        let rows = list_in(
            VENDOR,
            NAME,
            prop(data, "Get").and_then(|g| prop(g, &class_name)),
        )?;
        let mut results = Vec::with_capacity(rows.len());
        for row in rows {
            let addl = prop(row, "_additional");
            let rec = js_as_record(row);
            let mut obj_props = Map::new();
            for p in &validated_props {
                if let Some(m) = rec.as_object()
                    && let Some(v) = m.get(p)
                {
                    obj_props.insert(p.clone(), v.clone());
                }
            }
            let mut out = Map::new();
            out.insert(
                "id".into(),
                Value::String(str_val(addl.and_then(|a| prop(a, "id")), "")),
            );
            if let Some(d) = addl.and_then(|a| prop(a, "distance")).filter(|v| v.is_number()) {
                out.insert("distance".into(), d.clone());
            }
            if let Some(c) = addl.and_then(|a| prop(a, "certainty")).filter(|v| v.is_number()) {
                out.insert("certainty".into(), c.clone());
            }
            if let Some(sv) = addl.and_then(|a| prop(a, "score")) {
                let s = match sv {
                    Value::String(s) => s.as_str().trim().parse::<f64>().ok(),
                    Value::Number(n) => n.as_f64(),
                    _ => None,
                };
                if let Some(n) = s.filter(|n| n.is_finite()) {
                    out.insert(
                        "score".into(),
                        crate::connectors::groups::g6a::common::f64_to_json(n),
                    );
                }
            }
            out.insert("properties".into(), Value::Object(obj_props));
            results.push(Value::Object(out));
        }
        let count = results.len();
        Ok(json!({ "results": results, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("weaviate.weaviate_api_request", 1, api_request),
        ConnectorStepEntry {
            component_id: "weaviate.weaviate_insert_object",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(insert_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(insert_object),
        },
        action_entry(
            "weaviate.weaviate_delete_object",
            1,
            RepeatSafety::Idempotent,
            delete_object,
        ),
        action_entry(
            "weaviate.weaviate_search",
            4,
            RepeatSafety::ReadOnly,
            search,
        ),
    ]
}
