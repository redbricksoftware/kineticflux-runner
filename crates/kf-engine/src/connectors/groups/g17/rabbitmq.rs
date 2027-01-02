//! Group G17 — RabbitMQ connector (6 actions, zero new crates).
//!
//! Pure-Rust AMQP 0-9-1 client built directly on `g17::pinned_socket`.
//!
//! Guarantees:
//! - Every TCP/TLS connection goes through `pinned_socket::connect_pinned_io`
//!   (exclusive `caCert`, multi-address fallback, cancel-aware DNS/TCP/TLS, zero plaintext fallback).
//! - Hard `FRAME_MAX = 131_072` enforced BEFORE allocating or reading any frame payload.
//! - Content header body size guard (`MAX_MESSAGE_BYTES = 128 MiB`, `MAX_BATCH_BYTES = 64 MiB`):
//!   never pre-allocates declared size, rejects empty body frames and overflows, skips oversized
//!   message after prior messages so prior batch can be acknowledged safely (`runner-178-09/12`).
//! - Publisher confirm tag guard (`runner-178-03`): refuses tags outside `1..=published`.
//! - `mandatory = failWhenUnroutable.unwrap_or(true)` catches unroutable `basic.return` before confirm.
//! - `basic.get` uses `noAck = false`, acknowledges whole batch together with `multiple = true`,
//!   and waits for `channel.close-ok` (`closeConfirmedByBroker`).
//! - Exact `EffectScope` tracking: pre-send loss is retryable; post-send loss on unsafe writes
//!   calls `note_write_applied()`, marks `repeat_unsafe: true, retryable: false`, and warns.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{json, Map, Number, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::components::r2c_steps::CURRENT_R2C_RUN_STATE;
use crate::connectors::groups::g17::pinned_socket::{self, PinnedIo};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::memory_budget::MemoryLease;
use crate::repeat_safety::RepeatSafety;

const RABBITMQ_CONNECT_TIMEOUT_MS: u64 = 15_000;
const CLOSE_TIMEOUT_MS: u64 = 5_000;
const CONFIRM_TIMEOUT_MS: u64 = 30_000;
const FRAME_MAX: usize = 131_072;
const MAX_MESSAGE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_TABLE_DEPTH: usize = 32;

const FRAME_METHOD: u8 = 1;
const FRAME_HEADER: u8 = 2;
const FRAME_BODY: u8 = 3;
const FRAME_HEARTBEAT: u8 = 8;
const FRAME_END: u8 = 0xCE;

const AMQP_HEADER: &[u8; 8] = b"AMQP\x00\x00\x09\x01";

// AMQP 0-9-1 class/method IDs
const CLS_CONN: u16 = 10;
const M_CONN_START: u16 = 10;
const M_CONN_START_OK: u16 = 11;
const M_CONN_TUNE: u16 = 30;
const M_CONN_TUNE_OK: u16 = 31;
const M_CONN_OPEN: u16 = 40;
const M_CONN_OPEN_OK: u16 = 41;
const M_CONN_CLOSE: u16 = 50;
const M_CONN_CLOSE_OK: u16 = 51;
const M_CONN_BLOCKED: u16 = 60;
const M_CONN_UNBLOCKED: u16 = 61;

const CLS_CH: u16 = 20;
const M_CH_OPEN: u16 = 10;
const M_CH_OPEN_OK: u16 = 11;
const M_CH_CLOSE: u16 = 40;
const M_CH_CLOSE_OK: u16 = 41;

const CLS_EX: u16 = 40;
const M_EX_DECLARE: u16 = 10;
const M_EX_DECLARE_OK: u16 = 11;

const CLS_Q: u16 = 50;
const M_Q_DECLARE: u16 = 10;
const M_Q_DECLARE_OK: u16 = 11;
const M_Q_BIND: u16 = 20;
const M_Q_BIND_OK: u16 = 21;
const M_Q_PURGE: u16 = 30;
const M_Q_PURGE_OK: u16 = 31;

const CLS_BASIC: u16 = 60;
const M_BASIC_PUBLISH: u16 = 40;
const M_BASIC_RETURN: u16 = 50;
const M_BASIC_GET: u16 = 70;
const M_BASIC_GET_OK: u16 = 71;
const M_BASIC_GET_EMPTY: u16 = 72;
const M_BASIC_ACK: u16 = 80;
const M_BASIC_NACK: u16 = 120;

const CLS_CONFIRM: u16 = 85;
const M_CONFIRM_SELECT: u16 = 10;
const M_CONFIRM_SELECT_OK: u16 = 11;

// ---------------------------------------------------------------------------
// Redaction & Error Classification (`rabbitmq.errors.ts`)
// ---------------------------------------------------------------------------

pub fn redact_rabbitmq_secret(s: &str) -> String {
    static RE_URL: OnceLock<Regex> = OnceLock::new();
    static RE_KV: OnceLock<Regex> = OnceLock::new();
    static RE_USERPASS: OnceLock<Regex> = OnceLock::new();
    let re_url = RE_URL.get_or_init(|| Regex::new(r"(?i)(amqps?://)[^/@:\s]+:[^/@\s]+@").unwrap());
    let re_kv = RE_KV.get_or_init(|| Regex::new(r#"(?i)password['":=\s]+[^\s'"&,}]{4,}"#).unwrap());
    let re_up = RE_USERPASS.get_or_init(|| Regex::new(r":[^@:]{4,}@").unwrap());
    let step1 = re_url.replace_all(s, "${1}[REDACTED]:[REDACTED]@");
    let step2 = re_kv.replace_all(&step1, "password=[REDACTED]");
    re_up.replace_all(&step2, ":[REDACTED]@").into_owned()
}

fn note_observed(ctx: &ConnectorContext<'_>) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_observed();
    }
}

fn note_write_applied(ctx: &ConnectorContext<'_>) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_write_applied();
    }
}

fn note_write_started(ctx: &ConnectorContext<'_>) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_sdk_request(crate::repeat_safety::RequestKind::Write);
    }
}

fn note_write_refused(ctx: &ConnectorContext<'_>, code: u16) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_refusal(true, Some(code));
    }
}

fn emit_warn(vertex_id: &str, msg: &str) {
    let _ = CURRENT_R2C_RUN_STATE.try_with(|run_state| {
        run_state.emit_stream_log(vertex_id, "warn", msg, None);
    });
}

fn too_large_message(size: u64) -> String {
    format!(
        "RabbitMQ message is too large: {size} bytes, the limit is {MAX_MESSAGE_BYTES}. Remove it from the queue, or read it with another client"
    )
}

fn rmq_err(code: &str, message: String, retryable: bool, repeat_unsafe: bool, vendor_error: Option<String>) -> ConnectorError {
    ConnectorError {
        code: code.to_string(),
        vendor: "rabbitmq".to_string(),
        message: redact_rabbitmq_secret(&message),
        retryable,
        repeat_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error,
    }
}

fn classify_amqp_close(reply_code: u16, reply_text: &str, during_handshake: bool) -> ConnectorError {
    let msg = if during_handshake {
        let code_name = match reply_code {
            403 => "ACCESS-REFUSED",
            320 => "CONNECTION-FORCED",
            404 => "NOT-FOUND",
            406 => "PRECONDITION-FAILED",
            530 => "NOT-ALLOWED",
            _ => "ERROR",
        };
        format!("Handshake terminated by server: {reply_code} ({code_name}) with message \"{reply_text}\"")
    } else {
        format!("Channel closed by server: {reply_code} ({reply_text})")
    };
    if reply_code == 403 || reply_text.contains("ACCESS_REFUSED") {
        return rmq_err(
            "CONNECTOR_AUTH_FAILED",
            msg,
            false,
            false,
            Some(format!("ACCESS_REFUSED ({reply_code})")),
        );
    }
    if reply_code == 320 || reply_text.contains("CONNECTION_FORCED") {
        return rmq_err(
            "CONNECTOR_NETWORK_ERROR",
            msg,
            true,
            false,
            Some(format!("reply {reply_code}")),
        );
    }
    if reply_code == 404 || reply_text.contains("NOT_FOUND") {
        return rmq_err(
            "CONNECTOR_API_ERROR",
            msg,
            false,
            false,
            Some(format!("NOT_FOUND ({reply_code})")),
        );
    }
    if reply_code == 406 || reply_text.contains("PRECONDITION_FAILED") {
        return rmq_err(
            "CONNECTOR_API_ERROR",
            msg,
            false,
            false,
            Some(format!("PRECONDITION_FAILED ({reply_code})")),
        );
    }
    rmq_err("CONNECTOR_API_ERROR", msg, false, false, Some(reply_text.to_string()))
}

fn describe_get_failure(e: ConnectorError, queue: &str, acknowledged: usize) -> ConnectorError {
    let msg = if acknowledged > 0 {
        format!(
            "{}. The acknowledgement of {acknowledged} message(s) from queue \"{queue}\" had already been sent, so they are most likely gone from the queue, and this run does not return them.",
            e.message
        )
    } else {
        format!(
            "Could not read queue \"{queue}\": {}. No message was acknowledged, so the broker puts them back. It may count that as a failed delivery: a quorum queue drops or dead-letters a message that exceeds its delivery limit (20 by default).",
            e.message
        )
    };
    ConnectorError {
        code: e.code,
        vendor: "rabbitmq".to_string(),
        message: msg,
        retryable: e.retryable,
        repeat_unsafe: e.repeat_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error: e.vendor_error,
    }
}

fn post_send_lost_err(detail: &str, action_label: &str) -> ConnectorError {
    rmq_err(
        "CONNECTOR_API_ERROR",
        format!("RabbitMQ connection lost after {action_label} was sent; the operation may have happened. {detail}"),
        false,
        true,
        None,
    )
}

// ---------------------------------------------------------------------------
// AMQP Binary Encoding / Decoding
// ---------------------------------------------------------------------------

fn put_shortstr(buf: &mut Vec<u8>, s: &str) -> Result<(), ConnectorError> {
    if s.len() > 255 {
        return Err(rmq_err("CONNECTOR_API_ERROR", "AMQP short string exceeds 255 bytes".into(), false, false, None));
    }
    buf.push(s.len() as u8);
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_longstr(buf: &mut Vec<u8>, s: &[u8]) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s);
}

fn as_js_integer(n: &Number) -> Option<i64> {
    if let Some(i) = n.as_i64() {
        return Some(i);
    }
    if let Some(u) = n.as_u64() {
        return i64::try_from(u).ok();
    }
    let f = n.as_f64()?;
    if !f.is_finite() || f.fract() != 0.0 || f < (i64::MIN as f64) || f >= 9_223_372_036_854_775_808.0 {
        return None;
    }
    Some(f as i64)
}

fn put_js_number(buf: &mut Vec<u8>, n: &Number) {
    if let Some(i) = as_js_integer(n) {
        if (-128..=127).contains(&i) {
            buf.push(b'b');
            buf.push(i as i8 as u8);
        } else if (-0x8000..0x8000).contains(&i) {
            buf.push(b's');
            buf.extend_from_slice(&(i as i16).to_be_bytes());
        } else if (-0x8000_0000..0x8000_0000).contains(&i) {
            buf.push(b'I');
            buf.extend_from_slice(&(i as i32).to_be_bytes());
        } else {
            buf.push(b'l');
            buf.extend_from_slice(&i.to_be_bytes());
        }
    } else {
        buf.push(b'd');
        buf.extend_from_slice(&n.as_f64().unwrap_or(0.0).to_be_bytes());
    }
}

fn value_to_i64(v: &Value, label: &str) -> Result<i64, ConnectorError> {
    v.as_i64()
        .or_else(|| v.as_f64().filter(|f| f.is_finite() && f.fract() == 0.0).map(|f| f as i64))
        .ok_or_else(|| rmq_err("CONNECTOR_API_ERROR", format!("Invalid {label} value in AMQP header"), false, false, None))
}

fn value_to_u64(v: &Value, label: &str) -> Result<u64, ConnectorError> {
    v.as_u64()
        .or_else(|| v.as_f64().filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0).map(|f| f as u64))
        .ok_or_else(|| rmq_err("CONNECTOR_API_ERROR", format!("Invalid {label} value in AMQP header"), false, false, None))
}

fn value_to_f64(v: &Value, label: &str) -> Result<f64, ConnectorError> {
    v.as_f64()
        .ok_or_else(|| rmq_err("CONNECTOR_API_ERROR", format!("Invalid {label} value in AMQP header"), false, false, None))
}

fn put_explicit_typed(buf: &mut Vec<u8>, tag: &str, val: Option<&Value>, depth: usize) -> Result<(), ConnectorError> {
    match tag {
        "table" => {
            let map = val.and_then(Value::as_object)
                .ok_or_else(|| rmq_err("CONNECTOR_API_ERROR", "The value of an explicit table must be a table".into(), false, false, None))?;
            buf.push(b'F');
            put_field_table(buf, map, depth + 1)?;
        }
        "string" => {
            let s = val.and_then(Value::as_str).unwrap_or("");
            buf.push(b'S');
            put_longstr(buf, s.as_bytes());
        }
        "boolean" => {
            let b = val.and_then(Value::as_bool).unwrap_or(false);
            buf.push(b't');
            buf.push(if b { 1 } else { 0 });
        }
        "double" | "float64" => {
            let f = val.map(|v| value_to_f64(v, tag)).transpose()?.unwrap_or(0.0);
            buf.push(b'd');
            buf.extend_from_slice(&f.to_be_bytes());
        }
        "float" => {
            let f = val.map(|v| value_to_f64(v, tag)).transpose()?.unwrap_or(0.0) as f32;
            buf.push(b'f');
            buf.extend_from_slice(&f.to_be_bytes());
        }
        "byte" | "int8" => {
            let i = val.map(|v| value_to_i64(v, tag)).transpose()?.unwrap_or(0) as i8;
            buf.push(b'b');
            buf.push(i as u8);
        }
        "unsignedbyte" | "uint8" => {
            let u = val.map(|v| value_to_u64(v, tag)).transpose()?.unwrap_or(0) as u8;
            buf.push(b'B');
            buf.push(u);
        }
        "short" | "int16" => {
            let i = val.map(|v| value_to_i64(v, tag)).transpose()?.unwrap_or(0) as i16;
            buf.push(b's');
            buf.extend_from_slice(&i.to_be_bytes());
        }
        "unsignedshort" | "uint16" => {
            let u = val.map(|v| value_to_u64(v, tag)).transpose()?.unwrap_or(0) as u16;
            buf.push(b'u');
            buf.extend_from_slice(&u.to_be_bytes());
        }
        "int" | "int32" => {
            let i = val.map(|v| value_to_i64(v, tag)).transpose()?.unwrap_or(0) as i32;
            buf.push(b'I');
            buf.extend_from_slice(&i.to_be_bytes());
        }
        "unsignedint" | "uint32" => {
            let u = val.map(|v| value_to_u64(v, tag)).transpose()?.unwrap_or(0) as u32;
            buf.push(b'i');
            buf.extend_from_slice(&u.to_be_bytes());
        }
        "long" | "int64" => {
            let i = val.map(|v| value_to_i64(v, tag)).transpose()?.unwrap_or(0);
            buf.push(b'l');
            buf.extend_from_slice(&i.to_be_bytes());
        }
        "timestamp" => {
            let u = val.map(|v| value_to_u64(v, "timestamp")).transpose()?.unwrap_or(0);
            buf.push(b'T');
            buf.extend_from_slice(&u.to_be_bytes());
        }
        "decimal" => {
            let obj = val.and_then(Value::as_object).ok_or_else(|| {
                rmq_err("CONNECTOR_API_ERROR", "Decimal value must be {'places': 0..255, 'digits': uint32}".into(), false, false, None)
            })?;
            let places = obj.get("places").map(|v| value_to_i64(v, "decimal places")).transpose()?;
            let digits = obj.get("digits").map(|v| value_to_u64(v, "decimal digits")).transpose()?;
            match (places, digits) {
                (Some(p), Some(d)) if (0..256).contains(&p) && d <= u32::MAX as u64 => {
                    buf.push(b'D');
                    buf.push(p as u8);
                    buf.extend_from_slice(&(d as u32).to_be_bytes());
                }
                _ => {
                    return Err(rmq_err(
                        "CONNECTOR_API_ERROR",
                        "Decimal value must be {'places': 0..255, 'digits': uint32}".into(),
                        false,
                        false,
                        None,
                    ));
                }
            }
        }
        other => {
            return Err(rmq_err(
                "CONNECTOR_API_ERROR",
                format!("Unknown type to encode: {other}"),
                false,
                false,
                None,
            ));
        }
    }
    Ok(())
}

fn put_field_value(buf: &mut Vec<u8>, v: &Value, depth: usize) -> Result<(), ConnectorError> {
    if depth > MAX_TABLE_DEPTH {
        return Err(rmq_err("CONNECTOR_API_ERROR", "AMQP header table nested too deeply".into(), false, false, None));
    }
    match v {
        Value::Null => buf.push(b'V'),
        Value::Bool(b) => {
            buf.push(b't');
            buf.push(if *b { 1 } else { 0 });
        }
        Value::Number(n) => put_js_number(buf, n),
        Value::String(s) => {
            buf.push(b'S');
            put_longstr(buf, s.as_bytes());
        }
        Value::Array(arr) => {
            buf.push(b'A');
            let mut inner = Vec::new();
            for item in arr {
                put_field_value(&mut inner, item, depth + 1)?;
            }
            put_longstr(buf, &inner);
        }
        Value::Object(map) => {
            if let Some(tag_val) = map.get("!") {
                let tag = tag_val.as_str().ok_or_else(|| {
                    rmq_err("CONNECTOR_API_ERROR", format!("Unknown type to encode: {tag_val}"), false, false, None)
                })?;
                return put_explicit_typed(buf, tag, map.get("value"), depth);
            }
            buf.push(b'F');
            put_field_table(buf, map, depth + 1)?;
        }
    }
    Ok(())
}

fn put_field_table(buf: &mut Vec<u8>, map: &Map<String, Value>, depth: usize) -> Result<(), ConnectorError> {
    let mut inner = Vec::new();
    for (k, v) in map {
        put_shortstr(&mut inner, k)?;
        put_field_value(&mut inner, v, depth)?;
    }
    put_longstr(buf, &inner);
    Ok(())
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ConnectorError> {
        let end = self.pos.checked_add(n).ok_or_else(|| bad_frame("truncated AMQP frame"))?;
        let slice = self.data.get(self.pos..end).ok_or_else(|| bad_frame("truncated AMQP frame"))?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ConnectorError> {
        Ok(self.take(1)?[0])
    }

    fn i8(&mut self) -> Result<i8, ConnectorError> {
        Ok(self.u8()? as i8)
    }

    fn u16(&mut self) -> Result<u16, ConnectorError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn i16(&mut self) -> Result<i16, ConnectorError> {
        Ok(i16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, ConnectorError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn i32(&mut self) -> Result<i32, ConnectorError> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, ConnectorError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn i64(&mut self) -> Result<i64, ConnectorError> {
        Ok(i64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn shortstr(&mut self) -> Result<String, ConnectorError> {
        let len = self.u8()? as usize;
        Ok(String::from_utf8_lossy(self.take(len)?).into_owned())
    }

    fn longstr(&mut self) -> Result<Vec<u8>, ConnectorError> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn longstr_utf8(&mut self) -> Result<String, ConnectorError> {
        let b = self.longstr()?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }

    fn field_value(&mut self, depth: usize) -> Result<Value, ConnectorError> {
        if depth > MAX_TABLE_DEPTH {
            return Err(bad_frame("AMQP table nested too deeply"));
        }
        let tag = self.u8()?;
        match tag {
            b't' => Ok(Value::Bool(self.u8()? != 0)),
            b'b' => Ok(json!(self.i8()?)),
            b'B' => Ok(json!(self.u8()?)),
            b'U' | b's' => Ok(json!(self.i16()?)),
            b'u' => Ok(json!(self.u16()?)),
            b'I' => Ok(json!(self.i32()?)),
            b'i' => Ok(json!(self.u32()?)),
            b'l' | b'L' => Ok(json!(self.i64()?)),
            b'f' => {
                let f = f32::from_be_bytes(self.take(4)?.try_into().unwrap()) as f64;
                Ok(Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null))
            }
            b'd' => {
                let f = f64::from_be_bytes(self.take(8)?.try_into().unwrap());
                Ok(Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null))
            }
            b'D' => {
                let places = self.u8()?;
                let digits = self.u32()?;
                Ok(json!({ "!": "decimal", "value": { "places": places, "digits": digits } }))
            }
            b'S' => Ok(Value::String(self.longstr_utf8()?)),
            b'T' => Ok(json!({ "!": "timestamp", "value": self.u64()? })),
            b'F' => {
                let map = self.field_table(depth + 1)?;
                if map.contains_key("!") {
                    Ok(json!({ "!": "table", "value": Value::Object(map) }))
                } else {
                    Ok(Value::Object(map))
                }
            }
            b'A' => {
                let raw = self.longstr()?;
                let mut sub = Reader::new(&raw);
                let mut arr = Vec::new();
                while sub.pos < sub.data.len() {
                    arr.push(sub.field_value(depth + 1)?);
                }
                Ok(Value::Array(arr))
            }
            b'x' => {
                let raw = self.longstr()?;
                Ok(json!({ "type": "Buffer", "data": raw }))
            }
            b'V' => Ok(Value::Null),
            other => Err(bad_frame(&format!("unknown AMQP field type {other}"))),
        }
    }

    fn field_table(&mut self, depth: usize) -> Result<Map<String, Value>, ConnectorError> {
        let raw = self.longstr()?;
        let mut sub = Reader::new(&raw);
        let mut map = Map::new();
        while sub.pos < sub.data.len() {
            let k = sub.shortstr()?;
            let v = sub.field_value(depth)?;
            map.insert(k, v);
        }
        Ok(map)
    }
}

fn bad_frame(msg: &str) -> ConnectorError {
    rmq_err("CONNECTOR_API_ERROR", format!("RabbitMQ protocol error: {msg}"), false, false, None)
}

fn decode_basic_properties(payload: &[u8]) -> Result<(u64, Map<String, Value>), ConnectorError> {
    let mut r = Reader::new(payload);
    let _class_id = r.u16()?;
    let _weight = r.u16()?;
    let body_size = r.u64()?;
    let flags = r.u16()?;
    let mut props = Map::new();
    // Per AMQP 0-9-1 basic properties bit layout (MSB first)
    if (flags & 0x8000) != 0 { props.insert("contentType".into(), Value::String(r.shortstr()?)); }
    if (flags & 0x4000) != 0 { props.insert("contentEncoding".into(), Value::String(r.shortstr()?)); }
    if (flags & 0x2000) != 0 { props.insert("headers".into(), Value::Object(r.field_table(1)?)); }
    if (flags & 0x1000) != 0 { props.insert("deliveryMode".into(), json!(r.u8()?)); }
    if (flags & 0x0800) != 0 { props.insert("priority".into(), json!(r.u8()?)); }
    if (flags & 0x0400) != 0 { props.insert("correlationId".into(), Value::String(r.shortstr()?)); }
    if (flags & 0x0200) != 0 { props.insert("replyTo".into(), Value::String(r.shortstr()?)); }
    if (flags & 0x0100) != 0 { props.insert("expiration".into(), Value::String(r.shortstr()?)); }
    if (flags & 0x0080) != 0 { props.insert("messageId".into(), Value::String(r.shortstr()?)); }
    if (flags & 0x0040) != 0 { props.insert("timestamp".into(), json!(r.u64()?)); }
    if (flags & 0x0020) != 0 { props.insert("type".into(), Value::String(r.shortstr()?)); }
    if (flags & 0x0010) != 0 { props.insert("userId".into(), Value::String(r.shortstr()?)); }
    if (flags & 0x0008) != 0 { props.insert("appId".into(), Value::String(r.shortstr()?)); }
    if (flags & 0x0004) != 0 { props.insert("clusterId".into(), Value::String(r.shortstr()?)); }
    Ok((body_size, props))
}

fn encode_basic_properties(
    body_len: usize,
    content_type: &str,
    delivery_mode: u8,
    headers: Option<&Map<String, Value>>,
) -> Result<Vec<u8>, ConnectorError> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&CLS_BASIC.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // weight
    out.extend_from_slice(&(body_len as u64).to_be_bytes());
    let mut flags: u16 = 0x8000 | 0x1000; // contentType + deliveryMode
    if headers.is_some() {
        flags |= 0x2000;
    }
    out.extend_from_slice(&flags.to_be_bytes());
    put_shortstr(&mut out, content_type)?;
    if let Some(h) = headers {
        put_field_table(&mut out, h, 1)?;
    }
    out.push(delivery_mode);
    Ok(out)
}

// ---------------------------------------------------------------------------
// AMQP Connection & Frame Transport over `g17::pinned_socket`
// ---------------------------------------------------------------------------

struct RawFrame {
    frame_type: u8,
    channel: u16,
    payload: Vec<u8>,
}

struct AmqpConn {
    io: Box<dyn PinnedIo>,
    frame_max: usize,
    heartbeat_secs: u16,
    last_recv: Instant,
    last_send: Instant,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    close_answered_conn: bool,
    close_answered_ch: bool,
    last_ch_refusal: Option<u16>,
}

impl AmqpConn {
    fn recv_silence_limit(&self) -> Option<Duration> {
        if self.heartbeat_secs > 0 {
            Some(Duration::from_secs(u64::from(self.heartbeat_secs) * 2))
        } else {
            None
        }
    }

    fn send_hb_interval(&self) -> Option<Duration> {
        if self.heartbeat_secs > 0 {
            Some(Duration::from_millis((u64::from(self.heartbeat_secs) * 1000) / 2).max(Duration::from_millis(50)))
        } else {
            None
        }
    }

    async fn write_frame(&mut self, frame_type: u8, channel: u16, payload: &[u8]) -> Result<(), ConnectorError> {
        let mut buf = Vec::with_capacity(8 + payload.len());
        buf.push(frame_type);
        buf.extend_from_slice(&channel.to_be_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(payload);
        buf.push(FRAME_END);
        let limit = self.recv_silence_limit();
        let fut = async {
            self.io.write_all(&buf).await?;
            self.io.flush().await
        };
        let res = if let Some(limit) = limit {
            tokio::time::timeout(limit, fut).await
        } else {
            Ok(fut.await)
        };
        match res {
            Err(_) => Err(rmq_err("CONNECTOR_NETWORK_ERROR", "RabbitMQ write timed out".into(), true, false, Some("ETIMEDOUT".into()))),
            Ok(Err(e)) => Err(rmq_err("CONNECTOR_NETWORK_ERROR", format!("write failed: {e}"), true, false, Some("ECONNRESET".into()))),
            Ok(Ok(())) => {
                self.last_send = Instant::now();
                Ok(())
            }
        }
    }

    async fn write_method(&mut self, channel: u16, class_id: u16, method_id: u16, args: &[u8]) -> Result<(), ConnectorError> {
        let mut p = Vec::with_capacity(4 + args.len());
        p.extend_from_slice(&class_id.to_be_bytes());
        p.extend_from_slice(&method_id.to_be_bytes());
        p.extend_from_slice(args);
        self.write_frame(FRAME_METHOD, channel, &p).await
    }

    async fn read_exact_with_hb(
        &mut self,
        ctx: &ConnectorContext<'_>,
        dst: &mut [u8],
        deadline: Option<Instant>,
        on_cancel_msg: &'static str,
        handshake: bool,
        send_hb: bool,
    ) -> Result<(), ConnectorError> {
        let mut filled = 0usize;
        let mut tmp = [0u8; 16 * 1024];
        while filled < dst.len() {
            // Drain buffered bytes first.
            let avail = self.rx_buf.len().saturating_sub(self.rx_pos);
            if avail > 0 {
                let take = avail.min(dst.len() - filled);
                dst[filled..filled + take].copy_from_slice(&self.rx_buf[self.rx_pos..self.rx_pos + take]);
                self.rx_pos += take;
                filled += take;
                if self.rx_pos == self.rx_buf.len() {
                    self.rx_buf.clear();
                    self.rx_pos = 0;
                }
                continue;
            }

            let now = Instant::now();
            // Compute recv deadline: explicit hard deadline during handshake/close,
            // or 2x heartbeat silence timeout once channel is open (matching amqplib).
            let recv_dl = deadline.or_else(|| self.recv_silence_limit().map(|d| self.last_recv + d));
            if let Some(dl) = recv_dl {
                if now >= dl {
                    let msg = if deadline.is_some() {
                        if handshake { "RabbitMQ connect timed out" } else { "RabbitMQ operation timed out" }
                    } else {
                        "Heartbeat timeout"
                    };
                    return Err(rmq_err("CONNECTOR_NETWORK_ERROR", msg.into(), true, false, Some("ETIMEDOUT".into())));
                }
            }

            let hb_dl = if send_hb {
                self.send_hb_interval().map(|d| self.last_send + d)
            } else {
                None
            };

            let mut cancel_rx = ctx.cancel_rx.clone();
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(rmq_err("CONNECTOR_API_ERROR", on_cancel_msg.into(), false, false, None));
            }

            let wait_recv = async {
                match recv_dl {
                    Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                    None => std::future::pending::<()>().await,
                }
            };
            let wait_hb = async {
                match hb_dl {
                    Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                    None => std::future::pending::<()>().await,
                }
            };
            let wait_cancel = async {
                match cancel_rx.as_mut() {
                    Some(rx) => {
                        let _ = rx.changed().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                _ = wait_cancel => {
                    return Err(rmq_err("CONNECTOR_API_ERROR", on_cancel_msg.into(), false, false, None));
                }
                _ = wait_hb => {
                    // Send heartbeat frame directly; cancel-safe because we haven't discarded any read bytes.
                    self.write_frame(FRAME_HEARTBEAT, 0, &[]).await?;
                }
                _ = wait_recv => {
                    let msg = if deadline.is_some() {
                        if handshake { "RabbitMQ connect timed out" } else { "RabbitMQ operation timed out" }
                    } else {
                        "Heartbeat timeout"
                    };
                    return Err(rmq_err("CONNECTOR_NETWORK_ERROR", msg.into(), true, false, Some("ETIMEDOUT".into())));
                }
                res = self.io.read(&mut tmp) => {
                    match res {
                        Ok(0) => {
                            let msg = if handshake {
                                "Socket closed abruptly during opening handshake"
                            } else {
                                "Unexpected close"
                            };
                            return Err(rmq_err("CONNECTOR_NETWORK_ERROR", msg.into(), true, false, Some("ECONNRESET".into())));
                        }
                        Ok(n) => {
                            self.last_recv = Instant::now();
                            let need = dst.len() - filled;
                            let take = n.min(need);
                            dst[filled..filled + take].copy_from_slice(&tmp[..take]);
                            filled += take;
                            if n > take {
                                self.rx_buf.extend_from_slice(&tmp[take..n]);
                            }
                        }
                        Err(e) => {
                            let msg = if e.kind() == std::io::ErrorKind::UnexpectedEof {
                                if handshake {
                                    "Socket closed abruptly during opening handshake".to_string()
                                } else {
                                    "Unexpected close".to_string()
                                }
                            } else {
                                format!("read error: {e}")
                            };
                            return Err(rmq_err("CONNECTOR_NETWORK_ERROR", msg, true, false, Some("ECONNRESET".into())));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn read_frame(
        &mut self,
        ctx: &ConnectorContext<'_>,
        deadline: Option<Instant>,
        on_cancel_msg: &'static str,
        handshake: bool,
    ) -> Result<RawFrame, ConnectorError> {
        loop {
            let mut hdr = [0u8; 7];
            self.read_exact_with_hb(ctx, &mut hdr, deadline, on_cancel_msg, handshake, !handshake)
                .await?;
            let frame_type = hdr[0];
            let channel = u16::from_be_bytes([hdr[1], hdr[2]]);
            let size = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
            // Hard limit BEFORE allocating or reading payload.
            if size > self.frame_max.max(FRAME_MAX) {
                return Err(bad_frame(&format!("frame size {size} exceeds limit {}", self.frame_max)));
            }
            let mut payload = vec![0u8; size + 1];
            self.read_exact_with_hb(ctx, &mut payload, deadline, on_cancel_msg, handshake, !handshake)
                .await?;
            let end_byte = payload.pop().unwrap_or(0);
            if end_byte != FRAME_END {
                return Err(bad_frame("missing frame-end octet 0xCE"));
            }
            if frame_type == FRAME_HEARTBEAT {
                let _ = self.write_frame(FRAME_HEARTBEAT, 0, &[]).await;
                continue;
            }
            return Ok(RawFrame { frame_type, channel, payload });
        }
    }

    async fn read_method(
        &mut self,
        ctx: &ConnectorContext<'_>,
        deadline: Option<Instant>,
        on_cancel_msg: &'static str,
        handshake: bool,
    ) -> Result<(u16, u16, u16, Vec<u8>), ConnectorError> {
        loop {
            let f = self.read_frame(ctx, deadline, on_cancel_msg, handshake).await?;
            if f.frame_type != FRAME_METHOD || f.payload.len() < 4 {
                return Err(bad_frame("expected method frame"));
            }
            let class_id = u16::from_be_bytes([f.payload[0], f.payload[1]]);
            let method_id = u16::from_be_bytes([f.payload[2], f.payload[3]]);
            let args = f.payload[4..].to_vec();
            // Job 21d: connection.blocked / unblocked can arrive between any two answers.
            if class_id == CLS_CONN && (method_id == M_CONN_BLOCKED || method_id == M_CONN_UNBLOCKED) {
                continue;
            }
            if class_id == CLS_CONN && method_id == M_CONN_CLOSE {
                let mut r = Reader::new(&args);
                let reply_code = r.u16().unwrap_or(0);
                let reply_text = r.shortstr().unwrap_or_default();
                if !self.close_answered_conn {
                    self.close_answered_conn = true;
                    let _ = tokio::time::timeout(
                        Duration::from_millis(250),
                        self.write_method(0, CLS_CONN, M_CONN_CLOSE_OK, &[]),
                    )
                    .await;
                }
                return Err(classify_amqp_close(reply_code, &reply_text, handshake));
            }
            if class_id == CLS_CH && method_id == M_CH_CLOSE {
                let mut r = Reader::new(&args);
                let reply_code = r.u16().unwrap_or(0);
                let reply_text = r.shortstr().unwrap_or_default();
                self.last_ch_refusal = matches!(reply_code, 403 | 404).then_some(reply_code);
                if !self.close_answered_ch {
                    self.close_answered_ch = true;
                    let _ = tokio::time::timeout(
                        Duration::from_millis(250),
                        self.write_method(f.channel, CLS_CH, M_CH_CLOSE_OK, &[]),
                    )
                    .await;
                }
                return Err(classify_amqp_close(reply_code, &reply_text, false));
            }
            return Ok((f.channel, class_id, method_id, args));
        }
    }

    async fn read_exact_deadline(&mut self, dst: &mut [u8], deadline: Instant) -> bool {
        let mut filled = 0usize;
        while filled < dst.len() {
            let avail = self.rx_buf.len().saturating_sub(self.rx_pos);
            if avail > 0 {
                let take = avail.min(dst.len() - filled);
                dst[filled..filled + take].copy_from_slice(&self.rx_buf[self.rx_pos..self.rx_pos + take]);
                self.rx_pos += take;
                filled += take;
                if self.rx_pos == self.rx_buf.len() {
                    self.rx_buf.clear();
                    self.rx_pos = 0;
                }
                continue;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            match tokio::time::timeout(rem, self.io.read_exact(&mut dst[filled..])).await {
                Ok(Ok(_)) => {
                    self.last_recv = Instant::now();
                    return true;
                }
                _ => return false,
            }
        }
        true
    }

    async fn close_channel_confirmed(&mut self, channel: u16, timeout_ms: u64) -> bool {
        let mut args = Vec::with_capacity(6);
        args.extend_from_slice(&200u16.to_be_bytes());
        args.push(0); // empty reply-text
        args.extend_from_slice(&0u16.to_be_bytes());
        args.extend_from_slice(&0u16.to_be_bytes());
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        if tokio::time::timeout(Duration::from_millis(timeout_ms), self.write_method(channel, CLS_CH, M_CH_CLOSE, &args))
            .await
            .is_err()
        {
            return false;
        }
        let mut refused = false;
        loop {
            let mut hdr = [0u8; 7];
            if !self.read_exact_deadline(&mut hdr, deadline).await {
                return false;
            }
            let ftype = hdr[0];
            let size = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
            if size > self.frame_max.max(FRAME_MAX) {
                return false;
            }
            let mut buf = vec![0u8; size + 1];
            if !self.read_exact_deadline(&mut buf, deadline).await {
                return false;
            }
            if ftype == FRAME_METHOD && buf.len() >= 5 {
                let cid = u16::from_be_bytes([buf[0], buf[1]]);
                let mid = u16::from_be_bytes([buf[2], buf[3]]);
                if cid == CLS_CONN && (mid == M_CONN_BLOCKED || mid == M_CONN_UNBLOCKED) {
                    continue;
                }
                if cid == CLS_CH && mid == M_CH_CLOSE {
                    refused = true;
                    if !self.close_answered_ch {
                        self.close_answered_ch = true;
                        let _ = self.write_method(channel, CLS_CH, M_CH_CLOSE_OK, &[]).await;
                    }
                } else if cid == CLS_CH && mid == M_CH_CLOSE_OK {
                    return !refused;
                } else if cid == CLS_CONN && mid == M_CONN_CLOSE {
                    return false;
                }
            } else if ftype == FRAME_HEARTBEAT {
                let _ = self.write_frame(FRAME_HEARTBEAT, 0, &[]).await;
            }
        }
    }

    async fn close_gracefully(&mut self, channel_open: bool, cancelled: bool) {
        if cancelled {
            return;
        }
        let mut args = Vec::with_capacity(6);
        args.extend_from_slice(&200u16.to_be_bytes());
        args.push(0);
        args.extend_from_slice(&0u16.to_be_bytes());
        args.extend_from_slice(&0u16.to_be_bytes());
        let _ = tokio::time::timeout(Duration::from_millis(CLOSE_TIMEOUT_MS), async {
            if channel_open {
                let _ = self.close_channel_confirmed(1, 1000).await;
            }
            let _ = self.write_method(0, CLS_CONN, M_CONN_CLOSE, &args).await;
            let _ = self.io.shutdown().await;
        })
        .await;
    }
}

fn is_cancelled(ctx: &ConnectorContext<'_>) -> bool {
    ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow())
}

struct RmqCreds<'a> {
    host: &'a str,
    port: u16,
    username: &'a str,
    password: &'a str,
    vhost: &'a str,
    ssl: bool,
    ca_cert: Option<&'a str>,
}

fn read_creds<'a>(ctx: &'a ConnectorContext<'_>) -> Result<RmqCreds<'a>, ConnectorError> {
    let conn = ctx
        .connection
        .ok_or_else(|| ConnectorError::plain("", "rabbitmq", "Missing RabbitMQ credentials"))?;
    if conn.auth_type != "RABBITMQ_USERPASS" {
        return Err(ConnectorError::plain(
            "",
            "rabbitmq",
            format!("Expected RABBITMQ_USERPASS credentials, got {}", conn.auth_type),
        ));
    }
    let host = conn.creds.get("host").and_then(Value::as_str).filter(|s| !s.is_empty())
        .ok_or_else(|| ConnectorError::plain("", "rabbitmq", "Missing host in RabbitMQ credentials"))?;
    let port = match conn.creds.get("port") {
        Some(v @ Value::Number(_)) => super::js_whole_u64(v).and_then(|u| u16::try_from(u).ok()),
        Some(Value::String(s)) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
    .ok_or_else(|| ConnectorError::plain("", "rabbitmq", "Invalid port in RabbitMQ credentials"))?;
    let username = conn.creds.get("username").and_then(Value::as_str)
        .ok_or_else(|| ConnectorError::plain("", "rabbitmq", "Missing username in RabbitMQ credentials"))?;
    let password = conn.creds.get("password").and_then(Value::as_str)
        .ok_or_else(|| ConnectorError::plain("", "rabbitmq", "Missing password in RabbitMQ credentials"))?;
    let vhost = conn.creds.get("vhost").and_then(Value::as_str).unwrap_or("/");
    let ssl = match conn.creds.get("ssl") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    };
    let ca_cert = conn.creds.get("caCert").and_then(Value::as_str).filter(|s| !s.is_empty());
    Ok(RmqCreds { host, port, username, password, vhost, ssl, ca_cert })
}

async fn connect_and_open_channel(
    ctx: &ConnectorContext<'_>,
    creds: &RmqCreds<'_>,
) -> Result<AmqpConn, ConnectorError> {
    let connect_deadline = Instant::now() + Duration::from_millis(RABBITMQ_CONNECT_TIMEOUT_MS);
    let schemes: &[&str] = if creds.ssl { &["amqps", "amqp"] } else { &["amqp", "amqps"] };
    let (io, _addr) = pinned_socket::connect_pinned_io(
        ctx,
        "rabbitmq",
        schemes,
        creds.host,
        creds.port,
        creds.ssl,
        creds.ca_cert,
        Duration::from_millis(RABBITMQ_CONNECT_TIMEOUT_MS),
        || rmq_err("CONNECTOR_API_ERROR", "RabbitMQ connect aborted".into(), false, false, None),
    )
    .await?;

    let now = Instant::now();
    let mut conn = AmqpConn {
        io,
        frame_max: FRAME_MAX,
        heartbeat_secs: 0,
        last_recv: now,
        last_send: now,
        rx_buf: Vec::new(),
        rx_pos: 0,
        close_answered_conn: false,
        close_answered_ch: false,
        last_ch_refusal: None,
    };

    // Send AMQP 0-9-1 protocol header
    conn.io.write_all(AMQP_HEADER).await.map_err(|e| {
        rmq_err("CONNECTOR_NETWORK_ERROR", format!("Socket closed abruptly during opening handshake: {e}"), true, false, Some("ECONNRESET".into()))
    })?;
    conn.io.flush().await.map_err(|e| {
        rmq_err("CONNECTOR_NETWORK_ERROR", format!("Socket closed abruptly during opening handshake: {e}"), true, false, Some("ECONNRESET".into()))
    })?;
    conn.last_send = Instant::now();

    // 1. Wait for connection.start (10,10)
    let (_, cid, mid, _) = conn.read_method(ctx, Some(connect_deadline), "RabbitMQ connect aborted", true).await?;
    if cid != CLS_CONN || mid != M_CONN_START {
        return Err(bad_frame("expected connection.start"));
    }

    // 2. Send connection.start-ok (10,11)
    let mut caps = Map::new();
    caps.insert("authentication_failure_close".into(), Value::Bool(true));
    caps.insert("basic.nack".into(), Value::Bool(true));
    caps.insert("connection.blocked".into(), Value::Bool(true));
    caps.insert("consumer_cancel_notify".into(), Value::Bool(true));
    caps.insert("exchange_exchange_bindings".into(), Value::Bool(true));
    caps.insert("publisher_confirms".into(), Value::Bool(true));
    let mut client_props = Map::new();
    client_props.insert("capabilities".into(), Value::Object(caps));
    client_props.insert("product".into(), Value::String("kineticflux".into()));

    let mut start_ok = Vec::new();
    put_field_table(&mut start_ok, &client_props, 1)?;
    put_shortstr(&mut start_ok, "PLAIN")?;
    let mut auth_resp = Vec::with_capacity(creds.username.len() + creds.password.len() + 2);
    auth_resp.push(0);
    auth_resp.extend_from_slice(creds.username.as_bytes());
    auth_resp.push(0);
    auth_resp.extend_from_slice(creds.password.as_bytes());
    put_longstr(&mut start_ok, &auth_resp);
    put_shortstr(&mut start_ok, "en_US")?;
    conn.write_method(0, CLS_CONN, M_CONN_START_OK, &start_ok).await?;

    // 3. Wait for connection.tune (10,30) (or connection.close 403 on bad password)
    let (_, cid, mid, tune_args) = conn.read_method(ctx, Some(connect_deadline), "RabbitMQ connect aborted", true).await?;
    if cid != CLS_CONN || mid != M_CONN_TUNE {
        return Err(bad_frame("expected connection.tune"));
    }
    let mut tr = Reader::new(&tune_args);
    let srv_ch_max = tr.u16()?;
    let srv_frame_max = tr.u32()? as usize;
    let srv_hb = tr.u16()?;
    let chosen_ch_max = if srv_ch_max == 0 { 2047 } else { srv_ch_max.min(2047) };
    let chosen_frame_max = if srv_frame_max == 0 {
        FRAME_MAX
    } else {
        srv_frame_max.min(FRAME_MAX)
    };
    conn.frame_max = chosen_frame_max;

    // 4. Send connection.tune-ok (10,31)
    let mut tune_ok = Vec::with_capacity(8);
    tune_ok.extend_from_slice(&chosen_ch_max.to_be_bytes());
    tune_ok.extend_from_slice(&(chosen_frame_max as u32).to_be_bytes());
    tune_ok.extend_from_slice(&srv_hb.to_be_bytes());
    conn.write_method(0, CLS_CONN, M_CONN_TUNE_OK, &tune_ok).await?;
    conn.heartbeat_secs = srv_hb;
    conn.last_recv = Instant::now();
    conn.last_send = Instant::now();

    // 5. Send connection.open (10,40)
    let mut open_args = Vec::new();
    put_shortstr(&mut open_args, creds.vhost)?;
    open_args.push(0); // reserved-1
    open_args.push(0); // reserved-2
    conn.write_method(0, CLS_CONN, M_CONN_OPEN, &open_args).await?;

    // 6. Wait for connection.open-ok (10,41)
    let (_, cid, mid, _) = conn.read_method(ctx, Some(connect_deadline), "RabbitMQ connect aborted", true).await?;
    if cid != CLS_CONN || mid != M_CONN_OPEN_OK {
        return Err(bad_frame("expected connection.open-ok"));
    }

    // 7. Open channel 1 (separate 15s deadline matching _connection.ts)
    let ch_deadline = Instant::now() + Duration::from_millis(RABBITMQ_CONNECT_TIMEOUT_MS);
    let mut ch_open = Vec::new();
    ch_open.push(0); // reserved-1 shortstr
    conn.write_method(1, CLS_CH, M_CH_OPEN, &ch_open).await?;
    let (_, cid, mid, _) = conn.read_method(ctx, Some(ch_deadline), "RabbitMQ operation aborted", false).await?;
    if cid != CLS_CH || mid != M_CH_OPEN_OK {
        return Err(bad_frame("expected channel.open-ok"));
    }
    Ok(conn)
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

fn req_str<'a>(inputs: &'a Value, key: &str) -> Result<&'a str, ConnectorError> {
    inputs
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ConnectorError::plain("", "rabbitmq", format!("Missing required input: {key}")))
}

/// Connection check: signs in and opens a channel, as every step does.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let creds = read_creds(ctx)?;
    connect_and_open_channel(ctx, &creds).await?.close_gracefully(true, false).await;
    Ok(())
}

fn run_assert_exchange<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = read_creds(ctx)?;
        let exchange = req_str(ctx.inputs, "exchange")?;
        let ex_type = req_str(ctx.inputs, "type")?;
        let durable = ctx.inputs.get("durable").and_then(Value::as_bool).unwrap_or(true);
        let auto_delete = ctx.inputs.get("autoDelete").and_then(Value::as_bool).unwrap_or(false);

        let mut conn = connect_and_open_channel(ctx, &creds).await?;
        let mut args = Vec::new();
        args.extend_from_slice(&0u16.to_be_bytes()); // ticket
        put_shortstr(&mut args, exchange)?;
        put_shortstr(&mut args, ex_type)?;
        let mut bits = 0u8;
        if durable { bits |= 0x02; }
        if auto_delete { bits |= 0x04; }
        args.push(bits);
        put_field_table(&mut args, &Map::new(), 1)?;

        let res = async {
            conn.write_method(1, CLS_EX, M_EX_DECLARE, &args).await?;
            let (_, cid, mid, _) = conn.read_method(ctx, None, "RabbitMQ operation aborted", false).await?;
            if cid != CLS_EX || mid != M_EX_DECLARE_OK {
                return Err(bad_frame("expected exchange.declare-ok"));
            }
            Ok(json!({ "exchange": exchange }))
        }
        .await;
        conn.close_gracefully(res.is_ok(), is_cancelled(ctx)).await;
        res
    })
}

fn run_assert_queue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = read_creds(ctx)?;
        let queue = req_str(ctx.inputs, "queue")?;
        let durable = ctx.inputs.get("durable").and_then(Value::as_bool).unwrap_or(true);
        let auto_delete = ctx.inputs.get("autoDelete").and_then(Value::as_bool).unwrap_or(false);
        let exclusive = ctx.inputs.get("exclusive").and_then(Value::as_bool).unwrap_or(false);

        let mut q_args = Map::new();
        if let Some(v) = ctx.inputs.get("maxLength").and_then(super::js_whole_i64) {
            q_args.insert("x-max-length".into(), json!(v));
        }
        if let Some(v) = ctx.inputs.get("messageTtl").and_then(super::js_whole_i64) {
            q_args.insert("x-message-ttl".into(), json!(v));
        }
        if let Some(v) = ctx.inputs.get("deadLetterExchange").and_then(Value::as_str) {
            q_args.insert("x-dead-letter-exchange".into(), Value::String(v.to_string()));
        }

        let mut conn = connect_and_open_channel(ctx, &creds).await?;
        let mut args = Vec::new();
        args.extend_from_slice(&0u16.to_be_bytes()); // ticket
        put_shortstr(&mut args, queue)?;
        let mut bits = 0u8;
        if durable { bits |= 0x02; }
        if exclusive { bits |= 0x04; }
        if auto_delete { bits |= 0x08; }
        args.push(bits);
        put_field_table(&mut args, &q_args, 1)?;

        let res = async {
            conn.write_method(1, CLS_Q, M_Q_DECLARE, &args).await?;
            let (_, cid, mid, rargs) = conn.read_method(ctx, None, "RabbitMQ operation aborted", false).await?;
            if cid != CLS_Q || mid != M_Q_DECLARE_OK {
                return Err(bad_frame("expected queue.declare-ok"));
            }
            let mut r = Reader::new(&rargs);
            let qname = r.shortstr()?;
            let msg_count = r.u32()?;
            let cons_count = r.u32()?;
            Ok(json!({
                "queue": qname,
                "messageCount": msg_count,
                "consumerCount": cons_count,
            }))
        }
        .await;
        conn.close_gracefully(res.is_ok(), is_cancelled(ctx)).await;
        res
    })
}

fn run_bind_queue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = read_creds(ctx)?;
        let queue = req_str(ctx.inputs, "queue")?;
        let exchange = req_str(ctx.inputs, "exchange")?;
        let routing_key = ctx.inputs.get("routingKey").and_then(Value::as_str).unwrap_or("");

        let mut conn = connect_and_open_channel(ctx, &creds).await?;
        let mut args = Vec::new();
        args.extend_from_slice(&0u16.to_be_bytes()); // ticket
        put_shortstr(&mut args, queue)?;
        put_shortstr(&mut args, exchange)?;
        put_shortstr(&mut args, routing_key)?;
        args.push(0); // nowait=false
        put_field_table(&mut args, &Map::new(), 1)?;

        let res = async {
            conn.write_method(1, CLS_Q, M_Q_BIND, &args).await?;
            let (_, cid, mid, _) = conn.read_method(ctx, None, "RabbitMQ operation aborted", false).await?;
            if cid != CLS_Q || mid != M_Q_BIND_OK {
                return Err(bad_frame("expected queue.bind-ok"));
            }
            Ok(json!({ "bound": true }))
        }
        .await;
        conn.close_gracefully(res.is_ok(), is_cancelled(ctx)).await;
        res
    })
}

fn run_purge_queue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let confirm_purge = ctx.inputs.get("confirmPurge").and_then(Value::as_bool).unwrap_or(false);
        if !confirm_purge {
            return Err(rmq_err(
                "CONNECTOR_API_ERROR",
                "Purge queue aborted: confirmPurge must be set to true to proceed with this destructive operation.".into(),
                false,
                false,
                None,
            ));
        }
        let creds = read_creds(ctx)?;
        let queue = req_str(ctx.inputs, "queue")?;
        note_observed(ctx);

        let mut conn = connect_and_open_channel(ctx, &creds).await?;
        let mut args = Vec::new();
        args.extend_from_slice(&0u16.to_be_bytes());
        put_shortstr(&mut args, queue)?;
        args.push(0); // nowait=false

        let mut sent_purge = false;
        let res = async {
            // Job 21a: mark write started before the first byte of queue.purge leaves.
            sent_purge = true;
            note_write_started(ctx);
            conn.write_method(1, CLS_Q, M_Q_PURGE, &args).await?;
            let (_, cid, mid, rargs) = conn.read_method(ctx, None, "RabbitMQ operation aborted", false).await?;
            if cid != CLS_Q || mid != M_Q_PURGE_OK {
                return Err(bad_frame("expected queue.purge-ok"));
            }
            let mut r = Reader::new(&rargs);
            let msg_count = r.u32()?;
            Ok(json!({ "messageCount": msg_count }))
        }
        .await;
        let mapped = res.map_err(|mut e| {
            if sent_purge {
                if let Some(rc) = conn.last_ch_refusal {
                    note_write_refused(ctx, rc);
                    return e;
                }
                note_write_applied(ctx);
                if e.code == "CONNECTOR_NETWORK_ERROR" || e.message == "RabbitMQ operation aborted" {
                    return post_send_lost_err(&e.message, "queue.purge");
                }
                e.retryable = false;
                e.repeat_unsafe = true;
            }
            e
        });
        conn.close_gracefully(mapped.is_ok(), is_cancelled(ctx)).await;
        mapped
    })
}

fn run_publish<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = read_creds(ctx)?;
        let exchange = ctx.inputs.get("exchange").and_then(Value::as_str).unwrap_or("");
        let routing_key = req_str(ctx.inputs, "routingKey").or_else(|_| {
            ctx.inputs.get("routingKey").and_then(Value::as_str)
                .ok_or_else(|| ConnectorError::plain("", "rabbitmq", "Missing required input: routingKey"))
        })?;
        let message = ctx.inputs.get("message").and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::plain("", "rabbitmq", "Missing required input: message"))?;
        let content_type = ctx.inputs.get("contentType").and_then(Value::as_str).unwrap_or("application/json");
        let headers = ctx.inputs.get("headers").and_then(Value::as_object);
        let persistent = ctx.inputs.get("persistent").and_then(Value::as_bool).unwrap_or(true);
        let mandatory = ctx.inputs.get("failWhenUnroutable").and_then(Value::as_bool).unwrap_or(true);
        let delivery_mode: u8 = if persistent { 2 } else { 1 };
        let body = message.as_bytes();
        note_observed(ctx);

        let mut conn = connect_and_open_channel(ctx, &creds).await?;

        // 1. Enable publisher confirms BEFORE sending basic.publish.
        if let Err(e) = async {
            conn.write_method(1, CLS_CONFIRM, M_CONFIRM_SELECT, &[0u8]).await?;
            let (_, cid, mid, _) = conn.read_method(ctx, None, "RabbitMQ operation aborted", false).await?;
            if cid != CLS_CONFIRM || mid != M_CONFIRM_SELECT_OK {
                return Err(bad_frame("expected confirm.select-ok"));
            }
            Ok::<(), ConnectorError>(())
        }
        .await
        {
            conn.close_gracefully(false, is_cancelled(ctx)).await;
            return Err(e);
        }

        // 2. Send basic.publish + content header + body chunk(s).
        let mut pub_args = Vec::new();
        pub_args.extend_from_slice(&0u16.to_be_bytes());
        put_shortstr(&mut pub_args, exchange)?;
        put_shortstr(&mut pub_args, routing_key)?;
        let bits: u8 = if mandatory { 0x01 } else { 0x00 };
        pub_args.push(bits);
        let hdr_payload = encode_basic_properties(body.len(), content_type, delivery_mode, headers)?;

        // Job 21a: mark write started before the first byte of basic.publish leaves.
        // Every outcome afterwards except a proven channel 403/404 counts as sent.
        note_write_started(ctx);
        let send_res = async {
            conn.write_method(1, CLS_BASIC, M_BASIC_PUBLISH, &pub_args).await?;
            conn.write_frame(FRAME_HEADER, 1, &hdr_payload).await?;
            let chunk_max = conn.frame_max.saturating_sub(8).max(1);
            if !body.is_empty() {
                for chunk in body.chunks(chunk_max) {
                    conn.write_frame(FRAME_BODY, 1, chunk).await?;
                }
            }
            Ok::<(), ConnectorError>(())
        }
        .await;
        if let Err(e) = send_res {
            note_write_applied(ctx);
            conn.close_gracefully(false, is_cancelled(ctx)).await;
            return Err(post_send_lost_err(&e.message, "basic.publish"));
        }

        // 3. Wait for basic.ack / basic.nack, capturing any preceding basic.return.
        // Job 21b: no 30s total deadline; ends on heartbeat silence (2x interval) or cancel.
        let mut unroutable = false;
        let wait_res = async {
            loop {
                let f = conn.read_frame(ctx, None, "RabbitMQ operation aborted", false).await?;
                if f.frame_type != FRAME_METHOD || f.payload.len() < 4 {
                    continue;
                }
                let cid = u16::from_be_bytes([f.payload[0], f.payload[1]]);
                let mid = u16::from_be_bytes([f.payload[2], f.payload[3]]);
                let args = &f.payload[4..];
                if cid == CLS_CONN && (mid == M_CONN_BLOCKED || mid == M_CONN_UNBLOCKED) {
                    continue;
                }
                if cid == CLS_CONN && mid == M_CONN_CLOSE {
                    let mut r = Reader::new(args);
                    let rc = r.u16().unwrap_or(0);
                    let rt = r.shortstr().unwrap_or_default();
                    return Err(classify_amqp_close(rc, &rt, false));
                }
                if cid == CLS_CH && mid == M_CH_CLOSE {
                    let mut r = Reader::new(args);
                    let rc = r.u16().unwrap_or(0);
                    let rt = r.shortstr().unwrap_or_default();
                    conn.last_ch_refusal = matches!(rc, 403 | 404).then_some(rc);
                    return Err(classify_amqp_close(rc, &rt, false));
                }
                if cid == CLS_BASIC && mid == M_BASIC_RETURN {
                    unroutable = true;
                    // Broker immediately follows basic.return with content header + body frame(s).
                    let hdr_f = conn.read_frame(ctx, None, "RabbitMQ operation aborted", false).await?;
                    if hdr_f.frame_type == FRAME_HEADER {
                        let (ret_size, _) = decode_basic_properties(&hdr_f.payload)?;
                        let mut got = 0u64;
                        while got < ret_size {
                            let bf = conn.read_frame(ctx, None, "RabbitMQ operation aborted", false).await?;
                            if bf.frame_type != FRAME_BODY || bf.payload.is_empty() {
                                return Err(bad_frame("invalid basic.return body frame"));
                            }
                            got = got.saturating_add(bf.payload.len() as u64);
                        }
                    }
                    continue;
                }
                if cid == CLS_BASIC && mid == M_BASIC_ACK {
                    let mut r = Reader::new(args);
                    let tag = r.u64()?;
                    // runner-178-03: refuse confirms for messages never published.
                    if tag != 1 {
                        return Err(rmq_err(
                            "CONNECTOR_API_ERROR",
                            format!("RabbitMQ broker sent an invalid confirm: delivery tag {tag}, but 1 message(s) were published"),
                            false,
                            true,
                            None,
                        ));
                    }
                    if unroutable {
                        let where_txt = if exchange.is_empty() {
                            format!("there is no queue named \"{routing_key}\"")
                        } else {
                            format!("the exchange \"{exchange}\" has none for the routing key \"{routing_key}\"")
                        };
                        return Err(rmq_err(
                            "CONNECTOR_API_ERROR",
                            format!("RabbitMQ found no queue for the message: {where_txt}. An exchange that delivers later (type x-delayed-message) says so too, although it delivers the message: for such an exchange, switch off \"Fail when no queue takes the message\" before you run the step again."),
                            false,
                            true,
                            None,
                        ));
                    }
                    return Ok(json!({ "published": true }));
                }
                if cid == CLS_BASIC && mid == M_BASIC_NACK {
                    let mut r = Reader::new(args);
                    let tag = r.u64()?;
                    if tag != 1 {
                        return Err(rmq_err(
                            "CONNECTOR_API_ERROR",
                            format!("RabbitMQ broker sent an invalid confirm: delivery tag {tag}, but 1 message(s) were published"),
                            false,
                            true,
                            None,
                        ));
                    }
                    return Err(rmq_err("CONNECTOR_API_ERROR", "Message nacked by RabbitMQ broker".into(), false, true, None));
                }
            }
        }
        .await;
        let mapped = wait_res.map_err(|mut e| {
            if let Some(rc) = conn.last_ch_refusal {
                note_write_refused(ctx, rc);
                return e;
            }
            note_write_applied(ctx);
            if e.code == "CONNECTOR_NETWORK_ERROR" || e.message == "RabbitMQ operation aborted" {
                return post_send_lost_err(&e.message, "basic.publish");
            }
            e.retryable = false;
            e.repeat_unsafe = true;
            e
        });
        conn.close_gracefully(mapped.is_ok(), is_cancelled(ctx)).await;
        mapped
    })
}

fn run_get_messages<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = read_creds(ctx)?;
        let queue = req_str(ctx.inputs, "queue")?;
        let limit = ctx.inputs.get("count").and_then(super::js_whole_i64).unwrap_or(1).clamp(1, 100) as usize;
        note_observed(ctx);

        let mut conn = connect_and_open_channel(ctx, &creds).await?;
        let mut lease = ctx
            .http_opts
            .memory_budget
            .as_ref()
            .map(|(b, rid)| MemoryLease::empty(b.clone(), *rid));

        let mut collected: Vec<Value> = Vec::new();
        let mut last_delivery_tag: Option<u64> = None;
        let mut total_bytes = 0usize;
        let mut acknowledged = 0usize;

        let read_res = async {
            let mut i = 0usize;
            while i < limit && total_bytes < MAX_BATCH_BYTES {
                i += 1;
                let mut gargs = Vec::new();
                gargs.extend_from_slice(&0u16.to_be_bytes());
                put_shortstr(&mut gargs, queue)?;
                gargs.push(0); // noAck = false
                conn.write_method(1, CLS_BASIC, M_BASIC_GET, &gargs).await?;

                let (_, cid, mid, rargs) = conn.read_method(ctx, None, "RabbitMQ operation aborted", false).await?;
                if cid == CLS_BASIC && mid == M_BASIC_GET_EMPTY {
                    break;
                }
                if cid != CLS_BASIC || mid != M_BASIC_GET_OK {
                    return Err(bad_frame("expected basic.get-ok or basic.get-empty"));
                }
                let mut r = Reader::new(&rargs);
                let delivery_tag = r.u64()?;
                let redelivered = r.u8()? != 0;
                let exchange = r.shortstr()?;
                let routing_key = r.shortstr()?;
                let message_count = r.u32()?;

                let hdr_frame = conn.read_frame(ctx, None, "RabbitMQ operation aborted", false).await?;
                if hdr_frame.frame_type != FRAME_HEADER {
                    return Err(bad_frame("expected content header frame"));
                }
                let (declared_size, props) = decode_basic_properties(&hdr_frame.payload)?;

                if declared_size > MAX_MESSAGE_BYTES {
                    let too_large = too_large_message(declared_size);
                    if last_delivery_tag.is_none() {
                        return Err(rmq_err("CONNECTOR_API_ERROR", too_large, false, false, None));
                    }
                    // Skip oversized body without holding it, then ack prior messages safely (runner-178-12).
                    let mut skipped = 0u64;
                    while skipped < declared_size {
                        let bf = conn.read_frame(ctx, None, "RabbitMQ operation aborted", false).await?;
                        if bf.frame_type != FRAME_BODY || bf.payload.is_empty() {
                            return Err(bad_frame("RabbitMQ broker sent an empty body frame"));
                        }
                        skipped = skipped.checked_add(bf.payload.len() as u64)
                            .filter(|&u| u <= declared_size)
                            .ok_or_else(|| bad_frame(&format!("RabbitMQ broker sent more than the declared {declared_size} body bytes")))?;
                    }
                    // Job 21e: emit warning matching Node.
                    emit_warn(
                        ctx.vertex_id,
                        &format!(
                            "Stopped before the next message in queue \"{queue}\", which the next run will fail on. {too_large}"
                        ),
                    );
                    break;
                }

                // Read body incrementally (never pre-allocate declared_size alone).
                let mut body = Vec::new();
                while (body.len() as u64) < declared_size {
                    let bf = conn.read_frame(ctx, None, "RabbitMQ operation aborted", false).await?;
                    if bf.frame_type != FRAME_BODY {
                        return Err(bad_frame("expected content body frame"));
                    }
                    if bf.payload.is_empty() {
                        return Err(rmq_err("CONNECTOR_API_ERROR", "RabbitMQ broker sent an empty body frame".into(), false, false, None));
                    }
                    let new_len = (body.len() as u64) + (bf.payload.len() as u64);
                    if new_len > declared_size {
                        return Err(rmq_err(
                            "CONNECTOR_API_ERROR",
                            format!("RabbitMQ broker sent more than the declared {declared_size} body bytes"),
                            false,
                            false,
                            None,
                        ));
                    }
                    if let Some(ref mut l) = lease {
                        if l.try_grow(bf.payload.len()).is_err() {
                            return Err(rmq_err("CONNECTOR_API_ERROR", "RabbitMQ batch exceeded memory budget".into(), false, false, None));
                        }
                    }
                    body.extend_from_slice(&bf.payload);
                }

                last_delivery_tag = Some(delivery_tag);
                total_bytes = total_bytes.saturating_add(body.len());
                collected.push(json!({
                    "content": String::from_utf8_lossy(&body).into_owned(),
                    "fields": {
                        "deliveryTag": delivery_tag,
                        "redelivered": redelivered,
                        "exchange": exchange,
                        "routingKey": routing_key,
                        "messageCount": message_count,
                    },
                    "properties": props,
                }));
            }

            if let Some(last_tag) = last_delivery_tag {
                let mut ack_args = Vec::with_capacity(9);
                ack_args.extend_from_slice(&last_tag.to_be_bytes());
                ack_args.push(1); // multiple = true
                // Job 21a: mark write started before the first byte of basic.ack leaves.
                acknowledged = collected.len();
                note_write_started(ctx);
                conn.write_method(1, CLS_BASIC, M_BASIC_ACK, &ack_args).await?;
                let confirmed = conn.close_channel_confirmed(1, CONFIRM_TIMEOUT_MS).await;
                if !confirmed {
                    // Job 21e: emit warning matching Node.
                    emit_warn(
                        ctx.vertex_id,
                        &format!(
                            "RabbitMQ did not confirm the acknowledgement of {} message(s) from queue \"{queue}\". They may be delivered again.",
                            collected.len()
                        ),
                    );
                }
                conn.close_gracefully(false, is_cancelled(ctx)).await;
            } else {
                conn.close_gracefully(true, is_cancelled(ctx)).await;
            }
            Ok(json!({ "messages": collected }))
        }
        .await;

        match read_res {
            Ok(v) => Ok(v),
            Err(e) => {
                conn.close_gracefully(false, is_cancelled(ctx)).await;
                let mut described = describe_get_failure(e, queue, acknowledged);
                if acknowledged > 0 {
                    if let Some(rc) = conn.last_ch_refusal {
                        note_write_refused(ctx, rc);
                    } else {
                        note_write_applied(ctx);
                        described.repeat_unsafe = true;
                        described.retryable = false;
                    }
                }
                Err(described)
            }
        }
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        ConnectorStepEntry {
            component_id: "rabbitmq.rabbitmq-assert-exchange",
            version: 1,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Idempotent),
            event_filter: None,
            runner: ConnectorRunner::Native(run_assert_exchange),
        },
        ConnectorStepEntry {
            component_id: "rabbitmq.rabbitmq-assert-queue",
            version: 1,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Idempotent),
            event_filter: None,
            runner: ConnectorRunner::Native(run_assert_queue),
        },
        ConnectorStepEntry {
            component_id: "rabbitmq.rabbitmq-bind-queue",
            version: 1,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Idempotent),
            event_filter: None,
            runner: ConnectorRunner::Native(run_bind_queue),
        },
        ConnectorStepEntry {
            component_id: "rabbitmq.rabbitmq-get-messages",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Unsafe),
            event_filter: None,
            runner: ConnectorRunner::Native(run_get_messages),
        },
        ConnectorStepEntry {
            component_id: "rabbitmq.rabbitmq-publish",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Unsafe),
            event_filter: None,
            runner: ConnectorRunner::Native(run_publish),
        },
        ConnectorStepEntry {
            component_id: "rabbitmq.rabbitmq-purge-queue",
            version: 1,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Unsafe),
            event_filter: None,
            runner: ConnectorRunner::Native(run_purge_queue),
        },
    ]
}
