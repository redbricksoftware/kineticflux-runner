//! Pure-Rust MongoDB `OP_MSG` wire client over `g17::pinned_socket`.
//!
//! Guarantees:
//! - Every TCP/TLS connection passes through `pinned_socket::connect_pinned_io`
//!   (exclusive `caCert`, multi-address fallback, cancel-aware DNS/TCP/TLS, zero plaintext fallback).
//! - Streaming 4-byte `messageLength` validation BEFORE allocating or reading payload.
//! - `OP_COMPRESSED` is refused (never negotiated).
//! - Replica-set member guard validates every advertised `hosts`/`passives`/`arbiters`/`primary`
//!   against `is_member_address` and `pinned_socket::resolve_and_pin_addrs` before connecting.
//! - Exact SCRAM-SHA-256 / SCRAM-SHA-1 / PLAIN auth with `MAX_SCRAM_ITERATIONS` enforced
//!   pre-PBKDF2, PBKDF2 run on `spawn_blocking` (Job 20f), and required constant-time server
//!   signature `v=` verification (Job 20e).
//! - Server selection waits up to `serverSelectionTimeoutMS` across elections (Job 20d) and
//!   honors `readPreference`, `readPreferenceTags`, `maxStalenessSeconds`, and the driver's
//!   `directConnection=true` -> `$readPreference: { mode: "primaryPreferred" }` rule (Job 20b).
//! - `retryReads` and `retryWrites` (with `lsid` + `txnNumber` for single-doc writes on replica
//!   set / mongos) retry once on retryable codes or lost connections before giving up (Job 20c).
//! - `getMore` omits `maxTimeMS` while enforcing the local deadline (Job 20a).
//! - Exact `EffectScope` write tracking: pre-send errors are retryable; post-send lost connections
//!   on unsafe writes (after any eligible retryable-write retry) call `note_write_applied()`, set
//!   `repeat_unsafe: true, retryable: false`, and warn that the write may have happened.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use futures_util::stream::{FuturesUnordered, StreamExt};
use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
use ring::hmac;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unicode_normalization::UnicodeNormalization as _;

use crate::connectors::groups::g17::pinned_socket::{self, PinnedIo};
use crate::connectors::groups::g6b::mailchimp::md5_hex;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::ConnectorContext;
use crate::memory_budget::MemoryLease;

use super::bson::{
    bson_to_node_json, check_framing, check_reply, decoded_bytes, doc_get, encode_document,
    extract_raw_batch_docs, extract_raw_cursor_id, invalid_reply, BsonValue, HEADER_LEN,
    MAX_HANDSHAKE_REPLY, MAX_OTHER_REPLY, MAX_QUERY_REPLY, MAX_SCRAM_ITERATIONS, MB,
    OP_COMPRESSED, OP_MSG,
};
use super::uri::{is_member_address, ParsedMongoUri, WriteConcernW};
use super::{map_seed_ssrf_err, redact_mongo_credentials, wrap_mongo_error};

pub const QUERY_DEADLINE_MS: u64 = 300_000;
const MAX_EMPTY_BATCHES: usize = 1000;
const CLOSE_TIMEOUT_MS: u64 = 5_000;
const CANCEL_KILL_TIMEOUT_MS: u64 = 250;
const SELECTION_RETRY_MS: u64 = 150;
const MAX_TIME_EXPIRED: i64 = 50;

static NEXT_REQ_ID: AtomicI32 = AtomicI32::new(1);

fn max_result_bytes() -> usize {
    std::env::var("MONGODB_MAX_RESULT_BYTES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(25 * MB)
}

fn net_err(msg: String, repeat_unsafe: bool) -> ConnectorError {
    let redacted = redact_mongo_credentials(&msg);
    ConnectorError {
        code: "CONNECTOR_NETWORK_ERROR".to_string(),
        vendor: "mongodb".to_string(),
        message: format!("MongoDB network error — check host reachability and firewall rules. {redacted}"),
        retryable: !repeat_unsafe,
        repeat_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn post_send_lost_err(detail: &str, is_unsafe: bool) -> ConnectorError {
    if is_unsafe {
        let redacted = redact_mongo_credentials(detail);
        ConnectorError {
            code: "CONNECTOR_NETWORK_ERROR".to_string(),
            vendor: "mongodb".to_string(),
            message: format!(
                "MongoDB network error — connection lost after the write was sent; the write may have happened. {redacted}"
            ),
            retryable: false,
            repeat_unsafe: true,
            status: None,
            retry_after_ms: None,
            vendor_error: None,
        }
    } else {
        net_err(detail.to_string(), false)
    }
}

fn query_aborted_err() -> ConnectorError {
    ConnectorError {
        code: "CONNECTOR_API_ERROR".to_string(),
        vendor: "mongodb".to_string(),
        message: "MongoDB query aborted".to_string(),
        retryable: false,
        repeat_unsafe: false,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn api_err(msg: String, retryable: bool, repeat_unsafe: bool) -> ConnectorError {
    ConnectorError {
        code: "CONNECTOR_API_ERROR".to_string(),
        vendor: "mongodb".to_string(),
        message: redact_mongo_credentials(&msg),
        retryable,
        repeat_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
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

fn is_refused_server_code(code: Option<i64>, one_document: bool) -> bool {
    match code {
        Some(13) => true,
        Some(9 | 121 | 11000) if one_document => true,
        _ => false,
    }
}

fn is_retryable_read_error(se: &ServerError) -> bool {
    if se.labels.iter().any(|l| l == "ResetPool" || l == "RetryableWriteError") {
        return true;
    }
    matches!(
        se.code,
        Some(6 | 7 | 89 | 91 | 134 | 189 | 262 | 9001 | 10107 | 11600 | 11602 | 13435 | 13436)
    )
}

fn is_retryable_write_error(se: &ServerError) -> bool {
    if se.labels.iter().any(|l| l == "RetryableWriteError") {
        return true;
    }
    matches!(
        se.code,
        Some(6 | 7 | 89 | 91 | 189 | 262 | 9001 | 10107 | 11600 | 11602 | 13435 | 13436)
    )
}

fn max_reply_for(command_name: &str) -> usize {
    if matches!(command_name, "find" | "getMore" | "aggregate") {
        MAX_QUERY_REPLY
    } else if matches!(command_name, "hello" | "ismaster" | "saslStart" | "saslContinue") {
        MAX_HANDSHAKE_REPLY
    } else {
        MAX_OTHER_REPLY
    }
}

fn generate_lsid() -> BsonValue {
    let mut id = [0u8; 16];
    let _ = SystemRandom::new().fill(&mut id);
    BsonValue::Document(vec![("id".to_string(), BsonValue::Binary(0x04, id.to_vec()))])
}

#[derive(Clone, Debug)]
struct ServerInfo {
    is_writable_primary: bool,
    is_secondary: bool,
    set_name: Option<String>,
    is_sharded: bool,
    max_wire_version: i64,
    tags: Vec<(String, String)>,
    last_write_ms: Option<i64>,
    heartbeat_ms: i64,
}

impl ServerInfo {
    fn from_hello(doc: &[(String, BsonValue)]) -> Self {
        let is_writable_primary = doc_get(doc, "isWritablePrimary")
            .or_else(|| doc_get(doc, "ismaster"))
            .is_some_and(BsonValue::is_truthy);
        let is_secondary = doc_get(doc, "secondary").is_some_and(BsonValue::is_truthy);
        let set_name = doc_get(doc, "setName").and_then(BsonValue::as_str).map(str::to_string);
        let is_sharded = doc_get(doc, "msg").and_then(BsonValue::as_str) == Some("isdbgrid");
        let max_wire_version = doc_get(doc, "maxWireVersion").and_then(BsonValue::as_i64).unwrap_or(0);
        let tags = doc_get(doc, "tags")
            .and_then(BsonValue::as_doc)
            .map(|d| {
                d.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let last_write_ms = doc_get(doc, "lastWrite")
            .and_then(BsonValue::as_doc)
            .and_then(|lw| doc_get(lw, "lastWriteDate"))
            .and_then(|v| match v {
                BsonValue::DateTime(ms) => Some(*ms),
                _ => None,
            });
        Self {
            is_writable_primary,
            is_secondary,
            set_name,
            is_sharded,
            max_wire_version,
            tags,
            last_write_ms,
            heartbeat_ms: 10_000,
        }
    }

    fn is_standalone(&self) -> bool {
        self.set_name.is_none() && !self.is_sharded
    }

    fn supports_retryable_writes(&self) -> bool {
        (self.set_name.is_some() || self.is_sharded) && self.max_wire_version >= 6
    }

    fn matches_tag_set(&self, tag_set: &[(String, String)]) -> bool {
        tag_set
            .iter()
            .all(|(k, v)| self.tags.iter().any(|(tk, tv)| tk == k && tv == v))
    }

    fn matches_tags(&self, tag_sets: &[Vec<(String, String)>]) -> bool {
        if tag_sets.is_empty() {
            return true;
        }
        tag_sets.iter().any(|ts| self.matches_tag_set(ts))
    }
}

/// Exact port of `runner/node_modules/mongodb/lib/cmap/connection.js:206-232`.
fn build_read_preference_bson(uri: &ParsedMongoUri, info: &ServerInfo) -> Option<BsonValue> {
    if info.is_standalone() {
        return None;
    }
    let mode = uri.read_preference.as_deref().unwrap_or("primary");
    if !info.is_sharded && !uri.load_balanced && uri.direct_connection && mode == "primary" {
        return Some(BsonValue::Document(vec![(
            "mode".to_string(),
            BsonValue::String("primaryPreferred".to_string()),
        )]));
    }
    if mode == "primary" {
        return None;
    }
    let mut doc = vec![("mode".to_string(), BsonValue::String(mode.to_string()))];
    if !uri.read_preference_tags.is_empty() {
        let arr = uri
            .read_preference_tags
            .iter()
            .map(|set| {
                BsonValue::Document(
                    set.iter()
                        .map(|(k, v)| (k.clone(), BsonValue::String(v.clone())))
                        .collect(),
                )
            })
            .collect();
        doc.push(("tags".to_string(), BsonValue::Array(arr)));
    }
    if let Some(ms) = uri.max_staleness_seconds {
        doc.push(("maxStalenessSeconds".to_string(), BsonValue::Int64(ms)));
    }
    Some(BsonValue::Document(doc))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectPurpose {
    Write,
    Read,
}

struct MongoConn {
    io: Box<dyn PinnedIo>,
    addr: SocketAddr,
    socket_timeout: Duration,
    info: ServerInfo,
}

impl MongoConn {
    async fn send_op_msg_raw(
        &mut self,
        ctx: &ConnectorContext<'_>,
        doc: &[(String, BsonValue)],
        command_name: &str,
        deadline: Option<Instant>,
        cancellable: bool,
    ) -> Result<(Vec<u8>, bool), IoOutcome> {
        let req_id = NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed);
        let bson_body = encode_document(doc).map_err(|e| IoOutcome::Other(e, false))?;
        let total_len = (HEADER_LEN + 5 + bson_body.len()) as i32;

        let mut frame = Vec::with_capacity(total_len as usize);
        frame.extend_from_slice(&total_len.to_le_bytes());
        frame.extend_from_slice(&req_id.to_le_bytes());
        frame.extend_from_slice(&0i32.to_le_bytes()); // responseTo
        frame.extend_from_slice(&OP_MSG.to_le_bytes());
        frame.extend_from_slice(&0u32.to_le_bytes()); // flagBits
        frame.push(0u8); // section kind 0
        frame.extend_from_slice(&bson_body);

        let (write_timeout, limit_secs) = self.effective_timeout(deadline);
        let write_fut = tokio::time::timeout(write_timeout, async {
            self.io.write_all(&frame).await?;
            self.io.flush().await
        });
        let write_res = if cancellable {
            pinned_socket::race_cancel(&ctx.cancel_rx, write_fut, || IoOutcome::Cancelled(false)).await
        } else {
            Ok(write_fut.await)
        };
        match write_res {
            Err(e) => return Err(e),
            Ok(Err(_)) => {
                return Err(IoOutcome::Timeout(
                    true,
                    limit_secs,
                    format!("connection 1 to {} timed out", self.addr),
                ));
            }
            Ok(Ok(Err(e))) => {
                return Err(IoOutcome::Lost(true, self.format_io_err(e)));
            }
            Ok(Ok(Ok(()))) => {}
        }

        // Read 4-byte messageLength FIRST before allocating or reading payload.
        let max_reply = max_reply_for(command_name);
        let mut len_buf = [0u8; 4];
        self.read_exact_guarded(ctx, &mut len_buf, deadline, cancellable, true).await?;
        let msg_len = i32::from_le_bytes(len_buf);
        if msg_len < HEADER_LEN as i32 {
            return Err(IoOutcome::Other(invalid_reply("the message is not valid"), true));
        }
        let msg_len_usize = msg_len as usize;
        if msg_len_usize > max_reply {
            return Err(IoOutcome::Other(invalid_reply("it is too large"), true));
        }

        let mut msg = vec![0u8; msg_len_usize];
        msg[0..4].copy_from_slice(&len_buf);
        self.read_exact_guarded(ctx, &mut msg[4..], deadline, cancellable, true).await?;

        let response_to = i32::from_le_bytes(msg[8..12].try_into().unwrap());
        let op_code = i32::from_le_bytes(msg[12..16].try_into().unwrap());
        if op_code == OP_COMPRESSED {
            return Err(IoOutcome::Other(
                invalid_reply("it is compressed in a way that was not agreed on"),
                true,
            ));
        }
        if response_to != req_id {
            return Err(IoOutcome::Other(invalid_reply("the message is not valid"), true));
        }
        let raw_doc = check_framing(op_code, &msg)
            .map_err(|e| IoOutcome::Other(e, true))?
            .to_vec();
        Ok((raw_doc, true))
    }

    async fn read_exact_guarded(
        &mut self,
        ctx: &ConnectorContext<'_>,
        buf: &mut [u8],
        deadline: Option<Instant>,
        cancellable: bool,
        sent: bool,
    ) -> Result<(), IoOutcome> {
        let (timeout, limit_secs) = self.effective_timeout(deadline);
        let fut = tokio::time::timeout(timeout, self.io.read_exact(buf));
        let res = if cancellable {
            pinned_socket::race_cancel(&ctx.cancel_rx, fut, || IoOutcome::Cancelled(sent)).await
        } else {
            Ok(fut.await)
        };
        match res {
            Err(e) => Err(e),
            Ok(Err(_)) => Err(IoOutcome::Timeout(
                sent,
                limit_secs,
                format!("connection 1 to {} timed out", self.addr),
            )),
            Ok(Ok(Err(e))) => Err(IoOutcome::Lost(sent, self.format_io_err(e))),
            Ok(Ok(Ok(_))) => Ok(()),
        }
    }

    fn effective_timeout(&self, deadline: Option<Instant>) -> (Duration, u64) {
        match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem <= self.socket_timeout {
                    let secs = (rem.as_secs_f64()).round().max(1.0) as u64;
                    (rem.max(Duration::from_millis(1)), secs)
                } else {
                    let secs = (self.socket_timeout.as_secs_f64()).round().max(1.0) as u64;
                    (self.socket_timeout, secs)
                }
            }
            None => (
                self.socket_timeout,
                (self.socket_timeout.as_secs_f64()).round().max(1.0) as u64,
            ),
        }
    }

    fn format_io_err(&self, e: std::io::Error) -> String {
        match e.kind() {
            std::io::ErrorKind::UnexpectedEof => format!("connection 1 to {} closed", self.addr),
            std::io::ErrorKind::ConnectionReset => format!("read ECONNRESET {}", self.addr),
            std::io::ErrorKind::TimedOut => format!("connection 1 to {} timed out", self.addr),
            _ => format!("connection 1 to {} closed: {e}", self.addr),
        }
    }

    async fn command_doc(
        &mut self,
        ctx: &ConnectorContext<'_>,
        command_name: &str,
        doc: Vec<(String, BsonValue)>,
        deadline: Option<Instant>,
        cancellable: bool,
    ) -> Result<Vec<(String, BsonValue)>, IoOutcome> {
        let (raw_doc, sent) = self
            .send_op_msg_raw(ctx, &doc, command_name, deadline, cancellable)
            .await?;
        match check_reply(command_name, &raw_doc) {
            Ok(Some(decoded)) => Ok(decoded),
            Ok(None) => Err(IoOutcome::Other(invalid_reply("the message is not valid"), sent)),
            Err(e) => Err(IoOutcome::Other(e, sent)),
        }
    }

    async fn best_effort_end_session(&mut self, lsid: &BsonValue, cancelled: bool) {
        if cancelled {
            return;
        }
        let req_id = NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed);
        let cmd = vec![
            ("endSessions".to_string(), BsonValue::Array(vec![lsid.clone()])),
            ("$db".to_string(), BsonValue::String("admin".to_string())),
        ];
        let Ok(body) = encode_document(&cmd) else { return };
        let total = (HEADER_LEN + 5 + body.len()) as i32;
        let mut frame = Vec::with_capacity(total as usize);
        frame.extend_from_slice(&total.to_le_bytes());
        frame.extend_from_slice(&req_id.to_le_bytes());
        frame.extend_from_slice(&0i32.to_le_bytes());
        frame.extend_from_slice(&OP_MSG.to_le_bytes());
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.push(0);
        frame.extend_from_slice(&body);
        let _ = tokio::time::timeout(Duration::from_millis(CLOSE_TIMEOUT_MS), async {
            let _ = self.io.write_all(&frame).await;
            let _ = self.io.flush().await;
            let mut hdr = [0u8; 4];
            if self.io.read_exact(&mut hdr).await.is_ok() {
                let l = i32::from_le_bytes(hdr) as usize;
                if (HEADER_LEN..=MAX_OTHER_REPLY).contains(&l) {
                    let mut rest = vec![0u8; l - 4];
                    let _ = self.io.read_exact(&mut rest).await;
                }
            }
        })
        .await;
    }

    async fn best_effort_kill_cursor(&mut self, db: &str, collection: &str, cursor_id: i64, timeout_ms: u64) {
        if cursor_id == 0 {
            return;
        }
        let req_id = NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed);
        let cmd = vec![
            ("killCursors".to_string(), BsonValue::String(collection.to_string())),
            ("cursors".to_string(), BsonValue::Array(vec![BsonValue::Int64(cursor_id)])),
            ("$db".to_string(), BsonValue::String(db.to_string())),
        ];
        let Ok(body) = encode_document(&cmd) else { return };
        let total = (HEADER_LEN + 5 + body.len()) as i32;
        let mut frame = Vec::with_capacity(total as usize);
        frame.extend_from_slice(&total.to_le_bytes());
        frame.extend_from_slice(&req_id.to_le_bytes());
        frame.extend_from_slice(&0i32.to_le_bytes());
        frame.extend_from_slice(&OP_MSG.to_le_bytes());
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.push(0);
        frame.extend_from_slice(&body);
        let _ = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
            let _ = self.io.write_all(&frame).await;
            let _ = self.io.flush().await;
            let mut hdr = [0u8; 4];
            if self.io.read_exact(&mut hdr).await.is_ok() {
                let l = i32::from_le_bytes(hdr) as usize;
                if (HEADER_LEN..=MAX_OTHER_REPLY).contains(&l) {
                    let mut rest = vec![0u8; l - 4];
                    let _ = self.io.read_exact(&mut rest).await;
                }
            }
        })
        .await;
    }
}

enum IoOutcome {
    Lost(bool, String),
    Timeout(bool, u64, String),
    Cancelled(bool),
    Other(ConnectorError, bool),
}

fn outcome_to_pre_send_err(out: IoOutcome, cancel_is_query_abort: bool) -> ConnectorError {
    match out {
        IoOutcome::Lost(_, msg) | IoOutcome::Timeout(_, _, msg) => net_err(msg, false),
        IoOutcome::Cancelled(_) => {
            if cancel_is_query_abort {
                query_aborted_err()
            } else {
                api_err("MongoDB operation aborted".to_string(), false, false)
            }
        }
        IoOutcome::Other(e, _) => e,
    }
}

struct ServerError {
    code: Option<i64>,
    code_name: Option<String>,
    message: String,
    labels: Vec<String>,
    is_write_concern: bool,
}

impl ServerError {
    fn into_connector_err(self, one_document: bool, ctx: &ConnectorContext<'_>, is_unsafe: bool) -> ConnectorError {
        let mut err = wrap_mongo_error(self.code, self.code_name.as_deref(), &self.message);
        if !self.is_write_concern && is_refused_server_code(self.code, one_document) {
            err.retryable = false;
            err.repeat_unsafe = false;
        } else if is_unsafe {
            note_write_applied(ctx);
            err.retryable = false;
            err.repeat_unsafe = true;
        }
        err
    }
}

fn extract_labels(doc: &[(String, BsonValue)]) -> Vec<String> {
    doc_get(doc, "errorLabels")
        .and_then(BsonValue::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

fn check_server_ok(doc: &[(String, BsonValue)]) -> Result<(), ServerError> {
    let ok = doc_get(doc, "ok").and_then(BsonValue::as_f64).unwrap_or(0.0);
    let has_wce = doc_get(doc, "writeConcernError").is_some_and(|v| v.as_doc().is_some());
    let top_labels = extract_labels(doc);
    if ok != 0.0 && !has_wce {
        return Ok(());
    }
    if has_wce {
        if let Some(wce) = doc_get(doc, "writeConcernError").and_then(BsonValue::as_doc) {
            let code = doc_get(wce, "code").and_then(BsonValue::as_i64);
            let code_name = doc_get(wce, "codeName").and_then(BsonValue::as_str).map(str::to_string);
            let errmsg = doc_get(wce, "errmsg")
                .and_then(BsonValue::as_str)
                .unwrap_or("write concern error")
                .to_string();
            let mut labels = extract_labels(wce);
            labels.extend(top_labels);
            return Err(ServerError { code, code_name, message: errmsg, labels, is_write_concern: true });
        }
    }
    let code = doc_get(doc, "code").and_then(BsonValue::as_i64);
    let code_name = doc_get(doc, "codeName").and_then(BsonValue::as_str).map(str::to_string);
    let msg = doc_get(doc, "errmsg")
        .or_else(|| doc_get(doc, "message"))
        .or_else(|| doc_get(doc, "$err"))
        .and_then(BsonValue::as_str)
        .unwrap_or("MongoDB operation failed")
        .to_string();
    Err(ServerError { code, code_name, message: msg, labels: top_labels, is_write_concern: false })
}

fn check_write_errors(
    doc: &[(String, BsonValue)],
    one_document: bool,
    ctx: &ConnectorContext<'_>,
    is_unsafe: bool,
) -> Result<(), ConnectorError> {
    if let Some(BsonValue::Array(wes)) = doc_get(doc, "writeErrors") {
        if let Some(first) = wes.first().and_then(BsonValue::as_doc) {
            let code = doc_get(first, "code").and_then(BsonValue::as_i64);
            let errmsg = doc_get(first, "errmsg")
                .and_then(BsonValue::as_str)
                .unwrap_or("write error");
            let mut err = wrap_mongo_error(code, None, errmsg);
            if is_refused_server_code(code, one_document) {
                err.retryable = false;
                err.repeat_unsafe = false;
            } else if is_unsafe {
                note_write_applied(ctx);
                err.retryable = false;
                err.repeat_unsafe = true;
            }
            return Err(err);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SCRAM-SHA-256 / SCRAM-SHA-1 / PLAIN authentication (Job 20e + 20f)
// ---------------------------------------------------------------------------

fn scram_escape_user(user: &str) -> String {
    user.replace('=', "=3D").replace(',', "=2C")
}

fn parse_scram_kv(payload: &[u8]) -> Result<Vec<(String, String)>, ConnectorError> {
    let text = std::str::from_utf8(payload)
        .map_err(|_| invalid_reply("the login reply is not valid"))?;
    let mut out = Vec::new();
    for part in text.split(',') {
        if let Some((k, v)) = part.split_once('=') {
            out.push((k.to_string(), v.to_string()));
        }
    }
    Ok(out)
}

fn scram_get<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn random_nonce_b64() -> String {
    let mut bytes = [0u8; 24];
    let _ = SystemRandom::new().fill(&mut bytes);
    B64_STD.encode(bytes)
}

fn xor_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn auth_failed(msg: &str) -> ConnectorError {
    wrap_mongo_error(Some(18), Some("AuthenticationFailed"), msg)
}

async fn authenticate(
    conn: &mut MongoConn,
    ctx: &ConnectorContext<'_>,
    uri: &ParsedMongoUri,
    database: &str,
    sasl_supported_mechs: Option<&[String]>,
    cancellable: bool,
) -> Result<(), ConnectorError> {
    let (Some(user), Some(pass)) = (uri.username.as_deref(), uri.password.as_deref()) else {
        return Ok(());
    };
    let auth_source = uri
        .auth_source
        .as_deref()
        .or(uri.database.as_deref())
        .unwrap_or("admin");

    let mech = match uri.auth_mechanism.as_deref() {
        Some("SCRAM-SHA-256") => "SCRAM-SHA-256",
        Some("SCRAM-SHA-1") => "SCRAM-SHA-1",
        Some("PLAIN") => "PLAIN",
        _ => {
            if let Some(mechs) = sasl_supported_mechs {
                if mechs.iter().any(|m| m == "SCRAM-SHA-256") {
                    "SCRAM-SHA-256"
                } else if mechs.iter().any(|m| m == "SCRAM-SHA-1") {
                    "SCRAM-SHA-1"
                } else {
                    "SCRAM-SHA-256"
                }
            } else {
                "SCRAM-SHA-256"
            }
        }
    };
    let _ = database;

    if mech == "PLAIN" {
        let mut payload = Vec::with_capacity(user.len() + pass.len() + 2);
        payload.push(0);
        payload.extend_from_slice(user.as_bytes());
        payload.push(0);
        payload.extend_from_slice(pass.as_bytes());
        let cmd = vec![
            ("saslStart".to_string(), BsonValue::Int32(1)),
            ("mechanism".to_string(), BsonValue::String("PLAIN".to_string())),
            ("payload".to_string(), BsonValue::Binary(0, payload)),
            ("autoAuthorize".to_string(), BsonValue::Int32(1)),
            ("$db".to_string(), BsonValue::String(auth_source.to_string())),
        ];
        let reply = conn
            .command_doc(ctx, "saslStart", cmd, None, cancellable)
            .await
            .map_err(|o| outcome_to_pre_send_err(o, cancellable))?;
        check_server_ok(&reply).map_err(|e| wrap_mongo_error(e.code, e.code_name.as_deref(), &e.message))?;
        return Ok(());
    }

    let is_sha256 = mech == "SCRAM-SHA-256";
    let client_nonce = random_nonce_b64();
    let client_first_bare = format!("n={},r={client_nonce}", scram_escape_user(user));
    let client_first = format!("n,,{client_first_bare}");

    let start_cmd = vec![
        ("saslStart".to_string(), BsonValue::Int32(1)),
        ("mechanism".to_string(), BsonValue::String(mech.to_string())),
        ("payload".to_string(), BsonValue::Binary(0, client_first.into_bytes())),
        ("autoAuthorize".to_string(), BsonValue::Int32(1)),
        ("options".to_string(), BsonValue::Document(vec![("skipEmptyExchange".to_string(), BsonValue::Bool(true))])),
        ("$db".to_string(), BsonValue::String(auth_source.to_string())),
    ];
    let start_reply = conn
        .command_doc(ctx, "saslStart", start_cmd, None, cancellable)
        .await
        .map_err(|o| outcome_to_pre_send_err(o, cancellable))?;
    check_server_ok(&start_reply).map_err(|e| wrap_mongo_error(e.code, e.code_name.as_deref(), &e.message))?;

    let conv_id = doc_get(&start_reply, "conversationId")
        .cloned()
        .ok_or_else(|| invalid_reply("the field conversationId is not valid"))?;
    let server_first_bytes = match doc_get(&start_reply, "payload") {
        Some(BsonValue::Binary(_, b)) => b.clone(),
        _ => return Err(invalid_reply("the field payload is not valid")),
    };
    let kv = parse_scram_kv(&server_first_bytes)?;
    let server_nonce = scram_get(&kv, "r")
        .ok_or_else(|| invalid_reply("the login reply is missing r"))?;
    if !server_nonce.starts_with(&client_nonce) {
        return Err(auth_failed("Server returned an invalid nonce."));
    }
    let salt_b64 = scram_get(&kv, "s")
        .ok_or_else(|| invalid_reply("the login reply is missing s"))?;
    let salt = B64_STD
        .decode(salt_b64.as_bytes())
        .map_err(|_| invalid_reply("the login salt is not valid"))?;
    let iter_str = scram_get(&kv, "i")
        .ok_or_else(|| invalid_reply("the login reply is missing i"))?;
    let iters = iter_str
        .parse::<u64>()
        .ok()
        .filter(|&n| (1..=MAX_SCRAM_ITERATIONS).contains(&n))
        .ok_or_else(|| invalid_reply("the login iteration count is not valid"))?;
    let iters_nz = NonZeroU32::new(iters as u32)
        .ok_or_else(|| invalid_reply("the login iteration count is not valid"))?;

    let server_first_str = String::from_utf8_lossy(&server_first_bytes);
    let client_final_without_proof = format!("c=biws,r={server_nonce}");
    let auth_message = format!("{client_first_bare},{server_first_str},{client_final_without_proof}");

    // Job 20f: run PBKDF2 (up to 1,000,000 rounds) off the async executor thread.
    let pass_owned = pass.to_string();
    let user_owned = user.to_string();
    let auth_msg_owned = auth_message.clone();
    let (proof_b64, expected_sig) = tokio::task::spawn_blocking(move || {
        if is_sha256 {
            let prepared: String = pass_owned.nfkc().collect();
            let mut salted = [0u8; 32];
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA256,
                iters_nz,
                &salt,
                prepared.as_bytes(),
                &mut salted,
            );
            let key = hmac::Key::new(hmac::HMAC_SHA256, &salted);
            let client_key = hmac::sign(&key, b"Client Key");
            let stored_key = digest(&SHA256, client_key.as_ref());
            let sk_key = hmac::Key::new(hmac::HMAC_SHA256, stored_key.as_ref());
            let client_sig = hmac::sign(&sk_key, auth_msg_owned.as_bytes());
            let proof = xor_bytes(client_key.as_ref(), client_sig.as_ref());
            let server_key = hmac::sign(&key, b"Server Key");
            let srv_key = hmac::Key::new(hmac::HMAC_SHA256, server_key.as_ref());
            let server_sig = hmac::sign(&srv_key, auth_msg_owned.as_bytes());
            (B64_STD.encode(proof), B64_STD.encode(server_sig.as_ref()))
        } else {
            // MongoDB SCRAM-SHA-1 hashes `md5(user + ":mongo:" + password)` hex as PBKDF2 password.
            let mongo_hash = md5_hex(format!("{user_owned}:mongo:{pass_owned}").as_bytes());
            let mut salted = [0u8; 20];
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA1,
                iters_nz,
                &salt,
                mongo_hash.as_bytes(),
                &mut salted,
            );
            let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salted);
            let client_key = hmac::sign(&key, b"Client Key");
            let stored_key = digest(&SHA1_FOR_LEGACY_USE_ONLY, client_key.as_ref());
            let sk_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, stored_key.as_ref());
            let client_sig = hmac::sign(&sk_key, auth_msg_owned.as_bytes());
            let proof = xor_bytes(client_key.as_ref(), client_sig.as_ref());
            let server_key = hmac::sign(&key, b"Server Key");
            let srv_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, server_key.as_ref());
            let server_sig = hmac::sign(&srv_key, auth_msg_owned.as_bytes());
            (B64_STD.encode(proof), B64_STD.encode(server_sig.as_ref()))
        }
    })
    .await
    .map_err(|_| auth_failed("Login derivation failed."))?;

    let client_final = format!("{client_final_without_proof},p={proof_b64}");
    let cont_cmd = vec![
        ("saslContinue".to_string(), BsonValue::Int32(1)),
        ("conversationId".to_string(), conv_id.clone()),
        ("payload".to_string(), BsonValue::Binary(0, client_final.into_bytes())),
        ("$db".to_string(), BsonValue::String(auth_source.to_string())),
    ];
    let cont_reply = conn
        .command_doc(ctx, "saslContinue", cont_cmd, None, cancellable)
        .await
        .map_err(|o| outcome_to_pre_send_err(o, cancellable))?;
    check_server_ok(&cont_reply).map_err(|e| wrap_mongo_error(e.code, e.code_name.as_deref(), &e.message))?;

    let server_final_bytes = match doc_get(&cont_reply, "payload") {
        Some(BsonValue::Binary(_, b)) => b.clone(),
        _ => return Err(invalid_reply("the field payload is not valid")),
    };
    let sf_kv = parse_scram_kv(&server_final_bytes)?;
    if let Some(e) = scram_get(&sf_kv, "e") {
        return Err(auth_failed(e));
    }
    // Job 20e: server final MUST include `v=` and MUST match in constant time.
    let v = scram_get(&sf_kv, "v")
        .ok_or_else(|| auth_failed("Server did not return a signature."))?;
    if !ct_eq(v.as_bytes(), expected_sig.as_bytes()) {
        return Err(auth_failed("Server signature mismatch."));
    }

    let done = doc_get(&cont_reply, "done").and_then(BsonValue::as_bool).unwrap_or(false);
    if !done {
        let fin_cmd = vec![
            ("saslContinue".to_string(), BsonValue::Int32(1)),
            ("conversationId".to_string(), conv_id),
            ("payload".to_string(), BsonValue::Binary(0, Vec::new())),
            ("$db".to_string(), BsonValue::String(auth_source.to_string())),
        ];
        let fin_reply = conn
            .command_doc(ctx, "saslContinue", fin_cmd, None, cancellable)
            .await
            .map_err(|o| outcome_to_pre_send_err(o, cancellable))?;
        check_server_ok(&fin_reply).map_err(|e| wrap_mongo_error(e.code, e.code_name.as_deref(), &e.message))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Connection, Handshake, Replica Set Member Guard & Selection (Job 20b + 20d)
// ---------------------------------------------------------------------------

async fn validate_replica_member(
    ctx: &ConnectorContext<'_>,
    member: &str,
    on_cancel: impl Fn() -> ConnectorError,
) -> Result<(String, u16), ConnectorError> {
    if !is_member_address(member) {
        return Err(api_err(
            format!(
                "The MongoDB server lists the member {}, which is not a public address. Configure the replica set with public host names.",
                member.chars().take(100).collect::<String>()
            ),
            false,
            false,
        ));
    }
    let (h, p) = super::uri::parse_host_port(member)?;
    pinned_socket::resolve_and_pin_addrs(ctx, "mongodb", &["mongodb"], &h, p, on_cancel)
        .await
        .map_err(|e| {
            if e.message.contains("host not allowed") {
                api_err(
                    format!(
                        "The MongoDB server lists the member {}, which is not a public address. Configure the replica set with public host names.",
                        member.chars().take(100).collect::<String>()
                    ),
                    false,
                    false,
                )
            } else {
                e
            }
        })?;
    Ok((h, p))
}

fn push_unique_host(list: &mut Vec<(String, u16)>, hp: (String, u16)) {
    if !list.iter().any(|(h, p)| h.eq_ignore_ascii_case(&hp.0) && *p == hp.1) {
        list.push(hp);
    }
}

fn is_within_max_staleness(
    sec: &ServerInfo,
    primary_last_write_ms: Option<i64>,
    max_staleness_secs: Option<i64>,
) -> bool {
    let Some(max_s) = max_staleness_secs else {
        return true;
    };
    let (Some(sec_lw), Some(pri_lw)) = (sec.last_write_ms, primary_last_write_ms) else {
        return true;
    };
    let staleness_ms = (pri_lw - sec_lw).max(0) + sec.heartbeat_ms;
    staleness_ms <= max_s * 1000
}

fn is_suitable_member(
    info: &ServerInfo,
    uri: &ParsedMongoUri,
    purpose: SelectPurpose,
    primary_last_write_ms: Option<i64>,
) -> bool {
    if uri.direct_connection {
        if purpose == SelectPurpose::Write {
            return info.is_writable_primary || info.is_standalone();
        }
        return true;
    }
    if info.is_standalone() || info.is_sharded {
        return true;
    }
    if purpose == SelectPurpose::Write {
        return info.is_writable_primary;
    }
    let mode = uri.read_preference.as_deref().unwrap_or("primary");
    match mode {
        "primary" | "primaryPreferred" => info.is_writable_primary,
        "secondary" => {
            info.is_secondary
                && info.matches_tags(&uri.read_preference_tags)
                && is_within_max_staleness(info, primary_last_write_ms, uri.max_staleness_seconds)
        }
        "secondaryPreferred" => {
            info.is_secondary
                && info.matches_tags(&uri.read_preference_tags)
                && (uri.max_staleness_seconds.is_none() || primary_last_write_ms.is_some())
                && is_within_max_staleness(info, primary_last_write_ms, uri.max_staleness_seconds)
        }
        "nearest" => {
            (info.is_writable_primary || info.is_secondary)
                && info.matches_tags(&uri.read_preference_tags)
                && (info.is_writable_primary
                    || ((uri.max_staleness_seconds.is_none() || primary_last_write_ms.is_some())
                        && is_within_max_staleness(
                            info,
                            primary_last_write_ms,
                            uri.max_staleness_seconds,
                        )))
        }
        _ => info.is_writable_primary,
    }
}

enum ProbeOutcome {
    Ready {
        hp: (String, u16),
        conn: MongoConn,
        mechs: Option<Vec<String>>,
        discovered: Vec<(String, u16)>,
    },
    Fatal(ConnectorError),
    Retryable(ConnectorError),
}

#[allow(clippy::too_many_arguments)]
async fn probe_member(
    ctx: &ConnectorContext<'_>,
    uri: &ParsedMongoUri,
    host: String,
    port: u16,
    ca_cert: Option<&str>,
    auth_source: &str,
    connect_timeout: Duration,
    socket_timeout: Duration,
    cancellable: bool,
    on_cancel: &(impl Fn() -> ConnectorError + Sync),
) -> ProbeOutcome {
    let io_res = pinned_socket::connect_pinned_io(
        ctx,
        "mongodb",
        &["mongodb"],
        &host,
        port,
        uri.tls,
        ca_cert,
        connect_timeout,
        on_cancel,
    )
    .await;
    let (io, addr) = match io_res {
        Ok(pair) => pair,
        Err(e) => {
            if e.message.contains("host not allowed") {
                return ProbeOutcome::Fatal(map_seed_ssrf_err(e));
            }
            if e.message == "MongoDB query aborted" || e.message == "MongoDB operation aborted" {
                return ProbeOutcome::Fatal(e);
            }
            let mapped = if e.code == "CONNECTOR_NETWORK_ERROR" && !e.message.starts_with("MongoDB network error") {
                net_err(e.message, false)
            } else {
                e
            };
            return ProbeOutcome::Retryable(mapped);
        }
    };

    let mut conn = MongoConn {
        io,
        addr,
        socket_timeout,
        info: ServerInfo {
            is_writable_primary: false,
            is_secondary: false,
            set_name: None,
            is_sharded: false,
            max_wire_version: 0,
            tags: Vec::new(),
            last_write_ms: None,
            heartbeat_ms: 10_000,
        },
    };
    let mut hello_cmd = vec![("hello".to_string(), BsonValue::Int32(1))];
    if let Some(user) = uri.username.as_deref() {
        hello_cmd.push((
            "saslSupportedMechs".to_string(),
            BsonValue::String(format!("{auth_source}.{user}")),
        ));
    }
    hello_cmd.push(("$db".to_string(), BsonValue::String("admin".to_string())));

    let hello_reply = match conn.command_doc(ctx, "hello", hello_cmd, None, cancellable).await {
        Ok(d) => d,
        Err(o) => {
            let err = outcome_to_pre_send_err(o, cancellable);
            if err.code == "CONNECTOR_API_ERROR" {
                return ProbeOutcome::Fatal(err);
            }
            return ProbeOutcome::Retryable(err);
        }
    };
    if let Err(se) = check_server_ok(&hello_reply) {
        return ProbeOutcome::Fatal(wrap_mongo_error(se.code, se.code_name.as_deref(), &se.message));
    }

    let info = ServerInfo::from_hello(&hello_reply);
    conn.info = info.clone();

    if let Some(expected_rs) = uri.replica_set.as_deref() {
        if !uri.direct_connection && info.set_name.as_deref() != Some(expected_rs) {
            return ProbeOutcome::Retryable(net_err(
                format!("Server {host}:{port} does not belong to replica set {expected_rs}"),
                false,
            ));
        }
    }

    let mut discovered = Vec::new();
    // Discover & SSRF-validate advertised replica-set members when not directConnection.
    if !uri.direct_connection && info.set_name.is_some() {
        let mut advertised: Vec<String> = Vec::new();
        if let Some(p) = doc_get(&hello_reply, "primary").and_then(BsonValue::as_str) {
            advertised.push(p.to_string());
        }
        for list_key in ["hosts", "passives", "arbiters"] {
            if let Some(arr) = doc_get(&hello_reply, list_key).and_then(BsonValue::as_array) {
                for item in arr {
                    if let Some(m) = item.as_str() {
                        advertised.push(m.to_string());
                    }
                }
            }
        }
        let mut refused_member: Option<String> = None;
        for member in &advertised {
            match validate_replica_member(ctx, member, on_cancel).await {
                Ok(hp) => discovered.push(hp),
                Err(_) => {
                    if refused_member.is_none() {
                        refused_member = Some(member.clone());
                    }
                }
            }
        }
        if let Some(bad) = refused_member {
            if discovered.is_empty() {
                let snippet: String = bad.chars().take(100).collect();
                return ProbeOutcome::Fatal(api_err(
                    format!(
                        "The MongoDB server lists the member {snippet}, which is not a public address. Configure the replica set with public host names. To use only the server in the connection string, add directConnection=true to it."
                    ),
                    false,
                    false,
                ));
            }
        }
    }

    let mechs: Option<Vec<String>> = doc_get(&hello_reply, "saslSupportedMechs")
        .and_then(BsonValue::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect());

    ProbeOutcome::Ready { hp: (host, port), conn, mechs, discovered }
}

async fn connect_and_handshake(
    ctx: &ConnectorContext<'_>,
    uri: &ParsedMongoUri,
    database: &str,
    ca_cert: Option<&str>,
    cancellable: bool,
    purpose: SelectPurpose,
) -> Result<MongoConn, ConnectorError> {
    let connect_timeout = Duration::from_millis(uri.connect_timeout_ms);
    let socket_timeout = Duration::from_millis(uri.socket_timeout_ms);
    let selection_deadline = Instant::now() + Duration::from_millis(uri.server_selection_timeout_ms);
    let on_cancel = move || {
        if cancellable {
            query_aborted_err()
        } else {
            api_err("MongoDB operation aborted".to_string(), false, false)
        }
    };

    // Always SSRF-validate all seed hosts first (matching makeMongoClient).
    for (host, port) in &uri.hosts {
        pinned_socket::resolve_and_pin_addrs(ctx, "mongodb", &["mongodb"], host, *port, &on_cancel)
            .await
            .map_err(map_seed_ssrf_err)?;
    }

    let mut known_hosts: Vec<(String, u16)> = uri.hosts.clone();
    let mut last_err: Option<ConnectorError> = None;
    let auth_source = uri
        .auth_source
        .as_deref()
        .or(uri.database.as_deref())
        .unwrap_or("admin");
    let read_mode = uri.read_preference.as_deref().unwrap_or("primary");

    // Job 20d: loop up to serverSelectionTimeoutMS across elections.
    // Probes known replica-set members concurrently (first suitable wins).
    loop {
        let mut probed: Vec<((String, u16), MongoConn, Option<Vec<String>>)> = Vec::new();
        let mut primary_last_write_ms: Option<i64> = None;
        let mut scheduled: Vec<(String, u16)> = Vec::new();
        let mut futs = FuturesUnordered::new();

        for (host, port) in known_hosts.clone() {
            if !scheduled.iter().any(|(h, p)| h.eq_ignore_ascii_case(&host) && *p == port) {
                scheduled.push((host.clone(), port));
                futs.push(probe_member(
                    ctx,
                    uri,
                    host,
                    port,
                    ca_cert,
                    auth_source,
                    connect_timeout,
                    socket_timeout,
                    cancellable,
                    &on_cancel,
                ));
            }
        }

        while let Some(outcome) = futs.next().await {
            match outcome {
                ProbeOutcome::Fatal(err) => return Err(err),
                ProbeOutcome::Retryable(err) => {
                    last_err = Some(err);
                }
                ProbeOutcome::Ready { hp, mut conn, mechs, discovered } => {
                    if conn.info.is_writable_primary && conn.info.last_write_ms.is_some() {
                        primary_last_write_ms = conn.info.last_write_ms;
                    }
                    for new_hp in discovered {
                        push_unique_host(&mut known_hosts, new_hp.clone());
                        if !scheduled.iter().any(|(h, p)| h.eq_ignore_ascii_case(&new_hp.0) && *p == new_hp.1) {
                            scheduled.push(new_hp.clone());
                            futs.push(probe_member(
                                ctx,
                                uri,
                                new_hp.0,
                                new_hp.1,
                                ca_cert,
                                auth_source,
                                connect_timeout,
                                socket_timeout,
                                cancellable,
                                &on_cancel,
                            ));
                        }
                    }

                    // Fast path: if this member already matches directly, authenticate and return immediately.
                    if is_suitable_member(&conn.info, uri, purpose, primary_last_write_ms) {
                        drop(futs);
                        authenticate(&mut conn, ctx, uri, database, mechs.as_deref(), cancellable).await?;
                        return Ok(conn);
                    }
                    if uri.direct_connection {
                        // directConnection write to secondary fails cleanly after selection loop.
                        last_err = Some(net_err("Server is not writable primary".to_string(), false));
                        continue;
                    }
                    probed.push((hp, conn, mechs));
                    let ready_idx = if primary_last_write_ms.is_some() {
                        probed.iter().position(|(_, c, _)| {
                            is_suitable_member(&c.info, uri, purpose, primary_last_write_ms)
                        })
                    } else {
                        None
                    };
                    if let Some(idx) = ready_idx {
                        drop(futs);
                        let (_, mut ready_conn, ready_mechs) = probed.swap_remove(idx);
                        authenticate(&mut ready_conn, ctx, uri, database, ready_mechs.as_deref(), cancellable).await?;
                        return Ok(ready_conn);
                    }
                }
            }
        }

        // Fallback selection for primaryPreferred / secondaryPreferred / nearest (Job 20b).
        if purpose == SelectPurpose::Read && !probed.is_empty() {
            let chosen_idx = match read_mode {
                "primaryPreferred" => probed
                    .iter()
                    .position(|(_, c, _)| c.info.is_writable_primary)
                    .or_else(|| {
                        probed.iter().position(|(_, c, _)| {
                            c.info.is_secondary
                                && c.info.matches_tags(&uri.read_preference_tags)
                                && is_within_max_staleness(&c.info, primary_last_write_ms, uri.max_staleness_seconds)
                        })
                    }),
                "secondaryPreferred" => probed
                    .iter()
                    .position(|(_, c, _)| {
                        c.info.is_secondary
                            && c.info.matches_tags(&uri.read_preference_tags)
                            && is_within_max_staleness(&c.info, primary_last_write_ms, uri.max_staleness_seconds)
                    })
                    .or_else(|| probed.iter().position(|(_, c, _)| c.info.is_writable_primary)),
                "nearest" => probed.iter().position(|(_, c, _)| {
                    (c.info.is_writable_primary || c.info.is_secondary)
                        && c.info.matches_tags(&uri.read_preference_tags)
                        && (c.info.is_writable_primary
                            || is_within_max_staleness(&c.info, primary_last_write_ms, uri.max_staleness_seconds))
                }),
                "secondary" => probed.iter().position(|(_, c, _)| {
                    c.info.is_secondary
                        && c.info.matches_tags(&uri.read_preference_tags)
                        && is_within_max_staleness(&c.info, primary_last_write_ms, uri.max_staleness_seconds)
                }),
                _ => probed.iter().position(|(_, c, _)| c.info.is_writable_primary),
            };
            if let Some(ci) = chosen_idx {
                let (_, mut conn, mechs) = probed.swap_remove(ci);
                authenticate(&mut conn, ctx, uri, database, mechs.as_deref(), cancellable).await?;
                return Ok(conn);
            }
        }

        if uri.direct_connection || Instant::now() >= selection_deadline {
            break;
        }
        let sleep_dur = Duration::from_millis(SELECTION_RETRY_MS)
            .min(selection_deadline.saturating_duration_since(Instant::now()));
        if cancellable {
            pinned_socket::race_cancel(&ctx.cancel_rx, tokio::time::sleep(sleep_dur), &on_cancel).await?;
        } else {
            tokio::time::sleep(sleep_dur).await;
        }
    }

    Err(last_err.unwrap_or_else(|| net_err("Server selection timed out".to_string(), false)))
}

fn append_write_concern(cmd: &mut Vec<(String, BsonValue)>, uri: &ParsedMongoUri) -> bool {
    let mut wc = Vec::new();
    let mut unack = false;
    if let Some(w) = &uri.write_concern_w {
        match w {
            WriteConcernW::Num(n) => {
                if *n == 0 {
                    unack = true;
                }
                wc.push(("w".to_string(), BsonValue::Int32(*n)));
            }
            WriteConcernW::Tag(t) => {
                wc.push(("w".to_string(), BsonValue::String(t.clone())));
            }
        }
    }
    if let Some(j) = uri.write_concern_j {
        wc.push(("j".to_string(), BsonValue::Bool(j)));
    }
    if let Some(wt) = uri.write_concern_wtimeout_ms {
        wc.push(("wtimeout".to_string(), BsonValue::Int64(wt)));
    }
    if !wc.is_empty() {
        cmd.push(("writeConcern".to_string(), BsonValue::Document(wc)));
    }
    !unack
}

// ---------------------------------------------------------------------------
// Public Operations
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
/// Connection check: signs in and asks for the collections this user may see. A ping is answered without a login.
pub async fn check(ctx: &ConnectorContext<'_>, uri: &ParsedMongoUri, database: &str, ca_cert: Option<&str>) -> Result<(), ConnectorError> {
    let mut conn = connect_and_handshake(ctx, uri, database, ca_cert, false, SelectPurpose::Read).await?;
    let mut command = vec![
        ("listCollections".to_string(), BsonValue::Int32(1)),
        ("nameOnly".to_string(), BsonValue::Bool(true)),
        ("authorizedCollections".to_string(), BsonValue::Bool(true)),
    ];
    if let Some(preference) = build_read_preference_bson(uri, &conn.info) {
        command.push(("$readPreference".to_string(), preference));
    }
    command.push(("$db".to_string(), BsonValue::String(database.to_string())));
    let answer = conn.command_doc(ctx, "listCollections", command, None, false).await.map_err(|out| outcome_to_pre_send_err(out, false))?;
    check_server_ok(&answer).map_err(|e| wrap_mongo_error(e.code, e.code_name.as_deref(), &e.message))
}

pub async fn find_documents(
    ctx: &ConnectorContext<'_>,
    uri: &ParsedMongoUri,
    database: &str,
    collection: &str,
    filter: BsonValue,
    limit: i64,
    skip: i64,
    ca_cert: Option<&str>,
    deadline_ms: u64,
) -> Result<(Value, Option<MemoryLease>), ConnectorError> {
    let max_attempts = if uri.retry_reads { 2usize } else { 1usize };
    let mut last_err: Option<ConnectorError> = None;

    for attempt in 0..max_attempts {
        let mut conn = match connect_and_handshake(
            ctx,
            uri,
            database,
            ca_cert,
            true,
            SelectPurpose::Read,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => {
                if attempt + 1 < max_attempts && e.code == "CONNECTOR_NETWORK_ERROR" && e.retryable {
                    last_err = Some(e);
                    continue;
                }
                return Err(e);
            }
        };

        let start = Instant::now();
        let deadline = start + Duration::from_millis(deadline_ms);
        let max_bytes = max_result_bytes();
        let max_decoded = (350 * MB).max(14 * max_bytes);

        let mut find_cmd = vec![
            ("find".to_string(), BsonValue::String(collection.to_string())),
            ("filter".to_string(), filter.clone()),
            ("limit".to_string(), BsonValue::Int32(limit.clamp(0, i32::MAX as i64) as i32)),
            ("skip".to_string(), BsonValue::Int32(skip.clamp(0, i32::MAX as i64) as i32)),
            ("maxTimeMS".to_string(), BsonValue::Int64(deadline_ms as i64)),
        ];
        if let Some(rc) = &uri.read_concern_level {
            find_cmd.push((
                "readConcern".to_string(),
                BsonValue::Document(vec![("level".to_string(), BsonValue::String(rc.clone()))]),
            ));
        }
        if let Some(rp) = build_read_preference_bson(uri, &conn.info) {
            find_cmd.push(("$readPreference".to_string(), rp));
        }
        find_cmd.push(("$db".to_string(), BsonValue::String(database.to_string())));

        let mut lease = ctx
            .http_opts
            .memory_budget
            .as_ref()
            .map(|(b, rid)| MemoryLease::empty(b.clone(), *rid));

        let mut documents: Vec<Value> = Vec::new();
        let mut total_bytes = 0usize;
        let mut total_decoded = 0usize;
        let mut empty_batches = 0usize;
        let mut cursor_id: i64 = 0;

        let mut current_cmd_name = "find";
        let mut current_cmd = find_cmd;
        let mut retry_this_find = false;

        loop {
            let (raw_doc, _) = match conn
                .send_op_msg_raw(ctx, &current_cmd, current_cmd_name, Some(deadline), true)
                .await
            {
                Ok(pair) => pair,
                Err(IoOutcome::Cancelled(_)) => {
                    if cursor_id != 0 {
                        conn.best_effort_kill_cursor(database, collection, cursor_id, CANCEL_KILL_TIMEOUT_MS).await;
                    }
                    return Err(query_aborted_err());
                }
                Err(IoOutcome::Timeout(_, limit_secs, _)) => {
                    if cursor_id != 0 {
                        conn.best_effort_kill_cursor(database, collection, cursor_id, CLOSE_TIMEOUT_MS).await;
                    }
                    if current_cmd_name == "find" && attempt + 1 < max_attempts {
                        last_err = Some(api_err(format!("The query did not finish within {limit_secs} seconds."), true, false));
                        retry_this_find = true;
                        break;
                    }
                    return Err(api_err(format!("The query did not finish within {limit_secs} seconds."), true, false));
                }
                Err(IoOutcome::Lost(_, msg)) => {
                    if current_cmd_name == "find" && attempt + 1 < max_attempts {
                        last_err = Some(net_err(msg, false));
                        retry_this_find = true;
                        break;
                    }
                    return Err(net_err(msg, false));
                }
                Err(IoOutcome::Other(e, _)) => {
                    if cursor_id != 0 {
                        conn.best_effort_kill_cursor(database, collection, cursor_id, CLOSE_TIMEOUT_MS).await;
                    }
                    return Err(e);
                }
            };

            let check_res = check_reply(current_cmd_name, &raw_doc);
            match check_res {
                Ok(Some(err_doc)) => {
                    if let Err(se) = check_server_ok(&err_doc) {
                        if se.code == Some(MAX_TIME_EXPIRED) {
                            let secs = (deadline_ms as f64 / 1000.0).round() as u64;
                            return Err(api_err(format!("The query did not finish within {secs} seconds."), true, false));
                        }
                        if current_cmd_name == "find" && attempt + 1 < max_attempts && is_retryable_read_error(&se) {
                            last_err = Some(wrap_mongo_error(se.code, se.code_name.as_deref(), &se.message));
                            retry_this_find = true;
                            break;
                        }
                        return Err(wrap_mongo_error(se.code, se.code_name.as_deref(), &se.message));
                    }
                    return Err(invalid_reply("the message is not valid"));
                }
                Ok(None) => {}
                Err(e) => {
                    if cursor_id != 0 {
                        conn.best_effort_kill_cursor(database, collection, cursor_id, CLOSE_TIMEOUT_MS).await;
                    }
                    return Err(e);
                }
            }

            // Job 20f: extract cursor.id directly from raw BSON without double-decoding batch docs.
            let raw_batch = extract_raw_batch_docs(&raw_doc)?;
            cursor_id = extract_raw_cursor_id(&raw_doc).unwrap_or(0);

            if raw_batch.is_empty() {
                if cursor_id == 0 {
                    break;
                }
                empty_batches += 1;
                if empty_batches > MAX_EMPTY_BATCHES {
                    conn.best_effort_kill_cursor(database, collection, cursor_id, CLOSE_TIMEOUT_MS).await;
                    return Err(api_err(
                        "The MongoDB server keeps the query open without sending documents.".to_string(),
                        false,
                        false,
                    ));
                }
            } else {
                empty_batches = 0;
                for raw_item in raw_batch {
                    if (documents.len() as i64) >= limit {
                        break;
                    }
                    total_bytes = total_bytes.saturating_add(raw_item.len());
                    if total_bytes > max_bytes {
                        if cursor_id != 0 {
                            conn.best_effort_kill_cursor(database, collection, cursor_id, CLOSE_TIMEOUT_MS).await;
                        }
                        return Err(api_err(
                            format!(
                                "The documents found are larger than {} MB together. Lower the limit or narrow the filter.",
                                max_bytes / MB
                            ),
                            false,
                            false,
                        ));
                    }
                    let item_dec = decoded_bytes(raw_item)?;
                    total_decoded = total_decoded.saturating_add(item_dec);
                    if total_decoded > max_decoded {
                        if cursor_id != 0 {
                            conn.best_effort_kill_cursor(database, collection, cursor_id, CLOSE_TIMEOUT_MS).await;
                        }
                        return Err(api_err(
                            "The documents found need too much memory. Lower the limit or narrow the filter.".to_string(),
                            false,
                            false,
                        ));
                    }
                    if let Some(ref mut l) = lease {
                        if l.try_grow(item_dec).is_err() {
                            if cursor_id != 0 {
                                conn.best_effort_kill_cursor(database, collection, cursor_id, CLOSE_TIMEOUT_MS).await;
                            }
                            return Err(api_err(
                                "The documents found need too much memory. Lower the limit or narrow the filter.".to_string(),
                                false,
                                false,
                            ));
                        }
                    }
                    let decoded_item = super::bson::decode_document(raw_item)?;
                    documents.push(bson_to_node_json(&BsonValue::Document(decoded_item))?);
                }
            }

            if (documents.len() as i64) >= limit || cursor_id == 0 {
                break;
            }
            if Instant::now() >= deadline {
                conn.best_effort_kill_cursor(database, collection, cursor_id, CLOSE_TIMEOUT_MS).await;
                let secs = (deadline_ms as f64 / 1000.0).round() as u64;
                return Err(api_err(format!("The query did not finish within {secs} seconds."), true, false));
            }
            // Job 20a: NEVER send maxTimeMS on getMore for a non-awaitData cursor.
            current_cmd_name = "getMore";
            current_cmd = vec![
                ("getMore".to_string(), BsonValue::Int64(cursor_id)),
                ("collection".to_string(), BsonValue::String(collection.to_string())),
                ("$db".to_string(), BsonValue::String(database.to_string())),
            ];
        }

        if retry_this_find {
            continue;
        }

        if cursor_id != 0 {
            conn.best_effort_kill_cursor(database, collection, cursor_id, CLOSE_TIMEOUT_MS).await;
        }
        let count = documents.len();
        let output = json!({ "documents": documents, "count": count });
        return Ok((output, lease));
    }

    Err(last_err.unwrap_or_else(|| net_err("MongoDB find failed".to_string(), false)))
}

pub async fn insert_document(
    ctx: &ConnectorContext<'_>,
    uri: &ParsedMongoUri,
    database: &str,
    collection: &str,
    mut doc_fields: Vec<(String, BsonValue)>,
    ca_cert: Option<&str>,
) -> Result<(String, bool), ConnectorError> {
    let inserted_id_val = match doc_get(&doc_fields, "_id") {
        Some(existing) => existing.clone(),
        None => {
            let oid = BsonValue::ObjectId(super::bson::generate_object_id());
            doc_fields.insert(0, ("_id".to_string(), oid.clone()));
            oid
        }
    };
    let inserted_id_str = inserted_id_val.id_to_string();
    note_observed(ctx);

    let lsid = generate_lsid();
    let max_attempts = if uri.retry_writes { 2usize } else { 1usize };
    let mut attempt1_used_txn = false;

    for attempt in 0..max_attempts {
        let mut conn = match connect_and_handshake(
            ctx,
            uri,
            database,
            ca_cert,
            false,
            SelectPurpose::Write,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => {
                // Retryable write failed before sending on attempt 2: mark unsafe because attempt 1 may have applied.
                if attempt > 0 {
                    note_write_applied(ctx);
                    return Err(post_send_lost_err(&e.message, true));
                }
                return Err(e);
            }
        };

        let use_txn = uri.retry_writes && conn.info.supports_retryable_writes();
        if attempt > 0 && attempt1_used_txn && !use_txn {
            note_write_applied(ctx);
            return Err(post_send_lost_err(
                "retry server does not support retryable writes",
                true,
            ));
        }
        if attempt == 0 {
            attempt1_used_txn = use_txn;
        }
        let mut cmd = vec![
            ("insert".to_string(), BsonValue::String(collection.to_string())),
            ("documents".to_string(), BsonValue::Array(vec![BsonValue::Document(doc_fields.clone())])),
            ("$db".to_string(), BsonValue::String(database.to_string())),
        ];
        let acknowledged = append_write_concern(&mut cmd, uri);
        let session_active = use_txn && acknowledged;
        if session_active {
            cmd.push(("lsid".to_string(), lsid.clone()));
            cmd.push(("txnNumber".to_string(), BsonValue::Int64(1)));
        }

        let can_retry_this = session_active && attempt + 1 < max_attempts;
        let reply = match conn.command_doc(ctx, "insert", cmd, None, false).await {
            Ok(d) => d,
            Err(IoOutcome::Lost(sent, msg)) | Err(IoOutcome::Timeout(sent, _, msg)) => {
                if sent && can_retry_this {
                    continue;
                }
                if sent {
                    note_write_applied(ctx);
                    return Err(post_send_lost_err(&msg, true));
                }
                return Err(net_err(msg, false));
            }
            Err(IoOutcome::Cancelled(sent)) => {
                if sent {
                    note_write_applied(ctx);
                    return Err(post_send_lost_err("operation cancelled", true));
                }
                return Err(api_err("MongoDB operation aborted".to_string(), false, false));
            }
            Err(IoOutcome::Other(e, sent)) => {
                if sent {
                    if session_active {
                        conn.best_effort_end_session(&lsid, false).await;
                    }
                    note_write_applied(ctx);
                    let mut err = e;
                    err.repeat_unsafe = true;
                    err.retryable = false;
                    return Err(err);
                }
                return Err(e);
            }
        };
        if let Err(se) = check_server_ok(&reply) {
            if can_retry_this && is_retryable_write_error(&se) {
                continue;
            }
            if session_active {
                conn.best_effort_end_session(&lsid, false).await;
            }
            return Err(se.into_connector_err(true, ctx, true));
        }
        let write_check = check_write_errors(&reply, true, ctx, true);
        if session_active {
            conn.best_effort_end_session(&lsid, false).await;
        }
        write_check?;
        return Ok((inserted_id_str, acknowledged));
    }

    note_write_applied(ctx);
    Err(post_send_lost_err("retryable write exhausted", true))
}

#[allow(clippy::too_many_arguments)]
pub async fn update_documents(
    ctx: &ConnectorContext<'_>,
    uri: &ParsedMongoUri,
    database: &str,
    collection: &str,
    filter: BsonValue,
    update: BsonValue,
    update_many: bool,
    ca_cert: Option<&str>,
) -> Result<(i64, i64, bool), ConnectorError> {
    note_observed(ctx);
    let one_doc = !update_many;
    let lsid = generate_lsid();
    let max_attempts = if uri.retry_writes && one_doc { 2usize } else { 1usize };
    let mut attempt1_used_txn = false;

    for attempt in 0..max_attempts {
        let mut conn = match connect_and_handshake(
            ctx,
            uri,
            database,
            ca_cert,
            false,
            SelectPurpose::Write,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => {
                if attempt > 0 {
                    note_write_applied(ctx);
                    return Err(post_send_lost_err(&e.message, true));
                }
                return Err(e);
            }
        };

        let use_txn = uri.retry_writes && one_doc && conn.info.supports_retryable_writes();
        if attempt > 0 && attempt1_used_txn && !use_txn {
            note_write_applied(ctx);
            return Err(post_send_lost_err(
                "retry server does not support retryable writes",
                true,
            ));
        }
        if attempt == 0 {
            attempt1_used_txn = use_txn;
        }
        let mut cmd = vec![
            ("update".to_string(), BsonValue::String(collection.to_string())),
            (
                "updates".to_string(),
                BsonValue::Array(vec![BsonValue::Document(vec![
                    ("q".to_string(), filter.clone()),
                    ("u".to_string(), update.clone()),
                    ("multi".to_string(), BsonValue::Bool(update_many)),
                ])]),
            ),
            ("$db".to_string(), BsonValue::String(database.to_string())),
        ];
        let acknowledged = append_write_concern(&mut cmd, uri);
        let session_active = use_txn && acknowledged;
        if session_active {
            cmd.push(("lsid".to_string(), lsid.clone()));
            cmd.push(("txnNumber".to_string(), BsonValue::Int64(1)));
        }

        let can_retry_this = session_active && attempt + 1 < max_attempts;
        let reply = match conn.command_doc(ctx, "update", cmd, None, false).await {
            Ok(d) => d,
            Err(IoOutcome::Lost(sent, msg)) | Err(IoOutcome::Timeout(sent, _, msg)) => {
                if sent && can_retry_this {
                    continue;
                }
                if sent {
                    note_write_applied(ctx);
                    return Err(post_send_lost_err(&msg, true));
                }
                return Err(net_err(msg, false));
            }
            Err(IoOutcome::Cancelled(sent)) => {
                if sent {
                    note_write_applied(ctx);
                    return Err(post_send_lost_err("operation cancelled", true));
                }
                return Err(api_err("MongoDB operation aborted".to_string(), false, false));
            }
            Err(IoOutcome::Other(e, sent)) => {
                if sent {
                    if session_active {
                        conn.best_effort_end_session(&lsid, false).await;
                    }
                    note_write_applied(ctx);
                    let mut err = e;
                    err.repeat_unsafe = true;
                    err.retryable = false;
                    return Err(err);
                }
                return Err(e);
            }
        };
        if let Err(se) = check_server_ok(&reply) {
            if can_retry_this && is_retryable_write_error(&se) {
                continue;
            }
            if session_active {
                conn.best_effort_end_session(&lsid, false).await;
            }
            return Err(se.into_connector_err(one_doc, ctx, true));
        }
        let write_check = check_write_errors(&reply, one_doc, ctx, true);
        if session_active {
            conn.best_effort_end_session(&lsid, false).await;
        }
        write_check?;

        let matched = doc_get(&reply, "n").and_then(BsonValue::as_i64).unwrap_or(0);
        let modified = doc_get(&reply, "nModified").and_then(BsonValue::as_i64).unwrap_or(0);
        return Ok((matched, modified, acknowledged));
    }

    note_write_applied(ctx);
    Err(post_send_lost_err("retryable write exhausted", true))
}

#[allow(clippy::too_many_arguments)]
pub async fn delete_documents(
    ctx: &ConnectorContext<'_>,
    uri: &ParsedMongoUri,
    database: &str,
    collection: &str,
    filter: BsonValue,
    delete_many: bool,
    ca_cert: Option<&str>,
) -> Result<(i64, bool), ConnectorError> {
    note_observed(ctx);
    let is_unsafe = !delete_many;
    let lsid = generate_lsid();
    let max_attempts = if uri.retry_writes && is_unsafe { 2usize } else { 1usize };
    let mut attempt1_used_txn = false;

    for attempt in 0..max_attempts {
        let mut conn = match connect_and_handshake(
            ctx,
            uri,
            database,
            ca_cert,
            false,
            SelectPurpose::Write,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => {
                if attempt > 0 && is_unsafe {
                    note_write_applied(ctx);
                    return Err(post_send_lost_err(&e.message, true));
                }
                return Err(e);
            }
        };

        let use_txn = uri.retry_writes && is_unsafe && conn.info.supports_retryable_writes();
        if attempt > 0 && attempt1_used_txn && !use_txn {
            note_write_applied(ctx);
            return Err(post_send_lost_err(
                "retry server does not support retryable writes",
                true,
            ));
        }
        if attempt == 0 {
            attempt1_used_txn = use_txn;
        }
        let mut cmd = vec![
            ("delete".to_string(), BsonValue::String(collection.to_string())),
            (
                "deletes".to_string(),
                BsonValue::Array(vec![BsonValue::Document(vec![
                    ("q".to_string(), filter.clone()),
                    ("limit".to_string(), BsonValue::Int32(if delete_many { 0 } else { 1 })),
                ])]),
            ),
            ("$db".to_string(), BsonValue::String(database.to_string())),
        ];
        let acknowledged = append_write_concern(&mut cmd, uri);
        let session_active = use_txn && acknowledged;
        if session_active {
            cmd.push(("lsid".to_string(), lsid.clone()));
            cmd.push(("txnNumber".to_string(), BsonValue::Int64(1)));
        }

        let can_retry_this = session_active && attempt + 1 < max_attempts;
        let reply = match conn.command_doc(ctx, "delete", cmd, None, false).await {
            Ok(d) => d,
            Err(IoOutcome::Lost(sent, msg)) | Err(IoOutcome::Timeout(sent, _, msg)) => {
                if sent && can_retry_this {
                    continue;
                }
                if sent {
                    if is_unsafe {
                        note_write_applied(ctx);
                    }
                    return Err(post_send_lost_err(&msg, is_unsafe));
                }
                return Err(net_err(msg, false));
            }
            Err(IoOutcome::Cancelled(sent)) => {
                if sent {
                    if is_unsafe {
                        note_write_applied(ctx);
                    }
                    return Err(post_send_lost_err("operation cancelled", is_unsafe));
                }
                return Err(api_err("MongoDB operation aborted".to_string(), false, false));
            }
            Err(IoOutcome::Other(e, sent)) => {
                if sent && is_unsafe {
                    if session_active {
                        conn.best_effort_end_session(&lsid, false).await;
                    }
                    note_write_applied(ctx);
                    let mut err = e;
                    err.repeat_unsafe = true;
                    err.retryable = false;
                    return Err(err);
                }
                return Err(e);
            }
        };
        if let Err(se) = check_server_ok(&reply) {
            if can_retry_this && is_retryable_write_error(&se) {
                continue;
            }
            if session_active {
                conn.best_effort_end_session(&lsid, false).await;
            }
            return Err(se.into_connector_err(false, ctx, is_unsafe));
        }
        let write_check = check_write_errors(&reply, false, ctx, is_unsafe);
        if session_active {
            conn.best_effort_end_session(&lsid, false).await;
        }
        write_check?;

        let deleted = doc_get(&reply, "n").and_then(BsonValue::as_i64).unwrap_or(0);
        return Ok((deleted, acknowledged));
    }

    if is_unsafe {
        note_write_applied(ctx);
    }
    Err(post_send_lost_err("retryable write exhausted", is_unsafe))
}
