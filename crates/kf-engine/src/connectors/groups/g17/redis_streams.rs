//! Group G17 — Redis Streams connector (6 actions, `REDIS_CONNECTION`).
//!
//! Direct port of `runner/src/connectors/redis-streams/`:
//!   - Guarded iterative RESP2-only parser matching `_replyGuard.ts` (zero recursion,
//!     exact limits and error messages; protects against `*4294967296`, nested arrays,
//!     error floods, oversized lines/replies).
//!   - SSRF DNS pinning using `http_guard::is_blocked_ip` (resolves once, checks every IP,
//!     connects to pinned `SocketAddr`, passes original `host` as TLS SNI).
//!   - RUN-SEC-031: refuses plaintext (`ssl != true`) unless
//!     `KINETICFLUX_ALLOW_INSECURE_REDIS_STREAMS=1`.
//!   - `runner-114-07`: explicit `SELECT <db>` when `db > 0` so missing DB errors surface.
//!   - Never auto-resends unanswered commands (`autoResendUnfulfilledCommands: false`).
//!   - Immediate cancellation via `ctx.cancel_rx` dropping the socket (`"Connection is closed."`).

use std::sync::OnceLock;
use std::time::Duration;

use regex::Regex;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::pinned_socket::{connect_pinned_io, PinnedIo};
use crate::connectors::groups::g2::common::req_str_input;
use crate::connectors::helpers::{require_auth_type, ConnectorError};
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "redis-streams";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BLOCK_MS: u64 = 30_000;
const MAX_COUNT: usize = 10_000;

// Exact `_replyGuard.ts` limits (runner-178-05).
const MAX_REPLY_ELEMENTS: usize = 2_500_000;
const MAX_REPLY_ERRORS: usize = 1_000;
const MAX_REPLY_BYTES: usize = 128 * 1024 * 1024;
const MAX_REPLY_DEPTH: usize = 16;
const MAX_LINE_BYTES: usize = 64 * 1024;

const AUTH_ERROR_PREFIXES: &[&str] = &["NOAUTH", "WRONGPASS", "ERR AUTH"];

/// Exact port of `runner/src/connectors/redis-streams/redis-streams.errors.ts::redactRedisSecret`.
pub fn redact_redis_secret(s: &str) -> String {
    static RE_URL: OnceLock<Regex> = OnceLock::new();
    static RE_REQUIREPASS: OnceLock<Regex> = OnceLock::new();
    static RE_KV: OnceLock<Regex> = OnceLock::new();

    // Redact `redis://[user]:[password]@host` (matches `replaceAddressCredentials` for simple userinfo).
    let s1 = RE_URL
        .get_or_init(|| Regex::new(r"(?i)(redis://)([^/@\s]+)@").unwrap())
        .replace_all(s, "${1}[REDACTED]@");
    let s2 = RE_REQUIREPASS
        .get_or_init(|| Regex::new(r"(?i)requirepass\s+\S+").unwrap())
        .replace_all(&s1, "requirepass [REDACTED]");
    // Matches `(password|auth)['":\s=]+[^\s'"&,}]+` -> `$1=[REDACTED]` (no min-length guard).
    RE_KV
        .get_or_init(|| Regex::new(r#"(?i)(password|auth)['":\s=]+[^\s'"&,}]+"#).unwrap())
        .replace_all(&s2, "${1}=[REDACTED]")
        .into_owned()
}

fn classify_redis_err_msg(msg: &str, writes_unsafe: bool) -> ConnectorError {
    let safe = redact_redis_secret(msg);
    if AUTH_ERROR_PREFIXES.iter().any(|p| msg.starts_with(p)) {
        let vendor_error = msg.split(' ').next().map(redact_redis_secret);
        return ConnectorError {
            code: "CONNECTOR_AUTH_FAILED".to_string(),
            vendor: VENDOR.to_string(),
            message: safe,
            retryable: false,
            repeat_unsafe: false,
            status: None,
            retry_after_ms: None,
            vendor_error,
        };
    }
    ConnectorError {
        code: "CONNECTOR_API_ERROR".to_string(),
        vendor: VENDOR.to_string(),
        message: safe,
        retryable: false,
        repeat_unsafe: writes_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error: Some("ReplyError".to_string()),
    }
}

fn conn_closed_err(writes_unsafe: bool) -> ConnectorError {
    ConnectorError {
        code: "CONNECTOR_API_ERROR".to_string(),
        vendor: VENDOR.to_string(),
        message: "Connection is closed.".to_string(),
        retryable: false,
        repeat_unsafe: writes_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn network_err(msg: String, vendor_code: Option<&str>) -> ConnectorError {
    ConnectorError {
        code: "CONNECTOR_NETWORK_ERROR".to_string(),
        vendor: VENDOR.to_string(),
        message: redact_redis_secret(&msg),
        retryable: true,
        repeat_unsafe: false,
        status: None,
        retry_after_ms: None,
        vendor_error: vendor_code.map(str::to_string),
    }
}

fn guard_err(msg: &str) -> ConnectorError {
    ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg)
}

#[derive(Debug, Clone, PartialEq)]
enum RespValue {
    SimpleString(String),
    Error(String),
    Integer(i64),
    Bulk(Option<Vec<u8>>),
    Array(Option<Vec<RespValue>>),
}

impl RespValue {
    fn as_lossy_string(&self) -> String {
        match self {
            RespValue::SimpleString(s) | RespValue::Error(s) => s.clone(),
            RespValue::Integer(n) => n.to_string(),
            RespValue::Bulk(Some(b)) => String::from_utf8_lossy(b).into_owned(),
            RespValue::Bulk(None) | RespValue::Array(None) => String::new(),
            RespValue::Array(_) => String::new(),
        }
    }
}

/// Guarded iterative RESP2 reader enforcing all `_replyGuard.ts` bounds without recursion.
struct GuardedResp2Reader<S> {
    stream: S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S: AsyncRead + Unpin> GuardedResp2Reader<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(4096),
            pos: 0,
        }
    }

    async fn read_more(&mut self, writes_unsafe: bool) -> Result<(), ConnectorError> {
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 65536 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut tmp = [0u8; 8192];
        let n = self
            .stream
            .read(&mut tmp)
            .await
            .map_err(|_| conn_closed_err(writes_unsafe))?;
        if n == 0 {
            return Err(conn_closed_err(writes_unsafe));
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(())
    }

    async fn read_byte(&mut self, writes_unsafe: bool) -> Result<u8, ConnectorError> {
        if self.pos >= self.buf.len() {
            self.read_more(writes_unsafe).await?;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    async fn expect_crlf(
        &mut self,
        writes_unsafe: bool,
    ) -> Result<(), ConnectorError> {
        let cr = self.read_byte(writes_unsafe).await?;
        if cr != b'\r' {
            return Err(guard_err("Redis sent a reply with a wrong line end"));
        }
        let lf = self.read_byte(writes_unsafe).await?;
        if lf != b'\n' {
            return Err(guard_err("Redis sent a reply with a wrong line end"));
        }
        Ok(())
    }

    async fn read_line(
        &mut self,
        bytes: &mut usize,
        writes_unsafe: bool,
    ) -> Result<Vec<u8>, ConnectorError> {
        let mut line = Vec::new();
        loop {
            if self.pos >= self.buf.len() {
                self.read_more(writes_unsafe).await?;
            }
            if let Some(cr_rel) = self.buf[self.pos..].iter().position(|&b| b == b'\r') {
                let take = cr_rel;
                if line.len() + take > MAX_LINE_BYTES {
                    return Err(guard_err("Redis sent a line that is too long"));
                }
                *bytes = bytes.saturating_add(take);
                if *bytes > MAX_REPLY_BYTES {
                    return Err(guard_err(&format!(
                        "The Redis reply is too large: more than {MAX_REPLY_BYTES} bytes. Read fewer entries at a time"
                    )));
                }
                line.extend_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take + 1;
                let lf = self.read_byte(writes_unsafe).await?;
                if lf != b'\n' {
                    return Err(guard_err("Redis sent a reply with a wrong line end"));
                }
                return Ok(line);
            }
            let avail = self.buf.len() - self.pos;
            if line.len() + avail > MAX_LINE_BYTES {
                return Err(guard_err("Redis sent a line that is too long"));
            }
            *bytes = bytes.saturating_add(avail);
            if *bytes > MAX_REPLY_BYTES {
                return Err(guard_err(&format!(
                    "The Redis reply is too large: more than {MAX_REPLY_BYTES} bytes. Read fewer entries at a time"
                )));
            }
            line.extend_from_slice(&self.buf[self.pos..]);
            self.pos = self.buf.len();
        }
    }

    async fn read_exact_bytes(
        &mut self,
        len: usize,
        writes_unsafe: bool,
    ) -> Result<Vec<u8>, ConnectorError> {
        let mut out = Vec::with_capacity(len.min(64 * 1024));
        while out.len() < len {
            if self.pos >= self.buf.len() {
                self.read_more(writes_unsafe).await?;
            }
            let need = len - out.len();
            let avail = self.buf.len() - self.pos;
            let take = need.min(avail);
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
        }
        Ok(out)
    }

    fn parse_resp_length(raw: &[u8]) -> Result<Option<usize>, ConnectorError> {
        if raw == b"-1" {
            return Ok(None);
        }
        if raw.is_empty() || raw.len() > 15 || !raw.iter().all(|b| b.is_ascii_digit()) {
            return Err(guard_err("Redis sent an invalid length"));
        }
        let s = std::str::from_utf8(raw).map_err(|_| guard_err("Redis sent an invalid length"))?;
        let n = s
            .parse::<usize>()
            .map_err(|_| guard_err("Redis sent an invalid length"))?;
        Ok(Some(n))
    }

    /// Parse one complete RESP2 value iteratively (zero stack recursion).
    pub async fn read_value(&mut self, writes_unsafe: bool) -> Result<RespValue, ConnectorError> {
        let mut frames: Vec<(usize, Vec<RespValue>)> = Vec::new();
        let mut elements = 0usize;
        let mut errors = 0usize;
        let mut bytes = 0usize;

        loop {
            let prefix = self.read_byte(writes_unsafe).await?;
            bytes = bytes.saturating_add(1);
            if bytes > MAX_REPLY_BYTES {
                return Err(guard_err(&format!(
                    "The Redis reply is too large: more than {MAX_REPLY_BYTES} bytes. Read fewer entries at a time"
                )));
            }
            let val = match prefix {
                b'+' => {
                    let raw = self.read_line(&mut bytes, writes_unsafe).await?;
                    RespValue::SimpleString(String::from_utf8_lossy(&raw).into_owned())
                }
                b'-' => {
                    errors += 1;
                    if errors > MAX_REPLY_ERRORS {
                        return Err(guard_err(&format!(
                            "The Redis reply has more than {MAX_REPLY_ERRORS} errors in it"
                        )));
                    }
                    let raw = self.read_line(&mut bytes, writes_unsafe).await?;
                    RespValue::Error(String::from_utf8_lossy(&raw).into_owned())
                }
                b':' => {
                    let raw = self.read_line(&mut bytes, writes_unsafe).await?;
                    let s = String::from_utf8_lossy(&raw);
                    let n = s
                        .parse::<i64>()
                        .map_err(|_| guard_err("Redis sent an invalid integer"))?;
                    RespValue::Integer(n)
                }
                b'$' => {
                    let raw = self.read_line(&mut bytes, writes_unsafe).await?;
                    match Self::parse_resp_length(&raw)? {
                        None => RespValue::Bulk(None),
                        Some(len) => {
                            bytes = bytes.saturating_add(len);
                            if bytes > MAX_REPLY_BYTES {
                                return Err(guard_err(&format!(
                                    "The Redis reply is too large: more than {MAX_REPLY_BYTES} bytes. Read fewer entries at a time"
                                )));
                            }
                            let data = if len == 0 {
                                Vec::new()
                            } else {
                                self.read_exact_bytes(len, writes_unsafe).await?
                            };
                            self.expect_crlf(writes_unsafe).await?;
                            RespValue::Bulk(Some(data))
                        }
                    }
                }
                b'*' => {
                    let raw = self.read_line(&mut bytes, writes_unsafe).await?;
                    match Self::parse_resp_length(&raw)? {
                        None => RespValue::Array(None),
                        Some(len) => {
                            elements = elements.saturating_add(len);
                            if elements > MAX_REPLY_ELEMENTS {
                                return Err(guard_err(&format!(
                                    "The Redis reply is too large: more than {MAX_REPLY_ELEMENTS} elements. Read fewer entries at a time"
                                )));
                            }
                            if len == 0 {
                                RespValue::Array(Some(Vec::new()))
                            } else {
                                if frames.len() >= MAX_REPLY_DEPTH {
                                    return Err(guard_err("The Redis reply is nested too deeply"));
                                }
                                frames.push((len, Vec::with_capacity(len.min(1024))));
                                continue;
                            }
                        }
                    }
                }
                _ => return Err(guard_err("Redis sent an unknown reply type")),
            };

            let mut cur = val;
            loop {
                if let Some((expected, items)) = frames.last_mut() {
                    items.push(cur);
                    if items.len() < *expected {
                        break;
                    }
                    let (_, done) = frames.pop().unwrap();
                    cur = RespValue::Array(Some(done));
                } else {
                    return Ok(cur);
                }
            }
        }
    }
}

fn encode_resp_cmd(args: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + args.iter().map(|a| a.len() + 12).sum::<usize>());
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    out
}

struct RedisConn {
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    db: u64,
    ssl: bool,
    ca_cert: Option<String>,
}

fn parse_redis_creds(ctx: &ConnectorContext<'_>) -> Result<RedisConn, ConnectorError> {
    let conn_id = ctx
        .raw_inputs
        .get("connectorInstanceId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let conn = require_auth_type(VENDOR, ctx.connection, conn_id, &["REDIS_CONNECTION"])?;
    let host = conn
        .creds
        .get("host")
        .and_then(Value::as_str)
        .map(js_trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ConnectorError::plain("", VENDOR, "host: host is required"))?
        .to_string();
    let port = match conn.creds.get("port") {
        Some(v @ Value::Number(_)) => super::js_whole_u64(v).unwrap_or(6379),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(6379),
        _ => 6379,
    };
    if port == 0 || port > 65535 {
        return Err(ConnectorError::plain("", VENDOR, "port: invalid port"));
    }
    let username = conn
        .creds
        .get("username")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let password = conn
        .creds
        .get("password")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let db = match conn.creds.get("db") {
        Some(v @ Value::Number(_)) => super::js_whole_u64(v).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    };
    let ssl = match conn.creds.get("ssl") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    };
    let ca_cert = conn
        .creds
        .get("caCert")
        .and_then(Value::as_str)
        .filter(|s| !js_trim(s).is_empty())
        .map(str::to_string);
    Ok(RedisConn {
        host,
        port: port as u16,
        username,
        password,
        db,
        ssl,
        ca_cert,
    })
}

struct RedisClient {
    reader: GuardedResp2Reader<Box<dyn PinnedIo>>,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
}

impl RedisClient {
    async fn send_cmd(
        &mut self,
        args: &[&[u8]],
        writes_unsafe: bool,
    ) -> Result<RespValue, ConnectorError> {
        let raw = encode_resp_cmd(args);
        let fut = async {
            self.reader
                .stream
                .write_all(&raw)
                .await
                .map_err(|_| conn_closed_err(writes_unsafe))?;
            self.reader
                .stream
                .flush()
                .await
                .map_err(|_| conn_closed_err(writes_unsafe))?;
            self.reader.read_value(writes_unsafe).await
        };
        let reply = if let Some(mut rx) = self.cancel_rx.clone() {
            if *rx.borrow() {
                return Err(conn_closed_err(writes_unsafe));
            }
            let mut fut = std::pin::pin!(fut);
            loop {
                tokio::select! {
                    biased;
                    changed = rx.changed() => {
                        if *rx.borrow() || changed.is_err() {
                            return Err(conn_closed_err(writes_unsafe));
                        }
                    }
                    res = &mut fut => break res?,
                }
            }
        } else {
            fut.await?
        };
        if let RespValue::Error(msg) = reply {
            return Err(classify_redis_err_msg(&msg, writes_unsafe));
        }
        Ok(reply)
    }
}

async fn connect_redis(ctx: &ConnectorContext<'_>) -> Result<(RedisConn, RedisClient), ConnectorError> {
    let conn = parse_redis_creds(ctx)?;

    // RUN-SEC-031: refuse plaintext connections unless explicitly opted in.
    if !conn.ssl && std::env::var("KINETICFLUX_ALLOW_INSECURE_REDIS_STREAMS").as_deref() != Ok("1") {
        return Err(ConnectorError::plain(
            "",
            VENDOR,
            "Redis Streams: refusing a plaintext connection to a public host — the AUTH password and every stream payload would be sent in cleartext across the public internet. Enable \"Use SSL/TLS\" on the connector credential, or set KINETICFLUX_ALLOW_INSECURE_REDIS_STREAMS=1 on the worker to explicitly opt into plaintext for a self-hosted instance that intentionally does not use TLS.",
        ));
    }

    let (io, _addr) = connect_pinned_io(
        ctx,
        VENDOR,
        &["redis", "rediss", "tcp"],
        &conn.host,
        conn.port,
        conn.ssl,
        conn.ca_cert.as_deref(),
        CONNECT_TIMEOUT,
        || conn_closed_err(false),
    )
    .await?;

    let mut client = RedisClient {
        reader: GuardedResp2Reader::new(io),
        cancel_rx: ctx.cancel_rx.clone(),
    };

    if let Some(ref pass) = conn.password {
        let res = if let Some(ref user) = conn.username {
            client.send_cmd(&[b"AUTH", user.as_bytes(), pass.as_bytes()], false).await
        } else {
            client.send_cmd(&[b"AUTH", pass.as_bytes()], false).await
        };
        if let Err(e) = res {
            if e.message == "Connection is closed." {
                return Err(network_err(
                    "The Redis server closed the connection before it was ready.".to_string(),
                    None,
                ));
            }
            return Err(e);
        }
    }
    if conn.db > 0 {
        let db_s = conn.db.to_string();
        if let Err(e) = client.send_cmd(&[b"SELECT", db_s.as_bytes()], false).await {
            if e.message == "Connection is closed." {
                return Err(network_err(
                    "The Redis server closed the connection before it was ready.".to_string(),
                    None,
                ));
            }
            return Err(e);
        }
    }
    Ok((conn, client))
}

fn parse_stream_entries(val: RespValue) -> Vec<Value> {
    let RespValue::Array(Some(items)) = val else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let RespValue::Array(Some(pair)) = item else {
            continue;
        };
        if pair.len() < 2 {
            continue;
        }
        let id = pair[0].as_lossy_string();
        let mut fields = Map::new();
        if let RespValue::Array(Some(fv)) = &pair[1] {
            let mut i = 0;
            while i + 1 < fv.len() {
                fields.insert(fv[i].as_lossy_string(), json!(fv[i + 1].as_lossy_string()));
                i += 2;
            }
        }
        out.push(json!({ "id": id, "fields": fields }));
    }
    out
}

fn kebab_to_camel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut upper = false;
    for c in s.chars() {
        if c == '-' {
            upper = true;
        } else if upper {
            out.push(c.to_ascii_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn run_add<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let stream = req_str_input(ctx, "stream");
        let id = ctx
            .inputs
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("*");
        let max_len = ctx.inputs.get("maxLen").and_then(super::js_whole_u64);
        let fields = ctx
            .inputs
            .get("fields")
            .and_then(Value::as_object)
            .ok_or_else(|| ConnectorError::plain("", VENDOR, "fields: expected object"))?;

        let (_conn, mut client) = connect_redis(ctx).await?;

        let mut owned: Vec<Vec<u8>> = Vec::with_capacity(6 + fields.len() * 2);
        owned.push(b"XADD".to_vec());
        owned.push(stream.as_bytes().to_vec());
        if let Some(ml) = max_len {
            owned.push(b"MAXLEN".to_vec());
            owned.push(b"~".to_vec());
            owned.push(ml.to_string().into_bytes());
        }
        owned.push(id.as_bytes().to_vec());
        for (k, v) in fields {
            owned.push(k.as_bytes().to_vec());
            let vs = match v {
                Value::String(s) => s.clone(),
                other => serde_json::to_string(other).unwrap_or_default(),
            };
            owned.push(vs.into_bytes());
        }
        let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let reply = client.send_cmd(&refs, true).await?;
        let entry_id = match reply {
            RespValue::Bulk(None) | RespValue::Array(None) => {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "XADD returned null — stream may be full or the ID was rejected",
                ));
            }
            other => other.as_lossy_string(),
        };
        Ok(json!({ "id": entry_id }))
    })
}

/// Connection check: signs in, chooses the database and asks for a sign of life.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let (_conn, mut client) = connect_redis(ctx).await?;
    let reply = client.send_cmd(&[b"PING"], false).await?.as_lossy_string();
    if reply == "PONG" { Ok(()) } else { Err(ConnectorError::plain("", VENDOR, format!("Unexpected PING reply: {reply}"))) }
}

fn run_length<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let stream = req_str_input(ctx, "stream");
        let (_conn, mut client) = connect_redis(ctx).await?;
        let reply = client.send_cmd(&[b"XLEN", stream.as_bytes()], false).await?;
        let length = match reply {
            RespValue::Integer(n) => n.max(0),
            other => other.as_lossy_string().parse::<i64>().unwrap_or(0).max(0),
        };
        Ok(json!({ "length": length }))
    })
}

fn run_trim<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let stream = req_str_input(ctx, "stream");
        let max_len = ctx.inputs.get("maxLen").and_then(super::js_whole_u64).unwrap_or(1);
        let approximate = ctx
            .inputs
            .get("approximate")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let (_conn, mut client) = connect_redis(ctx).await?;
        let ml = max_len.to_string();
        let reply = if approximate {
            client
                .send_cmd(&[b"XTRIM", stream.as_bytes(), b"MAXLEN", b"~", ml.as_bytes()], false)
                .await?
        } else {
            client
                .send_cmd(&[b"XTRIM", stream.as_bytes(), b"MAXLEN", ml.as_bytes()], false)
                .await?
        };
        let deleted = match reply {
            RespValue::Integer(n) => n.max(0),
            other => other.as_lossy_string().parse::<i64>().unwrap_or(0).max(0),
        };
        Ok(json!({ "deleted": deleted }))
    })
}

fn run_range<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let stream = req_str_input(ctx, "stream");
        let start = ctx
            .inputs
            .get("start")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let end = ctx
            .inputs
            .get("end")
            .and_then(Value::as_str)
            .unwrap_or("+");
        let count = ctx
            .inputs
            .get("count")
            .and_then(super::js_whole_u64)
            .map(|n| n as usize)
            .unwrap_or(MAX_COUNT);
        let (_conn, mut client) = connect_redis(ctx).await?;
        let cnt = count.to_string();
        let reply = client
            .send_cmd(
                &[
                    b"XRANGE",
                    stream.as_bytes(),
                    start.as_bytes(),
                    end.as_bytes(),
                    b"COUNT",
                    cnt.as_bytes(),
                ],
                false,
            )
            .await?;
        Ok(json!({ "entries": parse_stream_entries(reply) }))
    })
}

fn run_read<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let streams_raw = req_str_input(ctx, "streams");
        let ids_raw = req_str_input(ctx, "ids");
        let count = ctx
            .inputs
            .get("count")
            .and_then(super::js_whole_u64)
            .map(|n| n as usize)
            .unwrap_or(MAX_COUNT);
        let block_ms = ctx.inputs.get("blockMs").and_then(super::js_whole_u64);

        let stream_list: Vec<&str> = streams_raw
            .split('\n')
            .map(js_trim)
            .filter(|s| !s.is_empty())
            .collect();
        let id_list: Vec<&str> = ids_raw
            .split('\n')
            .map(js_trim)
            .filter(|s| !s.is_empty())
            .collect();
        if stream_list.len() != id_list.len() {
            return Err(ConnectorError::plain(
                "",
                VENDOR,
                format!(
                    "RedisStreamReadComponent: streams count ({}) must match ids count ({})",
                    stream_list.len(),
                    id_list.len()
                ),
            ));
        }

        if ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(conn_closed_err(false));
        }
        let (_conn, mut client) = connect_redis(ctx).await?;

        let cnt = count.to_string();
        let mut owned: Vec<Vec<u8>> = Vec::with_capacity(6 + stream_list.len() * 2);
        owned.push(b"XREAD".to_vec());
        owned.push(b"COUNT".to_vec());
        owned.push(cnt.into_bytes());
        if let Some(bm) = block_ms.filter(|&b| b > 0) {
            owned.push(b"BLOCK".to_vec());
            owned.push(bm.min(MAX_BLOCK_MS).to_string().into_bytes());
        }
        owned.push(b"STREAMS".to_vec());
        for s in &stream_list {
            owned.push(s.as_bytes().to_vec());
        }
        for id in &id_list {
            owned.push(id.as_bytes().to_vec());
        }
        let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let reply = client.send_cmd(&refs, false).await?;
        let RespValue::Array(Some(streams)) = reply else {
            return Ok(json!({ "entries": [] }));
        };
        let mut out = Vec::with_capacity(streams.len());
        for s in streams {
            let RespValue::Array(Some(mut pair)) = s else {
                continue;
            };
            if pair.len() < 2 {
                continue;
            }
            let sname = pair[0].as_lossy_string();
            let raw_entries = pair.swap_remove(1);
            out.push(json!({
                "stream": sname,
                "entries": parse_stream_entries(raw_entries),
            }));
        }
        Ok(json!({ "entries": out }))
    })
}

fn run_info<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let stream = req_str_input(ctx, "stream");
        let (_conn, mut client) = connect_redis(ctx).await?;
        let reply = client
            .send_cmd(&[b"XINFO", b"STREAM", stream.as_bytes()], false)
            .await?;
        let mut info = Map::new();
        if let RespValue::Array(Some(items)) = reply {
            let mut i = 0;
            while i + 1 < items.len() {
                let key = kebab_to_camel(&items[i].as_lossy_string());
                let val = match &items[i + 1] {
                    RespValue::Integer(n) => json!(n),
                    RespValue::Bulk(None) | RespValue::Array(None) => Value::Null,
                    RespValue::Bulk(Some(b)) => json!(String::from_utf8_lossy(b).into_owned()),
                    RespValue::SimpleString(s) => json!(s),
                    RespValue::Error(s) => json!(s),
                    RespValue::Array(Some(pair)) if pair.len() == 2 => {
                        let entry_id = pair[0].as_lossy_string();
                        let mut fields = Map::new();
                        if let RespValue::Array(Some(fv)) = &pair[1] {
                            let mut j = 0;
                            while j + 1 < fv.len() {
                                fields.insert(
                                    fv[j].as_lossy_string(),
                                    json!(fv[j + 1].as_lossy_string()),
                                );
                                j += 2;
                            }
                        }
                        json!({ "id": entry_id, "fields": fields })
                    }
                    RespValue::Array(Some(arr)) => Value::Array(
                        arr.iter()
                            .map(|x| match x {
                                RespValue::Integer(n) => json!(n),
                                RespValue::Bulk(None) | RespValue::Array(None) => Value::Null,
                                other => json!(other.as_lossy_string()),
                            })
                            .collect(),
                    ),
                };
                info.insert(key, val);
                i += 2;
            }
        }
        Ok(json!({ "info": info }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        ConnectorStepEntry {
            component_id: "redis-streams.redis-stream-add",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Unsafe),
            event_filter: None,
            runner: ConnectorRunner::Native(run_add),
        },
        ConnectorStepEntry {
            component_id: "redis-streams.redis-stream-info",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::ReadOnly),
            event_filter: None,
            runner: ConnectorRunner::Native(run_info),
        },
        ConnectorStepEntry {
            component_id: "redis-streams.redis-stream-length",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::ReadOnly),
            event_filter: None,
            runner: ConnectorRunner::Native(run_length),
        },
        ConnectorStepEntry {
            component_id: "redis-streams.redis-stream-range",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::ReadOnly),
            event_filter: None,
            runner: ConnectorRunner::Native(run_range),
        },
        ConnectorStepEntry {
            component_id: "redis-streams.redis-stream-read",
            version: 3,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::ReadOnly),
            event_filter: None,
            runner: ConnectorRunner::Native(run_read),
        },
        ConnectorStepEntry {
            component_id: "redis-streams.redis-stream-trim",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Idempotent),
            event_filter: None,
            runner: ConnectorRunner::Native(run_trim),
        },
    ]
}
