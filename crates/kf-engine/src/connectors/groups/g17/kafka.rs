//! Group G17 — Apache Kafka connector (`kafka.kafka-produce` v1).
//!
//! Uses `krafka = "=0.44.0"` (pure Rust on Tokio + rustls/ring + zstd; no librdkafka/OpenSSL).
//! Minimum supported broker floor: **Apache Kafka 3.9+ / Redpanda** (Decision B3, `notes/n2.md`).
//!
//! Guarantees:
//! - Every broker connection (bootstrap, metadata-discovered leaders, and coordinators) routes
//!   through an in-process SOCKS5 SSRF-guard proxy on `127.0.0.1:0` that parses `ATYP=0x01`,
//!   `ATYP=0x03` (unresolved domain), and `ATYP=0x04`, validates via `http_guard::is_blocked_ip`
//!   (honoring `allow_private_ips` and `test_origin_rewrites`), and dials the exact pinned IP.
//!   Blocked targets receive SOCKS5 reply `0x02` without ever being dialed.
//! - Exclusive `caCert` TLS pinning via `TlsConfig::with_ca_cert_pem` (no plaintext fallback).
//! - Explicit `.max_response_size(8 MiB)` (matching Node `MAX_OTHER_BYTES`),
//!   `.allow_auto_create_topics(true)` (matching Node `kafkajs` default),
//!   `.metrics_push(false)`, `.max_block(10s)`.
//! - Write-once safety (Option 1 — explicit pre-send allowlist): calls `note_write_started`
//!   immediately before `producer.send`. Once called, EVERY error except an error `krafka`
//!   guarantees occurred strictly before any `Produce` request left the client
//!   (`DeliveryTimeout { possibly_written: false }`, `Config`, `Serialization`, `Compression`,
//!   or metadata errors from `ensure_partition_count`) calls `note_write_applied` and returns
//!   `repeat_unsafe: true, retryable: false` with `"the write may have happened"`.
//! - Cancellation immediately aborts active proxy tunnel tasks and closes TCP sockets.
//! - Known `krafka` differences vs Node (`notes/n2.md` §2):
//!   - `MAX_PBKDF2_ITERATIONS` is `1_000_000` (vs Node's `100_000`).
//!   - `MAX_HONOURED_THROTTLE_MS` is `5 min` (vs Node's `60 s`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;

use krafka::auth::{AuthConfig, TlsConfig};
use krafka::error::ErrorCode;
use krafka::producer::Acks;
use krafka::{CloseOptions, Kafka, KrafkaError, ProxyConfig, Record};
use regex::Regex;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::connectors::groups::g17::pinned_socket;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::http_guard;
use crate::repeat_safety::{RepeatSafety, RequestKind};

pub const KAFKA_DEFAULT_BROKER_PORT: u16 = 9092;
const KAFKA_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const KAFKA_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const KAFKA_MAX_BLOCK: Duration = Duration::from_secs(10);
const KAFKA_DELIVERY_TIMEOUT: Duration = Duration::from_secs(35);
const KAFKA_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_OTHER_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Redaction & Broker Parsing (`kafka.errors.ts`, `_shared.ts`)
// ---------------------------------------------------------------------------

pub fn redact_kafka_secret(s: &str) -> String {
    static RE_PW: OnceLock<Regex> = OnceLock::new();
    static RE_SASL_PW: OnceLock<Regex> = OnceLock::new();
    static RE_USERINFO: OnceLock<Regex> = OnceLock::new();
    let re_pw = RE_PW.get_or_init(|| Regex::new(r#"(?i)password['":=\s]+[^\s'"&,}]{4,}"#).unwrap());
    let re_sasl_pw = RE_SASL_PW.get_or_init(|| Regex::new(r#"(?i)sasl\.password['":=\s]+[^\s'"&,}]{4,}"#).unwrap());
    // Linear-time alternation matching passwords with embedded '@' while preserving host:port.
    let re_ui = RE_USERINFO.get_or_init(|| {
        Regex::new(r"(?i):([^@:/]+(?:@[^@:/]+)*)@([a-z0-9._-]+:\d{2,5})").unwrap()
    });
    let step1 = re_pw.replace_all(s, "password=[REDACTED]");
    let step2 = re_sasl_pw.replace_all(&step1, "sasl.password=[REDACTED]");
    re_ui.replace_all(&step2, ":[REDACTED]@$2").into_owned()
}

/// IPv6-aware RFC-3986 `host:port` splitter matching `_shared.ts::parseBrokerHostPort`.
pub fn parse_broker_host_port(entry: &str) -> (String, u16) {
    let s = entry.trim();
    if let Some(rest) = s.strip_prefix('[')
        && let Some(close) = rest.find(']')
    {
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(KAFKA_DEFAULT_BROKER_PORT);
        return (host.to_string(), port);
    }
    if s.bytes().filter(|&b| b == b':').count() == 1
        && let Some((host, p)) = s.rsplit_once(':')
    {
        let port = p
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .unwrap_or(KAFKA_DEFAULT_BROKER_PORT);
        return (host.to_string(), port);
    }
    (s.to_string(), KAFKA_DEFAULT_BROKER_PORT)
}

// ---------------------------------------------------------------------------
// EffectScope Helpers
// ---------------------------------------------------------------------------

fn note_observed(ctx: &ConnectorContext<'_>) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_observed();
    }
}

fn note_write_started(ctx: &ConnectorContext<'_>) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_sdk_request(RequestKind::Write);
    }
}

fn note_write_refused(ctx: &ConnectorContext<'_>, status_hint: u16) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_refusal(true, Some(status_hint));
    }
}

fn note_write_applied(ctx: &ConnectorContext<'_>) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_write_applied();
    }
}

// ---------------------------------------------------------------------------
// In-Process SOCKS5 SSRF-Guard Proxy (`notes/n2.md` §3)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ProxyPolicy {
    allow_private_ips: bool,
    test_block_unrewritten_origins: bool,
    test_origin_rewrites: std::collections::HashMap<String, String>,
    cancel_rx: Option<watch::Receiver<bool>>,
}

impl ProxyPolicy {
    fn from_ctx(ctx: &ConnectorContext<'_>) -> Self {
        Self {
            allow_private_ips: ctx.http_opts.allow_private_ips,
            test_block_unrewritten_origins: ctx.http_opts.test_block_unrewritten_origins,
            test_origin_rewrites: ctx.http_opts.test_origin_rewrites.clone(),
            cancel_rx: ctx.cancel_rx.clone(),
        }
    }

    async fn resolve_and_check(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        let host_clean = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let fmt_host = if host_clean.contains(':') {
            format!("[{host_clean}]")
        } else {
            host_clean.to_string()
        };

        for scheme in ["kafka", "kafkas"] {
            let key = format!("{scheme}://{fmt_host}:{port}");
            if let Some(target) = self.test_origin_rewrites.get(&key) {
                let addr: SocketAddr = target
                    .parse()
                    .map_err(|_| format!("invalid rewrite address for {key}"))?;
                return Ok(vec![addr]);
            }
        }
        if self.test_block_unrewritten_origins {
            return Err(format!("host not allowed: {host_clean}"));
        }

        if let Ok(ip) = host_clean.parse::<IpAddr>() {
            if !self.allow_private_ips && http_guard::is_blocked_ip(ip) {
                return Err(format!("host not allowed: {host_clean}"));
            }
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        // One answer for unknown names and those of an inner network, as `pinnedHost.ts`.
        let addrs: Vec<SocketAddr> = tokio::time::timeout(Duration::from_millis(crate::settings::settings().dns_timeout_ms), tokio::net::lookup_host((host_clean, port)))
            .await
            .map_err(|_| format!("DNS resolution timed out: {host_clean}"))?
            .map_or_else(|_| Vec::new(), Iterator::collect);
        if addrs.is_empty() || (!self.allow_private_ips && addrs.iter().any(|addr| http_guard::is_blocked_ip(addr.ip()))) {
            return Err(format!("host not allowed: {host_clean}"));
        }
        Ok(addrs)
    }
}

pub(super) struct Socks5ProxyGuard {
    addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Socks5ProxyGuard {
    async fn start(policy: ProxyPolicy) -> Result<Self, ConnectorError> {
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            kafka_err(
                "CONNECTOR_NETWORK_ERROR",
                format!("Failed to bind local Kafka proxy: {e}"),
                true,
                false,
                None,
            )
        })?;
        let addr = listener.local_addr().map_err(|e| {
            kafka_err(
                "CONNECTOR_NETWORK_ERROR",
                format!("Failed to read local Kafka proxy address: {e}"),
                true,
                false,
                None,
            )
        })?;
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let mut cancel_rx = policy.cancel_rx.clone();

        let task = tokio::spawn(async move {
            let mut tunnels = JoinSet::new();
            loop {
                let wait_cancel = async {
                    match cancel_rx.as_mut() {
                        Some(rx) => {
                            let _ = rx.changed().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    _ = stop_rx.changed() => {
                        tunnels.abort_all();
                        break;
                    }
                    _ = wait_cancel => {
                        tunnels.abort_all();
                        break;
                    }
                    res = listener.accept() => {
                        let Ok((client, _)) = res else { break };
                        let pol = policy.clone();
                        let mut s_rx = stop_rx.clone();
                        let mut c_rx = policy.cancel_rx.clone();
                        tunnels.spawn(async move {
                            let wait_c = async {
                                match c_rx.as_mut() {
                                    Some(rx) => {
                                        let _ = rx.changed().await;
                                    }
                                    None => std::future::pending::<()>().await,
                                }
                            };
                            tokio::select! {
                                _ = s_rx.changed() => {}
                                _ = wait_c => {}
                                _ = handle_socks5_client(client, pol) => {}
                            }
                        });
                    }
                    Some(_) = tunnels.join_next(), if !tunnels.is_empty() => {}
                }
            }
        });

        Ok(Self {
            addr,
            stop_tx,
            task: Some(task),
        })
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for Socks5ProxyGuard {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

async fn socks5_reply(client: &mut TcpStream, rep: u8) {
    let reply = [0x05u8, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    let _ = client.write_all(&reply).await;
    let _ = client.flush().await;
}

async fn handle_socks5_client(mut client: TcpStream, policy: ProxyPolicy) {
    // 1. Greeting: VER, NMETHODS, METHODS...
    let mut hdr = [0u8; 2];
    if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
        return;
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if client.read_exact(&mut methods).await.is_err() {
        return;
    }
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05u8, 0xFF]).await;
        return;
    }
    if client.write_all(&[0x05u8, 0x00]).await.is_err() {
        return;
    }

    // 2. Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
    let mut req = [0u8; 4];
    if client.read_exact(&mut req).await.is_err() || req[0] != 0x05 || req[1] != 0x01 {
        socks5_reply(&mut client, 0x07).await; // command not supported
        return;
    }
    let host = match req[3] {
        0x01 => {
            let mut b = [0u8; 4];
            if client.read_exact(&mut b).await.is_err() {
                return;
            }
            IpAddr::V4(Ipv4Addr::from(b)).to_string()
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            if client.read_exact(&mut len_b).await.is_err() {
                return;
            }
            let mut dom = vec![0u8; len_b[0] as usize];
            if client.read_exact(&mut dom).await.is_err() {
                return;
            }
            match String::from_utf8(dom) {
                Ok(s) => s,
                Err(_) => {
                    socks5_reply(&mut client, 0x02).await;
                    return;
                }
            }
        }
        0x04 => {
            let mut b = [0u8; 16];
            if client.read_exact(&mut b).await.is_err() {
                return;
            }
            IpAddr::V6(Ipv6Addr::from(b)).to_string()
        }
        _ => {
            socks5_reply(&mut client, 0x08).await; // address type not supported
            return;
        }
    };
    let mut port_b = [0u8; 2];
    if client.read_exact(&mut port_b).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(port_b);

    // 3. Validate & pin target IP (always).
    let addrs = match policy.resolve_and_check(&host, port).await {
        Ok(a) => a,
        Err(_) => {
            socks5_reply(&mut client, 0x02).await; // connection not allowed by ruleset
            return;
        }
    };

    // 4. Connect to the exact validated IP(s).
    let mut upstream = None;
    for addr in addrs {
        if let Ok(Ok(stream)) = tokio::time::timeout(KAFKA_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            let _ = stream.set_nodelay(true);
            upstream = Some(stream);
            break;
        }
    }
    let Some(mut upstream) = upstream else {
        socks5_reply(&mut client, 0x05).await; // connection refused
        return;
    };

    if client.write_all(&[0x05u8, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

// ---------------------------------------------------------------------------
// Error Classification (`kafka.errors.ts`) & Write-Once Guard
// ---------------------------------------------------------------------------

fn kafka_err(
    code: &str,
    message: String,
    retryable: bool,
    repeat_unsafe: bool,
    vendor_error: Option<String>,
) -> ConnectorError {
    ConnectorError {
        code: code.to_string(),
        vendor: "kafka".to_string(),
        message: redact_kafka_secret(&message),
        retryable,
        repeat_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error,
    }
}

/// Explicit pre-send allowlist: returns `true` ONLY for errors `krafka` guarantees were raised
/// strictly before any `Produce` request left the client. Any broker/auth error returned after a
/// possible earlier lost attempt (e.g. `TopicAuthorizationFailed`, `MessageTooLarge`, or SASL
/// auth failure on reconnect) is NOT allowed to clear `repeat_unsafe`.
fn is_pre_send_refusal(err: &KrafkaError) -> bool {
    match err {
        KrafkaError::DeliveryTimeout { possibly_written: false, .. } => true,
        KrafkaError::Config { .. }
        | KrafkaError::Serialization { .. }
        | KrafkaError::Compression { .. } => true,
        KrafkaError::Broker { message, .. } => {
            message.contains("is still not present in cluster metadata")
                || message.starts_with("metadata for topic ")
        }
        KrafkaError::Timeout { operation } => {
            operation.contains("is not present in cluster metadata")
        }
        _ => false,
    }
}

pub(super) fn wrap_kafka_error(err: &KrafkaError, after_send: bool) -> ConnectorError {
    let raw_msg = err.to_string();
    let msg = redact_kafka_secret(&raw_msg);

    // Once `producer.send` may have put a Produce byte on the wire, every non-pre-send error
    // MUST stay non-retryable, `repeat_unsafe: true`, and warn that the write may have happened.
    if after_send {
        if let KrafkaError::DeliveryTimeout { possibly_written: true, .. } = err {
            return kafka_err(
                "CONNECTOR_API_ERROR",
                format!("Kafka delivery timed out after the write may have been sent; the write may have happened. {msg}"),
                false,
                true,
                Some("DELIVERY_TIMEOUT".into()),
            );
        }
        if let KrafkaError::Auth { .. } = err {
            let lower = raw_msg.to_lowercase();
            let (code, v_err) = if !lower.contains("sasl") && (lower.contains("tls") || lower.contains("certificate")) {
                ("CONNECTOR_NETWORK_ERROR", "TLS_ERROR")
            } else {
                ("CONNECTOR_AUTH_FAILED", "SASL_AUTHENTICATION_FAILED")
            };
            return kafka_err(
                code,
                format!("Kafka produce outcome is unknown; the write may have happened. {msg}"),
                false,
                true,
                Some(v_err.into()),
            );
        }
        if let KrafkaError::Broker { code, .. } = err {
            return kafka_err(
                "CONNECTOR_API_ERROR",
                format!("Kafka produce outcome is unknown; the write may have happened. {msg}"),
                false,
                true,
                Some(format!("{code:?}")),
            );
        }
        return kafka_err(
            "CONNECTOR_API_ERROR",
            format!("Kafka connection lost after produce started; the write may have happened. {msg}"),
            false,
            true,
            None,
        );
    }

    if let KrafkaError::Config { message } = err {
        if message.contains("invalid partition given with record")
            || message.contains("not in the range [0,")
        {
            return kafka_err(
                "CONNECTOR_API_ERROR",
                format!("Kafka topic has no such partition: {msg}"),
                false,
                false,
                Some("INVALID_PARTITION".into()),
            );
        }
        return kafka_err("CONNECTOR_API_ERROR", msg, false, false, None);
    }

    if let KrafkaError::Auth { .. } = err {
        // Note: krafka maps both TLS certificate rejections and SASL auth errors to Auth.
        let lower = raw_msg.to_lowercase();
        if !lower.contains("sasl") && (lower.contains("tls") || lower.contains("certificate")) {
            return kafka_err(
                "CONNECTOR_NETWORK_ERROR",
                msg,
                true,
                false,
                Some("TLS_ERROR".into()),
            );
        }
        return kafka_err(
            "CONNECTOR_AUTH_FAILED",
            msg,
            false,
            false,
            Some("SASL_AUTHENTICATION_FAILED".into()),
        );
    }

    if let KrafkaError::Broker { code, .. } = err {
        let code_name = format!("{code:?}");
        if matches!(
            code,
            ErrorCode::SaslAuthenticationFailed
                | ErrorCode::IllegalSaslState
                | ErrorCode::UnsupportedSaslMechanism
        ) {
            return kafka_err("CONNECTOR_AUTH_FAILED", msg, false, false, Some(code_name));
        }
        if matches!(
            code,
            ErrorCode::UnknownTopicOrPartition
                | ErrorCode::InvalidTopic
                | ErrorCode::TopicAuthorizationFailed
                | ErrorCode::ClusterAuthorizationFailed
                | ErrorCode::MessageTooLarge
                | ErrorCode::RecordListTooLarge
                | ErrorCode::InvalidRequiredAcks
                | ErrorCode::InvalidPartitions
                | ErrorCode::UnsupportedVersion
        ) {
            return kafka_err("CONNECTOR_API_ERROR", msg, false, false, Some(code_name));
        }
        return kafka_err("CONNECTOR_NETWORK_ERROR", msg, err.is_retriable(), false, Some(code_name));
    }

    if let KrafkaError::DeliveryTimeout { .. } = err {
        return kafka_err("CONNECTOR_NETWORK_ERROR", msg, false, false, Some("DELIVERY_TIMEOUT".into()));
    }

    if matches!(err, KrafkaError::Network(_) | KrafkaError::Timeout { .. }) || err.is_retriable() {
        return kafka_err("CONNECTOR_NETWORK_ERROR", msg, true, false, None);
    }

    kafka_err("CONNECTOR_API_ERROR", msg, false, false, None)
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

pub(super) struct KafkaCreds<'a> {
    brokers: Vec<String>,
    sasl_mechanism: &'a str,
    username: &'a str,
    password: &'a str,
    ssl: bool,
    ca_cert: Option<&'a str>,
}

pub(super) fn read_creds<'a>(ctx: &'a ConnectorContext<'_>) -> Result<KafkaCreds<'a>, ConnectorError> {
    let conn = ctx
        .connection
        .ok_or_else(|| ConnectorError::plain("", "kafka", "Missing Kafka credentials"))?;
    if conn.auth_type != "KAFKA_SASL" {
        return Err(ConnectorError::plain(
            "",
            "kafka",
            format!("Expected KAFKA_SASL credentials, got {}", conn.auth_type),
        ));
    }
    let brokers_raw = conn
        .creds
        .get("brokers")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ConnectorError::plain("", "kafka", "Missing brokers in Kafka credentials"))?;
    let brokers: Vec<String> = brokers_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if brokers.is_empty() {
        return Err(ConnectorError::plain("", "kafka", "Missing brokers in Kafka credentials"));
    }
    let sasl_mechanism = conn
        .creds
        .get("saslMechanism")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ConnectorError::plain("", "kafka", "Missing saslMechanism in Kafka credentials"))?;
    let username = conn
        .creds
        .get("username")
        .and_then(Value::as_str)
        .ok_or_else(|| ConnectorError::plain("", "kafka", "Missing username in Kafka credentials"))?;
    let password = conn
        .creds
        .get("password")
        .and_then(Value::as_str)
        .ok_or_else(|| ConnectorError::plain("", "kafka", "Missing password in Kafka credentials"))?;
    // Per _credentialSchema.ts: "If you choose nothing, TLS is used."
    let ssl = match conn.creds.get("ssl") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                true
            } else {
                !trimmed.eq_ignore_ascii_case("false")
            }
        }
        _ => true,
    };
    let ca_cert = conn
        .creds
        .get("caCert")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());

    Ok(KafkaCreds {
        brokers,
        sasl_mechanism,
        username,
        password,
        ssl,
        ca_cert,
    })
}

fn is_cancelled(ctx: &ConnectorContext<'_>) -> bool {
    ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow())
}

/// Opens a connection and signs in. The proxy must live as long as the client.
pub(super) async fn connect(
    ctx: &ConnectorContext<'_>,
    creds: &KafkaCreds<'_>,
    max_response_bytes: usize,
) -> Result<(Kafka, Socks5ProxyGuard), ConnectorError> {
    // Fail-fast SSRF pre-check for all seed brokers (matching _shared.ts).
    for broker in &creds.brokers {
        let (host, port) = parse_broker_host_port(broker);
        pinned_socket::resolve_and_pin_addrs(
            ctx,
            "kafka",
            &["kafka", "kafkas"],
            &host,
            port,
            || kafka_err("CONNECTOR_API_ERROR", "Kafka operation aborted".into(), false, false, None),
        )
        .await?;
    }

    // Start in-process SOCKS5 SSRF-guard proxy so bootstrap, metadata leaders,
    // and coordinators all pass IP checks and pin their exact validated IP.
    let proxy = Socks5ProxyGuard::start(ProxyPolicy::from_ctx(ctx)).await?;

    let mut auth = match creds.sasl_mechanism.to_ascii_lowercase().as_str() {
        "plain" => AuthConfig::sasl_plain(creds.username, creds.password),
        "scram-sha-256" => AuthConfig::sasl_scram_sha256(creds.username, creds.password),
        "scram-sha-512" => AuthConfig::sasl_scram_sha512(creds.username, creds.password),
        other => {
            return Err(ConnectorError::plain(
                "",
                "kafka",
                format!("Unsupported SASL mechanism: {other}"),
            ));
        }
    };
    if creds.ssl {
        let mut tls = TlsConfig::new();
        if let Some(ca) = creds.ca_cert {
            tls = tls.with_ca_cert_pem(ca.as_bytes().to_vec());
        }
        auth = auth.with_tls(tls);
    }

    let bootstrap = creds.brokers.join(",");
    let kafka = pinned_socket::race_cancel(
        &ctx.cancel_rx,
        Kafka::builder(bootstrap)
            .client_id("kineticflux")
            .proxy(ProxyConfig::new(proxy.addr().to_string()))
            .max_response_size(max_response_bytes)
            .allow_auto_create_topics(true)
            .connect_timeout(KAFKA_CONNECT_TIMEOUT)
            .request_timeout(KAFKA_REQUEST_TIMEOUT)
            .security(auth)
            .connect(),
        || kafka_err("CONNECTOR_API_ERROR", "Kafka operation aborted".into(), false, false, None),
    )
    .await?
    .map_err(|e| wrap_kafka_error(&e, false))?;
    Ok((kafka, proxy))
}

/// Connection check: signs in and asks who belongs to the cluster, which every user may.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let creds = read_creds(ctx)?;
    let (kafka, proxy) = connect(ctx, &creds, MAX_OTHER_RESPONSE_BYTES).await?;
    let asked = kafka.admin().describe_cluster(krafka::admin::DescribeClusterOptions::default()).await;
    drop(proxy);
    asked.map(|_| ()).map_err(|e| wrap_kafka_error(&e, false))
}

// ---------------------------------------------------------------------------
// Action: `kafka.kafka-produce` v1
// ---------------------------------------------------------------------------

fn run_kafka_produce<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = read_creds(ctx)?;
        let topic = ctx
            .inputs
            .get("topic")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ConnectorError::plain("", "kafka", "Missing required input: topic"))?;
        let value = ctx
            .inputs
            .get("value")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ConnectorError::plain("", "kafka", "Missing required input: value"))?;
        let key = ctx.inputs.get("key").and_then(Value::as_str);
        let partition = ctx
            .inputs
            .get("partition")
            .and_then(super::js_whole_i64)
            .map(|p| i32::try_from(p).unwrap_or(-1));
        if let Some(p) = partition
            && p < 0
        {
            return Err(ConnectorError::plain("", "kafka", "Partition must be >= 0"));
        }
        let headers_map = ctx.inputs.get("headers").and_then(Value::as_object);

        note_observed(ctx);

        let (kafka, proxy) = connect(ctx, &creds, MAX_OTHER_RESPONSE_BYTES).await?;

        let producer = pinned_socket::race_cancel(
            &ctx.cancel_rx,
            kafka
                .producer()
                .acks(Acks::All)
                .idempotent(true)
                .max_block(KAFKA_MAX_BLOCK)
                .delivery_timeout(KAFKA_DELIVERY_TIMEOUT)
                .metrics_push(false)
                .build(),
            || kafka_err("CONNECTOR_API_ERROR", "Kafka operation aborted".into(), false, false, None),
        )
        .await?
        .map_err(|e| wrap_kafka_error(&e, false))?;

        // Build record matching kafka-produce.component.ts (coerce non-string headers via JSON).
        let mut record = Record::new(topic.to_string(), value.as_bytes().to_vec());
        if let Some(k) = key {
            record = record.key(k.as_bytes().to_vec());
        }
        if let Some(p) = partition {
            record = record.partition(p);
        }
        if let Some(map) = headers_map {
            for (k, v) in map {
                let s = match v.as_str() {
                    Some(st) => st.to_string(),
                    None => {
                        let mut out = String::new();
                        crate::js_number::json_stringify_js(v, &mut out);
                        out
                    }
                };
                record = record.header(k.clone(), s.into_bytes());
            }
        }

        // Write-once rule: mark started BEFORE producer.send; once started, every outcome
        // except a proven refusal marks write_applied and fails non-retryable.
        note_write_started(ctx);
        let send_res = pinned_socket::race_cancel(
            &ctx.cancel_rx,
            producer.send(record),
            || {
                kafka_err(
                    "CONNECTOR_API_ERROR",
                    "Kafka operation aborted after produce started; the write may have happened.".into(),
                    false,
                    true,
                    None,
                )
            },
        )
        .await;

        let out = match send_res {
            Err(cancel_err) => {
                note_write_applied(ctx);
                Err(cancel_err)
            }
            Ok(Err(kerr)) => {
                if is_pre_send_refusal(&kerr) {
                    note_write_refused(ctx, 400);
                    Err(wrap_kafka_error(&kerr, false))
                } else {
                    note_write_applied(ctx);
                    Err(wrap_kafka_error(&kerr, true))
                }
            }
            Ok(Ok(meta)) => Ok(json!({
                "results": [
                    {
                        "partition": meta.partition,
                        "offset": meta.offset.to_string(),
                    }
                ]
            })),
        };

        if !is_cancelled(ctx) {
            let _ = producer
                .close_with(CloseOptions::new().timeout(KAFKA_CLOSE_TIMEOUT))
                .await;
        }
        drop(proxy);
        out
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![ConnectorStepEntry {
        component_id: "kafka.kafka-produce",
        version: 1,
        kind: ConnectorKind::Action,
        repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Unsafe),
        event_filter: None,
        runner: ConnectorRunner::Native(run_kafka_produce),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_stringify_js_handles_deep_values_iteratively_without_null() {
        for depth in [100, 300] {
            let mut cur = json!({ "n": 5.0, "v": "DEEPVALUE" });
            for _ in 0..depth {
                cur = json!({ "a": cur });
            }
            let mut out = String::new();
            crate::js_number::json_stringify_js(&cur, &mut out);
            assert!(out.contains("\"DEEPVALUE\""), "depth {depth} lost value");
            assert!(out.contains("\"n\":5,"), "depth {depth} did not format 5.0 as 5");
            assert!(!out.contains("null"), "depth {depth} emitted null");
        }
    }
}
