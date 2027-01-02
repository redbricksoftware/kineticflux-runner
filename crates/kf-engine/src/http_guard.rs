use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use thiserror::Error;
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::telemetry;

use crate::memory_budget::{MemoryBudget, MemoryBudgetError, MemoryLease, DEFAULT_BUDGET_WAIT_TIMEOUT};

pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Per-frame overhead charged against the chunk-cost budget (replaces the arbitrary 16,384 count cliff).
/// Honest 20,000 × 32 B streams cost 5.12 MB (allowed under >= 16 MB floor), while 10 MB / 50 MB
/// 1-byte floods are cut off promptly once framing overhead exceeds `max(2 * max_bytes, 16 MB)`.
pub const CHUNK_OVERHEAD_BYTES: usize = 256;
pub const MIN_CHUNK_COST_BUDGET: usize = 16 * 1024 * 1024;

/// Normalize an HTTP header value by trimming HTTP whitespace (`\t`, `\n`, `\r`, ` `) at both ends,
/// matching Node/undici `Headers` normalization.
pub fn normalize_header_value(v: &str) -> &str {
    v.trim_matches(['\t', '\n', '\r', ' '])
}

/// Returns true when `v` contains only valid HTTP header value characters matching Node's
/// `validateHeaderValue` (`\t`, `0x20..=0x7E`, and Latin-1 `0x80..=0xFF`). Rejects CTLs
/// (`\r`, `\n`, `\0`, `0x7F`, etc.) and code points above `U+00FF`.
pub fn is_valid_header_value(v: &str) -> bool {
    v.chars()
        .all(|c| c == '\t' || ('\x20'..='\x7e').contains(&c) || ('\u{0080}'..='\u{00ff}').contains(&c))
}

/// Convert a validated header value (`U+0000..=U+00FF`, no CR/LF/NUL/forbidden CTL)
/// into single-byte Latin-1 (ISO-8859-1) octets matching Node/undici wire bytes
/// (`'é'` -> `0xE9`, NOT UTF-8 `0xC3 0xA9`).
pub fn header_value_to_latin1_bytes(name: &str, v: &str) -> Result<HeaderValue, HttpGuardError> {
    if !is_valid_header_value(v) {
        return Err(invalid_header_value_err(name, v));
    }
    let bytes: Vec<u8> = v.chars().map(|c| c as u8).collect();
    HeaderValue::from_bytes(&bytes).map_err(|_| invalid_header_value_err(name, v))
}

fn invalid_header_value_err(name: &str, value: &str) -> HttpGuardError {
    if value.chars().any(|c| (c as u32) > 0xff) {
        HttpGuardError::InvalidHeader(format!(
            "header \"{name}\" contains a character above U+00FF that is not allowed in HTTP headers"
        ))
    } else if value.contains('\r') || value.contains('\n') {
        HttpGuardError::InvalidHeader(format!(
            "header \"{name}\" contains a line break that is not allowed in HTTP headers"
        ))
    } else {
        HttpGuardError::InvalidHeader(format!(
            "header \"{name}\" contains a control character that is not allowed in HTTP headers"
        ))
    }
}

#[derive(Debug, Error)]
pub enum HttpGuardError {
    #[error("not a valid URL: {0}")]
    InvalidUrl(String),
    #[error("http not allowed. Use an address that starts with https://.")]
    InsecureHttp,
    #[error("host not allowed")]
    BlockedHost,
    #[error("too many redirects (exceeded {0})")]
    TooManyRedirects(usize),
    /// From one origin to another. Names no more of an address: a path or query can hold a secret.
    #[error("{0} redirected this request to another address, {1}. The data was not sent there. If you trust that address, use it as the URL.")]
    CrossOriginBodyRefused(String, String),
    #[error("{0} redirected this request to another address, {1}. This step does not go there.")]
    OtherOriginRefused(String, String),
    /// By [`HttpGuardOptions::redirect_check`].
    #[error("{0}")]
    RedirectRefused(String),
    #[error("response exceeded {0} bytes cap")]
    ResponseTooLarge(usize),
    #[error("response sent too many tiny chunks")]
    ChunkFlood,
    #[error("response body stalled for {0:?}")]
    BodyStalled(Duration),
    #[error("request timed out after {0:?}")]
    Timeout(Duration),
    #[error("pre-response transport error: {0}")]
    PreResponseTransport(String),
    #[error("post-send transport error: {0}")]
    PostSendTransport(String),
    #[error("cancelled")]
    Cancelled,
    #[error("{0}")]
    MemoryBudget(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("{0}")]
    InvalidHeader(String),
    #[error("another worker has taken over this run")]
    TakenOver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HttpEffect {
    Read,
    Write,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RecordedEffect {
    pub url: String,
    pub method: String,
    pub effect: HttpEffect,
    pub status: Option<u16>,
}

/// Process-level witness analogous to Node's `diagnostics_channel` in `repeat-safety.ts`.
/// Every outbound request made through `HttpGuard` (and Postgres) MUST report here before bytes leave.
#[derive(Clone, Default)]
pub struct EffectWitness {
    inner: Arc<Mutex<Vec<RecordedEffect>>>,
}

impl EffectWitness {
    pub fn record(&self, url: impl Into<String>, method: impl Into<String>, effect: HttpEffect, status: Option<u16>) {
        self.inner.lock().expect("witness lock").push(RecordedEffect {
            url: url.into(),
            method: method.into(),
            effect,
            status,
        });
    }

    pub fn snapshot(&self) -> Vec<RecordedEffect> {
        self.inner.lock().expect("witness lock").clone()
    }
}

/// Hook passed on `HttpGuardOptions` so every outgoing write awaits `before_write`
/// (first-write persistence + heartbeat recency confirmation) before leaving the process.
#[derive(Clone)]
pub struct HttpWriteGuard {
    pub guard: Arc<dyn crate::runtime_services::WriteGuard>,
    pub vertex_id: String,
    pub harmless: bool,
}

impl std::fmt::Debug for HttpWriteGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpWriteGuard")
            .field("vertex_id", &self.vertex_id)
            .field("harmless", &self.harmless)
            .finish()
    }
}

/// Parse a `Retry-After` header (integer/float seconds or RFC 7231 HTTP-date) into milliseconds.
pub fn parse_retry_after_ms(headers: &HashMap<String, String>) -> Option<u64> {
    let raw = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))?.1.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(secs) = raw.parse::<f64>() {
        if secs.is_finite() && secs > 0.0 {
            return Some((secs * 1000.0).ceil() as u64);
        }
        return None;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(raw) {
        let diff_ms = (dt.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_milliseconds();
        if diff_ms > 0 {
            return Some(diff_ms as u64);
        }
    }
    None
}

/// A POST that is answered with 301, 302 or 303 was applied, and the hops after it only read. And a
/// redirect can lead a GET to an address that names another method.
#[derive(Debug, Default)]
pub struct HopTrace {
    pub applied_by_redirect: AtomicBool,
    pub last_is_unsafe: AtomicBool,
}

impl HopTrace {
    /// May the request be sent again? `refused`: the last hop certainly did nothing.
    pub fn may_repeat(&self, refused: bool) -> bool {
        !self.applied_by_redirect.load(Ordering::SeqCst) && (refused || !self.last_is_unsafe.load(Ordering::SeqCst))
    }
}

/// What happens to an answer with a `content-encoding`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Packing {
    #[default]
    Unpack,
    /// An answer that is not packed as it says is returned as it was received, and is no error.
    UnpackIfWhole,
    /// For stores of files: they name the encoding that the file was stored with, and the file is wanted as it is.
    Keep,
}

type PathCheck = dyn Fn(&str) -> Result<(), String> + Send + Sync;

/// Gets the path of a redirect, and says why the request may not go there.
#[derive(Clone)]
pub struct RedirectCheck(Arc<PathCheck>);

impl RedirectCheck {
    pub fn new(check: impl Fn(&str) -> Result<(), String> + Send + Sync + 'static) -> Self {
        Self(Arc::new(check))
    }
}

impl std::fmt::Debug for RedirectCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RedirectCheck")
    }
}

/// The address of the next hop.
fn follow_to(from: &Url, location: &str, opts: &HttpGuardOptions) -> Result<String, HttpGuardError> {
    let next = from.join(location).map_err(|e| HttpGuardError::InvalidUrl(e.to_string()))?;
    if let Some(check) = &opts.redirect_check {
        (check.0)(next.path()).map_err(HttpGuardError::RedirectRefused)?;
    }
    Ok(next.to_string())
}

#[derive(Debug, Clone)]
pub struct HttpGuardOptions {
    pub allow_insecure_http: bool,
    pub allow_private_ips: bool,
    /// See `EngineOptions::on_customer_agent`.
    pub on_customer_agent: bool,
    pub max_response_bytes: usize,
    pub max_redirects: usize,
    pub timeout: Duration,
    pub body_stall_timeout: Option<Duration>,
    pub dns_timeout: Duration,
    pub allowed_hosts: Option<Vec<String>>,
    /// Extra credential header values (e.g. arbitrary API-key header names) to strip cross-origin.
    pub credential_headers: HashMap<String, String>,
    /// For an address that nobody but the caller vouches for. Other steps follow as `followRedirects` of Node does: without credentials.
    pub same_origin_only: bool,
    /// What refuses the path of the first request refuses that of a redirect too.
    pub redirect_check: Option<RedirectCheck>,
    /// Optional extra root CA certificate (DER-encoded) for self-signed HTTPS test servers.
    /// Keeps full certificate chain + SNI hostname verification enabled.
    pub extra_ca_cert_der: Option<Vec<u8>>,
    /// Our own certificate, for a server that asks for one. Such connections are never shared.
    pub client_identity: Option<crate::client_identity::ClientIdentity>,
    /// Optional cooperative cancellation signal (fires `true` when run/step is aborted).
    pub cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    /// Optional process-wide memory budget (`(budget, run_id)`).
    pub memory_budget: Option<(Arc<MemoryBudget>, u64)>,
    /// Optional pre-request admission estimate (bytes reserved BEFORE contacting the server).
    pub admission_bytes: Option<usize>,
    /// Optional organization identifier enabling per-org, per-checked-address HTTP/1.1
    /// keep-alive connection reuse. When `None` (default), connections are never pooled.
    pub org_id: Option<String>,
    /// Optional status code that stops redirect following (used by `core.api-poller` for `untilStatus`).
    pub stop_redirect_on_status: Option<u16>,
    /// Optional override for `body_read_error` / byte-cap: keep `is_method_downgrade` matching Node PUT 301/302.
    pub preserve_put_on_301_302: bool,
    pub packing: Packing,
    /// With a counter, a request gets a second more for every 50 KB that it sends or receives: a large file may take longer than
    /// `timeout`, a connection that hangs may not. Each request counts for itself.
    pub moved_bytes: Option<Arc<AtomicU64>>,
    /// When true and `hop == max_redirects`, return the raw 3xx response instead of `TooManyRedirects` (matches `redirect: 'manual'`).
    pub return_redirect_response: bool,
    /// When `Some(cap)`, stop reading response body once `cap` bytes are buffered and return `truncated: true`
    /// instead of returning `ResponseTooLarge` (used by `core.file-upload` matching Node's 64 KB cap).
    pub truncate_response_at: Option<usize>,
    /// Optional write guard awaited before any write hop leaves the process.
    pub write_guard: Option<HttpWriteGuard>,
    /// Optional `EffectScope` for recording outbound HTTP start/status/error evidence.
    pub effect_scope: Option<Arc<crate::repeat_safety::EffectScope>>,
    /// Test-only origin rewrites (`"https://api.example"` -> `"http://127.0.0.1:<port>"`).
    /// Never populated from worker config or environment variables.
    #[doc(hidden)]
    pub test_origin_rewrites: HashMap<String, String>,
    /// Test-only: the name server of `mongodb+srv` addresses.
    #[doc(hidden)]
    pub test_dns_server: Option<SocketAddr>,
    /// Test-only: block any request whose origin is not in `test_origin_rewrites`
    /// (zero DNS lookups, zero sockets, even when `test_origin_rewrites` is empty).
    #[doc(hidden)]
    pub test_block_unrewritten_origins: bool,
    /// Waits between tries get shorter by this factor: somebody looks at a connection check, and tests shouldn't take long.
    pub retry_delay_divisor: Option<u64>,
    /// What the hops of a request have done, for the decision to repeat it.
    pub hop_trace: Option<Arc<HopTrace>>,
    /// Test-only: override the `[0.0, 1.0)` jitter factor used in retry backoff formulas.
    #[doc(hidden)]
    pub test_retry_jitter_override: Option<f64>,
}

impl Default for HttpGuardOptions {
    fn default() -> Self {
        Self {
            allow_insecure_http: false,
            allow_private_ips: false,
            on_customer_agent: false,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            timeout: DEFAULT_REQUEST_TIMEOUT,
            body_stall_timeout: Some(Duration::from_secs(10)),
            dns_timeout: Duration::from_millis(crate::settings::settings().dns_timeout_ms),
            allowed_hosts: None,
            credential_headers: HashMap::new(),
            same_origin_only: false,
            redirect_check: None,
            extra_ca_cert_der: None,
            client_identity: None,
            cancel_rx: None,
            memory_budget: None,
            admission_bytes: None,
            org_id: None,
            stop_redirect_on_status: None,
            preserve_put_on_301_302: false,
            return_redirect_response: false,
            packing: Packing::Unpack,
            moved_bytes: None,
            truncate_response_at: None,
            write_guard: None,
            effect_scope: None,
            test_origin_rewrites: HashMap::new(),
            test_dns_server: None,
            test_block_unrewritten_origins: false,
            retry_delay_divisor: None,
            hop_trace: None,
            test_retry_jitter_override: None,
        }
    }
}

pub struct GuardedResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: HashMap<String, String>,
    pub body: Bytes,
    pub body_lease: Option<MemoryLease>,
    pub effect: HttpEffect,
    pub redirects_followed: usize,
    pub dns_lookups: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct PinnedHost {
    pub url: Url,
    pub servername: String,
    pub port: u16,
    pub addresses: Vec<IpAddr>,
    pub dns_lookups: usize,
}

/// Normalize legacy numeric IPv4 encodings (`2130706433`, `0x7f.0.0.1`, `0177.0.0.1`, `127.1`).
pub fn normalize_numeric_host(host: &str) -> String {
    let trimmed = host.trim_end_matches('.');
    if trimmed.parse::<Ipv4Addr>().is_ok() || trimmed.parse::<Ipv6Addr>().is_ok() {
        return trimmed.to_string();
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return trimmed.to_string();
    }
    let mut vals: Vec<u64> = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return trimmed.to_string();
        }
        let v = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() {
                return trimmed.to_string();
            }
            u64::from_str_radix(hex, 16).ok()
        } else if part.len() > 1 && part.starts_with('0') && part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            u64::from_str_radix(&part[1..], 8).ok()
        } else if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse::<u64>().ok()
        } else {
            None
        };
        match v {
            Some(n) => vals.push(n),
            None => return trimmed.to_string(),
        }
    }
    let n = vals.len();
    for &v in &vals[..n - 1] {
        if v > 255 {
            return trimmed.to_string();
        }
    }
    let last = vals[n - 1];
    let limit = 1u64 << (8 * (5 - n));
    if last >= limit {
        return trimmed.to_string();
    }
    let mut ipv4_num: u32 = last as u32;
    for (i, &v) in vals[..n - 1].iter().enumerate() {
        ipv4_num |= (v as u32) << (8 * (3 - i));
    }
    Ipv4Addr::from(ipv4_num).to_string()
}

/// Exact port of `shared-dto/src/network/isBlockedIp.ts`.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_v4(mapped);
            }
            let segs = v6.segments();
            // ::/96 (includes ::, ::1, deprecated IPv4-compatible space)
            if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0 {
                return true;
            }
            // fe80::/10 link-local
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // fc00::/7 ULA
            if (segs[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            // ff00::/8 multicast
            if (segs[0] & 0xff00) == 0xff00 {
                return true;
            }
            // 64:ff9b::/96 NAT64 well-known
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0 {
                return true;
            }
            // 64:ff9b:1::/48 NAT64 local-use
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 1 {
                return true;
            }
            // 2002::/16 6to4
            if segs[0] == 0x2002 {
                return true;
            }
            false
        }
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let val = u32::from_be_bytes(o);
    let in_cidr = |base: [u8; 4], prefix: u32| -> bool {
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        (val & mask) == (u32::from_be_bytes(base) & mask)
    };
    in_cidr([0, 0, 0, 0], 8)
        || in_cidr([10, 0, 0, 0], 8)
        || in_cidr([100, 64, 0, 0], 10)
        || in_cidr([127, 0, 0, 0], 8)
        || in_cidr([169, 254, 0, 0], 16)
        || in_cidr([172, 16, 0, 0], 12)
        || in_cidr([192, 0, 0, 0], 24)
        || in_cidr([192, 0, 2, 0], 24)
        || in_cidr([192, 168, 0, 0], 16)
        || in_cidr([198, 18, 0, 0], 15)
        || in_cidr([198, 51, 100, 0], 24)
        || in_cidr([203, 0, 113, 0], 24)
        || in_cidr([224, 0, 0, 0], 4)
        || in_cidr([240, 0, 0, 0], 4)
        || in_cidr([255, 255, 255, 255], 32)
}

pub fn is_blocked_hostname(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost") || h == "localhost.localdomain"
}

/// Resolve host ONCE, validate ALL returned addresses, and return pinned IPs.
pub async fn resolve_and_validate_host(
    raw_host: &str,
    port: u16,
    allow_private: bool,
    dns_timeout: Duration,
) -> Result<(String, Vec<IpAddr>, usize), HttpGuardError> {
    let unbracketed = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host)
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if !allow_private && is_blocked_hostname(&unbracketed) {
        return Err(HttpGuardError::BlockedHost);
    }

    let normalized = normalize_numeric_host(&unbracketed);
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        if !allow_private && is_blocked_ip(ip) {
            return Err(HttpGuardError::BlockedHost);
        }
        return Ok((unbracketed, vec![ip], 0));
    }

    let addrs = tokio::time::timeout(dns_timeout, lookup_host((normalized.as_str(), port)))
        .await
        .map_err(|_| HttpGuardError::Timeout(dns_timeout))?
        .map_err(|_| HttpGuardError::BlockedHost)?;

    let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
    if ips.is_empty() {
        return Err(HttpGuardError::BlockedHost);
    }
    if !allow_private {
        for &ip in &ips {
            if is_blocked_ip(ip) {
                return Err(HttpGuardError::BlockedHost);
            }
        }
    }
    Ok((normalized, ips, 1))
}

pub async fn validate_and_pin_url(raw_url: &str, opts: &HttpGuardOptions) -> Result<PinnedHost, HttpGuardError> {
    let parsed = Url::parse(raw_url).map_err(|e| HttpGuardError::InvalidUrl(e.to_string()))?;
    match parsed.scheme() {
        "https" => {}
        "http" if opts.allow_insecure_http => {}
        "http" => return Err(HttpGuardError::InsecureHttp),
        _ => return Err(HttpGuardError::BlockedHost),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(HttpGuardError::BlockedHost);
    }
    let host = parsed.host_str().ok_or_else(|| HttpGuardError::InvalidUrl("missing host".into()))?;
    let port = parsed.port_or_known_default().ok_or_else(|| HttpGuardError::InvalidUrl("missing port".into()))?;

    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if let Some(ref allowlist) = opts.allowed_hosts {
        let ok = allowlist.iter().any(|h| h.trim_end_matches('.').to_ascii_lowercase() == unbracketed);
        if !ok {
            return Err(HttpGuardError::BlockedHost);
        }
    }

    let (servername, addresses, dns_lookups) =
        resolve_and_validate_host(host, port, opts.allow_private_ips, opts.dns_timeout).await?;

    Ok(PinnedHost {
        url: parsed,
        servername,
        port,
        addresses,
        dns_lookups,
    })
}

/// Classify whether an HTTP request may write outside the run (using `repeat_safety.rs`).
/// Honors override values (`X-HTTP-Method-Override: GET` stays `Read`; `PATCH`/`DELETE` is `Write`),
/// and marks Slack/Telegram GET endpoints as `Write`.
pub fn classify_http_effect(method: &str, url: &str, headers: &HashMap<String, String>) -> HttpEffect {
    let safety = crate::repeat_safety::repeat_safety_of_http_request(method, url, headers);
    if safety != crate::repeat_safety::RepeatSafety::ReadOnly {
        return HttpEffect::Write;
    }
    let lower_url = url.to_ascii_lowercase();
    if lower_url.contains("slack.com/api/") || lower_url.contains("api.telegram.org/") {
        return HttpEffect::Write;
    }
    if let Ok(parsed) = Url::parse(url) {
        for (k, v) in parsed.query_pairs() {
            let lk = k.to_ascii_lowercase();
            let lv = v.trim().to_ascii_lowercase();
            if matches!(lk.as_str(), "method" | "http_method" | "httpmethod")
                && matches!(lv.as_str(), "post" | "put" | "patch" | "delete" | "merge")
            {
                return HttpEffect::Write;
            }
        }
    }
    HttpEffect::Read
}

fn origin_of(u: &Url) -> String {
    format!("{}://{}:{}", u.scheme(), u.host_str().unwrap_or(""), u.port_or_known_default().unwrap_or(0))
}

/// `URL.origin`, for messages.
fn site_of(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// Where a redirect leads that is to be followed. Any status from 300 to 399 with an address, as in Node.
fn redirect_target<'a>(status: u16, headers: &'a HashMap<String, String>, opts: &HttpGuardOptions) -> Option<&'a String> {
    if !(300..400).contains(&status) || opts.stop_redirect_on_status == Some(status) {
        return None;
    }
    headers.get("location").filter(|location| !location.is_empty())
}

/// Path and query. An empty query is left out, as `URL.search` does.
fn request_target(url: &Url) -> String {
    match url.query().filter(|query| !query.is_empty()) {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    }
}

/// A request that could have a body and has none says so: some servers refuse it with a 411 otherwise.
fn needs_empty_length(method: &str, body: Option<&Bytes>, headers: &HashMap<String, String>) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH")
        && body.is_none_or(Bytes::is_empty)
        && !headers.keys().any(|name| name.eq_ignore_ascii_case("content-length"))
}

fn is_method_downgrade(status: u16, method: &str) -> bool {
    let m = method.to_ascii_uppercase();
    if status == 303 {
        m != "HEAD"
    } else {
        (status == 301 || status == 302) && m == "POST"
    }
}

/// Exact allowlist mirror of `src/components/shared/http/redirectAuthPolicy.ts`
/// `SAFE_CROSS_ORIGIN_HEADERS`. Cross-origin redirects forward ONLY these header
/// names (case-insensitive) and drop everything else, declared or not.
pub const SAFE_CROSS_ORIGIN_HEADERS: &[&str] = &[
    "accept",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "cache-control",
    "content-encoding",
    "content-language",
    "content-length",
    "content-md5",
    "content-type",
    "date",
    "expect",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "max-forwards",
    "pragma",
    "prefer",
    "range",
    "te",
    "user-agent",
];

fn strip_credential_headers(
    headers: &mut HashMap<String, String>,
    cred_headers: &HashMap<String, String>,
) {
    let cred_values: Vec<&str> = cred_headers
        .values()
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    headers.retain(|k, v| {
        let lk = k.to_ascii_lowercase();
        if !SAFE_CROSS_ORIGIN_HEADERS.contains(&lk.as_str()) {
            return false;
        }
        // Belt-and-braces: drop any safelisted header whose value equals a declared credential.
        if cred_values.iter().any(|cv| v == *cv) {
            return false;
        }
        true
    });
}

fn drop_content_headers(headers: &mut HashMap<String, String>) {
    headers.retain(|k, _| {
        !matches!(
            k.to_ascii_lowercase().as_str(),
            "content-type" | "content-length" | "content-encoding" | "content-language" | "content-md5"
        )
    });
}

/// Append one or more extra CA certificates (PEM bundle or single DER cert) to `root_store`.
pub fn add_extra_ca_certs(
    root_store: &mut RootCertStore,
    extra_ca: &[u8],
) -> Result<(), String> {
    use rustls::pki_types::pem::PemObject;
    if extra_ca.windows(11).any(|w| w == b"-----BEGIN ") {
        let mut count = 0usize;
        for item in CertificateDer::pem_slice_iter(extra_ca) {
            let cert = item.map_err(|e| format!("invalid PEM certificate: {e}"))?;
            root_store
                .add(cert)
                .map_err(|e| format!("invalid CA cert: {e}"))?;
            count += 1;
        }
        if count == 0 {
            return Err("PEM bundle contained no certificates".to_string());
        }
    } else {
        root_store
            .add(CertificateDer::from(extra_ca.to_vec()))
            .map_err(|e| format!("invalid CA cert: {e}"))?;
    }
    Ok(())
}

/// The usual certificate authorities, and those of `extra_ca_der`.
pub fn build_tls_config(extra_ca_der: Option<&[u8]>) -> Result<Arc<ClientConfig>, HttpGuardError> {
    tls_config_with(extra_ca_der, None)
}

fn tls_config_with(extra_ca_der: Option<&[u8]>, identity: Option<&crate::client_identity::ClientIdentity>) -> Result<Arc<ClientConfig>, HttpGuardError> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(der) = extra_ca_der {
        add_extra_ca_certs(&mut root_store, der).map_err(HttpGuardError::Transport)?;
    }
    let builder = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_root_certificates(root_store);
    Ok(Arc::new(match identity {
        Some(identity) => identity.add_to(builder).map_err(HttpGuardError::Transport)?,
        None => builder.with_no_client_auth(),
    }))
}

fn tls_config(opts: &HttpGuardOptions) -> Result<Arc<ClientConfig>, HttpGuardError> {
    if opts.extra_ca_cert_der.is_some() || opts.client_identity.is_some() {
        return tls_config_with(opts.extra_ca_cert_der.as_deref(), opts.client_identity.as_ref());
    }
    static CFG: std::sync::OnceLock<Arc<ClientConfig>> = std::sync::OnceLock::new();
    Ok(CFG
        .get_or_init(|| build_tls_config(None).expect("default TLS config"))
        .clone())
}

/// Structured repeat-safety evidence derived from an `HttpGuardError` variant at the request site.
/// Never reads error message text.
pub fn error_evidence_of_http_guard_error(e: &HttpGuardError) -> crate::repeat_safety::ErrorEvidence {
    let pre_resp_not_sent = matches!(
        e,
        HttpGuardError::PreResponseTransport(_)
            | HttpGuardError::InvalidUrl(_)
            | HttpGuardError::BlockedHost
            | HttpGuardError::InsecureHttp
            | HttpGuardError::InvalidHeader(_)
            | HttpGuardError::TakenOver
    );
    crate::repeat_safety::ErrorEvidence {
        proven_not_applied: pre_resp_not_sent,
        is_not_sent_connect: pre_resp_not_sent,
        is_transient_transport: matches!(
            e,
            HttpGuardError::PreResponseTransport(_)
                | HttpGuardError::PostSendTransport(_)
                | HttpGuardError::Transport(_)
                | HttpGuardError::Timeout(_)
                | HttpGuardError::BodyStalled(_)
        ),
        is_lost_answer: matches!(
            e,
            HttpGuardError::PostSendTransport(_)
                | HttpGuardError::Timeout(_)
                | HttpGuardError::BodyStalled(_)
        ),
        ..Default::default()
    }
}

/// Structured repeat-safety evidence for an HTTP response status code.
pub fn error_evidence_of_http_status(status: u16) -> crate::repeat_safety::ErrorEvidence {
    crate::repeat_safety::ErrorEvidence {
        http_status: Some(status),
        is_rate_limited_or_auth_failed: matches!(status, 401 | 403 | 429),
        is_transient_transport: status == 408 || status >= 500,
        ..Default::default()
    }
}

/// Execute `guarded_fetch` while reporting start, status, and transport error evidence to `scope`.
#[allow(clippy::too_many_arguments)]
pub async fn guarded_fetch_in_scope(
    raw_url: &str,
    method: &str,
    headers: HashMap<String, String>,
    body: Option<Bytes>,
    opts: &HttpGuardOptions,
    witness: &EffectWitness,
    scope: Option<&Arc<crate::repeat_safety::EffectScope>>,
    kind: crate::repeat_safety::RequestKind,
    names_write: bool,
) -> Result<GuardedResponse, HttpGuardError> {
    let applies = scope.is_some_and(|s| s.record_http_start(kind, names_write));
    match guarded_fetch_inner(raw_url, method, headers, body, opts, witness).await {
        Ok(resp) => {
            if let Some(s) = scope {
                s.record_http_status(kind, resp.status, applies);
            }
            Ok(resp)
        }
        Err(e) => {
            if let Some(s) = scope {
                let ev = error_evidence_of_http_guard_error(&e);
                s.record_http_error(kind, &ev, applies);
            }
            Err(e)
        }
    }
}

fn lookup_test_origin_rewrite<'a>(
    parsed: &Url,
    rewrites: &'a HashMap<String, String>,
) -> Option<&'a str> {
    if rewrites.is_empty() {
        return None;
    }
    let host = parsed.host_str()?;
    let port = parsed.port_or_known_default()?;
    let with_port = format!("{}://{host}:{port}", parsed.scheme());
    if let Some(target) = rewrites.get(&with_port) {
        return Some(target.as_str());
    }
    let is_default = (parsed.scheme() == "https" && port == 443)
        || (parsed.scheme() == "http" && port == 80);
    if is_default {
        let without_port = format!("{}://{host}", parsed.scheme());
        if let Some(target) = rewrites.get(&without_port) {
            return Some(target.as_str());
        }
    }
    None
}

async fn validate_logical_and_resolve_transport(
    raw_url: &str,
    opts: &HttpGuardOptions,
) -> Result<(Url, PinnedHost, bool), HttpGuardError> {
    if opts.test_origin_rewrites.is_empty() && !opts.test_block_unrewritten_origins {
        let pinned = validate_and_pin_url(raw_url, opts).await?;
        let url = pinned.url.clone();
        return Ok((url, pinned, false));
    }
    let logical = Url::parse(raw_url).map_err(|e| HttpGuardError::InvalidUrl(e.to_string()))?;
    match logical.scheme() {
        "https" => {}
        "http" if opts.allow_insecure_http => {}
        "http" => return Err(HttpGuardError::InsecureHttp),
        _ => return Err(HttpGuardError::BlockedHost),
    }
    if !logical.username().is_empty() || logical.password().is_some() {
        return Err(HttpGuardError::BlockedHost);
    }
    let Some(target_base) = lookup_test_origin_rewrite(&logical, &opts.test_origin_rewrites) else {
        if opts.test_block_unrewritten_origins {
            return Err(HttpGuardError::BlockedHost);
        }
        let pinned = validate_and_pin_url(raw_url, opts).await?;
        let url = pinned.url.clone();
        return Ok((url, pinned, false));
    };
    let host = logical
        .host_str()
        .ok_or_else(|| HttpGuardError::InvalidUrl("missing host".into()))?;
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Some(ref allowlist) = opts.allowed_hosts {
        let ok = allowlist
            .iter()
            .any(|h| h.trim_end_matches('.').to_ascii_lowercase() == unbracketed);
        if !ok {
            return Err(HttpGuardError::BlockedHost);
        }
    }
    // Reject obvious loopback/private literal targets even when test_origin_rewrites is active.
    if unbracketed == "localhost"
        || unbracketed.ends_with(".localhost")
        || unbracketed == "localhost.localdomain"
    {
        return Err(HttpGuardError::BlockedHost);
    }
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if is_blocked_ip(ip) && !opts.allow_private_ips {
            return Err(HttpGuardError::BlockedHost);
        }
    }
    let mut transport_url =
        Url::parse(target_base).map_err(|e| HttpGuardError::InvalidUrl(e.to_string()))?;
    transport_url.set_path(logical.path());
    transport_url.set_query(logical.query());
    let t_host = transport_url
        .host_str()
        .ok_or_else(|| HttpGuardError::InvalidUrl("missing rewrite host".into()))?
        .to_string();
    let t_port = transport_url
        .port_or_known_default()
        .ok_or_else(|| HttpGuardError::InvalidUrl("missing rewrite port".into()))?;
    let t_ip: IpAddr = t_host
        .parse()
        .map_err(|_| HttpGuardError::InvalidUrl("test_origin_rewrites target must be literal IP".into()))?;
    let pinned = PinnedHost {
        url: transport_url,
        servername: t_host,
        port: t_port,
        addresses: vec![t_ip],
        dns_lookups: 0,
    };
    Ok((logical, pinned, true))
}

/// Logins and sessions of a GitHub App, Snowflake and OAuth. They and usage reports of an SDK
/// change nothing that matters to the user. These are whole paths: a file may be named
/// "config/token". GitHub, Snowflake and Databricks also run at hosts of the customer.
/// Exact port of `isLogin` + `LOGIN_PATH` from `runner/src/engine/repeat-safety.ts`.
fn is_login_request(method: &str, raw_url: &str) -> bool {
    if !method.eq_ignore_ascii_case("POST") {
        return false;
    }
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let pathname = parsed.path();
    // The parts of a large file for S3 come with POST, too.
    if let Some(q) = parsed.query() {
        for part in q.split('&') {
            let key = part.split('=').next().unwrap_or("");
            if key == "uploads" || key == "uploadId" {
                return false;
            }
        }
    }
    if pathname == "/token" && origin_of(&parsed) == "https://oauth2.googleapis.com" {
        return true;
    }
    static LOGIN_PATH_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = LOGIN_PATH_RE.get_or_init(|| {
        regex::Regex::new(
            r"^(?:(?:/api/v3)?/app/installations/\d+/access_tokens|/session(?:/v1/login-request|/token-request)?|/telemetry/send(?:/\w+)?|(?:/services|/o)?/(?:oauth2?|oidc)(?:/v[\d.]+)?/token|/[\w.-]+/oauth2/v2\.0/token)$",
        )
        .expect("LOGIN_PATH_RE")
    });
    re.is_match(pathname)
}

/// The single outbound HTTP entry point for the entire Rust proof workspace.
/// No other module opens outbound HTTP sockets.
pub async fn guarded_fetch(
    raw_url: &str,
    method: &str,
    headers: HashMap<String, String>,
    body: Option<Bytes>,
    opts: &HttpGuardOptions,
    witness: &EffectWitness,
) -> Result<GuardedResponse, HttpGuardError> {
    let Some(ref scope) = opts.effect_scope else {
        return guarded_fetch_inner(raw_url, method, headers, body, opts, witness).await;
    };
    let req_safety = crate::repeat_safety::repeat_safety_of_http_request(method, raw_url, &headers);
    let kind = if is_login_request(method, raw_url) {
        crate::repeat_safety::RequestKind::Token
    } else if req_safety == crate::repeat_safety::RepeatSafety::ReadOnly {
        crate::repeat_safety::RequestKind::Read
    } else {
        crate::repeat_safety::RequestKind::Write
    };
    let names_write = kind == crate::repeat_safety::RequestKind::Write
        && req_safety == crate::repeat_safety::RepeatSafety::Unsafe
        && crate::repeat_safety::repeat_safety_of_http_method(method)
            == crate::repeat_safety::RepeatSafety::ReadOnly;
    let applies = scope.record_http_start(kind, names_write);
    match guarded_fetch_inner(raw_url, method, headers, body, opts, witness).await {
        Ok(resp) => {
            scope.record_http_status(kind, resp.status, applies);
            Ok(resp)
        }
        Err(e) => {
            let ev = error_evidence_of_http_guard_error(&e);
            scope.record_http_error(kind, &ev, applies);
            Err(e)
        }
    }
}

/// The slowest transfer of a large file that isn't taken for a connection that hangs.
const SLOWEST_BYTES_PER_SECOND: u64 = 50 * 1024;

/// Waits for a request until its time limit, which moves while bytes do (`moved_bytes`).
async fn within_time<T>(request: impl std::future::Future<Output = T>, deadline: Instant, opts: &HttpGuardOptions) -> Result<T, HttpGuardError> {
    let limit = || {
        let moved = opts.moved_bytes.as_ref().map_or(0, |moved| moved.load(Ordering::Relaxed));
        tokio::time::Instant::from_std(deadline) + Duration::from_millis(moved.saturating_mul(1_000) / SLOWEST_BYTES_PER_SECOND)
    };
    let mut request = std::pin::pin!(request);
    loop {
        if let Ok(result) = tokio::time::timeout_at(limit(), &mut request).await {
            return Ok(result);
        }
        if tokio::time::Instant::now() >= limit() {
            return Err(HttpGuardError::Timeout(opts.timeout));
        }
    }
}

async fn guarded_fetch_inner(
    raw_url: &str,
    method: &str,
    mut headers: HashMap<String, String>,
    mut body: Option<Bytes>,
    opts: &HttpGuardOptions,
    witness: &EffectWitness,
) -> Result<GuardedResponse, HttpGuardError> {
    let own_count;
    let opts = if opts.moved_bytes.is_some() {
        own_count = HttpGuardOptions { moved_bytes: Some(Arc::new(AtomicU64::new(0))), ..opts.clone() };
        &own_count
    } else {
        opts
    };
    let deadline = Instant::now() + opts.timeout;
    for v in headers.values_mut() {
        let trimmed = normalize_header_value(v);
        if trimmed.len() != v.len() {
            *v = trimmed.to_string();
        }
    }
    let normalized_cred_headers: HashMap<String, String> = opts
        .credential_headers
        .iter()
        .map(|(k, v)| (k.clone(), normalize_header_value(v).to_string()))
        .collect();
    let mut current_url = raw_url.to_string();
    let mut current_method = method.to_ascii_uppercase();
    let mut stripped = false;
    let mut total_dns = 0usize;
    let mut last_origin: Option<String> = None;
    let mut last_site = String::new();
    let mut last_scheme: Option<String> = None;

    for hop in 0..=opts.max_redirects {
        if opts.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(HttpGuardError::Cancelled);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(HttpGuardError::Timeout(opts.timeout));
        }

        let (logical_url, pinned, was_rewritten) =
            validate_logical_and_resolve_transport(&current_url, opts).await?;
        total_dns += pinned.dns_lookups;
        let this_origin = origin_of(&logical_url);
        let this_scheme = logical_url.scheme().to_ascii_lowercase();

        // Unconditionally refuse HTTPS -> HTTP redirect downgrades even when allow_insecure_http is enabled.
        if last_scheme.as_deref() == Some("https") && this_scheme == "http" {
            return Err(HttpGuardError::InsecureHttp);
        }

        if let Some(ref prev) = last_origin {
            if prev != &this_origin {
                if opts.same_origin_only {
                    return Err(HttpGuardError::OtherOriginRefused(last_site, site_of(&logical_url)));
                }
                if !stripped {
                    strip_credential_headers(&mut headers, &normalized_cred_headers);
                    stripped = true;
                }
                // Refuse to re-send body or mutating method cross-origin (decision 2026-12-22).
                if body.is_some() || matches!(current_method.as_str(), "PUT" | "PATCH" | "DELETE") {
                    return Err(HttpGuardError::CrossOriginBodyRefused(last_site, site_of(&logical_url)));
                }
            }
        }
        last_origin = Some(this_origin);
        last_site = site_of(&logical_url);
        last_scheme = Some(this_scheme);

        if let Some(ref trace) = opts.hop_trace {
            let safety = crate::repeat_safety::repeat_safety_of_http_request(&current_method, logical_url.as_str(), &headers);
            trace.last_is_unsafe.store(safety == crate::repeat_safety::RepeatSafety::Unsafe, Ordering::SeqCst);
        }
        let effect = classify_http_effect(&current_method, logical_url.as_str(), &headers);
        // Reserve an admission slot BEFORE asking the remote server ("who does not fit waits before asking").
        let admission_lease = if let Some((ref b, rid)) = opts.memory_budget {
            let est = opts
                .admission_bytes
                .unwrap_or_else(|| (10 * 1024 * 1024).min(b.limit_bytes() / 2))
                .min(opts.max_response_bytes);
            if est > 0 && b.limit_bytes() < usize::MAX {
                Some(
                    b.acquire_for_answer(rid, est, opts.cancel_rx.as_ref(), DEFAULT_BUDGET_WAIT_TIMEOUT)
                        .await
                        .map_err(|e| match e {
                            MemoryBudgetError::Cancelled => HttpGuardError::Cancelled,
                            other => HttpGuardError::MemoryBudget(other.to_string()),
                        })?,
                )
            } else {
                None
            }
        } else {
            None
        };
        // Await write guard (first-write persistence + heartbeat confirm) BEFORE sending any write byte.
        if effect == HttpEffect::Write {
            if let Some(ref wg) = opts.write_guard {
                wg.guard
                    .before_write(&wg.vertex_id, wg.harmless)
                    .await
                    .map_err(|e| match e {
                        crate::runtime_services::WriteGuardError::TakenOver => HttpGuardError::TakenOver,
                        crate::runtime_services::WriteGuardError::Cancelled => HttpGuardError::Cancelled,
                        crate::runtime_services::WriteGuardError::Other(m) => HttpGuardError::Transport(m),
                    })?;
            }
        }
        // Report BEFORE sending any byte over the wire.
        witness.record(logical_url.as_str(), &current_method, effect, None);

        let mut hop_headers = headers.clone();
        if was_rewritten {
            let logical_host = match logical_url.port() {
                Some(p) => format!("{}:{p}", logical_url.host_str().unwrap_or("")),
                None => logical_url.host_str().unwrap_or("").to_string(),
            };
            hop_headers.entry("host".to_string()).or_insert(logical_host);
        }

        let mut request = telemetry::request_span(&current_method, &logical_url, &hop_headers);
        request.add_headers(&mut hop_headers);
        let hop_fut = request.around(fire_pinned_hop_inner(&pinned, &current_method, &hop_headers, body.clone(), opts, admission_lease));
        let answer = if let Some(ref rx) = opts.cancel_rx {
            let mut crx = rx.clone();
            tokio::select! {
                _ = async {
                    while !*crx.borrow() {
                        if crx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                } => Err(HttpGuardError::Cancelled),
                r = within_time(hop_fut, deadline, opts) => r.flatten(),
            }
        } else {
            within_time(hop_fut, deadline, opts).await.flatten()
        };
        match &answer {
            Ok((status, ..)) => request.answered(*status),
            Err(error) => request.failed(error),
        }
        drop(request);
        let (status, resp_headers, resp_body, resp_lease, resp_truncated) = answer?;

        if let Some(ref trace) = opts.hop_trace {
            if matches!(status, 301 | 302 | 303) && trace.last_is_unsafe.load(Ordering::SeqCst) {
                trace.applied_by_redirect.store(true, Ordering::SeqCst);
            }
        }
        if let Some(loc) = redirect_target(status, &resp_headers, opts) {
            if hop == opts.max_redirects {
                if opts.return_redirect_response {
                    return Ok(GuardedResponse {
                        status,
                        final_url: current_url,
                        headers: resp_headers,
                        body: resp_body,
                        body_lease: resp_lease,
                        effect,
                        redirects_followed: hop,
                        dns_lookups: total_dns,
                        truncated: resp_truncated,
                    });
                }
                return Err(HttpGuardError::TooManyRedirects(opts.max_redirects));
            }
            let next_url = follow_to(&logical_url, loc, opts)?;
            let downgrade = if opts.preserve_put_on_301_302 && current_method == "PUT" {
                status == 303
            } else {
                is_method_downgrade(status, &current_method)
            };
            if downgrade {
                current_method = "GET".to_string();
                body = None;
                drop_content_headers(&mut headers);
            }
            current_url = next_url;
            continue;
        }

        return Ok(GuardedResponse {
            status,
            final_url: logical_url.to_string(),
            headers: resp_headers,
            body: resp_body,
            body_lease: resp_lease,
            effect,
            redirects_followed: hop,
            dns_lookups: total_dns,
            truncated: resp_truncated,
        });
    }

    Err(HttpGuardError::TooManyRedirects(opts.max_redirects))
}

pub async fn fire_pinned_hop(
    pinned: &PinnedHost,
    method: &str,
    headers: &HashMap<String, String>,
    body: Option<Bytes>,
    opts: &HttpGuardOptions,
) -> Result<(u16, HashMap<String, String>, Bytes), HttpGuardError> {
    let (status, resp_headers, resp_body, _) =
        fire_pinned_hop_with_lease(pinned, method, headers, body, opts, None).await?;
    Ok((status, resp_headers, resp_body))
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct PoolKey {
    org_id: String,
    scheme: String,
    servername: String,
    port: u16,
    ip: IpAddr,
    ca_cert_der: Option<Vec<u8>>,
}

struct PooledConn {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    guard_state: Arc<HeadGuardState>,
    last_used: Instant,
}

const MAX_POOL_ENTRIES: usize = 256;
const POOL_IDLE_TTL: Duration = Duration::from_secs(60);

struct PinnedConnPool {
    idle: HashMap<PoolKey, Vec<PooledConn>>,
    total: usize,
}

impl PinnedConnPool {
    fn new() -> Self {
        Self { idle: HashMap::new(), total: 0 }
    }

    fn reap_idle(&mut self) {
        let now = Instant::now();
        let mut removed = 0usize;
        self.idle.retain(|_, list| {
            let before = list.len();
            list.retain(|c| now.duration_since(c.last_used) <= POOL_IDLE_TTL && !c.sender.is_closed());
            removed += before - list.len();
            !list.is_empty()
        });
        self.total = self.total.saturating_sub(removed);
    }

    fn checkout_any(
        &mut self,
        org_id: &str,
        pinned: &PinnedHost,
        ca_cert_der: Option<&[u8]>,
    ) -> Option<(PoolKey, PooledConn)> {
        self.reap_idle();
        let scheme = pinned.url.scheme();
        for &ip in &pinned.addresses {
            let key = PoolKey {
                org_id: org_id.to_string(),
                scheme: scheme.to_string(),
                servername: pinned.servername.clone(),
                port: pinned.port,
                ip,
                ca_cert_der: ca_cert_der.map(|b| b.to_vec()),
            };
            if let Some(list) = self.idle.get_mut(&key) {
                while let Some(conn) = list.pop() {
                    self.total = self.total.saturating_sub(1);
                    if !conn.sender.is_closed() && conn.sender.is_ready() {
                        if list.is_empty() {
                            self.idle.remove(&key);
                        }
                        return Some((key, conn));
                    }
                }
                self.idle.remove(&key);
            }
        }
        None
    }

    fn checkin(&mut self, key: PoolKey, mut conn: PooledConn) {
        if conn.sender.is_closed() {
            return;
        }
        self.reap_idle();
        if self.total >= MAX_POOL_ENTRIES {
            return;
        }
        conn.last_used = Instant::now();
        self.idle.entry(key).or_default().push(conn);
        self.total += 1;
    }
}

fn conn_pool() -> &'static std::sync::Mutex<PinnedConnPool> {
    static POOL: std::sync::OnceLock<std::sync::Mutex<PinnedConnPool>> = std::sync::OnceLock::new();
    POOL.get_or_init(|| std::sync::Mutex::new(PinnedConnPool::new()))
}

struct HeadGuardState {
    checking_head: std::sync::atomic::AtomicBool,
    info_count: std::sync::atomic::AtomicUsize,
    guard_err: std::sync::Mutex<Option<String>>,
}

impl HeadGuardState {
    fn new() -> Self {
        Self {
            checking_head: std::sync::atomic::AtomicBool::new(true),
            info_count: std::sync::atomic::AtomicUsize::new(0),
            guard_err: std::sync::Mutex::new(None),
        }
    }
    fn reset(&self) {
        self.checking_head.store(true, std::sync::atomic::Ordering::Release);
        self.info_count.store(0, std::sync::atomic::Ordering::Release);
        *self.guard_err.lock().unwrap() = None;
    }
    fn record_err(&self, msg: &str) -> std::io::Error {
        *self.guard_err.lock().unwrap() = Some(msg.to_string());
        std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
    }
    fn take_err(&self) -> Option<String> {
        self.guard_err.lock().unwrap().take()
    }
}

pub async fn fire_pinned_hop_with_lease(
    pinned: &PinnedHost,
    method: &str,
    headers: &HashMap<String, String>,
    body: Option<Bytes>,
    opts: &HttpGuardOptions,
    admission_lease: Option<MemoryLease>,
) -> Result<(u16, HashMap<String, String>, Bytes, Option<MemoryLease>), HttpGuardError> {
    let (s, h, b, l, _) =
        fire_pinned_hop_inner(pinned, method, headers, body, opts, admission_lease).await?;
    Ok((s, h, b, l))
}

fn no_connection((kind, text): (std::io::ErrorKind, String)) -> HttpGuardError {
    telemetry::not_connected(kind);
    HttpGuardError::PreResponseTransport(text)
}

async fn fire_pinned_hop_inner(
    pinned: &PinnedHost,
    method: &str,
    headers: &HashMap<String, String>,
    body: Option<Bytes>,
    opts: &HttpGuardOptions,
    admission_lease: Option<MemoryLease>,
) -> Result<(u16, HashMap<String, String>, Bytes, Option<MemoryLease>, bool), HttpGuardError> {
    let path_and_query = request_target(&pinned.url);
    let host_header = if pinned.port == pinned.url.port_or_known_default().unwrap_or(0)
        && ((pinned.url.scheme() == "https" && pinned.port == 443)
            || (pinned.url.scheme() == "http" && pinned.port == 80))
    {
        if pinned.servername.contains(':') {
            format!("[{}]", pinned.servername)
        } else {
            pinned.servername.clone()
        }
    } else if pinned.servername.contains(':') {
        format!("[{}]:{}", pinned.servername, pinned.port)
    } else {
        format!("{}:{}", pinned.servername, pinned.port)
    };

    let build_req = || -> Result<Request<Full<Bytes>>, HttpGuardError> {
        let m = Method::from_bytes(method.as_bytes())
            .map_err(|_| HttpGuardError::InvalidHeader(format!("invalid HTTP method \"{method}\"")))?;
        let mut req_builder = Request::builder()
            .method(m)
            .uri(&path_and_query)
            .header(hyper::header::HOST, &host_header);
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host") {
                continue;
            }
            let hn = HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| HttpGuardError::InvalidHeader(format!("invalid header name \"{k}\"")))?;
            let hv = header_value_to_latin1_bytes(k, v)?;
            req_builder = req_builder.header(hn, hv);
        }
        if needs_empty_length(method, body.as_ref(), headers) {
            req_builder = req_builder.header(hyper::header::CONTENT_LENGTH, 0);
        }
        req_builder
            .body(Full::new(body.clone().unwrap_or_default()))
            .map_err(|e| HttpGuardError::Transport(e.to_string()))
    };

    // Fast path: reuse an idle keep-alive connection strictly for the SAME org_id AND a freshly
    // validated IP in `pinned.addresses`. Re-arm HttpHeadGuard before sending.
    let mut admission_lease = admission_lease;
    if let Some(ref org_id) = opts.org_id {
        let reused = conn_pool()
            .lock()
            .unwrap()
            .checkout_any(org_id, pinned, opts.extra_ca_cert_der.as_deref());
        if let Some((key, conn)) = reused {
            telemetry::connected_to(key.ip, key.port);
            conn.guard_state.reset();
            let req = build_req()?;
            match send_and_read_on_sender(
                conn.sender,
                conn.guard_state,
                req,
                method,
                opts,
                &mut admission_lease,
                Some(key),
            )
            .await
            {
                Ok(res) => return Ok(res),
                Err(HttpGuardError::PostSendTransport(msg)) => {
                    // A dead pooled connection MUST NEVER repeat an unsafe write.
                    let safety = crate::repeat_safety::repeat_safety_of_http_request(method, pinned.url.as_str(), headers);
                    if safety == crate::repeat_safety::RepeatSafety::Unsafe {
                        return Err(HttpGuardError::PostSendTransport(msg));
                    }
                    // For ReadOnly / Idempotent requests, drop the stale pooled connection and
                    // fall through once to open a fresh TCP connection.
                }
                Err(other) => return Err(other),
            }
        }
    }

    // Try every validated address (supports dead-first-IP failover and dual-stack IPv6 + IPv4).
    let mut tcp_opt = None;
    let mut connected_ip: Option<IpAddr> = None;
    let mut last_err = (std::io::ErrorKind::Other, String::new());
    let per_addr_timeout = Duration::from_secs(5).min(opts.timeout);
    for &target_ip in &pinned.addresses {
        let sock_addr = SocketAddr::new(target_ip, pinned.port);
        match tokio::time::timeout(per_addr_timeout, TcpStream::connect(sock_addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                telemetry::connected_to(target_ip, pinned.port);
                tcp_opt = Some(stream);
                connected_ip = Some(target_ip);
                break;
            }
            Ok(Err(e)) => last_err = (e.kind(), e.to_string()),
            Err(_) => last_err = (std::io::ErrorKind::TimedOut, format!("connect to {sock_addr} timed out")),
        }
    }
    let tcp = tcp_opt.ok_or_else(|| no_connection(last_err))?;
    let pool_key = opts.org_id.as_ref().and_then(|org_id| {
        connected_ip.map(|ip| PoolKey {
            org_id: org_id.clone(),
            scheme: pinned.url.scheme().to_string(),
            servername: pinned.servername.clone(),
            port: pinned.port,
            ip,
            ca_cert_der: opts.extra_ca_cert_der.clone(),
        })
    });
    let req = build_req()?;

    if pinned.url.scheme() == "https" {
        let server_name = ServerName::try_from(pinned.servername.clone())
            .map_err(|_| HttpGuardError::BlockedHost)?;
        let connector = TlsConnector::from(tls_config(opts)?);
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| HttpGuardError::Transport(e.to_string()))?;
        send_and_read(TokioIo::new(tls), req, method, opts, admission_lease, pool_key).await
    } else {
        send_and_read(TokioIo::new(tcp), req, method, opts, admission_lease, pool_key).await
    }
}

pub const MAX_ENCODING_DEPTH: usize = 4;

fn read_bounded<R: std::io::Read>(
    mut reader: R,
    max_bytes: usize,
    lease: Option<&mut MemoryLease>,
) -> Result<Vec<u8>, HttpGuardError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let mut lease = lease;
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| HttpGuardError::Transport(format!("decompress failed: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(HttpGuardError::ResponseTooLarge(max_bytes));
        }
        if let Some(ref mut l) = lease {
            if out.len() + n > l.bytes() {
                l.resize(out.len() + n)
                    .map_err(|e| HttpGuardError::MemoryBudget(e.to_string()))?;
            }
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Streaming bounded decompression for `Content-Encoding` (`gzip`, `x-gzip`, `deflate`, `br`, `zstd`).
/// Applies stacked encodings in reverse order (RFC 9110), capping stack depth at `MAX_ENCODING_DEPTH`,
/// and stops immediately if unpacked size exceeds `max_unpacked_bytes` or the memory budget.
pub fn decompress_bounded(
    encoded: &[u8],
    content_encoding: &str,
    max_unpacked_bytes: usize,
) -> Result<Bytes, HttpGuardError> {
    decompress_bounded_with_lease(encoded, content_encoding, max_unpacked_bytes, None)
}

pub fn decompress_bounded_with_lease(
    encoded: &[u8],
    content_encoding: &str,
    max_unpacked_bytes: usize,
    mut lease: Option<&mut MemoryLease>,
) -> Result<Bytes, HttpGuardError> {
    let encodings: Vec<String> = content_encoding
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "identity")
        .collect();
    if encodings.is_empty() {
        return Ok(Bytes::copy_from_slice(encoded));
    }
    if encodings.len() > MAX_ENCODING_DEPTH {
        return Err(HttpGuardError::Transport(format!(
            "too many content-encoding layers ({} > {MAX_ENCODING_DEPTH})",
            encodings.len()
        )));
    }
    let mut current = encoded.to_vec();
    for enc in encodings.into_iter().rev() {
        current = match enc.as_str() {
            // Servers do not agree on what these names mean, so the content decides.
            "gzip" | "x-gzip" | "compress" | "x-compress" | "deflate" => {
                let packed = || std::io::Cursor::new(&current);
                let ways: [Box<dyn std::io::Read + '_>; 4] = [
                    Box::new(flate2::read::MultiGzDecoder::new(packed())),
                    // With something behind it that is no gzip.
                    Box::new(flate2::read::GzDecoder::new(packed())),
                    Box::new(flate2::read::ZlibDecoder::new(packed())),
                    Box::new(flate2::read::DeflateDecoder::new(packed())),
                ];
                let mut unpacked = None;
                for way in ways {
                    match read_bounded(way, max_unpacked_bytes, lease.as_deref_mut()) {
                        Err(error @ HttpGuardError::Transport(_)) => unpacked = unpacked.or(Some(Err(error))),
                        other => {
                            unpacked = Some(other);
                            break;
                        }
                    }
                }
                unpacked.expect("tried four ways")?
            }
            "br" => {
                let dec = brotli::Decompressor::new(std::io::Cursor::new(&current), 16 * 1024);
                read_bounded(dec, max_unpacked_bytes, lease.as_deref_mut())?
            }
            "zstd" => {
                let dec = zstd::stream::read::Decoder::new(std::io::Cursor::new(&current))
                    .map_err(|e| HttpGuardError::Transport(format!("zstd init failed: {e}")))?;
                read_bounded(dec, max_unpacked_bytes, lease.as_deref_mut())?
            }
            // Nobody can unpack it, so the answer stays as it was received.
            _ => return Ok(Bytes::copy_from_slice(encoded)),
        };
    }
    if let Some(ref mut l) = lease {
        let _ = l.resize(current.len());
    }
    Ok(Bytes::from(current))
}

/// Guarded HTTP/1 transport wrapper that inspects response head lines before hyper parses them:
/// rejects ambiguous responses carrying both `Content-Length` and `Transfer-Encoding`,
/// caps total response-head bytes (64 KiB), header count (256), and `1xx` responses (8).
struct HttpHeadGuard<IO> {
    inner: IO,
    head_buf: Vec<u8>,
    state: Arc<HeadGuardState>,
}

impl<IO> HttpHeadGuard<IO> {
    fn new(inner: IO, state: Arc<HeadGuardState>) -> Self {
        Self {
            inner,
            head_buf: Vec::new(),
            state,
        }
    }
}

impl<IO: hyper::rt::Read + Unpin> hyper::rt::Read for HttpHeadGuard<IO> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut tmp = [0u8; 8192];
        let max_take = buf.remaining().min(tmp.len());
        let mut rbuf = hyper::rt::ReadBuf::new(&mut tmp[..max_take]);
        let poll = std::pin::Pin::new(&mut self.inner).poll_read(cx, rbuf.unfilled());
        match poll {
            std::task::Poll::Ready(Ok(())) => {
                let data = rbuf.filled();
                if self.state.checking_head.load(std::sync::atomic::Ordering::Acquire) && !data.is_empty() {
                    self.head_buf.extend_from_slice(data);
                    if self.head_buf.len() > 64 * 1024 {
                        return std::task::Poll::Ready(Err(
                            self.state.record_err("response exceeded maximum header size (64 KiB)"),
                        ));
                    }
                    // Scan complete header blocks (terminated by \r\n\r\n).
                    while let Some(pos) = self.head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let (is_1xx, saw_cl, saw_te, too_many) = {
                            let block_str = String::from_utf8_lossy(&self.head_buf[..pos]);
                            let mut lines = block_str.split("\r\n");
                            let status_line = lines.next().unwrap_or("");
                            let code_str = status_line.split_whitespace().nth(1).unwrap_or("");
                            let mut hdr_count = 0usize;
                            let mut cl = false;
                            let mut te = false;
                            let mut over = false;
                            for line in lines {
                                if line.is_empty() {
                                    continue;
                                }
                                hdr_count += 1;
                                if hdr_count > 256 {
                                    over = true;
                                    break;
                                }
                                if let Some((k, _)) = line.split_once(':') {
                                    let kl = k.trim().to_ascii_lowercase();
                                    if kl == "content-length" {
                                        cl = true;
                                    } else if kl == "transfer-encoding" {
                                        te = true;
                                    }
                                }
                            }
                            (code_str.starts_with('1') && code_str.len() == 3, cl, te, over)
                        };
                        if too_many {
                            return std::task::Poll::Ready(Err(
                                self.state.record_err("response exceeded maximum header count (256)"),
                            ));
                        }
                        if saw_cl && saw_te {
                            return std::task::Poll::Ready(Err(
                                self.state.record_err("ambiguous response: both Content-Length and Transfer-Encoding present"),
                            ));
                        }
                        if is_1xx {
                            let n = self.state.info_count.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
                            if n > 8 {
                                return std::task::Poll::Ready(Err(
                                    self.state.record_err("response exceeded maximum 1xx informational count (8)"),
                                ));
                            }
                            self.head_buf.drain(..pos + 4);
                        } else {
                            self.state.checking_head.store(false, std::sync::atomic::Ordering::Release);
                            self.head_buf.clear();
                            break;
                        }
                    }
                }
                buf.put_slice(data);
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<IO: hyper::rt::Write + Unpin> hyper::rt::Write for HttpHeadGuard<IO> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn send_and_read<IO>(
    io: IO,
    req: Request<Full<Bytes>>,
    method: &str,
    opts: &HttpGuardOptions,
    mut admission_lease: Option<MemoryLease>,
    pool_key: Option<PoolKey>,
) -> Result<(u16, HashMap<String, String>, Bytes, Option<MemoryLease>, bool), HttpGuardError>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let guard_state = Arc::new(HeadGuardState::new());
    let (sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(64 * 1024)
        .handshake(HttpHeadGuard::new(io, Arc::clone(&guard_state)))
        .await
        .map_err(|e| HttpGuardError::PreResponseTransport(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    send_and_read_on_sender(sender, guard_state, req, method, opts, &mut admission_lease, pool_key).await
}

async fn send_and_read_on_sender(
    mut sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    guard_state: Arc<HeadGuardState>,
    req: Request<Full<Bytes>>,
    method: &str,
    opts: &HttpGuardOptions,
    admission_lease: &mut Option<MemoryLease>,
    pool_key: Option<PoolKey>,
) -> Result<(u16, HashMap<String, String>, Bytes, Option<MemoryLease>, bool), HttpGuardError> {
    let max_bytes = opts.max_response_bytes;
    let stall_timeout = opts.body_stall_timeout;

    // Once `send_request` is invoked, bytes may reach the server; any subsequent disconnect/EOF
    // is a `PostSendTransport` error so unsafe writes are NEVER retried (E4).
    if let Some(moved) = &opts.moved_bytes {
        moved.fetch_add(hyper::body::Body::size_hint(req.body()).exact().unwrap_or(0), Ordering::Relaxed);
    }
    let mut resp = sender
        .send_request(req)
        .await
        .map_err(|e| HttpGuardError::PostSendTransport(guard_state.take_err().unwrap_or_else(|| e.to_string())))?;

    let status: StatusCode = resp.status();
    if resp.headers().contains_key("content-length") && resp.headers().contains_key("transfer-encoding") {
        return Err(HttpGuardError::Transport(
            "ambiguous response: both Content-Length and Transfer-Encoding present".to_string(),
        ));
    }
    if resp.headers().len() > 256 {
        return Err(HttpGuardError::Transport("response exceeded maximum header count (256)".to_string()));
    }
    let mut header_bytes = 0usize;
    let mut headers = HashMap::new();
    for (k, v) in resp.headers() {
        header_bytes = header_bytes.saturating_add(k.as_str().len() + v.as_bytes().len() + 4);
        if header_bytes > 64 * 1024 {
            return Err(HttpGuardError::Transport("response exceeded maximum header size (64 KiB)".to_string()));
        }
        if let Ok(s) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }

    // The body of a redirect that is followed is not read. One that is not followed is the answer.
    let returns_redirects = opts.return_redirect_response && opts.max_redirects == 0;
    if !returns_redirects && redirect_target(status.as_u16(), &headers, opts).is_some() {
        return Ok((status.as_u16(), headers, Bytes::new(), None, false));
    }

    let trunc_cap = opts.truncate_response_at;
    let cl_opt = headers.get("content-length").and_then(|s| s.parse::<usize>().ok());
    if trunc_cap.is_none() {
        if let Some(cl) = cl_opt {
            if cl > max_bytes {
                return Err(HttpGuardError::ResponseTooLarge(max_bytes));
            }
        }
    }

    // Reuse admission lease (shrinking/growing to Content-Length without double-charging).
    let mut body_lease: Option<MemoryLease> = match (admission_lease.take(), &opts.memory_budget, cl_opt) {
        (Some(mut l), Some((b, _)), Some(cl)) => {
            if cl <= l.bytes() {
                let _ = l.resize(cl);
            } else {
                let add = cl - l.bytes();
                b.grow_wait(&mut l, add, opts.cancel_rx.as_ref(), DEFAULT_BUDGET_WAIT_TIMEOUT)
                    .await
                    .map_err(|e| match e {
                        MemoryBudgetError::Cancelled => HttpGuardError::Cancelled,
                        other => HttpGuardError::MemoryBudget(other.to_string()),
                    })?;
            }
            Some(l)
        }
        (Some(l), _, _) => Some(l),
        (None, Some((b, rid)), Some(cl)) if cl > 0 => {
            let mut l = MemoryLease::empty(Arc::clone(b), *rid);
            b.grow_wait(&mut l, cl, opts.cancel_rx.as_ref(), DEFAULT_BUDGET_WAIT_TIMEOUT)
                .await
                .map_err(|e| match e {
                    MemoryBudgetError::Cancelled => HttpGuardError::Cancelled,
                    other => HttpGuardError::MemoryBudget(other.to_string()),
                })?;
            Some(l)
        }
        (None, Some((b, rid)), _) => Some(MemoryLease::empty(Arc::clone(b), *rid)),
        (None, None, _) => None,
    };

    let mut buf = Vec::with_capacity(cl_opt.map(|c| c.min(trunc_cap.unwrap_or(max_bytes))).unwrap_or(0));
    let mut chunk_cost = 0usize;
    let max_chunk_cost = max_bytes.saturating_mul(2).max(MIN_CHUNK_COST_BUDGET);
    let mut truncated = false;
    let body = resp.body_mut();
    loop {
        let next = match stall_timeout {
            Some(st) => tokio::time::timeout(st, body.frame())
                .await
                .map_err(|_| HttpGuardError::BodyStalled(st))?,
            None => body.frame().await,
        };
        let Some(frame_res) = next else {
            break;
        };
        let frame = frame_res.map_err(|e| HttpGuardError::PostSendTransport(e.to_string()))?;
        if let Some(data) = frame.data_ref() {
            if let Some(moved) = &opts.moved_bytes {
                moved.fetch_add(data.len() as u64, Ordering::Relaxed);
            }
            chunk_cost = chunk_cost.saturating_add(data.len().max(CHUNK_OVERHEAD_BYTES));
            if chunk_cost > max_chunk_cost {
                return Err(HttpGuardError::ChunkFlood);
            }
            if let Some(cap) = trunc_cap {
                if buf.len().saturating_add(data.len()) > cap {
                    let take = cap.saturating_sub(buf.len());
                    if take > 0 {
                        buf.extend_from_slice(&data[..take]);
                    }
                    truncated = true;
                    break;
                }
            } else if buf.len().saturating_add(data.len()) > max_bytes {
                return Err(HttpGuardError::ResponseTooLarge(max_bytes));
            }
            if let (Some((b, _)), Some(l)) = (&opts.memory_budget, &mut body_lease) {
                let needed = if cl_opt.is_none() {
                    buf.capacity().max(buf.len() + data.len())
                } else {
                    buf.len() + data.len()
                };
                if needed > l.bytes() {
                    let add = needed - l.bytes();
                    b.grow_wait(l, add, opts.cancel_rx.as_ref(), DEFAULT_BUDGET_WAIT_TIMEOUT)
                        .await
                        .map_err(|e| match e {
                            MemoryBudgetError::Cancelled => HttpGuardError::Cancelled,
                            other => HttpGuardError::MemoryBudget(other.to_string()),
                        })?;
                }
            }
            buf.extend_from_slice(data);
        }
    }

    if buf.capacity() > buf.len().saturating_add(64 * 1024) {
        buf.shrink_to_fit();
    }
    if let Some(ref mut l) = body_lease {
        let _ = l.resize(buf.len());
    }
    let server_closes = headers
        .get("connection")
        .is_some_and(|v| v.to_ascii_lowercase().split(',').any(|t| t.trim() == "close"));
    if let Some(key) = pool_key {
        if !truncated && !server_closes && !sender.is_closed() {
            conn_pool().lock().unwrap().checkin(
                key,
                PooledConn {
                    sender,
                    guard_state,
                    last_used: Instant::now(),
                },
            );
        }
    }

    let raw_bytes = Bytes::from(buf);
    if opts.packing != Packing::Keep && !truncated && !method.eq_ignore_ascii_case("HEAD") && !raw_bytes.is_empty() {
        if let Some(ce) = headers.get("content-encoding") {
            let decoded = match decompress_bounded_with_lease(&raw_bytes, ce, max_bytes, body_lease.as_mut()) {
                Err(HttpGuardError::Transport(_)) if opts.packing == Packing::UnpackIfWhole => raw_bytes,
                other => other?,
            };
            return Ok((status.as_u16(), headers, decoded, body_lease, false));
        }
    }
    Ok((status.as_u16(), headers, raw_bytes, body_lease, truncated))
}

/// Streaming bounded writer used by `StreamDecompressor` so each unpacked chunk is capped
/// against `max_bytes` (or reset per SSE event on endless streams).
struct LimitedBufWriter {
    out: Vec<u8>,
    limit: usize,
    written: usize,
    overflowed: bool,
}

impl LimitedBufWriter {
    fn new(limit: usize) -> Self {
        Self {
            out: Vec::new(),
            limit,
            written: 0,
            overflowed: false,
        }
    }

    fn take_out(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    fn reset_written(&mut self, retained: usize) {
        self.written = retained;
        self.overflowed = false;
    }
}

impl std::io::Write for LimitedBufWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written.saturating_add(buf.len()) > self.limit {
            self.overflowed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response too large",
            ));
        }
        self.out.extend_from_slice(buf);
        self.written = self.written.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum DeflateStreamDecoder {
    Zlib {
        dec: flate2::write::ZlibDecoder<LimitedBufWriter>,
        first_chunk: bool,
    },
    Raw(flate2::write::DeflateDecoder<LimitedBufWriter>),
}

enum SingleStreamDecoder {
    Gzip(flate2::write::GzDecoder<LimitedBufWriter>),
    Deflate(DeflateStreamDecoder),
    Brotli(Box<brotli::DecompressorWriter<LimitedBufWriter>>),
    Zstd(zstd::stream::write::Decoder<'static, LimitedBufWriter>),
}

impl SingleStreamDecoder {
    fn new(encoding: &str, max_bytes: usize) -> Result<Self, HttpGuardError> {
        match encoding {
            "gzip" | "x-gzip" => Ok(Self::Gzip(flate2::write::GzDecoder::new(
                LimitedBufWriter::new(max_bytes),
            ))),
            "deflate" => Ok(Self::Deflate(DeflateStreamDecoder::Zlib {
                dec: flate2::write::ZlibDecoder::new(LimitedBufWriter::new(max_bytes)),
                first_chunk: true,
            })),
            "br" => Ok(Self::Brotli(Box::new(brotli::DecompressorWriter::new(
                LimitedBufWriter::new(max_bytes),
                16 * 1024,
            )))),
            "zstd" => Ok(Self::Zstd(
                zstd::stream::write::Decoder::new(LimitedBufWriter::new(max_bytes))
                    .map_err(|e| HttpGuardError::Transport(format!("zstd init failed: {e}")))?,
            )),
            other => Err(HttpGuardError::Transport(format!(
                "unsupported content-encoding: {other}"
            ))),
        }
    }

    fn push(&mut self, chunk: &[u8], max_bytes: usize) -> Result<Vec<u8>, HttpGuardError> {
        use std::io::Write as _;
        match self {
            Self::Gzip(dec) => {
                if let Err(e) = dec.write_all(chunk).and_then(|_| dec.flush()) {
                    if dec.get_ref().overflowed {
                        return Err(HttpGuardError::ResponseTooLarge(max_bytes));
                    }
                    return Err(HttpGuardError::Transport(format!("decompress failed: {e}")));
                }
                Ok(dec.get_mut().take_out())
            }
            Self::Deflate(state) => match state {
                DeflateStreamDecoder::Zlib { dec, first_chunk } => {
                    let was_first = *first_chunk;
                    *first_chunk = false;
                    match dec.write_all(chunk).and_then(|_| dec.flush()) {
                        Ok(()) => Ok(dec.get_mut().take_out()),
                        Err(_) if dec.get_ref().overflowed => {
                            Err(HttpGuardError::ResponseTooLarge(max_bytes))
                        }
                        Err(_) if was_first => {
                            let mut raw = flate2::write::DeflateDecoder::new(
                                LimitedBufWriter::new(max_bytes),
                            );
                            if let Err(e) = raw.write_all(chunk).and_then(|_| raw.flush()) {
                                if raw.get_ref().overflowed {
                                    return Err(HttpGuardError::ResponseTooLarge(max_bytes));
                                }
                                return Err(HttpGuardError::Transport(format!(
                                    "decompress failed: {e}"
                                )));
                            }
                            let out = raw.get_mut().take_out();
                            *state = DeflateStreamDecoder::Raw(raw);
                            Ok(out)
                        }
                        Err(e) => Err(HttpGuardError::Transport(format!("decompress failed: {e}"))),
                    }
                }
                DeflateStreamDecoder::Raw(dec) => {
                    if let Err(e) = dec.write_all(chunk).and_then(|_| dec.flush()) {
                        if dec.get_ref().overflowed {
                            return Err(HttpGuardError::ResponseTooLarge(max_bytes));
                        }
                        return Err(HttpGuardError::Transport(format!("decompress failed: {e}")));
                    }
                    Ok(dec.get_mut().take_out())
                }
            },
            Self::Brotli(dec) => {
                if let Err(e) = dec.write_all(chunk).and_then(|_| dec.flush()) {
                    if dec.get_ref().overflowed {
                        return Err(HttpGuardError::ResponseTooLarge(max_bytes));
                    }
                    return Err(HttpGuardError::Transport(format!("decompress failed: {e}")));
                }
                Ok(dec.get_mut().take_out())
            }
            Self::Zstd(dec) => {
                if let Err(e) = dec.write_all(chunk).and_then(|_| dec.flush()) {
                    if dec.get_ref().overflowed {
                        return Err(HttpGuardError::ResponseTooLarge(max_bytes));
                    }
                    return Err(HttpGuardError::Transport(format!("decompress failed: {e}")));
                }
                Ok(dec.get_mut().take_out())
            }
        }
    }

    fn finish(self, max_bytes: usize) -> Result<Vec<u8>, HttpGuardError> {
        match self {
            Self::Gzip(dec) => match dec.finish() {
                Ok(mut w) => Ok(w.take_out()),
                Err(e) if e.get_ref().is_none() => {
                    if e.to_string().contains("response too large") {
                        Err(HttpGuardError::ResponseTooLarge(max_bytes))
                    } else {
                        Err(HttpGuardError::Transport(format!("decompress failed: {e}")))
                    }
                }
                Err(e) => Err(HttpGuardError::Transport(format!("decompress failed: {e}"))),
            },
            Self::Deflate(DeflateStreamDecoder::Zlib { dec, .. }) => match dec.finish() {
                Ok(mut w) => Ok(w.take_out()),
                Err(e) if e.to_string().contains("response too large") => {
                    Err(HttpGuardError::ResponseTooLarge(max_bytes))
                }
                Err(e) => Err(HttpGuardError::Transport(format!("decompress failed: {e}"))),
            },
            Self::Deflate(DeflateStreamDecoder::Raw(dec)) => match dec.finish() {
                Ok(mut w) => Ok(w.take_out()),
                Err(e) if e.to_string().contains("response too large") => {
                    Err(HttpGuardError::ResponseTooLarge(max_bytes))
                }
                Err(e) => Err(HttpGuardError::Transport(format!("decompress failed: {e}"))),
            },
            Self::Brotli(dec) => match dec.into_inner() {
                Ok(mut w) => {
                    if w.overflowed {
                        Err(HttpGuardError::ResponseTooLarge(max_bytes))
                    } else {
                        Ok(w.take_out())
                    }
                }
                Err(w) => {
                    if w.overflowed {
                        Err(HttpGuardError::ResponseTooLarge(max_bytes))
                    } else {
                        Err(HttpGuardError::Transport("decompress failed: brotli finish".into()))
                    }
                }
            },
            Self::Zstd(dec) => match dec.finish() {
                Ok(mut w) => {
                    if w.overflowed {
                        Err(HttpGuardError::ResponseTooLarge(max_bytes))
                    } else {
                        Ok(w.take_out())
                    }
                }
                Err(e) if e.to_string().contains("response too large") => {
                    Err(HttpGuardError::ResponseTooLarge(max_bytes))
                }
                Err(e) => Err(HttpGuardError::Transport(format!("decompress failed: {e}"))),
            },
        }
    }

    fn reset_limit(&mut self, retained: usize) {
        match self {
            Self::Gzip(dec) => dec.get_mut().reset_written(retained),
            Self::Deflate(DeflateStreamDecoder::Zlib { dec, .. }) => {
                dec.get_mut().reset_written(retained)
            }
            Self::Deflate(DeflateStreamDecoder::Raw(dec)) => dec.get_mut().reset_written(retained),
            Self::Brotli(dec) => dec.get_mut().reset_written(retained),
            Self::Zstd(dec) => dec.get_mut().reset_written(retained),
        }
    }
}

/// Incremental RFC 9110 `Content-Encoding` decompressor (`gzip`, `x-gzip`, `deflate`, `br`, `zstd`)
/// with bounded unpacked output and per-event limit resets (Job 19b & 19c).
struct StreamDecompressor {
    layers: Vec<SingleStreamDecoder>,
    max_bytes: usize,
    fed_any: bool,
}

impl StreamDecompressor {
    fn from_header(
        content_encoding: Option<&str>,
        max_bytes: usize,
    ) -> Result<Option<Self>, HttpGuardError> {
        let Some(raw) = content_encoding else {
            return Ok(None);
        };
        let encodings: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "identity")
            .collect();
        if encodings.is_empty() {
            return Ok(None);
        }
        if encodings.len() > MAX_ENCODING_DEPTH {
            return Err(HttpGuardError::Transport(format!(
                "too many content-encoding layers ({} > {MAX_ENCODING_DEPTH})",
                encodings.len()
            )));
        }
        let mut layers = Vec::with_capacity(encodings.len());
        for enc in encodings.into_iter().rev() {
            layers.push(SingleStreamDecoder::new(&enc, max_bytes)?);
        }
        Ok(Some(Self {
            layers,
            max_bytes,
            fed_any: false,
        }))
    }

    fn push(&mut self, chunk: &[u8]) -> Result<Vec<u8>, HttpGuardError> {
        self.fed_any = true;
        let mut data = chunk.to_vec();
        for layer in &mut self.layers {
            if data.is_empty() {
                break;
            }
            data = layer.push(&data, self.max_bytes)?;
        }
        Ok(data)
    }

    fn finish(&mut self) -> Result<Vec<u8>, HttpGuardError> {
        if !self.fed_any {
            return Ok(Vec::new());
        }
        let layers = std::mem::take(&mut self.layers);
        let mut carry = Vec::new();
        let mut iter = layers.into_iter();
        while let Some(mut layer) = iter.next() {
            if !carry.is_empty() {
                let mut more = layer.push(&carry, self.max_bytes)?;
                let end = layer.finish(self.max_bytes)?;
                more.extend_from_slice(&end);
                carry = more;
            } else {
                carry = layer.finish(self.max_bytes)?;
            }
        }
        Ok(carry)
    }

    fn reset_limit(&mut self, retained: usize) {
        for layer in &mut self.layers {
            layer.reset_limit(retained);
        }
    }
}

/// Streaming response handle returned by `guarded_fetch_stream`.
/// Response headers are already validated against SSRF, header count/size, and `Content-Length`
/// limits; body bytes are read (and decompressed) incrementally with per-chunk/per-event size,
/// chunk-flood, idle-timeout, memory-budget, and cancellation enforcement.
pub struct GuardedStreamResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: HashMap<String, String>,
    pub effect: HttpEffect,
    pub redirects_followed: usize,
    pub dns_lookups: usize,
    body: hyper::body::Incoming,
    max_response_bytes: usize,
    wire_bytes_read: usize,
    unpacked_bytes_read: usize,
    chunk_cost: usize,
    decompressor: Option<StreamDecompressor>,
    eof_reached: bool,
    body_lease: Option<MemoryLease>,
    memory_budget: Option<(Arc<MemoryBudget>, u64)>,
    /// Open until the body has been read or dropped.
    request: telemetry::RequestSpan,
}

impl GuardedStreamResponse {
    /// Reset per-window byte/chunk counters and shrink the memory lease back to `retained_bytes`
    /// after completed SSE events on an endless stream (Job 19b).
    pub fn reset_event_accounting(&mut self, retained_bytes: usize) {
        self.wire_bytes_read = retained_bytes;
        self.unpacked_bytes_read = retained_bytes;
        self.chunk_cost = retained_bytes;
        if let Some(ref mut dec) = self.decompressor {
            dec.reset_limit(retained_bytes);
        }
        if let Some(ref mut l) = self.body_lease {
            let _ = l.resize(retained_bytes);
        }
    }

    /// Wait for the next (decompressed) data chunk, racing against `idle_timeout` and `cancel_rx`.
    /// Enforces `chunk_cost` and `max_response_bytes` incrementally before returning bytes.
    pub async fn next_chunk(
        &mut self,
        idle_timeout: Option<Duration>,
        cancel_rx: Option<&mut tokio::sync::watch::Receiver<bool>>,
    ) -> Result<Option<Bytes>, HttpGuardError> {
        let chunk = self.read_chunk(idle_timeout, cancel_rx).await;
        match &chunk {
            Ok(Some(_)) => {}
            Ok(None) => drop(std::mem::take(&mut self.request)),
            Err(error) => self.request.failed(error),
        }
        chunk
    }

    async fn read_chunk(
        &mut self,
        idle_timeout: Option<Duration>,
        mut cancel_rx: Option<&mut tokio::sync::watch::Receiver<bool>>,
    ) -> Result<Option<Bytes>, HttpGuardError> {
        if self.eof_reached {
            return Ok(None);
        }
        let max_chunk_cost = self.max_response_bytes.saturating_mul(2).max(MIN_CHUNK_COST_BUDGET);
        let cancel_slice = cancel_rx.as_deref().cloned();
        loop {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(HttpGuardError::Cancelled);
            }
            let frame_res = match (idle_timeout, cancel_rx.as_deref_mut()) {
                (Some(t), Some(rx)) => {
                    tokio::select! {
                        _ = async {
                            while !*rx.borrow() {
                                if rx.changed().await.is_err() {
                                    std::future::pending::<()>().await;
                                }
                            }
                        } => return Err(HttpGuardError::Cancelled),
                        r = tokio::time::timeout(t, self.body.frame()) => {
                            r.map_err(|_| HttpGuardError::Timeout(t))?
                        }
                    }
                }
                (Some(t), None) => tokio::time::timeout(t, self.body.frame())
                    .await
                    .map_err(|_| HttpGuardError::Timeout(t))?,
                (None, Some(rx)) => {
                    tokio::select! {
                        _ = async {
                            while !*rx.borrow() {
                                if rx.changed().await.is_err() {
                                    std::future::pending::<()>().await;
                                }
                            }
                        } => return Err(HttpGuardError::Cancelled),
                        r = self.body.frame() => r,
                    }
                }
                (None, None) => self.body.frame().await,
            };
            let Some(frame_res) = frame_res else {
                self.eof_reached = true;
                if let Some(ref mut dec) = self.decompressor {
                    let tail = dec.finish()?;
                    if !tail.is_empty() {
                        let needed = self.unpacked_bytes_read.saturating_add(tail.len());
                        if needed > self.max_response_bytes {
                            return Err(HttpGuardError::ResponseTooLarge(self.max_response_bytes));
                        }
                        if let (Some((b, _)), Some(l)) = (&self.memory_budget, &mut self.body_lease) {
                            if needed > l.bytes() {
                                let add = needed - l.bytes();
                                b.grow_wait(l, add, cancel_slice.as_ref(), DEFAULT_BUDGET_WAIT_TIMEOUT)
                                    .await
                                    .map_err(|e| match e {
                                        MemoryBudgetError::Cancelled => HttpGuardError::Cancelled,
                                        other => HttpGuardError::MemoryBudget(other.to_string()),
                                    })?;
                            }
                        }
                        self.unpacked_bytes_read = needed;
                        return Ok(Some(Bytes::from(tail)));
                    }
                }
                return Ok(None);
            };
            let frame = frame_res.map_err(|e| HttpGuardError::PostSendTransport(e.to_string()))?;
            let Some(data) = frame.data_ref() else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            self.chunk_cost = self.chunk_cost.saturating_add(data.len().max(CHUNK_OVERHEAD_BYTES));
            if self.chunk_cost > max_chunk_cost {
                return Err(HttpGuardError::ChunkFlood);
            }
            if self.wire_bytes_read.saturating_add(data.len()) > self.max_response_bytes {
                return Err(HttpGuardError::ResponseTooLarge(self.max_response_bytes));
            }
            self.wire_bytes_read = self.wire_bytes_read.saturating_add(data.len());

            let out: Bytes = if let Some(ref mut dec) = self.decompressor {
                let unpacked = dec.push(data)?;
                if unpacked.is_empty() {
                    continue;
                }
                Bytes::from(unpacked)
            } else {
                data.clone()
            };

            let needed = self.unpacked_bytes_read.saturating_add(out.len());
            if needed > self.max_response_bytes {
                return Err(HttpGuardError::ResponseTooLarge(self.max_response_bytes));
            }
            if let (Some((b, _)), Some(l)) = (&self.memory_budget, &mut self.body_lease) {
                if needed > l.bytes() {
                    let add = needed - l.bytes();
                    b.grow_wait(l, add, cancel_slice.as_ref(), DEFAULT_BUDGET_WAIT_TIMEOUT)
                        .await
                        .map_err(|e| match e {
                            MemoryBudgetError::Cancelled => HttpGuardError::Cancelled,
                            other => HttpGuardError::MemoryBudget(other.to_string()),
                        })?;
                }
            }
            self.unpacked_bytes_read = needed;
            return Ok(Some(out));
        }
    }

    /// Consume the remaining (already incrementally decompressed) response body into memory
    /// with stall/overall timeout and cancellation matching `guarded_fetch`.
    pub async fn read_all(mut self, opts: &HttpGuardOptions) -> Result<Bytes, HttpGuardError> {
        let deadline = Instant::now() + opts.timeout;
        let mut cancel_rx = opts.cancel_rx.clone();
        let mut buf = Vec::new();
        while let Some(chunk) = {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(HttpGuardError::Timeout(opts.timeout));
            }
            let wait = match opts.body_stall_timeout {
                Some(st) => Some(st.min(rem)),
                None => Some(rem),
            };
            self.next_chunk(wait, cancel_rx.as_mut()).await?
        } {
            buf.extend_from_slice(&chunk);
        }
        if buf.capacity() > buf.len().saturating_add(64 * 1024) {
            buf.shrink_to_fit();
        }
        if let Some(ref mut l) = self.body_lease {
            let _ = l.resize(buf.len());
        }
        Ok(Bytes::from(buf))
    }
}

/// Streaming variant of `guarded_fetch`: runs the exact same SSRF, DNS pinning, redirect,
/// cross-origin credential-stripping, write-guard, memory-budget, and witness checks, opens a
/// dedicated pinned HTTP/1.1 connection (never pooled so dropping an open SSE stream cannot
/// poison keep-alive sockets), and returns as soon as validated response headers arrive.
pub async fn guarded_fetch_stream(
    raw_url: &str,
    method: &str,
    headers: HashMap<String, String>,
    body: Option<Bytes>,
    opts: &HttpGuardOptions,
    witness: &EffectWitness,
) -> Result<GuardedStreamResponse, HttpGuardError> {
    let Some(ref scope) = opts.effect_scope else {
        return guarded_fetch_stream_inner(raw_url, method, headers, body, opts, witness).await;
    };
    let req_safety = crate::repeat_safety::repeat_safety_of_http_request(method, raw_url, &headers);
    let kind = if is_login_request(method, raw_url) {
        crate::repeat_safety::RequestKind::Token
    } else if req_safety == crate::repeat_safety::RepeatSafety::ReadOnly {
        crate::repeat_safety::RequestKind::Read
    } else {
        crate::repeat_safety::RequestKind::Write
    };
    let names_write = kind == crate::repeat_safety::RequestKind::Write
        && req_safety == crate::repeat_safety::RepeatSafety::Unsafe
        && crate::repeat_safety::repeat_safety_of_http_method(method)
            == crate::repeat_safety::RepeatSafety::ReadOnly;
    let applies = scope.record_http_start(kind, names_write);
    match guarded_fetch_stream_inner(raw_url, method, headers, body, opts, witness).await {
        Ok(resp) => {
            scope.record_http_status(kind, resp.status, applies);
            Ok(resp)
        }
        Err(e) => {
            let ev = error_evidence_of_http_guard_error(&e);
            scope.record_http_error(kind, &ev, applies);
            Err(e)
        }
    }
}

async fn guarded_fetch_stream_inner(
    raw_url: &str,
    method: &str,
    mut headers: HashMap<String, String>,
    mut body: Option<Bytes>,
    opts: &HttpGuardOptions,
    witness: &EffectWitness,
) -> Result<GuardedStreamResponse, HttpGuardError> {
    let deadline = Instant::now() + opts.timeout;
    for v in headers.values_mut() {
        let trimmed = normalize_header_value(v);
        if trimmed.len() != v.len() {
            *v = trimmed.to_string();
        }
    }
    let normalized_cred_headers: HashMap<String, String> = opts
        .credential_headers
        .iter()
        .map(|(k, v)| (k.clone(), normalize_header_value(v).to_string()))
        .collect();
    let mut current_url = raw_url.to_string();
    let mut current_method = method.to_ascii_uppercase();
    let mut stripped = false;
    let mut total_dns = 0usize;
    let mut last_origin: Option<String> = None;
    let mut last_site = String::new();
    let mut last_scheme: Option<String> = None;

    for hop in 0..=opts.max_redirects {
        if opts.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(HttpGuardError::Cancelled);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(HttpGuardError::Timeout(opts.timeout));
        }

        let (logical_url, pinned, was_rewritten) =
            validate_logical_and_resolve_transport(&current_url, opts).await?;
        total_dns += pinned.dns_lookups;
        let this_origin = origin_of(&logical_url);
        let this_scheme = logical_url.scheme().to_ascii_lowercase();

        if last_scheme.as_deref() == Some("https") && this_scheme == "http" {
            return Err(HttpGuardError::InsecureHttp);
        }

        if let Some(ref prev) = last_origin {
            if prev != &this_origin {
                if opts.same_origin_only {
                    return Err(HttpGuardError::OtherOriginRefused(last_site, site_of(&logical_url)));
                }
                if !stripped {
                    strip_credential_headers(&mut headers, &normalized_cred_headers);
                    stripped = true;
                }
                if body.is_some() || matches!(current_method.as_str(), "PUT" | "PATCH" | "DELETE") {
                    return Err(HttpGuardError::CrossOriginBodyRefused(last_site, site_of(&logical_url)));
                }
            }
        }
        last_origin = Some(this_origin);
        last_site = site_of(&logical_url);
        last_scheme = Some(this_scheme);

        let effect = classify_http_effect(&current_method, logical_url.as_str(), &headers);
        let mut admission_lease = if let Some((ref b, rid)) = opts.memory_budget {
            let est = opts
                .admission_bytes
                .unwrap_or_else(|| (10 * 1024 * 1024).min(b.limit_bytes() / 2))
                .min(opts.max_response_bytes);
            if est > 0 && b.limit_bytes() < usize::MAX {
                Some(
                    b.acquire_for_answer(rid, est, opts.cancel_rx.as_ref(), DEFAULT_BUDGET_WAIT_TIMEOUT)
                        .await
                        .map_err(|e| match e {
                            MemoryBudgetError::Cancelled => HttpGuardError::Cancelled,
                            other => HttpGuardError::MemoryBudget(other.to_string()),
                        })?,
                )
            } else {
                None
            }
        } else {
            None
        };
        if effect == HttpEffect::Write {
            if let Some(ref wg) = opts.write_guard {
                wg.guard
                    .before_write(&wg.vertex_id, wg.harmless)
                    .await
                    .map_err(|e| match e {
                        crate::runtime_services::WriteGuardError::TakenOver => HttpGuardError::TakenOver,
                        crate::runtime_services::WriteGuardError::Cancelled => HttpGuardError::Cancelled,
                        crate::runtime_services::WriteGuardError::Other(m) => HttpGuardError::Transport(m),
                    })?;
            }
        }
        witness.record(logical_url.as_str(), &current_method, effect, None);

        let mut hop_headers = headers.clone();
        if was_rewritten {
            let logical_host = match logical_url.port() {
                Some(p) => format!("{}:{p}", logical_url.host_str().unwrap_or("")),
                None => logical_url.host_str().unwrap_or("").to_string(),
            };
            hop_headers.entry("host".to_string()).or_insert(logical_host);
        }

        let mut request = telemetry::request_span(&current_method, &logical_url, &hop_headers);
        request.add_headers(&mut hop_headers);
        let open_fut = request.around(async {
            let path_and_query = request_target(&pinned.url);
            let host_header = if pinned.port == pinned.url.port_or_known_default().unwrap_or(0)
                && ((pinned.url.scheme() == "https" && pinned.port == 443)
                    || (pinned.url.scheme() == "http" && pinned.port == 80))
            {
                if pinned.servername.contains(':') {
                    format!("[{}]", pinned.servername)
                } else {
                    pinned.servername.clone()
                }
            } else if pinned.servername.contains(':') {
                format!("[{}]:{}", pinned.servername, pinned.port)
            } else {
                format!("{}:{}", pinned.servername, pinned.port)
            };
            let m = Method::from_bytes(current_method.as_bytes())
                .map_err(|_| HttpGuardError::InvalidHeader(format!("invalid HTTP method \"{current_method}\"")))?;
            let mut req_builder = Request::builder()
                .method(m)
                .uri(&path_and_query)
                .header(hyper::header::HOST, &host_header);
            for (k, v) in &hop_headers {
                if k.eq_ignore_ascii_case("host") {
                    continue;
                }
                let hn = HeaderName::from_bytes(k.as_bytes())
                    .map_err(|_| HttpGuardError::InvalidHeader(format!("invalid header name \"{k}\"")))?;
                let hv = header_value_to_latin1_bytes(k, v)?;
                req_builder = req_builder.header(hn, hv);
            }
            if needs_empty_length(&current_method, body.as_ref(), &hop_headers) {
                req_builder = req_builder.header(hyper::header::CONTENT_LENGTH, 0);
            }
            let req = req_builder
                .body(Full::new(body.clone().unwrap_or_default()))
                .map_err(|e| HttpGuardError::Transport(e.to_string()))?;

            let mut tcp_opt = None;
            let mut last_err = (std::io::ErrorKind::Other, String::new());
            let per_addr_timeout = Duration::from_secs(5).min(opts.timeout);
            for &target_ip in &pinned.addresses {
                let sock_addr = SocketAddr::new(target_ip, pinned.port);
                match tokio::time::timeout(per_addr_timeout, TcpStream::connect(sock_addr)).await {
                    Ok(Ok(stream)) => {
                        let _ = stream.set_nodelay(true);
                        telemetry::connected_to(target_ip, pinned.port);
                        tcp_opt = Some(stream);
                        break;
                    }
                    Ok(Err(e)) => last_err = (e.kind(), e.to_string()),
                    Err(_) => last_err = (std::io::ErrorKind::TimedOut, format!("connect to {sock_addr} timed out")),
                }
            }
            let tcp = tcp_opt.ok_or_else(|| no_connection(last_err))?;
            let guard_state = Arc::new(HeadGuardState::new());
            let mut sender = if pinned.url.scheme() == "https" {
                let server_name = ServerName::try_from(pinned.servername.clone())
                    .map_err(|_| HttpGuardError::BlockedHost)?;
                let connector = TlsConnector::from(tls_config(opts)?);
                let tls = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| HttpGuardError::Transport(e.to_string()))?;
                let (s, conn) = hyper::client::conn::http1::Builder::new()
                    .max_buf_size(64 * 1024)
                    .handshake(HttpHeadGuard::new(TokioIo::new(tls), Arc::clone(&guard_state)))
                    .await
                    .map_err(|e| HttpGuardError::PreResponseTransport(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                s
            } else {
                let (s, conn) = hyper::client::conn::http1::Builder::new()
                    .max_buf_size(64 * 1024)
                    .handshake(HttpHeadGuard::new(TokioIo::new(tcp), Arc::clone(&guard_state)))
                    .await
                    .map_err(|e| HttpGuardError::PreResponseTransport(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                s
            };
            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| HttpGuardError::PostSendTransport(guard_state.take_err().unwrap_or_else(|| e.to_string())))?;
            Ok::<_, HttpGuardError>(resp)
        });

        let answer = if let Some(ref rx) = opts.cancel_rx {
            let mut crx = rx.clone();
            tokio::select! {
                _ = async {
                    while !*crx.borrow() {
                        if crx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                } => Err(HttpGuardError::Cancelled),
                r = tokio::time::timeout(rem, open_fut) => r.map_err(|_| HttpGuardError::Timeout(opts.timeout)).flatten(),
            }
        } else {
            tokio::time::timeout(rem, open_fut).await.map_err(|_| HttpGuardError::Timeout(opts.timeout)).flatten()
        };
        match &answer {
            Ok(resp) => request.answered(resp.status().as_u16()),
            Err(error) => request.failed(error),
        }
        let resp = answer?;

        let status = resp.status();
        if resp.headers().contains_key("content-length") && resp.headers().contains_key("transfer-encoding") {
            return Err(HttpGuardError::Transport(
                "ambiguous response: both Content-Length and Transfer-Encoding present".to_string(),
            ));
        }
        if resp.headers().len() > 256 {
            return Err(HttpGuardError::Transport("response exceeded maximum header count (256)".to_string()));
        }
        let mut header_bytes = 0usize;
        let mut resp_headers = HashMap::new();
        for (k, v) in resp.headers() {
            header_bytes = header_bytes.saturating_add(k.as_str().len() + v.as_bytes().len() + 4);
            if header_bytes > 64 * 1024 {
                return Err(HttpGuardError::Transport("response exceeded maximum header size (64 KiB)".to_string()));
            }
            if let Ok(s) = v.to_str() {
                resp_headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
            }
        }

        if let Some(loc) = redirect_target(status.as_u16(), &resp_headers, opts) {
            if hop < opts.max_redirects {
                let next_url = follow_to(&logical_url, loc, opts)?;
                let downgrade = if opts.preserve_put_on_301_302 && current_method == "PUT" {
                    status.as_u16() == 303
                } else {
                    is_method_downgrade(status.as_u16(), &current_method)
                };
                if downgrade {
                    current_method = "GET".to_string();
                    body = None;
                    drop_content_headers(&mut headers);
                }
                current_url = next_url;
                continue;
            } else if !opts.return_redirect_response {
                return Err(HttpGuardError::TooManyRedirects(opts.max_redirects));
            }
        }

        let cl_opt = resp_headers.get("content-length").and_then(|s| s.parse::<usize>().ok());
        if let Some(cl) = cl_opt {
            if cl > opts.max_response_bytes {
                return Err(HttpGuardError::ResponseTooLarge(opts.max_response_bytes));
            }
        }
        let body_lease: Option<MemoryLease> = match (admission_lease.take(), &opts.memory_budget, cl_opt) {
            (Some(mut l), Some((b, _)), Some(cl)) => {
                if cl <= l.bytes() {
                    let _ = l.resize(cl);
                } else {
                    let add = cl - l.bytes();
                    b.grow_wait(&mut l, add, opts.cancel_rx.as_ref(), DEFAULT_BUDGET_WAIT_TIMEOUT)
                        .await
                        .map_err(|e| match e {
                            MemoryBudgetError::Cancelled => HttpGuardError::Cancelled,
                            other => HttpGuardError::MemoryBudget(other.to_string()),
                        })?;
                }
                Some(l)
            }
            (Some(l), _, _) => Some(l),
            (None, Some((b, rid)), Some(cl)) if cl > 0 => {
                let mut l = MemoryLease::empty(Arc::clone(b), *rid);
                b.grow_wait(&mut l, cl, opts.cancel_rx.as_ref(), DEFAULT_BUDGET_WAIT_TIMEOUT)
                    .await
                    .map_err(|e| match e {
                        MemoryBudgetError::Cancelled => HttpGuardError::Cancelled,
                        other => HttpGuardError::MemoryBudget(other.to_string()),
                    })?;
                Some(l)
            }
            (None, Some((b, rid)), _) => Some(MemoryLease::empty(Arc::clone(b), *rid)),
            (None, None, _) => None,
        };

        let decompressor = if opts.packing == Packing::Keep || current_method.eq_ignore_ascii_case("HEAD") {
            None
        } else {
            StreamDecompressor::from_header(
                resp_headers.get("content-encoding").map(String::as_str),
                opts.max_response_bytes,
            )?
        };

        return Ok(GuardedStreamResponse {
            status: status.as_u16(),
            final_url: logical_url.to_string(),
            headers: resp_headers,
            effect,
            redirects_followed: hop,
            dns_lookups: total_dns,
            body: resp.into_body(),
            max_response_bytes: opts.max_response_bytes,
            wire_bytes_read: 0,
            unpacked_bytes_read: 0,
            chunk_cost: 0,
            decompressor,
            eof_reached: false,
            body_lease,
            memory_budget: opts.memory_budget.clone(),
            request,
        });
    }

    Err(HttpGuardError::TooManyRedirects(opts.max_redirects))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_blocks_ssrf_ips() {
        assert_eq!(normalize_numeric_host("2130706433"), "127.0.0.1");
        assert_eq!(normalize_numeric_host("0x7f.0.0.1"), "127.0.0.1");
        assert_eq!(normalize_numeric_host("0177.0.0.1"), "127.0.0.1");
        assert_eq!(normalize_numeric_host("127.1"), "127.0.0.1");
        assert!(is_blocked_ip("127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ip("169.254.169.254".parse().unwrap()));
        assert!(is_blocked_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ip("::7f00:1".parse().unwrap()));
        assert!(is_blocked_ip("10.0.0.1".parse().unwrap()));
        assert!(is_blocked_ip("198.51.100.5".parse().unwrap()));
        // Test network 198.51.101.0/24 is NOT blocked (matches shared-dto/src/network/isBlockedIp.ts)
        assert!(!is_blocked_ip("198.51.101.10".parse().unwrap()));
    }

    #[test]
    fn classifies_http_effects_matching_ts_rules() {
        let h = HashMap::new();
        assert_eq!(classify_http_effect("GET", "https://example.com/items", &h), HttpEffect::Read);
        assert_eq!(classify_http_effect("POST", "https://example.com/items", &h), HttpEffect::Write);
        assert_eq!(classify_http_effect("GET", "https://slack.com/api/chat.postMessage", &h), HttpEffect::Write);
        assert_eq!(classify_http_effect("GET", "https://example.com/items?method=delete", &h), HttpEffect::Write);
        let mut h2 = HashMap::new();
        h2.insert("X-Http-Method-Override".into(), "DELETE".into());
        assert_eq!(classify_http_effect("GET", "https://example.com/items", &h2), HttpEffect::Write);
    }

    #[test]
    fn strips_credentials_by_name_and_value() {
        let mut headers = HashMap::new();
        headers.insert("Authorization".into(), "Bearer secret".into());
        headers.insert("Cookie".into(), "sid=abc".into());
        headers.insert("X-Custom-Vendor-Key".into(), "my-secret-token".into());
        headers.insert("X-Undeclared-Vendor-Key".into(), "undeclared-secret".into());
        headers.insert("clientId".into(), "cw-client-id".into());
        headers.insert("Referer".into(), "https://example.com/?token=abc".into());
        headers.insert("Origin".into(), "https://example.com".into());
        headers.insert("Accept".into(), "application/json".into());
        headers.insert("Content-Type".into(), "application/x-secret".into());
        let mut creds = HashMap::new();
        creds.insert("X-Custom-Vendor-Key".into(), "my-secret-token".into());
        creds.insert("Content-Type".into(), "application/x-secret".into()); // pathological value collision
        strip_credential_headers(&mut headers, &creds);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers.get("Accept").map(|s| s.as_str()), Some("application/json"));
    }

    #[tokio::test]
    async fn blocks_unrewritten_origins_without_dns() {
        let mut empty_opts = HttpGuardOptions {
            test_block_unrewritten_origins: true,
            ..Default::default()
        };
        let err = validate_logical_and_resolve_transport("https://api.example.com/v1/items", &empty_opts)
            .await
            .expect_err("unrewritten origin must be blocked when map is empty");
        assert!(matches!(err, HttpGuardError::BlockedHost));

        empty_opts
            .test_origin_rewrites
            .insert("https://allowed.example.com".to_string(), "http://127.0.0.1:9".to_string());
        let err2 = validate_logical_and_resolve_transport("https://other.example.com/v1/items", &empty_opts)
            .await
            .expect_err("non-matching origin must be blocked");
        assert!(matches!(err2, HttpGuardError::BlockedHost));
    }
}
