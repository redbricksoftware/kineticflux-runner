//! Shared SSRF-pinned TCP/TLS connector for Group G17 raw-socket vendors
//! (`redis-streams`, `mongodb`, `rabbitmq`, `kafka`, `sftp`, `ldap`).
//!
//! Guarantees:
//! - Job 16(a): When `ca_cert` is provided, ONLY the supplied CA certificates are
//!   trusted (public roots are NOT included, matching Node `tls: { ca: [caCert] }`).
//! - Job 16(b): All checked resolved addresses are tried sequentially (matching
//!   Node `pinnedSocket.ts`), DNS lookup and TLS handshake abort immediately on
//!   `cancel_rx`, and bracketed IPv6 literals (`[::1]`) work with TLS SNI.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::ConnectorContext;
use crate::http_guard::is_blocked_ip;

pub trait PinnedIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> PinnedIo for T {}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn net_err(vendor: &str, message: impl Into<String>, vendor_error: Option<&str>) -> ConnectorError {
    ConnectorError {
        code: "CONNECTOR_NETWORK_ERROR".to_string(),
        vendor: vendor.to_string(),
        message: message.into(),
        retryable: true,
        repeat_unsafe: false,
        status: None,
        retry_after_ms: None,
        vendor_error: vendor_error.map(str::to_string),
    }
}

pub fn parse_pem_certs(vendor: &str, pem: &str) -> Result<Vec<CertificateDer<'static>>, ConnectorError> {
    let mut certs = Vec::new();
    let mut rest = pem;
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    while let Some(start_idx) = rest.find(begin) {
        let after_begin = &rest[start_idx + begin.len()..];
        let Some(end_idx) = after_begin.find(end) else {
            return Err(ConnectorError::plain("", vendor, "caCert: unterminated PEM certificate"));
        };
        let b64: String = after_begin[..end_idx]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = B64_STD
            .decode(b64.as_bytes())
            .map_err(|e| ConnectorError::plain("", vendor, format!("caCert: invalid base64: {e}")))?;
        certs.push(CertificateDer::from(der));
        rest = &after_begin[end_idx + end.len()..];
    }
    if certs.is_empty() {
        return Err(ConnectorError::plain("", vendor, "caCert: no PEM certificates found"));
    }
    Ok(certs)
}

/// Build a rustls `ClientConfig`.
/// When `ca_cert` is `Some(pem)`, trust ONLY those certificates (Job 16(a), matching
/// Node's `tls: { ca: [caCert] }` which replaces the default root store).
pub fn build_tls_config(vendor: &str, ca_cert: Option<&str>) -> Result<Arc<ClientConfig>, ConnectorError> {
    let mut root_store = RootCertStore::empty();
    if let Some(pem) = ca_cert {
        for der in parse_pem_certs(vendor, pem)? {
            root_store
                .add(der)
                .map_err(|e| ConnectorError::plain("", vendor, format!("caCert: invalid certificate: {e}")))?;
        }
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Build a TLS `ServerName`, stripping surrounding brackets from IPv6 literals (`[::1]`).
pub fn server_name_for_host(vendor: &str, host: &str) -> Result<ServerName<'static>, ConnectorError> {
    let bare = strip_ipv6_brackets(host);
    ServerName::try_from(bare.to_string())
        .map_err(|_| ConnectorError::plain("", vendor, "host: invalid TLS server name"))
}

/// Run `fut`, returning `on_cancel()` immediately if `cancel_rx` becomes `true` or closes.
pub async fn race_cancel<T, F, E>(
    cancel_rx: &Option<watch::Receiver<bool>>,
    fut: F,
    on_cancel: impl FnOnce() -> E,
) -> Result<T, E>
where
    F: std::future::Future<Output = T>,
{
    let Some(mut rx) = cancel_rx.clone() else {
        return Ok(fut.await);
    };
    if *rx.borrow() {
        return Err(on_cancel());
    }
    let mut fut = std::pin::pin!(fut);
    loop {
        tokio::select! {
            biased;
            changed = rx.changed() => {
                if *rx.borrow() || changed.is_err() {
                    return Err(on_cancel());
                }
            }
            res = &mut fut => return Ok(res),
        }
    }
}

fn lookup_origin_rewrites(
    host_bare: &str,
    port: u16,
    schemes: &[&str],
    rewrites: &std::collections::HashMap<String, String>,
) -> Option<Vec<SocketAddr>> {
    for scheme in schemes {
        let key_plain = format!("{scheme}://{host_bare}:{port}");
        let key_bracketed = if host_bare.contains(':') {
            format!("{scheme}://[{host_bare}]:{port}")
        } else {
            key_plain.clone()
        };
        for key in [key_plain, key_bracketed] {
            if let Some(target) = rewrites.get(&key) {
                let mut out = Vec::new();
                for part in target.split(',') {
                    let s = part.trim();
                    let stripped = s
                        .strip_prefix("redis://")
                        .or_else(|| s.strip_prefix("rediss://"))
                        .or_else(|| s.strip_prefix("tcp://"))
                        .or_else(|| s.strip_prefix("http://"))
                        .or_else(|| s.strip_prefix("https://"))
                        .or_else(|| s.strip_prefix("amqp://"))
                        .or_else(|| s.strip_prefix("amqps://"))
                        .or_else(|| s.strip_prefix("mongodb://"))
                        .or_else(|| s.strip_prefix("ldap://"))
                        .or_else(|| s.strip_prefix("ldaps://"))
                        .or_else(|| s.strip_prefix("sftp://"))
                        .unwrap_or(s);
                    if let Ok(addr) = stripped.parse::<SocketAddr>() {
                        out.push(addr);
                    }
                }
                if !out.is_empty() {
                    return Some(out);
                }
            }
        }
    }
    None
}

/// Resolve and SSRF-pin ALL addresses of `host:port`, aborting immediately on cancel.
pub async fn resolve_and_pin_addrs(
    ctx: &ConnectorContext<'_>,
    vendor: &str,
    schemes: &[&str],
    host: &str,
    port: u16,
    on_cancel: impl FnOnce() -> ConnectorError,
) -> Result<Vec<SocketAddr>, ConnectorError> {
    let bare = strip_ipv6_brackets(host);
    if let Some(addrs) = lookup_origin_rewrites(bare, port, schemes, &ctx.http_opts.test_origin_rewrites) {
        return Ok(addrs);
    }
    if ctx.http_opts.test_block_unrewritten_origins {
        return Err(ConnectorError::plain("", vendor, "host: host not allowed"));
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if !ctx.http_opts.allow_private_ips && is_blocked_ip(ip) {
            return Err(ConnectorError::plain("", vendor, "host: host not allowed"));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let dns_timeout = ctx.http_opts.dns_timeout;
    let lookup_res = race_cancel(
        &ctx.cancel_rx,
        tokio::time::timeout(dns_timeout, lookup_host((bare, port))),
        on_cancel,
    )
    .await?;
    // One answer for a name that nobody knows and for one of an inner network, as `pinnedHost.ts`: a flow can't find out which names
    // exist there.
    let addrs: Vec<SocketAddr> = lookup_res
        .map_err(|_| net_err(vendor, "host: DNS resolution timed out".to_string(), Some("ETIMEDOUT")))?
        .map_or_else(|_| Vec::new(), Iterator::collect);
    if addrs.is_empty() {
        return Err(ConnectorError::plain("", vendor, "host: host not allowed"));
    }
    for a in &addrs {
        if !ctx.http_opts.allow_private_ips && is_blocked_ip(a.ip()) {
            return Err(ConnectorError::plain("", vendor, "host: host not allowed"));
        }
    }
    Ok(addrs)
}

/// Resolve, SSRF-pin, sequentially try every address, and optionally perform a
/// cancel-aware TLS handshake using exclusive `ca_cert` trust when supplied.
#[allow(clippy::too_many_arguments)]
pub async fn connect_pinned_io(
    ctx: &ConnectorContext<'_>,
    vendor: &str,
    schemes: &[&str],
    host: &str,
    port: u16,
    tls: bool,
    ca_cert: Option<&str>,
    timeout: Duration,
    on_cancel: impl Fn() -> ConnectorError,
) -> Result<(Box<dyn PinnedIo>, SocketAddr), ConnectorError> {
    let addrs = resolve_and_pin_addrs(ctx, vendor, schemes, host, port, &on_cancel).await?;

    let mut last_err: Option<ConnectorError> = None;
    let mut connected: Option<(TcpStream, SocketAddr)> = None;
    for addr in addrs {
        if ctx.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(on_cancel());
        }
        let res = race_cancel(
            &ctx.cancel_rx,
            tokio::time::timeout(timeout, TcpStream::connect(addr)),
            &on_cancel,
        )
        .await?;
        match res {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                connected = Some((tcp, addr));
                break;
            }
            Ok(Err(e)) => {
                let err = match e.kind() {
                    std::io::ErrorKind::ConnectionRefused => {
                        net_err(vendor, format!("connect ECONNREFUSED {addr}"), Some("ECONNREFUSED"))
                    }
                    std::io::ErrorKind::ConnectionReset => {
                        net_err(vendor, format!("connect ECONNRESET {addr}"), Some("ECONNRESET"))
                    }
                    _ => net_err(vendor, format!("connect error {addr}: {e}"), None),
                };
                last_err = Some(err);
            }
            Err(_) => {
                last_err = Some(net_err(vendor, format!("connect ETIMEDOUT {addr}"), Some("ETIMEDOUT")));
            }
        }
    }
    let Some((tcp, addr)) = connected else {
        return Err(last_err.unwrap_or_else(|| net_err(vendor, format!("connect failed {host}:{port}"), None)));
    };

    if tls {
        let tls_cfg = build_tls_config(vendor, ca_cert)?;
        let sni = server_name_for_host(vendor, host)?;
        let connector = TlsConnector::from(tls_cfg);
        let tls_res = race_cancel(
            &ctx.cancel_rx,
            tokio::time::timeout(timeout, connector.connect(sni, tcp)),
            &on_cancel,
        )
        .await?;
        let tls_stream = tls_res
            .map_err(|_| net_err(vendor, format!("TLS handshake ETIMEDOUT {addr}"), Some("ETIMEDOUT")))?
            .map_err(|e| net_err(vendor, format!("TLS handshake failed: {e}"), None))?;
        Ok((Box::new(tls_stream), addr))
    } else {
        Ok((Box::new(tcp), addr))
    }
}
