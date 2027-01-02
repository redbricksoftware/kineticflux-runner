//! Group G17 — SFTP connector (4 actions, `russh =0.67.1` + in-house SFTP v3).
//!
//! Guarantees:
//! - Every TCP connection goes through `g17::pinned_socket::connect_pinned_io`
//!   (SSRF-pinned, multi-address fallback, cancel-aware).
//! - Host-key verification (`hostKeyFingerprint`, normalized SHA-256) runs inside
//!   `Handler::check_server_key` BEFORE any login data is sent. In deployed
//!   environments (`NODE_ENV` != `development` / `test`, `SVC-SEC-009`), missing
//!   `hostKeyFingerprint` fails closed unless `SFTP_ALLOW_UNPINNED_HOST_KEY=true`
//!   (which emits a run warning log).
//! - Compression is strictly `none` (what arrives is as large as what is read).
//! - GEX prime bounds `2048..=8192`, `keepalive_interval = 30s`, `keepalive_max = 10`,
//!   `MAX_KEY_EXCHANGES = 20` enforced in `Handler::kex_done`, server global requests
//!   and unexpected channels refused (`_ssh2Guards.ts`).
//! - SFTP v3 packet length capped at `MAX_SFTP_PACKET = 4 MiB` BEFORE allocating.
//! - Directory listing capped at `MAX_DIRECTORY_ENTRIES = 200_000` (empty reply
//!   counts as 1) and `MAX_DIRECTORY_CHARS = 64 MiB` *while reading*.
//! - Download capped at `FILE_HANDLE_MAX_BYTES = 50 MiB` on both `STAT` and
//!   streaming `READ` chunks.
//! - Upload uses `WRITE|CREAT|(TRUNC or EXCL)` with empty `ATTRS` (server umask
//!   applies), checks every `WRITE` and `CLOSE` status, and `STAT`-verifies stored
//!   byte count (`runner-226-01`, `runner-177-01`, `runner-230-01`).
//! - Delete refuses symlink-to-folder by name (`STAT` + `LSTAT`, even with trailing
//!   `/`) and removes recursive trees in batches of 16 checking `cancel_rx` without
//!   following nested symlinks (`runner-226-02`).
//! - Exact `EffectScope` write-once tracking: `note_observed` on entry,
//!   `note_write_started` right before first write byte, `note_write_refused` on
//!   clean server refusal, `note_write_applied` + `repeat_unsafe: true` +
//!   `"may have happened"` on disconnect/timeout/cancel/ambiguous error after send.
//! - Passwords, passphrases, and private keys are redacted from all errors.

pub mod glob;

pub mod old_keys;

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use russh::client::{self, GexParams, Handle, Handler, Msg};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{cipher, compression, kex, mac, Disconnect, Names, Preferred};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

use crate::components::r2c_steps::CURRENT_R2C_RUN_STATE;
use crate::connectors::groups::g17::pinned_socket;
use crate::connectors::helpers::{extract_file_bytes, ConnectorError};
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::memory_budget::MemoryLease;
use crate::repeat_safety::RepeatSafety;

const FILE_HANDLE_MAX_BYTES: usize = 50 * 1024 * 1024;
const MAX_PATH_CHARS: usize = 4096;
const MAX_SFTP_PACKET: usize = 4 * 1024 * 1024;
const MAX_DIRECTORY_ENTRIES: usize = 200_000;
const MAX_DIRECTORY_CHARS: usize = 64 * 1024 * 1024;
const MAX_KEY_EXCHANGES: usize = 20;
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const OP_TIMEOUT: Duration = Duration::from_secs(330);
const MAX_DIR_DEPTH: usize = 2_048;
const SFTP_READ_CHUNK: u32 = 32 * 1024;
const SFTP_WRITE_CHUNK: usize = 32 * 1024;
const DELETES_AT_ONCE: usize = 16;

// SFTP v3 packet types (draft-ietf-secsh-filexfer-02)
const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_LSTAT: u8 = 7;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_STAT: u8 = 17;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;
const SSH_FXP_ATTRS: u8 = 105;

// SFTP status codes
const SSH_FX_OK: u32 = 0;
const SSH_FX_EOF: u32 = 1;
const SSH_FX_NO_SUCH_FILE: u32 = 2;
const SSH_FX_PERMISSION_DENIED: u32 = 3;
const SSH_FX_FAILURE: u32 = 4;

// SFTP open pflags
const SSH_FXF_WRITE: u32 = 0x0000_0002;
const SSH_FXF_CREAT: u32 = 0x0000_0008;
const SSH_FXF_TRUNC: u32 = 0x0000_0010;
const SSH_FXF_EXCL: u32 = 0x0000_0020;

// SFTP attribute flags
const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0000_0002;
const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;
const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0000_0008;
const SSH_FILEXFER_ATTR_EXTENDED: u32 = 0x8000_0000;

// POSIX file type bits in `attrs.permissions`
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

// ---------------------------------------------------------------------------
// Environment, Redaction & Error Helpers
// ---------------------------------------------------------------------------

/// Exact port of `runner/src/shared/isDeployedEnv.ts` (`SVC-SEC-009` allowlist).
pub fn is_deployed_env() -> bool {
    let env = std::env::var("NODE_ENV").unwrap_or_default();
    let norm = env.trim().to_ascii_lowercase();
    norm != "development" && norm != "test"
}

/// Exact port of `_shared.ts::normalizeFp`.
pub fn normalize_fp(fp: &str) -> String {
    let trimmed = fp.trim();
    let no_prefix = match trimmed.get(..7) {
        Some(p) if p.eq_ignore_ascii_case("sha256:") => trimmed.get(7..).unwrap_or(""),
        _ => trimmed,
    };
    no_prefix.trim_end_matches('=').to_string()
}

pub fn redact_sftp_secrets(s: &str, secrets: &[&str]) -> String {
    let mut out = s.to_string();
    for sec in secrets {
        if !sec.is_empty() {
            out = out.replace(sec, "[REDACTED]");
        }
    }
    out
}

fn emit_warn(vertex_id: &str, msg: &str) {
    let _ = CURRENT_R2C_RUN_STATE.try_with(|run_state| {
        run_state.emit_stream_log(vertex_id, "warn", msg, None);
    });
}

fn sftp_err(
    code: &str,
    message: String,
    retryable: bool,
    repeat_unsafe: bool,
    secrets: &[&str],
) -> ConnectorError {
    ConnectorError {
        code: code.to_string(),
        vendor: "sftp".to_string(),
        message: redact_sftp_secrets(&message, secrets),
        retryable,
        repeat_unsafe,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

fn api_err(message: impl Into<String>) -> ConnectorError {
    sftp_err("CONNECTOR_API_ERROR", message.into(), false, false, &[])
}

fn plain_err(message: impl Into<String>, secrets: &[&str]) -> ConnectorError {
    sftp_err("", message.into(), false, false, secrets)
}

fn net_err(message: impl Into<String>, secrets: &[&str]) -> ConnectorError {
    sftp_err("CONNECTOR_NETWORK_ERROR", message.into(), true, false, secrets)
}

fn cancel_err() -> ConnectorError {
    sftp_err("CONNECTOR_NETWORK_ERROR", "sftp operation aborted".into(), true, false, &[])
}

fn post_send_lost_err(detail: &str, op_label: &str, secrets: &[&str]) -> ConnectorError {
    sftp_err(
        "CONNECTOR_API_ERROR",
        format!("SFTP connection lost after {op_label} was sent; the write may have happened. {detail}"),
        false,
        true,
        secrets,
    )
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
        scope.note_sdk_request(crate::repeat_safety::RequestKind::Write);
    }
}

fn note_write_refused(ctx: &ConnectorContext<'_>, code: u32) {
    if let Some(ref scope) = ctx.http_opts.effect_scope {
        scope.note_refusal(true, u16::try_from(code).ok());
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
// Path Validation (`_shared.ts::assertSftpRemotePath`)
// ---------------------------------------------------------------------------

pub fn assert_sftp_remote_path(path: &str, field_name: &str) -> Result<(), ConnectorError> {
    if path.is_empty() {
        return Err(api_err(format!(
            "SFTP {field_name}: invalid path (path must be a non-empty string)"
        )));
    }
    if !path.starts_with('/') {
        return Err(api_err(format!(
            "SFTP {field_name}: invalid path (path must be absolute (start with /))"
        )));
    }
    if path.chars().count() > MAX_PATH_CHARS {
        return Err(api_err(format!(
            "SFTP {field_name}: invalid path (path exceeds {MAX_PATH_CHARS}-char limit)"
        )));
    }
    if path.contains('\0') {
        return Err(api_err(format!(
            "SFTP {field_name}: invalid path (path must not contain null bytes)"
        )));
    }
    if path.split('/').any(|s| s == "..") {
        return Err(api_err(format!(
            "SFTP {field_name}: invalid path (path must not contain `..` segments)"
        )));
    }
    Ok(())
}

fn posix_normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn posix_basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "";
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

fn strip_trailing_slashes_dir(dir: &str) -> &str {
    let stripped = dir.trim_end_matches('/');
    if stripped.is_empty() {
        "/"
    } else {
        stripped
    }
}

// ---------------------------------------------------------------------------
// Credentials & SSH Client Config (`russh 0.67.1`)
// ---------------------------------------------------------------------------

enum AuthMode<'a> {
    Password(&'a str),
    SshKey { pem: &'a str, passphrase: Option<&'a str> },
}

struct SftpCreds<'a> {
    host: &'a str,
    port: u16,
    username: &'a str,
    auth: AuthMode<'a>,
    host_key_fingerprint: Option<&'a str>,
    secrets: Vec<&'a str>,
}

fn read_creds<'a>(ctx: &'a ConnectorContext<'a>) -> Result<SftpCreds<'a>, ConnectorError> {
    let conn = ctx
        .connection
        .ok_or_else(|| plain_err("Missing SFTP connection credentials", &[]))?;
    let host = conn
        .creds
        .get("host")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| plain_err("Missing host in SFTP credentials", &[]))?;
    let port = match conn.creds.get("port") {
        None | Some(Value::Null) => 22u16,
        Some(v @ Value::Number(_)) => crate::connectors::groups::g6a::common::json_whole_u64(v)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| plain_err("Invalid port in SFTP credentials", &[]))?,
        Some(Value::String(s)) if s.trim().is_empty() => 22u16,
        Some(Value::String(s)) => s
            .trim()
            .parse::<u16>()
            .map_err(|_| plain_err("Invalid port in SFTP credentials", &[]))?,
        _ => return Err(plain_err("Invalid port in SFTP credentials", &[])),
    };
    let username = conn
        .creds
        .get("username")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| plain_err("Missing username in SFTP credentials", &[]))?;
    let auth_mode = conn
        .creds
        .get("authMode")
        .and_then(Value::as_str)
        .unwrap_or("password");
    let mut secrets: Vec<&'a str> = Vec::new();
    let auth = match auth_mode {
        "password" => {
            let pw = conn
                .creds
                .get("password")
                .and_then(Value::as_str)
                .ok_or_else(|| plain_err("Missing password in SFTP credentials", &[]))?;
            secrets.push(pw);
            AuthMode::Password(pw)
        }
        "ssh_key" => {
            let key = conn
                .creds
                .get("privateKey")
                .and_then(Value::as_str)
                .ok_or_else(|| plain_err("Missing privateKey in SFTP credentials", &[]))?;
            secrets.push(key);
            AuthMode::SshKey { pem: key, passphrase: None }
        }
        "ssh_key_with_passphrase" => {
            let key = conn
                .creds
                .get("privateKey")
                .and_then(Value::as_str)
                .ok_or_else(|| plain_err("Missing privateKey in SFTP credentials", &[]))?;
            let pp = conn
                .creds
                .get("passphrase")
                .and_then(Value::as_str)
                .ok_or_else(|| plain_err("Missing passphrase in SFTP credentials", &[]))?;
            secrets.push(key);
            secrets.push(pp);
            AuthMode::SshKey { pem: key, passphrase: Some(pp) }
        }
        other => {
            return Err(plain_err(
                format!("Unsupported SFTP authMode: {other}"),
                &secrets,
            ));
        }
    };
    let host_key_fingerprint = conn
        .creds
        .get("hostKeyFingerprint")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    Ok(SftpCreds {
        host,
        port,
        username,
        auth,
        host_key_fingerprint,
        secrets,
    })
}

fn check_deployed_fingerprint_policy_with(
    vertex_id: &str,
    fp: Option<&str>,
    deployed: bool,
) -> Result<(), ConnectorError> {
    if deployed && fp.is_none() {
        let allow_unpinned = std::env::var("SFTP_ALLOW_UNPINNED_HOST_KEY")
            .is_ok_and(|v| v == "true");
        if !allow_unpinned {
            return Err(api_err(
                "SFTP connection refused: no hostKeyFingerprint pinned in a deployed environment.",
            ));
        }
        emit_warn(
            vertex_id,
            "SFTP connecting WITHOUT host-key pinning in a deployed environment (SFTP_ALLOW_UNPINNED_HOST_KEY=true). This is a security risk — a MITM attacker can impersonate the server and intercept files. Pin the server fingerprint on the connector instance as soon as possible.",
        );
    }
    Ok(())
}

/// Algorithm preferences matching Node `ssh2` defaults (no compression).
fn ssh_preferred() -> Preferred {
    use russh::keys::{Algorithm, EcdsaCurve};
    Preferred {
        kex: Cow::Borrowed(&[
            kex::CURVE25519_PRE_RFC_8731,
            kex::CURVE25519,
            kex::ECDH_SHA2_NISTP256,
            kex::ECDH_SHA2_NISTP384,
            kex::ECDH_SHA2_NISTP521,
            kex::DH_GEX_SHA256,
            kex::DH_G14_SHA256,
            kex::DH_G15_SHA512,
            kex::DH_G16_SHA512,
            kex::DH_G17_SHA512,
            kex::DH_G18_SHA512,
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ]),
        host_key_certificates: Cow::Borrowed(&[]),
        key: Cow::Borrowed(&[
            Algorithm::Ed25519,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
            Algorithm::Rsa { hash: None },
        ]),
        cipher: Cow::Borrowed(&[
            cipher::AES_128_GCM,
            cipher::AES_256_GCM,
            cipher::AES_128_CTR,
            cipher::AES_192_CTR,
            cipher::AES_256_CTR,
            cipher::CHACHA20_POLY1305,
        ]),
        mac: Cow::Borrowed(&[
            mac::HMAC_SHA256_ETM,
            mac::HMAC_SHA512_ETM,
            mac::HMAC_SHA1_ETM,
            mac::HMAC_SHA256,
            mac::HMAC_SHA512,
            mac::HMAC_SHA1,
        ]),
        // Never allow zlib compression (unbounded inflation risk).
        compression: Cow::Borrowed(&[compression::NONE]),
    }
}

struct KfSshHandler {
    expected_fp: Option<String>,
    vertex_id: String,
    key_exchanges: Arc<AtomicUsize>,
    fp_rejected: Arc<AtomicBool>,
    observed_fp: Arc<Mutex<Option<String>>>,
}

impl Handler for KfSshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let observed = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        *self.observed_fp.lock().unwrap() = Some(observed.clone());
        let Some(ref expected) = self.expected_fp else {
            emit_warn(
                &self.vertex_id,
                &format!(
                    "SFTP host key NOT verified (no fingerprint pinned). Observed: {observed}. Pin this fingerprint on the connector instance to prevent MITM."
                ),
            );
            return Ok(true);
        };
        let ok = normalize_fp(&observed) == normalize_fp(expected);
        if !ok {
            self.fp_rejected.store(true, Ordering::SeqCst);
        }
        Ok(ok)
    }

    async fn kex_done(
        &mut self,
        _session_id: Option<&[u8]>,
        _names: &Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let count = self.key_exchanges.fetch_add(1, Ordering::SeqCst) + 1;
        if count > MAX_KEY_EXCHANGES {
            return Err(russh::Error::Disconnect);
        }
        Ok(())
    }
}

fn map_ssh_err(err: russh::Error, secrets: &[&str], fp_rejected: bool) -> ConnectorError {
    if fp_rejected {
        return plain_err(
            "getConnection: Handshake failed: signature verification failed",
            secrets,
        );
    }
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("unknownkey") || lower.contains("unknown key") {
        return plain_err(
            "getConnection: Handshake failed: signature verification failed",
            secrets,
        );
    }
    if lower.contains("eof") || lower.contains("disconnect") || lower.contains("connection reset") {
        return net_err("getConnection: Unexpected end event", secrets);
    }
    plain_err(format!("getConnection: {msg}"), secrets)
}

async fn connect_and_auth_sftp(
    ctx: &ConnectorContext<'_>,
    creds: &SftpCreds<'_>,
) -> Result<(Handle<KfSshHandler>, SftpClient<russh::ChannelStream<Msg>>), ConnectorError> {
    connect_and_auth_sftp_with_policy(ctx, creds, is_deployed_env()).await
}

async fn connect_and_auth_sftp_with_policy(
    ctx: &ConnectorContext<'_>,
    creds: &SftpCreds<'_>,
    deployed_env: bool,
) -> Result<(Handle<KfSshHandler>, SftpClient<russh::ChannelStream<Msg>>), ConnectorError> {
    if is_cancelled(ctx) {
        return Err(cancel_err());
    }
    check_deployed_fingerprint_policy_with(ctx.vertex_id, creds.host_key_fingerprint, deployed_env)?;

    let (tcp_io, _addr) = pinned_socket::connect_pinned_io(
        ctx,
        "sftp",
        &["sftp", "tcp"],
        creds.host,
        creds.port,
        false,
        None,
        READY_TIMEOUT,
        cancel_err,
    )
    .await
    .map_err(|mut e| {
        if e.message.contains("host not allowed") {
            e.code = String::new();
            e.retryable = false;
            e.message = "host: host not allowed".to_string();
        } else if e.message.contains("ECONNREFUSED") {
            e.message = format!("getConnection: {}", e.message);
        }
        e
    })?;

    if is_cancelled(ctx) {
        return Err(cancel_err());
    }

    let gex = GexParams::new(2048, 4096, 8192)
        .map_err(|e| plain_err(format!("getConnection: {e}"), &creds.secrets))?;
    let mut cfg = client::Config::default();
    cfg.preferred = ssh_preferred();
    cfg.keepalive_interval = Some(Duration::from_secs(30));
    cfg.keepalive_max = 10;
    cfg.gex = gex;
    cfg.nodelay = true;
    let config = Arc::new(cfg);

    let fp_rejected = Arc::new(AtomicBool::new(false));
    let handler = KfSshHandler {
        expected_fp: creds.host_key_fingerprint.map(str::to_string),
        vertex_id: ctx.vertex_id.to_string(),
        key_exchanges: Arc::new(AtomicUsize::new(0)),
        fp_rejected: fp_rejected.clone(),
        observed_fp: Arc::new(Mutex::new(None)),
    };

    let mut session = pinned_socket::race_cancel(
        &ctx.cancel_rx,
        tokio::time::timeout(READY_TIMEOUT, client::connect_stream(config, tcp_io, handler)),
        cancel_err,
    )
    .await?
    .map_err(|_| net_err("getConnection: Timed out while waiting for handshake", &creds.secrets))?
    .map_err(|e| map_ssh_err(e, &creds.secrets, fp_rejected.load(Ordering::SeqCst)))?;

    // Authenticate (ONLY reached after check_server_key returned Ok(true)!)
    let auth_res = match creds.auth {
        AuthMode::Password(pw) => pinned_socket::race_cancel(
            &ctx.cancel_rx,
            tokio::time::timeout(READY_TIMEOUT, session.authenticate_password(creds.username, pw)),
            cancel_err,
        )
        .await?
        .map_err(|_| net_err("getConnection: Timed out during authentication", &creds.secrets))?
        .map_err(|e| map_ssh_err(e, &creds.secrets, false))?,
        AuthMode::SshKey { pem, passphrase } => {
            let key = old_keys::private_key(pem, passphrase)
                .map_err(|e| plain_err(format!("getConnection: Cannot parse privateKey: {e}"), &creds.secrets))?;
            let hash_alg = if key.algorithm().is_rsa() {
                pinned_socket::race_cancel(
                    &ctx.cancel_rx,
                    tokio::time::timeout(READY_TIMEOUT, session.best_supported_rsa_hash()),
                    cancel_err,
                )
                .await?
                .ok()
                .and_then(|r| r.ok())
                .flatten()
                .flatten()
            } else {
                None
            };
            let pk = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
            pinned_socket::race_cancel(
                &ctx.cancel_rx,
                tokio::time::timeout(READY_TIMEOUT, session.authenticate_publickey(creds.username, pk)),
                cancel_err,
            )
            .await?
            .map_err(|_| net_err("getConnection: Timed out during authentication", &creds.secrets))?
            .map_err(|e| map_ssh_err(e, &creds.secrets, false))?
        }
    };

    if !auth_res.success() {
        let _ = session
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
        return Err(plain_err(
            "getConnection: All configured authentication methods failed",
            &creds.secrets,
        ));
    }

    let channel = pinned_socket::race_cancel(
        &ctx.cancel_rx,
        tokio::time::timeout(READY_TIMEOUT, session.channel_open_session()),
        cancel_err,
    )
    .await?
    .map_err(|_| net_err("getConnection: Timed out opening SSH channel", &creds.secrets))?
    .map_err(|e| map_ssh_err(e, &creds.secrets, false))?;

    pinned_socket::race_cancel(
        &ctx.cancel_rx,
        tokio::time::timeout(READY_TIMEOUT, channel.request_subsystem(true, "sftp")),
        cancel_err,
    )
    .await?
    .map_err(|_| net_err("getConnection: Timed out starting SFTP subsystem", &creds.secrets))?
    .map_err(|e| map_ssh_err(e, &creds.secrets, false))?;

    let stream = channel.into_stream();
    let lease = ctx
        .http_opts
        .memory_budget
        .as_ref()
        .map(|(b, rid)| MemoryLease::empty(b.clone(), *rid));

    let mut sftp = SftpClient::new(stream, lease);
    sftp.init(&ctx.cancel_rx).await?;
    Ok((session, sftp))
}

// ---------------------------------------------------------------------------
// In-House SFTP v3 Client (generic over AsyncRead + AsyncWrite)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SftpAttrs {
    pub size: Option<u64>,
    pub mtime_ms: i64,
    pub permissions: Option<u32>,
}

impl SftpAttrs {
    pub fn is_dir(&self) -> bool {
        self.permissions.is_some_and(|p| (p & S_IFMT) == S_IFDIR)
    }

    pub fn is_symlink(&self) -> bool {
        self.permissions.is_some_and(|p| (p & S_IFMT) == S_IFLNK)
    }
}

#[derive(Debug, Clone)]
pub struct SftpDirEntry {
    pub name: String,
    pub longname: String,
    pub attrs: SftpAttrs,
}

#[derive(Debug, Clone)]
pub struct SftpStatusError {
    pub code: u32,
    pub message: String,
}

pub enum SftpOpErr {
    Status(SftpStatusError),
    Other(ConnectorError),
}

impl SftpOpErr {
    fn into_connector_err(self) -> ConnectorError {
        match self {
            SftpOpErr::Status(st) => api_err(format!("SFTP error ({}): {}", st.code, st.message)),
            SftpOpErr::Other(e) => e,
        }
    }
}

fn is_refusal_status(code: u32) -> bool {
    matches!(
        code,
        SSH_FX_NO_SUCH_FILE | SSH_FX_PERMISSION_DENIED | 5 | 6 | 7 | 8
    )
}

fn is_file_exists_status(st: &SftpStatusError) -> bool {
    let lower = st.message.to_ascii_lowercase();
    st.code == SSH_FX_FAILURE
        || lower.contains("already exists")
        || lower.contains("file exists")
        || (lower.contains("failure") && lower.contains("exist"))
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn u32(&mut self) -> Result<u32, ConnectorError> {
        if self.pos + 4 > self.buf.len() {
            return Err(api_err("SFTP server sent a truncated packet"));
        }
        let v = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    fn u64(&mut self) -> Result<u64, ConnectorError> {
        if self.pos + 8 > self.buf.len() {
            return Err(api_err("SFTP server sent a truncated packet"));
        }
        let v = u64::from_be_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }

    fn bytes(&mut self) -> Result<&'a [u8], ConnectorError> {
        let len = self.u32()? as usize;
        if len > self.buf.len().saturating_sub(self.pos) {
            return Err(api_err("SFTP server sent a truncated packet"));
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    fn string(&mut self) -> Result<String, ConnectorError> {
        Ok(String::from_utf8_lossy(self.bytes()?).into_owned())
    }

    fn attrs(&mut self) -> Result<SftpAttrs, ConnectorError> {
        let flags = self.u32()?;
        let size = if (flags & SSH_FILEXFER_ATTR_SIZE) != 0 {
            Some(self.u64()?)
        } else {
            None
        };
        if (flags & SSH_FILEXFER_ATTR_UIDGID) != 0 {
            let _ = self.u32()?;
            let _ = self.u32()?;
        }
        let permissions = if (flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 {
            Some(self.u32()?)
        } else {
            None
        };
        let mut mtime_ms = 0i64;
        if (flags & SSH_FILEXFER_ATTR_ACMODTIME) != 0 {
            let _atime = self.u32()?;
            let mtime = self.u32()?;
            mtime_ms = (mtime as i64) * 1000;
        }
        if (flags & SSH_FILEXFER_ATTR_EXTENDED) != 0 {
            let count = self.u32()?;
            for _ in 0..count {
                let _ = self.bytes()?;
                let _ = self.bytes()?;
            }
        }
        Ok(SftpAttrs {
            size,
            mtime_ms,
            permissions,
        })
    }
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn put_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    buf.extend_from_slice(&(b.len() as u32).to_be_bytes());
    buf.extend_from_slice(b);
}

pub struct SftpClient<S> {
    io: S,
    next_id: u32,
    lease: Option<MemoryLease>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> SftpClient<S> {
    pub fn new(io: S, lease: Option<MemoryLease>) -> Self {
        Self {
            io,
            next_id: 1,
            lease,
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    async fn send_packet(
        &mut self,
        pkt_type: u8,
        body: &[u8],
        cancel_rx: &Option<watch::Receiver<bool>>,
    ) -> Result<(), ConnectorError> {
        let total = 1usize
            .checked_add(body.len())
            .ok_or_else(|| api_err("SFTP packet too large"))?;
        let mut frame = Vec::with_capacity(4 + total);
        frame.extend_from_slice(&(total as u32).to_be_bytes());
        frame.push(pkt_type);
        frame.extend_from_slice(body);

        let res = pinned_socket::race_cancel(
            cancel_rx,
            tokio::time::timeout(OP_TIMEOUT, async {
                self.io.write_all(&frame).await?;
                self.io.flush().await
            }),
            cancel_err,
        )
        .await?;
        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(net_err(format!("SFTP write failed: {e}"), &[])),
            Err(_) => Err(net_err("SFTP write timed out", &[])),
        }
    }

    async fn read_packet(
        &mut self,
        cancel_rx: &Option<watch::Receiver<bool>>,
    ) -> Result<(u8, Vec<u8>), ConnectorError> {
        let mut len_buf = [0u8; 4];
        let res = pinned_socket::race_cancel(
            cancel_rx,
            tokio::time::timeout(OP_TIMEOUT, self.io.read_exact(&mut len_buf)),
            cancel_err,
        )
        .await?;
        match res {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    return Err(net_err("SFTP connection closed unexpectedly", &[]));
                }
                return Err(net_err(format!("SFTP read failed: {e}"), &[]));
            }
            Err(_) => return Err(net_err("SFTP read timed out", &[])),
        }

        let pkt_len = u32::from_be_bytes(len_buf) as usize;
        if pkt_len == 0 || pkt_len > MAX_SFTP_PACKET {
            return Err(api_err(format!(
                "SFTP server sent a packet of {pkt_len} bytes; limit is {MAX_SFTP_PACKET}"
            )));
        }

        let mut payload = vec![0u8; pkt_len];
        let res = pinned_socket::race_cancel(
            cancel_rx,
            tokio::time::timeout(OP_TIMEOUT, self.io.read_exact(&mut payload)),
            cancel_err,
        )
        .await?;
        match res {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(net_err(format!("SFTP read failed: {e}"), &[])),
            Err(_) => return Err(net_err("SFTP read timed out", &[])),
        }

        let ptype = payload.remove(0);
        Ok((ptype, payload))
    }

    pub async fn init(&mut self, cancel_rx: &Option<watch::Receiver<bool>>) -> Result<(), ConnectorError> {
        let body = 3u32.to_be_bytes();
        self.send_packet(SSH_FXP_INIT, &body, cancel_rx).await?;
        let (ptype, payload) = self.read_packet(cancel_rx).await?;
        if ptype != SSH_FXP_VERSION || payload.len() < 4 {
            return Err(api_err("SFTP server did not reply with SSH_FXP_VERSION"));
        }
        Ok(())
    }

    fn parse_status(payload: &[u8]) -> Result<(u32, SftpStatusError), ConnectorError> {
        let mut r = WireReader::new(payload);
        let rid = r.u32()?;
        let code = r.u32()?;
        let message = if r.pos < r.buf.len() {
            r.string()?
        } else {
            String::new()
        };
        Ok((rid, SftpStatusError { code, message }))
    }

    async fn expect_ok(
        &mut self,
        expected_id: u32,
        cancel_rx: &Option<watch::Receiver<bool>>,
    ) -> Result<(), SftpOpErr> {
        let (ptype, payload) = self.read_packet(cancel_rx).await.map_err(SftpOpErr::Other)?;
        if ptype != SSH_FXP_STATUS {
            return Err(SftpOpErr::Other(api_err("SFTP server sent unexpected reply type")));
        }
        let (rid, st) = Self::parse_status(&payload).map_err(SftpOpErr::Other)?;
        if rid != expected_id {
            return Err(SftpOpErr::Other(api_err("SFTP mismatched request id")));
        }
        if st.code == SSH_FX_OK {
            Ok(())
        } else {
            Err(SftpOpErr::Status(st))
        }
    }

    pub async fn stat_kind(
        &mut self,
        path: &str,
        lstat: bool,
        cancel_rx: &Option<watch::Receiver<bool>>,
    ) -> Result<SftpAttrs, SftpOpErr> {
        let id = self.alloc_id();
        let mut body = Vec::with_capacity(4 + 4 + path.len());
        body.extend_from_slice(&id.to_be_bytes());
        put_str(&mut body, path);
        let ptype_req = if lstat { SSH_FXP_LSTAT } else { SSH_FXP_STAT };
        self.send_packet(ptype_req, &body, cancel_rx)
            .await
            .map_err(SftpOpErr::Other)?;
        let (ptype, payload) = self.read_packet(cancel_rx).await.map_err(SftpOpErr::Other)?;
        match ptype {
            SSH_FXP_ATTRS => {
                let mut r = WireReader::new(&payload);
                let rid = r.u32().map_err(SftpOpErr::Other)?;
                if rid != id {
                    return Err(SftpOpErr::Other(api_err("SFTP mismatched request id")));
                }
                r.attrs().map_err(SftpOpErr::Other)
            }
            SSH_FXP_STATUS => {
                let (rid, st) = Self::parse_status(&payload).map_err(SftpOpErr::Other)?;
                if rid != id {
                    return Err(SftpOpErr::Other(api_err("SFTP mismatched request id")));
                }
                Err(SftpOpErr::Status(st))
            }
            _ => Err(SftpOpErr::Other(api_err("SFTP unexpected reply to stat"))),
        }
    }

    pub async fn open_dir(
        &mut self,
        path: &str,
        cancel_rx: &Option<watch::Receiver<bool>>,
    ) -> Result<Vec<u8>, SftpOpErr> {
        let id = self.alloc_id();
        let mut body = Vec::with_capacity(8 + path.len());
        body.extend_from_slice(&id.to_be_bytes());
        put_str(&mut body, path);
        self.send_packet(SSH_FXP_OPENDIR, &body, cancel_rx)
            .await
            .map_err(SftpOpErr::Other)?;
        self.expect_handle(id, cancel_rx).await
    }

    async fn expect_handle(
        &mut self,
        expected_id: u32,
        cancel_rx: &Option<watch::Receiver<bool>>,
    ) -> Result<Vec<u8>, SftpOpErr> {
        let (ptype, payload) = self.read_packet(cancel_rx).await.map_err(SftpOpErr::Other)?;
        match ptype {
            SSH_FXP_HANDLE => {
                let mut r = WireReader::new(&payload);
                let rid = r.u32().map_err(SftpOpErr::Other)?;
                if rid != expected_id {
                    return Err(SftpOpErr::Other(api_err("SFTP mismatched request id")));
                }
                Ok(r.bytes().map_err(SftpOpErr::Other)?.to_vec())
            }
            SSH_FXP_STATUS => {
                let (rid, st) = Self::parse_status(&payload).map_err(SftpOpErr::Other)?;
                if rid != expected_id {
                    return Err(SftpOpErr::Other(api_err("SFTP mismatched request id")));
                }
                Err(SftpOpErr::Status(st))
            }
            _ => Err(SftpOpErr::Other(api_err("SFTP unexpected reply to open"))),
        }
    }

    pub async fn close_handle(
        &mut self,
        handle: &[u8],
        cancel_rx: &Option<watch::Receiver<bool>>,
    ) -> Result<(), SftpOpErr> {
        let id = self.alloc_id();
        let mut body = Vec::with_capacity(8 + handle.len());
        body.extend_from_slice(&id.to_be_bytes());
        put_bytes(&mut body, handle);
        self.send_packet(SSH_FXP_CLOSE, &body, cancel_rx)
            .await
            .map_err(SftpOpErr::Other)?;
        self.expect_ok(id, cancel_rx).await
    }

    /// List directory enforcing `_ssh2Guards.ts` limits *while reading*:
    /// `MAX_DIRECTORY_ENTRIES = 200_000` (empty reply counts as 1) and `MAX_DIRECTORY_CHARS = 64 MiB`.
    pub async fn list_dir(
        &mut self,
        path: &str,
        cancel_rx: &Option<watch::Receiver<bool>>,
    ) -> Result<Vec<SftpDirEntry>, SftpOpErr> {
        let handle = self.open_dir(path, cancel_rx).await?;
        let mut entries = Vec::new();
        let mut total_entries = 0usize;
        let mut total_chars = 0usize;

        let res = async {
            loop {
                let id = self.alloc_id();
                let mut body = Vec::with_capacity(8 + handle.len());
                body.extend_from_slice(&id.to_be_bytes());
                put_bytes(&mut body, &handle);
                self.send_packet(SSH_FXP_READDIR, &body, cancel_rx)
                    .await
                    .map_err(SftpOpErr::Other)?;
                let (ptype, payload) = self.read_packet(cancel_rx).await.map_err(SftpOpErr::Other)?;
                match ptype {
                    SSH_FXP_NAME => {
                        let mut r = WireReader::new(&payload);
                        let rid = r.u32().map_err(SftpOpErr::Other)?;
                        if rid != id {
                            return Err(SftpOpErr::Other(api_err("SFTP mismatched request id")));
                        }
                        let count = r.u32().map_err(SftpOpErr::Other)? as usize;
                        // An empty answer counts too, or a faulty server could repeat it forever.
                        total_entries = total_entries.saturating_add(count.max(1));
                        if total_entries > MAX_DIRECTORY_ENTRIES {
                            return Err(SftpOpErr::Other(api_err(format!(
                                "The directory is too large to list: more than {MAX_DIRECTORY_ENTRIES} entries or {MAX_DIRECTORY_CHARS} characters"
                            ))));
                        }
                        for _ in 0..count {
                            let name = r.string().map_err(SftpOpErr::Other)?;
                            let longname = r.string().map_err(SftpOpErr::Other)?;
                            let mut attrs = r.attrs().map_err(SftpOpErr::Other)?;
                            // Match ssh2-sftp-client index.js:382: infer entry kind from
                            // longname's first letter when the server omits permissions.
                            if attrs.permissions.is_none() {
                                match longname.as_bytes().first() {
                                    Some(b'd') => attrs.permissions = Some(S_IFDIR),
                                    Some(b'l') => attrs.permissions = Some(S_IFLNK),
                                    Some(b'-') => attrs.permissions = Some(0o100000),
                                    _ => {}
                                }
                            }
                            total_chars = total_chars
                                .saturating_add(name.chars().count())
                                .saturating_add(longname.chars().count());
                            if total_chars > MAX_DIRECTORY_CHARS {
                                return Err(SftpOpErr::Other(api_err(format!(
                                    "The directory is too large to list: more than {MAX_DIRECTORY_ENTRIES} entries or {MAX_DIRECTORY_CHARS} characters"
                                ))));
                            }
                            if let Some(ref mut lease) = self.lease {
                                let grow = name.len() + longname.len() + 64;
                                lease.try_grow(grow).map_err(|_| {
                                    SftpOpErr::Other(api_err(format!(
                                        "The directory is too large to list: more than {MAX_DIRECTORY_ENTRIES} entries or {MAX_DIRECTORY_CHARS} characters"
                                    )))
                                })?;
                            }
                            if name != "." && name != ".." {
                                entries.push(SftpDirEntry {
                                    name,
                                    longname,
                                    attrs,
                                });
                            }
                        }
                    }
                    SSH_FXP_STATUS => {
                        let (rid, st) = Self::parse_status(&payload).map_err(SftpOpErr::Other)?;
                        if rid != id {
                            return Err(SftpOpErr::Other(api_err("SFTP mismatched request id")));
                        }
                        if st.code == SSH_FX_EOF {
                            break;
                        }
                        return Err(SftpOpErr::Status(st));
                    }
                    _ => return Err(SftpOpErr::Other(api_err("SFTP unexpected reply to readdir"))),
                }
            }
            Ok(entries)
        }
        .await;

        let _ = self.close_handle(&handle, cancel_rx).await;
        res
    }

    pub async fn download_file(
        &mut self,
        remote_path: &str,
        cancel_rx: &Option<watch::Receiver<bool>>,
    ) -> Result<Vec<u8>, ConnectorError> {
        let attrs = self.stat_kind(remote_path, false, cancel_rx).await.map_err(|e| match e {
            SftpOpErr::Status(st)
                if st.code == SSH_FX_NO_SUCH_FILE
                    || st.message.to_ascii_lowercase().contains("no such file") =>
            {
                api_err(format!("SFTP download: {remote_path} not found"))
            }
            other => other.into_connector_err(),
        })?;
        if let Some(sz) = attrs.size {
            if sz > FILE_HANDLE_MAX_BYTES as u64 {
                return Err(api_err(format!(
                    "SFTP download {remote_path}: file size {sz} bytes exceeds limit"
                )));
            }
        }

        let id = self.alloc_id();
        let mut body = Vec::with_capacity(16 + remote_path.len());
        body.extend_from_slice(&id.to_be_bytes());
        put_str(&mut body, remote_path);
        body.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // SSH_FXF_READ
        body.extend_from_slice(&0u32.to_be_bytes()); // attrs flags=0
        self.send_packet(SSH_FXP_OPEN, &body, cancel_rx).await?;
        let handle = self
            .expect_handle(id, cancel_rx)
            .await
            .map_err(SftpOpErr::into_connector_err)?;

        let mut out = Vec::new();
        let mut offset = 0u64;
        let res = async {
            loop {
                let rid_req = self.alloc_id();
                let mut rbody = Vec::with_capacity(20 + handle.len());
                rbody.extend_from_slice(&rid_req.to_be_bytes());
                put_bytes(&mut rbody, &handle);
                rbody.extend_from_slice(&offset.to_be_bytes());
                rbody.extend_from_slice(&SFTP_READ_CHUNK.to_be_bytes());
                self.send_packet(SSH_FXP_READ, &rbody, cancel_rx).await?;
                let (ptype, payload) = self.read_packet(cancel_rx).await?;
                match ptype {
                    SSH_FXP_DATA => {
                        let mut r = WireReader::new(&payload);
                        let rid = r.u32()?;
                        if rid != rid_req {
                            return Err(api_err("SFTP mismatched request id"));
                        }
                        let chunk = r.bytes()?;
                        if chunk.is_empty() {
                            break;
                        }
                        let next_len = out.len().saturating_add(chunk.len());
                        if next_len > FILE_HANDLE_MAX_BYTES {
                            return Err(api_err(format!(
                                "SFTP download {remote_path}: file size of at least {next_len} bytes exceeds limit"
                            )));
                        }
                        if let Some(ref mut lease) = self.lease {
                            lease.try_grow(chunk.len()).map_err(|_| {
                                api_err(format!(
                                    "SFTP download {remote_path}: file size of at least {next_len} bytes exceeds limit"
                                ))
                            })?;
                        }
                        out.extend_from_slice(chunk);
                        offset = offset.saturating_add(chunk.len() as u64);
                    }
                    SSH_FXP_STATUS => {
                        let (rid, st) = Self::parse_status(&payload)?;
                        if rid != rid_req {
                            return Err(api_err("SFTP mismatched request id"));
                        }
                        if st.code == SSH_FX_EOF {
                            break;
                        }
                        return Err(api_err(format!("SFTP download error ({}): {}", st.code, st.message)));
                    }
                    _ => return Err(api_err("SFTP unexpected reply to read")),
                }
            }
            Ok(out)
        }
        .await;

        let _ = self.close_handle(&handle, cancel_rx).await;
        res
    }

    pub async fn ensure_dir(
        &mut self,
        dir: &str,
        cancel_rx: &Option<watch::Receiver<bool>>,
    ) -> Result<(), ConnectorError> {
        let norm = strip_trailing_slashes_dir(dir);
        if norm == "/" {
            return Ok(());
        }
        if self.stat_kind(norm, false, cancel_rx).await.is_ok() {
            return Ok(());
        }
        let mut cur = String::new();
        for seg in norm.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            if self.stat_kind(&cur, false, cancel_rx).await.is_ok() {
                continue;
            }
            let id = self.alloc_id();
            let mut body = Vec::with_capacity(12 + cur.len());
            body.extend_from_slice(&id.to_be_bytes());
            put_str(&mut body, &cur);
            body.extend_from_slice(&0u32.to_be_bytes()); // attrs flags=0
            self.send_packet(SSH_FXP_MKDIR, &body, cancel_rx).await?;
            if let Err(err) = self.expect_ok(id, cancel_rx).await {
                match self.stat_kind(&cur, false, cancel_rx).await {
                    Ok(_) => {}
                    Err(SftpOpErr::Other(e)) => return Err(e),
                    Err(_) => match err {
                        SftpOpErr::Other(e) => return Err(e),
                        SftpOpErr::Status(st) => {
                            return Err(api_err(format!(
                                "SFTP upload: failed to create directory {norm}: SFTP error ({}): {}",
                                st.code, st.message
                            )));
                        }
                    },
                }
            }
        }
        Ok(())
    }

    pub async fn upload_file(
        &mut self,
        ctx: &ConnectorContext<'_>,
        remote_path: &str,
        bytes: &[u8],
        overwrite: bool,
        secrets: &[&str],
    ) -> Result<(), ConnectorError> {
        let is_unsafe = !overwrite;
        let pflags = if overwrite {
            SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC
        } else {
            SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL
        };

        let id = self.alloc_id();
        let mut body = Vec::with_capacity(16 + remote_path.len());
        body.extend_from_slice(&id.to_be_bytes());
        put_str(&mut body, remote_path);
        body.extend_from_slice(&pflags.to_be_bytes());
        // Empty ATTRS (flags=0): let server apply default umask / preserve existing mode (`runner-177-01`).
        body.extend_from_slice(&0u32.to_be_bytes());

        note_write_started(ctx);
        if let Err(e) = self.send_packet(SSH_FXP_OPEN, &body, &ctx.cancel_rx).await {
            if is_unsafe {
                note_write_applied(ctx);
                return Err(post_send_lost_err(&e.message, "SFTP open", secrets));
            }
            return Err(net_err(
                format!("SFTP connection lost after SFTP open was sent: {}", e.message),
                secrets,
            ));
        }

        let handle = match self.expect_handle(id, &ctx.cancel_rx).await {
            Ok(h) => h,
            Err(SftpOpErr::Status(st)) => {
                note_write_refused(ctx, st.code);
                if !overwrite && is_file_exists_status(&st) {
                    return Err(api_err(format!(
                        "SFTP upload: {remote_path} already exists (overwrite=false)"
                    )));
                }
                return Err(api_err(format!(
                    "SFTP upload: could not open {remote_path}: {}",
                    st.message
                )));
            }
            Err(SftpOpErr::Other(e)) => {
                if is_unsafe {
                    note_write_applied(ctx);
                    return Err(post_send_lost_err(&e.message, "SFTP open", secrets));
                }
                return Err(net_err(
                    format!("SFTP connection lost after SFTP open was sent: {}", e.message),
                    secrets,
                ));
            }
        };

        let mut offset = 0usize;
        while offset < bytes.len() {
            let end = (offset + SFTP_WRITE_CHUNK).min(bytes.len());
            let chunk = &bytes[offset..end];
            let wid = self.alloc_id();
            let mut wbody = Vec::with_capacity(20 + handle.len() + chunk.len());
            wbody.extend_from_slice(&wid.to_be_bytes());
            put_bytes(&mut wbody, &handle);
            wbody.extend_from_slice(&(offset as u64).to_be_bytes());
            put_bytes(&mut wbody, chunk);

            if let Err(e) = self.send_packet(SSH_FXP_WRITE, &wbody, &ctx.cancel_rx).await {
                let _ = self.close_handle(&handle, &ctx.cancel_rx).await;
                if is_unsafe {
                    note_write_applied(ctx);
                    return Err(post_send_lost_err(&e.message, "SFTP write", secrets));
                }
                return Err(net_err(
                    format!("SFTP connection lost after SFTP write was sent: {}", e.message),
                    secrets,
                ));
            }
            match self.expect_ok(wid, &ctx.cancel_rx).await {
                Ok(()) => {}
                Err(SftpOpErr::Status(st)) => {
                    let _ = self.close_handle(&handle, &ctx.cancel_rx).await;
                    if is_unsafe {
                        note_write_applied(ctx);
                        return Err(sftp_err(
                            "CONNECTOR_API_ERROR",
                            format!(
                                "SFTP upload {remote_path}: could not write the file: {}. The write may have happened.",
                                st.message
                            ),
                            false,
                            true,
                            secrets,
                        ));
                    }
                    return Err(api_err(format!(
                        "SFTP upload {remote_path}: could not write the file: {}",
                        st.message
                    )));
                }
                Err(SftpOpErr::Other(e)) => {
                    let _ = self.close_handle(&handle, &ctx.cancel_rx).await;
                    if is_unsafe {
                        note_write_applied(ctx);
                        return Err(post_send_lost_err(&e.message, "SFTP write", secrets));
                    }
                    return Err(net_err(
                        format!("SFTP connection lost after SFTP write was sent: {}", e.message),
                        secrets,
                    ));
                }
            }
            offset = end;
        }

        // Some filesystems report ENOSPC / EDQUOT only on close.
        match self.close_handle(&handle, &ctx.cancel_rx).await {
            Ok(()) => {}
            Err(SftpOpErr::Status(st)) => {
                if is_unsafe {
                    note_write_applied(ctx);
                    return Err(sftp_err(
                        "CONNECTOR_API_ERROR",
                        format!(
                            "SFTP upload {remote_path}: could not finish the file: {}. The write may have happened.",
                            st.message
                        ),
                        false,
                        true,
                        secrets,
                    ));
                }
                return Err(api_err(format!(
                    "SFTP upload {remote_path}: could not finish the file: {}",
                    st.message
                )));
            }
            Err(SftpOpErr::Other(e)) => {
                if is_unsafe {
                    note_write_applied(ctx);
                    return Err(post_send_lost_err(&e.message, "SFTP close", secrets));
                }
                return Err(net_err(
                    format!("SFTP connection lost after SFTP close was sent: {}", e.message),
                    secrets,
                ));
            }
        }

        // Size verification when server reports a size (`runner-230-01`).
        if let Ok(attrs) = self.stat_kind(remote_path, false, &ctx.cancel_rx).await {
            if let Some(sz) = attrs.size {
                if sz != bytes.len() as u64 {
                    if is_unsafe {
                        note_write_applied(ctx);
                        return Err(sftp_err(
                            "CONNECTOR_API_ERROR",
                            format!(
                                "SFTP upload {remote_path}: the server stored {sz} of {} bytes. The write may have happened.",
                                bytes.len()
                            ),
                            false,
                            true,
                            secrets,
                        ));
                    }
                    return Err(api_err(format!(
                        "SFTP upload {remote_path}: the server stored {sz} of {} bytes",
                        bytes.len()
                    )));
                }
            }
        }
        Ok(())
    }

    async fn remove_one(
        &mut self,
        path: &str,
        is_dir: bool,
        cancel_rx: &Option<watch::Receiver<bool>>,
    ) -> Result<(), SftpOpErr> {
        let id = self.alloc_id();
        let mut body = Vec::with_capacity(8 + path.len());
        body.extend_from_slice(&id.to_be_bytes());
        put_str(&mut body, path);
        let op = if is_dir { SSH_FXP_RMDIR } else { SSH_FXP_REMOVE };
        self.send_packet(op, &body, cancel_rx)
            .await
            .map_err(SftpOpErr::Other)?;
        self.expect_ok(id, cancel_rx).await
    }

    pub async fn delete_path(
        &mut self,
        ctx: &ConnectorContext<'_>,
        remote_path: &str,
        recursive: bool,
        secrets: &[&str],
    ) -> Result<(), ConnectorError> {
        let attrs = self.stat_kind(remote_path, false, &ctx.cancel_rx).await.map_err(|e| match e {
            SftpOpErr::Status(st)
                if st.code == SSH_FX_NO_SUCH_FILE
                    || st.message.to_ascii_lowercase().contains("no such file") =>
            {
                api_err(format!("SFTP delete: {remote_path} not found"))
            }
            other => other.into_connector_err(),
        })?;

        let mut wrote = false;
        let res = async {
            if attrs.is_dir() {
                // `stat` follows a link; refuse deleting through a symlink to a folder (`runner-226-02`).
                let lattrs = self
                    .stat_kind(remote_path, true, &ctx.cancel_rx)
                    .await
                    .map_err(SftpOpErr::into_connector_err)?;
                if lattrs.is_symlink() {
                    return Err(api_err(format!(
                        "SFTP delete: {remote_path} is a link to a folder"
                    )));
                }
                if recursive {
                    self.remove_tree(ctx, remote_path, &mut wrote, secrets).await?;
                } else {
                    wrote = true;
                    note_write_started(ctx);
                    if let Err(e) = self.remove_one(remote_path, true, &ctx.cancel_rx).await {
                        return Err(map_delete_err(ctx, e, "SFTP rmdir", secrets));
                    }
                }
            } else {
                wrote = true;
                note_write_started(ctx);
                if let Err(e) = self.remove_one(remote_path, false, &ctx.cancel_rx).await {
                    return Err(map_delete_err(ctx, e, "SFTP remove", secrets));
                }
            }
            Ok(())
        }
        .await;

        let _ = wrote;
        res
    }

    async fn remove_tree(
        &mut self,
        ctx: &ConnectorContext<'_>,
        root_folder: &str,
        wrote: &mut bool,
        secrets: &[&str],
    ) -> Result<(), ConnectorError> {
        // Explicit heap stack for post-order traversal so deeply nested trees
        // never overflow Tokio's 2 MiB worker stack.
        let mut stack: Vec<(String, usize, bool)> = vec![(root_folder.to_string(), 0, false)];
        while let Some((folder, depth, expanded)) = stack.pop() {
            if is_cancelled(ctx) {
                return Err(cancel_err());
            }
            if expanded {
                if !*wrote {
                    *wrote = true;
                    note_write_started(ctx);
                }
                if let Err(other) = self.remove_one(&folder, true, &ctx.cancel_rx).await {
                    return Err(map_delete_err(ctx, other, "SFTP rmdir", secrets));
                }
                continue;
            }
            if depth >= MAX_DIR_DEPTH {
                return Err(api_err(format!(
                    "SFTP delete: directory nesting exceeds maximum depth ({MAX_DIR_DEPTH})"
                )));
            }

            let entries = self
                .list_dir(&folder, &ctx.cancel_rx)
                .await
                .map_err(SftpOpErr::into_connector_err)?;

            let files: Vec<String> = entries
                .iter()
                .filter(|e| !e.attrs.is_dir())
                .map(|e| format!("{folder}/{}", e.name))
                .collect();
            for chunk in files.chunks(DELETES_AT_ONCE) {
                if is_cancelled(ctx) {
                    return Err(cancel_err());
                }
                for fpath in chunk {
                    if !*wrote {
                        *wrote = true;
                        note_write_started(ctx);
                    }
                    match self.remove_one(fpath, false, &ctx.cancel_rx).await {
                        Ok(()) => {}
                        Err(SftpOpErr::Status(st)) if st.code == SSH_FX_NO_SUCH_FILE => {}
                        Err(other) => {
                            return Err(map_delete_err(ctx, other, "SFTP remove", secrets));
                        }
                    }
                }
            }

            // Push folder to be removed after all its child directories finish.
            stack.push((folder.clone(), depth, true));
            let mut subdirs = Vec::new();
            for dir_entry in entries.iter().filter(|e| e.attrs.is_dir()) {
                let sub = format!("{folder}/{}", dir_entry.name);
                let lattrs = self
                    .stat_kind(&sub, true, &ctx.cancel_rx)
                    .await
                    .map_err(SftpOpErr::into_connector_err)?;
                if lattrs.is_symlink() {
                    if !*wrote {
                        *wrote = true;
                        note_write_started(ctx);
                    }
                    match self.remove_one(&sub, false, &ctx.cancel_rx).await {
                        Ok(()) => {}
                        Err(SftpOpErr::Status(st)) if st.code == SSH_FX_NO_SUCH_FILE => {}
                        Err(other) => return Err(map_delete_err(ctx, other, "SFTP remove", secrets)),
                    }
                } else {
                    subdirs.push(sub);
                }
            }
            for sub in subdirs.into_iter().rev() {
                stack.push((sub, depth + 1, false));
            }
        }
        Ok(())
    }
}

fn map_delete_err(
    ctx: &ConnectorContext<'_>,
    err: SftpOpErr,
    op_label: &str,
    secrets: &[&str],
) -> ConnectorError {
    // `sftp_delete` is Idempotent: never mark `repeat_unsafe = true` or rewrite
    // lost connections to "may have happened" so `retryOnFail` retries cleanly.
    match err {
        SftpOpErr::Status(st) if is_refusal_status(st.code) => {
            note_write_refused(ctx, st.code);
            api_err(format!("SFTP delete error ({}): {}", st.code, st.message))
        }
        SftpOpErr::Status(st) => {
            api_err(format!("SFTP delete error ({}): {}", st.code, st.message))
        }
        SftpOpErr::Other(e) => net_err(
            format!("SFTP connection lost after {op_label} was sent: {}", e.message),
            secrets,
        ),
    }
}

async fn disconnect_best_effort(session: Handle<KfSshHandler>, cancelled: bool) {
    if cancelled {
        drop(session);
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = session
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
    })
    .await;
}

// ---------------------------------------------------------------------------
// Action Runners
// ---------------------------------------------------------------------------

fn req_str<'a>(inputs: &'a Value, key: &str) -> Result<&'a str, ConnectorError> {
    inputs
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| api_err(format!("sftp.{key}: required string")))
}

fn run_list<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let remote_path = req_str(ctx.inputs, "remotePath")?;
        let pattern = ctx.inputs.get("pattern").and_then(Value::as_str).filter(|s| !s.is_empty());

        assert_sftp_remote_path(remote_path, "remotePath")?;
        let matcher = match pattern {
            Some(pat) => Some(glob::GlobMatcher::compile(pat).map_err(api_err)?),
            None => None,
        };

        let creds = read_creds(ctx)?;
        note_observed(ctx);
        let (session, mut sftp) = connect_and_auth_sftp(ctx, &creds).await?;

        let res = async {
            let rows = sftp
                .list_dir(remote_path, &ctx.cancel_rx)
                .await
                .map_err(SftpOpErr::into_connector_err)?;
            let filtered = match matcher {
                Some(ref m) => glob::filter_by_name(rows, m, &ctx.cancel_rx, |r| &r.name)
                    .await
                    .map_err(api_err)?,
                None => rows,
            };
            let entries: Vec<Value> = filtered
                .into_iter()
                .map(|row| {
                    json!({
                        "name": row.name,
                        "sizeBytes": row.attrs.size.unwrap_or(0),
                        "mtime": row.attrs.mtime_ms,
                        "isDirectory": row.attrs.is_dir(),
                    })
                })
                .collect();
            Ok(json!({ "entries": entries }))
        }
        .await;

        drop(sftp);
        disconnect_best_effort(session, is_cancelled(ctx)).await;
        res
    })
}

fn run_download<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let remote_path = req_str(ctx.inputs, "remotePath")?;
        let mime_override = ctx
            .inputs
            .get("mimeTypeOverride")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());

        assert_sftp_remote_path(remote_path, "remotePath")?;

        let creds = read_creds(ctx)?;
        note_observed(ctx);
        let (session, mut sftp) = connect_and_auth_sftp(ctx, &creds).await?;

        let res = async {
            let bytes = sftp.download_file(remote_path, &ctx.cancel_rx).await?;
            let filename = posix_basename(remote_path).to_string();
            let mime_type = mime_override.unwrap_or("application/octet-stream");
            let size_bytes = bytes.len();
            Ok(json!({
                "file": {
                    "handleType": "file",
                    "bytes": B64_STD.encode(&bytes),
                    "filename": filename,
                    "mimeType": mime_type,
                    "sizeBytes": size_bytes,
                }
            }))
        }
        .await;

        drop(sftp);
        disconnect_best_effort(session, is_cancelled(ctx)).await;
        res
    })
}

fn upload_repeat_safety(inputs: &Value) -> RepeatSafety {
    if inputs.get("overwrite").and_then(Value::as_bool) == Some(false) {
        RepeatSafety::Unsafe
    } else {
        RepeatSafety::Idempotent
    }
}

fn run_upload<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let directory = req_str(ctx.inputs, "directory")?;
        let file_name_in = ctx.inputs.get("fileName").and_then(Value::as_str);
        let overwrite = ctx
            .inputs
            .get("overwrite")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let file_val = ctx
            .inputs
            .get("file")
            .ok_or_else(|| api_err("SFTP upload: missing file handle"))?;
        let file_filename = file_val
            .get("filename")
            .and_then(Value::as_str)
            .unwrap_or("");
        let declared_size = file_val
            .get("sizeBytes")
            .and_then(crate::connectors::groups::g6a::common::json_whole_u64)
            .unwrap_or(0);

        assert_sftp_remote_path(directory, "directory")?;
        let trimmed_name = file_name_in.unwrap_or("").trim();
        let effective_name = if trimmed_name.is_empty() {
            file_filename
        } else {
            trimmed_name
        };
        if effective_name.is_empty() {
            return Err(api_err(
                "SFTP upload: no file name (fileName unset and the incoming file has no name)",
            ));
        }
        if effective_name.contains('/') {
            return Err(api_err(format!(
                "SFTP upload: fileName \"{effective_name}\" must not contain \"/\""
            )));
        }
        if effective_name == "." {
            return Err(api_err("SFTP upload: fileName \".\" is not a file name"));
        }

        let norm_dir = strip_trailing_slashes_dir(directory);
        let remote_path = if norm_dir == "/" {
            format!("/{effective_name}")
        } else {
            format!("{norm_dir}/{effective_name}")
        };
        assert_sftp_remote_path(&remote_path, "directory/fileName")?;

        let raw_bytes = extract_file_bytes(file_val);
        if declared_size > FILE_HANDLE_MAX_BYTES as u64 || raw_bytes.len() > FILE_HANDLE_MAX_BYTES {
            let reported = declared_size.max(raw_bytes.len() as u64);
            return Err(api_err(format!(
                "SFTP upload {remote_path}: file size {reported} bytes exceeds limit"
            )));
        }

        let creds = read_creds(ctx)?;
        note_observed(ctx);
        let (session, mut sftp) = connect_and_auth_sftp(ctx, &creds).await?;

        let res = async {
            sftp.ensure_dir(norm_dir, &ctx.cancel_rx).await?;
            sftp.upload_file(ctx, &remote_path, &raw_bytes, overwrite, &creds.secrets)
                .await?;
            Ok(json!({
                "remotePath": remote_path,
                "sizeBytes": declared_size,
            }))
        }
        .await;

        drop(sftp);
        disconnect_best_effort(session, is_cancelled(ctx)).await;
        res
    })
}

fn run_delete<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let given_path = req_str(ctx.inputs, "remotePath")?;
        let recursive = ctx
            .inputs
            .get("recursive")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        assert_sftp_remote_path(given_path, "remotePath")?;
        let remote_path = posix_normalize(given_path);

        let creds = read_creds(ctx)?;
        note_observed(ctx);
        let (session, mut sftp) = connect_and_auth_sftp(ctx, &creds).await?;

        let res = async {
            sftp.delete_path(ctx, &remote_path, recursive, &creds.secrets)
                .await?;
            Ok(json!({ "deleted": true }))
        }
        .await;

        drop(sftp);
        disconnect_best_effort(session, is_cancelled(ctx)).await;
        res
    })
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// Connect over a pinned socket, perform the SSH key exchange only, capture the
/// server's SHA-256 host key fingerprint (`SHA256:<b64>`), and abort before any
/// authentication credentials are sent. Mirrors `runner/src/connectors/sftp/_shared.ts::readHostKeyFingerprint`.
pub async fn read_sftp_host_key_fingerprint(
    host: &str,
    port: u16,
    allow_private_ips: bool,
) -> Result<String, ConnectorError> {
    let inputs = json!({});
    let http_opts = crate::http_guard::HttpGuardOptions {
        allow_private_ips,
        ..Default::default()
    };
    let witness = crate::http_guard::EffectWitness::default();
    let clock = || String::new();
    let ctx = ConnectorContext {
        component_id: "probe.sftp",
        version: 1,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: None,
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

    let (tcp_io, _addr) = pinned_socket::connect_pinned_io(
        &ctx,
        "sftp",
        &["sftp", "tcp"],
        host,
        port,
        false,
        None,
        READY_TIMEOUT,
        cancel_err,
    )
    .await
    .map_err(|mut e| {
        if e.message.contains("host not allowed") {
            e.code = String::new();
            e.retryable = false;
            e.message = "host: host not allowed".to_string();
        } else if e.message.contains("ECONNREFUSED") {
            e.message = format!("getConnection: {}", e.message);
        }
        e
    })?;

    let gex = GexParams::new(2048, 4096, 8192)
        .map_err(|e| plain_err(format!("getConnection: {e}"), &[]))?;
    let mut cfg = client::Config::default();
    cfg.preferred = ssh_preferred();
    cfg.gex = gex;
    cfg.nodelay = true;
    let config = Arc::new(cfg);

    let observed_fp = Arc::new(Mutex::new(None));
    let fp_rejected = Arc::new(AtomicBool::new(false));
    let handler = KfSshHandler {
        // Deliberately reject every host key after capturing it so zero login data leaves.
        expected_fp: Some("SHA256:0000000000000000000000000000000000000000000".to_string()),
        vertex_id: "probe".to_string(),
        key_exchanges: Arc::new(AtomicUsize::new(0)),
        fp_rejected: fp_rejected.clone(),
        observed_fp: observed_fp.clone(),
    };

    let res = tokio::time::timeout(READY_TIMEOUT, client::connect_stream(config, tcp_io, handler)).await;
    if let Some(fp) = observed_fp.lock().unwrap().clone() {
        return Ok(fp);
    }
    match res {
        Err(_) => Err(net_err("getConnection: Timed out while waiting for handshake", &[])),
        Ok(Err(e)) => Err(map_ssh_err(e, &[], fp_rejected.load(Ordering::SeqCst))),
        Ok(Ok(_)) => Err(plain_err("getConnection: Server sent no host key", &[])),
    }
}

/// Probe SFTP credentials by connecting (with deployed fingerprint enforcement),
/// opening the SFTP subsystem, listing `/`, and closing cleanly.
pub async fn probe_sftp_credentials(
    creds_val: &Value,
    deployed_env: bool,
    allow_private_ips: bool,
) -> Result<(), ConnectorError> {
    let conn_creds = crate::runtime_services::ResolvedConnectorCreds {
        vendor: Some("sftp".to_string()),
        auth_type: "SFTP".to_string(),
        creds: creds_val.clone(),
    };
    let http_opts = crate::http_guard::HttpGuardOptions {
        allow_private_ips,
        ..Default::default()
    };
    let inputs = json!({});
    let witness = crate::http_guard::EffectWitness::default();
    let clock = || String::new();
    let ctx = ConnectorContext {
        component_id: "probe.sftp",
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
    let (session, mut sftp) = connect_and_auth_sftp_with_policy(&ctx, &creds, deployed_env).await?;
    let list_res = sftp.list_dir("/", &ctx.cancel_rx).await;
    let _ = session
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;
    match list_res {
        Ok(_) => Ok(()),
        Err(SftpOpErr::Other(e)) => Err(e),
        Err(SftpOpErr::Status(st)) => Err(plain_err(
            format!("list: {} (status {})", st.message, st.code),
            &creds.secrets,
        )),
    }
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        ConnectorStepEntry {
            component_id: "sftp.sftp_list",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::ReadOnly),
            event_filter: None,
            runner: ConnectorRunner::Native(run_list),
        },
        ConnectorStepEntry {
            component_id: "sftp.sftp_download",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::ReadOnly),
            event_filter: None,
            runner: ConnectorRunner::Native(run_download),
        },
        ConnectorStepEntry {
            component_id: "sftp.sftp_upload",
            version: 3,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(upload_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(run_upload),
        },
        ConnectorStepEntry {
            component_id: "sftp.sftp_delete",
            version: 3,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Idempotent),
            event_filter: None,
            runner: ConnectorRunner::Native(run_delete),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_and_fp_helpers() {
        assert!(assert_sftp_remote_path("/upload/a.txt", "remotePath").is_ok());
        assert!(assert_sftp_remote_path("relative.txt", "remotePath").is_err());
        assert!(assert_sftp_remote_path("/upload/../etc/passwd", "remotePath").is_err());
        assert!(assert_sftp_remote_path("/upload/a\0b", "remotePath").is_err());
        assert!(assert_sftp_remote_path(&format!("/{}", "a".repeat(4096)), "remotePath").is_err());

        assert_eq!(normalize_fp("SHA256:abc123=="), "abc123");
        assert_eq!(normalize_fp("  sha256:abc123  "), "abc123");
        assert_eq!(posix_normalize("/upload/link/"), "/upload/link");
        assert_eq!(posix_normalize("/"), "/");
    }

    #[test]
    fn upload_repeat_safety_rules() {
        assert_eq!(upload_repeat_safety(&json!({})), RepeatSafety::Idempotent);
        assert_eq!(
            upload_repeat_safety(&json!({ "overwrite": true })),
            RepeatSafety::Idempotent
        );
        assert_eq!(
            upload_repeat_safety(&json!({ "overwrite": false })),
            RepeatSafety::Unsafe
        );
    }
}
