//! R4 Group G17 — `sftp` offline security/limits/glob/framing suite + live
//! OpenSSH 23-case replay & long-way Node-vs-Rust parity suite (4 actions).
//!
//! Offline suite (no Docker):
//!   cargo test -p kf-proof --test r4_g17_sftp -- --test-threads=1
//!
//! Live OpenSSH suite (requires `kf-ext-a2-sftp`):
//!   cargo test -p kf-proof --test r4_g17_sftp -- --ignored --test-threads=1 --nocapture

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use kf_engine::connectors::groups::g17::sftp::glob::GlobMatcher;
use kf_engine::connectors::groups::g17::sftp::{
    assert_sftp_remote_path, is_deployed_env, normalize_fp, redact_sftp_secrets, SftpClient,
};
use kf_engine::connectors::registry::{execute, repeat_safety, ConnectorContext};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::input_schema::{apply_default_inputs, validate_step_inputs_with_exempt};
use kf_engine::repeat_safety::{EffectScope, RepeatSafety};
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

const FIXED_CLOCK: &str = "2026-01-01T00:00:00.000Z";
const SFTP_CONTAINER: &str = "kf-ext-a2-sftp";
const SFTP_USER: &str = "kfuser";
const SFTP_PASS: &str = "kf_sftp_pass_1";
const DEFAULT_SFTP_PORT: u16 = 22222;

fn sftp_port() -> u16 {
    std::env::var("KF_TEST_G17_SFTP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_SFTP_PORT)
}

fn free_closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

fn sftp_frame(ptype: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.extend_from_slice(&((1 + body.len()) as u32).to_be_bytes());
    out.push(ptype);
    out.extend_from_slice(body);
    out
}

fn sftp_put_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn sftp_put_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    buf.extend_from_slice(&(b.len() as u32).to_be_bytes());
    buf.extend_from_slice(b);
}

fn sftp_status_pkt(rid: u32, code: u32, msg: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&rid.to_be_bytes());
    b.extend_from_slice(&code.to_be_bytes());
    sftp_put_str(&mut b, msg);
    sftp_put_str(&mut b, "en");
    sftp_frame(101, &b)
}

fn sftp_handle_pkt(rid: u32, handle: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&rid.to_be_bytes());
    sftp_put_bytes(&mut b, handle);
    sftp_frame(102, &b)
}

fn sftp_attrs_size_pkt(rid: u32, size: u64, perms: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&rid.to_be_bytes());
    b.extend_from_slice(&0x0000_0005u32.to_be_bytes()); // SIZE | PERMISSIONS
    b.extend_from_slice(&size.to_be_bytes());
    b.extend_from_slice(&perms.to_be_bytes());
    sftp_frame(105, &b)
}

async fn read_sftp_pkt<S: AsyncReadExt + Unpin>(io: &mut S) -> Option<(u8, Vec<u8>)> {
    let mut lb = [0u8; 4];
    io.read_exact(&mut lb).await.ok()?;
    let len = u32::from_be_bytes(lb) as usize;
    let mut payload = vec![0u8; len];
    io.read_exact(&mut payload).await.ok()?;
    let ptype = payload.remove(0);
    Some((ptype, payload))
}

async fn call_direct(
    comp: &str,
    ver: u64,
    inputs: Value,
    creds_json: Value,
    rw: HashMap<String, String>,
    cancel_rx: Option<watch::Receiver<bool>>,
    scope: Option<Arc<EffectScope>>,
) -> Result<Value, kf_engine::connectors::helpers::ConnectorError> {
    let conn = ResolvedConnectorCreds {
        vendor: Some("sftp".to_string()),
        auth_type: "SFTP".to_string(),
        creds: creds_json,
    };
    let opts = HttpGuardOptions {
        test_origin_rewrites: rw,
        test_block_unrewritten_origins: true,
        cancel_rx: cancel_rx.clone(),
        effect_scope: scope,
        ..Default::default()
    };
    let witness = EffectWitness::default();
    let ctx = ConnectorContext {
        component_id: comp,
        version: ver,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx,
        clock: &|| FIXED_CLOCK.to_string(),
        flow_run_id: "r4-g17-sftp",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    };
    execute(&ctx).await
}

#[test]
fn r4_g17_sftp_offline_security_limits_and_glob() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    rt.block_on(async {
        // 1. Path, upload filename, size, and repeatSafety checks
        assert!(assert_sftp_remote_path("/upload/ok.csv", "remotePath").is_ok());
        assert!(assert_sftp_remote_path("rel.csv", "remotePath").is_err());
        assert!(assert_sftp_remote_path("/upload/../secret", "remotePath").is_err());
        assert!(assert_sftp_remote_path("/upload/a\0b", "remotePath").is_err());
        assert!(assert_sftp_remote_path(&format!("/{}", "x".repeat(4096)), "remotePath").is_err());
        assert_eq!(normalize_fp("SHA256:abc=="), "abc");
        assert_eq!(normalize_fp("sha256:abc"), "abc");
        // Job 24(e): non-ASCII bytes at index 6 must not panic on UTF-8 boundary
        assert_eq!(normalize_fp("sha256\u{e9}abc"), "sha256\u{e9}abc");

        assert_eq!(repeat_safety("sftp.sftp_list", &json!({})), RepeatSafety::ReadOnly);
        assert_eq!(repeat_safety("sftp.sftp_download", &json!({})), RepeatSafety::ReadOnly);
        assert_eq!(repeat_safety("sftp.sftp_delete", &json!({})), RepeatSafety::Idempotent);
        assert_eq!(repeat_safety("sftp.sftp_upload", &json!({ "overwrite": true })), RepeatSafety::Idempotent);
        assert_eq!(repeat_safety("sftp.sftp_upload", &json!({ "overwrite": false })), RepeatSafety::Unsafe);

        let r_bad_fn = call_direct(
            "sftp.sftp_upload",
            3,
            json!({ "connectorInstanceId": "c", "directory": "/upload", "fileName": "a/b.txt", "file": { "handleType": "file", "bytes": "YQ==", "filename": "x.txt", "mimeType": "text/plain", "sizeBytes": 1 } }),
            json!({ "host": "g17.test", "username": "u", "authMode": "password", "password": "pw", "hostKeyFingerprint": "SHA256:abc" }),
            HashMap::new(),
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(r_bad_fn.message.contains("must not contain \"/\""), "{}", r_bad_fn.message);

        let r_big = call_direct(
            "sftp.sftp_upload",
            3,
            json!({ "connectorInstanceId": "c", "directory": "/upload", "fileName": "big.bin", "file": { "handleType": "file", "bytes": "YQ==", "filename": "big.bin", "mimeType": "application/octet-stream", "sizeBytes": 52_428_801u64 } }),
            json!({ "host": "g17.test", "username": "u", "authMode": "password", "password": "pw", "hostKeyFingerprint": "SHA256:abc" }),
            HashMap::new(),
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(r_big.message.contains("exceeds limit"), "{}", r_big.message);

        // 2. Glob parity & bounds
        let g1 = GlobMatcher::compile("**/file_{01..03}.@(csv|txt)").unwrap();
        assert!(g1.is_match("file_01.csv").unwrap());
        assert!(g1.is_match("file_03.txt").unwrap());
        assert!(!g1.is_match("file_04.csv").unwrap());
        assert!(!g1.is_match(".file_01.csv").unwrap());
        let g2 = GlobMatcher::compile("data.!(tmp)").unwrap();
        assert!(g2.is_match("data.csv").unwrap());
        assert!(!g2.is_match("data.tmp").unwrap());
        let g3 = GlobMatcher::compile("emoji_🎉_?.txt").unwrap();
        assert!(g3.is_match("emoji_🎉_1.txt").unwrap());
        assert!(GlobMatcher::compile("{1..1500}").is_err());
        assert!(GlobMatcher::compile(&format!("{}x{}", "@(".repeat(25), ")".repeat(25))).is_err());
        let g_work = GlobMatcher::compile(&"*a".repeat(20)).unwrap();
        // Bounded check succeeds quickly without hanging
        let _ = g_work.is_match(&"a".repeat(200));

        // 3. Deployed-env fingerprint policy (SVC-SEC-009)
        let prev_env = std::env::var("NODE_ENV").ok();
        let prev_allow = std::env::var("SFTP_ALLOW_UNPINNED_HOST_KEY").ok();
        unsafe {
            std::env::remove_var("NODE_ENV");
            std::env::remove_var("SFTP_ALLOW_UNPINNED_HOST_KEY");
        }
        assert!(is_deployed_env());
        let e_fp = call_direct(
            "sftp.sftp_list",
            2,
            json!({ "connectorInstanceId": "c", "remotePath": "/upload" }),
            json!({ "host": "127.0.0.1", "port": 22222, "username": "u", "authMode": "password", "password": "pw" }),
            HashMap::new(),
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(e_fp.message, "SFTP connection refused: no hostKeyFingerprint pinned in a deployed environment.");

        unsafe { std::env::set_var("NODE_ENV", "production"); }
        assert!(is_deployed_env());
        unsafe { std::env::set_var("NODE_ENV", "test"); }
        assert!(!is_deployed_env());
        // Restore env
        unsafe {
            match prev_env { Some(v) => std::env::set_var("NODE_ENV", v), None => std::env::remove_var("NODE_ENV") }
            match prev_allow { Some(v) => std::env::set_var("SFTP_ALLOW_UNPINNED_HOST_KEY", v), None => std::env::remove_var("SFTP_ALLOW_UNPINNED_HOST_KEY") }
        }

        // 4. SSRF block & redaction
        let e_ssrf = call_direct(
            "sftp.sftp_list",
            2,
            json!({ "connectorInstanceId": "c", "remotePath": "/upload" }),
            json!({ "host": "private-behind-public.test", "port": 22222, "username": "u", "authMode": "password", "password": "pw", "hostKeyFingerprint": "SHA256:abc" }),
            HashMap::new(),
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(e_ssrf.message, "host: host not allowed");
        assert!(!redact_sftp_secrets("auth failed for secret_pw_99 and my_key_pem", &["secret_pw_99", "my_key_pem"]).contains("secret_pw_99"));

        // 5. In-memory SFTP v3 faulty packet length (>4 MiB rejected pre-alloc)
        {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let _ = read_sftp_pkt(&mut server_io).await; // INIT
                let _ = server_io.write_all(&5_000_000u32.to_be_bytes()).await;
                let _ = server_io.flush().await;
            });
            let mut c = SftpClient::new(client_io, None);
            let e = c.init(&None).await.unwrap_err();
            assert!(e.message.contains("limit is 4194304"), "{}", e.message);
        }

        // 6. Infinite empty SSH_FXP_NAME replies rejected after MAX_DIRECTORY_ENTRIES
        {
            let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let _ = read_sftp_pkt(&mut server_io).await; // INIT
                let _ = server_io.write_all(&sftp_frame(2, &3u32.to_be_bytes())).await;
                let (_, p) = read_sftp_pkt(&mut server_io).await.unwrap(); // OPENDIR
                let rid = u32::from_be_bytes(p[0..4].try_into().unwrap());
                let _ = server_io.write_all(&sftp_handle_pkt(rid, b"h1")).await;
                while let Some((ptype, payload)) = read_sftp_pkt(&mut server_io).await {
                    if ptype == 12 {
                        let rid = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                        let mut nb = Vec::new();
                        nb.extend_from_slice(&rid.to_be_bytes());
                        nb.extend_from_slice(&0u32.to_be_bytes()); // 0 entries forever
                        if server_io.write_all(&sftp_frame(104, &nb)).await.is_err() {
                            return;
                        }
                    } else {
                        return;
                    }
                }
            });
            let mut c = SftpClient::new(client_io, None);
            c.init(&None).await.unwrap();
            let err = match c.list_dir("/big", &None).await {
                Err(e) => e,
                Ok(_) => panic!("expected too-large error"),
            };
            let msg = match err {
                kf_engine::connectors::groups::g17::sftp::SftpOpErr::Other(e) => e.message,
                kf_engine::connectors::groups::g17::sftp::SftpOpErr::Status(s) => s.message,
            };
            assert!(msg.contains("too large to list"), "got: {msg}");
        }

        // 7. Lying STAT download capped while streaming at 50 MiB
        {
            let (client_io, mut server_io) = tokio::io::duplex(256 * 1024);
            tokio::spawn(async move {
                let _ = read_sftp_pkt(&mut server_io).await; // INIT
                let _ = server_io.write_all(&sftp_frame(2, &3u32.to_be_bytes())).await;
                let (_, p) = read_sftp_pkt(&mut server_io).await.unwrap(); // STAT
                let rid = u32::from_be_bytes(p[0..4].try_into().unwrap());
                let _ = server_io.write_all(&sftp_attrs_size_pkt(rid, 10, 0o100644)).await;
                let (_, p) = read_sftp_pkt(&mut server_io).await.unwrap(); // OPEN
                let rid = u32::from_be_bytes(p[0..4].try_into().unwrap());
                let _ = server_io.write_all(&sftp_handle_pkt(rid, b"h1")).await;
                let chunk = vec![b'A'; 64 * 1024];
                while let Some((ptype, payload)) = read_sftp_pkt(&mut server_io).await {
                    if ptype == 5 {
                        let rid = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                        let mut db = Vec::with_capacity(8 + chunk.len());
                        db.extend_from_slice(&rid.to_be_bytes());
                        sftp_put_bytes(&mut db, &chunk);
                        if server_io.write_all(&sftp_frame(103, &db)).await.is_err() {
                            return;
                        }
                    } else {
                        return;
                    }
                }
            });
            let mut c = SftpClient::new(client_io, None);
            c.init(&None).await.unwrap();
            let err = c.download_file("/upload/lying.bin", &None).await.unwrap_err();
            assert!(err.message.contains("exceeds limit"), "{}", err.message);
        }

        // 8. Write-once EffectScope on drop after SSH_FXP_OPEN (upload) and clean refusal (overwrite=false)
        {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let _ = read_sftp_pkt(&mut server_io).await; // INIT
                let _ = server_io.write_all(&sftp_frame(2, &3u32.to_be_bytes())).await;
                let _ = read_sftp_pkt(&mut server_io).await; // OPEN -> drop!
                drop(server_io);
            });
            let mut c = SftpClient::new(client_io, None);
            c.init(&None).await.unwrap();
            let scope = EffectScope::new("v1".into(), RepeatSafety::Unsafe, None);
            let opts = HttpGuardOptions {
                effect_scope: Some(scope.clone()),
                ..Default::default()
            };
            let witness = EffectWitness::default();
            let inputs = json!({});
            let ctx = ConnectorContext {
                component_id: "sftp.sftp_upload",
                version: 3,
                inputs: &inputs,
                raw_inputs: &inputs,
                connection: None,
                http_opts: &opts,
                witness: &witness,
                cancel_rx: None,
                clock: &|| FIXED_CLOCK.to_string(),
                flow_run_id: "t",
                vertex_id: "v1",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            };
            let err = c.upload_file(&ctx, "/upload/x.txt", b"abc", false, &[]).await.unwrap_err();
            assert!(err.repeat_unsafe, "drop after OPEN must be repeat_unsafe");
            assert!(err.message.contains("may have happened"), "{}", err.message);
        }

        {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let _ = read_sftp_pkt(&mut server_io).await; // INIT
                let _ = server_io.write_all(&sftp_frame(2, &3u32.to_be_bytes())).await;
                let (_, p) = read_sftp_pkt(&mut server_io).await.unwrap(); // OPEN
                let rid = u32::from_be_bytes(p[0..4].try_into().unwrap());
                let _ = server_io.write_all(&sftp_status_pkt(rid, 4, "File already exists")).await;
            });
            let mut c = SftpClient::new(client_io, None);
            c.init(&None).await.unwrap();
            let scope = EffectScope::new("v1".into(), RepeatSafety::Unsafe, None);
            let opts = HttpGuardOptions {
                effect_scope: Some(scope),
                ..Default::default()
            };
            let witness = EffectWitness::default();
            let inputs = json!({});
            let ctx = ConnectorContext {
                component_id: "sftp.sftp_upload",
                version: 3,
                inputs: &inputs,
                raw_inputs: &inputs,
                connection: None,
                http_opts: &opts,
                witness: &witness,
                cancel_rx: None,
                clock: &|| FIXED_CLOCK.to_string(),
                flow_run_id: "t",
                vertex_id: "v1",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            };
            let err = c.upload_file(&ctx, "/upload/x.txt", b"abc", false, &[]).await.unwrap_err();
            assert!(!err.repeat_unsafe, "clean overwrite=false refusal must not be repeat_unsafe");
            assert!(err.message.contains("already exists (overwrite=false)"), "{}", err.message);
        }

        // 9. Job 24(b): Idempotent upload (overwrite=true) and delete stay retryable on mid-transfer drop
        {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let _ = read_sftp_pkt(&mut server_io).await; // INIT
                let _ = server_io.write_all(&sftp_frame(2, &3u32.to_be_bytes())).await;
                let _ = read_sftp_pkt(&mut server_io).await; // OPEN -> drop!
                drop(server_io);
            });
            let mut c = SftpClient::new(client_io, None);
            c.init(&None).await.unwrap();
            let scope = EffectScope::new("v1".into(), RepeatSafety::Idempotent, None);
            let opts = HttpGuardOptions { effect_scope: Some(scope), ..Default::default() };
            let witness = EffectWitness::default();
            let inputs = json!({});
            let ctx = ConnectorContext {
                component_id: "sftp.sftp_upload",
                version: 3,
                inputs: &inputs,
                raw_inputs: &inputs,
                connection: None,
                http_opts: &opts,
                witness: &witness,
                cancel_rx: None,
                clock: &|| FIXED_CLOCK.to_string(),
                flow_run_id: "t",
                vertex_id: "v1",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            };
            let err = c.upload_file(&ctx, "/upload/x.txt", b"abc", true, &[]).await.unwrap_err();
            assert!(!err.repeat_unsafe, "overwrite=true drop must not be repeat_unsafe");
            assert!(err.retryable, "overwrite=true drop must remain retryable");
            assert!(!err.message.contains("may have happened"), "{}", err.message);
        }

        // 10. Job 24(d): missing permissions -> fall back to longname first letter
        //     and recursive delete sends SSH_FXP_RMDIR (15), not REMOVE (13).
        {
            let name_pkt = |rid: u32, name: &str, long: &str| {
                let mut b = rid.to_be_bytes().to_vec();
                b.extend_from_slice(&1u32.to_be_bytes());
                sftp_put_str(&mut b, name);
                sftp_put_str(&mut b, long);
                b.extend_from_slice(&0u32.to_be_bytes()); // flags = 0 (no permissions)
                sftp_frame(104, &b)
            };
            let (client_io, mut server_io) = tokio::io::duplex(65536);
            let ops = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
            let ops_c = ops.clone();
            tokio::spawn(async move {
                let _ = read_sftp_pkt(&mut server_io).await; // INIT
                let _ = server_io.write_all(&sftp_frame(2, &3u32.to_be_bytes())).await;
                let mut listed_root = false;
                let mut listed_sub = false;
                let mut cur_dir = String::new();
                while let Some((t, p)) = read_sftp_pkt(&mut server_io).await {
                    let rid = u32::from_be_bytes(p[0..4].try_into().unwrap());
                    let resp = match t {
                        7 | 17 => sftp_attrs_size_pkt(rid, 0, 0o040755),
                        11 => {
                            let slen = u32::from_be_bytes(p[4..8].try_into().unwrap()) as usize;
                            cur_dir = String::from_utf8_lossy(&p[8..8 + slen]).into_owned();
                            sftp_handle_pkt(rid, b"h")
                        }
                        12 => {
                            if cur_dir == "/x" && !listed_root {
                                listed_root = true;
                                name_pkt(rid, "d", "drwxr-xr-x 1 a b 0 Jan 1 00:00 d")
                            } else if cur_dir == "/x/d" && !listed_sub {
                                listed_sub = true;
                                sftp_status_pkt(rid, 1, "EOF")
                            } else {
                                sftp_status_pkt(rid, 1, "EOF")
                            }
                        }
                        13 | 15 => {
                            ops_c.lock().unwrap().push(t);
                            sftp_status_pkt(rid, 0, "")
                        }
                        _ => sftp_status_pkt(rid, 0, ""),
                    };
                    if server_io.write_all(&resp).await.is_err() {
                        break;
                    }
                }
            });
            let mut c = SftpClient::new(client_io, None);
            c.init(&None).await.unwrap();
            let list = match c.list_dir("/x", &None).await {
                Ok(v) => v,
                Err(_) => panic!("list_dir failed"),
            };
            assert!(list[0].attrs.is_dir(), "longname drwx must infer directory");
            drop(c);

            // Now test recursive delete sends RMDIR (15) for /x/d and /x, never REMOVE (13)
            let (client_io, mut server_io) = tokio::io::duplex(65536);
            let ops2 = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
            let ops2_c = ops2.clone();
            tokio::spawn(async move {
                let _ = read_sftp_pkt(&mut server_io).await;
                let _ = server_io.write_all(&sftp_frame(2, &3u32.to_be_bytes())).await;
                let mut given = false;
                let mut cur_dir = String::new();
                while let Some((t, p)) = read_sftp_pkt(&mut server_io).await {
                    let rid = u32::from_be_bytes(p[0..4].try_into().unwrap());
                    let resp = match t {
                        7 | 17 => sftp_attrs_size_pkt(rid, 0, 0o040755),
                        11 => {
                            let slen = u32::from_be_bytes(p[4..8].try_into().unwrap()) as usize;
                            cur_dir = String::from_utf8_lossy(&p[8..8 + slen]).into_owned();
                            given = false;
                            sftp_handle_pkt(rid, b"h")
                        }
                        12 => {
                            if cur_dir == "/x" && !given {
                                given = true;
                                name_pkt(rid, "d", "drwxr-xr-x 1 a b 0 Jan 1 00:00 d")
                            } else {
                                sftp_status_pkt(rid, 1, "EOF")
                            }
                        }
                        13 | 15 => {
                            ops2_c.lock().unwrap().push(t);
                            sftp_status_pkt(rid, 0, "")
                        }
                        _ => sftp_status_pkt(rid, 0, ""),
                    };
                    if server_io.write_all(&resp).await.is_err() {
                        break;
                    }
                }
            });
            let mut c = SftpClient::new(client_io, None);
            c.init(&None).await.unwrap();
            let o = HttpGuardOptions::default();
            let w = EffectWitness::default();
            let i = json!({});
            let ctx = ConnectorContext {
                component_id: "sftp.sftp_delete",
                version: 3,
                inputs: &i,
                raw_inputs: &i,
                connection: None,
                http_opts: &o,
                witness: &w,
                cancel_rx: None,
                clock: &|| FIXED_CLOCK.to_string(),
                flow_run_id: "t",
                vertex_id: "v1",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            };
            c.delete_path(&ctx, "/x", true, &[]).await.unwrap();
            let seen_ops = ops2.lock().unwrap().clone();
            assert_eq!(seen_ops, vec![15, 15], "expected two RMDIR ops, got {seen_ops:?}");
        }

        // 11. Job 24(a): infinite nested tree must terminate with clean error, no stack overflow
        {
            let (client_io, mut server_io) = tokio::io::duplex(65536);
            tokio::spawn(async move {
                let _ = read_sftp_pkt(&mut server_io).await;
                let _ = server_io.write_all(&sftp_frame(2, &3u32.to_be_bytes())).await;
                let mut given = false;
                while let Some((t, p)) = read_sftp_pkt(&mut server_io).await {
                    let rid = u32::from_be_bytes(p[0..4].try_into().unwrap());
                    let resp = match t {
                        7 | 17 => sftp_attrs_size_pkt(rid, 0, 0o040755),
                        11 => {
                            given = false;
                            sftp_handle_pkt(rid, b"h")
                        }
                        12 => {
                            if given {
                                sftp_status_pkt(rid, 1, "EOF")
                            } else {
                                given = true;
                                let mut b = rid.to_be_bytes().to_vec();
                                b.extend_from_slice(&1u32.to_be_bytes());
                                sftp_put_str(&mut b, "d");
                                sftp_put_str(&mut b, "drwxr-xr-x 1 a b 0 Jan 1 00:00 d");
                                b.extend_from_slice(&4u32.to_be_bytes());
                                b.extend_from_slice(&0o040755u32.to_be_bytes());
                                sftp_frame(104, &b)
                            }
                        }
                        _ => sftp_status_pkt(rid, 0, ""),
                    };
                    if server_io.write_all(&resp).await.is_err() {
                        break;
                    }
                }
            });
            let mut c = SftpClient::new(client_io, None);
            c.init(&None).await.unwrap();
            let o = HttpGuardOptions::default();
            let w = EffectWitness::default();
            let i = json!({});
            let ctx = ConnectorContext {
                component_id: "sftp.sftp_delete",
                version: 3,
                inputs: &i,
                raw_inputs: &i,
                connection: None,
                http_opts: &o,
                witness: &w,
                cancel_rx: None,
                clock: &|| FIXED_CLOCK.to_string(),
                flow_run_id: "t",
                vertex_id: "v1",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            };
            let err = c.delete_path(&ctx, "/x", true, &[]).await.unwrap_err();
            assert!(err.message.contains("maximum depth"), "{}", err.message);
        }
    });
}

// ---------------------------------------------------------------------------
// Live OpenSSH helpers (23-case replay + long-way Node-vs-Rust parity)
// ---------------------------------------------------------------------------

fn docker_sh(script: &str) -> String {
    let out = Command::new("docker")
        .args(["exec", SFTP_CONTAINER, "sh", "-c", script])
        .output()
        .expect("docker exec sftp");
    assert!(
        out.status.success(),
        "docker sh failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn inspect_sftp_state() -> Value {
    let script = format!(
        r#"
set -eu
cd /home/{SFTP_USER}/upload
find . -mindepth 1 | sort | while IFS= read -r p; do
  rel="${{p#./}}"
  if [ -d "$p" ]; then
    printf 'D\t%s\t0\t\n' "$rel"
  elif [ -f "$p" ]; then
    sz="$(wc -c < "$p" | tr -d ' ')"
    if [ "$sz" -le 1048576 ]; then
      sha="$(sha256sum "$p" | awk '{{print $1}}')"
    else
      sha="SKIPPED_LARGE"
    fi
    printf 'F\t%s\t%s\t%s\n' "$rel" "$sz" "$sha"
  fi
done
"#
    );
    let out = docker_sh(&script);
    let entries: Vec<Value> = out
        .lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            let parts: Vec<&str> = line.split('\t').collect();
            let kind = parts[0];
            let rel = parts[1];
            let sz: u64 = parts[2].parse().unwrap_or(0);
            if kind == "D" {
                json!({ "path": rel, "type": "dir", "size": 0 })
            } else {
                json!({ "path": rel, "type": "file", "size": sz, "sha256": parts[3] })
            }
        })
        .collect();
    json!({ "entries": entries })
}

fn seed_sftp_state(state: &Value) {
    let base = format!("/home/{SFTP_USER}/upload");
    let mut cmds = vec![
        "set -eu".to_string(),
        format!("mkdir -p \"{base}\""),
        format!("find \"{base}\" -mindepth 1 -delete"),
    ];
    let mut dir_touches = Vec::new();
    for e in state["entries"].as_array().into_iter().flatten() {
        let rel = e["path"].as_str().unwrap();
        let kind = e["type"].as_str().unwrap();
        let target = format!("{base}/{rel}");
        if kind == "dir" {
            cmds.push(format!("mkdir -p \"{target}\""));
            dir_touches.push(format!("touch -t 202601010000.00 \"{target}\""));
        } else {
            let sz = e["size"].as_u64().unwrap_or(0);
            if let Some(parent) = target.rsplit_once('/').map(|(p, _)| p) {
                cmds.push(format!("mkdir -p \"{parent}\""));
            }
            if rel == "too-big.bin" {
                cmds.push(format!("truncate -s {sz} \"{target}\""));
            } else if rel == "hello.txt" {
                let b64 = B64_STD.encode(b"hello sftp!");
                cmds.push(format!("printf '%s' '{b64}' | base64 -d > \"{target}\""));
            } else if rel == "sub/nested.csv" {
                let b64 = B64_STD.encode(b"a,b\n1,2\n");
                cmds.push(format!("printf '%s' '{b64}' | base64 -d > \"{target}\""));
            } else {
                cmds.push(format!("truncate -s {sz} \"{target}\""));
            }
            cmds.push(format!("touch -t 202601010000.00 \"{target}\""));
        }
    }
    cmds.extend(dir_touches);
    cmds.push(format!("chown -R {SFTP_USER} \"{base}\""));
    docker_sh(&cmds.join(" && "));
}

async fn spawn_tcp_drop_proxy(upstream_port: u16, drop_after: usize) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let Ok(mut upstream) = tokio::net::TcpStream::connect(("127.0.0.1", upstream_port)).await else {
                continue;
            };
            tokio::spawn(async move {
                let mut cb = [0u8; 4096];
                let mut ub = [0u8; 4096];
                let mut chunks = 0usize;
                loop {
                    tokio::select! {
                        r = client.read(&mut cb) => match r {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                chunks += 1;
                                if chunks >= drop_after {
                                    return;
                                }
                                if upstream.write_all(&cb[..n]).await.is_err() {
                                    return;
                                }
                            }
                        },
                        r = upstream.read(&mut ub) => match r {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if client.write_all(&ub[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

async fn spawn_tcp_hang_proxy(upstream_port: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let Ok(mut upstream) = tokio::net::TcpStream::connect(("127.0.0.1", upstream_port)).await else {
                continue;
            };
            tokio::spawn(async move {
                let mut cb = [0u8; 4096];
                let mut ub = [0u8; 4096];
                let mut sent = 0usize;
                loop {
                    tokio::select! {
                        r = client.read(&mut cb) => match r {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                sent += 1;
                                if sent == 1 {
                                    let _ = upstream.write_all(&cb[..n]).await;
                                }
                            }
                        },
                        r = upstream.read(&mut ub) => match r {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                let _ = client.write_all(&ub[..n]).await;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

#[test]
#[ignore = "requires live OpenSSH container kf-ext-a2-sftp"]
fn r4_g17_sftp_live_openssh_replay_and_node_parity() {
    let port = sftp_port();
    let fp_out = docker_sh("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256");
    let server_fp = fp_out
        .split_whitespace()
        .find(|s| s.starts_with("SHA256:"))
        .expect("parse host key fingerprint")
        .to_string();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    rt.block_on(async {
        let closed_port = free_closed_port();
        let drop_port = spawn_tcp_drop_proxy(port, 2).await;
        let hang_port = spawn_tcp_hang_proxy(port).await;

        let rec_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("recordings/g17");
        let files = [
            "sftp.sftp_list.json",
            "sftp.sftp_download.json",
            "sftp.sftp_upload.json",
            "sftp.sftp_delete.json",
        ];

        let mut total = 0usize;
        for file in files {
            let text = std::fs::read_to_string(rec_dir.join(file)).unwrap();
            let doc: Value = serde_json::from_str(&text).unwrap();
            let comp = doc["component"].as_str().unwrap();
            let ver = doc["version"].as_u64().unwrap();
            for case in doc["cases"].as_array().unwrap() {
                let name = case["name"].as_str().unwrap();
                seed_sftp_state(&case["stateBefore"]);
                let raw_in: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
                let inputs = apply_default_inputs(comp, &raw_in);
                let _ = validate_step_inputs_with_exempt(comp, Some(ver), &inputs, None);

                let mut creds = case["connection"]["creds"].clone();
                let p_val = &creds["port"];
                let target_port: u16 = match p_val {
                    Value::Number(n) => {
                        let v = n.as_u64().unwrap() as u16;
                        if v == 22222 { port } else { v }
                    }
                    Value::String(s) => match s.as_str() {
                        "$CLOSED_PORT" => closed_port,
                        "$FAULT_PROXY_PORT" => drop_port,
                        "$HANG_PROXY_PORT" => hang_port,
                        other => other.parse().unwrap(),
                    },
                    _ => port,
                };
                creds["port"] = json!(target_port);
                creds["hostKeyFingerprint"] = json!(server_fp.clone());

                let mut rw = HashMap::new();
                if creds["host"].as_str() == Some("g17-server.test") {
                    rw.insert(
                        format!("sftp://g17-server.test:{target_port}"),
                        format!("127.0.0.1:{target_port}"),
                    );
                }

                let (tx, rx) = watch::channel(false);
                let cancel_opt = if name == "cancelled" {
                    let tx_c = tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        let _ = tx_c.send(true);
                    });
                    Some(rx)
                } else {
                    None
                };

                let res = call_direct(comp, ver, inputs, creds, rw, cancel_opt, None).await;
                let expected_status = case["outcome"]["status"].as_str().unwrap();
                if expected_status == "ok" {
                    let got = res.unwrap_or_else(|e| panic!("{comp}::{name} failed: {:?}", e));
                    let want: Value = serde_json::from_str(case["outcome"]["output"].as_str().unwrap()).unwrap();
                    if comp == "sftp.sftp_list" {
                        let mut g_arr = got["entries"].as_array().unwrap().clone();
                        let mut w_arr = want["entries"].as_array().unwrap().clone();
                        g_arr.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
                        w_arr.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
                        assert_eq!(g_arr, w_arr, "{comp}::{name} entries mismatch");
                    } else {
                        assert_eq!(got, want, "{comp}::{name} output mismatch");
                    }
                } else {
                    let err = res.expect_err(&format!("{comp}::{name} expected error"));
                    let want_msg = case["outcome"]["error"]["message"]
                        .as_str()
                        .unwrap()
                        .replace("$CLOSED_PORT", &closed_port.to_string());
                    if name == "cancelled" {
                        assert!(err.message.contains("aborted"), "{comp}::{name}: {}", err.message);
                    } else if name == "connection_lost_midway" {
                        assert!(err.message.contains("Unexpected end event"), "{comp}::{name}: {}", err.message);
                    } else {
                        assert_eq!(err.message, want_msg, "{comp}::{name} msg mismatch");
                    }
                }
                let after = inspect_sftp_state();
                assert_eq!(after, case["stateAfter"], "{comp}::{name} stateAfter mismatch");
                total += 1;
            }
        }
        assert_eq!(total, 23, "expected 23 recorded SFTP cases");
        println!("SFTP_REPLAY_OK: 23/23 cases + stateAfter matched");

        // Long-way real OpenSSH parity:
        let mut rw = HashMap::new();
        rw.insert(format!("sftp://g17-server.test:{port}"), format!("127.0.0.1:{port}"));

        // A. Wrong hostKeyFingerprint rejected BEFORE login
        let e_bad_fp = call_direct(
            "sftp.sftp_list",
            2,
            json!({ "connectorInstanceId": "c", "remotePath": "/upload" }),
            json!({ "host": "g17-server.test", "port": port, "username": SFTP_USER, "authMode": "password", "password": SFTP_PASS, "hostKeyFingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }),
            rw.clone(),
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(e_bad_fp.message.contains("signature verification failed"), "{}", e_bad_fp.message);

        // B. Auth with unencrypted Ed25519, encrypted OpenSSH Ed25519, and encrypted PEM RSA
        let tmp_dir = std::env::temp_dir().join("kf-a2-sftp-keys");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let gen_key = |args: &[&str]| {
            let st = Command::new("ssh-keygen").args(args).status().unwrap();
            assert!(st.success(), "ssh-keygen failed: {:?}", args);
        };
        let k_ed = tmp_dir.join("id_ed25519");
        let k_ed_enc = tmp_dir.join("id_ed25519_enc");
        let k_rsa_enc = tmp_dir.join("id_rsa_enc");
        gen_key(&["-t", "ed25519", "-N", "", "-f", k_ed.to_str().unwrap()]);
        gen_key(&["-t", "ed25519", "-N", "test_pass_1", "-f", k_ed_enc.to_str().unwrap()]);
        gen_key(&["-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "test_pass_2", "-f", k_rsa_enc.to_str().unwrap()]);
        let auth_keys = format!(
            "{}\n{}\n{}\n",
            std::fs::read_to_string(k_ed.with_extension("pub")).unwrap().trim(),
            std::fs::read_to_string(k_ed_enc.with_extension("pub")).unwrap().trim(),
            std::fs::read_to_string(k_rsa_enc.with_extension("pub")).unwrap().trim(),
        );
        let ak_b64 = B64_STD.encode(auth_keys.as_bytes());
        docker_sh(&format!(
            "mkdir -p /home/{SFTP_USER}/.ssh && printf '%s' '{ak_b64}' | base64 -d > /home/{SFTP_USER}/.ssh/authorized_keys && chmod 700 /home/{SFTP_USER}/.ssh && chmod 600 /home/{SFTP_USER}/.ssh/authorized_keys && chown -R {SFTP_USER} /home/{SFTP_USER}/.ssh"
        ));

        let ed_priv = std::fs::read_to_string(&k_ed).unwrap();
        let ed_enc_priv = std::fs::read_to_string(&k_ed_enc).unwrap();
        let rsa_enc_priv = std::fs::read_to_string(&k_rsa_enc).unwrap();
        let _ = std::fs::remove_dir_all(&tmp_dir);

        for (label, creds) in [
            ("ed25519", json!({ "host": "g17-server.test", "port": port, "username": SFTP_USER, "authMode": "ssh_key", "privateKey": ed_priv, "hostKeyFingerprint": server_fp })),
            ("ed25519_enc", json!({ "host": "g17-server.test", "port": port, "username": SFTP_USER, "authMode": "ssh_key_with_passphrase", "privateKey": ed_enc_priv, "passphrase": "test_pass_1", "hostKeyFingerprint": server_fp })),
            ("rsa_pem_enc", json!({ "host": "g17-server.test", "port": port, "username": SFTP_USER, "authMode": "ssh_key_with_passphrase", "privateKey": rsa_enc_priv, "passphrase": "test_pass_2", "hostKeyFingerprint": server_fp })),
        ] {
            call_direct(
                "sftp.sftp_list",
                2,
                json!({ "connectorInstanceId": "c", "remotePath": "/upload" }),
                creds,
                rw.clone(),
                None,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("key auth {label} failed: {:?}", e));
        }

        // C. 2 MiB binary upload -> download -> bit-for-bit + non-0666 mode
        let good_creds = json!({ "host": "g17-server.test", "port": port, "username": SFTP_USER, "authMode": "password", "password": SFTP_PASS, "hostKeyFingerprint": server_fp });
        let payload: Vec<u8> = (0..(2 * 1024 * 1024)).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let payload_b64 = B64_STD.encode(&payload);
        call_direct(
            "sftp.sftp_upload",
            3,
            json!({
                "connectorInstanceId": "c",
                "directory": "/upload/nested/2026",
                "fileName": "big2m.bin",
                "overwrite": true,
                "file": { "handleType": "file", "bytes": payload_b64, "filename": "big2m.bin", "mimeType": "application/octet-stream", "sizeBytes": payload.len() }
            }),
            good_creds.clone(),
            rw.clone(),
            None,
            None,
        )
        .await
        .unwrap();
        let mode = docker_sh(&format!("stat -c '%a' /home/{SFTP_USER}/upload/nested/2026/big2m.bin"));
        assert_ne!(mode.trim(), "666", "uploaded file must not be world-writable 0666");
        let dl = call_direct(
            "sftp.sftp_download",
            2,
            json!({ "connectorInstanceId": "c", "remotePath": "/upload/nested/2026/big2m.bin" }),
            good_creds.clone(),
            rw.clone(),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(dl["file"]["bytes"].as_str().unwrap(), payload_b64);

        // D. Symlink-to-dir refusal (with & without trailing /) + recursive delete preserves link target
        docker_sh(&format!(
            "rm -rf /home/{SFTP_USER}/upload/real_target /home/{SFTP_USER}/upload/wrap /home/{SFTP_USER}/upload/link_dir && mkdir -p /home/{SFTP_USER}/upload/real_target /home/{SFTP_USER}/upload/wrap && printf 'keep' > /home/{SFTP_USER}/upload/real_target/keep.txt && ln -s real_target /home/{SFTP_USER}/upload/link_dir && ln -s ../real_target /home/{SFTP_USER}/upload/wrap/inner_link && chown -hR {SFTP_USER} /home/{SFTP_USER}/upload/real_target /home/{SFTP_USER}/upload/wrap /home/{SFTP_USER}/upload/link_dir"
        ));
        for p in ["/upload/link_dir", "/upload/link_dir/"] {
            let e_sym = call_direct(
                "sftp.sftp_delete",
                3,
                json!({ "connectorInstanceId": "c", "remotePath": p, "recursive": true }),
                good_creds.clone(),
                rw.clone(),
                None,
                None,
            )
            .await
            .unwrap_err();
            assert!(e_sym.message.contains("is a link to a folder"), "path={p}: {}", e_sym.message);
        }
        call_direct(
            "sftp.sftp_delete",
            3,
            json!({ "connectorInstanceId": "c", "remotePath": "/upload/wrap", "recursive": true }),
            good_creds.clone(),
            rw.clone(),
            None,
            None,
        )
        .await
        .unwrap();
        let kept = docker_sh(&format!("cat /home/{SFTP_USER}/upload/real_target/keep.txt"));
        assert_eq!(kept, "keep", "recursive delete must never follow inner symlink");

        // E. 1,500-file directory listing + complex glob compared vs Node ssh2-sftp-client
        docker_sh(&format!(
            "mkdir -p /home/{SFTP_USER}/upload/many && i=1; while [ $i -le 1500 ]; do : > /home/{SFTP_USER}/upload/many/item_$(printf '%04d' $i).csv; i=$((i+1)); done && chown -R {SFTP_USER} /home/{SFTP_USER}/upload/many"
        ));
        let rust_list = call_direct(
            "sftp.sftp_list",
            2,
            json!({ "connectorInstanceId": "c", "remotePath": "/upload/many", "pattern": "item_00{01..25}.csv" }),
            good_creds,
            rw,
            None,
            None,
        )
        .await
        .unwrap();
        let mut rust_names: Vec<String> = rust_list["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap().to_string())
            .collect();
        rust_names.sort();

        let node_js = format!(
            r#"
const SftpClient = require(process.env.KF_NODE_RUNNER_DIST + '/../node_modules/ssh2-sftp-client');
(async () => {{
  const c = new SftpClient();
  await c.connect({{ host: '127.0.0.1', port: {port}, username: '{SFTP_USER}', password: '{SFTP_PASS}' }});
  const rows = await c.list('/upload/many');
  await c.end();
  console.log(JSON.stringify(rows.map(r => r.name).filter(n => /^item_00(0[1-9]|1[0-9]|2[0-5])\.csv$/.test(n)).sort()));
}})().catch(e => {{ console.error(e); process.exit(1); }});
"#
        );
        let nout = Command::new("node").args(["-e", &node_js]).output().expect("node sftp");
        assert!(nout.status.success(), "node sftp failed: {}", String::from_utf8_lossy(&nout.stderr));
        let node_names: Vec<String> = serde_json::from_slice(&nout.stdout).unwrap();
        assert_eq!(rust_names, node_names);
        assert_eq!(rust_names.len(), 25);

        // F. Job 24(b): Live TCP drop-proxy retry verification under engine retryOnFail
        let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let spawn_counting_drop = |upstream_port: u16, drop_after: usize, ctr: Arc<std::sync::atomic::AtomicUsize>| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut client, _)) = listener.accept().await {
                    ctr.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let Ok(mut upstream) = tokio::net::TcpStream::connect(("127.0.0.1", upstream_port)).await else {
                        continue;
                    };
                    tokio::spawn(async move {
                        let mut cb = [0u8; 4096];
                        let mut ub = [0u8; 4096];
                        let mut chunks = 0usize;
                        loop {
                            tokio::select! {
                                r = client.read(&mut cb) => match r {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => {
                                        chunks += 1;
                                        if chunks >= drop_after {
                                            return;
                                        }
                                        if upstream.write_all(&cb[..n]).await.is_err() {
                                            return;
                                        }
                                    }
                                },
                                r = upstream.read(&mut ub) => match r {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => {
                                        if client.write_all(&ub[..n]).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
            });
            p
        };

        async fn run_retry(comp: &str, ver: u64, inputs: Value, p: u16, fp: &str) -> String {
            let id = "11111111-1111-4111-8111-111111111111";
            let host = "g17-server.test";
            let mut full = inputs.as_object().cloned().unwrap();
            full.insert("connectorInstanceId".into(), json!(id));
            full.insert(
                "errorPolicy".into(),
                json!({ "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0, "onError": "stop" }),
            );
            let snap: kf_engine::engine::RunSnapshot = serde_json::from_value(json!({
                "runId": "sftp-j24-retry",
                "creds": {
                    id: {
                        "authType": "SFTP",
                        "host": host,
                        "port": p.to_string(),
                        "username": SFTP_USER,
                        "authMode": "password",
                        "password": SFTP_PASS,
                        "hostKeyFingerprint": fp
                    }
                },
                "nodes": [{ "id": "v1", "componentId": comp, "componentVersion": ver, "data": Value::Object(full) }],
                "edges": []
            }))
            .unwrap();
            let o = kf_engine::engine::EngineOptions {
                clock: Arc::new(|| FIXED_CLOCK.to_string()),
                test_origin_rewrites: HashMap::from([(format!("sftp://{host}:{p}"), format!("127.0.0.1:{p}"))]),
                collect_events: true,
                ..Default::default()
            };
            let r = kf_engine::engine::execute_run(&snap, &HashMap::new(), &o).await;
            format!("{:?} {:?}", r.status, r.events)
        }

        let big_b64 = B64_STD.encode(vec![b'A'; 200_000]);
        let big_file = json!({
            "handleType": "file",
            "bytes": big_b64,
            "filename": "retry.txt",
            "mimeType": "text/plain",
            "sizeBytes": 200_000
        });
        let reset_retry_dir = || {
            docker_sh(&format!(
                "rm -rf /home/{SFTP_USER}/upload/retry_d /home/{SFTP_USER}/upload/retry.txt && mkdir -p /home/{SFTP_USER}/upload/retry_d && i=1; while [ $i -le 20 ]; do echo x > /home/{SFTP_USER}/upload/retry_d/$i; i=$((i+1)); done && chown -R {SFTP_USER} /home/{SFTP_USER}/upload"
            ));
        };

        reset_retry_dir();
        conns.store(0, std::sync::atomic::Ordering::SeqCst);
        let p_up_ok = spawn_counting_drop(port, 18, conns.clone()).await;
        let out_up_ok = run_retry(
            "sftp.sftp_upload",
            3,
            json!({ "directory": "/upload", "file": big_file.clone(), "overwrite": true }),
            p_up_ok,
            &server_fp,
        )
        .await;
        assert_eq!(conns.load(std::sync::atomic::Ordering::SeqCst), 3, "overwrite=true drop must retry 3x: {out_up_ok}");
        assert!(!out_up_ok.contains("may have happened"), "overwrite=true must not say may have happened: {out_up_ok}");

        reset_retry_dir();
        conns.store(0, std::sync::atomic::Ordering::SeqCst);
        let p_del = spawn_counting_drop(port, 18, conns.clone()).await;
        let out_del = run_retry(
            "sftp.sftp_delete",
            3,
            json!({ "remotePath": "/upload/retry_d", "recursive": true }),
            p_del,
            &server_fp,
        )
        .await;
        assert_eq!(conns.load(std::sync::atomic::Ordering::SeqCst), 3, "delete drop must retry 3x: {out_del}");
        assert!(!out_del.contains("may have happened"), "delete must not say may have happened: {out_del}");

        reset_retry_dir();
        conns.store(0, std::sync::atomic::Ordering::SeqCst);
        let p_up_no = spawn_counting_drop(port, 18, conns.clone()).await;
        let out_up_no = run_retry(
            "sftp.sftp_upload",
            3,
            json!({ "directory": "/upload", "file": big_file, "overwrite": false }),
            p_up_no,
            &server_fp,
        )
        .await;
        assert_eq!(conns.load(std::sync::atomic::Ordering::SeqCst), 1, "overwrite=false drop must try 1x: {out_up_no}");
        assert!(out_up_no.contains("may have happened"), "overwrite=false must say may have happened: {out_up_no}");

        println!("SFTP_LONG_WAY_NODE_PARITY_OK");
    });
}
