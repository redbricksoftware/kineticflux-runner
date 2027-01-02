//! R4 Group G17 — `ldap` offline security/Job-16 mock suite + live OpenLDAP
//! replay & long-way Node-vs-Rust parity suite (4 actions, 16 recorded cases).
//!
//! Run offline mocks anywhere (no Docker):
//!   cargo test -p kf-proof --test r4_g17_ldap -- --test-threads=2
//!
//! Run live OpenLDAP replay + 620-entry Node-vs-Rust parity (requires `kf-ext-a2-ldap`):
//!   cargo test -p kf-proof --test r4_g17_ldap -- --ignored --test-threads=1

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use kf_engine::connectors::groups::g17::ldap::{assert_balanced_ldap_filter, redact_ldap_secret};
use kf_engine::connectors::registry::{execute, repeat_safety, ConnectorContext};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::input_schema::{apply_default_inputs, validate_step_inputs_with_exempt};
use kf_engine::repeat_safety::RepeatSafety;
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

const FIXED_CLOCK: &str = "2026-01-01T00:00:00.000Z";
const LDAP_BIND_DN: &str = "cn=admin,dc=example,dc=org";
const LDAP_PASS: &str = "kf_ldap_pass_1";
const LDAP_BASE_DN: &str = "dc=example,dc=org";
const LDAP_CONTAINER: &str = "kf-ext-a2-ldap";
const DEFAULT_LDAP_PORT: u16 = 20636;
const DEFAULT_CERT_DIR: &str = "/tmp/kf-a2-ldap-certs";

fn ldap_port() -> u16 {
    std::env::var("KF_TEST_G17_LDAP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_LDAP_PORT)
}

fn ldap_cert_dir() -> String {
    std::env::var("KF_TEST_G17_LDAP_CERT_DIR").unwrap_or_else(|_| DEFAULT_CERT_DIR.to_string())
}

fn free_closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

// ---------------------------------------------------------------------------
// Minimal BER helpers for mock LDAP server
// ---------------------------------------------------------------------------

fn ber_push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn ber_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + content.len());
    out.push(tag);
    ber_push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn ber_int(val: i64) -> Vec<u8> {
    let b = val.to_be_bytes();
    let mut s = 0;
    while s < 7 && ((b[s] == 0 && b[s + 1] & 0x80 == 0) || (b[s] == 0xFF && b[s + 1] & 0x80 != 0)) {
        s += 1;
    }
    ber_tlv(0x02, &b[s..])
}

fn ber_enum(val: i64) -> Vec<u8> {
    ber_tlv(0x0A, &[val as u8])
}

fn ber_octet(bytes: &[u8]) -> Vec<u8> {
    ber_tlv(0x04, bytes)
}

fn ber_ldap_msg(msg_id: i64, op_tag: u8, op_body: &[u8]) -> Vec<u8> {
    let mut body = ber_int(msg_id);
    body.extend_from_slice(&ber_tlv(op_tag, op_body));
    ber_tlv(0x30, &body)
}

fn ber_result(msg_id: i64, resp_tag: u8, code: i64, diagnostic: &str) -> Vec<u8> {
    let mut body = ber_enum(code);
    body.extend_from_slice(&ber_octet(b""));
    body.extend_from_slice(&ber_octet(diagnostic.as_bytes()));
    ber_ldap_msg(msg_id, resp_tag, &body)
}

fn ber_search_entry(msg_id: i64, dn: &str, attrs: &[(&str, &[&[u8]])]) -> Vec<u8> {
    let mut attrs_buf = Vec::new();
    for (k, vs) in attrs {
        let mut vals_buf = Vec::new();
        for v in *vs {
            vals_buf.extend_from_slice(&ber_octet(v));
        }
        let mut pa = ber_octet(k.as_bytes());
        pa.extend_from_slice(&ber_tlv(0x31, &vals_buf));
        attrs_buf.extend_from_slice(&ber_tlv(0x30, &pa));
    }
    let mut body = ber_octet(dn.as_bytes());
    body.extend_from_slice(&ber_tlv(0x30, &attrs_buf));
    ber_ldap_msg(msg_id, 0x64, &body)
}

async fn read_ldap_req<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<(i64, u8, Vec<u8>)> {
    let mut header = [0u8; 2];
    if stream.read_exact(&mut header).await.is_err() {
        return None;
    }
    if header[0] != 0x30 {
        return None;
    }
    let len = if header[1] < 0x80 {
        header[1] as usize
    } else {
        let n = (header[1] & 0x7F) as usize;
        let mut lb = vec![0u8; n];
        stream.read_exact(&mut lb).await.ok()?;
        let mut v = 0usize;
        for b in lb {
            v = (v << 8) | (b as usize);
        }
        v
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.ok()?;
    // Parse messageID
    if payload.len() < 3 || payload[0] != 0x02 {
        return None;
    }
    let id_len = payload[1] as usize;
    let mut msg_id = 0i64;
    for &b in &payload[2..2 + id_len] {
        msg_id = (msg_id << 8) | (b as i64);
    }
    let rest = &payload[2 + id_len..];
    if rest.is_empty() {
        return None;
    }
    let op_tag = rest[0];
    Some((msg_id, op_tag, rest.to_vec()))
}

fn make_ca_and_leaf_tls(san: rcgen::SanType) -> (String, Arc<rustls::ServerConfig>) {
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["KF LDAP Test CA".into()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "KF LDAP Test CA");
    ca_params.distinguished_name = dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        B64_STD.encode(ca_cert.der())
    );
    let issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate().unwrap();
    let mut srv_params = CertificateParams::new(Vec::new()).unwrap();
    srv_params.subject_alt_names = vec![san];
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();
    let chain = vec![CertificateDer::from(srv_cert.der().to_vec())];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key_der)
            .unwrap(),
    );
    (ca_pem, cfg)
}

async fn spawn_tls_ldap_mock(
    mode: &'static str,
    tls_cfg: Arc<rustls::ServerConfig>,
    hits: Arc<AtomicUsize>,
    eof_seen: Option<Arc<AtomicBool>>,
    trap_port: u16,
) -> u16 {
    spawn_tls_ldap_mock_seen(mode, tls_cfg, hits, eof_seen, trap_port, None).await
}

async fn spawn_tls_ldap_mock_seen(
    mode: &'static str,
    tls_cfg: Arc<rustls::ServerConfig>,
    hits: Arc<AtomicUsize>,
    eof_seen: Option<Arc<AtomicBool>>,
    trap_port: u16,
    seen: Option<Arc<std::sync::Mutex<Vec<(u8, Vec<u8>)>>>>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(tls_cfg);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let hits = hits.clone();
            let eof_seen = eof_seen.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                while let Some((msg_id, op_tag, req_body)) = read_ldap_req(&mut stream).await {
                    if op_tag == 0x60 {
                        // BindRequest
                        match mode {
                            "drop_before_write" => {
                                let _ = stream.shutdown().await;
                                return;
                            }
                            "bind_echo_secret" => {
                                let resp = ber_result(
                                    msg_id,
                                    0x61,
                                    49,
                                    "bindPassword=my_ultra_secret_pw rejected my_ultra_secret_pw",
                                );
                                let _ = stream.write_all(&resp).await;
                                let _ = stream.flush().await;
                                return;
                            }
                            "bad_tag" => {
                                let _ = stream.write_all(&[0x31, 0x00]).await;
                                let _ = stream.flush().await;
                                return;
                            }
                            "indefinite_len" => {
                                let _ = stream.write_all(&[0x30, 0x80, 0x00, 0x00]).await;
                                let _ = stream.flush().await;
                                return;
                            }
                            "oversized_header" => {
                                let _ = stream.write_all(&[0x30, 0x84, 0x08, 0x20, 0x00, 0x00]).await;
                                let _ = stream.flush().await;
                                return;
                            }
                            _ => {
                                let resp = ber_result(msg_id, 0x61, 0, "");
                                if stream.write_all(&resp).await.is_err() {
                                    return;
                                }
                                let _ = stream.flush().await;
                            }
                        }
                        continue;
                    }
                    if op_tag == 0x42 {
                        return;
                    }
                    if let Some(s) = &seen {
                        s.lock().unwrap().push((op_tag, req_body.clone()));
                    }
                    match mode {
                        "busy" | "unavailable" => {
                            let code = if mode == "busy" { 51 } else { 52 };
                            let resp_tag = if op_tag == 0x4a {
                                0x6b
                            } else if op_tag == 0x63 {
                                0x65
                            } else {
                                op_tag + 1
                            };
                            let resp = ber_result(msg_id, resp_tag, code, "");
                            let _ = stream.write_all(&resp).await;
                            let _ = stream.flush().await;
                        }
                        "notice" => {
                            let mut body = ber_enum(52);
                            body.extend_from_slice(&ber_octet(b""));
                            body.extend_from_slice(&ber_octet(b"bye"));
                            let _ = stream.write_all(&ber_ldap_msg(0, 0x78, &body)).await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            return;
                        }
                        "entry" => {
                            if op_tag == 0x63 {
                                let e = ber_search_entry(
                                    msg_id,
                                    "cn=u,dc=x",
                                    &[("CN", &[b"u"]), ("empty", &[])],
                                );
                                let _ = stream.write_all(&e).await;
                            }
                            let resp_tag = if op_tag == 0x63 {
                                0x65
                            } else if op_tag == 0x4a {
                                0x6b
                            } else {
                                op_tag + 1
                            };
                            let _ = stream.write_all(&ber_result(msg_id, resp_tag, 0, "")).await;
                            let _ = stream.flush().await;
                        }
                        "drop_after_write" => {
                            let _ = stream.shutdown().await;
                            return;
                        }
                        "refuse_68" => {
                            let resp = ber_result(msg_id, 0x69, 68, "Already exists");
                            let _ = stream.write_all(&resp).await;
                            let _ = stream.flush().await;
                        }
                        "refuse_50" => {
                            let resp = ber_result(msg_id, 0x67, 50, "Insufficient access");
                            let _ = stream.write_all(&resp).await;
                            let _ = stream.flush().await;
                        }
                        "hang_search" => {
                            let mut sink = [0u8; 64];
                            loop {
                                match stream.read(&mut sink).await {
                                    Ok(0) | Err(_) => {
                                        if let Some(f) = &eof_seen {
                                            f.store(true, Ordering::SeqCst);
                                        }
                                        return;
                                    }
                                    Ok(_) => {}
                                }
                            }
                        }
                        "too_many_messages" => {
                            for i in 0..50_005 {
                                let e = ber_search_entry(msg_id, &format!("cn=u{i},dc=example,dc=org"), &[]);
                                if stream.write_all(&e).await.is_err() {
                                    return;
                                }
                            }
                            let _ = stream.flush().await;
                            let mut sink = [0u8; 16];
                            let _ = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut sink)).await;
                            return;
                        }
                        "too_many_elements" => {
                            // Build a single entry containing many empty attribute value sets.
                            // Each empty octet string [0x04, 0x00] is 2 bytes = 1 element.
                            let batch_vals = vec![0x04u8, 0x00].repeat(1_000);
                            let mut pa = ber_octet(b"x");
                            pa.extend_from_slice(&ber_tlv(0x31, &batch_vals));
                            let entry = {
                                let mut ab = Vec::new();
                                for _ in 0..250 {
                                    ab.extend_from_slice(&ber_tlv(0x30, &pa));
                                }
                                let mut body = ber_octet(b"cn=big,dc=example,dc=org");
                                body.extend_from_slice(&ber_tlv(0x30, &ab));
                                ber_ldap_msg(msg_id, 0x64, &body)
                            };
                            for _ in 0..12 {
                                if stream.write_all(&entry).await.is_err() {
                                    return;
                                }
                            }
                            let _ = stream.flush().await;
                            let mut sink = [0u8; 16];
                            let _ = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut sink)).await;
                            return;
                        }
                        "slow_chunks" => {
                            let e = ber_search_entry(
                                msg_id,
                                "cn=slow,dc=example,dc=org",
                                &[("cn", &[b"slow"]), ("photo", &[&[0xFF, 0xD8, 0xFF, 0x00]])],
                            );
                            let d = ber_result(msg_id, 0x65, 0, "");
                            for chunk in e.chunks(3) {
                                if stream.write_all(chunk).await.is_err() {
                                    return;
                                }
                                let _ = stream.flush().await;
                                tokio::time::sleep(Duration::from_millis(2)).await;
                            }
                            let _ = stream.write_all(&d).await;
                            let _ = stream.flush().await;
                        }
                        "referral_trap" => {
                            let url = format!("ldaps://127.0.0.1:{trap_port}/dc=other,dc=test");
                            let ref_msg = ber_ldap_msg(msg_id, 0x73, &ber_octet(url.as_bytes()));
                            let _ = stream.write_all(&ref_msg).await;
                            let done = ber_result(msg_id, 0x65, 10, &url);
                            let _ = stream.write_all(&done).await;
                            let _ = stream.flush().await;
                        }
                        "size_limit_fallback" => {
                            static CALLS: AtomicUsize = AtomicUsize::new(0);
                            let n = CALLS.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                // First call (paged) returns sizeLimitExceeded (4)
                                let done = ber_result(msg_id, 0x65, 4, "Size limit exceeded");
                                let _ = stream.write_all(&done).await;
                                let _ = stream.flush().await;
                            } else {
                                // Second call (non-paged fallback) returns 2 entries + code 4
                                let e1 = ber_search_entry(msg_id, "cn=u1,dc=example,dc=org", &[("cn", &[b"u1"])]);
                                let e2 = ber_search_entry(msg_id, "cn=u2,dc=example,dc=org", &[("cn", &[b"u2"])]);
                                let done = ber_result(msg_id, 0x65, 4, "Size limit exceeded");
                                let _ = stream.write_all(&e1).await;
                                let _ = stream.write_all(&e2).await;
                                let _ = stream.write_all(&done).await;
                                let _ = stream.flush().await;
                            }
                        }
                        _ => {
                            let resp = ber_result(msg_id, op_tag + 1, 0, "");
                            let _ = stream.write_all(&resp).await;
                            let _ = stream.flush().await;
                        }
                    }
                }
            });
        }
    });
    port
}

async fn run_engine_ldap_retry(
    comp: &str,
    ver: u64,
    inputs: Value,
    host: &str,
    port: u16,
    ca_pem: &str,
    password: &str,
) -> String {
    let conn_id = "11111111-1111-4111-8111-111111111111";
    let mut full = inputs.as_object().cloned().unwrap_or_default();
    full.insert("connectorInstanceId".into(), json!(conn_id));
    full.insert(
        "errorPolicy".into(),
        json!({ "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0, "onError": "stop" }),
    );
    let mut rw = HashMap::new();
    rw.insert(format!("ldaps://{host}:{port}"), format!("127.0.0.1:{port}"));
    let snap: RunSnapshot = serde_json::from_value(json!({
        "runId": "ldap-retry",
        "creds": {
            conn_id: {
                "authType": "LDAP_BIND",
                "url": format!("ldaps://{host}:{port}"),
                "bindDN": LDAP_BIND_DN,
                "bindPassword": password,
                "caCert": ca_pem,
            }
        },
        "nodes": [{ "id": "v1", "componentId": comp, "componentVersion": ver, "data": Value::Object(full) }],
        "edges": []
    }))
    .unwrap();
    let opts = EngineOptions {
        clock: Arc::new(|| FIXED_CLOCK.to_string()),
        test_origin_rewrites: rw,
        collect_events: true,
        ..Default::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    format!("{:?} {:?}", res.status, res.events)
}

async fn call_direct(
    comp: &str,
    ver: u64,
    inputs: Value,
    creds_json: Value,
    rw: HashMap<String, String>,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<Value, kf_engine::connectors::helpers::ConnectorError> {
    let conn = ResolvedConnectorCreds {
        vendor: Some("ldap".to_string()),
        auth_type: "LDAP_BIND".to_string(),
        creds: creds_json,
    };
    let opts = HttpGuardOptions {
        test_origin_rewrites: rw,
        test_block_unrewritten_origins: true,
        cancel_rx: cancel_rx.clone(),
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
        flow_run_id: "r4-g17-ldap",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    };
    execute(&ctx).await
}

#[test]
fn r4_g17_ldap_offline_mock_security_and_job16() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let host = "g17-ldap-mock.test";
        let (ca_a, srv_a) = make_ca_and_leaf_tls(rcgen::SanType::DnsName(host.try_into().unwrap()));
        let (ca_b, _srv_b) = make_ca_and_leaf_tls(rcgen::SanType::DnsName(host.try_into().unwrap()));

        // 0. Pre-egress guards: plaintext ldap://, embedded creds, RUN-SEC-059, SSRF
        let e_plain = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": "dc=example,dc=org" }),
            json!({ "url": "ldap://example.org:389", "bindDN": LDAP_BIND_DN, "bindPassword": "pw" }),
            HashMap::new(),
            None,
        )
        .await
        .unwrap_err();
        assert!(e_plain.message.contains("plaintext ldap:// is not allowed"), "{}", e_plain.message);

        let e_creds = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": "dc=example,dc=org" }),
            json!({ "url": "ldaps://u:secretpw@example.org:636", "bindDN": LDAP_BIND_DN, "bindPassword": "pw" }),
            HashMap::new(),
            None,
        )
        .await
        .unwrap_err();
        assert!(e_creds.message.contains("embedded credentials"), "{}", e_creds.message);

        // Job 24(e): non-ASCII bytes at index 6/7 must not panic on UTF-8 boundary
        for bad_url in ["ldap\u{e9}://example.org", "ldaps\u{e9}://example.org"] {
            let e_utf8 = call_direct(
                "ldap.ldap-search",
                3,
                json!({ "connectorInstanceId": "c", "baseDN": "dc=example,dc=org" }),
                json!({ "url": bad_url, "bindDN": LDAP_BIND_DN, "bindPassword": "pw" }),
                HashMap::new(),
                None,
            )
            .await
            .unwrap_err();
            assert!(e_utf8.message.contains("unable to parse host"), "{bad_url}: {}", e_utf8.message);
        }

        assert!(assert_balanced_ldap_filter("(uid=*)(uid=*)").is_err());
        assert!(assert_balanced_ldap_filter("(cn=a\0)").is_err());

        let e_ssrf = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": "dc=example,dc=org" }),
            json!({ "url": "ldaps://127.0.0.1:20636", "bindDN": LDAP_BIND_DN, "bindPassword": "pw" }),
            HashMap::new(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            e_ssrf.message,
            "ldap.url: host not allowed — loopback, private, link-local, and metadata addresses are blocked."
        );

        // 1. Exclusive caCert trust
        let slow_port = spawn_tls_ldap_mock("slow_chunks", srv_a.clone(), Arc::new(AtomicUsize::new(0)), None, 0).await;
        let mut rw = HashMap::new();
        rw.insert(format!("ldaps://{host}:{slow_port}"), format!("127.0.0.1:{slow_port}"));

        // Matching CA succeeds & decodes binary photo as { $base64 }
        let ok_res = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": LDAP_BASE_DN }),
            json!({ "url": format!("ldaps://{host}:{slow_port}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS, "caCert": ca_a }),
            rw.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(ok_res["count"], 1);
        assert_eq!(ok_res["entries"][0]["cn"], json!(["slow"]));
        assert_eq!(ok_res["entries"][0]["photo"][0], json!({ "$base64": "/9j/AA==" }));

        // Wrong CA fails
        assert!(call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": LDAP_BASE_DN }),
            json!({ "url": format!("ldaps://{host}:{slow_port}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS, "caCert": ca_b }),
            rw.clone(),
            None,
        )
        .await
        .is_err());

        // No CA rejects self-signed cert
        assert!(call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": LDAP_BASE_DN }),
            json!({ "url": format!("ldaps://{host}:{slow_port}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS }),
            rw.clone(),
            None,
        )
        .await
        .is_err());

        // 2. Faulty BER replies
        for (mode, expected) in [
            ("oversized_header", "more than 128 MiB"),
            ("bad_tag", "not an LDAP message"),
            ("indefinite_len", "invalid length"),
            ("too_many_messages", "more than 50000 messages"),
            ("too_many_elements", "more than 2500000 values"),
        ] {
            let p = spawn_tls_ldap_mock(mode, srv_a.clone(), Arc::new(AtomicUsize::new(0)), None, 0).await;
            let mut m_rw = HashMap::new();
            m_rw.insert(format!("ldaps://{host}:{p}"), format!("127.0.0.1:{p}"));
            let err = call_direct(
                "ldap.ldap-search",
                3,
                json!({ "connectorInstanceId": "c", "baseDN": LDAP_BASE_DN }),
                json!({ "url": format!("ldaps://{host}:{p}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS, "caCert": ca_a }),
                m_rw,
                None,
            )
            .await
            .unwrap_err();
            assert!(err.message.contains(expected), "mode={mode}: got {}", err.message);
            assert!(!err.retryable, "mode={mode} must not retry");
        }

        // 3. Cancellation closes TLS socket immediately
        let eof_seen = Arc::new(AtomicBool::new(false));
        let hang_p = spawn_tls_ldap_mock("hang_search", srv_a.clone(), Arc::new(AtomicUsize::new(0)), Some(eof_seen.clone()), 0).await;
        let mut h_rw = HashMap::new();
        h_rw.insert(format!("ldaps://{host}:{hang_p}"), format!("127.0.0.1:{hang_p}"));
        let (tx, rx) = watch::channel(false);
        let ca_clone = ca_a.clone();
        let handle = tokio::spawn(async move {
            call_direct(
                "ldap.ldap-search",
                3,
                json!({ "connectorInstanceId": "c", "baseDN": LDAP_BASE_DN }),
                json!({ "url": format!("ldaps://{host}:{hang_p}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS, "caCert": ca_clone }),
                h_rw,
                Some(rx),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = tx.send(true);
        let err = handle.await.unwrap().unwrap_err();
        assert!(err.message.contains("aborted"), "got: {}", err.message);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(eof_seen.load(Ordering::SeqCst), "server must observe EOF immediately on cancel");

        // 4. Referral trap: zero outbound connections
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_port = trap.local_addr().unwrap().port();
        let trap_hits = Arc::new(AtomicUsize::new(0));
        let th = trap_hits.clone();
        tokio::spawn(async move {
            while let Ok((_s, _)) = trap.accept().await {
                th.fetch_add(1, Ordering::SeqCst);
            }
        });
        let ref_p = spawn_tls_ldap_mock("referral_trap", srv_a.clone(), Arc::new(AtomicUsize::new(0)), None, trap_port).await;
        let mut r_rw = HashMap::new();
        r_rw.insert(format!("ldaps://{host}:{ref_p}"), format!("127.0.0.1:{ref_p}"));
        let err = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": LDAP_BASE_DN }),
            json!({ "url": format!("ldaps://{host}:{ref_p}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS, "caCert": ca_a }),
            r_rw,
            None,
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("0x0a"), "got: {}", err.message);
        assert_eq!(trap_hits.load(Ordering::SeqCst), 0, "must never follow referrals");

        // 5. Write-once retryOnFail semantics (Job 16 bullet 1)
        let h_before = Arc::new(AtomicUsize::new(0));
        let p_before = spawn_tls_ldap_mock("drop_before_write", srv_a.clone(), h_before.clone(), None, 0).await;
        let s_before = run_engine_ldap_retry(
            "ldap.ldap-add-entry",
            3,
            json!({ "dn": "cn=x,dc=example,dc=org", "attributes": { "cn": "x" } }),
            host,
            p_before,
            &ca_a,
            LDAP_PASS,
        )
        .await;
        assert_eq!(h_before.load(Ordering::SeqCst), 3, "drop before write first byte must retry 3x: {s_before}");

        let h_add = Arc::new(AtomicUsize::new(0));
        let p_add = spawn_tls_ldap_mock("drop_after_write", srv_a.clone(), h_add.clone(), None, 0).await;
        let s_add = run_engine_ldap_retry(
            "ldap.ldap-add-entry",
            3,
            json!({ "dn": "cn=x,dc=example,dc=org", "attributes": { "cn": "x" } }),
            host,
            p_add,
            &ca_a,
            LDAP_PASS,
        )
        .await;
        assert_eq!(h_add.load(Ordering::SeqCst), 1, "drop after AddRequest must try 1x");
        assert!(s_add.contains("may have happened"), "got: {s_add}");

        let h_mod = Arc::new(AtomicUsize::new(0));
        let p_mod = spawn_tls_ldap_mock("drop_after_write", srv_a.clone(), h_mod.clone(), None, 0).await;
        let s_mod = run_engine_ldap_retry(
            "ldap.ldap-modify-entry",
            3,
            json!({ "dn": "cn=x,dc=example,dc=org", "changes": [{ "operation": "add", "attribute": "mail", "values": ["a@b.c"] }] }),
            host,
            p_mod,
            &ca_a,
            LDAP_PASS,
        )
        .await;
        assert_eq!(h_mod.load(Ordering::SeqCst), 1, "drop after unsafe ModifyRequest must try 1x");
        assert!(s_mod.contains("may have happened"), "got: {s_mod}");

        let h_del = Arc::new(AtomicUsize::new(0));
        let p_del = spawn_tls_ldap_mock("drop_after_write", srv_a.clone(), h_del.clone(), None, 0).await;
        let s_del = run_engine_ldap_retry(
            "ldap.ldap-delete-entry",
            1,
            json!({ "dn": "cn=x,dc=example,dc=org" }),
            host,
            p_del,
            &ca_a,
            LDAP_PASS,
        )
        .await;
        assert_eq!(h_del.load(Ordering::SeqCst), 3, "drop after idempotent DelRequest must retry 3x: {s_del}");
        assert!(!s_del.contains("may have happened"), "idempotent delete must not be marked may have happened: {s_del}");

        let h_mod_rep = Arc::new(AtomicUsize::new(0));
        let p_mod_rep = spawn_tls_ldap_mock("drop_after_write", srv_a.clone(), h_mod_rep.clone(), None, 0).await;
        let s_mod_rep = run_engine_ldap_retry(
            "ldap.ldap-modify-entry",
            3,
            json!({ "dn": "cn=x,dc=example,dc=org", "changes": [{ "operation": "replace", "attribute": "mail", "values": ["a@b.c"] }] }),
            host,
            p_mod_rep,
            &ca_a,
            LDAP_PASS,
        )
        .await;
        assert_eq!(h_mod_rep.load(Ordering::SeqCst), 3, "drop after all-replace ModifyRequest must retry 3x: {s_mod_rep}");
        assert!(!s_mod_rep.contains("may have happened"), "all-replace modify must not be marked may have happened: {s_mod_rep}");

        // Job 23(a): Deeply nested filter rejected cleanly without stack overflow
        let deep_n = 200_000usize;
        let deep_filter = format!("{}(a=b){}", "(!".repeat(deep_n), ")".repeat(deep_n));
        let e_deep = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": "dc=x", "filter": deep_filter }),
            json!({ "url": "ldaps://127.0.0.1:1", "bindDN": "a", "bindPassword": "b" }),
            HashMap::new(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(e_deep.code, "CONNECTOR_API_ERROR", "got: {:?}", e_deep);

        // Job 23(b): Missing requested attributes filled with [] (case-insensitive)
        let seen_entry = Arc::new(std::sync::Mutex::new(Vec::<(u8, Vec<u8>)>::new()));
        let p_entry = spawn_tls_ldap_mock_seen(
            "entry",
            srv_a.clone(),
            Arc::new(AtomicUsize::new(0)),
            None,
            0,
            Some(seen_entry.clone()),
        )
        .await;
        let entry_rw = HashMap::from([(format!("ldaps://{host}:{p_entry}"), format!("127.0.0.1:{p_entry}"))]);
        let entry_creds = json!({
            "url": format!("ldaps://{host}:{p_entry}"),
            "bindDN": LDAP_BIND_DN,
            "bindPassword": LDAP_PASS,
            "caCert": ca_a,
        });
        let lim: Value = serde_json::from_str("5.0").unwrap();
        let entry_res = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": "dc=x", "attributes": "cn,mail", "sizeLimit": lim }),
            entry_creds.clone(),
            entry_rw.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(entry_res["entries"][0]["CN"], json!(["u"]));
        assert_eq!(entry_res["entries"][0]["mail"], json!([]));

        // Job 23(e): sizeLimit 5.0 requests page size 6 (sizeLimit + 1), not 201
        {
            let cap = seen_entry.lock().unwrap();
            let last_body = &cap.last().unwrap().1;
            let tail = &last_body[last_body.len().saturating_sub(6)..];
            assert!(
                tail.windows(3).any(|w| w == [0x02, 0x01, 0x06]),
                "sizeLimit 5.0 must request page size 6, tail={tail:?}"
            );
        }

        // Job 23(e): add-entry JS number formatting
        seen_entry.lock().unwrap().clear();
        let attrs_js: Value = serde_json::from_str(r#"{"a":5.0,"b":1e21,"c":true,"d":{"x":1.0},"e":[null,2.50]}"#).unwrap();
        call_direct(
            "ldap.ldap-add-entry",
            3,
            json!({ "connectorInstanceId": "c", "dn": "cn=a,dc=x", "attributes": attrs_js }),
            entry_creds,
            entry_rw,
            None,
        )
        .await
        .unwrap();
        {
            let cap = seen_entry.lock().unwrap();
            let body = String::from_utf8_lossy(&cap.last().unwrap().1);
            for needle in ["5", "1e+21", "true", "{\"x\":1}", "2.5"] {
                assert!(body.contains(needle), "encoded add-entry missing {needle:?}: {body:?}");
            }
            assert!(!body.contains("5.0"), "encoded add-entry must not contain 5.0: {body:?}");
            assert!(!body.contains("1.0"), "encoded add-entry must not contain 1.0: {body:?}");
            assert!(!body.contains("2.50"), "encoded add-entry must not contain 2.50: {body:?}");
        }

        // Job 23(c & d): busy (51) on delete retries 3x with Node message; unavailable (52) on add tries 1x with Node message
        let h_busy = Arc::new(AtomicUsize::new(0));
        let p_busy = spawn_tls_ldap_mock("busy", srv_a.clone(), h_busy.clone(), None, 0).await;
        let s_busy = run_engine_ldap_retry(
            "ldap.ldap-delete-entry",
            1,
            json!({ "dn": "cn=a,dc=x" }),
            host,
            p_busy,
            &ca_a,
            LDAP_PASS,
        )
        .await;
        assert_eq!(h_busy.load(Ordering::SeqCst), 3, "busy on delete must retry 3x: {s_busy}");
        assert!(s_busy.to_lowercase().contains("busy"), "busy message lost: {s_busy}");
        assert!(!s_busy.contains("connection lost"), "busy must not rewrite to connection lost: {s_busy}");

        let h_unavail = Arc::new(AtomicUsize::new(0));
        let p_unavail = spawn_tls_ldap_mock("unavailable", srv_a.clone(), h_unavail.clone(), None, 0).await;
        let s_unavail = run_engine_ldap_retry(
            "ldap.ldap-add-entry",
            3,
            json!({ "dn": "cn=a,dc=x", "attributes": { "cn": "a" } }),
            host,
            p_unavail,
            &ca_a,
            LDAP_PASS,
        )
        .await;
        assert_eq!(h_unavail.load(Ordering::SeqCst), 1, "unavailable on unsafe add must try 1x: {s_unavail}");
        assert!(s_unavail.to_lowercase().contains("unavailable"), "unavailable message lost: {s_unavail}");
        assert!(!s_unavail.contains("connection lost"), "unavailable must not rewrite to connection lost: {s_unavail}");

        let p_unavail_direct = spawn_tls_ldap_mock("unavailable", srv_a.clone(), Arc::new(AtomicUsize::new(0)), None, 0).await;
        let u_rw = HashMap::from([(format!("ldaps://{host}:{p_unavail_direct}"), format!("127.0.0.1:{p_unavail_direct}"))]);
        let e_unavail = call_direct(
            "ldap.ldap-add-entry",
            3,
            json!({ "connectorInstanceId": "c", "dn": "cn=a,dc=x", "attributes": { "cn": "a" } }),
            json!({ "url": format!("ldaps://{host}:{p_unavail_direct}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS, "caCert": ca_a }),
            u_rw,
            None,
        )
        .await
        .unwrap_err();
        assert!(e_unavail.repeat_unsafe, "unavailable on unsafe add must remain repeat_unsafe");
        assert!(!e_unavail.retryable, "unavailable on unsafe add must not be retryable");

        // Job 23(g): Notice of Disconnection (msg_id=0, tag=0x78)
        let h_notice = Arc::new(AtomicUsize::new(0));
        let p_notice = spawn_tls_ldap_mock("notice", srv_a.clone(), h_notice.clone(), None, 0).await;
        let s_notice = run_engine_ldap_retry(
            "ldap.ldap-search",
            3,
            json!({ "baseDN": "dc=x" }),
            host,
            p_notice,
            &ca_a,
            LDAP_PASS,
        )
        .await;
        assert_eq!(h_notice.load(Ordering::SeqCst), 3, "notice on search must retry 3x: {s_notice}");
        assert!(s_notice.contains("closed the connection"), "notice message mismatch: {s_notice}");
        assert!(s_notice.contains("CONNECTOR_NETWORK_ERROR"), "notice code mismatch: {s_notice}");

        // Clean refusals (68 / 50) mark repeat_unsafe: false
        let p_r68 = spawn_tls_ldap_mock("refuse_68", srv_a.clone(), Arc::new(AtomicUsize::new(0)), None, 0).await;
        let mut r68_rw = HashMap::new();
        r68_rw.insert(format!("ldaps://{host}:{p_r68}"), format!("127.0.0.1:{p_r68}"));
        let e68 = call_direct(
            "ldap.ldap-add-entry",
            3,
            json!({ "connectorInstanceId": "c", "dn": "cn=x,dc=example,dc=org", "attributes": { "cn": "x" } }),
            json!({ "url": format!("ldaps://{host}:{p_r68}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS, "caCert": ca_a }),
            r68_rw,
            None,
        )
        .await
        .unwrap_err();
        assert!(!e68.repeat_unsafe, "clean 68 refusal must not be repeat_unsafe");
        assert!(e68.message.contains("already exists"), "{}", e68.message);

        let p_r50 = spawn_tls_ldap_mock("refuse_50", srv_a.clone(), Arc::new(AtomicUsize::new(0)), None, 0).await;
        let mut r50_rw = HashMap::new();
        r50_rw.insert(format!("ldaps://{host}:{p_r50}"), format!("127.0.0.1:{p_r50}"));
        let e50 = call_direct(
            "ldap.ldap-modify-entry",
            3,
            json!({ "connectorInstanceId": "c", "dn": "cn=x,dc=example,dc=org", "changes": [{ "operation": "add", "attribute": "mail", "values": ["a@b.c"] }] }),
            json!({ "url": format!("ldaps://{host}:{p_r50}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS, "caCert": ca_a }),
            r50_rw,
            None,
        )
        .await
        .unwrap_err();
        assert!(!e50.repeat_unsafe, "clean 50 refusal must not be repeat_unsafe");
        assert_eq!(e50.code, "CONNECTOR_AUTH_FAILED");

        // 6. Secret redaction
        let p_sec = spawn_tls_ldap_mock("bind_echo_secret", srv_a.clone(), Arc::new(AtomicUsize::new(0)), None, 0).await;
        let mut sec_rw = HashMap::new();
        sec_rw.insert(format!("ldaps://{host}:{p_sec}"), format!("127.0.0.1:{p_sec}"));
        let e_sec = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": LDAP_BASE_DN }),
            json!({ "url": format!("ldaps://{host}:{p_sec}"), "bindDN": LDAP_BIND_DN, "bindPassword": "my_ultra_secret_pw", "caCert": ca_a }),
            sec_rw,
            None,
        )
        .await
        .unwrap_err();
        assert!(!e_sec.message.contains("my_ultra_secret_pw"), "leaked secret: {}", e_sec.message);
        assert!(!redact_ldap_secret("password=abc123", None).contains("abc123"));

        // 7. SizeLimitExceeded fallback -> hasMore: true
        let p_sl = spawn_tls_ldap_mock("size_limit_fallback", srv_a.clone(), Arc::new(AtomicUsize::new(0)), None, 0).await;
        let mut sl_rw = HashMap::new();
        sl_rw.insert(format!("ldaps://{host}:{p_sl}"), format!("127.0.0.1:{p_sl}"));
        let sl_res = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": LDAP_BASE_DN, "sizeLimit": 5 }),
            json!({ "url": format!("ldaps://{host}:{p_sl}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS, "caCert": ca_a }),
            sl_rw,
            None,
        )
        .await
        .unwrap();
        assert_eq!(sl_res["count"], 2);
        assert_eq!(sl_res["hasMore"], true);

        // 8. Invalid $base64 and null in modify-entry rejected
        assert!(call_direct(
            "ldap.ldap-modify-entry",
            3,
            json!({ "connectorInstanceId": "c", "dn": "cn=x,dc=example,dc=org", "changes": [{ "operation": "replace", "attribute": "jpegPhoto", "values": [{ "$base64": "not!base64" }] }] }),
            json!({ "url": format!("ldaps://{host}:{slow_port}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS, "caCert": ca_a }),
            rw.clone(),
            None,
        ).await.is_err());

        assert!(call_direct(
            "ldap.ldap-modify-entry",
            3,
            json!({ "connectorInstanceId": "c", "dn": "cn=x,dc=example,dc=org", "changes": [{ "operation": "replace", "attribute": "mail", "values": [null] }] }),
            json!({ "url": format!("ldaps://{host}:{slow_port}"), "bindDN": LDAP_BIND_DN, "bindPassword": LDAP_PASS, "caCert": ca_a }),
            rw,
            None,
        ).await.is_err());

        // 9. Verify repeat_safety rules match recordings
        assert_eq!(repeat_safety("ldap.ldap-search", &json!({})), RepeatSafety::ReadOnly);
        assert_eq!(repeat_safety("ldap.ldap-add-entry", &json!({})), RepeatSafety::Unsafe);
        assert_eq!(repeat_safety("ldap.ldap-delete-entry", &json!({})), RepeatSafety::Idempotent);
        assert_eq!(
            repeat_safety("ldap.ldap-modify-entry", &json!({ "changes": [{ "operation": "replace", "attribute": "mail", "values": ["a"] }] })),
            RepeatSafety::Idempotent
        );
        assert_eq!(
            repeat_safety("ldap.ldap-modify-entry", &json!({ "changes": [{ "operation": "add", "attribute": "mail", "values": ["a"] }] })),
            RepeatSafety::Unsafe
        );
    });
}

// ---------------------------------------------------------------------------
// Live OpenLDAP helpers (recording replay + 620-entry Node-vs-Rust parity)
// ---------------------------------------------------------------------------

fn ldap_exec(cmd: &str, args: &[&str], input: Option<&str>) -> String {
    use std::io::Write;
    let mut c = Command::new("docker");
    c.args(["exec", "-i", LDAP_CONTAINER, cmd]).args(args);
    if input.is_some() {
        c.stdin(std::process::Stdio::piped());
    }
    c.stdout(std::process::Stdio::piped());
    c.stderr(std::process::Stdio::piped());
    let mut child = c.spawn().expect("docker exec ldap");
    if let Some(inp) = input {
        child.stdin.as_mut().unwrap().write_all(inp.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{cmd} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn inspect_ldap_state() -> Value {
    let child = Command::new("docker")
        .args([
            "exec", "-i", LDAP_CONTAINER, "ldapsearch",
            "-x", "-H", "ldap://127.0.0.1:10389",
            "-D", LDAP_BIND_DN, "-w", LDAP_PASS,
            "-b", &format!("ou=users,{LDAP_BASE_DN}"), "-LLL", "(objectClass=*)",
        ])
        .output()
        .expect("ldapsearch");
    if !child.status.success() {
        return json!({ "entries": [] });
    }
    let out = String::from_utf8_lossy(&child.stdout);
    let mut entries = Vec::new();
    for block in out.split("\n\n") {
        let lines: Vec<&str> = block.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        if lines.is_empty() {
            continue;
        }
        let mut dn = String::new();
        let mut attrs: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("dn") {
                    dn = v.to_string();
                } else {
                    attrs.entry(k.to_string()).or_default().push(v.to_string());
                }
            }
        }
        if dn.is_empty() {
            continue;
        }
        let mut sorted_attrs = serde_json::Map::new();
        for (k, mut vs) in attrs {
            vs.sort();
            sorted_attrs.insert(k, json!(vs));
        }
        entries.push(json!({ "dn": dn, "attributes": Value::Object(sorted_attrs) }));
    }
    entries.sort_by(|a, b| a["dn"].as_str().cmp(&b["dn"].as_str()));
    json!({ "entries": entries })
}

fn seed_ldap_state(state: &Value) {
    let _ = Command::new("docker")
        .args([
            "exec", "-i", LDAP_CONTAINER, "ldapdelete",
            "-x", "-H", "ldap://127.0.0.1:10389",
            "-D", LDAP_BIND_DN, "-w", LDAP_PASS,
            "-r", &format!("ou=users,{LDAP_BASE_DN}"),
        ])
        .output();
    let mut ldif = format!(
        "dn: ou=users,{LDAP_BASE_DN}\nobjectClass: organizationalUnit\nou: users\n\n"
    );
    for e in state["entries"].as_array().into_iter().flatten() {
        let dn = e["dn"].as_str().unwrap();
        if dn == format!("ou=users,{LDAP_BASE_DN}") {
            continue;
        }
        ldif.push_str(&format!("dn: {dn}\n"));
        if let Some(attrs) = e["attributes"].as_object() {
            for (k, vs) in attrs {
                for v in vs.as_array().into_iter().flatten() {
                    ldif.push_str(&format!("{k}: {}\n", v.as_str().unwrap()));
                }
            }
        }
        ldif.push('\n');
    }
    ldap_exec(
        "ldapadd",
        &["-x", "-H", "ldap://127.0.0.1:10389", "-D", LDAP_BIND_DN, "-w", LDAP_PASS],
        Some(&ldif),
    );
}

#[test]
#[ignore = "requires live OpenLDAP container kf-ext-a2-ldap"]
fn r4_g17_ldap_live_openldap_replay_and_node_parity() {
    let port = ldap_port();
    let cert_dir = ldap_cert_dir();
    let ca_pem = std::fs::read_to_string(format!("{cert_dir}/ca.pem")).expect("read ca.pem");
    let key_pem = std::fs::read_to_string(format!("{cert_dir}/ldap.key")).expect("read ldap.key");
    let cert_pem = std::fs::read_to_string(format!("{cert_dir}/ldap.crt")).expect("read ldap.crt");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    rt.block_on(async {
        let rec_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("recordings/g17");
        let files = [
            "ldap.ldap-search.json",
            "ldap.ldap-add-entry.json",
            "ldap.ldap-modify-entry.json",
            "ldap.ldap-delete-entry.json",
        ];

        // TLS fault proxies for recorded search cases
        let closed_port = free_closed_port();
        let make_srv_cfg = || -> Arc<rustls::ServerConfig> {
            use rustls::pki_types::{CertificateDer, PrivateKeyDer};
            let cert_b64: String = cert_pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let key_b64: String = key_pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let cert_der = CertificateDer::from(B64_STD.decode(cert_b64).unwrap());
            let key_der_bytes = B64_STD.decode(key_b64).unwrap();
            let key_der = PrivateKeyDer::try_from(key_der_bytes).unwrap();
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            Arc::new(
                rustls::ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert_der], key_der)
                    .unwrap(),
            )
        };
        let srv_cfg = make_srv_cfg();
        let drop_port = spawn_tls_ldap_mock("drop_after_write", srv_cfg.clone(), Arc::new(AtomicUsize::new(0)), None, 0).await;
        let big_port = spawn_tls_ldap_mock("oversized_header", srv_cfg.clone(), Arc::new(AtomicUsize::new(0)), None, 0).await;
        let hang_port = spawn_tls_ldap_mock("hang_search", srv_cfg.clone(), Arc::new(AtomicUsize::new(0)), None, 0).await;

        let mut total_cases = 0usize;
        for file in files {
            let text = std::fs::read_to_string(rec_dir.join(file)).unwrap();
            let doc: Value = serde_json::from_str(&text).unwrap();
            let comp = doc["component"].as_str().unwrap();
            let ver = doc["version"].as_u64().unwrap();
            for case in doc["cases"].as_array().unwrap() {
                let name = case["name"].as_str().unwrap();
                seed_ldap_state(&case["stateBefore"]);
                let raw_in: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
                let inputs = apply_default_inputs(comp, &raw_in);
                let _ = validate_step_inputs_with_exempt(comp, Some(ver), &inputs, None);

                let mut creds = case["connection"]["creds"].clone();
                let mut url_str = creds["url"].as_str().unwrap().to_string();
                url_str = url_str
                    .replace("20636", &port.to_string())
                    .replace("$CLOSED_PORT", &closed_port.to_string())
                    .replace("$FAULT_PROXY_PORT", &drop_port.to_string())
                    .replace("$OVERSIZED_PROXY_PORT", &big_port.to_string())
                    .replace("$HANG_PROXY_PORT", &hang_port.to_string());
                creds["url"] = json!(url_str.clone());
                creds["caCert"] = json!(ca_pem.clone());

                let mut rw = HashMap::new();
                if let Some(rest) = url_str.strip_prefix("ldaps://") {
                    if rest.starts_with("g17-server.test:") {
                        let p: u16 = rest.split(':').nth(1).unwrap().parse().unwrap();
                        rw.insert(format!("ldaps://g17-server.test:{p}"), format!("127.0.0.1:{p}"));
                    }
                }

                let (cancel_tx, cancel_rx) = watch::channel(false);
                let cancel_opt = if name == "cancelled" {
                    let tx = cancel_tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        let _ = tx.send(true);
                    });
                    Some(cancel_rx)
                } else {
                    None
                };

                let res = call_direct(comp, ver, inputs, creds, rw, cancel_opt).await;
                let expected_status = case["outcome"]["status"].as_str().unwrap();
                if expected_status == "ok" {
                    let got = res.unwrap_or_else(|e| panic!("{comp}::{name} failed: {:?}", e));
                    let want: Value = serde_json::from_str(case["outcome"]["output"].as_str().unwrap()).unwrap();
                    assert_eq!(got, want, "{comp}::{name} output mismatch");
                } else {
                    let err = res.expect_err(&format!("{comp}::{name} expected error"));
                    let want_code = case["outcome"]["error"]["code"].as_str().unwrap_or("");
                    let want_msg = case["outcome"]["error"]["message"]
                        .as_str()
                        .unwrap()
                        .replace("$CLOSED_PORT", &closed_port.to_string());
                    assert_eq!(err.code, want_code, "{comp}::{name} error code mismatch: {:?}", err);
                    if name == "cancelled" {
                        assert!(err.message.contains("aborted"), "{comp}::{name}: {}", err.message);
                    } else if name == "connection_lost_midway" {
                        assert!(err.message.contains("Connection closed"), "{comp}::{name}: {}", err.message);
                    } else {
                        assert_eq!(err.message, want_msg, "{comp}::{name} error message mismatch");
                    }
                }

                let after = inspect_ldap_state();
                assert_eq!(after, case["stateAfter"], "{comp}::{name} stateAfter mismatch");
                total_cases += 1;
            }
        }
        assert_eq!(total_cases, 16, "expected 16 recorded LDAP cases");
        println!("LDAP_REPLAY_OK: 16/16 cases + stateAfter matched");

        // Long-way real-server test: 620 users + binary jpegPhoto + multi-valued + Unicode
        let mut ldif = format!(
            "dn: ou=users,{LDAP_BASE_DN}\nobjectClass: organizationalUnit\nou: users\n\n"
        );
        for i in 1..=620 {
            ldif.push_str(&format!(
                "dn: cn=user{i:04},ou=users,{LDAP_BASE_DN}\nobjectClass: inetOrgPerson\ncn: user{i:04}\nsn: User{i:04}\nmail: user{i:04}@example.org\n\n"
            ));
        }
        let _ = Command::new("docker")
            .args([
                "exec", "-i", LDAP_CONTAINER, "ldapdelete",
                "-x", "-H", "ldap://127.0.0.1:10389",
                "-D", LDAP_BIND_DN, "-w", LDAP_PASS,
                "-r", &format!("ou=users,{LDAP_BASE_DN}"),
            ])
            .output();
        ldap_exec(
            "ldapadd",
            &["-x", "-H", "ldap://127.0.0.1:10389", "-D", LDAP_BIND_DN, "-w", LDAP_PASS],
            Some(&ldif),
        );

        let mut rw = HashMap::new();
        rw.insert(format!("ldaps://g17-server.test:{port}"), format!("127.0.0.1:{port}"));
        let good_creds = json!({
            "url": format!("ldaps://g17-server.test:{port}"),
            "bindDN": LDAP_BIND_DN,
            "bindPassword": LDAP_PASS,
            "caCert": ca_pem,
        });

        // 1. Multi-page >500 entries (OpenLDAP default max is 500 -> exercises SizeLimitExceeded fallback OR multi-page)
        let r600 = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": format!("ou=users,{LDAP_BASE_DN}"), "filter": "(objectClass=inetOrgPerson)", "scope": "one", "attributes": "cn", "sizeLimit": 600 }),
            good_creds.clone(),
            rw.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r600["hasMore"], true, "620 entries with sizeLimit 600 must have hasMore=true");
        assert!(r600["count"].as_u64().unwrap() >= 500, "got count={}", r600["count"]);

        // 2. Binary jpegPhoto round-trip (invalid UTF-8 bytes)
        let bin_bytes: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x80, 0xFE, 0xFF];
        let bin_b64 = B64_STD.encode(&bin_bytes);
        let bin_dn = format!("cn=binuser,ou=users,{LDAP_BASE_DN}");
        call_direct(
            "ldap.ldap-add-entry",
            3,
            json!({
                "connectorInstanceId": "c",
                "dn": bin_dn,
                "attributes": {
                    "objectClass": ["inetOrgPerson"],
                    "cn": "binuser",
                    "sn": "Café",
                    "description": ["line1", null, "line2"],
                    "jpegPhoto": { "$base64": bin_b64 }
                }
            }),
            good_creds.clone(),
            rw.clone(),
            None,
        )
        .await
        .unwrap();

        let bin_search = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": format!("ou=users,{LDAP_BASE_DN}"), "filter": "(&(cn=bin*)(sn=Café))", "scope": "one", "attributes": "cn,sn,description,jpegPhoto" }),
            good_creds.clone(),
            rw.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(bin_search["count"], 1);
        assert_eq!(bin_search["entries"][0]["jpegPhoto"][0], json!({ "$base64": bin_b64 }));
        assert_eq!(bin_search["entries"][0]["sn"], json!(["Café"]));
        let mut descs: Vec<&str> = bin_search["entries"][0]["description"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        descs.sort();
        assert_eq!(descs, vec!["line1", "line2"]);

        // Compare the exact same binary entry against real Node ldapts
        let node_js = format!(
            r#"
const {{ Client }} = require(process.env.KF_NODE_RUNNER_DIST + '/../node_modules/ldapts');
const fs = require('node:fs');
(async () => {{
  const client = new Client({{
    url: 'ldaps://127.0.0.1:{port}',
    tlsOptions: {{ ca: [fs.readFileSync('{cert_dir}/ca.pem')], servername: 'g17-server.test', rejectUnauthorized: true }},
  }});
  await client.bind('{LDAP_BIND_DN}', '{LDAP_PASS}');
  const res = await client.search('ou=users,{LDAP_BASE_DN}', {{ filter: '(cn=binuser)', scope: 'one', attributes: ['cn', 'sn', 'description', 'jpegPhoto'] }});
  await client.unbind();
  const e = res.searchEntries[0];
  console.log(JSON.stringify({{
    dn: e.dn,
    sn: e.sn,
    photo_b64: Buffer.isBuffer(e.jpegPhoto) ? e.jpegPhoto.toString('base64') : Buffer.from(e.jpegPhoto).toString('base64')
  }}));
}})().catch(e => {{ console.error(e); process.exit(1); }});
"#
        );
        let node_out = Command::new("node").args(["-e", &node_js]).output().expect("node ldapts");
        assert!(node_out.status.success(), "node ldapts failed: {}", String::from_utf8_lossy(&node_out.stderr));
        let node_json: Value = serde_json::from_slice(&node_out.stdout).unwrap();
        assert_eq!(node_json["dn"], bin_dn);
        assert_eq!(node_json["sn"], "Café");
        assert_eq!(node_json["photo_b64"], bin_b64);

        // 3. Modify add / replace / delete / empty-replace, then delete entry
        call_direct(
            "ldap.ldap-modify-entry",
            3,
            json!({
                "connectorInstanceId": "c",
                "dn": bin_dn,
                "changes": [
                    { "operation": "add", "attribute": "mail", "values": ["bin@example.org"] },
                    { "operation": "replace", "attribute": "description", "values": [] }
                ]
            }),
            good_creds.clone(),
            rw.clone(),
            None,
        )
        .await
        .unwrap();

        let after_mod = call_direct(
            "ldap.ldap-search",
            3,
            json!({ "connectorInstanceId": "c", "baseDN": bin_dn, "scope": "base", "attributes": "mail,description" }),
            good_creds.clone(),
            rw.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(after_mod["entries"][0]["mail"], json!(["bin@example.org"]));
        assert_eq!(after_mod["entries"][0]["description"], json!([]));

        call_direct(
            "ldap.ldap-delete-entry",
            1,
            json!({ "connectorInstanceId": "c", "dn": bin_dn }),
            good_creds.clone(),
            rw.clone(),
            None,
        )
        .await
        .unwrap();

        // Deleting non-existent entry returns code 32 (noSuchObject)
        let e_miss = call_direct(
            "ldap.ldap-delete-entry",
            1,
            json!({ "connectorInstanceId": "c", "dn": bin_dn }),
            good_creds,
            rw,
            None,
        )
        .await
        .unwrap_err();
        assert!(e_miss.message.contains("no such object"), "{}", e_miss.message);
        println!("LDAP_LONG_WAY_NODE_PARITY_OK");
    });
}

#[test]
fn r4_g17_ldap_filter_oracle() {
    let Ok(path) = std::env::var("MGR_F") else {
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let host = "g17-ldap-filter.test";
        let (ca, srv) = make_ca_and_leaf_tls(rcgen::SanType::DnsName(host.try_into().unwrap()));
        let seen = Arc::new(std::sync::Mutex::new(Vec::<(u8, Vec<u8>)>::new()));
        let p = spawn_tls_ldap_mock_seen(
            "entry",
            srv,
            Arc::new(AtomicUsize::new(0)),
            None,
            0,
            Some(seen.clone()),
        )
        .await;
        let rw = HashMap::from([(format!("ldaps://{host}:{p}"), format!("127.0.0.1:{p}"))]);
        let cr = json!({
            "url": format!("ldaps://{host}:{p}"),
            "bindDN": LDAP_BIND_DN,
            "bindPassword": LDAP_PASS,
            "caCert": ca,
        });
        let fs: Vec<String> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut out = Vec::with_capacity(fs.len());
        for f in fs {
            seen.lock().unwrap().clear();
            let r = call_direct(
                "ldap.ldap-search",
                3,
                json!({ "connectorInstanceId": "c", "baseDN": "dc=x", "filter": f }),
                cr.clone(),
                rw.clone(),
                None,
            )
            .await;
            out.push(match r {
                Ok(_) => {
                    let cap = seen.lock().unwrap();
                    json!(cap[0].1.iter().map(|b| format!("{b:02x}")).collect::<String>())
                }
                Err(e) => json!(format!("ERR {}", e.message)),
            });
        }
        println!("\nMGRF {}", serde_json::to_string(&out).unwrap());
    });
}
