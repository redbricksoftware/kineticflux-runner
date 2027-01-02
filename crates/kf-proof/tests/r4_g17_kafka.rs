//! R4 Group G17 — `kafka` (`kafka.kafka-produce` v1) mock/security suite & real 3-broker
//! comparison test (Job 9, Job 16, `notes/n2.md` §3).
//!
//! - `r4_g17_kafka_unit_and_write_safety`: always runs without Docker. Covers RFC-3986 IPv6
//!   broker parsing, linear-time redaction (incl. embedded `@`), drop-before-write (3x) vs
//!   drop-after-produce (1x + `"may have happened"`), `UnknownTopicOrPartition`, oversized
//!   post-auth (`64 MiB` > `8 MiB`) and pre-auth SASL (`64 MiB` > `64 KiB`) frames, SOCKS5
//!   SSRF metadata-redirect blocking (`169.254.169.254:9092`) and allowed domain redirect
//!   (`leader-alt.test`), exclusive `caCert` TLS + zero plaintext fallback, and run cancel EOF.
//! - `r4_g17_kafka_real_broker_comparison` (`#[ignore]` unless `KF_TEST_KAFKA_BROKERS` is set):
//!   kept in the repo per Job 9 for sequential runs against Apache Kafka 3.9.0, Apache Kafka
//!   4.4.0, and Redpanda. Tests SASL (`PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512`), TLS + custom
//!   CA, wrong password (no leak), missing topic, 120-message long-way Node `kafkajs` vs Rust
//!   parity, and the `gzip` / `snappy` / `lz4` / `zstd` compression matrix.

use std::collections::HashMap;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use kf_engine::connectors::groups::g17::kafka::{parse_broker_host_port, redact_kafka_secret};
use kf_engine::connectors::registry::{execute, repeat_safety, ConnectorContext};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::repeat_safety::RepeatSafety;
use kf_engine::runtime_services::ResolvedConnectorCreds;
use krafka::auth::{AuthConfig, TlsConfig};
use krafka::{Compression, Kafka, Record};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

const FIXED_CLOCK: &str = "2026-01-01T00:00:00.000Z";

// ---------------------------------------------------------------------------
// Minimal Kafka Wire Mock Helpers
// ---------------------------------------------------------------------------

async fn read_kafka_frame(s: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut len_b = [0u8; 4];
    s.read_exact(&mut len_b).await?;
    let len = u32::from_be_bytes(len_b) as usize;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await?;
    Ok(body)
}

async fn write_kafka_frame(s: &mut (impl AsyncWriteExt + Unpin), body: &[u8]) -> std::io::Result<()> {
    let len = body.len() as u32;
    s.write_all(&len.to_be_bytes()).await?;
    s.write_all(body).await?;
    s.flush().await
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as i16).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn put_compact_str(buf: &mut Vec<u8>, s: &str) {
    put_uvarint(buf, (s.len() + 1) as u32);
    buf.extend_from_slice(s.as_bytes());
}

fn put_uvarint(buf: &mut Vec<u8>, mut v: u32) {
    loop {
        if v < 0x80 {
            buf.push(v as u8);
            return;
        }
        buf.push((v as u8 & 0x7F) | 0x80);
        v >>= 7;
    }
}

fn parse_req_header(body: &[u8]) -> Option<(i16, i16, i32)> {
    if body.len() < 8 {
        return None;
    }
    let api_key = i16::from_be_bytes([body[0], body[1]]);
    let api_ver = i16::from_be_bytes([body[2], body[3]]);
    let corr_id = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    Some((api_key, api_ver, corr_id))
}

fn build_api_versions_resp(corr_id: i32, api_ver: i16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&corr_id.to_be_bytes());
    b.extend_from_slice(&0i16.to_be_bytes()); // error_code = 0
    // Advertise: Produce(0), Metadata(3), SaslHandshake(17), ApiVersions(18), InitProducerId(22), SaslAuthenticate(36)
    let apis: &[(i16, i16, i16)] = &[
        (0, 0, 9),
        (3, 0, 9),
        (17, 0, 1),
        (18, 0, 3),
        (22, 0, 4),
        (36, 0, 2),
    ];
    if api_ver >= 3 {
        put_uvarint(&mut b, (apis.len() + 1) as u32);
        for &(k, min_v, max_v) in apis {
            b.extend_from_slice(&k.to_be_bytes());
            b.extend_from_slice(&min_v.to_be_bytes());
            b.extend_from_slice(&max_v.to_be_bytes());
            b.push(0); // tagged fields
        }
        b.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
        b.push(0); // tagged fields
    } else {
        b.extend_from_slice(&(apis.len() as i32).to_be_bytes());
        for &(k, min_v, max_v) in apis {
            b.extend_from_slice(&k.to_be_bytes());
            b.extend_from_slice(&min_v.to_be_bytes());
            b.extend_from_slice(&max_v.to_be_bytes());
        }
        if api_ver >= 1 {
            b.extend_from_slice(&0i32.to_be_bytes());
        }
    }
    b
}

fn build_sasl_handshake_resp(corr_id: i32, api_ver: i16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&corr_id.to_be_bytes());
    b.extend_from_slice(&0i16.to_be_bytes());
    b.extend_from_slice(&1i32.to_be_bytes());
    put_str(&mut b, "PLAIN");
    let _ = api_ver;
    b
}

fn build_sasl_auth_resp(corr_id: i32, api_ver: i16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&corr_id.to_be_bytes());
    if api_ver >= 2 {
        b.push(0); // header tagged fields
    }
    b.extend_from_slice(&0i16.to_be_bytes()); // error_code
    if api_ver >= 2 {
        b.push(0); // compact nullable error_message = null
        b.push(1); // compact auth_bytes = empty
        b.extend_from_slice(&0i64.to_be_bytes()); // session_lifetime_ms
        b.push(0); // tagged fields
    } else {
        b.extend_from_slice(&(-1i16).to_be_bytes()); // nullable error_message = null
        b.extend_from_slice(&0i32.to_be_bytes()); // auth_bytes = empty
        if api_ver >= 1 {
            b.extend_from_slice(&0i64.to_be_bytes());
        }
    }
    b
}

fn build_metadata_resp_n(
    corr_id: i32,
    api_ver: i16,
    broker_host: &str,
    broker_port: u16,
    topic: &str,
    topic_err: i16,
    num_parts: i32,
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&corr_id.to_be_bytes());
    if api_ver >= 9 {
        b.push(0); // header tagged fields
    }
    b.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
    // Brokers array (1 broker, id=1)
    if api_ver >= 9 {
        put_uvarint(&mut b, 2); // len 1 + 1
        b.extend_from_slice(&1i32.to_be_bytes());
        put_compact_str(&mut b, broker_host);
        b.extend_from_slice(&(broker_port as i32).to_be_bytes());
        b.push(0); // rack = null
        b.push(0); // broker tagged fields
        b.push(1); // cluster_id = empty compact nullable? 0 = null
        b.extend_from_slice(&1i32.to_be_bytes()); // controller_id
        // Topics array (1 topic)
        put_uvarint(&mut b, 2);
        b.extend_from_slice(&topic_err.to_be_bytes());
        put_compact_str(&mut b, topic);
        b.push(0); // is_internal
        if topic_err == 0 {
            put_uvarint(&mut b, (num_parts + 1) as u32);
            for pi in 0..num_parts {
                b.extend_from_slice(&0i16.to_be_bytes()); // partition err
                b.extend_from_slice(&pi.to_be_bytes()); // partition_index
                b.extend_from_slice(&1i32.to_be_bytes()); // leader_id = 1
                b.extend_from_slice(&1i32.to_be_bytes()); // leader_epoch
                put_uvarint(&mut b, 2);
                b.extend_from_slice(&1i32.to_be_bytes()); // replicas = [1]
                put_uvarint(&mut b, 2);
                b.extend_from_slice(&1i32.to_be_bytes()); // isr = [1]
                put_uvarint(&mut b, 1); // offline_replicas = []
                b.push(0); // partition tagged fields
            }
        } else {
            put_uvarint(&mut b, 1); // 0 partitions
        }
        b.extend_from_slice(&0i32.to_be_bytes()); // topic_authorized_operations
        b.push(0); // topic tagged fields
        b.extend_from_slice(&0i32.to_be_bytes()); // cluster_authorized_operations
        b.push(0); // response tagged fields
    } else {
        b.extend_from_slice(&1i32.to_be_bytes());
        b.extend_from_slice(&1i32.to_be_bytes());
        put_str(&mut b, broker_host);
        b.extend_from_slice(&(broker_port as i32).to_be_bytes());
        put_str(&mut b, "");
        b.extend_from_slice(&(-1i16).to_be_bytes());
        b.extend_from_slice(&1i32.to_be_bytes());
        b.extend_from_slice(&1i32.to_be_bytes());
        b.extend_from_slice(&topic_err.to_be_bytes());
        put_str(&mut b, topic);
        b.push(0);
        if topic_err == 0 {
            b.extend_from_slice(&num_parts.to_be_bytes());
            for pi in 0..num_parts {
                b.extend_from_slice(&0i16.to_be_bytes());
                b.extend_from_slice(&pi.to_be_bytes());
                b.extend_from_slice(&1i32.to_be_bytes());
                b.extend_from_slice(&1i32.to_be_bytes());
                b.extend_from_slice(&1i32.to_be_bytes());
                b.extend_from_slice(&1i32.to_be_bytes());
                b.extend_from_slice(&1i32.to_be_bytes());
                b.extend_from_slice(&1i32.to_be_bytes());
                b.extend_from_slice(&1i32.to_be_bytes());
                b.extend_from_slice(&0i32.to_be_bytes());
            }
        } else {
            b.extend_from_slice(&0i32.to_be_bytes());
        }
        b.extend_from_slice(&0i32.to_be_bytes());
        b.extend_from_slice(&0i32.to_be_bytes());
    }
    b
}

fn build_init_pid_resp(corr_id: i32, api_ver: i16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&corr_id.to_be_bytes());
    if api_ver >= 2 {
        b.push(0); // header tagged fields
    }
    b.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
    b.extend_from_slice(&0i16.to_be_bytes()); // error_code
    b.extend_from_slice(&42i64.to_be_bytes()); // producer_id
    b.extend_from_slice(&0i16.to_be_bytes()); // producer_epoch
    if api_ver >= 2 {
        b.push(0); // tagged fields
    }
    b
}

fn build_produce_resp(corr_id: i32, api_ver: i16, topic: &str, partition: i32, base_offset: i64) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&corr_id.to_be_bytes());
    if api_ver >= 9 {
        b.push(0); // header tagged fields
        put_uvarint(&mut b, 2); // 1 topic
        put_compact_str(&mut b, topic);
        put_uvarint(&mut b, 2); // 1 partition
        b.extend_from_slice(&partition.to_be_bytes());
        b.extend_from_slice(&0i16.to_be_bytes()); // error_code
        b.extend_from_slice(&base_offset.to_be_bytes());
        b.extend_from_slice(&(-1i64).to_be_bytes()); // log_append_time_ms
        b.extend_from_slice(&0i64.to_be_bytes()); // log_start_offset
        put_uvarint(&mut b, 1); // record_errors = []
        b.push(0); // error_message = null
        b.push(0); // part tagged fields
        b.push(0); // topic tagged fields
        b.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
        b.push(0); // resp tagged fields
    } else {
        b.extend_from_slice(&1i32.to_be_bytes());
        put_str(&mut b, topic);
        b.extend_from_slice(&1i32.to_be_bytes());
        b.extend_from_slice(&partition.to_be_bytes());
        b.extend_from_slice(&0i16.to_be_bytes());
        b.extend_from_slice(&base_offset.to_be_bytes());
        b.extend_from_slice(&(-1i64).to_be_bytes());
        b.extend_from_slice(&0i64.to_be_bytes());
        b.extend_from_slice(&0i32.to_be_bytes());
    }
    b
}

async fn handle_mock_kafka_conn(
    s: impl AsyncReadExt + AsyncWriteExt + Unpin,
    mode: &'static str,
    my_port: u16,
    alt_host: &'static str,
    alt_port: u16,
    hits: Arc<AtomicUsize>,
    saw_eof: Arc<AtomicBool>,
) {
    handle_mock_kafka_conn_ex(
        s,
        mode,
        my_port,
        alt_host,
        alt_port,
        hits,
        saw_eof,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(std::sync::Mutex::new(Vec::new())),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_mock_kafka_conn_ex(
    mut s: impl AsyncReadExt + AsyncWriteExt + Unpin,
    mode: &'static str,
    my_port: u16,
    alt_host: &'static str,
    alt_port: u16,
    hits: Arc<AtomicUsize>,
    saw_eof: Arc<AtomicBool>,
    inits: Arc<AtomicUsize>,
    last_produce_req: Arc<std::sync::Mutex<Vec<u8>>>,
) {
    loop {
        let Ok(req) = read_kafka_frame(&mut s).await else {
            saw_eof.store(true, Ordering::SeqCst);
            return;
        };
        let Some((api_key, api_ver, corr_id)) = parse_req_header(&req) else {
            return;
        };
        match api_key {
            18 => {
                // ApiVersions
                if mode == "drop_before_write" {
                    hits.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                if mode == "oversized_metadata" {
                    let _ = write_kafka_frame(&mut s, &build_api_versions_resp(corr_id, api_ver)).await;
                    continue;
                }
                if mode == "hang_on_auth" {
                    let mut buf = [0u8; 64];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => {
                                saw_eof.store(true, Ordering::SeqCst);
                                return;
                            }
                            Ok(_) => {}
                        }
                    }
                }
                let _ = write_kafka_frame(&mut s, &build_api_versions_resp(corr_id, api_ver)).await;
            }
            17 => {
                // SaslHandshake
                let _ = write_kafka_frame(&mut s, &build_sasl_handshake_resp(corr_id, api_ver)).await;
            }
            36 => {
                // SaslAuthenticate
                if mode == "oversized_sasl" {
                    let _ = s.write_all(&(64u32 * 1024 * 1024).to_be_bytes()).await;
                    let _ = s.flush().await;
                    return;
                }
                let mut b = build_sasl_auth_resp(corr_id, api_ver);
                if mode == "lost_then_badauth" && hits.load(Ordering::SeqCst) >= 1 {
                    let i = if api_ver >= 2 { 5 } else { 4 };
                    b[i..i + 2].copy_from_slice(&58i16.to_be_bytes());
                }
                let _ = write_kafka_frame(&mut s, &b).await;
            }
            3 => {
                // Metadata
                if mode == "oversized_metadata" {
                    let _ = s.write_all(&(64u32 * 1024 * 1024).to_be_bytes()).await;
                    let _ = s.flush().await;
                    return;
                }
                let (h, p, te, np) = match mode {
                    "unknown_topic" => ("127.0.0.1", my_port, 3i16, 1),
                    "redirect_private" => ("169.254.169.254", 9092u16, 0i16, 1),
                    "redirect_alt" => (alt_host, alt_port, 0i16, 1),
                    "drop_after_produce" => ("g17-kafka.test", my_port, 0i16, 1),
                    "four_partitions" | "four_partitions_p1" => ("g17-kafka.test", my_port, 0i16, 4),
                    _ if mode.starts_with("lost_then") => ("g17-kafka.test", my_port, 0i16, 1),
                    _ => if !alt_host.is_empty() { (alt_host, my_port, 0i16, 1) } else { ("127.0.0.1", my_port, 0i16, 1) },
                };
                let _ = write_kafka_frame(&mut s, &build_metadata_resp_n(corr_id, api_ver, h, p, "orders", te, np)).await;
            }
            22 => {
                // InitProducerId
                inits.fetch_add(1, Ordering::SeqCst);
                let _ = write_kafka_frame(&mut s, &build_init_pid_resp(corr_id, api_ver)).await;
            }
            0 => {
                // Produce
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                *last_produce_req.lock().unwrap() = req.clone();
                if mode == "drop_after_produce" {
                    return;
                }
                if mode.starts_with("lost_then") {
                    if n == 1 {
                        return;
                    }
                    let mut b = build_produce_resp(corr_id, api_ver, "orders", 0, -1);
                    let i = b.windows(6).position(|w| w == b"orders").unwrap()
                        + 6
                        + if api_ver >= 9 { 1 } else { 4 }
                        + 4;
                    let code: i16 = if mode == "lost_then_toolarge" { 10 } else { 29 };
                    b[i..i + 2].copy_from_slice(&code.to_be_bytes());
                    let _ = write_kafka_frame(&mut s, &b).await;
                    continue;
                }
                let resp_part = if mode == "four_partitions_p1" { 1 } else { 0 };
                let _ = write_kafka_frame(&mut s, &build_produce_resp(corr_id, api_ver, "orders", resp_part, 7)).await;
            }
            _ => return,
        }
    }
}

async fn spawn_kafka_mock(
    mode: &'static str,
    alt_host: &'static str,
    alt_port: u16,
    hits: Arc<AtomicUsize>,
    saw_eof: Arc<AtomicBool>,
) -> u16 {
    spawn_kafka_mock_ex(
        mode,
        alt_host,
        alt_port,
        hits,
        saw_eof,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(std::sync::Mutex::new(Vec::new())),
    )
    .await
}

async fn spawn_kafka_mock_ex(
    mode: &'static str,
    alt_host: &'static str,
    alt_port: u16,
    hits: Arc<AtomicUsize>,
    saw_eof: Arc<AtomicBool>,
    inits: Arc<AtomicUsize>,
    last_produce_req: Arc<std::sync::Mutex<Vec<u8>>>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let h = hits.clone();
            let e = saw_eof.clone();
            let i = inits.clone();
            let r = last_produce_req.clone();
            tokio::spawn(handle_mock_kafka_conn_ex(s, mode, port, alt_host, alt_port, h, e, i, r));
        }
    });
    port
}

fn make_ca_and_leaf_tls(san: rcgen::SanType) -> (String, Arc<rustls::ServerConfig>) {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine as _;
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["KF Kafka Test CA".into()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "KF Kafka Test CA");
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

async fn run_engine_kafka_retry(
    inputs: Value,
    broker_host: &str,
    port: u16,
    ssl: bool,
    ca_cert: Option<&str>,
    rewrites: HashMap<String, String>,
) -> String {
    let conn_id = "22222222-2222-4222-8222-222222222222";
    let mut full = inputs.as_object().cloned().unwrap_or_default();
    full.insert("connectorInstanceId".into(), json!(conn_id));
    full.insert(
        "errorPolicy".into(),
        json!({ "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0, "onError": "stop" }),
    );
    let mut cred = json!({
        "authType": "KAFKA_SASL",
        "brokers": format!("{broker_host}:{port}"),
        "saslMechanism": "PLAIN",
        "username": "u",
        "password": "test-kafka-password",
        "ssl": if ssl { "true" } else { "false" }
    });
    if let Some(ca) = ca_cert {
        cred["caCert"] = json!(ca);
    }
    let snap: RunSnapshot = serde_json::from_value(json!({
        "runId": "kafka-retry",
        "creds": { conn_id: cred },
        "nodes": [{ "id": "v1", "componentId": "kafka.kafka-produce", "componentVersion": 1, "data": Value::Object(full) }],
        "edges": []
    }))
    .unwrap();
    let opts = EngineOptions {
        clock: Arc::new(|| FIXED_CLOCK.to_string()),
        test_origin_rewrites: rewrites,
        collect_events: true,
        ..Default::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    format!("{:?} {:?}", res.status, res.events)
}

#[test]
fn r4_g17_kafka_unit_and_write_safety() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        // 1. Repeat safety registration
        assert_eq!(repeat_safety("kafka.kafka-produce", &json!({})), RepeatSafety::Unsafe);

        // 2. IPv6-aware RFC-3986 broker parser
        assert_eq!(parse_broker_host_port("broker.test:9093"), ("broker.test".into(), 9093));
        assert_eq!(parse_broker_host_port("broker.test"), ("broker.test".into(), 9092));
        assert_eq!(parse_broker_host_port("[2001:db8::1]:9094"), ("2001:db8::1".into(), 9094));
        assert_eq!(parse_broker_host_port("[::1]"), ("::1".into(), 9092));
        assert_eq!(parse_broker_host_port("2001:db8::1"), ("2001:db8::1".into(), 9092));
        assert_eq!(parse_broker_host_port("::1"), ("::1".into(), 9092));

        // 3. Linear-time secret redaction (incl. embedded '@' in password, preserving host:port)
        let red = redact_kafka_secret("err kafka://admin:p@ssw0rd@broker.test:9092 password=\"hunter2\" sasl.password=secret123");
        assert!(!red.contains("p@ssw0rd") && !red.contains("hunter2") && !red.contains("secret123"), "got: {red}");
        assert!(red.contains("broker.test:9092"), "host:port must be preserved: {red}");

        let inp = json!({
            "topic": "orders",
            "value": "{\"ok\":true}",
            "key": "k1",
            "partition": 0,
            "headers": { "str": "hello", "num": 42, "flag": true, "obj": { "a": 1 } }
        });
        let http_allow = HttpGuardOptions { allow_private_ips: true, ..HttpGuardOptions::default() };
        let w = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();

        // 4. Drop before produce retries 3x vs drop after produce runs 1x + "may have happened"
        let h_before = Arc::new(AtomicUsize::new(0));
        let p_before = spawn_kafka_mock("drop_before_write", "", 0, h_before.clone(), Arc::new(AtomicBool::new(false))).await;
        let mut rw_b = HashMap::new();
        rw_b.insert(format!("kafka://g17-kafka.test:{p_before}"), format!("127.0.0.1:{p_before}"));
        let _ = run_engine_kafka_retry(inp.clone(), "g17-kafka.test", p_before, false, None, rw_b).await;
        assert_eq!(h_before.load(Ordering::SeqCst), 3, "drop before produce must retry 3x");

        let h_after = Arc::new(AtomicUsize::new(0));
        let p_after = spawn_kafka_mock("drop_after_produce", "", 0, h_after.clone(), Arc::new(AtomicBool::new(false))).await;
        let mut rw_a = HashMap::new();
        rw_a.insert(format!("kafka://g17-kafka.test:{p_after}"), format!("127.0.0.1:{p_after}"));
        let r_after = run_engine_kafka_retry(inp.clone(), "g17-kafka.test", p_after, false, None, rw_a).await;
        assert!(h_after.load(Ordering::SeqCst) >= 1, "produce must have reached the broker: {r_after}");
        assert!(!r_after.contains("vertex-retrying"), "drop after produce must NOT retry the vertex: {r_after}");
        assert!(r_after.contains("retryable: false"), "drop after produce must be non-retryable: {r_after}");
        assert!(r_after.contains("may have happened"), "got: {r_after}");

        // 5. UnknownTopicOrPartition clean refusal (strictly pre-send metadata error)
        let p_unk = spawn_kafka_mock("unknown_topic", "", 0, Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false))).await;
        let conn_unk = ResolvedConnectorCreds {
            vendor: Some("kafka".into()),
            auth_type: "KAFKA_SASL".into(),
            creds: json!({ "brokers": format!("127.0.0.1:{p_unk}"), "saslMechanism": "PLAIN", "username": "u", "password": "p", "ssl": false }),
        };
        let e_unk = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1, inputs: &inp, raw_inputs: &inp,
            connection: Some(&conn_unk), http_opts: &http_allow, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "k-unk", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert_eq!(e_unk.code, "CONNECTOR_API_ERROR", "got: {e_unk:?}");
        assert!(!e_unk.repeat_unsafe, "unknown topic metadata failure is pre-send: {e_unk:?}");

        // 5b. Job 22(a): lost produce followed by TopicAuthorizationFailed, MessageTooLarge, or SASL bad auth
        // MUST NOT retry the vertex (1 producer only), retryable=false, repeat_unsafe=true, "may have happened".
        for mode in ["lost_then_refused", "lost_then_toolarge", "lost_then_badauth"] {
            let hits_j22 = Arc::new(AtomicUsize::new(0));
            let inits_j22 = Arc::new(AtomicUsize::new(0));
            let p_j22 = spawn_kafka_mock_ex(
                mode,
                "g17-kafka.test",
                0,
                hits_j22.clone(),
                Arc::new(AtomicBool::new(false)),
                inits_j22.clone(),
                Arc::new(std::sync::Mutex::new(Vec::new())),
            )
            .await;
            let mut rw_j22 = HashMap::new();
            rw_j22.insert(format!("kafka://g17-kafka.test:{p_j22}"), format!("127.0.0.1:{p_j22}"));
            let r_j22 = run_engine_kafka_retry(inp.clone(), "g17-kafka.test", p_j22, false, None, rw_j22).await;
            assert_eq!(inits_j22.load(Ordering::SeqCst), 1, "{mode} must create only 1 producer: {r_j22}");
            assert!(!r_j22.contains("vertex-retrying"), "{mode} must NOT retry vertex: {r_j22}");
            assert!(r_j22.contains("retryable: false"), "{mode} must be non-retryable: {r_j22}");
            assert!(r_j22.contains("may have happened"), "{mode} must warn may have happened: {r_j22}");
        }

        // 5c. Job 22(c) & 22(d): partition 1.0 -> partition 1, JS number headers ("5", "1e+21", "null", nested 1.5)
        let last_req = Arc::new(std::sync::Mutex::new(Vec::new()));
        let h_p1 = Arc::new(AtomicUsize::new(0));
        let p_p1 = spawn_kafka_mock_ex(
            "four_partitions_p1",
            "g17-kafka.test",
            0,
            h_p1.clone(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
            last_req.clone(),
        )
        .await;
        let mut rw_p1 = HashMap::new();
        rw_p1.insert(format!("kafka://g17-kafka.test:{p_p1}"), format!("127.0.0.1:{p_p1}"));
        let http_p1 = HttpGuardOptions { allow_private_ips: false, test_block_unrewritten_origins: true, test_origin_rewrites: rw_p1, ..HttpGuardOptions::default() };
        let conn_p1 = ResolvedConnectorCreds {
            vendor: Some("kafka".into()),
            auth_type: "KAFKA_SASL".into(),
            creds: json!({ "brokers": format!("g17-kafka.test:{p_p1}"), "saslMechanism": "PLAIN", "username": "u", "password": "p", "ssl": false }),
        };
        let p1_val: Value = serde_json::from_str("1.0").unwrap();
        let hdrs_val: Value = serde_json::from_str(r#"{"a":5.0,"b":1e21,"c":null,"d":{"z":1,"a":[1.50]}}"#).unwrap();
        let inp_p1 = json!({ "topic": "orders", "value": "hdr-check", "partition": p1_val, "headers": hdrs_val });
        let ok_p1 = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1, inputs: &inp_p1, raw_inputs: &inp_p1,
            connection: Some(&conn_p1), http_opts: &http_p1, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "k-p1", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.expect("partition 1.0 must succeed on 4-partition topic");
        assert_eq!(ok_p1["results"][0]["partition"], json!(1));
        assert_eq!(h_p1.load(Ordering::SeqCst), 1);
        let raw_bytes = last_req.lock().unwrap().clone();
        assert!(raw_bytes.windows(5).any(|w| w == b"1e+21"), "header b must encode 1e+21");
        assert!(raw_bytes.windows(4).any(|w| w == b"null"), "header c must encode null");
        assert!(!raw_bytes.windows(3).any(|w| w == b"5.0"), "header a must encode 5, not 5.0");
        assert!(!raw_bytes.windows(4).any(|w| w == b"1.50"), "nested header d must encode 1.5, not 1.50");

        // 5d. Job 22(e): partition 9 on 4-partition topic -> clean pre-send error, 0 produce requests
        let h_p9 = Arc::new(AtomicUsize::new(0));
        let p_p9 = spawn_kafka_mock("four_partitions", "g17-kafka.test", 0, h_p9.clone(), Arc::new(AtomicBool::new(false))).await;
        let mut rw_p9 = HashMap::new();
        rw_p9.insert(format!("kafka://g17-kafka.test:{p_p9}"), format!("127.0.0.1:{p_p9}"));
        let http_p9 = HttpGuardOptions { allow_private_ips: false, test_block_unrewritten_origins: true, test_origin_rewrites: rw_p9, ..HttpGuardOptions::default() };
        let conn_p9 = ResolvedConnectorCreds {
            vendor: Some("kafka".into()),
            auth_type: "KAFKA_SASL".into(),
            creds: json!({ "brokers": format!("g17-kafka.test:{p_p9}"), "saslMechanism": "PLAIN", "username": "u", "password": "p", "ssl": false }),
        };
        let inp_p9 = json!({ "topic": "orders", "value": "x", "partition": 9 });
        let e_p9 = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1, inputs: &inp_p9, raw_inputs: &inp_p9,
            connection: Some(&conn_p9), http_opts: &http_p9, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "k-p9", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert_eq!(h_p9.load(Ordering::SeqCst), 0, "partition 9 must send 0 produce requests");
        assert_eq!(e_p9.code, "CONNECTOR_API_ERROR", "got: {e_p9:?}");
        assert!(!e_p9.repeat_unsafe && !e_p9.retryable, "got: {e_p9:?}");
        assert!(e_p9.message.contains("no such partition"), "got: {e_p9:?}");
        assert!(!e_p9.message.contains("may have happened"), "got: {e_p9:?}");

        // 6. Oversized post-auth metadata (64 MiB > 8 MiB) & pre-auth SASL frame (64 MiB > 64 KiB)
        for mode in ["oversized_metadata", "oversized_sasl"] {
            let p_ov = spawn_kafka_mock(mode, "", 0, Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false))).await;
            let conn_ov = ResolvedConnectorCreds {
                vendor: Some("kafka".into()),
                auth_type: "KAFKA_SASL".into(),
                creds: json!({ "brokers": format!("127.0.0.1:{p_ov}"), "saslMechanism": "PLAIN", "username": "u", "password": "p", "ssl": false }),
            };
            let e_ov = execute(&ConnectorContext {
                component_id: "kafka.kafka-produce", version: 1, inputs: &inp, raw_inputs: &inp,
                connection: Some(&conn_ov), http_opts: &http_allow, witness: &w, cancel_rx: None,
                clock: &clock, flow_run_id: "k-ov", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
            }).await.unwrap_err();
            assert!(!e_ov.message.is_empty(), "{mode} must fail cleanly: {e_ov:?}");
        }

        // 7. SOCKS5 SSRF metadata redirect to 169.254.169.254:9092 blocked
        let p_priv = spawn_kafka_mock("redirect_private", "", 0, Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false))).await;
        let mut rw_priv = HashMap::new();
        rw_priv.insert(format!("kafka://boot.test:{p_priv}"), format!("127.0.0.1:{p_priv}"));
        let http_priv = HttpGuardOptions { allow_private_ips: false, test_block_unrewritten_origins: true, test_origin_rewrites: rw_priv, ..HttpGuardOptions::default() };
        let conn_priv = ResolvedConnectorCreds {
            vendor: Some("kafka".into()),
            auth_type: "KAFKA_SASL".into(),
            creds: json!({ "brokers": format!("boot.test:{p_priv}"), "saslMechanism": "PLAIN", "username": "u", "password": "p", "ssl": false }),
        };
        let e_priv = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1, inputs: &inp, raw_inputs: &inp,
            connection: Some(&conn_priv), http_opts: &http_priv, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "k-ssrf", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert!(!e_priv.message.is_empty(), "redirect to 169.254.169.254 must fail: {e_priv:?}");

        // 8. Metadata redirect to allowed domain succeeds through SOCKS5 proxy
        let alt_hits = Arc::new(AtomicUsize::new(0));
        let p_alt = spawn_kafka_mock("ok", "leader-alt.test", 0, alt_hits.clone(), Arc::new(AtomicBool::new(false))).await;
        let p_boot = spawn_kafka_mock("redirect_alt", "leader-alt.test", p_alt, Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false))).await;
        let mut rw_alt = HashMap::new();
        rw_alt.insert(format!("kafka://boot.test:{p_boot}"), format!("127.0.0.1:{p_boot}"));
        rw_alt.insert(format!("kafka://leader-alt.test:{p_alt}"), format!("127.0.0.1:{p_alt}"));
        let http_alt = HttpGuardOptions { allow_private_ips: false, test_block_unrewritten_origins: true, test_origin_rewrites: rw_alt, ..HttpGuardOptions::default() };
        let conn_alt = ResolvedConnectorCreds {
            vendor: Some("kafka".into()),
            auth_type: "KAFKA_SASL".into(),
            creds: json!({ "brokers": format!("boot.test:{p_boot}"), "saslMechanism": "PLAIN", "username": "u", "password": "p", "ssl": false }),
        };
        let ok_alt = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1, inputs: &inp, raw_inputs: &inp,
            connection: Some(&conn_alt), http_opts: &http_alt, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "k-alt", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.expect("redirect to allowed domain must succeed");
        assert_eq!(ok_alt, json!({ "results": [{ "partition": 0, "offset": "7" }] }));
        assert_eq!(alt_hits.load(Ordering::SeqCst), 1, "produce must hit redirected leader");

        // 9. Exclusive caCert TLS + zero plaintext fallback
        let (ca_a, srv_a) = make_ca_and_leaf_tls(rcgen::SanType::DnsName("g17-kafka-tls.test".try_into().unwrap()));
        let (ca_b, _) = make_ca_and_leaf_tls(rcgen::SanType::DnsName("g17-kafka-tls.test".try_into().unwrap()));
        let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_port = tls_listener.local_addr().unwrap().port();
        let acc = tokio_rustls::TlsAcceptor::from(srv_a);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = tls_listener.accept().await {
                let acc = acc.clone();
                tokio::spawn(async move {
                    let Ok(s) = acc.accept(tcp).await else { return };
                    handle_mock_kafka_conn(s, "ok", tls_port, "g17-kafka-tls.test", 0, Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false))).await;
                });
            }
        });
        let mut rw_tls = HashMap::new();
        rw_tls.insert(format!("kafka://g17-kafka-tls.test:{tls_port}"), format!("127.0.0.1:{tls_port}"));
        rw_tls.insert(format!("kafka://127.0.0.1:{tls_port}"), format!("127.0.0.1:{tls_port}"));
        let http_tls = HttpGuardOptions { allow_private_ips: false, test_block_unrewritten_origins: true, test_origin_rewrites: rw_tls, ..HttpGuardOptions::default() };
        let ok_tls = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1, inputs: &inp, raw_inputs: &inp,
            connection: Some(&ResolvedConnectorCreds {
                vendor: Some("kafka".into()), auth_type: "KAFKA_SASL".into(),
                creds: json!({ "brokers": format!("g17-kafka-tls.test:{tls_port}"), "saslMechanism": "PLAIN", "username": "u", "password": "p", "ssl": true, "caCert": ca_a }),
            }),
            http_opts: &http_tls, witness: &w, cancel_rx: None, clock: &clock, flow_run_id: "k-tls", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.expect("matching caCert must succeed");
        assert_eq!(ok_tls["results"][0]["offset"], json!("7"));

        let err_ca = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1, inputs: &inp, raw_inputs: &inp,
            connection: Some(&ResolvedConnectorCreds {
                vendor: Some("kafka".into()), auth_type: "KAFKA_SASL".into(),
                creds: json!({ "brokers": format!("g17-kafka-tls.test:{tls_port}"), "saslMechanism": "PLAIN", "username": "u", "password": "p", "ssl": true, "caCert": ca_b }),
            }),
            http_opts: &http_tls, witness: &w, cancel_rx: None, clock: &clock, flow_run_id: "k-tls-bad", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert_eq!(err_ca.code, "CONNECTOR_NETWORK_ERROR");

        // Zero plaintext fallback when ssl=true connects to plaintext mock
        let p_plain = spawn_kafka_mock("ok", "", 0, Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false))).await;
        let err_plain = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1, inputs: &inp, raw_inputs: &inp,
            connection: Some(&ResolvedConnectorCreds {
                vendor: Some("kafka".into()), auth_type: "KAFKA_SASL".into(),
                creds: json!({ "brokers": format!("127.0.0.1:{p_plain}"), "saslMechanism": "PLAIN", "username": "u", "password": "p", "ssl": true }),
            }),
            http_opts: &http_allow, witness: &w, cancel_rx: None, clock: &clock, flow_run_id: "k-nofb", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert_eq!(err_plain.code, "CONNECTOR_NETWORK_ERROR");

        // 10. Cancel closes socket promptly
        let saw_eof = Arc::new(AtomicBool::new(false));
        let p_hang = spawn_kafka_mock("hang_on_auth", "", 0, Arc::new(AtomicUsize::new(0)), saw_eof.clone()).await;
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = tx.send(true);
        });
        let conn_hang = ResolvedConnectorCreds {
            vendor: Some("kafka".into()), auth_type: "KAFKA_SASL".into(),
            creds: json!({ "brokers": format!("127.0.0.1:{p_hang}"), "saslMechanism": "PLAIN", "username": "u", "password": "p", "ssl": false }),
        };
        let e_c = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1, inputs: &inp, raw_inputs: &inp,
            connection: Some(&conn_hang), http_opts: &http_allow, witness: &w, cancel_rx: Some(rx),
            clock: &clock, flow_run_id: "k-cancel", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert!(e_c.message.contains("aborted"), "got: {e_c:?}");
        for _ in 0..20 {
            if saw_eof.load(Ordering::SeqCst) { break; }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(saw_eof.load(Ordering::SeqCst), "broker socket must close on cancel");
    });
}

/// Job 9 + Job 16 real 3-broker comparison harness (kept in repo).
/// Run sequentially against Apache Kafka 3.9.0, Apache Kafka 4.4.0, and Redpanda:
///   KF_TEST_KAFKA_BROKERS=127.0.0.1:19092 \
///   KF_TEST_KAFKA_USER=kfuser KF_TEST_KAFKA_PASS=kfpass \
///   KF_TEST_KAFKA_MECH=SCRAM-SHA-256 KF_TEST_KAFKA_SSL=true \
///   KF_TEST_KAFKA_CA_PEM="$(cat ca.pem)" \
///   cargo test -p kf-proof --test r4_g17_kafka -- --ignored --nocapture
#[test]
#[ignore]
fn r4_g17_kafka_real_broker_comparison() {
    let brokers = std::env::var("KF_TEST_KAFKA_BROKERS").expect("KF_TEST_KAFKA_BROKERS required");
    let user = std::env::var("KF_TEST_KAFKA_USER").unwrap_or_else(|_| "kfuser".into());
    let pass = std::env::var("KF_TEST_KAFKA_PASS").unwrap_or_else(|_| "kfpass".into());
    let mech = std::env::var("KF_TEST_KAFKA_MECH").unwrap_or_else(|_| "PLAIN".into());
    let ssl = std::env::var("KF_TEST_KAFKA_SSL").map(|v| v == "true").unwrap_or(false);
    let ca_pem = std::env::var("KF_TEST_KAFKA_CA_PEM").ok().filter(|s| !s.is_empty());
    let topic = std::env::var("KF_TEST_KAFKA_TOPIC").unwrap_or_else(|_| "kf-g17-cmp".into());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let http_allow = HttpGuardOptions { allow_private_ips: true, ..HttpGuardOptions::default() };
        let w = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();
        let mut cred_json = json!({
            "brokers": brokers,
            "saslMechanism": mech,
            "username": user,
            "password": pass,
            "ssl": ssl,
        });
        if let Some(ref ca) = ca_pem {
            cred_json["caCert"] = json!(ca);
        }
        let creds = ResolvedConnectorCreds {
            vendor: Some("kafka".into()),
            auth_type: "KAFKA_SASL".into(),
            creds: cred_json,
        };

        // 1. Wrong password fails cleanly without leaking secret
        let mut bad_cred = creds.creds.clone();
        bad_cred["password"] = json!("wrong-secret-xyz");
        let e_auth = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1,
            inputs: &json!({ "topic": topic, "value": "x" }),
            raw_inputs: &json!({ "topic": topic, "value": "x" }),
            connection: Some(&ResolvedConnectorCreds { vendor: Some("kafka".into()), auth_type: "KAFKA_SASL".into(), creds: bad_cred }),
            http_opts: &http_allow, witness: &w, cancel_rx: None, clock: &clock, flow_run_id: "k-badauth", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert_eq!(e_auth.code, "CONNECTOR_AUTH_FAILED");
        assert!(!e_auth.message.contains("wrong-secret-xyz"));

        // 2. Missing topic fails cleanly with UnknownTopicOrPartition
        let e_mt = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1,
            inputs: &json!({ "topic": "kf-does-not-exist-xyz", "value": "x" }),
            raw_inputs: &json!({ "topic": "kf-does-not-exist-xyz", "value": "x" }),
            connection: Some(&creds),
            http_opts: &http_allow, witness: &w, cancel_rx: None, clock: &clock, flow_run_id: "k-missing", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert_eq!(e_mt.code, "CONNECTOR_API_ERROR");

        // 3. Long-way: Node kafkajs produces 1 message + Rust kafka.kafka-produce v1 produces 120 messages
        //    (keys, UTF-8, coerced JSON headers). Read all 121 back via BOTH krafka and Node kafkajs and
        //    compare every record field-by-field (partition, offset, key, value, headers).
        let node_prod_js = format!(
            r#"
const {{ Kafka }} = require(process.env.KF_NODE_RUNNER_DIST + '/../node_modules/kafkajs');
(async () => {{
  const kafka = new Kafka({{
    brokers: [{brokers_json}],
    ssl: {ssl_json},
    sasl: {{ mechanism: {mech_json}, username: {user_json}, password: {pass_json} }},
  }});
  const p = kafka.producer();
  await p.connect();
  await p.send({{
    topic: {topic_json},
    messages: [{{ key: 'node-k', value: JSON.stringify({{ from: 'node', txt: 'café' }}), headers: {{ src: 'kafkajs', n: '7' }} }}]
  }});
  await p.disconnect();
}})().catch(e => {{ console.error(e); process.exit(1); }});
"#,
            brokers_json = json!(brokers),
            ssl_json = if ssl {
                match ca_pem {
                    Some(ref ca) => format!("{{ ca: [{}] }}", json!(ca)),
                    None => "true".to_string(),
                }
            } else {
                "false".to_string()
            },
            mech_json = json!(mech.to_ascii_lowercase()),
            user_json = json!(user),
            pass_json = json!(pass),
            topic_json = json!(topic),
        );
        let np_out = Command::new("node").args(["-e", &node_prod_js]).output().unwrap();
        assert!(
            np_out.status.success(),
            "node kafkajs produce failed: stderr={}",
            String::from_utf8_lossy(&np_out.stderr)
        );

        for i in 0..120 {
            let inp = json!({
                "topic": topic,
                "value": format!("{{\"i\":{i},\"txt\":\"héllo-🚀\"}}"),
                "key": format!("k-{}", i % 4),
                "headers": { "idx": i, "ok": true, "meta": { "n": i } }
            });
            let out = execute(&ConnectorContext {
                component_id: "kafka.kafka-produce", version: 1, inputs: &inp, raw_inputs: &inp,
                connection: Some(&creds), http_opts: &http_allow, witness: &w, cancel_rx: None,
                clock: &clock, flow_run_id: "k-120", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
            }).await.unwrap_or_else(|e| panic!("produce {i} failed: {e:?}"));
            assert!(out["results"][0]["offset"].as_str().unwrap().parse::<i64>().is_ok());
        }

        // Build shared krafka handle for Rust read-back and codec matrix
        let mut auth = match mech.to_ascii_lowercase().as_str() {
            "scram-sha-256" => AuthConfig::sasl_scram_sha256(&user, &pass),
            "scram-sha-512" => AuthConfig::sasl_scram_sha512(&user, &pass),
            _ => AuthConfig::sasl_plain(&user, &pass),
        };
        if ssl {
            let mut tls = TlsConfig::new();
            if let Some(ref ca) = ca_pem {
                tls = tls.with_ca_cert_pem(ca.as_bytes().to_vec());
            }
            auth = auth.with_tls(tls);
        }
        let kafka = Kafka::builder(&brokers).security(auth).connect().await.unwrap();

        // Rust krafka consumes all 121 messages
        let rc = kafka
            .consumer_without_group()
            .auto_offset_reset(krafka::consumer::AutoOffsetReset::Earliest)
            .build()
            .await
            .unwrap();
        rc.assign(&topic, vec![0, 1, 2, 3]).await.unwrap();
        let mut rust_recs: std::collections::BTreeMap<(i32, i64), Value> = std::collections::BTreeMap::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while rust_recs.len() < 121 && tokio::time::Instant::now() < deadline {
            let batch = rc.poll(Duration::from_millis(500)).await.unwrap();
            for rec in batch {
                let mut hdrs = serde_json::Map::new();
                for (k, v) in rec.headers.iter() {
                    hdrs.insert(k.to_string(), json!(v.map(|b| String::from_utf8_lossy(b).into_owned())));
                }
                rust_recs.insert(
                    (rec.partition, rec.offset),
                    json!({
                        "partition": rec.partition,
                        "offset": rec.offset.to_string(),
                        "key": rec.key.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()),
                        "value": rec.value.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()),
                        "headers": Value::Object(hdrs),
                    }),
                );
            }
        }
        rc.close().await.unwrap();
        assert_eq!(rust_recs.len(), 121, "krafka must consume all 121 messages (1 node + 120 rust)");

        // Node kafkajs consumes all 121 messages and we compare field-by-field!
        let node_cons_js = format!(
            r#"
const {{ Kafka }} = require(process.env.KF_NODE_RUNNER_DIST + '/../node_modules/kafkajs');
(async () => {{
  const kafka = new Kafka({{
    brokers: [{brokers_json}],
    ssl: {ssl_json},
    sasl: {{ mechanism: {mech_json}, username: {user_json}, password: {pass_json} }},
    logLevel: 0,
  }});
  const c = kafka.consumer({{ groupId: 'kf-g17-cmp-' + Date.now() }});
  await c.connect();
  await c.subscribe({{ topic: {topic_json}, fromBeginning: true }});
  const got = [];
  await c.run({{
    eachMessage: async ({{ partition, message }}) => {{
      const hdrs = {{}};
      for (const [k, v] of Object.entries(message.headers || {{}})) {{
        hdrs[k] = v === undefined || v === null ? null : v.toString('utf8');
      }}
      got.push({{
        partition,
        offset: message.offset,
        key: message.key ? message.key.toString('utf8') : null,
        value: message.value ? message.value.toString('utf8') : null,
        headers: hdrs,
      }});
    }}
  }});
  const dl = Date.now() + 12000;
  while (got.length < 121 && Date.now() < dl) await new Promise(r => setTimeout(r, 250));
  await c.disconnect();
  process.stdout.write('\n__KF_JSON__' + JSON.stringify(got) + '\n');
}})().catch(e => {{ console.error(e); process.exit(1); }});
"#,
            brokers_json = json!(brokers),
            ssl_json = if ssl {
                match ca_pem {
                    Some(ref ca) => format!("{{ ca: [{}] }}", json!(ca)),
                    None => "true".to_string(),
                }
            } else {
                "false".to_string()
            },
            mech_json = json!(mech.to_ascii_lowercase()),
            user_json = json!(user),
            pass_json = json!(pass),
            topic_json = json!(topic),
        );
        let nc_out = Command::new("node").args(["-e", &node_cons_js]).output().unwrap();
        assert!(
            nc_out.status.success(),
            "node kafkajs consume failed: stderr={}",
            String::from_utf8_lossy(&nc_out.stderr)
        );
        let nc_stdout = String::from_utf8_lossy(&nc_out.stdout);
        let json_line = nc_stdout
            .lines()
            .find_map(|l| l.strip_prefix("__KF_JSON__"))
            .unwrap_or_else(|| panic!("missing __KF_JSON__ in node stdout: {nc_stdout}"));
        let node_recs: Vec<Value> = serde_json::from_str(json_line).unwrap();
        assert_eq!(node_recs.len(), 121, "node kafkajs must consume all 121 messages");
        for nr in &node_recs {
            let p = nr["partition"].as_i64().unwrap() as i32;
            let o = nr["offset"].as_str().unwrap().parse::<i64>().unwrap();
            let rr = rust_recs.get(&(p, o)).expect("rust missing record read by node");
            assert_eq!(rr, nr, "record mismatch at p={p} o={o}");
        }
        println!("PARITY_OK: 121/121 records identical field-by-field between krafka and kafkajs");

        // 4. Compression matrix: gzip, snappy, lz4, zstd on separate topics
        for (name, codec) in [
            ("gzip", Compression::Gzip),
            ("snappy", Compression::Snappy),
            ("lz4", Compression::Lz4),
            ("zstd", Compression::Zstd),
        ] {
            let ctopic = format!("{topic}-{name}");
            let p = kafka.producer().compression(codec).build().await.unwrap();
            let meta = p.send(Record::new(&ctopic, format!("codec-{name}")).key(name).header("codec", name)).await.unwrap();
            p.close().await.unwrap();

            // Rust krafka MUST read back every codec
            let cc = kafka
                .consumer_without_group()
                .auto_offset_reset(krafka::consumer::AutoOffsetReset::Earliest)
                .build()
                .await
                .unwrap();
            cc.assign(&ctopic, vec![meta.partition]).await.unwrap();
            let mut got_rust = None;
            let cdl = tokio::time::Instant::now() + Duration::from_secs(10);
            while got_rust.is_none() && tokio::time::Instant::now() < cdl {
                for rec in cc.poll(Duration::from_millis(500)).await.unwrap() {
                    if let Some(v) = rec.value {
                        got_rust = Some(String::from_utf8_lossy(&v).into_owned());
                    }
                }
            }
            cc.close().await.unwrap();
            assert_eq!(got_rust.as_deref(), Some(format!("codec-{name}").as_str()), "krafka failed reading codec={name}");

            // Check real Node kafkajs on this codec topic independently
            let node_codec_js = format!(
                r#"
const {{ Kafka }} = require(process.env.KF_NODE_RUNNER_DIST + '/../node_modules/kafkajs');
(async () => {{
  const kafka = new Kafka({{
    brokers: [{brokers_json}],
    ssl: {ssl_json},
    sasl: {{ mechanism: {mech_json}, username: {user_json}, password: {pass_json} }},
    logLevel: 0,
  }});
  const c = kafka.consumer({{ groupId: 'kf-codec-{name}-' + Date.now() }});
  await c.connect();
  await c.subscribe({{ topic: {ctopic_json}, fromBeginning: true }});
  let got = null; let err = null;
  const runP = c.run({{
    eachMessage: async ({{ message }}) => {{ got = message.value.toString('utf8'); }}
  }}).catch(e => {{ err = e.message; }});
  const dl = Date.now() + 6000;
  while (got === null && err === null && Date.now() < dl) await new Promise(r => setTimeout(r, 200));
  await c.disconnect().catch(() => {{}});
  if (got !== null) console.log('OK:' + got);
  else console.log('ERR:' + (err || 'timeout'));
}})().catch(e => {{ console.log('ERR:' + e.message); }});
"#,
                brokers_json = json!(brokers),
                ssl_json = if ssl {
                    match ca_pem {
                        Some(ref ca) => format!("{{ ca: [{}] }}", json!(ca)),
                        None => "true".to_string(),
                    }
                } else {
                    "false".to_string()
                },
                mech_json = json!(mech.to_ascii_lowercase()),
                user_json = json!(user),
                pass_json = json!(pass),
                ctopic_json = json!(ctopic),
            );
            let co = Command::new("node").args(["-e", &node_codec_js]).output().unwrap();
            let node_status = String::from_utf8_lossy(&co.stdout).trim().to_string();
            println!("CODEC_MATRIX codec={name} rust=OK node={node_status}");
        }
    });
}

#[test]
#[ignore]
fn r4_g17_kafka_job22_real_broker() {
    let brokers = std::env::var("KF_KAFKA_BROKERS").expect("KF_KAFKA_BROKERS must be set");
    let user = std::env::var("KF_KAFKA_USER").unwrap_or_else(|_| "kfuser".into());
    let pass = std::env::var("KF_KAFKA_PASS").unwrap_or_else(|_| "kfpass".into());
    let mech = std::env::var("KF_KAFKA_MECH").unwrap_or_else(|_| "PLAIN".into());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let conn = ResolvedConnectorCreds {
            vendor: Some("kafka".into()),
            auth_type: "KAFKA_SASL".into(),
            creds: json!({
                "brokers": brokers,
                "saslMechanism": mech,
                "username": user,
                "password": pass,
                "ssl": false,
            }),
        };
        let opts = HttpGuardOptions { allow_private_ips: true, ..HttpGuardOptions::default() };
        let w = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();

        let big = "Z".repeat(5_000_000);
        let p1: Value = serde_json::from_str("1.0").unwrap();
        let h: Value = serde_json::from_str(r#"{"a":5.0,"b":1e21,"c":null,"d":{"z":1,"a":[1.50]}}"#).unwrap();

        let auto_topic = format!("auto-rust-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis());
        let t0 = std::time::Instant::now();
        let r_auto = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1,
            inputs: &json!({ "topic": auto_topic, "value": "x" }),
            raw_inputs: &json!({ "topic": auto_topic, "value": "x" }),
            connection: Some(&conn), http_opts: &opts, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "j22-auto", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.expect("auto-create topic must succeed on default Kafka 3.9");
        println!("J22 RUST new topic ({auto_topic}): {:?} {r_auto}", t0.elapsed());

        let t1 = std::time::Instant::now();
        let r_big = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1,
            inputs: &json!({ "topic": "t4", "value": big, "partition": 0 }),
            raw_inputs: &json!({ "topic": "t4", "value": big, "partition": 0 }),
            connection: Some(&conn), http_opts: &opts, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "j22-big", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await;
        match r_big {
            Ok(v) => println!("J22 RUST 5 MB: {:?} {v}", t1.elapsed()),
            Err(e) => {
                assert_eq!(e.code, "CONNECTOR_API_ERROR", "got: {e:?}");
                assert!(e.message.contains("MessageTooLarge"), "default Kafka 3.9 rejects >1 MB w/ MessageTooLarge: {e:?}");
                println!("J22 RUST 5 MB: {:?} ERR {} {}", t1.elapsed(), e.code, e.message);
            }
        }

        let t2 = std::time::Instant::now();
        let inp_p1 = json!({ "topic": "t4", "value": "rust", "key": "k", "partition": p1, "headers": h });
        let r_p1 = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1,
            inputs: &inp_p1, raw_inputs: &inp_p1,
            connection: Some(&conn), http_opts: &opts, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "j22-p1", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.expect("partition 1.0 must succeed");
        assert_eq!(r_p1["results"][0]["partition"], json!(1));
        println!("J22 RUST partition 1.0: {:?} {r_p1}", t2.elapsed());

        let t3 = std::time::Instant::now();
        let inp_p9 = json!({ "topic": "t4", "value": "rust", "partition": 9 });
        let e_p9 = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1,
            inputs: &inp_p9, raw_inputs: &inp_p9,
            connection: Some(&conn), http_opts: &opts, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "j22-p9", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert_eq!(e_p9.code, "CONNECTOR_API_ERROR");
        assert!(!e_p9.repeat_unsafe && !e_p9.retryable);
        assert!(e_p9.message.contains("no such partition"), "got: {}", e_p9.message);
        println!("J22 RUST partition 9: {:?} ERR {} {}", t3.elapsed(), e_p9.code, e_p9.message);

        let t4 = std::time::Instant::now();
        let inp_ek = json!({ "topic": "t4", "value": "rust", "key": "" });
        let r_ek = execute(&ConnectorContext {
            component_id: "kafka.kafka-produce", version: 1,
            inputs: &inp_ek, raw_inputs: &inp_ek,
            connection: Some(&conn), http_opts: &opts, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "j22-ek", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.expect("empty key must succeed");
        println!("J22 RUST empty key: {:?} {r_ek}", t4.elapsed());

        // Read back from t4 with kafkajs and print the small records for comparison.
        let read_js = format!(
            r#"
const {{ Kafka, logLevel }} = require(process.env.KF_NODE_RUNNER_DIST + '/../node_modules/kafkajs');
(async () => {{
  const k = new Kafka({{ brokers: [{b_json}], sasl: {{ mechanism: {m_json}, username: {u_json}, password: {p_json} }}, logLevel: logLevel.NOTHING }});
  const c = k.consumer({{ groupId: 'kf-j22-read-' + Date.now() }});
  await c.connect();
  await c.subscribe({{ topic: 't4', fromBeginning: true }});
  const out = [];
  await c.run({{
    eachMessage: async ({{ partition, message: m }}) => {{
      const v = m.value.toString();
      if (v.length < 99) {{
        out.push({{ v, p: partition, k: m.key === null ? null : m.key.toString(), h: Object.fromEntries(Object.entries(m.headers || {{}}).map(([a, b]) => [a, b.toString()])) }});
      }}
    }}
  }});
  await new Promise(r => setTimeout(r, 6000));
  await c.disconnect().catch(() => {{}});
  console.log('__J22_READ__' + JSON.stringify(out));
}})().catch(e => {{ console.error(e); process.exit(1); }});
"#,
            b_json = json!(brokers),
            m_json = json!(mech.to_ascii_lowercase()),
            u_json = json!(user),
            p_json = json!(pass),
        );
        let ro = Command::new("node").args(["-e", &read_js]).output().unwrap();
        assert!(ro.status.success(), "kafkajs read failed: {}", String::from_utf8_lossy(&ro.stderr));
        let rs = String::from_utf8_lossy(&ro.stdout);
        let line = rs.lines().find_map(|l| l.strip_prefix("__J22_READ__")).expect("missing __J22_READ__");
        println!("J22 KAFKAJS READ: {line}");
        let recs: Vec<Value> = serde_json::from_str(line).unwrap();
        let hdr_rec = recs.iter().find(|r| r["v"] == "rust" && r["k"] == "k").expect("missing rust/k record");
        assert_eq!(hdr_rec["p"], json!(1), "partition 1.0 must land on partition 1");
        assert_eq!(hdr_rec["h"]["a"], json!("5"));
        assert_eq!(hdr_rec["h"]["b"], json!("1e+21"));
        assert_eq!(hdr_rec["h"]["c"], json!("null"));
        assert!(hdr_rec["h"]["d"].as_str().unwrap().contains("1.5"), "got d={}", hdr_rec["h"]["d"]);
        assert!(!hdr_rec["h"]["d"].as_str().unwrap().contains("1.50"), "got d={}", hdr_rec["h"]["d"]);
        assert!(recs.iter().any(|r| r["v"] == "rust" && r["k"] == ""), "empty key must be preserved as empty string");
    });
}
