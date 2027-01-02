use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use kf_engine::engine::RunEvent;
use kf_engine::http_guard::{guarded_fetch, EffectWitness, HttpGuardOptions};
use kf_worker::config::WorkerConfig;
use kf_worker::fallback::HttpRunTerminalNotifier;
use kf_worker::handler::{handle_claimed_run, HandlerDeps};
use kf_worker::lifecycle::RunningAttempts;
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::redis_runtime::{CancelSubscriber, RedisHandle, RedisRunEventEmitter};
use kf_worker::run_source::{
    ClaimedRun, FinishRunResult, FlowRunRecord, InMemoryRunSource, RunSource, RunSourceError,
    SecretRefRecord, TerminalOutcome,
};
use kf_worker::runtime::WorkerRuntime;
use kf_worker::svc_client::SvcInternalClient;
use redis::Value as RedisVal;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

fn redis_url() -> String {
    std::env::var("KF_TEST_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "redis://127.0.0.1:16385".to_string())
}

fn term_dir() -> PathBuf {
    std::env::var("TERMINAL_FALLBACK_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/kf-a2-j31p3-term"))
}

fn art_dir() -> PathBuf {
    std::env::var("ARTIFACT_FALLBACK_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/kf-a2-j31p3-art"))
}

fn base_config(r_url: &str, t_dir: &std::path::Path) -> WorkerConfig {
    let map = HashMap::from([
        (
            "INTERNAL_SERVICE_TOKEN".to_string(),
            "test-internal-token-32-chars-min!".to_string(),
        ),
        (
            "SVC_INTERNAL_URL".to_string(),
            "http://127.0.0.1:19999".to_string(),
        ),
        ("REDIS_URL".to_string(), r_url.to_string()),
        ("TERMINAL_FALLBACK_DIR".to_string(), t_dir.display().to_string()),
        (
            "ARTIFACT_FALLBACK_DIR".to_string(),
            art_dir().display().to_string(),
        ),
    ]);
    let mut cfg = WorkerConfig::from_lookup(|k| map.get(k).cloned()).expect("base config");
    cfg.allow_insecure_http = true;
    cfg.allow_private_ips = true;
    cfg.heartbeat_interval_s = 1;
    cfg.abort_grace_ms = 250;
    cfg
}

fn step_event(run_id: &str, event_type: &str, vid: &str) -> RunEvent {
    RunEvent {
        event_type: event_type.to_string(),
        run_id: run_id.to_string(),
        vertex_id: Some(vid.to_string()),
        ts: "2027-01-01T00:00:00.000Z".to_string(),
        status: None,
        reason: None,
        reused_from_run_id: None,
        error: None,
        loop_vertex_id: None,
        iteration_index: None,
        iteration_total: None,
        loop_iteration_path: None,
        attempt: None,
        max_tries: None,
        output_summary: None,
        usage: None,
        dropped_usage: None,
        category: "lifecycle",
    }
}

fn run_finished_event(run_id: &str) -> RunEvent {
    RunEvent {
        event_type: "run-finished".to_string(),
        run_id: run_id.to_string(),
        vertex_id: None,
        ts: "2027-01-01T00:00:00.000Z".to_string(),
        status: Some("SUCCEEDED".to_string()),
        reason: None,
        reused_from_run_id: None,
        error: None,
        loop_vertex_id: None,
        iteration_index: None,
        iteration_total: None,
        loop_iteration_path: None,
        attempt: None,
        max_tries: None,
        output_summary: None,
        usage: None,
        dropped_usage: None,
        category: "terminal",
    }
}

async fn read_xrange_entries(url: &str, stream_key: &str) -> Vec<(Option<String>, String)> {
    let client = redis::Client::open(url).expect("redis client");
    let mut conn = client
        .get_multiplexed_async_connection()
        .await
        .expect("redis conn");
    let raw: RedisVal = redis::cmd("XRANGE")
        .arg(stream_key)
        .arg("-")
        .arg("+")
        .query_async(&mut conn)
        .await
        .expect("XRANGE");
    let mut out = Vec::new();
    if let RedisVal::Array(entries) = raw {
        for entry in entries {
            if let RedisVal::Array(pair) = entry {
                if pair.len() == 2 {
                    if let RedisVal::Array(fields) = &pair[1] {
                        let mut id_val = None;
                        let mut ev_val = String::new();
                        let mut i = 0;
                        while i + 1 < fields.len() {
                            if let (RedisVal::BulkString(k), RedisVal::BulkString(v)) =
                                (&fields[i], &fields[i + 1])
                            {
                                let ks = String::from_utf8_lossy(k);
                                let vs = String::from_utf8_lossy(v).into_owned();
                                if ks == "id" {
                                    id_val = Some(vs);
                                } else if ks == "event" {
                                    ev_val = vs;
                                }
                            }
                            i += 2;
                        }
                        out.push((id_val, ev_val));
                    }
                }
            }
        }
    }
    out
}

#[tokio::test]
async fn redis_emitter_reconnects_and_resends_id_events_after_client_kill() {
    let url = redis_url();
    let stream_key = format!("kf:j31p7:events:{}", Uuid::new_v4());
    let handle = RedisHandle::new(&url, 1500);
    let log = WorkerLogger::with_sink("j31p7:1".into(), Arc::new(MemoryLogSink::new()));
    let emitter = RedisRunEventEmitter::start(handle, stream_key.clone(), 1000, log.clone());
    let run_id = Uuid::new_v4().to_string();

    // Warm up multiplexed connection.
    emitter
        .emit_sync(&step_event(&run_id, "vertex-started", "v0"), &log)
        .await
        .expect("warmup emit_sync");

    // Forcefully kill the emitter's TCP connection from a separate control connection.
    let ctrl_client = redis::Client::open(url.as_str()).expect("ctrl redis client");
    let mut ctrl = ctrl_client
        .get_multiplexed_async_connection()
        .await
        .expect("ctrl redis conn");
    let killed: i64 = redis::cmd("CLIENT")
        .arg("KILL")
        .arg("TYPE")
        .arg("normal")
        .arg("SKIPME")
        .arg("yes")
        .query_async(&mut ctrl)
        .await
        .expect("CLIENT KILL");
    assert!(killed >= 1, "expected to kill at least 1 emitter connection");

    // Emit shown-only log + ID'd step/run events right after kill; ID'd events must reconnect and land!
    emitter.emit_raw_json(&json!({ "type": "log", "text": "transient" }), &log);
    emitter.emit(&step_event(&run_id, "vertex-built", "v1"), &log);
    emitter
        .emit_sync(&run_finished_event(&run_id), &log)
        .await
        .expect("run-finished must succeed after reconnect & resend");

    let entries = read_xrange_entries(&url, &stream_key).await;
    let id_types: Vec<String> = entries
        .iter()
        .filter(|(id, _)| id.is_some())
        .filter_map(|(_, raw)| serde_json::from_str::<Value>(raw).ok())
        .filter_map(|v| v.get("type").and_then(Value::as_str).map(String::from))
        .collect();
    assert!(
        id_types.contains(&"vertex-started".to_string())
            && id_types.contains(&"vertex-built".to_string())
            && id_types.contains(&"run-finished".to_string()),
        "missing ID'd events after CLIENT KILL: {id_types:?}"
    );
    let _: () = redis::cmd("DEL").arg(&stream_key).query_async(&mut ctrl).await.unwrap();
}

#[tokio::test]
async fn handler_sets_run_finished_sent_false_when_redis_down() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let svc_port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let captured_c = Arc::clone(&captured);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap = Arc::clone(&captured_c);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                if let Some(idx) = raw.find("\r\n\r\n") {
                    if let Ok(v) = serde_json::from_str::<Value>(&raw[idx + 4..]) {
                        cap.lock().unwrap().push(v);
                    }
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            });
        }
    });

    // Dead Redis port (refuses connection immediately).
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let dead_redis_url = format!("redis://127.0.0.1:{dead_port}");

    let fb_dir = std::env::temp_dir().join(format!("kf-a2-j31p7-fb-{}", Uuid::new_v4()));
    tokio::fs::create_dir_all(&fb_dir).await.unwrap();

    let run = FlowRunRecord {
        flow_run_id: Uuid::new_v4().to_string(),
        organization_id: Uuid::new_v4().to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("rfs-false".into()),
        status: "QUEUED".into(),
        attempt: 1,
        max_retries: 0,
        auto_retry: false,
        inputs: json!({}),
        flow_snapshot: json!({
            "nodes": [{ "id": "t", "componentId": "generic.webhook_trigger", "componentVersion": 1, "data": {} }],
            "edges": []
        }),
        timeout_seconds: Some(15),
        actor_user_id: None,
        session_id: None,
        principal_id: None,
        kind: None,
        target_vertex_id: None,
        seed_outputs: None,
        parent_flow_run_id: None,
        enqueue_nonce: Uuid::new_v4().to_string(),
        execution_target_agent_id: None,
        organization_is_active: Some(true),
        prepared_steps: None,
        prepared_graph: None,
        cancel_requested_at: None,
    };

    let run_one = |r_url: String, r: FlowRunRecord, dir: PathBuf| async move {
        let src = Arc::new(InMemoryRunSource::new());
        src.enqueue(r, "USER");
        let claimed = src.claim("j31p7:1", "USER", "default", &[]).await.unwrap().unwrap();
        let (_tx, rx) = watch::channel(None);
        let log = WorkerLogger::with_sink("j31p7:1".into(), Arc::new(MemoryLogSink::new()));
        let handle = RedisHandle::new(&r_url, 250);
        let emitter = RedisRunEventEmitter::start(handle.clone(), format!("kf:j31p7:rfs:{}", Uuid::new_v4()), 1000, log.clone());
        let cancel_sub = CancelSubscriber::start(handle, "kf:j31p7:cancel:".into(), log.clone());
        let svc = SvcInternalClient::new(
            &format!("http://127.0.0.1:{svc_port}"),
            "test-internal-token-32-chars-min!",
        )
        .unwrap()
        .with_retry_delays_ms(vec![0]);
        let deps = HandlerDeps {
            config: base_config(&r_url, &dir),
            worker_id: "j31p7:1".into(),
            log: log.clone(),
            metrics: WorkerMetrics::new(2),
            run_source: src,
            svc_client: None,
            connector_resolver: None,
            terminal_notifier: Some(HttpRunTerminalNotifier::new(svc, dir, log)),
            event_emitter: Some(emitter),
            cancel_subscriber: cancel_sub,
            running_attempts: RunningAttempts::new(),
            cut_off_rx: rx,
            artifact_store: None,
            tier_model_resolver: None,
            circuit_breaker: None,
            conversation_store: None,
            rate_limiter: None,
            manifest_secret_inputs: None,
            heartbeat_max_silence_ms: None,
            wake_redis: None,
        };
        let st = handle_claimed_run(&deps, claimed).await;
        assert_eq!(st, "SUCCEEDED");
    };

    // 1. Dead Redis -> runFinishedSent MUST be false.
    run_one(dead_redis_url, run.clone(), fb_dir.clone()).await;
    {
        let caps = captured.lock().unwrap();
        assert_eq!(caps.len(), 1);
        assert_eq!(
            caps[0]["runFinishedSent"], false,
            "runFinishedSent must be false when Redis XADD fails: {:?}",
            caps[0]
        );
    }

    // 2. Real Redis -> runFinishedSent MUST be true.
    let mut run2 = run;
    run2.flow_run_id = Uuid::new_v4().to_string();
    run2.enqueue_nonce = Uuid::new_v4().to_string();
    run_one(redis_url(), run2, fb_dir.clone()).await;
    {
        let caps = captured.lock().unwrap();
        assert_eq!(caps.len(), 2);
        assert_eq!(
            caps[1]["runFinishedSent"], true,
            "runFinishedSent must be true when Redis XADD succeeds: {:?}",
            caps[1]
        );
    }

    let _ = tokio::fs::remove_dir_all(&fb_dir).await;
}

#[tokio::test]
async fn bounded_event_queue_drops_texts_and_logs_first_never_step_or_run() {
    let real_url = redis_url();
    let real_port: u16 = url::Url::parse(&real_url)
        .unwrap()
        .port()
        .unwrap_or(6379);

    // Pause-able TCP proxy in front of real Redis: blocks the first batch in transit while we
    // flood the queue past max_queued=8, then releases forwarding to real Redis.
    let paused = Arc::new(AtomicBool::new(true));
    let paused_c = Arc::clone(&paused);
    let release = Arc::new(Notify::new());
    let release_c = Arc::clone(&release);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let first_hit = Arc::new(Notify::new());
    let first_hit_c = Arc::clone(&first_hit);
    tokio::spawn(async move {
        while let Ok((mut client_sock, _)) = proxy_listener.accept().await {
            let p = Arc::clone(&paused_c);
            let rel = Arc::clone(&release_c);
            let fh = Arc::clone(&first_hit_c);
            tokio::spawn(async move {
                let mut upstream = TcpStream::connect(("127.0.0.1", real_port)).await.unwrap();
                let (mut cr, mut cw) = client_sock.split();
                let (mut ur, mut uw) = upstream.split();
                let c2u = async {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = cr.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        if p.load(Ordering::SeqCst) {
                            fh.notify_one();
                            rel.notified().await;
                        }
                        if uw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                };
                let u2c = tokio::io::copy(&mut ur, &mut cw);
                tokio::select! {
                    _ = c2u => {}
                    _ = u2c => {}
                }
            });
        }
    });

    let stream_key = format!("kf:j31p8:events:{}", Uuid::new_v4());
    let handle = RedisHandle::new(format!("redis://127.0.0.1:{proxy_port}"), 2500);
    let log = WorkerLogger::with_sink("j31p8:1".into(), Arc::new(MemoryLogSink::new()));
    let emitter = RedisRunEventEmitter::start_with_queue_limit(handle, stream_key.clone(), 1000, 8, log.clone());
    let run_id = Uuid::new_v4().to_string();

    // Send 1 event to occupy the consumer inside the paused proxy.
    emitter.emit_raw_json(&json!({ "type": "log", "text": "blocker" }), &log);
    tokio::time::timeout(Duration::from_secs(2), first_hit.notified()).await.unwrap();

    // Flood 30 shown-only logs/content interleaved with 5 critical step/run events.
    for i in 0..30 {
        if i % 2 == 0 {
            emitter.emit_raw_json(&json!({ "type": "log", "text": format!("log-{i}") }), &log);
        } else {
            emitter.emit_raw_json(
                &json!({ "type": "vertex-content-block", "category": "content", "text": format!("c-{i}") }),
                &log,
            );
        }
        if i < 4 {
            emitter.emit(&step_event(&run_id, "vertex-built", &format!("v{i}")), &log);
        }
    }
    assert!(
        emitter.dropped_shown_only() >= 20,
        "expected >= 20 shown-only events dropped, got {}",
        emitter.dropped_shown_only()
    );
    assert!(
        emitter.queued_len() <= 8,
        "queue must stay bounded at <= 8, got {}",
        emitter.queued_len()
    );

    // Unpause proxy and flush with run-finished.
    paused.store(false, Ordering::SeqCst);
    release.notify_waiters();
    emitter
        .emit_sync(&run_finished_event(&run_id), &log)
        .await
        .expect("run-finished must commit once Redis unfreezes");

    let entries = read_xrange_entries(&real_url, &stream_key).await;
    let id_vids: Vec<String> = entries
        .iter()
        .filter(|(id, _)| id.is_some())
        .filter_map(|(_, raw)| serde_json::from_str::<Value>(raw).ok())
        .map(|v| {
            format!(
                "{}:{}",
                v.get("type").and_then(Value::as_str).unwrap_or(""),
                v.get("vertexId").and_then(Value::as_str).unwrap_or("")
            )
        })
        .collect();
    assert_eq!(
        id_vids,
        vec![
            "vertex-built:v0",
            "vertex-built:v1",
            "vertex-built:v2",
            "vertex-built:v3",
            "run-finished:",
        ],
        "ALL 5 step/run events must survive queue backpressure"
    );

    let ctrl_client = redis::Client::open(real_url.as_str()).unwrap();
    let mut ctrl = ctrl_client.get_multiplexed_async_connection().await.unwrap();
    let _: () = redis::cmd("DEL").arg(&stream_key).query_async(&mut ctrl).await.unwrap();
}

#[test]
fn node_extra_ca_certs_unreadable_or_invalid_fails_startup() {
    let missing = format!("/tmp/kf-a2-missing-ca-{}.pem", Uuid::new_v4());
    let map_missing = HashMap::from([
        ("INTERNAL_SERVICE_TOKEN".to_string(), "t".to_string()),
        ("NODE_EXTRA_CA_CERTS".to_string(), missing.clone()),
    ]);
    assert!(WorkerConfig::from_lookup(|k| map_missing.get(k).cloned()).is_err());

    let bad_path = std::env::temp_dir().join(format!("kf-a2-bad-ca-{}.pem", Uuid::new_v4()));
    std::fs::write(&bad_path, b"not a valid pem").unwrap();
    let map_bad = HashMap::from([
        ("INTERNAL_SERVICE_TOKEN".to_string(), "t".to_string()),
        ("NODE_EXTRA_CA_CERTS".to_string(), bad_path.display().to_string()),
    ]);
    let res = WorkerConfig::from_lookup(|k| map_bad.get(k).cloned());
    let _ = std::fs::remove_file(&bad_path);
    assert!(res.is_err());

    // Real binary exits non-zero with unreadable NODE_EXTRA_CA_CERTS.
    let bin = env!("CARGO_BIN_EXE_kf-worker");
    let out = Command::new(bin)
        .env("DATABASE_URL", "postgres://u:p@127.0.0.1:1/db")
        .env("REDIS_URL", "redis://127.0.0.1:1")
        .env("SVC_INTERNAL_URL", "http://127.0.0.1:1")
        .env("SVC_INTERNAL_TOKEN", "test-internal-token-32-chars-min!")
        .env("NODE_EXTRA_CA_CERTS", &missing)
        .env("TERMINAL_FALLBACK_DIR", term_dir())
        .env("ARTIFACT_FALLBACK_DIR", art_dir())
        .output()
        .expect("spawn kf-worker");
    assert!(!out.status.success(), "must refuse unreadable NODE_EXTRA_CA_CERTS");
}

fn generate_test_ca_and_leaf(dir: &std::path::Path) -> (Vec<u8>, Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let run = |args: &[&str]| {
        let st = Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("run openssl");
        assert!(st.success(), "openssl {args:?} failed");
    };
    // Dummy unrelated CA first in bundle to prove multi-cert PEM loading works.
    run(&["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "d.key", "-out", "d.pem", "-days", "2", "-subj", "/CN=dummy-ca"]);
    run(&["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=test-ca"]);
    std::fs::write(dir.join("ext.cnf"), "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();
    run(&["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=localhost"]);
    run(&["x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.crt", "-days", "2", "-extfile", "ext.cnf"]);

    let mut bundle = std::fs::read(dir.join("d.pem")).unwrap();
    bundle.push(b'\n');
    bundle.extend_from_slice(&std::fs::read(dir.join("ca.pem")).unwrap());
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join("srv.crt"))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(dir.join("srv.key")).unwrap();
    (bundle, certs, key)
}

#[tokio::test]
async fn node_extra_ca_certs_trusted_by_svc_steps_s3_and_rediss() {
    let dir = std::env::temp_dir().join(format!("kf-a2-j31p9-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let (bundle, certs, key) = generate_test_ca_and_leaf(&dir);
    let bundle_path = dir.join("bundle.pem");
    std::fs::write(&bundle_path, &bundle).unwrap();

    let map = HashMap::from([
        ("INTERNAL_SERVICE_TOKEN".to_string(), "test-internal-token-32-chars-min!".to_string()),
        ("REDIS_URL".to_string(), redis_url()),
        ("NODE_EXTRA_CA_CERTS".to_string(), bundle_path.display().to_string()),
    ]);
    let cfg = WorkerConfig::from_lookup(|k| map.get(k).cloned()).expect("load config with bundle");
    let extra_ca = cfg.extra_ca_cert_der.clone().expect("extra_ca_cert_der populated");

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let srv_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

    // 1. HTTPS loopback server signed by private CA (tests svc + steps/S3 http_guard).
    let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_port = https_listener.local_addr().unwrap().port();
    let acc_h = acceptor.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = https_listener.accept().await {
            let a = acc_h.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = a.accept(tcp).await {
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 16\r\nconnection: close\r\n\r\n{\"artifacts\":[]}")
                        .await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    let https_url = format!("https://localhost:{https_port}");
    // svc: control without CA fails; with NODE_EXTRA_CA_CERTS succeeds.
    let svc_no_ca = SvcInternalClient::new(&https_url, "test-internal-token-32-chars-min!")
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    assert!(
        svc_no_ca
            .post_artifacts(&Uuid::new_v4().to_string(), &[])
            .await
            .is_err(),
        "svc without extra CA must reject self-signed cert"
    );
    let svc_with_ca = SvcInternalClient::new_with_extra_ca(
        &https_url,
        "test-internal-token-32-chars-min!",
        Some(&extra_ca),
    )
    .unwrap()
    .with_retry_delays_ms(vec![0]);
    let svc_res = svc_with_ca
        .post_artifacts(&Uuid::new_v4().to_string(), &[])
        .await;
    assert!(
        svc_res.is_ok(),
        "svc with NODE_EXTRA_CA_CERTS bundle must trust private CA: {:?}",
        svc_res
    );

    // steps & S3 (http_guard): control without CA fails; with bundle succeeds.
    let witness = EffectWitness::default();
    let opts_no_ca = HttpGuardOptions {
        allow_private_ips: true,
        ..Default::default()
    };
    assert!(
        guarded_fetch(&https_url, "GET", HashMap::new(), None, &opts_no_ca, &witness)
            .await
            .is_err()
    );
    let opts_with_ca = HttpGuardOptions {
        allow_private_ips: true,
        extra_ca_cert_der: Some(extra_ca.clone()),
        ..Default::default()
    };
    let resp = guarded_fetch(&https_url, "GET", HashMap::new(), None, &opts_with_ca, &witness)
        .await
        .expect("http_guard with NODE_EXTRA_CA_CERTS bundle must trust private CA");
    assert_eq!(resp.status, 200);

    // 2. rediss:// TLS proxy in front of real kf-ext-a2-redis signed by private CA.
    let real_port: u16 = url::Url::parse(&redis_url()).unwrap().port().unwrap_or(6379);
    let rediss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rediss_port = rediss_listener.local_addr().unwrap().port();
    let acc_r = acceptor;
    tokio::spawn(async move {
        while let Ok((tcp, _)) = rediss_listener.accept().await {
            let a = acc_r.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = a.accept(tcp).await {
                    if let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", real_port)).await {
                        let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
                    }
                }
            });
        }
    });
    let rediss_url = format!("rediss://localhost:{rediss_port}");
    let r_no_ca = RedisHandle::new(&rediss_url, 1500);
    assert!(r_no_ca.ping().await.is_err(), "rediss without extra CA must reject private CA");
    let r_with_ca = RedisHandle::new(&rediss_url, 1500).with_extra_ca(Some(extra_ca));
    r_with_ca
        .ping()
        .await
        .expect("rediss with NODE_EXTRA_CA_CERTS bundle must connect and PING");

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[test]
fn worker_binary_refuses_to_start_without_database_url() {
    let bin = env!("CARGO_BIN_EXE_kf-worker");
    for extra_args in [&[][..], &["--check-config"][..]] {
        let out = Command::new(bin)
            .args(extra_args)
            .env_remove("DATABASE_URL")
            .env("REDIS_URL", "redis://127.0.0.1:1")
            .env("SVC_INTERNAL_URL", "http://127.0.0.1:1")
            .env("SVC_INTERNAL_TOKEN", "test-internal-token-32-chars-min!")
            .env("TERMINAL_FALLBACK_DIR", term_dir())
            .env("ARTIFACT_FALLBACK_DIR", art_dir())
            .output()
            .expect("spawn kf-worker");
        assert!(
            !out.status.success(),
            "kf-worker {:?} must exit non-zero without DATABASE_URL",
            extra_args
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains("worker_database_url_missing"),
            "expected worker_database_url_missing in output: {combined}"
        );
        assert!(!combined.contains("worker_started"), "must never report ready: {combined}");
    }
}

struct ShutdownFlakySource {
    inner: InMemoryRunSource,
    stop_calls: AtomicUsize,
    give_back_calls: AtomicUsize,
    claimed_once: AtomicBool,
    claim_called: Arc<Notify>,
    release_claim: Arc<Notify>,
}

#[async_trait]
impl RunSource for ShutdownFlakySource {
    async fn require_functions(&self) -> Result<(), RunSourceError> {
        self.inner.require_functions().await
    }
    async fn register_worker(
        &self,
        worker_id: &str,
        tiers: &[String],
        steps: &[String],
        runner_version: Option<&str>,
        runner_instance_id: Option<&str>,
    ) -> Result<(), RunSourceError> {
        self.inner
            .register_worker(worker_id, tiers, steps, runner_version, runner_instance_id)
            .await
    }
    async fn beat_worker(&self, worker_id: &str) -> Result<bool, RunSourceError> {
        self.inner.beat_worker(worker_id).await
    }
    async fn claim_next_run(
        &self,
        worker_id: &str,
        runner_version: &str,
        runner_instance_id: &str,
        nonce: &str,
    ) -> Result<Option<ClaimedRun>, RunSourceError> {
        if !self.claimed_once.swap(true, Ordering::SeqCst) {
            self.claim_called.notify_one();
            self.release_claim.notified().await;
            return self
                .inner
                .claim_next_run(worker_id, runner_version, runner_instance_id, nonce)
                .await;
        }
        Ok(None)
    }
    async fn claimed_run(
        &self,
        worker_id: &str,
        nonce: &str,
    ) -> Result<Option<ClaimedRun>, RunSourceError> {
        self.inner.claimed_run(worker_id, nonce).await
    }
    async fn load_run(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<Option<FlowRunRecord>, RunSourceError> {
        self.inner.load_run(flow_run_id, enqueue_nonce).await
    }
    async fn get_secret_refs(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        ref_ids: &[String],
    ) -> Result<Vec<SecretRefRecord>, RunSourceError> {
        self.inner
            .get_secret_refs(flow_run_id, enqueue_nonce, ref_ids)
            .await
    }
    async fn get_platform_setting(&self, key: &str) -> Result<Option<String>, RunSourceError> {
        self.inner.get_platform_setting(key).await
    }
    async fn times_lost(&self, flow_run_id: &str, enqueue_nonce: &str) -> Result<u32, RunSourceError> {
        self.inner.times_lost(flow_run_id, enqueue_nonce).await
    }
    async fn record_first_write(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        harmless: bool,
    ) -> Result<bool, RunSourceError> {
        self.inner
            .record_first_write(flow_run_id, enqueue_nonce, harmless)
            .await
    }
    async fn record_stop(&self, attempts: &[(String, String)]) -> Result<u64, RunSourceError> {
        if self.stop_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(RunSourceError::TransientAway("db blip on record_stop".into()));
        }
        self.inner.record_stop(attempts).await
    }
    async fn heartbeat(&self, flow_run_id: &str, enqueue_nonce: &str) -> Result<bool, RunSourceError> {
        self.inner.heartbeat(flow_run_id, enqueue_nonce).await
    }
    async fn persist_vertex_config_hashes(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        hashes: &BTreeMap<String, String>,
    ) -> Result<bool, RunSourceError> {
        self.inner
            .persist_vertex_config_hashes(flow_run_id, enqueue_nonce, hashes)
            .await
    }
    async fn finish_run(&self, outcome: TerminalOutcome) -> Result<Option<FinishRunResult>, RunSourceError> {
        self.inner.finish_run(outcome).await
    }
    async fn reset_for_retry(
        &self,
        flow_run_id: &str,
        expected_nonce: &str,
        seed_outputs: Option<Value>,
        retry_after_ms: u64,
        kept_compute_ms: u64,
    ) -> Result<Option<u32>, RunSourceError> {
        self.inner
            .reset_for_retry(
                flow_run_id,
                expected_nonce,
                seed_outputs,
                retry_after_ms,
                kept_compute_ms,
            )
            .await
    }
    async fn give_back_run(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        as_new_attempt: bool,
    ) -> Result<bool, RunSourceError> {
        if self.give_back_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(RunSourceError::TransientAway("db blip on give_back".into()));
        }
        self.inner
            .give_back_run(flow_run_id, enqueue_nonce, as_new_attempt)
            .await
    }
}

#[tokio::test]
async fn shutdown_claim_give_back_retries_transient_db_errors() {
    let run = FlowRunRecord {
        flow_run_id: Uuid::new_v4().to_string(),
        organization_id: Uuid::new_v4().to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("j31p11".into()),
        status: "QUEUED".into(),
        attempt: 1,
        max_retries: 0,
        auto_retry: false,
        inputs: json!({}),
        flow_snapshot: json!({
            "nodes": [{ "id": "t", "componentId": "generic.webhook_trigger", "componentVersion": 1, "data": {} }],
            "edges": []
        }),
        timeout_seconds: Some(15),
        actor_user_id: None,
        session_id: None,
        principal_id: None,
        kind: None,
        target_vertex_id: None,
        seed_outputs: None,
        parent_flow_run_id: None,
        enqueue_nonce: Uuid::new_v4().to_string(),
        execution_target_agent_id: None,
        organization_is_active: Some(true),
        prepared_steps: None,
        prepared_graph: None,
        cancel_requested_at: None,
    };
    let run_id = run.flow_run_id.clone();
    let inner = InMemoryRunSource::new();
    inner.enqueue(run, "DEFAULT");

    let claim_called = Arc::new(Notify::new());
    let release_claim = Arc::new(Notify::new());
    let src = Arc::new(ShutdownFlakySource {
        inner,
        stop_calls: AtomicUsize::new(0),
        give_back_calls: AtomicUsize::new(0),
        claimed_once: AtomicBool::new(false),
        claim_called: Arc::clone(&claim_called),
        release_claim: Arc::clone(&release_claim),
    });

    let fb_dir = std::env::temp_dir().join(format!("kf-a2-j31p11-{}", Uuid::new_v4()));
    tokio::fs::create_dir_all(&fb_dir).await.unwrap();
    let mut cfg = base_config(&redis_url(), &fb_dir);
    cfg.svc_internal_url = None;
    cfg.svc_internal_token = None;
    let log = WorkerLogger::with_sink("j31p11:1".into(), Arc::new(MemoryLogSink::new()));
    let mut rt = WorkerRuntime::start(cfg, src.clone(), log).await.unwrap();

    // Wait until claim loop is inside claim_next_run, trigger shutdown, then release claim!
    tokio::time::timeout(Duration::from_secs(5), claim_called.notified())
        .await
        .expect("claim loop should call claim_next_run");
    let shutdown_task = tokio::spawn(async move { rt.shutdown().await });
    tokio::time::sleep(Duration::from_millis(80)).await;
    release_claim.notify_one();

    let complete = tokio::time::timeout(Duration::from_secs(10), shutdown_task)
        .await
        .expect("shutdown must finish")
        .unwrap();
    assert!(complete);
    assert!(
        src.stop_calls.load(Ordering::SeqCst) >= 2,
        "record_stop must retry after transient error"
    );
    assert!(
        src.give_back_calls.load(Ordering::SeqCst) >= 2,
        "give_back_run must retry after transient error"
    );
    let st = src.inner.get_state(&run_id).unwrap();
    assert_eq!(st.record.status, "QUEUED", "run must be returned to QUEUED, not stranded");

    let _ = tokio::fs::remove_dir_all(&fb_dir).await;
}

#[tokio::test]
async fn job31b1_rediss_fallback_connects_handle_cancel_and_wake_subscribers() {
    let dir = std::env::temp_dir().join(format!("kf-a2-j31b1-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let (_bundle, certs, key) = generate_test_ca_and_leaf(&dir);
    let unrelated_ca = std::fs::read(dir.join("d.pem")).unwrap();
    let proxy_ca = std::fs::read(dir.join("ca.pem")).unwrap();

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let srv_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

    let real_url = redis_url();
    let target_host_port = real_url
        .trim_start_matches("redis://")
        .trim_end_matches('/')
        .to_string();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let acc_r = acceptor.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = proxy_listener.accept().await {
            let a = acc_r.clone();
            let target = target_host_port.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = a.accept(tcp).await
                    && let Ok(mut up) = TcpStream::connect(&target).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
                }
            });
        }
    });

    let rediss_url = format!("rediss://localhost:{proxy_port}");
    // Control: unrelated CA WITHOUT fallback MUST fail.
    let no_fb = kf_worker::redis_runtime::open_redis_client(&rediss_url, Some(&unrelated_ca)).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), no_fb.get_multiplexed_async_connection())
            .await
            .map(|r| r.is_err())
            .unwrap_or(true),
        "unrelated CA alone must reject proxy cert"
    );

    let log = WorkerLogger::with_sink("j31b1:1".into(), Arc::new(MemoryLogSink::new()));
    // 1. RedisHandle with unrelated extra_ca + proxy_ca as simulated public roots.
    let handle = RedisHandle::new(&rediss_url, 2_000)
        .with_extra_ca(Some(unrelated_ca.clone()))
        .with_fallback_ca(Some(proxy_ca.clone()));
    let mut pub_conn = handle.get_conn().await.expect("RedisHandle fallback must connect");
    let pong: String = redis::cmd("PING").query_async(&mut pub_conn).await.unwrap();
    assert_eq!(pong, "PONG");

    // 2. CancelSubscriber MUST fall back and hear Stop publish!
    let cancel_sub = kf_worker::redis_runtime::CancelSubscriber::start(
        handle.clone(),
        "kf:run:cancel-requested:".into(),
        log.clone(),
    );
    let run_id = Uuid::new_v4().to_string();
    let mut cancel_rx = cancel_sub.register_attempt(&run_id, "nonce-1").await;
    let cancel_ch = kf_wire::redis_keys::run_cancel_channel(&run_id);
    let pub_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut cancel_subs = 0i64;
    while tokio::time::Instant::now() < pub_deadline && cancel_subs == 0 {
        cancel_subs = redis::cmd("PUBLISH")
            .arg(&cancel_ch)
            .arg("1")
            .query_async(&mut pub_conn)
            .await
            .unwrap();
        if cancel_subs == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    assert!(cancel_subs >= 1, "CancelSubscriber must subscribe over fallback rediss://");
    if !*cancel_rx.borrow() {
        tokio::time::timeout(Duration::from_secs(3), cancel_rx.changed())
            .await
            .expect("CancelSubscriber must receive Stop over fallback rediss://")
            .unwrap();
    }
    assert!(*cancel_rx.borrow(), "cancel_rx must be true");
    cancel_sub.stop();

    // 3. WakeSubscriber MUST fall back and hear wake-up publish!
    let mut wake_sub = kf_worker::redis_runtime::WakeSubscriber::start_with_extra_ca_and_fallback(
        rediss_url,
        vec!["DEFAULT".into()],
        Some(unrelated_ca),
        Some(proxy_ca),
        log,
    );
    let heard = wake_sub.heard_flag();
    let notify = wake_sub.notify();
    // Wait until WakeSubscriber finishes fallback TLS connect + SUBSCRIBE (sets heard = true).
    let connect_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < connect_deadline && !heard.load(Ordering::SeqCst) {
        let _ = tokio::time::timeout(Duration::from_millis(100), notify.notified()).await;
    }
    assert!(heard.swap(false, Ordering::SeqCst), "WakeSubscriber must connect over fallback rediss://");
    let _: () = redis::cmd("PUBLISH")
        .arg(kf_wire::redis_keys::RUN_WAKE_CHANNEL)
        .arg("DEFAULT")
        .query_async(&mut pub_conn)
        .await
        .unwrap();
    let mut woke = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if heard.load(Ordering::SeqCst) {
            woke = true;
            break;
        }
        let _ = tokio::time::timeout(Duration::from_millis(100), notify.notified()).await;
    }
    assert!(woke, "WakeSubscriber must receive wake-up over fallback rediss://");
    wake_sub.stop();

    let _ = std::fs::remove_dir_all(&dir);
}
