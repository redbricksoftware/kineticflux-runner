//! R4 Group G17 — `redis-streams` replay & security proof test (6 actions, 27 recorded cases).
//!
//! Uses a real Redis (`tools/test-servers.sh start redis`; `KF_TEST_G17_REDIS_PORT`) for all `good_*` and `wrong_password` cases, verifying both exact
//! outputs AND `stateAfter`, plus local raw-TCP RESP2 mocks for faulty/fault cases.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kf_engine::connectors::registry::{execute, repeat_safety, ConnectorContext};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::input_schema::{apply_default_inputs, validate_step_inputs_with_exempt};
use kf_engine::repeat_safety::RepeatSafety;
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const FIXED_CLOCK: &str = "2026-01-01T00:00:00.000Z";
const REDIS_PASS: &str = "kf_redis_pass_1";

fn encode_resp(args: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    out
}

async fn read_resp_line(stream: &mut TcpStream, buf: &mut Vec<u8>, pos: &mut usize) -> String {
    loop {
        if let Some(rel) = buf[*pos..].windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&buf[*pos..*pos + rel]).into_owned();
            *pos += rel + 2;
            return line;
        }
        if *pos >= buf.len() {
            buf.clear();
            *pos = 0;
        }
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await.expect("redis read");
        assert!(n > 0, "unexpected redis EOF");
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_resp_exact(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    pos: &mut usize,
    n: usize,
) -> Vec<u8> {
    while buf.len() - *pos < n {
        let mut tmp = [0u8; 4096];
        let r = stream.read(&mut tmp).await.expect("redis read exact");
        assert!(r > 0, "unexpected redis EOF");
        buf.extend_from_slice(&tmp[..r]);
    }
    let out = buf[*pos..*pos + n].to_vec();
    *pos += n;
    out
}

async fn read_resp_val(stream: &mut TcpStream, buf: &mut Vec<u8>, pos: &mut usize) -> Value {
    let line = read_resp_line(stream, buf, pos).await;
    let (prefix, rest) = line.split_at(1);
    match prefix {
        "+" | "-" => json!(rest),
        ":" => json!(rest.parse::<i64>().unwrap_or(0)),
        "$" => {
            let len: isize = rest.parse().unwrap();
            if len < 0 {
                return Value::Null;
            }
            let bytes = read_resp_exact(stream, buf, pos, len as usize).await;
            let _ = read_resp_exact(stream, buf, pos, 2).await;
            json!(String::from_utf8_lossy(&bytes).into_owned())
        }
        "*" => {
            let len: isize = rest.parse().unwrap();
            if len < 0 {
                return Value::Null;
            }
            let mut arr = Vec::with_capacity(len as usize);
            for _ in 0..len {
                arr.push(Box::pin(read_resp_val(stream, buf, pos)).await);
            }
            Value::Array(arr)
        }
        other => panic!("unexpected RESP prefix: {other}"),
    }
}

async fn admin_redis_connect(port: u16) -> (TcpStream, Vec<u8>, usize) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.expect("connect test redis");
    let mut buf = Vec::new();
    let mut pos = 0usize;
    s.write_all(&encode_resp(&[b"AUTH", REDIS_PASS.as_bytes()]))
        .await
        .unwrap();
    let ok = read_resp_val(&mut s, &mut buf, &mut pos).await;
    assert_eq!(ok, json!("OK"));
    (s, buf, pos)
}

async fn seed_state(port: u16, state: &Value) {
    let (mut s, mut buf, mut pos) = admin_redis_connect(port).await;
    s.write_all(&encode_resp(&[b"FLUSHALL"])).await.unwrap();
    assert_eq!(read_resp_val(&mut s, &mut buf, &mut pos).await, json!("OK"));
    if let Some(streams) = state.get("streams").and_then(Value::as_object) {
        for (sname, entries) in streams {
            for e in entries.as_array().into_iter().flatten() {
                let id = e["id"].as_str().unwrap_or("*");
                let mut owned = vec![b"XADD".to_vec(), sname.as_bytes().to_vec(), id.as_bytes().to_vec()];
                if let Some(fobj) = e.get("fields").and_then(Value::as_object) {
                    for (k, v) in fobj {
                        owned.push(k.as_bytes().to_vec());
                        let vs = match v {
                            Value::String(st) => st.clone(),
                            other => other.to_string(),
                        };
                        owned.push(vs.into_bytes());
                    }
                }
                let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
                s.write_all(&encode_resp(&refs)).await.unwrap();
                let _ = read_resp_val(&mut s, &mut buf, &mut pos).await;
            }
        }
    }
}

async fn dump_state(port: u16, expected_streams: &Value) -> Value {
    let (mut s, mut buf, mut pos) = admin_redis_connect(port).await;
    let mut out = Map::new();
    if let Some(streams) = expected_streams.get("streams").and_then(Value::as_object) {
        for sname in streams.keys() {
            s.write_all(&encode_resp(&[b"XRANGE", sname.as_bytes(), b"-", b"+"]))
                .await
                .unwrap();
            let raw = read_resp_val(&mut s, &mut buf, &mut pos).await;
            let mut entries = Vec::new();
            for item in raw.as_array().into_iter().flatten() {
                let pair = item.as_array().unwrap();
                let id = pair[0].as_str().unwrap().to_string();
                let mut fields = Map::new();
                let fv = pair[1].as_array().unwrap();
                let mut i = 0;
                while i + 1 < fv.len() {
                    fields.insert(fv[i].as_str().unwrap().to_string(), fv[i + 1].clone());
                    i += 2;
                }
                entries.push(json!({ "id": id, "fields": fields }));
            }
            out.insert(sname.clone(), Value::Array(entries));
        }
    }
    json!({ "streams": out })
}

async fn spawn_resp_mock(
    mode: &'static str,
    cmd_count: Arc<AtomicUsize>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cc = Arc::clone(&cmd_count);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut pos = 0usize;
                loop {
                    let mut tmp = [0u8; 4096];
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    // Drain simple RESP command lines quickly by checking header line.
                    let cmd_upper = String::from_utf8_lossy(&buf[pos..]).to_ascii_uppercase();
                    if cmd_upper.contains("\r\nAUTH\r\n") && pos == 0 {
                        let _ = sock.write_all(b"+OK\r\n").await;
                        buf.clear();
                        pos = 0;
                        continue;
                    }
                    cc.fetch_add(1, Ordering::SeqCst);
                    match mode {
                        "drop" => {
                            drop(sock);
                            return;
                        }
                        "long_line" => {
                            let huge = format!("+{}\r\n", "x".repeat(70_000));
                            let _ = sock.write_all(huge.as_bytes()).await;
                            return;
                        }
                        "hold" => {
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            return;
                        }
                        "huge_array" => {
                            let _ = sock.write_all(b"*4294967296\r\n").await;
                            return;
                        }
                        "deep_array" => {
                            let _ = sock.write_all("*1\r\n".repeat(20).as_bytes()).await;
                            return;
                        }
                        "error_flood" => {
                            let mut payload = format!("*1001\r\n");
                            for _ in 0..1001 {
                                payload.push_str("-ERR x\r\n");
                            }
                            let _ = sock.write_all(payload.as_bytes()).await;
                            return;
                        }
                        "bad_len" => {
                            let _ = sock.write_all(b"$abc\r\n").await;
                            return;
                        }
                        "unknown_prefix" => {
                            let _ = sock.write_all(b"!weird\r\n").await;
                            return;
                        }
                        _ => {
                            let _ = sock.write_all(b"+OK\r\n").await;
                        }
                    }
                }
            });
        }
    });
    (port, h)
}

#[test]
fn r4_g17_redis_all_27_recorded_cases_match_node() {
    let port: u16 = std::env::var("KF_TEST_G17_REDIS_PORT")
        .expect("KF_TEST_G17_REDIS_PORT must be set: see tools/test-servers.sh")
        .parse()
        .expect("valid port");
    // SAFETY: single-threaded test (`--test-threads=1`).
    unsafe {
        std::env::set_var("KINETICFLUX_ALLOW_INSECURE_REDIS_STREAMS", "1");
    }

    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("recordings")
        .join("g17");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with("redis-streams.") && n.ends_with(".json"))
        })
        .collect();
    files.sort();
    assert_eq!(files.len(), 6, "expected 6 redis-streams recording files");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut total = 0usize;
        let witness = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();

        for path in files {
            let doc: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let comp = doc["component"].as_str().unwrap();
            let ver = doc["version"].as_u64().unwrap();
            let exp_rs = doc["repeatSafety"].as_str().unwrap();
            let got_rs = match repeat_safety(comp, &json!({})) {
                RepeatSafety::ReadOnly => "read-only",
                RepeatSafety::Idempotent => "idempotent",
                RepeatSafety::IdempotentForMinutes => "idempotent-for-minutes",
                RepeatSafety::Unsafe => "unsafe",
            };
            assert_eq!(got_rs, exp_rs, "{comp} repeatSafety mismatch");

            for case in doc["cases"].as_array().unwrap() {
                total += 1;
                let cname = case["name"].as_str().unwrap();
                let raw_inputs: Value =
                    serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
                let raw_inputs = apply_default_inputs(comp, &raw_inputs);
                let validated =
                    validate_step_inputs_with_exempt(comp, Some(ver), &raw_inputs, None)
                        .unwrap_or_else(|e| panic!("{comp}::{cname} validation failed: {e:?}"));

                let mut conn = ResolvedConnectorCreds {
                    vendor: Some("redis-streams".into()),
                    auth_type: case["connection"]["authType"].as_str().unwrap().into(),
                    creds: case["connection"]["creds"].clone(),
                };
                let host = conn.creds["host"].as_str().unwrap().to_string();

                let mut http_opts = HttpGuardOptions {
                    timeout: Duration::from_secs(5),
                    ..Default::default()
                };
                let mut cancel_rx = None;
                let mut mock_srv = None;
                let mut closed_port_str = None;
                let mut used_live_redis = false;

                match cname {
                    "private_behind_public_name" => {
                        http_opts.test_block_unrewritten_origins = true;
                    }
                    "server_away" => {
                        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let cp = tmp.local_addr().unwrap().port();
                        drop(tmp);
                        closed_port_str = Some(cp.to_string());
                        conn.creds["port"] = json!(cp);
                        http_opts
                            .test_origin_rewrites
                            .insert(format!("redis://{host}:{cp}"), format!("127.0.0.1:{cp}"));
                    }
                    "connection_lost_midway" => {
                        let (mp, h) = spawn_resp_mock("drop", Arc::new(AtomicUsize::new(0))).await;
                        mock_srv = Some(h);
                        conn.creds["port"] = json!(mp);
                        http_opts
                            .test_origin_rewrites
                            .insert(format!("redis://{host}:{mp}"), format!("127.0.0.1:{mp}"));
                    }
                    "answer_larger_than_limit" => {
                        let (mp, h) =
                            spawn_resp_mock("long_line", Arc::new(AtomicUsize::new(0))).await;
                        mock_srv = Some(h);
                        conn.creds["port"] = json!(mp);
                        http_opts
                            .test_origin_rewrites
                            .insert(format!("redis://{host}:{mp}"), format!("127.0.0.1:{mp}"));
                    }
                    "cancelled" => {
                        let (mp, h) = spawn_resp_mock("hold", Arc::new(AtomicUsize::new(0))).await;
                        mock_srv = Some(h);
                        conn.creds["port"] = json!(mp);
                        http_opts
                            .test_origin_rewrites
                            .insert(format!("redis://{host}:{mp}"), format!("127.0.0.1:{mp}"));
                        let (tx, rx) = tokio::sync::watch::channel(false);
                        cancel_rx = Some(rx);
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            let _ = tx.send(true);
                        });
                    }
                    _ => {
                        let cport = conn.creds["port"].as_u64().unwrap() as u16;
                        used_live_redis = true;
                        if let Some(sb) = case.get("stateBefore") {
                            seed_state(port, sb).await;
                        }
                        http_opts
                            .test_origin_rewrites
                            .insert(format!("redis://{host}:{cport}"), format!("127.0.0.1:{port}"));
                    }
                }

                let start = Instant::now();
                let res = execute(&ConnectorContext {
                    component_id: comp,
                    version: ver,
                    inputs: &validated,
                    raw_inputs: &raw_inputs,
                    connection: Some(&conn),
                    http_opts: &http_opts,
                    witness: &witness,
                    cancel_rx,
                    clock: &clock,
                    flow_run_id: "g17-redis",
                    vertex_id: "v1",
                    loop_iteration_path: None,
                    idempotency_scope: None,
                    instant_rate_limit_sleep: true,
                })
                .await;
                let elapsed = start.elapsed();
                if let Some(h) = mock_srv {
                    h.abort();
                }
                if cname == "cancelled" {
                    assert!(elapsed < Duration::from_millis(250), "cancel took {elapsed:?}");
                }

                let exp_status = case["outcome"]["status"].as_str().unwrap();
                if exp_status == "ok" {
                    let got = res.unwrap_or_else(|e| panic!("{comp}::{cname} failed: {e:?}"));
                    let exp: Value =
                        serde_json::from_str(case["outcome"]["output"].as_str().unwrap()).unwrap();
                    assert_eq!(got, exp, "{comp}::{cname} output mismatch");
                } else {
                    let err = res.expect_err(&format!("{comp}::{cname} must fail"));
                    let exp_err = &case["outcome"]["error"];
                    let exp_code = exp_err["code"].as_str().unwrap_or("");
                    assert_eq!(err.code, exp_code, "{comp}::{cname} code mismatch: {err:?}");
                    let mut exp_msg = exp_err["message"].as_str().unwrap_or("").to_string();
                    if let Some(cp) = closed_port_str {
                        exp_msg = exp_msg.replace("$CLOSED_PORT", &cp);
                    }
                    assert_eq!(err.message, exp_msg, "{comp}::{cname} message mismatch");
                    assert_eq!(
                        err.retryable,
                        exp_err["retryable"].as_bool().unwrap_or(false),
                        "{comp}::{cname} retryable mismatch"
                    );
                    if cname == "connection_lost_midway" && comp == "redis-streams.redis-stream-add"
                    {
                        assert!(err.repeat_unsafe, "XADD lost connection must set repeat_unsafe=true");
                    }
                }

                if used_live_redis {
                    if let Some(sa) = case.get("stateAfter") {
                        let got_state = dump_state(port, sa).await;
                        assert_eq!(&got_state, sa, "{comp}::{cname} stateAfter mismatch");
                    }
                }
            }
        }
        println!("R4 G17 redis-streams: matched {total}/27 recorded cases (incl. stateAfter)");
        assert_eq!(total, 27);
    });
}

#[test]
fn r4_g17_redis_faulty_resp2_plaintext_refusal_select_and_retry_once() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let witness = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();

        // 1. Plaintext refusal (RUN-SEC-031) when env var is not "1".
        // SAFETY: single-threaded test (`--test-threads=1`).
        unsafe {
            std::env::remove_var("KINETICFLUX_ALLOW_INSECURE_REDIS_STREAMS");
        }
        let plain_conn = ResolvedConnectorCreds {
            vendor: Some("redis-streams".into()),
            auth_type: "REDIS_CONNECTION".into(),
            creds: json!({ "host": "g17-server.test", "port": 26379, "password": "pw", "db": 0, "ssl": false }),
        };
        let mut opts = HttpGuardOptions::default();
        opts.test_origin_rewrites
            .insert("redis://g17-server.test:26379".into(), "127.0.0.1:1".into());
        let err = execute(&ConnectorContext {
            component_id: "redis-streams.redis-stream-length",
            version: 2,
            inputs: &json!({ "stream": "s1" }),
            raw_inputs: &json!({ "stream": "s1" }),
            connection: Some(&plain_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v0",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect_err("plaintext must be refused without opt-in");
        assert!(err.message.contains("refusing a plaintext connection"));

        // Re-enable opt-in for faulty RESP2 mock tests.
        unsafe {
            std::env::set_var("KINETICFLUX_ALLOW_INSECURE_REDIS_STREAMS", "1");
        }

        // 2. Faulty RESP2 replies matching `_replyGuard.ts` verbatim.
        for (mode, expected) in [
            ("huge_array", "more than 2500000 elements"),
            ("deep_array", "nested too deeply"),
            ("error_flood", "more than 1000 errors"),
            ("bad_len", "invalid length"),
            ("unknown_prefix", "unknown reply type"),
        ] {
            let (mp, h) = spawn_resp_mock(mode, Arc::new(AtomicUsize::new(0))).await;
            let mut o = HttpGuardOptions::default();
            o.test_origin_rewrites
                .insert("redis://g17-server.test:26379".into(), format!("127.0.0.1:{mp}"));
            let e = execute(&ConnectorContext {
                component_id: "redis-streams.redis-stream-range",
                version: 2,
                inputs: &json!({ "stream": "s1" }),
                raw_inputs: &json!({ "stream": "s1" }),
                connection: Some(&plain_conn),
                http_opts: &o,
                witness: &witness,
                cancel_rx: None,
                clock: &clock,
                flow_run_id: "r1",
                vertex_id: "v1",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            })
            .await
            .expect_err(&format!("{mode} must fail"));
            h.abort();
            assert_eq!(e.code, "CONNECTOR_API_ERROR", "{mode}");
            assert!(e.message.contains(expected), "{mode}: got {:?}", e.message);
        }

        // 3. Explicit SELECT db error (`runner-114-07`) when db index does not exist on live Redis.
        if let Ok(p_str) = std::env::var("KF_TEST_G17_REDIS_PORT") {
            let port: u16 = p_str.parse().unwrap();
            let bad_db_conn = ResolvedConnectorCreds {
                vendor: Some("redis-streams".into()),
                auth_type: "REDIS_CONNECTION".into(),
                creds: json!({ "host": "g17-server.test", "port": 26379, "password": REDIS_PASS, "db": 99, "ssl": false }),
            };
            let mut o = HttpGuardOptions::default();
            o.test_origin_rewrites
                .insert("redis://g17-server.test:26379".into(), format!("127.0.0.1:{port}"));
            let e = execute(&ConnectorContext {
                component_id: "redis-streams.redis-stream-length",
                version: 2,
                inputs: &json!({ "stream": "s1" }),
                raw_inputs: &json!({ "stream": "s1" }),
                connection: Some(&bad_db_conn),
                http_opts: &o,
                witness: &witness,
                cancel_rx: None,
                clock: &clock,
                flow_run_id: "r1",
                vertex_id: "v2",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            })
            .await
            .expect_err("SELECT 99 must fail");
            assert!(e.message.contains("DB index is out of range"), "got: {:?}", e.message);
        }

        // 4. `redis-stream-add` with `retryOnFail` MUST send exactly 1 XADD on mid-command drop.
        let cc = Arc::new(AtomicUsize::new(0));
        let (mp, h) = spawn_resp_mock("drop", Arc::clone(&cc)).await;
        let mut rw = HashMap::new();
        rw.insert("redis://g17-server.test:26379".into(), format!("127.0.0.1:{mp}"));
        let eopts = EngineOptions {
            clock: Arc::new(|| FIXED_CLOCK.to_string()),
            test_origin_rewrites: rw,
            collect_events: true,
            ..Default::default()
        };
        let conn_id = "11111111-1111-4111-8111-111111111111";
        let snap: RunSnapshot = serde_json::from_value(json!({
            "runId": "g17-redis-xadd-once",
            "creds": { conn_id: { "authType": "REDIS_CONNECTION", "host": "g17-server.test", "port": "26379", "password": "pw", "db": "0", "ssl": "false" } },
            "nodes": [{
                "id": "v1",
                "componentId": "redis-streams.redis-stream-add",
                "componentVersion": 2,
                "data": {
                    "connectorInstanceId": conn_id,
                    "stream": "s1",
                    "fields": { "k": "v" },
                    "errorPolicy": { "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0, "onError": "stop" }
                }
            }],
            "edges": []
        }))
        .unwrap();
        let res = execute_run(&snap, &HashMap::new(), &eopts).await;
        h.abort();
        assert_eq!(res.status, "FAILED");
        assert_eq!(cc.load(Ordering::SeqCst), 1, "XADD MUST be sent exactly once");
        assert_eq!(
            res.events.iter().filter(|e| e.event_type == "vertex-retrying").count(),
            0,
            "XADD drop MUST emit 0 vertex-retrying events"
        );
    });
}

fn make_ca_and_leaf_tls(
    san: rcgen::SanType,
) -> (String, Arc<rustls::ServerConfig>) {
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(vec!["KF G17 Test CA".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "KF G17 Test CA");
    ca_params.distinguished_name = dn;
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine as _;
    let ca_b64 = B64_STD.encode(ca_cert.der());
    let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca_b64}\n-----END CERTIFICATE-----\n");
    let issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate().expect("srv key");
    let mut srv_params = CertificateParams::new(Vec::new()).unwrap();
    srv_params.subject_alt_names = vec![san];
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).expect("sign srv cert");

    let cert_chain = vec![CertificateDer::from(srv_cert.der().to_vec())];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .expect("server tls cfg"),
    );
    (ca_pem, server_cfg)
}

async fn spawn_tls_resp_mock(
    bind_addr: &str,
    server_cfg: Arc<rustls::ServerConfig>,
) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio_rustls::TlsAcceptor;
    let listener = TcpListener::bind(bind_addr).await.expect("bind tls mock");
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(server_cfg);
    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                if let Ok(n) = tls.read(&mut buf).await {
                    if n > 0 {
                        let _ = tls.write_all(b":7\r\n").await;
                        let _ = tls.flush().await;
                    }
                }
            });
        }
    });
    (port, handle)
}

#[test]
fn r4_g17_redis_job16ab_exclusive_ca_multi_addr_tls_cancel_and_ipv6() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let witness = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();

        // 16(a) Exclusive caCert: CA-A trusts CA-A server; CA-B refuses CA-A server.
        let (ca_a_pem, srv_cfg_a) =
            make_ca_and_leaf_tls(rcgen::SanType::DnsName("g17-tls.test".try_into().unwrap()));
        let (ca_b_pem, _srv_cfg_b) =
            make_ca_and_leaf_tls(rcgen::SanType::DnsName("g17-tls.test".try_into().unwrap()));
        let (tls_port, tls_srv) = spawn_tls_resp_mock("127.0.0.1:0", srv_cfg_a).await;

        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), ..Default::default() };
        opts.test_origin_rewrites
            .insert("rediss://g17-tls.test:6380".into(), format!("127.0.0.1:{tls_port}"));

        let conn_ok = ResolvedConnectorCreds {
            vendor: Some("redis-streams".into()),
            auth_type: "REDIS_CONNECTION".into(),
            creds: json!({ "host": "g17-tls.test", "port": 6380, "db": 0, "ssl": true, "caCert": ca_a_pem }),
        };
        let out = execute(&ConnectorContext {
            component_id: "redis-streams.redis-stream-length",
            version: 2,
            inputs: &json!({ "stream": "s1" }),
            raw_inputs: &json!({ "stream": "s1" }),
            connection: Some(&conn_ok),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j16a-ok",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("matching caCert must succeed");
        assert_eq!(out["length"], 7);

        let conn_bad = ResolvedConnectorCreds {
            vendor: Some("redis-streams".into()),
            auth_type: "REDIS_CONNECTION".into(),
            creds: json!({ "host": "g17-tls.test", "port": 6380, "db": 0, "ssl": true, "caCert": ca_b_pem }),
        };
        let err = execute(&ConnectorContext {
            component_id: "redis-streams.redis-stream-length",
            version: 2,
            inputs: &json!({ "stream": "s1" }),
            raw_inputs: &json!({ "stream": "s1" }),
            connection: Some(&conn_bad),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j16a-bad",
            vertex_id: "v2",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect_err("wrong caCert must be refused");
        assert_eq!(err.code, "CONNECTOR_NETWORK_ERROR");
        assert!(err.message.contains("TLS handshake failed"), "got: {}", err.message);
        tls_srv.abort();

        // 16(b) Multi-address sequential fallback: first addr closed, second addr succeeds.
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = tmp.local_addr().unwrap().port();
        drop(tmp);
        let (ok_port, ok_srv) = spawn_resp_mock("hold", Arc::new(AtomicUsize::new(0))).await;
        // Use a dedicated tiny responder returning `:9\r\n` after XLEN.
        ok_srv.abort();
        let _ = ok_port;
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_port = l2.local_addr().unwrap().port();
        let live_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = l2.accept().await {
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b":9\r\n").await;
                let _ = s.flush().await;
            }
        });
        let mut opts_multi = HttpGuardOptions { timeout: Duration::from_secs(5), ..Default::default() };
        opts_multi.test_origin_rewrites.insert(
            "redis://g17-multi.test:26379".into(),
            format!("127.0.0.1:{closed_port},127.0.0.1:{live_port}"),
        );
        let conn_multi = ResolvedConnectorCreds {
            vendor: Some("redis-streams".into()),
            auth_type: "REDIS_CONNECTION".into(),
            creds: json!({ "host": "g17-multi.test", "port": 26379, "db": 0, "ssl": false }),
        };
        let out = execute(&ConnectorContext {
            component_id: "redis-streams.redis-stream-length",
            version: 2,
            inputs: &json!({ "stream": "s1" }),
            raw_inputs: &json!({ "stream": "s1" }),
            connection: Some(&conn_multi),
            http_opts: &opts_multi,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j16b-multi",
            vertex_id: "v3",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("multi-address fallback must succeed on second address");
        live_srv.abort();
        assert_eq!(out["length"], 9);

        // 16(b) Cancel during TLS handshake aborts immediately.
        let l_hang = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hang_port = l_hang.local_addr().unwrap().port();
        let hang_srv = tokio::spawn(async move {
            if let Ok((_s, _)) = l_hang.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let mut opts_hang = HttpGuardOptions { timeout: Duration::from_secs(5), ..Default::default() };
        opts_hang
            .test_origin_rewrites
            .insert("rediss://g17-hang.test:6380".into(), format!("127.0.0.1:{hang_port}"));
        let conn_hang = ResolvedConnectorCreds {
            vendor: Some("redis-streams".into()),
            auth_type: "REDIS_CONNECTION".into(),
            creds: json!({ "host": "g17-hang.test", "port": 6380, "db": 0, "ssl": true }),
        };
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = tx.send(true);
        });
        let st = Instant::now();
        let err = execute(&ConnectorContext {
            component_id: "redis-streams.redis-stream-length",
            version: 2,
            inputs: &json!({ "stream": "s1" }),
            raw_inputs: &json!({ "stream": "s1" }),
            connection: Some(&conn_hang),
            http_opts: &opts_hang,
            witness: &witness,
            cancel_rx: Some(rx),
            clock: &clock,
            flow_run_id: "j16b-cancel-tls",
            vertex_id: "v4",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect_err("TLS handshake cancel must fail");
        hang_srv.abort();
        assert!(st.elapsed() < Duration::from_millis(300), "TLS cancel took {:?}", st.elapsed());
        assert_eq!(err.message, "Connection is closed.");

        // 16(b) Bracketed IPv6 literal `[::1]` with TLS IP SAN.
        if TcpListener::bind("[::1]:0").await.is_ok() {
            let (ca_v6, srv_v6) = make_ca_and_leaf_tls(rcgen::SanType::IpAddress(
                "::1".parse().unwrap(),
            ));
            let (v6_port, v6_handle) = spawn_tls_resp_mock("[::1]:0", srv_v6).await;
            let opts_v6 = HttpGuardOptions {
                timeout: Duration::from_secs(5),
                allow_private_ips: true,
                ..Default::default()
            };
            let conn_v6 = ResolvedConnectorCreds {
                vendor: Some("redis-streams".into()),
                auth_type: "REDIS_CONNECTION".into(),
                creds: json!({ "host": "[::1]", "port": v6_port, "db": 0, "ssl": true, "caCert": ca_v6 }),
            };
            let out = execute(&ConnectorContext {
                component_id: "redis-streams.redis-stream-length",
                version: 2,
                inputs: &json!({ "stream": "s1" }),
                raw_inputs: &json!({ "stream": "s1" }),
                connection: Some(&conn_v6),
                http_opts: &opts_v6,
                witness: &witness,
                cancel_rx: None,
                clock: &clock,
                flow_run_id: "j16b-v6",
                vertex_id: "v5",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            })
            .await
            .expect("bracketed IPv6 TLS must succeed");
            v6_handle.abort();
            assert_eq!(out["length"], 7);
        }
    });
}
