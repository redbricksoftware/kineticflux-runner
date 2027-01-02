//! Job 8 (N3) — Standalone `kf-worker probe` mode tests.
//!
//! Replays all 4 recorded Node fixtures under `crates/kf-proof/recordings/probe/`
//! over real loopback HTTP, plus subprocess CLI, rotation, concurrency cap,
//! nonce TTL, SSRF gate, timeout/panic, secret-hygiene, and 404/405/501 tests.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kf_worker::probe::{
    start_probe_server, ProbeAuthConfig, ProbeAuthResult, ProbeAuthVerifier, ProbeServerOptions,
    ADAPTER_FAILURE_REASON, TIMEOUT_REASON,
};
use kf_worker::probe_adapters::{
    CustomProbeAdapter, ProbeAdapterResult, ProbeAdapterRuntime, KNOWN_PROBE_VENDORS,
    NON_TESTABLE_VENDORS,
};
use kf_worker::svc_client::sign_internal_request_v2;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const FIXED_NOW_SEC: i64 = 1_767_225_600; // 2026-01-01T00:00:00.000Z
const PRIMARY_TOKEN: &str = "probe-rec-secret-invented-0001";
const PREVIOUS_TOKEN: &str = "probe-rec-prev-secret-invented-0000";

fn load_recording(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kf-proof/recordings/probe")
        .join(name);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid recording json")
}

fn decode_base64(input: &str) -> Vec<u8> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i < bytes.len() {
        let a = val(bytes[i]).unwrap_or(0);
        let b = bytes.get(i + 1).and_then(|&x| val(x)).unwrap_or(0);
        out.push((a << 2) | (b >> 4));
        if let Some(&c_raw) = bytes.get(i + 2) {
            let c = val(c_raw).unwrap_or(0);
            out.push(((b & 0x0f) << 4) | (c >> 2));
            if let Some(&d_raw) = bytes.get(i + 3) {
                let d = val(d_raw).unwrap_or(0);
                out.push(((c & 0x03) << 6) | d);
            }
        }
        i += 4;
    }
    out
}

#[derive(Debug, Clone)]
struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

async fn send_raw_http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &str,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let mut req = format!("{method} {path} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !method.eq_ignore_ascii_case("GET") || !body.is_empty() {
        req.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    req.push_str("connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    if !body.is_empty() {
        stream.write_all(body.as_bytes()).await.expect("write body");
    }
    stream.flush().await.expect("flush");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let raw_str = String::from_utf8(raw).expect("utf8 resp");
    let (head, body) = raw_str.split_once("\r\n\r\n").expect("http split");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16 status");
    let mut hdrs = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    hdrs.sort_by(|a, b| a.0.cmp(&b.0));
    RawHttpResponse {
        status,
        headers: hdrs,
        body: body.to_string(),
    }
}

fn signed_headers(token: &str, method: &str, path: &str, nonce: &str, ts: i64, body: &str) -> Vec<(String, String)> {
    let ts_str = ts.to_string();
    let sig = sign_internal_request_v2(token, method, path, &ts_str, nonce, body);
    vec![
        ("authorization".to_string(), format!("Bearer {token}")),
        ("content-type".to_string(), "application/json".to_string()),
        ("x-internal-nonce".to_string(), nonce.to_string()),
        ("x-internal-sig-version".to_string(), "2".to_string()),
        ("x-internal-signature".to_string(), sig),
        ("x-internal-timestamp".to_string(), ts_str),
    ]
}

fn normalize_duration(body: &str) -> Value {
    let mut v: Value = serde_json::from_str(body).unwrap_or(Value::String(body.to_string()));
    if let Some(obj) = v.as_object_mut() {
        if obj.contains_key("durationMs") {
            obj.insert("durationMs".to_string(), json!(0));
        }
    }
    v
}

#[derive(Debug, Clone)]
struct CapturedOutbound {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn spawn_mock_vendor(
    answers: Vec<Value>,
) -> (String, Arc<Mutex<Vec<CapturedOutbound>>>, tokio::task::JoinHandle<()>) {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    std_listener.set_nonblocking(true).expect("nonblocking");
    let addr = std_listener.local_addr().expect("local_addr");
    let origin = format!("http://{addr}");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);
    let q = Arc::new(Mutex::new(VecDeque::from(answers)));
    let task = tokio::spawn(async move {
        let listener = TcpListener::from_std(std_listener).expect("tokio listener");
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let cap_c = Arc::clone(&cap_c);
            let q = Arc::clone(&q);
            tokio::spawn(async move {
                let mut raw = Vec::with_capacity(1024);
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) => break None,
                        Ok(n) => {
                            raw.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break Some(pos);
                            }
                        }
                        Err(_) => break None,
                    }
                };
                let Some(head_end) = header_end else {
                    return;
                };
                let head_str = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                let mut lines = head_str.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let target = parts.next().unwrap_or("/").to_string();
                let mut hdrs = HashMap::new();
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let content_len = hdrs
                    .get("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body_bytes = raw[head_end + 4..].to_vec();
                while body_bytes.len() < content_len {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body_bytes.extend_from_slice(&tmp[..n]),
                    }
                }
                body_bytes.truncate(content_len);
                cap_c.lock().unwrap().push(CapturedOutbound {
                    method,
                    target,
                    headers: hdrs,
                    body: body_bytes,
                });
                let ans = q.lock().unwrap().pop_front();
                let Some(ans) = ans else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 500 Err\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .await;
                    return;
                };
                if ans
                    .get("networkError")
                    .and_then(|ne| ne.get("code"))
                    .and_then(Value::as_str)
                    == Some("ETIMEDOUT")
                {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    drop(stream);
                    return;
                }
                if ans.get("error").is_some() || ans.get("networkError").is_some() {
                    drop(stream);
                    return;
                }
                let status = ans.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
                let reason = ans
                    .get("statusText")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        hyper::StatusCode::from_u16(status)
                            .ok()
                            .and_then(|s| s.canonical_reason())
                            .unwrap_or("OK")
                            .to_string()
                    });
                let body = ans
                    .get("bodyBase64")
                    .and_then(Value::as_str)
                    .map(decode_base64)
                    .unwrap_or_default();
                let mut resp_hdrs = String::new();
                if let Some(arr) = ans.get("headers").and_then(Value::as_array) {
                    for pair in arr {
                        if let (Some(k), Some(v)) = (
                            pair.get(0).and_then(Value::as_str),
                            pair.get(1).and_then(Value::as_str),
                        ) {
                            resp_hdrs.push_str(&format!("{k}: {v}\r\n"));
                        }
                    }
                }
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\n{resp_hdrs}content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.flush().await;
            });
        }
    });
    (origin, captured, task)
}

fn assert_common_headers(actual: &[(String, String)], expected: &Value, case_name: &str) {
    let mut exp_map: Vec<(String, String)> = expected
        .as_array()
        .expect("headers array")
        .iter()
        .map(|p| {
            (
                p[0].as_str().unwrap().to_ascii_lowercase(),
                p[1].as_str().unwrap().to_string(),
            )
        })
        .collect();
    exp_map.sort_by(|a, b| a.0.cmp(&b.0));
    let actual_filtered: Vec<(String, String)> = actual
        .iter()
        .filter(|(k, _)| {
            matches!(
                k.as_str(),
                "cache-control" | "content-length" | "content-type" | "x-content-type-options"
            )
        })
        .cloned()
        .collect();
    assert_eq!(actual_filtered, exp_map, "{case_name}: response headers mismatch");
}

fn header_pairs(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p[0].as_str().unwrap().to_string(),
                p[1].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[tokio::test]
async fn replay_healthz_and_unknown_route_recordings() {
    let mut server = start_probe_server(ProbeServerOptions {
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        auth: Some(ProbeAuthConfig {
            token: PRIMARY_TOKEN.to_string(),
            previous_token: None,
        }),
        clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
        ..Default::default()
    })
    .await
    .expect("start probe");

    for file in ["healthz.json", "unknown-route.json"] {
        let rec = load_recording(file);
        for case in rec["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let req = &case["request"];
            let resp = send_raw_http(
                server.port,
                req["method"].as_str().unwrap(),
                req["path"].as_str().unwrap(),
                &header_pairs(&req["headers"]),
                req["body"].as_str().unwrap_or(""),
            )
            .await;
            let exp = &case["response"];
            assert_eq!(resp.status, exp["status"].as_u64().unwrap() as u16, "{file}:{name}");
            assert_common_headers(&resp.headers, &exp["headers"], name);
            assert_eq!(
                normalize_duration(&resp.body),
                normalize_duration(exp["body"].as_str().unwrap()),
                "{file}:{name}: body mismatch"
            );
        }
    }
    server.stop().await;
}

#[tokio::test]
async fn replay_credential_test_protocol_recording() {
    let rec = load_recording("credential-test-protocol.json");
    let hold_started = Arc::new(Notify::new());
    let hold_release = Arc::new(Notify::new());
    let hs_c = Arc::clone(&hold_started);
    let hr_c = Arc::clone(&hold_release);
    let slow_demo: CustomProbeAdapter = Arc::new(move |fields| {
        let is_hold = fields.get("hold").and_then(Value::as_bool) == Some(true);
        let hs = Arc::clone(&hs_c);
        let hr = Arc::clone(&hr_c);
        Box::pin(async move {
            if is_hold {
                hs.notify_one();
                hr.notified().await;
            }
            ProbeAdapterResult::Ok
        })
    });
    let fast_demo: CustomProbeAdapter = Arc::new(|_| Box::pin(async { ProbeAdapterResult::Ok }));
    let mut custom = HashMap::new();
    custom.insert("demo".to_string(), slow_demo);
    custom.insert("fast".to_string(), fast_demo);

    let mut server = start_probe_server(ProbeServerOptions {
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        auth: Some(ProbeAuthConfig {
            token: PRIMARY_TOKEN.to_string(),
            previous_token: Some(PREVIOUS_TOKEN.to_string()),
        }),
        max_global: Some(2),
        max_per_org: Some(1),
        clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
        custom_adapters: custom,
        ..Default::default()
    })
    .await
    .expect("start probe");

    let mut holder_task = None;
    for case in rec["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if name == "concurrency_limit_429" {
            let hold_body = r#"{"vendor":"demo","fields":{"hold":true},"organizationId":"org-1"}"#;
            let hold_hdrs = signed_headers(
                PRIMARY_TOKEN,
                "POST",
                "/probe/credential-test",
                "n-hold",
                FIXED_NOW_SEC,
                hold_body,
            );
            let port = server.port;
            holder_task = Some(tokio::spawn(async move {
                send_raw_http(port, "POST", "/probe/credential-test", &hold_hdrs, hold_body).await
            }));
            hold_started.notified().await;
        }

        let req = &case["request"];
        let resp = send_raw_http(
            server.port,
            req["method"].as_str().unwrap(),
            req["path"].as_str().unwrap(),
            &header_pairs(&req["headers"]),
            req["body"].as_str().unwrap_or(""),
        )
        .await;
        let exp = &case["response"];
        assert_eq!(resp.status, exp["status"].as_u64().unwrap() as u16, "{name}");
        assert_common_headers(&resp.headers, &exp["headers"], name);
        assert_eq!(
            normalize_duration(&resp.body),
            normalize_duration(exp["body"].as_str().unwrap()),
            "{name}: body mismatch"
        );
    }

    hold_release.notify_waiters();
    if let Some(t) = holder_task {
        let r = t.await.expect("holder joined");
        assert_eq!(r.status, 200);
    }
    server.stop().await;
}

async fn replay_vendor_recording_file(file: &str, collect_diffs: bool) -> Vec<String> {
    let rec = load_recording(file);
    let mut diffs = Vec::new();
    for case in rec["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let answers = case["preparedAnswers"].as_array().cloned().unwrap_or_default();
        let has_timeout = answers.iter().any(|a| {
            a.get("networkError")
                .and_then(|ne| ne.get("code"))
                .and_then(Value::as_str)
                == Some("ETIMEDOUT")
        });
        let (origin, captured, mock_task) = spawn_mock_vendor(answers);
        let exp_out = case["outboundRequests"].as_array().cloned().unwrap_or_default();
        let mut rewrites = HashMap::new();
        for e in &exp_out {
            if let Some(url_str) = e.get("url").and_then(Value::as_str) {
                if let Ok(u) = url::Url::parse(url_str) {
                    rewrites.insert(u.origin().ascii_serialization(), origin.clone());
                }
            }
        }
        if let Some(extra) = case.get("originRewrites").and_then(Value::as_array) {
            for o in extra {
                if let Some(os) = o.as_str() {
                    rewrites.insert(os.to_string(), origin.clone());
                }
            }
        }

        let mut server = start_probe_server(ProbeServerOptions {
            host: Some("127.0.0.1".to_string()),
            port: Some(0),
            auth: Some(ProbeAuthConfig {
                token: PRIMARY_TOKEN.to_string(),
                previous_token: None,
            }),
            clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
            adapter_runtime: ProbeAdapterRuntime {
                deployed_env: Some(true),
                allow_insecure_http: true,
                allow_private_ips: true,
                http_origin_rewrites: rewrites,
                http_timeout_ms: has_timeout.then_some(150),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .expect("start probe");

        let req = &case["request"];
        let resp = send_raw_http(
            server.port,
            req["method"].as_str().unwrap(),
            req["path"].as_str().unwrap(),
            &header_pairs(&req["headers"]),
            req["body"].as_str().unwrap_or(""),
        )
        .await;
        server.stop().await;
        mock_task.abort();

        let mut case_diffs = Vec::new();
        let exp = &case["response"];
        let exp_status = exp["status"].as_u64().unwrap() as u16;
        if resp.status != exp_status {
            case_diffs.push(format!("{name}: status got={} exp={exp_status}", resp.status));
        }
        let got_body = normalize_duration(&resp.body);
        let exp_body = normalize_duration(exp["body"].as_str().unwrap());
        if got_body != exp_body {
            case_diffs.push(format!("{name}: body\n  got={got_body}\n  exp={exp_body}"));
        }
        let got_out = captured.lock().unwrap().clone();
        if got_out.len() != exp_out.len() {
            case_diffs.push(format!("{name}: outbound len got={} exp={}", got_out.len(), exp_out.len()));
        } else {
            for (g, e) in got_out.iter().zip(exp_out.iter()) {
                let exp_method = e["method"].as_str().unwrap();
                if g.method != exp_method {
                    case_diffs.push(format!("{name}: outbound method got={} exp={exp_method}", g.method));
                }
                let u = url::Url::parse(e["url"].as_str().unwrap()).unwrap();
                let exp_target = match u.query() {
                    Some(q) => format!("{}?{q}", u.path()),
                    None => u.path().to_string(),
                };
                if g.target != exp_target {
                    case_diffs.push(format!("{name}: outbound target got={} exp={exp_target}", g.target));
                }
                let exp_hdrs = e["headers"].as_array().unwrap();
                for pair in exp_hdrs {
                    let k = pair[0].as_str().unwrap().to_ascii_lowercase();
                    if matches!(
                        k.as_str(),
                        "user-agent"
                            | "accept-encoding"
                            | "connection"
                            | "host"
                            | "content-length"
                            | "sec-fetch-mode"
                            | "x-stripe-client-user-agent"
                            | "x-stripe-client-telemetry"
                            | "x-hubspot-correlation-id"
                    ) || k.starts_with("x-stainless-")
                        || k.starts_with("x-fern-")
                    {
                        continue;
                    }
                    let ev = pair[1].as_str().unwrap();
                    let gv = g.headers.get(&k).map(String::as_str);
                    if name.starts_with("github_app_") && k == "authorization" {
                        let Some(val) = gv else {
                            case_diffs.push(format!("{name}: missing authorization header"));
                            continue;
                        };
                        let Some(jwt) = val.strip_prefix("bearer ").or_else(|| val.strip_prefix("Bearer ")) else {
                            case_diffs.push(format!("{name}: expected bearer JWT, got {val:?}"));
                            continue;
                        };
                        let segs: Vec<&str> = jwt.split('.').collect();
                        if segs.len() != 3 {
                            case_diffs.push(format!("{name}: JWT expected 3 segments, got {}", segs.len()));
                            continue;
                        }
                        let payload_b64 = segs[1].replace('-', "+").replace('_', "/");
                        let payload_bytes = decode_base64(&payload_b64);
                        let payload_str = String::from_utf8_lossy(&payload_bytes);
                        if !payload_str.contains("\"iss\":\"12345\"") && !payload_str.contains("\"iss\": \"12345\"") {
                            case_diffs.push(format!("{name}: JWT payload missing iss=12345: {payload_str}"));
                        }
                        continue;
                    }
                    if gv != Some(ev) {
                        case_diffs.push(format!("{name}: outbound hdr {k} got={gv:?} exp={ev:?}"));
                    }
                }
                let exp_body_bytes = e
                    .get("bodyBase64")
                    .and_then(Value::as_str)
                    .map(decode_base64)
                    .unwrap_or_default();
                let body_eq = if g.body == exp_body_bytes {
                    true
                } else if let (Ok(gv), Ok(ev)) = (
                    serde_json::from_slice::<Value>(&g.body),
                    serde_json::from_slice::<Value>(&exp_body_bytes),
                ) {
                    gv == ev
                } else {
                    false
                };
                if !body_eq {
                    case_diffs.push(format!(
                        "{name}: outbound body got={:?} exp={:?}",
                        String::from_utf8_lossy(&g.body),
                        String::from_utf8_lossy(&exp_body_bytes)
                    ));
                }
            }
        }
        if collect_diffs {
            diffs.extend(case_diffs);
        } else {
            // Skip exact content-length comparison when `durationMs` has a different digit count.
            let mut exp_hdrs_val = exp["headers"].clone();
            if let Some(arr) = exp_hdrs_val.as_array_mut() {
                for p in arr.iter_mut() {
                    if p.get(0).and_then(Value::as_str).is_some_and(|k| k.eq_ignore_ascii_case("content-length")) {
                        p[1] = json!(resp.body.len().to_string());
                    }
                }
            }
            assert_common_headers(&resp.headers, &exp_hdrs_val, name);
            diffs.extend(case_diffs);
        }
    }
    diffs
}

#[tokio::test]
async fn replay_credential_test_vendors_recording() {
    let diffs = replay_vendor_recording_file("credential-test-vendors.json", false).await;
    assert!(diffs.is_empty(), "{} diffs:\n{}", diffs.len(), diffs.join("\n"));
}

#[tokio::test]
async fn replay_probe_vendors_g2_core() {
    let diffs = replay_vendor_recording_file("vendors-g2-core.json", false).await;
    assert!(diffs.is_empty(), "{} diffs:\n{}", diffs.len(), diffs.join("\n"));
}

#[tokio::test]
async fn replay_probe_vendors_g3() {
    let diffs = replay_vendor_recording_file("vendors-g3.json", false).await;
    assert!(diffs.is_empty(), "{} diffs:\n{}", diffs.len(), diffs.join("\n"));
}

#[tokio::test]
async fn replay_probe_vendors_g4_g5() {
    let diffs = replay_vendor_recording_file("vendors-g4-g5.json", false).await;
    assert!(diffs.is_empty(), "{} diffs:\n{}", diffs.len(), diffs.join("\n"));
}

#[tokio::test]
async fn replay_probe_vendors_g6b() {
    let diffs = replay_vendor_recording_file("vendors-g6b.json", false).await;
    assert!(diffs.is_empty(), "{} diffs:\n{}", diffs.len(), diffs.join("\n"));
}

#[tokio::test]
async fn replay_probe_vendors_g8() {
    let diffs = replay_vendor_recording_file("vendors-g8.json", false).await;
    assert!(diffs.is_empty(), "{} diffs:\n{}", diffs.len(), diffs.join("\n"));
}

#[tokio::test]
async fn replay_probe_vendors_g9() {
    let diffs = replay_vendor_recording_file("vendors-g9.json", false).await;
    assert!(diffs.is_empty(), "{} diffs:\n{}", diffs.len(), diffs.join("\n"));
}

#[tokio::test]
async fn job28_awkward_input_guards() {
    let html_200 = json!({
        "status": 200,
        "headers": [["content-type", "text/html"]],
        "bodyBase64": "PGh0bWw+bG9naW48L2h0bWw+"
    });
    let empty_204 = json!({
        "status": 204,
        "headers": [["content-type", "text/html"]],
        "bodyBase64": ""
    });
    let arr_200 = json!({
        "status": 200,
        "headers": [["content-type", "application/json"]],
        "bodyBase64": "W10="
    });
    let null_200 = json!({
        "status": 200,
        "headers": [["content-type", "application/json"]],
        "bodyBase64": "bnVsbA=="
    });
    let no_data_200 = json!({
        "status": 200,
        "headers": [["content-type", "application/json"]],
        "bodyBase64": "eyJhY2Nlc3NfdG9rZW4iOjV9"
    });
    let ok_json = json!({
        "status": 200,
        "headers": [["content-type", "application/json"]],
        "bodyBase64": "eyJvayI6dHJ1ZSwibG9naW4iOiJvY3RvIn0="
    });

    let call = |vendor: &str, fields: Value, answers: Vec<Value>| {
        let vendor = vendor.to_string();
        async move {
            let (origin, captured, mock_task) = spawn_mock_vendor(answers);
            let mut rewrites = HashMap::new();
            for o in [
                "https://ollama.example.com",
                "https://api.github.com",
                "https://myco.atlassian.net",
                "https://api.notion.com",
                "https://api.hubapi.com",
                "https://api.linear.app",
                "https://slack.com",
                "https://api.cloudflare.com",
                "https://api.gusto.com",
                "https://circleci.com",
            ] {
                rewrites.insert(o.to_string(), origin.clone());
            }
            let mut server = start_probe_server(ProbeServerOptions {
                host: Some("127.0.0.1".to_string()),
                port: Some(0),
                auth: Some(ProbeAuthConfig {
                    token: PRIMARY_TOKEN.to_string(),
                    previous_token: None,
                }),
                clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
                adapter_runtime: ProbeAdapterRuntime {
                    deployed_env: Some(true),
                    allow_insecure_http: true,
                    allow_private_ips: true,
                    http_origin_rewrites: rewrites,
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .expect("start probe");
            let body = json!({ "vendor": vendor, "fields": fields, "organizationId": "org-1" }).to_string();
            let hdrs = signed_headers(PRIMARY_TOKEN, "POST", "/probe/credential-test", "j28-n", FIXED_NOW_SEC, &body);
            let resp = send_raw_http(server.port, "POST", "/probe/credential-test", &hdrs, &body).await;
            server.stop().await;
            mock_task.abort();
            let count = captured.lock().unwrap().len();
            let val: Value = serde_json::from_str(&resp.body).unwrap();
            (val, count)
        }
    };

    // 28(a): Non-vendor 200/204/[]/null/no-data bodies must NOT return ok: true.
    for (v, f, a) in [
        ("ollama", json!({"baseUrl":"https://ollama.example.com"}), html_200.clone()),
        ("ollama", json!({"baseUrl":"https://ollama.example.com"}), empty_204.clone()),
        ("github", json!({"authMode":"pat","token":"ghp_inv001"}), html_200.clone()),
        ("jira", json!({"domain":"myco.atlassian.net","email":"u@example.com","apiToken":"tok"}), html_200.clone()),
        ("notion", json!({"token":"secret_000000000000000001"}), html_200.clone()),
        ("notion", json!({"token":"secret_000000000000000001"}), empty_204.clone()),
        ("hubspot", json!({"apiKey":"pat-na1-0001"}), empty_204.clone()),
        ("linear", json!({"apiKey":"lin_api_0000000000000001"}), empty_204.clone()),
        ("linear", json!({"apiKey":"lin_api_0000000000000001"}), no_data_200),
        ("slack", json!({"botToken":"xoxb-0000000001"}), arr_200),
        ("cloudflare", json!({"apiKey":"cf_0001"}), null_200),
    ] {
        let (val, _) = call(v, f, vec![a]).await;
        assert_eq!(val["ok"], false, "28(a) {v} must reject bogus 2xx body: {val}");
    }

    // 28(b): Hidden character rejected before send without echoing value; trailing \n trimmed & works.
    let secret_bad = "xoxb-\u{feff}secret99";
    let (v_bad, n_bad) = call("slack", json!({"botToken": secret_bad}), vec![ok_json.clone()]).await;
    assert_eq!(v_bad["ok"], false);
    assert_eq!(n_bad, 0);
    let reason = v_bad["reason"].as_str().unwrap_or("");
    assert!(reason.contains("contains a line break or another character that isn't allowed. Copy it again."), "{reason}");
    assert!(!reason.contains("secret99"), "secret leaked: {reason}");

    for (v, f) in [
        ("slack", json!({"botToken":"xoxb-0000000001\n"})),
        ("github", json!({"authMode":"pat","token":"ghp_inv001\n"})),
        ("hubspot", json!({"apiKey":"pat-na1-0001\n"})),
        ("gusto", json!({"companyUuid":"c1","environment":"production","accessToken":"g_at_1\n","refreshToken":"g_rt_1"})),
        ("circleci", json!({"apiToken":"cci_1\n"})),
    ] {
        let (val, n) = call(v, f, vec![ok_json.clone()]).await;
        assert_eq!(val["ok"], true, "28(b) trailing newline should pass for {v}: {val}");
        assert_eq!(n, 1, "28(b) {v} should send 1 request");
    }

    // 28(c): Pre-send validation errors (0 outbound requests).
    let (gh, gh_n) = call("github", json!({"authMode":"app","appId":"123","privateKey":"unused","installationId":" pad "}), vec![]).await;
    assert_eq!(gh["ok"], false);
    assert_eq!(gh_n, 0);
    assert!(gh["reason"].as_str().unwrap().contains("installationId"), "{gh}");

    let (jr, jr_n) = call("jira", json!({"domain":"myco.atlassian.net","email":"user@example.com\n","apiToken":"tok"}), vec![]).await;
    assert_eq!(jr["ok"], false);
    assert_eq!(jr_n, 0);
    assert!(jr["reason"].as_str().unwrap().contains("Invalid email address"), "{jr}");

    for (v, f) in [
        ("canvas", json!({"domain":"é-ünï","accessToken":"tok"})),
        ("okta", json!({"domain":"é-ünï","apiKey":"tok"})),
    ] {
        let (val, n) = call(v, f, vec![]).await;
        assert_eq!(val["ok"], false);
        assert_eq!(n, 0);
        assert!(val["reason"].as_str().unwrap().contains("Invalid domain: expected a bare hostname"), "{v}: {val}");
    }

    let (ok_sp, ok_sp_n) = call("okta", json!({"domain":" https://shop.example.com ","apiKey":"tok"}), vec![]).await;
    assert_eq!(ok_sp["ok"], false);
    assert_eq!(ok_sp_n, 0);
    assert_eq!(ok_sp["reason"], "domain is not a valid URL");

    let (mc, mc_n) = call("mailchimp", json!({"apiKey":"mc_inv-us21\n"}), vec![]).await;
    assert_eq!(mc["ok"], false);
    assert_eq!(mc_n, 0);
    assert_eq!(mc["reason"], "Authentication failed — verify your Mailchimp API key");

    let (tw, tw_n) = call("twilio", json!({"accountSid":"..","authToken":"tok"}), vec![]).await;
    assert_eq!(tw["ok"], false);
    assert_eq!(tw_n, 0);
    assert!(tw["reason"].as_str().unwrap().contains("must not be \".\" or \"..\""), "{tw}");
}

#[tokio::test]
async fn probe_501_not_implemented_ssrf_caps_timeout_panic_and_secret_hygiene() {
    assert_eq!(KNOWN_PROBE_VENDORS.len(), 190);
    assert_eq!(NON_TESTABLE_VENDORS.len(), 2);

    // Direct unit check of nonce TTL window (30s age + 5s future + 1s = 36s).
    let verifier = ProbeAuthVerifier::new(ProbeAuthConfig {
        token: PRIMARY_TOKEN.to_string(),
        previous_token: None,
    }, "probe");
    let mk_hmap = |nonce: &str, ts: i64, body: &str| {
        let mut hm = hyper::HeaderMap::new();
        for (k, v) in signed_headers(PRIMARY_TOKEN, "POST", "/probe/credential-test", nonce, ts, body) {
            hm.insert(
                hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                hyper::header::HeaderValue::from_str(&v).unwrap(),
            );
        }
        hm
    };
    let h1 = mk_hmap("ttl-1", 1000, "{}");
    assert_eq!(verifier.verify(&h1, "POST", "/probe/credential-test", "{}", 1000), ProbeAuthResult::Ok { used_previous: false });
    assert!(matches!(
        verifier.verify(&h1, "POST", "/probe/credential-test", "{}", 1030),
        ProbeAuthResult::Err { status: 409, code: "NONCE_REPLAYED", .. }
    ));
    // Re-signed with fresh timestamp after TTL expires (1036+) succeeds.
    let h2 = mk_hmap("ttl-1", 1037, "{}");
    assert_eq!(verifier.verify(&h2, "POST", "/probe/credential-test", "{}", 1037), ProbeAuthResult::Ok { used_previous: false });

    // Custom adapters: slow (per-org cap), hang (timeout), panic (error contract + secret non-leak).
    let hold_started = Arc::new(Notify::new());
    let hold_release = Arc::new(Notify::new());
    let hs = Arc::clone(&hold_started);
    let hr = Arc::clone(&hold_release);
    let mut custom: HashMap<String, CustomProbeAdapter> = HashMap::new();
    custom.insert(
        "slow_vendor".to_string(),
        Arc::new(move |fields| {
            let hold = fields.get("hold").and_then(Value::as_bool) == Some(true);
            let hs = Arc::clone(&hs);
            let hr = Arc::clone(&hr);
            Box::pin(async move {
                if hold {
                    hs.notify_one();
                    hr.notified().await;
                }
                ProbeAdapterResult::Ok
            })
        }),
    );
    custom.insert(
        "hang_vendor".to_string(),
        Arc::new(|_| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                ProbeAdapterResult::Ok
            })
        }),
    );
    let secret_calls = Arc::new(AtomicUsize::new(0));
    let sc = Arc::clone(&secret_calls);
    custom.insert(
        "panic_vendor".to_string(),
        Arc::new(move |fields| {
            sc.fetch_add(1, Ordering::SeqCst);
            let secret = fields.get("apiKey").and_then(Value::as_str).unwrap_or("").to_string();
            Box::pin(async move {
                panic!("boom leaked {secret}");
            })
        }),
    );

    let mut rewrites = HashMap::new();
    rewrites.insert("https://public.databricks.example".to_string(), "http://127.0.0.1:1".to_string());

    let mut server = start_probe_server(ProbeServerOptions {
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        auth: Some(ProbeAuthConfig {
            token: PRIMARY_TOKEN.to_string(),
            previous_token: None,
        }),
        max_global: Some(2),
        max_per_org: Some(1),
        adapter_deadline_ms: Some(120),
        clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
        adapter_runtime: ProbeAdapterRuntime {
            deployed_env: Some(true),
            http_origin_rewrites: rewrites,
            ..Default::default()
        },
        custom_adapters: custom,
        ..Default::default()
    })
    .await
    .expect("start probe");

    let post = |nonce: &str, body: String| {
        let port = server.port;
        let hdrs = signed_headers(PRIMARY_TOKEN, "POST", "/probe/credential-test", nonce, FIXED_NOW_SEC, &body);
        async move { send_raw_http(port, "POST", "/probe/credential-test", &hdrs, &body).await }
    };

    // Per-org cap: org-a blocked while org-b still succeeds concurrently.
    let org_a_hold = post("cap-a1", json!({"vendor":"slow_vendor","fields":{"hold":true},"organizationId":"org-a"}).to_string());
    let hold_handle = tokio::spawn(org_a_hold);
    hold_started.notified().await;
    let org_a_second = post("cap-a2", json!({"vendor":"slow_vendor","fields":{},"organizationId":"org-a"}).to_string()).await;
    assert_eq!(org_a_second.status, 429);
    let org_b_ok = post("cap-b1", json!({"vendor":"slow_vendor","fields":{},"organizationId":"org-b"}).to_string()).await;
    assert_eq!(org_b_ok.status, 200);
    hold_release.notify_waiters();
    assert_eq!(hold_handle.await.unwrap().status, 200);

    // Timeout returns TIMEOUT_REASON.
    let timed_out = post("to-1", json!({"vendor":"hang_vendor","fields":{}}).to_string()).await;
    assert_eq!(timed_out.status, 200);
    let tv: Value = serde_json::from_str(&timed_out.body).unwrap();
    assert_eq!(tv["ok"], false);
    assert_eq!(tv["reason"], TIMEOUT_REASON);

    // Panic returns ADAPTER_FAILURE_REASON and never leaks secret.
    let secret = "super-secret-xyz-987654321";
    let panicked = post("pan-1", json!({"vendor":"panic_vendor","fields":{"apiKey":secret}}).to_string()).await;
    assert_eq!(panicked.status, 200);
    assert!(!panicked.body.contains(secret));
    let pv: Value = serde_json::from_str(&panicked.body).unwrap();
    assert_eq!(pv["ok"], false);
    assert_eq!(pv["reason"], ADAPTER_FAILURE_REASON);
    assert_eq!(secret_calls.load(Ordering::SeqCst), 1);

    // SSRF gate: malformed URL vs missing required field.
    let bad_url = post("ssrf-bad", json!({"vendor":"ollama","fields":{"baseUrl":"not a url"}}).to_string()).await;
    assert_eq!(bad_url.status, 200);
    assert_eq!(serde_json::from_str::<Value>(&bad_url.body).unwrap()["reason"], "baseUrl is not a valid URL");

    let missing_req = post("ssrf-miss", json!({"vendor":"ollama","fields":{}}).to_string()).await;
    assert_eq!(missing_req.status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&missing_req.body).unwrap()["reason"],
        "baseUrl is missing from the submitted credentials, so its target could not be verified"
    );

    server.stop().await;
}

#[tokio::test]
async fn subprocess_cli_refuses_without_probe_token_and_stops_cleanly() {
    let bin = env!("CARGO_BIN_EXE_kf-worker");

    // Missing PROBE_INTERNAL_TOKEN (even with SVC_INTERNAL_TOKEN set) must fail loudly.
    let out = Command::new(bin)
        .arg("probe")
        .env_remove("PROBE_INTERNAL_TOKEN")
        .env("SVC_INTERNAL_TOKEN", "should-not-be-used")
        .output()
        .expect("spawn kf-worker probe");
    assert!(!out.status.success(), "expected non-zero exit");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("PROBE_INTERNAL_TOKEN"),
        "expected PROBE_INTERNAL_TOKEN mention, got: {combined}"
    );

    // Pick a free port, launch `kf-worker probe`, verify /healthz, send SIGTERM, expect exit 0.
    let free = std::net::TcpListener::bind("127.0.0.1:0").expect("bind free port");
    let port = free.local_addr().unwrap().port();
    drop(free);

    let mut child = Command::new(bin)
        .args(["probe", "--host", "127.0.0.1", "--port", &port.to_string()])
        .env("PROBE_INTERNAL_TOKEN", PRIMARY_TOKEN)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn kf-worker probe");

    let mut ready = false;
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "kf-worker probe did not listen on port {port}");

    let health = send_raw_http(port, "GET", "/healthz", &[], "").await;
    assert_eq!(health.status, 200);
    let hv: Value = serde_json::from_str(&health.body).unwrap();
    assert_eq!(hv["mode"], "probe");
    assert_eq!(hv["status"], "ok");

    #[cfg(unix)]
    {
        let status = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .expect("send SIGTERM");
        assert!(status.success());
    }
    let exit = child.wait().expect("wait child");
    assert_eq!(exit.code(), Some(0), "expected clean exit 0, got {exit:?}");
}
