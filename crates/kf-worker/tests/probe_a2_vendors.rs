//! Job 10 (agent2) — Replay tests for all 28 G6a (10) + G7 (18) probe adapters
//! against recorded Node fixtures (`vendors-g6a.json`, `vendors-g7.json`), plus
//! real hanging-TCP-server deadline and secret-redaction checks.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use kf_worker::probe::{start_probe_server, ProbeAuthConfig, ProbeServerOptions, TIMEOUT_REASON};
use kf_worker::probe_adapters::ProbeAdapterRuntime;
use kf_worker::svc_client::sign_internal_request_v2;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const FIXED_NOW_SEC: i64 = 1_767_225_600; // 2026-01-01T00:00:00.000Z
const PRIMARY_TOKEN: &str = "probe-rec-secret-invented-0001";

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
    body: String,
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
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    }
                }
            };
            let Some(head_end) = header_end else {
                continue;
            };
            let head_text = String::from_utf8_lossy(&buf[..head_end - 4]).to_string();
            let mut lines = head_text.split("\r\n");
            let req_line = lines.next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            let mut hdrs = HashMap::new();
            let mut content_len = 0usize;
            for l in lines {
                if let Some((k, v)) = l.split_once(':') {
                    let lk = k.trim().to_ascii_lowercase();
                    let lv = v.trim().to_string();
                    if lk == "content-length" {
                        content_len = lv.parse().unwrap_or(0);
                    }
                    hdrs.insert(lk, lv);
                }
            }
            while buf.len() - head_end < content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let body_bytes = &buf[head_end..head_end + content_len.min(buf.len() - head_end)];
            let body = String::from_utf8_lossy(body_bytes).to_string();

            cap_c.lock().unwrap().push(CapturedOutbound {
                method,
                target,
                headers: hdrs,
                body,
            });
            let ans = q.lock().unwrap().pop_front();
            let Some(ans) = ans else {
                let _ = stream
                    .write_all(b"HTTP/1.1 500 Err\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
                continue;
            };
            if ans.get("error").is_some() || ans.get("networkError").is_some() {
                drop(stream);
                continue;
            }
            let status = ans.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
            let resp_body = ans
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
                "HTTP/1.1 {status} \r\n{resp_hdrs}content-length: {}\r\nconnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.flush().await;
        }
    });
    (origin, captured, task)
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
                "cache-control" | "content-type" | "x-content-type-options"
            )
        })
        .cloned()
        .collect();
    let exp_filtered: Vec<(String, String)> = exp_map
        .into_iter()
        .filter(|(k, _)| k != "content-length")
        .collect();
    assert_eq!(actual_filtered, exp_filtered, "{case_name}: response headers mismatch");
}

async fn replay_file(file: &str, expected_count: usize) {
    let rec = load_recording(file);
    let cases = rec["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), expected_count, "{file}: case count");

    let mut replayed = 0usize;
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let answers = case["preparedAnswers"].as_array().cloned().unwrap_or_default();
        let exp_out = case["outboundRequests"].as_array().cloned().unwrap_or_default();
        let (origin, captured, mock_task) = spawn_mock_vendor(answers);

        let mut rewrites = HashMap::new();
        for public_origin in [
            "https://api-na.myconnectwise.net",
            "https://es.example.com:9200",
            "https://shop.example.com",
        ] {
            rewrites.insert(public_origin.to_string(), origin.clone());
        }
        for eo in &exp_out {
            let u = url::Url::parse(eo["url"].as_str().unwrap()).expect("valid outbound url");
            rewrites.insert(u.origin().ascii_serialization(), origin.clone());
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

        let exp = &case["response"];
        assert_eq!(resp.status, exp["status"].as_u64().unwrap() as u16, "{file}:{name}");
        assert_common_headers(&resp.headers, &exp["headers"], &format!("{file}:{name}"));
        assert_eq!(
            normalize_duration(&resp.body),
            normalize_duration(exp["body"].as_str().unwrap()),
            "{file}:{name}: body mismatch"
        );

        let got_out = captured.lock().unwrap().clone();
        assert_eq!(got_out.len(), exp_out.len(), "{file}:{name}: outbound count mismatch");
        for (g, e) in got_out.iter().zip(exp_out.iter()) {
            assert_eq!(g.method, e["method"].as_str().unwrap(), "{file}:{name}: method");
            let u = url::Url::parse(e["url"].as_str().unwrap()).unwrap();
            let exp_target = match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_string(),
            };
            assert_eq!(g.target, exp_target, "{file}:{name}: target");
            if let Some(hdrs_arr) = e["headers"].as_array() {
                for pair in hdrs_arr {
                    let k = pair[0].as_str().unwrap().to_ascii_lowercase();
                    let ev = pair[1].as_str().unwrap();
                    assert_eq!(
                        g.headers.get(&k).map(String::as_str),
                        Some(ev),
                        "{file}:{name}: outbound header {k}"
                    );
                }
            }
            if let Some(exp_body_b64) = e.get("bodyBase64").and_then(Value::as_str) {
                let exp_body = String::from_utf8(decode_base64(exp_body_b64)).unwrap_or_default();
                assert_eq!(g.body, exp_body, "{file}:{name}: outbound body");
            }
        }
        replayed += 1;
    }
    println!("PROBE_REPLAY_OK: {file} ({replayed}/{expected_count} cases)");
}

#[tokio::test]
async fn replay_g6a_and_g7_probe_recordings() {

    replay_file("vendors-g6a.json", 88).await;
    replay_file("vendors-g7.json", 152).await;
}

#[tokio::test]
async fn probe_g6a_g7_hanging_server_deadline_and_secret_redaction() {
    let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_port = hang_listener.local_addr().unwrap().port();
    let hang_task = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((s, _)) = hang_listener.accept().await {
            sockets.push(s);
        }
    });

    let mut rewrites = HashMap::new();
    rewrites.insert(
        "https://api-ssl.bitly.com".to_string(),
        format!("http://127.0.0.1:{hang_port}"),
    );

    let mut server = start_probe_server(ProbeServerOptions {
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        auth: Some(ProbeAuthConfig {
            token: PRIMARY_TOKEN.to_string(),
            previous_token: None,
        }),
        adapter_deadline_ms: Some(150),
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
    .unwrap();

    let body = json!({
        "vendor": "bitly",
        "fields": { "apiKey": "bitly_never_leak_987654321" },
        "organizationId": "org-1"
    })
    .to_string();
    let hdrs = signed_headers(PRIMARY_TOKEN, "POST", "/probe/credential-test", "hang-1", FIXED_NOW_SEC, &body);
    let resp = send_raw_http(server.port, "POST", "/probe/credential-test", &hdrs, &body).await;
    server.stop().await;
    hang_task.abort();

    assert_eq!(resp.status, 200);
    assert!(!resp.body.contains("bitly_never_leak_987654321"));
    let parsed: Value = serde_json::from_str(&resp.body).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["reason"], TIMEOUT_REASON);

    // Secret echoed in a 500 body (redactBody path: cohere / woocommerce) must never appear in reason.
    let secret = "co_super_secret_echo_token_0000000000000001";
    let err_json = json!({ "message": format!("bad key {secret}") });
    let err_b64 = {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = err_json.to_string().into_bytes();
        let mut s = String::new();
        for ch in bytes.chunks(3) {
            let n = ((ch[0] as u32) << 16)
                | ((*ch.get(1).unwrap_or(&0) as u32) << 8)
                | (*ch.get(2).unwrap_or(&0) as u32);
            s.push(T[((n >> 18) & 63) as usize] as char);
            s.push(T[((n >> 12) & 63) as usize] as char);
            s.push(if ch.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
            s.push(if ch.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
        }
        s
    };
    let (origin, _cap, mock_task) = spawn_mock_vendor(vec![json!({
        "status": 500,
        "headers": [["content-type", "application/json"]],
        "bodyBase64": err_b64
    })]);
    let mut rw2 = HashMap::new();
    rw2.insert("https://api.cohere.com".to_string(), origin);
    let mut srv2 = start_probe_server(ProbeServerOptions {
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
            http_origin_rewrites: rw2,
            ..Default::default()
        },
        ..Default::default()
    })
    .await
    .unwrap();
    let b2 = json!({ "vendor": "cohere", "fields": { "apiKey": secret }, "organizationId": "org-1" }).to_string();
    let h2 = signed_headers(PRIMARY_TOKEN, "POST", "/probe/credential-test", "red-1", FIXED_NOW_SEC, &b2);
    let r2 = send_raw_http(srv2.port, "POST", "/probe/credential-test", &h2, &b2).await;
    srv2.stop().await;
    mock_task.abort();

    assert_eq!(r2.status, 200);
    assert!(!r2.body.contains(secret), "secret leaked in response: {}", r2.body);
    let p2: Value = serde_json::from_str(&r2.body).unwrap();
    assert_eq!(p2["ok"], false);
}

#[tokio::test]
async fn probe_job26_awkward_inputs() {
    // 26(a): Hidden characters in header-sent keys fail cleanly without sending or echoing.
    let (origin, captured, mock_task) = spawn_mock_vendor(vec![
        // For trailing-newline test (bitly ok).
        json!({ "status": 200, "headers": [["content-type", "application/json"]], "bodyBase64": "eyJsb2dpbiI6ImRlbW8ifQ==" }),
        json!({ "status": 200, "headers": [["content-type", "application/json"]], "bodyBase64": "eyJsb2dpbiI6ImRlbW8ifQ==" }),
    ]);
    let mut rewrites = HashMap::new();
    rewrites.insert("https://api-ssl.bitly.com".to_string(), origin.clone());
    rewrites.insert("https://api-na.myconnectwise.net".to_string(), origin.clone());
    rewrites.insert("https://shop.example.com".to_string(), origin.clone());

    let mut srv = start_probe_server(ProbeServerOptions {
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
    .unwrap();

    let call = |nonce: &str, vendor: &str, fields: Value| {
        let port = srv.port;
        let body = json!({ "vendor": vendor, "fields": fields, "organizationId": "org-1" }).to_string();
        let hdrs = signed_headers(PRIMARY_TOKEN, "POST", "/probe/credential-test", nonce, FIXED_NOW_SEC, &body);
        async move {
            let resp = send_raw_http(port, "POST", "/probe/credential-test", &hdrs, &body).await;
            assert_eq!(resp.status, 200);
            serde_json::from_str::<Value>(&resp.body).unwrap()
        }
    };

    // 26(a): bad characters rejected before sending, never echoed.
    for (i, bad) in ["s3cr3t\nmore", "s3cr3t\x00more", "\u{feff}s3cr3t", "s3cr3t\u{2028}"].iter().enumerate() {
        let p = call(&format!("j26a-bad-{i}"), "bitly", json!({ "apiKey": bad })).await;
        assert_eq!(p["ok"], false);
        let reason = p["reason"].as_str().unwrap();
        assert!(reason.contains("access token"), "unexpected field label: {reason}");
        assert!(reason.contains("contains a line break or another character"), "unexpected reason: {reason}");
        assert!(!reason.contains("s3cr3t"), "value leaked in reason: {reason}");
    }
    let p_cw = call(
        "j26a-cw",
        "connectwise",
        json!({
            "clientId": "cw_hidden\nsecret",
            "companyId": "acme",
            "publicKey": "pub",
            "privateKey": "priv",
            "siteUrl": "api-na.myconnectwise.net"
        }),
    )
    .await;
    assert_eq!(p_cw["ok"], false);
    assert!(p_cw["reason"].as_str().unwrap().contains("client ID"));
    assert!(!p_cw["reason"].as_str().unwrap().contains("cw_hidden"));
    assert_eq!(captured.lock().unwrap().len(), 0, "no outbound request may be sent on bad header char");

    // 26(a): trailing \n and \r\n are trimmed and succeed.
    let p_nl = call("j26a-nl", "bitly", json!({ "apiKey": "bitly_trailing_ok\n" })).await;
    assert_eq!(p_nl["ok"], true, "trailing \\n should succeed: {p_nl}");
    let p_crlf = call("j26a-crlf", "bitly", json!({ "apiKey": "bitly_trailing_ok\r\n" })).await;
    assert_eq!(p_crlf["ok"], true, "trailing \\r\\n should succeed: {p_crlf}");
    let out_after_trim = captured.lock().unwrap().len();
    assert_eq!(out_after_trim, 2);

    // 26(b): user:pass@ and /../ refused for elasticsearch & woocommerce with 0 outbound requests.
    for (nonce, vendor, fields, expect_sub) in [
        ("j26b-es-up", "elasticsearch", json!({ "baseUrl": "https://u:p@shop.example.com", "username": "e", "password": "p" }), "not reachable"),
        ("j26b-es-dd", "elasticsearch", json!({ "baseUrl": "https://shop.example.com/../x", "username": "e", "password": "p" }), "must not have \".\" or \"..\""),
        ("j26b-wc-up", "woocommerce", json!({ "storeUrl": "https://u:p@shop.example.com", "consumerKey": "ck", "consumerSecret": "cs" }), "not reachable"),
        ("j26b-wc-dd", "woocommerce", json!({ "storeUrl": "https://shop.example.com/../x", "consumerKey": "ck", "consumerSecret": "cs" }), "must not have \".\" or \"..\""),
    ] {
        let p = call(nonce, vendor, fields).await;
        assert_eq!(p["ok"], false, "{nonce} must fail: {p}");
        let reason = p["reason"].as_str().unwrap();
        assert!(reason.contains(expect_sub), "{nonce}: expected {expect_sub:?} in {reason:?}");
    }

    // 26(c) / Job 27: invalid URLs say "not a valid URL" for connectwise, elasticsearch, woocommerce.
    // Trailing/leading space around full URLs makes `"{url}/"` invalid in WHATWG URL parsing, so
    // elasticsearch & woocommerce still fail with 0 outbound requests.
    for (nonce, vendor, fields) in [
        ("j26c-cw-v6", "connectwise", json!({ "clientId": "c", "companyId": "a", "publicKey": "p", "privateKey": "s", "siteUrl": "https://[::1" })),
        ("j26c-cw-sp", "connectwise", json!({ "clientId": "c", "companyId": "a", "publicKey": "p", "privateKey": "s", "siteUrl": " api-na.myconnectwise.net " })),
        ("j26c-es-v6", "elasticsearch", json!({ "baseUrl": "https://[::1", "username": "e", "password": "p" })),
        ("j26c-wc-v6", "woocommerce", json!({ "storeUrl": "https://[::1", "consumerKey": "ck", "consumerSecret": "cs" })),
    ] {
        let p = call(nonce, vendor, fields).await;
        assert_eq!(p["ok"], false, "{nonce} must fail: {p}");
        let reason = p["reason"].as_str().unwrap();
        assert!(reason.contains("not a valid URL"), "{nonce}: expected 'not a valid URL' in {reason:?}");
    }
    for (nonce, vendor, fields) in [
        ("j26c-es-sp", "elasticsearch", json!({ "baseUrl": " https://shop.example.com ", "username": "e", "password": "p" })),
        ("j26c-wc-sp", "woocommerce", json!({ "storeUrl": " https://shop.example.com ", "consumerKey": "ck", "consumerSecret": "cs" })),
    ] {
        let p = call(nonce, vendor, fields).await;
        assert_eq!(p["ok"], false, "{nonce} must fail: {p}");
    }

    assert_eq!(captured.lock().unwrap().len(), out_after_trim, "26(b)/(c) must send 0 outbound requests");
    srv.stop().await;
    mock_task.abort();
}

#[tokio::test]
async fn probe_job27_trailing_newline_urls_and_basic_untrimmed() {
    let ok_json = json!({
        "status": 200,
        "headers": [["content-type", "application/json"]],
        "bodyBase64": "eyJvayI6dHJ1ZX0="
    });
    let shopware_ok = json!({
        "status": 200,
        "headers": [["content-type", "application/json"]],
        "bodyBase64": "eyJhY2Nlc3NfdG9rZW4iOiJzd190b2tfMSJ9"
    });
    let (origin, captured, mock_task) = spawn_mock_vendor(vec![
        ok_json.clone(),     // elasticsearch trailing \n
        ok_json.clone(),     // woocommerce trailing \n
        ok_json.clone(),     // connectwise trailing \n
        ok_json.clone(),     // gitlab trailing \n
        ok_json.clone(),     // splunk trailing \n
        shopware_ok,         // shopware trailing \n
        ok_json.clone(),     // docusign trailing \n
        ok_json.clone(),     // ollama trailing \n
        ok_json.clone(),     // okta trailing \n
        ok_json,             // elasticsearch Basic password NOT trimmed
    ]);
    let mut rewrites = HashMap::new();
    for host in [
        "https://shop.example.com",
        "https://api-na.myconnectwise.net",
        "https://gitlab.example.com",
        "https://splunk.example.com",
        "https://demo.docusign.net",
        "https://ollama.example.com",
        "https://acme.okta.com",
    ] {
        rewrites.insert(host.to_string(), origin.clone());
    }

    let mut srv = start_probe_server(ProbeServerOptions {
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
    .unwrap();

    let call = |nonce: &str, vendor: &str, fields: Value| {
        let port = srv.port;
        let body = json!({ "vendor": vendor, "fields": fields, "organizationId": "org-1" }).to_string();
        let hdrs = signed_headers(PRIMARY_TOKEN, "POST", "/probe/credential-test", nonce, FIXED_NOW_SEC, &body);
        async move {
            let resp = send_raw_http(port, "POST", "/probe/credential-test", &hdrs, &body).await;
            assert_eq!(resp.status, 200);
            serde_json::from_str::<Value>(&resp.body).unwrap()
        }
    };

    for (nonce, vendor, fields) in [
        ("j27-es", "elasticsearch", json!({ "baseUrl": "https://shop.example.com/\n", "username": "e", "password": "p" })),
        ("j27-wc", "woocommerce", json!({ "storeUrl": "https://shop.example.com/\n", "consumerKey": "ck", "consumerSecret": "cs" })),
        ("j27-cw", "connectwise", json!({ "clientId": "c\n", "companyId": "a", "publicKey": "p", "privateKey": "s", "siteUrl": "api-na.myconnectwise.net\n" })),
        ("j27-gl", "gitlab", json!({ "baseUrl": "https://gitlab.example.com/\n", "accessToken": "gl_tok\n" })),
        ("j27-sp", "splunk", json!({ "baseUrl": "https://splunk.example.com/\n", "token": "sp_tok\n" })),
        ("j27-sw", "shopware", json!({ "baseUrl": "https://shop.example.com/\n", "accessKey": "ak", "secretKey": "sk" })),
        ("j27-ds", "docusign", json!({ "baseUrl": "https://demo.docusign.net/\n", "accountId": "acct1", "accessToken": "ds_tok\n" })),
        ("j27-ol", "ollama", json!({ "baseUrl": "https://ollama.example.com/\n" })),
        ("j27-ok", "okta", json!({ "domain": "acme.okta.com\n", "apiKey": "ok_tok\n" })),
    ] {
        let p = call(nonce, vendor, fields).await;
        assert_eq!(p["ok"], true, "{nonce} ({vendor}) should succeed with trailing \\n: {p}");
    }

    // Verify Basic auth password with trailing \n is NOT trimmed before base64 encoding.
    let p_basic = call(
        "j27-es-basic-nl",
        "elasticsearch",
        json!({ "baseUrl": "https://shop.example.com", "username": "u", "password": "p\n" }),
    )
    .await;
    assert_eq!(p_basic["ok"], true, "basic nl: {p_basic}");
    let out = captured.lock().unwrap();
    let last_auth = out.last().unwrap().headers.get("authorization").unwrap();
    assert_eq!(last_auth, "Basic dTpwCg==", "Basic auth must encode trailing \\n untrimmed");
    // Ensure gitlab/docusign/splunk/shopware/woocommerce didn't produce double slashes.
    for (idx, req) in out[..9].iter().enumerate() {
        assert!(!req.target.starts_with("//"), "case {idx} produced double slash: {}", req.target);
    }
    drop(out);

    srv.stop().await;
    mock_task.abort();
}
