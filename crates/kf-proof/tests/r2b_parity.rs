use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_engine::components::r2a_steps::encode_file_handle;
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotNode, TestEndpointOverrides};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;

const NODE_HARNESS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/step-parity-harness.mjs");

async fn run_node_step(payload: &Value) -> Value {
    let body = payload.to_string();
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new("node")
            .arg(NODE_HARNESS)
            .env("NODE_ENV", "development")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn r2b node harness");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "r2b node harness failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("valid JSON from r2b node harness")
    })
    .await
    .expect("join node harness task")
}

async fn run_rust_step(
    component_id: &str,
    version: u64,
    inputs: Value,
    creds: HashMap<String, HashMap<String, String>>,
    allow_private_ips: bool,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> kf_engine::engine::RunResult {
    run_rust_step_with_overrides(component_id, version, inputs, creds, allow_private_ips, cancel_rx, None).await
}

async fn run_rust_step_with_overrides(
    component_id: &str,
    version: u64,
    inputs: Value,
    creds: HashMap<String, HashMap<String, String>>,
    allow_private_ips: bool,
    cancel_rx: Option<watch::Receiver<bool>>,
    test_endpoint_overrides: Option<TestEndpointOverrides>,
) -> kf_engine::engine::RunResult {
    let snap = RunSnapshot {
        run_id: "run-r2b-parity".to_string(),
        organization_id: Some("org-r2b".to_string()),
        nodes: vec![SnapshotNode {
            id: "v1".to_string(),
            component_id: component_id.to_string(),
            component_version: json!(version),
            data: inputs,
        }],
        edges: vec![],
        inputs: HashMap::new(),
        creds,
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: vec![],
        secret_outputs: HashMap::new(),
    };
    let opts = EngineOptions {
        allow_insecure_http: allow_private_ips,
        allow_private_ips,
        cancel_rx,
        org_id: Some("org-r2b".to_string()),
        test_endpoint_overrides,
        ..EngineOptions::default()
    };
    let mut result = execute_run(&snap, &HashMap::new(), &opts).await;
    // `run_node_step` runs the step alone, without the engine that names it.
    let in_step = format!("Component '{component_id}' at vertex 'v1' threw: ");
    result.error = result.error.map(|text| text.strip_prefix(&in_step).map(str::to_string).unwrap_or(text));
    result
}

fn rust_out_json(res: &kf_engine::engine::RunResult, handle: &str) -> Value {
    let raw = &res.outputs["v1"][handle];
    serde_json::from_str(raw.as_str()).unwrap()
}

fn map_creds(id: &str, pairs: &[(&str, &str)]) -> HashMap<String, HashMap<String, String>> {
    let mut inner = HashMap::new();
    for (k, v) in pairs {
        inner.insert((*k).to_string(), (*v).to_string());
    }
    if !inner.contains_key("authType") {
        let inferred = if inner.contains_key("webhookUrl") {
            Some("DISCORD_WEBHOOK")
        } else if inner.contains_key("apiKey") {
            Some("SENDGRID_API_KEY")
        } else if inner.contains_key("accountSid") {
            Some("TWILIO")
        } else if inner.contains_key("accessKeyId") {
            Some("AWS_SNS")
        } else if inner.contains_key("host") {
            Some("SMTP")
        } else {
            None
        };
        if let Some(a) = inferred {
            inner.insert("authType".to_string(), a.to_string());
        }
    }
    let mut outer = HashMap::new();
    outer.insert(id.to_string(), inner);
    outer
}

#[derive(Default)]
struct CapturedReq {
    method: String,
    uri: String,
    headers: HashMap<String, String>,
    body: String,
}

async fn start_mock_http<F, Fut>(handler: F) -> (String, Arc<Mutex<Vec<CapturedReq>>>, watch::Sender<bool>)
where
    F: Fn(CapturedReq, usize) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let count = Arc::new(AtomicUsize::new(0));
    let cap_c = Arc::clone(&captured);
    let cnt_c = Arc::clone(&count);
    let h = Arc::new(handler);
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { break };
                    let cap = Arc::clone(&cap_c);
                    let cnt = Arc::clone(&cnt_c);
                    let hc = Arc::clone(&h);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let cap = Arc::clone(&cap);
                            let cnt = Arc::clone(&cnt);
                            let hc = Arc::clone(&hc);
                            async move {
                                let method = req.method().to_string();
                                let uri = req.uri().to_string();
                                let mut headers = HashMap::new();
                                for (k, v) in req.headers() {
                                    headers.insert(
                                        k.as_str().to_lowercase(),
                                        v.to_str().unwrap_or("").to_string(),
                                    );
                                }
                                let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
                                let body = String::from_utf8_lossy(&body_bytes).into_owned();
                                let idx = cnt.fetch_add(1, Ordering::SeqCst);
                                let req_obj = CapturedReq { method, uri, headers, body: body.clone() };
                                cap.lock().unwrap().push(CapturedReq {
                                    method: req_obj.method.clone(),
                                    uri: req_obj.uri.clone(),
                                    headers: req_obj.headers.clone(),
                                    body,
                                });
                                Ok::<_, Infallible>(hc(req_obj, idx).await)
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });
    (format!("http://{addr}"), captured, tx)
}

#[derive(Default)]
struct SmtpCapture {
    mail_from: String,
    rcpt_to: Vec<String>,
    data: String,
    auth_seen: bool,
    connections: usize,
}

async fn start_mock_smtp(
    reject_rcpt: Option<&'static str>,
    fail_auth: bool,
    reply_flood: bool,
    slow_data_ms: u64,
) -> (u16, Arc<Mutex<SmtpCapture>>, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cap = Arc::new(Mutex::new(SmtpCapture::default()));
    let cap_c = Arc::clone(&cap);
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { break };
                    let cap = Arc::clone(&cap_c);
                    cap.lock().unwrap().connections += 1;
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        if reply_flood {
                            let big = format!("220-{}\r\n", "A".repeat(4096));
                            for _ in 0..300 {
                                if w.write_all(big.as_bytes()).await.is_err() {
                                    return;
                                }
                            }
                            let _ = w.write_all(b"220 end\r\n").await;
                            return;
                        }
                        let mut lines = BufReader::new(r).lines();
                        if w.write_all(b"220 mock.local ESMTP ready\r\n").await.is_err() {
                            return;
                        }
                        while let Ok(Some(line)) = lines.next_line().await {
                            let upper = line.to_ascii_uppercase();
                            if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                                let _ = w.write_all(b"250-mock.local\r\n250-AUTH PLAIN\r\n250 OK\r\n").await;
                            } else if upper.starts_with("AUTH PLAIN") {
                                cap.lock().unwrap().auth_seen = true;
                                if fail_auth {
                                    // Echo password-like token to prove redaction.
                                    let _ = w.write_all(b"535 Auth failed for super-secret-smtp-pw\r\n").await;
                                } else {
                                    let _ = w.write_all(b"235 Authentication successful\r\n").await;
                                }
                            } else if upper.starts_with("MAIL FROM:") {
                                cap.lock().unwrap().mail_from = line[10..].trim().to_string();
                                let _ = w.write_all(b"250 OK\r\n").await;
                            } else if upper.starts_with("RCPT TO:") {
                                let addr = line[8..].trim().to_string();
                                if reject_rcpt.is_some_and(|r| addr.contains(r)) {
                                    let _ = w.write_all(b"550 User unknown\r\n").await;
                                } else {
                                    cap.lock().unwrap().rcpt_to.push(addr);
                                    let _ = w.write_all(b"250 OK\r\n").await;
                                }
                            } else if upper == "DATA" {
                                let _ = w.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n").await;
                                let mut buf = String::new();
                                while let Ok(Some(dl)) = lines.next_line().await {
                                    if dl == "." {
                                        break;
                                    }
                                    buf.push_str(&dl);
                                    buf.push('\n');
                                }
                                if slow_data_ms > 0 {
                                    tokio::time::sleep(Duration::from_millis(slow_data_ms)).await;
                                }
                                cap.lock().unwrap().data = buf;
                                let _ = w.write_all(b"250 OK queued\r\n").await;
                            } else if upper == "QUIT" {
                                let _ = w.write_all(b"221 Bye\r\n").await;
                                break;
                            } else {
                                let _ = w.write_all(b"250 OK\r\n").await;
                            }
                        }
                    });
                }
            }
        }
    });
    (port, cap, tx)
}

#[tokio::test]
async fn discord_message_parity_validation_429_redaction_and_cancel() {
    // 1. Non-Discord host refused identically by Node and Rust.
    let bad_url_creds_node = json!({ "dc1": { "authType": "DISCORD_WEBHOOK", "creds": { "webhookUrl": "https://other.example/api/webhooks/1/tok" } } });
    let inputs_ok = json!({ "discordConnection": "dc1", "content": "hi" });
    let n_bad = run_node_step(&json!({ "component": "core.discord-message", "inputs": inputs_ok, "creds": bad_url_creds_node })).await;
    let r_bad = run_rust_step(
        "core.discord-message",
        2,
        inputs_ok.clone(),
        map_creds("dc1", &[("webhookUrl", "https://other.example/api/webhooks/1/tok")]),
        false,
        None,
    )
    .await;
    assert_eq!(n_bad["ok"], false);
    assert_eq!(r_bad.status, "FAILED");
    assert_eq!(r_bad.error.as_deref().unwrap(), n_bad["error"].as_str().unwrap());

    // 2. Missing content & embeds refused identically.
    let valid_hook = "https://discord.com/api/webhooks/123456/secretTokenAbc";
    let n_empty = run_node_step(&json!({
        "component": "core.discord-message",
        "inputs": { "discordConnection": "dc1" },
        "creds": { "dc1": { "authType": "DISCORD_WEBHOOK", "creds": { "webhookUrl": valid_hook } } }
    })).await;
    let r_empty = run_rust_step(
        "core.discord-message",
        2,
        json!({ "discordConnection": "dc1" }),
        map_creds("dc1", &[("webhookUrl", valid_hook)]),
        false,
        None,
    )
    .await;
    assert_eq!(n_empty["ok"], false);
    assert_eq!(r_empty.status, "FAILED");
    assert_eq!(r_empty.error.as_deref().unwrap(), n_empty["error"].as_str().unwrap());

    // 3. >10 embeds refused identically.
    let eleven: Vec<Value> = (0..11).map(|i| json!({ "title": format!("e{i}") })).collect();
    let n_emb = run_node_step(&json!({
        "component": "core.discord-message",
        "inputs": { "discordConnection": "dc1", "embeds": eleven },
        "creds": { "dc1": { "authType": "DISCORD_WEBHOOK", "creds": { "webhookUrl": valid_hook } } }
    })).await;
    let r_emb = run_rust_step(
        "core.discord-message",
        2,
        json!({ "discordConnection": "dc1", "embeds": eleven }),
        map_creds("dc1", &[("webhookUrl", valid_hook)]),
        false,
        None,
    )
    .await;
    assert_eq!(n_emb["ok"], false);
    assert_eq!(r_emb.status, "FAILED");
    assert_eq!(r_emb.error.as_deref().unwrap(), n_emb["error"].as_str().unwrap());

    // 4. Loopback mock: 429 retry-after -> 200 success with ?wait=true.
    let (base, cap, stop) = start_mock_http(|_req, idx| async move {
        if idx == 0 {
            Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("retry-after", "0.05")
                .body(Full::new(Bytes::from("rate limited")))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(r#"{"id":"999","channel_id":"555"}"#)))
                .unwrap()
        }
    })
    .await;
    let hook = "https://discord.com/api/webhooks/123456/secretHookTokenXYZ";
    let r_ok = run_rust_step_with_overrides(
        "core.discord-message",
        2,
        json!({ "discordConnection": "dc1", "content": "hello", "username": "bot", "tts": true }),
        map_creds("dc1", &[("webhookUrl", hook)]),
        false,
        None,
        Some(TestEndpointOverrides {
            discord_base_url: Some(base),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(r_ok.status, "SUCCEEDED", "err={:?}", r_ok.error);
    assert_eq!(rust_out_json(&r_ok, "messageId"), "999");
    assert_eq!(rust_out_json(&r_ok, "channelId"), "555");
    {
        let reqs = cap.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].uri.contains("wait=true"));
        let body: Value = serde_json::from_str(&reqs[1].body).unwrap();
        assert_eq!(body["content"], "hello");
        assert_eq!(body["username"], "bot");
        assert_eq!(body["tts"], true);
    }
    let _ = stop.send(true);

    // 5. 3xx redirect refused.
    let (base3, _cap3, stop3) = start_mock_http(|_, _| async {
        Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "https://other.example/")
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;
    let r_302 = run_rust_step_with_overrides(
        "core.discord-message",
        2,
        inputs_ok.clone(),
        map_creds("dc1", &[("webhookUrl", "https://discord.com/api/webhooks/1/tokSecret")]),
        false,
        None,
        Some(TestEndpointOverrides {
            discord_base_url: Some(base3),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(r_302.status, "FAILED");
    assert!(r_302.error.as_deref().unwrap().contains("rejected redirect (302)"));
    let _ = stop3.send(true);

    // 6. 500 error redacts webhook path.
    let (base5, _cap5, stop5) = start_mock_http(|req, _| async move {
        Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::from(format!("boom at {}", req.uri))))
            .unwrap()
    })
    .await;
    let secret_path = "/api/webhooks/42/ULTRA_SECRET_TOKEN_99";
    let r_500 = run_rust_step_with_overrides(
        "core.discord-message",
        2,
        inputs_ok.clone(),
        map_creds("dc1", &[("webhookUrl", &format!("https://discord.com{secret_path}"))]),
        false,
        None,
        Some(TestEndpointOverrides {
            discord_base_url: Some(base5),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(r_500.status, "FAILED");
    let err500 = r_500.error.as_deref().unwrap();
    assert!(!err500.contains("ULTRA_SECRET_TOKEN_99"), "secret leaked: {err500}");
    assert!(err500.contains("<redacted-webhook>"));
    let _ = stop5.send(true);

    // 7. Missing message id & broken JSON after writing.
    let (base_b, _capb, stopb) = start_mock_http(|_, _| async {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from("{not-json")))
            .unwrap()
    })
    .await;
    let r_badjson = run_rust_step_with_overrides(
        "core.discord-message",
        2,
        inputs_ok.clone(),
        map_creds("dc1", &[("webhookUrl", "https://discord.com/api/webhooks/1/tok")]),
        false,
        None,
        Some(TestEndpointOverrides {
            discord_base_url: Some(base_b),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(r_badjson.status, "FAILED");
    assert_eq!(
        r_badjson.error.as_deref().unwrap(),
        "The answer of Discord could not be read, so the request may have been carried out. Look in Discord before you run the step again."
    );
    assert!(!r_badjson.failures[0].retryable);
    let _ = stopb.send(true);

    // 8. Cancel during 429 retry-after sleep.
    let (base_c, _capc, stopc) = start_mock_http(|_, _| async {
        Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("retry-after", "10")
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;
    let (ctx, crx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = ctx.send(true);
    });
    let r_cancel = run_rust_step_with_overrides(
        "core.discord-message",
        2,
        inputs_ok,
        map_creds("dc1", &[("webhookUrl", "https://discord.com/api/webhooks/1/tok")]),
        false,
        Some(crx),
        Some(TestEndpointOverrides {
            discord_base_url: Some(base_c),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(r_cancel.status, "CANCELLED");
    let _ = stopc.send(true);
}

#[tokio::test]
async fn sendgrid_send_email_parity_guards_v3_and_scrub() {
    let api_key = "SG.fake-secret-key-for-parity-test";
    let node_creds = json!({ "sg1": { "authType": "SENDGRID_API_KEY", "creds": { "apiKey": api_key } } });

    // 1. line breaks in a header parity.
    let crlf_in = json!({
        "sendgridConnection": "sg1",
        "from": "a@example.com",
        "to": "b@example.com",
        "subject": "hello\r\nBcc: other@example.com",
        "body": "hi"
    });
    let n_crlf = run_node_step(&json!({ "component": "core.sendgrid-send-email", "inputs": crlf_in, "creds": node_creds })).await;
    let r_crlf = run_rust_step("core.sendgrid-send-email", 2, crlf_in, map_creds("sg1", &[("apiKey", api_key)]), false, None).await;
    assert_eq!(n_crlf["ok"], false);
    assert_eq!(r_crlf.status, "FAILED");
    assert_eq!(r_crlf.error.as_deref().unwrap(), n_crlf["error"].as_str().unwrap());

    // 2. >25 MB attachment cap parity.
    let big_bytes = vec![0u8; 25 * 1024 * 1024 + 10];
    let big_in = json!({
        "sendgridConnection": "sg1",
        "from": "a@example.com",
        "to": "b@example.com",
        "subject": "big",
        "body": "hi",
        "file": encode_file_handle(&big_bytes, "big.bin", "application/octet-stream")
    });
    let n_big = run_node_step(&json!({ "component": "core.sendgrid-send-email", "inputs": big_in, "creds": node_creds })).await;
    let r_big = run_rust_step("core.sendgrid-send-email", 2, big_in, map_creds("sg1", &[("apiKey", api_key)]), false, None).await;
    assert_eq!(n_big["ok"], false);
    assert_eq!(r_big.status, "FAILED");
    assert_eq!(r_big.error.as_deref().unwrap(), n_big["error"].as_str().unwrap());

    // 3. Loopback v3 mock: 202 + x-message-id, full payload verification, single write.
    let (base, cap, stop) = start_mock_http(|_, _| async {
        Response::builder()
            .status(StatusCode::ACCEPTED)
            .header("x-message-id", "sg-msg-123")
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;
    let send_in = json!({
        "sendgridConnection": "sg1",
        "from": "Alice <alice@example.com>",
        "to": "bob@example.com, carol@example.com",
        "cc": "cc@example.com",
        "bcc": "bcc@example.com",
        "replyTo": "reply@example.com",
        "subject": "Invoice",
        "body": "plain text",
        "htmlBody": "<b>html</b>",
        "file": encode_file_handle(b"pdf-bytes", "inv.pdf", "application/pdf"),
        "attachments": [{ "filename": "note.txt", "content": B64_STD.encode(b"hi"), "contentType": "text/plain" }]
    });
    let r_ok = run_rust_step_with_overrides(
        "core.sendgrid-send-email",
        2,
        send_in,
        map_creds("sg1", &[("apiKey", api_key)]),
        false,
        None,
        Some(TestEndpointOverrides {
            sendgrid_base_url: Some(base),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(r_ok.status, "SUCCEEDED", "err={:?}", r_ok.error);
    assert_eq!(rust_out_json(&r_ok, "messageId"), "sg-msg-123");
    assert_eq!(rust_out_json(&r_ok, "accepted"), json!(["bob@example.com", "carol@example.com"]));
    assert_eq!(rust_out_json(&r_ok, "rejected"), json!([]));
    {
        let reqs = cap.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].uri, "/v3/mail/send");
        assert_eq!(reqs[0].headers["authorization"], format!("Bearer {api_key}"));
        let body: Value = serde_json::from_str(&reqs[0].body).unwrap();
        assert_eq!(body["personalizations"][0]["to"].as_array().unwrap().len(), 2);
        assert_eq!(body["personalizations"][0]["cc"][0]["email"], "cc@example.com");
        assert_eq!(body["personalizations"][0]["bcc"][0]["email"], "bcc@example.com");
        assert_eq!(body["reply_to"]["email"], "reply@example.com");
        assert_eq!(body["attachments"].as_array().unwrap().len(), 2);
    }
    let _ = stop.send(true);

    // 4. Non-202 echoes API key -> scrubbed; missing x-message-id rejected.
    let (base_err, _ce, stope) = start_mock_http(|_, idx| async move {
        if idx == 0 {
            Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Full::new(Bytes::from("bad key SG.fake-secret-key-for-parity-test")))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::ACCEPTED)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;
    let min_in = json!({
        "sendgridConnection": "sg1",
        "from": "a@example.com",
        "to": "b@example.com",
        "subject": "s",
        "body": "b"
    });
    let sg_creds = map_creds("sg1", &[("apiKey", api_key)]);
    let sg_ov = Some(TestEndpointOverrides {
        sendgrid_base_url: Some(base_err),
        ..Default::default()
    });
    let r_401 = run_rust_step_with_overrides("core.sendgrid-send-email", 2, min_in.clone(), sg_creds.clone(), false, None, sg_ov.clone()).await;
    assert_eq!(r_401.status, "FAILED");
    assert!(!r_401.error.as_deref().unwrap().contains(api_key));
    assert!(r_401.error.as_deref().unwrap().contains("***"));

    let r_noid = run_rust_step_with_overrides("core.sendgrid-send-email", 2, min_in, sg_creds, false, None, sg_ov).await;
    assert_eq!(r_noid.status, "FAILED");
    assert_eq!(
        r_noid.error.as_deref().unwrap(),
        "The answer of SendGrid could not be read, so the request may have been carried out. Look in SendGrid before you run the step again."
    );
    assert!(!r_noid.failures[0].retryable);
    let _ = stope.send(true);
}

#[tokio::test]
async fn sms_send_parity_twilio_and_aws_sns_sigv4() {
    let valid_sid = "AC00000000000000000000000000000000";
    let auth_tok = "fake-twilio-auth-token";
    let node_tw = json!({ "tw1": { "authType": "TWILIO", "creds": { "accountSid": valid_sid, "authToken": auth_tok } } });
    let node_sns = json!({ "sns1": { "authType": "AWS_SNS", "creds": { "accessKeyId": "AKIAFAKE", "secretAccessKey": "fake-secret", "region": "us-east-1" } } });

    // 1. Twilio missing from.
    let n_nofrom = run_node_step(&json!({
        "component": "core.sms-send",
        "inputs": { "provider": "twilio", "twilioCredential": "tw1", "to": "+15550001111", "body": "hi" },
        "creds": node_tw
    })).await;
    let r_nofrom = run_rust_step(
        "core.sms-send",
        4,
        json!({ "provider": "twilio", "twilioCredential": "tw1", "to": "+15550001111", "body": "hi" }),
        map_creds("tw1", &[("accountSid", valid_sid), ("authToken", auth_tok)]),
        false,
        None,
    )
    .await;
    assert_eq!(n_nofrom["ok"], false);
    assert_eq!(r_nofrom.status, "FAILED");
    assert_eq!(r_nofrom.error.as_deref().unwrap(), n_nofrom["error"].as_str().unwrap());

    // 2. Private statusCallback SSRF refusal in both Node and Rust.
    let cb_in = json!({
        "provider": "twilio",
        "twilioCredential": "tw1",
        "to": "+15550001111",
        "from": "+15550002222",
        "body": "hi",
        "statusCallback": "http://169.254.169.254/latest/meta-data"
    });
    let n_ssrf = run_node_step(&json!({ "component": "core.sms-send", "inputs": cb_in, "creds": node_tw })).await;
    let r_ssrf = run_rust_step(
        "core.sms-send",
        4,
        cb_in,
        map_creds("tw1", &[("accountSid", valid_sid), ("authToken", auth_tok)]),
        false,
        None,
    )
    .await;
    assert_eq!(n_ssrf["ok"], false);
    assert_eq!(r_ssrf.status, "FAILED");

    // 3. AWS SNS invalid from error text parity.
    let bad_sns_in = json!({
        "provider": "aws-sns",
        "awsSnsCredential": "sns1",
        "to": "+15550001111",
        "from": "x!",
        "body": "hi"
    });
    let n_sns_bad = run_node_step(&json!({ "component": "core.sms-send", "inputs": bad_sns_in, "creds": node_sns })).await;
    let r_sns_bad = run_rust_step(
        "core.sms-send",
        4,
        bad_sns_in,
        map_creds("sns1", &[("accessKeyId", "AKIAFAKE"), ("secretAccessKey", "fake-secret"), ("region", "us-east-1")]),
        false,
        None,
    )
    .await;
    assert_eq!(n_sns_bad["ok"], false);
    assert_eq!(r_sns_bad.status, "FAILED");
    assert_eq!(r_sns_bad.error.as_deref().unwrap(), n_sns_bad["error"].as_str().unwrap());

    // 4. Loopback Twilio mock (blank statusCallback ignored, Basic auth, 200 success, 429 retryable).
    let (tw_base, tw_cap, tw_stop) = start_mock_http(|_, idx| async move {
        if idx == 0 {
            Response::builder()
                .status(StatusCode::CREATED)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(r#"{"sid":"SM123","status":"queued","to":"+15550001111","from":"+15550002222","date_created":"2026-12-31T00:00:00Z"}"#)))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("retry-after", "2")
                .body(Full::new(Bytes::from("slow down")))
                .unwrap()
        }
    })
    .await;
    let tw_creds = map_creds("tw1", &[("accountSid", valid_sid), ("authToken", auth_tok)]);
    let tw_ov = Some(TestEndpointOverrides {
        twilio_base_url: Some(tw_base),
        ..Default::default()
    });
    let tw_in = json!({
        "provider": "twilio",
        "twilioCredential": "tw1",
        "to": "+15550001111",
        "from": "+15550002222",
        "body": "otp 1234",
        "statusCallback": "   "
    });
    let r_tw = run_rust_step_with_overrides("core.sms-send", 4, tw_in.clone(), tw_creds.clone(), false, None, tw_ov.clone()).await;
    assert_eq!(r_tw.status, "SUCCEEDED", "err={:?}", r_tw.error);
    assert_eq!(rust_out_json(&r_tw, "sid"), "SM123");
    {
        let reqs = tw_cap.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].uri.contains(&format!("/2010-04-01/Accounts/{valid_sid}/Messages.json")));
        assert!(reqs[0].headers["authorization"].starts_with("Basic "));
        assert!(!reqs[0].body.contains("StatusCallback"));
    }
    let r_tw429 = run_rust_step_with_overrides("core.sms-send", 4, tw_in, tw_creds, false, None, tw_ov).await;
    assert_eq!(r_tw429.status, "FAILED");
    let _ = tw_stop.send(true);

    // 5. Loopback AWS SNS mock (verifies SigV4 + OriginationNumber vs SenderID vs omitted).
    let (sns_base, sns_cap, sns_stop) = start_mock_http(|_, _| async {
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/xml")
            .body(Full::new(Bytes::from("<PublishResponse><PublishResult><MessageId>sns-id-77</MessageId></PublishResult></PublishResponse>")))
            .unwrap()
    })
    .await;
    let sns_creds = map_creds(
        "sns1",
        &[
            ("accessKeyId", "AKIAFAKE"),
            ("secretAccessKey", "fake-secret"),
            ("region", "us-east-1"),
        ],
    );
    let sns_ov = Some(TestEndpointOverrides {
        aws_sns_endpoint: Some(sns_base),
        ..Default::default()
    });
    for (from_val, expected_substr) in [
        (Some("+15551234567"), "AWS.MM.SMS.OriginationNumber"),
        (Some("MyBrand"), "AWS.SNS.SMS.SenderID"),
        (None, ""),
    ] {
        let mut inp = json!({
            "provider": "aws-sns",
            "awsSnsCredential": "sns1",
            "to": "+15550001111",
            "body": "alert"
        });
        if let Some(f) = from_val {
            inp["from"] = json!(f);
        }
        let r = run_rust_step_with_overrides("core.sms-send", 4, inp, sns_creds.clone(), false, None, sns_ov.clone()).await;
        assert_eq!(r.status, "SUCCEEDED", "err={:?}", r.error);
        assert_eq!(rust_out_json(&r, "sid"), "sns-id-77");
        let reqs = sns_cap.lock().unwrap();
        let last = reqs.last().unwrap();
        assert!(last.headers["authorization"].starts_with("AWS4-HMAC-SHA256 Credential=AKIAFAKE/"));
        assert!(last.headers.contains_key("x-amz-date"));
        assert!(last.body.contains("Action=Publish"));
        if expected_substr.is_empty() {
            assert!(!last.body.contains("OriginationNumber") && !last.body.contains("SenderID"));
        } else {
            assert!(last.body.contains(expected_substr), "body={}", last.body);
        }
    }
    let _ = sns_stop.send(true);
}

/// `retryOnlyWhenThrottled` of Node: a message with an unknown outcome is not sent again.
#[tokio::test]
async fn job35_an_sms_over_aws_goes_out_again_only_when_throttled() {
    let error = |code: &str| format!("<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code><Message>no</Message></Error></ErrorResponse>");
    let sent = "<PublishResponse><PublishResult><MessageId>sns-id-77</MessageId></PublishResult></PublishResponse>".to_string();
    for (answers, requests, status) in [
        (vec![(400, error("Throttling")), (200, sent.clone())], 2, "SUCCEEDED"),
        (vec![(429, String::new()), (400, error("ThrottlingException")), (200, sent.clone())], 3, "SUCCEEDED"),
        (vec![(400, error("Throttling")); 4], 3, "FAILED"),
        (vec![(500, error("InternalFailure")), (200, sent.clone())], 1, "FAILED"),
        (vec![(503, String::new()), (200, sent.clone())], 1, "FAILED"),
        (vec![(400, error("InvalidParameter")), (200, sent)], 1, "FAILED"),
    ] {
        let left = Arc::new(Mutex::new(answers.clone().into_iter()));
        let (base, seen, stop) = start_mock_http(move |_, _| {
            let (status, body) = left.lock().unwrap().next().unwrap();
            async move { Response::builder().status(status).header("content-type", "text/xml").body(Full::new(Bytes::from(body))).unwrap() }
        })
        .await;
        let creds = map_creds("sns1", &[("accessKeyId", "AKIAFAKE"), ("secretAccessKey", "fake-secret"), ("region", "us-east-1")]);
        let input = json!({"provider": "aws-sns", "awsSnsCredential": "sns1", "to": "+15550001111", "body": "alert"});
        let run = run_rust_step_with_overrides("core.sms-send", 4, input, creds, false, None, Some(TestEndpointOverrides { aws_sns_endpoint: Some(base), ..Default::default() })).await;
        assert_eq!((run.status.as_str(), seen.lock().unwrap().len()), (status, requests), "{answers:?}");
        let _ = stop.send(true);
    }
}

#[tokio::test]
async fn smtp_send_email_parity_node_vs_rust_limits_and_redaction() {
    // 1. Happy path + partial accepted/rejected + attachment compared between Node and Rust.
    let (port, cap, stop) = start_mock_smtp(Some("bad@example.com"), false, false, 0).await;
    let smtp_in = json!({
        "smtpConnection": "smtp1",
        "from": "sender@example.com",
        "to": "good@example.com, bad@example.com",
        "subject": "Test mail",
        "body": "Plain text\n.leading dot",
        "htmlBody": "<p>HTML</p>",
        "file": encode_file_handle(b"hello attachment", "doc.txt", "text/plain")
    });
    let node_creds = json!({
        "smtp1": {
            "authType": "SMTP",
            "creds": { "host": "127.0.0.1", "port": port, "secure": false, "username": "u", "password": "pw" }
        }
    });
    let rust_creds = map_creds(
        "smtp1",
        &[("host", "127.0.0.1"), ("port", &port.to_string()), ("secure", "false"), ("username", "u"), ("password", "pw")],
    );

    let n_res = run_node_step(&json!({ "component": "core.smtp-send-email", "inputs": smtp_in, "creds": node_creds })).await;
    let r_res = run_rust_step("core.smtp-send-email", 2, smtp_in, rust_creds, true, None).await;
    assert_eq!(n_res["ok"], true, "node err={n_res}");
    assert_eq!(r_res.status, "SUCCEEDED", "rust err={:?}", r_res.error);
    assert_eq!(rust_out_json(&r_res, "accepted"), n_res["output"]["accepted"]);
    assert_eq!(rust_out_json(&r_res, "rejected"), n_res["output"]["rejected"]);
    assert_eq!(rust_out_json(&r_res, "accepted"), json!(["good@example.com"]));
    assert_eq!(rust_out_json(&r_res, "rejected"), json!(["bad@example.com"]));
    {
        let c = cap.lock().unwrap();
        assert!(c.auth_seen);
        assert!(c.data.contains("doc.txt"));
        assert!(c.data.contains("<p>HTML</p>"));
    }
    let _ = stop.send(true);

    // 2. Auth failure scrubs password from error.
    let (port_a, _ca, stop_a) = start_mock_smtp(None, true, false, 0).await;
    let r_auth = run_rust_step(
        "core.smtp-send-email",
        2,
        json!({ "smtpConnection": "smtp1", "from": "a@example.com", "to": "b@example.com", "subject": "s", "body": "b" }),
        map_creds("smtp1", &[("host", "127.0.0.1"), ("port", &port_a.to_string()), ("secure", "false"), ("username", "u"), ("password", "super-secret-smtp-pw")]),
        true,
        None,
    )
    .await;
    assert_eq!(r_auth.status, "FAILED");
    let aerr = r_auth.error.as_deref().unwrap();
    assert!(!aerr.contains("super-secret-smtp-pw"), "password leaked: {aerr}");
    assert!(aerr.contains("***"));
    let _ = stop_a.send(true);

    // 3. Reply flood (>1 MB) rejected promptly.
    let (port_f, _cf, stop_f) = start_mock_smtp(None, false, true, 0).await;
    let r_flood = run_rust_step(
        "core.smtp-send-email",
        2,
        json!({ "smtpConnection": "smtp1", "from": "a@example.com", "to": "b@example.com", "subject": "s", "body": "b" }),
        map_creds("smtp1", &[("host", "127.0.0.1"), ("port", &port_f.to_string()), ("secure", "false"), ("username", "", ), ("password", "")]),
        true,
        None,
    )
    .await;
    assert_eq!(r_flood.status, "FAILED");
    assert!(r_flood.error.as_deref().unwrap().contains("1 MB"), "err={:?}", r_flood.error);
    let _ = stop_f.send(true);

    // 4. SSRF loopback refusal when allow_private_ips=false.
    let r_ssrf = run_rust_step(
        "core.smtp-send-email",
        2,
        json!({ "smtpConnection": "smtp1", "from": "a@example.com", "to": "b@example.com", "subject": "s", "body": "b" }),
        map_creds("smtp1", &[("host", "127.0.0.1"), ("port", "2525"), ("secure", "false"), ("username", ""), ("password", "")]),
        false,
        None,
    )
    .await;
    assert_eq!(r_ssrf.status, "FAILED");

    // 5. Cancel mid-DATA.
    let (port_s, _cs, stop_s) = start_mock_smtp(None, false, false, 5_000).await;
    let (ctx, crx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = ctx.send(true);
    });
    let r_can = run_rust_step(
        "core.smtp-send-email",
        2,
        json!({ "smtpConnection": "smtp1", "from": "a@example.com", "to": "b@example.com", "subject": "s", "body": "b" }),
        map_creds("smtp1", &[("host", "127.0.0.1"), ("port", &port_s.to_string()), ("secure", "false"), ("username", ""), ("password", "")]),
        true,
        Some(crx),
    )
    .await;
    assert_eq!(r_can.status, "CANCELLED");
    let _ = stop_s.send(true);
}
