//! Job 33, points 9, 10, 12, 13 and 15: Pub/Sub beside the real step of Node, files with any content, lists to their end, copies in parts,
//! and time for large files.

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use hyper::{server::conn::http1, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use kf_engine::connectors::helpers::ConnectorError;
use kf_engine::connectors::registry::{execute, ConnectorContext};
use kf_engine::http_guard::{guarded_fetch, EffectWitness, HttpGuardOptions};
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};

#[derive(Clone, Debug)]
struct Sent {
    method: String,
    path: String,
    content_type: String,
    body: Vec<u8>,
}
type Answer = (u16, Vec<(&'static str, String)>, String);

/// A server whose answers depend on the request and on how many came before.
struct Server {
    address: String,
    sent: Arc<Mutex<Vec<Sent>>>,
}

async fn serve(answer: impl Fn(&Sent, usize) -> Answer + Send + Sync + 'static) -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let sent = Arc::new(Mutex::new(Vec::new()));
    let (seen, answer) = (Arc::clone(&sent), Arc::new(answer));
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (seen, answer) = (Arc::clone(&seen), Arc::clone(&answer));
            tokio::spawn(http1::Builder::new().serve_connection(
                TokioIo::new(stream),
                service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (seen, answer) = (Arc::clone(&seen), Arc::clone(&answer));
                    async move {
                        let request = Sent {
                            method: req.method().to_string(),
                            path: req.uri().to_string(),
                            content_type: req.headers().get("content-type").map_or("", |v| v.to_str().unwrap()).to_string(),
                            body: req.into_body().collect().await.unwrap().to_bytes().to_vec(),
                        };
                        let before = {
                            let mut seen = seen.lock().unwrap();
                            seen.push(request.clone());
                            seen.len() - 1
                        };
                        let (status, headers, body) = answer(&request, before);
                        let reply = headers.into_iter().fold(Response::builder().status(status), |reply, (name, value)| reply.header(name, value));
                        Ok::<_, hyper::Error>(reply.body(Full::new(Bytes::from(body))).unwrap())
                    }
                }),
            ));
        }
    });
    Server { address, sent }
}

fn ok(body: Value) -> Answer {
    (200, vec![("content-type", "application/json".into())], body.to_string())
}

fn connection(auth_type: &str, creds: Value) -> ResolvedConnectorCreds {
    ResolvedConnectorCreds { auth_type: auth_type.into(), vendor: None, creds }
}

fn google() -> ResolvedConnectorCreds {
    let key = json!({"type": "service_account", "client_email": "sa@my-project.iam.gserviceaccount.com",
        "private_key": kf_proof::wire_signatures::expand_test_rsa_placeholder("$TEST_RSA_PRIVATE_KEY_PEM")});
    connection("GOOGLE_SERVICE_ACCOUNT", json!({"projectId": "my-project", "serviceAccountJson": key.to_string()}))
}

async fn run(component_id: &str, connection: &ResolvedConnectorCreds, inputs: Value, hosts: &[&str], server: &Server) -> Result<Value, ConnectorError> {
    let http_opts = HttpGuardOptions {
        allow_private_ips: true,
        test_block_unrewritten_origins: true,
        test_origin_rewrites: hosts.iter().map(|host| (host.to_string(), server.address.clone())).collect(),
        ..Default::default()
    };
    execute(&ConnectorContext {
        component_id,
        version: kf_engine::engine::expected_component_version(component_id).unwrap_or_else(|| panic!("{component_id} is missing")),
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(connection),
        http_opts: &http_opts,
        witness: &EffectWitness::default(),
        cancel_rx: None,
        clock: &|| "2027-01-01T10:20:30.000Z".to_string(),
        flow_run_id: "run",
        vertex_id: "v",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
}

const PUBSUB_HOSTS: [&str; 2] = ["https://oauth2.googleapis.com", "https://pubsub.googleapis.com"];

#[tokio::test]
async fn job33_pubsub_publishes_what_node_publishes() {
    let names = ["OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND", "ALREADY_EXISTS", "PERMISSION_DENIED", "", "FAILED_PRECONDITION", "", "OUT_OF_RANGE", "UNIMPLEMENTED"];
    let ok_answer = json!({"id": "1234567890"});
    let mut cases = vec![
        (json!({"topicName": "orders", "data": "héllo 😀\n"}), ok_answer.clone()),
        (json!({"topicName": "projects/other-project/topics/orders", "data": "{\"a\":1}", "attributes": {"source": "kf", "é": ""}}), ok_answer.clone()),
        (json!({"topicName": "orders", "data": "x", "attributes": {}, "orderingKey": ""}), ok_answer.clone()),
        (json!({"topicName": "orders+1~%", "data": "x", "orderingKey": "customer 7"}), ok_answer),
        (json!({"topicName": "orders", "data": "x"}), json!({})),
        (json!({"topicName": "orders", "data": "x"}), json!({"id": ""})),
    ];
    for (code, status) in [(3, 400), (5, 404), (6, 409), (7, 403), (9, 400), (11, 400)] {
        cases.push((json!({"topicName": "orders", "data": "x"}), json!({"code": code, "message": format!("Refused with {code}."), "status": status})));
    }
    let mut node = Command::new("node")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tools/pubsub-publish.mjs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    node.stdin.take().unwrap().write_all(&serde_json::to_vec(&cases).unwrap()).unwrap();
    let expected: Vec<Value> = serde_json::from_slice(&node.wait_with_output().unwrap().stdout).unwrap();
    assert_eq!(expected.len(), cases.len());

    for ((inputs, answer), node) in cases.iter().zip(&expected) {
        let wanted = answer.clone();
        let server = serve(move |request, _| {
            if request.path == "/token" {
                return ok(json!({"access_token": "invented", "expires_in": 3599}));
            }
            match (wanted["code"].as_u64(), wanted["id"].as_str()) {
                (Some(code), _) => {
                    let error = json!({"error": {"code": wanted["status"], "message": wanted["message"], "status": names[code as usize]}});
                    (wanted["status"].as_u64().unwrap() as u16, vec![], error.to_string())
                }
                (None, Some(id)) => ok(json!({"messageIds": [id]})),
                _ => ok(json!({})),
            }
        })
        .await;
        let rust = run("pubsub.pubsub-publish", &google(), inputs.clone(), &PUBSUB_HOSTS, &server).await;
        let sent = server.sent.lock().unwrap().last().unwrap().clone();
        let path = sent.path.strip_prefix("/v1/").and_then(|path| path.strip_suffix(":publish")).unwrap();
        let mut message: Value = serde_json::from_slice(&sent.body).unwrap();
        message["topic"] = json!(url::form_urlencoded::parse(path.as_bytes()).next().unwrap().0);
        assert_eq!(message, node["sent"], "{inputs}");
        match rust {
            Ok(output) => assert_eq!(output, node["output"], "{inputs}"),
            Err(error) => {
                assert_eq!((json!(error.message), json!(error.code), json!(error.retryable)), (node["error"].clone(), node["code"].clone(), node["retryable"].clone()), "{inputs}");
                assert_eq!(error.repeat_unsafe, answer["code"].is_null(), "{}", error.message);
            }
        }
    }
}

#[tokio::test]
async fn job33_pubsub_sends_again_only_what_was_refused() {
    for (status, requests, code) in [(429, 3, None), (503, 1, Some("CONNECTOR_NETWORK_ERROR")), (500, 1, Some("CONNECTOR_NETWORK_ERROR"))] {
        let server = serve(move |request, before| match request.path.as_str() {
            "/token" => ok(json!({"access_token": "invented"})),
            _ if before > 2 => ok(json!({"messageIds": ["1"]})),
            _ => (status, vec![], "{}".to_string()),
        })
        .await;
        let result = run("pubsub.pubsub-publish", &google(), json!({"topicName": "t", "data": "x"}), &PUBSUB_HOSTS, &server).await;
        assert_eq!(result.err().map(|error| error.code).as_deref(), code, "{status}");
        assert_eq!(server.sent.lock().unwrap().len() - 1, requests, "{status}");
    }
    let server = serve(|_, _| ok(json!({}))).await;
    for topic in ["projects/p/subscriptions/s", "projects/p/topics/..", "a/b", "projects/p/topics/t/x"] {
        let error = run("pubsub.pubsub-publish", &google(), json!({"topicName": topic, "data": "x"}), &PUBSUB_HOSTS, &server).await.unwrap_err();
        assert!(error.message.starts_with("Topic Name must be"), "{topic}: {}", error.message);
    }
    assert!(server.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn job33_a_file_may_contain_any_separator() {
    use base64::Engine as _;
    // The separators of the past, each as the end of a request.
    let mut content = b"start\r\n".to_vec();
    for old in ["----formdata-undici-000000000000", "kf-gdrive-multipart", "----kf-box-boundary-7MA4YWxkTrZu0gW", "----kf-stt-boundary-7d9a3b2c"] {
        content.extend_from_slice(format!("\r\n--{old}--\r\n").as_bytes());
    }
    content.extend_from_slice(b"end");
    let file = json!({"handleType": "file", "bytes": base64::engine::general_purpose::STANDARD.encode(&content), "filename": "a.bin", "mimeType": "application/octet-stream", "sizeBytes": content.len()});
    let server = serve(|request, _| {
        if request.path.contains("getUploadURLExternal") {
            ok(json!({"ok": true, "upload_url": "https://files.slack.com/upload/1", "file_id": "F1"}))
        } else if request.path.contains("completeUploadExternal") {
            ok(json!({"ok": true, "files": [{"id": "F1", "permalink": "https://x.slack.com/f"}]}))
        } else {
            ok(json!({"access_token": "invented", "name": "a.bin", "size": "1", "id": "1", "webViewLink": "https://drive/1"}))
        }
    })
    .await;
    let steps = [
        ("slack.slack_upload_file", connection("BOT_TOKEN", json!({"botToken": "xoxb-invented"})), json!({"channels": "C1", "file": file}), vec!["https://slack.com", "https://files.slack.com"]),
        ("google.gdrive_upload_file", connection("GOOGLE_OAUTH2", json!({"accessToken": "invented", "scope": "https://www.googleapis.com/auth/drive.file", "scopes": ["https://www.googleapis.com/auth/drive.file"], "grantedScopes": ["https://www.googleapis.com/auth/drive.file"]})), json!({"file": file, "fileName": "a.bin", "mimeType": "application/octet-stream"}), vec!["https://www.googleapis.com"]),
("gcs.gcs-upload-object", google(), json!({"bucket": "b", "objectName": "a.bin", "object": "a.bin", "file": file}), vec!["https://oauth2.googleapis.com", "https://storage.googleapis.com"]),
    ];
    for (step, connection, inputs, hosts) in steps {
        server.sent.lock().unwrap().clear();
        let mut separators = Vec::new();
        for _ in 0..2 {
            let result = run(step, &connection, inputs.clone(), &hosts, &server).await;
            let sent = server.sent.lock().unwrap().clone();
            let upload = sent.iter().rev().find(|request| request.content_type.starts_with("multipart/")).unwrap_or_else(|| panic!("{step}: nothing was uploaded: {result:?}"));
            let separator = upload.content_type.split_once("boundary=").unwrap().1.to_string();
            let marker = format!("\r\n--{separator}");
            let parts: Vec<usize> = upload.body.windows(marker.len()).enumerate().filter(|(_, bytes)| *bytes == marker.as_bytes()).map(|(at, _)| at).collect();
            let start = upload.body.windows(content.len()).position(|bytes| bytes == content).unwrap_or_else(|| panic!("{step}: the file is not whole"));
            assert!(parts.iter().all(|at| *at < start || *at >= start + content.len()), "{step}: the file is cut");
            assert!(parts.contains(&(start + content.len())), "{step}");
            separators.push(separator);
        }
        assert_ne!(separators[0], separators[1], "{step}");
    }
}

#[tokio::test]
async fn job33_lists_end_and_say_when_they_are_cut() {
    // OneLogin: a page without an item in the middle, then the last one.
    let onelogin = connection("ONELOGIN_OAUTH2", json!({"accessToken": "invented", "subdomain": "ACME"}));
    let page = |ids: Value, next: &str| -> Answer { (200, vec![("after-cursor", next.to_string())], ids.to_string()) };
    let server = serve(move |_, before| match before {
        0 => page(json!([{"id": 1}]), "b"),
        1 => page(json!([]), "c"),
        _ => page(json!([{"id": 2}]), ""),
    })
    .await;
    let out = run("onelogin.onelogin-list-users", &onelogin, json!({}), &["https://acme.onelogin.com"], &server).await.unwrap();
    assert_eq!((out["users"].as_array().unwrap().len(), &out["truncated"]), (2, &json!(false)), "{out}");

    // A server that names the same next page for ever.
    let server = serve(move |_, _| page(json!([{"id": 1}]), "again")).await;
    let out = run("onelogin.onelogin-list-users", &onelogin, json!({}), &["https://acme.onelogin.com"], &server).await.unwrap();
    assert_eq!((out["users"].as_array().unwrap().len(), &out["truncated"]), (2, &json!(true)), "{out}");
    assert_eq!(server.sent.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn job33_a_large_copy_goes_on_with_its_token() {
    let server = serve(|request, before| match request.path.as_str() {
        "/token" => ok(json!({"access_token": "invented"})),
        _ if before < 3 => ok(json!({"kind": "storage#rewriteResponse", "done": false, "rewriteToken": format!("t/{before}")})),
        _ => ok(json!({"done": true, "resource": {"name": "b", "size": "123"}})),
    })
    .await;
    let inputs = json!({"sourceBucket": "s", "sourceObject": "a", "destBucket": "d", "destObject": "b"});
    let out = run("gcs.gcs-copy-object", &google(), inputs, &["https://oauth2.googleapis.com", "https://storage.googleapis.com"], &server).await.unwrap();
    assert_eq!(out, json!({"name": "b", "bucket": "d", "size": 123}));
    let sent = server.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 4);
    assert!(sent[1].method == "POST" && !sent[1].path.contains("rewriteToken"));
    assert!(sent[2].path.ends_with("rewriteToken=t%2F1") && sent[3].path.ends_with("rewriteToken=t%2F2"), "{sent:?}");
}

#[tokio::test]
async fn job33_a_large_file_gets_more_time_and_a_slow_server_does_not() {
    // `size` bytes in ten parts, 100 ms apart.
    async fn fetch(size: usize, counts: bool) -> (Result<usize, String>, Duration) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut [0; 4096]).await;
            let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {size}\r\n\r\n").as_bytes()).await;
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = stream.write_all(&vec![b'x'; size / 10]).await;
            }
        });
        let opts = HttpGuardOptions {
            allow_private_ips: true,
            allow_insecure_http: true,
            timeout: Duration::from_millis(400),
            moved_bytes: counts.then(|| Arc::new(AtomicU64::new(0))),
            ..Default::default()
        };
        let start = Instant::now();
        let result = guarded_fetch(&format!("http://{address}/"), "GET", Default::default(), None, &opts, &EffectWitness::default()).await;
        (result.map(|reply| reply.body.len()).map_err(|error| error.to_string()), start.elapsed())
    }
    assert_eq!(fetch(1_000_000, true).await.0, Ok(1_000_000));
    for (size, counts) in [(100, true), (1_000_000, false)] {
        let (result, took) = fetch(size, counts).await;
        assert!(result.is_err() && took < Duration::from_millis(900), "{size} {counts}: {result:?} after {took:?}");
    }
}

#[test]
fn job33_old_ssh_keys_are_read_as_in_node() {
    use kf_engine::connectors::groups::g17::sftp::old_keys::public_key_of;
    let out = Command::new("node").arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tools/ssh-keys.mjs")).output().unwrap();
    let cases: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
    assert_eq!(cases.iter().filter(|case| case["key"].is_string()).count(), 4 * (3 + 4));
    assert_eq!(cases.len(), 4 * (3 + 4 * 3) + 2);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let rust = public_key_of(case["pem"].as_str().unwrap(), case["passphrase"].as_str());
        match (case["key"].as_str(), rust) {
            (Some(node), Ok(rust)) => assert_eq!(rust, node, "{name}"),
            (None, Err(rust)) if name == "camellia" => assert!(rust.contains("camellia-128-cbc") && rust.contains("ssh-keygen -p"), "{rust}"),
            (None, Err(rust)) if name == "DSA" => assert!(rust.contains("ssh-keygen -t ed25519"), "{rust}"),
            (None, Err(rust)) if name.ends_with("none") => assert_eq!(rust, case["error"].as_str().unwrap(), "{name}"),
            (None, Err(rust)) => assert_eq!(rust, "Malformed OpenSSH private key. Bad passphrase?", "{name}"),
            (node, rust) => panic!("{name}: {node:?} {} {rust:?}", case["error"]),
        }
    }
}
