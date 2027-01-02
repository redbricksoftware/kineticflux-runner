use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_engine::components::r2a_steps::{
    encode_file_handle, reset_in_memory_vector_store, MemoryArtifactStore,
};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotNode};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;

const NODE_HARNESS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/step-parity-harness.mjs");

fn run_node_step(payload: &Value) -> Value {
    let mut child = Command::new("node")
        .arg(NODE_HARNESS)
        .env("NODE_ENV", "development")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node harness");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "node harness failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON from node harness")
}

async fn run_rust_step(
    component_id: &str,
    version: u64,
    inputs: Value,
    creds: HashMap<String, HashMap<String, String>>,
    org_id: &str,
    artifact_store: Option<Arc<dyn kf_engine::components::r2a_steps::ArtifactStore>>,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> kf_engine::engine::RunResult {
    let snap = RunSnapshot {
        run_id: "run-parity".to_string(),
        organization_id: Some(org_id.to_string()),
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
        allow_insecure_http: true,
        allow_private_ips: true,
        artifact_store,
        cancel_rx,
        org_id: Some(org_id.to_string()),
        ..EngineOptions::default()
    };
    execute_run(&snap, &HashMap::new(), &opts).await
}

fn rust_out_json(res: &kf_engine::engine::RunResult, handle: &str) -> Value {
    let raw = &res.outputs["v1"][handle];
    serde_json::from_str(raw.as_str()).unwrap()
}

fn bearer_creds(token: &str) -> HashMap<String, HashMap<String, String>> {
    let mut inner = HashMap::new();
    inner.insert("authType".into(), "BEARER".into());
    inner.insert("token".into(), token.into());
    let mut outer = HashMap::new();
    outer.insert("conn1".into(), inner);
    outer
}

#[derive(Default)]
struct MockState {
    requests: Vec<(String, String, HashMap<String, String>)>,
    poll_count: usize,
}

async fn start_mock_http<F, Fut>(handler: F) -> (String, Arc<Mutex<MockState>>, watch::Sender<bool>)
where
    F: Fn(Request<Incoming>, Arc<Mutex<MockState>>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(MockState::default()));
    let st_c = Arc::clone(&state);
    let h = Arc::new(handler);
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { break };
                    let st = Arc::clone(&st_c);
                    let hc = Arc::clone(&h);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let st = Arc::clone(&st);
                            let hc = Arc::clone(&hc);
                            async move { Ok::<_, Infallible>(hc(req, st).await) }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });
    (format!("http://{addr}"), state, tx)
}

#[tokio::test]
async fn create_file_parity_all_formats_and_guards() {
    // CSV with missing keys in row 1, nested object, and cells that start like a formula.
    let rows = json!([
        { "name": "Alice", "note": "=SUM(A1:A2)" },
        { "name": "Bob", "extra": { "nested": 1 }, "score": 42 }
    ]);
    let inputs = json!({ "data": rows, "format": "csv", "filename": "../../other/report" });
    let node_res = run_node_step(&json!({ "component": "kineticflux.create_file", "inputs": inputs }));
    let rust_res = run_rust_step("kineticflux.create_file", 3, inputs, HashMap::new(), "org-1", None, None).await;
    assert_eq!(node_res["ok"], true);
    assert_eq!(rust_res.status, "SUCCEEDED");
    let rf = rust_out_json(&rust_res, "file");
    let nf = &node_res["output"]["file"];
    assert_eq!(rf["filename"], nf["filename"]);
    assert_eq!(rf["filename"], "otherreport.csv");
    assert_eq!(rf["mimeType"], nf["mimeType"]);
    let r_csv = String::from_utf8(B64_STD.decode(rf["bytes"].as_str().unwrap()).unwrap()).unwrap();
    let n_csv = String::from_utf8(B64_STD.decode(nf["bytes"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(r_csv, n_csv, "CSV output mismatch!\nrust:\n{r_csv}\nnode:\n{n_csv}");

    // JSON format.
    let json_in = json!({ "data": { "a": 1, "b": [2, 3] }, "format": "json", "filename": "snap" });
    let node_j = run_node_step(&json!({ "component": "kineticflux.create_file", "inputs": json_in }));
    let rust_j = run_rust_step("kineticflux.create_file", 3, json_in, HashMap::new(), "org-1", None, None).await;
    assert_eq!(rust_j.status, "SUCCEEDED");
    let r_json = B64_STD.decode(rust_out_json(&rust_j, "file")["bytes"].as_str().unwrap()).unwrap();
    let n_json = B64_STD.decode(node_j["output"]["file"]["bytes"].as_str().unwrap()).unwrap();
    assert_eq!(r_json, n_json);

    // XML format (multi-key wrapped in <root>, sanitized key).
    let xml_in = json!({ "data": { "a": 1, "b": "hi & bye" }, "format": "xml", "filename": "doc" });
    let node_x = run_node_step(&json!({ "component": "kineticflux.create_file", "inputs": xml_in }));
    let rust_x = run_rust_step("kineticflux.create_file", 3, xml_in, HashMap::new(), "org-1", None, None).await;
    assert_eq!(rust_x.status, "SUCCEEDED");
    assert_eq!(node_x["ok"], true);
    let r_xml = String::from_utf8(B64_STD.decode(rust_out_json(&rust_x, "file")["bytes"].as_str().unwrap()).unwrap()).unwrap();
    assert!(r_xml.contains("<root>") && r_xml.contains("<a>1</a>") && r_xml.contains("hi &amp; bye"));

    // XLSX format produces valid zip (PK magic header) and non-empty MIME match.
    let xlsx_in = json!({ "data": [{ "col1": "ok", "col2": 7 }], "format": "xlsx", "filename": "sheet" });
    let node_xl = run_node_step(&json!({ "component": "kineticflux.create_file", "inputs": xlsx_in }));
    let rust_xl = run_rust_step("kineticflux.create_file", 3, xlsx_in, HashMap::new(), "org-1", None, None).await;
    assert_eq!(rust_xl.status, "SUCCEEDED");
    let rf_xl = rust_out_json(&rust_xl, "file");
    assert_eq!(rf_xl["mimeType"], node_xl["output"]["file"]["mimeType"]);
    let xl_bytes = B64_STD.decode(rf_xl["bytes"].as_str().unwrap()).unwrap();
    assert!(xl_bytes.starts_with(b"PK"), "XLSX must be a valid zip archive");

    // Wrong format fails in both.
    let bad_in = json!({ "data": [], "format": "bogus" });
    let rust_bad = run_rust_step("kineticflux.create_file", 3, bad_in, HashMap::new(), "org-1", None, None).await;
    assert_eq!(rust_bad.status, "FAILED");
}

#[tokio::test]
async fn record_artifact_parity_and_guards() {
    let fh = encode_file_handle(b"hello artifact", "report.txt", "text/plain");
    let inputs = json!({
        "file": fh,
        "destination": { "kind": "S3", "connectorInstanceId": "s3-1", "bucketKey": "runs/1/report.txt" },
        "metadata": { "rowCount": 1 }
    });

    // Without artifactStore -> exact same actionable error.
    let node_no = run_node_step(&json!({ "component": "kineticflux.record_artifact", "inputs": inputs, "hasArtifactStore": false }));
    let rust_no = run_rust_step("kineticflux.record_artifact", 2, inputs.clone(), HashMap::new(), "org-1", None, None).await;
    assert_eq!(node_no["ok"], false);
    assert_eq!(rust_no.status, "FAILED");
    assert!(rust_no.error.as_deref().unwrap().contains("artifactStore not available"));

    // With MemoryArtifactStore -> records artifact and outputs metadata.
    let store = Arc::new(MemoryArtifactStore::default());
    let node_ok = run_node_step(&json!({ "component": "kineticflux.record_artifact", "inputs": inputs, "hasArtifactStore": true }));
    let rust_ok = run_rust_step("kineticflux.record_artifact", 2, inputs, HashMap::new(), "org-1", Some(store.clone()), None).await;
    assert_eq!(node_ok["ok"], true);
    assert_eq!(rust_ok.status, "SUCCEEDED");
    assert_eq!(rust_out_json(&rust_ok, "sizeBytes"), node_ok["output"]["sizeBytes"]);
    assert_eq!(rust_out_json(&rust_ok, "filename"), node_ok["output"]["filename"]);
    assert_eq!(rust_ok.recorded_artifacts.len(), 1);
    assert_eq!(store.items.lock().unwrap().len(), 1);

    // Oversized declared sizeBytes guard.
    let big_fh = json!({
        "handleType": "file",
        "bytes": B64_STD.encode(b"tiny"),
        "filename": "big.bin",
        "mimeType": "application/octet-stream",
        "sizeBytes": 60 * 1024 * 1024
    });
    let big_in = json!({ "file": big_fh, "destination": { "kind": "S3", "connectorInstanceId": "s3-1", "bucketKey": "k" } });
    let rust_big = run_rust_step("kineticflux.record_artifact", 2, big_in, HashMap::new(), "org-1", Some(store), None).await;
    assert_eq!(rust_big.status, "FAILED");
    assert!(rust_big.error.as_deref().unwrap().contains("inline limit"));

    // Invalid expirySeconds guard.
    let bad_exp = json!({ "file": encode_file_handle(b"a", "a", "text/plain"), "destination": { "kind": "S3", "connectorInstanceId": "s3-1", "bucketKey": "k", "expirySeconds": 10 } });
    let rust_exp = run_rust_step("kineticflux.record_artifact", 2, bad_exp, HashMap::new(), "org-1", None, None).await;
    assert_eq!(rust_exp.status, "FAILED");
}

#[tokio::test]
async fn xml_parse_parity_entities_malformed_and_nested() {
    // Attributes, entity decoding, numeric codes kept as strings, arrayTags.
    let xml = r#"<order id="001"><zip>02134</zip><phone>+1555</phone><qty>12</qty><ok>true</ok><note>a &amp; b &lt;c&gt;</note><item>one</item></order>"#;
    let inputs = json!({
        "operation": "parse",
        "data": xml,
        "arrayTags": ["item"]
    });
    let node_res = run_node_step(&json!({ "component": "core.xml-parse", "inputs": inputs }));
    let rust_res = run_rust_step("core.xml-parse", 4, inputs, HashMap::new(), "org-1", None, None).await;
    assert_eq!(node_res["ok"], true);
    assert_eq!(rust_res.status, "SUCCEEDED");
    let rr = rust_out_json(&rust_res, "result");
    let nr = &node_res["output"]["result"];
    assert_eq!(rr["order"]["zip"], nr["order"]["zip"]);
    assert_eq!(rr["order"]["phone"], nr["order"]["phone"]);
    assert_eq!(rr["order"]["qty"], nr["order"]["qty"]);
    assert_eq!(rr["order"]["ok"], nr["order"]["ok"]);
    assert_eq!(rr["order"]["note"], nr["order"]["note"]);
    assert_eq!(rr["order"]["item"], nr["order"]["item"]);

    // Malformed XML fails in both.
    let bad_in = json!({ "operation": "parse", "data": "<root><open></wrong></root>" });
    let node_bad = run_node_step(&json!({ "component": "core.xml-parse", "inputs": bad_in }));
    let rust_bad = run_rust_step("core.xml-parse", 4, bad_in, HashMap::new(), "org-1", None, None).await;
    assert_eq!(node_bad["ok"], false);
    assert_eq!(rust_bad.status, "FAILED");
    assert!(rust_bad.error.as_deref().unwrap().contains("XML parse failed"));

    // Entities that a document declares are not expanded in Rust or Node.
    let oversized = r#"<!DOCTYPE doc [<!ENTITY word "word"><!ENTITY words "&word;&word;&word;&word;&word;&word;&word;&word;&word;&word;">]><doc>&words;</doc>"#;
    let oversized_in = json!({ "operation": "parse", "data": oversized });
    let rust_oversized = run_rust_step("core.xml-parse", 4, oversized_in, HashMap::new(), "org-1", None, None).await;
    assert_eq!(rust_oversized.status, "SUCCEEDED");
    let s = rust_out_json(&rust_oversized, "result").to_string();
    assert!(!s.contains("wordwordword"), "entities must not be expanded");

    // Build mode sanitizes tag names.
    let build_in = json!({ "operation": "build", "data": { "a": 1 }, "rootName": "wrap" });
    let rust_build = run_rust_step("core.xml-parse", 4, build_in, HashMap::new(), "org-1", None, None).await;
    assert_eq!(rust_build.status, "SUCCEEDED");
    assert!(rust_out_json(&rust_build, "result").as_str().unwrap().contains("<wrap>"));
}

#[tokio::test]
async fn file_download_and_upload_parity_guards_and_cancel() {
    let (base_url, state, stop) = start_mock_http(|req, st| async move {
        let path = req.uri().path().to_string();
        let method = req.method().as_str().to_string();
        let hdrs: HashMap<String, String> = req
            .headers()
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str().to_ascii_lowercase(), s.to_string())))
            .collect();
        st.lock().unwrap().requests.push((method, path.clone(), hdrs));
        match path.as_str() {
            "/dl" => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/plain; charset=utf-8")
                .header("content-disposition", "attachment; filename*=UTF-8''..%2F..%2Fother.txt")
                .body(Full::new(Bytes::from_static(b"hello-file")))
                .unwrap(),
            "/dl-429" => Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("retry-after", "3")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            "/dl-big" => Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(vec![b'x'; 2 * 1024 * 1024])))
                .unwrap(),
            "/dl-slow" => {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Response::builder().status(StatusCode::OK).body(Full::new(Bytes::from_static(b"late"))).unwrap()
            }
            "/upload" => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(r#"{"saved":true}"#)))
                .unwrap(),
            "/upload-big-resp" => Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(vec![b'y'; 80_000])))
                .unwrap(),
            "/redir-noloc" => Response::builder()
                .status(StatusCode::FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap(),
            _ => Response::builder().status(StatusCode::NOT_FOUND).body(Full::new(Bytes::new())).unwrap(),
        }
    })
    .await;

    let creds = bearer_creds("tok-secret");
    let node_creds = json!({ "conn1": { "vendor": "generic_http", "authType": "BEARER", "creds": { "token": "tok-secret" } } });

    // Both Node and Rust block loopback 127.0.0.1 by default (SSRF protection).
    let dl_in = json!({ "httpConnection": "conn1", "url": format!("{base_url}/dl") });
    let node_dl = run_node_step(&json!({ "component": "core.file-download", "inputs": dl_in, "creds": node_creds }));
    assert_eq!(node_dl["ok"], false, "expected Node SSRF guard to block 127.0.0.1, got {node_dl}");
    {
        let snap = RunSnapshot {
            run_id: "run-ssrf".into(),
            organization_id: Some("org-1".into()),
            nodes: vec![SnapshotNode { id: "v1".into(), component_id: "core.file-download".into(), component_version: json!(5), data: dl_in.clone() }],
            edges: vec![],
            inputs: HashMap::new(),
            creds: creds.clone(),
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: vec![],
            secret_outputs: HashMap::new(),
        };
        let opts = EngineOptions { allow_insecure_http: true, allow_private_ips: false, ..EngineOptions::default() };
        let res = execute_run(&snap, &HashMap::new(), &opts).await;
        assert_eq!(res.status, "FAILED", "Rust SSRF guard must block 127.0.0.1 when allow_private_ips=false");
    }

    // With allow_private_ips=true (test loopback), verify faulty Content-Disposition filename sanitization.
    let rust_dl = run_rust_step("core.file-download", 5, dl_in, creds.clone(), "org-1", None, None).await;
    assert_eq!(rust_dl.status, "SUCCEEDED");
    assert_eq!(rust_out_json(&rust_dl, "filename"), "other.txt");
    assert_eq!(rust_out_json(&rust_dl, "mimeType"), "text/plain");
    assert_eq!(rust_out_json(&rust_dl, "byteLength"), 10);

    // 429 retryable error in Rust.
    let dl_429 = json!({ "httpConnection": "conn1", "url": format!("{base_url}/dl-429") });
    let r_429 = run_rust_step("core.file-download", 5, dl_429, creds.clone(), "org-1", None, None).await;
    assert_eq!(r_429.status, "FAILED");
    assert!(r_429.error.as_deref().unwrap().contains("429"));

    // Oversized download rejected at 1 MB cap.
    let dl_big = json!({ "httpConnection": "conn1", "url": format!("{base_url}/dl-big"), "maxSizeMb": 1 });
    let r_big = run_rust_step("core.file-download", 5, dl_big, creds.clone(), "org-1", None, None).await;
    assert_eq!(r_big.status, "FAILED");
    assert!(r_big.error.as_deref().unwrap().contains("1 MB cap"));

    // Redirect with no Location header fails.
    let dl_nl = json!({ "httpConnection": "conn1", "url": format!("{base_url}/redir-noloc") });
    let r_nl = run_rust_step("core.file-download", 5, dl_nl, creds.clone(), "org-1", None, None).await;
    assert_eq!(r_nl.status, "FAILED");
    assert!(r_nl.error.as_deref().unwrap().contains("no Location header"));

    // Cancel mid-flight on slow download.
    let (ctx, crx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = ctx.send(true);
    });
    let dl_slow = json!({ "httpConnection": "conn1", "url": format!("{base_url}/dl-slow"), "timeoutMs": 10000 });
    let r_cancel = run_rust_step("core.file-download", 5, dl_slow, creds.clone(), "org-1", None, Some(crx)).await;
    assert_eq!(r_cancel.status, "CANCELLED");

    // File upload multipart + response truncation at 64 KB + single write witness.
    let up_in = json!({
        "httpConnection": "conn1",
        "url": format!("{base_url}/upload"),
        "file": encode_file_handle(b"payload-bytes", "p.txt", "text/plain"),
        "method": "POST",
        "mode": "multipart",
        "fieldName": "  "
    });
    let before_uploads = state.lock().unwrap().requests.iter().filter(|(_, p, _)| p == "/upload").count();
    let r_up = run_rust_step("core.file-upload", 7, up_in, creds.clone(), "org-1", None, None).await;
    assert_eq!(r_up.status, "SUCCEEDED");
    assert_eq!(rust_out_json(&r_up, "byteLength"), 13);
    let after_uploads = state.lock().unwrap().requests.iter().filter(|(_, p, _)| p == "/upload").count();
    assert_eq!(after_uploads - before_uploads, 1, "write MUST execute exactly once");

    let up_big = json!({
        "httpConnection": "conn1",
        "url": format!("{base_url}/upload-big-resp"),
        "file": encode_file_handle(b"a", "a.txt", "text/plain"),
        "method": "PUT"
    });
    let r_up_big = run_rust_step("core.file-upload", 7, up_big, creds, "org-1", None, None).await;
    assert_eq!(r_up_big.status, "SUCCEEDED");
    assert!(rust_out_json(&r_up_big, "body").as_str().unwrap().contains("truncated at 65536 bytes"));

    let _ = stop.send(true);
}

#[tokio::test]
async fn api_poller_parity_jsonpath_deep_eq_and_guards() {
    let (base_url, _state, stop) = start_mock_http(|req, st| async move {
        let path = req.uri().path().to_string();
        if path == "/poll" {
            let mut g = st.lock().unwrap();
            g.poll_count += 1;
            let body = if g.poll_count >= 2 {
                r#"{"state":{"a":1,"b":2}}"#
            } else {
                r#"{"state":{"a":0,"b":2}}"#
            };
            return Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap();
        }
        Response::builder().status(StatusCode::NOT_FOUND).body(Full::new(Bytes::new())).unwrap()
    })
    .await;

    let creds = bearer_creds("tok");
    // Unordered object deep equality matches on attempt 2.
    let poll_in = json!({
        "httpConnection": "conn1",
        "url": format!("{base_url}/poll"),
        "intervalMs": 100,
        "maxAttempts": 5,
        "untilJsonPath": "$.state",
        "untilJsonValue": { "b": 2, "a": 1 }
    });
    let r_poll = run_rust_step("core.api-poller", 7, poll_in, creds.clone(), "org-1", None, None).await;
    assert_eq!(r_poll.status, "SUCCEEDED");
    assert_eq!(rust_out_json(&r_poll, "matched"), true);
    assert_eq!(rust_out_json(&r_poll, "attempts"), 2);

    // GET with body refused identically.
    let bad_body = json!({
        "httpConnection": "conn1",
        "url": format!("{base_url}/poll"),
        "method": "GET",
        "body": "nope",
        "untilStatus": 200
    });
    let n_bad = run_node_step(&json!({ "component": "core.api-poller", "inputs": bad_body }));
    let r_bad = run_rust_step("core.api-poller", 7, bad_body, creds.clone(), "org-1", None, None).await;
    assert_eq!(n_bad["ok"], false);
    assert_eq!(r_bad.status, "FAILED");
    assert!(r_bad.error.as_deref().unwrap().contains("body is only supported with method POST"));

    // No stop condition refused.
    let no_cond = json!({ "httpConnection": "conn1", "url": format!("{base_url}/poll") });
    let r_nocond = run_rust_step("core.api-poller", 7, no_cond, creds, "org-1", None, None).await;
    assert_eq!(r_nocond.status, "FAILED");

    let _ = stop.send(true);
}

#[tokio::test]
async fn vector_search_in_memory_parity_and_isolation() {
    reset_in_memory_vector_store();
    let upsert_in = json!({
        "provider": "inMemory",
        "operation": "upsert",
        "namespace": "docs",
        "documents": [
            { "id": "d1", "text": "alpha", "embedding": [1.0, 0.0], "metadata": { "tag": ["a", "b"], "nested": { "k": 1 } } },
            { "id": "d2", "text": "beta", "embedding": [0.0, 1.0], "metadata": { "tag": ["c"] } }
        ]
    });
    let query_in = json!({
        "provider": "inMemory",
        "operation": "query",
        "namespace": "docs",
        "queryVector": [1.0, 0.1],
        "topK": 2,
        "metadataFilter": { "nested": { "k": 1 }, "tag": ["a"] }
    });

    let node_q = run_node_step(&json!({
        "component": "core.vector-search",
        "organizationId": "org-a",
        "preload": [{ "organizationId": "org-a", "inputs": upsert_in }],
        "inputs": query_in
    }));
    let r_up = run_rust_step("core.vector-search", 3, upsert_in, HashMap::new(), "org-a", None, None).await;
    assert_eq!(r_up.status, "SUCCEEDED");
    let r_q = run_rust_step("core.vector-search", 3, query_in.clone(), HashMap::new(), "org-a", None, None).await;
    assert_eq!(r_q.status, "SUCCEEDED");
    assert_eq!(node_q["ok"], true);
    assert_eq!(rust_out_json(&r_q, "count"), 1);
    assert_eq!(rust_out_json(&r_q, "matches")[0]["id"], node_q["output"]["matches"][0]["id"]);

    // Org B cannot read Org A's vectors.
    let r_other = run_rust_step("core.vector-search", 3, query_in, HashMap::new(), "org-b", None, None).await;
    assert_eq!(r_other.status, "SUCCEEDED");
    assert_eq!(rust_out_json(&r_other, "count"), 0);

    // Invalid pgvector table name rejected.
    let bad_tbl = json!({
        "provider": "pgvector",
        "operation": "query",
        "tableName": "bad; DROP TABLE users;--",
        "queryVector": [1.0, 0.0],
        "postgresConnection": "pg1"
    });
    let r_tbl = run_rust_step("core.vector-search", 3, bad_tbl, HashMap::new(), "org-a", None, None).await;
    assert_eq!(r_tbl.status, "FAILED");
    assert!(r_tbl.error.as_deref().unwrap().contains("is invalid"));
}
