use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use kf_engine::components::r2a_steps::{
    encode_file_handle, reset_in_memory_vector_store, MemoryArtifactStore,
};
use kf_engine::engine::{
    execute_run, EngineOptions, RunSnapshot, SnapshotNode, TestEndpointOverrides,
};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;

const HOOKED_HARNESS: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/tools/core-step-hooked-harness.mjs");

#[derive(Clone)]
struct PreparedAnswer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl PreparedAnswer {
    fn json(status: u16, body: &str) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
        }
    }

    fn text(status: u16, content_type: &str, body: &[u8]) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), content_type.into())],
            body: body.to_vec(),
        }
    }

    fn with_header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.to_string(), v.to_string()));
        self
    }

    fn to_node_json(&self) -> Value {
        json!({
            "status": self.status,
            "headers": self.headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
            "bodyBase64": B64_STD.encode(&self.body),
        })
    }
}

#[derive(Clone)]
enum ErrorExpect {
    /// Both fail; Rust error must contain the exact substring.
    ExactOrContains(&'static str),
    /// Both fail with Zod/schema error; Rust error must mention Node's `firstZodPath`.
    SameFirstZodPath,
    /// Both fail; compare `retryable` strictly and optional `retryAfterMs` presence.
    RetryableMatch,
    /// Both fail with exact `unreadableAnswer.ts` text and `retryable == false`.
    UnreadableWrite(&'static str),
}

#[derive(Clone)]
enum OutputExpect {
    /// Exact JSON equality (after sorting top-level handle keys).
    Exact,
    /// Normalize listed dot paths before exact comparison.
    NormalizeDynamic(&'static [&'static str]),
    /// XLSX zip check (`PK` header + matching filename/mimeType).
    XlsxZip,
}

#[derive(Clone)]
struct HookedCase {
    name: String,
    is_ordinary: bool,
    inputs: Value,
    rust_creds: HashMap<String, HashMap<String, String>>,
    node_creds: Value,
    prepared: Vec<PreparedAnswer>,
    org_id: &'static str,
    has_artifact_store: bool,
    pre_abort: bool,
    compare_requests: bool,
    compare_body_bytes: bool,
    compare_headers: &'static [&'static str],
    out_expect: OutputExpect,
    err_expect: Option<ErrorExpect>,
    allow_local_tcp: bool,
}

impl HookedCase {
    fn ordinary(name: impl Into<String>, inputs: Value) -> Self {
        Self {
            name: name.into(),
            is_ordinary: true,
            inputs,
            rust_creds: HashMap::new(),
            node_creds: json!({}),
            prepared: vec![],
            org_id: "org-r2y",
            has_artifact_store: false,
            pre_abort: false,
            compare_requests: false,
            compare_body_bytes: false,
            compare_headers: &[],
            out_expect: OutputExpect::Exact,
            err_expect: None,
            allow_local_tcp: false,
        }
    }

    fn odd(name: impl Into<String>, inputs: Value) -> Self {
        Self {
            is_ordinary: false,
            ..Self::ordinary(name, inputs)
        }
    }

    fn with_creds(
        mut self,
        rust_creds: HashMap<String, HashMap<String, String>>,
        node_creds: Value,
    ) -> Self {
        self.rust_creds = rust_creds;
        self.node_creds = node_creds;
        self
    }

    fn with_answers(mut self, prepared: Vec<PreparedAnswer>) -> Self {
        self.prepared = prepared;
        self.compare_requests = true;
        self
    }

    fn with_body_cmp(mut self) -> Self {
        self.compare_body_bytes = true;
        self
    }

    fn with_header_cmp(mut self, headers: &'static [&'static str]) -> Self {
        self.compare_headers = headers;
        self
    }

    fn with_artifact_store(mut self) -> Self {
        self.has_artifact_store = true;
        self
    }

    fn with_pre_abort(mut self) -> Self {
        self.pre_abort = true;
        self
    }

    fn with_out(mut self, out_expect: OutputExpect) -> Self {
        self.out_expect = out_expect;
        self
    }

    fn with_err(mut self, err_expect: ErrorExpect) -> Self {
        self.err_expect = Some(err_expect);
        self
    }
}

fn single_cred(
    id: &str,
    vendor: Option<&str>,
    auth_type: &str,
    pairs: &[(&str, &str)],
) -> (HashMap<String, HashMap<String, String>>, Value) {
    let mut inner = HashMap::new();
    inner.insert("authType".into(), auth_type.into());
    if let Some(v) = vendor {
        inner.insert("vendor".into(), v.into());
    }
    let mut node_inner = Map::new();
    for (k, v) in pairs {
        inner.insert((*k).into(), (*v).into());
        node_inner.insert((*k).into(), json!(v));
    }
    let mut rust_map = HashMap::new();
    rust_map.insert(id.into(), inner);

    let mut entry = Map::new();
    if let Some(v) = vendor {
        entry.insert("vendor".into(), json!(v));
    }
    entry.insert("authType".into(), json!(auth_type));
    entry.insert("creds".into(), Value::Object(node_inner));
    let mut node_map = Map::new();
    node_map.insert(id.into(), Value::Object(entry));
    (rust_map, Value::Object(node_map))
}

fn run_node_hooked_batch(payload: &Value) -> Vec<Value> {
    let mut child = Command::new("node")
        .arg(HOOKED_HARNESS)
        .env("NODE_ENV", "development")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn core-step-hooked-harness.mjs");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "core-step-hooked-harness.mjs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON array from hooked harness")
}

#[derive(Clone, Debug)]
struct RecordedHttpReq {
    method: String,
    path_and_query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct MockQueueState {
    queue: Vec<PreparedAnswer>,
    idx: usize,
    recorded: Vec<RecordedHttpReq>,
}

async fn start_queue_mock_server() -> (
    String,
    Arc<Mutex<MockQueueState>>,
    watch::Sender<bool>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(MockQueueState {
        queue: vec![],
        idx: 0,
        recorded: vec![],
    }));
    let st_c = Arc::clone(&state);
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { break };
                    let st = Arc::clone(&st_c);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let st = Arc::clone(&st);
                            async move {
                                let method = req.method().to_string();
                                let pq = req
                                    .uri()
                                    .path_and_query()
                                    .map(|x| x.as_str().to_string())
                                    .unwrap_or_else(|| "/".into());
                                let headers: HashMap<String, String> = req
                                    .headers()
                                    .iter()
                                    .map(|(k, v)| (k.as_str().to_lowercase(), v.to_str().unwrap_or("").to_string()))
                                    .collect();
                                let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                                let ans = {
                                    let mut g = st.lock().unwrap();
                                    g.recorded.push(RecordedHttpReq {
                                        method,
                                        path_and_query: pq,
                                        headers,
                                        body,
                                    });
                                    let i = g.idx;
                                    g.idx += 1;
                                    g.queue.get(i).cloned().unwrap_or_else(|| PreparedAnswer::text(599, "text/plain", b"unprepared rust request"))
                                };
                                let mut b = Response::builder().status(ans.status);
                                for (k, v) in ans.headers {
                                    b = b.header(k, v);
                                }
                                Ok::<_, Infallible>(b.body(Full::new(Bytes::from(ans.body))).unwrap())
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });
    (format!("http://{addr}"), state, tx)
}

fn rust_output_object(res: &kf_engine::engine::RunResult) -> Value {
    let mut m = Map::new();
    if let Some(outputs) = res.outputs.get("v1") {
        for (k, v) in outputs {
            m.insert(k.clone(), serde_json::from_str(v.as_str()).unwrap());
        }
    }
    Value::Object(m)
}

fn sort_top_level_handles(v: &Value) -> Value {
    let Some(obj) = v.as_object() else {
        return v.clone();
    };
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort();
    let mut out = Map::new();
    for k in keys {
        out.insert(k.clone(), obj[k].clone());
    }
    Value::Object(out)
}

fn normalize_field(val: &mut Value, path: &str) {
    let parts: Vec<&str> = path.split('.').collect();
    let mut cur = val;
    for (i, p) in parts.iter().enumerate() {
        if i + 1 == parts.len() {
            if let Value::Object(m) = cur {
                if m.contains_key(*p) {
                    m.insert((*p).to_string(), json!("<dynamic>"));
                }
            }
        } else if let Value::Object(m) = cur {
            if let Some(next) = m.get_mut(*p) {
                cur = next;
            } else {
                return;
            }
        } else {
            return;
        }
    }
}

fn url_path_and_query(raw: &str) -> String {
    let u = url::Url::parse(raw).unwrap_or_else(|_| panic!("invalid url: {raw}"));
    match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_string(),
    }
}

fn node_header_value(req: &Value, name: &str) -> Option<String> {
    let target = name.to_ascii_lowercase();
    req["headers"].as_array()?.iter().find_map(|pair| {
        let arr = pair.as_array()?;
        if arr.first()?.as_str()?.eq_ignore_ascii_case(&target) {
            Some(arr.get(1)?.as_str()?.to_string())
        } else {
            None
        }
    })
}

async fn run_hooked_suite(component: &str, version: u64, cases: Vec<HookedCase>) {
    let (mock_base, mock_state, mock_stop) = start_queue_mock_server().await;
    let overrides = TestEndpointOverrides {
        sendgrid_base_url: Some(mock_base.clone()),
        twilio_base_url: Some(mock_base.clone()),
        aws_sns_endpoint: Some(mock_base.clone()),
        discord_base_url: Some(mock_base.clone()),
        http_origin_rewrites: HashMap::from([("https://parity.example".to_string(), mock_base.clone())]),
        smtp_connect_override: None,
    };

    let node_payload: Vec<Value> = cases
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "component": component,
                "kind": if c.is_ordinary { "ordinary" } else { "odd" },
                "inputs": c.inputs,
                "creds": c.node_creds,
                "preparedAnswers": c.prepared.iter().map(PreparedAnswer::to_node_json).collect::<Vec<_>>(),
                "organizationId": c.org_id,
                "hasArtifactStore": c.has_artifact_store,
                "preAbort": c.pre_abort,
                "allowLocalTcp": c.allow_local_tcp,
            })
        })
        .collect();
    let node_results = run_node_hooked_batch(&Value::Array(node_payload));

    let mut ord_total = 0usize;
    let mut ord_node_ok = 0usize;
    let mut odd_node_ok = 0usize;
    let mut odd_node_err = 0usize;

    for (c, n) in cases.iter().zip(node_results.into_iter()) {
        assert!(
            n.get("fatalError").is_none(),
            "[{component} / {}] fatal hook error: {}",
            c.name,
            n["fatalError"]
        );
        let node_ok = n["ok"] == true;
        if c.is_ordinary {
            ord_total += 1;
            assert!(
                node_ok && n.get("ordinaryFailed").is_none(),
                "[{component} / {}] ORDINARY case FAILED in Node: {n}",
                c.name
            );
            ord_node_ok += 1;
        } else if node_ok {
            odd_node_ok += 1;
        } else {
            odd_node_err += 1;
        }

        // Reset mock server queue before Rust execution.
        {
            let mut g = mock_state.lock().unwrap();
            g.queue = c.prepared.clone();
            g.idx = 0;
            g.recorded.clear();
        }
        if component == "core.vector-search" {
            reset_in_memory_vector_store();
        }

        let store: Option<Arc<dyn kf_engine::components::r2a_steps::ArtifactStore>> =
            if c.has_artifact_store {
                Some(Arc::new(MemoryArtifactStore::default()))
            } else {
                None
            };
        let cancel_rx = if c.pre_abort {
            let (_tx, rx) = watch::channel(true);
            Some(rx)
        } else {
            None
        };
        let snap = RunSnapshot {
            run_id: format!("r2y-{}", c.name),
            organization_id: Some(c.org_id.to_string()),
            nodes: vec![SnapshotNode {
                id: "v1".to_string(),
                component_id: component.to_string(),
                component_version: json!(version),
                data: c.inputs.clone(),
            }],
            edges: vec![],
            inputs: HashMap::new(),
            creds: c.rust_creds.clone(),
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: vec![],
            secret_outputs: HashMap::new(),
        };
        let opts = EngineOptions {
            allow_insecure_http: false,
            allow_private_ips: false,
            artifact_store: store,
            cancel_rx,
            org_id: Some(c.org_id.to_string()),
            test_endpoint_overrides: Some(overrides.clone()),
            ..EngineOptions::default()
        };
        let r = execute_run(&snap, &HashMap::new(), &opts).await;
        let rust_ok = r.status == "SUCCEEDED";

        assert_eq!(
            node_ok, rust_ok,
            "[{component} / {}] status mismatch: node_ok={node_ok} ({}) rust_status={} ({:?})",
            c.name, n["error"], r.status, r.error
        );

        let rust_reqs = mock_state.lock().unwrap().recorded.clone();
        if c.compare_requests {
            let node_reqs = n["requests"].as_array().expect("node requests array");
            assert_eq!(
                rust_reqs.len(),
                node_reqs.len(),
                "[{component} / {}] request count mismatch: rust={} node={}",
                c.name,
                rust_reqs.len(),
                node_reqs.len()
            );
            for (ri, (rr, nr)) in rust_reqs.iter().zip(node_reqs.iter()).enumerate() {
                assert_eq!(
                    rr.method,
                    nr["method"].as_str().unwrap(),
                    "[{component} / {}] req #{ri} method mismatch",
                    c.name
                );
                assert_eq!(
                    rr.path_and_query,
                    url_path_and_query(nr["url"].as_str().unwrap()),
                    "[{component} / {}] req #{ri} path+query mismatch",
                    c.name
                );
                for h in c.compare_headers {
                    let lh = h.to_ascii_lowercase();
                    assert_eq!(
                        rr.headers.get(&lh).map(String::as_str),
                        node_header_value(nr, &lh).as_deref(),
                        "[{component} / {}] req #{ri} header '{lh}' mismatch",
                        c.name
                    );
                }
                if c.compare_body_bytes {
                    let nb = B64_STD
                        .decode(nr["bodyBase64"].as_str().unwrap_or(""))
                        .expect("valid base64 body");
                    assert_eq!(
                        rr.body,
                        nb,
                        "[{component} / {}] req #{ri} body bytes mismatch:\n  rust={}\n  node={}",
                        c.name,
                        String::from_utf8_lossy(&rr.body),
                        String::from_utf8_lossy(&nb)
                    );
                }
            }
        }

        if node_ok {
            let mut nv = n["output"].clone();
            let mut rv = rust_output_object(&r);
            // Hyper automatically attaches `date` and `content-length` headers on loopback HTTP responses;
            // normalize them when comparing `responseHeaders` against the in-process Node mock.
            if let (Some(nh), Some(rh)) = (
                nv.get_mut("responseHeaders").and_then(Value::as_object_mut),
                rv.get_mut("responseHeaders").and_then(Value::as_object_mut),
            ) {
                for auto_hdr in ["date", "content-length"] {
                    if !nh.contains_key(auto_hdr) {
                        rh.remove(auto_hdr);
                    }
                }
            }
            match c.out_expect {
                OutputExpect::Exact => {
                    assert_eq!(
                        sort_top_level_handles(&rv).to_string(),
                        sort_top_level_handles(&nv).to_string(),
                        "[{component} / {}] output mismatch",
                        c.name
                    );
                }
                OutputExpect::NormalizeDynamic(paths) => {
                    for p in paths {
                        normalize_field(&mut nv, p);
                        normalize_field(&mut rv, p);
                    }
                    assert_eq!(
                        sort_top_level_handles(&rv).to_string(),
                        sort_top_level_handles(&nv).to_string(),
                        "[{component} / {}] normalized output mismatch",
                        c.name
                    );
                }
                OutputExpect::XlsxZip => {
                    assert_eq!(rv["file"]["filename"], nv["file"]["filename"]);
                    assert_eq!(rv["file"]["mimeType"], nv["file"]["mimeType"]);
                    let rb = B64_STD.decode(rv["file"]["bytes"].as_str().unwrap()).unwrap();
                    let nb = B64_STD.decode(nv["file"]["bytes"].as_str().unwrap()).unwrap();
                    assert!(rb.starts_with(b"PK") && nb.starts_with(b"PK"));
                }
            }
        } else {
            let n_msg = n["error"]["message"].as_str().unwrap_or("");
            let r_msg = r.error.as_deref().unwrap_or("");
            let n_retryable = n["error"]["retryable"].as_bool();
            let r_retryable = r.failures.first().map(|f| f.retryable);
            let expect = c.err_expect.as_ref().unwrap_or_else(|| {
                panic!("[{component} / {}] unexpected failure: node={n_msg:?} rust={r_msg:?}", c.name)
            });
            match expect {
                ErrorExpect::ExactOrContains(sub) => {
                    assert!(
                        r_msg.contains(sub),
                        "[{component} / {}] rust error {r_msg:?} missing {sub:?} (node={n_msg:?})",
                        c.name
                    );
                }
                ErrorExpect::SameFirstZodPath => {
                    let first_path = n["error"]["firstZodPath"].as_str().unwrap_or_else(|| {
                        panic!("[{component} / {}] expected Zod error in Node, got: {}", c.name, n["error"])
                    });
                    if !first_path.is_empty() {
                        assert!(
                            r_msg.contains(first_path),
                            "[{component} / {}] rust error {r_msg:?} missing first Zod path {first_path:?}",
                            c.name
                        );
                    }
                }
                ErrorExpect::RetryableMatch => {
                    if let Some(nr) = n_retryable {
                        assert_eq!(
                            r_retryable,
                            Some(nr),
                            "[{component} / {}] retryable mismatch: node={nr} rust={r_retryable:?}",
                            c.name
                        );
                    }
                }
                ErrorExpect::UnreadableWrite(vendor_name) => {
                    let expected_text =
                        kf_engine::unreadable_answer::unreadable_answer_write_message(vendor_name);
                    assert_eq!(n_msg, expected_text, "[{component} / {}] node msg mismatch", c.name);
                    let in_step = format!("Component '{component}' at vertex 'v1' threw: {expected_text}");
                    assert_eq!(r_msg, in_step, "[{component} / {}] rust msg mismatch", c.name);
                    assert_eq!(r_retryable, Some(false), "[{component} / {}] must not be retryable", c.name);
                }
            }
        }
    }

    let _ = mock_stop.send(true);
    println!(
        "HOOKED PARITY {component} v{version}: total={} ordinary_node_ok={ord_node_ok}/{ord_total} odd_node_ok={odd_node_ok} odd_node_err={odd_node_err}",
        cases.len()
    );
}

#[tokio::test]
async fn r2y_hooked_http_core_steps_parity() {
    let (bearer_r, bearer_n) = single_cred("cb", Some("generic_http"), "BEARER", &[("token", "tok-1")]);
    let (none_r, none_n) = single_cred("cn", Some("generic_http"), "NONE", &[]);

    // 1. core.file-download (v5)
    let dl_cases = vec![
        HookedCase::ordinary(
            "basic-bearer",
            json!({"httpConnection":"cb","url":"https://parity.example/files/a.txt"}),
        )
        .with_creds(bearer_r.clone(), bearer_n.clone())
        .with_answers(vec![PreparedAnswer::text(200, "text/plain", b"hello-dl")])
        .with_header_cmp(&["authorization"]),
        HookedCase::ordinary(
            "rfc5987-filename",
            json!({"httpConnection":"cb","url":"https://parity.example/files/raw"}),
        )
        .with_creds(bearer_r.clone(), bearer_n.clone())
        .with_answers(vec![
            PreparedAnswer::text(200, "text/plain; charset=utf-8", b"payload")
                .with_header("content-disposition", "attachment; filename*=UTF-8''..%2F..%2Fnote%201.txt"),
        ])
        .with_header_cmp(&["authorization"]),
        HookedCase::ordinary(
            "redirect-same-origin",
            json!({"httpConnection":"cb","url":"https://parity.example/start"}),
        )
        .with_creds(bearer_r.clone(), bearer_n.clone())
        .with_answers(vec![
            PreparedAnswer::text(302, "text/plain", b"").with_header("location", "https://parity.example/final.bin"),
            PreparedAnswer::text(200, "application/octet-stream", b"\x01\x02\x03"),
        ])
        .with_header_cmp(&["authorization"]),
        HookedCase::odd(
            "http-429-retry-after",
            json!({"httpConnection":"cn","url":"https://parity.example/slow"}),
        )
        .with_creds(none_r.clone(), none_n.clone())
        .with_answers(vec![PreparedAnswer::text(429, "text/plain", b"slow").with_header("retry-after", "5")])
        .with_err(ErrorExpect::RetryableMatch),
        HookedCase::odd(
            "http-404",
            json!({"httpConnection":"cn","url":"https://parity.example/missing"}),
        )
        .with_creds(none_r.clone(), none_n.clone())
        .with_answers(vec![PreparedAnswer::text(404, "text/plain", b"nope")])
        .with_err(ErrorExpect::RetryableMatch),
        HookedCase::odd(
            "zod-missing-url",
            json!({"httpConnection":"cn"}),
        )
        .with_creds(none_r.clone(), none_n.clone())
        .with_err(ErrorExpect::SameFirstZodPath),
        HookedCase::odd(
            "zod-maxSizeMb-null",
            json!({"httpConnection":"cn","url":"https://parity.example/a","maxSizeMb":null}),
        )
        .with_creds(none_r.clone(), none_n.clone())
        .with_err(ErrorExpect::SameFirstZodPath),
        HookedCase::odd(
            "ssrf-loopback-blocked",
            json!({"httpConnection":"cn","url":"http://127.0.0.1/secret"}),
        )
        .with_creds(none_r.clone(), none_n.clone())
        .with_err(ErrorExpect::ExactOrContains("")),
        HookedCase::odd(
            "pre-aborted-download",
            json!({"httpConnection":"cn","url":"https://parity.example/files/a.txt"}),
        )
        .with_creds(none_r.clone(), none_n.clone())
        .with_pre_abort()
        .with_err(ErrorExpect::ExactOrContains("")),
    ];
    run_hooked_suite("core.file-download", 5, dl_cases).await;

    // 2. core.file-upload (v7)
    let fh = encode_file_handle(b"upload-data", "doc.txt", "text/plain");
    let up_cases = vec![
        HookedCase::ordinary(
            "raw-put-200",
            json!({"httpConnection":"cb","url":"https://parity.example/up/raw","file":fh,"method":"PUT","mode":"raw"}),
        )
        .with_creds(bearer_r.clone(), bearer_n.clone())
        .with_answers(vec![PreparedAnswer::text(200, "text/plain", b"ok-raw")])
        .with_header_cmp(&["authorization", "content-type"])
        .with_body_cmp(),
        HookedCase::ordinary(
            "post-302-downgrade",
            json!({"httpConnection":"cn","url":"https://parity.example/up/redir","file":fh,"method":"POST","mode":"raw"}),
        )
        .with_creds(none_r.clone(), none_n.clone())
        .with_answers(vec![
            PreparedAnswer::text(302, "text/plain", b"").with_header("location", "https://parity.example/up/after"),
            PreparedAnswer::text(200, "text/plain", b"done"),
        ]),
        HookedCase::ordinary(
            "multipart-long-reply-truncated",
            json!({"httpConnection":"cn","url":"https://parity.example/up/mp","file":fh,"mode":"multipart"}),
        )
        .with_creds(none_r.clone(), none_n.clone())
        .with_answers(vec![PreparedAnswer::text(200, "text/plain", &vec![b'z'; 100_000])]),
        HookedCase::odd(
            "zod-missing-file",
            json!({"httpConnection":"cn","url":"https://parity.example/up"}),
        )
        .with_creds(none_r.clone(), none_n.clone())
        .with_err(ErrorExpect::SameFirstZodPath),
    ];
    run_hooked_suite("core.file-upload", 7, up_cases).await;

    // 3. core.api-poller (v7)
    let poll_cases = vec![
        HookedCase::ordinary(
            "match-attempt-2",
            json!({"httpConnection":"cn","url":"https://parity.example/poll","intervalMs":100,"maxAttempts":3,"untilJsonPath":"$.state","untilJsonValue":{"a":9,"b":2}}),
        )
        .with_creds(none_r.clone(), none_n.clone())
        .with_answers(vec![
            PreparedAnswer::json(200, r#"{"state":{"b":2,"a":1}}"#),
            PreparedAnswer::json(200, r#"{"state":{"b":2,"a":9}}"#),
        ])
        .with_out(OutputExpect::NormalizeDynamic(&["elapsedMs"])),
        HookedCase::ordinary(
            "until-status-302-no-follow",
            json!({"httpConnection":"cn","url":"https://parity.example/poll/302","intervalMs":100,"maxAttempts":1,"untilStatus":302}),
        )
        .with_creds(none_r, none_n)
        .with_answers(vec![
            PreparedAnswer::text(302, "text/plain", b"").with_header("location", "https://parity.example/other"),
        ])
        .with_out(OutputExpect::NormalizeDynamic(&["elapsedMs"])),
        HookedCase::odd(
            "zod-missing-url",
            json!({"httpConnection":"cb","untilStatus":200}),
        )
        .with_creds(bearer_r, bearer_n)
        .with_err(ErrorExpect::SameFirstZodPath),
    ];
    run_hooked_suite("core.api-poller", 7, poll_cases).await;
}

#[tokio::test]
async fn r2y_hooked_messaging_steps_parity_and_signin_kinds() {
    // 1. core.discord-message (v2) — R2y.4 sign-in kind, R2y.8 wait=set + HTTP-Date=1s + unreadableAnswer
    let (dc_r, dc_n) = single_cred(
        "d1",
        None,
        "DISCORD_WEBHOOK",
        &[("webhookUrl", "https://discord.com/api/webhooks/123456/tok?foo=1&wait=false")],
    );
    let (dc_vendor_r, dc_vendor_n) = single_cred(
        "d1",
        Some("discord"),
        "DISCORD_WEBHOOK",
        &[("webhookUrl", "https://discord.com/api/webhooks/123456/tok")],
    );
    let (dc_wrong_r, dc_wrong_n) = single_cred("d1", None, "BEARER", &[("token", "x")]);

    let dc_cases = vec![
        HookedCase::ordinary(
            "wait-set-replaces-existing",
            json!({"discordConnection":"d1","content":"hello","username":"bot","tts":true}),
        )
        .with_creds(dc_r.clone(), dc_n.clone())
        .with_answers(vec![PreparedAnswer::json(200, r#"{"id":"m1","channel_id":"c1"}"#)])
        .with_header_cmp(&["content-type"])
        .with_body_cmp(),
        HookedCase::ordinary(
            "429-http-date-counts-as-1s",
            json!({"discordConnection":"d1","content":"retry-date"}),
        )
        .with_creds(dc_r.clone(), dc_n.clone())
        .with_answers(vec![
            PreparedAnswer::json(429, r#"{"message":"slow"}"#)
                .with_header("retry-after", "Wed, 31 Dec 2031 23:59:59 GMT"),
            PreparedAnswer::json(200, r#"{"id":"m2","channel_id":"c2"}"#),
        ])
        .with_body_cmp(),
        HookedCase::odd(
            "signin-with-vendor-refused",
            json!({"discordConnection":"d1","content":"hi"}),
        )
        .with_creds(dc_vendor_r, dc_vendor_n)
        .with_err(ErrorExpect::ExactOrContains("expected DISCORD_WEBHOOK")),
        HookedCase::odd(
            "signin-wrong-authType",
            json!({"discordConnection":"d1","content":"hi"}),
        )
        .with_creds(dc_wrong_r, dc_wrong_n)
        .with_err(ErrorExpect::ExactOrContains("Discord connection resolved to authType='BEARER', expected DISCORD_WEBHOOK.")),
        HookedCase::odd(
            "unreadable-json-after-write",
            json!({"discordConnection":"d1","content":"hi"}),
        )
        .with_creds(dc_r.clone(), dc_n.clone())
        .with_answers(vec![PreparedAnswer::text(200, "text/html", b"<html>proxy</html>")])
        .with_err(ErrorExpect::UnreadableWrite("Discord")),
        HookedCase::odd(
            "missing-id-after-write",
            json!({"discordConnection":"d1","content":"hi"}),
        )
        .with_creds(dc_r, dc_n)
        .with_answers(vec![PreparedAnswer::json(200, r#"{"channel_id":"c1"}"#)])
        .with_err(ErrorExpect::UnreadableWrite("Discord")),
    ];
    run_hooked_suite("core.discord-message", 2, dc_cases).await;

    // 2. core.sendgrid-send-email (v2) — R2y.6 display names + exact full JSON body bytes + R2y.4 + R2y.8
    let (sg_r, sg_n) = single_cred("sg1", Some("sendgrid"), "SENDGRID_API_KEY", &[("apiKey", "SG.fake-key")]);
    let (sg_wrong_r, sg_wrong_n) = single_cred("sg1", Some("sendgrid"), "SMTP", &[("host", "x")]);
    let fh = encode_file_handle(b"pdf-data", "inv.pdf", "application/pdf");
    let sg_cases = vec![
        HookedCase::ordinary(
            "display-names-full-body-bytes",
            json!({
                "sendgridConnection":"sg1",
                "from":"Alice <alice@example.com>",
                "to":"Jane <j@x.org>, b@x.org",
                "cc":"Carol <carol@x.org>",
                "bcc":"bcc@x.org",
                "replyTo":"Reply <r@x.org>",
                "subject":"Invoice",
                "body":"plain",
                "htmlBody":"<b>hi</b>",
                "file":fh,
            }),
        )
        .with_creds(sg_r.clone(), sg_n.clone())
        .with_answers(vec![PreparedAnswer::text(202, "text/plain", b"").with_header("x-message-id", "sg-id-1")])
        .with_header_cmp(&["authorization", "content-type"])
        .with_body_cmp(),
        HookedCase::odd(
            "signin-wrong-authType",
            json!({"sendgridConnection":"sg1","from":"a@x.org","to":"b@x.org","subject":"s","body":"b"}),
        )
        .with_creds(sg_wrong_r, sg_wrong_n)
        .with_err(ErrorExpect::ExactOrContains("expected SENDGRID_API_KEY, got SMTP")),
        HookedCase::odd(
            "200-instead-of-202-unreadable",
            json!({"sendgridConnection":"sg1","from":"a@x.org","to":"b@x.org","subject":"s","body":"b"}),
        )
        .with_creds(sg_r.clone(), sg_n.clone())
        .with_answers(vec![PreparedAnswer::text(200, "text/html", b"<html>ok</html>")])
        .with_err(ErrorExpect::UnreadableWrite("SendGrid")),
        HookedCase::odd(
            "202-missing-message-id",
            json!({"sendgridConnection":"sg1","from":"a@x.org","to":"b@x.org","subject":"s","body":"b"}),
        )
        .with_creds(sg_r, sg_n)
        .with_answers(vec![PreparedAnswer::text(202, "text/plain", b"")])
        .with_err(ErrorExpect::UnreadableWrite("SendGrid")),
    ];
    run_hooked_suite("core.sendgrid-send-email", 2, sg_cases).await;

    // 3. core.sms-send (v4) — Twilio + AWS SNS + R2y.4 + R2y.8 UTF-16 length + unreadableAnswer
    let sid = "AC00000000000000000000000000000000";
    let (tw_r, tw_n) = single_cred("tw1", Some("twilio"), "TWILIO", &[("accountSid", sid), ("authToken", "tok")]);
    let (tw_wrong_r, tw_wrong_n) = single_cred("tw1", Some("twilio"), "BEARER", &[("token", "x")]);
    let (sns_r, sns_n) = single_cred(
        "sn1",
        Some("aws-sns"),
        "AWS_SNS",
        &[("accessKeyId", "AKIDEXAMPLE"), ("secretAccessKey", "sec"), ("region", "us-east-1")],
    );
    let (sns_wrong_r, sns_wrong_n) = single_cred("sn1", Some("aws-sns"), "TWILIO", &[("accountSid", "x")]);
    let emoji_1600 = "😀".repeat(1600); // 1600 Unicode code points (3200 UTF-16 units) — accepted by zod@4.6.7!
    let emoji_1601 = "😀".repeat(1601); // 1601 Unicode code points — rejected by zod@4.6.7!

    let sms_cases = vec![
        HookedCase::ordinary(
            "twilio-ok-full-body",
            json!({"provider":"twilio","twilioCredential":"tw1","to":"+15551234567","from":"+15550001111","body":"hello sms"}),
        )
        .with_creds(tw_r.clone(), tw_n.clone())
        .with_answers(vec![PreparedAnswer::json(201, r#"{"sid":"SM1","status":"queued","to":"+15551234567","from":"+15550001111","date_created":"2026-01-01"}"#)])
        .with_header_cmp(&["authorization", "content-type"])
        .with_body_cmp(),
        HookedCase::ordinary(
            "twilio-1600-codepoints-ok",
            json!({"provider":"twilio","twilioCredential":"tw1","to":"+15551234567","from":"+15550001111","body":emoji_1600}),
        )
        .with_creds(tw_r.clone(), tw_n.clone())
        .with_answers(vec![PreparedAnswer::json(201, r#"{"sid":"SM2","status":"queued","to":"+15551234567","from":"+15550001111","date_created":"2026-01-01"}"#)])
        .with_body_cmp(),
        HookedCase::ordinary(
            "aws-sns-ok",
            json!({"provider":"aws-sns","awsSnsCredential":"sn1","to":"+15551234567","from":"+15550001111","body":"hello sns"}),
        )
        .with_creds(sns_r.clone(), sns_n.clone())
        .with_answers(vec![PreparedAnswer::text(200, "text/xml", b"<PublishResponse><PublishResult><MessageId>sns-1</MessageId></PublishResult></PublishResponse>")])
        .with_out(OutputExpect::NormalizeDynamic(&["dateCreated"])),
        HookedCase::odd(
            "twilio-1601-codepoints-rejected",
            json!({"provider":"twilio","twilioCredential":"tw1","to":"+15551234567","from":"+15550001111","body":emoji_1601}),
        )
        .with_creds(tw_r.clone(), tw_n.clone())
        .with_err(ErrorExpect::SameFirstZodPath),
        HookedCase::odd(
            "twilio-signin-wrong-authType",
            json!({"provider":"twilio","twilioCredential":"tw1","to":"+15551234567","from":"+15550001111","body":"hi"}),
        )
        .with_creds(tw_wrong_r, tw_wrong_n)
        .with_err(ErrorExpect::ExactOrContains("expected TWILIO")),
        HookedCase::odd(
            "aws-sns-signin-wrong-authType",
            json!({"provider":"aws-sns","awsSnsCredential":"sn1","to":"+15551234567","body":"hi"}),
        )
        .with_creds(sns_wrong_r, sns_wrong_n)
        .with_err(ErrorExpect::ExactOrContains("expected AWS_SNS")),
        HookedCase::odd(
            "twilio-unreadable-json",
            json!({"provider":"twilio","twilioCredential":"tw1","to":"+15551234567","from":"+15550001111","body":"hi"}),
        )
        .with_creds(tw_r.clone(), tw_n.clone())
        .with_answers(vec![PreparedAnswer::text(201, "text/html", b"<html>proxy</html>")])
        .with_err(ErrorExpect::UnreadableWrite("Twilio")),
        HookedCase::odd(
            "aws-sns-unreadable-xml",
            json!({"provider":"aws-sns","awsSnsCredential":"sn1","to":"+15551234567","body":"hi"}),
        )
        .with_creds(sns_r, sns_n)
        .with_answers(vec![PreparedAnswer::text(200, "text/html", b"<html>proxy</html>")])
        .with_err(ErrorExpect::UnreadableWrite("AWS SNS")),
    ];
    run_hooked_suite("core.sms-send", 4, sms_cases).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2y_hooked_local_steps_and_smtp_signin_parity() {
    // create_file (v3)
    run_hooked_suite(
        "kineticflux.create_file",
        3,
        vec![
            HookedCase::ordinary("csv-ok", json!({"format":"csv","data":[{"1":1e20,"a":"  x  ","b":"=1+1"}],"filename":"out"})),
            HookedCase::ordinary("json-ok", json!({"format":"json","data":{"1":1.2345678901234568e20_f64,"a":1.0},"filename":"out"})),
            HookedCase::ordinary("xml-ok", json!({"format":"xml","data":[],"filename":"out"})),
            HookedCase::ordinary("xlsx-ok", json!({"format":"xlsx","data":[{"a":1}],"filename":"out"}))
                .with_out(OutputExpect::XlsxZip),
            HookedCase::odd("invalid-format", json!({"format":"txt","data":"hi"}))
                .with_err(ErrorExpect::SameFirstZodPath),
        ],
    )
    .await;

    // record_artifact (v2)
    let fh = encode_file_handle(b"hello", "a.txt", "text/plain");
    run_hooked_suite(
        "kineticflux.record_artifact",
        2,
        vec![
            HookedCase::ordinary(
                "s3-write-ok",
                json!({"file":fh,"destination":{"kind":"S3","connectorInstanceId":"s3-1","bucketKey":"k/a.txt"}}),
            )
            .with_artifact_store()
            .with_out(OutputExpect::NormalizeDynamic(&["runArtifactId"])),
            HookedCase::odd(
                "no-artifact-store",
                json!({"file":fh,"destination":{"kind":"S3","connectorInstanceId":"s3-1","bucketKey":"k/a.txt"}}),
            )
            .with_err(ErrorExpect::ExactOrContains("artifactStore")),
        ],
    )
    .await;

    // xml-parse (v4)
    run_hooked_suite(
        "core.xml-parse",
        4,
        vec![
            HookedCase::ordinary("parse-cdata-and-mixed", json!({"operation":"parse","data":"<r a=\"  x \">1.50<_y/>1<n><![CDATA[1]]></n></r>"})),
            HookedCase::ordinary("build-nested-and-empty", json!({"operation":"build","data":{"r":{"1":true,"e":[],"n":[[1,2]]}}})),
            HookedCase::odd("malformed", json!({"operation":"parse","data":"<a><b></a>"}))
                .with_err(ErrorExpect::ExactOrContains("XML parse failed:")),
        ],
    )
    .await;

    // smtp-send-email (v2): real loopback plain SMTP for Node (allowLocalTcp=true) + Rust, plus R2y.4 sign-in kind check.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { break };
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut lines = BufReader::new(r).lines();
                        let _ = w.write_all(b"220 local ESMTP\r\n").await;
                        while let Ok(Some(l)) = lines.next_line().await {
                            let u = l.to_ascii_uppercase();
                            if u.starts_with("EHLO") {
                                let _ = w.write_all(b"250-local\r\n250 AUTH PLAIN\r\n").await;
                            } else if u.starts_with("AUTH") {
                                let _ = w.write_all(b"235 OK\r\n").await;
                            } else if u == "DATA" {
                                let _ = w.write_all(b"354 Go\r\n").await;
                                while let Ok(Some(dl)) = lines.next_line().await {
                                    if dl == "." { break; }
                                }
                                let _ = w.write_all(b"250 Queued\r\n").await;
                            } else if u == "QUIT" {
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

    let port_str = port.to_string();
    let (sm_r, sm_n) = single_cred(
        "sm1",
        Some("smtp"),
        "SMTP",
        &[("host", "127.0.0.1"), ("port", &port_str), ("secure", "false"), ("username", "u"), ("password", "p")],
    );
    let (sm_wrong_r, sm_wrong_n) = single_cred("sm1", Some("smtp"), "BEARER", &[("token", "x")]);
    let smtp_in = json!({
        "smtpConnection":"sm1",
        "from":"a@example.com",
        "to":"\"Doe, Jane\" <jane@example.com>",
        "subject":"Hello",
        "body":"world",
    });

    // vector-search (v3)
    run_hooked_suite(
        "core.vector-search",
        3,
        vec![
            HookedCase::ordinary(
                "inmemory-upsert-ok",
                json!({
                    "provider": "inMemory",
                    "operation": "upsert",
                    "namespace": "r2y-ns",
                    "documents": [{ "id": "d1", "text": "hello", "embedding": [1.0, 0.0], "metadata": { "tag": "a" } }]
                }),
            ),
            HookedCase::odd(
                "zod-missing-operation",
                json!({ "provider": "inMemory", "namespace": "r2y-ns" }),
            )
            .with_err(ErrorExpect::SameFirstZodPath),
            HookedCase::odd(
                "pgvector-invalid-table-name",
                json!({
                    "provider": "pgvector",
                    "operation": "query",
                    "namespace": "r2y-ns",
                    "tableName": "t; DROP TABLE x; --",
                    "queryVector": [1.0, 0.0]
                }),
            )
            .with_err(ErrorExpect::ExactOrContains("")),
        ],
    )
    .await;

    // Run Node with allowLocalTcp=true on a blocking worker thread so the loopback SMTP mock stays live.
    let node_payload = json!([
        {
            "name": "smtp-ok",
            "component": "core.smtp-send-email",
            "kind": "ordinary",
            "inputs": smtp_in,
            "creds": sm_n,
            "allowLocalTcp": true,
        },
        {
            "name": "smtp-wrong-auth",
            "component": "core.smtp-send-email",
            "kind": "odd",
            "inputs": smtp_in,
            "creds": sm_wrong_n,
            "allowLocalTcp": false,
        }
    ]);
    let node_res = tokio::task::spawn_blocking(move || run_node_hooked_batch(&node_payload))
        .await
        .expect("join smtp node harness");
    assert_eq!(node_res[0]["ok"], true, "Node SMTP ordinary failed: {}", node_res[0]);
    assert_eq!(node_res[1]["ok"], false);

    // Run Rust
    let run_rust = |creds: HashMap<String, HashMap<String, String>>| async {
        let snap = RunSnapshot {
            run_id: "r2y-smtp-hooked".into(),
            organization_id: Some("org-r2y".into()),
            nodes: vec![SnapshotNode {
                id: "v1".into(),
                component_id: "core.smtp-send-email".into(),
                component_version: json!(2),
                data: smtp_in.clone(),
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
            org_id: Some("org-r2y".into()),
            ..EngineOptions::default()
        };
        execute_run(&snap, &HashMap::new(), &opts).await
    };
    let r_ok = run_rust(sm_r).await;
    assert_eq!(r_ok.status, "SUCCEEDED", "Rust SMTP failed: {:?}", r_ok.error);
    assert_eq!(rust_output_object(&r_ok)["accepted"], node_res[0]["output"]["accepted"]);
    assert_eq!(rust_output_object(&r_ok)["rejected"], node_res[0]["output"]["rejected"]);

    let r_wrong = run_rust(sm_wrong_r).await;
    assert_eq!(r_wrong.status, "FAILED");
    assert_eq!(
        r_wrong.error.as_deref().unwrap(),
        format!("Component 'core.smtp-send-email' at vertex 'v1' threw: {}", node_res[1]["error"]["message"].as_str().unwrap())
    );
    let _ = stop_tx.send(true);
    println!("HOOKED PARITY core.smtp-send-email v2: total=2 ordinary_node_ok=1/1 odd_node_ok=0 odd_node_err=1");
}
