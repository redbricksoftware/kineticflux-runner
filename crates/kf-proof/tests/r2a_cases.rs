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

const NODE_HARNESS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/core-step-hooked-harness.mjs");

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
    { let v: Value = serde_json::from_slice(&out.stdout).expect("valid JSON from node harness"); if v.is_array() { v[0].clone() } else { v } }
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


async fn both(name: &str, comp: &str, ver: u64, inputs: Value) {
    let n = run_node_step(&json!({ "component": comp, "inputs": inputs }));
    let r = run_rust_step(comp, ver, inputs, HashMap::new(), "org-1", None, None).await;
    let node = if n["ok"] == true { n["output"].to_string() } else { format!("FAILED {}", n) };
    let rust = if r.status == "SUCCEEDED" {
        let mut m = serde_json::Map::new();
        for (k, v) in &r.outputs["v1"] { m.insert(k.clone(), serde_json::from_str(v.as_str()).unwrap()); }
        Value::Object(m).to_string()
    } else { format!("FAILED {:?}", r.error) };
    let cut = |s: &str| s.chars().take(420).collect::<String>();
    println!("CASE {name}: {}\n   node {}\n   rust {}", if node == rust { "same" } else { "DIFFERENT" }, cut(&node), cut(&rust));
}

#[tokio::test]
async fn xml_cases() {
    for (name, xml) in [
        ("order", "<r><a>1</a><b>2</b><c>3</c><a>4</a></r>"),
        ("two roots", "<a/><b/>"),
        ("mixed", "<r>a <b/> c</r>"),
        ("decl", "<?xml version=\"1.0\"?><r>1</r>"),
        ("pi", "<?foo bar?><r>1</r>"),
        ("bool attr", "<r checked>1</r>"),
        ("dup attr", "<r a=\"1\" a=\"2\">1</r>"),
        ("attr number", "<r a=\"12\" b=\"true\"/>"),
        ("cdata", "<r><![CDATA[ 12 ]]></r>"),
        ("comment", "<r>1<!-- x -->2</r>"),
        ("text key order", "<r z=\"1\">t<b>1</b></r>"),
        ("decimal", "<r><a>1.0</a><b>1.10</b><c>-0</c><d>.5</d></r>"),
        ("empty", "<r><a></a><b> </b></r>"),
        ("bare amp", "<r>a & b</r>"),
        ("ns", "<n:r xmlns:n=\"u\"><n:a>1</n:a></n:r>"),
    ] {
        both(name, "core.xml-parse", 4, json!({ "operation": "parse", "data": xml })).await;
    }
    for (name, data) in [
        ("build nested", json!({ "a": { "@_id": 1, "#text": "x", "b": [1, null, "", true], "c d": { "e": "<&\"'" } } })),
        ("build array", json!([{ "a": 1 }, { "b": 2 }])),
        ("build text+child", json!({ "a": { "#text": "t", "b": 1 } })),
        ("build pi", json!({ "?xml": { "@_version": "1.0" }, "a": 1 })),
        ("build empty", json!({ "a": {}, "b": [] })),
    ] {
        both(name, "core.xml-parse", 4, json!({ "operation": "build", "data": data })).await;
    }
}

#[tokio::test]
async fn file_cases() {
    let rows = json!([{ "b": 1, "a": -5, "n": "-5", "u": "é" }, { "c": [1, 2], "a": null }, 7]);
    for f in ["csv", "json", "xml"] {
        both(&format!("create {f}"), "kineticflux.create_file", 3, json!({ "format": f, "data": rows, "filename": "x" })).await;
    }
    both("create xml text", "kineticflux.create_file", 3, json!({ "format": "xml", "data": { "a": { "#text": "t", "b": 1 }, "z": [] }, "filename": "x" })).await;
    both("create csv empty", "kineticflux.create_file", 3, json!({ "format": "csv", "data": [], "filename": "x" })).await;
    both("create xml deep names", "kineticflux.create_file", 3, json!({ "format": "xml", "data": { "?xml": 1, "1a": 1.0, "é": 1e21 }, "filename": "" })).await;
}

#[tokio::test]
async fn upload_long_reply() {
    let (base, state, _stop) = start_mock_http(|req, st| async move {
        st.lock().unwrap().requests.push((req.method().to_string(), req.uri().path().to_string(),
            req.headers().iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string())).collect()));
        Response::new(Full::new(Bytes::from(vec![b'x'; 600_000])))
    }).await;
    let file = encode_file_handle(b"hello", "a.txt", "text/plain");
    let r = run_rust_step("core.file-upload", 7, json!({ "httpConnection": "not-there", "url": format!("{base}/u"), "file": file }), HashMap::new(), "org-1", None, None).await;
    let st = state.lock().unwrap();
    println!("CASE upload 600 kB reply, unknown connection: {} {:?}; requests sent {}, authorization {:?}", r.status, r.error, st.requests.len(), st.requests.first().and_then(|q| q.2.get("authorization")));
}

#[test]
fn deep_xml() {
    let n = 200_000;
    let xml = format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
    std::thread::Builder::new().stack_size(2 * 1024 * 1024).spawn(move || {
        let r = kf_engine::components::r2a_steps::run_xml_parse(&json!({ "operation": "parse", "data": xml }));
        println!("CASE deep xml: {:?}", r.map(|_| "ok").map_err(|e| e.message));
    }).unwrap().join().unwrap();
}

#[tokio::test]
async fn r2z_xml_fixes_parity() {
    let parse_cases = [
        ("comment_between_digits", "<r>1<!-- c -->2</r>"),
        ("comment_and_child", "<r>1<!-- c --><b>x</b>2</r>"),
        ("toString_tag", "<toString>1</toString>"),
        ("valueOf_tag", "<valueOf>1</valueOf>"),
        ("hasOwnProperty_tag", "<hasOwnProperty>1</hasOwnProperty>"),
        ("defineGetter_tag", "<__defineGetter__>1</__defineGetter__>"),
        ("constructor_tag", "<constructor>1</constructor>"),
        ("proto_tag", "<__proto__>1</__proto__>"),
        ("prototype_tag", "<prototype>1</prototype>"),
        ("attr_without_eq_quote", "<_y c\"0.1e-10\"/>"),
        ("space_after_lt", "< d-1=\"1_000\"/>"),
        ("cdaa_empty", "<r><![CDAA[]]></r>"),
        ("cdaa_hi", "<r><![CDAA[hi]]></r>"),
        ("decl_unknown_attr", "<?xml verion=\"1.0\"?>\n<a/>"),
        ("pi_attrs", "<?xl version=\"1.0\"?>\n<a/>"),
    ];
    for (name, xml) in parse_cases {
        let inputs = json!({ "operation": "parse", "data": xml });
        let n = run_node_step(&json!({ "component": "core.xml-parse", "inputs": inputs }));
        let r = run_rust_step("core.xml-parse", 4, inputs, HashMap::new(), "org-1", None, None).await;
        let node_ok = n["ok"] == true;
        let rust_ok = r.status == "SUCCEEDED";
        assert_eq!(node_ok, rust_ok, "{name}: status mismatch node={n} rust={:?}", r.error);
        if node_ok {
            let mut m = serde_json::Map::new();
            for (k, v) in &r.outputs["v1"] {
                m.insert(k.clone(), serde_json::from_str(v.as_str()).unwrap());
            }
            assert_eq!(n["output"], Value::Object(m), "{name}: output mismatch");
        }
    }

    // Verify -0.0 in XML build (both core.xml-parse and kineticflux.create_file)
    let neg_zero_data = serde_json::from_str::<Value>("{\"r\": -0.0}").unwrap();
    let neg_zero_int = serde_json::from_str::<Value>("{\"r\": -0}").unwrap();
    assert!(neg_zero_data["r"].as_f64().unwrap().is_sign_negative());
    // Note: serde_json parses bare integer `-0` as PosInt(0) without negative zero sign bit.
    let _ = neg_zero_int;

    let b_in = json!({ "operation": "build", "data": neg_zero_data });
    let n = run_node_step(&json!({ "component": "core.xml-parse", "inputs": b_in }));
    let r = run_rust_step("core.xml-parse", 4, b_in, HashMap::new(), "org-1", None, None).await;
    assert_eq!(n["ok"], true);
    assert_eq!(r.status, "SUCCEEDED");
    assert_eq!(n["output"]["result"], json!("<r>-0</r>\n"));
    assert_eq!(rust_out_json(&r, "result"), json!("<r>-0</r>\n"));

    let cf_in = json!({ "format": "xml", "data": neg_zero_data, "filename": "nz" });
    let n_cf = run_node_step(&json!({ "component": "kineticflux.create_file", "inputs": cf_in }));
    let r_cf = run_rust_step("kineticflux.create_file", 3, cf_in, HashMap::new(), "org-1", None, None).await;
    assert_eq!(n_cf["ok"], true);
    assert_eq!(r_cf.status, "SUCCEEDED");
    assert_eq!(n_cf["output"]["file"]["bytes"], rust_out_json(&r_cf, "file")["bytes"]);

    // Verify nested empty arrays build identically to Node
    for (name, data) in [
        ("nested_empty_1", json!({"r":[{},[[]],[{},"1e5"]]})),
        ("nested_empty_2", json!({"r":["\r",[[],[]]]})),
    ] {
        let bi = json!({ "operation": "build", "data": data });
        let nb = run_node_step(&json!({ "component": "core.xml-parse", "inputs": bi }));
        let rb = run_rust_step("core.xml-parse", 4, bi, HashMap::new(), "org-1", None, None).await;
        assert_eq!(nb["ok"], true);
        assert_eq!(rb.status, "SUCCEEDED");
        assert_eq!(nb["output"]["result"], rust_out_json(&rb, "result"), "{name} mismatch");
    }

    // R2z follow-ups: missing space before attribute and unquoted PI attribute value.
    for (name, xml) in [
        ("missing_space_unicode_tag", "<éa=\"TRUE\"/>"),
        ("pi_unquoted_value", "<?xml version=1.0\"?><r/>"),
        ("valid_unicode_tag", "<é a=\"TRUE\"/>"),
        ("valid_xml_decl", "<?xml version=\"1.0\" encoding=\"UTF-8\"?><r>1</r>"),
    ] {
        let inp = json!({ "operation": "parse", "data": xml });
        let n = run_node_step(&json!({ "component": "core.xml-parse", "inputs": inp }));
        let r = run_rust_step("core.xml-parse", 4, inp, HashMap::new(), "org-1", None, None).await;
        let node_ok = n["ok"] == true;
        let rust_ok = r.status == "SUCCEEDED";
        assert_eq!(
            node_ok, rust_ok,
            "{name}: node_ok={node_ok} ({n}) vs rust_ok={rust_ok} ({:?})",
            r.error
        );
        if node_ok {
            let mut m = serde_json::Map::new();
            for (k, v) in &r.outputs["v1"] {
                m.insert(k.clone(), serde_json::from_str(v.as_str()).unwrap());
            }
            assert_eq!(n["output"], Value::Object(m), "{name}: output mismatch");
        }
    }
}
