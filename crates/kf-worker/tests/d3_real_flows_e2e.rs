use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_worker::svc_client::sign_internal_request_v2;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_postgres::NoTls;
use uuid::Uuid;

const TEST_TOKEN: &str = "kf-d3-test-svc-token-0123456789abcdef";
const BEARER_SECRET: &str = "d3-invented-bearer-token-999";
const WEBHOOK_SECRET: &str = "webhook-secret-must-strip";
const S3_SECRET: &str = "d3-invented-s3-secret-key";

const NODE_FLOW_RUNNER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kf-proof/tools/flow-parity-runner.mjs"
);

fn pg_admin_url() -> String {
    std::env::var("KF_TEST_PG_ADMIN_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            "postgres://kf_admin:kf_admin_pw@127.0.0.1:15432/kf_d2_test?sslmode=disable".to_string()
        })
}

fn pg_worker_url() -> String {
    std::env::var("KF_TEST_PG_WORKER_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            "postgres://kf_worker_user:kf_worker_pw@127.0.0.1:15432/kf_d2_test?sslmode=disable"
                .to_string()
        })
}

fn redis_url() -> String {
    std::env::var("KF_TEST_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "redis://127.0.0.1:16399".to_string())
}

async fn connect_admin() -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(&pg_admin_url(), NoTls)
        .await
        .expect("connect admin postgres (kf-ext-pg)");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

async fn reset_tables(admin: &tokio_postgres::Client) {
    admin
        .batch_execute(
            "TRUNCATE flow_runs, flows, organizations, runner_v1.workers, runner_v1.step_sets CASCADE",
        )
        .await
        .expect("truncate test tables");
}

async fn new_org(admin: &tokio_postgres::Client) -> Uuid {
    admin
        .query_one(
            r#"INSERT INTO organizations (name, slug, "runsMaxConcurrent", "isActive")
               VALUES ('d3-org', gen_random_uuid()::text, 5, true)
               RETURNING "organizationId""#,
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

async fn new_flow(admin: &tokio_postgres::Client, org_id: Uuid) -> Uuid {
    admin
        .query_one(
            r#"INSERT INTO flows ("organizationId", name) VALUES ($1, 'd3-flow') RETURNING "flowId""#,
            &[&org_id],
        )
        .await
        .unwrap()
        .get(0)
}

async fn enqueue_run(
    admin: &tokio_postgres::Client,
    flow_id: Uuid,
    steps: &[&str],
    snapshot: Value,
    inputs: Value,
) -> Uuid {
    let steps_vec: Vec<String> = steps.iter().map(|s| s.to_string()).collect();
    admin
        .query_one(
            r#"INSERT INTO flow_runs (
                 "organizationId", "flowId", status, "triggeredBy", "priorityTier",
                 "flowSnapshot", inputs, "enqueueNonce", "stepSetId", attempt, "enqueuedAt"
               )
               SELECT "organizationId", "flowId", 'QUEUED', 'API', 'DEFAULT'::public.run_priority_tier_enum,
                      $2::jsonb, $3::jsonb, gen_random_uuid(), runner_v1.step_set($4::text[]), 1, now()
                 FROM flows WHERE "flowId" = $1
               RETURNING "flowRunId""#,
            &[&flow_id, &snapshot, &inputs, &steps_vec],
        )
        .await
        .unwrap()
        .get(0)
}

async fn start_server<F, Fut>(handler: F) -> (String, oneshot::Sender<()>)
where
    F: Fn(String, String, Vec<(String, String)>, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let h = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let _ = http1::Builder::new()
                            .serve_connection(io, service_fn(move |req: Request<Incoming>| {
                                let h = Arc::clone(&h);
                                async move {
                                    let method = req.method().to_string();
                                    let path = req.uri().path_and_query().map(|pq| pq.as_str().to_string()).unwrap_or_default();
                                    let headers: Vec<(String, String)> = req
                                        .headers()
                                        .iter()
                                        .map(|(k, v)| (k.as_str().to_ascii_lowercase(), v.to_str().unwrap_or("").to_string()))
                                        .collect();
                                    let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                                    Ok::<_, Infallible>(h(method, path, headers, body).await)
                                }
                            }))
                            .await;
                    });
                }
            }
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), tx)
}

fn header_of<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn verify_svc_sig(method: &str, path: &str, headers: &[(String, String)], body: &[u8]) {
    let ts = header_of(headers, "x-internal-timestamp").expect("missing x-internal-timestamp");
    let nonce = header_of(headers, "x-internal-nonce").expect("missing x-internal-nonce");
    let ver = header_of(headers, "x-internal-sig-version").expect("missing x-internal-sig-version");
    let sig = header_of(headers, "x-internal-signature").expect("missing x-internal-signature");
    assert_eq!(ver, "2", "expected X-Internal-Sig-Version: 2");
    let body_str = std::str::from_utf8(body).unwrap_or("");
    let expected = sign_internal_request_v2(TEST_TOKEN, method, path, ts, nonce, body_str);
    assert_eq!(sig, expected, "invalid HMAC v2 signature on {method} {path}");
}

async fn run_node_flow(spec: &Value) -> Value {
    let body = spec.to_string();
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new("node")
            .arg(NODE_FLOW_RUNNER)
            .env("NODE_ENV", "development")
            .env("KINETICFLUX_ALLOW_INSECURE_ARTIFACT_HTTP", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn flow-parity-runner.mjs");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "flow-parity-runner.mjs failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("valid JSON from flow-parity-runner.mjs")
    })
    .await
    .expect("join node flow runner")
}

async fn prepare_run_via_svc(flow_snapshot: &Value) -> (Value, Vec<String>) {
    let out = run_node_flow(&json!({
        "mode": "prepare",
        "flowSnapshot": flow_snapshot,
    }))
    .await;
    let prepared_graph = out.get("preparedGraph").cloned().unwrap_or(Value::Null);
    let steps = out
        .get("steps")
        .and_then(Value::as_array)
        .expect("prepareRun must return steps array")
        .iter()
        .map(|v| v.as_str().expect("step key string").to_string())
        .collect();
    (prepared_graph, steps)
}

async fn read_redis_stream_events(stream_key: &str) -> Vec<Value> {
    let client = redis::Client::open(redis_url()).unwrap();
    let mut con = client.get_multiplexed_async_connection().await.unwrap();
    let reply: Vec<redis::Value> = redis::cmd("XRANGE")
        .arg(stream_key)
        .arg("-")
        .arg("+")
        .query_async(&mut con)
        .await
        .unwrap();
    let mut out = Vec::new();
    for entry in reply {
        if let redis::Value::Array(parts) = entry {
            if parts.len() == 2 {
                if let redis::Value::Array(kvs) = &parts[1] {
                    let mut i = 0;
                    while i + 1 < kvs.len() {
                        if let (redis::Value::BulkString(k), redis::Value::BulkString(v)) =
                            (&kvs[i], &kvs[i + 1])
                        {
                            if k == b"event" || k == b"payload" || k == b"data" {
                                if let Ok(parsed) = serde_json::from_slice::<Value>(v) {
                                    out.push(parsed);
                                }
                            }
                        }
                        i += 2;
                    }
                }
            }
        }
    }
    out
}

fn normalize_event_shape(events: &[Value]) -> Vec<(String, Option<String>, Option<String>)> {
    events
        .iter()
        .map(|ev| {
            let t = ev["type"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let v = ev["vertexId"].as_str().map(str::to_string);
            let s = ev["status"].as_str().map(str::to_string);
            (t, v, s)
        })
        .collect()
}

async fn http_get_status(url: &str) -> u16 {
    let parsed: url::Url = url.parse().unwrap();
    let addr: SocketAddr = format!("{}:{}", parsed.host_str().unwrap(), parsed.port().unwrap())
        .parse()
        .unwrap();
    let Ok(stream) = TcpStream::connect(addr).await else {
        return 0;
    };
    let io = TokioIo::new(stream);
    let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(io).await else {
        return 0;
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(parsed.path())
        .header("host", addr.to_string())
        .body(Full::new(Bytes::new()))
        .unwrap();
    sender
        .send_request(req)
        .await
        .map(|r| r.status().as_u16())
        .unwrap_or(0)
}

async fn spawn_real_worker(
    svc_url: &str,
    stream_key: &str,
) -> (std::process::Child, u16) {
    let tmp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let health_port = tmp_l.local_addr().unwrap().port();
    drop(tmp_l);
    let stable_id = format!("d3-real-worker-{}", Uuid::new_v4());
    let bin = env!("CARGO_BIN_EXE_kf-worker");
    let tmp_fb = std::env::temp_dir().join(format!("kf-d3-fb-{stable_id}"));
    let term_fb = tmp_fb.join("term");
    let art_fb = tmp_fb.join("art");
    let _ = std::fs::create_dir_all(&term_fb);
    let _ = std::fs::create_dir_all(&art_fb);
    let child = Command::new(bin)
        .env("DATABASE_URL", pg_worker_url())
        .env("REDIS_URL", redis_url())
        .env("RUN_EVENTS_STREAM_KEY", stream_key)
        .env("SVC_INTERNAL_URL", svc_url)
        .env("SVC_INTERNAL_TOKEN", TEST_TOKEN)
        .env("WORKER_HEALTH_PORT", health_port.to_string())
        .env("WORKER_STABLE_ID", &stable_id)
        .env("WORKER_POLL_INTERVAL_MS", "20")
        .env("TERMINAL_FALLBACK_DIR", &term_fb)
        .env("ARTIFACT_FALLBACK_DIR", &art_fb)
        .env("NODE_ENV", "test")
        .env("KINETICFLUX_ALLOW_PRIVATE_IPS", "1")
        .env("KINETICFLUX_ALLOW_INSECURE_HTTP", "1")
        .env("KINETICFLUX_ALLOW_INSECURE_ARTIFACT_HTTP", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn real kf-worker binary");

    let mut ready = false;
    // Debug builds compile qjs-wasi.wasm (~10s) before /readyz turns 200 (release: ~0.6s).
    for _ in 0..600 {
        if http_get_status(&format!("http://127.0.0.1:{health_port}/readyz")).await == 200 {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !ready {
        let mut child = child;
        let _ = child.kill();
        let out = child.wait_with_output().ok();
        let stdout = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        let stderr = out.as_ref().map(|o| String::from_utf8_lossy(&o.stderr).into_owned()).unwrap_or_default();
        panic!("real kf-worker binary did not reach /readyz 200\nstdout:\n{stdout}\nstderr:\n{stderr}");
    }
    (child, health_port)
}

struct WorkerChildGuard(Option<std::process::Child>);

impl Drop for WorkerChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn stop_worker_sigterm_and_collect_logs(mut guard: WorkerChildGuard) -> String {
    let child = guard.0.take().expect("worker child already stopped");
    let pid = child.id();
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status();
    let out = child.wait_with_output().expect("wait kf-worker SIGTERM");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "kf-worker did not exit 0 on SIGTERM: status={:?}\nstdout={stdout}\nstderr={stderr}",
        out.status
    );
    assert!(
        stdout.contains("worker_shutdown_complete"),
        "missing worker_shutdown_complete in stdout:\n{stdout}"
    );
    format!("{stdout}\n{stderr}")
}

#[tokio::test]
async fn d3_real_worker_both_flows_compared_with_node() {
    let admin = connect_admin().await;
    reset_tables(&admin).await;

    let org_id = new_org(&admin).await;
    let flow1_id = new_flow(&admin, org_id).await;
    let flow2_id = new_flow(&admin, org_id).await;
    let http_conn_id = Uuid::new_v4().to_string();
    let s3_conn_id = Uuid::new_v4().to_string();

    // Shared mock state.
    let api_requests: Arc<Mutex<Vec<(String, String, Vec<(String, String)>, Value)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let s3_puts: Arc<Mutex<Vec<(String, String, String, Vec<u8>)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let svc_terminals: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let svc_artifacts: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let svc_cred_calls: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));

    let api_req_c = Arc::clone(&api_requests);
    let (api_url, stop_api) = start_server(move |method, path, headers, body| {
        let store = Arc::clone(&api_req_c);
        async move {
            let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            store.lock().unwrap().push((method, path, headers, parsed.clone()));
            let resp = json!({ "accepted": true, "echo": parsed });
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(resp.to_string())))
                .unwrap()
        }
    })
    .await;

    let s3_puts_c = Arc::clone(&s3_puts);
    let (s3_url, stop_s3) = start_server(move |method, path, headers, body| {
        let store = Arc::clone(&s3_puts_c);
        async move {
            if method == "PUT" {
                let auth = header_of(&headers, "authorization").unwrap_or("").to_string();
                let ct = header_of(&headers, "content-type").unwrap_or("").to_string();
                let amz_sha = header_of(&headers, "x-amz-content-sha256").unwrap_or("").to_string();
                let actual_sha = hex::encode(Sha256::digest(&body));
                assert!(
                    auth.starts_with("AWS4-HMAC-SHA256 "),
                    "S3 PUT missing SigV4 auth header: {auth}"
                );
                if amz_sha != "UNSIGNED-PAYLOAD" && !amz_sha.is_empty() {
                    assert_eq!(amz_sha, actual_sha, "S3 x-amz-content-sha256 mismatch");
                }
                store.lock().unwrap().push((path, ct, auth, body));
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("etag", "\"d3-etag\"")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let http_conn_c = http_conn_id.clone();
    let s3_conn_c = s3_conn_id.clone();
    let s3_url_c = s3_url.clone();
    let svc_term_c = Arc::clone(&svc_terminals);
    let svc_art_c = Arc::clone(&svc_artifacts);
    let svc_cred_c = Arc::clone(&svc_cred_calls);
    let (svc_url, stop_svc) = start_server(move |method, path, headers, body| {
        let hc = http_conn_c.clone();
        let sc = s3_conn_c.clone();
        let su = s3_url_c.clone();
        let terms = Arc::clone(&svc_term_c);
        let arts = Arc::clone(&svc_art_c);
        let creds = Arc::clone(&svc_cred_c);
        async move {
            verify_svc_sig(&method, &path, &headers, &body);
            if path.contains("/resolved-credentials") {
                let run_hdr = header_of(&headers, "x-kf-run-id").unwrap_or("").to_string();
                assert!(!run_hdr.is_empty(), "resolved-credentials missing X-KF-Run-Id");
                creds.lock().unwrap().push((path.clone(), run_hdr));
                let payload = if path.contains(&hc) {
                    json!({
                        "vendor": "generic_http",
                        "authType": "BEARER",
                        "creds": { "token": BEARER_SECRET }
                    })
                } else if path.contains(&sc) {
                    json!({
                        "vendor": "s3",
                        "authType": "S3_ACCESS_KEY",
                        "creds": {
                            "bucket": "d3-bucket",
                            "region": "us-east-1",
                            "accessKeyId": "AKIAD3TEST",
                            "secretAccessKey": S3_SECRET,
                            "endpoint": su,
                            "forcePathStyle": true
                        }
                    })
                } else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Full::new(Bytes::from(r#"{"error":"not found"}"#)))
                        .unwrap();
                };
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(payload.to_string())))
                    .unwrap();
            }
            if path.ends_with("/budget-check") {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(r#"{"allowed":true}"#)))
                    .unwrap();
            }
            if path.ends_with("/artifacts") {
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                arts.lock().unwrap().push((path.clone(), parsed.clone()));
                let count = parsed["records"].as_array().map(|a| a.len()).unwrap_or(0);
                let out_arr: Vec<Value> = (0..count)
                    .map(|_| json!({ "runArtifactId": Uuid::new_v4().to_string() }))
                    .collect();
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(json!({ "artifacts": out_arr }).to_string())))
                    .unwrap();
            }
            if path.ends_with("/vertex-payloads") {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from("{}")))
                    .unwrap();
            }
            if path.ends_with("/terminal") {
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                terms.lock().unwrap().push((path.clone(), parsed));
                return Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let stream_key = format!("kf:d3:run-events:{}", Uuid::new_v4());
    let (worker_child, _health_port) = spawn_real_worker(&svc_url, &stream_key).await;
    let worker_guard = WorkerChildGuard(Some(worker_child));

    // -----------------------------------------------------------------------
    // Flow 1: generic.webhook_trigger -> core.data-mapper -> kineticflux.http_request
    // -----------------------------------------------------------------------
    let flow1_snapshot = json!({
        "nodes": [
            {
                "id": "trig",
                "type": "component",
                "data": {
                    "componentId": "generic.webhook_trigger",
                    "componentVersion": 1,
                    "endpoint": "{{backendUrl}}/webhooks/{{flowId}}/{{triggerId}}"
                }
            },
            {
                "id": "map1",
                "type": "component",
                "data": {
                    "componentId": "core.data-mapper",
                    "componentVersion": 6,
                    "config": {
                        "mode": "manual",
                        "source": {
                            "kind": "upstream",
                            "vertexId": "trig",
                            "outputName": "body",
                            "inferred": {
                                "kind": "object",
                                "fields": {
                                    "order": {
                                        "kind": "object",
                                        "fields": {
                                            "id": { "kind": "scalar", "scalarType": "string" },
                                            "total": { "kind": "scalar", "scalarType": "number" }
                                        }
                                    },
                                    "customer": {
                                        "kind": "object",
                                        "fields": {
                                            "email": { "kind": "scalar", "scalarType": "string" }
                                        }
                                    }
                                }
                            }
                        },
                        "target": {
                            "kind": "manual",
                            "inferred": {
                                "kind": "object",
                                "fields": {
                                    "orderId": { "kind": "scalar", "scalarType": "string" },
                                    "email": { "kind": "scalar", "scalarType": "string" },
                                    "amount": { "kind": "scalar", "scalarType": "number" }
                                }
                            }
                        },
                        "mappings": [
                            { "scope": "$", "sourcePath": "$.order.id", "targetPath": "$.orderId", "transforms": [] },
                            { "scope": "$", "sourcePath": "$.customer.email", "targetPath": "$.email", "transforms": [] },
                            { "scope": "$", "sourcePath": "$.order.total", "targetPath": "$.amount", "transforms": [] }
                        ],
                        "outputMode": "single",
                        "errorMode": "fail",
                        "dynamicFields": []
                    }
                }
            },
            {
                "id": "send1",
                "type": "component",
                "data": {
                    "componentId": "kineticflux.http_request",
                    "componentVersion": 10,
                    "connectorInstanceId": http_conn_id,
                    "method": "POST",
                    "url": format!("{api_url}/orders"),
                    "headers": { "X-Flow-Tag": "d3-flow-1" },
                    "bodyType": "json"
                }
            }
        ],
        "edges": [
            { "source": "trig", "sourceHandle": "body", "target": "map1", "targetHandle": "source" },
            { "source": "map1", "sourceHandle": "result", "target": "send1", "targetHandle": "body" }
        ]
    });
    let flow1_inputs = json!({
        "trig": {
            "body": {
                "order": { "id": "ORD-1042", "total": 149.5 },
                "customer": { "email": "alice@example.test" }
            },
            "headers": {
                "Content-Type": "application/json",
                "X-Api-Key": WEBHOOK_SECRET,
                "X-Custom": "kept"
            },
            "query": { "source": "webhook" }
        }
    });

    let (prep1_graph, prep1_steps) = prepare_run_via_svc(&flow1_snapshot).await;
    assert!(prep1_graph.is_null(), "Flow 1 web-app snapshot should need no upgrade");
    assert!(prep1_steps.contains(&"generic.webhook_trigger@1".to_string()));
    assert!(prep1_steps.contains(&"core.data-mapper@6".to_string()));
    assert!(prep1_steps.contains(&"kineticflux.http_request@10".to_string()));
    let prep1_refs: Vec<&str> = prep1_steps.iter().map(String::as_str).collect();
    let run1_id = enqueue_run(
        &admin,
        flow1_id,
        &prep1_refs,
        flow1_snapshot.clone(),
        flow1_inputs.clone(),
    )
    .await;
    // Read back the Postgres jsonb-persisted inputs so Node receives the exact same key order as Rust.
    let pg_flow1_inputs: Value = admin
        .query_one(r#"SELECT inputs FROM flow_runs WHERE "flowRunId" = $1"#, &[&run1_id])
        .await
        .unwrap()
        .get(0);

    let mut row1 = None;
    for _ in 0..120 {
        let r = admin
            .query_one(
                r#"SELECT status::text, result, "vertexConfigHashes", "wroteNonce", "unwrittenNonce", "enqueueNonce"::text, error
                   FROM flow_runs WHERE "flowRunId" = $1"#,
                &[&run1_id],
            )
            .await
            .unwrap();
        let st: String = r.get(0);
        if st == "SUCCEEDED" || st == "FAILED" {
            row1 = Some((
                st,
                r.get::<_, Option<Value>>(1),
                r.get::<_, Option<Value>>(2),
                r.get::<_, Option<String>>(3),
                r.get::<_, Option<String>>(4),
                r.get::<_, String>(5),
                r.get::<_, Option<Value>>(6),
            ));
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (st1, res1, hashes1, wrote1, unw1, nonce1, err1) =
        row1.expect("Flow 1 did not finish in real kf-worker");
    assert_eq!(st1, "SUCCEEDED", "Flow 1 failed: err={err1:?}");
    assert_eq!(wrote1.as_deref(), Some(nonce1.as_str()), "Flow 1 must record_first_write before POST");
    assert!(unw1.is_none(), "Flow 1 unwrittenNonce must be cleared after non-harmless POST");

    // Run Flow 1 in Node for direct comparison.
    let node1 = run_node_flow(&json!({
        "flowRunId": run1_id.to_string(),
        "organizationId": org_id.to_string(),
        "flowSnapshot": flow1_snapshot,
        "inputs": pg_flow1_inputs,
        "creds": {
            (http_conn_id.clone()): {
                "vendor": "generic_http",
                "authType": "BEARER",
                "creds": { "token": BEARER_SECRET }
            }
        }
    }))
    .await;
    assert_eq!(node1["status"], "SUCCEEDED", "Node Flow 1 failed: {node1}");

    let rust_res1 = res1.unwrap();
    assert_eq!(rust_res1["outputs"]["trig"], node1["storedOutputs"]["trig"]);
    assert_eq!(rust_res1["outputs"]["map1"], node1["storedOutputs"]["map1"]);
    assert_eq!(rust_res1["outputs"]["send1"], node1["storedOutputs"]["send1"]);
    assert_eq!(hashes1.unwrap(), node1["vertexConfigHashes"]);

    // Verify target API received identical POST /orders from Rust and Node.
    let reqs = api_requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2, "expected 1 POST from Rust and 1 from Node");
    for (m, p, h, b) in &reqs {
        assert_eq!(m, "POST");
        assert_eq!(p, "/orders");
        assert_eq!(header_of(h, "authorization"), Some(&format!("Bearer {BEARER_SECRET}")[..]));
        assert_eq!(header_of(h, "x-flow-tag"), Some("d3-flow-1"));
        assert_eq!(b, &json!({ "orderId": "ORD-1042", "email": "alice@example.test", "amount": 149.5 }));
    }

    // -----------------------------------------------------------------------
    // Flow 2: generic.webhook_trigger -> kineticflux.create_file (CSV) -> kineticflux.record_artifact (S3)
    // -----------------------------------------------------------------------
    let flow2_snapshot = json!({
        "nodes": [
            {
                "id": "trig",
                "type": "component",
                "data": {
                    "componentId": "generic.webhook_trigger",
                    "componentVersion": 1
                }
            },
            {
                "id": "csv1",
                "type": "component",
                "data": {
                    "componentId": "kineticflux.create_file",
                    "componentVersion": 3,
                    "format": "csv",
                    "filename": "orders"
                }
            },
            {
                "id": "art1",
                "type": "component",
                "data": {
                    "componentId": "kineticflux.record_artifact",
                    "componentVersion": 2,
                    "destination": {
                        "kind": "S3",
                        "connectorInstanceId": s3_conn_id,
                        "bucketKey": "exports/${flowRunId}/orders.csv"
                    }
                }
            }
        ],
        "edges": [
            { "source": "trig", "sourceHandle": "body", "target": "csv1", "targetHandle": "data" },
            { "source": "csv1", "sourceHandle": "file", "target": "art1", "targetHandle": "file" }
        ]
    });
    let flow2_inputs = json!({
        "trig": {
            "body": [
                { "sku": "A1", "qty": 2, "price": 19.5 },
                { "sku": "B2", "qty": 5, "price": 4 }
            ],
            "headers": { "Content-Type": "application/json" },
            "query": {}
        }
    });

    let (prep2_graph, prep2_steps) = prepare_run_via_svc(&flow2_snapshot).await;
    assert!(prep2_graph.is_null(), "Flow 2 web-app snapshot should need no upgrade");
    assert!(prep2_steps.contains(&"generic.webhook_trigger@1".to_string()));
    assert!(prep2_steps.contains(&"kineticflux.create_file@3".to_string()));
    assert!(prep2_steps.contains(&"kineticflux.record_artifact@2".to_string()));
    let prep2_refs: Vec<&str> = prep2_steps.iter().map(String::as_str).collect();
    let run2_id = enqueue_run(
        &admin,
        flow2_id,
        &prep2_refs,
        flow2_snapshot.clone(),
        flow2_inputs.clone(),
    )
    .await;
    // Read back Postgres jsonb-persisted inputs (Postgres jsonb reorders object keys by length then
    // lexicographically: `qty,sku,price`). Both real workers read from Postgres, so Node must too.
    let pg_flow2_inputs: Value = admin
        .query_one(r#"SELECT inputs FROM flow_runs WHERE "flowRunId" = $1"#, &[&run2_id])
        .await
        .unwrap()
        .get(0);

    let mut row2 = None;
    for _ in 0..120 {
        let r = admin
            .query_one(
                r#"SELECT status::text, result, "vertexConfigHashes", error
                   FROM flow_runs WHERE "flowRunId" = $1"#,
                &[&run2_id],
            )
            .await
            .unwrap();
        let st: String = r.get(0);
        if st == "SUCCEEDED" || st == "FAILED" {
            row2 = Some((
                st,
                r.get::<_, Option<Value>>(1),
                r.get::<_, Option<Value>>(2),
                r.get::<_, Option<Value>>(3),
            ));
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (st2, res2, hashes2, err2) = row2.expect("Flow 2 did not finish in real kf-worker");
    assert_eq!(st2, "SUCCEEDED", "Flow 2 failed: err={err2:?}");

    let node2 = run_node_flow(&json!({
        "flowRunId": run2_id.to_string(),
        "organizationId": org_id.to_string(),
        "flowSnapshot": flow2_snapshot,
        "inputs": pg_flow2_inputs,
        "creds": {
            (s3_conn_id.clone()): {
                "vendor": "s3",
                "authType": "S3_ACCESS_KEY",
                "creds": {
                    "bucket": "d3-bucket",
                    "region": "us-east-1",
                    "accessKeyId": "AKIAD3TEST",
                    "secretAccessKey": S3_SECRET,
                    "endpoint": s3_url,
                    "forcePathStyle": true
                }
            }
        }
    }))
    .await;
    assert_eq!(node2["status"], "SUCCEEDED", "Node Flow 2 failed: {node2}");

    let rust_res2 = res2.unwrap();
    assert_eq!(rust_res2["outputs"]["trig"], node2["storedOutputs"]["trig"]);
    assert_eq!(rust_res2["outputs"]["csv1"], node2["storedOutputs"]["csv1"]);
    assert!(node2["outputs"]["csv1"]["file"]["bytes"].is_string(), "the step did make a file, which is not stored");
    assert_eq!(hashes2.unwrap(), node2["vertexConfigHashes"]);

    // Verify S3 received byte-for-byte identical CSV from Rust and Node.
    let puts = s3_puts.lock().unwrap().clone();
    assert_eq!(puts.len(), 2, "expected 1 S3 PUT from Rust and 1 from Node");
    let expected_s3_path = format!("/d3-bucket/exports/{run2_id}/orders.csv");
    assert_eq!(puts[0].0, expected_s3_path);
    assert_eq!(
        puts[1].0.split('?').next(),
        Some(expected_s3_path.as_str()),
        "Node S3 PUT path mismatch: {}",
        puts[1].0
    );
    assert_eq!(puts[0].3, puts[1].3, "uploaded CSV bytes differ between Rust and Node!");
    let csv_text = String::from_utf8_lossy(&puts[0].3);
    assert!(csv_text.contains("sku") && csv_text.contains("qty") && csv_text.contains("price"));
    assert!(csv_text.contains("A1") && csv_text.contains("19.5"));

    // Verify artifact record posted to signed svc matches Node's artifactRecords.
    let arts = svc_artifacts.lock().unwrap().clone();
    assert_eq!(arts.len(), 1);
    let rust_rec = &arts[0].1["records"][0];
    let node_rec = &node2["artifactRecords"][0]["record"];
    assert_eq!(rust_rec["filename"], node_rec["filename"]);
    assert_eq!(rust_rec["mimeType"], node_rec["mimeType"]);
    assert_eq!(rust_rec["sizeBytes"], node_rec["sizeBytes"]);
    assert_eq!(rust_rec["checksum"], node_rec["checksum"]);
    assert_eq!(
        rust_rec["destinationRef"]["connectorInstanceId"],
        node_rec["destinationRef"]["connectorInstanceId"]
    );
    assert_eq!(
        rust_rec["destinationRef"]["bucketKey"],
        node_rec["destinationRef"]["bucketKey"]
    );

    // Verify Redis stream events match Node's ordered (type, vertexId, status) sequence.
    let redis_events = read_redis_stream_events(&stream_key).await;
    let rust_ev1: Vec<_> = normalize_event_shape(
        &redis_events
            .iter()
            .filter(|e| e["runId"].as_str() == Some(&run1_id.to_string()))
            .cloned()
            .collect::<Vec<_>>(),
    );
    let node_ev1 = normalize_event_shape(node1["events"].as_array().unwrap());
    assert_eq!(rust_ev1, node_ev1, "Flow 1 event sequence differs from Node");

    let rust_ev2: Vec<_> = normalize_event_shape(
        &redis_events
            .iter()
            .filter(|e| e["runId"].as_str() == Some(&run2_id.to_string()))
            .cloned()
            .collect::<Vec<_>>(),
    );
    let node_ev2 = normalize_event_shape(node2["events"].as_array().unwrap());
    assert_eq!(rust_ev2, node_ev2, "Flow 2 event sequence differs from Node");

    // Verify signed svc terminal notifications arrived for both runs.
    let terms = svc_terminals.lock().unwrap().clone();
    assert_eq!(terms.len(), 2, "expected 2 terminal notifications, got: {terms:?}");
    assert!(terms.iter().any(|(p, b)| p.contains(&run1_id.to_string()) && b["status"] == "SUCCEEDED"));
    assert!(terms.iter().any(|(p, b)| p.contains(&run2_id.to_string()) && b["status"] == "SUCCEEDED"));

    // Cleanly stop real kf-worker process with SIGTERM and verify zero secret leakage anywhere.
    let worker_logs = stop_worker_sigterm_and_collect_logs(worker_guard);
    let redis_blob = serde_json::to_string(&redis_events).unwrap();
    let res_blob = format!("{rust_res1}\n{rust_res2}");
    for secret in [BEARER_SECRET, WEBHOOK_SECRET, S3_SECRET] {
        assert!(!worker_logs.contains(secret), "secret leaked in kf-worker logs!");
        assert!(!redis_blob.contains(secret), "secret leaked in Redis kf:run-events!");
        assert!(!res_blob.contains(secret), "secret leaked in Postgres flow_runs.result!");
    }

    let _ = stop_svc.send(());
    let _ = stop_api.send(());
    let _ = stop_s3.send(());
}
