use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_worker::config::WorkerConfig;
use kf_worker::handler::{handle_claimed_run, HandlerDeps};
use kf_worker::lifecycle::{RunningAttempts, WorkerEnd};
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::pg_run_source::PostgresRunSource;
use kf_worker::redis_runtime::{CancelSubscriber, RedisHandle};
use kf_worker::run_source::{FlowRunRecord, InMemoryRunSource, PreparedGraphPayload, RunSource};
use kf_worker::svc_client::sign_internal_request_v2;
use redis::AsyncCommands;
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio_postgres::NoTls;
use uuid::Uuid;

const TEST_TOKEN: &str = "kf-r3-test-svc-token-0123456789abcdef";
const NODE_FLOW_RUNNER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kf-proof/tools/flow-parity-runner.mjs"
);
/// Valid 1x1 red PNG, base64-encoded (pure local input for Node-only `core.image-resize@2`).
const TINY_PNG_B64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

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

fn pg_no_priv_url() -> String {
    if let Some(v) = std::env::var("KF_TEST_PG_NO_PRIV_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        return v;
    }
    if let Ok(mut u) = url::Url::parse(&pg_admin_url()) {
        let _ = u.set_username("kf_no_priv");
        let _ = u.set_password(Some("kf_no_priv_pw"));
        return u.to_string();
    }
    "postgres://kf_no_priv:kf_no_priv_pw@127.0.0.1:15432/kf_d2_test?sslmode=disable".to_string()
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

async fn new_org(admin: &tokio_postgres::Client, name: &str) -> Uuid {
    admin
        .query_one(
            r#"INSERT INTO organizations (name, slug, "runsMaxConcurrent", "isActive")
               VALUES ($1, gen_random_uuid()::text, 10, true)
               RETURNING "organizationId""#,
            &[&name],
        )
        .await
        .unwrap()
        .get(0)
}

async fn new_flow(admin: &tokio_postgres::Client, org_id: Uuid, name: &str) -> Uuid {
    admin
        .query_one(
            r#"INSERT INTO flows ("organizationId", name) VALUES ($1, $2) RETURNING "flowId""#,
            &[&org_id, &name],
        )
        .await
        .unwrap()
        .get(0)
}

async fn enqueue_run(
    admin: &tokio_postgres::Client,
    flow_id: Uuid,
    tier: &str,
    steps: &[&str],
    snapshot: Value,
    prepared_graph: Option<Value>,
    inputs: Value,
    cancel_requested: bool,
) -> Uuid {
    let steps_vec: Vec<String> = steps.iter().map(|s| s.to_string()).collect();
    admin
        .query_one(
            r#"INSERT INTO flow_runs (
                 "organizationId", "flowId", status, "triggeredBy", "priorityTier",
                 "flowSnapshot", "preparedGraph", inputs, "enqueueNonce", "stepSetId",
                 attempt, "enqueuedAt", "cancelRequestedAt"
               )
               SELECT "organizationId", "flowId", 'QUEUED', 'API', $2::text::public.run_priority_tier_enum,
                      $3::jsonb, $4::jsonb, $5::jsonb, gen_random_uuid(), runner_v1.step_set($6::text[]),
                      1, now(), CASE WHEN $7::boolean THEN now() ELSE NULL END
                 FROM flows WHERE "flowId" = $1
               RETURNING "flowRunId""#,
            &[
                &flow_id,
                &tier,
                &snapshot,
                &prepared_graph,
                &inputs,
                &steps_vec,
                &cancel_requested,
            ],
        )
        .await
        .unwrap()
        .get(0)
}

async fn publish_wake(tier: &str) {
    let client = redis::Client::open(redis_url()).unwrap();
    let mut con = client.get_multiplexed_async_connection().await.unwrap();
    let _: i64 = con.publish("kf:run-wake", tier).await.unwrap();
}

async fn start_mock_svc() -> (String, oneshot::Sender<()>) {
    let (url, tx, _) = start_mock_svc_with_payloads().await;
    (url, tx)
}

type CapturedPayloads = std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>;

async fn start_mock_svc_with_payloads() -> (String, oneshot::Sender<()>, CapturedPayloads) {
    let payloads: CapturedPayloads = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let pl_outer = std::sync::Arc::clone(&payloads);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let pl = std::sync::Arc::clone(&pl_outer);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let _ = http1::Builder::new()
                            .serve_connection(io, service_fn(move |req: Request<Incoming>| {
                                let pl = std::sync::Arc::clone(&pl);
                                async move {
                                let method = req.method().to_string();
                                let path = req
                                    .uri()
                                    .path_and_query()
                                    .map(|pq| pq.as_str().to_string())
                                    .unwrap_or_default();
                                let headers: Vec<(String, String)> = req
                                    .headers()
                                    .iter()
                                    .map(|(k, v)| {
                                        (
                                            k.as_str().to_ascii_lowercase(),
                                            v.to_str().unwrap_or("").to_string(),
                                        )
                                    })
                                    .collect();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let body_str = std::str::from_utf8(&body).unwrap_or("");
                                if let (Some(ts), Some(nonce), Some(ver), Some(sig)) = (
                                    header_of(&headers, "x-internal-timestamp"),
                                    header_of(&headers, "x-internal-nonce"),
                                    header_of(&headers, "x-internal-sig-version"),
                                    header_of(&headers, "x-internal-signature"),
                                ) {
                                    if ver == "2" {
                                        let expected = sign_internal_request_v2(
                                            TEST_TOKEN,
                                            &method,
                                            &path,
                                            ts,
                                            nonce,
                                            body_str,
                                        );
                                        if sig != expected {
                                            return Ok::<_, Infallible>(
                                                Response::builder()
                                                    .status(StatusCode::UNAUTHORIZED)
                                                    .body(Full::new(Bytes::from(r#"{"error":"bad sig"}"#)))
                                                    .unwrap(),
                                            );
                                        }
                                    }
                                }
                                if path.ends_with("/vertex-payloads") {
                                    let parsed: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                                    pl.lock().unwrap().push((path.clone(), parsed));
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::NO_CONTENT)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    );
                                }
                                if path.ends_with("/terminal") {
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::NO_CONTENT)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    );
                                }
                                if path.ends_with("/budget-check") {
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(r#"{"allowed":true}"#)))
                                            .unwrap(),
                                    );
                                }
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from(r#"{"ok":true}"#)))
                                        .unwrap(),
                                )
                                }
                            }))
                            .await;
                    });
                }
            }
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), tx, payloads)
}

fn header_of<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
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

struct ChildGuard {
    child: Option<Child>,
    tmp_dir: std::path::PathBuf,
}

impl ChildGuard {
    fn id(&self) -> u32 {
        self.child.as_ref().expect("child running").id()
    }

    fn send_signal(&self, sig: &str) {
        let pid = self.id();
        let _ = Command::new("kill")
            .arg(sig)
            .arg(pid.to_string())
            .status();
    }

    fn wait_output(mut self) -> (std::process::ExitStatus, String, String) {
        let child = self.child.take().expect("child running");
        let out = child.wait_with_output().expect("wait child");
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
        (
            out.status,
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn kill_now(mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}

async fn pick_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

async fn wait_ready(port: u16, guard: ChildGuard, label: &str) -> ChildGuard {
    // Debug builds compile qjs-wasi.wasm (~10s) before /readyz turns 200 (release: ~0.6s).
    for _ in 0..600 {
        if http_get_status(&format!("http://127.0.0.1:{port}/readyz")).await == 200 {
            return guard;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (status, stdout, stderr) = {
        let mut g = guard;
        if let Some(mut c) = g.child.take() {
            let _ = c.kill();
            let out = c.wait_with_output().unwrap();
            (
                out.status,
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        } else {
            panic!("{label} missing child");
        }
    };
    panic!("{label} did not reach /readyz 200 (status={status:?})\nstdout:\n{stdout}\nstderr:\n{stderr}");
}

async fn spawn_rust_worker(
    worker_id: &str,
    tiers: &str,
    poll_ms: u64,
    shutdown_ms: u64,
    svc_url: &str,
    stream_key: &str,
) -> ChildGuard {
    let port = pick_free_port().await;
    let tmp_dir = std::env::temp_dir().join(format!("kf-r3-rust-{}-{}", worker_id, Uuid::new_v4()));
    let term_fb = tmp_dir.join("term");
    let art_fb = tmp_dir.join("art");
    std::fs::create_dir_all(&term_fb).unwrap();
    std::fs::create_dir_all(&art_fb).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_kf-worker"))
        .current_dir(&tmp_dir)
        .env("DATABASE_URL", pg_worker_url())
        .env("REDIS_URL", redis_url())
        .env("RUN_EVENTS_STREAM_KEY", stream_key)
        .env("SVC_INTERNAL_URL", svc_url)
        .env("SVC_INTERNAL_TOKEN", TEST_TOKEN)
        .env("WORKER_HEALTH_PORT", port.to_string())
        .env("WORKER_STABLE_ID", worker_id)
        .env("WORKER_TIERS", tiers)
        .env("WORKER_CONCURRENCY", "2")
        .env("WORKER_POLL_INTERVAL_MS", poll_ms.to_string())
        .env("GRACEFUL_SHUTDOWN_TIMEOUT_MS", shutdown_ms.to_string())
        .env("TERMINAL_FALLBACK_DIR", &term_fb)
        .env("ARTIFACT_FALLBACK_DIR", &art_fb)
        .env("NODE_ENV", "test")
        .env("KINETICFLUX_ALLOW_PRIVATE_IPS", "1")
        .env("KINETICFLUX_ALLOW_INSECURE_HTTP", "1")
        .env("KINETICFLUX_ALLOW_INSECURE_ARTIFACT_HTTP", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kf-worker");
    wait_ready(
        port,
        ChildGuard {
            child: Some(child),
            tmp_dir,
        },
        &format!("rust({worker_id})"),
    )
    .await
}

async fn spawn_node_worker(
    worker_id: &str,
    tiers: &str,
    poll_ms: u64,
    shutdown_ms: u64,
    svc_url: &str,
    stream_key: &str,
) -> ChildGuard {
    let port = pick_free_port().await;
    let tmp_dir = std::env::temp_dir().join(format!("kf-r3-node-{}-{}", worker_id, Uuid::new_v4()));
    let term_fb = tmp_dir.join("term");
    let art_fb = tmp_dir.join("art");
    std::fs::create_dir_all(&term_fb).unwrap();
    std::fs::create_dir_all(&art_fb).unwrap();
    let child = Command::new("node")
        .arg(format!("{}/cli.js", std::env::var("KF_NODE_RUNNER_DIST").unwrap()))
        .arg("worker")
        .arg("--tiers")
        .arg(tiers)
        .arg("--concurrency")
        .arg("2")
        .current_dir(&tmp_dir)
        .env("DATABASE_URL", pg_worker_url())
        .env("REDIS_URL", redis_url())
        .env("RUN_EVENTS_STREAM_KEY", stream_key)
        .env("SVC_INTERNAL_URL", svc_url)
        .env("SVC_INTERNAL_TOKEN", TEST_TOKEN)
        .env("WORKER_HEALTH_PORT", port.to_string())
        .env("WORKER_STABLE_ID", worker_id)
        .env("WORKER_POLL_INTERVAL_MS", poll_ms.to_string())
        .env("GRACEFUL_SHUTDOWN_TIMEOUT_MS", shutdown_ms.to_string())
        .env("TERMINAL_FALLBACK_DIR", &term_fb)
        .env("ARTIFACT_FALLBACK_DIR", &art_fb)
        .env("OTEL_SDK_DISABLED", "true")
        .env("NODE_ENV", "test")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node worker");
    wait_ready(
        port,
        ChildGuard {
            child: Some(child),
            tmp_dir,
        },
        &format!("node({worker_id})"),
    )
    .await
}

async fn prepare_via_svc(flow_snapshot: &Value) -> (Option<Value>, Vec<String>) {
    let body = json!({ "mode": "prepare", "flowSnapshot": flow_snapshot }).to_string();
    let out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new("node")
            .arg(NODE_FLOW_RUNNER)
            .env("NODE_ENV", "development")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn flow-parity-runner.mjs");
        child.stdin.as_mut().unwrap().write_all(body.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "prepare failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).expect("json")
    })
    .await
    .unwrap();
    let pg = out
        .get("preparedGraph")
        .cloned()
        .filter(|v| !v.is_null());
    let steps = out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    (pg, steps)
}

async fn wait_for_status(
    admin: &tokio_postgres::Client,
    run_id: Uuid,
    wanted: &[&str],
    timeout: Duration,
) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        let row = admin
            .query_one(
                r#"SELECT status::text FROM flow_runs WHERE "flowRunId" = $1"#,
                &[&run_id],
            )
            .await
            .unwrap();
        let status: String = row.get(0);
        if wanted.contains(&status.as_str()) {
            return status;
        }
        if Instant::now() >= deadline {
            panic!("run {run_id} stayed in status '{status}' waiting for {wanted:?}");
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

async fn read_events_for_run(stream_key: &str, run_id: Uuid) -> Vec<Value> {
    let client = redis::Client::open(redis_url()).unwrap();
    let mut con = client.get_multiplexed_async_connection().await.unwrap();
    let reply: Vec<redis::Value> = redis::cmd("XRANGE")
        .arg(stream_key)
        .arg("-")
        .arg("+")
        .query_async(&mut con)
        .await
        .unwrap();
    let target = run_id.to_string();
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
                            if k == b"event" {
                                if let Ok(ev) = serde_json::from_slice::<Value>(v) {
                                    if ev.get("runId").and_then(Value::as_str) == Some(target.as_str()) {
                                        out.push(ev);
                                    }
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

fn normalize_events(events: &[Value]) -> Vec<(String, Option<String>, Option<String>, Option<String>)> {
    events
        .iter()
        .map(|ev| {
            (
                ev["type"].as_str().unwrap_or("").to_string(),
                ev["category"].as_str().map(str::to_string),
                ev["vertexId"].as_str().map(str::to_string),
                ev["status"].as_str().map(str::to_string),
            )
        })
        .collect()
}

fn shared_mapper_template_flow() -> Value {
    json!({
        "nodes": [
            {
                "id": "trig",
                "type": "component",
                "componentId": "generic.webhook_trigger",
                "componentVersion": 1,
                "data": {
                    "componentId": "generic.webhook_trigger",
                    "componentVersion": 1,
                    "endpoint": "{{backendUrl}}/webhooks/{{flowId}}/{{triggerId}}",
                    "samplePayload": "{}"
                }
            },
            {
                "id": "map1",
                "type": "component",
                "componentId": "core.data-mapper",
                "componentVersion": 6,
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
                                    "user": {
                                        "kind": "object",
                                        "fields": {
                                            "name": { "kind": "scalar", "scalarType": "string" }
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
                                    "customer": { "kind": "scalar", "scalarType": "string" }
                                }
                            }
                        },
                        "mappings": [
                            {
                                "scope": "$",
                                "sourcePath": "$.user.name",
                                "targetPath": "$.customer",
                                "transforms": []
                            }
                        ],
                        "outputMode": "single",
                        "errorMode": "fail",
                        "dynamicFields": []
                    }
                }
            },
            {
                "id": "tpl1",
                "type": "component",
                "componentId": "core.template-render",
                "componentVersion": 3,
                "data": {
                    "componentId": "core.template-render",
                    "componentVersion": 3,
                    "template": "Hello, {{customer}}!"
                }
            }
        ],
        "edges": [
            {
                "source": "trig",
                "sourceHandle": "body",
                "target": "map1",
                "targetHandle": "source"
            },
            {
                "source": "map1",
                "sourceHandle": "result",
                "target": "tpl1",
                "targetHandle": "data"
            }
        ]
    })
}

fn delay_flow(ms: u64) -> Value {
    json!({
        "nodes": [
            {
                "id": "trig",
                "type": "component",
                "componentId": "generic.webhook_trigger",
                "componentVersion": 1,
                "data": {
                    "componentId": "generic.webhook_trigger",
                    "componentVersion": 1,
                    "samplePayload": "{}"
                }
            },
            {
                "id": "wait1",
                "type": "component",
                "componentId": "core.delay",
                "componentVersion": 4,
                "data": {
                    "componentId": "core.delay",
                    "componentVersion": 4,
                    "mode": "duration",
                    "durationMs": ms
                }
            },
            {
                "id": "tpl1",
                "type": "component",
                "componentId": "core.template-render",
                "componentVersion": 3,
                "data": {
                    "componentId": "core.template-render",
                    "componentVersion": 3,
                    "template": "done-{{ok}}",
                    "data": { "ok": "yes" }
                }
            }
        ],
        "edges": [
            {
                "source": "trig",
                "sourceHandle": "body",
                "target": "wait1",
                "targetHandle": "passthrough"
            },
            {
                "source": "wait1",
                "sourceHandle": "passthrough",
                "target": "tpl1",
                "targetHandle": "data"
            }
        ]
    })
}

#[tokio::test]
async fn r3_in_memory_cancel_requested_blocks_retry_and_give_back() {
    let source = Arc::new(InMemoryRunSource::new());
    let run_id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    source.enqueue(
        FlowRunRecord {
            flow_run_id: run_id.clone(),
            organization_id: Uuid::new_v4().to_string(),
            flow_id: Uuid::new_v4().to_string(),
            flow_name: Some("cancel-s2".to_string()),
            status: "QUEUED".to_string(),
            attempt: 1,
            max_retries: 3,
            auto_retry: true,
            inputs: json!({}),
            flow_snapshot: json!({
                "nodes": [
                    { "id": "t1", "type": "component", "componentId": "generic.manual_trigger", "componentVersion": 1, "data": {} }
                ],
                "edges": []
            }),
            timeout_seconds: Some(10),
            actor_user_id: None,
            session_id: None,
            principal_id: None,
            kind: None,
            target_vertex_id: None,
            seed_outputs: None,
            parent_flow_run_id: None,
            enqueue_nonce: nonce.clone(),
            execution_target_agent_id: None,
            organization_is_active: Some(true),
            prepared_steps: None,
            prepared_graph: Some(PreparedGraphPayload {
                graph: json!({
                    "nodes": [
                        { "id": "t1", "type": "component", "componentId": "generic.manual_trigger", "componentVersion": 1, "data": {} }
                    ],
                    "edges": []
                }),
                steps: vec![],
            }),
            cancel_requested_at: None,
        },
        "DEFAULT",
    );
    let claimed = source
        .claim("w-s2", "0.1.0", "inst-s2", &["DEFAULT".to_string()])
        .await
        .unwrap()
        .unwrap();
    source.request_cancel(&run_id);

    // S2 DB contract: reset_for_retry and give_back_run refuse once cancelRequestedAt is set.
    assert_eq!(
        source
            .reset_for_retry(&run_id, &claimed.enqueue_nonce, None, 0, 0)
            .await
            .unwrap(),
        None
    );
    assert!(!source
        .give_back_run(&run_id, &claimed.enqueue_nonce, false)
        .await
        .unwrap());

    let cfg = WorkerConfig::from_lookup(|k| match k {
        "REDIS_URL" => Some(redis_url()),
        _ => None,
    })
    .unwrap();
    let log = WorkerLogger::with_sink("w-s2".to_string(), Arc::new(MemoryLogSink::new()));
    let redis = RedisHandle::new(&redis_url(), 1500);
    let cancel_sub = CancelSubscriber::start(redis, "kf:r3:cancel:".to_string(), log.clone());
    let (_tx, cut_off_rx) = watch::channel(None::<WorkerEnd>);
    let deps = HandlerDeps {
        config: cfg,
        worker_id: "w-s2".to_string(),
        log,
        metrics: WorkerMetrics::new(1),
        run_source: source.clone(),
        svc_client: None,
        connector_resolver: None,
        terminal_notifier: None,
        event_emitter: None,
        cancel_subscriber: cancel_sub,
        running_attempts: RunningAttempts::new(),
        cut_off_rx,
        artifact_store: None,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        rate_limiter: None,
        manifest_secret_inputs: None,
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };
    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "CANCELLED");
    assert_eq!(source.get_state(&run_id).unwrap().record.status, "CANCELLED");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_s2_require_functions_wake_prepared_graph_and_cancel() {
    let admin = connect_admin().await;
    reset_tables(&admin).await;

    // 1. require_functions passes for kf_worker_user and fails with GRANT guidance for kf_no_priv.
    let pg_ok = PostgresRunSource::new(pg_worker_url()).unwrap();
    pg_ok.require_functions().await.expect("kf_worker_user has all 15 runner_v1 functions");

    let pg_bad = PostgresRunSource::new(pg_no_priv_url()).unwrap();
    let err = pg_bad.require_functions().await.unwrap_err().to_string();
    assert!(
        err.contains("GRANT kf_runner"),
        "expected GRANT kf_runner guidance, got: {err}"
    );

    let (svc_url, svc_stop) = start_mock_svc().await;
    let stream_key = format!("kf:r3:s2-{}", Uuid::new_v4());
    let rust_id = format!("r3-rust-s2-{}", Uuid::new_v4());
    // 10s poll interval so completion in < 2s proves `kf:run-wake` woke the worker!
    let rust_worker = spawn_rust_worker(&rust_id, "DEFAULT", 10_000, 3_000, &svc_url, &stream_key).await;

    // 2. Verify S2 columns on runner_v1.workers (Rust workerId is `<WORKER_STABLE_ID>:<pid>`).
    let rust_wid = format!("{rust_id}:{}", rust_worker.id());
    let wrow = admin
        .query_one(
            r#"SELECT "runnerVersion", "runnerInstanceId", "startedAt" IS NOT NULL,
                      (SELECT count(*)::int FROM jsonb_object_keys(steps))
                 FROM runner_v1.workers WHERE "workerId" = $1"#,
            &[&rust_wid],
        )
        .await
        .unwrap();
    assert_eq!(wrow.get::<_, Option<String>>(0).as_deref(), Some(env!("CARGO_PKG_VERSION")));
    assert!(wrow.get::<_, Option<String>>(1).is_some());
    assert!(wrow.get::<_, bool>(2));
    assert_eq!(
        wrow.get::<_, i32>(3),
        kf_engine::engine::live_worker_step_specs().len() as i32
    );

    let org_id = new_org(&admin, "r3-s2-org").await;
    let flow_id = new_flow(&admin, org_id, "r3-s2-flow").await;

    // 3. kf:run-wake wakes Rust immediately despite 10s poll.
    let wake_snap = shared_mapper_template_flow();
    let (_, wake_steps) = prepare_via_svc(&wake_snap).await;
    let wake_step_refs: Vec<&str> = wake_steps.iter().map(String::as_str).collect();
    let wake_run = enqueue_run(
        &admin,
        flow_id,
        "DEFAULT",
        &wake_step_refs,
        wake_snap,
        None,
        json!({ "trig": { "body": { "user": { "name": "Wake" } } } }),
        false,
    )
    .await;
    let started = Instant::now();
    publish_wake("DEFAULT").await;
    let st = wait_for_status(&admin, wake_run, &["SUCCEEDED", "FAILED"], Duration::from_secs(4)).await;
    let elapsed = started.elapsed();
    assert_eq!(st, "SUCCEEDED");
    assert!(
        elapsed < Duration::from_secs(3),
        "kf:run-wake should wake worker quickly (poll=10s), took {elapsed:?}"
    );

    // 4. preparedGraph runs upgraded graph (v6) while vertexConfigHashes match stored flowSnapshot (v1).
    let stored_v1 = json!({
        "nodes": [
            { "id": "trig", "type": "component", "componentId": "generic.webhook_trigger", "componentVersion": 1, "data": { "samplePayload": "{}" } },
            { "id": "tpl1", "type": "component", "componentId": "core.template-render", "componentVersion": 1, "data": { "template": "Hi {{name}}" } }
        ],
        "edges": [
            { "source": "trig", "sourceHandle": "body", "target": "tpl1", "targetHandle": "data" }
        ]
    });
    let upgraded_v3 = json!({
        "nodes": [
            { "id": "trig", "type": "component", "componentId": "generic.webhook_trigger", "componentVersion": 1, "data": { "samplePayload": "{}" } },
            { "id": "tpl1", "type": "component", "componentId": "core.template-render", "componentVersion": 3, "data": { "template": "Upgraded {{name}}!" } }
        ],
        "edges": [
            { "source": "trig", "sourceHandle": "body", "target": "tpl1", "targetHandle": "data" }
        ]
    });
    let expected_tpl_hash = {
        let raw = kf_engine::raw_json::RawJson::from_string(
            json!({ "template": "Hi {{name}}" }).to_string(),
            kf_engine::raw_json::DEFAULT_MAX_DEPTH,
        )
        .unwrap();
        kf_engine::hash::compute_vertex_config_hash(
            "core.template-render",
            "1",
            &raw,
            &[kf_engine::hash::IncomingEdgeRef {
                from_vertex_id: "trig".to_string(),
                from_output_name: "body".to_string(),
                to_input_name: "data".to_string(),
            }],
        )
        .unwrap()
    };
    let pg_run = enqueue_run(
        &admin,
        flow_id,
        "DEFAULT",
        &["generic.webhook_trigger@1", "core.template-render@3"],
        stored_v1,
        Some(json!({
            "graph": upgraded_v3,
            "steps": [{ "vertexId": "tpl1", "componentId": "core.template-render", "from": 1, "to": 3, "status": "upgraded" }]
        })),
        json!({ "trig": { "body": { "name": "S2" } } }),
        false,
    )
    .await;
    publish_wake("DEFAULT").await;
    let pg_st = wait_for_status(&admin, pg_run, &["SUCCEEDED", "FAILED"], Duration::from_secs(5)).await;
    let pg_row = admin
        .query_one(
            r#"SELECT result, "vertexConfigHashes" FROM flow_runs WHERE "flowRunId" = $1"#,
            &[&pg_run],
        )
        .await
        .unwrap();
    let pg_result: Value = pg_row.get(0);
    let pg_hashes: Value = pg_row.get(1);
    assert_eq!(pg_st, "SUCCEEDED", "result={pg_result}");
    assert_eq!(pg_result["outputs"]["tpl1"]["rendered"], "Upgraded S2!");
    assert_eq!(
        pg_hashes["tpl1"].as_str(),
        Some(expected_tpl_hash.as_str()),
        "vertexConfigHashes must be computed from stored flowSnapshot (v1), not preparedGraph (v3)"
    );

    // 5. cancelRequestedAt ends run CANCELLED before starting any step.
    let cancel_run = enqueue_run(
        &admin,
        flow_id,
        "DEFAULT",
        &wake_step_refs,
        shared_mapper_template_flow(),
        None,
        json!({ "trig": { "body": { "user": { "name": "Cancelled" } } } }),
        true,
    )
    .await;
    publish_wake("DEFAULT").await;
    let c_st = wait_for_status(&admin, cancel_run, &["CANCELLED", "SUCCEEDED", "FAILED"], Duration::from_secs(5)).await;
    assert_eq!(c_st, "CANCELLED");

    rust_worker.send_signal("-TERM");
    let (code, stdout, stderr) = tokio::task::spawn_blocking(move || rust_worker.wait_output())
        .await
        .expect("join wait_output");
    assert!(
        code.success(),
        "rust_worker exited {code:?}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let _ = svc_stop.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_node_and_rust_same_flows_identical_rows_and_events() {
    let admin = connect_admin().await;
    reset_tables(&admin).await;
    let (svc_url, svc_stop, captured_payloads) = start_mock_svc_with_payloads().await;
    let stream_key = format!("kf:r3:parity-{}", Uuid::new_v4());

    let node_id = format!("r3-node-hi-{}", Uuid::new_v4());
    let rust_id = format!("r3-rust-lo-{}", Uuid::new_v4());
    let node_worker = spawn_node_worker(&node_id, "HIGH", 100, 3_000, &svc_url, &stream_key).await;
    let rust_worker = spawn_rust_worker(&rust_id, "LOW", 100, 3_000, &svc_url, &stream_key).await;
    let rust_wid = format!("{rust_id}:{}", rust_worker.id());

    // Both workers registered simultaneously with S2 metadata.
    let workers = admin
        .query(
            r#"SELECT "workerId", "runnerVersion", "runnerInstanceId" FROM runner_v1.workers WHERE "runnerVersion" IS NOT NULL AND "runnerInstanceId" IS NOT NULL"#,
            &[],
        )
        .await
        .unwrap();
    assert_eq!(workers.len(), 2, "both Node and Rust workers must register with S2 version/instance");
    let node_wid: String = workers
        .iter()
        .map(|r| r.get::<_, String>(0))
        .find(|id| id != &rust_wid)
        .expect("node worker id");
    assert!(workers.iter().any(|r| r.get::<_, String>(0) == rust_wid));

    let org_id = new_org(&admin, "r3-parity-org").await;
    let flow_id = new_flow(&admin, org_id, "r3-parity-flow").await;
    let snap = shared_mapper_template_flow();
    let (pg_val, steps) = prepare_via_svc(&snap).await;
    assert!(!steps.is_empty(), "prepareRun must return step keys for web-app graph");
    let step_refs: Vec<&str> = steps.iter().map(String::as_str).collect();
    let inputs = json!({ "trig": { "body": { "user": { "name": "Ada" } } } });

    let node_run = enqueue_run(&admin, flow_id, "HIGH", &step_refs, snap.clone(), pg_val.clone(), inputs.clone(), false).await;
    let rust_run = enqueue_run(&admin, flow_id, "LOW", &step_refs, snap, pg_val, inputs, false).await;
    publish_wake("HIGH").await;
    publish_wake("LOW").await;

    let node_st = wait_for_status(&admin, node_run, &["SUCCEEDED", "FAILED"], Duration::from_secs(15)).await;
    let rust_st = wait_for_status(&admin, rust_run, &["SUCCEEDED", "FAILED"], Duration::from_secs(15)).await;
    let node_row = admin
        .query_one(
            r#"SELECT result, "vertexConfigHashes", error, "workerId" FROM flow_runs WHERE "flowRunId" = $1"#,
            &[&node_run],
        )
        .await
        .unwrap();
    let rust_row = admin
        .query_one(
            r#"SELECT result, "vertexConfigHashes", error, "workerId" FROM flow_runs WHERE "flowRunId" = $1"#,
            &[&rust_run],
        )
        .await
        .unwrap();
    assert_eq!(node_st, "SUCCEEDED", "node error={:?}", node_row.get::<_, Option<Value>>(2));
    assert_eq!(rust_st, "SUCCEEDED", "rust error={:?}", rust_row.get::<_, Option<Value>>(2));

    assert_eq!(node_row.get::<_, String>(3), node_wid);
    assert_eq!(rust_row.get::<_, String>(3), rust_wid);
    assert_eq!(node_row.get::<_, Option<Value>>(2), None);
    assert_eq!(rust_row.get::<_, Option<Value>>(2), None);
    assert_eq!(
        rust_row.get::<_, Value>(1),
        node_row.get::<_, Value>(1),
        "vertexConfigHashes must match Node exactly"
    );
    assert_eq!(
        rust_row.get::<_, Value>(0),
        node_row.get::<_, Value>(0),
        "flow_runs.result must match Node exactly"
    );

    // Allow fire-and-forget Redis XADD to land.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let node_events = normalize_events(&read_events_for_run(&stream_key, node_run).await);
    let rust_events = normalize_events(&read_events_for_run(&stream_key, rust_run).await);
    assert!(!node_events.is_empty(), "expected Node Redis events");
    assert_eq!(
        rust_events, node_events,
        "Redis kf:run-events sequence must match Node exactly"
    );

    // Compare POST /internal/runs/:id/vertex-payloads (resolved inputPayload & outputPayload)
    // between real Node worker and real Rust worker.
    let node_prefix = format!("/internal/runs/{node_run}/vertex-payloads");
    let rust_prefix = format!("/internal/runs/{rust_run}/vertex-payloads");
    let extract = |prefix: &str| -> std::collections::BTreeMap<String, Value> {
        captured_payloads
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == prefix)
            .map(|(_, body)| {
                let vid = body["vertexId"].as_str().unwrap_or("").to_string();
                (vid, body.clone())
            })
            .collect()
    };
    let node_vp = extract(&node_prefix);
    let rust_vp = extract(&rust_prefix);
    assert!(!node_vp.is_empty(), "expected Node worker to POST vertex-payloads");
    assert_eq!(rust_vp.len(), node_vp.len(), "vertex-payloads count mismatch");
    for (vid, np) in &node_vp {
        let rp = rust_vp
            .get(vid)
            .unwrap_or_else(|| panic!("missing Rust vertex-payload for {vid}"));
        assert!(
            rp["inputPayload"].get("componentId").is_none(),
            "componentId leaked into Rust inputPayload for {vid}: {}",
            rp["inputPayload"]
        );
        assert_eq!(
            rp["inputPayload"], np["inputPayload"],
            "inputPayload mismatch between Node and Rust worker for {vid}\nrust={}\nnode={}",
            rp["inputPayload"], np["inputPayload"]
        );
        assert_eq!(
            rp["outputPayload"], np["outputPayload"],
            "outputPayload mismatch between Node and Rust worker for {vid}\nrust={}\nnode={}",
            rp["outputPayload"], np["outputPayload"]
        );
    }

    rust_worker.send_signal("-TERM");
    node_worker.send_signal("-TERM");
    let _ = rust_worker.wait_output();
    let _ = node_worker.wait_output();
    let _ = svc_stop.send(());
}

/// Since Pub/Sub, Rust has every step of Node. This one is from a release that no worker here knows.
const UNKNOWN_STEP: &str = "core.from-a-later-release@1";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_a_run_with_an_unknown_step_waits_and_the_others_go_on() {
    let admin = connect_admin().await;
    reset_tables(&admin).await;
    let (svc_url, svc_stop) = start_mock_svc().await;
    let stream_key = format!("kf:r3:route-{}", Uuid::new_v4());

    let node_id = format!("r3-node-def-{}", Uuid::new_v4());
    let rust_id = format!("r3-rust-def-{}", Uuid::new_v4());
    let rust_worker = spawn_rust_worker(&rust_id, "DEFAULT", 100, 3_000, &svc_url, &stream_key).await;
    let node_worker = spawn_node_worker(&node_id, "DEFAULT", 150, 3_000, &svc_url, &stream_key).await;
    let rust_wid = format!("{rust_id}:{}", rust_worker.id());
    let node_pid_tag = format!(":{}", node_worker.id());

    let org_id = new_org(&admin, "r3-route-org").await;
    let flow_id = new_flow(&admin, org_id, "r3-route-flow").await;

    let img_snap = json!({
        "nodes": [
            {
                "id": "trig",
                "type": "component",
                "componentId": "generic.webhook_trigger",
                "componentVersion": 1,
                "data": { "componentId": "generic.webhook_trigger", "componentVersion": 1, "samplePayload": "{}" }
            },
            {
                "id": "img",
                "type": "component",
                "componentId": "core.image-resize",
                "componentVersion": 2,
                "data": { "componentId": "core.image-resize", "componentVersion": 2, "data": TINY_PNG_B64, "width": 2, "height": 2, "format": "png" }
            }
        ],
        "edges": []
    });
    let (img_pg, img_steps) = prepare_via_svc(&img_snap).await;
    let mut img_step_refs: Vec<&str> = img_steps.iter().map(String::as_str).collect();
    assert!(img_step_refs.contains(&"core.image-resize@2"), "got steps: {img_step_refs:?}");
    img_step_refs.push(UNKNOWN_STEP);

    let mut waiting_runs = Vec::new();
    for _ in 0..3 {
        let rid = enqueue_run(
            &admin,
            flow_id,
            "DEFAULT",
            &img_step_refs,
            img_snap.clone(),
            img_pg.clone(),
            json!({}),
            false,
        )
        .await;
        waiting_runs.push(rid);
    }

    let shared_snap = shared_mapper_template_flow();
    let (sh_pg, sh_steps) = prepare_via_svc(&shared_snap).await;
    let sh_step_refs: Vec<&str> = sh_steps.iter().map(String::as_str).collect();
    let mut shared_runs = Vec::new();
    for i in 0..2 {
        let rid = enqueue_run(
            &admin,
            flow_id,
            "DEFAULT",
            &sh_step_refs,
            shared_snap.clone(),
            sh_pg.clone(),
            json!({ "trig": { "body": { "user": { "name": format!("User{i}") } } } }),
            false,
        )
        .await;
        shared_runs.push(rid);
    }
    publish_wake("DEFAULT").await;

    for rid in shared_runs {
        let st = wait_for_status(&admin, rid, &["SUCCEEDED", "FAILED"], Duration::from_secs(15)).await;
        assert_eq!(st, "SUCCEEDED");
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    for rid in &waiting_runs {
        let row = admin.query_one(r#"SELECT status::text, "workerId" FROM flow_runs WHERE "flowRunId" = $1"#, &[rid]).await.unwrap();
        assert_eq!((row.get::<_, String>(0).as_str(), row.get::<_, Option<String>>(1)), ("QUEUED", None), "no worker may take {rid}");
    }

    rust_worker.send_signal("-TERM");
    node_worker.send_signal("-TERM");
    let _ = rust_worker.wait_output();
    let _ = node_worker.wait_output();
    let _ = svc_stop.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_kill_either_worker_mid_run_handover_and_sigkill() {
    let admin = connect_admin().await;
    reset_tables(&admin).await;
    let (svc_url, svc_stop) = start_mock_svc().await;
    let stream_key = format!("kf:r3:kill-{}", Uuid::new_v4());
    let org_id = new_org(&admin, "r3-kill-org").await;
    let flow_id = new_flow(&admin, org_id, "r3-kill-flow").await;

    let snap = delay_flow(2_500);
    let (pg_val, steps) = prepare_via_svc(&snap).await;
    let step_refs: Vec<&str> = steps.iter().map(String::as_str).collect();

    // 4a. SIGTERM Rust mid-run -> Rust gives unwritten run back -> Node claims and finishes SUCCEEDED.
    let rust_a_id = format!("r3-rust-a-{}", Uuid::new_v4());
    let node_a_id = format!("r3-node-a-{}", Uuid::new_v4());
    let rust_a = spawn_rust_worker(&rust_a_id, "DEFAULT", 100, 800, &svc_url, &stream_key).await;
    let run_a = enqueue_run(
        &admin,
        flow_id,
        "DEFAULT",
        &step_refs,
        snap.clone(),
        pg_val.clone(),
        json!({ "trig": { "body": { "ok": "a" } } }),
        false,
    )
    .await;
    publish_wake("DEFAULT").await;
    assert_eq!(wait_for_status(&admin, run_a, &["RUNNING"], Duration::from_secs(5)).await, "RUNNING");
    let node_a = spawn_node_worker(&node_a_id, "DEFAULT", 100, 3_000, &svc_url, &stream_key).await;
    let node_a_pid_tag = format!(":{}", node_a.id());
    rust_a.send_signal("-TERM");
    let (_st_a, _, _) = rust_a.wait_output();
    let final_a = wait_for_status(&admin, run_a, &["SUCCEEDED", "FAILED"], Duration::from_secs(15)).await;
    let owner_a: String = admin
        .query_one(r#"SELECT "workerId" FROM flow_runs WHERE "flowRunId" = $1"#, &[&run_a])
        .await
        .unwrap()
        .get(0);
    assert_eq!(final_a, "SUCCEEDED");
    assert!(
        owner_a.contains(&node_a_pid_tag),
        "Node ({node_a_pid_tag}) must pick up run given back by SIGTERM'd Rust worker, got {owner_a}"
    );
    node_a.send_signal("-TERM");
    let _ = node_a.wait_output();

    // 4b. SIGTERM Node mid-run -> Node gives unwritten run back -> Rust claims and finishes SUCCEEDED.
    let node_b_id = format!("r3-node-b-{}", Uuid::new_v4());
    let rust_b_id = format!("r3-rust-b-{}", Uuid::new_v4());
    let node_b = spawn_node_worker(&node_b_id, "DEFAULT", 100, 800, &svc_url, &stream_key).await;
    let run_b = enqueue_run(
        &admin,
        flow_id,
        "DEFAULT",
        &step_refs,
        snap.clone(),
        pg_val.clone(),
        json!({ "trig": { "body": { "ok": "b" } } }),
        false,
    )
    .await;
    publish_wake("DEFAULT").await;
    assert_eq!(wait_for_status(&admin, run_b, &["RUNNING"], Duration::from_secs(5)).await, "RUNNING");
    // SIGTERM Node immediately while `run_b` is still in its delay step, wait for give-back,
    // then start Rust (debug build compiles qjs-wasi.wasm ~10s before claiming).
    node_b.send_signal("-TERM");
    let _ = node_b.wait_output();
    assert_eq!(wait_for_status(&admin, run_b, &["QUEUED"], Duration::from_secs(5)).await, "QUEUED");
    let rust_b = spawn_rust_worker(&rust_b_id, "DEFAULT", 100, 3_000, &svc_url, &stream_key).await;
    let rust_b_wid = format!("{rust_b_id}:{}", rust_b.id());
    let final_b = wait_for_status(&admin, run_b, &["SUCCEEDED", "FAILED"], Duration::from_secs(15)).await;
    let owner_b: String = admin
        .query_one(r#"SELECT "workerId" FROM flow_runs WHERE "flowRunId" = $1"#, &[&run_b])
        .await
        .unwrap()
        .get(0);
    assert_eq!(final_b, "SUCCEEDED");
    assert_eq!(owner_b, rust_b_wid, "Rust must pick up run given back by SIGTERM'd Node worker");

    // 4c. SIGKILL Rust mid-run -> row stays RUNNING cleanly (left for reaper) while Node stays healthy.
    let rust_c_id = format!("r3-rust-c-{}", Uuid::new_v4());
    let node_c_id = format!("r3-node-c-{}", Uuid::new_v4());
    rust_b.send_signal("-TERM");
    let _ = rust_b.wait_output();

    let rust_c = spawn_rust_worker(&rust_c_id, "DEFAULT", 100, 3_000, &svc_url, &stream_key).await;
    let run_c = enqueue_run(
        &admin,
        flow_id,
        "DEFAULT",
        &step_refs,
        snap,
        pg_val,
        json!({ "trig": { "body": { "ok": "c" } } }),
        false,
    )
    .await;
    publish_wake("DEFAULT").await;
    assert_eq!(wait_for_status(&admin, run_c, &["RUNNING"], Duration::from_secs(5)).await, "RUNNING");
    rust_c.kill_now();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let st_c: String = admin
        .query_one(r#"SELECT status::text FROM flow_runs WHERE "flowRunId" = $1"#, &[&run_c])
        .await
        .unwrap()
        .get(0);
    assert_eq!(st_c, "RUNNING", "SIGKILL'd run must stay RUNNING for the reaper");

    let node_c = spawn_node_worker(&node_c_id, "DEFAULT", 100, 3_000, &svc_url, &stream_key).await;
    let quick_snap = shared_mapper_template_flow();
    let (q_pg, q_steps) = prepare_via_svc(&quick_snap).await;
    let q_refs: Vec<&str> = q_steps.iter().map(String::as_str).collect();
    let run_d = enqueue_run(
        &admin,
        flow_id,
        "DEFAULT",
        &q_refs,
        quick_snap,
        q_pg,
        json!({ "trig": { "body": { "user": { "name": "Survivor" } } } }),
        false,
    )
    .await;
    publish_wake("DEFAULT").await;
    assert_eq!(wait_for_status(&admin, run_d, &["SUCCEEDED", "FAILED"], Duration::from_secs(10)).await, "SUCCEEDED");
    node_c.send_signal("-TERM");
    let _ = node_c.wait_output();
    let _ = svc_stop.send(());
}
