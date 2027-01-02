use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_engine::components::r2c_steps::{split_text_delta_utf16, R2cRunState, MAX_LOG_LINES};
use kf_engine::redact::SecretTexts;
use kf_worker::config::WorkerConfig;
use kf_worker::handler::{handle_claimed_run, HandlerDeps};
use kf_worker::fallback::HttpRunTerminalNotifier;
use kf_worker::lifecycle::{RunningAttempts, WorkerEnd};
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::redis_runtime::{CancelSubscriber, RedisHandle, RedisRunEventEmitter};
use kf_worker::run_source::{FlowRunRecord, InMemoryRunSource};
use kf_worker::svc_client::{sign_internal_request_v2, ConnectorInstanceResolver, SvcInternalClient};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use uuid::Uuid;

const TEST_TOKEN: &str = "kf-6b2-test-svc-token-0123456789abcdef";
const TEST_ORG_ID: &str = "01950000-0000-7000-8000-000000000010";
const TEST_FLOW_ID: &str = "01950000-0000-7000-8000-000000000020";
const TEST_OLLAMA_CONN_ID: &str = "01950000-0000-7000-8000-000000000105";
const TEST_MODEL: &str = "llama3.2";

// ── Minimal fake Redis RESP2 server (records every XADD in arrival order) ────

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct RecordedXadd {
    stream: String,
    fields: Vec<(String, String)>,
}

impl RecordedXadd {
    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn event_json(&self) -> Value {
        serde_json::from_str(self.field("event").expect("xadd missing event field"))
            .expect("xadd event must be valid JSON")
    }
}

struct FakeRedis {
    url: String,
    xadds: Arc<Mutex<Vec<RecordedXadd>>>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl FakeRedis {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fake redis");
        let addr = listener.local_addr().unwrap();
        let xadds = Arc::new(Mutex::new(Vec::<RecordedXadd>::new()));
        let seq = Arc::new(AtomicU64::new(1));
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let xadds_srv = Arc::clone(&xadds);
        let seq_srv = Arc::clone(&seq);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    acc = listener.accept() => {
                        let Ok((sock, _)) = acc else { break; };
                        let xadds_c = Arc::clone(&xadds_srv);
                        let seq_c = Arc::clone(&seq_srv);
                        tokio::spawn(async move {
                            handle_resp_conn(sock, xadds_c, seq_c).await;
                        });
                    }
                }
            }
        });

        Self {
            url: format!("redis://{addr}"),
            xadds,
            stop_tx: Some(stop_tx),
        }
    }

    fn take_xadds(&self) -> Vec<RecordedXadd> {
        std::mem::take(&mut *self.xadds.lock().unwrap())
    }

    fn xadds(&self) -> Vec<RecordedXadd> {
        self.xadds.lock().unwrap().clone()
    }
}

impl Drop for FakeRedis {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn read_resp_array(r: &mut BufReader<TcpStream>) -> std::io::Result<Option<Vec<String>>> {
    let mut line = String::new();
    let n = r.read_line(&mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    if let Some(rest) = trimmed.strip_prefix('*') {
        let count: usize = rest
            .parse()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            let mut hdr = String::new();
            r.read_line(&mut hdr).await?;
            let h = hdr.trim_end_matches(&['\r', '\n'][..]);
            let len: usize = h
                .strip_prefix('$')
                .ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "expected bulk string")
                })?
                .parse()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let mut buf = vec![0u8; len + 2];
            r.read_exact(&mut buf).await?;
            items.push(String::from_utf8_lossy(&buf[..len]).into_owned());
        }
        return Ok(Some(items));
    }
    // Inline command fallback
    let parts = trimmed.split_whitespace().map(str::to_string).collect();
    Ok(Some(parts))
}

async fn handle_resp_conn(
    sock: TcpStream,
    xadds: Arc<Mutex<Vec<RecordedXadd>>>,
    seq: Arc<AtomicU64>,
) {
    let _ = sock.set_nodelay(true);
    let mut r = BufReader::new(sock);
    loop {
        let args = match read_resp_array(&mut r).await {
            Ok(Some(a)) if !a.is_empty() => a,
            _ => break,
        };
        let cmd = args[0].to_ascii_uppercase();
        let reply: Vec<u8> = match cmd.as_str() {
            "HELLO" => b"-ERR unknown command 'HELLO'\r\n".to_vec(),
            "PING" => {
                if args.len() > 1 {
                    let s = &args[1];
                    format!("${}\r\n{s}\r\n", s.len()).into_bytes()
                } else {
                    b"+PONG\r\n".to_vec()
                }
            }
            "CLIENT" | "SELECT" | "READONLY" | "SET" | "EXPIRE" | "PEXPIRE" | "SETEX" | "INFO" => {
                b"+OK\r\n".to_vec()
            }
            "QUIT" => {
                let _ = r.get_mut().write_all(b"+OK\r\n").await;
                break;
            }
            "EXISTS" | "DEL" | "PUBLISH" | "UNLINK" => b":0\r\n".to_vec(),
            "INCR" => b":1\r\n".to_vec(),
            "GET" => b"$-1\r\n".to_vec(),
            "SUBSCRIBE" => {
                let mut out = Vec::new();
                for (i, ch) in args.iter().skip(1).enumerate() {
                    out.extend_from_slice(
                        format!(
                            "*3\r\n$9\r\nsubscribe\r\n${}\r\n{ch}\r\n:{}\r\n",
                            ch.len(),
                            i + 1
                        )
                        .as_bytes(),
                    );
                }
                out
            }
            "UNSUBSCRIBE" => {
                let mut out = Vec::new();
                for ch in args.iter().skip(1) {
                    out.extend_from_slice(
                        format!("*3\r\n$11\r\nunsubscribe\r\n${}\r\n{ch}\r\n:0\r\n", ch.len())
                            .as_bytes(),
                    );
                }
                if args.len() == 1 {
                    out.extend_from_slice(b"*3\r\n$11\r\nunsubscribe\r\n$-1\r\n:0\r\n");
                }
                out
            }
            "XADD" => {
                // XADD <key> [MAXLEN [~|=] <n>] * <k> <v> ...
                let stream = args.get(1).cloned().unwrap_or_default();
                if let Some(star_idx) = args.iter().position(|a| a == "*") {
                    let mut fields = Vec::new();
                    let mut i = star_idx + 1;
                    while i + 1 < args.len() {
                        fields.push((args[i].clone(), args[i + 1].clone()));
                        i += 2;
                    }
                    xadds.lock().unwrap().push(RecordedXadd { stream, fields });
                }
                let id_num = seq.fetch_add(1, Ordering::SeqCst);
                let id_str = format!("1700000000000-{id_num}");
                format!("${}\r\n{id_str}\r\n", id_str.len()).into_bytes()
            }
            _ => b"+OK\r\n".to_vec(),
        };
        if r.get_mut().write_all(&reply).await.is_err() {
            break;
        }
    }
}

// ── Scriptable fake Ollama HTTP server ───────────────────────────────────────

#[allow(dead_code)]
#[derive(Debug, Clone)]
enum VendorReply {
    Json { status: u16, body: Value },
    DelayJson { delay_ms: u64, status: u16, body: Value },
}

fn ollama_chat_reply(content: &str, in_tok: u64, out_tok: u64) -> VendorReply {
    VendorReply::Json {
        status: 200,
        body: json!({
            "model": TEST_MODEL,
            "message": { "role": "assistant", "content": content },
            "done": true,
            "done_reason": "stop",
            "prompt_eval_count": in_tok,
            "eval_count": out_tok
        }),
    }
}

struct FakeVendor {
    base_url: String,
    seen: Arc<Mutex<Vec<Value>>>,
    queue: Arc<Mutex<VecDeque<VendorReply>>>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl FakeVendor {
    async fn start(replies: Vec<VendorReply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind vendor");
        let addr: SocketAddr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
        let queue = Arc::new(Mutex::new(VecDeque::from(replies)));
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let seen_s = Arc::clone(&seen);
        let q_s = Arc::clone(&queue);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    acc = listener.accept() => {
                        let Ok((stream, _)) = acc else { break; };
                        let seen_c = Arc::clone(&seen_s);
                        let q_c = Arc::clone(&q_s);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let seen_r = Arc::clone(&seen_c);
                                let q_r = Arc::clone(&q_c);
                                async move {
                                    let path = req.uri().path().to_string();
                                    let bytes = req.into_body().collect().await.unwrap().to_bytes();
                                    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                                    seen_r.lock().unwrap().push(json!({ "path": path, "body": body }));
                                    let reply = q_r.lock().unwrap().pop_front().unwrap_or(VendorReply::Json {
                                        status: 500,
                                        body: json!({ "error": "unexpected extra vendor call" }),
                                    });
                                    let (status, b) = match reply {
                                        VendorReply::Json { status, body } => (status, body),
                                        VendorReply::DelayJson { delay_ms, status, body } => {
                                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                            (status, body)
                                        }
                                    };
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::from_u16(status).unwrap())
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(b.to_string())))
                                            .unwrap(),
                                    )
                                }
                            });
                            let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                        });
                    }
                }
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            seen,
            queue,
            stop_tx: Some(stop_tx),
        }
    }

    fn set_replies(&self, replies: Vec<VendorReply>) {
        *self.queue.lock().unwrap() = VecDeque::from(replies);
    }

    fn take_seen(&self) -> Vec<Value> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

impl Drop for FakeVendor {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

// ── Scriptable fake svc HTTP server (verifies v2 HMAC on every request) ──────

#[derive(Debug, Clone)]
enum BudgetReply {
    Allow,
    Deny,
    Status(u16),
    DelayAllow(u64),
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct RecordedSvcCall {
    method: String,
    path: String,
    hmac_ok: bool,
    body: Value,
}

#[allow(dead_code)]
struct FakeSvc {
    url: String,
    vendor_base_url: String,
    budget_queue: Arc<Mutex<VecDeque<BudgetReply>>>,
    calls: Arc<Mutex<Vec<RecordedSvcCall>>>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl FakeSvc {
    async fn start(vendor_base_url: String, budgets: Vec<BudgetReply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fake svc");
        let addr = listener.local_addr().unwrap();
        let budget_queue = Arc::new(Mutex::new(VecDeque::from(budgets)));
        let calls = Arc::new(Mutex::new(Vec::<RecordedSvcCall>::new()));
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

        let bq_s = Arc::clone(&budget_queue);
        let calls_s = Arc::clone(&calls);
        let vendor_s = vendor_base_url.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    acc = listener.accept() => {
                        let Ok((stream, _)) = acc else { break; };
                        let bq_c = Arc::clone(&bq_s);
                        let calls_c = Arc::clone(&calls_s);
                        let vendor_c = vendor_s.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let bq_r = Arc::clone(&bq_c);
                                let calls_r = Arc::clone(&calls_c);
                                let vendor_r = vendor_c.clone();
                                async move {
                                    let method = req.method().as_str().to_string();
                                    let path = req.uri().path().to_string();
                                    let headers = req.headers().clone();
                                    let bytes = req.into_body().collect().await.unwrap().to_bytes();
                                    let body_str = String::from_utf8_lossy(&bytes).into_owned();
                                    let ts = headers.get("x-internal-timestamp").and_then(|v| v.to_str().ok()).unwrap_or("");
                                    let nonce = headers.get("x-internal-nonce").and_then(|v| v.to_str().ok()).unwrap_or("");
                                    let sig = headers.get("x-internal-signature").and_then(|v| v.to_str().ok()).unwrap_or("");
                                    let ver = headers.get("x-internal-sig-version").and_then(|v| v.to_str().ok()).unwrap_or("");
                                    let expected = sign_internal_request_v2(TEST_TOKEN, &method, &path, ts, nonce, &body_str);
                                    let hmac_ok = ver == "2" && !nonce.is_empty() && sig == expected;
                                    let body_val = serde_json::from_str::<Value>(&body_str).unwrap_or(Value::Null);
                                    calls_r.lock().unwrap().push(RecordedSvcCall {
                                        method,
                                        path: path.clone(),
                                        hmac_ok,
                                        body: body_val,
                                    });

                                    if path.ends_with("/budget-check") {
                                        let next = bq_r.lock().unwrap().pop_front().unwrap_or(BudgetReply::Allow);
                                        let (st, text) = match next {
                                            BudgetReply::Allow => (200, r#"{"canProceed":true}"#.to_string()),
                                            BudgetReply::Deny => (200, r#"{"canProceed":false}"#.to_string()),
                                            BudgetReply::Status(code) => (code, r#"{"error":"svc down"}"#.to_string()),
                                            BudgetReply::DelayAllow(ms) => {
                                                tokio::time::sleep(Duration::from_millis(ms)).await;
                                                (200, r#"{"canProceed":true}"#.to_string())
                                            }
                                        };
                                        return Ok::<_, Infallible>(
                                            Response::builder()
                                                .status(StatusCode::from_u16(st).unwrap())
                                                .header("content-type", "application/json")
                                                .body(Full::new(Bytes::from(text)))
                                                .unwrap(),
                                        );
                                    }
                                    if path.contains("/resolved-credentials") {
                                        let resp = if path.contains("01950000-0000-7000-8000-000000000101") {
                                            json!({
                                                "authType": "API_KEY",
                                                "creds": { "apiKey": "inv-openai-key-0001" }
                                            })
                                        } else {
                                            json!({
                                                "vendor": "ollama",
                                                "authType": "OLLAMA_CONNECTION",
                                                "creds": { "baseUrl": vendor_r }
                                            })
                                        };
                                        return Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(resp.to_string())))
                                            .unwrap());
                                    }
                                    Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from("{}")))
                                        .unwrap())
                                }
                            });
                            let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                        });
                    }
                }
            }
        });

        Self {
            url: format!("http://{addr}"),
            vendor_base_url,
            budget_queue,
            calls,
            stop_tx: Some(stop_tx),
        }
    }

    fn reset(&self, budgets: Vec<BudgetReply>) {
        *self.budget_queue.lock().unwrap() = VecDeque::from(budgets);
        self.calls.lock().unwrap().clear();
    }

    fn calls(&self) -> Vec<RecordedSvcCall> {
        self.calls.lock().unwrap().clone()
    }

    fn budget_calls(&self) -> Vec<RecordedSvcCall> {
        self.calls()
            .into_iter()
            .filter(|c| c.path.ends_with("/budget-check"))
            .collect()
    }

    fn _vendor_url(&self) -> &str {
        &self.vendor_base_url
    }
}

impl Drop for FakeSvc {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

// ── Graph builders ───────────────────────────────────────────────────────────

fn llm_extract_snapshot(instructions: &str, schema: Value) -> Value {
    json!({
        "nodes": [
            {
                "id": "llm1",
                "type": "component",
                "componentId": "kineticflux.llm",
                "componentVersion": 9,
                "data": {
                    "modelSource": "BYO",
                    "provider": "ollama",
                    "model": TEST_MODEL,
                    "ollamaConnection": TEST_OLLAMA_CONN_ID
                }
            },
            {
                "id": "ext1",
                "type": "component",
                "componentId": "kineticflux.llm-extract",
                "componentVersion": 2,
                "data": {
                    "data": "Alice is 30 years old.",
                    "instructions": instructions,
                    "schema": schema
                }
            }
        ],
        "edges": [
            { "source": "llm1", "sourceHandle": "llm", "target": "ext1", "targetHandle": "llm" }
        ]
    })
}

fn llm_router_snapshot() -> Value {
    json!({
        "nodes": [
            {
                "id": "llm1",
                "type": "component",
                "componentId": "kineticflux.llm",
                "componentVersion": 9,
                "data": {
                    "modelSource": "BYO",
                    "provider": "ollama",
                    "model": TEST_MODEL,
                    "ollamaConnection": TEST_OLLAMA_CONN_ID
                }
            },
            {
                "id": "rtr1",
                "type": "component",
                "componentId": "core.llm-router",
                "componentVersion": 3,
                "data": {
                    "inputText": "My invoice is wrong",
                    "categories": [
                        { "name": "billing", "description": "Billing questions" },
                        { "name": "support", "description": "Tech support" }
                    ]
                }
            }
        ],
        "edges": [
            { "source": "llm1", "sourceHandle": "llm", "target": "rtr1", "targetHandle": "llm" }
        ]
    })
}

fn non_llm_snapshot() -> Value {
    json!({
        "nodes": [
            {
                "id": "t1",
                "type": "component",
                "componentId": "core.template-render",
                "componentVersion": 3,
                "data": { "template": "hello {{name}}", "data": { "name": "world" } }
            }
        ],
        "edges": []
    })
}

// ── Real Node worker invocation (uses compiled runner/dist/*) ────────────────

const NODE_PROBE_SCRIPT: &str = r#"
import { createRequire } from 'node:module';
const require = createRequire(process.env.KF_NODE_RUNNER_DIST + '/../package.json');
const Redis = require('ioredis');

const { executeRunFactory } = await import(process.env.KF_NODE_RUNNER_DIST + '/worker/handler.js');
const { prepareRun: realPrepareRun } = await import(process.env.KF_NODE_RUNNER_DIST + '/worker/loadSnapshotForRun.js');
const { WorkerBudgetChecker } = await import(process.env.KF_NODE_RUNNER_DIST + '/worker/budgetChecker.js');
const { SvcInternalClient } = await import(process.env.KF_NODE_RUNNER_DIST + '/worker/svcInternalClient.js');
const { buildConnectorInstanceResolver } = await import(process.env.KF_NODE_RUNNER_DIST + '/worker/connectorInstanceResolver.js');
const { RedisStreamRunEventEmitter, RUN_EVENTS_STREAM_KEY, xaddRunEvent } = await import(process.env.KF_NODE_RUNNER_DIST + '/worker/runEventEmitter.js');
const { makeContentBlockAdapter } = await import(process.env.KF_NODE_RUNNER_DIST + '/worker/content-block-emitter.adapter.js');
const { makeEmitContentBlock } = await import(process.env.KF_NODE_RUNNER_DIST + '/engine/content-blocks/emitter.js');
const { Executor } = await import(process.env.KF_NODE_RUNNER_DIST + '/engine/executor.js');
const { ComponentRegistry } = await import(process.env.KF_NODE_RUNNER_DIST + '/engine/component-registry.js');
const { ALL_MANIFESTS } = await import(process.env.KF_NODE_RUNNER_DIST + '/manifests/index.js');
const { LlmComponent } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/llm/index.js');
const { LlmExtractComponent } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/llm-extract/index.js');
const { LlmRouterComponent } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/llm-router/index.js');
const { EmbeddingComponent } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/embedding/embedding.component.js');
const { RagComponent } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/rag/rag.component.js');
const { SpeechToTextComponent } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/speech-to-text/speech-to-text.component.js');
const { TextToSpeechComponent } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/text-to-speech/text-to-speech.component.js');
const { TemplateRenderComponent } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/template-render/index.js');
const { HttpRunTerminalNotifier } = await import(process.env.KF_NODE_RUNNER_DIST + '/worker/runTerminalNotifier.js');
const { buildVertexPayloadPoster } = await import(process.env.KF_NODE_RUNNER_DIST + '/worker/payloadPoster.js');

const cfg = JSON.parse(process.env.KF_NODE_PROBE_CFG);
process.env.SVC_INTERNAL_URL = cfg.svcUrl;
process.env.SVC_INTERNAL_TOKEN = cfg.token;
process.env.ALLOW_PRIVATE_IPS = 'true';
process.env.KF_ALLOW_PRIVATE_IPS = 'true';

const logs = [];
const noop = () => {};
const log = {
  trace: noop, debug: noop,
  info: (o, m) => logs.push({ level: 'info', msg: typeof o === 'string' ? o : m, obj: typeof o === 'object' ? o : null }),
  warn: (o, m) => logs.push({ level: 'warn', msg: typeof o === 'string' ? o : m, obj: typeof o === 'object' ? o : null }),
  error: (o, m) => logs.push({ level: 'error', msg: typeof o === 'string' ? o : m, obj: typeof o === 'object' ? o : null }),
  fatal: (o, m) => logs.push({ level: 'fatal', msg: typeof o === 'string' ? o : m, obj: typeof o === 'object' ? o : null }),
  child: () => log,
};

const registry = new ComponentRegistry();
registry.register('kineticflux.llm', LlmComponent);
registry.register('kineticflux.llm-extract', LlmExtractComponent);
registry.register('core.llm-router', LlmRouterComponent);
registry.register('core.embedding', EmbeddingComponent);
registry.register('core.rag', RagComponent);
registry.register('core.speech-to-text', SpeechToTextComponent);
registry.register('core.text-to-speech', TextToSpeechComponent);
registry.register('core.template-render', TemplateRenderComponent);

const manifestById = new Map(ALL_MANIFESTS.map((m) => [m.componentId, m]));
const redis = new Redis(cfg.redisUrl, { maxRetriesPerRequest: 1, enableReadyCheck: false, lazyConnect: true });
await redis.connect();
const svcClient = new SvcInternalClient({ baseUrl: cfg.svcUrl, internalToken: cfg.token }, log, { resolveSecretsRetryDelaysMs: [] });
const connectorInstanceResolver = buildConnectorInstanceResolver({ svcInternalUrl: cfg.svcUrl, svcInternalToken: cfg.token, log });
const notifier = new HttpRunTerminalNotifier(cfg.svcUrl, cfg.token, log);

const nodeSnapshot = {
  nodes: cfg.snapshot.nodes.map((n) => ({
    id: n.id,
    type: n.type,
    data: { componentId: n.componentId, componentVersion: n.componentVersion, ...n.data },
  })),
  edges: cfg.snapshot.edges,
};

let terminal = null;
const row = {
  flowRunId: cfg.flowRunId,
  organizationId: cfg.orgId,
  flowId: cfg.flowId,
  flowName: 'probe',
  actorUserId: null,
  status: 'RUNNING',
  enqueueNonce: cfg.nonce,
  attempt: 1,
  maxRetries: 0,
  autoRetry: false,
  timeoutSeconds: 30,
  cancelRequestedAt: null,
  executionTargetAgentId: null,
  inputs: {},
  flowSnapshot: nodeSnapshot,
  organizationIsActive: true,
  seedOutputs: null,
  parentFlowRunId: null,
  sessionId: null,
  principalId: null,
};

const execute = executeRunFactory({
  log,
  workerId: 'node-probe:1',
  runnerVersion: '0.0.0',
  runnerInstanceId: 'node-probe-1',
  config: {
    tiers: ['DEFAULT'],
    concurrency: 1,
    pollIntervalMs: 1000,
    heartbeatIntervalS: 60,
    gracefulShutdownMs: 5000,
    abortGraceMs: 2000,
    defaultRunTimeoutS: 30,
    maxRunTimeoutS: 60,
    runEventsStreamMaxLen: 10000,
  },
  registry,
  budgetCheckerFactory: (runId, orgId) => new WorkerBudgetChecker(svcClient, runId, orgId),
  connectorInstanceResolver,
  postVertexPayload: buildVertexPayloadPoster({ svcInternalUrl: cfg.svcUrl, svcInternalToken: cfg.token }, log),
  loadRun: async () => row,
  startHeartbeat: () => () => {},
  prepareRun: async (r) => realPrepareRun(r, async () => [], svcClient),
  executeGraph: (graph, inputs, ctx, options) => Executor.runGraph(graph, inputs, ctx, manifestById, options),
  manifestById,
  markTerminal: async (t) => {
    terminal = t;
    await xaddRunEvent(redis, RUN_EVENTS_STREAM_KEY, 10000, {
      type: 'run-finished',
      runId: cfg.flowRunId,
      ts: new Date().toISOString(),
      status: t.status,
      category: 'terminal',
    });
    await notifier.postTerminal(cfg.flowRunId, {
      organizationId: cfg.orgId,
      flowId: cfg.flowId,
      flowName: 'probe',
      status: t.status,
      errorType: t.error?.type ?? null,
      errorMessage: t.error?.message ?? null,
      finishedAt: t.finishedAt instanceof Date ? t.finishedAt.toISOString() : String(t.finishedAt),
      runFinishedSent: true,
    });
  },
  enqueueRetry: async () => false,
  buildEmitter: (id) => new RedisStreamRunEventEmitter({ redis, maxLen: 10000 }, id),
  buildAbortController: () => ({ controller: new AbortController(), listening: Promise.resolve(), dispose: async () => {} }),
  buildContentBlockEmitterFactory: (runId, secretValues) => (vertexId) =>
    makeEmitContentBlock(
      makeContentBlockAdapter({
        redis,
        runId,
        vertexId,
        streamKey: () => RUN_EVENTS_STREAM_KEY,
        maxLen: 10000,
      }),
      { secretValues },
    ),
  buildLogStreamEmit: () => (event) => {
    void xaddRunEvent(redis, RUN_EVENTS_STREAM_KEY, 10000, event).catch(() => {});
  },
});

await execute({ flowRunId: cfg.flowRunId, enqueueNonce: cfg.nonce });
await new Promise((r) => setTimeout(r, 150));
connectorInstanceResolver.stopSweep();
await redis.quit();
console.log(JSON.stringify({ terminal, logs }));
"#;

async fn run_node_worker(
    flow_run_id: &str,
    snapshot: &Value,
    svc_url: &str,
    redis_url: &str,
) -> Value {
    let cfg = json!({
        "flowRunId": flow_run_id,
        "orgId": TEST_ORG_ID,
        "flowId": TEST_FLOW_ID,
        "nonce": Uuid::new_v4().to_string(),
        "svcUrl": svc_url,
        "redisUrl": redis_url,
        "token": TEST_TOKEN,
        "snapshot": snapshot,
    });
    let cfg_str = cfg.to_string();
    let out = tokio::task::spawn_blocking(move || {
        Command::new("node")
            .arg("--input-type=module")
            .arg("-e")
            .arg(NODE_PROBE_SCRIPT)
            .env("NODE_ENV", "test")
            .env("KF_NODE_PROBE_CFG", cfg_str)
            .output()
            .expect("spawn node worker probe")
    })
    .await
    .unwrap();
    if !out.status.success() {
        panic!(
            "node worker probe failed ({}):\nstdout={}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let last_line = stdout.lines().last().expect("node stdout line");
    serde_json::from_str(last_line).unwrap_or_else(|e| {
        panic!("bad node JSON {e}: stdout={stdout}\nstderr={}", String::from_utf8_lossy(&out.stderr))
    })
}

async fn run_rust_worker(
    flow_run_id: &str,
    snapshot: Value,
    svc: SvcInternalClient,
    redis_url: &str,
    cancel_at_start: bool,
    metrics_opt: Option<WorkerMetrics>,
) -> (String, InMemoryRunSource, MemoryLogSink, WorkerMetrics) {
    let mem = InMemoryRunSource::new();
    let log_sink = MemoryLogSink::new();
    let log = WorkerLogger::with_sink("rust-probe:1".to_string(), Arc::new(log_sink.clone()));
    let metrics = metrics_opt.unwrap_or_else(|| WorkerMetrics::new(1));
    let svc = svc.with_observability(log.clone(), metrics.clone());
    let redis_handle = RedisHandle::new(redis_url, 2_000);
    let emitter = RedisRunEventEmitter::start(
        redis_handle.clone(),
        "kf:run-events".to_string(),
        10_000,
        log.clone(),
    );
    let cancel_sub = CancelSubscriber::start(redis_handle, "kf:cancel:".to_string(), log.clone());
    let resolver = ConnectorInstanceResolver::new(svc.clone(), true);
    let term_dir = std::env::temp_dir().join(format!("kf-6b2-term-{}", Uuid::new_v4()));
    let terminal_notifier = Some(HttpRunTerminalNotifier::new(svc.clone(), term_dir, log.clone()));
    let mut run = FlowRunRecord {
        flow_run_id: flow_run_id.to_string(),
        organization_id: TEST_ORG_ID.to_string(),
        flow_id: TEST_FLOW_ID.to_string(),
        flow_name: Some("probe".to_string()),
        actor_user_id: None,
        status: "QUEUED".to_string(),
        enqueue_nonce: Uuid::new_v4().to_string(),
        attempt: 1,
        max_retries: 0,
        auto_retry: false,
        timeout_seconds: Some(30),
        cancel_requested_at: if cancel_at_start {
            Some("2026-12-31T00:00:00.000Z".to_string())
        } else {
            None
        },
        execution_target_agent_id: None,
        inputs: json!({}),
        flow_snapshot: snapshot,
        prepared_graph: None,
        seed_outputs: None,
        parent_flow_run_id: None,
        session_id: None,
        principal_id: None,
        kind: None,
        target_vertex_id: None,
        organization_is_active: Some(true),
        prepared_steps: None,
    };
    let nonce = run.enqueue_nonce.clone();
    run.status = "QUEUED".to_string();
    mem.enqueue(run, "DEFAULT");
    let claimed = mem
        .claim("rust-probe:1", "0.1.0", "rust-probe-1", &[])
        .await
        .unwrap()
        .unwrap();
    let _ = nonce;
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let rurl = redis_url.to_string();
    let mut cfg = WorkerConfig::from_lookup(|k| match k {
        "REDIS_URL" => Some(rurl.clone()),
        _ => None,
    })
    .unwrap();
    cfg.allow_insecure_http = true;
    cfg.allow_private_ips = true;
    cfg.heartbeat_interval_s = 60;
    cfg.redis_url = rurl.clone();
    cfg.health_redis_url = rurl.clone();
    cfg.stream_redis_url = rurl;
    cfg.health_port = None;
    let deps = HandlerDeps {
        config: cfg,
        worker_id: "rust-probe:1".to_string(),
        run_source: Arc::new(mem.clone()),
        svc_client: Some(svc),
        connector_resolver: Some(resolver),
        terminal_notifier,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        artifact_store: None,
        rate_limiter: None,
        event_emitter: Some(emitter),
        cancel_subscriber: cancel_sub.clone(),
        running_attempts: RunningAttempts::new(),
        metrics: metrics.clone(),
        log,
        cut_off_rx: srx,
        manifest_secret_inputs: None,
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };
    let status = handle_claimed_run(&deps, claimed).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    cancel_sub.stop();
    (status, mem, log_sink, metrics)
}

fn summarize_events(xadds: &[RecordedXadd]) -> Vec<(String, Option<String>, bool, Option<Value>)> {
    xadds
        .iter()
        .map(|x| {
            let ev = x.event_json();
            let ev_type = ev["type"].as_str().unwrap_or("").to_string();
            let vid = ev.get("vertexId").and_then(Value::as_str).map(str::to_string);
            let has_id = x.field("id").is_some();
            if let Some(id) = x.field("id") {
                assert!(Uuid::parse_str(id).is_ok(), "event {ev_type} id must be UUID: {id}");
            }
            let usage = ev.get("usage").cloned();
            (ev_type, vid, has_id, usage)
        })
        .collect()
}

fn assert_id_policy(xadds: &[RecordedXadd], label: &str) {
    for x in xadds {
        let ev = x.event_json();
        let t = ev["type"].as_str().unwrap_or("");
        let cat = ev["category"].as_str().unwrap_or("");
        let shown_only = cat == "content" || t.starts_with("log");
        assert_eq!(
            x.field("id").is_none(),
            shown_only,
            "{label}: wrong id presence on event type={t} category={cat} fields={:?}",
            x.fields
        );
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn normal_llm_extract_success_matches_node_worker() {
    let redis = FakeRedis::start().await;
    let vendor = FakeVendor::start(vec![ollama_chat_reply(r#"{"name":"Alice","age":30}"#, 14, 7)]).await;
    let svc = FakeSvc::start(vendor.base_url.clone(), vec![BudgetReply::Allow]).await;
    let schema = json!({
        "type": "object",
        "properties": { "name": { "type": "string" }, "age": { "type": "number" } },
        "required": ["name", "age"]
    });
    let snap = llm_extract_snapshot("Extract name and age", schema);
    let run_id = Uuid::new_v4().to_string();

    let node_out = run_node_worker(&run_id, &snap, &svc.url, &redis.url).await;
    let node_xadds = redis.take_xadds();
    let node_budget = svc.budget_calls();
    let node_vendor = vendor.take_seen();
    let node_terminal = svc.calls().into_iter().find(|c| c.path.ends_with("/terminal")).expect("node terminal");

    // Rust run with identical fixtures
    vendor.set_replies(vec![ollama_chat_reply(r#"{"name":"Alice","age":30}"#, 14, 7)]);
    svc.reset(vec![BudgetReply::Allow]);
    let svc_client = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let (r_status, mem, log_sink, _metrics) = run_rust_worker(&run_id, snap, svc_client, &redis.url, false, None).await;
    let rust_xadds = redis.take_xadds();
    let rust_budget = svc.budget_calls();
    let rust_vendor = vendor.take_seen();
    let rust_terminal = svc.calls().into_iter().find(|c| c.path.ends_with("/terminal")).expect("rust terminal");

    assert_eq!(r_status, "SUCCEEDED");
    assert_eq!(node_out["terminal"]["status"], "SUCCEEDED");
    assert_eq!(rust_budget.len(), 1);
    assert_eq!(node_budget.len(), 1);
    assert!(rust_budget[0].hmac_ok && node_budget[0].hmac_ok);
    assert_eq!(rust_vendor.len(), 1);
    assert_eq!(node_vendor.len(), 1);

    assert_id_policy(&node_xadds, "node");
    assert_id_policy(&rust_xadds, "rust");
    assert_eq!(
        summarize_events(&rust_xadds),
        summarize_events(&node_xadds),
        "kf:run-events mismatch:\nrust={:#?}\nnode={:#?}",
        summarize_events(&rust_xadds),
        summarize_events(&node_xadds)
    );
    assert_eq!(rust_terminal.body["status"], node_terminal.body["status"]);
    assert_eq!(rust_terminal.body["errorType"], node_terminal.body["errorType"]);
    assert_eq!(rust_terminal.body["errorMessage"], node_terminal.body["errorMessage"]);
    assert!(rust_terminal.hmac_ok);

    let r_logs = log_sink.lines();
    assert!(
        r_logs.iter().any(|l| l.contains("llm-extract: attempt 1")),
        "missing vertex-log line in Rust worker logs: {r_logs:?}"
    );
    assert_eq!(
        mem.get_state(&run_id).unwrap().last_outcome.unwrap().status,
        "SUCCEEDED"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn budget_denied_before_attempt_1_extract_and_router_match_node() {
    let redis = FakeRedis::start().await;
    let vendor = FakeVendor::start(vec![]).await;
    let svc = FakeSvc::start(vendor.base_url.clone(), vec![]).await;
    let schema = json!({ "type": "object", "properties": { "name": { "type": "string" } } });

    for (label, snap) in [
        ("llm-extract", llm_extract_snapshot("Extract name", schema)),
        ("llm-router", llm_router_snapshot()),
    ] {
        let run_id = Uuid::new_v4().to_string();
        svc.reset(vec![BudgetReply::Deny]);
        vendor.set_replies(vec![]);
        let node_out = run_node_worker(&run_id, &snap, &svc.url, &redis.url).await;
        let node_xadds = redis.take_xadds();
        let node_budget = svc.budget_calls();
        let node_vendor = vendor.take_seen();

        svc.reset(vec![BudgetReply::Deny]);
        vendor.set_replies(vec![]);
        let svc_client = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
        let (r_status, mem, _logs, _m) = run_rust_worker(&run_id, snap, svc_client, &redis.url, false, None).await;
        let rust_xadds = redis.take_xadds();
        let rust_budget = svc.budget_calls();
        let rust_vendor = vendor.take_seen();

        assert_eq!(node_vendor.len(), 0, "{label}: node must send 0 vendor reqs");
        assert_eq!(rust_vendor.len(), 0, "{label}: rust must send 0 vendor reqs");
        assert_eq!(node_budget.len(), 1, "{label}: node must check budget once");
        assert_eq!(rust_budget.len(), 1, "{label}: rust must check budget once");
        assert_eq!(r_status, "FAILED", "{label}");
        assert_eq!(node_out["terminal"]["status"], "FAILED", "{label}");

        let n_err = &node_out["terminal"]["error"];
        let r_err = mem.get_state(&run_id).unwrap().last_outcome.unwrap().error.unwrap();
        assert_eq!(r_err.error_type, n_err["type"].as_str().unwrap(), "{label}: error type");
        assert_eq!(r_err.code.flatten().as_deref(), n_err["code"].as_str(), "{label}: error code");
        assert_eq!(r_err.message, n_err["message"].as_str().unwrap(), "{label}: error message");
        assert_eq!(r_err.user_message.flatten().as_deref(), n_err["userMessage"].as_str(), "{label}: userMessage");
        assert_eq!(r_err.retryable, Some(n_err["retryable"].as_bool().unwrap()), "{label}: retryable");

        assert_id_policy(&node_xadds, &format!("node-{label}"));
        assert_id_policy(&rust_xadds, &format!("rust-{label}"));
        assert_eq!(summarize_events(&rust_xadds), summarize_events(&node_xadds), "{label}: events");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn budget_denied_between_attempts_bills_attempt_1_extract_and_router_match_node() {
    let redis = FakeRedis::start().await;
    let vendor = FakeVendor::start(vec![]).await;
    let svc = FakeSvc::start(vendor.base_url.clone(), vec![]).await;
    let schema = json!({
        "type": "object",
        "properties": { "name": { "type": "string" } },
        "required": ["name"]
    });

    for (label, snap, first_reply) in [
        ("llm-extract", llm_extract_snapshot("Extract name", schema), ollama_chat_reply(r#"{"wrong":1}"#, 18, 9)),
        ("llm-router", llm_router_snapshot(), ollama_chat_reply("not json at all", 15, 6)),
    ] {
        let run_id = Uuid::new_v4().to_string();
        svc.reset(vec![BudgetReply::Allow, BudgetReply::Deny]);
        vendor.set_replies(vec![first_reply.clone()]);
        let node_out = run_node_worker(&run_id, &snap, &svc.url, &redis.url).await;
        let node_xadds = redis.take_xadds();
        let node_budget = svc.budget_calls();
        let node_vendor = vendor.take_seen();

        svc.reset(vec![BudgetReply::Allow, BudgetReply::Deny]);
        vendor.set_replies(vec![first_reply]);
        let svc_client = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
        let (r_status, mem, _logs, _m) = run_rust_worker(&run_id, snap, svc_client, &redis.url, false, None).await;
        let rust_xadds = redis.take_xadds();
        let rust_budget = svc.budget_calls();
        let rust_vendor = vendor.take_seen();

        assert_eq!(node_budget.len(), 2, "{label}: node must check budget twice");
        assert_eq!(rust_budget.len(), 2, "{label}: rust must check budget twice");
        assert_eq!(node_vendor.len(), 1, "{label}: node must block attempt 2");
        assert_eq!(rust_vendor.len(), 1, "{label}: rust must block attempt 2");
        assert_eq!(r_status, "FAILED", "{label}");

        let n_err = &node_out["terminal"]["error"];
        let r_err = mem.get_state(&run_id).unwrap().last_outcome.unwrap().error.unwrap();
        assert_eq!(r_err.error_type, n_err["type"].as_str().unwrap(), "{label}: error type");
        assert_eq!(r_err.code.flatten().as_deref(), n_err["code"].as_str(), "{label}: error code");
        assert_eq!(r_err.message, n_err["message"].as_str().unwrap(), "{label}: error message");
        assert_eq!(r_err.user_message.flatten().as_deref(), n_err["userMessage"].as_str(), "{label}: userMessage");
        assert_eq!(r_err.retryable, Some(n_err["retryable"].as_bool().unwrap()), "{label}: retryable");

        assert_id_policy(&node_xadds, &format!("node-{label}"));
        assert_id_policy(&rust_xadds, &format!("rust-{label}"));
        let rs = summarize_events(&rust_xadds);
        let ns = summarize_events(&node_xadds);
        assert_eq!(rs, ns, "{label}: attempt 1 usage on vertex-failed must match Node:\nrust={rs:#?}\nnode={ns:#?}");
        assert!(
            rs.iter().any(|(t, _, has_id, u)| t == "vertex-failed" && *has_id && u.is_some()),
            "{label}: vertex-failed must carry billed attempt 1 usage + UUID id"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn budget_check_fail_open_500_and_timeout_and_non_llm_zero_checks() {
    let redis = FakeRedis::start().await;
    let vendor = FakeVendor::start(vec![]).await;
    let svc = FakeSvc::start(vendor.base_url.clone(), vec![]).await;
    let schema = json!({ "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"] });
    let snap = llm_extract_snapshot("Extract name", schema);

    // 1. 500 -> fail open + http_500 metric
    svc.reset(vec![BudgetReply::Status(500)]);
    vendor.set_replies(vec![ollama_chat_reply(r#"{"name":"Alice"}"#, 10, 5)]);
    let svc_500 = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let m_500 = WorkerMetrics::new(1);
    let rid1 = Uuid::new_v4().to_string();
    let (s1, _mem1, _l1, _) = run_rust_worker(&rid1, snap.clone(), svc_500, &redis.url, false, Some(m_500.clone())).await;
    assert_eq!(s1, "SUCCEEDED");
    assert_eq!(m_500.budget_check_fail_open_count("http_500"), 1);
    let x1 = redis.take_xadds();
    assert!(summarize_events(&x1).iter().any(|(t, _, id, u)| t == "vertex-built" && *id && u.is_some()));

    // 2. Slow timeout -> fail open + transport metric
    svc.reset(vec![BudgetReply::DelayAllow(400)]);
    vendor.set_replies(vec![ollama_chat_reply(r#"{"name":"Bob"}"#, 11, 4)]);
    let m_to = WorkerMetrics::new(1);
    let svc_to = SvcInternalClient::new(&svc.url, TEST_TOKEN)
        .unwrap()
        .with_timeouts(5000, 5000, 80);
    let rid2 = Uuid::new_v4().to_string();
    let (s2, _mem2, _l2, _) = run_rust_worker(&rid2, snap, svc_to, &redis.url, false, Some(m_to.clone())).await;
    assert_eq!(s2, "SUCCEEDED");
    assert_eq!(m_to.budget_check_fail_open_count("transport"), 1);
    redis.take_xadds();

    // 3. Non-LLM run -> 0 budget-check calls in BOTH Node and Rust
    let non_llm = non_llm_snapshot();
    svc.reset(vec![]);
    let rid3 = Uuid::new_v4().to_string();
    let node_out = run_node_worker(&rid3, &non_llm, &svc.url, &redis.url).await;
    assert_eq!(node_out["terminal"]["status"], "SUCCEEDED");
    assert_eq!(svc.budget_calls().len(), 0, "node non-LLM run must make 0 budget checks");
    redis.take_xadds();

    svc.reset(vec![]);
    let svc_non = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let (s3, _mem3, _l3, _) = run_rust_worker(&rid3, non_llm, svc_non, &redis.url, false, None).await;
    assert_eq!(s3, "SUCCEEDED");
    assert_eq!(svc.budget_calls().len(), 0, "rust non-LLM run must make 0 budget checks");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_cancelled_and_repeated_runs_match_node_and_idempotency() {
    let redis = FakeRedis::start().await;
    let vendor = FakeVendor::start(vec![]).await;
    let svc = FakeSvc::start(vendor.base_url.clone(), vec![]).await;
    let schema = json!({ "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"] });
    let snap = llm_extract_snapshot("Extract name", schema);

    // 1. Failed after 2 invalid JSON attempts
    let rid = Uuid::new_v4().to_string();
    let two_bad = vec![
        ollama_chat_reply(r#"{"bad":1}"#, 10, 5),
        ollama_chat_reply(r#"{"bad":2}"#, 12, 6),
    ];
    svc.reset(vec![BudgetReply::Allow, BudgetReply::Allow]);
    vendor.set_replies(two_bad.clone());
    let _node_out = run_node_worker(&rid, &snap, &svc.url, &redis.url).await;
    let node_x = redis.take_xadds();

    svc.reset(vec![BudgetReply::Allow, BudgetReply::Allow]);
    vendor.set_replies(two_bad);
    let svc_c = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let (rs, _m, _l, _) = run_rust_worker(&rid, snap.clone(), svc_c, &redis.url, false, None).await;
    let rust_x = redis.take_xadds();
    assert_eq!(rs, "FAILED");
    assert_id_policy(&node_x, "node-fail2");
    assert_id_policy(&rust_x, "rust-fail2");
    assert_eq!(summarize_events(&rust_x), summarize_events(&node_x), "2-attempt failure events mismatch");

    // 2. Attempt 1 invalid + attempt 2 vendor 500 -> attempt 1 still billed on vertex-failed
    let rid_500 = Uuid::new_v4().to_string();
    let bad_then_500 = vec![
        ollama_chat_reply(r#"{"bad":1}"#, 13, 7),
        VendorReply::Json { status: 500, body: json!({ "error": "boom" }) },
    ];
    svc.reset(vec![BudgetReply::Allow, BudgetReply::Allow]);
    vendor.set_replies(bad_then_500.clone());
    let _ = run_node_worker(&rid_500, &snap, &svc.url, &redis.url).await;
    let node_x5 = redis.take_xadds();

    svc.reset(vec![BudgetReply::Allow, BudgetReply::Allow]);
    vendor.set_replies(bad_then_500);
    let svc_c5 = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let (rs5, _m5, _l5, _) = run_rust_worker(&rid_500, snap.clone(), svc_c5, &redis.url, false, None).await;
    let rust_x5 = redis.take_xadds();
    assert_eq!(rs5, "FAILED");
    assert_eq!(summarize_events(&rust_x5), summarize_events(&node_x5), "attempt-1 + 500 events mismatch");

    // 3. Repeated run with same flowRunId -> distinct UUIDv4 event ids on vertex-built usage events
    let same_id = Uuid::new_v4().to_string();
    svc.reset(vec![BudgetReply::Allow]);
    vendor.set_replies(vec![ollama_chat_reply(r#"{"name":"A"}"#, 8, 4)]);
    let svc_r1 = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let (s_r1, _, _, _) = run_rust_worker(&same_id, snap.clone(), svc_r1, &redis.url, false, None).await;
    let run1_x = redis.take_xadds();
    assert_eq!(s_r1, "SUCCEEDED");

    svc.reset(vec![BudgetReply::Allow]);
    vendor.set_replies(vec![ollama_chat_reply(r#"{"name":"A"}"#, 8, 4)]);
    let svc_r2 = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let (s_r2, _, _, _) = run_rust_worker(&same_id, snap.clone(), svc_r2, &redis.url, false, None).await;
    let run2_x = redis.take_xadds();
    assert_eq!(s_r2, "SUCCEEDED");

    let id_of_ext_built = |xs: &[RecordedXadd]| -> String {
        xs.iter()
            .find(|x| {
                let ev = x.event_json();
                ev["type"] == "vertex-built" && ev["vertexId"] == "ext1"
            })
            .and_then(|x| x.field("id"))
            .expect("ext1 vertex-built must carry id")
            .to_string()
    };
    assert_ne!(id_of_ext_built(&run1_x), id_of_ext_built(&run2_x));
    assert_id_policy(&run1_x, "repeat-1");
    assert_id_policy(&run2_x, "repeat-2");

    // 4. Cancelled before start -> CANCELLED, 0 vendor requests, 0 budget checks
    svc.reset(vec![]);
    vendor.set_replies(vec![]);
    let _ = vendor.take_seen();
    let rid_c = Uuid::new_v4().to_string();
    let svc_cc = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let (sc, _mc, _lc, _) = run_rust_worker(&rid_c, snap, svc_cc, &redis.url, true, None).await;
    assert_eq!(sc, "CANCELLED");
    assert_eq!(vendor.take_seen().len(), 0);
    assert_eq!(svc.budget_calls().len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_logs_cap_text_delta_split_and_secret_redaction() {
    let redis = FakeRedis::start().await;
    let log = WorkerLogger::with_sink("rust-probe:logs".to_string(), Arc::new(MemoryLogSink::new()));
    let secret = "inv-super-secret-token-99999";
    log.register_secret(secret);
    let secrets = Arc::new(Mutex::new(SecretTexts::default()));
    secrets.lock().unwrap().add_stored(secret);

    let emitter = RedisRunEventEmitter::start(
        RedisHandle::new(&redis.url, 2_000),
        "kf:run-events".to_string(),
        10_000,
        log.clone(),
    );
    let em_cb = emitter.clone();
    let log_cb = log.clone();
    let em_ls = emitter.clone();
    let log_ls = log.clone();
    let state = R2cRunState::with_runtime(
        "run-stream-test".to_string(),
        Some(Arc::new(|| "2026-12-31T00:00:00.000Z".to_string())),
        Some(secrets),
        Some(Arc::new(move |ev: &Value| em_cb.emit_raw_json(ev, &log_cb))),
        Some(Arc::new(move |ev: &Value| em_ls.emit_raw_json(ev, &log_ls))),
        None,
    );

    // 105 streamed logs -> 100 `log` + 1 `log_truncated`, zero `id` fields
    for i in 0..(MAX_LOG_LINES + 5) {
        let msg = if i == 3 {
            format!("line {i} leaked={secret}")
        } else {
            format!("line {i}")
        };
        state.emit_stream_log("llm1", "warn", &msg, None);
    }

    // 70k char text-delta with secret spanning across the 64k boundary
    let mut big = "a".repeat(63_990);
    big.push_str(secret);
    big.push_str(&"b".repeat(6_000));
    let chunks = split_text_delta_utf16(&big, 64_000);
    assert!(chunks.len() >= 2);
    state.emit_content_block("ext1", json!({ "type": "text-delta", "text": big }));

    // Flush via emit_sync
    let fin = kf_engine::engine::RunEvent {
        event_type: "run-finished".to_string(),
        run_id: "run-stream-test".to_string(),
        vertex_id: None,
        ts: "2026-12-31T00:00:00.000Z".to_string(),
        status: Some("SUCCEEDED".to_string()),
        reason: None,
        reused_from_run_id: None,
        error: None,
        loop_vertex_id: None,
        iteration_index: None,
        iteration_total: None,
        loop_iteration_path: None,
        attempt: None,
        max_tries: None,
        output_summary: None,
        usage: None,
        dropped_usage: None,
        category: "terminal",
    };
    emitter.emit_sync(&fin, &log).await.unwrap();

    let xadds = redis.xadds();
    let log_evs: Vec<_> = xadds.iter().filter(|x| x.event_json()["type"] == "log").collect();
    let trunc_evs: Vec<_> = xadds.iter().filter(|x| x.event_json()["type"] == "log_truncated").collect();
    let cb_evs: Vec<_> = xadds.iter().filter(|x| x.event_json()["type"] == "vertex-content-block").collect();

    assert_eq!(log_evs.len(), MAX_LOG_LINES);
    assert_eq!(trunc_evs.len(), 1);
    assert_eq!(trunc_evs[0].event_json()["dropped"], 1);
    assert!(cb_evs.len() >= 2, "expected 64k text-delta split into >=2 chunks");
    for x in &xadds {
        let raw = x.field("event").unwrap();
        assert!(!raw.contains(secret), "secret leaked into stream event: {raw}");
    }
    assert_id_policy(&xadds, "stream-logs-and-blocks");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn embedding_and_rag_worker_delivery_match_node_worker() {
    let redis = FakeRedis::start().await;
    let vendor = FakeVendor::start(vec![]).await;
    let svc = FakeSvc::start(vendor.base_url.clone(), vec![]).await;

    let emb_snap = json!({
        "nodes": [{
            "id": "emb1",
            "type": "component",
            "componentId": "core.embedding",
            "componentVersion": 5,
            "data": {
                "provider": "ollama",
                "model": "nomic-embed-text",
                "text": "hello world",
                "ollamaConnection": TEST_OLLAMA_CONN_ID
            }
        }],
        "edges": []
    });

    // 1. Embedding budget denied before call -> 0 vendor calls, exact match with real Node worker
    let rid_emb = Uuid::new_v4().to_string();
    svc.reset(vec![BudgetReply::Deny]);
    vendor.set_replies(vec![]);
    let _ = vendor.take_seen();
    let node_emb = run_node_worker(&rid_emb, &emb_snap, &svc.url, &redis.url).await;
    let node_emb_x = redis.take_xadds();
    let node_emb_bc = svc.budget_calls().len();
    let node_emb_v = vendor.take_seen().len();

    svc.reset(vec![BudgetReply::Deny]);
    vendor.set_replies(vec![]);
    let svc_emb = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let (r_emb_status, r_emb_mem, _l, _m) =
        run_rust_worker(&rid_emb, emb_snap, svc_emb, &redis.url, false, None).await;
    let rust_emb_x = redis.take_xadds();
    let rust_emb_bc = svc.budget_calls().len();
    let rust_emb_v = vendor.take_seen().len();

    assert_eq!(node_emb_bc, 1);
    assert_eq!(rust_emb_bc, 1);
    assert_eq!(node_emb_v, 0);
    assert_eq!(rust_emb_v, 0);
    assert_eq!(r_emb_status, "FAILED");
    let n_err = &node_emb["terminal"]["error"];
    let r_err = r_emb_mem.get_state(&rid_emb).unwrap().last_outcome.unwrap().error.unwrap();
    assert_eq!(r_err.error_type, n_err["type"].as_str().unwrap());
    assert_eq!(r_err.code.flatten().as_deref(), n_err["code"].as_str());
    assert_eq!(r_err.message, n_err["message"].as_str().unwrap());
    assert_eq!(r_err.user_message.flatten().as_deref(), n_err["userMessage"].as_str());
    assert_eq!(r_err.retryable, Some(n_err["retryable"].as_bool().unwrap()));
    assert_id_policy(&node_emb_x, "node-emb-deny");
    assert_id_policy(&rust_emb_x, "rust-emb-deny");
    assert_eq!(summarize_events(&rust_emb_x), summarize_events(&node_emb_x));

    // 2. RAG: budget allowed for embed, denied before LLM chat -> embed billed, chat blocked
    let rag_snap = json!({
        "nodes": [
            {
                "id": "llm1",
                "type": "component",
                "componentId": "kineticflux.llm",
                "componentVersion": 9,
                "data": {
                    "modelSource": "BYO",
                    "provider": "ollama",
                    "model": "llama3.2",
                    "ollamaConnection": TEST_OLLAMA_CONN_ID
                }
            },
            {
                "id": "rag1",
                "type": "component",
                "componentId": "core.rag",
                "componentVersion": 6,
                "data": {
                    "query": "How do refunds work?",
                    "embeddingProvider": "ollama",
                    "embeddingModel": "nomic-embed-text",
                    "embeddingOllamaConnection": TEST_OLLAMA_CONN_ID,
                    "vectorProvider": "inMemory"
                }
            }
        ],
        "edges": [{
            "source": "llm1",
            "sourceHandle": "llm",
            "target": "rag1",
            "targetHandle": "llm"
        }]
    });
    let embed_reply = VendorReply::Json {
        status: 200,
        body: json!({ "embedding": [1.0, 0.0, 0.0] }),
    };

    let rid_rag = Uuid::new_v4().to_string();
    svc.reset(vec![BudgetReply::Allow, BudgetReply::Deny]);
    vendor.set_replies(vec![embed_reply.clone()]);
    let _ = vendor.take_seen();
    let node_rag = run_node_worker(&rid_rag, &rag_snap, &svc.url, &redis.url).await;
    let node_rag_x = redis.take_xadds();
    let node_rag_bc = svc.budget_calls().len();
    let node_rag_v = vendor.take_seen().len();

    svc.reset(vec![BudgetReply::Allow, BudgetReply::Deny]);
    vendor.set_replies(vec![embed_reply]);
    let svc_rag = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let (r_rag_status, r_rag_mem, _l, _m) =
        run_rust_worker(&rid_rag, rag_snap, svc_rag, &redis.url, false, None).await;
    let rust_rag_x = redis.take_xadds();
    let rust_rag_bc = svc.budget_calls().len();
    let rust_rag_v = vendor.take_seen().len();

    assert_eq!(node_rag_bc, 2, "node rag must check budget before embed and before chat");
    assert_eq!(rust_rag_bc, 2, "rust rag must check budget before embed and before chat");
    assert_eq!(node_rag_v, 1, "node rag must block chat after embed");
    assert_eq!(rust_rag_v, 1, "rust rag must block chat after embed");
    assert_eq!(r_rag_status, "FAILED");
    let n_rag_err = &node_rag["terminal"]["error"];
    let r_rag_err = r_rag_mem.get_state(&rid_rag).unwrap().last_outcome.unwrap().error.unwrap();
    assert_eq!(r_rag_err.error_type, n_rag_err["type"].as_str().unwrap());
    assert_eq!(r_rag_err.code.flatten().as_deref(), n_rag_err["code"].as_str());
    assert_eq!(r_rag_err.message, n_rag_err["message"].as_str().unwrap());
    assert_eq!(r_rag_err.user_message.flatten().as_deref(), n_rag_err["userMessage"].as_str());
    assert_eq!(r_rag_err.retryable, Some(n_rag_err["retryable"].as_bool().unwrap()));
    assert_id_policy(&node_rag_x, "node-rag-deny2");
    assert_id_policy(&rust_rag_x, "rust-rag-deny2");
    assert_eq!(
        summarize_events(&rust_rag_x),
        summarize_events(&node_rag_x),
        "rag deny-before-chat events must match Node"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stt_and_tts_budget_denied_match_node_worker() {
    let redis = FakeRedis::start().await;
    let vendor = FakeVendor::start(vec![]).await;
    let svc = FakeSvc::start(vendor.base_url.clone(), vec![]).await;
    let oa_cred = "01950000-0000-7000-8000-000000000101";

    let fake_wav_b64 = "QkJC".repeat(54); // 162 bytes of 0x42
    let stt_snap = json!({
        "nodes": [{
            "id": "stt1",
            "type": "component",
            "componentId": "core.speech-to-text",
            "componentVersion": 5,
            "data": {
                "provider": "openai",
                "model": "gpt-transcribe",
                "audio": fake_wav_b64,
                "mimeType": "audio/wav",
                "openaiCredential": oa_cred
            }
        }],
        "edges": []
    });

    let tts_snap = json!({
        "nodes": [{
            "id": "tts1",
            "type": "component",
            "componentId": "core.text-to-speech",
            "componentVersion": 3,
            "data": {
                "provider": "openai",
                "model": "tts-1",
                "voice": "alloy",
                "text": "Hello world",
                "format": "mp3",
                "openaiCredential": oa_cred
            }
        }],
        "edges": []
    });

    for (label, snap) in [("stt", stt_snap), ("tts", tts_snap)] {
        let rid = Uuid::new_v4().to_string();
        svc.reset(vec![BudgetReply::Deny]);
        vendor.set_replies(vec![]);
        let _ = vendor.take_seen();
        let node_out = run_node_worker(&rid, &snap, &svc.url, &redis.url).await;
        let node_x = redis.take_xadds();
        let node_bc = svc.budget_calls().len();
        let node_v = vendor.take_seen().len();

        svc.reset(vec![BudgetReply::Deny]);
        vendor.set_replies(vec![]);
        let svc_c = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
        let (r_status, r_mem, _l, _m) =
            run_rust_worker(&rid, snap, svc_c, &redis.url, false, None).await;
        let rust_x = redis.take_xadds();
        let rust_bc = svc.budget_calls().len();
        let rust_v = vendor.take_seen().len();

        assert_eq!(node_bc, 1, "{label}: node budget calls");
        assert_eq!(rust_bc, 1, "{label}: rust budget calls");
        assert_eq!(node_v, 0, "{label}: node vendor calls");
        assert_eq!(rust_v, 0, "{label}: rust vendor calls");
        assert_eq!(r_status, "FAILED", "{label}");

        let n_err = &node_out["terminal"]["error"];
        let r_err = r_mem.get_state(&rid).unwrap().last_outcome.unwrap().error.unwrap();
        assert_eq!(r_err.error_type, n_err["type"].as_str().unwrap(), "{label}: error type");
        assert_eq!(r_err.code.flatten().as_deref(), n_err["code"].as_str(), "{label}: error code");
        assert_eq!(r_err.message, n_err["message"].as_str().unwrap(), "{label}: error message");
        assert_eq!(r_err.user_message.flatten().as_deref(), n_err["userMessage"].as_str(), "{label}: userMessage");
        assert_eq!(r_err.retryable, Some(n_err["retryable"].as_bool().unwrap()), "{label}: retryable");
        assert_id_policy(&node_x, &format!("node-{label}-deny"));
        assert_id_policy(&rust_x, &format!("rust-{label}-deny"));
        assert_eq!(summarize_events(&rust_x), summarize_events(&node_x), "{label}: events mismatch");
    }
}

// Keep unused warning clean if FakeSvc helper is inspected
#[allow(dead_code)]
fn _unused_map_check(_: HashMap<String, String>) {}
