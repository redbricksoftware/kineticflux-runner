//! The same client against `kf-worker triggers` and against the built triggers server of the Node runner. Each has its own stand-in for
//! SQS and Pub/Sub with the same content, see `kf-proof/tools/triggers-lab.mjs`.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{HeaderMap, Request, StatusCode};
use hyper_util::rt::TokioIo;
use kf_worker::internal_http::AuthConfig;
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::probe_adapters::ProbeAdapterRuntime;
use kf_worker::svc_client::sign_internal_request_v2;
use kf_worker::triggers::{start_triggers_server, RunningTriggersServer, TriggersServerOptions, TRIGGERS_WS_PATH};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::WebSocketStream;

pub const TOKEN: &str = "invented-token";
pub const QUEUE: &str = "https://sqs.us-east-1.amazonaws.com/123456789012/orders";
pub const BROKER_HOST: &str = "kafka.example.test";

fn lab_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../kf-proof/tools/triggers-lab.mjs")
}

pub fn node_dist() -> PathBuf {
    std::env::var_os("KF_NODE_RUNNER_DIST").map_or_else(|| Path::new(&std::env::var("HOME").unwrap()).join("dev/kineticflux/runner/dist"), PathBuf::from)
}

static RSA_KEY: LazyLock<String> = LazyLock::new(|| {
    let made = Command::new("openssl").args(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]).output().expect("openssl");
    String::from_utf8(made.stdout).unwrap()
});

/// A server of one kind with its stand-in.
pub struct Side {
    pub name: &'static str,
    pub port: u16,
    vendors: u16,
    lab: Child,
    rust: Option<(RunningTriggersServer, Arc<MemoryLogSink>)>,
}

impl Drop for Side {
    fn drop(&mut self) {
        let _ = self.lab.kill();
        let _ = self.lab.wait();
    }
}

fn start_lab(node_options: &Value) -> (Child, u16, u16) {
    let mut lab = Command::new("node")
        .arg(lab_script())
        .arg(node_options.to_string())
        .env("KF_NODE_RUNNER_DIST", node_dist())
        .env("TRIGGERS_INTERNAL_TOKEN", TOKEN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("node");
    let mut line = String::new();
    BufReader::new(lab.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let ports: Value = serde_json::from_str(&line).unwrap_or_else(|_| panic!("the lab did not start: {line}"));
    (lab, ports["vendors"].as_u64().unwrap() as u16, ports["triggers"].as_u64().unwrap() as u16)
}

pub async fn node_side(node_options: Value) -> Side {
    let (lab, vendors, port) = start_lab(&node_options);
    Side { name: "node", port, vendors, lab, rust: None }
}

/// `broker`: the port of a Kafka broker on this computer.
pub async fn rust_side(options: TriggersServerOptions, broker: Option<u16>) -> Side {
    let (lab, vendors, _) = start_lab(&json!({}));
    let here = format!("http://127.0.0.1:{vendors}");
    let mut rewrites: HashMap<String, String> =
        ["https://sqs.us-east-1.amazonaws.com", "https://pubsub.googleapis.com", "https://oauth2.googleapis.com"].map(|origin| (origin.to_string(), here.clone())).into();
    // Nobody listens on port 1.
    for port in broker.into_iter().chain([1]) {
        rewrites.insert(format!("kafka://{BROKER_HOST}:{port}"), format!("127.0.0.1:{port}"));
    }
    let sink = Arc::new(MemoryLogSink::new());
    let server = start_triggers_server(TriggersServerOptions {
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        auth: Some(AuthConfig { token: TOKEN.to_string(), previous_token: Some("previous-token".to_string()) }),
        vendors: ProbeAdapterRuntime { http_origin_rewrites: rewrites, ..Default::default() },
        log: Some(WorkerLogger::with_sink("test".to_string(), sink.clone())),
        ..options
    })
    .await
    .unwrap();
    Side { name: "rust", port: server.addr.port(), vendors, lab, rust: Some((server, sink)) }
}

impl Side {
    pub async fn lab(&self, request: Value) -> Value {
        let (status, body) = post(self.vendors, "/lab", request.to_string()).await;
        assert_eq!(status, 200, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    /// Did it work?
    pub async fn try_lab(&self, request: Value) -> bool {
        post(self.vendors, "/lab", request.to_string()).await.0 == 200
    }

    pub async fn kafka(&self, call: &str, args: Value) -> Value {
        self.lab(json!({ "op": "kafka", "call": call, "args": args })).await
    }

    pub async fn seed(&self, mut content: Value) {
        content["op"] = json!("seed");
        self.lab(content).await;
    }

    /// What the vendors were asked.
    pub async fn asked(&self) -> Vec<Value> {
        self.lab(json!({ "op": "log" })).await.as_array().unwrap().clone()
    }

    pub async fn warnings(&self) -> Vec<String> {
        match &self.rust {
            Some((_, sink)) => {
                let lines = sink.lines().into_iter().map(|line| serde_json::from_str::<Value>(&line).unwrap());
                lines.filter(|line| line["level"] == "warn").map(|line| line["msg"].as_str().unwrap().to_string()).collect()
            }
            None => serde_json::from_value(self.lab(json!({ "op": "warnings" })).await).unwrap(),
        }
    }

    pub async fn stop(&mut self) {
        match self.rust.take() {
            Some((server, _)) => server.stop().await,
            None => drop(self.lab(json!({ "op": "stop" })).await),
        }
    }

    pub async fn connect(&self) -> Client {
        self.connect_with(signed(TOKEN, &uuid::Uuid::new_v4().to_string())).await.unwrap()
    }

    /// `Err`: the status and body of a refusal.
    pub async fn connect_with(&self, headers: HeaderMap) -> Result<Client, (u16, Value)> {
        let mut request = format!("ws://127.0.0.1:{}{TRIGGERS_WS_PATH}", self.port).into_client_request().unwrap();
        request.headers_mut().extend(headers);
        let stream = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        match tokio_tungstenite::client_async(request, stream).await {
            Ok((socket, _)) => Ok(Client { socket, calls: Vec::new(), of: self.name }),
            Err(tungstenite::Error::Http(answer)) => Err((answer.status().as_u16(), serde_json::from_slice(answer.body().as_deref().unwrap_or(b"null")).unwrap_or(Value::Null))),
            Err(error) => panic!("{error}"),
        }
    }

    pub async fn health(&self) -> (u16, Value) {
        let (status, body) = request(self.port, "GET", "/healthz", String::new()).await;
        (status, serde_json::from_str(&body).unwrap())
    }
}

async fn post(port: u16, path: &str, body: String) -> (u16, String) {
    request(port, "POST", path, body).await
}

pub async fn request(port: u16, method: &str, path: &str, body: String) -> (u16, String) {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(connection);
    let request = Request::builder().method(method).uri(path).header("host", "127.0.0.1").body(Full::new(Bytes::from(body))).unwrap();
    let answer = sender.send_request(request).await.unwrap();
    let status: StatusCode = answer.status();
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    (status.as_u16(), String::from_utf8_lossy(&body).into_owned())
}

pub fn signed(token: &str, nonce: &str) -> HeaderMap {
    let time = chrono::Utc::now().timestamp().to_string();
    let signature = sign_internal_request_v2(token, "GET", TRIGGERS_WS_PATH, &time, nonce, "");
    let headers = [
        ("authorization", format!("Bearer {token}")),
        ("x-internal-sig-version", "2".to_string()),
        ("x-internal-timestamp", time),
        ("x-internal-nonce", nonce.to_string()),
        ("x-internal-signature", signature),
    ];
    headers.into_iter().map(|(name, value)| (name.parse::<hyper::header::HeaderName>().unwrap(), value.parse().unwrap())).collect()
}

/// What svc does with a frame.
#[derive(Clone)]
pub enum Act {
    Send(Value),
    /// Ends the connection, with a close frame or without.
    Close,
    Vanish,
    Wait(u64),
}

/// `{"type": .., "callId": ..}` for the call of `frame`.
pub fn reply(kind: &str, frame: &Value) -> Act {
    Act::Send(json!({ "type": kind, "callId": frame["callId"] }))
}

pub fn ack(frame: &Value) -> Vec<Act> {
    vec![reply("ack", frame)]
}

pub fn nack(frame: &Value, error: Value) -> Vec<Act> {
    vec![Act::Send(json!({ "type": "nack", "callId": frame["callId"], "error": error }))]
}

pub struct Client {
    pub socket: WebSocketStream<TcpStream>,
    calls: Vec<String>,
    of: &'static str,
}

impl Client {
    pub async fn send(&mut self, frame: Value) {
        self.send_raw(Message::text(frame.to_string())).await;
    }

    pub async fn send_raw(&mut self, message: Message) {
        let _ = self.socket.send(message).await;
    }

    /// The next frame. A binary one as `{type: "binary", callId, text}`, and the end as `{close, reason}`.
    pub async fn next(&mut self) -> Value {
        let end = tokio::time::Instant::now() + Duration::from_secs(40);
        loop {
            let message = tokio::time::timeout_at(end, self.socket.next()).await.unwrap_or_else(|_| panic!("no frame of {} for 40 s", self.of));
            return match message {
                Some(Ok(Message::Text(text))) => serde_json::from_str(&text).unwrap(),
                Some(Ok(Message::Binary(bytes))) => {
                    let (call, text) = bytes.split_at(36);
                    json!({ "type": "binary", "callId": String::from_utf8_lossy(call), "text": String::from_utf8_lossy(text) })
                }
                Some(Ok(Message::Close(Some(frame)))) => json!({ "close": u16::from(frame.code), "reason": frame.reason.as_str() }),
                Some(Ok(Message::Close(None))) => json!({ "close": 1005 }),
                Some(Ok(_)) => continue,
                Some(Err(error)) => json!({ "close": 1006, "error": error.to_string() }),
                None => json!({ "close": 1006 }),
            };
        }
    }

    /// Goes on until the connection ends, and gives every frame with the ids replaced by their numbers.
    pub async fn talk(mut self, start: Value, mut answer: impl FnMut(&Value) -> Vec<Act>) -> Vec<Value> {
        self.send(start).await;
        let mut frames = Vec::new();
        loop {
            let frame = self.next().await;
            let acts = if frame.get("close").is_some() { Vec::new() } else { answer(&frame) };
            let is_end = frame.get("close").is_some();
            frames.push(self.plain(frame));
            if is_end {
                return frames;
            }
            for act in acts {
                match act {
                    Act::Send(frame) => self.send(frame).await,
                    Act::Wait(ms) => tokio::time::sleep(Duration::from_millis(ms)).await,
                    Act::Close => drop(self.socket.close(None).await),
                    Act::Vanish => return frames,
                }
            }
        }
    }

    fn plain(&mut self, mut frame: Value) -> Value {
        if let Some(id) = frame["callId"].as_str() {
            let number = self.calls.iter().position(|call| call == id).unwrap_or_else(|| {
                self.calls.push(id.to_string());
                self.calls.len() - 1
            });
            frame["callId"] = json!(number);
        }
        // A large text would fill the screen when something differs.
        if let Some(text) = frame["text"].as_str().filter(|text| text.len() > 200) {
            frame["text"] = json!(format!("{} bytes, sha256 {}", text.len(), kf_worker::svc_client::sha256_hex(text)));
        }
        if let Some(cursor) = frame["nextCursor"].as_str() {
            let mut note: Value = serde_json::from_str(cursor).unwrap();
            let now = chrono::Utc::now().timestamp_millis();
            assert!((now - note["askedAt"].as_i64().unwrap()).abs() < 7_200_000);
            note["askedAt"] = json!("now");
            frame["nextCursor"] = json!(note.to_string());
        }
        frame
    }
}

pub fn sqs_creds() -> Value {
    json!({ "authType": "AWS_ACCESS_KEY", "creds": { "accessKeyId": "AKIDEXAMPLE", "secretAccessKey": "invented", "region": "us-east-1", "queueUrl": QUEUE } })
}

pub fn google_creds() -> Value {
    let key = json!({
        "type": "service_account", "project_id": "my-project", "client_email": "a@my-project.iam.gserviceaccount.com",
        "private_key": *RSA_KEY, "private_key_id": "1", "token_uri": "https://oauth2.googleapis.com/token",
    });
    json!({ "authType": "GOOGLE_SERVICE_ACCOUNT", "creds": { "projectId": "my-project", "serviceAccountJson": key.to_string() } })
}

pub fn start_sqs(more: Value) -> Value {
    with(json!({
        "type": "start_poll",
        "trigger": { "vendor": "sqs", "componentName": "sqs-receive-messages", "config": { "organizationId": "org" } },
        "creds": sqs_creds(), "receiveForMs": 5000, "maxWaitSeconds": 1,
    }), more)
}

pub fn start_pubsub(more: Value) -> Value {
    with(json!({
        "type": "start_poll",
        "trigger": { "vendor": "pubsub", "componentName": "pubsub-pull", "config": { "organizationId": "org", "subscriptionName": "orders" } },
        "creds": google_creds(), "receiveForMs": 5000, "maxWaitSeconds": 2,
    }), more)
}

/// Replaces the fields of `frame` by those of `more`.
pub fn with(mut frame: Value, more: Value) -> Value {
    frame.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    frame
}

pub fn pretty(values: &[Value]) -> String {
    values.iter().map(|value| format!("{value}\n")).collect()
}

/// Asserts equality with a readable difference.
#[track_caller]
pub fn assert_same(what: &str, node: &[Value], rust: &[Value]) {
    if node != rust {
        let _ = std::io::stdout().flush();
        panic!("{what} differs\nNODE\n{}RUST\n{}", pretty(node), pretty(rust));
    }
}

/// Runs the built client of svc, see `kf-proof/tools/triggers-svc-client.mjs`.
pub async fn run_svc_client(input: Value) -> Vec<Value> {
    tokio::task::spawn_blocking(move || {
        let svc = std::env::var("KF_SVC_DIST").unwrap_or_else(|_| format!("{}/dev/kineticflux/svc/dist", std::env::var("HOME").unwrap()));
        let mut client = Command::new("node")
            .arg(lab_script().with_file_name("triggers-svc-client.mjs"))
            .env("KF_SVC_DIST", svc)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        client.stdin.take().unwrap().write_all(input.to_string().as_bytes()).unwrap();
        let output = client.wait_with_output().unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().lines().filter_map(|line| serde_json::from_str::<Value>(line).ok()).filter(|line| line.get("part").is_some()).collect()
    })
    .await
    .unwrap()
}
