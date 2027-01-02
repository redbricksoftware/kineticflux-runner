//! `kf-worker triggers`: runs the polls and streams that svc asks for (SQS, Pub/Sub, Kafka), without a database and without Redis.
//!
//! svc keeps the schedule, the cursor and the list of messages that have a run. For each poll or stream it opens one signed WebSocket
//! connection to `/triggers/ws`. Every message waits for the `ack` of svc. A `nack`, or the end of the connection, is a no, so nothing
//! is taken out of its source before svc has it. The frames are in `triggers/protocol.rs`.

mod connection;
mod protocol;

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use futures_util::FutureExt;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{HeaderValue, CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION, UPGRADE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use kf_engine::connectors::groups::{g14::sqs_poll, g15::pubsub_poll, g17::kafka_stream};
use kf_engine::triggers::body::BodyMemory;
use kf_engine::triggers::{NextCursor, PollOptions, TriggerCall, TriggerError};
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

use crate::internal_http::{json_response, load_auth_config, positive_env, AuthConfig, AuthResult, AuthVerifier};
use crate::logging::WorkerLogger;
use crate::probe_adapters::ProbeAdapterRuntime;

pub const TRIGGERS_WS_PATH: &str = "/triggers/ws";
const HEALTH_PATH: &str = "/healthz";
const DEFAULT_PORT: usize = 8091;
const DEFAULT_MAX_CONNECTIONS: usize = 512;
/// Of the connections, so that streams, which stay, leave room for polls.
const DEFAULT_MAX_STREAMS: usize = 256;
const DEFAULT_MAX_POLLS: usize = 10;
const DEFAULT_MAX_UNANSWERED: usize = 64;
const DEFAULT_PING_INTERVAL_MS: usize = 15_000;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(20);
/// The poll has 60 s of svc in all, and needs the rest for its messages.
const PLACE_WAIT: Duration = Duration::from_secs(20);
/// For the last frames, and for svc to close its side.
const CLOSE_WAIT: Duration = Duration::from_secs(2);

pub type PollFunction = Arc<dyn Fn(Arc<TriggerCall>, PollOptions) -> BoxFuture<'static, Result<NextCursor, TriggerError>> + Send + Sync>;
/// What a stream does once it has started. `Ok`: it was stopped.
pub type RunningStream = BoxFuture<'static, Result<(), TriggerError>>;
/// `None`: it was stopped before it had started.
pub type StreamFunction = Arc<dyn Fn(Arc<TriggerCall>) -> BoxFuture<'static, Result<Option<RunningStream>, TriggerError>> + Send + Sync>;

/// By `vendor.component`.
#[derive(Clone)]
pub struct TriggerFunctions {
    pub polls: HashMap<String, PollFunction>,
    pub streams: HashMap<String, StreamFunction>,
}

impl Default for TriggerFunctions {
    fn default() -> Self {
        let sqs: PollFunction = Arc::new(|call, options| async move { sqs_poll::poll(&call, &options).await }.boxed());
        let pubsub: PollFunction = Arc::new(|call, options| async move { pubsub_poll::poll(&call, &options).await }.boxed());
        let kafka: StreamFunction = Arc::new(|call| {
            async move { Ok(kafka_stream::start(call).await?.map(|stream| stream.run().boxed())) }.boxed()
        });
        Self {
            polls: HashMap::from([("sqs.sqs-receive-messages".to_string(), sqs), ("pubsub.pubsub-pull".to_string(), pubsub)]),
            streams: HashMap::from([("kafka.kafka-consume".to_string(), kafka)]),
        }
    }
}

/// What is missing comes from the environment.
#[derive(Default)]
pub struct TriggersServerOptions {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub auth: Option<AuthConfig>,
    pub max_connections: Option<usize>,
    pub max_streams: Option<usize>,
    pub max_polls: Option<usize>,
    pub max_unanswered: Option<usize>,
    pub ping_interval: Option<Duration>,
    pub place_wait: Option<Duration>,
    pub drain_timeout: Option<Duration>,
    pub functions: Option<TriggerFunctions>,
    /// How the requests to the vendors go out. Tests send them to a stand-in.
    pub vendors: ProbeAdapterRuntime,
    pub log: Option<WorkerLogger>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd)]
enum Stage {
    Running,
    /// Every call ends, and what svc still answers counts.
    Stopping,
    /// The time is up.
    Cut,
}

/// What all connections share.
struct Server {
    auth: AuthVerifier,
    functions: TriggerFunctions,
    vendors: ProbeAdapterRuntime,
    memory: Arc<BodyMemory>,
    stage: watch::Receiver<Stage>,
    max_connections: usize,
    connections: Arc<Semaphore>,
    max_streams: usize,
    streams: Arc<Semaphore>,
    max_polls: usize,
    /// Who waits gets a place in the order of arrival.
    polls: Semaphore,
    /// Calls that run. One can outlast its connection, to settle its messages.
    calls: Arc<Semaphore>,
    max_unanswered: usize,
    ping_interval: Duration,
    place_wait: Duration,
    log: WorkerLogger,
}

const MAX_CALLS: u32 = u32::MAX >> 3;

pub struct RunningTriggersServer {
    pub host: String,
    pub addr: SocketAddr,
    server: Arc<Server>,
    stage: watch::Sender<Stage>,
    drain_timeout: Duration,
    accepting: tokio::task::JoinHandle<()>,
}

pub async fn start_triggers_server(options: TriggersServerOptions) -> Result<RunningTriggersServer, String> {
    let auth = match options.auth {
        Some(auth) => auth,
        None => load_auth_config("triggers", "TRIGGERS_INTERNAL_TOKEN", "TRIGGERS_INTERNAL_TOKEN_PREVIOUS", |name| std::env::var(name).ok())?,
    };
    let mut vendors = options.vendors;
    vendors.load_extra_ca()?;
    let host = options.host.or_else(|| std::env::var("TRIGGERS_HOST").ok()).filter(|host| !host.is_empty()).unwrap_or_else(|| "127.0.0.1".to_string());
    let port = match options.port {
        Some(port) => port,
        None => u16::try_from(positive_env("TRIGGERS_PORT", DEFAULT_PORT)).map_err(|_| "TRIGGERS_PORT must be a port from 1 to 65535.".to_string())?,
    };
    // More would be no limit, and a semaphore can't count them.
    let limit = |option: Option<usize>, env, default| option.unwrap_or_else(|| positive_env(env, default)).min(1_000_000);
    let max_connections = limit(options.max_connections, "TRIGGERS_MAX_CONNECTIONS", DEFAULT_MAX_CONNECTIONS);
    let max_streams = limit(options.max_streams, "TRIGGERS_MAX_STREAMS", DEFAULT_MAX_STREAMS);
    let max_polls = limit(options.max_polls, "TRIGGERS_MAX_POLLS", DEFAULT_MAX_POLLS);
    let max_unanswered = limit(options.max_unanswered, "TRIGGERS_MAX_UNANSWERED", DEFAULT_MAX_UNANSWERED);
    let ping_interval = options.ping_interval.unwrap_or_else(|| Duration::from_millis(positive_env("TRIGGERS_PING_INTERVAL_MS", DEFAULT_PING_INTERVAL_MS) as u64));
    let log = options.log.unwrap_or_else(WorkerLogger::stdout);

    let failed = |error: std::io::Error| format!("The triggers server can't listen on {host}:{port}: {error}");
    let listener = TcpListener::bind((host.as_str(), port)).await.map_err(failed)?;
    let addr = listener.local_addr().map_err(failed)?;
    log.info(
        "triggers ws server started",
        json!({
            "host": host,
            "port": addr.port(),
            "maxConnections": max_connections,
            "maxStreams": max_streams,
            "maxPolls": max_polls,
            "maxUnanswered": max_unanswered,
        }),
    );

    let (stage, stage_rx) = watch::channel(Stage::Running);
    let server = Arc::new(Server {
        auth: AuthVerifier::new(auth, "triggers"),
        functions: options.functions.unwrap_or_default(),
        vendors,
        memory: BodyMemory::of_process(),
        stage: stage_rx,
        max_connections,
        connections: Arc::new(Semaphore::new(max_connections)),
        max_streams,
        streams: Arc::new(Semaphore::new(max_streams)),
        max_polls,
        polls: Semaphore::new(max_polls),
        calls: Arc::new(Semaphore::new(MAX_CALLS as usize)),
        max_unanswered,
        ping_interval,
        place_wait: options.place_wait.unwrap_or(PLACE_WAIT),
        log,
    });
    let accepting = tokio::spawn(accept(listener, Arc::clone(&server)));
    Ok(RunningTriggersServer { host, addr, server, stage, drain_timeout: options.drain_timeout.unwrap_or(DRAIN_TIMEOUT), accepting })
}

impl RunningTriggersServer {
    /// Ends every call, and waits for the answers that are still on their way. svc may have made the run of such a message: given up
    /// now, it would come again and use up a delivery. Until then `/healthz` says "stopping".
    pub async fn stop(self) {
        let server = self.server;
        let _ = self.stage.send(Stage::Stopping);
        let _ = tokio::time::timeout(self.drain_timeout, server.calls.acquire_many(MAX_CALLS)).await;
        let all_connections = || server.connections.acquire_many(server.max_connections as u32);
        // A side that does not answer the close must not hold up the end of this process.
        if tokio::time::timeout(CLOSE_WAIT, all_connections()).await.is_err() {
            let _ = self.stage.send(Stage::Cut);
            let _ = tokio::time::timeout(CLOSE_WAIT, all_connections()).await;
        }
        self.accepting.abort();
        server.log.info("triggers ws server stopped", json!({ "host": self.host, "port": self.addr.port() }));
    }
}

async fn accept(listener: TcpListener, server: Arc<Server>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(serve_http(stream, Arc::clone(&server)));
            }
            Err(error) => {
                // Mostly too many open files. Tried again at once, this would take a whole core.
                server.log.warn("triggers server could not accept a connection", json!({ "err": error.to_string() }));
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn serve_http(stream: TcpStream, server: Arc<Server>) {
    let _ = stream.set_nodelay(true);
    let service = service_fn(move |request| {
        let server = Arc::clone(&server);
        async move { Ok::<_, Infallible>(answer(request, &server)) }
    });
    let _ = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

fn answer(request: Request<Incoming>, server: &Arc<Server>) -> Response<Full<Bytes>> {
    if wants_upgrade(request.headers()) {
        return upgrade(request, server).unwrap_or_else(|(status, code, message)| {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let mut response = json_response(status, &json!({ "code": code, "message": message }));
            response.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
            response
        });
    }
    if request.method() == Method::GET && request.uri().path() == HEALTH_PATH {
        let is_running = *server.stage.borrow() == Stage::Running;
        let (status, text) = if is_running { (StatusCode::OK, "ok") } else { (StatusCode::SERVICE_UNAVAILABLE, "stopping") };
        let connections = server.max_connections - server.connections.available_permits();
        return json_response(status, &json!({ "status": text, "mode": "triggers", "connections": connections, "maxConnections": server.max_connections }));
    }
    json_response(StatusCode::NOT_FOUND, &json!({ "code": "NOT_FOUND", "message": "Not found" }))
}

fn has_token(headers: &HeaderMap, name: hyper::header::HeaderName, wanted: &str) -> bool {
    let values = headers.get_all(name);
    values.iter().filter_map(|value| value.to_str().ok()).flat_map(|value| value.split(',')).any(|token| token.trim().eq_ignore_ascii_case(wanted))
}

fn wants_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(UPGRADE) && has_token(headers, CONNECTION, "upgrade")
}

type Refusal = (u16, &'static str, String);

fn upgrade(mut request: Request<Incoming>, server: &Arc<Server>) -> Result<Response<Full<Bytes>>, Refusal> {
    let refuse = |status, code, message: &str| Err((status, code, message.to_string()));
    if *server.stage.borrow() != Stage::Running {
        return refuse(503, "STOPPING", "Triggers server is shutting down");
    }
    let path = request.uri().path();
    if path != TRIGGERS_WS_PATH {
        return refuse(404, "NOT_FOUND", "Not found");
    }
    let Ok(place) = Arc::clone(&server.connections).try_acquire_owned() else {
        return refuse(429, "TOO_MANY_CONNECTIONS", "Maximum concurrent trigger connections reached");
    };
    let headers = request.headers();
    match server.auth.verify(headers, "GET", path, "", chrono::Utc::now().timestamp()) {
        AuthResult::Ok { used_previous: false } => {}
        AuthResult::Ok { used_previous: true } => server.log.warn("triggers ws authenticated with previous token", json!({ "path": path })),
        AuthResult::Err { status, code, message } => {
            server.log.warn("triggers ws auth rejected", json!({ "path": path, "status": status, "code": code }));
            return Err((status, code, message));
        }
    }
    let key = headers.get(SEC_WEBSOCKET_KEY).filter(|key| key.len() == 24);
    let is_websocket = request.method() == Method::GET && has_token(headers, UPGRADE, "websocket") && has_token(headers, SEC_WEBSOCKET_VERSION, "13");
    let (Some(key), true) = (key, is_websocket) else {
        return refuse(400, "BAD_REQUEST", "Not a valid WebSocket request");
    };
    let accept = derive_accept_key(key.as_bytes());

    let upgraded = hyper::upgrade::on(&mut request);
    let server = Arc::clone(server);
    tokio::spawn(async move {
        if let Ok(upgraded) = upgraded.await {
            connection::serve(TokioIo::new(upgraded), server).await;
        }
        drop(place);
    });
    let response = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header(SEC_WEBSOCKET_ACCEPT, accept)
        .body(Full::default());
    Ok(response.expect("a valid answer"))
}
