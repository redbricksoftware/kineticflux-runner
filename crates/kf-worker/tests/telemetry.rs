//! Traces and metrics: the real programs send them to a stand-in collector on 127.0.0.1, and the
//! spans of this worker are compared with those of the built Node runner.
//!
//! The tests with flows need `KF_TEST_PG_ADMIN_URL`, `KF_TEST_PG_WORKER_URL` and `KF_TEST_REDIS_URL`,
//! and all that say "node" the built Node runner in `KF_NODE_RUNNER_DIST`.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::stream;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use kf_worker::logging::WorkerLogger;
use kf_worker::probe::{start_probe_server, ProbeServerOptions};
use kf_worker::probe_adapters::ProbeAdapterRuntime;
use kf_worker::svc_client::sign_internal_request_v2;
use kf_worker::telemetry::TelemetrySettings;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{any_value::Value as Any, KeyValue};
use opentelemetry_proto::tonic::metrics::v1::metric::Data;
use prost::Message;
use redis::AsyncCommands;
use serde_json::{json, Map, Value};
use tokio::net::TcpListener;
use uuid::Uuid;

const TOKEN: &str = "kf-telemetry-test-token-0123456789abcdef";
const SECRET: &str = "TOPSECRETKEY";
const CALLER: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

// ---- the collector ----

#[derive(Clone, Copy, PartialEq)]
enum Answer {
    Good,
    Error500,
    Never,
}

#[derive(Default)]
struct Received {
    traces: Vec<Vec<u8>>,
    metrics: Vec<Vec<u8>>,
    headers: Vec<HeaderMap>,
}

#[derive(Clone)]
struct Collector {
    url: String,
    received: Arc<Mutex<Received>>,
}

#[derive(Debug, Clone)]
struct Span {
    scope: String,
    name: String,
    kind: i32,
    status: i32,
    trace: String,
    id: String,
    parent: String,
    attributes: Map<String, Value>,
    exceptions: Vec<Map<String, Value>>,
}

fn attributes(from: &[KeyValue]) -> Map<String, Value> {
    let value = |kv: &KeyValue| match kv.value.as_ref().and_then(|value| value.value.as_ref()) {
        Some(Any::StringValue(text)) => json!(text),
        Some(Any::IntValue(number)) => json!(number),
        other => json!(format!("{other:?}")),
    };
    let all: Map<String, Value> = from.iter().map(|kv| (kv.key.clone(), value(kv))).collect();
    assert_eq!(all.len(), from.len(), "no attribute is sent twice: {from:?}");
    all
}

impl Collector {
    async fn start(answer: Answer, tls: Option<Arc<rustls::ServerConfig>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let scheme = if tls.is_some() { "https" } else { "http" };
        let collector = Self { url: format!("{scheme}://localhost:{}", listener.local_addr().unwrap().port()), received: Arc::default() };
        let received = Arc::clone(&collector.received);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let received = Arc::clone(&received);
                let service = service_fn(move |request: Request<Incoming>| {
                    let received = Arc::clone(&received);
                    async move {
                        let is_traces = request.uri().path().contains("trace");
                        let headers = request.headers().clone();
                        let body = request.into_body().collect().await?.to_bytes().to_vec();
                        {
                            let mut received = received.lock().unwrap();
                            received.headers.push(headers);
                            if is_traces { received.traces.push(body) } else { received.metrics.push(body) }
                        }
                        if answer == Answer::Never {
                            std::future::pending::<()>().await;
                        }
                        let status = HeaderMap::from_iter([("grpc-status".parse().unwrap(), "0".parse().unwrap())]);
                        let good = vec![Ok::<_, hyper::Error>(Frame::data(Bytes::from_static(&[0; 5]))), Ok(Frame::trailers(status))];
                        let (code, frames) = if answer == Answer::Error500 { (500, Vec::new()) } else { (200, good) };
                        Ok::<_, hyper::Error>(Response::builder().status(code).header("content-type", "application/grpc").body(StreamBody::new(stream::iter(frames))).unwrap())
                    }
                });
                let tls = tls.clone();
                tokio::spawn(async move {
                    let server = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                    match tls {
                        None => drop(server.serve_connection(TokioIo::new(stream), service).await),
                        Some(tls) => {
                            if let Ok(stream) = tokio_rustls::TlsAcceptor::from(tls).accept(stream).await {
                                drop(server.serve_connection(TokioIo::new(stream), service).await);
                            }
                        }
                    }
                });
            }
        });
        collector
    }

    async fn good() -> Self {
        Self::start(Answer::Good, None).await
    }

    fn requests(&self) -> Vec<ExportTraceServiceRequest> {
        self.received.lock().unwrap().traces.iter().map(|body| ExportTraceServiceRequest::decode(&body[5..]).unwrap()).collect()
    }

    fn resource(&self) -> Map<String, Value> {
        attributes(&self.requests()[0].resource_spans[0].resource.as_ref().unwrap().attributes)
    }

    fn spans(&self) -> Vec<Span> {
        let mut spans = Vec::new();
        for scope in self.requests().into_iter().flat_map(|request| request.resource_spans).flat_map(|resource| resource.scope_spans) {
            let name = scope.scope.map(|scope| scope.name).unwrap_or_default();
            spans.extend(scope.spans.into_iter().map(|span| {
                let status = span.status.unwrap_or_default();
                assert_eq!(status.message, "", "a text of an error can hold anything");
                Span {
                    scope: name.clone(),
                    name: span.name,
                    kind: span.kind,
                    status: status.code,
                    trace: hex::encode(span.trace_id),
                    id: hex::encode(span.span_id),
                    parent: hex::encode(span.parent_span_id),
                    attributes: attributes(&span.attributes),
                    exceptions: span.events.iter().map(|event| attributes(&event.attributes)).collect(),
                }
            }));
        }
        spans
    }

    /// The labels of all points of a metric; the last export counts.
    fn labels(&self, metric: &str) -> Vec<Map<String, Value>> {
        let received = self.received.lock().unwrap();
        let Some(last) = received.metrics.last() else { return Vec::new() };
        let metrics = ExportMetricsServiceRequest::decode(&last[5..]).unwrap().resource_metrics;
        let found = metrics.into_iter().flat_map(|resource| resource.scope_metrics).flat_map(|scope| scope.metrics).filter(|found| found.name == metric);
        found
            .flat_map(|metric| match metric.data.unwrap() {
                Data::Sum(sum) => sum.data_points.iter().map(|point| attributes(&point.attributes)).collect::<Vec<_>>(),
                Data::Gauge(gauge) => gauge.data_points.iter().map(|point| attributes(&point.attributes)).collect(),
                Data::Histogram(histogram) => histogram.data_points.iter().map(|point| attributes(&point.attributes)).collect(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn holds(&self, text: &str) -> bool {
        let received = self.received.lock().unwrap();
        received.traces.iter().chain(&received.metrics).any(|body| body.windows(text.len()).any(|part| part == text.as_bytes()))
    }
}

/// The spans as lines, with what belongs to them below, in an order that does not depend on time.
/// What Node has more, and we leave out on purpose, is not in them.
fn trees(spans: &[Span]) -> String {
    fn lines(span: &Span, all: &[Span]) -> Vec<String> {
        let mut shown = span.attributes.clone();
        for name in ["server.port", "network.peer.port"] {
            shown.entry(name).and_modify(|port| *port = json!(port.as_i64().is_some()));
        }
        shown.entry("url.full").and_modify(|url| *url = json!(url.as_str().unwrap().rsplit_once(':').unwrap().0));
        // Node names itself when a step sets nothing, and its callers for a server.
        if span.kind == 2 || ["node", "undici"].contains(&shown.get("user_agent.original").and_then(Value::as_str).unwrap_or_default()) {
            shown.remove("user_agent.original");
        }
        let mut exceptions = span.exceptions.clone();
        // The number that JavaScript gives to a `TimeoutError`.
        for named in exceptions.iter_mut().flat_map(|event| event.values_mut()).chain(shown.get_mut("error.type")) {
            if *named == json!(23) || *named == json!("23") {
                *named = json!("TimeoutError");
            }
        }
        shown.sort_keys();
        let mut below: Vec<_> = all.iter().filter(|other| other.parent == span.id).map(|other| lines(other, all)).collect();
        below.sort();
        let own = format!("{} kind={} status={} {} {}", span.name, span.kind, span.status, Value::Object(shown), json!(exceptions));
        std::iter::once(own).chain(below.into_iter().flatten().map(|line| format!("  {line}"))).collect()
    }
    let wanted: Vec<Span> = spans.iter().filter(|span| !["-net", "-dns", "-pg"].iter().any(|noise| span.scope.ends_with(noise))).cloned().collect();
    let is_root = |span: &&Span| !wanted.iter().any(|other| other.id == span.parent);
    let mut roots: Vec<_> = wanted.iter().filter(is_root).map(|root| lines(root, &wanted).join("\n")).collect();
    roots.sort();
    roots.join("\n")
}

fn same_trees(node: &str, rust: &str) {
    for (at, (node, rust)) in node.lines().zip(rust.lines()).enumerate() {
        assert_eq!(rust, node, "line {at}: Rust on the left, Node on the right");
    }
    assert_eq!(rust.lines().count(), node.lines().count());
}

// ---- the programs ----

struct Program {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
    dir: std::path::PathBuf,
}

fn node(mode: &str) -> Command {
    let dist = std::env::var("KF_NODE_RUNNER_DIST").expect("KF_NODE_RUNNER_DIST");
    // Our stand-ins are on 127.0.0.1, where a step may not go.
    let hook = r#"import{registerHooks}from"node:module";registerHooks({load(u,c,n){const r=n(u,c);return u.endsWith("/network/isBlockedIp.js")?{...r,source:String(r.source).replace("isBlockedIp(addressLiteral) {","isBlockedIp(addressLiteral) { if (addressLiteral.startsWith('127.')) return false;")}:r}})"#;
    let mut command = Command::new("node");
    command.arg("--import").arg(format!("data:text/javascript;base64,{}", base64(hook.as_bytes()))).arg("--import").arg(format!("{dist}/tracing.js")).arg(format!("{dist}/cli.js")).arg(mode);
    command
}

fn base64(bytes: &[u8]) -> String {
    const SIGNS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    bytes
        .chunks(3)
        .flat_map(|three| {
            let bits = three.iter().enumerate().fold(0u32, |bits, (at, byte)| bits | u32::from(*byte) << (16 - 8 * at));
            (0..4).map(move |at| if at > three.len() { '=' } else { SIGNS[(bits >> (18 - 6 * at)) as usize & 63] as char })
        })
        .collect()
}

fn rust(mode: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kf-worker"));
    if mode == "probe" {
        command.arg("probe");
    }
    command
}

impl Program {
    fn start(mut command: Command, env: &[(&str, &str)]) -> Self {
        let dir = std::env::temp_dir().join(format!("kf-telemetry-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = std::env::var("PATH").unwrap();
        command.env_clear().env("PATH", path).env("HOME", &dir).env("NODE_ENV", "development").envs(env.iter().copied()).current_dir(&dir);
        let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let log: Arc<Mutex<Vec<String>>> = Arc::default();
        let outputs: [Box<dyn std::io::Read + Send>; 2] = [Box::new(child.stdout.take().unwrap()), Box::new(child.stderr.take().unwrap())];
        for output in outputs {
            let log = Arc::clone(&log);
            std::thread::spawn(move || BufReader::new(output).lines().map_while(Result::ok).for_each(|line| log.lock().unwrap().push(line)));
        }
        Self { child, log, dir }
    }

    fn said(&self, what: &str) -> Option<String> {
        self.log.lock().unwrap().iter().find(|line| line.contains(what)).cloned()
    }

    async fn until_ready(&mut self, url: &str) {
        for _ in 0..600 {
            if matches!(get(url).await, Some((200, _))) {
                return;
            }
            assert!(self.child.try_wait().unwrap().is_none(), "ended: {:?}", self.log.lock().unwrap());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("not ready: {:?}", self.log.lock().unwrap());
    }

    /// Ends it as Kubernetes does, and says how long that took.
    async fn stop(&mut self) -> Duration {
        let (pid, asked) = (self.child.id().to_string(), Instant::now());
        Command::new("kill").args(["-TERM", &pid]).status().unwrap();
        while self.child.try_wait().unwrap().is_none() {
            assert!(asked.elapsed() < Duration::from_secs(40), "does not end");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        asked.elapsed()
    }

    #[cfg(target_os = "linux")]
    fn memory_kb(&self) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).unwrap();
        let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:")).unwrap();
        line.trim().trim_end_matches("kB").trim().parse().unwrap()
    }

    /// Not with `ps`, which a sandbox does not allow.
    #[cfg(target_os = "macos")]
    fn memory_kb(&self) -> u64 {
        // SAFETY: only numbers, for which 0 is a value, and the system writes no more than the size that it is given.
        let (info, written) = unsafe {
            let mut info: libc::proc_taskinfo = std::mem::zeroed();
            let size = std::mem::size_of_val(&info) as i32;
            let written = libc::proc_pidinfo(self.child.id() as i32, libc::PROC_PIDTASKINFO, 0, (&raw mut info).cast(), size);
            (info, written == size)
        };
        assert!(written);
        info.pti_resident_size / 1024
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn send(mut request: Request<Full<Bytes>>) -> Option<(u16, String)> {
    let stream = tokio::net::TcpStream::connect(request.uri().authority()?.as_str()).await.ok()?;
    *request.uri_mut() = request.uri().path_and_query()?.as_str().parse().ok()?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.ok()?;
    tokio::spawn(connection);
    let answer = sender.send_request(request).await.ok()?;
    let status = answer.status().as_u16();
    Some((status, String::from_utf8_lossy(&answer.into_body().collect().await.ok()?.to_bytes()).into_owned()))
}

async fn get(url: &str) -> Option<(u16, String)> {
    send(Request::get(url).header("host", "127.0.0.1").body(Full::default()).unwrap()).await
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A server that answers the steps, and svc. Tells which `traceparent` came to which path.
async fn partner() -> (String, Arc<Mutex<Vec<(String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let kept = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            let service = service_fn(move |request: Request<Incoming>| {
                let seen = Arc::clone(&seen);
                async move {
                    let path = request.uri().path().to_string();
                    let trace: Vec<_> = request.headers().get_all("traceparent").iter().map(|value| value.to_str().unwrap().to_string()).collect();
                    let times = {
                        let mut seen = seen.lock().unwrap();
                        seen.push((path.clone(), trace.join(", ")));
                        seen.iter().filter(|(other, _)| *other == path).count()
                    };
                    let _ = request.into_body().collect().await;
                    let (status, body) = match path.as_str() {
                        "/slow" => std::future::pending().await,
                        "/flaky" if times % 2 == 1 => (503, "{}"),
                        "/items" => (200, r#"[{"id":1},{"id":2}]"#),
                        "/away" => (302, "{}"),
                        "/api/tags" => (200, r#"{"models":[]}"#),
                        path if path.starts_with("/bad") => (404, "{}"),
                        path if path.ends_with("/terminal") || path.ends_with("/vertex-payloads") => (204, ""),
                        _ => (200, r#"{"allowed":true,"ok":true}"#),
                    };
                    let mut answer = Response::builder().status(status).header("content-type", "application/json");
                    if status == 302 {
                        answer = answer.header("location", format!("/ok?key={SECRET}"));
                    }
                    Ok::<_, hyper::Error>(answer.body(Full::new(Bytes::from(body))).unwrap())
                }
            });
            tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service));
        }
    });
    (url, kept)
}

// ---- the server that tests credentials: needs no database, so most settings are tried on it ----

/// The same server as `kf-worker probe`, which also reaches 127.0.0.1. The setting for that is only for tests.
fn local_probe() -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", "is_the_server_of_the_other_tests", "--ignored", "--nocapture"]);
    command
}

#[tokio::test]
#[ignore = "the other tests start it"]
async fn is_the_server_of_the_other_tests() {
    let log = WorkerLogger::stdout();
    let telemetry = TelemetrySettings::from_env(&log).unwrap().map(|settings| settings.start().unwrap());
    let adapter_runtime = ProbeAdapterRuntime { allow_private_ips: true, allow_insecure_http: true, ..Default::default() };
    let mut server = start_probe_server(ProbeServerOptions { adapter_runtime, log: Some(log), ..Default::default() }).await.unwrap();
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap().recv().await;
    server.stop().await;
    if let Some(telemetry) = telemetry {
        telemetry.stop(Duration::from_secs(5)).await;
    }
}

struct Probe {
    program: Program,
    url: String,
}

impl Probe {
    async fn start(command: Command, collector: &str, env: &[(&str, &str)]) -> Self {
        let port = free_port().to_string();
        let mut all = vec![("PROBE_INTERNAL_TOKEN", TOKEN), ("PROBE_PORT", port.as_str()), ("OTEL_ENABLED", "true"), ("OTEL_EXPORTER_OTLP_ENDPOINT", collector)];
        all.extend(env);
        let mut program = Program::start(command, &all);
        let url = format!("http://127.0.0.1:{port}");
        program.until_ready(&format!("{url}/healthz")).await;
        Self { program, url }
    }

    async fn test(&self, vendor: &str, fields: Value, traceparent: Option<&str>) -> (u16, String) {
        let body = json!({ "vendor": vendor, "fields": fields }).to_string();
        let (time, nonce, path) = (chrono::Utc::now().timestamp().to_string(), Uuid::new_v4().to_string(), "/probe/credential-test");
        let mut request = Request::post(format!("{}{path}", self.url))
            .header("host", "127.0.0.1")
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("x-internal-signature", sign_internal_request_v2(TOKEN, "POST", path, &time, &nonce, &body))
            .header("x-internal-timestamp", time)
            .header("x-internal-nonce", nonce)
            .header("x-internal-sig-version", "2");
        if let Some(traceparent) = traceparent {
            request = request.header("traceparent", traceparent);
        }
        send(request.body(Full::new(Bytes::from(body))).unwrap()).await.expect("an answer")
    }

    /// One request that makes one span.
    async fn one_span(&self) {
        assert_eq!(self.test("no-such-vendor", json!({}), None).await.0, 404);
    }
}

#[tokio::test]
async fn a_credential_test_has_the_same_spans_as_in_node() {
    let mut seen = Vec::new();
    for command in [node("probe"), local_probe()] {
        let (collector, (vendor, requests)) = (Collector::good().await, partner().await);
        let mut probe = Probe::start(command, &collector.url, &[]).await;
        let fields = json!({ "baseUrl": vendor });
        assert_eq!(probe.test("ollama", fields.clone(), Some(CALLER)).await.0, 200);
        probe.test("ollama", fields, None).await;
        probe.test("no-such-vendor", json!({ "apiKey": SECRET }), Some("00-nonsense")).await;
        assert_eq!(get(&format!("{}/nothing?key={SECRET}", probe.url)).await.unwrap().0, 404);
        probe.program.stop().await;

        let mut spans = collector.spans();
        // Only Node has spans for the question whether it lives.
        spans.retain(|span| span.name != "GET" || span.kind != 2 || span.attributes["http.response.status_code"] != json!(200));
        let caller = &CALLER[3..35];
        let called: Vec<_> = spans.iter().filter(|span| span.trace == caller && !span.scope.contains("-net")).collect();
        assert_eq!(called.len(), 2, "the trace of the caller goes on in the server and in its request");
        let sent = &requests.lock().unwrap()[0].1;
        assert!(sent.starts_with(&format!("00-{caller}-")) && called.iter().any(|span| span.kind == 3 && sent.contains(&span.id)), "{sent}");
        assert!(!collector.holds(SECRET) && !collector.holds(TOKEN));
        seen.push(trees(&spans));
    }
    assert!(seen[0].lines().count() >= 6, "{}", seen[0]);
    println!("{}", seen[1]);
    same_trees(&seen[0], &seen[1]);
}

#[tokio::test]
async fn nothing_is_sent_unless_it_is_switched_on() {
    for (env, sent) in [(vec![], true), (vec![("OTEL_ENABLED", "TRUE")], false), (vec![("OTEL_ENABLED", "")], false), (vec![("OTEL_SDK_DISABLED", "true")], false)] {
        let (collector, (vendor, requests)) = (Collector::good().await, partner().await);
        let mut probe = Probe::start(local_probe(), &collector.url, &env).await;
        probe.test("ollama", json!({ "baseUrl": vendor }), Some(CALLER)).await;
        probe.program.stop().await;
        assert_eq!(!collector.spans().is_empty(), sent, "{env:?}");
        assert_eq!(!collector.received.lock().unwrap().metrics.is_empty(), sent, "{env:?}");
        assert_eq!(!requests.lock().unwrap()[0].1.is_empty(), sent, "traceparent with {env:?}");
    }
}

#[tokio::test]
async fn the_settings_of_node_work() {
    let (collector, (vendor, requests)) = (Collector::good().await, partner().await);
    let env = [
        ("OTEL_SERVICE_NAME", "my-runner"),
        ("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment.name=test,service.name=not-me,team=a%20b"),
        ("OTEL_EXPORTER_OTLP_HEADERS", "authorization=Bearer%20invented,x-both=1"),
        ("OTEL_EXPORTER_OTLP_METRICS_HEADERS", "x-metrics=1"),
        ("OTEL_PROPAGATORS", "none"),
        ("OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT", "5"),
        ("OTEL_BSP_SCHEDULE_DELAY", "100"),
    ];
    let mut probe = Probe::start(local_probe(), &collector.url, &env).await;
    probe.test("ollama", json!({ "baseUrl": vendor }), Some(CALLER)).await;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if !collector.spans().is_empty() {
            break;
        }
    }
    assert_eq!(collector.spans().len(), 2, "sent after the delay and not at the end");
    let resource = collector.resource();
    assert_eq!((&resource["service.name"], &resource["deployment.environment.name"], &resource["team"]), (&json!("my-runner"), &json!("test"), &json!("a b")));
    assert!(collector.spans().iter().all(|span| span.trace != CALLER[3..35] && span.attributes["server.address"] == "127.0"));
    assert_eq!(requests.lock().unwrap()[0].1, "");
    probe.program.stop().await;
    {
        let received = collector.received.lock().unwrap();
        assert_eq!(received.headers[0]["authorization"], "Bearer invented");
        assert!(received.headers.iter().any(|headers| headers.contains_key("x-metrics")));
    }
    assert!(!probe.program.log.lock().unwrap().iter().any(|line| line.contains("invented") || line.contains("_ignored")));

    for (sampler, ratio, trace, sent) in [("always_off", "", None, 0), ("traceidratio", "0", Some(CALLER), 0), ("parentbased_traceidratio", "0", Some(CALLER), 1), ("parentbased_traceidratio", "0", None, 0), ("parentbased_always_off", "", None, 0), ("always_on", "", None, 1)] {
        let collector = Collector::good().await;
        let mut probe = Probe::start(rust("probe"), &collector.url, &[("OTEL_TRACES_SAMPLER", sampler), ("OTEL_TRACES_SAMPLER_ARG", ratio)]).await;
        probe.test("no-such-vendor", json!({}), trace).await;
        probe.program.stop().await;
        assert_eq!(collector.spans().len(), sent, "{sampler} {ratio} {trace:?}");
    }

    let collector = Collector::good().await;
    let mut probe = Probe::start(rust("probe"), &collector.url, &[("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip")]).await;
    probe.one_span().await;
    probe.program.stop().await;
    let received = collector.received.lock().unwrap();
    assert!(received.headers[0]["grpc-encoding"] == "gzip" && received.traces[0][0] == 1, "compressed");
}

#[tokio::test]
async fn a_wrong_setting_is_named_and_does_not_count() {
    let wrong = [
        ("OTEL_TRACES_SAMPLER", "sometimes"),
        ("OTEL_BSP_MAX_QUEUE_SIZE", "0"),
        ("OTEL_BSP_MAX_EXPORT_BATCH_SIZE", "-4"),
        ("OTEL_BSP_SCHEDULE_DELAY", "soon"),
        ("OTEL_BSP_EXPORT_TIMEOUT", "1e3"),
        ("OTEL_EXPORTER_OTLP_TIMEOUT", "0"),
        ("OTEL_EXPORTER_OTLP_HEADERS", "invented-key,x-good=1,=,\u{e4}=1"),
        ("OTEL_EXPORTER_OTLP_COMPRESSION", "brotli"),
        ("OTEL_PROPAGATORS", "tracecontext,b3"),
        ("OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT", "many"),
        ("OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT", "-1"),
    ];
    let collector = Collector::good().await;
    let mut probe = Probe::start(rust("probe"), &collector.url, &wrong).await;
    probe.test("no-such-vendor", json!({}), Some(CALLER)).await;
    probe.program.stop().await;
    assert_eq!(collector.spans()[0].trace, CALLER[3..35], "the rest works as by default");
    assert_eq!(collector.received.lock().unwrap().headers[0]["x-good"], "1");
    for (name, _) in wrong {
        let line = probe.program.said(name).unwrap_or_else(|| panic!("nothing about {name}"));
        assert!(line.contains("telemetry_setting_ignored") && !line.contains("invented-key"), "{line}");
    }

    // A queue as long as the number says would take all memory at once.
    let mut probe = Probe::start(rust("probe"), &collector.url, &[("OTEL_BSP_MAX_QUEUE_SIZE", "999999999999")]).await;
    assert!(probe.program.said("OTEL_BSP_MAX_QUEUE_SIZE").is_some());
    probe.program.stop().await;

    for address in ["http://", "ftp://localhost:1", "http://user:invented-password@", "localhost:port"] {
        let mut program = Program::start(rust("probe"), &[("PROBE_INTERNAL_TOKEN", TOKEN), ("PROBE_PORT", "0"), ("OTEL_ENABLED", "true"), ("OTEL_EXPORTER_OTLP_ENDPOINT", address)]);
        let status = tokio::task::spawn_blocking(move || {
            let status = program.child.wait().unwrap();
            std::thread::sleep(Duration::from_millis(100));
            (status.code(), program.said("must be the address of an OpenTelemetry collector"), program.said("invented-password"))
        });
        let (code, sentence, leak) = status.await.unwrap();
        assert!(code == Some(1) && sentence.is_some() && leak.is_none(), "{address}: {code:?} {sentence:?}");
    }
}

#[tokio::test]
async fn a_bad_collector_holds_nothing_up_and_memory_stays_small() {
    // One that takes connections and says nothing at all, not even in HTTP/2.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addresses = [
        ("hangs", Collector::start(Answer::Never, None).await.url),
        ("answers 500", Collector::start(Answer::Error500, None).await.url),
        ("is gone", format!("http://127.0.0.1:{}", free_port())),
        ("is silent", format!("http://{}", silent.local_addr().unwrap())),
    ];
    for (what, address) in addresses {
        let env = [("OTEL_BSP_SCHEDULE_DELAY", "50"), ("OTEL_EXPORTER_OTLP_TIMEOUT", "1000"), ("OTEL_BSP_MAX_QUEUE_SIZE", "512")];
        let mut probe = Probe::start(rust("probe"), &address, &env).await;
        let mut slowest = Duration::ZERO;
        let mut memory = Vec::new();
        for round in 0..3_000 {
            let asked = Instant::now();
            probe.one_span().await;
            slowest = slowest.max(asked.elapsed());
            if round % 1_000 == 999 {
                memory.push(probe.program.memory_kb());
            }
        }
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert!(probe.program.said("telemetry_not_sent").is_some(), "{what}: {:?}", probe.program.log.lock().unwrap().last());
        let warnings = probe.program.log.lock().unwrap().iter().filter(|line| line.contains("telemetry_not_sent")).count();
        probe.one_span().await;
        let end = probe.program.stop().await;
        println!("a collector that {what}: slowest request {slowest:?}, memory {memory:?} kB, {warnings} warning(s), end after {end:?}");
        assert!(slowest < Duration::from_millis(500), "{what}: {slowest:?}");
        assert!(memory[2] < memory[0] + 8_000, "{what}: {memory:?}");
        assert!(warnings <= 2, "{what}: once for the spans and once for the metrics");
        assert!(end < Duration::from_secs(6), "{what}: {end:?}");
    }
}

#[tokio::test]
async fn a_collector_with_tls_is_checked() {
    let (authority, other) = (Authority::new(), Authority::new());
    let dir = std::env::temp_dir().join(format!("kf-telemetry-tls-{}", Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let file = |name: &str, text: &str| {
        std::fs::write(dir.join(name), text).unwrap();
        dir.join(name).to_str().unwrap().to_string()
    };
    let (trusted, untrusted) = (file("ca.pem", &authority.pem), file("other.pem", &other.pem));
    let (own, own_key) = authority.certificate("client");
    let (own, own_key) = (file("own.pem", &own), file("own.key", &own_key));
    let missing = dir.join("none.pem").to_str().unwrap().to_string();

    let cases: [(&str, bool, Vec<(&str, &str)>, bool); 6] = [
        ("its authority", false, vec![("OTEL_EXPORTER_OTLP_CERTIFICATE", &trusted)], true),
        ("extra authorities of Node", false, vec![("NODE_EXTRA_CA_CERTS", &trusted)], true),
        ("another authority", false, vec![("OTEL_EXPORTER_OTLP_CERTIFICATE", &untrusted)], false),
        ("no file", false, vec![("OTEL_EXPORTER_OTLP_CERTIFICATE", &missing)], false),
        ("no certificate of our own", true, vec![("OTEL_EXPORTER_OTLP_CERTIFICATE", &trusted)], false),
        ("a certificate of our own", true, vec![("OTEL_EXPORTER_OTLP_CERTIFICATE", &trusted), ("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", &own), ("OTEL_EXPORTER_OTLP_CLIENT_KEY", &own_key)], true),
    ];
    for (what, asks_for_ours, env, arrives) in cases {
        let collector = Collector::start(Answer::Good, Some(authority.server(asks_for_ours))).await;
        let mut probe = Probe::start(rust("probe"), &collector.url, &env).await;
        probe.one_span().await;
        probe.program.stop().await;
        assert_eq!(collector.spans().len(), usize::from(arrives), "{what}: {:?}", probe.program.log.lock().unwrap());
        assert_eq!(probe.program.said("telemetry_not_sent").is_none(), arrives, "{what}");
        assert_eq!(probe.program.said("The file cannot be read").is_some(), what == "no file");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

fn pem(what: &str, der: &[u8]) -> String {
    format!("-----BEGIN {what}-----\n{}\n-----END {what}-----\n", base64(der))
}

struct Authority {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

impl Authority {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let pem = pem("CERTIFICATE", params.self_signed(&key).unwrap().der());
        Self { issuer: rcgen::Issuer::new(params, key), pem }
    }

    fn certificate(&self, name: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let signed = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap().signed_by(&key, &self.issuer).unwrap();
        (pem("CERTIFICATE", signed.der()), pem("PRIVATE KEY", key.serialized_der()))
    }

    fn server(&self, asks_for_certificate: bool) -> Arc<rustls::ServerConfig> {
        use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
        let (certificate, key) = self.certificate("localhost");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider)).with_safe_default_protocol_versions().unwrap();
        let builder = if asks_for_certificate {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from_pem_slice(self.pem.as_bytes()).unwrap()).unwrap();
            builder.with_client_cert_verifier(rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build().unwrap())
        } else {
            builder.with_no_client_auth()
        };
        let mut config = builder.with_single_cert(vec![CertificateDer::from_pem_slice(certificate.as_bytes()).unwrap()], PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap()).unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(config)
    }
}

// ---- runs ----

fn needed(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("Set {name} to a database or Redis that is only for tests."))
}

struct Runs {
    db: tokio_postgres::Client,
    redis: redis::aio::MultiplexedConnection,
    flow: Uuid,
    org: Uuid,
}

impl Runs {
    async fn new() -> Self {
        let (db, connection) = tokio_postgres::connect(&needed("KF_TEST_PG_ADMIN_URL"), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        db.batch_execute("TRUNCATE flow_runs, flows, organizations, runner_v1.workers, runner_v1.step_sets CASCADE").await.unwrap();
        let org: Uuid = db.query_one(r#"INSERT INTO organizations (name, slug, "runsMaxConcurrent", "isActive") VALUES ('o', gen_random_uuid()::text, 10, true) RETURNING "organizationId""#, &[]).await.unwrap().get(0);
        let flow = db.query_one(r#"INSERT INTO flows ("organizationId", name) VALUES ($1, 'f') RETURNING "flowId""#, &[&org]).await.unwrap().get(0);
        let redis = redis::Client::open(needed("KF_TEST_REDIS_URL")).unwrap().get_multiplexed_async_connection().await.unwrap();
        Self { db, redis, flow, org }
    }

    async fn worker(&self, command: Command, collector: &str, partner: &str, env: &[(&str, &str)]) -> Program {
        let (port, stream) = (free_port().to_string(), format!("kf:telemetry:{}", Uuid::new_v4()));
        let (database, redis) = (needed("KF_TEST_PG_WORKER_URL"), needed("KF_TEST_REDIS_URL"));
        let mut all = vec![
            ("DATABASE_URL", database.as_str()),
            ("REDIS_URL", &redis),
            ("RUN_EVENTS_STREAM_KEY", &stream),
            ("SVC_INTERNAL_URL", partner),
            ("SVC_INTERNAL_TOKEN", TOKEN),
            ("WORKER_HEALTH_PORT", &port),
            ("WORKER_TIERS", "HIGH"),
            ("WORKER_POLL_INTERVAL_MS", "200"),
            ("GRACEFUL_SHUTDOWN_TIMEOUT_MS", "6000"),
            ("TERMINAL_FALLBACK_DIR", "."),
            ("ARTIFACT_FALLBACK_DIR", "."),
            ("KINETICFLUX_ALLOW_PRIVATE_IPS", "1"),
            ("KINETICFLUX_ALLOW_INSECURE_HTTP", "1"),
            ("ALLOW_INSECURE_HTTP", "true"),
            ("OTEL_ENABLED", "true"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", collector),
        ];
        all.extend(env);
        let mut program = Program::start(command, &all);
        program.until_ready(&format!("http://127.0.0.1:{port}/readyz")).await;
        program
    }

    /// `savedOutputs` of the flow are of steps that an earlier attempt has finished.
    async fn enqueue(&mut self, flow: &Value) -> Uuid {
        let mut flow = flow.clone();
        let saved = flow.as_object_mut().unwrap().remove("savedOutputs");
        let steps: Vec<String> = flow["nodes"].as_array().unwrap().iter().map(|node| format!("{}@{}", node["componentId"].as_str().unwrap(), node["componentVersion"])).collect();
        let run = self
            .db
            .query_one(
                r#"INSERT INTO flow_runs ("organizationId","flowId",status,"triggeredBy","priorityTier","flowSnapshot",inputs,"enqueueNonce","stepSetId",attempt,"enqueuedAt","seedOutputs")
                   VALUES ($1,$2,'QUEUED','API','HIGH',$3,$4,gen_random_uuid(),runner_v1.step_set($5::text[]),1,now(),$6) RETURNING "flowRunId""#,
                &[&self.org, &self.flow, &flow, &json!({ "trig": { "body": { "a": 1 } } }), &steps, &saved],
            )
            .await
            .unwrap()
            .get(0);
        let _: i64 = self.redis.publish("kf:run-wake", "HIGH").await.unwrap();
        run
    }

    async fn status(&self, run: Uuid) -> String {
        self.db.query_one(r#"SELECT status::text FROM flow_runs WHERE "flowRunId" = $1"#, &[&run]).await.unwrap().get(0)
    }

    async fn until(&self, run: Uuid, wanted: &[&str]) -> String {
        for _ in 0..600 {
            let status = self.status(run).await;
            if wanted.contains(&status.as_str()) {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("is {} and not {wanted:?}", self.status(run).await);
    }

    async fn cancel(&mut self, run: Uuid) {
        self.db.execute(r#"UPDATE flow_runs SET "cancelRequestedAt" = now() WHERE "flowRunId" = $1"#, &[&run]).await.unwrap();
        let _: () = self.redis.set_ex(format!("kf:run:cancel-requested:{run}"), "1", 60).await.unwrap();
        let _: i64 = self.redis.publish(format!("run:{run}:cancel"), "1").await.unwrap();
    }
}

fn step(id: &str, component: &str, version: u64, mut data: Value) -> Value {
    data["componentId"] = json!(component);
    data["componentVersion"] = json!(version);
    json!({ "id": id, "type": "component", "componentId": component, "componentVersion": version, "data": data })
}

fn flow(steps: Vec<Value>, edges: &[[&str; 4]]) -> Value {
    let trigger = step("trig", "generic.webhook_trigger", 1, json!({ "samplePayload": "{}" }));
    let edges: Vec<_> = edges.iter().map(|[source, out, target, input]| json!({ "source": source, "sourceHandle": out, "target": target, "targetHandle": input })).collect();
    let steps = [vec![trigger], steps].concat();
    json!({ "nodes": steps, "edges": edges })
}

fn flows(to: &str) -> Vec<(&'static str, Value, &'static str)> {
    let http = |id: &str, method: &str, path: &str, more: Value| {
        let mut data = more;
        data["method"] = json!(method);
        data["url"] = json!(format!("{to}{path}"));
        step(id, "kineticflux.http_request", 10, data)
    };
    let text = |id: &str| step(id, "core.template-render", 3, json!({ "template": "hi" }));
    let looped = |path: &str, at_once: u64| {
        let steps = vec![
            http("src", "GET", "/items", json!({})),
            step("each", "core.loop", 3, json!({ "itemsPath": "", "errorMode": "fail-fast", "endVertexId": "end", "concurrency": at_once })),
            http("get", "GET", path, json!({})),
            step("end", "core.loop-end", 2, json!({ "loopId": "each" })),
        ];
        flow(steps, &[["trig", "body", "src", "trigger"], ["src", "body", "each", "items"], ["each", "item", "get", "trigger"], ["get", "body", "end", "bodyResult"]])
    };
    let key = format!("?api_key={SECRET}");
    let mut goes_on = flow(vec![http("done", "GET", "/ok", json!({})), http("open", "GET", "/ok", json!({}))], &[["trig", "body", "done", "trigger"], ["done", "body", "open", "trigger"]]);
    goes_on["savedOutputs"] = json!({ "trig": { "body": { "a": 1 } }, "done": { "body": { "ok": true }, "status": 200 } });
    let refused = step("r", "kineticflux.http_request", 10, json!({ "method": "GET", "url": format!("http://127.0.0.1:9/{key}"), "maxRetries": 0 }));
    vec![
        ("simple", flow(vec![text("t")], &[["trig", "body", "t", "data"]]), "SUCCEEDED"),
        ("http", flow(vec![http("h", "GET", &format!("/ok{key}"), json!({})), http("p", "POST", &format!("/away{key}"), json!({}))], &[["trig", "body", "h", "trigger"], ["h", "body", "p", "trigger"]]), "FAILED"),
        ("repeated", flow(vec![http("f", "GET", &format!("/flaky{key}"), json!({ "retryOnFail": true, "maxTries": 3, "waitBetweenTries": 50 }))], &[["trig", "body", "f", "trigger"]]), "SUCCEEDED"),
        ("failed", flow(vec![http("b", "GET", &format!("/bad{key}"), json!({})), text("after")], &[["trig", "body", "b", "trigger"], ["b", "body", "after", "data"]]), "FAILED"),
        ("loop", looped("/get/{{$loop.item.id}}", 1), "SUCCEEDED"),
        ("loop, two at once", looped("/get/{{$loop.item.id}}", 2), "SUCCEEDED"),
        ("loop that fails", looped("/bad/{{$loop.item.id}}", 1), "FAILED"),
        ("branches", flow(vec![http("b1", "GET", "/ok", json!({})), http("b2", "PUT", "/ok", json!({})), http("b3", "DELETE", "/bad", json!({}))], &[["trig", "body", "b1", "trigger"], ["trig", "body", "b2", "trigger"], ["trig", "body", "b3", "trigger"]]), "FAILED"),
        ("refused", flow(vec![refused], &[["trig", "body", "r", "trigger"]]), "QUEUED"),
        ("goes on after saved steps", goes_on, "SUCCEEDED"),
        ("own header", flow(vec![http("o", "GET", "/own", json!({ "headers": { "traceparent": CALLER, "user-agent": "mine" } }))], &[["trig", "body", "o", "trigger"]]), "SUCCEEDED"),
        ("cancelled", flow(vec![http("s", "GET", "/slow", json!({})), text("after")], &[["trig", "body", "s", "trigger"], ["s", "body", "after", "data"]]), "CANCELLED"),
    ]
}

#[tokio::test]
async fn runs_have_the_same_spans_as_in_node() {
    let mut runs = Runs::new().await;
    let mut seen: HashMap<&str, Vec<String>> = HashMap::new();
    let (to, requests) = partner().await;
    for (name, flow, ends) in flows(&to) {
        for (program, command) in [("node", node("worker")), ("rust", rust("worker"))] {
            requests.lock().unwrap().clear();
            let collector = Collector::good().await;
            let mut worker = runs.worker(command, &collector.url, &to, &[("WORKER_STABLE_ID", "here")]).await;
            let run = runs.enqueue(&flow).await;
            if name == "cancelled" {
                while !requests.lock().unwrap().iter().any(|(path, _)| path == "/slow") {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                runs.cancel(run).await;
            }
            if name == "refused" {
                // No connection came about, so the run waits for its next attempt.
                runs.until(run, &["RUNNING"]).await;
            }
            assert_eq!(runs.until(run, &["SUCCEEDED", "FAILED", "CANCELLED", ends]).await, ends, "{program}: {name}");
            if name == "refused" {
                runs.db.execute("DELETE FROM flow_runs", &[]).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            worker.stop().await;

            let mut spans = collector.spans();
            let run_trace = spans.iter().find(|span| span.name == "flow.execute").unwrap_or_else(|| panic!("{program}: {name}")).trace.clone();
            assert!(!collector.holds(SECRET) && !collector.holds(TOKEN), "{program}: {name}");
            for (path, header) in requests.lock().unwrap().iter().filter(|(path, _)| !path.starts_with("/internal")) {
                let id = header.rsplit('-').nth(1).unwrap_or_default();
                let is_ours = spans.iter().any(|span| span.id == id && span.trace == run_trace && header.contains(&run_trace));
                assert!(is_ours || (path == "/own" && program == "rust" && header == CALLER), "{program}: {name}: {path} got {header}");
            }
            if program == "rust" {
                let status = if ends == "QUEUED" { "RETRIED" } else { ends };
                let org = runs.org.to_string();
                let has = |metric: &str, wanted: &[(&str, &str)]| collector.labels(metric).iter().any(|labels| labels.len() == wanted.len() && wanted.iter().all(|(name, value)| labels[*name] == *value));
                let worker_id = format!("here:{}", worker.child.id());
                assert!(has("kf.run.duration_seconds", &[("status", status), ("org_id", &org)]), "{name}: {:?}", collector.labels("kf.run.duration_seconds"));
                assert!(has("kf.worker.job_processed_total", &[("status", status)]), "{name}");
                assert!(has("kf.run.active", &[("org_id", &org), ("worker_id", &worker_id)]), "{name}");
                assert!(has("kf.worker.places", &[("tiers", "HIGH"), ("worker_id", &worker_id)]), "{name}");
            }
            spans.retain(|span| span.scope.contains("undici") || span.scope.starts_with("kf-"));
            seen.entry(name).or_default().push(trees(&spans));
        }
        let [node, rust] = seen[name].as_slice() else { unreachable!() };
        println!("== {name}\n{rust}");
        same_trees(node, rust);
    }
}

/// Neither svc nor the database keeps a trace, so each attempt of a run begins one, as in Node.
#[tokio::test]
async fn a_run_that_goes_on_in_another_worker_begins_a_new_trace() {
    let mut runs = Runs::new().await;
    let (to, requests) = partner().await;
    let slow = step("s", "kineticflux.http_request", 10, json!({ "method": "GET", "url": format!("{to}/slow") }));
    let run = runs.enqueue(&flow(vec![slow], &[["trig", "body", "s", "trigger"]])).await;
    let mut traces = Vec::new();
    for attempt in 1..=2 {
        let collector = Collector::good().await;
        let mut worker = runs.worker(rust("worker"), &collector.url, &to, &[]).await;
        for _ in 0..200 {
            if requests.lock().unwrap().iter().filter(|(path, _)| path == "/slow").count() == attempt {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let end = worker.stop().await;
        println!("attempt {attempt}: ended after {end:?}, the run is {}", runs.status(run).await);
        assert!(end < Duration::from_secs(8));
        let spans = collector.spans();
        let names: Vec<_> = spans.iter().filter(|span| span.parent.is_empty() && span.name == "flow.execute").map(|span| span.trace.clone()).collect();
        assert_eq!(names.len(), 1, "the spans of a run that was cut off are sent too: {spans:#?}");
        assert!(spans.iter().any(|span| span.name == "GET" && span.trace == names[0]));
        traces.extend(names);
    }
    assert_ne!(traces[0], traces[1]);
}

#[tokio::test]
async fn runs_do_not_wait_for_a_collector_that_hangs() {
    let mut runs = Runs::new().await;
    let (to, _) = partner().await;
    let simple = flows(&to).remove(0).1;
    let mut times = Vec::new();
    for answer in [Answer::Good, Answer::Never] {
        let collector = Collector::start(answer, None).await;
        let mut worker = runs.worker(rust("worker"), &collector.url, &to, &[("OTEL_BSP_SCHEDULE_DELAY", "50")]).await;
        let started = Instant::now();
        let mut ids = Vec::new();
        for _ in 0..40 {
            ids.push(runs.enqueue(&simple).await);
        }
        for id in ids {
            assert_eq!(runs.until(id, &["SUCCEEDED", "FAILED"]).await, "SUCCEEDED");
        }
        times.push(started.elapsed());
        let end = worker.stop().await;
        println!("40 runs in {:?}, ended after {end:?}", times.last().unwrap());
        assert!(end < Duration::from_secs(6), "within GRACEFUL_SHUTDOWN_TIMEOUT_MS");
    }
    assert!(times[1] < times[0] * 2 + Duration::from_secs(1), "{times:?}");
}
