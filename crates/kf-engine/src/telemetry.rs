//! The spans of a run and the trace that outgoing requests carry (OpenTelemetry), with the names
//! of the Node runner.
//!
//! Nothing happens here until the worker calls `switch_on`. Before that each function looks at one
//! atomic value and returns: no allocation, no lock. `tests/telemetry_cost.rs` watches over that.
//!
//! A span holds no payload and no text of an error, and of a URL only its origin. The few texts
//! that a flow can set, like the host, lose the secrets of the run as its logs do.

use std::borrow::Cow;
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Poll, Context as TaskContext};
use std::time::{Duration, Instant};

use opentelemetry::global::{self, BoxedTracer};
use opentelemetry::metrics::Histogram;
use opentelemetry::propagation::{Extractor, TextMapPropagator};
use opentelemetry::trace::{SpanKind, Status, TraceContextExt, Tracer};
use opentelemetry::{Context, KeyValue};
use url::Url;

use crate::http_guard::HttpGuardError;
use crate::redact::{CompiledSecrets, SecretTexts};

pub type Propagator = Box<dyn TextMapPropagator + Send + Sync>;

struct Telemetry {
    engine: BoxedTracer,
    http: BoxedTracer,
    /// `None`: no request carries the trace on, and none that arrives is continued.
    propagator: Option<Propagator>,
    request_seconds: Histogram<f64>,
    wait_seconds: Histogram<f64>,
}

const REPORT_WAIT_AFTER: Duration = Duration::from_secs(3);

static TELEMETRY: OnceLock<Telemetry> = OnceLock::new();

/// From now on there are spans. The global providers of OpenTelemetry must be set before.
pub fn switch_on(propagator: Option<Propagator>) {
    let request_seconds = global::meter("kf-runner-http")
        .f64_histogram("http.client.request.duration")
        .with_description("Measures the duration of outbound HTTP requests.")
        .with_unit("s")
        .with_boundaries(vec![0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0])
        .build();
    let wait_seconds = global::meter("kf-runner")
        .f64_histogram("kf.answer.wait_seconds")
        .with_description("Time that a large answer waited for memory, when it was longer than 3 seconds, by outcome")
        .with_unit("s")
        .build();
    let _ = TELEMETRY.set(Telemetry { engine: global::tracer("kf-runner-engine"), http: global::tracer("kf-runner-http"), propagator, request_seconds, wait_seconds });
}

pub fn is_on() -> bool {
    TELEMETRY.get().is_some()
}

pub(crate) fn answer_waited(time: Duration, outcome: &'static str) {
    if time > REPORT_WAIT_AFTER
        && let Some(to) = TELEMETRY.get()
    {
        to.wait_seconds.record(time.as_secs_f64(), &[KeyValue::new("outcome", outcome)]);
    }
}

/// The secrets of the run that the current span belongs to.
struct SecretsOfRun(Arc<Mutex<SecretTexts>>);

/// What the place that connects knows about the current request.
#[derive(Default)]
struct Connection {
    server: OnceLock<(IpAddr, u16)>,
    /// Why there is none.
    failed: OnceLock<&'static str>,
}

fn without_secrets(context: &Context, text: &str) -> String {
    match context.get::<SecretsOfRun>() {
        Some(secrets) => secrets.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).redact_text(text),
        None => CompiledSecrets::empty().redact_text(text),
    }
}

/// An open span, or nothing while telemetry is off. It ends with this value.
#[derive(Default)]
pub struct Span(Option<Context>);

impl Span {
    fn open(tracer: &BoxedTracer, parent: &Context, name: impl Into<Cow<'static, str>>, kind: SpanKind, attributes: Vec<KeyValue>) -> Self {
        let span = tracer.build_with_context(tracer.span_builder(name).with_kind(kind).with_attributes(attributes), parent);
        Self(Some(parent.with_span(span)))
    }

    pub fn is_open(&self) -> bool {
        self.0.is_some()
    }

    /// What `work` opens and asks for belongs to this span.
    pub fn around<F>(&self, work: F) -> Within<F> {
        Within { work, context: self.0.clone() }
    }

    /// `kind` names the error, as `exception.type` in Node. Its text is in the run, where its secrets are removed.
    pub fn fail(&self, kind: &str) {
        if let Some(context) = &self.0 {
            context.span().add_event("exception", vec![KeyValue::new("exception.type", kind.to_string())]);
            context.span().set_status(Status::error(""));
        }
    }

    fn set(&self, key: &'static str, value: impl Into<opentelemetry::Value>) {
        if let Some(context) = &self.0 {
            context.span().set_attribute(KeyValue::new(key, value));
        }
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        // Tasks that go on in the background may still hold the context, so its end is not enough.
        if let Some(context) = &self.0 {
            context.span().end();
        }
    }
}

/// The current span, for work that goes on in a task of its own.
pub struct Here(Option<Context>);

pub fn here() -> Here {
    Here(TELEMETRY.get().map(|_| Context::current()))
}

impl Here {
    pub fn around<F>(self, work: F) -> Within<F> {
        Within { work, context: self.0 }
    }
}

pin_project_lite::pin_project! {
    /// A future whose spans and requests belong to a span.
    pub struct Within<F> {
        #[pin]
        work: F,
        context: Option<Context>,
    }
}

impl<F: Future> Future for Within<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, task: &mut TaskContext<'_>) -> Poll<F::Output> {
        let this = self.project();
        let _current = this.context.as_ref().map(|context| context.clone().attach());
        this.work.poll(task)
    }
}

/// `flow.execute`: one run. `secrets` are removed from what its spans say.
pub fn flow_span(secrets: &Arc<Mutex<SecretTexts>>) -> Span {
    TELEMETRY.get().map_or_else(Span::default, |telemetry| {
        let parent = Context::current().with_value(SecretsOfRun(Arc::clone(secrets)));
        Span::open(&telemetry.engine, &parent, "flow.execute", SpanKind::Internal, Vec::new())
    })
}

/// `vertex.execute`: one step with all its attempts.
pub fn step_span(vertex_id: &str) -> Span {
    TELEMETRY.get().map_or_else(Span::default, |telemetry| {
        Span::open(&telemetry.engine, &Context::current(), "vertex.execute", SpanKind::Internal, vec![KeyValue::new("vertex.id", vertex_id.to_string())])
    })
}

/// `loop.iteration`: one item of a loop.
pub fn iteration_span(index: usize) -> Span {
    TELEMETRY.get().map_or_else(Span::default, |telemetry| {
        Span::open(&telemetry.engine, &Context::current(), "loop.iteration", SpanKind::Internal, vec![KeyValue::new("loop.index", index as i64)])
    })
}

/// The name of a method, for the span and for its attribute.
fn known_method(method: &str) -> (&'static str, &'static str) {
    const KNOWN: [&str; 10] = ["CONNECT", "OPTIONS", "HEAD", "GET", "POST", "PUT", "PATCH", "DELETE", "TRACE", "QUERY"];
    KNOWN.iter().find(|known| known.eq_ignore_ascii_case(method)).map_or(("HTTP", "_OTHER"), |known| (known, known))
}

/// One HTTP request that we send: its span, and its duration in `http.client.request.duration`.
#[derive(Default)]
pub struct RequestSpan {
    span: Span,
    sent: Option<(Instant, Vec<KeyValue>)>,
}

pub fn request_span(method: &str, url: &Url, headers: &HashMap<String, String>) -> RequestSpan {
    let Some(telemetry) = TELEMETRY.get() else {
        return RequestSpan::default();
    };
    let parent = Context::current();
    let (name, known) = known_method(method);
    let host = without_secrets(&parent, url.host_str().unwrap_or_default());
    let scheme = url.scheme().to_string();
    let port = url.port_or_known_default();
    let labels: Vec<KeyValue> = [KeyValue::new("http.request.method", known), KeyValue::new("server.address", host.clone()), KeyValue::new("url.scheme", scheme.clone())]
        .into_iter()
        .chain(port.map(|port| KeyValue::new("server.port", i64::from(port))))
        .collect();
    let mut attributes = labels.clone();
    attributes.push(KeyValue::new("url.full", match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }));
    if name == known {
        attributes.push(KeyValue::new("http.request.method_original", method.to_string()));
    }
    if let Some((_, user_agent)) = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("user-agent")) {
        attributes.push(KeyValue::new("user_agent.original", without_secrets(&parent, user_agent)));
    }
    let parent = parent.with_value(Connection::default());
    RequestSpan { span: Span::open(&telemetry.http, &parent, name, SpanKind::Client, attributes), sent: Some((Instant::now(), labels)) }
}

impl RequestSpan {
    /// The headers that carry the trace on to the server.
    pub fn headers(&self) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        if let (Some(context), Some(propagator)) = (&self.span.0, TELEMETRY.get().and_then(|telemetry| telemetry.propagator.as_ref())) {
            propagator.inject_context(context, &mut headers);
        }
        headers
    }

    /// Adds them, unless the flow sends a trace of its own.
    pub fn add_headers(&self, headers: &mut HashMap<String, String>) {
        if self.span.is_open() && !headers.keys().any(|name| name.eq_ignore_ascii_case("traceparent")) {
            headers.extend(self.headers());
        }
    }

    pub fn around<F>(&self, work: F) -> Within<F> {
        self.span.around(work)
    }

    fn note(&mut self, key: &'static str, value: impl Into<opentelemetry::Value>) {
        if let Some((_, labels)) = &mut self.sent {
            let value = value.into();
            labels.push(KeyValue::new(key, value.clone()));
            self.span.set(key, value);
        }
    }

    pub fn answered(&mut self, status: u16) {
        if let Some((_, labels)) = &mut self.sent {
            labels.push(KeyValue::new("network.protocol.version", "1.1"));
            self.note("http.response.status_code", i64::from(status));
            if status >= 400 {
                self.note("error.type", status.to_string());
                if let Some(context) = &self.span.0 {
                    context.span().set_status(Status::error(""));
                }
            }
        }
    }

    /// `kind` unless the connection failed, whose reason is more exact.
    pub fn fail(&mut self, kind: &'static str) {
        if self.sent.as_ref().is_some_and(|(_, labels)| labels.iter().any(|label| label.key.as_str() == "error.type")) {
            return;
        }
        if let Some(context) = &self.span.0 {
            let kind = context.get::<Connection>().and_then(|connection| connection.failed.get()).copied().unwrap_or(kind);
            self.note("error.type", kind);
            self.span.fail(kind);
        }
    }

    /// The end of a request of `http_guard`. A cancelled one has not failed.
    pub fn failed(&mut self, error: &HttpGuardError) {
        let kind = match error {
            HttpGuardError::Cancelled | HttpGuardError::TakenOver => return,
            HttpGuardError::Timeout(_) => "TimeoutError",
            HttpGuardError::BodyStalled(_) => "UND_ERR_BODY_TIMEOUT",
            HttpGuardError::PostSendTransport(_) => "UND_ERR_SOCKET",
            HttpGuardError::ResponseTooLarge(_) => "ResponseTooLarge",
            HttpGuardError::MemoryBudget(_) => "MemoryBudget",
            _ => "Error",
        };
        self.fail(kind);
    }
}

impl Drop for RequestSpan {
    fn drop(&mut self) {
        let connection = self.span.0.as_ref().and_then(|context| context.get::<Connection>());
        if let Some((address, port)) = connection.and_then(|connection| connection.server.get()) {
            self.span.set("network.protocol.version", "1.1");
            self.span.set("network.peer.address", address.to_string());
            self.span.set("network.peer.port", i64::from(*port));
        }
        if let (Some((started, labels)), Some(telemetry)) = (self.sent.take(), TELEMETRY.get()) {
            telemetry.request_seconds.record(started.elapsed().as_secs_f64(), &labels);
        }
    }
}

/// The server at the other end of the current request.
pub fn connected_to(address: IpAddr, port: u16) {
    if is_on() {
        Context::map_current(|context| context.get::<Connection>().map(|connection| connection.server.set((address, port))));
    }
}

/// None of the addresses of the current request took the connection.
pub fn not_connected(reason: std::io::ErrorKind) {
    use std::io::ErrorKind;
    if !is_on() {
        return;
    }
    let name = match reason {
        ErrorKind::ConnectionRefused => "ECONNREFUSED",
        ErrorKind::ConnectionReset => "ECONNRESET",
        ErrorKind::HostUnreachable => "EHOSTUNREACH",
        ErrorKind::NetworkUnreachable => "ENETUNREACH",
        ErrorKind::TimedOut => "UND_ERR_CONNECT_TIMEOUT",
        ErrorKind::NotFound => "ENOTFOUND",
        _ => "Error",
    };
    Context::map_current(|context| context.get::<Connection>().map(|connection| connection.failed.set(name)));
}

struct HeadersOfRequest<'a>(&'a hyper::HeaderMap);

impl Extractor for HeadersOfRequest<'_> {
    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(|value| value.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(hyper::header::HeaderName::as_str).collect()
    }
}

/// One HTTP request that one of our servers answers. It continues the trace of the caller.
pub struct ServedSpan(Span);

pub fn served_span(method: &str, headers: &hyper::HeaderMap, own: std::net::SocketAddr, caller: std::net::SocketAddr) -> ServedSpan {
    let Some(telemetry) = TELEMETRY.get() else {
        return ServedSpan(Span::default());
    };
    let parent = telemetry.propagator.as_ref().map_or_else(Context::new, |propagator| propagator.extract_with_context(&Context::new(), &HeadersOfRequest(headers)));
    let (name, known) = known_method(method);
    let attributes = vec![
        KeyValue::new("http.request.method", known),
        KeyValue::new("url.scheme", "http"),
        KeyValue::new("network.protocol.version", "1.1"),
        KeyValue::new("server.address", own.ip().to_string()),
        KeyValue::new("server.port", i64::from(own.port())),
        KeyValue::new("client.address", caller.ip().to_string()),
        KeyValue::new("network.peer.address", caller.ip().to_string()),
        KeyValue::new("network.peer.port", i64::from(caller.port())),
    ];
    ServedSpan(Span::open(&telemetry.http, &parent, name, SpanKind::Server, attributes))
}

impl ServedSpan {
    pub fn around<F>(&self, work: F) -> Within<F> {
        self.0.around(work)
    }

    pub fn answered(self, status: u16) {
        self.0.set("http.response.status_code", i64::from(status));
        if status >= 500 {
            self.0.set("error.type", status.to_string());
            if let Some(context) = &self.0.0 {
                context.span().set_status(Status::error(""));
            }
        }
    }
}
