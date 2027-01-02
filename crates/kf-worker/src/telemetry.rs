//! Sends traces and metrics to a collector over OTLP (gRPC), with the settings of the Node runner:
//! off unless `OTEL_ENABLED=true`, then to `OTEL_EXPORTER_OTLP_ENDPOINT`.
//!
//! The spans wait in a queue of fixed length and leave from a thread of their own, so a collector
//! that is slow or gone costs spans and never a run.
//!
//! A wrong setting is reported in the log and counts as not set, except for the address of the
//! collector: without it nothing would arrive, so the worker does not start.

use std::fmt;
use std::future::Future;
use std::ops::RangeInclusive;
use std::time::Duration;

use opentelemetry::{global, KeyValue, StringValue, Value};
use opentelemetry_otlp::tonic_types::transport::{Certificate, ClientTlsConfig, Identity};
use opentelemetry_otlp::{MetricExporter, RetryPolicy, SpanExporter as OtlpSpanExporter, WithExportConfig, WithTonicConfig};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::data::ResourceMetrics;
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider, Temporality};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::resource::{EnvResourceDetector, ResourceDetector, TelemetryResourceDetector};
use opentelemetry_sdk::trace::{BatchConfigBuilder, BatchSpanProcessor, Sampler, SdkTracerProvider, SpanData, SpanExporter, SpanLimits};
use opentelemetry_sdk::Resource;
use percent_encoding::percent_decode_str;
use serde_json::json;
use url::Url;

use crate::logging::{host_name, SampledErrorLogger, WorkerLogger};

/// As in Node, where `OTEL_METRIC_EXPORT_INTERVAL` has no effect either.
const METRICS_EVERY: Duration = Duration::from_secs(60);
/// Each waiting span takes memory, and the queue is allocated at once.
const LONGEST_QUEUE: u64 = 65_536;
/// How long the last spans may hold up the end of the process.
pub const LAST_SPANS_MS: u64 = 5_000;

/// What the environment says, checked. `None` while telemetry is off.
pub struct TelemetrySettings {
    log: WorkerLogger,
    endpoint: String,
}

impl TelemetrySettings {
    pub fn from_env(log: &WorkerLogger) -> Result<Option<Self>, String> {
        let is_true = |name| std::env::var(name).is_ok_and(|value: String| value.trim().eq_ignore_ascii_case("true"));
        if std::env::var("OTEL_ENABLED").as_deref() != Ok("true") || is_true("OTEL_SDK_DISABLED") {
            return Ok(None);
        }
        let endpoint = endpoint(text("OTEL_EXPORTER_OTLP_ENDPOINT"), is_true("OTEL_EXPORTER_OTLP_INSECURE"))?;
        Ok(Some(Self { log: log.clone(), endpoint }))
    }

    /// Needs a tokio runtime, which keeps the connections.
    pub fn start(self) -> Result<Telemetry, String> {
        let wrong = |err: opentelemetry_otlp::ExporterBuildError| format!("OpenTelemetry cannot start. Check the OTEL_EXPORTER_OTLP_ settings: {err}");
        self.check_headers_and_compression();

        // Node gives up after the shorter one of the two.
        let batch_timeout = self.number(&["OTEL_BSP_EXPORT_TIMEOUT"], 30_000, 1..=u64::MAX);
        let mut spans = OtlpSpanExporter::builder()
            .with_tonic()
            .with_endpoint(&self.endpoint)
            .with_timeout(self.timeout("TRACES").min(Duration::from_millis(batch_timeout)))
            .with_retry_policy(RetryPolicy::recommended());
        let mut metrics = MetricExporter::builder()
            .with_tonic()
            .with_endpoint(&self.endpoint)
            .with_timeout(self.timeout("METRICS"))
            .with_retry_policy(RetryPolicy::recommended());
        if self.endpoint.starts_with("https:") {
            spans = spans.with_tls_config(self.tls("TRACES"));
            metrics = metrics.with_tls_config(self.tls("METRICS"));
        }

        let resource = resource();
        let queue = self.number(&["OTEL_BSP_MAX_QUEUE_SIZE"], 2_048, 1..=LONGEST_QUEUE);
        let batches = BatchConfigBuilder::default()
            .with_max_queue_size(queue as usize)
            .with_max_export_batch_size(self.number(&["OTEL_BSP_MAX_EXPORT_BATCH_SIZE"], 512, 1..=u64::MAX).min(queue) as usize)
            .with_scheduled_delay(Duration::from_millis(self.number(&["OTEL_BSP_SCHEDULE_DELAY"], 5_000, 1..=u64::MAX)))
            .build();
        let longest_text = self.number(&["OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT", "OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT"], u64::MAX, 0..=u64::MAX);
        let limit = |names: &[&str]| self.number(names, 128, 0..=u32::MAX.into()) as u32;
        let traces = SdkTracerProvider::builder()
            .with_resource(resource.clone())
            .with_sampler(self.sampler())
            .with_span_limits(SpanLimits {
                max_attributes_per_span: limit(&["OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT", "OTEL_ATTRIBUTE_COUNT_LIMIT"]),
                max_events_per_span: limit(&["OTEL_SPAN_EVENT_COUNT_LIMIT"]),
                ..Default::default()
            })
            .with_span_processor(
                BatchSpanProcessor::builder(ShortTexts { exporter: self.reported("traces", spans.build().map_err(wrong)?), longest: usize::try_from(longest_text).unwrap_or(usize::MAX) })
                    .with_batch_config(batches)
                    .build(),
            )
            .build();
        let metrics = SdkMeterProvider::builder()
            .with_resource(resource)
            .with_reader(PeriodicReader::builder(self.reported("metrics", metrics.build().map_err(wrong)?)).with_interval(METRICS_EVERY).build())
            .build();

        global::set_tracer_provider(traces.clone());
        global::set_meter_provider(metrics.clone());
        kf_engine::telemetry::switch_on(self.carries_traces_on().then(|| Box::new(TraceContextPropagator::new()) as _));
        self.log.info("telemetry_started", json!({ "endpoint": self.endpoint }));
        Ok(Telemetry { log: self.log, traces, metrics })
    }

    fn ignored(&self, name: &str, why: &str) {
        self.log.warn("telemetry_setting_ignored", json!({ "setting": name, "err": why }));
    }

    /// The first of `names` that has a usable number.
    fn number(&self, names: &[&str], default: u64, allowed: RangeInclusive<u64>) -> u64 {
        for name in names {
            match text(name).map(|value| value.parse::<u64>()) {
                None => {}
                Some(Ok(number)) if allowed.contains(&number) => return number,
                Some(_) if *allowed.end() == u64::MAX => self.ignored(name, &format!("It must be a whole number from {}.", allowed.start())),
                Some(_) => self.ignored(name, &format!("It must be a whole number from {} to {}.", allowed.start(), allowed.end())),
            }
        }
        default
    }

    fn timeout(&self, signal: &str) -> Duration {
        Duration::from_millis(self.number(&[&format!("OTEL_EXPORTER_OTLP_{signal}_TIMEOUT"), "OTEL_EXPORTER_OTLP_TIMEOUT"], 10_000, 1..=u64::MAX))
    }

    fn sampler(&self) -> Sampler {
        let by_parent = |root| Sampler::ParentBased(Box::new(root));
        let ratio = || {
            Sampler::TraceIdRatioBased(match text("OTEL_TRACES_SAMPLER_ARG").map(|value| value.parse::<f64>()) {
                Some(Ok(ratio)) if (0.0..=1.0).contains(&ratio) => ratio,
                given => {
                    if given.is_some() {
                        self.ignored("OTEL_TRACES_SAMPLER_ARG", "It must be a number from 0 to 1. All traces are sent.");
                    }
                    1.0
                }
            })
        };
        match text("OTEL_TRACES_SAMPLER").as_deref() {
            None | Some("parentbased_always_on") => by_parent(Sampler::AlwaysOn),
            Some("parentbased_always_off") => by_parent(Sampler::AlwaysOff),
            Some("parentbased_traceidratio") => by_parent(ratio()),
            Some("always_on") => Sampler::AlwaysOn,
            Some("always_off") => Sampler::AlwaysOff,
            Some("traceidratio") => ratio(),
            Some(_) => {
                self.ignored("OTEL_TRACES_SAMPLER", "It must be always_on, always_off, traceidratio, parentbased_always_on, parentbased_always_off or parentbased_traceidratio.");
                by_parent(Sampler::AlwaysOn)
            }
        }
    }

    /// Whether our requests carry a `traceparent`, and one that arrives counts.
    fn carries_traces_on(&self) -> bool {
        let Some(names) = text("OTEL_PROPAGATORS") else { return true };
        let mut names = names.split(',').map(str::trim).peekable();
        if names.clone().any(|name| !["tracecontext", "none", ""].contains(&name)) {
            self.ignored("OTEL_PROPAGATORS", "This worker only knows tracecontext and none.");
        }
        names.any(|name| name == "tracecontext")
    }

    /// The exporter reads these itself, and says nothing about a mistake.
    fn check_headers_and_compression(&self) {
        for signal in ["", "TRACES_", "METRICS_"] {
            let name = format!("OTEL_EXPORTER_OTLP_{signal}HEADERS");
            if text(&name).is_some_and(|headers| headers.split_terminator(',').any(|header| !header.trim().is_empty() && !header.contains('='))) {
                self.ignored(&name, "Each header must be written as name=value, with commas in between. The others are sent.");
            }
            let name = format!("OTEL_EXPORTER_OTLP_{signal}COMPRESSION");
            if text(&name).is_some_and(|kind| !kind.eq_ignore_ascii_case("gzip") && !kind.eq_ignore_ascii_case("none")) {
                self.ignored(&name, "It must be gzip or none.");
            }
        }
    }

    /// The content of the file that a setting names, for one signal or for both.
    fn file(&self, signal: &str, what: &str) -> Option<Vec<u8>> {
        [format!("OTEL_EXPORTER_OTLP_{signal}_{what}"), format!("OTEL_EXPORTER_OTLP_{what}")].iter().find_map(|name| {
            let path = text(name)?;
            std::fs::read(path).map_err(|err| self.ignored(name, &format!("The file cannot be read: {err}."))).ok()
        })
    }

    /// A given certificate takes the place of the public ones, as in Node.
    fn tls(&self, signal: &str) -> ClientTlsConfig {
        let mut tls = match self.file(signal, "CERTIFICATE") {
            Some(pem) => ClientTlsConfig::new().ca_certificate(Certificate::from_pem(pem)),
            None => {
                let extra = text("NODE_EXTRA_CA_CERTS").and_then(|path| std::fs::read(path).ok());
                ClientTlsConfig::new().with_webpki_roots().ca_certificates(extra.map(Certificate::from_pem))
            }
        };
        match (self.file(signal, "CLIENT_CERTIFICATE"), self.file(signal, "CLIENT_KEY")) {
            (Some(certificate), Some(key)) => tls = tls.identity(Identity::from_pem(certificate, key)),
            (None, None) => {}
            _ => self.ignored("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", "It and OTEL_EXPORTER_OTLP_CLIENT_KEY must be set together."),
        }
        tls
    }

    fn reported<E>(&self, what: &'static str, exporter: E) -> Reported<E> {
        Reported { exporter, what, log: self.log.clone(), failures: SampledErrorLogger::new(Duration::from_secs(300)) }
    }
}

/// A setting that is set and not blank.
fn text(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|value| value.trim().to_string()).filter(|value| !value.is_empty())
}

/// Only scheme, host and port: gRPC knows no path, and a name and password in it would get into the log.
fn endpoint(given: Option<String>, insecure: bool) -> Result<String, String> {
    let given = given.unwrap_or_else(|| "http://localhost:4317".to_string());
    let full = match given.contains("://") {
        true => given,
        false => format!("{}://{given}", if insecure { "http" } else { "https" }),
    };
    Url::parse(&full)
        .ok()
        .filter(|url| ["http", "https"].contains(&url.scheme()) && url.has_host())
        .map(|url| url.origin().ascii_serialization())
        .ok_or_else(|| "OTEL_EXPORTER_OTLP_ENDPOINT must be the address of an OpenTelemetry collector, like http://localhost:4317.".to_string())
}

/// Who sends. Node also adds the command line, the user and paths of the process, which are nobody's business.
fn resource() -> Resource {
    let wanted = text("OTEL_NODE_RESOURCE_DETECTORS").unwrap_or_else(|| "all".to_string());
    let wants = |name: &str| wanted.split(',').any(|given| [name, "all"].contains(&given.trim()));
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let found = [
        ("host", KeyValue::new("host.name", host_name())),
        ("host", KeyValue::new("host.arch", arch)),
        ("os", KeyValue::new("os.type", os)),
        ("process", KeyValue::new("process.pid", i64::from(std::process::id()))),
        ("serviceinstance", KeyValue::new("service.instance.id", uuid::Uuid::new_v4().to_string())),
    ];
    let mut resource = Resource::builder_empty()
        .with_detector(Box::new(TelemetryResourceDetector))
        .with_attribute(KeyValue::new("service.name", "kf-runner"))
        .with_attributes(found.into_iter().filter(|(detector, _)| wants(detector)).map(|(_, attribute)| attribute));
    if wants("env") {
        // The SDK leaves `%20` as it is.
        let given = EnvResourceDetector::new().detect();
        resource = resource.with_attributes(given.iter().map(|(name, value)| {
            KeyValue::new(name.clone(), percent_decode_str(&value.as_str()).decode_utf8_lossy().into_owned())
        }));
        if let Some(name) = text("OTEL_SERVICE_NAME") {
            resource = resource.with_attribute(KeyValue::new("service.name", name));
        }
    }
    resource.build()
}

pub struct Telemetry {
    log: WorkerLogger,
    traces: SdkTracerProvider,
    metrics: SdkMeterProvider,
}

impl Telemetry {
    /// Sends what is left, and waits for it no longer than `limit`.
    pub async fn stop(self, limit: Duration) {
        let Self { log, traces, metrics } = self;
        let sent = tokio::join!(
            tokio::task::spawn_blocking(move || traces.shutdown_with_timeout(limit)),
            tokio::task::spawn_blocking(move || metrics.shutdown_with_timeout(limit)),
        );
        if !matches!(sent, (Ok(Ok(())), Ok(Ok(())))) {
            log.warn("telemetry_not_all_sent", json!({ "limitMs": limit.as_millis() as u64 }));
        }
    }
}

/// Says in the log that the collector does not take what we send, and not each time.
struct Reported<E> {
    exporter: E,
    what: &'static str,
    log: WorkerLogger,
    failures: SampledErrorLogger,
}

impl<E> Reported<E> {
    fn checked(&self, result: OTelSdkResult) -> OTelSdkResult {
        if let Err(err) = &result {
            self.failures.log_warn(&self.log, self.what, "telemetry_not_sent", json!({ "what": self.what, "err": err.to_string() }));
        }
        result
    }
}

impl<E> fmt::Debug for Reported<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.what)
    }
}

impl SpanExporter for Reported<OtlpSpanExporter> {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        self.checked(self.exporter.export(batch).await)
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.exporter.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.exporter.set_resource(resource);
    }
}

impl PushMetricExporter for Reported<MetricExporter> {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        self.checked(self.exporter.export(metrics).await)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.exporter.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.exporter.shutdown_with_timeout(timeout)
    }

    fn temporality(&self) -> Temporality {
        self.exporter.temporality()
    }
}

/// `OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT`, which the SDK does not know.
#[derive(Debug)]
struct ShortTexts<E> {
    exporter: E,
    longest: usize,
}

impl<E: SpanExporter> SpanExporter for ShortTexts<E> {
    fn export(&self, mut batch: Vec<SpanData>) -> impl Future<Output = OTelSdkResult> + Send {
        if self.longest < usize::MAX {
            for attribute in batch.iter_mut().flat_map(|span| &mut span.attributes) {
                if let Value::String(text) = &attribute.value {
                    if let Some((end, _)) = text.as_str().char_indices().nth(self.longest) {
                        attribute.value = Value::String(StringValue::from(text.as_str()[..end].to_string()));
                    }
                }
            }
        }
        self.exporter.export(batch)
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.exporter.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.exporter.set_resource(resource);
    }
}
