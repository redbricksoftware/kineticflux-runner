//! The span of a request that goes out through the network guard. One test, since telemetry is
//! switched on once for a process.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kf_engine::http_guard::{guarded_fetch, guarded_fetch_stream, EffectWitness, HttpGuardOptions};
use kf_engine::redact::SecretTexts;
use kf_engine::telemetry;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData, SpanExporter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &str = "invented-secret-0123456789";

#[derive(Debug, Clone, Default)]
struct Kept(Arc<Mutex<Vec<SpanData>>>);

impl SpanExporter for Kept {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        self.0.lock().unwrap().extend(batch);
        Ok(())
    }
}

impl Kept {
    fn take(&self) -> Vec<SpanData> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

fn attribute(span: &SpanData, name: &str) -> Option<String> {
    span.attributes.iter().find(|attribute| attribute.key.as_str() == name).map(|attribute| attribute.value.as_str().into_owned())
}

/// Answers with a first part, and with the rest when `go_on` comes; closes too early for `/short`.
async fn server(go_on: Arc<tokio::sync::Notify>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let go_on = Arc::clone(&go_on);
            tokio::spawn(async move {
                let mut head = vec![0; 4096];
                let length = stream.read(&mut head).await.unwrap();
                let short = String::from_utf8_lossy(&head[..length]).contains("/short");
                stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\nab").await.unwrap();
                if !short {
                    go_on.notified().await;
                    stream.write_all(b"cd").await.unwrap();
                }
            });
        }
    });
    url
}

#[tokio::test]
async fn a_request_has_one_span_without_secrets_until_its_body_has_ended() {
    let kept = Kept::default();
    let provider = SdkTracerProvider::builder().with_simple_exporter(kept.clone()).build();
    opentelemetry::global::set_tracer_provider(provider);
    telemetry::switch_on(None);

    let go_on = Arc::new(tokio::sync::Notify::new());
    let url = format!("{}/path/{SECRET}?key={SECRET}", server(Arc::clone(&go_on)).await);
    let mut secrets = SecretTexts::default();
    secrets.add_stored(SECRET);
    let secrets = Arc::new(Mutex::new(secrets));
    let opts = HttpGuardOptions { allow_private_ips: true, allow_insecure_http: true, timeout: Duration::from_secs(5), ..Default::default() };
    let headers = HashMap::from([("User-Agent".to_string(), format!("mine {SECRET}"))]);

    // A stream: the span is open until the last byte.
    let run = telemetry::flow_span(&secrets);
    let mut answer = run.around(guarded_fetch_stream(&url, "GET", headers.clone(), None, &opts, &EffectWitness::default())).await.unwrap();
    assert_eq!(&answer.next_chunk(None, None).await.unwrap().unwrap()[..], b"ab");
    assert!(kept.take().is_empty(), "still open");
    go_on.notify_one();
    while answer.next_chunk(None, None).await.unwrap().is_some() {}
    let spans = kept.take();
    assert_eq!(spans.len(), 1);
    assert_eq!(attribute(&spans[0], "user_agent.original").unwrap(), "mine [REDACTED]");
    assert_eq!(attribute(&spans[0], "url.full").unwrap(), url.split("/path").next().unwrap());
    assert!(!format!("{spans:?}").contains(SECRET));

    // The connection ends in the middle of the body; the method is one that nobody knows.
    for streams in [true, false] {
        let url = url.replace("/path", "/short");
        let witness = EffectWitness::default();
        if streams {
            let mut answer = run.around(guarded_fetch_stream(&url, "PURGE", headers.clone(), None, &opts, &witness)).await.unwrap();
            while answer.next_chunk(None, None).await.is_ok_and(|chunk| chunk.is_some()) {}
        } else {
            assert!(run.around(guarded_fetch(&url, "PURGE", headers.clone(), None, &opts, &witness)).await.is_err());
        }
        let spans = kept.take();
        assert_eq!((spans.len(), spans[0].name.as_ref()), (1, "HTTP"), "stream: {streams}");
        assert_eq!(attribute(&spans[0], "http.request.method").unwrap(), "_OTHER");
        assert_eq!(attribute(&spans[0], "error.type").unwrap(), "UND_ERR_SOCKET");
        assert!(!format!("{spans:?}").contains(SECRET));
    }

    // Who drops a run ends its spans.
    let waits = tokio::spawn(run.around(async move { telemetry::step_span("s").around(std::future::pending::<()>()).await }));
    tokio::task::yield_now().await;
    waits.abort();
    assert!(waits.await.unwrap_err().is_cancelled());
    drop(run);
    assert_eq!(kept.take().iter().map(|span| span.name.as_ref()).collect::<Vec<_>>(), ["vertex.execute", "flow.execute"]);
}
