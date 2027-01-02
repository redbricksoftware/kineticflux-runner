//! Job 30: how long the HTTP step waits between its tries, and when it does not try again
//! (`runner/src/components/shared/http/retry.ts`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kf_engine::engine::{execute_run, EngineOptions, RunResult, RunSnapshot, SnapshotNode};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<(String, Instant)>>>;

/// Answers the requests in turn. The last answer stays.
async fn server(answers: &'static [&'static str]) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}/t", listener.local_addr().unwrap());
    let seen = Seen::default();
    let requests = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let line = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").replace(" HTTP/1.1", "");
            let at = {
                let mut requests = requests.lock().unwrap();
                requests.push((line, Instant::now()));
                (requests.len() - 1).min(answers.len() - 1)
            };
            let answer = format!("HTTP/1.1 {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok", answers[at]);
            let _ = socket.write_all(answer.as_bytes()).await;
        }
    });
    (address, seen)
}

async fn run(method: &str, url: &str, more: Value, stop: Option<tokio::sync::watch::Receiver<bool>>) -> RunResult {
    let mut data = json!({ "method": method, "url": url });
    data.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    let snapshot = RunSnapshot {
        run_id: "job30-waits".into(),
        organization_id: None,
        nodes: vec![SnapshotNode { id: "h".into(), component_id: "kineticflux.http_request".into(), component_version: json!(10), data }],
        edges: vec![],
        inputs: HashMap::new(),
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: vec![],
        secret_outputs: HashMap::new(),
    };
    let options = EngineOptions { allow_insecure_http: true, allow_private_ips: true, cancel_rx: stop, ..Default::default() };
    execute_run(&snapshot, &HashMap::new(), &options).await
}

fn waits(seen: &Seen) -> Vec<f64> {
    let seen = seen.lock().unwrap();
    seen.windows(2).map(|pair| (pair[1].1 - pair[0].1).as_secs_f64()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn job30_http_waits_grow_and_follow_retry_after() {
    let growing = async {
        let (url, seen) = server(&["503 Busy", "503 Busy", "200 OK"]).await;
        let result = run("GET", &url, json!({ "maxAttempts": 3 }), None).await;
        assert_eq!(result.status, "SUCCEEDED", "{:?}", result.failures);
        let waits = waits(&seen);
        assert!(waits.len() == 2 && (0.79..1.6).contains(&waits[0]) && (1.59..2.9).contains(&waits[1]), "{waits:?}");
    };
    let asked_for = async {
        let (url, seen) = server(&["429 Slow\r\nRetry-After: 2", "429 Slow\r\nRetry-After: 0", "200 OK"]).await;
        let result = run("POST", &url, json!({ "maxAttempts": 3 }), None).await;
        assert_eq!(result.status, "SUCCEEDED", "{:?}", result.failures);
        let waits = waits(&seen);
        assert!(waits.len() == 2 && (1.99..2.9).contains(&waits[0]) && waits[1] > 1.59, "{waits:?}");
    };
    // More than a minute is for the retry of the run.
    let too_long = async {
        let (url, seen) = server(&["429 Slow\r\nRetry-After: 61"]).await;
        let result = run("GET", &url, json!({ "maxAttempts": 3 }), None).await;
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!((result.failures[0].retryable, result.failures[0].retry_after_ms), (true, Some(61_000)));
    };
    tokio::join!(growing, asked_for, too_long);
}

#[tokio::test(flavor = "multi_thread")]
async fn job30_http_wait_ends_on_a_stop() {
    let (url, seen) = server(&["503 Busy\r\nRetry-After: 50"]).await;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let started = Instant::now();
    let (result, ()) = tokio::join!(run("GET", &url, json!({ "maxAttempts": 3 }), Some(stopped)), async {
        tokio::time::sleep(Duration::from_millis(600)).await;
        stop.send(true).unwrap();
    });
    assert_eq!(result.status, "CANCELLED");
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn job30_http_write_applied_by_a_redirect_is_not_sent_again() {
    for (answer, is_safe_to_rerun) in [("429 Slow", true), ("503 Busy", false)] {
        let answers: &'static [&'static str] = Box::leak(Box::new(["303 See Other\r\nLocation: /after", Box::leak(answer.to_string().into_boxed_str())]));
        let (url, seen) = server(answers).await;
        let result = run("POST", &url, json!({ "maxAttempts": 3, "followRedirects": true, "body": "x", "bodyType": "raw" }), None).await;
        let requests: Vec<String> = seen.lock().unwrap().iter().map(|(line, _)| line.clone()).collect();
        assert_eq!(requests, ["POST /t", "GET /after"], "{answer}");
        assert_eq!(result.failures[0].retryable, is_safe_to_rerun, "{answer}: {:?}", result.failures);
    }
}
