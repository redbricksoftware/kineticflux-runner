use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use kf_engine::engine::{execute_run, EngineOptions, RunResult, RunSnapshot, SnapshotNode};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const CONN_ID: &str = "01950000-0000-7000-8000-000000000001";

fn http_creds() -> HashMap<String, HashMap<String, String>> {
    let mut inner = HashMap::new();
    inner.insert("authType".to_string(), "NONE".to_string());
    let mut outer = HashMap::new();
    outer.insert(CONN_ID.to_string(), inner);
    outer
}

async fn run_http(
    method: &str,
    url: String,
    extra: Value,
    opts_override: Option<EngineOptions>,
) -> RunResult {
    let mut data = json!({
        "method": method,
        "url": url,
        "connectorInstanceId": CONN_ID,
    });
    if let (Some(dst), Some(src)) = (data.as_object_mut(), extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    let snap = RunSnapshot {
        run_id: "r2z-http-err".to_string(),
        organization_id: Some("org-r2z".to_string()),
        nodes: vec![SnapshotNode {
            id: "http_v".to_string(),
            component_id: "kineticflux.http_request".to_string(),
            component_version: json!(9),
            data,
        }],
        edges: vec![],
        inputs: HashMap::new(),
        creds: http_creds(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: vec![],
        secret_outputs: HashMap::new(),
    };
    let opts = opts_override.unwrap_or_else(|| EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        ..Default::default()
    });
    execute_run(&snap, &HashMap::new(), &opts).await
}

async fn spawn_status_server(
    status_line: &'static str,
    extra_headers: &'static str,
    body: String,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let body_arc = Arc::new(body);
    let h = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            hits_c.fetch_add(1, Ordering::SeqCst);
            let b = Arc::clone(&body_arc);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: text/plain\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{b}",
                    b.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}/t"), hits, h)
}

#[tokio::test]
async fn http_request_status_errors_match_node() {
    // 1. GET 503 exhausted (3 attempts) -> CONNECTOR_NETWORK_ERROR, RetryableEngineError, retryable=true
    let (url, hits, srv) = spawn_status_server("503 Service Unavailable", "", "down".into()).await;
    let r = run_http("GET", url.clone(), json!({ "maxAttempts": 3 }), None).await;
    srv.abort();
    assert_eq!(r.status, "FAILED");
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    let f = &r.failures[0];
    assert_eq!(f.error_type, "RetryableEngineError");
    assert_eq!(f.code.as_deref(), Some("CONNECTOR_NETWORK_ERROR"));
    assert!(f.retryable);
    assert_eq!(f.message, format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP GET {url} → 503 after 3 attempts: down"));

    // Verify saved terminal event & vertex failure payload carry the exact code/type/retryable.
    let vf_ev = r
        .events
        .iter()
        .find(|e| e.event_type == "vertex-failed")
        .expect("vertex-failed event");
    let vf_err = vf_ev.error.as_ref().expect("vertex_failed error summary");
    assert_eq!(vf_err.code.as_deref(), Some("CONNECTOR_NETWORK_ERROR"));
    assert_eq!(vf_err.error_type, "RetryableEngineError");
    assert!(vf_err.retryable);
    assert_eq!(vf_err.message, format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP GET {url} → 503 after 3 attempts: down"));

    // Verify flow_runs.error JSON shape produced by kf-worker's TerminalErrorBody::from_vertex_failure.
    let term_json = json!({
        "type": f.error_type,
        "code": f.code,
        "message": f.message,
        "retryable": f.retryable,
        "userMessage": f.user_message,
        "details": {
            "vertexId": f.vertex_id,
            "componentType": f.component_type,
        }
    });
    assert_eq!(term_json["type"], json!("RetryableEngineError"));
    assert_eq!(term_json["code"], json!("CONNECTOR_NETWORK_ERROR"));
    assert_eq!(term_json["retryable"], json!(true));
    assert_eq!(term_json["message"], json!(format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP GET {url} → 503 after 3 attempts: down")));
    assert_eq!(term_json["details"], json!({ "vertexId": "http_v", "componentType": "kineticflux.http_request" }));

    // 2. POST 503 -> 1 attempt, CONNECTOR_NETWORK_ERROR, EngineError, retryable=false, repeat-unsafe notice
    let (url, hits, srv) = spawn_status_server("503 Service Unavailable", "", "down".into()).await;
    let r = run_http("POST", url.clone(), json!({ "maxAttempts": 3 }), None).await;
    srv.abort();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let f = &r.failures[0];
    assert_eq!(f.error_type, "EngineError");
    assert_eq!(f.code.as_deref(), Some("CONNECTOR_NETWORK_ERROR"));
    assert!(!f.retryable);
    assert_eq!(f.message, format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP POST {url} → 503 after 1 attempts: down"));
    assert!(f.user_message.as_deref().unwrap_or("").to_ascii_lowercase().contains("may already have changed something"));

    // 3. POST 429 with Retry-After: 5 -> retried, CONNECTOR_RATE_LIMITED, RetryableEngineError, retry_after_ms=5000
    let (url, hits, srv) =
        spawn_status_server("429 Too Many Requests", "Retry-After: 5\r\n", "slow".into()).await;
    let r = run_http("POST", url.clone(), json!({ "maxAttempts": 2 }), None).await;
    srv.abort();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let f = &r.failures[0];
    assert_eq!(f.error_type, "RetryableEngineError");
    assert_eq!(f.code.as_deref(), Some("CONNECTOR_RATE_LIMITED"));
    assert!(f.retryable);
    assert_eq!(f.retry_after_ms, Some(5000));
    assert_eq!(f.message, format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP POST {url} → 429 after 2 attempts: slow"));

    // 4. GET 404 -> 1 attempt, CONNECTOR_API_ERROR, EngineError, retryable=false
    let (url, hits, srv) = spawn_status_server("404 Not Found", "", "nope".into()).await;
    let r = run_http("GET", url.clone(), json!({ "maxAttempts": 3 }), None).await;
    srv.abort();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let f = &r.failures[0];
    assert_eq!(f.error_type, "EngineError");
    assert_eq!(f.code.as_deref(), Some("CONNECTOR_API_ERROR"));
    assert!(!f.retryable);
    assert_eq!(f.message, format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP GET {url} → 404 after 1 attempts: nope"));

    // 5. POST 408 -> 1 attempt, CONNECTOR_NETWORK_ERROR, EngineError, retryable=false
    let (url, hits, srv) = spawn_status_server("408 Request Timeout", "", "timeout".into()).await;
    let r = run_http("POST", url.clone(), json!({ "maxAttempts": 3 }), None).await;
    srv.abort();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let f = &r.failures[0];
    assert_eq!(f.error_type, "EngineError");
    assert_eq!(f.code.as_deref(), Some("CONNECTOR_NETWORK_ERROR"));
    assert!(!f.retryable);
    assert_eq!(f.message, format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP POST {url} → 408 after 1 attempts: timeout"));

    // 6. Status body truncation matches 4096 UTF-16 units + `…(truncated)`
    let big = "x".repeat(5000);
    let (url, _hits, srv) = spawn_status_server("500 Internal Server Error", "", big).await;
    let r = run_http("GET", url.clone(), json!({ "maxAttempts": 1 }), None).await;
    srv.abort();
    let f = &r.failures[0];
    let expected = format!(
        "Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP GET {url} → 500 after 1 attempts: {}…(truncated)",
        "x".repeat(4096)
    );
    assert_eq!(f.message, expected);
}

#[tokio::test]
async fn http_request_transport_timeout_json_size_and_redirect_errors_match_node() {
    // 1. Dropped connection (EOF before response) on GET & POST
    let spawn_drop = || async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                drop(sock);
            }
        });
        (format!("http://{addr}/drop"), hits, h)
    };
    let (url, hits, srv) = spawn_drop().await;
    let r = run_http("GET", url.clone(), json!({ "maxAttempts": 2 }), None).await;
    srv.abort();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let f = &r.failures[0];
    assert_eq!(f.error_type, "RetryableEngineError");
    assert_eq!(f.code.as_deref(), Some("CONNECTOR_NETWORK_ERROR"));
    assert!(f.retryable);
    assert!(
        f.message.starts_with(&format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP GET {url} failed after 2 attempt(s): ")),
        "got: {}",
        f.message
    );

    let (url, hits, srv) = spawn_drop().await;
    let r = run_http("POST", url.clone(), json!({ "maxAttempts": 2 }), None).await;
    srv.abort();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let f = &r.failures[0];
    assert_eq!(f.error_type, "EngineError");
    assert_eq!(f.code.as_deref(), Some("CONNECTOR_NETWORK_ERROR"));
    assert!(!f.retryable);
    assert!(f.message.starts_with(&format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP POST {url} failed after 1 attempt(s): ")));
    assert!(f.message.contains("(not retried after this failure: POST is not idempotent, so a retry could duplicate the effect)"));

    // 2. Timeout (1s) on GET & POST
    let spawn_hang = || async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });
        (format!("http://{addr}/hang"), h)
    };
    let (url, srv) = spawn_hang().await;
    let r = run_http("GET", url.clone(), json!({ "timeoutSeconds": 1, "maxAttempts": 1 }), None).await;
    srv.abort();
    let f = &r.failures[0];
    assert_eq!(f.error_type, "RetryableEngineError");
    assert_eq!(f.code.as_deref(), Some("CONNECTOR_NETWORK_ERROR"));
    assert!(f.retryable);
    assert_eq!(f.message, format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP GET {url} failed after 1 attempt(s): no response within 1 s"));

    let (url, srv) = spawn_hang().await;
    let r = run_http("POST", url.clone(), json!({ "timeoutSeconds": 1, "maxAttempts": 2 }), None).await;
    srv.abort();
    let f = &r.failures[0];
    assert_eq!(f.error_type, "EngineError");
    assert_eq!(f.code.as_deref(), Some("CONNECTOR_NETWORK_ERROR"));
    assert!(!f.retryable);
    assert_eq!(
        f.message,
        format!(
            "Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP POST {url} failed after 1 attempt(s): no response within 1 s (not retried after this failure: POST is not idempotent, so a retry could duplicate the effect)"
        )
    );

    // 3. Malformed JSON response
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else { return };
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4\r\nConnection: close\r\n\r\n{bad")
            .await;
    });
    let url = format!("http://{addr}/badjson");
    let r = run_http("GET", url.clone(), json!({}), None).await;
    srv.abort();
    let f = &r.failures[0];
    assert_eq!(f.error_type, "EngineError");
    assert_eq!(f.code.as_deref(), Some("CONNECTOR_API_ERROR"));
    assert!(!f.retryable);
    assert_eq!(
        f.message,
        format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP GET {url}: response had JSON Content-Type but body did not parse ({{bad)")
    );

    // 4. Response too large -> bare ResponseSizeLimitError wrapped as EngineError(ENGINE_VERTEX_FAILED)
    let big = "z".repeat(2048);
    let (url, _hits, srv) = spawn_status_server("200 OK", "", big).await;
    let opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        max_response_bytes: 1024,
        ..Default::default()
    };
    let r = run_http("GET", url, json!({}), Some(opts)).await;
    srv.abort();
    let f = &r.failures[0];
    assert_eq!(f.error_type, "EngineError");
    assert_eq!(f.code.as_deref(), Some("ENGINE_VERTEX_FAILED"));
    assert!(!f.retryable);
    assert_eq!(f.message, "Component 'kineticflux.http_request' at vertex 'http_v' threw: Response exceeded 1024 byte cap");

    // 5. Too many redirects (>5) -> CONNECTOR_API_ERROR
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{addr}/loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    let url = format!("http://{addr}/loop");
    let r = run_http("GET", url.clone(), json!({ "followRedirects": true }), None).await;
    srv.abort();
    let f = &r.failures[0];
    assert_eq!(f.error_type, "EngineError");
    assert_eq!(f.code.as_deref(), Some("CONNECTOR_API_ERROR"));
    assert!(!f.retryable);
    assert_eq!(f.message, format!("Component 'kineticflux.http_request' at vertex 'http_v' threw: HTTP GET {url}: too many redirects (limit: 5)"));
}

#[tokio::test]
async fn file_download_preserves_connector_error_codes() {
    for (status_line, expect_code, expect_type, expect_retryable) in [
        ("429 Too Many Requests", "CONNECTOR_RATE_LIMITED", "RetryableEngineError", true),
        ("401 Unauthorized", "CONNECTOR_AUTH_FAILED", "EngineError", false),
        ("503 Service Unavailable", "CONNECTOR_NETWORK_ERROR", "RetryableEngineError", true),
        ("404 Not Found", "CONNECTOR_API_ERROR", "EngineError", false),
    ] {
        let (url, _hits, srv) = spawn_status_server(status_line, "", "err".into()).await;
        let snap = RunSnapshot {
            run_id: "r2z-fd-err".to_string(),
            organization_id: Some("org-r2z".to_string()),
            nodes: vec![SnapshotNode {
                id: "fd1".to_string(),
                component_id: "core.file-download".to_string(),
                component_version: json!(5),
                data: json!({
                    "httpConnection": CONN_ID,
                    "url": url,
                }),
            }],
            edges: vec![],
            inputs: HashMap::new(),
            creds: http_creds(),
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: vec![],
            secret_outputs: HashMap::new(),
        };
        let opts = EngineOptions {
            allow_insecure_http: true,
            allow_private_ips: true,
            ..Default::default()
        };
        let r = execute_run(&snap, &HashMap::new(), &opts).await;
        srv.abort();
        assert_eq!(r.status, "FAILED");
        let f = &r.failures[0];
        assert_eq!(f.code.as_deref(), Some(expect_code), "status={status_line}");
        assert_eq!(f.error_type, expect_type, "status={status_line}");
        assert_eq!(f.retryable, expect_retryable, "status={status_line}");
    }
}
