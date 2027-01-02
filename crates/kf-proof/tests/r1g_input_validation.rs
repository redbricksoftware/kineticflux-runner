use std::collections::HashMap;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use kf_engine::engine::*;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Deserialize)]
struct OracleCase {
    #[serde(rename = "fn")]
    func: String,
    why: String,
    input: Value,
    ok: bool,
    data: Value,
    error: String,
}

fn run_node_oracle() -> Vec<OracleCase> {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let script = format!("{manifest_dir}/tools/r1g-node-oracle.mjs");
    let out = Command::new("node")
        .arg(&script)
        .output()
        .expect("spawn node r1g-node-oracle.mjs");
    assert!(
        out.status.success(),
        "r1g-node-oracle.mjs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse oracle JSON")
}

#[test]
fn beside_node() {
    let cases = run_node_oracle();
    let mut status_diffs = 0;
    let mut text_diffs = 0;
    let mut data_diffs = 0;
    for case in &cases {
        let r = match case.func.as_str() {
            "validate_http_request_inputs" => mgr_validate_http_request_v10_inputs(&case.input),
            "validate_database_query_inputs" => mgr_validate_database_query_inputs(&case.input),
            "validate_loop_inputs" => mgr_validate_loop_inputs(&case.input),
            "validate_merge_inputs" => mgr_validate_merge_inputs(&case.input),
            _ => mgr_validate_if_then_split_inputs(&case.input),
        };
        if r.is_ok() != case.ok {
            status_diffs += 1;
            println!(
                "DIFF {} {} node={} {} rust={:?}",
                &case.func[9..],
                case.why,
                case.ok,
                case.error,
                r
            );
        } else if !case.ok {
            let rust_text = r.unwrap_err();
            if rust_text != case.error {
                text_diffs += 1;
                if text_diffs <= 20 {
                    println!(
                        "TEXT DIFF {} {}\n  node={}\n  rust={rust_text}",
                        &case.func[9..],
                        case.why,
                        case.error
                    );
                }
            }
        } else {
            let rust_data = r.unwrap();
            if rust_data != case.data {
                data_diffs += 1;
                if data_diffs <= 20 {
                    println!(
                        "DATA DIFF {} {}\n  node={}\n  rust={rust_data}",
                        &case.func[9..],
                        case.why,
                        case.data
                    );
                }
            }
        }
    }
    println!(
        "TOTAL {} cases, {} status_diffs, {} text_diffs, {} data_diffs",
        cases.len(),
        status_diffs,
        text_diffs,
        data_diffs
    );
    assert_eq!(status_diffs, 0, "{status_diffs} status diffs out of {}", cases.len());
    assert_eq!(text_diffs, 0, "{text_diffs} error text diffs out of {}", cases.len());
    assert_eq!(data_diffs, 0, "{data_diffs} parsed.data diffs out of {}", cases.len());
}

#[tokio::test]
async fn execute_run_formats_vertex_validation_error_matching_node() {
    let snap = RunSnapshot {
        run_id: "r1g-val".to_string(),
        organization_id: None,
        nodes: vec![
            SnapshotNode {
                id: "trig".to_string(),
                component_id: "generic.manual_trigger".to_string(),
                component_version: json!(1),
                data: json!({}),
            },
            SnapshotNode {
                id: "http_v".to_string(),
                component_id: "kineticflux.http_request".to_string(),
                component_version: json!(9),
                data: json!({
                    "method": "GET",
                    "url": "https://example.com",
                    "connectorInstanceId": "urn:uuid:01950000-0000-7000-8000-000000000001"
                }),
            },
        ],
        edges: vec![SnapshotEdge {
            source: "trig".to_string(),
            source_handle: "output".to_string(),
            target: "http_v".to_string(),
            target_handle: "input".to_string(),
            kind: None,
        }],
        inputs: HashMap::new(),
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: Vec::new(),
        secret_outputs: HashMap::new(),
    };
    let res = execute_run(&snap, &HashMap::new(), &EngineOptions::default()).await;
    assert_eq!(res.status, "FAILED");
    assert_eq!(res.failures.len(), 1);
    assert_eq!(
        res.failures[0].message,
        "Validation failed at vertex 'http_v' (input): connectorInstanceId: Invalid UUID"
    );
}

#[tokio::test]
async fn http_request_retries_on_coerced_retry_on_statuses() {
    let cases = [
        json!(["5e2"]),
        json!([" 500 "]),
        json!(["0x1f4"]),
        json!([500.0]),
    ];

    for (idx, retry_statuses) in cases.iter().enumerate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = if n == 1 {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"err\":true}\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"ok\":true}\n"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                if n >= 2 {
                    break;
                }
            }
        });

        let conn_id = "01950000-0000-7000-8000-000000000001";
        let mut creds = HashMap::new();
        let mut conn = HashMap::new();
        conn.insert("authType".to_string(), "none".to_string());
        creds.insert(conn_id.to_string(), conn);
        let snap = RunSnapshot {
            run_id: format!("r1g-coerce-retry-{idx}"),
            organization_id: None,
            nodes: vec![
                SnapshotNode {
                    id: "trig".to_string(),
                    component_id: "generic.manual_trigger".to_string(),
                    component_version: json!(1),
                    data: json!({}),
                },
                SnapshotNode {
                    id: "http_v".to_string(),
                    component_id: "kineticflux.http_request".to_string(),
                    component_version: json!(9),
                    data: json!({
                        "method": "GET",
                        "url": format!("http://{addr}/flaky"),
                        "connectorInstanceId": conn_id,
                        "maxAttempts": 2,
                        "retryOnStatuses": retry_statuses,
                    }),
                },
            ],
            edges: vec![SnapshotEdge {
                source: "trig".to_string(),
                source_handle: "output".to_string(),
                target: "http_v".to_string(),
                target_handle: "input".to_string(),
                kind: None,
            }],
            inputs: HashMap::new(),
            creds,
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: Vec::new(),
            secret_outputs: HashMap::new(),
        };
        let opts = EngineOptions {
            allow_insecure_http: true,
            allow_private_ips: true,
            ..Default::default()
        };
        let res = execute_run(&snap, &HashMap::new(), &opts).await;
        server.abort();

        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "case {retry_statuses} should retry HTTP 500 once (status={}, failures={:?})",
            res.status,
            res.failures
        );
        assert_eq!(
            res.status, "SUCCEEDED",
            "case {retry_statuses} should succeed, got failures: {:?}",
            res.failures
        );
        let out = res.outputs.get("http_v").expect("http_v output");
        assert_eq!(out.get("body").map(|r| r.as_str().trim()), Some("{\"ok\":true}"));
    }
}

struct CountingBearerResolver {
    calls: Arc<AtomicUsize>,
    token: String,
}

#[async_trait::async_trait]
impl kf_engine::runtime_services::CredentialResolver for CountingBearerResolver {
    async fn resolve(
        &self,
        _connector_instance_id: &str,
        _flow_run_id: &str,
    ) -> Result<kf_engine::runtime_services::ResolvedConnectorCreds, kf_engine::runtime_services::CredentialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(kf_engine::runtime_services::ResolvedConnectorCreds {
            vendor: Some("generic_http".to_string()),
            auth_type: "BEARER".to_string(),
            creds: json!({ "token": self.token }),
        })
    }
}

#[tokio::test]
async fn http_request_v10_optional_connection_and_v9_still_requires_it() {
    use std::sync::Mutex;

    // Case F: live_worker_step_specs advertises both @9 and @10.
    let live = live_worker_step_specs();
    assert!(
        live.contains(&"kineticflux.http_request@9".to_string()),
        "live_worker_step_specs must include kineticflux.http_request@9"
    );
    assert!(
        live.contains(&"kineticflux.http_request@10".to_string()),
        "live_worker_step_specs must include kineticflux.http_request@10"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received_headers: Arc<Mutex<Vec<HashMap<String, String>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let hdr_sink = Arc::clone(&received_headers);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n > 0 {
                let raw = String::from_utf8_lossy(&buf[..n]);
                let mut map = HashMap::new();
                for line in raw.lines().skip(1) {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                hdr_sink.lock().unwrap().push(map);
            }
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let make_snap = |run_id: &str, version: u64, data: Value| RunSnapshot {
        run_id: run_id.to_string(),
        organization_id: None,
        nodes: vec![
            SnapshotNode {
                id: "trig".to_string(),
                component_id: "generic.manual_trigger".to_string(),
                component_version: json!(1),
                data: json!({}),
            },
            SnapshotNode {
                id: "http_v".to_string(),
                component_id: "kineticflux.http_request".to_string(),
                component_version: json!(version),
                data,
            },
        ],
        edges: vec![SnapshotEdge {
            source: "trig".to_string(),
            source_handle: "output".to_string(),
            target: "http_v".to_string(),
            target_handle: "input".to_string(),
            kind: None,
        }],
        inputs: HashMap::new(),
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: Vec::new(),
        secret_outputs: HashMap::new(),
    };

    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let resolver = Arc::new(CountingBearerResolver {
        calls: Arc::clone(&resolver_calls),
        token: "tok-123".to_string(),
    });
    let opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        credential_resolver: Some(resolver),
        ..Default::default()
    };

    // Case A: v10 without connectorInstanceId succeeds with no Authorization header and 0 resolver calls.
    let snap_a = make_snap(
        "http10-no-conn",
        10,
        json!({
            "method": "GET",
            "url": format!("http://{addr}/public"),
            "headers": { "X-Trace": "a" }
        }),
    );
    let res_a = execute_run(&snap_a, &HashMap::new(), &opts).await;
    assert_eq!(res_a.status, "SUCCEEDED", "case A failed: {:?}", res_a.failures);
    assert_eq!(
        res_a.outputs.get("http_v").and_then(|o| o.get("body")).map(|r| r.as_str().trim()),
        Some("{\"ok\":true}")
    );
    assert_eq!(resolver_calls.load(Ordering::SeqCst), 0, "resolver must not be called when connectorInstanceId is omitted");
    {
        let hdrs = received_headers.lock().unwrap();
        assert_eq!(hdrs.len(), 1);
        assert_eq!(hdrs[0].get("x-trace").map(String::as_str), Some("a"));
        assert!(
            !hdrs[0].contains_key("authorization"),
            "unexpected Authorization header: {:?}",
            hdrs[0]
        );
    }

    // Case B: v10 with valid UUID connectorInstanceId resolves & sends Bearer credentials.
    let snap_b = make_snap(
        "http10-with-conn",
        10,
        json!({
            "method": "GET",
            "url": format!("http://{addr}/private"),
            "connectorInstanceId": "01950000-0000-7000-8000-000000000001"
        }),
    );
    let res_b = execute_run(&snap_b, &HashMap::new(), &opts).await;
    assert_eq!(res_b.status, "SUCCEEDED", "case B failed: {:?}", res_b.failures);
    assert_eq!(resolver_calls.load(Ordering::SeqCst), 1);
    {
        let hdrs = received_headers.lock().unwrap();
        assert_eq!(hdrs.len(), 2);
        assert_eq!(
            hdrs[1].get("authorization").map(String::as_str),
            Some("Bearer tok-123")
        );
    }

    // Case C: v10 with invalid connectorInstanceId values is refused with zero requests sent.
    let invalid_cases = [
        (json!("mine"), "Invalid UUID"),
        (json!(""), "Invalid UUID"),
        (json!("urn:uuid:01950000-0000-7000-8000-000000000001"), "Invalid UUID"),
        (json!(null), "Invalid input: expected string, received null"),
    ];
    for (idx, (bad_id, expected_err)) in invalid_cases.iter().enumerate() {
        let snap_c = make_snap(
            &format!("http10-bad-{idx}"),
            10,
            json!({
                "method": "GET",
                "url": format!("http://{addr}/never"),
                "connectorInstanceId": bad_id
            }),
        );
        let res_c = execute_run(&snap_c, &HashMap::new(), &opts).await;
        assert_eq!(res_c.status, "FAILED", "case C ({bad_id}) should fail");
        assert_eq!(
            res_c.failures[0].message,
            format!("Validation failed at vertex 'http_v' (input): connectorInstanceId: {expected_err}"),
            "case C ({bad_id}) error mismatch"
        );
    }
    assert_eq!(
        mgr_validate_http_request_v10_inputs(&json!({
            "url": "https://api.example.com/x",
            "connectorInstanceId": "mine"
        }))
        .is_err(),
        true
    );
    assert_eq!(
        mgr_validate_http_request_v10_inputs(&json!({
            "url": "https://api.example.com/x"
        }))
        .is_ok(),
        true
    );

    // Case D: v9 without connectorInstanceId is still refused with zero requests sent.
    let snap_d = make_snap(
        "http9-no-conn",
        9,
        json!({
            "method": "GET",
            "url": format!("http://{addr}/never-v9")
        }),
    );
    let res_d = execute_run(&snap_d, &HashMap::new(), &opts).await;
    assert_eq!(res_d.status, "FAILED", "case D (v9 without connection) must fail");
    assert_eq!(
        res_d.failures[0].message,
        "Validation failed at vertex 'http_v' (input): connectorInstanceId: Invalid input: expected string, received undefined"
    );

    // Case E: unsupported versions (8, 11) are refused before run with OUTDATED_VERTEX.
    for bad_ver in [8u64, 11u64] {
        let snap_e = make_snap(
            &format!("http-ver-{bad_ver}"),
            bad_ver,
            json!({
                "method": "GET",
                "url": format!("http://{addr}/never-v{bad_ver}")
            }),
        );
        let res_e = execute_run(&snap_e, &HashMap::new(), &opts).await;
        assert_eq!(res_e.status, "FAILED", "version {bad_ver} must fail");
        assert!(
            res_e.failures[0].message.contains("OUTDATED_VERTEX"),
            "version {bad_ver} expected OUTDATED_VERTEX, got: {}",
            res_e.failures[0].message
        );
    }

    assert_eq!(
        received_headers.lock().unwrap().len(),
        2,
        "invalid/refused cases must send zero requests"
    );
    assert_eq!(resolver_calls.load(Ordering::SeqCst), 1);

    server.abort();
}
