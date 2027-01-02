//! R4 Group G15 replay proof test (3 vendors, 14 actions: azure-blob, azure-cosmos-db, gcs).

use kf_engine::repeat_safety::RepeatSafety;

#[test]
fn r4_g15_all_actions_match_recordings() {
    let summary = kf_proof::recording_replay::assert_group_matches_recordings("g15");
    assert_eq!(summary.steps, 14, "expected 14 G15 actions");
}

#[test]
fn r4_g15_static_repeat_safety_matches_node() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("recordings")
        .join("g15");
    let (mut checked, mut different) = (0usize, 0usize);
    for entry in std::fs::read_dir(dir).unwrap() {
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
        let want = doc["repeatSafety"].as_str().unwrap();
        if want == "dynamic" || doc["kind"] == "TRIGGER" {
            continue;
        }
        checked += 1;
        let got = match kf_engine::connectors::registry::repeat_safety(
            doc["component"].as_str().unwrap(),
            &serde_json::json!({}),
        ) {
            RepeatSafety::ReadOnly => "read-only",
            RepeatSafety::Idempotent => "idempotent",
            RepeatSafety::IdempotentForMinutes => "idempotent-for-minutes",
            RepeatSafety::Unsafe => "unsafe",
        };
        if got != want {
            different += 1;
            println!(
                "REPEAT {} node={want} rust={got}",
                doc["component"].as_str().unwrap()
            );
        }
    }
    println!("REPEAT g15 checked={checked} different={different}");
    assert_eq!(different, 0, "G15 static repeatSafety had {different} mismatches");
}

#[test]
fn r4_g15_independent_signature_verifiers_match_node_recordings() {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine as _;

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("recordings")
        .join("g15");
    let (mut az_ok, mut co_ok, mut gcs_ok) = (0usize, 0usize, 0usize);
    let mut failed = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
        let comp = doc["component"].as_str().unwrap_or("");
        for case in doc["cases"].as_array().unwrap() {
            let cname = case["name"].as_str().unwrap_or("");
            let creds = &case["connection"]["creds"];
            for (i, req) in case["requests"].as_array().into_iter().flatten().enumerate() {
                let u = url::Url::parse(req["url"].as_str().unwrap()).unwrap();
                let target = match u.query() {
                    Some(q) => format!("{}?{q}", u.path()),
                    None => u.path().to_string(),
                };
                let hdrs: Vec<(String, String)> = req["headers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|p| {
                        let a = p.as_array()?;
                        Some((a.first()?.as_str()?.to_string(), a.get(1)?.as_str()?.to_string()))
                    })
                    .collect();
                let body = req["bodyBase64"]
                    .as_str()
                    .and_then(|b| B64_STD.decode(b).ok())
                    .unwrap_or_default();
                let method = req["method"].as_str().unwrap();
                if comp.starts_with("azure-blob.") {
                    match kf_proof::wire_signatures::verify_azure_shared_key(
                        method,
                        &target,
                        &hdrs,
                        &body,
                        creds["accountName"].as_str().unwrap_or(""),
                        creds["accountKey"].as_str().unwrap_or(""),
                    ) {
                        Ok(()) => az_ok += 1,
                        Err(e) => failed.push(format!("{comp}::{cname}[{i}]: {e}")),
                    }
                } else if comp.starts_with("azure-cosmos-db.") {
                    match kf_proof::wire_signatures::verify_azure_cosmos_auth(
                        method,
                        &target,
                        &hdrs,
                        creds["key"].as_str().unwrap_or(""),
                    ) {
                        Ok(()) => co_ok += 1,
                        Err(e) => failed.push(format!("{comp}::{cname}[{i}]: {e}")),
                    }
                } else if comp.starts_with("gcs.") && u.path() == "/token" {
                    match kf_proof::wire_signatures::verify_google_jwt_assertion(
                        &body,
                        creds["serviceAccountJson"].as_str().unwrap_or(""),
                    ) {
                        Ok(_) => gcs_ok += 1,
                        Err(e) => failed.push(format!("{comp}::{cname}[{i}]: {e}")),
                    }
                }
            }
        }
    }
    println!("NODE G15 verified: azure_shared_key={az_ok} cosmos={co_ok} gcs_jwt={gcs_ok} failed={}", failed.len());
    assert!(az_ok >= 80 && co_ok >= 200 && gcs_ok >= 50);
    assert!(failed.is_empty(), "Node G15 verification failures: {failed:?}");
}

/// Job 15: Verify Cosmos 429 `x-ms-retry-after-ms` + 30s cap, Cosmos GET 11x/2x retries vs single POST,
/// Azure Blob 503 growing wait + cancel, and GCS read retry wait + cancel.
#[test]
fn r4_g15_waits_cosmos_get_retries_and_single_post() {
    use kf_engine::connectors::registry::{execute, ConnectorContext};
    use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
    use kf_engine::runtime_services::ResolvedConnectorCreds;
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let witness = EffectWitness::default();
        let clock = || "2026-01-01T00:00:00.000Z".to_string();

        // Helper for Cosmos local server.
        let cosmos_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "AZURE_COSMOS_KEY".to_string(),
            creds: json!({
                "endpoint": "https://acme.documents.azure.com:443/",
                "key": "aW52ZW50ZWQtY29zbW9zLWtleS0zMi1ieXRlcy0wMDA="
            }),
        };
        let spawn_cosmos = |mode: &'static str| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let log: Arc<Mutex<Vec<(String, Instant)>>> = Arc::new(Mutex::new(Vec::new()));
            let lc = Arc::clone(&log);
            let h = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let lc = Arc::clone(&lc);
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let end = loop {
                            let n = sock.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break p;
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).to_string();
                        let first = head.lines().next().unwrap_or("").to_string();
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                            })
                            .unwrap_or(0);
                        while buf.len() < end + 4 + cl {
                            let n = sock.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        lc.lock().unwrap().push((first.clone(), Instant::now()));
                        let (status, hdr, body): (u16, &str, &str) = match mode {
                            "429_cap" => (429, "x-ms-retry-after-ms: 15000\r\n", r#"{"message":"TooManyRequests"}"#),
                            "get_drop" => {
                                drop(sock);
                                return;
                            }
                            "get_503" => (503, "", r#"{"message":"Unavailable"}"#),
                            "post_503" | "post_drop" => {
                                if first.starts_with("GET / ") {
                                    (200, "", r#"{"writableLocations":[{"name":"West US","databaseAccountEndpoint":"https://acme-westus.documents.azure.com:443/"}],"readableLocations":[]}"#)
                                } else if first.starts_with("GET /dbs/") {
                                    (200, "", r#"{"id":"col1","partitionKey":{"paths":["/id"],"kind":"Hash"}}"#)
                                } else if mode == "post_drop" {
                                    drop(sock);
                                    return;
                                } else {
                                    (503, "", r#"{"message":"Unavailable"}"#)
                                }
                            }
                            _ => (500, "", r#"{}"#),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} Status\r\ncontent-type: application/json\r\n{hdr}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });
            (port, log, h)
        };

        // 1. Cosmos 429 honors `x-ms-retry-after-ms` and stops when cumulative wait reaches 30s (2 retries -> 3 attempts).
        let (port, log, h) = spawn_cosmos("429_cap").await;
        let mut opts = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            retry_delay_divisor: Some(500), // 15000ms -> 30ms
            ..Default::default()
        };
        opts.test_origin_rewrites.insert("https://acme.documents.azure.com".into(), format!("http://127.0.0.1:{port}"));
        let err = execute(&ConnectorContext {
            component_id: "azure-cosmos-db.azure_cosmos_list_databases",
            version: 1,
            inputs: &json!({}),
            raw_inputs: &json!({}),
            connection: Some(&cosmos_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        })
        .await
        .expect_err("429 cap should return error");
        h.abort();
        assert_eq!(err.code, "CONNECTOR_RATE_LIMITED");
        let lg = log.lock().unwrap().clone();
        assert_eq!(lg.len(), 3, "expected 1 initial + 2 retries before 30s cap hit, got {}", lg.len());
        assert!(lg[1].1 - lg[0].1 >= Duration::from_millis(20));
        assert!(lg[2].1 - lg[1].1 >= Duration::from_millis(20));

        // 2. Cosmos GET lost connection retries 10 times (11 total attempts) with wait.
        let (port, log, h) = spawn_cosmos("get_drop").await;
        let mut opts = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            retry_delay_divisor: Some(100), // 1000ms -> 10ms
            ..Default::default()
        };
        opts.test_origin_rewrites.insert("https://acme.documents.azure.com".into(), format!("http://127.0.0.1:{port}"));
        let _ = execute(&ConnectorContext {
            component_id: "azure-cosmos-db.azure_cosmos_list_databases",
            version: 1,
            inputs: &json!({}),
            raw_inputs: &json!({}),
            connection: Some(&cosmos_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v2",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        })
        .await
        .expect_err("GET drop must fail");
        h.abort();
        let lg = log.lock().unwrap().clone();
        assert_eq!(lg.len(), 11, "Cosmos GET lost connection must try 11 times, got {}", lg.len());
        assert!(lg[1].1 - lg[0].1 >= Duration::from_millis(7));

        // 3. Cosmos GET 503 retries once (2 total attempts).
        let (port, log, h) = spawn_cosmos("get_503").await;
        let mut opts = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            ..Default::default()
        };
        opts.test_origin_rewrites.insert("https://acme.documents.azure.com".into(), format!("http://127.0.0.1:{port}"));
        let _ = execute(&ConnectorContext {
            component_id: "azure-cosmos-db.azure_cosmos_list_databases",
            version: 1,
            inputs: &json!({}),
            raw_inputs: &json!({}),
            connection: Some(&cosmos_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v3",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        })
        .await
        .expect_err("GET 503 must fail");
        h.abort();
        assert_eq!(log.lock().unwrap().len(), 2, "Cosmos GET 503 must try 2 times");

        // 4. Cosmos POST /docs (create_item) sends EXACTLY 1 POST on 503 and on lost connection.
        let ci_in = json!({ "databaseId": "db1", "containerId": "col1", "item": "{\"id\":\"1\"}" });
        for mode in ["post_503", "post_drop"] {
            let (port, log, h) = spawn_cosmos(mode).await;
            let mut opts = HttpGuardOptions {
                timeout: Duration::from_secs(5),
                test_block_unrewritten_origins: true,
                ..Default::default()
            };
            opts.test_origin_rewrites.insert("https://acme.documents.azure.com".into(), format!("http://127.0.0.1:{port}"));
            opts.test_origin_rewrites.insert("https://acme-westus.documents.azure.com".into(), format!("http://127.0.0.1:{port}"));
            let _ = execute(&ConnectorContext {
                component_id: "azure-cosmos-db.azure_cosmos_create_item",
                version: 1,
                inputs: &ci_in,
                raw_inputs: &ci_in,
                connection: Some(&cosmos_conn),
                http_opts: &opts,
                witness: &witness,
                cancel_rx: None,
                clock: &clock,
                flow_run_id: "r1",
                vertex_id: "v4",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: false,
            })
            .await
            .expect_err("POST /docs 503/drop must fail");
            h.abort();
            let posts = log.lock().unwrap().iter().filter(|(f, _)| f.starts_with("POST ")).count();
            assert_eq!(posts, 1, "Cosmos POST /docs ({mode}) MUST send exactly 1 POST, got {posts}");
        }

        // 5. Azure Blob 503 growing wait (0ms, 4000ms, 12000ms scaled /200 -> 0ms, 20ms, 60ms) + cancel during wait.
        let az_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "AZURE_BLOB_KEY".to_string(),
            creds: json!({
                "accountName": "kfstorage",
                "accountKey": "aW52ZW50ZWQtYXp1cmUtYmxvYi1rZXktMzItYnl0ZXM="
            }),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let az_times: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));
        let atc = Arc::clone(&az_times);
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let atc = Arc::clone(&atc);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    atc.lock().unwrap().push(Instant::now());
                    let body = "<Error><Code>ServerBusy</Code><Message>Busy</Message></Error>";
                    let resp = format!("HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/xml\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let mut opts = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            retry_delay_divisor: Some(200),
            ..Default::default()
        };
        opts.test_origin_rewrites.insert("https://kfstorage.blob.core.windows.net".into(), format!("http://127.0.0.1:{port}"));
        let bl_in = json!({ "container": "c1" });
        let _ = execute(&ConnectorContext {
            component_id: "azure-blob.azure_blob_list",
            version: 1,
            inputs: &bl_in,
            raw_inputs: &bl_in,
            connection: Some(&az_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v5",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        })
        .await
        .expect_err("blob 503 must fail");
        let ts = az_times.lock().unwrap().clone();
        assert_eq!(ts.len(), 4);
        assert!(ts[2] - ts[1] >= Duration::from_millis(12), "az d1={:?}", ts[2] - ts[1]);
        assert!(ts[3] - ts[2] >= Duration::from_millis(45), "az d2={:?}", ts[3] - ts[2]);

        // Cancel during Azure Blob 4s wait exits immediately (< 250ms).
        az_times.lock().unwrap().clear();
        let mut opts_nc = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            ..Default::default()
        };
        opts_nc.test_origin_rewrites.insert("https://kfstorage.blob.core.windows.net".into(), format!("http://127.0.0.1:{port}"));
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = tx.send(true);
        });
        let st = Instant::now();
        let _ = execute(&ConnectorContext {
            component_id: "azure-blob.azure_blob_list",
            version: 1,
            inputs: &bl_in,
            raw_inputs: &bl_in,
            connection: Some(&az_conn),
            http_opts: &opts_nc,
            witness: &witness,
            cancel_rx: Some(rx),
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v6",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        })
        .await
        .expect_err("blob cancel must fail");
        h.abort();
        assert!(st.elapsed() < Duration::from_millis(250), "blob cancel took {:?}", st.elapsed());
        assert_eq!(az_times.lock().unwrap().len(), 2, "attempt 1 (0ms) + attempt 2 (cancelled in 4s wait)");

        // 6. GCS read retry wait (1000ms, 3000ms scaled /50 -> 20ms, 60ms) + cancel during wait.
        let pem = kf_proof::wire_signatures::expand_test_rsa_placeholder("$TEST_RSA_PRIVATE_KEY_PEM");
        let gcs_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "GOOGLE_SERVICE_ACCOUNT".to_string(),
            creds: json!({
                "serviceAccountJson": json!({
                    "type": "service_account",
                    "project_id": "kf-proj",
                    "private_key": pem,
                    "client_email": "rec@kf-proj.iam.gserviceaccount.com"
                }).to_string()
            }),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let gcs_times: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));
        let gtc = Arc::clone(&gcs_times);
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let gtc = Arc::clone(&gtc);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 { return; }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break p; }
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    let cl: usize = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                    }).unwrap_or(0);
                    while buf.len() < end + 4 + cl {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 { break; }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let (status, body) = if head.starts_with("POST /token ") {
                        (200, r#"{"access_token":"tok_inv","expires_in":3600,"token_type":"Bearer"}"#)
                    } else {
                        gtc.lock().unwrap().push(Instant::now());
                        (503, r#"{"error":{"message":"Unavailable"}}"#)
                    };
                    let resp = format!("HTTP/1.1 {status} Status\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let mut opts = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            retry_delay_divisor: Some(50),
            ..Default::default()
        };
        opts.test_origin_rewrites.insert("https://oauth2.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        opts.test_origin_rewrites.insert("https://storage.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        let g_in = json!({ "bucket": "b1" });
        let _ = execute(&ConnectorContext {
            component_id: "gcs.gcs-list-objects",
            version: 1,
            inputs: &g_in,
            raw_inputs: &g_in,
            connection: Some(&gcs_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v7",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        })
        .await
        .expect_err("gcs 503 must fail");
        let ts = gcs_times.lock().unwrap().clone();
        assert_eq!(ts.len(), 3);
        assert!(ts[1] - ts[0] >= Duration::from_millis(12), "gcs d1={:?}", ts[1] - ts[0]);
        assert!(ts[2] - ts[1] >= Duration::from_millis(45), "gcs d2={:?}", ts[2] - ts[1]);

        gcs_times.lock().unwrap().clear();
        let mut opts_nc = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            ..Default::default()
        };
        opts_nc.test_origin_rewrites.insert("https://oauth2.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        opts_nc.test_origin_rewrites.insert("https://storage.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = tx.send(true);
        });
        let st = Instant::now();
        let _ = execute(&ConnectorContext {
            component_id: "gcs.gcs-list-objects",
            version: 1,
            inputs: &g_in,
            raw_inputs: &g_in,
            connection: Some(&gcs_conn),
            http_opts: &opts_nc,
            witness: &witness,
            cancel_rx: Some(rx),
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v8",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        })
        .await
        .expect_err("gcs cancel must fail");
        h.abort();
        assert!(st.elapsed() < Duration::from_millis(250), "gcs cancel took {:?}", st.elapsed());
        assert_eq!(gcs_times.lock().unwrap().len(), 1);
    });
}
