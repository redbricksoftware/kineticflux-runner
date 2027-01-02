use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use kf_proof::engine::{execute_run, EngineOptions, RunSnapshot};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn start_keepalive_server(
    close_after_n_reqs: Option<usize>,
) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let acc_c = Arc::clone(&accepts);
    let req_c = Arc::clone(&requests);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            acc_c.fetch_add(1, Ordering::SeqCst);
            let req_i = Arc::clone(&req_c);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let mut on_conn = 0usize;
                loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let req_no = req_i.fetch_add(1, Ordering::SeqCst) + 1;
                    on_conn += 1;
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let line = raw.lines().next().unwrap_or("");
                    let body = if line.contains("/big-2m") {
                        format!(r#"{{"pad":"{}"}}"#, "x".repeat(2 * 1024 * 1024))
                    } else if line.contains("/array-12") {
                        let items: Vec<String> = (0..12).map(|i| format!(r#"{{"id":{i}}}"#)).collect();
                        format!("[{}]", items.join(","))
                    } else {
                        format!(r#"{{"ok":true,"req":{req_no},"onConn":{on_conn}}}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                    if let Some(limit) = close_after_n_reqs {
                        if on_conn >= limit {
                            let _ = sock.shutdown().await;
                            break;
                        }
                    }
                }
            });
        }
    });

    (format!("http://{addr}"), accepts, requests)
}

fn snap_get(run_id: &str, org_id: Option<&str>, url: &str) -> RunSnapshot {
    let mut v = json!({
        "runId": run_id, "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [{
            "id": "h",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": url, "maxAttempts": 1 }
        }],
        "edges": []
    });
    if let Some(o) = org_id {
        v["organizationId"] = json!(o);
    }
    serde_json::from_value(v).unwrap()
}

fn local_opts() -> EngineOptions {
    EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn m1_pool_reuses_same_org_same_address() {
    let (base, accepts, requests) = start_keepalive_server(None).await;
    let empty = HashMap::new();
    let opts = local_opts();
    for i in 0..5 {
        let s = snap_get(&format!("reuse-{i}"), Some("org-m1-reuse"), &format!("{base}/ok/{i}"));
        let r = execute_run(&s, &empty, &opts).await;
        assert_eq!(r.status, "SUCCEEDED", "err={:?}", r.error);
    }
    assert_eq!(requests.load(Ordering::SeqCst), 5);
    assert_eq!(accepts.load(Ordering::SeqCst), 1, "same org + same checked address must reuse 1 TCP socket");
}

#[tokio::test]
async fn m1_pool_never_shares_across_orgs() {
    let (base, accepts, requests) = start_keepalive_server(None).await;
    let empty = HashMap::new();
    let opts = local_opts();
    let s1 = snap_get("org-a", Some("org-alpha"), &format!("{base}/a"));
    let s2 = snap_get("org-b", Some("org-beta"), &format!("{base}/b"));
    assert_eq!(execute_run(&s1, &empty, &opts).await.status, "SUCCEEDED");
    assert_eq!(execute_run(&s2, &empty, &opts).await.status, "SUCCEEDED");
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    assert_eq!(accepts.load(Ordering::SeqCst), 2, "different orgs must never share a pooled connection");
}

#[tokio::test]
async fn m1_no_pool_without_org() {
    let (base, accepts, requests) = start_keepalive_server(None).await;
    let empty = HashMap::new();
    let opts = local_opts();
    for (i, org) in [None, Some(""), Some("   ")].into_iter().enumerate() {
        let s = snap_get(&format!("noorg-{i}"), org, &format!("{base}/no/{i}"));
        assert_eq!(execute_run(&s, &empty, &opts).await.status, "SUCCEEDED");
    }
    assert_eq!(requests.load(Ordering::SeqCst), 3);
    assert_eq!(accepts.load(Ordering::SeqCst), 3, "missing/empty org must never pool connections");
}

#[tokio::test]
async fn m1_address_rechecked_and_pool_scoped_by_port() {
    let (base1, accepts1, _) = start_keepalive_server(None).await;
    let (base2, accepts2, _) = start_keepalive_server(None).await;
    let empty = HashMap::new();
    let opts = local_opts();
    // Warm pool for org-check on base1.
    let s1 = snap_get("chk-1", Some("org-check"), &format!("{base1}/p1"));
    assert_eq!(execute_run(&s1, &empty, &opts).await.status, "SUCCEEDED");
    // Same org hitting a different port must open a new connection to base2.
    let s2 = snap_get("chk-2", Some("org-check"), &format!("{base2}/p2"));
    assert_eq!(execute_run(&s2, &empty, &opts).await.status, "SUCCEEDED");
    assert_eq!(accepts1.load(Ordering::SeqCst), 1);
    assert_eq!(accepts2.load(Ordering::SeqCst), 1);
    // Private IP check still runs on every request when allow_private_ips=false.
    let blocked_opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: false,
        ..Default::default()
    };
    let s3 = snap_get("chk-3", Some("org-check"), &format!("{base1}/p3"));
    let r3 = execute_run(&s3, &empty, &blocked_opts).await;
    assert_eq!(r3.status, "FAILED", "must re-check SSRF even when org has a warm pooled connection");
}

#[tokio::test]
async fn m1_dead_pooled_conn_never_repeats_unsafe_write_but_redials_get() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let accepts = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let acc_c = Arc::clone(&accepts);
    let req_c = Arc::clone(&requests);

    // Server replies 200 keep-alive to request 1 (GET /warm), then drops connection 1 without
    // replying when request 2 (POST /write) arrives over the reused pooled socket.
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            let conn_id = acc_c.fetch_add(1, Ordering::SeqCst) + 1;
            let req_i = Arc::clone(&req_c);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    let Ok(n) = sock.read(&mut buf).await else { break };
                    if n == 0 { break; }
                    let r = req_i.fetch_add(1, Ordering::SeqCst) + 1;
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    if raw.starts_with("POST ") {
                        // Simulate dead pooled socket after write bytes reached the peer.
                        drop(sock);
                        break;
                    }
                    let body = format!(r#"{{"conn":{conn_id},"req":{r}}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        body.len(), body
                    );
                    if sock.write_all(resp.as_bytes()).await.is_err() { break; }
                }
            });
        }
    });

    let empty = HashMap::new();
    let opts = local_opts();
    // 1. Warm pool with a GET on connection 1.
    let warm = snap_get("dead-warm", Some("org-dead-post"), &format!("{base}/warm"));
    assert_eq!(execute_run(&warm, &empty, &opts).await.status, "SUCCEEDED");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(requests.load(Ordering::SeqCst), 1);

    // 2. Unsafe POST with maxAttempts=2 reuses connection 1, loses the socket after send,
    //    and MUST fail WITHOUT retrying or redialing.
    let post_snap: RunSnapshot = serde_json::from_value(json!({
        "runId": "dead-post", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "organizationId": "org-dead-post",
        "nodes": [{
            "id": "p",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "url": format!("{base}/write"), "maxAttempts": 2, "body": { "x": 1 } }
        }],
        "edges": []
    })).unwrap();
    let post_res = execute_run(&post_snap, &empty, &opts).await;
    assert_eq!(post_res.status, "FAILED", "dead pooled conn must fail unsafe POST");
    assert_eq!(accepts.load(Ordering::SeqCst), 1, "unsafe POST must NEVER redial after pooled send error");
    assert_eq!(requests.load(Ordering::SeqCst), 2, "server must see GET /warm + exactly ONE POST /write");

    // 3. Re-warm conn for org-dead-get, close it after 1 request, and verify GET redials cleanly.
    let (base_g, acc_g, req_g) = start_keepalive_server(Some(1)).await;
    let g1 = snap_get("dg-1", Some("org-dead-get"), &format!("{base_g}/g1"));
    assert_eq!(execute_run(&g1, &empty, &opts).await.status, "SUCCEEDED");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let g2 = snap_get("dg-2", Some("org-dead-get"), &format!("{base_g}/g2"));
    assert_eq!(execute_run(&g2, &empty, &opts).await.status, "SUCCEEDED");
    assert_eq!(req_g.load(Ordering::SeqCst), 2);
    assert_eq!(acc_g.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn m1_data_mapper_max_records_exact_error_and_allow() {
    let (base, _, _) = start_keepalive_server(None).await;
    let empty = HashMap::new();
    let snap: RunSnapshot = serde_json::from_value(json!({
        "runId": "dm-cap", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "organizationId": "org-dm",
        "nodes": [
            { "id": "h", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base}/array-12"), "maxAttempts": 1 } },
            { "id": "m", "componentId": "core.data-mapper", "componentVersion": 6, "data": { "config": {
                "mappings": [{ "scope": "$", "sourcePath": "$.id", "targetPath": "$.id", "transforms": [] }]
            }}}
        ],
        "edges": [{ "source": "h", "sourceHandle": "body", "target": "m", "targetHandle": "source" }]
    })).unwrap();

    let mut strict = local_opts();
    strict.data_mapper_max_records = Some(10);
    let r_fail = execute_run(&snap, &empty, &strict).await;
    assert_eq!(r_fail.status, "FAILED");
    assert_eq!(
        r_fail.error.as_deref(),
        Some("Component 'core.data-mapper' at vertex 'm' threw: runMapping: source array has 12 records, exceeding the 10-record cap. Split the input upstream, or raise DATA_MAPPER_MAX_RECORDS if you understand the memory/CPU tradeoff.")
    );

    let mut ok_opts = local_opts();
    ok_opts.data_mapper_max_records = Some(12);
    let r_ok = execute_run(&snap, &empty, &ok_opts).await;
    assert_eq!(r_ok.status, "SUCCEEDED", "err={:?}", r_ok.error);
}

#[tokio::test]
async fn m1_run_kept_results_max_mb_exact_error_and_repeat_unsafe() {
    let (base, _, _) = start_keepalive_server(None).await;
    let empty = HashMap::new();
    let snap = snap_get("kept-cap", Some("org-kept"), &format!("{base}/big-2m"));
    let mut opts = local_opts();
    opts.run_kept_results_max_mb = Some(1);
    let r = execute_run(&snap, &empty, &opts).await;
    assert_eq!(r.status, "FAILED");
    let expected = "The results of this run take more than 1 MB of memory, the limit for one run (RUN_KEPT_RESULTS_MAX_MB). Step 'h' has done its work, but its result cannot be kept. Load less at a time, for example in pages or with fewer fields.";
    assert_eq!(r.error, Some(format!("Component 'kineticflux.http_request' at vertex 'h' threw: {expected}")));
    let vfail = r.events.iter().find(|e| e.event_type == "vertex-failed").unwrap();
    let err = vfail.error.as_ref().unwrap();
    assert!(!err.retryable);
    assert_eq!(err.user_message.as_deref(), Some(expected));
}
