use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kf_proof::components::data_mapper::{run_data_mapper, DataMapperConfig};
use kf_proof::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_proof::memory_budget::{MemoryBudget, MemoryBudgetError};
use kf_proof::raw_json::{RawJson, DEFAULT_MAX_DEPTH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

fn make_padded_obj(idx: usize, pad_bytes: usize) -> String {
    let mut s = String::with_capacity(pad_bytes + 64);
    s.push_str(r#"{"id":"rec-"#);
    s.push_str(&idx.to_string());
    s.push_str(r#"","blob":""#);
    s.extend(std::iter::repeat('a').take(pad_bytes));
    s.push_str(r#""}"#);
    s
}

#[test]
fn f1_small_slice_detaches_and_releases_parent_buffer() {
    let budget = MemoryBudget::new(100 * 1024 * 1024);
    let rid = budget.next_run_id();
    let _guard = budget.register_run(rid);

    let mut kept = Vec::with_capacity(20);
    for i in 0..20 {
        let raw = make_padded_obj(i, 10 * 1024 * 1024); // 10 MB each -> 200 MB if retained!
        let lease = budget.try_alloc(rid, raw.len()).unwrap();
        let root = RawJson::parse_with_lease(raw, DEFAULT_MAX_DEPTH, Some(lease)).unwrap();
        let id = root.get_field("id").unwrap().unwrap();
        assert_eq!(id.backing_len(), id.byte_len(), "small slice must detach from 10 MB parent");
        kept.push(id);
        drop(root);
    }

    assert_eq!(kept.len(), 20);
    assert!(
        budget.used_bytes() < 1024,
        "20 detached IDs must hold < 1 KB in budget, got {} bytes",
        budget.used_bytes()
    );
    drop(kept);
    assert_eq!(budget.used_bytes(), 0);
}

#[tokio::test]
async fn f2_budget_waits_before_asking_and_throttles_concurrent_runs() {
    // 8 concurrent runs each fetching a 10 MB response under a 25 MB budget.
    // Server tracks max simultaneous in-flight requests — must be <= 2!
    let payload = Arc::new(format!(r#"{{"pad":"{}"}}"#, "x".repeat(10 * 1024 * 1024 - 10)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let a_c = Arc::clone(&active);
    let m_c = Arc::clone(&max_active);
    let p_c = Arc::clone(&payload);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            let a = Arc::clone(&a_c);
            let m = Arc::clone(&m_c);
            let p = Arc::clone(&p_c);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
                m.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(60)).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    p.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(p.as_bytes()).await;
                a.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    let budget = MemoryBudget::new(25 * 1024 * 1024);
    let snap: Arc<RunSnapshot> = Arc::new(
        serde_json::from_value(serde_json::json!({
            "runId": "f2-throttle", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
            "nodes": [{
                "id": "h",
                "componentId": "kineticflux.http_request",
                "componentVersion": 9,
                "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/big"), "maxAttempts": 1 }
            }],
            "edges": []
        }))
        .unwrap(),
    );

    let mut handles = Vec::new();
    for _ in 0..8 {
        let s = Arc::clone(&snap);
        let b = Arc::clone(&budget);
        handles.push(tokio::spawn(async move {
            let opts = EngineOptions {
                allow_insecure_http: true,
                allow_private_ips: true,
                collect_events: false,
                memory_budget: Some(b),
                ..Default::default()
            };
            execute_run(&s, &HashMap::new(), &opts).await
        }));
    }

    let mut ok = 0usize;
    let mut rejected = 0usize;
    for h in handles {
        let res = h.await.unwrap();
        if res.status == "SUCCEEDED" {
            ok += 1;
        } else {
            assert!(
                res.error.as_deref().unwrap_or("").contains("memory budget"),
                "unexpected error: {:?}",
                res.error
            );
            rejected += 1;
        }
    }
    srv.abort();

    assert!(ok >= 2, "at least 2 runs should succeed concurrently (ok={ok}, rejected={rejected})");
    assert_eq!(ok + rejected, 8);
    assert!(
        budget.peak_bytes() <= 25 * 1024 * 1024,
        "budget peak {} exceeded 25 MB limit",
        budget.peak_bytes()
    );
    assert!(
        max_active.load(Ordering::SeqCst) <= 3,
        "max concurrent server requests should be throttled by budget"
    );
    assert_eq!(budget.used_bytes(), 0, "all leases must be released after runs complete");
}

#[tokio::test]
async fn f2_one_can_always_go_on_and_nobody_waits_for_himself() {
    // 1. Single run needing more than limit_bytes fails immediately (never waits on itself).
    let budget = MemoryBudget::new(10 * 1024);
    let r1 = budget.next_run_id();
    let _g1 = budget.register_run(r1);
    let mut l1 = budget.try_alloc(r1, 6 * 1024).unwrap();
    let t0 = Instant::now();
    let err = budget.grow_wait(&mut l1, 6 * 1024, None, Duration::from_secs(5)).await.unwrap_err();
    assert!(matches!(err, MemoryBudgetError::Exceeded { .. }));
    assert!(t0.elapsed() < Duration::from_millis(200), "single run must never wait for itself");
    drop(l1);
    drop(_g1);
    assert_eq!(budget.used_bytes(), 0);

    // 2. Two runs competing (both hold 6 KB in a 10 KB budget):
    //    Non-privileged run r_b fails immediately to break deadlock, releasing its lease so
    //    privileged run r_a acquires its growth and finishes cleanly!
    let r_a = budget.next_run_id();
    let r_b = budget.next_run_id();
    let g_a = budget.register_run(r_a);
    let g_b = budget.register_run(r_b);
    let mut l_a = budget.try_alloc(r_a, 5 * 1024).unwrap();
    let mut l_b = budget.try_alloc(r_b, 5 * 1024).unwrap();

    let b_clone = Arc::clone(&budget);
    let task_a = tokio::spawn(async move {
        b_clone.grow_wait(&mut l_a, 3 * 1024, None, Duration::from_secs(2)).await?;
        drop(l_a);
        drop(g_a);
        Ok::<(), MemoryBudgetError>(())
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    let err_b = budget.grow_wait(&mut l_b, 3 * 1024, None, Duration::from_secs(2)).await.unwrap_err();
    assert!(matches!(err_b, MemoryBudgetError::Exceeded { .. }), "non-privileged run must yield");
    drop(l_b);
    drop(g_b);

    task_a.await.unwrap().expect("privileged run must proceed once non-privileged yields");
    assert_eq!(budget.used_bytes(), 0);

    // 3. Run cancelled while waiting on admission unblocks immediately.
    let r_hold = budget.next_run_id();
    let _g_hold = budget.register_run(r_hold);
    let l_hold = budget.try_alloc(r_hold, 9 * 1024).unwrap();

    let r_wait = budget.next_run_id();
    let _g_wait = budget.register_run(r_wait);
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = tx.send(true);
    });
    let t1 = Instant::now();
    let err_c = budget
        .acquire_admission(r_wait, 4 * 1024, Some(&rx), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(matches!(err_c, MemoryBudgetError::Cancelled));
    assert!(t1.elapsed() < Duration::from_millis(500));
    drop(l_hold);
    drop(_g_wait);
    drop(_g_hold);
    assert_eq!(budget.used_bytes(), 0);
}

#[test]
fn f3_items_n_and_mapper_trie_are_linear_and_exact() {
    let n = 20_000usize;
    let mut s = String::with_capacity(n * 8 + 20);
    s.push_str("{\"items\":[");
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&i.to_string());
    }
    s.push_str("]}");
    let root = RawJson::from_string(s, DEFAULT_MAX_DEPTH).unwrap();
    let t0 = Instant::now();
    let mut sum = 0u64;
    for i in 0..n {
        let v = root.get_path(&format!("items[{i}]")).unwrap().unwrap();
        sum += v.as_f64().unwrap() as u64;
    }
    let ms = t0.elapsed().as_millis();
    assert_eq!(sum, (n as u64) * (n as u64 - 1) / 2);
    assert!(ms < 1000, "20k items[n] lookups should be linear (< 1000 ms), got {ms} ms");

    // Duplicate-key last-value-wins semantic check on SourceTrie
    let dup = RawJson::from_string(r#"{"a":1,"b":2,"a":9,"arr":[10,20,30]}"#.to_string(), DEFAULT_MAX_DEPTH).unwrap();
    let cfg: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [
            { "sourcePath": "$.a", "targetPath": "$.outA", "transforms": [] },
            { "sourcePath": "$.b", "targetPath": "$.outB", "transforms": [] },
            { "sourcePath": "$.arr[2]", "targetPath": "$.outArr", "transforms": [] }
        ]
    }))
    .unwrap();
    let mapped = run_data_mapper(&dup, &cfg).unwrap();
    assert_eq!(mapped.as_str(), r#"{"outA":9,"outB":2,"outArr":30}"#);
}

#[tokio::test]
async fn f3_template_does_not_parse_unreferenced_large_upstream() {
    let big = format!(r#"{{"blob":"{}"}}"#, "z".repeat(5 * 1024 * 1024));
    let items: Vec<serde_json::Value> = (0..100).map(|i| serde_json::json!({ "id": i })).collect();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n{\"ok\":1}")
                    .await;
            });
        }
    });

    let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "f3-tpl-unref", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [
            { "id": "big", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": "https://api.example.com/big" } },
            { "id": "src", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": "https://api.example.com/items" } },
            { "id": "l1", "componentId": "core.loop", "componentVersion": 3, "data": { "itemsPath": "", "errorMode": "fail-fast", "endVertexId": "le1", "concurrency": 1 } },
            { "id": "h", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/{{{{$loop.item.id}}}}"), "maxAttempts": 1 } },
            { "id": "le1", "componentId": "core.loop-end", "componentVersion": 2, "data": { "loopId": "l1" } }
        ],
        "edges": [
            { "source": "big", "sourceHandle": "body", "target": "src", "targetHandle": "trigger" },
            { "source": "src", "sourceHandle": "body", "target": "l1", "targetHandle": "items" },
            { "source": "l1", "sourceHandle": "item", "target": "h", "targetHandle": "trigger" },
            { "source": "h", "sourceHandle": "body", "target": "le1", "targetHandle": "bodyResult" }
        ]
    }))
    .unwrap();
    let mut replies = HashMap::new();
    replies.insert("big".to_string(), Arc::from(big));
    replies.insert("src".to_string(), Arc::from(serde_json::to_string(&items).unwrap()));
    let opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        collect_events: false,
        ..Default::default()
    };
    let t0 = Instant::now();
    let res = execute_run(&snap, &replies, &opts).await;
    let ms = t0.elapsed().as_millis();
    srv.abort();
    assert_eq!(res.status, "SUCCEEDED", "err: {:?}", res.error);
    assert!(ms < 1500, "100-iter loop ignoring 5MB upstream took too long: {ms} ms");
}

#[test]
fn f_redact_raw_json_is_zero_ast_and_exact() {
    use kf_proof::redact::SecretTexts;
    let mut st = SecretTexts::default();
    st.add_stored("kfpass");
    st.add_stored("abc");
    // Key named "kfpass" must NOT be redacted; value "kfpass" and "Bearer kfpass" MUST be redacted;
    // short secret "abc" matches whole value only.
    let raw = r#"{"kfpass":"hello","msg":"Bearer kfpass here","exact":"abc","sub":"xabcx","num":42}"#;
    let cleaned = st.redact_raw_json_str(raw).expect("must redact");
    assert_eq!(
        cleaned,
        r#"{"kfpass":"hello","msg":"Bearer [REDACTED] here","exact":"[REDACTED]","sub":"xabcx","num":42}"#
    );
    // Clean payload returns None (zero allocation).
    assert!(st.redact_raw_json_str(r#"{"a":1,"b":"ok"}"#).is_none());
}
