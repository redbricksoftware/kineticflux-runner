use kf_engine::js_sandbox::{
    run_js_transform, run_js_transform_with_budget, JS_SANDBOX_DEFAULT_SLOT_BYTES,
};
use kf_engine::memory_budget::MemoryBudget;
use kf_engine::raw_json::{parse_json_value_bounded, RawJson, RawJsonError, DEFAULT_MAX_DEPTH};
use std::sync::Arc;
use std::time::{Duration, Instant};

async fn accepted() -> usize {
    let v: Vec<_> = (0..60)
        .map(|_| {
            tokio::spawn(run_js_transform(
                "for (let i = 0; i < 3e5; i++); return 1",
                None,
                None,
                Some(3000),
                None,
                None,
            ))
        })
        .collect();
    let mut ok = 0;
    let mut other = std::collections::BTreeMap::new();
    for x in v {
        match x.await.unwrap() {
            Ok(_) => ok += 1,
            Err(e) => *other.entry(e.to_string()).or_insert(0) += 1,
        }
    }
    println!("QUEUE   others: {other:?}");
    ok
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_waiters_leave_the_queue() {
    run_js_transform("return 1", None, None, None, None, None)
        .await
        .unwrap();
    let before = accepted().await;
    println!("QUEUE before: {before} of 60 accepted");
    for round in 0..3 {
        let busy: Vec<_> = (0..8)
            .map(|_| {
                tokio::spawn(run_js_transform(
                    "for(;;);",
                    None,
                    None,
                    Some(400),
                    None,
                    None,
                ))
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let waiting: Vec<_> = (0..8)
            .map(|_| tokio::spawn(run_js_transform("return 1", None, None, None, None, None)))
            .collect();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let mut cut = 0;
        for w in &waiting {
            w.abort();
        }
        for w in waiting {
            if w.await.is_err() {
                cut += 1;
            }
        }
        for b in busy {
            let _ = b.await;
        }
        let after = accepted().await;
        println!("QUEUE after round {round} ({cut} dropped): {after} of 60 accepted");
        assert!(
            after >= 18,
            "queue lost slots after round {round}: before={before}, after={after}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_inflight_infinite_loop_frees_permit_promptly() {
    run_js_transform("return 1", None, None, None, None, None)
        .await
        .unwrap();

    // Launch an infinite loop with a long timeout (30s) and drop the future after 80ms.
    let t0 = Instant::now();
    let task = tokio::spawn(run_js_transform(
        "while (true) {}",
        None,
        None,
        Some(30_000),
        None,
        None,
    ));
    tokio::time::sleep(Duration::from_millis(80)).await;
    task.abort();
    let _ = task.await;

    // All 8 slots must still be available promptly (well below the 30s timeout).
    let futs: Vec<_> = (0..8)
        .map(|i| {
            tokio::spawn(async move {
                run_js_transform(&format!("return {i}"), None, None, Some(2000), None, None).await
            })
        })
        .collect();
    for (i, f) in futs.into_iter().enumerate() {
        let val = f.await.unwrap().expect("slot should stay usable after drop");
        assert_eq!(val, Some(serde_json::json!(i)));
    }
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "dropped infinite loop held slot too long: {:?}",
        t0.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_budget_serializes_two_64mb_qjs_calls() {
    run_js_transform("return 1", None, None, None, None, None)
        .await
        .unwrap();

    assert_eq!(JS_SANDBOX_DEFAULT_SLOT_BYTES, 64 * 1024 * 1024);
    let budget: Arc<MemoryBudget> = MemoryBudget::new(80 * 1024 * 1024);
    let r1 = budget.next_run_id();
    let r2 = budget.next_run_id();
    let _g1 = budget.register_run(r1);
    let _g2 = budget.register_run(r2);

    let b1 = Arc::clone(&budget);
    let b2 = Arc::clone(&budget);
    let t1 = tokio::spawn(async move {
        run_js_transform_with_budget(
            "for (let i = 0; i < 2e5; i++); return 11",
            None,
            None,
            Some(5000),
            Some(8),
            None,
            Some((b1, r1)),
        )
        .await
    });
    let t2 = tokio::spawn(async move {
        run_js_transform_with_budget(
            "for (let i = 0; i < 2e5; i++); return 22",
            None,
            None,
            Some(5000),
            Some(8),
            None,
            Some((b2, r2)),
        )
        .await
    });
    assert_eq!(t1.await.unwrap().unwrap(), Some(serde_json::json!(11)));
    assert_eq!(t2.await.unwrap().unwrap(), Some(serde_json::json!(22)));

    let peak = budget.peak_bytes();
    assert!(
        peak >= 64 * 1024 * 1024,
        "expected peak >= 64 MiB, got {peak}"
    );
    assert!(
        peak <= 80 * 1024 * 1024,
        "budget failed to serialize two 64 MiB calls: peak={peak}"
    );
    assert_eq!(budget.used_bytes(), 0, "memory lease leaked after completion");

    // Dropping an in-flight budgeted call must release its lease back to 0.
    let r3 = budget.next_run_id();
    let _g3 = budget.register_run(r3);
    let b3 = Arc::clone(&budget);
    let t3 = tokio::spawn(async move {
        run_js_transform_with_budget(
            "while (true) {}",
            None,
            None,
            Some(30_000),
            Some(8),
            None,
            Some((b3, r3)),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    t3.abort();
    let _ = t3.await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(budget.used_bytes(), 0, "memory lease leaked after drop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn json_nested_100k_refused_in_js_and_bounded_parser() {
    let mut oversized = String::with_capacity(200_001);
    for _ in 0..100_000 {
        oversized.push('[');
    }
    oversized.push('1');
    for _ in 0..100_000 {
        oversized.push(']');
    }

    assert_eq!(
        parse_json_value_bounded(&oversized, DEFAULT_MAX_DEPTH).unwrap_err(),
        RawJsonError::MaxDepthExceeded(512)
    );
    assert_eq!(
        RawJson::from_string(oversized.clone(), DEFAULT_MAX_DEPTH).unwrap_err(),
        RawJsonError::MaxDepthExceeded(512)
    );

    // Build a 100,000-level JSON string inside JS itself and return/parse it — must fail cleanly.
    let err = run_js_transform(
        "let s = '['.repeat(100000) + '1' + ']'.repeat(100000); return JSON.parse(s)",
        None,
        None,
        Some(2000),
        Some(8),
        None,
    )
    .await
    .expect_err("100k JS JSON.parse must fail cleanly");
    assert!(!err.is_unavailable(), "must not be retryable Worker error: {err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_budget_exceeded_js_step_is_retryable() {
    use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotEdge, SnapshotNode};
    use serde_json::json;
    use std::collections::HashMap;

    kf_engine::js_sandbox::warm_js_sandbox()
        .await
        .expect("warm js sandbox");

    // 32 MiB budget < 64 MiB QuickJS slot -> MemoryBudgetError::Exceeded.
    let budget = MemoryBudget::new(32 * 1024 * 1024);
    let snap = RunSnapshot {
        run_id: "r1h-budget-retry".to_string(),
        organization_id: Some("org-r1h".to_string()),
        nodes: vec![
            SnapshotNode {
                id: "trig".to_string(),
                component_id: "generic.webhook_trigger".to_string(),
                component_version: json!(1),
                data: json!({ "samplePayload": "{}" }),
            },
            SnapshotNode {
                id: "map1".to_string(),
                component_id: "core.data-mapper".to_string(),
                component_version: json!(6),
                data: json!({
                    "config": {
                        "mode": "manual",
                        "source": { "kind": "manual", "inferred": { "kind": "object", "fields": {}, "optional": false } },
                        "target": { "kind": "manual", "inferred": { "kind": "object", "fields": {}, "optional": false } },
                        "mappings": [{
                            "scope": "$",
                            "sourcePath": "$",
                            "targetPath": "$.out",
                            "transforms": [{ "kind": "js", "source": "return 1" }]
                        }],
                        "dynamicFields": [],
                        "outputMode": "single",
                        "errorMode": "fail",
                        "cacheMode": "always"
                    }
                }),
            },
        ],
        edges: vec![SnapshotEdge {
            source: "trig".to_string(),
            source_handle: "body".to_string(),
            target: "map1".to_string(),
            target_handle: "source".to_string(),
            kind: None,
        }],
        inputs: HashMap::from([("trig".to_string(), json!({ "body": { "x": 1 } }))]),
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: Vec::new(),
        secret_outputs: HashMap::new(),
    };
    let opts = EngineOptions {
        memory_budget: Some(budget),
        ..EngineOptions::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "FAILED");
    assert_eq!(res.failures.len(), 1);
    assert!(
        res.failures[0].message.contains("memory budget exceeded"),
        "unexpected error: {}",
        res.failures[0].message
    );
    assert!(
        res.failures[0].retryable,
        "MemoryBudgetError::Exceeded on JS step must be retryable so handler retries the run"
    );
}
