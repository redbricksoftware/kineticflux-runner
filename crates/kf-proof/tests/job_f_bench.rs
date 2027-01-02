use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;

use kf_proof::components::data_mapper::{run_data_mapper, DataMapperConfig};
use kf_proof::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_proof::raw_json::{RawJson, DEFAULT_MAX_DEPTH};

fn current_rss_mb() -> f64 {
    let pid = std::process::id().to_string();
    let out = Command::new("ps").args(["-o", "rss=", "-p", &pid]).output();
    if let Ok(o) = out {
        let s = String::from_utf8_lossy(&o.stdout);
        if let Ok(kb) = s.trim().parse::<f64>() {
            return kb / 1024.0;
        }
    }
    0.0
}

fn make_50mb_payload(idx: usize) -> String {
    let pad_len = 50 * 1024 * 1024 - 64;
    let mut s = String::with_capacity(pad_len + 80);
    s.push_str(r#"{"id":"rec-"#);
    s.push_str(&idx.to_string());
    s.push_str(r#"","payload":""#);
    s.extend(std::iter::repeat('x').take(pad_len));
    s.push_str(r#""}"#);
    s
}

#[test]
#[ignore]
fn bench_f1_retention_20x50m() {
    let rss_start = current_rss_mb();
    let t0 = Instant::now();
    let mut kept: Vec<RawJson> = Vec::with_capacity(20);
    for i in 0..20 {
        let txt = make_50mb_payload(i);
        let root = RawJson::from_string(txt, DEFAULT_MAX_DEPTH).unwrap();
        let id = root.get_field("id").unwrap().unwrap();
        kept.push(id);
        drop(root);
    }
    let rss_after = current_rss_mb();
    let total_slice_bytes: usize = kept.iter().map(|v| v.byte_len()).sum();
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "F1 20x50MB kept_ids={} total_slice_bytes={} rss_start_mb={:.1} rss_after_mb={:.1} elapsed_ms={:.1}",
        kept.len(),
        total_slice_bytes,
        rss_start,
        rss_after,
        ms
    );
    drop(kept);
    let rss_dropped = current_rss_mb();
    println!("F1 after_drop rss_mb={:.1}", rss_dropped);
}

fn make_100k_records() -> String {
    let mut s = String::with_capacity(55 * 1024 * 1024);
    s.push('[');
    for i in 0..100_000 {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"k0\":{},\"k1\":\"val-{i}\",\"k2\":true,\"k3\":1.5,\"k4\":\"a\",\"k5\":\"b\",\"k6\":\"c\",\"k7\":\"d\",\"k8\":\"e\",\"k9\":\"f\",\"k10\":\"g\",\"k11\":\"h\",\"k12\":\"i\",\"k13\":\"j\",\"k14\":\"k\",\"k15\":\"l\",\"k16\":\"m\",\"k17\":\"n\",\"k18\":\"o\",\"k19\":\"p\",\"k20\":\"q\",\"k21\":\"r\",\"k22\":\"s\",\"k23\":\"t\",\"k24\":\"u\",\"k25\":\"v\",\"k26\":\"w\",\"k27\":\"x\",\"k28\":\"y\",\"k29\":\"z\",\"nested\":{{\"city\":\"NYC\",\"zip\":\"10001\"}},\"items\":[{{\"n\":0}},{{\"n\":1}},{{\"n\":2}},{{\"n\":3}},{{\"n\":4}},{{\"n\":5}},{{\"n\":6}},{{\"n\":7}},{{\"n\":8}},{{\"n\":9}}]}}",
            i
        ));
    }
    s.push(']');
    s
}

#[test]
#[ignore]
fn bench_f3_mapper_100k_30() {
    let text = make_100k_records();
    let input_bytes = text.len();
    let root = RawJson::from_string(text, DEFAULT_MAX_DEPTH).unwrap();
    let mut mappings = Vec::new();
    for i in 0..27 {
        mappings.push(serde_json::json!({
            "sourcePath": format!("$.k{i}"),
            "targetPath": format!("$.out{i}"),
            "transforms": []
        }));
    }
    mappings.push(serde_json::json!({
        "sourcePath": "$.nested.city",
        "targetPath": "$.city",
        "transforms": []
    }));
    mappings.push(serde_json::json!({
        "sourcePath": "$.nested.zip",
        "targetPath": "$.zip",
        "transforms": []
    }));
    mappings.push(serde_json::json!({
        "sourcePath": "$.items[9].n",
        "targetPath": "$.lastItem",
        "transforms": []
    }));
    let cfg: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": mappings
    }))
    .unwrap();
    let rss_before = current_rss_mb();
    let t0 = Instant::now();
    let out = run_data_mapper(&root, &cfg).unwrap();
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let rss_after = current_rss_mb();
    println!(
        "F3 mapper 100k x 30: input_bytes={} output_bytes={} elapsed_ms={:.1} rss_before_mb={:.1} rss_after_mb={:.1}",
        input_bytes,
        out.byte_len(),
        ms,
        rss_before,
        rss_after
    );
}

#[test]
#[ignore]
fn bench_f3_items_index_scan() {
    let n = std::env::var("F3_N")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(10_000);
    let mut s = String::with_capacity(n * 12 + 20);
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
        let p = format!("items[{i}]");
        let v = root.get_path(&p).unwrap().unwrap();
        sum += v.as_f64().unwrap() as u64;
    }
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let expected = (n as u64) * (n as u64 - 1) / 2;
    assert_eq!(sum, expected);
    println!("F3 items[0..{n}] get_path scan: elapsed_ms={ms:.1} sum={sum}");
}

#[tokio::test]
#[ignore]
async fn bench_f3_template_unreferenced_upstream() {
    // 10 MB unreferenced upstream output + 200-iteration loop using only {{$loop.item.id}}
    let mut big = String::with_capacity(10 * 1024 * 1024 + 32);
    big.push_str(r#"{"blob":""#);
    big.extend(std::iter::repeat('z').take(10 * 1024 * 1024));
    big.push_str(r#""}"#);

    let items: Vec<serde_json::Value> = (0..200).map(|i| serde_json::json!({ "id": i })).collect();
    let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "f3-tpl-bench",
        "nodes": [
            { "id": "big", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": "https://api.example.com/big" } },
            { "id": "src", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": "https://api.example.com/items" } },
            { "id": "l1", "componentId": "core.loop", "componentVersion": 3, "data": { "itemsPath": "", "errorMode": "fail-fast", "endVertexId": "le1", "concurrency": 1 } },
            { "id": "h", "componentId": "core.halt", "componentVersion": 2, "data": { "reason": "item-{{$loop.item.id}}" } },
            { "id": "eh", "componentId": "core.error-handler", "componentVersion": 1, "data": { "fallbackValue": "ok" } },
            { "id": "le1", "componentId": "core.loop-end", "componentVersion": 2, "data": { "loopId": "l1" } }
        ],
        "edges": [
            { "source": "big", "sourceHandle": "body", "target": "src", "targetHandle": "trigger" },
            { "source": "src", "sourceHandle": "body", "target": "l1", "targetHandle": "items" },
            { "source": "l1", "sourceHandle": "item", "target": "h", "targetHandle": "trigger" },
            { "source": "h", "sourceHandle": "__error__", "target": "eh", "targetHandle": "caughtError", "kind": "ERROR" },
            { "source": "eh", "sourceHandle": "recoveredValue", "target": "le1", "targetHandle": "bodyResult" }
        ]
    }))
    .unwrap();
    // Wait: use core.if-then-split inside loop (does not halt) so all 200 iterations resolve template!
    let snap2: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "f3-tpl-bench",
        "nodes": [
            { "id": "big", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": "https://api.example.com/big" } },
            { "id": "src", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": "https://api.example.com/items" } },
            { "id": "l1", "componentId": "core.loop", "componentVersion": 3, "data": { "itemsPath": "", "errorMode": "fail-fast", "endVertexId": "le1", "concurrency": 1 } },
            { "id": "s1", "componentId": "core.if-then-split", "componentVersion": 2, "data": { "predicate": { "field": "id", "operator": "eq", "value": "{{$loop.item.id}}" } } },
            { "id": "le1", "componentId": "core.loop-end", "componentVersion": 2, "data": { "loopId": "l1" } }
        ],
        "edges": [
            { "source": "big", "sourceHandle": "body", "target": "src", "targetHandle": "trigger" },
            { "source": "src", "sourceHandle": "body", "target": "l1", "targetHandle": "items" },
            { "source": "l1", "sourceHandle": "item", "target": "s1", "targetHandle": "item" },
            { "source": "s1", "sourceHandle": "then", "target": "le1", "targetHandle": "bodyResult" },
            { "source": "s1", "sourceHandle": "else", "target": "le1", "targetHandle": "bodyResult" }
        ]
    }))
    .unwrap();
    let _ = snap;
    let mut replies = HashMap::new();
    replies.insert("big".to_string(), Arc::from(big));
    replies.insert("src".to_string(), Arc::from(serde_json::to_string(&items).unwrap()));
    let opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        collect_events: false,
        clock: Arc::new(|| "2026-12-30T15:04:05.678Z".to_string()),
        ..Default::default()
    };
    let t0 = Instant::now();
    let res = execute_run(&snap2, &replies, &opts).await;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(res.status, "SUCCEEDED", "err: {:?}", res.error);
    println!("F3 template 200-iter w/ 10MB unref upstream: elapsed_ms={ms:.1}");
}
