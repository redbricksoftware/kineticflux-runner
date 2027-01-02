use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kf_proof::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_proof::memory_budget::MemoryBudget;
use tokio::sync::watch;

#[derive(Default)]
struct MixCounters {
    runs_started: AtomicU64,
    runs_finished: AtomicU64,
    runs_ok: AtomicU64,
    runs_failed: AtomicU64,
    runs_cancelled: AtomicU64,
    runs_budget_rejected: AtomicU64,
    ok_by_kind: Mutex<BTreeMap<String, u64>>,
    failures_by_kind: Mutex<BTreeMap<String, u64>>,
    sample_err_by_kind: Mutex<BTreeMap<String, String>>,
    latencies_us: Mutex<Vec<u64>>,
}

impl MixCounters {
    fn record_latency_us(&self, us: u64) {
        self.latencies_us.lock().unwrap().push(us);
    }

    fn latency_summary(&self) -> serde_json::Value {
        let mut vals = self.latencies_us.lock().unwrap().clone();
        if vals.is_empty() {
            return serde_json::json!({ "n": 0, "p50Ms": 0.0, "p95Ms": 0.0, "p99Ms": 0.0, "maxMs": 0.0 });
        }
        vals.sort_unstable();
        let pct = |p: f64| -> f64 {
            let idx = ((vals.len() as f64 - 1.0) * p).round().clamp(0.0, (vals.len() - 1) as f64) as usize;
            (vals[idx] as f64 / 1000.0 * 100.0).round() / 100.0
        };
        serde_json::json!({
            "n": vals.len(),
            "p50Ms": pct(0.50),
            "p95Ms": pct(0.95),
            "p99Ms": pct(0.99),
            "maxMs": (vals[vals.len() - 1] as f64 / 1000.0 * 100.0).round() / 100.0,
        })
    }
    fn inc_started(&self) {
        self.runs_started.fetch_add(1, Ordering::Relaxed);
    }

    fn inc_ok(&self, kind: u64) {
        self.runs_finished.fetch_add(1, Ordering::Relaxed);
        self.runs_ok.fetch_add(1, Ordering::Relaxed);
        *self.ok_by_kind.lock().unwrap().entry(format!("k{kind}")).or_insert(0) += 1;
    }

    fn inc_fail(&self, kind: u64, bucket: &str, msg: &str) {
        self.runs_finished.fetch_add(1, Ordering::Relaxed);
        self.runs_failed.fetch_add(1, Ordering::Relaxed);
        let key = format!("k{kind}:{bucket}");
        *self.failures_by_kind.lock().unwrap().entry(key.clone()).or_insert(0) += 1;
        let mut samples = self.sample_err_by_kind.lock().unwrap();
        samples.entry(key).or_insert_with(|| msg.chars().take(140).collect());
    }

    fn inc_cancel(&self, kind: u64) {
        self.runs_finished.fetch_add(1, Ordering::Relaxed);
        self.runs_cancelled.fetch_add(1, Ordering::Relaxed);
        *self.failures_by_kind.lock().unwrap().entry(format!("k{kind}:cancelled")).or_insert(0) += 1;
    }

    fn inc_budget(&self, kind: u64, msg: &str) {
        self.runs_finished.fetch_add(1, Ordering::Relaxed);
        self.runs_budget_rejected.fetch_add(1, Ordering::Relaxed);
        let key = format!("k{kind}:budget_rejected");
        *self.failures_by_kind.lock().unwrap().entry(key.clone()).or_insert(0) += 1;
        self.sample_err_by_kind
            .lock()
            .unwrap()
            .entry(key)
            .or_insert_with(|| msg.chars().take(140).collect());
    }
}

fn classify_failure(err_text: &str) -> &'static str {
    let s = err_text.to_ascii_lowercase();
    if s.contains("exceed") && (s.contains("byte") || s.contains("mb") || s.contains("size") || s.contains("limit")) {
        "response_too_large"
    } else if s.contains("500") || s.contains("boom") {
        "http_500"
    } else if s.contains("cut") || s.contains("closed") || s.contains("terminated") || s.contains("econnreset") || s.contains("socket") || s.contains("eof") || s.contains("connection reset") || s.contains("broken pipe") {
        "cut_or_transport"
    } else if s.contains("timeout") || s.contains("timed out") || s.contains("abort") {
        "timeout"
    } else if s.contains("postgres") || s.contains("database") || s.contains("sql") {
        "db_error"
    } else {
        "other"
    }
}

fn read_cpu_stat() -> (u64, u64, u64) {
    let Ok(txt) = std::fs::read_to_string("/sys/fs/cgroup/cpu.stat") else {
        return (0, 0, 0);
    };
    let mut usage = 0u64;
    let mut user = 0u64;
    let mut system = 0u64;
    for line in txt.lines() {
        let mut it = line.split_whitespace();
        if let (Some(k), Some(v)) = (it.next(), it.next()) {
            if let Ok(n) = v.parse::<u64>() {
                match k {
                    "usage_usec" => usage = n,
                    "user_usec" => user = n,
                    "system_usec" => system = n,
                    _ => {}
                }
            }
        }
    }
    (usage, user, system)
}

fn make_rng(seed: u64) -> impl FnMut() -> u64 {
    let mut s = seed ^ 0x9e3779b97f4a7c15;
    move || {
        s = s.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
}

fn build_snapshot(kind: u64, run_id: String, base: &str, pg_host: Option<&str>, profile: &str) -> (RunSnapshot, bool, Option<u64>, bool) {
    // Returns: (snapshot, parallel_branches, run_timeout_ms, collect_events)
    let fair = profile == "fair" || profile == "small";
    let sz = if fair { "9m" } else { "10m" };
    let item_path = if profile == "small" { "item-small" } else { "item" };
    let mut creds = HashMap::new();
    if let Some(pgh) = pg_host {
        let mut pg = HashMap::new();
        pg.insert("host".to_string(), pgh.to_string());
        pg.insert("port".to_string(), "5432".to_string());
        pg.insert("database".to_string(), "kfdb".to_string());
        pg.insert("user".to_string(), "kfuser".to_string());
        pg.insert("password".to_string(), "kfpass".to_string());
        pg.insert("ssl".to_string(), "false".to_string());
        creds.insert("pg".to_string(), pg);
    }

    let (val, parallel, timeout_ms, collect_events) = match kind {
        0 => (
            serde_json::json!({
                "nodes": [
                    { "id": "h", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/shape/ordinary/{sz}"), "maxAttempts": 1 } },
                    { "id": "m", "componentId": "core.data-mapper", "componentVersion": 6, "data": { "config": {
                        "target": { "inferred": { "kind": "object", "fields": {} } },
                        "mappings": [
                            { "scope": "$", "sourcePath": "$.id", "targetPath": "$.id", "transforms": [] },
                            { "scope": "$", "sourcePath": "$.name", "targetPath": "$.name", "transforms": [] },
                            { "scope": "$", "sourcePath": "$.active", "targetPath": "$.active", "transforms": [] },
                            { "scope": "$", "sourcePath": "$.score", "targetPath": "$.score", "transforms": [] },
                            { "scope": "$", "sourcePath": "$.nested.city", "targetPath": "$.city", "transforms": [] },
                            { "scope": "$", "sourcePath": "$.nested.zip", "targetPath": "$.zip", "transforms": [] }
                        ]
                    }}}
                ],
                "edges": [{ "source": "h", "sourceHandle": "body", "target": "m", "targetHandle": "source" }]
            }),
            false,
            None,
            true,
        ),
        1 => (
            serde_json::json!({
                "nodes": [
                    { "id": "h", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/shape/ordinary/50m"), "maxAttempts": 1 } },
                    { "id": "s", "componentId": "core.if-then-split", "componentVersion": 2, "data": { "predicate": { "field": "missing", "operator": "exists" } } }
                ],
                "edges": [{ "source": "h", "sourceHandle": "body", "target": "s", "targetHandle": "data" }]
            }),
            false,
            None,
            true,
        ),
        2 => (
            serde_json::json!({
                "nodes": [{ "id": "h", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/shape/empty/{sz}"), "maxAttempts": 1 } }],
                "edges": []
            }),
            false,
            None,
            true,
        ),
        3 => (
            serde_json::json!({
                "nodes": [{ "id": "h", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/shape/numkey/{sz}"), "maxAttempts": 1 } }],
                "edges": []
            }),
            false,
            None,
            true,
        ),
        4 => (
            serde_json::json!({
                "nodes": [{ "id": "h", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/shape/nested/{sz}"), "maxAttempts": 1 } }],
                "edges": []
            }),
            false,
            None,
            true,
        ),
        5 => {
            let (u1, u2) = if fair {
                (format!("{base}/plain/ordinary/1m"), format!("{base}/plain/ordinary/1m"))
            } else {
                (format!("{base}/gz/ordinary/1m"), format!("{base}/br/ordinary/1m"))
            };
            (
                serde_json::json!({
                    "nodes": [
                        { "id": "g", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": u1, "maxAttempts": 1 } },
                        { "id": "b", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": u2, "maxAttempts": 1 } }
                    ],
                    "edges": []
                }),
                true,
                None,
                true,
            )
        }
        6 => (
            // F1 small-slice detachment under concurrent loop: 10 × 9 MB (fair) or 10 MB (f5), keeping only $.id
            serde_json::json!({
                "nodes": [
                    { "id": "src", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/loop/items10"), "maxAttempts": 1 } },
                    { "id": "l1", "componentId": "core.loop", "componentVersion": 3, "data": { "itemsPath": "", "errorMode": "continue", "endVertexId": "le1", "concurrency": 4 } },
                    { "id": "h", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/extract/{sz}"), "maxAttempts": 1 } },
                    { "id": "m", "componentId": "core.data-mapper", "componentVersion": 6, "data": { "config": { "target": { "inferred": { "kind": "object", "fields": {} } }, "mappings": [{ "scope": "$", "sourcePath": "$.id", "targetPath": "$.id", "transforms": [] }] } } },
                    { "id": "le1", "componentId": "core.loop-end", "componentVersion": 2, "data": { "loopId": "l1" } }
                ],
                "edges": [
                    { "source": "src", "sourceHandle": "body", "target": "l1", "targetHandle": "items" },
                    { "source": "l1", "sourceHandle": "item", "target": "h", "targetHandle": "trigger" },
                    { "source": "h", "sourceHandle": "body", "target": "m", "targetHandle": "source" },
                    { "source": "m", "sourceHandle": "result", "target": "le1", "targetHandle": "bodyResult" }
                ]
            }),
            false,
            None,
            true,
        ),
        7 => (
            serde_json::json!({
                "nodes": [
                    { "id": "src", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/loop/items"), "maxAttempts": 1 } },
                    { "id": "l1", "componentId": "core.loop", "componentVersion": 3, "data": { "itemsPath": "", "errorMode": "continue", "endVertexId": "le1", "concurrency": 10 } },
                    { "id": "h", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/loop/{item_path}/{{{{$loop.item.id}}}}"), "maxAttempts": 1 } },
                    { "id": "le1", "componentId": "core.loop-end", "componentVersion": 2, "data": { "loopId": "l1" } }
                ],
                "edges": [
                    { "source": "src", "sourceHandle": "body", "target": "l1", "targetHandle": "items" },
                    { "source": "l1", "sourceHandle": "item", "target": "h", "targetHandle": "trigger" },
                    { "source": "h", "sourceHandle": "body", "target": "le1", "targetHandle": "bodyResult" }
                ]
            }),
            false,
            None,
            true,
        ),
        8 => (
            serde_json::json!({
                "nodes": [
                    { "id": "l", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/merge/l"), "maxAttempts": 1 } },
                    { "id": "r", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/merge/r"), "maxAttempts": 1 } },
                    { "id": "m", "componentId": "core.merge", "componentVersion": 1, "data": { "mode": "full", "leftKey": "id", "rightKey": "id" } },
                    { "id": "ret", "componentId": "core.flow_return", "componentVersion": 2, "data": { "__fields": [{ "name": "rows", "type": "array", "required": true }] } }
                ],
                "edges": [
                    { "source": "l", "sourceHandle": "body", "target": "m", "targetHandle": "left" },
                    { "source": "r", "sourceHandle": "body", "target": "m", "targetHandle": "right" },
                    { "source": "m", "sourceHandle": "merged", "target": "ret", "targetHandle": "rows" }
                ]
            }),
            false,
            None,
            true,
        ),
        9 => {
            if fair {
                (
                    serde_json::json!({
                        "secrets": ["KFTEST_MIX_SECRET_42"],
                        "nodes": [
                            { "id": "s", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/secret"), "maxAttempts": 1 } },
                            { "id": "h", "componentId": "core.halt", "componentVersion": 2, "data": { "reason": "{{s.body.tok}}" } }
                        ],
                        "edges": [
                            { "source": "s", "sourceHandle": "body", "target": "h", "targetHandle": "trigger" }
                        ]
                    }),
                    false,
                    None,
                    true,
                )
            } else {
                (
                    serde_json::json!({
                        "secrets": ["KFTEST_MIX_SECRET_42"],
                        "nodes": [
                            { "id": "s", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/secret"), "maxAttempts": 1 } },
                            { "id": "h", "componentId": "core.halt", "componentVersion": 2, "data": { "reason": "done" } }
                        ],
                        "edges": [{ "source": "s", "sourceHandle": "body", "target": "h", "targetHandle": "reason" }]
                    }),
                    false,
                    None,
                    true,
                )
            }
        }
        10 => (
            serde_json::json!({
                "nodes": [
                    { "id": "e", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/status500"), "maxAttempts": 1 } },
                    { "id": "eh", "componentId": "core.error-handler", "componentVersion": 1, "data": { "fallbackValue": { "recovered": true } } },
                    { "id": "cut", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "POST", "url": format!("{base}/cut"), "maxAttempts": 2 } }
                ],
                "edges": [{ "source": "e", "sourceHandle": "__error__", "target": "eh", "targetHandle": "caughtError", "kind": "ERROR" }]
            }),
            false,
            None,
            true,
        ),
        11 => (
            serde_json::json!({
                "nodes": [
                    { "id": "slow", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "method": "GET", "url": format!("{base}/slow"), "maxAttempts": 1 } }
                ],
                "edges": []
            }),
            false,
            Some(150),
            true,
        ),
        _ => (
            serde_json::json!({
                "nodes": [{
                    "id": "pg",
                    "componentId": "core.database-query",
                    "componentVersion": 7,
                    "data": {
                        "connectorInstanceId": "pg",
                        "operation": "query",
                        "sql": "SELECT generate_series(1, 500) AS id, repeat('p', 64) AS pad"
                    }
                }],
                "edges": []
            }),
            false,
            None,
            true,
        ),
    };

    let mut snap_obj = val;
    snap_obj["runId"] = serde_json::Value::String(run_id);
    snap_obj["organizationId"] = serde_json::Value::String("org-m1".to_string());
    if !creds.is_empty() {
        snap_obj["creds"] = serde_json::to_value(creds).unwrap();
    }
    let snap: RunSnapshot = serde_json::from_value(snap_obj).expect("valid mix snapshot");
    (snap, parallel, timeout_ms, collect_events)
}

fn read_proc_kb(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with(key))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

fn read_cgroup_bytes(paths: &[&str]) -> u64 {
    for p in paths {
        if let Ok(t) = std::fs::read_to_string(p) {
            if let Ok(v) = t.trim().parse::<u64>() {
                if v < (1u64 << 60) {
                    return v;
                }
            }
        }
    }
    0
}

fn write_state(state_file: Option<&str>, counters: &MixCounters) {
    let Some(path) = state_file else { return };
    let payload = serde_json::json!({
        "runsStarted": counters.runs_started.load(Ordering::Relaxed),
        "runsFinished": counters.runs_finished.load(Ordering::Relaxed),
        "runsOk": counters.runs_ok.load(Ordering::Relaxed),
        "runsFailed": counters.runs_failed.load(Ordering::Relaxed),
        "runsCancelled": counters.runs_cancelled.load(Ordering::Relaxed),
        "runsBudgetRejected": counters.runs_budget_rejected.load(Ordering::Relaxed),
        "okByKind": counters.ok_by_kind.lock().unwrap().clone(),
        "failuresByKind": counters.failures_by_kind.lock().unwrap().clone(),
        "sampleErrByKind": counters.sample_err_by_kind.lock().unwrap().clone(),
    });
    let tmp = format!("{path}.tmp");
    if std::fs::write(&tmp, payload.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn emit_report(phase: &str, elapsed_s: f64, budget: &MemoryBudget, counters: &MixCounters, cpu_start: (u64, u64, u64), state_file: Option<&str>) {
    let rss_mb = (read_proc_kb("VmRSS:") as f64 / 1024.0 * 10.0).round() / 10.0;
    let hwm_mb = (read_proc_kb("VmHWM:") as f64 / 1024.0 * 10.0).round() / 10.0;
    let threads = read_proc_kb("Threads:");
    let cg_cur = read_cgroup_bytes(&[
        "/sys/fs/cgroup/memory.current",
        "/sys/fs/cgroup/memory/memory.usage_in_bytes",
    ]);
    let cg_peak = read_cgroup_bytes(&[
        "/sys/fs/cgroup/memory.peak",
        "/sys/fs/cgroup/memory/memory.max_usage_in_bytes",
    ]);
    let cpu_now = read_cpu_stat();
    let line = serde_json::json!({
        "phase": phase,
        "elapsedS": (elapsed_s * 10.0).round() / 10.0,
        "threads": threads,
        "runsStarted": counters.runs_started.load(Ordering::Relaxed),
        "runsFinished": counters.runs_finished.load(Ordering::Relaxed),
        "runsOk": counters.runs_ok.load(Ordering::Relaxed),
        "runsFailed": counters.runs_failed.load(Ordering::Relaxed),
        "runsCancelled": counters.runs_cancelled.load(Ordering::Relaxed),
        "runsBudgetRejected": counters.runs_budget_rejected.load(Ordering::Relaxed),
        "okByKind": counters.ok_by_kind.lock().unwrap().clone(),
        "failuresByKind": counters.failures_by_kind.lock().unwrap().clone(),
        "sampleErrByKind": counters.sample_err_by_kind.lock().unwrap().clone(),
        "budgetUsedMb": (budget.used_bytes() as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        "budgetPeakMb": (budget.peak_bytes() as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        "budgetLimitMb": (budget.limit_bytes() as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        "vmRssMb": rss_mb,
        "vmHwmMb": hwm_mb,
        "cgroupCurrentMb": (cg_cur as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        "cgroupPeakMb": (cg_peak as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        "cpuUsageUsec": cpu_now.0.saturating_sub(cpu_start.0),
        "cpuUserUsec": cpu_now.1.saturating_sub(cpu_start.1),
        "cpuSystemUsec": cpu_now.2.saturating_sub(cpu_start.2),
        "latency": if matches!(phase, "post-mix" | "final") { counters.latency_summary() } else { serde_json::Value::Null },
    });
    println!("{line}");
    write_state(state_file, counters);
}

#[allow(clippy::too_many_arguments)]
pub async fn run_mix(
    server_url: String,
    pg_host: Option<String>,
    duration_s: u64,
    rest_s: u64,
    concurrency: usize,
    memory_budget_mb: Option<usize>,
    report_interval_s: u64,
    seed: u64,
    profile: String,
    max_response_bytes: usize,
    single_kind: Option<u64>,
    state_file: Option<String>,
    target_rps: Option<f64>,
) {
    let base = server_url.trim_end_matches('/').to_string();
    let budget = MemoryBudget::from_cgroup_or_mb(memory_budget_mb);
    let empty_replies: Arc<HashMap<String, Arc<str>>> = Arc::new(HashMap::new());

    if let Some(kind) = single_kind {
        let (snap, parallel, timeout_ms, collect_events) =
            build_snapshot(kind, format!("preflight-{profile}-k{kind}"), &base, pg_host.as_deref(), &profile);
        let (_tx, rx) = watch::channel(false);
        let opts = EngineOptions {
            allow_insecure_http: true,
            allow_private_ips: true,
            max_response_bytes,
            collect_events,
            parallel_branches: parallel,
            run_timeout_ms: timeout_ms,
            cancel_rx: Some(rx),
            memory_budget: Some(Arc::clone(&budget)),
            ..Default::default()
        };
        let res = execute_run(&snap, &empty_replies, &opts).await;
        let mut summary = serde_json::Map::new();
        for (nid, handles) in &res.outputs {
            let mut hmap = serde_json::Map::new();
            for (hname, raw) in handles {
                let desc = match raw.kind() {
                    kf_proof::raw_json::JsonKind::Array => format!("array[{}]", raw.array_len().ok().flatten().unwrap_or(0)),
                    kf_proof::raw_json::JsonKind::Object => {
                        if let Ok(Some(rows)) = raw.get_field("rows") {
                            if let Ok(Some(n)) = rows.array_len() {
                                format!("obj(rows[{n}])")
                            } else {
                                format!("obj({}B)", raw.byte_len())
                            }
                        } else if let Ok(Some(items)) = raw.get_field("results") {
                            if let Ok(Some(n)) = items.array_len() {
                                format!("obj(results[{n}])")
                            } else {
                                format!("obj({}B)", raw.byte_len())
                            }
                        } else {
                            format!("obj({}B)", raw.byte_len())
                        }
                    }
                    _ => format!("{}B", raw.byte_len()),
                };
                hmap.insert(hname.clone(), serde_json::Value::String(desc));
            }
            summary.insert(nid.clone(), serde_json::Value::Object(hmap));
        }
        let out = serde_json::json!({
            "profile": profile,
            "kind": kind,
            "status": res.status,
            "error": res.error,
            "maxResponseBytes": max_response_bytes,
            "eventCount": res.events.len(),
            "outputSummary": summary,
            "hasSecretLeak": serde_json::to_string(&res.events).unwrap_or_default().contains("KFTEST_MIX_SECRET_42"),
        });
        println!("{out}");
        return;
    }

    let counters = Arc::new(MixCounters::default());
    let stop = Arc::new(AtomicBool::new(false));
    let next_seq = Arc::new(AtomicU64::new(0));
    let cpu_start = read_cpu_stat();
    let t0 = Instant::now();
    let kinds_count: u64 = if pg_host.is_some() { 13 } else { 12 };

    emit_report("start", 0.0, &budget, &counters, cpu_start, state_file.as_deref());

    let active_deadline = t0 + Duration::from_secs(duration_s);
    let conc = concurrency.max(1);
    let pacer: Option<Arc<Mutex<Instant>>> = target_rps
        .filter(|&r| r > 0.0)
        .map(|_| Arc::new(Mutex::new(t0)));
    let pace_step = target_rps
        .filter(|&r| r > 0.0)
        .map(|r| Duration::from_secs_f64(1.0 / r));
    let mut workers = Vec::with_capacity(conc);

    for wid in 0..conc {
        let base_c = base.clone();
        let pg_c = pg_host.clone();
        let prof_c = profile.clone();
        let b_c = Arc::clone(&budget);
        let c_c = Arc::clone(&counters);
        let stop_c = Arc::clone(&stop);
        let seq_c = Arc::clone(&next_seq);
        let rep_c = Arc::clone(&empty_replies);
        let pacer_c = pacer.clone();
        workers.push(tokio::spawn(async move {
            let mut rng = make_rng(seed ^ (wid as u64 + 1).wrapping_mul(0x517cc1b727220a95));
            while Instant::now() < active_deadline && !stop_c.load(Ordering::Relaxed) {
                if let (Some(p), Some(step)) = (&pacer_c, pace_step) {
                    let slot = {
                        let mut next = p.lock().unwrap();
                        let s = *next;
                        *next = s + step;
                        s
                    };
                    if slot >= active_deadline {
                        break;
                    }
                    let now = Instant::now();
                    if slot > now {
                        tokio::time::sleep(slot - now).await;
                    }
                    if Instant::now() >= active_deadline || stop_c.load(Ordering::Relaxed) {
                        break;
                    }
                }
                let seq = seq_c.fetch_add(1, Ordering::Relaxed);
                let r = rng() % 100;
                let kind = match prof_c.as_str() {
                    "small" => {
                        if r < 30 { 7 }
                        else if r < 50 { 8 }
                        else if r < 65 { 9 }
                        else if r < 80 { 10 }
                        else if kinds_count > 12 { 12 }
                        else { 7 }
                    }
                    "fair" => {
                        if r < 16 { 0 }
                        else if r < 24 { 2 }
                        else if r < 32 { 3 }
                        else if r < 40 { 4 }
                        else if r < 51 { 5 }
                        else if r < 61 { 6 }
                        else if r < 71 { 7 }
                        else if r < 79 { 8 }
                        else if r < 86 { 9 }
                        else if r < 91 { 10 }
                        else if r < 95 { 11 }
                        else if kinds_count > 12 { 12 }
                        else { 0 }
                    }
                    _ => {
                        if r < 14 { 0 }
                        else if r < 24 { 1 }
                        else if r < 31 { 2 }
                        else if r < 38 { 3 }
                        else if r < 45 { 4 }
                        else if r < 55 { 5 }
                        else if r < 64 { 6 }
                        else if r < 73 { 7 }
                        else if r < 80 { 8 }
                        else if r < 86 { 9 }
                        else if r < 91 { 10 }
                        else if r < 95 { 11 }
                        else if kinds_count > 12 { 12 }
                        else { seq % 12 }
                    }
                };

                let (snap, parallel, timeout_ms, collect_events) =
                    build_snapshot(kind, format!("mix-{seq}"), &base_c, pg_c.as_deref(), &prof_c);
                let (_tx, rx) = watch::channel(false);
                let opts = EngineOptions {
                    allow_insecure_http: true,
                    allow_private_ips: true,
                    max_response_bytes,
                    collect_events,
                    parallel_branches: parallel,
                    run_timeout_ms: timeout_ms,
                    cancel_rx: Some(rx),
                    memory_budget: Some(Arc::clone(&b_c)),
                    ..Default::default()
                };
                c_c.inc_started();
                let run_t0 = Instant::now();
                let res = execute_run(&snap, &rep_c, &opts).await;
                let run_us = run_t0.elapsed().as_micros() as u64;
                c_c.record_latency_us(run_us);
                match res.status.as_str() {
                    "SUCCEEDED" => {
                        c_c.inc_ok(kind);
                    }
                    "CANCELLED" => {
                        c_c.inc_cancel(kind);
                    }
                    _ => {
                        let emsg = res.error.as_deref().unwrap_or("");
                        if emsg.contains("memory budget") {
                            c_c.inc_budget(kind, emsg);
                        } else {
                            c_c.inc_fail(kind, classify_failure(emsg), emsg);
                        }
                    }
                }
                drop(res);
                drop(snap);
            }
        }));
    }

    let rep_interval = Duration::from_secs(report_interval_s.max(5));
    let mut next_rep = Instant::now() + rep_interval;
    while Instant::now() < active_deadline {
        let sleep_dur = next_rep.saturating_duration_since(Instant::now()).min(Duration::from_secs(1));
        tokio::time::sleep(sleep_dur).await;
        write_state(state_file.as_deref(), &counters);
        if Instant::now() >= next_rep {
            emit_report("active", t0.elapsed().as_secs_f64(), &budget, &counters, cpu_start, state_file.as_deref());
            next_rep = Instant::now() + rep_interval;
        }
    }
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        let _ = w.await;
    }
    emit_report("post-mix", t0.elapsed().as_secs_f64(), &budget, &counters, cpu_start, state_file.as_deref());

    let rest_end = Instant::now() + Duration::from_secs(rest_s);
    let rest_step = Duration::from_secs(30.min(rest_s.max(1)));
    while Instant::now() < rest_end {
        let d = rest_end.saturating_duration_since(Instant::now()).min(rest_step);
        tokio::time::sleep(d).await;
        if Instant::now() < rest_end {
            emit_report("rest", t0.elapsed().as_secs_f64(), &budget, &counters, cpu_start, state_file.as_deref());
        }
    }
    emit_report("final", t0.elapsed().as_secs_f64(), &budget, &counters, cpu_start, state_file.as_deref());
}
