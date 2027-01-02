use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod mix;

#[cfg(feature = "alloc-mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(feature = "alloc-jemalloc")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use clap::{Parser, Subcommand};
use kf_proof::components::declarative::ConnectorDescription;
use kf_proof::components::declarative_v1::{run_declarative_v1, ConnectorDescriptionV1};
use kf_proof::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_proof::http_guard::{guarded_fetch, EffectWitness, HttpGuardOptions};
use kf_proof::memory_budget::MemoryBudget;
use kf_proof::raw_json::{RawJson, DEFAULT_MAX_DEPTH};

#[derive(Parser)]
#[command(name = "kf-proof")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Execute a run snapshot using prepared replies directory and write events.json + result.json.
    Run {
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        replies: Option<PathBuf>,
        #[arg(long)]
        connectors: Option<PathBuf>,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        fixed_ts: Option<String>,
        #[arg(long)]
        allow_insecure_http: bool,
        #[arg(long)]
        allow_private_ips: bool,
        #[arg(long, default_value_t = 52_428_800)]
        max_response_bytes: usize,
        #[arg(long)]
        ca_cert_der: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        stall_timeout_s: u64,
        #[arg(long, default_value_t = 1)]
        concurrency: usize,
        #[arg(long)]
        no_events_buffer: bool,
        #[arg(long)]
        stats: bool,
        #[arg(long)]
        parallel_branches: bool,
        #[arg(long)]
        run_timeout_ms: Option<u64>,
        #[arg(long)]
        step_timeout_ms: Option<u64>,
        #[arg(long)]
        memory_budget_mb: Option<usize>,
    },
    /// Execute a stream of RunSnapshot JSON lines on stdin and emit one JSON result line per case on stdout.
    Batch {
        #[arg(long)]
        fixed_ts: Option<String>,
        #[arg(long)]
        allow_insecure_http: bool,
        #[arg(long)]
        allow_private_ips: bool,
        #[arg(long, default_value_t = 52_428_800)]
        max_response_bytes: usize,
        #[arg(long, default_value_t = 10)]
        stall_timeout_s: u64,
    },
    /// Measure wall time and RSS cost of D5 canonicalization on a JSON file.
    BenchCanon {
        #[arg(long)]
        file: PathBuf,
    },
    /// Benchmark 1 or 4 concurrent runs reading prepared reply file(s) as raw JSON slices.
    Bench {
        #[arg(long)]
        reply_file: PathBuf,
        #[arg(long, default_value_t = 1)]
        concurrency: usize,
        #[arg(long, default_value_t = 512)]
        max_depth: usize,
    },
    /// Probe one URL through HttpGuard (for tests).
    Fetch {
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long)]
        header: Vec<String>,
        #[arg(long)]
        cred_header: Vec<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long, default_value_t = 10_485_760)]
        max_bytes: usize,
        #[arg(long, default_value_t = 5)]
        max_redirects: usize,
        #[arg(long, default_value_t = 10)]
        timeout_s: u64,
        #[arg(long, default_value_t = 10)]
        stall_timeout_s: u64,
        #[arg(long)]
        ca_cert_der: Option<PathBuf>,
        #[arg(long)]
        allow_insecure_http: bool,
        #[arg(long, default_value_t = false)]
        allow_private_ips: bool,
    },
    /// Run a seeded concurrent mixed workload under one process-wide MemoryBudget.
    Mix {
        #[arg(long)]
        server_url: String,
        #[arg(long)]
        pg_host: Option<String>,
        #[arg(long, default_value_t = 90)]
        duration_s: u64,
        #[arg(long, default_value_t = 300)]
        rest_s: u64,
        #[arg(long, default_value_t = 6)]
        concurrency: usize,
        #[arg(long)]
        memory_budget_mb: Option<usize>,
        #[arg(long, default_value_t = 30)]
        report_interval_s: u64,
        #[arg(long, default_value_t = 20261230)]
        seed: u64,
        #[arg(long, default_value = "f5")]
        profile: String,
        #[arg(long)]
        max_response_bytes: Option<usize>,
        #[arg(long)]
        single_kind: Option<u64>,
        #[arg(long)]
        state_file: Option<String>,
        #[arg(long)]
        target_rps: Option<f64>,
    },
    /// Execute a JSON batch of ConnectorDescriptionV1 cases against an HTTP server (or loopback override).
    Declarative {
        #[arg(long)]
        cases: PathBuf,
        #[arg(long)]
        allow_insecure_http: bool,
        #[arg(long)]
        allow_private_ips: bool,
        #[arg(long)]
        base_url_override: Option<String>,
        #[arg(long)]
        token_url_override: Option<String>,
        #[arg(long, default_value_t = 1)]
        repeat: usize,
        #[arg(long)]
        org_id: Option<String>,
    },
    /// Execute a JSONL batch of core step cases directly via dispatch_core_step (differential testing).
    CoreBatch {
        #[arg(long)]
        cases_jsonl: PathBuf,
    },
    /// Parse newline-delimited JSON numbers via serde_json and format via ryu-js (float_roundtrip check).
    FloatRoundtripBench {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Execute a batch of native Rust connector steps (Job K Part 4 differential harness).
    ConnectorBatch {
        #[arg(long)]
        cases: PathBuf,
        #[arg(long)]
        allow_insecure_http: bool,
        #[arg(long)]
        allow_private_ips: bool,
        #[arg(long)]
        base_url_override: Option<String>,
        #[arg(long)]
        org_id: Option<String>,
    },
}

fn detect_worker_threads() -> usize {
    // cgroup v2: "<quota> <period>"
    if let Ok(txt) = std::fs::read_to_string("/sys/fs/cgroup/cpu.max") {
        let mut parts = txt.split_whitespace();
        if let (Some(q_str), Some(p_str)) = (parts.next(), parts.next()) {
            if q_str != "max" {
                if let (Ok(q), Ok(p)) = (q_str.parse::<u64>(), p_str.parse::<u64>()) {
                    if q > 0 && p > 0 {
                        return (((q + p - 1) / p) as usize).clamp(2, 8);
                    }
                }
            }
        }
    }
    // cgroup v1 fallback
    if let (Ok(qt), Ok(pt)) = (
        std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
        std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
    ) {
        if let (Ok(q), Ok(p)) = (qt.trim().parse::<i64>(), pt.trim().parse::<i64>()) {
            if q > 0 && p > 0 {
                return (((q + p - 1) / p) as usize).clamp(2, 8);
            }
        }
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 8)
}

fn main() {
    let workers = detect_worker_threads();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async_main());
}

async fn async_main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run {
            snapshot,
            replies,
            connectors,
            out_dir,
            fixed_ts,
            allow_insecure_http,
            allow_private_ips,
            max_response_bytes,
            ca_cert_der,
            stall_timeout_s,
            concurrency,
            no_events_buffer,
            stats,
            parallel_branches,
            run_timeout_ms,
            step_timeout_ms,
            memory_budget_mb,
        } => {
            let rss_start_kb = read_vm_rss_kb();
            let t0 = Instant::now();
            let snap_text = std::fs::read_to_string(&snapshot).expect("read snapshot");
            let snap: Arc<RunSnapshot> = Arc::new(serde_json::from_str(&snap_text).expect("parse snapshot"));
            let budget = MemoryBudget::from_cgroup_or_mb(memory_budget_mb);
            let mut connector_descs: HashMap<String, ConnectorDescription> = HashMap::new();
            if let Some(cdir) = connectors {
                for entry in std::fs::read_dir(cdir).expect("read connectors dir") {
                    let e = entry.expect("dir entry");
                    let p = e.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("json") {
                        let txt = std::fs::read_to_string(&p).expect("read connector desc");
                        let desc: ConnectorDescription = serde_json::from_str(&txt).expect("parse connector desc");
                        connector_descs.insert(desc.component_id.clone(), desc);
                    }
                }
            }
            let extra_ca_cert_der = ca_cert_der.map(|p| std::fs::read(&p).expect("read ca-cert-der"));
            let make_opts = || {
                let clock: std::sync::Arc<dyn Fn() -> String + Send + Sync> = match fixed_ts.clone() {
                    Some(ts) => std::sync::Arc::new(move || ts.clone()),
                    None => std::sync::Arc::new(|| chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
                };
                EngineOptions {
                    max_json_depth: DEFAULT_MAX_DEPTH,
                    max_response_bytes,
                    allow_insecure_http,
                    allow_private_ips,
                    extra_ca_cert_der: extra_ca_cert_der.clone(),
                    body_stall_timeout: Some(Duration::from_secs(stall_timeout_s)),
                    collect_events: !no_events_buffer,
                    clock,
                    connector_descs: connector_descs.clone(),
                    cancel_rx: None,
                    run_timeout_ms,
                    step_timeout_ms,
                    parallel_branches,
                    memory_budget: Some(Arc::clone(&budget)),
                    ..Default::default()
                }
            };
            let opts = Arc::new(make_opts());
            let load_replies = |dir_opt: &Option<PathBuf>| -> HashMap<String, Arc<str>> {
                let mut map: HashMap<String, Arc<str>> = HashMap::new();
                if let Some(dir) = dir_opt {
                    for entry in std::fs::read_dir(dir).expect("read replies dir") {
                        let e = entry.expect("dir entry");
                        let p = e.path();
                        if p.extension().and_then(|s| s.to_str()) == Some("json") {
                            let key = p.file_stem().unwrap().to_string_lossy().to_string();
                            let txt = std::fs::read_to_string(&p).expect("read reply");
                            map.insert(key, Arc::from(txt));
                        }
                    }
                }
                map
            };
            let write_result = |dir: &PathBuf, res: &kf_proof::engine::RunResult, no_buf: bool| {
                use std::io::{BufWriter, Write};
                std::fs::create_dir_all(dir).expect("create out dir");
                if no_buf {
                    std::fs::write(
                        dir.join("events.json"),
                        format!("{{\"eventCount\":{}}}", res.event_count),
                    )
                    .expect("write events.json");
                } else {
                    let ef = std::fs::File::create(dir.join("events.json")).expect("create events.json");
                    let mut ew = BufWriter::new(ef);
                    serde_json::to_writer_pretty(&mut ew, &res.events).expect("write events.json");
                    ew.flush().expect("flush events.json");
                }
                let rf = std::fs::File::create(dir.join("result.json")).expect("create result.json");
                let mut w = BufWriter::with_capacity(64 * 1024, rf);
                w.write_all(b"{\"status\":").expect("write status");
                serde_json::to_writer(&mut w, &res.status).expect("write status val");
                w.write_all(b",\"error\":").expect("write error");
                serde_json::to_writer(&mut w, &res.error).expect("write error val");
                w.write_all(b",\"hashes\":").expect("write hashes");
                serde_json::to_writer(&mut w, &res.hashes).expect("write hashes val");
                w.write_all(b",\"effects\":").expect("write effects");
                serde_json::to_writer(&mut w, &res.effects).expect("write effects val");
                w.write_all(b",\"outputs\":{").expect("write outputs");
                for (vi, (vid, handles)) in res.outputs.iter().enumerate() {
                    if vi > 0 {
                        w.write_all(b",").expect("write comma");
                    }
                    serde_json::to_writer(&mut w, vid).expect("write vid");
                    w.write_all(b":{").expect("write colon");
                    for (hi, (hk, hv)) in handles.iter().enumerate() {
                        if hi > 0 {
                            w.write_all(b",").expect("write comma");
                        }
                        serde_json::to_writer(&mut w, hk).expect("write hk");
                        w.write_all(b":").expect("write colon");
                        let canon = hv.to_js_canonical_string().unwrap_or_else(|_| hv.as_str().to_string());
                        w.write_all(canon.as_bytes()).expect("write canon");
                    }
                    w.write_all(b"}").expect("write close");
                }
                w.write_all(b"}}").expect("write end");
                w.flush().expect("flush result.json");
            };

            let conc = concurrency.max(1);
            let mut results = Vec::with_capacity(conc);
            if conc == 1 {
                let prepared = load_replies(&replies);
                let res = execute_run(&snap, &prepared, &opts).await;
                write_result(&out_dir, &res, no_events_buffer);
                results.push(res);
            } else {
                let mut tasks = Vec::with_capacity(conc);
                for _ in 0..conc {
                    let s = Arc::clone(&snap);
                    let o = Arc::clone(&opts);
                    let rdir = replies.clone();
                    tasks.push(tokio::spawn(async move {
                        let prepared = load_replies(&rdir);
                        execute_run(&s, &prepared, &o).await
                    }));
                }
                for t in tasks {
                    results.push(t.await.expect("join run task"));
                }
                // Write outputs after ALL concurrent runs are held live simultaneously.
                for (i, res) in results.iter().enumerate() {
                    write_result(&out_dir.join(format!("run-{i}")), res, no_events_buffer);
                }
            }

            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let hwm_kb = read_vm_hwm_kb();
            let rss_end_kb = read_vm_rss_kb();
            let all_ok = results.iter().all(|r| r.status == "SUCCEEDED");
            let total_events: usize = results.iter().map(|r| r.event_count).sum();
            let first_err = results.iter().find_map(|r| r.error.clone());
            let status_str = if all_ok { "SUCCEEDED" } else { "FAILED" };
            drop(results);

            if stats {
                let out = serde_json::json!({
                    "ok": all_ok,
                    "status": status_str,
                    "error": first_err,
                    "concurrency": conc,
                    "eventCount": total_events,
                    "elapsedMs": (elapsed_ms * 10.0).round() / 10.0,
                    "rssStartMb": (rss_start_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                    "vmHwmMb": (hwm_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                    "rssEndMb": (rss_end_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                });
                println!("{out}");
            }
            if !all_ok {
                std::process::exit(1);
            }
        }
        Cmd::Batch {
            fixed_ts,
            allow_insecure_http,
            allow_private_ips,
            max_response_bytes,
            stall_timeout_s,
        } => {
            use std::io::{BufRead, Write};
            let clock: std::sync::Arc<dyn Fn() -> String + Send + Sync> = match fixed_ts {
                Some(ts) => std::sync::Arc::new(move || ts.clone()),
                None => std::sync::Arc::new(|| chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            };
            let opts = EngineOptions {
                max_json_depth: DEFAULT_MAX_DEPTH,
                max_response_bytes,
                allow_insecure_http,
                allow_private_ips,
                extra_ca_cert_der: None,
                body_stall_timeout: Some(Duration::from_secs(stall_timeout_s)),
                collect_events: true,
                clock,
                connector_descs: HashMap::new(),
                cancel_rx: None,
                run_timeout_ms: None,
                step_timeout_ms: None,
                parallel_branches: false,
                memory_budget: None,
                ..Default::default()
            };
            let empty_replies: HashMap<String, Arc<str>> = HashMap::new();
            let stdin = std::io::stdin();
            let mut stdout = std::io::BufWriter::new(std::io::stdout());
            for line in stdin.lock().lines() {
                let line = match line {
                    Ok(l) => l,
                    Err(_) => break,
                };
                if line.trim().is_empty() {
                    continue;
                }
                let snap: RunSnapshot = match serde_json::from_str(&line) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(stdout, "{}", serde_json::json!({ "parseError": e.to_string() }));
                        let _ = stdout.flush();
                        continue;
                    }
                };
                let res = execute_run(&snap, &empty_replies, &opts).await;
                let mut out = String::with_capacity(256);
                out.push_str("{\"status\":");
                out.push_str(&serde_json::to_string(&res.status).unwrap());
                out.push_str(",\"error\":");
                out.push_str(&serde_json::to_string(&res.error).unwrap());
                out.push_str(",\"events\":");
                out.push_str(&serde_json::to_string(&res.events).unwrap());
                out.push_str(",\"hashes\":");
                out.push_str(&serde_json::to_string(&res.hashes).unwrap());
                out.push_str(",\"effects\":");
                out.push_str(&serde_json::to_string(&res.effects).unwrap());
                out.push_str(",\"outputs\":{");
                for (vi, (vid, handles)) in res.outputs.iter().enumerate() {
                    if vi > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(vid).unwrap());
                    out.push_str(":{");
                    for (hi, (hk, hv)) in handles.iter().enumerate() {
                        if hi > 0 {
                            out.push(',');
                        }
                        out.push_str(&serde_json::to_string(hk).unwrap());
                        out.push(':');
                        let canon = hv.to_js_canonical_string().unwrap_or_else(|_| hv.as_str().to_string());
                        out.push_str(&canon);
                    }
                    out.push('}');
                }
                out.push_str("}}\n");
                let _ = stdout.write_all(out.as_bytes());
                let _ = stdout.flush();
            }
        }
        Cmd::BenchCanon { file } => {
            let rss_before_kb = read_vm_rss_kb();
            let raw_text = std::fs::read_to_string(&file).expect("read file");
            let input_bytes = raw_text.len();
            let t_parse = Instant::now();
            let parsed = RawJson::from_string(raw_text, DEFAULT_MAX_DEPTH).expect("parse raw json");
            let parse_ms = t_parse.elapsed().as_secs_f64() * 1000.0;
            let rss_parsed_kb = read_vm_rss_kb();
            let t_canon = Instant::now();
            let canon = parsed.to_js_canonical_string().expect("canonicalize");
            let canon_ms = t_canon.elapsed().as_secs_f64() * 1000.0;
            let output_bytes = canon.len();
            let rss_after_kb = read_vm_rss_kb();
            let hwm_kb = read_vm_hwm_kb();
            println!(
                "{}",
                serde_json::json!({
                    "inputBytes": input_bytes,
                    "outputBytes": output_bytes,
                    "parseMs": (parse_ms * 10.0).round() / 10.0,
                    "canonMs": (canon_ms * 10.0).round() / 10.0,
                    "rssBeforeMb": (rss_before_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                    "rssParsedMb": (rss_parsed_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                    "rssAfterMb": (rss_after_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                    "vmHwmMb": (hwm_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                })
            );
            drop(canon);
        }
        Cmd::Bench {
            reply_file,
            concurrency,
            max_depth,
        } => {
            let rss_start_kb = read_vm_rss_kb();
            let t0 = Instant::now();
            let raw_bytes = tokio::fs::read(&reply_file).await.expect("read reply file");
            let file_bytes = raw_bytes.len();
            let shared_text: Arc<str> = Arc::from(String::from_utf8(raw_bytes).expect("utf8"));

            let mut tasks = Vec::with_capacity(concurrency);
            for _ in 0..concurrency {
                let txt = Arc::clone(&shared_text);
                tasks.push(tokio::spawn(async move {
                    // Simulate per-run raw reply retention + lazy read of one field / count.
                    let owned: Arc<str> = Arc::from(txt.as_ref());
                    let rj = RawJson::parse(owned, max_depth)?;
                    let count = match rj.kind() {
                        kf_proof::raw_json::JsonKind::Array => rj.array_len()?.unwrap_or(0),
                        kf_proof::raw_json::JsonKind::Object => {
                            if let Some(rows) = rj.get_field("rows")? {
                                rows.array_len()?.unwrap_or(0)
                            } else {
                                1
                            }
                        }
                        _ => 1,
                    };
                    Ok::<(RawJson, usize), kf_proof::raw_json::RawJsonError>((rj, count))
                }));
            }
            // Hold all concurrent run outputs alive simultaneously before dropping.
            let mut held = Vec::with_capacity(concurrency);
            let mut counts = Vec::with_capacity(concurrency);
            let mut err_msg: Option<String> = None;
            for t in tasks {
                match t.await.expect("join") {
                    Ok((rj, c)) => {
                        held.push(rj);
                        counts.push(c);
                    }
                    Err(e) => {
                        err_msg = Some(e.to_string());
                    }
                }
            }
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let hwm_kb = read_vm_hwm_kb();
            let rss_end_kb = read_vm_rss_kb();
            drop(held);
            let out = serde_json::json!({
                "ok": err_msg.is_none(),
                "error": err_msg,
                "fileBytes": file_bytes,
                "concurrency": concurrency,
                "counts": counts,
                "elapsedMs": (elapsed_ms * 10.0).round() / 10.0,
                "rssStartMb": (rss_start_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                "vmHwmMb": (hwm_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                "rssEndMb": (rss_end_kb as f64 / 1024.0 * 10.0).round() / 10.0,
            });
            println!("{out}");
            if err_msg.is_some() {
                std::process::exit(2);
            }
        }
        Cmd::Fetch {
            url,
            method,
            header,
            cred_header,
            body,
            max_bytes,
            max_redirects,
            timeout_s,
            stall_timeout_s,
            ca_cert_der,
            allow_insecure_http,
            allow_private_ips,
        } => {
            let mut headers = HashMap::new();
            for h in header {
                if let Some((k, v)) = h.split_once(':') {
                    headers.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            let mut creds = HashMap::new();
            for h in cred_header {
                if let Some((k, v)) = h.split_once(':') {
                    let ks = k.trim().to_string();
                    let vs = v.trim().to_string();
                    headers.insert(ks.clone(), vs.clone());
                    creds.insert(ks, vs);
                }
            }
            let extra_ca_cert_der = ca_cert_der.map(|p| std::fs::read(&p).expect("read ca-cert-der"));
            let opts = HttpGuardOptions {
                allow_insecure_http,
                allow_private_ips,
                max_response_bytes: max_bytes,
                max_redirects,
                timeout: Duration::from_secs(timeout_s),
                body_stall_timeout: Some(Duration::from_secs(stall_timeout_s)),
                extra_ca_cert_der,
                credential_headers: creds,
                ..Default::default()
            };
            let witness = EffectWitness::default();
            let res = guarded_fetch(
                &url,
                &method,
                headers,
                body.map(bytes::Bytes::from),
                &opts,
                &witness,
            )
            .await;
            match res {
                Ok(r) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": true,
                            "status": r.status,
                            "finalUrl": r.final_url,
                            "bodyLen": r.body.len(),
                            "redirects": r.redirects_followed,
                            "dnsLookups": r.dns_lookups,
                            "effect": r.effect,
                            "effects": witness.snapshot(),
                            "bodyPreview": String::from_utf8_lossy(&r.body[..r.body.len().min(512)]),
                        })
                    );
                }
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": false,
                            "error": e.to_string(),
                            "effects": witness.snapshot(),
                        })
                    );
                    std::process::exit(1);
                }
            }
        }
        Cmd::Mix {
            server_url,
            pg_host,
            duration_s,
            rest_s,
            concurrency,
            memory_budget_mb,
            report_interval_s,
            seed,
            profile,
            max_response_bytes,
            single_kind,
            state_file,
            target_rps,
        } => {
            let max_rb = max_response_bytes.unwrap_or_else(|| {
                if profile == "fair" || profile == "small" {
                    10 * 1024 * 1024
                } else {
                    50 * 1024 * 1024
                }
            });
            mix::run_mix(
                server_url,
                pg_host,
                duration_s,
                rest_s,
                concurrency,
                memory_budget_mb,
                report_interval_s,
                seed,
                profile,
                max_rb,
                single_kind,
                state_file,
                target_rps,
            )
            .await;
        }
        Cmd::Declarative {
            cases,
            allow_insecure_http,
            allow_private_ips,
            base_url_override,
            token_url_override,
            repeat,
            org_id,
        } => {
            #[derive(serde::Deserialize)]
            struct Case {
                id: String,
                description: PathBuf,
                inputs: serde_json::Map<String, serde_json::Value>,
                #[serde(rename = "authType")]
                auth_type: String,
                creds: serde_json::Map<String, serde_json::Value>,
                #[serde(rename = "baseUrlOverride", default)]
                base_url_override: Option<String>,
                #[serde(rename = "tokenUrlOverride", default)]
                token_url_override: Option<String>,
            }
            let raw = std::fs::read_to_string(&cases).expect("read cases");
            let parsed_cases: Vec<Case> = serde_json::from_str(&raw).expect("parse cases");
            let mut descs: HashMap<PathBuf, ConnectorDescriptionV1> = HashMap::new();
            for c in &parsed_cases {
                if !descs.contains_key(&c.description) {
                    let txt = std::fs::read_to_string(&c.description).expect("read connector json");
                    let desc = ConnectorDescriptionV1::parse_and_validate(&txt)
                        .expect("validate connector json");
                    descs.insert(c.description.clone(), desc);
                }
            }
            let opts = HttpGuardOptions {
                allow_insecure_http,
                allow_private_ips,
                org_id,
                ..Default::default()
            };
            let witness = EffectWitness::default();
            let mut out = Vec::new();
            let reps = repeat.max(1);
            for r in 0..reps {
                for c in &parsed_cases {
                    let desc = &descs[&c.description];
                    let b_ov = c.base_url_override.as_deref().or(base_url_override.as_deref());
                    let t_ov = c.token_url_override.as_deref().or(token_url_override.as_deref());
                    let res = run_declarative_v1(
                        desc,
                        &c.inputs,
                        &c.auth_type,
                        &c.creds,
                        &opts,
                        &witness,
                        b_ov,
                        t_ov,
                    )
                    .await;
                    if r == reps - 1 {
                        match res {
                            Ok(val) => out.push(serde_json::json!({
                                "id": c.id,
                                "ok": true,
                                "output": val,
                            })),
                            Err(err) => out.push(serde_json::json!({
                                "id": c.id,
                                "ok": false,
                                "error": err,
                            })),
                        }
                    }
                }
            }
            println!("{}", serde_json::to_string(&out).expect("serialize results"));
        }
        Cmd::CoreBatch { cases_jsonl } => {
            use std::io::{BufRead, BufWriter, Write};
            #[derive(serde::Deserialize)]
            struct CoreCase {
                id: String,
                component: String,
                inputs: serde_json::Value,
            }
            let file = std::fs::File::open(&cases_jsonl).expect("open cases jsonl");
            let reader = std::io::BufReader::new(file);
            let stdout = std::io::stdout();
            let mut writer = BufWriter::new(stdout.lock());
            for line in reader.lines() {
                let line = line.expect("read line");
                if line.trim().is_empty() {
                    continue;
                }
                let case: CoreCase = match serde_json::from_str(&line) {
                    Ok(c) => c,
                    Err(e) => {
                        if kf_proof::raw_json::has_unpaired_surrogate_in_json(&line) {
                            let id = kf_proof::raw_json::RawJson::from_string(line, 64)
                                .ok()
                                .and_then(|r| r.get_field("id").ok().flatten())
                                .and_then(|r| r.decode_string())
                                .unwrap_or_default();
                            let row = serde_json::json!({
                                "id": id,
                                "ok": false,
                                "error": "JSON contains an unpaired UTF-16 surrogate, which is not valid UTF-8",
                            });
                            writeln!(writer, "{}", serde_json::to_string(&row).expect("ser row")).expect("write row");
                            continue;
                        }
                        panic!("parse core case: {e}");
                    }
                };
                let res = kf_proof::components::core_steps::dispatch_core_step(
                    &case.component,
                    &case.inputs,
                    None,
                    None,
                    None,
                )
                .await;
                let row = match res {
                    Ok(out) => serde_json::json!({
                        "id": case.id,
                        "ok": true,
                        "output": out.outputs,
                        "warnings": out.warnings,
                    }),
                    Err(e) => serde_json::json!({
                        "id": case.id,
                        "ok": false,
                        "error": e,
                    }),
                };
                let row_json = serde_json::to_string(&row).expect("ser row");
                writeln!(writer, "{row_json}").expect("write row");
            }
            writer.flush().expect("flush");
        }
        Cmd::FloatRoundtripBench { input, output } => {
            use std::io::{BufRead, BufWriter, Write};
            let in_file = std::fs::File::open(&input).expect("open input doubles");
            let reader = std::io::BufReader::new(in_file);
            let out_file = std::fs::File::create(&output).expect("create output doubles");
            let mut writer = BufWriter::new(out_file);
            let mut count = 0usize;
            for line in reader.lines() {
                let line = line.expect("read line");
                let s = line.trim();
                if s.is_empty() {
                    continue;
                }
                match kf_proof::raw_json::parse_json_value_js(s) {
                    Ok(val) => {
                        if val.is_null() {
                            writeln!(writer, "null").expect("write null");
                        } else {
                            let f = val.as_f64().expect("as_f64");
                            writeln!(writer, "{}", kf_proof::hash::format_js_number(f)).expect("write out");
                        }
                    }
                    Err(e) => {
                        writeln!(writer, "ERR:{e}").expect("write err");
                    }
                }
                count += 1;
            }
            writer.flush().expect("flush");
            println!("processed={count}");
        }
        Cmd::ConnectorBatch {
            cases,
            allow_insecure_http,
            allow_private_ips,
            base_url_override,
            org_id,
        } => {
            #[derive(serde::Deserialize)]
            struct ConnCase {
                id: String,
                component: String,
                inputs: serde_json::Value,
                #[serde(rename = "authType")]
                auth_type: Option<String>,
                creds: serde_json::Value,
            }
            let raw = std::fs::read_to_string(&cases).expect("read connector cases");
            let list: Vec<ConnCase> = serde_json::from_str(&raw).expect("parse connector cases");
            let opts = HttpGuardOptions {
                allow_insecure_http,
                allow_private_ips,
                org_id,
                ..Default::default()
            };
            let witness = EffectWitness::default();
            let mut out = Vec::with_capacity(list.len());
            for c in list {
                let res = match c.component.as_str() {
                    "connectwise.connectwise_create_ticket" => {
                        kf_proof::connectors::connectwise::connectwise_create_ticket(
                            &c.inputs,
                            &c.creds,
                            &opts,
                            &witness,
                            base_url_override.as_deref(),
                        )
                        .await
                    }
                    "zendesk.zendesk-add-tag-to-ticket" => {
                        kf_proof::connectors::zendesk::zendesk_add_tag_to_ticket(
                            &c.inputs,
                            c.auth_type.as_deref().unwrap_or("ZENDESK_API_TOKEN"),
                            &c.creds,
                            &opts,
                            &witness,
                            base_url_override.as_deref(),
                        )
                        .await
                    }
                    "okta.okta_assign_user_to_group" => {
                        kf_proof::connectors::okta::okta_assign_user_to_group(
                            &c.inputs,
                            &c.creds,
                            &opts,
                            &witness,
                            base_url_override.as_deref(),
                        )
                        .await
                    }
                    other => Err(kf_proof::connectors::helpers::ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        "kf-proof",
                        format!("unknown native connector step: {other}"),
                    )),
                };
                match res {
                    Ok(v) => out.push(serde_json::json!({ "id": c.id, "ok": true, "output": v })),
                    Err(e) => out.push(serde_json::json!({ "id": c.id, "ok": false, "error": e })),
                }
            }
            println!("{}", serde_json::to_string(&out).expect("serialize connector batch"));
        }
    }
}

fn read_vm_status_kb(key: &str) -> u64 {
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

fn read_vm_rss_kb() -> u64 {
    read_vm_status_kb("VmRSS:")
}

fn read_vm_hwm_kb() -> u64 {
    read_vm_status_kb("VmHWM:")
}
