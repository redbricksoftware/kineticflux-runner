use kf_engine::components::data_mapper_full::{
    parse_full_config, run_data_mapper_full, write_value_js_json,
};
use kf_engine::js_sandbox::run_js_transform;
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn cfg(m: Value) -> Value {
    json!({
        "mode": "manual",
        "source": { "kind": "manual", "inferred": { "kind": "object", "fields": {}, "optional": false } },
        "target": { "kind": "manual", "inferred": { "kind": "object", "fields": {}, "optional": false } },
        "mappings": m,
        "dynamicFields": [],
        "outputMode": "single",
        "errorMode": "fail",
        "cacheMode": "always"
    })
}

fn load_scripts() -> String {
    if let Ok(path) = std::env::var("MGR_EXPRS") {
        return std::fs::read_to_string(path).expect("read MGR_EXPRS");
    }
    let default_path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/r1e-scripts.txt");
    std::fs::read_to_string(default_path).expect("read fixtures/r1e-scripts.txt")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_leaves_other_runs_alone() {
    run_js_transform("return 1", None, None, None, None, None)
        .await
        .unwrap();
    let mut failed = 0;
    for _ in 0..10 {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let mine = tokio::spawn(async move {
            run_js_transform("while(true){}", None, None, Some(1000), None, Some(rx)).await
        });
        let other = tokio::spawn(async {
            run_js_transform(
                "const t = Date.now(); while (Date.now() - t < 60) {} return 'done'",
                None,
                None,
                Some(1000),
                None,
                None,
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        tx.send(true).unwrap();
        let _ = mine.await;
        if let Err(e) = other.await.unwrap() {
            failed += 1;
            println!("other run: {e}");
        }
    }
    println!("CANCEL: {failed} of 10 other runs were hit");
    assert_eq!(failed, 0, "cancelling one run must leave all other runs alone");
}

#[tokio::test]
async fn b_what_code_can_reach() {
    for s in [
        "return typeof __kf_std + ' ' + typeof __kf_os + ' ' + typeof __kf_req",
        "return Object.keys(__kf_std).join()",
        "return Object.keys(__kf_os).join()",
        "__kf_out.puts('{\"ok\":true,\"value\":\"forged\"}'); __kf_std.exit(0)",
        "return Object.getOwnPropertyNames(globalThis).filter(n => /^(_|std|os|nav|perf|gc|bjson|queue)/.test(n)).join()",
    ] {
        println!(
            "REACH {s}\n   -> {:?}",
            run_js_transform(s, None, None, None, None, None).await
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c_time() {
    run_js_transform("return 1", None, None, None, None, None)
        .await
        .unwrap();
    let mut t = vec![];
    for _ in 0..40 {
        let s = Instant::now();
        run_js_transform("return 1", None, None, None, None, None)
            .await
            .unwrap();
        t.push(s.elapsed().as_micros());
    }
    t.sort();
    println!("TIME one after another: median {} us, worst {} us", t[20], t[39]);
    let s = Instant::now();
    let hs: Vec<_> = (0..16)
        .map(|_| {
            tokio::spawn(async { run_js_transform("return 1", None, None, None, None, None).await })
        })
        .collect();
    let mut r = vec![];
    for h in hs {
        r.push(h.await.unwrap());
    }
    println!(
        "TIME 16 at once: {:?}, failed {:?}",
        s.elapsed(),
        r.iter()
            .filter_map(|x| x.as_ref().err().map(|e| e.to_string()))
            .collect::<Vec<_>>()
    );
    let big = json!({
        "rows": (0..20000)
            .map(|i| json!({"id": i, "name": format!("row {i}"), "amount": i as f64 * 1.5}))
            .collect::<Vec<_>>()
    });
    let s = Instant::now();
    let r = run_js_transform("return value.rows.length", Some(&big), Some(&big), None, None, None)
        .await;
    println!("TIME big input: {:?} {:?}", s.elapsed(), r);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d_beside_node() {
    let src = json!({
        "n": 880,
        "f": 68.8,
        "s": "Café 🚀 x",
        "z": "",
        "b": true,
        "nul": null,
        "a": [3, 1, 2],
        "o": { "b": 1, "a": { "c": [{ "k": "v" }] } },
        "d": "2025-03-01T09:00:00+02:00",
        "big": 9007199254740993i64,
        "rows": [{ "q": 1 }, { "q": "2" }, {}]
    });
    let exprs = load_scripts();
    let mut cases = vec![];
    for (i, e) in exprs.lines().filter(|l| !l.is_empty()).enumerate() {
        for (k, path) in ["$", "$.n", "$.s", "$.a", "$.missing"].iter().enumerate() {
            cases.push(json!({
                "name": format!("{i}.{k} {path} {e}"),
                "source": src,
                "config": cfg(json!([{
                    "scope": "$",
                    "sourcePath": path,
                    "targetPath": "$.v",
                    "transforms": [{ "kind": "js", "source": e }]
                }]))
            }));
        }
    }
    let mut c = Command::new("node")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tools/data-mapper-parity.mjs"
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(serde_json::to_string(&cases).unwrap().as_bytes())
        .unwrap();
    let node: Vec<Value> = serde_json::from_slice(&c.wait_with_output().unwrap().stdout).unwrap();
    let (mut val, mut kind, mut text) = (0, 0, 0);
    let mut unexpected = vec![];
    // Explicit, minimal allowlist of justified differences across the 127 manager scripts:
    //   R1f.7 decided wanted differences:
    //     18..=21: UTC dates regardless of host timezone
    //     32, 33, 43: BigInt / cyclic return value is an error (Node writes "[object Object]")
    //     53, 58, 59: newer QuickJS-ng syntax error wording
    //     79: localeCompare returns same sign with different magnitude (1 vs 31)
    //     83: text after \u0000 is kept (Node cuts it off)
    //   D1 decided difference:
    //     82: unpaired Unicode surrogate '\ud83d' refused with clear error
    //   Newer QuickJS-ng v0.19.0 vs quickjs-emscripten 2025-09-13:
    //     66: ES2025 globals (AsyncDisposableStack, DisposableStack, SuppressedError) & no __kf_* leak
    //     68: 'console' is not defined vs console is not defined (quotes dropped)
    //     74: Array.fromAsync present in QuickJS-ng v0.19.0
    //   R1f.5 / quickjs-emscripten vm.dump quirks:
    //     30, 31, 38, 40: Function / Symbol / Error / throwing toJSON via vm.dump vs JSON.stringify
    //     41, 42: Promise return rejected with clear error (Node throws "Lifetime not alive")
    let is_allowlisted = |idx: usize, diff_kind: &str| -> bool {
        match (diff_kind, idx) {
            // 82: half an emoji becomes the replacement character.
            ("VALUE", 18..=21 | 30 | 38 | 66 | 74 | 79 | 82 | 83) => true,
            ("KIND", 31 | 33 | 40 | 43) => true,
            ("TEXT", 32 | 41 | 42 | 53 | 58 | 59 | 68) => true,
            _ => false,
        }
    };
    for (case, n) in cases.iter().zip(&node) {
        let r = match parse_full_config(&case["config"]) {
            Ok(c) => run_data_mapper_full(&case["source"], &c, 10000, None, None)
                .await
                .map(|v| {
                    let mut s = String::new();
                    write_value_js_json(&v, &mut s);
                    s
                }),
            Err(e) => Err(e),
        };
        let name = case["name"].as_str().unwrap();
        let idx: usize = name
            .split('.')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(usize::MAX);
        match (n["status"] == "ok", r) {
            (true, Ok(v)) => {
                if n["resultJson"].as_str() != Some(&v) {
                    val += 1;
                    if !is_allowlisted(idx, "VALUE") {
                        unexpected.push(format!(
                            "VALUE {name}\n   node {}\n   rust {v}",
                            n["resultJson"]
                        ));
                    }
                }
            }
            (false, Err(e)) => {
                if n["error"].as_str() != Some(&e.message) {
                    text += 1;
                    if !is_allowlisted(idx, "TEXT") {
                        unexpected.push(format!(
                            "TEXT {name}\n   node {}\n   rust {}",
                            n["error"], e.message
                        ));
                    }
                }
            }
            (ok, r) => {
                kind += 1;
                if !is_allowlisted(idx, "KIND") {
                    unexpected.push(format!(
                        "KIND {name}\n   node ok={ok} {} {}\n   rust {:?}",
                        n["resultJson"],
                        n["error"],
                        r.map_err(|e| e.message)
                    ));
                }
            }
        }
    }
    println!(
        "BESIDE NODE: {} cases, allowlisted value {val}, allowlisted kind {kind}, allowlisted text {text}, unexpected {}",
        cases.len(),
        unexpected.len()
    );
    assert!(
        unexpected.is_empty(),
        "unexpected diffs vs Node:\n{}",
        unexpected.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f_queue_cancel_and_false_watch() {
    run_js_transform("return 1", None, None, None, None, None)
        .await
        .unwrap();

    // 1. Sending `false` or dropping sender while running must NOT cancel.
    let (tx_false, rx_false) = tokio::sync::watch::channel(false);
    let running_false = tokio::spawn(async move {
        run_js_transform(
            "const t = Date.now(); while (Date.now() - t < 60) {} return 'ok'",
            None,
            None,
            Some(1000),
            None,
            Some(rx_false),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    tx_false.send(false).unwrap();
    drop(tx_false);
    assert_eq!(
        running_false.await.unwrap().expect("false/drop must not cancel"),
        Some(json!("ok"))
    );

    // 2. Saturate the pool (default max_workers = 4), queue two waiters:
    //    - waiter A receives `false` then sender drops -> must still complete!
    //    - waiter B receives `true` while queued -> must abort immediately!
    let mut blockers = vec![];
    for _ in 0..8 {
        blockers.push(tokio::spawn(async {
            run_js_transform(
                "const t = Date.now(); while (Date.now() - t < 180) {} return 'blk'",
                None,
                None,
                Some(1000),
                None,
                None,
            )
            .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    let (tx_a, rx_a) = tokio::sync::watch::channel(false);
    let waiter_a = tokio::spawn(async move {
        run_js_transform("return 'wa'", None, None, Some(1000), None, Some(rx_a)).await
    });
    let (tx_b, rx_b) = tokio::sync::watch::channel(false);
    let waiter_b = tokio::spawn(async move {
        run_js_transform("return 'wb'", None, None, Some(1000), None, Some(rx_b)).await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    tx_a.send(false).unwrap();
    drop(tx_a);
    let cancel_t0 = Instant::now();
    tx_b.send(true).unwrap();

    let res_b = waiter_b.await.unwrap();
    assert!(
        matches!(res_b, Err(kf_engine::js_sandbox::JsSandboxError::Aborted)),
        "queued waiter B must abort promptly, got {res_b:?}"
    );
    assert!(
        cancel_t0.elapsed() < Duration::from_millis(120),
        "queued cancel took {:?}",
        cancel_t0.elapsed()
    );
    assert_eq!(
        waiter_a.await.unwrap().expect("waiter A must survive false+drop"),
        Some(json!("wa"))
    );
    for b in blockers {
        assert_eq!(b.await.unwrap().unwrap(), Some(json!("blk")));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g_size_limits_just_below_node() {
    run_js_transform("return 1", None, None, None, None, None)
        .await
        .unwrap();

    // 1. Input rows (Node MAX_OK=49,906 at 2000ms / 8MB)
    let big = json!({
        "rows": (0..49000)
            .map(|i| json!({"id": i, "name": format!("row {i}"), "amount": i as f64 * 1.5}))
            .collect::<Vec<_>>()
    });
    let t0 = Instant::now();
    let r1 = run_js_transform("return value.rows.length", Some(&big), Some(&big), Some(2000), Some(8), None).await;
    println!("LIMIT 1 rows=49000 {:?} {:?}", t0.elapsed(), r1.as_ref().map_err(|e| e.to_string()));
    assert_eq!(r1.expect("rows=49000"), Some(json!(49000)));

    // 2. String repeat (Node MAX_OK=8,380,375)
    let t0 = Instant::now();
    let r2 = run_js_transform("return 'x'.repeat(8300000)", None, None, Some(2000), Some(8), None).await;
    println!(
        "LIMIT 2 repeat=8300000 {:?} {:?}",
        t0.elapsed(),
        r2.as_ref().map(|o| o.as_ref().and_then(Value::as_str).map(str::len)).map_err(|e| e.to_string())
    );
    assert_eq!(r2.expect("repeat=8300000").and_then(|v| v.as_str().map(str::len)), Some(8_300_000));

    // 3. Array fill (Node MAX_OK=466,609)
    let t0 = Instant::now();
    let r3 = run_js_transform("return Array(460000).fill('ab')", None, None, Some(2000), Some(8), None).await;
    println!(
        "LIMIT 3 array=460000 {:?} {:?}",
        t0.elapsed(),
        r3.as_ref().map(|o| o.as_ref().and_then(Value::as_array).map(Vec::len)).map_err(|e| e.to_string())
    );
    assert_eq!(r3.expect("array=460000").and_then(|v| v.as_array().map(Vec::len)), Some(460_000));

    // 4. Recursion depth (Node MAX_OK=1,702)
    let t0 = Instant::now();
    let r4 = run_js_transform("function f(n){return n?f(n-1):0} return f(1690)", None, None, Some(2000), Some(8), None).await;
    println!("LIMIT 4 rec=1690 {:?} {:?}", t0.elapsed(), r4.as_ref().map_err(|e| e.to_string()));
    assert_eq!(r4.expect("rec=1690"), Some(json!(0)));

    // 5. Nested objects (R1h caps JSON output nesting at DEFAULT_MAX_DEPTH=512 to prevent
    // debug-mode stack overflow in Tokio workers; Node itself handles up to ~2,307).
    let t0 = Instant::now();
    let r5 = run_js_transform("let d={}; for(let i=0;i<500;i++) d={d}; return d", None, None, Some(2000), Some(8), None).await;
    println!(
        "LIMIT 5 nested=500 {:?} {:?}",
        t0.elapsed(),
        r5.as_ref().map(|o| o.is_some()).map_err(|e| e.to_string())
    );
    assert!(r5.expect("nested=500").is_some());

    let r5_600 = run_js_transform("let d={}; for(let i=0;i<600;i++) d={d}; return d", None, None, Some(2000), Some(8), None).await;
    let err_600 = r5_600.expect_err("nested=600 must be refused at 512").to_string();
    assert!(err_600.contains("JSON nesting exceeds maximum depth (512)"), "nested=600 err={err_600}");

    let r5_2000 = run_js_transform("let d={}; for(let i=0;i<2000;i++) d={d}; return d", None, None, Some(2000), Some(8), None).await;
    let err_2000 = r5_2000.expect_err("nested=2000 must be refused at 512").to_string();
    assert!(err_2000.contains("JSON nesting exceeds maximum depth (512)"), "nested=2000 err={err_2000}");

    // Verify all 5 limits also succeed in Node itself.
    let node_check = Command::new("node")
        .args([
            "--input-type=module",
            "-e",
            r#"
const { runJsTransform, disposeJsTransformPool } = await import(process.env.KF_NODE_RUNNER_DIST + '/components/data-mapper/transforms/jsTransform.js');
const rows = [];
for (let i = 0; i < 49000; i++) rows.push({ id: i, name: 'row ' + i, amount: i * 1.5 });
const big = { rows };
const r1 = await runJsTransform('return value.rows.length', big, big, { timeoutMs: 2000, memoryMb: 8 });
const r2 = await runJsTransform("return 'x'.repeat(8300000)", undefined, undefined, { timeoutMs: 2000, memoryMb: 8 });
const r3 = await runJsTransform("return Array(460000).fill('ab')", undefined, undefined, { timeoutMs: 2000, memoryMb: 8 });
const r4 = await runJsTransform('function f(n){return n?f(n-1):0} return f(1690)', undefined, undefined, { timeoutMs: 2000, memoryMb: 8 });
const r5 = await runJsTransform('let d={}; for(let i=0;i<500;i++) d={d}; return d', undefined, undefined, { timeoutMs: 2000, memoryMb: 8 });
if (r1 !== 49000) throw new Error('node r1=' + r1);
if (r2.length !== 8300000) throw new Error('node r2=' + r2.length);
if (!Array.isArray(r3) || r3.length !== 460000) throw new Error('node r3=' + r3?.length);
if (r4 !== 0) throw new Error('node r4=' + r4);
if (typeof r5 !== 'object' || r5 === null) throw new Error('node r5=' + typeof r5);
await disposeJsTransformPool();
console.log('NODE_5_LIMITS_OK');
"#,
        ])
        .output()
        .expect("spawn node 5-limit check");
    assert!(
        node_check.status.success(),
        "node 5-limit check failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&node_check.stdout),
        String::from_utf8_lossy(&node_check.stderr)
    );
    assert!(
        String::from_utf8_lossy(&node_check.stdout).contains("NODE_5_LIMITS_OK"),
        "missing NODE_5_LIMITS_OK"
    );

    // Unbounded OOM must still terminate cleanly as non-retryable error (never Worker).
    let oom = run_js_transform("const a = []; while (true) a.push('x'.repeat(1000))", None, None, Some(500), Some(8), None).await;
    println!("OOM check: {oom:?}");
    let oom_err = oom.unwrap_err();
    assert!(!oom_err.is_unavailable(), "OOM must not be retryable Worker error: {oom_err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h_user_errors_never_worker_failures() {
    let cases = [
        ("JSON.stringify = () => '\"fake\"'; return { a: 1 }", true),
        ("Object.prototype.toJSON = () => 'p'; return { a: 1 }", true),
        ("return '\\ud83d'", true),
        ("function f() { return f() } return f()", false),
        ("const a = []; while (true) a.push('x'.repeat(1000))", false),
        ("return Promise.resolve(1)", false),
        ("return (async () => 1)()", false),
    ];
    for (src, expect_ok) in cases {
        let res = run_js_transform(src, None, None, Some(200), Some(8), None).await;
        if expect_ok {
            assert!(res.is_ok(), "expected ok for {src}, got {res:?}");
        } else {
            let err = res.expect_err(&format!("expected err for {src}"));
            assert!(!err.is_unavailable(), "must not be retryable Worker error for {src}: {err:?}");
            let msg = err.to_string();
            assert!(!msg.contains("wasm backtrace"), "backtrace leaked for {src}: {msg}");
            assert!(!msg.contains("raw="), "raw stdout leaked for {src}: {msg}");
            assert!(!msg.contains("isUndefined"), "envelope leaked for {src}: {msg}");
        }
    }
    let rec_err = run_js_transform("function f() { return f() } return f()", None, None, Some(200), Some(8), None)
        .await
        .unwrap_err();
    assert_eq!(rec_err.to_string(), "stack overflow");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e_sizes() {
    run_js_transform("return 1", None, None, None, None, None)
        .await
        .unwrap();
    for n in [500, 1000, 2000, 5000, 10000, 20000] {
        let big = json!({
            "rows": (0..n)
                .map(|i| json!({"id": i, "name": format!("row {i}"), "amount": i as f64 * 1.5}))
                .collect::<Vec<_>>()
        });
        let s = Instant::now();
        let r = run_js_transform(
            "return value.rows.length",
            Some(&big),
            Some(&big),
            None,
            None,
            None,
        )
        .await;
        println!(
            "SIZE {n} {:?} {:?}",
            s.elapsed(),
            r.map_err(|e| e.to_string())
        );
    }
}
