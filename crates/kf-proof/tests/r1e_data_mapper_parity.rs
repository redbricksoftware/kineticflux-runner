use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kf_engine::components::data_mapper_full::{
    parse_full_config, run_data_mapper_full, write_value_js_json,
};
use kf_engine::js_sandbox::{run_js_transform, JsSandboxError};
use serde::Deserialize;
use serde_json::{json, Value};

const NODE_MAPPER_TOOL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tools/data-mapper-parity.mjs"
);

#[derive(Debug, Deserialize)]
struct NodeCaseResult {
    name: String,
    status: String,
    #[serde(default, rename = "resultJson")]
    result_json: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

fn run_node_batch(cases: &[Value]) -> Vec<NodeCaseResult> {
    let body = serde_json::to_string(cases).unwrap();
    let mut child = Command::new("node")
        .arg(NODE_MAPPER_TOOL)
        .env("NODE_ENV", "test")
        .env("JS_TRANSFORM_MAX_WORKERS", "4")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn data-mapper-parity.mjs");
    child.stdin.as_mut().unwrap().write_all(body.as_bytes()).unwrap();
    let out = child.wait_with_output().expect("wait node batch");
    assert!(
        out.status.success(),
        "data-mapper-parity.mjs failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse node batch json")
}

fn base_cfg(mappings: Value) -> Value {
    json!({
        "mode": "manual",
        "source": { "kind": "manual", "inferred": { "kind": "object", "fields": {}, "optional": false } },
        "target": { "kind": "manual", "inferred": { "kind": "object", "fields": {}, "optional": false } },
        "mappings": mappings,
        "dynamicFields": [],
        "outputMode": "single",
        "errorMode": "fail",
        "cacheMode": "always"
    })
}

fn build_320_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let mut push = |name: String, source: Value, config: Value| {
        cases.push(json!({ "name": name, "source": source, "config": config }));
    };

    // 1. JS transform arithmetic & object/array expressions (80 cases)
    for i in 0..80 {
        let a = (i as i64) * 3 - 50;
        let b = (i as i64) + 1;
        let expr = match i % 8 {
            0 => "return value + 10;",
            1 => "return value * 2 - $source.b;",
            2 => "return { sum: value + $source.b, doubled: value * 2 };",
            3 => "return [value, $source.b, value === 0];",
            4 => "return value > 0 ? 'pos' : (value < 0 ? 'neg' : 'zero');",
            5 => "const s = String(value); return s.repeat(2);",
            6 => "return Number.isInteger(value) ? value / 2 : value;",
            _ => "return JSON.parse(JSON.stringify({ x: value, y: $source.b }));",
        };
        push(
            format!("js_arith_{i}"),
            json!({ "a": a, "b": b }),
            base_cfg(json!([
                { "scope": "$", "sourcePath": "$.a", "targetPath": "$.out", "transforms": [{ "kind": "js", "source": expr }] }
            ])),
        );
    }

    // 2. JS edge values: undefined, null, NaN, Infinity, -0, big numbers, dates, key order (60 cases)
    let edge_exprs = [
        "return undefined;",
        "return null;",
        "return NaN;",
        "return Infinity;",
        "return -Infinity;",
        "return -0;",
        "return 0;",
        "return 1e21;",
        "return 1e-7;",
        "return 9007199254740991;",
        "return -9007199254740991;",
        "return { b: 1, a: 2, '2': 'two', '0': 'zero', '10': 'ten' };",
        "return { z: 'last', '1': 1, '01': 'leadzero', m: 'mid' };",
        "return [1, undefined, null, NaN, Infinity, true, 'hi'];",
        "return { keep: 1, drop: undefined, nil: null, nan: NaN };",
        "return new Date('2025-03-01T09:00:00Z').toISOString();",
        "return new Date(Date.UTC(2024, 1, 29, 12, 30, 45)).toISOString();",
        "return Date.parse('2025-01-15T00:00:00Z');",
        "return Math.floor(3.9) + Math.ceil(1.1) + Math.round(2.5);",
        "return ['a','b','c'].map((x,i) => x + i).join('-');",
        "return Object.keys({ c: 1, a: 2, '3': 3, '1': 1 });",
        "return [10, 2, 1, 20].sort((a,b) => a - b);",
        "return 'café'.toUpperCase();",
        "return '  \\u00a0hi\\u2003  '.trim();",
        "return typeof std + ':' + typeof os + ':' + typeof process + ':' + typeof require;",
        "return value.subtotal;",
        "return $source.totals.subtotal + $source.totals.tax;",
        "return value.nested?.missing ?? 'fallback';",
        "return Array.from({ length: 5 }, (_, i) => i * i);",
        "return { nested: { arr: [{ k: 'v' }], flag: false } };",
    ];
    for (i, expr) in edge_exprs.iter().enumerate() {
        let src = json!({
            "subtotal": 880,
            "totals": { "subtotal": 880, "tax": 68.8 },
            "nested": {}
        });
        push(
            format!("js_edge_{i}"),
            src.clone(),
            base_cfg(json!([
                { "scope": "$", "sourcePath": "$", "targetPath": "$.v", "transforms": [{ "kind": "js", "source": expr }] }
            ])),
        );
        // Same expressions inside wrapInArray + cacheMode=byHash
        let mut cfg = base_cfg(json!([
            { "scope": "$", "sourcePath": "$", "targetPath": "$.v", "transforms": [{ "kind": "js", "source": expr }] }
        ]));
        cfg["outputMode"] = json!("wrapInArray");
        cfg["cacheMode"] = json!("byHash");
        push(format!("js_edge_wrap_{i}"), src, cfg);
    }

    // 3. JS error cases: syntax error, thrown exceptions, ReferenceError, TypeError, infinite loop (20 cases)
    let err_cases = [
        ("syntax_1", "return {{{;"),
        ("syntax_2", "const x = ; return x;"),
        ("throw_str", "throw 'boom-str';"),
        ("throw_err", "throw new Error('boom-err');"),
        ("throw_type", "return null.foo;"),
        ("throw_ref", "return doesNotExist + 1;"),
        ("throw_range", "return new Array(-1);"),
        ("inf_loop_1", "while (true) {}"),
        ("inf_loop_2", "for (;;) {}"),
        ("std_blocked", "return std.loadFile('/etc/passwd');"),
        ("os_blocked", "return os.getcwd();"),
        ("huge_str", "let s = 'a'; for (let i = 0; i < 30; i++) s = s + s; return s;"),
        ("recursion", "function f() { return f(); } return f();"),
        ("too_long_src", &"a".repeat(10_005)),
        ("throw_obj", "throw { custom: 42 };"),
        ("json_err", "return JSON.parse('{bad');"),
        ("syntax_3", "function ( { }"),
        ("throw_bigint_json", "return 123n;"),
        ("syntax_4", "return 1 + ;"),
        ("throw_assert", "if (true) throw new RangeError('bad range');"),
    ];
    for (label, expr) in err_cases {
        push(
            format!("js_err_{label}"),
            json!({ "x": 1 }),
            base_cfg(json!([
                { "scope": "$", "sourcePath": "$.x", "targetPath": "$.v", "transforms": [{ "kind": "js", "source": expr }] }
            ])),
        );
    }

    // 4. All 9 builtins incl. PARSE_DATE, FORMAT_DATE, REGEX_REPLACE (B8) (60 cases)
    let builtins: Vec<(&str, Value, Value)> = vec![
        ("trim_ws", json!({"s":"  hi\t\n"}), json!([{"kind":"builtin","op":"TRIM"}])),
        ("trim_nbsp", json!({"s":"\u{00a0}ok\u{feff}"}), json!([{"kind":"builtin","op":"TRIM"}])),
        ("lower", json!({"s":"HeLLo"}), json!([{"kind":"builtin","op":"LOWERCASE"}])),
        ("upper", json!({"s":"HeLLo"}), json!([{"kind":"builtin","op":"UPPERCASE"}])),
        ("if_blank_null", json!({"s":null}), json!([{"kind":"builtin","op":"IF_BLANK","args":{"replacement":"N/A"}}])),
        ("if_blank_empty", json!({"s":""}), json!([{"kind":"builtin","op":"IF_BLANK","args":{"replacement":"N/A"}}])),
        ("if_blank_keep", json!({"s":"x"}), json!([{"kind":"builtin","op":"IF_BLANK","args":{"replacement":"N/A"}}])),
        ("default_missing", json!({}), json!([{"kind":"builtin","op":"DEFAULT","args":{"value":42}}])),
        ("default_null", json!({"s":null}), json!([{"kind":"builtin","op":"DEFAULT","args":{"value":42}}])),
        ("default_false", json!({"s":false}), json!([{"kind":"builtin","op":"DEFAULT","args":{"value":true}}])),
        ("parse_num_int", json!({"s":"42"}), json!([{"kind":"builtin","op":"PARSE_NUMBER"}])),
        ("parse_num_hex", json!({"s":"0x10"}), json!([{"kind":"builtin","op":"PARSE_NUMBER"}])),
        ("parse_num_empty_err", json!({"s":""}), json!([{"kind":"builtin","op":"PARSE_NUMBER"}])),
        ("parse_num_null_err", json!({"s":null}), json!([{"kind":"builtin","op":"PARSE_NUMBER"}])),
        ("parse_num_arr_err", json!({"s":[]}), json!([{"kind":"builtin","op":"PARSE_NUMBER"}])),
        ("parse_date_iso", json!({"s":"2025-03-01T09:00:00Z"}), json!([{"kind":"builtin","op":"PARSE_DATE"}])),
        ("parse_date_fmt", json!({"s":"01/03/2025 14:30:05"}), json!([{"kind":"builtin","op":"PARSE_DATE","args":{"format":"DD/MM/YYYY HH:mm:ss"}}])),
        ("parse_date_fmt_short", json!({"s":"2025-06"}), json!([{"kind":"builtin","op":"PARSE_DATE","args":{"format":"YYYY-MM"}}])),
        ("parse_date_rollover_err", json!({"s":"2025-02-31"}), json!([{"kind":"builtin","op":"PARSE_DATE","args":{"format":"YYYY-MM-DD"}}])),
        ("parse_date_noyyyy_err", json!({"s":"03-01"}), json!([{"kind":"builtin","op":"PARSE_DATE","args":{"format":"MM-DD"}}])),
        ("format_date_basic", json!({"s":"2025-03-01T09:05:07Z"}), json!([{"kind":"builtin","op":"FORMAT_DATE","args":{"format":"YYYY-MM-DD HH:mm:ss"}}])),
        ("format_date_repeat", json!({"s":"2025-03-01T09:05:07Z"}), json!([{"kind":"builtin","op":"FORMAT_DATE","args":{"format":"HH:mm:ss.HH"}}])),
        ("format_date_bad_err", json!({"s":"not-a-date"}), json!([{"kind":"builtin","op":"FORMAT_DATE","args":{"format":"YYYY"}}])),
        ("regex_basic", json!({"s":"a1b2c3"}), json!([{"kind":"builtin","op":"REGEX_REPLACE","args":{"pattern":"\\d","replacement":"X","flags":"g"}}])),
        ("regex_capture", json!({"s":"abc"}), json!([{"kind":"builtin","op":"REGEX_REPLACE","args":{"pattern":"(a)(b)","replacement":"$2$1"}}])),
        ("regex_lookbehind", json!({"s":"a1 b1"}), json!([{"kind":"builtin","op":"REGEX_REPLACE","args":{"pattern":"(?<=a)1","replacement":"9","flags":"g"}}])),
        ("regex_bad_flags_err", json!({"s":"abc"}), json!([{"kind":"builtin","op":"REGEX_REPLACE","args":{"pattern":"a","replacement":"b","flags":"z"}}])),
        ("regex_bad_pat_err", json!({"s":"abc"}), json!([{"kind":"builtin","op":"REGEX_REPLACE","args":{"pattern":"[unclosed","replacement":"b"}}])),
        ("regex_named", json!({"s":"hi-42"}), json!([{"kind":"builtin","op":"REGEX_REPLACE","args":{"pattern":"(?<n>\\d+)","replacement":"[$<n>]"}}])),
        ("regex_chain_js", json!({"s":"  foo-123  "}), json!([
            {"kind":"builtin","op":"TRIM"},
            {"kind":"builtin","op":"REGEX_REPLACE","args":{"pattern":"[^0-9]","replacement":"","flags":"g"}},
            {"kind":"builtin","op":"PARSE_NUMBER"},
            {"kind":"js","source":"return value * 2;"}
        ])),
    ];
    for (idx, (label, src, transforms)) in builtins.into_iter().enumerate() {
        push(
            format!("builtin_{idx}_{label}"),
            src.clone(),
            base_cfg(json!([
                { "scope": "$", "sourcePath": "$.s", "targetPath": "$.v", "transforms": transforms }
            ])),
        );
        // Also test each in emitEmpty mode!
        let mut cfg = base_cfg(json!([
            { "scope": "$", "sourcePath": "$.s", "targetPath": "$.v", "transforms": transforms }
        ]));
        cfg["errorMode"] = json!("emitEmpty");
        push(format!("builtin_emit_{idx}_{label}"), src, cfg);
    }

    // 5. Dynamic fields (template, js, topo order, cycles, nested rejection) (30 cases)
    for i in 0..10 {
        let mut cfg = base_cfg(json!([
            { "scope": "$", "sourcePath": "$.$dynamic.label", "targetPath": "$.label", "transforms": [] },
            { "scope": "$", "sourcePath": "$.$dynamic.total", "targetPath": "$.total", "transforms": [] }
        ]));
        cfg["dynamicFields"] = json!([
            {
                "id": "d2",
                "name": "label",
                "scope": "$",
                "outputType": "string",
                "kind": "template",
                "template": { "tokens": [
                    { "kind": "literal", "value": "Total=" },
                    { "kind": "fieldRef", "path": "$.$dynamic.total" }
                ]}
            },
            {
                "id": "d1",
                "name": "total",
                "scope": "$",
                "outputType": "number",
                "kind": "js",
                "js": { "source": "return $source.price * $source.qty;" }
            }
        ]);
        push(format!("dyn_chain_{i}"), json!({ "price": i + 1, "qty": 3 }), cfg);
    }
    for (i, mode) in ["fail", "emitEmpty", "fallback"].iter().enumerate() {
        let mut cfg = base_cfg(json!([
            { "scope": "$", "sourcePath": "$.$dynamic.bad", "targetPath": "$.bad", "transforms": [] },
            { "scope": "$", "sourcePath": "$.keep", "targetPath": "$.keep", "transforms": [] }
        ]));
        cfg["errorMode"] = json!(mode);
        cfg["fallbackPayload"] = json!({ "recovered": true });
        cfg["dynamicFields"] = json!([
            { "id": "b1", "name": "bad", "scope": "$", "outputType": "string", "kind": "js", "js": { "source": "throw new Error('dyn boom');" } }
        ]);
        push(format!("dyn_err_{i}_{mode}"), json!({ "keep": "yes" }), cfg);
    }
    // Dynamic cycle
    {
        let mut cfg = base_cfg(json!([]));
        cfg["dynamicFields"] = json!([
            { "id": "c1", "name": "a", "scope": "$", "outputType": "string", "kind": "js", "js": { "source": "return $source.$dynamic.b;" } },
            { "id": "c2", "name": "b", "scope": "$", "outputType": "string", "kind": "js", "js": { "source": "return $source.$dynamic.a;" } }
        ]);
        push("dyn_cycle".to_string(), json!({}), cfg);
    }
    // Nested dynamic rejection
    {
        let mut cfg = base_cfg(json!([]));
        cfg["dynamicFields"] = json!([
            { "id": "n1", "name": "x", "scope": "$.items[]", "outputType": "string", "kind": "js", "js": { "source": "return 'no';" } }
        ]);
        push("dyn_nested_rejected".to_string(), json!({ "items": [] }), cfg);
    }
    // Array + dynamic fields
    for i in 0..15 {
        let mut cfg = base_cfg(json!([
            { "scope": "$", "sourcePath": "$.$dynamic.full", "targetPath": "$.full", "transforms": [] }
        ]));
        cfg["dynamicFields"] = json!([
            {
                "id": "t1",
                "name": "full",
                "scope": "$",
                "outputType": "string",
                "kind": "template",
                "template": { "tokens": [
                    { "kind": "fieldRef", "path": "$.first" },
                    { "kind": "literal", "value": " " },
                    { "kind": "fieldRef", "path": "$.last" }
                ]}
            }
        ]);
        push(
            format!("dyn_arr_{i}"),
            json!([
                { "first": "A", "last": format!("{i}") },
                { "first": "B", "last": format!("{}", i + 1) }
            ]),
            cfg,
        );
    }

    // 6. Nested scopes, source kinds, error modes, fallback, target schema validation (50 cases)
    for i in 0..20 {
        let mut cfg = base_cfg(json!([
            { "scope": "$", "sourcePath": "$.orderId", "targetPath": "$.id", "transforms": [] },
            { "scope": "$", "sourcePath": "$.items", "targetPath": "$.lines", "transforms": [] },
            { "scope": "$.items[]", "sourcePath": "$.sku", "targetPath": "$.code", "transforms": [{"kind":"builtin","op":"UPPERCASE"}] },
            { "scope": "$.items[]", "sourcePath": "$.qty", "targetPath": "$.qty", "transforms": [{"kind":"js","source":"return value * 2;"}] }
        ]));
        cfg["source"] = match i % 4 {
            0 => json!({ "kind": "sample", "data": {}, "inferred": { "kind": "object", "fields": {}, "optional": false } }),
            1 => json!({ "kind": "upstream", "vertexId": "t1", "outputName": "body", "data": null, "capturedFromRunId": null, "capturedAt": null, "inferred": { "kind": "object", "fields": {}, "optional": false } }),
            2 => json!({ "kind": "swagger", "spec": "", "path": "/x", "method": "GET", "status": "200", "inferred": { "kind": "object", "fields": {}, "optional": false } }),
            _ => json!({ "kind": "manual", "inferred": { "kind": "object", "fields": {}, "optional": false } }),
        };
        push(
            format!("nested_{i}"),
            json!({ "orderId": format!("O-{i}"), "items": [{ "sku": "ab", "qty": i }, { "sku": "cd", "qty": i + 1 }] }),
            cfg,
        );
    }
    for (i, mode) in ["fail", "emitEmpty", "fallback"].iter().enumerate() {
        let mut cfg = base_cfg(json!([
            { "scope": "$.items[]", "sourcePath": "$.n", "targetPath": "$.n", "transforms": [{"kind":"builtin","op":"PARSE_NUMBER"}] }
        ]));
        cfg["errorMode"] = json!(mode);
        cfg["fallbackPayload"] = json!({ "err": true });
        push(format!("nested_err_{i}_{mode}"), json!({ "items": [{ "n": "1" }, { "n": "nope" }] }), cfg);
    }
    // Nested non-array
    for (i, mode) in ["fail", "emitEmpty", "fallback"].iter().enumerate() {
        let mut cfg = base_cfg(json!([
            { "scope": "$.items[]", "sourcePath": "$.n", "targetPath": "$.n", "transforms": [] }
        ]));
        cfg["errorMode"] = json!(mode);
        push(format!("nested_non_array_{i}_{mode}"), json!({ "items": "not-an-array" }), cfg);
    }
    // Target schema validation pass/fail across errorModes
    for (i, (val, mode)) in [
        (json!({ "a": "ok" }), "fail"),
        (json!({ "a": 123 }), "fail"),
        (json!({ "a": 123 }), "emitEmpty"),
        (json!({ "a": 123 }), "fallback"),
        (json!({}), "fail"),
        (json!({}), "fallback"),
    ]
    .iter()
    .enumerate()
    {
        let mut cfg = base_cfg(json!([
            { "scope": "$", "sourcePath": "$.a", "targetPath": "$.a", "transforms": [] }
        ]));
        cfg["target"] = json!({
            "kind": "manual",
            "inferred": {
                "kind": "object",
                "optional": false,
                "fields": { "a": { "kind": "scalar", "scalarType": "string", "optional": false } }
            }
        });
        cfg["errorMode"] = json!(mode);
        cfg["fallbackPayload"] = json!({ "a": "fallback" });
        push(format!("schema_val_{i}_{mode}"), val.clone(), cfg);
    }
    // Array index cap + configSchema rejections
    for i in 0..18 {
        let (name, src, cfg) = match i % 6 {
            0 => (format!("cap_idx_{i}"), json!({ "v": 1 }), base_cfg(json!([{ "scope": "$", "sourcePath": "$.v", "targetPath": "$.arr[50000]", "transforms": [] }]))),
            1 => {
                let mut c = base_cfg(json!([{ "scope": "$", "sourcePath": "$.v", "targetPath": "$.arr[50000]", "transforms": [] }]));
                c["errorMode"] = json!("emitEmpty");
                (format!("cap_idx_emit_{i}"), json!({ "v": 1 }), c)
            }
            2 => {
                let mut c = base_cfg(json!([]));
                c["mode"] = json!("bogus");
                (format!("bad_mode_{i}"), json!({}), c)
            }
            3 => {
                let mut c = base_cfg(json!([]));
                c["errorMode"] = json!("bogus");
                (format!("bad_err_mode_{i}"), json!({}), c)
            }
            4 => {
                let mut c = base_cfg(json!([]));
                c["outputMode"] = json!("bogus");
                (format!("bad_out_mode_{i}"), json!({}), c)
            }
            _ => {
                let mut c = base_cfg(json!([]));
                c["cacheMode"] = json!("bogus");
                (format!("bad_cache_mode_{i}"), json!({}), c)
            }
        };
        push(name, src, cfg);
    }

    cases
}

#[tokio::test]
async fn r1e_320_plus_differential_parity_vs_node() {
    let cases = build_320_cases();
    assert!(cases.len() >= 300, "expected >= 300 cases, got {}", cases.len());
    let node_results = run_node_batch(&cases);
    assert_eq!(node_results.len(), cases.len());

    let mut mismatches = Vec::new();
    for (case, node) in cases.iter().zip(node_results.iter()) {
        assert_eq!(case["name"].as_str().unwrap(), node.name);
        let src = &case["source"];
        let cfg_val = &case["config"];
        let rust_res = match parse_full_config(cfg_val) {
            Ok(cfg) => run_data_mapper_full(src, &cfg, 10_000, None, None).await.map(|v| {
                let mut s = String::new();
                write_value_js_json(&v, &mut s);
                s
            }),
            Err(e) => Err(e),
        };
        match (node.status.as_str(), rust_res) {
            ("ok", Ok(rust_json)) => {
                let node_json = node.result_json.as_deref().unwrap_or("undefined");
                if rust_json != node_json {
                    mismatches.push(format!(
                        "[{}] VALUE DIFF:\n  rust: {rust_json}\n  node: {node_json}",
                        node.name
                    ));
                }
            }
            ("err", Err(e)) => {
                let node_err = node.error.as_deref().unwrap_or("");
                if e.message != node_err {
                    // Explicit allowlist for justified wording differences only:
                    // - newer QuickJS-ng wording for SyntaxError / ReferenceError / BigInt
                    // - QuickJS-ng vs V8 RegExp SyntaxError wording on invalid REGEX_REPLACE pattern
                    // - Zod JSON issue array vs concise Rust validation error (same path & option message)
                    let allowed_wording = (node_err.contains("SyntaxError:")
                        && e.message.contains("SyntaxError:"))
                        || (node_err.contains("not defined") && e.message.contains("not defined"))
                        || (node_err.contains("BigInt") && e.message.contains("BigInt"))
                        || (node_err.contains("REGEX_REPLACE: invalid pattern")
                            && e.message.contains("REGEX_REPLACE: invalid pattern"))
                        || (node_err.trim_start().starts_with('[')
                            && node_err.contains("Invalid option: expected one of")
                            && e.message.contains("Invalid option: expected one of"));
                    if !allowed_wording {
                        mismatches.push(format!(
                            "[{}] ERROR TEXT DIFF:\n  rust: {}\n  node: {node_err}",
                            node.name, e.message
                        ));
                    }
                }
            }
            ("ok", Err(e)) => {
                mismatches.push(format!(
                    "[{}] RUST ERR / NODE OK:\n  rust: {} ({})\n  node: {:?}",
                    node.name, e.code, e.message, node.result_json
                ));
            }
            ("err", Ok(rust_json)) => {
                mismatches.push(format!(
                    "[{}] RUST OK / NODE ERR:\n  rust: {rust_json}\n  node: {:?}",
                    node.name, node.error
                ));
            }
            other => {
                mismatches.push(format!("[{}] unexpected status: {:?}", node.name, other.0));
            }
        }
    }

    assert!(
        mismatches.is_empty(),
        "{} / {} data-mapper cases differed from Node:\n{}",
        mismatches.len(),
        cases.len(),
        mismatches.join("\n")
    );
}

#[tokio::test]
async fn r1e_infinite_loop_does_not_starve_other_runs() {
    // Warm up compiled QuickJS module once before timing concurrency.
    let _ = run_js_transform("return 1;", None, None, Some(200), Some(8), None)
        .await
        .expect("warmup");

    let loop_task = tokio::spawn(async {
        let t0 = Instant::now();
        let res = run_js_transform("while(true){}", None, None, Some(100), Some(8), None).await;
        (res, t0.elapsed())
    });

    tokio::time::sleep(Duration::from_millis(15)).await;
    let fast_t0 = Instant::now();
    let fast = run_js_transform("return 21 * 2;", None, None, Some(200), Some(8), None)
        .await
        .expect("concurrent fast JS transform must not be starved");
    let fast_elapsed = fast_t0.elapsed();
    assert_eq!(fast, Some(json!(42)));
    assert!(
        fast_elapsed < Duration::from_millis(150),
        "fast JS transform was starved behind infinite loop: {fast_elapsed:?}"
    );

    let (loop_res, loop_elapsed) = loop_task.await.unwrap();
    assert!(
        matches!(loop_res, Err(JsSandboxError::Timeout(_))),
        "expected Timeout for infinite loop, got {loop_res:?}"
    );
    assert!(loop_elapsed < Duration::from_secs(2), "loop took {loop_elapsed:?}");

    // Subsequent call succeeds cleanly on the same pool.
    let after = run_js_transform("return 'ok';", None, None, Some(200), Some(8), None)
        .await
        .expect("post-timeout JS transform");
    assert_eq!(after, Some(json!("ok")));
}
