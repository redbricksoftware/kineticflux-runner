use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use kf_engine::components::triggers::{filter_headers, EventFilterArgs, EventFilterFn};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotEdge, SnapshotNode};
use serde_json::{json, Value};

const NODE_HARNESS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/step-parity-harness.mjs");

async fn run_node_batch(specs: &[Value]) -> Vec<Value> {
    let body = serde_json::to_string(specs).expect("serialize batch");
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new("node")
            .arg(NODE_HARNESS)
            .env("NODE_ENV", "development")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn d1 node harness");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "d1 node harness failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("valid JSON from d1 node harness")
    })
    .await
    .expect("join node harness task")
}

fn rust_outputs_to_json(res: &kf_engine::engine::RunResult, vertex_id: &str) -> Value {
    let mut obj = serde_json::Map::new();
    if let Some(handles) = res.outputs.get(vertex_id) {
        for (k, v) in handles {
            let parsed: Value =
                serde_json::from_str(v.as_str()).expect("valid raw_json output handle");
            obj.insert(k.clone(), parsed);
        }
    }
    Value::Object(obj)
}

fn run_single_trigger_snap(
    component_id: &str,
    version: u64,
    config: Value,
    seed: Option<Value>,
) -> RunSnapshot {
    let mut inputs = HashMap::new();
    if let Some(s) = seed {
        inputs.insert("trig".to_string(), s);
    }
    RunSnapshot {
        run_id: "run-d1-parity".to_string(),
        organization_id: Some("org-d1".to_string()),
        nodes: vec![SnapshotNode {
            id: "trig".to_string(),
            component_id: component_id.to_string(),
            component_version: json!(version),
            data: config,
        }],
        edges: vec![],
        inputs,
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: vec![],
        secret_outputs: HashMap::new(),
    }
}

fn merged_for_node(config: &Value, seed: Option<&Value>) -> Value {
    let mut m = config.as_object().cloned().unwrap_or_default();
    if let Some(Value::Object(s)) = seed {
        for (k, v) in s {
            if k == "__proto__" || k == "constructor" || k == "prototype" {
                continue;
            }
            m.insert(k.clone(), v.clone());
        }
    }
    Value::Object(m)
}

fn assert_json_eq_preserving_key_order(label: &str, node_val: &Value, rust_val: &Value) {
    let ns = serde_json::to_string(node_val).unwrap();
    let rs = serde_json::to_string(rust_val).unwrap();
    assert_eq!(ns, rs, "JSON mismatch for {label}:\n  node: {ns}\n  rust: {rs}");
}

fn is_iso_utc(s: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(s).is_ok() && s.ends_with('Z')
}

#[tokio::test]
async fn d1_webhook_trigger_node_vs_rust_parity() {
    let default_cfg = json!({
        "endpoint": "{{backendUrl}}/webhooks/{{flowId}}/{{triggerId}}",
        "apiKey": "display-key",
        "samplePayload": "{\"sample\":true}",
        "requireSignature": false,
        "curlExample": "curl '{{backendUrl}}/webhooks/{{flowId}}/{{triggerId}}'",
        "pollingCurlExample": "curl '{{backendUrl}}/webhooks/{{flowId}}/{{triggerId}}/runs/{flowRunId}'"
    });

    struct Case {
        name: &'static str,
        config: Value,
        seed: Option<Value>,
        expect_ok: bool,
    }

    let cases = vec![
        Case {
            name: "seeded_object_with_auth_headers_stripped",
            config: default_cfg.clone(),
            seed: Some(json!({
                "body": { "user": { "name": "Alice", "id": 42 }, "tags": ["a", "b"] },
                "headers": {
                    "Content-Type": "application/json",
                    "X-Api-Key": "secret-1",
                    "x-api-key": "secret-2",
                    "Authorization": "Bearer secret-3",
                    "X-KF-Signature": "sha256=deadbeef",
                    "X-Kf-Timestamp": "1700000000",
                    "X-Custom": "keep-me"
                },
                "query": { "page": "2", "sort": "asc" }
            })),
            expect_ok: true,
        },
        Case {
            name: "body_absent_falls_back_to_sample_payload",
            config: default_cfg.clone(),
            seed: None,
            expect_ok: true,
        },
        Case {
            name: "body_null_does_not_use_sample_payload",
            config: default_cfg.clone(),
            seed: Some(json!({ "body": null, "headers": {}, "query": {} })),
            expect_ok: true,
        },
        Case {
            name: "body_false_preserved",
            config: default_cfg.clone(),
            seed: Some(json!({ "body": false })),
            expect_ok: true,
        },
        Case {
            name: "body_zero_preserved",
            config: default_cfg.clone(),
            seed: Some(json!({ "body": 0 })),
            expect_ok: true,
        },
        Case {
            name: "body_empty_string_preserved",
            config: default_cfg.clone(),
            seed: Some(json!({ "body": "" })),
            expect_ok: true,
        },
        Case {
            name: "body_array_preserved",
            config: default_cfg.clone(),
            seed: Some(json!({ "body": [1, "two", { "three": 3 }] })),
            expect_ok: true,
        },
        Case {
            name: "invalid_sample_payload_falls_back_to_empty_object",
            config: json!({ "samplePayload": "{not valid json" }),
            seed: None,
            expect_ok: true,
        },
        Case {
            name: "blank_sample_payload_falls_back_to_empty_object",
            config: json!({ "samplePayload": "   " }),
            seed: None,
            expect_ok: true,
        },
        Case {
            name: "headers_wrong_type_number",
            config: default_cfg.clone(),
            seed: Some(json!({ "body": {}, "headers": { "x-num": 123 } })),
            expect_ok: false,
        },
        Case {
            name: "headers_explicit_null",
            config: default_cfg.clone(),
            seed: Some(json!({ "body": {}, "headers": null })),
            expect_ok: false,
        },
        Case {
            name: "query_wrong_type_array",
            config: default_cfg.clone(),
            seed: Some(json!({ "body": {}, "query": ["a"] })),
            expect_ok: false,
        },
        Case {
            name: "query_non_string_value",
            config: default_cfg.clone(),
            seed: Some(json!({ "body": {}, "query": { "flag": true } })),
            expect_ok: false,
        },
    ];

    let node_specs: Vec<Value> = cases
        .iter()
        .map(|c| {
            json!({
                "component": "generic.webhook_trigger",
                "inputs": merged_for_node(&c.config, c.seed.as_ref()),
            })
        })
        .collect();
    let node_results = run_node_batch(&node_specs).await;

    let mut node_ok = 0usize;
    let mut node_err = 0usize;
    for (case, node_res) in cases.iter().zip(node_results.iter()) {
        let snap = run_single_trigger_snap(
            "generic.webhook_trigger",
            1,
            case.config.clone(),
            case.seed.clone(),
        );
        let opts = EngineOptions {
            clock: Arc::new(|| "2026-12-31T12:00:00.000Z".to_string()),
            ..EngineOptions::default()
        };
        let rust_res = execute_run(&snap, &HashMap::new(), &opts).await;

        let n_ok = node_res.get("ok").and_then(Value::as_bool).unwrap_or(false);
        if n_ok {
            node_ok += 1;
        } else {
            node_err += 1;
        }
        assert_eq!(n_ok, case.expect_ok, "node ok mismatch on {}", case.name);
        assert_eq!(
            rust_res.status == "SUCCEEDED",
            n_ok,
            "rust status {} != node ok {} on {}: rust_err={:?} node_err={:?}",
            rust_res.status,
            n_ok,
            case.name,
            rust_res.error,
            node_res.get("error")
        );

        if n_ok {
            let node_out = node_res.get("output").unwrap();
            let rust_out = rust_outputs_to_json(&rust_res, "trig");
            assert_json_eq_preserving_key_order(case.name, node_out, &rust_out);
        }
    }
    assert_eq!((node_ok, node_err), (9, 4));
}

#[tokio::test]
async fn d1_manual_and_schedule_triggers_node_vs_rust_parity() {
    let specs = vec![
        json!({
            "component": "generic.manual_trigger",
            "inputs": {},
            "actorUserId": "user-42"
        }),
        json!({
            "component": "generic.manual_trigger",
            "inputs": {},
        }),
        json!({
            "component": "generic.schedule_trigger",
            "inputs": {},
        }),
        json!({
            "component": "generic.schedule_trigger",
            "inputs": { "scheduledFor": "2026-12-31T09:00:00.000Z", "timezone": "America/New_York" },
        }),
        json!({
            "component": "generic.schedule_trigger",
            "inputs": { "scheduledFor": 12345, "timezone": null },
        }),
    ];
    let node_results = run_node_batch(&specs).await;

    // 1. manual_trigger with actorUserId
    let m1 = execute_run(
        &run_single_trigger_snap("generic.manual_trigger", 1, json!({}), None),
        &HashMap::new(),
        &EngineOptions {
            actor_user_id: Some("user-42".to_string()),
            ..EngineOptions::default()
        },
    )
    .await;
    assert_eq!(m1.status, "SUCCEEDED");
    let m1_out = rust_outputs_to_json(&m1, "trig");
    assert_eq!(node_results[0]["ok"], true);
    assert_eq!(m1_out["trigger"]["triggeredBy"], node_results[0]["output"]["trigger"]["triggeredBy"]);
    assert_eq!(m1_out["trigger"]["triggeredBy"], "user-42");
    assert!(is_iso_utc(m1_out["trigger"]["triggeredAt"].as_str().unwrap()));
    assert!(is_iso_utc(node_results[0]["output"]["trigger"]["triggeredAt"].as_str().unwrap()));

    // 2. manual_trigger without actorUserId -> "unknown"
    let m2 = execute_run(
        &run_single_trigger_snap("generic.manual_trigger", 1, json!({}), None),
        &HashMap::new(),
        &EngineOptions::default(),
    )
    .await;
    assert_eq!(m2.status, "SUCCEEDED");
    let m2_out = rust_outputs_to_json(&m2, "trig");
    assert_eq!(node_results[1]["ok"], true);
    assert_eq!(m2_out["trigger"]["triggeredBy"], node_results[1]["output"]["trigger"]["triggeredBy"]);
    assert_eq!(m2_out["trigger"]["triggeredBy"], "unknown");

    // 3. schedule_trigger default -> scheduledFor == firedAt, timezone == "UTC"
    let s1 = execute_run(
        &run_single_trigger_snap("generic.schedule_trigger", 2, json!({}), None),
        &HashMap::new(),
        &EngineOptions {
            clock: Arc::new(|| "2026-12-31T14:00:00.000Z".to_string()),
            ..EngineOptions::default()
        },
    )
    .await;
    assert_eq!(s1.status, "SUCCEEDED");
    let s1_out = rust_outputs_to_json(&s1, "trig");
    assert_eq!(node_results[2]["ok"], true);
    assert_eq!(s1_out["trigger"]["scheduledFor"], s1_out["trigger"]["firedAt"]);
    assert_eq!(s1_out["trigger"]["timezone"], node_results[2]["output"]["trigger"]["timezone"]);
    assert_eq!(s1_out["trigger"]["timezone"], "UTC");

    // 4. schedule_trigger seeded scheduledFor + timezone (seed overrides config timezone)
    let s2 = execute_run(
        &run_single_trigger_snap(
            "generic.schedule_trigger",
            2,
            json!({ "timezone": "UTC" }),
            Some(json!({ "scheduledFor": "2026-12-31T09:00:00.000Z", "timezone": "America/New_York" })),
        ),
        &HashMap::new(),
        &EngineOptions {
            clock: Arc::new(|| "2026-12-31T09:00:05.000Z".to_string()),
            ..EngineOptions::default()
        },
    )
    .await;
    assert_eq!(s2.status, "SUCCEEDED");
    let s2_out = rust_outputs_to_json(&s2, "trig");
    assert_eq!(node_results[3]["ok"], true);
    assert_eq!(s2_out["trigger"]["scheduledFor"], node_results[3]["output"]["trigger"]["scheduledFor"]);
    assert_eq!(s2_out["trigger"]["timezone"], node_results[3]["output"]["trigger"]["timezone"]);
    assert!(is_iso_utc(s2_out["trigger"]["firedAt"].as_str().unwrap()));

    // 5. schedule_trigger non-string scheduledFor/timezone fallback
    let s3 = execute_run(
        &run_single_trigger_snap(
            "generic.schedule_trigger",
            2,
            json!({}),
            Some(json!({ "scheduledFor": 12345, "timezone": null })),
        ),
        &HashMap::new(),
        &EngineOptions {
            clock: Arc::new(|| "2026-12-31T14:00:00.000Z".to_string()),
            ..EngineOptions::default()
        },
    )
    .await;
    assert_eq!(s3.status, "SUCCEEDED");
    let s3_out = rust_outputs_to_json(&s3, "trig");
    assert_eq!(node_results[4]["ok"], true);
    assert_eq!(s3_out["trigger"]["scheduledFor"], s3_out["trigger"]["firedAt"]);
    assert_eq!(s3_out["trigger"]["timezone"], node_results[4]["output"]["trigger"]["timezone"]);
    assert_eq!(s3_out["trigger"]["timezone"], "UTC");
}

#[tokio::test]
async fn d1_flow_input_trigger_node_vs_rust_parity() {
    struct Case {
        name: &'static str,
        declared: Value,
        seed: Option<Value>,
        expect_ok: bool,
        expect_err_substr: Option<&'static str>,
    }

    let cases = vec![
        Case {
            name: "all_six_canonical_types_and_coercions",
            declared: json!([
                { "name": "s", "type": "STRING", "required": true },
                { "name": "n", "type": "NUMBER", "required": true },
                { "name": "b", "type": "BOOLEAN", "required": true },
                { "name": "o", "type": "OBJECT", "required": true },
                { "name": "a", "type": "ARRAY", "required": true },
                { "name": "e", "type": "ENUM", "required": true, "enumValues": ["red", "blue"] }
            ]),
            seed: Some(json!({
                "s": 123,
                "n": " 42.5 ",
                "b": "TRUE",
                "o": { "k": "v" },
                "a": [1, 2, 3],
                "e": "blue"
            })),
            expect_ok: true,
            expect_err_substr: None,
        },
        Case {
            name: "aliases_case_insensitive",
            declared: json!([
                { "name": "t", "type": " text " },
                { "name": "i", "type": "INT" },
                { "name": "g", "type": "integer" },
                { "name": "f", "type": "Float" },
                { "name": "bl", "type": "bool" },
                { "name": "j", "type": "json" },
                { "name": "l", "type": "list" }
            ]),
            seed: Some(json!({
                "t": true,
                "i": "7",
                "g": 9,
                "f": "1.25",
                "bl": "0",
                "j": { "ok": true },
                "l": ["x"]
            })),
            expect_ok: true,
            expect_err_substr: None,
        },
        Case {
            name: "defaults_prefault_with_coercion_and_optional_omitted",
            declared: json!([
                { "name": "count", "type": "NUMBER", "default": "42" },
                { "name": "enabled", "type": "BOOLEAN", "default": "1" },
                { "name": "label", "type": "STRING", "default": 99 },
                { "name": "opt", "type": "STRING", "required": false }
            ]),
            seed: Some(json!({})),
            expect_ok: true,
            expect_err_substr: None,
        },
        Case {
            name: "required_absent_fails",
            declared: json!([{ "name": "email", "type": "STRING", "required": true }]),
            seed: Some(json!({})),
            expect_ok: false,
            expect_err_substr: Some("email"),
        },
        Case {
            name: "number_empty_string_rejected",
            declared: json!([{ "name": "n", "type": "NUMBER", "required": true }]),
            seed: Some(json!({ "n": "   " })),
            expect_ok: false,
            expect_err_substr: Some("number"),
        },
        Case {
            name: "number_rejects_bool_and_null",
            declared: json!([{ "name": "n", "type": "NUMBER", "required": true }]),
            seed: Some(json!({ "n": true })),
            expect_ok: false,
            expect_err_substr: Some("number"),
        },
        Case {
            name: "string_rejects_object",
            declared: json!([{ "name": "s", "type": "STRING", "required": true }]),
            seed: Some(json!({ "s": { "bad": 1 } })),
            expect_ok: false,
            expect_err_substr: Some("s"),
        },
        Case {
            name: "string_rejects_null",
            declared: json!([{ "name": "s", "type": "STRING", "required": true }]),
            seed: Some(json!({ "s": null })),
            expect_ok: false,
            expect_err_substr: Some("s"),
        },
        Case {
            name: "boolean_rejects_maybe",
            declared: json!([{ "name": "b", "type": "BOOLEAN", "required": true }]),
            seed: Some(json!({ "b": "maybe" })),
            expect_ok: false,
            expect_err_substr: Some("b"),
        },
        Case {
            name: "enum_rejects_unknown_value",
            declared: json!([{ "name": "e", "type": "ENUM", "required": true, "enumValues": ["a", "b"] }]),
            seed: Some(json!({ "e": "c" })),
            expect_ok: false,
            expect_err_substr: Some("e"),
        },
        Case {
            name: "enum_empty_values_rejected",
            declared: json!([{ "name": "e", "type": "ENUM", "enumValues": [] }]),
            seed: Some(json!({})),
            expect_ok: false,
            expect_err_substr: Some("ENUM field 'e' has no enumValues"),
        },
        Case {
            name: "unknown_type_date_rejected",
            declared: json!([{ "name": "when", "type": "date" }]),
            seed: Some(json!({ "when": "2026-01-01" })),
            expect_ok: false,
            expect_err_substr: Some("Unknown flow I/O type 'date' on field 'when'"),
        },
        Case {
            name: "proto_type_rejected_loudly",
            declared: json!([{ "name": "other", "type": "__proto__" }]),
            seed: Some(json!({})),
            expect_ok: false,
            expect_err_substr: Some("Unknown flow I/O type '__proto__' on field 'other'"),
        },
        Case {
            name: "non_string_type_rejected_loudly",
            declared: json!([{ "name": "x", "type": null }]),
            seed: Some(json!({})),
            expect_ok: false,
            expect_err_substr: Some("Unknown flow I/O type '[object Null]' on field 'x'"),
        },
        Case {
            name: "extra_unlisted_seed_keys_not_emitted",
            declared: json!([{ "name": "ok", "type": "STRING", "required": true }]),
            seed: Some(json!({ "ok": "yes", "extra": "leak" })),
            expect_ok: true,
            expect_err_substr: None,
        },
    ];

    let node_specs: Vec<Value> = cases
        .iter()
        .map(|c| {
            let cfg = json!({ "__inputs": c.declared });
            json!({
                "component": "generic.flow_input_trigger",
                "inputs": merged_for_node(&cfg, c.seed.as_ref()),
            })
        })
        .collect();
    let node_results = run_node_batch(&node_specs).await;

    let mut node_ok = 0usize;
    let mut node_err = 0usize;
    for (case, node_res) in cases.iter().zip(node_results.iter()) {
        let cfg = json!({ "__inputs": case.declared });
        let snap = run_single_trigger_snap(
            "generic.flow_input_trigger",
            1,
            cfg,
            case.seed.clone(),
        );
        let rust_res = execute_run(&snap, &HashMap::new(), &EngineOptions::default()).await;

        let n_ok = node_res.get("ok").and_then(Value::as_bool).unwrap_or(false);
        if n_ok {
            node_ok += 1;
        } else {
            node_err += 1;
        }
        assert_eq!(n_ok, case.expect_ok, "node ok mismatch on {}", case.name);
        assert_eq!(
            rust_res.status == "SUCCEEDED",
            n_ok,
            "rust status {} != node ok {} on {}: rust_err={:?} node_err={:?}",
            rust_res.status,
            n_ok,
            case.name,
            rust_res.error,
            node_res.get("error")
        );

        if n_ok {
            // Compare sorted key map (BTreeMap holds top-level vertex output handles in Rust).
            let node_map: BTreeMap<String, Value> = node_res["output"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let rust_map: BTreeMap<String, Value> = rust_outputs_to_json(&rust_res, "trig")
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            assert_eq!(
                serde_json::to_string(&node_map).unwrap(),
                serde_json::to_string(&rust_map).unwrap(),
                "flow_input_trigger output mismatch on {}",
                case.name
            );
        } else if let Some(sub) = case.expect_err_substr {
            let n_err = node_res["error"].as_str().unwrap_or("");
            let r_err = rust_res.error.as_deref().unwrap_or("");
            assert!(n_err.contains(sub), "node err '{n_err}' missing '{sub}' on {}", case.name);
            assert!(r_err.contains(sub), "rust err '{r_err}' missing '{sub}' on {}", case.name);
        }
    }
    assert_eq!((node_ok, node_err), (4, 11));
}

#[tokio::test]
async fn d1_multi_trigger_seed_isolation_and_downstream_data_mapper() {
    let mut inputs = HashMap::new();
    inputs.insert(
        "trig_b".to_string(),
        json!({ "body": { "user": { "name": "Bob" } }, "secret": "must-not-leak" }),
    );
    let snap = RunSnapshot {
        run_id: "run-d1-multi".to_string(),
        organization_id: Some("org-d1".to_string()),
        nodes: vec![
            SnapshotNode {
                id: "trig_a".to_string(),
                component_id: "generic.flow_input_trigger".to_string(),
                component_version: json!(1),
                data: json!({
                    "__inputs": [{ "name": "secret", "type": "STRING", "required": false }]
                }),
            },
            SnapshotNode {
                id: "trig_b".to_string(),
                component_id: "generic.webhook_trigger".to_string(),
                component_version: json!(1),
                data: json!({
                    "endpoint": "{{backendUrl}}/webhooks/{{flowId}}/{{triggerId}}"
                }),
            },
            SnapshotNode {
                id: "map1".to_string(),
                component_id: "core.data-mapper".to_string(),
                component_version: json!(6),
                data: json!({
                    "config": {
                        "mappings": [
                            { "sourcePath": "$.user.name", "targetPath": "$.fullName" }
                        ]
                    }
                }),
            },
        ],
        edges: vec![SnapshotEdge {
            source: "trig_b".to_string(),
            source_handle: "body".to_string(),
            target: "map1".to_string(),
            target_handle: "source".to_string(),
            kind: None,
        }],
        inputs,
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: vec![],
        secret_outputs: HashMap::new(),
    };
    let res = execute_run(&snap, &HashMap::new(), &EngineOptions::default()).await;
    assert_eq!(res.status, "SUCCEEDED", "err={:?}", res.error);
    assert!(!res.is_event_declined);
    // trig_b's seed must NOT leak into trig_a.
    assert!(res.outputs["trig_a"].is_empty());
    let mapped = rust_outputs_to_json(&res, "map1");
    assert_eq!(mapped["result"]["fullName"], "Bob");
}

#[tokio::test]
async fn d1_event_filter_headers_and_declined_result() {
    // 1. filter_headers allowlists ONLY content-type, x-github-event, x-shopify-topic (lowercased).
    let raw_headers = json!({
        "Content-Type": "application/json",
        "X-GitHub-Event": "push",
        "X-SHOPIFY-TOPIC": "orders/create",
        "Authorization": "Bearer secret",
        "Cookie": "sid=abc",
        "X-Api-Key": "k",
        "X-Hub-Signature-256": "sha256=..."
    });
    let filtered = filter_headers(Some(&raw_headers));
    assert_eq!(filtered.len(), 3);
    assert_eq!(filtered["content-type"], json!("application/json"));
    assert_eq!(filtered["x-github-event"], json!("push"));
    assert_eq!(filtered["x-shopify-topic"], json!("orders/create"));
    assert!(filter_headers(None).is_empty());
    assert!(filter_headers(Some(&json!("not-an-object"))).is_empty());

    // Helper: filter accepts only when raw.event == "allowed" and sees only filtered headers.
    let saw_auth_header = Arc::new(AtomicUsize::new(0));
    let saw_auth_clone = Arc::clone(&saw_auth_header);
    let filter: EventFilterFn = Arc::new(move |args: &EventFilterArgs<'_>| {
        if args.headers.contains_key("authorization") || args.headers.contains_key("cookie") {
            saw_auth_clone.fetch_add(1, Ordering::SeqCst);
        }
        args.raw.get("event").and_then(Value::as_str) == Some("allowed")
    });
    let mut filters = HashMap::new();
    filters.insert("generic.webhook_trigger".to_string(), filter);

    let make_snap = |body: Value, seed_outputs: HashMap<String, Value>| {
        let mut inputs = HashMap::new();
        inputs.insert(
            "trig".to_string(),
            json!({
                "body": body,
                "headers": raw_headers.clone(),
            }),
        );
        RunSnapshot {
            run_id: "run-d1-filter".to_string(),
            organization_id: Some("org-d1".to_string()),
            nodes: vec![
                SnapshotNode {
                    id: "trig".to_string(),
                    component_id: "generic.webhook_trigger".to_string(),
                    component_version: json!(1),
                    data: json!({}),
                },
                SnapshotNode {
                    id: "step2".to_string(),
                    component_id: "core.data-mapper".to_string(),
                    component_version: json!(6),
                    data: json!({
                        "config": {
                            "mappings": [{ "sourcePath": "$.event", "targetPath": "$.ev" }]
                        }
                    }),
                },
            ],
            edges: vec![SnapshotEdge {
                source: "trig".to_string(),
                source_handle: "body".to_string(),
                target: "step2".to_string(),
                target_handle: "source".to_string(),
                kind: None,
            }],
            inputs,
            creds: HashMap::new(),
            seed_outputs,
            seed_source_run_id: None,
            secrets: vec![],
            secret_outputs: HashMap::new(),
        }
    };

    // Declined: skips all vertices in topo order with conditional-branch-not-taken, SUCCEEDED.
    let declined = execute_run(
        &make_snap(json!({ "event": "ignored" }), HashMap::new()),
        &HashMap::new(),
        &EngineOptions {
            trigger_event_filters: filters.clone(),
            ..EngineOptions::default()
        },
    )
    .await;
    assert_eq!(declined.status, "SUCCEEDED");
    assert!(declined.is_event_declined);
    assert!(declined.outputs.is_empty());
    assert!(declined.failures.is_empty());
    let skipped: Vec<(&str, Option<&str>)> = declined
        .events
        .iter()
        .filter(|e| e.event_type == "vertex-skipped")
        .map(|e| (e.vertex_id.as_deref().unwrap(), e.reason.as_deref()))
        .collect();
    assert_eq!(
        skipped,
        vec![
            ("trig", Some("conditional-branch-not-taken")),
            ("step2", Some("conditional-branch-not-taken")),
        ]
    );
    assert_eq!(declined.events.last().unwrap().event_type, "run-finished");
    assert_eq!(declined.events.last().unwrap().status.as_deref(), Some("SUCCEEDED"));

    // Accepted: runs downstream normally.
    let accepted = execute_run(
        &make_snap(json!({ "event": "allowed" }), HashMap::new()),
        &HashMap::new(),
        &EngineOptions {
            trigger_event_filters: filters.clone(),
            ..EngineOptions::default()
        },
    )
    .await;
    assert_eq!(accepted.status, "SUCCEEDED");
    assert!(!accepted.is_event_declined);
    assert_eq!(rust_outputs_to_json(&accepted, "step2")["result"]["ev"], "allowed");

    // Reused trigger (present in seed_outputs): NOT declined.
    let mut seed_out = HashMap::new();
    seed_out.insert("trig".to_string(), json!({ "body": { "event": "ignored" }, "headers": {}, "query": {} }));
    let reused = execute_run(
        &make_snap(json!({ "event": "ignored" }), seed_out),
        &HashMap::new(),
        &EngineOptions {
            trigger_event_filters: filters.clone(),
            ..EngineOptions::default()
        },
    )
    .await;
    assert_eq!(reused.status, "SUCCEEDED");
    assert!(!reused.is_event_declined);

    // Unparseable JSON string event or empty string: NOT declined (trigger runs).
    let bad_json = execute_run(
        &make_snap(json!("{not-json"), HashMap::new()),
        &HashMap::new(),
        &EngineOptions {
            trigger_event_filters: filters.clone(),
            ..EngineOptions::default()
        },
    )
    .await;
    assert_eq!(bad_json.status, "SUCCEEDED");
    assert!(!bad_json.is_event_declined);

    let empty_ev = execute_run(
        &make_snap(json!(""), HashMap::new()),
        &HashMap::new(),
        &EngineOptions {
            trigger_event_filters: filters,
            ..EngineOptions::default()
        },
    )
    .await;
    assert_eq!(empty_ev.status, "SUCCEEDED");
    assert!(!empty_ev.is_event_declined);

    // Auth headers were never passed to the filter.
    assert_eq!(saw_auth_header.load(Ordering::SeqCst), 0);
}
