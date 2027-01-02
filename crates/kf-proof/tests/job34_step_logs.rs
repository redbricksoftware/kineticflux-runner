//! Job 34.9: what the steps write into the log, compared with the Node runner.

use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};

use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotEdge, SnapshotNode};
use serde_json::{json, Value};

#[tokio::test]
async fn job34_steps_log_what_they_log_in_node() {
    let people = json!([{"id": 1, "name": "Ada", "2": "x"}, {"id": 1, "name": "Bo"}, {"id": 2, "name": "Cy"}, {"id": "a\"b", "name": "Di"}, 7, {}]);
    let orders = json!([{"id": 1, "name": "one", "total": 5, "2": "y"}, {"id": "1", "total": 6}, {"id": 2, "total": 7}, {"id": "a\"b", "é": 1}, {"id": "a\"b"}]);
    let error = json!({"vertexId": "v9", "componentId": "core.http-request", "errorType": "NetworkError", "message": "it broke", "timestamp": "2027-01-01T00:00:00Z"});
    let mut cases = vec![
        ("core.halt", json!({"reason": "no orders today"})),
        ("core.halt", json!({"reason": ""})),
        ("core.halt", json!({})),
        ("core.error-handler", json!({"caughtError": error, "fallbackValue": 1})),
        ("core.logger", json!({"data": {"a": {"b": [1, 2]}, "n": 1.50}, "level": "warn", "message": "a={{a}} n={{n}} none={{x.y}}"})),
        ("core.logger", json!({"data": {"a": 1}, "level": "error"})),
        ("core.logger", json!({"data": "3f2504e0-4f89-41d3-9a0c-0305e82c3301", "level": "debug", "message": "text {{a}}"})),
        ("core.text-extract", json!({"data": "plain"})),
        ("core.merge", json!({"left": people, "right": orders, "mode": "concat"})),
        ("core.vector-search", json!({"provider": "inMemory", "operation": "upsert", "namespace": "logs", "documents": [{"id": "1", "text": "a", "embedding": [1, 0]}, {"id": "2", "text": "b", "embedding": [0, 1]}]})),
        ("core.vector-search", json!({"provider": "inMemory", "operation": "query", "namespace": "logs", "queryVector": [1, 0]})),
        ("core.vector-search", json!({"provider": "inMemory", "operation": "query", "queryVector": [1, 0]})),
    ];
    for mode in ["inner", "left", "right", "full"] {
        cases.push(("core.merge", json!({"left": people, "right": orders, "mode": mode, "leftKey": "id", "rightKey": "id"})));
    }
    for (operator, value) in [("gt", json!(3)), ("lt", json!("x")), ("contains", json!("a")), ("contains", json!(5)), ("in", json!("a")), ("in", json!(["Ada"])), ("exists", json!(null)), ("neq", json!({"a": 1})), ("eq", json!("1"))] {
        cases.push(("core.if-then-split", json!({"data": {"field": "abc"}, "predicate": {"field": "field", "operator": operator, "value": value}})));
        cases.push(("core.filter", json!({"items": people, "predicates": [{"field": "name", "operator": operator, "value": value}]})));
    }

    let mut node = Command::new("node")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tools/step-logs.mjs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("node");
    node.stdin.take().unwrap().write_all(&serde_json::to_vec(&cases).unwrap()).unwrap();
    let output = node.wait_with_output().unwrap();
    let expected: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();

    let (mut lines, mut diffs) = (0, 0);
    for ((component, inputs), node) in cases.iter().zip(&expected) {
        let version = kf_engine::engine::expected_component_version(component).unwrap_or_else(|| panic!("{component}"));
        let step = |id: &str, component: &str, version: u64, data: Value| SnapshotNode { id: id.into(), component_id: component.into(), component_version: json!(version), data };
        let snapshot = RunSnapshot {
            run_id: "logs".into(),
            organization_id: Some("org".into()),
            nodes: vec![step("t", "generic.manual_trigger", 1, json!({})), step("s", component, version, inputs.clone())],
            edges: vec![SnapshotEdge { source: "t".into(), source_handle: "trigger".into(), target: "s".into(), target_handle: "trigger".into(), kind: None }],
            inputs: HashMap::new(),
            creds: HashMap::new(),
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: Vec::new(),
            secret_outputs: HashMap::new(),
        };
        let run = execute_run(&snapshot, &HashMap::new(), &EngineOptions::default()).await;
        let rust = if run.failures.is_empty() {
            json!(run.step_logs.iter().map(|line| json!([line.level, line.message])).collect::<Vec<_>>())
        } else {
            json!(run.failures[0].message)
        };
        lines += node.as_array().map_or(0, Vec::len);
        if rust != *node {
            diffs += 1;
            println!("DIFF {component} {inputs}\n  node {node}\n  rust {rust}");
        }
    }
    println!("{} cases, {lines} lines", cases.len());
    assert!(lines > 15);
    assert_eq!(diffs, 0);
}
