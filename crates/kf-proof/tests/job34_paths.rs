//! Job 34.7: the paths in the settings of a step, compared with the Node runner on random paths and data.

use std::collections::BTreeMap;
use std::process::Command;

use kf_engine::components::predicate::{evaluate_predicate, matches_predicate};
use kf_engine::paths::{dot_path, dot_path_raw, select_json_path};
use kf_engine::raw_json::RawJson;
use serde_json::{json, Value};

/// The text that JavaScript would write: numbers in its form, keys in the order they have.
fn text_of(value: &Value) -> String {
    let mut out = String::new();
    kf_engine::js_number::json_stringify_js(value, &mut out);
    out
}

#[test]
fn job34_paths_find_the_same_as_in_node() {
    let seed = std::env::var("KF_RANDOM_FLOW_SEED").unwrap_or_else(|_| "34007".into());
    let output = Command::new("node")
        .args([concat!(env!("CARGO_MANIFEST_DIR"), "/tools/paths-step.mjs"), &seed, "30000"])
        .output()
        .expect("node");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let cases: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut diffs = Vec::new();
    for case in &cases {
        let data = &case["data"];
        let raw = RawJson::from_string(data.to_string(), 64).unwrap();

        let field = case["field"].as_str().unwrap();
        let node = case["dot"].as_str().map(str::to_string);
        *seen.entry(format!("dot path, found: {}", node.is_some())).or_default() += 1;
        let found = dot_path(data, field);
        let lazy = dot_path_raw(&raw, field).unwrap().map(|found| text_of(&serde_json::from_str(found.as_str()).unwrap()));
        if found.as_deref().map(text_of) != node || lazy != node {
            diffs.push(format!("dot {field:?} on {data}\n    node {node:?}\n    rust {found:?}\n    lazy {lazy:?}"));
        }

        let operator = case["predicate"]["operator"].as_str().unwrap();
        let value = case["predicate"].get("value");
        let node = (case["matches"].as_bool().unwrap(), case["warning"].as_str().map(str::to_string));
        *seen.entry(format!("{operator}: {}{}", node.0, if node.1.is_some() { ", warning" } else { "" })).or_default() += 1;
        let rust = matches_predicate("IfThenSplit", field, found.as_deref(), operator, value);
        let lazy = evaluate_predicate(&raw, field, operator, value).unwrap();
        if rust != node || lazy != node {
            diffs.push(format!("{} on {data}\n    node {node:?}\n    rust {rust:?}\n    lazy {lazy:?}", case["predicate"]));
        }

        let path = case["jsonpath"].as_str().unwrap();
        let node = case["selected"].as_str().unwrap();
        let rust = match select_json_path(path, data) {
            Ok(found) => text_of(&json!({"ok": found, "none": found.is_none()})),
            Err(error) => text_of(&json!({"error": error})),
        };
        let kind = if node.starts_with("{\"ok\":[]") { "nothing" } else if node.starts_with("{\"ok\":[") { "found" } else { node };
        *seen.entry(format!("JSONPath {}", kind.chars().take(60).collect::<String>())).or_default() += 1;
        // The words of the JavaScript engine itself are not copied.
        let own_words = |text: &str| text.starts_with("{\"error\":") && ["valid JSON", " JSON at position ", "JSON input"].iter().any(|words| text.contains(words));
        // The limits of the Node runner crash on a value under the name `^`.
        let node_crashed = node.contains("Cannot destructure");
        if rust != node && !node_crashed && !(own_words(node) && rust.starts_with("{\"error\":")) {
            diffs.push(format!("JSONPath {path:?} on {data}\n    node {node}\n    rust {rust}"));
        }
    }
    println!("{} cases, {seen:#?}", cases.len());
    for diff in diffs.iter().take(15) {
        println!("DIFF {diff}");
    }
    assert!(diffs.is_empty(), "{} differences", diffs.len());
}

/// Queries just below and above each limit: both runners stop at the same ones.
#[test]
fn job34_paths_stop_at_the_limits_of_node() {
    let output = Command::new("node")
        .args([concat!(env!("CARGO_MANIFEST_DIR"), "/tools/paths-step.mjs"), "limits"])
        .output()
        .expect("node");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let cases: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    let (mut stopped, mut diffs) = (0, Vec::new());
    for case in &cases {
        let started = std::time::Instant::now();
        let rust = match select_json_path(case["jsonpath"].as_str().unwrap(), &case["data"]) {
            Ok(found) => json!({"count": found.unwrap_or_default().len()}),
            Err(error) => json!({"error": error}),
        };
        println!("{} ms, {}: {}", started.elapsed().as_millis(), case["name"], case["node"].to_string().chars().take(80).collect::<String>());
        stopped += usize::from(case["node"].get("error").is_some());
        if rust != case["node"] {
            diffs.push(format!("{}\n    node {}\n    rust {rust}", case["name"], case["node"]));
        }
    }
    assert!(stopped >= 6 && stopped <= cases.len() - 6, "{stopped} of {} stopped", cases.len());
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Node only refers to a value that is found again and again, Rust copies it. So Rust has one more limit.
#[test]
fn job34_paths_do_not_copy_without_end() {
    let data = json!(vec![vec![0; 400]; 400]);
    assert!(select_json_path("$[*][*]^", &data).unwrap_err().contains("needs too many steps on this data"));
    assert_eq!(select_json_path("$[*]", &data).unwrap().unwrap().len(), 400);
}

#[test]
fn job34_paths_lead_into_lists_in_every_step() {
    use kf_engine::components::{core_steps::run_filter, merge::run_merge};
    let items = json!([{"id": 1, "lines": [{"sku": "a"}]}, {"id": 2, "lines": []}]);
    let kept = |field: &str, operator: &str, value: Value| {
        run_filter(&json!({"items": items, "predicates": [{"field": field, "operator": operator, "value": value}]})).unwrap().to_value()["filtered"].clone()
    };
    assert_eq!(kept("lines.0.sku", "eq", json!("a")), json!([items[0]]));
    assert_eq!(kept("lines.length", "eq", json!(0)), json!([items[1]]));
    assert_eq!(kept("lines.00.sku", "exists", json!(null)), json!([]));
    let raw = |value: &Value| RawJson::from_string(value.to_string(), 64).unwrap();
    let right = json!([{"key": "a", "name": "first"}]);
    let (merged, _) = run_merge(&raw(&items), &raw(&right), "inner", Some("lines.0.sku"), Some("key")).unwrap();
    let merged: Value = serde_json::from_str(merged.as_str()).unwrap();
    assert_eq!(merged, json!([{"id": 1, "lines": [{"sku": "a"}], "key": "a", "name": "first"}]));
}
