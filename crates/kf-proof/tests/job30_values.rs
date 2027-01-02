//! Job 30: what a wire or a variable brings into the inputs of a step, compared with the real Node
//! runner over random values for every step.

use std::collections::BTreeMap;
use std::process::Command;

use kf_engine::engine::{gather_inputs_for_comparison, SnapshotEdge, SnapshotNode};
use kf_engine::raw_json::RawJson;
use serde_json::{json, Value};

/// Numbers by value: `1` and `1.0` are one number in JavaScript.
fn plain(v: &Value) -> Value {
    match v {
        Value::Number(n) => json!(n.as_f64().map(|f| if f == 0.0 { 0.0 } else { f })),
        Value::Array(a) => a.iter().map(plain).collect(),
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), plain(v))).collect()),
        other => other.clone(),
    }
}

/// The reason in brackets comes from the JSON parser of each language.
fn without_parser_text(answer: &mut Value) {
    if let Some(Value::String(message)) = answer.get_mut("error").and_then(|e| e.get_mut(1)) {
        for mark in ["Check its brackets, commas and quotes. (", "in quotes: \"{{step.output}}\". (", "TEMPLATE_PARSE_ERROR: "] {
            if let Some(at) = message.find(mark) {
                message.truncate(at + mark.len());
            }
        }
    }
}

#[test]
fn job30_gathered_inputs_match_node() {
    let seed = std::env::var("KF_RANDOM_FLOW_SEED").unwrap_or_else(|_| "30001".into());
    let output = Command::new("node")
        .args([concat!(env!("CARGO_MANIFEST_DIR"), "/tools/gathered-inputs.mjs"), &seed, "12"])
        .output()
        .expect("node");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let cases: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();

    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut diffs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in &cases {
        let given = &entry["case"];
        let mut nodes: Vec<SnapshotNode> = vec![serde_json::from_value(json!({"id": "s", "componentId": given["componentId"], "data": given["config"]})).unwrap()];
        let mut outputs = BTreeMap::new();
        let mut failed = Vec::new();
        for source in given["sources"].as_array().unwrap() {
            let id = source["id"].as_str().unwrap().to_string();
            nodes.push(serde_json::from_value(json!({"id": id, "componentId": source["componentId"]})).unwrap());
            if source["failed"] == json!(true) {
                failed.push(id.clone());
            }
            let values = source["outputs"].as_object().unwrap();
            outputs.insert(id, values.iter().map(|(k, v)| (k.clone(), RawJson::from_string(v.to_string(), 64).unwrap())).collect());
        }
        let edges: Vec<SnapshotEdge> = serde_json::from_value(given["edges"].clone()).unwrap();
        let mut rust = gather_inputs_for_comparison(&nodes, &edges, &outputs, &failed, "2026-12-31T00:00:00.000Z");
        let mut node = entry["node"].clone();
        without_parser_text(&mut rust);
        without_parser_text(&mut node);
        let kind = match (&node["error"][0], &node["refusal"][0]) {
            (Value::String(code), _) | (_, Value::String(code)) => code.clone(),
            _ => "ran".to_string(),
        };
        *seen.entry(kind.clone()).or_default() += 1;
        if !node["warnings"].as_array().unwrap().is_empty() {
            *seen.entry("warned".into()).or_default() += 1;
        }
        if plain(&rust) != plain(&node) {
            let detail: Vec<String> = ["error", "refusal", "failures", "warnings", "inputs"]
                .iter()
                .filter(|k| plain(&rust[**k]) != plain(&node[**k]))
                .map(|k| {
                    let (r, n) = (&rust[*k], &node[*k]);
                    match (r.as_object(), n.as_object()) {
                        (Some(ro), Some(no)) => {
                            let keys: std::collections::BTreeSet<&String> = ro.keys().chain(no.keys()).collect();
                            keys.into_iter()
                                .filter(|i| ro.get(*i).map(plain) != no.get(*i).map(plain))
                                .map(|i| format!("  {i}: config {} rust {:?} node {:?}", given["config"][i], ro.get(i), no.get(i)))
                                .collect::<Vec<_>>()
                                .join("\n")
                        }
                        _ => format!("  {k}: rust {r}\n  {k}: node {n}"),
                    }
                })
                .collect();
            let key = format!("{kind} / {}", rust["error"][0].as_str().or(rust["refusal"][0].as_str()).unwrap_or("ran"));
            diffs.entry(key).or_default().push(format!("{}\n{}", given["componentId"], detail.join("\n")));
        }
    }
    println!("GATHERED INPUTS {} cases: {seen:?}", cases.len());
    for (kind, list) in &diffs {
        println!("== {kind}: {}", list.len());
        for d in list.iter().take(4) {
            println!("{d}");
        }
    }
    assert!(diffs.is_empty(), "{} of {} differ", diffs.values().map(Vec::len).sum::<usize>(), cases.len());
    // A comparison in which nothing is refused would prove little.
    for (kind, least) in [("ran", 500), ("ENGINE_MISSING_INPUT", 800), ("ENGINE_VALIDATION_FAILED", 50), ("TEMPLATE_DOT_SEGMENT", 5), ("TEMPLATE_URL_CUT", 3), ("warned", 100)] {
        assert!(seen.get(kind).copied().unwrap_or(0) >= least, "too few cases of {kind}: {seen:?}");
    }
}
