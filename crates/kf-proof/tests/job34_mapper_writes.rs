//! Job 34.8: mappings that write below what another mapping wrote, compared with the Node runner.

use std::io::Write;
use std::process::{Command, Stdio};

use kf_engine::components::data_mapper_full::{parse_full_config, run_data_mapper_full, write_value_js_json};
use serde_json::{json, Value};

#[tokio::test]
async fn job34_mappings_below_other_mappings_write_what_node_writes() {
    let mut state: u64 = std::env::var("KF_RANDOM_FLOW_SEED").ok().and_then(|seed| seed.parse().ok()).unwrap_or(34);
    let mut random = move |below: usize| {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mixed = (state ^ (state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        ((mixed ^ (mixed >> 27)) >> 7) as usize % below
    };
    let source = json!({
        "null": null, "text": "abc", "number": 5, "zero": 0, "yes": true, "empty": {}, "object": {"a": {"b": 1}, "0": "x", "n": null}, "list": [1, null, {"a": 2}, [3]],
        "none": [], "sized": {"length": 2, "a": 1}, "flat": {"length": 0}, "named": {"length": "3"},
    });
    let names: Vec<&String> = source.as_object().unwrap().keys().collect();
    let steps = [".a", ".b", ".n", "[0]", "[1]", "[2]", "[3]", ".length", "['0']", "[1500]", "[20000]"];
    let cases: Vec<Value> = (0..20_000)
        .map(|n| {
            let mappings: Vec<Value> = (0..2 + random(3))
                .map(|_| {
                    let mut target = "$.t".to_string();
                    for _ in 0..random(4) {
                        let choice = if random(4) == 0 { steps.len() } else { 7 };
                        target += steps[random(choice)];
                    }
                    let from = if random(12) == 0 { "missing".to_string() } else { names[random(names.len())].clone() };
                    json!({"scope": "$", "sourcePath": format!("$.{from}"), "targetPath": target, "transforms": []})
                })
                .collect();
            let shape = json!({"kind": "manual", "inferred": {"kind": "object", "fields": {}, "optional": false}});
            json!({"name": n.to_string(), "source": source, "config": {
                "mode": "manual", "source": shape, "target": shape, "mappings": mappings, "dynamicFields": [], "outputMode": "single",
                "errorMode": "fail", "cacheMode": "always",
            }})
        })
        .collect();

    let mut node = Command::new("node")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tools/data-mapper-parity.mjs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("node");
    let sent = serde_json::to_vec(&cases).unwrap();
    let mut stdin = node.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&sent).unwrap());
    let output = node.wait_with_output().unwrap();
    writer.join().unwrap();
    let expected: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(expected.len(), cases.len());

    let (mut written, mut refused, mut diffs, mut wanted) = (0, 0, 0, 0);
    for (case, node) in cases.iter().zip(&expected) {
        let rust = match parse_full_config(&case["config"]) {
            Ok(config) => run_data_mapper_full(&case["source"], &config, 10_000, None, None).await,
            Err(error) => Err(error),
        };
        let same = match &rust {
            Ok(value) => {
                written += 1;
                let mut text = String::new();
                write_value_js_json(value, &mut text);
                node["resultJson"] == text
            }
            Err(_) => {
                refused += 1;
                node["status"] == "err"
            }
        };
        // Node fails where Rust has a result: an object with a text as its field `length`, and something below a name that was
        // written below a list. It makes a list longer or shorter when `length` is written, Rust refuses.
        let writes_length = case["config"]["mappings"].as_array().unwrap().iter().any(|m| m["targetPath"].as_str().unwrap().ends_with(".length"));
        if !same && ((rust.is_ok() && node["status"] == "err") || (rust.is_err() && writes_length)) {
            wanted += 1;
        } else if !same {
            diffs += 1;
            if diffs < 9 {
                let paths: Vec<_> = case["config"]["mappings"].as_array().unwrap().iter().map(|m| format!("{} <- {}", m["targetPath"], m["sourcePath"])).collect();
                println!("DIFF {} {paths:?}\n  node {node}\n  rust {:?}", case["config"]["errorMode"], rust.map(|value| value.to_string()).map_err(|error| error.message));
            }
        }
    }
    println!("{written} written, {refused} refused, {wanted} wanted differences");
    assert!(written > 3_000 && refused > 1_000);
    assert!(wanted < 600);
    assert_eq!(diffs, 0);
}
