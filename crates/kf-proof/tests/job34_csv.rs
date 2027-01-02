//! Job 34.6: the CSV step, and the CSV of the file step, compared with the Node runner on random texts and rows.

use std::collections::BTreeMap;
use std::process::Command;

use kf_engine::components::core_steps::run_csv_parser;
use kf_engine::components::csv::{write_csv, CsvLayout};
use serde_json::{json, Value};

/// The text that JavaScript would write: numbers in its form, keys in the order they have.
fn text_of(value: &Value) -> String {
    let mut out = String::new();
    kf_engine::js_number::json_stringify_js(value, &mut out);
    out
}

#[test]
fn job34_csv_is_read_and_written_as_in_node() {
    let seed = std::env::var("KF_RANDOM_FLOW_SEED").unwrap_or_else(|_| "34006".into());
    let output = Command::new("node")
        .args([concat!(env!("CARGO_MANIFEST_DIR"), "/tools/csv-step.mjs"), &seed, "30000"])
        .output()
        .expect("node");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let cases: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut diffs = Vec::new();
    for case in &cases {
        let rust = match run_csv_parser(&case["inputs"]) {
            Ok(out) => text_of(&json!({"ok": out.to_value()})),
            Err(error) => text_of(&json!({"error": error})),
        };
        let node = case["node"].as_str().unwrap();
        let kind = node.find("\"errors\":").map_or("refused", |at| node[at..].split(['"', ':', ',']).nth(8).unwrap_or("fine"));
        *seen.entry(format!("{} {}", case["inputs"]["operation"], kind.chars().take(30).collect::<String>())).or_default() += 1;
        if rust != node {
            diffs.push(format!("{}\n    node {node}\n    rust {rust}", case["inputs"]));
        }
        if let (Some(file), Some(rows)) = (case["file"].as_str(), case["inputs"]["data"].as_array()) {
            let rust = write_csv(rows, &CsvLayout { delimiter: ",", quote: "\"", header: true, max_bytes: 50 << 20 }).unwrap();
            if rust != file {
                diffs.push(format!("file {}\n    node {file:?}\n    rust {rust:?}", case["inputs"]["data"]));
            }
        }
    }
    println!("{} cases, {seen:#?}", cases.len());
    for diff in diffs.iter().take(12) {
        println!("DIFF {diff}");
    }
    assert!(diffs.is_empty(), "{} differences", diffs.len());
}

#[test]
fn job34_csv_has_limits() {
    let parse = |text: String| run_csv_parser(&json!({"operation": "parse", "data": text, "header": false}));
    assert_eq!(parse("a\n".repeat(100_000)).unwrap().row_count, 100_000);
    assert_eq!(parse("a\n".repeat(100_001)).unwrap_err(), "CSV parse exceeds the 100000 row limit");
    assert_eq!(parse("\n".repeat(100_002)).unwrap_err(), "CSV parse exceeds the 100000 row limit");
    assert_eq!(parse(",".repeat(10_000_002)).unwrap_err(), "CSV parse exceeds the 10000000 cell limit");
    assert_eq!(parse("é".repeat(14 << 20)).unwrap_err(), "CSV input exceeds the 25 MB size limit (got 28 MB)");
    let wide: Vec<Value> = (0..4000).map(|at| json!({format!("k{at}"): 1})).collect();
    assert_eq!(run_csv_parser(&json!({"operation": "stringify", "data": wide})).unwrap_err(), "CSV output exceeds the 25 MB size limit (4000 rows of 4000 columns)");
}
