//! Job 30: the `date` filter compared with the real Node runner (Luxon), over random values, formats and zones.

use std::collections::{BTreeMap, HashMap};
use std::process::Command;

use kf_engine::template::{resolve_template, InputKind, ResolverContext};
use serde_json::{json, Value};

#[test]
fn job30_dates_match_node() {
    let seed = std::env::var("KF_RANDOM_FLOW_SEED").unwrap_or_else(|_| "30004".into());
    let output = Command::new("node")
        .args([concat!(env!("CARGO_MANIFEST_DIR"), "/tools/date-filter.mjs"), &seed, "60000"])
        .output()
        .expect("node");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let answers: Value = serde_json::from_slice(&output.stdout).unwrap();
    let has_weeks = answers["hasWeeks"] == json!(true);

    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut diffs = Vec::new();
    for case in answers["cases"].as_array().unwrap() {
        let (template, value, node) = (case[0].as_str().unwrap(), &case[1], &case[2]);
        // This version of Node does not say how the weeks of the United States are counted. A unit test does.
        if !has_weeks && ["n", "i"].iter().any(|token| template.split(", '").next().unwrap().contains(token)) && !template.contains("unix") && !template.contains("time") {
            *seen.entry("weeks left out").or_default() += 1;
            continue;
        }
        let outputs = HashMap::from([("a".to_string(), HashMap::from([("v".to_string(), value.clone())]))]);
        let context = ResolverContext {
            vertex_id: "n",
            input_name: "i",
            input_type: InputKind::String,
            empty_rule: None,
            must_not_be_blank: false,
            is_address_of_change: false,
            forbidden_parts: None,
            upstream_outputs: &outputs,
            loop_frame: None,
            now: "2026-12-31T00:00:00.000Z",
        };
        let rust = resolve_template(template, &context).unwrap_or_else(|error| json!({ "code": error.code }));
        *seen.entry(node["code"].as_str().unwrap_or("written")).or_default() += 1;
        // Luxon rounds `x` to three digits, and a large number gets a part that it does not have.
        let is_rounded = |ms: &Value| ms.as_str().and_then(|ms| ms.parse::<f64>().ok()).is_some_and(|ms| ms.abs() * 1000.0 > 9_007_199_254_740_991.0);
        if &rust != node && template.contains('x') && resolve_template("{{a.v | date('unixms')}}", &context).is_ok_and(|ms| is_rounded(&ms)) {
            *seen.entry("large x").or_default() += 1;
            continue;
        }
        if &rust != node {
            diffs.push(format!("{template} of {value}\n    node {node}\n    rust {rust}"));
        }
    }
    println!("{seen:?}, {} differences", diffs.len());
    for diff in diffs.iter().take(40) {
        println!("{diff}");
    }
    assert!(diffs.is_empty());
    assert!(seen.get("large x").copied().unwrap_or(0) < 600, "{seen:?}");
    assert!(seen["written"] > 20_000 && seen["INVALID_DATE_INPUT"] > 3_000 && seen["INVALID_TIMEZONE"] > 1_000, "{seen:?}");
}
