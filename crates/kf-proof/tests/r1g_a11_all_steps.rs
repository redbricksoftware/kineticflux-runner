use std::collections::HashSet;
use std::path::{Path, PathBuf};

use kf_engine::engine::{
    execute_run, live_worker_component_versions, EngineOptions, RunSnapshot, SnapshotEdge,
    SnapshotNode,
};
use kf_engine::input_schema::{get_step_schema, validate_step_inputs};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct A11InputFile {
    #[serde(rename = "componentId")]
    component_id: String,
    version: u64,
    cases: Vec<A11Case>,
}

#[derive(Deserialize)]
struct A11Case {
    name: String,
    input: Value,
    accepted: bool,
    #[serde(default)]
    data: Option<Value>,
    #[serde(default)]
    issues: Vec<A11Issue>,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
struct A11Issue {
    path: String,
    message: String,
}

/// The recorded inputs of every step.
fn inputs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("recordings/input-schemas/inputs")
}

fn json_eq_num_lenient(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => na.as_f64() == nb.as_f64(),
        (Value::Array(aa), Value::Array(ab)) => {
            aa.len() == ab.len()
                && aa
                    .iter()
                    .zip(ab.iter())
                    .all(|(x, y)| json_eq_num_lenient(x, y))
        }
        (Value::Object(oa), Value::Object(ob)) => {
            oa.len() == ob.len()
                && oa
                    .iter()
                    .all(|(k, va)| ob.get(k).is_some_and(|vb| json_eq_num_lenient(va, vb)))
        }
        _ => a == b,
    }
}

fn check_step_file(
    path: &Path,
    version_override: Option<u64>,
) -> (usize, Vec<String>, Vec<String>, Vec<String>) {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let doc: A11InputFile = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
    let ver = version_override.unwrap_or(doc.version);
    let mut status_diffs = Vec::new();
    let mut issue_diffs = Vec::new();
    let mut data_diffs = Vec::new();

    for c in &doc.cases {
        let r = validate_step_inputs(&doc.component_id, Some(ver), &c.input);
        match r {
            Ok(rust_data) => {
                if !c.accepted {
                    status_diffs.push(format!(
                        "{}::{}: node=REJECT({:?}) rust=ACCEPT({rust_data})",
                        doc.component_id, c.name, c.issues
                    ));
                    continue;
                }
                if let Some(ref node_data) = c.data {
                    if !json_eq_num_lenient(&rust_data, node_data) {
                        data_diffs.push(format!(
                            "{}::{}: data mismatch\n  node={node_data}\n  rust={rust_data}",
                            doc.component_id, c.name
                        ));
                    }
                }
            }
            Err(rust_issues) => {
                if c.accepted {
                    status_diffs.push(format!(
                        "{}::{}: node=ACCEPT rust=REJECT({rust_issues:?})",
                        doc.component_id, c.name
                    ));
                    continue;
                }
                let got: Vec<A11Issue> = rust_issues
                    .into_iter()
                    .map(|i| A11Issue {
                        path: i.path.join("."),
                        message: i.message,
                    })
                    .collect();
                if got != c.issues {
                    issue_diffs.push(format!(
                        "{}::{}: issues mismatch\n  node={:?}\n  rust={got:?}",
                        doc.component_id, c.name, c.issues
                    ));
                }
            }
        }
    }

    (doc.cases.len(), status_diffs, issue_diffs, data_diffs)
}

#[test]
fn r1g_5_every_live_step_matches_all_a11_inputs() {
    let dir = inputs_dir();
    let mut seen = HashSet::new();
    let mut total_steps = 0usize;
    let mut total_cases = 0usize;
    let mut all_status = Vec::new();
    let mut all_issues = Vec::new();
    let mut all_data = Vec::new();

    for (cid, ver) in live_worker_component_versions() {
        if !seen.insert(cid) {
            continue;
        }
        total_steps += 1;
        let path = dir.join(format!("{cid}.json"));
        assert!(path.exists(), "missing A11 input file for live step {cid}");
        // For kineticflux.http_request, A11 records v9 inputs.
        let check_ver = if cid == "kineticflux.http_request" {
            Some(9)
        } else {
            Some(ver)
        };
        let (n, st, is, da) = check_step_file(&path, check_ver);
        total_cases += n;
        all_status.extend(st);
        all_issues.extend(is);
        all_data.extend(da);
    }

    println!(
        "LIVE A11: steps={total_steps} cases={total_cases} status_diffs={} issue_diffs={} data_diffs={}",
        all_status.len(),
        all_issues.len(),
        all_data.len()
    );
    for d in all_status.iter().take(20) {
        println!("  STATUS: {d}");
    }
    for d in all_issues.iter().take(20) {
        println!("  ISSUE: {d}");
    }
    for d in all_data.iter().take(20) {
        println!("  DATA: {d}");
    }
    assert!(
        all_status.is_empty() && all_issues.is_empty() && all_data.is_empty(),
        "live step A11 parity diffs: status={} issues={} data={}",
        all_status.len(),
        all_issues.len(),
        all_data.len()
    );
}

#[test]
fn r1g_5_all_920_non_byhand_a11_schemas_match_node() {
    let dir = inputs_dir();
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("read inputs dir")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort();
    assert_eq!(entries.len(), 920, "expected all 920 A11 input files");

    let mut checked_steps = 0usize;
    let mut checked_cases = 0usize;
    let mut skipped_connector_byhand = 0usize;
    let mut all_status = Vec::new();
    let mut all_issues = Vec::new();
    let mut all_data = Vec::new();

    for path in entries {
        let cid = path.file_stem().unwrap().to_string_lossy().to_string();
        let schema_doc = get_step_schema(&cid)
            .unwrap_or_else(|| panic!("missing bundled A11 schema for {cid}"));
        if !schema_doc.by_hand.is_empty()
            && !live_worker_component_versions().iter().any(|(c, _)| *c == cid)
        {
            skipped_connector_byhand += 1;
            continue;
        }
        checked_steps += 1;
        let (n, st, is, da) = check_step_file(&path, None);
        checked_cases += n;
        all_status.extend(st);
        all_issues.extend(is);
        all_data.extend(da);
    }

    println!(
        "ALL NON-BYHAND A11: steps={checked_steps} skipped_byhand={skipped_connector_byhand} cases={checked_cases} status_diffs={} issue_diffs={} data_diffs={}",
        all_status.len(),
        all_issues.len(),
        all_data.len()
    );
    for d in all_status.iter().take(25) {
        println!("  STATUS: {d}");
    }
    for d in all_issues.iter().take(25) {
        println!("  ISSUE: {d}");
    }
    for d in all_data.iter().take(25) {
        println!("  DATA: {d}");
    }
    assert!(
        all_status.is_empty() && all_issues.is_empty() && all_data.is_empty(),
        "non-byHand A11 parity diffs: status={} issues={} data={}",
        all_status.len(),
        all_issues.len(),
        all_data.len()
    );
}

#[tokio::test]
async fn r1g_5_execute_run_enforces_a11_validation_centrally() {
    let cases = [
        (
            "core.delay",
            4,
            json!({ "mode": "duration", "durationMs": -5 }),
            "Validation failed at vertex 'v1' (input): durationMs: Too small: expected number to be >=0",
        ),
        (
            "core.json-transform",
            2,
            json!({ "operation": "merge", "data": "not-an-object", "secondData": {} }),
            "Validation failed at vertex 'v1' (input): data: merge needs an object or a list, got a string. Turn JSON text into one with the parse operation first.",
        ),
        (
            "core.template-render",
            3,
            json!({ "template": "hi", "data": "not-an-object" }),
            "Validation failed at vertex 'v1' (input): data: Data must be an object, whose keys are the variables of the template, or a list",
        ),
        (
            "core.api-poller",
            7,
            json!({ "httpConnection": "c1", "url": "https://example.com", "method": "GET", "body": "x" }),
            "Validation failed at vertex 'v1' (input): body: body is only supported with method POST — a GET request cannot carry a body",
        ),
        (
            "core.vector-search",
            3,
            json!({ "provider": "inMemory", "operation": "query" }),
            "Validation failed at vertex 'v1' (input): : queryVector is required for operation=query",
        ),
        (
            "core.csv-parser",
            3,
            json!({ "operation": "invalid", "data": "a,b" }),
            "Validation failed at vertex 'v1' (input): operation: Invalid option: expected one of \"parse\"|\"stringify\"",
        ),
        (
            "core.filter",
            2,
            json!({ "items": "nope", "predicates": [{ "field": "x", "operator": "eq" }] }),
            "Validation failed at vertex 'v1' (input): items: Invalid input: expected array, received string",
        ),
        (
            "core.image-resize",
            2,
            json!({ "file": "not-a-file" }),
            "Validation failed at vertex 'v1' (input): file: Invalid input: expected object, received string",
        ),
    ];

    for (cid, ver, data, expected_msg) in cases {
        let snap = RunSnapshot {
            run_id: format!("r1g5-{cid}"),
            organization_id: None,
            nodes: vec![
                SnapshotNode {
                    id: "t1".to_string(),
                    component_id: "generic.manual_trigger".to_string(),
                    component_version: json!(1),
                    data: json!({}),
                },
                SnapshotNode {
                    id: "v1".to_string(),
                    component_id: cid.to_string(),
                    component_version: json!(ver),
                    data,
                },
            ],
            edges: vec![SnapshotEdge {
                source: "t1".to_string(),
                source_handle: "output".to_string(),
                target: "v1".to_string(),
                target_handle: "input".to_string(),
                kind: None,
            }],
            inputs: Default::default(),
            creds: Default::default(),
            seed_outputs: Default::default(),
            seed_source_run_id: None,
            secrets: Vec::new(),
            secret_outputs: Default::default(),
        };
        let res = execute_run(&snap, &Default::default(), &EngineOptions::default()).await;
        assert_eq!(res.status, "FAILED", "{cid} should fail validation");
        assert_eq!(
            res.failures[0].code.as_deref(),
            Some("ENGINE_VALIDATION_FAILED"),
            "{cid} wrong error code: {:?}",
            res.failures[0]
        );
        assert_eq!(
            res.failures[0].message, expected_msg,
            "{cid} wrong error message"
        );
    }
}
