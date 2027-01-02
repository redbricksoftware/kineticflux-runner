use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::process::{Command, Stdio};

use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotNode};
use serde_json::{json, Value};

const GEN_SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/random-steps-gen.py");
const NODE_HARNESS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/core-step-hooked-harness.mjs");

fn generate_specs() -> Vec<Value> {
    let out = Command::new("python3")
        .arg(GEN_SCRIPT)
        .output()
        .expect("run random-steps-gen.py");
    assert!(
        out.status.success(),
        "random-steps-gen.py failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON from random-steps-gen.py")
}

fn run_node_batch(payload: &Value) -> Vec<Value> {
    let mut child = Command::new("node")
        .arg(NODE_HARNESS)
        .env("NODE_ENV", "development")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn core-step-hooked-harness.mjs");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "harness failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON from harness")
}

#[tokio::test]
async fn r2y_random_steps_seed7_parity() {
    let specs = generate_specs();
    assert_eq!(specs.len(), 650, "expected 650 seeded cases");

    let node_payload: Vec<Value> = specs
        .iter()
        .enumerate()
        .map(|(idx, s)| {
            json!({
                "name": format!("rnd-{idx}"),
                "component": s["component"],
                "kind": "odd",
                "inputs": s["inputs"],
            })
        })
        .collect();
    let node = run_node_batch(&Value::Array(node_payload));

    let mut stats: BTreeMap<String, (u32, u32, Vec<String>)> = BTreeMap::new();
    let mut output_diffs: Vec<String> = Vec::new();
    let mut status_diffs: Vec<String> = Vec::new();
    let mut error_wording_diffs: usize = 0;
    let mut accepted_zod_format_diffs: usize = 0;

    for (idx, (s, n)) in specs.iter().zip(node.into_iter()).enumerate() {
        let i = &s["inputs"];
        let comp = s["component"].as_str().unwrap();
        let ver = s["version"].as_u64().unwrap();
        let sub = i
            .get("format")
            .or_else(|| i.get("operation"))
            .and_then(Value::as_str)
            .unwrap_or("?");
        let key = format!("{comp} {sub}");

        let snap = RunSnapshot {
            run_id: format!("rnd-{idx}"),
            organization_id: Some("o".to_string()),
            nodes: vec![SnapshotNode {
                id: "v1".to_string(),
                component_id: comp.to_string(),
                component_version: json!(ver),
                data: i.clone(),
            }],
            edges: vec![],
            inputs: HashMap::new(),
            creds: HashMap::new(),
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: vec![],
            secret_outputs: HashMap::new(),
        };
        let opts = EngineOptions {
            allow_insecure_http: false,
            allow_private_ips: false,
            org_id: Some("o".to_string()),
            ..EngineOptions::default()
        };
        let r = execute_run(&snap, &HashMap::new(), &opts).await;
        let node_ok = n["ok"] == true;
        let rust_ok = r.status == "SUCCEEDED";

        let e = stats.entry(key.clone()).or_default();
        e.0 += 1;

        if node_ok != rust_ok {
            e.1 += 1;
            let msg = format!(
                "#{idx} [{key}] status mismatch: node_ok={node_ok} ({}) rust_ok={rust_ok} ({:?}) in={}",
                n["error"], r.error, i["data"]
            );
            status_diffs.push(msg.clone());
            e.2.push(msg);
            continue;
        }

        if node_ok {
            let mut m = serde_json::Map::new();
            if let Some(outputs) = r.outputs.get("v1") {
                for (k, v) in outputs {
                    m.insert(k.clone(), serde_json::from_str(v.as_str()).unwrap());
                }
            }
            let a = n["output"].to_string();
            let b = Value::Object(m).to_string();
            if a != b {
                e.1 += 1;
                let msg = format!("#{idx} [{key}] in={}\n   node={a}\n   rust={b}", i["data"]);
                output_diffs.push(msg.clone());
                e.2.push(msg);
            }
        } else {
            // Both failed. Check accepted error-wording allowlist:
            let n_msg = n["error"]["message"].as_str().unwrap_or("");
            // The batch of Node runs the step alone, without the engine that names it.
            let in_step = format!("Component '{comp}' at vertex 'v1' threw: ");
            let r_msg = r.error.as_deref().unwrap_or("");
            let r_msg = r_msg.strip_prefix(&in_step).unwrap_or(r_msg);
            let first_zod_path = n["error"]["firstZodPath"].as_str();
            if comp == "kineticflux.create_file" && sub == "txt" {
                assert_eq!(first_zod_path, Some("format"), "unexpected zod path on #{idx}");
                assert!(
                    r_msg.contains("Invalid option: expected one of \"csv\"|\"json\"|\"xml\"|\"xlsx\""),
                    "unexpected rust format error on #{idx}: {r_msg}"
                );
                accepted_zod_format_diffs += 1;
            } else if n_msg != r_msg {
                // Both failed inside XML parser (quick-xml vs fast-xml-parser wording).
                assert!(
                    comp == "core.xml-parse"
                        && n_msg.starts_with("XML parse failed:")
                        && r_msg.starts_with("XML parse failed:"),
                    "unexpected error wording diff #{idx} [{key}]: node={n_msg:?} rust={r_msg:?}"
                );
                error_wording_diffs += 1;
            }
        }
    }

    println!(
        "RANDOM SEED=7 SUMMARY: cases=650 status_diffs={} output_diffs={} accepted_xml_err_wording={error_wording_diffs} accepted_zod_format={accepted_zod_format_diffs}",
        status_diffs.len(),
        output_diffs.len()
    );
    for (k, (n, d, mut ex)) in stats {
        println!("  {k}: {d} of {n} data/status diffs");
        ex.sort_by_key(|x| x.len());
        for x in ex.iter().take(10) {
            println!("    {}", x.chars().take(600).collect::<String>());
        }
    }

    assert!(
        status_diffs.is_empty() && output_diffs.is_empty(),
        "unexpected random-steps parity diffs: {} status, {} output",
        status_diffs.len(),
        output_diffs.len()
    );
}
