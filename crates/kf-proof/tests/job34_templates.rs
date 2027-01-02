//! Job 34.5: Template Render compared with the renderer of the Node runner, on random templates, partials and data.

use std::collections::BTreeMap;
use std::process::Command;
use std::time::{Duration, Instant};

use kf_engine::components::template_render::run_template_render;
use serde_json::{json, Value};

async fn render(inputs: &Value) -> Value {
    match run_template_render(inputs, None, None).await {
        Ok(out) => json!({"ok": out.to_value()}),
        Err(error) => json!({"error": error}),
    }
}

/// A `TypeError` of the JavaScript engine, which each engine words in its own way.
fn is_same_fault(rust: &Value, node: &Value) -> bool {
    let (Some(rust), Some(node)) = (rust["error"].as_str(), node["error"].as_str()) else { return false };
    let start = "Template render failed: ";
    (rust == format!("{start}not a function") && node.starts_with(start) && node.ends_with(" is not a function"))
        || (rust == format!("{start}invalid 'in' operand") && node.starts_with(&format!("{start}Cannot use 'in' operator")))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn job34_templates_render_as_in_node() {
    let seed = std::env::var("KF_RANDOM_FLOW_SEED").unwrap_or_else(|_| "34005".into());
    let output = Command::new("node")
        .args([concat!(env!("CARGO_MANIFEST_DIR"), "/tools/template-render.mjs"), &seed, "1500"])
        .output()
        .expect("node");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let cases: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut diffs = Vec::new();
    kf_engine::js_sandbox::warm_js_sandbox().await.unwrap();
    let began = Instant::now();
    for group in cases.chunks(2) {
        let second = async { if let Some(case) = group.get(1) { render(&case["input"]).await } else { Value::Null } };
        let made: [Value; 2] = tokio::join!(render(&group[0]["input"]), second).into();
        for (case, rust) in group.iter().zip(made) {
            let kind = case["node"]["error"].as_str().map_or("ok".into(), |e| e.chars().take(40).collect::<String>());
            *seen.entry(kind).or_default() += 1;
            if rust != case["node"] && !is_same_fault(&rust, &case["node"]) {
                diffs.push(format!("{}\n    node {}\n    rust {rust}", case["input"], case["node"]));
            }
        }
    }
    println!("{} cases in {:?}, two at a time, {seen:#?}", cases.len(), began.elapsed());
    assert!(seen["ok"] > cases.len() / 4);
    for diff in diffs.iter().take(25) {
        println!("DIFF {diff}");
    }
    assert!(diffs.is_empty(), "{} differences", diffs.len());
}

#[tokio::test]
async fn job34_a_template_is_stopped_and_cannot_leave_the_sandbox() {
    let began = Instant::now();
    let slow = json!({"template": "{{> a}}", "data": {}, "partials": {"a": "{{> b}}{{> b}}{{> b}}", "b": "{{> c}}{{> c}}{{> c}}", "c": "{{#each l}}{{> c}}{{> c}}{{/each}}{{> c}}{{> c}}"}});
    let error = render(&slow).await["error"].as_str().unwrap().to_string();
    assert!(error.contains("recursion depth") || error.contains("longer than 10 seconds"), "{error}");
    let loops = json!({"template": "{{#each l}}{{#each @root.l}}{{#each @root.l}}{{#each @root.l}}{{/each}}{{/each}}{{/each}}{{/each}}", "data": {"l": vec![1; 1000]}});
    assert_eq!(render(&loops).await, json!({"error": "Template render failed: it took longer than 10 seconds"}));
    assert!(began.elapsed() < Duration::from_secs(25));

    let long = json!({"template": "{{#each l}}{{@root.t}}{{/each}}", "data": {"l": vec![1; 1000], "t": "é".repeat(5_300)}});
    assert_eq!(render(&long).await, json!({"error": "rendered output exceeds 10 MB cap"}));
    let fits = json!({"template": "{{#each l}}{{@root.t}}{{/each}}", "data": {"l": vec![1; 1000], "t": "é".repeat(5_200)}});
    assert_eq!(render(&fits).await["ok"]["byteLength"], 10_400_000);
    // Every character takes six in JSON.
    let packed = json!({"template": "{{#each l}}{{@root.t}}{{/each}}", "data": {"l": vec![1; 1000], "t": "\u{1}".repeat(10_000)}});
    assert_eq!(render(&packed).await["ok"]["byteLength"], 10_000_000);

    for name in ["std", "os", "print", "Handlebars", "constructor", "constructor.constructor", "__proto__", "toString"] {
        let out = render(&json!({"template": format!("[{{{{{name}}}}}][{{{{#with \"a\"}}}}{{{{{name}}}}}{{{{/with}}}}]"), "data": {"a": 1}})).await;
        assert_eq!(out["ok"]["rendered"], "[][]", "{name}: {out}");
    }
}

#[tokio::test]
async fn job34_a_cancelled_template_stops() {
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let loops = json!({"template": "{{#each l}}{{#each @root.l}}{{#each @root.l}}{{#each @root.l}}{{/each}}{{/each}}{{/each}}{{/each}}", "data": {"l": vec![1; 1000]}});
    kf_engine::js_sandbox::warm_js_sandbox().await.unwrap();
    let began = Instant::now();
    let (out, ()) = tokio::join!(run_template_render(&loops, Some(stopped), None), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop.send(true).unwrap();
    });
    assert_eq!(out.unwrap_err(), "Template render was cancelled");
    assert!(began.elapsed() < Duration::from_secs(2));
}
