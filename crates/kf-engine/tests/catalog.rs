//! `catalog/catalog.v1.json` tells svc and the editor which steps exist and what they take.
//! These tests keep it true to what the program does.

use std::collections::HashSet;
use std::path::Path;

use kf_engine::engine::live_worker_step_specs;
use serde_json::Value;

fn read(path: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

fn steps() -> Vec<Value> {
    let steps = read("../../catalog/catalog.v1.json")["manifests"].as_array().unwrap().clone();
    assert!(steps.len() > 900, "only {} steps in the catalog", steps.len());
    steps
}

#[test]
fn the_catalog_has_exactly_the_steps_that_the_worker_runs() {
    let in_catalog: HashSet<String> =
        steps().iter().map(|step| format!("{}@{}", text(step, "componentId"), step["version"])).collect();
    let live: HashSet<String> = live_worker_step_specs().into_iter().collect();
    let missing: Vec<_> = in_catalog.difference(&live).collect();
    assert!(missing.is_empty(), "the worker does not run {missing:?}");

    // The worker also runs the version before this one; an older one is not in the catalog.
    let extra: Vec<_> = live.difference(&in_catalog).collect();
    assert_eq!(extra, ["kineticflux.http_request@9"], "steps that the catalog does not name");
}

#[test]
fn the_engine_knows_every_input_that_the_catalog_offers() {
    let schemas = read("data/input_schemas_v1.json");
    let mut checked = 0;
    for step in steps() {
        let id = text(&step, "componentId");
        // The settings of a trigger are for svc and the editor; flow_return takes any input.
        if step["kind"] == "TRIGGER" || id == "core.flow_return" {
            continue;
        }
        let known = schemas[id]["schema"]["fields"].as_object().unwrap_or_else(|| panic!("no input schema for {id}"));
        for input in step["inputs"].as_array().unwrap() {
            let name = text(input, "name");
            assert!(known.contains_key(name), "{id}: the engine would drop the input {name}");
            checked += 1;
        }
    }
    assert!(checked > 3000, "only {checked} inputs were compared");
}
