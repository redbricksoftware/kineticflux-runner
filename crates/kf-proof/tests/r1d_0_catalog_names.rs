use std::collections::HashMap;
use std::path::PathBuf;

use kf_engine::engine::{
    expected_component_version, live_worker_step_specs, supported_component_versions,
    supported_step_specs, GATED_PARTIAL_STEPS,
};
use serde_json::Value;

fn load_catalog_versions() -> HashMap<String, u64> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../catalog/catalog.v1.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let doc: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
    let manifests = doc
        .get("manifests")
        .and_then(Value::as_array)
        .expect("catalog.v1.json missing manifests array");
    let mut map = HashMap::with_capacity(manifests.len());
    for entry in manifests {
        if let (Some(id), Some(ver)) = (
            entry.get("componentId").and_then(Value::as_str),
            entry.get("version").and_then(Value::as_u64),
        ) {
            map.insert(id.to_string(), ver);
        }
    }
    map
}

#[test]
fn r1d_0_all_supported_steps_match_catalog_v1_exactly() {
    let catalog = load_catalog_versions();
    let specs = supported_step_specs();
    let versions = supported_component_versions();

    assert_eq!(specs.len(), versions.len());
    let mut mismatches = Vec::new();
    for (id, ver) in &versions {
        match catalog.get(*id) {
            Some(&cat_ver) if cat_ver == *ver => {}
            Some(&cat_ver)
                if *id == "kineticflux.http_request"
                    && matches!(cat_ver, 9 | 10)
                    && matches!(*ver, 9 | 10) => {}
            Some(&cat_ver) => {
                mismatches.push(format!("{id}: worker={ver}, catalog={cat_ver}"));
            }
            None => {
                mismatches.push(format!("{id}@{ver}: NOT FOUND in catalog.v1.json"));
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "supported_step_specs() contains entries missing or mismatched in catalog.v1.json:\n{}",
        mismatches.join("\n")
    );

    assert!(
        specs.contains(&"kineticflux.http_request@9".to_string()),
        "expected kineticflux.http_request@9 in supported_step_specs()"
    );
    assert!(
        specs.contains(&"kineticflux.http_request@10".to_string()),
        "expected kineticflux.http_request@10 in supported_step_specs()"
    );
    assert!(
        !specs.contains(&"core.http-request@9".to_string()),
        "core.http-request@9 must NOT be in supported_step_specs()"
    );
    assert_eq!(
        expected_component_version("core.http-request"),
        None,
        "core.http-request alias must NOT exist"
    );

    let live = live_worker_step_specs();
    assert_eq!(live.len(), specs.len() - GATED_PARTIAL_STEPS.len());
    for gated in GATED_PARTIAL_STEPS {
        assert!(
            !live.iter().any(|s| s.starts_with(&format!("{gated}@"))),
            "gated partial step {gated} must NOT appear in live_worker_step_specs()"
        );
    }
    assert!(live.contains(&"kineticflux.http_request@9".to_string()));
    assert!(live.contains(&"kineticflux.http_request@10".to_string()));
    assert!(live.contains(&"core.data-mapper@6".to_string()));
    assert_eq!(
        expected_component_version("kineticflux.http_request"),
        Some(10)
    );

    for bad in [
        "core.llm-extract",
        "core.code-exec",
        "core.switch",
        "core.set-variable",
    ] {
        assert_eq!(
            expected_component_version(bad),
            None,
            "{bad} must NOT be in expected_component_version"
        );
        assert!(
            !specs.iter().any(|s| s.starts_with(&format!("{bad}@"))),
            "{bad} must NOT be in supported_step_specs()"
        );
    }
}
