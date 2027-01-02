use std::collections::HashSet;

use kf_engine::engine::{expected_component_version, SnapshotEdge, SnapshotNode};
use serde_json::Value;

const V1_HTTP_SIGN_IN_FIELDS: &[&str] = &[
    "authType",
    "authBearerToken",
    "authBasicUsername",
    "authBasicPassword",
    "authApiKeyHeader",
    "authApiKeyValue",
    "authOAuth2ClientId",
    "authOAuth2ClientSecret",
    "authOAuth2TokenUrl",
    "authOAuth2Scopes",
];

#[derive(Debug, Clone)]
struct StepUpgradeRecord {
    component_id: String,
    from: u64,
    to: u64,
    status: String,
}

fn parse_version_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// Core migrator comparison copy moved OUT of `kf-worker` per manager 07:29:
/// `svc` performs graph upgrades; the worker runs the prepared graph and never
/// carries connector or core migrators. Kept here only for test comparison.
fn upgrade_graph_in_memory(
    mut nodes: Vec<SnapshotNode>,
    mut edges: Vec<SnapshotEdge>,
) -> Result<(Vec<SnapshotNode>, Vec<SnapshotEdge>, Vec<StepUpgradeRecord>), (&'static str, String)> {
    let mut upgrades = Vec::new();
    let mut delay_v1_ids: HashSet<String> = HashSet::new();

    for node in &mut nodes {
        let Some(live) = expected_component_version(&node.component_id) else {
            continue;
        };
        let saved = parse_version_u64(&node.component_version).unwrap_or(1);
        if saved == live {
            continue;
        }
        if saved > live {
            return Err((
                "OUTDATED_VERTEX",
                format!(
                    "Step '{}' uses {} v{}, newer than worker live v{}",
                    node.id, node.component_id, saved, live
                ),
            ));
        }

        match node.component_id.as_str() {
            "core.csv-parser" if saved < 2 => {
                if let Some(obj) = node.data.as_object_mut() {
                    let has_top = obj.get("dynamicTyping").is_some_and(|v| !v.is_null());
                    let has_nested = obj
                        .get("values")
                        .and_then(Value::as_object)
                        .and_then(|v| v.get("dynamicTyping"))
                        .is_some_and(|v| !v.is_null());
                    if !has_top && !has_nested {
                        obj.insert("dynamicTyping".to_string(), Value::Bool(true));
                    }
                }
                node.component_version = Value::from(2);
                upgrades.push(StepUpgradeRecord {
                    component_id: node.component_id.clone(),
                    from: saved,
                    to: 2,
                    status: "upgraded".to_string(),
                });
            }
            "core.delay" if saved < 2 => {
                delay_v1_ids.insert(node.id.clone());
                node.component_version = Value::from(2);
                upgrades.push(StepUpgradeRecord {
                    component_id: node.component_id.clone(),
                    from: saved,
                    to: 2,
                    status: "upgraded".to_string(),
                });
            }
            "kineticflux.http_request" if saved < 2 => {
                let mut had_sign_in = false;
                let mut has_conn_id = false;
                if let Some(obj) = node.data.as_object_mut() {
                    for &field in V1_HTTP_SIGN_IN_FIELDS {
                        if let Some(val) = obj.remove(field) {
                            if field != "authType" && !val.is_null() && val.as_str() != Some("") {
                                had_sign_in = true;
                            }
                        }
                    }
                    if let Some(vals) = obj.get_mut("values").and_then(Value::as_object_mut) {
                        for &field in V1_HTTP_SIGN_IN_FIELDS {
                            if let Some(val) = vals.remove(field) {
                                if field != "authType" && !val.is_null() && val.as_str() != Some("") {
                                    had_sign_in = true;
                                }
                            }
                        }
                        if vals
                            .get("connectorInstanceId")
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.is_empty())
                        {
                            has_conn_id = true;
                        }
                    }
                    if obj
                        .get("connectorInstanceId")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                    {
                        has_conn_id = true;
                    }
                }
                if !has_conn_id {
                    let reason = if had_sign_in {
                        "The sign-in of this step is kept in a connection now. Choose or create one with the same sign-in; the old fields are removed from the step."
                    } else {
                        "The step needs a connection now. Choose one that does not sign in."
                    };
                    return Err(("OUTDATED_VERTEX", reason.to_string()));
                }
                node.component_version = Value::from(2);
                upgrades.push(StepUpgradeRecord {
                    component_id: node.component_id.clone(),
                    from: saved,
                    to: 2,
                    status: "upgraded".to_string(),
                });
            }
            _ => {}
        }
    }

    if !delay_v1_ids.is_empty() {
        for edge in &mut edges {
            if delay_v1_ids.contains(&edge.source) && edge.source_handle == "data" {
                edge.source_handle = "passthrough".to_string();
            }
        }
    }

    Ok((nodes, edges, upgrades))
}

#[test]
fn core_migrators_comparison_csv_delay_http_and_newer() {
    use serde_json::json;

    // core.csv-parser v1 -> v2 sets dynamicTyping = true by default.
    let (nodes, _, ups) = upgrade_graph_in_memory(
        vec![SnapshotNode {
            id: "csv1".into(),
            component_id: "core.csv-parser".into(),
            component_version: json!(1),
            data: json!({}),
        }],
        vec![],
    )
    .unwrap();
    assert_eq!(nodes[0].component_version, json!(2));
    assert_eq!(nodes[0].data["dynamicTyping"], json!(true));
    assert_eq!(ups[0].status, "upgraded");
    assert_eq!((ups[0].from, ups[0].to), (1, 2));

    // core.delay v1 -> v2 renames outgoing edge handle `data` -> `passthrough`.
    let (nodes, edges, ups) = upgrade_graph_in_memory(
        vec![SnapshotNode {
            id: "d1".into(),
            component_id: "core.delay".into(),
            component_version: json!(1),
            data: json!({}),
        }],
        vec![SnapshotEdge {
            source: "d1".into(),
            source_handle: "data".into(),
            target: "n2".into(),
            target_handle: "in".into(),
            kind: None,
        }],
    )
    .unwrap();
    assert_eq!(nodes[0].component_version, json!(2));
    assert_eq!(edges[0].source_handle, "passthrough");
    assert_eq!(ups[0].status, "upgraded");
    assert_eq!(ups[0].component_id, "core.delay");

    // kineticflux.http_request v1 missing connectorInstanceId -> refused (`decide`).
    let http_err = upgrade_graph_in_memory(
        vec![SnapshotNode {
            id: "h1".into(),
            component_id: "kineticflux.http_request".into(),
            component_version: json!(1),
            data: json!({ "authType": "BEARER", "authBearerToken": "legacy-tok" }),
        }],
        vec![],
    )
    .unwrap_err();
    assert_eq!(http_err.0, "OUTDATED_VERTEX");
    assert!(http_err.1.contains("connection now"));

    // Newer version than worker live version -> refused (`newer`).
    let newer_err = upgrade_graph_in_memory(
        vec![SnapshotNode {
            id: "f1".into(),
            component_id: "core.filter".into(),
            component_version: json!(99),
            data: json!({}),
        }],
        vec![],
    )
    .unwrap_err();
    assert_eq!(newer_err.0, "OUTDATED_VERTEX");
    assert!(newer_err.1.contains("newer than worker live"));
}
