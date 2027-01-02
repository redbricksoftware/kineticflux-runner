use std::collections::HashMap;

use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotNode};
use kf_proof::recording_replay::assert_group_matches_recordings;
use serde_json::json;

#[test]
fn r4_g1_all_20_triggers_match_recordings() {
    let summary = assert_group_matches_recordings("g1");
    assert_eq!(summary.steps, 20, "G1 must have all 20 webhook triggers");
    assert_eq!(summary.cases, 127, "G1 must replay all 127 recorded cases");
}

#[tokio::test]
async fn r4_g1_strips_reserved_keys_and_declines_unselected_events() {
    // 1. Reserved JavaScript keys stripped from parsed webhook payload.
    let snap = RunSnapshot {
        run_id: "g1-proto-1".to_string(),
        organization_id: None,
        nodes: vec![SnapshotNode {
            id: "t1".to_string(),
            component_id: "stripe.stripe_events_trigger".to_string(),
            component_version: json!(2),
            data: json!({
                "data": r#"{"id":"evt_1","type":"invoice.paid","created":1767225600,"__proto__":{"polluted":true},"constructor":{"bad":1},"prototype":{"bad":2},"data":{"object":{"id":"in_1","__proto__":{"nested":true}}}}"#,
                "eventTypes": ["invoice.paid"]
            }),
        }],
        edges: Vec::new(),
        inputs: HashMap::new(),
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: Vec::new(),
        secret_outputs: HashMap::new(),
    };
    let res = execute_run(&snap, &HashMap::new(), &EngineOptions::default()).await;
    assert_eq!(res.status, "SUCCEEDED", "err={:?}", res.error);
    let raw_val: serde_json::Value =
        serde_json::from_str(res.outputs["t1"]["raw"].as_str()).expect("raw json");
    // Node's JSON.parse preserves __proto__/constructor as plain own data properties
    // without polluting Object.prototype; serde_json::Map has no prototype chain.
    assert_eq!(raw_val["__proto__"]["polluted"], json!(true));
    assert_eq!(raw_val["constructor"]["bad"], json!(1));
    assert_eq!(raw_val["data"]["object"]["__proto__"]["nested"], json!(true));

    // 2. Engine declines run cleanly before executing any step when event filter rejects it.
    let declined_snap = RunSnapshot {
        run_id: "g1-decline-1".to_string(),
        organization_id: None,
        nodes: vec![SnapshotNode {
            id: "t1".to_string(),
            component_id: "stripe.stripe_events_trigger".to_string(),
            component_version: json!(2),
            data: json!({
                "data": r#"{"id":"evt_2","type":"charge.failed","data":{"object":{}}}"#,
                "eventTypes": ["invoice.paid"]
            }),
        }],
        edges: Vec::new(),
        inputs: HashMap::new(),
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: Vec::new(),
        secret_outputs: HashMap::new(),
    };
    let res2 = execute_run(&declined_snap, &HashMap::new(), &EngineOptions::default()).await;
    assert!(res2.is_event_declined, "unselected event must be declined");
    assert_eq!(res2.status, "SUCCEEDED");
    assert!(res2.outputs.is_empty(), "no vertex may run when declined");
}
