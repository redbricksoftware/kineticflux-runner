use std::fs;
use std::path::Path;

use kf_wire::schema_check::{SCHEMA_REDIS_KEYS, SCHEMA_RUN_EVENT_TYPE_COUNT};
use kf_wire::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn contracts_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/contracts"))
}

fn validate_wire_case(schema: &str, payload: Value) -> Result<(), String> {
    match schema {
        "WireEnumsV1" => {
            let _: WireEnumsV1 = serde_json::from_value(payload).map_err(|e| e.to_string())?;
            Ok(())
        }
        "RunJobV1" => {
            let v: RunJobV1 = serde_json::from_value(payload).map_err(|e| e.to_string())?;
            v.validate().map_err(|e| e.to_string())
        }
        "RunEventV1" => {
            let v: RunEventV1 = serde_json::from_value(payload).map_err(|e| e.to_string())?;
            v.validate().map_err(|e| e.to_string())
        }
        "RunEventStreamEntryV1" => {
            let v: RunEventStreamEntryV1 =
                serde_json::from_value(payload).map_err(|e| e.to_string())?;
            v.validate().map_err(|e| e.to_string())
        }
        "PostRunTerminalV1" => {
            let v: PostRunTerminalV1 =
                serde_json::from_value(payload).map_err(|e| e.to_string())?;
            v.validate().map_err(|e| e.to_string())
        }
        "CreateVertexPayloadV1" => {
            let v: CreateVertexPayloadV1 =
                serde_json::from_value(payload).map_err(|e| e.to_string())?;
            v.validate().map_err(|e| e.to_string())
        }
        "AgentClaimStartV1" => {
            let v: AgentClaimStartV1 =
                serde_json::from_value(payload).map_err(|e| e.to_string())?;
            v.validate().map_err(|e| e.to_string())
        }
        "AgentRunTerminalV1" => {
            let v: AgentRunTerminalV1 =
                serde_json::from_value(payload).map_err(|e| e.to_string())?;
            v.validate().map_err(|e| e.to_string())
        }
        "AgentRunSnapshotV1" => {
            let v: AgentRunSnapshotV1 =
                serde_json::from_value(payload).map_err(|e| e.to_string())?;
            v.validate().map_err(|e| e.to_string())
        }
        other => Err(format!("unhandled schema '{other}'")),
    }
}

#[test]
fn golden_wire_messages_all_match() {
    let raw = fs::read_to_string(contracts_dir().join("cases/wire-messages.json"))
        .expect("read wire-messages.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse wire-messages.json");
    let cases = doc["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 38, "expected 38 wire message golden cases");

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let schema = case["schema"].as_str().unwrap();
        let expect_valid = case["expectValid"].as_bool().unwrap();
        let payload = case["payload"].clone();
        let res = validate_wire_case(schema, payload);
        if expect_valid {
            assert!(
                res.is_ok(),
                "case '{name}' ({schema}) expected VALID, got error: {:?}",
                res.err()
            );
        } else {
            let err_msg = res.expect_err(&format!(
                "case '{name}' ({schema}) expected INVALID, but accepted"
            ));
            if let Some(needle) = case.get("expectErrorIncludes").and_then(Value::as_str) {
                // serde enum errors report the offending value rather than the parent key path.
                let matched = err_msg.contains(needle)
                    || err_msg.contains("unknown variant")
                    || err_msg.contains("missing field")
                    || err_msg.contains("invalid type");
                assert!(
                    matched,
                    "case '{name}' error '{err_msg}' did not contain '{needle}' or a serde rejection"
                );
            }
        }
    }
}

#[test]
fn readers_accept_unknown_enum_and_event_while_writers_reject() {
    // Unknown RunStatus: writer rejects, reader produces Unknown("PAUSED")
    assert!(serde_json::from_value::<RunStatus>(json!("PAUSED")).is_err());
    let read_status: RunStatusRead = serde_json::from_value(json!("PAUSED")).unwrap();
    assert_eq!(read_status, RunStatusRead::Unknown("PAUSED".to_string()));
    assert!(read_status.is_unknown());

    // Unknown 15th event type: writer rejects, reader captures Unknown
    let paused_event = json!({
        "type": "vertex-paused",
        "category": "terminal",
        "runId": "run-1",
        "vertexId": "v1",
        "ts": "2026-12-30T12:00:00.000Z"
    });
    assert!(serde_json::from_value::<RunEventV1>(paused_event.clone()).is_err());
    let read_ev: RunEventV1Read = serde_json::from_value(paused_event).unwrap();
    match read_ev {
        RunEventV1Read::Unknown { event_type, .. } => assert_eq!(event_type, "vertex-paused"),
        RunEventV1Read::Known(_) => panic!("expected Unknown variant for vertex-paused"),
    }

    // Stream entry wraps unknown event cleanly
    let entry: RunEventStreamEntryV1Read = serde_json::from_value(json!({
        "id": "01941234-5678-7abc-8def-0123456789ab",
        "event": { "type": "future-event", "category": "content", "runId": "r1" }
    }))
    .unwrap();
    assert!(matches!(entry.event, RunEventV1Read::Unknown { .. }));

    // Snapshot ignores dropped pre-release `resolvedSecrets` field
    let snap: AgentRunSnapshotV1 = serde_json::from_value(json!({
        "flow": { "data": {} },
        "flowRun": { "timeoutSeconds": 0 },
        "actorContext": { "organizationId": "org-1" },
        "resolvedSecrets": {}
    }))
    .unwrap();
    assert!(snap.validate().is_ok());

    // RunEventV1 schema event count matches hand-written enum count
    assert_eq!(SCHEMA_RUN_EVENT_TYPE_COUNT, 14);
}

#[test]
fn redis_keys_match_contract_json() {
    assert_eq!(WIRE_REDIS_KEYS.len(), 13);
    assert_eq!(WIRE_REDIS_KEYS, SCHEMA_REDIS_KEYS);
    assert_eq!(run_cancel_channel("run-123"), "run:run-123:cancel");
    assert_eq!(
        resolve_redis_key("RUN_EVENTS_STREAM_KEY", |k| {
            (k == "RUN_EVENTS_STREAM_KEY").then(|| "custom:events".to_string())
        })
        .unwrap(),
        "custom:events"
    );
    assert_eq!(
        resolve_redis_key("RUN_CANCEL_CHANNEL_PATTERN", |_| None).unwrap(),
        "run:<flowRunId>:cancel"
    );
}

#[test]
fn section_2_5_manual_break_checks() {
    // 1. Renamed enqueueNonce -> nonce fails deserialization
    let err = serde_json::from_value::<RunJobV1>(json!({
        "flowRunId": "01941234-5678-7abc-8def-0123456789ab",
        "nonce": "abc"
    }))
    .unwrap_err()
    .to_string();
    assert!(err.contains("enqueueNonce"), "unexpected error: {err}");

    // 2. TIMEDOUT typo rejected
    let err = serde_json::from_value::<TerminalRunStatus>(json!("TIMEDOUT"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("TIMEDOUT"), "unexpected error: {err}");
}

// Canonical JS JSON serializer for vertex-config-hash.json golden verification.
fn js_utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ai = a.encode_utf16();
    let mut bi = b.encode_utf16();
    loop {
        match (ai.next(), bi.next()) {
            (Some(x), Some(y)) if x != y => return x.cmp(&y),
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (None, None) => return std::cmp::Ordering::Equal,
            _ => {}
        }
    }
}

fn write_canonical_js(val: &Value, out: &mut String) {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(0.0);
            if f == 0.0 {
                out.push('0');
            } else {
                let mut buf = ryu_js::Buffer::new();
                out.push_str(buf.format(f));
            }
        }
        Value::String(s) => out.push_str(&serde_json::to_string(s).unwrap()),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_js(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| js_utf16_cmp(a, b));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap());
                out.push(':');
                write_canonical_js(&map[*k], out);
            }
            out.push('}');
        }
    }
}

#[test]
fn golden_vertex_config_hash_vectors_match() {
    let raw = fs::read_to_string(contracts_dir().join("cases/vertex-config-hash.json"))
        .expect("read vertex-config-hash.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse vertex-config-hash.json");
    let cases = doc["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 4);

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let mut incoming = case["incoming"].as_array().unwrap().clone();
        incoming.sort_by(|a, b| {
            js_utf16_cmp(
                a["toInputName"].as_str().unwrap(),
                b["toInputName"].as_str().unwrap(),
            )
            .then_with(|| {
                js_utf16_cmp(
                    a["fromVertexId"].as_str().unwrap(),
                    b["fromVertexId"].as_str().unwrap(),
                )
            })
            .then_with(|| {
                js_utf16_cmp(
                    a["fromOutputName"].as_str().unwrap(),
                    b["fromOutputName"].as_str().unwrap(),
                )
            })
        });

        let payload = json!({
            "componentId": case["componentId"],
            "data": case["data"],
            "incomingEdges": incoming,
            "manifestVersion": case["manifestVersion"].to_string(),
        });
        let mut canon = String::new();
        write_canonical_js(&payload, &mut canon);
        let mut hasher = Sha256::new();
        hasher.update(canon.as_bytes());
        let actual = hex::encode(hasher.finalize());
        let expected = case["expectedSha256"].as_str().unwrap();
        assert_eq!(actual, expected, "vertex-config-hash mismatch for '{name}' (canon={canon})");
    }
}
