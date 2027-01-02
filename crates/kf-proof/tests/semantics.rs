use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use kf_proof::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_proof::http_guard::{guarded_fetch, EffectWitness, HttpGuardError, HttpGuardOptions};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn fixed_opts() -> EngineOptions {
    EngineOptions {
        clock: Arc::new(|| "2026-12-30T00:00:00.000Z".to_string()),
        ..Default::default()
    }
}

#[tokio::test]
async fn golden_semantics_cases_pass() {
    let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../golden/semantics-cases.json"))
        .expect("read golden/semantics-cases.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse golden file");
    let cases = doc["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 3);

    for case in cases {
        let id = case["id"].as_str().unwrap();
        let snap: RunSnapshot = serde_json::from_value(case["snapshot"].clone()).expect("snapshot");
        let mut replies: HashMap<String, Arc<str>> = HashMap::new();
        for (k, v) in case["replies"].as_object().unwrap() {
            replies.insert(k.clone(), Arc::from(v.to_string()));
        }
        let res = execute_run(&snap, &replies, &fixed_opts()).await;
        assert_eq!(res.status, case["expectedStatus"].as_str().unwrap(), "case {id} status");

        for (vid, expected_handles) in case["expectedOutputs"].as_object().unwrap() {
            let actual_handles = res.outputs.get(vid).unwrap_or_else(|| panic!("case {id}: missing output vertex {vid}"));
            for (hk, ev) in expected_handles.as_object().unwrap() {
                let actual_str = actual_handles.get(hk).unwrap_or_else(|| panic!("case {id}: missing handle {vid}.{hk}")).as_str();
                let actual_val: Value = serde_json::from_str(actual_str).unwrap();
                assert_eq!(&actual_val, ev, "case {id}: mismatch on {vid}.{hk}");
            }
        }

        if let Some(skips) = case.get("expectedOuterSkips").and_then(|v| v.as_array()) {
            for exp in skips {
                let vid = exp["vertexId"].as_str().unwrap();
                let reason = exp["reason"].as_str().unwrap();
                let found = res.events.iter().find(|e| {
                    e.event_type == "vertex-skipped"
                        && e.vertex_id.as_deref() == Some(vid)
                        && e.loop_vertex_id.is_none()
                });
                let ev = found.unwrap_or_else(|| panic!("case {id}: missing outer skip for {vid}"));
                assert_eq!(ev.reason.as_deref(), Some(reason), "case {id}: skip reason for {vid}");
            }
        }
    }
}

#[tokio::test]
async fn retry_and_error_edge_work_as_expected() {
    let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "retry-test", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [
            {
                "id": "flaky",
                "componentId": "kineticflux.http_request",
                "componentVersion": 9,
                "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001",
                    "method": "GET",
                    "url": "https://api.example.com/flaky",
                    "errorPolicy": { "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0, "onError": "stop" }
                }
            },
            {
                "id": "alwaysFail",
                "componentId": "kineticflux.http_request",
                "componentVersion": 9,
                "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001",
                    "method": "GET",
                    "url": "https://api.example.com/fail",
                    "errorPolicy": { "retryOnFail": false, "onError": "stop" }
                }
            },
            {
                "id": "handler",
                "componentId": "core.data-mapper",
                "componentVersion": 6,
                "data": {
                    "config": {
                        "mode": "manual",
                        "errorMode": "fail",
                        "mappings": [
                            { "id": "m1", "scope": "$", "sourcePath": "$.code", "targetPath": "$.errCode", "transforms": [] }
                        ]
                    }
                }
            }
        ],
        "edges": [
            { "source": "alwaysFail", "sourceHandle": "__error__", "target": "handler", "targetHandle": "source", "kind": "ERROR" }
        ]
    })).unwrap();

    let mut replies = HashMap::new();
    replies.insert(
        "flaky".to_string(),
        Arc::from(r#"{"__kfStubAttempts":[{"fail":"transient 503"},{"body":{"ok":true}}]}"#),
    );
    replies.insert(
        "alwaysFail".to_string(),
        Arc::from(r#"{"__kfStubAttempts":[{"fail":"boom"}]}"#),
    );

    let res = execute_run(&snap, &replies, &fixed_opts()).await;
    assert_eq!(res.status, "SUCCEEDED");
    let retry_ev = res.events.iter().find(|e| e.event_type == "vertex-retrying").expect("retrying event");
    assert_eq!(retry_ev.vertex_id.as_deref(), Some("flaky"));
    assert_eq!(retry_ev.attempt, Some(1));
    assert_eq!(retry_ev.max_tries, Some(3));
    assert_eq!(
        res.outputs["flaky"]["body"].as_str(),
        r#"{"ok":true}"#
    );
    assert_eq!(
        res.outputs["handler"]["result"].as_str(),
        r#"{"errCode":"ENGINE_VERTEX_FAILED"}"#
    );
}

#[tokio::test]
async fn data_mapper_error_modes_and_wrap_in_array() {
    let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "dm-modes", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [
            { "id": "src", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": "https://api.example.com/a" } },
            {
                "id": "mEmit",
                "componentId": "core.data-mapper",
                "componentVersion": 6,
                "data": {
                    "config": {
                        "mode": "manual",
                        "errorMode": "emitEmpty",
                        "outputMode": "wrapInArray",
                        "mappings": [
                            { "id": "m1", "scope": "$", "sourcePath": "$.x", "targetPath": "$.x", "transforms": [{ "kind": "builtin", "op": "PARSE_NUMBER" }] }
                        ]
                    }
                }
            },
            {
                "id": "mFb",
                "componentId": "core.data-mapper",
                "componentVersion": 6,
                "data": {
                    "config": {
                        "mode": "manual",
                        "errorMode": "fallback",
                        "fallbackPayload": { "bad": true },
                        "mappings": [
                            { "id": "m1", "scope": "$", "sourcePath": "$.x", "targetPath": "$.x", "transforms": [{ "kind": "builtin", "op": "PARSE_NUMBER" }] }
                        ]
                    }
                }
            }
        ],
        "edges": [
            { "source": "src", "sourceHandle": "body", "target": "mEmit", "targetHandle": "source" },
            { "source": "src", "sourceHandle": "body", "target": "mFb", "targetHandle": "source" }
        ]
    })).unwrap();
    let mut replies = HashMap::new();
    replies.insert("src".to_string(), Arc::from(r#"[{"x":"42"},{"x":"nope"}]"#));
    let res = execute_run(&snap, &replies, &fixed_opts()).await;
    assert_eq!(res.status, "SUCCEEDED");
    assert_eq!(res.outputs["mEmit"]["result"].as_str(), r#"[[{"x":42},{"x":null}]]"#);
    assert_eq!(res.outputs["mFb"]["result"].as_str(), r#"[{"x":42},{"bad":true}]"#);
}

#[tokio::test]
async fn http_guard_detects_stalled_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n{\"partial:\r\n").await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let opts = HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        timeout: Duration::from_secs(10),
        body_stall_timeout: Some(Duration::from_millis(250)),
        ..Default::default()
    };
    let err = guarded_fetch(&format!("http://{addr}/stall"), "GET", HashMap::new(), None, &opts, &EffectWitness::default())
        .await
        .err()
        .expect("should stall");
    assert!(matches!(err, HttpGuardError::BodyStalled(_)), "got {err:?}");
    srv.abort();
}

#[tokio::test]
async fn http_guard_stops_one_byte_chunk_flood() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await;
        // Updated in Job D6: chunk guard now limits framing cost (max(2*max_bytes, 16MB), 256B/chunk floor)
        // instead of an arbitrary 16,384-count cliff; send 100,000 1-byte chunks (25.6 MB cost > 20 MB budget).
        for _ in 0..100_000 {
            if sock.write_all(b"1\r\na\r\n").await.is_err() {
                break;
            }
        }
        let _ = sock.write_all(b"0\r\n\r\n").await;
    });

    let opts = HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        max_response_bytes: 10 * 1024 * 1024,
        timeout: Duration::from_secs(10),
        body_stall_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };
    let err = guarded_fetch(&format!("http://{addr}/tiny"), "GET", HashMap::new(), None, &opts, &EffectWitness::default())
        .await
        .err()
        .expect("should reject chunk flood");
    assert!(matches!(err, HttpGuardError::ChunkFlood), "got {err:?}");
    srv.abort();
}
