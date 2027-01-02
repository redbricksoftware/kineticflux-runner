use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_worker::config::WorkerConfig;
use kf_worker::handler::{handle_claimed_run, HandlerDeps};
use kf_worker::lifecycle::{RunningAttempts, WorkerEnd};
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::redis_runtime::{CancelSubscriber, RedisHandle};
use kf_worker::run_source::{FlowRunRecord, InMemoryRunSource, SecretRefRecord};
use kf_worker::svc_client::{ConnectorInstanceResolver, SvcInternalClient};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

const TEST_TOKEN: &str = "kf-r1e-test-svc-token-0123456789abcdef";
const FLOW_PATH: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/webhook-mapper-http.json");
const MASKED_SECRET_REF_ID: &str = "11111111-2222-3333-4444-555555555555";
const MASKED_SECRET_VAL: &str = "sk-invented-masked-order-secret-999";

async fn start_server(
    got: Arc<Mutex<Vec<Value>>>,
    payloads: Arc<Mutex<Vec<Value>>>,
) -> (String, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { break };
                    let g = Arc::clone(&got);
                    let pl = Arc::clone(&payloads);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let g = Arc::clone(&g);
                            let pl = Arc::clone(&pl);
                            async move {
                                let path = req.uri().path().to_string();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                if path.ends_with("/vertex-payloads") {
                                    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                                    pl.lock().unwrap().push(parsed);
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::NO_CONTENT)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    );
                                }
                                if path.starts_with("/internal/connector-instances/") {
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(
                                                json!({
                                                    "vendor": "generic_http",
                                                    "authType": "NONE",
                                                    "creds": {}
                                                })
                                                .to_string(),
                                            )))
                                            .unwrap(),
                                    );
                                }
                                if path == "/post" {
                                    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                                    g.lock().unwrap().push(parsed.clone());
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(json!({ "json": parsed }).to_string())))
                                            .unwrap(),
                                    );
                                }
                                if path.ends_with("/resolve-secrets") {
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(
                                                json!({
                                                    "secrets": {
                                                        MASKED_SECRET_REF_ID: MASKED_SECRET_VAL
                                                    }
                                                })
                                                .to_string(),
                                            )))
                                            .unwrap(),
                                    );
                                }
                                if path.ends_with("/budget-check") {
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(r#"{"allowed":true}"#)))
                                            .unwrap(),
                                    );
                                }
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::NO_CONTENT)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), tx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r1e_mgr_user_flow_with_js_transform() {
    kf_engine::js_sandbox::warm_js_sandbox()
        .await
        .expect("warm js sandbox");
    let raw = std::fs::read_to_string(FLOW_PATH).expect("read the flow");
    let all: Value = serde_json::from_str(&raw).expect("parse the flow");
    let got = Arc::new(Mutex::new(Vec::new()));
    let payloads = Arc::new(Mutex::new(Vec::new()));
    let (base, _stop) = start_server(Arc::clone(&got), Arc::clone(&payloads)).await;

    for subtotal in [json!(880), json!(500)] {
        let mut graph = all["data"].clone();
        for n in graph["nodes"].as_array_mut().unwrap() {
            if n["data"]["componentId"] == "kineticflux.http_request" {
                n["data"]["url"] = json!(format!("{base}/post"));
            }
        }
        let mut inputs = all["inputs"].clone();
        for v in inputs.as_object_mut().unwrap().values_mut() {
            v["body"]["totals"]["subtotal"] = subtotal.clone();
        }
        let svc = SvcInternalClient::new(&base, TEST_TOKEN)
            .unwrap()
            .with_retry_delays_ms(vec![0]);
        let resolver = ConnectorInstanceResolver::new(svc.clone(), true);
        let mem = Arc::new(InMemoryRunSource::new());
        let id = Uuid::new_v4().to_string();
        let nonce = Uuid::new_v4().to_string();
        mem.enqueue(
            FlowRunRecord {
                flow_run_id: id.clone(),
                organization_id: "org-r1e".to_string(),
                flow_id: "flow-r1e".to_string(),
                flow_name: Some("webhook-mapper-http".to_string()),
                status: "QUEUED".to_string(),
                attempt: 1,
                max_retries: 0,
                auto_retry: false,
                inputs,
                flow_snapshot: graph.clone(),
                timeout_seconds: Some(20),
                actor_user_id: None,
                session_id: None,
                principal_id: None,
                kind: None,
                target_vertex_id: None,
                seed_outputs: None,
                parent_flow_run_id: None,
                enqueue_nonce: nonce,
                execution_target_agent_id: None,
                organization_is_active: Some(true),
                prepared_steps: None,
                prepared_graph: None,
                cancel_requested_at: None,
            },
            "DEFAULT",
        );
        let claimed = mem
            .claim("r1e-w", "0.1.0", "r1e-inst", &["DEFAULT".to_string()])
            .await
            .unwrap()
            .unwrap();
        let cfg = WorkerConfig::from_lookup(|k| match k {
            "REDIS_URL" => Some("redis://127.0.0.1:1".to_string()),
            "KINETICFLUX_ALLOW_PRIVATE_IPS" => Some("1".to_string()),
            "KINETICFLUX_ALLOW_INSECURE_HTTP" => Some("1".to_string()),
            _ => None,
        })
        .unwrap();
        let log = WorkerLogger::with_sink("r1e-w".to_string(), Arc::new(MemoryLogSink::new()));
        let redis = RedisHandle::new("redis://127.0.0.1:1", 500);
        let cancel_sub = CancelSubscriber::start(redis, "kf:r1e:cancel:".to_string(), log.clone());
        let (_tx, cut_off_rx) = watch::channel(None::<WorkerEnd>);
        let deps = HandlerDeps {
            config: cfg,
            worker_id: "r1e-w".to_string(),
            log,
            metrics: WorkerMetrics::new(2),
            run_source: mem.clone(),
            svc_client: Some(svc),
            connector_resolver: Some(resolver),
            terminal_notifier: None,
            event_emitter: None,
            cancel_subscriber: cancel_sub,
            running_attempts: RunningAttempts::new(),
            cut_off_rx,
            artifact_store: None,
            tier_model_resolver: None,
            circuit_breaker: None,
            conversation_store: None,
            rate_limiter: None,
            manifest_secret_inputs: None,
            heartbeat_max_silence_ms: None,
            wake_redis: None,
        };
        let status = tokio::time::timeout(Duration::from_secs(30), handle_claimed_run(&deps, claimed))
            .await
            .expect("user flow timed out");
        let outcome = mem.get_state(&id).unwrap().last_outcome.unwrap();
        assert_eq!(status, "SUCCEEDED", "subtotal={subtotal}, err={:?}", outcome.error);
        let sent = got.lock().unwrap().drain(..).collect::<Vec<_>>();
        assert_eq!(
            sent,
            vec![json!({ "status": "partially_paid", "newField": subtotal })],
            "unexpected HTTP POST body for subtotal={subtotal}"
        );
        let captured = payloads.lock().unwrap().drain(..).collect::<Vec<_>>();
        assert_eq!(captured.len(), 3, "expected 3 vertex payloads (trigger, mapper, http)");
        // Compare directly against real Node Executor.runGraph postVertexPayload capture.
        let node_out = run_node_flow(&json!({
            "flowRunId": id,
            "organizationId": "org-r1e",
            "flowSnapshot": graph,
            "inputs": all["inputs"].as_object().unwrap().iter().map(|(k, v)| {
                let mut vv = v.clone();
                vv["body"]["totals"]["subtotal"] = subtotal.clone();
                (k.clone(), vv)
            }).collect::<serde_json::Map<String, Value>>(),
            "creds": {
                "a0000000-0000-7000-8000-000000000004": {
                    "vendor": "generic_http",
                    "authType": "NONE",
                    "creds": {}
                }
            }
        }));
        assert_eq!(node_out["status"], "SUCCEEDED", "node failed: {node_out}");
        let node_payloads = node_out["vertexPayloads"].as_array().expect("node vertexPayloads");
        assert_eq!(node_payloads.len(), 3);
        for np in node_payloads {
            let vid = np["vertexId"].as_str().unwrap();
            let rp = captured
                .iter()
                .find(|p| p["vertexId"].as_str() == Some(vid))
                .unwrap_or_else(|| panic!("missing rust vertex payload for {vid}"));
            assert!(
                rp["inputPayload"].get("componentId").is_none(),
                "componentId leaked into inputPayload for {vid}: {}",
                rp["inputPayload"]
            );
            assert_eq!(
                rp["iterationIndex"], np["iterationIndex"],
                "iterationIndex mismatch for {vid}"
            );
            assert_eq!(
                rp["loopIterationPath"], np["loopIterationPath"],
                "loopIterationPath mismatch for {vid}"
            );
            assert_eq!(
                rp["inputPayload"], np["inputPayload"],
                "inputPayload mismatch for {vid}\nrust={}\nnode={}",
                rp["inputPayload"], np["inputPayload"]
            );
            assert_eq!(
                rp["outputPayload"], np["outputPayload"],
                "outputPayload mismatch for {vid}\nrust={}\nnode={}",
                rp["outputPayload"], np["outputPayload"]
            );
        }
        // Spot-check the exact keys reported in R1f.8.
        let trig_p = captured.iter().find(|p| p["vertexId"] == "a0000000-0000-4000-8000-000000000001").unwrap();
        assert!(trig_p["inputPayload"].get("body").is_some());
        assert!(trig_p["inputPayload"].get("headers").is_some());
        assert!(trig_p["inputPayload"].get("query").is_some());
        let map_p = captured.iter().find(|p| p["vertexId"] == "a0000000-0000-4000-8000-000000000002").unwrap();
        assert!(map_p["inputPayload"].get("source").is_some());
        assert!(map_p["inputPayload"].get("config").is_some());
        let http_p = captured.iter().find(|p| p["vertexId"] == "a0000000-0000-4000-8000-000000000003").unwrap();
        assert_eq!(http_p["inputPayload"]["body"], json!({ "status": "partially_paid", "newField": subtotal }));
        got.lock().unwrap().clear();
    }
}

fn run_node_flow(spec: &Value) -> Value {
    let tool_path = format!(
        "{}/../kf-proof/tools/flow-parity-runner.mjs",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut child = Command::new("node")
        .arg(&tool_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn flow-parity-runner.mjs");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(spec.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait flow-parity-runner.mjs");
    assert!(
        out.status.success(),
        "flow-parity-runner failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse flow-parity-runner stdout")
}

fn mapper_chain_node(id: &str, out_val: &str, secret_holder: Option<&str>) -> Value {
    let mut data = json!({
        "componentId": "core.data-mapper",
        "componentVersion": 6,
        "config": {
            "mode": "manual",
            "source": {
                "kind": "sample",
                "data": { "x": "ok" },
                "inferred": {
                    "kind": "object",
                    "optional": false,
                    "fields": {
                        "x": { "kind": "scalar", "optional": true, "scalarType": "string" }
                    }
                }
            },
            "target": {
                "kind": "manual",
                "inferred": {
                    "kind": "object",
                    "optional": false,
                    "fields": {
                        "val": { "kind": "scalar", "optional": true, "scalarType": "string" }
                    }
                }
            },
            "mappings": [
                {
                    "id": format!("m-{id}"),
                    "scope": "$",
                    "sourcePath": "$.x",
                    "targetPath": "$.val",
                    "transforms": [
                        { "kind": "js", "source": format!("return {out_val:?};") }
                    ]
                }
            ],
            "cacheMode": "always",
            "outputMode": "single",
            "errorMode": "fail",
            "dynamicFields": []
        }
    });
    if let Some(sr) = secret_holder {
        data["secretHolder"] = json!(sr);
    }
    json!({
        "id": id,
        "type": "component",
        "position": { "x": 0, "y": 0 },
        "data": data
    })
}

#[tokio::test]
async fn r3_masked_outputs_preserves_insertion_order_matching_node() {
    let got = Arc::new(Mutex::new(Vec::new()));
    let (base, _stop) = start_server(got, Arc::new(Mutex::new(Vec::new()))).await;

    // 1. Live secret redaction across 4 steps in non-alphabetical execution order:
    //    trig -> step_z (masked) -> step_a (masked) -> step_m (masked) -> step_b (clean).
    let flow = json!({
        "nodes": [
            {
                "id": "trig",
                "type": "component",
                "position": { "x": 0, "y": 0 },
                "data": { "componentId": "generic.webhook_trigger", "componentVersion": 1 }
            },
            mapper_chain_node("step_z", &format!("z:{MASKED_SECRET_VAL}"), Some(MASKED_SECRET_REF_ID)),
            mapper_chain_node("step_a", &format!("a:{MASKED_SECRET_VAL}"), None),
            mapper_chain_node("step_m", &format!("m:{MASKED_SECRET_VAL}"), None),
            mapper_chain_node("step_b", "clean-output", None)
        ],
        "edges": [
            { "id": "e1", "source": "trig", "sourceHandle": "body", "target": "step_z", "targetHandle": "source" },
            { "id": "e2", "source": "step_z", "sourceHandle": "result", "target": "step_a", "targetHandle": "source" },
            { "id": "e3", "source": "step_a", "sourceHandle": "result", "target": "step_m", "targetHandle": "source" },
            { "id": "e4", "source": "step_m", "sourceHandle": "result", "target": "step_b", "targetHandle": "source" }
        ]
    });

    let node_out = run_node_flow(&json!({
        "flowRunId": "r3-masked-node",
        "organizationId": "org-r3",
        "flowSnapshot": flow,
        "inputs": { "trig": { "body": { "x": "ok" } } },
        "secretValuesByRefId": {
            MASKED_SECRET_REF_ID: MASKED_SECRET_VAL
        }
    }));
    assert_eq!(node_out["status"], "SUCCEEDED", "node failed: {node_out}");
    let expected_masked = json!([
        { "vertexId": "step_z", "mayRepeat": true },
        { "vertexId": "step_a", "mayRepeat": true },
        { "vertexId": "step_m", "mayRepeat": true }
    ]);
    assert_eq!(
        node_out["finalResult"]["maskedOutputs"], expected_masked,
        "unexpected Node maskedOutputs: {}",
        node_out["finalResult"]
    );

    let mut manifest_secrets = HashMap::new();
    manifest_secrets.insert(
        "core.data-mapper".to_string(),
        vec!["secretHolder".to_string()],
    );

    for run_idx in 0..5 {
        let svc = SvcInternalClient::new(&base, TEST_TOKEN)
            .unwrap()
            .with_retry_delays_ms(vec![0]);
        let mem = Arc::new(InMemoryRunSource::new());
        mem.insert_secret_ref(SecretRefRecord {
            secret_ref_id: MASKED_SECRET_REF_ID.to_string(),
            organization_id: "org-r3".to_string(),
            vault_path: "org-r3/test/key".to_string(),
            is_active: true,
        });
        let id = Uuid::new_v4().to_string();
        let nonce = Uuid::new_v4().to_string();
        mem.enqueue(
            FlowRunRecord {
                flow_run_id: id.clone(),
                organization_id: "org-r3".to_string(),
                flow_id: "flow-r3-masked".to_string(),
                flow_name: Some("masked-order".to_string()),
                status: "QUEUED".to_string(),
                attempt: 1,
                max_retries: 0,
                auto_retry: false,
                inputs: json!({ "trig": { "body": { "x": "ok" } } }),
                flow_snapshot: flow.clone(),
                timeout_seconds: Some(20),
                actor_user_id: None,
                session_id: None,
                principal_id: None,
                kind: None,
                target_vertex_id: None,
                seed_outputs: None,
                parent_flow_run_id: None,
                enqueue_nonce: nonce,
                execution_target_agent_id: None,
                organization_is_active: Some(true),
                prepared_steps: None,
                prepared_graph: None,
                cancel_requested_at: None,
            },
            "DEFAULT",
        );
        let claimed = mem
            .claim("r3-w", "0.1.0", "r3-inst", &["DEFAULT".to_string()])
            .await
            .unwrap()
            .unwrap();
        let cfg = WorkerConfig::from_lookup(|k| match k {
            "REDIS_URL" => Some("redis://127.0.0.1:1".to_string()),
            _ => None,
        })
        .unwrap();
        let log = WorkerLogger::with_sink("r3-w".to_string(), Arc::new(MemoryLogSink::new()));
        let redis = RedisHandle::new("redis://127.0.0.1:1", 500);
        let cancel_sub = CancelSubscriber::start(redis, "kf:r3:cancel:".to_string(), log.clone());
        let (_tx, cut_off_rx) = watch::channel(None::<WorkerEnd>);
        let deps = HandlerDeps {
            config: cfg,
            worker_id: "r3-w".to_string(),
            log,
            metrics: WorkerMetrics::new(2),
            run_source: mem.clone(),
            svc_client: Some(svc),
            connector_resolver: None,
            terminal_notifier: None,
            event_emitter: None,
            cancel_subscriber: cancel_sub,
            running_attempts: RunningAttempts::new(),
            cut_off_rx,
            artifact_store: None,
            tier_model_resolver: None,
            circuit_breaker: None,
            conversation_store: None,
            rate_limiter: None,
            manifest_secret_inputs: Some(manifest_secrets.clone()),
            heartbeat_max_silence_ms: None,
            wake_redis: None,
        };
        let status = handle_claimed_run(&deps, claimed).await;
        assert_eq!(status, "SUCCEEDED", "run_idx={run_idx}");
        let res = mem.get_state(&id).unwrap().last_outcome.unwrap().result.unwrap();
        assert_eq!(
            res["maskedOutputs"], expected_masked,
            "run_idx={run_idx}: rust maskedOutputs {:?} != node {:?}",
            res["maskedOutputs"], node_out["finalResult"]["maskedOutputs"]
        );
        assert!(
            !res.to_string().contains(MASKED_SECRET_VAL),
            "secret leaked into persisted result"
        );
    }

    // 2. Reused `__masked: true` seeds in non-alphabetical order:
    //    seed_z -> seed_a -> seed_m (chained, no consumer reading the masked seed),
    //    plus an independent fresh step_b.
    let seed_flow = json!({
        "nodes": [
            mapper_chain_node("seed_z", "z", None),
            mapper_chain_node("seed_a", "a", None),
            mapper_chain_node("seed_m", "m", None),
            mapper_chain_node("step_b", "final", None)
        ],
        "edges": [
            { "id": "e1", "source": "seed_z", "sourceHandle": "result", "target": "seed_a", "targetHandle": "source" },
            { "id": "e2", "source": "seed_a", "sourceHandle": "result", "target": "seed_m", "targetHandle": "source" }
        ]
    });
    let seeds = json!({
        "seed_z": { "result": { "val": "[REDACTED]" }, "__masked": true },
        "seed_a": { "result": { "val": "[REDACTED]" }, "__masked": true },
        "seed_m": { "result": { "val": "[REDACTED]" }, "__masked": true }
    });
    let node_seed_out = run_node_flow(&json!({
        "flowRunId": "r3-masked-seed-node",
        "organizationId": "org-r3",
        "flowSnapshot": seed_flow,
        "inputs": { "step_b": { "source": { "x": "ok" } } },
        "seedOutputs": seeds
    }));
    assert_eq!(node_seed_out["status"], "SUCCEEDED", "node_seed_out={node_seed_out}");
    let expected_seed_masked = json!([
        { "vertexId": "seed_z", "mayRepeat": false },
        { "vertexId": "seed_a", "mayRepeat": false },
        { "vertexId": "seed_m", "mayRepeat": false }
    ]);
    assert_eq!(node_seed_out["finalResult"]["maskedOutputs"], expected_seed_masked);

    let mem = Arc::new(InMemoryRunSource::new());
    let id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    mem.enqueue(
        FlowRunRecord {
            flow_run_id: id.clone(),
            organization_id: "org-r3".to_string(),
            flow_id: "flow-r3-masked-seeds".to_string(),
            flow_name: Some("masked-seed-order".to_string()),
            status: "QUEUED".to_string(),
            attempt: 2,
            max_retries: 0,
            auto_retry: false,
            inputs: json!({ "step_b": { "source": { "x": "ok" } } }),
            flow_snapshot: seed_flow,
            timeout_seconds: Some(20),
            actor_user_id: None,
            session_id: None,
            principal_id: None,
            kind: None,
            target_vertex_id: None,
            seed_outputs: Some(seeds),
            parent_flow_run_id: None,
            enqueue_nonce: nonce,
            execution_target_agent_id: None,
            organization_is_active: Some(true),
            prepared_steps: None,
            prepared_graph: None,
            cancel_requested_at: None,
        },
        "DEFAULT",
    );
    let claimed = mem
        .claim("r3-w", "0.1.0", "r3-inst", &["DEFAULT".to_string()])
        .await
        .unwrap()
        .unwrap();
    let cfg = WorkerConfig::from_lookup(|k| match k {
        "REDIS_URL" => Some("redis://127.0.0.1:1".to_string()),
        _ => None,
    })
    .unwrap();
    let log = WorkerLogger::with_sink("r3-w".to_string(), Arc::new(MemoryLogSink::new()));
    let redis = RedisHandle::new("redis://127.0.0.1:1", 500);
    let cancel_sub = CancelSubscriber::start(redis, "kf:r3:cancel:".to_string(), log.clone());
    let (_tx, cut_off_rx) = watch::channel(None::<WorkerEnd>);
    let deps = HandlerDeps {
        config: cfg,
        worker_id: "r3-w".to_string(),
        log,
        metrics: WorkerMetrics::new(2),
        run_source: mem.clone(),
        svc_client: None,
        connector_resolver: None,
        terminal_notifier: None,
        event_emitter: None,
        cancel_subscriber: cancel_sub,
        running_attempts: RunningAttempts::new(),
        cut_off_rx,
        artifact_store: None,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        rate_limiter: None,
        manifest_secret_inputs: None,
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };
    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "SUCCEEDED");
    let res = mem.get_state(&id).unwrap().last_outcome.unwrap().result.unwrap();
    assert_eq!(res["maskedOutputs"], expected_seed_masked);
    assert!(res["outputs"]["seed_z"].get("__masked").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r1f_user_js_errors_never_retried_through_handler() {
    kf_engine::js_sandbox::warm_js_sandbox()
        .await
        .expect("warm js sandbox");
    let cases = [
        ("recursion", "function f() { return f() } return f()"),
        ("oom", "const a = []; while (true) a.push('x'.repeat(1000))"),
        ("promise", "return Promise.resolve(1)"),
    ];
    for (label, js_src) in cases {
        let graph = json!({
            "nodes": [
                {
                    "id": "trig",
                    "type": "component",
                    "componentId": "generic.webhook_trigger",
                    "componentVersion": 1,
                    "data": { "samplePayload": "{}" }
                },
                {
                    "id": "map1",
                    "type": "component",
                    "componentId": "core.data-mapper",
                    "componentVersion": 6,
                    "data": {
                        "config": {
                            "mode": "manual",
                            "source": { "kind": "manual", "inferred": { "kind": "object", "fields": {}, "optional": false } },
                            "target": { "kind": "manual", "inferred": { "kind": "object", "fields": {}, "optional": false } },
                            "mappings": [{
                                "scope": "$",
                                "sourcePath": "$",
                                "targetPath": "$.out",
                                "transforms": [{ "kind": "js", "source": js_src }]
                            }],
                            "dynamicFields": [],
                            "outputMode": "single",
                            "errorMode": "fail",
                            "cacheMode": "always"
                        }
                    }
                }
            ],
            "edges": [
                { "source": "trig", "sourceHandle": "body", "target": "map1", "targetHandle": "source" }
            ]
        });

        let mem = Arc::new(InMemoryRunSource::new());
        let id = Uuid::new_v4().to_string();
        let nonce = Uuid::new_v4().to_string();
        mem.enqueue(
            FlowRunRecord {
                flow_run_id: id.clone(),
                organization_id: "org-r1f".to_string(),
                flow_id: format!("flow-r1f-{label}"),
                flow_name: None,
                status: "QUEUED".to_string(),
                attempt: 1,
                max_retries: 2,
                auto_retry: true,
                inputs: json!({ "trig": { "body": { "x": 1 } } }),
                flow_snapshot: graph.clone(),
                timeout_seconds: Some(10),
                actor_user_id: None,
                session_id: None,
                principal_id: None,
                kind: None,
                target_vertex_id: None,
                seed_outputs: None,
                parent_flow_run_id: None,
                enqueue_nonce: nonce,
                execution_target_agent_id: None,
                organization_is_active: Some(true),
                prepared_steps: None,
                prepared_graph: None,
                cancel_requested_at: None,
            },
            "DEFAULT",
        );
        let claimed = mem
            .claim("r1f-w", "0.1.0", "r1f-inst", &["DEFAULT".to_string()])
            .await
            .unwrap()
            .unwrap();
        let cfg = WorkerConfig::from_lookup(|k| match k {
            "REDIS_URL" => Some("redis://127.0.0.1:1".to_string()),
            _ => None,
        })
        .unwrap();
        let log = WorkerLogger::with_sink("r1f-w".to_string(), Arc::new(MemoryLogSink::new()));
        let redis = RedisHandle::new("redis://127.0.0.1:1", 500);
        let cancel_sub = CancelSubscriber::start(redis, "kf:r1f:cancel:".to_string(), log.clone());
        let (_tx, cut_off_rx) = watch::channel(None::<WorkerEnd>);
        let deps = HandlerDeps {
            config: cfg,
            worker_id: "r1f-w".to_string(),
            log,
            metrics: WorkerMetrics::new(2),
            run_source: mem.clone(),
            svc_client: None,
            connector_resolver: None,
            terminal_notifier: None,
            event_emitter: None,
            cancel_subscriber: cancel_sub,
            running_attempts: RunningAttempts::new(),
            cut_off_rx,
            artifact_store: None,
            tier_model_resolver: None,
            circuit_breaker: None,
            conversation_store: None,
            rate_limiter: None,
            manifest_secret_inputs: None,
            heartbeat_max_silence_ms: None,
            wake_redis: None,
        };
        let status = handle_claimed_run(&deps, claimed).await;
        let outcome = mem.get_state(&id).unwrap().last_outcome.unwrap();
        assert_eq!(status, "FAILED", "{label}: expected non-retryable FAILED, got {status} err={:?}", outcome.error);
        let err_str = serde_json::to_string(&outcome.error).unwrap_or_default();
        assert!(!err_str.contains("wasm backtrace"), "{label}: backtrace leaked: {err_str}");
        assert!(!err_str.contains("raw="), "{label}: raw stdout leaked: {err_str}");
        assert!(!err_str.contains("isUndefined"), "{label}: envelope leaked: {err_str}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r1f_8_vertex_payload_masking_truncation_failure_and_parallel() {
    let got = Arc::new(Mutex::new(Vec::new()));
    let payloads = Arc::new(Mutex::new(Vec::new()));
    let (base, _stop) = start_server(got, Arc::clone(&payloads)).await;

    let secret_vendor = "sk_live_0123456789abcdefghijk";
    let huge_str = "z".repeat(1_050_000);
    let graph = json!({
        "nodes": [
            {
                "id": "trig",
                "type": "component",
                "componentId": "generic.webhook_trigger",
                "componentVersion": 1,
                "data": { "componentId": "generic.webhook_trigger", "componentVersion": 1 }
            },
            {
                "id": "branch_ok",
                "type": "component",
                "componentId": "core.template-render",
                "componentVersion": 3,
                "data": { "componentId": "core.template-render", "componentVersion": 3, "template": "hello {{user}}" }
            },
            {
                "id": "branch_huge",
                "type": "component",
                "componentId": "core.template-render",
                "componentVersion": 3,
                "data": { "componentId": "core.template-render", "componentVersion": 3, "template": "{{big}}" }
            },
            {
                "id": "fail_step",
                "type": "component",
                "componentId": "core.data-mapper",
                "componentVersion": 6,
                "data": {
                    "componentId": "core.data-mapper",
                    "componentVersion": 6,
                    "config": {
                        "mode": "manual",
                        "source": { "kind": "manual", "inferred": { "kind": "object", "fields": {}, "optional": false } },
                        "target": { "kind": "manual", "inferred": { "kind": "object", "fields": {}, "optional": false } },
                        "mappings": [{
                            "scope": "$",
                            "sourcePath": "$",
                            "targetPath": "$.out",
                            "transforms": [{ "kind": "js", "source": "throw new Error('boom')" }]
                        }],
                        "dynamicFields": [],
                        "outputMode": "single",
                        "errorMode": "fail",
                        "cacheMode": "always"
                    }
                }
            }
        ],
        "edges": [
            { "source": "trig", "sourceHandle": "body", "target": "branch_ok", "targetHandle": "data" },
            { "source": "trig", "sourceHandle": "body", "target": "branch_huge", "targetHandle": "data" },
            { "source": "branch_ok", "sourceHandle": "rendered", "target": "fail_step", "targetHandle": "source" }
        ]
    });

    let svc = SvcInternalClient::new(&base, TEST_TOKEN)
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    let mem = Arc::new(InMemoryRunSource::new());
    let id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    mem.enqueue(
        FlowRunRecord {
            flow_run_id: id.clone(),
            organization_id: "org-r1f8".to_string(),
            flow_id: "flow-r1f8".to_string(),
            flow_name: None,
            status: "QUEUED".to_string(),
            attempt: 1,
            max_retries: 0,
            auto_retry: false,
            inputs: json!({
                "trig": {
                    "body": {
                        "user": "Ada",
                        "apiKey": secret_vendor,
                        "big": huge_str,
                    },
                    "headers": { "x-demo": "1" },
                    "query": {}
                }
            }),
            flow_snapshot: graph,
            timeout_seconds: Some(15),
            actor_user_id: None,
            session_id: None,
            principal_id: None,
            kind: None,
            target_vertex_id: None,
            seed_outputs: None,
            parent_flow_run_id: None,
            enqueue_nonce: nonce,
            execution_target_agent_id: None,
            organization_is_active: Some(true),
            prepared_steps: None,
            prepared_graph: None,
            cancel_requested_at: None,
        },
        "DEFAULT",
    );
    let claimed = mem
        .claim("r1f8-w", "0.1.0", "r1f8-inst", &["DEFAULT".to_string()])
        .await
        .unwrap()
        .unwrap();
    let cfg = WorkerConfig::from_lookup(|k| match k {
        "REDIS_URL" => Some("redis://127.0.0.1:1".to_string()),
        _ => None,
    })
    .unwrap();
    let log = WorkerLogger::with_sink("r1f8-w".to_string(), Arc::new(MemoryLogSink::new()));
    let redis = RedisHandle::new("redis://127.0.0.1:1", 500);
    let cancel_sub = CancelSubscriber::start(redis, "kf:r1f8:cancel:".to_string(), log.clone());
    let (_tx, cut_off_rx) = watch::channel(None::<WorkerEnd>);
    let deps = HandlerDeps {
        config: cfg,
        worker_id: "r1f8-w".to_string(),
        log,
        metrics: WorkerMetrics::new(2),
        run_source: mem.clone(),
        svc_client: Some(svc),
        connector_resolver: None,
        terminal_notifier: None,
        event_emitter: None,
        cancel_subscriber: cancel_sub,
        running_attempts: RunningAttempts::new(),
        cut_off_rx,
        artifact_store: None,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        rate_limiter: None,
        manifest_secret_inputs: None,
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };
    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "FAILED");
    let captured = payloads.lock().unwrap().clone();
    // All 4 vertices must have posted (including both parallel branches and the failed step).
    assert_eq!(captured.len(), 4, "got payloads: {:?}", captured.iter().map(|p| &p["vertexId"]).collect::<Vec<_>>());
    // Zero raw vendor secret anywhere in posted payloads.
    let all_json = serde_json::to_string(&captured).unwrap();
    assert!(!all_json.contains(secret_vendor), "vendor secret leaked into vertex-payloads");
    // Oversized field truncated with Node's exact shape.
    let trig_p = captured.iter().find(|p| p["vertexId"] == "trig").unwrap();
    assert_eq!(trig_p["inputPayload"]["body"]["truncated"], true);
    assert!(trig_p["inputPayload"]["body"]["note"].as_str().unwrap().contains("Too large to keep for the run history"));
    assert!(trig_p["inputPayload"].get("componentId").is_none());
    // Parallel branches both captured with resolved inputs and no componentId.
    let ok_p = captured.iter().find(|p| p["vertexId"] == "branch_ok").unwrap();
    assert!(ok_p["inputPayload"].get("componentId").is_none());
    // `trig.body` exceeds AUDIT_MAX_BYTES (due to `big`), so `data` is truncated in audit payload while step execution still sees full object.
    assert_eq!(ok_p["inputPayload"]["data"]["truncated"], true);
    assert_eq!(ok_p["outputPayload"]["rendered"], "hello Ada");
    let huge_p = captured.iter().find(|p| p["vertexId"] == "branch_huge").unwrap();
    assert!(huge_p["inputPayload"].get("componentId").is_none());
    assert_eq!(huge_p["outputPayload"]["rendered"]["truncated"], true);
    // Failed step sends resolved inputPayload and outputPayload: null.
    let fail_p = captured.iter().find(|p| p["vertexId"] == "fail_step").unwrap();
    assert!(fail_p["inputPayload"].get("componentId").is_none());
    assert_eq!(fail_p["inputPayload"]["source"], "hello Ada");
    assert!(fail_p["outputPayload"].is_null(), "failed step outputPayload must be null, got {}", fail_p["outputPayload"]);
}
