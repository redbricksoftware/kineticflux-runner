use std::sync::Arc;

use kf_worker::config::WorkerConfig;
use kf_worker::handler::{handle_claimed_run, HandlerDeps};
use kf_worker::lifecycle::{RunningAttempts, WorkerEnd};
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::redis_runtime::{CancelSubscriber, RedisHandle};
use kf_worker::run_source::{FlowRunRecord, InMemoryRunSource, RunSource};
use serde_json::json;
use tokio::sync::watch;
use uuid::Uuid;

fn test_redis_url() -> String {
    std::env::var("KF_TEST_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "redis://127.0.0.1:16399".to_string())
}

fn base_config() -> WorkerConfig {
    let url = test_redis_url();
    let mut cfg = WorkerConfig::from_lookup(|k| match k {
        "REDIS_URL" => Some(url.clone()),
        _ => None,
    })
    .unwrap();
    cfg.allow_insecure_http = true;
    cfg.allow_private_ips = true;
    cfg.heartbeat_interval_s = 1;
    cfg.poll_interval_ms = 20;
    cfg.shutdown_drain_timeout_ms = 600;
    cfg.health_port = None;
    cfg
}

fn make_deps(
    run_source: Arc<dyn RunSource>,
    cut_off_rx: watch::Receiver<Option<WorkerEnd>>,
) -> HandlerDeps {
    let sink = MemoryLogSink::default();
    let redis = RedisHandle::new(&test_redis_url(), 2000);
    let log = WorkerLogger::with_sink("d1-worker:1".to_string(), Arc::new(sink));
    let cancel_subscriber =
        CancelSubscriber::start(redis, "kf:d1:cancel:".to_string(), log.clone());
    HandlerDeps {
        config: base_config(),
        worker_id: "d1-worker:1".to_string(),
        log,
        metrics: WorkerMetrics::new(2),
        run_source,
        svc_client: None,
        connector_resolver: None,
        terminal_notifier: None,
        event_emitter: None,
        cancel_subscriber,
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
    }
}

#[tokio::test]
async fn d1_worker_runs_webhook_trigger_to_data_mapper() {
    let run_id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    let source = Arc::new(InMemoryRunSource::new());
    let row = FlowRunRecord {
        flow_run_id: run_id.clone(),
        organization_id: Uuid::new_v4().to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("webhook-mapper".to_string()),
        status: "QUEUED".to_string(),
        attempt: 1,
        max_retries: 0,
        auto_retry: false,
        inputs: json!({
            "trig": {
                "body": { "user": { "name": "Dana" } },
                "headers": {
                    "X-Api-Key": "secret-should-be-dropped",
                    "Content-Type": "application/json"
                },
                "query": { "env": "test" }
            }
        }),
        flow_snapshot: json!({
            "nodes": [
                {
                    "id": "trig",
                    "type": "component",
                    "componentId": "generic.webhook_trigger",
                    "componentVersion": 1,
                    "data": {
                        "endpoint": "{{backendUrl}}/webhooks/{{flowId}}/{{triggerId}}",
                        "samplePayload": "{}"
                    }
                },
                {
                    "id": "map1",
                    "type": "component",
                    "componentId": "core.data-mapper",
                    "componentVersion": 6,
                    "data": {
                        "config": {
                            "mappings": [
                                { "sourcePath": "$.user.name", "targetPath": "$.customerName" }
                            ]
                        }
                    }
                }
            ],
            "edges": [
                {
                    "source": "trig",
                    "sourceHandle": "body",
                    "target": "map1",
                    "targetHandle": "source"
                }
            ]
        }),
        timeout_seconds: Some(30),
        actor_user_id: Some("actor-d1".to_string()),
        session_id: None,
        principal_id: None,
        kind: None,
        target_vertex_id: None,
        seed_outputs: None,
        parent_flow_run_id: None,
        enqueue_nonce: nonce.clone(),
        execution_target_agent_id: None,
        organization_is_active: Some(true),
        prepared_steps: None,
        prepared_graph: None,
        cancel_requested_at: None,
    };
    source.enqueue(row, "DEFAULT");

    let (_cut_tx, cut_rx) = watch::channel(None);
    let deps = make_deps(source.clone(), cut_rx);
    let claimed = source
        .claim("d1-worker:1", "0.1.0", "inst-1", &["DEFAULT".to_string()])
        .await
        .unwrap()
        .expect("claimed");
    assert_eq!(claimed.flow_run_id, run_id);

    handle_claimed_run(&deps, claimed).await;

    let term = source
        .get_state(&run_id)
        .expect("run state")
        .last_outcome
        .expect("terminal outcome");
    assert_eq!(term.status, "SUCCEEDED", "error={:?}", term.error);
    let result = term.result.expect("result JSON");
    assert_eq!(result["outputs"]["map1"]["result"]["customerName"], "Dana");
    assert_eq!(result["outputs"]["trig"]["headers"]["Content-Type"], "application/json");
    assert!(result["outputs"]["trig"]["headers"].get("X-Api-Key").is_none());
}

#[tokio::test]
async fn d1_worker_threads_actor_user_id_to_manual_trigger() {
    let run_id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    let source = Arc::new(InMemoryRunSource::new());
    let row = FlowRunRecord {
        flow_run_id: run_id.clone(),
        organization_id: Uuid::new_v4().to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("manual-flow".to_string()),
        status: "QUEUED".to_string(),
        attempt: 1,
        max_retries: 0,
        auto_retry: false,
        inputs: json!({}),
        flow_snapshot: json!({
            "nodes": [
                {
                    "id": "trig",
                    "type": "component",
                    "componentId": "generic.manual_trigger",
                    "componentVersion": 1,
                    "data": {}
                }
            ],
            "edges": []
        }),
        timeout_seconds: Some(30),
        actor_user_id: Some("user-99".to_string()),
        session_id: None,
        principal_id: None,
        kind: None,
        target_vertex_id: None,
        seed_outputs: None,
        parent_flow_run_id: None,
        enqueue_nonce: nonce.clone(),
        execution_target_agent_id: None,
        organization_is_active: Some(true),
        prepared_steps: None,
        prepared_graph: None,
        cancel_requested_at: None,
    };
    source.enqueue(row, "DEFAULT");

    let (_cut_tx, cut_rx) = watch::channel(None);
    let deps = make_deps(source.clone(), cut_rx);
    let real_claim = source
        .claim("d1-worker:1", "0.1.0", "inst-1", &["DEFAULT".to_string()])
        .await
        .unwrap()
        .expect("claimed");

    handle_claimed_run(&deps, real_claim).await;

    let term = source
        .get_state(&run_id)
        .expect("run state")
        .last_outcome
        .expect("terminal outcome");
    assert_eq!(term.status, "SUCCEEDED", "error={:?}", term.error);
    let result = term.result.expect("result JSON");
    assert_eq!(result["outputs"]["trig"]["trigger"]["triggeredBy"], "user-99");
}
