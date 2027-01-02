//! Job 29.5: verify `kf-worker::handler::handle_claimed_run` sets `EngineOptions::step_timeout_ms`
//! from `RUNNER_MAX_VERTEX_TIMEOUT_MS` and times out a hanging step as `ENGINE_VERTEX_TIMEOUT`.

use std::sync::Arc;
use std::time::Duration;

use kf_worker::config::WorkerConfig;
use kf_worker::handler::{handle_claimed_run, HandlerDeps};
use kf_worker::lifecycle::{RunningAttempts, WorkerEnd};
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::redis_runtime::{CancelSubscriber, RedisHandle};
use kf_worker::run_source::{FlowRunRecord, InMemoryRunSource};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

fn test_redis_url() -> String {
    std::env::var("KF_TEST_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "redis://127.0.0.1:16399".to_string())
}

#[tokio::test]
async fn worker_enforces_runner_max_vertex_timeout_ms() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .await;
            });
        }
    });

    let prev = std::env::var_os("RUNNER_MAX_VERTEX_TIMEOUT_MS");
    unsafe {
        std::env::set_var("RUNNER_MAX_VERTEX_TIMEOUT_MS", "150");
    }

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
    cfg.health_port = None;

    let tmp_fb = std::env::temp_dir().join(format!("kf-j29-fb-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_fb).unwrap();
    cfg.terminal_fallback_dir = tmp_fb.to_string_lossy().to_string();
    cfg.artifact_fallback_dir = tmp_fb.to_string_lossy().to_string();

    let run_id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    let snapshot = json!({
        "nodes": [
            { "id": "t", "componentId": "generic.manual_trigger", "componentVersion": 1, "data": {} },
            {
                "id": "hang",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": {
                    "method": "GET",
                    "url": format!("http://{addr}/slow"),
                    "maxAttempts": 1
                }
            }
        ],
        "edges": [
            { "source": "t", "sourceHandle": "trigger", "target": "hang", "targetHandle": "trigger" }
        ]
    });

    let run_rec = FlowRunRecord {
        flow_run_id: run_id.clone(),
        organization_id: "org-j29".to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("j29-timeout".to_string()),
        status: "QUEUED".to_string(),
        attempt: 1,
        max_retries: 1,
        auto_retry: false,
        inputs: json!({}),
        flow_snapshot: snapshot,
        timeout_seconds: Some(30),
        actor_user_id: None,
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

    let source = Arc::new(InMemoryRunSource::new());
    source.enqueue(run_rec, "default");
    let redis = RedisHandle::new(&url, 2000);
    let sink = MemoryLogSink::default();
    let log = WorkerLogger::with_sink("j29-worker:1".to_string(), Arc::new(sink));
    let cancel_subscriber = CancelSubscriber::start(redis, "kf:j29:cancel:".to_string(), log.clone());
    let (_cut_tx, cut_rx) = watch::channel::<Option<WorkerEnd>>(None);
    let deps = HandlerDeps {
        config: cfg,
        worker_id: "j29-worker:1".to_string(),
        log,
        metrics: WorkerMetrics::new(1),
        run_source: source.clone(),
        svc_client: None,
        connector_resolver: None,
        terminal_notifier: None,
        event_emitter: None,
        cancel_subscriber,
        running_attempts: RunningAttempts::new(),
        cut_off_rx: cut_rx,
        artifact_store: None,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        rate_limiter: None,
        manifest_secret_inputs: None,
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };

    let claimed = source
        .claim("j29-worker:1", "0.1.0", "inst-1", &["default".to_string()])
        .await
        .expect("claim ok")
        .expect("claimed run");
    let start = std::time::Instant::now();
    let outcome = handle_claimed_run(&deps, claimed).await;
    let elapsed = start.elapsed();

    unsafe {
        match prev {
            Some(v) => std::env::set_var("RUNNER_MAX_VERTEX_TIMEOUT_MS", v),
            None => std::env::remove_var("RUNNER_MAX_VERTEX_TIMEOUT_MS"),
        }
    }
    let _ = std::fs::remove_dir_all(&tmp_fb);

    assert_eq!(outcome, "FAILED", "expected step timeout failure");
    assert!(
        elapsed < Duration::from_secs(3),
        "worker must time out at RUNNER_MAX_VERTEX_TIMEOUT_MS=150, took {elapsed:?}"
    );
    let stored = source.get_state(&run_id).expect("stored run");
    let err_str = stored
        .last_outcome
        .and_then(|o| o.error)
        .map(|v| serde_json::to_string(&v).unwrap_or_default())
        .unwrap_or_default();
    assert!(
        err_str.contains("timed out after 150ms"),
        "expected per-step timeout message, got: {err_str}"
    );
}
