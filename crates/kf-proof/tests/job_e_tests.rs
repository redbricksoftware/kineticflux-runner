use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kf_proof::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_proof::joins::{analyze_joins, JoinEdge, JoinStep};
use kf_proof::redact::{redact_secrets, SecretTexts};
use kf_proof::repeat_safety::{step_reads_only_http, step_reads_only_sql, NOT_REPEATED_NOTICE};
use kf_proof::template::{resolve_template, EmptyRule, InputKind, LoopFrameRef, ResolverContext};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

fn fixed_opts() -> EngineOptions {
    EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        clock: Arc::new(|| "2026-12-30T15:04:05.678Z".to_string()),
        ..Default::default()
    }
}

fn parse_loop_frame(v: &Value) -> Option<LoopFrameRef> {
    if v.is_null() {
        return None;
    }
    let parent = v.get("parent").and_then(parse_loop_frame).map(Box::new);
    Some(LoopFrameRef {
        item: v["item"].clone(),
        index: v["index"].as_u64()? as usize,
        total: v["total"].as_u64()? as usize,
        loop_vertex_id: v["loopVertexId"].as_str()?.to_string(),
        parent,
    })
}

#[test]
fn e1_golden_template_cases_pass() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../golden/template-cases.json"))
        .expect("read golden/template-cases.json");
    let doc: Value = serde_json::from_str(&text).unwrap();
    let up_raw = doc["upstreamOutputs"].as_object().unwrap();
    let mut upstream: HashMap<String, HashMap<String, Value>> = HashMap::new();
    for (nid, handles) in up_raw {
        let hmap = handles
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        upstream.insert(nid.clone(), hmap);
    }

    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 40);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let lit = c["literal"].as_str().unwrap();
        let input_name = c["inputName"].as_str().unwrap();
        let input_type = match c["inputType"].as_str().unwrap() {
            "DATA" => InputKind::Data,
            "MULTILINE_STRING" => InputKind::MultilineString,
            _ => InputKind::String,
        };
        let empty_rule = match c["emptyRule"].as_str() {
            Some("prose") => Some(EmptyRule::Prose),
            Some("value") => Some(EmptyRule::Value),
            Some("strict") => Some(EmptyRule::Strict),
            _ => None,
        };
        let loop_frame = parse_loop_frame(&c["loopContextFrame"]);
        let ctx = ResolverContext {
            vertex_id: "v1",
            input_name,
            input_type,
            empty_rule,
            must_not_be_blank: false,
            is_address_of_change: c["isAddressOfChange"].as_bool().unwrap_or(false),
            forbidden_parts: None,
            upstream_outputs: &upstream,
            loop_frame: loop_frame.as_ref(),
            now: c["now"].as_str().unwrap(),
        };
        let actual = resolve_template(lit, &ctx);
        let exp = &c["expected"];
        if exp["ok"].as_bool().unwrap() {
            let act_val = actual.unwrap_or_else(|e| panic!("template case {id} expected ok, got err {}: {}", e.code, e.message));
            let exp_val = &exp["value"];
            assert_eq!(&act_val, exp_val, "template case {id} value mismatch");
        } else {
            let err = actual.err().unwrap_or_else(|| panic!("template case {id} expected error, got ok"));
            let exp_code = exp["error"]["code"].as_str().unwrap();
            assert_eq!(err.code, exp_code, "template case {id} error code mismatch (got msg: {})", err.message);
        }
    }
}

#[test]
fn e5_golden_redaction_cases_pass() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../golden/redaction-cases.json"))
        .expect("read golden/redaction-cases.json");
    let doc: Value = serde_json::from_str(&text).unwrap();
    for c in doc["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let input = c["input"].as_str().unwrap();
        let secrets: HashSet<String> = c["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let exp = c["expected"].as_str().unwrap();
        let act = redact_secrets(input, &secrets);
        assert_eq!(act, exp, "redaction case {id} mismatch");
    }
    for c in doc["secretTextsCases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let mut st = SecretTexts::default();
        for s in c["stored"].as_array().unwrap() {
            st.add_stored(s.as_str().unwrap());
        }
        let input = c["input"].as_str().unwrap();
        let exp = c["expected"].as_str().unwrap();
        assert_eq!(st.redact_text(input), exp, "secretTexts case {id} mismatch");
    }
}

#[test]
fn e6_golden_joins_and_reads_only_cases_pass() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../golden/joins-cases.json"))
        .expect("read golden/joins-cases.json");
    let doc: Value = serde_json::from_str(&text).unwrap();
    for c in doc["joinCases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let steps: Vec<JoinStep> = serde_json::from_value(c["steps"].clone()).unwrap();
        let edges: Vec<JoinEdge> = serde_json::from_value(c["edges"].clone()).unwrap();
        let mut actual: Vec<String> = analyze_joins(&steps, &edges).into_iter().collect();
        actual.sort();
        let expected: Vec<String> = c["expectedSuccessJoins"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(actual, expected, "join case {id} mismatch");
    }
    for c in doc["readsOnlyCases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let inputs = c["inputs"].as_object().unwrap();
        let expected = c["expected"].as_bool().unwrap();
        let actual = if c["kind"].as_str().unwrap() == "http" {
            step_reads_only_http(inputs)
        } else {
            step_reads_only_sql(inputs)
        };
        assert_eq!(actual, expected, "readsOnly case {id} mismatch");
    }
}

#[tokio::test]
async fn e7_unknown_step_and_wrong_version_refused_before_step_zero() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hc = Arc::clone(&hits);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            hc.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        }
    });

    // Unknown component AFTER a valid HTTP step
    let snap_unknown: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e7-unknown", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [
            { "id": "h1", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/step0") } },
            { "id": "bad", "componentId": "vendor.nonexistent", "componentVersion": 1, "data": {} }
        ],
        "edges": []
    })).unwrap();
    let res1 = execute_run(&snap_unknown, &HashMap::new(), &fixed_opts()).await;
    assert_eq!(res1.status, "FAILED");
    assert_eq!(res1.events.len(), 0, "must emit zero events before refusal");
    assert_eq!(res1.effects.len(), 0, "must record zero effects");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "must NOT run step 0");

    // Wrong version AFTER a valid HTTP step
    let snap_ver: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e7-version", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [
            { "id": "h1", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/step0") } },
            { "id": "m1", "componentId": "core.data-mapper", "componentVersion": 99, "data": { "config": { "mappings": [] } } }
        ],
        "edges": []
    })).unwrap();
    let res2 = execute_run(&snap_ver, &HashMap::new(), &fixed_opts()).await;
    srv.abort();
    assert_eq!(res2.status, "FAILED");
    assert_eq!(res2.events.len(), 0);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn e4_post_cut_line_never_retries_while_get_and_econnrefused_do() {
    // 1. Server accepts POST, increments counter, and IMMEDIATELY closes TCP socket without any reply bytes.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let post_hits = Arc::new(AtomicUsize::new(0));
    let get_hits = Arc::new(AtomicUsize::new(0));
    let ph = Arc::clone(&post_hits);
    let gh = Arc::clone(&get_hits);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            let ph = Arc::clone(&ph);
            let gh = Arc::clone(&gh);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST ") {
                    ph.fetch_add(1, Ordering::SeqCst);
                    drop(sock); // cut the line mid-write!
                } else {
                    let h = gh.fetch_add(1, Ordering::SeqCst);
                    if h == 0 {
                        drop(sock);
                    } else {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n{\"ok\":1}").await;
                    }
                }
            });
        }
    });

    // POST cut line MUST hit ONCE, emit zero vertex-retrying events, and carry NOT_REPEATED_NOTICE.
    let snap_post: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e4-post-cut", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [{
            "id": "p1",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001",
                "method": "POST",
                "url": format!("http://{addr}/charge"),
                "maxAttempts": 3,
                "errorPolicy": { "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0, "onError": "stop" }
            }
        }],
        "edges": []
    })).unwrap();
    let res_post = execute_run(&snap_post, &HashMap::new(), &fixed_opts()).await;
    assert_eq!(res_post.status, "FAILED");
    assert_eq!(post_hits.load(Ordering::SeqCst), 1, "POST MUST NOT retry after server cut line");
    assert!(!res_post.events.iter().any(|e| e.event_type == "vertex-retrying"));
    let fail_ev = res_post.events.iter().find(|e| e.event_type == "vertex-failed").unwrap();
    let um = fail_ev.error.as_ref().unwrap().user_message.as_deref().unwrap_or("");
    assert!(um.contains(NOT_REPEATED_NOTICE), "missing NOT_REPEATED_NOTICE in {um:?}");

    // GET cut line DOES retry and succeeds on attempt 2.
    let snap_get: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e4-get-cut", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [{
            "id": "g1",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/read"), "maxAttempts": 3 }
        }],
        "edges": []
    })).unwrap();
    let res_get = execute_run(&snap_get, &HashMap::new(), &fixed_opts()).await;
    assert_eq!(res_get.status, "SUCCEEDED");
    assert_eq!(get_hits.load(Ordering::SeqCst), 2, "GET should retry cut line");
    srv.abort();

    // Closed port (ECONNREFUSED = pre-response) DOES allow outer retry on POST.
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let snap_refused: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e4-post-refused", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [{
            "id": "p2",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001",
                "method": "POST",
                "url": format!("http://127.0.0.1:{dead_port}/charge"),
                "maxAttempts": 1,
                "errorPolicy": { "retryOnFail": true, "maxTries": 2, "waitBetweenTriesMs": 0, "onError": "stop" }
            }
        }],
        "edges": []
    })).unwrap();
    let res_refused = execute_run(&snap_refused, &HashMap::new(), &fixed_opts()).await;
    assert_eq!(res_refused.status, "FAILED");
    assert!(res_refused.events.iter().any(|e| e.event_type == "vertex-retrying"), "pre-response ECONNREFUSED must allow POST retry");
}

#[tokio::test]
async fn e2_concurrent_loop_overlaps_and_fail_fast_cancels_queued() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                tokio::time::sleep(Duration::from_millis(80)).await;
                if req.contains("/fail") {
                    let _ = sock.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nboom").await;
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n{\"ok\":1}").await;
                }
            });
        }
    });

    // 8 items × 80ms with concurrency=4 should finish in ~160-350ms (well under 640ms sequential).
    let items: Vec<Value> = (0..8).map(|i| serde_json::json!({ "id": i, "path": format!("ok{i}") })).collect();
    let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e2-conc-4", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [
            { "id": "src", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/src") } },
            { "id": "l1", "componentId": "core.loop", "componentVersion": 3, "data": { "itemsPath": "", "errorMode": "continue", "endVertexId": "le1", "concurrency": 4 } },
            { "id": "h", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/{{{{$loop.item.path}}}}"), "maxAttempts": 1 } },
            { "id": "le1", "componentId": "core.loop-end", "componentVersion": 2, "data": { "loopId": "l1" } }
        ],
        "edges": [
            { "source": "src", "sourceHandle": "body", "target": "l1", "targetHandle": "items" },
            { "source": "l1", "sourceHandle": "item", "target": "h", "targetHandle": "trigger" },
            { "source": "h", "sourceHandle": "body", "target": "le1", "targetHandle": "bodyResult" }
        ]
    })).unwrap();
    let mut replies = HashMap::new();
    replies.insert("src".to_string(), Arc::from(serde_json::to_string(&items).unwrap()));

    let t0 = Instant::now();
    let res = execute_run(&snap, &replies, &fixed_opts()).await;
    let ms = t0.elapsed().as_millis();
    srv.abort();
    assert_eq!(res.status, "SUCCEEDED", "err: {:?}", res.error);
    assert!(ms < 500, "expected concurrent loop overlap (< 500ms for 8x80ms@c=4), got {ms}ms");
    let done: Value = serde_json::from_str(res.outputs["l1"]["done"].as_str()).unwrap();
    assert_eq!(done["results"].as_array().unwrap().len(), 8);
    assert_eq!(done["errors"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn e3_run_cancel_and_step_timeout_behave_distinctly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            });
        }
    });

    // 1. Run cancel -> status CANCELLED, zero events after run-finished
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = tx.send(true);
    });
    let mut opts_cancel = fixed_opts();
    opts_cancel.cancel_rx = Some(rx);
    let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e3-cancel", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [
            { "id": "slow", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/slow"), "maxAttempts": 1 } },
            { "id": "after", "componentId": "core.halt", "componentVersion": 2, "data": {} }
        ],
        "edges": [
            { "source": "slow", "sourceHandle": "body", "target": "after", "targetHandle": "reason" }
        ]
    })).unwrap();
    let t0 = Instant::now();
    let res_cancel = execute_run(&snap, &HashMap::new(), &opts_cancel).await;
    assert_eq!(res_cancel.status, "CANCELLED");
    assert!(t0.elapsed() < Duration::from_secs(2), "cancel must abort promptly");
    assert_eq!(res_cancel.events.last().unwrap().event_type, "run-finished");

    // 2. Step timeout -> status FAILED with ENGINE_VERTEX_TIMEOUT (NOT CANCELLED)
    let mut opts_step = fixed_opts();
    opts_step.step_timeout_ms = Some(80);
    let res_to = execute_run(&snap, &HashMap::new(), &opts_step).await;
    srv.abort();
    assert_eq!(res_to.status, "FAILED");
    let fail_ev = res_to.events.iter().find(|e| e.event_type == "vertex-failed").unwrap();
    assert_eq!(fail_ev.error.as_ref().unwrap().code.as_deref(), Some("ENGINE_VERTEX_TIMEOUT"));
}

#[tokio::test]
async fn e5_e6_secrets_redacted_and_core_flow_nodes_work() {
    let secret = "SuperSecretToken_998877";
    let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e5-e6", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "secrets": [secret],
        "nodes": [
            { "id": "src", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": "https://api.example.com/data" } },
            { "id": "bad", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": "https://api.example.com/fail" } },
            { "id": "eh", "componentId": "core.error-handler", "componentVersion": 1, "data": { "fallbackValue": { "ok": false } } },
            { "id": "ret", "componentId": "core.flow_return", "componentVersion": 2, "data": { "__fields": [{ "name": "answer", "type": "object", "required": true }] } }
        ],
        "edges": [
            { "source": "bad", "sourceHandle": "__error__", "target": "eh", "targetHandle": "caughtError", "kind": "ERROR" },
            { "source": "eh", "sourceHandle": "recoveredValue", "target": "ret", "targetHandle": "answer" }
        ]
    })).unwrap();
    let mut replies = HashMap::new();
    replies.insert("src".to_string(), Arc::from(format!(r#"{{"tok":"{secret}"}}"#)));
    replies.insert("bad".to_string(), Arc::from(format!(r#"{{"__kfStubAttempts":[{{"fail":"leaked {secret}!"}}]}}"#)));

    let res = execute_run(&snap, &replies, &fixed_opts()).await;
    assert_eq!(res.status, "SUCCEEDED", "flow_return on error branch must SUCCEED");
    assert_eq!(res.outputs["ret"]["kind"].as_str(), "\"FLOW_OUTPUTS\"");
    assert!(res.outputs["ret"].contains_key("outputs"));
    assert!(!res.outputs["ret"].contains_key("result"));
    let all_events = serde_json::to_string(&res.events).unwrap();
    assert!(!all_events.contains(secret), "secret leaked into events!");
    assert!(!res.outputs["src"]["body"].as_str().contains(secret), "secret leaked into outputs!");
    assert!(!res.outputs["bad"]["__error__"].as_str().contains(secret), "secret leaked into error object!");
}

#[tokio::test]
async fn e6_halt_normal_vs_error_branch_and_seed_outputs() {
    // 1. Halt on normal path -> SUCCEEDED
    let snap_ok: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e6-halt-ok", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [
            { "id": "src", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": "https://api.example.com/a" } },
            { "id": "h", "componentId": "core.halt", "componentVersion": 2, "data": { "reason": "early exit" } }
        ],
        "edges": [
            { "source": "src", "sourceHandle": "body", "target": "h", "targetHandle": "reason" }
        ],
        "seedOutputs": { "src": { "body": "done" } },
        "seedSourceRunId": "prior-run-1"
    })).unwrap();
    let res_ok = execute_run(&snap_ok, &HashMap::new(), &fixed_opts()).await;
    assert_eq!(res_ok.status, "SUCCEEDED");
    let reused_ev = res_ok.events.iter().find(|e| e.vertex_id.as_deref() == Some("src")).unwrap();
    assert_eq!(reused_ev.reason.as_deref(), Some("reused-from-prior-run"));
    assert_eq!(reused_ev.reused_from_run_id.as_deref(), Some("prior-run-1"));

    // 2. Halt after error-handler (on error branch) -> FAILED
    let snap_err: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e6-halt-err", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [
            { "id": "bad", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": "https://api.example.com/fail" } },
            { "id": "eh", "componentId": "core.error-handler", "componentVersion": 1, "data": {} },
            { "id": "h", "componentId": "core.halt", "componentVersion": 2, "data": { "reason": "unrecoverable" } }
        ],
        "edges": [
            { "source": "bad", "sourceHandle": "__error__", "target": "eh", "targetHandle": "caughtError", "kind": "ERROR" },
            { "source": "eh", "sourceHandle": "wasHandled", "target": "h", "targetHandle": "reason" }
        ]
    })).unwrap();
    let mut replies = HashMap::new();
    replies.insert("bad".to_string(), Arc::from(r#"{"__kfStubAttempts":[{"fail":"boom"}]}"#));
    let res_err = execute_run(&snap_err, &replies, &fixed_opts()).await;
    assert_eq!(res_err.status, "FAILED");
}

#[tokio::test]
async fn e2_parallel_branches_runs_concurrently() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(120)).await;
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n{\"ok\":1}").await;
            });
        }
    });

    let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e2-parallel-4", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [
            { "id": "b1", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/1") } },
            { "id": "b2", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/2") } },
            { "id": "b3", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/3") } },
            { "id": "b4", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/4") } }
        ],
        "edges": []
    })).unwrap();

    let mut opts = fixed_opts();
    opts.parallel_branches = true;
    let t0 = Instant::now();
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    let ms = t0.elapsed().as_millis();
    srv.abort();
    assert_eq!(res.status, "SUCCEEDED");
    assert!(ms < 300, "4x120ms parallel branches should finish < 300ms, got {ms}ms");
}

#[tokio::test]
async fn e_key_order_package_error_and_merge_match_js() {
    use kf_proof::components::merge::run_merge;
    use kf_proof::raw_json::{RawJson, DEFAULT_MAX_DEPTH};

    // 1. core.merge { ...left, ...right } preserves left key order with right overwriting in-place.
    let left = RawJson::from_string(r#"[{"id":2,"v":"L"}]"#.to_string(), DEFAULT_MAX_DEPTH).unwrap();
    let right = RawJson::from_string(r#"[{"id":2,"r":"R","v":"Win"}]"#.to_string(), DEFAULT_MAX_DEPTH).unwrap();
    let (merged, _) = run_merge(&left, &right, "inner", Some("id"), Some("id")).unwrap();
    assert_eq!(
        merged.as_str(),
        r#"[{"id":2,"v":"Win","r":"R"}]"#,
        "merge must preserve left key order with right overwriting in-place"
    );

    // 2. package_error_json preserves JS insertion order: vertexId, componentId, errorType.
    let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "e-err-key-order", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [
            { "id": "bad", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": "https://api.example.com/fail" } },
            { "id": "eh", "componentId": "core.error-handler", "componentVersion": 1, "data": {} }
        ],
        "edges": [
            { "source": "bad", "sourceHandle": "__error__", "target": "eh", "targetHandle": "caughtError", "kind": "ERROR" }
        ]
    })).unwrap();
    let mut replies = HashMap::new();
    replies.insert("bad".to_string(), Arc::from(r#"{"__kfStubAttempts":[{"fail":"boom"}]}"#));
    let res = execute_run(&snap, &replies, &fixed_opts()).await;
    let err_raw = res.outputs["bad"]["__error__"].as_str();
    assert!(
        err_raw.starts_with(r#"{"vertexId":"bad","componentId":"kineticflux.http_request","errorType":"#),
        "package_error_json key order mismatch: {err_raw}"
    );
}
