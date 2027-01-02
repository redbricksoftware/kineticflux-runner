//! R4 Group G17 — `rabbitmq` replay, real-server Node-vs-Rust & Job 16 security suite
//! (6 actions, 25 recorded cases).
//!
//! Uses a real RabbitMQ (`tools/test-servers.sh start rabbitmq`; `KF_TEST_G17_RMQ_PORT`) plus local AMQP/TLS mocks for faulty,
//! write-repeat, confirm-guard, multi-frame, TLS, and cancel tests.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use kf_engine::connectors::groups::g17::rabbitmq::redact_rabbitmq_secret;
use kf_engine::connectors::registry::{execute, repeat_safety, ConnectorContext};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::input_schema::{apply_default_inputs, validate_step_inputs_with_exempt};
use kf_engine::repeat_safety::RepeatSafety;
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const FIXED_CLOCK: &str = "2026-01-01T00:00:00.000Z";
const RMQ_USER: &str = "kfuser";
const RMQ_PASS: &str = "kf_rmq_pass_1";

fn rmq_container() -> String {
    std::env::var("KF_TEST_G17_RMQ_CONTAINER").unwrap_or_else(|_| "kf-test-rabbitmq".into())
}

fn rmq_port() -> u16 {
    std::env::var("KF_TEST_G17_RMQ_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(25672)
}

fn free_closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

fn node_rmq_helper(port: u16, script: &str) -> String {
    let wrapped = format!(
        r#"
const amqp = require(process.env.KF_NODE_RUNNER_DIST + '/../node_modules/amqplib');
(async () => {{
  const conn = await amqp.connect('amqp://{RMQ_USER}:{RMQ_PASS}@127.0.0.1:{port}/');
  const ch = await conn.createConfirmChannel();
  try {{
    {script}
  }} finally {{
    await ch.close().catch(() => {{}});
    await conn.close().catch(() => {{}});
  }}
}})().catch(e => {{ console.error(e); process.exit(1); }});
"#
    );
    let out = Command::new("node").args(["-e", &wrapped]).output().expect("spawn node amqplib");
    assert!(
        out.status.success(),
        "node amqplib helper failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn rmq_ctl_state() -> Value {
    let ex_out = Command::new("docker")
        .args(["exec", &rmq_container(), "rabbitmqctl", "-q", "--no-table-headers", "list_exchanges", "name", "type", "durable"])
        .output()
        .expect("list_exchanges");
    let q_out = Command::new("docker")
        .args(["exec", &rmq_container(), "rabbitmqctl", "-q", "--no-table-headers", "list_queues", "name", "durable", "messages"])
        .output()
        .expect("list_queues");
    let b_out = Command::new("docker")
        .args(["exec", &rmq_container(), "rabbitmqctl", "-q", "--no-table-headers", "list_bindings", "source_name", "destination_name", "routing_key"])
        .output()
        .expect("list_bindings");

    let mut exchanges: Vec<Value> = String::from_utf8_lossy(&ex_out.stdout)
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 3 { return None; }
            let name = parts[0];
            if name.is_empty() || name.starts_with("amq.") { return None; }
            Some(json!({ "name": name, "type": parts[1], "durable": parts[2] == "true" }))
        })
        .collect();
    exchanges.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));

    let mut queues: Vec<Value> = String::from_utf8_lossy(&q_out.stdout)
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 3 { return None; }
            Some(json!({
                "name": parts[0],
                "durable": parts[1] == "true",
                "messages": parts[2].parse::<i64>().unwrap_or(0)
            }))
        })
        .collect();
    queues.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));

    let mut bindings: Vec<Value> = String::from_utf8_lossy(&b_out.stdout)
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 3 || parts[0].is_empty() { return None; }
            Some(json!({
                "source_name": parts[0],
                "destination_name": parts[1],
                "routing_key": parts[2]
            }))
        })
        .collect();
    bindings.sort_by(|a, b| {
        (a["source_name"].as_str(), a["destination_name"].as_str(), a["routing_key"].as_str())
            .cmp(&(b["source_name"].as_str(), b["destination_name"].as_str(), b["routing_key"].as_str()))
    });

    json!({ "exchanges": exchanges, "queues": queues, "bindings": bindings })
}

fn reset_and_seed(port: u16, state: &Value) {
    let cur = rmq_ctl_state();
    let mut del_js = String::new();
    for q in cur["queues"].as_array().into_iter().flatten() {
        let name = q["name"].as_str().unwrap();
        del_js.push_str(&format!("await ch.deleteQueue({}).catch(() => {{}});\n", json!(name)));
    }
    for e in cur["exchanges"].as_array().into_iter().flatten() {
        let name = e["name"].as_str().unwrap();
        del_js.push_str(&format!("await ch.deleteExchange({}).catch(() => {{}});\n", json!(name)));
    }
    for e in state["exchanges"].as_array().into_iter().flatten() {
        del_js.push_str(&format!(
            "await ch.assertExchange({}, {}, {{ durable: {} }});\n",
            json!(e["name"].as_str().unwrap()),
            json!(e["type"].as_str().unwrap()),
            e["durable"].as_bool().unwrap_or(true)
        ));
    }
    for q in state["queues"].as_array().into_iter().flatten() {
        let qn = q["name"].as_str().unwrap();
        let dur = q["durable"].as_bool().unwrap_or(true);
        let msgs = q["messages"].as_i64().unwrap_or(0);
        del_js.push_str(&format!("await ch.assertQueue({}, {{ durable: {dur} }});\n", json!(qn)));
        for i in 1..=msgs {
            let body = format!("{{\"n\":{i}}}");
            del_js.push_str(&format!(
                "ch.sendToQueue({}, Buffer.from({}), {{ contentType: 'application/json', deliveryMode: 2 }});\n",
                json!(qn),
                json!(body)
            ));
        }
        if msgs > 0 {
            del_js.push_str("await ch.waitForConfirms();\n");
        }
    }
    for b in state["bindings"].as_array().into_iter().flatten() {
        del_js.push_str(&format!(
            "await ch.bindQueue({}, {}, {});\n",
            json!(b["destination_name"].as_str().unwrap()),
            json!(b["source_name"].as_str().unwrap()),
            json!(b["routing_key"].as_str().unwrap())
        ));
    }
    node_rmq_helper(port, &del_js);
}

fn amqp_frame(ftype: u8, channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(ftype);
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.push(0xCE);
    out
}

fn amqp_method_frame(channel: u16, cid: u16, mid: u16, args: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(4 + args.len());
    p.extend_from_slice(&cid.to_be_bytes());
    p.extend_from_slice(&mid.to_be_bytes());
    p.extend_from_slice(args);
    amqp_frame(1, channel, &p)
}

async fn read_amqp_frame(s: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<(u8, u16, Vec<u8>)> {
    let mut hdr = [0u8; 7];
    s.read_exact(&mut hdr).await?;
    let ftype = hdr[0];
    let ch = u16::from_be_bytes([hdr[1], hdr[2]]);
    let size = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
    let mut body = vec![0u8; size + 1];
    s.read_exact(&mut body).await?;
    body.pop();
    Ok((ftype, ch, body))
}

async fn spawn_fault_proxy() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut c, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 8];
                let _ = c.read_exact(&mut hdr).await;
                drop(c);
            });
        }
    });
    (port, handle)
}

async fn spawn_hang_proxy(seen_eof: Arc<AtomicBool>) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut c, _)) = listener.accept().await {
            let eof = seen_eof.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                loop {
                    match c.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            eof.store(true, Ordering::SeqCst);
                            return;
                        }
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    (port, handle)
}

async fn spawn_oversized_proxy(target_port: u16) -> (u16, tokio::task::JoinHandle<()>) {
    // Forward handshake/channel to real RabbitMQ, then intercept content header frame on basic.get-ok
    // and replace body_size with 136_314_880 (130 MiB > 128 MiB limit)!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((c, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(u) = TcpStream::connect(("127.0.0.1", target_port)).await else { return };
                let (mut cr, mut cw) = c.into_split();
                let (mut ur, mut uw) = u.into_split();
                let c2u = tokio::spawn(async move {
                    let mut hdr = [0u8; 8];
                    if cr.read_exact(&mut hdr).await.is_err() { return; }
                    if uw.write_all(&hdr).await.is_err() { return; }
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(n) = cr.read(&mut buf).await else { return };
                        if n == 0 || uw.write_all(&buf[..n]).await.is_err() { return; }
                    }
                });
                let u2c = tokio::spawn(async move {
                    loop {
                        let Ok((ftype, ch, mut payload)) = read_amqp_frame(&mut ur).await else { return };
                        if ftype == 2 && payload.len() >= 12 {
                            // Rewrite declared body size to 136_314_880 (130 MiB)
                            payload[4..12].copy_from_slice(&(136_314_880u64).to_be_bytes());
                            let _ = cw.write_all(&amqp_frame(ftype, ch, &payload)).await;
                            return;
                        }
                        if cw.write_all(&amqp_frame(ftype, ch, &payload)).await.is_err() { return; }
                    }
                });
                let _ = tokio::join!(c2u, u2c);
            });
        }
    });
    (port, handle)
}

#[test]
fn r4_g17_rabbitmq_all_25_recorded_cases() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let port = rmq_port();
        let closed_port = free_closed_port();
        let (fault_port, _) = spawn_fault_proxy().await;
        let (oversized_port, _) = spawn_oversized_proxy(port).await;
        let hang_eof = Arc::new(AtomicBool::new(false));
        let (hang_port, _) = spawn_hang_proxy(hang_eof.clone()).await;

        let rec_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("recordings/g17");
        let files = [
            "rabbitmq.rabbitmq-assert-exchange.json",
            "rabbitmq.rabbitmq-assert-queue.json",
            "rabbitmq.rabbitmq-bind-queue.json",
            "rabbitmq.rabbitmq-get-messages.json",
            "rabbitmq.rabbitmq-publish.json",
            "rabbitmq.rabbitmq-purge-queue.json",
        ];

        let mut total = 0usize;
        for file in files {
            let text = std::fs::read_to_string(rec_dir.join(file)).unwrap();
            let rec: Value = serde_json::from_str(&text).unwrap();
            let comp = rec["component"].as_str().unwrap();
            let ver = rec["version"].as_u64().unwrap();
            let exp_safety = rec["repeatSafety"].as_str().unwrap();

            for case in rec["cases"].as_array().unwrap() {
                total += 1;
                let cname = case["name"].as_str().unwrap();
                reset_and_seed(port, &case["stateBefore"]);

                let raw_inputs: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
                let defaulted = apply_default_inputs(comp, &raw_inputs);
                let validated = validate_step_inputs_with_exempt(comp, Some(ver), &defaulted, None)
                    .unwrap_or_else(|e| panic!("{comp}::{cname} validation failed: {e:?}"));
                let rs = repeat_safety(comp, &validated);
                match exp_safety {
                    "idempotent" => assert_eq!(rs, RepeatSafety::Idempotent, "{comp}::{cname}"),
                    "unsafe" => assert_eq!(rs, RepeatSafety::Unsafe, "{comp}::{cname}"),
                    other => panic!("unexpected safety {other}"),
                }

                let mut creds_val = case["connection"]["creds"].clone();
                let raw_port = creds_val["port"].to_string();
                let actual_port: u16 = match raw_port.trim_matches('"') {
                    "$CLOSED_PORT" => closed_port,
                    "$FAULT_PROXY_PORT" => fault_port,
                    "$OVERSIZED_PROXY_PORT" => oversized_port,
                    "$HANG_PROXY_PORT" => hang_port,
                    other => other.parse().unwrap(),
                };
                creds_val["port"] = json!(actual_port);

                let mut rewrites = HashMap::new();
                rewrites.insert(format!("amqp://g17-server.test:{actual_port}"), format!("127.0.0.1:{actual_port}"));
                rewrites.insert(format!("amqp://g17-server.test:25672"), format!("127.0.0.1:{port}"));
                if actual_port == 25672 {
                    creds_val["port"] = json!(25672);
                }

                let http_opts = HttpGuardOptions {
                    allow_private_ips: false,
                    test_block_unrewritten_origins: true,
                    test_origin_rewrites: rewrites,
                    ..HttpGuardOptions::default()
                };
                let conn = ResolvedConnectorCreds {
                    vendor: Some("rabbitmq".into()),
                    auth_type: "RABBITMQ_USERPASS".into(),
                    creds: creds_val,
                };

                let (cancel_tx, cancel_rx) = watch::channel(false);
                let is_cancel = cname == "cancelled";
                if is_cancel {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        let _ = cancel_tx.send(true);
                    });
                }

                let w = EffectWitness::default();
                let clock = || FIXED_CLOCK.to_string();
                let res = execute(&ConnectorContext {
                    component_id: comp,
                    version: ver,
                    inputs: &validated,
                    raw_inputs: &raw_inputs,
                    connection: Some(&conn),
                    http_opts: &http_opts,
                    witness: &w,
                    cancel_rx: if is_cancel { Some(cancel_rx) } else { None },
                    clock: &clock,
                    flow_run_id: "g17-rmq",
                    vertex_id: "v1",
                    loop_iteration_path: None,
                    idempotency_scope: None,
                    instant_rate_limit_sleep: true,
                })
                .await;

                let outcome = &case["outcome"];
                if outcome["status"] == "ok" {
                    let got = res.unwrap_or_else(|e| panic!("{comp}::{cname} expected ok, got {e:?}"));
                    let exp: Value = serde_json::from_str(outcome["output"].as_str().unwrap()).unwrap();
                    assert_eq!(got, exp, "{comp}::{cname} output mismatch");
                } else {
                    let err = res.expect_err(&format!("{comp}::{cname} expected err"));
                    let ee = &outcome["error"];
                    let exp_code = ee["code"].as_str().unwrap_or("");
                    let exp_msg = ee["message"]
                        .as_str()
                        .unwrap()
                        .replace("$CLOSED_PORT", &closed_port.to_string())
                        .replace("$FAULT_PROXY_PORT", &fault_port.to_string())
                        .replace("$OVERSIZED_PROXY_PORT", &oversized_port.to_string())
                        .replace("$HANG_PROXY_PORT", &hang_port.to_string());
                    let exp_retry = ee["retryable"].as_bool().unwrap();
                    assert_eq!(err.code, exp_code, "{comp}::{cname} code mismatch: {err:?}");
                    assert_eq!(err.message, exp_msg, "{comp}::{cname} message mismatch");
                    assert_eq!(err.retryable, exp_retry, "{comp}::{cname} retryable mismatch");
                }

                let mut exp_after = case["stateAfter"].clone();
                for key in ["exchanges", "queues", "bindings"] {
                    if let Some(arr) = exp_after[key].as_array_mut() {
                        arr.sort_by(|a, b| a.to_string().cmp(&b.to_string()));
                    }
                }
                let mut got_after = rmq_ctl_state();
                for key in ["exchanges", "queues", "bindings"] {
                    if let Some(arr) = got_after[key].as_array_mut() {
                        arr.sort_by(|a, b| a.to_string().cmp(&b.to_string()));
                    }
                }
                assert_eq!(got_after, exp_after, "{comp}::{cname} stateAfter mismatch");
            }
        }
        assert_eq!(total, 25, "expected all 25 recorded cases");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(hang_eof.load(Ordering::SeqCst), "cancel must close hanging socket immediately");
    });
}

#[test]
fn r4_g17_rabbitmq_long_way_node_vs_rust() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let port = rmq_port();
        reset_and_seed(port, &json!({ "exchanges": [], "queues": [], "bindings": [] }));

        let http_allow = HttpGuardOptions { allow_private_ips: true, ..HttpGuardOptions::default() };
        let conn = ResolvedConnectorCreds {
            vendor: Some("rabbitmq".into()),
            auth_type: "RABBITMQ_USERPASS".into(),
            creds: json!({
                "host": "127.0.0.1", "port": port, "username": RMQ_USER, "password": RMQ_PASS, "vhost": "/", "ssl": false
            }),
        };
        let w = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();
        let run = |comp: &'static str, ver: u64, inp: Value| {
            let opts = http_allow.clone();
            let c = conn.clone();
            let w_ref = &w;
            let cl = &clock;
            async move {
                execute(&ConnectorContext {
                    component_id: comp, version: ver, inputs: &inp, raw_inputs: &inp,
                    connection: Some(&c), http_opts: &opts, witness: w_ref,
                    cancel_rx: None, clock: cl, flow_run_id: "rmq-long", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
                }).await
            }
        };

        // 1. Assert topic exchange + DLX + queue with x-arguments + wildcard bind
        run("rabbitmq.rabbitmq-assert-exchange", 1, json!({ "exchange": "dlx", "type": "fanout", "durable": true })).await.unwrap();
        run("rabbitmq.rabbitmq-assert-exchange", 1, json!({ "exchange": "orders", "type": "topic", "durable": true })).await.unwrap();
        let qres = run("rabbitmq.rabbitmq-assert-queue", 1, json!({
            "queue": "orders-q", "durable": true, "autoDelete": false, "exclusive": false,
            "maxLength": 500, "messageTtl": 60000, "deadLetterExchange": "dlx"
        })).await.unwrap();
        assert_eq!(qres["queue"], json!("orders-q"));
        run("rabbitmq.rabbitmq-bind-queue", 1, json!({ "queue": "orders-q", "exchange": "orders", "routingKey": "orders.*" })).await.unwrap();

        // 2. Publish 150 messages via Rust including rich headers & UTF-8 & 1 multi-frame 256 KB message!
        let big_body = "Z".repeat(256 * 1024);
        let rich_headers = json!({
            "x-str": "héllo", "x-int": 42, "x-bool": true, "x-arr": [1, "two"], "x-obj": { "k": "v" }, "x-null": null
        });
        for i in 0..149 {
            run("rabbitmq.rabbitmq-publish", 2, json!({
                "exchange": "orders", "routingKey": "orders.created",
                "message": format!("{{\"idx\":{i}}}"),
                "contentType": "application/json",
                "headers": rich_headers,
                "persistent": i % 2 == 0,
                "failWhenUnroutable": true
            })).await.unwrap();
        }
        run("rabbitmq.rabbitmq-publish", 2, json!({
            "exchange": "orders", "routingKey": "orders.created",
            "message": big_body,
            "contentType": "text/plain",
            "persistent": true,
            "failWhenUnroutable": true
        })).await.unwrap();

        // 3. Read back in 2 batches via Rust (100 + 100 -> 150 total)
        let b1 = run("rabbitmq.rabbitmq-get-messages", 2, json!({ "queue": "orders-q", "count": 100 })).await.unwrap();
        let b2 = run("rabbitmq.rabbitmq-get-messages", 2, json!({ "queue": "orders-q", "count": 100 })).await.unwrap();
        let m1 = b1["messages"].as_array().unwrap();
        let m2 = b2["messages"].as_array().unwrap();
        assert_eq!(m1.len(), 100);
        assert_eq!(m2.len(), 50);
        assert_eq!(m1[0]["content"], json!("{\"idx\":0}"));
        assert_eq!(m1[0]["fields"]["exchange"], json!("orders"));
        assert_eq!(m1[0]["fields"]["routingKey"], json!("orders.created"));
        assert_eq!(m1[0]["properties"]["deliveryMode"], json!(2));
        assert_eq!(m1[0]["properties"]["headers"], rich_headers);
        assert_eq!(m1[1]["properties"]["deliveryMode"], json!(1));
        assert_eq!(m2[49]["content"].as_str().unwrap().len(), 256 * 1024);

        // 4. Compare 1 message field-by-field with real Node amqplib!
        run("rabbitmq.rabbitmq-publish", 2, json!({
            "exchange": "orders", "routingKey": "orders.cmp",
            "message": "{\"cmp\":true}",
            "contentType": "application/json",
            "headers": rich_headers,
            "persistent": true,
            "failWhenUnroutable": true
        })).await.unwrap();
        let rust_cmp = run("rabbitmq.rabbitmq-get-messages", 2, json!({ "queue": "orders-q", "count": 1 })).await.unwrap();

        node_rmq_helper(port, &format!(
            "await ch.publish('orders', 'orders.cmp', Buffer.from('{{\"cmp\":true}}'), {{ contentType: 'application/json', deliveryMode: 2, headers: {rich_headers} }}); await ch.waitForConfirms();"
        ));
        let node_out = node_rmq_helper(port, r#"
const m = await ch.get('orders-q', { noAck: false });
ch.ack(m);
process.stdout.write(JSON.stringify({ content: m.content.toString('utf8'), fields: m.fields, properties: m.properties }));
"#);
        let node_msg: Value = serde_json::from_str(&node_out).unwrap();
        let rust_msg = &rust_cmp["messages"][0];
        assert_eq!(rust_msg["content"], node_msg["content"]);
        assert_eq!(rust_msg["fields"], node_msg["fields"]);
        assert_eq!(rust_msg["properties"], node_msg["properties"]);

        // 4b. Job 21c: headers exchange int/5.0 matching + dead-letter x-death & explicit '!' types parity with Node amqplib!
        node_rmq_helper(port, r#"
await ch.assertExchange('mh', 'headers');
await ch.assertQueue('hq');
await ch.bindQueue('hq', 'mh', '', { n: 5, 'x-match': 'all' });
await ch.assertQueue('dead');
await ch.assertQueue('src', { arguments: { 'x-dead-letter-exchange': '', 'x-dead-letter-routing-key': 'dead', 'x-message-ttl': 1 } });
for (let i = 0; i < 2; i++) {
  ch.sendToQueue('src', Buffer.from('m'), {
    headers: {
      t: { '!': 'timestamp', value: 1700000000 },
      d: { '!': 'decimal', value: { digits: 12345, places: 2 } },
      f: 1.5,
      big: 9007199254740993n.toString(),
      b: Buffer.from('ab'),
      tbl: { '!': 'table', value: { '!': 'inner', k: 42 } }
    }
  });
}
await ch.waitForConfirms();
await new Promise(r => setTimeout(r, 800));
"#);
        // Rust must match headers exchange binding { n: 5 } with both integer 5 and JS float-int 5.0.
        let mh_int = run("rabbitmq.rabbitmq-publish", 2, json!({
            "exchange": "mh", "routingKey": "", "message": "x5", "headers": { "n": 5 }, "failWhenUnroutable": true
        })).await.expect("headers {n:5} must route to binding {n:5}");
        assert_eq!(mh_int["published"], json!(true));
        let mh_f = run("rabbitmq.rabbitmq-publish", 2, json!({
            "exchange": "mh", "routingKey": "", "message": "x5f", "headers": { "n": 5.0 }, "failWhenUnroutable": true
        })).await.expect("headers {n:5.0} must route to binding {n:5} (JS whole number)");
        assert_eq!(mh_f["published"], json!(true));
        let hq_got = run("rabbitmq.rabbitmq-get-messages", 2, json!({ "queue": "hq", "count": 5 })).await.unwrap();
        assert_eq!(hq_got["messages"].as_array().unwrap().len(), 2);

        // Compare dead-lettered message headers (incl. x-death timestamp, decimal, explicit table) with real Node amqplib!
        let rust_dead = run("rabbitmq.rabbitmq-get-messages", 2, json!({ "queue": "dead", "count": 1 })).await.unwrap();
        let node_dead_out = node_rmq_helper(port, r#"
const m = await ch.get('dead', { noAck: false });
ch.ack(m);
process.stdout.write(JSON.stringify(m.properties.headers));
"#);
        let node_dead: Value = serde_json::from_str(&node_dead_out).unwrap();
        let rust_dead_hdrs = &rust_dead["messages"][0]["properties"]["headers"];
        assert_eq!(rust_dead_hdrs["t"], json!({ "!": "timestamp", "value": 1700000000 }));
        assert_eq!(rust_dead_hdrs["d"], json!({ "!": "decimal", "value": { "places": 2, "digits": 12345 } }));
        assert_eq!(rust_dead_hdrs["f"], json!(1.5));
        assert_eq!(rust_dead_hdrs["big"], json!("9007199254740993"));
        assert_eq!(rust_dead_hdrs["b"], node_dead["b"]);
        assert_eq!(rust_dead_hdrs["tbl"], node_dead["tbl"]);
        assert_eq!(rust_dead_hdrs["t"], node_dead["t"]);
        assert_eq!(rust_dead_hdrs["d"], node_dead["d"]);
        assert_eq!(rust_dead_hdrs["x-death"][0]["time"]["!"], json!("timestamp"));
        assert_eq!(node_dead["x-death"][0]["time"]["!"], json!("timestamp"));

        // Round-trip explicit '!' timestamp & decimal published by Rust and read by Node amqplib & Rust.
        let explicit_hdrs = json!({
            "ts": { "!": "timestamp", "value": 1700000123 },
            "dec": { "!": "decimal", "value": { "places": 3, "digits": 98765 } }
        });
        run("rabbitmq.rabbitmq-publish", 2, json!({
            "exchange": "", "routingKey": "hq", "message": "rt", "headers": explicit_hdrs
        })).await.unwrap();
        run("rabbitmq.rabbitmq-publish", 2, json!({
            "exchange": "", "routingKey": "hq", "message": "rt", "headers": explicit_hdrs
        })).await.unwrap();
        let rt_rust = run("rabbitmq.rabbitmq-get-messages", 2, json!({ "queue": "hq", "count": 1 })).await.unwrap();
        let rt_node_out = node_rmq_helper(port, r#"
const m = await ch.get('hq', { noAck: false });
ch.ack(m);
process.stdout.write(JSON.stringify(m.properties.headers));
"#);
        let rt_node: Value = serde_json::from_str(&rt_node_out).unwrap();
        assert_eq!(rt_rust["messages"][0]["properties"]["headers"], explicit_hdrs);
        assert_eq!(rt_node, explicit_hdrs);

        // 5. Unroutable mandatory publish fails vs failWhenUnroutable=false succeeds
        let e_unr = run("rabbitmq.rabbitmq-publish", 2, json!({
            "exchange": "orders", "routingKey": "nobody.listens", "message": "x", "failWhenUnroutable": true
        })).await.unwrap_err();
        assert_eq!(e_unr.code, "CONNECTOR_API_ERROR");
        assert!(e_unr.message.contains("found no queue for the message"), "got: {}", e_unr.message);
        let ok_unr = run("rabbitmq.rabbitmq-publish", 2, json!({
            "exchange": "orders", "routingKey": "nobody.listens", "message": "x", "failWhenUnroutable": false
        })).await.unwrap();
        assert_eq!(ok_unr["published"], json!(true));

        // 6. Purge guard & destructive purge
        let e_cp = run("rabbitmq.rabbitmq-purge-queue", 1, json!({ "queue": "orders-q", "confirmPurge": false })).await.unwrap_err();
        assert!(e_cp.message.contains("confirmPurge must be set to true"));
        for _ in 0..3 {
            run("rabbitmq.rabbitmq-publish", 2, json!({ "exchange": "", "routingKey": "orders-q", "message": "p" })).await.unwrap();
        }
        let purged = run("rabbitmq.rabbitmq-purge-queue", 1, json!({ "queue": "orders-q", "confirmPurge": true })).await.unwrap();
        assert_eq!(purged["messageCount"], json!(3));

        // 7. 404 NOT_FOUND & 406 PRECONDITION_FAILED
        let e_404 = run("rabbitmq.rabbitmq-purge-queue", 1, json!({ "queue": "no-such-q", "confirmPurge": true })).await.unwrap_err();
        assert!(e_404.vendor_error.as_deref().unwrap_or("").contains("NOT_FOUND"), "got: {e_404:?}");
        let e_406 = run("rabbitmq.rabbitmq-assert-queue", 1, json!({ "queue": "orders-q", "durable": false })).await.unwrap_err();
        assert!(e_406.vendor_error.as_deref().unwrap_or("").contains("PRECONDITION_FAILED"), "got: {e_406:?}");
    });
}

async fn spawn_amqp_mock(mode: &'static str, hits: Arc<AtomicUsize>) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let hits = hits.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 8];
                if s.read_exact(&mut hdr).await.is_err() { return; }
                // Send connection.start (10,10)
                let mut start = vec![0u8, 9u8];
                start.extend_from_slice(&0u32.to_be_bytes()); // empty server-props
                let mechs = b"PLAIN";
                start.extend_from_slice(&(mechs.len() as u32).to_be_bytes());
                start.extend_from_slice(mechs);
                let loc = b"en_US";
                start.extend_from_slice(&(loc.len() as u32).to_be_bytes());
                start.extend_from_slice(loc);
                let _ = s.write_all(&amqp_method_frame(0, 10, 10, &start)).await;
                let Ok((_, _, _)) = read_amqp_frame(&mut s).await else { return }; // start-ok
                if mode == "drop_before_write" {
                    hits.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                // connection.tune (10,30)
                let hb_secs: u16 = match mode {
                    "hb_alive" | "hb_silent" => 1,
                    _ => 60,
                };
                let mut tune = Vec::new();
                tune.extend_from_slice(&0u16.to_be_bytes());
                tune.extend_from_slice(&(131_072u32).to_be_bytes());
                tune.extend_from_slice(&hb_secs.to_be_bytes());
                let _ = s.write_all(&amqp_method_frame(0, 10, 30, &tune)).await;
                let _ = read_amqp_frame(&mut s).await; // tune-ok
                let _ = read_amqp_frame(&mut s).await; // open
                let _ = s.write_all(&amqp_method_frame(0, 10, 41, &[0u8])).await; // open-ok
                let _ = read_amqp_frame(&mut s).await; // channel.open
                let _ = s.write_all(&amqp_method_frame(1, 20, 11, &0u32.to_be_bytes())).await; // channel.open-ok

                loop {
                    let Ok((ftype, _ch, payload)) = read_amqp_frame(&mut s).await else { return };
                    if ftype == 8 {
                        if mode == "hb_alive" || mode == "slow" {
                            hits.fetch_add(1, Ordering::SeqCst);
                        }
                        continue;
                    }
                    if ftype != 1 || payload.len() < 4 { continue; }
                    let cid = u16::from_be_bytes([payload[0], payload[1]]);
                    let mid = u16::from_be_bytes([payload[2], payload[3]]);
                    match (cid, mid) {
                        (40, 10) => {
                            if mode == "blocked_interleave" {
                                let mut b = vec![1u8]; b.push(b'm');
                                let _ = s.write_all(&amqp_method_frame(0, 10, 60, &b)).await;
                                let _ = s.write_all(&amqp_method_frame(0, 10, 61, &[])).await;
                            }
                            let _ = s.write_all(&amqp_method_frame(1, 40, 11, &[])).await;
                        }
                        (85, 10) => {
                            let _ = s.write_all(&amqp_method_frame(1, 85, 11, &[])).await;
                        }
                        (60, 40) => {
                            if mode != "hb_alive" && mode != "slow" {
                                hits.fetch_add(1, Ordering::SeqCst);
                            }
                            let _ = read_amqp_frame(&mut s).await; // header
                            if ["unroutable", "close541", "garbage", "slow", "hb_alive", "hb_silent", "ch404", "blocked_interleave"].contains(&mode) {
                                let _ = read_amqp_frame(&mut s).await; // body
                                let mut ack = Vec::new();
                                ack.extend_from_slice(&1u64.to_be_bytes());
                                ack.push(0);
                                let ack = amqp_method_frame(1, 60, 80, &ack);
                                if mode == "unroutable" {
                                    let mut r = vec![1u8, 0x38, 8];
                                    r.extend_from_slice(b"NO_ROUTE");
                                    r.push(0); r.push(1); r.push(b'q');
                                    let _ = s.write_all(&amqp_method_frame(1, 60, 50, &r)).await;
                                    let mut h = vec![0, 60, 0, 0];
                                    h.extend_from_slice(&1u64.to_be_bytes());
                                    h.extend_from_slice(&[0, 0]);
                                    let _ = s.write_all(&amqp_frame(2, 1, &h)).await;
                                    let _ = s.write_all(&amqp_frame(3, 1, b"x")).await;
                                    let _ = s.write_all(&ack).await;
                                } else if mode == "close541" {
                                    let mut c = vec![2u8, 0x1d, 14];
                                    c.extend_from_slice(b"INTERNAL_ERROR");
                                    c.extend_from_slice(&[0, 0, 0, 0]);
                                    let _ = s.write_all(&amqp_method_frame(0, 10, 50, &c)).await;
                                } else if mode == "ch404" {
                                    let mut c = vec![1u8, 0x94, 9]; // 404 NOT_FOUND
                                    c.extend_from_slice(b"NOT_FOUND");
                                    c.extend_from_slice(&[0, 60, 0, 40]);
                                    let _ = s.write_all(&amqp_method_frame(1, 20, 40, &c)).await;
                                } else if mode == "garbage" {
                                    let mut b = ack.clone();
                                    let n = b.len();
                                    b[n - 1] = 0;
                                    let _ = s.write_all(&b).await;
                                } else if mode == "blocked_interleave" {
                                    let mut b = vec![1u8]; b.push(b'm');
                                    let _ = s.write_all(&amqp_method_frame(0, 10, 60, &b)).await;
                                    let _ = s.write_all(&amqp_method_frame(0, 10, 61, &[])).await;
                                    let _ = s.write_all(&ack).await;
                                } else if mode == "hb_alive" {
                                    for _ in 0..6 {
                                        tokio::time::sleep(Duration::from_millis(400)).await;
                                        let _ = s.write_all(&amqp_frame(8, 0, &[])).await;
                                    }
                                    let _ = s.write_all(&ack).await;
                                } else if mode == "hb_silent" {
                                    tokio::time::sleep(Duration::from_secs(5)).await;
                                } else {
                                    // slow: confirm after 33s (> old 30s timeout)
                                    tokio::time::sleep(Duration::from_secs(33)).await;
                                    let _ = s.write_all(&ack).await;
                                }
                                continue;
                            }
                            if mode == "drop_after_publish" {
                                return;
                            }
                            if mode == "bad_confirm_tag" {
                                let _ = read_amqp_frame(&mut s).await; // body
                                let mut ack = Vec::new();
                                ack.extend_from_slice(&(0xFFFF_FFF0u64).to_be_bytes());
                                ack.push(0);
                                let _ = s.write_all(&amqp_method_frame(1, 60, 80, &ack)).await;
                                return;
                            }
                        }
                        (50, 30) => {
                            hits.fetch_add(1, Ordering::SeqCst);
                            if mode == "drop_after_purge" {
                                return;
                            }
                        }
                        (60, 70) => {
                            if mode == "huge_frame" {
                                let mut fake = [0u8; 7];
                                fake[0] = 1;
                                fake[3..7].copy_from_slice(&(10_000_000u32).to_be_bytes());
                                let _ = s.write_all(&fake).await;
                                return;
                            }
                            if mode == "unconfirmed_ack" || mode == "drop_after_ack" || mode == "oversized_second" || mode == "blocked_interleave" {
                                let n = hits.fetch_add(1, Ordering::SeqCst);
                                if mode == "oversized_second" && n == 1 {
                                    // Second message declares 128 MiB + 1 byte, sent in 128 KiB chunks.
                                    let mut get_ok = Vec::new();
                                    get_ok.extend_from_slice(&2u64.to_be_bytes());
                                    get_ok.push(0);
                                    get_ok.push(0);
                                    get_ok.push(1); get_ok.push(b'q');
                                    get_ok.extend_from_slice(&0u32.to_be_bytes());
                                    let _ = s.write_all(&amqp_method_frame(1, 60, 71, &get_ok)).await;
                                    let big: u64 = 128 * 1024 * 1024 + 1;
                                    let mut h = vec![0, 60, 0, 0];
                                    h.extend_from_slice(&big.to_be_bytes());
                                    h.extend_from_slice(&[0, 0]);
                                    let _ = s.write_all(&amqp_frame(2, 1, &h)).await;
                                    let chunk = vec![b'z'; 128 * 1024];
                                    let mut sent_b = 0u64;
                                    while sent_b < big {
                                        let rem = (big - sent_b).min(chunk.len() as u64) as usize;
                                        if s.write_all(&amqp_frame(3, 1, &chunk[..rem])).await.is_err() {
                                            return;
                                        }
                                        sent_b += rem as u64;
                                    }
                                    continue;
                                }
                                if mode == "blocked_interleave" && n == 0 {
                                    let mut b = vec![1u8]; b.push(b'm');
                                    let _ = s.write_all(&amqp_method_frame(0, 10, 60, &b)).await;
                                    let _ = s.write_all(&amqp_method_frame(0, 10, 61, &[])).await;
                                }
                                if n >= 1 {
                                    let _ = s.write_all(&amqp_method_frame(1, 60, 72, &[0u8])).await; // get-empty
                                    continue;
                                }
                                let mut get_ok = Vec::new();
                                get_ok.extend_from_slice(&1u64.to_be_bytes());
                                get_ok.push(0);
                                get_ok.push(0);
                                get_ok.push(1); get_ok.push(b'q');
                                get_ok.extend_from_slice(&0u32.to_be_bytes());
                                let _ = s.write_all(&amqp_method_frame(1, 60, 71, &get_ok)).await;
                                let mut h = vec![0, 60, 0, 0];
                                h.extend_from_slice(&2u64.to_be_bytes());
                                h.extend_from_slice(&[0, 0]);
                                let _ = s.write_all(&amqp_frame(2, 1, &h)).await;
                                let _ = s.write_all(&amqp_frame(3, 1, b"ok")).await;
                            }
                        }
                        (60, 80) => {
                            if mode == "drop_after_ack" {
                                return;
                            }
                        }
                        (20, 40) => {
                            if mode == "unconfirmed_ack" {
                                // Send channel.close instead of close-ok so closeConfirmedByBroker is false.
                                let mut c = vec![1u8, 0xf5, 5];
                                c.extend_from_slice(b"ERROR");
                                c.extend_from_slice(&[0, 0, 0, 0]);
                                let _ = s.write_all(&amqp_method_frame(1, 20, 40, &c)).await;
                                return;
                            }
                            let _ = s.write_all(&amqp_method_frame(1, 20, 41, &[])).await;
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    (port, handle)
}

async fn run_engine_rmq_retry(comp: &str, ver: u64, inputs: Value, port: u16) -> String {
    let conn_id = "11111111-1111-4111-8111-111111111111";
    let mut full = inputs.as_object().cloned().unwrap_or_default();
    full.insert("connectorInstanceId".into(), json!(conn_id));
    full.insert("errorPolicy".into(), json!({ "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0, "onError": "stop" }));
    let mut rw = HashMap::new();
    rw.insert(format!("amqp://g17-rmq-retry.test:{port}"), format!("127.0.0.1:{port}"));
    let snap: RunSnapshot = serde_json::from_value(json!({
        "runId": "rmq-retry",
        "creds": { conn_id: { "authType": "RABBITMQ_USERPASS", "host": "g17-rmq-retry.test", "port": port.to_string(), "username": "u", "password": "p", "vhost": "/", "ssl": "false" } },
        "nodes": [{ "id": "v1", "componentId": comp, "componentVersion": ver, "data": Value::Object(full) }],
        "edges": []
    })).unwrap();
    let logs: Arc<std::sync::Mutex<Vec<Value>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let logs_cb = logs.clone();
    let opts = EngineOptions {
        clock: Arc::new(|| FIXED_CLOCK.to_string()),
        test_origin_rewrites: rw,
        collect_events: true,
        log_stream_callback: Some(Arc::new(move |ev| {
            logs_cb.lock().unwrap().push(ev.clone());
        })),
        ..Default::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    let captured_logs = logs.lock().unwrap().clone();
    format!("{:?} {:?} {:?}", res.status, res.events, captured_logs)
}

fn make_ca_and_leaf_tls(san: rcgen::SanType) -> (String, Arc<rustls::ServerConfig>) {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine as _;
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["KF RMQ Test CA".into()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "KF RMQ Test CA");
    ca_params.distinguished_name = dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", B64_STD.encode(ca_cert.der()));
    let issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate().unwrap();
    let mut srv_params = CertificateParams::new(Vec::new()).unwrap();
    srv_params.subject_alt_names = vec![san];
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();
    let chain = vec![CertificateDer::from(srv_cert.der().to_vec())];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key_der).unwrap(),
    );
    (ca_pem, cfg)
}

#[test]
fn r4_g17_rabbitmq_write_safety_and_faulty_tls() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        // 1. Lost connection before vs after write sent
        let h_before = Arc::new(AtomicUsize::new(0));
        let (p_before, _) = spawn_amqp_mock("drop_before_write", h_before.clone()).await;
        let _ = run_engine_rmq_retry("rabbitmq.rabbitmq-publish", 2, json!({ "exchange": "", "routingKey": "q", "message": "x" }), p_before).await;
        assert_eq!(h_before.load(Ordering::SeqCst), 3, "drop before publish must retry 3x");

        let h_pub = Arc::new(AtomicUsize::new(0));
        let (p_pub, _) = spawn_amqp_mock("drop_after_publish", h_pub.clone()).await;
        let r_pub = run_engine_rmq_retry("rabbitmq.rabbitmq-publish", 2, json!({ "exchange": "", "routingKey": "q", "message": "x" }), p_pub).await;
        assert_eq!(h_pub.load(Ordering::SeqCst), 1, "drop after publish must try only 1x");
        assert!(r_pub.contains("may have happened"), "got: {r_pub}");

        let h_purge = Arc::new(AtomicUsize::new(0));
        let (p_purge, _) = spawn_amqp_mock("drop_after_purge", h_purge.clone()).await;
        let r_purge = run_engine_rmq_retry("rabbitmq.rabbitmq-purge-queue", 1, json!({ "queue": "q", "confirmPurge": true }), p_purge).await;
        assert_eq!(h_purge.load(Ordering::SeqCst), 1, "drop after purge must try only 1x");
        assert!(r_purge.contains("may have happened"), "got: {r_purge}");

        // 2. Faulty confirm tag (0xFFFFFFF0) & huge frame header
        let http_allow = HttpGuardOptions { allow_private_ips: true, ..HttpGuardOptions::default() };
        let w = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();

        let (p_tag, _) = spawn_amqp_mock("bad_confirm_tag", Arc::new(AtomicUsize::new(0))).await;
        let conn_tag = ResolvedConnectorCreds {
            vendor: Some("rabbitmq".into()),
            auth_type: "RABBITMQ_USERPASS".into(),
            creds: json!({ "host": "127.0.0.1", "port": p_tag, "username": "u", "password": "p", "vhost": "/", "ssl": false }),
        };
        let pub_inp = json!({ "exchange": "", "routingKey": "q", "message": "x" });
        let e_tag = execute(&ConnectorContext {
            component_id: "rabbitmq.rabbitmq-publish", version: 2, inputs: &pub_inp, raw_inputs: &pub_inp,
            connection: Some(&conn_tag), http_opts: &http_allow, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "rmq-tag", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert!(e_tag.message.contains("invalid confirm"), "got: {}", e_tag.message);

        let (p_huge, _) = spawn_amqp_mock("huge_frame", Arc::new(AtomicUsize::new(0))).await;
        let conn_huge = ResolvedConnectorCreds {
            vendor: Some("rabbitmq".into()),
            auth_type: "RABBITMQ_USERPASS".into(),
            creds: json!({ "host": "127.0.0.1", "port": p_huge, "username": "u", "password": "p", "vhost": "/", "ssl": false }),
        };
        let get_inp = json!({ "queue": "q", "count": 1 });
        let e_huge = execute(&ConnectorContext {
            component_id: "rabbitmq.rabbitmq-get-messages", version: 2, inputs: &get_inp, raw_inputs: &get_inp,
            connection: Some(&conn_huge), http_opts: &http_allow, witness: &w, cancel_rx: None,
            clock: &clock, flow_run_id: "rmq-huge", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert!(e_huge.message.contains("exceeds limit"), "got: {}", e_huge.message);

        // 3. Exclusive caCert TLS + zero plaintext fallback
        let (ca_a, srv_a) = make_ca_and_leaf_tls(rcgen::SanType::DnsName("g17-rmq-tls.test".try_into().unwrap()));
        let (ca_b, _) = make_ca_and_leaf_tls(rcgen::SanType::DnsName("g17-rmq-tls.test".try_into().unwrap()));
        let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_port = tls_listener.local_addr().unwrap().port();
        let acc = tokio_rustls::TlsAcceptor::from(srv_a);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = tls_listener.accept().await {
                let acc = acc.clone();
                tokio::spawn(async move {
                    let Ok(mut s) = acc.accept(tcp).await else { return };
                    let mut hdr = [0u8; 8];
                    if s.read_exact(&mut hdr).await.is_err() { return; }
                    let mut start = vec![0u8, 9u8];
                    start.extend_from_slice(&0u32.to_be_bytes());
                    start.extend_from_slice(&(5u32).to_be_bytes());
                    start.extend_from_slice(b"PLAIN");
                    start.extend_from_slice(&(5u32).to_be_bytes());
                    start.extend_from_slice(b"en_US");
                    let _ = s.write_all(&amqp_method_frame(0, 10, 10, &start)).await;
                    let _ = read_amqp_frame(&mut s).await;
                    let mut tune = Vec::new();
                    tune.extend_from_slice(&0u16.to_be_bytes());
                    tune.extend_from_slice(&(131_072u32).to_be_bytes());
                    tune.extend_from_slice(&60u16.to_be_bytes());
                    let _ = s.write_all(&amqp_method_frame(0, 10, 30, &tune)).await;
                    let _ = read_amqp_frame(&mut s).await;
                    let _ = read_amqp_frame(&mut s).await;
                    let _ = s.write_all(&amqp_method_frame(0, 10, 41, &[0u8])).await;
                    let _ = read_amqp_frame(&mut s).await;
                    let _ = s.write_all(&amqp_method_frame(1, 20, 11, &0u32.to_be_bytes())).await;
                    let _ = read_amqp_frame(&mut s).await;
                    let _ = s.write_all(&amqp_method_frame(1, 40, 11, &[])).await; // exchange.declare-ok
                });
            }
        });
        let mut rw = HashMap::new();
        rw.insert(format!("amqps://g17-rmq-tls.test:{tls_port}"), format!("127.0.0.1:{tls_port}"));
        let http_tls = HttpGuardOptions { allow_private_ips: false, test_block_unrewritten_origins: true, test_origin_rewrites: rw, ..HttpGuardOptions::default() };
        let ex_inp = json!({ "exchange": "tls-ex", "type": "direct" });
        let ok_tls = execute(&ConnectorContext {
            component_id: "rabbitmq.rabbitmq-assert-exchange", version: 1, inputs: &ex_inp, raw_inputs: &ex_inp,
            connection: Some(&ResolvedConnectorCreds {
                vendor: Some("rabbitmq".into()), auth_type: "RABBITMQ_USERPASS".into(),
                creds: json!({ "host": "g17-rmq-tls.test", "port": tls_port, "username": "u", "password": "p", "vhost": "/", "ssl": true, "caCert": ca_a }),
            }),
            http_opts: &http_tls, witness: &w, cancel_rx: None, clock: &clock, flow_run_id: "rmq-tls", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.expect("matching caCert must succeed");
        assert_eq!(ok_tls["exchange"], json!("tls-ex"));

        let err_ca = execute(&ConnectorContext {
            component_id: "rabbitmq.rabbitmq-assert-exchange", version: 1, inputs: &ex_inp, raw_inputs: &ex_inp,
            connection: Some(&ResolvedConnectorCreds {
                vendor: Some("rabbitmq".into()), auth_type: "RABBITMQ_USERPASS".into(),
                creds: json!({ "host": "g17-rmq-tls.test", "port": tls_port, "username": "u", "password": "p", "vhost": "/", "ssl": true, "caCert": ca_b }),
            }),
            http_opts: &http_tls, witness: &w, cancel_rx: None, clock: &clock, flow_run_id: "rmq-tls-bad", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert_eq!(err_ca.code, "CONNECTOR_NETWORK_ERROR");

        // No plaintext fallback when ssl=true connects to plaintext mock
        let err_plain = execute(&ConnectorContext {
            component_id: "rabbitmq.rabbitmq-assert-exchange", version: 1, inputs: &ex_inp, raw_inputs: &ex_inp,
            connection: Some(&ResolvedConnectorCreds {
                vendor: Some("rabbitmq".into()), auth_type: "RABBITMQ_USERPASS".into(),
                creds: json!({ "host": "127.0.0.1", "port": p_huge, "username": "u", "password": "p", "vhost": "/", "ssl": true }),
            }),
            http_opts: &http_allow, witness: &w, cancel_rx: None, clock: &clock, flow_run_id: "rmq-no-fb", vertex_id: "v1", loop_iteration_path: None, idempotency_scope: None, instant_rate_limit_sleep: true,
        }).await.unwrap_err();
        assert_eq!(err_plain.code, "CONNECTOR_NETWORK_ERROR");

        // 4. Secret redaction
        let r = redact_rabbitmq_secret("fail amqps://admin:supersecret@broker.example.com/v1 password=\"hunter2\"");
        assert!(!r.contains("supersecret") && !r.contains("hunter2"), "got: {r}");
    });
}

#[test]
fn r4_g17_rabbitmq_job21_fixes() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let pub_inp = json!({ "exchange": "", "routingKey": "q", "message": "x" });

        // 21(a): unroutable, close541, garbage, drop_after_ack must each execute EXACTLY 1x under retryOnFail.
        for mode in ["unroutable", "close541", "garbage"] {
            let hits = Arc::new(AtomicUsize::new(0));
            let (p, _) = spawn_amqp_mock(mode, hits.clone()).await;
            let r = run_engine_rmq_retry("rabbitmq.rabbitmq-publish", 2, pub_inp.clone(), p).await;
            assert_eq!(hits.load(Ordering::SeqCst), 1, "{mode} must publish only 1x, got: {r}");
        }
        // Proven channel 404 returns NOT_FOUND cleanly (not "may have happened") and is allowed through to retryOnFail.
        let h_404 = Arc::new(AtomicUsize::new(0));
        let (p_404, _) = spawn_amqp_mock("ch404", h_404.clone()).await;
        let r_404 = run_engine_rmq_retry("rabbitmq.rabbitmq-publish", 2, pub_inp.clone(), p_404).await;
        assert_eq!(h_404.load(Ordering::SeqCst), 3, "proven channel 404 refusal is repeat-safe under retryOnFail: {r_404}");
        assert!(r_404.contains("NOT_FOUND") && !r_404.contains("may have happened"), "got: {r_404}");

        // drop_after_ack on get-messages must run only 1x (basic.get called once, not retried).
        let h_ack = Arc::new(AtomicUsize::new(0));
        let (p_ack, _) = spawn_amqp_mock("drop_after_ack", h_ack.clone()).await;
        let r_ack = run_engine_rmq_retry("rabbitmq.rabbitmq-get-messages", 2, json!({ "queue": "q", "count": 1 }), p_ack).await;
        assert_eq!(h_ack.load(Ordering::SeqCst), 1, "drop_after_ack must run only 1x, got: {r_ack}");

        // 21(b): Active client heartbeats & 2x heartbeat silence timeout.
        let hb_seen = Arc::new(AtomicUsize::new(0));
        let (p_hb_ok, _) = spawn_amqp_mock("hb_alive", hb_seen.clone()).await;
        let r_hb_ok = run_engine_rmq_retry("rabbitmq.rabbitmq-publish", 2, pub_inp.clone(), p_hb_ok).await;
        assert!(r_hb_ok.starts_with("\"SUCCEEDED\""), "hb_alive must succeed: {r_hb_ok}");
        assert!(hb_seen.load(Ordering::SeqCst) >= 1, "client must send heartbeat frames proactively");

        let hb_sil = Arc::new(AtomicUsize::new(0));
        let (p_hb_sil, _) = spawn_amqp_mock("hb_silent", hb_sil.clone()).await;
        let t0 = std::time::Instant::now();
        let r_hb_sil = run_engine_rmq_retry("rabbitmq.rabbitmq-publish", 2, pub_inp.clone(), p_hb_sil).await;
        let elapsed = t0.elapsed();
        assert_eq!(hb_sil.load(Ordering::SeqCst), 1, "heartbeat timeout after publish must not retry");
        assert!(r_hb_sil.contains("Heartbeat timeout"), "got: {r_hb_sil}");
        assert!(elapsed < Duration::from_secs(4), "2x1s heartbeat timeout took {elapsed:?}");

        // 21(b) slow confirm (33s > old 30s deadline) succeeds and sends client heartbeat.
        let slow_hb = Arc::new(AtomicUsize::new(0));
        let (p_slow, _) = spawn_amqp_mock("slow", slow_hb.clone()).await;
        let r_slow = run_engine_rmq_retry("rabbitmq.rabbitmq-publish", 2, pub_inp.clone(), p_slow).await;
        assert!(r_slow.starts_with("\"SUCCEEDED\""), "33s confirm must succeed: {r_slow}");
        assert!(slow_hb.load(Ordering::SeqCst) >= 1, "client must send heartbeat during 33s confirm");

        // 21(d): connection.blocked (10,60) / unblocked (10,61) interleaved before replies are skipped.
        let h_blk = Arc::new(AtomicUsize::new(0));
        let (p_blk, _) = spawn_amqp_mock("blocked_interleave", h_blk.clone()).await;
        let r_blk_ex = run_engine_rmq_retry("rabbitmq.rabbitmq-assert-exchange", 1, json!({ "exchange": "e", "type": "direct" }), p_blk).await;
        assert!(r_blk_ex.starts_with("\"SUCCEEDED\""), "blocked before declare-ok failed: {r_blk_ex}");
        let r_blk_pub = run_engine_rmq_retry("rabbitmq.rabbitmq-publish", 2, pub_inp.clone(), p_blk).await;
        assert!(r_blk_pub.starts_with("\"SUCCEEDED\""), "blocked before basic.ack failed: {r_blk_pub}");
        h_blk.store(0, Ordering::SeqCst);
        let r_blk_get = run_engine_rmq_retry("rabbitmq.rabbitmq-get-messages", 2, json!({ "queue": "q", "count": 1 }), p_blk).await;
        assert!(r_blk_get.starts_with("\"SUCCEEDED\""), "blocked before basic.get-ok failed: {r_blk_get}");

        // 21(e): Both Node warning logs emitted via emit_stream_log.
        let h_unc = Arc::new(AtomicUsize::new(0));
        let (p_unc, _) = spawn_amqp_mock("unconfirmed_ack", h_unc.clone()).await;
        let r_unc = run_engine_rmq_retry("rabbitmq.rabbitmq-get-messages", 2, json!({ "queue": "q", "count": 1 }), p_unc).await;
        assert!(r_unc.starts_with("\"SUCCEEDED\""), "unconfirmed_ack should succeed with warning: {r_unc}");
        assert!(
            r_unc.contains("RabbitMQ did not confirm the acknowledgement of 1 message(s) from queue \\\"q\\\"")
                || r_unc.contains("RabbitMQ did not confirm the acknowledgement of 1 message(s) from queue \"q\""),
            "missing unconfirmed ack warning: {r_unc}"
        );

        let h_ovr = Arc::new(AtomicUsize::new(0));
        let (p_ovr, _) = spawn_amqp_mock("oversized_second", h_ovr.clone()).await;
        let r_ovr = run_engine_rmq_retry("rabbitmq.rabbitmq-get-messages", 2, json!({ "queue": "q", "count": 2 }), p_ovr).await;
        assert!(r_ovr.starts_with("\"SUCCEEDED\""), "oversized_second should succeed with warning: {r_ovr}");
        assert!(
            r_ovr.contains("Stopped before the next message in queue"),
            "missing oversized-skip warning: {r_ovr}"
        );
    });
}
