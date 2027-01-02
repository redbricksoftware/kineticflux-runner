//! R4 Group G17 — `mongodb` replay & Job 16 security/parity proof test (4 actions, 19 recorded cases).
//!
//! Uses a real MongoDB (`tools/test-servers.sh start mongodb`; `KF_TEST_G17_MONGO_PORT`) for all recorded cases AND direct
//! Node-vs-Rust field-by-field value parity across all BSON/Extended JSON types,
//! plus local TCP/TLS/UDP mocks for faulty, write-repeat, replica-set, SRV, and cancel tests.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kf_engine::connectors::groups::g17::mongodb::bson::{
    doc_get, encode_document, decode_document, from_extended_json, BsonValue, HEADER_LEN,
    OP_COMPRESSED, OP_MSG,
};
use kf_engine::connectors::groups::g17::mongodb::redact_mongo_credentials;
use kf_engine::connectors::registry::{execute, repeat_safety, ConnectorContext};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::input_schema::{apply_default_inputs, validate_step_inputs_with_exempt};
use kf_engine::repeat_safety::RepeatSafety;
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

const FIXED_CLOCK: &str = "2026-01-01T00:00:00.000Z";
const MONGO_USER: &str = "kfuser";
const MONGO_PASS: &str = "kf_mongo_pass_1";

fn mongo_port() -> u16 {
    std::env::var("KF_TEST_G17_MONGO_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(27118)
}

fn free_closed_port() -> u16 {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let port = std_listener.local_addr().unwrap().port();
    drop(std_listener);
    port
}

fn encode_op_msg(req_id: i32, response_to: i32, doc: &[(String, BsonValue)]) -> Vec<u8> {
    let body = encode_document(doc).expect("encode bson");
    let total = (HEADER_LEN + 5 + body.len()) as i32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&req_id.to_le_bytes());
    out.extend_from_slice(&response_to.to_le_bytes());
    out.extend_from_slice(&OP_MSG.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(0u8);
    out.extend_from_slice(&body);
    out
}

async fn read_op_msg(s: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<(i32, i32, Vec<(String, BsonValue)>)> {
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    let len = i32::from_le_bytes(hdr) as usize;
    let mut frame = vec![0u8; len];
    frame[..4].copy_from_slice(&hdr);
    s.read_exact(&mut frame[4..]).await?;
    let req_id = i32::from_le_bytes(frame[4..8].try_into().unwrap());
    let op_code = i32::from_le_bytes(frame[12..16].try_into().unwrap());
    let doc = decode_document(&frame[21..]).expect("decode mock bson");
    Ok((req_id, op_code, doc))
}

async fn admin_eval_js(port: u16, script: &str) -> String {
    // Use real Node mongodb driver (zero extra deps) to seed/dump exact state cleanly & quickly.
    let script_wrapped = format!(
        r#"
const {{ MongoClient }} = require(process.env.KF_NODE_RUNNER_DIST + '/../node_modules/mongodb');
(async () => {{
  const c = new MongoClient('mongodb://{MONGO_USER}:{MONGO_PASS}@127.0.0.1:{port}/testdb?authSource=admin&directConnection=true');
  await c.connect();
  try {{
    const db = c.db('testdb');
    {script}
  }} finally {{
    await c.close();
  }}
}})().catch(e => {{ console.error(e); process.exit(1); }});
"#
    );
    let out = Command::new("node")
        .args(["-e", &script_wrapped])
        .output()
        .expect("spawn node mongo helper");
    assert!(
        out.status.success(),
        "node mongo helper failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

async fn seed_and_dump_note(port: u16, state: &Value) {
    let state_json = serde_json::to_string(state).unwrap();
    admin_eval_js(
        port,
        &format!(
            r#"
const state = {state_json};
const colls = await db.listCollections().toArray();
for (const info of colls) await db.collection(info.name).drop();
for (const [cname, docs] of Object.entries(state)) {{
  if (Array.isArray(docs) && docs.length > 0) {{
    await db.collection(cname).insertMany(docs);
  }}
}}
"#
        ),
    )
    .await;
}

async fn dump_state(port: u16) -> Value {
    let stdout = admin_eval_js(
        port,
        r#"
const out = {};
const colls = await db.listCollections().toArray();
for (const info of colls) {
  out[info.name] = await db.collection(info.name).find({}).sort({ _id: 1 }).toArray();
}
process.stdout.write(JSON.stringify(out));
"#,
    )
    .await;
    serde_json::from_str(&stdout).expect("parse dumped state")
}

async fn spawn_fault_proxy(target_port: u16) -> (u16, tokio::task::JoinHandle<()>) {
    // Let handshake + auth pass, then close socket right after the client sends its command OP_MSG.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fault proxy");
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", target_port)).await else { return };
                loop {
                    let mut hdr = [0u8; 4];
                    if client.read_exact(&mut hdr).await.is_err() { break; }
                    let len = i32::from_le_bytes(hdr) as usize;
                    let mut frame = vec![0u8; len];
                    frame[..4].copy_from_slice(&hdr);
                    if client.read_exact(&mut frame[4..]).await.is_err() { break; }
                    let cmd_doc = decode_document(&frame[21..]).unwrap_or_default();
                    let is_op = doc_get(&cmd_doc, "find").is_some()
                        || doc_get(&cmd_doc, "insert").is_some()
                        || doc_get(&cmd_doc, "update").is_some()
                        || doc_get(&cmd_doc, "delete").is_some();
                    if is_op {
                        // Drop immediately without forwarding or replying.
                        drop(client);
                        return;
                    }
                    if upstream.write_all(&frame).await.is_err() { break; }
                    let mut uhdr = [0u8; 4];
                    if upstream.read_exact(&mut uhdr).await.is_err() { break; }
                    let ulen = i32::from_le_bytes(uhdr) as usize;
                    let mut uframe = vec![0u8; ulen];
                    uframe[..4].copy_from_slice(&uhdr);
                    if upstream.read_exact(&mut uframe[4..]).await.is_err() { break; }
                    if client.write_all(&uframe).await.is_err() { break; }
                }
            });
        }
    });
    (port, handle)
}

async fn spawn_oversized_proxy(target_port: u16) -> (u16, tokio::task::JoinHandle<()>) {
    // Let handshake + auth pass, then reply to `find` with 4-byte messageLength = 50_000_000 and no body.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind oversized proxy");
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", target_port)).await else { return };
                loop {
                    let mut hdr = [0u8; 4];
                    if client.read_exact(&mut hdr).await.is_err() { break; }
                    let len = i32::from_le_bytes(hdr) as usize;
                    let mut frame = vec![0u8; len];
                    frame[..4].copy_from_slice(&hdr);
                    if client.read_exact(&mut frame[4..]).await.is_err() { break; }
                    let cmd_doc = decode_document(&frame[21..]).unwrap_or_default();
                    if doc_get(&cmd_doc, "find").is_some() {
                        // Must exceed MAX_QUERY_REPLY = 48 * 1024 * 1024 (50_331_648).
                        let _ = client.write_all(&((52 * 1024 * 1024i32).to_le_bytes())).await;
                        let _ = client.flush().await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        return;
                    }
                    if upstream.write_all(&frame).await.is_err() { break; }
                    let mut uhdr = [0u8; 4];
                    if upstream.read_exact(&mut uhdr).await.is_err() { break; }
                    let ulen = i32::from_le_bytes(uhdr) as usize;
                    let mut uframe = vec![0u8; ulen];
                    uframe[..4].copy_from_slice(&uhdr);
                    if upstream.read_exact(&mut uframe[4..]).await.is_err() { break; }
                    if client.write_all(&uframe).await.is_err() { break; }
                }
            });
        }
    });
    (port, handle)
}

async fn spawn_hang_proxy(target_port: u16, seen_eof: Arc<AtomicBool>) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hang proxy");
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let eof_flag = seen_eof.clone();
            tokio::spawn(async move {
                let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", target_port)).await else { return };
                loop {
                    let mut hdr = [0u8; 4];
                    if client.read_exact(&mut hdr).await.is_err() {
                        eof_flag.store(true, Ordering::SeqCst);
                        break;
                    }
                    let len = i32::from_le_bytes(hdr) as usize;
                    let mut frame = vec![0u8; len];
                    frame[..4].copy_from_slice(&hdr);
                    if client.read_exact(&mut frame[4..]).await.is_err() {
                        eof_flag.store(true, Ordering::SeqCst);
                        break;
                    }
                    let cmd_doc = decode_document(&frame[21..]).unwrap_or_default();
                    if doc_get(&cmd_doc, "find").is_some() {
                        let mut sink = [0u8; 64];
                        let n = client.read(&mut sink).await.unwrap_or(0);
                        if n == 0 {
                            eof_flag.store(true, Ordering::SeqCst);
                        }
                        return;
                    }
                    if upstream.write_all(&frame).await.is_err() { break; }
                    let mut uhdr = [0u8; 4];
                    if upstream.read_exact(&mut uhdr).await.is_err() { break; }
                    let ulen = i32::from_le_bytes(uhdr) as usize;
                    let mut uframe = vec![0u8; ulen];
                    uframe[..4].copy_from_slice(&uhdr);
                    if upstream.read_exact(&mut uframe[4..]).await.is_err() { break; }
                    if client.write_all(&uframe).await.is_err() { break; }
                }
            });
        }
    });
    (port, handle)
}

#[test]
fn r4_g17_mongodb_all_19_recorded_cases() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let port = mongo_port();
        let closed_port = free_closed_port();
        let (fault_port, _fault_h) = spawn_fault_proxy(port).await;
        let (oversized_port, _over_h) = spawn_oversized_proxy(port).await;
        let hang_eof = Arc::new(AtomicBool::new(false));
        let (hang_port, _hang_h) = spawn_hang_proxy(port, hang_eof.clone()).await;

        let rec_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("recordings/g17");
        let files = [
            "mongodb.find-documents.json",
            "mongodb.insert-document.json",
            "mongodb.update-documents.json",
            "mongodb.delete-documents.json",
        ];

        let mut total_cases = 0usize;
        for file in files {
            let text = std::fs::read_to_string(rec_dir.join(file)).expect("read recording");
            let rec: Value = serde_json::from_str(&text).expect("parse recording");
            let component = rec["component"].as_str().unwrap();
            let version = rec["version"].as_u64().unwrap();
            let expected_safety = rec["repeatSafety"].as_str().unwrap();
            let cases = rec["cases"].as_array().unwrap();

            for case in cases {
                total_cases += 1;
                let cname = case["name"].as_str().unwrap();
                let state_before = &case["stateBefore"];
                seed_and_dump_note(port, state_before).await;

                let inputs_raw: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
                let defaulted = apply_default_inputs(component, &inputs_raw);
                let validated = validate_step_inputs_with_exempt(component, Some(version), &defaulted, None)
                    .unwrap_or_else(|e| panic!("{component}::{cname} input validation failed: {e:?}"));

                let rs = repeat_safety(component, &validated);
                match expected_safety {
                    "read-only" => assert_eq!(rs, RepeatSafety::ReadOnly, "{component}::{cname}"),
                    "unsafe" => assert_eq!(rs, RepeatSafety::Unsafe, "{component}::{cname}"),
                    "idempotent" => assert_eq!(rs, RepeatSafety::Idempotent, "{component}::{cname}"),
                    "dynamic" => {
                        let expected = if validated.get("deleteMany").and_then(Value::as_bool) == Some(true) {
                            RepeatSafety::Idempotent
                        } else {
                            RepeatSafety::Unsafe
                        };
                        assert_eq!(rs, expected, "{component}::{cname}");
                    }
                    other => panic!("unexpected safety {other}"),
                }

                let raw_cs = case["connection"]["creds"]["connectionString"].as_str().unwrap();
                let cs = raw_cs
                    .replace("$CLOSED_PORT", &closed_port.to_string())
                    .replace("$FAULT_PROXY_PORT", &fault_port.to_string())
                    .replace("$OVERSIZED_PROXY_PORT", &oversized_port.to_string())
                    .replace("$HANG_PROXY_PORT", &hang_port.to_string());

                let mut rewrites = HashMap::new();
                rewrites.insert("mongodb://g17-server.test:27018".to_string(), format!("127.0.0.1:{port}"));
                rewrites.insert(format!("mongodb://g17-server.test:{closed_port}"), format!("127.0.0.1:{closed_port}"));
                rewrites.insert(format!("mongodb://g17-server.test:{fault_port}"), format!("127.0.0.1:{fault_port}"));
                rewrites.insert(format!("mongodb://g17-server.test:{oversized_port}"), format!("127.0.0.1:{oversized_port}"));
                rewrites.insert(format!("mongodb://g17-server.test:{hang_port}"), format!("127.0.0.1:{hang_port}"));

                let http_opts = HttpGuardOptions {
                    allow_private_ips: false,
                    test_block_unrewritten_origins: true,
                    test_origin_rewrites: rewrites,
                    ..HttpGuardOptions::default()
                };
                let creds = ResolvedConnectorCreds {
                    vendor: Some("mongodb".into()),
                    auth_type: "MONGODB_CONNECTION_STRING".to_string(),
                    creds: json!({ "connectionString": cs }),
                };

                let (cancel_tx, cancel_rx) = watch::channel(false);
                let is_cancel = cname == "cancelled";
                if is_cancel {
                    let tx = cancel_tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        let _ = tx.send(true);
                    });
                }

                let witness = EffectWitness::default();
                let clock = || FIXED_CLOCK.to_string();
                let ctx = ConnectorContext {
                    component_id: component,
                    version,
                    inputs: &validated,
                    raw_inputs: &inputs_raw,
                    connection: Some(&creds),
                    http_opts: &http_opts,
                    witness: &witness,
                    cancel_rx: if is_cancel { Some(cancel_rx) } else { None },
                    clock: &clock,
                    flow_run_id: "g17-mongo",
                    vertex_id: "v1",
                    loop_iteration_path: None,
                    idempotency_scope: None,
                    instant_rate_limit_sleep: true,
                };
                let res = execute(&ctx).await;

                let outcome = &case["outcome"];
                if outcome["status"] == "ok" {
                    let got = res.unwrap_or_else(|e| panic!("{component}::{cname} expected ok, got {e:?}"));
                    let exp: Value = serde_json::from_str(outcome["output"].as_str().unwrap()).unwrap();
                    assert_eq!(got, exp, "{component}::{cname} output mismatch");
                } else {
                    let err = res.expect_err(&format!("{component}::{cname} expected error"));
                    let exp_err = &outcome["error"];
                    let exp_code = exp_err["code"].as_str().unwrap_or("");
                    let exp_msg = exp_err["message"]
                        .as_str()
                        .unwrap()
                        .replace("$CLOSED_PORT", &closed_port.to_string())
                        .replace("$FAULT_PROXY_PORT", &fault_port.to_string())
                        .replace("$OVERSIZED_PROXY_PORT", &oversized_port.to_string())
                        .replace("$HANG_PROXY_PORT", &hang_port.to_string());
                    let exp_retry = exp_err["retryable"].as_bool().unwrap();

                    assert_eq!(err.code, exp_code, "{component}::{cname} code mismatch (got err={err:?})");
                    if cname == "connection_lost_midway" && component != "mongodb.find-documents" {
                        // Job 16 explicit safety guarantee: post-send lost write is NOT retryable and warns it may have happened.
                        assert!(!err.retryable, "{component}::{cname} must not retry after write sent");
                        assert!(err.repeat_unsafe, "{component}::{cname} must mark repeat_unsafe");
                        assert!(
                            err.message.contains("may have happened"),
                            "{component}::{cname} message must warn write may have happened: {}",
                            err.message
                        );
                    } else {
                        assert_eq!(err.message, exp_msg, "{component}::{cname} message mismatch");
                        assert_eq!(err.retryable, exp_retry, "{component}::{cname} retryable mismatch");
                    }
                }

                let after = dump_state(port).await;
                assert_eq!(after, case["stateAfter"], "{component}::{cname} stateAfter mismatch");
            }
        }
        assert_eq!(total_cases, 19, "expected all 19 recorded cases");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(hang_eof.load(Ordering::SeqCst), "cancel must close the hanging socket promptly");
    });
}

#[test]
fn r4_g17_mongodb_value_formats_node_vs_rust() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let port = mongo_port();
        // Reset collection
        admin_eval_js(
            port,
            "try { await db.collection('types').drop(); } catch {} try { await db.collection('types_r').drop(); } catch {}",
        )
        .await;

        let sample_docs = json!([
            {
                "_id": { "$oid": "507f1f77bcf86cd799439011" },
                "dateEpoch": { "$date": "1970-01-01T00:00:00.000Z" },
                "dateSubMs": { "$date": "2026-05-06T12:34:56.789Z" },
                "dateOnly": { "$date": "2025-12-31" },
                "dateNeg": { "$date": { "$numberLong": "-86400000" } },
                "dateFar": { "$date": { "$numberLong": "253402300800000" } },
                "i32": { "$numberInt": "42" },
                "i64SafePos": { "$numberLong": "9007199254740991" },
                "i64SafeNeg": { "$numberLong": "-9007199254740991" },
                "i64BigPos": { "$numberLong": "9007199254740993" },
                "i64BigNeg": { "$numberLong": "-9007199254740993" },
                "i64Max": { "$numberLong": "9223372036854775807" },
                "i64Min": { "$numberLong": "-9223372036854775808" },
                "decTrail": { "$numberDecimal": "123.4500" },
                "decNegZero": { "$numberDecimal": "-0.00" },
                "decSmall": { "$numberDecimal": "0.0000001" },
                "decSci": { "$numberDecimal": "1E+20" },
                "decMax34": { "$numberDecimal": "9999999999999999999999999999999999" },
                "decInf": { "$numberDecimal": "Infinity" },
                "decNegInf": { "$numberDecimal": "-Infinity" },
                "decNaN": { "$numberDecimal": "NaN" },
                "uuid": { "$uuid": "550e8400-e29b-41d4-a716-446655440000" },
                "bin00": { "$binary": { "base64": "AQIDBA==", "subType": "00" } },
                "bin02": { "$binary": { "base64": "aGVsbG8=", "subType": "02" } },
                "bin05": { "$binary": { "base64": "qgEC", "subType": "05" } },
                "ts": { "$timestamp": { "t": 1700000000, "i": 7 } },
                "rx": { "$regularExpression": { "pattern": "^abc", "options": "im" } },
                "dbl": { "$numberDouble": "3.14" },
                "dblNaN": { "$numberDouble": "NaN" },
                "dblInf": { "$numberDouble": "Infinity" },
                "dblNegInf": { "$numberDouble": "-Infinity" },
                "boolT": true,
                "boolF": false,
                "nil": null,
                "emptyObj": {},
                "emptyArr": []
            }
        ]);

        // Run Node against real mongo:7
        let sample_str = serde_json::to_string(&sample_docs).unwrap();
        let node_out = admin_eval_js(
            port,
            &format!(
                r#"
const {{ BSON }} = require(process.env.KF_NODE_RUNNER_DIST + '/../node_modules/mongodb');
const docs = {sample_str}.map(d => BSON.EJSON.deserialize(d, {{ relaxed: false }}));
await db.collection('types').insertMany(docs);
const raw = await db.collection('types').find({{}}, {{ raw: true }}).toArray();
const parsed = raw.map(r => BSON.deserialize(Buffer.from(r)));
const byRx = await db.collection('types').find({{ dateOnly: {{ $exists: true }}, "rx": {{ $type: "regex" }} }}, {{ raw: true }}).toArray();
const idStr = docs[0]._id.toString();
process.stdout.write(JSON.stringify({{ idStr, parsed, byRxCount: byRx.length }}));
"#
            ),
        )
        .await;
        let node_val: Value = serde_json::from_str(&node_out).unwrap();

        // Run Rust against the same real mongo:7
        let http_opts = HttpGuardOptions {
            allow_private_ips: true,
            ..HttpGuardOptions::default()
        };
        let creds = ResolvedConnectorCreds {
            vendor: Some("mongodb".into()),
            auth_type: "MONGODB_CONNECTION_STRING".to_string(),
            creds: json!({
                "connectionString": format!("mongodb://{MONGO_USER}:{MONGO_PASS}@127.0.0.1:{port}/testdb?authSource=admin&directConnection=true")
            }),
        };
        let witness = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();

        let ins_in = json!({ "collection": "types_r", "document": sample_docs[0] });
        let ins_ctx = ConnectorContext {
            component_id: "mongodb.insert-document",
            version: 3,
            inputs: &ins_in,
            raw_inputs: &ins_in,
            connection: Some(&creds),
            http_opts: &http_opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "g17-mongo-types",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        };
        let ins_res = execute(&ins_ctx).await.expect("rust insert types_r");
        assert_eq!(ins_res["insertedId"], node_val["idStr"]);
        assert_eq!(ins_res["acknowledged"], json!(true));

        let find_in = json!({ "collection": "types_r", "filter": { "_id": { "$oid": "507f1f77bcf86cd799439011" } }, "limit": 10, "skip": 0 });
        let find_ctx = ConnectorContext {
            component_id: "mongodb.find-documents",
            version: 3,
            inputs: &find_in,
            raw_inputs: &find_in,
            connection: Some(&creds),
            http_opts: &http_opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "g17-mongo-types",
            vertex_id: "v2",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        };
        let find_res = execute(&find_ctx).await.expect("rust find types_r");
        let rust_doc = &find_res["documents"][0];
        let node_doc = &node_val["parsed"][0];

        // Compare EVERY single field between real Node and real Rust!
        for (k, nv) in node_doc.as_object().unwrap() {
            let rv = rust_doc.get(k).unwrap_or_else(|| panic!("missing field {k} in rust output"));
            assert_eq!(rv, nv, "field mismatch for `{k}`: rust={rv} node={nv}");
        }
        assert_eq!(
            rust_doc.as_object().unwrap().len(),
            node_doc.as_object().unwrap().len(),
            "field count mismatch"
        );

        // Verify auto-generated ObjectId when _id is omitted
        let auto_in = json!({ "collection": "types_r", "document": { "tag": "auto-id" } });
        let auto_ctx = ConnectorContext {
            component_id: "mongodb.insert-document",
            version: 3,
            inputs: &auto_in,
            raw_inputs: &auto_in,
            connection: Some(&creds),
            http_opts: &http_opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "g17-mongo-types",
            vertex_id: "v3",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        };
        let auto_res = execute(&auto_ctx).await.expect("rust auto-id insert");
        let auto_id = auto_res["insertedId"].as_str().unwrap();
        assert_eq!(auto_id.len(), 24);
        assert!(auto_id.bytes().all(|b| b.is_ascii_hexdigit()));

        // Verify $regex query operator with $options is NOT mangled by Extended JSON!
        let rx_in = json!({ "collection": "types_r", "filter": { "tag": { "$regex": "^AUTO-", "$options": "i" } }, "limit": 5, "skip": 0 });
        let rx_ctx = ConnectorContext {
            component_id: "mongodb.find-documents",
            version: 3,
            inputs: &rx_in,
            raw_inputs: &rx_in,
            connection: Some(&creds),
            http_opts: &http_opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "g17-mongo-types",
            vertex_id: "v4",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        };
        let rx_res = execute(&rx_ctx).await.expect("rust $regex filter");
        assert_eq!(rx_res["count"], json!(1));
        assert_eq!(rx_res["documents"][0]["_id"], json!(auto_id));

        // Verify malformed Extended JSON values are refused cleanly.
        for bad in [
            json!({ "$date": "" }),
            json!({ "$date": "2025-02-31" }),
            json!({ "$date": "31.12.2025" }),
            json!({ "$oid": "short" }),
            json!({ "$numberInt": "999999999999" }),
            json!({ "$uuid": "not-a-uuid" }),
            json!({ "$regularExpression": { "pattern": "a", "options": "INVALID" } }),
        ] {
            let err = from_extended_json(&bad).expect_err(&format!("expected error for {bad}"));
            assert_eq!(err.code, "CONNECTOR_API_ERROR");
            assert!(err.message.starts_with("MongoDB cannot read this value: "));
        }
    });
}

async fn spawn_scripted_mongo_mock(
    mode: &'static str,
    hits: Arc<AtomicUsize>,
    extra_flag: Arc<AtomicBool>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind scripted mock");
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let hits = hits.clone();
            let flag = extra_flag.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((req_id, _op, doc)) = read_op_msg(&mut s).await else { return };
                    if doc_get(&doc, "hello").is_some() {
                        if mode == "drop_before_write" {
                            hits.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        let reply = if mode == "rs_private" {
                            vec![
                                ("ok".to_string(), BsonValue::Double(1.0)),
                                ("isWritablePrimary".to_string(), BsonValue::Bool(false)),
                                ("setName".to_string(), BsonValue::String("rs0".to_string())),
                                ("primary".to_string(), BsonValue::String("127.0.0.1:27099".to_string())),
                                ("hosts".to_string(), BsonValue::Array(vec![BsonValue::String("127.0.0.1:27099".to_string())])),
                            ]
                        } else if mode == "rs_sock" {
                            vec![
                                ("ok".to_string(), BsonValue::Double(1.0)),
                                ("isWritablePrimary".to_string(), BsonValue::Bool(false)),
                                ("setName".to_string(), BsonValue::String("rs0".to_string())),
                                ("hosts".to_string(), BsonValue::Array(vec![BsonValue::String("/tmp/mongodb.sock".to_string())])),
                            ]
                        } else {
                            vec![
                                ("ok".to_string(), BsonValue::Double(1.0)),
                                ("isWritablePrimary".to_string(), BsonValue::Bool(true)),
                                ("maxWireVersion".to_string(), BsonValue::Int32(21)),
                                ("minWireVersion".to_string(), BsonValue::Int32(0)),
                            ]
                        };
                        let _ = s.write_all(&encode_op_msg(100, req_id, &reply)).await;
                    } else if doc_get(&doc, "saslStart").is_some() {
                        if mode == "bad_scram_iters" {
                            let payload = b"r=abc,s=AAAA,i=2000000".to_vec();
                            let reply = vec![
                                ("ok".to_string(), BsonValue::Double(1.0)),
                                ("conversationId".to_string(), BsonValue::Int32(1)),
                                ("payload".to_string(), BsonValue::Binary(0, payload)),
                                ("done".to_string(), BsonValue::Bool(false)),
                            ];
                            let _ = s.write_all(&encode_op_msg(101, req_id, &reply)).await;
                        }
                    } else if doc_get(&doc, "insert").is_some()
                        || doc_get(&doc, "update").is_some()
                        || doc_get(&doc, "delete").is_some()
                    {
                        hits.fetch_add(1, Ordering::SeqCst);
                        match mode {
                            "drop_after_write" => return,
                            "dup_key_11000" => {
                                let reply = vec![
                                    ("ok".to_string(), BsonValue::Double(0.0)),
                                    ("code".to_string(), BsonValue::Int32(11000)),
                                    ("errmsg".to_string(), BsonValue::String("E11000 duplicate key error".to_string())),
                                ];
                                let _ = s.write_all(&encode_op_msg(102, req_id, &reply)).await;
                            }
                            _ => return,
                        }
                    } else if doc_get(&doc, "find").is_some() {
                        hits.fetch_add(1, Ordering::SeqCst);
                        match mode {
                            "tiny_header" => {
                                let _ = s.write_all(&(4i32).to_le_bytes()).await;
                                return;
                            }
                            "op_compressed" => {
                                let mut frame = vec![0u8; 32];
                                frame[0..4].copy_from_slice(&(32i32).to_le_bytes());
                                frame[4..8].copy_from_slice(&(200i32).to_le_bytes());
                                frame[8..12].copy_from_slice(&req_id.to_le_bytes());
                                frame[12..16].copy_from_slice(&OP_COMPRESSED.to_le_bytes());
                                let _ = s.write_all(&frame).await;
                                return;
                            }
                            "empty_batches" => {
                                let reply = vec![
                                    ("ok".to_string(), BsonValue::Double(1.0)),
                                    ("cursor".to_string(), BsonValue::Document(vec![
                                        ("id".to_string(), BsonValue::Int64(99)),
                                        ("ns".to_string(), BsonValue::String("testdb.items".to_string())),
                                        ("firstBatch".to_string(), BsonValue::Array(vec![])),
                                    ])),
                                ];
                                let _ = s.write_all(&encode_op_msg(201, req_id, &reply)).await;
                            }
                            "big_batch" => {
                                let big = "x".repeat(2048);
                                let reply = vec![
                                    ("ok".to_string(), BsonValue::Double(1.0)),
                                    ("cursor".to_string(), BsonValue::Document(vec![
                                        ("id".to_string(), BsonValue::Int64(0)),
                                        ("ns".to_string(), BsonValue::String("testdb.items".to_string())),
                                        ("firstBatch".to_string(), BsonValue::Array(vec![BsonValue::Document(vec![
                                            ("pad".to_string(), BsonValue::String(big)),
                                        ])])),
                                    ])),
                                ];
                                let _ = s.write_all(&encode_op_msg(204, req_id, &reply)).await;
                            }
                            "hang" => {
                                let mut sink = [0u8; 64];
                                if s.read(&mut sink).await.unwrap_or(0) == 0 {
                                    flag.store(true, Ordering::SeqCst);
                                }
                                return;
                            }
                            _ => return,
                        }
                    } else if doc_get(&doc, "getMore").is_some() {
                        let reply = vec![
                            ("ok".to_string(), BsonValue::Double(1.0)),
                            ("cursor".to_string(), BsonValue::Document(vec![
                                ("id".to_string(), BsonValue::Int64(99)),
                                ("ns".to_string(), BsonValue::String("testdb.items".to_string())),
                                ("nextBatch".to_string(), BsonValue::Array(vec![])),
                            ])),
                        ];
                        let _ = s.write_all(&encode_op_msg(202, req_id, &reply)).await;
                    } else if doc_get(&doc, "killCursors").is_some() {
                        flag.store(true, Ordering::SeqCst);
                        let reply = vec![("ok".to_string(), BsonValue::Double(1.0))];
                        let _ = s.write_all(&encode_op_msg(203, req_id, &reply)).await;
                    }
                }
            });
        }
    });
    (port, handle)
}

async fn run_engine_retry_test(component: &str, version: u64, inputs: Value, port: u16) -> String {
    let conn_id = "11111111-1111-4111-8111-111111111111";
    let mut full_inputs = inputs.as_object().cloned().unwrap_or_default();
    full_inputs.insert("connectorInstanceId".to_string(), json!(conn_id));
    full_inputs.insert(
        "errorPolicy".to_string(),
        json!({ "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0, "onError": "stop" }),
    );
    let mut rw = HashMap::new();
    rw.insert(
        format!("mongodb://g17-mongo-retry.test:{port}"),
        format!("127.0.0.1:{port}"),
    );
    let snapshot: RunSnapshot = serde_json::from_value(json!({
        "runId": "mongo-retry-test",
        "creds": {
            conn_id: {
                "authType": "MONGODB_CONNECTION_STRING",
                "connectionString": format!("mongodb://g17-mongo-retry.test:{port}/testdb?directConnection=true")
            }
        },
        "nodes": [{
            "id": "v1",
            "componentId": component,
            "componentVersion": version,
            "data": Value::Object(full_inputs)
        }],
        "edges": []
    }))
    .unwrap();
    let opts = EngineOptions {
        clock: Arc::new(|| FIXED_CLOCK.to_string()),
        test_origin_rewrites: rw,
        collect_events: true,
        ..Default::default()
    };
    let res = execute_run(&snapshot, &HashMap::new(), &opts).await;
    format!("{:?} {:?}", res.status, res.events)
}

#[test]
fn r4_g17_mongodb_write_safety_before_and_after_send() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let dummy = Arc::new(AtomicBool::new(false));

        // 1. Drop BEFORE write sent -> engine retries 3 times!
        let hits_before = Arc::new(AtomicUsize::new(0));
        let (p_before, _h1) = spawn_scripted_mongo_mock("drop_before_write", hits_before.clone(), dummy.clone()).await;
        let _r1 = run_engine_retry_test(
            "mongodb.insert-document",
            3,
            json!({ "collection": "items", "document": { "a": 1 } }),
            p_before,
        )
        .await;
        assert_eq!(hits_before.load(Ordering::SeqCst), 3, "drop before write sent must retry 3x");

        // 2. Drop AFTER insert sent -> 1 try only!
        let hits_ins = Arc::new(AtomicUsize::new(0));
        let (p_ins, _h2) = spawn_scripted_mongo_mock("drop_after_write", hits_ins.clone(), dummy.clone()).await;
        let r2 = run_engine_retry_test(
            "mongodb.insert-document",
            3,
            json!({ "collection": "items", "document": { "a": 1 } }),
            p_ins,
        )
        .await;
        assert_eq!(hits_ins.load(Ordering::SeqCst), 1, "drop after insert sent must try only 1x");
        assert!(r2.contains("may have happened"), "error must warn write may have happened: {r2}");

        // 2b. Drop AFTER update sent -> 1 try only!
        let hits_upd = Arc::new(AtomicUsize::new(0));
        let (p_upd, _h2b) = spawn_scripted_mongo_mock("drop_after_write", hits_upd.clone(), dummy.clone()).await;
        let r2b = run_engine_retry_test(
            "mongodb.update-documents",
            4,
            json!({ "collection": "items", "filter": { "a": 1 }, "update": { "$set": { "b": 2 } }, "updateMany": false }),
            p_upd,
        )
        .await;
        assert_eq!(hits_upd.load(Ordering::SeqCst), 1, "drop after update sent must try only 1x");
        assert!(r2b.contains("may have happened"), "error must warn write may have happened: {r2b}");

        // 3. Drop AFTER deleteOne sent -> 1 try only!
        let hits_d1 = Arc::new(AtomicUsize::new(0));
        let (p_d1, _h3) = spawn_scripted_mongo_mock("drop_after_write", hits_d1.clone(), dummy.clone()).await;
        let _r3 = run_engine_retry_test(
            "mongodb.delete-documents",
            4,
            json!({ "collection": "items", "filter": { "a": 1 }, "deleteMany": false }),
            p_d1,
        )
        .await;
        assert_eq!(hits_d1.load(Ordering::SeqCst), 1, "drop after deleteOne sent must try only 1x");

        // 4. Drop AFTER deleteMany sent (Idempotent) -> retries 3 times!
        let hits_dm = Arc::new(AtomicUsize::new(0));
        let (p_dm, _h4) = spawn_scripted_mongo_mock("drop_after_write", hits_dm.clone(), dummy.clone()).await;
        let _r4 = run_engine_retry_test(
            "mongodb.delete-documents",
            4,
            json!({ "collection": "items", "filter": { "a": 1 }, "deleteMany": true }),
            p_dm,
        )
        .await;
        assert_eq!(hits_dm.load(Ordering::SeqCst), 3, "drop after deleteMany (idempotent) must retry 3x");

        // 5. Code 11000 duplicate key on insert -> proven NOT applied (repeat_unsafe: false)
        let hits_dup = Arc::new(AtomicUsize::new(0));
        let (p_dup, _h5) = spawn_scripted_mongo_mock("dup_key_11000", hits_dup.clone(), dummy.clone()).await;
        let creds = ResolvedConnectorCreds {
            vendor: Some("mongodb".into()),
            auth_type: "MONGODB_CONNECTION_STRING".to_string(),
            creds: json!({ "connectionString": format!("mongodb://127.0.0.1:{p_dup}/testdb?directConnection=true") }),
        };
        let http_opts = HttpGuardOptions { allow_private_ips: true, ..HttpGuardOptions::default() };
        let witness = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();
        let inp = json!({ "collection": "items", "document": { "_id": "dup" } });
        let ctx = ConnectorContext {
            component_id: "mongodb.insert-document",
            version: 3,
            inputs: &inp,
            raw_inputs: &inp,
            connection: Some(&creds),
            http_opts: &http_opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "g17-mongo-dup",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        };
        let err = execute(&ctx).await.expect_err("dup key must fail");
        assert!(!err.repeat_unsafe, "11000 on insert must be proven not applied");
        assert!(!err.retryable);
    });
}

fn make_ca_and_leaf_tls(san: rcgen::SanType) -> (String, Arc<rustls::ServerConfig>) {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine as _;
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(vec!["KF Mongo Test CA".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "KF Mongo Test CA");
    ca_params.distinguished_name = dn;
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");
    let ca_b64 = B64_STD.encode(ca_cert.der());
    let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca_b64}\n-----END CERTIFICATE-----\n");
    let issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate().expect("srv key");
    let mut srv_params = CertificateParams::new(Vec::new()).unwrap();
    srv_params.subject_alt_names = vec![san];
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).expect("sign srv cert");

    let cert_chain = vec![CertificateDer::from(srv_cert.der().to_vec())];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .expect("server tls cfg"),
    );
    (ca_pem, server_cfg)
}

async fn spawn_tls_mongo_mock(server_cfg: Arc<rustls::ServerConfig>) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else { return };
                loop {
                    let Ok((req_id, _, doc)) = read_op_msg(&mut tls).await else { return };
                    if doc_get(&doc, "hello").is_some() {
                        let reply = vec![
                            ("ok".to_string(), BsonValue::Double(1.0)),
                            ("isWritablePrimary".to_string(), BsonValue::Bool(true)),
                        ];
                        let _ = tls.write_all(&encode_op_msg(1, req_id, &reply)).await;
                    } else if doc_get(&doc, "find").is_some() {
                        let reply = vec![
                            ("ok".to_string(), BsonValue::Double(1.0)),
                            ("cursor".to_string(), BsonValue::Document(vec![
                                ("id".to_string(), BsonValue::Int64(0)),
                                ("ns".to_string(), BsonValue::String("testdb.items".to_string())),
                                ("firstBatch".to_string(), BsonValue::Array(vec![BsonValue::Document(vec![
                                    ("_id".to_string(), BsonValue::String("tls-ok".to_string())),
                                ])])),
                            ])),
                        ];
                        let _ = tls.write_all(&encode_op_msg(2, req_id, &reply)).await;
                    }
                }
            });
        }
    });
    (port, handle)
}

fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

async fn spawn_mock_dns(srv_target: &'static str, srv_port: u16, txt: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if n < 12 { continue; }
            let txid = &buf[0..2];
            // Find end of QNAME
            let mut p = 12;
            while p < n && buf[p] != 0 { p += 1 + buf[p] as usize; }
            if p + 5 > n { continue; }
            let qtype = u16::from_be_bytes([buf[p + 1], buf[p + 2]]);
            let qsec = &buf[12..p + 5];
            let mut resp = Vec::new();
            resp.extend_from_slice(txid);
            resp.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response, noerror
            resp.extend_from_slice(&1u16.to_be_bytes()); // qdcount
            resp.extend_from_slice(&1u16.to_be_bytes()); // ancount
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(qsec);
            resp.extend_from_slice(&0xc00cu16.to_be_bytes()); // name ptr to offset 12
            if qtype == 33 {
                // SRV
                let tgt = encode_dns_name(srv_target);
                let rdlen = (6 + tgt.len()) as u16;
                resp.extend_from_slice(&33u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&60u32.to_be_bytes());
                resp.extend_from_slice(&rdlen.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes()); // priority
                resp.extend_from_slice(&0u16.to_be_bytes()); // weight
                resp.extend_from_slice(&srv_port.to_be_bytes());
                resp.extend_from_slice(&tgt);
            } else {
                // TXT
                let tb = txt.as_bytes();
                let rdlen = (1 + tb.len()) as u16;
                resp.extend_from_slice(&16u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&60u32.to_be_bytes());
                resp.extend_from_slice(&rdlen.to_be_bytes());
                resp.push(tb.len() as u8);
                resp.extend_from_slice(tb);
            }
            let _ = sock.send_to(&resp, peer).await;
        }
    });
    (addr, handle)
}

#[test]
fn r4_g17_mongodb_faulty_tls_srv_replicaset_and_cancel() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let hits = Arc::new(AtomicUsize::new(0));
        let flag = Arc::new(AtomicBool::new(false));
        let http_allow = HttpGuardOptions { allow_private_ips: true, ..HttpGuardOptions::default() };
        let http_block = HttpGuardOptions { allow_private_ips: false, ..HttpGuardOptions::default() };
        let find_inp = json!({ "collection": "items", "filter": {}, "limit": 10, "skip": 0 });

        let run_find_cs = |cs: String, ca_cert: Option<String>, opts: &HttpGuardOptions| {
            let creds = ResolvedConnectorCreds {
                vendor: Some("mongodb".into()),
                auth_type: "MONGODB_CONNECTION_STRING".to_string(),
                creds: match ca_cert {
                    Some(ca) => json!({ "connectionString": cs, "caCert": ca }),
                    None => json!({ "connectionString": cs }),
                },
            };
            let opts = opts.clone();
            let inp = find_inp.clone();
            async move {
                let w = EffectWitness::default();
                let clock = || FIXED_CLOCK.to_string();
                let ctx = ConnectorContext {
                    component_id: "mongodb.find-documents",
                    version: 3,
                    inputs: &inp,
                    raw_inputs: &inp,
                    connection: Some(&creds),
                    http_opts: &opts,
                    witness: &w,
                    cancel_rx: None,
                    clock: &clock,
                    flow_run_id: "g17-mongo-faulty",
                    vertex_id: "v1",
                    loop_iteration_path: None,
                    idempotency_scope: None,
                    instant_rate_limit_sleep: true,
                };
                execute(&ctx).await
            }
        };

        // 1. tiny_header (< 16 bytes)
        let (p_tiny, _) = spawn_scripted_mongo_mock("tiny_header", hits.clone(), flag.clone()).await;
        let e = run_find_cs(format!("mongodb://127.0.0.1:{p_tiny}/testdb?directConnection=true"), None, &http_allow).await.unwrap_err();
        assert_eq!(e.message, "The MongoDB server sent an invalid reply: the message is not valid.");

        // 2. OP_COMPRESSED refused
        let (p_comp, _) = spawn_scripted_mongo_mock("op_compressed", hits.clone(), flag.clone()).await;
        let e = run_find_cs(format!("mongodb://127.0.0.1:{p_comp}/testdb?directConnection=true"), None, &http_allow).await.unwrap_err();
        assert_eq!(e.message, "The MongoDB server sent an invalid reply: it is compressed in a way that was not agreed on.");

        // 3. MAX_SCRAM_ITERATIONS (2_000_000) rejected immediately
        let (p_scram, _) = spawn_scripted_mongo_mock("bad_scram_iters", hits.clone(), flag.clone()).await;
        let t0 = Instant::now();
        let e = run_find_cs(format!("mongodb://u:p@127.0.0.1:{p_scram}/testdb?directConnection=true"), None, &http_allow).await.unwrap_err();
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert_eq!(e.message, "The MongoDB server sent an invalid reply: the login iteration count is not valid.");

        // 4. MAX_EMPTY_BATCHES rejected & killCursors sent
        let killed = Arc::new(AtomicBool::new(false));
        let (p_empty, _) = spawn_scripted_mongo_mock("empty_batches", hits.clone(), killed.clone()).await;
        let e = run_find_cs(format!("mongodb://127.0.0.1:{p_empty}/testdb?directConnection=true"), None, &http_allow).await.unwrap_err();
        assert_eq!(e.message, "The MongoDB server keeps the query open without sending documents.");
        assert!(killed.load(Ordering::SeqCst), "killCursors must be sent when hitting MAX_EMPTY_BATCHES");

        // 4b. MONGODB_MAX_RESULT_BYTES enforced while streaming cursor documents
        let (p_big, _) = spawn_scripted_mongo_mock("big_batch", hits.clone(), flag.clone()).await;
        unsafe { std::env::set_var("MONGODB_MAX_RESULT_BYTES", "1024"); }
        let e_big = run_find_cs(format!("mongodb://127.0.0.1:{p_big}/testdb?directConnection=true"), None, &http_allow).await.unwrap_err();
        unsafe { std::env::remove_var("MONGODB_MAX_RESULT_BYTES"); }
        assert!(e_big.message.starts_with("The documents found are larger than "), "unexpected max_result_bytes error: {}", e_big.message);

        // 5. Replica-set private member & unix socket refused
        let (p_rs_priv, _) = spawn_scripted_mongo_mock("rs_private", hits.clone(), flag.clone()).await;
        let e = run_find_cs(format!("mongodb://127.0.0.1:{p_rs_priv}/testdb"), None, &http_block).await.unwrap_err();
        assert!(e.message.contains("host not allowed"), "seed literal 127.0.0.1 must be blocked when allow_private_ips=false: {}", e.message);

        let mut rewrites_rs = HashMap::new();
        rewrites_rs.insert(format!("mongodb://rs-seed.test:{p_rs_priv}"), format!("127.0.0.1:{p_rs_priv}"));
        let http_rs = HttpGuardOptions { allow_private_ips: false, test_block_unrewritten_origins: false, test_origin_rewrites: rewrites_rs, ..HttpGuardOptions::default() };
        let e = run_find_cs(format!("mongodb://rs-seed.test:{p_rs_priv}/testdb"), None, &http_rs).await.unwrap_err();
        assert!(e.message.contains("lists the member 127.0.0.1:27099, which is not a public address"), "unexpected rs error: {}", e.message);

        let (p_rs_sock, _) = spawn_scripted_mongo_mock("rs_sock", hits.clone(), flag.clone()).await;
        let mut rewrites_sock = HashMap::new();
        rewrites_sock.insert(format!("mongodb://rs-sock.test:{p_rs_sock}"), format!("127.0.0.1:{p_rs_sock}"));
        let http_sock = HttpGuardOptions { allow_private_ips: false, test_block_unrewritten_origins: false, test_origin_rewrites: rewrites_sock, ..HttpGuardOptions::default() };
        let e = run_find_cs(format!("mongodb://rs-sock.test:{p_rs_sock}/testdb"), None, &http_sock).await.unwrap_err();
        assert_eq!(e.message, "The MongoDB server sent an invalid reply: the field hosts is not valid.");

        // 6. URI option allowlist (never echo unknown names/values!)
        let e = run_find_cs("mongodb://example.com/db?tlsCAFile=/etc/passwd".to_string(), None, &http_block).await.unwrap_err();
        assert_eq!(e.message, "The connection string option tlsCAFile is not supported. Remove it from the connection string.");
        let e = run_find_cs("mongodb://example.com/db?proxyHost=other.com".to_string(), None, &http_block).await.unwrap_err();
        assert_eq!(e.message, "The connection string option proxyHost is not supported. Remove it from the connection string.");
        let e = run_find_cs("mongodb://example.com/db?authMechanism=MONGODB-OIDC".to_string(), None, &http_block).await.unwrap_err();
        assert!(e.message.starts_with("The authMechanism in the connection string is not supported."));
        let e = run_find_cs("mongodb://example.com/db?superSecretKey=superSecretVal".to_string(), None, &http_block).await.unwrap_err();
        assert_eq!(e.message, "Option number 1 in the connection string is not supported. Remove it from the connection string.");
        assert!(!e.message.contains("superSecret"));

        // 7. Exclusive caCert TLS + no plaintext fallback
        let (ca_a, srv_cfg_a) = make_ca_and_leaf_tls(rcgen::SanType::DnsName("g17-mongo-tls.test".try_into().unwrap()));
        let (ca_b, _) = make_ca_and_leaf_tls(rcgen::SanType::DnsName("g17-mongo-tls.test".try_into().unwrap()));
        let (tls_port, _) = spawn_tls_mongo_mock(srv_cfg_a).await;
        let mut tls_rewrites = HashMap::new();
        tls_rewrites.insert(format!("mongodb://g17-mongo-tls.test:{tls_port}"), format!("127.0.0.1:{tls_port}"));
        let http_tls = HttpGuardOptions { allow_private_ips: false, test_block_unrewritten_origins: true, test_origin_rewrites: tls_rewrites, ..HttpGuardOptions::default() };

        let ok = run_find_cs(format!("mongodb://g17-mongo-tls.test:{tls_port}/testdb?tls=true&directConnection=true"), Some(ca_a.clone()), &http_tls).await.expect("matching caCert must succeed");
        assert_eq!(ok["count"], json!(1));
        assert_eq!(ok["documents"][0]["_id"], json!("tls-ok"));

        let err_wrong_ca = run_find_cs(format!("mongodb://g17-mongo-tls.test:{tls_port}/testdb?tls=true&directConnection=true"), Some(ca_b), &http_tls).await.unwrap_err();
        assert_eq!(err_wrong_ca.code, "CONNECTOR_NETWORK_ERROR");

        // No plaintext fallback when tls=true hits plaintext mock
        let (plain_port, _) = spawn_scripted_mongo_mock("empty_batches", hits.clone(), flag.clone()).await;
        let err_plain = run_find_cs(format!("mongodb://127.0.0.1:{plain_port}/testdb?tls=true&directConnection=true"), Some(ca_a), &http_allow).await.unwrap_err();
        assert_eq!(err_plain.code, "CONNECTOR_NETWORK_ERROR");

        // 8. mongodb+srv:// parent-domain refusal & valid rewrite via local UDP DNS mock
        let (dns_bad, _) = spawn_mock_dns("other.other.com", 27017, "authSource=admin").await;
        let http_srv1 = HttpGuardOptions { test_dns_server: Some(dns_bad), ..http_block.clone() };
        let e = run_find_cs("mongodb+srv://cluster.example.com/testdb".to_string(), None, &http_srv1).await.unwrap_err();
        assert!(e.message.contains("outside the parent domain"), "expected parent domain error, got: {}", e.message);

        let (ca_srv, srv_cfg_srv) = make_ca_and_leaf_tls(rcgen::SanType::DnsName("node1.example.com".try_into().unwrap()));
        let (srv_tls_port, _) = spawn_tls_mongo_mock(srv_cfg_srv).await;
        let (dns_srv2, _) = spawn_mock_dns("node1.example.com", srv_tls_port, "authSource=admin").await;
        let mut srv_rw2 = HashMap::new();
        srv_rw2.insert(format!("mongodb://node1.example.com:{srv_tls_port}"), format!("127.0.0.1:{srv_tls_port}"));
        let http_srv2 = HttpGuardOptions { test_dns_server: Some(dns_srv2), allow_private_ips: false, test_block_unrewritten_origins: true, test_origin_rewrites: srv_rw2, ..HttpGuardOptions::default() };
        let ok_srv = run_find_cs("mongodb+srv://cluster.example.com/testdb".to_string(), Some(ca_srv), &http_srv2).await.expect("valid +srv with TXT + caCert must succeed");
        assert_eq!(ok_srv["documents"][0]["_id"], json!("tls-ok"));

        // 9. Linear-time credential redaction (100 KB of repeated mongodb://)
        let oversized = "mongodb://".repeat(10_000);
        let t0 = Instant::now();
        let red = redact_mongo_credentials(&oversized);
        assert!(t0.elapsed() < Duration::from_millis(200));
        assert!(red.ends_with("..."));
    });
}

#[test]
fn r4_g17_mongodb_job20_mock_checks() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let http_allow = HttpGuardOptions { allow_private_ips: true, ..HttpGuardOptions::default() };
        let clock = || FIXED_CLOCK.to_string();

        // 20(e) SCRAM server final missing `v=` and missing `e=` MUST be refused.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let scram_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut step = 0;
                    loop {
                        let Ok((req_id, _, doc)) = read_op_msg(&mut s).await else { return };
                        if doc_get(&doc, "hello").is_some() {
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("isWritablePrimary".into(), BsonValue::Bool(true)),
                                ("saslSupportedMechs".into(), BsonValue::Array(vec![BsonValue::String("SCRAM-SHA-256".into())])),
                            ];
                            let _ = s.write_all(&encode_op_msg(1, req_id, &r)).await;
                        } else if doc_get(&doc, "saslStart").is_some() {
                            let p = doc_get(&doc, "payload").and_then(|v| match v {
                                BsonValue::Binary(_, b) => Some(String::from_utf8_lossy(b).into_owned()),
                                _ => None,
                            }).unwrap_or_default();
                            let nonce = p.split(',').find_map(|x| x.strip_prefix("r=")).unwrap_or("x");
                            let payload = format!("r={nonce}srv,s=AAAA,i=4096").into_bytes();
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("conversationId".into(), BsonValue::Int32(1)),
                                ("payload".into(), BsonValue::Binary(0, payload)),
                                ("done".into(), BsonValue::Bool(false)),
                            ];
                            let _ = s.write_all(&encode_op_msg(2, req_id, &r)).await;
                        } else if doc_get(&doc, "saslContinue").is_some() {
                            step += 1;
                            let payload = if step == 1 { b"".to_vec() } else { b"v=wrong".to_vec() };
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("conversationId".into(), BsonValue::Int32(1)),
                                ("payload".into(), BsonValue::Binary(0, payload)),
                                ("done".into(), BsonValue::Bool(true)),
                            ];
                            let _ = s.write_all(&encode_op_msg(3, req_id, &r)).await;
                        }
                    }
                });
            }
        });
        let creds_scram = ResolvedConnectorCreds {
            vendor: Some("mongodb".into()),
            auth_type: "MONGODB_CONNECTION_STRING".into(),
            creds: json!({ "connectionString": format!("mongodb://u:p@127.0.0.1:{scram_port}/testdb?directConnection=true") }),
        };
        let w = EffectWitness::default();
        let inp = json!({ "collection": "items", "filter": {}, "limit": 5, "skip": 0 });
        let e_missing_v = execute(&ConnectorContext {
            component_id: "mongodb.find-documents",
            version: 3,
            inputs: &inp,
            raw_inputs: &inp,
            connection: Some(&creds_scram),
            http_opts: &http_allow,
            witness: &w,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j20-scram",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect_err("missing v= must fail");
        assert_eq!(e_missing_v.code, "CONNECTOR_AUTH_FAILED");
        assert!(e_missing_v.message.contains("did not return a signature"), "got: {}", e_missing_v.message);

        // 20(e) Wrong `v=` MUST also be refused in constant time.
        let l_wrong_v = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_wrong_v = l_wrong_v.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l_wrong_v.accept().await {
                tokio::spawn(async move {
                    loop {
                        let Ok((req_id, _, doc)) = read_op_msg(&mut s).await else { return };
                        if doc_get(&doc, "hello").is_some() {
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("isWritablePrimary".into(), BsonValue::Bool(true)),
                                ("saslSupportedMechs".into(), BsonValue::Array(vec![BsonValue::String("SCRAM-SHA-256".into())])),
                            ];
                            let _ = s.write_all(&encode_op_msg(1, req_id, &r)).await;
                        } else if doc_get(&doc, "saslStart").is_some() {
                            let p = doc_get(&doc, "payload").and_then(|v| match v {
                                BsonValue::Binary(_, b) => Some(String::from_utf8_lossy(b).into_owned()),
                                _ => None,
                            }).unwrap_or_default();
                            let nonce = p.split(',').find_map(|x| x.strip_prefix("r=")).unwrap_or("x");
                            let payload = format!("r={nonce}srv,s=AAAA,i=4096").into_bytes();
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("conversationId".into(), BsonValue::Int32(1)),
                                ("payload".into(), BsonValue::Binary(0, payload)),
                                ("done".into(), BsonValue::Bool(false)),
                            ];
                            let _ = s.write_all(&encode_op_msg(2, req_id, &r)).await;
                        } else if doc_get(&doc, "saslContinue").is_some() {
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("conversationId".into(), BsonValue::Int32(1)),
                                ("payload".into(), BsonValue::Binary(0, b"v=wrong_sig".to_vec())),
                                ("done".into(), BsonValue::Bool(true)),
                            ];
                            let _ = s.write_all(&encode_op_msg(3, req_id, &r)).await;
                        }
                    }
                });
            }
        });
        let creds_wv = ResolvedConnectorCreds {
            vendor: Some("mongodb".into()),
            auth_type: "MONGODB_CONNECTION_STRING".into(),
            creds: json!({ "connectionString": format!("mongodb://u:p@127.0.0.1:{p_wrong_v}/testdb?directConnection=true") }),
        };
        let e_wv = execute(&ConnectorContext {
            component_id: "mongodb.find-documents",
            version: 3,
            inputs: &inp,
            raw_inputs: &inp,
            connection: Some(&creds_wv),
            http_opts: &http_allow,
            witness: &w,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j20-scram-wv",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect_err("wrong v= must fail");
        assert_eq!(e_wv.code, "CONNECTOR_AUTH_FAILED");
        assert!(e_wv.message.contains("signature mismatch"), "got: {}", e_wv.message);

        // 20(a) `getMore` must NOT contain `maxTimeMS`, and 20(b) `directConnection` on RS sends `$readPreference: { mode: "primaryPreferred" }`.
        let getmore_had_max_time = Arc::new(AtomicBool::new(false));
        let find_had_primary_pref = Arc::new(AtomicBool::new(false));
        let gm_flag = getmore_had_max_time.clone();
        let rp_flag = find_had_primary_pref.clone();
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2 = l2.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l2.accept().await {
                let gm_flag = gm_flag.clone();
                let rp_flag = rp_flag.clone();
                tokio::spawn(async move {
                    loop {
                        let Ok((req_id, _, doc)) = read_op_msg(&mut s).await else { return };
                        if doc_get(&doc, "hello").is_some() {
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("isWritablePrimary".into(), BsonValue::Bool(false)),
                                ("secondary".into(), BsonValue::Bool(true)),
                                ("setName".into(), BsonValue::String("rs".into())),
                                ("maxWireVersion".into(), BsonValue::Int32(21)),
                            ];
                            let _ = s.write_all(&encode_op_msg(1, req_id, &r)).await;
                        } else if doc_get(&doc, "find").is_some() {
                            if let Some(BsonValue::Document(rp)) = doc_get(&doc, "$readPreference") {
                                if doc_get(rp, "mode").and_then(BsonValue::as_str) == Some("primaryPreferred") {
                                    rp_flag.store(true, Ordering::SeqCst);
                                }
                            }
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("cursor".into(), BsonValue::Document(vec![
                                    ("id".into(), BsonValue::Int64(77)),
                                    ("ns".into(), BsonValue::String("testdb.items".into())),
                                    ("firstBatch".into(), BsonValue::Array(vec![BsonValue::Document(vec![("_id".into(), BsonValue::Int32(1))])])),
                                ])),
                            ];
                            let _ = s.write_all(&encode_op_msg(2, req_id, &r)).await;
                        } else if doc_get(&doc, "getMore").is_some() {
                            if doc_get(&doc, "maxTimeMS").is_some() {
                                gm_flag.store(true, Ordering::SeqCst);
                            }
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("cursor".into(), BsonValue::Document(vec![
                                    ("id".into(), BsonValue::Int64(0)),
                                    ("ns".into(), BsonValue::String("testdb.items".into())),
                                    ("nextBatch".into(), BsonValue::Array(vec![BsonValue::Document(vec![("_id".into(), BsonValue::Int32(2))])])),
                                ])),
                            ];
                            let _ = s.write_all(&encode_op_msg(3, req_id, &r)).await;
                        }
                    }
                });
            }
        });
        let creds_rs = ResolvedConnectorCreds {
            vendor: Some("mongodb".into()),
            auth_type: "MONGODB_CONNECTION_STRING".into(),
            creds: json!({ "connectionString": format!("mongodb://127.0.0.1:{p2}/testdb?directConnection=true") }),
        };
        let out = execute(&ConnectorContext {
            component_id: "mongodb.find-documents",
            version: 3,
            inputs: &inp,
            raw_inputs: &inp,
            connection: Some(&creds_rs),
            http_opts: &http_allow,
            witness: &w,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j20-rp",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("find on secondary w/ directConnection must succeed");
        assert_eq!(out["count"], json!(2));
        assert!(find_had_primary_pref.load(Ordering::SeqCst), "directConnection must send $readPreference primaryPreferred");
        assert!(!getmore_had_max_time.load(Ordering::SeqCst), "getMore must NOT send maxTimeMS");

        // 20(f) Socket timeout message reports socket timeout (not 300 seconds).
        let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p3 = l3.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l3.accept().await {
                tokio::spawn(async move {
                    if let Ok((req_id, _, doc)) = read_op_msg(&mut s).await {
                        if doc_get(&doc, "hello").is_some() {
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("isWritablePrimary".into(), BsonValue::Bool(true)),
                            ];
                            let _ = s.write_all(&encode_op_msg(1, req_id, &r)).await;
                            let mut sink = [0u8; 256];
                            let _ = s.read(&mut sink).await;
                            tokio::time::sleep(Duration::from_secs(3)).await;
                        }
                    }
                });
            }
        });
        let creds_to = ResolvedConnectorCreds {
            vendor: Some("mongodb".into()),
            auth_type: "MONGODB_CONNECTION_STRING".into(),
            creds: json!({ "connectionString": format!("mongodb://127.0.0.1:{p3}/testdb?directConnection=true&socketTimeoutMS=200&retryReads=false") }),
        };
        let e_to = execute(&ConnectorContext {
            component_id: "mongodb.find-documents",
            version: 3,
            inputs: &inp,
            raw_inputs: &inp,
            connection: Some(&creds_to),
            http_opts: &http_allow,
            witness: &w,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j20-to",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect_err("socketTimeoutMS must time out");
        assert!(!e_to.message.contains("300 seconds"), "must report socket timeout, not 300s: {}", e_to.message);

        // 20(b) Tagged secondary selection: `readPreference=secondary&readPreferenceTags=dc:west` picks the tagged secondary.
        let lp_pri = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pp = lp_pri.local_addr().unwrap().port();
        let lp_east = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pe = lp_east.local_addr().unwrap().port();
        let lp_west = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pw = lp_west.local_addr().unwrap().port();
        let west_hit = Arc::new(AtomicBool::new(false));
        let east_hit = Arc::new(AtomicBool::new(false));
        let pri_hit = Arc::new(AtomicBool::new(false));
        let spawn_tagged = |l: TcpListener, is_pri: bool, dc: &'static str, flag: Arc<AtomicBool>| {
            let hosts_arr = vec![
                BsonValue::String(format!("127.0.0.1:{pp}")),
                BsonValue::String(format!("127.0.0.1:{pe}")),
                BsonValue::String(format!("127.0.0.1:{pw}")),
            ];
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let flag = flag.clone();
                    let hosts_arr = hosts_arr.clone();
                    tokio::spawn(async move {
                        loop {
                            let Ok((req_id, _, doc)) = read_op_msg(&mut s).await else { return };
                            if doc_get(&doc, "hello").is_some() {
                                let r = vec![
                                    ("ok".into(), BsonValue::Double(1.0)),
                                    ("isWritablePrimary".into(), BsonValue::Bool(is_pri)),
                                    ("secondary".into(), BsonValue::Bool(!is_pri)),
                                    ("setName".into(), BsonValue::String("rs".into())),
                                    ("hosts".into(), BsonValue::Array(hosts_arr.clone())),
                                    ("tags".into(), BsonValue::Document(vec![("dc".into(), BsonValue::String(dc.into()))])),
                                ];
                                let _ = s.write_all(&encode_op_msg(1, req_id, &r)).await;
                            } else if doc_get(&doc, "find").is_some() {
                                flag.store(true, Ordering::SeqCst);
                                let r = vec![
                                    ("ok".into(), BsonValue::Double(1.0)),
                                    ("cursor".into(), BsonValue::Document(vec![
                                        ("id".into(), BsonValue::Int64(0)),
                                        ("ns".into(), BsonValue::String("testdb.items".into())),
                                        ("firstBatch".into(), BsonValue::Array(vec![BsonValue::Document(vec![("dc".into(), BsonValue::String(dc.into()))])])),
                                    ])),
                                ];
                                let _ = s.write_all(&encode_op_msg(2, req_id, &r)).await;
                            }
                        }
                    });
                }
            });
        };
        spawn_tagged(lp_pri, true, "east", pri_hit.clone());
        spawn_tagged(lp_east, false, "east", east_hit.clone());
        spawn_tagged(lp_west, false, "west", west_hit.clone());
        let creds_tag = ResolvedConnectorCreds {
            vendor: Some("mongodb".into()),
            auth_type: "MONGODB_CONNECTION_STRING".into(),
            creds: json!({
                "connectionString": format!("mongodb://127.0.0.1:{pp},127.0.0.1:{pe},127.0.0.1:{pw}/testdb?replicaSet=rs&readPreference=secondary&readPreferenceTags=dc:west")
            }),
        };
        let tag_out = execute(&ConnectorContext {
            component_id: "mongodb.find-documents",
            version: 3,
            inputs: &inp,
            raw_inputs: &inp,
            connection: Some(&creds_tag),
            http_opts: &http_allow,
            witness: &w,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j20-tags",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("tagged secondary read must succeed");
        assert_eq!(tag_out["documents"][0]["dc"], json!("west"));
        assert!(west_hit.load(Ordering::SeqCst));
        assert!(!east_hit.load(Ordering::SeqCst));
        assert!(!pri_hit.load(Ordering::SeqCst));
    });
}

#[test]
fn r4_g17_mongodb_job20_real_replica_set() {
    let Ok(fp) = std::env::var("MGR_FP") else {
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let http_allow = HttpGuardOptions { allow_private_ips: true, ..HttpGuardOptions::default() };
        let clock = || FIXED_CLOCK.to_string();
        let w = EffectWitness::default();

        let go = |uri: &str, comp: &'static str, ver: u64, inp: Value| {
            let c = ResolvedConnectorCreds {
                vendor: Some("mongodb".into()),
                auth_type: "MONGODB_CONNECTION_STRING".into(),
                creds: json!({ "connectionString": uri }),
            };
            let opts = http_allow.clone();
            let w_ref = &w;
            let clock_ref = &clock;
            async move {
                execute(&ConnectorContext {
                    component_id: comp,
                    version: ver,
                    inputs: &inp,
                    raw_inputs: &inp,
                    connection: Some(&c),
                    http_opts: &opts,
                    witness: w_ref,
                    cancel_rx: None,
                    clock: clock_ref,
                    flow_run_id: "j20-rs",
                    vertex_id: "v1",
                    loop_iteration_path: None,
                    idempotency_scope: None,
                    instant_rate_limit_sleep: true,
                })
                .await
            }
        };
        let js = |arg: &str| {
            let o = Command::new("node").args([&fp, arg]).output().unwrap();
            assert!(o.status.success(), "failpoint {arg} failed: {}", String::from_utf8_lossy(&o.stderr));
        };

        let d = "mongodb://127.0.0.1:27217/testdb?directConnection=true";
        let sec = "mongodb://127.0.0.1:27218/testdb?directConnection=true";
        let rs = "mongodb://127.0.0.1:27217,127.0.0.1:27218/testdb?replicaSet=rs";
        let rs_no_retry_r = "mongodb://127.0.0.1:27217,127.0.0.1:27218/testdb?replicaSet=rs&retryReads=false";
        let rs_no_retry_w = "mongodb://127.0.0.1:27217,127.0.0.1:27218/testdb?replicaSet=rs&retryWrites=false";
        let rs_sec = "mongodb://127.0.0.1:27217,127.0.0.1:27218/testdb?replicaSet=rs&readPreference=secondary";
        let rs_long_sel = "mongodb://127.0.0.1:27217,127.0.0.1:27218/testdb?replicaSet=rs&serverSelectionTimeoutMS=25000";

        // Seed 25 x 800 KB (~20 MB total, > 16 MB single batch, < 25 MB limit) and clean `ins`.
        let seed_js = r#"
const { MongoClient } = require(process.env.KF_NODE_RUNNER_DIST + '/../node_modules/mongodb');
(async () => {
  const c = new MongoClient('mongodb://127.0.0.1:27217/testdb?directConnection=true');
  await c.connect();
  const db = c.db('testdb');
  await db.collection('big').drop().catch(() => {});
  await db.collection('ins').drop().catch(() => {});
  const pad = 'b'.repeat(800 * 1024);
  await db.collection('big').insertMany(Array.from({ length: 25 }, (_, i) => ({ _id: i, p: pad })), { writeConcern: { w: 2 } });
  await c.close();
})().catch(e => { console.error(e); process.exit(1); });
"#;
        let out = Command::new("node").args(["-e", seed_js]).output().unwrap();
        assert!(out.status.success(), "seed big failed: {}", String::from_utf8_lossy(&out.stderr));

        // 20(a) Multi-batch finds against real replica set (100, 150, 300, 400 docs AND > 16 MB big docs)
        for l in [100, 150, 300, 400] {
            let v = go(d, "mongodb.find-documents", 3, json!({"collection":"many","filter":{},"limit":l,"skip":0}))
                .await
                .unwrap_or_else(|e| panic!("find limit {l} failed: {e:?}"));
            assert_eq!(v["count"], json!(l), "find limit {l} count mismatch");
        }
        let vbig = go(d, "mongodb.find-documents", 3, json!({"collection":"big","filter":{},"limit":30,"skip":0}))
            .await
            .unwrap_or_else(|e| panic!("find >16MB multi-batch failed: {e:?}"));
        assert_eq!(vbig["count"], json!(25), "expected all 25 big docs across multiple batches");

        // 20(b) directConnection to secondary & readPreference=secondary (prove secondary reads even when primary fails find!)
        let vs = go(sec, "mongodb.find-documents", 3, json!({"collection":"many","filter":{},"limit":5,"skip":0}))
            .await
            .unwrap_or_else(|e| panic!("find on secondary failed: {e:?}"));
        assert_eq!(vs["count"], json!(5));
        js("find:notprimary");
        let vrp = go(rs_sec, "mongodb.find-documents", 3, json!({"collection":"many","filter":{},"limit":5,"skip":0}))
            .await
            .unwrap_or_else(|e| panic!("find readPreference=secondary failed while primary had find failpoint: {e:?}"));
        js("off");
        assert_eq!(vrp["count"], json!(5));

        // 20(c) retryReads & retryWrites across notprimary (10107) and closeConnection failpoints
        for (n, f) in [("find", "notprimary"), ("find", "close"), ("insert", "notprimary"), ("insert", "close")] {
            js(&format!("{n}:{f}"));
            let res = if n == "find" {
                go(rs, "mongodb.find-documents", 3, json!({"collection":"many","filter":{},"limit":5,"skip":0})).await
            } else {
                go(rs, "mongodb.insert-document", 3, json!({"collection":"ins","document":{"a":1,"fp":f}})).await
            };
            js("off");
            let v = res.unwrap_or_else(|e| panic!("{n} {f} failed on RS: {e:?}"));
            if n == "find" {
                assert_eq!(v["count"], json!(5));
            } else {
                assert_eq!(v["acknowledged"], json!(true));
            }
        }

        // Verify ZERO duplicate inserts after retryable write failpoints!
        let ins_check = go(rs, "mongodb.find-documents", 3, json!({"collection":"ins","filter":{},"limit":20,"skip":0}))
            .await
            .expect("read ins collection");
        assert_eq!(ins_check["count"], json!(2), "retryable writes must not duplicate: {ins_check}");

        // Verify retryReads=false and retryWrites=false honor URI flags
        js("find:notprimary");
        let e_nrr = go(rs_no_retry_r, "mongodb.find-documents", 3, json!({"collection":"many","filter":{},"limit":5,"skip":0})).await;
        js("off");
        assert!(e_nrr.is_err(), "retryReads=false must fail on failpoint");

        js("insert:notprimary");
        let e_nrw = go(rs_no_retry_w, "mongodb.insert-document", 3, json!({"collection":"ins","document":{"a":99}})).await;
        js("off");
        assert!(e_nrw.is_err(), "retryWrites=false must fail on failpoint");

        // 20(d) Election / stepdown: default 10s waits ~10s (matching Node's 10007ms), 25s succeeds after re-election!
        js("stepdown");
        let t0 = Instant::now();
        let res_10s = go(rs, "mongodb.insert-document", 3, json!({"collection":"ins","document":{"a":2}})).await;
        let elapsed_10s = t0.elapsed();
        if res_10s.is_err() {
            assert!(
                elapsed_10s >= Duration::from_millis(9_500),
                "default serverSelectionTimeoutMS must wait ~10s like Node, stopped after {elapsed_10s:?}"
            );
        }
        let ve = go(rs_long_sel, "mongodb.insert-document", 3, json!({"collection":"ins","document":{"a":3}}))
            .await
            .unwrap_or_else(|e| panic!("insert with 25s selection timeout after stepdown failed: {e:?}"));
        assert_eq!(ve["acknowledged"], json!(true));
    });
}

#[test]
fn r4_g17_mongodb_three_fixes_mock() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        let http_allow = HttpGuardOptions { allow_private_ips: true, ..HttpGuardOptions::default() };
        let w = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();

        // (a) use_txn downgrade guard: updateOne with $inc.
        // Attempt 1 sees maxWireVersion=21 + logicalSessionTimeoutMinutes=30, receives update with lsid+txnNumber=1, and drops.
        // Attempt 2 connects to same port, now hello reports maxWireVersion=5 (no retryable writes).
        // Must NOT send update on attempt 2; must return repeat_unsafe=true, retryable=false, "may have happened".
        let attempt_num = Arc::new(AtomicUsize::new(0));
        let updates_seen = Arc::new(AtomicUsize::new(0));
        let updates_on_downgraded = Arc::new(AtomicUsize::new(0));
        let an = attempt_num.clone();
        let us = updates_seen.clone();
        let uod = updates_on_downgraded.clone();
        let l_dg = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_dg = l_dg.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l_dg.accept().await {
                let conn_idx = an.fetch_add(1, Ordering::SeqCst);
                let us = us.clone();
                let uod = uod.clone();
                tokio::spawn(async move {
                    loop {
                        let Ok((req_id, _, doc)) = read_op_msg(&mut s).await else { return };
                        if doc_get(&doc, "hello").is_some() {
                            let r = if conn_idx == 0 {
                                vec![
                                    ("ok".into(), BsonValue::Double(1.0)),
                                    ("isWritablePrimary".into(), BsonValue::Bool(true)),
                                    ("maxWireVersion".into(), BsonValue::Int32(21)),
                                    ("logicalSessionTimeoutMinutes".into(), BsonValue::Int32(30)),
                                    ("setName".into(), BsonValue::String("rs0".into())),
                                    ("hosts".into(), BsonValue::Array(vec![BsonValue::String(format!("127.0.0.1:{p_dg}"))])),
                                ]
                            } else {
                                vec![
                                    ("ok".into(), BsonValue::Double(1.0)),
                                    ("isWritablePrimary".into(), BsonValue::Bool(true)),
                                    ("maxWireVersion".into(), BsonValue::Int32(5)),
                                ]
                            };
                            let _ = s.write_all(&encode_op_msg(1, req_id, &r)).await;
                        } else if doc_get(&doc, "update").is_some() {
                            us.fetch_add(1, Ordering::SeqCst);
                            if conn_idx == 0 {
                                assert!(doc_get(&doc, "lsid").is_some(), "attempt 1 must include lsid");
                                assert_eq!(doc_get(&doc, "txnNumber").and_then(BsonValue::as_i64), Some(1));
                                return; // drop socket after receiving write!
                            } else {
                                uod.fetch_add(1, Ordering::SeqCst);
                                let r = vec![
                                    ("ok".into(), BsonValue::Double(1.0)),
                                    ("n".into(), BsonValue::Int32(1)),
                                    ("nModified".into(), BsonValue::Int32(1)),
                                ];
                                let _ = s.write_all(&encode_op_msg(2, req_id, &r)).await;
                            }
                        }
                    }
                });
            }
        });
        let creds_dg = ResolvedConnectorCreds {
            vendor: Some("mongodb".into()),
            auth_type: "MONGODB_CONNECTION_STRING".into(),
            creds: json!({ "connectionString": format!("mongodb://127.0.0.1:{p_dg}/testdb?retryWrites=true") }),
        };
        let upd_inp = json!({
            "collection": "counters",
            "filter": { "_id": "c1" },
            "update": { "$inc": { "n": 1 } },
            "updateMany": false
        });
        let e_dg = execute(&ConnectorContext {
            component_id: "mongodb.update-documents",
            version: 4,
            inputs: &upd_inp,
            raw_inputs: &upd_inp,
            connection: Some(&creds_dg),
            http_opts: &http_allow,
            witness: &w,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "mongo-dg",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect_err("downgraded retry server must fail with may have happened");
        assert_eq!(updates_seen.load(Ordering::SeqCst), 1, "only attempt 1 may send update");
        assert_eq!(updates_on_downgraded.load(Ordering::SeqCst), 0, "must never resend without txnNumber");
        assert!(e_dg.repeat_unsafe && !e_dg.retryable, "must be repeat_unsafe and non-retryable: {e_dg:?}");
        assert!(e_dg.message.contains("may have happened"), "got: {}", e_dg.message);

        // (b) Concurrent replica-set member probing: hanging first member must not stall find.
        let l_hang = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_hang = l_hang.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((_s, _)) = l_hang.accept().await {
                tokio::spawn(async move {
                    let _keep = _s;
                    tokio::time::sleep(Duration::from_secs(10)).await;
                });
            }
        });
        let l_ok = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_ok = l_ok.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l_ok.accept().await {
                tokio::spawn(async move {
                    loop {
                        let Ok((req_id, _, doc)) = read_op_msg(&mut s).await else { return };
                        if doc_get(&doc, "hello").is_some() {
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("isWritablePrimary".into(), BsonValue::Bool(true)),
                                ("maxWireVersion".into(), BsonValue::Int32(21)),
                                ("setName".into(), BsonValue::String("rs0".into())),
                                ("hosts".into(), BsonValue::Array(vec![
                                    BsonValue::String(format!("127.0.0.1:{p_hang}")),
                                    BsonValue::String(format!("127.0.0.1:{p_ok}")),
                                ])),
                            ];
                            let _ = s.write_all(&encode_op_msg(1, req_id, &r)).await;
                        } else if doc_get(&doc, "find").is_some() {
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("cursor".into(), BsonValue::Document(vec![
                                    ("id".into(), BsonValue::Int64(0)),
                                    ("ns".into(), BsonValue::String("testdb.items".into())),
                                    ("firstBatch".into(), BsonValue::Array(vec![])),
                                ])),
                            ];
                            let _ = s.write_all(&encode_op_msg(2, req_id, &r)).await;
                        }
                    }
                });
            }
        });
        let creds_conc = ResolvedConnectorCreds {
            vendor: Some("mongodb".into()),
            auth_type: "MONGODB_CONNECTION_STRING".into(),
            creds: json!({ "connectionString": format!("mongodb://127.0.0.1:{p_hang},127.0.0.1:{p_ok}/testdb?connectTimeoutMS=8000") }),
        };
        let find_inp = json!({ "collection": "items", "filter": {}, "limit": 5, "skip": 0 });
        let t0 = Instant::now();
        let res_conc = execute(&ConnectorContext {
            component_id: "mongodb.find-documents",
            version: 3,
            inputs: &find_inp,
            raw_inputs: &find_inp,
            connection: Some(&creds_conc),
            http_opts: &http_allow,
            witness: &w,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "mongo-conc",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("concurrent RS probe must succeed via healthy second member");
        assert!(t0.elapsed() < Duration::from_secs(2), "hanging first member stalled probe: {:?}", t0.elapsed());
        assert_eq!(res_conc["count"], json!(0));

        // (c) endSessions sent on close after retryable write creates a session lsid.
        let end_session_matched = Arc::new(AtomicBool::new(false));
        let esm = end_session_matched.clone();
        let l_es = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p_es = l_es.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l_es.accept().await {
                let esm = esm.clone();
                tokio::spawn(async move {
                    let mut saved_lsid: Option<Vec<(String, BsonValue)>> = None;
                    loop {
                        let Ok((req_id, _, doc)) = read_op_msg(&mut s).await else { return };
                        if doc_get(&doc, "hello").is_some() {
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("isWritablePrimary".into(), BsonValue::Bool(true)),
                                ("maxWireVersion".into(), BsonValue::Int32(21)),
                                ("logicalSessionTimeoutMinutes".into(), BsonValue::Int32(30)),
                                ("setName".into(), BsonValue::String("rs0".into())),
                                ("hosts".into(), BsonValue::Array(vec![BsonValue::String(format!("127.0.0.1:{p_es}"))])),
                            ];
                            let _ = s.write_all(&encode_op_msg(1, req_id, &r)).await;
                        } else if doc_get(&doc, "insert").is_some() {
                            saved_lsid = doc_get(&doc, "lsid").and_then(BsonValue::as_doc).map(|d| d.to_vec());
                            let r = vec![
                                ("ok".into(), BsonValue::Double(1.0)),
                                ("n".into(), BsonValue::Int32(1)),
                            ];
                            let _ = s.write_all(&encode_op_msg(2, req_id, &r)).await;
                        } else if let Some(BsonValue::Array(arr)) = doc_get(&doc, "endSessions") {
                            if let (Some(want), Some(BsonValue::Document(got))) = (&saved_lsid, arr.first()) {
                                if doc_get(want, "id") == doc_get(got, "id") {
                                    esm.store(true, Ordering::SeqCst);
                                }
                            }
                            let r = vec![("ok".into(), BsonValue::Double(1.0))];
                            let _ = s.write_all(&encode_op_msg(3, req_id, &r)).await;
                        }
                    }
                });
            }
        });
        let creds_es = ResolvedConnectorCreds {
            vendor: Some("mongodb".into()),
            auth_type: "MONGODB_CONNECTION_STRING".into(),
            creds: json!({ "connectionString": format!("mongodb://127.0.0.1:{p_es}/testdb?retryWrites=true") }),
        };
        let ins_inp = json!({ "collection": "items", "document": { "x": 1 } });
        let ok_es = execute(&ConnectorContext {
            component_id: "mongodb.insert-document",
            version: 3,
            inputs: &ins_inp,
            raw_inputs: &ins_inp,
            connection: Some(&creds_es),
            http_opts: &http_allow,
            witness: &w,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "mongo-es",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("insert with session must succeed");
        assert_eq!(ok_es["acknowledged"], json!(true));
        assert!(end_session_matched.load(Ordering::SeqCst), "endSessions must send the write's lsid on close");

        // (d) Early member selection for primaryPreferred / secondaryPreferred / nearest when one member hangs.
        for (mode, live_is_pri, expect_role) in [
            ("primaryPreferred", true, "primary"),
            ("secondaryPreferred", false, "secondary"),
            ("nearest", false, "secondary"),
        ] {
            let l_silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p_silent = l_silent.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((s, _)) = l_silent.accept().await {
                    tokio::spawn(async move {
                        let _keep = s;
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    });
                }
            });
            let l_live = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p_live = l_live.local_addr().unwrap().port();
            let role_hit = Arc::new(AtomicBool::new(false));
            let rh = role_hit.clone();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l_live.accept().await {
                    let rh = rh.clone();
                    tokio::spawn(async move {
                        loop {
                            let Ok((req_id, _, doc)) = read_op_msg(&mut s).await else { return };
                            if doc_get(&doc, "hello").is_some() {
                                let r = vec![
                                    ("ok".into(), BsonValue::Double(1.0)),
                                    ("isWritablePrimary".into(), BsonValue::Bool(live_is_pri)),
                                    ("secondary".into(), BsonValue::Bool(!live_is_pri)),
                                    ("maxWireVersion".into(), BsonValue::Int32(21)),
                                    ("setName".into(), BsonValue::String("rs0".into())),
                                    ("hosts".into(), BsonValue::Array(vec![
                                        BsonValue::String(format!("127.0.0.1:{p_silent}")),
                                        BsonValue::String(format!("127.0.0.1:{p_live}")),
                                    ])),
                                ];
                                let _ = s.write_all(&encode_op_msg(1, req_id, &r)).await;
                            } else if doc_get(&doc, "find").is_some() {
                                rh.store(true, Ordering::SeqCst);
                                let r = vec![
                                    ("ok".into(), BsonValue::Double(1.0)),
                                    ("cursor".into(), BsonValue::Document(vec![
                                        ("id".into(), BsonValue::Int64(0)),
                                        ("ns".into(), BsonValue::String("testdb.items".into())),
                                        ("firstBatch".into(), BsonValue::Array(vec![
                                            BsonValue::Document(vec![("role".into(), BsonValue::String(expect_role.into()))]),
                                        ])),
                                    ])),
                                ];
                                let _ = s.write_all(&encode_op_msg(2, req_id, &r)).await;
                            }
                        }
                    });
                }
            });
            let creds_early = ResolvedConnectorCreds {
                vendor: Some("mongodb".into()),
                auth_type: "MONGODB_CONNECTION_STRING".into(),
                creds: json!({
                    "connectionString": format!(
                        "mongodb://127.0.0.1:{p_silent},127.0.0.1:{p_live}/testdb?replicaSet=rs0&readPreference={mode}&connectTimeoutMS=4000"
                    )
                }),
            };
            let t_early = Instant::now();
            let res_early = execute(&ConnectorContext {
                component_id: "mongodb.find-documents",
                version: 3,
                inputs: &find_inp,
                raw_inputs: &find_inp,
                connection: Some(&creds_early),
                http_opts: &http_allow,
                witness: &w,
                cancel_rx: None,
                clock: &clock,
                flow_run_id: "mongo-early",
                vertex_id: "v1",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            })
            .await
            .unwrap_or_else(|e| panic!("early select failed for {mode}: {e:?}"));
            let elapsed = t_early.elapsed();
            assert!(elapsed < Duration::from_millis(1500), "{mode} waited for hanging member: {elapsed:?}");
            assert!(role_hit.load(Ordering::SeqCst), "{mode} must hit live {expect_role}");
            assert_eq!(res_early["documents"][0]["role"], json!(expect_role));
        }
    });
}
