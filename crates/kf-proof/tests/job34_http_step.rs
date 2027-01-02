//! Job 34.4: random HTTP Request steps, compared with the real component of the Node runner: the requests that arrive
//! at a server (redirects too) and the result or the error.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::process::Command;
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[derive(Default)]
struct Server {
    answers: VecDeque<Value>,
    requests: Vec<Value>,
}

async fn answer_one(stream: TcpStream, port: u16, server: Arc<Mutex<Server>>) -> Option<()> {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await.ok()?;
    let mut start = line.split(' ');
    let (method, url) = (start.next()?.to_string(), start.next()?.to_string());
    let mut headers = Map::new();
    let mut host = String::new();
    let mut length = 0;
    loop {
        line.clear();
        stream.read_line(&mut line).await.ok()?;
        let Some((name, value)) = line.trim_end_matches("\r\n").split_once(':') else {
            break;
        };
        let (name, value) = (name.to_lowercase(), value.trim().to_string());
        match name.as_str() {
            "host" => host = value,
            "connection" | "keep-alive" | "transfer-encoding" => {}
            _ => {
                if name == "content-length" {
                    length = value.parse().ok()?;
                }
                headers.insert(name, value.into());
            }
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.ok()?;
    let next = {
        let mut server = server.lock().unwrap();
        server.requests.push(json!({"method": method, "url": url, "host": host, "headers": headers, "body": B64.encode(body)}));
        server.answers.pop_front().unwrap_or_else(|| json!({"status": 200, "type": "text/plain", "body": ""}))
    };
    let mut head = format!("HTTP/1.1 {} X\r\nconnection: close\r\n", next["status"]);
    for (field, name) in [("type", "content-type"), ("encoding", "content-encoding"), ("location", "location"), ("retryAfter", "retry-after")] {
        if let Some(value) = next[field].as_str().filter(|v| !v.is_empty()) {
            head += &format!("{name}: {}\r\n", value.replace("{port}", &port.to_string()));
        }
    }
    let body = B64.decode(next["body"].as_str()?).unwrap();
    let has_body = method != "HEAD" && !matches!(next["status"].as_u64()?, 204 | 304);
    if has_body {
        head += &format!("content-length: {}\r\n", body.len());
    }
    stream.write_all(format!("{head}\r\n").as_bytes()).await.ok()?;
    if has_body {
        stream.write_all(&body).await.ok()?;
    }
    stream.shutdown().await.ok()
}

fn general(value: Value, port: u16) -> Value {
    let text = value.to_string().replace(&format!(":{port}"), ":{port}").replace(&format!("%3A{port}"), "%3A{port}");
    serde_json::from_str(&text).unwrap()
}

#[tokio::test]
async fn job34_http_step_sends_and_reads_as_node_does() {
    let seed = std::env::var("KF_RANDOM_FLOW_SEED").unwrap_or_else(|_| "34004".into());
    let output = Command::new("node")
        .args([concat!(env!("CARGO_MANIFEST_DIR"), "/tools/http-request-step.mjs"), &seed, "3000"])
        .output()
        .expect("node");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let cases: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = Arc::new(Mutex::new(Server::default()));
    let shared = Arc::clone(&server);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(answer_one(stream, port, Arc::clone(&shared)));
        }
    });

    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut diffs: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for case in &cases {
        *server.lock().unwrap() = Server { answers: case["answers"].as_array().unwrap().iter().cloned().collect(), requests: Vec::new() };
        let mut creds = HashMap::new();
        if let Some(login) = case["login"].as_object() {
            let mut fields: HashMap<String, String> = login["creds"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().into())).collect();
            fields.insert("vendor".into(), "generic_http".into());
            fields.insert("authType".into(), login["authType"].as_str().unwrap().into());
            creds.insert("01950000-0000-7000-8000-000000000001", fields);
        }
        let data: Value = serde_json::from_str(&case["inputs"].to_string().replace("{port}", &port.to_string())).unwrap();
        let snapshot: RunSnapshot = serde_json::from_value(json!({
            "runId": "r", "creds": creds, "edges": [],
            "nodes": [{"id": "h", "componentId": "kineticflux.http_request", "componentVersion": 10, "data": data}]
        }))
        .unwrap();
        let opts = EngineOptions { allow_insecure_http: true, allow_private_ips: true, ..Default::default() };
        let run = execute_run(&snapshot, &HashMap::new(), &opts).await;
        let result = match run.failures.first() {
            None => json!({"ok": run.outputs["h"]["body"].to_js_canonical_string().unwrap()}),
            Some(failure) => {
                let mut error = json!({
                    "error": failure.message.trim_start_matches("Component 'kineticflux.http_request' at vertex 'h' threw: "),
                    "code": failure.code, "retryable": failure.retryable
                });
                if let Some(ms) = failure.retry_after_ms {
                    error["retryAfterMs"] = ms.into();
                }
                error
            }
        };
        let rust = general(json!({"requests": server.lock().unwrap().requests, "node": result}), port);
        let kind = case["node"]["code"].as_str().unwrap_or("ok");
        *seen.entry(format!("{kind}, {} requests", case["requests"].as_array().unwrap().len())).or_default() += 1;
        for part in ["requests", "node"] {
            if rust[part] != case[part] {
                diffs.entry(part).or_default().push(format!("{}\n    answers {}\n    node {}\n    rust {}", case["inputs"], case["answers"], case[part], rust[part]));
                break;
            }
        }
    }
    println!("{} cases, {seen:#?}", cases.len());
    for (part, list) in &diffs {
        println!("DIFF {part}: {}", list.len());
        for diff in list.iter().take(12) {
            println!("  {}", diff.chars().take(1500).collect::<String>());
        }
    }
    assert!(diffs.is_empty());
    assert!(seen["ok, 1 requests"] > 500 && seen["ok, 2 requests"] > 50, "{seen:?}");
}
