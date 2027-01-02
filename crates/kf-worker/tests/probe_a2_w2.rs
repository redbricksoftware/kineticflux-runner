//! Job 10 Wave 2 (agent2) — Replay and integration tests for 16 probe adapters:
//! - G12 (14 HTTP vendors) replayed against recorded Node `vendors-g12.json` (115 cases)
//! - G12 awkward-input & secret-redaction checks
//! - `ldap` probe against in-process TLS loopback mock LDAPS server + SSRF/URL guards
//! - `sftp` probe offline guards + live OpenSSH (`#[ignore]`) host-key & auth parity

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use kf_worker::probe::{start_probe_server, ProbeAuthConfig, ProbeServerOptions};
use kf_worker::probe_adapters::ProbeAdapterRuntime;
use kf_worker::svc_client::sign_internal_request_v2;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const FIXED_NOW_SEC: i64 = 1_767_225_600; // 2026-01-01T00:00:00.000Z
const PRIMARY_TOKEN: &str = "probe-rec-secret-invented-0001";

fn load_recording(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kf-proof/recordings/probe")
        .join(name);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid recording json")
}

fn decode_base64(input: &str) -> Vec<u8> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i < bytes.len() {
        let a = val(bytes[i]).unwrap_or(0);
        let b = bytes.get(i + 1).and_then(|&x| val(x)).unwrap_or(0);
        out.push((a << 2) | (b >> 4));
        if let Some(&c_raw) = bytes.get(i + 2) {
            let c = val(c_raw).unwrap_or(0);
            out.push(((b & 0x0f) << 4) | (c >> 2));
            if let Some(&d_raw) = bytes.get(i + 3) {
                let d = val(d_raw).unwrap_or(0);
                out.push(((c & 0x03) << 6) | d);
            }
        }
        i += 4;
    }
    out
}

#[derive(Debug, Clone)]
struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

async fn send_raw_http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &str,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let mut req = format!("{method} {path} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !method.eq_ignore_ascii_case("GET") || !body.is_empty() {
        req.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    req.push_str("connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    if !body.is_empty() {
        stream.write_all(body.as_bytes()).await.expect("write body");
    }
    stream.flush().await.expect("flush");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let raw_str = String::from_utf8(raw).expect("utf8 resp");
    let (head, body) = raw_str.split_once("\r\n\r\n").expect("http split");
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16 status");
    let mut hdrs = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    hdrs.sort_by(|a, b| a.0.cmp(&b.0));
    RawHttpResponse {
        status,
        headers: hdrs,
        body: body.to_string(),
    }
}

fn signed_headers(token: &str, method: &str, path: &str, nonce: &str, ts: i64, body: &str) -> Vec<(String, String)> {
    let ts_str = ts.to_string();
    let sig = sign_internal_request_v2(token, method, path, &ts_str, nonce, body);
    vec![
        ("authorization".to_string(), format!("Bearer {token}")),
        ("content-type".to_string(), "application/json".to_string()),
        ("x-internal-nonce".to_string(), nonce.to_string()),
        ("x-internal-sig-version".to_string(), "2".to_string()),
        ("x-internal-signature".to_string(), sig),
        ("x-internal-timestamp".to_string(), ts_str),
    ]
}

fn normalize_duration(body: &str) -> Value {
    let mut v: Value = serde_json::from_str(body).unwrap_or(Value::String(body.to_string()));
    if let Some(obj) = v.as_object_mut()
        && obj.contains_key("durationMs")
    {
        obj.insert("durationMs".to_string(), json!(0));
    }
    v
}

#[derive(Debug, Clone)]
struct CapturedOutbound {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: String,
}

fn spawn_mock_vendor(
    answers: Vec<Value>,
) -> (String, Arc<Mutex<Vec<CapturedOutbound>>>, tokio::task::JoinHandle<()>) {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    std_listener.set_nonblocking(true).expect("nonblocking");
    let addr = std_listener.local_addr().expect("local_addr");
    let origin = format!("http://{addr}");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);
    let q = Arc::new(Mutex::new(VecDeque::from(answers)));
    let task = tokio::spawn(async move {
        let listener = TcpListener::from_std(std_listener).expect("tokio listener");
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    }
                }
            };
            let Some(head_end) = header_end else {
                continue;
            };
            let head_text = String::from_utf8_lossy(&buf[..head_end - 4]).to_string();
            let mut lines = head_text.split("\r\n");
            let mut parts = lines.next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            let mut hdrs = HashMap::new();
            let mut content_len = 0usize;
            for l in lines {
                if let Some((k, v)) = l.split_once(':') {
                    let lk = k.trim().to_ascii_lowercase();
                    let lv = v.trim().to_string();
                    if lk == "content-length" {
                        content_len = lv.parse().unwrap_or(0);
                    }
                    hdrs.insert(lk, lv);
                }
            }
            while buf.len() - head_end < content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let body_bytes = &buf[head_end..head_end + content_len.min(buf.len() - head_end)];
            let body = String::from_utf8_lossy(body_bytes).to_string();

            cap_c.lock().unwrap().push(CapturedOutbound {
                method,
                target,
                headers: hdrs,
                body,
            });
            let Some(ans) = q.lock().unwrap().pop_front() else {
                let _ = stream
                    .write_all(b"HTTP/1.1 500 Err\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
                continue;
            };
            if ans.get("error").is_some() || ans.get("networkError").is_some() {
                drop(stream);
                continue;
            }
            let status = ans.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
            let resp_body = ans
                .get("bodyBase64")
                .and_then(Value::as_str)
                .map(decode_base64)
                .unwrap_or_default();
            let mut resp_hdrs = String::new();
            if let Some(arr) = ans.get("headers").and_then(Value::as_array) {
                for pair in arr {
                    if let (Some(k), Some(v)) = (
                        pair.get(0).and_then(Value::as_str),
                        pair.get(1).and_then(Value::as_str),
                    ) {
                        resp_hdrs.push_str(&format!("{k}: {v}\r\n"));
                    }
                }
            }
            let resp = format!(
                "HTTP/1.1 {status} \r\n{resp_hdrs}content-length: {}\r\nconnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.flush().await;
        }
    });
    (origin, captured, task)
}

fn header_pairs(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p[0].as_str().unwrap().to_string(),
                p[1].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn assert_common_headers(actual: &[(String, String)], expected: &Value, case_name: &str) {
    let mut exp_map: Vec<(String, String)> = expected
        .as_array()
        .expect("headers array")
        .iter()
        .map(|p| {
            (
                p[0].as_str().unwrap().to_ascii_lowercase(),
                p[1].as_str().unwrap().to_string(),
            )
        })
        .collect();
    exp_map.sort_by(|a, b| a.0.cmp(&b.0));
    let actual_filtered: Vec<(String, String)> = actual
        .iter()
        .filter(|(k, _)| {
            matches!(
                k.as_str(),
                "cache-control" | "content-type" | "x-content-type-options"
            )
        })
        .cloned()
        .collect();
    let exp_filtered: Vec<(String, String)> = exp_map
        .into_iter()
        .filter(|(k, _)| k != "content-length")
        .collect();
    assert_eq!(actual_filtered, exp_filtered, "{case_name}: response headers mismatch");
}

fn verify_zoominfo_jwt_header(actual_auth: &str, case_name: &str) {
    let token = actual_auth
        .strip_prefix("Bearer ")
        .unwrap_or_else(|| panic!("{case_name}: expected Bearer JWT, got {actual_auth:?}"));
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "{case_name}: JWT must have 3 segments");
    let hdr: Value = serde_json::from_slice(&decode_base64(parts[0])).expect("jwt header json");
    assert_eq!(hdr["alg"], "RS256");
    assert_eq!(hdr["typ"], "JWT");
    let payload: Value = serde_json::from_slice(&decode_base64(parts[1])).expect("jwt payload json");
    assert_eq!(payload["aud"], "enterprise_api");
    assert_eq!(payload["iss"], "kineticflux");
    assert_eq!(payload["username"], "zi@example.com");
    assert_eq!(payload["client_id"], "zi_cid_1");
    assert!(payload["exp"].as_i64().unwrap() > payload["iat"].as_i64().unwrap());
    assert!(!parts[2].is_empty(), "{case_name}: JWT signature must be non-empty");
}

fn normalize_net_err_suffix(reason: &str, is_net_case: bool) -> String {
    if !is_net_case {
        return reason.to_string();
    }
    // `hooks.mjs` emits `connect ECONNREFUSED` / `connect ETIMEDOUT` while real Rust
    // `guarded_fetch` drops the socket (`PreResponseTransport` / `PostSendTransport`).
    // Verify the exact vendor prefix and drop the raw transport text suffix for parity check.
    if let Some((prefix, _)) = reason.split_once(": ") {
        return format!("{prefix}: <net>");
    }
    reason.to_string()
}

#[tokio::test]
async fn replay_vendors_g12_recording() {
    replay("vendors-g12.json", 115, |_| None).await;
}

/// Where Rust says something else on purpose.
fn wanted_g10_g11_g13(name: &str) -> Option<&'static str> {
    Some(match name {
        // Node hands on the words of its JSON parser, or crashes at `null`.
        "braintree_answer_empty" => "Braintree test failed: The answer of Braintree could not be read: it is empty.",
        "monday_answer_empty" => "Monday.com test failed: The answer of Monday.com could not be read: it is empty.",
        "braintree_answer_html" => "Braintree test failed: The answer of Braintree could not be read: it is not what Braintree documents. Something between the runner and Braintree may have answered instead.",
        "monday_answer_html" => "Monday.com test failed: The answer of Monday.com could not be read: it is not what Monday.com documents. Something between the runner and Monday.com may have answered instead.",
        "braintree_answer_null_body" => "Unexpected response from Braintree — credentials may be invalid",
        "monday_answer_null_body" => "Monday.com token appears valid but returned no user info",
        "newrelic_second_empty" => "New Relic test failed: The answer of New Relic could not be read: it is empty.",
        // The check only asks, so nothing "may have been carried out".
        "newrelic_second_html" => "New Relic test failed: The answer of New Relic could not be read: it is not what New Relic documents. Something between the runner and New Relic may have answered instead.",
        "newrelic_second_null_body" => "New Relic test failed: New Relic refused the query: no access to account 123",
        "trello_padded_secret" => "The value for Authorization contains a line break or another character that isn't allowed. Copy it again.",
        _ => return None,
    })
}

#[tokio::test]
async fn replay_vendors_g10_g11_g13_recording() {
    // SAFETY: the only test of this program that looks at this variable, and no other one reads it.
    unsafe { std::env::set_var("ADROLL_CLIENT_ID", "adroll_client_invented_1") };
    replay("vendors-g10-g11-g13.json", 680, wanted_g10_g11_g13).await;
}

/// Where Rust says something else on purpose.
fn wanted_clouds(name: &str) -> Option<&'static str> {
    const S3_KEYS: &str = "Access key ID, secret access key, region, and bucket are all required";
    const SQS_KEYS: &str = "Access key ID, secret access key, region, and queue URL are all required";
    const BAD_KEY: &str = "The private_key in the service account JSON could not be read — paste the full key file contents";
    const REFUSED_KEY: &str = "Authentication failed — Google does not accept this key. Create a new one for the service account (invalid_grant)";
    Some(match name {
        // An answer to HEAD has no words; Node says `Unknown: UnknownError`.
        "s3_status_301" => "Redirect: the bucket is in the region us-west-2 (HTTP 301). Change the region or the endpoint of the connection.",
        "s3_status_400" => "S3 refused the request (HTTP 400) — verify the region, the access key and the bucket name",
        "s3_status_401" | "s3_status_403" => "Access denied (HTTP 403) — verify the access key and its secret, and that they may use this bucket (s3:ListBucket)",
        "s3_status_404" => "Bucket not found (HTTP 404) — verify the bucket name and the region",
        "s3_status_500" => "HTTP 500",
        "s3_missing_accessKeyId" | "s3_missing_secretAccessKey" | "s3_missing_region" | "s3_missing_bucket" => S3_KEYS,
        "sqs_missing_accessKeyId" | "sqs_missing_secretAccessKey" | "sqs_missing_region" | "sqs_missing_queueUrl" => SQS_KEYS,
        "gcs_file_bad_key" | "bigquery_file_bad_key" | "vertex-ai_file_bad_key" => BAD_KEY,
        "gcs_token_400" | "bigquery_token_400" => REFUSED_KEY,
        "azure-cosmos-db_status_401" | "azure-cosmos-db_status_403" => "Authentication failed — verify the master key",
        // Node shows the address and the words of the network.
        "s3_net_refused" | "s3_net_timeout" => "Unable to reach S3 — check the network, the region and the endpoint",
        "sqs_net_refused" | "sqs_net_timeout" => "Unable to reach AWS — check network and region",
        "gcs_net_refused" => "Unable to reach Google Cloud Storage — check network",
        // Only reads are sent again after a lost connection, and a query is a POST.
        "bigquery_net_refused" => "Unable to reach BigQuery — check network",
        "mcp_status_401" | "mcp_status_403" => r#"MCP server auth failed: Streamable HTTP error: Error POSTing to endpoint: {"error":"no"}"#,
        // Rust never looks at this address of the file, so nothing is wrong. No network here.
        "pubsub_token_uri" => "Unable to reach Google Pub/Sub — check network",
        "gcs_missing_projectId" | "bigquery_missing_projectId" => "Project ID is required",
        // Node's own address check speaks here.
        "vertex-ai_place_odd" => "Project or region not found — verify projectId and location are correct",
        _ => return None,
    })
}

/// A request to a cloud: what depends on the time, on chance or on the SDK's name is left out.
fn compare_signed(name: &str, got: &CapturedOutbound, node: &Value) -> Vec<String> {
    let mut differences = Vec::new();
    let of_node = |key: &str| node["headers"].as_array().into_iter().flatten().find(|pair| pair[0].as_str().is_some_and(|k| k.eq_ignore_ascii_case(key))).and_then(|pair| pair[1].as_str());
    for key in ["content-type", "accept", "x-amz-target", "x-amzn-query-mode", "x-ms-version"] {
        let (rust, node) = (got.headers.get(key).map(String::as_str), of_node(key));
        // Node's own HTTP client sends no `accept` for AWS.
        if rust != node && !(key == "accept" && node.is_none()) {
            differences.push(format!("{name}: header {key} {rust:?}, node {node:?}"));
        }
    }
    // For AWS: the key, the region and the service.
    let scope = |auth: &str| match auth.split_once("Credential=") {
        Some((_, rest)) => rest.split(',').next().unwrap_or("").split('/').enumerate().filter(|(i, _)| *i != 1).map(|(_, part)| part.to_string()).collect::<Vec<_>>().join("/"),
        None if auth.starts_with("SharedKey") || auth.starts_with("type%3D") => auth.chars().take(20).collect(),
        None => auth.to_string(),
    };
    let (rust, in_node) = (got.headers.get("authorization").map(|a| scope(a)), of_node("authorization").map(scope));
    if rust != in_node {
        differences.push(format!("{name}: authorization {rust:?}, node {in_node:?}"));
    }
    let body = |text: &str| match serde_json::from_str::<Value>(text) {
        Ok(mut json) => {
            json.as_object_mut().map(|o| (o.remove("requestId"), o.remove("id")));
            json
        }
        Err(_) => json!(text.split("&assertion=").next()),
    };
    let sent = node["bodyBase64"].as_str().map(|b| String::from_utf8(decode_base64(b)).unwrap()).unwrap_or_default();
    if body(&got.body) != body(&sent) {
        differences.push(format!("{name}: body {}, node {sent}", got.body));
    }
    differences
}

#[tokio::test]
async fn replay_vendors_clouds_recording() {
    replay("vendors-clouds.json", 266, wanted_clouds).await;
}

/// Every vendor of the list has a check. Nothing can be reached from here, and no field is filled in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_known_vendor_is_without_a_check() {
    use kf_worker::probe_adapters::{dispatch_vendor, is_known_probe_vendor, is_non_testable_vendor, AdapterDispatch, KNOWN_PROBE_VENDORS};
    let rt = ProbeAdapterRuntime { deployed_env: Some(true), http_timeout_ms: Some(300), ..Default::default() };
    let (mut tested, mut missing) = (0, Vec::new());
    for vendor in KNOWN_PROBE_VENDORS.iter().filter(|vendor| !is_non_testable_vendor(vendor)) {
        assert!(is_known_probe_vendor(vendor));
        let asked = tokio::time::timeout(std::time::Duration::from_secs(2), dispatch_vendor(vendor, &serde_json::Map::new(), &rt)).await;
        if matches!(asked, Ok(AdapterDispatch::NotImplemented)) {
            missing.push(*vendor);
        }
        tested += 1;
    }
    assert!(missing.is_empty(), "no check: {missing:?}");
    assert_eq!(tested, 190);
    assert!(matches!(dispatch_vendor("no-such-vendor", &serde_json::Map::new(), &rt).await, AdapterDispatch::NotImplemented));
}

/// Plays every case of a recording of Node: same answer, same requests to the vendor.
/// All differences are collected, so that one run shows them all.
async fn replay(file: &str, count: usize, wanted: fn(&str) -> Option<&'static str>) {
    let doc = load_recording(file);
    assert_eq!(doc["format"], "kf-probe-recording-v1");
    let cases = doc["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), count, "{file}");
    let mut differences = Vec::new();
    let is_cloud = file == "vendors-clouds.json";

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let kind = case["kind"].as_str().unwrap_or("");
        let is_net_case = matches!(kind, "vendor away" | "timeout");
        let answers = case["preparedAnswers"].as_array().cloned().unwrap_or_default();
        let exp_out = case["outboundRequests"].as_array().cloned().unwrap_or_default();
        let (origin, captured, mock_task) = spawn_mock_vendor(answers);

        let mut rewrites = HashMap::new();
        // Only Rust asks Google here; nobody listens at this port.
        rewrites.insert("https://oauth2.googleapis.com".to_string(), "http://127.0.0.1:1".to_string());
        for public_origin in ["https://acme.sugarondemand.com", "https://prod-useast-a.online.tableau.com", "https://acme.api-us1.com", "https://api.eu.ap3api.com", "https://qdrant.example.com", "https://weaviate.example.com"] {
            rewrites.insert(public_origin.to_string(), origin.clone());
        }
        for eo in &exp_out {
            let u = url::Url::parse(eo["url"].as_str().unwrap()).expect("valid outbound url");
            rewrites.insert(u.origin().ascii_serialization(), origin.clone());
        }

        let mut server = start_probe_server(ProbeServerOptions {
            host: Some("127.0.0.1".to_string()),
            port: Some(0),
            auth: Some(ProbeAuthConfig {
                token: PRIMARY_TOKEN.to_string(),
                previous_token: None,
            }),
            clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
            adapter_runtime: ProbeAdapterRuntime {
                deployed_env: Some(true),
                // The mock speaks http; the cases about such an address never reach it.
                allow_insecure_http: !name.ends_with("_http"),
                allow_private_ips: true,
                http_origin_rewrites: rewrites,
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .expect("start probe");

        let req = &case["request"];
        let resp = send_raw_http(
            server.port,
            req["method"].as_str().unwrap(),
            req["path"].as_str().unwrap(),
            &header_pairs(&req["headers"]),
            req["body"].as_str().unwrap_or(""),
        )
        .await;
        server.stop().await;
        mock_task.abort();

        let exp = &case["response"];
        assert_eq!(resp.status, exp["status"].as_u64().unwrap() as u16, "{name}");
        assert_common_headers(&resp.headers, &exp["headers"], &format!("{name}"));

        let mut got_body = normalize_duration(&resp.body);
        let mut exp_body = normalize_duration(exp["body"].as_str().unwrap());
        if is_cloud && let Some(reason) = exp_body["reason"].as_str() {
            // No names of error classes.
            exp_body["reason"] = json!(regex::Regex::new("^(Error|ConnectorError|FetchError|TimeoutError): ").unwrap().replace(reason, "").trim());
        }
        if is_net_case {
            if let Some(s) = got_body.get("reason").and_then(Value::as_str).map(str::to_string) {
                got_body["reason"] = json!(normalize_net_err_suffix(&s, true));
            }
            if let Some(s) = exp_body.get("reason").and_then(Value::as_str).map(str::to_string) {
                exp_body["reason"] = json!(normalize_net_err_suffix(&s, true));
            }
        }
        if let Some(reason) = wanted(name) {
            assert!(exp_body["reason"] != json!(reason), "{name}: Node says the same by now");
            exp_body["reason"] = json!(reason);
            exp_body["ok"] = json!(false);
        }
        // Node's mock has no words after the status.
        if let Some(s) = got_body["reason"].as_str() {
            let plain = regex::Regex::new(r"(HTTP \d{3}) [A-Z][A-Za-z ]*(: |$)").unwrap().replace(s, "$1 $2").into_owned();
            if exp_body["reason"].as_str() == Some(plain.trim_end()) || exp_body["reason"].as_str() == Some(plain.as_str()) {
                got_body["reason"] = exp_body["reason"].clone();
            }
        }
        if name.ends_with("_echo_500") {
            // The vendor repeats the key. How it is cut out may differ, but it must be gone.
            let said = got_body["reason"].as_str().unwrap_or_default();
            assert!(!said.contains("key-invented"), "{name}: {said}");
            assert_eq!(said.split("HTTP 500").next(), exp_body["reason"].as_str().unwrap().split("HTTP 500").next(), "{name}");
        } else if got_body != exp_body {
            differences.push(format!("{name}:\n   got {got_body}\n  node {exp_body}"));
        }

        let got_out = captured.lock().unwrap().clone();
        if got_out.len() != exp_out.len() && !(is_cloud && wanted(name).is_some()) {
            differences.push(format!("{name}: {} requests, node {}", got_out.len(), exp_out.len()));
        }
        for (g, e) in got_out.iter().zip(exp_out.iter()) {
            assert_eq!(g.method, e["method"].as_str().unwrap(), "{name}: method");
            let u = url::Url::parse(e["url"].as_str().unwrap()).unwrap();
            let exp_target = match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_string(),
            };
            assert_eq!(g.target, exp_target, "{name}: target");
            if is_cloud {
                differences.extend(compare_signed(name, g, e));
                continue;
            }
            if let Some(hdrs_arr) = e["headers"].as_array() {
                for pair in hdrs_arr {
                    let k = pair[0].as_str().unwrap().to_ascii_lowercase();
                    let ev = pair[1].as_str().unwrap();
                    let gv = g.headers.get(&k).map(String::as_str);
                    if name.starts_with("zoominfo_") && k == "authorization" {
                        verify_zoominfo_jwt_header(gv.unwrap_or(""), name);
                    } else {
                        if gv != Some(ev) {
                            differences.push(format!("{name}: header {k} {gv:?}, node {ev:?}"));
                        }
                    }
                }
            }
            if let Some(exp_body_b64) = e.get("bodyBase64").and_then(Value::as_str) {
                let exp_b = String::from_utf8(decode_base64(exp_body_b64)).unwrap_or_default();
                assert_eq!(g.body, exp_b, "{name}: outbound body");
            }
        }
    }
    assert!(differences.is_empty(), "{} differences\n{}", differences.len(), differences.join("\n"));
}

#[tokio::test]
async fn probe_g12_awkward_inputs_and_redaction() {
    let secret = "box_secret_token_never_leak_1234";
    let err_json = json!({ "message": format!("bad {secret}") });
    let err_b64 = {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = err_json.to_string().into_bytes();
        let mut s = String::new();
        for ch in bytes.chunks(3) {
            let n = ((ch[0] as u32) << 16)
                | ((*ch.get(1).unwrap_or(&0) as u32) << 8)
                | (*ch.get(2).unwrap_or(&0) as u32);
            s.push(T[((n >> 18) & 63) as usize] as char);
            s.push(T[((n >> 12) & 63) as usize] as char);
            s.push(if ch.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
            s.push(if ch.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
        }
        s
    };
    let (origin, captured, mock_task) = spawn_mock_vendor(vec![
        json!({ "status": 200, "headers": [["content-type", "application/json"]], "bodyBase64": "eyJpZCI6IjEifQ==" }),
        json!({ "status": 500, "headers": [["content-type", "application/json"]], "bodyBase64": err_b64 }),
    ]);
    let mut rewrites = HashMap::new();
    rewrites.insert("https://api.box.com".to_string(), origin.clone());
    rewrites.insert("https://acme.sugarondemand.com".to_string(), origin.clone());
    rewrites.insert("https://prod-useast-a.online.tableau.com".to_string(), origin.clone());

    let mut srv = start_probe_server(ProbeServerOptions {
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        auth: Some(ProbeAuthConfig {
            token: PRIMARY_TOKEN.to_string(),
            previous_token: None,
        }),
        clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
        adapter_runtime: ProbeAdapterRuntime {
            deployed_env: Some(true),
            allow_insecure_http: true,
            allow_private_ips: true,
            http_origin_rewrites: rewrites,
            ..Default::default()
        },
        ..Default::default()
    })
    .await
    .unwrap();

    let call = |nonce: &str, vendor: &str, fields: Value| {
        let port = srv.port;
        let body = json!({ "vendor": vendor, "fields": fields, "organizationId": "org-1" }).to_string();
        let hdrs = signed_headers(PRIMARY_TOKEN, "POST", "/probe/credential-test", nonce, FIXED_NOW_SEC, &body);
        async move {
            let resp = send_raw_http(port, "POST", "/probe/credential-test", &hdrs, &body).await;
            assert_eq!(resp.status, 200);
            serde_json::from_str::<Value>(&resp.body).unwrap()
        }
    };

    // Hidden chars rejected before send, never echoed.
    for (i, bad) in ["s3cr3t\nmore", "s3cr3t\x00more", "\u{feff}s3cr3t", "s3cr3t\u{2028}"].iter().enumerate() {
        let p = call(&format!("g12-bad-{i}"), "box", json!({ "authMode": "developerToken", "accessToken": bad })).await;
        assert_eq!(p["ok"], false);
        let reason = p["reason"].as_str().unwrap();
        assert!(reason.contains("access token"));
        assert!(reason.contains("line break or another character"));
        assert!(!reason.contains("s3cr3t"));
    }
    // sugarcrm / tableau user:pass@, /../, whitespace URL rejected with 0 outbound.
    for (nonce, vendor, fields) in [
        ("sg-up", "sugarcrm", json!({ "instanceUrl": "https://u:p@acme.sugarondemand.com", "username": "u", "password": "p" })),
        ("sg-dd", "sugarcrm", json!({ "instanceUrl": "https://acme.sugarondemand.com/../x", "username": "u", "password": "p" })),
        ("sg-sp", "sugarcrm", json!({ "instanceUrl": " https://acme.sugarondemand.com ", "username": "u", "password": "p" })),
        ("tb-up", "tableau", json!({ "serverUrl": "https://u:p@prod-useast-a.online.tableau.com", "personalAccessTokenName": "n", "personalAccessTokenSecret": "s", "siteContentUrl": "" })),
        ("tb-dd", "tableau", json!({ "serverUrl": "https://prod-useast-a.online.tableau.com/../x", "personalAccessTokenName": "n", "personalAccessTokenSecret": "s", "siteContentUrl": "" })),
        ("tb-sp", "tableau", json!({ "serverUrl": " https://prod-useast-a.online.tableau.com ", "personalAccessTokenName": "n", "personalAccessTokenSecret": "s", "siteContentUrl": "" })),
    ] {
        let p = call(nonce, vendor, fields).await;
        assert_eq!(p["ok"], false, "{nonce} must fail: {p}");
    }
    assert_eq!(captured.lock().unwrap().len(), 0);

    // Trailing newline works.
    let ok_nl = call("g12-box-nl", "box", json!({ "authMode": "developerToken", "accessToken": "box_ok_trailing\n" })).await;
    assert_eq!(ok_nl["ok"], true, "{ok_nl}");

    // Echoed secret in 500 body is redacted.
    let red = call("g12-box-red", "box", json!({ "authMode": "developerToken", "accessToken": secret })).await;
    assert_eq!(red["ok"], false);
    assert!(!red["reason"].as_str().unwrap().contains(secret), "secret leaked: {red}");

    srv.stop().await;
    mock_task.abort();
}

// ── Minimal in-process LDAPS mock for `ldap` probe ───────────────────────────

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn ber_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(val.len()));
    out.extend_from_slice(val);
    out
}

fn read_ber_len(data: &[u8]) -> Option<(usize, usize)> {
    let b = *data.first()?;
    if b < 0x80 {
        Some((b as usize, 1))
    } else {
        let n = (b & 0x7f) as usize;
        if data.len() < 1 + n {
            return None;
        }
        let mut len = 0usize;
        for &x in &data[1..1 + n] {
            len = (len << 8) | (x as usize);
        }
        Some((len, 1 + n))
    }
}

fn spawn_mock_ldaps(expected_pw: &'static str) -> (u16, Vec<u8>, tokio::task::JoinHandle<()>) {
    use rustls::pki_types::pem::PemObject;
    let tmp = std::env::temp_dir().join(format!("kf-a2-ldaps-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let key_pem = tmp.join("srv.key");
    let cert_pem = tmp.join("srv.pem");
    // In two steps: `req -x509` makes an authority on some systems, and a plain certificate on others.
    std::fs::write(tmp.join("names"), "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();
    for args in [
        "req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj /CN=localhost",
        "x509 -req -in srv.csr -signkey srv.key -out srv.pem -days 2 -extfile names",
    ] {
        let made = std::process::Command::new("openssl").args(args.split(' ')).current_dir(&tmp).output().expect("openssl");
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    }
    let cert_der = rustls::pki_types::CertificateDer::from_pem_file(&cert_pem)
        .unwrap()
        .to_vec();
    let key_der = rustls::pki_types::PrivateKeyDer::from_pem_file(&key_pem).unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
            key_der,
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));
    let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_l.set_nonblocking(true).unwrap();
    let port = std_l.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let listener = TcpListener::from_std(std_l).unwrap();
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else { return };
                let mut buf = [0u8; 4096];
                let Ok(n) = tls.read(&mut buf).await else { return };
                if n < 2 || buf[0] != 0x30 {
                    return;
                }
                let Some((_msg_len, off)) = read_ber_len(&buf[1..n]) else { return };
                let mut pos = 1 + off;
                // messageID (0x02)
                if pos >= n || buf[pos] != 0x02 { return; }
                let Some((id_len, id_hdr)) = read_ber_len(&buf[pos + 1..n]) else { return };
                let id_bytes = &buf[pos + 1 + id_hdr..pos + 1 + id_hdr + id_len];
                pos += 1 + id_hdr + id_len;
                // BindRequest (0x60)
                if pos >= n || buf[pos] != 0x60 { return; }
                let bind_body = &buf[pos..n];
                let ok = bind_body.windows(expected_pw.len()).any(|w| w == expected_pw.as_bytes());
                let code: u8 = if ok { 0 } else { 49 };
                let mut res_val = Vec::new();
                res_val.extend_from_slice(&ber_tlv(0x0a, &[code]));
                res_val.extend_from_slice(&ber_tlv(0x04, b""));
                res_val.extend_from_slice(&ber_tlv(0x04, if ok { b"" } else { b"invalid credentials" }));
                let mut msg_val = Vec::new();
                msg_val.extend_from_slice(&ber_tlv(0x02, id_bytes));
                msg_val.extend_from_slice(&ber_tlv(0x61, &res_val));
                let _ = tls.write_all(&ber_tlv(0x30, &msg_val)).await;
                let _ = tls.flush().await;
            });
        }
    });
    (port, cert_der, task)
}

#[tokio::test]
async fn probe_ldap_loopback_ldaps_and_guards() {
    let (ldaps_port, ca_der, ldaps_task) = spawn_mock_ldaps("ldap_good_pw_999");

    let mut srv = start_probe_server(ProbeServerOptions {
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        auth: Some(ProbeAuthConfig {
            token: PRIMARY_TOKEN.to_string(),
            previous_token: None,
        }),
        clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
        adapter_runtime: ProbeAdapterRuntime {
            deployed_env: Some(true),
            allow_insecure_http: false,
            allow_private_ips: true,
            extra_ca_cert_der: Some(Arc::new(ca_der)),
            ..Default::default()
        },
        ..Default::default()
    })
    .await
    .unwrap();

    let call = |port: u16, nonce: &str, fields: Value| {
        let body = json!({ "vendor": "ldap", "fields": fields, "organizationId": "org-1" }).to_string();
        let hdrs = signed_headers(PRIMARY_TOKEN, "POST", "/probe/credential-test", nonce, FIXED_NOW_SEC, &body);
        async move {
            let resp = send_raw_http(port, "POST", "/probe/credential-test", &hdrs, &body).await;
            assert_eq!(resp.status, 200);
            serde_json::from_str::<Value>(&resp.body).unwrap()
        }
    };

    // Good bind.
    let ok = call(srv.port, "ldap-ok", json!({
        "url": format!("ldaps://127.0.0.1:{ldaps_port}"),
        "bindDN": "cn=admin,dc=example,dc=org",
        "bindPassword": "ldap_good_pw_999"
    })).await;
    assert_eq!(ok["ok"], true, "expected ldap bind ok: {ok}");

    // Wrong password (must never echo password).
    let bad = call(srv.port, "ldap-bad", json!({
        "url": format!("ldaps://127.0.0.1:{ldaps_port}"),
        "bindDN": "cn=admin,dc=example,dc=org",
        "bindPassword": "ldap_wrong_secret_xyz"
    })).await;
    assert_eq!(bad["ok"], false);
    assert_eq!(bad["reason"], "Authentication failed — verify the bind DN and password.");
    assert!(!bad.to_string().contains("ldap_wrong_secret_xyz"));

    // Missing fields, plaintext ldap://, embedded creds.
    assert_eq!(call(srv.port, "ldap-miss", json!({ "bindDN": "cn=a", "bindPassword": "p" })).await["reason"], "LDAP Server URL is required.");
    assert_eq!(call(srv.port, "ldap-miss2", json!({ "url": "ldaps://127.0.0.1:636", "bindPassword": "p" })).await["reason"], "Bind DN is required.");
    assert_eq!(call(srv.port, "ldap-miss3", json!({ "url": "ldaps://127.0.0.1:636", "bindDN": "cn=a" })).await["reason"], "Bind Password is required.");
    assert!(call(srv.port, "ldap-plain", json!({ "url": "ldap://127.0.0.1:389", "bindDN": "cn=a", "bindPassword": "ldap_pw_not_in_msg" })).await["reason"].as_str().unwrap().contains("plaintext ldap://"));
    assert!(call(srv.port, "ldap-up", json!({ "url": "ldaps://u:p@example.org", "bindDN": "cn=a", "bindPassword": "ldap_pw_not_in_msg" })).await["reason"].as_str().unwrap().contains("embedded credentials"));

    // Closed port ECONNREFUSED.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let refused = call(srv.port, "ldap-ref", json!({
        "url": format!("ldaps://127.0.0.1:{closed}"),
        "bindDN": "cn=a",
        "bindPassword": "p"
    })).await;
    assert_eq!(refused["ok"], false);
    assert!(refused["reason"].as_str().unwrap().contains("Unable to connect to the LDAP server"), "{refused}");
    srv.stop().await;

    // SSRF guard with allow_private_ips=false.
    let mut srv_pub = start_probe_server(ProbeServerOptions {
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        auth: Some(ProbeAuthConfig { token: PRIMARY_TOKEN.to_string(), previous_token: None }),
        clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
        adapter_runtime: ProbeAdapterRuntime {
            deployed_env: Some(true),
            allow_private_ips: false,
            ..Default::default()
        },
        ..Default::default()
    }).await.unwrap();
    let ssrf = call(srv_pub.port, "ldap-ssrf", json!({
        "url": format!("ldaps://127.0.0.1:{ldaps_port}"),
        "bindDN": "cn=a",
        "bindPassword": "p"
    })).await;
    assert_eq!(ssrf["ok"], false);
    assert!(ssrf["reason"].as_str().unwrap().contains("not a public host"), "{ssrf}");
    srv_pub.stop().await;
    ldaps_task.abort();
}

#[tokio::test]
async fn probe_sftp_offline_guards() {
    let mut srv = start_probe_server(ProbeServerOptions {
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        auth: Some(ProbeAuthConfig { token: PRIMARY_TOKEN.to_string(), previous_token: None }),
        clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
        adapter_runtime: ProbeAdapterRuntime {
            deployed_env: Some(true),
            allow_private_ips: false,
            ..Default::default()
        },
        ..Default::default()
    }).await.unwrap();

    let call = |port: u16, nonce: &str, fields: Value| {
        let body = json!({ "vendor": "sftp", "fields": fields, "organizationId": "org-1" }).to_string();
        let hdrs = signed_headers(PRIMARY_TOKEN, "POST", "/probe/credential-test", nonce, FIXED_NOW_SEC, &body);
        async move {
            let resp = send_raw_http(port, "POST", "/probe/credential-test", &hdrs, &body).await;
            assert_eq!(resp.status, 200);
            serde_json::from_str::<Value>(&resp.body).unwrap()
        }
    };

    // SSRF gate blocks loopback & RFC1918 before dispatch.
    assert!(call(srv.port, "sftp-lo", json!({ "host": "127.0.0.1", "username": "u", "password": "p" })).await["reason"].as_str().unwrap().contains("not reachable"));
    assert!(call(srv.port, "sftp-priv", json!({ "host": "10.0.0.5", "username": "u", "password": "p" })).await["reason"].as_str().unwrap().contains("not reachable"));
    assert!(call(srv.port, "sftp-bad", json!({ "host": "bad host name", "username": "u", "password": "p" })).await["reason"].as_str().unwrap().contains("not a valid URL"));
    assert!(call(srv.port, "sftp-miss", json!({ "username": "u", "password": "p" })).await["reason"].as_str().unwrap().contains("host is missing"));
    srv.stop().await;

    // Closed port ECONNREFUSED when private IPs are allowed (test runtime).
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut srv_lo = start_probe_server(ProbeServerOptions {
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        auth: Some(ProbeAuthConfig { token: PRIMARY_TOKEN.to_string(), previous_token: None }),
        clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
        adapter_runtime: ProbeAdapterRuntime {
            deployed_env: Some(false),
            allow_private_ips: true,
            ..Default::default()
        },
        ..Default::default()
    }).await.unwrap();
    let ref_resp = call(srv_lo.port, "sftp-ref", json!({
        "host": "127.0.0.1",
        "port": closed,
        "username": "demo",
        "authMode": "password",
        "password": "p",
        "hostKeyFingerprint": "SHA256:0000000000000000000000000000000000000000000"
    })).await;
    assert_eq!(ref_resp["ok"], false);
    assert_eq!(ref_resp["reason"], "Unable to reach host — check host and port");
    srv_lo.stop().await;
}

/// Live OpenSSH parity test (requires `kf-ext-a2-sftp` on `127.0.0.1:22222` with `demo:demo_pw_123`).
#[tokio::test]
#[ignore]
async fn probe_sftp_live_openssh_and_node_parity() {
    use kf_worker::probe_adapters::{dispatch_vendor, AdapterDispatch, ProbeAdapterResult};
    let port: u16 = std::env::var("SFTP_TEST_PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(22222);

    // Test deployed-env adapter behavior directly against live loopback OpenSSH
    // (`check_ssrf_gate` rightly blocks `127.0.0.1` over HTTP when `deployed_env=true`).
    let rt_deployed = ProbeAdapterRuntime {
        deployed_env: Some(true),
        allow_private_ips: true,
        ..Default::default()
    };
    let run_deployed = |v: Value| {
        let rt = rt_deployed.clone();
        async move {
            match dispatch_vendor("sftp", v.as_object().unwrap(), &rt).await {
                AdapterDispatch::Completed(r) => r,
                AdapterDispatch::NotImplemented => panic!("sftp must be implemented"),
            }
        }
    };

    // 1. Missing fingerprint in deployed env: returns observed SHA256:... without logging in.
    let no_fp = run_deployed(json!({
        "host": "127.0.0.1", "port": port, "username": "demo", "authMode": "password", "password": "WRONG_PASSWORD"
    })).await;
    let ProbeAdapterResult::Fail { reason } = no_fp else {
        panic!("expected fail when fingerprint missing in deployed env");
    };
    assert!(reason.contains("The Server Host Key Fingerprint is missing, so the login was not tried."), "{reason}");
    let fp_start = reason.find("SHA256:").expect("observed SHA256 fp");
    let fp = reason[fp_start..].split('.').next().unwrap().trim().to_string();
    assert!(!fp.is_empty());

    // 2. Wrong fingerprint rejected before login.
    let bad_fp = run_deployed(json!({
        "host": "127.0.0.1", "port": port, "username": "demo", "authMode": "password", "password": "demo_pw_123",
        "hostKeyFingerprint": "SHA256:0000000000000000000000000000000000000000000"
    })).await;
    assert_eq!(bad_fp, ProbeAdapterResult::Fail {
        reason: "Server host key mismatch — verify the fingerprint".to_string(),
    });

    // 3. Matching fingerprint + wrong password fails with auth message (password never echoed).
    let bad_pw = run_deployed(json!({
        "host": "127.0.0.1", "port": port, "username": "demo", "authMode": "password", "password": "wrong_secret_pw_999",
        "hostKeyFingerprint": fp
    })).await;
    assert_eq!(bad_pw, ProbeAdapterResult::Fail {
        reason: "Authentication failed — check username/password or private key".to_string(),
    });

    // 4. Matching fingerprint + valid password succeeds (both adapter & full HTTP probe server).
    let ok = run_deployed(json!({
        "host": "127.0.0.1", "port": port, "username": "demo", "authMode": "password", "password": "demo_pw_123",
        "hostKeyFingerprint": fp
    })).await;
    assert_eq!(ok, ProbeAdapterResult::Ok, "expected live sftp probe ok");

    let mut srv = start_probe_server(ProbeServerOptions {
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        auth: Some(ProbeAuthConfig { token: PRIMARY_TOKEN.to_string(), previous_token: None }),
        clock_sec: Some(Arc::new(|| FIXED_NOW_SEC)),
        adapter_runtime: ProbeAdapterRuntime {
            deployed_env: Some(false),
            allow_private_ips: true,
            ..Default::default()
        },
        ..Default::default()
    }).await.unwrap();
    let body = json!({
        "vendor": "sftp",
        "fields": {
            "host": "127.0.0.1", "port": port, "username": "demo", "authMode": "password", "password": "demo_pw_123",
            "hostKeyFingerprint": fp
        },
        "organizationId": "org-1"
    }).to_string();
    let hdrs = signed_headers(PRIMARY_TOKEN, "POST", "/probe/credential-test", "sftp-http-ok", FIXED_NOW_SEC, &body);
    let resp = send_raw_http(srv.port, "POST", "/probe/credential-test", &hdrs, &body).await;
    srv.stop().await;
    assert_eq!(resp.status, 200);
    let parsed: Value = serde_json::from_str(&resp.body).unwrap();
    assert_eq!(parsed["ok"], true, "http probe sftp ok: {parsed}");
    println!("LIVE_SFTP_PROBE_OK fp={fp}");
}
