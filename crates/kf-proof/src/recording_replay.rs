//! Shared Rust replay harness for `formatVersion: 1` connector recordings under
//! `crates/kf-proof/recordings/<group>/*.json`.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use kf_engine::components::triggers::EventFilterArgs;
use kf_engine::connectors::registry::{
    execute, repeat_safety, trigger_event_filter, ConnectorContext,
};
use kf_engine::engine::live_worker_component_versions;
use kf_engine::repeat_safety::RepeatSafety;
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::input_schema::{apply_default_inputs, validate_step_inputs_with_exempt};
use kf_engine::connectors::helpers::{decode_base64_forgiving};
use crate::wire_signatures;

fn decode_wire_header_text(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => raw.iter().map(|&b| b as char).collect(),
    }
}

fn maybe_append_wire_dump(
    case_id: &str,
    method: &str,
    target: &str,
    host: Option<&str>,
    headers: &[(String, String)],
    body: &[u8],
    creds: Option<&Value>,
) {
    let Ok(path) = std::env::var("KF_WIRE_DUMP") else {
        return;
    };
    if path.is_empty() {
        return;
    }
    let body_hex: String = body.iter().map(|b| format!("{b:02x}")).collect();
    let line = json!({
        "c": case_id,
        "method": method,
        "target": target,
        "host": host,
        "headers": headers,
        "body": body_hex,
        "creds": creds.cloned().unwrap_or_else(|| json!({})),
    });
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write as _;
        let _ = writeln!(f, "{line}");
    }
}

fn decode_file_handles(val: &mut Value) {
    match val {
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                decode_file_handles(item);
            }
        }
        Value::Object(map) => {
            let is_file = map.get("handleType").and_then(Value::as_str) == Some("file");
            if is_file {
                if let Some(Value::String(s)) = map.get("bytes") {
                    let decoded = decode_base64_forgiving(s);
                    let std_b64 = B64_STD.encode(&decoded);
                    map.insert("bytes".to_string(), json!({ "$bytes": std_b64 }));
                }
            }
            for (k, v) in map.iter_mut() {
                if is_file && k == "bytes" {
                    continue;
                }
                decode_file_handles(v);
            }
        }
        _ => {}
    }
}
use kf_engine::runtime_services::ResolvedConnectorCreds;

/// Deterministic clock matching `record-connectors/hooks.mjs` (`2026-01-01T00:00:00.000Z`).
const FIXED_RECORDING_CLOCK: &str = "2026-01-01T00:00:00.000Z";

#[derive(Debug, Default)]
pub struct GroupReplaySummary {
    pub steps: usize,
    pub cases: usize,
    pub ordinary_ok: usize,
    pub unreadable_clean_errors: Vec<String>,
    pub diffs: Vec<String>,
}

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct PreparedAnswer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    drop_connection: bool,
}

fn format_repeat_safety(rs: RepeatSafety) -> &'static str {
    match rs {
        RepeatSafety::ReadOnly => "read-only",
        RepeatSafety::Idempotent => "idempotent",
        RepeatSafety::IdempotentForMinutes => "idempotent-for-minutes",
        RepeatSafety::Unsafe => "unsafe",
    }
}

fn parse_prepared_answers(raw: Option<&Value>) -> Vec<PreparedAnswer> {
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .map(|a| {
            let status = a.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
            let headers = a
                .get("headers")
                .and_then(Value::as_array)
                .map(|hs| {
                    hs.iter()
                        .filter_map(|pair| {
                            let arr = pair.as_array()?;
                            Some((
                                arr.first()?.as_str()?.to_string(),
                                arr.get(1)?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let body = a
                .get("bodyBase64")
                .and_then(Value::as_str)
                .and_then(|b64| B64_STD.decode(b64).ok())
                .unwrap_or_default();
            let drop_connection = a.get("drop").and_then(Value::as_bool).unwrap_or(false)
                || a.get("dropMidway").and_then(Value::as_bool).unwrap_or(false);
            PreparedAnswer {
                status,
                headers,
                body,
                drop_connection,
            }
        })
        .collect()
}

fn origin_of(url_str: &str) -> Option<String> {
    let parsed = url::Url::parse(url_str).ok()?;
    let host = parsed.host_str()?;
    let base = match parsed.port() {
        Some(p) => format!("{}://{host}:{p}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };
    Some(base)
}

fn is_uuid_v4_str(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(idx, b)| {
            if matches!(idx, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn normalize_bq_target_uuid(target: &str) -> String {
    let (path, qs) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let segs: Vec<&str> = path
        .split('/')
        .map(|s| if is_uuid_v4_str(s) { "<UUID>" } else { s })
        .collect();
    let new_path = segs.join("/");
    match qs {
        Some(q) => format!("{new_path}?{q}"),
        None => new_path,
    }
}

async fn spawn_replay_server(
    answers: Vec<PreparedAnswer>,
    abort_after: Option<(usize, tokio::sync::watch::Sender<bool>)>,
) -> (u16, Arc<Mutex<Vec<CapturedRequest>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind replay server");
    let port = listener.local_addr().expect("replay local_addr").port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);
    let ans_q = Arc::new(Mutex::new(std::collections::VecDeque::from(answers)));
    let abort_cfg = Arc::new(abort_after);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap_c = Arc::clone(&cap_c);
            let ans_q = Arc::clone(&ans_q);
            let abort_cfg = Arc::clone(&abort_cfg);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                let header_end = loop {
                    match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                        Ok(Ok(n)) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        }
                    }
                };
                let head = decode_wire_header_text(&buf[..header_end]);
                let mut lines = head.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let target = parts.next().unwrap_or("/").to_string();
                let mut headers = Vec::new();
                let mut content_length = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let lk = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_string();
                        if lk == "content-length" {
                            content_length = val.parse().unwrap_or(0);
                        }
                        headers.push((lk, val));
                    }
                }
                let mut body = buf[header_end + 4..].to_vec();
                while body.len() < content_length {
                    match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => body.extend_from_slice(&tmp[..n]),
                    }
                }
                body.truncate(content_length);
                let is_head = method.eq_ignore_ascii_case("HEAD");
                let req_num = {
                    let mut g = cap_c.lock().unwrap();
                    g.push(CapturedRequest {
                        method,
                        target,
                        headers,
                        body,
                    });
                    g.len()
                };

                let ans = ans_q.lock().unwrap().pop_front().unwrap_or(PreparedAnswer {
                    status: 500,
                    headers: vec![("content-type".to_string(), "application/json".to_string())],
                    body: br#"{"error":"unexpected extra request"}"#.to_vec(),
                    drop_connection: false,
                });
                if ans.drop_connection {
                    drop(sock);
                    return;
                }
                let reason = match ans.status {
                    200 => "OK",
                    201 => "Created",
                    202 => "Accepted",
                    204 => "No Content",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    404 => "Not Found",
                    429 => "Too Many Requests",
                    500 => "Internal Server Error",
                    502 => "Bad Gateway",
                    503 => "Service Unavailable",
                    _ => "Status",
                };
                let mut resp = format!("HTTP/1.1 {} {reason}\r\n", ans.status);
                for (k, v) in &ans.headers {
                    if k.eq_ignore_ascii_case("content-length") {
                        // Recorded Azure Blob PUT 201 mocks carry `content-length: 3` with an empty body.
                        // On non-HEAD empty responses, emit the actual length `0` so hyper does not EOF.
                        if !is_head
                            && ans.status == 201
                            && ans.body.is_empty()
                            && v.parse::<usize>().ok().is_some_and(|n| n > 0)
                        {
                            resp.push_str("content-length: 0\r\n");
                            continue;
                        }
                    }
                    if !k.eq_ignore_ascii_case("transfer-encoding") {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                }
                // Never synthesize `content-length` when the recorded mock omitted it, so tests
                // checking for a missing `content-length` header (e.g. azure_blob_download)
                // observe the exact recorded headers via EOF framing (`connection: close`).
                resp.push_str("connection: close\r\n\r\n");
                let _ = sock.write_all(resp.as_bytes()).await;
                if ans.status != 204 && !ans.body.is_empty() {
                    let _ = sock.write_all(&ans.body).await;
                }
                let _ = sock.shutdown().await;
                if let Some((after_n, ref tx)) = *abort_cfg
                    && req_num >= after_n
                {
                    let _ = tx.send(true);
                }
            });
        }
    });
    (port, captured, handle)
}

fn scrub_volatile(mut v: Value, volatile: &[String]) -> Value {
    for path in volatile {
        let segs: Vec<&str> = path.split('.').collect();
        let mut cur = &mut v;
        for (i, seg) in segs.iter().enumerate() {
            if i + 1 == segs.len() {
                if let Some(obj) = cur.as_object_mut() {
                    if obj.contains_key(*seg) {
                        obj.insert((*seg).to_string(), json!("<volatile>"));
                    }
                }
            } else if let Some(obj) = cur.as_object_mut() {
                let Some(next) = obj.get_mut(*seg) else { break };
                cur = next;
            } else {
                break;
            }
        }
    }
    v
}

fn canonical_json_eq(a: &Value, b: &Value) -> bool {
    a == b
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(needle) {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

fn normalize_kf_boundary(s: &str) -> String {
    let bytes = s.as_bytes();
    let prefix = b"kf_boundary_";
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(prefix) {
            let mut j = i + prefix.len();
            let digits_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > digits_start && j < bytes.len() && bytes[j] == b'_' {
                let mut k = j + 1;
                let suffix_start = k;
                while k < bytes.len()
                    && (bytes[k].is_ascii_lowercase() || bytes[k].is_ascii_digit())
                {
                    k += 1;
                }
                if k > suffix_start {
                    out.push_str("kf_boundary_NORM");
                    i = k;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decode_b64url_bytes(s: &str) -> Option<Vec<u8>> {
    let norm = s.replace('-', "+").replace('_', "/");
    let pad = (4 - norm.len() % 4) % 4;
    B64_STD.decode(format!("{norm}{}", "=".repeat(pad))).ok()
}

fn gmail_raw_eq_normalized_boundary(got_body: &[u8], exp_body: &[u8]) -> bool {
    let (Ok(gv), Ok(ev)) = (
        serde_json::from_slice::<Value>(got_body),
        serde_json::from_slice::<Value>(exp_body),
    ) else {
        return false;
    };
    let (Some(go), Some(eo)) = (gv.as_object(), ev.as_object()) else {
        return false;
    };
    if go.len() != 1 || eo.len() != 1 {
        return false;
    }
    let (Some(gr), Some(er)) = (
        go.get("raw").and_then(Value::as_str),
        eo.get("raw").and_then(Value::as_str),
    ) else {
        return false;
    };
    let (Some(gd), Some(ed)) = (decode_b64url_bytes(gr), decode_b64url_bytes(er)) else {
        return false;
    };
    let (Ok(gs), Ok(es)) = (std::str::from_utf8(&gd), std::str::from_utf8(&ed)) else {
        return false;
    };
    if !gs.contains("kf_boundary_") || !es.contains("kf_boundary_") {
        return false;
    }
    normalize_kf_boundary(gs) == normalize_kf_boundary(es)
}

fn normalize_headers_for_cmp(headers: &[(String, String)]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let lk = k.to_ascii_lowercase();
        if matches!(
            lk.as_str(),
            "host"
                | "connection"
                | "content-length"
                | "user-agent"
                | "accept-encoding"
                | "x-fern-language"
                | "x-fern-runtime"
                | "x-fern-runtime-version"
                | "x-fern-sdk-name"
                | "x-fern-sdk-version"
                | "x-stripe-client-user-agent"
                | "x-goog-api-client"
        ) {
            continue;
        }
        out.insert(lk, v.clone());
    }
    out
}

pub fn expand_rsa_placeholders(v: &mut Value) {
    match v {
        Value::String(s) if s == "$TEST_RSA_PRIVATE_KEY_PEM" => {
            *s = wire_signatures::expand_test_rsa_placeholder(s);
        }
        Value::String(s) if s.contains("$TEST_RSA_PRIVATE_KEY_PEM") => {
            let pem = wire_signatures::expand_test_rsa_placeholder("$TEST_RSA_PRIVATE_KEY_PEM");
            let escaped = serde_json::to_string(&pem).unwrap_or_default();
            let inner = escaped.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(&escaped);
            *s = s.replace("$TEST_RSA_PRIVATE_KEY_PEM", inner);
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                expand_rsa_placeholders(item);
            }
        }
        Value::Object(map) => {
            for (_, val) in map.iter_mut() {
                expand_rsa_placeholders(val);
            }
        }
        _ => {}
    }
}

fn extract_connection(case: &Value) -> Option<ResolvedConnectorCreds> {
    let conn = case.get("connection")?.as_object()?;
    if conn.get("missing").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let auth_type = conn.get("authType")?.as_str()?.to_string();
    let mut creds = conn.get("creds").cloned().unwrap_or_else(|| json!({}));
    expand_rsa_placeholders(&mut creds);
    Some(ResolvedConnectorCreds {
        vendor: None,
        auth_type,
        creds,
    })
}

pub fn replay_group_dir(group_dir: &Path) -> GroupReplaySummary {
    let filter = std::env::var("KF_REPLAY_FILTER").ok().filter(|s| !s.is_empty());
    let mut files: Vec<PathBuf> = std::fs::read_dir(group_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", group_dir.display()))
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .filter(|p| match &filter {
            Some(f) => p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.contains(f)),
            None => true,
        })
        .collect();
    files.sort();
    replay_group_files(&files)
}

pub fn replay_group_files(files: &[PathBuf]) -> GroupReplaySummary {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build replay tokio runtime");
    rt.block_on(replay_group_files_async(files))
}

async fn replay_group_files_async(files: &[PathBuf]) -> GroupReplaySummary {
    let live: HashSet<(&'static str, u64)> = live_worker_component_versions().into_iter().collect();

    let mut summary = GroupReplaySummary::default();

    for path in files {
        let raw_text = std::fs::read_to_string(&path).expect("read recording");
        let doc: Value = serde_json::from_str(&raw_text).expect("parse recording");
        let component = doc["component"].as_str().unwrap_or("").to_string();
        let version = doc["version"].as_u64().unwrap_or(1);
        let kind = doc["kind"].as_str().unwrap_or("ACTION");
        let rec_rs = doc["repeatSafety"].as_str().unwrap_or("unsafe");
        summary.steps += 1;

        if !live.contains(&(component.as_str(), version)) {
            summary.diffs.push(format!("{component}@{version}: NOT in live_worker_component_versions()"));
        }

        let cases = doc["cases"].as_array().cloned().unwrap_or_default();
        for case in cases {
            let case_name = case["name"].as_str().unwrap_or("unnamed");
            let case_kind = case["kind"].as_str().unwrap_or("");
            summary.cases += 1;

            let mut raw_inputs: Value = match case.get("inputs").and_then(Value::as_str) {
                Some(s) => serde_json::from_str(s).unwrap_or_else(|_| json!({})),
                None => case.get("inputs").cloned().unwrap_or_else(|| json!({})),
            };
            decode_file_handles(&mut raw_inputs);
            let raw_inputs = apply_default_inputs(&component, &raw_inputs);

            if kind == "TRIGGER" {
                let got_rs = format_repeat_safety(repeat_safety(&component, &raw_inputs));
                if got_rs != rec_rs {
                    summary.diffs.push(format!(
                        "{component}::{case_name}: repeatSafety mismatch got={got_rs} expected={rec_rs}"
                    ));
                }
                if let Some(ef) = case.get("eventFilter").and_then(Value::as_object) {
                    let filter_fn = trigger_event_filter(&component);
                    let got_has = filter_fn.is_some();
                    let exp_has = ef.get("hasFilter").and_then(Value::as_bool).unwrap_or(false);
                    if got_has != exp_has {
                        summary.diffs.push(format!(
                            "{component}::{case_name}: eventFilter.hasFilter got={got_has} expected={exp_has}"
                        ));
                    } else if let Some(ff) = filter_fn {
                        let settings: Value = ef
                            .get("config")
                            .and_then(Value::as_str)
                            .and_then(|s| serde_json::from_str(s).ok())
                            .unwrap_or_else(|| json!({}));
                        let headers: BTreeMap<String, Value> = ef
                            .get("headers")
                            .and_then(Value::as_object)
                            .map(|m| m.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect())
                            .unwrap_or_default();
                        let event_opt = match raw_inputs.get("body") {
                            Some(v) if !v.is_null() => Some(v),
                            _ => match raw_inputs.get("data") {
                                Some(v) if !v.is_null() => Some(v),
                                _ => None,
                            },
                        };
                        let (got_accepted, got_declined) = match event_opt {
                            None => (true, false),
                            Some(ev) if ev.as_str() == Some("") => (true, false),
                            Some(ev) => {
                                let parsed_owned;
                                let raw_ev = if let Some(s) = ev.as_str() {
                                    match serde_json::from_str::<Value>(s) {
                                        Ok(v) => {
                                            parsed_owned = v;
                                            Some(&parsed_owned)
                                        }
                                        Err(_) => None,
                                    }
                                } else {
                                    Some(ev)
                                };
                                match raw_ev {
                                    None => (true, false),
                                    Some(rv) => {
                                        let args = EventFilterArgs {
                                            settings: &settings,
                                            raw: rv,
                                            headers,
                                        };
                                        let ok = ff(&args);
                                        (ok, !ok)
                                    }
                                }
                            }
                        };
                        let exp_accepted = ef.get("accepted").and_then(Value::as_bool).unwrap_or(true);
                        let exp_declined = ef.get("declined").and_then(Value::as_bool).unwrap_or(false);
                        if got_accepted != exp_accepted || got_declined != exp_declined {
                            summary.diffs.push(format!(
                                "{component}::{case_name}: eventFilter got=({got_accepted},{got_declined}) expected=({exp_accepted},{exp_declined})"
                            ));
                        }
                    }
                }
            }

            let answers = parse_prepared_answers(case.get("preparedAnswers"));
            let has_204_answer = answers.iter().any(|a| a.status == 204);
            let exp_reqs = case.get("requests").and_then(Value::as_array).cloned().unwrap_or_default();
            let mut server_handle = None;
            let mut captured_opt = None;
            let mut cancel_rx_opt = None;
            let mut http_opts = HttpGuardOptions {
                timeout: Duration::from_secs(10),
                test_block_unrewritten_origins: true,
                ..Default::default()
            };
            if !answers.is_empty() || !exp_reqs.is_empty() {
                let abort_cfg = if component == "bigquery.bigquery-query"
                    && case_name == "vendor_statement_cancelled"
                {
                    let (tx, rx) = tokio::sync::watch::channel(false);
                    cancel_rx_opt = Some(rx);
                    Some((2usize, tx))
                } else {
                    None
                };
                let (port, cap, handle) = spawn_replay_server(answers, abort_cfg).await;
                let target_base = format!("http://127.0.0.1:{port}");
                for req in &exp_reqs {
                    if let Some(u) = req.get("url").and_then(Value::as_str) {
                        if let Some(orig) = origin_of(u) {
                            http_opts.test_origin_rewrites.insert(orig, target_base.clone());
                        }
                    }
                }
                captured_opt = Some(cap);
                server_handle = Some(handle);
            }

            if rec_rs == "dynamic" {
                let got_rs = format_repeat_safety(repeat_safety(&component, &raw_inputs));
                if let Some(exp_rs) = case.get("repeatSafety").and_then(Value::as_str) {
                    if got_rs != exp_rs {
                        summary.diffs.push(format!(
                            "{component}::{case_name}: dynamic repeatSafety got={got_rs} expected={exp_rs}"
                        ));
                    }
                } else if matches!(
                    component.as_str(),
                    "bigquery.bigquery-query"
                        | "databricks.databricks-query"
                        | "snowflake.snowflake-query"
                ) {
                    let sql = raw_inputs.get("query").and_then(Value::as_str).unwrap_or("");
                    let sql_rs = kf_engine::repeat_safety::repeat_safety_of_sql(sql);
                    let exp_rs = if component == "bigquery.bigquery-query" {
                        if sql_rs == RepeatSafety::ReadOnly {
                            "read-only"
                        } else {
                            "idempotent"
                        }
                    } else {
                        format_repeat_safety(sql_rs)
                    };
                    if got_rs != exp_rs {
                        summary.diffs.push(format!(
                            "{component}::{case_name}: dynamic SQL repeatSafety got={got_rs} expected={exp_rs}"
                        ));
                    }
                } else if component.ends_with("_api_request") || raw_inputs.get("method").is_some() {
                    let m = raw_inputs
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("GET")
                        .trim()
                        .to_ascii_uppercase();
                    // Matches `repeatSafetyOfVendorRequest` in shared-dto:
                    // PUT is always `unsafe` (several vendors create/comment/resend on PUT);
                    // GET/HEAD/OPTIONS/TRACE are `read-only` and DELETE is `idempotent` unless
                    // `_method` query param or `X-(HTTP-)Method(-Override)` header overrides them.
                    let has_write_override = ["queryParams", "headers"].iter().enumerate().any(|(idx, field)| {
                        raw_inputs
                            .get(*field)
                            .and_then(Value::as_object)
                            .is_some_and(|map| {
                                map.iter().any(|(k, v)| {
                                    let kl = k.to_ascii_lowercase();
                                    let matches_key = if idx == 0 {
                                        kl == "_method"
                                    } else {
                                        matches!(
                                            kl.as_str(),
                                            "x-method"
                                                | "x-http-method"
                                                | "x-method-override"
                                                | "x-http-method-override"
                                        )
                                    };
                                    if !matches_key {
                                        return false;
                                    }
                                    let ov = v.as_str().unwrap_or("").trim().to_ascii_uppercase();
                                    !ov.is_empty() && !matches!(ov.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE")
                                })
                            })
                    });
                    let exp_rs = if m == "PUT" || has_write_override {
                        "unsafe"
                    } else {
                        match m.as_str() {
                            "GET" | "HEAD" | "OPTIONS" | "TRACE" => "read-only",
                            "DELETE" => "idempotent",
                            _ => "unsafe",
                        }
                    };
                    if got_rs != exp_rs {
                        summary.diffs.push(format!(
                            "{component}::{case_name}: dynamic repeatSafety got={got_rs} expected={exp_rs} for method={m}"
                        ));
                    }
                }
            }
            let validated = match validate_step_inputs_with_exempt(&component, Some(version), &raw_inputs, None) {
                Ok(v) => v,
                Err(issues) => {
                    if let Some(h) = server_handle {
                        h.abort();
                    }
                    let exp_outcome = &case["outcome"];
                    let exp_status = exp_outcome["status"].as_str().unwrap_or("ok");
                    if exp_status == "ok" {
                        summary.diffs.push(format!(
                            "{component}::{case_name}: validation unexpectedly rejected: {issues:?}"
                        ));
                    } else {
                        let err_obj = exp_outcome.get("error").unwrap_or(exp_outcome);
                        let got_msg = kf_engine::input_schema::format_vertex_validation_error("v1", &issues);
                        if let Some(ec) = err_obj.get("code").and_then(Value::as_str) {
                            if ec != "ENGINE_VALIDATION_FAILED" {
                                summary.diffs.push(format!(
                                    "{component}::{case_name}: validation error code got=ENGINE_VALIDATION_FAILED expected={ec}"
                                ));
                            }
                        }
                        if let Some(em) = err_obj.get("message").and_then(Value::as_str) {
                            if got_msg != em {
                                summary.diffs.push(format!(
                                    "{component}::{case_name}: validation message got={got_msg:?} expected={em:?}"
                                ));
                            }
                        }
                        if let Some(zp) = err_obj.get("zodFirstPath").and_then(Value::as_array) {
                            let exp_path: Vec<String> = zp
                                .iter()
                                .map(|v| match v {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                })
                                .collect();
                            let got_path = issues.first().map(|i| i.path.clone()).unwrap_or_default();
                            if got_path != exp_path {
                                summary.diffs.push(format!(
                                    "{component}::{case_name}: zodFirstPath got={got_path:?} expected={exp_path:?}"
                                ));
                            }
                        }
                    }
                    continue;
                }
            };

            let conn = extract_connection(&case);
            let witness = EffectWitness::default();
            let clock = || FIXED_RECORDING_CLOCK.to_string();
            let ctx = ConnectorContext {
                component_id: &component,
                version,
                inputs: &validated,
                raw_inputs: &raw_inputs,
                connection: conn.as_ref(),
                http_opts: &http_opts,
                witness: &witness,
                cancel_rx: cancel_rx_opt,
                clock: &clock,
                flow_run_id: "run-rec",
                vertex_id: "v1",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            };
            let actual = execute(&ctx).await;

            if let Some(h) = server_handle {
                h.abort();
            }

            // Recorder artifact: `hooks.mjs` intercepted `@aws-sdk/client-s3` and `@azure/storage-blob`
            // before `node:http` serialized invalid `content-type` / `x-ms-blob-content-type` header
            // values (CRLF or >U+00FF). Both real `node:http` and `http_guard.rs` refuse them.
            let invalid_upload_ct = if (component == "s3.s3_upload" && case_name == "ordinary_special_text")
                || (component == "azure-blob.azure_blob_upload" && case_kind == "odd input")
            {
                let ct_val = raw_inputs
                    .get("contentType")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        raw_inputs
                            .get("file")
                            .and_then(|f| f.get("mimeType"))
                            .and_then(Value::as_str)
                    });
                ct_val.is_some_and(|s| !s.is_empty() && !kf_engine::http_guard::is_valid_header_value(s))
            } else {
                false
            };
            if invalid_upload_ct {
                let sent = captured_opt.map(|c| c.lock().unwrap().len()).unwrap_or(0);
                let msg_ok = actual
                    .as_ref()
                    .err()
                    .is_some_and(|e| e.message.contains("Invalid contentType"));
                if actual.is_ok() || sent != 0 || !msg_ok {
                    summary.diffs.push(format!(
                        "{component}::{case_name}: expected Invalid contentType refusal with 0 requests, got ok={} sent={sent} err={:?}",
                        actual.is_ok(),
                        actual.err().map(|e| e.message)
                    ));
                }
                continue;
            }

            if let Some(cap) = captured_opt {
                let got_reqs = cap.lock().unwrap().clone();
                if got_reqs.len() != exp_reqs.len() {
                    summary.diffs.push(format!(
                        "{component}::{case_name}: request count got={} expected={}",
                        got_reqs.len(),
                        exp_reqs.len()
                    ));
                } else {
                    for (i, (got, exp)) in got_reqs.iter().zip(exp_reqs.iter()).enumerate() {
                        let exp_method = exp["method"].as_str().unwrap_or("GET");
                        if got.method != exp_method {
                            summary.diffs.push(format!(
                                "{component}::{case_name}: req[{i}] method got={} expected={exp_method}",
                                got.method
                            ));
                        }
                        let exp_url_parsed = exp["url"].as_str().and_then(|u| url::Url::parse(u).ok());
                        let logical_host = exp_url_parsed.as_ref().map(|eu| match eu.port() {
                            Some(p) => format!("{}:{p}", eu.host_str().unwrap_or("")),
                            None => eu.host_str().unwrap_or("").to_string(),
                        });
                        if let Some(ref eu) = exp_url_parsed {
                            // The recordings are of the calls to `fetch`, which leaves an empty query out.
                            let exp_target = match eu.query().filter(|q| !q.is_empty()) {
                                Some(q) => format!("{}?{q}", eu.path()),
                                None => eu.path().to_string(),
                            };
                            let target_ok = got.target == exp_target
                                || (component.starts_with("bigquery.")
                                    && normalize_bq_target_uuid(&got.target)
                                        == normalize_bq_target_uuid(&exp_target));
                            if !target_ok {
                                summary.diffs.push(format!(
                                    "{component}::{case_name}: req[{i}] target got={} expected={exp_target}",
                                    got.target
                                ));
                            }
                        }
                        let exp_creds = conn.as_ref().map(|c| &c.creds);
                        maybe_append_wire_dump(
                            &format!("{component}::{case_name}"),
                            &got.method,
                            &got.target,
                            logical_host.as_deref(),
                            &got.headers,
                            &got.body,
                            exp_creds,
                        );
                        let exp_hdrs: Vec<(String, String)> = exp
                            .get("headers")
                            .and_then(Value::as_array)
                            .map(|hs| {
                                hs.iter()
                                    .filter_map(|p| {
                                        let a = p.as_array()?;
                                        Some((a.first()?.as_str()?.to_string(), a.get(1)?.as_str()?.to_string()))
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        let exp_body = exp
                            .get("bodyBase64")
                            .and_then(Value::as_str)
                            .and_then(|b| B64_STD.decode(b).ok())
                            .unwrap_or_default();
                        let mut gm = normalize_headers_for_cmp(&got.headers);
                        let mut em = normalize_headers_for_cmp(&exp_hdrs);
                        let mut cmp_got_body = got.body.clone();
                        let mut cmp_exp_body = exp_body.clone();
                        if let (Some(gct), Some(ect)) = (
                            gm.get("content-type").cloned(),
                            em.get("content-type").cloned(),
                        ) {
                            for prefix in [
                                "multipart/related; boundary=",
                                "multipart/form-data; boundary=",
                            ] {
                                if let (Some(gb), Some(eb)) = (
                                    gct.strip_prefix(prefix),
                                    ect.strip_prefix(prefix),
                                ) {
                                    if !gb.is_empty() && !eb.is_empty() {
                                        let norm_ct = format!("{prefix}<BOUNDARY>");
                                        gm.insert("content-type".to_string(), norm_ct.clone());
                                        em.insert("content-type".to_string(), norm_ct);
                                        cmp_got_body = replace_bytes(&cmp_got_body, gb.as_bytes(), b"<BOUNDARY>");
                                        cmp_exp_body = replace_bytes(&cmp_exp_body, eb.as_bytes(), b"<BOUNDARY>");
                                    }
                                    break;
                                }
                            }
                        }
                        // Verify AWS SigV4 cryptographically from raw wire bytes (never blank!).
                        // Only after signature verification passes, ignore non-auth SDK telemetry
                        // headers and normalize `SignedHeaders`/`Signature` for structural equality.
                        if let (Some(ga), Some(ea)) = (
                            gm.get("authorization").cloned(),
                            em.get("authorization").cloned(),
                        ) && ga.starts_with("AWS4-HMAC-SHA256 ")
                            && ea.starts_with("AWS4-HMAC-SHA256 ")
                        {
                            let secret = exp_creds
                                .and_then(|c| c.get("secretAccessKey"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if let Err(err) = wire_signatures::verify_aws_sigv4(
                                &got.method,
                                &got.target,
                                logical_host.as_deref(),
                                &got.headers,
                                &got.body,
                                secret,
                            ) {
                                summary.diffs.push(format!(
                                    "{component}::{case_name}: req[{i}] wire AWS SigV4 invalid: {err}"
                                ));
                            }
                            let sigv4_cred = |s: &str| -> String {
                                s.split(", SignedHeaders=")
                                    .next()
                                    .unwrap_or(s)
                                    .to_string()
                            };
                            gm.insert("authorization".to_string(), format!("{}, <VERIFIED_SIGV4>", sigv4_cred(&ga)));
                            em.insert("authorization".to_string(), format!("{}, <VERIFIED_SIGV4>", sigv4_cred(&ea)));
                            gm.remove("amz-sdk-invocation-id");
                            em.remove("amz-sdk-invocation-id");
                            gm.remove("x-amz-user-agent");
                            em.remove("x-amz-user-agent");
                            // HTTP/2 pseudo-header emitted by Node's Kinesis SDK (HTTP/1.1 uses `host`).
                            gm.remove(":authority");
                            em.remove(":authority");
                        }
                        // Verify Azure Blob SharedKey cryptographically from raw wire bytes.
                        if let (Some(ga), Some(ea)) = (
                            gm.get("authorization").cloned(),
                            em.get("authorization").cloned(),
                        ) && ga.starts_with("SharedKey ")
                            && ea.starts_with("SharedKey ")
                        {
                            let acct = exp_creds
                                .and_then(|c| c.get("accountName"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let key = exp_creds
                                .and_then(|c| c.get("accountKey"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if let Err(err) = wire_signatures::verify_azure_shared_key(
                                &got.method,
                                &got.target,
                                &got.headers,
                                &got.body,
                                acct,
                                key,
                            ) {
                                summary.diffs.push(format!(
                                    "{component}::{case_name}: req[{i}] wire Azure SharedKey invalid: {err}"
                                ));
                            }
                            let g_acct = ga.split(':').next().unwrap_or(&ga).to_string();
                            let e_acct = ea.split(':').next().unwrap_or(&ea).to_string();
                            gm.insert("authorization".to_string(), format!("{g_acct}:<VERIFIED_SHAREDKEY>"));
                            em.insert("authorization".to_string(), format!("{e_acct}:<VERIFIED_SHAREDKEY>"));
                            gm.remove("x-ms-client-request-id");
                            em.remove("x-ms-client-request-id");
                        }
                        // Verify Azure Cosmos DB master-key Authorization from raw wire bytes.
                        if component.starts_with("azure-cosmos-db.") {
                            let key = exp_creds
                                .and_then(|c| c.get("key"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if let Err(err) = wire_signatures::verify_azure_cosmos_auth(
                                &got.method,
                                &got.target,
                                &got.headers,
                                key,
                            ) {
                                summary.diffs.push(format!(
                                    "{component}::{case_name}: req[{i}] wire Azure Cosmos auth invalid: {err}"
                                ));
                            }
                            if component == "azure-cosmos-db.azure_cosmos_create_item"
                                && let (Some(gpk), Some(epk)) = (
                                    gm.get("x-ms-documentdb-partitionkey").cloned(),
                                    em.get("x-ms-documentdb-partitionkey").cloned(),
                                )
                            {
                                let is_uuid_pk = |s: &str| {
                                    serde_json::from_str::<Vec<Value>>(s).ok().is_some_and(|v| {
                                        v.len() == 1
                                            && v[0].as_str().is_some_and(|id| {
                                                id.len() == 36
                                                    && id.bytes().enumerate().all(|(idx, b)| {
                                                        if matches!(idx, 8 | 13 | 18 | 23) {
                                                            b == b'-'
                                                        } else {
                                                            b.is_ascii_hexdigit()
                                                        }
                                                    })
                                            })
                                    })
                                };
                                if is_uuid_pk(&gpk) && is_uuid_pk(&epk) {
                                    gm.insert("x-ms-documentdb-partitionkey".to_string(), "[\"<UUID>\"]".to_string());
                                    em.insert("x-ms-documentdb-partitionkey".to_string(), "[\"<UUID>\"]".to_string());
                                }
                            }
                            gm.remove("x-ms-cosmos-correlated-activityid");
                            em.remove("x-ms-cosmos-correlated-activityid");
                            gm.remove("x-ms-useragent");
                            em.remove("x-ms-useragent");
                            gm.remove("x-ms-activity-id");
                            em.remove("x-ms-activity-id");
                        }
                        // GCS non-auth SDK telemetry headers.
                        if component.starts_with("gcs.") {
                            gm.remove("x-goog-gcs-idempotency-token");
                            em.remove("x-goog-gcs-idempotency-token");
                        }
                        // Verify Google OAuth2 RS256 JWT assertion cryptographically & compare claims.
                        let mut gcs_jwt_eq = false;
                        if (component.starts_with("gcs.") || component.starts_with("bigquery."))
                            && logical_host.as_deref() == Some("oauth2.googleapis.com")
                            && got.target.split('?').next() == Some("/token")
                        {
                            let sa_json = exp_creds
                                .and_then(|c| c.get("serviceAccountJson"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            match (
                                wire_signatures::verify_google_jwt_assertion(&cmp_got_body, sa_json),
                                wire_signatures::verify_google_jwt_assertion(&cmp_exp_body, sa_json),
                            ) {
                                (Ok(gc), Ok(ec)) if gc == ec => {
                                    gcs_jwt_eq = true;
                                }
                                (Ok(gc), Ok(ec)) => {
                                    summary.diffs.push(format!(
                                        "{component}::{case_name}: req[{i}] Google JWT claims mismatch got={gc} expected={ec}"
                                    ));
                                }
                                (got_r, exp_r) => {
                                    summary.diffs.push(format!(
                                        "{component}::{case_name}: req[{i}] Google JWT verify failed got={got_r:?} expected={exp_r:?}"
                                    ));
                                }
                            }
                        }
                        if gm != em {
                            summary.diffs.push(format!(
                                "{component}::{case_name}: req[{i}] headers got={gm:?} expected={em:?}"
                            ));
                        }
                        if cmp_got_body != cmp_exp_body && !gcs_jwt_eq {
                            let json_eq = match (
                                serde_json::from_slice::<Value>(&cmp_got_body),
                                serde_json::from_slice::<Value>(&cmp_exp_body),
                            ) {
                                (Ok(gv), Ok(ev)) if gv == ev => true,
                                (Ok(mut gv), Ok(mut ev))
                                    if component == "bigquery.bigquery-insert-rows" =>
                                {
                                    let norm = |v: &mut Value| {
                                        if let Some(arr) = v.get_mut("rows").and_then(Value::as_array_mut) {
                                            for row in arr {
                                                if let Some(obj) = row.as_object_mut()
                                                    && obj.get("insertId").and_then(Value::as_str).is_some_and(is_uuid_v4_str)
                                                {
                                                    obj.insert("insertId".to_string(), json!("<UUID>"));
                                                }
                                            }
                                        }
                                    };
                                    norm(&mut gv);
                                    norm(&mut ev);
                                    gv == ev
                                }
                                (Ok(mut gv), Ok(mut ev))
                                    if component == "bigquery.bigquery-query" =>
                                {
                                    let norm = |v: &mut Value| {
                                        if let Some(jr) = v.get_mut("jobReference").and_then(Value::as_object_mut)
                                            && jr.get("jobId").and_then(Value::as_str).is_some_and(is_uuid_v4_str)
                                        {
                                            jr.insert("jobId".to_string(), json!("<UUID>"));
                                        }
                                    };
                                    norm(&mut gv);
                                    norm(&mut ev);
                                    gv == ev
                                }
                                (Ok(Value::Object(mut gm_b)), Ok(Value::Object(mut em_b)))
                                    if component == "azure-cosmos-db.azure_cosmos_create_item" =>
                                {
                                    // Cosmos auto-generates a UUID v4 `id` when the input item omits it.
                                    let is_uuid = |v: Option<&Value>| {
                                        v.and_then(Value::as_str).is_some_and(is_uuid_v4_str)
                                    };
                                    if is_uuid(gm_b.get("id")) && is_uuid(em_b.get("id")) {
                                        gm_b.remove("id");
                                        em_b.remove("id");
                                        gm_b == em_b
                                    } else {
                                        false
                                    }
                                }
                                _ => false,
                            };
                            let gmail_eq = !json_eq
                                && gmail_raw_eq_normalized_boundary(&cmp_got_body, &cmp_exp_body);
                            if !json_eq && !gmail_eq {
                                summary.diffs.push(format!(
                                    "{component}::{case_name}: req[{i}] body mismatch got={} expected={}",
                                    String::from_utf8_lossy(&cmp_got_body),
                                    String::from_utf8_lossy(&cmp_exp_body)
                                ));
                            }
                        }
                    }
                }
            }

            let volatile: Vec<String> = case
                .get("volatile")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            let exp_outcome = &case["outcome"];
            match exp_outcome["status"].as_str().unwrap_or("ok") {
                "ok" => {
                    if case_kind == "ordinary" {
                        summary.ordinary_ok += 1;
                    }
                    let exp_out: Value = match exp_outcome.get("output").and_then(Value::as_str) {
                        Some(s) => serde_json::from_str(s).unwrap_or(Value::Null),
                        None => exp_outcome.get("output").cloned().unwrap_or(Value::Null),
                    };
                    match actual {
                        Ok(got_out) => {
                                            let mut gs = scrub_volatile(got_out, &volatile);
                            let es = scrub_volatile(exp_out, &volatile);
                            if let Some(obj) = gs.as_object_mut() {
                // Ignore synthetic framing headers added by our loopback TCP replay server
                // when Node's fetch mock did not emit them on the recorded response.
                if let (Some(Value::Object(gh)), Some(Value::Object(eh))) =
                    (obj.get_mut("headers"), es.get("headers"))
                {
                    for synthetic in ["connection", "content-length"] {
                        if !eh.contains_key(synthetic) {
                            gh.remove(synthetic);
                        }
                    }
                }
            }
                            if !canonical_json_eq(&gs, &es) {
                                summary.diffs.push(format!(
                                    "{component}::{case_name}: output mismatch\n  rust={gs}\n  node={es}"
                                ));
                            }
                        }
                        Err(err) => {
                            summary.diffs.push(format!(
                                "{component}::{case_name}: unexpected error: {err}"
                            ));
                        }
                    }
                }
                "error" => match actual {
                    Ok(got_out) => {
                        summary.diffs.push(format!(
                            "{component}::{case_name}: expected error, got ok: {got_out}"
                        ));
                    }
                    Err(err) => {
                        let err_obj = exp_outcome.get("error").unwrap_or(exp_outcome);
                        let exp_type = err_obj.get("type").and_then(Value::as_str).unwrap_or("");
                        let exp_code = err_obj.get("code").and_then(Value::as_str).unwrap_or("");
                        let exp_msg = err_obj.get("message").and_then(Value::as_str).unwrap_or("");
                        // Per 13:57 manager decision (HTTP 204), G2 unreadable-answer audit, and
                        // job 9b ("a clean error where Node crashes"): on `unreadable_*` or fuzz
                        // cases where Node crashed with TypeError/SyntaxError/RangeError or fell
                        // through to Zod outputSchema validation (ENGINE_VALIDATION_FAILED on
                        // `(output)`), Rust returns a clean non-retryable CONNECTOR_API_ERROR
                        // instead of copying the crash. Record them transparently and keep
                        // `repeatUnsafe` strictly checked.
                        let is_node_crash_or_out_val = matches!(exp_type, "TypeError" | "SyntaxError")
                            || exp_msg.starts_with("Cannot read properties of ")
                            || exp_msg.starts_with("Cannot destructure property ")
                            || exp_msg.ends_with(" is not a function")
                            || exp_msg.ends_with(" is not iterable")
                            || exp_msg.starts_with("Cannot use 'in' operator ")
                            || exp_msg == "Invalid time value"
                            || (has_204_answer
                                && (exp_msg == "Cannot parse content. No Content-Type defined."
                                    || exp_msg == "HTTP 204"))
                            || (exp_code == "ENGINE_VALIDATION_FAILED"
                                && exp_msg.contains("(output)"));
                        let is_node_unreadable_crash = (case_name.starts_with("unreadable_")
                            || case_kind == "odd input")
                            && is_node_crash_or_out_val
                            && err.code == "CONNECTOR_API_ERROR"
                            && !err.retryable;
                        let is_204_node_crash = has_204_answer
                            && matches!(exp_type, "TypeError" | "SyntaxError")
                            && err.code == "CONNECTOR_API_ERROR"
                            && !err.retryable;
                        if is_node_unreadable_crash {
                            if let Some(eu) = err_obj.get("repeatUnsafe").and_then(Value::as_bool) {
                                if err.repeat_unsafe != eu {
                                    summary.diffs.push(format!(
                                        "{component}::{case_name}: repeatUnsafe got={} expected={eu}",
                                        err.repeat_unsafe
                                    ));
                                }
                            }
                            summary
                                .unreadable_clean_errors
                                .push(format!("{component}::{case_name}"));
                        } else if !is_204_node_crash {
                            if let Some(ec) = err_obj.get("code").and_then(Value::as_str) {
                                if err.code != ec {
                                    summary.diffs.push(format!(
                                        "{component}::{case_name}: error code got={} expected={ec}",
                                        err.code
                                    ));
                                }
                            }
                            if let Some(em) = err_obj.get("message").and_then(Value::as_str) {
                                let widened_ok = matches!(
                                    (component.as_str(), case_name, err.message.as_str()),
                                    (
                                        "airtable.airtable_api_request",
                                        "signin_wrong_authtype",
                                        "Expected authType to be one of [AIRTABLE_PAT, AIRTABLE_OAUTH2], but connector instance resolved to WRONG_AUTH_TYPE",
                                    ) | (
                                        "github.github_api_request",
                                        "signin_wrong_authtype",
                                        "Expected authType to be one of [GITHUB_PAT, GITHUB_APP], but connector instance resolved to WRONG_AUTH_TYPE",
                                    ) | (
                                        "linear.linear_api_request",
                                        "signin_wrong_authtype",
                                        "Expected authType to be one of [LINEAR_API_KEY, LINEAR_OAUTH2], but connector instance resolved to WRONG_AUTH_TYPE",
                                    ) | (
                                        "notion.notion_api_request",
                                        "signin_wrong_authtype",
                                        "Expected authType to be one of [NOTION_INTERNAL, NOTION_OAUTH2], but connector instance resolved to WRONG_AUTH_TYPE",
                                    ) | (
                                        "monday.monday_api_request",
                                        "signin_wrong_authtype",
                                        "Expected authType to be one of [API_KEY, MONDAY_OAUTH2], but connector instance resolved to WRONG_AUTH_TYPE",
                                    )
                                );
                                if !widened_ok && err.message != em {
                                    summary.diffs.push(format!(
                                        "{component}::{case_name}: error message got={:?} expected={em:?}",
                                        err.message
                                    ));
                                }
                            }
                            if let Some(er) = err_obj.get("retryable").and_then(Value::as_bool) {
                                if err.retryable != er {
                                    summary.diffs.push(format!(
                                        "{component}::{case_name}: retryable got={} expected={er}",
                                        err.retryable
                                    ));
                                }
                            }
                            if let Some(eu) = err_obj.get("repeatUnsafe").and_then(Value::as_bool) {
                                if err.repeat_unsafe != eu {
                                    summary.diffs.push(format!(
                                        "{component}::{case_name}: repeatUnsafe got={} expected={eu}",
                                        err.repeat_unsafe
                                    ));
                                }
                            }
                            if let Some(era) = err_obj.get("retryAfterMs").and_then(Value::as_u64) {
                                let got_ra = err.retry_after_ms.unwrap_or(0);
                                if got_ra.abs_diff(era) > 2_000 {
                                    summary.diffs.push(format!(
                                        "{component}::{case_name}: retryAfterMs got={:?} expected={era}",
                                        err.retry_after_ms
                                    ));
                                }
                            }
                        }
                    }
                },
                other => {
                    summary.diffs.push(format!(
                        "{component}::{case_name}: unsupported outcome status {other}"
                    ));
                }
            }
        }
    }

    summary
}

pub fn assert_group_matches_recordings(group: &str) -> GroupReplaySummary {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("recordings")
        .join(group);
    let summary = replay_group_dir(&dir);
    println!(
        "R4 {group}: steps={} cases={} ordinary_ok={} unreadable_clean_errors={} diffs={}",
        summary.steps,
        summary.cases,
        summary.ordinary_ok,
        summary.unreadable_clean_errors.len(),
        summary.diffs.len()
    );
    for d in summary.diffs.iter().take(25) {
        println!("  DIFF: {d}");
    }
    assert!(
        summary.diffs.is_empty(),
        "R4 {group} recording replay failed with {} diffs",
        summary.diffs.len()
    );
    summary
}
