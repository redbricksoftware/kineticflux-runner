use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use kf_proof::components::data_mapper::{run_data_mapper, DataMapperConfig};
use kf_proof::components::postgres::classify_sql_effect;
use kf_proof::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_proof::http_guard::{classify_http_effect, guarded_fetch, EffectWitness, HttpEffect, HttpGuardOptions};
use kf_proof::raw_json::RawJson;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn fixed_opts() -> EngineOptions {
    EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        clock: Arc::new(|| "2026-12-30T00:00:00.000Z".to_string()),
        ..Default::default()
    }
}

#[tokio::test]
async fn d1_http_500_must_fail_and_not_emit_status() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        let _ = sock
            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 16\r\n\r\n{\"error\":\"boom\"}")
            .await;
    });

    let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "d1-500", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [{
            "id": "h1",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/fail"), "maxAttempts": 1 }
        }],
        "edges": []
    }))
    .unwrap();

    let res = execute_run(&snap, &HashMap::new(), &fixed_opts()).await;
    srv.abort();
    assert_eq!(res.status, "FAILED", "HTTP 500 must fail the vertex");
}

#[tokio::test]
async fn d1_http_200_must_not_emit_status_output_and_retries_get_not_post_on_503() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let get_hits = Arc::new(AtomicUsize::new(0));
    let post_hits = Arc::new(AtomicUsize::new(0));
    let gh = Arc::clone(&get_hits);
    let ph = Arc::clone(&post_hits);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            let gh = Arc::clone(&gh);
            let ph = Arc::clone(&ph);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET ") {
                    let h = gh.fetch_add(1, Ordering::SeqCst);
                    if h == 0 {
                        let _ = sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy").await;
                    } else {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"ok\":1} ").await;
                    }
                } else {
                    ph.fetch_add(1, Ordering::SeqCst);
                    let _ = sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy").await;
                }
            });
        }
    });

    let snap_get: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "d1-get-retry", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [{
            "id": "h1",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("http://{addr}/g"), "maxAttempts": 2 }
        }],
        "edges": []
    }))
    .unwrap();
    let res_get = execute_run(&snap_get, &HashMap::new(), &fixed_opts()).await;
    assert_eq!(res_get.status, "SUCCEEDED");
    assert!(!res_get.outputs["h1"].contains_key("status"), "http-request must have no status output");
    assert_eq!(get_hits.load(Ordering::SeqCst), 2, "GET must retry 503");

    let snap_post: RunSnapshot = serde_json::from_value(serde_json::json!({
        "runId": "d1-post-no-retry", "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
        "nodes": [{
            "id": "h1",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "url": format!("http://{addr}/p"), "maxAttempts": 3 }
        }],
        "edges": []
    }))
    .unwrap();
    let res_post = execute_run(&snap_post, &HashMap::new(), &fixed_opts()).await;
    srv.abort();
    assert_eq!(res_post.status, "FAILED");
    assert_eq!(post_hits.load(Ordering::SeqCst), 1, "POST must NOT retry 503");
}

#[test]
fn d4_sql_that_writes_must_not_count_as_read() {
    assert_eq!(classify_sql_effect("SELECT nextval('s')"), HttpEffect::Write);
    assert_eq!(classify_sql_effect("SELECT my_function()"), HttpEffect::Write);
    assert_eq!(classify_sql_effect("SELECT * INTO new_t FROM old_t"), HttpEffect::Write);
    assert_eq!(classify_sql_effect("SELECT 1;\nDELETE\nFROM t"), HttpEffect::Write);
    assert_eq!(classify_sql_effect("EXPLAIN ANALYZE DELETE FROM t"), HttpEffect::Write);
}

#[test]
fn d4_http_method_override_get_is_read() {
    let mut h = HashMap::new();
    h.insert("X-HTTP-Method-Override".to_string(), "GET".to_string());
    assert_eq!(classify_http_effect("GET", "https://api.example.com/items", &h), HttpEffect::Read);
}

#[test]
fn d5_raw_json_preserves_lone_surrogate_and_mapper_canonicalizes() {
    let raw = RawJson::from_string(r#"{"b":1,"2":1.0,"1":12345678901234567890,"d":1,"d":2,"s":"a\uD800b"}"#.into(), 64).unwrap();
    let cfg: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [
            { "sourcePath": "$.s", "targetPath": "$.s", "transforms": [] }
        ]
    }))
    .unwrap();
    let out = run_data_mapper(&raw, &cfg).unwrap();
    assert_eq!(out.as_str(), r#"{"s":"a\ud800b"}"#);
}

#[tokio::test]
async fn d6_honest_20000_small_chunks_succeed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await;
        let chunk = b"20\r\n0123456789abcdef0123456789abcdef\r\n";
        for _ in 0..20_000 {
            if sock.write_all(chunk).await.is_err() {
                break;
            }
        }
        let _ = sock.write_all(b"0\r\n\r\n").await;
    });

    let opts = HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        max_response_bytes: 2 * 1024 * 1024,
        timeout: Duration::from_secs(10),
        body_stall_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };
    let resp = guarded_fetch(&format!("http://{addr}/honest"), "GET", HashMap::new(), None, &opts, &EffectWitness::default())
        .await
        .expect("honest 20,000 x 32 B chunks must succeed");
    srv.abort();
    assert_eq!(resp.body.len(), 640_000);
}

#[test]
fn d7_parse_number_and_regex_match_js() {
    let raw = RawJson::from_string(r#"{"hex":"0x1F","inf":"infinity","s":"ab"}"#.into(), 64).unwrap();
    let cfg_hex: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.hex", "targetPath": "$.v", "transforms": [{ "op": "PARSE_NUMBER" }] }]
    }))
    .unwrap();
    assert_eq!(run_data_mapper(&raw, &cfg_hex).unwrap().as_str(), r#"{"v":31}"#);

    let cfg_inf: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.inf", "targetPath": "$.v", "transforms": [{ "op": "PARSE_NUMBER" }] }]
    }))
    .unwrap();
    assert!(run_data_mapper(&raw, &cfg_inf).is_err(), "'infinity' must be rejected like JS Number('infinity')");

    let cfg_re: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.s", "targetPath": "$.v", "transforms": [{ "op": "REGEX_REPLACE", "args": { "pattern": "(a)", "replacement": "$1x" } }] }]
    }))
    .unwrap();
    assert_eq!(run_data_mapper(&raw, &cfg_re).unwrap().as_str(), r#"{"v":"axb"}"#);
}

#[test]
fn d8_data_mapper_rejects_dot_numeric_segment() {
    let raw = RawJson::from_string(r#"{"34":1}"#.into(), 64).unwrap();
    let cfg: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.34", "targetPath": "$.v", "transforms": [] }]
    }))
    .unwrap();
    assert!(run_data_mapper(&raw, &cfg).is_err(), "$.34 must be rejected matching shared-dto dataPath.ts");

    // Quoted numeric key `$['34']` MUST succeed.
    let cfg_quoted: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$['34']", "targetPath": "$.v", "transforms": [] }]
    }))
    .unwrap();
    assert_eq!(run_data_mapper(&raw, &cfg_quoted).unwrap().as_str(), r#"{"v":1}"#);
}

#[test]
fn d4_golden_repeat_safety_cases_pass() {
    use kf_proof::repeat_safety::{repeat_safety_of_http_request, repeat_safety_of_sql, RepeatSafety};
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../golden/repeat-safety-cases.json"))
        .expect("read golden/repeat-safety-cases.json");
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    let parse_safety = |s: &str| match s {
        "read-only" => RepeatSafety::ReadOnly,
        "idempotent" => RepeatSafety::Idempotent,
        "idempotent-for-minutes" => RepeatSafety::IdempotentForMinutes,
        _ => RepeatSafety::Unsafe,
    };
    let sql_cases = doc["sqlCases"].as_array().unwrap();
    for c in sql_cases {
        let sql = c["sql"].as_str().unwrap();
        let exp = parse_safety(c["expected"].as_str().unwrap());
        assert_eq!(repeat_safety_of_sql(sql), exp, "SQL case failed: {sql:?}");
    }
    let http_cases = doc["httpCases"].as_array().unwrap();
    for c in http_cases {
        let method = c["method"].as_str().unwrap();
        let url = c["url"].as_str().unwrap();
        let headers: HashMap<String, String> = c["headers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        let exp = parse_safety(c["expected"].as_str().unwrap());
        assert_eq!(repeat_safety_of_http_request(method, url, &headers), exp, "HTTP case failed: {method} {url}");
    }
}

#[test]
fn d5_full_js_canonical_key_order_and_numbers() {
    let raw = RawJson::from_string(
        r#"{"b":1,"2":1.0,"1":12345678901234567890,"d":1,"d":2,"s":"a\uD800b"}"#.into(),
        64,
    )
    .unwrap();
    assert_eq!(
        raw.to_js_canonical_string().unwrap(),
        r#"{"1":12345678901234567000,"2":1,"b":1,"d":2,"s":"a\ud800b"}"#
    );
}

#[test]
fn d2_postgres_binary_decoder_handles_types_and_errors_on_unknown_oid() {
    use kf_proof::components::postgres::decode_pg_binary_value;
    // INT8 (20) -> string matching node-postgres
    assert_eq!(decode_pg_binary_value(20, &9007199254740993i64.to_be_bytes()).unwrap(), r#""9007199254740993""#);
    // FLOAT8 (701) NaN / Infinity -> null (matching JSON.stringify)
    assert_eq!(decode_pg_binary_value(701, &f64::NAN.to_be_bytes()).unwrap(), "null");
    assert_eq!(decode_pg_binary_value(701, &f64::INFINITY.to_be_bytes()).unwrap(), "null");
    // NUMERIC (1700): 12345.67890 -> ndigits=3, weight=1, sign=0, dscale=5, digits=[1, 2345, 6789]
    let mut num = Vec::new();
    num.extend_from_slice(&3i16.to_be_bytes());
    num.extend_from_slice(&1i16.to_be_bytes());
    num.extend_from_slice(&0u16.to_be_bytes());
    num.extend_from_slice(&5u16.to_be_bytes());
    num.extend_from_slice(&1u16.to_be_bytes());
    num.extend_from_slice(&2345u16.to_be_bytes());
    num.extend_from_slice(&6789u16.to_be_bytes());
    assert_eq!(decode_pg_binary_value(1700, &num).unwrap(), r#""12345.67890""#);
    // NUMERIC NaN
    let num_nan = [0, 0, 0, 0, 0xc0, 0x00, 0, 0];
    assert_eq!(decode_pg_binary_value(1700, &num_nan).unwrap(), r#""NaN""#);
    // UUID (2950)
    let uuid = [0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00];
    assert_eq!(decode_pg_binary_value(2950, &uuid).unwrap(), r#""550e8400-e29b-41d4-a716-446655440000""#);
    // BYTEA (17)
    assert_eq!(decode_pg_binary_value(17, &[0xde, 0xad, 0xbe, 0xef]).unwrap(), r#"{"type":"Buffer","data":[222,173,190,239]}"#);
    // DATE (1082): 2000-01-01 = 0 days
    assert_eq!(decode_pg_binary_value(1082, &0i32.to_be_bytes()).unwrap(), r#""2000-01-01T00:00:00.000Z""#);
    // JSONB (3802): version byte 1 + JSON
    assert_eq!(decode_pg_binary_value(3802, b"\x01{\"b\":1,\"1\":2.0}").unwrap(), r#"{"1":2,"b":1}"#);
    // INT4[] (1007): {1, NULL, 4}
    let mut arr = Vec::new();
    arr.extend_from_slice(&1i32.to_be_bytes()); // ndim
    arr.extend_from_slice(&1i32.to_be_bytes()); // has_null
    arr.extend_from_slice(&23u32.to_be_bytes()); // elem_oid INT4
    arr.extend_from_slice(&3i32.to_be_bytes()); // len
    arr.extend_from_slice(&1i32.to_be_bytes()); // lower_bound
    arr.extend_from_slice(&4i32.to_be_bytes()); arr.extend_from_slice(&1i32.to_be_bytes());
    arr.extend_from_slice(&(-1i32).to_be_bytes());
    arr.extend_from_slice(&4i32.to_be_bytes()); arr.extend_from_slice(&4i32.to_be_bytes());
    assert_eq!(decode_pg_binary_value(1007, &arr).unwrap(), "[1,null,4]");
    // FLOAT4 (700): shortest round-trip f32 decimal matching node-postgres text mode
    assert_eq!(decode_pg_binary_value(700, &0.1_f32.to_be_bytes()).unwrap(), "0.1");
    // TIME (1083): microseconds since midnight
    let t_frac: i64 = (15 * 3600 + 4 * 60 + 5) * 1_000_000 + 123_456;
    assert_eq!(decode_pg_binary_value(1083, &t_frac.to_be_bytes()).unwrap(), r#""15:04:05.123456""#);
    let t_whole: i64 = 8 * 3600 * 1_000_000;
    assert_eq!(decode_pg_binary_value(1083, &t_whole.to_be_bytes()).unwrap(), r#""08:00:00""#);
    // NUMERIC[] (1231): matches pg-types parseFloat() quirk -> JS numbers (not strings)
    let mut num1 = Vec::new();
    num1.extend_from_slice(&2i16.to_be_bytes());
    num1.extend_from_slice(&0i16.to_be_bytes());
    num1.extend_from_slice(&0u16.to_be_bytes());
    num1.extend_from_slice(&2u16.to_be_bytes());
    num1.extend_from_slice(&1u16.to_be_bytes());
    num1.extend_from_slice(&2500u16.to_be_bytes());
    let mut num2 = Vec::new();
    num2.extend_from_slice(&2i16.to_be_bytes());
    num2.extend_from_slice(&0i16.to_be_bytes());
    num2.extend_from_slice(&0u16.to_be_bytes());
    num2.extend_from_slice(&2u16.to_be_bytes());
    num2.extend_from_slice(&3u16.to_be_bytes());
    num2.extend_from_slice(&5000u16.to_be_bytes());
    let mut narr = Vec::new();
    narr.extend_from_slice(&1i32.to_be_bytes());
    narr.extend_from_slice(&1i32.to_be_bytes());
    narr.extend_from_slice(&1700u32.to_be_bytes());
    narr.extend_from_slice(&3i32.to_be_bytes());
    narr.extend_from_slice(&1i32.to_be_bytes());
    narr.extend_from_slice(&(num1.len() as i32).to_be_bytes()); narr.extend_from_slice(&num1);
    narr.extend_from_slice(&(-1i32).to_be_bytes());
    narr.extend_from_slice(&(num2.len() as i32).to_be_bytes()); narr.extend_from_slice(&num2);
    assert_eq!(decode_pg_binary_value(1231, &narr).unwrap(), "[1.25,null,3.5]");
    // Unknown OID MUST error (never silent null!)
    assert!(decode_pg_binary_value(99999, b"foo").is_err());
    // Truncated INT4 MUST error
    assert!(decode_pg_binary_value(23, &[1, 2]).is_err());
}

#[tokio::test]
async fn d6_non_json_bom_empty_json_head_and_latin1() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("HEAD ") {
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n").await;
                } else if req.starts_with("GET /text ") {
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello").await;
                } else if req.starts_with("GET /bom ") {
                    let body = b"\xef\xbb\xbf{\"a\":1}";
                    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                } else if req.starts_with("GET /empty-json ") {
                    let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\n\r\n").await;
                } else if req.starts_with("GET /latin1 ") {
                    let body: &[u8] = b"caf\xe9";
                    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Length: {}\r\n\r\n", body.len());
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                }
            });
        }
    });

    for (id, method, path, expected) in [
        ("head", "HEAD", "/h", "\"\""),
        ("text", "GET", "/text", "\"hello\""),
        ("bom", "GET", "/bom", "{\"a\":1}"),
        ("empty", "GET", "/empty-json", "null"),
        ("latin1", "GET", "/latin1", "\"café\""),
    ] {
        let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
            "runId": format!("d6-{id}"), "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
            "nodes": [{ "id": "h1", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": method, "url": format!("http://{addr}{path}") } }],
            "edges": []
        })).unwrap();
        let res = execute_run(&snap, &HashMap::new(), &fixed_opts()).await;
        assert_eq!(res.status, "SUCCEEDED", "case {id} failed: {:?}", res.error);
        assert_eq!(res.outputs["h1"]["body"].as_str(), expected, "case {id} body");
    }
    srv.abort();
}

#[test]
fn d7_ecmascript_regex_supports_lookaround_backref_named_groups_and_ascii_digits() {
    let raw = RawJson::from_string(r#"{"s":"٢5"}"#.into(), 64).unwrap();
    // \d must match ASCII 5 only, NOT Arabic-Indic digit ٢.
    let cfg_d: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.s", "targetPath": "$.v", "transforms": [{ "op": "REGEX_REPLACE", "args": { "pattern": "\\d", "replacement": "X" } }] }]
    })).unwrap();
    assert_eq!(run_data_mapper(&raw, &cfg_d).unwrap().as_str(), r#"{"v":"٢X"}"#);

    // Positive & negative lookahead
    let cfg_la: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.s", "targetPath": "$.v", "transforms": [{ "op": "REGEX_REPLACE", "args": { "pattern": "٢(?=5)", "replacement": "A" } }] }]
    })).unwrap();
    assert_eq!(run_data_mapper(&raw, &cfg_la).unwrap().as_str(), r#"{"v":"A5"}"#);

    let raw_neg = RawJson::from_string(r#"{"s":"a1 a2 b1"}"#.into(), 64).unwrap();
    let cfg_nla: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.s", "targetPath": "$.v", "transforms": [{ "op": "REGEX_REPLACE", "args": { "pattern": "a(?!2)", "replacement": "Z", "flags": "g" } }] }]
    })).unwrap();
    assert_eq!(run_data_mapper(&raw_neg, &cfg_nla).unwrap().as_str(), r#"{"v":"Z1 a2 b1"}"#);

    // Positive & negative lookbehind
    let cfg_lb: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.s", "targetPath": "$.v", "transforms": [{ "op": "REGEX_REPLACE", "args": { "pattern": "(?<=a)1", "replacement": "9", "flags": "g" } }] }]
    })).unwrap();
    assert_eq!(run_data_mapper(&raw_neg, &cfg_lb).unwrap().as_str(), r#"{"v":"a9 a2 b1"}"#);

    let cfg_nlb: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.s", "targetPath": "$.v", "transforms": [{ "op": "REGEX_REPLACE", "args": { "pattern": "(?<!a)1", "replacement": "8", "flags": "g" } }] }]
    })).unwrap();
    assert_eq!(run_data_mapper(&raw_neg, &cfg_nlb).unwrap().as_str(), r#"{"v":"a1 a2 b8"}"#);

    // Backreference
    let raw_br = RawJson::from_string(r#"{"s":"foo foo bar baz"}"#.into(), 64).unwrap();
    let cfg_br: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.s", "targetPath": "$.v", "transforms": [{ "op": "REGEX_REPLACE", "args": { "pattern": "(\\w+)\\s+\\1", "replacement": "DUP:$1" } }] }]
    })).unwrap();
    assert_eq!(run_data_mapper(&raw_br, &cfg_br).unwrap().as_str(), r#"{"v":"DUP:foo bar baz"}"#);

    // Named capture group + $11 + $1x
    let raw_ng = RawJson::from_string(r#"{"s":"ab"}"#.into(), 64).unwrap();
    let cfg_ng: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.s", "targetPath": "$.v", "transforms": [{ "op": "REGEX_REPLACE", "args": { "pattern": "(?<first>a)", "replacement": "$<first>$11x" } }] }]
    })).unwrap();
    assert_eq!(run_data_mapper(&raw_ng, &cfg_ng).unwrap().as_str(), r#"{"v":"aa1xb"}"#);

    // TRIM strips BOM and NBSP
    let raw_ws = RawJson::from_string("{\"s\":\"\u{feff}\u{00a0}hi\u{00a0}\u{feff}\"}".into(), 64).unwrap();
    let cfg_trim: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [{ "sourcePath": "$.s", "targetPath": "$.v", "transforms": [{ "op": "TRIM" }] }]
    })).unwrap();
    assert_eq!(run_data_mapper(&raw_ws, &cfg_trim).unwrap().as_str(), r#"{"v":"hi"}"#);

    // Unicode case folding matching JS
    let raw_case = RawJson::from_string(r#"{"s":"ß","i":"İ","e":"café"}"#.into(), 64).unwrap();
    let cfg_case: DataMapperConfig = serde_json::from_value(serde_json::json!({
        "mappings": [
            { "sourcePath": "$.s", "targetPath": "$.sUp", "transforms": [{ "op": "UPPERCASE" }] },
            { "sourcePath": "$.i", "targetPath": "$.iLo", "transforms": [{ "op": "LOWERCASE" }] },
            { "sourcePath": "$.e", "targetPath": "$.eUp", "transforms": [{ "op": "UPPERCASE" }] }
        ]
    })).unwrap();
    assert_eq!(
        run_data_mapper(&raw_case, &cfg_case).unwrap().as_str(),
        "{\"sUp\":\"SS\",\"iLo\":\"i\u{0307}\",\"eUp\":\"CAFÉ\"}"
    );
}

#[test]
fn d6_decompress_bounded_all_encodings_stacked_and_oversized() {
    use std::io::Write;
    use kf_proof::http_guard::{decompress_bounded, HttpGuardError};

    let payload = br#"{"hello":"world","repeat":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;

    // gzip
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(payload).unwrap();
    let gz_bytes = gz.finish().unwrap();
    assert_eq!(decompress_bounded(&gz_bytes, "gzip", 4096).unwrap().as_ref(), payload);

    // deflate (zlib)
    let mut zl = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    zl.write_all(payload).unwrap();
    let zl_bytes = zl.finish().unwrap();
    assert_eq!(decompress_bounded(&zl_bytes, "deflate", 4096).unwrap().as_ref(), payload);

    // deflate (raw)
    let mut rd = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    rd.write_all(payload).unwrap();
    let rd_bytes = rd.finish().unwrap();
    assert_eq!(decompress_bounded(&rd_bytes, "deflate", 4096).unwrap().as_ref(), payload);

    // br
    let mut br_bytes = Vec::new();
    {
        let mut bw = brotli::CompressorWriter::new(&mut br_bytes, 4096, 4, 20);
        bw.write_all(payload).unwrap();
    }
    assert_eq!(decompress_bounded(&br_bytes, "br", 4096).unwrap().as_ref(), payload);

    // zstd
    let zstd_bytes = zstd::stream::encode_all(&payload[..], 3).unwrap();
    assert_eq!(decompress_bounded(&zstd_bytes, "zstd", 4096).unwrap().as_ref(), payload);

    // stacked: gzip then br
    let mut stacked_bytes = Vec::new();
    {
        let mut bw = brotli::CompressorWriter::new(&mut stacked_bytes, 4096, 4, 20);
        bw.write_all(&gz_bytes).unwrap();
    }
    assert_eq!(decompress_bounded(&stacked_bytes, "gzip, br", 4096).unwrap().as_ref(), payload);

    // gzip that unpacks large: 2 MB zeroes compressed to a few KB, capped at 64 KB
    let zeroes = vec![b'A'; 2 * 1024 * 1024];
    let mut oversized_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    oversized_enc.write_all(&zeroes).unwrap();
    let oversized = oversized_enc.finish().unwrap();
    assert!(oversized.len() < 16 * 1024, "oversized should compress small, got {}", oversized.len());
    let err = decompress_bounded(&oversized, "gzip", 64 * 1024).unwrap_err();
    assert!(matches!(err, HttpGuardError::ResponseTooLarge(65536)), "expected ResponseTooLarge, got {err:?}");
}

#[tokio::test]
async fn d6_multi_address_failover_tries_second_ip() {
    use kf_proof::http_guard::{fire_pinned_hop, PinnedHost};
    use std::net::IpAddr;

    // Bind IPv4 loopback only; try IPv6 loopback (::1, refused) FIRST, then 127.0.0.1 (alive).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    });

    let pinned = PinnedHost {
        url: url::Url::parse(&format!("http://127.0.0.1:{}/ok", addr.port())).unwrap(),
        servername: "127.0.0.1".to_string(),
        port: addr.port(),
        addresses: vec![
            "::1".parse::<IpAddr>().unwrap(),
            "127.0.0.1".parse::<IpAddr>().unwrap(),
        ],
        dns_lookups: 1,
    };
    let opts = HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        timeout: Duration::from_secs(5),
        body_stall_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };
    let (status, _, body) = fire_pinned_hop(&pinned, "GET", &HashMap::new(), None, &opts)
        .await
        .expect("should fail over from ::1 to 127.0.0.1");
    srv.abort();
    assert_eq!(status, 200);
    assert_eq!(body.as_ref(), b"ok");
}

#[tokio::test]
async fn fuzz_regression_golden_cases_pass() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../golden/fuzz-regressions.json"))
        .expect("read golden/fuzz-regressions.json");
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let method = c["method"].as_str().unwrap();
        let body_type = c["bodyType"].as_str().unwrap();
        let body_val = c["body"].clone();
        let expected_ct = c["expectedContentType"].as_str().unwrap().to_string();
        let expected_body = c["expectedBody"].as_str().unwrap().to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let (hdrs, body) = req.split_once("\r\n\r\n").unwrap_or((&req, ""));
            let ct = hdrs
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-type") { Some(v.trim().to_string()) } else { None }
                })
                .unwrap_or_default();
            let resp_body = serde_json::json!({ "contentType": ct, "body": body }).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let snap: RunSnapshot = serde_json::from_value(serde_json::json!({
            "runId": id, "creds": { "01950000-0000-7000-8000-000000000001": { "authType": "NONE" } },
            "nodes": [{
                "id": "h1",
                "componentId": "kineticflux.http_request",
                "componentVersion": 9,
                "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": method, "url": format!("http://{addr}/echo"), "bodyType": body_type, "body": body_val, "maxAttempts": 1 }
            }],
            "edges": []
        }))
        .unwrap();
        let res = execute_run(&snap, &HashMap::new(), &fixed_opts()).await;
        srv.abort();
        assert_eq!(res.status, "SUCCEEDED", "case {id} failed: {:?}", res.error);
        let parsed: serde_json::Value = serde_json::from_str(res.outputs["h1"]["body"].as_str()).unwrap();
        assert_eq!(parsed["contentType"], expected_ct, "case {id} content-type");
        assert_eq!(parsed["body"], expected_body, "case {id} body");
    }
}
