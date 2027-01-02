use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use kf_engine::aws_sigv4::{self, SigV4Request};
use kf_engine::connectors::groups::g15::common::azure_shared_key_auth;
use kf_engine::connectors::passthrough::{
    run_passthrough_dynamic, validate_user_header,
};
use kf_engine::connectors::registry::ConnectorContext;
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_engine::http_guard::{
    guarded_fetch, guarded_fetch_stream, header_value_to_latin1_bytes, is_valid_header_value,
    normalize_header_value, EffectWitness, HttpGuardError, HttpGuardOptions,
};
use kf_engine::redact::SecretTexts;
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_capture_server(
    status: u16,
    extra_headers: Vec<(String, String)>,
    body: &'static str,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            seen_c.lock().unwrap().push(text);
            let mut hdr_block = String::new();
            for (k, v) in &extra_headers {
                hdr_block.push_str(&format!("{k}: {v}\r\n"));
            }
            let resp = format!(
                "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\n{hdr_block}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    (format!("http://127.0.0.1:{port}"), seen)
}

#[test]
fn normalize_and_secret_texts_trim_http_whitespace() {
    assert_eq!(normalize_header_value(" \t\r\nabc \r\n\t "), "abc");
    assert_eq!(normalize_header_value("a\nb"), "a\nb");
    assert!(is_valid_header_value("abc\tdef"));
    assert!(is_valid_header_value("caf\u{00e9}"));
    assert!(!is_valid_header_value("a\nb"));
    assert!(!is_valid_header_value("a\u{0100}b"));

    let mut st = SecretTexts::default();
    st.add_stored("tok_secret_12345\n");
    assert_eq!(
        st.redact_text("echoed tok_secret_12345 in body"),
        "echoed [REDACTED] in body"
    );

    let mut short = SecretTexts::default();
    short.add_stored(" s9\r\n");
    assert_eq!(short.redact_text("s9"), "[REDACTED]");
}

#[tokio::test]
async fn guarded_fetch_and_stream_trim_and_strip_cross_origin() {
    let (target_origin, target_seen) = spawn_capture_server(200, vec![], r#"{"ok":true}"#).await;
    let (redir_origin, _redir_seen) = spawn_capture_server(
        302,
        vec![("Location".into(), format!("{target_origin}/dest"))],
        "",
    )
    .await;

    let opts = HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        credential_headers: HashMap::from([("x-api-key".into(), "  cred_val_123\r\n".into())]),
        ..Default::default()
    };
    let witness = EffectWitness::default();

    // Direct request trims headers before sending.
    let mut headers = HashMap::from([
        ("Authorization".into(), " \tBearer tok_abc\r\n ".into()),
        ("x-api-key".into(), "  cred_val_123\r\n".into()),
    ]);
    let resp = guarded_fetch(
        &format!("{target_origin}/direct"),
        "GET",
        headers.clone(),
        None,
        &opts,
        &witness,
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 200);
    let raw_req = target_seen.lock().unwrap().remove(0);
    assert!(
        raw_req.lines().any(|l| l.eq_ignore_ascii_case("authorization: Bearer tok_abc")),
        "expected trimmed authorization header in: {raw_req:?}"
    );
    assert!(
        raw_req.lines().any(|l| l.eq_ignore_ascii_case("x-api-key: cred_val_123")),
        "expected trimmed x-api-key header in: {raw_req:?}"
    );

    // Cross-origin redirect strips credential header even though credential_headers had trailing \r\n.
    headers.insert("user-agent".into(), "  cred_val_123\r\n".into());
    let resp = guarded_fetch(
        &format!("{redir_origin}/start"),
        "GET",
        headers.clone(),
        None,
        &opts,
        &witness,
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 200);
    let redir_req = target_seen.lock().unwrap().remove(0).to_ascii_lowercase();
    assert!(!redir_req.contains("authorization:"), "auth leaked: {redir_req}");
    assert!(!redir_req.contains("x-api-key:"), "x-api-key leaked: {redir_req}");
    assert!(!redir_req.contains("user-agent:"), "credential-valued safelisted header leaked: {redir_req}");

    // Streaming path trims headers AND strips cross-origin credentials.
    let stream_resp = guarded_fetch_stream(
        &format!("{target_origin}/stream"),
        "GET",
        HashMap::from([("Authorization".into(), "\tBearer stream_tok\n".into())]),
        None,
        &opts,
        &witness,
    )
    .await
    .unwrap();
    assert_eq!(stream_resp.status, 200);
    let raw_stream = target_seen.lock().unwrap().remove(0);
    assert!(
        raw_stream.lines().any(|l| l.eq_ignore_ascii_case("authorization: Bearer stream_tok")),
        "expected trimmed stream authorization header in: {raw_stream:?}"
    );

    let stream_redir = guarded_fetch_stream(
        &format!("{redir_origin}/stream-redir"),
        "GET",
        headers,
        None,
        &opts,
        &witness,
    )
    .await
    .unwrap();
    assert_eq!(stream_redir.status, 200);
    let raw_stream_redir = target_seen.lock().unwrap().remove(0).to_ascii_lowercase();
    assert!(!raw_stream_redir.contains("authorization:"), "stream auth leaked: {raw_stream_redir}");
    assert!(!raw_stream_redir.contains("x-api-key:"), "stream x-api-key leaked: {raw_stream_redir}");
    assert!(!raw_stream_redir.contains("user-agent:"), "stream cred-valued ua leaked: {raw_stream_redir}");
}

#[tokio::test]
async fn middle_bad_header_chars_name_header_and_never_echo_value() {
    let (origin, seen) = spawn_capture_server(200, vec![], "{}").await;
    let opts = HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        ..Default::default()
    };
    let witness = EffectWitness::default();

    for (val, expect_why) in [
        ("s3cr3t\nmore", "line break"),
        ("s3cr3t\rmore", "line break"),
        ("s3cr3t\x00more", "control character"),
        ("s3cr3t\x7fmore", "control character"),
        ("s3cr3t\u{0100}more", "above U+00FF"),
        ("\u{feff}s3cr3t", "above U+00FF"),
        ("s3cr3t\u{2028}", "above U+00FF"),
    ] {
        let err = guarded_fetch(
            &format!("{origin}/x"),
            "GET",
            HashMap::from([("x-custom-secret".into(), val.into())]),
            None,
            &opts,
            &witness,
        )
        .await
        .err()
        .expect("expected InvalidHeader error");
        assert!(matches!(err, HttpGuardError::InvalidHeader(_)));
        let msg = err.to_string();
        assert!(!msg.contains("host header/value mismatch"), "old message: {msg}");
        assert!(msg.contains("x-custom-secret"), "missing header name: {msg}");
        assert!(msg.contains(expect_why), "expected {expect_why:?} in {msg:?}");
        assert!(!msg.contains("s3cr3t"), "leaked value: {msg}");
    }
    assert!(seen.lock().unwrap().is_empty(), "must not send request on invalid header");
}

#[tokio::test]
async fn passthrough_trims_headers_and_allows_latin1_auth() {
    assert!(validate_user_header("demo", "X-Test", "  ok\r\n").is_ok());
    assert!(validate_user_header("demo", "X-Test", "bad\nline").is_err());

    let (origin, seen) = spawn_capture_server(200, vec![], r#"{"ok":true}"#).await;
    let creds = ResolvedConnectorCreds {
        vendor: Some("demo".into()),
        auth_type: "API_KEY".into(),
        creds: Value::Null,
    };
    let inputs = json!({
        "method": "GET",
        "path": "/v1/items",
        "headers": { "X-User": "  val_u\r\n" }
    });
    let http_opts = HttpGuardOptions {
        test_origin_rewrites: HashMap::from([("https://api.example.com".into(), origin)]),
        test_block_unrewritten_origins: true,
        ..Default::default()
    };
    let witness = EffectWitness::default();
    let clock = || "2027-01-01T00:00:00.000Z".to_string();
    let ctx = ConnectorContext {
        component_id: "demo.demo_api_request",
        version: 1,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&creds),
        http_opts: &http_opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock,
        flow_run_id: "r-j27",
        vertex_id: "v1",
        instant_rate_limit_sleep: true,
        loop_iteration_path: None,
        idempotency_scope: None,
    };
    let res = run_passthrough_dynamic(
        &ctx,
        "demo",
        "Demo",
        "https://api.example.com/\n",
        &[],
        None,
        vec![("Authorization".into(), "  Bearer caf\u{00e9}\r\n".into())],
        vec![],
    )
    .await
    .unwrap();
    assert_eq!(res["status"], 200);
    let raw = seen.lock().unwrap().remove(0);
    assert!(
        raw.starts_with("GET /v1/items HTTP/1.1"),
        "expected clean single-slash path, got: {:?}",
        raw.lines().next()
    );
    assert!(
        raw.lines().any(|l| l.eq_ignore_ascii_case("x-user: val_u")),
        "expected trimmed x-user header in: {raw:?}"
    );
    assert!(
        raw.to_ascii_lowercase().contains("authorization: bearer caf"),
        "expected latin-1 auth header sent: {raw:?}"
    );
}

#[test]
fn azure_and_aws_signers_use_trimmed_header_values() {
    let key_b64 = "aGVsbG8gd29ybGQgMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=";
    let clean_hdrs = HashMap::from([
        ("content-type".into(), "application/json".into()),
        ("x-ms-date".into(), "Fri, 01 Jan 2027 00:00:00 GMT".into()),
        ("x-ms-version".into(), "2023-11-03".into()),
    ]);
    let padded_hdrs = HashMap::from([
        ("content-type".into(), "  application/json\r\n".into()),
        ("x-ms-date".into(), "\tFri, 01 Jan 2027 00:00:00 GMT \n".into()),
        ("x-ms-version".into(), "2023-11-03\r\n".into()),
    ]);
    assert_eq!(
        azure_shared_key_auth("acct", key_b64, "GET", "/c/b", &[], &clean_hdrs),
        azure_shared_key_auth("acct", key_b64, "GET", "/c/b", &[], &padded_hdrs),
    );

    let s1 = aws_sigv4::sign_sigv4(&SigV4Request {
        method: "GET",
        canonical_uri: "/",
        canonical_query: "",
        host: "s3.us-east-1.amazonaws.com",
        region: "us-east-1",
        service: "s3",
        access_key_id: "AKIAEXAMPLE",
        secret_access_key: "secret",
        session_token: Some("tok"),
        amz_date: "20270101T000000Z",
        payload_hash: aws_sigv4::UNSIGNED_PAYLOAD,
        extra_headers: &[("x-custom", "val")],
    });
    let s2 = aws_sigv4::sign_sigv4(&SigV4Request {
        method: "GET",
        canonical_uri: "/",
        canonical_query: "",
        host: " s3.us-east-1.amazonaws.com\n",
        region: "us-east-1",
        service: "s3",
        access_key_id: "AKIAEXAMPLE",
        secret_access_key: "secret",
        session_token: Some("  tok\r\n"),
        amz_date: "20270101T000000Z",
        payload_hash: aws_sigv4::UNSIGNED_PAYLOAD,
        extra_headers: &[("x-custom", "\tval\r\n")],
    });
    assert_eq!(s1["authorization"], s2["authorization"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn connector_steps_with_trailing_newline_keys_and_urls_succeed() {
    for (comp, origin, creds, data) in [
        (
            "bitly.bitly_api_request",
            "https://api-ssl.bitly.com",
            json!({"authType":"API_KEY","apiKey":"tok_1\n","accessToken":"tok_1\n"}),
            json!({"method":"GET","path":"/v4/user"}),
        ),
        (
            "slack.slack_list_channels",
            "https://slack.com",
            json!({"authType":"BOT_TOKEN","botToken":"xoxb-1\n","accessToken":"xoxb-1\n","apiKey":"xoxb-1\n"}),
            json!({}),
        ),
        (
            "github.github_api_request",
            "https://api.github.com",
            json!({"authType":"GITHUB_PAT","authMode":"pat","token":"ghp_1\n","apiKey":"ghp_1\n"}),
            json!({"method":"GET","path":"/user"}),
        ),
        (
            "elasticsearch.elasticsearch_list_indices",
            "https://es.example.com",
            json!({"authType":"API_KEY","baseUrl":"https://es.example.com/\n","username":"e","password":"p"}),
            json!({}),
        ),
    ] {
        let body = if comp.starts_with("elasticsearch") {
            "[]"
        } else if comp.starts_with("slack") {
            r#"{"ok":true,"channels":[]}"#
        } else {
            r#"{"ok":true}"#
        };
        let (local, seen) = spawn_capture_server(200, vec![], body).await;
        let id = "01a2cc6f-61a1-7008-a9e7-076f74d5f633";
        let mut d = data;
        d["connectorInstanceId"] = json!(id);
        let snap: RunSnapshot = serde_json::from_value(json!({
            "runId": "r-j27",
            "creds": { id: creds },
            "nodes": [{ "id": "v1", "componentId": comp, "componentVersion": 1, "data": d }],
            "edges": []
        }))
        .unwrap();
        let o = EngineOptions {
            test_origin_rewrites: HashMap::from([(origin.to_string(), local)]),
            collect_events: true,
            ..Default::default()
        };
        let r = execute_run(&snap, &HashMap::new(), &o).await;
        assert_eq!(r.status, "SUCCEEDED", "{comp} failed: {:?}", r.error);
        let req = seen.lock().unwrap().remove(0);
        let auth = req
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
            .unwrap_or("");
        assert!(!auth.contains('\n') && !auth.contains('\r'), "untrimmed auth: {auth:?}");
        if comp.starts_with("elasticsearch") {
            assert!(
                req.lines().next().unwrap_or("").starts_with("GET /_cat/indices"),
                "expected clean single-slash ES path, got {:?}",
                req.lines().next()
            );
        }
    }
}

async fn spawn_raw_capture_server() -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            seen_c.lock().unwrap().push(buf[..n].to_vec());
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            let _ = sock.write_all(resp).await;
        }
    });
    (format!("http://127.0.0.1:{port}"), seen)
}

#[tokio::test]
async fn latin1_header_values_send_single_bytes_on_the_wire() {
    let hv = header_value_to_latin1_bytes("x-latin1", "caf\u{00e9}").unwrap();
    assert_eq!(hv.as_bytes(), b"caf\xe9");
    assert!(header_value_to_latin1_bytes("x-bad", "a\u{0100}b").is_err());

    let (origin, seen) = spawn_raw_capture_server().await;
    let opts = HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        ..Default::default()
    };
    let witness = EffectWitness::default();
    let headers = HashMap::from([
        ("x-latin1".into(), "caf\u{00e9}".into()),
        ("x-ff".into(), " \u{00ff} ".into()),
    ]);

    let resp = guarded_fetch(
        &format!("{origin}/fetch"),
        "GET",
        headers.clone(),
        None,
        &opts,
        &witness,
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 200);

    let stream_resp = guarded_fetch_stream(
        &format!("{origin}/stream"),
        "GET",
        headers,
        None,
        &opts,
        &witness,
    )
    .await
    .unwrap();
    assert_eq!(stream_resp.status, 200);

    let raw_reqs = seen.lock().unwrap().clone();
    assert_eq!(raw_reqs.len(), 2);
    for (label, raw) in [("guarded_fetch", &raw_reqs[0]), ("guarded_fetch_stream", &raw_reqs[1])] {
        let lower: Vec<u8> = raw.iter().map(|b| b.to_ascii_lowercase()).collect();
        let needle_ok = b"x-latin1: caf\xe9\r\n";
        let needle_utf8 = b"caf\xc3\xa9";
        let needle_ff = b"x-ff: \xff\r\n";
        assert!(
            lower.windows(needle_ok.len()).any(|w| w == needle_ok),
            "{label} missing single-byte Latin-1 header in {raw:?}"
        );
        assert!(
            !lower.windows(needle_utf8.len()).any(|w| w == needle_utf8),
            "{label} sent UTF-8 C3 A9 instead of Latin-1 E9 in {raw:?}"
        );
        assert!(
            lower.windows(needle_ff.len()).any(|w| w == needle_ff),
            "{label} missing trimmed single-byte 0xFF header in {raw:?}"
        );
    }
}
