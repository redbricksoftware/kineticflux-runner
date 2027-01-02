use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use kf_proof::components::declarative_v1::{
    run_declarative_v1, scan_graphql_operations, validate_data_path, ConnectorDescriptionV1,
};
use kf_proof::http_guard::{EffectWitness, HttpGuardOptions};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct RecordedReq {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

#[derive(Debug, Clone)]
struct MockReply {
    status: u16,
    content_type: &'static str,
    extra_headers: Vec<(&'static str, String)>,
    body: String,
}

async fn start_server(replies: Vec<MockReply>) -> (String, Arc<Mutex<Vec<RecordedReq>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = Arc::clone(&recorded);
    let replies = Arc::new(Mutex::new(std::collections::VecDeque::from(replies)));

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let rec_c = Arc::clone(&rec_clone);
            let rep_c = Arc::clone(&replies);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head_str.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut rl = req_line.split_whitespace();
                let method = rl.next().unwrap_or("").to_string();
                let target = rl.next().unwrap_or("").to_string();
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                for line in lines {
                    if line.is_empty() { continue; }
                    if let Some((k, v)) = line.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let vt = v.trim().to_string();
                        if kl == "content-length" { content_len = vt.parse().unwrap_or(0); }
                        headers.push((kl, vt));
                    }
                }
                while buf.len() < header_end + content_len {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len.min(buf.len() - header_end)]).to_string();
                rec_c.lock().unwrap().push(RecordedReq { method, target, headers, body });

                let rep = rep_c.lock().unwrap().pop_front().unwrap_or(MockReply {
                    status: 500,
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: "{}".into(),
                });
                let mut resp_bytes = format!("HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n", rep.status, rep.body.len());
                if !rep.content_type.is_empty() {
                    resp_bytes.push_str(&format!("Content-Type: {}\r\n", rep.content_type));
                }
                for (k, v) in rep.extra_headers {
                    resp_bytes.push_str(&format!("{k}: {v}\r\n"));
                }
                resp_bytes.push_str("\r\n");
                resp_bytes.push_str(&rep.body);
                let _ = sock.write_all(resp_bytes.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), recorded)
}

fn load_desc(rel: &str) -> ConnectorDescriptionV1 {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("declarative").join(rel);
    let txt = std::fs::read_to_string(&p).expect("read desc");
    ConnectorDescriptionV1::parse_and_validate(&txt).unwrap_or_else(|e| panic!("invalid {rel}: {e}"))
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

fn local_opts() -> HttpGuardOptions {
    HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        ..Default::default()
    }
}

#[test]
fn h5_schema_rejections_and_datapath_grammar() {
    // H5.5 dataPath.ts strict checks
    for ok_path in ["$", "$.a.b", "$['str::email']", "$.people[0].person_id", "$.items[999999]", "$['it\\'s']"] {
        assert!(validate_data_path(ok_path).is_ok(), "should accept {ok_path}");
    }
    for bad_path in ["foo", "$.__proto__.id", "$.constructor", "$.prototype", "$['__proto__']", "$[\"double\"]", "$[1234567]", "$['bad{brace}']"] {
        assert!(validate_data_path(bad_path).is_err(), "should reject {bad_path}");
    }

    let ortto_txt = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("declarative/ortto-create-contact.json")).unwrap();
    let monday_txt = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("declarative/monday-list-boards.json")).unwrap();

    // H5.1: read-only POST without reason
    let mut bad_ro: Value = serde_json::from_str(&ortto_txt).unwrap();
    bad_ro["safety"] = json!({"kind": "read-only", "methodReason": null});
    assert!(ConnectorDescriptionV1::parse_and_validate(&bad_ro.to_string()).is_err());

    // H5.1: GraphQL mutation declared read-only
    let mut bad_mut: Value = serde_json::from_str(&monday_txt).unwrap();
    bad_mut["request"]["body"]["query"] = json!("mutation { create_item { id } }");
    assert!(ConnectorDescriptionV1::parse_and_validate(&bad_mut.to_string()).is_err());

    // H5.3 / H5.7 / H5.8 / H5.9: reject legacy/pruned/missing fields
    for (k, v) in [("if", json!("x")), ("loop", json!({})), ("retry", json!({})), ("namedBlocks", json!([])), ("pathAllowPattern", json!("^/"))] {
        let mut bad: Value = serde_json::from_str(&ortto_txt).unwrap();
        bad[k] = v;
        assert!(ConnectorDescriptionV1::parse_and_validate(&bad.to_string()).is_err(), "should reject key {k}");
    }
    let mut bare_sub: Value = serde_json::from_str(&ortto_txt).unwrap();
    bare_sub["host"] = json!({"kind": "subdomain-template", "credentialField": "sub", "label": "Sub", "template": "https://{subdomain}"});
    assert!(ConnectorDescriptionV1::parse_and_validate(&bare_sub.to_string()).is_err());

    let mut bad_proto: Value = serde_json::from_str(&ortto_txt).unwrap();
    bad_proto["successProof"]["bodyProof"] = json!({"kind": "written-id", "paths": ["$.__proto__.id"]});
    assert!(ConnectorDescriptionV1::parse_and_validate(&bad_proto.to_string()).is_err());

    let mut missing_limits: Value = serde_json::from_str(&ortto_txt).unwrap();
    missing_limits["limits"] = json!({"timeoutMs": 30000});
    assert!(ConnectorDescriptionV1::parse_and_validate(&missing_limits.to_string()).is_err());

    // H5.8: unimplemented kind rejected
    let mut hmac: Value = serde_json::from_str(&ortto_txt).unwrap();
    hmac["signIn"] = json!({"kind": "hmac-signature", "secretField": "s", "headerName": "X-Sig", "algorithm": "sha256"});
    assert!(ConnectorDescriptionV1::parse_and_validate(&hmac.to_string()).is_err());
}

#[tokio::test]
async fn h5_write_429_vs_500_and_redirect_credential_strip() {
    let witness = EffectWitness::default();

    // H5.2: Ortto HTTP 429 is retryable & NOT repeat_unsafe; HTTP 500 is NOT retryable & IS repeat_unsafe.
    let (base, _) = start_server(vec![
        MockReply { status: 429, content_type: "application/json", extra_headers: vec![], body: r#"{"message":"slow down"}"#.into() },
        MockReply { status: 500, content_type: "application/json", extra_headers: vec![], body: r#"{"message":"boom"}"#.into() },
    ]).await;
    let ortto = load_desc("ortto-create-contact.json");
    let e429 = run_declarative_v1(&ortto, &obj(json!({"connectorInstanceId":"o1","email":"a@b.com"})), "API_KEY", &obj(json!({"apiKey":"SECRET","apiHost":"https://api.ap3api.com"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(e429.code, "CONNECTOR_RATE_LIMITED");
    assert!(e429.retryable);
    assert!(!e429.repeat_unsafe);
    let e500 = run_declarative_v1(&ortto, &obj(json!({"connectorInstanceId":"o1","email":"a@b.com"})), "API_KEY", &obj(json!({"apiKey":"SECRET","apiHost":"https://api.ap3api.com"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(e500.code, "CONNECTOR_NETWORK_ERROR");
    assert!(!e500.retryable);
    assert!(e500.repeat_unsafe);

    // H5.4: Cross-origin 302 redirect NEVER leaks credentials for bearer, raw-header, api-key-header, or token-exchange.
    let (target_base, target_reqs) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"data":[],"entries":[],"people":[{"person_id":"p1"}]}"#.into() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"data":[],"entries":[]}"#.into() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"data":[],"entries":[]}"#.into() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"entries":[]}"#.into() },
    ]).await;
    let (redir_base, _) = start_server(vec![
        MockReply { status: 302, content_type: "", extra_headers: vec![("Location", format!("{target_base}/hop"))], body: String::new() },
        MockReply { status: 302, content_type: "", extra_headers: vec![("Location", format!("{target_base}/hop"))], body: String::new() },
        MockReply { status: 302, content_type: "", extra_headers: vec![("Location", format!("{target_base}/hop"))], body: String::new() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"access_token":"MINTED_SECRET"}"#.into() },
        MockReply { status: 302, content_type: "", extra_headers: vec![("Location", format!("{target_base}/hop"))], body: String::new() },
    ]).await;

    let cvent = load_desc("cvent-list-events.json");
    let _ = run_declarative_v1(&cvent, &obj(json!({"connectorInstanceId":"v1"})), "CVENT_OAUTH2", &obj(json!({"accessToken":"BEARER_SECRET"})), &local_opts(), &witness, Some(&redir_base), None).await;

    let pm = load_desc("h5-sample20/postmark-list-templates.json");
    let _ = run_declarative_v1(&pm, &obj(json!({"connectorInstanceId":"p1"})), "API_KEY", &obj(json!({"serverToken":"APIKEY_SECRET"})), &local_opts(), &witness, Some(&redir_base), None).await;

    let boxd = load_desc("box-list-folder.json");
    let _ = run_declarative_v1(&boxd, &obj(json!({"connectorInstanceId":"b1","folderId":"0"})), "API_KEY", &obj(json!({"authMode":"ccg","clientId":"cid","clientSecret":"sec","boxSubjectType":"enterprise","boxSubjectId":"e1"})), &local_opts(), &witness, Some(&redir_base), Some(&format!("{redir_base}/oauth2/token"))).await;

    let captured = target_reqs.lock().unwrap();
    assert!(!captured.is_empty());
    for req in captured.iter() {
        for (k, v) in &req.headers {
            assert_ne!(k, "authorization", "leaked Authorization cross-origin: {v}");
            assert_ne!(k, "x-postmark-server-token", "leaked X-Postmark-Server-Token cross-origin");
            assert!(!v.contains("SECRET"), "leaked secret value in header {k}: {v}");
        }
    }
    let _ = HashMap::<String, String>::new();
}

#[tokio::test]
async fn five_core_plus_six_sample20_connectors_run_over_http_guard() {
    let witness = EffectWitness::default();

    // 1. Box CCG + 401 re-mint
    let (base, reqs) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"access_token":"m1"}"#.into() },
        MockReply { status: 401, content_type: "application/json", extra_headers: vec![], body: r#"{"message":"expired"}"#.into() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"access_token":"m2"}"#.into() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"entries":[{"id":"f1","type":"file","name":"a.pdf","size":42}]}"#.into() },
    ]).await;
    let out = run_declarative_v1(&load_desc("box-list-folder.json"), &obj(json!({"connectorInstanceId":"b1","folderId":"0"})), "API_KEY", &obj(json!({"authMode":"ccg","clientId":"cid","clientSecret":"sec","boxSubjectType":"enterprise","boxSubjectId":"e1"})), &local_opts(), &witness, Some(&base), Some(&format!("{base}/oauth2/token"))).await.unwrap();
    assert_eq!(out["totalCount"], json!(1));
    assert_eq!(reqs.lock().unwrap().len(), 4);

    // 2. Postmark list templates (from sample 20)
    let (base, _) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"TotalCount":1,"Templates":[{"TemplateId":10,"Name":"Welcome","Subject":"Hi","Active":true}]}"#.into() },
    ]).await;
    let out = run_declarative_v1(&load_desc("h5-sample20/postmark-list-templates.json"), &obj(json!({"connectorInstanceId":"p1"})), "API_KEY", &obj(json!({"serverToken":"t"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    assert_eq!(out["totalCount"], json!(1));
    assert_eq!(out["templates"][0]["templateId"], json!(10));

    // 3. SmartRecruiters create candidate (from sample 20, write-unsafe)
    let (base, _) = start_server(vec![
        MockReply { status: 201, content_type: "application/json", extra_headers: vec![], body: r#"{"id":"cand-1","firstName":"Ada","lastName":"Lovelace","email":"a@b.com"}"#.into() },
    ]).await;
    let out = run_declarative_v1(&load_desc("h5-sample20/smartrecruiters-create-candidate.json"), &obj(json!({"connectorInstanceId":"s1","jobId":"j1","firstName":"Ada","lastName":"Lovelace","email":"a@b.com"})), "API_KEY", &obj(json!({"apiKey":"k"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    assert_eq!(out["id"], json!("cand-1"));

    // 4. Cloudflare list DNS records (from sample 20, errors-in-200 success=false)
    let (base, _) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"success":true,"result":[{"id":"r1","type":"A","name":"x.com","content":"1.2.3.4","ttl":120}],"result_info":{"total_count":1}}"#.into() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"success":false,"errors":[{"message":"Invalid zone"}]}"#.into() },
    ]).await;
    let cf = load_desc("h5-sample20/cloudflare-list-dns-records.json");
    let out = run_declarative_v1(&cf, &obj(json!({"connectorInstanceId":"cf1","zoneId":"z1"})), "API_KEY", &obj(json!({"apiKey":"k"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    assert_eq!(out["records"][0]["proxied"], json!(false));
    let cf_err = run_declarative_v1(&cf, &obj(json!({"connectorInstanceId":"cf1","zoneId":"z1"})), "API_KEY", &obj(json!({"apiKey":"k"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(cf_err.message, "Invalid zone");

    // 5. PayPal capture order (from sample 20, write-idempotent + PayPal-Request-Id header)
    let (base, reqs) = start_server(vec![
        MockReply { status: 201, content_type: "application/json", extra_headers: vec![], body: r#"{"status":"COMPLETED","purchase_units":[{"payments":{"captures":[{"id":"CAP-1"}]}}]}"#.into() },
    ]).await;
    let out = run_declarative_v1(&load_desc("h5-sample20/paypal-capture-order.json"), &obj(json!({"connectorInstanceId":"pp1","orderId":"ORD-1","idempotencyKey":"idem-42"})), "PAYPAL_OAUTH2", &obj(json!({"accessToken":"t","environment":"sandbox"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    assert_eq!(out["captureId"], json!("CAP-1"));
    assert!(reqs.lock().unwrap()[0].headers.iter().any(|(k, v)| k == "paypal-request-id" && v == "idem-42"));

    // 6. Facebook get page & YouTube search (H5.6 ordered thumbnail paths)
    let (base, _) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"id":"pg1","name":"Acme","fan_count":99}"#.into() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"pageInfo":{"totalResults":1},"items":[{"id":{"videoId":"v1"},"snippet":{"title":"Demo","thumbnails":{"medium":{"url":"https://i.ytimg.com/m.jpg"}}}}]}"#.into() },
    ]).await;
    let fb = run_declarative_v1(&load_desc("h5-sample20/facebook-get-page.json"), &obj(json!({"connectorInstanceId":"f1","pageId":"pg1"})), "API_KEY", &obj(json!({"accessToken":"t"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    assert_eq!(fb["fanCount"], json!(99));
    let yt = run_declarative_v1(&load_desc("h5-sample20/youtube-search-videos.json"), &obj(json!({"connectorInstanceId":"y1","query":"rust"})), "API_KEY", &obj(json!({"apiKey":"k"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    assert_eq!(yt["videos"][0]["thumbnailUrl"], json!("https://i.ytimg.com/m.jpg"));
}

#[test]
fn j1_graphql_operation_scanner_and_schema_rejections() {
    assert_eq!(scan_graphql_operations("query { boards { id } }"), vec!["query"]);
    assert_eq!(scan_graphql_operations("{ boards { id } }"), vec!["query"]);
    assert_eq!(scan_graphql_operations("fragment F on X { id } query Q { ...F }"), vec!["query"]);
    assert_eq!(
        scan_graphql_operations("# mutation fake\nquery Q(a: \"mutation real\") { id }"),
        vec!["query"]
    );
    assert_eq!(
        scan_graphql_operations("query A { id } mutation B { del }"),
        vec!["query", "mutation"]
    );

    let monday_txt = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("declarative/monday-list-boards.json")).unwrap();
    let mut multi: Value = serde_json::from_str(&monday_txt).unwrap();
    multi["request"]["body"]["query"] = json!("query A { boards { id } } mutation B { delete_item { id } }");
    assert!(ConnectorDescriptionV1::parse_and_validate(&multi.to_string()).is_err());

    let ortto_txt = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("declarative/ortto-create-contact.json")).unwrap();
    let mut both_pw: Value = serde_json::from_str(&ortto_txt).unwrap();
    both_pw["signIn"] = json!({"kind": "basic", "usernameField": "u", "passwordField": "p", "passwordLiteral": ""});
    assert!(ConnectorDescriptionV1::parse_and_validate(&both_pw.to_string()).is_err());

    let mut no_pw: Value = serde_json::from_str(&ortto_txt).unwrap();
    no_pw["signIn"] = json!({"kind": "basic", "usernameField": "u", "passwordField": null, "passwordLiteral": null});
    assert!(ConnectorDescriptionV1::parse_and_validate(&no_pw.to_string()).is_err());

    let mut bad_loop: Value = serde_json::from_str(&ortto_txt).unwrap();
    bad_loop["pages"] = json!({"kind": "offset-loop", "itemsPath": "$.people", "offsetParam": "o", "limitParam": "l", "startOffset": 0, "pageSize": 10, "maxItemsInput": null, "defaultMaxItems": 10, "maxItemsHardLimit": 100, "maxPages": 5, "maxTotalBytes": 10240, "stopMode": "exact", "nextOffsetPath": null});
    assert!(ConnectorDescriptionV1::parse_and_validate(&bad_loop.to_string()).is_err());

    let mut bad_rule: Value = serde_json::from_str(&ortto_txt).unwrap();
    bad_rule["errors"]["rules"] = json!([{"kind": "http-status", "httpStatuses": [500], "code": "CONNECTOR_NETWORK_ERROR", "retryable": true}]);
    assert!(ConnectorDescriptionV1::parse_and_validate(&bad_rule.to_string()).is_err());
}

#[tokio::test]
async fn j1_building_blocks_basic_passthrough_error_rules_and_offset_loop() {
    let witness = EffectWitness::default();

    // 1. Basic auth (literal suffix + two-field) cross-origin redirect NEVER leaks Authorization
    let (target_base, target_reqs) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"Fields":[]}"#.into() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"ok":true}"#.into() },
    ]).await;
    let (redir_base, _) = start_server(vec![
        MockReply { status: 302, content_type: "", extra_headers: vec![("Location", format!("{target_base}/hop"))], body: String::new() },
        MockReply { status: 302, content_type: "", extra_headers: vec![("Location", format!("{target_base}/hop"))], body: String::new() },
    ]).await;
    let _ = run_declarative_v1(&load_desc("j1-blocks/wufoo-get-form-fields.json"), &obj(json!({"connectorInstanceId":"w1","formHash":"z1"})), "API_KEY", &obj(json!({"subdomain":"acme","apiKey":"WF_BASIC_SECRET"})), &local_opts(), &witness, Some(&redir_base), None).await;
    let _ = run_declarative_v1(&load_desc("j1-blocks/aircall-api-request.json"), &obj(json!({"connectorInstanceId":"a1","method":"GET","path":"/calls"})), "API_KEY", &obj(json!({"apiId":"aid","apiToken":"AC_BASIC_SECRET"})), &local_opts(), &witness, Some(&redir_base), None).await;
    for req in target_reqs.lock().unwrap().iter() {
        for (k, v) in &req.headers {
            assert_ne!(k, "authorization", "leaked Basic Authorization cross-origin: {v}");
            assert!(!v.contains("SECRET"), "leaked secret cross-origin");
        }
    }

    // 1b. Cross-origin 302 MUST drop undeclared headers (not just declared credentials) while keeping Accept.
    let (u_target_base, u_target_reqs) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"ok":true}"#.into() },
    ]).await;
    let (u_redir_base, _) = start_server(vec![
        MockReply { status: 302, content_type: "", extra_headers: vec![("Location", format!("{u_target_base}/hop"))], body: String::new() },
    ]).await;
    let _ = run_declarative_v1(
        &load_desc("j1-blocks/aircall-api-request.json"),
        &obj(json!({
            "connectorInstanceId": "a1",
            "method": "GET",
            "path": "/calls",
            "headers": {
                "X-Undeclared-Vendor-Key": "UNDECLARED_SECRET",
                "clientId": "CLIENT_ID_SECRET",
                "Accept": "application/json"
            }
        })),
        "API_KEY",
        &obj(json!({"apiId": "aid", "apiToken": "AC_BASIC_SECRET"})),
        &local_opts(),
        &witness,
        Some(&u_redir_base),
        None,
    ).await.unwrap();
    let u_captured = u_target_reqs.lock().unwrap();
    assert_eq!(u_captured.len(), 1, "expected exactly 1 cross-origin second hop");
    let u_hdrs: HashMap<&str, &str> = u_captured[0].headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert!(!u_hdrs.contains_key("authorization"));
    assert!(!u_hdrs.contains_key("x-undeclared-vendor-key"));
    assert!(!u_hdrs.contains_key("clientid"));
    assert_eq!(u_hdrs.get("accept"), Some(&"application/json"));
    assert!(!u_captured[0].headers.iter().any(|(_, v)| v.contains("SECRET")));

    // 2. Closed error rules: Toggl 402 quota, Meta 190/613, YouTube 403 daily vs moment
    let (base, _) = start_server(vec![
        MockReply { status: 402, content_type: "application/json", extra_headers: vec![("x-toggl-quota-remaining", "0".into()), ("x-toggl-quota-resets-in", "1800".into())], body: r#"{"message":"Payment required"}"#.into() },
        MockReply { status: 400, content_type: "application/json", extra_headers: vec![], body: r#"{"error":{"message":"bad tok","code":190}}"#.into() },
        MockReply { status: 400, content_type: "application/json", extra_headers: vec![], body: r#"{"error":{"message":"rate limit","code":613}}"#.into() },
        MockReply { status: 403, content_type: "application/json", extra_headers: vec![], body: r#"{"error":{"code":403,"message":"daily","errors":[{"reason":"quotaExceeded","message":"daily"}]}}"#.into() },
        MockReply { status: 403, content_type: "application/json", extra_headers: vec![], body: r#"{"error":{"code":403,"message":"moment","errors":[{"reason":"rateLimitExceeded","message":"moment"}]}}"#.into() },
    ]).await;
    let tg_err = run_declarative_v1(&load_desc("j1-blocks/toggl-list-workspaces.json"), &obj(json!({"connectorInstanceId":"t1"})), "API_KEY", &obj(json!({"apiKey":"k"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(tg_err.code, "CONNECTOR_RATE_LIMITED");
    assert_eq!(tg_err.retry_after_ms, Some(1_800_000));
    assert!(tg_err.message.contains("30 minutes"));

    let fb_desc = load_desc("h5-sample20/facebook-get-page.json");
    let fb_190 = run_declarative_v1(&fb_desc, &obj(json!({"connectorInstanceId":"f1","pageId":"1"})), "API_KEY", &obj(json!({"accessToken":"t"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(fb_190.code, "CONNECTOR_AUTH_FAILED");
    let fb_613 = run_declarative_v1(&fb_desc, &obj(json!({"connectorInstanceId":"f1","pageId":"1"})), "API_KEY", &obj(json!({"accessToken":"t"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(fb_613.code, "CONNECTOR_RATE_LIMITED");

    let yt_desc = load_desc("h5-sample20/youtube-search-videos.json");
    let yt_day = run_declarative_v1(&yt_desc, &obj(json!({"connectorInstanceId":"y1","query":"q"})), "API_KEY", &obj(json!({"apiKey":"k"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(yt_day.code, "CONNECTOR_RATE_LIMITED");
    assert!(!yt_day.retryable);
    let yt_mom = run_declarative_v1(&yt_desc, &obj(json!({"connectorInstanceId":"y1","query":"q"})), "API_KEY", &obj(json!({"apiKey":"k"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(yt_mom.code, "CONNECTOR_RATE_LIMITED");
    assert!(yt_mom.retryable);

    // 3. PASSTHROUGH method safety + path refusal + raiseOnStatus=false
    let (pt_base, pt_reqs) = start_server(vec![
        MockReply { status: 500, content_type: "application/json", extra_headers: vec![], body: r#"{"err":"boom"}"#.into() },
        MockReply { status: 500, content_type: "application/json", extra_headers: vec![], body: r#"{"err":"boom"}"#.into() },
        MockReply { status: 429, content_type: "application/json", extra_headers: vec![("retry-after", "12".into())], body: r#"{"err":"limit"}"#.into() },
        MockReply { status: 404, content_type: "application/json", extra_headers: vec![], body: r#"{"missing":true}"#.into() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"ok":true}"#.into() },
    ]).await;
    let ac = load_desc("j1-blocks/aircall-api-request.json");
    let e_post500 = run_declarative_v1(&ac, &obj(json!({"connectorInstanceId":"a1","method":"POST","path":"/calls","body":{"a":1}})), "API_KEY", &obj(json!({"apiId":"id","apiToken":"tok"})), &local_opts(), &witness, Some(&pt_base), None).await.unwrap_err();
    assert_eq!(e_post500.code, "CONNECTOR_NETWORK_ERROR");
    assert!(!e_post500.retryable);
    assert!(e_post500.repeat_unsafe);
    let e_get500 = run_declarative_v1(&ac, &obj(json!({"connectorInstanceId":"a1","method":"GET","path":"/calls"})), "API_KEY", &obj(json!({"apiId":"id","apiToken":"tok"})), &local_opts(), &witness, Some(&pt_base), None).await.unwrap_err();
    assert_eq!(e_get500.code, "CONNECTOR_NETWORK_ERROR");
    assert!(e_get500.retryable);
    let e_post429 = run_declarative_v1(&ac, &obj(json!({"connectorInstanceId":"a1","method":"POST","path":"/calls"})), "API_KEY", &obj(json!({"apiId":"id","apiToken":"tok"})), &local_opts(), &witness, Some(&pt_base), None).await.unwrap_err();
    assert_eq!(e_post429.code, "CONNECTOR_RATE_LIMITED");
    assert!(e_post429.retryable);
    assert_eq!(e_post429.retry_after_ms, Some(12_000));
    let no_raise = run_declarative_v1(&ac, &obj(json!({"connectorInstanceId":"a1","method":"GET","path":"/missing","raiseOnStatus":false})), "API_KEY", &obj(json!({"apiId":"id","apiToken":"tok"})), &local_opts(), &witness, Some(&pt_base), None).await.unwrap();
    assert_eq!(no_raise["status"], json!(404));
    let _ = run_declarative_v1(&ac, &obj(json!({"connectorInstanceId":"a1","method":"POST","path":"/form","headers":{"Content-Type":"application/x-www-form-urlencoded","Authorization":"other","Host":"other.com"},"body":{"meta":{"id":"9"}}})), "API_KEY", &obj(json!({"apiId":"id","apiToken":"tok"})), &local_opts(), &witness, Some(&pt_base), None).await.unwrap();
    assert_eq!(pt_reqs.lock().unwrap().last().unwrap().body, "meta%5Bid%5D=9");

    for bad_path in ["//other.com/x", "/a/../b", "/a/%2e%2e/b", "/a?x=1"] {
        let err = run_declarative_v1(&ac, &obj(json!({"connectorInstanceId":"a1","method":"GET","path":bad_path})), "API_KEY", &obj(json!({"apiId":"id","apiToken":"tok"})), &local_opts(), &witness, Some(&pt_base), None).await.unwrap_err();
        assert_eq!(err.code, "CONNECTOR_API_ERROR");
    }

    // 4. Offset-loop: Wufoo 2-page lookahead, maxPages, maxTotalBytes, repeated cursor
    let full_100: Vec<Value> = (1..=100).map(|i| json!({"EntryId": i.to_string()})).collect();
    let short_5: Vec<Value> = (101..=105).map(|i| json!({"EntryId": i.to_string()})).collect();
    let (wf_base, wf_reqs) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: json!({"Entries": full_100}).to_string() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: json!({"Entries": []}).to_string() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: json!({"Entries": full_100}).to_string() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: json!({"Entries": short_5}).to_string() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: json!({"Entries": full_100}).to_string() },
        MockReply { status: 200, content_type: "text/html", extra_headers: vec![], body: "<html>bad</html>".into() },
    ]).await;
    let wf_desc = load_desc("j1-blocks/wufoo-get-entries.json");
    let wf1 = run_declarative_v1(&wf_desc, &obj(json!({"connectorInstanceId":"w1","formHash":"z1","maxEntries":100})), "API_KEY", &obj(json!({"subdomain":"acme","apiKey":"k"})), &local_opts(), &witness, Some(&wf_base), None).await.unwrap();
    assert_eq!(wf1["count"], json!(100));
    assert_eq!(wf1["hasMore"], json!(false));
    assert_eq!(wf_reqs.lock().unwrap()[0].target, "/forms/z1/entries.json?pageStart=0&pageSize=100&sort=EntryId&sortDirection=ASC");
    let wf2 = run_declarative_v1(&wf_desc, &obj(json!({"connectorInstanceId":"w1","formHash":"z1","maxEntries":100})), "API_KEY", &obj(json!({"subdomain":"acme","apiKey":"k"})), &local_opts(), &witness, Some(&wf_base), None).await.unwrap();
    assert_eq!(wf2["count"], json!(100));
    assert_eq!(wf2["hasMore"], json!(true));
    let wf_bad = run_declarative_v1(&wf_desc, &obj(json!({"connectorInstanceId":"w1","formHash":"z1","maxEntries":100})), "API_KEY", &obj(json!({"subdomain":"acme","apiKey":"k"})), &local_opts(), &witness, Some(&wf_base), None).await.unwrap_err();
    assert_eq!(wf_bad.code, "CONNECTOR_API_ERROR");

    // Repeated cursor + maxTotalBytes
    let wf_txt = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("declarative/j1-blocks/wufoo-get-entries.json")).unwrap();
    let mut rep_val: Value = serde_json::from_str(&wf_txt).unwrap();
    rep_val["pages"]["pageSize"] = json!(2);
    rep_val["pages"]["nextOffsetPath"] = json!("$.nextOffset");
    let rep_desc = ConnectorDescriptionV1::parse_and_validate(&rep_val.to_string()).unwrap();
    let (rep_base, _) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"Entries":[{"EntryId":"1"},{"EntryId":"2"}],"nextOffset":2}"#.into() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"Entries":[{"EntryId":"3"},{"EntryId":"4"}],"nextOffset":2}"#.into() },
    ]).await;
    let rep_err = run_declarative_v1(&rep_desc, &obj(json!({"connectorInstanceId":"w1","formHash":"z1","maxEntries":100})), "API_KEY", &obj(json!({"subdomain":"acme","apiKey":"k"})), &local_opts(), &witness, Some(&rep_base), None).await.unwrap_err();
    assert!(rep_err.message.contains("already read"));

    let mut byte_val: Value = serde_json::from_str(&wf_txt).unwrap();
    byte_val["pages"]["pageSize"] = json!(2);
    byte_val["pages"]["maxTotalBytes"] = json!(1024);
    let byte_desc = ConnectorDescriptionV1::parse_and_validate(&byte_val.to_string()).unwrap();
    let big = "x".repeat(1200);
    let (byte_base, _) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: json!({"Entries":[{"EntryId":big},{"EntryId":"2"}]}).to_string() },
    ]).await;
    let byte_err = run_declarative_v1(&byte_desc, &obj(json!({"connectorInstanceId":"w1","formHash":"z1","maxEntries":100})), "API_KEY", &obj(json!({"subdomain":"acme","apiKey":"k"})), &local_opts(), &witness, Some(&byte_base), None).await.unwrap_err();
    assert!(byte_err.message.contains("total pagination limit"));
}

#[tokio::test]
async fn j5_keepalive_pool_org_isolation_and_rearmed_head_guard() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use kf_proof::http_guard::guarded_fetch;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accepts = Arc::new(AtomicUsize::new(0));
    let reqs_seen = Arc::new(AtomicUsize::new(0));
    let accepts_c = Arc::clone(&accepts);
    let reqs_c = Arc::clone(&reqs_seen);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            accepts_c.fetch_add(1, Ordering::SeqCst);
            let reqs_inner = Arc::clone(&reqs_c);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let head_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break None,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let Some(end) = head_end else { break; };
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    buf.drain(..end);
                    reqs_inner.fetch_add(1, Ordering::SeqCst);
                    let resp = if head.contains("/clte") {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1}\r\n0\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: keep-alive\r\n\r\n{\"ok\":true}"
                    };
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let url = format!("http://{addr}/ping");
    let witness = EffectWitness::default();

    // 1. Same org_id + same checked IP reuses TCP connection (accepts stays 1)
    let mut opts_a = local_opts();
    opts_a.org_id = Some("org-alpha".into());
    let r1 = guarded_fetch(&url, "GET", HashMap::new(), None, &opts_a, &witness).await.unwrap();
    let r2 = guarded_fetch(&url, "GET", HashMap::new(), None, &opts_a, &witness).await.unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(r2.status, 200);
    assert_eq!(accepts.load(Ordering::SeqCst), 1, "same org should reuse keep-alive socket");

    // 2. Different org_id NEVER shares the connection (accepts becomes 2)
    let mut opts_b = local_opts();
    opts_b.org_id = Some("org-beta".into());
    let r3 = guarded_fetch(&url, "GET", HashMap::new(), None, &opts_b, &witness).await.unwrap();
    assert_eq!(r3.status, 200);
    assert_eq!(accepts.load(Ordering::SeqCst), 2, "different org must open separate socket");

    // 3. org_id: None NEVER pools (accepts becomes 3)
    let opts_none = local_opts();
    let r4 = guarded_fetch(&url, "GET", HashMap::new(), None, &opts_none, &witness).await.unwrap();
    assert_eq!(r4.status, 200);
    assert_eq!(accepts.load(Ordering::SeqCst), 3, "org_id=None must never reuse pooled socket");

    // 4. Reused keep-alive connection for org-alpha still rejects CL+TE via re-armed HttpHeadGuard
    let clte_url = format!("http://{addr}/clte");
    let err = guarded_fetch(&clte_url, "GET", HashMap::new(), None, &opts_a, &witness).await;
    assert!(err.is_err(), "re-armed HttpHeadGuard must reject CL+TE on reused keep-alive socket");
    let err_msg = err.err().unwrap().to_string();
    assert!(err_msg.contains("Content-Length") || err_msg.contains("ambiguous"), "unexpected err: {err_msg}");
}

#[tokio::test]
async fn job_k_decisions_5_6_7_match_runner() {
    let witness = EffectWitness::default();

    // Decision #5: pandadoc_list_documents formats object-valued detail via message_text
    let (pd_base, _) = start_server(vec![
        MockReply {
            status: 400,
            content_type: "application/json",
            extra_headers: vec![],
            body: r#"{"detail":{"name":["Field is required"]}}"#.into(),
        },
    ]).await;
    let pd_err = run_declarative_v1(
        &load_desc("j3-sample2/pandadoc-list-documents.json"),
        &obj(json!({"connectorInstanceId": "pd1"})),
        "API_KEY",
        &obj(json!({"apiKey": "pd-k"})),
        &local_opts(),
        &witness,
        Some(&pd_base),
        None,
    ).await.unwrap_err();
    assert_eq!(pd_err.code, "CONNECTOR_API_ERROR");
    assert_eq!(pd_err.message, r#"{"name":["Field is required"]}"#);

    // Decision #6: bigcommerce.get_product invalid credential pathSegment throws CONNECTOR_AUTH_FAILED
    let bc_err = run_declarative_v1(
        &load_desc("j3-sample2/bigcommerce-get-product.json"),
        &obj(json!({"connectorInstanceId": "bc1", "productId": 42})),
        "API_KEY",
        &obj(json!({"storeHash": "..", "accessToken": "bc-k"})),
        &local_opts(),
        &witness,
        Some(&pd_base),
        None,
    ).await.unwrap_err();
    assert_eq!(bc_err.code, "CONNECTOR_AUTH_FAILED");

    // Decision #7: explicit null falls back to non-null default when nullable=false and keeps null when nullable=true
    let (n_base, _) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"total_items":null,"page_count":null,"items":[{"id":"f1","title":null,"last_updated_at":null,"created_at":null,"type":null,"_links":{"display":null}}]}"#.into() },
        MockReply { status: 201, content_type: "application/json", extra_headers: vec![], body: r#"{"contact":{"id":7,"first_name":null,"last_name":null,"phone_numbers":null}}"#.into() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: r#"{"task":{"taskId":"T1","taskState":null}}"#.into() },
    ]).await;
    let tf = run_declarative_v1(&load_desc("j3-sample2/typeform-list-forms.json"), &obj(json!({"connectorInstanceId": "tf1"})), "API_KEY", &obj(json!({"apiKey": "k"})), &local_opts(), &witness, Some(&n_base), None).await.unwrap();
    assert_eq!(tf["pageCount"], json!(1));
    assert_eq!(tf["forms"][0]["title"], json!(""));
    let ac = run_declarative_v1(&load_desc("j3-sample2/aircall-create-contact.json"), &obj(json!({"connectorInstanceId": "ac1", "phoneNumber": "+1555"})), "API_KEY", &obj(json!({"apiId": "a", "apiToken": "b"})), &local_opts(), &witness, Some(&n_base), None).await.unwrap();
    assert!(ac["firstName"].is_null());
    assert_eq!(ac["phoneNumbers"], json!([]));
    let ap = run_declarative_v1(&load_desc("j3-sample2/anaplan-run-process.json"), &obj(json!({"connectorInstanceId": "ap1", "workspaceId": "w", "modelId": "m", "processId": "p"})), "ANAPLAN_BASIC", &obj(json!({"accessToken": "tok"})), &local_opts(), &witness, Some(&n_base), None).await.unwrap();
    assert_eq!(ap["taskState"], json!("NOTSTARTED"));
}
