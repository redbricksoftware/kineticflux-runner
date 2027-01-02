use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kf_proof::connectors::connectwise::{connectwise_create_ticket, redact_connectwise_key};
use kf_proof::connectors::helpers::{CheckedHost, PageLoop, PathSegment};
use kf_proof::connectors::okta::{okta_assign_user_to_group, redact_okta_key};
use kf_proof::connectors::zendesk::{redact_zendesk_token, zendesk_add_tag_to_ticket};
use kf_proof::http_guard::{EffectWitness, HttpGuardOptions};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone)]
struct MockReply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: String,
}

#[derive(Clone, Debug)]
struct Recorded {
    target: String,
    headers: HashMap<String, String>,
    body: String,
}

async fn start_server(replies: Vec<MockReply>) -> (String, Arc<Mutex<Vec<Recorded>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let queue = Arc::new(Mutex::new(VecDeque::from(replies)));
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec_c = Arc::clone(&recorded);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let q = Arc::clone(&queue);
            let rec = Arc::clone(&rec_c);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                let mut headers = HashMap::new();
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                rec.lock().unwrap().push(Recorded {
                    target,
                    headers,
                    body: body.to_string(),
                });
                let reply = q.lock().unwrap().pop_front().unwrap_or(MockReply {
                    status: 500,
                    headers: vec![],
                    body: r#"{"message":"queue empty"}"#.into(),
                });
                let mut extra = String::new();
                for (k, v) in reply.headers {
                    extra.push_str(&format!("{k}: {v}\r\n"));
                }
                let reason = match reply.status {
                    200 => "OK",
                    201 => "Created",
                    204 => "No Content",
                    302 => "Found",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    404 => "Not Found",
                    429 => "Too Many Requests",
                    503 => "Service Unavailable",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {} {reason}\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    extra,
                    reply.body.len(),
                    reply.body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), recorded)
}

fn local_opts() -> HttpGuardOptions {
    HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        timeout: Duration::from_secs(5),
        ..Default::default()
    }
}

#[test]
fn helpers_enforce_hosts_segments_redaction_and_paging() {
    assert!(CheckedHost::from_fixed_https("v", "http://example.com").is_err());
    assert!(CheckedHost::from_subdomain("zendesk", "bad.host", ".zendesk.com").is_err());
    assert!(CheckedHost::from_subdomain("zendesk", "acme", ".zendesk.com").is_ok());
    assert!(CheckedHost::from_bare_hostname("connectwise", "siteUrl", "https://na.myconnectwise.net").is_err());
    assert!(CheckedHost::from_bare_hostname("connectwise", "siteUrl", "na.myconnectwise.net").is_ok());
    assert_eq!(
        CheckedHost::from_normalized_domain("okta", "domain", "https://dev-1.okta.com/").unwrap().as_str(),
        "https://dev-1.okta.com"
    );
    assert!(PathSegment::new("okta", "userId", "..").is_err());
    assert!(PathSegment::new("okta", "userId", "%2e%2e").is_err());
    assert_eq!(PathSegment::new("okta", "userId", "a/b").unwrap().as_str(), "a%2Fb");

    assert!(!redact_connectwise_key("Authorization: Basic abc123 clientId: secret-id").contains("secret-id"));
    assert!(!redact_zendesk_token("Bearer tok123 oauth/tokens?code=xyz").contains("tok123"));
    assert!(!redact_okta_key("SSWS 00abcdefghij0123456789012345").contains("00abcdefghij"));

    let mut pager = PageLoop::new(3, 100, 10_000);
    assert!(pager.record_page(10, 100, Some("c1")));
    assert!(!pager.record_page(10, 100, Some("c1")), "repeated cursor must stop");
}

#[tokio::test]
async fn connectwise_create_ticket_parity_errors_and_redirect_strip() {
    let witness = EffectWitness::default();
    let (base, reqs) = start_server(vec![
        MockReply {
            status: 201,
            headers: vec![("Content-Type", "application/json".into())],
            body: r#"{"id":42,"summary":"Printer down","status":{"name":"New"},"priority":{"name":"High"},"company":{"name":"Acme"}}"#.into(),
        },
        // Unreadable 200 without id -> repeat_unsafe: true
        MockReply {
            status: 200,
            headers: vec![("Content-Type", "application/json".into())],
            body: r#"{"summary":"no id"}"#.into(),
        },
        // 500 on write-unsafe -> retryable: false, repeat_unsafe: true
        MockReply {
            status: 500,
            headers: vec![("Content-Type", "application/json".into())],
            body: r#"{"errors":[{"message":"boom"}]}"#.into(),
        },
        // 429 on write-unsafe -> retryable: true, repeat_unsafe: false
        MockReply {
            status: 429,
            headers: vec![("Content-Type", "application/json".into()), ("Retry-After", "7".into())],
            body: r#"{"message":"slow down"}"#.into(),
        },
    ])
    .await;

    let creds = json!({"clientId":"CW-CID","companyId":"acme","publicKey":"pub","privateKey":"priv","siteUrl":"na.myconnectwise.net"});
    let out = connectwise_create_ticket(
        &json!({"summary":"Printer down","companyId":99,"priority":"High","status":"  "}),
        &creds,
        &local_opts(),
        &witness,
        Some(&base),
    )
    .await
    .unwrap();
    assert_eq!(out["id"], json!(42));
    assert_eq!(out["company"], json!("Acme"));
    let first = reqs.lock().unwrap()[0].clone();
    assert_eq!(first.target, "/v4_6_release/apis/3.0/service/tickets".replace("/v4_6_release/apis/3.0", ""));
    assert_eq!(first.headers.get("clientid").map(String::as_str), Some("CW-CID"));
    assert!(first.headers.get("authorization").unwrap().starts_with("Basic "));
    assert!(!first.body.contains("status"), "blank status must be omitted");

    let e_unreadable = connectwise_create_ticket(&json!({"summary":"x","companyId":1}), &creds, &local_opts(), &witness, Some(&base)).await.unwrap_err();
    assert_eq!(e_unreadable.code, "CONNECTOR_API_ERROR");
    assert!(e_unreadable.repeat_unsafe);
    assert!(!e_unreadable.retryable);

    let e_500 = connectwise_create_ticket(&json!({"summary":"x","companyId":1}), &creds, &local_opts(), &witness, Some(&base)).await.unwrap_err();
    assert_eq!(e_500.code, "CONNECTOR_NETWORK_ERROR");
    assert_eq!(e_500.message, "boom");
    assert!(e_500.repeat_unsafe);
    assert!(!e_500.retryable);

    let e_429 = connectwise_create_ticket(&json!({"summary":"x","companyId":1}), &creds, &local_opts(), &witness, Some(&base)).await.unwrap_err();
    assert_eq!(e_429.code, "CONNECTOR_RATE_LIMITED");
    assert!(e_429.retryable);
    assert!(!e_429.repeat_unsafe);
    assert_eq!(e_429.retry_after_ms, Some(7000));

    // Cross-origin 302 MUST strip BOTH Authorization and clientId
    let (target_base, target_reqs) = start_server(vec![
        MockReply { status: 201, headers: vec![("Content-Type", "application/json".into())], body: r#"{"id":7}"#.into() },
    ]).await;
    let (redir_base, _) = start_server(vec![
        MockReply { status: 302, headers: vec![("Location", format!("{target_base}/service/tickets"))], body: String::new() },
    ]).await;
    let _ = connectwise_create_ticket(&json!({"summary":"redir","companyId":1}), &creds, &local_opts(), &witness, Some(&redir_base)).await;
    let t = target_reqs.lock().unwrap();
    assert_eq!(t.len(), 1);
    assert!(!t[0].headers.contains_key("authorization"));
    assert!(!t[0].headers.contains_key("clientid"));
}

#[tokio::test]
async fn zendesk_add_tag_and_okta_assign_user_parity_and_errors() {
    let witness = EffectWitness::default();
    let future_epoch = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 120).to_string();
    let (base, reqs) = start_server(vec![
        MockReply { status: 200, headers: vec![("Content-Type", "application/json".into())], body: r#"{"tags":["vip","new"]}"#.into() },
        MockReply { status: 200, headers: vec![("Content-Type", "application/json".into())], body: r#"{"ticket":{"tags":["only"]}}"#.into() },
        MockReply { status: 503, headers: vec![("Content-Type", "application/json".into()), ("Retry-After", "9".into())], body: r#"{"error":{"title":"Overloaded","message":"Try later"}}"#.into() },
        MockReply { status: 204, headers: vec![], body: String::new() },
        // Okta HTTP 200 {} MUST be rejected (requires 204)
        MockReply { status: 200, headers: vec![("Content-Type", "application/json".into())], body: r#"{}"#.into() },
        // Okta 429 with epoch x-rate-limit-reset
        MockReply { status: 429, headers: vec![("Content-Type", "application/json".into()), ("x-rate-limit-reset", future_epoch)], body: r#"{"errorSummary":"Too many requests"}"#.into() },
    ])
    .await;

    let zd_creds = json!({"subdomain":"acme","email":"bot@acme.test","apiToken":"ZD_TOK"});
    let z1 = zendesk_add_tag_to_ticket(&json!({"ticketId":12,"tags":["new"]}), "ZENDESK_API_TOKEN", &zd_creds, &local_opts(), &witness, Some(&base)).await.unwrap();
    assert_eq!(z1, json!({"ticketId":12,"tags":["vip","new"]}));
    let z2 = zendesk_add_tag_to_ticket(&json!({"ticketId":12,"tags":["only"],"mode":"replace"}), "ZENDESK_OAUTH2", &json!({"subdomain":"acme","accessToken":"ZD_OA"}), &local_opts(), &witness, Some(&base)).await.unwrap();
    assert_eq!(z2, json!({"ticketId":12,"tags":["only"]}));
    let z_503 = zendesk_add_tag_to_ticket(&json!({"ticketId":12,"tags":["x"]}), "ZENDESK_API_TOKEN", &zd_creds, &local_opts(), &witness, Some(&base)).await.unwrap_err();
    assert_eq!(z_503.code, "CONNECTOR_NETWORK_ERROR");
    assert_eq!(z_503.message, "Try later");
    assert_eq!(z_503.retry_after_ms, Some(9000));

    let ok_creds = json!({"domain":"https://dev-1.okta.com/","apiKey":"00secretkey0123456789abcdef"});
    let o1 = okta_assign_user_to_group(&json!({"userId":"u1","groupId":"g1"}), &ok_creds, &local_opts(), &witness, Some(&base)).await.unwrap();
    assert_eq!(o1, json!({"success":true}));
    let o_200 = okta_assign_user_to_group(&json!({"userId":"u1","groupId":"g1"}), &ok_creds, &local_opts(), &witness, Some(&base)).await.unwrap_err();
    assert_eq!(o_200.code, "CONNECTOR_API_ERROR");
    assert!(o_200.repeat_unsafe);
    let o_429 = okta_assign_user_to_group(&json!({"userId":"u1","groupId":"g1"}), &ok_creds, &local_opts(), &witness, Some(&base)).await.unwrap_err();
    assert_eq!(o_429.code, "CONNECTOR_RATE_LIMITED");
    assert!(o_429.retry_after_ms.unwrap() >= 100_000);

    let r = reqs.lock().unwrap();
    assert_eq!(r[0].target, "/tickets/12/tags");
    assert_eq!(r[1].target, "/tickets/12");
    assert_eq!(r[3].target, "/groups/g1/users/u1");
    assert!(r[3].headers.get("authorization").unwrap().starts_with("SSWS "));
}

#[tokio::test]
async fn connector_helper_parses_overflow_number_as_null() {
    let witness = EffectWitness::default();
    let (base, _reqs) = start_server(vec![MockReply {
        status: 200,
        headers: vec![("Content-Type", "application/json".into())],
        body: r#"{"tags":["vip"],"overflow":1e400}"#.into(),
    }])
    .await;
    let zd_creds = json!({"subdomain":"acme","email":"bot@acme.test","apiToken":"ZD_TOK"});
    let z = zendesk_add_tag_to_ticket(
        &json!({"ticketId":12,"tags":["vip"]}),
        "ZENDESK_API_TOKEN",
        &zd_creds,
        &local_opts(),
        &witness,
        Some(&base),
    )
    .await
    .unwrap();
    assert_eq!(z, json!({"ticketId":12,"tags":["vip"]}));
}
