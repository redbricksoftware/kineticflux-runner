use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use kf_proof::components::declarative_v1::{
    run_declarative_v1, ConnectorDescriptionV1, FORMAT_V1_STATUS,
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
                    if line.is_empty() {
                        continue;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let vt = v.trim().to_string();
                        if kl == "content-length" {
                            content_len = vt.parse().unwrap_or(0);
                        }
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
                let body = String::from_utf8_lossy(
                    &buf[header_end..header_end + content_len.min(buf.len() - header_end)],
                )
                .to_string();
                rec_c.lock().unwrap().push(RecordedReq {
                    method,
                    target,
                    headers,
                    body,
                });

                let rep = rep_c.lock().unwrap().pop_front().unwrap_or(MockReply {
                    status: 500,
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: "{}".into(),
                });
                let mut resp_bytes = format!(
                    "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                    rep.status,
                    rep.body.len()
                );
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
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("declarative");
    p.push("n3-final8");
    p.push(rel);
    let raw = std::fs::read_to_string(&p).expect("read desc");
    let desc: ConnectorDescriptionV1 = serde_json::from_str(&raw).expect("parse desc");
    desc.validate().expect("validate desc");
    desc
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn local_opts() -> HttpGuardOptions {
    HttpGuardOptions {
        allow_private_ips: true,
        allow_insecure_http: true,
        ..Default::default()
    }
}

fn hdr_map(req: &RecordedReq) -> HashMap<String, String> {
    req.headers.iter().cloned().collect()
}

#[test]
fn n3_format_v1_is_closed_and_all_8_validate() {
    assert_eq!(FORMAT_V1_STATUS, "closed");
    let files = [
        "webflow-get-site.json",
        "sentry-get-issue.json",
        "maxio-get-subscription.json",
        "render-list-services.json",
        "harvest-api-request.json",
        "harvest-list-projects.json",
        "klaviyo-create-profile.json",
        "zoho-crm-api-request.json",
    ];
    for f in files {
        let d = load_desc(f);
        assert_eq!(d.format_status.as_deref(), Some("closed"), "{f}");
    }

    // Reject a description claiming an open format status.
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("declarative/n3-final8/webflow-get-site.json");
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    v["formatStatus"] = json!("open");
    let d: ConnectorDescriptionV1 = serde_json::from_value(v).unwrap();
    assert!(d.validate().is_err(), "formatStatus='open' must be rejected");
}

#[tokio::test]
async fn n3_found_id_steps_happy_and_unreadable() {
    let witness = EffectWitness::default();

    // 1. webflow_get_site
    let (base, reqs) = start_server(vec![
        MockReply {
            status: 200,
            content_type: "application/json",
            extra_headers: vec![],
            body: json!({"id": "site_1", "displayName": "Main", "shortName": null, "previewUrl": null, "createdOn": "2026-01-01", "lastPublished": null}).to_string(),
        },
        MockReply {
            status: 200,
            content_type: "application/json",
            extra_headers: vec![],
            body: json!({"displayName": "No ID"}).to_string(),
        },
    ]).await;
    let d = load_desc("webflow-get-site.json");
    let out = run_declarative_v1(&d, &obj(json!({"connectorInstanceId": "c1", "siteId": "site_1"})), "API_KEY", &obj(json!({"apiKey": "wf-tok"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    assert_eq!(out["id"], json!("site_1"));
    assert_eq!(out["shortName"], Value::Null);
    assert_eq!(hdr_map(&reqs.lock().unwrap()[0]).get("authorization").map(String::as_str), Some("Bearer wf-tok"));

    let err = run_declarative_v1(&d, &obj(json!({"connectorInstanceId": "c1", "siteId": "site_1"})), "API_KEY", &obj(json!({"apiKey": "wf-tok"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(err.code, "CONNECTOR_API_ERROR");
    assert!(!err.retryable && !err.repeat_unsafe);
    assert!(err.message.contains("Webflow"), "{}", err.message);

    // 2. sentry_get_issue
    let (base, _) = start_server(vec![
        MockReply {
            status: 200,
            content_type: "application/json",
            extra_headers: vec![],
            body: json!({"id": "iss_9", "title": "Boom", "culprit": null, "level": "error", "status": "unresolved", "count": "3", "firstSeen": "2026-01-01", "lastSeen": "2026-01-02"}).to_string(),
        },
        MockReply {
            status: 200,
            content_type: "application/json",
            extra_headers: vec![],
            body: json!({"id": ""}).to_string(),
        },
    ]).await;
    let d = load_desc("sentry-get-issue.json");
    let out = run_declarative_v1(&d, &obj(json!({"connectorInstanceId": "c1", "issueId": "iss_9"})), "API_KEY", &obj(json!({"authToken": "sn-tok"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    assert_eq!(out["id"], json!("iss_9"));
    assert_eq!(out["culprit"], Value::Null);
    assert_eq!(out["metadata"], json!({}));

    let err = run_declarative_v1(&d, &obj(json!({"connectorInstanceId": "c1", "issueId": "iss_9"})), "API_KEY", &obj(json!({"authToken": "sn-tok"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(err.code, "CONNECTOR_API_ERROR");
    assert!(!err.repeat_unsafe);

    // 3. maxio_get_subscription — numeric 0 is a valid ID; missing fails; Basic apiKey:x
    let (base, reqs) = start_server(vec![
        MockReply {
            status: 200,
            content_type: "application/json",
            extra_headers: vec![],
            body: json!({"subscription": {"id": 0, "state": "active"}}).to_string(),
        },
        MockReply {
            status: 200,
            content_type: "application/json",
            extra_headers: vec![],
            body: json!({"subscription": {"state": "active"}}).to_string(),
        },
    ]).await;
    let d = load_desc("maxio-get-subscription.json");
    let out = run_declarative_v1(&d, &obj(json!({"connectorInstanceId": "c1", "subscriptionId": "42"})), "API_KEY", &obj(json!({"subdomain": "acme", "apiKey": "mk"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    assert_eq!(out["subscription"], json!({"id": 0, "state": "active"}));
    assert_eq!(reqs.lock().unwrap()[0].target, "/subscriptions/42.json");
    assert_eq!(hdr_map(&reqs.lock().unwrap()[0]).get("authorization").map(String::as_str), Some("Basic bWs6eA=="));

    let err = run_declarative_v1(&d, &obj(json!({"connectorInstanceId": "c1", "subscriptionId": "42"})), "API_KEY", &obj(json!({"subdomain": "acme", "apiKey": "mk"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(err.code, "CONNECTOR_API_ERROR");
    assert!(!err.repeat_unsafe);
}

#[tokio::test]
async fn n3_keep_null_semantics_and_render_harvest_lists() {
    let witness = EffectWitness::default();

    // 4. render_list_services keeps explicit null for serviceDetails and suspended
    let (base, reqs) = start_server(vec![MockReply {
        status: 200,
        content_type: "application/json",
        extra_headers: vec![],
        body: json!([
            {"cursor": "c1", "service": {"id": "srv-1", "name": "api", "type": "web_service", "serviceDetails": null, "createdAt": "t1", "updatedAt": "t2", "suspended": null}}
        ]).to_string(),
    }]).await;
    let d = load_desc("render-list-services.json");
    let out = run_declarative_v1(&d, &obj(json!({"connectorInstanceId": "c1", "limit": 5})), "API_KEY", &obj(json!({"apiKey": "rnd-k"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    assert_eq!(reqs.lock().unwrap()[0].target, "/services?limit=5");
    assert_eq!(out["count"], json!(1));
    assert_eq!(out["services"][0]["serviceDetails"], Value::Null);
    assert_eq!(out["services"][0]["suspended"], Value::Null);

    // 6. harvest_list_projects: dual cred headers + User-Agent + keepNull on code
    let (base, reqs) = start_server(vec![MockReply {
        status: 200,
        content_type: "application/json",
        extra_headers: vec![],
        body: json!({
            "projects": [{"id": 7, "name": "Core", "code": null, "is_active": true, "created_at": "t1", "updated_at": "t2"}],
            "total_entries": 1
        }).to_string(),
    }]).await;
    let d = load_desc("harvest-list-projects.json");
    let out = run_declarative_v1(&d, &obj(json!({"connectorInstanceId": "c1"})), "API_KEY", &obj(json!({"accessToken": "hv-tok", "accountId": "12345"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    let h = hdr_map(&reqs.lock().unwrap()[0]);
    assert_eq!(h.get("authorization").map(String::as_str), Some("Bearer hv-tok"));
    assert_eq!(h.get("harvest-account-id").map(String::as_str), Some("12345"));
    assert_eq!(h.get("user-agent").map(String::as_str), Some("KineticFlux/1.0"));
    assert_eq!(out["totalEntries"], json!(1));
    assert_eq!(out["projects"][0]["code"], Value::Null);

    // Explicit keepNull: true vs false with non-null default
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("declarative/n3-final8/webflow-get-site.json");
    let mut raw: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    raw["outputs"][1]["default"] = json!("fallback");
    raw["outputs"][1]["nullable"] = json!(false);
    raw["outputs"][1]["keepNull"] = json!(true);
    let d_keep: ConnectorDescriptionV1 = serde_json::from_value(raw.clone()).unwrap();
    raw["outputs"][1]["keepNull"] = json!(false);
    let d_drop: ConnectorDescriptionV1 = serde_json::from_value(raw).unwrap();

    let (base, _) = start_server(vec![
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: json!({"id": "1", "displayName": null}).to_string() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: json!({"id": "1"}).to_string() },
        MockReply { status: 200, content_type: "application/json", extra_headers: vec![], body: json!({"id": "1", "displayName": null}).to_string() },
    ]).await;
    let o1 = run_declarative_v1(&d_keep, &obj(json!({"connectorInstanceId": "c1", "siteId": "1"})), "API_KEY", &obj(json!({"apiKey": "k"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    let o2 = run_declarative_v1(&d_keep, &obj(json!({"connectorInstanceId": "c1", "siteId": "1"})), "API_KEY", &obj(json!({"apiKey": "k"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    let o3 = run_declarative_v1(&d_drop, &obj(json!({"connectorInstanceId": "c1", "siteId": "1"})), "API_KEY", &obj(json!({"apiKey": "k"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    assert_eq!(o1["displayName"], Value::Null, "keepNull:true preserves explicit null");
    assert_eq!(o2["displayName"], json!("fallback"), "missing field uses default");
    assert_eq!(o3["displayName"], json!("fallback"), "keepNull:false coerces null to default");
}

#[tokio::test]
async fn n3_headers_list_klaviyo_harvest_zoho_and_redirect_stripping() {
    let witness = EffectWitness::default();

    // 7. klaviyo_create_profile — custom prefix + static revision + write-unsafe proofs
    let (base, reqs) = start_server(vec![
        MockReply {
            status: 201,
            content_type: "application/json",
            extra_headers: vec![],
            body: json!({"data": {"id": "prof_1", "attributes": {"email": "a@b.test", "first_name": "Ada", "last_name": "Lovelace", "created": "2026-01-01"}}}).to_string(),
        },
        MockReply {
            status: 201,
            content_type: "application/json",
            extra_headers: vec![],
            body: json!({"data": {"attributes": {}}}).to_string(),
        },
        MockReply { status: 429, content_type: "application/json", extra_headers: vec![("Retry-After", "2".into())], body: json!({"errors": [{"detail": "slow down"}]}).to_string() },
        MockReply { status: 500, content_type: "application/json", extra_headers: vec![], body: json!({"errors": [{"detail": "boom"}]}).to_string() },
    ]).await;
    let d_kl = load_desc("klaviyo-create-profile.json");
    let out = run_declarative_v1(&d_kl, &obj(json!({"connectorInstanceId": "c1", "email": "a@b.test", "firstName": "Ada", "lastName": "Lovelace"})), "API_KEY", &obj(json!({"apiKey": "pk_secret"})), &local_opts(), &witness, Some(&base), None).await.unwrap();
    let h = hdr_map(&reqs.lock().unwrap()[0]);
    assert_eq!(h.get("authorization").map(String::as_str), Some("Klaviyo-API-Key pk_secret"));
    assert_eq!(h.get("revision").map(String::as_str), Some("2024-10-15"));
    assert_eq!(out["id"], json!("prof_1"));
    assert_eq!(out["email"], json!("a@b.test"));
    let sent_body: Value = serde_json::from_str(&reqs.lock().unwrap()[0].body).unwrap();
    assert_eq!(sent_body["data"]["type"], json!("profile"));
    assert_eq!(sent_body["data"]["attributes"]["email"], json!("a@b.test"));

    let e_unreadable = run_declarative_v1(&d_kl, &obj(json!({"connectorInstanceId": "c1", "email": "a@b.test"})), "API_KEY", &obj(json!({"apiKey": "pk_secret"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert!(e_unreadable.repeat_unsafe && !e_unreadable.retryable);
    let e_429 = run_declarative_v1(&d_kl, &obj(json!({"connectorInstanceId": "c1", "email": "a@b.test"})), "API_KEY", &obj(json!({"apiKey": "pk_secret"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert_eq!(e_429.code, "CONNECTOR_RATE_LIMITED");
    assert!(e_429.retryable);
    let e_500 = run_declarative_v1(&d_kl, &obj(json!({"connectorInstanceId": "c1", "email": "a@b.test"})), "API_KEY", &obj(json!({"apiKey": "pk_secret"})), &local_opts(), &witness, Some(&base), None).await.unwrap_err();
    assert!(!e_500.retryable);

    // 5. harvest_api_request + cross-origin redirect stripping (assert second hop arrived!)
    let (target_base, target_reqs) = start_server(vec![MockReply {
        status: 200,
        content_type: "application/json",
        extra_headers: vec![],
        body: json!({"ok": true}).to_string(),
    }]).await;
    let (redir_base, _) = start_server(vec![MockReply {
        status: 302,
        content_type: "",
        extra_headers: vec![("Location", format!("{target_base}/hop"))],
        body: String::new(),
    }]).await;
    let d_hv = load_desc("harvest-api-request.json");
    let _ = run_declarative_v1(
        &d_hv,
        &obj(json!({"connectorInstanceId": "c1", "method": "GET", "path": "/projects", "headers": {"X-Custom-Secret": "leak-me"}})),
        "API_KEY",
        &obj(json!({"accessToken": "hv-secret", "accountId": "9999"})),
        &local_opts(),
        &witness,
        Some(&redir_base),
        None,
    ).await.unwrap();
    let captured = target_reqs.lock().unwrap();
    assert_eq!(captured.len(), 1, "cross-origin second hop MUST be received");
    let th = hdr_map(&captured[0]);
    assert!(!th.contains_key("authorization"));
    assert!(!th.contains_key("harvest-account-id"));
    assert!(!th.contains_key("x-custom-secret"));
    assert_eq!(th.get("accept").map(String::as_str), Some("application/json"));

    // 8. zoho_crm_api_request — custom prefix + defaultUrl fallback when apiDomain omitted
    let (target_base, target_reqs) = start_server(vec![MockReply {
        status: 200,
        content_type: "application/json",
        extra_headers: vec![],
        body: json!({"data": []}).to_string(),
    }]).await;
    let (redir_base, first_reqs) = start_server(vec![MockReply {
        status: 302,
        content_type: "",
        extra_headers: vec![("Location", format!("{target_base}/zoho-hop"))],
        body: String::new(),
    }]).await;
    let d_zh = load_desc("zoho-crm-api-request.json");
    let _ = run_declarative_v1(
        &d_zh,
        &obj(json!({"connectorInstanceId": "c1", "method": "GET", "path": "/Leads", "headers": {"X-Extra": "nope"}})),
        "API_KEY",
        &obj(json!({"accessToken": "zh-tok"})),
        &local_opts(),
        &witness,
        Some(&redir_base),
        None,
    ).await.unwrap();
    assert_eq!(hdr_map(&first_reqs.lock().unwrap()[0]).get("authorization").map(String::as_str), Some("Zoho-oauthtoken zh-tok"));
    let zh_cap = target_reqs.lock().unwrap();
    assert_eq!(zh_cap.len(), 1, "zoho cross-origin second hop MUST be received");
    let zh_h = hdr_map(&zh_cap[0]);
    assert!(!zh_h.contains_key("authorization"));
    assert!(!zh_h.contains_key("x-extra"));

    // Also confirm defaultUrl resolves cleanly without override
    let err_net = run_declarative_v1(
        &d_zh,
        &obj(json!({"connectorInstanceId": "c1", "method": "GET", "path": "/Leads"})),
        "API_KEY",
        &obj(json!({"accessToken": "zh-tok"})),
        &HttpGuardOptions { allow_private_ips: false, allow_insecure_http: false, ..Default::default() },
        &witness,
        None,
        None,
    ).await;
    // We don't call real vendor — just ensure it didn't fail with "Invalid apiDomain" before DNS/socket.
    assert!(err_net.is_err());
    let msg = err_net.unwrap_err().message;
    assert!(!msg.contains("Invalid apiDomain"), "expected defaultUrl to resolve, got: {msg}");
}
