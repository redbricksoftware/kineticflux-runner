//! Connection checks for which Node can't be recorded, against stand-ins on this computer.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use kf_worker::probe_adapters::{dispatch_vendor, AdapterDispatch, ProbeAdapterResult, ProbeAdapterRuntime};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// An invented key, made for this run.
fn rsa_key() -> String {
    static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let made = std::process::Command::new("openssl").args(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]).output().expect("openssl");
        String::from_utf8(made.stdout).unwrap()
    })
    .clone()
}

type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Answers each request with the first answer whose text is in its first line.
async fn stand_in(answers: Vec<(&'static str, u16, Value)>) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = BufReader::new(stream);
            let (mut first, mut length) = (String::new(), 0usize);
            stream.read_line(&mut first).await.unwrap();
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line.trim().is_empty() {
                    break;
                }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
            let body = String::from_utf8(body).unwrap();
            let (status, answer) = answers
                .iter()
                .find(|(text, ..)| first.contains(text) || body.contains(text))
                .map_or((500, "no answer prepared".to_string()), |(_, status, answer)| (*status, if answer.is_null() { String::new() } else { answer.to_string() }));
            log.lock().unwrap().push((first.trim().to_string(), body));
            let head = format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", answer.len());
            let _ = stream.write_all((head + &answer).as_bytes()).await;
        }
    });
    (origin, seen)
}

async fn ask(vendor: &str, fields: Value, rewrites: &[(&str, &str)]) -> Result<(), String> {
    let rt = ProbeAdapterRuntime {
        deployed_env: Some(true),
        allow_insecure_http: true,
        allow_private_ips: true,
        http_origin_rewrites: rewrites.iter().map(|(from, to)| (from.to_string(), to.to_string())).collect::<HashMap<_, _>>(),
        ..Default::default()
    };
    match dispatch_vendor(vendor, fields.as_object().unwrap(), &rt).await {
        AdapterDispatch::Completed(ProbeAdapterResult::Ok) => Ok(()),
        AdapterDispatch::Completed(ProbeAdapterResult::Fail { reason }) => Err(reason),
        AdapterDispatch::NotImplemented => panic!("{vendor} has no check"),
    }
}

#[tokio::test]
async fn pubsub_accepts_an_account_that_may_only_publish() {
    let fields = || json!({ "projectId": "p1", "serviceAccountJson": json!({ "type": "service_account", "client_email": "a@b.example", "private_key": rsa_key() }).to_string() });
    let refused = |message: &str, details: Value| json!({ "error": { "code": 403, "status": "PERMISSION_DENIED", "message": message, "details": details } });
    let cases: Vec<(u16, Value, Result<(), &str>)> = vec![
        (200, json!({ "topics": [] }), Ok(())),
        (403, refused("User not authorized to perform this action.", json!([])), Ok(())),
        (403, refused("no", json!([{ "@type": "x", "reason": "IAM_PERMISSION_DENIED" }])), Ok(())),
        (403, refused("no", json!([{ "@type": "x", "reason": "SERVICE_DISABLED" }])), Err("7 PERMISSION_DENIED: no")),
        (403, refused("Cloud Pub/Sub API has not been used in project 1 before or it is disabled.", json!([])), Err("7 PERMISSION_DENIED: Cloud Pub/Sub API has not been used in project 1 before or it is disabled.")),
        (404, json!({ "error": { "status": "NOT_FOUND", "message": "Requested project not found" } }), Err("5 NOT_FOUND: Requested project not found")),
    ];
    for (status, answer, wanted) in cases {
        let (origin, seen) = stand_in(vec![("/token", 200, json!({ "access_token": "t1", "expires_in": 3600 })), ("/topics", status, answer.clone())]).await;
        let got = ask("pubsub", fields(), &[("https://oauth2.googleapis.com", &origin), ("https://pubsub.googleapis.com", &origin)]).await;
        assert_eq!(got, wanted.map_err(str::to_string), "{answer}");
        assert_eq!(seen.lock().unwrap()[1].0, "GET /v1/projects/p1/topics?pageSize=1 HTTP/1.1");
    }
}

#[tokio::test]
async fn snowflake_asks_with_a_key_pair_only() {
    let fields = json!({ "authMode": "keypair", "account": "acme-eu1", "username": "u", "privateKey": rsa_key(), "database": "D", "warehouse": "W", "schema": "S" });
    let good = json!({ "resultSetMetaData": { "numRows": 1, "format": "jsonv2", "rowType": [{ "name": "V", "type": "text" }], "partitionInfo": [{ "rowCount": 1 }] }, "data": [["9.1"]], "code": "090001", "statementHandle": "h1" });
    let (origin, seen) = stand_in(vec![("/api/v2/statements", 200, good)]).await;
    let host = "https://acme-eu1.snowflakecomputing.com";
    assert_eq!(ask("snowflake", fields.clone(), &[(host, &origin)]).await, Ok(()));
    assert!(seen.lock().unwrap()[0].1.contains("SELECT CURRENT_VERSION()"));

    let (origin, _) = stand_in(vec![("/api/v2/statements", 401, json!({ "code": "390144", "message": "JWT token is invalid." }))]).await;
    let reason = ask("snowflake", fields.clone(), &[(host, &origin)]).await.unwrap_err();
    assert!(reason.contains("JWT token is invalid"), "{reason}");

    let mut with_password = fields;
    with_password["authMode"] = json!("password");
    with_password["password"] = json!("pw-invented-1");
    let reason = ask("snowflake", with_password, &[]).await.unwrap_err();
    assert!(reason.contains("Key Pair") && !reason.contains("pw-invented-1"), "{reason}");
}

#[tokio::test]
async fn databricks_runs_a_statement() {
    let fields = json!({ "host": "adb-1.2.azuredatabricks.net", "token": "dapi_invented_1", "httpPath": "/sql/1.0/warehouses/abc" });
    let host = "https://adb-1.2.azuredatabricks.net";
    let good = json!({ "statement_id": "s1", "status": { "state": "SUCCEEDED" }, "manifest": { "schema": { "columns": [{ "name": "1", "type_name": "INT" }] } }, "result": { "data_array": [["1"]] } });
    let (origin, seen) = stand_in(vec![("/api/2.0/sql/statements", 200, good)]).await;
    assert_eq!(ask("databricks", fields.clone(), &[(host, &origin)]).await, Ok(()));
    assert!(seen.lock().unwrap()[0].1.contains("SELECT 1"));
    let (origin, _) = stand_in(vec![("/api/2.0/sql/statements", 403, json!({ "error_code": "PERMISSION_DENIED", "message": "Invalid access token dapi_invented_1" }))]).await;
    let reason = ask("databricks", fields.clone(), &[(host, &origin)]).await.unwrap_err();
    assert!(reason.contains("Invalid access token") && !reason.contains("dapi_invented_1"), "{reason}");
    for (name, value, text) in [("host", "example.com", "is not an address of a Databricks workspace"), ("httpPath", "/x", "is not the HTTP path")] {
        let mut fields = fields.clone();
        fields[name] = json!(value);
        let reason = ask("databricks", fields, &[]).await.unwrap_err();
        assert!(reason.contains(text), "{reason}");
    }
}

#[tokio::test]
async fn mcp_opens_a_session_and_lists_the_tools() {
    let fields = json!({ "serverUrl": "https://mcp.example.com/mcp", "token": "tok_1" });
    let hello = json!({ "jsonrpc": "2.0", "id": 0, "result": { "protocolVersion": "2025-06-18", "capabilities": { "tools": {} }, "serverInfo": { "name": "x", "version": "1" } } });
    let tools = json!({ "jsonrpc": "2.0", "id": 1, "result": { "tools": [] } });
    let (origin, seen) = stand_in(vec![("\"initialize\"", 200, hello), ("tools/list", 200, tools), ("notifications/initialized", 202, Value::Null), ("GET ", 405, Value::Null)]).await;
    assert_eq!(ask("mcp", fields, &[("https://mcp.example.com", &origin)]).await, Ok(()));
    assert!(seen.lock().unwrap().iter().any(|(_, body)| body.contains("tools/list")));
}

/// A mail server that knows one password.
async fn mail_server(offers: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                stream.write_all(b"220 mail.example ESMTP\r\n").await.unwrap();
                let mut line = String::new();
                while stream.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                    let answer = match line.trim() {
                        l if l.starts_with("EHLO") => offers,
                        // \0user\0right
                        "AUTH PLAIN AHVzZXIAcmlnaHQ=" => "235 ok\r\n",
                        l if l.starts_with("AUTH") => "535 5.7.8 Username and Password not accepted\r\n",
                        "QUIT" => "221 bye\r\n",
                        l => panic!("not in a check: {l}"),
                    };
                    stream.write_all(answer.as_bytes()).await.unwrap();
                    line.clear();
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn mail_check_tries_the_password() {
    let port = mail_server("250-mail.example\r\n250 AUTH PLAIN LOGIN\r\n").await;
    let fields = |password: &str| json!({ "host": "127.0.0.1", "port": port.to_string(), "secure": "false", "username": "user", "password": password });
    assert_eq!(ask("smtp", fields("right"), &[]).await, Ok(()));
    assert_eq!(
        ask("smtp", fields("wrong-invented"), &[]).await,
        Err("Authentication failed — verify username and password. The server said: 535 5.7.8 Username and Password not accepted".to_string())
    );
    // A server that lets everybody in needs no password.
    let open = mail_server("250 mail.example\r\n").await;
    assert_eq!(ask("smtp", json!({ "host": "127.0.0.1", "port": open, "secure": "false" }), &[]).await, Ok(()));
}

#[tokio::test]
async fn a_closed_port_and_a_private_address_are_told_apart() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port().to_string();
    let wanted = [
        ("postgres", "host", "Unable to reach Postgres — check host and port"),
        ("mysql", "host", "Unable to reach MySQL — check host and port"),
        ("mssql", "server", "Unable to reach SQL Server — check server and port"),
        ("smtp", "host", "Unable to reach SMTP server: "),
    ];
    let strict = ProbeAdapterRuntime { deployed_env: Some(true), ..Default::default() };
    for (vendor, host, reason) in wanted {
        let fields = |port: &str| json!({ host: "127.0.0.1", "port": port, "database": "d", "username": "u", "password": "p-invented" });
        let got = ask(vendor, fields(&closed), &[]).await.unwrap_err();
        assert!(got.starts_with(reason), "{vendor}: {got}");
        for port in ["0", "65536", "-1", "abc", "1.5"] {
            assert_eq!(ask(vendor, fields(port), &[]).await, Err(format!("Invalid port \"{port}\" — must be an integer between 1 and 65535")), "{vendor}");
        }
        let AdapterDispatch::Completed(ProbeAdapterResult::Fail { reason }) = dispatch_vendor(vendor, fields("5432").as_object().unwrap(), &strict).await else { panic!("{vendor}") };
        assert_eq!(reason, "Connection target is not a public host — loopback, private, link-local, and metadata addresses are blocked.", "{vendor}");
    }
    let uri = |rest: &str| json!({ "connectionString": format!("mongodb://u:pw-invented@127.0.0.1:{rest}") });
    assert_eq!(ask("mongodb", uri(&format!("{closed}/d?serverSelectionTimeoutMS=300")), &[]).await, Err("Unable to reach MongoDB — check host, port, and firewall rules".to_string()));
    let AdapterDispatch::Completed(ProbeAdapterResult::Fail { reason }) = dispatch_vendor("mongodb", uri("27017/d").as_object().unwrap(), &strict).await else { panic!() };
    assert_eq!(reason, "Connection target is not a public host — loopback / private / link-local / metadata addresses are blocked");
    for bad in ["", "http://x", "mongodb://", "mongodb:///d"] {
        let reason = ask("mongodb", json!({ "connectionString": bad }), &[]).await.unwrap_err();
        assert!(reason.starts_with(if bad.is_empty() { "Connection string is required" } else { "Invalid connection string" }), "{bad}: {reason}");
    }
}

/// With real servers: `KF_CHECK_SERVERS` is JSON of `[vendor, fields, null or a text of the reason]`.
#[tokio::test]
#[ignore]
async fn real_servers() {
    let list: Value = serde_json::from_str(&std::env::var("KF_CHECK_SERVERS").expect("KF_CHECK_SERVERS")).unwrap();
    for case in list.as_array().unwrap() {
        let got = ask(case[0].as_str().unwrap(), case[1].clone(), &[]).await;
        println!("{}: {got:?}", case[0]);
        match case[2].as_str() {
            None => assert_eq!(got, Ok(()), "{}", case[0]),
            Some(text) => assert!(got.as_ref().is_err_and(|reason| reason.contains(text)), "{}: {got:?}", case[0]),
        }
    }
}
