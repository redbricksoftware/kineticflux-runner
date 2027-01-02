//! Job 35, point 1: the mail step says the same to a server as the one of Node, and words its errors the same.

use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotNode, TestEndpointOverrides};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

type Talks = Arc<Mutex<Vec<Vec<String>>>>;

/// A server that answers from `script`, the first line whose beginning fits. Each connection adds what it was told.
async fn serve(script: Vec<(&'static str, &'static str)>) -> (u16, Talks) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let talks: Talks = Arc::default();
    let seen = Arc::clone(&talks);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (script, seen) = (script.clone(), Arc::clone(&seen));
            let at = {
                let mut seen = seen.lock().unwrap();
                seen.push(Vec::new());
                seen.len() - 1
            };
            tokio::spawn(async move {
                let answer = |told: &str| script.iter().find(|(start, _)| told.starts_with(start)).map(|(_, reply)| *reply);
                let mut stream = BufReader::new(stream);
                let _ = stream.write_all(format!("{}\r\n", answer("GREETING").unwrap_or("220 mx ready")).as_bytes()).await;
                let mut line = String::new();
                while matches!(stream.read_line(&mut line).await, Ok(count) if count > 0) {
                    let told = std::mem::take(&mut line).trim_end().to_string();
                    seen.lock().unwrap()[at].push(told.clone());
                    let reply = answer(&told).unwrap_or(match told.split([' ', ':']).next().unwrap() {
                        "EHLO" => "250-mx\r\n250-SIZE 1000\r\n250 AUTH PLAIN LOGIN",
                        "AUTH" => "235 welcome",
                        "DATA" => "354 go on",
                        "QUIT" => "221 bye",
                        _ => "250 fine",
                    });
                    if reply == "CLOSE" {
                        return;
                    }
                    let _ = stream.write_all(format!("{reply}\r\n").as_bytes()).await;
                    if told == "DATA" && reply.starts_with(['2', '3']) {
                        let mut message = Vec::new();
                        while !message.ends_with(b"\r\n.\r\n") {
                            let mut part = [0; 4096];
                            let Ok(count @ 1..) = stream.read(&mut part).await else { return };
                            message.extend_from_slice(&part[..count]);
                        }
                        seen.lock().unwrap()[at].push(String::from_utf8(message).unwrap());
                        let _ = stream.write_all(format!("{}\r\n", answer("MESSAGE").unwrap_or("250 queued")).as_bytes()).await;
                    }
                }
            });
        }
    });
    (port, talks)
}

async fn rust(port: u16, case: &Value) -> Result<Value, String> {
    let text = |name: &str| case[name].as_str().unwrap().to_string();
    let creds = HashMap::from([
        ("authType".into(), "SMTP".into()),
        ("host".into(), "127.0.0.1".into()),
        ("port".into(), "587".into()),
        ("secure".into(), text("secure")),
        ("username".into(), text("username")),
        ("password".into(), text("password")),
    ]);
    let mut data = case["inputs"].clone();
    data["smtpConnection"] = json!("sm1");
    let snapshot = RunSnapshot {
        run_id: "job35-mail".into(),
        organization_id: Some("org".into()),
        nodes: vec![SnapshotNode { id: "v1".into(), component_id: "core.smtp-send-email".into(), component_version: json!(2), data }],
        edges: vec![],
        inputs: HashMap::new(),
        creds: HashMap::from([("sm1".into(), creds)]),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: vec![],
        secret_outputs: HashMap::new(),
    };
    let opts = EngineOptions {
        allow_private_ips: true,
        org_id: Some("org".into()),
        test_endpoint_overrides: Some(TestEndpointOverrides { smtp_connect_override: Some((IpAddr::V4(Ipv4Addr::LOCALHOST), port)), ..Default::default() }),
        ..EngineOptions::default()
    };
    let run = execute_run(&snapshot, &HashMap::new(), &opts).await;
    match run.error {
        Some(error) => Err(error),
        None => Ok(run.outputs["v1"].iter().map(|(name, value)| (name.clone(), value.to_value())).collect()),
    }
}

/// The message apart: the types of its parts, and the domain of its id.
fn of_message(message: &str) -> (Vec<String>, String) {
    let message = message.replace("\r\n ", " ").replace("\r\n\t", " ");
    let header = |name: &str| message.lines().filter_map(|line| line.to_ascii_lowercase().strip_prefix(name).map(|value| value.split(';').next().unwrap().trim().to_string())).collect::<Vec<_>>();
    let id = header("message-id:").remove(0);
    (header("content-type:"), id.split('@').next_back().unwrap().to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn job35_a_server_hears_the_same_from_both() {
    let case = |inputs: Value| {
        let mut all = json!({"from": "Ann <a@example.test>", "to": "b@example.test", "subject": "s", "body": "text"});
        all.as_object_mut().unwrap().extend(inputs.as_object().unwrap().clone());
        json!({"username": "user", "password": "pass-wörd", "secure": "false", "inputs": all})
    };
    let signed_out = || {
        let mut case = case(json!({}));
        case["username"] = json!("");
        case["password"] = json!("");
        case
    };
    let plain = || case(json!({}));
    let three = || case(json!({"to": "b@example.test, c@example.test", "cc": "d@example.test"}));
    let files: Vec<Value> = ["a.pdf", "b.CSV", "c", "pdf", "d.tar.gz", "e.unknown", "f.xlsx", "g.", ".json", "h.ics", "i.png?x=1", "j.eml.txt"]
        .iter()
        .map(|name| json!({"filename": name, "content": "aGVsbG8="}))
        .chain([json!({"filename": "k.pdf", "content": "aGVsbG8=", "contentType": "image/gif"}), json!({"filename": "l.pdf", "content": "aGVsbG8=", "contentType": ""})])
        .collect();
    let cases: Vec<(Vec<(&str, &str)>, Value)> = vec![
        (vec![], plain()),
        (vec![], case(json!({"htmlBody": "<p>x</p>", "attachments": files}))),
        (vec![], three()),
        // Signing in.
        (vec![("EHLO", "250-mx\r\n250 SIZE 1000")], plain()),
        (vec![("EHLO", "250-mx\r\n250 AUTH LOGIN"), ("AUTH LOGIN", "334 VXNlcm5hbWU6"), ("dXNlcg==", "334 UGFzc3dvcmQ6"), ("cGFz", "235 ok")], plain()),
        (vec![("EHLO", "250-mx\r\n250 AUTH=LOGIN"), ("AUTH LOGIN", "334 VXNlcm5hbWU6"), ("dXNlcg==", "535 no such user")], plain()),
        (vec![("EHLO", "250-mx\r\n250 AUTH LOGIN"), ("AUTH LOGIN", "504 no")], plain()),
        (vec![("EHLO", "250-mx\r\n250 AUTH CRAM-MD5"), ("AUTH", "334 PDE4OTYuNjk3QHBvc3RvZmZpY2U+"), ("dXNlci", "235 ok")], plain()),
        (vec![("EHLO", "250-mx\r\n250 AUTH CRAM-MD5"), ("AUTH", "334 PDE4OTYuNjk3QHBvc3RvZmZpY2U+"), ("dXNlci", "535 wrong")], plain()),
        (vec![("EHLO", "250-mx\r\n250 AUTH XOAUTH2 GSSAPI")], plain()),
        (vec![("AUTH", "535 5.7.8 wrong: pass-wörd")], plain()),
        (vec![("AUTH", "535-5.7.8 wrong\r\n535 5.7.8 see the help")], plain()),
        (vec![("AUTH", "334 eyJzdGF0dXMiOiI0MDAifQ=="), ("EHLO", "250-mx\r\n250 AUTH PLAIN")], plain()),
        (vec![("EHLO", "250-mx\r\n250 SIZE")], signed_out()),
        // No EHLO.
        (vec![("EHLO", "500 what?")], plain()),
        (vec![("EHLO", "500 what?"), ("HELO", "501 no")], plain()),
        (vec![("EHLO", "421 too busy")], plain()),
        (vec![("GREETING", "554 go away")], plain()),
        (vec![("GREETING", "220-mx\r\n220 ready")], plain()),
        (vec![("EHLO", "250-mx\r\n250 STARTTLS"), ("STARTTLS", "454 not now")], plain()),
        // Addresses.
        (vec![("MAIL", "553 not yours")], plain()),
        (vec![("RCPT TO:<c@", "550 unknown")], three()),
        (vec![("RCPT", "550 unknown")], three()),
        (vec![("RCPT TO:<c@", "450 later"), ("RCPT", "550 unknown")], three()),
        (vec![("RCPT", "252 perhaps")], plain()),
        (vec![("EHLO", "250-mx\r\n250 SMTPUTF8")], case(json!({"to": "jürgen@example.test"}))),
        (vec![("EHLO", "250-mx\r\n250 SMTPUTF8"), ("MAIL", "550 no")], case(json!({"from": "jürgen@example.test"}))),
        (vec![("EHLO", "250-mx\r\n250 SMTPUTF8")], plain()),
        (vec![("EHLO", "250-mx\r\n250 SIZE")], case(json!({"to": "jürgen@example.test"}))),
        // The message.
        (vec![("DATA", "451 later")], plain()),
        (vec![("MESSAGE", "554 spam")], plain()),
        (vec![("MESSAGE", "250-queued\r\n250 as 7")], plain()),
        (vec![("MAIL", "CLOSE")], plain()),
    ];

    let (mut servers, mut for_node) = (Vec::new(), Vec::new());
    for (script, case) in &cases {
        let (port, talks) = serve(script.clone()).await;
        let mut case = case.clone();
        case["port"] = json!(port);
        for_node.push(case);
        servers.push((port, talks));
    }
    let node = tokio::task::spawn_blocking(move || {
        let mut node = Command::new("node")
            .env("NODE_ENV", "test")
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tools/smtp-send.mjs"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        node.stdin.take().unwrap().write_all(&serde_json::to_vec(&for_node).unwrap()).unwrap();
        serde_json::from_slice::<Vec<Value>>(&node.wait_with_output().unwrap().stdout).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(node.len(), cases.len());

    let (mut sent, mut differences) = (0, 0);
    for (((script, case), (port, talks)), node) in cases.iter().zip(&servers).zip(node) {
        let rust = rust(*port, case).await;
        let talks = talks.lock().unwrap().clone();
        let [of_node, of_rust] = &talks[..] else { panic!("{script:?}: {talks:?}\n  node {node}\n  rust {rust:?}") };
        let same_result = match (&rust, node["output"].as_object()) {
            (Ok(rust), Some(node)) => rust["accepted"] == node["accepted"] && rust["rejected"] == node["rejected"],
            // Node says some answers of the server twice: `response=421 too busy: 421 too busy`.
            (Err(rust), None) => {
                let node = node["error"].as_str().unwrap();
                let once = node.rsplit_once(": ").filter(|(before, again)| before.ends_with(&format!("response={again}"))).map_or(node, |(before, _)| before);
                rust.ends_with(once)
            }
            _ => false,
        };
        // `QUIT` and the end of a connection may cross.
        let commands = |talk: &[String]| talk.iter().filter(|told| *told != "QUIT" && !told.contains("\r\n")).cloned().collect::<Vec<_>>();
        let messages = |talk: &[String]| talk.iter().filter(|told| told.contains("\r\n")).map(|told| of_message(told)).collect::<Vec<_>>();
        sent += messages(of_rust).len();
        if !same_result || commands(of_node) != commands(of_rust) || messages(of_node) != messages(of_rust) {
            differences += 1;
            println!("DIFF {script:?}\n  node {node} {:?} {:?}\n  rust {rust:?} {:?} {:?}", commands(of_node), messages(of_node), commands(of_rust), messages(of_rust));
        }
    }
    assert!(sent > 12, "{sent}");
    assert_eq!(differences, 0);
}
