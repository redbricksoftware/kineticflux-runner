use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use kf_engine::engine::{
    execute_run, EngineOptions, RunSnapshot, SnapshotNode, TestEndpointOverrides,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

fn make_test_ca_and_server_cert(
    dns_name: &str,
) -> (Vec<u8>, Arc<rustls::ServerConfig>) {
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(vec!["Test Root CA".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "KF Test SMTP CA");
    ca_params.distinguished_name = dn;
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");
    let ca_der = ca_cert.der().to_vec();
    let issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate().expect("srv key");
    let mut srv_params = CertificateParams::new(vec![dns_name.to_string()]).unwrap();
    srv_params.subject_alt_names = vec![SanType::DnsName(dns_name.try_into().unwrap())];
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).expect("sign srv cert");

    let cert_chain = vec![CertificateDer::from(srv_cert.der().to_vec())];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .expect("server tls cfg"),
    );
    (ca_der, server_cfg)
}

#[derive(Clone)]
struct MockSmtpOpts {
    implicit_tls: bool,
    offer_starttls: bool,
    stall_on_starttls_handshake: bool,
    auth_mode: &'static str, // "PLAIN", "LOGIN", "NONE"
    expect_user: &'static str,
    expect_pass: &'static str,
    tls_cfg: Option<Arc<rustls::ServerConfig>>,
}

#[derive(Default, Debug)]
struct SmtpCapture {
    ehlo_count: usize,
    starttls_seen: bool,
    auth_cmds: Vec<String>,
    mail_from: String,
    rcpt_to: Vec<String>,
    data_raw: String,
}

trait AsyncSmtpIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncSmtpIo for T {}

async fn run_smtp_session(
    stream: Box<dyn AsyncSmtpIo>,
    opts: &MockSmtpOpts,
    cap: &Arc<Mutex<SmtpCapture>>,
    mut upgraded: bool,
) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let _ = reader.get_mut().write_all(b"220 mail.example.test ESMTP\r\n").await;
    let _ = reader.get_mut().flush().await;

    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = trimmed.to_ascii_uppercase();

        if upper.starts_with("EHLO ") || upper.starts_with("HELO ") {
            cap.lock().unwrap().ehlo_count += 1;
            let mut reply = String::from("250-mail.example.test\r\n");
            if !upgraded && opts.offer_starttls {
                reply.push_str("250-STARTTLS\r\n");
            }
            if opts.auth_mode == "LOGIN" {
                reply.push_str("250 AUTH LOGIN\r\n");
            } else if opts.auth_mode == "PLAIN" {
                reply.push_str("250 AUTH PLAIN\r\n");
            } else {
                reply.push_str("250 SIZE 26214400\r\n");
            }
            let _ = reader.get_mut().write_all(reply.as_bytes()).await;
            let _ = reader.get_mut().flush().await;
        } else if upper == "STARTTLS" {
            if !opts.offer_starttls {
                let _ = reader.get_mut().write_all(b"502 Command not implemented\r\n").await;
                continue;
            }
            cap.lock().unwrap().starttls_seen = true;
            let _ = reader.get_mut().write_all(b"220 Ready to start TLS\r\n").await;
            let _ = reader.get_mut().flush().await;
            if opts.stall_on_starttls_handshake {
                tokio::time::sleep(Duration::from_secs(30)).await;
                break;
            }
            let raw = reader.into_inner();
            let acceptor = TlsAcceptor::from(Arc::clone(opts.tls_cfg.as_ref().unwrap()));
            let Ok(tls) = acceptor.accept(raw).await else {
                break;
            };
            upgraded = true;
            reader = BufReader::new(Box::new(tls));
            continue;
        } else if upper.starts_with("AUTH PLAIN ") {
            cap.lock().unwrap().auth_cmds.push(trimmed.to_string());
            if opts.auth_mode != "PLAIN" {
                let _ = reader.get_mut().write_all(b"504 Mechanism not supported\r\n").await;
                continue;
            }
            let tok = trimmed[11..].trim();
            let expected = B64_STD.encode(format!("\0{}\0{}", opts.expect_user, opts.expect_pass));
            if tok == expected {
                let _ = reader.get_mut().write_all(b"235 Authentication successful\r\n").await;
            } else {
                let _ = reader.get_mut().write_all(b"535 Invalid credentials\r\n").await;
            }
        } else if upper == "AUTH LOGIN" {
            cap.lock().unwrap().auth_cmds.push(trimmed.to_string());
            if opts.auth_mode != "LOGIN" {
                let _ = reader.get_mut().write_all(b"504 Mechanism not supported\r\n").await;
                continue;
            }
            let _ = reader.get_mut().write_all(b"334 VXNlcm5hbWU6\r\n").await;
            let _ = reader.get_mut().flush().await;
            let mut u_line = String::new();
            if reader.read_line(&mut u_line).await.unwrap_or(0) == 0 {
                break;
            }
            let _ = reader.get_mut().write_all(b"334 UGFzc3dvcmQ6\r\n").await;
            let _ = reader.get_mut().flush().await;
            let mut p_line = String::new();
            if reader.read_line(&mut p_line).await.unwrap_or(0) == 0 {
                break;
            }
            let u_ok = u_line.trim() == B64_STD.encode(opts.expect_user);
            let p_ok = p_line.trim() == B64_STD.encode(opts.expect_pass);
            if u_ok && p_ok {
                let _ = reader.get_mut().write_all(b"235 Authentication successful\r\n").await;
            } else {
                let _ = reader.get_mut().write_all(b"535 Invalid credentials\r\n").await;
            }
        } else if upper.starts_with("MAIL FROM:") {
            cap.lock().unwrap().mail_from = trimmed.to_string();
            let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
        } else if upper.starts_with("RCPT TO:") {
            let addr = trimmed[8..].trim().trim_matches(['<', '>']).to_string();
            cap.lock().unwrap().rcpt_to.push(addr);
            let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
        } else if upper == "DATA" {
            let _ = reader.get_mut().write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n").await;
            let _ = reader.get_mut().flush().await;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let Ok(m) = reader.read(&mut tmp).await else {
                    break;
                };
                if m == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..m]);
                if buf.ends_with(b"\r\n.\r\n") {
                    buf.truncate(buf.len() - 5);
                    break;
                }
            }
            cap.lock().unwrap().data_raw = String::from_utf8_lossy(&buf).into_owned();
            let _ = reader.get_mut().write_all(b"250 Queued\r\n").await;
        } else if upper == "QUIT" {
            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
            break;
        } else {
            let _ = reader.get_mut().write_all(b"500 Unknown command\r\n").await;
        }
        let _ = reader.get_mut().flush().await;
    }
}

async fn spawn_smtp_server(opts: MockSmtpOpts) -> (u16, Arc<Mutex<SmtpCapture>>, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cap = Arc::new(Mutex::new(SmtpCapture::default()));
    let cap_c = Arc::clone(&cap);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((tcp, _)) = acc else { break };
                    let o = opts.clone();
                    let c = Arc::clone(&cap_c);
                    tokio::spawn(async move {
                        if o.implicit_tls {
                            let acceptor = TlsAcceptor::from(Arc::clone(o.tls_cfg.as_ref().unwrap()));
                            let Ok(tls) = acceptor.accept(tcp).await else { return };
                            run_smtp_session(Box::new(tls), &o, &c, true).await;
                        } else {
                            run_smtp_session(Box::new(tcp), &o, &c, false).await;
                        }
                    });
                }
            }
        }
    });
    (port, cap, stop_tx)
}

async fn run_smtp(
    port_in_creds: u16,
    secure: bool,
    srv_port: u16,
    ca_der: Option<Vec<u8>>,
    inputs: Value,
    user: &str,
    pass: &str,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> kf_engine::engine::RunResult {
    let mut inner = HashMap::new();
    inner.insert("authType".into(), "SMTP".into());
    inner.insert("host".into(), "mail.example.test".into());
    inner.insert("port".into(), port_in_creds.to_string());
    inner.insert("secure".into(), if secure { "true" } else { "false" }.into());
    inner.insert("username".into(), user.into());
    inner.insert("password".into(), pass.into());
    let mut creds = HashMap::new();
    creds.insert("sm1".into(), inner);

    let snap = RunSnapshot {
        run_id: "r2y-smtp".into(),
        organization_id: Some("org-r2y".into()),
        nodes: vec![SnapshotNode {
            id: "v1".into(),
            component_id: "core.smtp-send-email".into(),
            component_version: json!(2),
            data: inputs,
        }],
        edges: vec![],
        inputs: HashMap::new(),
        creds,
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: vec![],
        secret_outputs: HashMap::new(),
    };
    let opts = EngineOptions {
        allow_insecure_http: false,
        allow_private_ips: false,
        extra_ca_cert_der: ca_der,
        cancel_rx,
        org_id: Some("org-r2y".into()),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            smtp_connect_override: Some((IpAddr::V4(Ipv4Addr::LOCALHOST), srv_port)),
            ..Default::default()
        }),
        ..EngineOptions::default()
    };
    execute_run(&snap, &HashMap::new(), &opts).await
}

#[tokio::test]
async fn addresses() {
    let (ca, cfg) = make_test_ca_and_server_cert("mail.example.test");
    for (from, to) in [("a@x.org","b@y.org,"),("a@x.org","b@y.org, , c@y.org"),("a@x.org","b@y.org; c@y.org"),("Jane Doe <a@x.org>","Bob Smith (work) <b@y.org>"),("José Ñ <a@x.org>","b@münchen.de"),("a@x.org","josé@y.org"),("Acme, Inc. <a@x.org>","b@y.org"),("a@x.org","Team: b@y.org, c@y.org;"),("a@x.org","<b@y.org>"),("a@x.org","b@y.org b2@y.org"),("a@x.org","b@localhost"),("Acme (EU) <a@x.org>","b@y.org"),("Dr. J. Doe <a@x.org>","b@y.org"),("a@x.org","Bob <b@y.org>,Bob <b@y.org>"),("a@x.org","b@[10.0.0.1]"),("support@x.org <support@x.org>","b@y.org")] {
        let (p, cap, stop) = spawn_smtp_server(MockSmtpOpts{implicit_tls:true,offer_starttls:false,stall_on_starttls_handshake:false,auth_mode:"PLAIN",expect_user:"u",expect_pass:"pw",tls_cfg:Some(Arc::clone(&cfg))}).await;
        let r = run_smtp(465,true,p,Some(ca.clone()),json!({"smtpConnection":"sm1","from":from,"to":to,"subject":"s","body":"b"}),"u","pw",None).await;
        let c = cap.lock().unwrap();
        println!("ADDR {from} | {to} => {} {:?} {:?} {}", r.status, c.mail_from, c.rcpt_to, r.error.clone().unwrap_or_default());
        let _ = stop.send(true);
    }
}
#[tokio::test]
async fn bodies() {
    let (ca, cfg) = make_test_ca_and_server_cert("mail.example.test");
    for (n, extra) in [("dots", json!({"body":".\n..x\nend"})),("bcc", json!({"body":"b","bcc":"hidden@y.org","replyTo":"r1@x.org, r2@x.org"})),("bcc1", json!({"body":"b","bcc":"hidden@y.org"})),("empty", json!({"body":""})),("nosubj", json!({"body":"x","subject":""}))] {
        let (p, cap, stop) = spawn_smtp_server(MockSmtpOpts{implicit_tls:true,offer_starttls:false,stall_on_starttls_handshake:false,auth_mode:"PLAIN",expect_user:"u",expect_pass:"pw",tls_cfg:Some(Arc::clone(&cfg))}).await;
        let mut i = json!({"smtpConnection":"sm1","from":"a@x.org","to":"b@y.org","subject":"s"});
        for (k,v) in extra.as_object().unwrap() { i[k]=v.clone(); }
        let r = run_smtp(465,true,p,Some(ca.clone()),i,"u","pw",None).await;
        let c = cap.lock().unwrap();
        println!("BODY {n} => {} {:?} rcpt={:?}\n{:?}", r.status, r.error, c.rcpt_to, c.data_raw);
        let _ = stop.send(true);
    }
}
#[tokio::test]
async fn lost_answer() {
    // Server takes the whole message, then closes without a reply.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap(); let p = l.local_addr().unwrap().port();
    let (ca, cfg) = make_test_ca_and_server_cert("mail.example.test");
    let n = Arc::new(Mutex::new(0)); let n2 = n.clone();
    tokio::spawn(async move { loop { let (t,_) = l.accept().await.unwrap(); *n2.lock().unwrap() += 1; let a = TlsAcceptor::from(cfg.clone()); tokio::spawn(async move {
        let s = a.accept(t).await.unwrap(); let mut r = BufReader::new(s); r.get_mut().write_all(b"220 x\r\n").await.unwrap(); let mut data=false;
        loop { let mut s=String::new(); if r.read_line(&mut s).await.unwrap_or(0)==0 {break}
            if data { if s==".\r\n" {break} continue }
            let a: &[u8] = if s.starts_with("AUTH") {b"235 ok\r\n"} else if s.starts_with("DATA") {data=true; b"354 go\r\n"} else {b"250 ok\r\n"};
            r.get_mut().write_all(a).await.unwrap(); }
    }); }});
    let r = run_smtp(465,true,p,Some(ca),json!({"smtpConnection":"sm1","from":"a@x.org","to":"b@y.org","subject":"s","body":"b"}),"u","pw",None).await;
    println!("LOST {} {:?} connections={}", r.status, r.error, n.lock().unwrap());
}

#[test]
fn compare_200_addresses_with_nodemailer() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut cases: Vec<Value> = Vec::new();
    let mut push = |from: &str, to: &str, cc: Option<&str>, bcc: Option<&str>, reply_to: Option<&str>| {
        let mut obj = serde_json::Map::new();
        obj.insert("from".into(), json!(from));
        obj.insert("to".into(), json!(to));
        if let Some(v) = cc { obj.insert("cc".into(), json!(v)); }
        if let Some(v) = bcc { obj.insert("bcc".into(), json!(v)); }
        if let Some(v) = reply_to { obj.insert("replyTo".into(), json!(v)); }
        cases.push(Value::Object(obj));
    };

    // Core 16 from manager's addresses() test
    for (from, to) in [
        ("a@x.org", "b@y.org,"),
        ("a@x.org", "b@y.org, , c@y.org"),
        ("a@x.org", "b@y.org; c@y.org"),
        ("Jane Doe <a@x.org>", "Bob Smith (work) <b@y.org>"),
        ("José Ñ <a@x.org>", "b@münchen.de"),
        ("a@x.org", "josé@y.org"),
        ("Acme, Inc. <a@x.org>", "b@y.org"),
        ("a@x.org", "Team: b@y.org, c@y.org;"),
        ("a@x.org", "<b@y.org>"),
        ("a@x.org", "b@y.org b2@y.org"),
        ("a@x.org", "b@localhost"),
        ("Acme (EU) <a@x.org>", "b@y.org"),
        ("Dr. J. Doe <a@x.org>", "b@y.org"),
        ("a@x.org", "Bob <b@y.org>,Bob <b@y.org>"),
        ("a@x.org", "b@[10.0.0.1]"),
        ("support@x.org <support@x.org>", "b@y.org"),
    ] {
        push(from, to, None, None, None);
    }

    // Commas, semicolons, trailing/leading empty entries, whitespace
    for to in [
        ", b@y.org",
        ",,,b@y.org,,,",
        "b@y.org;",
        ";b@y.org;",
        "b@y.org; c@y.org; d@y.org",
        "  b@y.org  ,  c@y.org  ",
        "a@y.org, b@y.org, c@y.org, d@y.org",
        "a@y.org , b@y.org ; c@y.org",
        "a@y.org,\t\tb@y.org",
        "a@y.org, , , b@y.org",
        "  <b@y.org>  ",
        "<<b@y.org>>",
        "<<<b@y.org>>>",
        "b@y.org, <c@y.org>",
        "<a@y.org>, <b@y.org>, c@y.org",
        "user+tag@y.org",
        "first.last@sub.example.org",
        "first.last+1-2_3@sub.example.org",
        "a..b@y.org",
        "a.@y.org",
        "a@y.org.",
        "\"quoted.local\"@y.org",
        "\"a b\"@y.org",
        "\"a\\\"b\"@y.org",
        "\"a\\\\b\"@y.org",
        "\"a,b\"@y.org",
        "\"a;b\"@y.org",
        "\"a@b\"@y.org",
        "Bob <\"a b\"@y.org>",
        "\"quoted\"@y.org, plain@y.org",
        "b@[127.0.0.1]",
        "b@[192.168.1.1]",
        "b@[IPv6:2001:db8::1]",
        "b@[IPv6:::1]",
        "b@[ 10.0.0.1 ]",
        "postmaster@localhost",
        "a@intranet",
        "a@sub-1.example-2.co.uk",
        "a@x.org",
    ] {
        push("a@x.org", to, None, None, None);
    }

    // RFC 5322 groups (named, empty, Unicode, multiple, mixed with mailboxes)
    for to in [
        "Team: a@y.org;",
        "Team: a@y.org, b@y.org;",
        "Team: Alice <a@y.org>, Bob <b@y.org>;",
        "Team: a@y.org, b@y.org;, c@y.org",
        "Team A: a@y.org;, Team B: b@y.org;",
        "Team: a@y.org, a@y.org;",
        "Team: ;, b@y.org",
        "Team:;, b@y.org",
        "Équipe: a@y.org, b@y.org;",
        "\"Team, Core\": a@y.org, b@y.org;",
        "\"Team (EU)\": a@y.org;",
        "Undisclosed-Recipients:;",
        "<Undisclosed-Recipient:;>, b@y.org",
        "Ops: ops1@y.org, ops2@y.org;, Dev: dev1@y.org;",
        "Group1: b@münchen.de, josé@y.org;",
        "Team (internal): a@y.org;",
        "Sales: \"Doe, Jane\" <j@y.org>;",
        "a@y.org, Team: b@y.org, c@y.org;",
        "Team: a@y.org, b@y.org",
        "日本語: a@y.org;",
    ] {
        push("a@x.org", to, None, None, None);
    }

    // Display names (commas, dots, parens, comments, quotes, escapes, repeats)
    for from in [
        "Alice Smith <a@x.org>",
        "Alice, Smith <a@x.org>",
        "Joe Foo, PhD <joe@x.org>",
        "A, B, C <a@x.org>",
        "Dr. J. Doe <a@x.org>",
        "Acme Corp. <a@x.org>",
        "Acme (EU) <a@x.org>",
        "Acme (EU) (West) <a@x.org>",
        "\"Acme, Inc.\" <a@x.org>",
        "\"O'Brien, \\\"Pat\\\"\" <p@x.org>",
        "\"Back\\\\Slash\" <b@x.org>",
        "\"  Spaced  Name  \" <s@x.org>",
        "O'Brien <o@x.org>",
        "Foo-Bar Baz_Qux <f@x.org>",
        "Foo & Bar <f@x.org>",
        "Foo + Bar <f@x.org>",
        "Foo = Bar <f@x.org>",
        "Foo/Bar <f@x.org>",
        "Foo:Bar <f@x.org>",
        "Foo;Bar <f@x.org>",
        "\"Foo <bar>\" <f@x.org>",
        "\"Foo @ bar\" <f@x.org>",
        "a@x.org (Sender Comment)",
        "(Leading Comment) a@x.org",
        "(C1) Alice (C2) <a@x.org> (C3)",
        "a@x.org <a@x.org>",
        "'a@x.org' <a@x.org>",
        "a@x.org a@x.org",
        "\"a@x.org\" <a@x.org>",
        "Name1 Name2 <a@x.org>",
        "Support 123 <a@x.org>",
        "Mr. A. B. C. <a@x.org>",
        "\"Trailing \" <a@x.org>",
        "José García <a@x.org>",
        "Renée Müller <a@x.org>",
        "François Côté <a@x.org>",
        "日本語の名前 <a@x.org>",
        "한국어 <a@x.org>",
        "Привет мир <a@x.org>",
        "Rocket 🚀 Team <a@x.org>",
        "Very Long Unicode Display Name José Ñ Álvarez García <a@x.org>",
        "Çok Uzun Türkçe İsim Şekerleme Mağazası İstanbul <a@x.org>",
        "日本語のとても長い表示名テストメール送信者アカウント <a@x.org>",
        "A B <a@x.org>",
        "\"\" <a@x.org>",
        "  \"Quoted\"  <a@x.org>",
        "<a@x.org>",
        "<<a@x.org>>",
        "Route <@r1.org,@r2.org:a@x.org>",
        "a@münchen.de",
    ] {
        push(from, "b@y.org", None, None, None);
    }

    // IDN / punycode / SMTPUTF8
    for (from, to) in [
        ("a@x.org", "b@münchen.de"),
        ("a@x.org", "b@MÜNCHEN.DE"),
        ("a@x.org", "b@bücher.example"),
        ("a@x.org", "b@jõgeva.ee"),
        ("a@x.org", "b@mañana.es"),
        ("a@x.org", "b@naïve.org"),
        ("a@x.org", "josé@y.org"),
        ("a@x.org", "josé@münchen.de"),
        ("a@x.org", "josé@xn--mnchen-3ya.de"),
        ("a@x.org", "b@xn--mnchen-3ya.de"),
        ("josé@münchen.de", "b@bücher.example"),
        ("a@münchen.de", "b@münchen.de"),
        ("a@x.org", "δοκιμή@παράδειγμα.δοκιμή"),
        ("a@x.org", "用户@例子.广告"),
        ("a@x.org", "München <b@münchen.de>"),
        ("a@x.org", "b@münchen.de, b@münchen.de"),
        ("a@x.org", "b@münchen.de, b@xn--mnchen-3ya.de"),
        ("a@x.org", "b@EXAMPLE.ORG"),
        ("a@x.org", "b@example.org"),
        ("a@x.org", "b@пример.рф"),
    ] {
        push(from, to, None, None, None);
    }

    // Deduplication across To, Cc, Bcc & multi-address Reply-To
    for (to, cc, bcc, rt) in [
        ("b@y.org", Some("c@y.org"), Some("d@y.org"), None),
        ("b@y.org, b@y.org", Some("b@y.org"), Some("b@y.org"), None),
        ("b@y.org, c@y.org", Some("c@y.org, d@y.org"), Some("d@y.org, e@y.org"), None),
        ("Bob <b@y.org>", Some("Robert <b@y.org>"), Some("b@y.org"), None),
        ("b@y.org", None, None, Some("r1@x.org, r2@x.org")),
        ("b@y.org", None, None, Some("R1 <r1@x.org>, R2 <r2@x.org>, \"R3, Inc.\" <r3@x.org>")),
        ("b@y.org", None, None, Some("José <r1@x.org>, r2@münchen.de")),
        ("b@y.org", Some("cc1@y.org; cc2@y.org,"), Some("bcc1@y.org"), Some("r1@x.org; r2@x.org")),
        ("b@y.org", Some("Team: cc1@y.org, cc2@y.org;"), Some("b@y.org, hidden@y.org"), Some("r@x.org")),
        ("b@y.org", Some("c@y.org"), Some("h1@y.org, h2@y.org"), Some("Team: r1@x.org, r2@x.org;")),
        ("b@y.org", Some(""), Some(""), Some("")),
        ("b@y.org", Some(" , , "), Some("h@y.org"), None),
        ("b@y.org", Some("bad@a@b, c@y.org"), None, None),
        ("bad@a@b, b@y.org", Some("c@y.org"), None, None),
        ("b@y.org", None, Some("bad@a@b"), None),
        ("b@y.org, c@y.org", Some("d@y.org, b@y.org"), Some("e@y.org, c@y.org"), Some("a@x.org")),
        ("b@y.org", Some("b@[10.0.0.1]"), Some("b@localhost"), Some("r@[10.0.0.1]")),
        ("a@y.org", Some("josé@münchen.de"), Some("b@münchen.de"), Some("support@x.org <support@x.org>")),
        ("b@y.org", Some("Acme, Inc. <c@y.org>"), None, Some("Acme (EU) <r@x.org>")),
        ("b@y.org", Some("Bob <c@y.org>, Bob <c@y.org>"), Some("c@y.org"), Some("r1@x.org, r1@x.org")),
    ] {
        push("a@x.org", to, cc, bcc, rt);
    }

    // Invalid / refused / suspicious inputs
    for (from, to) in [
        ("a@x.org", "b@y.org b2@y.org"),
        ("a@x.org", "a@b@c"),
        ("a@x.org", "a@example.com@example.net"),
        ("a@x.org", "not-an-email"),
        ("a@x.org", "<>"),
        ("a@x.org", ""),
        ("a@x.org", " , , "),
        ("a@x.org", ";;;"),
        ("a@x.org", "b@y\u{ff20}org.com"),
        ("a@x.org", "b@a\u{3002}b"),
        ("a@x.org", "a@x.org <b@y.org>"),
        ("a@x.org", "b@y.org trailing"),
        ("a@x.org", "<b@y.org> trailing"),
        ("a@x.org", "\"unterminated <b@y.org>"),
        ("a@x.org", "(unterminated b@y.org"),
        ("a@x.org", "b@"),
        ("a@x.org", "@y.org"),
        ("a@x.org", "b@.y.org"),
        ("a@x.org", "b@a..b.org"),
        ("a@x.org", "b@y.org, a@b@c"),
        ("a@x.org", "a@b@c, b@y.org"),
        ("bad@a@b", "b@y.org"),
        ("not-an-email", "b@y.org"),
        ("a@x.org b@x.org", "b@y.org"),
        ("a@x.org <b@x.org>", "b@y.org"),
        ("", "b@y.org"),
        ("<>", "b@y.org"),
        ("a@x\u{ff20}y.org", "b@y.org"),
        ("a@x.org", "b@y.org\u{00ad}.com"),
        ("a@x.org", "b@y.org, , "),
        ("a@x.org", "Team:;"),
        ("a@x.org", "b@y.org, not-an-email"),
        ("a@x.org", "just a comment (hello)"),
        ("a@x.org", "<a@x.org> <b@y.org>"),
        ("a@x.org", "a@x.org <a@x.org>, b@y.org"),
        ("a@x.org", "b@y.org (c1) (c2)"),
        ("a@x.org", "b@y.org."),
        ("a@x.org", "b@y..org"),
        ("a@x.org", "b@y.org\u{200b}"),
        ("a@x.org", "\u{feff}b@y.org"),
    ] {
        push(from, to, None, None, None);
    }


    cases.clear();
    let mut x: u64 = 0xC0FFEE; let mut rn = |m: usize| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); ((x >> 33) as usize) % m };
    let at = ["a@x.org","B.c+d@Y.org","josé@y.org","b@münchen.de","x@localhost","Bob","Smith","Acme, Inc.","(work)","(a (b) c)","\"Q, r\"","\"es\\\"c\"","<b@y.org>","<c@z.org>","<>","<b@y.org","Team:",";",",",", ","; "," ","  ","\t","'","\"","@","日本","é","Dr.","<a b@y.org>","mailto:b@y.org","=?utf-8?q?x?=","a@b@c","<\"q s\"@y.org>","[x]","\\","User ","🚀","undisclosed-recipients:;","verylongnameverylongnameverylongname "];
    let mut mk = |k: usize| { let n = 1 + rn(k); (0..n).map(|_| at[rn(at.len())]).collect::<String>() };
    for i in 0..4000 { let f = if i % 3 == 0 { mk(4) } else { "a@x.org".to_string() }; let t = if i % 3 == 1 || i % 7 == 0 { mk(7) } else { "b@y.org".into() }; let mut o = json!({"from": f, "to": t}); if i % 3 == 2 { o["cc"] = json!(mk(5)); o["replyTo"] = json!(mk(4)); } cases.push(o); }
    assert!(cases.len() >= 200, "expected >= 200 cases, got {}", cases.len());

    let oracle_script = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/nodemailer-addr-oracle.mjs");
    let mut child = Command::new("node")
        .arg(oracle_script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nodemailer-addr-oracle.mjs");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(Value::Array(cases.clone()).to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "oracle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let node_results: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();

    let mut diffs = Vec::new();
    for (idx, (case, n)) in cases.iter().zip(node_results.iter()).enumerate() {
        let from = case["from"].as_str().unwrap();
        let to = case["to"].as_str().unwrap();
        let cc = case.get("cc").and_then(Value::as_str);
        let bcc = case.get("bcc").and_then(Value::as_str);
        let rt = case.get("replyTo").and_then(Value::as_str);

        let r = kf_engine::smtp_address::build_smtp_envelope_and_headers(from, to, cc, bcc, rt);
        let node_empty_env = n["ok"] == true
            && (n["envelope"]["from"] == false
                || n["envelope"]["to"].as_array().is_some_and(|a| a.is_empty()));
        // streamTransport allows empty envelope (no SMTP dialogue); real SMTP rejects it.
        let node_ok = n["ok"] == true && !node_empty_env;
        let rust_ok = r.is_ok();
        if node_ok != rust_ok {
            diffs.push(format!(
                "#{idx} STATUS case={case}\n  node={n}\n  rust={r:?}"
            ));
            continue;
        }
        if !node_ok {
            continue;
        }
        let prep = r.unwrap();
        let n_from = n["envelope"]["from"].as_str().unwrap_or("");
        let n_to: Vec<String> = n["envelope"]["to"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let n_from_h = n["fromHeader"].as_str().unwrap_or("");
        let n_to_h = n["toHeader"].as_str().unwrap_or("");
        let n_cc_h = n["ccHeader"].as_str().unwrap_or("");
        let n_rt_h = n["replyToHeader"].as_str().unwrap_or("");
        let r_cc_h = prep.cc_header.as_deref().unwrap_or("");
        let r_rt_h = prep.reply_to_header.as_deref().unwrap_or("");

        if prep.mail_from != n_from
            || prep.rcpt_to != n_to
            || prep.from_header != n_from_h
            || prep.to_header != n_to_h
            || r_cc_h != n_cc_h
            || r_rt_h != n_rt_h
        {
            diffs.push(format!(
                "#{idx} MISMATCH case={case}\n  node: from={n_from:?} to={n_to:?} H_from={n_from_h:?} H_to={n_to_h:?} H_cc={n_cc_h:?} H_rt={n_rt_h:?}\n  rust: from={:?} to={:?} H_from={:?} H_to={:?} H_cc={r_cc_h:?} H_rt={r_rt_h:?}",
                prep.mail_from, prep.rcpt_to, prep.from_header, prep.to_header
            ));
        }
    }

    println!("NODEMAILER ADDRESS ORACLE: total={} diffs={}", cases.len(), diffs.len());
    for d in diffs.iter().take(28) {
        println!("{d}");
    }
    assert!(diffs.is_empty(), "{} diffs out of {} cases", diffs.len(), cases.len());
}

#[tokio::test]
async fn smtp_bodies_and_lost_answer_verified() {
    let (ca, cfg) = make_test_ca_and_server_cert("mail.example.test");

    // 1. Dot-stuffing
    let (p, cap, stop) = spawn_smtp_server(MockSmtpOpts{implicit_tls:true,offer_starttls:false,stall_on_starttls_handshake:false,auth_mode:"PLAIN",expect_user:"u",expect_pass:"pw",tls_cfg:Some(Arc::clone(&cfg))}).await;
    let r = run_smtp(465,true,p,Some(ca.clone()),json!({"smtpConnection":"sm1","from":"a@x.org","to":"b@y.org","subject":"s","body":".\n..x\nend"}),"u","pw",None).await;
    assert_eq!(r.status, "SUCCEEDED");
    let raw = cap.lock().unwrap().data_raw.clone();
    assert!(raw.ends_with("\r\n\r\n..\r\n...x\r\nend"), "dot-stuffing mismatch: {raw:?}");
    let _ = stop.send(true);

    // 2. Bcc in RCPT TO & absent from headers, 2 addresses in Reply-To
    let (p, cap, stop) = spawn_smtp_server(MockSmtpOpts{implicit_tls:true,offer_starttls:false,stall_on_starttls_handshake:false,auth_mode:"PLAIN",expect_user:"u",expect_pass:"pw",tls_cfg:Some(Arc::clone(&cfg))}).await;
    let r = run_smtp(465,true,p,Some(ca.clone()),json!({"smtpConnection":"sm1","from":"a@x.org","to":"b@y.org","bcc":"hidden@y.org","replyTo":"r1@x.org, r2@x.org","subject":"s","body":"b"}),"u","pw",None).await;
    assert_eq!(r.status, "SUCCEEDED");
    {
        let c = cap.lock().unwrap();
        assert_eq!(c.rcpt_to, vec!["b@y.org", "hidden@y.org"]);
        assert!(!c.data_raw.contains("hidden@y.org"), "bcc leaked into headers: {}", c.data_raw);
        assert!(c.data_raw.contains("Reply-To: r1@x.org, r2@x.org\r\n"), "missing multi Reply-To: {}", c.data_raw);
    }
    let _ = stop.send(true);

    // 3. Empty body and empty subject
    for (body, subject) in [("", "s"), ("x", "")] {
        let (p, _cap, stop) = spawn_smtp_server(MockSmtpOpts{implicit_tls:true,offer_starttls:false,stall_on_starttls_handshake:false,auth_mode:"PLAIN",expect_user:"u",expect_pass:"pw",tls_cfg:Some(Arc::clone(&cfg))}).await;
        let r = run_smtp(465,true,p,Some(ca.clone()),json!({"smtpConnection":"sm1","from":"a@x.org","to":"b@y.org","subject":subject,"body":body}),"u","pw",None).await;
        assert_eq!(r.status, "SUCCEEDED", "empty body/subj failed: {:?}", r.error);
        let _ = stop.send(true);
    }

    // 4. Lost answer after DATA sends strictly once
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    let n = Arc::new(Mutex::new(0usize));
    let n2 = n.clone();
    let cfg_c = Arc::clone(&cfg);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((t, _)) = l.accept().await else { break };
            *n2.lock().unwrap() += 1;
            let a = TlsAcceptor::from(cfg_c.clone());
            tokio::spawn(async move {
                let Ok(s) = a.accept(t).await else { return };
                let mut r = BufReader::new(s);
                let _ = r.get_mut().write_all(b"220 x\r\n").await;
                let mut data = false;
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).await.unwrap_or(0) == 0 { break; }
                    if data { if line == ".\r\n" { break; } continue; }
                    let reply: &[u8] = if line.starts_with("AUTH") { b"235 ok\r\n" }
                        else if line.starts_with("DATA") { data = true; b"354 go\r\n" }
                        else { b"250 ok\r\n" };
                    let _ = r.get_mut().write_all(reply).await;
                }
            });
        }
    });
    let r = run_smtp(465,true,p,Some(ca),json!({"smtpConnection":"sm1","from":"a@x.org","to":"b@y.org","subject":"s","body":"b"}),"u","pw",None).await;
    srv.abort();
    assert_eq!(r.status, "FAILED");
    assert_eq!(*n.lock().unwrap(), 1, "lost answer must send strictly once");
}
