use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
            } else if opts.auth_mode == "CRAM-MD5" {
                reply.push_str("250 AUTH CRAM-MD5 X-OTHER\r\n");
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
        } else if upper == "AUTH CRAM-MD5" {
            cap.lock().unwrap().auth_cmds.push(trimmed.to_string());
            // The example of RFC 2195.
            let challenge = B64_STD.encode("<1896.697170952@postoffice.reston.mci.net>");
            let _ = reader.get_mut().write_all(format!("334 {challenge}\r\n").as_bytes()).await;
            let _ = reader.get_mut().flush().await;
            let mut answer = String::new();
            let _ = reader.read_line(&mut answer).await;
            let reply: &[u8] = if answer.trim() == B64_STD.encode("tim b913a602c7eda7a495b4e6e7334d3890") { b"235 Authentication successful\r\n" } else { b"535 Invalid credentials\r\n" };
            let _ = reader.get_mut().write_all(reply).await;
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
async fn r2y_smtp_implicit_tls_465_and_starttls_587_and_refusal() {
    let (ca_der, srv_cfg) = make_test_ca_and_server_cert("mail.example.test");
    let min_in = json!({
        "smtpConnection": "sm1",
        "from": "sender@example.test",
        "to": "bob@example.test",
        "subject": "TLS check",
        "body": "Hello over TLS"
    });

    // 1. Implicit TLS on port 465 with custom CA.
    let (p465, cap465, stop465) = spawn_smtp_server(MockSmtpOpts {
        implicit_tls: true,
        offer_starttls: false,
        stall_on_starttls_handshake: false,
        auth_mode: "PLAIN",
        expect_user: "u",
        expect_pass: "pw",
        tls_cfg: Some(Arc::clone(&srv_cfg)),
    })
    .await;
    let r465 = run_smtp(465, true, p465, Some(ca_der.clone()), min_in.clone(), "u", "pw", None).await;
    assert_eq!(r465.status, "SUCCEEDED", "implicit TLS failed: {:?}", r465.error);
    assert_eq!(cap465.lock().unwrap().rcpt_to, vec!["bob@example.test"]);
    let _ = stop465.send(true);

    // 2. STARTTLS on port 587 with custom CA.
    let (p587, cap587, stop587) = spawn_smtp_server(MockSmtpOpts {
        implicit_tls: false,
        offer_starttls: true,
        stall_on_starttls_handshake: false,
        auth_mode: "PLAIN",
        expect_user: "u",
        expect_pass: "pw",
        tls_cfg: Some(Arc::clone(&srv_cfg)),
    })
    .await;
    let r587 = run_smtp(587, true, p587, Some(ca_der.clone()), min_in.clone(), "u", "pw", None).await;
    assert_eq!(r587.status, "SUCCEEDED", "STARTTLS failed: {:?}", r587.error);
    {
        let c = cap587.lock().unwrap();
        assert!(c.starttls_seen, "expected STARTTLS upgrade");
        assert_eq!(c.ehlo_count, 2, "expected EHLO before and after STARTTLS");
        assert_eq!(c.rcpt_to, vec!["bob@example.test"]);
    }
    let _ = stop587.send(true);

    // 3. Server does NOT offer STARTTLS -> refused BEFORE AUTH or MAIL FROM (zero creds leaked).
    let (pno, capno, stopno) = spawn_smtp_server(MockSmtpOpts {
        implicit_tls: false,
        offer_starttls: false,
        stall_on_starttls_handshake: false,
        auth_mode: "PLAIN",
        expect_user: "u",
        expect_pass: "super-secret-never-send",
        tls_cfg: Some(Arc::clone(&srv_cfg)),
    })
    .await;
    let rno = run_smtp(
        587,
        true,
        pno,
        Some(ca_der),
        min_in,
        "u",
        "super-secret-never-send",
        None,
    )
    .await;
    assert_eq!(rno.status, "FAILED");
    assert!(
        rno.error.as_deref().unwrap_or("").contains("STARTTLS"),
        "expected STARTTLS refusal, got {:?}",
        rno.error
    );
    {
        let c = capno.lock().unwrap();
        assert!(c.auth_cmds.is_empty(), "AUTH must not be sent without STARTTLS");
        assert!(c.mail_from.is_empty(), "MAIL FROM must not be sent without STARTTLS");
    }
    let _ = stopno.send(true);
}

#[tokio::test]
async fn r2y_smtp_auth_login_mime_rfc2047_rfc5322_folding_and_line_breaks() {
    let (ca_der, srv_cfg) = make_test_ca_and_server_cert("mail.example.test");
    let (port, cap, stop) = spawn_smtp_server(MockSmtpOpts {
        implicit_tls: false,
        offer_starttls: true,
        stall_on_starttls_handshake: false,
        auth_mode: "LOGIN",
        expect_user: "login-user",
        expect_pass: "login-pass",
        tls_cfg: Some(srv_cfg),
    })
    .await;

    let long_body = "x".repeat(2000);
    let inp = json!({
        "smtpConnection": "sm1",
        "from": "\"Sender, Émile\" <sender@example.test>",
        "to": "\"Doe, Jane\" <jane@example.test>, \"Smith, Bob\" <bob@example.test>",
        "subject": "Café résumé 🎉",
        "body": long_body,
        "htmlBody": "<p>Café</p>",
        "attachments": [{
            "filename": "note.txt",
            "content": B64_STD.encode(b"hello world"),
            "contentType": "text/plain"
        }]
    });
    let r = run_smtp(587, true, port, Some(ca_der.clone()), inp, "login-user", "login-pass", None).await;
    assert_eq!(r.status, "SUCCEEDED", "AUTH LOGIN + MIME failed: {:?}", r.error);
    {
        let c = cap.lock().unwrap();
        assert_eq!(c.auth_cmds, vec!["AUTH LOGIN"]);
        assert_eq!(
            c.rcpt_to,
            vec!["jane@example.test", "bob@example.test"],
            "RFC 5322 quoted commas must not split addresses"
        );
        // Header block (before \r\n\r\n) must be pure ASCII (RFC 2047 encoded).
        let (hdrs, _) = c.data_raw.split_once("\r\n\r\n").expect("header/body separator");
        assert!(hdrs.is_ascii(), "headers must be RFC 2047 encoded ASCII, got:\n{hdrs}");
        assert!(hdrs.contains("=?utf-8?") || hdrs.contains("=?UTF-8?"), "expected RFC 2047 token in headers:\n{hdrs}");
        // Every line in the RFC 5322 message must respect 998-byte line length limit.
        for line in c.data_raw.split("\r\n") {
            assert!(
                line.len() <= 998,
                "line exceeds RFC 5322 998-byte limit ({} bytes)",
                line.len()
            );
        }
        assert!(c.data_raw.contains("multipart/mixed"));
        assert!(c.data_raw.contains("note.txt"));
    }

    // Attachment Content-Type with a line break must be rejected before connecting.
    let bad_ct = json!({
        "smtpConnection": "sm1",
        "from": "sender@example.test",
        "to": "jane@example.test",
        "subject": "inj",
        "body": "hi",
        "attachments": [{
            "filename": "a.txt",
            "content": B64_STD.encode(b"x"),
            "contentType": "text/plain\r\nBcc: other@other.test"
        }]
    });
    let r_inj = run_smtp(587, true, port, Some(ca_der), bad_ct, "login-user", "login-pass", None).await;
    assert_eq!(r_inj.status, "FAILED");
    let _ = stop.send(true);
}

#[tokio::test]
async fn r2y_smtp_cancel_mid_starttls_handshake() {
    let (ca_der, srv_cfg) = make_test_ca_and_server_cert("mail.example.test");
    let (port, _cap, stop) = spawn_smtp_server(MockSmtpOpts {
        implicit_tls: false,
        offer_starttls: true,
        stall_on_starttls_handshake: true,
        auth_mode: "NONE",
        expect_user: "",
        expect_pass: "",
        tls_cfg: Some(srv_cfg),
    })
    .await;
    let (cancel_tx, cancel_rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = cancel_tx.send(true);
    });
    let started = Instant::now();
    let r = run_smtp(
        587,
        true,
        port,
        Some(ca_der),
        json!({
            "smtpConnection": "sm1",
            "from": "a@example.test",
            "to": "b@example.test",
            "subject": "s",
            "body": "b"
        }),
        "",
        "",
        Some(cancel_rx),
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(r.status, "CANCELLED", "expected CANCELLED, got {} ({:?})", r.status, r.error);
    assert!(elapsed < Duration::from_secs(2), "cancel took too long: {elapsed:?}");
    let _ = stop.send(true);
}

#[tokio::test]
async fn r2y_allow_private_ips_alone_does_not_open_vendor_test_doors() {
    // Regression test for R2y.7: allow_private_ips=true with test_endpoint_overrides=None
    // MUST reject localhost Discord and MUST ignore creds.apiBaseUrl / creds.endpoint.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let hit = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hit_c = Arc::clone(&hit);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                acc = listener.accept() => {
                    if acc.is_ok() {
                        hit_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            }
        }
    });
    let base = format!("http://{addr}");

    let run_no_override = |cid: &str, ver: u64, inputs: Value, creds: HashMap<String, HashMap<String, String>>| {
        let cid = cid.to_string();
        async move {
            let snap = RunSnapshot {
                run_id: "r2y-no-door".into(),
                organization_id: Some("org-r2y".into()),
                nodes: vec![SnapshotNode {
                    id: "v1".into(),
                    component_id: cid,
                    component_version: json!(ver),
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
                allow_insecure_http: true,
                allow_private_ips: true,
                test_endpoint_overrides: None,
                org_id: Some("org-r2y".into()),
                ..EngineOptions::default()
            };
            execute_run(&snap, &HashMap::new(), &opts).await
        }
    };

    // 1. Discord localhost URL rejected even with allow_private_ips=true.
    let mut dc = HashMap::new();
    dc.insert("d1".into(), HashMap::from([
        ("authType".into(), "DISCORD_WEBHOOK".into()),
        ("webhookUrl".into(), format!("{base}/api/webhooks/123/tok")),
    ]));
    let r_dc = run_no_override("core.discord-message", 2, json!({"discordConnection":"d1","content":"hi"}), dc).await;
    assert_eq!(r_dc.status, "FAILED");
    assert!(
        r_dc.error.as_deref().unwrap_or("").contains("https://discord.com/api/webhooks/"),
        "unexpected discord err: {:?}",
        r_dc.error
    );

    // 2. SendGrid ignores creds.apiBaseUrl.
    let mut sg = HashMap::new();
    sg.insert("sg1".into(), HashMap::from([
        ("authType".into(), "SENDGRID_API_KEY".into()),
        ("apiKey".into(), "SG.fake".into()),
        ("apiBaseUrl".into(), base.clone()),
    ]));
    let _ = run_no_override("core.sendgrid-send-email", 2, json!({"sendgridConnection":"sg1","from":"a@x.org","to":"b@x.org","subject":"s","body":"b"}), sg).await;

    // 3. Twilio ignores creds.apiBaseUrl.
    let mut tw = HashMap::new();
    tw.insert("tw1".into(), HashMap::from([
        ("authType".into(), "TWILIO".into()),
        ("accountSid".into(), "AC00000000000000000000000000000000".into()),
        ("authToken".into(), "tok".into()),
        ("apiBaseUrl".into(), base.clone()),
    ]));
    let _ = run_no_override("core.sms-send", 4, json!({"provider":"twilio","twilioCredential":"tw1","to":"+15551234567","from":"+15550001111","body":"hi"}), tw).await;

    // 4. AWS SNS ignores creds.endpoint.
    let mut sns = HashMap::new();
    sns.insert("sn1".into(), HashMap::from([
        ("authType".into(), "AWS_SNS".into()),
        ("accessKeyId".into(), "AKIDEXAMPLE".into()),
        ("secretAccessKey".into(), "sec".into()),
        ("region".into(), "us-east-1".into()),
        ("endpoint".into(), base),
    ]));
    let _ = run_no_override("core.sms-send", 4, json!({"provider":"aws-sns","awsSnsCredential":"sn1","to":"+15551234567","from":"+15550001111","body":"hi"}), sns).await;

    assert_eq!(
        hit.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "local listener must NEVER be hit via allow_private_ips=true + creds.apiBaseUrl/endpoint"
    );
    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn job33_smtp_signs_in_with_cram_md5_when_nothing_else_is_offered() {
    for (password, wanted) in [("tanstaaftanstaaf", "SUCCEEDED"), ("wrong", "FAILED")] {
        let (ca_der, srv_cfg) = make_test_ca_and_server_cert("mail.example.test");
        let (port, cap, stop) = spawn_smtp_server(MockSmtpOpts {
            implicit_tls: false,
            offer_starttls: true,
            stall_on_starttls_handshake: false,
            auth_mode: "CRAM-MD5",
            expect_user: "tim",
            expect_pass: "tanstaaftanstaaf",
            tls_cfg: Some(srv_cfg),
        })
        .await;
        let inputs = json!({"smtpConnection": "sm1", "from": "a@example.test", "to": "b@example.test", "subject": "s", "body": "b"});
        let run = run_smtp(587, true, port, Some(ca_der), inputs, "tim", password, None).await;
        assert_eq!(run.status, wanted, "{:?}", run.error);
        assert_eq!(cap.lock().unwrap().auth_cmds, ["AUTH CRAM-MD5"]);
        let _ = stop.send(true);
    }
}
