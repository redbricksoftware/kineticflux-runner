//! The connection check of ADP: a sign-in with a client certificate, against a stand-in that demands one.

use std::collections::HashMap;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use kf_engine::connectors::check_context::CheckContext;
use kf_engine::connectors::groups::g17::adp;
use kf_engine::http_guard::HttpGuardOptions;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// What `openssl` makes of a key on its standard input.
fn openssl(args: &[&str], input: &str) -> String {
    let mut made = Command::new("openssl").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("openssl");
    made.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let text = String::from_utf8(made.wait_with_output().unwrap().stdout).unwrap();
    assert!(text.contains("PRIVATE KEY"), "openssl {args:?}");
    text
}

struct Adp {
    creds: Value,
    opts: HttpGuardOptions,
    rsa_key: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Adp {
    /// Answers the sign-in and the list of workers with these statuses.
    async fn start(token_status: u16, workers_status: u16) -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca = params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(params, ca_key);
        let server_key = KeyPair::generate().unwrap();
        let server = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap().signed_by(&server_key, &issuer).unwrap();
        let rsa_key = openssl(&["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "");
        let client_key = KeyPair::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from_pem_slice(rsa_key.as_bytes()).unwrap(), &rcgen::PKCS_RSA_SHA256).unwrap();
        let client = CertificateParams::new(Vec::new()).unwrap().signed_by(&client_key, &issuer).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server.der().clone()], server_key.serialize_der().try_into().unwrap())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let requests: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(mut stream) = acceptor.accept(stream).await else { continue };
                let (mut text, mut chunk) = (String::new(), [0u8; 4096]);
                loop {
                    let Ok(count) = stream.read(&mut chunk).await else { break };
                    text.push_str(&String::from_utf8_lossy(&chunk[..count]));
                    let length = text.to_lowercase().split("content-length: ").nth(1).and_then(|rest| rest.split("\r\n").next()?.parse::<usize>().ok()).unwrap_or(0);
                    if count == 0 || text.split_once("\r\n\r\n").is_some_and(|(_, body)| body.len() >= length) {
                        break;
                    }
                }
                let (status, body) = if text.starts_with("POST") { (token_status, r#"{"access_token":"at_1"}"#) } else { (workers_status, "{}") };
                log.lock().unwrap().push(text);
                let _ = stream.write_all(format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        let hosts = ["accounts.adp.com", "api.adp.com", "accounts.eu.adp.com", "api.eu.adp.com"];
        let opts = HttpGuardOptions {
            allow_private_ips: true,
            extra_ca_cert_der: Some(ca.der().to_vec()),
            test_origin_rewrites: hosts.map(|host| (format!("https://{host}"), origin.clone())).into_iter().collect::<HashMap<_, _>>(),
            ..Default::default()
        };
        let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", STANDARD.encode(client.der()));
        let creds = json!({ "clientId": "ci_1", "clientSecret": "cs&1", "certificatePem": pem, "privateKeyPem": rsa_key });
        Self { creds, opts, rsa_key, requests }
    }

    async fn check(&self, changes: Value) -> Result<(), String> {
        let mut creds = self.creds.clone();
        for (name, value) in changes.as_object().unwrap() {
            creds[name] = value.clone();
        }
        adp::check(&CheckContext::new("adp", "ADP", creds, self.opts.clone()).step()).await.map_err(|e| e.message)
    }
}

#[tokio::test]
async fn signs_in_with_the_certificate() {
    let adp = Adp::start(200, 200).await;
    assert_eq!(adp.check(json!({})).await, Ok(()));
    let seen = std::mem::take(&mut *adp.requests.lock().unwrap());
    assert!(seen[0].starts_with("POST /auth/oauth/v2/token ") && seen[0].ends_with("grant_type=client_credentials&client_id=ci_1&client_secret=cs%261"), "{}", seen[0]);
    assert!(seen[1].starts_with("GET /hr/v2/workers?$top=1 ") && seen[1].contains("Bearer at_1"), "{}", seen[1]);
    assert_eq!(adp.check(json!({ "region": "eu" })).await, Ok(()));
    assert_eq!(adp.check(json!({ "region": "mars" })).await, Err("Unknown ADP region \"mars\"".to_string()));

    // Keys as OpenSSL protects them: today's form, and the old ones.
    let with_password = |args: &[&str]| openssl(&[args, &["-passout", "pass:open-1"]].concat(), &adp.rsa_key);
    let locked = [
        with_password(&["pkcs8", "-topk8", "-v2", "aes-256-cbc"]),
        with_password(&["pkcs8", "-topk8", "-v2", "des3"]),
        with_password(&["rsa", "-aes256"]),
        with_password(&["rsa", "-des3"]),
    ];
    for key in &locked {
        let kind = key.lines().take(3).collect::<Vec<_>>().join(" ");
        assert_eq!(adp.check(json!({ "privateKeyPem": key, "privateKeyPassphrase": "open-1" })).await, Ok(()), "{kind}");
        assert_eq!(adp.check(json!({ "privateKeyPem": key, "privateKeyPassphrase": "wrong" })).await, Err("The private key could not be opened: check its passphrase".to_string()), "{kind}");
        assert_eq!(adp.check(json!({ "privateKeyPem": key })).await, Err("The private key is encrypted: enter its passphrase".to_string()), "{kind}");
    }
}

#[tokio::test]
async fn says_what_is_wrong() {
    let adp = Adp::start(200, 200).await;
    for (name, label) in [("clientId", "client_id"), ("clientSecret", "client_secret"), ("certificatePem", "certificate_pem"), ("privateKeyPem", "private_key_pem")] {
        assert_eq!(adp.check(json!({ name: " " })).await, Err(format!("{label} is required")));
    }
    let other = openssl(&["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "");
    assert_eq!(adp.check(json!({ "privateKeyPem": other })).await, Err("The private key does not belong to the certificate".to_string()));
    for bad in ["nope", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"] {
        let reason = adp.check(json!({ "privateKeyPem": bad })).await.unwrap_err();
        assert!(reason.starts_with("The ") && !reason.contains("AAAA"), "{reason}");
    }
    assert!(adp.check(json!({ "certificatePem": "nope" })).await.unwrap_err().starts_with("The certificate could not be read"));
    assert_eq!(Adp::start(401, 200).await.check(json!({})).await, Err("OAuth2 token mint failed (401) for clientId=ci_1".to_string()));
    assert_eq!(Adp::start(200, 403).await.check(json!({})).await, Err("HTTP 403 from /hr/v2/workers".to_string()));
}
