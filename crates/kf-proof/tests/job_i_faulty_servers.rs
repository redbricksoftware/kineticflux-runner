use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use kf_proof::components::postgres::{run_postgres_query, PostgresQueryParams};
use kf_proof::http_guard::{guarded_fetch, EffectWitness, HttpGuardError, HttpGuardOptions};
use rcgen::{date_time_ymd, BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// The one CA that the requests of these tests trust.
static CA: LazyLock<(Vec<u8>, Issuer<'static, KeyPair>)> = LazyLock::new(|| {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, "KineticFlux test CA");
    let der = params.self_signed(&key).unwrap().der().to_vec();
    (der, Issuer::new(params, key))
});

/// A server with a certificate of that CA, for this name, good until this year.
fn make_tls_acceptor(name: &str, last_year: i32) -> TlsAcceptor {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
    params.not_before = date_time_ymd(2020, 1, 1);
    params.not_after = date_time_ymd(last_year, 1, 1);
    let cert = params.signed_by(&key, &CA.1).unwrap();
    let cfg = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], PrivatePkcs8KeyDer::from(key.serialize_der()).into())
        .expect("server cert");
    TlsAcceptor::from(Arc::new(cfg))
}

fn local_opts(max_bytes: usize, timeout_s: u64) -> HttpGuardOptions {
    HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        max_response_bytes: max_bytes,
        timeout: Duration::from_secs(timeout_s),
        body_stall_timeout: Some(Duration::from_secs(2)),
        extra_ca_cert_der: Some(CA.0.clone()),
        ..Default::default()
    }
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn brotli_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 1, 20);
        enc.write_all(data).unwrap();
    }
    out
}

fn zstd_bytes(data: &[u8]) -> Vec<u8> {
    zstd::encode_all(data, 1).unwrap()
}

fn pg_msg(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(tag);
    out.extend_from_slice(&((4 + payload.len()) as i32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn pg_auth_ok() -> Vec<u8> {
    pg_msg(b'R', &0i32.to_be_bytes())
}

fn pg_ready() -> Vec<u8> {
    pg_msg(b'Z', b"I")
}

fn pg_row_desc() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&1i16.to_be_bytes());
    p.extend_from_slice(b"val\0");
    p.extend_from_slice(&0i32.to_be_bytes());
    p.extend_from_slice(&0i16.to_be_bytes());
    p.extend_from_slice(&25i32.to_be_bytes()); // TEXT OID
    p.extend_from_slice(&(-1i16).to_be_bytes());
    p.extend_from_slice(&(-1i32).to_be_bytes());
    p.extend_from_slice(&0i16.to_be_bytes()); // text format
    pg_msg(b'T', &p)
}

async fn pg_read_startup(sock: &mut tokio::net::TcpStream) -> bool {
    let mut buf = [0u8; 1024];
    loop {
        let n = match sock.read(&mut buf).await {
            Ok(0) | Err(_) => return false,
            Ok(n) => n,
        };
        if n >= 8 && u32::from_be_bytes(buf[4..8].try_into().unwrap()) == 80877103 {
            let _ = sock.write_all(b"N").await;
            continue;
        }
        return true;
    }
}

#[tokio::test]
async fn i1_compressed_bodies_bounded() {
    let zeros = vec![0u8; 16 * 1024 * 1024]; // 16 MB zeros -> tiny compressed, exceeds 256 KB cap
    let gz = gzip_bytes(&zeros);
    let br = brotli_bytes(&zeros);
    let zs = zstd_bytes(&zeros);
    let gz2 = gzip_bytes(&gz);
    let brgz = gzip_bytes(&br);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let gz = gz.clone();
            let br = br.clone();
            let zs = zs.clone();
            let gz2 = gz2.clone();
            let brgz = brgz.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let (enc, data): (&str, &[u8]) = if req.contains("/brgz") {
                    ("br, gzip", &brgz)
                } else if req.contains("/gz2") {
                    ("gzip, gzip", &gz2)
                } else if req.contains("/br") {
                    ("br", &br)
                } else if req.contains("/zstd") {
                    ("zstd", &zs)
                } else {
                    ("gzip", &gz)
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: {enc}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(data).await;
            });
        }
    });

    let witness = EffectWitness::default();
    let opts = local_opts(256 * 1024, 5);
    for ep in ["gz", "br", "zstd", "gz2", "brgz"] {
        let res = guarded_fetch(&format!("http://{addr}/{ep}"), "GET", HashMap::new(), None, &opts, &witness).await;
        assert!(
            matches!(res, Err(HttpGuardError::ResponseTooLarge(_))),
            "I1-{ep} should reject ResponseTooLarge, got {:?}",
            res.err()
        );
    }
}

#[tokio::test]
async fn i2_i3_i4_headers_and_1xx_bounded() {
    // I2: single 1 MB header
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = l1.accept().await {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b).await;
            let big = "A".repeat(1024 * 1024);
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nX-Huge: {big}\r\nContent-Length: 2\r\n\r\n{{}}").as_bytes()).await;
        }
    });
    let witness = EffectWitness::default();
    let res = guarded_fetch(&format!("http://{a1}/"), "GET", HashMap::new(), None, &local_opts(1024 * 1024, 3), &witness).await;
    assert!(res.is_err(), "I2 huge 1MB header must fail");

    // I2b: endless headers
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = l2.accept().await {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n").await;
            for i in 0..5000 {
                if s.write_all(format!("X-E-{i}: {}\r\n", "B".repeat(256)).as_bytes()).await.is_err() {
                    break;
                }
            }
        }
    });
    let res = guarded_fetch(&format!("http://{a2}/"), "GET", HashMap::new(), None, &local_opts(1024 * 1024, 3), &witness).await;
    assert!(res.is_err(), "I2b endless headers must fail");

    // I3: 10,000 headers
    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a3 = l3.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = l3.accept().await {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b).await;
            let mut h = String::from("HTTP/1.1 200 OK\r\n");
            for i in 0..10_000 {
                h.push_str(&format!("X-H-{i}: v\r\n"));
            }
            h.push_str("Content-Length: 2\r\n\r\n{}");
            let _ = s.write_all(h.as_bytes()).await;
        }
    });
    let res = guarded_fetch(&format!("http://{a3}/"), "GET", HashMap::new(), None, &local_opts(1024 * 1024, 3), &witness).await;
    assert!(res.is_err(), "I3 10,000 headers must fail");

    // I4: endless 1xx responses
    let l4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a4 = l4.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = l4.accept().await {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b).await;
            for _ in 0..500 {
                if s.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    });
    let res = guarded_fetch(&format!("http://{a4}/"), "GET", HashMap::new(), None, &local_opts(1024 * 1024, 2), &witness).await;
    assert!(res.is_err(), "I4 endless 1xx must fail");
}

#[tokio::test]
async fn i5_i6_i7_early_reply_cuts_and_cl_te() {
    // I5: early 200 OK before request body completes
    let l5 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a5 = l5.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = l5.accept().await {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}").await;
        }
    });
    let witness = EffectWitness::default();
    let big_body = Bytes::from(vec![b'x'; 2 * 1024 * 1024]);
    let res = guarded_fetch(&format!("http://{a5}/"), "POST", HashMap::new(), Some(big_body), &local_opts(1024 * 1024, 3), &witness).await;
    // Must complete promptly without hanging or panicking (either Ok 200 or clean transport error).
    if let Ok(r) = res {
        assert_eq!(r.status, 200);
    }

    // I6: cuts at status, mid-headers, mid-body, post-write
    let write_hits = Arc::new(AtomicUsize::new(0));
    let wh = Arc::clone(&write_hits);
    let l6 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a6 = l6.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l6.accept().await {
            let wh = Arc::clone(&wh);
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
                let n = s.read(&mut b).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&b[..n]);
                if req.contains("/status") {
                    drop(s);
                } else if req.contains("/headers") {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: app").await;
                    drop(s);
                } else if req.contains("/body") {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"a\":").await;
                    drop(s);
                } else if req.contains("/write-cut") {
                    wh.fetch_add(1, Ordering::SeqCst);
                    drop(s);
                }
            });
        }
    });
    for stage in ["status", "headers", "body"] {
        let r = guarded_fetch(&format!("http://{a6}/{stage}"), "GET", HashMap::new(), None, &local_opts(1024 * 1024, 3), &witness).await;
        assert!(matches!(r, Err(HttpGuardError::PostSendTransport(_))), "I6-{stage} should be PostSendTransport, got {:?}", r.err());
    }
    let rw = guarded_fetch(&format!("http://{a6}/write-cut"), "POST", HashMap::new(), Some(Bytes::from_static(br#"{"x":1}"#)), &local_opts(1024 * 1024, 3), &witness).await;
    assert!(matches!(rw, Err(HttpGuardError::PostSendTransport(_))));
    assert_eq!(write_hits.load(Ordering::SeqCst), 1, "write cut must NOT retry");

    // I7: Content-Length + Transfer-Encoding: chunked mismatch
    let l7 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a7 = l7.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l7.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 512];
                let n = s.read(&mut b).await.unwrap_or(0);
                let cl = if String::from_utf8_lossy(&b[..n]).contains("/cl-gt") { 999 } else { 2 };
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {cl}\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{{\"a\":1}}\r\n0\r\n\r\n").as_bytes()).await;
            });
        }
    });
    for mode in ["cl-lt", "cl-gt"] {
        let r = guarded_fetch(&format!("http://{a7}/{mode}"), "GET", HashMap::new(), None, &local_opts(1024 * 1024, 3), &witness).await;
        assert!(r.is_err(), "I7-{mode} CL+TE ambiguity must be rejected");
    }
}

#[tokio::test]
async fn i8_i9_tls_and_https_downgrade() {
    let witness = EffectWitness::default();

    // I8a: expired cert
    let exp_acc = make_tls_acceptor("127.0.0.1", 2021);
    let l_exp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_exp = l_exp.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((s, _)) = l_exp.accept().await {
            let _ = exp_acc.accept(s).await;
        }
    });
    let r_exp = guarded_fetch(&format!("https://127.0.0.1:{}/", a_exp.port()), "GET", HashMap::new(), None, &local_opts(1024 * 1024, 3), &witness).await;
    assert!(r_exp.is_err(), "I8a expired cert must fail");

    // I8b: wrong hostname cert
    let wrong_acc = make_tls_acceptor("other.example.com", 2090);
    let l_wrong = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_wrong = l_wrong.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((s, _)) = l_wrong.accept().await {
            let _ = wrong_acc.accept(s).await;
        }
    });
    let r_wrong = guarded_fetch(&format!("https://127.0.0.1:{}/", a_wrong.port()), "GET", HashMap::new(), None, &local_opts(1024 * 1024, 3), &witness).await;
    assert!(r_wrong.is_err(), "I8b wrong hostname cert must fail");

    // I9: HTTPS -> HTTP redirect downgrade (even when allow_insecure_http = true!)
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_port = plain.local_addr().unwrap().port();
    let plain_hits = Arc::new(AtomicUsize::new(0));
    let ph = Arc::clone(&plain_hits);
    tokio::spawn(async move {
        if let Ok((mut s, _)) = plain.accept().await {
            ph.fetch_add(1, Ordering::SeqCst);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n{\"downgraded\":true}").await;
        }
    });
    let val_acc = make_tls_acceptor("127.0.0.1", 2090);
    let l_https = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_https = l_https.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((s, _)) = l_https.accept().await {
            if let Ok(mut tls) = val_acc.accept(s).await {
                let mut b = [0u8; 512];
                let _ = tls.read(&mut b).await;
                let resp = format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{plain_port}/secret\r\nContent-Length: 0\r\n\r\n");
                let _ = tls.write_all(resp.as_bytes()).await;
            }
        }
    });
    let r_down = guarded_fetch(&format!("https://127.0.0.1:{}/", a_https.port()), "GET", HashMap::new(), None, &local_opts(1024 * 1024, 3), &witness).await;
    assert!(matches!(r_down, Err(HttpGuardError::InsecureHttp)), "I9 https->http downgrade must return InsecureHttp, got {:?}", r_down.err());
    assert_eq!(plain_hits.load(Ordering::SeqCst), 0, "plaintext downgrade target must never be contacted");
}

#[tokio::test]
async fn i10_faulty_postgres_wire() {
    let witness = EffectWitness::default();
    let base_params = |port: u16| PostgresQueryParams {
        host: "127.0.0.1".into(),
        port,
        database: "test".into(),
        user: "u".into(),
        password: "p".into(),
        sql: "SELECT 1".into(),
        allow_private_ips: true,
        row_cap: 50,
        max_bytes: 256 * 1024,
        timeout_ms: 1500,
        ..Default::default()
    };

    // I10a: endless rows
    let la = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pa = la.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = la.accept().await {
            if !pg_read_startup(&mut s).await { return; }
            let _ = s.write_all(&pg_auth_ok()).await;
            let _ = s.write_all(&pg_ready()).await;
            let mut b = [0u8; 1024];
            if let Ok(n) = s.read(&mut b).await {
                if n == 0 { return; }
                if b[0] == b'Q' {
                    let _ = s.write_all(&pg_row_desc()).await;
                } else {
                    let _ = s.write_all(&pg_msg(b'1', &[])).await; // ParseComplete
                    let _ = s.write_all(&pg_msg(b't', &0i16.to_be_bytes())).await; // ParameterDescription
                    let _ = s.write_all(&pg_row_desc()).await;
                    let _ = s.write_all(&pg_ready()).await;
                    let _ = s.read(&mut b).await;
                    let _ = s.write_all(&pg_msg(b'2', &[])).await; // BindComplete
                }
                let mut payload = Vec::new();
                payload.extend_from_slice(&1i16.to_be_bytes());
                payload.extend_from_slice(&10i32.to_be_bytes());
                payload.extend_from_slice(b"xxxxxxxxxx");
                let row = pg_msg(b'D', &payload);
                for _ in 0..5000 {
                    if s.write_all(&row).await.is_err() { return; }
                }
            }
        }
    });
    let ra = run_postgres_query(&base_params(pa), &witness).await;
    assert!(ra.is_err(), "I10a endless rows must stop at row cap or error");

    // I10b: single 1 GB DataRow
    let lb = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pb = lb.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = lb.accept().await {
            if !pg_read_startup(&mut s).await { return; }
            let _ = s.write_all(&pg_auth_ok()).await;
            let _ = s.write_all(&pg_ready()).await;
            let mut b = [0u8; 1024];
            let Ok(n) = s.read(&mut b).await else { return; };
            if n == 0 { return; }
            if b[0] == b'Q' {
                let _ = s.write_all(&pg_row_desc()).await;
            } else {
                let _ = s.write_all(&pg_msg(b'1', &[])).await;
                let _ = s.write_all(&pg_msg(b't', &0i16.to_be_bytes())).await;
                let _ = s.write_all(&pg_row_desc()).await;
                let _ = s.write_all(&pg_ready()).await;
                let _ = s.read(&mut b).await;
                let _ = s.write_all(&pg_msg(b'2', &[])).await;
            }
            let one_gb: i32 = 1024 * 1024 * 1024;
            let mut hdr = Vec::new();
            hdr.push(b'D');
            hdr.extend_from_slice(&(4 + 2 + 4 + one_gb).to_be_bytes());
            hdr.extend_from_slice(&1i16.to_be_bytes());
            hdr.extend_from_slice(&one_gb.to_be_bytes());
            let _ = s.write_all(&hdr).await;
            let zeros = vec![0x41u8; 64 * 1024];
            for _ in 0..16 {
                if s.write_all(&zeros).await.is_err() { return; }
            }
        }
    });
    let rb = run_postgres_query(&base_params(pb), &witness).await;
    assert!(rb.is_err(), "I10b 1 GB DataRow must fail immediately");
    let err_b = rb.unwrap_err();
    assert!(
        err_b.message.contains("frame") || err_b.message.contains("too large") || err_b.message.contains("bytes"),
        "I10b should reject oversized frame cleanly, got: {err_b}"
    );

    // I10c: wrong message length (< 4)
    let lc = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pc = lc.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = lc.accept().await {
            if !pg_read_startup(&mut s).await { return; }
            let _ = s.write_all(&pg_auth_ok()).await;
            let bad = [b'Z', 0, 0, 0, 2];
            let _ = s.write_all(&bad).await;
        }
    });
    assert!(run_postgres_query(&base_params(pc), &witness).await.is_err(), "I10c bad length must fail");

    // I10d: silence after AuthenticationOk (must time out promptly, never hang)
    let ld = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pd = ld.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = ld.accept().await {
            if !pg_read_startup(&mut s).await { return; }
            let _ = s.write_all(&pg_auth_ok()).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
    let mut pd_params = base_params(pd);
    pd_params.timeout_ms = 1000;
    let rd = tokio::time::timeout(Duration::from_secs(4), run_postgres_query(&pd_params, &witness)).await;
    assert!(rd.is_ok() && rd.unwrap().is_err(), "I10d silence after AuthOk must time out within budget");

    // I10e: EOF right after AuthenticationOk
    let le = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pe = le.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = le.accept().await {
            if !pg_read_startup(&mut s).await { return; }
            let _ = s.write_all(&pg_auth_ok()).await;
            drop(s);
        }
    });
    assert!(run_postgres_query(&base_params(pe), &witness).await.is_err(), "I10e EOF after AuthOk must fail");
}
