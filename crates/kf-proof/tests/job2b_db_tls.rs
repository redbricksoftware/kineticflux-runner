//! Live TLS verification tests for MySQL 8.4 and SQL Server 2022 (`job2b` point 5).
//! Run ONE AT A TIME with `-- --ignored --test-threads=1 --nocapture` so only one
//! DB container is ever running at once (`--cpus=2`), removing containers/images after.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kf_engine::components::mssql::{run_mssql_query, MssqlQueryParams};
use kf_engine::components::mysql::{run_mysql_query, MysqlQueryParams};
use kf_engine::http_guard::EffectWitness;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_PASS: &str = "KfTlsSecretPass9!";

struct CertBundle {
    dir: PathBuf,
    ca_pem: PathBuf,
    ca_der: Vec<u8>,
    valid_cert: PathBuf,
    valid_key: PathBuf,
    wrong_cert: PathBuf,
    wrong_key: PathBuf,
    expired_cert: PathBuf,
    expired_key: PathBuf,
}

impl Drop for CertBundle {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run_ok(cmd: &mut Command, label: &str) {
    let out = cmd.output().unwrap_or_else(|e| panic!("{label} spawn: {e}"));
    assert!(
        out.status.success(),
        "{label} failed (status={}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn generate_certs(tag: &str) -> CertBundle {
    let dir = std::env::temp_dir().join(format!("kf-db-tls-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("newcerts")).unwrap();
    fs::write(dir.join("index.txt"), "").unwrap();
    fs::write(dir.join("serial"), "1000\n").unwrap();

    let ca_cnf = dir.join("ca.cnf");
    fs::write(
        &ca_cnf,
        format!(
            r#"
[ ca ]
default_ca = CA_default

[ CA_default ]
dir = {}
database = $dir/index.txt
new_certs_dir = $dir/newcerts
certificate = $dir/ca.pem
serial = $dir/serial
private_key = $dir/ca.key
default_md = sha256
policy = policy_anything
unique_subject = no
copy_extensions = copy

[ policy_anything ]
countryName = optional
stateOrProvinceName = optional
localityName = optional
organizationName = optional
organizationalUnitName = optional
commonName = supplied
emailAddress = optional

[ v3_ca ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[ req ]
distinguished_name = req_dn
[ req_dn ]

[ v3_valid ]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1

[ v3_wrong ]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:wrong-host.invalid
"#,
            dir.display()
        ),
    )
    .unwrap();

    let ca_key = dir.join("ca.key");
    let ca_pem = dir.join("ca.pem");
    let ca_der_path = dir.join("ca.der");

    run_ok(
        Command::new("openssl").args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-config",
            ca_cnf.to_str().unwrap(),
            "-extensions",
            "v3_ca",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_pem.to_str().unwrap(),
            "-days",
            "365",
            "-subj",
            "/CN=KF Ephemeral Test CA",
        ]),
        "gen ca",
    );
    run_ok(
        Command::new("openssl").args([
            "x509",
            "-in",
            ca_pem.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            ca_der_path.to_str().unwrap(),
        ]),
        "ca to der",
    );
    let ca_der = fs::read(&ca_der_path).unwrap();

    let make_leaf = |name: &str, cn: &str, ext: &str, expired: bool| -> (PathBuf, PathBuf) {
        let key = dir.join(format!("{name}.key"));
        let csr = dir.join(format!("{name}.csr"));
        let cert = dir.join(format!("{name}.pem"));
        run_ok(
            Command::new("openssl").args([
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                csr.to_str().unwrap(),
                "-subj",
                &format!("/CN={cn}"),
            ]),
            &format!("gen csr {name}"),
        );
        let mut ca_cmd = Command::new("openssl");
        ca_cmd.args([
            "ca",
            "-batch",
            "-notext",
            "-config",
            ca_cnf.to_str().unwrap(),
            "-extensions",
            ext,
            "-in",
            csr.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
        ]);
        if expired {
            ca_cmd.args(["-startdate", "20200101000000Z", "-enddate", "20200102000000Z"]);
        } else {
            ca_cmd.args(["-days", "30"]);
        }
        run_ok(&mut ca_cmd, &format!("sign {name}"));
        (cert, key)
    };

    let (valid_cert, valid_key) = make_leaf("valid", "localhost", "v3_valid", false);
    let (wrong_cert, wrong_key) = make_leaf("wrong", "wrong-host.invalid", "v3_wrong", false);
    let (expired_cert, expired_key) = make_leaf("expired", "localhost", "v3_valid", true);

    CertBundle {
        dir,
        ca_pem,
        ca_der,
        valid_cert,
        valid_key,
        wrong_cert,
        wrong_key,
        expired_cert,
        expired_key,
    }
}

/// Transparent TCP wire-sniffer that forwards `127.0.0.1:0` -> `127.0.0.1:target_port`
/// and records every client->server byte sent during the connection.
async fn spawn_sniffer(target_port: u16) -> (u16, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr: SocketAddr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let cap_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let Ok(mut server) = TcpStream::connect(("127.0.0.1", target_port)).await else {
                    return;
                };
                let (mut cr, mut cw) = client.split();
                let (mut sr, mut sw) = server.split();
                let c2s = async {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = cr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        cap.lock().unwrap().extend_from_slice(&buf[..n]);
                        if sw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = sw.shutdown().await;
                };
                let s2c = async {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if cw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = cw.shutdown().await;
                };
                tokio::join!(c2s, s2c);
            });
        }
    });

    (local_addr.port(), captured)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_no_password_on_wire(label: &str, bytes: &[u8], tds_wrapped: bool) {
    assert!(
        !contains_subslice(bytes, TEST_PASS.as_bytes()),
        "{label}: plaintext password appeared on wire!"
    );
    let utf16: Vec<u8> = TEST_PASS
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    assert!(
        !contains_subslice(bytes, &utf16),
        "{label}: UTF-16LE password appeared on wire!"
    );
    let tds_obf: Vec<u8> = utf16
        .iter()
        .map(|&b| ((b << 4) | (b >> 4)) ^ 0xA5)
        .collect();
    assert!(
        !contains_subslice(bytes, &tds_obf),
        "{label}: TDS LOGIN7 obfuscated password appeared on wire!"
    );

    if tds_wrapped {
        // Walk TDS packets: ensure NO TLS ApplicationData (0x17) and NO TDS LOGIN7 (0x10).
        let mut off = 0usize;
        while off + 8 <= bytes.len() {
            let ptype = bytes[off];
            let plen = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
            assert_ne!(ptype, 0x10, "{label}: TDS LOGIN7 packet sent before TLS verified!");
            if ptype == 0x12 && plen > 8 && off + plen <= bytes.len() {
                let inner = &bytes[off + 8..off + plen];
                let mut t = 0usize;
                while t + 5 <= inner.len() {
                    let ct = inner[t];
                    let ver = [inner[t + 1], inner[t + 2]];
                    let rlen = u16::from_be_bytes([inner[t + 3], inner[t + 4]]) as usize;
                    if ver[0] == 0x03 && (0x01..=0x04).contains(&ver[1]) {
                        assert_ne!(
                            ct, 0x17,
                            "{label}: TLS ApplicationData record sent in TDS PRELOGIN after failed verification!"
                        );
                        t += 5 + rlen;
                    } else {
                        break;
                    }
                }
            }
            if plen < 8 {
                break;
            }
            off += plen;
        }
    } else {
        // Skip MySQL SSLRequest packet (4-byte header: 3-byte LE len + 1-byte seq),
        // then walk framed TLS records verifying NO ApplicationData (content_type 0x17).
        let mut off = 0usize;
        if bytes.len() >= 4 {
            let pkt_len = (bytes[0] as usize)
                | ((bytes[1] as usize) << 8)
                | ((bytes[2] as usize) << 16);
            if 4 + pkt_len <= bytes.len() {
                off = 4 + pkt_len;
            }
        }
        let tls = &bytes[off..];
        let mut t = 0usize;
        let mut saw_client_hello = false;
        while t + 5 <= tls.len() {
            let ct = tls[t];
            let ver = [tls[t + 1], tls[t + 2]];
            let rlen = u16::from_be_bytes([tls[t + 3], tls[t + 4]]) as usize;
            assert_eq!(ver[0], 0x03, "{label}: unexpected TLS major version at offset {t}");
            if ct == 0x16 {
                saw_client_hello = true;
            }
            assert_ne!(
                ct, 0x17,
                "{label}: TLS ApplicationData record sent after failed verification!"
            );
            t += 5 + rlen;
        }
        assert!(saw_client_hello, "{label}: expected at least one TLS Handshake record");
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn copy_file_into(src: &Path, dst: &Path) {
    fs::copy(src, dst).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o644)).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn mysql_tls_real_server_and_no_password_on_refusal() {
    let certs = generate_certs("mysql");
    let cert_dir = certs.dir.join("server");
    fs::create_dir_all(&cert_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cert_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
    copy_file_into(&certs.ca_pem, &cert_dir.join("ca.pem"));
    copy_file_into(&certs.valid_cert, &cert_dir.join("server-cert.pem"));
    copy_file_into(&certs.valid_key, &cert_dir.join("server-key.pem"));

    let port = free_port();
    let cname = "kf-ext-mysql-tls";
    let _ = Command::new("docker").args(["rm", "-f", cname]).output();

    run_ok(
        Command::new("docker").args([
            "run",
            "-d",
            "--rm",
            "--name",
            cname,
            "--cpus=2",
            "-e",
            &format!("MYSQL_ROOT_PASSWORD={TEST_PASS}"),
            "-e",
            "MYSQL_DATABASE=testdb",
            "-p",
            &format!("127.0.0.1:{port}:3306"),
            "-v",
            &format!("{}:/certs:ro", cert_dir.display()),
            "mysql:8.4",
            "--ssl-ca=/certs/ca.pem",
            "--ssl-cert=/certs/server-cert.pem",
            "--ssl-key=/certs/server-key.pem",
            "--require-secure-transport=ON",
        ]),
        "docker run mysql:8.4 tls",
    );

    // Wait for MySQL readiness with valid CA.
    let mut ready = false;
    for _ in 0..60 {
        let res = run_mysql_query(&MysqlQueryParams {
            host: "localhost".into(),
            port,
            database: "testdb".into(),
            user: "root".into(),
            password: TEST_PASS.into(),
            sql: "SHOW STATUS LIKE 'Ssl_cipher'".into(),
            operation: "query".into(),
            allow_private_ips: true,
            ssl: true,
            extra_ca_cert_der: Some(certs.ca_der.clone()),
            row_cap: 100,
            parameters: vec![],
            timeout_ms: 5_000,
            cancel_rx: None,
        }, &EffectWitness::default())
        .await;
        if let Ok(out) = res {
            let v: serde_json::Value = serde_json::from_str(out.as_str()).unwrap();
            let cipher = v["rows"][0]["Value"].as_str().unwrap_or("");
            assert!(!cipher.is_empty(), "expected non-empty Ssl_cipher, got {v}");
            println!("MySQL TLS valid OK: cipher={cipher}");
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(ready, "MySQL TLS server did not become ready in time");

    let (sniff_port, captured) = spawn_sniffer(port).await;

    // 1. Unknown CA (no extra_ca_cert_der)
    captured.lock().unwrap().clear();
    let err = run_mysql_query(&MysqlQueryParams {
        host: "localhost".into(),
        port: sniff_port,
        database: "testdb".into(),
        user: "root".into(),
        password: TEST_PASS.into(),
        sql: "SELECT 1".into(),
        operation: "query".into(),
        allow_private_ips: true,
        ssl: true,
        extra_ca_cert_der: None,
        row_cap: 100,
        parameters: vec![],
        timeout_ms: 5_000,
        cancel_rx: None,
    }, &EffectWitness::default())
    .await
    .unwrap_err();
    println!("MySQL TLS unknown CA refused: {}", err.message);
    assert!(err.message.to_ascii_lowercase().contains("unknownissuer") || err.message.to_ascii_lowercase().contains("issuer"));
    assert!(err.evidence.proven_not_applied, "expected proven_not_applied");
    let wire = captured.lock().unwrap().clone();
    assert!(!wire.is_empty(), "expected TLS handshake bytes");
    assert_no_password_on_wire("mysql-unknown-ca", &wire, false);

    // 2. Wrong hostname cert (reload TLS)
    println!("MySQL TLS: reloading wrong host cert...");
    copy_file_into(&certs.wrong_cert, &cert_dir.join("server-cert.pem"));
    copy_file_into(&certs.wrong_key, &cert_dir.join("server-key.pem"));
    run_ok(
        Command::new("docker").args([
            "exec",
            cname,
            "mysql",
            "-uroot",
            &format!("-p{TEST_PASS}"),
            "-e",
            "ALTER INSTANCE RELOAD TLS;",
        ]),
        "mysql reload tls wrong host",
    );
    println!("MySQL TLS: testing wrong host...");
    captured.lock().unwrap().clear();
    let err = run_mysql_query(&MysqlQueryParams {
        host: "localhost".into(),
        port: sniff_port,
        database: "testdb".into(),
        user: "root".into(),
        password: TEST_PASS.into(),
        sql: "SELECT 1".into(),
        operation: "query".into(),
        allow_private_ips: true,
        ssl: true,
        extra_ca_cert_der: Some(certs.ca_der.clone()),
        row_cap: 100,
        parameters: vec![],
        timeout_ms: 5_000,
        cancel_rx: None,
    }, &EffectWitness::default())
    .await
    .unwrap_err();
    println!("MySQL TLS wrong host refused: {}", err.message);
    assert!(err.message.to_ascii_lowercase().contains("not valid for name"));
    assert!(err.evidence.proven_not_applied);
    let wire = captured.lock().unwrap().clone();
    assert!(!wire.is_empty());
    assert_no_password_on_wire("mysql-wrong-host", &wire, false);

    // 3. Expired cert (MySQL 8.4 refuses expired certs in ALTER INSTANCE RELOAD TLS,
    // so restart the server with the expired cert mounted to test client-side rejection).
    println!("MySQL TLS: restarting with expired cert...");
    copy_file_into(&certs.expired_cert, &cert_dir.join("server-cert.pem"));
    copy_file_into(&certs.expired_key, &cert_dir.join("server-key.pem"));
    run_ok(
        Command::new("docker").args(["restart", cname]),
        "mysql restart expired",
    );
    // Wait for MySQL TCP socket to accept connections again.
    let mut tcp_up = false;
    for _ in 0..60 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            tokio::time::sleep(Duration::from_secs(2)).await;
            tcp_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(tcp_up, "MySQL did not come back up with expired cert");
    println!("MySQL TLS: testing expired cert...");
    captured.lock().unwrap().clear();
    let err = run_mysql_query(&MysqlQueryParams {
        host: "localhost".into(),
        port: sniff_port,
        database: "testdb".into(),
        user: "root".into(),
        password: TEST_PASS.into(),
        sql: "SELECT 1".into(),
        operation: "query".into(),
        allow_private_ips: true,
        ssl: true,
        extra_ca_cert_der: Some(certs.ca_der.clone()),
        row_cap: 100,
        parameters: vec![],
        timeout_ms: 5_000,
        cancel_rx: None,
    }, &EffectWitness::default())
    .await
    .unwrap_err();
    println!("MySQL TLS expired cert refused: {}", err.message);
    assert!(err.message.to_ascii_lowercase().contains("expired"));
    assert!(err.evidence.proven_not_applied);
    let wire = captured.lock().unwrap().clone();
    assert!(!wire.is_empty());
    assert_no_password_on_wire("mysql-expired", &wire, false);

    let _ = Command::new("docker").args(["rm", "-f", cname]).output();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn mssql_tls_real_server_and_no_password_on_refusal() {
    let certs = generate_certs("mssql");
    let cert_dir = certs.dir.join("server");
    fs::create_dir_all(&cert_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cert_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
    copy_file_into(&certs.valid_cert, &cert_dir.join("mssql.pem"));
    copy_file_into(&certs.valid_key, &cert_dir.join("mssql.key"));
    fs::write(
        cert_dir.join("mssql.conf"),
        "[network]\ntlscert = /var/opt/mssql/certs/mssql.pem\ntlskey = /var/opt/mssql/certs/mssql.key\ntlsprotocols = 1.2\nforceencryption = 1\n",
    )
    .unwrap();

    let port = free_port();
    let cname = "kf-ext-mssql-tls";
    let _ = Command::new("docker").args(["rm", "-f", cname]).output();

    run_ok(
        Command::new("docker").args([
            "run",
            "-d",
            "--name",
            cname,
            "--platform",
            "linux/amd64",
            "--cpus=2",
            "-e",
            "ACCEPT_EULA=Y",
            "-e",
            &format!("MSSQL_SA_PASSWORD={TEST_PASS}"),
            "-p",
            &format!("127.0.0.1:{port}:1433"),
            "-v",
            &format!("{}:/var/opt/mssql/certs:ro", cert_dir.display()),
            "-v",
            &format!("{}:/var/opt/mssql/mssql.conf:ro", cert_dir.join("mssql.conf").display()),
            "mcr.microsoft.com/mssql/server:2022-latest",
        ]),
        "docker run mssql tls",
    );

    let wait_ready = async |ca: &[u8]| -> bool {
        for _ in 0..90 {
            let res = run_mssql_query(&MssqlQueryParams {
                server: "localhost".into(),
                port,
                database: "master".into(),
                user: "sa".into(),
                password: TEST_PASS.into(),
                sql: "SELECT encrypt_option FROM sys.dm_exec_connections WHERE session_id = @@SPID".into(),
                operation: "query".into(),
                allow_private_ips: true,
                encrypt: true,
                extra_ca_cert_der: Some(ca.to_vec()),
                row_cap: 100,
                parameters: vec![],
                timeout_ms: 5_000,
                cancel_rx: None,
            }, &EffectWitness::default())
            .await;
            if let Ok(out) = res {
                let v: serde_json::Value = serde_json::from_str(out.as_str()).unwrap();
                let enc = v["rows"][0]["encrypt_option"].as_str().unwrap_or("");
                assert_eq!(enc, "TRUE", "expected encrypt_option=TRUE, got {v}");
                println!("MSSQL TLS valid OK: encrypt_option={enc}");
                return true;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        false
    };

    assert!(wait_ready(&certs.ca_der).await, "MSSQL TLS server did not become ready");

    let (sniff_port, captured) = spawn_sniffer(port).await;

    // 1. Unknown CA
    captured.lock().unwrap().clear();
    let err = run_mssql_query(&MssqlQueryParams {
        server: "localhost".into(),
        port: sniff_port,
        database: "master".into(),
        user: "sa".into(),
        password: TEST_PASS.into(),
        sql: "SELECT 1".into(),
        operation: "query".into(),
        allow_private_ips: true,
        encrypt: true,
        extra_ca_cert_der: None,
        row_cap: 100,
        parameters: vec![],
        timeout_ms: 5_000,
        cancel_rx: None,
    }, &EffectWitness::default())
    .await
    .unwrap_err();
    println!("MSSQL TLS unknown CA refused: {}", err.message);
    assert!(err.message.to_ascii_lowercase().contains("unknownissuer") || err.message.to_ascii_lowercase().contains("issuer"));
    assert!(err.evidence.proven_not_applied);
    let wire = captured.lock().unwrap().clone();
    assert!(!wire.is_empty());
    assert_no_password_on_wire("mssql-unknown-ca", &wire, true);

    // Wait for SQL Server to finish initializing after restart (Docker's port proxy accepts TCP
    // before `sqlservr` is ready, so wait until the server actually serves a TLS ServerHello/reject).
    let wait_mssql_tls = async |ca: &[u8]| {
        for _ in 0..90 {
            let probe = run_mssql_query(&MssqlQueryParams {
                server: "localhost".into(),
                port,
                database: "master".into(),
                user: "sa".into(),
                password: TEST_PASS.into(),
                sql: "SELECT 1".into(),
                operation: "query".into(),
                allow_private_ips: true,
                encrypt: true,
                extra_ca_cert_der: Some(ca.to_vec()),
                row_cap: 100,
                parameters: vec![],
                timeout_ms: 5_000,
                cancel_rx: None,
            }, &EffectWitness::default())
            .await;
            if let Err(e) = probe {
                let m = e.message.to_ascii_lowercase();
                if m.contains("tls") || m.contains("certificate") || m.contains("issuer") || m.contains("expired") || m.contains("not valid for name") {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };

    // 2. Wrong hostname cert (swap cert + restart)
    copy_file_into(&certs.wrong_cert, &cert_dir.join("mssql.pem"));
    copy_file_into(&certs.wrong_key, &cert_dir.join("mssql.key"));
    run_ok(Command::new("docker").args(["restart", cname]), "mssql restart wrong host");
    wait_mssql_tls(&certs.ca_der).await;
    captured.lock().unwrap().clear();
    let err = run_mssql_query(&MssqlQueryParams {
        server: "localhost".into(),
        port: sniff_port,
        database: "master".into(),
        user: "sa".into(),
        password: TEST_PASS.into(),
        sql: "SELECT 1".into(),
        operation: "query".into(),
        allow_private_ips: true,
        encrypt: true,
        extra_ca_cert_der: Some(certs.ca_der.clone()),
        row_cap: 100,
        parameters: vec![],
        timeout_ms: 5_000,
        cancel_rx: None,
    }, &EffectWitness::default())
    .await
    .unwrap_err();
    println!("MSSQL TLS wrong host refused: {}", err.message);
    let m_wrong = err.message.to_ascii_lowercase();
    assert!(
        m_wrong.contains("not valid for name") || m_wrong.contains("notvalidforname"),
        "expected hostname mismatch TLS error, got: {}",
        err.message
    );
    assert!(err.evidence.proven_not_applied);
    let wire = captured.lock().unwrap().clone();
    assert!(!wire.is_empty());
    assert_no_password_on_wire("mssql-wrong-host", &wire, true);

    // 3. Expired cert (swap cert + restart)
    copy_file_into(&certs.expired_cert, &cert_dir.join("mssql.pem"));
    copy_file_into(&certs.expired_key, &cert_dir.join("mssql.key"));
    run_ok(Command::new("docker").args(["restart", cname]), "mssql restart expired");
    wait_mssql_tls(&certs.ca_der).await;
    captured.lock().unwrap().clear();
    let err = run_mssql_query(&MssqlQueryParams {
        server: "localhost".into(),
        port: sniff_port,
        database: "master".into(),
        user: "sa".into(),
        password: TEST_PASS.into(),
        sql: "SELECT 1".into(),
        operation: "query".into(),
        allow_private_ips: true,
        encrypt: true,
        extra_ca_cert_der: Some(certs.ca_der.clone()),
        row_cap: 100,
        parameters: vec![],
        timeout_ms: 5_000,
        cancel_rx: None,
    }, &EffectWitness::default())
    .await
    .unwrap_err();
    println!("MSSQL TLS expired cert refused: {}", err.message);
    let m_exp = err.message.to_ascii_lowercase();
    assert!(
        m_exp.contains("expired"),
        "expected expired-cert TLS error, got: {}",
        err.message
    );
    assert!(err.evidence.proven_not_applied);
    let wire = captured.lock().unwrap().clone();
    assert!(!wire.is_empty());
    assert_no_password_on_wire("mssql-expired", &wire, true);

    let _ = Command::new("docker").args(["rm", "-f", cname]).output();
}
