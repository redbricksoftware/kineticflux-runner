//! Which server certificates are trusted, compared with Node: each of them on a real server.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;

use kf_engine::connectors::groups::g17::pinned_socket::build_tls_config;
use rustls::pki_types::ServerName;
use serde_json::Value;

/// A server for each certificate, and what Node's own client says about it. Then it waits for us.
const NODE: &str = r#"
import tls from 'node:tls'; import { readFileSync } from 'node:fs';
const [folder, cases] = [process.argv[1], JSON.parse(process.argv[2])];
const read = (name) => readFileSync(`${folder}/${name}`);
const answers = [];
for (const [server, trusted, name] of cases) {
  const one = tls.createServer({ key: read(`${server}.key`), cert: read(`${server}.pem`) }, (socket) => socket.end('hello'));
  one.on('tlsClientError', () => {});
  await new Promise((done) => one.listen(0, '127.0.0.1', done));
  const { port } = one.address();
  const why = await new Promise((done) => {
    const socket = tls.connect({ port, host: '127.0.0.1', servername: name, ca: [read(`${trusted}.pem`)] }, () => { done(null); socket.destroy(); });
    socket.on('error', (error) => done(error.code ?? error.message));
  });
  answers.push([port, why]);
}
console.log(JSON.stringify(answers));
process.stdin.resume(); process.stdin.on('end', () => process.exit(0));
"#;

#[tokio::test]
async fn the_same_certificates_are_trusted_as_by_node() {
    let folder = std::env::temp_dir().join(format!("kf-tls-proof-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let openssl = |args: &str| {
        let made = Command::new("openssl").args(args.split(' ')).current_dir(&folder).output().expect("openssl");
        assert!(made.status.success(), "{args}: {}", String::from_utf8_lossy(&made.stderr));
    };
    let own = |name: &str, lines: &str| {
        let config = format!("[req]\ndistinguished_name=n\n[n]\n[v]\nsubjectAltName=DNS:db.internal\n{lines}");
        std::fs::write(folder.join("config"), config).unwrap();
        openssl(&format!("req -x509 -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.pem -days 2 -subj /CN=db.internal -config config -extensions v"));
    };
    own("authority", "basicConstraints=critical,CA:TRUE\n");
    own("twin", "basicConstraints=critical,CA:TRUE\n");
    own("plain", "basicConstraints=CA:FALSE\n");
    own("for-servers", "basicConstraints=CA:TRUE\nextendedKeyUsage=serverAuth\nkeyUsage=keyCertSign,digitalSignature\n");
    own("for-clients", "basicConstraints=CA:TRUE\nextendedKeyUsage=clientAuth\n");
    own("only-signs", "basicConstraints=CA:TRUE\nkeyUsage=keyCertSign,cRLSign\n");
    std::fs::write(folder.join("names"), "subjectAltName=DNS:db.internal\nbasicConstraints=CA:FALSE\n").unwrap();
    std::fs::write(folder.join("middle"), "subjectAltName=DNS:db.internal\nbasicConstraints=CA:TRUE\n").unwrap();
    for (name, rights) in [("signed", "names"), ("below", "middle")] {
        openssl(&format!("req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr -subj /CN={name}"));
        openssl(&format!("x509 -req -in {name}.csr -CA authority.pem -CAkey authority.key -set_serial 7 -out {name}.pem -days 2 -extfile {rights}"));
    }

    // Server, what the client trusts, the name that it asks for, whether it may connect.
    let cases = [
        ("authority", "authority", "db.internal", true),
        ("plain", "plain", "db.internal", true),
        ("for-servers", "for-servers", "db.internal", true),
        ("signed", "authority", "db.internal", true),
        ("authority", "authority", "other.internal", false),
        ("authority", "plain", "db.internal", false),
        // The same names, but another key.
        ("twin", "authority", "db.internal", false),
        ("for-clients", "for-clients", "db.internal", false),
        ("only-signs", "only-signs", "db.internal", false),
        // Trusted itself, but somebody else stands behind it, who is not.
        ("below", "below", "db.internal", false),
    ];
    let asked = serde_json::to_string(&cases.map(|(server, trusted, name, _)| [server, trusted, name])).unwrap();
    let mut node = Command::new("node")
        .args(["--input-type=module", "-e", NODE, folder.to_str().unwrap(), &asked])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("node");
    let mut line = String::new();
    BufReader::new(node.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let answers: Vec<(u16, Value)> = serde_json::from_str(&line).unwrap();

    let mut wrong = Vec::new();
    for ((server, trusted, name, allowed), (port, node)) in cases.into_iter().zip(answers) {
        let trusted_pem = std::fs::read_to_string(folder.join(format!("{trusted}.pem"))).unwrap();
        let config = build_tls_config("test", Some(&trusted_pem)).unwrap_or_else(|_| panic!("{trusted}"));
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let rust = tokio_rustls::TlsConnector::from(Arc::clone(&config)).connect(ServerName::try_from(name).unwrap(), stream).await.map(|_| ());
        println!("{server} with {trusted} as {name}: node {node}, rust {rust:?}");
        if node.is_null() != allowed || rust.is_ok() != allowed {
            wrong.push(format!("{server} with {trusted} as {name}: node {node}, rust {rust:?}"));
        }
    }
    drop(node.stdin.take());
    node.wait().unwrap();
    std::fs::remove_dir_all(&folder).unwrap();
    assert!(wrong.is_empty(), "{wrong:#?}");
}
