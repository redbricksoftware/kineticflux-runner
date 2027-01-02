//! Job 32: redirects, names and name servers.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kf_engine::components::declarative_v1::{run_declarative_v1, ConnectorDescriptionV1};
use kf_engine::connectors::groups::g17::mongodb::uri::{parse_mongo_uri, resolve_srv_and_rewrite};
use kf_engine::connectors::groups::g17::pinned_socket::resolve_and_pin_addrs;
use kf_engine::connectors::helpers::ConnectorError;
use kf_engine::connectors::passthrough::run_passthrough_dynamic;
use kf_engine::connectors::registry::ConnectorContext;
use kf_engine::http_guard::{guarded_fetch, EffectWitness, HttpGuardOptions, RedirectCheck};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// Redirects `/go//path`, `/go/~host/path` (https) and `/go/2-files` (to `/2/files`), answers everything else, and keeps the heads of the requests.
async fn site() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let heads = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (mut head, mut byte) = (Vec::new(), [0]);
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).await.is_ok_and(|n| n == 1) {
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
            let path = head.split(' ').nth(1).unwrap().to_string();
            heads.lock().unwrap().push(head);
            let answer = match path.split_once("/go/") {
                Some((_, to)) => format!("HTTP/1.1 307 X\r\nlocation: {}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n", if to.starts_with('/') { to.to_string() } else if let Some(to) = to.strip_prefix('~') { format!("https://{to}") } else { format!("/{}", to.replace('-', "/")) }),
                None => "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"ok\":true}".to_string(),
            };
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    (origin, seen)
}

fn two_sites(a: &str, b: &str) -> HttpGuardOptions {
    HttpGuardOptions {
        test_origin_rewrites: HashMap::from([("https://api.example.com".into(), a.into()), ("https://files.example.net".into(), b.into())]),
        test_block_unrewritten_origins: true,
        ..Default::default()
    }
}

async fn in_context<T>(inputs: &Value, http_opts: &HttpGuardOptions, run: impl AsyncFnOnce(&ConnectorContext<'_>) -> T) -> T {
    let (witness, clock) = (EffectWitness::default(), || "2027-01-01T00:00:00.000Z".to_string());
    let ctx = ConnectorContext {
        component_id: "demo.demo_api_request",
        version: 1,
        inputs,
        raw_inputs: inputs,
        connection: None,
        http_opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock,
        flow_run_id: "r-j32",
        vertex_id: "v1",
        instant_rate_limit_sleep: true,
        loop_iteration_path: None,
        idempotency_scope: None,
    };
    run(&ctx).await
}

#[tokio::test]
async fn an_api_request_follows_to_another_site_without_its_key() {
    let ((a, seen_a), (b, seen_b)) = (site().await, site().await);
    let opts = two_sites(&a, &b);
    let call = async |method: &str, path: &str| {
        let inputs = json!({"method": method, "path": path, "body": {"a": 1}});
        in_context(&inputs, &opts, async |ctx| {
            run_passthrough_dynamic(ctx, "demo", "Demo", "https://api.example.com", &[], Some("^/.*$"), vec![("X-Api-Key".into(), "invented-key-1".into())], vec![]).await
        })
        .await
    };
    assert_eq!(call("GET", "/go/~files.example.net/f").await.unwrap()["body"], json!({"ok": true}));
    assert!(seen_a.lock().unwrap()[0].contains("x-api-key: invented-key-1"));
    let head = seen_b.lock().unwrap().remove(0);
    assert!(head.starts_with("get /f ") && !head.contains("invented-key-1"), "{head}");

    let error = call("POST", "/go/~files.example.net/f").await.unwrap_err();
    assert_eq!((error.code.as_str(), error.retryable), ("CONNECTOR_API_ERROR", false));
    assert_eq!(error.message, "https://api.example.com redirected this request to another address, https://files.example.net. The data was not sent there. If you trust that address, use it as the URL.");
    assert!(seen_b.lock().unwrap().is_empty());
}

#[tokio::test]
async fn what_refuses_a_path_refuses_it_after_a_redirect_too() {
    let ((a, seen_a), (b, seen_b)) = (site().await, site().await);
    let mut opts = two_sites(&a, &b);
    opts.redirect_check = Some(RedirectCheck::new(|path| if path.starts_with("/admin") { Err(format!("no {path}")) } else { Ok(()) }));
    let call = async |opts: &HttpGuardOptions, url: &str| guarded_fetch(url, "GET", HashMap::new(), None, opts, &EffectWitness::default()).await.map(|answer| answer.status).map_err(|error| error.to_string());
    assert_eq!(call(&opts, "https://api.example.com/go//fine").await, Ok(200));
    assert_eq!(call(&opts, "https://api.example.com/go//admin/x").await, Err("no /admin/x".into()));
    opts.same_origin_only = true;
    assert_eq!(call(&opts, "https://api.example.com/go/~files.example.net/f").await, Err("https://api.example.com redirected this request to another address, https://files.example.net. This step does not go there.".into()));
    assert!(seen_b.lock().unwrap().is_empty() && !seen_a.lock().unwrap().iter().any(|head| head.starts_with("get /admin")));

    // The same from the description of a connector.
    let mut text: Value = serde_json::from_str(&std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/declarative/g8/dropbox.dropbox_api_request.json")).unwrap()).unwrap();
    text["host"]["baseUrl"] = json!("https://api.example.com/2");
    text["pathRules"] = json!({"allowedPrefixes": ["/go/", "/files"], "refusedSegments": ["secret"]});
    text["request"]["passthrough"]["pathCharset"] = json!("default");
    let run = async |rules: &Value, path: &str| {
        let desc = ConnectorDescriptionV1::parse_and_validate(&rules.to_string()).unwrap();
        let inputs: Map<String, Value> = serde_json::from_value(json!({"method": "GET", "path": path})).unwrap();
        let creds: Map<String, Value> = serde_json::from_value(json!({"apiKey": "invented-key-1"})).unwrap();
        run_declarative_v1(&desc, &inputs, "API_KEY", &creds, &two_sites(&a, &b), &EffectWitness::default(), None, None).await.map(|answer| answer["status"].clone()).map_err(|error| error.message)
    };
    for (to, expected) in [
        ("2-files-a", Ok(json!(200))),
        ("2-files-secret", Err("Path segment \"secret\" is refused for Dropbox")),
        ("2-users", Err("Path \"/users\" is not allowed for Dropbox")),
        ("3-files", Err("A redirect left the part of Dropbox that this step may use.")),
        ("2x-files", Err("A redirect left the part of Dropbox that this step may use.")),
    ] {
        let result = run(&text, &format!("/go/{to}")).await;
        match expected {
            Ok(status) => assert_eq!(result, Ok(status), "{to}"),
            Err(why) => assert!(result.as_ref().is_err_and(|error| error.contains(why)), "{to}: {result:?}"),
        }
    }
}

/// A name server that gives each question to `answer`: what it returns is sent, over UDP or TCP.
async fn name_server(answer: impl Fn(&[u8], u16, bool) -> Vec<Vec<u8>> + Send + Sync + 'static) -> SocketAddr {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let answer = Arc::new(answer);
    let kind = |question: &[u8]| {
        let mut at = 12;
        while question[at] != 0 {
            at += 1 + question[at] as usize;
        }
        u16::from_be_bytes([question[at + 1], question[at + 2]])
    };
    let over_udp = answer.clone();
    tokio::spawn(async move {
        let mut buffer = [0; 1500];
        while let Ok((n, from)) = udp.recv_from(&mut buffer).await {
            for reply in over_udp(&buffer[..n], kind(&buffer[..n]), false) {
                let _ = udp.send_to(&reply, from).await;
            }
        }
    });
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                while let Ok(length) = stream.read_u16().await {
                    let mut question = vec![0; length as usize];
                    stream.read_exact(&mut question).await.unwrap();
                    for reply in answer(&question, kind(&question), true) {
                        let _ = stream.write_all(&[&(reply.len() as u16).to_be_bytes()[..], &reply].concat()).await;
                    }
                }
            });
        }
    });
    addr
}

fn name(text: &str) -> Vec<u8> {
    text.split('.').flat_map(|part| [&[part.len() as u8][..], part.as_bytes()].concat()).chain([0]).collect()
}

/// An answer to `question` with the given flags and records.
fn reply(question: &[u8], flags: u16, records: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut end = 12;
    while question[end] != 0 {
        end += 1 + question[end] as usize;
    }
    end += 5;
    let mut out = question[..2].to_vec();
    for number in [flags, 1, records.len() as u16, 0, 0] {
        out.extend(number.to_be_bytes());
    }
    out.extend(&question[12..end]);
    for (kind, data) in records {
        out.extend([0xc0, 12]);
        out.extend(kind.to_be_bytes());
        out.extend([0, 1, 0, 0, 0, 60]);
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(data);
    }
    out
}

fn server(host: &str, port: u16) -> (u16, Vec<u8>) {
    (33, [&[0, 0, 0, 0][..], &port.to_be_bytes(), &name(host)].concat())
}

fn text(value: &str) -> (u16, Vec<u8>) {
    (16, [&[value.len() as u8][..], value.as_bytes()].concat())
}

const FINE: u16 = 0x8180;

async fn look_up(dns: SocketAddr) -> Result<(Vec<(String, u16)>, Option<String>, Option<String>), ConnectorError> {
    let uri = "mongodb+srv://cluster.example.com/db";
    let targets = (0..60).map(|n| format!("node{n}.example.com")).flat_map(|host| [(format!("mongodb://{host}:27017"), "127.0.0.1:1".to_string())]).collect();
    let opts = HttpGuardOptions { test_dns_server: Some(dns), dns_timeout: Duration::from_millis(900), test_origin_rewrites: targets, test_block_unrewritten_origins: true, ..Default::default() };
    in_context(&json!({}), &opts, async |ctx| resolve_srv_and_rewrite(ctx, parse_mongo_uri(uri).unwrap(), uri, || ConnectorError::plain("", "mongodb", "cancelled")).await)
        .await
        .map(|found| (found.hosts, found.auth_source, found.replica_set))
}

#[tokio::test]
async fn the_servers_of_a_mongodb_srv_address() {
    let both = |question: &[u8], kind: u16, servers: &[(u16, Vec<u8>)]| reply(question, FINE, &if kind == 33 { servers.to_vec() } else { vec![text("authSource=admin&replicaSet=rs0")] });
    let node = |n: usize| (format!("node{n}.example.com"), 27017);

    let dns = name_server(move |question, kind, _| vec![both(question, kind, &[server("node1.example.com", 27017)])]).await;
    assert_eq!(look_up(dns).await.unwrap(), (vec![node(1)], Some("admin".into()), Some("rs0".into())));

    // Somebody else's answer comes first: another number, or to another question.
    let dns = name_server(move |question, kind, _| {
        let mut number = both(question, kind, &[server("node2.example.com", 27017)]);
        number[0] ^= 0xff;
        vec![number, both(question, kind, &[server("node1.example.com", 27017)])]
    })
    .await;
    assert_eq!(look_up(dns).await.unwrap().0, [node(1)]);

    // Cut off over UDP: asked again over TCP.
    let many: Vec<_> = (0..60).map(|n| server(&format!("node{n}.example.com"), 27017)).collect();
    let dns = name_server(move |question, kind, tcp| vec![if tcp { both(question, kind, &many) } else { reply(question, FINE | 0x200, &[]) }]).await;
    let mut hosts = look_up(dns).await.unwrap().0;
    hosts.sort_by_key(|(host, _)| host[4..host.find('.').unwrap()].parse::<usize>().unwrap());
    assert_eq!(hosts, (0..60).map(node).collect::<Vec<_>>());

    // No options, in both ways of saying so.
    for flags in [FINE, FINE | 3] {
        let dns = name_server(move |question, kind, _| vec![if kind == 33 { both(question, kind, &[server("node1.example.com", 27017)]) } else { reply(question, flags, &[]) }]).await;
        assert_eq!(look_up(dns).await.unwrap(), (vec![node(1)], None, None));
    }

    for (servers, flags, expected) in [
        (vec![], FINE, "querySrv ENOTFOUND _mongodb._tcp.cluster.example.com"),
        (vec![], FINE | 3, "querySrv ENOTFOUND _mongodb._tcp.cluster.example.com"),
        (vec![], FINE | 2, "querySRV _mongodb._tcp.cluster.example.com: "),
        (vec![server("node1.example.com", 27017), server("other.example.org", 27017)], FINE, "outside the parent domain"),
        (vec![server("node1.example.com", 0)], FINE, "not a number from 1 to 65535"),
    ] {
        let dns = name_server(move |question, kind, _| vec![if kind == 33 { reply(question, flags, &servers) } else { reply(question, FINE, &[]) }]).await;
        let error = look_up(dns).await.unwrap_err().message;
        assert!(error.contains(expected), "{error}");
    }

    // The options can't be read: no connection with other ones than the owner wants.
    let dns = name_server(move |question, kind, _| vec![if kind == 33 { both(question, kind, &[server("node1.example.com", 27017)]) } else { reply(question, FINE | 2, &[]) }]).await;
    assert!(look_up(dns).await.unwrap_err().message.contains("queryTXT cluster.example.com"));

    let dns = name_server(|_, _, _| vec![]).await;
    let start = Instant::now();
    let error = look_up(dns).await.unwrap_err().message;
    assert!(error.contains("timed out") && start.elapsed() < Duration::from_secs(2), "{error}");
}

#[tokio::test]
async fn one_answer_for_unknown_and_for_inner_names() {
    let mut told = Vec::new();
    for host in ["localhost", "127.0.0.1", "no-such-name.invalid", "10.0.0.1"] {
        let error = in_context(&json!({}), &HttpGuardOptions::default(), async |ctx| resolve_and_pin_addrs(ctx, "redis", &["redis"], host, 6379, || ConnectorError::plain("", "redis", "cancelled")).await).await.unwrap_err();
        told.push((error.code, error.message, error.retryable));
    }
    assert!(told.iter().all(|one| *one == ("".to_string(), "host: host not allowed".to_string(), false)), "{told:?}");
}
