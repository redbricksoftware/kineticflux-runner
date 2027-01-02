//! Job 34.2 tests: Postgres text-protocol parameters, simple multi-statement queries,
//! pg-types text decoding (including unknown OIDs and pgvector), TLS frame guard,
//! plus `#[ignore]` live Node-vs-Rust comparisons for Postgres+pgvector, MySQL, and MSSQL.

use std::sync::Arc;

use kf_engine::components::mssql::{run_mssql_query, MssqlQueryParams};
use kf_engine::components::mysql::{run_mysql_query, MysqlQueryParams};
use kf_engine::components::postgres::{
    decode_pg_text_value, prepare_pg_param, run_postgres_query, PostgresQueryParams,
};
use kf_engine::components::r2a_steps::{run_vector_search, R2aStepContext};
use kf_engine::http_guard::EffectWitness;
use rustls::pki_types::PrivateKeyDer;
use rustls::ServerConfig;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn parse_json(s: &str) -> Value {
    serde_json::from_str(s).unwrap_or_else(|e| panic!("invalid JSON {s:?}: {e}"))
}

#[test]
fn pg_prepare_param_matches_node_pg_utils() {
    assert_eq!(prepare_pg_param(&Value::Null), None);
    assert_eq!(prepare_pg_param(&json!(true)).as_deref(), Some("true"));
    assert_eq!(prepare_pg_param(&json!(false)).as_deref(), Some("false"));
    assert_eq!(prepare_pg_param(&json!(42)).as_deref(), Some("42"));
    assert_eq!(prepare_pg_param(&json!(10.0)).as_deref(), Some("10"));
    assert_eq!(prepare_pg_param(&json!(3.25)).as_deref(), Some("3.25"));
    assert_eq!(
        prepare_pg_param(&json!("9007199254740993")).as_deref(),
        Some("9007199254740993")
    );
    assert_eq!(
        prepare_pg_param(&json!(["a", "b,c", "d\"e", null, ["x\\y"]])).as_deref(),
        Some(r#"{"a","b,c","d\"e",NULL,{"x\\y"}}"#)
    );
    assert_eq!(
        prepare_pg_param(&json!({"k": [1, true]})).as_deref(),
        Some(r#"{"k":[1,true]}"#)
    );
    assert_eq!(
        prepare_pg_param(&json!("[1,2,3]")).as_deref(),
        Some("[1,2,3]")
    );
}

#[test]
fn pg_decode_text_value_known_and_unknown_oids() {
    // bool
    assert_eq!(decode_pg_text_value(16, "t").unwrap(), "true");
    assert_eq!(decode_pg_text_value(16, "f").unwrap(), "false");
    assert_eq!(decode_pg_text_value(16, "TRUE").unwrap(), "true");
    // ints / oid / int8
    assert_eq!(decode_pg_text_value(21, "12").unwrap(), "12");
    assert_eq!(decode_pg_text_value(23, "-42").unwrap(), "-42");
    assert_eq!(decode_pg_text_value(26, "1234").unwrap(), "1234");
    assert_eq!(
        decode_pg_text_value(20, "9007199254740993").unwrap(),
        r#""9007199254740993""#
    );
    // floats
    assert_eq!(decode_pg_text_value(700, "1.5").unwrap(), "1.5");
    assert_eq!(decode_pg_text_value(701, "NaN").unwrap(), "null");
    assert_eq!(decode_pg_text_value(701, "Infinity").unwrap(), "null");
    assert_eq!(decode_pg_text_value(701, "-Infinity").unwrap(), "null");
    // bytea hex & escape
    assert_eq!(
        decode_pg_text_value(17, r"\xdeadbeef").unwrap(),
        r#"{"type":"Buffer","data":[222,173,190,239]}"#
    );
    assert_eq!(
        decode_pg_text_value(17, r"A\\B\000").unwrap(),
        r#"{"type":"Buffer","data":[65,92,66,0]}"#
    );
    // json / jsonb
    assert_eq!(
        decode_pg_text_value(3802, r#"{"b": 1, "1": 2.0}"#).unwrap(),
        r#"{"1":2,"b":1}"#
    );
    // dates / timestamps
    assert_eq!(
        decode_pg_text_value(1082, "2026-05-08").unwrap(),
        r#""2026-05-08T00:00:00.000Z""#
    );
    assert_eq!(
        decode_pg_text_value(1082, "infinity").unwrap(),
        "null"
    );
    assert_eq!(
        decode_pg_text_value(1114, "2026-05-08 15:04:05.123456").unwrap(),
        r#""2026-05-08T15:04:05.123Z""#
    );
    assert_eq!(
        decode_pg_text_value(1184, "2026-05-08 17:04:05.5+02").unwrap(),
        r#""2026-05-08T15:04:05.500Z""#
    );
    // point / circle / interval
    assert_eq!(
        decode_pg_text_value(600, "(1.5,2.5)").unwrap(),
        r#"{"x":1.5,"y":2.5}"#
    );
    assert_eq!(
        decode_pg_text_value(718, "<(1,2),3.5>").unwrap(),
        r#"{"x":1,"y":2,"radius":3.5}"#
    );
    assert_eq!(
        decode_pg_text_value(1186, "1 year 2 mons 3 days 04:05:06.5").unwrap(),
        r#"{"years":1,"months":2,"days":3,"hours":4,"minutes":5,"seconds":6,"milliseconds":500}"#
    );
    assert_eq!(
        decode_pg_text_value(1186, "-00:05:00").unwrap(),
        r#"{"minutes":-5}"#
    );
    // arrays (incl. numeric[] float quirk, nested, NULL, escaped quotes)
    assert_eq!(
        decode_pg_text_value(1007, "{1,NULL,3}").unwrap(),
        "[1,null,3]"
    );
    assert_eq!(
        decode_pg_text_value(1231, "{1.25,NULL,3.50}").unwrap(),
        "[1.25,null,3.5]"
    );
    assert_eq!(
        decode_pg_text_value(1009, r#"{a,"b,c","d\"e",NULL,""}"#).unwrap(),
        r#"["a","b,c","d\"e",null,""]"#
    );
    assert_eq!(
        decode_pg_text_value(1007, "[0:1]={10,20}").unwrap(),
        "[10,20]"
    );
    assert_eq!(
        decode_pg_text_value(1007, "{{1,2},{3,4}}").unwrap(),
        "[[1,2],[3,4]]"
    );
    // Unknown OIDs (enum, inet, cidr, money, xml, citext, vector, custom) MUST return UTF-8 text
    for (oid, txt) in [
        (1700, "12345.6789"),
        (2950, "550e8400-e29b-41d4-a716-446655440000"),
        (869, "192.168.1.10/24"),
        (650, "10.0.0.0/8"),
        (790, "$12.34"),
        (142, "<root/>"),
        (99999, "happy"),
        (16385, "[1,2,3]"),
    ] {
        assert_eq!(
            decode_pg_text_value(oid, txt).unwrap(),
            serde_json::to_string(txt).unwrap()
        );
    }
}

fn pg_frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn pg_row_desc(cols: &[(&str, u32)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for (name, oid) in cols {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(&0u32.to_be_bytes()); // table_oid
        body.extend_from_slice(&0i16.to_be_bytes()); // col_id
        body.extend_from_slice(&oid.to_be_bytes());  // type_oid
        body.extend_from_slice(&(-1i16).to_be_bytes()); // type_size
        body.extend_from_slice(&(-1i32).to_be_bytes()); // type_mod
        body.extend_from_slice(&0i16.to_be_bytes()); // text format
    }
    pg_frame(b'T', &body)
}

fn pg_data_row(vals: &[Option<&str>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(vals.len() as u16).to_be_bytes());
    for v in vals {
        match v {
            None => body.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(s) => {
                body.extend_from_slice(&(s.len() as i32).to_be_bytes());
                body.extend_from_slice(s.as_bytes());
            }
        }
    }
    pg_frame(b'D', &body)
}

fn pg_cmd(tag: &str) -> Vec<u8> {
    let mut body = tag.as_bytes().to_vec();
    body.push(0);
    pg_frame(b'C', &body)
}

async fn read_startup(s: &mut tokio::net::TcpStream) -> bool {
    let mut len_buf = [0u8; 4];
    if s.read_exact(&mut len_buf).await.is_err() {
        return false;
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if !(8..=16384).contains(&len) {
        return false;
    }
    let mut rest = vec![0u8; len - 4];
    s.read_exact(&mut rest).await.is_ok()
}

#[tokio::test]
async fn pg_mock_simple_multi_statement_and_extended_text_formats() {
    let witness = EffectWitness::default();

    // 1. Simple query (0 params): multi-statement execute sums CHANGES_ROWS only.
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p1 = l1.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = l1.accept().await.unwrap();
        assert!(read_startup(&mut s).await);
        s.write_all(&pg_frame(b'R', &0u32.to_be_bytes())).await.unwrap();
        s.write_all(&pg_frame(b'Z', b"I")).await.unwrap();
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], b'Q', "0-param query must use SimpleQuery (Q)");
        let qlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut qbuf = vec![0u8; qlen];
        s.read_exact(&mut qbuf).await.unwrap();
        // CREATE + INSERT 2 + SELECT 2 (ignored in multi execute) + UPDATE 1
        s.write_all(&pg_cmd("CREATE TABLE")).await.unwrap();
        s.write_all(&pg_cmd("INSERT 0 2")).await.unwrap();
        s.write_all(&pg_row_desc(&[("id", 23)])).await.unwrap();
        s.write_all(&pg_data_row(&[Some("1")])).await.unwrap();
        s.write_all(&pg_data_row(&[Some("2")])).await.unwrap();
        s.write_all(&pg_cmd("SELECT 2")).await.unwrap();
        s.write_all(&pg_cmd("UPDATE 1")).await.unwrap();
        s.write_all(&pg_frame(b'Z', b"I")).await.unwrap();
    });
    let r1 = run_postgres_query(
        &PostgresQueryParams {
            host: "127.0.0.1".into(),
            port: p1,
            database: "d".into(),
            user: "u".into(),
            sql: "CREATE TABLE t(id int); INSERT INTO t VALUES (1),(2); SELECT id FROM t; UPDATE t SET id=3 WHERE id=1;".into(),
            operation: "execute".into(),
            allow_private_ips: true,
            ..Default::default()
        },
        &witness,
    )
    .await
    .unwrap();
    let v1 = parse_json(r1.as_str());
    assert_eq!(v1["rowCount"], 3, "CHANGES_ROWS sum = 2 + 1 = 3, got {v1}");

    // 2. Extended query (with params): verifies param_format=0, result_format=0, and unknown OID text.
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p2 = l2.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel::<(Vec<i16>, Vec<i16>)>();
    tokio::spawn(async move {
        let (mut s, _) = l2.accept().await.unwrap();
        assert!(read_startup(&mut s).await);
        s.write_all(&pg_frame(b'R', &0u32.to_be_bytes())).await.unwrap();
        s.write_all(&pg_frame(b'Z', b"I")).await.unwrap();
        let mut param_fmts = Vec::new();
        let mut result_fmts = Vec::new();
        loop {
            let mut hdr = [0u8; 5];
            if s.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let tag = hdr[0];
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
            let mut body = vec![0u8; len];
            if len > 0 {
                s.read_exact(&mut body).await.unwrap();
            }
            if tag == b'P' {
                // Verify 0 parameter OIDs sent (server infers types)
                let n_oids = u16::from_be_bytes([body[len - 2], body[len - 1]]);
                assert_eq!(n_oids, 0, "Parse must declare 0 param OIDs");
            } else if tag == b'B' {
                // Skip portal\0 statement\0
                let mut i = body.iter().position(|&b| b == 0).unwrap() + 1;
                i += body[i..].iter().position(|&b| b == 0).unwrap() + 1;
                let npf = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
                i += 2;
                for _ in 0..npf {
                    param_fmts.push(i16::from_be_bytes([body[i], body[i + 1]]));
                    i += 2;
                }
                let nv = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
                i += 2;
                for _ in 0..nv {
                    let vl = i32::from_be_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]);
                    i += 4;
                    if vl > 0 {
                        i += vl as usize;
                    }
                }
                let nrf = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
                i += 2;
                for _ in 0..nrf {
                    result_fmts.push(i16::from_be_bytes([body[i], body[i + 1]]));
                    i += 2;
                }
            } else if tag == b'S' {
                s.write_all(&pg_frame(b'1', &[])).await.unwrap();
                s.write_all(&pg_frame(b'2', &[])).await.unwrap();
                s.write_all(&pg_row_desc(&[("mood", 99999), ("vec", 16385)]))
                    .await
                    .unwrap();
                s.write_all(&pg_data_row(&[Some("happy"), Some("[1,2,3]")]))
                    .await
                    .unwrap();
                s.write_all(&pg_cmd("SELECT 1")).await.unwrap();
                s.write_all(&pg_frame(b'Z', b"I")).await.unwrap();
                break;
            }
        }
        let _ = tx.send((param_fmts, result_fmts));
    });
    let r2 = run_postgres_query(
        &PostgresQueryParams {
            host: "127.0.0.1".into(),
            port: p2,
            database: "d".into(),
            user: "u".into(),
            sql: "SELECT mood, vec FROM t WHERE id = $1 AND v = $2::vector".into(),
            operation: "query".into(),
            parameters: vec![json!("9007199254740993"), json!("[1,2,3]")],
            allow_private_ips: true,
            ..Default::default()
        },
        &witness,
    )
    .await
    .unwrap();
    let (pf, rf) = rx.await.unwrap();
    assert_eq!(pf, vec![0, 0], "all params must use text format 0");
    assert_eq!(rf, vec![0], "all results must use text format 0");
    let v2 = parse_json(r2.as_str());
    assert_eq!(v2["rows"][0]["mood"], "happy");
    assert_eq!(v2["rows"][0]["vec"], "[1,2,3]");
}

/// Runs `sql` against a server that answers it with `reply` and then ends the connection.
async fn answer_of_server(reply: Vec<Vec<u8>>, sql: &str, operation: &str) -> Result<Value, String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        assert!(read_startup(&mut s).await);
        s.write_all(&pg_frame(b'R', &0u32.to_be_bytes())).await.unwrap();
        s.write_all(&pg_frame(b'Z', b"I")).await.unwrap();
        let mut head = [0u8; 5];
        s.read_exact(&mut head).await.unwrap();
        let mut query = vec![0u8; u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize - 4];
        s.read_exact(&mut query).await.unwrap();
        s.write_all(&reply.concat()).await.unwrap();
        s.shutdown().await.unwrap();
    });
    let params = PostgresQueryParams {
        host: "127.0.0.1".into(),
        port,
        database: "d".into(),
        user: "u".into(),
        sql: sql.into(),
        operation: operation.into(),
        allow_private_ips: true,
        ..Default::default()
    };
    let result = run_postgres_query(&params, &EffectWitness::default()).await;
    result.map(|json| parse_json(json.as_str())).map_err(|e| e.to_string())
}

/// What the real Node runner answered for the same statements on Postgres.
#[tokio::test]
async fn pg_copy_empty_rows_other_encodings_and_a_closed_connection() {
    let ready = || pg_frame(b'Z', b"I");
    let copy = || vec![pg_frame(b'H', &[0, 0, 1, 0, 0]), pg_frame(b'd', b"1\n"), pg_frame(b'c', b""), pg_cmd("COPY 1"), ready()];
    assert_eq!(answer_of_server(copy(), "COPY (SELECT 1) TO STDOUT", "query").await.unwrap(), json!({"rows": [], "rowCount": 0, "fields": []}));
    assert_eq!(answer_of_server(copy(), "COPY (SELECT 1) TO STDOUT", "execute").await.unwrap()["rowCount"], 1);

    let from_stdin = answer_of_server(vec![pg_frame(b'G', &[0, 0, 1, 0, 0])], "COPY t FROM STDIN", "execute").await.unwrap_err();
    assert!(from_stdin.starts_with("COPY ... FROM STDIN is not supported. ") && from_stdin.contains("may have been applied"), "{from_stdin}");

    let no_columns = vec![pg_row_desc(&[]), pg_data_row(&[]), pg_data_row(&[]), pg_cmd("SELECT 2"), ready()];
    assert_eq!(answer_of_server(no_columns, "SELECT FROM t", "query").await.unwrap(), json!({"rows": [{}, {}], "rowCount": 2, "fields": []}));

    let latin1 = vec![pg_row_desc(&[("a", 25)]), pg_frame(b'D', &[0, 1, 0, 0, 0, 1, 0xe9]), pg_cmd("SELECT 1"), ready()];
    assert_eq!(answer_of_server(latin1, "SELECT a FROM t", "query").await.unwrap()["rows"][0]["a"], "\u{fffd}");

    let ended = vec![pg_frame(b'E', b"SFATAL\0VFATAL\0C57P01\0Mterminating connection due to administrator command\0\0")];
    let ended = answer_of_server(ended, "SELECT pg_sleep(9)", "query").await.unwrap_err();
    assert!(ended.contains("terminating connection due to administrator command") && ended.contains("may have been applied"), "{ended}");
}

#[tokio::test]
async fn pg_tls_frame_guard_rejects_oversized_datarow() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
        .expect("generate self-signed cert");
    let cert_der = ck.cert.der().clone();
    let cert_bytes = cert_der.to_vec();
    let key_der = PrivateKeyDer::try_from(ck.signing_key.serialize_der()).expect("pkcs8 key");

    #[allow(deprecated)]
    let cfg = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server cert");
    let acceptor = TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let Ok((mut tcp, _)) = listener.accept().await else {
            return;
        };
        // Read SSLRequest (8 bytes) and reply 'S' to upgrade to TLS.
        let mut ssl_req = [0u8; 8];
        if tcp.read_exact(&mut ssl_req).await.is_err() {
            return;
        }
        if tcp.write_all(b"S").await.is_err() {
            return;
        }
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        // Read startup message inside TLS.
        let mut len_buf = [0u8; 4];
        if tls.read_exact(&mut len_buf).await.is_err() {
            return;
        }
        let slen = u32::from_be_bytes(len_buf) as usize;
        let mut rest = vec![0u8; slen.saturating_sub(4)];
        if tls.read_exact(&mut rest).await.is_err() {
            return;
        }
        let _ = tls.write_all(&pg_frame(b'R', &0u32.to_be_bytes())).await;
        let _ = tls.write_all(&pg_frame(b'Z', b"I")).await;
        // Read SimpleQuery ('Q') header + payload.
        let mut hdr = [0u8; 5];
        if tls.read_exact(&mut hdr).await.is_err() {
            return;
        }
        let qlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut qbuf = vec![0u8; qlen];
        let _ = tls.read_exact(&mut qbuf).await;
        // Reply with RowDescription + a 1 GiB DataRow lie over TLS.
        let _ = tls.write_all(&pg_row_desc(&[("x", 25)])).await;
        let one_gb: i32 = 1024 * 1024 * 1024;
        let mut big_hdr = Vec::with_capacity(11);
        big_hdr.push(b'D');
        big_hdr.extend_from_slice(&(4 + 2 + 4 + one_gb).to_be_bytes());
        big_hdr.extend_from_slice(&1i16.to_be_bytes());
        big_hdr.extend_from_slice(&one_gb.to_be_bytes());
        let _ = tls.write_all(&big_hdr).await;
        let _ = tls.flush().await;
        let zeros = vec![b'A'; 64 * 1024];
        for _ in 0..4 {
            if tls.write_all(&zeros).await.is_err() {
                return;
            }
        }
    });

    let witness = EffectWitness::default();
    let res = run_postgres_query(
        &PostgresQueryParams {
            host: "127.0.0.1".into(),
            port,
            database: "d".into(),
            user: "u".into(),
            password: "p".into(),
            sql: "SELECT 'x'".into(),
            operation: "query".into(),
            allow_private_ips: true,
            ssl: true,
            extra_ca_cert_der: Some(cert_bytes),
            max_bytes: 256 * 1024,
            timeout_ms: 5_000,
            ..Default::default()
        },
        &witness,
    )
    .await;
    let err = res.expect_err("TLS oversized DataRow must fail immediately");
    assert!(
        err.message.contains("frame")
            || err.message.contains("too large")
            || err.message.contains("bytes"),
        "expected frame-size rejection over TLS, got: {err}"
    );
}

#[tokio::test]
#[ignore = "requires live pgvector container via KF_TEST_PGVECTOR_PORT and NODE_PG_JSON"]
async fn live_pgvector_parity_vs_node() {
    let port: u16 = std::env::var("KF_TEST_PGVECTOR_PORT")
        .expect("KF_TEST_PGVECTOR_PORT")
        .parse()
        .unwrap();
    let node_path = std::env::var("NODE_PG_JSON").expect("NODE_PG_JSON");
    let node: Value = serde_json::from_str(&std::fs::read_to_string(&node_path).unwrap()).unwrap();
    let witness = EffectWitness::default();
    let base = |sql: &str, op: &str, parameters: Vec<Value>| PostgresQueryParams {
        host: "127.0.0.1".into(),
        port,
        database: "j34test".into(),
        user: "postgres".into(),
        password: "j34pw".into(),
        sql: sql.into(),
        operation: op.into(),
        allow_private_ips: true,
        parameters,
        timeout_ms: 15_000,
        ..Default::default()
    };

    // Query all types row inserted by Node (id = 1; row 2 is Node's NULL test row)
    let sel_all = run_postgres_query(
        &base("SELECT * FROM j34_all_types WHERE id = 1 ORDER BY id", "query", vec![]),
        &witness,
    )
    .await
    .unwrap();
    let rust_all = parse_json(sel_all.as_str());
    assert_eq!(rust_all["rowCount"], node["select_all"]["rowCount"]);
    assert_eq!(rust_all["fields"], node["select_all"]["fields"]);
    let r_row = &rust_all["rows"][0];
    let n_row = &node["select_all"]["rows"][0];
    let mut diffs = Vec::new();
    for (k, nv) in n_row.as_object().unwrap() {
        let rv = r_row.get(k);
        if rv != Some(nv) {
            diffs.push(format!("{k}: rust={rv:?} node={nv:?}"));
        }
    }
    assert!(diffs.is_empty(), "Postgres select_all diffs:\n{}", diffs.join("\n"));

    // Special floats / infinities
    let sp = run_postgres_query(
        &base("SELECT 'NaN'::float8 AS nan_v, 'Infinity'::float8 AS inf_v, '-Infinity'::float8 AS ninf_v, 'infinity'::date AS inf_d, '-infinity'::timestamptz AS ninf_t", "query", vec![]),
        &witness,
    )
    .await
    .unwrap();
    assert_eq!(parse_json(sp.as_str())["rows"], node["special_floats"]["rows"]);

    // Insert row 3 via Rust parameterized INSERT with ALL 51 types and verify match with row 1
    let insert_params = vec![
        json!(true), json!(12), json!(42000), json!("9007199254740993"), json!(1234),
        json!(1.5), json!(std::f64::consts::PI), json!("12345.6789"), json!("hello \"world\""),
        json!("var text"), json!("ab"), json!(r"\xdeadbeef"),
        json!("550e8400-e29b-41d4-a716-446655440000"), json!("2026-05-08"),
        json!("15:04:05.123456"), json!("15:04:05+02:00"),
        json!("2026-05-08 15:04:05.123456"), json!("2026-05-08T15:04:05.123456Z"),
        json!("1 year 2 mons 3 days 04:05:06.5"),
        json!({"a": 1, "b": "x"}), json!({"k": [1, 2, true]}),
        json!("192.168.1.10/24"), json!("10.0.0.0/8"),
        json!("08:00:2b:01:02:03"), json!("08:00:2b:01:02:03:04:05"),
        json!("12.34"), json!("<root><a>1</a></root>"),
        json!("10110011"), json!("10101"), json!("(1.5,2.5)"), json!("<(1,2),3.5>"),
        json!("[1,10)"), json!("quick brown fox"), json!("CaseTest"), json!("happy"),
        json!("(7,hi)"), json!(5),
        json!([true, null, false]), json!([1, null, 3]),
        json!(["9007199254740993", null, "42"]), json!([1.25, null, 3.5]),
        json!(["1.25", null, "3.50"]), json!(["a", "b,c", "d\"e", null]),
        json!(["550e8400-e29b-41d4-a716-446655440000", null]),
        json!([r#"{"x":1}"#, null]), json!(["2026-05-08", null]),
        json!(["2026-05-08T15:04:05Z", null]), json!(["2 days 03:04:05", null]),
        json!([r"\x0102", null]), json!(["(1,2)", null]), json!("[1,2,3]"),
    ];
    let placeholders = (1..=insert_params.len()).map(|i| format!("${i}")).collect::<Vec<_>>().join(",");
    let ins_sql = format!(
        "INSERT INTO j34_all_types (
          c_bool, c_int2, c_int4, c_int8, c_oid, c_float4, c_float8, c_numeric,
          c_text, c_varchar, c_char, c_bytea, c_uuid, c_date, c_time, c_timetz,
          c_ts, c_tstz, c_interval, c_json, c_jsonb, c_inet, c_cidr, c_macaddr,
          c_macaddr8, c_money, c_xml, c_bit, c_varbit, c_point, c_circle, c_int4range,
          c_tsvector, c_citext, c_enum, c_pair, c_domain,
          c_bool_arr, c_int4_arr, c_int8_arr, c_float8_arr, c_numeric_arr, c_text_arr,
          c_uuid_arr, c_jsonb_arr, c_date_arr, c_tstz_arr, c_interval_arr, c_bytea_arr,
          c_point_arr, c_vec
        ) VALUES ({placeholders}) RETURNING *"
    );
    let ins_ret = run_postgres_query(&base(&ins_sql, "query", insert_params), &witness)
        .await
        .unwrap();
    let rust_ins = parse_json(ins_ret.as_str());
    let mut ins_diffs = Vec::new();
    for (k, nv) in n_row.as_object().unwrap() {
        if k == "id" {
            continue;
        }
        let rv = rust_ins["rows"][0].get(k);
        if rv != Some(nv) {
            ins_diffs.push(format!("{k}: rust={rv:?} node={nv:?}"));
        }
    }
    assert!(ins_diffs.is_empty(), "Postgres insert_returning diffs:\n{}", ins_diffs.join("\n"));

    // Parameterized WHERE checks
    for (k, sql, params) in [
        ("where_int8", "SELECT id FROM j34_all_types WHERE c_int8 = $1", vec![json!("9007199254740993")]),
        ("where_uuid", "SELECT id FROM j34_all_types WHERE c_uuid = $1", vec![json!("550e8400-e29b-41d4-a716-446655440000")]),
        ("where_date", "SELECT id FROM j34_all_types WHERE c_date = $1", vec![json!("2026-05-08")]),
        ("where_numeric", "SELECT id FROM j34_all_types WHERE c_numeric = $1", vec![json!("12345.6789")]),
        ("where_jsonb", "SELECT id FROM j34_all_types WHERE c_jsonb @> $1", vec![json!({"k": [1, 2, true]})]),
        ("where_enum", "SELECT id FROM j34_all_types WHERE c_enum = $1", vec![json!("happy")]),
        ("where_inet", "SELECT id FROM j34_all_types WHERE c_inet = $1", vec![json!("192.168.1.10/24")]),
        ("where_vector", "SELECT id, c_vec <=> $1::vector AS dist FROM j34_all_types WHERE id = 1", vec![json!("[1,2,4]")]),
    ] {
        let r = run_postgres_query(&base(sql, "query", params), &witness).await.unwrap();
        let rv = parse_json(r.as_str());
        assert_eq!(rv["rows"][0], node["where"][k]["rows"][0], "WHERE {k} mismatch");
    }

    // Multi-statement simple protocol
    let m_exec = run_postgres_query(
        &base(
            "CREATE TEMP TABLE j34_multi (id int, v text); INSERT INTO j34_multi VALUES (1,'a'),(2,'b'); UPDATE j34_multi SET v='c' WHERE id=1; SELECT * FROM j34_multi; DELETE FROM j34_multi WHERE id=2;",
            "execute",
            vec![],
        ),
        &witness,
    )
    .await
    .unwrap();
    assert_eq!(parse_json(m_exec.as_str())["rowCount"], node["multi_execute"]["rowCount"]);

    let m_query = run_postgres_query(
        &base(
            "CREATE TEMP TABLE j34_multi_q (id int, v text); INSERT INTO j34_multi_q VALUES (10,'x'),(20,'y'); SELECT id, v FROM j34_multi_q ORDER BY id; SELECT 999 AS ignored_second;",
            "query",
            vec![],
        ),
        &witness,
    )
    .await
    .unwrap();
    assert_eq!(parse_json(m_query.as_str())["rows"], node["multi_query"]["rows"]);

    // End-to-end core.vector-search pgvector upsert + metadata-filtered query
    let pg_creds = std::collections::HashMap::from([
        ("host".to_string(), "127.0.0.1".to_string()),
        ("port".to_string(), port.to_string()),
        ("database".to_string(), "j34test".to_string()),
        ("username".to_string(), "postgres".to_string()),
        ("password".to_string(), "j34pw".to_string()),
        ("ssl".to_string(), "none".to_string()),
    ]);
    let all_creds = std::collections::HashMap::from([("pg1".to_string(), pg_creds)]);
    let ctx = R2aStepContext {
        flow_run_id: "j34-vec-run",
        organization_id: "org-j34",
        vertex_id: "v-vec",
        creds: &all_creds,
        witness: &witness,
        allow_insecure_http: false,
        allow_private_ips: true,
        extra_ca_cert_der: None,
        cancel_rx: None,
        artifact_store: None,
        recorded_artifacts: None,
        write_guard: None,
        credential_resolver: None,
        effect_scope: None,
        test_endpoint_overrides: None,
    };
    let upsert_out = run_vector_search(
        &json!({
            "provider": "pgvector",
            "operation": "upsert",
            "postgresConnection": "pg1",
            "tableName": "kineticflux_vectors",
            "namespace": "ns1",
            "documents": [
                { "id": "doc-1", "text": "hello", "embedding": [1.0, 0.0, 0.0], "metadata": { "tag": "a" } },
                { "id": "doc-2", "text": "world", "embedding": [0.0, 1.0, 0.0], "metadata": { "tag": "b" } }
            ]
        }),
        &ctx,
    )
    .await
    .unwrap();
    assert_eq!(upsert_out["count"], 2);
    let search_out = run_vector_search(
        &json!({
            "provider": "pgvector",
            "operation": "query",
            "postgresConnection": "pg1",
            "tableName": "kineticflux_vectors",
            "namespace": "ns1",
            "queryVector": [0.9, 0.1, 0.0],
            "topK": 2,
            "metadataFilter": { "tag": "a" }
        }),
        &ctx,
    )
    .await
    .unwrap();
    assert_eq!(search_out["count"], 1);
    assert_eq!(search_out["matches"][0]["id"], "doc-1");
}

#[tokio::test]
#[ignore = "requires live MySQL container via KF_TEST_MYSQL_PORT and NODE_MYSQL_JSON"]
async fn live_mysql_parity_vs_node() {
    let port: u16 = std::env::var("KF_TEST_MYSQL_PORT")
        .expect("KF_TEST_MYSQL_PORT")
        .parse()
        .unwrap();
    let node_path = std::env::var("NODE_MYSQL_JSON").expect("NODE_MYSQL_JSON");
    let node: Value = serde_json::from_str(&std::fs::read_to_string(&node_path).unwrap()).unwrap();
    let witness = EffectWitness::default();
    let base = |sql: &str, op: &str, parameters: Vec<Value>| MysqlQueryParams {
        host: "127.0.0.1".into(),
        port,
        database: "j34test".into(),
        user: "root".into(),
        password: "j34pw".into(),
        sql: sql.into(),
        operation: op.into(),
        allow_private_ips: true,
        ssl: false,
        parameters,
        timeout_ms: 15_000,
        ..Default::default()
    };

    let sel = run_mysql_query(&base("SELECT * FROM j34_mysql_types ORDER BY id", "query", vec![]), &witness)
        .await
        .unwrap();
    let rust_sel = parse_json(sel.as_str());
    let mut report = Vec::new();
    let n_row = &node["select_all"]["rows"][0];
    let r_row = &rust_sel["rows"][0];
    for (k, nv) in n_row.as_object().unwrap() {
        let rv = r_row.get(k);
        let n_dt = node["select_all"]["fields"].as_array().unwrap().iter().find(|f| f["name"] == k.as_str()).map(|f| &f["dataType"]);
        let r_dt = rust_sel["fields"].as_array().unwrap().iter().find(|f| f["name"] == k.as_str()).map(|f| &f["dataType"]);
        if rv != Some(nv) || r_dt != n_dt {
            report.push(format!("{k}: rust={rv:?} (type={r_dt:?}) node={nv:?} (type={n_dt:?})"));
        }
    }
    assert!(report.is_empty(), "MYSQL_REPORT diffs:\n{}", report.join("\n"));

    for (k, sql, p) in [
        ("where_bigint", "SELECT id FROM j34_mysql_types WHERE c_bigint = ?", json!("9007199254740993")),
        ("where_decimal", "SELECT id FROM j34_mysql_types WHERE c_decimal = ?", json!("12345.6789")),
        ("where_date", "SELECT id FROM j34_mysql_types WHERE c_date = ?", json!("2026-05-08")),
        ("where_enum", "SELECT id FROM j34_mysql_types WHERE c_enum = ?", json!("happy")),
    ] {
        let r = run_mysql_query(&base(sql, "query", vec![p]), &witness).await.unwrap();
        let rv = parse_json(r.as_str());
        assert_eq!(rv["rows"], node[k]["rows"], "MySQL {k} mismatch");
    }

    // Both-ways round-trip: Rust parameterized INSERT of all 26 non-auto-inc columns, then SELECT back.
    let ins_sql = "INSERT INTO j34_mysql_types (
        c_bool, c_tiny, c_small, c_med, c_int, c_bigint, c_ubigint, c_float, c_double,
        c_decimal, c_bit, c_char, c_varchar, c_text, c_binary, c_varbinary, c_blob,
        c_date, c_time, c_datetime, c_timestamp, c_year, c_enum, c_set, c_json, c_point
      ) VALUES (?,?,?,?,?,?,?,?,?,?,UNHEX(?),?,?,?,UNHEX(?),UNHEX(?),UNHEX(?),?,?,?,?,?,?,?,?,ST_GeomFromText(?))";
    let ins_params = vec![
        json!(true), json!(-5), json!(1234), json!(54321), json!(42000),
        json!("9007199254740993"), json!("18446744073709551615"),
        json!(1.5), json!(std::f64::consts::PI), json!("12345.6789"),
        json!("5a"), json!("ab"), json!("hello"), json!("long text"),
        json!("01020304"), json!("dead"), json!("beef"),
        json!("2026-05-08"), json!("15:04:05.123"),
        json!("2026-05-08 15:04:05.123"), json!("2026-05-08 15:04:05.123"),
        json!(2026), json!("happy"), json!("a,c"), json!({"k": [1, true]}),
        json!("POINT(1 2)"),
    ];
    let ins_res = run_mysql_query(&base(ins_sql, "execute", ins_params), &witness)
        .await
        .unwrap();
    assert_eq!(parse_json(ins_res.as_str())["rowCount"], 1);
    let sel_back = run_mysql_query(
        &base("SELECT * FROM j34_mysql_types ORDER BY id DESC LIMIT 1", "query", vec![]),
        &witness,
    )
    .await
    .unwrap();
    let r_back = &parse_json(sel_back.as_str())["rows"][0];
    let mut back_diffs = Vec::new();
    for (k, nv) in n_row.as_object().unwrap() {
        if k == "id" {
            continue;
        }
        let rv = r_back.get(k);
        if rv != Some(nv) {
            back_diffs.push(format!("{k}: rust={rv:?} node={nv:?}"));
        }
    }
    assert!(back_diffs.is_empty(), "MySQL INSERT+SELECT round-trip diffs:\n{}", back_diffs.join("\n"));
}

#[tokio::test]
#[ignore = "requires live MSSQL container via KF_TEST_MSSQL_PORT and NODE_MSSQL_JSON"]
async fn live_mssql_parity_vs_node() {
    let port: u16 = std::env::var("KF_TEST_MSSQL_PORT")
        .expect("KF_TEST_MSSQL_PORT")
        .parse()
        .unwrap();
    let node_path = std::env::var("NODE_MSSQL_JSON").expect("NODE_MSSQL_JSON");
    let node: Value = serde_json::from_str(&std::fs::read_to_string(&node_path).unwrap()).unwrap();
    let witness = EffectWitness::default();
    let base = |sql: &str, op: &str, parameters: Vec<Value>| MssqlQueryParams {
        server: "127.0.0.1".into(),
        port,
        database: "master".into(),
        user: "sa".into(),
        password: std::env::var("MSSQL_PASSWORD").unwrap_or_else(|_| "J34_Str0ng!Pass".into()),
        sql: sql.into(),
        operation: op.into(),
        allow_private_ips: true,
        encrypt: false,
        parameters,
        timeout_ms: 15_000,
        ..Default::default()
    };

    let sel = run_mssql_query(&base("SELECT * FROM j34_mssql_types ORDER BY id", "query", vec![]), &witness)
        .await
        .unwrap();
    let rust_sel = parse_json(sel.as_str());
    let n_row = &node["select_all"]["rows"][0];
    let r_row = &rust_sel["rows"][0];
    let mut val_diffs = Vec::new();
    let mut dt_diffs = Vec::new();
    // Five tiberius 0.13 metadata merges where `Column` exposes no length discriminator.
    let allowed_dt_merges: &[(&str, &str, &str)] = &[
        ("c_smallmoney", "Money", "SmallMoney"),
        ("c_char", "VarChar", "Char"),
        ("c_nchar", "NVarChar", "NChar"),
        ("c_binary", "VarBinary", "Binary"),
        ("c_smalldt", "DateTime", "SmallDateTime"),
    ];
    for (k, nv) in n_row.as_object().unwrap() {
        let rv = r_row.get(k);
        if rv != Some(nv) {
            val_diffs.push(format!("{k}: rust={rv:?} node={nv:?}"));
        }
        let n_dt = node["select_all"]["fields"].as_array().unwrap().iter().find(|f| f["name"] == k.as_str()).and_then(|f| f["dataType"].as_str()).unwrap_or("");
        let r_dt = rust_sel["fields"].as_array().unwrap().iter().find(|f| f["name"] == k.as_str()).and_then(|f| f["dataType"].as_str()).unwrap_or("");
        if r_dt != n_dt && !allowed_dt_merges.contains(&(k.as_str(), r_dt, n_dt)) {
            dt_diffs.push(format!("{k}: rust={r_dt} node={n_dt}"));
        }
    }
    assert!(val_diffs.is_empty(), "MSSQL value diffs:\n{}", val_diffs.join("\n"));
    assert!(dt_diffs.is_empty(), "MSSQL unexpected dataType diffs:\n{}", dt_diffs.join("\n"));

    let null_ins = run_mssql_query(
        &base(
            "INSERT INTO j34_mssql_types (c_int, c_nvarchar, c_varbinary, c_guid, c_date) VALUES (@p1,@p2,@p3,@p4,@p5)",
            "execute",
            vec![Value::Null, Value::Null, Value::Null, Value::Null, Value::Null],
        ),
        &witness,
    )
    .await;
    let null_err = null_ins.expect_err("untyped NULL into VARBINARY must fail with SQL Server error 257 like Node");
    assert!(null_err.message.contains("257"), "expected SQL Server error 257, got: {null_err}");

    for (k, sql, p) in [
        ("where_bigint", "SELECT id FROM j34_mssql_types WHERE c_bigint = @p1", json!("9007199254740993")),
        ("where_decimal", "SELECT id FROM j34_mssql_types WHERE c_decimal = @p1", json!("12345.6789")),
        ("where_guid", "SELECT id FROM j34_mssql_types WHERE c_guid = @p1", json!("550E8400-E29B-41D4-A716-446655440000")),
        ("where_date", "SELECT id FROM j34_mssql_types WHERE c_date = @p1", json!("2026-05-08")),
    ] {
        let r = run_mssql_query(&base(sql, "query", vec![p]), &witness).await.unwrap();
        assert_eq!(parse_json(r.as_str())["rows"], node[k]["rows"], "MSSQL {k} mismatch");
    }

    // Both-ways round-trip: Rust parameterized INSERT of all 27 non-identity columns, then SELECT back.
    let ins_sql = "INSERT INTO j34_mssql_types (
        c_bit, c_tiny, c_small, c_int, c_bigint, c_decimal, c_numeric, c_money, c_smallmoney,
        c_real, c_float, c_char, c_varchar, c_nchar, c_nvarchar, c_text, c_ntext,
        c_binary, c_varbinary, c_date, c_time, c_smalldt, c_dt, c_dt2, c_dto, c_guid, c_xml
      ) VALUES (
        @p1,@p2,@p3,@p4,@p5,@p6,@p7,@p8,@p9,@p10,@p11,@p12,@p13,@p14,@p15,@p16,@p17,
        CONVERT(BINARY(4), @p18, 1), CONVERT(VARBINARY(16), @p19, 1),
        @p20,@p21,@p22,@p23,@p24,@p25,@p26,@p27
      )";
    let ins_params = vec![
        json!(true), json!(7), json!(-12), json!(42000), json!("9007199254740993"),
        json!("12345.6789"), json!("99.50"), json!("123.4567"), json!("12.34"),
        json!(1.5), json!(std::f64::consts::PI), json!("ab"), json!("hello"), json!("cd"),
        json!("héllo"), json!("plain text"), json!("uni text"),
        json!("0x01020304"), json!("0xDEADBEEF"),
        json!("2026-05-08"), json!("15:04:05.123"), json!("2026-05-08T15:04:00Z"),
        json!("2026-05-08T15:04:05.123Z"), json!("2026-05-08T15:04:05.123Z"),
        json!("2026-05-08T17:04:05.123+02:00"),
        json!("550E8400-E29B-41D4-A716-446655440000"), json!("<root><a>1</a></root>"),
    ];
    let ins_res = run_mssql_query(&base(ins_sql, "execute", ins_params), &witness)
        .await
        .unwrap();
    assert_eq!(parse_json(ins_res.as_str())["rowCount"], 1);
    let sel_back = run_mssql_query(
        &base("SELECT TOP 1 * FROM j34_mssql_types ORDER BY id DESC", "query", vec![]),
        &witness,
    )
    .await
    .unwrap();
    let r_back = &parse_json(sel_back.as_str())["rows"][0];
    let mut back_diffs = Vec::new();
    for (k, nv) in n_row.as_object().unwrap() {
        if k == "id" {
            continue;
        }
        let rv = r_back.get(k);
        if rv != Some(nv) {
            back_diffs.push(format!("{k}: rust={rv:?} node={nv:?}"));
        }
    }
    assert!(back_diffs.is_empty(), "MSSQL INSERT+SELECT round-trip diffs:\n{}", back_diffs.join("\n"));
}
