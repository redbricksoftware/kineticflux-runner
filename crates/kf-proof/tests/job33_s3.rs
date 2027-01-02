//! Job 33.6: addresses of S3 as the AWS SDK builds them, redirects, and objects that are stored packed (S3 and Azure).

use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::process::{Command, Stdio};

use flate2::{write::GzEncoder, Compression};
use http_body_util::Full;
use hyper::{body::Bytes, server::conn::http1, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use kf_engine::connectors::helpers::ConnectorError;
use kf_engine::connectors::registry::{execute, ConnectorContext};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};

const REDIRECT: &str = "<?xml version=\"1.0\"?><Error><Code>PermanentRedirect</Code><Message>The bucket must be addressed using the specified endpoint.</Message></Error>";

fn packed() -> Vec<u8> {
    let mut out = GzEncoder::new(Vec::new(), Compression::default());
    out.write_all(b"a,b\n1,2\n").unwrap();
    out.finish().unwrap()
}

/// A store with a packed object under every name; buckets called `moved…` are somewhere else.
async fn store() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(http1::Builder::new().serve_connection(
                TokioIo::new(stream),
                service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let head = req.method() == "HEAD";
                    let host = req.headers().get("host").unwrap().to_str().unwrap();
                    let answer = Response::builder();
                    let uri = req.uri().to_string();
                    let (answer, body) = if host.starts_with("moved") || uri.contains("moved") {
                        let answer = answer.status(301).header("content-type", "application/xml");
                        let answer = if uri.contains("located") { answer.header("location", "https://elsewhere.example.test/") } else { answer };
                        (answer.header("x-amz-bucket-region", "eu-west-1"), REDIRECT.as_bytes().to_vec())
                    } else {
                        let answer = answer.header("content-encoding", "gzip").header("content-type", "text/csv").header("etag", "\"1\"");
                        (answer.header("x-ms-blob-type", "BlockBlob").header("content-length", packed().len()), packed())
                    };
                    Ok::<_, hyper::Error>(answer.body(Full::new(Bytes::from(if head { Vec::new() } else { body }))).unwrap())
                }),
            ));
        }
    });
    format!("http://{address}")
}

fn s3(region: &str, endpoint: Option<&str>, path_style: Option<bool>) -> ResolvedConnectorCreds {
    let mut creds = json!({"accessKeyId": "AKIAINVENTED", "secretAccessKey": "invented-secret-key", "region": region, "bucket": "standard-bucket"});
    if let Some(endpoint) = endpoint {
        creds["endpoint"] = json!(endpoint);
        creds["forcePathStyle"] = json!(path_style);
    }
    ResolvedConnectorCreds { auth_type: "S3_ACCESS_KEY".into(), vendor: Some("s3".into()), creds }
}

async fn run(component_id: &str, version: u64, connection: &ResolvedConnectorCreds, inputs: Value, rewrites: &[(&str, &str)]) -> Result<Value, ConnectorError> {
    let http_opts = HttpGuardOptions {
        allow_private_ips: true,
        allow_insecure_http: true,
        test_block_unrewritten_origins: true,
        test_origin_rewrites: rewrites.iter().map(|(from, to)| (from.to_string(), to.to_string())).collect::<HashMap<_, _>>(),
        ..Default::default()
    };
    execute(&ConnectorContext {
        component_id,
        version,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(connection),
        http_opts: &http_opts,
        witness: &EffectWitness::default(),
        cancel_rx: None,
        clock: &|| "2027-01-01T10:20:30.000Z".to_string(),
        flow_run_id: "run",
        vertex_id: "v",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
}

#[tokio::test]
async fn job33_signed_addresses_are_those_of_the_sdk() {
    let regions = ["us-east-1", "eu-central-1", "cn-north-1", "us-gov-west-1", "us-iso-east-1", "us-isob-east-1", "eu-isoe-west-1", "us-isof-south-1", "eusc-de-east-1", "xx-new-9"];
    let endpoints = [
        "https://minio.example.com", "https://minio.example.com/", "https://minio.example.com:9000", "https://minio.example.com:443", "https://Minio.Example.com/base",
        "https://minio.example.com/base/", "https://minio.example.com/a%20b/c", "http://minio.example.com:9000", "http://10.1.2.3:9000", "https://10.1.2.3/x", "https://[2001:db8::1]:9000",
    ];
    let long = "a".repeat(63);
    let buckets = ["plain", "my.dotted.bucket", "abc", &long, "1.2.3.4", "ab-", "a.b-", "a..b", "xn--abc", "1a2"];
    let mut cases = Vec::new();
    for bucket in buckets {
        for region in regions {
            cases.push((region, None, None, bucket, "a b/ü+(1).txt", "get"));
        }
        for endpoint in endpoints {
            for path_style in [true, false] {
                cases.push(("us-east-1", Some(endpoint), Some(path_style), bucket, "dir//x'*!.csv", if path_style { "put" } else { "get" }));
            }
        }
    }
    let mut node = Command::new("node")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tools/s3-addresses.mjs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    node.stdin.take().unwrap().write_all(&serde_json::to_vec(&cases).unwrap()).unwrap();
    let expected: Vec<String> = serde_json::from_slice(&node.wait_with_output().unwrap().stdout).unwrap();
    // The order of the parameters has no meaning, and the signature is made over the sorted ones.
    let parts = |url: &str| {
        let (place, query) = url.split_once('?').unwrap();
        (place.to_string(), query.split('&').filter(|p| !p.starts_with("X-Amz-User-Agent")).map(str::to_string).collect::<BTreeSet<_>>())
    };
    let mut diffs = 0;
    for (case, node) in cases.iter().zip(&expected) {
        let (region, endpoint, path_style, bucket, key, operation) = *case;
        let inputs = json!({"bucket": bucket, "key": key, "operation": operation, "expirySeconds": 900});
        let rust = run("s3.s3_signed_url", 1, &s3(region, endpoint, path_style), inputs, &[]).await.unwrap();
        let rust = rust["signedUrl"].as_str().unwrap();
        if endpoint.is_some_and(|endpoint| endpoint.ends_with("/base/")) && node.contains("/base//") {
            // The SDK doubles the slash, and the object then has another name.
            assert!(rust.contains(".minio.example.com/base/dir//x"), "{rust}");
        } else if parts(rust) != parts(node) {
            diffs += 1;
            println!("DIFF {case:?}\n  node {node}\n  rust {rust}");
        }
    }
    println!("{} addresses", cases.len());
    assert_eq!((expected.len(), diffs), (cases.len(), 0));
    let express = run("s3.s3_signed_url", 1, &s3("us-east-1", None, None), json!({"bucket": "x--use1-az4--x-s3", "key": "k", "operation": "get"}), &[]).await;
    assert!(express.unwrap_err().message.contains("not supported"));
}

#[tokio::test]
async fn job33_a_bucket_in_another_region_is_an_error_that_says_so() {
    let store = store().await;
    for connection in [s3("us-east-1", None, None), s3("us-east-1", Some("https://s3.us-east-1.amazonaws.com"), Some(true))] {
        let rewrites = [("https://moved-bucket.s3.us-east-1.amazonaws.com", store.as_str()), ("https://s3.us-east-1.amazonaws.com", store.as_str())];
        // With a path in the name where the host isn't passed on.
        for key in ["moved", "moved/located"] {
            for (step, version, inputs) in [
                ("s3.s3_download", 2, json!({"bucket": "moved-bucket", "key": key})),
                ("s3.s3_list", 1, json!({"bucket": "moved-bucket", "prefix": key})),
                ("s3.s3_delete", 1, json!({"bucket": "moved-bucket", "key": key})),
                ("s3.s3_upload", 1, json!({"bucket": "moved-bucket", "key": key, "file": {"handleType": "file", "bytes": "YQ==", "filename": "a", "mimeType": "text/plain", "sizeBytes": 1}})),
            ] {
                let error = run(step, version, &connection, inputs, &rewrites).await.expect_err(step);
                assert_eq!((error.code.as_str(), error.retryable, error.status), ("CONNECTOR_API_ERROR", false, Some(301)), "{step}: {}", error.message);
                assert!(error.message.contains("the bucket is in the region eu-west-1"), "{step}: {}", error.message);
            }
        }
    }
}

#[tokio::test]
async fn job33_a_file_that_is_stored_packed_arrives_as_it_is() {
    use base64::Engine as _;
    let store = store().await;
    let wanted = base64::engine::general_purpose::STANDARD.encode(packed());
    let rewrites = [("https://standard-bucket.s3.us-east-1.amazonaws.com", store.as_str()), ("https://invented.blob.core.windows.net", store.as_str())];
    let azure = ResolvedConnectorCreds {
        auth_type: "AZURE_BLOB_KEY".into(),
        vendor: Some("azure-blob".into()),
        creds: json!({"accountName": "invented", "accountKey": "aW52ZW50ZWQ="}),
    };
    let from_s3 = run("s3.s3_download", 2, &s3("us-east-1", None, None), json!({"key": "a.csv.gz"}), &rewrites).await.unwrap();
    let from_azure = run("azure-blob.azure_blob_download", 2, &azure, json!({"container": "c", "blobName": "a.csv.gz"}), &rewrites).await.unwrap();
    for (name, file) in [("s3", &from_s3), ("azure", &from_azure)] {
        let text = file.to_string();
        assert!(text.contains(&wanted), "{name}: {text}");
        assert!(text.contains(&format!("\"sizeBytes\":{}", packed().len())), "{name}: {text}");
    }
}
