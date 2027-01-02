//! Connection checks of AWS, Azure, Google Cloud, Snowflake, Databricks, the databases, Kafka, MongoDB, MCP, mail and ADP.
//!
//! Each signs in with the code of the vendor's steps (`kf_engine::…::check`), so a check can't say yes where a step
//! would fail. Here are only the sentences, which mirror `runner/src/connectors/<vendor>/_testCredentials.ts`.
//! Wanted differences: no names of error classes, an S3 refusal in words, a mail check that tries the password, and
//! Pub/Sub over REST.

use std::collections::HashMap;
use std::time::Duration;

use kf_engine::components::{mssql, mysql, postgres, r2b_steps::R2bStepContext, smtp};
use kf_engine::connectors::check_context::CheckContext;
use kf_engine::connectors::groups::g14::check::{check as check_aws, Ask, Problem};
use kf_engine::connectors::groups::g17::mongodb::redact_mongo_credentials;
use kf_engine::connectors::groups::{g15, g16, g17};
use kf_engine::connectors::helpers::ConnectorError;
use kf_engine::http_guard::{guarded_fetch, resolve_and_validate_host, EffectWitness, HttpGuardError};
use kf_engine::models::google_auth::parse_and_validate_service_account;
use kf_engine::redact::redact_secrets;
use serde_json::{json, Map, Value};

use crate::probe_adapters::{probe_adapters_g12::check_url_public, str_field, ProbeAdapterResult, ProbeAdapterRuntime};

type Fields = Map<String, Value>;
/// `Err` is a finished reason.
type Checked = Result<(), String>;

/// What a sentence depends on: texts in the message or in the name of the error.
struct Rule(&'static [&'static str], &'static str);

const NOT_PUBLIC: &str = "Connection target is not a public host — loopback, private, link-local, and metadata addresses are blocked.";

pub(crate) async fn test(vendor: &str, fields: &Fields, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    match check(vendor, fields, rt).await {
        Ok(()) => ProbeAdapterResult::Ok,
        // Whatever a server repeats: none of the connection's own secrets leaves here.
        Err(reason) => ProbeAdapterResult::Fail { reason: redact_secrets(&reason, &secrets_of(fields)) },
    }
}

async fn check(vendor: &str, fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    match vendor {
        "aws-bedrock" | "aws-comprehend" | "aws-dynamodb" | "aws-kinesis" | "aws-lambda" | "aws-redshift" | "aws-sns" => aws(vendor, fields, rt).await,
        "s3" => s3(fields, rt).await,
        "sqs" => sqs(fields, rt).await,
        "azure-blob" => azure_blob(fields, rt).await,
        "azure-cosmos-db" => azure_cosmos(fields, rt).await,
        "gcs" | "bigquery" | "pubsub" => google(vendor, fields, rt).await,
        "vertex-ai" => vertex(fields, rt).await,
        "snowflake" => snowflake(fields, rt).await,
        "databricks" => databricks(fields, rt).await,
        "postgres" | "mysql" | "mssql" => database(vendor, fields, rt).await,
        "mongodb" => mongodb(fields, rt).await,
        "kafka" => g17::kafka::check(&context("kafka", "KAFKA_SASL", fields, rt).step()).await.map_err(|e| sign_in_words(e, "Kafka")),
        "rabbitmq" => {
            let port = port_of(fields)?;
            public_host(str_field(fields, "host").trim(), port, rt, "Unable to reach RabbitMQ: the host name was not found").await?;
            g17::rabbitmq::check(&context("rabbitmq", "RABBITMQ_USERPASS", fields, rt).step()).await.map_err(|e| sign_in_words(e, "RabbitMQ"))
        }
        "redis-streams" => g17::redis_streams::check(&context("redis-streams", "REDIS_CONNECTION", fields, rt).step()).await.map_err(|e| e.message),
        "mcp" => {
            need(fields, &["serverUrl"], "serverUrl is required")?;
            // The engine shows the address, which isn't wanted here.
            check_url_public(str_field(fields, "serverUrl"), rt).await.map_err(|why| format!("mcp.serverUrl: {why}"))?;
            g17::mcp::check(&context("mcp", "MCP", fields, rt).step()).await.map_err(|e| e.message)
        }
        "smtp" => mail(fields, rt).await,
        "adp" => g17::adp::check(&context("adp", "ADP", fields, rt).step()).await.map_err(|e| e.message),
        other => Err(format!("{other} has no check")),
    }
}

fn context(vendor: &str, auth_type: &str, fields: &Fields, rt: &ProbeAdapterRuntime) -> CheckContext {
    let mut opts = rt.http_opts(HashMap::new());
    opts.retry_delay_divisor = Some(if rt.allow_private_ips { 1_000 } else { 10 });
    CheckContext::new(vendor, auth_type, Value::Object(fields.clone()), opts)
}

fn secrets_of(fields: &Fields) -> std::collections::HashSet<String> {
    ["secretAccessKey", "accountKey", "key", "password", "privateKey", "token", "clientSecret", "privateKeyPem", "privateKeyPassphrase"]
        .iter()
        .map(|name| str_field(fields, name).trim().to_string())
        .filter(|secret| !secret.is_empty())
        .collect()
}

fn need(fields: &Fields, names: &[&str], reason: &str) -> Checked {
    if names.iter().any(|name| str_field(fields, name).is_empty()) { Err(reason.to_string()) } else { Ok(()) }
}

fn explain(rules: &[Rule], name: &str, message: &str) -> Option<String> {
    let (name, message) = (name.to_lowercase(), message.to_lowercase());
    rules.iter().find(|Rule(texts, _)| texts.iter().any(|text| message.contains(text) || name.contains(text))).map(|Rule(_, reason)| (*reason).to_string())
}

/// What these servers say about a wrong password is for their administrators.
fn sign_in_words(e: ConnectorError, label: &str) -> String {
    let rules = [Rule(&["saslauthenticationfailed", "access_refused"], "Authentication failed — verify username and password")];
    explain(&rules, "", &e.message).unwrap_or_else(|| format!("{label} test failed: {}", e.message))
}

/// No answer came at all.
fn is_lost(e: &ConnectorError) -> bool {
    e.code == "CONNECTOR_NETWORK_ERROR" && e.status.is_none()
}

// ------------------------------------------------------------------------------------------------ AWS

const AWS_KEYS: &[&str] = &["signaturedoesnotmatch", "invalidclienttokenid", "expiredtoken", "tokenerror"];
const AWS_RIGHTS: &[&str] = &["accessdenied", "access denied", "unauthorized"];

async fn aws(vendor: &str, fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    need(fields, &["accessKeyId", "secretAccessKey", "region"], "Access key ID, secret access key, and region are all required")?;
    const VERIFY: &str = "Authentication failed — verify your AWS credentials";
    const VERIFY_KEY: &str = "Authentication failed — verify access key ID and secret";
    const AWAY: &str = "Unable to reach AWS — check network and region";
    let (ask, rules, away, other): (Ask, &[Rule], &str, &str) = match vendor {
        "aws-dynamodb" => (
            Ask::Identity,
            &[Rule(AWS_KEYS, VERIFY), Rule(AWS_RIGHTS, "Insufficient permissions — check IAM policy includes dynamodb:* or sts:GetCallerIdentity")],
            AWAY,
            "AWS DynamoDB credential test failed",
        ),
        "aws-kinesis" => (
            Ask::Identity,
            &[Rule(AWS_KEYS, VERIFY), Rule(AWS_RIGHTS, "Insufficient permissions — check IAM policy includes kinesis:ListStreams or sts:GetCallerIdentity")],
            AWAY,
            "AWS Kinesis credential test failed",
        ),
        "aws-lambda" => (
            Ask::Identity,
            &[Rule(AWS_KEYS, VERIFY), Rule(AWS_RIGHTS, "Insufficient permissions — check IAM policy includes lambda:ListFunctions or sts:GetCallerIdentity")],
            AWAY,
            "AWS Lambda credential test failed",
        ),
        "aws-redshift" => (
            Ask::Identity,
            &[
                Rule(AWS_KEYS, VERIFY_KEY),
                Rule(AWS_RIGHTS, "Insufficient permissions — check IAM policy includes redshift-data:* or sts:GetCallerIdentity"),
                Rule(&["invalid region", "invalidregion"], "Invalid region"),
            ],
            AWAY,
            "AWS Redshift credential test failed",
        ),
        "aws-sns" => (
            Ask::Identity,
            &[Rule(&["signaturedoesnotmatch", "invalidclienttokenid"], VERIFY_KEY), Rule(&["the region"], "Invalid region")],
            "Unable to reach AWS — check network",
            "AWS test failed",
        ),
        "aws-comprehend" => (
            Ask::DetectLanguage,
            &[Rule(AWS_KEYS, VERIFY), Rule(AWS_RIGHTS, "Insufficient permissions — check IAM policy includes comprehend:Detect*, which this test also needs")],
            AWAY,
            "AWS Comprehend credential test failed",
        ),
        _ => (
            Ask::FoundationModels,
            &[Rule(AWS_KEYS, VERIFY), Rule(AWS_RIGHTS, "Insufficient permissions — check IAM policy includes bedrock:ListFoundationModels")],
            "Unable to reach AWS Bedrock — check network and region",
            "AWS Bedrock test failed",
        ),
    };
    let auth_type = if vendor == "aws-sns" { "AWS_SNS" } else { "AWS_ACCESS_KEY" };
    check_aws(&context(vendor, auth_type, fields, rt).step(), auth_type, ask).await.map_err(|e| {
        if e.unreachable {
            return away.to_string();
        }
        explain(rules, &e.name, &e.message).unwrap_or_else(|| format!("{other}: {}", e.message))
    })
}

fn aws_words(e: &Problem) -> String {
    if matches!(e.name.as_str(), "" | "Error" | "TimeoutError" | "Redirect") { e.message.clone() } else { format!("{}: {}", e.name, e.message) }
}

async fn s3(fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    need(fields, &["accessKeyId", "secretAccessKey", "region", "bucket"], "Access key ID, secret access key, region, and bucket are all required")?;
    let endpoint = str_field(fields, "endpoint");
    if !endpoint.is_empty() {
        check_url_public(endpoint, rt).await.map_err(|why| format!("s3.endpoint: {why}"))?;
    }
    check_aws(&context("s3", "S3_ACCESS_KEY", fields, rt).step(), "S3_ACCESS_KEY", Ask::Bucket).await.map_err(|e| match e.status {
        Some(400) => "S3 refused the request (HTTP 400) — verify the region, the access key and the bucket name".to_string(),
        Some(401 | 403) => "Access denied (HTTP 403) — verify the access key and its secret, and that they may use this bucket (s3:ListBucket)".to_string(),
        Some(404) => "Bucket not found (HTTP 404) — verify the bucket name and the region".to_string(),
        _ if e.unreachable => "Unable to reach S3 — check the network, the region and the endpoint".to_string(),
        _ => aws_words(&e),
    })
}

async fn sqs(fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    need(fields, &["accessKeyId", "secretAccessKey", "region", "queueUrl"], "Access key ID, secret access key, region, and queue URL are all required")?;
    if check_url_public(str_field(fields, "queueUrl"), rt).await.is_err() {
        return Err("queueUrl resolves to a non-public host — loopback, private, link-local, and metadata addresses are blocked.".to_string());
    }
    check_aws(&context("sqs", "AWS_ACCESS_KEY", fields, rt).step(), "AWS_ACCESS_KEY", Ask::QueueLength).await.map_err(|e| if e.unreachable { "Unable to reach AWS — check network and region".to_string() } else { aws_words(&e) })
}

// ---------------------------------------------------------------------------------------------- Azure

async fn azure_blob(fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    const VERIFY: &str = "Authentication failed — verify the Storage Account name and key";
    need(fields, &["accountName", "accountKey"], VERIFY)?;
    g15::azure_blob::check(&context("azure-blob", "AZURE_BLOB_KEY", fields, rt).step()).await.map_err(|e| match e.status {
        Some(401 | 403) => VERIFY.to_string(),
        Some(429) => "Rate-limited by Azure — retry shortly".to_string(),
        _ if is_lost(&e) && e.message.contains("dns") => "Unable to reach storage account — verify the account name".to_string(),
        _ if is_lost(&e) => "Unable to reach Azure — check network".to_string(),
        _ => format!("Azure Blob test failed: {}", e.message),
    })
}

async fn azure_cosmos(fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    need(fields, &["endpoint", "key"], "Endpoint and master key are both required")?;
    g15::azure_cosmos_db::check(&context("azure-cosmos-db", "AZURE_COSMOS_KEY", fields, rt).step()).await.map_err(|e| match e.status {
        Some(401 | 403) => "Authentication failed — verify the master key".to_string(),
        _ if is_lost(&e) => "Cannot reach Cosmos endpoint — verify the endpoint URL".to_string(),
        _ if e.message.contains("Invalid Cosmos DB endpoint") => "Invalid Cosmos DB endpoint URL — must be https://<account>.documents.azure.com:443/".to_string(),
        _ => format!("Azure Cosmos DB credential test failed: {}", e.message),
    })
}

// --------------------------------------------------------------------------------------------- Google

/// The key file, before anything is sent.
fn key_file(fields: &Fields, vendor: &str) -> Checked {
    let file = str_field(fields, "serviceAccountJson");
    if serde_json::from_str::<Value>(file).is_err() {
        return Err("serviceAccountJson is not valid JSON".to_string());
    }
    parse_and_validate_service_account(file, vendor).map(|_| ()).map_err(|e| e.message)
}

/// What can be wrong with the key file itself.
fn google_words(e: &ConnectorError) -> Option<String> {
    if e.message.contains("invalid_grant") {
        return Some("Authentication failed — Google does not accept this key. Create a new one for the service account (invalid_grant)".to_string());
    }
    let is_bad_key = ["RSA private key", "PEM", "RSA signing"].iter().any(|text| e.message.contains(text));
    is_bad_key.then(|| "The private_key in the service account JSON could not be read — paste the full key file contents".to_string())
}

async fn google(vendor: &str, fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    key_file(fields, vendor)?;
    need(fields, &["projectId"], "Project ID is required")?;
    let context = context(vendor, "GOOGLE_SERVICE_ACCOUNT", fields, rt);
    let (label, asked) = match vendor {
        "gcs" => ("Google Cloud Storage", g15::gcs::check(&context.step()).await),
        "bigquery" => ("BigQuery", g16::bigquery::check(&context.step()).await),
        _ => ("Google Pub/Sub", g15::pubsub::check(&context.step()).await),
    };
    asked.map_err(|e| google_words(&e).unwrap_or_else(|| if is_lost(&e) { format!("Unable to reach {label} — check network") } else { e.message }))
}

async fn vertex(fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    const MODEL: &str = "gemini-3.5-flash-lite";
    const VERIFY: &str = "Authentication failed — verify your service account JSON";
    need(fields, &["projectId", "location", "serviceAccountJson"], "Missing projectId, location, or serviceAccountJson")?;
    key_file(fields, "vertex-ai").map_err(|_| "Invalid service account JSON — paste the full key file contents".to_string())?;
    let (project, place) = (str_field(fields, "projectId"), str_field(fields, "location"));
    // Both become part of an address.
    let is_plain = |text: &str, also: &[u8]| text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || also.contains(&b)) && !text.starts_with(['-', '.', ':']);
    if !is_plain(place, b"") || !is_plain(project, b".:") {
        return Err("Project or region not found — verify projectId and location are correct".to_string());
    }
    let context = context("vertex-ai", "GOOGLE_SERVICE_ACCOUNT", fields, rt);
    let step = context.step();
    let token = g15::gcs::service_account_token(&step, "vertex-ai", "https://www.googleapis.com/auth/cloud-platform").await.map_err(|e| match e.status {
        Some(400 | 401) => VERIFY.to_string(),
        _ if is_lost(&e) => "Unable to reach Vertex AI — check network".to_string(),
        _ => google_words(&e).unwrap_or_else(|| format!("Vertex AI test failed: {}", e.message)),
    })?;
    let path = format!("v1/projects/{project}/locations/{place}");
    // These places have no list of endpoints, so there a model counts a word.
    let shared_host = match place {
        "global" => Some("aiplatform.googleapis.com".to_string()),
        "us" | "eu" => Some(format!("aiplatform.{place}.rep.googleapis.com")),
        _ => None,
    };
    let mut headers = HashMap::from([("authorization".to_string(), format!("Bearer {token}"))]);
    let (method, url, body) = match shared_host {
        Some(host) => {
            headers.insert("content-type".to_string(), "application/json".to_string());
            let question = json!({ "contents": [{ "role": "user", "parts": [{ "text": "Hello" }] }] });
            ("POST", format!("https://{host}/{path}/publishers/google/models/{MODEL}:countTokens"), Some(question.to_string().into()))
        }
        None => ("GET", format!("https://{place}-aiplatform.googleapis.com/{path}/endpoints?pageSize=1"), None),
    };
    let resp = guarded_fetch(&url, method, headers, body, step.http_opts, step.witness).await.map_err(|e| match e {
        HttpGuardError::PreResponseTransport(_) | HttpGuardError::PostSendTransport(_) | HttpGuardError::Timeout(_) => "Unable to reach Vertex AI — check network".to_string(),
        e => format!("Vertex AI test failed: {e}"),
    })?;
    match resp.status {
        200..=299 => Ok(()),
        401 => Err(VERIFY.to_string()),
        403 => Err("Service account lacks Vertex AI access — grant the \"Vertex AI User\" role on the project".to_string()),
        404 => Err("Project or region not found — verify projectId and location are correct".to_string()),
        429 => Err("Rate-limited by Vertex AI — retry shortly or request a quota increase".to_string()),
        status => Err(format!("Vertex AI test failed: HTTP {status}")),
    }
}

// ------------------------------------------------------------------------------------------ Databases

async fn snowflake(fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    let auth_type = if str_field(fields, "authMode") == "keypair" { "SNOWFLAKE_KEYPAIR" } else { "SNOWFLAKE_PASSWORD" };
    if auth_type == "SNOWFLAKE_KEYPAIR" {
        need(fields, &["privateKey"], "privateKey is required for keypair authentication")?;
    }
    g16::snowflake::check(&context("snowflake", auth_type, fields, rt).step()).await.map_err(|e| e.message)
}

async fn databricks(fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    use g16::databricks::{check, extract_warehouse_id, workspace_host};
    let host = workspace_host(str_field(fields, "host"), false).map_err(|e| format!("{} It cannot be tested here.", e.message))?;
    extract_warehouse_id(str_field(fields, "httpPath")).map_err(|e| e.message)?;
    check_url_public(&format!("https://{host}"), rt).await.map_err(|_| NOT_PUBLIC.to_string())?;
    check(&context("databricks", "DATABRICKS_PAT", fields, rt).step()).await.map_err(|e| e.message)
}

fn port_of(fields: &Fields) -> Result<u16, String> {
    // A form sends text, an API client may send a number.
    let text = match fields.get("port") {
        Some(Value::Number(number)) => number.to_string(),
        _ => str_field(fields, "port").trim().to_string(),
    };
    text.parse().ok().filter(|port| *port > 0).ok_or_else(|| format!("Invalid port \"{text}\" — must be an integer between 1 and 65535"))
}

/// Somebody may enter only public addresses. A name that nobody knows is a different problem.
async fn public_host(host: &str, port: u16, rt: &ProbeAdapterRuntime, unknown: &str) -> Checked {
    match resolve_and_validate_host(host, port, rt.allow_private_ips, Duration::from_secs(5)).await {
        Ok(_) => Ok(()),
        Err(HttpGuardError::PreResponseTransport(_) | HttpGuardError::Transport(_) | HttpGuardError::Timeout(_)) => Err(unknown.to_string()),
        Err(_) => Err(NOT_PUBLIC.to_string()),
    }
}

const REFUSED: &[&str] = &["econnrefused", "connection refused", "failed to connect"];
const AWAY: &[&str] = &["enotfound", "etimedout", "timed out", "timeout", "dns", "no route", "unreachable"];

async fn database(vendor: &str, fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    const MS: u64 = 10_000;
    let host_field = if vendor == "mssql" { "server" } else { "host" };
    let has_port = fields.get("port").is_some_and(Value::is_number) || !str_field(fields, "port").is_empty();
    if !has_port || need(fields, &[host_field, "database", "username"], "").is_err() {
        return Err(format!("{}, port, database, and username are all required", if vendor == "mssql" { "Server" } else { "Host" }));
    }
    let port = port_of(fields)?;
    let text = |name: &str| str_field(fields, name).to_string();
    let host = text(host_field);
    let extra_ca_cert_der = rt.extra_ca_cert_der.as_deref().cloned();
    let allow_private_ips = rt.allow_private_ips;
    let witness = EffectWitness::default();
    let (sql, operation) = ("SELECT 1".to_string(), "query".to_string());
    let (label, rules, asked): (&str, &[Rule], Result<(), String>) = match vendor {
        "postgres" => {
            public_host(&host, port, rt, "Unable to reach Postgres — DNS or network issue").await?;
            let params = postgres::PostgresQueryParams {
                host, port, database: text("database"), user: text("username"), password: text("password"), sql, operation, allow_private_ips,
                ssl: matches!(str_field(fields, "ssl"), "require" | "true"),
                extra_ca_cert_der, timeout_ms: MS, connect_timeout_ms: Some(5_000), ..Default::default()
            };
            let rules = &[
                Rule(&["password authentication failed"], "Authentication failed — verify username and password"),
                Rule(&["does not exist"], "Database does not exist — verify database name"),
                Rule(REFUSED, "Unable to reach Postgres — check host and port"),
                Rule(AWAY, "Unable to reach Postgres — DNS or network issue"),
                Rule(&["self signed", "ssl", "tls", "certificate"], "TLS handshake failed — check SSL mode"),
            ];
            ("Postgres", rules, postgres::run_postgres_query(&params, &witness).await.map(|_| ()).map_err(|e| e.message))
        }
        "mysql" => {
            public_host(&host, port, rt, "Unable to reach MySQL — DNS or network issue").await?;
            let params = mysql::MysqlQueryParams {
                host, port, database: text("database"), user: text("username"), password: text("password"), sql, operation, allow_private_ips,
                ssl: matches!(str_field(fields, "ssl"), "require" | "true"),
                extra_ca_cert_der, row_cap: 1, parameters: Vec::new(), timeout_ms: MS, cancel_rx: None,
            };
            let rules = &[
                Rule(&["access denied"], "Authentication failed — verify username and password"),
                Rule(&["unknown database"], "Database does not exist — verify database name"),
                Rule(REFUSED, "Unable to reach MySQL — check host and port"),
                Rule(AWAY, "Unable to reach MySQL — DNS or network issue"),
                Rule(&["self signed", "ssl", "tls", "certificate"], "TLS handshake failed — check SSL mode"),
            ];
            ("MySQL", rules, mysql::run_mysql_query(&params, &witness).await.map(|_| ()).map_err(|e| e.message))
        }
        _ => {
            public_host(&host, port, rt, "Unable to reach SQL Server — DNS or network issue").await?;
            let params = mssql::MssqlQueryParams {
                server: host, port, database: text("database"), user: text("username"), password: text("password"), sql, operation, allow_private_ips,
                // As the step: only an explicit `false` turns TLS off. Node's check read the field the other way around.
                encrypt: str_field(fields, "encrypt") != "false",
                extra_ca_cert_der, row_cap: 1, parameters: Vec::new(), timeout_ms: MS, cancel_rx: None,
            };
            let rules = &[
                Rule(&["login failed", "access is denied"], "Authentication failed — verify username and password"),
                Rule(&["cannot open database", "does not exist"], "Database does not exist — verify database name"),
                Rule(&["altnames", "notvalidforname", "not valid for name"], "The SQL Server certificate does not match the host. Enter the host name that the certificate was issued for."),
                Rule(&["certificate", "unknownissuer"], "The SQL Server certificate is not trusted: it is self-signed, expired or from a private CA. Install a certificate from a public CA on the server."),
                Rule(REFUSED, "Unable to reach SQL Server — check server and port"),
                Rule(AWAY, "Unable to reach SQL Server — DNS or network issue"),
            ];
            ("SQL Server", rules, mssql::run_mssql_query(&params, &witness).await.map(|_| ()).map_err(|e| e.message))
        }
    };
    asked.map_err(|message| explain(rules, "", &message).unwrap_or_else(|| format!("{label} test failed: {message}")))
}

async fn mongodb(fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    const BAD_ADDRESS: &str = "Invalid connection string — verify the URI format (mongodb:// or mongodb+srv://)";
    need(fields, &["connectionString"], "Connection string is required")?;
    let uri = str_field(fields, "connectionString").trim();
    if let Some(problem) = g17::mongodb::uri::mongo_uri_option_problem(uri) {
        return Err(problem);
    }
    let rest = ["mongodb://", "mongodb+srv://"].iter().find_map(|scheme| uri.get(..scheme.len()).filter(|start| start.eq_ignore_ascii_case(scheme)).map(|_| &uri[scheme.len()..]));
    if rest.is_none_or(|rest| rest.is_empty() || rest.starts_with(['/', '?'])) {
        return Err(BAD_ADDRESS.to_string());
    }
    let mut fields = fields.clone();
    fields.insert("connectionString".to_string(), json!(uri));
    let rules = [
        Rule(&["authentication failed", "auth failed", "saslstart failed"], "Authentication failed — verify username and password in the connection string"),
        Rule(&["requires authentication", "not authorized", "unauthorized"], "The server demands a login, or refuses this user the database — check the user name, the password and the database"),
        Rule(&["host not allowed"], "Connection target is not a public host — loopback / private / link-local / metadata addresses are blocked"),
        Rule(&["getaddrinfo", "enotfound", "dns"], "Unable to resolve host — check the hostname in the connection string"),
        Rule(REFUSED, "Unable to reach MongoDB — check host, port, and firewall rules"),
        Rule(&["etimedout", "timed out", "timeout"], "Connection timed out — check network and MongoDB host reachability"),
        Rule(&["invalid connection string", "invalid uri"], BAD_ADDRESS),
        Rule(&["ssl", "tls", "certificate"], "TLS handshake failed — check SSL/TLS settings in the connection string"),
    ];
    let context = context("mongodb", "MONGODB_CONNECTION_STRING", &fields, rt);
    // The address may allow half a minute for finding a server; nobody waits that long in front of a form.
    let asked = tokio::time::timeout(Duration::from_secs(10), async { g17::mongodb::check(&context.step()).await }).await;
    match asked {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            let message = redact_mongo_credentials(&e.message);
            Err(explain(&rules, e.vendor_error.as_deref().unwrap_or(""), &message).unwrap_or_else(|| format!("MongoDB test failed: {message}")))
        }
        Err(_) => Err("Connection timed out — check network and MongoDB host reachability".to_string()),
    }
}

// ------------------------------------------------------------------------------------------------ Mail

async fn mail(fields: &Fields, rt: &ProbeAdapterRuntime) -> Checked {
    let port = port_of(fields)?;
    let host = str_field(fields, "host").trim();
    public_host(host, port, rt, "Unable to reach SMTP server: the host name was not found").await?;
    let (creds, witness) = (HashMap::new(), EffectWitness::default());
    let extra_ca = rt.extra_ca_cert_der.as_deref();
    let ctx = R2bStepContext {
        flow_run_id: "connection-check",
        organization_id: "",
        vertex_id: "connection-check",
        creds: &creds,
        witness: &witness,
        allow_insecure_http: rt.allow_insecure_http,
        allow_private_ips: rt.allow_private_ips,
        extra_ca_cert_der: extra_ca.map(Vec::as_slice),
        cancel_rx: None,
        write_guard: None,
        credential_resolver: None,
        effect_scope: None,
        test_endpoint_overrides: None,
    };
    let use_tls = str_field(fields, "secure") == "true";
    let asked = smtp::check(host, port, use_tls, str_field(fields, "username"), str_field(fields, "password"), &ctx);
    match tokio::time::timeout(Duration::from_secs(10), asked).await {
        Err(_) => Err("SMTP handshake timed out".to_string()),
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            let message = e.message;
            let lower = message.to_lowercase();
            Err(if lower.starts_with("invalid login") {
                format!("Authentication failed — verify username and password. The server said: {}", message.split_once(": ").map_or("", |(_, reply)| reply))
            } else if REFUSED.iter().chain(AWAY).any(|text| lower.contains(text)) || lower.contains("greeting never") {
                format!("Unable to reach SMTP server: {message}")
            } else {
                format!("SMTP test failed: {message}")
            })
        }
    }
}
