//! Group G17 — MongoDB connector (4 actions, zero new crates).
//!
//! Pure-Rust `OP_MSG` + BSON client built directly on `g17::pinned_socket`.

pub mod bson;
pub mod uri;
pub mod wire;

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::repeat_safety::RepeatSafety;

use bson::{from_extended_json, BsonValue};
use uri::{assert_uri_options_allowed, parse_mongo_uri, resolve_srv_and_rewrite, ParsedMongoUri};

const MAX_TEXT: usize = 2000;

/// Linear-time URI credential redaction matching `mongodb.errors.ts::replaceUriCredentials`.
pub fn replace_uri_credentials(text: &str) -> String {
    static RE_SCHEME: OnceLock<Regex> = OnceLock::new();
    let re = RE_SCHEME.get_or_init(|| Regex::new(r"(?i)mongodb(?:\+srv)?://").unwrap());

    let cut: &str = match text.char_indices().nth(MAX_TEXT) {
        Some((idx, _)) => &text[..idx],
        None => text,
    };
    let truncated = cut.len() < text.len();

    let mut out = String::with_capacity(cut.len() + 32);
    let mut copied = 0usize;
    let mut search_from = 0usize;
    while let Some(m) = re.find_at(cut, search_from) {
        let start = m.end();
        let rest = &cut[start..];
        let colon = rest.find(':').map(|i| start + i);
        let at = colon.and_then(|c| cut[c..].find('@').map(|i| c + i));
        let Some(at_pos) = at else {
            if truncated {
                out.push_str(&cut[copied..start]);
                out.push_str("[REDACTED]...");
                return out;
            }
            break;
        };
        out.push_str(&cut[copied..start]);
        out.push_str("[REDACTED]:[REDACTED]@");
        copied = at_pos + 1;
        search_from = copied;
    }
    out.push_str(&cut[copied..]);
    if truncated {
        out.push_str("...");
    }
    out
}

pub fn redact_mongo_credentials(s: &str) -> String {
    static RE_PASS_QP: OnceLock<Regex> = OnceLock::new();
    let re = RE_PASS_QP.get_or_init(|| Regex::new(r#"(?i)(password=)[^&\s"']*"#).unwrap());
    let first = replace_uri_credentials(s);
    re.replace_all(&first, "${1}[REDACTED]").into_owned()
}

pub fn map_seed_ssrf_err(err: ConnectorError) -> ConnectorError {
    if err.message.contains("host not allowed") {
        ConnectorError::plain("", "mongodb", "mongodb.connectionString: host not allowed")
    } else {
        err
    }
}

pub fn wrap_mongo_error(code: Option<i64>, code_name: Option<&str>, raw_msg: &str) -> ConnectorError {
    let msg = redact_mongo_credentials(raw_msg);
    let lower = msg.to_ascii_lowercase();
    let is_auth = code == Some(18)
        || code_name == Some("AuthenticationFailed")
        || lower.contains("authentication failed")
        || lower.contains("auth failed");
    if is_auth {
        return ConnectorError {
            code: "CONNECTOR_AUTH_FAILED".to_string(),
            vendor: "mongodb".to_string(),
            message: format!("MongoDB authentication failed — check your connection string credentials. {msg}"),
            retryable: false,
            repeat_unsafe: false,
            status: None,
            retry_after_ms: None,
            vendor_error: None,
        };
    }
    let is_net = lower.contains("timed out")
        || lower.contains("connection refused")
        || lower.contains("econnrefused")
        || lower.contains("enotfound")
        || lower.contains("server selection");
    if is_net {
        return ConnectorError {
            code: "CONNECTOR_NETWORK_ERROR".to_string(),
            vendor: "mongodb".to_string(),
            message: format!("MongoDB network error — check host reachability and firewall rules. {msg}"),
            retryable: true,
            repeat_unsafe: false,
            status: None,
            retry_after_ms: None,
            vendor_error: None,
        };
    }
    ConnectorError {
        code: "CONNECTOR_API_ERROR".to_string(),
        vendor: "mongodb".to_string(),
        message: msg,
        retryable: false,
        repeat_unsafe: false,
        status: None,
        retry_after_ms: None,
        vendor_error: None,
    }
}

struct MongoCreds<'a> {
    connection_string: &'a str,
    database: Option<&'a str>,
    ca_cert: Option<&'a str>,
}

fn read_creds<'a>(ctx: &'a ConnectorContext<'_>) -> Result<MongoCreds<'a>, ConnectorError> {
    let conn = ctx
        .connection
        .ok_or_else(|| ConnectorError::plain("", "mongodb", "Missing MongoDB connection credentials"))?;
    if conn.auth_type != "MONGODB_CONNECTION_STRING" {
        return Err(ConnectorError::plain(
            "",
            "mongodb",
            format!("Expected MONGODB_CONNECTION_STRING credentials, got {}", conn.auth_type),
        ));
    }
    let cs = conn
        .creds
        .get("connectionString")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ConnectorError::plain("", "mongodb", "Missing connectionString in MongoDB credentials"))?;
    let database = conn
        .creds
        .get("database")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let ca_cert = conn
        .creds
        .get("caCert")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    Ok(MongoCreds { connection_string: cs, database, ca_cert })
}

fn resolve_database(input_db: Option<&str>, creds_db: Option<&str>, uri_db: Option<&str>) -> Result<String, ConnectorError> {
    input_db
        .filter(|s| !s.is_empty())
        .or_else(|| creds_db.filter(|s| !s.is_empty()))
        .or_else(|| uri_db.filter(|s| !s.is_empty()))
        .map(str::to_string)
        .ok_or_else(|| {
            ConnectorError::plain(
                "",
                "mongodb",
                "No database name provided. Set the \"Database\" field on the component input or in the MongoDB credential, or include a database name in the connection string URI path.",
            )
        })
}

async fn prepare_uri(
    ctx: &ConnectorContext<'_>,
    creds: &MongoCreds<'_>,
    cancellable: bool,
) -> Result<(ParsedMongoUri, String), ConnectorError> {
    assert_uri_options_allowed(creds.connection_string)?;
    let parsed = parse_mongo_uri(creds.connection_string)?;
    let db = resolve_database(
        ctx.inputs.get("database").and_then(Value::as_str),
        creds.database,
        parsed.database.as_deref(),
    )?;
    let on_cancel = move || {
        if cancellable {
            ConnectorError::plain("CONNECTOR_API_ERROR", "mongodb", "MongoDB query aborted")
        } else {
            ConnectorError::plain("CONNECTOR_API_ERROR", "mongodb", "MongoDB operation aborted")
        }
    };
    let effective = if parsed.is_srv {
        resolve_srv_and_rewrite(ctx, parsed, creds.connection_string, on_cancel).await?
    } else {
        parsed
    };
    Ok((effective, db))
}

/// Connection check.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let creds = read_creds(ctx)?;
    assert_uri_options_allowed(creds.connection_string)?;
    let parsed = parse_mongo_uri(creds.connection_string)?;
    // Without a name the driver of Node takes `test`.
    let database = creds.database.or(parsed.database.as_deref()).filter(|name| !name.is_empty()).unwrap_or("test").to_string();
    let uri = if parsed.is_srv {
        resolve_srv_and_rewrite(ctx, parsed, creds.connection_string, || ConnectorError::plain("", "mongodb", "connection timed out")).await?
    } else {
        parsed
    };
    wire::check(ctx, &uri, &database, creds.ca_cert).await
}

fn delete_repeat_safety(inputs: &Value) -> RepeatSafety {
    if inputs.get("deleteMany").and_then(Value::as_bool) == Some(true) {
        RepeatSafety::Idempotent
    } else {
        RepeatSafety::Unsafe
    }
}

fn req_str<'a>(inputs: &'a Value, key: &str) -> Result<&'a str, ConnectorError> {
    inputs
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ConnectorError::plain("", "mongodb", format!("Missing required input: {key}")))
}

fn run_find<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = read_creds(ctx)?;
        let collection = req_str(ctx.inputs, "collection")?;
        let filter_val = ctx.inputs.get("filter").cloned().unwrap_or_else(|| json!({}));
        let limit = ctx.inputs.get("limit").and_then(super::js_whole_i64).unwrap_or(20);
        let skip = ctx.inputs.get("skip").and_then(super::js_whole_i64).unwrap_or(0);
        let (uri, database) = prepare_uri(ctx, &creds, true).await?;
        let filter_bson = from_extended_json(&filter_val)?;
        let (output, _lease) = wire::find_documents(
            ctx,
            &uri,
            &database,
            collection,
            filter_bson,
            limit,
            skip,
            creds.ca_cert,
            wire::QUERY_DEADLINE_MS,
        )
        .await?;
        Ok(output)
    })
}

fn run_insert<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = read_creds(ctx)?;
        let collection = req_str(ctx.inputs, "collection")?;
        let doc_val = ctx
            .inputs
            .get("document")
            .ok_or_else(|| ConnectorError::plain("", "mongodb", "Missing required input: document"))?;
        let (uri, database) = prepare_uri(ctx, &creds, false).await?;
        let doc_bson = from_extended_json(doc_val)?;
        let BsonValue::Document(fields) = doc_bson else {
            return Err(ConnectorError::plain("", "mongodb", "document must be an object"));
        };
        let (inserted_id, acknowledged) =
            wire::insert_document(ctx, &uri, &database, collection, fields, creds.ca_cert).await?;
        Ok(json!({ "insertedId": inserted_id, "acknowledged": acknowledged }))
    })
}

fn run_update<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = read_creds(ctx)?;
        let collection = req_str(ctx.inputs, "collection")?;
        let filter_val = ctx
            .inputs
            .get("filter")
            .ok_or_else(|| ConnectorError::plain("", "mongodb", "Missing required input: filter"))?;
        let update_val = ctx
            .inputs
            .get("update")
            .ok_or_else(|| ConnectorError::plain("", "mongodb", "Missing required input: update"))?;
        let update_many = ctx.inputs.get("updateMany").and_then(Value::as_bool).unwrap_or(false);
        let (uri, database) = prepare_uri(ctx, &creds, false).await?;
        let filter_bson = from_extended_json(filter_val)?;
        let update_bson = from_extended_json(update_val)?;
        let (matched, modified, acknowledged) = wire::update_documents(
            ctx,
            &uri,
            &database,
            collection,
            filter_bson,
            update_bson,
            update_many,
            creds.ca_cert,
        )
        .await?;
        Ok(json!({
            "matchedCount": matched,
            "modifiedCount": modified,
            "acknowledged": acknowledged
        }))
    })
}

fn run_delete<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = read_creds(ctx)?;
        let collection = req_str(ctx.inputs, "collection")?;
        let filter_val = ctx
            .inputs
            .get("filter")
            .ok_or_else(|| ConnectorError::plain("", "mongodb", "Missing required input: filter"))?;
        let delete_many = ctx.inputs.get("deleteMany").and_then(Value::as_bool).unwrap_or(false);
        let (uri, database) = prepare_uri(ctx, &creds, false).await?;
        let filter_bson = from_extended_json(filter_val)?;
        let (deleted, acknowledged) = wire::delete_documents(
            ctx,
            &uri,
            &database,
            collection,
            filter_bson,
            delete_many,
            creds.ca_cert,
        )
        .await?;
        Ok(json!({
            "deletedCount": deleted,
            "acknowledged": acknowledged
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        ConnectorStepEntry {
            component_id: "mongodb.find-documents",
            version: 3,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::ReadOnly),
            event_filter: None,
            runner: ConnectorRunner::Native(run_find),
        },
        ConnectorStepEntry {
            component_id: "mongodb.insert-document",
            version: 3,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Unsafe),
            event_filter: None,
            runner: ConnectorRunner::Native(run_insert),
        },
        ConnectorStepEntry {
            component_id: "mongodb.update-documents",
            version: 4,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Static(RepeatSafety::Unsafe),
            event_filter: None,
            runner: ConnectorRunner::Native(run_update),
        },
        ConnectorStepEntry {
            component_id: "mongodb.delete-documents",
            version: 4,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(delete_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(run_delete),
        },
    ]
}
