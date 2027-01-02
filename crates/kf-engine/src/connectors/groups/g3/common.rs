//! Shared helpers for G3 flagship everyday SaaS connectors.

use std::collections::HashMap;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{cred_str, req_str_input};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::http_guard::{guarded_fetch, HttpGuardError};
use crate::repeat_safety::RepeatSafety;

pub fn dynamic_entry(
    component_id: &'static str,
    version: u64,
    safety_fn: fn(&Value) -> RepeatSafety,
    f: for<'a> fn(&'a ConnectorContext<'a>) -> BoxConnectorFuture<'a>,
) -> ConnectorStepEntry {
    ConnectorStepEntry {
        component_id,
        version,
        kind: ConnectorKind::Action,
        repeat_safety: RepeatSafetyRule::Dynamic(safety_fn),
        event_filter: None,
        runner: ConnectorRunner::Native(f),
    }
}

pub fn basic_auth(username: &str, password: &str) -> ConnectorAuth {
    ConnectorAuth::raw_authorization(format!("Basic {}", B64_STD.encode(format!("{username}:{password}"))))
}

pub fn pt_err_prefix(vendor: &str, status: u16, msg: &str) -> String {
    format!("{vendor} request failed ({status}): {msg}")
}

pub struct G3Reply {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: bytes::Bytes,
}

pub fn g3_str(v: Option<&Value>) -> String {
    crate::connectors::object_access::str_val(v, "")
}

pub fn g3_arr<'a>(v: Option<&'a Value>) -> Option<&'a Vec<Value>> {
    v.and_then(Value::as_array)
}

pub fn g3_transport_err(vendor: &str, err: HttpGuardError, writes: bool) -> ConnectorError {
    crate::connectors::groups::g2::common::classify_transport_err(vendor, &err, writes)
}

/// Issue a guarded HTTP request for G3 connectors.
pub async fn send_g3_http(
    ctx: &ConnectorContext<'_>,
    method: &str,
    url: &str,
    headers: HashMap<String, String>,
    body: Option<bytes::Bytes>,
    auth: Option<&ConnectorAuth>,
) -> Result<G3Reply, HttpGuardError> {
    let mut final_headers = headers;
    let mut opts = ctx.http_opts.clone();
    opts.timeout = Duration::from_secs(30);
    opts.cancel_rx = ctx.cancel_rx.clone();
    if let Some(a) = auth {
        a.apply(&mut final_headers, &mut opts.credential_headers);
    }
    let resp = guarded_fetch(url, method, final_headers, body, &opts, ctx.witness).await?;
    Ok(G3Reply {
        status: resp.status,
        headers: resp.headers,
        body: resp.body,
    })
}

/// Port of `runner/src/connectors/_resolve.ts::resolveCreds` missing-connection & authType check.
pub fn resolve_g3_conn<'a>(
    ctx: &'a ConnectorContext<'_>,
    vendor: &str,
    expected: &[&str],
) -> Result<&'a crate::runtime_services::ResolvedConnectorCreds, ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    let Some(conn) = ctx.connection else {
        return Err(ConnectorError::plain(
            "ENGINE_VERTEX_FAILED",
            vendor,
            format!("Connector instance not found: {conn_id}"),
        ));
    };
    if !expected.iter().any(|e| *e == conn.auth_type) {
        let msg = if expected.len() == 1 {
            format!(
                "Expected authType {}, but connector instance resolved to {}",
                expected[0], conn.auth_type
            )
        } else {
            format!(
                "Expected authType to be one of [{}], but connector instance resolved to {}",
                expected.join(", "),
                conn.auth_type
            )
        };
        return Err(ConnectorError::plain("CONNECTOR_AUTH_FAILED", vendor, msg));
    }
    Ok(conn)
}

/// Port of `runner/src/connectors/_objectAccess.ts::num(v, fallback)`.
pub fn num_or(v: Option<&Value>, fallback: i64) -> i64 {
    match v {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))
            .unwrap_or(fallback),
        _ => fallback,
    }
}

pub fn json_string_or_empty(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").to_string()
}

pub fn missing_written_id(vendor: &str, name: &str) -> ConnectorError {
    let mut e = ConnectorError::plain(
        "CONNECTOR_API_ERROR",
        vendor,
        format!(
            "The answer of {name} could not be read, so the request may have been carried out. Look in {name} before you run the step again."
        ),
    );
    e.repeat_unsafe = true;
    e.retryable = false;
    e
}

pub fn missing_found_id(vendor: &str, name: &str) -> ConnectorError {
    ConnectorError::plain(
        "CONNECTOR_API_ERROR",
        vendor,
        format!(
            "The answer of {name} could not be read: it is not what {name} documents. Something between the runner and {name} may have answered instead."
        ),
    )
}

pub fn cred_nonempty<'a>(conn: &'a crate::runtime_services::ResolvedConnectorCreds, key: &str) -> &'a str {
    cred_str(conn, key)
}

pub fn js_iso_from_str_or_empty(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").to_string()
}

pub fn empty_obj() -> Value {
    json!({})
}

/// Dynamic-base-URL passthrough delegating to `connectors::passthrough::run_passthrough_dynamic`
/// for tenant-host / multi-version vendors (Confluence, Jira).
pub async fn run_dynamic_passthrough(
    ctx: &ConnectorContext<'_>,
    vendor: &str,
    display_name: &str,
    base_url: &str,
    default_headers: &[(&str, &str)],
    auth: &ConnectorAuth,
) -> Result<Value, ConnectorError> {
    let mut auth_hdr_map = HashMap::new();
    let mut cred_hdr_map = HashMap::new();
    auth.apply(&mut auth_hdr_map, &mut cred_hdr_map);
    let auth_headers: Vec<(String, String)> = auth_hdr_map.into_iter().collect();
    crate::connectors::passthrough::run_passthrough_dynamic(
        ctx,
        vendor,
        display_name,
        base_url,
        default_headers,
        None,
        auth_headers,
        Vec::new(),
    )
    .await
}
