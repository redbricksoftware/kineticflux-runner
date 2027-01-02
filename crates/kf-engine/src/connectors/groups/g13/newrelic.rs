//! New Relic connector (G13, 4 steps).
//! Port of `runner/src/connectors/newrelic/*`.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g12::common::{build_qs, found_id_any, val_to_str, PtAuthResult};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, list_in, path_seg, req_str_input, unreadable_answer,
};
use crate::connectors::pagination::next_link;
use crate::connectors::groups::g6a::common::{fetch_url, js_as_record, js_num_val};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "newrelic";
const NAME: &str = "New Relic";
const REST_BASE: &str = "https://api.newrelic.com/v2";
const NERDGRAPH_URL: &str = "https://api.newrelic.com/graphql";
const NRQL_TIMEOUT_SECONDS: u64 = 25;
const TIMEOUT_MS: u64 = 30_000;
const MAX_APPS: usize = 5_000;

fn apply_pt_auth(conn: &ResolvedConnectorCreds, _vendor: &str) -> PtAuthResult {
    let key = cred_str(conn, "apiKey");
    Ok((vec![("Api-Key".to_string(), key.to_string())], vec![]))
}

const NEWRELIC_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "New Relic API Request",
    base_url: REST_BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_newrelic_key(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    static RE4: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)Api-Key:\s*\S+").unwrap())
        .replace_all(s, "Api-Key: [REDACTED]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"NRAK-[A-Z0-9]+").unwrap())
        .replace_all(&s1, "NRAK-[REDACTED]");
    let s3 = RE3
        .get_or_init(|| Regex::new(r"(?i)(X-Query-Key:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    RE4.get_or_init(|| Regex::new(r#"(?i)"apiKey"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s3, r#""apiKey": "[REDACTED]""#)
        .into_owned()
}

fn extract_error_msg(body: Option<&Value>, fallback: &str) -> String {
    if let Some(b) = body {
        for k in ["message", "error_description", "detail"] {
            if let Some(s) = prop(b, k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                return s.to_string();
            }
        }
        if let Some(e) = prop(b, "error") {
            if let Some(s) = prop(e, "title").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                return s.to_string();
            }
            if let Some(s) = e.as_str().filter(|s| !s.is_empty()) {
                return s.to_string();
            }
        }
    }
    fallback.to_string()
}

fn wrap_error(
    status: u16,
    body: Option<&Value>,
    raw_text: &str,
    retry_after: Option<&str>,
    now_ms: i64,
) -> ConnectorError {
    let fb = format!("New Relic API error: HTTP {status}");
    let raw_msg = extract_error_msg(body, &fb);
    let msg = redact_newrelic_key(&raw_msg);
    let (code, retryable, ra) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false, None),
        429 => (
            "CONNECTOR_RATE_LIMITED",
            true,
            parse_retry_after_ms_at(retry_after, now_ms),
        ),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", true, None),
        _ => ("CONNECTOR_API_ERROR", false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, msg);
    err.status = Some(status);
    err.retryable = retryable;
    err.retry_after_ms = ra;
    err.vendor_error = body
        .and_then(|v| serde_json::to_string(v).ok())
        .or_else(|| (!raw_text.is_empty()).then(|| raw_text.to_string()))
        .map(|s| redact_newrelic_key(&s));
    err
}

async fn nr_fetch(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    url: &str,
    method: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<(Value, Option<String>), ConnectorError> {
    let auth = [ConnectorAuth::header("api-key", api_key)];
    let reply = fetch_url(
        VENDOR,
        ctx,
        url,
        method,
        &auth,
        &[],
        body,
        None,
        TIMEOUT_MS,
        writes,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(wrap_error(
            reply.status,
            reply.json.as_ref(),
            &reply.text,
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
        ));
    }
    if reply.status == 204 {
        return Ok((json!({}), None));
    }
    let link = reply.headers.get("link").cloned();
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    }
    let parsed = reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))?;
    Ok((parsed, link))
}

fn map_app(app: &Value) -> Value {
    json!({
        "id": js_num_val(prop(app, "id")),
        "name": str_val(prop(app, "name"), ""),
        "language": str_val(prop(app, "language"), ""),
        "health_status": str_val(prop(app, "health_status"), ""),
        "reporting": prop(app, "reporting") == Some(&Value::Bool(true)),
        "last_reported_at": str_val(prop(app, "last_reported_at"), ""),
    })
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&NEWRELIC_PT, ctx).await })
}

fn get_application<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let app_id = val_to_str(ctx.inputs.get("applicationId"));
        let seg = path_seg(VENDOR, "applicationId", &app_id)?;
        let url = format!("{REST_BASE}/applications/{seg}.json");
        let (data, _) = nr_fetch(ctx, key, &url, "GET", None, false).await?;
        let app = prop(&data, "application").unwrap_or(&Value::Null);
        found_id_any(VENDOR, NAME, prop(app, "id"))?;
        Ok(json!({ "application": map_app(app) }))
    })
}

fn list_applications<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let (apps, truncated) = crate::connectors::pagination::collect_pages(MAX_APPS, |page: Option<String>| async move {
            let url = match page.as_deref() {
                Some(page) => format!("{REST_BASE}/applications.json?{}", build_qs(&[("page", page)])),
                None => format!("{REST_BASE}/applications.json"),
            };
            let (data, link) = nr_fetch(ctx, key, &url, "GET", None, false).await?;
            let items = list_in(VENDOR, NAME, prop(&data, "applications"))?.iter().map(map_app).collect();
            // Only the number: the key does not go to an address from an answer.
            let next = next_link(link.as_deref())
                .and_then(|next| url::Url::parse(REST_BASE).ok()?.join(&next).ok())
                .and_then(|url| url.query_pairs().find(|(name, _)| name == "page").map(|(_, value)| value.into_owned()));
            Ok(crate::connectors::pagination::Page { items, next })
        })
        .await?;
        Ok(json!({ "applications": apps, "truncated": truncated }))
    })
}

fn run_nrql_query<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let nrql = req_str_input(ctx, "nrql");
        let account_id = crate::input_schema::js_trim(cred_str(conn, "accountId"));
        static RE_DIGITS: OnceLock<Regex> = OnceLock::new();
        if !RE_DIGITS.get_or_init(|| Regex::new(r"^\d+$").unwrap()).is_match(account_id) {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                "The Account ID of the New Relic connection must be a number.",
            ));
        }
        let nrql_json = serde_json::to_string(nrql).unwrap_or_default();
        let query = format!(
            "{{ actor {{ account(id: {account_id}) {{ nrql(query: {nrql_json}, timeout: {NRQL_TIMEOUT_SECONDS}) {{ results }} }} }} }}"
        );
        let (answer, _) = nr_fetch(ctx, key, NERDGRAPH_URL, "POST", Some(&json!({ "query": query })), false).await?;
        let account = prop(&answer, "data")
            .and_then(|d| prop(d, "actor"))
            .and_then(|a| prop(a, "account"));
        let err_msgs: Vec<String> = prop(&answer, "errors")
            .map(as_array)
            .unwrap_or(&[])
            .iter()
            .map(|e| str_val(prop(e, "message"), ""))
            .collect();
        if !err_msgs.is_empty() || account.is_none() || account == Some(&Value::Null) {
            let raw_reason = if err_msgs.is_empty() {
                format!("no access to account {account_id}")
            } else {
                err_msgs.join("; ")
            };
            let reason = redact_newrelic_key(&raw_reason);
            let mut err = ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("New Relic refused the query: {reason}"),
            );
            err.vendor_error = Some(reason);
            return Err(err);
        }
        let acct = account.unwrap();
        let raw_results = list_in(
            VENDOR,
            NAME,
            prop(acct, "nrql").and_then(|n| prop(n, "results")),
        )?;
        let results: Vec<Value> = raw_results.iter().map(js_as_record).collect();
        Ok(json!({ "results": results }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("newrelic.newrelic_api_request", 1, api_request),
        action_entry(
            "newrelic.newrelic_get_application",
            1,
            RepeatSafety::ReadOnly,
            get_application,
        ),
        action_entry(
            "newrelic.newrelic_list_applications",
            2,
            RepeatSafety::ReadOnly,
            list_applications,
        ),
        action_entry(
            "newrelic.newrelic_run_nrql_query",
            3,
            RepeatSafety::ReadOnly,
            run_nrql_query,
        ),
    ]
}
