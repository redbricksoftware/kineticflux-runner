//! Group G10: Treasure Data (4 actions).

use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g10::common::{
    list_in_owned, opt_clone_or_null, path_seg_js, unreadable_answer_with_only_reads,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, req_str_input, written_id,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::standard_g9_error;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::repeat_safety::{repeat_safety_of_sql, RepeatSafety};

const VENDOR: &str = "treasuredata";
const NAME: &str = "Treasure Data";

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)TD1\s+[^\s\x22']+").unwrap())
        .replace_all(s, "TD1 [REDACTED]")
        .into_owned()
}

pub fn td_base(region: Option<&str>) -> Result<String, ConnectorError> {
    let r = region.filter(|s| !s.is_empty()).unwrap_or("us");
    let host = match r {
        "us" => "api.treasuredata.com",
        "eu" => "api.eu01.treasuredata.com",
        "jp" => "api.treasuredata.co.jp",
        "kr" => "api.ap02.treasuredata.com",
        other => {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Treasure Data has no region \"{other}\". Use us, eu, jp or kr."),
            ));
        }
    };
    Ok(format!("https://{host}/v3"))
}

fn sql_repeat_safety(inputs: &Value) -> RepeatSafety {
    let q = inputs.get("query").and_then(Value::as_str).unwrap_or("");
    repeat_safety_of_sql(q)
}

async fn td_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    form_body: Option<String>,
    writes: bool,
    only_reads: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base = td_base(conn.creds.get("region").and_then(Value::as_str))?;
    let auth = [ConnectorAuth::raw_authorization(format!(
        "TD1 {}",
        cred_str(conn, "apiKey")
    ))];
    let (extra_hdrs, raw_body) = match form_body {
        Some(fb) => (
            vec![("content-type", "application/x-www-form-urlencoded")],
            Some(Bytes::from(fb.into_bytes())),
        ),
        None => (Vec::new(), None),
    };
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{base}{path}"),
        method,
        &auth,
        &extra_hdrs,
        Some("application/json"),
        None,
        raw_body,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        writes && !only_reads,
    )
    .await?;
    if reply.status >= 400 {
        // Treasure Data error mapper does NOT read response.data.message.
        let msg = redact(&format!("Treasure Data API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            msg,
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            false,
            None,
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Ok(Value::Null);
    }
    let empty = crate::input_schema::js_trim(&reply.text).is_empty();
    let Some(val) = reply.json else {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, writes, only_reads, empty));
    };
    if val.is_null() && writes {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, true, only_reads, empty));
    }
    Ok(val)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = td_base(conn.creds.get("region").and_then(Value::as_str))?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("TD1 {}", cred_str(conn, "apiKey")))],
            Vec::new(),
        )
        .await
    })
}

fn run_list_databases<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let result = td_req(ctx, "GET", "/database/list", None, false, true).await?;
        if result.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'databases')",
            ));
        }
        let databases = list_in_owned(VENDOR, NAME, prop(&result, "databases"))?;
        let count = databases.len();
        Ok(json!({ "databases": databases, "count": count }))
    })
}

fn run_list_tables<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let db = path_seg_js(VENDOR, "databaseName", req_str_input(ctx, "databaseName"))?;
        let result = td_req(ctx, "GET", &format!("/table/list/{db}"), None, false, true).await?;
        if result.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'tables')",
            ));
        }
        let tables = list_in_owned(VENDOR, NAME, prop(&result, "tables"))?;
        let count = tables.len();
        Ok(json!({ "tables": tables, "count": count }))
    })
}

fn run_run_query<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let db = path_seg_js(VENDOR, "databaseName", req_str_input(ctx, "databaseName"))?;
        let q = req_str_input(ctx, "query");
        let only_reads = repeat_safety_of_sql(q) == RepeatSafety::ReadOnly;
        let form = build_query(&[("query", q.to_string())]);
        let result = td_req(ctx, "POST", &format!("/job/issue/hive/{db}"), Some(form), true, only_reads).await?;
        if result.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'job_id')",
            ));
        }
        let job_id = if only_reads {
            crate::connectors::groups::g2::common::found_id(VENDOR, NAME, prop(&result, "job_id"))?
        } else {
            written_id(VENDOR, NAME, prop(&result, "job_id"))?
        };
        Ok(json!({
            "jobId": job_id,
            "type": opt_clone_or_null(prop(&result, "type")),
            "status": opt_clone_or_null(prop(&result, "status")),
            "database": opt_clone_or_null(prop(&result, "database")),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("treasuredata.treasuredata_api_request", 1, run_api_request),
        action_entry("treasuredata.treasuredata_list_databases", 1, RepeatSafety::ReadOnly, run_list_databases),
        action_entry("treasuredata.treasuredata_list_tables", 1, RepeatSafety::ReadOnly, run_list_tables),
        ConnectorStepEntry {
            component_id: "treasuredata.treasuredata_run_query",
            version: 1,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(sql_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(run_run_query),
        },
    ]
}
