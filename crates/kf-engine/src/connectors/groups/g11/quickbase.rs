//! Group G11: Quickbase (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::unreadable_answer_with_only_reads;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, opt_i64_input, req_str_input,
    unreadable_answer,
};
use crate::connectors::groups::g6a::common::normalize_js_numbers;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::standard_g9_error;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "quickbase";
const NAME: &str = "Quickbase";
const BASE: &str = "https://api.quickbase.com/v1";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)QB-USER-TOKEN\s+\S+").unwrap())
        .replace_all(s, "QB-USER-TOKEN [REDACTED]");
    RE2.get_or_init(|| Regex::new(r"(?i)userToken[=:]\s*\S+").unwrap())
        .replace_all(&s1, "userToken=[REDACTED]")
        .into_owned()
}

fn has_record_id_field3(rec: &Value) -> bool {
    let Some(f3) = prop(rec, "3").and_then(|v| prop(v, "value")) else {
        return false;
    };
    match f3 {
        Value::Number(n) => n.as_f64().is_some_and(f64::is_finite),
        Value::String(s) => !crate::input_schema::js_trim(s).is_empty(),
        _ => false,
    }
}

fn parse_records_json(raw: &str) -> Result<Vec<Value>, ConnectorError> {
    let mut val: Value = serde_json::from_str(raw).map_err(|_| {
        ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Record Data must be valid JSON. Provide an array of field-value objects.",
        )
    })?;
    normalize_js_numbers(&mut val);
    Ok(match val {
        Value::Array(arr) => arr,
        other => vec![other],
    })
}

fn update_repeat_safety(inputs: &Value) -> RepeatSafety {
    let Some(raw) = inputs.get("recordData").and_then(Value::as_str) else {
        return RepeatSafety::Unsafe;
    };
    let Ok(records) = parse_records_json(raw) else {
        return RepeatSafety::Unsafe;
    };
    if !records.is_empty() && records.iter().all(has_record_id_field3) {
        RepeatSafety::Idempotent
    } else {
        RepeatSafety::Unsafe
    }
}

async fn qb_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    only_reads: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [
        ConnectorAuth::raw_authorization(format!("QB-USER-TOKEN {}", cred_str(conn, "userToken"))),
        ConnectorAuth::header("QB-Realm-Hostname", cred_str(conn, "realmHostname")),
    ];
    let writes = method != "GET";
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes && !only_reads,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "description")).or_else(|| non_empty_str(prop(d, "message"))))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Quickbase API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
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
    if val.is_null() && writes && !only_reads {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, true, false, empty));
    }
    Ok(val)
}

fn assert_all_written(result: &Value) -> Result<&Value, ConnectorError> {
    let Some(metadata) = prop(result, "metadata") else {
        return Err(unreadable_answer(VENDOR, NAME, true, false));
    };
    if let Some(line_errs) = prop(metadata, "lineErrors").and_then(Value::as_object) {
        if !line_errs.is_empty() {
            let entries: Vec<String> = line_errs
                .iter()
                .take(20)
                .map(|(line, errs)| {
                    let joined = match errs {
                        Value::Array(arr) => arr
                            .iter()
                            .map(|e| match e {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            })
                            .collect::<Vec<_>>()
                            .join(", "),
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    let cut: String = joined.chars().take(200).collect();
                    format!("record {line} ({cut})")
                })
                .collect();
            let mut written = Vec::new();
            for key in ["createdRecordIds", "updatedRecordIds", "unchangedRecordIds"] {
                if let Some(arr) = prop(metadata, key).and_then(Value::as_array) {
                    for id in arr {
                        written.push(match id {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        });
                    }
                }
            }
            let tail = if written.is_empty() {
                "None was written.".to_string()
            } else {
                let first20: Vec<&str> = written.iter().take(20).map(String::as_str).collect();
                format!(
                    "The others are written, with the record IDs {}: do not send them again.",
                    first20.join(", ")
                )
            };
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!(
                    "Quickbase refused {} of the records: {}. {tail}",
                    line_errs.len(),
                    entries.join("; ")
                ),
            ));
        }
    }
    Ok(metadata)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![
                (
                    "Authorization".to_string(),
                    format!("QB-USER-TOKEN {}", cred_str(conn, "userToken")),
                ),
                (
                    "QB-Realm-Hostname".to_string(),
                    cred_str(conn, "realmHostname").to_string(),
                ),
            ],
            Vec::new(),
        )
        .await
    })
}

fn run_add_record<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let records = parse_records_json(req_str_input(ctx, "recordData"))?;
        let body = json!({
            "to": req_str_input(ctx, "tableId"),
            "data": records,
        });
        let result = qb_req(ctx, "POST", "/records", Some(&body), false).await?;
        if result.is_null() {
            return Err(unreadable_answer(VENDOR, NAME, true, false));
        }
        let metadata = assert_all_written(&result)?;
        let created = prop(metadata, "createdRecordIds")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(json!({ "createdRecordIds": created, "metadata": metadata }))
    })
}

fn run_update_record<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let records = parse_records_json(req_str_input(ctx, "recordData"))?;
        for (idx, rec) in records.iter().enumerate() {
            if !has_record_id_field3(rec) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!(
                        "Record {} of Record Data has no record ID (field 3), so Quickbase would create a new record. Nothing was sent. Use Add Record to create one.",
                        idx + 1
                    ),
                ));
            }
        }
        let body = json!({
            "to": req_str_input(ctx, "tableId"),
            "data": records,
        });
        let result = qb_req(ctx, "POST", "/records", Some(&body), false).await?;
        if result.is_null() {
            return Err(unreadable_answer(VENDOR, NAME, true, false));
        }
        let metadata = assert_all_written(&result)?;
        let updated = prop(metadata, "updatedRecordIds")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(json!({ "updatedRecordIds": updated, "metadata": metadata }))
    })
}

fn run_list_fields<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let tid = req_str_input(ctx, "tableId");
        let path = format!("/fields?{}", build_query(&[("tableId", tid.to_string())]));
        let result = qb_req(ctx, "GET", &path, None, true).await?;
        let Some(fields) = result.as_array() else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        Ok(json!({ "fields": fields, "count": fields.len() }))
    })
}

fn run_query_records<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("from".to_string(), json!(req_str_input(ctx, "tableId")));
        if let Some(w) = ctx
            .inputs
            .get("where")
            .and_then(Value::as_str)
            .filter(|s| !crate::input_schema::js_trim(s).is_empty())
        {
            body.insert("where".to_string(), json!(w));
        }
        if let Some(lim) = opt_i64_input(ctx, "limit") {
            body.insert("options".to_string(), json!({ "top": lim }));
        }
        let result = qb_req(ctx, "POST", "/records/query", Some(&Value::Object(body)), true).await?;
        let Some(records) = prop(&result, "data") else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        let Some(metadata) = prop(&result, "metadata") else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        let Some(total) = prop(metadata, "totalRecords") else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        let Some(num) = prop(metadata, "numRecords") else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        Ok(json!({
            "records": records,
            "totalRecords": total,
            "numRecords": num,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("quickbase.quickbase_api_request", 1, run_api_request),
        action_entry("quickbase.quickbase_add_record", 2, RepeatSafety::Unsafe, run_add_record),
        action_entry("quickbase.quickbase_list_fields", 1, RepeatSafety::ReadOnly, run_list_fields),
        action_entry("quickbase.quickbase_query_records", 1, RepeatSafety::ReadOnly, run_query_records),
        ConnectorStepEntry {
            component_id: "quickbase.quickbase_update_record",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(update_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(run_update_record),
        },
    ]
}
