//! Group G9: Qualaroo (4 actions).

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, list_in, opt_i64_input, path_seg, req_str_input,
    unreadable_answer,
};
use crate::connectors::groups::g6a::common::js_as_record;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    as_obj_or_empty, basic_auth, basic_auth_header, standard_g9_error,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "qualaroo";
const NAME: &str = "Qualaroo";
const SURVEYS_BASE: &str = "https://app.qualaroo.com/api/v1";
const RESPONSES_BASE: &str = "https://api.qualaroo.com/api/v1";

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Basic [REDACTED]")
        .into_owned()
}

async fn qual_get(ctx: &ConnectorContext<'_>, base: &str, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [basic_auth(cred_str(conn, "apiKey"), cred_str(conn, "userToken"))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{base}{path}"),
        "GET",
        &auth,
        &[],
        Some("application/json"),
        None,
        None,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        // Matches Node `qualaroo.errors.ts`: uses `e.message` only (does not read `data.message`).
        let msg = redact(&format!("Qualaroo API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            msg,
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, false, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let hdr = basic_auth_header(cred_str(conn, "apiKey"), cred_str(conn, "userToken"));
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            SURVEYS_BASE,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_list_surveys<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data = qual_get(ctx, SURVEYS_BASE, "/nudges").await?;
        let items = if data.is_array() {
            data.as_array().map(Vec::as_slice).unwrap_or(&[])
        } else {
            list_in(VENDOR, NAME, prop(&data, "nudges"))?
        };
        let mut surveys = Vec::with_capacity(items.len());
        for s in items {
            if s.is_null() {
                return Err(unreadable_answer(VENDOR, NAME, false, false));
            }
            surveys.push(json!({
                "id": prop(s, "id").filter(|v| v.is_number()).cloned().unwrap_or(Value::Null),
                "name": prop(s, "name").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "active": prop(s, "active").filter(|v| v.is_boolean()).cloned().unwrap_or(Value::Null),
                "created_at": prop(s, "created_at").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
            }));
        }
        let total = surveys.len();
        Ok(json!({ "surveys": surveys, "total": total }))
    })
}

fn run_get_survey<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sid = path_seg(VENDOR, "surveyId", req_str_input(ctx, "surveyId"))?;
        let data = qual_get(ctx, SURVEYS_BASE, &format!("/nudges/{sid}")).await?;
        let detail = as_obj_or_empty(Some(&data));
        found_id(VENDOR, NAME, prop(&detail, "id"))?;
        let questions = prop(&detail, "questions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let settings = as_obj_or_empty(prop(&detail, "settings"));
        Ok(json!({
            "id": prop(&detail, "id").filter(|v| v.is_number()).cloned().unwrap_or(Value::Null),
            "name": prop(&detail, "name").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
            "active": prop(&detail, "active").filter(|v| v.is_boolean()).cloned().unwrap_or(Value::Null),
            "created_at": prop(&detail, "created_at").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
            "questions": questions,
            "settings": settings,
            "raw": detail,
        }))
    })
}

fn run_list_responses<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sid = path_seg(VENDOR, "surveyId", req_str_input(ctx, "surveyId"))?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(10_000).max(1) as usize;
        let page_size = limit.min(500);
        let mut collected = Vec::new();
        let mut seen_offsets = HashSet::new();
        let mut offset = 0usize;
        let mut truncated = false;
        for _ in 0..200 {
            if !seen_offsets.insert(offset) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "The answer names a page that was already read as the next page. Reading on would never end, so the step stopped.",
                ));
            }
            let data = qual_get(
                ctx,
                RESPONSES_BASE,
                &format!("/nudges/{sid}/responses.json?limit={page_size}&offset={offset}"),
            )
            .await?;
            let items = if data.is_array() {
                data.as_array().map(Vec::as_slice).unwrap_or(&[])
            } else {
                list_in(VENDOR, NAME, prop(&data, "responses"))?
            };
            let got = items.len();
            for item in items {
                if collected.len() >= limit {
                    truncated = true;
                    break;
                }
                let r = js_as_record(item);
                let answers: Vec<Value> = match prop(&r, "answered_questions") {
                    Some(Value::Object(m)) => m.values().map(|a| as_obj_or_empty(Some(a))).collect(),
                    _ => Vec::new(),
                };
                let id_val = prop(&r, "id")
                    .filter(|v| v.is_number() || v.is_string())
                    .cloned()
                    .unwrap_or(Value::Null);
                let created_at = prop(&r, "time")
                    .filter(|v| v.is_string())
                    .cloned()
                    .unwrap_or(Value::Null);
                collected.push(json!({
                    "id": id_val,
                    "answers": answers,
                    "created_at": created_at,
                    "raw": r,
                }));
            }
            if collected.len() >= limit {
                if got == page_size {
                    truncated = true;
                }
                break;
            }
            if got < page_size {
                break;
            }
            offset += got;
        }
        let total = collected.len();
        Ok(json!({ "responses": collected, "total": total, "truncated": truncated }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("qualaroo.qualaroo_api_request", 1, run_api_request),
        action_entry("qualaroo.qualaroo_list_surveys", 1, RepeatSafety::ReadOnly, run_list_surveys),
        action_entry("qualaroo.qualaroo_get_survey", 1, RepeatSafety::ReadOnly, run_get_survey),
        action_entry("qualaroo.qualaroo_list_responses", 2, RepeatSafety::ReadOnly, run_list_responses),
    ]
}
