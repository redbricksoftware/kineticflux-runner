//! Group G10: Qualtrics (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g10::common::{
    list_in_owned, opt_clone_or_null, path_seg_js,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, req_str_input,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    assert_connector_subdomain, standard_g9_error,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "qualtrics";
const NAME: &str = "Qualtrics";

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)X-API-TOKEN:\s*[^\s,]+").unwrap())
        .replace_all(s, "X-API-TOKEN: [REDACTED]")
        .into_owned()
}

fn qt_base(datacenter_id: &str) -> Result<String, ConnectorError> {
    let dc = assert_connector_subdomain(datacenter_id, "datacenterId")?;
    Ok(format!("https://{dc}.qualtrics.com/API/v3"))
}

async fn qt_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base = qt_base(cred_str(conn, "datacenterId"))?;
    let auth = [ConnectorAuth::header("X-API-TOKEN", cred_str(conn, "apiToken"))];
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
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| prop(d, "meta"))
            .and_then(|m| prop(m, "error"))
            .and_then(|e| non_empty_str(prop(e, "errorMessage")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Qualtrics API error: HTTP {}", reply.status));
        let _ = redact;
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
        let base = qt_base(cred_str(conn, "datacenterId"))?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("X-API-TOKEN".to_string(), cred_str(conn, "apiToken").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_list_surveys<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut surveys = Vec::new();
        let mut query: Option<String> = None;
        let mut truncated = false;
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let path = match &query {
                Some(q) => format!("/surveys{q}"),
                None => "/surveys".to_string(),
            };
            let data = qt_get(ctx, &path).await?;
            if data.is_null() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Cannot destructure property 'result' of '(intermediate value)' as it is undefined.",
                ));
            }
            let result = prop(&data, "result");
            let items = list_in_owned(VENDOR, NAME, result.and_then(|r| prop(r, "elements")))?;
            let remaining = 10_000usize.saturating_sub(surveys.len());
            if items.len() > remaining {
                surveys.extend(items.into_iter().take(remaining));
                truncated = true;
                break;
            }
            surveys.extend(items);
            let next_raw = result
                .and_then(|r| prop(r, "nextPage"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let Some(next) = next_raw else {
                break;
            };
            if surveys.len() >= 10_000 {
                truncated = true;
                break;
            }
            let next_q = url::Url::parse("https://qualtrics.com")
                .ok()
                .and_then(|b| b.join(next).ok())
                .and_then(|u| u.query().map(|q| format!("?{q}")))
                .unwrap_or_default();
            if next_q.is_empty() {
                break;
            }
            if !seen.insert(next_q.clone()) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "The answer names a page that was already read as the next page. Reading on would never end, so the step stopped.",
                ));
            }
            query = Some(next_q);
        }
        let count = surveys.len();
        Ok(json!({ "surveys": surveys, "count": count, "truncated": truncated }))
    })
}

fn run_get_survey<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sid = path_seg_js(VENDOR, "surveyId", req_str_input(ctx, "surveyId"))?;
        let data = qt_get(ctx, &format!("/surveys/{sid}")).await?;
        if data.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'result')",
            ));
        }
        let survey = prop(&data, "result").cloned().unwrap_or_else(|| json!({}));
        found_id(VENDOR, NAME, prop(&survey, "id"))?;
        let q_count = prop(&survey, "questions")
            .and_then(Value::as_object)
            .map(|m| m.len())
            .unwrap_or(0);
        Ok(json!({
            "id": opt_clone_or_null(prop(&survey, "id")),
            "name": opt_clone_or_null(prop(&survey, "name")),
            "ownerId": opt_clone_or_null(prop(&survey, "ownerId")),
            "organizationId": opt_clone_or_null(prop(&survey, "organizationId")),
            "isActive": opt_clone_or_null(prop(&survey, "isActive")),
            "lastModified": opt_clone_or_null(prop(&survey, "lastModified")),
            "creationDate": opt_clone_or_null(prop(&survey, "creationDate")),
            "questionCount": q_count,
        }))
    })
}

fn run_list_questions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sid = path_seg_js(VENDOR, "surveyId", req_str_input(ctx, "surveyId"))?;
        let data = qt_get(ctx, &format!("/survey-definitions/{sid}/questions")).await?;
        if data.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'result')",
            ));
        }
        let questions = list_in_owned(
            VENDOR,
            NAME,
            prop(&data, "result").and_then(|r| prop(r, "elements")),
        )?;
        let count = questions.len();
        Ok(json!({ "questions": questions, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("qualtrics.qualtrics_api_request", 1, run_api_request),
        action_entry("qualtrics.qualtrics_get_survey", 1, RepeatSafety::ReadOnly, run_get_survey),
        action_entry("qualtrics.qualtrics_list_questions", 1, RepeatSafety::ReadOnly, run_list_questions),
        action_entry("qualtrics.qualtrics_list_surveys", 2, RepeatSafety::ReadOnly, run_list_surveys),
    ]
}
