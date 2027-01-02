//! SurveyMonkey connector (G7, 4 steps).
//! Port of `runner/src/connectors/surveymonkey/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, list_in,
    opt_i64_input, path_seg, req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::groups::g6a::common::{f64_to_json, js_num_val, redact_basic_bearer};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{num_val, prop, str_val};
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "surveymonkey";
const NAME: &str = "SurveyMonkey";
const BASE: &str = "https://api.surveymonkey.com/v3";
const TIMEOUT_MS: u64 = 30_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> super::PtAuthResult {
    let token = cred_str(conn, "accessToken");
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {token}"))],
        vec![],
    ))
}

const SM_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "SurveyMonkey API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

async fn sm_get(
    ctx: &ConnectorContext<'_>,
    token: &str,
    path: &str,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE,
        "GET",
        path,
        &auth,
        &[],
        None,
        TIMEOUT_MS,
        false,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = format!("SurveyMonkey API error: HTTP {}", reply.status);
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_basic_bearer),
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&SM_PT, ctx).await })
}

fn list_surveys<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(50);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let qs = build_query(&[
            ("per_page", per_page.to_string()),
            ("page", page.to_string()),
            ("include", "date_created".to_string()),
        ]);
        let data = sm_get(ctx, token, &format!("/surveys?{qs}")).await?;
        let surveys: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "data"))?
            .iter()
            .map(|s| {
                json!({
                    "id": str_val(prop(s, "id"), ""),
                    "title": str_val(prop(s, "title"), ""),
                    "createdAt": str_val(prop(s, "date_created"), ""),
                })
            })
            .collect();
        let total = f64_to_json(num_val(prop(&data, "total"), surveys.len() as f64));
        Ok(json!({ "surveys": surveys, "total": total }))
    })
}

fn get_survey_details<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let sid = req_str_input(ctx, "surveyId");
        let seg = path_seg(VENDOR, "surveyId", sid)?;
        let data = sm_get(ctx, token, &format!("/surveys/{seg}/details")).await?;
        let id = str_val(prop(&data, "id"), "");
        found_id(VENDOR, NAME, Some(&Value::String(id.clone())))?;
        Ok(json!({
            "id": id,
            "title": str_val(prop(&data, "title"), ""),
            "questionCount": js_num_val(prop(&data, "question_count")),
            "pageCount": js_num_val(prop(&data, "page_count")),
            "createdAt": str_val(prop(&data, "date_created"), ""),
        }))
    })
}

fn list_responses<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let sid = req_str_input(ctx, "surveyId");
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(50);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let seg = path_seg(VENDOR, "surveyId", sid)?;
        let qs = build_query(&[
            ("per_page", per_page.to_string()),
            ("page", page.to_string()),
        ]);
        let data = sm_get(ctx, token, &format!("/surveys/{seg}/responses/bulk?{qs}")).await?;
        let responses: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "data"))?
            .iter()
            .map(|r| {
                json!({
                    "id": str_val(prop(r, "id"), ""),
                    "totalTime": js_num_val(prop(r, "total_time")),
                    "dateCreated": str_val(prop(r, "date_created"), ""),
                    "responseStatus": str_val(prop(r, "response_status"), ""),
                })
            })
            .collect();
        let total = f64_to_json(num_val(prop(&data, "total"), responses.len() as f64));
        Ok(json!({ "responses": responses, "total": total }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("surveymonkey.surveymonkey_api_request", 1, api_request),
        action_entry("surveymonkey.surveymonkey_list_surveys", 1, RepeatSafety::ReadOnly, list_surveys),
        action_entry("surveymonkey.surveymonkey_get_survey_details", 1, RepeatSafety::ReadOnly, get_survey_details),
        action_entry("surveymonkey.surveymonkey_list_responses", 1, RepeatSafety::ReadOnly, list_responses),
    ]
}
