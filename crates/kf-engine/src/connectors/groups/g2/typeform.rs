//! Typeform G2 actions (4 steps; webhook trigger is in G1).

use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw, found_id, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, as_record, num_val, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "typeform";
const BASE_URL: &str = "https://api.typeform.com";
const TIMEOUT_MS: u64 = 300_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "apiKey")))],
        Vec::new(),
    ))
}

static TYPEFORM_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Typeform API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

fn num_json(v: Option<&Value>, fallback: usize) -> Value {
    let f = num_val(v, fallback as f64);
    if f.fract() == 0.0 && f >= (i64::MIN as f64) && f <= (i64::MAX as f64) {
        json!(f as i64)
    } else {
        json!(f)
    }
}

async fn tf_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::Bearer(cred_str(conn, "apiKey").to_string())];
    let reply = fetch_raw(
        VENDOR,
        ctx,
        BASE_URL,
        "GET",
        path,
        &auth,
        &[],
        None,
        TIMEOUT_MS,
        false,
    )
    .await?;
    if reply.status < 200 || reply.status >= 300 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|j| prop(j, "description"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("Typeform API error: HTTP {}", reply.status));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact),
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    reply.json.ok_or_else(|| {
        unreadable_answer(VENDOR, "Typeform", false, reply.raw_body.is_empty())
    })
}

fn run_get_form<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = path_seg(VENDOR, "formId", req_str_input(ctx, "formId"))?;
        let data = tf_get(ctx, &format!("/forms/{id}")).await?;
        let form_id = str_val(prop(&data, "id"), "");
        found_id(VENDOR, "Typeform", Some(&Value::String(form_id.clone())))?;
        let fields: Vec<Value> = prop(&data, "fields")
            .map(as_array)
            .unwrap_or(&[])
            .iter()
            .map(|f| {
                let mut m = Map::new();
                m.insert("id".to_string(), json!(str_val(prop(f, "id"), "")));
                m.insert("title".to_string(), json!(str_val(prop(f, "title"), "")));
                m.insert("type".to_string(), json!(str_val(prop(f, "type"), "")));
                m.insert("ref".to_string(), json!(str_val(prop(f, "ref"), "")));
                if let Some(p @ Value::Object(_)) = prop(f, "properties") {
                    m.insert("properties".to_string(), p.clone());
                }
                Value::Object(m)
            })
            .collect();
        Ok(json!({
            "id": form_id,
            "title": str_val(prop(&data, "title"), ""),
            "fields": fields,
            "createdAt": str_val(prop(&data, "created_at"), ""),
            "updatedAt": str_val(prop(&data, "last_updated_at"), ""),
        }))
    })
}

fn run_list_forms<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(10);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let qs = build_query(&[
            ("page_size", page_size.to_string()),
            ("page", page.to_string()),
        ]);
        let data = tf_get(ctx, &format!("/forms?{qs}")).await?;
        let items = list_in(VENDOR, "Typeform", prop(&data, "items"))?;
        let forms: Vec<Value> = items
            .iter()
            .map(|f| {
                json!({
                    "id": str_val(prop(f, "id"), ""),
                    "title": str_val(prop(f, "title"), ""),
                    "lastUpdatedAt": str_val(prop(f, "last_updated_at"), ""),
                    "createdAt": str_val(prop(f, "created_at"), ""),
                    "type": str_val(prop(f, "type"), ""),
                    "selfLink": str_val(prop(f, "_links").and_then(|l| prop(l, "display")), ""),
                })
            })
            .collect();
        let total = num_json(prop(&data, "total_items"), forms.len());
        let page_count = num_json(prop(&data, "page_count"), 1);
        Ok(json!({
            "forms": forms,
            "totalItems": total,
            "pageCount": page_count,
        }))
    })
}

fn run_list_responses<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = path_seg(VENDOR, "formId", req_str_input(ctx, "formId"))?;
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(25);
        let mut pairs = vec![("page_size", page_size.to_string())];
        if let Some(b) = opt_str_input(ctx, "before").filter(|s| !s.is_empty()) {
            pairs.push(("before", b.to_string()));
        }
        let qs = build_query(&pairs);
        let data = tf_get(ctx, &format!("/forms/{id}/responses?{qs}")).await?;
        let items = list_in(VENDOR, "Typeform", prop(&data, "items"))?;
        let responses: Vec<Value> = items
            .iter()
            .map(|r| {
                let mut m = as_record(r).clone();
                m.insert("response_id".to_string(), json!(str_val(m.get("response_id"), "")));
                m.insert("token".to_string(), json!(str_val(m.get("token"), "")));
                m.insert("submitted_at".to_string(), json!(str_val(m.get("submitted_at"), "")));
                m.insert("landed_at".to_string(), json!(str_val(m.get("landed_at"), "")));
                let answers = Value::Array(m.get("answers").map(as_array).unwrap_or(&[]).to_vec());
                m.insert("answers".to_string(), answers);
                Value::Object(m)
            })
            .collect();
        let total = num_json(prop(&data, "total_items"), responses.len());
        Ok(json!({ "responses": responses, "totalItems": total }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&TYPEFORM_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("typeform.typeform_api_request", 1, run_api_request),
        action_entry("typeform.typeform_get_form", 1, RepeatSafety::ReadOnly, run_get_form),
        action_entry("typeform.typeform_list_forms", 1, RepeatSafety::ReadOnly, run_list_forms),
        action_entry("typeform.typeform_list_responses", 1, RepeatSafety::ReadOnly, run_list_responses),
    ]
}
