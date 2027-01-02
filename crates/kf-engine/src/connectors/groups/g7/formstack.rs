//! Formstack connector (G7, 4 steps).
//! Port of `runner/src/connectors/formstack/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, list_in,
    opt_bool_input, opt_i64_input, path_seg, req_str_input, standard_http_error,
    unreadable_answer,
};
use crate::connectors::groups::g6a::common::{js_as_record, js_num_val};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "formstack";
const NAME: &str = "Formstack";
const BASE: &str = "https://www.formstack.com/api/v2";
const TIMEOUT_MS: u64 = 30_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> super::PtAuthResult {
    let key = cred_str(conn, "apiKey");
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {key}"))],
        vec![],
    ))
}

const FORMSTACK_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Formstack API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_formstack(s: &str) -> String {
    let s1 = crate::connectors::groups::g6a::common::redact_basic_bearer(s);
    if let Ok(re) = regex::Regex::new(r"(?i)access_token=[^&\s]+") {
        re.replace_all(&s1, "access_token=[REDACTED]").into_owned()
    } else {
        s1
    }
}

async fn fs_get(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    path: &str,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", api_key)];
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
        let msg = reply
            .json
            .as_ref()
            .and_then(|v| {
                prop(v, "error")
                    .or_else(|| prop(v, "message"))
                    .and_then(Value::as_str)
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("Formstack API error: HTTP {}", reply.status));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_formstack),
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, false, false));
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
    Box::pin(async move { run_passthrough(&FORMSTACK_PT, ctx).await })
}

fn list_forms<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(25);
        let page = opt_i64_input(ctx, "page");
        let mut pairs = vec![("per_page", per_page.to_string())];
        if let Some(p) = page.filter(|&p| p != 0) {
            pairs.push(("page", p.to_string()));
        }
        let qs = build_query(&pairs);
        let data = fs_get(ctx, key, &format!("/form.json?{qs}")).await?;
        let forms: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "forms"))?
            .iter()
            .map(js_as_record)
            .collect();
        let total_val = js_num_val(prop(&data, "total"));
        let total_f = total_val.as_f64().unwrap_or(0.0);
        let has_more = ((page.unwrap_or(1) * per_page) as f64) < total_f;
        Ok(json!({
            "forms": forms,
            "total": total_val,
            "hasMore": has_more,
        }))
    })
}

fn get_form<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let form_id = req_str_input(ctx, "formId");
        let seg = path_seg(VENDOR, "formId", form_id)?;
        let raw = fs_get(ctx, key, &format!("/form/{seg}.json")).await?;
        let form = js_as_record(&raw);
        let id_val = prop(&form, "id");
        found_id(VENDOR, NAME, id_val)?;
        let id_out = match id_val {
            Some(Value::Null) | None => Value::Null,
            Some(Value::String(s)) => Value::String(s.clone()),
            Some(other) => Value::String(crate::connectors::groups::g6a::common::js_num_str(other)),
        };
        let views = prop(&form, "views")
            .filter(|v| v.is_number())
            .cloned()
            .unwrap_or(Value::Null);
        let subs = prop(&form, "submissions")
            .filter(|v| v.is_number())
            .cloned()
            .unwrap_or(Value::Null);
        Ok(json!({
            "id": id_out,
            "name": prop(&form, "name").cloned().unwrap_or(Value::Null),
            "url": prop(&form, "url").cloned().unwrap_or(Value::Null),
            "viewCount": views,
            "submissionCount": subs,
        }))
    })
}

fn list_submissions<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let form_id = req_str_input(ctx, "formId");
        let seg = path_seg(VENDOR, "formId", form_id)?;
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(25);
        let page = opt_i64_input(ctx, "page");
        let include_data = opt_bool_input(ctx, "includeData").unwrap_or(false);
        let mut pairs = vec![("per_page", per_page.to_string())];
        if let Some(p) = page.filter(|&p| p != 0) {
            pairs.push(("page", p.to_string()));
        }
        if include_data {
            pairs.push(("data", "true".to_string()));
        }
        let qs = build_query(&pairs);
        let data = fs_get(ctx, key, &format!("/form/{seg}/submission.json?{qs}")).await?;
        let submissions: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "submissions"))?
            .iter()
            .map(js_as_record)
            .collect();
        let pages = js_num_val(prop(&data, "pages"));
        let total = js_num_val(prop(&data, "total"));
        Ok(json!({
            "submissions": submissions,
            "pages": pages,
            "total": total,
            "hasMore": page.unwrap_or(1) < crate::connectors::groups::g6a::common::json_whole_i64(&pages).unwrap_or(0),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("formstack.formstack_api_request", 1, api_request),
        action_entry("formstack.formstack_list_forms", 2, RepeatSafety::ReadOnly, list_forms),
        action_entry("formstack.formstack_get_form", 1, RepeatSafety::ReadOnly, get_form),
        action_entry("formstack.formstack_list_submissions", 2, RepeatSafety::ReadOnly, list_submissions),
    ]
}
