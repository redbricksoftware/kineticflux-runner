//! Drift connector (G7, 4 steps).
//! Port of `runner/src/connectors/drift/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, list_in,
    opt_i64_input, opt_str_input, path_seg, standard_http_error, unreadable_answer,
};
use crate::connectors::groups::g6a::common::js_as_record;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::pagination::cursor_of_header;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "drift";
const NAME: &str = "Drift";
const BASE: &str = "https://driftapi.com";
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

const DRIFT_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Drift API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_drift(s: &str) -> String {
    let s1 = crate::connectors::groups::g6a::common::redact_basic_bearer(s);
    if let Ok(re) = regex::Regex::new(r#""(access_?[tT]oken|token)"\s*:\s*"[^"]*""#) {
        re.replace_all(&s1, r#""$1":"[REDACTED]""#).into_owned()
    } else {
        s1
    }
}

fn id_of(rec: &Value) -> Value {
    match prop(rec, "id") {
        Some(Value::Number(n)) => Value::Number(n.clone()),
        Some(Value::String(s)) => Value::String(s.clone()),
        other => Value::String(str_val(other, "")),
    }
}

fn map_conversation(c: &Value) -> Value {
    let mut rec = js_as_record(c);
    let id = id_of(&rec);
    let status = str_val(prop(&rec, "status"), "");
    if let Some(m) = rec.as_object_mut() {
        m.insert("id".into(), id);
        m.insert("status".into(), Value::String(status));
    }
    rec
}

fn map_contact(c: &Value) -> Value {
    let mut rec = match c {
        Value::Object(m) => Value::Object(m.clone()),
        Value::Array(arr) => {
            let mut m = serde_json::Map::with_capacity(arr.len() + 1);
            for (i, v) in arr.iter().enumerate() {
                m.insert(i.to_string(), v.clone());
            }
            Value::Object(m)
        }
        _ => json!({}),
    };
    let id = id_of(&rec);
    if let Some(m) = rec.as_object_mut() {
        m.insert("id".into(), id);
    }
    rec
}

fn map_next(data: &Value) -> Option<String> {
    let pag = prop(data, "pagination");
    let meta = prop(data, "metadata");
    let next = pag.and_then(|p| prop(p, "next")).or_else(|| meta.and_then(|m| prop(m, "next")));
    next.filter(|v| !v.is_null()).map(|v| str_val(Some(v), ""))
}

async fn drift_get(
    ctx: &ConnectorContext<'_>,
    token: &str,
    path: &str,
) -> Result<(Value, Option<String>), ConnectorError> {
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
        let msg = format!("Drift API error: HTTP {}", reply.status);
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_drift),
        ));
    }
    let link = reply.headers.get("link").cloned();
    if reply.status == 204 {
        return Ok((json!({}), link));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    }
    let val = reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))?;
    Ok((val, link))
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&DRIFT_PT, ctx).await })
}

fn list_conversations<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let limit = opt_i64_input(ctx, "limit");
        let next_in = opt_str_input(ctx, "next");
        let mut pairs = Vec::new();
        if let Some(l) = limit {
            pairs.push(("limit", l.to_string()));
        }
        if let Some(n) = next_in {
            pairs.push(("next", n.to_string()));
        }
        let qs = build_query(&pairs);
        let path = if qs.is_empty() {
            "/conversations/list".to_string()
        } else {
            format!("/conversations/list?{qs}")
        };
        let (data, _) = drift_get(ctx, token, &path).await?;
        let items: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "data"))?
            .iter()
            .map(map_conversation)
            .collect();
        let count = items.len();
        let mut out = serde_json::Map::new();
        out.insert("conversations".into(), Value::Array(items));
        out.insert("count".into(), json!(count));
        if let Some(n) = map_next(&data) {
            out.insert("next".into(), Value::String(n));
        }
        Ok(Value::Object(out))
    })
}

fn get_conversation<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let cid = match ctx.inputs.get("conversationId") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => crate::connectors::groups::g6a::common::js_num_str(&Value::Number(n.clone())),
            _ => String::new(),
        };
        let seg = path_seg(VENDOR, "conversationId", &cid)?;
        let (resp, _) = drift_get(ctx, token, &format!("/conversations/{seg}")).await?;
        let detail = map_conversation(prop(&resp, "data").unwrap_or(&resp));
        found_id(VENDOR, NAME, prop(&detail, "id"))?;
        let mut out = serde_json::Map::new();
        out.insert("id".into(), prop(&detail, "id").cloned().unwrap_or(Value::Null));
        out.insert("status".into(), Value::String(str_val(prop(&detail, "status"), "")));
        for k in ["contactId", "createdAt", "updatedAt", "inboxId"] {
            if let Some(v) = prop(&detail, k).filter(|v| !v.is_null()) {
                out.insert(k.into(), v.clone());
            }
        }
        Ok(Value::Object(out))
    })
}

fn list_contacts<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let limit = opt_i64_input(ctx, "limit");
        let cursor = opt_str_input(ctx, "cursor").filter(|s| !s.is_empty());
        let limit_s = limit.map(|l| l.to_string());
        let mut first_params: Vec<(&str, &str)> = Vec::new();
        if let Some(ref l) = limit_s {
            first_params.push(("limit", l));
        }
        let query = super::url_page_query(cursor, &first_params);
        let path = if query.is_empty() {
            "/contacts".to_string()
        } else {
            format!("/contacts?{query}")
        };
        let (data, link) = drift_get(ctx, token, &path).await?;
        let next = cursor_of_header(VENDOR, link.as_deref(), Some(&query))?;
        let items: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "data"))?
            .iter()
            .map(map_contact)
            .collect();
        let count = items.len();
        let mut out = serde_json::Map::new();
        out.insert("contacts".into(), Value::Array(items));
        out.insert("count".into(), json!(count));
        if !next.is_empty() {
            out.insert("next".into(), Value::String(next));
        }
        Ok(Value::Object(out))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("drift.drift_api_request", 1, api_request),
        action_entry("drift.drift_list_conversations", 1, RepeatSafety::ReadOnly, list_conversations),
        action_entry("drift.drift_get_conversation", 1, RepeatSafety::ReadOnly, get_conversation),
        action_entry("drift.drift_list_contacts", 2, RepeatSafety::ReadOnly, list_contacts),
    ]
}
