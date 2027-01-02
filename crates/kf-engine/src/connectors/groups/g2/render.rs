//! Render G2 actions (4 steps).

use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id,
    opt_i64_input, path_seg, req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "render";
const BASE_URL: &str = "https://api.render.com/v1";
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

static RENDER_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Render API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)Bearer\s+[^\s"']+"#).unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

async fn render_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::Bearer(cred_str(conn, "apiKey").to_string())];
    let reply = fetch_raw_ct(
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
        false,
    )
    .await?;
    if reply.status < 200 || reply.status >= 300 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|j| prop(j, "message"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("Render API error: HTTP {}", reply.status));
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
        return Err(unreadable_answer(VENDOR, "Render", false, false));
    }
    reply.json.ok_or_else(|| {
        unreadable_answer(VENDOR, "Render", false, reply.raw_body.is_empty())
    })
}

fn val_or_null(v: &Value, key: &str) -> Value {
    match prop(v, key) {
        Some(x) if !x.is_null() => x.clone(),
        _ => Value::Null,
    }
}

fn run_get_service<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = path_seg(VENDOR, "serviceId", req_str_input(ctx, "serviceId"))?;
        let svc = render_get(ctx, &format!("/services/{id}")).await?;
        found_id(VENDOR, "Render", prop(&svc, "id"))?;
        let mut out = Map::new();
        for k in ["id", "name", "type", "createdAt", "updatedAt"] {
            if let Some(v) = prop(&svc, k) {
                out.insert(k.to_string(), v.clone());
            }
        }
        out.insert("repo".to_string(), val_or_null(&svc, "repo"));
        out.insert("branch".to_string(), val_or_null(&svc, "branch"));
        out.insert("autoDeploy".to_string(), val_or_null(&svc, "autoDeploy"));
        out.insert("serviceDetails".to_string(), val_or_null(&svc, "serviceDetails"));
        Ok(Value::Object(out))
    })
}

fn run_list_deploys<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = path_seg(VENDOR, "serviceId", req_str_input(ctx, "serviceId"))?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(20);
        let qs = build_query(&[("limit", limit.to_string())]);
        let raw = render_get(ctx, &format!("/services/{id}/deploys?{qs}")).await?;
        let items = raw
            .as_array()
            .ok_or_else(|| unreadable_answer(VENDOR, "Render", false, false))?;
        let deploys: Vec<Value> = items
            .iter()
            .map(|item| {
                let d = prop(item, "deploy")
                    .ok_or_else(|| unreadable_answer(VENDOR, "Render", false, false))?;
                let mut m = Map::new();
                for k in ["id", "status", "createdAt"] {
                    if let Some(v) = prop(d, k) {
                        m.insert(k.to_string(), v.clone());
                    }
                }
                m.insert("commit".to_string(), val_or_null(d, "commit"));
                m.insert("finishedAt".to_string(), val_or_null(d, "finishedAt"));
                Ok(Value::Object(m))
            })
            .collect::<Result<Vec<_>, ConnectorError>>()?;
        let count = deploys.len();
        Ok(json!({ "deploys": deploys, "count": count }))
    })
}

fn run_list_services<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(20);
        let qs = build_query(&[("limit", limit.to_string())]);
        let raw = render_get(ctx, &format!("/services?{qs}")).await?;
        let items = raw
            .as_array()
            .ok_or_else(|| unreadable_answer(VENDOR, "Render", false, false))?;
        let services: Vec<Value> = items
            .iter()
            .map(|item| {
                let svc = prop(item, "service")
                    .ok_or_else(|| unreadable_answer(VENDOR, "Render", false, false))?;
                let mut m = Map::new();
                for k in ["id", "name", "type", "createdAt", "updatedAt"] {
                    if let Some(v) = prop(svc, k) {
                        m.insert(k.to_string(), v.clone());
                    }
                }
                m.insert("serviceDetails".to_string(), val_or_null(svc, "serviceDetails"));
                m.insert("suspended".to_string(), val_or_null(svc, "suspended"));
                Ok(Value::Object(m))
            })
            .collect::<Result<Vec<_>, ConnectorError>>()?;
        let count = services.len();
        Ok(json!({ "services": services, "count": count }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&RENDER_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("render.render_api_request", 1, run_api_request),
        action_entry("render.render_get_service", 1, RepeatSafety::ReadOnly, run_get_service),
        action_entry("render.render_list_deploys", 1, RepeatSafety::ReadOnly, run_list_deploys),
        action_entry("render.render_list_services", 1, RepeatSafety::ReadOnly, run_list_services),
    ]
}
