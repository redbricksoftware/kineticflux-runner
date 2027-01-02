//! Vercel G2 actions (4 steps).

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, list_in,
    opt_i64_input, opt_str_input, path_seg, req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "vercel";
const BASE_URL: &str = "https://api.vercel.com";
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

static VERCEL_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Vercel API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)Bearer\s+[A-Za-z0-9_-]+").unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

async fn vercel_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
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
            .and_then(|j| prop(j, "error"))
            .and_then(|e| prop(e, "message"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("Vercel API error: HTTP {}", reply.status));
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
        return Err(unreadable_answer(VENDOR, "Vercel", false, false));
    }
    reply.json.ok_or_else(|| {
        unreadable_answer(VENDOR, "Vercel", false, reply.raw_body.is_empty())
    })
}

fn val_or_null(v: &Value, key: &str) -> Value {
    match prop(v, key) {
        Some(x) if !x.is_null() => x.clone(),
        _ => Value::Null,
    }
}

fn run_get_deployment<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = path_seg(VENDOR, "deploymentId", req_str_input(ctx, "deploymentId"))?;
        let r = vercel_get(ctx, &format!("/v13/deployments/{id}")).await?;
        found_id(VENDOR, "Vercel", prop(&r, "id"))?;
        Ok(json!({
            "id": val_or_null(&r, "id"),
            "name": val_or_null(&r, "name"),
            "url": val_or_null(&r, "url"),
            "state": val_or_null(&r, "readyState"),
            "created": val_or_null(&r, "createdAt"),
            "ready": val_or_null(&r, "ready"),
            "target": val_or_null(&r, "target"),
            "meta": val_or_null(&r, "meta"),
        }))
    })
}

fn run_list_deployments<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(20);
        let mut pairs = vec![("limit", limit.to_string())];
        if let Some(pid) = opt_str_input(ctx, "projectId").filter(|s| !s.is_empty()) {
            pairs.push(("projectId", pid.to_string()));
        }
        let qs = build_query(&pairs);
        let r = vercel_get(ctx, &format!("/v6/deployments?{qs}")).await?;
        let items = list_in(VENDOR, "Vercel", prop(&r, "deployments"))?;
        let mut deployments = Vec::with_capacity(items.len());
        for d in items {
            if d.is_null() {
                return Err(unreadable_answer(VENDOR, "Vercel", false, false));
            }
            deployments.push(json!({
                "uid": val_or_null(d, "uid"),
                "name": val_or_null(d, "name"),
                "url": val_or_null(d, "url"),
                "state": val_or_null(d, "state"),
                "created": val_or_null(d, "created"),
                "ready": val_or_null(d, "ready"),
            }));
        }
        let count = deployments.len();
        Ok(json!({ "deployments": deployments, "count": count }))
    })
}

fn run_list_projects<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(20);
        let qs = build_query(&[("limit", limit.to_string())]);
        let r = vercel_get(ctx, &format!("/v9/projects?{qs}")).await?;
        let items = list_in(VENDOR, "Vercel", prop(&r, "projects"))?;
        let mut projects = Vec::with_capacity(items.len());
        for p in items {
            if p.is_null() {
                return Err(unreadable_answer(VENDOR, "Vercel", false, false));
            }
            projects.push(json!({
                "id": val_or_null(p, "id"),
                "name": val_or_null(p, "name"),
                "framework": val_or_null(p, "framework"),
                "createdAt": val_or_null(p, "createdAt"),
                "updatedAt": val_or_null(p, "updatedAt"),
            }));
        }
        let count = projects.len();
        Ok(json!({ "projects": projects, "count": count }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&VERCEL_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("vercel.vercel_api_request", 1, run_api_request),
        action_entry("vercel.vercel_get_deployment", 2, RepeatSafety::ReadOnly, run_get_deployment),
        action_entry("vercel.vercel_list_deployments", 1, RepeatSafety::ReadOnly, run_list_deployments),
        action_entry("vercel.vercel_list_projects", 1, RepeatSafety::ReadOnly, run_list_projects),
    ]
}
