//! OneLogin connector (G12, 5 steps).
//! Port of `runner/src/connectors/onelogin/*`.

use serde_json::{json, Value};

use super::common::{assert_subdomain, build_qs, numeric_retry_after_ms, redact_auth_tokens};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, list_in, opt_i64_input,
    path_seg, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::{fetch_url, js_as_record, js_num_val};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough_dynamic};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "onelogin";
const NAME: &str = "OneLogin";
const TIMEOUT_MS: u64 = 30_000;
const PAGE_SIZE: i64 = 50;

fn base_url(subdomain: &str) -> Result<String, ConnectorError> {
    let sub = assert_subdomain(VENDOR, "subdomain", subdomain)?;
    Ok(format!("https://{sub}.onelogin.com"))
}

fn extract_msg(body: Option<&Value>) -> Option<String> {
    let b = body?;
    if !b.is_object() {
        return None;
    }
    for k in ["message", "error_description", "error"] {
        if let Some(s) = prop(b, k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
            return Some(redact_auth_tokens(s));
        }
    }
    if let Some(st) = prop(b, "status")
        && let Some(s) = prop(st, "message").and_then(Value::as_str).filter(|s| !s.is_empty())
    {
        return Some(redact_auth_tokens(s));
    }
    None
}

fn wrap_error(status: u16, body: Option<&Value>, retry_after: Option<&str>) -> ConnectorError {
    let extracted = extract_msg(body);
    let (code, msg, retryable, ra) = match status {
        401 | 403 => {
            let m = extracted.unwrap_or_else(|| "OneLogin authentication failed".to_string());
            (
                "CONNECTOR_AUTH_FAILED",
                format!("OneLogin access denied (HTTP {status}) — the credentials may be invalid or lack required scope. {m}").trim().to_string(),
                false,
                None,
            )
        }
        404 => (
            "CONNECTOR_API_ERROR",
            extracted.unwrap_or_else(|| "OneLogin resource not found (HTTP 404)".to_string()),
            false,
            None,
        ),
        429 => (
            "CONNECTOR_RATE_LIMITED",
            extracted.unwrap_or_else(|| "OneLogin rate limit exceeded".to_string()),
            true,
            numeric_retry_after_ms(retry_after),
        ),
        500..=599 => (
            "CONNECTOR_NETWORK_ERROR",
            extracted.unwrap_or_else(|| "OneLogin server error".to_string()),
            true,
            None,
        ),
        _ => (
            "CONNECTOR_API_ERROR",
            extracted.unwrap_or_else(|| format!("OneLogin request failed (HTTP {status})")),
            false,
            None,
        ),
    };
    let mut err = ConnectorError::plain(code, VENDOR, msg);
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = ra;
    err
}

async fn ol_req(
    ctx: &ConnectorContext<'_>,
    base: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(Value, Option<String>), ConnectorError> {
    let writes = method != "GET";
    let url = format!("{base}{path}");
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &[("content-type", "application/json")],
        body,
        None,
        TIMEOUT_MS,
        writes,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(wrap_error(
            reply.status,
            reply.json.as_ref(),
            reply.headers.get("retry-after").map(String::as_str),
        ));
    }
    let after = reply.headers.get("after-cursor").cloned();
    if reply.status == 204 {
        return Ok((json!({}), after));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    }
    let val = reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))?;
    Ok((val, after))
}

async fn ol_list(
    ctx: &ConnectorContext<'_>,
    base: &str,
    token: &str,
    path: &str,
    first_params: &[(&str, &str)],
    max_items: usize,
) -> Result<(Vec<Value>, bool), ConnectorError> {
    crate::connectors::pagination::collect_pages(max_items, |cursor: Option<String>| async move {
        // The cursor holds the filters and the size of the page.
        let qs = match cursor.as_deref() {
            Some(cursor) => build_qs(&[("cursor", cursor)]),
            None => build_qs(first_params),
        };
        let req_path = if qs.is_empty() { path.to_string() } else { format!("{path}?{qs}") };
        let (raw, next) = ol_req(ctx, base, token, "GET", &req_path, None).await?;
        Ok(crate::connectors::pagination::Page { items: list_in(VENDOR, NAME, Some(&raw))?.to_vec(), next })
    })
    .await
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ONELOGIN_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = base_url(cred_str(conn, "subdomain"))?;
        run_passthrough_dynamic(
            ctx,
            VENDOR,
            "OneLogin API Request",
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            vec![],
        )
        .await
    })
}

fn create_user<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ONELOGIN_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = base_url(cred_str(conn, "subdomain"))?;
        let mut body = serde_json::Map::new();
        body.insert("email".into(), json!(req_str_input(ctx, "email")));
        for k in ["firstname", "lastname", "username", "title", "department", "company"] {
            if let Some(v) = ctx.inputs.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                body.insert(k.into(), json!(v));
            }
        }
        let (resp, _) =
            ol_req(ctx, &base, token, "POST", "/api/2/users", Some(&Value::Object(body))).await?;
        let raw = js_as_record(&resp);
        let id = written_id(VENDOR, NAME, prop(&raw, "id"))?;
        Ok(json!({
            "user": {
                "id": js_num_val(Some(&id)),
                "email": str_val(prop(&raw, "email"), ""),
                "firstname": str_val(prop(&raw, "firstname"), ""),
                "lastname": str_val(prop(&raw, "lastname"), ""),
                "username": prop(&raw, "username").and_then(Value::as_str).map(|s| Value::String(s.to_string())).unwrap_or(Value::Null),
                "status": js_num_val(prop(&raw, "status")),
                "createdAt": str_val(prop(&raw, "created_at"), ""),
            }
        }))
    })
}

fn get_user<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ONELOGIN_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = base_url(cred_str(conn, "subdomain"))?;
        let user_id = super::common::val_to_str(ctx.inputs.get("userId"));
        let seg = path_seg(VENDOR, "userId", &user_id)?;
        let (resp, _) = ol_req(ctx, &base, token, "GET", &format!("/api/2/users/{seg}"), None).await?;
        let raw = js_as_record(&resp);
        found_id(VENDOR, NAME, prop(&raw, "id"))?;
        let role_ids: Vec<Value> = prop(&raw, "role_ids")
            .map(as_array)
            .unwrap_or(&[])
            .iter()
            .map(|r| js_num_val(Some(r)))
            .collect();
        Ok(json!({
            "user": {
                "id": js_num_val(prop(&raw, "id")),
                "firstname": str_val(prop(&raw, "firstname"), ""),
                "lastname": str_val(prop(&raw, "lastname"), ""),
                "email": str_val(prop(&raw, "email"), ""),
                "username": prop(&raw, "username").and_then(Value::as_str).map(|s| Value::String(s.to_string())).unwrap_or(Value::Null),
                "status": js_num_val(prop(&raw, "status")),
                "state": js_num_val(prop(&raw, "state")),
                "title": str_val(prop(&raw, "title"), ""),
                "department": str_val(prop(&raw, "department"), ""),
                "company": str_val(prop(&raw, "company"), ""),
                "roleIds": role_ids,
                "createdAt": str_val(prop(&raw, "created_at"), ""),
                "updatedAt": str_val(prop(&raw, "updated_at"), ""),
                "lastLogin": prop(&raw, "last_login").and_then(Value::as_str).map(|s| Value::String(s.to_string())).unwrap_or(Value::Null),
            }
        }))
    })
}

fn list_roles<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ONELOGIN_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = base_url(cred_str(conn, "subdomain"))?;
        let mut params = vec![("limit", "650")];
        if let Some(name) = ctx.inputs.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            params.push(("name", name));
        }
        let (items, truncated) = ol_list(ctx, &base, token, "/api/2/roles", &params, 5_000).await?;
        let roles: Vec<Value> = items
            .iter()
            .map(|r| {
                let role = js_as_record(r);
                json!({
                    "id": js_num_val(prop(&role, "id")),
                    "name": str_val(prop(&role, "name"), ""),
                })
            })
            .collect();
        let count = roles.len();
        Ok(json!({ "roles": roles, "count": count, "truncated": truncated }))
    })
}

fn list_users<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ONELOGIN_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = base_url(cred_str(conn, "subdomain"))?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(PAGE_SIZE).max(0);
        let req_limit = limit.min(PAGE_SIZE).to_string();
        let mut owned_filters: Vec<(String, String)> = Vec::new();
        if let Some(obj) = ctx.inputs.as_object() {
            for (k, v) in obj {
                if k == "connectorInstanceId" || k == "limit" {
                    continue;
                }
                if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                    owned_filters.push((k.clone(), s.to_string()));
                }
            }
        }
        let mut params: Vec<(&str, &str)> = vec![("limit", &req_limit)];
        for (k, v) in &owned_filters {
            params.push((k.as_str(), v.as_str()));
        }
        let (items, truncated) =
            ol_list(ctx, &base, token, "/api/2/users", &params, limit as usize).await?;
        let users: Vec<Value> = items
            .iter()
            .map(|u| {
                let user = js_as_record(u);
                json!({
                    "id": js_num_val(prop(&user, "id")),
                    "firstname": str_val(prop(&user, "firstname"), ""),
                    "lastname": str_val(prop(&user, "lastname"), ""),
                    "email": str_val(prop(&user, "email"), ""),
                    "username": prop(&user, "username").and_then(Value::as_str).map(|s| Value::String(s.to_string())).unwrap_or(Value::Null),
                    "status": js_num_val(prop(&user, "status")),
                    "createdAt": str_val(prop(&user, "created_at"), ""),
                    "updatedAt": str_val(prop(&user, "updated_at"), ""),
                })
            })
            .collect();
        let count = users.len();
        Ok(json!({ "users": users, "count": count, "truncated": truncated }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("onelogin.onelogin_api_request", 1, api_request),
        action_entry("onelogin.onelogin-create-user", 1, RepeatSafety::Unsafe, create_user),
        action_entry("onelogin.onelogin-get-user", 1, RepeatSafety::ReadOnly, get_user),
        action_entry("onelogin.onelogin-list-roles", 2, RepeatSafety::ReadOnly, list_roles),
        action_entry("onelogin.onelogin-list-users", 2, RepeatSafety::ReadOnly, list_users),
    ]
}
