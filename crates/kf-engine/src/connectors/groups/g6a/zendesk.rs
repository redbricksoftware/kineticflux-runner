//! Zendesk native G6a actions (10 steps):
//! - `zendesk.zendesk-add-comment@2`
//! - `zendesk.zendesk-add-tag-to-ticket@2`
//! - `zendesk.zendesk_api_request@1`
//! - `zendesk.zendesk-create-ticket@3`
//! - `zendesk.zendesk-create-user@2`
//! - `zendesk.zendesk-get-organization@2`
//! - `zendesk.zendesk-get-user-by-email@3`
//! - `zendesk.zendesk-search-tickets@2`
//! - `zendesk.zendesk-update-organization@4`
//! - `zendesk.zendesk-update-ticket@4`

use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::blank_text::blank_to_undefined;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, opt_bool_input, opt_i64_input, opt_str_input,
    req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::{
    basic_auth, fetch_url, js_num_str, opt_num_input, run_dynamic_passthrough,
};
use crate::connectors::helpers::{
    parse_retry_after_ms_at, CheckedHost, ConnectorAuth, ConnectorError,
};
use crate::connectors::object_access::{as_array, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "zendesk";
const TIMEOUT_MS: u64 = 30_000;
const MAX_WITH_OTHER_ADDRESS: usize = 10;

fn redact_zd(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_OAUTH: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    let s2 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    RE_OAUTH
        .get_or_init(|| Regex::new(r"(oauth/tokens)\?[^\s]*").unwrap())
        .replace_all(&s2, "$1?[REDACTED]")
        .into_owned()
}

struct ZdCreds {
    subdomain: String,
    base_url: String,
    auth: ConnectorAuth,
}

fn zd_creds(ctx: &ConnectorContext<'_>) -> Result<ZdCreds, ConnectorError> {
    let Some(conn) = ctx.connection else {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Connector instance not found: {}",
                req_str_input(ctx, "connectorInstanceId")
            ),
        ));
    };
    if conn.auth_type != "ZENDESK_API_TOKEN" && conn.auth_type != "ZENDESK_OAUTH2" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Expected ZENDESK_API_TOKEN or ZENDESK_OAUTH2 auth, but connector instance resolved to {}",
                conn.auth_type
            ),
        ));
    }
    let subdomain = cred_str(conn, "subdomain");
    let host = CheckedHost::from_subdomain(VENDOR, subdomain, ".zendesk.com")?;
    let auth = if conn.auth_type == "ZENDESK_API_TOKEN" {
        let email = cred_str(conn, "email");
        let token = cred_str(conn, "apiToken");
        basic_auth(&format!("{email}/token"), token)
    } else {
        let access = cred_str(conn, "accessToken");
        ConnectorAuth::Bearer(access.to_string())
    };
    Ok(ZdCreds {
        subdomain: subdomain.to_string(),
        base_url: format!("{}/api/v2", host.as_str()),
        auth,
    })
}

fn zd_status_error(
    status: u16,
    body: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
) -> ConnectorError {
    let desc = body.and_then(|b| prop(b, "description")).and_then(Value::as_str);
    let err_val = body.and_then(|b| prop(b, "error"));
    let err_str = err_val.and_then(Value::as_str);
    let err_msg = err_val
        .and_then(|e| prop(e, "message"))
        .and_then(Value::as_str);
    let err_title = err_val
        .and_then(|e| prop(e, "title"))
        .and_then(Value::as_str);
    let fallback = format!("Zendesk answered with status {status}");
    let raw_msg = [desc, err_str, err_msg, err_title]
        .into_iter()
        .flatten()
        .find(|s| !s.is_empty())
        .unwrap_or(&fallback);
    let message = redact_zd(raw_msg);
    let retry_after_ms = parse_retry_after_ms_at(
        headers.get("retry-after").map(String::as_str),
        now_ms,
    );
    let (code, retryable, ra) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false, None),
        429 => ("CONNECTOR_RATE_LIMITED", true, retry_after_ms),
        404 => ("CONNECTOR_API_ERROR", false, None),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", true, retry_after_ms),
        _ => ("CONNECTOR_API_ERROR", false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, message);
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = ra;
    if let Some(b) = body
        && let Ok(s) = serde_json::to_string(b)
    {
        err.vendor_error = Some(redact_zd(&s));
    }
    err
}

async fn zd_request(
    creds: &ZdCreds,
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    key: &str,
    body: Option<&Value>,
    whole: bool,
) -> Result<Value, ConnectorError> {
    let url = format!("{}/{path}", creds.base_url);
    let auth = [creds.auth.clone()];
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &[],
        body,
        None,
        TIMEOUT_MS,
        method != "GET",
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(zd_status_error(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            ctx.now_ms(),
        ));
    }
    let Some(parsed) = reply.json else {
        return Err(unreadable_answer(VENDOR, "Zendesk", method != "GET", false));
    };
    let val = prop(&parsed, key);
    if !matches!(val, Some(Value::Object(_)) | Some(Value::Array(_))) {
        return Err(unreadable_answer(VENDOR, "Zendesk", method != "GET", false));
    }
    Ok(if whole {
        parsed
    } else {
        val.cloned().unwrap()
    })
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ZENDESK_API_TOKEN"])?;
        let subdomain = cred_str(conn, "subdomain");
        let host = CheckedHost::from_subdomain(VENDOR, subdomain, ".zendesk.com")?;
        let email = cred_str(conn, "email");
        let token = cred_str(conn, "apiToken");
        let basic = format!(
            "Basic {}",
            B64_STD.encode(format!("{email}/token:{token}").as_bytes())
        );
        let base_url = format!("{}/api/v2", host.as_str());
        run_dynamic_passthrough(
            VENDOR,
            "Zendesk API Request",
            &base_url,
            vec![("Authorization".to_string(), basic)],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn add_comment<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = zd_creds(ctx)?;
        let ticket_id = opt_num_input(ctx, "ticketId").unwrap_or_else(|| json!(0));
        let ticket_id_seg = js_num_str(&ticket_id);
        let body = req_str_input(ctx, "body");
        let is_public = opt_bool_input(ctx, "public").unwrap_or(true);
        let mut comment = Map::new();
        comment.insert("body".to_string(), Value::String(body.to_string()));
        comment.insert("public".to_string(), Value::Bool(is_public));
        if let Some(author_id) = opt_num_input(ctx, "authorId") {
            comment.insert("author_id".to_string(), author_id);
        }
        let payload = json!({ "ticket": { "comment": Value::Object(comment) } });
        let r = zd_request(
            &creds,
            ctx,
            "PUT",
            &format!("tickets/{ticket_id_seg}"),
            "ticket",
            Some(&payload),
            false,
        )
        .await?;
        Ok(json!({
            "ticketId": prop(&r, "id").cloned().unwrap_or(Value::Null),
            "updatedAt": prop(&r, "updated_at").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn add_tag_to_ticket<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = zd_creds(ctx)?;
        let ticket_id = opt_num_input(ctx, "ticketId").unwrap_or_else(|| json!(0));
        let ticket_id_seg = js_num_str(&ticket_id);
        let tags = ctx
            .inputs
            .get("tags")
            .cloned()
            .unwrap_or_else(|| json!([]));
        let mode = opt_str_input(ctx, "mode").unwrap_or("append");
        let final_tags = if mode == "append" {
            let payload = json!({ "tags": tags });
            zd_request(
                &creds,
                ctx,
                "PUT",
                &format!("tickets/{ticket_id_seg}/tags"),
                "tags",
                Some(&payload),
                false,
            )
            .await?
        } else {
            let payload = json!({ "ticket": { "tags": tags } });
            let r = zd_request(
                &creds,
                ctx,
                "PUT",
                &format!("tickets/{ticket_id_seg}"),
                "ticket",
                Some(&payload),
                false,
            )
            .await?;
            prop(&r, "tags").cloned().unwrap_or_else(|| json!([]))
        };
        Ok(json!({
            "ticketId": ticket_id,
            "tags": final_tags,
        }))
    })
}

fn create_ticket<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = zd_creds(ctx)?;
        let mut ticket = Map::new();
        ticket.insert(
            "subject".to_string(),
            Value::String(req_str_input(ctx, "subject").to_string()),
        );
        ticket.insert(
            "comment".to_string(),
            json!({ "body": req_str_input(ctx, "commentBody") }),
        );
        ticket.insert(
            "requester".to_string(),
            json!({ "email": req_str_input(ctx, "requesterEmail") }),
        );
        if let Some(p) = opt_str_input(ctx, "priority") {
            ticket.insert("priority".to_string(), Value::String(p.to_string()));
        }
        if let Some(s) = opt_str_input(ctx, "status") {
            ticket.insert("status".to_string(), Value::String(s.to_string()));
        }
        if let Some(tags) = ctx.inputs.get("tags")
            && !tags.is_null()
        {
            ticket.insert("tags".to_string(), tags.clone());
        }
        if let Some(cf) = ctx.inputs.get("customFields") {
            ticket.insert("custom_fields".to_string(), cf.clone());
        }
        let payload = json!({ "ticket": Value::Object(ticket) });
        let r = zd_request(&creds, ctx, "POST", "tickets", "ticket", Some(&payload), false).await?;
        let id = prop(&r, "id").cloned().unwrap_or(Value::Null);
        let id_str = match &id {
            Value::Number(n) => n.to_string(),
            Value::String(s) => s.clone(),
            _ => String::new(),
        };
        Ok(json!({
            "ticketId": id,
            "ticketUrl": format!("https://{}.zendesk.com/agent/tickets/{id_str}", creds.subdomain),
            "createdAt": prop(&r, "created_at").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn create_user<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = zd_creds(ctx)?;
        let mut user = Map::new();
        user.insert(
            "name".to_string(),
            Value::String(req_str_input(ctx, "name").to_string()),
        );
        user.insert(
            "email".to_string(),
            Value::String(req_str_input(ctx, "email").to_string()),
        );
        user.insert(
            "role".to_string(),
            Value::String(opt_str_input(ctx, "role").unwrap_or("end-user").to_string()),
        );
        if let Some(org_id) = opt_num_input(ctx, "organizationId") {
            user.insert("organization_id".to_string(), org_id);
        }
        if let Some(tags) = ctx.inputs.get("tags")
            && !tags.is_null()
        {
            user.insert("tags".to_string(), tags.clone());
        }
        let payload = json!({ "user": Value::Object(user) });
        let r = zd_request(&creds, ctx, "POST", "users", "user", Some(&payload), false).await?;
        Ok(json!({
            "userId": prop(&r, "id").cloned().unwrap_or(Value::Null),
            "createdAt": prop(&r, "created_at").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn get_organization<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = zd_creds(ctx)?;
        let org_id = opt_num_input(ctx, "organizationId").unwrap_or_else(|| json!(0));
        let org_id_seg = js_num_str(&org_id);
        let r = zd_request(
            &creds,
            ctx,
            "GET",
            &format!("organizations/{org_id_seg}"),
            "organization",
            None,
            false,
        )
        .await?;
        Ok(json!({ "organization": r }))
    })
}

fn get_user_by_email<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = zd_creds(ctx)?;
        let wanted = crate::input_schema::js_trim(req_str_input(ctx, "email")).to_lowercase();
        let qs = build_query(&[("query", format!("email:{wanted}"))]);
        let users_val = zd_request(
            &creds,
            ctx,
            "GET",
            &format!("users/search?{qs}"),
            "users",
            None,
            false,
        )
        .await?;
        let users = as_array(&users_val);
        if users.iter().any(|u| !u.is_object()) {
            return Err(unreadable_answer(VENDOR, "Zendesk", false, false));
        }
        let mut found = users.iter().find(|u| {
            prop(u, "email")
                .and_then(Value::as_str)
                .is_some_and(|e| e.to_lowercase() == wanted)
        });
        if found.is_none() {
            for user in users.iter().take(MAX_WITH_OTHER_ADDRESS) {
                let uid = prop(user, "id")
                    .and_then(crate::connectors::groups::g6a::common::json_whole_i64)
                    .unwrap_or(0);
                let idents_val = zd_request(
                    &creds,
                    ctx,
                    "GET",
                    &format!("users/{uid}/identities"),
                    "identities",
                    None,
                    false,
                )
                .await?;
                let matched = as_array(&idents_val).iter().any(|ident| {
                    prop(ident, "type").and_then(Value::as_str) == Some("email")
                        && prop(ident, "value")
                            .and_then(Value::as_str)
                            .is_some_and(|v| v.to_lowercase() == wanted)
                });
                if matched {
                    found = Some(user);
                    break;
                }
            }
        }
        if found.is_none() && users.len() > MAX_WITH_OTHER_ADDRESS {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!(
                    "Zendesk found {} users for \"{wanted}\". None of them has it as the main address, and only the first {MAX_WITH_OTHER_ADDRESS} were checked for a second one, so it is not known whether anybody has it.",
                    users.len()
                ),
            ));
        }
        match found {
            Some(u) => Ok(json!({
                "user": u,
                "userId": prop(u, "id").cloned().unwrap_or(Value::Null),
            })),
            None => Ok(json!({
                "user": Value::Null,
                "userId": Value::Null,
            })),
        }
    })
}

fn search_tickets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = zd_creds(ctx)?;
        let query = req_str_input(ctx, "query");
        let mut pairs = vec![("query", query.to_string())];
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        pairs.push(("per_page", limit.to_string()));
        let sort_by = opt_str_input(ctx, "sortBy").unwrap_or("updated_at");
        if !sort_by.is_empty() {
            pairs.push(("sort_by", sort_by.to_string()));
        }
        let sort_order = opt_str_input(ctx, "sortOrder").unwrap_or("desc");
        if !sort_order.is_empty() {
            pairs.push(("sort_order", sort_order.to_string()));
        }
        let qs = build_query(&pairs);
        let r = zd_request(
            &creds,
            ctx,
            "GET",
            &format!("search?{qs}"),
            "results",
            None,
            true,
        )
        .await?;
        Ok(json!({
            "items": prop(&r, "results").cloned().unwrap_or_else(|| json!([])),
            "count": prop(&r, "count").cloned().unwrap_or(Value::Null),
            "nextPage": prop(&r, "next_page").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn update_organization<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = zd_creds(ctx)?;
        let cleaned = blank_to_undefined(ctx.inputs, &["name", "notes", "details"]);
        let org_id = opt_num_input(ctx, "organizationId").unwrap_or_else(|| json!(0));
        let org_id_seg = js_num_str(&org_id);
        let mut patch = Map::new();
        for field in ["name", "notes"] {
            if let Some(s) = cleaned.get(field).and_then(Value::as_str) {
                patch.insert(field.to_string(), Value::String(s.to_string()));
            }
        }
        if let Some(tags) = ctx.inputs.get("tags")
            && !tags.is_null()
        {
            patch.insert("tags".to_string(), tags.clone());
        }
        if let Some(s) = cleaned.get("details").and_then(Value::as_str) {
            patch.insert("details".to_string(), Value::String(s.to_string()));
        }
        if let Some(cf) = ctx.inputs.get("customFields") {
            patch.insert("organization_fields".to_string(), cf.clone());
        }
        let payload = json!({ "organization": Value::Object(patch) });
        let r = zd_request(
            &creds,
            ctx,
            "PUT",
            &format!("organizations/{org_id_seg}"),
            "organization",
            Some(&payload),
            false,
        )
        .await?;
        Ok(json!({
            "organizationId": prop(&r, "id").cloned().unwrap_or(Value::Null),
            "updatedAt": prop(&r, "updated_at").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn update_ticket<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = zd_creds(ctx)?;
        let cleaned = blank_to_undefined(ctx.inputs, &["subject", "status", "priority"]);
        let ticket_id = opt_num_input(ctx, "ticketId").unwrap_or_else(|| json!(0));
        let ticket_id_seg = js_num_str(&ticket_id);
        let mut patch = Map::new();
        for field in ["subject", "status", "priority"] {
            if let Some(s) = cleaned.get(field).and_then(Value::as_str) {
                patch.insert(field.to_string(), Value::String(s.to_string()));
            }
        }
        if let Some(a) = opt_num_input(ctx, "assigneeId") {
            patch.insert("assignee_id".to_string(), a);
        }
        if let Some(cf) = ctx.inputs.get("customFields") {
            patch.insert("custom_fields".to_string(), cf.clone());
        }
        let payload = json!({ "ticket": Value::Object(patch) });
        let r = zd_request(
            &creds,
            ctx,
            "PUT",
            &format!("tickets/{ticket_id_seg}"),
            "ticket",
            Some(&payload),
            false,
        )
        .await?;
        Ok(json!({
            "ticketId": prop(&r, "id").cloned().unwrap_or(Value::Null),
            "updatedAt": prop(&r, "updated_at").cloned().unwrap_or(Value::Null),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry(
            "zendesk.zendesk-add-comment",
            2,
            RepeatSafety::Unsafe,
            add_comment,
        ),
        action_entry(
            "zendesk.zendesk-add-tag-to-ticket",
            2,
            RepeatSafety::Idempotent,
            add_tag_to_ticket,
        ),
        passthrough_entry("zendesk.zendesk_api_request", 1, api_request),
        action_entry(
            "zendesk.zendesk-create-ticket",
            3,
            RepeatSafety::Unsafe,
            create_ticket,
        ),
        action_entry(
            "zendesk.zendesk-create-user",
            2,
            RepeatSafety::Unsafe,
            create_user,
        ),
        action_entry(
            "zendesk.zendesk-get-organization",
            2,
            RepeatSafety::ReadOnly,
            get_organization,
        ),
        action_entry(
            "zendesk.zendesk-get-user-by-email",
            3,
            RepeatSafety::ReadOnly,
            get_user_by_email,
        ),
        action_entry(
            "zendesk.zendesk-search-tickets",
            2,
            RepeatSafety::ReadOnly,
            search_tickets,
        ),
        action_entry(
            "zendesk.zendesk-update-organization",
            4,
            RepeatSafety::Idempotent,
            update_organization,
        ),
        action_entry(
            "zendesk.zendesk-update-ticket",
            4,
            RepeatSafety::Idempotent,
            update_ticket,
        ),
    ]
}
