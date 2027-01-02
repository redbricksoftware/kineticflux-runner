//! Front connector (G7, 4 steps).
//! Port of `runner/src/connectors/front/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, list_in,
    opt_i64_input, opt_nonempty_str, path_seg, req_str_input, standard_http_error,
    unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "front";
const NAME: &str = "Front";
const BASE: &str = "https://api2.frontapp.com";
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

const FRONT_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Front API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_front(s: &str) -> String {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"(?i)Bearer\s+[A-Za-z0-9._-]+").unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

async fn front_get(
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
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = reply
            .json
            .as_ref()
            .and_then(|v| {
                prop(v, "_error")
                    .and_then(|e| prop(e, "message"))
                    .or_else(|| prop(v, "message"))
                    .and_then(Value::as_str)
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("Front API error: HTTP {}", reply.status));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_front),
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
    Box::pin(async move { run_passthrough(&FRONT_PT, ctx).await })
}

fn list_conversations<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let query = opt_nonempty_str(ctx, "query");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let base_path = match query {
            Some(q) => format!("/conversations/search/{}", path_seg(VENDOR, "query", q)?),
            None => "/conversations".to_string(),
        };
        let qs = build_query(&[("limit", limit.to_string())]);
        let result = front_get(ctx, key, &format!("{base_path}?{qs}")).await?;
        let raw_convs = list_in(VENDOR, NAME, prop(&result, "_results"))?;
        let mut conversations: Vec<Value> = Vec::with_capacity(raw_convs.len());
        for c in raw_convs {
            if c.is_null() {
                return Err(unreadable_answer(VENDOR, NAME, false, false));
            }
            conversations.push(json!({
                "id": prop(c, "id").cloned().unwrap_or(Value::Null),
                "subject": prop(c, "subject").cloned().unwrap_or(Value::Null),
                "status": prop(c, "status").cloned().unwrap_or(Value::Null),
                "assignee": prop(c, "assignee").cloned().unwrap_or(Value::Null),
                "createdAt": prop(c, "created_at").cloned().unwrap_or(Value::Null),
                "lastMessage": prop(c, "last_message").cloned().unwrap_or(Value::Null),
            }));
        }
        let count = conversations.len();
        Ok(json!({
            "conversations": conversations,
            "count": count,
        }))
    })
}

fn get_conversation<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let cid = req_str_input(ctx, "conversationId");
        let seg = path_seg(VENDOR, "conversationId", cid)?;
        let c = front_get(ctx, key, &format!("/conversations/{seg}")).await?;
        found_id(VENDOR, NAME, prop(&c, "id"))?;
        Ok(json!({
            "id": prop(&c, "id").cloned().unwrap_or(Value::Null),
            "subject": prop(&c, "subject").cloned().unwrap_or(Value::Null),
            "status": prop(&c, "status").cloned().unwrap_or(Value::Null),
            "assignee": prop(&c, "assignee").cloned().unwrap_or(Value::Null),
            "recipient": prop(&c, "recipient").cloned().unwrap_or(Value::Null),
            "createdAt": prop(&c, "created_at").cloned().unwrap_or(Value::Null),
            "tags": prop(&c, "tags").cloned().unwrap_or_else(|| json!([])),
        }))
    })
}

fn list_inboxes<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let result = front_get(ctx, key, "/inboxes").await?;
        let raw_inboxes = list_in(VENDOR, NAME, prop(&result, "_results"))?;
        let mut inboxes: Vec<Value> = Vec::with_capacity(raw_inboxes.len());
        for i in raw_inboxes {
            if i.is_null() {
                return Err(unreadable_answer(VENDOR, NAME, false, false));
            }
            inboxes.push(json!({
                "id": prop(i, "id").cloned().unwrap_or(Value::Null),
                "name": prop(i, "name").cloned().unwrap_or(Value::Null),
                "address": prop(i, "address").cloned().unwrap_or(Value::Null),
                "sendAs": prop(i, "send_as").cloned().unwrap_or(Value::Null),
                "type": prop(i, "type").cloned().unwrap_or(Value::Null),
            }));
        }
        let count = inboxes.len();
        Ok(json!({
            "inboxes": inboxes,
            "count": count,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("front.front_api_request", 1, api_request),
        action_entry("front.front_list_conversations", 2, RepeatSafety::ReadOnly, list_conversations),
        action_entry("front.front_get_conversation", 1, RepeatSafety::ReadOnly, get_conversation),
        action_entry("front.front_list_inboxes", 1, RepeatSafety::ReadOnly, list_inboxes),
    ]
}
