//! Help Scout connector (G7, 5 steps).
//! Port of `runner/src/connectors/helpscout/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, opt_i64_input,
    opt_nonempty_str, opt_str_input, path_seg, req_str_input, standard_http_error,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::fetch_url;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::pagination::cursor_of_link;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "helpscout";
const NAME: &str = "Help Scout";
const BASE: &str = "https://api.helpscout.net/v2";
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

const HS_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Help Scout API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_hs(s: &str) -> String {
    let s1 = crate::connectors::groups::g6a::common::redact_basic_bearer(s);
    if let Ok(re) = regex::Regex::new(r"(?i)api_key=[^&\s]+") {
        re.replace_all(&s1, "api_key=[REDACTED]").into_owned()
    } else {
        s1
    }
}

fn list_or_left_out(
    container: &Value,
    key: &str,
    others: &[&str],
) -> Result<Vec<Value>, ConnectorError> {
    if let Some(v) = prop(container, key) {
        if v.is_null() {
            return Ok(vec![]);
        }
        if let Some(arr) = v.as_array() {
            return Ok(arr.clone());
        }
        return Err(unreadable_answer(VENDOR, NAME, false, false));
    }
    let Some(obj) = container.as_object() else {
        return Err(unreadable_answer(VENDOR, NAME, false, false));
    };
    if others.iter().any(|k| obj.contains_key(*k)) {
        return Ok(vec![]);
    }
    Err(unreadable_answer(VENDOR, NAME, false, false))
}

async fn hs_get(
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
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = reply
            .json
            .as_ref()
            .and_then(|v| prop(v, "message").and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Help Scout API error: HTTP {}", reply.status));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_hs),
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
    Box::pin(async move { run_passthrough(&HS_PT, ctx).await })
}

fn list_conversations<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let mailbox_id = opt_nonempty_str(ctx, "mailboxId");
        let status = opt_nonempty_str(ctx, "status").unwrap_or("active");
        let page = opt_i64_input(ctx, "page");
        let mut pairs = Vec::new();
        if let Some(m) = mailbox_id {
            pairs.push(("mailbox", m.to_string()));
        }
        if !status.is_empty() {
            pairs.push(("status", status.to_string()));
        }
        if let Some(p) = page.filter(|&p| p != 0) {
            pairs.push(("page", p.to_string()));
        }
        let qs = build_query(&pairs);
        let path = if qs.is_empty() {
            "/conversations".to_string()
        } else {
            format!("/conversations?{qs}")
        };
        let result = hs_get(ctx, token, &path).await?;
        let container = prop(&result, "_embedded").unwrap_or(&result);
        let conversations = list_or_left_out(container, "conversations", &["page"])?;
        let count = conversations.len();
        let page_meta = prop(&result, "page");
        Ok(json!({
            "conversations": conversations,
            "count": count,
            "page": page.unwrap_or(1),
            "totalPages": page_meta.and_then(|p| prop(p, "totalPages")).filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(1)),
            "totalCount": page_meta.and_then(|p| prop(p, "totalElements")).filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(count)),
        }))
    })
}

fn get_conversation<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let cid = req_str_input(ctx, "conversationId");
        let seg = path_seg(VENDOR, "conversationId", cid)?;
        let c = hs_get(ctx, token, &format!("/conversations/{seg}")).await?;
        found_id(VENDOR, NAME, prop(&c, "id"))?;
        Ok(json!({
            "id": prop(&c, "id").cloned().unwrap_or(Value::Null),
            "subject": prop(&c, "subject").cloned().unwrap_or(Value::Null),
            "status": prop(&c, "status").cloned().unwrap_or(Value::Null),
            "customerEmail": prop(&c, "primaryCustomer").and_then(|p| prop(p, "email")).cloned().unwrap_or(Value::Null),
            "createdAt": prop(&c, "createdAt").cloned().unwrap_or(Value::Null),
            "threadCount": prop(&c, "threads").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn list_customers<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let cursor = opt_str_input(ctx, "cursor").filter(|s| !s.is_empty());
        let url = match cursor {
            Some(c) => format!(
                "https://api.helpscout.net/v3/customers?{}",
                super::url_page_query(Some(c), &[])
            ),
            None => "https://api.helpscout.net/v3/customers".to_string(),
        };
        let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &auth,
            &[],
            None,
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
                .and_then(|v| prop(v, "message").and_then(Value::as_str))
                .map(str::to_string)
                .unwrap_or_else(|| format!("Help Scout API error: HTTP {}", reply.status));
            return Err(standard_http_error(
                VENDOR,
                reply.status,
                msg,
                &reply.headers,
                ctx.now_ms(),
                None,
                Some(redact_hs),
            ));
        }
        if reply.status == 204 || reply.status == 205 {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        }
        if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
            return Err(unreadable_answer(VENDOR, NAME, false, true));
        }
        let result = reply
            .json
            .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))?;
        let container = prop(&result, "_embedded").unwrap_or(&result);
        let customers = list_or_left_out(container, "customers", &["page"])?;
        let count = customers.len();
        let next_href = prop(&result, "_links")
            .and_then(|l| prop(l, "next"))
            .and_then(|n| prop(n, "href"))
            .and_then(Value::as_str);
        let next_cursor = cursor_of_link(VENDOR, next_href, cursor)?;
        Ok(json!({
            "customers": customers,
            "count": count,
            "nextCursor": next_cursor,
        }))
    })
}

fn create_conversation<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let mailbox_str = req_str_input(ctx, "mailboxId");
        let subject = req_str_input(ctx, "subject");
        let customer_email = req_str_input(ctx, "customerEmail");
        let text = req_str_input(ctx, "text");
        let ctype = opt_nonempty_str(ctx, "type").unwrap_or("email");
        let mailbox_num: Value = match mailbox_str.trim().parse::<f64>() {
            Ok(n) if n.is_finite() => crate::connectors::groups::g6a::common::f64_to_json(n),
            _ if mailbox_str.trim().is_empty() => json!(0),
            _ => Value::Null,
        };
        let body = json!({
            "mailboxId": mailbox_num,
            "subject": subject,
            "type": ctype,
            "status": "active",
            "customer": { "email": customer_email },
            "threads": [{
                "type": "customer",
                "customer": { "email": customer_email },
                "text": text,
            }],
        });
        let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
        let reply = fetch_raw_ct(
            VENDOR,
            ctx,
            BASE,
            "POST",
            "/conversations",
            &auth,
            &[],
            Some(&body),
            TIMEOUT_MS,
            true,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            let msg = reply
                .json
                .as_ref()
                .and_then(|v| prop(v, "message").and_then(Value::as_str))
                .map(str::to_string)
                .unwrap_or_else(|| format!("Help Scout API error: HTTP {}", reply.status));
            return Err(standard_http_error(
                VENDOR,
                reply.status,
                msg,
                &reply.headers,
                ctx.now_ms(),
                Some(false),
                Some(redact_hs),
            ));
        }
        let location = reply
            .headers
            .get("location")
            .map(String::as_str)
            .unwrap_or("");
        let id = location.split('/').next_back().unwrap_or("");
        let wid = written_id(VENDOR, NAME, Some(&Value::String(id.to_string())))?;
        Ok(json!({ "conversationId": wid }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("helpscout.helpscout_api_request", 1, api_request),
        action_entry("helpscout.helpscout_list_conversations", 2, RepeatSafety::ReadOnly, list_conversations),
        action_entry("helpscout.helpscout_get_conversation", 2, RepeatSafety::ReadOnly, get_conversation),
        action_entry("helpscout.helpscout_list_customers", 3, RepeatSafety::ReadOnly, list_customers),
        action_entry("helpscout.helpscout_create_conversation", 2, RepeatSafety::Unsafe, create_conversation),
    ]
}
