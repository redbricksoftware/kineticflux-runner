//! Constant Contact connector (G7, 5 steps).
//! Port of `runner/src/connectors/constantcontact/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, cred_str, fetch_raw_ct, opt_i64_input, opt_nonempty_str, opt_str_input,
    req_str_input, standard_http_error, unreadable_answer, written_id,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::pagination::cursor_of_link;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

fn cc_auth<'a>(
    ctx: &'a ConnectorContext<'_>,
    component: &str,
) -> Result<&'a ResolvedConnectorCreds, ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    match ctx.connection {
        Some(conn) if conn.auth_type == "API_KEY" => Ok(conn),
        Some(conn) => Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("{component}: expected API_KEY auth, got {}", conn.auth_type),
        )),
        None => Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Connector instance not found: {conn_id}"),
        )),
    }
}

fn require_arr(val: Option<&Value>) -> Result<&[Value], ConnectorError> {
    val.and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))
}

const VENDOR: &str = "constantcontact";
const NAME: &str = "Constant Contact";
const BASE: &str = "https://api.cc.email/v3";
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

const CC_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Constant Contact API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_cc(s: &str) -> String {
    let s1 = crate::connectors::groups::g6a::common::redact_basic_bearer(s);
    if let Ok(re) = regex::Regex::new(r"(?i)access_token=[^&\s]+") {
        re.replace_all(&s1, "access_token=[REDACTED]").into_owned()
    } else {
        s1
    }
}

async fn cc_fetch(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", api_key)];
    let writes = method != "GET";
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE,
        method,
        path,
        &auth,
        &[],
        body,
        TIMEOUT_MS,
        writes,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = reply
            .json
            .as_ref()
            .and_then(|data| {
                if let Some(arr) = data.as_array() {
                    arr.first().and_then(|first| {
                        prop(first, "error_message")
                            .or_else(|| prop(first, "message"))
                            .and_then(Value::as_str)
                    })
                } else {
                    prop(data, "message").and_then(Value::as_str)
                }
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("Constant Contact API error: HTTP {}", reply.status));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_cc),
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, writes, false));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&CC_PT, ctx).await })
}

fn list_contacts<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = cc_auth(ctx, "ConstantContactListContactsComponent")?;
        let key = cred_str(conn, "apiKey");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let status = opt_nonempty_str(ctx, "status");
        let cursor = opt_str_input(ctx, "cursor").filter(|s| !s.is_empty());
        let limit_s = limit.to_string();
        let mut first_params: Vec<(&str, &str)> = vec![
            ("limit", &limit_s),
            ("include_count", "true"),
        ];
        if let Some(st) = status {
            first_params.push(("status", st));
        }
        let query = super::url_page_query(cursor, &first_params);
        let result = cc_fetch(ctx, key, "GET", &format!("/contacts?{query}"), None).await?;
        let contacts = require_arr(prop(&result, "contacts"))?;
        let next_href = prop(&result, "_links")
            .and_then(|l| prop(l, "next"))
            .and_then(|n| prop(n, "href"))
            .and_then(Value::as_str);
        let next_cursor = cursor_of_link(VENDOR, next_href, cursor)?;
        let total_count = prop(&result, "contacts_count")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| {
                if cursor.is_some() || !next_cursor.is_empty() {
                    Value::Null
                } else {
                    json!(contacts.len())
                }
            });
        Ok(json!({
            "contacts": contacts,
            "totalCount": total_count,
            "nextCursor": next_cursor,
        }))
    })
}

fn create_contact<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = cc_auth(ctx, "ConstantContactCreateContactComponent")?;
        let key = cred_str(conn, "apiKey");
        let email = req_str_input(ctx, "email");
        let raw_first_name = ctx.inputs.get("firstName").and_then(Value::as_str);
        let raw_last_name = ctx.inputs.get("lastName").and_then(Value::as_str);
        let first_name = opt_nonempty_str(ctx, "firstName");
        let last_name = opt_nonempty_str(ctx, "lastName");
        let list_ids = opt_nonempty_str(ctx, "listIds");
        let create_source = opt_nonempty_str(ctx, "createSource").unwrap_or("Account");

        let mut body = serde_json::Map::new();
        body.insert(
            "email_address".into(),
            json!({ "address": email, "permission_to_send": "implicit" }),
        );
        body.insert("create_source".into(), json!(create_source));
        if let Some(f) = first_name {
            body.insert("first_name".into(), json!(f));
        }
        if let Some(l) = last_name {
            body.insert("last_name".into(), json!(l));
        }
        if let Some(ids) = list_ids {
            let memberships: Vec<String> = ids
                .split(',')
                .map(crate::input_schema::js_trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if !memberships.is_empty() {
                body.insert("list_memberships".into(), json!(memberships));
            }
        }
        let contact = cc_fetch(ctx, key, "POST", "/contacts", Some(&Value::Object(body))).await?;
        let cid = written_id(VENDOR, NAME, prop(&contact, "contact_id"))?;
        Ok(json!({
            "contactId": cid,
            "email": prop(&contact, "email_address")
                .and_then(|e| prop(e, "address"))
                .filter(|v| !v.is_null())
                .cloned()
                .unwrap_or_else(|| json!(email)),
            "firstName": prop(&contact, "first_name")
                .filter(|v| !v.is_null())
                .cloned()
                .or_else(|| raw_first_name.map(|s| json!(s)))
                .unwrap_or(Value::Null),
            "lastName": prop(&contact, "last_name")
                .filter(|v| !v.is_null())
                .cloned()
                .or_else(|| raw_last_name.map(|s| json!(s)))
                .unwrap_or(Value::Null),
        }))
    })
}

fn list_campaigns<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = cc_auth(ctx, "ConstantContactListCampaignsComponent")?;
        let key = cred_str(conn, "apiKey");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let cursor = opt_str_input(ctx, "cursor").filter(|s| !s.is_empty());
        let limit_s = limit.to_string();
        let query = super::url_page_query(cursor, &[("limit", &limit_s)]);
        let result = cc_fetch(ctx, key, "GET", &format!("/emails?{query}"), None).await?;
        let campaigns = require_arr(prop(&result, "campaigns"))?;
        let next_href = prop(&result, "_links")
            .and_then(|l| prop(l, "next"))
            .and_then(|n| prop(n, "href"))
            .and_then(Value::as_str);
        let next_cursor = cursor_of_link(VENDOR, next_href, cursor)?;
        let count = campaigns.len();
        Ok(json!({
            "campaigns": campaigns,
            "count": count,
            "nextCursor": next_cursor,
        }))
    })
}

fn list_contact_lists<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = cc_auth(ctx, "ConstantContactListContactListsComponent")?;
        let key = cred_str(conn, "apiKey");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let cursor = opt_str_input(ctx, "cursor").filter(|s| !s.is_empty());
        let limit_s = limit.to_string();
        let query = super::url_page_query(
            cursor,
            &[
                ("limit", &limit_s),
                ("include_count", "true"),
            ],
        );
        let result = cc_fetch(ctx, key, "GET", &format!("/contact_lists?{query}"), None).await?;
        let lists = require_arr(prop(&result, "lists"))?;
        let next_href = prop(&result, "_links")
            .and_then(|l| prop(l, "next"))
            .and_then(|n| prop(n, "href"))
            .and_then(Value::as_str);
        let next_cursor = cursor_of_link(VENDOR, next_href, cursor)?;
        let total_count = prop(&result, "lists_count")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| {
                if cursor.is_some() || !next_cursor.is_empty() {
                    Value::Null
                } else {
                    json!(lists.len())
                }
            });
        Ok(json!({
            "lists": lists,
            "totalCount": total_count,
            "nextCursor": next_cursor,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("constantcontact.constantcontact_api_request", 1, api_request),
        action_entry("constantcontact.constantcontact_list_contacts", 2, RepeatSafety::ReadOnly, list_contacts),
        action_entry("constantcontact.constantcontact_create_contact", 2, RepeatSafety::Unsafe, create_contact),
        action_entry("constantcontact.constantcontact_list_campaigns", 2, RepeatSafety::ReadOnly, list_campaigns),
        action_entry("constantcontact.constantcontact_list_contact_lists", 2, RepeatSafety::ReadOnly, list_contact_lists),
    ]
}
