//! Group G8: Xero (5 actions).
//! - `xero.xero-list-contacts@1`
//! - `xero.xero-get-contact@1`
//! - `xero.xero-list-invoices@1`
//! - `xero.xero-create-invoice@2`
//! - `xero.xero_api_request@1`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, list_in, opt_i64_input, opt_nonempty_str,
    opt_str_input, path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::redact_basic_bearer;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, non_empty_str, read_json_g8, retry_after_num_only,
    status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::idempotency::idempotency_key_up_to;
use crate::connectors::object_access::{as_array, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "xero";
const NAME: &str = "Xero";
const BASE: &str = "https://api.xero.com/api.xro/2.0";

fn validate_tenant_id(tenant_id: &str) -> Result<String, ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if !RE
        .get_or_init(|| Regex::new(r"(?i)^[0-9a-f-]{36}$").unwrap())
        .is_match(tenant_id)
    {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Invalid Xero tenantId {tenant_id:?}. Expected a 36-character UUID."),
        ));
    }
    Ok(tenant_id.to_string())
}

fn extract_xero_msg(body: Option<&Value>) -> String {
    let Some(b) = body else {
        return "Xero request failed".to_string();
    };
    if let Some(d) = non_empty_str(prop(b, "Detail")) {
        return redact_basic_bearer(d);
    }
    if let Some(t) = non_empty_str(prop(b, "Title")) {
        return redact_basic_bearer(t);
    }
    if let Some(m) = non_empty_str(prop(b, "Message")) {
        let mut out = m.to_string();
        if let Some(val_errs) = prop(b, "Elements")
            .map(as_array)
            .and_then(|a| a.first())
            .and_then(|e| prop(e, "ValidationErrors"))
            .map(as_array)
            .filter(|a| !a.is_empty())
        {
            let joined: Vec<String> = val_errs
                .iter()
                .map(|ve| {
                    non_empty_str(prop(ve, "Message"))
                        .map(str::to_string)
                        .unwrap_or_else(|| crate::connectors::groups::g8::common::js_str(Some(ve)))
                })
                .collect();
            if !joined.is_empty() {
                out = format!("{out}: {}", joined.join("; "));
            }
        }
        return redact_basic_bearer(&out);
    }
    "Xero request failed".to_string()
}

fn wrap_xero_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
) -> ConnectorError {
    let msg = extract_xero_msg(data);
    match status {
        401 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Xero authentication failed — the access token may be expired. Reconnect via the OAuth flow. {msg}"
            )
            .trim()
            .to_string(),
            Some(status),
            false,
            None,
        ),
        403 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Xero access denied — the connection may lack required scopes or the tenant ID may be wrong. {msg}"
            )
            .trim()
            .to_string(),
            Some(status),
            false,
            None,
        ),
        429 => {
            let ra = retry_after_num_only(headers.get("retry-after").map(String::as_str));
            make_err("CONNECTOR_RATE_LIMITED", VENDOR, msg, Some(status), true, ra)
        }
        s if s >= 500 => make_err(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            msg,
            Some(status),
            true,
            None,
        ),
        _ => {
            let (code, retryable) = status_failure_code(status);
            make_err(code, VENDOR, msg, Some(status), retryable, None)
        }
    }
}

async fn xero_fetch(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    idempotency_key: Option<&str>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["XERO_OAUTH2"])?;
    let tenant_id = validate_tenant_id(cred_str(conn, "tenantId"))?;
    let tok = cred_str(conn, "accessToken").to_string();
    let url = format!("{BASE}{path}");
    let auth = [ConnectorAuth::Bearer(tok)];
    let mut extra = vec![("xero-tenant-id", tenant_id.as_str())];
    if let Some(ik) = idempotency_key.filter(|s| !s.is_empty()) {
        extra.push(("idempotency-key", ik));
    }
    let writes = method != "GET";
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &extra,
        Some("application/json"),
        body,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        return Err(wrap_xero_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
        ));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn list_query_path(ctx: &ConnectorContext<'_>, resource: &str) -> String {
    let mut pairs = Vec::new();
    if let Some(p) = opt_i64_input(ctx, "page") {
        pairs.push(("page", p.to_string()));
    }
    if let Some(w) = opt_nonempty_str(ctx, "where") {
        pairs.push(("where", w.to_string()));
    }
    if pairs.is_empty() {
        resource.to_string()
    } else {
        format!("{resource}?{}", build_query(&pairs))
    }
}

fn run_list_contacts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let path = list_query_path(ctx, "/Contacts");
        let resp = xero_fetch(ctx, "GET", &path, None, None).await?;
        let contacts = list_in(VENDOR, NAME, prop(&resp, "Contacts"))?.to_vec();
        Ok(json!({ "contacts": contacts }))
    })
}

fn run_get_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let cid = path_seg(VENDOR, "contactId", req_str_input(ctx, "contactId"))?;
        let resp = xero_fetch(ctx, "GET", &format!("/Contacts/{cid}"), None, None).await?;
        let contacts = list_in(VENDOR, NAME, prop(&resp, "Contacts"))?;
        let contact = contacts.first().cloned().unwrap_or(Value::Null);
        Ok(json!({ "contact": contact }))
    })
}

fn run_list_invoices<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let path = list_query_path(ctx, "/Invoices");
        let resp = xero_fetch(ctx, "GET", &path, None, None).await?;
        let invoices = list_in(VENDOR, NAME, prop(&resp, "Invoices"))?.to_vec();
        Ok(json!({ "invoices": invoices }))
    })
}

fn run_create_invoice<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let contact_id = req_str_input(ctx, "contactId");
        let inv_type = opt_str_input(ctx, "type").unwrap_or("ACCREC");
        let items = ctx
            .inputs
            .get("lineItems")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let line_items: Vec<Value> = items
            .iter()
            .map(|i| {
                let mut m = Map::new();
                m.insert(
                    "Description".to_string(),
                    prop(i, "description").cloned().unwrap_or(json!("")),
                );
                m.insert(
                    "Quantity".to_string(),
                    prop(i, "quantity").cloned().unwrap_or(json!(0)),
                );
                m.insert(
                    "UnitAmount".to_string(),
                    prop(i, "unitAmount").cloned().unwrap_or(json!(0)),
                );
                if let Some(ac) = prop(i, "accountCode").filter(|v| !v.is_null()) {
                    m.insert("AccountCode".to_string(), ac.clone());
                }
                Value::Object(m)
            })
            .collect();
        let body = json!({
            "Invoices": [{
                "Type": inv_type,
                "Contact": { "ContactID": contact_id },
                "LineItems": line_items,
            }]
        });
        let ik = idempotency_key_up_to(128, &ctx.idempotency_context());
        let resp = xero_fetch(ctx, "POST", "/Invoices", Some(&body), Some(&ik)).await?;
        let invoice = prop(&resp, "Invoices")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or(Value::Null);
        written_id(VENDOR, NAME, prop(&invoice, "InvoiceID"))?;
        Ok(json!({ "invoice": invoice }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["XERO_OAUTH2"])?;
        let tenant_id = validate_tenant_id(cred_str(conn, "tenantId"))?;
        let tok = cred_str(conn, "accessToken").to_string();
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![
                ("Authorization".to_string(), format!("Bearer {tok}")),
                ("Xero-tenant-id".to_string(), tenant_id),
            ],
            Vec::new(),
        )
        .await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry(
            "xero.xero-list-contacts",
            1,
            RepeatSafety::ReadOnly,
            run_list_contacts,
        ),
        action_entry(
            "xero.xero-get-contact",
            1,
            RepeatSafety::ReadOnly,
            run_get_contact,
        ),
        action_entry(
            "xero.xero-list-invoices",
            1,
            RepeatSafety::ReadOnly,
            run_list_invoices,
        ),
        action_entry(
            "xero.xero-create-invoice",
            2,
            RepeatSafety::IdempotentForMinutes,
            run_create_invoice,
        ),
        passthrough_entry("xero.xero_api_request", 1, run_api_request),
    ]
}
