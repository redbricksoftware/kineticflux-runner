//! Group G10: Zoho Books (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g10::common::{
    amount_of, assert_public_https_url, list_in_owned, path_seg_js, strip_trailing_slashes,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, opt_i64_input, req_str_input,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{as_obj_or_empty, standard_g9_error};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{encode_uri_component, passthrough_entry};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "zoho-books";
const NAME: &str = "Zoho Books";

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)Zoho-oauthtoken\s+[^\s,;\x22']+").unwrap())
        .replace_all(s, "Zoho-oauthtoken [REDACTED]")
        .into_owned()
}

fn zb_base(creds: &Value) -> String {
    if let Some(domain) = creds.get("apiDomain").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        format!("{}/books/v3", strip_trailing_slashes(domain))
    } else {
        creds
            .get("baseUrl")
            .and_then(Value::as_str)
            .unwrap_or("https://www.zohoapis.com/books/v3")
            .to_string()
    }
}

async fn zb_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base = zb_base(&conn.creds);
    assert_public_https_url(ctx, &base, "zoho-books.baseUrl", VENDOR)?;
    let org_id = cred_str(conn, "organizationId");
    let sep = if path.contains('?') { '&' } else { '?' };
    let url = format!("{base}{path}{sep}organization_id={}", encode_uri_component(org_id));
    let auth = [ConnectorAuth::raw_authorization(format!(
        "Zoho-oauthtoken {}",
        cred_str(conn, "accessToken")
    ))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        "GET",
        &auth,
        &[],
        Some("application/json"),
        None,
        None,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Zoho Books API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, false, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = zb_base(&conn.creds);
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
            None,
            vec![(
                "Authorization".to_string(),
                format!("Zoho-oauthtoken {}", cred_str(conn, "accessToken")),
            )],
            vec![(
                "organization_id".to_string(),
                cred_str(conn, "organizationId").to_string(),
            )],
        )
        .await
    })
}

fn run_get_invoice<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = path_seg_js(VENDOR, "invoiceId", req_str_input(ctx, "invoiceId"))?;
        let data = zb_get(ctx, &format!("/invoices/{id}")).await?;
        let inv = prop(&data, "invoice").unwrap_or(&data);
        let inv_id = str_val(prop(inv, "invoice_id"), "");
        found_id(VENDOR, NAME, Some(&Value::String(inv_id.clone())))?;
        let line_items = prop(inv, "line_items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(json!({
            "invoice_id": inv_id,
            "invoice_number": str_val(prop(inv, "invoice_number"), ""),
            "customer_name": str_val(prop(inv, "customer_name"), ""),
            "customer_id": str_val(prop(inv, "customer_id"), ""),
            "status": str_val(prop(inv, "status"), ""),
            "date": str_val(prop(inv, "date"), ""),
            "due_date": str_val(prop(inv, "due_date"), ""),
            "total": amount_of(prop(inv, "total")),
            "balance": amount_of(prop(inv, "balance")),
            "currency_code": str_val(prop(inv, "currency_code"), ""),
            "line_items": line_items,
        }))
    })
}

fn run_list_contacts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let data = zb_get(ctx, &format!("/contacts?page={page}")).await?;
        let contacts: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "contacts"))?
            .into_iter()
            .map(|v| {
                let mut m = match as_obj_or_empty(Some(&v)) {
                    Value::Object(map) => map,
                    _ => serde_json::Map::new(),
                };
                for k in ["contact_id", "contact_name", "company_name", "contact_type", "status", "email", "phone", "created_time"] {
                    let s = str_val(m.get(k), "");
                    m.insert(k.to_string(), json!(s));
                }
                Value::Object(m)
            })
            .collect();
        let count = contacts.len();
        Ok(json!({ "contacts": contacts, "count": count }))
    })
}

fn run_list_invoices<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let data = zb_get(ctx, &format!("/invoices?page={page}")).await?;
        let invoices: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "invoices"))?
            .into_iter()
            .map(|v| {
                let mut m = match as_obj_or_empty(Some(&v)) {
                    Value::Object(map) => map,
                    _ => serde_json::Map::new(),
                };
                for k in ["invoice_id", "invoice_number", "customer_name", "status", "date", "due_date", "currency_code"] {
                    let s = str_val(m.get(k), "");
                    m.insert(k.to_string(), json!(s));
                }
                for k in ["total", "balance"] {
                    let a = amount_of(m.get(k));
                    m.insert(k.to_string(), a);
                }
                Value::Object(m)
            })
            .collect();
        let count = invoices.len();
        Ok(json!({ "invoices": invoices, "count": count }))
    })
}

fn run_list_items<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let data = zb_get(ctx, &format!("/items?page={page}")).await?;
        let items: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "items"))?
            .into_iter()
            .map(|v| {
                let mut m = match as_obj_or_empty(Some(&v)) {
                    Value::Object(map) => map,
                    _ => serde_json::Map::new(),
                };
                for k in ["item_id", "name", "description", "unit", "sku", "status", "product_type"] {
                    let s = str_val(m.get(k), "");
                    m.insert(k.to_string(), json!(s));
                }
                let r = amount_of(m.get("rate"));
                m.insert("rate".to_string(), r);
                Value::Object(m)
            })
            .collect();
        let count = items.len();
        Ok(json!({ "items": items, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("zoho-books.zoho_books_api_request", 1, run_api_request),
        action_entry("zoho-books.zoho_books_get_invoice", 2, RepeatSafety::ReadOnly, run_get_invoice),
        action_entry("zoho-books.zoho_books_list_contacts", 1, RepeatSafety::ReadOnly, run_list_contacts),
        action_entry("zoho-books.zoho_books_list_invoices", 2, RepeatSafety::ReadOnly, run_list_invoices),
        action_entry("zoho-books.zoho_books_list_items", 2, RepeatSafety::ReadOnly, run_list_items),
    ]
}
