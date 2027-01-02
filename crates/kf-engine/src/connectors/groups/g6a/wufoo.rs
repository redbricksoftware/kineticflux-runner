//! Wufoo native G6a actions:
//! - `wufoo.wufoo_get_entries@3`
//! - `wufoo.wufoo_get_form_fields@1`
//! - `wufoo.wufoo_list_forms@1`

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, list_in, opt_i64_input, path_seg, req_str_input,
};
use crate::connectors::groups::g6a::common::{
    basic_auth, fetch_url, http_status_error, redact_basic_bearer, redact_json_field,
    require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{CheckedHost, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "wufoo";
const TIMEOUT_MS: u64 = 30_000;
const ENTRIES_PER_PAGE: usize = 100;

fn redact_wufoo(s: &str) -> String {
    let s = redact_basic_bearer(s);
    redact_json_field(&s, "apiKey")
}

fn wf_host(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let subdomain = cred_str(conn, "subdomain");
    let api_key = cred_str(conn, "apiKey");
    let host = CheckedHost::from_subdomain(VENDOR, subdomain, ".wufoo.com")?;
    Ok((format!("{}/api/v3", host.as_str()), api_key.to_string()))
}

fn wf_status_error(
    status: u16,
    json_body: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
) -> ConnectorError {
    let msg = json_body
        .and_then(|j| prop(j, "Text"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("Wufoo API error: HTTP {status}"));
    http_status_error(VENDOR, status, redact_wufoo(&msg), headers, now_ms, None)
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = wf_host(ctx)?;
        let basic = format!("Basic {}", B64_STD.encode(format!("{api_key}:").as_bytes()));
        run_dynamic_passthrough(
            VENDOR,
            "Wufoo API Request",
            &base_url,
            vec![("Authorization".to_string(), basic)],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn list_forms<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = wf_host(ctx)?;
        let url = format!("{base_url}/forms.json");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(&api_key, "")],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            false,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(wf_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let data = require_json_reply(VENDOR, "Wufoo", false, false, &reply)?;
        let forms = list_in(VENDOR, "Wufoo", prop(&data, "Forms"))?;
        Ok(json!({
            "forms": forms,
            "count": forms.len(),
        }))
    })
}

fn get_form_fields<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = wf_host(ctx)?;
        let form_hash = req_str_input(ctx, "formHash");
        let fh_seg = path_seg(VENDOR, "formHash", form_hash)?;
        let url = format!("{base_url}/forms/{fh_seg}/fields.json");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(&api_key, "")],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            false,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(wf_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let data = require_json_reply(VENDOR, "Wufoo", false, false, &reply)?;
        let fields = list_in(VENDOR, "Wufoo", prop(&data, "Fields"))?;
        Ok(json!({
            "fields": fields,
            "count": fields.len(),
        }))
    })
}

fn get_entries<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = wf_host(ctx)?;
        let form_hash = req_str_input(ctx, "formHash");
        let fh_seg = path_seg(VENDOR, "formHash", form_hash)?;
        let max_entries = opt_i64_input(ctx, "maxEntries").unwrap_or(1000).max(1) as usize;
        let mut all: Vec<Value> = Vec::new();
        loop {
            let url = format!(
                "{base_url}/forms/{fh_seg}/entries.json?pageStart={}&pageSize={ENTRIES_PER_PAGE}&sort=EntryId&sortDirection=ASC",
                all.len()
            );
            let reply = fetch_url(
                VENDOR,
                ctx,
                &url,
                "GET",
                &[basic_auth(&api_key, "")],
                &[],
                None,
                None,
                TIMEOUT_MS,
                false,
                false,
            )
            .await?;
            if !(200..300).contains(&reply.status) {
                return Err(wf_status_error(
                    reply.status,
                    reply.json.as_ref(),
                    &reply.headers,
                    ctx.now_ms(),
                ));
            }
            let data = require_json_reply(VENDOR, "Wufoo", false, true, &reply)?;
            let Some(page) = prop(&data, "Entries").and_then(Value::as_array) else {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Wufoo answered without a list of entries.",
                ));
            };
            let page_len = page.len();
            all.extend(page.iter().cloned());
            if page_len < ENTRIES_PER_PAGE || all.len() > max_entries {
                let has_more = all.len() > max_entries;
                all.truncate(max_entries);
                return Ok(json!({
                    "entries": all,
                    "count": all.len(),
                    "hasMore": has_more,
                }));
            }
        }
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("wufoo.wufoo_api_request", 1, api_request),
        action_entry(
            "wufoo.wufoo_get_entries",
            3,
            RepeatSafety::ReadOnly,
            get_entries,
        ),
        action_entry(
            "wufoo.wufoo_get_form_fields",
            1,
            RepeatSafety::ReadOnly,
            get_form_fields,
        ),
        action_entry(
            "wufoo.wufoo_list_forms",
            1,
            RepeatSafety::ReadOnly,
            list_forms,
        ),
    ]
}
