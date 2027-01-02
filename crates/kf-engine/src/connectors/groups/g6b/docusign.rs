//! DocuSign native G6b actions:
//! - `docusign.docusign_api_request@1`
//! - `docusign.docusign_get_envelope@1`
//! - `docusign.docusign_list_envelopes@1`
//! - `docusign.docusign_send_envelope@2`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, http_status_error, js_num_val, normalize_base_url, redact_basic_bearer,
    require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::idempotency::run_idempotency_key;
use crate::connectors::object_access::{as_array, prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "docusign";
const TIMEOUT_MS: u64 = 30_000;
const AUTH_TYPES: &[&str] = &["API_KEY", "DOCUSIGN_OAUTH2"];

fn redact_ds(s: &str) -> String {
    static RE_TOKEN: OnceLock<Regex> = OnceLock::new();
    let s1 = redact_basic_bearer(s);
    RE_TOKEN
        .get_or_init(|| Regex::new(r"(?i)(access_token=)[^&\s]*").unwrap())
        .replace_all(&s1, "${1}[REDACTED]")
        .into_owned()
}

fn ds_creds(ctx: &ConnectorContext<'_>) -> Result<(String, String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, AUTH_TYPES)?;
    let base_url = normalize_base_url(cred_str(conn, "baseUrl"));
    let account_id = cred_str(conn, "accountId");
    let token = cred_str(conn, "accessToken");
    let acct_seg = path_seg(VENDOR, "accountId", account_id)?;
    Ok((
        format!("{base_url}/v2.1/accounts/{acct_seg}"),
        token.to_string(),
        account_id.to_string(),
    ))
}

fn ds_status_error(
    reply: &crate::connectors::groups::g2::common::HttpReply,
    now_ms: i64,
) -> ConnectorError {
    // Node `docusignFetch` throws `new Error("DocuSign API error: HTTP {status}")` and
    // `docusign.errors.ts::extractMessage` returns `e.message` before inspecting JSON.
    let msg = format!("DocuSign API error: HTTP {}", reply.status);
    http_status_error(
        VENDOR,
        reply.status,
        redact_ds(&msg),
        &reply.headers,
        now_ms,
        None,
    )
}

fn role_of(recipient: &Value) -> Result<String, ConnectorError> {
    static DIGITS_RE: OnceLock<Regex> = OnceLock::new();
    let role_name = prop(recipient, "roleName")
        .and_then(Value::as_str)
        .map(js_trim)
        .filter(|s| !s.is_empty());
    let rec_id = prop(recipient, "recipientId")
        .and_then(Value::as_str)
        .map(js_trim)
        .filter(|s| !s.is_empty())
        .filter(|s| !DIGITS_RE.get_or_init(|| Regex::new(r"^\d+$").unwrap()).is_match(s));
    if let Some(r) = role_name.or(rec_id) {
        return Ok(r.to_string());
    }
    let email = str_val(prop(recipient, "email"), "");
    Err(ConnectorError::plain(
        "CONNECTOR_API_ERROR",
        VENDOR,
        format!(
            "The recipient {email} has no roleName. With a template, each recipient needs the name of a role in it, such as {{\"email\": \"...\", \"name\": \"...\", \"roleName\": \"Client\"}}. No envelope was sent."
        ),
    ))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token, _) = ds_creds(ctx)?;
        run_dynamic_passthrough(
            VENDOR,
            "DocuSign API Request",
            &base_url,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn send_envelope<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token, _) = ds_creds(ctx)?;
        let mut body = Map::new();
        body.insert(
            "emailSubject".to_string(),
            Value::String(req_str_input(ctx, "emailSubject").to_string()),
        );
        body.insert(
            "status".to_string(),
            Value::String(opt_str_input(ctx, "status").unwrap_or("sent").to_string()),
        );

        let template_id = opt_str_input(ctx, "templateId").filter(|s| !s.is_empty());
        let recipients = ctx
            .inputs
            .get("recipients")
            .filter(|v| v.is_array())
            .map(as_array);
        let mut has_routing_order = false;

        if let Some(tid) = template_id {
            body.insert("templateId".to_string(), Value::String(tid.to_string()));
            if let Some(recs) = recipients
                && !recs.is_empty()
            {
                let mut roles = Vec::with_capacity(recs.len());
                for r in recs {
                    let role = role_of(r)?;
                    let mut obj = Map::new();
                    obj.insert("email".to_string(), Value::String(str_val(prop(r, "email"), "")));
                    obj.insert("name".to_string(), Value::String(str_val(prop(r, "name"), "")));
                    obj.insert("roleName".to_string(), Value::String(role));
                    if let Some(ro) = prop(r, "routingOrder")
                        .and_then(Value::as_str)
                        .map(js_trim)
                        .filter(|s| !s.is_empty())
                    {
                        has_routing_order = true;
                        obj.insert("routingOrder".to_string(), Value::String(ro.to_string()));
                    }
                    roles.push(Value::Object(obj));
                }
                body.insert("templateRoles".to_string(), Value::Array(roles));
            }
        } else {
            if let Some(recs) = recipients
                && !recs.is_empty()
            {
                let signers: Vec<Value> = recs
                    .iter()
                    .enumerate()
                    .map(|(i, r)| {
                        let fallback_idx = (i + 1).to_string();
                        json!({
                            "email": str_val(prop(r, "email"), ""),
                            "name": str_val(prop(r, "name"), ""),
                            "recipientId": prop(r, "recipientId").cloned().unwrap_or_else(|| Value::String(fallback_idx.clone())),
                            "routingOrder": prop(r, "routingOrder").cloned().unwrap_or_else(|| Value::String(fallback_idx)),
                        })
                    })
                    .collect();
                body.insert("recipients".to_string(), json!({ "signers": signers }));
            }
            if let Some(docs) = ctx.inputs.get("documents").filter(|v| v.is_array())
                && !as_array(docs).is_empty()
            {
                body.insert("documents".to_string(), docs.clone());
            }
        }

        let query = if template_id.is_some() && has_routing_order {
            "?change_routing_order=true"
        } else {
            ""
        };
        let idem_key = run_idempotency_key(&ctx.idempotency_context());
        let mut extra_headers: Vec<(&str, &str)> = Vec::new();
        if !idem_key.is_empty() {
            extra_headers.push(("X-DocuSign-Idempotency-Key", &idem_key));
        }

        let url = format!("{base_url}/envelopes{query}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[ConnectorAuth::prefixed_authorization("Bearer", &token)],
            &extra_headers,
            Some(&Value::Object(body)),
            None,
            TIMEOUT_MS,
            true,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(ds_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "DocuSign", true, true, &reply)?;
        let envelope_id = written_id(
            VENDOR,
            "DocuSign",
            Some(&Value::String(str_val(prop(&data, "envelopeId"), ""))),
        )?;
        Ok(json!({
            "envelopeId": envelope_id,
            "status": str_val(prop(&data, "status"), ""),
            "statusDateTime": str_val(prop(&data, "statusDateTime"), ""),
        }))
    })
}

fn get_envelope<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token, _) = ds_creds(ctx)?;
        let env_id = req_str_input(ctx, "envelopeId");
        let seg = path_seg(VENDOR, "envelopeId", env_id)?;
        let url = format!("{base_url}/envelopes/{seg}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::prefixed_authorization("Bearer", &token)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(ds_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "DocuSign", false, true, &reply)?;
        let envelope_id = found_id(
            VENDOR,
            "DocuSign",
            Some(&Value::String(str_val(prop(&data, "envelopeId"), ""))),
        )?;
        Ok(json!({
            "envelopeId": envelope_id,
            "status": str_val(prop(&data, "status"), ""),
            "emailSubject": str_val(prop(&data, "emailSubject"), ""),
            "sentDateTime": str_val(prop(&data, "sentDateTime"), ""),
            "completedDateTime": str_val(prop(&data, "completedDateTime"), ""),
        }))
    })
}

fn list_envelopes<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token, _) = ds_creds(ctx)?;
        let mut pairs: Vec<(&str, String)> = Vec::new();
        if let Some(fd) = opt_str_input(ctx, "fromDate").filter(|s| !s.is_empty()) {
            pairs.push(("from_date", fd.to_string()));
        }
        if let Some(td) = opt_str_input(ctx, "toDate").filter(|s| !s.is_empty()) {
            pairs.push(("to_date", td.to_string()));
        }
        if let Some(st) = opt_str_input(ctx, "status").filter(|s| !s.is_empty()) {
            pairs.push(("status", st.to_string()));
        }
        if let Some(cnt) = opt_i64_input(ctx, "count") {
            pairs.push(("count", cnt.to_string()));
        }
        let qs = build_query(&pairs);
        let url = if qs.is_empty() {
            format!("{base_url}/envelopes")
        } else {
            format!("{base_url}/envelopes?{qs}")
        };
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::prefixed_authorization("Bearer", &token)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(ds_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "DocuSign", false, true, &reply)?;
        let raw_size = prop(&data, "resultSetSize");
        let is_zero = raw_size.is_some_and(|v| {
            crate::connectors::object_access::num_val(Some(v), f64::NAN) == 0.0
        });
        let raw_envelopes = prop(&data, "envelopes");
        let listed: &[Value] = if is_zero && raw_envelopes.is_none() && data.is_object() {
            &[]
        } else {
            list_in(VENDOR, "DocuSign", raw_envelopes)?
        };
        let envelopes: Vec<Value> = listed
            .iter()
            .map(|e| {
                json!({
                    "envelopeId": str_val(prop(e, "envelopeId"), ""),
                    "status": str_val(prop(e, "status"), ""),
                    "emailSubject": str_val(prop(e, "emailSubject"), ""),
                    "createdDateTime": str_val(prop(e, "createdDateTime"), ""),
                    "sentDateTime": str_val(prop(e, "sentDateTime"), ""),
                })
            })
            .collect();
        let result_set_size = if raw_size.is_some_and(|v| !v.is_null()) {
            js_num_val(raw_size)
        } else {
            json!(envelopes.len())
        };
        Ok(json!({
            "envelopes": envelopes,
            "resultSetSize": result_set_size,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("docusign.docusign_api_request", 1, api_request),
        action_entry(
            "docusign.docusign_get_envelope",
            1,
            RepeatSafety::ReadOnly,
            get_envelope,
        ),
        action_entry(
            "docusign.docusign_list_envelopes",
            1,
            RepeatSafety::ReadOnly,
            list_envelopes,
        ),
        action_entry(
            "docusign.docusign_send_envelope",
            2,
            RepeatSafety::Unsafe,
            send_envelope,
        ),
    ]
}
