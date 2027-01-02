//! Marketo Engage connector (G12, 5 steps).
//! Port of `runner/src/connectors/marketo/*`.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use super::common::{build_qs, numeric_retry_after_ms};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_bool_input, opt_nonempty_str, path_seg, req_str_input,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::fetch_url;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough_dynamic};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "marketo";
const NAME: &str = "Marketo";
const TIMEOUT_MS: u64 = 30_000;
const MAX_CAMPAIGNS: usize = 10_000;
const MAX_LEADS: usize = 10_000;

fn is_valid_munchkin(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]{3}-[A-Z]{3}-[0-9]{3}$").unwrap())
        .is_match(s)
}

fn marketo_base(munchkin: &str, json_quote: bool) -> Result<String, ConnectorError> {
    if !is_valid_munchkin(munchkin) {
        let msg = if json_quote {
            format!(
                "Invalid Marketo munchkinId {}. Must match 123-ABC-456 format.",
                crate::hash::format_js_string(munchkin)
            )
        } else {
            format!("Invalid Marketo munchkinId: \"{munchkin}\". Must match 123-ABC-456 format.")
        };
        return Err(ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg));
    }
    Ok(format!("https://{munchkin}.mktorest.com/rest/v1"))
}

fn redact_marketo(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    static RE4: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)([?&]client_secret=)[^&\s]*").unwrap())
        .replace_all(s, "${1}[REDACTED]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"(?i)([?&]client_id=)[^&\s]*").unwrap())
        .replace_all(&s1, "${1}[REDACTED]");
    let s3 = RE3
        .get_or_init(|| Regex::new(r"(?i)([?&]access_token=)[^&\s]*").unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    RE4.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s3, "Bearer [REDACTED]")
        .into_owned()
}

fn extract_msg(body: Option<&Value>) -> Option<String> {
    let b = body?;
    if !b.is_object() {
        return None;
    }
    for k in ["message", "error_description", "error"] {
        if let Some(s) = prop(b, k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
            return Some(redact_marketo(s));
        }
    }
    None
}

fn wrap_http_error(status: u16, body: Option<&Value>, retry_after: Option<&str>) -> ConnectorError {
    let extracted = extract_msg(body);
    let (code, msg, retryable, ra) = match status {
        401 | 403 => {
            let m = extracted.unwrap_or_else(|| "Marketo authentication failed".to_string());
            (
                "CONNECTOR_AUTH_FAILED",
                format!("Marketo access denied (HTTP {status}) — the credentials may be invalid or lack required permissions. {m}").trim().to_string(),
                false,
                None,
            )
        }
        429 => (
            "CONNECTOR_RATE_LIMITED",
            extracted.unwrap_or_else(|| "Marketo rate limit exceeded".to_string()),
            true,
            numeric_retry_after_ms(retry_after),
        ),
        500..=599 => (
            "CONNECTOR_NETWORK_ERROR",
            extracted.unwrap_or_else(|| "Marketo server error".to_string()),
            true,
            None,
        ),
        _ => (
            "CONNECTOR_API_ERROR",
            extracted.unwrap_or_else(|| format!("Marketo request failed (HTTP {status})")),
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

fn wrap_envelope_error(errors: &[Value], context: &str) -> ConnectorError {
    let first = errors.first();
    let code_num = first
        .and_then(|e| prop(e, "code"))
        .and_then(|v| {
            crate::connectors::groups::g6a::common::json_whole_i64(v)
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(0);
    let code_display = first
        .and_then(|e| prop(e, "code"))
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => "0".to_string(),
        })
        .unwrap_or_else(|| "0".to_string());
    let message = first
        .and_then(|e| prop(e, "message"))
        .and_then(Value::as_str)
        .unwrap_or("Unknown Marketo error");
    let (err_code, msg, retryable) = if code_num == 601 || code_num == 602 {
        (
            "CONNECTOR_AUTH_FAILED",
            format!(
                "Marketo authentication error during {context} (code {code_display}): {message}. Reconnect the connector."
            ),
            false,
        )
    } else if code_num == 606 || code_num == 615 {
        (
            "CONNECTOR_RATE_LIMITED",
            format!(
                "Marketo rate/concurrency limit during {context} (code {code_display}): {message}"
            ),
            true,
        )
    } else {
        (
            "CONNECTOR_API_ERROR",
            format!("Marketo API error during {context} (code {code_display}): {message}"),
            false,
        )
    };
    let mut err = ConnectorError::plain(err_code, VENDOR, msg);
    err.retryable = retryable;
    err.vendor_error = Some(Value::Array(errors.to_vec()).to_string());
    err
}

async fn marketo_req(
    ctx: &ConnectorContext<'_>,
    base: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let writes = method != "GET";
    let clean = path.trim_start_matches('/');
    let url = format!("{base}/{clean}");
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
    let parsed = if !(200..300).contains(&reply.status) {
        return Err(wrap_http_error(
            reply.status,
            reply.json.as_ref(),
            reply.headers.get("retry-after").map(String::as_str),
        ));
    } else if reply.status == 204 {
        return Err(unreadable_answer(VENDOR, NAME, writes, false));
    } else if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    } else {
        reply
            .json
            .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))?
    };
    match prop(&parsed, "success") {
        Some(Value::Bool(false)) => {
            let errs = prop(&parsed, "errors").map(as_array).unwrap_or(&[]);
            let ctx_path = clean.split('?').next().unwrap_or(clean);
            Err(wrap_envelope_error(errs, &format!("{method} {ctx_path}")))
        }
        Some(Value::Bool(true)) => Ok(parsed),
        _ => Err(unreadable_answer(VENDOR, NAME, writes, false)),
    }
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["MARKETO_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = marketo_base(cred_str(conn, "munchkinId"), true)?;
        run_passthrough_dynamic(
            ctx,
            VENDOR,
            "Marketo API Request",
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            vec![],
        )
        .await
    })
}

fn create_lead<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["MARKETO_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = marketo_base(cred_str(conn, "munchkinId"), false)?;
        let email = req_str_input(ctx, "email");
        let mut lead_input = serde_json::Map::new();
        lead_input.insert("email".into(), json!(email));
        for k in ["firstName", "lastName", "company"] {
            if let Some(v) = opt_nonempty_str(ctx, k) {
                lead_input.insert(k.into(), json!(crate::input_schema::js_trim(v)));
            }
        }
        let body = json!({
            "action": "createOrUpdate",
            "lookupField": "email",
            "input": [Value::Object(lead_input)],
        });
        let env = marketo_req(ctx, &base, token, "POST", "leads.json", Some(&body)).await?;
        let first = prop(&env, "result")
            .and_then(Value::as_array)
            .and_then(|a| a.first());
        if first
            .and_then(|f| prop(f, "status"))
            .and_then(Value::as_str)
            == Some("skipped")
        {
            let reasons: Vec<String> = first
                .and_then(|f| prop(f, "reasons"))
                .map(as_array)
                .unwrap_or(&[])
                .iter()
                .filter_map(|r| {
                    let m = str_val(prop(r, "message"), "");
                    if !m.is_empty() {
                        Some(m)
                    } else {
                        let c = str_val(prop(r, "code"), "");
                        if !c.is_empty() { Some(c) } else { None }
                    }
                })
                .collect();
            let detail = if reasons.is_empty() {
                "it gave no reason".to_string()
            } else {
                reasons.join("; ")
            };
            let mut err = ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Marketo did not write the lead: {detail}"),
            );
            err.vendor_error = Some("skipped".to_string());
            return Err(err);
        }
        let lead_id = written_id(VENDOR, NAME, first.and_then(|f| prop(f, "id")))?;
        let status = first
            .and_then(|f| prop(f, "status"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        Ok(json!({
            "leadId": lead_id,
            "status": status,
            "result": first.cloned().unwrap_or(Value::Null),
        }))
    })
}

/// One page of a list, and the token of the next one.
async fn marketo_page(ctx: &ConnectorContext<'_>, base: &str, token: &str, path: &str, not_a_list: &str) -> Result<crate::connectors::pagination::Page<Value, String>, ConnectorError> {
    let env = marketo_req(ctx, base, token, "GET", path, None).await?;
    let items = match prop(&env, "result") {
        None => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(_) => return Err(ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, not_a_list)),
    };
    let is_last = prop(&env, "moreResult") == Some(&Value::Bool(false));
    let next = prop(&env, "nextPageToken").and_then(Value::as_str).filter(|_| !is_last).map(str::to_string);
    Ok(crate::connectors::pagination::Page { items, next })
}

fn list_campaigns<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["MARKETO_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = marketo_base(cred_str(conn, "munchkinId"), false)?;
        let is_active = opt_bool_input(ctx, "isActive").unwrap_or(false);
        let base = &base;
        let (campaigns, truncated) = crate::connectors::pagination::collect_pages(MAX_CAMPAIGNS, |next: Option<String>| async move {
            let path = match next.as_deref().filter(|next| !next.is_empty()) {
                Some(next) => format!("campaigns.json?{}", build_qs(&[("nextPageToken", next)])),
                None => "campaigns.json".to_string(),
            };
            let not_a_list = if is_active { "result.filter is not a function" } else { "more is not iterable" };
            let mut page = marketo_page(ctx, base, token, &path, not_a_list).await?;
            page.items.retain(|campaign| !is_active || prop(campaign, "active") == Some(&Value::Bool(true)));
            Ok(page)
        })
        .await?;
        let count = campaigns.len();
        Ok(json!({
            "campaigns": campaigns,
            "count": count,
            "truncated": truncated,
        }))
    })
}

fn list_leads<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["MARKETO_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = marketo_base(cred_str(conn, "munchkinId"), false)?;
        let emails = req_str_input(ctx, "emails");
        let fields = opt_nonempty_str(ctx, "fields").map(crate::input_schema::js_trim);
        let base = &base;
        let (leads, truncated) = crate::connectors::pagination::collect_pages(MAX_LEADS, |next: Option<String>| async move {
            let mut pairs = vec![("filterType", "email"), ("filterValues", emails)];
            if let Some(f) = fields.filter(|s| !s.is_empty()) {
                pairs.push(("fields", f));
            }
            if let Some(next) = next.as_deref().filter(|next| !next.is_empty()) {
                pairs.push(("nextPageToken", next));
            }
            marketo_page(ctx, base, token, &format!("leads.json?{}", build_qs(&pairs)), "more is not iterable").await
        })
        .await?;
        let count = leads.len();
        Ok(json!({
            "leads": leads,
            "count": count,
            "truncated": truncated,
        }))
    })
}

fn trigger_campaign<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["MARKETO_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = marketo_base(cred_str(conn, "munchkinId"), false)?;
        let campaign_id = super::common::val_to_str(ctx.inputs.get("campaignId"));
        let lead_ids_raw = req_str_input(ctx, "leadIds");
        static RE_POS_INT: OnceLock<Regex> = OnceLock::new();
        let re = RE_POS_INT.get_or_init(|| Regex::new(r"^[1-9]\d*$").unwrap());
        let mut leads: Vec<Value> = Vec::new();
        for part in lead_ids_raw.split(',') {
            let s = crate::input_schema::js_trim(part);
            if s.is_empty() {
                continue;
            }
            let id_opt = if re.is_match(s) {
                s.parse::<i64>().ok().filter(|&n| n <= 9_007_199_254_740_991)
            } else {
                None
            };
            let Some(id) = id_opt else {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("Invalid lead ID: \"{s}\". Lead IDs must be positive integers."),
                ));
            };
            leads.push(json!({ "id": id }));
        }
        if leads.is_empty() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "At least one valid lead ID is required",
            ));
        }
        let seg = path_seg(VENDOR, "campaignId", &campaign_id)?;
        let env = marketo_req(
            ctx,
            &base,
            token,
            "POST",
            &format!("campaigns/{seg}/trigger.json"),
            Some(&json!({ "input": { "leads": leads } })),
        )
        .await?;
        let req_id = prop(&env, "requestId")
            .and_then(Value::as_str)
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null);
        Ok(json!({
            "success": prop(&env, "success").cloned().unwrap_or(Value::Bool(true)),
            "requestId": req_id,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("marketo.marketo_api_request", 1, api_request),
        action_entry("marketo.marketo-create-lead", 2, RepeatSafety::Idempotent, create_lead),
        action_entry("marketo.marketo-list-campaigns", 2, RepeatSafety::ReadOnly, list_campaigns),
        action_entry("marketo.marketo-list-leads", 2, RepeatSafety::ReadOnly, list_leads),
        action_entry("marketo.marketo-trigger-campaign", 2, RepeatSafety::Unsafe, trigger_campaign),
    ]
}
