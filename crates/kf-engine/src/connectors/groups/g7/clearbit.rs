//! Clearbit connector (G7, 4 steps).
//! Port of `runner/src/connectors/clearbit/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_nonempty_str, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::{fetch_url, js_as_record};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "clearbit";
const NAME: &str = "Clearbit";
const PERSON_BASE: &str = "https://person.clearbit.com/v2";
const COMPANY_BASE: &str = "https://company.clearbit.com/v2";
const PROSPECTOR_BASE: &str = "https://prospector.clearbit.com/v1";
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

const CLEARBIT_PERSON_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Clearbit API Request",
    base_url: PERSON_BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

const CLEARBIT_COMPANY_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Clearbit API Request",
    base_url: COMPANY_BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

const CLEARBIT_PROSPECTOR_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Clearbit API Request",
    base_url: PROSPECTOR_BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_clearbit(s: &str) -> String {
    let s1 = crate::connectors::groups::g6a::common::redact_basic_bearer(s);
    if let Ok(re) = regex::Regex::new(r"(?i)api_key=[^&\s]+") {
        re.replace_all(&s1, "api_key=[REDACTED]").into_owned()
    } else {
        s1
    }
}

fn numeric_retry_after_ms(raw: Option<&str>) -> Option<u64> {
    let s = raw?;
    let n = s.trim().parse::<f64>().ok()?;
    if n.is_finite() {
        if n >= 0.0 { Some((n * 1000.0) as u64) } else { None }
    } else {
        None
    }
}

async fn clearbit_fetch(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    url: &str,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", api_key)];
    let reply = fetch_url(
        VENDOR,
        ctx,
        url,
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

    if reply.status == 202 {
        let mut err = ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Clearbit lookup queued — the enrichment is being processed asynchronously and is not yet available. Retry after a few seconds.",
        );
        err.retryable = true;
        err.status = Some(202);
        return Err(err);
    }

    if !(200..300).contains(&reply.status) {
        let raw_msg = reply
            .json
            .as_ref()
            .and_then(|v| prop(v, "error").and_then(|e| prop(e, "message")).and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Clearbit API error: HTTP {}", reply.status));
        let msg = redact_clearbit(&raw_msg);
        let (code, retryable) = match reply.status {
            401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
            429 => ("CONNECTOR_RATE_LIMITED", true),
            500..=599 => ("CONNECTOR_NETWORK_ERROR", true),
            _ => ("CONNECTOR_API_ERROR", false),
        };
        let retry_after_ms = if code == "CONNECTOR_RATE_LIMITED" {
            numeric_retry_after_ms(reply.headers.get("retry-after").map(String::as_str))
        } else {
            None
        };
        let mut err = ConnectorError::plain(code, VENDOR, msg);
        err.retryable = retryable;
        err.status = Some(reply.status);
        err.retry_after_ms = retry_after_ms;
        return Err(err);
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
    Box::pin(async move {
        let raw_path = ctx.inputs.get("path").and_then(Value::as_str).unwrap_or("");
        crate::connectors::passthrough::validate_passthrough_path(raw_path, VENDOR, None)?;
        let host_key = match ctx.inputs.get("apiHost") {
            None | Some(Value::Null) => "person".to_string(),
            Some(Value::String(s)) => {
                let t = crate::input_schema::js_trim(s);
                if t.is_empty() {
                    "person".to_string()
                } else {
                    t.to_string()
                }
            }
            Some(other) => other.to_string(),
        };
        let pt = match host_key.as_str() {
            "person" => &CLEARBIT_PERSON_PT,
            "company" => &CLEARBIT_COMPANY_PT,
            "prospector" => &CLEARBIT_PROSPECTOR_PT,
            other => {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!(
                        "Unknown API host {}. Choose one of: person, company, prospector.",
                        crate::hash::format_js_string(other)
                    ),
                ));
            }
        };
        run_passthrough(pt, ctx).await
    })
}

fn enrich_person<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let email = req_str_input(ctx, "email");
        let qs = build_query(&[("email", email.to_string())]);
        let raw = clearbit_fetch(ctx, key, &format!("{PERSON_BASE}/people/find?{qs}")).await?;
        let person = js_as_record(&raw);
        found_id(VENDOR, NAME, prop(&person, "id"))?;
        let emp = prop(&person, "employment");
        let title = emp
            .and_then(|e| prop(e, "title"))
            .or_else(|| prop(&person, "title"))
            .cloned()
            .unwrap_or(Value::Null);
        let li_handle = str_val(
            prop(&person, "linkedin").and_then(|l| prop(l, "handle")),
            "",
        );
        Ok(json!({
            "id": prop(&person, "id").cloned().unwrap_or(Value::Null),
            "fullName": prop(&person, "name").and_then(|n| prop(n, "fullName")).cloned().unwrap_or(Value::Null),
            "email": prop(&person, "email").cloned().unwrap_or(Value::Null),
            "title": title,
            "companyName": emp.and_then(|e| prop(e, "name")).cloned().unwrap_or(Value::Null),
            "role": emp.and_then(|e| prop(e, "role")).cloned().unwrap_or(Value::Null),
            "seniority": emp.and_then(|e| prop(e, "seniority")).cloned().unwrap_or(Value::Null),
            "linkedinHandle": if li_handle.is_empty() { Value::Null } else { Value::String(li_handle) },
        }))
    })
}

fn enrich_company<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let domain = req_str_input(ctx, "domain");
        let qs = build_query(&[("domain", domain.to_string())]);
        let raw = clearbit_fetch(ctx, key, &format!("{COMPANY_BASE}/companies/find?{qs}")).await?;
        let company = js_as_record(&raw);
        found_id(VENDOR, NAME, prop(&company, "id"))?;
        let cat = prop(&company, "category");
        let metrics = prop(&company, "metrics");
        Ok(json!({
            "id": prop(&company, "id").cloned().unwrap_or(Value::Null),
            "name": prop(&company, "name").cloned().unwrap_or(Value::Null),
            "domain": prop(&company, "domain").cloned().unwrap_or(Value::Null),
            "sector": cat.and_then(|c| prop(c, "sector")).cloned().unwrap_or(Value::Null),
            "industry": cat.and_then(|c| prop(c, "industry")).cloned().unwrap_or(Value::Null),
            "employeesRange": metrics.and_then(|m| prop(m, "employeesRange")).cloned().unwrap_or(Value::Null),
            "annualRevenue": metrics.and_then(|m| prop(m, "annualRevenue")).cloned().unwrap_or(Value::Null),
        }))
    })
}

fn find_prospects<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let domain = req_str_input(ctx, "domain");
        let mut pairs = vec![("domain", domain.to_string())];
        if let Some(r) = ctx.inputs.get("role").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            pairs.push(("role", r.to_string()));
        }
        if let Some(s) = opt_nonempty_str(ctx, "seniority") {
            pairs.push(("seniority", s.to_string()));
        }
        if let Some(ps) = opt_i64_input(ctx, "pageSize") {
            pairs.push(("page_size", ps.to_string()));
        }
        if let Some(p) = opt_i64_input(ctx, "page") {
            pairs.push(("page", p.to_string()));
        }
        let qs = build_query(&pairs);
        let raw = clearbit_fetch(ctx, key, &format!("{PROSPECTOR_BASE}/people/search?{qs}")).await?;
        let results: Vec<Value> = list_in(VENDOR, NAME, prop(&raw, "results"))?
            .iter()
            .map(js_as_record)
            .collect();
        let total = prop(&raw, "total")
            .filter(|v| !v.is_null())
            .map(|v| {
                let n = crate::connectors::object_access::num_val(Some(v), results.len() as f64);
                crate::connectors::groups::g6a::common::f64_to_json(n)
            })
            .unwrap_or_else(|| json!(results.len()));
        Ok(json!({
            "prospects": results,
            "total": total,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("clearbit.clearbit_api_request", 1, api_request),
        action_entry("clearbit.clearbit_enrich_person", 1, RepeatSafety::ReadOnly, enrich_person),
        action_entry("clearbit.clearbit_enrich_company", 1, RepeatSafety::ReadOnly, enrich_company),
        action_entry("clearbit.clearbit_find_prospects", 1, RepeatSafety::ReadOnly, find_prospects),
    ]
}
