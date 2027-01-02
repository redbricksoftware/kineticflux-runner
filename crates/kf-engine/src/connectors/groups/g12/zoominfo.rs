//! ZoomInfo connector (G12, 5 steps).
//! Port of `runner/src/connectors/zoominfo/*`.

use serde_json::{json, Map, Value};

use super::common::{numeric_retry_after_ms, opt_str_nonempty, PtAuthResult};
use crate::connectors::groups::g2::common::{
    action_entry, cred_str, fetch_raw_ct, req_str_input, unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "zoominfo";
const NAME: &str = "ZoomInfo";
const BASE_URL: &str = "https://api.zoominfo.com";
const TIMEOUT_MS: u64 = 30_000;

const DEFAULT_COMPANY_OUTPUT_FIELDS: &[&str] = &[
    "id",
    "name",
    "website",
    "ticker",
    "phone",
    "street",
    "city",
    "state",
    "zipCode",
    "country",
    "revenue",
    "employeeCount",
    "primaryIndustry",
    "industries",
];

const DEFAULT_CONTACT_OUTPUT_FIELDS: &[&str] = &[
    "id",
    "firstName",
    "lastName",
    "email",
    "phone",
    "jobTitle",
    "managementLevel",
    "city",
    "state",
    "country",
    "companyId",
    "companyName",
    "companyWebsite",
    "contactAccuracyScore",
];

fn apply_pt_auth(conn: &ResolvedConnectorCreds, _vendor: &str) -> PtAuthResult {
    let token = cred_str(conn, "accessToken");
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {token}"))],
        vec![],
    ))
}

const ZOOMINFO_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "ZoomInfo API Request",
    base_url: BASE_URL,
    auth_types: &["ZOOMINFO_PKI"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

/// Port of `redactJwts` in `zoominfo.errors.ts`.
fn redact_jwts(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-';
        if !is_word(bytes[i]) {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let start = i;
        while i < bytes.len() && is_word(bytes[i]) {
            i += 1;
        }
        let run = &text[start..i];
        let parts: Vec<&str> = run.split('.').collect();
        let mut at = 0usize;
        let mut replaced = false;
        for (idx, part) in parts.iter().enumerate() {
            if let Some(pos) = part.find("eyJ")
                && part.len() > pos + 3
                && parts.get(idx + 1).is_some_and(|s| !s.is_empty())
                && parts.get(idx + 2).is_some()
            {
                out.push_str(&run[..at + pos]);
                out.push_str("[REDACTED_JWT]");
                replaced = true;
                break;
            }
            at += part.len() + 1;
        }
        if !replaced {
            out.push_str(run);
        }
    }
    out
}

fn redact_zoominfo_token(s: &str) -> String {
    static RE_BEARER: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let s1 = RE_BEARER
        .get_or_init(|| regex::Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(s, "Bearer [REDACTED]");
    redact_jwts(&s1)
}

fn extract_message(body: Option<&Value>) -> String {
    let Some(b) = body else {
        return "ZoomInfo request failed".to_string();
    };
    if let Some(s) = b.as_str() {
        return if s.is_empty() {
            "ZoomInfo request failed".to_string()
        } else {
            redact_zoominfo_token(s)
        };
    }
    if !b.is_object() {
        return "ZoomInfo request failed".to_string();
    }
    for k in ["message", "detail", "error"] {
        if let Some(s) = prop(b, k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
            return redact_zoominfo_token(s);
        }
    }
    "ZoomInfo request failed".to_string()
}

fn wrap_error(status: u16, body: Option<&Value>, retry_after: Option<&str>) -> ConnectorError {
    let msg = extract_message(body);
    let vendor_error = body
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::to_string(v).ok())
        .map(|s| redact_zoominfo_token(&s));
    let mut err = match status {
        401 => ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "ZoomInfo authentication failed — verify the username, client ID, and private key are correct. {msg}"
            )
            .trim(),
        ),
        403 => ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("ZoomInfo access denied — the client may lack required permissions. {msg}")
                .trim(),
        ),
        404 => ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("ZoomInfo resource not found. {msg}").trim(),
        ),
        429 => {
            let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", VENDOR, msg);
            e.retryable = true;
            e.retry_after_ms = numeric_retry_after_ms(retry_after);
            e
        }
        0 | 500..=599 => {
            let mut e = ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, msg);
            e.retryable = true;
            e
        }
        _ => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
    };
    err.status = (status > 0).then_some(status);
    err.vendor_error = vendor_error;
    err
}

fn resolve_zoominfo_token<'a>(
    ctx: &'a ConnectorContext<'a>,
    component_class: &str,
) -> Result<&'a str, ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    let conn = ctx.connection.ok_or_else(|| {
        ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Connector instance not found: {conn_id}"),
        )
    })?;
    if conn.auth_type != "ZOOMINFO_PKI" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("{component_class}: expected ZOOMINFO_PKI, got {}", conn.auth_type),
        ));
    }
    Ok(cred_str(conn, "accessToken"))
}

async fn zi_post(
    ctx: &ConnectorContext<'_>,
    token: &str,
    path: &str,
    body: &Value,
) -> Result<Value, ConnectorError> {
    let clean = format!("/{}", path.strip_prefix('/').unwrap_or(path));
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE_URL,
        "POST",
        &clean,
        &auth,
        &[("Accept", "application/json")],
        Some(body),
        TIMEOUT_MS,
        false,
        true,
    )
    .await
    .map_err(|e| {
        let mut err = ConnectorError::plain(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            redact_zoominfo_token(&e.message),
        );
        err.retryable = true;
        err.vendor_error = e.vendor_error;
        err
    })?;
    if reply.status == 204 {
        return Ok(json!({}));
    }
    if !(200..300).contains(&reply.status) {
        let parsed = if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
            None
        } else {
            reply.json.clone()
        };
        let ra = reply.headers.get("retry-after").map(String::as_str);
        return Err(wrap_error(reply.status, parsed.as_ref(), ra));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))
}

fn read_enrich_answer(raw: &Value) -> Result<Value, ConnectorError> {
    let result_arr = crate::connectors::groups::g2::common::list_in(
        VENDOR,
        NAME,
        prop(prop(raw, "data").unwrap_or(&Value::Null), "result"),
    )?;
    let first = result_arr.first().unwrap_or(&Value::Null);
    let results: Vec<Value> = as_array(prop(first, "data").unwrap_or(&Value::Null)).to_vec();
    let match_status = prop(first, "matchStatus")
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(ref st) = match_status {
        let failure = match st.as_str() {
            "INVALID_INPUT" => Some("the input is not valid"),
            "LIMIT_EXCEEDED" => Some("the limit of your ZoomInfo account is reached"),
            "SERVICE_ERROR" => Some("ZoomInfo had an error"),
            _ => None,
        };
        if let Some(reason) = failure {
            let mut err = ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("ZoomInfo did not look up the input: {reason} ({st})."),
            );
            err.retryable = st == "SERVICE_ERROR";
            return Err(err);
        }
    }
    Ok(json!({
        "results": results,
        "totalResults": results.len(),
        "matchStatus": match_status,
    }))
}

fn output_fields_or_default(ctx: &ConnectorContext<'_>, defaults: &[&str]) -> Value {
    if let Some(arr) = ctx.inputs.get("outputFields").and_then(Value::as_array)
        && !arr.is_empty()
    {
        return Value::Array(arr.clone());
    }
    json!(defaults)
}

fn read_search_answer(raw: &Value, page: i64, rpp: i64) -> Result<Value, ConnectorError> {
    let data: &[Value] = match prop(raw, "data") {
        Some(Value::Null) => &[],
        Some(Value::Array(arr)) => arr.as_slice(),
        _ => return Err(unreadable_answer(VENDOR, NAME, false, false)),
    };
    let total_results = match prop(raw, "maxResults").and_then(Value::as_f64) {
        Some(n) if n.is_finite() => crate::connectors::groups::g6a::common::f64_to_json(n),
        _ => json!(data.len()),
    };
    Ok(json!({
        "results": data,
        "totalResults": total_results,
        "currentPage": page,
        "rpp": rpp,
    }))
}

fn int_input(ctx: &ConnectorContext<'_>, key: &str, default: i64) -> i64 {
    ctx.inputs
        .get(key)
        .and_then(Value::as_f64)
        .filter(|n| n.is_finite())
        .map(|n| n as i64)
        .unwrap_or(default)
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&ZOOMINFO_PT, ctx).await })
}

fn enrich_company<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = resolve_zoominfo_token(ctx, "ZoominfoEnrichCompanyComponent")?;
        let mut match_obj = Map::new();
        if let Some(v) = opt_str_nonempty(ctx, "companyName") {
            match_obj.insert("companyName".to_string(), Value::String(v.to_string()));
        }
        if let Some(v) = opt_str_nonempty(ctx, "website") {
            match_obj.insert("companyWebsite".to_string(), Value::String(v.to_string()));
        }
        if let Some(v) = opt_str_nonempty(ctx, "ticker") {
            match_obj.insert("companyTicker".to_string(), Value::String(v.to_string()));
        }
        if match_obj.is_empty() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "ZoominfoEnrichCompanyComponent: at least one match field (companyName, website, or ticker) is required.",
            ));
        }
        let body = json!({
            "matchCompanyInput": [Value::Object(match_obj)],
            "outputFields": output_fields_or_default(ctx, DEFAULT_COMPANY_OUTPUT_FIELDS),
        });
        let raw = zi_post(ctx, token, "enrich/company", &body).await?;
        read_enrich_answer(&raw)
    })
}

fn enrich_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = resolve_zoominfo_token(ctx, "ZoominfoEnrichContactComponent")?;
        let mut match_obj = Map::new();
        if let Some(v) = opt_str_nonempty(ctx, "email") {
            match_obj.insert("emailAddress".to_string(), Value::String(v.to_string()));
        }
        if let Some(v) = opt_str_nonempty(ctx, "firstName") {
            match_obj.insert("firstName".to_string(), Value::String(v.to_string()));
        }
        if let Some(v) = opt_str_nonempty(ctx, "lastName") {
            match_obj.insert("lastName".to_string(), Value::String(v.to_string()));
        }
        if let Some(v) = opt_str_nonempty(ctx, "companyName") {
            match_obj.insert("companyName".to_string(), Value::String(v.to_string()));
        }
        if let Some(v) = opt_str_nonempty(ctx, "phone") {
            match_obj.insert("phone".to_string(), Value::String(v.to_string()));
        }
        if match_obj.is_empty() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "ZoominfoEnrichContactComponent: at least one match field (email, firstName, lastName, companyName, or phone) is required.",
            ));
        }
        let body = json!({
            "matchPersonInput": [Value::Object(match_obj)],
            "outputFields": output_fields_or_default(ctx, DEFAULT_CONTACT_OUTPUT_FIELDS),
        });
        let raw = zi_post(ctx, token, "enrich/contact", &body).await?;
        read_enrich_answer(&raw)
    })
}

fn search_companies<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = resolve_zoominfo_token(ctx, "ZoominfoSearchCompaniesComponent")?;
        let rpp = int_input(ctx, "rpp", 10);
        let page = int_input(ctx, "page", 1);
        let mut body = Map::new();
        body.insert("rpp".to_string(), json!(rpp));
        body.insert("page".to_string(), json!(page));
        if let Some(v) = opt_str_nonempty(ctx, "companyName") {
            body.insert("companyName".to_string(), Value::String(v.to_string()));
        }
        if let Some(v) = opt_str_nonempty(ctx, "industry") {
            body.insert("industryKeywords".to_string(), Value::String(v.to_string()));
        }
        if let Some(v) = opt_str_nonempty(ctx, "country") {
            body.insert("country".to_string(), Value::String(v.to_string()));
        }
        if let Some(v) = opt_str_nonempty(ctx, "state") {
            body.insert("state".to_string(), Value::String(v.to_string()));
        }
        if let Some(n) = ctx
            .inputs
            .get("employeeCountMin")
            .and_then(Value::as_f64)
            .filter(|n| n.is_finite())
        {
            body.insert(
                "employeeRangeMin".to_string(),
                Value::String(crate::hash::format_js_number(n)),
            );
        }
        if let Some(n) = ctx
            .inputs
            .get("employeeCountMax")
            .and_then(Value::as_f64)
            .filter(|n| n.is_finite())
        {
            body.insert(
                "employeeRangeMax".to_string(),
                Value::String(crate::hash::format_js_number(n)),
            );
        }
        if let Some(v) = ctx.inputs.get("revenueMin").filter(|v| v.is_number()) {
            body.insert("revenueMin".to_string(), v.clone());
        }
        if let Some(v) = ctx.inputs.get("revenueMax").filter(|v| v.is_number()) {
            body.insert("revenueMax".to_string(), v.clone());
        }
        let raw = zi_post(ctx, token, "search/company", &Value::Object(body)).await?;
        read_search_answer(&raw, page, rpp)
    })
}

fn search_contacts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = resolve_zoominfo_token(ctx, "ZoominfoSearchContactsComponent")?;
        let rpp = int_input(ctx, "rpp", 10);
        let page = int_input(ctx, "page", 1);
        let mut body = Map::new();
        body.insert("rpp".to_string(), json!(rpp));
        body.insert("page".to_string(), json!(page));
        for k in [
            "companyName",
            "jobTitle",
            "department",
            "managementLevel",
            "country",
            "state",
        ] {
            if let Some(v) = opt_str_nonempty(ctx, k) {
                body.insert(k.to_string(), Value::String(v.to_string()));
            }
        }
        let raw = zi_post(ctx, token, "search/contact", &Value::Object(body)).await?;
        read_search_answer(&raw, page, rpp)
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("zoominfo.zoominfo_api_request", 1, api_request),
        action_entry(
            "zoominfo.zoominfo-enrich-company",
            3,
            RepeatSafety::ReadOnly,
            enrich_company,
        ),
        action_entry(
            "zoominfo.zoominfo-enrich-contact",
            3,
            RepeatSafety::ReadOnly,
            enrich_contact,
        ),
        action_entry(
            "zoominfo.zoominfo-search-companies",
            2,
            RepeatSafety::ReadOnly,
            search_companies,
        ),
        action_entry(
            "zoominfo.zoominfo-search-contacts",
            2,
            RepeatSafety::ReadOnly,
            search_contacts,
        ),
    ]
}
