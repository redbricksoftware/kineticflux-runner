//! Hunter connector (G7, 4 steps).
//! Port of `runner/src/connectors/hunter/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, list_in,
    req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::helpers::ConnectorAuth;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "hunter";
const NAME: &str = "Hunter";
const BASE: &str = "https://api.hunter.io/v2";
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

const HUNTER_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Hunter API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_hunter(s: &str) -> String {
    if let Ok(re) = regex::Regex::new(r"(?i)api_key=[^&\s]+") {
        re.replace_all(s, "api_key=[REDACTED]").into_owned()
    } else {
        s.to_string()
    }
}

async fn hunter_get(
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
        let first_err = reply
            .json
            .as_ref()
            .and_then(|v| prop(v, "errors"))
            .and_then(Value::as_array)
            .and_then(|a| a.first());
        let err_id = first_err
            .and_then(|e| prop(e, "id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let msg = first_err
            .and_then(|e| prop(e, "details"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("Hunter API error: HTTP {}", reply.status));

        static RE_NO_LIMIT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re = RE_NO_LIMIT
            .get_or_init(|| regex::Regex::new(r"access$|^ai_access_revoked$|_off$").unwrap());
        let effective_status = if reply.status == 403 && !re.is_match(err_id) {
            429
        } else {
            reply.status
        };
        let mut err = standard_http_error(
            VENDOR,
            effective_status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_hunter),
        );
        err.status = Some(reply.status);
        return Err(err);
    }

    if reply.status == 202 || reply.status == 222 {
        let mut err = ConnectorError::plain(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            if reply.status == 202 {
                "Hunter has not finished the verification yet. Try again in a few seconds."
            } else {
                "The mail server of this address gave Hunter an unexpected answer. Try again later."
            },
        );
        err.retryable = true;
        err.status = Some(reply.status);
        err.retry_after_ms = Some(if reply.status == 202 { 5_000 } else { 60_000 });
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
    Box::pin(async move { run_passthrough(&HUNTER_PT, ctx).await })
}

fn domain_search<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let domain = req_str_input(ctx, "domain");
        let qs = build_query(&[("domain", domain.to_string())]);
        let result = hunter_get(ctx, key, &format!("/domain-search?{qs}")).await?;
        let data = prop(&result, "data");
        let emails = list_in(VENDOR, NAME, data.and_then(|d| prop(d, "emails")))?;
        let total = prop(&result, "meta")
            .and_then(|m| prop(m, "results"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(emails.len()));
        Ok(json!({
            "domain": data.and_then(|d| prop(d, "domain")).cloned().unwrap_or(Value::Null),
            "emails": emails,
            "organization": data.and_then(|d| prop(d, "organization")).cloned().unwrap_or(Value::Null),
            "totalResults": total,
        }))
    })
}

fn email_finder<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let domain = req_str_input(ctx, "domain");
        let first_name = req_str_input(ctx, "firstName");
        let last_name = req_str_input(ctx, "lastName");
        let qs = build_query(&[
            ("domain", domain.to_string()),
            ("first_name", first_name.to_string()),
            ("last_name", last_name.to_string()),
        ]);
        let result = hunter_get(ctx, key, &format!("/email-finder?{qs}")).await?;
        let data = prop(&result, "data");
        if !matches!(data, Some(Value::Object(_) | Value::Array(_))) {
            found_id(VENDOR, NAME, data)?;
        }
        Ok(json!({
            "email": data.and_then(|d| prop(d, "email")).cloned().unwrap_or(Value::Null),
            "score": data.and_then(|d| prop(d, "score")).cloned().unwrap_or(Value::Null),
            "position": data.and_then(|d| prop(d, "position")).cloned().unwrap_or(Value::Null),
            "company": data.and_then(|d| prop(d, "company")).cloned().unwrap_or(Value::Null),
        }))
    })
}

fn email_verifier<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let email = req_str_input(ctx, "email");
        let qs = build_query(&[("email", email.to_string())]);
        let result = hunter_get(ctx, key, &format!("/email-verifier?{qs}")).await?;
        let data = prop(&result, "data");
        found_id(VENDOR, NAME, data.and_then(|d| prop(d, "email")))?;
        Ok(json!({
            "email": data.and_then(|d| prop(d, "email")).cloned().unwrap_or(Value::Null),
            "result": data.and_then(|d| prop(d, "result")).cloned().unwrap_or(Value::Null),
            "score": data.and_then(|d| prop(d, "score")).cloned().unwrap_or(Value::Null),
            "regexp": data.and_then(|d| prop(d, "regexp")).cloned().unwrap_or(Value::Null),
            "mxRecords": data.and_then(|d| prop(d, "mx_records")).cloned().unwrap_or(Value::Null),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("hunter.hunter_api_request", 1, api_request),
        action_entry("hunter.hunter_domain_search", 1, RepeatSafety::ReadOnly, domain_search),
        action_entry("hunter.hunter_email_finder", 1, RepeatSafety::ReadOnly, email_finder),
        action_entry("hunter.hunter_email_verifier", 2, RepeatSafety::ReadOnly, email_verifier),
    ]
}
