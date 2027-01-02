//! Group G11: AdRoll (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g10::common::{list_in_owned, opt_clone_or_null};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id,
};
use crate::connectors::groups::g8::common::{
    assert_no_dot_segments, fetch_g8, g8_passthrough, make_err, non_empty_str, read_json_g8,
    retry_after_num_only, status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::as_obj_or_empty;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "adroll";
const NAME: &str = "AdRoll";
const BASE: &str = "https://api.nextroll.com";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(s, "Bearer [REDACTED]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"Basic\s+\S+").unwrap())
        .replace_all(&s1, "Basic [REDACTED]");
    RE3.get_or_init(|| Regex::new(r"(?i)apikey=[^&\s]+").unwrap())
        .replace_all(&s2, "apikey=[REDACTED]")
        .into_owned()
}

fn require_client_id() -> Result<String, ConnectorError> {
    let cid = std::env::var("ADROLL_CLIENT_ID").unwrap_or_default();
    if crate::input_schema::js_trim(&cid).is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "ADROLL_CLIENT_ID env var is not set. This is a platform configuration error — contact your administrator.",
        ));
    }
    Ok(cid)
}

fn resolve_eid(
    ctx: &ConnectorContext<'_>,
    creds: &Value,
    component_class: &str,
) -> Result<String, ConnectorError> {
    let ov = ctx
        .inputs
        .get("advertisableEid")
        .and_then(Value::as_str)
        .map(crate::input_schema::js_trim)
        .filter(|s| !s.is_empty());
    let eid = ov
        .or_else(|| {
            creds
                .get("advertisableEid")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("");
    if eid.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "{component_class}: advertisableEid is required. Either provide it as an input or ensure the connection has a primary advertisable EID."
            ),
        ));
    }
    Ok(eid.to_string())
}

fn extract_adroll_msg(data: Option<&Value>, status: u16) -> String {
    let raw = data.and_then(|d| {
        non_empty_str(prop(d, "error_description"))
            .or_else(|| non_empty_str(prop(d, "error")))
            .or_else(|| prop(d, "meta").and_then(|m| non_empty_str(prop(m, "msg"))))
            .or_else(|| non_empty_str(prop(d, "message")))
    });
    redact(raw.unwrap_or(&format!("AdRoll API error: HTTP {status}")))
}

async fn adroll_get(
    ctx: &ConnectorContext<'_>,
    path: &str,
    extra_params: &[(&str, String)],
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["ADROLL_OAUTH2"])?;
    let client_id = require_client_id()?;
    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    assert_no_dot_segments(VENDOR, &clean_path)?;
    // AdRoll typed client puts `apikey` FIRST, then extraParams.
    let mut params = Vec::with_capacity(1 + extra_params.len());
    params.push(("apikey", client_id));
    params.extend(extra_params.iter().cloned());
    let url = format!("{BASE}{clean_path}?{}", build_query(&params));
    let auth = [ConnectorAuth::Bearer(cred_str(conn, "accessToken").to_string())];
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
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        let m = extract_adroll_msg(reply.json.as_ref(), reply.status);
        let err = match reply.status {
            401 => {
                let msg = format!(
                    "AdRoll authentication failed — the access token may be expired. Reconnect via the OAuth flow. {m}"
                );
                make_err("CONNECTOR_AUTH_FAILED", VENDOR, msg.trim().to_string(), Some(401), false, None)
            }
            403 => {
                let msg = format!(
                    "AdRoll access denied — the connection may lack required scopes. {m}"
                );
                make_err("CONNECTOR_AUTH_FAILED", VENDOR, msg.trim().to_string(), Some(403), false, None)
            }
            429 => make_err(
                "CONNECTOR_RATE_LIMITED",
                VENDOR,
                m,
                Some(429),
                true,
                // AdRoll typed client uses numeric-only Retry-After (HTTP-date -> None).
                retry_after_num_only(reply.headers.get("retry-after").map(String::as_str)),
            ),
            s if s >= 500 => make_err("CONNECTOR_NETWORK_ERROR", VENDOR, m, Some(s), true, None),
            s => {
                let (code, r) = status_failure_code(s);
                make_err(code, VENDOR, m, Some(s), r, None)
            }
        };
        return Err(err);
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(crate::connectors::groups::g2::common::unreadable_answer(
            VENDOR, NAME, false, false,
        ));
    }
    read_json_g8(VENDOR, NAME, false, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ADROLL_OAUTH2"])?;
        if let Some(p) = ctx.inputs.get("path").and_then(Value::as_str) {
            // Match Node basePassthrough order: validate path before requireClientId().
            crate::connectors::passthrough::validate_passthrough_path(p, VENDOR, None)?;
        }
        let client_id = require_client_id()?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![(
                "Authorization".to_string(),
                format!("Bearer {}", cred_str(conn, "accessToken")),
            )],
            vec![("apikey".to_string(), client_id)],
        )
        .await
    })
}

fn run_get_advertisable<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ADROLL_OAUTH2"])?;
        let eid = resolve_eid(ctx, &conn.creds, "AdrollGetAdvertisableComponent")?;
        let resp = adroll_get(ctx, "/api/v1/advertisable/get", &[("advertisable", eid)]).await?;
        let data = as_obj_or_empty(prop(&resp, "data"));
        let results = prop(&data, "results");
        let advertisable = match results.and_then(Value::as_array).and_then(|a| a.first()) {
            Some(first) => as_obj_or_empty(Some(first)),
            None => data,
        };
        found_id(VENDOR, NAME, prop(&advertisable, "eid"))?;
        Ok(json!({
            "advertisable": advertisable,
            "eid": str_val(prop(&advertisable, "eid"), ""),
            "name": str_val(prop(&advertisable, "name"), ""),
            "currency": str_val(prop(&advertisable, "currency"), ""),
            "timezone": str_val(prop(&advertisable, "timezone"), ""),
            "status": str_val(prop(&advertisable, "status"), ""),
        }))
    })
}

fn run_list_advertisables<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let resp = adroll_get(ctx, "/api/v1/organization/get_advertisables", &[]).await?;
        let data = as_obj_or_empty(prop(&resp, "data"));
        let results = list_in_owned(VENDOR, NAME, prop(&data, "results"))?;
        let count = results.len();
        Ok(json!({ "advertisables": results, "count": count }))
    })
}

fn run_list_campaigns<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ADROLL_OAUTH2"])?;
        let eid = resolve_eid(ctx, &conn.creds, "AdrollListCampaignsComponent")?;
        let resp = adroll_get(ctx, "/api/v1/advertisable/get_campaigns", &[("advertisable", eid)]).await?;
        let data = as_obj_or_empty(prop(&resp, "data"));
        let results = list_in_owned(VENDOR, NAME, prop(&data, "results"))?;
        let count = results.len();
        Ok(json!({ "campaigns": results, "count": count }))
    })
}

fn run_list_segments<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["ADROLL_OAUTH2"])?;
        let eid = resolve_eid(ctx, &conn.creds, "AdrollListSegmentsComponent")?;
        let resp = adroll_get(ctx, "/audience/v1/segments", &[("advertiser_id", eid)]).await?;
        let results = if let Some(arr) = resp.as_array() {
            arr.clone()
        } else {
            let items = prop(&resp, "data").and_then(|d| prop(d, "items"));
            if let Some(arr) = items.and_then(Value::as_array) {
                arr.clone()
            } else {
                list_in_owned(VENDOR, NAME, Some(&resp))?
            }
        };
        let _ = opt_clone_or_null;
        let count = results.len();
        Ok(json!({ "segments": results, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("adroll.adroll_api_request", 1, run_api_request),
        action_entry("adroll.adroll-get-advertisable", 1, RepeatSafety::ReadOnly, run_get_advertisable),
        action_entry("adroll.adroll-list-advertisables", 1, RepeatSafety::ReadOnly, run_list_advertisables),
        action_entry("adroll.adroll-list-campaigns", 1, RepeatSafety::ReadOnly, run_list_campaigns),
        action_entry("adroll.adroll-list-segments", 1, RepeatSafety::ReadOnly, run_list_segments),
    ]
}
