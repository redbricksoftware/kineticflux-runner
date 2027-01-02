//! Group G9: Mixpanel (4 actions).

use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, opt_i64_input, opt_truthy_str, req_str_input,
    unreadable_answer,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{basic_auth, basic_auth_header, standard_g9_error};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "mixpanel";
const NAME: &str = "Mixpanel";

fn redact(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]")
        .into_owned()
}

fn hosts(region: &str) -> Result<(&'static str, &'static str), ConnectorError> {
    let r = if region.is_empty() { "us" } else { region };
    match r {
        "us" => Ok((
            "https://api.mixpanel.com",
            "https://data.mixpanel.com/api/2.0",
        )),
        "eu" => Ok((
            "https://api-eu.mixpanel.com",
            "https://data-eu.mixpanel.com/api/2.0",
        )),
        "in" => Ok((
            "https://api-in.mixpanel.com",
            "https://data-in.mixpanel.com/api/2.0",
        )),
        _ => Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            r#"The region of this Mixpanel connection must be "us", "eu" or "in"."#,
        )),
    }
}

fn require_project_token(ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let tok = cred_str(conn, "projectToken");
    if tok.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Mixpanel ingestion requires the Project Token credential. Add it to this connection (Project Settings → Access Keys); the Project ID will not work.",
        ));
    }
    Ok(tok.to_string())
}

async fn mp_fetch_text(
    ctx: &ConnectorContext<'_>,
    url: &str,
    method: &str,
    raw_body: Option<Bytes>,
    writes: bool,
) -> Result<(u16, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [basic_auth(cred_str(conn, "username"), cred_str(conn, "secret"))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        url,
        method,
        &auth,
        &[("content-type", "application/json")],
        Some("application/json"),
        None,
        raw_body,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        let redacted = redact(&reply.text);
        let snippet: String = redacted.chars().take(400).collect();
        let msg = redact(&format!("Mixpanel API error: HTTP {}: {snippet}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            msg,
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            false,
            None,
        ));
    }
    Ok((reply.status, reply.text))
}

fn assert_ingestion_accepted(body: &str, endpoint: &str) -> Result<Value, ConnectorError> {
    let trimmed = crate::input_schema::js_trim(body);
    if trimmed == "0" {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "Mixpanel rejected the {endpoint} payload (status 0). The most common cause is an invalid Project Token."
            ),
        ));
    }
    let Ok(parsed) = serde_json::from_str::<Value>(body) else {
        return Err(unreadable_answer(VENDOR, NAME, true, false));
    };
    if parsed.as_f64() == Some(1.0) {
        return Ok(json!(1));
    }
    let Some(obj) = parsed.as_object() else {
        return Err(unreadable_answer(VENDOR, NAME, true, false));
    };
    let status = obj.get("status");
    if matches!(status, Some(Value::Number(n)) if n.as_f64() == Some(0.0))
        || matches!(status, Some(Value::String(s)) if s == "0")
    {
        let reason = obj
            .get("error")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("unspecified error");
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Mixpanel rejected the {endpoint} payload: {}", redact(reason)),
        ));
    }
    let ok = match status {
        Some(Value::Number(n)) => n.as_f64() == Some(1.0),
        Some(Value::String(s)) => s.trim() == "1",
        Some(Value::Bool(true)) => true,
        _ => false,
    };
    if !ok {
        return Err(unreadable_answer(VENDOR, NAME, true, false));
    }
    Ok(parsed)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let (ingestion, _) = hosts(cred_str(conn, "region"))?;
        let hdr = basic_auth_header(cred_str(conn, "username"), cred_str(conn, "secret"));
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            ingestion,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_track_event<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let (ingestion, _) = hosts(cred_str(conn, "region"))?;
        let token = require_project_token(ctx)?;
        let mut props = Map::new();
        props.insert("distinct_id".to_string(), json!(req_str_input(ctx, "distinctId")));
        props.insert("token".to_string(), json!(token));
        if let Some(extra) = ctx.inputs.get("properties").and_then(Value::as_object) {
            for (k, v) in extra {
                props.insert(k.clone(), v.clone());
            }
        }
        let payload = json!([{ "event": req_str_input(ctx, "event"), "properties": Value::Object(props) }]);
        let (http_status, text) = mp_fetch_text(
            ctx,
            &format!("{ingestion}/track?verbose=1"),
            "POST",
            Some(Bytes::from(serde_json::to_vec(&payload).unwrap())),
            true,
        )
        .await?;
        assert_ingestion_accepted(&text, "track")?;
        Ok(json!({ "success": true, "status": http_status }))
    })
}

fn run_engage_profile<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let (ingestion, _) = hosts(cred_str(conn, "region"))?;
        let token = require_project_token(ctx)?;
        let props = ctx.inputs.get("properties").cloned().unwrap_or_else(|| json!({}));
        let payload = json!([{
            "$token": token,
            "$distinct_id": req_str_input(ctx, "distinctId"),
            "$set": props,
        }]);
        let (http_status, text) = mp_fetch_text(
            ctx,
            &format!("{ingestion}/engage?verbose=1#profile-set"),
            "POST",
            Some(Bytes::from(serde_json::to_vec(&payload).unwrap())),
            true,
        )
        .await?;
        assert_ingestion_accepted(&text, "engage")?;
        Ok(json!({ "success": true, "status": http_status }))
    })
}

fn run_export_events<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let (_, exports) = hosts(cred_str(conn, "region"))?;
        let mut pairs = vec![
            ("from_date", req_str_input(ctx, "fromDate").to_string()),
            ("to_date", req_str_input(ctx, "toDate").to_string()),
            ("project_id", cred_str(conn, "projectId").to_string()),
        ];
        if let Some(ev) = opt_truthy_str(ctx, "event") {
            pairs.push(("event", serde_json::to_string(&json!([ev])).unwrap()));
        }
        if let Some(lim) = opt_i64_input(ctx, "limit") {
            pairs.push(("limit", lim.to_string()));
        }
        let (_, text) = mp_fetch_text(
            ctx,
            &format!("{exports}/export?{}", build_query(&pairs)),
            "GET",
            None,
            false,
        )
        .await?;
        let mut events = Vec::new();
        for line in text.split('\n') {
            if crate::input_schema::js_trim(line).is_empty() {
                continue;
            }
            let Ok(val) = serde_json::from_str::<Value>(line) else {
                let mut err = ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "The export from Mixpanel broke off before its end. If that happens each time, check the Data Residency of the connection.",
                );
                err.retryable = true;
                return Err(err);
            };
            if !val.as_object().is_some_and(|m| m.contains_key("event")) {
                return Err(unreadable_answer(VENDOR, NAME, false, false));
            }
            events.push(val);
        }
        let count = events.len();
        Ok(json!({ "events": events, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("mixpanel.mixpanel_api_request", 1, run_api_request),
        action_entry("mixpanel.mixpanel_track_event", 1, RepeatSafety::Unsafe, run_track_event),
        action_entry("mixpanel.mixpanel_engage_profile", 2, RepeatSafety::Idempotent, run_engage_profile),
        action_entry("mixpanel.mixpanel_export_events", 2, RepeatSafety::ReadOnly, run_export_events),
    ]
}
