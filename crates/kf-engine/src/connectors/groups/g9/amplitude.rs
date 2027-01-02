//! Group G9: Amplitude (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, list_in, opt_str_input, req_str_input,
};
use crate::connectors::groups::g8::common::{
    assert_done, fetch_g8, g8_passthrough, js_str, non_empty_str, read_json_g8,
    DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    as_obj_or_empty, basic_auth, basic_auth_header, standard_g9_error,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::idempotency::run_idempotency_key;
use crate::connectors::object_access::{num_val, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "amplitude";
const NAME: &str = "Amplitude";

fn redact(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    static RE_KEY: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    let s2 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    let s3 = RE_AUTH
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    RE_KEY
        .get_or_init(|| Regex::new(r#""api_key"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s3, r#""api_key": "[REDACTED]""#)
        .into_owned()
}

fn hosts(region: &str) -> Result<(&'static str, &'static str), ConnectorError> {
    let r = if region.is_empty() { "us" } else { region };
    match r {
        "us" => Ok(("https://api2.amplitude.com", "https://amplitude.com/api/2")),
        "eu" => Ok((
            "https://api.eu.amplitude.com",
            "https://analytics.eu.amplitude.com/api/2",
        )),
        _ => Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            r#"The region of this Amplitude connection must be "us" or "eu"."#,
        )),
    }
}

async fn amp_req(
    ctx: &ConnectorContext<'_>,
    url: &str,
    method: &str,
    use_basic: bool,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth_vec = if use_basic {
        vec![basic_auth(cred_str(conn, "apiKey"), cred_str(conn, "secretKey"))]
    } else {
        Vec::new()
    };
    let reply = fetch_g8(
        VENDOR,
        ctx,
        url,
        method,
        &auth_vec,
        &[],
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
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")).or_else(|| non_empty_str(prop(d, "error"))))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Amplitude API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            false,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, writes, true, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let (_, dashboard) = hosts(cred_str(conn, "region"))?;
        let hdr = basic_auth_header(cred_str(conn, "apiKey"), cred_str(conn, "secretKey"));
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            dashboard,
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
        let (ingest, _) = hosts(cred_str(conn, "region"))?;
        let parsed_props: Option<Map<String, Value>> = match opt_str_input(ctx, "eventProperties") {
            Some(s) if !crate::input_schema::js_trim(s).is_empty() => {
                let mut val: Value = serde_json::from_str(s).map_err(|_| {
                    ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        "Event Properties must be a valid JSON object string",
                    )
                })?;
                crate::connectors::groups::g6a::common::normalize_js_numbers(&mut val);
                match val {
                    Value::Object(m) => Some(m),
                    _ => {
                        return Err(ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            VENDOR,
                            r#"Event Properties must be a JSON object (e.g. {"key":"value"}), not an array or primitive"#,
                        ));
                    }
                }
            }
            _ => None,
        };
        let insert_id = run_idempotency_key(&ctx.idempotency_context());
        let mut ev = Map::new();
        ev.insert("user_id".to_string(), json!(req_str_input(ctx, "userId")));
        ev.insert("event_type".to_string(), json!(req_str_input(ctx, "eventType")));
        ev.insert("insert_id".to_string(), json!(insert_id));
        if let Some(m) = parsed_props
            && !m.is_empty()
        {
            ev.insert("event_properties".to_string(), Value::Object(m));
        }
        let body = json!({
            "api_key": cred_str(conn, "apiKey"),
            "events": [Value::Object(ev)],
        });
        let data = amp_req(
            ctx,
            &format!("{ingest}/2/httpapi"),
            "POST",
            false,
            Some(&body),
            true,
        )
        .await?;
        let code_ok = prop(&data, "code").and_then(Value::as_f64) == Some(200.0);
        let ingested_ok = prop(&data, "events_ingested").is_some_and(Value::is_number);
        assert_done(VENDOR, NAME, code_ok && ingested_ok)?;
        Ok(json!({
            "result": {
                "code": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "code"), 0.0)),
                "eventsIngested": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "events_ingested"), 0.0)),
                "payloadSizeBytes": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "payload_size_bytes"), 0.0)),
            }
        }))
    })
}

fn run_list_event_types<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let (_, dashboard) = hosts(cred_str(conn, "region"))?;
        let data = amp_req(
            ctx,
            &format!("{dashboard}/taxonomy/event"),
            "GET",
            true,
            None,
            false,
        )
        .await?;
        let items: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "data"))?
            .iter()
            .map(|i| {
                let et = js_str(prop(i, "event_type"));
                let dn = prop(i, "display_name")
                    .or_else(|| prop(i, "event_type"));
                json!({
                    "event_type": et,
                    "display_name": js_str(dn),
                    "description": js_str(prop(i, "description")),
                    "category": js_str(prop(i, "category").and_then(|c| prop(c, "name"))),
                })
            })
            .collect();
        Ok(json!({ "eventTypes": items }))
    })
}

fn run_get_user_activity<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let (_, dashboard) = hosts(cred_str(conn, "region"))?;
        let user_id = req_str_input(ctx, "userId");
        let qs = build_query(&[("user", user_id.to_string())]);
        let found = amp_req(
            ctx,
            &format!("{dashboard}/usersearch?{qs}"),
            "GET",
            true,
            None,
            false,
        )
        .await?;
        let matches = list_in(VENDOR, NAME, prop(&found, "matches"))?;
        let matched = ["user_id", "amplitude_id"]
            .iter()
            .find_map(|field| matches.iter().find(|u| js_str(prop(u, field)) == user_id));
        let Some(user) = matched else {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!(r#"Amplitude has no user with the ID "{user_id}"."#),
            ));
        };
        let amp_id = js_str(prop(user, "amplitude_id"));
        let aqs = build_query(&[("user", amp_id)]);
        let data = amp_req(
            ctx,
            &format!("{dashboard}/useractivity?{aqs}"),
            "GET",
            true,
            None,
            false,
        )
        .await?;
        let events: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "events"))?
            .iter()
            .map(|item| {
                let mut m = match as_obj_or_empty(Some(item)) {
                    Value::Object(m) => m,
                    _ => Map::new(),
                };
                m.insert("event_type".to_string(), json!(js_str(prop(item, "event_type"))));
                m.insert("event_time".to_string(), json!(js_str(prop(item, "event_time"))));
                Value::Object(m)
            })
            .collect();
        Ok(json!({ "events": events }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("amplitude.amplitude_api_request", 1, run_api_request),
        action_entry("amplitude.amplitude_track_event", 1, RepeatSafety::Idempotent, run_track_event),
        action_entry("amplitude.amplitude_list_event_types", 2, RepeatSafety::ReadOnly, run_list_event_types),
        action_entry("amplitude.amplitude_get_user_activity", 2, RepeatSafety::ReadOnly, run_get_user_activity),
    ]
}
