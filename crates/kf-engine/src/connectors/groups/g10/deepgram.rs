//! Group G10: Deepgram (3 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, req_str_input,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, non_empty_str, read_json_g8, status_failure_code,
    DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::retry_after_header_or_date;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{num_val, prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "deepgram";
const NAME: &str = "Deepgram";
const BASE: &str = "https://api.deepgram.com";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"[A-Za-z0-9-]{40,}").unwrap())
        .replace_all(s, "[redacted-deepgram-key]");
    RE2.get_or_init(|| Regex::new(r"(?i)authorization:\s*token\s+[^\s,]+").unwrap())
        .replace_all(&s1, "authorization: token [redacted]")
        .into_owned()
}

async fn dg_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout_ms: u64,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::raw_authorization(format!(
        "Token {}",
        cred_str(conn, "apiKey")
    ))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        false,
        timeout_ms,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "err_msg")).or_else(|| non_empty_str(prop(d, "message"))))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Deepgram API error: HTTP {}", reply.status));
        let err = match reply.status {
            401 | 403 => make_err("CONNECTOR_AUTH_FAILED", VENDOR, redact(&msg), Some(reply.status), false, None),
            429 => make_err(
                "CONNECTOR_RATE_LIMITED",
                VENDOR,
                redact(&msg),
                Some(429),
                true,
                retry_after_header_or_date(reply.headers.get("retry-after").map(String::as_str), ctx.now_ms()),
            ),
            s => {
                let (code, r) = status_failure_code(s);
                make_err(code, VENDOR, redact(&msg), Some(s), r, None)
            }
        };
        return Err(err);
    }
    read_json_g8(VENDOR, NAME, false, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Token {}", cred_str(conn, "apiKey")))],
            Vec::new(),
        )
        .await
    })
}

fn run_list_models<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data = dg_req(ctx, "GET", "/v1/models", None, DEFAULT_TIMEOUT_MS).await?;
        found_id(
            VENDOR,
            NAME,
            prop(&data, "stt")
                .filter(|v| !v.is_null())
                .or_else(|| prop(&data, "tts")),
        )?;
        let mut models = Vec::new();
        for key in ["stt", "tts"] {
            if let Some(arr) = prop(&data, key).and_then(Value::as_array) {
                for m in arr {
                    let langs: Vec<Value> = prop(m, "languages")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().map(|l| json!(str_val(Some(l), ""))).collect())
                        .unwrap_or_default();
                    models.push(json!({
                        "name": str_val(prop(m, "name"), ""),
                        "canonical_name": str_val(prop(m, "canonical_name"), ""),
                        "architecture": str_val(prop(m, "architecture"), ""),
                        "languages": langs,
                        "version": str_val(prop(m, "version"), ""),
                        "uuid": str_val(prop(m, "uuid"), ""),
                    }));
                }
            }
        }
        let count = models.len();
        Ok(json!({ "models": models, "count": count }))
    })
}

fn run_transcribe_url<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let url = req_str_input(ctx, "url");
        let model = ctx
            .inputs
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or("nova-3");
        let punctuate = ctx
            .inputs
            .get("punctuate")
            .and_then(Value::as_str)
            .unwrap_or("true")
            == "true";
        let language = ctx
            .inputs
            .get("language")
            .and_then(Value::as_str)
            .map(crate::input_schema::js_trim)
            .filter(|s| !s.is_empty());
        let mut params = vec![
            ("model", model.to_string()),
            ("punctuate", if punctuate { "true" } else { "false" }.to_string()),
        ];
        if let Some(lang) = language {
            params.push(("language", lang.to_string()));
        } else {
            params.push(("detect_language", "true".to_string()));
        }
        let path = format!("/v1/listen?{}", build_query(&params));
        let body = json!({ "url": url });
        let data = dg_req(ctx, "POST", &path, Some(&body), 11 * 60_000).await?;
        let channels = crate::connectors::groups::g10::common::list_in_owned(
            VENDOR,
            NAME,
            prop(&data, "results").and_then(|r| prop(r, "channels")),
        )?;
        let alt = channels
            .first()
            .and_then(|c| prop(c, "alternatives"))
            .and_then(Value::as_array)
            .and_then(|a| a.first());
        let words: Vec<Value> = alt
            .and_then(|a| prop(a, "words"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|w| {
                        let mut m = Map::new();
                        m.insert("word".to_string(), json!(str_val(prop(w, "word"), "")));
                        m.insert("start".to_string(), f64_to_json(num_val(prop(w, "start"), 0.0)));
                        m.insert("end".to_string(), f64_to_json(num_val(prop(w, "end"), 0.0)));
                        m.insert("confidence".to_string(), f64_to_json(num_val(prop(w, "confidence"), 0.0)));
                        if let Some(pw) = prop(w, "punctuated_word") {
                            m.insert("punctuated_word".to_string(), json!(str_val(Some(pw), "")));
                        }
                        Value::Object(m)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let conf = num_val(alt.and_then(|a| prop(a, "confidence")), 0.0);
        Ok(json!({
            "transcript": str_val(alt.and_then(|a| prop(a, "transcript")), ""),
            "confidence": format!("{conf:.4}"),
            "words": words,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("deepgram.deepgram_api_request", 1, run_api_request),
        action_entry("deepgram.deepgram_list_models", 1, RepeatSafety::ReadOnly, run_list_models),
        action_entry("deepgram.deepgram_transcribe_url", 2, RepeatSafety::ReadOnly, run_transcribe_url),
    ]
}
