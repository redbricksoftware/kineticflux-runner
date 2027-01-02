//! Group G10: ElevenLabs (3 actions).

use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::{assert_sound, list_in_owned, path_seg_js};
use crate::connectors::groups::g2::common::{action_entry, auth_conn, cred_str, req_str_input};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, non_empty_str, read_json_g8, status_failure_code,
    DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::retry_after_header_or_date;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{encode_uri_component, passthrough_entry};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "elevenlabs";
const NAME: &str = "ElevenLabs";
const BASE: &str = "https://api.elevenlabs.io";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"[A-Za-z0-9_-]{40,}").unwrap())
        .replace_all(s, "[redacted-elevenlabs-key]");
    RE2.get_or_init(|| Regex::new(r"(?i)xi-api-key:\s*[^\s,]+").unwrap())
        .replace_all(&s1, "xi-api-key: [redacted]")
        .into_owned()
}

fn map_el_error(status: u16, json_body: Option<&Value>, retry_after: Option<&str>, now_ms: i64) -> ConnectorError {
    let detail_msg = json_body.and_then(|d| {
        let det = prop(d, "detail");
        det.and_then(|v| non_empty_str(prop(v, "message")))
            .or_else(|| det.and_then(Value::as_str).filter(|s| !s.is_empty()))
            .or_else(|| non_empty_str(prop(d, "message")))
    });
    let msg = detail_msg
        .map(str::to_string)
        .unwrap_or_else(|| format!("ElevenLabs API error: HTTP {status}"));
    match status {
        401 | 403 => make_err("CONNECTOR_AUTH_FAILED", VENDOR, redact(&msg), Some(status), false, None),
        429 => make_err(
            "CONNECTOR_RATE_LIMITED",
            VENDOR,
            redact(&msg),
            Some(429),
            true,
            retry_after_header_or_date(retry_after, now_ms),
        ),
        s => {
            let (code, r) = status_failure_code(s);
            make_err(code, VENDOR, redact(&msg), Some(s), r, None)
        }
    }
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
            vec![("xi-api-key".to_string(), cred_str(conn, "apiKey").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_list_voices<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let auth = [ConnectorAuth::header("xi-api-key", cred_str(conn, "apiKey"))];
        let reply = fetch_g8(
            VENDOR,
            ctx,
            &format!("{BASE}/v1/voices"),
            "GET",
            &auth,
            &[],
            Some("application/json"),
            None,
            None,
            false,
            DEFAULT_TIMEOUT_MS,
            None,
            false,
        )
        .await?;
        if reply.status >= 400 {
            return Err(map_el_error(
                reply.status,
                reply.json.as_ref(),
                reply.headers.get("retry-after").map(String::as_str),
                ctx.now_ms(),
            ));
        }
        let data = read_json_g8(VENDOR, NAME, false, false, &reply)?;
        let voices: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "voices"))?
            .into_iter()
            .map(|v| {
                let mut labels = Map::new();
                if let Some(obj) = prop(&v, "labels").and_then(Value::as_object) {
                    for (k, lv) in obj {
                        labels.insert(k.clone(), json!(str_val(Some(lv), "")));
                    }
                }
                json!({
                    "voice_id": str_val(prop(&v, "voice_id"), ""),
                    "name": str_val(prop(&v, "name"), ""),
                    "labels": Value::Object(labels),
                    "category": str_val(prop(&v, "category"), ""),
                })
            })
            .collect();
        let count = voices.len();
        Ok(json!({ "voices": voices, "count": count }))
    })
}

fn run_text_to_speech<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let voice_id = path_seg_js(VENDOR, "voiceId", req_str_input(ctx, "voiceId"))?;
        let text = req_str_input(ctx, "text");
        let model_id = ctx
            .inputs
            .get("modelId")
            .and_then(Value::as_str)
            .unwrap_or("eleven_multilingual_v2");
        let output_format = ctx
            .inputs
            .get("outputFormat")
            .and_then(Value::as_str)
            .unwrap_or("mp3_44100_128");
        let url = format!(
            "{BASE}/v1/text-to-speech/{voice_id}?output_format={}",
            encode_uri_component(output_format)
        );
        let body = json!({ "text": text, "model_id": model_id });
        let auth = [ConnectorAuth::header("xi-api-key", cred_str(conn, "apiKey"))];
        // Note: Node `tryOrWrap` for elevenlabs does NOT pass `{ retryable: false }`,
        // so 5xx stays retryable: true.
        let reply = fetch_g8(
            VENDOR,
            ctx,
            &url,
            "POST",
            &auth,
            &[],
            Some("audio/*"),
            Some(&body),
            None,
            false,
            DEFAULT_TIMEOUT_MS,
            None,
            false,
        )
        .await?;
        if reply.status >= 400 {
            return Err(map_el_error(
                reply.status,
                reply.json.as_ref(),
                reply.headers.get("retry-after").map(String::as_str),
                ctx.now_ms(),
            ));
        }
        let raw_ct = reply
            .headers
            .get("content-type")
            .map(String::as_str)
            .unwrap_or("application/octet-stream");
        assert_sound(VENDOR, NAME, reply.raw_body.len(), Some(raw_ct))?;
        let ct = raw_ct.split(';').next().unwrap_or(raw_ct).trim();
        Ok(json!({
            "audio": B64_STD.encode(&reply.raw_body),
            "contentType": ct,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("elevenlabs.elevenlabs_api_request", 1, run_api_request),
        action_entry("elevenlabs.elevenlabs_list_voices", 1, RepeatSafety::ReadOnly, run_list_voices),
        action_entry("elevenlabs.elevenlabs_text_to_speech", 1, RepeatSafety::Unsafe, run_text_to_speech),
    ]
}
