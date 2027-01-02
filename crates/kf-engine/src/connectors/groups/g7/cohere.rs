//! Cohere connector (G7, 4 steps).
//! Port of `runner/src/connectors/cohere/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, fetch_raw_ct, list_in, opt_i64_input, opt_nonempty_str,
    req_str_input, unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "cohere";
const NAME: &str = "Cohere";
const BASE: &str = "https://api.cohere.com";
const TIMEOUT_MS: u64 = 30_000;
const CHAT_TIMEOUT_MS: u64 = 300_000;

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

const COHERE_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Cohere API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_cohere(s: &str) -> String {
    static RE_TOK: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE_HDR: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let s1 = RE_TOK
        .get_or_init(|| regex::Regex::new(r"[A-Za-z0-9-]{40,}").unwrap())
        .replace_all(s, "[redacted-cohere-key]");
    RE_HDR
        .get_or_init(|| regex::Regex::new(r"(?i)authorization:\s*bearer\s+[^\s,]+").unwrap())
        .replace_all(&s1, "authorization: bearer [redacted]")
        .into_owned()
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

async fn cohere_post(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    path: &str,
    body: &Value,
    timeout_ms: u64,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", api_key)];
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE,
        "POST",
        path,
        &auth,
        &[],
        Some(body),
        timeout_ms,
        false,
        false,
    )
    .await?;

    if !(200..300).contains(&reply.status) {
        let detail = reply
            .json
            .as_ref()
            .and_then(|v| prop(v, "message").and_then(Value::as_str))
            .map(|m| format!("Cohere API error: {m}"))
            .unwrap_or_else(|| format!("Cohere API error: HTTP {}", reply.status));
        let msg = redact_cohere(&detail);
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

fn parse_json_array_str(raw: &str, label: &str, component: &str) -> Result<Vec<Value>, ConnectorError> {
    let parsed: Value = crate::raw_json::parse_json_slice_js(raw.as_bytes()).map_err(|_| {
        let js_err = super::v8_json_parse_err(raw);
        ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("{component}: invalid {label} input — expected JSON array of strings: {js_err}"),
        )
    })?;
    parsed.as_array().cloned().ok_or_else(|| {
        ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("{component}: invalid {label} input — expected JSON array of strings: {label} must be a JSON array"),
        )
    })
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&COHERE_PT, ctx).await })
}

fn embed<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let texts_raw = req_str_input(ctx, "texts");
        let model = req_str_input(ctx, "model");
        let input_type = req_str_input(ctx, "inputType");
        let parsed_texts = parse_json_array_str(texts_raw, "texts", "CohereEmbedComponent")?;
        let body = json!({
            "texts": parsed_texts,
            "model": model,
            "input_type": input_type,
            "embedding_types": ["float"],
        });
        let result = cohere_post(ctx, key, "/v2/embed", &body, TIMEOUT_MS).await?;
        let floats = list_in(
            VENDOR,
            NAME,
            prop(&result, "embeddings").and_then(|e| prop(e, "float")),
        )?;
        let count = floats.len();
        Ok(json!({
            "embeddings": floats,
            "count": count,
        }))
    })
}

fn generate<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let message = req_str_input(ctx, "message");
        let model = req_str_input(ctx, "model");
        let max_tokens = opt_i64_input(ctx, "maxTokens");
        let mut body = serde_json::Map::new();
        body.insert("model".into(), json!(model));
        body.insert(
            "messages".into(),
            json!([{ "role": "user", "content": message }]),
        );
        if let Some(temp_str) = opt_nonempty_str(ctx, "temperature") {
            let trimmed = crate::input_schema::js_trim(temp_str);
            let parsed = trimmed
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .ok_or_else(|| {
                    ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        format!(
                            "CohereGenerateComponent: temperature must be a number between 0 and 2, got \"{temp_str}\""
                        ),
                    )
                })?;
            body.insert(
                "temperature".into(),
                crate::connectors::groups::g6a::common::f64_to_json(parsed),
            );
        }
        if let Some(mt) = max_tokens {
            body.insert("max_tokens".into(), json!(mt));
        }
        let result = cohere_post(ctx, key, "/v2/chat", &Value::Object(body), CHAT_TIMEOUT_MS).await?;
        let blocks = list_in(
            VENDOR,
            NAME,
            prop(&result, "message").and_then(|m| prop(m, "content")),
        )?;
        let generated_text: String = blocks
            .iter()
            .filter(|b| prop(b, "type").and_then(Value::as_str) == Some("text"))
            .map(|b| prop(b, "text").and_then(Value::as_str).unwrap_or(""))
            .collect();
        let billed = prop(&result, "usage").and_then(|u| prop(u, "billed_units"));
        let input_tokens = billed
            .and_then(|b| prop(b, "input_tokens"))
            .cloned()
            .unwrap_or_else(|| json!(0));
        let output_tokens = billed
            .and_then(|b| prop(b, "output_tokens"))
            .cloned()
            .unwrap_or_else(|| json!(0));
        Ok(json!({
            "text": generated_text,
            "usage": {
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
            },
        }))
    })
}

fn rerank<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let query = req_str_input(ctx, "query");
        let docs_raw = req_str_input(ctx, "documents");
        let model = req_str_input(ctx, "model");
        let top_n = opt_i64_input(ctx, "topN");
        let parsed_docs = parse_json_array_str(docs_raw, "documents", "CohereRerankComponent")?;
        let mut body = serde_json::Map::new();
        body.insert("query".into(), json!(query));
        body.insert("documents".into(), Value::Array(parsed_docs));
        body.insert("model".into(), json!(model));
        if let Some(n) = top_n {
            body.insert("top_n".into(), json!(n));
        }
        let result = cohere_post(ctx, key, "/v2/rerank", &Value::Object(body), TIMEOUT_MS).await?;
        let raw_results = list_in(VENDOR, NAME, prop(&result, "results"))?;
        let results: Vec<Value> = raw_results
            .iter()
            .map(|r| {
                let mut m = serde_json::Map::new();
                if let Some(idx) = prop(r, "index") {
                    m.insert("index".into(), idx.clone());
                }
                if let Some(score) = prop(r, "relevance_score") {
                    m.insert("relevance_score".into(), score.clone());
                }
                if let Some(doc) = prop(r, "document") {
                    m.insert("document".into(), doc.clone());
                }
                Value::Object(m)
            })
            .collect();
        let count = results.len();
        Ok(json!({
            "results": results,
            "count": count,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("cohere.cohere_api_request", 1, api_request),
        action_entry("cohere.cohere_embed", 1, RepeatSafety::ReadOnly, embed),
        action_entry("cohere.cohere_generate", 1, RepeatSafety::ReadOnly, generate),
        action_entry("cohere.cohere_rerank", 1, RepeatSafety::ReadOnly, rerank),
    ]
}
