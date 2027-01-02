//! Hugging Face connector (G7, 4 steps).
//! Port of `runner/src/connectors/huggingface/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, fetch_raw_ct, list_in, opt_i64_input, opt_nonempty_str,
    path_seg, req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::groups::g6a::common::{f64_to_json, js_num_val};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "huggingface";
const NAME: &str = "Hugging Face";
const BASE: &str = "https://router.huggingface.co";
const TIMEOUT_MS: u64 = 30_000;
const LLM_TIMEOUT_MS: u64 = 300_000;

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

const HF_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Hugging Face API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_hf(s: &str) -> String {
    static RE_TOK: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE_HDR: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let s1 = RE_TOK
        .get_or_init(|| regex::Regex::new(r"hf_[A-Za-z0-9]{20,}").unwrap())
        .replace_all(s, "[redacted-hf-token]");
    RE_HDR
        .get_or_init(|| regex::Regex::new(r"(?i)Authorization:\s*Bearer\s+[^\s,]+").unwrap())
        .replace_all(&s1, "Authorization: Bearer [redacted]")
        .into_owned()
}

fn pipeline_path(model: &str, task: &str) -> Result<String, ConnectorError> {
    static RE_SEG: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE_SEG.get_or_init(|| regex::Regex::new(r"^[A-Za-z0-9][\w.-]*$").unwrap());
    let segs: Vec<&str> = model.split('/').collect();
    if segs.len() > 2 || !segs.iter().all(|s| re.is_match(s)) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "Invalid model id: expected `name` or `org/name` (alphanumeric start; letters, digits, ., _, - after), got: {}",
                crate::hash::format_js_string(model)
            ),
        ));
    }
    let mut encoded = Vec::with_capacity(segs.len());
    for s in segs {
        encoded.push(path_seg(VENDOR, "model", s)?);
    }
    Ok(format!("/hf-inference/models/{}/pipeline/{task}", encoded.join("/")))
}

async fn hf_post(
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
        true,
    )
    .await?;
    let data = if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, false, false));
    } else if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    } else {
        reply
            .json
            .clone()
            .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))?
    };
    if !(200..300).contains(&reply.status) {
        let msg = prop(&data, "error")
            .or_else(|| prop(&data, "message"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("Hugging Face API error: HTTP {}", reply.status));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_hf),
        ));
    }
    Ok(data)
}

fn js_parse_float_prefix(s: &str) -> Option<f64> {
    Some(crate::js_number::js_parse_float(s)).filter(|n| !n.is_nan())
}

fn parse_unit_float(raw: Option<&str>, name: &str) -> Result<Option<f64>, ConnectorError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let t = crate::input_schema::js_trim(s);
    if t.is_empty() {
        return Ok(None);
    }
    let n = js_parse_float_prefix(s).filter(|f| !f.is_nan()).ok_or_else(|| {
        ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("HuggingfaceGenerateComponent: {name} must be a number, got \"{s}\""),
        )
    })?;
    Ok(Some(n))
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&HF_PT, ctx).await })
}

fn embed<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let texts_raw = req_str_input(ctx, "texts");
        let model = req_str_input(ctx, "model");
        let parsed: Value = crate::raw_json::parse_json_slice_js(texts_raw.as_bytes()).map_err(|_| {
            let js_err = super::v8_json_parse_err(texts_raw);
            ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("HuggingfaceEmbedComponent: invalid texts input — expected JSON array of strings: {js_err}"),
            )
        })?;
        let texts = parsed.as_array().ok_or_else(|| {
            ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "HuggingfaceEmbedComponent: invalid texts input — expected JSON array of strings: texts must be a JSON array",
            )
        })?;
        let path = pipeline_path(model, "feature-extraction")?;
        let data = hf_post(ctx, key, &path, &json!({ "inputs": texts }), TIMEOUT_MS).await?;
        let rows = list_in(VENDOR, NAME, Some(&data))?;
        let mut embeddings = Vec::with_capacity(rows.len());
        for (i, row) in rows.iter().enumerate() {
            let Some(vec) = row.as_array() else {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("Hugging Face feature-extraction returned an unexpected shape at index {i} — the model may not support pooled sentence embeddings."),
                ));
            };
            if vec.is_empty() || !vec[0].is_number() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("Hugging Face feature-extraction returned an unexpected shape at index {i} — the model may not support pooled sentence embeddings."),
                ));
            }
            embeddings.push(Value::Array(vec.clone()));
        }
        if embeddings.len() != texts.len() {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        }
        let count = embeddings.len();
        Ok(json!({ "embeddings": embeddings, "count": count }))
    })
}

fn classify<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let text = req_str_input(ctx, "text");
        let labels_raw = req_str_input(ctx, "candidateLabels");
        let model = req_str_input(ctx, "model");
        let multi_label = ctx.inputs.get("multiLabel").and_then(Value::as_bool);
        let hyp = opt_nonempty_str(ctx, "hypothesisTemplate");
        let parsed: Value = crate::raw_json::parse_json_slice_js(labels_raw.as_bytes()).map_err(|_| {
            let js_err = super::v8_json_parse_err(labels_raw);
            ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("HuggingfaceClassifyComponent: invalid candidateLabels input — expected non-empty JSON array of strings: {js_err}"),
            )
        })?;
        let labels = parsed
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "HuggingfaceClassifyComponent: invalid candidateLabels input — expected non-empty JSON array of strings: candidateLabels must be a non-empty JSON array",
                )
            })?;
        let mut params = serde_json::Map::new();
        params.insert("candidate_labels".into(), Value::Array(labels.clone()));
        if let Some(ml) = multi_label {
            params.insert("multi_label".into(), json!(ml));
        }
        if let Some(h) = hyp {
            params.insert("hypothesis_template".into(), json!(h));
        }
        let path = pipeline_path(model, "zero-shot-classification")?;
        let data = hf_post(
            ctx,
            key,
            &path,
            &json!({ "inputs": text, "parameters": Value::Object(params) }),
            TIMEOUT_MS,
        )
        .await?;
        let rows = list_in(VENDOR, NAME, Some(&data))?;
        let results: Vec<Value> = rows
            .iter()
            .map(|item| {
                json!({
                    "label": str_val(prop(item, "label"), ""),
                    "score": js_num_val(prop(item, "score")),
                })
            })
            .collect();
        if results.is_empty() {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        }
        let top_label = results
            .first()
            .and_then(|r| prop(r, "label"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(json!({ "results": results, "topLabel": top_label }))
    })
}

fn generate<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let prompt = req_str_input(ctx, "prompt");
        let model = req_str_input(ctx, "model");
        let max_new = opt_i64_input(ctx, "maxNewTokens");
        let temp = parse_unit_float(ctx.inputs.get("temperature").and_then(Value::as_str), "temperature")?;
        let top_p = parse_unit_float(ctx.inputs.get("topP").and_then(Value::as_str), "topP")?;

        let mut body = serde_json::Map::new();
        body.insert("model".into(), json!(model));
        body.insert("messages".into(), json!([{ "role": "user", "content": prompt }]));
        body.insert("stream".into(), json!(false));
        if let Some(m) = max_new {
            body.insert("max_tokens".into(), json!(m));
        }
        if let Some(t) = temp {
            body.insert("temperature".into(), f64_to_json(t));
        }
        if let Some(p) = top_p {
            body.insert("top_p".into(), f64_to_json(p));
        }
        let data = hf_post(
            ctx,
            key,
            "/v1/chat/completions",
            &Value::Object(body),
            LLM_TIMEOUT_MS,
        )
        .await?;
        let first_choice = list_in(VENDOR, NAME, prop(&data, "choices"))?.first();
        let content = first_choice
            .and_then(|c| prop(c, "message"))
            .and_then(|m| prop(m, "content"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Hugging Face chat completion returned no text content — the model may have exhausted Max New Tokens before emitting text (e.g. on reasoning output), or the response shape was unexpected.",
                )
            })?;
        let usage_obj = prop(&data, "usage");
        let mut usage = serde_json::Map::new();
        if let Some(it) = usage_obj.and_then(|u| prop(u, "prompt_tokens")).filter(|v| v.is_number()) {
            usage.insert("inputTokens".into(), it.clone());
        }
        if let Some(ot) = usage_obj.and_then(|u| prop(u, "completion_tokens")).filter(|v| v.is_number()) {
            usage.insert("outputTokens".into(), ot.clone());
        }
        Ok(json!({
            "text": content,
            "usage": Value::Object(usage),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("huggingface.huggingface_api_request", 1, api_request),
        action_entry("huggingface.huggingface_embed", 1, RepeatSafety::ReadOnly, embed),
        action_entry("huggingface.huggingface_classify", 1, RepeatSafety::ReadOnly, classify),
        action_entry("huggingface.huggingface_generate", 3, RepeatSafety::ReadOnly, generate),
    ]
}
