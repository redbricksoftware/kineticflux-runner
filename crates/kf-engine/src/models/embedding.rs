//! Exact port of `runner/src/components/embedding/{batches,embeddingApi,openai.client,cohere.client,ollama.client}.ts`.

use std::collections::HashMap;

use bytes::Bytes;
use serde_json::{json, Value};

use crate::http_guard::{parse_retry_after_ms, GuardedResponse, HttpGuardError};
use crate::models::http_common::{hide_secrets, key_for_header, ModelHttpContext, is_lost_connection};
use crate::models::types::ModelClientError;

const MAX_ERROR_CHARS: usize = 1_000;
const OPENAI_MAX_TEXTS: usize = 2048;
const OPENAI_MAX_BYTES: usize = 300_000;
const COHERE_MAX_TEXTS: usize = 96;

#[derive(Debug, Clone, PartialEq)]
pub struct EmbedResult {
    pub vectors: Vec<Vec<f64>>,
    pub tokens_used: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTexts {
    pub texts: Vec<String>,
    pub is_batch: bool,
}

/// The texts to embed: a JSON array is a batch, anything else is one text.
/// An array with an item that cannot be embedded is refused (runner-011-04).
pub fn parse_texts(text: &str) -> Result<ParsedTexts, String> {
    let parsed: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => {
            return Ok(ParsedTexts {
                texts: vec![text.to_string()],
                is_batch: false,
            });
        }
    };
    let Some(items) = parsed.as_array() else {
        return Ok(ParsedTexts {
            texts: vec![text.to_string()],
            is_batch: false,
        });
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        match item.as_str() {
            Some(s) if !s.is_empty() => out.push(s.to_string()),
            Some(_) => {
                return Err(format!(
                    "Item {} of {} in Text is empty. Every item of a list must be a text that is not empty.",
                    idx + 1,
                    items.len()
                ));
            }
            None => {
                return Err(format!(
                    "Item {} of {} in Text is not a text. Every item of a list must be a text that is not empty.",
                    idx + 1,
                    items.len()
                ));
            }
        }
    }
    Ok(ParsedTexts {
        texts: out,
        is_batch: true,
    })
}

/// Splits texts into requests the provider accepts, in order (runner-011-05).
pub fn to_batches(provider: &str, texts: &[String]) -> Vec<Vec<String>> {
    let (max_texts, max_bytes) = match provider {
        "openai" => (OPENAI_MAX_TEXTS, Some(OPENAI_MAX_BYTES)),
        "cohere" => (COHERE_MAX_TEXTS, None),
        _ => return vec![texts.to_vec()],
    };
    let mut batches: Vec<Vec<String>> = Vec::new();
    let mut batch: Vec<String> = Vec::new();
    let mut bytes: usize = 0;
    for text in texts {
        let size = max_bytes.map_or(0, |_| text.len());
        let over_bytes = max_bytes.is_some_and(|mb| bytes + size > mb);
        if !batch.is_empty() && (batch.len() >= max_texts || over_bytes) {
            batches.push(std::mem::take(&mut batch));
            bytes = 0;
        }
        batch.push(text.clone());
        bytes += size;
    }
    batches.push(batch);
    batches
}

fn embedding_status_error(
    label: &str,
    provider: &str,
    resp: &GuardedResponse,
    text: &str,
    secrets: &[&str],
) -> ModelClientError {
    let snippet: String = text.chars().take(MAX_ERROR_CHARS).collect();
    let msg = hide_secrets(
        &format!("{label} embeddings call failed: {} {snippet}", resp.status),
        secrets,
    );
    let ra = parse_retry_after_ms(&resp.headers);
    ModelClientError::new(msg, provider, Some(resp.status)).with_retry_after_ms(ra)
}

fn map_transport_error(
    label: &str,
    provider: &str,
    err: HttpGuardError,
    secrets: &[&str],
) -> ModelClientError {
    match err {
        HttpGuardError::Cancelled => ModelClientError::abort(provider, "Request was aborted.", None),
        other => {
            let transient = is_lost_connection(&other);
            let msg = hide_secrets(
                &format!("{label} embeddings call failed: {other}"),
                secrets,
            );
            ModelClientError::new(msg, provider, None).with_retryable(transient)
        }
    }
}

async fn post_embeddings(
    http: &ModelHttpContext,
    label: &str,
    provider: &str,
    url: &str,
    api_key: &str,
    body: &Value,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<Value, ModelClientError> {
    let clean_key =
        key_for_header(label, api_key).map_err(|m| ModelClientError::new(m, provider, None).with_retryable(false))?;
    let auth_val = format!("Bearer {clean_key}");
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("authorization".to_string(), auth_val.clone());
    let mut creds = HashMap::new();
    creds.insert("authorization".to_string(), auth_val);

    let payload = Bytes::from(serde_json::to_vec(body).map_err(|e| {
        ModelClientError::new(format!("{label} embeddings call failed: {e}"), provider, None)
            .with_retryable(false)
    })?);
    let secrets = [api_key, clean_key.as_str()];

    let resp = http
        .send_once(url, "POST", headers, Some(payload), creds, cancel_rx, None)
        .await
        .map_err(|e| map_transport_error(label, provider, e, &secrets))?;

    if !(200..300).contains(&resp.status) {
        let text = String::from_utf8_lossy(&resp.body);
        return Err(embedding_status_error(label, provider, &resp, &text, &secrets));
    }
    serde_json::from_slice(&resp.body).map_err(|e| {
        ModelClientError::new(
            hide_secrets(&format!("{label} embeddings call failed: {e}"), &secrets),
            provider,
            None,
        )
        .with_retryable(false)
    })
}

pub async fn embed_openai(
    http: &ModelHttpContext,
    model: &str,
    texts: &[String],
    dimensions: Option<u32>,
    api_key: &str,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<EmbedResult, ModelClientError> {
    let mut body = serde_json::Map::new();
    body.insert("model".to_string(), Value::String(model.to_string()));
    body.insert("input".to_string(), json!(texts));
    if let Some(d) = dimensions {
        body.insert("dimensions".to_string(), json!(d));
    }
    let val = post_embeddings(
        http,
        "OpenAI",
        "openai",
        "https://api.openai.com/v1/embeddings",
        api_key,
        &Value::Object(body),
        cancel_rx,
    )
    .await?;
    let arr = val
        .get("data")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            ModelClientError::new("OpenAI embeddings call failed: missing data array", "openai", None)
                .with_retryable(false)
        })?;
    let mut vectors = Vec::with_capacity(arr.len());
    for item in arr {
        let vec_json = item
            .get("embedding")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                ModelClientError::new("OpenAI embeddings call failed: missing embedding array", "openai", None)
                    .with_retryable(false)
            })?;
        let mut v = Vec::with_capacity(vec_json.len());
        for n in vec_json {
            v.push(n.as_f64().ok_or_else(|| {
                ModelClientError::new("OpenAI embeddings call failed: non-numeric embedding value", "openai", None)
                    .with_retryable(false)
            })?);
        }
        vectors.push(v);
    }
    let tokens_used = val
        .pointer("/usage/total_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    Ok(EmbedResult {
        vectors,
        tokens_used,
    })
}

pub async fn embed_cohere(
    http: &ModelHttpContext,
    model: &str,
    texts: &[String],
    dimensions: Option<u32>,
    api_key: &str,
    input_type: Option<&str>,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<EmbedResult, ModelClientError> {
    if dimensions.is_some() {
        return Err(
            ModelClientError::new(
                "Cohere v3 models do not support a `dimensions` override. Remove the dimensions input or switch to an OpenAI model.",
                "cohere",
                None,
            )
            .with_retryable(false),
        );
    }
    let body = json!({
        "model": model,
        "texts": texts,
        "input_type": input_type.unwrap_or("search_document"),
    });
    let val = post_embeddings(
        http,
        "Cohere",
        "cohere",
        "https://api.cohere.com/v1/embed",
        api_key,
        &body,
        cancel_rx,
    )
    .await?;
    let arr = val
        .get("embeddings")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            ModelClientError::new("Cohere embeddings call failed: missing embeddings array", "cohere", None)
                .with_retryable(false)
        })?;
    let mut vectors = Vec::with_capacity(arr.len());
    for item in arr {
        let vec_json = item.as_array().ok_or_else(|| {
            ModelClientError::new("Cohere embeddings call failed: invalid embedding entry", "cohere", None)
                .with_retryable(false)
        })?;
        let mut v = Vec::with_capacity(vec_json.len());
        for n in vec_json {
            v.push(n.as_f64().ok_or_else(|| {
                ModelClientError::new("Cohere embeddings call failed: non-numeric embedding value", "cohere", None)
                    .with_retryable(false)
            })?);
        }
        vectors.push(v);
    }
    let tokens_used = val
        .pointer("/meta/billed_units/input_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    Ok(EmbedResult {
        vectors,
        tokens_used,
    })
}

pub async fn embed_ollama(
    http: &ModelHttpContext,
    model: &str,
    texts: &[String],
    base_url: Option<&str>,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<EmbedResult, ModelClientError> {
    let base = base_url.unwrap_or("http://localhost:11434").trim_end_matches('/');
    let url = format!("{base}/api/embeddings");
    let mut vectors = Vec::with_capacity(texts.len());

    for text in texts {
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let payload = Bytes::from(
            serde_json::to_vec(&json!({
                "model": model,
                "prompt": text,
            }))
            .map_err(|e| {
                ModelClientError::new(format!("Ollama embeddings call failed: {e}"), "ollama", None)
                    .with_retryable(false)
            })?,
        );
        // `max_redirects: Some(0)` enforces redirect: 'manual' parity (runner-011-01).
        let resp = http
            .send_once(
                &url,
                "POST",
                headers,
                Some(payload),
                HashMap::new(),
                cancel_rx.clone(),
                Some(0),
            )
            .await
            .map_err(|e| map_transport_error("Ollama", "ollama", e, &[]))?;

        if (300..400).contains(&resp.status) {
            return Err(embedding_status_error(
                "Ollama",
                "ollama",
                &resp,
                "the server redirects to another address. Enter the final address as Base URL.",
                &[],
            ));
        }
        if !(200..300).contains(&resp.status) {
            let text = String::from_utf8_lossy(&resp.body);
            return Err(embedding_status_error("Ollama", "ollama", &resp, &text, &[]));
        }
        let val: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            ModelClientError::new(format!("Ollama embeddings call failed: {e}"), "ollama", None)
                .with_retryable(false)
        })?;
        let vec_json = val.get("embedding").and_then(|v| v.as_array()).filter(|a| !a.is_empty());
        let Some(vec_json) = vec_json else {
            return Err(ModelClientError::new(
                format!("Ollama returned no embedding. Check that {model} is a model for embeddings."),
                "ollama",
                None,
            )
            .with_retryable(false));
        };
        let mut vector = Vec::with_capacity(vec_json.len());
        for n in vec_json {
            let Some(f) = n.as_f64() else {
                return Err(ModelClientError::new(
                    format!("Ollama returned no embedding. Check that {model} is a model for embeddings."),
                    "ollama",
                    None,
                )
                .with_retryable(false));
            };
            vector.push(f);
        }
        vectors.push(vector);
    }

    Ok(EmbedResult {
        vectors,
        tokens_used: 0,
    })
}
