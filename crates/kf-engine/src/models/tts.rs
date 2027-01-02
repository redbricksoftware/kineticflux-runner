//! Exact port of `runner/src/components/text-to-speech/{openai.client,elevenlabs.client}.ts`.

use std::collections::HashMap;

use bytes::Bytes;
use serde_json::json;

use crate::http_guard::HttpGuardError;
use crate::models::http_common::{hide_secrets, key_for_header, ModelHttpContext};
use crate::models::types::ModelClientError;
use crate::unreadable_answer::assert_sound;

const ERROR_SNIPPET_CHARS: usize = 200;

fn elevenlabs_output_format(format: &str) -> Option<&'static str> {
    match format {
        "mp3" => Some("mp3_44100_128"),
        "wav" => Some("wav_24000"),
        "opus" => Some("opus_48000_128"),
        _ => None,
    }
}

pub async fn synthesize_openai(
    http: &ModelHttpContext,
    model: &str,
    voice: &str,
    text: &str,
    format: &str,
    api_key: &str,
    speed: Option<f64>,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    on_billed: Option<&(dyn Fn() + Sync)>,
) -> Result<Bytes, ModelClientError> {
    let clean_key = key_for_header("OpenAI", api_key)
        .map_err(|m| ModelClientError::new(m, "openai", None).with_retryable(false))?;
    let auth_val = format!("Bearer {clean_key}");
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("authorization".to_string(), auth_val.clone());
    let mut creds = HashMap::new();
    creds.insert("authorization".to_string(), auth_val);
    let body = Bytes::from(
        serde_json::to_vec(&json!({
            "model": model,
            "input": text,
            "voice": voice,
            "response_format": format,
            "speed": speed.unwrap_or(1.0),
        }))
        .map_err(|e| ModelClientError::new(format!("OpenAI TTS failed: {e}"), "openai", None).with_retryable(false))?,
    );
    let secrets = [api_key, clean_key.as_str()];

    let resp = http
        .send_once(
            "https://api.openai.com/v1/audio/speech",
            "POST",
            headers,
            Some(body),
            creds,
            cancel_rx,
            None,
        )
        .await
        .map_err(|e| match e {
            HttpGuardError::Cancelled => ModelClientError::abort("openai", "Request was aborted.", None),
            HttpGuardError::BodyStalled(_) => {
                if let Some(cb) = on_billed {
                    cb();
                }
                ModelClientError::new("Premature close", "openai", None)
                    .with_code("ECONNRESET")
                    .with_retryable(false)
            }
            HttpGuardError::PostSendTransport(ref msg) => {
                if msg.contains("body") || msg.contains("incomplete") || msg.contains("unexpected EOF") {
                    if let Some(cb) = on_billed {
                        cb();
                    }
                }
                ModelClientError::new("Premature close", "openai", None)
                    .with_code("ECONNRESET")
                    .with_retryable(false)
            }
            HttpGuardError::Transport(_) => {
                ModelClientError::new("Premature close", "openai", None)
                    .with_code("ECONNRESET")
                    .with_retryable(false)
            }
            other => ModelClientError::new(hide_secrets(&other.to_string(), &secrets), "openai", None)
                .with_retryable(false),
        })?;

    if !(200..300).contains(&resp.status) {
        let body_text = String::from_utf8_lossy(&resp.body);
        let snippet: String = body_text.chars().take(ERROR_SNIPPET_CHARS).collect();
        return Err(ModelClientError::new(
            hide_secrets(&format!("OpenAI TTS failed: {} {snippet}", resp.status), &secrets),
            "openai",
            Some(resp.status),
        )
        .with_retryable(false));
    }

    if let Some(cb) = on_billed {
        cb();
    }
    let ct = resp.headers.get("content-type").map(|s| s.as_str());
    assert_sound("OpenAI", resp.body.len(), ct)
        .map_err(|m| ModelClientError::new(m, "openai", None).with_retryable(false))?;
    Ok(resp.body)
}

#[allow(clippy::too_many_arguments)]
pub async fn synthesize_elevenlabs(
    http: &ModelHttpContext,
    model: &str,
    voice: &str,
    text: &str,
    format: &str,
    api_key: &str,
    _speed: Option<f64>,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    on_billed: Option<&(dyn Fn() + Sync)>,
) -> Result<Bytes, ModelClientError> {
    let Some(output_format) = elevenlabs_output_format(format) else {
        return Err(ModelClientError::new(
            format!("ElevenLabs cannot create {format} audio. Choose mp3, wav, opus, or OpenAI as provider."),
            "elevenlabs",
            None,
        )
        .with_retryable(false));
    };
    let clean_key = key_for_header("ElevenLabs", api_key)
        .map_err(|m| ModelClientError::new(m, "elevenlabs", None).with_retryable(false))?;
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("xi-api-key".to_string(), clean_key.clone());
    let mut creds = HashMap::new();
    creds.insert("xi-api-key".to_string(), clean_key.clone());
    let encoded_voice = url::form_urlencoded::byte_serialize(voice.as_bytes()).collect::<String>().replace('+', "%20");
    let url = format!("https://api.elevenlabs.io/v1/text-to-speech/{encoded_voice}?output_format={output_format}");
    let body = Bytes::from(
        serde_json::to_vec(&json!({
            "text": text,
            "model_id": model,
        }))
        .map_err(|e| ModelClientError::new(format!("ElevenLabs TTS failed: {e}"), "elevenlabs", None).with_retryable(false))?,
    );
    let secrets = [api_key, clean_key.as_str()];

    let resp = http
        .send_once(&url, "POST", headers, Some(body), creds, cancel_rx, None)
        .await
        .map_err(|e| match e {
            HttpGuardError::Cancelled => ModelClientError::abort("elevenlabs", "Request was aborted.", None),
            HttpGuardError::TakenOver => ModelClientError::new("Run was taken over by another worker", "elevenlabs", None)
                .with_code("ENGINE_TAKEN_OVER")
                .with_retryable(false),
            HttpGuardError::BodyStalled(_) => {
                if let Some(cb) = on_billed {
                    cb();
                }
                ModelClientError::new("Premature close", "elevenlabs", None)
                    .with_code("ECONNRESET")
                    .with_retryable(false)
            }
            HttpGuardError::PostSendTransport(ref msg) => {
                if msg.contains("body") || msg.contains("incomplete") || msg.contains("unexpected EOF") {
                    if let Some(cb) = on_billed {
                        cb();
                    }
                }
                ModelClientError::new("Premature close", "elevenlabs", None)
                    .with_code("ECONNRESET")
                    .with_retryable(false)
            }
            HttpGuardError::Transport(_) => {
                ModelClientError::new("Premature close", "elevenlabs", None)
                    .with_code("ECONNRESET")
                    .with_retryable(false)
            }
            other => ModelClientError::new(hide_secrets(&other.to_string(), &secrets), "elevenlabs", None)
                .with_retryable(false),
        })?;

    if !(200..300).contains(&resp.status) {
        let body_text = String::from_utf8_lossy(&resp.body);
        let snippet: String = body_text.chars().take(ERROR_SNIPPET_CHARS).collect();
        return Err(ModelClientError::new(
            hide_secrets(&format!("ElevenLabs TTS failed: {} {snippet}", resp.status), &secrets),
            "elevenlabs",
            Some(resp.status),
        )
        .with_retryable(false));
    }

    if let Some(cb) = on_billed {
        cb();
    }
    let ct = resp.headers.get("content-type").map(|s| s.as_str());
    assert_sound("ElevenLabs", resp.body.len(), ct)
        .map_err(|m| ModelClientError::new(m, "elevenlabs", None).with_retryable(false))?;
    Ok(resp.body)
}
