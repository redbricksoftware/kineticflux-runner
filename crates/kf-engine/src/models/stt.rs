//! Exact port of `runner/src/components/speech-to-text/{audio-duration,openai.client,deepgram.client}.ts`.

use std::collections::HashMap;

use bytes::Bytes;
use serde_json::Value;
use url::Url;

use crate::models::http_common::{hide_secrets, key_for_header, ModelHttpContext};
use crate::models::types::ModelClientError;
use crate::unreadable_answer::list_in;

/// 500 bit/s, the lowest rate the Opus encoder can be set to.
const MIN_BYTES_PER_SECOND: f64 = 500.0 / 8.0;
/// 128 kbit/s, a usual rate for compressed audio.
const ASSUMED_BYTES_PER_SECOND: f64 = 16_000.0;
const ERROR_SNIPPET_CHARS: usize = 200;

#[derive(Debug, Clone, PartialEq)]
pub struct TranscribeResult {
    pub text: String,
    pub language: String,
    pub duration_sec: f64,
    pub duration_estimated: bool,
}

fn mime_to_ext(mime_type: &str) -> &'static str {
    match mime_type {
        "audio/mpeg" => "mp3",
        "audio/wav" => "wav",
        "audio/webm" => "webm",
        "audio/m4a" => "m4a",
        "audio/mp4" => "mp4",
        "audio/flac" => "flac",
        "audio/ogg" => "ogg",
        _ => "bin",
    }
}

/// Play time of an audio file, read from its container.
/// Returns `None` when unknown or when the header implies a rate below 500 bit/s.
pub fn audio_duration_sec(audio: &[u8]) -> Option<f64> {
    let seconds = read_duration(audio)?;
    let longest = audio.len() as f64 / MIN_BYTES_PER_SECOND;
    if seconds.is_finite() && seconds > 0.0 && seconds <= longest {
        Some(seconds)
    } else {
        None
    }
}

fn read_duration(b: &[u8]) -> Option<f64> {
    if b.len() >= 12 && &b[0..4] == b"RIFF" && &b[8..12] == b"WAVE" {
        return wav_duration(b);
    }
    if b.len() >= 4 && &b[0..4] == b"fLaC" {
        return flac_duration(b);
    }
    if b.len() >= 4 && &b[0..4] == b"OggS" {
        return ogg_duration(b);
    }
    if b.len() >= 8 && &b[4..8] == b"ftyp" {
        return mp4_duration(b);
    }
    if b.len() >= 4 && read_u32_be(b, 0)? == 0x1a45_dfa3 {
        return webm_duration(b);
    }
    mp3_duration(b)
}

fn read_u16_le(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_i16_be(b: &[u8], at: usize) -> Option<i16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(i16::from_be_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u32_be(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_be(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn read_i64_le(b: &[u8], at: usize) -> Option<i64> {
    let s = b.get(at..at.checked_add(8)?)?;
    Some(i64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn read_u24_be(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(3)?)?;
    Some(((s[0] as u32) << 16) | ((s[1] as u32) << 8) | (s[2] as u32))
}

fn read_uint_be(b: &[u8], at: usize, len: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(len)?)?;
    let mut v = 0u64;
    for &byte in s {
        v = (v << 8) | byte as u64;
    }
    Some(v)
}

fn wav_duration(b: &[u8]) -> Option<f64> {
    let mut bytes_per_second = 0u32;
    let mut at = 12usize;
    while at.checked_add(8)? <= b.len() {
        let tag = &b[at..at + 4];
        let size = read_u32_le(b, at + 4)? as usize;
        if tag == b"fmt " {
            bytes_per_second = read_u32_le(b, at + 16)?;
        }
        if tag == b"data" {
            if bytes_per_second == 0 {
                return None;
            }
            let avail = b.len().saturating_sub(at + 8);
            let data_len = if size == 0 { avail } else { size.min(avail) };
            return Some(data_len as f64 / bytes_per_second as f64);
        }
        let step = 8usize.checked_add(size)?.checked_add(size % 2)?;
        at = at.checked_add(step)?;
    }
    None
}

fn flac_duration(b: &[u8]) -> Option<f64> {
    let info = 8usize;
    let sample_rate = read_u24_be(b, info + 10)? >> 4;
    if sample_rate == 0 {
        return None;
    }
    let hi = (*b.get(info + 13)? & 0x0f) as u64;
    let lo = read_u32_be(b, info + 14)? as u64;
    let samples = (hi << 32) | lo;
    Some(samples as f64 / sample_rate as f64)
}

fn ogg_duration(b: &[u8]) -> Option<f64> {
    let segs = *b.get(26)? as usize;
    let head = 27usize.checked_add(segs)?;
    let (rate, skipped) = if b.get(head..head.checked_add(8)?) == Some(b"OpusHead") {
        (48_000.0, read_u16_le(b, head + 10)? as f64)
    } else if b.get(head + 1..head.checked_add(7)?) == Some(b"vorbis") {
        (read_u32_le(b, head + 12)? as f64, 0.0)
    } else if b.get(head + 1..head.checked_add(5)?) == Some(b"FLAC") {
        ((read_u24_be(b, head + 27)? >> 4) as f64, 0.0)
    } else {
        return None;
    };
    if rate <= 0.0 {
        return None;
    }
    let mut search_end = b.len();
    while search_end >= 4 {
        let pos = b[..search_end].windows(4).rposition(|w| w == b"OggS")?;
        if pos == 0 {
            break;
        }
        let granule = read_i64_le(b, pos + 6)?;
        if granule >= 0 {
            return Some((granule as f64 - skipped) / rate);
        }
        search_end = pos + 3; // allow finding an earlier OggS strictly before `pos`
        if search_end > pos {
            search_end = pos;
        }
    }
    None
}

fn mp4_box(b: &[u8], name: &[u8; 4], from: usize, to: usize) -> Option<(usize, usize)> {
    let mut at = from;
    while at.checked_add(8)? <= to {
        let size = read_u32_be(b, at)? as u64;
        let header: usize = if size == 1 { 16 } else { 8 };
        let length: u64 = if size == 1 {
            read_u64_be(b, at + 8)?
        } else if size == 0 {
            (to - at) as u64
        } else {
            size
        };
        if &b[at + 4..at + 8] == name {
            let end = at.saturating_add(length.min((to - at) as u64) as usize).min(to);
            return Some((at.checked_add(header)?, end));
        }
        if length < header as u64 {
            return None;
        }
        at = at.checked_add(usize::try_from(length).ok()?)?;
    }
    None
}

fn mp4_duration(b: &[u8]) -> Option<f64> {
    let (moov_s, moov_e) = mp4_box(b, b"moov", 0, b.len())?;
    let (start, _end) = mp4_box(b, b"mvhd", moov_s, moov_e)?;
    let version = *b.get(start)?;
    if version == 1 {
        let timescale = read_u32_be(b, start + 20)?;
        let duration = read_u64_be(b, start + 24)?;
        if duration == u64::MAX || timescale == 0 {
            return None;
        }
        Some(duration as f64 / timescale as f64)
    } else {
        let timescale = read_u32_be(b, start + 12)?;
        let duration = read_u32_be(b, start + 16)?;
        if duration == u32::MAX || timescale == 0 {
            return None;
        }
        Some(duration as f64 / timescale as f64)
    }
}

const WEBM_SEGMENT: u64 = 0x1853_8067;
const WEBM_INFO: u64 = 0x1549_a966;
const WEBM_TIMESTAMP_SCALE: u64 = 0x2a_d7b1;
const WEBM_DURATION: u64 = 0x4489;
const WEBM_CLUSTER: u64 = 0x1f43_b675;
const WEBM_TIMESTAMP: u64 = 0xe7;
const WEBM_BLOCK_GROUP: u64 = 0xa0;
const WEBM_BLOCK: u64 = 0xa1;
const WEBM_SIMPLE_BLOCK: u64 = 0xa3;

fn vint_length(first: u8) -> Option<usize> {
    let len = first.leading_zeros() as usize + 1;
    if len > 8 {
        None
    } else {
        Some(len)
    }
}

fn vint(b: &[u8], at: usize, len: usize) -> Option<u64> {
    let first = *b.get(at)? & (0xffu8 >> len);
    let mut value = first as u64;
    for i in 1..len {
        value = (value << 8) | (*b.get(at + i)? as u64);
    }
    Some(value)
}

fn webm_duration(b: &[u8]) -> Option<f64> {
    let mut nanos_per_tick = 1_000_000.0f64;
    let mut cluster = 0i64;
    let mut last_tick = 0i64;
    let mut at = 0usize;
    while at < b.len() {
        let id_len = vint_length(*b.get(at)?)?;
        let id = read_uint_be(b, at, id_len)?;
        at = at.checked_add(id_len)?;
        let size_len = vint_length(*b.get(at)?)?;
        if matches!(id, WEBM_SEGMENT | WEBM_INFO | WEBM_CLUSTER | WEBM_BLOCK_GROUP) {
            at = at.checked_add(size_len)?;
            continue;
        }
        let size = usize::try_from(vint(b, at, size_len)?).ok()?;
        at = at.checked_add(size_len)?;
        if id == WEBM_TIMESTAMP_SCALE {
            nanos_per_tick = read_uint_be(b, at, size)? as f64;
        } else if id == WEBM_DURATION {
            let ticks = if size == 4 {
                let s = b.get(at..at.checked_add(4)?)?;
                f32::from_be_bytes([s[0], s[1], s[2], s[3]]) as f64
            } else if size == 8 {
                let s = b.get(at..at.checked_add(8)?)?;
                f64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
            } else {
                return None;
            };
            if ticks > 0.0 {
                return Some((ticks * nanos_per_tick) / 1e9);
            }
        } else if id == WEBM_TIMESTAMP {
            cluster = read_uint_be(b, at, size)? as i64;
        } else if id == WEBM_SIMPLE_BLOCK || id == WEBM_BLOCK {
            let track_len = vint_length(*b.get(at)?)?;
            let rel = read_i16_be(b, at.checked_add(track_len)?)? as i64;
            last_tick = last_tick.max(cluster + rel);
        }
        at = at.checked_add(size)?;
    }
    Some((last_tick as f64 * nanos_per_tick) / 1e9)
}

const MP3_KBPS_V1: [u32; 15] = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
const MP3_KBPS_V2: [u32; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
const MP3_RATES: [u32; 3] = [44_100, 48_000, 32_000];

fn mp3_frame(header: u32) -> Option<(usize, f64)> {
    let version = (header >> 19) & 3; // 3: MPEG-1, 2: MPEG-2, 0: MPEG-2.5
    let is_layer3 = ((header >> 17) & 3) == 1;
    if (header >> 21) != 0x7ff || version == 1 || !is_layer3 {
        return None;
    }
    let idx = ((header >> 12) & 15) as usize;
    let table = if version == 3 { &MP3_KBPS_V1 } else { &MP3_KBPS_V2 };
    let kbps = *table.get(idx)?;
    let base_rate = *MP3_RATES.get(((header >> 10) & 3) as usize)?;
    if kbps == 0 || base_rate == 0 {
        return None;
    }
    let rate = match version {
        3 => base_rate,
        2 => base_rate / 2,
        _ => base_rate / 4,
    };
    let samples = if version == 3 { 1152u32 } else { 576u32 };
    let padding = ((header >> 9) & 1) as usize;
    let bytes = ((samples * kbps * 125) / rate) as usize + padding;
    Some((bytes, samples as f64 / rate as f64))
}

fn mp3_duration(b: &[u8]) -> Option<f64> {
    let mut at = 0usize;
    if b.len() >= 10 && &b[0..3] == b"ID3" {
        let mut size = 0usize;
        for &byte in &b[6..10] {
            size = size * 128 + (byte & 0x7f) as usize;
        }
        at = 10 + size;
    }
    let audio_bytes = b.len().saturating_sub(at);
    let mut seconds = 0.0f64;
    let mut framed = 0usize;
    while at + 4 <= b.len() {
        let header = read_u32_be(b, at)?;
        if let Some((bytes, secs)) = mp3_frame(header) {
            let end = (at + 40).min(b.len());
            let slice = &b[at..end];
            let is_info = framed == 0
                && (slice.windows(4).any(|w| w == b"Xing" || w == b"Info"));
            if !is_info {
                seconds += secs;
            }
            framed += bytes;
            at = at.saturating_add(bytes.max(1));
        } else {
            at += 1;
        }
    }
    if framed * 2 > audio_bytes {
        Some(seconds)
    } else {
        None
    }
}

fn build_multipart_body(
    boundary: &str,
    model: &str,
    audio: &[u8],
    mime_type: &str,
    language: Option<&str>,
    prompt: Option<&str>,
) -> Vec<u8> {
    let ext = mime_to_ext(mime_type);
    let filename = format!("audio.{ext}");
    let mut out = Vec::with_capacity(audio.len() + 512);

    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {mime_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(audio);
    out.extend_from_slice(b"\r\n");

    let mut push_field = |name: &str, value: &str| {
        out.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    };

    push_field("model", model);
    push_field("response_format", "json");
    if let Some(lang) = language.filter(|s| !s.is_empty()) {
        push_field("languages[]", lang);
    }
    if let Some(p) = prompt.filter(|s| !s.is_empty()) {
        push_field("prompt", p);
    }

    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

pub async fn transcribe_openai(
    http: &ModelHttpContext,
    model: &str,
    audio: &[u8],
    mime_type: &str,
    language: Option<&str>,
    prompt: Option<&str>,
    api_key: &str,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<TranscribeResult, ModelClientError> {
    let clean_key = key_for_header("OpenAI", api_key)
        .map_err(|m| ModelClientError::new(m, "openai", None).with_retryable(false))?;
    let boundary = crate::connectors::helpers::new_boundary();
    let body = Bytes::from(build_multipart_body(
        &boundary, model, audio, mime_type, language, prompt,
    ));
    let auth_val = format!("Bearer {clean_key}");
    let mut headers = HashMap::new();
    headers.insert("authorization".to_string(), auth_val.clone());
    headers.insert(
        "content-type".to_string(),
        format!("multipart/form-data; boundary={boundary}"),
    );
    let mut creds = HashMap::new();
    creds.insert("authorization".to_string(), auth_val);
    let secrets = [api_key, clean_key.as_str()];

    let resp = http
        .send_once(
            "https://api.openai.com/v1/audio/transcriptions",
            "POST",
            headers,
            Some(body),
            creds,
            cancel_rx,
            None,
        )
        .await
        .map_err(|e| match e {
            crate::http_guard::HttpGuardError::Cancelled => {
                ModelClientError::abort("openai", "Request was aborted.", None)
            }
            crate::http_guard::HttpGuardError::PostSendTransport(_)
            | crate::http_guard::HttpGuardError::Transport(_)
            | crate::http_guard::HttpGuardError::BodyStalled(_) => {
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
            hide_secrets(&format!("OpenAI STT failed: {} {snippet}", resp.status), &secrets),
            "openai",
            Some(resp.status),
        )
        .with_retryable(false));
    }

    let data: Value = serde_json::from_slice(&resp.body).map_err(|e| {
        ModelClientError::new(format!("OpenAI STT failed: {e}"), "openai", None)
            .with_retryable(false)
    })?;
    let text = data
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let lang = data
        .pointer("/languages/0/code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let api_duration = if data.pointer("/usage/type").and_then(|v| v.as_str()) == Some("duration") {
        data.pointer("/usage/seconds").and_then(|v| v.as_f64())
    } else {
        None
    };
    let duration_opt = api_duration.or_else(|| audio_duration_sec(audio));
    let (duration_sec, duration_estimated) = match duration_opt {
        Some(d) => (d, false),
        None => (audio.len() as f64 / ASSUMED_BYTES_PER_SECOND, true),
    };
    Ok(TranscribeResult {
        text,
        language: lang,
        duration_sec,
        duration_estimated,
    })
}

pub async fn transcribe_deepgram(
    http: &ModelHttpContext,
    model: &str,
    audio: &[u8],
    mime_type: &str,
    language: Option<&str>,
    api_key: &str,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<TranscribeResult, ModelClientError> {
    let clean_key = key_for_header("Deepgram", api_key)
        .map_err(|m| ModelClientError::new(m, "deepgram", None).with_retryable(false))?;
    let mut url = Url::parse("https://api.deepgram.com/v1/listen").expect("static URL");
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("model", model);
        if let Some(lang) = language.filter(|s| !s.is_empty()) {
            q.append_pair("language", lang);
        } else {
            // Off by default (runner-026-06).
            q.append_pair("detect_language", "true");
        }
    }
    let auth_val = format!("Token {clean_key}");
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), mime_type.to_string());
    headers.insert("authorization".to_string(), auth_val.clone());
    let mut creds = HashMap::new();
    creds.insert("authorization".to_string(), auth_val);
    let secrets = [api_key, clean_key.as_str()];

    let resp = http
        .send_once(
            url.as_str(),
            "POST",
            headers,
            Some(Bytes::copy_from_slice(audio)),
            creds,
            cancel_rx,
            None,
        )
        .await
        .map_err(|e| match e {
            crate::http_guard::HttpGuardError::Cancelled => {
                ModelClientError::abort("deepgram", "Request was aborted.", None)
            }
            crate::http_guard::HttpGuardError::PostSendTransport(_)
            | crate::http_guard::HttpGuardError::Transport(_)
            | crate::http_guard::HttpGuardError::BodyStalled(_) => {
                ModelClientError::new("Premature close", "deepgram", None)
                    .with_code("ECONNRESET")
                    .with_retryable(false)
            }
            other => ModelClientError::new(hide_secrets(&other.to_string(), &secrets), "deepgram", None)
                .with_retryable(false),
        })?;

    if !(200..300).contains(&resp.status) {
        let body_text = String::from_utf8_lossy(&resp.body);
        let snippet: String = body_text.chars().take(ERROR_SNIPPET_CHARS).collect();
        return Err(ModelClientError::new(
            hide_secrets(&format!("Deepgram STT failed: {} {snippet}", resp.status), &secrets),
            "deepgram",
            Some(resp.status),
        )
        .with_retryable(false));
    }

    let data: Value = serde_json::from_slice(&resp.body).map_err(|e| {
        ModelClientError::new(format!("Deepgram STT failed: {e}"), "deepgram", None)
            .with_retryable(false)
    })?;
    let channels = list_in("Deepgram", data.pointer("/results/channels"))
        .map_err(|m| ModelClientError::new(m, "deepgram", None).with_retryable(false))?;
    let channel = channels.first();
    let transcript = channel
        .and_then(|c| c.pointer("/alternatives/0/transcript"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let detected_language = channel
        .and_then(|c| c.get("detected_language"))
        .and_then(|v| v.as_str())
        .or(language)
        .unwrap_or("")
        .to_string();
    let duration_sec = data
        .pointer("/metadata/duration")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);

    Ok(TranscribeResult {
        text: transcript,
        language: detected_language,
        duration_sec,
        duration_estimated: false,
    })
}
