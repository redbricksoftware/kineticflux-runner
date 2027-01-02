use std::collections::{HashMap, HashSet};
use std::time::Duration;

use bytes::Bytes;
use serde_json::Value;

use crate::http_guard::{guarded_fetch, parse_retry_after_ms, EffectWitness, GuardedResponse, HttpGuardError, HttpGuardOptions};
use crate::models::types::{ModelClientError, ModelUsage};
use crate::redact::{redact_secrets, MIN_SECRET_LENGTH};
use crate::settings::settings;

pub const FIRST_RETRY_WAIT_MS: u64 = 500;
/// Without a hint of the provider.
const LONGEST_BACKOFF_MS: u64 = 8_000;
pub const LONGEST_RETRY_AFTER_WAIT_MS: u64 = 60_000;
/// Embedding, speech and transcription have no limit of their own in Node, only the one of `fetch`: for an answer to begin, and
/// for silence in it.
const PLAIN_FETCH_TIMEOUT_MS: u64 = 300_000;
/// 2,048 texts of an embedding with 3,072 numbers each are about 130 MB, and an hour of speech is about 60 MB.
const PLAIN_FETCH_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Shared guarded-HTTP context injected into every model, embedding, STT, and TTS client.
/// All outbound requests (including signed Bedrock and Vertex token exchanges) flow through `http_guard::guarded_fetch`.
#[derive(Clone)]
pub struct ModelHttpContext {
    pub opts: HttpGuardOptions,
    pub witness: EffectWitness,
    pub request_timeout_ms: u64,
    pub max_retries: usize,
    /// When `false` (used in unit/recording tests with `test_origin_rewrites`), retry waits return immediately.
    pub sleep_on_retry: bool,
}

impl Default for ModelHttpContext {
    fn default() -> Self {
        Self {
            opts: HttpGuardOptions::default(),
            witness: EffectWitness::default(),
            request_timeout_ms: settings().llm_request_timeout_ms,
            max_retries: settings().llm_max_retries,
            sleep_on_retry: true,
        }
    }
}

impl ModelHttpContext {
    pub fn from_guard(opts: HttpGuardOptions, witness: EffectWitness) -> Self {
        let sleep_on_retry = opts.test_origin_rewrites.is_empty();
        Self {
            opts,
            witness,
            request_timeout_ms: settings().llm_request_timeout_ms,
            max_retries: settings().llm_max_retries,
            sleep_on_retry,
        }
    }

    /// For embedding, speech and transcription: long answers, and no limit but for silence.
    pub fn for_long_answers(mut self) -> Self {
        self.request_timeout_ms = PLAIN_FETCH_TIMEOUT_MS;
        self.opts.max_response_bytes = PLAIN_FETCH_MAX_BYTES;
        self.opts.moved_bytes = Some(Default::default());
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.request_timeout_ms = timeout_ms;
        self
    }

    pub fn with_max_retries(mut self, max_retries: usize) -> Self {
        self.max_retries = max_retries;
        self
    }

    pub fn request_opts(
        &self,
        credential_headers: HashMap<String, String>,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
        max_redirects: Option<usize>,
    ) -> HttpGuardOptions {
        let mut o = self.opts.clone();
        o.timeout = Duration::from_millis(self.request_timeout_ms);
        o.body_stall_timeout = Some(Duration::from_millis(self.request_timeout_ms));
        o.credential_headers.extend(credential_headers);
        if cancel_rx.is_some() {
            o.cancel_rx = cancel_rx;
        }
        if let Some(mr) = max_redirects {
            o.max_redirects = mr;
        }
        o
    }

    pub async fn send_once(
        &self,
        url: &str,
        method: &str,
        headers: HashMap<String, String>,
        body: Option<Bytes>,
        credential_headers: HashMap<String, String>,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
        max_redirects: Option<usize>,
    ) -> Result<GuardedResponse, HttpGuardError> {
        let opts = self.request_opts(credential_headers, cancel_rx, max_redirects);
        guarded_fetch(url, method, headers, body, &opts, &self.witness).await
    }

    /// Execute an HTTP request with bounded retry budget matching Node's `clientDefaults.ts` / `mistral.client.ts`.
    /// Never retries on cancellation (`AbortError`), non-retryable statuses (400/401/403/404/422), or `Retry-After > 60s`.
    /// A lost connection is tried again too: an answer that got lost costs tokens, and does nothing else.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_with_retry<F>(
        &self,
        provider: &str,
        url: &str,
        method: &str,
        mut make_headers_and_body: F,
        max_retries: usize,
        cancel_rx: Option<&tokio::sync::watch::Receiver<bool>>,
        max_redirects: Option<usize>,
        secrets: &[&str],
    ) -> Result<GuardedResponse, ModelClientError>
    where
        F: FnMut() -> Result<(HashMap<String, String>, Option<Bytes>, HashMap<String, String>), ModelClientError>,
    {
        for retry in 0..=max_retries {
                if cancel_rx.is_some_and(|rx| *rx.borrow()) {
                    return Err(ModelClientError::abort(provider, "Request was aborted.", None));
                }
                let (headers, body, cred_headers) = make_headers_and_body()?;
                let res = self
                    .send_once(url, method, headers, body, cred_headers, cancel_rx.cloned(), max_redirects)
                    .await;
                match res {
                    Ok(resp) => {
                        let status = resp.status;
                        if (200..300).contains(&status) {
                            return Ok(resp);
                        }
                        let (asks_again, retry_after_ms) = asks_for_another_attempt(provider, status, &resp.headers);
                        let wait = if retry < max_retries
                            && asks_again
                            && !cancel_rx.is_some_and(|rx| *rx.borrow())
                        {
                            if let Some(ra) = retry_after_ms {
                                if ra > LONGEST_RETRY_AFTER_WAIT_MS {
                                    None
                                } else {
                                    Some(ra.max(1))
                                }
                            } else {
                                Some(backoff_ms(retry))
                            }
                        } else {
                            None
                        };
                        if let Some(ms) = wait {
                            if !sleep_or_cancel(ms, self.sleep_on_retry, cancel_rx).await {
                                return Err(ModelClientError::abort(provider, "Request was aborted.", None));
                            }
                            continue;
                        }
                        return Ok(resp);
                    }
                    Err(HttpGuardError::Cancelled) => {
                        return Err(ModelClientError::abort(provider, "Request was aborted.", None));
                    }
                    Err(e) => {
                        let is_premature_close = matches!(
                            e,
                            HttpGuardError::PostSendTransport(_)
                                | HttpGuardError::Transport(_)
                                | HttpGuardError::BodyStalled(_)
                        );
                        let caller_retryable = is_lost_connection(&e);
                        if retry < max_retries && caller_retryable && !cancel_rx.is_some_and(|rx| *rx.borrow()) {
                            let ms = backoff_ms(retry);
                            if !sleep_or_cancel(ms, self.sleep_on_retry, cancel_rx).await {
                                return Err(ModelClientError::abort(provider, "Request was aborted.", None));
                            }
                            continue;
                        }
                        let msg = if is_premature_close {
                            "Premature close".to_string()
                        } else {
                            hide_secrets(&e.to_string(), secrets)
                        };
                        return Err(ModelClientError::new(msg, provider, None).with_retryable(caller_retryable));
                    }
                }
        }
        unreachable!("loop always returns on retry == max_retries")
    }
}

/// No answer, or not all of it: the same request can work the next time.
pub fn is_lost_connection(error: &HttpGuardError) -> bool {
    use HttpGuardError as E;
    matches!(error, E::PreResponseTransport(_) | E::Timeout(_) | E::PostSendTransport(_) | E::Transport(_) | E::BodyStalled(_))
}

fn backoff_ms(retry: usize) -> u64 {
    FIRST_RETRY_WAIT_MS.saturating_mul(1 << retry.min(8)).min(LONGEST_BACKOFF_MS)
}

/// Whether the provider wants the request again, and when. The libraries of OpenAI and Anthropic obey two headers of their own;
/// the clients of Mistral and AWS know neither those nor 409.
fn asks_for_another_attempt(provider: &str, status: u16, headers: &HashMap<String, String>) -> (bool, Option<u64>) {
    let header = |name: &str| headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.trim());
    let retry_after = parse_retry_after_ms(headers);
    let temporary = matches!(status, 408 | 429) || status >= 500;
    if matches!(provider, "mistral" | "aws-bedrock") {
        return (temporary, retry_after);
    }
    let asks = match header("x-should-retry") {
        Some("true") => true,
        Some("false") => false,
        _ => temporary || status == 409,
    };
    let in_ms = header("retry-after-ms").and_then(|ms| ms.parse::<f64>().ok()).filter(|ms| ms.is_finite() && *ms > 0.0);
    (asks, in_ms.map(|ms| ms.ceil() as u64).or(retry_after))
}

/// For an answer with a good status that is none of the provider: a proxy, or another service at that address.
pub fn not_an_answer_of(label: &str, provider: &str, usage: ModelUsage) -> ModelClientError {
    ModelClientError::new(format!("The answer of {label} could not be read: it is not what {label} documents."), provider, None).with_usage(usage)
}

async fn sleep_or_cancel(
    ms: u64,
    do_sleep: bool,
    cancel_rx: Option<&tokio::sync::watch::Receiver<bool>>,
) -> bool {
    if !do_sleep {
        return !cancel_rx.is_some_and(|rx| *rx.borrow());
    }
    crate::connectors::rate_limit_wait::sleep_unless_cancelled(Duration::from_millis(ms), cancel_rx).await
}

/// Validates a provider API key before placing it in an HTTP header.
/// Matches `runner/src/components/shared/http/keyHeader.ts` (printable ASCII only, no CR/LF/NUL/non-Latin1).
pub fn key_for_header(label: &str, api_key: &str) -> Result<String, String> {
    let key = api_key.trim();
    if !key.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(format!(
            "The API key for {label} has a line break or another character that no key has. Enter it again in the connection."
        ));
    }
    Ok(key.to_string())
}

/// Redacts all configured secrets (trimmed, len >= `MIN_SECRET_LENGTH`) from an error message.
pub fn hide_secrets(text: &str, secrets: &[&str]) -> String {
    let set: HashSet<String> = secrets
        .iter()
        .map(|s| s.trim())
        .filter(|s| s.len() >= MIN_SECRET_LENGTH)
        .map(|s| s.to_string())
        .collect();
    if set.is_empty() {
        return text.to_string();
    }
    redact_secrets(text, &set)
}

pub fn hide_secrets_in_err(mut err: ModelClientError, secrets: &[&str]) -> ModelClientError {
    err.message = hide_secrets(&err.message, secrets);
    err
}

/// Extract a human-readable HTTP error message from a JSON or plain-text error body.
pub fn extract_http_error_message(status: u16, body: &[u8], fallback_prefix: Option<&str>) -> String {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        if let Some(msg) = v
            .pointer("/error/message")
            .or_else(|| v.get("message"))
            .or_else(|| v.get("detail"))
            .or_else(|| v.get("err_msg"))
            .and_then(|x| x.as_str())
        {
            return format!("{status} {msg}");
        }
    }
    let snippet: String = trimmed.chars().take(1_000).collect();
    match fallback_prefix {
        Some(prefix) => format!("{prefix}: {status} {snippet}"),
        None if snippet.is_empty() => format!("{status} HTTP error"),
        None => format!("{status} {snippet}"),
    }
}

pub fn http_status_error(
    provider: &str,
    resp: &GuardedResponse,
    fallback_prefix: Option<&str>,
    secrets: &[&str],
) -> ModelClientError {
    let raw_msg = extract_http_error_message(resp.status, &resp.body, fallback_prefix);
    let msg = hide_secrets(&raw_msg, secrets);
    let ra = parse_retry_after_ms(&resp.headers);
    ModelClientError::new(msg, provider, Some(resp.status)).with_retry_after_ms(ra)
}

pub fn empty_usage() -> ModelUsage {
    ModelUsage::default()
}

/// Parse bounded SSE frames (`data: ...`) from a complete UTF-8 response body.
pub fn parse_sse_events(body: &str) -> Vec<String> {
    let mut events = Vec::new();
    let mut current = Vec::new();
    for line in body.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            if !current.is_empty() {
                events.push(current.join("\n"));
                current.clear();
            }
            continue;
        }
        if let Some(data) = line.strip_prefix("data:") {
            current.push(data.strip_prefix(' ').unwrap_or(data).to_string());
        }
    }
    if !current.is_empty() {
        events.push(current.join("\n"));
    }
    events
}
