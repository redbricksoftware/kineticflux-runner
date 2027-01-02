//! Google Cloud Pub/Sub: `pubsub.pubsub-publish`. Node's library speaks gRPC; this is the REST method for the same call
//! (`projects.topics.publish`), with the same results and error texts.

use std::collections::HashMap;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use serde_json::{json, Map, Value};

use super::common::{classify_g15_transport_err, redact_gcs, DEFAULT_TIMEOUT_MS};
use super::gcs::service_account_token;
use crate::connectors::groups::g14::common::{aws_creds, cred_str};
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorError};
use crate::connectors::passthrough::encode_uri_component;
use crate::connectors::rate_limit_wait::wait_out_rate_limits_inner;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::http_guard::{guarded_fetch, GuardedResponse};
use crate::repeat_safety::RepeatSafety;

pub(super) const VENDOR: &str = "pubsub";
const NAME: &str = "Google Pub/Sub";
pub(super) const SCOPES: &str = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/pubsub";

fn plain(message: impl Into<String>) -> ConnectorError {
    ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, message)
}

/// The full name of a topic as a path. A short name is one of the connection's project.
fn topic_path(project: &str, topic: &str) -> Result<String, ConnectorError> {
    let full = if topic.contains('/') { topic.to_string() } else { format!("projects/{project}/topics/{topic}") };
    match full.split('/').collect::<Vec<_>>()[..] {
        ["projects", project, "topics", topic] if ![project, topic].iter().any(|part| matches!(*part, "" | "." | "..")) => {
            Ok(format!("projects/{}/topics/{}", encode_uri_component(project), encode_uri_component(topic)))
        }
        _ => Err(plain("Topic Name must be the name of a topic, such as my-topic or projects/my-project/topics/my-topic.")),
    }
}

/// An error of Google as the library of Node words it: `5 NOT_FOUND: Resource not found`.
fn api_error(resp: &GuardedResponse, now_ms: i64) -> ConnectorError {
    let body: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    let text = |name: &str| body["error"][name].as_str();
    let by_status = match resp.status {
        400 => "INVALID_ARGUMENT",
        401 => "UNAUTHENTICATED",
        403 => "PERMISSION_DENIED",
        404 => "NOT_FOUND",
        429 => "RESOURCE_EXHAUSTED",
        503 => "UNAVAILABLE",
        504 => "DEADLINE_EXCEEDED",
        500..=599 => "INTERNAL",
        _ => "UNKNOWN",
    };
    let name = text("status").unwrap_or(by_status);
    const GRPC: [&str; 17] = [
        "OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND", "ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED",
        "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED",
    ];
    let number = GRPC.iter().position(|known| *known == name).unwrap_or(2);
    let (code, retryable) = match name {
        "UNAUTHENTICATED" | "PERMISSION_DENIED" => ("CONNECTOR_AUTH_FAILED", false),
        "RESOURCE_EXHAUSTED" => ("CONNECTOR_RATE_LIMITED", true),
        "UNAVAILABLE" => ("CONNECTOR_NETWORK_ERROR", true),
        _ if resp.status >= 500 => ("CONNECTOR_NETWORK_ERROR", true),
        _ => ("CONNECTOR_API_ERROR", false),
    };
    let message = text("message").map_or_else(|| format!("HTTP {}", resp.status), str::to_string);
    let mut error = ConnectorError::plain(code, VENDOR, redact_gcs(&format!("{number} {name}: {message}")));
    error.retryable = retryable;
    error.status = Some(resp.status);
    error.retry_after_ms = parse_retry_after_ms_at(resp.headers.get("retry-after").map(String::as_str), now_ms);
    error
}

pub(super) struct Request<'a> {
    pub method: &'a str,
    /// Behind `/v1/`.
    pub path: &'a str,
    pub body: Option<Value>,
    /// After a lost answer it may have happened.
    pub writes: bool,
    pub timeout: Duration,
    /// When Google shall answer even if it has nothing yet.
    pub answer_within: Option<Duration>,
}

/// The answer, whatever its status is.
async fn send(ctx: &ConnectorContext<'_>, token: &str, request: &Request<'_>) -> Result<GuardedResponse, ConnectorError> {
    let mut opts = ctx.http_opts.clone();
    opts.timeout = request.timeout;
    opts.max_redirects = 0;
    opts.cancel_rx = ctx.cancel_rx.clone();
    let mut headers = HashMap::from([("authorization".to_string(), format!("Bearer {token}")), ("accept".to_string(), "application/json".to_string())]);
    if request.body.is_some() {
        headers.insert("content-type".to_string(), "application/json".to_string());
    }
    if let Some(time) = request.answer_within {
        headers.insert("x-server-timeout".to_string(), time.as_secs_f64().to_string());
    }
    let url = format!("https://pubsub.googleapis.com/v1/{}", request.path);
    let body = request.body.as_ref().map(|body| Bytes::from(body.to_string()));
    guarded_fetch(&url, request.method, headers, body, &opts, ctx.witness).await.map_err(|e| classify_g15_transport_err(VENDOR, &e, request.writes, redact_gcs))
}

pub(super) async fn ask(ctx: &ConnectorContext<'_>, token: &str, request: &Request<'_>) -> Result<GuardedResponse, ConnectorError> {
    let resp = send(ctx, token, request).await?;
    if resp.status >= 300 { Err(api_error(&resp, ctx.now_ms())) } else { Ok(resp) }
}

/// Connection check: the first topic of the project. An account that may only publish can't list topics, and is fine.
pub async fn check(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let project = cred_str(aws_creds(ctx, "GOOGLE_SERVICE_ACCOUNT")?, "projectId");
    let token = service_account_token(ctx, VENDOR, SCOPES).await?;
    let path = format!("projects/{}/topics?pageSize=1", encode_uri_component(project));
    let timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
    let resp = send(ctx, &token, &Request { method: "GET", path: &path, body: None, writes: false, timeout, answer_within: None }).await?;
    if resp.status < 300 || only_listing_is_missing(&resp) { Ok(()) } else { Err(api_error(&resp, ctx.now_ms())) }
}

/// The key is right and only the right to list topics is missing, and not for example the whole service.
fn only_listing_is_missing(resp: &GuardedResponse) -> bool {
    let body: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    if resp.status != 403 || body["error"]["status"].as_str() != Some("PERMISSION_DENIED") {
        return false;
    }
    let reason = body["error"]["details"].as_array().into_iter().flatten().find_map(|detail| detail["reason"].as_str()).filter(|reason| !reason.is_empty());
    match reason {
        Some(reason) => reason == "IAM_PERMISSION_DENIED",
        None => {
            let message = body["error"]["message"].as_str().unwrap_or("").to_lowercase();
            !["has not been used in project", "is disabled", "billing"].iter().any(|text| message.contains(text))
        }
    }
}

fn run_publish<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let project = cred_str(aws_creds(ctx, "GOOGLE_SERVICE_ACCOUNT")?, "projectId");
        let path = topic_path(project, req_str_input(ctx, "topicName"))?;
        let mut message = Map::new();
        message.insert("data".into(), json!(B64_STD.encode(req_str_input(ctx, "data"))));
        if let Some(attributes) = ctx.inputs.get("attributes").and_then(Value::as_object).filter(|attributes| !attributes.is_empty()) {
            message.insert("attributes".into(), json!(attributes));
        }
        if let Some(key) = ctx.inputs.get("orderingKey").and_then(Value::as_str).filter(|key| !key.is_empty()) {
            message.insert("orderingKey".into(), json!(key));
        }
        let token = &service_account_token(ctx, VENDOR, SCOPES).await?;
        let request = &Request {
            method: "POST",
            path: &format!("{path}:publish"),
            body: Some(json!({ "messages": [message] })),
            writes: true,
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            answer_within: None,
        };
        // Only a message that was refused is sent again: after a lost answer it may be there already.
        let answer = wait_out_rate_limits_inner(
            || ask(ctx, token, request),
            1_000,
            false,
            ctx.cancel_rx.clone(),
            ctx.instant_rate_limit_sleep,
        )
        .await?;
        let answer: Value = serde_json::from_slice(&answer.body).unwrap_or(Value::Null);
        match answer["messageIds"][0].as_str() {
            Some(id) if !id.is_empty() => Ok(json!({ "messageId": id })),
            _ => {
                let mut error = plain(format!(
                    "The answer of {NAME} could not be read, so the request may have been carried out. Look in {NAME} before you run the step again."
                ));
                error.repeat_unsafe = true;
                Err(error)
            }
        }
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![action_entry("pubsub.pubsub-publish", 2, RepeatSafety::Unsafe, run_publish)]
}
