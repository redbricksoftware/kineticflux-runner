//! Group G14 — AWS SQS connector (1 action, `AWS_ACCESS_KEY`, JSON 1.0 + query-mode).

use bytes::Bytes;
use serde_json::{json, Map, Value};

use super::common::{
    check_json_answer, classify_aws_json_error, classify_aws_transport_err, cred_str,
    parse_aws_json_error, redact_aws_key, send_aws_signed, unreadable_aws, AWS_TIMEOUT_MS,
};
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

pub(super) const VENDOR: &str = "sqs";
const NAME: &str = "AWS SQS";
const SERVICE: &str = "sqs";
const AUTH_ERRORS: &[&str] = &[
    "InvalidClientTokenId",
    "AccessDeniedException",
    "AuthFailure",
    "InvalidSignatureException",
    "SignatureDoesNotMatch",
];
const THROTTLE_ERRORS: &[&str] = &[
    "ThrottlingException",
    "RequestThrottled",
    "AWS.SimpleQueueService.TooManyEntriesInBatchRequest",
];
const NON_RETRY_ERRORS: &[&str] = &[
    "QueueDoesNotExist",
    "AWS.SimpleQueueService.NonExistentQueue",
];

/// How to ask for something.
pub(super) struct Asking {
    /// After a lost answer it may have happened.
    pub writes: bool,
    /// For an answer that is lost or an error of the server. One that says "too many requests" has three in any case.
    pub attempts: usize,
    pub timeout_ms: u64,
}

/// One request about the queue of the connection, which goes to the host in the queue's address, as with the AWS SDK.
pub(super) async fn ask(ctx: &ConnectorContext<'_>, action: &str, fields: Value, how: Asking) -> Result<Value, ConnectorError> {
    let Some(conn) = ctx.connection else {
        return Err(ConnectorError::plain("", VENDOR, "Missing SQS credentials"));
    };
    let region = cred_str(conn, "region");
    let queue_url = cred_str(conn, "queueUrl");
    let endpoint = match url::Url::parse(queue_url).map(|url| url.origin()) {
        Ok(origin) if origin.is_tuple() => format!("{}/", origin.ascii_serialization()),
        _ => format!("https://sqs.{region}.{}/", crate::aws_sigv4::aws_domain(region)),
    };
    let mut body = json!({ "QueueUrl": queue_url });
    if let (Value::Object(body), Value::Object(fields)) = (&mut body, fields) {
        body.extend(fields);
    }
    let resp = send_aws_signed(
        ctx,
        &endpoint,
        "POST",
        "/",
        "",
        region,
        SERVICE,
        cred_str(conn, "accessKeyId"),
        cred_str(conn, "secretAccessKey"),
        None,
        &[
            ("content-type", "application/x-amz-json-1.0"),
            ("x-amz-target", &format!("AmazonSQS.{action}")),
            ("x-amzn-query-mode", "true"),
        ],
        Bytes::from(body.to_string()),
        how.timeout_ms,
        3,
        how.attempts,
        true,
    )
    .await
    .map_err(|e| classify_aws_transport_err(VENDOR, &e, how.writes, redact_aws_key))?;

    let text = String::from_utf8_lossy(&resp.body);
    if resp.status >= 300 {
        let (ename, emsg) = parse_aws_json_error(resp.status, &resp.headers, &text);
        return Err(classify_aws_json_error(
            VENDOR,
            resp.status,
            &ename,
            &emsg,
            AUTH_ERRORS,
            THROTTLE_ERRORS,
            NON_RETRY_ERRORS,
            "CONNECTOR_API_ERROR",
            redact_aws_key,
        ));
    }
    check_json_answer(VENDOR, NAME, how.writes, resp.status, &text)?;
    crate::raw_json::parse_json_value_js(&text).map_err(|_| unreadable_aws(VENDOR, NAME, how.writes, false))
}

fn run_send_message<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        // SQS checks authType manually and throws plain Error on mismatch.
        let conn = ctx.connection.ok_or_else(|| {
            let id = ctx
                .raw_inputs
                .get("connectorInstanceId")
                .and_then(Value::as_str)
                .unwrap_or("");
            ConnectorError::plain("", "connector", format!("Connector instance not found: {id}"))
        })?;
        if conn.auth_type != "AWS_ACCESS_KEY" {
            return Err(ConnectorError::plain(
                "",
                VENDOR,
                format!(
                    "SqsSendMessageComponent: expected AWS_ACCESS_KEY, got {}",
                    conn.auth_type
                ),
            ));
        }

        let mut body = Map::new();
        body.insert("MessageBody".into(), json!(req_str_input(ctx, "messageBody")));
        if let Some(ds) = ctx.inputs.get("delaySeconds").and_then(crate::connectors::groups::g2::common::js_whole_i64) {
            body.insert("DelaySeconds".into(), json!(ds));
        }
        if let Some(dedup) = ctx
            .inputs
            .get("messageDeduplicationId")
            .and_then(Value::as_str)
            .map(js_trim)
            .filter(|s| !s.is_empty())
        {
            body.insert("MessageDeduplicationId".into(), json!(dedup));
        }
        if let Some(grp) = ctx
            .inputs
            .get("messageGroupId")
            .and_then(Value::as_str)
        {
            body.insert("MessageGroupId".into(), json!(grp));
        }

        // `retryOnlyWhenThrottled`: a lost answer is no reason to send a message again.
        let parsed = ask(ctx, "SendMessage", Value::Object(body), Asking { writes: true, attempts: 1, timeout_ms: AWS_TIMEOUT_MS }).await?;
        let msg_body = req_str_input(ctx, "messageBody");
        let expected_md5 = crate::connectors::groups::g6b::mailchimp::md5_hex(msg_body.as_bytes());
        // AWS SDK validates MD5OfMessageBody against the sent messageBody before `has: ['MessageId']` middleware.
        if parsed.get("MD5OfMessageBody").and_then(Value::as_str) != Some(expected_md5.as_str()) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "InvalidChecksumError",
            ));
        }
        let msg_id = parsed
            .get("MessageId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| unreadable_aws(VENDOR, NAME, true, false))?;
        Ok(json!({ "messageId": msg_id }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![action_entry(
        "sqs.sqs-send-message",
        2,
        RepeatSafety::Unsafe,
        run_send_message,
    )]
}
