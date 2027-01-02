//! Group G14 — AWS SNS connector (3 actions, `AWS_SNS`, Query XML).

use bytes::Bytes;
use serde_json::{json, Map, Value};

use super::common::{
    aws_creds, check_xml_answer, classify_aws_transport_err, cred_str, is_xml_body,
    redact_sns_credentials, send_aws_signed, unreadable_aws, xml_all_blocks, xml_tag_text,
    AWS_TIMEOUT_MS, XML_PARSE_ERR_MSG,
};
use crate::aws_sigv4::encode_uri_segment;
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "aws-sns";
const NAME: &str = "AWS SNS";
const SERVICE: &str = "sns";
const AUTH_ERRORS: &[&str] = &[
    "AuthorizationError",
    "AuthorizationErrorException",
    "InvalidClientTokenId",
    "SignatureDoesNotMatch",
    "AccessDenied",
    "AccessDeniedException",
    "UnrecognizedClientException",
    "InvalidUserID.NotFound",
];
const THROTTLE_ERRORS: &[&str] = &[
    "ThrottledException",
    "Throttling",
    "RequestThrottled",
    "RequestThrottledException",
    "TooManyRequestsException",
    "ProvisionedThroughputExceededException",
];

fn encode_form_pairs(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", encode_uri_segment(k), encode_uri_segment(v)))
        .collect::<Vec<_>>()
        .join("&")
}

async fn sns_query(
    ctx: &ConnectorContext<'_>,
    pairs: &[(&str, &str)],
    writes: bool,
    max_attempts_5xx: usize,
) -> Result<String, ConnectorError> {
    let conn = aws_creds(ctx, "AWS_SNS")?;
    let access_key = cred_str(conn, "accessKeyId");
    let secret_key = cred_str(conn, "secretAccessKey");
    let region = cred_str(conn, "region");
    let url = format!("https://sns.{region}.{}/", crate::aws_sigv4::aws_domain(region));
    let form = encode_form_pairs(pairs);

    let resp = send_aws_signed(
        ctx,
        &url,
        "POST",
        "/",
        "",
        region,
        SERVICE,
        access_key,
        secret_key,
        None,
        &[("content-type", "application/x-www-form-urlencoded")],
        Bytes::from(form),
        AWS_TIMEOUT_MS,
        3,
        max_attempts_5xx,
        true,
    )
    .await
    .map_err(|e| classify_aws_transport_err(VENDOR, &e, writes, redact_sns_credentials))?;

    let text = String::from_utf8_lossy(&resp.body).into_owned();
    if resp.status >= 300 {
        let (ename, emsg) = if is_xml_body(&text) {
            let code = xml_tag_text(&text, "Code").unwrap_or_default();
            let msg = xml_tag_text(&text, "Message").unwrap_or_else(|| format!("HTTP {}", resp.status));
            (code, msg)
        } else {
            ("Error".to_string(), XML_PARSE_ERR_MSG.to_string())
        };
        let (code, retryable) = if resp.status == 401 || resp.status == 403 || AUTH_ERRORS.contains(&ename.as_str()) {
            ("CONNECTOR_AUTH_FAILED", false)
        } else if resp.status == 429
            || THROTTLE_ERRORS.contains(&ename.as_str())
            || super::common::SMITHY_THROTTLING_ERROR_CODES.contains(&ename.as_str())
        {
            ("CONNECTOR_RATE_LIMITED", true)
        } else if resp.status >= 500 {
            ("CONNECTOR_NETWORK_ERROR", true)
        } else {
            ("CONNECTOR_API_ERROR", false)
        };
        return Err(ConnectorError {
            code: code.to_string(),
            vendor: VENDOR.to_string(),
            message: redact_sns_credentials(&emsg),
            retryable,
            repeat_unsafe: false,
            status: Some(resp.status),
            retry_after_ms: None,
            vendor_error: Some(
                json!({ "errorName": ename, "httpStatus": resp.status }).to_string(),
            ),
        });
    }
    check_xml_answer(VENDOR, NAME, writes, resp.status, &text)?;
    Ok(text)
}

fn run_list_subscriptions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let topic_arn = ctx
            .inputs
            .get("topicArn")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let max_items = ctx
            .inputs
            .get("maxItems")
            .and_then(crate::connectors::groups::g2::common::js_whole_u64)
            .unwrap_or(1000) as usize;
        let mut subscriptions: Vec<Value> = Vec::new();
        let mut next_token: Option<String> = None;

        loop {
            let mut pairs = Vec::new();
            if let Some(arn) = topic_arn {
                pairs.push(("Action", "ListSubscriptionsByTopic"));
                pairs.push(("Version", "2010-03-31"));
                pairs.push(("TopicArn", arn));
            } else {
                pairs.push(("Action", "ListSubscriptions"));
                pairs.push(("Version", "2010-03-31"));
            }
            if let Some(ref nt) = next_token {
                pairs.push(("NextToken", nt.as_str()));
            }
            let xml = sns_query(ctx, &pairs, false, 3).await?;
            let result_block = if topic_arn.is_some() {
                xml_all_blocks(&xml, "ListSubscriptionsByTopicResult").into_iter().next()
            } else {
                xml_all_blocks(&xml, "ListSubscriptionsResult").into_iter().next()
            };
            if let Some(rb) = result_block {
                for m in xml_all_blocks(rb, "member") {
                    let mut item = Map::new();
                    for (xml_k, out_k) in [
                        ("SubscriptionArn", "subscriptionArn"),
                        ("Owner", "owner"),
                        ("Protocol", "protocol"),
                        ("Endpoint", "endpoint"),
                        ("TopicArn", "topicArn"),
                    ] {
                        if let Some(v) = xml_tag_text(m, xml_k) {
                            item.insert(out_k.into(), json!(v));
                        }
                    }
                    subscriptions.push(Value::Object(item));
                }
                next_token = xml_tag_text(rb, "NextToken").filter(|s| !s.is_empty());
            } else {
                next_token = None;
            }
            if next_token.is_none() || subscriptions.len() >= max_items {
                break;
            }
        }
        let count = subscriptions.len();
        let mut out = Map::new();
        out.insert("subscriptions".into(), Value::Array(subscriptions));
        out.insert("count".into(), json!(count));
        if let Some(nt) = next_token {
            out.insert("nextToken".into(), json!(nt));
        }
        Ok(Value::Object(out))
    })
}

fn run_list_topics<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let max_items = ctx
            .inputs
            .get("maxItems")
            .and_then(crate::connectors::groups::g2::common::js_whole_u64)
            .unwrap_or(1000) as usize;
        let mut topics: Vec<Value> = Vec::new();
        let mut next_token: Option<String> = None;

        loop {
            let mut pairs = vec![("Action", "ListTopics"), ("Version", "2010-03-31")];
            if let Some(ref nt) = next_token {
                pairs.push(("NextToken", nt.as_str()));
            }
            let xml = sns_query(ctx, &pairs, false, 3).await?;
            let result_block = xml_all_blocks(&xml, "ListTopicsResult").into_iter().next();
            if let Some(rb) = result_block {
                for m in xml_all_blocks(rb, "member") {
                    if let Some(arn) = xml_tag_text(m, "TopicArn").filter(|s| !s.is_empty()) {
                        topics.push(json!({ "topicArn": arn }));
                    }
                }
                next_token = xml_tag_text(rb, "NextToken").filter(|s| !s.is_empty());
            } else {
                next_token = None;
            }
            if next_token.is_none() || topics.len() >= max_items {
                break;
            }
        }
        let count = topics.len();
        let mut out = Map::new();
        out.insert("topics".into(), Value::Array(topics));
        out.insert("count".into(), json!(count));
        if let Some(nt) = next_token {
            out.insert("nextToken".into(), json!(nt));
        }
        Ok(Value::Object(out))
    })
}

fn run_publish<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let msg = req_str_input(ctx, "message");
        let topic = req_str_input(ctx, "topicArn");
        let mut pairs = vec![
            ("Action", "Publish"),
            ("Version", "2010-03-31"),
            ("Message", msg),
            ("TopicArn", topic),
        ];
        if let Some(subj) = ctx
            .inputs
            .get("subject")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            pairs.push(("Subject", subj));
        }
        // `retryOnlyWhenThrottled`: 3 attempts on 429, 1 attempt on 5xx!
        let xml = sns_query(ctx, &pairs, true, 1).await?;
        let mid = xml_all_blocks(&xml, "PublishResult")
            .into_iter()
            .next()
            .and_then(|rb| xml_tag_text(rb, "MessageId"))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| unreadable_aws(VENDOR, NAME, true, false))?;
        Ok(json!({ "messageId": mid }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("aws-sns.aws_sns_list_subscriptions", 1, RepeatSafety::ReadOnly, run_list_subscriptions),
        action_entry("aws-sns.aws_sns_list_topics", 1, RepeatSafety::ReadOnly, run_list_topics),
        action_entry("aws-sns.aws_sns_publish", 1, RepeatSafety::Unsafe, run_publish),
    ]
}
