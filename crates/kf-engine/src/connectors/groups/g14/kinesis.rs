//! Group G14 — AWS Kinesis connector (3 actions, `AWS_ACCESS_KEY`, JSON 1.1).

use std::collections::HashSet;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use serde_json::{json, Map, Value};

use super::common::{
    aws_creds, check_has_fields, check_json_answer, classify_aws_json_error,
    classify_aws_transport_err, cred_str, js_nullish_or, parse_aws_json_error, redact_aws_key,
    send_aws_signed, unreadable_aws, AWS_TIMEOUT_MS,
};
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "aws-kinesis";
const NAME: &str = "AWS Kinesis";
const SERVICE: &str = "kinesis";
const AUTH_ERRORS: &[&str] = &[
    "InvalidClientTokenId",
    "SignatureDoesNotMatch",
    "ExpiredTokenException",
    "ExpiredToken",
    "AccessDeniedException",
    "AuthFailure",
    "InvalidSignatureException",
    "UnrecognizedClientException",
    "KMSAccessDeniedException",
    "KMSDisabledException",
    "KMSInvalidStateException",
    "KMSNotFoundException",
    "KMSOptInRequired",
];
const THROTTLE_ERRORS: &[&str] = &[
    "ProvisionedThroughputExceededException",
    "ThrottlingException",
    "LimitExceededException",
    "KMSThrottlingException",
];
const NON_RETRY_ERRORS: &[&str] = &["ResourceNotFoundException", "ResourceInUseException"];

async fn kinesis_rpc(
    ctx: &ConnectorContext<'_>,
    target: &str,
    body: &Value,
    writes: bool,
    has_fields: &[&str],
    max_attempts_5xx: usize,
) -> Result<Value, ConnectorError> {
    let conn = aws_creds(ctx, "AWS_ACCESS_KEY")?;
    let access_key = cred_str(conn, "accessKeyId");
    let secret_key = cred_str(conn, "secretAccessKey");
    let region = cred_str(conn, "region");
    let url = format!("https://kinesis.{region}.{}/", crate::aws_sigv4::aws_domain(region));
    let payload = serde_json::to_vec(body).unwrap_or_default();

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
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", target),
        ],
        Bytes::from(payload),
        AWS_TIMEOUT_MS,
        3,
        max_attempts_5xx,
        true,
    )
    .await
    .map_err(|e| classify_aws_transport_err(VENDOR, &e, writes, redact_aws_key))?;

    let text = String::from_utf8_lossy(&resp.body).into_owned();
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
    check_json_answer(VENDOR, NAME, writes, resp.status, &text)?;
    let parsed: Value = crate::raw_json::parse_json_slice_js(&resp.body)
        .map_err(|_| unreadable_aws(VENDOR, NAME, writes, false))?;
    if !has_fields.is_empty() {
        check_has_fields(VENDOR, NAME, writes, &parsed, has_fields)?;
    }
    Ok(parsed)
}

fn run_describe_stream<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let stream_name = req_str_input(ctx, "streamName");
        let mut seen = HashSet::new();
        let mut start_shard: Option<String> = None;
        let mut shard_count = 0usize;
        let mut last_desc: Option<Value>;

        loop {
            let mut body = Map::new();
            body.insert("StreamName".into(), json!(stream_name));
            if let Some(ref s) = start_shard {
                body.insert("ExclusiveStartShardId".into(), json!(s));
            }
            let result = kinesis_rpc(
                ctx,
                "Kinesis_20131202.DescribeStream",
                &Value::Object(body),
                false,
                &["StreamDescription"],
                3,
            )
            .await?;
            let desc = result.get("StreamDescription").cloned().unwrap_or(Value::Null);
            if let Some(shards) = desc.get("Shards").and_then(Value::as_array) {
                for sh in shards {
                    if sh.is_null() {
                        return Err(ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            VENDOR,
                            "Cannot read properties of null (reading 'SequenceNumberRange')",
                        ));
                    }
                    let ended = sh
                        .get("SequenceNumberRange")
                        .and_then(|r| r.get("EndingSequenceNumber"))
                        .is_some_and(|v| !v.is_null());
                    if !ended {
                        shard_count += 1;
                    }
                }
            }
            let has_more = desc
                .get("HasMoreShards")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let next_shard = desc
                .get("Shards")
                .and_then(Value::as_array)
                .and_then(|arr| arr.last())
                .and_then(|s| s.get("ShardId"))
                .and_then(Value::as_str)
                .map(str::to_string);
            last_desc = Some(desc);
            if !has_more {
                break;
            }
            let Some(ns) = next_shard else {
                break;
            };
            if !seen.insert(ns.clone()) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "aws-kinesis returned the same pagination cursor twice",
                ));
            }
            start_shard = Some(ns);
        }

        let d = last_desc.unwrap_or(Value::Null);
        Ok(json!({
            "streamName": js_nullish_or(d.get("StreamName"), json!("")),
            "streamARN": js_nullish_or(d.get("StreamARN"), json!("")),
            "status": js_nullish_or(d.get("StreamStatus"), json!("")),
            "shardCount": shard_count,
            "retentionPeriodHours": js_nullish_or(d.get("RetentionPeriodHours"), json!(0)),
        }))
    })
}

fn run_list_streams<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = ctx.inputs.get("limit").and_then(crate::connectors::groups::g2::common::js_whole_u64).unwrap_or(100) as usize;
        let mut seen = HashSet::new();
        let mut stream_names: Vec<Value> = Vec::new();
        let mut next_token: Option<String> = None;

        loop {
            let page_limit = 100usize.min(limit.saturating_sub(stream_names.len()));
            let mut body = Map::new();
            body.insert("Limit".into(), json!(page_limit));
            if let Some(ref nt) = next_token {
                body.insert("NextToken".into(), json!(nt));
            }
            let result = kinesis_rpc(
                ctx,
                "Kinesis_20131202.ListStreams",
                &Value::Object(body),
                false,
                &["StreamNames", "HasMoreStreams"],
                3,
            )
            .await?;
            if let Some(names) = result.get("StreamNames").and_then(Value::as_array) {
                stream_names.extend(names.iter().cloned());
            }
            let has_more = result
                .get("HasMoreStreams")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            next_token = if has_more {
                result
                    .get("NextToken")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            } else {
                None
            };
            if let Some(ref nt) = next_token {
                if !seen.insert(nt.clone()) {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        "aws-kinesis returned the same pagination cursor twice",
                    ));
                }
            }
            if next_token.is_none() || stream_names.len() >= limit {
                break;
            }
        }

        Ok(json!({
            "streamNames": stream_names,
            "hasMore": next_token.is_some(),
        }))
    })
}

fn run_put_record<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data = req_str_input(ctx, "data");
        let body = json!({
            "Data": B64_STD.encode(data.as_bytes()),
            "StreamName": req_str_input(ctx, "streamName"),
            "PartitionKey": req_str_input(ctx, "partitionKey"),
        });
        // `retryOnlyWhenThrottled`: max 1 attempt on 5xx!
        let result = kinesis_rpc(
            ctx,
            "Kinesis_20131202.PutRecord",
            &body,
            true,
            &["ShardId", "SequenceNumber"],
            1,
        )
        .await?;
        Ok(json!({
            "shardId": js_nullish_or(result.get("ShardId"), json!("")),
            "sequenceNumber": js_nullish_or(result.get("SequenceNumber"), json!("")),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("aws-kinesis.aws_kinesis_describe_stream", 2, RepeatSafety::ReadOnly, run_describe_stream),
        action_entry("aws-kinesis.aws_kinesis_list_streams", 2, RepeatSafety::ReadOnly, run_list_streams),
        action_entry("aws-kinesis.aws_kinesis_put_record", 1, RepeatSafety::Unsafe, run_put_record),
    ]
}
