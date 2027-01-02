//! Group G14 — AWS Comprehend connector (4 actions, `AWS_ACCESS_KEY`, JSON 1.1).

use bytes::Bytes;
use serde_json::{json, Value};

use super::common::{
    aws_creds, aws_list_in, check_has_fields, check_json_answer, classify_aws_json_error,
    classify_aws_transport_err, cred_str, js_nullish_or, parse_aws_json_error, redact_aws_key,
    send_aws_signed, AWS_TIMEOUT_MS, STD_AWS_AUTH_ERRORS,
};
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "aws-comprehend";
const NAME: &str = "AWS Comprehend";
const SERVICE: &str = "comprehend";
const THROTTLE_ERRORS: &[&str] = &["ThrottlingException", "TooManyRequestsException"];
const NON_RETRY_ERRORS: &[&str] = &["TextSizeLimitExceededException", "UnsupportedLanguageException"];

async fn comprehend_rpc(
    ctx: &ConnectorContext<'_>,
    target: &str,
    body: &Value,
    has_fields: &[&str],
) -> Result<Value, ConnectorError> {
    let conn = aws_creds(ctx, "AWS_ACCESS_KEY")?;
    let access_key = cred_str(conn, "accessKeyId");
    let secret_key = cred_str(conn, "secretAccessKey");
    let region = cred_str(conn, "region");
    let url = format!("https://comprehend.{region}.{}/", crate::aws_sigv4::aws_domain(region));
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
        3,
        true,
    )
    .await
    .map_err(|e| classify_aws_transport_err(VENDOR, &e, false, redact_aws_key))?;

    let text = String::from_utf8_lossy(&resp.body).into_owned();
    if resp.status >= 300 {
        let (ename, emsg) = parse_aws_json_error(resp.status, &resp.headers, &text);
        return Err(classify_aws_json_error(
            VENDOR,
            resp.status,
            &ename,
            &emsg,
            STD_AWS_AUTH_ERRORS,
            THROTTLE_ERRORS,
            NON_RETRY_ERRORS,
            "CONNECTOR_API_ERROR",
            redact_aws_key,
        ));
    }
    check_json_answer(VENDOR, NAME, false, resp.status, &text)?;
    let parsed: Value = crate::raw_json::parse_json_slice_js(&resp.body)
        .map_err(|_| super::common::unreadable_aws(VENDOR, NAME, false, false))?;
    if !has_fields.is_empty() {
        check_has_fields(VENDOR, NAME, false, &parsed, has_fields)?;
    }
    Ok(parsed)
}

fn lang_code(ctx: &ConnectorContext<'_>) -> String {
    ctx.inputs
        .get("languageCode")
        .and_then(Value::as_str)
        .unwrap_or("en")
        .to_string()
}

fn run_detect_entities<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let body = json!({
            "Text": req_str_input(ctx, "text"),
            "LanguageCode": lang_code(ctx),
        });
        let result = comprehend_rpc(ctx, "Comprehend_20171127.DetectEntities", &body, &[]).await?;
        let raw_list = aws_list_in(VENDOR, NAME, result.get("Entities"))?;
        let mut entities = Vec::with_capacity(raw_list.len());
        for e in raw_list {
            if e.is_null() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Cannot read properties of null (reading 'Text')",
                ));
            }
            entities.push(json!({
                "text": js_nullish_or(e.get("Text"), json!("")),
                "type": js_nullish_or(e.get("Type"), json!("")),
                "score": js_nullish_or(e.get("Score"), json!(0)),
                "beginOffset": js_nullish_or(e.get("BeginOffset"), json!(0)),
                "endOffset": js_nullish_or(e.get("EndOffset"), json!(0)),
            }));
        }
        Ok(json!({ "entities": entities }))
    })
}

fn run_detect_key_phrases<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let body = json!({
            "Text": req_str_input(ctx, "text"),
            "LanguageCode": lang_code(ctx),
        });
        let result = comprehend_rpc(ctx, "Comprehend_20171127.DetectKeyPhrases", &body, &[]).await?;
        let raw_list = aws_list_in(VENDOR, NAME, result.get("KeyPhrases"))?;
        let mut key_phrases = Vec::with_capacity(raw_list.len());
        for kp in raw_list {
            if kp.is_null() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Cannot read properties of null (reading 'Text')",
                ));
            }
            key_phrases.push(json!({
                "text": js_nullish_or(kp.get("Text"), json!("")),
                "score": js_nullish_or(kp.get("Score"), json!(0)),
                "beginOffset": js_nullish_or(kp.get("BeginOffset"), json!(0)),
                "endOffset": js_nullish_or(kp.get("EndOffset"), json!(0)),
            }));
        }
        Ok(json!({ "keyPhrases": key_phrases }))
    })
}

fn run_detect_language<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let body = json!({ "Text": req_str_input(ctx, "text") });
        let result =
            comprehend_rpc(ctx, "Comprehend_20171127.DetectDominantLanguage", &body, &[]).await?;
        let raw_list = aws_list_in(VENDOR, NAME, result.get("Languages"))?;
        let mut languages = Vec::with_capacity(raw_list.len());
        for l in raw_list {
            if l.is_null() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Cannot read properties of null (reading 'LanguageCode')",
                ));
            }
            languages.push(json!({
                "languageCode": js_nullish_or(l.get("LanguageCode"), json!("")),
                "score": js_nullish_or(l.get("Score"), json!(0)),
            }));
        }
        let mut sorted = languages.clone();
        sorted.sort_by(|a, b| {
            let sa = a.get("score").and_then(Value::as_f64).unwrap_or(0.0);
            let sb = b.get("score").and_then(Value::as_f64).unwrap_or(0.0);
            sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
        });
        let dominant = sorted
            .first()
            .and_then(|x| x.get("languageCode"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(json!({ "languages": languages, "dominantLanguage": dominant }))
    })
}

fn run_detect_sentiment<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let body = json!({
            "Text": req_str_input(ctx, "text"),
            "LanguageCode": lang_code(ctx),
        });
        let result = comprehend_rpc(
            ctx,
            "Comprehend_20171127.DetectSentiment",
            &body,
            &["Sentiment"],
        )
        .await?;
        let sentiment = js_nullish_or(result.get("Sentiment"), json!("NEUTRAL"));
        let ss = result.get("SentimentScore");
        Ok(json!({
            "sentiment": sentiment,
            "scores": {
                "positive": js_nullish_or(ss.and_then(|v| v.get("Positive")), json!(0)),
                "negative": js_nullish_or(ss.and_then(|v| v.get("Negative")), json!(0)),
                "neutral": js_nullish_or(ss.and_then(|v| v.get("Neutral")), json!(0)),
                "mixed": js_nullish_or(ss.and_then(|v| v.get("Mixed")), json!(0)),
            }
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("aws-comprehend.aws_comprehend_detect_entities", 1, RepeatSafety::ReadOnly, run_detect_entities),
        action_entry("aws-comprehend.aws_comprehend_detect_key_phrases", 1, RepeatSafety::ReadOnly, run_detect_key_phrases),
        action_entry("aws-comprehend.aws_comprehend_detect_language", 1, RepeatSafety::ReadOnly, run_detect_language),
        action_entry("aws-comprehend.aws_comprehend_detect_sentiment", 1, RepeatSafety::ReadOnly, run_detect_sentiment),
    ]
}
