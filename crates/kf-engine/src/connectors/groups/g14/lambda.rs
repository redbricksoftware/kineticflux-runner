//! Group G14 — AWS Lambda connector (2 actions, `AWS_ACCESS_KEY`, REST-JSON).

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use serde_json::{json, Value};

use super::common::{
    aws_creds, aws_list_in, check_json_answer, classify_aws_json_error,
    classify_aws_transport_err, cred_str, js_nullish_or, parse_aws_json_error, redact_aws_key,
    send_aws_signed, unreadable_aws, AWS_TIMEOUT_MS, STD_AWS_AUTH_ERRORS,
};
use crate::aws_sigv4::{canonical_query_string, encode_uri_segment};
use crate::connectors::groups::g2::common::{action_entry, req_str_input};
use crate::connectors::groups::g8::common::assert_no_dot_segments;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "aws-lambda";
const NAME: &str = "AWS Lambda";
/// A function may run for 15 minutes, and its answer comes at the end.
const INVOKE_TIMEOUT_MS: u64 = 910_000;
const SERVICE: &str = "lambda";
const THROTTLE_ERRORS: &[&str] = &["ThrottlingException", "TooManyRequestsException"];
const NON_RETRY_ERRORS: &[&str] = &["ResourceNotFoundException"];

fn assert_lambda_fn_segment(raw: &str) -> Result<(), ConnectorError> {
    let t = js_trim(raw);
    if t.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "functionName must not be empty",
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if t == "." || t == ".." || lower == "%2e" || lower == "%2e%2e" {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "functionName must not be \".\" or \"..\"; no request was sent",
        ));
    }
    let _ = assert_no_dot_segments;
    Ok(())
}

fn run_invoke<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let fn_name = req_str_input(ctx, "functionName");
        assert_lambda_fn_segment(fn_name)?;
        let conn = aws_creds(ctx, "AWS_ACCESS_KEY")?;
        let access_key = cred_str(conn, "accessKeyId");
        let secret_key = cred_str(conn, "secretAccessKey");
        let region = cred_str(conn, "region");

        let inv_type = ctx
            .inputs
            .get("invocationType")
            .and_then(Value::as_str)
            .unwrap_or("RequestResponse");
        let log_type = ctx
            .inputs
            .get("logType")
            .and_then(Value::as_str)
            .unwrap_or("None");
        let payload_bytes = ctx
            .inputs
            .get("payload")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| Bytes::from(s.as_bytes().to_vec()))
            .unwrap_or_default();

        let encoded_fn = encode_uri_segment(fn_name);
        let uri = format!("/2015-03-31/functions/{encoded_fn}/invocations");
        // Non-S3 SigV4 canonical URI double-encodes segments already encoded once.
        let canon_uri = format!("/2015-03-31/functions/{}/invocations", encode_uri_segment(&encoded_fn));
        let url = format!("https://lambda.{region}.{}{uri}", crate::aws_sigv4::aws_domain(region));

        // `retryOnlyWhenThrottled`: 3 attempts on 429, 1 attempt on 5xx!
        let resp = send_aws_signed(
            ctx,
            &url,
            "POST",
            &canon_uri,
            "",
            region,
            SERVICE,
            access_key,
            secret_key,
            None,
            &[
                ("content-type", "application/octet-stream"),
                ("x-amz-invocation-type", inv_type),
                ("x-amz-log-type", log_type),
            ],
            payload_bytes,
            INVOKE_TIMEOUT_MS,
            3,
            1,
            true,
        )
        .await
        .map_err(|e| classify_aws_transport_err(VENDOR, &e, true, redact_aws_key))?;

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
        // `InvokeCommand` rule: only fails if 200 returned for Event/DryRun.
        if resp.status == 200 && inv_type != "RequestResponse" {
            return Err(unreadable_aws(VENDOR, NAME, true, false));
        }

        let mut out = serde_json::Map::new();
        out.insert("statusCode".into(), json!(resp.status));
        out.insert("payload".into(), json!(text));
        if let Some(fe) = super::common::aws_header(&resp.headers, "x-amz-function-error") {
            if !fe.is_empty() {
                out.insert("functionError".into(), json!(fe));
            }
        }
        if let Some(lr_b64) = super::common::aws_header(&resp.headers, "x-amz-log-result") {
            if !lr_b64.is_empty() {
                if let Ok(decoded) = B64_STD.decode(lr_b64.as_bytes()) {
                    let s = String::from_utf8_lossy(&decoded).into_owned();
                    if !s.is_empty() {
                        out.insert("logResult".into(), json!(s));
                    }
                }
            }
        }
        Ok(Value::Object(out))
    })
}

fn run_list_functions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = aws_creds(ctx, "AWS_ACCESS_KEY")?;
        let access_key = cred_str(conn, "accessKeyId");
        let secret_key = cred_str(conn, "secretAccessKey");
        let region = cred_str(conn, "region");

        let max_items = ctx
            .inputs
            .get("maxItems")
            .and_then(crate::connectors::groups::g2::common::js_whole_u64)
            .unwrap_or(50);
        let mut qparams = vec![("MaxItems".to_string(), max_items.to_string())];
        if let Some(m) = ctx.inputs.get("marker").and_then(Value::as_str) {
            qparams.push(("Marker".to_string(), m.to_string()));
        }
        let query = canonical_query_string(&qparams);
        let url = format!("https://lambda.{region}.{}/2015-03-31/functions?{query}", crate::aws_sigv4::aws_domain(region));

        let resp = send_aws_signed(
            ctx,
            &url,
            "GET",
            "/2015-03-31/functions",
            &query,
            region,
            SERVICE,
            access_key,
            secret_key,
            None,
            &[],
            Bytes::new(),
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
            .map_err(|_| unreadable_aws(VENDOR, NAME, false, false))?;
        let raw_list = aws_list_in(VENDOR, NAME, parsed.get("Functions"))?;
        let mut functions = Vec::with_capacity(raw_list.len());
        for fn_obj in raw_list {
            if fn_obj.is_null() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Cannot read properties of null (reading 'FunctionName')",
                ));
            }
            functions.push(json!({
                "functionName": js_nullish_or(fn_obj.get("FunctionName"), json!("")),
                "functionArn": js_nullish_or(fn_obj.get("FunctionArn"), json!("")),
                "runtime": js_nullish_or(fn_obj.get("Runtime"), json!("")),
                "description": js_nullish_or(fn_obj.get("Description"), json!("")),
                "handler": js_nullish_or(fn_obj.get("Handler"), json!("")),
                "memorySize": js_nullish_or(fn_obj.get("MemorySize"), json!(0)),
                "timeout": js_nullish_or(fn_obj.get("Timeout"), json!(0)),
                "lastModified": js_nullish_or(fn_obj.get("LastModified"), json!("")),
            }));
        }
        let mut out = serde_json::Map::new();
        out.insert("functions".into(), Value::Array(functions));
        if let Some(nm) = parsed.get("NextMarker").and_then(Value::as_str) {
            out.insert("nextMarker".into(), json!(nm));
        }
        Ok(Value::Object(out))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("aws-lambda.aws_lambda_invoke", 1, RepeatSafety::Unsafe, run_invoke),
        action_entry("aws-lambda.aws_lambda_list_functions", 1, RepeatSafety::ReadOnly, run_list_functions),
    ]
}
