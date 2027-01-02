//! Connection checks of AWS. They sign with the same code as the steps.

use bytes::Bytes;
use serde_json::{json, Value};

use super::common::{
    aws_creds, check_json_answer, check_xml_answer, cred_str, extract_aws_error_name, is_xml_body, parse_aws_json_error,
    redact_aws_key, send_aws_signed, xml_tag_text, AWS_TIMEOUT_MS, XML_PARSE_ERR_MSG,
};
use crate::connectors::registry::ConnectorContext;
use crate::http_guard::{GuardedResponse, HttpGuardError};

/// The question to AWS. Each needs as few rights as possible.
pub enum Ask {
    /// Who am I? Every key may ask that.
    Identity,
    DetectLanguage,
    FoundationModels,
    Bucket,
    QueueLength,
}

/// Why AWS didn't say yes: the name of its error, and its words.
#[derive(Debug)]
pub struct Problem {
    pub name: String,
    pub message: String,
    pub status: Option<u16>,
    /// No answer came at all.
    pub unreachable: bool,
}

impl Problem {
    fn new(name: impl Into<String>, message: impl AsRef<str>) -> Self {
        Self { name: name.into(), message: redact_aws_key(message.as_ref()), status: None, unreachable: false }
    }
}

impl From<HttpGuardError> for Problem {
    fn from(error: HttpGuardError) -> Self {
        let name = if matches!(error, HttpGuardError::Timeout(_)) { "TimeoutError" } else { "Error" };
        let unreachable = matches!(
            error,
            HttpGuardError::PreResponseTransport(_) | HttpGuardError::PostSendTransport(_) | HttpGuardError::Timeout(_)
        );
        Self { unreachable, ..Self::new(name, error.to_string()) }
    }
}

pub async fn check(ctx: &ConnectorContext<'_>, auth_type: &str, ask: Ask) -> Result<(), Problem> {
    let conn = aws_creds(ctx, auth_type).map_err(|e| Problem::new("Error", e.message))?;
    let region = cred_str(conn, "region");
    let host = |service: &str| format!("https://{service}.{region}.{}", crate::aws_sigv4::aws_domain(region));
    let keys = (cred_str(conn, "accessKeyId"), cred_str(conn, "secretAccessKey"));
    let send = async |url: &str, method: &str, path: &str, service: &str, headers: &[(&str, &str)], body: String| {
        send_aws_signed(ctx, url, method, path, "", region, service, keys.0, keys.1, None, headers, Bytes::from(body), AWS_TIMEOUT_MS, 3, 3, true).await
    };
    match ask {
        Ask::Identity => {
            let form = [("content-type", "application/x-www-form-urlencoded")];
            let question = "Action=GetCallerIdentity&Version=2011-06-15".to_string();
            let resp = send(&format!("{}/", host("sts")), "POST", "/", "sts", &form, question).await?;
            let text = String::from_utf8_lossy(&resp.body);
            if resp.status < 300 {
                return check_xml_answer("", "AWS STS", false, resp.status, &text).map_err(|e| Problem::new("Error", e.message));
            }
            let message = if is_xml_body(&text) { xml_tag_text(&text, "Message") } else { Some(XML_PARSE_ERR_MSG.to_string()) };
            let message = message.unwrap_or_else(|| format!("HTTP {}", resp.status));
            Err(Problem { status: Some(resp.status), ..Problem::new(extract_aws_error_name(&resp.headers, &text), message) })
        }
        Ask::DetectLanguage => {
            let headers = [("content-type", "application/x-amz-json-1.1"), ("x-amz-target", "Comprehend_20171127.DetectDominantLanguage")];
            let body = json!({ "Text": "Hello world" }).to_string();
            json_answer("AWS Comprehend", &send(&format!("{}/", host("comprehend")), "POST", "/", "comprehend", &headers, body).await?)
        }
        Ask::FoundationModels => {
            let url = format!("{}/foundation-models", host("bedrock"));
            json_answer("AWS Bedrock", &send(&url, "GET", "/foundation-models", "bedrock", &[], String::new()).await?)
        }
        Ask::QueueLength => {
            let queue = cred_str(conn, "queueUrl");
            // As the step: the queue's own address says where the service is.
            let address = url::Url::parse(queue).map_err(|e| Problem::new("Error", format!("queueUrl: {e}")))?;
            let headers = [("content-type", "application/x-amz-json-1.0"), ("x-amz-target", "AmazonSQS.GetQueueAttributes"), ("x-amzn-query-mode", "true")];
            let body = json!({ "QueueUrl": queue, "AttributeNames": ["ApproximateNumberOfMessages"] }).to_string();
            let url = format!("{}/", address.origin().ascii_serialization());
            json_answer("AWS SQS", &send(&url, "POST", "/", "sqs", &headers, body).await?)
        }
        Ask::Bucket => {
            let (_, _, region, bucket, endpoint, path_style) = super::s3::s3_conn_parts(ctx).map_err(|e| Problem::new("Error", e.message))?;
            let (_, _, path, url) = super::s3::s3_url_and_path(endpoint, path_style, region, bucket, None).map_err(|e| Problem::new("Error", e.message))?;
            let resp = send(&url, "HEAD", &path, "s3", &[], String::new()).await?;
            match resp.status {
                200..=299 => Ok(()),
                status @ 300..=399 => Err(Problem { status: Some(status), ..Problem::new("Redirect", super::s3::s3_error(&resp).message) }),
                // An answer to HEAD has no words, only its number.
                status => Err(Problem { status: Some(status), ..Problem::new("", format!("HTTP {status}")) }),
            }
        }
    }
}

fn json_answer(label: &str, resp: &GuardedResponse) -> Result<(), Problem> {
    let text = String::from_utf8_lossy(&resp.body);
    if resp.status < 300 {
        check_json_answer("", label, false, resp.status, &text).map_err(|e| Problem::new("Error", e.message))?;
        return match serde_json::from_str::<Value>(super::common::strip_bom_trim_start(&text)) {
            Ok(_) => Ok(()),
            Err(_) => Err(Problem::new("Error", super::common::unreadable_aws("", label, false, false).message)),
        };
    }
    let (name, message) = parse_aws_json_error(resp.status, &resp.headers, &text);
    let name = match name.as_str() {
        "AWS.SimpleQueueService.NonExistentQueue" => "QueueDoesNotExist".to_string(),
        "" => "Error".to_string(),
        _ => name,
    };
    Err(Problem { status: Some(resp.status), ..Problem::new(name, message) })
}
