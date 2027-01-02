//! Group G9: Docparser (4 actions).

use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, list_in, opt_i64_input, path_seg, req_str_input,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, js_str, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{basic_auth, basic_auth_header, standard_g9_error};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "docparser";
const NAME: &str = "Docparser";
const BASE: &str = "https://api.docparser.com/v1";

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)Authorization:\s*Basic\s+[^\s,]+").unwrap())
        .replace_all(s, "Authorization: Basic [REDACTED]")
        .into_owned()
}

async fn dp_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    raw_body: Option<Bytes>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [basic_auth(cred_str(conn, "apiKey"), "")];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
        method,
        &auth,
        extra_headers,
        Some("application/json"),
        None,
        raw_body,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        // `error` takes precedence over `message` (matches Node `docparser.errors.ts`).
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "error")).or_else(|| non_empty_str(prop(d, "message"))))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Docparser API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            false,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, writes, true, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let hdr = basic_auth_header(cred_str(conn, "apiKey"), "");
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_list_parsers<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data = dp_req(ctx, "GET", "/parsers", &[], None, false).await?;
        let parsers = list_in(VENDOR, NAME, Some(&data))?.to_vec();
        let count = parsers.len();
        Ok(json!({ "parsers": parsers, "count": count }))
    })
}

fn run_get_results<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let pid = path_seg(VENDOR, "parserId", req_str_input(ctx, "parserId"))?;
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let limit_opt = opt_i64_input(ctx, "limit");
        let limit = limit_opt.unwrap_or(100);
        let mut pairs = Vec::new();
        if page > 1 {
            let off = ((page as f64) - 1.0) * (limit as f64);
            pairs.push(("offset", crate::hash::format_js_number(off)));
        }
        if page > 1 || limit_opt.is_some() {
            pairs.push(("limit", limit.to_string()));
        }
        let path = if pairs.is_empty() {
            format!("/results/{pid}")
        } else {
            format!("/results/{pid}?{}", build_query(&pairs))
        };
        let data = dp_req(ctx, "GET", &path, &[], None, false).await?;
        let results = list_in(VENDOR, NAME, Some(&data))?.to_vec();
        let count = results.len();
        Ok(json!({ "results": results, "count": count }))
    })
}

fn run_upload_document<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let raw_pid = req_str_input(ctx, "parserId");
        let pid = path_seg(VENDOR, "parserId", raw_pid)?;
        let doc_url = req_str_input(ctx, "documentUrl");
        let boundary = crate::connectors::helpers::new_boundary();
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"url\"\r\n\r\n{doc_url}\r\n--{boundary}--\r\n"
        );
        let ct = format!("multipart/form-data; boundary={boundary}");
        let res = dp_req(
            ctx,
            "POST",
            &format!("/document/fetch/{pid}"),
            &[("content-type", &ct)],
            Some(Bytes::from(body)),
            true,
        )
        .await?;
        let parser_id_out = match prop(&res, "parser_model_id") {
            Some(Value::Null) | None => raw_pid.to_string(),
            Some(v) => js_str(Some(v)),
        };
        let status_out = match prop(&res, "status") {
            None => Value::Null,
            Some(v) => Value::String(js_str(Some(v))),
        };
        Ok(json!({
            "id": prop(&res, "id").cloned().unwrap_or(Value::Null),
            "parserId": parser_id_out,
            "status": status_out,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("docparser.docparser_api_request", 1, run_api_request),
        action_entry("docparser.docparser_list_parsers", 1, RepeatSafety::ReadOnly, run_list_parsers),
        action_entry("docparser.docparser_get_results", 2, RepeatSafety::ReadOnly, run_get_results),
        action_entry("docparser.docparser_upload_document", 3, RepeatSafety::Unsafe, run_upload_document),
    ]
}
