//! Tableau connector (G12, 3 steps).
//! Port of `runner/src/connectors/tableau/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, path_seg, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::{f64_to_json, fetch_url, normalize_base_url};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "tableau";
const NAME: &str = "Tableau";
const TIMEOUT_MS: u64 = 30_000;
const PAGE_SIZE: usize = 1_000;
const MAX_LISTED: usize = 10_000;
const MAX_SIGN_INS: usize = 3;

fn redact_tableau(s: &str) -> String {
    static RE1: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE2: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let s1 = RE1
        .get_or_init(|| regex::Regex::new(r#"(?i)personalAccessTokenSecret=[^&\s"]+"#).unwrap())
        .replace_all(s, "personalAccessTokenSecret=[REDACTED]");
    RE2.get_or_init(|| regex::Regex::new(r#"(?i)"personalAccessTokenSecret"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s1, r#""personalAccessTokenSecret":"[REDACTED]""#)
        .into_owned()
}

fn tableau_status_error(
    status: u16,
    body: Option<&Value>,
    retry_after: Option<&str>,
    now_ms: i64,
    fallback: &str,
) -> ConnectorError {
    let api_err = body.and_then(|b| prop(b, "error"));
    let msg = api_err
        .and_then(|e| {
            prop(e, "detail")
                .or_else(|| prop(e, "summary"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(fallback);
    let (code, retryable, ra) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false, None),
        429 => (
            "CONNECTOR_RATE_LIMITED",
            true,
            parse_retry_after_ms_at(retry_after, now_ms),
        ),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", true, None),
        _ => ("CONNECTOR_API_ERROR", false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, redact_tableau(msg));
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = ra;
    err
}

async fn sign_in(ctx: &ConnectorContext<'_>) -> Result<(String, String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let server_url = normalize_base_url(cred_str(conn, "serverUrl"));
    let pat_name = cred_str(conn, "personalAccessTokenName");
    let pat_secret = cred_str(conn, "personalAccessTokenSecret");
    let site_url = cred_str(conn, "siteContentUrl");
    let url = format!("{server_url}/api/3.21/auth/signin");
    let body = json!({
        "credentials": {
            "personalAccessTokenName": pat_name,
            "personalAccessTokenSecret": pat_secret,
            "site": { "contentUrl": site_url },
        }
    });
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        "POST",
        &[],
        &[],
        Some(&body),
        None,
        TIMEOUT_MS,
        false,
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let fb = format!("Tableau sign-in failed: HTTP {}", reply.status);
        return Err(tableau_status_error(
            reply.status,
            reply.json.as_ref(),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            &fb,
        ));
    }
    let data = reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))?;
    let creds = prop(&data, "credentials");
    let token = creds
        .and_then(|c| prop(c, "token"))
        .and_then(|v| match v {
            Value::Null | Value::Bool(false) => None,
            Value::String(s) if s.is_empty() => None,
            Value::Number(n) if n.as_f64() == Some(0.0) => None,
            Value::String(s) => Some(s.clone()),
            Value::Bool(true) => Some("true".to_string()),
            Value::Number(n) => Some(n.to_string()),
            Value::Array(a) => Some(
                a.iter()
                    .map(|x| x.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            Value::Object(_) => Some("[object Object]".to_string()),
        });
    let site_id = creds
        .and_then(|c| prop(c, "site"))
        .and_then(|s| prop(s, "id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    match (token, site_id) {
        (Some(t), Some(s)) => Ok((server_url, t.to_string(), s.to_string())),
        _ => Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Tableau sign-in: missing token or site ID in response",
        )),
    }
}

async fn tableau_get(
    ctx: &ConnectorContext<'_>,
    server_url: &str,
    token: &str,
    site_id: &str,
    path: &str,
) -> Result<Value, ConnectorError> {
    if let Some((idx, unit)) = token.encode_utf16().enumerate().find(|&(_, u)| u > 255) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "Cannot convert argument to a ByteString because the character at index {idx} has a value of {unit} which is greater than 255."
            ),
        ));
    }
    if token.contains('\r') || token.contains('\n') {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Headers.append: \"{token}\" is an invalid header value."),
        ));
    }
    let site_seg = path_seg(VENDOR, "siteId", site_id)?;
    let url = format!("{server_url}/api/3.21/sites/{site_seg}/{path}");
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        "GET",
        &[],
        &[("x-tableau-auth", token)],
        None,
        None,
        TIMEOUT_MS,
        false,
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let fb = format!("Tableau API error: HTTP {}", reply.status);
        return Err(tableau_status_error(
            reply.status,
            reply.json.as_ref(),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            &fb,
        ));
    }
    if reply.status == 204 {
        return Err(unreadable_answer(VENDOR, NAME, false, false));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))
}

async fn get_with_session(
    ctx: &ConnectorContext<'_>,
    path: &str,
) -> Result<Value, ConnectorError> {
    for attempt in 1..=MAX_SIGN_INS {
        let (server_url, token, site_id) = sign_in(ctx).await?;
        match tableau_get(ctx, &server_url, &token, &site_id, path).await {
            Ok(v) => return Ok(v),
            Err(e) if e.status == Some(401) && attempt < MAX_SIGN_INS => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

async fn list_all(
    ctx: &ConnectorContext<'_>,
    what: &str,
    outer_key: &str,
    inner_key: &str,
) -> Result<(Vec<Value>, bool), ConnectorError> {
    let read = &std::sync::atomic::AtomicUsize::new(0);
    crate::connectors::pagination::collect_pages(MAX_LISTED, |page: Option<usize>| async move {
        let page = page.unwrap_or(1);
        let data = get_with_session(ctx, &format!("{what}?pageSize={PAGE_SIZE}&pageNumber={page}")).await?;
        let total_raw = prop(&data, "pagination").and_then(|p| prop(p, "totalAvailable"));
        found_id(VENDOR, NAME, total_raw)?;
        let total = total_raw
            .and_then(|v| match v {
                Value::String(s) => s.trim().parse::<f64>().ok(),
                Value::Number(n) => n.as_f64(),
                _ => None,
            })
            .unwrap_or(0.0);
        let items = prop(&data, outer_key)
            .and_then(|o| prop(o, inner_key))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let read = read.fetch_add(items.len(), std::sync::atomic::Ordering::Relaxed) + items.len();
        let more = !items.is_empty() && (read as f64) < total;
        Ok(crate::connectors::pagination::Page { items, next: more.then_some(page + 1) })
    })
    .await
}

fn list_workbooks<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (workbooks, truncated) = list_all(ctx, "workbooks", "workbooks", "workbook").await?;
        let count = workbooks.len();
        Ok(json!({
            "workbooks": workbooks,
            "count": count,
            "truncated": truncated,
        }))
    })
}

fn get_workbook<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let wb_seg = path_seg(VENDOR, "workbookId", req_str_input(ctx, "workbookId"))?;
        let data = get_with_session(ctx, &format!("workbooks/{wb_seg}")).await?;
        let wb = prop(&data, "workbook").cloned().unwrap_or_else(|| json!({}));
        found_id(VENDOR, NAME, prop(&wb, "id"))?;
        let show_tabs = match prop(&wb, "showTabs") {
            None => Value::Null,
            Some(Value::Bool(b)) => Value::Bool(*b),
            Some(Value::String(s)) => Value::Bool(s == "true"),
            _ => Value::Bool(false),
        };
        let size = match prop(&wb, "size") {
            None => Value::Null,
            Some(Value::Number(n)) => Value::Number(n.clone()),
            Some(Value::String(s)) => s
                .trim()
                .parse::<f64>()
                .map(f64_to_json)
                .unwrap_or(Value::Null),
            Some(Value::Null) => json!(0),
            _ => Value::Null,
        };
        Ok(json!({
            "id": prop(&wb, "id").cloned().unwrap_or(Value::Null),
            "name": prop(&wb, "name").cloned().unwrap_or(Value::Null),
            "contentUrl": prop(&wb, "contentUrl").cloned().unwrap_or(Value::Null),
            "showTabs": show_tabs,
            "size": size,
            "createdAt": prop(&wb, "createdAt").cloned().unwrap_or(Value::Null),
            "updatedAt": prop(&wb, "updatedAt").cloned().unwrap_or(Value::Null),
            "project": prop(&wb, "project").cloned().unwrap_or(Value::Null),
            "owner": prop(&wb, "owner").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn list_views<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (views, truncated) = list_all(ctx, "views", "views", "view").await?;
        let count = views.len();
        Ok(json!({
            "views": views,
            "count": count,
            "truncated": truncated,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("tableau.tableau_list_workbooks", 2, RepeatSafety::ReadOnly, list_workbooks),
        action_entry("tableau.tableau_get_workbook", 2, RepeatSafety::ReadOnly, get_workbook),
        action_entry("tableau.tableau_list_views", 2, RepeatSafety::ReadOnly, list_views),
    ]
}
