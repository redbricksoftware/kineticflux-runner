//! Yotpo connector (G7, 4 steps).
//! Port of `runner/src/connectors/yotpo/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, list_in, opt_i64_input, opt_nonempty_str,
    path_seg, req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::groups::g6a::common::{f64_to_json, fetch_url};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "yotpo";
const NAME: &str = "Yotpo";
const BASE: &str = "https://api.yotpo.com";
const STOREFRONT: &str = "https://api-cdn.yotpo.com";
const TIMEOUT_MS: u64 = 30_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> super::PtAuthResult {
    let token = cred_str(conn, "accessToken");
    Ok((
        vec![
            ("X-Yotpo-Token".to_string(), token.to_string()),
            ("Authorization".to_string(), format!("Bearer {token}")),
        ],
        vec![],
    ))
}

const YOTPO_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Yotpo API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_yotpo(s: &str) -> String {
    static RE1: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE2: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE3: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE4: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let s1 = RE1
        .get_or_init(|| regex::Regex::new(r#"(?i)("client_secret"\s*:\s*")([^"]+)(")"#).unwrap())
        .replace_all(s, "${1}[REDACTED]${3}");
    let s2 = RE2
        .get_or_init(|| regex::Regex::new(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*").unwrap())
        .replace_all(&s1, "${1}[REDACTED]");
    let s3 = RE3
        .get_or_init(|| regex::Regex::new(r#"(?i)(x-yotpo-token["']?\s*[:=]\s*["']?)[^\s"',}]+"#).unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    RE4.get_or_init(|| regex::Regex::new(r#"(?i)("access_token"\s*:\s*")([^"]+)(")"#).unwrap())
        .replace_all(&s3, "${1}[REDACTED]${3}")
        .into_owned()
}

fn require_token(conn: &ResolvedConnectorCreds, action: &str) -> Result<String, ConnectorError> {
    let token = cred_str(conn, "accessToken");
    if token.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Yotpo {action} requires a pre-minted accessToken, but the resolved connector instance has none — reconnect this Yotpo connector so svc can mint one."
            ),
        ));
    }
    Ok(token.to_string())
}

async fn yotpo_fetch(
    ctx: &ConnectorContext<'_>,
    url: &str,
    method: &str,
    token_hdr: Option<&str>,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let writes = method != "GET";
    let extra_vec: Vec<(&str, &str)> = match token_hdr {
        Some(t) => vec![("X-Yotpo-Token", t)],
        None => vec![],
    };
    let reply = fetch_url(
        VENDOR,
        ctx,
        url,
        method,
        &[],
        &extra_vec,
        body,
        None,
        TIMEOUT_MS,
        writes,
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = format!("Yotpo API error: HTTP {}", reply.status);
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_yotpo),
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, writes, false));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&YOTPO_PT, ctx).await })
}

fn list_reviews<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let app_key = cred_str(conn, "appKey");
        let token = require_token(conn, "list-reviews")?;
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let count = opt_i64_input(ctx, "count").unwrap_or(20);
        let app_seg = path_seg(VENDOR, "appKey", app_key)?;
        let qs = build_query(&[("page", page.to_string()), ("count", count.to_string())]);
        let url = format!("{BASE}/v1/apps/{app_seg}/reviews?{qs}");
        let result = yotpo_fetch(ctx, &url, "GET", Some(&token), None).await?;
        let reviews = list_in(VENDOR, NAME, prop(&result, "reviews"))?;
        Ok(json!({
            "reviews": reviews,
            "totalReviews": prop(&result, "total_reviews").cloned().unwrap_or(Value::Null),
            "page": page,
            "count": count,
        }))
    })
}

fn get_product_reviews<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let app_key = cred_str(conn, "appKey");
        let product_id = req_str_input(ctx, "productId");
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(20);
        let app_seg = path_seg(VENDOR, "appKey", app_key)?;
        let prod_seg = path_seg(VENDOR, "productId", product_id)?;
        let qs = build_query(&[("page", page.to_string()), ("per_page", per_page.to_string())]);
        let url = format!("{STOREFRONT}/v1/widget/{app_seg}/products/{prod_seg}/reviews.json?{qs}");
        let raw = yotpo_fetch(ctx, &url, "GET", None, None).await?;
        let resp = prop(&raw, "response");
        let reviews = list_in(VENDOR, NAME, resp.and_then(|r| prop(r, "reviews")))?;
        let bottomline = resp.and_then(|r| prop(r, "bottomline"));
        let total = bottomline
            .and_then(|b| prop(b, "total_review"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(reviews.len()));
        Ok(json!({
            "reviews": reviews,
            "averageScore": bottomline.and_then(|b| prop(b, "average_score")).cloned().unwrap_or(Value::Null),
            "totalCount": total,
            "page": page,
            "perPage": per_page,
        }))
    })
}

fn create_review<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let app_key = cred_str(conn, "appKey");
        let token = require_token(conn, "create-review")?;
        let score_val = ctx
            .inputs
            .get("reviewScore")
            .and_then(Value::as_f64)
            .map(f64_to_json)
            .unwrap_or_else(|| json!(0));
        let body = json!({
            "appkey": app_key,
            "domain": opt_nonempty_str(ctx, "domain").unwrap_or(""),
            "sku": req_str_input(ctx, "sku"),
            "product_title": req_str_input(ctx, "productTitle"),
            "display_name": req_str_input(ctx, "displayName"),
            "email": req_str_input(ctx, "email"),
            "review_content": req_str_input(ctx, "reviewContent"),
            "review_title": req_str_input(ctx, "reviewTitle"),
            "review_score": score_val,
        });
        let url = format!("{BASE}/v1/widget/reviews");
        let result = yotpo_fetch(ctx, &url, "POST", Some(&token), Some(&body)).await?;
        if prop(&result, "code").and_then(crate::connectors::groups::g6a::common::json_whole_i64) != Some(200) {
            return Err(unreadable_answer(VENDOR, NAME, true, false));
        }
        Ok(json!({
            "code": prop(&result, "code").cloned().unwrap_or(Value::Null),
            "message": prop(&result, "message").cloned().unwrap_or(Value::Null),
            "review": prop(&result, "review").cloned().unwrap_or(Value::Null),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("yotpo.yotpo_api_request", 2, api_request),
        action_entry("yotpo.yotpo_list_reviews", 2, RepeatSafety::ReadOnly, list_reviews),
        action_entry("yotpo.yotpo_get_product_reviews", 3, RepeatSafety::ReadOnly, get_product_reviews),
        action_entry("yotpo.yotpo_create_review", 2, RepeatSafety::Unsafe, create_review),
    ]
}
