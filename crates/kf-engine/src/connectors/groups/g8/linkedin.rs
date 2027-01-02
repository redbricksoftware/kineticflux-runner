//! Group G8: LinkedIn (5 actions).
//! - `linkedin.linkedin-get-profile@1`
//! - `linkedin.linkedin-create-post@2`
//! - `linkedin.linkedin-list-posts@1`
//! - `linkedin.linkedin-get-post@1`
//! - `linkedin.linkedin_api_request@2`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::redact_basic_bearer;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, non_empty_str, read_json_g8, retry_after_num_only,
    status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "linkedin";
const NAME: &str = "LinkedIn";
const BASE: &str = "https://api.linkedin.com";
const LINKEDIN_VERSION: &str = "202611";

fn wrap_linkedin_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    retryable_ov: Option<bool>,
) -> ConnectorError {
    let raw_msg = data
        .and_then(|d| non_empty_str(prop(d, "message")))
        .unwrap_or("LinkedIn request failed");
    let msg = redact_basic_bearer(raw_msg);
    match status {
        401 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "LinkedIn authentication failed — the access token may be expired or revoked. Reconnect via the OAuth flow. {msg}"
            )
            .trim()
            .to_string(),
            Some(status),
            false,
            None,
        ),
        403 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "LinkedIn access denied — the connection may lack required scopes. Reconnect with the necessary permissions. {msg}"
            )
            .trim()
            .to_string(),
            Some(status),
            false,
            None,
        ),
        404 => make_err(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("LinkedIn resource not found. {msg}")
                .trim()
                .to_string(),
            Some(status),
            false,
            None,
        ),
        429 => {
            let ra = retry_after_num_only(headers.get("retry-after").map(String::as_str));
            make_err("CONNECTOR_RATE_LIMITED", VENDOR, msg, Some(status), true, ra)
        }
        s if s >= 500 => make_err(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            msg,
            Some(status),
            retryable_ov.unwrap_or(true),
            None,
        ),
        _ => {
            let (code, def_r) = status_failure_code(status);
            make_err(
                code,
                VENDOR,
                msg,
                Some(status),
                retryable_ov.unwrap_or(def_r),
                None,
            )
        }
    }
}

/// Port of LinkedIn `asLittleText` escaping without regex lookbehind.
fn as_little_text(input: &str) -> String {
    static RE_MENTION: OnceLock<Regex> = OnceLock::new();
    static RE_HASHTAG_TOK: OnceLock<Regex> = OnceLock::new();
    static RE_TAG_START: OnceLock<Regex> = OnceLock::new();
    let re_mention = RE_MENTION
        .get_or_init(|| Regex::new(r"^@(?:\[[^\]]*\]\(urn:li:[^)]+\)|\(urn:li:[^)]+\))").unwrap());
    let re_hashtag_tok = RE_HASHTAG_TOK
        .get_or_init(|| Regex::new(r"^\{hashtag\|[^|}]+\|[^}]+\}").unwrap());
    let re_tag_start = RE_TAG_START
        .get_or_init(|| Regex::new(r"^#(?:\p{L}|\p{N}+\p{L})").unwrap());

    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut prev_char: Option<char> = None;
    while i < input.len() {
        let rest = &input[i..];
        let ch = rest.chars().next().unwrap();
        if ch == '@'
            && let Some(m) = re_mention.find(rest)
        {
            let slice = m.as_str();
            out.push_str(slice);
            prev_char = slice.chars().last();
            i += slice.len();
            continue;
        }
        if ch == '{'
            && let Some(m) = re_hashtag_tok.find(rest)
        {
            let slice = m.as_str();
            out.push_str(slice);
            prev_char = slice.chars().last();
            i += slice.len();
            continue;
        }
        if ch == '#' {
            let blocked_prev = prev_char
                .is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '/' || p == '&');
            if !blocked_prev && re_tag_start.is_match(rest) {
                out.push('#');
                prev_char = Some('#');
                i += 1;
                continue;
            }
        }
        if ch == '\\' {
            let next = rest[1..].chars().next();
            if let Some(n) = next
                && "|{}@[]()<>#\\*_~".contains(n)
            {
                out.push('\\');
                out.push(n);
                prev_char = Some(n);
                i += 1 + n.len_utf8();
                continue;
            }
        }
        if "|{}@[]()<>#\\*_~".contains(ch) {
            out.push('\\');
            out.push(ch);
        } else {
            out.push(ch);
        }
        prev_char = Some(ch);
        i += ch.len_utf8();
    }
    out
}

async fn li_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["LINKEDIN_OAUTH2"])?;
    let tok = cred_str(conn, "accessToken").to_string();
    let url = format!("{BASE}{path}");
    let auth = [ConnectorAuth::Bearer(tok)];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        "GET",
        &auth,
        &[
            ("linkedin-version", LINKEDIN_VERSION),
            ("x-restli-protocol-version", "2.0.0"),
        ],
        Some("application/json"),
        None,
        None,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        return Err(wrap_linkedin_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, false, false, &reply)
}

fn run_get_profile<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let profile = li_get(ctx, "/v2/userinfo").await?;
        let sub_val = found_id(VENDOR, NAME, prop(&profile, "sub"))?;
        let mut out = Map::new();
        out.insert("sub".to_string(), sub_val);
        for k in ["name", "email", "given_name", "family_name"] {
            if let Some(v) = prop(&profile, k) {
                out.insert(k.to_string(), v.clone());
            }
        }
        if let Some(loc) = prop(&profile, "locale") {
            let loc_out = if loc.is_object() {
                prop(loc, "country")
                    .cloned()
                    .unwrap_or_else(|| json!(serde_json::to_string(loc).unwrap_or_default()))
            } else {
                loc.clone()
            };
            out.insert("locale".to_string(), loc_out);
        }
        if let Some(pic) = prop(&profile, "picture") {
            out.insert("picture".to_string(), pic.clone());
        }
        Ok(Value::Object(out))
    })
}

fn run_create_post<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["LINKEDIN_OAUTH2"])?;
        let tok = cred_str(conn, "accessToken").to_string();
        let person_id = cred_str(conn, "personId");
        let commentary = req_str_input(ctx, "commentary");
        let visibility = opt_str_input(ctx, "visibility").unwrap_or("PUBLIC");
        let body = json!({
            "author": format!("urn:li:person:{person_id}"),
            "commentary": as_little_text(commentary),
            "visibility": visibility,
            "distribution": {
                "feedDistribution": "MAIN_FEED",
                "targetEntities": [],
                "thirdPartyDistributionChannels": [],
            },
            "lifecycleState": "PUBLISHED",
            "isReshareDisabledByAuthor": false,
        });
        let url = format!("{BASE}/rest/posts");
        let auth = [ConnectorAuth::Bearer(tok)];
        let reply = fetch_g8(
            VENDOR,
            ctx,
            &url,
            "POST",
            &auth,
            &[
                ("linkedin-version", LINKEDIN_VERSION),
                ("x-restli-protocol-version", "2.0.0"),
            ],
            Some("application/json"),
            Some(&body),
            None,
            true,
            DEFAULT_TIMEOUT_MS,
            None,
            true,
        )
        .await
        .map_err(|mut e| {
            e.retryable = false;
            e
        })?;
        if reply.status >= 400 {
            return Err(wrap_linkedin_http(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                Some(false),
            ));
        }
        let post_urn = reply
            .headers
            .get("x-restli-id")
            .or_else(|| reply.headers.get("x-linkedin-id"))
            .map(String::as_str)
            .unwrap_or("");
        let urn_val = written_id(VENDOR, NAME, Some(&Value::String(post_urn.to_string())))?;
        Ok(json!({
            "postUrn": urn_val,
            "success": true,
        }))
    })
}

fn run_list_posts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["LINKEDIN_OAUTH2"])?;
        let person_id = cred_str(conn, "personId");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(10);
        let qs = build_query(&[
            ("q", "author".to_string()),
            ("author", format!("urn:li:person:{person_id}")),
            ("count", limit.to_string()),
        ]);
        let resp = li_get(ctx, &format!("/rest/posts?{qs}")).await?;
        let posts = list_in(VENDOR, NAME, prop(&resp, "elements"))?.to_vec();
        let paging = prop(&resp, "paging").cloned().unwrap_or(Value::Null);
        Ok(json!({
            "posts": posts,
            "paging": paging,
        }))
    })
}

fn run_get_post<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let urn = path_seg(VENDOR, "postUrn", req_str_input(ctx, "postUrn"))?;
        let post = li_get(ctx, &format!("/rest/posts/{urn}")).await?;
        found_id(VENDOR, NAME, prop(&post, "id"))?;
        Ok(json!({ "post": post }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["LINKEDIN_OAUTH2"])?;
        let tok = cred_str(conn, "accessToken").to_string();
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[
                ("Accept", "application/json"),
                ("LinkedIn-Version", LINKEDIN_VERSION),
                ("X-Restli-Protocol-Version", "2.0.0"),
            ],
            None,
            vec![("Authorization".to_string(), format!("Bearer {tok}"))],
            Vec::new(),
        )
        .await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry(
            "linkedin.linkedin-get-profile",
            1,
            RepeatSafety::ReadOnly,
            run_get_profile,
        ),
        action_entry(
            "linkedin.linkedin-create-post",
            2,
            RepeatSafety::Unsafe,
            run_create_post,
        ),
        action_entry(
            "linkedin.linkedin-list-posts",
            1,
            RepeatSafety::ReadOnly,
            run_list_posts,
        ),
        action_entry(
            "linkedin.linkedin-get-post",
            1,
            RepeatSafety::ReadOnly,
            run_get_post,
        ),
        passthrough_entry("linkedin.linkedin_api_request", 2, run_api_request),
    ]
}
