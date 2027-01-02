//! Greenhouse connector (G7, 5 steps).
//! Port of `runner/src/connectors/greenhouse/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, opt_i64_input, opt_str_input,
    req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::groups::g6a::common::{
    js_as_record, redact_basic_bearer, redact_json_field,
};
use crate::connectors::helpers::{message_text, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "greenhouse";
const NAME: &str = "Greenhouse";
const BASE: &str = "https://harvest.greenhouse.io/v3";
const TIMEOUT_MS: u64 = 30_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> super::PtAuthResult {
    let token = gh_token(conn)?;
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {token}"))],
        vec![],
    ))
}

const GH_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Greenhouse API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn gh_token(conn: &ResolvedConnectorCreds) -> Result<String, ConnectorError> {
    let token = cred_str(conn, "accessToken");
    if !token.is_empty() {
        Ok(token.to_string())
    } else {
        Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "This Greenhouse connection still has a Harvest API key, which Greenhouse no longer accepts. Enter the connection again with the Client ID and the Client Secret of a Harvest V3 (OAuth) credential.",
        ))
    }
}

fn redact_gh(s: &str) -> String {
    let mut out = redact_basic_bearer(s);
    for field in ["apiKey", "accessToken", "access_token", "clientSecret"] {
        out = redact_json_field(&out, field);
    }
    out
}

fn next_cursor_of(link: Option<&str>) -> Result<String, ConnectorError> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE_REL: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"<([^<>]*)>([^<]*)").unwrap());
    let re_rel = RE_REL.get_or_init(|| regex::Regex::new(r#"(?i);\s*rel="?next"?"#).unwrap());
    let base = url::Url::parse(BASE).expect("valid base");
    for cap in re.captures_iter(link.unwrap_or("")) {
        let raw_url = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let params = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        if !re_rel.is_match(params) {
            continue;
        }
        let cursor = base
            .join(raw_url)
            .ok()
            .and_then(|u| {
                u.query_pairs()
                    .find(|(k, _)| k == "cursor")
                    .map(|(_, v)| v.into_owned())
            })
            .filter(|c| !c.is_empty());
        if let Some(c) = cursor {
            return Ok(c);
        }
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Greenhouse has another page, but gave no cursor for it.",
        ));
    }
    Ok(String::new())
}

fn refuse_page_number(ctx: &ConnectorContext<'_>) -> Result<(), ConnectorError> {
    let Some(page) = ctx.inputs.get("page") else {
        return Ok(());
    };
    let is_ok = match page {
        Value::Null => true,
        Value::String(s) if s.is_empty() => true,
        Value::Number(n) if n.as_f64() == Some(1.0) => true,
        Value::String(s) if s.trim().parse::<f64>().ok() == Some(1.0) => true,
        _ => false,
    };
    if is_ok {
        return Ok(());
    }
    Err(ConnectorError::plain(
        "CONNECTOR_API_ERROR",
        VENDOR,
        "Greenhouse no longer has page numbers. Open the flow, run Update Components, and connect Next Cursor of one request to Cursor of the next instead of using Page.",
    ))
}

async fn gh_list(
    ctx: &ConnectorContext<'_>,
    token: &str,
    path: &str,
    per_page: Option<i64>,
    cursor: Option<&str>,
    ids: Option<&[i64]>,
) -> Result<(Vec<Value>, String), ConnectorError> {
    let query = if let Some(c) = cursor {
        build_query(&[("cursor", c.to_string())])
    } else {
        let mut pairs = vec![("per_page", per_page.unwrap_or(50).to_string())];
        if let Some(id_slice) = ids {
            let joined: Vec<String> = id_slice.iter().map(i64::to_string).collect();
            pairs.push(("ids", joined.join(",")));
        }
        build_query(&pairs)
    };
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE,
        "GET",
        &format!("{path}?{query}"),
        &auth,
        &[],
        None,
        TIMEOUT_MS,
        false,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let base_msg = reply
            .json
            .as_ref()
            .and_then(|v| prop(v, "message").map(message_text))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Greenhouse API error: HTTP {}", reply.status));
        let details = reply
            .json
            .as_ref()
            .and_then(|v| prop(v, "errors"))
            .map(|e| {
                let s = redact_gh(&e.to_string());
                let trunc: String = s.chars().take(300).collect();
                format!(": {trunc}")
            })
            .unwrap_or_default();
        let hint = if reply.status == 403 {
            " (the API credential needs the scope for this request, and lists need a user who is a Site Admin)"
        } else {
            ""
        };
        let msg = redact_gh(&format!("{base_msg}{details}{hint}"));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            None,
        ));
    }
    let data = if reply.status == 204 {
        json!({})
    } else if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    } else {
        reply
            .json
            .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))?
    };
    let Some(arr) = data.as_array() else {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Greenhouse answered without a list.",
        ));
    };
    let items: Vec<Value> = arr.iter().map(js_as_record).collect();
    let next_cursor = next_cursor_of(reply.headers.get("link").map(String::as_str))?;
    Ok((items, next_cursor))
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&GH_PT, ctx).await })
}

fn list_candidates<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        refuse_page_number(ctx)?;
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = gh_token(conn)?;
        let per_page = opt_i64_input(ctx, "perPage");
        let cursor = opt_str_input(ctx, "cursor").filter(|s| !s.is_empty());
        let (items, next_cursor) = gh_list(ctx, &token, "/candidates", per_page, cursor, None).await?;
        Ok(json!({ "candidates": items, "nextCursor": next_cursor }))
    })
}

fn get_candidate<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = gh_token(conn)?;
        let candidate_id = opt_i64_input(ctx, "candidateId")
            .or_else(|| req_str_input(ctx, "candidateId").trim().parse::<i64>().ok())
            .unwrap_or(0);
        let (items, _) = gh_list(ctx, &token, "/candidates", None, None, Some(&[candidate_id])).await?;
        let found = items
            .into_iter()
            .find(|item| prop(item, "id").and_then(crate::connectors::groups::g6a::common::json_whole_i64) == Some(candidate_id));
        match found {
            Some(candidate) => Ok(json!({ "candidate": candidate })),
            None => Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Greenhouse has no candidate {candidate_id}, or this connection may not see it."),
            )),
        }
    })
}

fn list_jobs<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = gh_token(conn)?;
        let per_page = opt_i64_input(ctx, "perPage");
        let cursor = opt_str_input(ctx, "cursor").filter(|s| !s.is_empty());
        let (items, next_cursor) = gh_list(ctx, &token, "/jobs", per_page, cursor, None).await?;
        Ok(json!({ "jobs": items, "nextCursor": next_cursor }))
    })
}

fn list_applications<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = gh_token(conn)?;
        let per_page = opt_i64_input(ctx, "perPage");
        let cursor = opt_str_input(ctx, "cursor").filter(|s| !s.is_empty());
        let (items, next_cursor) =
            gh_list(ctx, &token, "/applications", per_page, cursor, None).await?;
        Ok(json!({ "applications": items, "nextCursor": next_cursor }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("greenhouse.greenhouse_api_request", 2, api_request),
        action_entry("greenhouse.greenhouse_list_candidates", 2, RepeatSafety::ReadOnly, list_candidates),
        action_entry("greenhouse.greenhouse_get_candidate", 2, RepeatSafety::ReadOnly, get_candidate),
        action_entry("greenhouse.greenhouse_list_jobs", 2, RepeatSafety::ReadOnly, list_jobs),
        action_entry("greenhouse.greenhouse_list_applications", 2, RepeatSafety::ReadOnly, list_applications),
    ]
}
