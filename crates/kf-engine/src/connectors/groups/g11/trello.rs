//! Group G11: Trello (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::{opt_clone_or_null, path_seg_js};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, read_json_g8, status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{encode_uri_component, passthrough_entry};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "trello";
const NAME: &str = "Trello";
const BASE: &str = "https://api.trello.com/1";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"([?&]key=)[^&\s]*").unwrap())
        .replace_all(s, "${1}[REDACTED]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"([?&]token=)[^&\s]*").unwrap())
        .replace_all(&s1, "${1}[REDACTED]");
    RE3.get_or_init(|| Regex::new(r"(?i)(oauth_(?:consumer_key|token)=)[\s\S]*").unwrap())
        .replace_all(&s2, "${1}[REDACTED]")
        .into_owned()
}

fn oauth_header(api_key: &str, token: &str) -> String {
    format!("OAuth oauth_consumer_key=\"{api_key}\", oauth_token=\"{token}\"")
}

async fn trello_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::raw_authorization(oauth_header(
        cred_str(conn, "apiKey"),
        cred_str(conn, "token"),
    ))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes && retryable_ov != Some(true),
    )
    .await
    .map_err(|mut e| {
        if let Some(r) = retryable_ov {
            if e.code == "CONNECTOR_NETWORK_ERROR" {
                e.retryable = r;
            }
        }
        e
    })?;
    if reply.status >= 400 {
        let text = if reply.text.is_empty() {
            format!("HTTP {}", reply.status)
        } else {
            reply.text.clone()
        };
        let msg = redact(&text);
        let err = match reply.status {
            401 | 403 => make_err("CONNECTOR_AUTH_FAILED", VENDOR, msg, Some(reply.status), false, None),
            // Trello typed mapper does NOT parse Retry-After.
            429 => make_err("CONNECTOR_RATE_LIMITED", VENDOR, msg, Some(429), true, None),
            404 => make_err("CONNECTOR_API_ERROR", VENDOR, msg, Some(404), false, None),
            s if s >= 500 => make_err(
                "CONNECTOR_NETWORK_ERROR",
                VENDOR,
                msg,
                Some(s),
                retryable_ov.unwrap_or(true),
                None,
            ),
            s => {
                let (code, r) = status_failure_code(s);
                make_err(code, VENDOR, msg, Some(s), retryable_ov.unwrap_or(r), None)
            }
        };
        return Err(err);
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![(
                "Authorization".to_string(),
                oauth_header(cred_str(conn, "apiKey"), cred_str(conn, "token")),
            )],
            Vec::new(),
        )
        .await
    })
}

fn run_create_card<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let list_id = encode_uri_component(req_str_input(ctx, "listId"));
        let mut body = Map::new();
        body.insert("name".to_string(), json!(req_str_input(ctx, "name")));
        for key in ["desc", "due"] {
            if let Some(s) = ctx.inputs.get(key).and_then(Value::as_str) {
                body.insert(key.to_string(), json!(s));
            }
        }
        if let Some(members) = ctx.inputs.get("idMembers").filter(|v| !v.is_null()) {
            body.insert("idMembers".to_string(), members.clone());
        }
        let card = trello_req(
            ctx,
            "POST",
            &format!("/cards?idList={list_id}"),
            Some(&Value::Object(body)),
            true,
            Some(false),
        )
        .await?;
        if card.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'id')",
            ));
        }
        let id = written_id(VENDOR, NAME, prop(&card, "id"))?;
        Ok(json!({
            "id": id,
            "name": prop(&card, "name").cloned().unwrap_or(Value::Null),
            "shortUrl": prop(&card, "shortUrl").cloned().unwrap_or(Value::Null),
            "dateLastActivity": prop(&card, "dateLastActivity").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_get_card<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let cid = path_seg_js(VENDOR, "cardId", req_str_input(ctx, "cardId"))?;
        let card = trello_req(ctx, "GET", &format!("/cards/{cid}"), None, false, None).await?;
        if card.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'id')",
            ));
        }
        // Trello get_card requires all 8 fields (Node output schema validates them).
        for req_k in ["id", "name", "desc", "shortUrl", "idList", "dateLastActivity", "closed"] {
            if prop(&card, req_k).is_none() {
                return Err(unreadable_answer(VENDOR, NAME, false, false));
            }
        }
        Ok(json!({
            "id": card["id"].clone(),
            "name": card["name"].clone(),
            "desc": card["desc"].clone(),
            "shortUrl": card["shortUrl"].clone(),
            "idList": card["idList"].clone(),
            "dateLastActivity": card["dateLastActivity"].clone(),
            "due": opt_clone_or_null(prop(&card, "due")),
            "closed": card["closed"].clone(),
        }))
    })
}

fn run_list_boards<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let raw = trello_req(ctx, "GET", "/members/me/boards", None, false, None).await?;
        if raw.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'map')",
            ));
        }
        let Some(arr) = raw.as_array() else {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "raw.map is not a function",
            ));
        };
        let boards: Vec<Value> = arr
            .iter()
            .map(|b| {
                json!({
                    "id": prop(b, "id").cloned().unwrap_or(Value::Null),
                    "name": prop(b, "name").cloned().unwrap_or(Value::Null),
                    "shortUrl": prop(b, "shortUrl").cloned().unwrap_or(Value::Null),
                    "closed": prop(b, "closed").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        Ok(json!({ "boards": boards }))
    })
}

fn run_list_lists<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let bid = path_seg_js(VENDOR, "boardId", req_str_input(ctx, "boardId"))?;
        let raw = trello_req(ctx, "GET", &format!("/boards/{bid}/lists"), None, false, None).await?;
        if raw.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'map')",
            ));
        }
        let Some(arr) = raw.as_array() else {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "raw.map is not a function",
            ));
        };
        let lists: Vec<Value> = arr
            .iter()
            .map(|l| {
                json!({
                    "id": prop(l, "id").cloned().unwrap_or(Value::Null),
                    "name": prop(l, "name").cloned().unwrap_or(Value::Null),
                    "closed": prop(l, "closed").cloned().unwrap_or(Value::Null),
                    "pos": prop(l, "pos").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        Ok(json!({ "lists": lists }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("trello.trello_api_request", 1, run_api_request),
        action_entry("trello.trello_create_card", 1, RepeatSafety::Unsafe, run_create_card),
        action_entry("trello.trello_get_card", 1, RepeatSafety::ReadOnly, run_get_card),
        action_entry("trello.trello_list_boards", 1, RepeatSafety::ReadOnly, run_list_boards),
        action_entry("trello.trello_list_lists", 1, RepeatSafety::ReadOnly, run_list_lists),
    ]
}
