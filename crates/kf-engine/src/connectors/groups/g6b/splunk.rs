//! Splunk native G6b actions:
//! - `splunk.splunk_api_request@1`
//! - `splunk.splunk_list_indexes@1`
//! - `splunk.splunk_search@2` (dynamic `repeat_safety`)
//! - `splunk.splunk_submit_event@1`

use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, list_in, opt_str_input, req_str_input,
    unreadable_answer,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, http_status_error, normalize_base_url, redact_basic_bearer, require_json_reply,
    run_dynamic_passthrough,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, as_record, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "splunk";
const TIMEOUT_MS: u64 = 30_000;
const SEARCH_TIMEOUT_MS: u64 = 570_000;

const READING_COMMANDS: &[&str] = &[
    "search", "where", "eval", "fields", "table", "stats", "eventstats", "streamstats", "tstats",
    "mstats", "timechart", "chart", "top", "rare", "sort", "head", "tail", "dedup", "rename",
    "rex", "regex", "spath", "extract", "kv", "xmlkv", "bin", "bucket", "fillnull", "filldown",
    "makemv", "mvexpand", "mvcombine", "nomv", "lookup", "inputlookup", "join", "append",
    "appendcols", "appendpipe", "multisearch", "union", "transaction", "metadata", "metasearch",
    "datamodel", "from", "makeresults", "reverse", "addtotals", "addcoltotals", "untable",
    "xyseries", "transpose", "convert", "iplocation", "format", "return", "uniq",
];

const EXPORT_FIELDS: &[&str] = &[
    "preview",
    "lastrow",
    "offset",
    "result",
    "results",
    "messages",
    "init_offset",
];

fn only_reads(search: &str) -> bool {
    static FIRST_RE: OnceLock<Regex> = OnceLock::new();
    static PIPE_RE: OnceLock<Regex> = OnceLock::new();
    if search.contains('`') {
        return false;
    }
    let first = FIRST_RE
        .get_or_init(|| Regex::new(r"^\s*(\w+)(?:\s|$)").unwrap())
        .captures(search)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str());
    let mut all: Vec<&str> = Vec::new();
    if let Some(f) = first {
        all.push(f);
    }
    for cap in PIPE_RE
        .get_or_init(|| Regex::new(r"\|\s*([^\s|\]]*)").unwrap())
        .captures_iter(search)
    {
        if let Some(m) = cap.get(1) {
            all.push(m.as_str());
        }
    }
    all.into_iter().all(|cmd| {
        let low = cmd.to_ascii_lowercase();
        READING_COMMANDS.contains(&low.as_str())
    })
}

fn search_repeat_safety(inputs: &Value) -> RepeatSafety {
    match inputs.get("search").and_then(Value::as_str) {
        Some(s) if only_reads(s) => RepeatSafety::ReadOnly,
        _ => RepeatSafety::Unsafe,
    }
}

fn splunk_creds(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base_url = normalize_base_url(cred_str(conn, "baseUrl"));
    let token = cred_str(conn, "token");
    Ok((format!("{base_url}/services"), token.to_string()))
}

fn splunk_status_error(
    reply: &crate::connectors::groups::g2::common::HttpReply,
    now_ms: i64,
    retryable_override: Option<bool>,
) -> ConnectorError {
    let msg = reply
        .json
        .as_ref()
        .and_then(|j| prop(j, "messages"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|m| prop(m, "text"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("Splunk API error: HTTP {}", reply.status));
    http_status_error(
        VENDOR,
        reply.status,
        redact_basic_bearer(&msg),
        &reply.headers,
        now_ms,
        retryable_override,
    )
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = splunk_creds(ctx)?;
        run_dynamic_passthrough(
            VENDOR,
            "Splunk API Request",
            &base_url,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn list_indexes<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = splunk_creds(ctx)?;
        let url = format!("{base_url}/data/indexes?output_mode=json&count=0");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::prefixed_authorization("Bearer", &token)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            false,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(splunk_status_error(&reply, ctx.now_ms(), None));
        }
        let ct = reply
            .headers
            .get("content-type")
            .map(String::as_str)
            .unwrap_or("");
        let data = if ct.contains("application/json") {
            require_json_reply(VENDOR, "Splunk", false, true, &reply)?
        } else if reply.text.trim().is_empty() {
            json!({})
        } else {
            reply
                .json
                .clone()
                .unwrap_or_else(|| json!({ "raw": reply.text }))
        };
        let entries = list_in(VENDOR, "Splunk", prop(&data, "entry"))?;
        let mut indexes: Vec<Value> = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.is_null() {
                return Err(unreadable_answer(VENDOR, "Splunk", false, false));
            }
            let mut m = Map::new();
            if let Some(name) = prop(entry, "name") {
                m.insert("name".to_string(), name.clone());
            }
            let content = prop(entry, "content");
            for k in ["totalEventCount", "currentDBSizeMB", "maxTotalDataSizeMB"] {
                if let Some(v) = content.and_then(|c| prop(c, k)) {
                    m.insert(k.to_string(), v.clone());
                }
            }
            if let Some(c) = content.and_then(Value::as_object) {
                for (k, v) in c {
                    m.insert(k.clone(), v.clone());
                }
            }
            indexes.push(Value::Object(m));
        }
        let count = indexes.len();
        Ok(json!({ "indexes": indexes, "count": count }))
    })
}

fn search<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = splunk_creds(ctx)?;
        let query = req_str_input(ctx, "search");
        let form = build_query(&[
            ("search", query.to_string()),
            ("output_mode", "json".to_string()),
        ]);
        let url = format!("{base_url}/search/jobs/export");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[ConnectorAuth::prefixed_authorization("Bearer", &token)],
            &[("content-type", "application/x-www-form-urlencoded")],
            None,
            Some(Bytes::from(form.into_bytes())),
            SEARCH_TIMEOUT_MS,
            false,
            false,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(splunk_status_error(&reply, ctx.now_ms(), None));
        }

        let mut results: Vec<Value> = Vec::new();
        for line in reply.text.split('\n') {
            if line.trim().is_empty() {
                continue;
            }
            let mut row: Value = serde_json::from_str(line).map_err(|_| {
                let first = line.chars().next().unwrap_or(' ');
                let preview: String = line.chars().take(10).collect();
                let msg = format!(
                    "Unexpected token '{first}', \"{preview}\"... is not valid JSON"
                );
                ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg)
            })?;
            crate::connectors::groups::g6a::common::normalize_js_numbers(&mut row);
            let obj = as_record(&row);
            if !EXPORT_FIELDS.iter().any(|f| obj.contains_key(*f)) {
                return Err(unreadable_answer(VENDOR, "Splunk", false, false));
            }
            if let Some(msgs) = prop(&row, "messages").map(as_array) {
                for m in msgs {
                    let t = prop(m, "type").and_then(Value::as_str);
                    if matches!(t, Some("FATAL") | Some("ERROR")) {
                        let txt = prop(m, "text")
                            .and_then(Value::as_str)
                            .unwrap_or("no reason given");
                        let redacted = redact_basic_bearer(txt);
                        let mut err = ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            VENDOR,
                            format!("Splunk could not complete the search: {redacted}"),
                        );
                        err.vendor_error = Some(redacted);
                        return Err(err);
                    }
                }
            }
            if prop(&row, "preview").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            if let Some(r) = prop(&row, "result") {
                results.push(r.clone());
            }
            if let Some(rs) = prop(&row, "results").and_then(Value::as_array) {
                results.extend(rs.iter().cloned());
            }
        }
        let count = results.len();
        Ok(json!({ "results": results, "count": count }))
    })
}

fn submit_event<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = splunk_creds(ctx)?;
        let event = req_str_input(ctx, "event");
        let index = opt_str_input(ctx, "index")
            .filter(|s| !s.is_empty())
            .unwrap_or("main");
        let mut pairs = vec![
            ("output_mode", "json".to_string()),
            ("index", index.to_string()),
        ];
        if let Some(s) = opt_str_input(ctx, "source").filter(|s| !s.is_empty()) {
            pairs.push(("source", s.to_string()));
        }
        if let Some(st) = opt_str_input(ctx, "sourcetype").filter(|s| !s.is_empty()) {
            pairs.push(("sourcetype", st.to_string()));
        }
        let qs = build_query(&pairs);
        let url = format!("{base_url}/receivers/simple?{qs}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[ConnectorAuth::prefixed_authorization("Bearer", &token)],
            &[("content-type", "text/plain")],
            None,
            Some(Bytes::from(event.as_bytes().to_vec())),
            TIMEOUT_MS,
            true,
            false,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(splunk_status_error(&reply, ctx.now_ms(), Some(false)));
        }
        if !reply.text.contains("\"bytes\"") {
            return Err(unreadable_answer(VENDOR, "Splunk", true, false));
        }
        Ok(json!({ "success": true }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("splunk.splunk_api_request", 1, api_request),
        action_entry(
            "splunk.splunk_list_indexes",
            1,
            RepeatSafety::ReadOnly,
            list_indexes,
        ),
        ConnectorStepEntry {
            component_id: "splunk.splunk_search",
            version: 2,
            kind: ConnectorKind::Action,
            repeat_safety: RepeatSafetyRule::Dynamic(search_repeat_safety),
            event_filter: None,
            runner: ConnectorRunner::Native(search),
        },
        action_entry(
            "splunk.splunk_submit_event",
            1,
            RepeatSafety::Unsafe,
            submit_event,
        ),
    ]
}
