//! Group G3: Linear (7 actions, replacing `@linear/sdk` GraphQL over guarded HTTP).

use std::collections::HashMap;
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, cred_str, found_id, opt_i64_input, opt_nonempty_str, opt_truthy_str,
    req_str_input, unreadable_answer,
};
use crate::connectors::groups::g3::linear_queries;
use crate::connectors::groups::g3::common::{
    g3_arr, g3_transport_err, missing_found_id, missing_written_id, send_g3_http,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "linear";
const DISPLAY: &str = "Linear";
const BASE: &str = "https://api.linear.app";
const GQL_URL: &str = "https://api.linear.app/graphql";

fn apply_lin_pt_auth(
    conn: &crate::runtime_services::ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    let hdr = if conn.auth_type == "LINEAR_OAUTH2" {
        format!("Bearer {}", cred_str(conn, "accessToken"))
    } else {
        cred_str(conn, "apiKey").to_string()
    };
    Ok((vec![("Authorization".to_string(), hdr)], Vec::new()))
}

const LIN_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Linear API Request",
    base_url: BASE,
    auth_types: &["LINEAR_API_KEY", "LINEAR_OAUTH2"],
    default_headers: &[
        ("Accept", "application/json"),
        ("Content-Type", "application/json"),
    ],
    path_allow_pattern: None,
    apply_auth: apply_lin_pt_auth,
};

fn redact_lin(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1.get_or_init(|| Regex::new(r"\blin_api_[A-Za-z0-9_-]+").unwrap()).replace_all(s, "lin_api_[REDACTED]");
    let s2 = RE2.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap()).replace_all(&s1, "Bearer [REDACTED]");
    RE3.get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap()).replace_all(&s2, "Basic [REDACTED]").into_owned()
}

fn resolve_lin_auth(ctx: &ConnectorContext<'_>) -> Result<ConnectorAuth, ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    let Some(conn) = ctx.connection else {
        return Err(ConnectorError::plain(
            "ENGINE_VERTEX_FAILED",
            VENDOR,
            format!("Connector instance not found: {conn_id}"),
        ));
    };
    match conn.auth_type.as_str() {
        "LINEAR_API_KEY" => Ok(ConnectorAuth::raw_authorization(cred_str(conn, "apiKey"))),
        "LINEAR_OAUTH2" => Ok(ConnectorAuth::Bearer(cred_str(conn, "accessToken").to_string())),
        other => Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Linear connector authType not supported: {other} — expected LINEAR_API_KEY or LINEAR_OAUTH2. Reconnect the Linear connection."),
        )),
    }
}

async fn gql_post(
    ctx: &ConnectorContext<'_>,
    auth: &ConnectorAuth,
    query: &str,
    variables: Value,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let mut hdrs = HashMap::new();
    hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    let payload = json!({ "query": query, "variables": variables });
    let reply = send_g3_http(
        ctx,
        "POST",
        GQL_URL,
        hdrs,
        Some(Bytes::from(serde_json::to_vec(&payload).unwrap())),
        Some(auth),
    )
    .await
    .map_err(|e| g3_transport_err(VENDOR, e, writes))?;
    if reply.status >= 400 {
        let parsed_err = serde_json::from_slice::<Value>(&reply.body)
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string));
        let status_label = parsed_err.unwrap_or_else(|| match reply.status {
            401 => "Unauthorized".to_string(),
            403 => "Forbidden".to_string(),
            404 => "Not Found".to_string(),
            429 => "Rate limit exceeded".to_string(),
            500 => "Internal Server Error".to_string(),
            502 => "Bad Gateway".to_string(),
            503 => "Service Unavailable".to_string(),
            s => format!("HTTP {s}"),
        });
        let msg = redact_lin(&format!("GraphQL Error (Code: {}) - {}", reply.status, status_label));
        let mut e = match reply.status {
            401 | 403 => ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg),
            429 => {
                let mut err = ConnectorError::plain("CONNECTOR_RATE_LIMITED", VENDOR, msg);
                err.retryable = true;
                err.retry_after_ms = parse_retry_after_ms_at(reply.headers.get("retry-after").map(String::as_str), ctx.now_ms());
                err
            }
            s if s >= 500 => {
                let mut err = ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg);
                err.retryable = true;
                err
            }
            _ => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
        };
        e.status = Some(reply.status);
        return Err(e);
    }
    if reply.body.is_empty() {
        return Err(unreadable_answer(VENDOR, DISPLAY, writes, writes));
    }
    let val: Value = serde_json::from_slice(&reply.body)
        .map_err(|_| unreadable_answer(VENDOR, DISPLAY, writes, false))?;
    if let Some(errs) = val.get("errors").and_then(Value::as_array) {
        if !errs.is_empty() {
            let msg = errs
                .iter()
                .filter_map(|e| e.get("message").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("; ");
            let redacted = redact_lin(if msg.is_empty() { "GraphQL error" } else { &msg });
            let all_refused = errs.iter().all(|e| {
                matches!(
                    e.get("type").and_then(Value::as_str),
                    Some("Ratelimited" | "AuthenticationError")
                )
            });
            let data_all_null = prop(&val, "data")
                .and_then(Value::as_object)
                .is_none_or(|m| m.values().all(Value::is_null));
            let mut e = ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, redacted);
            if all_refused && data_all_null {
                e.retryable = false;
            }
            return Err(e);
        }
    }
    prop(&val, "data").cloned().ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, writes, false))
}

const MAX_MODEL_DEPTH: usize = 128;

fn plain_model(val: &Value) -> Result<Value, ConnectorError> {
    enum Slot {
        Direct(String, Value),
        Child(String),
    }
    enum Frame<'a> {
        Enter(&'a Value, usize),
        BuildArray(usize),
        BuildObject(Vec<Slot>, usize),
    }
    let mut stack = vec![Frame::Enter(val, 0)];
    let mut vals: Vec<Value> = Vec::new();
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(cur, depth) => {
                if depth > MAX_MODEL_DEPTH {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        VENDOR,
                        "Linear response nesting depth exceeded",
                    ));
                }
                match cur {
                    Value::Object(map) => {
                        let mut slots = Vec::with_capacity(map.len());
                        let mut children: Vec<&Value> = Vec::new();
                        for (k, v) in map {
                            if k.starts_with('_') {
                                continue;
                            }
                            if let Some(sub) = v.as_object() {
                                if sub.len() == 1 && sub.contains_key("id") {
                                    slots.push(Slot::Direct(format!("{k}Id"), sub["id"].clone()));
                                    continue;
                                }
                            }
                            slots.push(Slot::Child(k.clone()));
                            children.push(v);
                        }
                        let child_count = children.len();
                        stack.push(Frame::BuildObject(slots, child_count));
                        for v in children.into_iter().rev() {
                            stack.push(Frame::Enter(v, depth + 1));
                        }
                    }
                    Value::Array(arr) => {
                        stack.push(Frame::BuildArray(arr.len()));
                        for item in arr.iter().rev() {
                            stack.push(Frame::Enter(item, depth + 1));
                        }
                    }
                    other => vals.push(other.clone()),
                }
            }
            Frame::BuildArray(len) => {
                let items = vals.split_off(vals.len() - len);
                vals.push(Value::Array(items));
            }
            Frame::BuildObject(slots, child_count) => {
                let mut items = vals.split_off(vals.len() - child_count).into_iter();
                let mut out = Map::with_capacity(slots.len());
                for slot in slots {
                    match slot {
                        Slot::Direct(k, v) => {
                            out.insert(k, v);
                        }
                        Slot::Child(k) => {
                            if let Some(v) = items.next() {
                                out.insert(k, v);
                            }
                        }
                    }
                }
                vals.push(Value::Object(out));
            }
        }
    }
    Ok(vals.pop().unwrap_or(Value::Null))
}

fn plain_comment(val: &Value, writes: bool) -> Result<Value, ConnectorError> {
    let mut obj = match plain_model(val)? {
        Value::Object(m) => m,
        other => return Ok(other),
    };
    match obj.get("reactions") {
        None => {
            obj.insert("reactions".to_string(), json!([]));
        }
        Some(Value::Array(_)) => {}
        Some(_) => {
            return Err(unreadable_answer(VENDOR, DISPLAY, writes, false));
        }
    }
    if !obj.contains_key("updatedAt") {
        if let Some(ca) = obj.get("createdAt").cloned() {
            obj.insert("updatedAt".to_string(), ca);
        }
    }
    Ok(Value::Object(obj))
}

fn plain_issue(val: &Value, writes: bool) -> Result<Value, ConnectorError> {
    let mut obj = match plain_model(val)? {
        Value::Object(m) => m,
        other => return Ok(other),
    };
    if let Some(sa) = obj.get("sharedAccess") {
        if let Some(sa_obj) = sa.as_object() {
            if let Some(swu) = sa_obj.get("sharedWithUsers") {
                if !swu.is_array() {
                    return Err(unreadable_answer(VENDOR, DISPLAY, writes, false));
                }
            }
        }
    }
    match obj.get("reactions") {
        None => {
            obj.insert("reactions".to_string(), json!([]));
        }
        Some(Value::Array(_)) => {}
        Some(_) => {
            return Err(unreadable_answer(VENDOR, DISPLAY, writes, false));
        }
    }
    // Match @linear/sdk Issue class where linked entities are private `_<rel>`
    // and only their `*Id` getters are emitted by `plainModel`, and unknown extra
    // properties from GraphQL data are not copied onto the Issue instance.
    for rel in [
        "asksExternalUserRequester",
        "asksRequester",
        "assignee",
        "creator",
        "cycle",
        "delegate",
        "externalUserCreator",
        "favorite",
        "lastAppliedTemplate",
        "parent",
        "project",
        "projectMilestone",
        "recurringIssueTemplate",
        "snoozedBy",
        "sourceComment",
        "state",
        "team",
    ] {
        if let Some(v) = obj.remove(rel) {
            if let Some(id) = v.get("id").and_then(Value::as_str) {
                obj.insert(format!("{rel}Id"), json!(id));
            }
        }
    }
    const ISSUE_FIELDS: &[&str] = &[
        "addedToCycleAt",
        "addedToProjectAt",
        "addedToTeamAt",
        "archivedAt",
        "autoArchivedAt",
        "autoClosedAt",
        "boardOrder",
        "branchName",
        "canceledAt",
        "completedAt",
        "createdAt",
        "customerTicketCount",
        "description",
        "dueDate",
        "estimate",
        "id",
        "identifier",
        "inheritsSharedAccess",
        "labelIds",
        "number",
        "previousIdentifiers",
        "priority",
        "priorityLabel",
        "prioritySortOrder",
        "reactionData",
        "slaBreachesAt",
        "slaHighRiskAt",
        "slaMediumRiskAt",
        "slaStartedAt",
        "slaType",
        "snoozedUntilAt",
        "sortOrder",
        "startedAt",
        "startedTriageAt",
        "subIssueSortOrder",
        "title",
        "trashed",
        "triagedAt",
        "updatedAt",
        "url",
        "botActor",
        "sharedAccess",
        "reactions",
        "syncedWith",
        "integrationSourceType",
        "asksExternalUserRequesterId",
        "asksRequesterId",
        "assigneeId",
        "creatorId",
        "cycleId",
        "delegateId",
        "externalUserCreatorId",
        "favoriteId",
        "lastAppliedTemplateId",
        "parentId",
        "projectId",
        "projectMilestoneId",
        "recurringIssueTemplateId",
        "snoozedById",
        "sourceCommentId",
        "stateId",
        "teamId",
    ];
    obj.retain(|k, _| ISSUE_FIELDS.contains(&k.as_str()));
    obj.entry("sharedAccess".to_string())
        .or_insert_with(|| json!({ "isShared": false, "sharedWithUsers": [] }));
    Ok(Value::Object(obj))
}

fn plain_team(val: &Value) -> Result<Value, ConnectorError> {
    let mut obj = match plain_model(val)? {
        Value::Object(m) => m,
        other => return Ok(other),
    };
    obj.entry("pinnedResources".to_string()).or_insert_with(|| json!([]));
    obj.entry("resourceSections".to_string()).or_insert_with(|| json!([]));
    Ok(Value::Object(obj))
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&LIN_PT, ctx).await })
}

fn run_add_comment<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = resolve_lin_auth(ctx)?;
        let vars = json!({
            "input": {
                "issueId": req_str_input(ctx, "issueId"),
                "body": req_str_input(ctx, "body"),
            }
        });
        let data = gql_post(ctx, &auth, linear_queries::MUT_CREATE_COMMENT, vars, true).await?;
        let comment_create = prop(&data, "commentCreate");
        let cid_val = comment_create
            .and_then(|p| prop(p, "comment"))
            .and_then(|c| c.get("id"))
            .cloned()
            .unwrap_or(Value::Null);
        let cid_ok = match &cid_val {
            Value::String(s) => !s.is_empty(),
            Value::Number(n) => n.as_f64().is_some_and(f64::is_finite),
            _ => false,
        };
        if !cid_ok {
            if comment_create.is_some_and(Value::is_object) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "LinearAddCommentComponent: comment was not returned from Linear API",
                ));
            }
            return Err(missing_written_id(VENDOR, DISPLAY));
        }
        let fd = gql_post(ctx, &auth, linear_queries::QRY_COMMENT, json!({ "id": cid_val }), true).await?;
        let comment = prop(&fd, "comment")
            .filter(|v| !v.is_null())
            .ok_or_else(|| missing_written_id(VENDOR, DISPLAY))?;
        Ok(json!({ "comment": plain_comment(comment, true)?, "commentId": cid_val }))
    })
}

fn run_create_issue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = resolve_lin_auth(ctx)?;
        let mut input = Map::new();
        input.insert("teamId".to_string(), json!(req_str_input(ctx, "teamId")));
        input.insert("title".to_string(), json!(req_str_input(ctx, "title")));
        if let Some(d) = opt_truthy_str(ctx, "description") {
            input.insert("description".to_string(), json!(d));
        }
        if let Some(p) = opt_i64_input(ctx, "priority") {
            input.insert("priority".to_string(), json!(p));
        }
        if let Some(a) = crate::connectors::groups::g2::common::opt_present_str(ctx, "assigneeId") {
            input.insert("assigneeId".to_string(), json!(a));
        }
        if let Some(s) = opt_nonempty_str(ctx, "stateId") {
            input.insert("stateId".to_string(), json!(s));
        }
        if let Some(lids) = ctx.inputs.get("labelIds").and_then(Value::as_array) {
            if !lids.is_empty() {
                input.insert("labelIds".to_string(), Value::Array(lids.clone()));
            }
        }
        let data = gql_post(ctx, &auth, linear_queries::MUT_CREATE_ISSUE, json!({ "input": Value::Object(input) }), true).await?;
        let issue_create = prop(&data, "issueCreate");
        let issue_id = issue_create
            .and_then(|p| prop(p, "issue"))
            .and_then(|i| i.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if issue_id.is_empty() {
            if issue_create.is_some_and(Value::is_object) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "LinearCreateIssueComponent: issue was not returned from Linear API",
                ));
            }
            return Err(missing_written_id(VENDOR, DISPLAY));
        }
        let fd = gql_post(ctx, &auth, linear_queries::QRY_ISSUE, json!({ "id": issue_id }), true).await?;
        let issue = prop(&fd, "issue").ok_or_else(|| missing_written_id(VENDOR, DISPLAY))?;
        Ok(json!({ "issue": plain_issue(issue, true)?, "issueId": issue_id }))
    })
}

fn run_get_issue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = resolve_lin_auth(ctx)?;
        let data = gql_post(ctx, &auth, linear_queries::QRY_ISSUE, json!({ "id": req_str_input(ctx, "issueId") }), false).await?;
        let issue = prop(&data, "issue").ok_or_else(|| missing_found_id(VENDOR, DISPLAY))?;
        found_id(VENDOR, DISPLAY, prop(issue, "id"))?;
        Ok(json!({ "issue": plain_issue(issue, false)? }))
    })
}

fn run_list_issues<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = resolve_lin_auth(ctx)?;
        let first = opt_i64_input(ctx, "first").unwrap_or(50);
        let mut filter = Map::new();
        if let Some(tid) = opt_nonempty_str(ctx, "teamId") {
            filter.insert("team".to_string(), json!({ "id": { "eq": tid } }));
        }
        if let Some(aid) = opt_nonempty_str(ctx, "assigneeId") {
            filter.insert("assignee".to_string(), json!({ "id": { "eq": aid } }));
        }
        if let Some(st) = opt_nonempty_str(ctx, "stateType") {
            filter.insert("state".to_string(), json!({ "type": { "eq": st } }));
        }
        let mut vars = Map::new();
        vars.insert("first".to_string(), json!(first));
        if let Some(after) = opt_nonempty_str(ctx, "after") {
            vars.insert("after".to_string(), json!(after));
        }
        if !filter.is_empty() {
            vars.insert("filter".to_string(), Value::Object(filter));
        }
        let data = gql_post(ctx, &auth, linear_queries::QRY_ISSUES, Value::Object(vars), false).await?;
        let conn = prop(&data, "issues").ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, false, false))?;
        let nodes = g3_arr(prop(conn, "nodes"))
            .ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, false, false))?;
        let mut issues = Vec::with_capacity(nodes.len());
        for n in nodes {
            issues.push(plain_issue(n, false)?);
        }
        let page_info = prop(conn, "pageInfo")
            .and_then(Value::as_object)
            .ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, false, false))?;
        let has_more = page_info
            .get("hasNextPage")
            .cloned()
            .unwrap_or(Value::Null);
        let end_cursor = page_info.get("endCursor").cloned().unwrap_or(Value::Null);
        Ok(json!({
            "issues": issues,
            "pageInfo": {
                "hasNextPage": has_more,
                "endCursor": end_cursor,
            },
        }))
    })
}

fn run_list_teams<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = resolve_lin_auth(ctx)?;
        let first = opt_i64_input(ctx, "first").unwrap_or(100);
        let data = gql_post(ctx, &auth, linear_queries::QRY_TEAMS, json!({ "first": first }), false).await?;
        let conn = prop(&data, "teams").ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, false, false))?;
        let nodes = g3_arr(prop(conn, "nodes"))
            .ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, false, false))?;
        let teams: Vec<Value> = nodes.iter().map(plain_team).collect::<Result<Vec<_>, _>>()?;
        let page_info = prop(conn, "pageInfo")
            .and_then(Value::as_object)
            .ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, false, false))?;
        let has_more = page_info
            .get("hasNextPage")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(json!(false));
        Ok(json!({ "teams": teams, "hasMore": has_more }))
    })
}

fn run_update_issue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = resolve_lin_auth(ctx)?;
        let mut input = Map::new();
        if let Some(t) = opt_nonempty_str(ctx, "title") {
            input.insert("title".to_string(), json!(t));
        }
        if let Some(d) = opt_nonempty_str(ctx, "description") {
            input.insert("description".to_string(), json!(d));
        }
        if let Some(p) = opt_i64_input(ctx, "priority") {
            input.insert("priority".to_string(), json!(p));
        }
        if let Some(s) = opt_nonempty_str(ctx, "stateId") {
            input.insert("stateId".to_string(), json!(s));
        }
        if let Some(a) = opt_nonempty_str(ctx, "assigneeId") {
            input.insert("assigneeId".to_string(), json!(a));
        }
        let vars = json!({ "id": req_str_input(ctx, "issueId"), "input": Value::Object(input) });
        let data = gql_post(ctx, &auth, linear_queries::MUT_UPDATE_ISSUE, vars, true).await?;
        let Some(upd) = prop(&data, "issueUpdate").filter(|v| v.is_object()) else {
            return Err(unreadable_answer(VENDOR, DISPLAY, true, false));
        };
        let success = prop(upd, "success").cloned().unwrap_or(json!(true));
        let issue_id = prop(upd, "issue")
            .and_then(|i| i.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if issue_id.is_empty() {
            return Ok(json!({ "issue": Value::Null, "success": success }));
        }
        let fd = gql_post(ctx, &auth, linear_queries::QRY_ISSUE, json!({ "id": issue_id }), true).await?;
        let issue = prop(&fd, "issue")
            .filter(|v| !v.is_null())
            .ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, true, false))?;
        Ok(json!({ "issue": plain_issue(issue, true)?, "success": success }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("linear.linear_api_request", 1, run_api_request),
        action_entry("linear.linear-add-comment", 3, RepeatSafety::Unsafe, run_add_comment),
        action_entry("linear.linear-create-issue", 3, RepeatSafety::Unsafe, run_create_issue),
        action_entry("linear.linear-get-issue", 3, RepeatSafety::ReadOnly, run_get_issue),
        action_entry("linear.linear-list-issues", 3, RepeatSafety::ReadOnly, run_list_issues),
        action_entry("linear.linear-list-teams", 3, RepeatSafety::ReadOnly, run_list_teams),
        action_entry("linear.linear-update-issue", 4, RepeatSafety::Idempotent, run_update_issue),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nest_linear(depth: usize) -> Value {
        let mut cur = json!({ "__typename": "X", "team": { "id": "t1" }, "val": "DEEPVALUE" });
        for _ in 0..depth {
            cur = json!({ "a": cur });
        }
        cur
    }

    #[test]
    fn plain_model_handles_100_levels_and_errors_over_128() {
        let out = plain_model(&nest_linear(100)).unwrap();
        let s = serde_json::to_string(&out).unwrap();
        assert!(s.contains("DEEPVALUE"));
        assert!(s.contains("\"teamId\":\"t1\""));
        assert!(!s.contains("__typename"));

        assert!(plain_model(&nest_linear(129)).is_err());
    }
}
