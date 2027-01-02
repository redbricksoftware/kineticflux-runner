//! Group G4: Microsoft 365 / Graph API (18 actions, `MICROSOFT_OAUTH2`).

use std::collections::HashMap;
use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, cred_str, list_in, opt_bool_input, opt_i64_input, opt_nonempty_str,
    opt_truthy_str, path_seg, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g3::common::{
    g3_str, g3_transport_err, resolve_g3_conn, send_g3_http,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    encode_uri_component, passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "m365";
const DISPLAY: &str = "Microsoft 365";
const GRAPH_BASE: &str = "https://graph.microsoft.com/v1.0";
const EXPECTED_AUTH: &[&str] = &["MICROSOFT_OAUTH2"];
const MAX_LISTED: usize = 5_000;

fn apply_m365_auth(
    conn: &crate::runtime_services::ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "accessToken")))],
        Vec::new(),
    ))
}

const M365_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Microsoft 365 API Request",
    base_url: GRAPH_BASE,
    auth_types: EXPECTED_AUTH,
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_m365_auth,
};

fn redact_m365(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

fn require_m365_auth(ctx: &ConnectorContext<'_>) -> Result<ConnectorAuth, ConnectorError> {
    let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
    let tok = cred_str(conn, "accessToken");
    if tok.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "M365 credentials missing accessToken — reconnect the Microsoft 365 connection",
        ));
    }
    Ok(ConnectorAuth::Bearer(tok.to_string()))
}

fn wrap_m365_http(
    status: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
    now_ms: i64,
) -> ConnectorError {
    let msg = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| prop(&v, "error").and_then(|e| e.get("message")).and_then(Value::as_str).map(str::to_string))
        .map(|s| redact_m365(&s))
        .unwrap_or_else(|| "Microsoft Graph request failed".to_string());
    let mut err = match status {
        401 | 403 => ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg),
        429 => {
            let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", VENDOR, msg);
            e.retryable = true;
            e.retry_after_ms = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
            e
        }
        404 => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
        s if s >= 500 => {
            let mut e = ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, msg);
            e.retryable = true;
            e
        }
        _ => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
    };
    err.status = Some(status);
    err
}

async fn graph_req(
    ctx: &ConnectorContext<'_>,
    auth: &ConnectorAuth,
    method: &str,
    path: &str,
    body: Option<Value>,
    accepted: bool,
) -> Result<Value, ConnectorError> {
    let writes = method != "GET";
    let mut hdrs = HashMap::new();
    hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    let body_bytes = body.map(|b| Bytes::from(serde_json::to_vec(&b).unwrap()));
    let reply = send_g3_http(ctx, method, &format!("{GRAPH_BASE}{path}"), hdrs, body_bytes, Some(auth))
        .await
        .map_err(|e| g3_transport_err(VENDOR, e, writes))?;
    if reply.status >= 400 {
        return Err(wrap_m365_http(reply.status, &reply.headers, &reply.body, ctx.now_ms()));
    }
    if accepted {
        if reply.status != 202 {
            return Err(unreadable_answer(VENDOR, DISPLAY, true, false));
        }
        return Ok(Value::Null);
    }
    if reply.status == 204 || reply.body.is_empty() {
        return Err(unreadable_answer(VENDOR, DISPLAY, writes, reply.status != 204));
    }
    serde_json::from_slice::<Value>(&reply.body)
        .map_err(|_| unreadable_answer(VENDOR, DISPLAY, writes, false))
}

async fn list_all(
    ctx: &ConnectorContext<'_>,
    auth: &ConnectorAuth,
    initial_path: &str,
    max_items: usize,
) -> Result<(Vec<Value>, bool), ConnectorError> {
    crate::connectors::pagination::collect_pages(max_items, |next: Option<String>| async move {
        let data = graph_req(ctx, auth, "GET", next.as_deref().unwrap_or(initial_path), None, false).await?;
        let items = list_in(VENDOR, DISPLAY, prop(&data, "value"))?.to_vec();
        let next = match data.get("@odata.nextLink").and_then(Value::as_str) {
            Some(link) if !link.starts_with(&format!("{GRAPH_BASE}/")) => {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Microsoft Graph gave an address for the next page that is not one of its own.",
                ));
            }
            link => link.map(|link| link[GRAPH_BASE.len()..].to_string()),
        };
        Ok(crate::connectors::pagination::Page { items, next })
    })
    .await
}

fn percent_decode_once(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (
                (b[i + 1] as char).to_digit(16),
                (b[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

fn is_traversal_segment(seg: &str) -> bool {
    let decoded = percent_decode_once(seg);
    decoded == "." || decoded == ".." || decoded.contains('/') || decoded.contains('\\') || decoded.contains('\0')
}

fn encode_graph_path(raw: &str) -> Result<String, ConnectorError> {
    let mut out = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if is_traversal_segment(seg) {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Invalid path: path traversal is not allowed",
            ));
        }
        out.push(encode_uri_component(seg));
    }
    Ok(out.join("/"))
}

fn encode_graph_filename(raw: &str) -> Result<String, ConnectorError> {
    if raw.is_empty() || is_traversal_segment(raw) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Invalid file name: path traversal is not allowed",
        ));
    }
    Ok(encode_uri_component(raw))
}

fn effective_upload_filename(ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
    let explicit = opt_truthy_str(ctx, "fileName")
        .map(crate::input_schema::js_trim)
        .filter(|s| !s.is_empty());
    let fallback = ctx
        .inputs
        .get("file")
        .and_then(|f| f.get("filename"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let chosen = explicit.unwrap_or(fallback);
    if chosen.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "upload: no file name (fileName unset and the incoming file has no name)",
        ));
    }
    Ok(chosen.to_string())
}

fn validate_folder_name(raw: &str) -> Result<&str, ConnectorError> {
    if raw.is_empty() || raw == "." || raw == ".." || raw.contains('/') || raw.contains('\\') || raw.contains('\0') {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Invalid folder name: path traversal is not allowed",
        ));
    }
    Ok(raw)
}

fn file_bytes_from_input(ctx: &ConnectorContext<'_>) -> Vec<u8> {
    ctx.inputs
        .get("file")
        .map(crate::connectors::helpers::extract_file_bytes)
        .unwrap_or_default()
}

fn str_list(ctx: &ConnectorContext<'_>, key: &str) -> Vec<String> {
    match ctx.inputs.get(key) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(crate::input_schema::js_trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(crate::input_schema::js_trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn without_gaps(email: &Value) -> Value {
    let mut obj = email.as_object().cloned().unwrap_or_default();
    if obj.get("from").is_none_or(Value::is_null) {
        obj.insert("from".to_string(), Value::Null);
    }
    if obj.get("subject").is_none_or(Value::is_null) {
        obj.insert("subject".to_string(), json!(""));
    }
    if obj.get("receivedDateTime").is_none_or(Value::is_null) {
        obj.insert("receivedDateTime".to_string(), json!(""));
    }
    if obj.get("bodyPreview").is_none_or(Value::is_null) {
        obj.insert("bodyPreview".to_string(), json!(""));
    }
    Value::Object(obj)
}

fn named(item: &Value) -> Value {
    let mut out = Map::new();
    if let Some(id) = item.get("id") {
        out.insert("id".to_string(), id.clone());
    }
    if let Some(dn) = item.get("displayName") {
        out.insert("displayName".to_string(), dn.clone());
    }
    if let Some(d) = item.get("description") {
        if !d.is_null() {
            out.insert("description".to_string(), d.clone());
        }
    }
    Value::Object(out)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&M365_PT, ctx).await })
}

fn run_create_channel<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let tid = path_seg(VENDOR, "teamId", req_str_input(ctx, "teamId"))?;
        let mut body = Map::new();
        body.insert("displayName".to_string(), json!(req_str_input(ctx, "displayName")));
        if let Some(d) = opt_truthy_str(ctx, "description") {
            body.insert("description".to_string(), json!(d));
        }
        body.insert("membershipType".to_string(), json!("standard"));
        let res = graph_req(ctx, &auth, "POST", &format!("/teams/{tid}/channels"), Some(Value::Object(body)), false).await?;
        let id = written_id(VENDOR, DISPLAY, prop(&res, "id"))?;
        Ok(json!({ "id": id, "displayName": res.get("displayName").cloned().unwrap_or(Value::Null) }))
    })
}

fn run_create_onedrive_folder<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let name = validate_folder_name(req_str_input(ctx, "folderName"))?;
        let path = if let Some(pid) = opt_nonempty_str(ctx, "parentItemId") {
            format!("/me/drive/items/{}/children", path_seg(VENDOR, "parentItemId", pid)?)
        } else {
            "/me/drive/root/children".to_string()
        };
        let body = json!({
            "name": name,
            "folder": {},
            "@microsoft.graph.conflictBehavior": "rename",
        });
        let res = graph_req(ctx, &auth, "POST", &path, Some(body), false).await?;
        let id = written_id(VENDOR, DISPLAY, prop(&res, "id"))?;
        Ok(json!({
            "id": id,
            "name": res.get("name").cloned().unwrap_or(Value::Null),
            "webUrl": res.get("webUrl").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_create_sharepoint_list_item<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let sid = path_seg(VENDOR, "siteId", req_str_input(ctx, "siteId"))?;
        let lid = path_seg(VENDOR, "listId", req_str_input(ctx, "listId"))?;
        let fields = ctx.inputs.get("fields").cloned().unwrap_or_else(|| json!({}));
        let res = graph_req(
            ctx,
            &auth,
            "POST",
            &format!("/sites/{sid}/lists/{lid}/items"),
            Some(json!({ "fields": fields })),
            false,
        )
        .await?;
        let id = match prop(&res, "id") {
            Some(Value::String(s)) if !s.is_empty() => Value::String(s.clone()),
            Some(Value::Number(n)) if n.as_f64().is_some_and(f64::is_finite) => Value::Number(n.clone()),
            _ => return Err(unreadable_answer(VENDOR, DISPLAY, true, false)),
        };
        let fields_out = match res.get("fields") {
            Some(v) if !v.is_null() => v.clone(),
            _ => json!({}),
        };
        Ok(json!({
            "id": id,
            "fields": fields_out,
        }))
    })
}

async fn download_graph_item(
    ctx: &ConnectorContext<'_>,
    auth: &ConnectorAuth,
    meta_path: &str,
    out_mime_key: &str,
) -> Result<Value, ConnectorError> {
    let meta = graph_req(ctx, auth, "GET", meta_path, None, false).await?;
    let Some(dl_url) = meta.get("@microsoft.graph.downloadUrl").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        let msg = if out_mime_key == "mimeType" {
            "No download URL available for OneDrive item"
        } else {
            "No download URL available for item"
        };
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            msg,
        ));
    };
    if dl_url.split('/').any(|s| s == "." || s == "..") && url::Url::parse(dl_url).is_err() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "The request path must not have \".\" or \"..\" as a part; no request was sent",
        ));
    }
    if url::Url::parse(dl_url).is_err() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "url: not a valid URL",
        ));
    }
    let reply = send_g3_http(ctx, "GET", dl_url, HashMap::new(), None, None)
        .await
        .map_err(|e| g3_transport_err(VENDOR, e, false))?;
    if reply.status >= 400 {
        return Err(wrap_m365_http(reply.status, &reply.headers, &reply.body, ctx.now_ms()));
    }
    let name_val = prop(&meta, "name").cloned().unwrap_or(Value::Null);
    let mime = prop(&meta, "file")
        .and_then(|f| f.get("mimeType"))
        .and_then(Value::as_str)
        .unwrap_or("application/octet-stream");
    let mut file_obj = Map::new();
    file_obj.insert("handleType".to_string(), json!("file"));
    file_obj.insert("bytes".to_string(), json!(B64_STD.encode(&reply.body)));
    if !name_val.is_null() {
        file_obj.insert("filename".to_string(), name_val.clone());
    } else if prop(&meta, "name").is_some() {
        file_obj.insert("filename".to_string(), Value::Null);
    }
    file_obj.insert("mimeType".to_string(), json!(mime));
    file_obj.insert("sizeBytes".to_string(), json!(reply.body.len()));
    let mut out = Map::new();
    out.insert("file".to_string(), Value::Object(file_obj));
    if prop(&meta, "name").is_some() {
        out.insert("name".to_string(), name_val);
    }
    out.insert(out_mime_key.to_string(), json!(mime));
    Ok(Value::Object(out))
}

fn run_download_onedrive_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let iid = path_seg(VENDOR, "itemId", req_str_input(ctx, "itemId"))?;
        download_graph_item(ctx, &auth, &format!("/me/drive/items/{iid}"), "mimeType").await
    })
}

fn run_get_sharepoint_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let sid = path_seg(VENDOR, "siteId", req_str_input(ctx, "siteId"))?;
        let did = path_seg(VENDOR, "driveId", req_str_input(ctx, "driveId"))?;
        let iid = path_seg(VENDOR, "itemId", req_str_input(ctx, "itemId"))?;
        download_graph_item(ctx, &auth, &format!("/sites/{sid}/drives/{did}/items/{iid}"), "contentType").await
    })
}

fn run_get_email<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let mid = path_seg(VENDOR, "messageId", req_str_input(ctx, "messageId"))?;
        let res = graph_req(ctx, &auth, "GET", &format!("/me/messages/{mid}"), None, false).await?;
        if g3_str(prop(&res, "id")).is_empty() {
            return Err(unreadable_answer(VENDOR, DISPLAY, false, false));
        }
        let email = without_gaps(&res);
        let mut out = Map::new();
        out.insert("id".to_string(), email.get("id").cloned().unwrap_or(json!("")));
        out.insert("subject".to_string(), email.get("subject").cloned().unwrap_or(json!("")));
        out.insert("from".to_string(), email.get("from").cloned().unwrap_or(Value::Null));
        out.insert("body".to_string(), email.get("body").cloned().unwrap_or(Value::Null));
        out.insert(
            "receivedDateTime".to_string(),
            email.get("receivedDateTime").cloned().unwrap_or(json!("")),
        );
        match email.get("toRecipients") {
            Some(v) if !v.is_null() => {
                out.insert("toRecipients".to_string(), v.clone());
            }
            _ => {
                out.insert("toRecipients".to_string(), json!([]));
            }
        }
        Ok(Value::Object(out))
    })
}

fn run_list_channels<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let tid = path_seg(VENDOR, "teamId", req_str_input(ctx, "teamId"))?;
        let (items, _) = list_all(ctx, &auth, &format!("/teams/{tid}/channels"), MAX_LISTED).await?;
        let mut channels = Vec::with_capacity(items.len());
        for it in &items {
            if it.is_null() {
                return Err(unreadable_answer(VENDOR, DISPLAY, false, false));
            }
            channels.push(named(it));
        }
        Ok(json!({ "channels": channels }))
    })
}

fn run_list_teams<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let (items, _) = list_all(ctx, &auth, "/me/joinedTeams", MAX_LISTED).await?;
        let mut teams = Vec::with_capacity(items.len());
        for it in &items {
            if it.is_null() {
                return Err(unreadable_answer(VENDOR, DISPLAY, false, false));
            }
            teams.push(named(it));
        }
        Ok(json!({ "teams": teams }))
    })
}

fn run_list_onedrive_items<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let top = opt_i64_input(ctx, "top").unwrap_or(100).max(1) as usize;
        let base_path = if let Some(iid) = opt_truthy_str(ctx, "itemId") {
            format!("/me/drive/items/{}/children", path_seg(VENDOR, "itemId", iid)?)
        } else {
            "/me/drive/root/children".to_string()
        };
        let qs = {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("$top", &top.min(200).to_string());
            ser.append_pair("$select", "id,name,size,webUrl,file,folder");
            ser.finish()
        };
        let (raw, truncated) = list_all(ctx, &auth, &format!("{base_path}?{qs}"), top).await?;
        let mut items = Vec::with_capacity(raw.len());
        for it in &raw {
            if it.is_null() {
                return Err(unreadable_answer(VENDOR, DISPLAY, false, false));
            }
            let mut o = Map::new();
            o.insert("id".to_string(), it.get("id").cloned().unwrap_or(Value::Null));
            o.insert("name".to_string(), it.get("name").cloned().unwrap_or(Value::Null));
            o.insert("size".to_string(), it.get("size").cloned().unwrap_or(json!(0)));
            o.insert("webUrl".to_string(), it.get("webUrl").cloned().unwrap_or(Value::Null));
            o.insert("folder".to_string(), json!(it.get("folder").is_some_and(|v| !v.is_null())));
            if let Some(m) = prop(it, "file").and_then(|f| f.get("mimeType")).and_then(Value::as_str) {
                o.insert("mimeType".to_string(), json!(m));
            }
            items.push(Value::Object(o));
        }
        Ok(json!({ "items": items, "truncated": truncated }))
    })
}

fn run_list_sharepoint_files<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let sid = path_seg(VENDOR, "siteId", req_str_input(ctx, "siteId"))?;
        let did = path_seg(VENDOR, "driveId", req_str_input(ctx, "driveId"))?;
        let item_path = if let Some(fp) = opt_truthy_str(ctx, "folderPath") {
            format!("/root:/{}:/children", encode_graph_path(fp)?)
        } else {
            "/root/children".to_string()
        };
        let (raw, truncated) = list_all(
            ctx,
            &auth,
            &format!("/sites/{sid}/drives/{did}{item_path}?$select=id,name,size,webUrl"),
            MAX_LISTED,
        )
        .await?;
        let mut files = Vec::with_capacity(raw.len());
        for f in &raw {
            if f.is_null() {
                return Err(unreadable_answer(VENDOR, DISPLAY, false, false));
            }
            files.push(json!({
                "id": f.get("id").cloned().unwrap_or(Value::Null),
                "name": f.get("name").cloned().unwrap_or(Value::Null),
                "size": f.get("size").cloned().unwrap_or(json!(0)),
                "webUrl": f.get("webUrl").cloned().unwrap_or(Value::Null),
            }));
        }
        Ok(json!({ "files": files, "truncated": truncated }))
    })
}

fn run_move_email<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let mid = path_seg(VENDOR, "messageId", req_str_input(ctx, "messageId"))?;
        let body = json!({ "destinationId": req_str_input(ctx, "destinationFolderId") });
        let res = graph_req(ctx, &auth, "POST", &format!("/me/messages/{mid}/move"), Some(body), false).await?;
        let id = match prop(&res, "id") {
            Some(v) if !v.is_null() => v.clone(),
            _ => return Err(unreadable_answer(VENDOR, DISPLAY, true, false)),
        };
        Ok(json!({ "id": id }))
    })
}

fn run_read_emails<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let top = opt_i64_input(ctx, "top").unwrap_or(25).max(1) as usize;
        let folder = opt_truthy_str(ctx, "folder").unwrap_or("inbox");
        let fseg = path_seg(VENDOR, "folder", folder)?;
        let qs = {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("$top", &top.to_string());
            ser.append_pair("$select", "id,subject,from,receivedDateTime,bodyPreview");
            if let Some(q) = opt_truthy_str(ctx, "query") {
                let escaped = q.replace('"', "\\\"");
                ser.append_pair("$search", &format!("\"{escaped}\""));
            } else {
                ser.append_pair("$orderby", "receivedDateTime desc");
            }
            ser.finish()
        };
        let (raw, _) = list_all(
            ctx,
            &auth,
            &format!("/me/mailFolders/{fseg}/messages?{qs}"),
            top,
        )
        .await?;
        Ok(json!({ "emails": raw.iter().map(without_gaps).collect::<Vec<_>>() }))
    })
}

fn run_reply_to_email<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let mid = path_seg(VENDOR, "messageId", req_str_input(ctx, "messageId"))?;
        let action = if opt_bool_input(ctx, "replyAll") == Some(true) { "replyAll" } else { "reply" };
        let body = json!({ "message": {}, "comment": req_str_input(ctx, "body") });
        graph_req(ctx, &auth, "POST", &format!("/me/messages/{mid}/{action}"), Some(body), true).await?;
        Ok(json!({ "sent": true }))
    })
}

fn run_send_email<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let wrap = |addrs: Vec<String>| -> Vec<Value> {
            addrs
                .into_iter()
                .map(|a| json!({ "emailAddress": { "address": a } }))
                .collect()
        };
        let mut message = Map::new();
        message.insert("subject".to_string(), json!(req_str_input(ctx, "subject")));
        message.insert(
            "body".to_string(),
            json!({
                "contentType": opt_nonempty_str(ctx, "contentType").unwrap_or("Text"),
                "content": req_str_input(ctx, "body"),
            }),
        );
        message.insert("toRecipients".to_string(), Value::Array(wrap(str_list(ctx, "to"))));
        let cc = str_list(ctx, "cc");
        if !cc.is_empty() {
            message.insert("ccRecipients".to_string(), Value::Array(wrap(cc)));
        }
        let bcc = str_list(ctx, "bcc");
        if !bcc.is_empty() {
            message.insert("bccRecipients".to_string(), Value::Array(wrap(bcc)));
        }
        graph_req(ctx, &auth, "POST", "/me/sendMail", Some(json!({ "message": Value::Object(message) })), true).await?;
        Ok(json!({ "sent": true }))
    })
}

fn run_send_teams_message<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let tid = path_seg(VENDOR, "teamId", req_str_input(ctx, "teamId"))?;
        let cid = path_seg(VENDOR, "channelId", req_str_input(ctx, "channelId"))?;
        let body = json!({
            "body": {
                "contentType": opt_nonempty_str(ctx, "contentType").unwrap_or("text"),
                "content": req_str_input(ctx, "body"),
            }
        });
        let res = graph_req(ctx, &auth, "POST", &format!("/teams/{tid}/channels/{cid}/messages"), Some(body), false).await?;
        let id = written_id(VENDOR, DISPLAY, prop(&res, "id"))?;
        Ok(json!({ "id": id }))
    })
}

async fn upload_graph_file(ctx: &ConnectorContext<'_>, auth: &ConnectorAuth, url: &str) -> Result<Value, ConnectorError> {
    let bytes = file_bytes_from_input(ctx);
    let mut hdrs = HashMap::new();
    hdrs.insert("Content-Type".to_string(), "application/octet-stream".to_string());
    let reply = send_g3_http(ctx, "PUT", url, hdrs, Some(Bytes::from(bytes)), Some(auth))
        .await
        .map_err(|e| g3_transport_err(VENDOR, e, true))?;
    if reply.status >= 400 {
        return Err(wrap_m365_http(reply.status, &reply.headers, &reply.body, ctx.now_ms()));
    }
    let res: Value = serde_json::from_slice(&reply.body)
        .map_err(|_| unreadable_answer(VENDOR, DISPLAY, true, false))?;
    if !res.is_object() {
        return Err(unreadable_answer(VENDOR, DISPLAY, true, false));
    }
    let id = match res.get("id") {
        Some(v) => v.clone(),
        None => Value::Null,
    };
    let size_out = match res.get("size") {
        Some(v) if !v.is_null() => v.clone(),
        _ => json!(0),
    };
    Ok(json!({
        "id": id,
        "name": res.get("name").cloned().unwrap_or(Value::Null),
        "webUrl": res.get("webUrl").cloned().unwrap_or(Value::Null),
        "size": size_out,
    }))
}

fn run_upload_onedrive_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let fp = opt_truthy_str(ctx, "folderPath").unwrap_or("");
        let ef = if fp.is_empty() { String::new() } else { encode_graph_path(fp)? };
        let fn_raw = effective_upload_filename(ctx)?;
        let fn_enc = encode_graph_filename(&fn_raw)?;
        let up_path = if ef.is_empty() { fn_enc } else { format!("{ef}/{fn_enc}") };
        upload_graph_file(ctx, &auth, &format!("{GRAPH_BASE}/me/drive/root:/{up_path}:/content")).await
    })
}

fn run_upload_sharepoint_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_m365_auth(ctx)?;
        let sid = path_seg(VENDOR, "siteId", req_str_input(ctx, "siteId"))?;
        let did = path_seg(VENDOR, "driveId", req_str_input(ctx, "driveId"))?;
        let fp = opt_truthy_str(ctx, "folderPath").unwrap_or("");
        let ef = if fp.is_empty() { String::new() } else { encode_graph_path(fp)? };
        let fn_raw = effective_upload_filename(ctx)?;
        let fn_enc = encode_graph_filename(&fn_raw)?;
        let up_path = if ef.is_empty() { fn_enc } else { format!("{ef}/{fn_enc}") };
        upload_graph_file(
            ctx,
            &auth,
            &format!("{GRAPH_BASE}/sites/{sid}/drives/{did}/root:/{up_path}:/content"),
        )
        .await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("m365.m365_api_request", 1, run_api_request),
        action_entry("m365.m365-create-channel", 1, RepeatSafety::Unsafe, run_create_channel),
        action_entry("m365.m365-create-onedrive-folder", 1, RepeatSafety::Unsafe, run_create_onedrive_folder),
        action_entry("m365.m365-create-sharepoint-list-item", 3, RepeatSafety::Unsafe, run_create_sharepoint_list_item),
        action_entry("m365.m365-download-onedrive-file", 3, RepeatSafety::ReadOnly, run_download_onedrive_file),
        action_entry("m365.m365-get-email", 2, RepeatSafety::ReadOnly, run_get_email),
        action_entry("m365.m365-get-sharepoint-file", 3, RepeatSafety::ReadOnly, run_get_sharepoint_file),
        action_entry("m365.m365-list-channels", 2, RepeatSafety::ReadOnly, run_list_channels),
        action_entry("m365.m365-list-onedrive-items", 2, RepeatSafety::ReadOnly, run_list_onedrive_items),
        action_entry("m365.m365-list-sharepoint-files", 2, RepeatSafety::ReadOnly, run_list_sharepoint_files),
        action_entry("m365.m365-list-teams", 2, RepeatSafety::ReadOnly, run_list_teams),
        action_entry("m365.m365-move-email", 1, RepeatSafety::Idempotent, run_move_email),
        action_entry("m365.m365-read-emails", 2, RepeatSafety::ReadOnly, run_read_emails),
        action_entry("m365.m365-reply-to-email", 1, RepeatSafety::Unsafe, run_reply_to_email),
        action_entry("m365.m365-send-email", 1, RepeatSafety::Unsafe, run_send_email),
        action_entry("m365.m365-send-teams-message", 1, RepeatSafety::Unsafe, run_send_teams_message),
        action_entry("m365.m365-upload-onedrive-file", 3, RepeatSafety::Idempotent, run_upload_onedrive_file),
        action_entry("m365.m365-upload-sharepoint-file", 3, RepeatSafety::Idempotent, run_upload_sharepoint_file),
    ]
}
