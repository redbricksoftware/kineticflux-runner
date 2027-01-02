//! Box connector (G12, 5 steps).
//! Port of `runner/src/connectors/box/*`.

use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use super::common::{build_multipart, fetch_no_accept, MultipartPart, PtAuthResult};
use crate::components::r2a_steps::{decode_file_handle, encode_file_handle};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, list_in, opt_i64_input, path_seg, req_str_input,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::redact_basic_bearer;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "box";
const NAME: &str = "Box";
const API_BASE: &str = "https://api.box.com/2.0";
const UPLOAD_BASE: &str = "https://upload.box.com/api/2.0";
pub const BOX_TOKEN_URL: &str = "https://api.box.com/oauth2/token";
const TIMEOUT_MS: u64 = 30_000;
const FILE_HANDLE_MAX_BYTES: usize = 50 * 1024 * 1024;

fn download_max_bytes() -> usize {
    crate::settings::settings().box_download_max_bytes.min(FILE_HANDLE_MAX_BYTES)
}

/// Box Client Credentials Grant fields (port of `runner/src/connectors/box/_shared.ts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxCcgFields {
    pub client_id: String,
    pub client_secret: String,
    pub box_subject_type: String,
    pub box_subject_id: String,
}

/// Apply `chosenCreds` (`_shared.ts:291`): ignore leftover fields from the unselected `authMode`.
pub fn chosen_box_access_token(conn: &ResolvedConnectorCreds) -> &str {
    if cred_str(conn, "authMode") == "ccg" {
        ""
    } else {
        cred_str(conn, "accessToken")
    }
}

/// Extract CCG fields respecting `authMode` (`_shared.ts:291-306`).
pub fn box_ccg_fields_of(conn: &ResolvedConnectorCreds) -> Option<BoxCcgFields> {
    if cred_str(conn, "authMode") == "developerToken" {
        return None;
    }
    let client_id = cred_str(conn, "clientId");
    let client_secret = cred_str(conn, "clientSecret");
    let box_subject_type = cred_str(conn, "boxSubjectType");
    let box_subject_id = cred_str(conn, "boxSubjectId");
    if !client_id.is_empty()
        && !client_secret.is_empty()
        && !box_subject_type.is_empty()
        && !box_subject_id.is_empty()
    {
        Some(BoxCcgFields {
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            box_subject_type: box_subject_type.to_string(),
            box_subject_id: box_subject_id.to_string(),
        })
    } else {
        None
    }
}

/// Mint a fresh Box access token via Client Credentials Grant (`_shared.ts:314-350`).
/// Shared helper for both typed Box steps and the probe adapter.
/// Disables redirects so `client_secret` never leaves `api.box.com`.
pub async fn mint_box_ccg_token(
    ccg: &BoxCcgFields,
    http_opts: &crate::http_guard::HttpGuardOptions,
    witness: &crate::http_guard::EffectWitness,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<String, ConnectorError> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("client_id", &ccg.client_id)
        .append_pair("client_secret", &ccg.client_secret)
        .append_pair("box_subject_type", &ccg.box_subject_type)
        .append_pair("box_subject_id", &ccg.box_subject_id)
        .finish();
    let mut headers = std::collections::HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    let mut opts = http_opts.clone();
    opts.timeout = std::time::Duration::from_millis(TIMEOUT_MS);
    opts.max_redirects = 0;
    opts.cancel_rx = cancel_rx;
    let resp = crate::http_guard::guarded_fetch(
        BOX_TOKEN_URL,
        "POST",
        headers,
        Some(Bytes::from(body)),
        &opts,
        witness,
    )
    .await
    .map_err(|e| {
        let mut err = crate::connectors::groups::g2::common::classify_transport_err(VENDOR, &e, false);
        err.message = err.message.replace(&ccg.client_secret, "[redacted]");
        err
    })?;
    if !(200..300).contains(&resp.status) {
        return Err(box_http_error("Box CCG token mint failed", resp.status));
    }
    let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    let token = prop(&parsed, "access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                "Box CCG token endpoint returned no access_token",
            )
        })?;
    Ok(token.to_string())
}

struct BoxAuthSession {
    current_token: Option<String>,
    ccg: Option<BoxCcgFields>,
}

impl BoxAuthSession {
    fn from_conn(conn: &ResolvedConnectorCreds) -> Result<Self, ConnectorError> {
        let tok = chosen_box_access_token(conn);
        let current_token = if tok.is_empty() { None } else { Some(tok.to_string()) };
        let ccg = box_ccg_fields_of(conn);
        if current_token.is_none() && ccg.is_none() {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                "Box credential requires either accessToken, or the full Client Credentials Grant field set (clientId, clientSecret, boxSubjectType, boxSubjectId).",
            ));
        }
        Ok(Self { current_token, ccg })
    }

    async fn ensure_token(&mut self, ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
        if let Some(tok) = &self.current_token {
            return Ok(tok.clone());
        }
        let ccg = self.ccg.as_ref().ok_or_else(|| {
            ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                "Box credential has no accessToken and no CCG fields to mint one from.",
            )
        })?;
        let minted = mint_box_ccg_token(ccg, ctx.http_opts, ctx.witness, ctx.cancel_rx.clone()).await?;
        self.current_token = Some(minted.clone());
        Ok(minted)
    }

    async fn remint_if_ccg(&mut self, ctx: &ConnectorContext<'_>) -> Result<Option<String>, ConnectorError> {
        let Some(ccg) = self.ccg.as_ref() else {
            return Ok(None);
        };
        let minted = mint_box_ccg_token(ccg, ctx.http_opts, ctx.witness, ctx.cancel_rx.clone()).await?;
        self.current_token = Some(minted.clone());
        Ok(Some(minted))
    }
}

fn apply_pt_auth(conn: &ResolvedConnectorCreds, _vendor: &str) -> PtAuthResult {
    let token = chosen_box_access_token(conn);
    if token.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "This Box connection uses Client Credentials Grant with no persisted access token — the raw API Request component only supports a direct Developer Token / OAuth access token. Reconnect with a direct token, or use the typed Box components, which mint CCG tokens on demand.",
        ));
    }
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {token}"))],
        vec![],
    ))
}

const BOX_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Box API Request",
    base_url: API_BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn box_http_error(prefix: &str, status: u16) -> ConnectorError {
    let msg = redact_basic_bearer(&format!("{prefix}: HTTP {status}"));
    let (code, retryable) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
        429 => ("CONNECTOR_RATE_LIMITED", true),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", true),
        _ => ("CONNECTOR_API_ERROR", false),
    };
    let mut err = ConnectorError::plain(code, VENDOR, msg);
    err.retryable = retryable;
    err.status = Some(status);
    err
}

fn parse_content_disposition_filename(header: &str) -> Option<String> {
    if header.is_empty() {
        return None;
    }
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_EXT: OnceLock<Regex> = OnceLock::new();
    if let Some(cap) = RE_BASIC
        .get_or_init(|| Regex::new(r#"(?i)filename\s*=\s*"?([^";]+)"?"#).unwrap())
        .captures(header)
        && let Some(m) = cap.get(1)
    {
        let name = crate::input_schema::js_trim(m.as_str());
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    if let Some(cap) = RE_EXT
        .get_or_init(|| Regex::new(r#"(?i)filename\*\s*=[^'";*]*'[^'";]*'([^;]+)"#).unwrap())
        .captures(header)
        && let Some(m) = cap.get(1)
    {
        let raw = crate::input_schema::js_trim(m.as_str());
        if let Ok(decoded) = urlencoding_decode(raw)
            && !decoded.is_empty()
        {
            return Some(decoded);
        }
    }
    None
}

fn urlencoding_decode(s: &str) -> Result<String, ()> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16).ok_or(())?;
            let lo = (bytes[i + 2] as char).to_digit(16).ok_or(())?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&BOX_PT, ctx).await })
}

fn list_folder<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let mut session = BoxAuthSession::from_conn(conn)?;
        let folder_id = req_str_input(ctx, "folderId");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(100);
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0);
        let seg = path_seg(VENDOR, "folderId", folder_id)?;
        let url = format!("{API_BASE}/folders/{seg}/items?limit={limit}&offset={offset}");
        let mut token = session.ensure_token(ctx).await?;
        let mut reply = {
            let auth = [ConnectorAuth::prefixed_authorization("Bearer", &token)];
            fetch_no_accept(VENDOR, ctx, &url, "GET", &auth, &[], None, None, TIMEOUT_MS, false).await?
        };
        if reply.status == 401
            && let Some(new_tok) = session.remint_if_ccg(ctx).await?
        {
            token = new_tok;
            let auth = [ConnectorAuth::prefixed_authorization("Bearer", &token)];
            reply = fetch_no_accept(VENDOR, ctx, &url, "GET", &auth, &[], None, None, TIMEOUT_MS, false).await?;
        }
        if !(200..300).contains(&reply.status) {
            return Err(box_http_error("Box API error", reply.status));
        }
        if reply.status == 204 {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        }
        if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
            return Err(unreadable_answer(VENDOR, NAME, false, true));
        }
        let data = reply
            .json
            .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))?;
        let raw_entries = list_in(VENDOR, NAME, prop(&data, "entries"))?;
        let mut items = Vec::with_capacity(raw_entries.len());
        for e in raw_entries {
            let id = str_val(prop(e, "id"), "");
            if id.is_empty() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Box folder listing returned a malformed entry: missing file/folder id",
                ));
            }
            let ty = match prop(e, "type").and_then(Value::as_str) {
                Some("folder") => "folder",
                Some("web_link") => "web_link",
                _ => "file",
            };
            let mut item = serde_json::Map::new();
            item.insert("id".into(), Value::String(id));
            item.insert("type".into(), Value::String(ty.to_string()));
            item.insert("name".into(), Value::String(str_val(prop(e, "name"), "")));
            if let Some(sz) = prop(e, "size").filter(|v| v.is_number()) {
                item.insert("size".into(), sz.clone());
            }
            items.push(Value::Object(item));
        }
        let total = prop(&data, "total_count")
            .filter(|v| v.is_number())
            .cloned()
            .unwrap_or_else(|| json!(items.len()));
        Ok(json!({ "items": items, "totalCount": total }))
    })
}

fn delete_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let mut session = BoxAuthSession::from_conn(conn)?;
        let file_id = req_str_input(ctx, "fileId");
        let seg = path_seg(VENDOR, "fileId", file_id)?;
        let url = format!("{API_BASE}/files/{seg}");
        let mut token = session.ensure_token(ctx).await?;
        let mut reply = {
            let auth = [ConnectorAuth::prefixed_authorization("Bearer", &token)];
            fetch_no_accept(VENDOR, ctx, &url, "DELETE", &auth, &[], None, None, TIMEOUT_MS, false).await?
        };
        if reply.status == 401
            && let Some(new_tok) = session.remint_if_ccg(ctx).await?
        {
            token = new_tok;
            let auth = [ConnectorAuth::prefixed_authorization("Bearer", &token)];
            reply = fetch_no_accept(VENDOR, ctx, &url, "DELETE", &auth, &[], None, None, TIMEOUT_MS, false).await?;
        }
        if !(200..300).contains(&reply.status) {
            return Err(box_http_error("Box API error", reply.status));
        }
        if reply.status != 204 {
            return Err(unreadable_answer(VENDOR, NAME, true, false));
        }
        Ok(json!({ "success": true }))
    })
}

fn download_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let mut session = BoxAuthSession::from_conn(conn)?;
        let file_id = req_str_input(ctx, "fileId");
        let seg = path_seg(VENDOR, "fileId", file_id)?;
        let url = format!("{API_BASE}/files/{seg}/content");
        let mut token = session.ensure_token(ctx).await?;
        let mut resp = {
            let mut req_opts = ctx.http_opts.clone();
            req_opts.timeout = std::time::Duration::from_millis(TIMEOUT_MS);
            req_opts.max_response_bytes = download_max_bytes();
            if ctx.cancel_rx.is_some() {
                req_opts.cancel_rx = ctx.cancel_rx.clone();
            }
            let mut headers = std::collections::HashMap::new();
            headers.insert("authorization".to_string(), format!("Bearer {token}"));
            req_opts
                .credential_headers
                .insert("authorization".to_string(), format!("Bearer {token}"));
            crate::http_guard::guarded_fetch(&url, "GET", headers, None, &req_opts, ctx.witness)
                .await
                .map_err(|e| crate::connectors::groups::g2::common::classify_transport_err(VENDOR, &e, false))?
        };
        if resp.status == 401
            && let Some(new_tok) = session.remint_if_ccg(ctx).await?
        {
            token = new_tok;
            let mut req_opts = ctx.http_opts.clone();
            req_opts.timeout = std::time::Duration::from_millis(TIMEOUT_MS);
            req_opts.max_response_bytes = download_max_bytes();
            if ctx.cancel_rx.is_some() {
                req_opts.cancel_rx = ctx.cancel_rx.clone();
            }
            let mut headers = std::collections::HashMap::new();
            headers.insert("authorization".to_string(), format!("Bearer {token}"));
            req_opts
                .credential_headers
                .insert("authorization".to_string(), format!("Bearer {token}"));
            resp = crate::http_guard::guarded_fetch(&url, "GET", headers, None, &req_opts, ctx.witness)
                .await
                .map_err(|e| crate::connectors::groups::g2::common::classify_transport_err(VENDOR, &e, false))?;
        }
        if !(200..300).contains(&resp.status) {
            return Err(box_http_error("Box download error", resp.status));
        }
        if let Some(cl) = resp.headers.get("content-length")
            && let Ok(sz) = cl.trim().parse::<usize>()
            && sz > download_max_bytes()
        {
            let mut err = ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!(
                    "Box file is too large to download inline ({sz} bytes > {} byte limit). Use the record-artifact component to store large files instead.",
                    download_max_bytes()
                ),
            );
            err.status = Some(413);
            return Err(err);
        }
        let cd = resp
            .headers
            .get("content-disposition")
            .map(String::as_str)
            .unwrap_or("");
        let filename = parse_content_disposition_filename(cd).unwrap_or_else(|| file_id.to_string());
        let mime = resp
            .headers
            .get("content-type")
            .filter(|s| !s.is_empty())
            .map(String::as_str)
            .unwrap_or("application/octet-stream");
        let size = resp.body.len();
        let file_val = encode_file_handle(&resp.body, &filename, mime);
        Ok(json!({
            "file": file_val,
            "fileName": filename,
            "size": size,
        }))
    })
}

fn upload_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let file_val = ctx.inputs.get("file").ok_or_else(|| {
            ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, "Box upload: missing file input")
        })?;
        let fh = decode_file_handle(file_val)
            .map_err(|e| ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, e))?;
        let fn_override = ctx
            .inputs
            .get("fileName")
            .and_then(Value::as_str)
            .map(crate::input_schema::js_trim)
            .unwrap_or("");
        let effective_name = if !fn_override.is_empty() {
            fn_override.to_string()
        } else {
            fh.filename.clone()
        };
        if effective_name.is_empty() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Box upload: no file name (fileName unset and the incoming file has no name)",
            ));
        }
        if fh.bytes.len() > FILE_HANDLE_MAX_BYTES {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!(
                    "Box upload {effective_name}: file size {} bytes exceeds limit",
                    fh.bytes.len()
                ),
            ));
        }
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let mut session = BoxAuthSession::from_conn(conn)?;
        let folder_id = req_str_input(ctx, "folderId");
        let attributes = serde_json::to_string(&json!({
            "name": effective_name,
            "parent": { "id": folder_id },
        }))
        .unwrap();
        let boundary = crate::connectors::helpers::new_boundary();
        let body_bytes = Bytes::from(build_multipart(
            &[
                MultipartPart::Field {
                    name: "attributes",
                    value: &attributes,
                },
                MultipartPart::File {
                    name: "file",
                    filename: &effective_name,
                    content_type: "application/octet-stream",
                    bytes: &fh.bytes,
                },
            ],
            &boundary,
        ));
        let ct_hdr = format!("multipart/form-data; boundary={boundary}");
        let url = format!("{UPLOAD_BASE}/files/content");
        let mut token = session.ensure_token(ctx).await?;
        let mut reply = {
            let auth = [ConnectorAuth::prefixed_authorization("Bearer", &token)];
            fetch_no_accept(
                VENDOR,
                ctx,
                &url,
                "POST",
                &auth,
                &[("content-type", &ct_hdr)],
                None,
                Some(body_bytes.clone()),
                TIMEOUT_MS,
                false,
            )
            .await?
        };
        if reply.status == 401
            && let Some(new_tok) = session.remint_if_ccg(ctx).await?
        {
            token = new_tok;
            let auth = [ConnectorAuth::prefixed_authorization("Bearer", &token)];
            reply = fetch_no_accept(
                VENDOR,
                ctx,
                &url,
                "POST",
                &auth,
                &[("content-type", &ct_hdr)],
                None,
                Some(body_bytes),
                TIMEOUT_MS,
                false,
            )
            .await?;
        }
        if !(200..300).contains(&reply.status) {
            return Err(box_http_error("Box upload error", reply.status));
        }
        let data = if reply.status == 204 {
            json!({})
        } else if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
            return Err(unreadable_answer(VENDOR, NAME, true, true));
        } else {
            let v = reply
                .json
                .ok_or_else(|| unreadable_answer(VENDOR, NAME, true, false))?;
            if v.is_null() {
                return Err(unreadable_answer(VENDOR, NAME, true, false));
            }
            v
        };
        let entry = if let Some(arr) = prop(&data, "entries").and_then(Value::as_array) {
            arr.first().cloned().unwrap_or_else(|| json!({}))
        } else {
            data
        };
        let id_str = str_val(prop(&entry, "id"), "");
        if id_str.is_empty() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Box upload returned a malformed response: no file id in the upload result",
            ));
        }
        let id = written_id(VENDOR, NAME, Some(&Value::String(id_str)))?;
        let name = str_val(prop(&entry, "name"), &effective_name);
        let size = prop(&entry, "size")
            .filter(|v| v.is_number())
            .cloned()
            .unwrap_or_else(|| json!(0));
        let created_at = prop(&entry, "created_at")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| (ctx.clock)());
        Ok(json!({
            "id": id,
            "name": name,
            "size": size,
            "createdAt": created_at,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("box.box_api_request", 1, api_request),
        action_entry("box.box_list_folder", 1, RepeatSafety::ReadOnly, list_folder),
        action_entry("box.box_delete_file", 1, RepeatSafety::Idempotent, delete_file),
        action_entry("box.box_download_file", 3, RepeatSafety::ReadOnly, download_file),
        action_entry("box.box_upload_file", 4, RepeatSafety::Idempotent, upload_file),
    ]
}
