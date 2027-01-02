//! Group G5: Google Drive (5) and Gmail (5) — 10 actions.

use std::collections::HashMap;

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use bytes::Bytes;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, opt_bool_input, opt_i64_input, opt_nonempty_str, opt_truthy_str,
    req_str_input, unreadable_answer,
};
use crate::connectors::groups::g3::common::{g3_transport_err, send_g3_http};
use crate::connectors::groups::g5::common::{
    g_list_or_left_out, g_str, g_written_id, google_json_req, google_json_req_ex,
    resolve_google_oauth, str_or_csv_list,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{encode_uri_component, encode_uri_component_rfc3986};
use crate::connectors::groups::g5::common::{wait_like_gaxios, GAXIOS_TRIES_WITHOUT_ANSWER};
use crate::connectors::rate_limit_wait::is_without_answer;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const GDRIVE_VENDOR: &str = "gdrive";
const GDRIVE_DISPLAY: &str = "Google Drive";
const GDRIVE_BASE: &str = "https://www.googleapis.com/drive/v3";
const GDRIVE_UPLOAD_BASE: &str = "https://www.googleapis.com/upload/drive/v3";

const GMAIL_VENDOR: &str = "gmail";
const GMAIL_DISPLAY: &str = "Gmail";
const GMAIL_BASE: &str = "https://gmail.googleapis.com/gmail/v1";

fn run_gdrive_create_folder<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GDRIVE_VENDOR, "GoogleDriveCreateFolderComponent", &["drive.file"]).await?;
        let mut body = Map::new();
        body.insert("name".to_string(), json!(req_str_input(ctx, "name")));
        body.insert("mimeType".to_string(), json!("application/vnd.google-apps.folder"));
        if let Some(pid) = opt_nonempty_str(ctx, "parentFolderId") {
            body.insert("parents".to_string(), json!([pid]));
        }
        let data = google_json_req(
            ctx,
            GDRIVE_VENDOR,
            GDRIVE_DISPLAY,
            &auth,
            "POST",
            &format!("{GDRIVE_BASE}/files?fields=id&supportsAllDrives=true"),
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())),
            true,
        )
        .await?;
        let id = g_written_id(GDRIVE_VENDOR, GDRIVE_DISPLAY, data.get("id"))?;
        Ok(json!({ "folderId": id }))
    })
}

fn run_gdrive_download_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GDRIVE_VENDOR, "GoogleDriveDownloadFileComponent", &["drive.readonly"]).await?;
        let fid = encode_uri_component_rfc3986(crate::connectors::helpers::assert_path_segment(GDRIVE_VENDOR, "fileId", req_str_input(ctx, "fileId"))?);
        let meta = google_json_req(
            ctx,
            GDRIVE_VENDOR,
            GDRIVE_DISPLAY,
            &auth,
            "GET",
            &format!("{GDRIVE_BASE}/files/{fid}?fields=id%2Cname%2CmimeType%2Csize&supportsAllDrives=true"),
            HashMap::new(),
            None,
            false,
        )
        .await?;
        let name_val = match prop(&meta, "name") {
            Some(Value::String(s)) => Value::String(s.clone()),
            Some(v) if !v.is_null() => v.clone(),
            _ => Value::String(req_str_input(ctx, "fileId").to_string()),
        };
        let name = name_val.as_str().map(str::to_string).unwrap_or_else(|| name_val.to_string());
        let max_bytes = crate::settings::settings().gdrive_download_max_bytes;
        if let Some(meta_size) = prop(&meta, "size").and_then(|v| {
            v.as_f64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
        }) {
            if meta_size.is_finite() && meta_size > max_bytes as f64 {
                let size_str = if meta_size >= 1e21 {
                    format!("{meta_size:.0e}").replace("e", "e+")
                } else {
                    prop(&meta, "size")
                        .and_then(|v| v.as_str().map(str::to_string))
                        .unwrap_or_else(|| {
                            if meta_size.fract() == 0.0 {
                                format!("{}", meta_size as u64)
                            } else {
                                meta_size.to_string()
                            }
                        })
                };
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    GDRIVE_VENDOR,
                    format!(
                        "File \"{name}\" is too large to download inline ({size_str} bytes > {max_bytes} byte limit). Use the record-artifact component to store large files instead."
                    ),
                ));
            }
        }
        let native_mime = match prop(&meta, "mimeType") {
            None | Some(Value::Null) => "application/octet-stream",
            Some(Value::String(s)) => s.as_str(),
            Some(_) => {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    GDRIVE_VENDOR,
                    "nativeMimeType.startsWith is not a function",
                ));
            }
        };
        let export_mime = opt_truthy_str(ctx, "exportMimeType");
        if export_mime.is_none() && native_mime.starts_with("application/vnd.google-apps.") {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                GDRIVE_VENDOR,
                format!(
                    "File \"{name}\" is a Google-native document ({native_mime}) and cannot be downloaded as binary. Set the exportMimeType input to specify a target format — e.g. \"application/pdf\" for PDF, \"text/plain\" for plain text."
                ),
            ));
        }
        let mime = export_mime.unwrap_or(native_mime);
        let dl_url = if let Some(em) = export_mime {
            format!("{GDRIVE_BASE}/files/{fid}/export?mimeType={}", encode_uri_component_rfc3986(em))
        } else {
            format!("{GDRIVE_BASE}/files/{fid}?alt=media&supportsAllDrives=true")
        };
        let mut reply_opt = None;
        for attempt in 0..=3usize {
            let mut dl_hdrs = HashMap::new();
            dl_hdrs.insert("Accept".to_string(), "*/*".to_string());
            let reply = match send_g3_http(ctx, "GET", &dl_url, dl_hdrs, None, Some(&auth)).await {
                Err(e) if attempt < GAXIOS_TRIES_WITHOUT_ANSWER && is_without_answer(&e) => {
                    wait_like_gaxios(ctx, GDRIVE_VENDOR, attempt).await?;
                    continue;
                }
                answer => answer.map_err(|e| g3_transport_err(GDRIVE_VENDOR, e, false))?,
            };
            if reply.status >= 400 {
                if reply.status == 401 {
                    crate::connectors::groups::g5::common::forget_google_oauth_token(ctx);
                }
                if (matches!(reply.status, 408 | 429) || reply.status >= 500) && attempt < 3 {
                    wait_like_gaxios(ctx, GDRIVE_VENDOR, attempt).await?;
                    continue;
                }
                let raw_text = String::from_utf8_lossy(&reply.body);
                let msg = if raw_text.is_empty() {
                    format!("HTTP {}", reply.status)
                } else {
                    crate::connectors::groups::g5::common::redact_google(&raw_text)
                };
                let mut err = match reply.status {
                    401 | 403 => ConnectorError::plain("CONNECTOR_AUTH_FAILED", GDRIVE_VENDOR, msg),
                    429 => {
                        let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", GDRIVE_VENDOR, msg);
                        e.retryable = true;
                        e.retry_after_ms = crate::connectors::helpers::parse_retry_after_ms_at(
                            reply.headers.get("retry-after").map(String::as_str),
                            ctx.now_ms(),
                        );
                        e
                    }
                    404 => ConnectorError::plain("CONNECTOR_API_ERROR", GDRIVE_VENDOR, msg),
                    s if s >= 500 => {
                        let mut e = ConnectorError::plain("CONNECTOR_API_ERROR", GDRIVE_VENDOR, msg);
                        e.retryable = true;
                        e
                    }
                    _ => ConnectorError::plain("CONNECTOR_API_ERROR", GDRIVE_VENDOR, msg),
                };
                err.status = Some(reply.status);
                return Err(err);
            }
            if reply.status == 204 {
                return Err(unreadable_answer(GDRIVE_VENDOR, GDRIVE_DISPLAY, false, true));
            }
            reply_opt = Some(reply);
            break;
        }
        let reply = reply_opt.ok_or_else(|| unreadable_answer(GDRIVE_VENDOR, GDRIVE_DISPLAY, false, false))?;
        Ok(json!({
            "file": {
                "handleType": "file",
                "bytes": B64_STD.encode(&reply.body),
                "filename": name_val,
                "mimeType": mime,
                "sizeBytes": reply.body.len(),
            },
            "mimeType": mime,
            "name": name_val,
        }))
    })
}

fn run_gdrive_list_files<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GDRIVE_VENDOR, "GoogleDriveListFilesComponent", &["drive.readonly"]).await?;
        let ps = opt_i64_input(ctx, "pageSize").unwrap_or(100);
        let fields = opt_truthy_str(ctx, "fields")
            .unwrap_or("nextPageToken, files(id,name,mimeType,size,modifiedTime)");
        let mut qp = Vec::new();
        if let Some(q) = opt_truthy_str(ctx, "q") {
            qp.push(format!("q={}", encode_uri_component_rfc3986(q)));
        }
        qp.push(format!("pageSize={ps}"));
        if let Some(pt) = opt_truthy_str(ctx, "pageToken") {
            qp.push(format!("pageToken={}", encode_uri_component_rfc3986(pt)));
        }
        let enc_fields = encode_uri_component_rfc3986(fields);
        qp.push(format!("fields={enc_fields}"));
        qp.push("supportsAllDrives=true".to_string());
        qp.push("includeItemsFromAllDrives=true".to_string());
        let url = format!("{GDRIVE_BASE}/files?{}", qp.join("&"));
        let data = google_json_req(ctx, GDRIVE_VENDOR, GDRIVE_DISPLAY, &auth, "GET", &url, HashMap::new(), None, true).await?;
        let raw_files = g_list_or_left_out(
            GDRIVE_VENDOR,
            GDRIVE_DISPLAY,
            &data,
            "files",
            &["nextPageToken", "kind", "incompleteSearch"],
            true,
        )?;
        let mut files = Vec::with_capacity(raw_files.len());
        for f in raw_files {
            if f.is_null() {
                return Err(unreadable_answer(GDRIVE_VENDOR, GDRIVE_DISPLAY, false, false));
            }
            let mut o = f.as_object().cloned().unwrap_or_default();
            for k in ["id", "name", "mimeType"] {
                if !o.contains_key(k) || o.get(k) == Some(&Value::Null) {
                    o.insert(k.to_string(), json!(""));
                }
            }
            files.push(Value::Object(o));
        }
        let mut out = Map::new();
        out.insert("files".to_string(), Value::Array(files));
        if let Some(npt) = data.get("nextPageToken").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            out.insert("nextPageToken".to_string(), json!(npt));
        }
        Ok(Value::Object(out))
    })
}

fn run_gdrive_share_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let perm_type = req_str_input(ctx, "type");
        if perm_type == "user" && opt_nonempty_str(ctx, "emailAddress").is_none() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                GDRIVE_VENDOR,
                "emailAddress is required when type is \"user\"",
            ));
        }
        let (_, auth) = resolve_google_oauth(ctx, GDRIVE_VENDOR, "GoogleDriveShareFileComponent", &["drive"]).await?;
        let fid = encode_uri_component_rfc3986(crate::connectors::helpers::assert_path_segment(GDRIVE_VENDOR, "fileId", req_str_input(ctx, "fileId"))?);
        let notify = opt_bool_input(ctx, "sendNotificationEmail").unwrap_or(false);
        let mut body = Map::new();
        body.insert("role".to_string(), json!(req_str_input(ctx, "role")));
        body.insert("type".to_string(), json!(perm_type));
        if perm_type == "user" {
            if let Some(e) = opt_nonempty_str(ctx, "emailAddress") {
                body.insert("emailAddress".to_string(), json!(e));
            }
        }
        if let Some(d) = opt_nonempty_str(ctx, "domain") {
            body.insert("domain".to_string(), json!(d));
        }
        let url = format!(
            "{GDRIVE_BASE}/files/{fid}/permissions?sendNotificationEmail={notify}&fields=id&supportsAllDrives=true"
        );
        let data = google_json_req(
            ctx,
            GDRIVE_VENDOR,
            GDRIVE_DISPLAY,
            &auth,
            "POST",
            &url,
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())),
            true,
        )
        .await?;
        let id = g_written_id(GDRIVE_VENDOR, GDRIVE_DISPLAY, data.get("id"))?;
        Ok(json!({ "permissionId": id }))
    })
}

fn extract_file_input(ctx: &ConnectorContext<'_>) -> (Vec<u8>, String) {
    match ctx.inputs.get("file") {
        Some(v @ Value::Object(obj)) => {
            let bytes = crate::connectors::helpers::extract_file_bytes(v);
            let mime = obj
                .get("mimeType")
                .and_then(Value::as_str)
                .unwrap_or("application/octet-stream")
                .to_string();
            (bytes, mime)
        }
        Some(Value::String(s)) => (s.as_bytes().to_vec(), "text/plain".to_string()),
        _ => (Vec::new(), "application/octet-stream".to_string()),
    }
}

fn run_gdrive_upload_file<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GDRIVE_VENDOR, "GoogleDriveUploadFileComponent", &["drive.file"]).await?;
        let (bytes, file_mime) = extract_file_input(ctx);
        let mime = crate::input_schema::js_trim(opt_nonempty_str(ctx, "mimeType").unwrap_or(&file_mime));
        let fname = opt_nonempty_str(ctx, "name")
            .or_else(|| {
                ctx.inputs
                    .get("file")
                    .and_then(|f| f.get("filename"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("");
        let mut meta = Map::new();
        meta.insert("name".to_string(), json!(fname));
        if let Some(pid) = opt_nonempty_str(ctx, "parentFolderId") {
            meta.insert("parents".to_string(), json!([pid]));
        }
        let boundary = crate::connectors::helpers::new_boundary();
        let mut mp = Vec::new();
        mp.extend_from_slice(
            format!("--{boundary}\r\ncontent-type: application/json\r\n\r\n").as_bytes(),
        );
        mp.extend_from_slice(&serde_json::to_vec(&Value::Object(meta)).unwrap());
        mp.extend_from_slice(
            format!("\r\n--{boundary}\r\ncontent-type: {mime}\r\n\r\n").as_bytes(),
        );
        mp.extend_from_slice(&bytes);
        mp.extend_from_slice(format!("\r\n--{boundary}--").as_bytes());
        let mut hdrs = HashMap::new();
        hdrs.insert(
            "Content-Type".to_string(),
            format!("multipart/related; boundary={boundary}"),
        );
        let url = format!("{GDRIVE_UPLOAD_BASE}/files?fields=id%2CwebViewLink&supportsAllDrives=true&uploadType=multipart");
        let data = google_json_req(
            ctx,
            GDRIVE_VENDOR,
            GDRIVE_DISPLAY,
            &auth,
            "POST",
            &url,
            hdrs,
            Some(Bytes::from(mp)),
            true,
        )
        .await?;
        let id = g_written_id(GDRIVE_VENDOR, GDRIVE_DISPLAY, data.get("id"))?;
        let mut out = Map::new();
        out.insert("fileId".to_string(), json!(id));
        if let Some(wvl) = prop(&data, "webViewLink").filter(|v| !v.is_null()) {
            out.insert("webViewLink".to_string(), wvl.clone());
        }
        Ok(Value::Object(out))
    })
}

fn header_val(headers: Option<&Vec<Value>>, name: &str) -> Result<String, ConnectorError> {
    let Some(arr) = headers else {
        return Ok(String::new());
    };
    for h in arr {
        if h.is_null() {
            return Err(unreadable_answer(GMAIL_VENDOR, GMAIL_DISPLAY, false, false));
        }
        if h.get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
        {
            return Ok(h
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string());
        }
    }
    Ok(String::new())
}

fn decode_b64url_str(s: &str) -> String {
    let norm = s.replace('-', "+").replace('_', "/");
    let pad = (4 - norm.len() % 4) % 4;
    let padded = format!("{norm}{}", "=".repeat(pad));
    B64_STD
        .decode(padded)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

const MAX_MIME_DEPTH: usize = 128;

fn extract_gmail_bodies(payload: Option<&Value>, text: &mut String, html: &mut String) -> Result<(), ConnectorError> {
    let Some(root) = payload else {
        return Ok(());
    };
    let mut stack = vec![(root, 0usize)];
    while let Some((p, depth)) = stack.pop() {
        if depth > MAX_MIME_DEPTH {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                GMAIL_VENDOR,
                "Gmail message MIME nesting depth exceeded",
            ));
        }
        let mime = match p.get("mimeType") {
            None | Some(Value::Null) => "",
            Some(Value::String(s)) => s.as_str(),
            Some(_) => return Err(unreadable_answer(GMAIL_VENDOR, GMAIL_DISPLAY, false, false)),
        };
        if let Some(data) = prop(p, "body").and_then(|b| b.get("data")).and_then(Value::as_str) {
            if mime == "text/html" {
                if html.is_empty() {
                    *html = decode_b64url_str(data);
                }
            } else if mime == "text/plain" && text.is_empty() {
                *text = decode_b64url_str(data);
            }
        }
        if let Some(parts) = p.get("parts").and_then(Value::as_array) {
            for part in parts.iter().rev() {
                stack.push((part, depth + 1));
            }
        }
    }
    Ok(())
}

fn run_gmail_add_label<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GMAIL_VENDOR, "GmailAddLabelComponent", &["gmail.modify"]).await?;
        let mid = encode_uri_component_rfc3986(crate::connectors::helpers::assert_path_segment(GMAIL_VENDOR, "messageId", req_str_input(ctx, "messageId"))?);
        let add = str_or_csv_list(ctx, "addLabelIds");
        let rem = str_or_csv_list(ctx, "removeLabelIds");
        let body = json!({ "addLabelIds": add, "removeLabelIds": rem });
        let data = google_json_req(
            ctx,
            GMAIL_VENDOR,
            GMAIL_DISPLAY,
            &auth,
            "POST",
            &format!("{GMAIL_BASE}/users/me/messages/{mid}/modify"),
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&body).unwrap())),
            false,
        )
        .await?;
        if !data.get("id").is_some_and(|v| !v.is_null() && v.as_str() != Some("")) {
            return Err(unreadable_answer(GMAIL_VENDOR, GMAIL_DISPLAY, true, false));
        }
        let labels = match data.get("labelIds") {
            Some(v) if !v.is_null() => v.clone(),
            _ => json!([]),
        };
        Ok(json!({ "labelIds": labels }))
    })
}

fn run_gmail_get_message<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GMAIL_VENDOR, "GmailGetMessageComponent", &["gmail.readonly"]).await?;
        let mid = encode_uri_component_rfc3986(crate::connectors::helpers::assert_path_segment(GMAIL_VENDOR, "messageId", req_str_input(ctx, "messageId"))?);
        let data = google_json_req_ex(
            ctx,
            GMAIL_VENDOR,
            GMAIL_DISPLAY,
            &auth,
            "GET",
            &format!("{GMAIL_BASE}/users/me/messages/{mid}?format=full"),
            HashMap::new(),
            None,
            false,
            true,
            false,
        )
        .await?;
        let id = g_str(prop(&data, "id"));
        if id.is_empty() {
            return Err(unreadable_answer(GMAIL_VENDOR, GMAIL_DISPLAY, false, false));
        }
        let payload = prop(&data, "payload");
        let hdrs = payload.and_then(|p| p.get("headers")).and_then(Value::as_array);
        let mut text_body = String::new();
        let mut html_body = String::new();
        extract_gmail_bodies(payload, &mut text_body, &mut html_body)?;
        let body = if !text_body.is_empty() {
            text_body.clone()
        } else if !html_body.is_empty() {
            html_body.clone()
        } else {
            payload
                .and_then(|p| prop(p, "body"))
                .and_then(|b| b.get("data"))
                .and_then(Value::as_str)
                .map(decode_b64url_str)
                .unwrap_or_default()
        };
        let internal_date = match prop(&data, "internalDate") {
            None | Some(Value::Null) => json!(""),
            Some(v) => v.clone(),
        };
        Ok(json!({
            "message": {
                "id": id,
                "threadId": match prop(&data, "threadId") {
                    None | Some(Value::Null) => json!(""),
                    Some(v) => v.clone(),
                },
                "snippet": match prop(&data, "snippet") {
                    None | Some(Value::Null) => json!(""),
                    Some(v) => v.clone(),
                },
                "from": header_val(hdrs, "From")?,
                "to": header_val(hdrs, "To")?,
                "cc": header_val(hdrs, "Cc")?,
                "bcc": header_val(hdrs, "Bcc")?,
                "date": header_val(hdrs, "Date")?,
                "subject": header_val(hdrs, "Subject")?,
                "body": body,
                "textBody": text_body,
                "htmlBody": html_body,
                "labelIds": data.get("labelIds").cloned().unwrap_or_else(|| json!([])),
                "internalDate": internal_date,
                "attachments": [],
            }
        }))
    })
}

fn run_gmail_list_messages<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GMAIL_VENDOR, "GmailListMessagesComponent", &["gmail.readonly"]).await?;
        let mr = opt_i64_input(ctx, "maxResults").unwrap_or(20);
        let mut qp = Vec::new();
        if let Some(q) = opt_truthy_str(ctx, "q") {
            qp.push(format!("q={}", encode_uri_component_rfc3986(q)));
        }
        qp.push(format!("maxResults={mr}"));
        if let Some(pt) = opt_nonempty_str(ctx, "pageToken") {
            qp.push(format!("pageToken={}", encode_uri_component(pt)));
        }
        for l in str_or_csv_list(ctx, "labelIds") {
            qp.push(format!("labelIds={}", encode_uri_component_rfc3986(&l)));
        }
        let url = format!("{GMAIL_BASE}/users/me/messages?{}", qp.join("&"));
        let data = google_json_req_ex(ctx, GMAIL_VENDOR, GMAIL_DISPLAY, &auth, "GET", &url, HashMap::new(), None, false, true, false).await?;
        let raw_msgs = g_list_or_left_out(
            GMAIL_VENDOR,
            GMAIL_DISPLAY,
            &data,
            "messages",
            &["resultSizeEstimate", "nextPageToken"],
            true,
        )?;
        let mut messages = Vec::with_capacity(raw_msgs.len());
        for m in raw_msgs {
            if m.is_null() {
                return Err(unreadable_answer(GMAIL_VENDOR, GMAIL_DISPLAY, false, false));
            }
            let id = match prop(m, "id") {
                None | Some(Value::Null) => json!(""),
                Some(v) => v.clone(),
            };
            let tid = match prop(m, "threadId") {
                None | Some(Value::Null) => json!(""),
                Some(v) => v.clone(),
            };
            messages.push(json!({ "id": id, "threadId": tid }));
        }
        let mut out = Map::new();
        out.insert("messages".to_string(), Value::Array(messages));
        if let Some(npt) = data.get("nextPageToken").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            out.insert("nextPageToken".to_string(), json!(npt));
        }
        Ok(Value::Object(out))
    })
}

fn run_gmail_search_messages<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GMAIL_VENDOR, "GmailSearchMessagesComponent", &["gmail.readonly"]).await?;
        let q = encode_uri_component(req_str_input(ctx, "q"));
        let mr = opt_i64_input(ctx, "maxResults").unwrap_or(20);
        let mut qp = vec![format!("q={q}"), format!("maxResults={mr}")];
        if let Some(pt) = opt_nonempty_str(ctx, "pageToken") {
            qp.push(format!("pageToken={}", encode_uri_component(pt)));
        }
        let url = format!("{GMAIL_BASE}/users/me/messages?{}", qp.join("&"));
        let data = google_json_req_ex(ctx, GMAIL_VENDOR, GMAIL_DISPLAY, &auth, "GET", &url, HashMap::new(), None, false, true, false).await?;
        let raw_msgs = g_list_or_left_out(
            GMAIL_VENDOR,
            GMAIL_DISPLAY,
            &data,
            "messages",
            &["resultSizeEstimate", "nextPageToken"],
            true,
        )?;
        let mut messages = Vec::with_capacity(raw_msgs.len());
        for m in raw_msgs {
            if m.is_null() {
                return Err(unreadable_answer(GMAIL_VENDOR, GMAIL_DISPLAY, false, false));
            }
            let id = match prop(m, "id") {
                None | Some(Value::Null) => json!(""),
                Some(v) => v.clone(),
            };
            let tid = match prop(m, "threadId") {
                None | Some(Value::Null) => json!(""),
                Some(v) => v.clone(),
            };
            messages.push(json!({ "id": id, "threadId": tid }));
        }
        let mut out = Map::new();
        out.insert("messages".to_string(), Value::Array(messages));
        if let Some(npt) = data.get("nextPageToken").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            out.insert("nextPageToken".to_string(), json!(npt));
        }
        Ok(Value::Object(out))
    })
}

fn gmail_fold_base64(b64: &str) -> String {
    let mut out = String::with_capacity(b64.len() + (b64.len() / 76) * 2);
    for (i, chunk) in b64.as_bytes().chunks(76).enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    out
}

fn gmail_decode_b64_strict(input: &str) -> Result<Vec<u8>, ConnectorError> {
    let normalized: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let bad = || {
        ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            "google",
            "GmailSendEmail: attachment data string must be base64-encoded. Provide a Buffer/file handle for binary data, or a valid base64 string — the value supplied is not valid base64.",
        )
    };
    if normalized.len() % 4 != 0
        || !normalized.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err(bad());
    }
    let decoded = B64_STD.decode(&normalized).map_err(|_| bad())?;
    if B64_STD.encode(&decoded) != normalized {
        return Err(bad());
    }
    Ok(decoded)
}

fn gmail_encode_words_utf8(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut words = Vec::new();
    let mut start = 0usize;
    while start < bytes.len() {
        let mut end = (start + 45).min(bytes.len());
        while end > start + 1 && end < bytes.len() && (bytes[end] & 0xc0) == 0x80 {
            end -= 1;
        }
        words.push(format!("=?UTF-8?B?{}?=", B64_STD.encode(&bytes[start..end])));
        start = end;
    }
    words.join("\r\n ")
}

fn gmail_encode_header_text(value: &str) -> String {
    if value.is_ascii() {
        value.to_string()
    } else {
        gmail_encode_words_utf8(value)
    }
}

fn gmail_split_address_list(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut in_angle = false;
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if in_quotes && ch == '\\' {
            escaped = true;
            current.push(ch);
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && ch == '<' {
            in_angle = true;
        } else if !in_quotes && ch == '>' {
            in_angle = false;
        } else if ch == ',' && !in_quotes && !in_angle {
            let trimmed = current.trim().to_string();
            if !trimmed.is_empty() {
                out.push(trimmed);
            }
            current.clear();
            continue;
        }
        current.push(ch);
    }
    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() {
        out.push(trimmed);
    }
    out
}

fn gmail_encode_address_list(value: &str) -> String {
    if value.is_ascii() {
        return value.to_string();
    }
    gmail_split_address_list(value)
        .into_iter()
        .map(|addr| {
            let text = addr.trim_end();
            let Some(start) = text.rfind('<') else { return addr };
            if text[start..].find('>') != Some(text.len() - start - 1) {
                return addr;
            }
            let spec = text[start + 1..text.len() - 1].trim();
            let raw_display = text[..start].trim();
            let display = if raw_display.len() >= 2 && raw_display.starts_with('"') && raw_display.ends_with('"') {
                let inner = &raw_display[1..raw_display.len() - 1];
                let mut out = String::new();
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        if let Some(n) = chars.next() {
                            out.push(n);
                        }
                    } else {
                        out.push(c);
                    }
                }
                out
            } else {
                raw_display.to_string()
            };
            if display.is_empty() {
                format!("<{spec}>")
            } else if display.is_ascii() {
                addr
            } else {
                format!("{} <{spec}>", gmail_encode_words_utf8(&display))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn gmail_rfc2231_encode(value: &str) -> String {
    let mut out = String::new();
    for &b in value.as_bytes() {
        let ok = b.is_ascii_alphanumeric()
            || matches!(b, b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');
        if ok {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn gmail_mime_param(name: &str, value: &str) -> String {
    if value.is_ascii() {
        return format!("{name}=\"{value}\"");
    }
    let fallback: String = value
        .chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '_' })
        .collect();
    format!("{name}=\"{fallback}\"; {name}*=UTF-8''{}", gmail_rfc2231_encode(value))
}

fn gmail_sanitize_header_param(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, '\r' | '\n' | '"')).collect()
}

fn gmail_assert_no_crlf(val: &str, field: &str) -> Result<(), ConnectorError> {
    if val.contains('\r') || val.contains('\n') {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            GMAIL_VENDOR,
            format!("Header field {field} contains CR/LF — potential header injection attempt"),
        ));
    }
    Ok(())
}

fn run_gmail_send_email<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GMAIL_VENDOR, "GmailSendEmailComponent", &["gmail.send"]).await?;
        let to = req_str_input(ctx, "to");
        let subject = req_str_input(ctx, "subject");
        let body = req_str_input(ctx, "body");
        let cc = opt_nonempty_str(ctx, "cc");
        let bcc = opt_nonempty_str(ctx, "bcc");
        gmail_assert_no_crlf(to, "To")?;
        gmail_assert_no_crlf(subject, "Subject")?;
        if let Some(c) = cc {
            gmail_assert_no_crlf(c, "Cc")?;
        }
        if let Some(b) = bcc {
            gmail_assert_no_crlf(b, "Bcc")?;
        }
        let is_html = opt_bool_input(ctx, "isHtml") == Some(true)
            || opt_nonempty_str(ctx, "contentType").is_some_and(|c| c.eq_ignore_ascii_case("html"));
        let mime_type = if is_html { "text/html" } else { "text/plain" };

        let mut raw_atts: Vec<Value> = ctx
            .inputs
            .get("attachments")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if let Some(f) = ctx.inputs.get("file").filter(|v| !v.is_null()) {
            raw_atts.push(f.clone());
        }
        const MAX_ATTACHMENTS: usize = 5;
        const MAX_TOTAL_BYTES: usize = 25 * 1024 * 1024;
        if raw_atts.len() > MAX_ATTACHMENTS {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                "google",
                format!(
                    "GmailSendEmail: too many attachments ({}). Gmail allows at most {MAX_ATTACHMENTS} per message.",
                    raw_atts.len()
                ),
            ));
        }
        let mut attachments: Vec<(String, Vec<u8>, String)> = Vec::new();
        let mut total_bytes = 0usize;
        for att in &raw_atts {
            let fname = att.get("filename").and_then(Value::as_str).unwrap_or("").to_string();
            let ctype = att
                .get("mimeType")
                .or_else(|| att.get("contentType"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("application/octet-stream")
                .to_string();
            let data_field = att.get("data").unwrap_or(att);
            let bytes = match data_field {
                Value::String(s) => gmail_decode_b64_strict(s)?,
                obj @ Value::Object(m) => {
                    if m.get("handleType").and_then(Value::as_str) == Some("file")
                        || m.get("type").and_then(Value::as_str) == Some("Buffer")
                        || m.contains_key("$bytes")
                    {
                        crate::connectors::helpers::extract_file_bytes(obj)
                    } else {
                        return Err(ConnectorError::plain(
                            "CONNECTOR_API_ERROR",
                            GMAIL_VENDOR,
                            "GmailSendEmail: attachment data must be a Buffer, base64 string, or file handle",
                        ));
                    }
                }
                _ => {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        GMAIL_VENDOR,
                        "GmailSendEmail: attachment data must be a Buffer, base64 string, or file handle",
                    ));
                }
            };
            total_bytes += bytes.len();
            attachments.push((fname, bytes, ctype));
        }
        if total_bytes > MAX_TOTAL_BYTES {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                "google",
                format!(
                    "GmailSendEmail: combined attachment size ({total_bytes} bytes) exceeds the {MAX_TOTAL_BYTES}-byte (25 MB) limit."
                ),
            ));
        }

        let mut hdrs = vec![format!("To: {}", gmail_encode_address_list(to))];
        if let Some(c) = cc {
            hdrs.push(format!("Cc: {}", gmail_encode_address_list(c)));
        }
        if let Some(b) = bcc {
            hdrs.push(format!("Bcc: {}", gmail_encode_address_list(b)));
        }
        hdrs.push(format!("Subject: {}", gmail_encode_header_text(subject)));
        hdrs.push("MIME-Version: 1.0".to_string());

        let is_7bit = body.is_ascii()
            && !body.contains('\0')
            && body.split(['\r', '\n']).all(|l| l.len() <= 998);
        let (cte, encoded_body) = if is_7bit {
            ("7bit", body.to_string())
        } else {
            let norm = body.replace("\r\n", "\n").replace('\n', "\r\n");
            ("base64", gmail_fold_base64(&B64_STD.encode(norm.as_bytes())))
        };

        let mime_msg = if attachments.is_empty() {
            hdrs.push(format!("Content-Type: {mime_type}; charset=UTF-8"));
            hdrs.push(format!("Content-Transfer-Encoding: {cte}"));
            format!("{}\r\n\r\n{encoded_body}", hdrs.join("\r\n"))
        } else {
            let boundary = format!("kf_boundary_{}_{}", ctx.now_ms(), uuid::Uuid::new_v4().simple());
            hdrs.push(format!("Content-Type: multipart/mixed; boundary=\"{boundary}\""));
            let mut parts = vec![format!(
                "--{boundary}\r\nContent-Type: {mime_type}; charset=UTF-8\r\nContent-Transfer-Encoding: {cte}\r\n\r\n{encoded_body}"
            )];
            for (fname, bytes, ctype) in &attachments {
                let safe_name = gmail_sanitize_header_param(fname);
                let safe_type = gmail_sanitize_header_param(ctype);
                let b64 = gmail_fold_base64(&B64_STD.encode(bytes));
                parts.push(format!(
                    "--{boundary}\r\nContent-Type: {safe_type}; {}\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; {}\r\n\r\n{b64}",
                    gmail_mime_param("name", &safe_name),
                    gmail_mime_param("filename", &safe_name),
                ));
            }
            format!("{}\r\n\r\n{}\r\n--{boundary}--", hdrs.join("\r\n"), parts.join("\r\n"))
        };
        let raw = B64_URL.encode(mime_msg.as_bytes());
        let data = google_json_req_ex(
            ctx,
            GMAIL_VENDOR,
            GMAIL_DISPLAY,
            &auth,
            "POST",
            &format!("{GMAIL_BASE}/users/me/messages/send"),
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&json!({ "raw": raw })).unwrap())),
            true,
            true,
            false,
        )
        .await?;
        let mid = g_written_id(GMAIL_VENDOR, GMAIL_DISPLAY, data.get("id"))?;
        Ok(json!({
            "messageId": mid,
            "threadId": match prop(&data, "threadId") {
                None | Some(Value::Null) => json!(""),
                Some(v) => v.clone(),
            },
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("google.gdrive_create_folder", 2, RepeatSafety::Unsafe, run_gdrive_create_folder),
        action_entry("google.gdrive_download_file", 4, RepeatSafety::ReadOnly, run_gdrive_download_file),
        action_entry("google.gdrive_list_files", 2, RepeatSafety::ReadOnly, run_gdrive_list_files),
        action_entry("google.gdrive_share_file", 2, RepeatSafety::Unsafe, run_gdrive_share_file),
        action_entry("google.gdrive_upload_file", 3, RepeatSafety::Unsafe, run_gdrive_upload_file),
        action_entry("google.gmail_add_label", 1, RepeatSafety::Idempotent, run_gmail_add_label),
        action_entry("google.gmail_get_message", 3, RepeatSafety::ReadOnly, run_gmail_get_message),
        action_entry("google.gmail_list_messages", 1, RepeatSafety::ReadOnly, run_gmail_list_messages),
        action_entry("google.gmail_search_messages", 1, RepeatSafety::ReadOnly, run_gmail_search_messages),
        action_entry("google.gmail_send_email", 4, RepeatSafety::Unsafe, run_gmail_send_email),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nest_parts(depth: usize, leaf_text: &str) -> Value {
        let mut cur = json!({
            "mimeType": "text/plain",
            "body": { "data": B64_URL.encode(leaf_text.as_bytes()) }
        });
        for _ in 0..depth {
            cur = json!({ "mimeType": "multipart/mixed", "parts": [cur] });
        }
        cur
    }

    #[test]
    fn extract_gmail_bodies_handles_100_levels_and_errors_over_128() {
        let p100 = nest_parts(100, "DEEPVALUE");
        let (mut text, mut html) = (String::new(), String::new());
        extract_gmail_bodies(Some(&p100), &mut text, &mut html).unwrap();
        assert_eq!(text, "DEEPVALUE");

        let p129 = nest_parts(129, "DEEPVALUE");
        let (mut text2, mut html2) = (String::new(), String::new());
        assert!(extract_gmail_bodies(Some(&p129), &mut text2, &mut html2).is_err());
    }
}
