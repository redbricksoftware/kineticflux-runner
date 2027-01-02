//! Group G5: Google Docs (3), Google Sheets (6), and Google Slides (3) — 12 actions.

use std::collections::HashMap;

use bytes::Bytes;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, opt_i64_input, opt_nonempty_str, path_seg, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g5::common::{
    g_list_or_left_out, g_str, g_written_id, google_json_req, resolve_google_oauth,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{encode_uri_component, encode_uri_component_rfc3986};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const GDOCS_VENDOR: &str = "gdocs";
const GDOCS_DISPLAY: &str = "Google Docs";
const GDOCS_BASE: &str = "https://docs.googleapis.com/v1";

const GSHEETS_VENDOR: &str = "gsheets";
const GSHEETS_DISPLAY: &str = "Google Sheets";
const GSHEETS_BASE: &str = "https://sheets.googleapis.com/v4";

const GSLIDES_VENDOR: &str = "gslides";
const GSLIDES_DISPLAY: &str = "Google Slides";
const GSLIDES_BASE: &str = "https://slides.googleapis.com/v1";

fn g_seg_rfc(vendor: &str, name: &str, value: &str) -> Result<String, crate::connectors::helpers::ConnectorError> {
    let checked = crate::connectors::helpers::assert_path_segment(vendor, name, value)?;
    Ok(encode_uri_component_rfc3986(checked))
}

fn val_or_empty_s(v: Option<&Value>) -> Value {
    match v {
        None | Some(Value::Null) => json!(""),
        Some(x) => x.clone(),
    }
}

fn run_gdocs_append_text<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GDOCS_VENDOR, "GDocsAppendTextComponent", &["documents"]).await?;
        let did = g_seg_rfc(GDOCS_VENDOR, "documentId", req_str_input(ctx, "documentId"))?;
        let body = json!({
            "requests": [{
                "insertText": {
                    "text": req_str_input(ctx, "text"),
                    "endOfSegmentLocation": {},
                }
            }]
        });
        let data = google_json_req(
            ctx,
            GDOCS_VENDOR,
            GDOCS_DISPLAY,
            &auth,
            "POST",
            &format!("{GDOCS_BASE}/documents/{did}:batchUpdate"),
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&body).unwrap())),
            true,
        )
        .await?;
        let replies = match data.get("replies") {
            Some(Value::Array(a)) => a.len(),
            Some(Value::String(s)) => s.encode_utf16().count(),
            _ => 1,
        };
        let resp_doc_id = g_written_id(GDOCS_VENDOR, GDOCS_DISPLAY, data.get("documentId"))?;
        Ok(json!({
            "documentId": resp_doc_id,
            "revisionsApplied": replies,
        }))
    })
}

fn run_gdocs_create<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GDOCS_VENDOR, "GDocsCreateDocumentComponent", &["documents"]).await?;
        let body = json!({ "title": req_str_input(ctx, "title") });
        let data = google_json_req(
            ctx,
            GDOCS_VENDOR,
            GDOCS_DISPLAY,
            &auth,
            "POST",
            &format!("{GDOCS_BASE}/documents"),
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&body).unwrap())),
            true,
        )
        .await?;
        let id = g_written_id(GDOCS_VENDOR, GDOCS_DISPLAY, data.get("documentId"))?;
        Ok(json!({
            "documentId": id,
            "title": val_or_empty_s(prop(&data, "title")),
            "documentUrl": format!("https://docs.google.com/document/d/{id}/edit"),
        }))
    })
}

const MAX_DOC_DEPTH: usize = 128;

/// Port of Node's `gdocs/_shared.ts::textOf`.
fn text_of(content: Option<&Value>) -> Result<String, ConnectorError> {
    enum Frame<'a> {
        EnterContent(&'a Value, usize),
        EmitStr(&'a str),
        EmitLit(&'static str),
        StartBuf,
        FinishCell { add_tab: bool },
    }
    let Some(root) = content else {
        return Ok(String::new());
    };
    let mut bufs: Vec<String> = vec![String::new()];
    let mut stack = vec![Frame::EnterContent(root, 0)];
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::EmitStr(s) => {
                if let Some(top) = bufs.last_mut() {
                    top.push_str(s);
                }
            }
            Frame::EmitLit(s) => {
                if let Some(top) = bufs.last_mut() {
                    top.push_str(s);
                }
            }
            Frame::StartBuf => {
                bufs.push(String::new());
            }
            Frame::FinishCell { add_tab } => {
                if let Some(cell_text) = bufs.pop() {
                    if let Some(top) = bufs.last_mut() {
                        top.push_str(cell_text.strip_suffix('\n').unwrap_or(&cell_text));
                        if add_tab {
                            top.push('\t');
                        }
                    }
                }
            }
            Frame::EnterContent(val, depth) => {
                if depth > MAX_DOC_DEPTH {
                    return Err(ConnectorError::plain(
                        "CONNECTOR_API_ERROR",
                        GDOCS_VENDOR,
                        "Google Docs document nesting depth exceeded",
                    ));
                }
                let Some(arr) = val.as_array() else {
                    continue;
                };
                for el in arr.iter().rev() {
                    if let Some(paragraph) = prop(el, "paragraph") {
                        if let Some(elems) = paragraph.get("elements").and_then(Value::as_array) {
                            for r in elems.iter().rev() {
                                if let Some(t) = prop(r, "textRun")
                                    .and_then(|tr| tr.get("content"))
                                    .and_then(Value::as_str)
                                {
                                    stack.push(Frame::EmitStr(t));
                                }
                            }
                        }
                    } else if let Some(table) = prop(el, "table") {
                        if let Some(rows) = table.get("tableRows").and_then(Value::as_array) {
                            for row in rows.iter().rev() {
                                if let Some(cells) = row.get("tableCells").and_then(Value::as_array) {
                                    stack.push(Frame::EmitLit("\n"));
                                    let len = cells.len();
                                    for (idx, cell) in cells.iter().enumerate().rev() {
                                        stack.push(Frame::FinishCell { add_tab: idx + 1 < len });
                                        if let Some(cc) = cell.get("content") {
                                            stack.push(Frame::EnterContent(cc, depth + 1));
                                        }
                                        stack.push(Frame::StartBuf);
                                    }
                                }
                            }
                        }
                    } else if let Some(toc) = prop(el, "tableOfContents") {
                        if let Some(tc) = toc.get("content") {
                            stack.push(Frame::EnterContent(tc, depth + 1));
                        }
                    }
                }
            }
        }
    }
    Ok(bufs.pop().unwrap_or_default())
}

/// Port of Node's `gdocs/_shared.ts::tabsText`.
fn tabs_text(tabs: Option<&Value>) -> Result<String, ConnectorError> {
    let Some(root_arr) = tabs.and_then(Value::as_array) else {
        return Ok(String::new());
    };
    let mut out = String::new();
    let mut stack: Vec<(&Value, usize)> = root_arr.iter().rev().map(|t| (t, 0)).collect();
    while let Some((tab, depth)) = stack.pop() {
        if depth > MAX_DOC_DEPTH {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                GDOCS_VENDOR,
                "Google Docs tab nesting depth exceeded",
            ));
        }
        out.push_str(&text_of(
            prop(tab, "documentTab")
                .and_then(|dt| prop(dt, "body"))
                .and_then(|b| b.get("content")),
        )?);
        if let Some(children) = tab.get("childTabs").and_then(Value::as_array) {
            for child in children.iter().rev() {
                stack.push((child, depth + 1));
            }
        }
    }
    Ok(out)
}

fn run_gdocs_get<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GDOCS_VENDOR, "GDocsGetDocumentComponent", &["documents.readonly"]).await?;
        let did = g_seg_rfc(GDOCS_VENDOR, "documentId", req_str_input(ctx, "documentId"))?;
        let data = google_json_req(
            ctx,
            GDOCS_VENDOR,
            GDOCS_DISPLAY,
            &auth,
            "GET",
            &format!("{GDOCS_BASE}/documents/{did}?includeTabsContent=true"),
            HashMap::new(),
            None,
            true,
        )
        .await?;
        let doc_id = g_str(prop(&data, "documentId"));
        if doc_id.is_empty() {
            return Err(unreadable_answer(GDOCS_VENDOR, GDOCS_DISPLAY, false, false));
        }
        let body_text = tabs_text(data.get("tabs"))?;
        Ok(json!({
            "document": {
                "documentId": doc_id,
                "title": val_or_empty_s(prop(&data, "title")),
                "body": body_text,
                "revisionId": val_or_empty_s(prop(&data, "revisionId")),
            }
        }))
    })
}

fn encode_sheets_range(s: &str) -> Result<String, crate::connectors::helpers::ConnectorError> {
    let trimmed = crate::input_schema::js_trim(s);
    if trimmed == "." || trimmed == ".." || trimmed.eq_ignore_ascii_case("%2e") || trimmed.eq_ignore_ascii_case("%2e%2e") {
        return Err(crate::connectors::helpers::ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            GSHEETS_VENDOR,
            format!("Invalid value {s} for range"),
        ));
    }
    Ok(encode_uri_component_rfc3986(s).replace('!', "%21"))
}

fn run_gsheets_append<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GSHEETS_VENDOR, "GSheetsAppendValuesComponent", &["spreadsheets"]).await?;
        let ssid = g_seg_rfc(GSHEETS_VENDOR, "spreadsheetId", req_str_input(ctx, "spreadsheetId"))?;
        let range = encode_sheets_range(req_str_input(ctx, "range"))?;
        let vio = opt_nonempty_str(ctx, "valueInputOption").unwrap_or("RAW");
        let ido = opt_nonempty_str(ctx, "insertDataOption").unwrap_or("INSERT_ROWS");
        let vals = ctx.inputs.get("values").cloned().unwrap_or_else(|| json!([]));
        let url = format!(
            "{GSHEETS_BASE}/spreadsheets/{ssid}/values/{range}:append?valueInputOption={}&insertDataOption={}",
            encode_uri_component(vio),
            encode_uri_component(ido)
        );
        let data = google_json_req(
            ctx,
            GSHEETS_VENDOR,
            GSHEETS_DISPLAY,
            &auth,
            "POST",
            &url,
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&json!({ "values": vals })).unwrap())),
            true,
        )
        .await?;
        let _ = crate::connectors::groups::g2::common::written_id(GSHEETS_VENDOR, GSHEETS_DISPLAY, data.get("spreadsheetId"))?;
        let upd = prop(&data, "updates");
        if upd.is_none() || upd == Some(&Value::Null) {
            return Ok(json!({
                "updatedRange": req_str_input(ctx, "range"),
                "updatedRows": 0,
                "updatedColumns": 0,
                "updatedCells": 0,
            }));
        }
        let Some(upd) = upd.filter(|v| v.is_object()) else {
            return Err(unreadable_answer(GSHEETS_VENDOR, GSHEETS_DISPLAY, true, false));
        };
        Ok(json!({
            "updatedRange": g_str(upd.get("updatedRange")),
            "updatedRows": upd.get("updatedRows").cloned().unwrap_or(json!(0)),
            "updatedColumns": upd.get("updatedColumns").cloned().unwrap_or(json!(0)),
            "updatedCells": upd.get("updatedCells").cloned().unwrap_or(json!(0)),
        }))
    })
}

fn run_gsheets_clear<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GSHEETS_VENDOR, "GSheetsClearValuesComponent", &["spreadsheets"]).await?;
        let ssid = g_seg_rfc(GSHEETS_VENDOR, "spreadsheetId", req_str_input(ctx, "spreadsheetId"))?;
        let range = encode_sheets_range(req_str_input(ctx, "range"))?;
        let url = format!("{GSHEETS_BASE}/spreadsheets/{ssid}/values/{range}:clear");
        let data = google_json_req(ctx, GSHEETS_VENDOR, GSHEETS_DISPLAY, &auth, "POST", &url, HashMap::new(), None, true).await?;
        let _ = crate::connectors::groups::g2::common::written_id(GSHEETS_VENDOR, GSHEETS_DISPLAY, data.get("spreadsheetId"))?;
        let cleared = match data.get("clearedRange") {
            Some(Value::String(s)) if !s.is_empty() => json!(s),
            Some(Value::Null) | None => json!(req_str_input(ctx, "range")),
            Some(Value::String(_)) => json!(req_str_input(ctx, "range")),
            Some(other) => other.clone(),
        };
        Ok(json!({ "clearedRange": cleared }))
    })
}

fn run_gsheets_create<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GSHEETS_VENDOR, "GSheetsCreateSpreadsheetComponent", &["spreadsheets"]).await?;
        let mut body = Map::new();
        body.insert("properties".to_string(), json!({ "title": req_str_input(ctx, "title") }));
        if let Some(names) = ctx.inputs.get("sheetNames").and_then(Value::as_array) {
            if !names.is_empty() {
                let sheets_body: Vec<Value> = names
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| {
                        v.as_str().map(|name| {
                            json!({ "properties": { "sheetId": i, "title": name } })
                        })
                    })
                    .collect();
                body.insert("sheets".to_string(), Value::Array(sheets_body));
            }
        }
        let data = google_json_req(
            ctx,
            GSHEETS_VENDOR,
            GSHEETS_DISPLAY,
            &auth,
            "POST",
            &format!("{GSHEETS_BASE}/spreadsheets"),
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())),
            true,
        )
        .await?;
        let id = g_written_id(GSHEETS_VENDOR, GSHEETS_DISPLAY, data.get("spreadsheetId"))?;
        let sheets_arr = match data.get("sheets") {
            Some(Value::Array(a)) => a.as_slice(),
            Some(Value::Null) | None => &[],
            _ => return Err(unreadable_answer(GSHEETS_VENDOR, GSHEETS_DISPLAY, false, false)),
        };
        let mut sheets = Vec::with_capacity(sheets_arr.len());
        for s in sheets_arr {
            if s.is_null() {
                return Err(unreadable_answer(GSHEETS_VENDOR, GSHEETS_DISPLAY, true, false));
            }
            let p = prop(s, "properties");
            sheets.push(json!({
                "sheetId": p.and_then(|x| x.get("sheetId")).cloned().unwrap_or(json!(0)),
                "title": val_or_empty_s(p.and_then(|x| x.get("title"))),
            }));
        }
        Ok(json!({
            "spreadsheetId": id,
            "spreadsheetUrl": match data.get("spreadsheetUrl") {
                None | Some(Value::Null) => json!(format!("https://docs.google.com/spreadsheets/d/{id}")),
                Some(Value::String(s)) if s.is_empty() => json!(format!("https://docs.google.com/spreadsheets/d/{id}")),
                Some(v) => v.clone(),
            },
            "sheets": sheets,
        }))
    })
}

fn run_gsheets_get_values<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GSHEETS_VENDOR, "GSheetsGetValuesComponent", &["spreadsheets.readonly"]).await?;
        let ssid = g_seg_rfc(GSHEETS_VENDOR, "spreadsheetId", req_str_input(ctx, "spreadsheetId"))?;
        let range = encode_sheets_range(req_str_input(ctx, "range"))?;
        let md = opt_nonempty_str(ctx, "majorDimension").unwrap_or("ROWS");
        let vro = opt_nonempty_str(ctx, "valueRenderOption").unwrap_or("FORMATTED_VALUE");
        let url = format!(
            "{GSHEETS_BASE}/spreadsheets/{ssid}/values/{range}?majorDimension={}&valueRenderOption={}",
            encode_uri_component(md),
            encode_uri_component(vro)
        );
        let data = google_json_req(ctx, GSHEETS_VENDOR, GSHEETS_DISPLAY, &auth, "GET", &url, HashMap::new(), None, true).await?;
        let values = g_list_or_left_out(
            GSHEETS_VENDOR,
            GSHEETS_DISPLAY,
            &data,
            "values",
            &["range", "majorDimension"],
            false,
        )?
        .clone();
        Ok(json!({
            "values": values,
            "range": match prop(&data, "range") {
                None => json!(""),
                Some(v) => v.clone(),
            },
            "majorDimension": data.get("majorDimension").and_then(Value::as_str).unwrap_or(md),
        }))
    })
}

fn run_gsheets_list_sheets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GSHEETS_VENDOR, "GSheetsListSheetsComponent", &["spreadsheets.readonly"]).await?;
        let ssid = path_seg(GSHEETS_VENDOR, "spreadsheetId", req_str_input(ctx, "spreadsheetId"))?;
        let url = format!("{GSHEETS_BASE}/spreadsheets/{ssid}?fields=sheets.properties");
        let data = google_json_req(ctx, GSHEETS_VENDOR, GSHEETS_DISPLAY, &auth, "GET", &url, HashMap::new(), None, true).await?;
        let sheets_arr = match data.get("sheets") {
            Some(Value::Array(a)) => a.as_slice(),
            Some(Value::Null) => &[],
            _ => return Err(unreadable_answer(GSHEETS_VENDOR, GSHEETS_DISPLAY, false, false)),
        };
        let sheets: Vec<Value> = sheets_arr
            .iter()
            .map(|s| {
                let p = prop(s, "properties");
                let gp = p.and_then(|x| prop(x, "gridProperties"));
                json!({
                    "sheetId": p.and_then(|x| x.get("sheetId")).cloned().unwrap_or(json!(0)),
                    "title": g_str(p.and_then(|x| x.get("title"))),
                    "index": p.and_then(|x| x.get("index")).cloned().unwrap_or(json!(0)),
                    "sheetType": p.and_then(|x| x.get("sheetType")).and_then(Value::as_str).unwrap_or("GRID"),
                    "rowCount": gp.and_then(|g| g.get("rowCount")).cloned().unwrap_or(json!(0)),
                    "columnCount": gp.and_then(|g| g.get("columnCount")).cloned().unwrap_or(json!(0)),
                })
            })
            .collect();
        Ok(json!({ "sheets": sheets }))
    })
}

fn run_gsheets_update<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GSHEETS_VENDOR, "GSheetsUpdateValuesComponent", &["spreadsheets"]).await?;
        let ssid = g_seg_rfc(GSHEETS_VENDOR, "spreadsheetId", req_str_input(ctx, "spreadsheetId"))?;
        let range = encode_sheets_range(req_str_input(ctx, "range"))?;
        let vio = opt_nonempty_str(ctx, "valueInputOption").unwrap_or("RAW");
        let vals = ctx.inputs.get("values").cloned().unwrap_or_else(|| json!([]));
        let url = format!(
            "{GSHEETS_BASE}/spreadsheets/{ssid}/values/{range}?valueInputOption={}",
            encode_uri_component(vio)
        );
        let data = google_json_req(
            ctx,
            GSHEETS_VENDOR,
            GSHEETS_DISPLAY,
            &auth,
            "PUT",
            &url,
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&json!({ "values": vals })).unwrap())),
            true,
        )
        .await?;
        let _ = crate::connectors::groups::g2::common::written_id(GSHEETS_VENDOR, GSHEETS_DISPLAY, data.get("spreadsheetId"))?;
        let updated_range = data
            .get("updatedRange")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(req_str_input(ctx, "range")));
        Ok(json!({
            "updatedRange": updated_range,
            "updatedRows": data.get("updatedRows").filter(|v| !v.is_null()).cloned().unwrap_or(json!(0)),
            "updatedColumns": data.get("updatedColumns").filter(|v| !v.is_null()).cloned().unwrap_or(json!(0)),
            "updatedCells": data.get("updatedCells").filter(|v| !v.is_null()).cloned().unwrap_or(json!(0)),
        }))
    })
}

fn run_gslides_add_slide<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GSLIDES_VENDOR, "GSlidesAddSlideComponent", &["presentations"]).await?;
        let raw_pid = crate::connectors::helpers::assert_plain_path_segment(GSLIDES_VENDOR, "presentationId", req_str_input(ctx, "presentationId"), false)?;
        let pid = encode_uri_component_rfc3986(raw_pid);
        let layout = opt_nonempty_str(ctx, "layout").unwrap_or("BLANK");
        let mut create = Map::new();
        create.insert(
            "slideLayoutReference".to_string(),
            json!({ "predefinedLayout": layout }),
        );
        if let Some(idx) = opt_i64_input(ctx, "insertionIndex") {
            create.insert("insertionIndex".to_string(), json!(idx));
        }
        let body = json!({ "requests": [{ "createSlide": Value::Object(create) }] });
        let data = google_json_req(
            ctx,
            GSLIDES_VENDOR,
            GSLIDES_DISPLAY,
            &auth,
            "POST",
            &format!("{GSLIDES_BASE}/presentations/{pid}:batchUpdate"),
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&body).unwrap())),
            true,
        )
        .await?;
        let slide_id = data
            .get("replies")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|r| prop(r, "createSlide"))
            .and_then(|c| c.get("objectId"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if slide_id.is_empty() {
            return Err(unreadable_answer(GSLIDES_VENDOR, GSLIDES_DISPLAY, true, false));
        }
        Ok(json!({
            "slideObjectId": slide_id,
            "presentationId": req_str_input(ctx, "presentationId"),
        }))
    })
}

fn run_gslides_create<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GSLIDES_VENDOR, "GSlidesCreatePresentationComponent", &["presentations"]).await?;
        let body = json!({ "title": req_str_input(ctx, "title") });
        let data = google_json_req(
            ctx,
            GSLIDES_VENDOR,
            GSLIDES_DISPLAY,
            &auth,
            "POST",
            &format!("{GSLIDES_BASE}/presentations"),
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&body).unwrap())),
            true,
        )
        .await?;
        let id = g_written_id(GSLIDES_VENDOR, GSLIDES_DISPLAY, data.get("presentationId"))?;
        let title_out = match prop(&data, "title") {
            None | Some(Value::Null) => json!(""),
            Some(v) => v.clone(),
        };
        Ok(json!({
            "presentationId": id,
            "title": title_out,
            "presentationUrl": format!("https://docs.google.com/presentation/d/{id}/edit"),
        }))
    })
}

fn run_gslides_get<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GSLIDES_VENDOR, "GSlidesGetPresentationComponent", &["presentations.readonly"]).await?;
        let raw_pid = crate::connectors::helpers::assert_plain_path_segment(GSLIDES_VENDOR, "presentationId", req_str_input(ctx, "presentationId"), false)?;
        let pid = encode_uri_component_rfc3986(raw_pid);
        let data = google_json_req(
            ctx,
            GSLIDES_VENDOR,
            GSLIDES_DISPLAY,
            &auth,
            "GET",
            &format!("{GSLIDES_BASE}/presentations/{pid}"),
            HashMap::new(),
            None,
            true,
        )
        .await?;
        let pres_id = g_str(prop(&data, "presentationId"));
        if pres_id.is_empty() {
            return Err(unreadable_answer(GSLIDES_VENDOR, GSLIDES_DISPLAY, false, false));
        }
        let slides = match data.get("slides") {
            Some(Value::Array(a)) => {
                let mut out = Vec::with_capacity(a.len());
                for s in a {
                    if s.is_null() {
                        return Err(unreadable_answer(GSLIDES_VENDOR, GSLIDES_DISPLAY, false, false));
                    }
                    out.push(json!({
                        "objectId": val_or_empty_s(prop(s, "objectId")),
                        "pageType": match s.get("pageType") {
                            None | Some(Value::Null) => json!("SLIDE"),
                            Some(v) => v.clone(),
                        },
                    }));
                }
                out
            }
            None | Some(Value::Null) => Vec::new(),
            _ => return Err(unreadable_answer(GSLIDES_VENDOR, GSLIDES_DISPLAY, false, false)),
        };
        let count = slides.len();
        let title_out = match prop(&data, "title") {
            None | Some(Value::Null) => json!(""),
            Some(v) => v.clone(),
        };
        Ok(json!({
            "presentation": {
                "presentationId": pres_id,
                "title": title_out,
                "slideCount": count,
                "slides": slides,
                "locale": g_str(prop(&data, "locale")),
                "revisionId": g_str(prop(&data, "revisionId")),
            }
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("google.gdocs_append_text", 1, RepeatSafety::Unsafe, run_gdocs_append_text),
        action_entry("google.gdocs_create_document", 1, RepeatSafety::Unsafe, run_gdocs_create),
        action_entry("google.gdocs_get_document", 2, RepeatSafety::ReadOnly, run_gdocs_get),
        action_entry("google.gsheets_append_values", 3, RepeatSafety::Unsafe, run_gsheets_append),
        action_entry("google.gsheets_clear_values", 1, RepeatSafety::Idempotent, run_gsheets_clear),
        action_entry("google.gsheets_create_spreadsheet", 1, RepeatSafety::Unsafe, run_gsheets_create),
        action_entry("google.gsheets_get_values", 2, RepeatSafety::ReadOnly, run_gsheets_get_values),
        action_entry("google.gsheets_list_sheets", 1, RepeatSafety::ReadOnly, run_gsheets_list_sheets),
        action_entry("google.gsheets_update_values", 3, RepeatSafety::Idempotent, run_gsheets_update),
        action_entry("google.gslides_add_slide", 1, RepeatSafety::Unsafe, run_gslides_add_slide),
        action_entry("google.gslides_create_presentation", 1, RepeatSafety::Unsafe, run_gslides_create),
        action_entry("google.gslides_get_presentation", 1, RepeatSafety::ReadOnly, run_gslides_get),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested_toc(depth: usize, text: &str) -> Value {
        let mut cur = json!([{ "paragraph": { "elements": [{ "textRun": { "content": text } }] } }]);
        for _ in 0..depth {
            cur = json!([{ "tableOfContents": { "content": cur } }]);
        }
        cur
    }

    fn nested_tabs(depth: usize, text: &str) -> Value {
        let mut cur = json!([{
            "documentTab": { "body": { "content": [{ "paragraph": { "elements": [{ "textRun": { "content": text } }] } }] } }
        }]);
        for _ in 0..depth {
            cur = json!([{ "childTabs": cur }]);
        }
        cur
    }

    #[test]
    fn gdocs_text_of_formats_table_and_handles_100_vs_129() {
        let table = json!([{
            "table": {
                "tableRows": [
                    { "tableCells": [
                        { "content": [{ "paragraph": { "elements": [{ "textRun": { "content": "a\n" } }] } }] },
                        { "content": [{ "paragraph": { "elements": [{ "textRun": { "content": "b\n" } }] } }] }
                    ]},
                    { "tableCells": [
                        { "content": [{ "paragraph": { "elements": [{ "textRun": { "content": "c\n" } }] } }] },
                        { "content": [{ "paragraph": { "elements": [{ "textRun": { "content": "d\n" } }] } }] }
                    ]}
                ]
            }
        }]);
        assert_eq!(text_of(Some(&table)).unwrap(), "a\tb\nc\td\n");

        let ok = nested_toc(100, "DEEPVALUE");
        assert_eq!(text_of(Some(&ok)).unwrap(), "DEEPVALUE");

        let over = nested_toc(129, "DEEPVALUE");
        assert!(text_of(Some(&over)).is_err());
    }

    #[test]
    fn gdocs_tabs_text_handles_100_and_errors_over_128() {
        let ok = nested_tabs(100, "DEEPVALUE");
        assert_eq!(tabs_text(Some(&ok)).unwrap(), "DEEPVALUE");

        let over = nested_tabs(129, "DEEPVALUE");
        assert!(tabs_text(Some(&over)).is_err());
    }
}
