//! Group G5: Google Calendar (5), Google Chat (3), and Google Contacts (3) — 11 actions.

use std::collections::HashMap;

use bytes::Bytes;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, opt_i64_input, opt_nonempty_str, opt_truthy_str, path_seg, req_str_input,
    unreadable_answer,
};
use crate::connectors::groups::g5::common::{
    g_list_or_left_out, g_str, g_written_id, google_json_req, resolve_google_oauth, str_or_csv_list,
};
use crate::connectors::idempotency::{idempotency_key_base32hex, run_idempotency_key};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{encode_uri_component, encode_uri_component_rfc3986};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const GCAL_VENDOR: &str = "gcal";
const GCAL_DISPLAY: &str = "Google Calendar";
const GCAL_BASE: &str = "https://www.googleapis.com/calendar/v3";

const GCHAT_VENDOR: &str = "gchat";
const GCHAT_DISPLAY: &str = "Google Chat";
const GCHAT_BASE: &str = "https://chat.googleapis.com/v1";

const GCONTACTS_VENDOR: &str = "gcontacts";
const GCONTACTS_DISPLAY: &str = "Google Contacts";
const GCONTACTS_BASE: &str = "https://people.googleapis.com/v1";

fn idem_b32(ctx: &ConnectorContext<'_>, len: usize) -> String {
    let key = run_idempotency_key(&ctx.idempotency_context());
    idempotency_key_base32hex(&key, len)
}

fn g_path_seg(vendor: &str, name: &str, value: &str) -> Result<String, crate::connectors::helpers::ConnectorError> {
    if value == "." || value == ".." || value.eq_ignore_ascii_case("%2e") || value.eq_ignore_ascii_case("%2e%2e") {
        return Err(crate::connectors::helpers::ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("Invalid value {value} for {name}"),
        ));
    }
    if value.is_empty() {
        return Err(crate::connectors::helpers::ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            vendor,
            format!("{name} must not be empty; no request was sent"),
        ));
    }
    Ok(encode_uri_component_rfc3986(value))
}

fn val_or_empty(v: Option<&Value>) -> Value {
    match v {
        None | Some(Value::Null) => json!(""),
        Some(x) => x.clone(),
    }
}

fn normalize_cal_event(ev: &Value) -> Result<Value, crate::connectors::helpers::ConnectorError> {
    if ev.is_null() {
        return Err(unreadable_answer(GCAL_VENDOR, GCAL_DISPLAY, false, false));
    }
    let start = prop(ev, "start")
        .and_then(|s| s.get("dateTime").or_else(|| s.get("date")))
        .cloned()
        .unwrap_or_else(|| json!(""));
    let start = if start.is_null() { json!("") } else { start };
    let end = prop(ev, "end")
        .and_then(|s| s.get("dateTime").or_else(|| s.get("date")))
        .cloned()
        .unwrap_or_else(|| json!(""));
    let end = if end.is_null() { json!("") } else { end };
    let org = prop(ev, "organizer")
        .and_then(|o| o.get("email"))
        .cloned()
        .unwrap_or_else(|| json!(""));
    let org = if org.is_null() { json!("") } else { org };
    let attendees: Vec<Value> = ev
        .get("attendees")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|x| {
                    json!({
                        "email": val_or_empty(prop(x, "email")),
                        "responseStatus": val_or_empty(prop(x, "responseStatus")),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({
        "eventId": val_or_empty(prop(ev, "id")),
        "summary": val_or_empty(prop(ev, "summary")),
        "description": val_or_empty(prop(ev, "description")),
        "location": val_or_empty(prop(ev, "location")),
        "htmlLink": val_or_empty(prop(ev, "htmlLink")),
        "start": start,
        "end": end,
        "status": val_or_empty(prop(ev, "status")),
        "organizer": org,
        "attendees": attendees,
        "created": val_or_empty(prop(ev, "created")),
        "updated": val_or_empty(prop(ev, "updated")),
    }))
}

fn run_gcal_create<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GCAL_VENDOR, "GCalCreateEventComponent", &["calendar.events"]).await?;
        let cal = opt_nonempty_str(ctx, "calendarId").unwrap_or("primary");
        let cal_seg = path_seg(GCAL_VENDOR, "calendarId", cal)?;
        let send_updates = opt_nonempty_str(ctx, "sendUpdates").unwrap_or("all");
        let tz = opt_nonempty_str(ctx, "timeZone");
        let mut start_obj = Map::new();
        start_obj.insert("dateTime".to_string(), json!(req_str_input(ctx, "startDateTime")));
        let mut end_obj = Map::new();
        end_obj.insert("dateTime".to_string(), json!(req_str_input(ctx, "endDateTime")));
        if let Some(t) = tz {
            start_obj.insert("timeZone".to_string(), json!(t));
            end_obj.insert("timeZone".to_string(), json!(t));
        }
        let evt_id = idem_b32(ctx, 26);
        let mut body = Map::new();
        body.insert("id".to_string(), json!(evt_id));
        body.insert("summary".to_string(), json!(req_str_input(ctx, "summary")));
        if let Some(d) = opt_nonempty_str(ctx, "description") {
            body.insert("description".to_string(), json!(d));
        }
        if let Some(l) = opt_nonempty_str(ctx, "location") {
            body.insert("location".to_string(), json!(l));
        }
        body.insert("start".to_string(), Value::Object(start_obj));
        body.insert("end".to_string(), Value::Object(end_obj));
        let att = str_or_csv_list(ctx, "attendees");
        if !att.is_empty() {
            body.insert(
                "attendees".to_string(),
                Value::Array(att.into_iter().map(|e| json!({ "email": e })).collect()),
            );
        }
        let url = format!("{GCAL_BASE}/calendars/{cal_seg}/events?sendUpdates={}", encode_uri_component(send_updates));
        let data = match google_json_req(
            ctx,
            GCAL_VENDOR,
            GCAL_DISPLAY,
            &auth,
            "POST",
            &url,
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())),
            true,
        )
        .await
        {
            Ok(v) => v,
            Err(e) if e.status == Some(409) => {
                google_json_req(
                    ctx,
                    GCAL_VENDOR,
                    GCAL_DISPLAY,
                    &auth,
                    "GET",
                    &format!("{GCAL_BASE}/calendars/{cal_seg}/events/{evt_id}"),
                    HashMap::new(),
                    None,
                    true,
                )
                .await?
            }
            Err(e) => return Err(e),
        };
        let id = g_written_id(GCAL_VENDOR, GCAL_DISPLAY, data.get("id"))?;
        Ok(json!({ "eventId": id, "htmlLink": val_or_empty(prop(&data, "htmlLink")) }))
    })
}

fn run_gcal_delete<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GCAL_VENDOR, "GCalDeleteEventComponent", &["calendar.events"]).await?;
        let cal_seg = g_path_seg(GCAL_VENDOR, "calendarId", opt_truthy_str(ctx, "calendarId").unwrap_or("primary"))?;
        let eid = encode_uri_component_rfc3986(crate::connectors::helpers::assert_path_segment(GCAL_VENDOR, "eventId", req_str_input(ctx, "eventId"))?);
        google_json_req(
            ctx,
            GCAL_VENDOR,
            GCAL_DISPLAY,
            &auth,
            "DELETE",
            &format!("{GCAL_BASE}/calendars/{cal_seg}/events/{eid}"),
            HashMap::new(),
            None,
            true,
        )
        .await?;
        Ok(json!({ "success": true }))
    })
}

fn run_gcal_get<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GCAL_VENDOR, "GCalGetEventComponent", &["calendar.events.readonly"]).await?;
        let cal_seg = g_path_seg(GCAL_VENDOR, "calendarId", opt_truthy_str(ctx, "calendarId").unwrap_or("primary"))?;
        let eid = encode_uri_component_rfc3986(crate::connectors::helpers::assert_path_segment(GCAL_VENDOR, "eventId", req_str_input(ctx, "eventId"))?);
        let data = google_json_req(
            ctx,
            GCAL_VENDOR,
            GCAL_DISPLAY,
            &auth,
            "GET",
            &format!("{GCAL_BASE}/calendars/{cal_seg}/events/{eid}"),
            HashMap::new(),
            None,
            true,
        )
        .await?;
        if g_str(prop(&data, "id")).is_empty() {
            return Err(unreadable_answer(GCAL_VENDOR, GCAL_DISPLAY, false, false));
        }
        normalize_cal_event(&data)
    })
}

fn run_gcal_list<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GCAL_VENDOR, "GCalListEventsComponent", &["calendar.events.readonly"]).await?;
        let cal_seg = g_path_seg(GCAL_VENDOR, "calendarId", opt_truthy_str(ctx, "calendarId").unwrap_or("primary"))?;
        let mr = opt_i64_input(ctx, "maxResults").unwrap_or(20);
        let mut qp = Vec::new();
        if let Some(tmin) = opt_truthy_str(ctx, "timeMin") {
            qp.push(format!("timeMin={}", encode_uri_component_rfc3986(tmin)));
        }
        if let Some(tmax) = opt_truthy_str(ctx, "timeMax") {
            qp.push(format!("timeMax={}", encode_uri_component_rfc3986(tmax)));
        }
        qp.push(format!("maxResults={mr}"));
        if let Some(q) = opt_truthy_str(ctx, "query") {
            qp.push(format!("q={}", encode_uri_component_rfc3986(q)));
        }
        if let Some(pt) = opt_truthy_str(ctx, "pageToken") {
            qp.push(format!("pageToken={}", encode_uri_component_rfc3986(pt)));
        }
        qp.push("singleEvents=true".to_string());
        qp.push("orderBy=startTime".to_string());
        let url = format!("{GCAL_BASE}/calendars/{cal_seg}/events?{}", qp.join("&"));
        let data = google_json_req(ctx, GCAL_VENDOR, GCAL_DISPLAY, &auth, "GET", &url, HashMap::new(), None, true).await?;
        let items = g_list_or_left_out(
            GCAL_VENDOR,
            GCAL_DISPLAY,
            &data,
            "items",
            &[
                "kind",
                "etag",
                "summary",
                "description",
                "updated",
                "timeZone",
                "accessRole",
                "defaultReminders",
                "nextPageToken",
                "nextSyncToken",
            ],
            false,
        )?;
        let mut events = Vec::with_capacity(items.len());
        for item in items {
            events.push(normalize_cal_event(item)?);
        }
        Ok(json!({ "events": events }))
    })
}

fn run_gcal_update<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GCAL_VENDOR, "GCalUpdateEventComponent", &["calendar.events"]).await?;
        let cal_seg = g_path_seg(GCAL_VENDOR, "calendarId", opt_truthy_str(ctx, "calendarId").unwrap_or("primary"))?;
        let eid = encode_uri_component_rfc3986(crate::connectors::helpers::assert_path_segment(GCAL_VENDOR, "eventId", req_str_input(ctx, "eventId"))?);
        let mut body = Map::new();
        if let Some(s) = opt_truthy_str(ctx, "summary") {
            body.insert("summary".to_string(), json!(s));
        }
        if let Some(d) = opt_truthy_str(ctx, "description") {
            body.insert("description".to_string(), json!(d));
        }
        if let Some(l) = opt_truthy_str(ctx, "location") {
            body.insert("location".to_string(), json!(l));
        }
        let tz = opt_truthy_str(ctx, "timeZone");
        if let Some(st) = opt_truthy_str(ctx, "startDateTime") {
            let mut s_obj = Map::new();
            s_obj.insert("dateTime".to_string(), json!(st));
            if let Some(t) = tz {
                s_obj.insert("timeZone".to_string(), json!(t));
            }
            body.insert("start".to_string(), Value::Object(s_obj));
        }
        if let Some(et) = opt_truthy_str(ctx, "endDateTime") {
            let mut e_obj = Map::new();
            e_obj.insert("dateTime".to_string(), json!(et));
            if let Some(t) = tz {
                e_obj.insert("timeZone".to_string(), json!(t));
            }
            body.insert("end".to_string(), Value::Object(e_obj));
        }
        let att = str_or_csv_list(ctx, "attendees");
        if !att.is_empty() {
            body.insert(
                "attendees".to_string(),
                Value::Array(att.into_iter().map(|e| json!({ "email": e })).collect()),
            );
        }
        let data = google_json_req(
            ctx,
            GCAL_VENDOR,
            GCAL_DISPLAY,
            &auth,
            "PATCH",
            &format!("{GCAL_BASE}/calendars/{cal_seg}/events/{eid}"),
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())),
            true,
        )
        .await?;
        let id = g_written_id(GCAL_VENDOR, GCAL_DISPLAY, data.get("id"))?;
        Ok(json!({ "eventId": id, "htmlLink": val_or_empty(prop(&data, "htmlLink")) }))
    })
}

fn encode_resource_path(raw: &str, vendor: &str, field: &str) -> Result<String, crate::connectors::helpers::ConnectorError> {
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            return Err(crate::connectors::helpers::ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                vendor,
                format!("{field} must not have an empty part between slashes; no request was sent"),
            ));
        }
        let low = seg.to_ascii_lowercase();
        if matches!(low.as_str(), "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e.") {
            return Err(crate::connectors::helpers::ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                vendor,
                format!("{field} must not have \".\" or \"..\" as a part of the path; no request was sent"),
            ));
        }
        let checked = crate::connectors::helpers::assert_path_segment(vendor, field, seg)?;
        parts.push(encode_uri_component_rfc3986(checked));
    }
    Ok(parts.join("/"))
}

fn validate_gchat_time(field: &str, value: &str) -> Result<String, crate::connectors::helpers::ConnectorError> {
    use regex::Regex;
    use std::sync::OnceLock;
    static TIME_RE: OnceLock<Regex> = OnceLock::new();
    let re = TIME_RE.get_or_init(|| {
        Regex::new(r"(?i)^(\d{4}-\d{2}-\d{2})(?:(t\d{2}:\d{2})(:\d{2}(?:\.\d{1,9})?)?(z|[+-]\d{2}:?\d{2}))?$").unwrap()
    });
    let trimmed = crate::input_schema::js_trim(value);
    let bad = || {
        crate::connectors::helpers::ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            GCHAT_VENDOR,
            format!("{field} is not a time. Enter one like 2026-06-01T10:00:00Z."),
        )
    };
    let Some(caps) = re.captures(trimmed) else {
        return Err(bad());
    };
    let date = caps.get(1).unwrap().as_str();
    let clock = caps.get(2).map(|m| m.as_str()).unwrap_or("T00:00");
    let secs = caps.get(3).map(|m| m.as_str()).unwrap_or(":00");
    let zone_raw = caps.get(4).map(|m| m.as_str()).unwrap_or("Z");
    let zone = if zone_raw.eq_ignore_ascii_case("z") || zone_raw.contains(':') {
        zone_raw.to_string()
    } else if zone_raw.len() == 5 {
        if let (Some(h), Some(m)) = (zone_raw.get(..3), zone_raw.get(3..)) {
            format!("{h}:{m}")
        } else {
            zone_raw.to_string()
        }
    } else {
        zone_raw.to_string()
    };
    let text = format!("{date}{clock}{secs}{zone}").to_ascii_uppercase();
    if chrono::DateTime::parse_from_rfc3339(&text).is_err() {
        return Err(bad());
    }
    Ok(format!("\"{text}\""))
}

fn run_gchat_create_message<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GCHAT_VENDOR, "GChatCreateMessageComponent", &["chat.messages.create"]).await?;
        let space_raw = req_str_input(ctx, "spaceName");
        if crate::input_schema::js_trim(space_raw).is_empty() {
            return Err(crate::connectors::helpers::ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                GCHAT_VENDOR,
                "spaceName must not be empty; no request was sent",
            ));
        }
        let space = encode_resource_path(space_raw, GCHAT_VENDOR, "spaceName")?;
        let msg_id = format!("client-{}", idem_b32(ctx, 26));
        let url = format!("{GCHAT_BASE}/{space}/messages?messageId={msg_id}");
        let body = json!({ "text": req_str_input(ctx, "text") });
        let data = match google_json_req(
            ctx,
            GCHAT_VENDOR,
            GCHAT_DISPLAY,
            &auth,
            "POST",
            &url,
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&body).unwrap())),
            true,
        )
        .await
        {
            Ok(v) => v,
            Err(e) if e.status == Some(409) => {
                google_json_req(
                    ctx,
                    GCHAT_VENDOR,
                    GCHAT_DISPLAY,
                    &auth,
                    "GET",
                    &format!("{GCHAT_BASE}/{space}/messages/{msg_id}"),
                    HashMap::new(),
                    None,
                    true,
                )
                .await?
            }
            Err(e) => return Err(e),
        };
        let name = g_written_id(GCHAT_VENDOR, GCHAT_DISPLAY, data.get("name"))?;
        Ok(json!({
            "messageName": name,
            "createTime": val_or_empty(prop(&data, "createTime")),
            "text": val_or_empty(prop(&data, "text")),
        }))
    })
}

fn run_gchat_list_messages<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        use regex::Regex;
        use std::sync::OnceLock;
        static TN_RE: OnceLock<Regex> = OnceLock::new();
        let (_, auth) = resolve_google_oauth(ctx, GCHAT_VENDOR, "GChatListMessagesComponent", &["chat.messages.readonly"]).await?;
        let space_raw = req_str_input(ctx, "spaceName");
        if crate::input_schema::js_trim(space_raw).is_empty() {
            return Err(crate::connectors::helpers::ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                GCHAT_VENDOR,
                "spaceName must not be empty; no request was sent",
            ));
        }
        if let Some(tn) = opt_nonempty_str(ctx, "threadName") {
            let t = crate::input_schema::js_trim(tn);
            if !TN_RE.get_or_init(|| Regex::new(r"^spaces/[\w-]+/threads/[\w-]+$").unwrap()).is_match(t) {
                return Err(crate::connectors::helpers::ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    GCHAT_VENDOR,
                    "Thread Name must be like spaces/AAAA/threads/BBBB.",
                ));
            }
        }
        let mut filter_parts = Vec::new();
        if let Some(after) = opt_nonempty_str(ctx, "createdAfter") {
            filter_parts.push(format!("create_time > {}", validate_gchat_time("Created After", after)?));
        }
        if let Some(before) = opt_nonempty_str(ctx, "createdBefore") {
            filter_parts.push(format!("create_time < {}", validate_gchat_time("Created Before", before)?));
        }
        if let Some(tn) = opt_nonempty_str(ctx, "threadName") {
            filter_parts.push(format!("thread.name = {}", crate::input_schema::js_trim(tn)));
        }
        let space = encode_resource_path(space_raw, GCHAT_VENDOR, "spaceName")?;
        let ps = opt_i64_input(ctx, "pageSize").unwrap_or(25);
        let order_by = match opt_nonempty_str(ctx, "order") {
            Some("oldest") => "ASC",
            _ => "DESC",
        };
        let mut qp = vec![format!("pageSize={ps}")];
        if let Some(pt) = opt_truthy_str(ctx, "pageToken") {
            qp.push(format!("pageToken={}", encode_uri_component(pt)));
        }
        qp.push(format!("orderBy={order_by}"));
        if !filter_parts.is_empty() {
            qp.push(format!("filter={}", encode_uri_component(&filter_parts.join(" AND "))));
        }
        let url = format!("{GCHAT_BASE}/{space}/messages?{}", qp.join("&"));
        let data = google_json_req(ctx, GCHAT_VENDOR, GCHAT_DISPLAY, &auth, "GET", &url, HashMap::new(), None, true).await?;
        let raw_msgs = g_list_or_left_out(GCHAT_VENDOR, GCHAT_DISPLAY, &data, "messages", &["nextPageToken"], true)?;
        let mut msgs = Vec::with_capacity(raw_msgs.len());
        for m in raw_msgs {
            if m.is_null() {
                return Err(unreadable_answer(GCHAT_VENDOR, GCHAT_DISPLAY, false, false));
            }
            msgs.push(json!({
                "name": val_or_empty(prop(m, "name")),
                "text": val_or_empty(prop(m, "text")),
                "senderName": val_or_empty(prop(m, "sender").and_then(|s| s.get("name"))),
                "senderDisplayName": val_or_empty(prop(m, "sender").and_then(|s| s.get("displayName"))),
                "createTime": val_or_empty(prop(m, "createTime")),
                "threadName": val_or_empty(prop(m, "thread").and_then(|t| t.get("name"))),
            }));
        }
        let mut out = Map::new();
        out.insert("messages".to_string(), Value::Array(msgs));
        if let Some(npt) = data.get("nextPageToken").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            out.insert("nextPageToken".to_string(), json!(npt));
        }
        Ok(Value::Object(out))
    })
}

fn run_gchat_list_spaces<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GCHAT_VENDOR, "GChatListSpacesComponent", &["chat.spaces.readonly"]).await?;
        let ps = opt_i64_input(ctx, "pageSize").unwrap_or(100);
        let mut qp = vec![format!("pageSize={ps}")];
        if let Some(pt) = opt_truthy_str(ctx, "pageToken") {
            qp.push(format!("pageToken={}", encode_uri_component_rfc3986(pt)));
        }
        let url = format!("{GCHAT_BASE}/spaces?{}", qp.join("&"));
        let data = google_json_req(ctx, GCHAT_VENDOR, GCHAT_DISPLAY, &auth, "GET", &url, HashMap::new(), None, true).await?;
        let raw_spaces = g_list_or_left_out(GCHAT_VENDOR, GCHAT_DISPLAY, &data, "spaces", &["nextPageToken"], true)?;
        let mut spaces = Vec::with_capacity(raw_spaces.len());
        for s in raw_spaces {
            if s.is_null() {
                return Err(unreadable_answer(GCHAT_VENDOR, GCHAT_DISPLAY, false, false));
            }
            spaces.push(json!({
                "name": g_str(prop(s, "name")),
                "displayName": g_str(prop(s, "displayName")),
                "type": g_str(prop(s, "type")),
                "spaceType": g_str(prop(s, "spaceType")),
                "singleUserBotDm": s.get("singleUserBotDm").and_then(Value::as_bool).unwrap_or(false),
                "threaded": s.get("threaded").and_then(Value::as_bool).unwrap_or(false),
            }));
        }
        let mut out = Map::new();
        out.insert("spaces".to_string(), Value::Array(spaces));
        if let Some(npt) = data.get("nextPageToken").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            out.insert("nextPageToken".to_string(), json!(npt));
        }
        Ok(Value::Object(out))
    })
}

fn normalize_contact(p: &Value) -> Result<Value, crate::connectors::helpers::ConnectorError> {
    if p.is_null() {
        return Err(unreadable_answer(GCONTACTS_VENDOR, GCONTACTS_DISPLAY, false, false));
    }
    let n0 = p.get("names").and_then(Value::as_array).and_then(|a| a.first());
    let o0 = p.get("organizations").and_then(Value::as_array).and_then(|a| a.first());
    let mut emails = Vec::new();
    if let Some(arr) = p.get("emailAddresses").and_then(Value::as_array) {
        for e in arr {
            if e.is_null() {
                return Err(unreadable_answer(GCONTACTS_VENDOR, GCONTACTS_DISPLAY, false, false));
            }
            emails.push(json!({ "value": val_or_empty(prop(e, "value")) }));
        }
    }
    let mut phones = Vec::new();
    if let Some(arr) = p.get("phoneNumbers").and_then(Value::as_array) {
        for e in arr {
            if e.is_null() {
                return Err(unreadable_answer(GCONTACTS_VENDOR, GCONTACTS_DISPLAY, false, false));
            }
            phones.push(json!({ "value": val_or_empty(prop(e, "value")) }));
        }
    }
    Ok(json!({
        "resourceName": val_or_empty(prop(p, "resourceName")),
        "displayName": val_or_empty(n0.and_then(|n| n.get("displayName"))),
        "givenName": val_or_empty(n0.and_then(|n| n.get("givenName"))),
        "familyName": val_or_empty(n0.and_then(|n| n.get("familyName"))),
        "emails": emails,
        "phones": phones,
        "organization": val_or_empty(o0.and_then(|o| o.get("name"))),
        "jobTitle": val_or_empty(o0.and_then(|o| o.get("title"))),
        "addresses": [],
        "urls": [],
        "relations": [],
        "birthday": "",
        "biography": "",
    }))
}

fn run_gcontacts_create<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GCONTACTS_VENDOR, "GContactsCreateContactComponent", &["contacts"]).await?;
        let mut name_obj = Map::new();
        name_obj.insert("givenName".to_string(), json!(req_str_input(ctx, "givenName")));
        if let Some(f) = opt_nonempty_str(ctx, "familyName") {
            name_obj.insert("familyName".to_string(), json!(f));
        }
        let mut body = Map::new();
        body.insert("names".to_string(), json!([Value::Object(name_obj)]));
        if let Some(e) = opt_truthy_str(ctx, "email") {
            body.insert("emailAddresses".to_string(), json!([{ "value": e }]));
        }
        if let Some(ph) = opt_nonempty_str(ctx, "phone") {
            body.insert("phoneNumbers".to_string(), json!([{ "value": ph }]));
        }
        if let Some(org) = opt_nonempty_str(ctx, "organization") {
            let mut o = Map::new();
            o.insert("name".to_string(), json!(org));
            if let Some(t) = opt_nonempty_str(ctx, "jobTitle") {
                o.insert("title".to_string(), json!(t));
            }
            body.insert("organizations".to_string(), json!([Value::Object(o)]));
        }
        let data = google_json_req(
            ctx,
            GCONTACTS_VENDOR,
            GCONTACTS_DISPLAY,
            &auth,
            "POST",
            &format!("{GCONTACTS_BASE}/people:createContact"),
            HashMap::new(),
            Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())),
            true,
        )
        .await?;
        let rn_ok = match data.get("resourceName") {
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Number(n)) => n.as_f64().is_some_and(f64::is_finite),
            _ => false,
        };
        if !rn_ok {
            return Err(unreadable_answer(GCONTACTS_VENDOR, GCONTACTS_DISPLAY, true, false));
        }
        Ok(json!({ "contact": normalize_contact(&data)? }))
    })
}

fn run_gcontacts_get<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GCONTACTS_VENDOR, "GContactsGetContactComponent", &["contacts.readonly"]).await?;
        let rn = encode_resource_path(req_str_input(ctx, "resourceName"), GCONTACTS_VENDOR, "resourceName")?;
        let pf = opt_nonempty_str(ctx, "personFields")
            .unwrap_or("names,emailAddresses,phoneNumbers,organizations,addresses");
        let url = format!("{GCONTACTS_BASE}/{rn}?personFields={}", encode_uri_component_rfc3986(pf));
        let data = google_json_req(ctx, GCONTACTS_VENDOR, GCONTACTS_DISPLAY, &auth, "GET", &url, HashMap::new(), None, true).await?;
        let rn_ok = match prop(&data, "resourceName") {
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Number(n)) => n.as_f64().is_some_and(f64::is_finite),
            _ => false,
        };
        if !rn_ok {
            return Err(unreadable_answer(GCONTACTS_VENDOR, GCONTACTS_DISPLAY, false, false));
        }
        Ok(json!({ "contact": normalize_contact(&data)? }))
    })
}

fn run_gcontacts_list<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (_, auth) = resolve_google_oauth(ctx, GCONTACTS_VENDOR, "GContactsListContactsComponent", &["contacts.readonly"]).await?;
        let ps = opt_i64_input(ctx, "pageSize").unwrap_or(100);
        let pf = opt_truthy_str(ctx, "personFields")
            .unwrap_or("names,emailAddresses,phoneNumbers,organizations,addresses");
        let mut qp = vec![
            format!("personFields={}", encode_uri_component_rfc3986(pf)),
            format!("pageSize={ps}"),
        ];
        if let Some(pt) = opt_truthy_str(ctx, "pageToken") {
            qp.push(format!("pageToken={}", encode_uri_component_rfc3986(pt)));
        }
        let url = format!("{GCONTACTS_BASE}/people/me/connections?{}", qp.join("&"));
        let data = google_json_req(ctx, GCONTACTS_VENDOR, GCONTACTS_DISPLAY, &auth, "GET", &url, HashMap::new(), None, true).await?;
        let raw_contacts = g_list_or_left_out(
            GCONTACTS_VENDOR,
            GCONTACTS_DISPLAY,
            &data,
            "connections",
            &["nextPageToken", "totalPeople", "totalItems", "nextSyncToken"],
            true,
        )?;
        let mut contacts = Vec::with_capacity(raw_contacts.len());
        for c in raw_contacts {
            contacts.push(normalize_contact(c)?);
        }
        let total = if contacts.is_empty() && matches!(data.get("connections"), None | Some(Value::Null)) {
            json!(0)
        } else {
            let cand = data.get("totalItems").or_else(|| data.get("totalPeople"));
            match cand {
                Some(Value::Number(n))
                    if n.as_f64().is_some_and(|f| f.is_finite() && f >= 0.0 && f.fract() == 0.0) =>
                {
                    Value::Number(n.clone())
                }
                _ => json!(contacts.len()),
            }
        };
        let mut out = Map::new();
        out.insert("contacts".to_string(), Value::Array(contacts));
        if let Some(npt) = data.get("nextPageToken").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            out.insert("nextPageToken".to_string(), json!(npt));
        }
        out.insert("totalItems".to_string(), total);
        Ok(Value::Object(out))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry("google.gcal_create_event", 3, RepeatSafety::Idempotent, run_gcal_create),
        action_entry("google.gcal_delete_event", 1, RepeatSafety::Idempotent, run_gcal_delete),
        action_entry("google.gcal_get_event", 1, RepeatSafety::ReadOnly, run_gcal_get),
        action_entry("google.gcal_list_events", 1, RepeatSafety::ReadOnly, run_gcal_list),
        action_entry("google.gcal_update_event", 2, RepeatSafety::Idempotent, run_gcal_update),
        action_entry("google.gchat_create_message", 1, RepeatSafety::Idempotent, run_gchat_create_message),
        action_entry("google.gchat_list_messages", 3, RepeatSafety::ReadOnly, run_gchat_list_messages),
        action_entry("google.gchat_list_spaces", 1, RepeatSafety::ReadOnly, run_gchat_list_spaces),
        action_entry("google.gcontacts_create_contact", 2, RepeatSafety::Unsafe, run_gcontacts_create),
        action_entry("google.gcontacts_get_contact", 2, RepeatSafety::ReadOnly, run_gcontacts_get),
        action_entry("google.gcontacts_list_contacts", 2, RepeatSafety::ReadOnly, run_gcontacts_list),
    ]
}
