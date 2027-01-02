//! Direct port of `@kineticflux/shared-dto/src/challenges/_eventFilters.ts`
//! and its dependency-free vendor event-type modules:
//! - `adp-event-types.ts`
//! - `gitlab-event-kinds.ts`
//! - `hubspot-event-types.ts`
//! - `monday-event-types.ts`
//!
//! Pure functions that must never panic on arbitrary external input.

use crate::components::triggers::EventFilterArgs;
use crate::connectors::object_access::{as_array, as_record, prop, str_val};
use serde_json::Value;

pub const MONDAY_STATUS_CHANGED: &str = "change_status_column_value";

const ADP_EVENT_TYPE_MAP: &[(&str, &[&str])] = &[
    ("New Hire", &["worker.hire", "worker.hire.eventNotify", "worker.hire.eventNotify.subscribe"]),
    ("Rehire", &["worker.rehire", "worker.rehire.eventNotify", "worker.rehire.eventNotify.subscribe"]),
    (
        "Retirement",
        &[
            "worker.workAssignment.retire",
            "worker.workAssignment.retire.eventNotify",
            "worker.workAssignment.retire.eventNotify.subscribe",
        ],
    ),
    ("Leave", &["worker.onLeave", "worker.onLeave.eventNotify", "worker.onLeave.eventNotify.subscribe"]),
    (
        "Hire Date Change",
        &[
            "worker.workerOriginalHireDate.change",
            "worker.workerOriginalHireDate.change.eventNotify",
            "worker.workerOriginalHireDate.change.eventNotify.subscribe",
            "worker-original-hire-date.change",
        ],
    ),
    ("Termination", &["worker.terminate", "worker.terminate.eventNotify", "worker.terminate.eventNotify.subscribe"]),
    (
        "Work Assignment Termination",
        &[
            "worker.workAssignment.terminate",
            "worker.workAssignment.terminate.eventNotify",
            "worker.workAssignment.terminate.eventNotify.subscribe",
        ],
    ),
    (
        "Leave Request",
        &[
            "worker.leave.absence.request",
            "worker.leave.absence.request.eventNotify",
            "worker.leave.absence.request.eventNotify.subscribe",
        ],
    ),
    (
        "Leave Return Request",
        &[
            "worker.leave.return.request",
            "worker.leave.return.request.eventNotify",
            "worker.leave.return.request.eventNotify.subscribe",
        ],
    ),
    ("Deceased", &["worker.deceased", "worker.deceased.eventNotify", "worker.deceased.eventNotify.subscribe"]),
];

fn adp_plain(id: &str) -> String {
    id.replace('-', "").to_ascii_lowercase()
}

pub fn friendly_name_for_adp_id(adp_event_id: &str) -> Option<&'static str> {
    if adp_event_id.is_empty() {
        return None;
    }
    let name = adp_plain(adp_event_id);
    for &(friendly, ids) in ADP_EVENT_TYPE_MAP {
        if ids.iter().any(|id| adp_plain(id) == name) {
            return Some(friendly);
        }
    }
    None
}

pub fn adp_first_event(payload: &Value) -> &Value {
    static EMPTY_OBJ: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    let empty = EMPTY_OBJ.get_or_init(|| Value::Object(serde_json::Map::new()));
    if !payload.is_object() {
        return empty;
    }
    // A webhook set up in ADP API Central has events in `message.events`.
    let events = prop(payload, "events")
        .filter(|v| !v.is_null())
        .or_else(|| prop(payload, "message").and_then(|m| prop(m, "events")));
    let Some(arr) = events.and_then(Value::as_array) else {
        return empty;
    };
    arr.first().filter(|v| v.is_object()).unwrap_or(empty)
}

pub fn adp_extract_event_id(payload: &Value) -> String {
    let ev = adp_first_event(payload);
    prop(ev, "eventNameCode")
        .and_then(|c| prop(c, "codeValue"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

pub fn adp_event_name(payload: &Value) -> Option<&'static str> {
    friendly_name_for_adp_id(&adp_extract_event_id(payload))
}

pub fn gitlab_event_kinds(selected: &[Value]) -> Vec<Value> {
    selected
        .iter()
        .map(|opt| match opt.as_str() {
            Some("job") => Value::String("build".to_string()),
            _ => opt.clone(),
        })
        .collect()
}

pub fn hubspot_event_type(event: &Value) -> String {
    let rec = as_record(event);
    let ev_type = str_val(rec.get("subscriptionType"), "");
    let obj_id = str_val(rec.get("objectTypeId"), "");
    let obj_name = match obj_id.as_str() {
        "0-1" => Some("contact"),
        "0-2" => Some("company"),
        "0-3" => Some("deal"),
        "0-5" => Some("ticket"),
        "0-7" => Some("product"),
        "0-8" => Some("line_item"),
        _ => None,
    };
    if let (Some(name), Some(rest)) = (obj_name, ev_type.strip_prefix("object.")) {
        format!("{name}.{rest}")
    } else {
        ev_type
    }
}

pub fn is_monday_status_change(payload: &Value) -> bool {
    let ev = prop(payload, "event").map(as_record);
    let Some(ev) = ev else {
        return false;
    };
    ev.get("type").and_then(Value::as_str) == Some("update_column_value")
        && ev.get("columnType").and_then(Value::as_str) == Some("color")
}

fn when_selected(names: Vec<String>, settings: &Value, input: &str) -> bool {
    let Some(selected) = prop(settings, input).and_then(Value::as_array) else {
        return true;
    };
    if selected.is_empty() {
        return true;
    }
    names
        .iter()
        .any(|name| selected.iter().any(|s| s.as_str() == Some(name.as_str())))
}

pub fn monday_event_names(raw: &Value) -> Vec<String> {
    let ev_type = prop(raw, "event")
        .and_then(|e| prop(e, "type"))
        .map(|v| str_val(Some(v), ""))
        .unwrap_or_default();
    let mut names = vec![ev_type];
    if is_monday_status_change(raw) {
        names.push(MONDAY_STATUS_CHANGED.to_string());
    }
    names
}

pub fn hubspot_event_names(raw: &Value) -> Vec<String> {
    if let Some(arr) = raw.as_array() {
        arr.iter().map(hubspot_event_type).collect()
    } else {
        vec![hubspot_event_type(raw)]
    }
}

pub fn whatsapp_event_names(raw: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for entry in as_array(prop(raw, "entry").unwrap_or(&Value::Null)) {
        for change in as_array(prop(entry, "changes").unwrap_or(&Value::Null)) {
            let value = prop(change, "value").unwrap_or(&Value::Null);
            for message in as_array(prop(value, "messages").unwrap_or(&Value::Null)) {
                out.push(format!("message.{}", str_val(prop(message, "type"), "")));
            }
            for status in as_array(prop(value, "statuses").unwrap_or(&Value::Null)) {
                out.push(format!("status.{}", str_val(prop(status, "status"), "")));
            }
        }
    }
    out
}

pub fn adp_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    let name = adp_event_name(args.raw)
        .map(str::to_string)
        .unwrap_or_else(|| adp_extract_event_id(args.raw));
    when_selected(vec![name], args.settings, "event_types")
}

pub fn calendly_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    when_selected(vec![str_val(prop(args.raw, "event"), "")], args.settings, "eventTypes")
}

pub fn clickup_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    when_selected(vec![str_val(prop(args.raw, "event"), "")], args.settings, "eventTypes")
}

pub fn gitlab_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    let Some(selected) = prop(args.settings, "eventTypes").and_then(Value::as_array) else {
        return true;
    };
    if selected.is_empty() {
        return true;
    }
    let kind = str_val(prop(args.raw, "object_kind"), "");
    gitlab_event_kinds(selected)
        .iter()
        .any(|k| k.as_str() == Some(kind.as_str()))
}

pub fn hubspot_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    when_selected(hubspot_event_names(args.raw), args.settings, "eventTypes")
}

pub fn intercom_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    when_selected(vec![str_val(prop(args.raw, "topic"), "")], args.settings, "eventTypes")
}

pub fn monday_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    when_selected(monday_event_names(args.raw), args.settings, "eventTypes")
}

pub fn notion_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    when_selected(vec![str_val(prop(args.raw, "type"), "")], args.settings, "eventTypes")
}

pub fn shopify_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    let topic = str_val(args.headers.get("x-shopify-topic"), "");
    when_selected(vec![topic], args.settings, "eventTypes")
}

pub fn stripe_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    // Note: in Node `stripe.stripe_events_trigger` is in `EVENT_NAMES` (not `EVENT_FILTERS`),
    // so `hasFilter` is false in G1 recordings. Exposed here for event-name lookup parity.
    when_selected(vec![str_val(prop(args.raw, "type"), "")], args.settings, "eventTypes")
}

pub fn whatsapp_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    when_selected(whatsapp_event_names(args.raw), args.settings, "eventTypes")
}

pub fn zoom_accepts_event(args: &EventFilterArgs<'_>) -> bool {
    if prop(args.raw, "event").and_then(Value::as_str) == Some("endpoint.url_validation") {
        return true;
    }
    when_selected(vec![str_val(prop(args.raw, "event"), "")], args.settings, "eventTypes")
}

/// Returns the event-filter function for triggers that declare `static acceptsEvent` in Node.
pub fn event_filter_for(component_id: &str) -> Option<fn(&EventFilterArgs<'_>) -> bool> {
    match component_id {
        "adp.adp_trigger" => Some(adp_accepts_event),
        "calendly.calendly_events_trigger" => Some(calendly_accepts_event),
        "clickup.clickup_events_trigger" => Some(clickup_accepts_event),
        "gitlab.gitlab_webhook_trigger" => Some(gitlab_accepts_event),
        "hubspot.hubspot_events_trigger" => Some(hubspot_accepts_event),
        "intercom.intercom_events_trigger" => Some(intercom_accepts_event),
        "monday.monday_webhook_trigger" => Some(monday_accepts_event),
        "notion.notion_webhook_trigger" => Some(notion_accepts_event),
        "shopify.shopify_events_trigger" => Some(shopify_accepts_event),
        "stripe.stripe_events_trigger" => Some(stripe_accepts_event),
        "whatsapp.whatsapp_messages_trigger" => Some(whatsapp_accepts_event),
        "zoom.zoom_events_trigger" => Some(zoom_accepts_event),
        _ => None,
    }
}
