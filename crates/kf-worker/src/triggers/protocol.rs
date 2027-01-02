//! The frames between svc and this process, as in the Node runner: JSON texts, and one binary frame for each large body.

use kf_engine::triggers::{Rejection, TriggerError, TriggerMessage};
use serde::Deserialize;
use serde_json::{json, Map, Value};

/// Up to this many characters a body goes along with its message. svc asks for a larger one once it has the memory for its `cost`.
pub const INLINE_BODY_CHARS: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", rename_all_fields = "camelCase")]
pub enum ClientFrame {
    StartPoll {
        trigger: Trigger,
        #[serde(default)]
        creds: Value,
        cursor: Option<String>,
        #[serde(default)]
        receive_for_ms: f64,
        #[serde(default)]
        one_at_a_time: bool,
        max_wait_seconds: Option<f64>,
    },
    StartStream {
        trigger: Trigger,
        #[serde(default)]
        creds: Value,
        #[serde(default)]
        has_on_refused: bool,
    },
    Ack {
        call_id: String,
    },
    Nack {
        call_id: String,
        #[serde(default)]
        error: AnswerError,
    },
    BodyReq {
        call_id: String,
    },
    DeliveryLimitReq {
        req_id: Value,
        call_id: String,
    },
    Abort,
    StopStream,
}

/// The types of the frames above, to tell an unknown one from one with wrong fields.
pub const CLIENT_FRAMES: [&str; 8] = ["start_poll", "start_stream", "ack", "nack", "body_req", "delivery_limit_req", "abort", "stop_stream"];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Trigger {
    pub vendor: String,
    pub component_name: String,
    #[serde(default)]
    pub config: Map<String, Value>,
}

impl Trigger {
    pub fn key(&self) -> String {
        format!("{}.{}", self.vendor, self.component_name)
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AnswerError {
    message: String,
    code: Value,
    stop_batch: Value,
}

impl From<AnswerError> for Rejection {
    fn from(error: AnswerError) -> Self {
        match error.code.as_str() {
            Some("MESSAGE_REFUSED") => Self::Refused(error.message),
            Some("NO_TURN") => Self::NoTurn,
            _ if error.stop_batch == true => Self::StopBatch,
            _ => Self::Failed(error.message),
        }
    }
}

/// What goes along with a message, and the text of its body if that waits for a `body_req`.
pub fn message_of(message: TriggerMessage) -> (Value, Option<String>) {
    let mut frame = json!({ "id": message.id });
    let mut later = None;
    if let Some(body) = message.body {
        frame["body"] = json!({ "bytes": body.text.len(), "cost": body.cost });
        // Its characters are not more than its bytes.
        if body.text.len() <= INLINE_BODY_CHARS || body.text.encode_utf16().count() <= INLINE_BODY_CHARS {
            frame["body"]["text"] = Value::String(body.text);
        } else {
            later = Some(body.text);
        }
    }
    frame["metadata"] = Value::Object(message.metadata);
    if let Some(deliveries) = message.deliveries {
        frame["deliveries"] = number(deliveries);
    }
    if message.delivery_limit.is_some() {
        frame["hasDeliveryLimit"] = Value::Bool(true);
    }
    (frame, later)
}

/// `null`: the source does not say.
pub fn delivery_limit_of(limit: Option<f64>) -> Value {
    match limit {
        Some(f64::INFINITY) => json!("infinity"),
        Some(limit) => number(limit),
        None => Value::Null,
    }
}

/// A whole number without `.0`, as JavaScript writes it.
fn number(number: f64) -> Value {
    if number.fract() == 0.0 && number.abs() < 9e15 { json!(number as i64) } else { json!(number) }
}

pub fn error_of(error: &TriggerError) -> Value {
    const MAX_MESSAGE_CHARS: usize = 2_000;
    let message: String = error.message.chars().take(MAX_MESSAGE_CHARS).collect();
    let mut frame = json!({ "message": message, "name": error.name });
    if let Some(code) = &error.code {
        frame["code"] = json!(code);
    }
    if let Some(retryable) = error.retryable {
        frame["retryable"] = json!(retryable);
    }
    frame
}
