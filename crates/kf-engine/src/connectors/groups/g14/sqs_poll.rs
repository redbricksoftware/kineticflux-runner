//! Trigger `sqs.sqs-receive-messages`: one poll of a queue.
//!
//! The first message is received alone, with a long wait, then as many at once as there is memory for. What has its run is deleted, what
//! nobody got to is given back at once, and every other message comes again after its lease, as often as the queue allows.

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use serde_json::{json, Map, Value};

use super::sqs::{ask, Asking, VENDOR};
use crate::connectors::check_context::CheckContext;
use crate::connectors::groups::g6b::mailchimp::md5_hex;
use crate::connectors::helpers::ConnectorError;
use crate::http_guard::{validate_and_pin_url, HttpGuardError, HttpGuardOptions};
use crate::triggers::deliver::{deliver, Lease, LeasedMessage, RawBody, LEASE_SECONDS, SETTLE_TIMEOUT};
use crate::triggers::{DeliveryLimit, NextCursor, PollOptions, TriggerCall, TriggerError, TriggerMessage};

/// SQS gives 1 to 10 at once.
const MAX_MESSAGES: usize = 10;
/// The longest that SQS allows. It saves requests to an empty queue.
const WAIT: Duration = Duration::from_secs(20);
/// For what comes after the first message. Not 0, because then SQS asks only some of its servers and can miss messages that wait.
const NEXT_WAIT_SECONDS: u64 = 1;
/// A message has 1 MiB at most. AWS does not say how it writes a text as JSON: each character can take three times its size there.
const MAX_BYTES_PER_MESSAGE: usize = 4 * 1024 * 1024;
/// How long the memory for several messages is kept for an answer that does not come.
const BATCH_TIMEOUT: Duration = Duration::from_secs(20);

struct Queue {
    creds: Value,
    http: HttpGuardOptions,
}

impl Queue {
    async fn ask(&self, http: HttpGuardOptions, action: &str, body: Value, how: Asking) -> Result<Value, ConnectorError> {
        ask(&CheckContext::new(VENDOR, "AWS_ACCESS_KEY", self.creds.clone(), http).step(), action, body, how).await
    }

    /// Not bound to the end of the poll: whatever a message has become, its queue must learn it.
    async fn settle(&self, action: &str, body: Value, writes: bool) -> Result<Value, ConnectorError> {
        let how = Asking { writes, attempts: 3, timeout_ms: SETTLE_TIMEOUT.as_millis() as u64 };
        tokio::time::timeout(SETTLE_TIMEOUT, self.ask(self.http.clone(), action, body, how))
            .await
            .unwrap_or_else(|_| Err(ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, format!("AWS SQS did not answer within {SETTLE_TIMEOUT:?}"))))
    }

    /// The `maxReceiveCount` of the queue. Reading it needs the right `sqs:GetQueueAttributes`.
    async fn delivery_limit(&self) -> Option<f64> {
        let answer = self.settle("GetQueueAttributes", json!({ "AttributeNames": ["RedrivePolicy"] }), false).await.ok()?;
        let Some(policy) = answer["Attributes"]["RedrivePolicy"].as_str().filter(|policy| !policy.is_empty()) else {
            return Some(f64::INFINITY);
        };
        let policy: Value = serde_json::from_str(policy).ok()?;
        let count = &policy["maxReceiveCount"];
        // AWS writes a number, and some of its tools a text.
        count.as_f64().or_else(|| count.as_str()?.trim().parse().ok()).filter(|count| *count != 0.0)
    }
}

pub async fn poll(call: &TriggerCall, options: &PollOptions) -> Result<NextCursor, TriggerError> {
    let creds = call.creds_of("sqsPollFunction", "AWS_ACCESS_KEY")?;
    let queue_url = creds["queueUrl"].as_str().unwrap_or("").to_string();
    check_address(&queue_url, &call.http).await?;
    let queue = Arc::new(Queue { creds, http: call.http.clone() });
    let limit: DeliveryLimit = {
        let queue = Arc::clone(&queue);
        async move { queue.delivery_limit().await }.boxed().shared()
    };

    // A FIFO queue gives several messages of a group at once. If the first failed, the others would have to be held, and each would
    // lose a delivery every time. One at a time, SQS itself holds the group back.
    let single = options.one_at_a_time || queue_url.ends_with(".fifo");
    let started = Instant::now();
    let mut received = 0;
    while received < MAX_MESSAGES && !call.is_cancelled() && (received == 0 || started.elapsed() < options.receive_for) {
        // Nothing is reserved for the first one: it can take 20 s to come, and the others would wait for nothing.
        let batch = (received > 0 && !single)
            .then(|| call.memory.room_for_batch(call.organization(), MAX_MESSAGES - received, |count| count * MAX_BYTES_PER_MESSAGE))
            .flatten();
        let (count, room) = batch.map_or((1, None), |(count, room)| (count, Some(room)));
        let wait_seconds = if received == 0 { options.max_wait.unwrap_or(WAIT).min(WAIT).as_secs() } else { NEXT_WAIT_SECONDS };
        let messages = match receive(call, &queue, count, wait_seconds).await {
            Ok(messages) => messages,
            // The time was up between two requests. The messages before are done.
            Err(_) if call.is_cancelled() && received > 0 => break,
            Err(error) => return Err(error.into()),
        };
        if messages.is_empty() {
            break;
        }
        received += messages.len();

        let leased = messages.into_iter().filter_map(|message| read_message(call, message, &limit)).collect();
        let settlement = deliver(call, leased, room).await;
        delete(call, &queue, &settlement.accepted).await;
        if !settlement.returned.is_empty() {
            give_back(call, &queue, &settlement.returned).await;
            break;
        }
    }
    Ok(None)
}

/// The address comes from the connection. This only gives a clear answer early: every request is checked again.
async fn check_address(queue_url: &str, http: &HttpGuardOptions) -> Result<(), TriggerError> {
    let origin = url::Url::parse(queue_url).map(|url| url.origin().ascii_serialization()).unwrap_or_default();
    if http.test_origin_rewrites.contains_key(&origin) {
        return Ok(());
    }
    match validate_and_pin_url(queue_url, http).await {
        Ok(_) => Ok(()),
        Err(HttpGuardError::InvalidUrl(_)) => Err(TriggerError::plain("queueUrl: not a valid URL")),
        Err(error @ HttpGuardError::InsecureHttp) => Err(TriggerError::plain(format!("queueUrl: {error}"))),
        Err(_) => Err(TriggerError::plain("queueUrl: host not allowed")),
    }
}

async fn receive(call: &TriggerCall, queue: &Queue, count: usize, wait_seconds: u64) -> Result<Vec<Value>, ConnectorError> {
    let http = HttpGuardOptions {
        cancel_rx: Some(call.cancel.clone()),
        max_response_bytes: count * MAX_BYTES_PER_MESSAGE,
        ..call.http.clone()
    };
    let body = json!({
        "MaxNumberOfMessages": count,
        "WaitTimeSeconds": wait_seconds,
        "VisibilityTimeout": LEASE_SECONDS,
        // The metadata of a message. Its own attributes are not asked for: nobody gets them.
        "AttributeNames": ["All"],
    });
    let how = Asking { writes: false, attempts: 3, timeout_ms: (wait_seconds + 10) * 1000 };
    let asked = queue.ask(http, "ReceiveMessage", body, how);
    let mut answer = if count > 1 {
        let late = || ConnectorError { retryable: true, ..ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, format!("AWS SQS did not answer within {BATCH_TIMEOUT:?}")) };
        tokio::time::timeout(BATCH_TIMEOUT, asked).await.map_err(|_| late())??
    } else {
        asked.await?
    };
    let Value::Array(messages) = answer["Messages"].take() else {
        return Ok(Vec::new());
    };
    let damaged: Vec<_> = messages
        .iter()
        .filter(|message| message["MD5OfBody"].as_str() != Some(md5_hex(message["Body"].as_str().unwrap_or("").as_bytes()).as_str()))
        .map(|message| message["MessageId"].as_str().unwrap_or(""))
        .collect();
    if !damaged.is_empty() {
        return Err(ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, format!("Invalid MD5 checksum on messages: {}", damaged.join(", "))));
    }
    Ok(messages)
}

fn read_message(call: &TriggerCall, mut message: Value, limit: &DeliveryLimit) -> Option<LeasedMessage> {
    let text = |name: &str| message[name].as_str().filter(|text| !text.is_empty()).map(str::to_string);
    // Without an id svc would not know the message again, and without a handle it can't be deleted. SQS always sends both.
    let (Some(id), Some(token)) = (text("MessageId"), text("ReceiptHandle")) else {
        call.dispatcher.warn("[sqs-receive-messages] skipped a message without MessageId or ReceiptHandle");
        return None;
    };
    let raw = match message["Body"].take() {
        Value::String(body) => RawBody::Text(body),
        _ => RawBody::Missing,
    };
    let metadata = match message["Attributes"].take() {
        Value::Object(attributes) => attributes.into_iter().filter(|(_, value)| value.is_string()).collect(),
        _ => Map::new(),
    };
    let deliveries = metadata.get("ApproximateReceiveCount").and_then(Value::as_str).and_then(|count| count.parse().ok()).filter(|count: &f64| *count > 0.0);
    let message = TriggerMessage { id, metadata, deliveries, delivery_limit: Some(limit.clone()), body: None };
    Some(LeasedMessage { message, raw, token, order_key: None })
}

/// The runs are there, so a message that could not be deleted costs only another delivery, which svc recognises.
async fn delete(call: &TriggerCall, queue: &Queue, accepted: &[Lease]) {
    if accepted.is_empty() {
        return;
    }
    let entries: Vec<_> = accepted.iter().map(|lease| json!({ "Id": lease.id, "ReceiptHandle": lease.token })).collect();
    match queue.settle("DeleteMessageBatch", json!({ "Entries": entries }), true).await {
        Ok(answer) => {
            // It answers 200 also when single messages were not deleted.
            let failed: Vec<_> = answer["Failed"].as_array().into_iter().flatten().map(|entry| {
                format!("{}({})", entry["Id"].as_str().unwrap_or(""), entry["Code"].as_str().unwrap_or(""))
            }).collect();
            if !failed.is_empty() {
                call.dispatcher.warn(&format!("[sqs-receive-messages] DeleteMessageBatch could not delete some messages; they will redeliver after the visibility timeout: {}", failed.join(", ")));
            }
        }
        Err(error) => call.dispatcher.warn(&format!("[sqs-receive-messages] DeleteMessageBatch failed; messages will redeliver after the visibility timeout: {}", error.message)),
    }
}

/// Without the right `sqs:ChangeMessageVisibility` they come back when their lease ends.
async fn give_back(call: &TriggerCall, queue: &Queue, returned: &[Lease]) {
    let entries: Vec<_> = returned.iter().map(|lease| json!({ "Id": lease.id, "ReceiptHandle": lease.token, "VisibilityTimeout": 0 })).collect();
    if let Err(error) = queue.settle("ChangeMessageVisibilityBatch", json!({ "Entries": entries }), true).await {
        call.dispatcher.warn(&format!("[sqs-receive-messages] could not give messages back; they will redeliver after the visibility timeout: {}", error.message));
    }
}
