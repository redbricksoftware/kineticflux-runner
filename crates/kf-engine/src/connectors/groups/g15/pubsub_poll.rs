//! Trigger `pubsub.pubsub-pull`: one poll of a subscription, over REST like the publish step.
//!
//! The first message is pulled alone, then the rest together, or one by one if the subscription keeps an order or there is no memory for
//! more. What has its run is acknowledged, what nobody got to is given back at once, and every other message comes again after its lease.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::gcs::service_account_token;
use super::pubsub::{ask, Request, SCOPES, VENDOR};
use crate::connectors::check_context::CheckContext;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::passthrough::encode_uri_component;
use crate::http_guard::HttpGuardOptions;
use crate::models::google_auth::parse_and_validate_service_account;
use crate::triggers::deliver::{deliver, Lease, LeasedMessage, RawBody, LEASE_SECONDS, SETTLE_TIMEOUT};
use crate::triggers::{NextCursor, PollOptions, TriggerCall, TriggerError, TriggerMessage};

const FUNCTION: &str = "pubsubPollFunction";
const DEFAULT_MAX_MESSAGES: f64 = 10.0;
/// Google's own limit for one pull.
const MAX_MESSAGES: f64 = 1000.0;
/// Pub/Sub holds a pull of an empty subscription until a message comes.
const PULL_TIMEOUT: Duration = Duration::from_secs(10);
/// For a pull after a message: it only collects what is there.
const NEXT_PULL_TIMEOUT: Duration = Duration::from_secs(2);
/// For one that can bring 10 MB. If it were cut off on its way, each message would lose a delivery.
const BATCH_PULL_TIMEOUT: Duration = Duration::from_secs(5);
/// Google is told when to answer. Its answer has this much time to arrive.
const ON_ITS_WAY: Duration = Duration::from_secs(2);
/// A pull gives 10 MB at most, however many messages are asked for (https://docs.cloud.google.com/pubsub/quotas). In base64 that is a
/// third more, and the rest is for attributes and ids.
const MAX_PULL_BYTES: usize = 18 * 1024 * 1024;

/// A subscription keeps its order or not for good, but it can be made anew with its old name.
const ASK_AGAIN_AFTER_MS: u64 = 3_600_000;
/// For an unordered one whose messages have ordering keys: if it is made anew as an ordered one, nothing in its messages shows it.
const ASK_AGAIN_UNORDERED_KEYS_MS: u64 = 300_000;
const ASK_TIMEOUT: Duration = Duration::from_secs(5);

/// What earlier polls found out about the subscription. It is the cursor of the trigger.
///
/// A pulled message that is not acknowledged has used up a delivery, and after the last one it goes to the dead-letter topic. Messages
/// pulled together with a failing one of the same key would get there without ever being tried. So an ordered subscription gives one
/// message at a time, and an unordered one whole batches. Which of the two it is needs the right `pubsub.subscriptions.get`, which
/// `pubsub.subscriber` lacks. Without an answer the ordering keys have to tell.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Note {
    subscription: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ordered: Option<bool>,
    /// A message had an ordering key.
    #[serde(default)]
    keys: bool,
    #[serde(default, rename = "askedAt")]
    asked_at: u64,
}

impl Note {
    fn is_fresh(&self) -> bool {
        let time = if self.ordered == Some(false) && self.keys { ASK_AGAIN_UNORDERED_KEYS_MS } else { ASK_AGAIN_AFTER_MS };
        // A clock that was set back makes it fresh, too.
        now_ms().saturating_sub(self.asked_at) < time
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_millis() as u64)
}

struct Subscription {
    creds: Value,
    http: HttpGuardOptions,
    token: String,
    /// As a path.
    path: String,
}

impl Subscription {
    async fn ask(&self, http: HttpGuardOptions, request: Request<'_>) -> Result<Value, ConnectorError> {
        let resp = ask(&context(&self.creds, http).step(), &self.token, &request).await?;
        serde_json::from_slice(&resp.body).map_err(|_| ConnectorError::unreadable(VENDOR, "Google Pub/Sub", request.writes, Some(resp.status)))
    }

    /// Not bound to the end of the poll: whatever a message has become, Pub/Sub must learn it. All of these can be repeated.
    async fn settle(&self, method: &str, leases: &[Lease], deadline: Option<u32>) -> Result<(), ConnectorError> {
        let path = format!("{}:{method}", self.path);
        let mut body = json!({ "ackIds": leases.iter().map(|lease| &lease.token).collect::<Vec<_>>() });
        if let Some(seconds) = deadline {
            body["ackDeadlineSeconds"] = json!(seconds);
        }
        let tries = async {
            loop {
                let request = Request { method: "POST", path: &path, body: Some(body.clone()), writes: false, timeout: SETTLE_TIMEOUT, answer_within: None };
                match self.ask(self.http.clone(), request).await {
                    Err(error) if error.retryable => tokio::time::sleep(Duration::from_millis(500)).await,
                    done => return done.map(|_| ()),
                }
            }
        };
        let late = || ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, format!("Google Pub/Sub did not answer within {SETTLE_TIMEOUT:?}"));
        tokio::time::timeout(SETTLE_TIMEOUT, tries).await.map_err(|_| late())?
    }

    /// `None`: Google does not say. The poll goes on without an answer.
    async fn is_ordered(&self, call: &TriggerCall) -> Option<bool> {
        let http = HttpGuardOptions { cancel_rx: Some(call.cancel.clone()), ..self.http.clone() };
        let request = Request { method: "GET", path: &self.path, body: None, writes: false, timeout: ASK_TIMEOUT, answer_within: None };
        let answer = self.ask(http, request).await.ok()?;
        // JSON of Google leaves out what is false.
        Some(answer["enableMessageOrdering"].as_bool().unwrap_or(false))
    }

    /// Nothing within the time is an empty poll and no failure.
    async fn pull(&self, call: &TriggerCall, count: usize, within: Duration) -> Result<Vec<Value>, ConnectorError> {
        let http = HttpGuardOptions { cancel_rx: Some(call.cancel.clone()), max_response_bytes: MAX_PULL_BYTES, ..self.http.clone() };
        let path = format!("{}:pull", self.path);
        let limit = within + ON_ITS_WAY;
        let request = Request { method: "POST", path: &path, body: Some(json!({ "maxMessages": count })), writes: false, timeout: 2 * limit, answer_within: Some(within) };
        match tokio::time::timeout(limit, self.ask(http, request)).await {
            Err(_) => Ok(Vec::new()),
            Ok(Err(error)) if error.status == Some(504) => Ok(Vec::new()),
            Ok(answer) => match answer?["receivedMessages"].take() {
                Value::Array(messages) => Ok(messages),
                _ => Ok(Vec::new()),
            },
        }
    }
}

fn context(creds: &Value, http: HttpGuardOptions) -> CheckContext {
    CheckContext::new(VENDOR, "GOOGLE_SERVICE_ACCOUNT", creds.clone(), http)
}

pub async fn poll(call: &TriggerCall, options: &PollOptions) -> Result<NextCursor, TriggerError> {
    let creds = call.creds_of(FUNCTION, "GOOGLE_SERVICE_ACCOUNT")?;
    check_key(creds["serviceAccountJson"].as_str().unwrap_or(""))?;
    let name = call.text("subscriptionName").ok_or_else(|| TriggerError::plain(format!("{FUNCTION}: config.subscriptionName is required")))?;
    let full_name = if name.starts_with("projects/") {
        name.to_string()
    } else {
        format!("projects/{}/subscriptions/{name}", creds["projectId"].as_str().unwrap_or(""))
    };
    let path = subscription_path(&full_name)?;
    let max_messages = call.config.get("maxMessages").and_then(Value::as_f64).filter(|count| *count > 0.0).unwrap_or(DEFAULT_MAX_MESSAGES);
    let max_messages = max_messages.min(MAX_MESSAGES).ceil() as usize;
    if call.is_cancelled() {
        return Err(ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, format!("{FUNCTION}: aborted before pull")).into());
    }

    let http = HttpGuardOptions { cancel_rx: Some(call.cancel.clone()), ..call.http.clone() };
    let token = service_account_token(&context(&creds, http).step(), VENDOR, SCOPES).await?;
    let source = Subscription { creds, http: call.http.clone(), token, path };

    let mut note = options.cursor.as_deref().and_then(|cursor| serde_json::from_str::<Note>(cursor).ok()).filter(|note| note.subscription == full_name);
    let note_before = note.clone();
    let mut fresh = note.as_ref().is_some_and(Note::is_fresh);
    // Not less than an answer may need, or its messages would have lost a delivery for nothing.
    let first_timeout = options.max_wait.unwrap_or(PULL_TIMEOUT).clamp(NEXT_PULL_TIMEOUT, PULL_TIMEOUT);

    let started = Instant::now();
    let mut pulled = 0;
    while pulled < max_messages && !call.is_cancelled() && (pulled == 0 || started.elapsed() < options.receive_for) {
        let ordered = note.as_ref().map(|note| note.ordered.unwrap_or(note.keys));
        // Nothing is reserved for the first one: it can take 10 s to come.
        let batch = (fresh && ordered == Some(false) && pulled > 0 && !options.one_at_a_time)
            .then(|| call.memory.room_for_batch(call.organization(), max_messages - pulled, |_| MAX_PULL_BYTES))
            .flatten();
        let (count, room) = batch.map_or((1, None), |(count, room)| (count, Some(room)));
        let within = if pulled == 0 { first_timeout } else if count > 1 { BATCH_PULL_TIMEOUT } else { NEXT_PULL_TIMEOUT };
        let messages = match source.pull(call, count, within).await {
            Ok(messages) => messages,
            // The time was up between two pulls. The messages before are done.
            Err(_) if call.is_cancelled() && pulled > 0 => break,
            Err(error) => return Err(error.into()),
        };
        let mut leased: Vec<_> = messages.into_iter().filter_map(|received| read_message(call, received)).collect();
        if leased.is_empty() {
            break;
        }
        pulled += leased.len();

        let leases: Vec<_> = leased.iter().map(|item| Lease { id: item.message.id.clone(), token: item.token.clone() }).collect();
        if let Err(error) = source.settle("modifyAckDeadline", &leases, Some(LEASE_SECONDS)).await {
            // Then the deadline of the subscription counts. Messages that come again are recognised by their id.
            call.dispatcher.warn(&format!("[pubsub-pull] could not extend the ack deadline: {}", error.message));
        }

        // Only with a message in hand, because svc keeps no cursor of an empty poll. The first ordering key is a reason to ask, too.
        let has_keys = leased.iter().any(|item| item.order_key.is_some());
        if !fresh || (has_keys && note.as_ref().is_some_and(|note| note.ordered == Some(false) && !note.keys)) {
            let keys = note.as_ref().is_some_and(|note| note.keys);
            note = Some(Note { subscription: full_name.clone(), ordered: source.is_ordered(call).await, keys, asked_at: now_ms() });
            fresh = true;
        }
        if let Some(note) = &mut note {
            note.keys |= has_keys;
            if note.ordered == Some(false) {
                // No order to keep, so a failed message holds no other back.
                leased.iter_mut().for_each(|item| item.order_key = None);
            }
        }

        let settlement = deliver(call, leased, room).await;
        if !settlement.accepted.is_empty()
            && let Err(error) = source.settle("acknowledge", &settlement.accepted, None).await
        {
            // The runs are there, so this costs only another delivery.
            call.dispatcher.warn(&format!("[pubsub-pull] acknowledge failed; messages will be redelivered after the ack deadline: {}", error.message));
        }
        if !settlement.returned.is_empty() {
            // With a deadline of 0 they can come again at once.
            if let Err(error) = source.settle("modifyAckDeadline", &settlement.returned, Some(0)).await {
                call.dispatcher.warn(&format!("[pubsub-pull] could not give messages back; they will be redelivered after the ack deadline: {}", error.message));
            }
            break;
        }
        // One batch for each poll. The next poll takes the rest.
        if count > 1 {
            break;
        }
    }
    Ok(if note == note_before { None } else { note.and_then(|note| serde_json::to_string(&note).ok()) })
}

/// Only an ordinary key of Google, whose addresses are those of Google.
fn check_key(json: &str) -> Result<(), TriggerError> {
    let Ok(key) = serde_json::from_str::<Value>(json) else {
        return Err(TriggerError::plain(format!("{FUNCTION}: serviceAccountJson is not valid JSON")));
    };
    let refused = |message: String| TriggerError::from(ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, message));
    parse_and_validate_service_account(json, VENDOR).map_err(|error| refused(error.message))?;
    const HOSTS: [&str; 3] = ["oauth2.googleapis.com", "accounts.google.com", "www.googleapis.com"];
    for field in ["token_uri", "auth_uri"] {
        let text = match &key[field] {
            Value::Null => continue,
            Value::String(text) => text,
            _ => return Err(refused(format!("Invalid service account {field}: expected a string URL"))),
        };
        let url = url::Url::parse(text).map_err(|_| refused(format!("Invalid service account {field}: not a valid URL")))?;
        if url.scheme() != "https" || !url.host_str().is_some_and(|host| HOSTS.contains(&host)) {
            return Err(refused(format!("Invalid service account {field}: host must be one of {} over https", HOSTS.join(", "))));
        }
    }
    Ok(())
}

fn subscription_path(name: &str) -> Result<String, ConnectorError> {
    match name.split('/').collect::<Vec<_>>()[..] {
        ["projects", project, "subscriptions", subscription] if ![project, subscription].iter().any(|part| matches!(*part, "" | "." | "..")) => {
            Ok(format!("projects/{}/subscriptions/{}", encode_uri_component(project), encode_uri_component(subscription)))
        }
        _ => Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "The subscription must be its name, such as my-subscription or projects/my-project/subscriptions/my-subscription.",
        )),
    }
}

fn read_message(call: &TriggerCall, mut received: Value) -> Option<LeasedMessage> {
    let token = received["ackId"].as_str().filter(|id| !id.is_empty()).map(str::to_string);
    let mut message = received["message"].take();
    let text = |name: &str| message[name].as_str().filter(|text| !text.is_empty()).map(str::to_string);
    // Without an id svc would not know the message again, and without an ack id it can't be acknowledged. Pub/Sub always sends both.
    let (Some(id), Some(token)) = (text("messageId"), token) else {
        call.dispatcher.warn("[pubsub-pull] skipped a message without messageId or ackId");
        return None;
    };
    let order_key = text("orderingKey");
    let published = text("publishTime").and_then(|time| DateTime::parse_from_rfc3339(&time).ok());
    // JSON of Google leaves out what is empty.
    let data = message["data"].take();
    let Ok(data) = B64_STD.decode(data.as_str().unwrap_or("")) else {
        call.dispatcher.warn("[pubsub-pull] skipped a message whose data is not base64");
        return None;
    };
    let raw = RawBody::Text(String::from_utf8_lossy(&data).into_owned());
    let mut metadata = match message["attributes"].take() {
        Value::Object(attributes) => attributes.into_iter().filter(|(_, value)| value.is_string()).collect(),
        _ => Map::new(),
    };
    // In whole seconds, as Node gives it.
    if let Some(time) = published.and_then(|time| DateTime::<Utc>::from_timestamp(time.timestamp(), 0)) {
        metadata.insert("publishTime".to_string(), json!(time.to_rfc3339_opts(SecondsFormat::Millis, true)));
    }
    Some(LeasedMessage { message: TriggerMessage { id, metadata, ..Default::default() }, raw, token, order_key })
}
