//! Triggers that fetch messages themselves: polls of SQS and Pub/Sub, streams of Kafka. Who asks for them (svc) keeps the schedule, the
//! cursor and the list of messages that have a run. Here a message is given to a [`Dispatcher`], and only its yes settles the message
//! at its source. Without a yes it stays there and comes again.
//!
//! The functions are beside the steps of their vendors: `g14::sqs_poll`, `g15::pubsub_poll` and `g17::kafka_stream`.

pub mod body;
pub mod deliver;

use std::sync::Arc;
use std::time::Duration;

use futures_util::future::{BoxFuture, Shared};
use serde_json::{Map, Value};
use tokio::sync::watch;

use crate::connectors::helpers::ConnectorError;
use crate::http_guard::HttpGuardOptions;
use body::{Body, BodyMemory};

/// How often the source gives a message before it gives it up. `Infinity` without a limit, `None` if the source does not say.
pub type DeliveryLimit = Shared<BoxFuture<'static, Option<f64>>>;

#[derive(Default)]
pub struct TriggerMessage {
    /// The same at every delivery. svc recognises a message by it.
    pub id: String,
    pub body: Option<Body>,
    pub metadata: Map<String, Value>,
    pub deliveries: Option<f64>,
    /// Asked for only when somebody wants to know.
    pub delivery_limit: Option<DeliveryLimit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// The yes means: it has its run.
    Message,
    /// It stays at its source, and this is why.
    NotHandedOver(String),
    /// It never gets a run, and the stream goes on behind it once this is noted down.
    Refused(String),
}

/// A no of the dispatcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// Not this time.
    Failed(String),
    /// The message can never get a run.
    Refused(String),
    /// Nothing more of this batch.
    StopBatch,
    /// The poll ended before there was memory for the message.
    NoTurn,
}

#[async_trait::async_trait]
pub trait Dispatcher: Send + Sync {
    async fn deliver(&self, message: TriggerMessage, how: Delivery) -> Result<(), Rejection>;
    /// Can it note down a message of a stream that never gets a run?
    fn notes_refused(&self) -> bool;
    /// For whoever runs the service.
    fn warn(&self, text: &str);
}

/// One poll or stream.
pub struct TriggerCall {
    pub config: Map<String, Value>,
    pub creds: Value,
    pub dispatcher: Arc<dyn Dispatcher>,
    /// Ends the call. Messages that have a run are still settled.
    pub cancel: watch::Receiver<bool>,
    pub memory: Arc<BodyMemory>,
    pub http: HttpGuardOptions,
}

impl TriggerCall {
    pub fn is_cancelled(&self) -> bool {
        *self.cancel.borrow()
    }

    /// A text of the configuration that is not empty.
    pub fn text(&self, name: &str) -> Option<&str> {
        self.config.get(name).and_then(Value::as_str).filter(|text| !text.is_empty())
    }

    pub fn organization(&self) -> Option<&str> {
        self.text("organizationId")
    }

    /// The fields of the connection, if it is one of the kind that `function` needs.
    pub fn creds_of(&self, function: &str, auth_type: &str) -> Result<Value, TriggerError> {
        match self.creds["authType"].as_str() {
            Some(given) if given == auth_type => Ok(self.creds["creds"].clone()),
            given => Err(TriggerError::plain(format!("{function}: expected creds with authType={auth_type}, got {}", given.unwrap_or("null")))),
        }
    }
}

/// What only a poll has.
#[derive(Debug, Clone, Default)]
pub struct PollOptions {
    pub cursor: Option<String>,
    /// How long to go on receiving once there was a message.
    pub receive_for: Duration,
    pub one_at_a_time: bool,
    /// For the first message.
    pub max_wait: Option<Duration>,
}

/// The cursor for the next poll, if it is another one than before.
pub type NextCursor = Option<String>;

/// An error as svc gets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerError {
    pub name: &'static str,
    pub message: String,
    pub code: Option<String>,
    /// svc tells the owner of the flow about an error that does not go away by itself.
    pub retryable: Option<bool>,
}

impl TriggerError {
    pub fn plain(message: impl Into<String>) -> Self {
        Self { name: "Error", message: message.into(), code: None, retryable: None }
    }
}

impl From<ConnectorError> for TriggerError {
    fn from(error: ConnectorError) -> Self {
        // Without a code it is the plain error of Node.
        if error.code.is_empty() {
            return Self::plain(error.message);
        }
        Self { name: "ConnectorError", message: error.message, code: Some(error.code), retryable: Some(error.retryable) }
    }
}

/// Waits until `cancel` says so. An owner that is gone counts as well.
pub async fn cancelled(cancel: &watch::Receiver<bool>) {
    let _ = cancel.clone().wait_for(|cancelled| *cancelled).await;
}
