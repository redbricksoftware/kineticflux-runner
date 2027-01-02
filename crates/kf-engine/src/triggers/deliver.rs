//! Gives the messages of a poll to the dispatcher, one after another.

use std::collections::HashSet;
use std::time::Duration;

use super::body::{Body, Room};
use super::{cancelled, Delivery, Rejection, TriggerCall, TriggerMessage};

/// How long a poll leases what it receives. It covers the time that svc gives a poll (60 s), the last message and its settlement. The
/// defaults of the sources (SQS 30 s, Pub/Sub 10 s) do not, and then a message would come again while it is in work.
pub const LEASE_SECONDS: u32 = 120;
/// For one request that settles messages.
pub const SETTLE_TIMEOUT: Duration = Duration::from_secs(10);

const NO_TURN: &str = "The poll ended before it was the turn of this message, so it was given back to its source. If this repeats, the server has too little memory for its messages, or its database is slow.";

/// As it came. Its text is read only when it is its turn.
pub enum RawBody {
    /// The source sent none.
    Missing,
    Null,
    Text(String),
}

impl RawBody {
    fn len(&self) -> usize {
        if let Self::Text(text) = self { text.len() } else { 0 }
    }
}

/// What the source needs to settle a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub id: String,
    /// The receipt handle of SQS, the ack id of Pub/Sub.
    pub token: String,
}

pub struct LeasedMessage {
    pub message: TriggerMessage,
    pub raw: RawBody,
    pub token: String,
    /// Messages with the same key run in the order in which they came.
    pub order_key: Option<String>,
}

/// What became of a batch. A message in neither list keeps its lease, which is its pause before the next try.
#[derive(Default)]
pub struct Settlement {
    /// They have their run: take them out of the source.
    pub accepted: Vec<Lease>,
    /// Nobody works on them: give them back at once.
    pub returned: Vec<Lease>,
}

/// - A message that the dispatcher rejects does not stop the others. Later ones with its `order_key` are held, so none overtakes it.
/// - The end of the batch or of the poll gives everything back that was not handled yet.
///
/// `room` was reserved for these messages before they came.
pub async fn deliver(call: &TriggerCall, batch: Vec<LeasedMessage>, mut room: Option<Room>) -> Settlement {
    if let Some(room) = &mut room {
        room.shrink_to(batch.iter().map(|item| item.raw.len()).sum());
    }
    let mut settlement = Settlement::default();
    let mut failed_keys = HashSet::new();
    let mut batch = batch.into_iter();
    while let Some(item) = batch.next() {
        let LeasedMessage { mut message, raw, token, order_key } = item;
        if order_key.as_ref().is_some_and(|key| failed_keys.contains(key)) {
            continue;
        }
        let lease = Lease { id: message.id.clone(), token };
        // To tell about it without its body.
        let notice = TriggerMessage { metadata: message.metadata.clone(), delivery_limit: message.delivery_limit.clone(), ..message_head(&message) };
        let answer = if call.is_cancelled() {
            Err(Rejection::NoTurn)
        } else {
            hand_over(call, &mut message, raw, room.is_some()).await
        };
        match answer {
            Ok(()) => settlement.accepted.push(lease),
            Err(stop @ (Rejection::StopBatch | Rejection::NoTurn)) => {
                let rest = batch.filter(|item| !item.order_key.as_ref().is_some_and(|key| failed_keys.contains(key)));
                let rest: Vec<_> = rest.map(|item| (Lease { id: item.message.id.clone(), token: item.token }, item.message)).collect();
                // Each has used up a delivery. The dispatcher knows about it only if it stopped the batch itself.
                let tell = stop == Rejection::NoTurn && call.is_cancelled();
                for (lease, notice) in std::iter::once((lease, notice)).chain(rest) {
                    if tell {
                        report(call, notice, NO_TURN).await;
                    }
                    settlement.returned.push(lease);
                }
                break;
            }
            Err(rejection) => {
                failed_keys.extend(order_key);
                if let Rejection::Refused(reason) = rejection {
                    report(call, notice, &reason).await;
                }
            }
        }
    }
    settlement
}

fn message_head(message: &TriggerMessage) -> TriggerMessage {
    TriggerMessage { id: message.id.clone(), deliveries: message.deliveries, ..Default::default() }
}

async fn hand_over(call: &TriggerCall, message: &mut TriggerMessage, raw: RawBody, has_room: bool) -> Result<(), Rejection> {
    let _room = if has_room { None } else { Some(room_for(call, raw.len()).await?) };
    message.body = match raw {
        RawBody::Missing => None,
        RawBody::Null => Some(Body::null()),
        RawBody::Text(text) => Some(read_body(text).await?),
    };
    call.dispatcher.deliver(std::mem::take(message), Delivery::Message).await
}

/// The memory for a body, or `NoTurn` if the call ends before.
pub async fn room_for(call: &TriggerCall, bytes: usize) -> Result<Room, Rejection> {
    tokio::select! {
        room = call.memory.room_for(call.organization(), bytes) => Ok(room),
        () = cancelled(&call.cancel) => Err(Rejection::NoTurn),
    }
}

/// A large text takes a while to read, which must not hold up the other triggers.
pub async fn read_body(text: String) -> Result<Body, Rejection> {
    const QUICK: usize = 64 * 1024;
    let body = if text.len() <= QUICK {
        Body::of(text)
    } else {
        tokio::task::spawn_blocking(|| Body::of(text)).await.map_err(|_| Rejection::Failed("The body could not be read.".to_string()))?
    };
    body.map_err(Rejection::Refused)
}

/// If nobody hears it, the message is at its source all the same, and comes again.
async fn report(call: &TriggerCall, message: TriggerMessage, reason: &str) {
    let _ = call.dispatcher.deliver(message, Delivery::NotHandedOver(reason.to_string())).await;
}
