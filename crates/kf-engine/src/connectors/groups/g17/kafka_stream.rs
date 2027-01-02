//! Trigger `kafka.kafka-consume`: reads a topic as a member of a consumer group, for as long as svc wants.
//!
//! Messages are handed over one after another, each until svc has taken it: a group has one position for each partition, so nothing can
//! stay behind. The position is committed only behind messages that svc has taken, so none is lost. One comes twice if this process ends,
//! or the partition moves to another member, between the yes of svc and the commit. svc recognises it by its id.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{stream, StreamExt, TryStreamExt};
use krafka::consumer::{
    AutoOffsetReset, Consumer, ConsumerRebalanceListener, ConsumerRecord, GroupProtocol, IsolationLevel, OffsetAndMetadata, OffsetTracker,
    PartitionAssignmentStrategy, TopicPartition,
};
use krafka::{CloseOptions, Kafka, KrafkaError};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use super::kafka::{connect, read_creds, wrap_kafka_error, Socks5ProxyGuard};
use crate::connectors::check_context::CheckContext;
use crate::connectors::helpers::ConnectorError;
use crate::triggers::deliver::{read_body, room_for};
use crate::triggers::{cancelled, Delivery, Rejection, TriggerCall, TriggerError, TriggerMessage};

const MIB: usize = 1024 * 1024;
/// Asked of a broker at a time. A larger batch still arrives whole.
const FETCH_BYTES: usize = MIB;
const MAX_REPLY_BYTES: usize = 32 * MIB;
/// Of one batch, unpacked.
const MAX_BATCH_BYTES: usize = 64 * MIB;
const MAX_MESSAGE_BYTES: usize = 10 * MIB;
const MAX_HEADERS: usize = 50_000;
const MAX_HEADER_BYTES: usize = MIB;

const SESSION_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the group waits for a member that has to join again.
const REBALANCE_TIMEOUT: Duration = Duration::from_secs(60);
/// A member that handles messages asks this often whether the group has changed.
const STAY_INTERVAL: Duration = Duration::from_secs(3);
const COMMIT_INTERVAL: Duration = Duration::from_secs(1);
/// Without new messages. It also moves the position past aborted transactions, and keeps the group from being forgotten.
const IDLE_COMMIT_INTERVAL: Duration = Duration::from_secs(5);
const POLL_WAIT: Duration = Duration::from_millis(500);
const FIRST_PAUSE: Duration = Duration::from_millis(300);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);
const TRIES_TO_START: u32 = 5;
/// For a broker that does not answer. svc waits 15 s for the end of a stream.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(5);

/// What happens to the group while `poll` runs.
#[derive(Default)]
struct Membership {
    /// Goes up when partitions go away. Messages that came before may belong to another member then.
    losses: AtomicU64,
}

struct Watcher(Arc<Membership>);

impl ConsumerRebalanceListener for Watcher {
    async fn on_partitions_assigned(&self, _: &[TopicPartition]) {}
    async fn on_partitions_revoked(&self, _: &[TopicPartition]) {
        self.0.losses.fetch_add(1, Ordering::SeqCst);
    }
    async fn on_partitions_lost(&self, _: &[TopicPartition]) {
        self.0.losses.fetch_add(1, Ordering::SeqCst);
    }
}

/// A member of the group.
pub struct KafkaStream {
    call: Arc<TriggerCall>,
    topic: String,
    group: String,
    consumer: Consumer,
    tracker: OffsetTracker,
    membership: Arc<Membership>,
    losses: u64,
    /// Received and not handled yet.
    waiting: VecDeque<ConsumerRecord>,
    paused: bool,
    /// A message was handled after the last commit.
    uncommitted: bool,
    /// Of the last commit.
    commit_error: Option<String>,
    last_commit: Instant,
    last_poll: Instant,
    failures: u32,
    _kafka: Kafka,
    _proxy: Socks5ProxyGuard,
}

/// Joins the group. `None` if the call ended before.
pub async fn start(call: Arc<TriggerCall>) -> Result<Option<KafkaStream>, TriggerError> {
    let cancel = call.cancel.clone();
    let mut stream = tokio::select! {
        opened = open(call) => opened?,
        () = cancelled(&cancel) => return Ok(None),
    };
    let joined = tokio::select! {
        joined = stream.join() => joined.map(|()| true),
        () = cancelled(&cancel) => Ok(false),
    };
    match joined {
        Ok(true) => Ok(Some(stream)),
        not_started => {
            stream.leave().await;
            not_started.map(|_| None)
        }
    }
}

async fn open(call: Arc<TriggerCall>) -> Result<KafkaStream, TriggerError> {
    const FUNCTION: &str = "kafkaStreamFunction";
    let creds = call.creds_of(FUNCTION, "KAFKA_SASL")?;
    let topic = call.text("topic").ok_or_else(|| TriggerError::plain(format!("{FUNCTION}: config.topic is required and must be a string")))?.to_string();
    let group = call.text("groupId").map_or_else(|| default_group(&call, &topic), str::to_string);

    // Its connections must outlive the end of the call: the last position is committed after it.
    let context = CheckContext::new("kafka", "KAFKA_SASL", creds, call.http.clone());
    let context = context.step();
    let (kafka, proxy) = connect(&context, &read_creds(&context)?, MAX_REPLY_BYTES).await?;
    let membership = Arc::new(Membership::default());
    let wrap = |error: KrafkaError| wrap_kafka_error(&error, false);
    let consumer = kafka
        .consumer(&group)
        // A missing position is ours to choose, see `choose_positions`.
        .auto_offset_reset(AutoOffsetReset::None)
        .enable_auto_commit(false)
        .isolation_level(IsolationLevel::ReadCommitted)
        .fetch_max_bytes(FETCH_BYTES)
        .max_partition_fetch_bytes(FETCH_BYTES)
        .max_decompressed_size(MAX_BATCH_BYTES)
        // With this protocol and assignor, all partitions go away before new ones come. `Membership::losses` counts on it.
        .group_protocol(GroupProtocol::Classic)
        .partition_assignment_strategy(PartitionAssignmentStrategy::RoundRobin)
        .session_timeout(SESSION_TIMEOUT)
        .max_poll_interval(REBALANCE_TIMEOUT)
        .metrics_push(false)
        .rebalance_listener(Arc::new(Watcher(Arc::clone(&membership))))
        .build()
        .await
        .map_err(wrap)?;
    // A group would take a topic that does not exist, and give no partitions.
    if consumer.fetch_metadata(Some(&topic)).await.map_err(wrap)?.topics.is_empty() {
        let message = format!("The topic {topic} does not exist, or this account may not read it.");
        return Err(ConnectorError::plain("CONNECTOR_API_ERROR", "kafka", message).into());
    }
    consumer.subscribe([&topic]).await.map_err(wrap)?;
    let tracker = OffsetTracker::new(&consumer).map_err(wrap)?;
    let now = Instant::now();
    Ok(KafkaStream {
        call,
        topic,
        group,
        consumer,
        tracker,
        membership,
        losses: 0,
        waiting: VecDeque::new(),
        paused: false,
        uncommitted: false,
        commit_error: None,
        last_commit: now,
        last_poll: now,
        failures: 0,
        _kafka: kafka,
        _proxy: proxy,
    })
}

/// One group for each trigger. Without its id, all triggers of the connection on this topic share a group, and so its messages.
fn default_group(call: &TriggerCall, topic: &str) -> String {
    let connection = call.text("connectorInstanceId").unwrap_or("");
    let trigger = match (call.text("triggerId"), call.text("flowId"), call.text("vertexId")) {
        (Some(trigger), _, _) => format!(":{trigger}"),
        (None, Some(flow), Some(vertex)) => format!(":{flow}:{vertex}"),
        _ => String::new(),
    };
    let hash = hex::encode(Sha256::digest(format!("{connection}:{topic}{trigger}")));
    format!("kf-{}", &hash[..16])
}

/// How a message ended that svc did not take.
enum NotTaken {
    /// It is handed over again.
    Again,
    /// The stream can't go on.
    End(TriggerError),
}

impl KafkaStream {
    /// Until the group has given this member its partitions and each has its position: whatever comes after the start is received.
    async fn join(&mut self) -> Result<(), TriggerError> {
        loop {
            let generation = self.generation().await;
            match self.fetch(POLL_WAIT).await {
                Ok(()) if self.is_ready(generation).await => return Ok(()),
                Ok(()) => {}
                Err(error) if error.lasting || self.failures >= TRIES_TO_START => return Err(error.inner),
                Err(_) => {}
            }
        }
    }

    /// Goes up with every change of the group. `None` before it has let this member in.
    async fn generation(&self) -> Option<i32> {
        self.consumer.group_metadata().await.map(|member| member.generation_id()).filter(|generation| *generation >= 0)
    }

    /// `generation`: the one before the last poll.
    async fn is_ready(&self, generation: Option<i32>) -> bool {
        let assignment = self.consumer.assignment().await;
        if assignment.is_empty() {
            // There can be more members than partitions. Partitions that have just been given take effect with the next poll.
            return generation.is_some() && generation == self.generation().await;
        }
        for (topic, partitions) in assignment {
            for partition in partitions {
                if self.consumer.position(&topic, partition).await.is_none() {
                    return false;
                }
            }
        }
        true
    }

    /// Until the call ends (`Ok`), or an error that does not go away by itself.
    pub async fn run(mut self) -> Result<(), TriggerError> {
        let result = self.work().await;
        self.leave().await;
        result
    }

    async fn leave(&mut self) {
        self.commit().await;
        // If it fails, the group waits for the end of the session.
        let _ = self.consumer.close_with(CloseOptions::new().timeout(ANSWER_TIMEOUT)).await;
    }

    async fn work(&mut self) -> Result<(), TriggerError> {
        let cancel = self.call.cancel.clone();
        while !self.call.is_cancelled() {
            // Always before the next poll, which can give partitions to another member.
            if self.uncommitted && (self.waiting.is_empty() || self.last_commit.elapsed() >= COMMIT_INTERVAL) {
                self.commit().await;
            }
            if let Some(record) = self.waiting.pop_front() {
                self.handle(record).await?;
                if self.last_poll.elapsed() >= STAY_INTERVAL {
                    self.stay_in_group().await?;
                }
                continue;
            }
            if self.last_commit.elapsed() >= IDLE_COMMIT_INTERVAL {
                // Everything that came was handled, so the position itself is right.
                let committed = in_time(self.consumer.commit()).await;
                self.after_commit(committed);
            }
            tokio::select! {
                fetched = self.fetch(POLL_WAIT) => fetched.or_else(FetchError::only_lasting)?,
                () = cancelled(&cancel) => {}
            }
        }
        Ok(())
    }

    /// Hands a message over until svc has taken it, or it is not ours any more.
    async fn handle(&mut self, record: ConsumerRecord) -> Result<(), TriggerError> {
        let in_flight = self.tracker.track(&record);
        let losses = self.losses;
        let call = Arc::clone(&self.call);
        let mut pause = FIRST_PAUSE;
        loop {
            match self.stay_while(hand_over(&call, &record)).await? {
                Ok(()) => {
                    // It says no if the partition has gone. Then the message comes again, wherever it is now.
                    self.uncommitted |= in_flight.done();
                    return Ok(());
                }
                Err(NotTaken::End(error)) => return Err(error),
                Err(NotTaken::Again) => {}
            }
            self.stay_while(async {
                tokio::select! {
                    () = tokio::time::sleep(pause) => {}
                    () = cancelled(&call.cancel) => {}
                }
            })
            .await?;
            if call.is_cancelled() || self.losses != losses {
                return Ok(());
            }
            pause = (pause * 2).min(LONGEST_PAUSE);
        }
    }

    /// Waiting can take longer than the group waits for a member.
    async fn stay_while<T>(&mut self, work: impl Future<Output = T>) -> Result<T, TriggerError> {
        let mut work = std::pin::pin!(work);
        loop {
            tokio::select! {
                biased;
                done = &mut work => return Ok(done),
                () = tokio::time::sleep_until(self.last_poll + STAY_INTERVAL) => self.stay_in_group().await?,
            }
        }
    }

    /// Takes part in a change of the group without asking for more messages.
    async fn stay_in_group(&mut self) -> Result<(), TriggerError> {
        // Whoever gets these partitions begins behind what was handled.
        if self.uncommitted {
            self.commit().await;
        }
        for (topic, partitions) in self.consumer.assignment().await {
            self.consumer.pause(&topic, &partitions).await;
        }
        self.paused = true;
        let fetched = tokio::time::timeout(ANSWER_TIMEOUT, self.fetch(Duration::ZERO)).await;
        self.last_poll = Instant::now();
        fetched.unwrap_or(Ok(())).or_else(FetchError::only_lasting)
    }

    async fn fetch(&mut self, wait: Duration) -> Result<(), FetchError> {
        if self.paused && !wait.is_zero() {
            for (topic, partitions) in self.consumer.assignment().await {
                self.consumer.resume(&topic, &partitions).await;
            }
            self.paused = false;
        }
        let polled = self.consumer.poll(wait).await;
        self.last_poll = Instant::now();
        let losses = self.membership.losses.load(Ordering::SeqCst);
        if losses != self.losses {
            self.losses = losses;
            self.waiting.clear();
        }
        let failed = match polled {
            Ok(records) => {
                self.waiting.extend(records);
                None
            }
            Err(KrafkaError::NoOffset { partitions }) => self.choose_positions(partitions).await.err(),
            Err(error) => Some(error),
        };
        let Some(error) = failed else {
            self.failures = 0;
            return Ok(());
        };
        self.failures += 1;
        let lasting = !error.is_retriable() || matches!(error, KrafkaError::Protocol { .. });
        let inner: TriggerError = wrap_kafka_error(&error, false).into();
        if !lasting {
            self.call.dispatcher.warn(&format!("[kafka-consume] topic {} (group {}): {}", self.topic, self.group, inner.message));
            if !wait.is_zero() {
                tokio::time::sleep((FIRST_PAUSE * 2u32.pow(self.failures.min(8) - 1)).min(LONGEST_PAUSE)).await;
            }
        }
        Err(FetchError { lasting, inner })
    }

    /// Where to begin in partitions without a position, or whose position is not in the log any more.
    ///
    /// - A new group begins at the newest message, also in the partitions of the other members, which would take them for added ones.
    /// - A partition above the highest one with a position was added later, so all its messages are new.
    /// - If the position is gone, its messages were deleted unread, or the topic was made anew. The trigger goes on with what is there.
    async fn choose_positions(&self, missing: Vec<(String, i32)>) -> Result<(), KrafkaError> {
        let (topic, consumer) = (self.topic.as_str(), &self.consumer);
        let metadata = consumer.fetch_metadata(Some(topic)).await?;
        let partitions: Vec<i32> = metadata.topics.iter().flat_map(|topic| topic.partitions.keys().copied()).collect();
        // Before the positions, so that one that another member commits meanwhile is seen, and not replaced by a newer one.
        let ends: HashMap<i32, (i64, i64)> = stream::iter(partitions.clone())
            .map(|partition| async move { consumer.fetch_watermarks(topic, partition).await.map(|ends| (partition, ends)) })
            .buffer_unordered(16)
            .try_collect()
            .await?;
        let asked: Vec<_> = partitions.iter().map(|&partition| (topic, partition)).collect();
        let committed: HashMap<i32, i64> = consumer.committed(&asked).await?.into_iter().map(|((_, partition), at)| (partition, at.offset)).collect();
        let highest = committed.keys().max();

        let mut commits = Vec::new();
        let mut positions = Vec::new();
        for partition in partitions {
            let (first, next) = ends[&partition];
            let is_missing = missing.iter().any(|(_, missing)| *missing == partition);
            let at = match committed.get(&partition) {
                None if highest.is_some_and(|highest| partition > *highest) => first,
                None => next,
                Some(at) if !is_missing || (first..=next).contains(at) => *at,
                Some(at) => {
                    let reason = if *at < first {
                        format!("Kafka deleted {} offsets before they were read.", first - at)
                    } else {
                        "It is behind the end of the log: the topic was probably made again.".to_string()
                    };
                    self.call.dispatcher.warn(&format!(
                        "[kafka-consume] position {at} in partition {partition} of topic {topic} (group {}) is not in the log any more, so the trigger continues at {first}. {reason}",
                        self.group
                    ));
                    first
                }
            };
            let place = TopicPartition::new(topic, partition);
            if committed.get(&partition) != Some(&at) {
                commits.push((place.clone(), OffsetAndMetadata::new(at)));
            }
            if is_missing {
                positions.push((place, at));
            }
        }
        consumer.commit_offsets(commits).await?;
        consumer.seek_many(positions).await
    }

    /// Behind the messages that svc has taken.
    async fn commit(&mut self) {
        let committed = in_time(self.tracker.commit()).await;
        self.after_commit(committed);
    }

    fn after_commit(&mut self, committed: Result<(), KrafkaError>) {
        self.last_commit = Instant::now();
        // What the group refused while it changes, or an error stopped, goes with the next commit.
        self.uncommitted = !self.tracker.ready().is_empty();
        let error = committed.err().map(|error| wrap_kafka_error(&error, false).message);
        // Said once: without the broker, or the topic, it would come again and again.
        if let Some(error) = error.as_ref().filter(|_| error != self.commit_error) {
            self.call.dispatcher.warn(&format!("[kafka-consume] the position in topic {} (group {}) could not be committed: {error}", self.topic, self.group));
        }
        self.commit_error = error;
    }
}

async fn in_time(commit: impl Future<Output = Result<(), KrafkaError>>) -> Result<(), KrafkaError> {
    tokio::time::timeout(ANSWER_TIMEOUT, commit).await.unwrap_or_else(|_| Err(KrafkaError::timeout("the broker did not answer")))
}

struct FetchError {
    /// It does not go away by itself.
    lasting: bool,
    inner: TriggerError,
}

impl FetchError {
    fn only_lasting(self) -> Result<(), TriggerError> {
        if self.lasting { Err(self.inner) } else { Ok(()) }
    }
}

async fn hand_over(call: &TriggerCall, record: &ConsumerRecord) -> Result<(), NotTaken> {
    let (topic, partition, offset) = (&*record.topic, record.partition, record.offset);
    let message = |body, metadata| TriggerMessage { id: format!("{topic}-{partition}-{offset}"), body, metadata, ..Default::default() };
    let value = record.value.as_deref().unwrap_or_default();
    let reason = match unfit(record) {
        Some(reason) => reason,
        None => {
            let _room = room_for(call, value.len()).await.map_err(|_| NotTaken::Again)?;
            let taken = match read_body(String::from_utf8_lossy(value).into_owned()).await {
                Ok(body) => call.dispatcher.deliver(message(Some(body), metadata_of(record)), Delivery::Message).await,
                Err(rejection) => Err(rejection),
            };
            match taken {
                Ok(()) => return Ok(()),
                Err(Rejection::Refused(reason)) => reason,
                Err(_) => return Err(NotTaken::Again),
            }
        }
    };
    // The stream can go on only when somebody knows about the message.
    if !call.dispatcher.notes_refused() {
        let message = format!("Kafka message {offset} of partition {partition}: {reason}");
        return Err(NotTaken::End(ConnectorError::plain("CONNECTOR_API_ERROR", "kafka", message).into()));
    }
    let place = Map::from_iter([("topic", topic.to_string()), ("partition", partition.to_string()), ("offset", offset.to_string())].map(|(name, text)| (name.to_string(), json!(text))));
    call.dispatcher.deliver(message(None, place), Delivery::Refused(reason)).await.map_err(|_| NotTaken::Again)
}

/// Why svc can't have a message.
fn unfit(record: &ConsumerRecord) -> Option<String> {
    let size = record.value.as_ref().map_or(0, |value| value.len());
    if size > MAX_MESSAGE_BYTES {
        return Some(format!("The message has {size} bytes. The limit is {MAX_MESSAGE_BYTES}."));
    }
    if record.headers.len() > MAX_HEADERS {
        return Some(format!("The message has more than {MAX_HEADERS} headers."));
    }
    // With its length, as Kafka writes it: 7 bits in a byte, and one for the sign.
    let size_of = |length: usize| length + (usize::BITS - (2 * length).leading_zeros()).div_ceil(7).max(1) as usize;
    let size: usize = record.headers.iter().map(|(name, value)| size_of(name.len()) + value.as_ref().map_or(1, |value| size_of(value.len()))).sum();
    (size > MAX_HEADER_BYTES).then(|| format!("The headers of the message have {size} bytes. The limit is {MAX_HEADER_BYTES}."))
}

/// The place of the message and its headers. Headers with the same name are joined.
fn metadata_of(record: &ConsumerRecord) -> Map<String, Value> {
    let mut headers: HashMap<&str, String> = HashMap::new();
    let mut names = Vec::new();
    for (name, value) in record.headers.iter() {
        let text = value.as_ref().map_or("null".into(), |value| String::from_utf8_lossy(value));
        match headers.get_mut(&name[..]) {
            Some(earlier) => {
                earlier.push(',');
                earlier.push_str(&text);
            }
            None => {
                names.push(&name[..]);
                headers.insert(&name[..], text.into_owned());
            }
        }
    }
    let mut metadata = Map::from_iter([("partition".to_string(), json!(record.partition.to_string())), ("offset".to_string(), json!(record.offset.to_string()))]);
    for name in names {
        metadata.insert(name.to_string(), json!(headers.remove(name)));
    }
    metadata
}
