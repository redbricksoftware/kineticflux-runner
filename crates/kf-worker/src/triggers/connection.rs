//! One connection of svc, which is there for one poll or one stream.

use std::collections::HashMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{FutureExt, SinkExt, StreamExt};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use kf_engine::raw_json::parse_json_value_js;
use kf_engine::triggers::{cancelled, Delivery, DeliveryLimit, Dispatcher, PollOptions, Rejection, TriggerCall, TriggerError, TriggerMessage};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch, Notify, OwnedSemaphorePermit};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::{Error, Message};
use tokio_tungstenite::WebSocketStream;

use super::protocol::{delivery_limit_of, error_of, message_of, ClientFrame, Trigger, CLIENT_FRAMES};
use super::{PollFunction, Server, StreamFunction, Stage, CLOSE_WAIT};
use crate::logging::WorkerLogger;

/// What svc sends: configuration, credentials, answers. Bodies of messages only go the other way.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
/// A connection is there for one call, which has to come at once.
const START_WAIT: Duration = Duration::from_secs(10);
/// A function that goes on after the end of its connection hangs. The others get its place.
const GIVE_UP_AFTER: Duration = Duration::from_secs(30);
/// For svc to close its side.
const PEER_CLOSE_WAIT: Duration = Duration::from_secs(30);

type Socket = WebSocketStream<TokioIo<Upgraded>>;

/// What the call and the reader of a connection share.
struct Link {
    /// Without a limit of its own: svc gets at most `max_unanswered` messages, and otherwise only what it asked for.
    out: mpsc::UnboundedSender<Message>,
    state: Mutex<LinkState>,
    /// `close` was called.
    closing: Notify,
    /// Ends the call.
    cancel: watch::Sender<bool>,
    /// The connection is gone.
    closed: watch::Sender<bool>,
    /// svc wants its stream to end.
    stop_requested: AtomicBool,
    max_unanswered: usize,
    log: WorkerLogger,
}

#[derive(Default)]
struct LinkState {
    /// Nothing may be sent any more.
    closing: bool,
    unanswered: HashMap<String, Unanswered>,
}

struct Unanswered {
    answer: oneshot::Sender<Result<(), Rejection>>,
    delivery_limit: Option<DeliveryLimit>,
    /// Until svc has asked for it.
    body: Option<String>,
}

impl Link {
    fn state(&self) -> std::sync::MutexGuard<'_, LinkState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn send(&self, frame: &Value) {
        if !self.state().closing {
            let _ = self.out.send(Message::text(frame.to_string()));
        }
    }

    /// Only the first one counts.
    fn close(&self, code: u16, reason: &'static str) {
        let mut state = self.state();
        if !std::mem::replace(&mut state.closing, true) {
            let _ = self.out.send(Message::Close(Some(CloseFrame { code: CloseCode::from(code), reason: reason.into() })));
            self.closing.notify_one();
        }
    }

    fn answer(&self, call_id: &str, answer: Result<(), Rejection>) {
        if let Some(call) = self.state().unanswered.remove(call_id) {
            let _ = call.answer.send(answer);
        }
    }
}

struct LinkDispatcher {
    link: Arc<Link>,
    notes_refused: bool,
}

#[async_trait::async_trait]
impl Dispatcher for LinkDispatcher {
    async fn deliver(&self, message: TriggerMessage, how: Delivery) -> Result<(), Rejection> {
        let link = &self.link;
        let call_id = uuid::Uuid::new_v4().to_string();
        let delivery_limit = message.delivery_limit.clone();
        let (message, body) = message_of(message);
        let frame = match how {
            Delivery::Message => json!({ "type": "on_message", "callId": call_id, "message": message }),
            Delivery::NotHandedOver(reason) => json!({ "type": "on_not_handed_over", "callId": call_id, "message": message, "reason": reason }),
            Delivery::Refused(reason) => json!({ "type": "on_refused", "callId": call_id, "message": message, "reason": reason }),
        };
        let (answer, answered) = oneshot::channel();
        {
            let mut state = link.state();
            if state.closing {
                return Err(Rejection::Failed("Trigger connection is closed".to_string()));
            }
            if state.unanswered.len() >= link.max_unanswered {
                drop(state);
                link.log.warn("triggers ws unanswered callback limit exceeded; closing socket", json!({ "maxUnanswered": link.max_unanswered }));
                link.close(1008, "too many unanswered messages");
                return Err(Rejection::Failed(format!("Too many unanswered trigger messages (limit {})", link.max_unanswered)));
            }
            state.unanswered.insert(call_id, Unanswered { answer, delivery_limit, body });
        }
        link.send(&frame);
        // Dropped without an answer at the end of the connection.
        answered.await.unwrap_or_else(|_| Err(Rejection::Failed("Trigger connection closed before svc answered".to_string())))
    }

    fn notes_refused(&self) -> bool {
        self.notes_refused
    }

    fn warn(&self, text: &str) {
        self.link.log.warn(text, json!({}));
    }
}

/// Until the connection has ended. Its call can go on after that, to settle its messages.
pub async fn serve(io: TokioIo<Upgraded>, server: Arc<Server>) {
    let limits = WebSocketConfig::default().max_message_size(Some(MAX_REQUEST_BYTES)).max_frame_size(Some(MAX_REQUEST_BYTES)).read_buffer_size(16 * 1024);
    let (sink, mut stream) = WebSocketStream::from_raw_socket(io, Role::Server, Some(limits)).await.split();
    let (out, queue) = mpsc::unbounded_channel();
    let link = Arc::new(Link {
        out,
        state: Mutex::default(),
        closing: Notify::new(),
        cancel: watch::channel(false).0,
        closed: watch::channel(false).0,
        stop_requested: AtomicBool::new(false),
        max_unanswered: server.max_unanswered,
        log: server.log.clone(),
    });
    let mut writer = tokio::spawn(write(sink, queue));
    let mut connection = Connection { link: Arc::clone(&link), server, started: false, stream_place: None };
    let end = connection.read(&mut stream).await;
    if let End::Broken(error) = end {
        link.log.warn("triggers ws socket error", json!({ "err": error.to_string() }));
        link.close(
            match error {
                Error::Capacity(_) => 1009,
                Error::Utf8(_) => 1007,
                _ => 1002,
            },
            "",
        );
        // Closed with something unread, the system would throw away the close frame too.
        let _ = tokio::time::timeout(CLOSE_WAIT, async {
            if let Ok(sink) = (&mut writer).await
                && let Ok(socket) = stream.reunite(sink)
            {
                let _ = tokio::io::copy(&mut socket.into_inner(), &mut tokio::io::sink()).await;
            }
        })
        .await;
    }
    writer.abort();

    let unanswered = {
        let mut state = link.state();
        state.closing = true;
        std::mem::take(&mut state.unanswered)
    };
    link.cancel.send_replace(true);
    link.closed.send_replace(true);
    drop(unanswered);
}

async fn write(mut sink: SplitSink<Socket, Message>, mut queue: mpsc::UnboundedReceiver<Message>) -> SplitSink<Socket, Message> {
    while let Some(message) = queue.recv().await {
        let is_last = message.is_close();
        if sink.send(message).await.is_err() || is_last {
            break;
        }
    }
    sink
}

enum End {
    Closed,
    /// svc sent something that is no WebSocket message, or too large.
    Broken(Error),
}

struct Connection {
    link: Arc<Link>,
    server: Arc<Server>,
    started: bool,
    /// Counts the stream until the connection ends.
    stream_place: Option<OwnedSemaphorePermit>,
}

impl Connection {
    async fn read(&mut self, stream: &mut SplitStream<Socket>) -> End {
        let server = Arc::clone(&self.server);
        let link = Arc::clone(&self.link);
        let reached = |stage: Stage| {
            let mut stages = server.stage.clone();
            async move {
                let _ = stages.wait_for(|now| *now >= stage).await;
            }
        };
        let (mut stopping, mut cut) = (Box::pin(reached(Stage::Stopping).fuse()), Box::pin(reached(Stage::Cut)));
        let start_by = Instant::now() + START_WAIT;
        let mut pings = tokio::time::interval_at(Instant::now() + server.ping_interval, server.ping_interval);
        let mut is_alive = true;
        let mut closed_by = None;
        loop {
            tokio::select! {
                message = stream.next() => match message {
                    Some(Ok(Message::Text(text))) => self.receive(&text),
                    Some(Ok(Message::Binary(_))) => link.close(1003, "text frames only"),
                    Some(Ok(Message::Pong(_))) => is_alive = true,
                    Some(Ok(_)) => {}
                    Some(Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake))) => return End::Closed,
                    Some(Err(error @ (Error::Capacity(_) | Error::Utf8(_) | Error::Protocol(_)))) if closed_by.is_none() => return End::Broken(error),
                    Some(Err(_)) | None => return End::Closed,
                },
                _ = pings.tick() => {
                    if !is_alive {
                        link.log.warn("triggers ws ping timed out; terminating socket", json!({ "connections": server.max_connections - server.connections.available_permits() }));
                        return End::Closed;
                    }
                    is_alive = false;
                    let _ = link.out.send(Message::Ping(Default::default()));
                }
                () = tokio::time::sleep_until(start_by), if !self.started && closed_by.is_none() => link.close(1002, "no trigger call"),
                () = &mut stopping => {
                    link.cancel.send_replace(true);
                    if !self.started {
                        link.close(1001, "server shutting down");
                    }
                }
                () = link.closing.notified() => closed_by = Some(Instant::now() + PEER_CLOSE_WAIT),
                () = tokio::time::sleep_until(closed_by.unwrap_or(start_by)), if closed_by.is_some() => return End::Closed,
                () = &mut cut => return End::Closed,
            }
        }
    }

    fn receive(&mut self, text: &str) {
        let link = &self.link;
        let Ok(frame) = parse_json_value_js(text) else {
            return link.close(1007, "invalid JSON frame");
        };
        let Some(kind) = frame["type"].as_str() else {
            return link.close(1007, "invalid frame");
        };
        if !CLIENT_FRAMES.contains(&kind) {
            return link.close(1002, "expected start_poll or start_stream");
        }
        let Ok(frame) = serde_json::from_value(frame) else {
            return link.close(1007, "invalid frame");
        };
        match frame {
            ClientFrame::Ack { call_id } => link.answer(&call_id, Ok(())),
            ClientFrame::Nack { call_id, error } => link.answer(&call_id, Err(error.into())),
            ClientFrame::BodyReq { call_id } => {
                let body = link.state().unanswered.get_mut(&call_id).and_then(|call| call.body.take());
                if let Some(body) = body {
                    let _ = link.out.send(Message::binary([call_id.as_bytes(), body.as_bytes()].concat()));
                }
            }
            ClientFrame::DeliveryLimitReq { req_id, call_id } => {
                let limit = link.state().unanswered.get(&call_id).and_then(|call| call.delivery_limit.clone());
                let link = Arc::clone(link);
                tokio::spawn(async move {
                    let limit = match limit {
                        Some(limit) => limit.await,
                        None => None,
                    };
                    link.send(&json!({ "type": "delivery_limit_res", "reqId": req_id, "value": delivery_limit_of(limit) }));
                });
            }
            ClientFrame::Abort => drop(link.cancel.send_replace(true)),
            ClientFrame::StopStream => {
                if !link.stop_requested.swap(true, Ordering::SeqCst) {
                    link.cancel.send_replace(true);
                    // A stream says so itself, once it has settled its last message.
                    if self.stream_place.is_none() {
                        link.send(&json!({ "type": "stream_stopped" }));
                        link.close(1000, "stream stopped");
                    }
                }
            }
            ClientFrame::StartPoll { trigger, creds, cursor, receive_for_ms, one_at_a_time, max_wait_seconds } => {
                let options = PollOptions {
                    cursor,
                    receive_for: duration(receive_for_ms / 1000.0),
                    one_at_a_time,
                    max_wait: max_wait_seconds.map(duration),
                };
                if self.may_start() {
                    self.start_poll(trigger, creds, options);
                }
            }
            ClientFrame::StartStream { trigger, creds, has_on_refused } => {
                if self.may_start() {
                    self.start_stream(trigger, creds, has_on_refused);
                }
            }
        }
    }

    /// Stopped before it began, nothing may start any more.
    fn may_start(&mut self) -> bool {
        let link = &self.link;
        if link.stop_requested.load(Ordering::SeqCst) || link.state().closing {
            return false;
        }
        if std::mem::replace(&mut self.started, true) {
            link.close(1002, "trigger call already started on this connection");
            return false;
        }
        true
    }

    fn refuse(&self, frame_type: &str, message: String, code: &str, reason: &'static str) {
        self.link.send(&json!({ "type": frame_type, "error": { "message": message, "code": code } }));
        self.link.close(1000, reason);
    }

    fn start_poll(&mut self, trigger: Trigger, creds: Value, options: PollOptions) {
        let key = trigger.key();
        let Some(function) = self.server.functions.polls.get(&key).cloned() else {
            return self.refuse("poll_error", format!("No poll function registered for \"{key}\""), "UNKNOWN_TRIGGER", "unknown trigger");
        };
        let call = self.call(trigger, creds, false);
        self.spawn(run_poll(Arc::clone(&self.link), Arc::clone(&self.server), function, call, options));
    }

    fn start_stream(&mut self, trigger: Trigger, creds: Value, notes_refused: bool) {
        let key = trigger.key();
        let Some(function) = self.server.functions.streams.get(&key).cloned() else {
            return self.refuse("stream_start_error", format!("No stream function registered for \"{key}\""), "UNKNOWN_TRIGGER", "unknown trigger");
        };
        let max_streams = self.server.max_streams;
        let Ok(place) = Arc::clone(&self.server.streams).try_acquire_owned() else {
            self.link.log.warn("no place for this stream; svc tries again", json!({ "maxStreams": max_streams }));
            return self.refuse("stream_start_error", format!("This process has its {max_streams} streams (TRIGGERS_MAX_STREAMS)"), "BUSY", "busy");
        };
        self.stream_place = Some(place);
        let call = self.call(trigger, creds, notes_refused);
        self.spawn(run_stream(Arc::clone(&self.link), Arc::clone(&self.server), function, call));
    }

    fn call(&self, trigger: Trigger, creds: Value, notes_refused: bool) -> Arc<TriggerCall> {
        Arc::new(TriggerCall {
            config: trigger.config,
            creds,
            dispatcher: Arc::new(LinkDispatcher { link: Arc::clone(&self.link), notes_refused }),
            cancel: self.link.cancel.subscribe(),
            memory: Arc::clone(&self.server.memory),
            http: self.server.vendors.http_opts(HashMap::new()),
        })
    }

    fn spawn(&self, work: impl Future<Output = ()> + Send + 'static) {
        // The end of the process waits for it.
        let Ok(place) = Arc::clone(&self.server.calls).try_acquire_owned() else {
            return self.link.close(1001, "server shutting down");
        };
        tokio::spawn(async move {
            work.await;
            drop(place);
        });
    }
}

fn duration(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds.max(0.0)).unwrap_or(Duration::MAX)
}

async fn run_poll(link: Arc<Link>, server: Arc<Server>, function: PollFunction, call: Arc<TriggerCall>, options: PollOptions) {
    let place = tokio::select! {
        biased;
        () = cancelled(&call.cancel) => None,
        place = server.polls.acquire() => place.ok(),
        () = tokio::time::sleep(server.place_wait) => None,
    };
    let last = if place.is_none() {
        server.log.warn("no place for this poll; it comes again at its next time", json!({ "maxPolls": server.max_polls }));
        json!({ "type": "poll_error", "error": { "message": "All places for polls are taken", "code": "BUSY" } })
    } else {
        match guarded(&link, function(call, options)).await {
            Ok(cursor) => {
                let mut last = json!({ "type": "poll_result", "messages": [] });
                if let Some(cursor) = cursor {
                    last["nextCursor"] = json!(cursor);
                }
                last
            }
            Err(error) => json!({ "type": "poll_error", "error": error_of(&error) }),
        }
    };
    link.send(&last);
    link.close(1000, "poll over");
}

async fn run_stream(link: Arc<Link>, server: Arc<Server>, function: StreamFunction, call: Arc<TriggerCall>) {
    let ended = match guarded(&link, function(Arc::clone(&call))).await {
        Ok(Some(running)) => {
            if !call.is_cancelled() {
                link.send(&json!({ "type": "stream_started" }));
            }
            guarded(&link, running).await.map_err(|error| ("stream_crashed", error, "stream crashed"))
        }
        Ok(None) => Ok(()),
        Err(error) => Err(("stream_start_error", error, "stream start error")),
    };
    let was_stopped = link.stop_requested.load(Ordering::SeqCst);
    match ended {
        Err((frame_type, error, reason)) if !was_stopped => {
            link.send(&json!({ "type": frame_type, "error": error_of(&error) }));
            link.close(1000, reason);
        }
        _ if !was_stopped && *server.stage.borrow() != Stage::Running => link.close(1001, "server shutting down"),
        _ => {
            link.send(&json!({ "type": "stream_stopped" }));
            link.close(1000, if was_stopped { "stream stopped" } else { "stream done" });
        }
    }
}

/// Whatever happens in the work, svc gets an end of its call, and the others get its place.
async fn guarded<T>(link: &Link, work: impl Future<Output = Result<T, TriggerError>>) -> Result<T, TriggerError> {
    let closed = link.closed.subscribe();
    tokio::select! {
        done = AssertUnwindSafe(work).catch_unwind() => done.unwrap_or_else(|_| Err(TriggerError::plain("The trigger stopped because of a mistake in its program. Its log has the details."))),
        () = async {
            cancelled(&closed).await;
            tokio::time::sleep(GIVE_UP_AFTER).await;
        } => {
            link.log.warn("a trigger went on after the end of its connection and was given up", json!({}));
            Err(TriggerError::plain("The trigger went on after the end of its connection."))
        }
    }
}
