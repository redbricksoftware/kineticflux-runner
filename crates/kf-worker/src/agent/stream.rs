//! The stream of events on which the cloud tells an On-Prem Agent about its runs. It is opened again for as long as
//! there is hope.

use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::{Response, StatusCode};
use kf_engine::sse::{IncrementalSseParser, SseEvent};
use serde_json::Value;
use tokio::time::{Instant, timeout_at};
use url::Position;

use super::cloud::jitter;
use super::connection::{Connection, secure_url};

const MAX_EVENT_BYTES: usize = 1024 * 1024;

/// How long everything takes. Another one only in tests.
pub struct Pace {
    /// Before each new try, without an event in between. The last one counts for all later ones.
    pub backoff_ms: &'static [u64],
    /// Before one of the first tries after a stream that had been open.
    pub after_drop: Duration,
    /// So many streams that open and bring nothing, and then the longer waits begin.
    pub drops: u32,
    /// The cloud sends something every 30 s. After so long without it the stream is dead.
    pub silence: Duration,
    /// After so long without an event the agent gives up, and whoever runs it sees that.
    pub hope: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            backoff_ms: &[1_000, 2_000, 5_000, 15_000, 30_000, 60_000],
            after_drop: Duration::from_secs(3),
            drops: 3,
            silence: Duration::from_secs(90),
            hope: Duration::from_secs(5 * 60),
        }
    }
}

pub enum Event {
    Connected { agent_id: String },
    RunAssigned { flow_run_id: String },
    /// The stream goes on, or is opened again.
    Problem(String),
}

pub enum End {
    Revoked { reason: String },
    Failed(String),
}

/// Why one stream is over.
enum Over {
    Dropped(String),
    NotOpened(String),
    End(End),
}

/// Until the agent has to stop. Whoever drops this closes the stream.
pub async fn follow(url: &str, bearer: &str, extra_ca: Option<&[u8]>, pace: Pace, mut on: impl FnMut(Event)) -> End {
    let opened = secure_url(url, "sseUrl").and_then(|url| Ok((Connection::new(&url, extra_ca)?, url)));
    let (connection, url) = match opened {
        Ok(opened) => opened,
        Err(why) => return End::Failed(why),
    };
    let headers = [("accept", "text/event-stream".to_string()), ("cache-control", "no-store".to_string()), ("authorization", bearer.to_string())];
    let (mut last_event, mut tries, mut drops) = (Instant::now(), 0, 0);
    loop {
        let silent_until = Instant::now() + pace.silence;
        let over = match timeout_at(silent_until, connection.open(&url[Position::BeforePath..Position::AfterQuery], &headers)).await {
            Err(_) => Over::NotOpened("the cloud does not answer".to_string()),
            Ok(Err(why)) => Over::Dropped(why),
            Ok(Ok(response)) => {
                let before = last_event;
                let over = read(response, silent_until, pace.silence, &mut last_event, &mut on).await;
                if last_event != before {
                    (tries, drops) = (0, 0);
                }
                over
            }
        };
        let (why, is_drop) = match over {
            Over::End(end) => return end,
            Over::Dropped(why) => (why, true),
            Over::NotOpened(why) => (why, false),
        };
        on(Event::Problem(why));
        drops = if is_drop { drops + 1 } else { pace.drops };
        let wait = if drops < pace.drops {
            pace.after_drop
        } else {
            drops = 0;
            tries += 1;
            jitter(pace.backoff_ms[(tries - 1).min(pace.backoff_ms.len() - 1)])
        };
        tokio::time::sleep_until((Instant::now() + wait).min(last_event + pace.hope)).await;
        if last_event.elapsed() >= pace.hope {
            let seconds = pace.hope.as_secs();
            return End::Failed(format!("SSE stream has been disconnected for >{seconds}s with no successful event — giving up (cloud unreachable)"));
        }
    }
}

async fn read(response: Response<Incoming>, mut silent_until: Instant, silence: Duration, last_event: &mut Instant, on: &mut impl FnMut(Event)) -> Over {
    let status = response.status();
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return Over::End(End::Failed(format!(
            "SSE stream rejected ({}) — session token revoked or expired; re-register with: kf-worker agent register",
            status.as_u16()
        )));
    }
    let is_stream = response.headers().get("content-type").is_some_and(|kind| kind.as_bytes().to_ascii_lowercase().starts_with(b"text/event-stream"));
    if status != StatusCode::OK || !is_stream {
        return Over::NotOpened(format!("the cloud answered {} instead of a stream of events", status.as_u16()));
    }
    let (mut body, mut parser) = (response.into_body(), IncrementalSseParser::default());
    loop {
        let frame = match timeout_at(silent_until, body.frame()).await {
            Err(_) => return Over::NotOpened(format!("Nothing came over the SSE stream for {}s, connecting again", silence.as_secs())),
            Ok(None) => return Over::Dropped("the cloud has closed the stream".to_string()),
            Ok(Some(Err(e))) => return Over::Dropped(e.to_string()),
            Ok(Some(Ok(frame))) => frame,
        };
        let Some(data) = frame.data_ref() else { continue };
        let Ok(events) = parser.feed(data, MAX_EVENT_BYTES) else {
            return Over::NotOpened("the cloud sent an event that is too large".to_string());
        };
        for SseEvent { event, data } in events {
            let data: Value = serde_json::from_str(&data).unwrap_or_default();
            let text = |name: &str| data[name].as_str().unwrap_or_default().to_string();
            // A name that is not known does not say that the cloud is well.
            if !matches!(event.as_str(), "connected" | "ping" | "run-assigned" | "revoked") {
                continue;
            }
            *last_event = Instant::now();
            silent_until = *last_event + silence;
            match event.as_str() {
                "connected" => on(Event::Connected { agent_id: text("agentId") }),
                "run-assigned" => on(match text("flowRunId") {
                    id if id.is_empty() => Event::Problem("run-assigned event missing flowRunId — skipping dispatch".to_string()),
                    flow_run_id => Event::RunAssigned { flow_run_id },
                }),
                "revoked" => {
                    let reason = Some(text("reason")).filter(|reason| !reason.is_empty());
                    return Over::End(End::Revoked { reason: reason.unwrap_or_else(|| "unknown".to_string()) });
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const OPEN: &str = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n";

    /// Gives each connection the next of `answers` and keeps it open, and the last one from then on.
    async fn play(answers: &'static [&'static str]) -> (Vec<String>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/stream", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut open = Vec::new();
            for number in 0.. {
                let (mut socket, _) = listener.accept().await.unwrap();
                let _ = socket.read(&mut [0; 2048]).await;
                let _ = socket.write_all(answers[number.min(answers.len() - 1)].as_bytes()).await;
                open.push(socket);
            }
        });
        let pace = Pace { backoff_ms: &[20], after_drop: Duration::from_millis(20), drops: 3, silence: Duration::from_millis(300), hope: Duration::from_millis(1200) };
        let mut seen = Vec::new();
        let end = follow(&url, "Bearer x", None, pace, |event| {
            seen.push(match event {
                Event::Connected { agent_id } => format!("connected {agent_id}"),
                Event::RunAssigned { flow_run_id } => format!("run {flow_run_id}"),
                Event::Problem(why) => why,
            })
        });
        let end = match tokio::time::timeout(Duration::from_secs(20), end).await.expect("it gives up by itself") {
            End::Revoked { reason } => format!("revoked {reason}"),
            End::Failed(why) => why,
        };
        (seen, end)
    }

    #[tokio::test]
    async fn a_silent_stream_is_opened_again_until_there_is_no_hope() {
        let (seen, end) = play(&["HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\nevent: connected\ndata: {\"agentId\":\"a\"}\n\n", OPEN]).await;
        assert_eq!(seen[0], "connected a");
        assert!(seen.len() > 2 && seen[1..].iter().all(|why| why.starts_with("Nothing came over the SSE stream")), "{seen:?}");
        assert!(end.contains("giving up (cloud unreachable)"), "{end}");
    }

    #[tokio::test]
    async fn a_cloud_that_takes_the_connection_and_says_nothing_is_given_up() {
        let (seen, end) = play(&[""]).await;
        assert!(seen.iter().all(|why| why == "the cloud does not answer"), "{seen:?}");
        assert!(end.contains("giving up"), "{end}");
    }

    #[tokio::test]
    async fn revoked_without_a_reason_ends_it() {
        let (seen, end) = play(&["HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\nevent: run-assigned\ndata: {\"flowRunId\":\"r\"}\n\nevent: revoked\ndata:\n\nevent: ping\ndata: {}\n\n"]).await;
        assert_eq!((seen, end), (vec!["run r".to_string()], "revoked unknown".to_string()));
    }

    #[tokio::test]
    async fn an_address_that_is_not_safe_is_not_used() {
        let end = follow("http://cloud.example.com/stream", "Bearer x", None, Pace::default(), |_| panic!("nothing is opened")).await;
        assert!(matches!(end, End::Failed(why) if why.starts_with("sseUrl: must use https://")));
    }
}
