//! The WebSocket server of `kf-worker triggers`: who gets in, wrong frames, limits, and its end. Most of it beside the Node runner.

mod triggers_support;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use hyper::HeaderMap;
use kf_engine::triggers::{Delivery, DeliveryLimit, Rejection, TriggerError, TriggerMessage};
use kf_worker::triggers::{PollFunction, RunningStream, StreamFunction, TriggerFunctions, TriggersServerOptions, TRIGGERS_WS_PATH};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;
use triggers_support::*;

fn hours(count: u64) -> Duration {
    Duration::from_secs(count * 3600)
}

async fn two_sides(node: Value, rust: TriggersServerOptions) -> [Side; 2] {
    [node_side(node).await, rust_side(rust, None).await]
}

fn start(kind: &str, name: &str) -> Value {
    let (vendor, component) = name.split_once('.').unwrap();
    json!({ "type": kind, "trigger": { "vendor": vendor, "componentName": component, "config": {} }, "creds": null, "receiveForMs": 1000, "hasOnRefused": true })
}

#[tokio::test(flavor = "multi_thread")]
async fn who_gets_in() {
    let sides = two_sides(json!({ "maxConnections": 2, "auth": { "token": TOKEN, "previousToken": "previous-token" } }), TriggersServerOptions { max_connections: Some(2), ..Default::default() }).await;
    let mut seen = Vec::new();
    for side in &sides {
        let mut all: Vec<Value> = Vec::new();
        let old = {
            let mut headers = signed(TOKEN, "old");
            headers.insert("x-internal-timestamp", "1700000000".parse().unwrap());
            headers
        };
        let without = |name: &str| {
            let mut headers = signed(TOKEN, name);
            headers.remove(name);
            headers
        };
        for headers in [HeaderMap::new(), signed("wrong", "1"), old, without("x-internal-nonce"), without("x-internal-sig-version"), without("x-internal-signature")] {
            let (status, body) = side.connect_with(headers).await.err().expect("no way in");
            all.push(json!([status, body]));
        }
        drop(side.connect_with(signed(TOKEN, "twice")).await.ok().expect("the first time"));
        all.push(json!(side.connect_with(signed(TOKEN, "twice")).await.err().unwrap()));
        assert_eq!(all.last().unwrap()[0], 409);
        drop(side.connect_with(signed("previous-token", "previous")).await.ok().expect("the token before"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        all.push(json!(side.health().await));
        let held = (side.connect().await, side.connect().await);
        all.push(json!(side.health().await));
        all.push(json!(side.connect_with(signed(TOKEN, "third")).await.err().unwrap()));
        assert_eq!(all.last().unwrap()[0], 429);
        drop(held);
        for (method, path) in [("GET", "/"), ("POST", "/healthz"), ("GET", TRIGGERS_WS_PATH), ("GET", "/healthz?x=1")] {
            let (status, body) = request(side.port, method, path, String::new()).await;
            all.push(json!([method, path, status, if status == 200 { String::new() } else { body }]));
        }
        all.push(json!(side.warnings().await.into_iter().filter(|text| text.contains("auth")).collect::<Vec<_>>()));
        seen.push(all);
    }
    assert_same("who gets in", &seen[0], &seen[1]);
    println!("{}", pretty(&seen[1]));
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_frames() {
    let sides = two_sides(json!({}), TriggersServerOptions::default()).await;
    let text = |value: &str| vec![Message::text(value.to_string())];
    let json = |values: &[Value]| values.iter().map(|value| Message::text(value.to_string())).collect::<Vec<_>>();
    let cases = [
        ("binary", vec![Message::binary(vec![1, 2])]),
        ("no JSON", text("{")),
        ("empty", text("")),
        ("null", text("null")),
        ("array", text("[]")),
        ("no type", text("{}")),
        ("type is a number", text("{\"type\":1}")),
        ("unknown type", text("{\"type\":\"x\"}")),
        ("too large", vec![Message::text("x".repeat(4 * 1024 * 1024 + 1))]),
        ("unknown poll", json(&[start("start_poll", "a.b")])),
        ("unknown stream", json(&[start("start_stream", "a.b")])),
        ("poll as stream", json(&[start("start_stream", "sqs.sqs-receive-messages")])),
        ("nothing to stop", json(&[json!({ "type": "stop_stream" }), start("start_poll", "a.b")])),
        ("answers nobody waits for", json(&[json!({ "type": "ack", "callId": "x" }), json!({ "type": "body_req", "callId": "x" }), json!({ "type": "nack", "callId": "x", "error": { "message": "x" } }), json!({ "type": "abort" }), start("start_poll", "a.b")])),
        ("two starts", json(&[start_sqs(json!({})), start_sqs(json!({}))])),
        ("no call", vec![]),
    ];
    for (name, messages) in cases {
        let [node, rust] = futures_util::future::join_all(sides.iter().map(async |side| {
            let mut client = side.connect().await;
            for message in &messages {
                client.send_raw(message.clone()).await;
            }
            let mut frames = Vec::new();
            loop {
                frames.push(client.next().await);
                if frames.last().unwrap().get("close").is_some() {
                    return frames;
                }
            }
        }))
        .await
        .try_into()
        .unwrap();
        assert_same(name, &node, &rust);
        println!("same: {name} {}", rust.last().unwrap());
    }
    assert_eq!(sides[1].health().await.1["connections"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn places_for_polls_and_lost_partners() {
    let rust = TriggersServerOptions { max_polls: Some(1), place_wait: Some(Duration::from_millis(300)), ping_interval: Some(Duration::from_millis(400)), ..Default::default() };
    let sides = two_sides(json!({ "maxPolls": 1, "placeWaitMs": 300, "pingIntervalMs": 400 }), rust).await;
    let content = json!({ "sqs": [{ "id": "m0", "body": "1" }] });
    let mut seen = Vec::new();
    for side in &sides {
        side.seed(content.clone()).await;
        let mut first = side.connect().await;
        first.send(start_sqs(json!({ "receiveForMs": 0 }))).await;
        let message = first.next().await;
        // `first` answers pings only while it is read.
        let busy = side.connect().await.talk(start_sqs(json!({})), ack);
        let (busy, _) = tokio::join!(busy, tokio::time::timeout(Duration::from_millis(700), first.next()));
        first.send(json!({ "type": "ack", "callId": message["callId"] })).await;
        let end = [first.next().await, first.next().await];
        let after = side.connect().await.talk(start_sqs(json!({ "maxWaitSeconds": 0 })), ack).await;

        // A partner that is there and does not answer.
        side.seed(content.clone()).await;
        let mut silent = side.connect().await;
        silent.send(start_sqs(json!({}))).await;
        silent.next().await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let health = side.health().await;
        let asked = side.asked().await;
        seen.push([busy, end.to_vec(), after, vec![json!(health)], asked, vec![json!(side.warnings().await)]].concat());
    }
    assert_same("places", &seen[0], &seen[1]);
    println!("{}", pretty(&seen[1]));
    assert!(seen[1].iter().any(|frame| frame["error"]["code"] == "BUSY"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_end_waits_for_answers() {
    let sides = two_sides(json!({ "drainTimeoutMs": 2000 }), TriggersServerOptions { drain_timeout: Some(Duration::from_secs(2)), ..Default::default() }).await;
    let mut seen = Vec::new();
    for mut side in sides {
        side.seed(json!({ "sqs": [{ "id": "m0", "body": "1" }, { "id": "m1", "body": "1" }] })).await;
        let mut idle = side.connect().await;
        let mut busy = side.connect().await;
        busy.send(start_sqs(json!({}))).await;
        let message = busy.next().await;
        let port = side.port;
        let started = Instant::now();
        // Moved, so that the connections are gone when it is done.
        let work = async move {
            let mut frames = vec![idle.next().await];
            drop(idle);
            tokio::time::sleep(Duration::from_millis(500)).await;
            frames.push(json!(request(port, "GET", "/healthz", String::new()).await));
            busy.send(json!({ "type": "ack", "callId": message["callId"] })).await;
            frames.extend([busy.next().await, busy.next().await]);
            frames
        };
        let ((), mut frames) = tokio::join!(side.stop(), work);
        assert!(started.elapsed() < Duration::from_millis(1900), "{:?}", started.elapsed());
        frames.extend(side.asked().await);
        assert_eq!(frames.last().unwrap()["action"], "DeleteMessageBatch");
        seen.push(frames);
    }
    assert_same("the end", &seen[0], &seen[1]);
    println!("{}", pretty(&seen[1]));

    // Nobody answers.
    let mut side = rust_side(TriggersServerOptions { drain_timeout: Some(Duration::from_secs(1)), ..Default::default() }, None).await;
    side.seed(json!({ "sqs": [{ "id": "m0", "body": "1" }] })).await;
    let mut busy = side.connect().await;
    busy.send(start_sqs(json!({}))).await;
    busy.next().await;
    let started = Instant::now();
    side.stop().await;
    println!("the end with a silent partner took {:?}", started.elapsed());
    assert!(started.elapsed() < Duration::from_secs(4));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!side.asked().await.iter().any(|asked| asked["action"] == "DeleteMessageBatch"));
}

/// Functions of this test in the place of the real ones.
fn functions(polls: Vec<(&str, PollFunction)>, streams: Vec<(&str, StreamFunction)>) -> Option<TriggerFunctions> {
    Some(TriggerFunctions {
        polls: polls.into_iter().map(|(name, function)| (name.to_string(), function)).collect::<HashMap<_, _>>(),
        streams: streams.into_iter().map(|(name, function)| (name.to_string(), function)).collect::<HashMap<_, _>>(),
    })
}

fn message(id: &str, limit: Option<DeliveryLimit>) -> TriggerMessage {
    TriggerMessage { id: id.to_string(), delivery_limit: limit, ..Default::default() }
}

#[tokio::test(flavor = "multi_thread")]
async fn functions_that_misbehave() {
    let panics: PollFunction = Arc::new(|_, _| async { panic!("a mistake") }.boxed());
    let many: PollFunction = Arc::new(|call, _| {
        async move {
            let all = (0..4).map(|i| call.dispatcher.deliver(message(&format!("m{i}"), None), Delivery::Message));
            let answers = futures_util::future::join_all(all).await;
            assert!(answers.iter().all(|answer| matches!(answer, Err(Rejection::Failed(_)))), "{answers:?}");
            Ok(None)
        }
        .boxed()
    });
    let hangs: PollFunction = Arc::new(|_, _| tokio::time::sleep(hours(1)).map(|()| Ok(None)).boxed());
    let crashes: StreamFunction = Arc::new(|call| {
        async move {
            let running: RunningStream = async move {
                let refused = call.dispatcher.deliver(message("m", None), Delivery::Refused("why".to_string())).await;
                Err(TriggerError::plain(format!("{refused:?} {}", call.dispatcher.notes_refused())))
            }
            .boxed();
            Ok(Some(running))
        }
        .boxed()
    });
    let options = TriggersServerOptions { functions: functions(vec![("t.panics", panics), ("t.many", many), ("t.hangs", hangs)], vec![("t.crashes", crashes)]), max_unanswered: Some(3), max_polls: Some(1), place_wait: Some(Duration::from_secs(40)), max_streams: Some(1), ..Default::default() };
    let side = rust_side(options, None).await;

    let frames = side.connect().await.talk(start("start_poll", "t.panics"), |_| vec![]).await;
    assert!(frames[0]["type"] == "poll_error" && frames[1]["close"] == 1000, "{frames:?}");
    let frames = side.connect().await.talk(start("start_poll", "t.many"), |_| vec![]).await;
    assert!(frames.len() == 4 && frames[3]["close"] == 1008, "{frames:?}");
    let frames = side.connect().await.talk(start("start_stream", "t.crashes"), |frame| if frame["type"] == "on_refused" { ack(frame) } else { vec![] }).await;
    assert!(frames[2]["type"] == "stream_crashed" && frames[2]["error"]["message"] == "Ok(()) true", "{frames:?}");

    // The place for a second stream.
    let mut first = side.connect().await;
    first.send(start("start_stream", "t.crashes")).await;
    assert_eq!(first.next().await["type"], "stream_started");
    let frames = side.connect().await.talk(start("start_stream", "t.crashes"), |_| vec![]).await;
    assert!(frames[0]["error"]["code"] == "BUSY" && frames[1]["reason"] == "busy", "{frames:?}");
    drop(first);

    // A poll that does not end keeps its place for 30 s after its connection.
    let mut hanging = side.connect().await;
    hanging.send(start("start_poll", "t.hangs")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(hanging);
    let started = Instant::now();
    let frames = side.connect().await.talk(start("start_poll", "t.panics"), |_| vec![]).await;
    println!("the place came free after {:?}", started.elapsed());
    assert!(started.elapsed() > Duration::from_secs(29) && frames[0]["error"]["code"].is_null(), "{frames:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn many_connections_at_once() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let quick: PollFunction = Arc::new(move |call, _| {
        let calls = Arc::clone(&counted);
        async move {
            for i in 0..20 {
                call.dispatcher.deliver(message(&i.to_string(), None), Delivery::Message).await.unwrap();
                calls.fetch_add(1, Ordering::SeqCst);
            }
            Ok(None)
        }
        .boxed()
    });
    let side = rust_side(TriggersServerOptions { functions: functions(vec![("t.quick", quick)], vec![]), ..Default::default() }, None).await;
    let all = futures_util::future::join_all((0..300).map(async |_| side.connect().await.talk(start("start_poll", "t.quick"), |frame| if frame["type"] == "on_message" { ack(frame) } else { vec![] }).await)).await;
    assert!(all.iter().all(|frames| frames.len() == 22 && frames[20]["type"] == "poll_result"));
    assert_eq!(calls.load(Ordering::SeqCst), 6000);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(side.health().await.1["connections"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn as_a_program() {
    let run = |env: &[(&str, &str)]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_kf-worker"))
            .args(["triggers", "--port", "0"])
            .env_clear()
            .envs(env.iter().copied())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let refused = run(&[("SVC_INTERNAL_TOKEN", "x"), ("PROBE_INTERNAL_TOKEN", "x")]).wait_with_output().unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&refused.stderr).trim(), "Refusing to start triggers mode: TRIGGERS_INTERNAL_TOKEN must be set and non-empty.");

    let child = run(&[("TRIGGERS_INTERNAL_TOKEN", "x"), ("TRIGGERS_MAX_POLLS", "7 places"), ("TRIGGERS_MAX_STREAMS", "-1")]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(std::process::Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap().success());
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout);
    println!("{text}");
    for part in ["triggers ws server started", "\"maxPolls\":7", "\"maxStreams\":256", "\"maxConnections\":512", "\"maxUnanswered\":64", "triggers ws server stopped"] {
        assert!(text.contains(part), "{part}");
    }
}
