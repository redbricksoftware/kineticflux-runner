//! Streams of Kafka with a real broker: the same topic and the same messages for the Node runner and for `kf-worker triggers`, each with
//! its own group. A new broker for each run is best: two tests stop it for a while. Needs `tests/tools/kafka.sh kf-h-kafka 59292`, and `KF_TEST_KAFKA_PORT=59292 KF_TEST_KAFKA_CONTAINER=kf-h-kafka`.

mod triggers_support;

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use kf_worker::triggers::TriggersServerOptions;
use serde_json::{json, Value};
use triggers_support::*;

fn port() -> u16 {
    std::env::var("KF_TEST_KAFKA_PORT").expect("KF_TEST_KAFKA_PORT").parse().unwrap()
}

fn creds(mechanism: &str, password: &str) -> Value {
    json!({ "authType": "KAFKA_SASL", "creds": { "brokers": format!("{BROKER_HOST}:{}", port()), "saslMechanism": mechanism, "username": "app", "password": password, "ssl": false } })
}

fn start(topic: &str, group: &str) -> Value {
    json!({
        "type": "start_stream", "hasOnRefused": true, "creds": creds("PLAIN", "plain-pw"),
        "trigger": { "vendor": "kafka", "componentName": "kafka-consume", "config": { "organizationId": "org", "topic": topic, "groupId": format!("{topic}-{group}") } },
    })
}

struct Lab {
    sides: [Side; 2],
}

impl Lab {
    async fn new() -> Self {
        // These clients answer pings only while they are read.
        let rust = TriggersServerOptions { max_streams: Some(8), ping_interval: Some(Duration::from_secs(300)), ..Default::default() };
        let sides = [node_side(json!({ "maxStreams": 8, "pingIntervalMs": 300_000 })).await, rust_side(rust, Some(port())).await];
        sides[0].kafka("connect", json!({ "broker": format!("{BROKER_HOST}:{}", port()), "username": "app", "password": "plain-pw" })).await;
        Self { sides }
    }

    /// The name of a new topic.
    async fn topic(&self, name: &str, partitions: u32) -> String {
        let topic = format!("{name}-{}", &uuid::Uuid::new_v4().to_string()[..8]);
        self.kafka("createTopic", json!({ "topic": topic, "numPartitions": partitions })).await;
        topic
    }

    async fn kafka(&self, call: &str, args: Value) -> Value {
        self.sides[0].kafka(call, args).await
    }

    async fn send(&self, topic: &str, messages: Value) {
        self.kafka("send", json!({ "topic": topic, "messages": messages })).await;
    }

    async fn positions(&self, topic: &str, side: &Side) -> Value {
        self.kafka("positions", json!({ "topic": topic, "groupId": format!("{topic}-{}", side.name) })).await
    }

    /// The same talk with both, which must give the same, as well as the same positions.
    async fn both<'a, F: Future<Output = Vec<Value>>>(&'a self, what: &str, topic: &'a str, talk: impl Fn(&'a Side, Value) -> F) -> Vec<Value> {
        let one = async |side: &'a Side| {
            let mut seen = talk(side, start(topic, side.name)).await;
            seen.push(self.positions(topic, side).await);
            seen
        };
        let (node, rust) = tokio::join!(one(&self.sides[0]), one(&self.sides[1]));
        assert_same(what, &node, &rust);
        println!("same: {what}, positions {}", rust.last().unwrap());
        rust
    }
}

/// A stream that has started.
async fn open(side: &Side, start: Value) -> Client {
    let mut client = side.connect().await;
    client.send(start).await;
    let frame = client.next().await;
    assert_eq!(frame["type"], "stream_started", "{}: {frame}", side.name);
    client
}

/// Takes `count` messages and gives them by their id, without the ids of the calls.
async fn take(client: &mut Client, count: usize) -> Vec<Value> {
    let mut seen = Vec::new();
    while seen.len() < count {
        let mut frame = client.next().await;
        assert!(frame["type"] == "on_message" || frame["type"] == "on_refused", "{frame}");
        client.send(json!({ "type": "ack", "callId": frame["callId"] })).await;
        frame.as_object_mut().unwrap().remove("callId");
        seen.push(frame);
    }
    seen.sort_by_key(|frame| frame["message"]["id"].as_str().unwrap().to_string());
    seen
}

async fn stop(mut client: Client) {
    client.send(json!({ "type": "stop_stream" })).await;
    assert_eq!(client.next().await["type"], "stream_stopped");
    assert_eq!(client.next().await, json!({ "close": 1000, "reason": "stream stopped" }));
}

fn ids(frames: &[Value]) -> Vec<&str> {
    frames.iter().filter_map(|frame| frame["message"]["id"].as_str()).collect()
}

fn pause(ms: u64) -> tokio::time::Sleep {
    tokio::time::sleep(Duration::from_millis(ms))
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_and_positions() {
    let lab = Lab::new().await;
    let topic = lab.topic("basics", 3).await;
    lab.send(&topic, json!([{ "partition": 0, "value": "before the trigger" }])).await;
    // Both are in when the messages come.
    let both_in = tokio::sync::Barrier::new(3);
    let run = |side, start| {
        let both_in = &both_in;
        async move {
            let mut client = open(side, start).await;
            both_in.wait().await;
            let seen = take(&mut client, 7).await;
            stop(client).await;
            seen
        }
    };
    let send = async {
        both_in.wait().await;
        lab.send(&topic, json!([
            { "partition": 0, "value": "{\"a\":1}", "key": "k", "headers": { "h": "1", "é": "ü", "partition": "mine", "twice": ["a", "b"] } },
            { "partition": 0, "value": null }, { "partition": 0, "value": "" }, { "partition": 1, "value": "plain" }, { "partition": 1, "value": "x".repeat(70_000) },
            { "partition": 1, "value": "[1,{\"b\":2}]" }, { "partition": 0, "value": "last" },
        ])).await;
    };
    let (seen, ()) = tokio::join!(lab.both("a new group", &topic, run), send);
    println!("{}", pretty(&seen));
    assert!(!seen.iter().any(|frame| frame.to_string().contains("before the trigger")));
    assert_eq!(seen.last().unwrap(), &json!([[0, "5"], [1, "3"], [2, "0"]]));

    // What comes while it is away. Also in a partition that is new.
    lab.kafka("addPartitions", json!({ "topic": topic, "count": 4 })).await;
    lab.send(&topic, json!([{ "partition": 2, "value": "1" }, { "partition": 3, "value": "2" }, { "partition": 0, "value": "3" }])).await;
    let resume = |count| move |side, start| async move {
        let mut client = open(side, start).await;
        let seen = take(&mut client, count).await;
        stop(client).await;
        seen
    };
    let seen = lab.both("while it was away", &topic, resume(3)).await;
    assert!(ids(&seen).contains(&format!("{topic}-3-0").as_str()));

    // No, and then yes. What is never to run.
    lab.send(&topic, json!([{ "partition": 0, "value": "4" }, { "partition": 0, "value": "5" }, { "partition": 0, "value": "6" }])).await;
    let seen = lab.both("no, no, yes", &topic, |side, start| async move {
        let mut client = open(side, start).await;
        let mut seen = Vec::new();
        for error in [json!({ "message": "no" }), json!({ "message": "no", "stopBatch": true }), json!({ "message": "never", "code": "MESSAGE_REFUSED" })] {
            let mut frame = client.next().await;
            client.send(json!({ "type": "nack", "callId": frame["callId"], "error": error })).await;
            frame.as_object_mut().unwrap().remove("callId");
            seen.push(frame);
        }
        seen.extend(take(&mut client, 3).await);
        stop(client).await;
        seen
    }).await;
    assert_eq!(ids(&seen)[..4].iter().collect::<HashSet<_>>().len(), 1, "the same one again");
    assert_eq!(seen[3]["reason"], "never");

    // Without an answer it comes again, in the next stream.
    lab.send(&topic, json!([{ "partition": 1, "value": "7" }, { "partition": 1, "value": "8" }])).await;
    let seen = lab.both("svc vanishes", &topic, |side, start| async move {
        let mut client = open(side, start.clone()).await;
        let mut seen = take(&mut client, 1).await;
        seen.push(json!(client.next().await["message"]));
        drop(client);
        let mut client = open(side, start).await;
        seen.extend(take(&mut client, 1).await);
        stop(client).await;
        seen
    }).await;
    assert_eq!(seen[1]["id"], seen[2]["message"]["id"]);

    // Aborted transactions.
    lab.kafka("aborted", json!({ "topic": topic, "messages": [{ "partition": 1, "value": "never" }] })).await;
    // The broker writes the end of the transaction a little later.
    pause(500).await;
    lab.send(&topic, json!([{ "partition": 1, "value": "9" }])).await;
    let seen = lab.both("aborted", &topic, resume(1)).await;
    assert!(seen[0].to_string().contains("\"9\""));
    lab.kafka("aborted", json!({ "topic": topic, "messages": [{ "partition": 1, "value": "never" }] })).await;
    for side in &lab.sides {
        let client = open(side, start(&topic, side.name)).await;
        pause(8000).await;
        stop(client).await;
        println!("{} behind an aborted end: {}", side.name, lab.positions(&topic, side).await);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn positions_that_are_gone() {
    let lab = Lab::new().await;
    for (what, position) in [("deleted", 1), ("behind the end", 900)] {
        let topic = lab.topic("gone", 1).await;
        lab.send(&topic, (0..10).map(|i| json!({ "partition": 0, "value": i.to_string() })).collect()).await;
        for side in &lab.sides {
            lab.kafka("setPositions", json!({ "topic": topic, "groupId": format!("{topic}-{}", side.name), "partitions": [{ "partition": 0, "offset": position.to_string() }] })).await;
        }
        lab.kafka("deleteRecords", json!({ "topic": topic, "offset": "6" })).await;
        let seen = lab.both(what, &topic, |side, start| async move {
            let mut client = open(side, start).await;
            let seen = take(&mut client, 4).await;
            stop(client).await;
            let warnings: Vec<_> = side.warnings().await.into_iter().filter(|text| text.contains("not in the log")).map(|text| text.replace("-node)", "-rust)")).collect();
            [seen, vec![json!(warnings.last())]].concat()
        }).await;
        println!("{}", seen[4]);
        assert!(ids(&seen)[0].ends_with("-0-6"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_that_never_run() {
    let lab = Lab::new().await;
    let topic = lab.topic("unfit", 1).await;
    for side in &lab.sides {
        stop(open(side, start(&topic, side.name)).await).await;
    }
    let mib = 1024 * 1024;
    for message in [json!({ "size": 10 * mib + 1 }), json!({ "value": "x", "headerCount": 50_001 }), json!({ "value": "x", "headerSize": mib }), json!({ "value": "x", "headerSize": mib - 7 }), json!({ "size": 10 * mib }), json!({ "value": "fine" })] {
        lab.send(&topic, json!([message])).await;
    }
    let seen = lab.both("unfit", &topic, |side, start| async move {
        let mut client = open(side, start).await;
        let seen = take(&mut client, 6).await;
        stop(client).await;
        // The header itself would fill the screen.
        seen.into_iter().map(|mut frame| { if let Some(big) = frame["message"]["metadata"].get_mut("big") { *big = json!(big.as_str().unwrap().len()) } frame }).collect()
    }).await;
    println!("{}", pretty(&seen));
    assert_eq!(seen.iter().filter(|frame| frame["type"] == "on_refused").count(), 3);

    lab.send(&topic, json!([{ "value": "x", "headerCount": 50_001 }])).await;
    let seen = lab.both("nobody notes it down", &topic, |side, mut start| async move {
        start["hasOnRefused"] = json!(false);
        side.connect().await.talk(start, |_| vec![]).await
    }).await;
    println!("{}", pretty(&seen));
    assert_eq!(seen[1]["type"], "stream_crashed");
}

#[tokio::test(flavor = "multi_thread")]
async fn connections() {
    let lab = Lab::new().await;
    let topic = lab.topic("connections", 1).await;
    for creds in [creds("SCRAM-SHA-256", "scram-pw"), creds("SCRAM-SHA-512", "scram-pw")] {
        lab.both("SCRAM", &topic, |side, start| { let start = with(start, json!({ "creds": creds.clone() })); async move { stop(open(side, start).await).await; vec![] } }).await;
    }
    let closed = { let mut creds = creds("PLAIN", "plain-pw"); creds["creds"]["brokers"] = json!(format!("{BROKER_HOST}:1")); creds };
    let private = { let mut creds = creds("PLAIN", "plain-pw"); creds["creds"]["brokers"] = json!("127.0.0.1:9092"); creds };
    let config = |config: Value| json!({ "trigger": { "vendor": "kafka", "componentName": "kafka-consume", "config": config } });
    for (what, change) in [
        ("password", json!({ "creds": creds("PLAIN", "wrong") })), ("SCRAM password", json!({ "creds": creds("SCRAM-SHA-256", "wrong") })), ("closed port", json!({ "creds": closed })), ("private address", json!({ "creds": private })),
        ("no connection", json!({ "creds": null })), ("no topic", config(json!({}))), ("topic is a number", config(json!({ "topic": 5 }))), ("unknown topic", config(json!({ "topic": "nowhere", "groupId": "g" }))),
    ] {
        let mut ends = Vec::new();
        for side in &lab.sides {
            let started = Instant::now();
            let frames = side.connect().await.talk(with(start(&topic, side.name), change.clone()), |_| vec![]).await;
            println!("{what}: {} after {:?}: {}", side.name, started.elapsed(), frames[0]);
            ends.push(json!([frames.len(), frames[0]["type"], frames[0]["error"]["code"], frames[0]["error"]["retryable"], frames.last()]));
        }
        assert_eq!(ends[0], ends[1], "{what}");
    }

    // The group without a name of its own.
    for ids in [json!({}), json!({ "triggerId": "t" }), json!({ "flowId": "f", "vertexId": "v" }), json!({ "flowId": "f" })] {
        let config = with(json!({ "topic": topic, "connectorInstanceId": "c" }), ids.clone());
        let start = with(start(&topic, ""), json!({ "trigger": { "vendor": "kafka", "componentName": "kafka-consume", "config": config } }));
        let identity = match (ids["triggerId"].as_str(), ids["flowId"].as_str(), ids["vertexId"].as_str()) { (Some(t), _, _) => format!(":{t}"), (_, Some(f), Some(v)) => format!(":{f}:{v}"), _ => String::new() };
        let group = format!("kf-{}", &kf_worker::svc_client::sha256_hex(&format!("c:{topic}{identity}"))[..16]);
        for side in &lab.sides {
            let client = open(side, start.clone()).await;
            assert_eq!(lab.kafka("members", json!({ "groupId": group })).await, 1, "{}", side.name);
            stop(client).await;
            assert_eq!(lab.kafka("members", json!({ "groupId": group })).await, 0, "{} leaves", side.name);
        }
    }

    // The ninth stream.
    let mut streams = Vec::new();
    for i in 0..8 {
        streams.push(open(&lab.sides[1], start(&topic, &format!("many-{i}"))).await);
    }
    let frames = lab.sides[1].connect().await.talk(start(&topic, "many"), |_| vec![]).await;
    assert_eq!(frames[0]["error"]["message"], "This process has its 8 streams (TRIGGERS_MAX_STREAMS)");
}

/// Members come and go while messages arrive. Every message must be taken, and only those without a commit may come twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_that_changes() {
    let lab = Lab::new().await;
    for side in &lab.sides {
        let topic = lab.topic("group", 4).await;
        let (taken, mut all) = tokio::sync::mpsc::unbounded_channel();
        let member = |name: &'static str, stop_after: Option<usize>, vanish: bool| {
            let (taken, start) = (taken.clone(), start(&topic, side.name));
            async move {
                let mut client = open(side, start).await;
                let mut count = 0;
                while stop_after.is_none_or(|most| count < most) {
                    let Ok(frame) = tokio::time::timeout(Duration::from_secs(12), client.next()).await else { break };
                    assert_eq!(frame["type"], "on_message", "{} {name}: {frame}", side.name);
                    pause(5).await;
                    count += 1;
                    if vanish && Some(count) == stop_after {
                        // It had the message and nobody knows what became of it.
                        return (name, count);
                    }
                    taken.send((name, frame["message"]["id"].as_str().unwrap().to_string())).unwrap();
                    client.send(json!({ "type": "ack", "callId": frame["callId"] })).await;
                }
                client.send(json!({ "type": "stop_stream" })).await;
                loop {
                    let frame = client.next().await;
                    if frame["type"] == "on_message" {
                        taken.send((name, frame["message"]["id"].as_str().unwrap().to_string())).unwrap();
                        client.send(json!({ "type": "ack", "callId": frame["callId"] })).await;
                    } else {
                        assert_eq!(frame["type"], "stream_stopped", "{frame}");
                        return (name, count);
                    }
                }
            }
        };
        let send = async {
            pause(4000).await;
            for batch in 0..60 {
                lab.send(&topic, (0..20).map(|i| json!({ "partition": i % 4, "value": format!("{batch}-{i}") })).collect()).await;
                pause(150).await;
            }
        };
        let counts = tokio::join!(
            member("stays", None, false),
            async { pause(6000).await; member("stops", Some(60), false).await },
            async { pause(8000).await; member("vanishes", Some(40), true).await },
            async { pause(11_000).await; member("late", None, false).await },
            send,
        );
        drop(taken);
        let mut times: BTreeMap<String, usize> = BTreeMap::new();
        while let Some((_, id)) = all.recv().await {
            *times.entry(id).or_default() += 1;
        }
        let twice = times.values().filter(|times| **times > 1).count();
        println!("{}: {counts:?}, {} messages, {twice} came twice, positions {}", side.name, times.len(), lab.positions(&topic, side).await);
        assert!(twice <= 2, "{}: only what was in work when the group changed: {twice}", side.name);
        assert_eq!(times.len(), 1200, "{}: none may be lost", side.name);
        assert_eq!(lab.positions(&topic, side).await, json!([[0, "300"], [1, "300"], [2, "300"], [3, "300"]]));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_answers_and_a_restart_of_the_broker() {
    let lab = Lab::new().await;
    let side = &lab.sides[1];
    let topic = lab.topic("slow", 2).await;
    let mut first = open(side, start(&topic, side.name)).await;
    lab.send(&topic, (0..10).map(|i| json!({ "partition": i % 2, "value": i.to_string() })).collect()).await;
    let held = first.next().await;
    // Longer than a session, and a member joins meanwhile.
    pause(20_000).await;
    let mut second = open(side, start(&topic, side.name)).await;
    pause(15_000).await;
    first.send(json!({ "type": "ack", "callId": held["callId"] })).await;
    let mut seen = vec![held["message"]["id"].clone()];
    for client in [&mut first, &mut second] {
        while let Ok(frame) = tokio::time::timeout(Duration::from_secs(3), client.next()).await {
            assert_eq!(frame["type"], "on_message", "{frame}");
            client.send(json!({ "type": "ack", "callId": frame["callId"] })).await;
            seen.push(frame["message"]["id"].clone());
        }
    }
    println!("slow: {seen:?}");
    let different: HashSet<_> = seen.iter().map(Value::to_string).collect();
    assert_eq!(different.len(), 10);
    assert!(seen.len() <= 11, "only the one that was held can come twice");
    stop(second).await;

    let container = std::env::var("KF_TEST_KAFKA_CONTAINER").expect("KF_TEST_KAFKA_CONTAINER");
    lab.send(&topic, json!([{ "partition": 0, "value": "before" }])).await;
    assert_eq!(take(&mut first, 1).await[0]["message"]["body"]["text"], "\"before\"");
    assert!(std::process::Command::new("docker").args(["restart", "-t", "5", &container]).output().unwrap().status.success());
    let started = Instant::now();
    loop {
        pause(1000).await;
        let (_, sent) = (pause(0).await, tokio::time::timeout(Duration::from_secs(20), request_send(side, &topic)).await);
        if sent == Ok(true) {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(90), "the broker did not come back");
    }
    let after = take(&mut first, 1).await;
    println!("after the restart: {} at {:?}, warnings {:#?}", after[0]["message"]["body"]["text"], started.elapsed(), side.warnings().await);
    stop(first).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broker_that_hangs() {
    let lab = Lab::new().await;
    let side = &lab.sides[1];
    let container = std::env::var("KF_TEST_KAFKA_CONTAINER").expect("KF_TEST_KAFKA_CONTAINER");
    let docker = |command: &str| assert!(std::process::Command::new("docker").args([command, &container]).output().unwrap().status.success());
    let topic = lab.topic("hangs", 1).await;
    for with_message in [false, true] {
        let mut client = open(side, start(&topic, side.name)).await;
        let held = if with_message {
            lab.send(&topic, json!([{ "value": "1" }])).await;
            Some(client.next().await)
        } else {
            None
        };
        docker("pause");
        pause(7000).await;
        if let Some(held) = held {
            client.send(json!({ "type": "ack", "callId": held["callId"] })).await;
        }
        let started = Instant::now();
        client.send(json!({ "type": "stop_stream" })).await;
        let last = client.next().await;
        docker("unpause");
        println!("a broker that hangs: {last} after {:?}", started.elapsed());
        assert_eq!(last["type"], "stream_stopped");
        assert!(started.elapsed() < Duration::from_secs(15), "svc waits no longer");
        pause(2000).await;
    }
}

/// With a new producer: `false` if the broker is not there.
async fn request_send(side: &Side, topic: &str) -> bool {
    let connect = json!({ "op": "kafka", "call": "connect", "args": { "broker": format!("{BROKER_HOST}:{}", port()), "username": "app", "password": "plain-pw" } });
    let send = json!({ "op": "kafka", "call": "send", "args": { "topic": topic, "messages": [{ "partition": 0, "value": "after" }] } });
    side.try_lab(connect).await && side.try_lab(send).await
}

/// The topic goes away under the stream.
#[tokio::test(flavor = "multi_thread")]
async fn a_topic_that_is_deleted() {
    let lab = Lab::new().await;
    for side in &lab.sides {
        let topic = lab.topic("deleted", 1).await;
        let mut client = open(side, start(&topic, side.name)).await;
        lab.kafka("deleteTopic", json!({ "topic": topic })).await;
        let started = Instant::now();
        pause(8000).await;
        // Made again with its old name.
        lab.kafka("createTopic", json!({ "topic": topic })).await;
        pause(1000).await;
        lab.send(&topic, json!([{ "value": "new" }])).await;
        let next = tokio::time::timeout(Duration::from_secs(35), client.next()).await;
        println!("{}: after {:?} {next:?}; {:#?}", side.name, started.elapsed(), side.warnings().await);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn speed() {
    let lab = Lab::new().await;
    let topic = lab.topic("speed", 4).await;
    let count = 10_000;
    for side in &lab.sides {
        stop(open(side, start(&topic, side.name)).await).await;
    }
    for _ in 0..10 {
        lab.send(&topic, (0..count / 10).map(|i| json!({ "partition": i % 4, "value": format!("{{\"n\":{i},\"text\":\"{}\"}}", "x".repeat(500)) })).collect()).await;
    }
    for side in &lab.sides {
        let mut client = open(side, start(&topic, side.name)).await;
        let started = Instant::now();
        take(&mut client, count).await;
        println!("{}: {count} messages in {:?}", side.name, started.elapsed());
        stop(client).await;
        assert_eq!(lab.positions(&topic, side).await, json!([[0, "2500"], [1, "2500"], [2, "2500"], [3, "2500"]]));
    }
}

/// The client of svc itself, with both servers.
#[tokio::test(flavor = "multi_thread")]
async fn the_client_of_svc() {
    let lab = Lab::new().await;
    let topic = lab.topic("svc", 1).await;
    for side in &lab.sides {
        stop(open(side, start(&topic, side.name)).await).await;
    }
    lab.send(&topic, json!([{ "value": "{\"a\":1}", "headers": { "h": "1" } }])).await;
    lab.send(&topic, json!([{ "value": "x", "headerCount": 50_001 }])).await;
    lab.send(&topic, json!([{ "value": "x".repeat(300_000) }])).await;
    let mut seen = Vec::new();
    for side in &lab.sides {
        let start = start(&topic, side.name);
        let input = json!({ "url": format!("http://127.0.0.1:{}", side.port), "token": TOKEN, "heap": 1 << 28, "stream": [start["trigger"], start["creds"]] });
        seen.push([run_svc_client(input).await, vec![lab.positions(&topic, side).await]].concat());
    }
    assert_same("the client of svc", &seen[0], &seen[1]);
    println!("{}", pretty(&seen[1]));
    assert_eq!(seen[1].last().unwrap(), &json!([[0, "3"]]));
}
