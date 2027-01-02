//! Polls of SQS and Pub/Sub: the same client and the same queue for the Node runner and for `kf-worker triggers`, and both must send the
//! same frames and ask the vendors the same. Run it with `sandbox-exec -f tools/local-only.sb`.

mod triggers_support;

use kf_worker::triggers::TriggersServerOptions;
use serde_json::{json, Value};
use triggers_support::*;

struct Sides {
    node: Side,
    rust: Side,
}

struct Seen {
    frames: Vec<Value>,
    asked: Vec<Value>,
}

impl Seen {
    fn has(&self, kind: &str) -> usize {
        self.frames.iter().filter(|frame| frame["type"] == kind).count()
    }
    fn actions(&self) -> Vec<&str> {
        self.asked.iter().map(|asked| asked["action"].as_str().unwrap()).collect()
    }
    fn error(&self) -> &Value {
        &self.frames[self.frames.len() - 2]["error"]
    }
}

async fn sides() -> Sides {
    Sides { node: node_side(json!({})).await, rust: rust_side(TriggersServerOptions::default(), None).await }
}

impl Sides {
    /// Both, and what they have in common. `answer` is made anew for each.
    async fn both<F: FnMut(&Value) -> Vec<Act>>(&self, name: &str, content: Value, start: Value, answer: impl Fn() -> F) -> Seen {
        let (node, rust) = self.apart(content, start, answer).await;
        assert_same(&format!("{name}: frames"), &node.frames, &rust.frames);
        assert_same(&format!("{name}: requests"), &node.asked, &rust.asked);
        println!("same: {name} ({} frames, {} requests)", rust.frames.len(), rust.asked.len());
        rust
    }

    async fn apart<F: FnMut(&Value) -> Vec<Act>>(&self, content: Value, start: Value, answer: impl Fn() -> F) -> (Seen, Seen) {
        let one = async |side: &Side| {
            side.seed(content.clone()).await;
            let frames = side.connect().await.talk(start.clone(), answer()).await;
            // What a poll does after its connection has ended.
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            Seen { frames, asked: side.asked().await }
        };
        tokio::join!(one(&self.node), one(&self.rust))
    }
}

fn messages(count: usize) -> Value {
    (0..count).map(|i| json!({ "id": format!("m{i}"), "body": format!("{{\"n\":{i}}}"), "data": format!("{{\"n\":{i}}}") })).collect()
}

fn is_message(frame: &Value) -> bool {
    frame["type"] == "on_message"
}

#[tokio::test(flavor = "multi_thread")]
async fn sqs() {
    let sides = sides().await;
    let all = || |frame: &Value| ack(frame);

    let seen = sides.both("one message", json!({ "sqs": messages(1) }), start_sqs(json!({})), all).await;
    assert_eq!(seen.actions(), ["ReceiveMessage", "DeleteMessageBatch", "ReceiveMessage"]);
    let seen = sides.both("many", json!({ "sqs": messages(14) }), start_sqs(json!({})), all).await;
    assert_eq!(seen.has("on_message"), 10, "no more in one poll");
    sides.both("none", json!({}), start_sqs(json!({})), all).await;
    let seen = sides.both("one at a time", json!({ "sqs": messages(3) }), start_sqs(json!({ "oneAtATime": true })), all).await;
    assert_eq!(seen.has("on_message"), 3);
    let fifo = json!({ "authType": "AWS_ACCESS_KEY", "creds": { "accessKeyId": "AKIDEXAMPLE", "secretAccessKey": "invented", "region": "us-east-1", "queueUrl": format!("{QUEUE}.fifo") } });
    sides.both("fifo", json!({ "sqs": messages(3) }), start_sqs(json!({ "creds": fifo })), all).await;
    sides.both("time is up after the first", json!({ "sqs": messages(3) }), start_sqs(json!({ "receiveForMs": 0 })), all).await;

    // Bodies.
    let texts = [
        "", "plain", "null", "0", "\"text\"", " {\"b\":1.50,\"a\":[1e400,-0,1e21,1e-7],\"2\":\"é\\u0041\",\"b\":2} ", "{\"a\":1", "[[],{},[{}]]", "{\"1\":{\"\\u0031\":2}}", "{\"wide\":\"中\"}",
        "\"\\ud800\"", "\u{feff}{}", "{\"quote\\\"\":\"a,b:{\\\\\"}", "{\"__proto__\":{\"a\":1}}", "line\nbreak\u{7f}\u{2028}", "12345678901234567890", "[1.0,100000000000000000000000]", "\"\\b\\f\\u0001/\\/\"",
    ];
    let bodies: Value = texts.iter().enumerate().map(|(i, text)| json!({ "id": format!("m{i}"), "body": text })).collect();
    for half in bodies.as_array().unwrap().chunks(9) {
        let seen = sides.both("bodies", json!({ "sqs": half }), start_sqs(json!({})), all).await;
        assert_eq!(seen.has("on_message"), half.len());
    }
    // One goes along with its message up to 65536 characters, and the others when they are asked for.
    let large: Value = [65_534, 65_535, 300_000].iter().enumerate().map(|(i, size)| json!({ "id": format!("m{i}"), "body": "é".repeat(*size) })).collect();
    let ask = || {
        |frame: &Value| match frame["type"].as_str() {
            Some("on_message") if frame["message"]["body"]["text"].is_null() => vec![reply("body_req", frame), reply("body_req", frame)],
            Some("on_message" | "binary") => ack(frame),
            _ => vec![],
        }
    };
    let seen = sides.both("large bodies", json!({ "sqs": large }), start_sqs(json!({})), ask).await;
    assert_eq!(seen.has("binary"), 2, "each once");

    // Answers of svc.
    let second = |error: Value| move || { let error = error.clone(); move |frame: &Value| if frame["message"]["id"] == "m2" && is_message(frame) { nack(frame, error.clone()) } else { ack(frame) } };
    let seen = sides.both("one fails", json!({ "sqs": messages(5) }), start_sqs(json!({})), second(json!({ "message": "no" }))).await;
    assert_eq!(seen.has("on_message"), 5, "the others go on");
    let seen = sides.both("one is refused", json!({ "sqs": messages(5) }), start_sqs(json!({})), second(json!({ "message": "too large", "code": "MESSAGE_REFUSED", "stopBatch": true }))).await;
    assert_eq!(seen.has("on_not_handed_over"), 1);
    let seen = sides.both("svc ends the batch", json!({ "sqs": messages(5) }), start_sqs(json!({})), second(json!({ "message": "stop", "stopBatch": true }))).await;
    assert!(seen.actions().contains(&"ChangeMessageVisibilityBatch"));
    assert_eq!(seen.has("on_not_handed_over"), 0);
    sides.both("no turn in svc", json!({ "sqs": messages(5) }), start_sqs(json!({})), second(json!({ "message": "x", "code": "NO_TURN" }))).await;
    let abort = || |frame: &Value| if frame["message"]["id"] == "m2" && is_message(frame) { vec![Act::Send(json!({ "type": "abort" })), Act::Wait(100), reply("ack", frame)] } else { ack(frame) };
    let seen = sides.both("the time ends", json!({ "sqs": messages(5) }), start_sqs(json!({})), abort).await;
    assert_eq!(seen.has("on_not_handed_over"), 2, "svc hears of those that nobody got to");
    for (name, act) in [("svc closes", Act::Close), ("svc vanishes", Act::Vanish)] {
        let leave = || { let act = act.clone(); move |frame: &Value| if frame["message"]["id"] == "m2" { vec![act.clone()] } else { ack(frame) } };
        let (node, rust) = sides.apart(json!({ "sqs": messages(5) }), start_sqs(json!({})), leave).await;
        assert_same(name, &node.asked, &rust.asked);
        assert_eq!(rust.actions().iter().filter(|action| **action == "DeleteMessageBatch").count(), 2, "only those with a yes: {:?}", rust.asked);
    }

    // The limit of deliveries.
    for redrive in [json!({ "maxReceiveCount": 5 }), json!({ "maxReceiveCount": "7" }), json!({ "maxReceiveCount": 0 }), Value::Null] {
        let ask = || {
            |frame: &Value| match frame["type"].as_str() {
                Some("on_message") => {
                    let ask = |id| Act::Send(json!({ "type": "delivery_limit_req", "reqId": id, "callId": frame["callId"] }));
                    vec![ask("r1"), Act::Wait(100), ask("r2"), Act::Wait(100), Act::Send(json!({ "type": "delivery_limit_req", "reqId": "r3", "callId": "unknown" })), Act::Wait(100), reply("ack", frame)]
                }
                _ => vec![],
            }
        };
        let seen = sides.both("delivery limit", json!({ "sqs": messages(1), "redrive": redrive }), start_sqs(json!({ "receiveForMs": 0 })), ask).await;
        assert_eq!(seen.has("delivery_limit_res"), 3);
        assert_eq!(seen.actions().iter().filter(|action| **action == "GetQueueAttributes").count(), 1);
    }

    // Errors of SQS. Each says whether it goes away by itself.
    let error = |status: u16, name: &str| json!({ "status": status, "body": { "__type": format!("com.amazonaws.sqs#{name}"), "message": "invented" } });
    for failure in [error(400, "QueueDoesNotExist"), error(403, "AccessDeniedException"), error(403, "InvalidClientTokenId"), error(400, "OverLimit"), error(403, "SignatureDoesNotMatch")] {
        let seen = sides.both("error", json!({ "fail": { "ReceiveMessage": [failure, failure, failure] } }), start_sqs(json!({})), all).await;
        assert!(seen.error()["retryable"].is_boolean(), "{}", seen.error());
    }
    for failure in [error(500, "InternalFailure"), error(503, "ServiceUnavailable")] {
        let seen = sides.both("goes away", json!({ "sqs": messages(1), "fail": { "ReceiveMessage": [failure, failure] } }), start_sqs(json!({ "receiveForMs": 0 })), all).await;
        assert_eq!(seen.has("on_message"), 1);
    }
    let seen = sides.both("fails later", json!({ "sqs": messages(1), "fail": { "ReceiveMessage": [null, error(403, "AccessDeniedException")] } }), start_sqs(json!({})), all).await;
    assert_eq!(seen.has("poll_error"), 1);
    let damaged = json!([{ "id": "m0", "body": "x", "damaged": true }]);
    let seen = sides.both("damaged", json!({ "sqs": damaged }), start_sqs(json!({ "receiveForMs": 0 })), all).await;
    assert!(seen.error()["message"].as_str().unwrap().contains("MD5"), "{}", seen.error());
    for answer in ["", "[]", "nonsense", "null"] {
        let (node, rust) = sides.apart(json!({ "fail": { "ReceiveMessage": [{ "status": 200, "body": answer }] } }), start_sqs(json!({})), all).await;
        println!("answer {answer:?}: node {} rust {}", node.frames[0], rust.frames[0]);
        assert_eq!(node.has("poll_error"), rust.has("poll_error"), "{answer:?}");
    }
    sides.both("delete fails", json!({ "sqs": messages(1), "fail": { "DeleteMessageBatch": [error(403, "AccessDeniedException")] } }), start_sqs(json!({ "receiveForMs": 0 })), all).await;
    let partly = json!({ "status": 200, "body": { "Successful": [], "Failed": [{ "Id": "m0", "Code": "ReceiptHandleIsInvalid", "SenderFault": true }] } });
    sides.both("delete fails partly", json!({ "sqs": messages(1), "fail": { "DeleteMessageBatch": [partly] } }), start_sqs(json!({ "receiveForMs": 0 })), all).await;
    for side in [&sides.node, &sides.rust] {
        let warnings = side.warnings().await;
        println!("{}: {warnings:#?}", side.name);
        assert!(warnings.iter().any(|text| text.contains("m0(ReceiptHandleIsInvalid)")) && warnings.iter().any(|text| text.contains("DeleteMessageBatch failed")));
    }

    // Wrong connections.
    let with_url = |url: &str| json!({ "authType": "AWS_ACCESS_KEY", "creds": { "accessKeyId": "A", "secretAccessKey": "b", "region": "us-east-1", "queueUrl": url } });
    for creds in [Value::Null, json!({ "authType": "API_KEY", "creds": {} }), with_url("nonsense"), with_url("http://sqs.us-east-1.amazonaws.com/1/q"), with_url("https://127.0.0.1/1/q"), with_url("https://localhost/1/q"), with_url("https://10.0.0.1/1/q")] {
        let seen = sides.both("connection", json!({}), start_sqs(json!({ "creds": creds })), all).await;
        println!("   {}", seen.error());
        assert!(seen.asked.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pubsub() {
    let sides = sides().await;
    let all = || |frame: &Value| ack(frame);

    let seen = sides.both("one message", json!({ "pubsub": messages(1) }), start_pubsub(json!({})), all).await;
    assert_eq!(seen.actions(), ["pull", "modifyAckDeadline", "getSubscription", "acknowledge", "pull"]);
    let seen = sides.both("many", json!({ "pubsub": messages(14) }), start_pubsub(json!({})), all).await;
    assert_eq!(seen.has("on_message"), 10);
    sides.both("none", json!({}), start_pubsub(json!({})), all).await;
    let trigger = |config: Value| json!({ "trigger": { "vendor": "pubsub", "componentName": "pubsub-pull", "config": config } });
    sides.both("three at most", json!({ "pubsub": messages(5) }), start_pubsub(trigger(json!({ "subscriptionName": "projects/other/subscriptions/x", "maxMessages": 3 }))), all).await;
    sides.both("one at a time", json!({ "pubsub": messages(3) }), start_pubsub(json!({ "oneAtATime": true })), all).await;

    // Order.
    let keyed: Value = ["a", "a", "b", "", "a"].iter().enumerate().map(|(i, key)| json!({ "id": format!("m{i}"), "data": "1", "orderingKey": key })).collect();
    let fail_first = || |frame: &Value| if frame["message"]["id"] == "m1" && is_message(frame) { nack(frame, json!({ "message": "no" })) } else { ack(frame) };
    let note = |ordered: Value, keys: bool, age: i64| {
        let mut note = json!({ "subscription": "projects/my-project/subscriptions/orders", "ordered": ordered, "keys": keys, "askedAt": chrono::Utc::now().timestamp_millis() - age });
        if ordered.is_null() {
            note.as_object_mut().unwrap().shift_remove("ordered");
        }
        json!({ "cursor": note.to_string() })
    };
    for ordering in [true, false] {
        for (name, start) in [
            ("first poll", json!({})),
            ("known as ordered", note(json!(true), true, 0)),
            ("known as not ordered", note(json!(false), false, 0)),
            ("known with keys", note(json!(false), true, 0)),
            ("old note with keys", note(json!(false), true, 400_000)),
            ("old note", note(json!(false), false, 4_000_000)),
            ("unknown, keys", note(Value::Null, true, 0)),
            ("unknown, no keys", note(Value::Null, false, 0)),
            ("another subscription", json!({ "cursor": "{\"subscription\":\"x\",\"keys\":true,\"askedAt\":1}" })),
            ("no note", json!({ "cursor": "nonsense" })),
        ] {
            sides.both(&format!("{name}, {ordering}"), json!({ "pubsub": keyed, "enableMessageOrdering": ordering }), start_pubsub(start), fail_first).await;
        }
    }
    let denied = json!({ "code": 7, "message": "no right" });
    sides.both("may not ask", json!({ "pubsub": keyed, "fail": { "getSubscription": [denied] } }), start_pubsub(json!({})), fail_first).await;

    // Bodies and attributes.
    let data: Value = json!([
        { "id": "m0", "data": "" }, { "id": "m1" }, { "id": "m2", "data": "é中", "attributes": { "a": "1", "publishTime": "mine", "2": "b" } }, { "id": "m3", "data": "x".repeat(70_000) },
    ]);
    let ask = || |frame: &Value| if is_message(frame) && frame["message"]["body"].get("bytes").is_some() && frame["message"]["body"].get("text").is_none() { vec![reply("body_req", frame)] } else { ack(frame) };
    let seen = sides.both("bodies", json!({ "pubsub": data }), start_pubsub(json!({})), ask).await;
    assert_eq!(seen.has("binary"), 1);

    // Ends.
    let stop = || |frame: &Value| if frame["message"]["id"] == "m2" { nack(frame, json!({ "message": "stop", "stopBatch": true })) } else { ack(frame) };
    let seen = sides.both("svc ends the batch", json!({ "pubsub": messages(5) }), start_pubsub(json!({})), stop).await;
    assert!(seen.asked.iter().any(|asked| asked["ackDeadlineSeconds"] == 0 || asked["action"] == "modifyAckDeadline" && asked.get("ackDeadlineSeconds").is_none()), "{:?}", seen.asked);
    let abort = || |frame: &Value| if frame["message"]["id"] == "m2" && is_message(frame) { vec![Act::Send(json!({ "type": "abort" })), Act::Wait(100), reply("ack", frame)] } else { ack(frame) };
    let seen = sides.both("the time ends", json!({ "pubsub": messages(5) }), start_pubsub(json!({})), abort).await;
    assert_eq!(seen.has("on_not_handed_over"), 2);

    // Errors.
    for (code, message) in [(3, "bad"), (5, "Resource not found (resource=orders)."), (7, "no right"), (8, "slow down"), (14, "away"), (16, "who are you")] {
        let seen = sides.both(&format!("error {code}"), json!({ "fail": { "pull": [{ "code": code, "message": message }] } }), start_pubsub(json!({})), all).await;
        println!("   {}", seen.error());
    }
    let seen = sides.both("nothing in time", json!({ "fail": { "pull": [{ "code": 4, "message": "Deadline exceeded" }] } }), start_pubsub(json!({})), all).await;
    assert_eq!(seen.has("poll_result"), 1);
    let (node, rust) = sides.apart(json!({ "fail": { "pull": [{ "hang": true }] } }), start_pubsub(json!({})), all).await;
    assert_same("hangs", &node.frames, &rust.frames);
    for action in ["modifyAckDeadline", "acknowledge"] {
        let (node, rust) = sides.apart(json!({ "pubsub": messages(1), "fail": { action: [denied] } }), start_pubsub(json!({ "receiveForMs": 0 })), all).await;
        assert_same(action, &node.frames, &rust.frames);
        // Away for a moment: asked again.
        let away = json!({ "code": 14, "message": "away" });
        let (node, rust) = sides.apart(json!({ "pubsub": messages(1), "fail": { action: [away] } }), start_pubsub(json!({ "receiveForMs": 0 })), all).await;
        assert_same(action, &node.frames, &rust.frames);
        println!("{action} while it is away: node {:?}, rust {:?}", node.actions(), rust.actions());
    }

    let key = |change: Value| {
        let mut creds = google_creds();
        let key: Value = serde_json::from_str(creds["creds"]["serviceAccountJson"].as_str().unwrap()).unwrap();
        creds["creds"]["serviceAccountJson"] = json!(with(key, change).to_string());
        json!({ "creds": creds })
    };
    for start in [
        json!({ "creds": null }),
        json!({ "creds": { "authType": "GOOGLE_SERVICE_ACCOUNT", "creds": { "projectId": "p", "serviceAccountJson": "nonsense" } } }),
        key(json!({ "type": "external_account" })), key(json!({ "token_uri": "https://example.com/token" })), key(json!({ "token_uri": "nonsense" })), key(json!({ "auth_uri": 5 })),
        key(json!({ "token_uri": "http://oauth2.googleapis.com/token" })),
        trigger(json!({})),
    ] {
        let seen = sides.both("connection", json!({}), start_pubsub(start), all).await;
        println!("   {}", seen.error());
    }
}

/// The client of svc itself, with both servers.
#[tokio::test(flavor = "multi_thread")]
async fn the_client_of_svc() {
    let sides = sides().await;
    let content: Value = json!([
        { "id": "m0", "body": "{\"a\":1}" }, { "id": "m1", "body": "x" }, { "id": "m2", "body": "é".repeat(200_000) }, { "id": "m3", "body": "3" }, { "id": "m4", "body": "4" }, { "id": "m5", "body": "5" },
        { "id": "m6", "body": "y".repeat(900_000) },
    ]);
    let mut seen = Vec::new();
    for side in [&sides.node, &sides.rust] {
        side.seed(json!({ "sqs": content, "redrive": { "maxReceiveCount": 4 } })).await;
        let input = json!({ "url": format!("http://127.0.0.1:{}", side.port), "token": TOKEN, "heap": 1 << 28, "poll": [start_sqs(json!({}))["trigger"], sqs_creds()] });
        let mut lines = run_svc_client(input).await;
        lines.extend(side.asked().await);
        seen.push(lines);
    }
    assert_same("the client of svc", &seen[0], &seen[1]);
    println!("{}", pretty(&seen[1]));
    assert!(seen[1].len() > 8);
}
