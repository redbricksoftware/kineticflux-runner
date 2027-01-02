//! The On-Prem Agent beside the one of Node: both do the same things with the same stand-in cloud
//! (`tools/agent_cloud.mjs`), and everything that they send, write and say is compared.

use std::collections::BTreeMap;
use std::process::Command;

use serde_json::{Value, json};

const RUST: &str = env!("CARGO_BIN_EXE_kf-worker");

/// The folder of the Node runner, which is built.
fn runner() -> String {
    let dist = std::env::var("KF_NODE_RUNNER_DIST").expect("KF_NODE_RUNNER_DIST");
    std::path::Path::new(&dist).parent().expect("a folder with dist in it").to_str().unwrap().to_string()
}

fn node_cli() -> String {
    format!("{}/dist/cli.js", runner())
}

fn play(scenario: &str, program: &[&str], other: &[&str]) -> Value {
    let out = Command::new("node")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/tools/agent_cloud.mjs"))
        .args([&runner(), scenario])
        .args(program)
        .env("KF_OTHER_PROGRAM", serde_json::to_string(other).unwrap())
        .output()
        .expect("node is needed for this test");
    let text = String::from_utf8_lossy(&out.stdout);
    let played: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{scenario}: {e}: {text}{}", String::from_utf8_lossy(&out.stderr)));
    assert_eq!(played["problems"], json!([]), "{scenario} with {program:?}");
    played
}

/// What Node does, and what we do.
fn play_both(scenario: &str) -> (Value, Value) {
    let (cli, rust) = (node_cli(), [RUST]);
    let node = ["node", cli.as_str()];
    std::thread::scope(|scope| {
        let other = scope.spawn(|| play(scenario, &node, &rust));
        let own = play(scenario, &rust, &node);
        (other.join().expect("the Node agent"), own)
    })
}

/// Without what is different each time.
fn steady(mut value: Value) -> Value {
    const CHANGES: [&str; 11] = ["at", "publicKey", "nonce", "replyKey", "signature", "runnerInstanceId", "runnerVersion", "startedAt", "resumedAt", "waitedMs", "registeredAt"];
    match &mut value {
        Value::Object(fields) => {
            fields.retain(|name, _| !CHANGES.contains(&name.as_str()));
            fields.values_mut().for_each(|field| *field = steady(field.take()));
        }
        Value::Array(items) => items.iter_mut().for_each(|item| *item = steady(item.take())),
        _ => {}
    }
    value
}

/// The requests of each run in their order. Heartbeats and log batches depend on the clock, so of the first it is only
/// known that there was one, and the lines of the second are put together.
fn requests(played: &Value) -> BTreeMap<String, Vec<Value>> {
    let mut by_run: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for request in played["requests"].as_array().unwrap() {
        let url = request["url"].as_str().unwrap();
        let run = url.strip_prefix("/base/agent/runs/").and_then(|rest| rest.split_once('/'));
        let mut request = steady(request.clone());
        request.as_object_mut().unwrap().remove("bytes");
        match run {
            Some((run, "heartbeat")) => {
                by_run.entry(format!("{run} heartbeat")).or_insert_with(|| vec![request]);
            }
            Some((run, "log")) => by_run.entry(format!("{run} log")).or_default().extend(request["body"]["entries"].as_array().unwrap().clone()),
            Some((run, _)) => by_run.entry(run.to_string()).or_default().push(request),
            None => by_run.entry(url.to_string()).or_default().push(request),
        }
    }
    by_run
}

/// The log lines of each run. Those without a run come from more than one task, in any order, and are said again at
/// each new try.
fn messages(list: &Value) -> BTreeMap<String, Vec<String>> {
    let mut by_run: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for message in list.as_array().unwrap() {
        let run = message["flowRunId"].as_str().unwrap_or_default().to_string();
        let text = message["msg"].as_str().unwrap().replace("runner agent", "kf-worker agent");
        by_run.entry(run).or_default().push(format!("{} {text}", message["level"].as_str().unwrap()));
    }
    let others = by_run.entry(String::new()).or_default();
    others.sort();
    others.dedup();
    by_run
}

fn report<'a>(requests: &'a BTreeMap<String, Vec<Value>>, run: &str) -> &'a Value {
    &requests[run].iter().rev().find(|request| request["url"].as_str().unwrap().ends_with("/terminal")).unwrap_or_else(|| panic!("no report of {run}"))["body"]
}

#[test]
fn every_run_ends_as_with_node() {
    let (node, own) = play_both("runs");
    assert_eq!((&node["result"]["code"], &own["result"]["code"]), (&json!(0), &json!(0)));
    let (theirs, ours) = (requests(&node), requests(&own));
    // Different on purpose: see below.
    let apart = [
        "artifact", "artifact-refused", "artifact-other-keys", "graph-wrong", "secret-in-log log", "secret-not-sent", "secret-off", "secret-signature",
        "secret-unknown-reason", "snapshot-empty", "snapshot-wrong-attempt", "snapshot-wrong-timeout", "step-newer", "step-older", "step-older log", "step-unknown",
    ];
    for (run, requests) in &theirs {
        // A short run may end before its first heartbeat in one of the two.
        if apart.contains(&run.as_str()) || (run.ends_with(" heartbeat") && !ours.contains_key(run)) {
            continue;
        }
        assert_eq!(Some(requests), ours.get(run), "{run}");
    }
    for long in ["cancelled heartbeat", "taken-over heartbeat", "heartbeat-broken heartbeat", "timed-out heartbeat"] {
        assert!(theirs.contains_key(long) && ours.contains_key(long), "{long}");
    }
    let said = messages(&own["result"]["messages"]);
    for (run, lines) in messages(&node["result"]["messages"]) {
        if !run.starts_with("step-") && !run.starts_with("artifact") {
            assert_eq!(lines, said[&run], "{run}");
        }
    }

    // That each case was reached, and the texts of ours.
    let end = |run: &str| report(&ours, run);
    let message = |run: &str| end(run)["error"]["message"].as_str().unwrap_or_default().to_string();
    assert_eq!(end("plain")["status"], "SUCCEEDED");
    assert_eq!(ours["plain log"], [json!({ "vertexId": "say", "level": "info", "message": "hello 1" })]);
    assert_eq!(end("timed-out")["error"], json!({ "type": "timeout", "message": "Run exceeded timeout" }));
    assert_eq!(end("timed-out")["retryable"], true);
    assert_eq!(end("cancelled")["status"], "CANCELLED");
    for silent in ["taken-over", "claimed", "ended", "start-unexpected", "start-away"] {
        assert!(ours[silent].iter().all(|request| !request["url"].as_str().unwrap().ends_with("/terminal")), "{silent}");
    }
    assert_eq!(ours["start-away"].len(), 3);
    assert_eq!(ours["timed-out"].len(), 3, "announced twice, done once");
    assert_eq!(end("large")["result"]["_truncated"], true);
    assert_eq!(ours["report-third-try"].len(), 5);
    assert_eq!(end("report-old-cloud"), &json!({ "status": "SUCCEEDED", "result": { "outputs": { "say": { "data": { "a": 1 } } } } }));
    assert!(message("secret").contains("Sign in to this connection again."), "{}", message("secret"));
    assert_eq!(end("connection-away")["retryable"], true);
    assert!(message("secret-not-sent").starts_with("The On-Prem Agent did not get the stored secret for \"password\" of step user"));
    assert_eq!(message("secret-off"), "This flow uses saved secrets, and this organization does not send them to On-Prem Agents.");
    for run in ["secret-not-sent", "secret-off", "secret-signature", "secret-unknown-reason"] {
        assert_eq!((&end(run)["retryable"], &end(run)["error"]["type"]), (&report(&theirs, run)["retryable"], &report(&theirs, run)["error"]["type"]), "{run}");
    }
    assert!(message("snapshot-empty").ends_with("Update the On-Prem Agent."));
    assert!(message("graph-wrong").starts_with("The flow of this run cannot be read"));
    assert!(message("step-newer").ends_with("Update the On-Prem Agent."));
    assert!(message("step-older").ends_with("Open the flow in the editor, update its steps and save it."));
    assert!(message("step-unknown").contains("core.unheard-of"));
    // The session of the agent is a secret here, also in the log of a step.
    assert_eq!(ours["secret-in-log log"][0]["message"], "token [REDACTED] [REDACTED]");

    // Node allows no storage without TLS, so its run ends before the upload. Ours goes to the end.
    assert_eq!(end("artifact")["result"]["outputs"], json!({ "make": {}, "keep": { "runArtifactId": "artifact-0", "sizeBytes": 17, "mimeType": "application/json", "filename": "a.json.json" } }));
    assert_eq!(end("artifact-refused")["status"], "SUCCEEDED");
    assert_eq!(end("artifact-other-keys")["result"], report(&theirs, "artifact-other-keys")["result"]);
    for text in ["the-stored-secret", "the-access-key-of-s3"] {
        assert!(!own.to_string().contains(text), "{text}");
    }
}

#[test]
fn commands_files_and_their_rights_are_those_of_node() {
    let (node, own) = play_both("enrolment");
    assert_eq!(requests(&node), requests(&own));
    let (theirs, ours) = (&node["result"], &own["result"]);
    for same in ["hasFile", "modes", "fileText", "isKeyless", "enrolled"] {
        assert_eq!(steady(theirs[same].clone()), steady(ours[same].clone()), "{same}");
    }
    assert_eq!(ours["modes"], json!(["700", "600"]));
    for (what, theirs) in theirs.as_object().unwrap() {
        assert_eq!(theirs.get("code"), ours[what].get("code"), "{what}");
    }
    for (what, text) in [
        ("nothing", "No registration token provided."),
        ("emptyFile", "HOME/text is empty."),
        ("noFile", "HOME/text-not cannot be read"),
        ("plainHttp", "cloudUrl: must use https://"),
        ("notRegistered", "This On-Prem Agent is not registered"),
        ("register refused", "The cloud did not accept the agent id"),
        ("register plainStream", "sseUrl: must use https://"),
        ("enrol used", "The enrolment code is wrong, used or older than an hour."),
        ("enrol refused", "The cloud does not know this On-Prem Agent any more"),
        ("openFile", "Refusing to load credentials"),
        ("expired", "Agent session token expired at 2001-01-01T00:00:00.000Z. Re-register with: kf-worker agent register"),
        ("damaged", "The credentials at HOME/.runner-agent/credentials are damaged"),
    ] {
        let said = ours[what]["err"].as_str().unwrap();
        assert!(said.starts_with(text), "{what}: {said}");
        assert_eq!(ours[what]["code"], 1, "{what}");
    }
}

/// Both have the same requests, log lines and results in these.
#[test]
fn a_bad_network_and_a_stop_are_handled_as_by_node() {
    for scenario in ["capacity", "revoked", "session-unknown", "away", "stopped"] {
        let (node, own) = play_both(scenario);
        assert_eq!(requests(&node), requests(&own), "{scenario}");
        let (theirs, ours) = (node["result"].as_object().unwrap(), own["result"].as_object().unwrap());
        for (what, theirs) in theirs {
            match what.ends_with("essages") {
                true => assert_eq!(messages(theirs), messages(&ours[what]), "{scenario} {what}"),
                false => assert_eq!(theirs, &ours[what], "{scenario} {what}"),
            }
        }
        let is = |what: &str| ours[what].clone();
        match scenario {
            "capacity" => assert_eq!((is("early"), is("code")), (json!(false), json!(0))),
            "revoked" => assert_eq!((is("isReported"), is("code")), (json!(true), json!(1))),
            "session-unknown" => assert_eq!((is("code"), is("otherCode")), (json!(1), json!(1))),
            "away" => assert_eq!((is("isEarly"), is("code")), (json!(false), json!(0))),
            _ => assert_eq!((is("isReported"), is("isLateTaken"), is("code"), is("isLongReported"), is("longCode")), (json!(true), json!(false), json!(0), json!(false), json!(1))),
        }
    }
}

#[test]
fn an_agent_goes_on_with_the_files_of_the_other_program() {
    let (node, own) = play_both("files-of-the-other");
    assert_eq!(requests(&node), requests(&own));
    assert_eq!(own["result"]["code"], 0);
}

#[test]
fn secret_outputs_are_those_of_the_manifests() {
    let script = format!(
        "const {{ ALL_MANIFESTS }} = await import('{}/dist/manifests/index.js');
         console.log(JSON.stringify(ALL_MANIFESTS.map((m) => [m.componentId, (m.outputs ?? []).filter((o) => o.secret === true).map((o) => o.name)])))",
        runner()
    );
    let out = Command::new("node").args(["--input-type=module", "-e", &script]).output().expect("node is needed for this test");
    let manifests: Vec<(String, Vec<String>)> = serde_json::from_slice(&out.stdout).expect("the manifests");
    assert!(manifests.iter().filter(|(_, names)| !names.is_empty()).count() > 15);
    for (component, names) in manifests {
        assert_eq!(names, kf_engine::engine::secret_outputs_of(&component), "{component}");
    }
}
