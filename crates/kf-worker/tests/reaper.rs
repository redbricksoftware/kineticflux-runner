//! The reaper, by itself and inside a worker, beside the built reaper of the Node runner. Needs KF_TEST_PG_ADMIN_URL (a
//! superuser, schema made by the migrations of svc) and KF_TEST_REDIS_URL. The tests empty the tables of runs.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use kf_worker::config::WorkerConfig;
use kf_worker::lifecycle::RunningAttempts;
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::reaper::Reaper;
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_postgres::{Client, NoTls};
use uuid::Uuid;

const TOKEN: &str = "kf-reaper-test-token-0123456789abcdef";
const LOGINS: [(&str, &str); 4] = [
    ("kf_t_runner", "IN ROLE kf_runner"),
    ("kf_t_reaper", "IN ROLE kf_reaper"),
    ("kf_t_both", "IN ROLE kf_runner, kf_reaper"),
    ("kf_t_none", ""),
];

/// The tests share the database, so they take turns.
fn my_turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is needed"))
}

fn database_url(login: &str) -> url::Url {
    let mut url: url::Url = env("KF_TEST_PG_ADMIN_URL").parse().unwrap();
    url.set_username(login).unwrap();
    url.set_password(Some("pw")).unwrap();
    url
}

fn with_port(mut url: url::Url, port: u16) -> String {
    url.set_port(Some(port)).unwrap();
    url.to_string()
}

fn port_of(url: &str) -> u16 {
    url.parse::<url::Url>().unwrap().port().unwrap()
}

fn node_cli() -> String {
    format!("{}/cli.js", std::env::var("KF_NODE_RUNNER_DIST").expect("KF_NODE_RUNNER_DIST"))
}

async fn admin() -> Client {
    let (client, connection) = tokio_postgres::connect(&env("KF_TEST_PG_ADMIN_URL"), NoTls).await.unwrap();
    tokio::spawn(connection);
    for (login, roles) in LOGINS {
        let sql = format!("DO $$ BEGIN CREATE ROLE {login} LOGIN PASSWORD 'pw' {roles}; EXCEPTION WHEN duplicate_object THEN NULL; END $$");
        client.batch_execute(&sql).await.unwrap();
    }
    client.batch_execute("TRUNCATE flow_runs, flows, organizations, runner_v1.workers, runner_v1.step_sets CASCADE").await.unwrap();
    client
}

// ---------- svc, and whoever a flow writes to ----------

#[derive(Clone, Copy, PartialEq)]
enum Mood {
    Fine,
    Broken,
    Silent,
}

#[derive(Clone)]
struct Svc {
    url: String,
    mood: watch::Sender<Mood>,
    /// Run and body of each notice that was accepted.
    notices: Arc<Mutex<Vec<(String, Value)>>>,
    /// What flows have written, by name.
    written: Arc<Mutex<BTreeMap<String, usize>>>,
}

impl Svc {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let svc = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            mood: watch::channel(Mood::Fine).0,
            notices: Default::default(),
            written: Default::default(),
        };
        let me = svc.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let me = me.clone();
                let serve = service_fn(move |request: Request<Incoming>| me.clone().answer(request));
                tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), serve));
            }
        });
        svc
    }

    async fn answer(self, request: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
        let path = request.uri().path().to_string();
        let signed = request.headers().contains_key("x-internal-signature");
        let body = request.into_body().collect().await?.to_bytes();
        let mut status = 200;
        if let Some(name) = path.strip_prefix("/written/") {
            *self.written.lock().unwrap().entry(name.to_string()).or_default() += 1;
        } else if let Some(run) = path.strip_prefix("/internal/runs/").and_then(|rest| rest.strip_suffix("/terminal")) {
            assert!(signed);
            let mood = *self.mood.borrow();
            match mood {
                Mood::Fine => self.notices.lock().unwrap().push((run.to_string(), serde_json::from_slice(&body).unwrap())),
                Mood::Broken => {}
                Mood::Silent => std::future::pending().await,
            }
            status = if mood == Mood::Fine { 204 } else { 503 };
        }
        let text = if status == 204 { "" } else { r#"{"allowed":true}"# };
        Ok(Response::builder().status(status).header("content-type", "application/json").body(Full::new(Bytes::from(text))).unwrap())
    }

    fn notices_of(&self, run: Uuid) -> Vec<Value> {
        self.notices.lock().unwrap().iter().filter(|(id, _)| *id == run.to_string()).map(|(_, body)| body.clone()).collect()
    }

    fn written(&self, name: &str) -> usize {
        self.written.lock().unwrap().get(name).copied().unwrap_or(0)
    }
}

// ---------- a network that can fail ----------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Line {
    Open,
    Cut,
    /// Takes everything and answers nothing.
    Dead,
}

async fn line_to(port: u16) -> (u16, watch::Sender<Line>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let here = listener.local_addr().unwrap().port();
    let (state, state_rx) = watch::channel(Line::Open);
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            let mut state = state_rx.clone();
            tokio::spawn(async move {
                let (mut near_in, mut near_out) = near.into_split();
                if *state.borrow() == Line::Cut {
                    return;
                }
                let _ = state.wait_for(|s| *s != Line::Dead).await;
                let Ok(far) = TcpStream::connect(("127.0.0.1", port)).await else { return };
                let (mut far_in, mut far_out) = far.into_split();
                let pass = async { tokio::join!(tokio::io::copy(&mut near_in, &mut far_out), tokio::io::copy(&mut far_in, &mut near_out)) };
                tokio::pin!(pass);
                let mut changes = state.clone();
                loop {
                    let now = *changes.borrow_and_update();
                    match now {
                        Line::Cut => return,
                        // What was on its way is lost for good, as with a connection that a firewall has forgotten.
                        Line::Dead => {
                            let _ = changes.wait_for(|s| *s == Line::Cut).await;
                            return;
                        }
                        Line::Open => tokio::select! {
                            _ = &mut pass => return,
                            _ = changes.changed() => {}
                        },
                    }
                }
            });
        }
    });
    (here, state)
}

// ---------- processes ----------

struct Proc {
    child: Child,
    folder: PathBuf,
}

struct Setup {
    svc: String,
    vars: BTreeMap<&'static str, String>,
}

impl Setup {
    fn new(svc: &Svc) -> Self {
        let vars = [
            ("REDIS_URL", env("KF_TEST_REDIS_URL")),
            ("SVC_INTERNAL_TOKEN", TOKEN.into()),
            ("NODE_ENV", "test".into()),
            ("WORKER_REAPER_INTERVAL_S", "1".into()),
            ("WORKER_REAPER_STALE_AFTER_S", "5".into()),
            ("WORKER_HEARTBEAT_INTERVAL_S", "1".into()),
            ("WORKER_POLL_INTERVAL_MS", "100".into()),
            ("KINETICFLUX_ALLOW_PRIVATE_IPS", "1".into()),
            ("KINETICFLUX_ALLOW_INSECURE_HTTP", "1".into()),
        ];
        Self { svc: svc.url.clone(), vars: vars.into() }
    }

    fn set(mut self, name: &'static str, value: impl ToString) -> Self {
        self.vars.insert(name, value.to_string());
        self
    }

    fn spawn(&self, mut command: Command, login: &str) -> Proc {
        let folder = std::env::temp_dir().join(format!("kf-reaper-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(folder.join("ends")).unwrap();
        let out = std::fs::File::create(folder.join("out")).unwrap();
        command
            .current_dir(&folder)
            .env("DATABASE_URL", database_url(login).as_str())
            .env("SVC_INTERNAL_URL", &self.svc)
            .env("TERMINAL_FALLBACK_DIR", folder.join("ends"))
            .env("ARTIFACT_FALLBACK_DIR", folder.join("artifacts"))
            .envs(&self.vars)
            .stderr(Stdio::from(out.try_clone().unwrap()))
            .stdout(Stdio::from(out));
        Proc { child: command.spawn().unwrap(), folder }
    }

    fn rust(&self, login: &str, args: &[&str]) -> Proc {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kf-worker"));
        command.args(args);
        self.spawn(command, login)
    }

    fn node_reaper(&self) -> Proc {
        let mut command = Command::new("node");
        command.args([&node_cli(), "reaper"]);
        self.spawn(command, "kf_t_reaper")
    }

    async fn reaper(&self) -> Proc {
        self.rust("kf_t_reaper", &["reaper"]).up("reaper_started").await
    }

    async fn worker(&self) -> Proc {
        self.rust("kf_t_runner", &["worker"]).up("worker_started").await
    }

    async fn worker_that_reaps(&self) -> Proc {
        self.rust("kf_t_both", &["worker", "--with-reaper"]).up("worker_started").await
    }
}

impl Proc {
    fn text(&self) -> String {
        std::fs::read_to_string(self.folder.join("out")).unwrap()
    }

    fn lines(&self) -> Vec<Value> {
        self.text().lines().filter_map(|line| serde_json::from_str(line).ok()).collect()
    }

    fn count(&self, msg: &str) -> usize {
        self.lines().iter().filter(|line| line["msg"] == msg).count()
    }

    async fn up(self, msg: &str) -> Self {
        until(&format!("{msg}\n{}", self.folder.display()), 60, async || self.count(msg) > 0).await;
        self
    }

    fn signal(&self, name: &str) {
        assert!(Command::new("kill").args([name, &self.child.id().to_string()]).status().unwrap().success());
    }

    fn kill_9(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// The exit code, and how long it took.
    async fn ends(&mut self, within_s: u64) -> (i32, Duration) {
        let from = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return (status.code().unwrap_or(-1), from.elapsed());
            }
            assert!(from.elapsed() < Duration::from_secs(within_s), "still there:\n{}", self.text());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stop(&mut self) -> i32 {
        self.signal("-TERM");
        self.ends(30).await.0
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }
}

async fn until(what: &str, within_s: u64, mut there: impl AsyncFnMut() -> bool) {
    let from = Instant::now();
    while !there().await {
        assert!(from.elapsed() < Duration::from_secs(within_s), "not within {within_s} s: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn seconds(n: u64) {
    tokio::time::sleep(Duration::from_secs(n)).await;
}

// ---------- runs ----------

async fn new_flow(db: &Client, name: &str) -> Uuid {
    db.query_one(
        r#"WITH o AS (INSERT INTO organizations (name, slug, "runsMaxConcurrent", "isActive") VALUES ('o', gen_random_uuid()::text, 100, true) RETURNING "organizationId")
           INSERT INTO flows ("organizationId", name) SELECT "organizationId", $1 FROM o RETURNING "flowId""#,
        &[&name],
    )
    .await
    .unwrap()
    .get(0)
}

/// `set`: columns that differ from a run whose worker has been silent for a minute and that may be repeated.
async fn lost_run(db: &Client, name: &str, set: &str) -> Uuid {
    let flow = new_flow(db, name).await;
    let id: Uuid = db
        .query_one(
            r#"INSERT INTO flow_runs ("organizationId", "flowId", status, "triggeredBy", "priorityTier", "flowSnapshot", "enqueueNonce", "unwrittenNonce", "stepSetId", "workerId", "startedAt", "heartbeatAt", "enqueuedAt")
               SELECT "organizationId", "flowId", 'RUNNING', 'API', 'DEFAULT', '{"nodes":[],"edges":[]}', 'n1', 'n1', runner_v1.step_set(ARRAY['only.for-a-test@1']), 'gone:1', now() - interval '2 minutes', now() - interval '1 minute', now() - interval '3 minutes'
                 FROM flows WHERE "flowId" = $1 RETURNING "flowRunId""#,
            &[&flow],
        )
        .await
        .unwrap()
        .get(0);
    if !set.is_empty() {
        db.batch_execute(&format!(r#"UPDATE flow_runs SET {set} WHERE "flowRunId" = '{id}'"#)).await.unwrap();
    }
    id
}

fn node(id: &str, component: &str, version: u64, mut data: Value) -> Value {
    data["componentId"] = component.into();
    data["componentVersion"] = version.into();
    json!({ "id": id, "type": "component", "componentId": component, "componentVersion": version, "data": data })
}

/// Waits and then writes, or the other way round.
async fn queue_run(db: &Client, svc: &Svc, name: &str, writes_first: bool, wait_ms: u64) -> Uuid {
    let trigger = node("trig", "generic.webhook_trigger", 1, json!({ "samplePayload": "{}" }));
    let wait = node("wait", "core.delay", 4, json!({ "mode": "duration", "durationMs": wait_ms }));
    let write = node("write", "kineticflux.http_request", 10, json!({ "method": "POST", "url": format!("{}/written/{name}", svc.url), "bodyType": "json" }));
    let edge = |from: &str, out: &str, to: &str, into: &str| json!({ "source": from, "sourceHandle": out, "target": to, "targetHandle": into });
    let edges = if writes_first {
        [edge("trig", "body", "write", "body"), edge("write", "body", "wait", "passthrough")]
    } else {
        [edge("trig", "body", "wait", "passthrough"), edge("wait", "passthrough", "write", "body")]
    };
    let flow = new_flow(db, name).await;
    db.query_one(
        r#"INSERT INTO flow_runs ("organizationId", "flowId", status, "triggeredBy", "priorityTier", "flowSnapshot", "enqueueNonce", "stepSetId")
           SELECT "organizationId", "flowId", 'QUEUED', 'API', 'DEFAULT', $2, gen_random_uuid(), runner_v1.step_set(ARRAY['generic.webhook_trigger@1', 'core.delay@4', 'kineticflux.http_request@10'])
             FROM flows WHERE "flowId" = $1 RETURNING "flowRunId""#,
        &[&flow, &json!({ "nodes": [trigger, wait, write], "edges": edges })],
    )
    .await
    .unwrap()
    .get(0)
}

/// Status and attempt.
async fn state(db: &Client, run: Uuid) -> (String, i32) {
    let row = db.query_one(r#"SELECT status::text, attempt FROM flow_runs WHERE "flowRunId" = $1"#, &[&run]).await.unwrap();
    (row.get(0), row.get(1))
}

async fn until_state(db: &Client, run: Uuid, status: &str, attempt: i32, within_s: u64) {
    until(&format!("{run} {status} {attempt}"), within_s, async || state(db, run).await == (status.to_string(), attempt)).await;
}

async fn until_written(db: &Client, run: Uuid) {
    let sql = r#"SELECT "wroteNonce" IS NOT NULL FROM flow_runs WHERE "flowRunId" = $1"#;
    until("the first write", 20, async || db.query_one(sql, &[&run]).await.unwrap().get(0)).await;
}

// ---------- tests ----------

/// Everything that one reaper does with the same prepared data, with the ids replaced by the names of the flows.
async fn what_a_reaper_does(is_node: bool) -> Value {
    let db = admin().await;
    let svc = Svc::start().await;
    for (name, set) in [
        ("may be repeated", ""),
        ("has no heartbeat", r#""heartbeatAt" = NULL, "priorityTier" = 'HIGH'"#),
        ("may have written", r#""unwrittenNonce" = NULL"#),
        ("is not to be repeated", r#""autoRetry" = false"#),
        ("has used up its attempts", r#""attempt" = 3"#),
        ("has more attempts than svc allows", r#""attempt" = 10, "maxRetries" = 50"#),
        ("is to be cancelled", r#""cancelRequestedAt" = now()"#),
        ("lives", r#""heartbeatAt" = now() + interval '1 hour'"#),
        ("has just started", r#""heartbeatAt" = NULL, "startedAt" = now() + interval '1 hour'"#),
        ("is on an agent", r#""executionTargetAgentId" = gen_random_uuid()"#),
        ("is over", r#"status = 'SUCCEEDED', "finishedAt" = now()"#),
        ("Ünï \"cödé\" \\ 🚀", r#""autoRetry" = false"#),
        ("waits for nobody 1", r#"status = 'QUEUED', "priorityTier" = 'HIGH', "stepSetId" = runner_v1.step_set(ARRAY['b.later@2', 'a.later@1'])"#),
        ("waits for nobody 2", r#"status = 'QUEUED', "priorityTier" = 'HIGH', "stepSetId" = runner_v1.step_set(ARRAY['b.later@2', 'a.later@1'])"#),
        ("waits without steps", r#"status = 'QUEUED', "priorityTier" = 'LOW', "stepSetId" = NULL"#),
        ("waits for its next attempt", r#"status = 'QUEUED', "retryAvailableAt" = now() + interval '1 hour'"#),
    ] {
        lost_run(&db, name, set).await;
    }
    let names: BTreeMap<String, String> = db
        .query(r#"SELECT r."flowRunId"::text, f.name FROM flow_runs r JOIN flows f USING ("flowId")"#, &[])
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();

    let redis = redis::Client::open(env("KF_TEST_REDIS_URL")).unwrap();
    let mut wakes = redis.get_async_pubsub().await.unwrap();
    wakes.subscribe("kf:run-wake").await.unwrap();

    let prefix = format!("kf:test:health:{}", Uuid::new_v4());
    let setup = Setup::new(&svc).set("TERMINAL_RETRY_INTERVAL_S", 1).set("REAPER_HEALTH_KEY_PREFIX", &prefix);
    svc.mood.send_replace(Mood::Broken);
    let mut reaper = if is_node { setup.node_reaper() } else { setup.rust("kf_t_reaper", &["reaper"]) };
    // Left by a process that has ended, and nothing that svc could take.
    let missed = Uuid::new_v4();
    let notice = json!({ "organizationId": Uuid::nil().to_string(), "flowId": Uuid::nil().to_string(), "status": "TIMED_OUT", "finishedAt": "2027-01-01T00:00:00.000Z", "runFinishedSent": true });
    let ends = reaper.folder.join("ends");
    std::fs::write(ends.join(format!("{missed}.json")), json!({ "flowRunId": missed.to_string(), "ts": "2027-01-01T00:00:00.000Z", "body": notice }).to_string()).unwrap();
    std::fs::write(ends.join("broken.json"), "{").unwrap();

    until("the lost runs", 30, async || reaper.count("reaper_marked_failed") == 5 && reaper.count("no_worker_for_waiting_runs") >= 2).await;
    // Three tries for each, and then they lie on the disk. svc comes back.
    seconds(3).await;
    assert!(svc.notices.lock().unwrap().is_empty() && std::fs::read_dir(&ends).unwrap().count() == 7, "{}", reaper.text());
    svc.mood.send_replace(Mood::Fine);

    let mut connection = redis.get_multiplexed_async_connection().await.unwrap();
    // Node's first one is often lost, because its connection is not there yet. The next one comes after 10 s.
    let mut keys: Vec<String> = Vec::new();
    until("the sign of life", 15, async || {
        keys = redis::cmd("KEYS").arg(format!("{prefix}:*")).query_async(&mut connection).await.unwrap();
        !keys.is_empty()
    })
    .await;
    assert_eq!(keys.len(), 1);
    let life: String = redis::cmd("GET").arg(&keys[0]).query_async(&mut connection).await.unwrap();
    let ttl: i64 = redis::cmd("TTL").arg(&keys[0]).query_async(&mut connection).await.unwrap();
    let life: Value = serde_json::from_str(&life).unwrap();
    assert!((15..=30).contains(&ttl), "{ttl}");
    assert_eq!(life["pid"], reaper.child.id());
    assert!(keys[0].contains(&format!("-{}-", reaper.child.id())), "{keys:?}");
    assert!(life["startedAt"].as_str().unwrap().ends_with('Z') && life["version"].is_string(), "{life}");

    // Node waits half a minute before it tries a file again, so the rest is delivered by a second process with the same folder.
    let again = setup.set("TERMINAL_FALLBACK_DIR", ends.display());
    let mut second = if is_node { again.node_reaper() } else { again.rust("kf_t_reaper", &["reaper"]) };
    until("the notices", 30, async || svc.notices.lock().unwrap().len() >= 6).await;
    seconds(1).await;
    let left: Vec<_> = std::fs::read_dir(&ends).unwrap().map(|file| file.unwrap().file_name().into_string().unwrap()).collect();

    let mut woken = Vec::new();
    while let Ok(Some(message)) = tokio::time::timeout(Duration::from_millis(200), wakes.on_message().next()).await {
        woken.push(message.get_payload::<String>().unwrap());
    }
    woken.sort();
    let codes = [reaper.stop().await, second.stop().await];
    assert_eq!((reaper.count("reaper_started"), reaper.count("reaper_stopped")), (1, 1));

    let mut rows = BTreeMap::new();
    for row in db
        .query(
            r#"SELECT f.name, to_jsonb(r) - '{flowRunId,organizationId,flowId,createdDate,enqueuedAt,stepSetId,executionTargetAgentId}'::text[]
                      || jsonb_build_object('enqueueNonce', CASE r."enqueueNonce" WHEN 'n1' THEN 'old' ELSE 'new' END, 'updatedDate', r."updatedDate" > r."createdDate",
                         'finishedAt', r."finishedAt" > now() - interval '1 minute', 'startedAt', r."startedAt" IS NOT NULL, 'heartbeatAt', r."heartbeatAt" IS NOT NULL,
                         'computeAttempts', jsonb_path_query_array(r."computeAttempts", '$[*].lost'), 'computeChargedAt', r."computeChargedAt" IS NOT NULL,
                         'cancelRequestedAt', r."cancelRequestedAt" IS NOT NULL, 'retryAvailableAt', r."retryAvailableAt" IS NOT NULL)
                 FROM flow_runs r JOIN flows f USING ("flowId")"#,
            &[],
        )
        .await
        .unwrap()
    {
        rows.insert(row.get::<_, String>(0), row.get::<_, Value>(1));
    }
    let mut notices = BTreeMap::new();
    let accepted = svc.notices.lock().unwrap().clone();
    for (run, mut body) in accepted {
        if run != missed.to_string() {
            let at: bool = db
                .query_one(
                    r#"SELECT to_char(date_trunc('milliseconds', "finishedAt") AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') = $2 AND "organizationId"::text = $3 AND "flowId"::text = $4 FROM flow_runs WHERE "flowRunId"::text = $1"#,
                    &[&run, &body["finishedAt"].as_str(), &body["organizationId"].as_str(), &body["flowId"].as_str()],
                )
                .await
                .unwrap()
                .get(0);
            assert!(at, "{body}");
            for name in ["finishedAt", "organizationId", "flowId"] {
                body.as_object_mut().unwrap().remove(name);
            }
        }
        // Twice is allowed: svc takes the second one for the same.
        notices.insert(names.get(&run).cloned().unwrap_or("missed".into()), body);
    }
    let mut events: Vec<String> = reaper
        .lines()
        .iter()
        .filter(|line| line["msg"].as_str().unwrap().starts_with("reaper_") && !line["flowRunId"].is_null())
        .map(|line| format!("{} {}", line["msg"].as_str().unwrap(), names[line["flowRunId"].as_str().unwrap()]))
        .collect();
    events.sort();
    let found: Vec<Value> = reaper.lines().iter().filter(|line| line["msg"] == "reaper_found_stale").map(|line| line["count"].clone()).collect();
    let starting: Vec<Value> = reaper.lines().iter().filter(|line| line["msg"] == "reaper_starting").map(|line| json!([line["intervalS"], line["staleAfterS"]])).collect();
    let mut waiting: Vec<String> = reaper
        .lines()
        .iter()
        // The runs to be repeated show up, too, sooner or later.
        .filter(|line| line["msg"] == "no_worker_for_waiting_runs" && names[line["flowRunId"].as_str().unwrap()].starts_with("waits "))
        .map(|line| json!([line["priorityTier"], line["missingSteps"], line["runs"]]).to_string())
        .collect();
    waiting.sort();
    waiting.dedup();
    json!({ "rows": rows, "notices": notices, "events": events, "found": found, "starting": starting, "waiting": waiting, "woken": woken, "left": left, "codes": codes })
}

#[tokio::test(flavor = "multi_thread")]
async fn every_duty_as_in_node() {
    let _turn = my_turn();
    let node = what_a_reaper_does(true).await;
    let rust = what_a_reaper_does(false).await;
    for (part, expected) in node.as_object().unwrap() {
        assert_eq!(rust[part], *expected, "{part}");
    }
    // That the cases are reached.
    assert_eq!(node["events"].as_array().unwrap().len(), 9, "{:#}", node["events"]);
    assert_eq!(node["rows"]["may be repeated"]["status"], "QUEUED");
    assert_eq!(node["rows"]["may have written"]["error"]["type"], "worker_lost");
    assert_eq!(node["notices"].as_object().unwrap().len(), 6);
    assert_eq!(node["waiting"].as_array().unwrap().len(), 2, "{}", node["waiting"]);
    assert_eq!((&node["woken"], &node["left"], &node["codes"]), (&json!(["DEFAULT", "HIGH"]), &json!(["broken.json"]), &json!([0, 0])));
    println!("compared: {} runs, {} events, {} notices", node["rows"].as_object().unwrap().len(), 9, 6);
}

/// Three by themselves, one of them Node's, and two in workers.
#[tokio::test(flavor = "multi_thread")]
async fn several_at_once_do_no_harm() {
    let _turn = my_turn();
    let db = admin().await;
    let svc = Svc::start().await;
    let setup = Setup::new(&svc);
    let all = [
        setup.node_reaper().up("reaper_started").await,
        setup.reaper().await,
        setup.reaper().await,
        setup.worker_that_reaps().await,
        setup.worker_that_reaps().await,
    ];
    let alive = queue_run(&db, &svc, "alive", false, 6_000).await;
    until_state(&db, alive, "RUNNING", 1, 10).await;
    let (mut repeated, mut ended) = (Vec::new(), Vec::new());
    db.batch_execute("BEGIN").await.unwrap();
    for n in 0..120 {
        repeated.push(lost_run(&db, &format!("r{n}"), "").await);
        ended.push(lost_run(&db, &format!("e{n}"), r#""autoRetry" = false"#).await);
    }
    db.batch_execute("COMMIT").await.unwrap();
    until("all of them", 30, async || svc.notices.lock().unwrap().len() >= 120).await;
    until_state(&db, alive, "SUCCEEDED", 1, 15).await;
    for run in &repeated {
        assert_eq!(state(&db, *run).await, ("QUEUED".to_string(), 2));
    }
    for run in &ended {
        assert_eq!((state(&db, *run).await, svc.notices_of(*run).len()), (("FAILED".to_string(), 1), 1));
    }
    let sum = |msg: &str| all.iter().map(|one| one.count(msg)).collect::<Vec<_>>();
    let (again, failed, beaten) = (sum("reaper_reenqueued_worker_lost"), sum("reaper_marked_failed"), sum("reaper_skipped_toctou"));
    println!("repeated {again:?}, ended {failed:?}, found done by another {beaten:?}");
    assert_eq!((again.iter().sum::<usize>(), failed.iter().sum::<usize>()), (120, 120));
    assert!(again.iter().filter(|n| **n > 0).count() > 1 && beaten.iter().sum::<usize>() > 0, "they never met");
    assert_eq!(svc.written("alive"), 1);
}

/// The end of two runs whose worker is killed in the middle, one before its write and one after it.
async fn after_a_kill(in_one: bool) -> Value {
    let db = admin().await;
    let svc = Svc::start().await;
    let setup = Setup::new(&svc);
    let start = async || if in_one { (setup.worker_that_reaps().await, None) } else { (setup.worker().await, Some(setup.reaper().await)) };
    let (worker, reaper) = start().await;
    let before = queue_run(&db, &svc, "before", false, 4_000).await;
    let after = queue_run(&db, &svc, "after", true, 4_000).await;
    until_state(&db, before, "RUNNING", 1, 20).await;
    until_written(&db, after).await;
    worker.kill_9();
    if let Some(reaper) = reaper {
        reaper.kill_9();
    }
    assert_eq!((state(&db, before).await.0, state(&db, after).await.0), ("RUNNING".into(), "RUNNING".into()));
    let _again = start().await;
    until_state(&db, before, "SUCCEEDED", 2, 40).await;
    until_state(&db, after, "FAILED", 1, 10).await;
    until("the notices", 10, async || svc.notices.lock().unwrap().len() >= 2).await;
    let rows: Value = db
        .query_one(r#"SELECT jsonb_object_agg(f.name, jsonb_build_object('status', r.status, 'attempt', r.attempt, 'result', r.result #- '{outputs,wait}', 'error', r.error, 'lost', jsonb_path_query_array(r."computeAttempts", '$[*].lost'))) FROM flow_runs r JOIN flows f USING ("flowId")"#, &[])
        .await
        .unwrap()
        .get(0);
    let notices: Vec<Value> = [before, after]
        .iter()
        .map(|run| svc.notices_of(*run).into_iter().map(|body| json!([body["status"], body["errorType"], body["errorMessage"], body["runFinishedSent"]])).collect())
        .collect();
    json!({ "rows": rows, "notices": notices, "written": [svc.written("before"), svc.written("after")] })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_killed_worker_recovers_its_runs_alone_as_two_processes_do() {
    let _turn = my_turn();
    let one = after_a_kill(true).await;
    let two = after_a_kill(false).await;
    assert_eq!(one, two);
    assert_eq!(one["written"], json!([1, 1]));
    assert_eq!(one["rows"]["after"]["error"]["type"], "worker_lost");
    println!("{one:#}");
}

/// The process is held for longer than a lost worker is silent, as in the sleep of a laptop.
#[tokio::test(flavor = "multi_thread")]
async fn its_own_runs_outlive_a_long_pause() {
    let _turn = my_turn();
    let db = admin().await;
    let svc = Svc::start().await;
    // Two beats are so far apart that the reaper always looks before the worker beats again.
    let setup = Setup::new(&svc).set("WORKER_HEARTBEAT_INTERVAL_S", 30).set("WORKER_REAPER_STALE_AFTER_S", 3);
    let worker = setup.worker_that_reaps().await;
    let run = queue_run(&db, &svc, "own", false, 14_000).await;
    until_state(&db, run, "RUNNING", 1, 10).await;
    worker.signal("-STOP");
    seconds(6).await;
    worker.signal("-CONT");
    let foreign = lost_run(&db, "foreign", r#""autoRetry" = false"#).await;
    until_state(&db, foreign, "FAILED", 1, 5).await;
    until_state(&db, run, "SUCCEEDED", 1, 30).await;
    assert!(worker.count("reaper_skipped_own_run") > 1, "{}", worker.text());
    assert_eq!(svc.written("own"), 1);
    println!("own run passed over {} times", worker.count("reaper_skipped_own_run"));

    // The same with a reaper that can't know it: so it was this that protected the run.
    drop(worker);
    let (_worker, _reaper) = (setup.worker().await, setup.reaper().await);
    let run = queue_run(&db, &svc, "apart", false, 14_000).await;
    until("a second attempt", 20, async || state(&db, run).await.1 > 1).await;
}

/// In both setups: the database or Redis is away or dead, for a while, and a run goes on that was there before.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_and_redis_away_for_a_while() {
    let _turn = my_turn();
    for in_one in [true, false] {
        let db = admin().await;
        let svc = Svc::start().await;
        let (pg_port, pg) = line_to(port_of(&env("KF_TEST_PG_ADMIN_URL"))).await;
        let (redis_port, redis) = line_to(port_of(&env("KF_TEST_REDIS_URL"))).await;
        let setup = |login: &str| {
            Setup::new(&svc)
                .set("DATABASE_URL", with_port(database_url(login), pg_port))
                .set("REDIS_URL", format!("redis://127.0.0.1:{redis_port}"))
                .set("WORKER_DB_STATEMENT_TIMEOUT_MS", 1_000)
                .set("WORKER_DB_CONNECT_TIMEOUT_MS", 1_000)
                .set("REDIS_COMMAND_TIMEOUT_MS", 500)
                .set("WORKER_REAPER_STALE_AFTER_S", 20)
        };
        let (reaper, worker) = if in_one {
            (setup("kf_t_both").worker_that_reaps().await, None)
        } else {
            (setup("kf_t_reaper").reaper().await, Some(setup("kf_t_runner").worker().await))
        };
        for (what, line, state_of_line) in [("postgres", &pg, Line::Cut), ("postgres", &pg, Line::Dead), ("redis", &redis, Line::Cut), ("redis", &redis, Line::Dead)] {
            let name = format!("{what}-{state_of_line:?}-{in_one}");
            let living = queue_run(&db, &svc, &name, false, 3_000).await;
            until_state(&db, living, "RUNNING", 1, 40).await;
            let errors = reaper.count("reaper_tick_failed");
            line.send_replace(state_of_line);
            let lost = lost_run(&db, "lost", r#""autoRetry" = false"#).await;
            if what == "redis" {
                // The reaper does not need it.
                until_state(&db, lost, "FAILED", 1, 5).await;
            } else {
                until("an error in the log", 15, async || reaper.count("reaper_tick_failed") > errors).await;
                assert_eq!(state(&db, lost).await.0, "RUNNING");
            }
            // A dead connection stays dead, as in life. Only new ones get through.
            if state_of_line == Line::Dead {
                seconds(2).await;
            }
            line.send_replace(Line::Cut);
            line.send_replace(Line::Open);
            let from = Instant::now();
            until_state(&db, lost, "FAILED", 1, 15).await;
            until_state(&db, living, "SUCCEEDED", 1, 30).await;
            until("the notice", 10, async || svc.notices_of(lost).len() == 1).await;
            assert_eq!(svc.written(&name), 1);
            println!("{name}: reaped again after {:?}", from.elapsed());
        }
        drop((reaper, worker));
    }
}

/// Only the reaper's query hangs, behind a lock. The runs of its worker go on.
#[tokio::test(flavor = "multi_thread")]
async fn a_hanging_query_ends_and_does_not_hold_up_the_worker() {
    let _turn = my_turn();
    let db = admin().await;
    let other = admin().await;
    let svc = Svc::start().await;
    let worker = Setup::new(&svc).set("WORKER_DB_STATEMENT_TIMEOUT_MS", 1_500).worker_that_reaps().await;
    // Lost in two seconds, so the lock is there first.
    let lost = lost_run(&db, "lost", r#""autoRetry" = false, "heartbeatAt" = now() - interval '3 seconds'"#).await;
    other.batch_execute(&format!(r#"BEGIN; SELECT FROM flow_runs WHERE "flowRunId" = '{lost}' AND status = 'RUNNING' FOR UPDATE"#)).await.unwrap();
    assert_eq!(state(&db, lost).await.0, "RUNNING");
    until("the query to hang", 5, async || db.query_one("SELECT count(*) > 0 FROM pg_stat_activity WHERE usename = 'kf_t_both' AND wait_event_type = 'Lock'", &[]).await.unwrap().get(0)).await;
    let from = Instant::now();
    for n in 0..5 {
        let run = queue_run(&db, &svc, &format!("n{n}"), false, 100).await;
        until_state(&db, run, "SUCCEEDED", 1, 3).await;
    }
    println!("five runs beside the hanging query: {:?}", from.elapsed());
    until("the query to end", 6, async || worker.count("reaper_tick_failed") > 0).await;
    let places: i64 = db.query_one("SELECT count(*) FROM pg_stat_activity WHERE usename = 'kf_t_both'", &[]).await.unwrap().get(0);
    println!("{places} connections");
    other.batch_execute("ROLLBACK").await.unwrap();
    until_state(&db, lost, "FAILED", 1, 6).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_without_the_rights_says_which_role_is_missing() {
    let _turn = my_turn();
    let db = admin().await;
    let svc = Svc::start().await;
    let grant = |role: &str, login: &str| format!(r#"Give it the role: GRANT {role} TO "{login}"; then start the runner again."#);
    let alone = "Or turn that off and run the reaper by itself: kf-worker reaper";
    for (login, args, expected) in [
        ("kf_t_runner", vec!["worker", "--with-reaper"], vec![grant("kf_reaper", "kf_t_runner"), alone.into()]),
        ("kf_t_reaper", vec!["worker", "--with-reaper"], vec![grant("kf_runner", "kf_t_reaper")]),
        ("kf_t_none", vec!["worker", "--with-reaper"], vec![grant("kf_runner", "kf_t_none")]),
        ("kf_t_runner", vec!["reaper"], vec![grant("kf_reaper", "kf_t_runner")]),
        ("kf_t_reaper", vec!["worker"], vec![grant("kf_runner", "kf_t_reaper")]),
    ] {
        let mut process = Setup::new(&svc).rust(login, &args);
        let (code, _) = process.ends(20).await;
        let text = process.lines().last().unwrap()["err"].as_str().unwrap().to_string();
        assert_eq!(code, 1);
        assert!(expected.iter().all(|part| text.contains(part)), "{login} {args:?}: {text}");
        println!("{login} {args:?}: {text}");
    }
    let registered: i64 = db.query_one("SELECT count(*) FROM runner_v1.workers", &[]).await.unwrap().get(0);
    assert_eq!(registered, 0, "a worker that does not start must not count as one");

    // The words of Node.
    let mut command = Command::new("node");
    command.args([&node_cli(), "reaper"]);
    let mut node = Setup::new(&svc).spawn(command, "kf_t_runner");
    assert_eq!(node.ends(20).await.0, 1);
    let mut rust = Setup::new(&svc).rust("kf_t_runner", &["reaper"]);
    rust.ends(20).await;
    let text = rust.lines().last().unwrap()["err"].as_str().unwrap().to_string();
    assert!(node.text().contains(&text), "{}\n{text}", node.text());

    // A slip of the pen does not pass for "off", and the setting does the same as the option.
    let mut typo = Setup::new(&svc).set("WORKER_WITH_REAPER", "ture").rust("kf_t_both", &["worker"]);
    assert_eq!(typo.ends(20).await.0, 1);
    assert!(typo.text().contains("WORKER_WITH_REAPER='ture' must be true or false"), "{}", typo.text());
    let by_setting = Setup::new(&svc).set("WORKER_WITH_REAPER", "true").rust("kf_t_both", &[]).up("worker_started").await;
    let lost = lost_run(&db, "lost", "").await;
    until_state(&db, lost, "QUEUED", 2, 5).await;
    drop(by_setting);
    // Off is the default.
    let plain = Setup::new(&svc).rust("kf_t_both", &["worker"]).up("worker_started").await;
    let lost = lost_run(&db, "lost", "").await;
    seconds(3).await;
    assert_eq!((state(&db, lost).await, plain.count("reaper_starting")), (("RUNNING".to_string(), 1), 0));
}

/// What `GET /healthz` answers on this port of this machine.
async fn health(port: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer.lines().next().unwrap_or_default().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn everything_in_one_process() {
    let _turn = my_turn();
    let db = admin().await;
    let svc = Svc::start().await;
    let free = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();
    let (probe, triggers) = (free(), free());
    let secret = "one-process-token-0123456789abcdef";
    let setup = || Setup::new(&svc).set("PROBE_PORT", &probe).set("TRIGGERS_PORT", &triggers).set("TRIGGERS_INTERNAL_TOKEN", secret);
    let all = ["worker", "--with-reaper", "--with-probe", "--with-triggers"];

    // A part that cannot start stops the process before it takes a run.
    let mut without = setup().rust("kf_t_both", &all);
    assert_eq!(without.ends(20).await.0, 1);
    assert!(without.text().contains("PROBE_INTERNAL_TOKEN") && without.count("worker_started") == 0, "{}", without.text());

    let mut one = setup().set("PROBE_INTERNAL_TOKEN", secret).rust("kf_t_both", &all).up("worker_started").await;
    for port in [&probe, &triggers] {
        assert!(health(port).await.contains("200"), "{}", one.text());
    }
    let lost = lost_run(&db, "lost", "").await;
    until_state(&db, lost, "QUEUED", 2, 5).await;
    one.signal("-TERM");
    let (code, _) = one.ends(20).await;
    assert_eq!((code, one.count("triggers ws server stopped")), (0, 1), "{}", one.text());

    // The settings do the same as the options.
    let by_setting = setup().set("PROBE_INTERNAL_TOKEN", secret).set("WORKER_WITH_PROBE", "1").set("WORKER_WITH_TRIGGERS", "true").rust("kf_t_runner", &[]);
    let _by_setting = by_setting.up("worker_started").await;
    for port in [&probe, &triggers] {
        assert!(health(port).await.contains("200"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn orderly_ends() {
    let _turn = my_turn();
    for in_one in [true, false] {
        let db = admin().await;
        let svc = Svc::start().await;
        let setup = Setup::new(&svc);
        let start = async || if in_one { setup.worker_that_reaps().await } else { setup.reaper().await };

        let mut idle = start().await;
        idle.signal("-INT");
        let (code, took) = idle.ends(5).await;
        assert_eq!((code, idle.count("reaper_stopped")), (0, 1));
        println!("in one {in_one}: idle, ended in {took:?}");

        // svc takes the notices and never answers: they stay on the disk, and the end comes in time.
        svc.mood.send_replace(Mood::Silent);
        let mut process = start().await;
        let running = if in_one { Some(queue_run(&db, &svc, "running", false, 4_000).await) } else { None };
        if let Some(run) = running {
            until_state(&db, run, "RUNNING", 1, 10).await;
        }
        for n in 0..30 {
            lost_run(&db, &format!("l{n}"), r#""autoRetry" = false"#).await;
        }
        until("the ends", 10, async || process.count("reaper_marked_failed") == 30).await;
        process.signal("-TERM");
        let (code, took) = process.ends(20).await;
        let saved = std::fs::read_dir(process.folder.join("ends")).unwrap().count();
        println!("in one {in_one}: svc silent, ended in {took:?} with {saved} notices saved");
        assert_eq!((code, process.count("reaper_stopped")), (0, 1));
        assert!(saved >= 30);
        if let Some(run) = running {
            assert_eq!((state(&db, run).await, svc.written("running")), (("SUCCEEDED".to_string(), 1), 1));
        }

        // The next process delivers them.
        svc.mood.send_replace(Mood::Fine);
        let _next = Setup::new(&svc).set("TERMINAL_RETRY_INTERVAL_S", 1).set("TERMINAL_FALLBACK_DIR", process.folder.join("ends").display());
        let _next = if in_one { _next.worker_that_reaps().await } else { _next.reaper().await };
        until("the missed notices", 20, async || svc.notices.lock().unwrap().len() >= saved).await;
    }
}

/// From one setup to the other while runs go on: no run is ended or repeated wrongly, and a lost one is found at every moment.
#[tokio::test(flavor = "multi_thread")]
async fn moving_from_one_setup_to_the_other() {
    let _turn = my_turn();
    let db = admin().await;
    let svc = Svc::start().await;
    let setup = Setup::new(&svc);
    let mut living = Vec::new();
    let mut lost = Vec::new();
    let mut phase = async |name: &'static str, wait_ms: u64| {
        for n in 0..3 {
            let name = format!("{name}-{n}");
            living.push((queue_run(&db, &svc, &name, n == 0, wait_ms).await, name));
        }
        for (run, _) in &living[living.len() - 3..] {
            until(name, 20, async || state(&db, *run).await.0 != "QUEUED").await;
        }
        let (repeat, end) = (lost_run(&db, name, "").await, lost_run(&db, name, r#""autoRetry" = false"#).await);
        until_state(&db, repeat, "QUEUED", 2, 10).await;
        until_state(&db, end, "FAILED", 1, 10).await;
        lost.extend([(repeat, 0), (end, 1)]);
    };

    let mut one = setup.worker_that_reaps().await;
    phase("only-the-worker", 9_000).await;
    let reaper = setup.reaper().await;
    phase("both", 9_000).await;
    let workers = [setup.worker().await, setup.worker().await];
    phase("more-workers", 9_000).await;
    // It takes its runs to their end first.
    assert_eq!(one.stop().await, 0);
    phase("the-full-setup", 9_000).await;
    let _one = setup.worker_that_reaps().await;
    phase("back-both", 9_000).await;
    for mut process in std::iter::once(reaper).chain(workers) {
        assert_eq!(process.stop().await, 0);
    }
    phase("back-in-one", 3_000).await;

    for (run, name) in &living {
        until_state(&db, *run, "SUCCEEDED", 1, 30).await;
        assert_eq!((svc.written(name), svc.notices_of(*run).len()), (1, 1), "{name}");
    }
    for (run, notices) in &lost {
        until("the notice", 10, async || svc.notices_of(*run).len() >= *notices).await;
        assert_eq!(svc.notices_of(*run).len(), *notices);
    }
    println!("{} living runs, {} lost ones", living.len(), lost.len());
}

fn config(login: &str, more: &[(&str, &str)]) -> WorkerConfig {
    WorkerConfig::from_lookup(|name| match name {
        "DATABASE_URL" => Some(database_url(login).to_string()),
        "REDIS_URL" => Some(env("KF_TEST_REDIS_URL")),
        "WORKER_REAPER_INTERVAL_S" => Some("1".into()),
        _ => more.iter().find(|(known, _)| *known == name).map(|(_, value)| value.to_string()),
    })
    .unwrap()
}

/// The thread of this test is the runtime of the worker. It is blocked, as by steps that compute, and the reaper goes on.
#[tokio::test]
async fn a_busy_worker_misses_no_tick() {
    let _turn = my_turn();
    let db = admin().await;
    let sink = MemoryLogSink::new();
    let log = WorkerLogger::with_sink("w".into(), Arc::new(sink.clone()));
    let metrics = WorkerMetrics::default();
    let own = RunningAttempts::new();
    let reaper = Reaper::start(&config("kf_t_reaper", &[]), log, metrics.clone(), Some(own.clone())).await.unwrap();
    let mine = lost_run(&db, "mine", "").await;
    own.insert(mine.to_string(), "n1".into());
    let (a, b) = (lost_run(&db, "a", "").await, lost_run(&db, "b", r#""autoRetry" = false"#).await);
    seconds(2).await;
    assert_eq!(state(&db, a).await.0, "RUNNING", "it does nothing before it is told to begin");
    reaper.begin();
    std::thread::sleep(Duration::from_secs(3));
    let seen = sink.lines().iter().filter(|line| line.contains("reaper_skipped_own_run")).count();
    assert!(seen >= 2, "{:?}", sink.lines());
    assert_eq!((state(&db, a).await.0, state(&db, b).await.0, state(&db, mine).await.0), ("QUEUED".into(), "FAILED".into(), "RUNNING".into()));
    assert_eq!(metrics.snapshot()["kf.run.lost_total"], json!({ "retried": 1, "failed": 1 }));
    // Once the worker is done with it, it is a lost run like any other.
    own.remove_attempt(&mine.to_string(), "n1");
    until_state(&db, mine, "QUEUED", 2, 5).await;

    // While a claim has no answer, nobody knows whose a run is.
    let claim = own.begin_claim().await;
    let unclear = lost_run(&db, "unclear", "").await;
    seconds(7).await;
    assert_eq!(state(&db, unclear).await.0, "RUNNING");
    assert!(sink.lines().iter().any(|line| line.contains("reaper_tick_failed") && line.contains("no answer to its last claim")));
    drop(claim);
    until_state(&db, unclear, "QUEUED", 2, 8).await;
    assert!(reaper.stop(Duration::from_secs(5)).await);
}

/// The numbers for an autoscaler: what the same functions answer, also a 0.
#[tokio::test]
async fn counts_what_waits() {
    let _turn = my_turn();
    let db = admin().await;
    for (name, set) in [("w", ""), ("x", r#""priorityTier" = 'HIGH'"#), ("y", r#""priorityTier" = 'HIGH', "stepSetId" = NULL"#)] {
        lost_run(&db, name, &format!("status = 'QUEUED'{}{set}", if set.is_empty() { "" } else { ", " })).await;
    }
    kf_engine::telemetry::switch_on(None);
    let metrics = WorkerMetrics::default();
    let log = WorkerLogger::with_sink("w".into(), Arc::new(MemoryLogSink::new()));
    let reaper = Reaper::start(&config("kf_t_reaper", &[]), log, metrics.clone(), None).await.unwrap();
    reaper.begin();
    until("the numbers", 5, async || metrics.snapshot()["kf.run.unserviceable"] != json!({})).await;
    let now = metrics.snapshot();
    assert_eq!(now["kf.run.waiting"], json!({ "HIGH": 1, "DEFAULT": 1, "LOW": 0 }));
    assert_eq!(now["kf.run.unserviceable"], json!({ "HIGH": 2, "DEFAULT": 1, "LOW": 0 }));
    assert!(reaper.stop(Duration::from_secs(5)).await);
}
