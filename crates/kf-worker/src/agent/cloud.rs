//! What an On-Prem Agent says to the cloud and asks it for. Every request is the same as that of the Node agent.

use std::collections::HashMap;
use std::time::Duration;

use hyper::Method;
use kf_engine::runtime_services::{CredentialError, ResolvedConnectorCreds};
use kf_wire::{AgentClaimStartV1, AgentRunSnapshotV1};
use serde_json::{Value, json};
use url::Url;

use super::connection::{Answer, Connection, secure_url};
use super::credentials::Credentials;
use super::key::{AgentKey, SignedRequest, Signer, b64, enrolment_text};
use super::log_batcher::LogEntry;
use crate::svc_client::{ArtifactRecordEntry, ArtifactSubstitution, artifact_ids_of, connector_creds_of, credential_refusal_of, is_away, percent_encode_segment};

const TRY_AGAIN_MS: [u64; 2] = [250, 1000];
/// The cloud gives secrets only in the first two minutes after the claim.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(30);
const REPORT_TRIES: u32 = 20;
const MAX_REPORT_DELAY_MS: u64 = 30_000;
/// The cloud takes reports of up to 1 MB.
const MAX_REPORT_BYTES: usize = 900 * 1024;
const MAX_REDUCED_ERROR_CHARS: usize = 2000;
const ARTIFACTS_AT_ONCE: usize = 50;

#[derive(Debug, PartialEq, thiserror::Error)]
pub enum CloudError {
    #[error("Cloud rejected credentials ({status}) on {context}")]
    Auth { status: u16, context: &'static str },
    #[error("the cloud has given the run to another one")]
    RunGone,
    #[error("{0}")]
    Other(String),
}

/// The cloud gave no secrets, or something that cannot be used.
#[derive(Debug, PartialEq)]
pub enum SecretsError {
    Refused {
        code: Option<String>,
        /// Worth another run.
        may_pass: bool,
    },
    Cloud(CloudError),
}

#[derive(Clone)]
pub struct Report {
    pub status: &'static str,
    pub result: Option<Value>,
    /// Type and message.
    pub error: Option<(String, String)>,
    pub retryable: Option<bool>,
    /// The attempt that ended. A report that is sent again must not end the next one.
    pub attempt: Option<u64>,
}

pub struct CloudClient {
    connection: Connection,
    /// What stands before every path, for a cloud behind a proxy.
    prefix: String,
    bearer: Option<String>,
    /// Once the agent has a key.
    signer: Option<Signer>,
    instance: String,
}

/// A random part of it, so that many agents do not come back at the same moment.
pub(super) fn jitter(max_ms: u64) -> Duration {
    Duration::from_secs_f64(max_ms as f64 / 1000.0 * rand::random::<f64>())
}

fn prefix_of(text: &str) -> String {
    match text.char_indices().nth(256) {
        Some((end, _)) => format!("{}…(truncated)", &text[..end]),
        None => text.to_string(),
    }
}

fn other(text: impl Into<String>) -> CloudError {
    CloudError::Other(text.into())
}

fn text_of(answer: &Answer) -> String {
    answer.body.as_deref().map(|body| String::from_utf8_lossy(body).into_owned()).unwrap_or_default()
}

/// `withheld`: what was sent instead can have secrets in it, and is not repeated.
fn json_of(answer: &Answer, context: &str, withheld: bool) -> Result<Value, CloudError> {
    let body = answer.body.as_ref().map_err(|why| other(format!("{context}: {why}")))?;
    let text = String::from_utf8_lossy(body);
    kf_engine::raw_json::parse_json_value_bounded(&text, kf_engine::raw_json::DEFAULT_MAX_DEPTH).map_err(|_| {
        other(match withheld {
            true => format!("{context}: expected JSON response (non-JSON body withheld)"),
            false => format!("{context}: expected JSON response, got non-JSON body: {}", prefix_of(&text)),
        })
    })
}

impl CloudClient {
    fn new(cloud_url: &str, extra_ca: Option<&[u8]>) -> Result<Self, String> {
        let url: Url = secure_url(cloud_url, "cloudUrl")?;
        Ok(Self {
            connection: Connection::new(&url, extra_ca)?,
            prefix: url.path().trim_end_matches('/').to_string(),
            bearer: None,
            signer: None,
            instance: String::new(),
        })
    }

    pub fn of(credentials: &Credentials, instance: String, extra_ca: Option<&[u8]>) -> Result<Self, String> {
        let signer = credentials.agent_key.clone().map(|key| Signer { agent_id: credentials.agent_id.clone(), key });
        Ok(Self { bearer: Some(format!("Bearer {}", credentials.session_token)), signer, instance, ..Self::new(&credentials.cloud_url, extra_ca)? })
    }

    async fn call(&self, method: Method, path: &str, body: Option<String>, more: Option<(&'static str, String)>) -> Result<Answer, String> {
        let mut headers = vec![("content-type", "application/json".to_string())];
        headers.extend(self.bearer.clone().map(|bearer| ("authorization", bearer)));
        headers.extend(self.signer.as_ref().map(|_| ("x-kf-agent-secrets", "1".to_string())));
        headers.extend(more);
        self.connection.send(method, &format!("{}{path}", self.prefix), &headers, body.unwrap_or_default()).await
    }

    /// Tries again, two times, when the cloud is away.
    async fn call_patiently(&self, method: Method, path: &str, body: Option<String>) -> Result<Answer, String> {
        for delay in TRY_AGAIN_MS {
            match self.call(method.clone(), path, body.clone(), None).await {
                Ok(answer) if answer.status < 500 && (answer.status != 200 || answer.body.is_ok()) => return Ok(answer),
                _ => tokio::time::sleep(jitter(delay)).await,
            }
        }
        self.call(method, path, body, None).await
    }

    /// The answer, unless the cloud does not know the session.
    fn admitted(answer: Result<Answer, String>, context: &'static str) -> Result<Answer, CloudError> {
        match answer.map_err(CloudError::Other)? {
            Answer { status: status @ (401 | 403), .. } => Err(CloudError::Auth { status, context }),
            answer => Ok(answer),
        }
    }

    /// Makes an agent that the admin console knows into this one. The token counts once.
    pub async fn register(cloud_url: &str, agent_id: &str, token: &str, key: AgentKey, extra_ca: Option<&[u8]>) -> Result<Credentials, String> {
        let client = Self::new(cloud_url, extra_ca)?;
        let body = json!({ "agentId": agent_id, "registrationToken": token }).to_string();
        let answer = client.call(Method::POST, "/agent/register", Some(body), Some(("x-kf-agent-public-key", key.public_key.clone()))).await;
        let answer = answer?;
        if matches!(answer.status, 401 | 403) {
            return Err(format!("The cloud did not accept the agent id with this registration token ({}). Ask an administrator for a new token.", answer.status));
        }
        if answer.status != 201 {
            return Err(format!("Registration failed ({}): {}", answer.status, prefix_of(&text_of(&answer))));
        }
        let reply = json_of(&answer, "register", true).map_err(|e| e.to_string())?;
        let text = |name: &str| reply.get(name).and_then(Value::as_str).map(str::to_owned);
        let is_stored = text("keyFingerprint").is_some_and(|stored| stored == key.fingerprint());
        let credentials = Credentials {
            agent_id: text("agentId").unwrap_or_default(),
            session_token: text("sessionToken").unwrap_or_default(),
            cloud_url: cloud_url.to_string(),
            sse_url: text("sseUrl").unwrap_or_default(),
            registered_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            expires_at: text("expiresAt"),
            // 0 is refused by the check, and so is everything else that is no such number.
            max_concurrent: reply.get("maxConcurrent").map(|runs| runs.as_u64().and_then(|runs| runs.try_into().ok()).unwrap_or(0)),
            agent_key: is_stored.then_some(key),
        };
        credentials.check().map_err(|field| format!("register: cloud returned a malformed registration response — {field}"))?;
        secure_url(&credentials.sse_url, "sseUrl")?;
        Ok(credentials)
    }

    /// Enrols the key of an agent that is registered already.
    pub async fn enrol(&self, agent_id: &str, code: &str, key: &AgentKey) -> Result<(), String> {
        let signature = key.sign(&enrolment_text(agent_id, code, &key.public_key));
        let body = json!({ "enrolmentCode": code, "publicKey": key.public_key, "signature": signature }).to_string();
        let answer = self.call(Method::POST, "/agent/enrol", Some(body), None).await;
        let answer = answer?;
        match answer.status {
            200 => {}
            status @ (401 | 403) => return Err(format!("The cloud does not know this On-Prem Agent any more ({status}). Register it again with: kf-worker agent register")),
            404 => return Err("This cloud does not send stored secrets to agents yet.".to_string()),
            400 | 409 => return Err("The enrolment code is wrong, used or older than an hour. Ask an administrator for a new one.".to_string()),
            status => return Err(format!("Enrolment failed ({status}). Try again shortly.")),
        }
        let reply = json_of(&answer, "enrol", false).map_err(|e| e.to_string())?;
        if reply["keyFingerprint"] != key.fingerprint() {
            return Err("The cloud has enrolled another key than the one of this agent. Ask an administrator for a new code.".to_string());
        }
        Ok(())
    }

    /// The status: 204 when the run is ours now.
    pub async fn start(&self, run: &str) -> Result<u16, CloudError> {
        let body = AgentClaimStartV1 { runner_version: Some(super::VERSION.to_string()), runner_instance_id: Some(self.instance.clone()) };
        let body = serde_json::to_string(&body).expect("a claim is JSON");
        let answer = self.call_patiently(Method::POST, &run_path(run, "start"), Some(body)).await;
        Ok(Self::admitted(answer, "start")?.status)
    }

    /// Not checked yet: what is wrong there stays wrong, and what fails here may pass.
    pub async fn snapshot(&self, run: &str) -> Result<Value, CloudError> {
        let answer = Self::admitted(self.call_patiently(Method::GET, &run_path(run, "snapshot"), None).await, "getSnapshot")?;
        match answer.status {
            200 => json_of(&answer, "getSnapshot", true),
            status @ 500.. => Err(other(format!("Snapshot fetch failed ({status})"))),
            status => Err(other(format!("Snapshot fetch failed ({status}): {}", prefix_of(&text_of(&answer))))),
        }
    }

    /// The runs that wait for this agent, and how many entries were not readable.
    pub async fn assigned_runs(&self) -> Result<(Vec<String>, usize), CloudError> {
        let answer = Self::admitted(self.call(Method::GET, "/agent/runs/assigned", None, None).await, "listAssignedRuns")?;
        if answer.status != 200 {
            return Err(other(format!("listAssignedRuns failed ({}): {}", answer.status, prefix_of(&text_of(&answer)))));
        }
        let reply = json_of(&answer, "listAssignedRuns", false)?;
        let items = reply["items"].as_array().ok_or_else(|| other("listAssignedRuns: cloud returned a malformed response — items"))?;
        let runs: Vec<String> = items.iter().filter_map(|item| item["flowRunId"].as_str().filter(|id| !id.is_empty()).map(str::to_owned)).collect();
        let malformed = items.len() - runs.len();
        Ok((runs, malformed))
    }

    /// Whether the user wants the run to stop.
    pub async fn heartbeat(&self, run: &str) -> Result<bool, CloudError> {
        let answer = Self::admitted(self.call(Method::POST, &run_path(run, "heartbeat"), None, None).await, "heartbeat")?;
        match answer.status {
            200 => Ok(json_of(&answer, "heartbeat", false)?["cancelRequested"] == true),
            204 => Ok(false),
            410 => Err(CloudError::RunGone),
            status => Err(other(format!("Heartbeat failed ({status})"))),
        }
    }

    /// A cloud that does not answer does not stop a run.
    pub async fn may_spend(&self, run: &str) -> bool {
        match self.call(Method::GET, &run_path(run, "budget-check"), None, None).await {
            Ok(answer) if answer.status == 200 => json_of(&answer, "checkBudget", false).map_or(true, |reply| reply["canProceed"] != false),
            _ => true,
        }
    }

    pub(super) async fn post_logs(&self, run: &str, entries: &[LogEntry]) -> Result<(), CloudError> {
        let entries: Vec<Value> = entries.iter().map(LogEntry::to_wire).collect();
        let answer = self.call(Method::POST, &run_path(run, "log"), Some(json!({ "entries": entries }).to_string()), None).await.map_err(CloudError::Other)?;
        match answer.status {
            200..300 => Ok(()),
            status => Err(other(format!("Log POST failed ({status})"))),
        }
    }

    /// About the files that steps have put into the customer's storage. Gives their ids.
    pub(crate) async fn post_artifacts(&self, run: &str, records: &[ArtifactRecordEntry]) -> Result<Vec<ArtifactSubstitution>, CloudError> {
        let mut ids = Vec::with_capacity(records.len());
        for batch in records.chunks(ARTIFACTS_AT_ONCE) {
            let wire: Vec<Value> = batch.iter().map(|record| record.to_wire(run)).collect();
            let answer = self.call(Method::POST, &run_path(run, "artifacts"), Some(json!({ "records": wire }).to_string()), None).await;
            let answer = Self::admitted(answer, "postArtifacts")?;
            if !(200..300).contains(&answer.status) {
                return Err(other(format!("artifact POST failed ({}): {}", answer.status, prefix_of(&text_of(&answer)))));
            }
            ids.extend(artifact_ids_of(batch, &json_of(&answer, "postArtifacts", false)?).map_err(CloudError::Other)?);
        }
        Ok(ids)
    }

    /// Waits before try number `tried + 1`, as long as the cloud asks for. False after the last one.
    async fn wait_to_try_again(tried: usize, retry_after: Option<&str>) -> bool {
        let Some(delay) = TRY_AGAIN_MS.get(tried - 1) else { return false };
        let asked = retry_after.filter(|text| text.bytes().all(|b| b.is_ascii_digit())).and_then(|text| text.parse().ok());
        tokio::time::sleep(asked.map_or_else(|| jitter(*delay), |seconds| Duration::from_secs(seconds).min(MAX_RETRY_AFTER))).await;
        true
    }

    /// The stored secrets of a run, by the id of the secret.
    pub async fn secrets(&self, run: &str, attempt: u64) -> Result<HashMap<String, String>, SecretsError> {
        let refused = |code: &str, may_pass| SecretsError::Refused { code: Some(code.to_string()), may_pass };
        let signer = self.signer.as_ref().ok_or_else(|| refused("AGENT_NOT_ENROLLED", false))?;
        for tried in 1.. {
            let signed = signer.sign(run, attempt, None);
            let answer = self.call(Method::POST, &run_path(run, "secrets"), Some(signed.proof.to_string()), None).await;
            let retry_after = match answer {
                Err(_) => None,
                Ok(answer) => {
                    let answer = Self::admitted(Ok(answer), "fetchSecrets").map_err(SecretsError::Cloud)?;
                    match answer.status {
                        200 => {
                            let opened = json_of(&answer, "fetchSecrets", true).and_then(|sealed| signed.open(&sealed).map_err(other));
                            let secrets = opened.map_err(SecretsError::Cloud)?["secrets"].take();
                            return serde_json::from_value(secrets).map_err(|_| SecretsError::Cloud(other("fetchSecrets: the cloud sent something else than secrets")));
                        }
                        429 | 500.. => answer.retry_after,
                        _ => {
                            let code = json_of(&answer, "", true).ok().and_then(|reply| reply["code"].as_str().map(str::to_owned));
                            return Err(SecretsError::Refused { code, may_pass: false });
                        }
                    }
                }
            };
            if !Self::wait_to_try_again(tried, retry_after.as_deref()).await {
                break;
            }
        }
        Err(refused("TRY_AGAIN", true))
    }

    /// The credentials of a connection, for this run.
    pub async fn credentials(&self, run: &str, attempt: Option<u64>, connector_instance_id: &str) -> Result<ResolvedConnectorCreds, CredentialError> {
        let body = json!({ "connectorInstanceId": connector_instance_id }).to_string();
        let mut tried = 1;
        let (answer, signed) = loop {
            let signed = self.signer.as_ref().zip(attempt).map(|(signer, attempt)| signer.sign(run, attempt, Some(connector_instance_id)));
            let proof = signed.as_ref().map(|signed: &SignedRequest| ("x-kf-agent-proof", b64(signed.proof.to_string())));
            let answer = self.call(Method::POST, &run_path(run, "resolve-credentials"), Some(body.clone()), proof).await;
            let answer = answer.map_err(|_| CredentialError::away("resolveCredentials failed (the cloud cannot be reached)"))?;
            let asks_to_wait = matches!(answer.status, 429 | 503) && answer.retry_after.is_some();
            if !asks_to_wait || !Self::wait_to_try_again(tried, answer.retry_after.as_deref()).await {
                break (answer, signed);
            }
            tried += 1;
        };
        let answer = Self::admitted(Ok(answer), "resolveCredentials").map_err(|e| e.to_string())?;
        if !(200..300).contains(&answer.status) {
            if let Some(refusal) = (answer.status == 400).then(|| credential_refusal_of(&text_of(&answer))).flatten() {
                return Err(refusal.into());
            }
            let message = format!("resolveCredentials failed ({})", answer.status);
            return Err(CredentialError { message, may_pass: is_away(answer.status) });
        }
        let reply = json_of(&answer, "resolveCredentials", true).map_err(|e| e.to_string())?;
        let opened = match signed {
            Some(signed) if reply.get("ciphertext").is_some() => signed.open(&reply)?,
            _ => reply,
        };
        Ok(connector_creds_of(&opened))
    }

    /// How a run has ended. Without this report the cloud counts the run as lost, so it is sent for some minutes.
    pub async fn report(&self, run: &str, mut report: Report) -> Result<(), CloudError> {
        let mut is_reduced = report.to_body(false).len() > MAX_REPORT_BYTES;
        let (mut delay, mut last_failure) = (1000, String::new());
        for tried in 1..=REPORT_TRIES {
            let answer = self.call(Method::POST, &run_path(run, "terminal"), Some(report.to_body(is_reduced)), None).await;
            match answer {
                Err(why) => last_failure = why,
                Ok(answer) => match Self::admitted(Ok(answer), "terminal")?.status {
                    200..300 => return Ok(()),
                    413 if !is_reduced => {
                        is_reduced = true;
                        continue;
                    }
                    // A cloud that is older than these fields.
                    400 if report.retryable.is_some() || report.attempt.is_some() => {
                        (report.retryable, report.attempt) = (None, None);
                        continue;
                    }
                    status @ 400..500 => return Err(other(format!("Terminal POST rejected ({status})"))),
                    status => last_failure = format!("status {status}"),
                },
            }
            if tried < REPORT_TRIES {
                tokio::time::sleep(jitter(delay)).await;
                delay = (delay * 2).min(MAX_REPORT_DELAY_MS);
            }
        }
        Err(other(format!("Terminal POST: exhausted all {REPORT_TRIES} retry attempts (last failure: {last_failure})")))
    }
}

fn run_path(run: &str, what: &str) -> String {
    format!("/agent/runs/{}/{what}", percent_encode_segment(run))
}

/// The cloud is another program, and its answer decides what runs in the customer's network.
pub fn checked_snapshot(snapshot: Value) -> Result<AgentRunSnapshotV1, String> {
    let wrong = |why: String| format!("The cloud sent this run in a form that the On-Prem Agent cannot read ({why}). Update the On-Prem Agent.");
    let snapshot: AgentRunSnapshotV1 = serde_json::from_value(snapshot).map_err(|e| wrong(e.to_string()))?;
    snapshot.validate().map_err(|e| wrong(e.to_string()))?;
    Ok(snapshot)
}

impl Report {
    /// Reduced: only how the run has ended, when everything together is too large for the cloud.
    fn to_body(&self, is_reduced: bool) -> String {
        let mut body = json!({ "status": self.status });
        let shortened = |text: &str| match is_reduced {
            true => text.chars().take(MAX_REDUCED_ERROR_CHARS).collect(),
            false => text.to_string(),
        };
        if let Some(result) = &self.result {
            body["result"] = match is_reduced {
                true => json!({ "_truncated": true, "_reason": "too_large", "_originalBytes": result.to_string().len() }),
                false => result.clone(),
            };
        }
        if let Some((kind, message)) = &self.error {
            body["error"] = json!({ "type": shortened(kind), "message": shortened(message) });
        }
        if let Some(retryable) = self.retryable {
            body["retryable"] = retryable.into();
        }
        if let Some(attempt) = self.attempt {
            body["attempt"] = attempt.into();
        }
        body.to_string()
    }
}
