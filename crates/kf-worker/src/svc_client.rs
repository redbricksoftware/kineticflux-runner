use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use kf_engine::runtime_services::{CredentialError, CredentialResolver, ResolvedConnectorCreds};
use rand::RngCore;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::config::assert_safe_svc_internal_url;
use crate::logging::WorkerLogger;
use crate::metrics::WorkerMetrics;
use kf_engine::telemetry;

pub const INTERNAL_SIG_VERSION_HEADER: &str = "X-Internal-Sig-Version";
pub const INTERNAL_RESOLVE_SECRETS_TIMEOUT_MS: u64 = 10_000;
pub const INTERNAL_BUDGET_CHECK_TIMEOUT_MS: u64 = 10_000;
pub const INTERNAL_DEFAULT_TIMEOUT_MS: u64 = 15_000;
pub const NONCE_REPLAYED_CODE: &str = "NONCE_REPLAYED";
pub const AUDIT_MAX_BYTES: usize = 1_000_000;

const RESOLVE_RETRY_DELAYS_MS: &[u64] = &[250, 1000];
const DEFAULT_CRED_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
const EXPIRY_MARGIN: Duration = Duration::from_secs(60);
const MIN_KEEP: Duration = Duration::from_secs(5);

type HmacSha256 = Hmac<Sha256>;

/// Lowercase hex SHA-256 of exact request body bytes (`""` for bodyless GETs).
pub fn sha256_hex(body: &str) -> String {
    let mut h = Sha256::new();
    h.update(body.as_bytes());
    hex::encode(h.finalize())
}

/// Canonical v2 string: `METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256HEX(BODY)`.
pub fn internal_hmac_canonical_v2(
    method: &str,
    path: &str,
    timestamp_sec: &str,
    nonce: &str,
    body_sha256_hex: &str,
) -> String {
    format!("{}\n{path}\n{timestamp_sec}\n{nonce}\n{body_sha256_hex}", method.to_ascii_uppercase())
}

/// Sign an internal runner→svc request using v2 HMAC-SHA256.
pub fn sign_internal_request_v2(
    secret: &str,
    method: &str,
    path: &str,
    timestamp_sec: &str,
    nonce: &str,
    body: &str,
) -> String {
    let canonical = internal_hmac_canonical_v2(method, path, timestamp_sec, nonce, &sha256_hex(body));
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac accepts any key len");
    mac.update(canonical.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Builds the v2 internal-HMAC headers for a runner→svc `/internal/*` call.
///
/// `body` MUST be the exact request body string sent on the wire (`""` for GET).
/// A fresh 128-bit nonce is minted per call.
pub fn build_hmac_headers(
    token: &str,
    method: &str,
    path: &str,
    body: &str,
) -> Vec<(String, String)> {
    let ts = chrono::Utc::now().timestamp().to_string();
    let mut nonce_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = hex::encode(nonce_bytes);
    let sig = sign_internal_request_v2(token, method, path, &ts, &nonce, body);
    vec![
        (AUTHORIZATION.as_str().to_string(), format!("Bearer {token}")),
        ("X-Internal-Timestamp".to_string(), ts),
        ("X-Internal-Nonce".to_string(), nonce),
        (INTERNAL_SIG_VERSION_HEADER.to_string(), "2".to_string()),
        ("X-Internal-Signature".to_string(), sig),
    ]
}

pub(crate) fn percent_encode_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn error_code_of(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("code").and_then(Value::as_str).map(str::to_owned))
}

#[derive(Debug, Error)]
pub enum SvcClientError {
    #[error("svc request failed: {message} (status={status})")]
    Http {
        status: u16,
        code: Option<String>,
        retryable: bool,
        message: String,
    },
    #[error("svc transport error: {0}")]
    Transport(String),
    #[error("svc invalid response: {0}")]
    InvalidResponse(String),
    #[error("VAULT_LOCKED")]
    VaultLocked,
    #[error("VAULT_UNREACHABLE")]
    VaultUnreachable,
    #[error("MIGRATION_IN_PROGRESS")]
    MigrationInProgress,
    #[error("RUNNER_ORG_MISMATCH")]
    RunnerOrgMismatch,
    /// The connection cannot be used until somebody changes it. In the words of svc, for the user.
    #[error("{0}")]
    ConnectionRefused(String),
}

/// The statuses that say "later": too many requests, and a service or gateway that is away.
pub(crate) fn is_away(status: u16) -> bool {
    matches!(status, 429 | 502 | 503 | 504)
}

/// The text of a 400 that svc wrote for the user. `None` for every other body: that can repeat what a vendor has
/// answered, and must not get into a run (`credentialRefusalOf`).
pub(crate) fn credential_refusal_of(body: &str) -> Option<String> {
    let body: Value = serde_json::from_str(body).ok()?;
    let text = match body.get("code")?.as_str()? {
        "CONNECTOR_HOST_NOT_ALLOWED" => body.get("message")?.as_str()?,
        "CONNECTION_NOT_USABLE" => body.get("userMessage")?.as_str().filter(|text| !text.is_empty())?,
        _ => return None,
    };
    Some(text.chars().take(1000).collect())
}

impl SvcClientError {
    pub fn status(&self) -> u16 {
        match self {
            Self::Http { status, .. } => *status,
            Self::VaultLocked => 503,
            Self::VaultUnreachable => 503,
            Self::MigrationInProgress => 503,
            Self::RunnerOrgMismatch => 403,
            Self::ConnectionRefused(_) => 400,
            Self::Transport(_) | Self::InvalidResponse(_) => 0,
        }
    }

    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Http { retryable, .. } => *retryable,
            Self::Transport(_) => true,
            Self::VaultLocked
            | Self::MigrationInProgress
            | Self::RunnerOrgMismatch
            | Self::ConnectionRefused(_)
            | Self::InvalidResponse(_) => false,
            Self::VaultUnreachable => true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveTierNeeds {
    pub tools: bool,
    pub vision: bool,
    pub structured_output: bool,
    pub estimated_prompt_tokens: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveTierRequest {
    pub tier_key: String,
    pub version_pin: Option<String>,
    pub needs: ResolveTierNeeds,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactRecordEntry {
    pub placeholder_id: String,
    pub vertex_id: String,
    pub destination_kind: String,
    pub destination_ref: Value,
    pub destination: Value,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub checksum: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactSubstitution {
    pub placeholder_id: String,
    pub run_artifact_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VertexPayloadDto {
    pub vertex_id: String,
    pub iteration_index: Option<u64>,
    pub loop_iteration_path: Option<String>,
    pub input_payload: Option<serde_json::Map<String, Value>>,
    pub output_payload: Option<serde_json::Map<String, Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalEventBody {
    pub organization_id: String,
    pub flow_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_name: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub finished_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_finished_sent: Option<bool>,
}

impl ArtifactRecordEntry {
    /// As svc takes it, from a worker and from an agent. The placeholder stays here.
    pub(crate) fn to_wire(&self, flow_run_id: &str) -> Value {
        let mut record = json!({
            "flowRunId": flow_run_id,
            "vertexId": self.vertex_id,
            "destinationKind": self.destination_kind,
            "destinationRef": self.destination_ref,
            "destination": self.destination,
            "filename": self.filename,
            "mimeType": self.mime_type,
            "sizeBytes": self.size_bytes,
            "checksum": self.checksum,
        });
        if let Some(metadata) = &self.metadata {
            record["metadata"] = metadata.clone();
        }
        record
    }
}

impl From<&kf_engine::runtime_services::RecordedArtifact> for ArtifactRecordEntry {
    fn from(a: &kf_engine::runtime_services::RecordedArtifact) -> Self {
        Self {
            placeholder_id: a.placeholder_id.clone(),
            vertex_id: a.vertex_id.clone(),
            destination_kind: a.destination_kind.clone(),
            destination: a.destination.clone(),
            filename: a.filename.clone(),
            mime_type: a.mime_type.clone(),
            size_bytes: a.size_bytes,
            checksum: a.checksum.clone(),
            destination_ref: a.destination_ref.clone(),
            metadata: a.metadata.clone(),
        }
    }
}

/// The ids that svc gave `records`: it answers in their order.
pub(crate) fn artifact_ids_of(records: &[ArtifactRecordEntry], reply: &Value) -> Result<Vec<ArtifactSubstitution>, String> {
    let rows = reply.get("artifacts").and_then(Value::as_array).ok_or("missing artifacts array")?;
    if rows.len() != records.len() {
        return Err(format!("artifact POST response length {} != request length {}", rows.len(), records.len()));
    }
    let id_of = |row: &Value| row.get("runArtifactId").and_then(Value::as_str).map(str::to_owned).ok_or("missing runArtifactId");
    records
        .iter()
        .zip(rows)
        .map(|(record, row)| Ok(ArtifactSubstitution { placeholder_id: record.placeholder_id.clone(), run_artifact_id: id_of(row)? }))
        .collect()
}

#[derive(Clone)]
pub struct SvcInternalClient {
    base_url: String,
    token: String,
    tls: TlsConnector,
    default_timeout: Duration,
    resolve_timeout: Duration,
    budget_timeout: Duration,
    retry_delays_ms: Vec<u64>,
    log: Option<WorkerLogger>,
    metrics: Option<WorkerMetrics>,
}

impl SvcInternalClient {
    pub fn new(
        base_url: impl Into<String>,
        token: impl Into<String>,
    ) -> Result<Self, SvcClientError> {
        Self::new_with_extra_ca(base_url, token, None)
    }

    pub fn new_with_extra_ca(
        base_url: impl Into<String>,
        token: impl Into<String>,
        extra_ca: Option<&[u8]>,
    ) -> Result<Self, SvcClientError> {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        assert_safe_svc_internal_url(&base_url)
            .map_err(|e| SvcClientError::InvalidResponse(e.to_string()))?;
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(ca) = extra_ca {
            kf_engine::http_guard::add_extra_ca_certs(&mut root_store, ca)
                .map_err(SvcClientError::InvalidResponse)?;
        }
        #[allow(deprecated)]
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
        Ok(Self {
            base_url,
            token: token.into(),
            tls: TlsConnector::from(Arc::new(tls_cfg)),
            default_timeout: Duration::from_millis(INTERNAL_DEFAULT_TIMEOUT_MS),
            resolve_timeout: Duration::from_millis(INTERNAL_RESOLVE_SECRETS_TIMEOUT_MS),
            budget_timeout: Duration::from_millis(INTERNAL_BUDGET_CHECK_TIMEOUT_MS),
            retry_delays_ms: RESOLVE_RETRY_DELAYS_MS.to_vec(),
            log: None,
            metrics: None,
        })
    }

    pub fn with_observability(mut self, log: WorkerLogger, metrics: WorkerMetrics) -> Self {
        self.log = Some(log);
        self.metrics = Some(metrics);
        self
    }

    pub fn with_timeouts(mut self, default_ms: u64, resolve_ms: u64, budget_ms: u64) -> Self {
        self.default_timeout = Duration::from_millis(default_ms);
        self.resolve_timeout = Duration::from_millis(resolve_ms);
        self.budget_timeout = Duration::from_millis(budget_ms);
        self
    }

    pub fn with_retry_delays_ms(mut self, delays: Vec<u64>) -> Self {
        self.retry_delays_ms = delays;
        self
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    async fn send_once(
        &self,
        method: Method,
        path: &str,
        body: &str,
        extra_headers: &[(String, String)],
        timeout: Duration,
    ) -> Result<(u16, String), SvcClientError> {
        let full_url = format!("{}{path}", self.base_url);
        let parsed = Url::parse(&full_url)
            .map_err(|e| SvcClientError::InvalidResponse(format!("bad svc URL: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| SvcClientError::InvalidResponse("missing host".to_string()))?
            .to_string();
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| SvcClientError::InvalidResponse("missing port".to_string()))?;
        let is_https = parsed.scheme() == "https";
        let host_header = if parsed.port().is_some() {
            format!("{host}:{port}")
        } else {
            host.clone()
        };

        let mut req_builder = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("host", host_header)
            .header("accept", "application/json");
        if !body.is_empty() {
            req_builder = req_builder.header(CONTENT_TYPE, "application/json");
        }
        for (k, v) in extra_headers {
            req_builder = req_builder.header(k.as_str(), v.as_str());
        }
        for (k, v) in build_hmac_headers(&self.token, method.as_str(), path, body) {
            req_builder = req_builder.header(k.as_str(), v.as_str());
        }
        let mut request = telemetry::request_span(method.as_str(), &parsed, &HashMap::new());
        for (k, v) in request.headers() {
            req_builder = req_builder.header(k, v);
        }
        let req = req_builder
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|e| SvcClientError::InvalidResponse(e.to_string()))?;

        let fut = async {
            let tcp = TcpStream::connect((host.as_str(), port)).await.map_err(|e| {
                telemetry::not_connected(e.kind());
                SvcClientError::Transport(e.to_string())
            })?;
            if let Ok(peer) = tcp.peer_addr() {
                telemetry::connected_to(peer.ip(), peer.port());
            }
            let (mut sender, res) = if is_https {
                let server_name = ServerName::try_from(host.clone())
                    .map_err(|e| SvcClientError::InvalidResponse(e.to_string()))?;
                let tls_stream = self
                    .tls
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| SvcClientError::Transport(e.to_string()))?;
                let io = TokioIo::new(tls_stream);
                let (mut sender, conn) = http1::handshake(io)
                    .await
                    .map_err(|e| SvcClientError::Transport(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let res = sender
                    .send_request(req)
                    .await
                    .map_err(|e| SvcClientError::Transport(e.to_string()))?;
                (sender.ready().await.ok(), res)
            } else {
                let io = TokioIo::new(tcp);
                let (mut sender, conn) = http1::handshake(io)
                    .await
                    .map_err(|e| SvcClientError::Transport(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let res = sender
                    .send_request(req)
                    .await
                    .map_err(|e| SvcClientError::Transport(e.to_string()))?;
                (sender.ready().await.ok(), res)
            };
            let _ = sender.take();
            let status = res.status().as_u16();
            let collected = res
                .into_body()
                .collect()
                .await
                .map_err(|e| SvcClientError::Transport(e.to_string()))?;
            let text = String::from_utf8_lossy(&collected.to_bytes()).into_owned();
            Ok((status, text))
        };

        match tokio::time::timeout(timeout, request.around(fut)).await {
            Ok(answer) => {
                match &answer {
                    Ok((status, _)) => request.answered(*status),
                    Err(_) => request.fail("UND_ERR_SOCKET"),
                }
                answer
            }
            Err(_) => {
                request.fail("TimeoutError");
                Err(SvcClientError::Transport(format!("timeout after {}ms", timeout.as_millis())))
            }
        }
    }

    async fn with_retries<T, F, Fut>(
        &self,
        run_id: &str,
        event: &str,
        mut op: F,
    ) -> Result<T, SvcClientError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, SvcClientError>>,
    {
        let max_attempts = self.retry_delays_ms.len() + 1;
        for attempt in 0..max_attempts {
            match op().await {
                Ok(v) => return Ok(v),
                Err(err) => {
                    if !err.is_retryable() || attempt + 1 >= max_attempts {
                        return Err(err);
                    }
                    let delay_ms = self.retry_delays_ms[attempt];
                    if let Some(ref log) = self.log {
                        log.warn(
                            event,
                            json!({
                                "flowRunId": run_id,
                                "attempt": attempt + 1,
                                "delayMs": delay_ms,
                                "detail": err.to_string(),
                            }),
                        );
                    }
                    let jitter = rand::random::<u64>() % 100;
                    tokio::time::sleep(Duration::from_millis(delay_ms + jitter)).await;
                }
            }
        }
        unreachable!("loop returns on final attempt")
    }

    /// `POST /internal/runs/:runId/resolve-secrets`.
    pub async fn resolve_secrets(
        &self,
        run_id: &str,
        secret_ref_ids: &[String],
    ) -> Result<HashMap<String, String>, SvcClientError> {
        if secret_ref_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let path = format!("/internal/runs/{}/resolve-secrets", percent_encode_segment(run_id));
        let body = serde_json::to_string(&json!({ "secretRefIds": secret_ref_ids }))
            .expect("serialize resolve-secrets");
        self.with_retries(run_id, "resolve_secrets_retry", || async {
            let (status, text) = self
                .send_once(Method::POST, &path, &body, &[], self.resolve_timeout)
                .await?;
            if (200..300).contains(&status) {
                let parsed: Value = serde_json::from_str(&text)
                    .map_err(|e| SvcClientError::InvalidResponse(e.to_string()))?;
                let mut map = HashMap::new();
                if let Some(obj) = parsed.get("secrets").and_then(Value::as_object) {
                    for (k, v) in obj {
                        if let Some(s) = v.as_str() {
                            map.insert(k.clone(), s.to_string());
                        }
                    }
                }
                return Ok(map);
            }
            let code = error_code_of(&text);
            match (status, code.as_deref()) {
                (_, Some("VAULT_LOCKED")) => Err(SvcClientError::VaultLocked),
                (_, Some("VAULT_UNREACHABLE")) => Err(SvcClientError::VaultUnreachable),
                (_, Some("MIGRATION_IN_PROGRESS")) => Err(SvcClientError::MigrationInProgress),
                (403, _) => Err(SvcClientError::RunnerOrgMismatch),
                (409, Some(NONCE_REPLAYED_CODE)) => Err(SvcClientError::Http {
                    status,
                    code,
                    retryable: true,
                    message: "resolve-secrets nonce replayed".to_string(),
                }),
                _ => Err(SvcClientError::Http {
                    status,
                    code,
                    retryable: status >= 500 || status == 429 || status == 408,
                    message: format!("resolve-secrets POST {status}"),
                }),
            }
        })
        .await
    }

    /// `GET /internal/runs/:runId/budget-check`. Fails OPEN on any non-2xx or transport error.
    pub async fn check_budget(&self, run_id: &str) -> bool {
        let path = format!("/internal/runs/{}/budget-check", percent_encode_segment(run_id));
        match self
            .send_once(Method::GET, &path, "", &[], self.budget_timeout)
            .await
        {
            Ok((status, text)) if (200..300).contains(&status) => {
                match serde_json::from_str::<Value>(&text) {
                    Ok(v) => v.get("canProceed").and_then(Value::as_bool).unwrap_or(true),
                    Err(e) => {
                        self.budget_fail_open(run_id, "invalid_json", &e.to_string());
                        true
                    }
                }
            }
            Ok((status, _)) => {
                self.budget_fail_open(
                    run_id,
                    &format!("http_{status}"),
                    &format!("budget-check {status}"),
                );
                true
            }
            Err(err) => {
                self.budget_fail_open(run_id, "transport", &err.to_string());
                true
            }
        }
    }

    fn budget_fail_open(&self, run_id: &str, reason: &str, detail: &str) {
        if let Some(ref m) = self.metrics {
            m.inc_budget_check_fail_open(reason);
        }
        if let Some(ref log) = self.log {
            log.warn(
                "budget_check_fail_open: budget not enforced for this run",
                json!({ "flowRunId": run_id, "reason": reason, "detail": detail }),
            );
        }
    }

    /// `POST /internal/runs/:runId/resolve-tier`. Fails closed on 4xx.
    pub async fn resolve_tier(
        &self,
        run_id: &str,
        req: &ResolveTierRequest,
    ) -> Result<Value, SvcClientError> {
        let path = format!("/internal/runs/{}/resolve-tier", percent_encode_segment(run_id));
        let wire = json!({
            "tierKey": req.tier_key,
            "versionPin": req.version_pin,
            "needsTools": req.needs.tools,
            "needsVision": req.needs.vision,
            "needsStructuredOutput": req.needs.structured_output,
            "estimatedPromptTokens": req.needs.estimated_prompt_tokens,
        });
        let body = serde_json::to_string(&wire).expect("serialize resolve-tier");
        self.with_retries(run_id, "resolve_tier_retry", || async {
            let (status, text) = self
                .send_once(Method::POST, &path, &body, &[], self.budget_timeout)
                .await?;
            if (200..300).contains(&status) {
                return serde_json::from_str::<Value>(&text)
                    .map_err(|e| SvcClientError::InvalidResponse(e.to_string()));
            }
            let code = error_code_of(&text);
            let replayed = status == 409 && code.as_deref() == Some(NONCE_REPLAYED_CODE);
            Err(SvcClientError::Http {
                status,
                code,
                retryable: replayed || status >= 500 || status == 429 || status == 408,
                message: format!("resolve-tier failed: {status}"),
            })
        })
        .await
    }

    /// `GET /internal/connector-instances/:id/resolved-credentials` (uncached single call).
    pub async fn fetch_connector_credentials(
        &self,
        connector_instance_id: &str,
        flow_run_id: &str,
    ) -> Result<(Value, Option<String>), SvcClientError> {
        let path = format!(
            "/internal/connector-instances/{}/resolved-credentials",
            percent_encode_segment(connector_instance_id)
        );
        let extra = if flow_run_id.is_empty() {
            Vec::new()
        } else {
            vec![("X-KF-Run-Id".to_string(), flow_run_id.to_string())]
        };
        let (status, text) = self
            .send_once(Method::GET, &path, "", &extra, self.default_timeout)
            .await?;
        if let Some(text) = (status == 400).then(|| credential_refusal_of(&text)).flatten() {
            return Err(SvcClientError::ConnectionRefused(text));
        }
        if !(200..300).contains(&status) {
            // Status-only error message (runner-43-F8): never echo raw svc body.
            return Err(SvcClientError::Http {
                status,
                code: error_code_of(&text),
                retryable: status >= 500 || status == 429 || status == 408,
                message: format!(
                    "connectorInstanceResolver: unexpected {status} from svc for connectorInstance {connector_instance_id}"
                ),
            });
        }
        let parsed: Value = serde_json::from_str(&text)
            .map_err(|e| SvcClientError::InvalidResponse(e.to_string()))?;
        let expires_at = parsed
            .get("expiresAt")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok((parsed, expires_at))
    }

    /// `POST /internal/runs/:flowRunId/artifacts`.
    pub async fn post_artifacts(
        &self,
        flow_run_id: &str,
        records: &[ArtifactRecordEntry],
    ) -> Result<Vec<ArtifactSubstitution>, SvcClientError> {
        let path = format!("/internal/runs/{}/artifacts", percent_encode_segment(flow_run_id));
        let wire_records: Vec<Value> = records.iter().map(|record| record.to_wire(flow_run_id)).collect();
        let body = serde_json::to_string(&json!({ "records": wire_records }))
            .expect("serialize artifacts");
        let (status, text) = self
            .send_once(Method::POST, &path, &body, &[], self.default_timeout)
            .await?;
        if !(200..300).contains(&status) {
            return Err(SvcClientError::Http {
                status,
                code: None,
                retryable: status >= 500 || status == 429 || status == 408,
                message: format!("artifact POST {status}"),
            });
        }
        let parsed: Value = serde_json::from_str(&text)
            .map_err(|e| SvcClientError::InvalidResponse(e.to_string()))?;
        artifact_ids_of(records, &parsed).map_err(SvcClientError::InvalidResponse)
    }

    /// `POST /internal/runs/:flowRunId/reconcile-artifacts`.
    pub async fn reconcile_artifacts(
        &self,
        flow_run_id: &str,
        substitutions: &[ArtifactSubstitution],
    ) -> Result<(), SvcClientError> {
        let path = format!(
            "/internal/runs/{}/reconcile-artifacts",
            percent_encode_segment(flow_run_id)
        );
        let body = serde_json::to_string(&json!({ "substitutions": substitutions }))
            .expect("serialize reconcile-artifacts");
        let (status, _) = self
            .send_once(Method::POST, &path, &body, &[], self.default_timeout)
            .await?;
        if !(200..300).contains(&status) {
            return Err(SvcClientError::Http {
                status,
                code: None,
                retryable: status >= 500 || status == 429 || status == 408,
                message: format!("artifact reconcile POST {status}"),
            });
        }
        Ok(())
    }

    /// `POST /internal/runs/:flowRunId/vertex-payloads` with size shrinking (never fails the run).
    pub async fn post_vertex_payload(&self, flow_run_id: &str, dto: &VertexPayloadDto) {
        let shrunk = within_audit_limit(dto.clone());
        let path = format!(
            "/internal/runs/{}/vertex-payloads",
            percent_encode_segment(flow_run_id)
        );
        let body = serde_json::to_string(&shrunk).expect("serialize vertex payload");
        match self
            .send_once(Method::POST, &path, &body, &[], self.default_timeout)
            .await
        {
            Ok((status, _)) if (200..300).contains(&status) => {}
            Ok((status, _)) => {
                if let Some(ref m) = self.metrics {
                    m.inc_vertex_payload_lost(status);
                }
                if let Some(ref log) = self.log {
                    log.warn(
                        "vertex_payload_lost",
                        json!({ "flowRunId": flow_run_id, "vertexId": dto.vertex_id, "status": status }),
                    );
                }
            }
            Err(err) => {
                if let Some(ref m) = self.metrics {
                    m.inc_vertex_payload_lost(0);
                }
                if let Some(ref log) = self.log {
                    log.warn(
                        "vertex_payload_lost",
                        json!({ "flowRunId": flow_run_id, "vertexId": dto.vertex_id, "status": 0, "err": err.to_string() }),
                    );
                }
            }
        }
    }

    /// `POST /internal/runs/:flowRunId/terminal` (expects `204`).
    pub async fn post_terminal_event(
        &self,
        flow_run_id: &str,
        body_val: &TerminalEventBody,
    ) -> Result<(), SvcClientError> {
        let path = format!("/internal/runs/{}/terminal", percent_encode_segment(flow_run_id));
        let body = serde_json::to_string(body_val).expect("serialize terminal event");
        let (status, _) = self
            .send_once(Method::POST, &path, &body, &[], self.default_timeout)
            .await?;
        if status == StatusCode::NO_CONTENT.as_u16() {
            return Ok(());
        }
        // Compatibility fallback: older svc before runFinishedSent rejects with 400.
        if status == 400 && body_val.run_finished_sent.is_some() {
            let mut older = body_val.clone();
            older.run_finished_sent = None;
            let body2 = serde_json::to_string(&older).expect("serialize older terminal event");
            let (status2, _) = self
                .send_once(Method::POST, &path, &body2, &[], self.default_timeout)
                .await?;
            if status2 == StatusCode::NO_CONTENT.as_u16() {
                return Ok(());
            }
            return Err(SvcClientError::Http {
                status: status2,
                code: None,
                retryable: false,
                message: format!("terminal-event POST {status2}"),
            });
        }
        Err(SvcClientError::Http {
            status,
            code: None,
            retryable: !matches!(status, 400 | 413 | 422),
            message: format!("terminal-event POST {status}"),
        })
    }

    /// Conversation store helper: `POST /internal/conversations/{window,append,summary}`.
    pub async fn conversation_post(
        &self,
        path: &str,
        payload: &Value,
        idempotency_key: Option<&str>,
        may_repeat: bool,
    ) -> Result<Value, SvcClientError> {
        let body = serde_json::to_string(payload).expect("serialize conversation payload");
        let mut extra = Vec::new();
        if let Some(k) = idempotency_key {
            extra.push(("idempotency-key".to_string(), k.to_string()));
        }
        let (status, text) = self
            .send_once(Method::POST, path, &body, &extra, self.default_timeout)
            .await?;
        if !(200..300).contains(&status) {
            return Err(SvcClientError::Http {
                status,
                code: None,
                retryable: may_repeat && (status >= 500 || status == 429 || status == 408),
                message: format!("HttpConversationStore: unexpected {status} from svc for {path}"),
            });
        }
        serde_json::from_str::<Value>(&text)
            .map_err(|e| SvcClientError::InvalidResponse(e.to_string()))
    }
}

fn json_byte_len(v: &Value) -> usize {
    serde_json::to_string(v).map(|s| s.len()).unwrap_or(0)
}

fn too_large_for_audit(original_bytes: usize) -> Value {
    json!({
        "truncated": true,
        "note": format!("Too large to keep for the run history ({original_bytes} bytes).")
    })
}

/// Replaces the largest values, one after another, until the body fits within `AUDIT_MAX_BYTES`.
pub fn within_audit_limit(mut dto: VertexPayloadDto) -> VertexPayloadDto {
    let serialized_len = serde_json::to_string(&dto).map(|s| s.len()).unwrap_or(0);
    let mut excess = serialized_len as isize - AUDIT_MAX_BYTES as isize;
    if excess <= 0 {
        return dto;
    }
    let mut candidates: Vec<(bool, String, usize)> = Vec::new();
    if let Some(ref map) = dto.input_payload {
        for (k, v) in map {
            candidates.push((true, k.clone(), json_byte_len(v)));
        }
    }
    if let Some(ref map) = dto.output_payload {
        for (k, v) in map {
            candidates.push((false, k.clone(), json_byte_len(v)));
        }
    }
    candidates.sort_by(|a, b| b.2.cmp(&a.2));
    for (is_input, name, bytes) in candidates {
        if excess <= 0 || bytes < 200 {
            break;
        }
        let note = too_large_for_audit(bytes);
        let note_len = json_byte_len(&note);
        if is_input {
            if let Some(ref mut map) = dto.input_payload {
                map.insert(name, note);
            }
        } else if let Some(ref mut map) = dto.output_payload {
            map.insert(name, note);
        }
        excess -= bytes as isize - note_len as isize;
    }
    if excess > 0 {
        if let Some(ref map) = dto.input_payload {
            let total = serde_json::to_string(map).map(|s| s.len()).unwrap_or(0);
            dto.input_payload = too_large_for_audit(total).as_object().cloned();
        }
        if let Some(ref map) = dto.output_payload {
            let total = serde_json::to_string(map).map(|s| s.len()).unwrap_or(0);
            dto.output_payload = too_large_for_audit(total).as_object().cloned();
        }
    }
    dto
}

#[derive(Clone)]
struct CacheEntry {
    value: Value,
    expires_at: Instant,
}

#[derive(Default)]
struct ResolverState {
    cache: HashMap<String, CacheEntry>,
    refused: HashSet<String>,
    inflight: HashMap<String, Arc<Notify>>,
}

/// Caching, coalescing connector-instance credential resolver scoped by `(instanceId, flowRunId)`.
#[derive(Clone)]
pub struct ConnectorInstanceResolver {
    client: SvcInternalClient,
    state: Arc<Mutex<ResolverState>>,
    ttl: Duration,
    assert_flow_run_id: bool,
}

impl ConnectorInstanceResolver {
    pub fn new(client: SvcInternalClient, assert_flow_run_id: bool) -> Self {
        Self {
            client,
            state: Arc::new(Mutex::new(ResolverState::default())),
            ttl: DEFAULT_CRED_CACHE_TTL,
            assert_flow_run_id,
        }
    }

    pub async fn resolve(
        &self,
        connector_instance_id: &str,
        flow_run_id: &str,
    ) -> Result<Value, SvcClientError> {
        if self.assert_flow_run_id && flow_run_id.is_empty() {
            return Err(SvcClientError::InvalidResponse(format!(
                "connectorInstanceResolver: flowRunId is required to resolve connector-instance {connector_instance_id}"
            )));
        }
        let cache_key = format!("{connector_instance_id}::{flow_run_id}");
        loop {
            let wait_fut = {
                let mut st = self.state.lock().expect("resolver lock");
                if let Some(entry) = st.cache.get(&cache_key) {
                    if entry.expires_at > Instant::now() {
                        return Ok(entry.value.clone());
                    }
                    st.cache.remove(&cache_key);
                }
                if let Some(n) = st.inflight.get(&cache_key) {
                    let mut fut = Box::pin(Arc::clone(n).notified_owned());
                    fut.as_mut().enable();
                    Some(fut)
                } else {
                    let n = Arc::new(Notify::new());
                    st.inflight.insert(cache_key.clone(), n);
                    None
                }
            };
            if let Some(fut) = wait_fut {
                fut.await;
                continue;
            }
            struct InflightGuard {
                state: Arc<Mutex<ResolverState>>,
                cache_key: String,
                disarmed: bool,
            }
            impl InflightGuard {
                fn finish(mut self, res: &Result<(Value, Option<String>), SvcClientError>, ttl: Duration) {
                    let notify = {
                        let mut st = self.state.lock().expect("resolver lock");
                        if let Ok((val, expires_at)) = res {
                            let keep = compute_keep_duration(expires_at.as_deref(), ttl);
                            st.cache.insert(
                                self.cache_key.clone(),
                                CacheEntry {
                                    value: val.clone(),
                                    expires_at: Instant::now() + keep,
                                },
                            );
                        }
                        self.disarmed = true;
                        st.inflight.remove(&self.cache_key)
                    };
                    if let Some(n) = notify {
                        n.notify_waiters();
                    }
                }
            }
            impl Drop for InflightGuard {
                fn drop(&mut self) {
                    if self.disarmed {
                        return;
                    }
                    let notify = {
                        let mut st = self.state.lock().expect("resolver lock");
                        st.inflight.remove(&self.cache_key)
                    };
                    if let Some(n) = notify {
                        n.notify_waiters();
                    }
                }
            }
            let guard = InflightGuard {
                state: Arc::clone(&self.state),
                cache_key: cache_key.clone(),
                disarmed: false,
            };
            let res = self
                .client
                .fetch_connector_credentials(connector_instance_id, flow_run_id)
                .await;
            guard.finish(&res, self.ttl);
            return res.map(|(v, _)| v);
        }
    }

    pub fn evict_run(&self, flow_run_id: &str) {
        if flow_run_id.is_empty() {
            return;
        }
        let suffix = format!("::{flow_run_id}");
        let mut st = self.state.lock().expect("resolver lock");
        st.cache.retain(|k, _| !k.ends_with(&suffix));
        st.refused.retain(|k| !k.ends_with(&suffix));
    }

    pub fn drop_refused(&self, connector_instance_id: &str, flow_run_id: &str) {
        let key = format!("{connector_instance_id}::{flow_run_id}");
        let mut st = self.state.lock().expect("resolver lock");
        if st.refused.insert(key.clone()) {
            st.cache.remove(&key);
        }
    }

    pub fn sweep_expired(&self) {
        let now = Instant::now();
        let mut st = self.state.lock().expect("resolver lock");
        st.cache.retain(|_, v| v.expires_at > now);
    }
}

/// The envelope `{ vendor?, authType, creds }` of svc.
pub(crate) fn connector_creds_of(envelope: &Value) -> ResolvedConnectorCreds {
    let text = |name: &str| envelope.get(name).and_then(Value::as_str).map(str::to_owned);
    ResolvedConnectorCreds {
        vendor: text("vendor"),
        auth_type: text("authType").unwrap_or_else(|| "NONE".to_string()),
        creds: envelope.get("creds").cloned().unwrap_or_else(|| json!({})),
    }
}

#[async_trait::async_trait]
impl CredentialResolver for ConnectorInstanceResolver {
    async fn resolve(&self, connector_instance_id: &str, flow_run_id: &str) -> Result<ResolvedConnectorCreds, CredentialError> {
        Self::resolve(self, connector_instance_id, flow_run_id).await.map(|envelope| connector_creds_of(&envelope)).map_err(|e| CredentialError {
            may_pass: matches!(e, SvcClientError::Transport(_)) || is_away(e.status()),
            message: e.to_string(),
        })
    }
}

fn compute_keep_duration(expires_at: Option<&str>, ttl: Duration) -> Duration {
    let Some(raw) = expires_at else {
        return ttl;
    };
    let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) else {
        return MIN_KEEP.min(ttl);
    };
    let now = chrono::Utc::now();
    let remaining = dt.with_timezone(&chrono::Utc).signed_duration_since(now);
    let secs = remaining.num_seconds();
    if secs <= 0 {
        return MIN_KEEP.min(ttl);
    }
    let rem = Duration::from_secs(secs as u64);
    rem.saturating_sub(EXPIRY_MARGIN).max(MIN_KEEP).min(ttl)
}

/// HTTP-backed `ConversationStore` wrapping `SvcInternalClient`.
#[derive(Clone)]
pub struct HttpConversationStore {
    client: SvcInternalClient,
}

impl HttpConversationStore {
    pub fn new(client: SvcInternalClient) -> Self {
        Self { client }
    }

    pub async fn load_window(&self, payload: &Value) -> Result<Value, SvcClientError> {
        self.client
            .conversation_post("/internal/conversations/window", payload, None, true)
            .await
    }

    pub async fn append(
        &self,
        payload: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<Value, SvcClientError> {
        self.client
            .conversation_post(
                "/internal/conversations/append",
                payload,
                idempotency_key,
                idempotency_key.is_some(),
            )
            .await
    }

    pub async fn save_summary(&self, payload: &Value) -> Result<Value, SvcClientError> {
        self.client
            .conversation_post("/internal/conversations/summary", payload, None, true)
            .await
    }
}
