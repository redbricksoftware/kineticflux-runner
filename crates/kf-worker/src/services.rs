use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{SecondsFormat, Utc};
use hmac::{Hmac, Mac};
use kf_engine::components::r2a_steps::{ArtifactStore, ArtifactWriteMeta, ArtifactWriteResult};
use kf_engine::http_guard::{guarded_fetch, EffectWitness, HttpGuardOptions};
use kf_engine::runtime_services::{
    BudgetChecker, BudgetExceededError, ConversationStore, CredentialResolver, RateLimitChecker, RateLimitDecision,
    TierModelResolver, TierResolveInput, TierResolveOutput,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use url::Url;

use crate::redis_runtime::RedisRateLimiter;
use crate::svc_client::{
    HttpConversationStore, ResolveTierNeeds, ResolveTierRequest,
    SvcInternalClient,
};

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn uri_encode_s3_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn interpolate_bucket_key(template: &str, meta: &ArtifactWriteMeta) -> String {
    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let flow_run_id = if meta.flow_run_id.is_empty() {
        "unknown"
    } else {
        &meta.flow_run_id
    };
    let vertex_id = if meta.vertex_id.is_empty() {
        "unknown"
    } else {
        &meta.vertex_id
    };
    template
        .replace("${flowRunId}", flow_run_id)
        .replace("${vertexId}", vertex_id)
        .replace("${timestamp}", &ts)
}

fn sign_s3_put_headers(
    access_key_id: &str,
    secret_access_key: &str,
    region: &str,
    host_header: &str,
    canonical_uri: &str,
    content_type: &str,
    payload_sha256: &str,
    amz_date: &str,
) -> HashMap<String, String> {
    let date_stamp = &amz_date[..8];
    let canonical_headers = format!(
        "content-type:{content_type}\nhost:{host_header}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), content_type.to_string());
    headers.insert("x-amz-content-sha256".to_string(), payload_sha256.to_string());
    headers.insert("x-amz-date".to_string(), amz_date.to_string());
    headers.insert(
        "authorization".to_string(),
        format!(
            "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
        ),
    );
    headers
}

/// Real S3 artifact store for `kf-worker` (mirrors `runner/src/artifact-store/s3.ts`).
///
/// Resolves credentials per run (threading `flowRunId`
/// for the `X-KF-Run-Id` G2 IDOR binding), signs a SigV4 PUT, and sends bytes through
/// `kf_engine::http_guard::guarded_fetch` (pinned-IP SSRF guard, zero redirects).
pub struct S3ArtifactStore {
    resolver: Box<dyn CredentialResolver>,
    allow_insecure_artifact_http: bool,
    allow_private_ips: bool,
    extra_ca_cert_der: Option<Vec<u8>>,
}

impl S3ArtifactStore {
    pub fn new(
        resolver: impl CredentialResolver + 'static,
        allow_insecure_artifact_http: bool,
        allow_private_ips: bool,
        extra_ca_cert_der: Option<Vec<u8>>,
    ) -> Self {
        Self {
            resolver: Box::new(resolver),
            allow_insecure_artifact_http,
            allow_private_ips,
            extra_ca_cert_der,
        }
    }
}

#[async_trait]
impl ArtifactStore for S3ArtifactStore {
    async fn write(
        &self,
        destination: &Value,
        bytes: &[u8],
        meta: &ArtifactWriteMeta,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<ArtifactWriteResult, String> {
        let kind = destination
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("");
        if kind != "S3" {
            return Err(format!(
                "S3ArtifactStore.write called with non-S3 destination kind '{kind}'"
            ));
        }
        if meta.flow_run_id.is_empty() {
            return Err(
                "S3ArtifactStore.write: meta.flowRunId is required for IDOR-safe credential resolution."
                    .to_string(),
            );
        }
        let conn_id = destination
            .get("connectorInstanceId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "S3ArtifactStore.write: missing connectorInstanceId".to_string())?;
        let key_template = destination
            .get("bucketKey")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "S3ArtifactStore.write: missing bucketKey".to_string())?;

        let resolved = self
            .resolver
            .resolve(conn_id, &meta.flow_run_id)
            .await
            .map_err(|e| format!("S3ArtifactStore credential resolution failed: {e}"))?;
        if resolved.auth_type != "S3_ACCESS_KEY" {
            return Err(format!("connectorInstance {conn_id} has authType '{}', expected 'S3_ACCESS_KEY'", resolved.auth_type));
        }
        let creds = resolved
            .creds
            .as_object()
            .ok_or_else(|| "S3ArtifactStore: resolved credentials missing creds object".to_string())?;

        let bucket = creds
            .get("bucket")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "S3ArtifactStore: credential missing bucket".to_string())?;
        let region = creds
            .get("region")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "S3ArtifactStore: credential missing region".to_string())?;
        let access_key_id = creds
            .get("accessKeyId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "S3ArtifactStore: credential missing accessKeyId".to_string())?;
        let secret_access_key = creds
            .get("secretAccessKey")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "S3ArtifactStore: credential missing secretAccessKey".to_string())?;
        let endpoint = creds
            .get("endpoint")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let force_path_style = creds
            .get("forcePathStyle")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let bucket_key = interpolate_bucket_key(key_template, meta);
        let key_trimmed = bucket_key.trim_start_matches('/');
        let encoded_key = uri_encode_s3_path(key_trimmed);
        let upload_url = match endpoint {
            Some(ep) => {
                let base = ep.trim_end_matches('/');
                if force_path_style {
                    format!("{base}/{bucket}/{encoded_key}")
                } else {
                    let parsed = Url::parse(base).map_err(|e| format!("invalid S3 endpoint: {e}"))?;
                    let host = parsed.host_str().unwrap_or("");
                    let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
                    format!("{}://{bucket}.{host}{port_part}/{encoded_key}", parsed.scheme())
                }
            }
            None => format!("https://{bucket}.s3.{region}.amazonaws.com/{encoded_key}"),
        };

        let parsed = Url::parse(&upload_url).map_err(|e| format!("invalid S3 URL: {e}"))?;
        let host_header = match parsed.port() {
            Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
            None => parsed.host_str().unwrap_or("").to_string(),
        };
        let checksum = sha256_hex(bytes);
        let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let headers = sign_s3_put_headers(
            access_key_id,
            secret_access_key,
            region,
            &host_header,
            parsed.path(),
            &meta.mime_type,
            &checksum,
            &amz_date,
        );

        let opts = HttpGuardOptions {
            allow_insecure_http: self.allow_insecure_artifact_http,
            allow_private_ips: self.allow_private_ips,
            max_response_bytes: 1024 * 1024,
            max_redirects: 0,
            timeout: Duration::from_secs(60),
            credential_headers: headers.clone(),
            extra_ca_cert_der: self.extra_ca_cert_der.clone(),
            cancel_rx,
            ..HttpGuardOptions::default()
        };
        let witness = EffectWitness::default();
        let resp = guarded_fetch(
            &upload_url,
            "PUT",
            headers,
            Some(Bytes::copy_from_slice(bytes)),
            &opts,
            &witness,
        )
        .await
        .map_err(|e| {
            let msg = e.to_string().replace(secret_access_key, "***");
            if matches!(e, kf_engine::http_guard::HttpGuardError::Cancelled) {
                "S3 upload aborted".to_string()
            } else {
                format!("S3 upload failed: {msg}")
            }
        })?;
        if !(200..300).contains(&resp.status) {
            let snippet: String = String::from_utf8_lossy(&resp.body)
                .chars()
                .take(300)
                .collect::<String>()
                .replace(secret_access_key, "***");
            return Err(format!("S3 upload failed: {} {snippet}", resp.status));
        }

        let mut destination_ref = json!({
            "bucketKey": bucket_key,
            "bucket": bucket,
            "region": region,
        });
        if let Some(ep) = endpoint {
            destination_ref["endpoint"] = Value::String(ep.to_string());
        }
        if let Some(exp) = destination.get("expirySeconds").and_then(Value::as_u64) {
            destination_ref["expirySeconds"] = Value::from(exp);
        }
        Ok(ArtifactWriteResult {
            destination_ref,
            size_bytes: bytes.len() as u64,
            checksum,
        })
    }
}

/// Adapter exposing `SvcInternalClient::check_budget` to `kf-engine`
/// (exact port of `runner/src/worker/budgetChecker.ts`).
pub struct WorkerBudgetChecker {
    svc: SvcInternalClient,
    flow_run_id: String,
    organization_id: String,
}

impl WorkerBudgetChecker {
    pub fn new(
        svc: SvcInternalClient,
        flow_run_id: impl Into<String>,
        organization_id: impl Into<String>,
    ) -> Self {
        Self {
            svc,
            flow_run_id: flow_run_id.into(),
            organization_id: organization_id.into(),
        }
    }
}

#[async_trait]
impl BudgetChecker for WorkerBudgetChecker {
    async fn assert_can_proceed(&self) -> Result<(), BudgetExceededError> {
        if self.svc.check_budget(&self.flow_run_id).await {
            Ok(())
        } else {
            Err(BudgetExceededError::new(&self.organization_id))
        }
    }
}

/// Adapter exposing `SvcInternalClient::resolve_tier` to `kf-engine`.
pub struct WorkerTierModelResolver {
    svc: SvcInternalClient,
    flow_run_id: String,
}

impl WorkerTierModelResolver {
    pub fn new(svc: SvcInternalClient, flow_run_id: impl Into<String>) -> Self {
        Self {
            svc,
            flow_run_id: flow_run_id.into(),
        }
    }
}

#[async_trait]
impl TierModelResolver for WorkerTierModelResolver {
    async fn resolve_tier(&self, req: &TierResolveInput) -> Result<TierResolveOutput, String> {
        let wire = ResolveTierRequest {
            tier_key: req.tier.clone(),
            version_pin: req.version_pin.clone(),
            needs: ResolveTierNeeds {
                tools: req.needs_tools.unwrap_or(false),
                vision: req.needs_vision.unwrap_or(false),
                structured_output: req.needs_structured_output.unwrap_or(false),
                estimated_prompt_tokens: req.estimated_prompt_tokens.unwrap_or(1),
            },
        };
        let raw = self
            .svc
            .resolve_tier(&self.flow_run_id, &wire)
            .await
            .map_err(|e| e.to_string())?;
        Ok(TierResolveOutput {
            provider: raw
                .get("provider")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            model: raw
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            raw,
        })
    }
}

/// Adapter exposing `HttpConversationStore` to `kf-engine`.
pub struct WorkerConversationStore {
    inner: HttpConversationStore,
}

impl WorkerConversationStore {
    pub fn new(svc: SvcInternalClient) -> Self {
        Self {
            inner: HttpConversationStore::new(svc),
        }
    }
}

#[async_trait]
impl ConversationStore for WorkerConversationStore {
    async fn window(&self, req: &Value) -> Result<Value, String> {
        self.inner.load_window(req).await.map_err(|e| e.to_string())
    }

    async fn append(&self, req: &Value) -> Result<Value, String> {
        let idem = req.get("idempotencyKey").and_then(Value::as_str);
        self.inner.append(req, idem).await.map_err(|e| e.to_string())
    }

    async fn save_summary(&self, req: &Value) -> Result<Value, String> {
        self.inner.save_summary(req).await.map_err(|e| e.to_string())
    }
}

/// Adapter exposing `RedisRateLimiter` to `kf-engine`.
pub struct WorkerRateLimitChecker {
    inner: RedisRateLimiter,
}

impl WorkerRateLimitChecker {
    pub fn new(inner: RedisRateLimiter) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl RateLimitChecker for WorkerRateLimitChecker {
    async fn consume(&self, vendor: &str, org_id: &str) -> RateLimitDecision {
        let reading = self.inner.consume(org_id, vendor, "default").await;
        RateLimitDecision {
            allowed: reading.remaining.map_or(true, |r| r > 0),
            remaining: reading.remaining.map(|r| r as i64),
            retry_after_ms: None,
        }
    }
}
