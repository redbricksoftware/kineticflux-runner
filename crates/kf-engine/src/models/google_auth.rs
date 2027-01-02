use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use bytes::Bytes;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use serde_json::{json, Value};
use tokio::sync::Mutex;

use crate::models::http_common::{hide_secrets, http_status_error, ModelHttpContext};
use crate::models::types::ModelClientError;

pub const GOOGLE_OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";

#[derive(Debug, Clone)]
pub struct GoogleServiceAccount {
    pub client_email: String,
    pub private_key_pem: String,
}

fn describe_type(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => "no \"type\" field".to_string(),
        Some(Value::String(s)) => {
            let safe: String = s
                .chars()
                .take(40)
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if safe.is_empty() {
                "an unrecognized value".to_string()
            } else {
                format!("\"{safe}\"")
            }
        }
        Some(Value::Bool(_)) => "a boolean".to_string(),
        Some(Value::Number(_)) => "a number".to_string(),
        Some(Value::Array(_)) => "an object".to_string(),
        Some(Value::Object(_)) => "an object".to_string(),
    }
}

/// Strictly validates a tenant-supplied GCP service-account JSON blob before signing.
/// Mirrors `runner/src/shared/googleServiceAccount.ts` (F3 SSRF guard):
/// rejects `external_account`, `impersonated_service_account`, `external_account_authorized_user`,
/// `gdch_service_account`, and any missing/unknown `type`.
pub fn parse_and_validate_service_account(
    service_account_json: &str,
    vendor: &str,
) -> Result<GoogleServiceAccount, ModelClientError> {
    let parsed: Value = serde_json::from_str(service_account_json).map_err(|_| {
        ModelClientError::new(
            format!("{vendor}: invalid serviceAccountJson. It is not valid JSON."),
            vendor,
            None,
        )
    })?;
    let Some(obj) = parsed.as_object() else {
        return Err(ModelClientError::new(
            "Invalid service account JSON: expected a JSON object with \"type\": \"service_account\".",
            vendor,
            None,
        ));
    };
    let ty = obj.get("type");
    if ty.and_then(|v| v.as_str()) != Some("service_account") {
        return Err(ModelClientError::new(
            format!(
                "Invalid service account JSON: \"type\" must be \"service_account\" (got {}). Download the key from GCP Console -> IAM & Admin -> Service Accounts -> Keys -> Add Key -> JSON. Workload-identity-federation, impersonated-service-account, authorized-user and GDCH credential files are not supported.",
                describe_type(ty)
            ),
            vendor,
            None,
        ));
    }
    let client_email = obj
        .get("client_email")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ModelClientError::new(
                "Invalid service account JSON: missing client_email.",
                vendor,
                None,
            )
        })?
        .to_string();
    let private_key_pem = obj
        .get("private_key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ModelClientError::new(
                "Invalid service account JSON: missing private_key.",
                vendor,
                None,
            )
        })?
        .to_string();
    // Its `token_uri` is not read: old keys have an address that is gone, and a signed request goes to Google only.
    Ok(GoogleServiceAccount {
        client_email,
        private_key_pem,
    })
}

fn decode_pem_pkcs8(pem: &str, vendor: &str) -> Result<Vec<u8>, ModelClientError> {
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") && t.ends_with("PRIVATE KEY-----") {
            inside = true;
            continue;
        }
        if t.starts_with("-----END ") {
            break;
        }
        if inside {
            b64.push_str(t);
        }
    }
    B64_STD.decode(b64.as_bytes()).map_err(|_| {
        ModelClientError::new(
            format!("{vendor}: invalid service account private_key PEM encoding."),
            vendor,
            None,
        )
    })
}

/// Sign an RS256 OAuth2 JWT assertion for a Google service account.
pub fn sign_google_jwt(
    sa: &GoogleServiceAccount,
    scope: &str,
    now_secs: u64,
    vendor: &str,
) -> Result<String, ModelClientError> {
    let der = decode_pem_pkcs8(&sa.private_key_pem, vendor)?;
    let key_pair = RsaKeyPair::from_pkcs8(&der).map_err(|_| {
        ModelClientError::new(
            format!("{vendor}: invalid RSA PKCS#8 private key in service account JSON."),
            vendor,
            None,
        )
    })?;
    let header = B64_URL.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = json!({
        "iss": sa.client_email,
        "scope": scope,
        "aud": GOOGLE_OAUTH_TOKEN_URL,
        "iat": now_secs,
        "exp": now_secs + 3600,
    });
    let payload = B64_URL.encode(serde_json::to_vec(&claims).unwrap_or_default());
    let signing_input = format!("{header}.{payload}");
    let rng = SystemRandom::new();
    let mut sig = vec![0u8; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
        .map_err(|_| ModelClientError::new(format!("{vendor}: RSA JWT signing failed."), vendor, None))?;
    Ok(format!("{signing_input}.{}", B64_URL.encode(&sig)))
}

#[derive(Clone)]
struct CachedToken {
    token: String,
    expires_at_secs: u64,
}

#[derive(Clone)]
pub struct GoogleTokenProvider {
    sa: GoogleServiceAccount,
    scope: String,
    vendor: String,
    cache: Arc<Mutex<Option<CachedToken>>>,
}

impl GoogleTokenProvider {
    pub fn new(sa: GoogleServiceAccount, scope: impl Into<String>, vendor: impl Into<String>) -> Self {
        Self {
            sa,
            scope: scope.into(),
            vendor: vendor.into(),
            cache: Arc::new(Mutex::new(None)),
        }
    }

    pub fn private_key(&self) -> &str {
        &self.sa.private_key_pem
    }

    pub async fn access_token(
        &self,
        http: &ModelHttpContext,
        cancel_rx: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> Result<String, ModelClientError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        {
            let guard = self.cache.lock().await;
            if let Some(cached) = guard.as_ref() {
                if cached.expires_at_secs > now + 60 {
                    return Ok(cached.token.clone());
                }
            }
        }
        let assertion = sign_google_jwt(&self.sa, &self.scope, now, &self.vendor)?;
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
            .append_pair("assertion", &assertion)
            .finish();
        let mut headers = HashMap::new();
        headers.insert("accept".to_string(), "application/json".to_string());
        headers.insert(
            "content-type".to_string(),
            "application/x-www-form-urlencoded;charset=UTF-8".to_string(),
        );
        let secrets = [self.sa.private_key_pem.as_str()];
        let resp = http
            .send_once(
                GOOGLE_OAUTH_TOKEN_URL,
                "POST",
                headers,
                Some(Bytes::from(form)),
                HashMap::new(),
                cancel_rx.cloned(),
                None,
            )
            .await
            .map_err(|e| {
                ModelClientError::new(hide_secrets(&e.to_string(), &secrets), &self.vendor, None)
                    .with_retryable(false)
            })?;
        if !(200..300).contains(&resp.status) {
            return Err(http_status_error(&self.vendor, &resp, Some("OAuth token exchange failed"), &secrets));
        }
        let body: Value = serde_json::from_slice(&resp.body).map_err(|_| {
            ModelClientError::new(
                format!("{}: OAuth token endpoint returned invalid JSON.", self.vendor),
                &self.vendor,
                Some(resp.status),
            )
        })?;
        let token = body
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ModelClientError::new(
                    format!("{}: OAuth token endpoint returned no access_token.", self.vendor),
                    &self.vendor,
                    Some(resp.status),
                )
            })?
            .to_string();
        let expires_in = body.get("expires_in").and_then(|v| v.as_u64()).unwrap_or(3600);
        *self.cache.lock().await = Some(CachedToken {
            token: token.clone(),
            expires_at_secs: now + expires_in,
        });
        Ok(token)
    }
}
