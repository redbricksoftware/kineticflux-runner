use std::collections::HashMap;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use serde_json::{Map, Value};

use crate::runtime_services::{CredentialError, CredentialResolver, ResolvedConnectorCreds};

/// Reserved header names rejected for `API_KEY` credentials (`runner-04-F7`).
const RESERVED_API_KEY_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "authorization",
    "cookie",
];

/// Port of `assertSafeApiKeyHeaderName` from `runner/src/components/shared/http/auth/apiKey.ts`.
pub fn assert_safe_api_key_header_name(raw: &str) -> Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return Err("API_KEY headerName must not be empty".to_string());
    }
    if lower
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
    {
        return Err(format!("Invalid API_KEY header name: {raw:?}"));
    }
    if RESERVED_API_KEY_HEADERS.contains(&lower.as_str()) {
        return Err(format!(
            "API_KEY header name \"{lower}\" is reserved and cannot be used"
        ));
    }
    Ok(lower)
}

fn non_empty_cred_field<'a>(creds: &'a Value, field: &str) -> Option<&'a str> {
    creds
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Unified `generic_http` auth builder (R1c.4).
///
/// Mirrors `runner/src/components/shared/http/genericHttpAuth.ts` and the auth switch in
/// `runner/src/components/http-request/http-request.component.ts`.
///
/// - Fails closed on missing/empty fields (`BEARER` without `token`, `BASIC` without
///   `username`/`password`, `API_KEY` without `headerName`/`value`, `OAUTH2_CLIENT_CREDENTIALS`
///   without `accessToken`).
/// - Fails closed on any unknown `authType` (never sends unauthenticated requests).
/// - When `allow_oauth2_access_token` is `false` (matching `genericHttpAuth.ts` for the
///   poke trio: `file-download`, `file-upload`, `api-poller`), `OAUTH2_CLIENT_CREDENTIALS`
///   returns the explicit error until token-fetch support is added.
pub fn build_generic_http_headers(
    resolved: &ResolvedConnectorCreds,
    allow_oauth2_access_token: bool,
) -> Result<(HashMap<String, String>, HashMap<String, String>), String> {
    if let Some(ref vendor) = resolved.vendor {
        if vendor != "generic_http" {
            return Err(format!("expected generic_http, got {vendor}"));
        }
    }
    let auth_type = resolved.auth_type.to_ascii_uppercase();
    let mut auth_headers: HashMap<String, String> = HashMap::new();
    let mut extra_cred_headers: HashMap<String, String> = HashMap::new();
    match auth_type.as_str() {
        "NONE" => {}
        "BEARER" => {
            let tok = non_empty_cred_field(&resolved.creds, "token").ok_or_else(|| {
                "generic_http BEARER mode requires a non-empty 'token' on the ConnectorInstance."
                    .to_string()
            })?;
            let hv = format!("Bearer {tok}");
            auth_headers.insert("authorization".to_string(), hv);
        }
        "BASIC" => {
            let user = non_empty_cred_field(&resolved.creds, "username").ok_or_else(|| {
                "generic_http BASIC mode requires a non-empty 'username' on the ConnectorInstance."
                    .to_string()
            })?;
            let pass = non_empty_cred_field(&resolved.creds, "password").ok_or_else(|| {
                "generic_http BASIC mode requires a non-empty 'password' on the ConnectorInstance."
                    .to_string()
            })?;
            auth_headers.insert(
                "authorization".to_string(),
                format!("Basic {}", B64_STD.encode(format!("{user}:{pass}"))),
            );
        }
        "API_KEY" => {
            let raw_name = non_empty_cred_field(&resolved.creds, "headerName").ok_or_else(|| {
                "generic_http API_KEY mode requires a non-empty 'headerName' on the ConnectorInstance."
                    .to_string()
            })?;
            let val = non_empty_cred_field(&resolved.creds, "value").ok_or_else(|| {
                "generic_http API_KEY mode requires a non-empty 'value' on the ConnectorInstance."
                    .to_string()
            })?;
            let safe_name = assert_safe_api_key_header_name(raw_name)?;
            auth_headers.insert(safe_name.clone(), val.to_string());
            extra_cred_headers.insert(safe_name, val.to_string());
        }
        "OAUTH2_CLIENT_CREDENTIALS" => {
            if !allow_oauth2_access_token {
                return Err(
                    "OAuth2 client_credentials mode requires token-fetch helper — implement in a follow-up task"
                        .to_string(),
                );
            }
            let tok = non_empty_cred_field(&resolved.creds, "accessToken").ok_or_else(|| {
                "generic_http OAUTH2_CLIENT_CREDENTIALS mode requires a non-empty 'accessToken' on the ConnectorInstance."
                    .to_string()
            })?;
            auth_headers.insert("authorization".to_string(), format!("Bearer {tok}"));
        }
        other => {
            return Err(format!(
                "unsupported auth mode \"{other}\" — this runner build cannot apply it"
            ));
        }
    }
    Ok((auth_headers, extra_cred_headers))
}

/// Case-insensitive overlay of user-supplied `extraHeaders` onto `authHeaders` (`RUN-SEC-086`).
pub fn overlay_extra_headers(
    auth_headers: &HashMap<String, String>,
    extra_headers: Option<&Map<String, Value>>,
) -> HashMap<String, String> {
    let mut merged = auth_headers.clone();
    if let Some(extra) = extra_headers {
        let mut overrides: Vec<(String, String)> = Vec::new();
        for (k, v) in extra {
            if let Some(vs) = v.as_str() {
                let lower = k.to_ascii_lowercase();
                overrides.retain(|(ek, _)| ek != &lower);
                overrides.push((lower, vs.to_string()));
            }
        }
        for (k, v) in overrides {
            merged.retain(|ek, _| !ek.eq_ignore_ascii_case(&k));
            merged.insert(k, v);
        }
    }
    merged
}

/// Convert a flat `HashMap<String, String>` (used by `snapshot.creds` in offline tests) into
/// `ResolvedConnectorCreds`.
pub fn envelope_from_map(map: &HashMap<String, String>) -> Result<ResolvedConnectorCreds, String> {
    let auth_type = map
        .get("authType")
        .filter(|s| !s.is_empty())
        .cloned()
        .ok_or_else(|| "ConnectorInstance missing authType".to_string())?;
    let vendor = map.get("vendor").filter(|s| !s.is_empty()).cloned();
    let mut creds = Map::new();
    for (k, v) in map {
        if k != "authType" && k != "vendor" {
            creds.insert(k.clone(), Value::String(v.clone()));
        }
    }
    Ok(ResolvedConnectorCreds {
        vendor,
        auth_type,
        creds: Value::Object(creds),
    })
}

/// Unified `resolveGenericHttpEnvelope` (`runner/src/components/shared/http/genericHttpAuth.ts`).
///
/// Prefers `credential_resolver` when configured (worker runtime); falls back to
/// `snapshot_creds` only when no resolver is supplied (unit/parity tests).
pub async fn resolve_generic_http_envelope(
    credential_resolver: Option<&Arc<dyn CredentialResolver>>,
    snapshot_creds: &HashMap<String, HashMap<String, String>>,
    flow_run_id: &str,
    component_name: &str,
    connector_instance_id: &str,
    allow_oauth2_access_token: bool,
) -> Result<(ResolvedConnectorCreds, HashMap<String, String>, HashMap<String, String>), CredentialError> {
    if connector_instance_id.is_empty() {
        return Err(format!("{component_name}: connectorInstanceId is required").into());
    }
    let resolved = if let Some(resolver) = credential_resolver {
        resolver
            .resolve(connector_instance_id, flow_run_id)
            .await
            .map_err(|e| CredentialError { message: format!("{component_name}: {e}"), ..e })?
    } else if let Some(map) = snapshot_creds.get(connector_instance_id) {
        envelope_from_map(map)?
    } else {
        return Err(format!(
            "ConnectorInstance '{connector_instance_id}' not found"
        )
        .into());
    };
    let (auth_headers, cred_headers) =
        build_generic_http_headers(&resolved, allow_oauth2_access_token)?;
    Ok((resolved, auth_headers, cred_headers))
}
