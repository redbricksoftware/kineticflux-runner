//! Credential-test (`probe`) adapters for G17 `agent2` vendors (2):
//! `sftp` and `ldap`. Reuses `kf_engine::connectors::groups::g17::{sftp, ldap}` directly.

use std::time::Duration;

use kf_engine::connectors::groups::g17::ldap::{probe_ldap_credentials, redact_ldap_secret};
use kf_engine::connectors::groups::g17::sftp::{
    probe_sftp_credentials, read_sftp_host_key_fingerprint, redact_sftp_secrets,
};
use serde_json::{Map, Value};

use crate::probe_adapters::{base64_encode, str_field, ProbeAdapterResult, ProbeAdapterRuntime};

const SFTP_PROBE_DEADLINE: Duration = Duration::from_secs(30);

fn map_sftp_error_to_reason(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("all configured authentication methods failed") {
        return "Authentication failed — check username/password or private key".to_string();
    }
    if lower.contains("connect econnrefused") || lower.contains("econnrefused") {
        return "Unable to reach host — check host and port".to_string();
    }
    if lower.contains("connect etimedout")
        || lower.contains("timed out while waiting for handshake")
        || lower.contains("timed out")
    {
        return "Connection timed out — check host, port, and network".to_string();
    }
    if lower.contains("getaddrinfo enotfound")
        || lower.contains("getaddrinfo eai_again")
        || lower.contains("enotfound")
    {
        return "Host not found — check the host name".to_string();
    }
    if lower.contains("handshake failed")
        && (lower.contains("host key") || lower.contains("signature verification failed"))
    {
        return "Server host key mismatch — verify the fingerprint".to_string();
    }
    if lower.contains("cannot parse privatekey") || lower.contains("bad private key") {
        return "Private key could not be parsed — verify it's a valid PEM".to_string();
    }
    if lower.contains("encrypted private key detected, but no passphrase given")
        || lower.contains("encrypted") && lower.contains("passphrase")
    {
        return "Private key is passphrase-protected — provide a passphrase".to_string();
    }
    format!("SFTP connection failed: {message}")
}

fn sftp_port_from_fields(fields: &Map<String, Value>) -> u16 {
    match fields.get("port") {
        Some(Value::Number(n)) => n.as_u64().and_then(|v| u16::try_from(v).ok()).unwrap_or(22),
        Some(Value::String(s)) => s.trim().parse::<u16>().unwrap_or(22),
        _ => 22,
    }
}

pub(crate) async fn test_sftp(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let host = str_field(fields, "host");
    let username = str_field(fields, "username");
    let fp = str_field(fields, "hostKeyFingerprint").trim();
    let pw = str_field(fields, "password");
    let pk = str_field(fields, "privateKey");
    let pp = str_field(fields, "passphrase");
    let secrets: Vec<&str> = [pw, pk, pp]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();

    if host.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "SFTP connection failed: Missing host in SFTP credentials".to_string(),
        };
    }
    if username.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "SFTP connection failed: Missing username in SFTP credentials".to_string(),
        };
    }

    let port = sftp_port_from_fields(fields);
    let deployed = rt.is_deployed();
    let allow_unpinned =
        std::env::var("SFTP_ALLOW_UNPINNED_HOST_KEY").is_ok_and(|v| v == "true");

    let work = async {
        // Mirror `runner/src/connectors/sftp/_testCredentials.ts`: when a deployed env lacks
        // `hostKeyFingerprint`, probe ONLY the server host key (never send login data).
        if deployed && fp.is_empty() && !allow_unpinned {
            return match read_sftp_host_key_fingerprint(host, port, rt.allow_private_ips).await {
                Ok(observed_fp) => ProbeAdapterResult::Fail {
                    reason: format!(
                        "The Server Host Key Fingerprint is missing, so the login was not tried. The server shows {observed_fp}. Compare it with the one from whoever runs the server, enter it, and test again."
                    ),
                },
                Err(e) => {
                    let safe = redact_sftp_secrets(&e.message, &secrets);
                    ProbeAdapterResult::Fail {
                        reason: map_sftp_error_to_reason(&safe),
                    }
                }
            };
        }

        let creds_val = Value::Object(fields.clone());
        match probe_sftp_credentials(&creds_val, deployed, rt.allow_private_ips).await {
            Ok(()) => ProbeAdapterResult::Ok,
            Err(e) => {
                let safe = redact_sftp_secrets(&e.message, &secrets);
                ProbeAdapterResult::Fail {
                    reason: map_sftp_error_to_reason(&safe),
                }
            }
        }
    };

    match tokio::time::timeout(SFTP_PROBE_DEADLINE, work).await {
        Ok(res) => res,
        Err(_) => ProbeAdapterResult::Fail {
            reason: "SFTP connection timed out".to_string(),
        },
    }
}

fn der_to_pem(der: &[u8]) -> String {
    let b64 = base64_encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

pub(crate) async fn test_ldap(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let url = str_field(fields, "url").trim();
    let bind_dn = str_field(fields, "bindDN").trim();
    let bind_password = str_field(fields, "bindPassword");

    if url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "LDAP Server URL is required.".to_string(),
        };
    }
    if bind_dn.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Bind DN is required.".to_string(),
        };
    }
    if bind_password.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Bind Password is required.".to_string(),
        };
    }

    let field_ca = str_field(fields, "caCert");
    let extra_pem = rt.extra_ca_cert_der.as_ref().map(|d| {
        if d.windows(11).any(|w| w == b"-----BEGIN ") {
            String::from_utf8_lossy(d).into_owned()
        } else {
            der_to_pem(d)
        }
    });
    let ca_cert = if !field_ca.is_empty() {
        Some(field_ca)
    } else {
        extra_pem.as_deref()
    };

    match probe_ldap_credentials(
        url,
        bind_dn,
        bind_password,
        ca_cert,
        rt.allow_private_ips,
        rt.extra_ca_cert_der.as_deref().map(Vec::as_slice),
    )
    .await
    {
        Ok(()) => ProbeAdapterResult::Ok,
        Err(e) => {
            let reason = if e.message.starts_with("ldap.url: host not allowed") {
                "Connection target is not a public host — loopback, private, link-local, and metadata addresses are blocked.".to_string()
            } else if e.code == "CONNECTOR_AUTH_FAILED" {
                "Authentication failed — verify the bind DN and password.".to_string()
            } else {
                let safe = redact_ldap_secret(&e.message, Some(bind_password));
                if e.message.starts_with("ldap.url:") {
                    format!("Invalid LDAP URL — {safe}")
                } else if e.code == "CONNECTOR_NETWORK_ERROR" {
                    format!(
                        "Unable to connect to the LDAP server — check the URL, port, and firewall rules. ({safe})"
                    )
                } else {
                    format!("LDAP test failed: {safe}")
                }
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}
