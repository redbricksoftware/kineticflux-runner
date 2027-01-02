//! Credential-test (`probe`) adapters for G12 vendors (14):
//! `anaplan`, `box`, `coupa`, `cvent`, `domo`, `marketo`, `onelogin`,
//! `paylocity`, `paypal`, `salesforce`, `sfmc`, `sugarcrm`, `tableau`, `zoominfo`.

use std::collections::HashMap;
use std::net::IpAddr;

use bytes::Bytes;
use kf_engine::connectors::groups::g12::box_conn::{mint_box_ccg_token, BoxCcgFields};
use kf_engine::connectors::groups::g12::common::sign_rs256_jwt;
use kf_engine::connectors::groups::g8::common::has_dot_segment;
use kf_engine::http_guard::{
    is_blocked_hostname, is_blocked_ip, normalize_numeric_host, validate_and_pin_url,
    EffectWitness, HttpGuardOptions,
};
use regex::Regex;
use serde_json::{json, Map, Value};
use url::Url;

use crate::probe_adapters::{
    base64_encode, check_header_credential, cred_hdr, form_encode, hdrs, is_network_err,
    redact_bearer, redact_secret_value, send_probe_http, str_field, truncate_chars,
    ProbeAdapterResult, ProbeAdapterRuntime,
};

fn is_valid_single_label(s: &str, min_len: usize) -> bool {
    if s.len() < min_len || s.len() > 63 {
        return false;
    }
    let bytes = s.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn form_encode_plus(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

fn strip_trailing_slashes_unless_root(s: &str) -> String {
    let without = s.trim_end_matches('/');
    if without.ends_with(':') {
        s.to_string()
    } else {
        without.to_string()
    }
}

fn extract_json_str(body: &[u8], paths: &[&[&str]]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    for path in paths {
        let mut cur = &v;
        for &k in *path {
            cur = match cur.get(k) {
                Some(next) => next,
                None => {
                    cur = &Value::Null;
                    break;
                }
            };
        }
        if let Some(s) = cur.as_str()
            && !s.is_empty()
        {
            return Some(s.to_string());
        }
    }
    None
}

fn is_valid_json_probe(status: u16, body: &[u8]) -> bool {
    status != 204
        && !body.is_empty()
        && serde_json::from_slice::<Value>(body)
            .ok()
            .is_some_and(|v| v.is_object() || v.is_array())
}

fn is_valid_marketo_probe(status: u16, body: &[u8]) -> bool {
    status != 204
        && !body.is_empty()
        && serde_json::from_slice::<Value>(body)
            .ok()
            .is_some_and(|v| v.is_object() && v.get("success").and_then(Value::as_bool) == Some(true))
}

fn extract_msg_fallback(body: &[u8], fallback: &str) -> String {
    extract_json_str(
        body,
        &[&["error_description"], &["message"], &["error"]],
    )
    .unwrap_or_else(|| fallback.to_string())
}

fn clean_net_msg(msg: &str) -> String {
    msg.strip_prefix("fetch failed: ").unwrap_or(msg).to_string()
}

pub(crate) async fn check_url_public(
    raw_url: &str,
    rt: &ProbeAdapterRuntime,
) -> Result<(), String> {
    if raw_url.trim() != raw_url {
        return Err("not a valid URL".to_string());
    }
    let parsed = Url::parse(raw_url).map_err(|_| "not a valid URL".to_string())?;
    match parsed.scheme() {
        "https" => {}
        "http" if rt.allow_insecure_http => {}
        "http" => {
            return Err("http not allowed. Use an address that starts with https://.".to_string());
        }
        _ => return Err("host not allowed".to_string()),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("host not allowed".to_string());
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| "not a valid URL".to_string())?;
    let stripped = host_str.trim_start_matches('[').trim_end_matches(']');
    let normalized = normalize_numeric_host(stripped);
    if is_blocked_hostname(stripped) || is_blocked_hostname(&normalized) {
        return Err("host not allowed".to_string());
    }
    if let Ok(ip) = normalized.parse::<IpAddr>()
        && is_blocked_ip(ip)
    {
        return Err("host not allowed".to_string());
    }
    if let Ok(ip) = stripped.parse::<IpAddr>()
        && is_blocked_ip(ip)
    {
        return Err("host not allowed".to_string());
    }
    let origin = parsed.origin().ascii_serialization();
    if rt.http_origin_rewrites.contains_key(&origin) {
        return Ok(());
    }
    let check_opts = HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: false,
        ..Default::default()
    };
    validate_and_pin_url(raw_url, &check_opts)
        .await
        .map(|_| ())
        .map_err(|_| "host not allowed".to_string())
}

// ── 1. anaplan ───────────────────────────────────────────────────────────────

pub(crate) async fn test_anaplan(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let username = str_field(fields, "username");
    let password = str_field(fields, "password");
    if username.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Username (email) is required".to_string(),
        };
    }
    if password.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Password is required".to_string(),
        };
    }
    let auth = format!("Basic {}", base64_encode(format!("{username}:{password}").as_bytes()));
    match send_probe_http(
        "https://auth.anaplan.com/token/authenticate",
        "POST",
        hdrs(&[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            let has_tok = extract_json_str(&b, &[&["tokenInfo", "tokenValue"]]).is_some();
            if has_tok {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Anaplan test failed: Anaplan token response missing tokenValue"
                        .to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify the username (email) and password are correct."
                .to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Anaplan — retry shortly.".to_string(),
        },
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach Anaplan authentication endpoint: {}",
                    redact_secret_value(&detail, password)
                ),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: format!(
                "Unable to reach Anaplan authentication endpoint: {}",
                redact_secret_value(&clean_net_msg(&msg), password)
            ),
        },
    }
}

// ── 2. box ───────────────────────────────────────────────────────────────────

fn redact_box_key(s: &str) -> String {
    redact_bearer(s)
}

fn map_box_err(msg: &str) -> String {
    let safe = redact_box_key(msg);
    let lower = safe.to_ascii_lowercase();
    if lower.contains("http 401")
        || lower.contains("unauthorized")
        || lower.contains("invalid access token")
    {
        return "Authentication failed — verify your Box access token".to_string();
    }
    if lower.contains("http 403") || lower.contains("forbidden") {
        return "Access token lacks permission for this resource".to_string();
    }
    if lower.contains("http 429") || lower.contains("rate limit") {
        return "Rate-limited by Box — retry shortly".to_string();
    }
    if lower.contains("getaddrinfo enotfound")
        || lower.contains("econnrefused")
        || lower.contains("etimedout")
        || lower.contains("fetch failed")
        || lower.contains("network")
    {
        return "Unable to reach Box — check network".to_string();
    }
    format!("Box test failed: {safe}")
}

pub(crate) async fn test_box(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let auth_mode = str_field(fields, "authMode");
    let raw_token = if auth_mode == "ccg" {
        ""
    } else {
        str_field(fields, "accessToken")
    };
    let client_id = if auth_mode == "developerToken" {
        ""
    } else {
        str_field(fields, "clientId")
    };
    let client_secret = if auth_mode == "developerToken" {
        ""
    } else {
        str_field(fields, "clientSecret")
    };
    let subject_type = str_field(fields, "boxSubjectType");
    let subject_id = str_field(fields, "boxSubjectId");

    let has_ccg = !client_id.is_empty()
        && !client_secret.is_empty()
        && !subject_type.is_empty()
        && !subject_id.is_empty();

    if raw_token.is_empty() && !has_ccg {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Box access token".to_string(),
        };
    }

    let token = if !raw_token.is_empty() {
        match check_header_credential("access token", raw_token) {
            Ok(v) => v.to_string(),
            Err(r) => return r,
        }
    } else {
        let ccg = BoxCcgFields {
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            box_subject_type: subject_type.to_string(),
            box_subject_id: subject_id.to_string(),
        };
        let opts = rt.http_opts(HashMap::new());
        let witness = EffectWitness::default();
        match mint_box_ccg_token(&ccg, &opts, &witness, None).await {
            Ok(t) => t,
            Err(err) if err.status.is_some() => {
                return ProbeAdapterResult::Fail {
                    reason: format!(
                        "Box test failed: Box CCG token mint failed: HTTP {}",
                        err.status.unwrap()
                    ),
                };
            }
            Err(err) if err.message.contains("returned no access_token") => {
                return ProbeAdapterResult::Fail {
                    reason: "Box test failed: Box CCG token mint returned no access_token"
                        .to_string(),
                };
            }
            Err(err) => {
                return ProbeAdapterResult::Fail {
                    reason: map_box_err(&redact_secret_value(&err.message, client_secret)),
                };
            }
        }
    };

    let auth = format!("Bearer {token}");
    match send_probe_http(
        "https://api.box.com/2.0/users/me",
        "GET",
        hdrs(&[("Authorization", &auth)]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, b)) => {
            let text = String::from_utf8_lossy(&b);
            let safe = redact_box_key(&truncate_chars(&redact_secret_value(&text, &token), 200));
            let msg = format!("HTTP {status} : {safe}");
            ProbeAdapterResult::Fail {
                reason: map_box_err(&msg),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_box_err(&redact_secret_value(&msg, &token)),
        },
    }
}

// ── 3. coupa ─────────────────────────────────────────────────────────────────

const COUPA_DEFAULT_SCOPES: &str =
    "core.purchase_order.read core.supplier.read core.invoice.read core.user.read";

pub(crate) async fn test_coupa(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let instance_name = str_field(fields, "instanceName");
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    let raw_scopes = str_field(fields, "scopes");

    if instance_name.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Instance name is required".to_string(),
        };
    }
    if !is_valid_single_label(instance_name, 3) {
        return ProbeAdapterResult::Fail {
            reason: "Instance name must contain only letters, numbers, and hyphens (and cannot start or end with a hyphen, and must be at least 3 characters). Example: for acme.coupahost.com, enter \"acme\".".to_string(),
        };
    }
    if client_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client ID is required".to_string(),
        };
    }
    if client_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client Secret is required".to_string(),
        };
    }

    let scopes = if raw_scopes.trim().is_empty() {
        COUPA_DEFAULT_SCOPES
    } else {
        raw_scopes.trim()
    };
    let basic = format!("Basic {}", base64_encode(format!("{client_id}:{client_secret}").as_bytes()));
    let body = form_encode_plus(&[("grant_type", "client_credentials"), ("scope", scopes)]);
    let token_url = format!("https://{instance_name}.coupahost.com/oauth2/token");
    let access_token = match send_probe_http(
        &token_url,
        "POST",
        hdrs(&[
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ]),
        Some(Bytes::from(body)),
        cred_hdr("Authorization", &basic),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => match extract_json_str(&b, &[&["access_token"]]) {
            Some(t) => t,
            None => {
                return ProbeAdapterResult::Fail {
                    reason: "Coupa test failed (token mint): Coupa token response missing access_token"
                        .to_string(),
                };
            }
        },
        Ok((401 | 403, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "Authentication failed — verify clientId and clientSecret".to_string(),
            };
        }
        Ok((429, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "Coupa rate limit reached — retry shortly".to_string(),
            };
        }
        Ok((500..=599 | 408, _)) | Err(_) => {
            return ProbeAdapterResult::Fail {
                reason: "Cannot reach Coupa at the configured instance — verify the instance subdomain"
                    .to_string(),
            };
        }
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            return ProbeAdapterResult::Fail {
                reason: format!(
                    "Coupa test failed (token mint): {}",
                    redact_secret_value(&detail, client_secret)
                ),
            };
        }
    };

    if !scopes.split(' ').any(|s| s == "core.user.read") {
        return ProbeAdapterResult::Ok;
    }

    let auth = format!("Bearer {access_token}");
    let probe_url = format!("https://{instance_name}.coupahost.com/api/users?limit=1");
    match send_probe_http(
        &probe_url,
        "GET",
        hdrs(&[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((status @ 200..=299, b)) => {
            if is_valid_json_probe(status, &b) {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Coupa test failed (API probe): The answer of Coupa could not be read: it is not valid JSON.".to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — the credentials may lack required API scope"
                .to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Coupa rate limit reached — retry shortly".to_string(),
        },
        Ok((500..=599 | 408, _)) | Err(_) => ProbeAdapterResult::Fail {
            reason: "Cannot reach Coupa at the configured instance — verify the instance subdomain"
                .to_string(),
        },
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            ProbeAdapterResult::Fail {
                reason: format!(
                    "Coupa test failed (API probe): {}",
                    redact_secret_value(&detail, &access_token)
                ),
            }
        }
    }
}

// ── 4. cvent ─────────────────────────────────────────────────────────────────

pub(crate) async fn test_cvent(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    let region = str_field(fields, "region");
    if client_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client ID is required".to_string(),
        };
    }
    if client_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client secret is required".to_string(),
        };
    }
    let api_base = if region == "eu" {
        "https://api-platform-eur.cvent.com/ea"
    } else {
        "https://api-platform.cvent.com/ea"
    };
    let basic = format!("Basic {}", base64_encode(format!("{client_id}:{client_secret}").as_bytes()));
    let body = form_encode(&[("grant_type", "client_credentials"), ("client_id", client_id)]);
    let access_token = match send_probe_http(
        &format!("{api_base}/oauth2/token"),
        "POST",
        hdrs(&[
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ]),
        Some(Bytes::from(body)),
        cred_hdr("Authorization", &basic),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => match extract_json_str(&b, &[&["access_token"]]) {
            Some(t) => t,
            None => {
                return ProbeAdapterResult::Fail {
                    reason: "Cvent test failed: Cvent token response missing access_token"
                        .to_string(),
                };
            }
        },
        Ok((401 | 403, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "Authentication failed — verify the Client ID and Client Secret are correct."
                    .to_string(),
            };
        }
        Ok((429, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "Rate-limited by Cvent — retry shortly".to_string(),
            };
        }
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            return ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach Cvent API: {}",
                    redact_secret_value(&detail, client_secret)
                ),
            };
        }
        Err(msg) => {
            return ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach Cvent API: {}",
                    redact_secret_value(&clean_net_msg(&msg), client_secret)
                ),
            };
        }
    };

    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        &format!("{api_base}/events?limit=1"),
        "GET",
        hdrs(&[("Authorization", &auth), ("Accept", "application/json")]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — verify that your credentials have the required scopes (event/events:read)."
                .to_string(),
        },
        Ok(_) => ProbeAdapterResult::Ok,
        Err(msg) => ProbeAdapterResult::Fail {
            reason: format!(
                "Token minted successfully but API probe failed: {}",
                redact_secret_value(&clean_net_msg(&msg), &access_token)
            ),
        },
    }
}

// ── 5. domo ──────────────────────────────────────────────────────────────────

pub(crate) async fn test_domo(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    if client_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client ID is required".to_string(),
        };
    }
    if client_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client secret is required".to_string(),
        };
    }
    let basic = format!("Basic {}", base64_encode(format!("{client_id}:{client_secret}").as_bytes()));
    match send_probe_http(
        "https://api.domo.com/oauth/token?grant_type=client_credentials&scope=data%20user",
        "POST",
        hdrs(&[("Authorization", &basic), ("Accept", "application/json")]),
        None,
        cred_hdr("Authorization", &basic),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            if extract_json_str(&b, &[&["access_token"]]).is_some() {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Domo test failed: Domo token response missing access_token"
                        .to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify the Client ID and Client Secret are correct."
                .to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Domo — retry shortly".to_string(),
        },
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach Domo API: {}",
                    redact_secret_value(&detail, client_secret)
                ),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: format!(
                "Unable to reach Domo API: {}",
                redact_secret_value(&clean_net_msg(&msg), client_secret)
            ),
        },
    }
}

// ── 6. marketo ───────────────────────────────────────────────────────────────

fn is_valid_munchkin_id(s: &str) -> bool {
    let re = Regex::new(r"^[0-9]{3}-[A-Z]{3}-[0-9]{3}$").expect("valid regex");
    re.is_match(s)
}

pub(crate) async fn test_marketo(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let munchkin_id = str_field(fields, "munchkinId");
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    if munchkin_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Munchkin ID is required".to_string(),
        };
    }
    if !is_valid_munchkin_id(munchkin_id) {
        return ProbeAdapterResult::Fail {
            reason: "Munchkin ID must be in 123-ABC-456 format (3 digits, dash, 3 uppercase letters, dash, 3 digits). Find it in Marketo Admin → Integration → Munchkin.".to_string(),
        };
    }
    if client_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client ID is required".to_string(),
        };
    }
    if client_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client Secret is required".to_string(),
        };
    }

    let host = format!("{}.mktorest.com", munchkin_id.to_ascii_lowercase());
    let qs = form_encode(&[
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("client_secret", client_secret),
    ]);
    let access_token = match send_probe_http(
        &format!("https://{host}/identity/oauth/token?{qs}"),
        "GET",
        HashMap::new(),
        None,
        HashMap::new(),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => match extract_json_str(&b, &[&["access_token"]]) {
            Some(t) => t,
            None => {
                return ProbeAdapterResult::Fail {
                    reason: "Marketo test failed (token mint): Marketo token response missing access_token"
                        .to_string(),
                };
            }
        },
        Ok((401 | 403, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "Authentication failed — verify the Munchkin ID, Client ID, and Client Secret are correct. Ensure the LaunchPoint service is enabled in Marketo Admin → Integration → LaunchPoint.".to_string(),
            };
        }
        Ok((429, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "Marketo rate limit reached — retry shortly".to_string(),
            };
        }
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            return ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach Marketo API (token mint): {}",
                    redact_secret_value(&detail, client_secret)
                ),
            };
        }
        Err(msg) => {
            return ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach Marketo API (token mint): {}",
                    redact_secret_value(&clean_net_msg(&msg), client_secret)
                ),
            };
        }
    };

    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        &format!("https://{host}/rest/v1/leads/describe.json"),
        "GET",
        hdrs(&[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((status @ 200..=299, b)) => {
            if is_valid_marketo_probe(status, &b) {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Marketo test failed (leads describe): The answer of Marketo could not be read: it is not a valid Marketo response.".to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify the Munchkin ID, Client ID, and Client Secret are correct. Ensure the LaunchPoint service is enabled in Marketo Admin → Integration → LaunchPoint.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Marketo rate limit reached — retry shortly".to_string(),
        },
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach Marketo API (leads describe): {}",
                    redact_secret_value(&detail, &access_token)
                ),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: format!(
                "Unable to reach Marketo API (leads describe): {}",
                redact_secret_value(&clean_net_msg(&msg), &access_token)
            ),
        },
    }
}

// ── 7. onelogin ──────────────────────────────────────────────────────────────

pub(crate) async fn test_onelogin(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let subdomain = str_field(fields, "subdomain");
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    if subdomain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Subdomain is required".to_string(),
        };
    }
    if !is_valid_single_label(subdomain, 1) {
        return ProbeAdapterResult::Fail {
            reason: "Subdomain must contain only letters, numbers, and hyphens (and cannot start or end with a hyphen). Example: for acme.onelogin.com, enter \"acme\".".to_string(),
        };
    }
    if client_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client ID is required".to_string(),
        };
    }
    if client_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client Secret is required".to_string(),
        };
    }
    let basic = format!("Basic {}", base64_encode(format!("{client_id}:{client_secret}").as_bytes()));
    let body = Bytes::from(r#"{"grant_type":"client_credentials"}"#.to_string());
    let access_token = match send_probe_http(
        &format!("https://{subdomain}.onelogin.com/auth/oauth2/v2/token"),
        "POST",
        hdrs(&[
            ("Authorization", &basic),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ]),
        Some(body),
        cred_hdr("Authorization", &basic),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => match extract_json_str(&b, &[&["access_token"]]) {
            Some(t) => t,
            None => {
                return ProbeAdapterResult::Fail {
                    reason: "OneLogin test failed (token mint): OneLogin token response missing access_token"
                        .to_string(),
                };
            }
        },
        Ok((401 | 403, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "Authentication failed — verify the Client ID and Client Secret are correct"
                    .to_string(),
            };
        }
        Ok((429, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "OneLogin rate limit reached — retry shortly".to_string(),
            };
        }
        Ok((500..=599 | 408, _)) | Err(_) => {
            return ProbeAdapterResult::Fail {
                reason: "Cannot reach OneLogin at the configured subdomain — verify the subdomain is correct"
                    .to_string(),
            };
        }
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            return ProbeAdapterResult::Fail {
                reason: format!(
                    "OneLogin test failed (token mint): {}",
                    redact_secret_value(&detail, client_secret)
                ),
            };
        }
    };

    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        &format!("https://{subdomain}.onelogin.com/api/2/users?limit=1"),
        "GET",
        hdrs(&[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((status @ 200..=299, b)) => {
            if is_valid_json_probe(status, &b) {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "OneLogin test failed (API probe): The answer of OneLogin could not be read: it is not valid JSON.".to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — the credentials may lack required API scope"
                .to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "OneLogin rate limit reached — retry shortly".to_string(),
        },
        Ok((500..=599 | 408, _)) | Err(_) => ProbeAdapterResult::Fail {
            reason: "Cannot reach OneLogin at the configured subdomain — verify the subdomain is correct"
                .to_string(),
        },
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            ProbeAdapterResult::Fail {
                reason: format!(
                    "OneLogin test failed (API probe): {}",
                    redact_secret_value(&detail, &access_token)
                ),
            }
        }
    }
}

// ── 8. paylocity ─────────────────────────────────────────────────────────────

pub(crate) async fn test_paylocity(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let company_id = str_field(fields, "companyId");
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    if company_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Company ID is required".to_string(),
        };
    }
    if client_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client ID is required".to_string(),
        };
    }
    if client_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client secret is required".to_string(),
        };
    }
    if !company_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return ProbeAdapterResult::Fail {
            reason: "Company ID must contain only alphanumeric characters".to_string(),
        };
    }
    let basic = format!("Basic {}", base64_encode(format!("{client_id}:{client_secret}").as_bytes()));
    let body = form_encode(&[("grant_type", "client_credentials"), ("scope", "WebLinkAPI")]);
    let access_token = match send_probe_http(
        "https://api.paylocity.com/IdentityServer/connect/token",
        "POST",
        hdrs(&[
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ]),
        Some(Bytes::from(body)),
        cred_hdr("Authorization", &basic),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => match extract_json_str(&b, &[&["access_token"]]) {
            Some(t) => t,
            None => {
                return ProbeAdapterResult::Fail {
                    reason: "Paylocity test failed: Paylocity token response missing access_token"
                        .to_string(),
                };
            }
        },
        Ok((401 | 403, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "Authentication failed — verify the Client ID and Client Secret are correct and that the WebLinkAPI scope is enabled.".to_string(),
            };
        }
        Ok((429, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "Rate-limited by Paylocity — retry shortly".to_string(),
            };
        }
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            return ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach Paylocity API: {}",
                    redact_secret_value(&detail, client_secret)
                ),
            };
        }
        Err(msg) => {
            return ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach Paylocity API: {}",
                    redact_secret_value(&clean_net_msg(&msg), client_secret)
                ),
            };
        }
    };

    let auth = format!("Bearer {access_token}");
    let url = format!(
        "https://api.paylocity.com/api/v2/companies/{company_id}/employees?pagesize=1&pagenumber=0&includetotalcount=false"
    );
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[("Authorization", &auth), ("Accept", "application/json")]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Company ID not found — verify that the Company ID is correct for your Paylocity account.".to_string(),
        },
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — verify that your credentials have access to the specified company.".to_string(),
        },
        Ok(_) => ProbeAdapterResult::Ok,
        Err(msg) => ProbeAdapterResult::Fail {
            reason: format!(
                "Token minted successfully but company probe failed: {}",
                redact_secret_value(&clean_net_msg(&msg), &access_token)
            ),
        },
    }
}

// ── 9. paypal ────────────────────────────────────────────────────────────────

pub(crate) async fn test_paypal(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let environment = str_field(fields, "environment");
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    if client_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client ID is required".to_string(),
        };
    }
    if client_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client secret is required".to_string(),
        };
    }
    let token_url = match environment {
        "sandbox" => "https://api-m.sandbox.paypal.com/v1/oauth2/token",
        "live" => "https://api-m.paypal.com/v1/oauth2/token",
        _ => {
            return ProbeAdapterResult::Fail {
                reason: "Environment must be \"sandbox\" or \"live\"".to_string(),
            };
        }
    };
    let basic = format!("Basic {}", base64_encode(format!("{client_id}:{client_secret}").as_bytes()));
    match send_probe_http(
        token_url,
        "POST",
        hdrs(&[
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ]),
        Some(Bytes::from("grant_type=client_credentials".to_string())),
        cred_hdr("Authorization", &basic),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            if extract_json_str(&b, &[&["access_token"]]).is_some() {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "PayPal test failed: PayPal token response missing access_token"
                        .to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify the client ID, client secret, and environment are correct.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by PayPal — retry shortly".to_string(),
        },
        Ok((status, _)) => {
            let _ = status;
            ProbeAdapterResult::Fail {
                reason: "Unable to reach PayPal API: PayPal request failed".to_string(),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: format!(
                "Unable to reach PayPal API: {}",
                redact_secret_value(&clean_net_msg(&msg), client_secret)
            ),
        },
    }
}

// ── 10. salesforce ───────────────────────────────────────────────────────────

fn is_valid_salesforce_domain(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host.ends_with(".salesforce.com") || host == "salesforce.com" {
        Some(parsed.origin().ascii_serialization())
    } else {
        None
    }
}

async fn salesforce_mint(
    origin: &str,
    ck: &str,
    cs: &str,
    rt: &ProbeAdapterRuntime,
) -> Result<(String, String), String> {
    let body = form_encode(&[
        ("grant_type", "client_credentials"),
        ("client_id", ck),
        ("client_secret", cs),
    ]);
    match send_probe_http(
        &format!("{origin}/services/oauth2/token"),
        "POST",
        hdrs(&[("Content-Type", "application/x-www-form-urlencoded")]),
        Some(Bytes::from(body)),
        HashMap::new(),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            let parsed: Value = serde_json::from_slice(&b)
                .map_err(|_| "Invalid Salesforce token response".to_string())?;
            let at = parsed
                .get("access_token")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing access_token in Salesforce token response".to_string())?;
            let inst = parsed
                .get("instance_url")
                .and_then(Value::as_str)
                .map(|s| s.trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| origin.to_string());
            Ok((at.to_string(), inst))
        }
        Ok((status, b)) => {
            let err_code = extract_json_str(&b, &[&["error"]]).unwrap_or_default();
            let err_desc = extract_json_str(&b, &[&["error_description"]]).unwrap_or_default();
            if err_code.eq_ignore_ascii_case("invalid_client")
                || err_code.eq_ignore_ascii_case("invalid_client_id")
            {
                return Err(
                    "Authentication failed — verify Consumer Key and Consumer Secret".to_string(),
                );
            }
            if err_code.eq_ignore_ascii_case("invalid_grant") {
                return Err("Authorization failed — check that the Client Credentials Flow is enabled and a run-as user is assigned on the External Client App".to_string());
            }
            if !err_code.is_empty() {
                return Err(format!("Salesforce test failed: {err_code}: {err_desc}"));
            }
            Err(format!("Salesforce test failed: HTTP {status}"))
        }
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            if is_network_err(&lower) {
                Err("Unable to reach Salesforce — check network".to_string())
            } else {
                Err(format!(
                    "Salesforce test failed: {}",
                    redact_secret_value(&msg, cs)
                ))
            }
        }
    }
}

pub(crate) async fn test_salesforce(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let my_domain = str_field(fields, "myDomainUrl");
    let ck = str_field(fields, "consumerKey");
    let cs = str_field(fields, "consumerSecret");
    if my_domain.is_empty() || ck.is_empty() || cs.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify My Domain URL, Consumer Key, and Consumer Secret"
                .to_string(),
        };
    }
    let Some(origin) = is_valid_salesforce_domain(my_domain) else {
        return ProbeAdapterResult::Fail {
            reason: "Invalid My Domain URL — must be an https:// URL on a salesforce.com host"
                .to_string(),
        };
    };

    let (mut access_token, mut instance_url) = match salesforce_mint(&origin, ck, cs, rt).await {
        Ok(pair) => pair,
        Err(reason) => return ProbeAdapterResult::Fail { reason },
    };

    // Match jsforce: retry once with a fresh token on 401 INVALID_SESSION_ID.
    for attempt in 0..2 {
        let auth = format!("Bearer {access_token}");
        match send_probe_http(
            &format!("{instance_url}/services/data/v60.0/"),
            "GET",
            hdrs(&[("Authorization", &auth)]),
            None,
            cred_hdr("Authorization", &auth),
            rt,
        )
        .await
        {
            Ok((status @ 200..=299, b)) => {
                if is_valid_json_probe(status, &b) {
                    return ProbeAdapterResult::Ok;
                }
                return ProbeAdapterResult::Fail {
                    reason: "Salesforce test failed: The answer of Salesforce could not be read: it is not valid JSON.".to_string(),
                };
            }
            Ok((401, b)) => {
                let is_invalid_session = String::from_utf8_lossy(&b).contains("INVALID_SESSION_ID");
                if is_invalid_session && attempt == 0 {
                    match salesforce_mint(&origin, ck, cs, rt).await {
                        Ok(pair) => {
                            access_token = pair.0;
                            instance_url = pair.1;
                            continue;
                        }
                        Err(reason) => return ProbeAdapterResult::Fail { reason },
                    }
                }
                if is_invalid_session {
                    return ProbeAdapterResult::Fail {
                        reason: "Salesforce test failed: Unable to refresh session due to: INVALID_SESSION_ID: Salesforce refuses a new access token as well.".to_string(),
                    };
                }
                return ProbeAdapterResult::Fail {
                    reason: "Authentication failed — verify My Domain URL, Consumer Key, and Consumer Secret".to_string(),
                };
            }
            Ok((403, _)) => {
                return ProbeAdapterResult::Fail {
                    reason: "Authentication failed — verify My Domain URL, Consumer Key, and Consumer Secret".to_string(),
                };
            }
            Ok((status, b)) => {
                let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
                return ProbeAdapterResult::Fail {
                    reason: format!(
                        "Salesforce test failed: {}",
                        redact_bearer(&redact_secret_value(&detail, &access_token))
                    ),
                };
            }
            Err(msg) => {
                let lower = msg.to_ascii_lowercase();
                let reason = if is_network_err(&lower) {
                    "Unable to reach Salesforce — check network".to_string()
                } else {
                    format!(
                        "Salesforce test failed: {}",
                        redact_bearer(&redact_secret_value(&msg, &access_token))
                    )
                };
                return ProbeAdapterResult::Fail { reason };
            }
        }
    }
    ProbeAdapterResult::Fail {
        reason: "Authentication failed — verify My Domain URL, Consumer Key, and Consumer Secret"
            .to_string(),
    }
}

// ── 11. sfmc ─────────────────────────────────────────────────────────────────

fn is_valid_sfmc_subdomain(s: &str) -> bool {
    let re = Regex::new(r"^mc[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,60}[a-zA-Z0-9])?$").expect("valid regex");
    re.is_match(s)
}

pub(crate) async fn test_sfmc(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let subdomain = str_field(fields, "subdomain");
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    if subdomain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Subdomain is required".to_string(),
        };
    }
    if !is_valid_sfmc_subdomain(subdomain) {
        return ProbeAdapterResult::Fail {
            reason: "Subdomain must start with \"mc\" followed by letters, digits or interior hyphens only (e.g. mc563885gzs27c5t9-63k636ttgm). Find it in SFMC Setup → Company Settings → Account Details → Authentication Base URI.".to_string(),
        };
    }
    if client_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client ID is required".to_string(),
        };
    }
    if client_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client Secret is required".to_string(),
        };
    }
    let body = serde_json::to_vec(&json!({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }))
    .unwrap_or_default();
    let (access_token, rest_instance_url) = match send_probe_http(
        &format!("https://{subdomain}.auth.marketingcloudapis.com/v2/token"),
        "POST",
        hdrs(&[("Content-Type", "application/json")]),
        Some(Bytes::from(body)),
        HashMap::new(),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            let at = extract_json_str(&b, &[&["access_token"]]);
            let rest = extract_json_str(&b, &[&["rest_instance_url"]]);
            match (at, rest) {
                (Some(t), Some(r)) => (t, r),
                _ => {
                    return ProbeAdapterResult::Fail {
                        reason: "SFMC test failed (token mint): SFMC token response missing access_token or rest_instance_url".to_string(),
                    };
                }
            }
        }
        Ok((401 | 403, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "Authentication failed — verify the Subdomain, Client ID, and Client Secret are correct. Ensure the installed package has the required API Integration permissions in SFMC Setup.".to_string(),
            };
        }
        Ok((429, _)) => {
            return ProbeAdapterResult::Fail {
                reason: "SFMC rate limit reached — retry shortly".to_string(),
            };
        }
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            return ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach SFMC API (token mint): {}",
                    redact_secret_value(&detail, client_secret)
                ),
            };
        }
        Err(msg) => {
            return ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach SFMC API (token mint): {}",
                    redact_secret_value(&clean_net_msg(&msg), client_secret)
                ),
            };
        }
    };

    let base = rest_instance_url.trim_end_matches('/');
    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        &format!("{base}/platform/v1/configcontext"),
        "GET",
        hdrs(&[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((status @ 200..=299, b)) => {
            if is_valid_json_probe(status, &b) {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "SFMC test failed (API probe): The answer of Salesforce Marketing Cloud could not be read: it is not valid JSON.".to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify the Subdomain, Client ID, and Client Secret are correct. Ensure the installed package has the required API Integration permissions in SFMC Setup.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "SFMC rate limit reached — retry shortly".to_string(),
        },
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach SFMC API (API probe): {}",
                    redact_secret_value(&detail, &access_token)
                ),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: format!(
                "Unable to reach SFMC API (API probe): {}",
                redact_secret_value(&clean_net_msg(&msg), &access_token)
            ),
        },
    }
}

// ── 12. sugarcrm ─────────────────────────────────────────────────────────────

pub(crate) async fn test_sugarcrm(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let instance_url = str_field(fields, "instanceUrl");
    let username = str_field(fields, "username");
    let password = str_field(fields, "password");
    let client_id = if str_field(fields, "clientId").is_empty() {
        "sugar"
    } else {
        str_field(fields, "clientId")
    };
    let client_secret = str_field(fields, "clientSecret");
    let platform = if str_field(fields, "platform").is_empty() {
        "base"
    } else {
        str_field(fields, "platform")
    };

    if instance_url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Instance URL is required".to_string(),
        };
    }
    if username.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Username is required".to_string(),
        };
    }
    if password.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Password is required".to_string(),
        };
    }
    if let Err(e) = check_url_public(instance_url, rt).await {
        return ProbeAdapterResult::Fail {
            reason: format!(
                "Instance URL is not reachable or resolves to a private/internal address: sugarcrm.instanceUrl: {e}"
            ),
        };
    }
    if has_dot_segment(instance_url) {
        return ProbeAdapterResult::Fail {
            reason: "SugarCRM test failed: The request path must not have \".\" or \"..\" as a part; no request was sent".to_string(),
        };
    }

    let base = instance_url.trim_end_matches('/');
    let body = serde_json::to_vec(&json!({
        "grant_type": "password",
        "client_id": client_id,
        "client_secret": client_secret,
        "username": username,
        "password": password,
        "platform": platform,
    }))
    .unwrap_or_default();
    match send_probe_http(
        &format!("{base}/rest/v11/oauth2/token"),
        "POST",
        hdrs(&[
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ]),
        Some(Bytes::from(body)),
        HashMap::new(),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            if extract_json_str(&b, &[&["access_token"]]).is_some() {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "SugarCRM test failed: SugarCRM token response missing access_token"
                        .to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify the Instance URL, username, and password are correct.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by SugarCRM — retry shortly".to_string(),
        },
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach SugarCRM instance: {}",
                    redact_secret_value(&detail, password)
                ),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: format!(
                "Unable to reach SugarCRM instance: {}",
                redact_secret_value(&clean_net_msg(&msg), password)
            ),
        },
    }
}

// ── 13. tableau ──────────────────────────────────────────────────────────────

pub(crate) async fn test_tableau(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let server_url = str_field(fields, "serverUrl");
    let pat_name = str_field(fields, "personalAccessTokenName");
    let pat_secret = str_field(fields, "personalAccessTokenSecret");
    let site_content_url = str_field(fields, "siteContentUrl");
    if server_url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Server URL is required".to_string(),
        };
    }
    if pat_name.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Personal Access Token Name is required".to_string(),
        };
    }
    if pat_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Personal Access Token Secret is required".to_string(),
        };
    }
    let base = strip_trailing_slashes_unless_root(server_url);
    if let Err(e) = check_url_public(&base, rt).await {
        return ProbeAdapterResult::Fail {
            reason: format!("Tableau test failed: serverUrl: {e}"),
        };
    }
    if has_dot_segment(&base) {
        return ProbeAdapterResult::Fail {
            reason: "Tableau test failed: The request path must not have \".\" or \"..\" as a part; no request was sent".to_string(),
        };
    }
    let body = serde_json::to_vec(&json!({
        "credentials": {
            "personalAccessTokenName": pat_name,
            "personalAccessTokenSecret": pat_secret,
            "site": { "contentUrl": site_content_url },
        }
    }))
    .unwrap_or_default();
    match send_probe_http(
        &format!("{base}/api/3.21/auth/signin"),
        "POST",
        hdrs(&[
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ]),
        Some(Bytes::from(body)),
        HashMap::new(),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            if extract_json_str(&b, &[&["credentials", "token"]]).is_some() {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Tableau sign-in succeeded but returned no token".to_string(),
                }
            }
        }
        Ok((status, _)) => ProbeAdapterResult::Fail {
            // Mirrors Node tableauTestCredentials: throws Error(`HTTP ${status} `) without `status` field.
            reason: format!("Tableau test failed: HTTP {status} "),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Tableau — check your Server URL and network connection"
                    .to_string()
            } else {
                format!(
                    "Tableau test failed: {}",
                    redact_secret_value(&msg, pat_secret)
                )
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

// ── 14. zoominfo ─────────────────────────────────────────────────────────────

pub(crate) async fn test_zoominfo(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let username = str_field(fields, "username");
    let client_id = str_field(fields, "clientId");
    let private_key = str_field(fields, "privateKey");
    if username.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Username is required".to_string(),
        };
    }
    if client_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client ID is required".to_string(),
        };
    }
    if private_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "RSA Private Key is required".to_string(),
        };
    }

    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let claims = json!({
        "aud": "enterprise_api",
        "iss": "kineticflux",
        "username": username,
        "client_id": client_id,
        "iat": now_sec - 60,
        "exp": now_sec + (5 * 60) - 60,
    });
    let Ok(jwt) = sign_rs256_jwt(private_key, &claims) else {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify the username, client ID, and RSA private key are correct and that the public key is registered in the ZoomInfo Developers portal.".to_string(),
        };
    };

    let auth = format!("Bearer {jwt}");
    match send_probe_http(
        "https://api.zoominfo.com/authenticate",
        "POST",
        hdrs(&[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ]),
        Some(Bytes::from("{}".to_string())),
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            if extract_json_str(&b, &[&["jwt"]]).is_some() {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "ZoomInfo test failed: ZoomInfo authenticate response missing jwt"
                        .to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify the username, client ID, and RSA private key are correct and that the public key is registered in the ZoomInfo Developers portal.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by ZoomInfo — retry shortly.".to_string(),
        },
        Ok((status, b)) => {
            let detail = extract_msg_fallback(&b, &format!("HTTP {status}"));
            ProbeAdapterResult::Fail {
                reason: format!(
                    "Unable to reach ZoomInfo API: {}",
                    redact_bearer(&redact_secret_value(&detail, private_key))
                ),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: format!(
                "Unable to reach ZoomInfo API: {}",
                redact_bearer(&redact_secret_value(&clean_net_msg(&msg), private_key))
            ),
        },
    }
}
