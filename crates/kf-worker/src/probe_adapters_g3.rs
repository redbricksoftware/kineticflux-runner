//! Credential-test (`probe`) adapters for G3 vendors (9):
//! `confluence`, `github`, `hubspot`, `intercom`, `jira`, `linear`, `notion`, `slack`, `stripe`.

use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use kf_engine::connectors::groups::g3::github::{mint_github_app_token_raw, GitHubAppMintError};
use kf_engine::http_guard::{guarded_fetch, EffectWitness, HttpGuardError};
use regex::Regex;
use serde_json::{json, Value, Map};

use crate::probe_adapters::{
    base64_encode, check_header_credential, cred_hdr, hdrs, is_network_err,
    redact_bearer, redact_secret_value, send_probe_http,
    status_reason_phrase, str_field, ProbeAdapterResult, ProbeAdapterRuntime,
};

fn is_valid_atlassian_domain(s: &str) -> bool {
    let re = Regex::new(r"(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.atlassian\.net$")
        .expect("valid regex");
    re.is_match(s)
}

fn redact_gh_token(s: &str) -> String {
    let re1 = Regex::new(r"github_pat_[A-Za-z0-9_]+").expect("valid regex");
    let s1 = re1.replace_all(s, "github_pat_[REDACTED]");
    let re2 = Regex::new(r"gh[pousr]_[A-Za-z0-9]+").expect("valid regex");
    let s2 = re2.replace_all(&s1, "[REDACTED_GH_TOKEN]");
    let re3 = Regex::new(r"(?i)Bearer\s+\S+").expect("valid regex");
    let s3 = re3.replace_all(&s2, "Bearer [REDACTED]");
    let re4 = Regex::new(r"(?i)token\s+\S+").expect("valid regex");
    re4.replace_all(&s3, "token [REDACTED]").into_owned()
}

pub(crate) async fn test_confluence(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let domain = str_field(fields, "domain");
    let email = str_field(fields, "email");
    let token = str_field(fields, "apiToken");
    if !is_valid_atlassian_domain(domain) {
        return ProbeAdapterResult::Fail {
            reason: "Invalid domain — must be a valid *.atlassian.net hostname (e.g. mycompany.atlassian.net)".to_string(),
        };
    }
    if email.is_empty() || token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Email and API token are required".to_string(),
        };
    }
    let re_email = Regex::new(r"^(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$").expect("valid regex");
    if !re_email.is_match(email) {
        return ProbeAdapterResult::Fail {
            reason: "Jira test failed: Invalid email address".to_string(),
        };
    }
    let auth = format!("Basic {}", base64_encode(format!("{email}:{token}").as_bytes()));
    let url = format!("https://{domain}/wiki/api/v2/spaces?limit=1");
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
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your email and API token".to_string(),
        },
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Domain not found — verify your Atlassian Cloud domain".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Confluence — retry shortly".to_string(),
        },
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: format!("Confluence responded with HTTP {status}"),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Confluence — check your domain and network".to_string()
            } else {
                format!("Confluence test failed: {}", redact_secret_value(&msg, token))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

fn map_github_err(status: Option<u16>, msg: &str, token_hint: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    if status == Some(401) || lower.contains("bad credentials") || lower.contains("unauthorized") {
        return "Authentication failed — verify your token or App credentials".to_string();
    }
    if status == Some(403) && lower.contains("rate limit") {
        return "Rate-limited by GitHub — retry shortly".to_string();
    }
    if status == Some(403) {
        return "Access denied — check the token scopes or App installation permissions".to_string();
    }
    if status == Some(404) || lower.contains("not found") {
        return "Resource not found — verify the App ID or Installation ID".to_string();
    }
    if is_network_err(&lower) {
        return "Unable to reach GitHub API — check your network".to_string();
    }
    if lower.contains("pem") || lower.contains("private key") || lower.contains("invalid key") {
        return "Invalid private key — ensure the PEM key matches the GitHub App".to_string();
    }
    let clean = redact_gh_token(&redact_secret_value(msg, token_hint));
    format!("GitHub test failed: {clean}")
}

pub(crate) async fn test_github(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let mode = fields.get("authMode").and_then(Value::as_str).unwrap_or("");
    if mode == "pat" {
        let token = str_field(fields, "token");
        if token.trim().is_empty() {
            return ProbeAdapterResult::Fail {
                reason: "Personal Access Token is required".to_string(),
            };
        }
        let token = match check_header_credential("Personal Access Token", token) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let auth = format!("token {token}");
        return match send_probe_http(
            "https://api.github.com/user",
            "GET",
            hdrs(&[
                ("Accept", "application/vnd.github.v3+json"),
                ("Authorization", &auth),
            ]),
            None,
            cred_hdr("Authorization", &auth),
            rt,
        )
        .await
        {
            Ok((200..=299, body)) => {
                if serde_json::from_slice::<Value>(&body).is_ok_and(|v| v.is_object()) {
                    ProbeAdapterResult::Ok
                } else {
                    ProbeAdapterResult::Fail {
                        reason: "GitHub test failed: The answer of GitHub could not be read: it is not what GitHub documents. Something between the runner and GitHub may have changed the answer.".to_string(),
                    }
                }
            }
            Ok((status, body)) => {
                let text = String::from_utf8_lossy(&body);
                let msg = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string))
                    .unwrap_or_else(|| format!("Unknown error: {text}"));
                ProbeAdapterResult::Fail {
                    reason: map_github_err(Some(status), &msg, token),
                }
            }
            Err(msg) => ProbeAdapterResult::Fail {
                reason: map_github_err(None, &msg, token),
            },
        };
    }
    if mode == "app" {
        let app_id = str_field(fields, "appId");
        let pem = str_field(fields, "privateKey");
        let inst_id = str_field(fields, "installationId");
        if app_id.trim().is_empty() {
            return ProbeAdapterResult::Fail {
                reason: "App ID is required".to_string(),
            };
        }
        if pem.trim().is_empty() {
            return ProbeAdapterResult::Fail {
                reason: "Private Key is required".to_string(),
            };
        }
        if inst_id.trim().is_empty() {
            return ProbeAdapterResult::Fail {
                reason: "Installation ID is required".to_string(),
            };
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let opts = rt.http_opts(Default::default());
        let witness = EffectWitness::default();
        return match mint_github_app_token_raw(app_id, pem, inst_id, &opts, &witness, None, now_ms)
            .await
        {
            Ok(_) => ProbeAdapterResult::Ok,
            Err(GitHubAppMintError::InvalidInstallationId) => ProbeAdapterResult::Fail {
                reason: "GitHub test failed: [@octokit/auth-app] installationId option is required for installation authentication.".to_string(),
            },
            Err(GitHubAppMintError::Jwt(e)) => ProbeAdapterResult::Fail {
                reason: map_github_err(None, &e, pem),
            },
            Err(GitHubAppMintError::BadBody) => ProbeAdapterResult::Fail {
                reason: "GitHub test failed: The answer of GitHub could not be read: it is not what GitHub documents. Something between the runner and GitHub may have changed the answer.".to_string(),
            },
            Err(GitHubAppMintError::Http { status, message }) => ProbeAdapterResult::Fail {
                reason: map_github_err(Some(status), &message, ""),
            },
            Err(GitHubAppMintError::Transport { message, jwt }) => ProbeAdapterResult::Fail {
                reason: map_github_err(None, &message, &jwt),
            },
        };
    }
    let shown = fields
        .get("authMode")
        .map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "undefined".to_string());
    ProbeAdapterResult::Fail {
        reason: format!("Unknown authMode: {shown}"),
    }
}

pub(crate) async fn test_hubspot(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your HubSpot Private App Token".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {key}");
    let url = rt.rewrite_url("https://api.hubapi.com/crm/v3/owners/?limit=1");
    let opts = rt.http_opts(cred_hdr("Authorization", &auth));
    let witness = EffectWitness::default();
    match guarded_fetch(
        &url,
        "GET",
        hdrs(&[
            ("Accept", "application/json, */*;q=0.8"),
            ("Authorization", &auth),
        ]),
        None,
        &opts,
        &witness,
    )
    .await
    {
        Ok(resp) if (200..=299).contains(&resp.status) => {
            if serde_json::from_slice::<Value>(&resp.body).is_ok() {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: format!(
                        "HubSpot test failed: HTTP-Code: {}\nMessage: An error occurred.\nBody: {:?}",
                        resp.status,
                        String::from_utf8_lossy(&resp.body)
                    ),
                }
            }
        }
        Ok(resp) => {
            let status = resp.status;
            let body_str = String::from_utf8_lossy(&resp.body);
            let reason = match status {
                401 => "Authentication failed — verify your HubSpot Private App Token".to_string(),
                403 => "Token lacks the CRM Owners: Read scope — Private App must include CRM read".to_string(),
                429 => "Rate-limited by HubSpot — retry shortly".to_string(),
                _ => {
                    let body_msg = serde_json::from_slice::<Value>(&resp.body)
                        .ok()
                        .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string));
                    if let Some(m) = body_msg {
                        let safe = redact_bearer(&redact_secret_value(&m, key));
                        let low = safe.to_ascii_lowercase();
                        if low.contains("unauthorized")
                            || low.contains("invalid_token")
                            || low.contains("expired authentication")
                        {
                            "Authentication failed — verify your HubSpot Private App Token".to_string()
                        } else {
                            format!("HubSpot test failed: {safe}")
                        }
                    } else {
                        let mut hdr_map = Map::new();
                        for (k, v) in &resp.headers {
                            let lk = k.to_ascii_lowercase();
                            if lk != "content-length" && lk != "connection" && lk != "date" {
                                hdr_map.insert(lk, Value::String(v.clone()));
                            }
                        }
                        let hdr_json = serde_json::to_string(&Value::Object(hdr_map)).unwrap_or_default();
                        let safe = redact_bearer(&redact_secret_value(
                            &format!(
                                "HTTP-Code: {status}\nMessage: An error occurred.\nBody: {body_str}\nHeaders: {hdr_json}"
                            ),
                            key,
                        ));
                        format!("HubSpot test failed: {safe}")
                    }
                }
            };
            ProbeAdapterResult::Fail { reason }
        }
        Err(HttpGuardError::Timeout(_)) => ProbeAdapterResult::Fail {
            reason: "Unable to reach HubSpot — check network".to_string(),
        },
        Err(err) => {
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach HubSpot — check network".to_string()
            } else {
                format!("HubSpot test failed: {}", redact_bearer(&redact_secret_value(&msg, key)))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_intercom(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "accessToken");
    if token.trim().len() < 10 {
        return ProbeAdapterResult::Fail {
            reason: "Access token appears too short — verify you copied the complete token from the Intercom Developer Hub.".to_string(),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {token}");
    let mut last_res = Err("ETIMEDOUT: request timed out".to_string());
    for attempt in 0..3 {
        let res = send_probe_http(
            "https://api.intercom.io/me",
            "GET",
            hdrs(&[
                ("Accept", "*/*"),
                ("Authorization", &auth),
                ("Intercom-Version", "2.11"),
            ]),
            None,
            cred_hdr("Authorization", &auth),
            rt,
        )
        .await;
        match &res {
            Ok((500 | 502 | 503 | 504 | 429, _)) if attempt < 2 => {
                last_res = res;
                continue;
            }
            _ => {
                last_res = res;
                break;
            }
        }
    }
    match last_res {
        Ok((200..=299, body)) => {
            if serde_json::from_slice::<Value>(&body).is_ok() {
                ProbeAdapterResult::Ok
            } else {
                let text = String::from_utf8_lossy(&body);
                let safe = redact_bearer(&redact_secret_value(&text, token));
                ProbeAdapterResult::Fail {
                    reason: format!("Intercom test failed: Status code: 200\nBody: {safe}"),
                }
            }
        }
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Intercom access token".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the token may lack required permissions".to_string(),
        },
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Admin not found — verify the token is for an active Intercom workspace".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Intercom — retry shortly".to_string(),
        },
        Ok((status, body)) => {
            let pretty = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| serde_json::to_string_pretty(&v).ok())
                .unwrap_or_else(|| String::from_utf8_lossy(&body).into_owned());
            let safe = redact_bearer(&redact_secret_value(&pretty, token));
            ProbeAdapterResult::Fail {
                reason: format!("Intercom test failed: Status code: {status}\nBody: {safe}"),
            }
        }
        Err(_) => ProbeAdapterResult::Fail {
            reason: "Unable to reach Intercom — check your network connection".to_string(),
        },
    }
}

pub(crate) async fn test_jira(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let domain = str_field(fields, "domain");
    let email = str_field(fields, "email");
    let token = str_field(fields, "apiToken");
    if !is_valid_atlassian_domain(domain) {
        return ProbeAdapterResult::Fail {
            reason: "Invalid domain — must be a valid *.atlassian.net hostname (e.g. mycompany.atlassian.net)".to_string(),
        };
    }
    if email.is_empty() || token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Email and API token are required".to_string(),
        };
    }
    let re_email = Regex::new(r"^(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$").expect("valid regex");
    if !re_email.is_match(email) {
        return ProbeAdapterResult::Fail {
            reason: "Jira test failed: Invalid email address".to_string(),
        };
    }
    let auth = format!("Basic {}", base64_encode(format!("{email}:{token}").as_bytes()));
    let url = format!("https://{domain}/rest/api/3/myself");
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[("Accept", "application/json"), ("Authorization", &auth)]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, body)) => {
            if serde_json::from_slice::<Value>(&body).is_ok_and(|v| v.is_object()) {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Jira test failed: The answer of Jira could not be read: it is not what Jira documents. Something between the runner and Jira may have changed the answer.".to_string(),
                }
            }
        }
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your email and API token".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the API token may lack required permissions".to_string(),
        },
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Domain not found — verify your Jira Cloud domain".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Jira — retry shortly".to_string(),
        },
        Ok((status, body)) => {
            let reason_phrase = status_reason_phrase(status);
            let text = String::from_utf8_lossy(&body);
            let safe = redact_secret_value(&text, token);
            let status_part = if reason_phrase.is_empty() {
                format!("{status}")
            } else {
                format!("{status} {reason_phrase}")
            };
            ProbeAdapterResult::Fail {
                reason: format!("Jira test failed: Request failed: {status_part} - {safe}"),
            }
        }
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Jira — check your domain and network".to_string()
            } else {
                format!("Jira test failed: {}", redact_secret_value(&msg, token))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

const LINEAR_VIEWER_QUERY: &str = "\n    query viewer {\n  viewer {\n    ...User\n  }\n}\n    fragment User on User {\n  __typename\n  description\n  createdIssueCount\n  avatarUrl\n  avatarBackgroundColor\n  statusEmoji\n  initials\n  lastSeen\n  disableReason\n  id\n  createdAt\n  statusLabel\n  statusUntilAt\n  gitHubUserId\n  displayName\n  email\n  name\n  title\n  timezone\n  url\n  archivedAt\n  updatedAt\n  active\n  isAssignable\n  isMentionable\n  guest\n  admin\n  owner\n  isMe\n  app\n  supportsAgentSessions\n  canAccessAnyPublicTeam\n  calendarHash\n  inviteHash\n}";

pub(crate) async fn test_linear(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if !key.starts_with("lin_api_") {
        return ProbeAdapterResult::Fail {
            reason: "API key must start with lin_api_".to_string(),
        };
    }
    if key.len() < 20 {
        return ProbeAdapterResult::Fail {
            reason: "API key appears too short — verify you copied the complete key".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let body = serde_json::to_vec(&json!({ "query": LINEAR_VIEWER_QUERY, "variables": {} }))
        .unwrap_or_default();
    match send_probe_http(
        "https://api.linear.app/graphql",
        "POST",
        hdrs(&[
            ("Authorization", key),
            ("Content-Type", "application/json"),
        ]),
        Some(Bytes::from(body)),
        cred_hdr("Authorization", key),
        rt,
    )
    .await
    {
        Ok((status @ 200..=299, resp_body)) => {
            let Ok(v) = serde_json::from_slice::<Value>(&resp_body) else {
                let text = String::from_utf8_lossy(&resp_body);
                return ProbeAdapterResult::Fail {
                    reason: format!("Linear test failed: GraphQL Error (Code: {status}) - {text}"),
                };
            };
            let Some(obj) = v.as_object() else {
                return ProbeAdapterResult::Fail {
                    reason: format!("Linear test failed: GraphQL Error (Code: {status})"),
                };
            };
            if let Some(errs) = obj.get("errors").and_then(Value::as_array).filter(|a| !a.is_empty()) {
                let msg = errs
                    .iter()
                    .filter_map(|e| e.get("message").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("; ");
                let safe = redact_secret_value(&msg, key);
                let low = safe.to_ascii_lowercase();
                let reason = if low.contains("unauthorized") || low.contains("invalid credentials") {
                    "Authentication failed — verify your API key".to_string()
                } else if low.contains("forbidden") || low.contains("not allowed") {
                    "Access denied — the API key may lack required permissions".to_string()
                } else if low.contains("rate limit") || low.contains("too many requests") {
                    "Rate-limited by Linear — retry shortly".to_string()
                } else {
                    format!("Linear test failed: {safe}")
                };
                return ProbeAdapterResult::Fail { reason };
            }
            if !obj.get("data").is_some_and(Value::is_object) {
                return ProbeAdapterResult::Fail {
                    reason: format!("Linear test failed: GraphQL Error (Code: {status})"),
                };
            }
            ProbeAdapterResult::Ok
        }
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your API key".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the API key may lack required permissions".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Linear — retry shortly".to_string(),
        },
        Ok((status, _)) => {
            let label = status_reason_phrase(status);
            let label = if label.is_empty() {
                format!("HTTP {status}")
            } else {
                label.to_string()
            };
            ProbeAdapterResult::Fail {
                reason: format!("Linear test failed: GraphQL Error (Code: {status}) - {label}"),
            }
        }
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Linear — check your network connection".to_string()
            } else {
                format!("Linear test failed: {}", redact_secret_value(&msg, key))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_notion(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "token");
    if !(token.starts_with("secret_") || token.starts_with("ntn_")) {
        return ProbeAdapterResult::Fail {
            reason: "Token must start with secret_ (classic integrations) or ntn_ (new integrations)".to_string(),
        };
    }
    if token.len() < 20 {
        return ProbeAdapterResult::Fail {
            reason: "Token appears too short — verify you copied the complete token".to_string(),
        };
    }
    let token = match check_header_credential("integration token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {token}");
    match send_probe_http(
        "https://api.notion.com/v1/users/me",
        "GET",
        hdrs(&[
            ("Authorization", &auth),
            ("Notion-Version", "2025-09-03"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, body)) => {
            if serde_json::from_slice::<Value>(&body).is_ok() {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Notion test failed: invalid JSON response".to_string(),
                }
            }
        }
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your integration token".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the token may lack required capabilities".to_string(),
        },
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Integration not found — verify the token is for an existing integration".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Notion — retry shortly".to_string(),
        },
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: format!("Notion test failed: Request to Notion API failed with status: {status}"),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Notion — check your network connection".to_string()
            } else {
                format!("Notion test failed: {}", redact_bearer(&redact_secret_value(&msg, token)))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_slack(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "botToken");
    if !token.starts_with("xoxb-") {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Slack bot token".to_string(),
        };
    }
    let token = match check_header_credential("bot token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {token}");
    match send_probe_http(
        "https://slack.com/api/auth.test",
        "POST",
        hdrs(&[
            ("Accept", "application/json"),
            ("Authorization", &auth),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((status @ 200..=299, body)) => {
            if status == 204 {
                return ProbeAdapterResult::Fail {
                    reason: "Slack test failed: An HTTP protocol error occurred: statusCode = 204".to_string(),
                };
            }
            let Ok(v) = serde_json::from_slice::<Value>(&body) else {
                let text = String::from_utf8_lossy(&body);
                return ProbeAdapterResult::Fail {
                    reason: format!("Slack test failed: An API error occurred: {}", redact_secret_value(&text, token)),
                };
            };
            let Some(obj) = v.as_object() else {
                return ProbeAdapterResult::Fail {
                    reason: "Unable to reach Slack — check network".to_string(),
                };
            };
            if obj.get("ok").and_then(Value::as_bool) != Some(true) {
                let code = obj.get("error").and_then(Value::as_str).unwrap_or("undefined");
                let reason = match code {
                    "not_authed" | "invalid_auth" | "token_revoked" | "token_expired"
                    | "account_inactive" | "" => {
                        "Authentication failed — verify your Slack bot token".to_string()
                    }
                    "missing_scope" => {
                        "Token lacks required scopes — verify your Slack app has bot scopes".to_string()
                    }
                    "ratelimited" => "Rate-limited by Slack — retry shortly".to_string(),
                    other => format!(
                        "Slack test failed: An API error occurred: {}",
                        redact_secret_value(other, token)
                    ),
                };
                return ProbeAdapterResult::Fail { reason };
            }
            ProbeAdapterResult::Ok
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Slack bot token".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Slack — retry shortly".to_string(),
        },
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: format!("Slack test failed: An HTTP protocol error occurred: statusCode = {status}"),
        },
        Err(_) => ProbeAdapterResult::Fail {
            reason: "Unable to reach Slack — check network".to_string(),
        },
    }
}

pub(crate) async fn test_stripe(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    let valid_prefix = key.starts_with("sk_test_")
        || key.starts_with("sk_live_")
        || key.starts_with("rk_test_")
        || key.starts_with("rk_live_");
    if !valid_prefix {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Stripe API key".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {key}");
    let mut last_res = Err("ETIMEDOUT: request timed out".to_string());
    for attempt in 0..3 {
        let res = send_probe_http(
            "https://api.stripe.com/v1/customers?limit=1",
            "GET",
            hdrs(&[
                ("Accept", "application/json"),
                ("Authorization", &auth),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Stripe-Version", "2026-12-16.endive"),
            ]),
            None,
            cred_hdr("Authorization", &auth),
            rt,
        )
        .await;
        match &res {
            Ok((500 | 502 | 503 | 504, _)) if attempt < 2 => {
                last_res = res;
                continue;
            }
            Err(_) if attempt < 2 => {
                last_res = res;
                continue;
            }
            _ => {
                last_res = res;
                break;
            }
        }
    }
    match last_res {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Stripe API key".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "API key lacks the Customers: Read scope — restricted keys must include it".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Stripe — retry shortly".to_string(),
        },
        Ok((status, body)) => {
            let msg = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .and_then(|e| e.get("message"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_else(|| format!("HTTP {status}"));
            let safe = redact_bearer(&redact_secret_value(&msg, key));
            let reason = if safe.to_ascii_lowercase().contains("invalid api key") {
                "Authentication failed — verify your Stripe API key".to_string()
            } else {
                format!("Stripe test failed: {safe}")
            };
            ProbeAdapterResult::Fail { reason }
        }
        Err(_) => ProbeAdapterResult::Fail {
            reason: "Unable to reach Stripe — check network".to_string(),
        },
    }
}
