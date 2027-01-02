//! Credential-test (`probe`) adapters for G7 vendors (18):
//! `bitly`, `clearbit`, `cohere`, `constantcontact`, `contentful`, `drift`,
//! `eventbrite`, `formstack`, `front`, `greenhouse`, `helpscout`, `huggingface`,
//! `hunter`, `launchdarkly`, `outreach`, `salesloft`, `surveymonkey`, `yotpo`.

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::probe_adapters::{
    assert_path_segment, base64_encode, check_header_credential, cred_hdr, form_encode, hdrs,
    is_network_err, map_std_err_with_body, map_std_status, redact_secret_value, send_probe_http,
    str_field, truncate_chars, ProbeAdapterResult, ProbeAdapterRuntime,
};

fn redact_cohere_key(s: &str) -> String {
    let re_long = Regex::new(r"[A-Za-z0-9-]{40,}").expect("valid regex");
    let s = re_long.replace_all(s, "[redacted-cohere-key]");
    let re_hdr = Regex::new(r"(?i)authorization:\s*bearer\s+[^\s,]+").expect("valid regex");
    re_hdr
        .replace_all(&s, "authorization: bearer [redacted]")
        .into_owned()
}

fn redact_drift_key(s: &str) -> String {
    let re_b = Regex::new(r"Bearer\s+\S+").expect("valid regex");
    let s = re_b.replace_all(s, "Bearer [REDACTED]");
    let re_k = Regex::new(r#""(access_?[tT]oken|token)"\s*:\s*"[^"]*""#).expect("valid regex");
    re_k.replace_all(&s, r#""$1":"[REDACTED]""#).into_owned()
}

fn redact_eventbrite_key(s: &str) -> String {
    let re_hdr = Regex::new(r"(?i)Authorization:\s*Bearer\s+\S+").expect("valid regex");
    let s = re_hdr.replace_all(s, "Authorization: Bearer [redacted]");
    let re_k = Regex::new(r#""accessToken"\s*:\s*"[^"]*""#).expect("valid regex");
    re_k.replace_all(&s, r#""accessToken": "[redacted]""#)
        .into_owned()
}

fn redact_greenhouse_key(s: &str) -> String {
    let re_basic = Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").expect("valid regex");
    let s = re_basic.replace_all(s, "Basic [REDACTED]");
    let re_b = Regex::new(r"Bearer\s+\S+").expect("valid regex");
    let s = re_b.replace_all(&s, "Bearer [REDACTED]");
    let re_h = Regex::new(r"(?i)(Authorization:\s*)\S+").expect("valid regex");
    let s = re_h.replace_all(&s, "$1[REDACTED]");
    let re_k = Regex::new(r#""(apiKey|accessToken|access_token|clientSecret)"\s*:\s*"[^"]*""#)
        .expect("valid regex");
    re_k.replace_all(&s, r#""$1": "[REDACTED]""#).into_owned()
}

fn redact_hf_key(s: &str) -> String {
    let re_hf = Regex::new(r"hf_[A-Za-z0-9]{20,}").expect("valid regex");
    let s = re_hf.replace_all(s, "[redacted-hf-token]");
    let re_h = Regex::new(r"(?i)Authorization:\s*Bearer\s+[^\s,]+").expect("valid regex");
    re_h.replace_all(&s, "Authorization: Bearer [redacted]")
        .into_owned()
}

fn redact_hunter_key(s: &str) -> String {
    let re = Regex::new(r"(?i)api_key=[^&\s]+").expect("valid regex");
    re.replace_all(s, "api_key=[REDACTED]").into_owned()
}

fn redact_launchdarkly_key(s: &str) -> String {
    let re_h = Regex::new(r"(?i)Authorization:\s*\S+").expect("valid regex");
    let s = re_h.replace_all(s, "Authorization: [REDACTED]");
    let re_q = Regex::new(r"(?i)api[-_]?key=[^&\s]+").expect("valid regex");
    re_q.replace_all(&s, "api_key=[REDACTED]").into_owned()
}

fn redact_outreach_key(s: &str) -> String {
    let re_h = Regex::new(r"(?i)Authorization:\s*Bearer\s+\S+").expect("valid regex");
    let s = re_h.replace_all(s, "Authorization: Bearer [redacted]");
    let re_b = Regex::new(r"(?i)Bearer\s+\S+").expect("valid regex");
    let s = re_b.replace_all(&s, "Bearer [redacted]");
    let re_k = Regex::new(r#""accessToken"\s*:\s*"[^"]*""#).expect("valid regex");
    re_k.replace_all(&s, r#""accessToken": "[redacted]""#)
        .into_owned()
}

fn redact_salesloft_key(s: &str) -> String {
    let re_b = Regex::new(r"Bearer\s+\S+").expect("valid regex");
    let s = re_b.replace_all(s, "Bearer [REDACTED]");
    let re_h = Regex::new(r"(?i)(Authorization:\s*)\S+").expect("valid regex");
    let s = re_h.replace_all(&s, "$1[REDACTED]");
    let re_k = Regex::new(r#""apiKey"\s*:\s*"[^"]*""#).expect("valid regex");
    re_k.replace_all(&s, r#""apiKey": "[REDACTED]""#).into_owned()
}

fn redact_surveymonkey_key(s: &str) -> String {
    let re_b = Regex::new(r"Bearer\s+\S+").expect("valid regex");
    re_b.replace_all(s, "Bearer [REDACTED]").into_owned()
}

async fn simple_bearer_status(
    url: &str,
    field_label: &str,
    secret: &str,
    empty_reason: &str,
    vendor_label: &str,
    m401: &str,
    m403: &str,
    m429: &str,
    net_msg: &str,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    if secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: empty_reason.to_string(),
        };
    }
    let secret = match check_header_credential(field_label, secret) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {secret}");
    match send_probe_http(
        url,
        "GET",
        hdrs(&[("Authorization", &auth), ("Accept", "application/json")]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: map_std_status(vendor_label, status, m401, m403, m429),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                net_msg.to_string()
            } else {
                format!(
                    "{vendor_label} test failed: {}",
                    redact_secret_value(&msg, secret)
                )
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

async fn bearer_redact_body(
    url: &str,
    field_label: &str,
    auth_header_name: &str,
    secret: &str,
    headers: &[(&str, &str)],
    empty_reason: &str,
    vendor_label: &str,
    redact_fn: fn(&str) -> String,
    rules: &[(&[&str], &str)],
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    if secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: empty_reason.to_string(),
        };
    }
    let secret = match check_header_credential(field_label, secret) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {secret}");
    let mut h = hdrs(headers);
    h.insert(auth_header_name.to_string(), auth.clone());
    match send_probe_http(url, "GET", h, None, cred_hdr(auth_header_name, &auth), rt).await {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, body)) => {
            let text = String::from_utf8_lossy(&body);
            let scrubbed = redact_secret_value(&text, secret);
            let safe = redact_fn(&truncate_chars(&scrubbed, 200));
            let msg = format!("HTTP {status} : {safe}");
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body(vendor_label, &redact_fn(&msg), rules),
            }
        }
        Err(msg) => {
            let scrubbed = redact_fn(&redact_secret_value(&msg, secret));
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body(vendor_label, &scrubbed, rules),
            }
        }
    }
}

pub(crate) async fn test_bitly(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    simple_bearer_status(
        "https://api-ssl.bitly.com/v4/user",
        "access token",
        str_field(fields, "apiKey"),
        "Access token is required",
        "Bitly",
        "Authentication failed — verify your Bitly access token",
        "Access denied — the access token may lack required permissions",
        "Rate-limited by Bitly — retry shortly",
        "Unable to reach Bitly — check your network connection",
        rt,
    )
    .await
}

pub(crate) async fn test_clearbit(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    simple_bearer_status(
        "https://company.clearbit.com/v2/companies/find?domain=clearbit.com",
        "API key",
        str_field(fields, "apiKey"),
        "API key is required",
        "Clearbit",
        "Authentication failed — verify your Clearbit API key",
        "Access denied — the API key may lack required permissions",
        "Rate-limited by Clearbit — retry shortly",
        "Unable to reach Clearbit — check your network connection",
        rt,
    )
    .await
}

pub(crate) async fn test_cohere(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    bearer_redact_body(
        "https://api.cohere.com/v1/models",
        "API key",
        "authorization",
        str_field(fields, "apiKey"),
        &[],
        "API key is required",
        "Cohere",
        redact_cohere_key,
        &[
            (
                &["http 401", "unauthorized"],
                "Authentication failed — verify your Cohere API key",
            ),
            (
                &["http 403", "forbidden"],
                "API key lacks permission for this resource",
            ),
            (
                &["http 429", "rate limit"],
                "Rate-limited by Cohere — retry shortly",
            ),
            (
                &[
                    "getaddrinfo enotfound",
                    "econnrefused",
                    "etimedout",
                    "fetch failed",
                    "network",
                ],
                "Unable to reach Cohere — check network",
            ),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_constantcontact(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    simple_bearer_status(
        "https://api.cc.email/v3/account/summary",
        "access token",
        str_field(fields, "apiKey"),
        "Access token is required",
        "Constant Contact",
        "Authentication failed — verify your Constant Contact access token",
        "Access denied — the access token may lack required permissions",
        "Rate-limited by Constant Contact — retry shortly",
        "Unable to reach Constant Contact — check your network connection",
        rt,
    )
    .await
}

pub(crate) async fn test_contentful(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "accessToken");
    let space_id = str_field(fields, "spaceId");
    if token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required".to_string(),
        };
    }
    if space_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Space ID is required".to_string(),
        };
    }
    let seg = match assert_path_segment("spaceId", space_id) {
        Ok(s) => s,
        Err(msg) => {
            return ProbeAdapterResult::Fail {
                reason: format!("Contentful test failed: {msg}"),
            };
        }
    };
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {token}");
    let url = format!("https://cdn.contentful.com/spaces/{seg}");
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
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: match status {
                401 => "Authentication failed — verify your Contentful access token".to_string(),
                403 => "Access denied — the access token may lack required permissions".to_string(),
                404 => "Space not found — verify your Space ID".to_string(),
                429 => "Rate-limited by Contentful — retry shortly".to_string(),
                _ => format!("Contentful test failed: HTTP {status}"),
            },
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Contentful — check your network connection".to_string()
            } else {
                format!(
                    "Contentful test failed: {}",
                    redact_secret_value(&msg, token)
                )
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_drift(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "accessToken");
    if token.trim().len() < 10 {
        return ProbeAdapterResult::Fail {
            reason: "Access token appears too short — verify you copied the complete token from Drift developer settings.".to_string(),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {token}");
    match send_probe_http(
        "https://driftapi.com/users/list",
        "GET",
        hdrs(&[("Authorization", &auth), ("Accept", "application/json")]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, body)) => {
            let reason = match status {
                401 => "Authentication failed — verify your Drift API token".to_string(),
                403 => "Access denied — the token may lack required permissions".to_string(),
                404 => "Endpoint not found — verify the Drift API is accessible".to_string(),
                429 => "Rate-limited by Drift — retry shortly".to_string(),
                500.. => "Drift API server error — retry shortly".to_string(),
                _ => {
                    let body_suffix = match serde_json::from_slice::<Value>(&body) {
                        Ok(v) if !v.is_null() => {
                            let s = serde_json::to_string(&v).unwrap_or_default();
                            format!(" ({})", redact_drift_key(&s))
                        }
                        _ => String::new(),
                    };
                    format!("Drift connection test failed with HTTP {status}{body_suffix}")
                }
            };
            ProbeAdapterResult::Fail { reason }
        }
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Drift — check your network connection".to_string()
            } else {
                format!(
                    "Drift connection test failed: {}",
                    redact_drift_key(&redact_secret_value(&msg, token))
                )
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_eventbrite(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    bearer_redact_body(
        "https://www.eventbriteapi.com/v3/users/me/",
        "access token",
        "Authorization",
        str_field(fields, "accessToken"),
        &[("Accept", "application/json")],
        "Authentication failed — verify your Eventbrite private token",
        "Eventbrite",
        redact_eventbrite_key,
        &[
            (
                &[
                    "http 401",
                    "unauthorized",
                    "invalid credentials",
                    "no_auth",
                ],
                "Authentication failed — verify your Eventbrite private token",
            ),
            (
                &["http 403", "forbidden"],
                "Token lacks permission for this resource",
            ),
            (
                &["http 429", "rate limit"],
                "Rate-limited by Eventbrite — retry shortly",
            ),
            (
                &[
                    "getaddrinfo enotfound",
                    "econnrefused",
                    "etimedout",
                    "fetch failed",
                    "network",
                ],
                "Unable to reach Eventbrite — check network connectivity",
            ),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_formstack(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    simple_bearer_status(
        "https://www.formstack.com/api/v2/form.json?per_page=1",
        "access token",
        str_field(fields, "apiKey"),
        "Access token is required",
        "Formstack",
        "Authentication failed — verify your Formstack access token",
        "Access denied — the token may lack required permissions",
        "Rate-limited by Formstack — retry shortly",
        "Unable to reach Formstack — check your network connection",
        rt,
    )
    .await
}

pub(crate) async fn test_front(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    simple_bearer_status(
        "https://api2.frontapp.com/me",
        "API token",
        str_field(fields, "apiKey"),
        "API token is required",
        "Front",
        "Authentication failed — verify your Front API token",
        "Access denied — the API token may lack required permissions",
        "Rate-limited by Front — retry shortly",
        "Unable to reach Front — check your network connection",
        rt,
    )
    .await
}

pub(crate) async fn test_greenhouse(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    let user_id = str_field(fields, "userId");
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
    let rules: &[(&[&str], &str)] = &[
        (
            &["http 400", "http 401"],
            "Authentication failed — verify the Client ID, the Client Secret and the User ID of your Harvest V3 (OAuth) credential",
        ),
        (
            &["http 403"],
            "The credential works, but may read neither candidates nor jobs nor applications. Give it the scopes for the steps you use, and use a Greenhouse user who is a Site Admin",
        ),
        (
            &["http 429"],
            "Rate-limited by Greenhouse — retry shortly",
        ),
        (
            &[
                "getaddrinfo enotfound",
                "econnrefused",
                "etimedout",
                "fetch failed",
                "network",
            ],
            "Unable to reach Greenhouse — check network connectivity",
        ),
    ];

    let basic = format!(
        "Basic {}",
        base64_encode(format!("{client_id}:{client_secret}").as_bytes())
    );
    let mut pairs = vec![("grant_type", "client_credentials")];
    if !user_id.is_empty() {
        pairs.push(("sub", user_id));
    }
    let body = Bytes::from(form_encode(&pairs));
    let minted = match send_probe_http(
        "https://auth.greenhouse.io/token",
        "POST",
        hdrs(&[
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ]),
        Some(body),
        cred_hdr("Authorization", &basic),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => b,
        Ok((status, _)) => {
            let msg = format!("HTTP {status} ");
            return ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Greenhouse", &redact_greenhouse_key(&msg), rules),
            };
        }
        Err(msg) => {
            let safe = redact_greenhouse_key(&redact_secret_value(&msg, client_secret));
            return ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Greenhouse", &safe, rules),
            };
        }
    };

    let token = serde_json::from_slice::<Value>(&minted)
        .ok()
        .and_then(|v| v.get("access_token").and_then(Value::as_str).map(str::to_string))
        .filter(|s| !s.is_empty());
    let Some(token) = token else {
        return ProbeAdapterResult::Fail {
            reason: "Greenhouse returned no access token".to_string(),
        };
    };

    let bearer = format!("Bearer {token}");
    let mut last_status = 403u16;
    for list in ["candidates", "jobs", "applications"] {
        let url = format!("https://harvest.greenhouse.io/v3/{list}?per_page=1");
        match send_probe_http(
            &url,
            "GET",
            hdrs(&[("Authorization", &bearer), ("Accept", "application/json")]),
            None,
            cred_hdr("Authorization", &bearer),
            rt,
        )
        .await
        {
            Ok((200..=299, _)) => return ProbeAdapterResult::Ok,
            Ok((403, _)) => {
                last_status = 403;
                continue;
            }
            Ok((status, _)) => {
                let msg = format!("HTTP {status} ");
                return ProbeAdapterResult::Fail {
                    reason: map_std_err_with_body(
                        "Greenhouse",
                        &redact_greenhouse_key(&msg),
                        rules,
                    ),
                };
            }
            Err(msg) => {
                let safe = redact_greenhouse_key(&redact_secret_value(&msg, &token));
                return ProbeAdapterResult::Fail {
                    reason: map_std_err_with_body("Greenhouse", &safe, rules),
                };
            }
        }
    }
    let msg = format!("HTTP {last_status} ");
    ProbeAdapterResult::Fail {
        reason: map_std_err_with_body("Greenhouse", &redact_greenhouse_key(&msg), rules),
    }
}

pub(crate) async fn test_helpscout(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let app_id = str_field(fields, "appId");
    let app_secret = str_field(fields, "appSecret");
    if app_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "App ID is required".to_string(),
        };
    }
    if app_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "App Secret is required".to_string(),
        };
    }
    let body = Bytes::from(form_encode(&[
        ("grant_type", "client_credentials"),
        ("client_id", app_id),
        ("client_secret", app_secret),
    ]));
    match send_probe_http(
        "https://api.helpscout.net/v2/oauth2/token",
        "POST",
        hdrs(&[
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ]),
        Some(body),
        std::collections::HashMap::new(),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            let has_token = serde_json::from_slice::<Value>(&b)
                .ok()
                .and_then(|v| v.get("access_token").and_then(Value::as_str).map(str::to_string))
                .is_some_and(|s| !s.is_empty());
            if has_token {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Help Scout returned no access token".to_string(),
                }
            }
        }
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: match status {
                400 | 401 => "Authentication failed — verify the App ID and the App Secret of your Help Scout app".to_string(),
                403 => "Access denied — the Help Scout user of the app may lack required permissions".to_string(),
                429 => "Rate-limited by Help Scout — retry shortly".to_string(),
                _ => format!("Help Scout test failed: HTTP {status}"),
            },
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Help Scout — check your network connection".to_string()
            } else {
                format!(
                    "Help Scout test failed: {}",
                    redact_secret_value(&msg, app_secret)
                )
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_huggingface(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    bearer_redact_body(
        "https://huggingface.co/api/whoami-v2",
        "API token",
        "Authorization",
        str_field(fields, "apiKey"),
        &[("Accept", "application/json")],
        "API Token is required",
        "Hugging Face",
        redact_hf_key,
        &[
            (
                &["http 401", "unauthorized"],
                "Authentication failed — verify your Hugging Face API token",
            ),
            (
                &["http 403", "forbidden"],
                "API token lacks the \"Inference Providers\" permission",
            ),
            (
                &["http 429", "rate limit"],
                "Rate-limited by Hugging Face — retry shortly",
            ),
            (
                &[
                    "getaddrinfo enotfound",
                    "econnrefused",
                    "etimedout",
                    "fetch failed",
                    "network",
                ],
                "Unable to reach Hugging Face — check network",
            ),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_hunter(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "API key is required".to_string(),
        };
    }
    let api_key = match check_header_credential("API key", api_key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {api_key}");
    match send_probe_http(
        "https://api.hunter.io/v2/account",
        "GET",
        hdrs(&[("Accept", "application/json"), ("Authorization", &auth)]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: match status {
                401 => "Authentication failed — verify your Hunter API key".to_string(),
                403 | 429 => "Rate-limited by Hunter — retry shortly".to_string(),
                _ => redact_hunter_key(&format!("Hunter test failed: HTTP {status}")),
            },
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Hunter — check your network connection".to_string()
            } else {
                redact_hunter_key(&format!(
                    "Hunter test failed: {}",
                    redact_secret_value(&msg, api_key)
                ))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_launchdarkly(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "API access token is required".to_string(),
        };
    }
    let api_key = match check_header_credential("API access token", api_key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match send_probe_http(
        "https://app.launchdarkly.com/api/v2/projects",
        "GET",
        hdrs(&[("Authorization", api_key), ("Accept", "application/json")]),
        None,
        cred_hdr("Authorization", api_key),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: map_std_status(
                "LaunchDarkly",
                status,
                "Authentication failed — verify your LaunchDarkly API access token",
                "Access denied — the API access token may lack required permissions",
                "Rate-limited by LaunchDarkly — retry shortly",
            ),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach LaunchDarkly — check your network connection".to_string()
            } else {
                format!(
                    "LaunchDarkly test failed: {}",
                    redact_launchdarkly_key(&redact_secret_value(&msg, api_key))
                )
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_outreach(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    bearer_redact_body(
        "https://api.outreach.io/api/v2/prospects?page[size]=1",
        "access token",
        "Authorization",
        str_field(fields, "accessToken"),
        &[
            ("Content-Type", "application/vnd.api+json"),
            ("Accept", "application/vnd.api+json"),
        ],
        "Authentication failed — verify your Outreach API access token",
        "Outreach",
        redact_outreach_key,
        &[
            (
                &["http 401", "unauthorized", "invalid credentials"],
                "Authentication failed — verify your Outreach API access token",
            ),
            (
                &["http 403", "forbidden"],
                "API token lacks permission for this resource",
            ),
            (
                &["http 429", "rate limit"],
                "Rate-limited by Outreach — retry shortly",
            ),
            (
                &[
                    "getaddrinfo enotfound",
                    "econnrefused",
                    "etimedout",
                    "fetch failed",
                    "network",
                ],
                "Unable to reach Outreach — check network connectivity",
            ),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_salesloft(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    bearer_redact_body(
        "https://api.salesloft.com/v2/me.json",
        "API key",
        "Authorization",
        str_field(fields, "apiKey"),
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ],
        "Authentication failed — verify your SalesLoft API key",
        "SalesLoft",
        redact_salesloft_key,
        &[
            (
                &["http 401", "unauthorized", "invalid credentials"],
                "Authentication failed — verify your SalesLoft API key",
            ),
            (
                &["http 403", "forbidden"],
                "API key lacks permission for this resource",
            ),
            (
                &["http 429", "rate limit"],
                "Rate-limited by SalesLoft — retry shortly",
            ),
            (
                &[
                    "getaddrinfo enotfound",
                    "econnrefused",
                    "etimedout",
                    "fetch failed",
                    "network",
                ],
                "Unable to reach SalesLoft — check network connectivity",
            ),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_surveymonkey(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "accessToken");
    if token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required".to_string(),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {token}");
    match send_probe_http(
        "https://api.surveymonkey.com/v3/users/me",
        "GET",
        hdrs(&[("Authorization", &auth), ("Accept", "application/json")]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: match status {
                401 => "Authentication failed — verify your access token".to_string(),
                403 => "Access denied — the access token may lack required permissions".to_string(),
                404 => "Resource not found — verify your SurveyMonkey account configuration"
                    .to_string(),
                429 => "Rate-limited by SurveyMonkey — retry shortly".to_string(),
                _ => redact_surveymonkey_key(&format!("SurveyMonkey test failed: HTTP {status}")),
            },
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach SurveyMonkey — check your network connection".to_string()
            } else {
                format!(
                    "SurveyMonkey test failed: {}",
                    redact_surveymonkey_key(&redact_secret_value(&msg, token))
                )
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_yotpo(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let app_key = str_field(fields, "appKey");
    let secret_key = str_field(fields, "secretKey");
    if app_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "App Key is required".to_string(),
        };
    }
    if secret_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Secret Key is required".to_string(),
        };
    }
    let body = serde_json::to_vec(&json!({
        "client_id": app_key,
        "client_secret": secret_key,
        "grant_type": "client_credentials",
    }))
    .unwrap_or_default();
    match send_probe_http(
        "https://api.yotpo.com/oauth/token",
        "POST",
        hdrs(&[
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ]),
        Some(Bytes::from(body)),
        std::collections::HashMap::new(),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            let Ok(parsed) = serde_json::from_slice::<Value>(&b) else {
                return ProbeAdapterResult::Fail {
                    reason: "Yotpo returned an unexpected response format".to_string(),
                };
            };
            let has_token = parsed
                .get("access_token")
                .is_some_and(Value::is_string);
            if has_token {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Yotpo token exchange succeeded but no access_token was returned"
                        .to_string(),
                }
            }
        }
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: map_std_status(
                "Yotpo credential",
                status,
                "Authentication failed — verify your Yotpo App Key and Secret Key",
                "Access denied — the credentials may lack required permissions",
                "Rate-limited by Yotpo — retry shortly",
            ),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Yotpo — check your network connection".to_string()
            } else {
                format!(
                    "Yotpo credential test failed: {}",
                    redact_secret_value(&msg, secret_key)
                )
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}
