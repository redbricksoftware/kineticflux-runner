//! Credential-test (`probe`) adapters for G6b vendors (11):
//! `auth0`, `canvas`, `docusign`, `gitlab`, `magento`, `mailchimp`, `okta`,
//! `shopify`, `shopware`, `splunk`, `workable`.

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};
use url::Url;

use crate::probe_adapters::{
    assert_connector_subdomain, check_header_credential, cred_hdr, hdrs, is_network_err,
    map_std_err_with_body, percent_encode_segment, redact_bearer, redact_secret_value,
    send_probe_http, status_reason_phrase, str_field, ProbeAdapterResult, ProbeAdapterRuntime,
};

pub(crate) fn is_bare_hostname(value: &str) -> bool {
    let re = Regex::new(
        r"(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?$",
    )
    .expect("valid regex");
    let host_part = value.split(':').next().unwrap_or(value);
    host_part.len() <= 253 && re.is_match(value)
}

pub(crate) fn okta_bare_host(raw: &str) -> String {
    let mut domain = raw.trim().strip_suffix('/').unwrap_or(raw.trim()).to_string();
    let lower_d = domain.to_ascii_lowercase();
    if !(lower_d.starts_with("https://") || lower_d.starts_with("http://")) {
        domain = format!("https://{domain}");
    }
    domain
        .strip_prefix("https://")
        .or_else(|| domain.strip_prefix("HTTPS://"))
        .or_else(|| domain.strip_prefix("http://"))
        .or_else(|| domain.strip_prefix("HTTP://"))
        .unwrap_or(&domain)
        .to_string()
}

fn assert_hostname(vendor: &str, label: &str, value: &str) -> Result<(), String> {
    if is_bare_hostname(value) {
        Ok(())
    } else {
        let _ = vendor;
        Err(format!(
            "Invalid {label}: expected a bare hostname (letters, digits, hyphens, dots — no scheme, path, query, or userinfo), got: {}",
            serde_json::to_string(value).unwrap_or_default()
        ))
    }
}

fn has_bad_url_parts(raw: &str) -> bool {
    let Ok(u) = Url::parse(raw) else {
        return true;
    };
    if !u.username().is_empty() || u.password().is_some() {
        return true;
    }
    let path = u.path();
    path.contains("/../") || path.ends_with("/..") || raw.contains("/../") || raw.ends_with("/..")
}

fn strip_trailing_slashes_unless_root(s: &str) -> String {
    let s = s.trim_end_matches(['\t', '\n', '\r']);
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'/' {
        if end >= 2 && bytes[end - 2] == b'/' {
            return s.to_string();
        }
        end -= 1;
    }
    s.get(..end).unwrap_or(s).to_string()
}

pub(crate) async fn test_auth0(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let domain = str_field(fields, "domain");
    let token = str_field(fields, "accessToken");
    if token.is_empty() || domain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Auth0 Management API Token".to_string(),
        };
    }
    if let Err(e) = assert_hostname("auth0", "domain", domain) {
        return ProbeAdapterResult::Fail {
            reason: format!("Auth0 test failed: {e}"),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {token}");
    let url = format!("https://{domain}/api/v2/clients?per_page=1");
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "invalid token"], "Authentication failed — verify your Auth0 Management API Token"),
        (&["http 403", "forbidden"], "Token lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by Auth0 — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Auth0 — check network and domain"),
    ];
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[("Authorization", &auth), ("Content-Type", "application/json")]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((s, _)) => {
            let txt = format!("HTTP {s} {}", status_reason_phrase(s)).trim_end().to_string();
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Auth0", &txt, rules),
            }
        }
        Err(m) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Auth0", &redact_bearer(&redact_secret_value(&m, token)), rules),
        },
    }
}

pub(crate) async fn test_canvas(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "accessToken");
    let domain = str_field(fields, "domain");
    if token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required".to_string(),
        };
    }
    if domain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Domain is required".to_string(),
        };
    }
    if let Err(e) = assert_hostname("canvas", "domain", domain) {
        return ProbeAdapterResult::Fail {
            reason: format!("Canvas LMS test failed: {e}"),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {token}");
    let url = format!("https://{domain}/api/v1/users/self");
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
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Canvas access token".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the access token may lack required permissions".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Canvas — retry shortly".to_string(),
        },
        Ok((s, _)) => ProbeAdapterResult::Fail {
            reason: format!("Canvas LMS test failed: HTTP {s}"),
        },
        Err(m) => {
            let reason = if is_network_err(&m.to_ascii_lowercase()) {
                "Unable to reach Canvas — check your domain and network connection".to_string()
            } else {
                format!("Canvas LMS test failed: {}", redact_bearer(&redact_secret_value(&m, token)))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_docusign(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "accessToken");
    let account_id = str_field(fields, "accountId");
    let base_url = str_field(fields, "baseUrl");
    if token.is_empty() || account_id.is_empty() || base_url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token, account ID, and base URL are all required".to_string(),
        };
    }
    let Ok(parsed) = Url::parse(base_url) else {
        return ProbeAdapterResult::Fail {
            reason: "Base URL is not a valid URL".to_string(),
        };
    };
    if parsed.scheme() != "https" {
        return ProbeAdapterResult::Fail {
            reason: "Base URL must use HTTPS".to_string(),
        };
    }
    if has_bad_url_parts(base_url) {
        return ProbeAdapterResult::Fail {
            reason: "Base URL is not a valid URL".to_string(),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let clean_base = base_url
        .trim_end_matches(['\t', '\n', '\r'])
        .strip_suffix('/')
        .unwrap_or_else(|| base_url.trim_end_matches(['\t', '\n', '\r']));
    let url = format!("{clean_base}/v2.1/accounts/{}", percent_encode_segment(account_id));
    let auth = format!("Bearer {token}");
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
        Ok((200..=299, body)) => {
            if serde_json::from_slice::<Value>(&body).is_ok_and(|v| v.is_object()) {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Shopify test failed: The answer of Shopify could not be read: it is not what Shopify documents. Something between the runner and Shopify may have changed the answer.".to_string(),
                }
            }
        }
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your access token".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the token may lack required permissions".to_string(),
        },
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Account not found — verify the account ID and base URL".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by DocuSign — retry shortly".to_string(),
        },
        Ok((s, _)) => ProbeAdapterResult::Fail {
            reason: format!("DocuSign test failed: DocuSign API error: HTTP {s}"),
        },
        Err(m) => {
            let low = m.to_ascii_lowercase();
            let reason = if is_network_err(&low) {
                "Unable to reach DocuSign — check your base URL and network".to_string()
            } else {
                format!("DocuSign test failed: {}", redact_bearer(&redact_secret_value(&m, token)))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_gitlab(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "accessToken");
    if token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your GitLab Personal Access Token".to_string(),
        };
    }
    let raw_base = fields
        .get("baseUrl")
        .and_then(Value::as_str)
        .unwrap_or("https://gitlab.com");
    if has_bad_url_parts(raw_base) {
        return ProbeAdapterResult::Fail {
            reason: "baseUrl is not a valid URL".to_string(),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let base = raw_base
        .trim_end_matches(['\t', '\n', '\r'])
        .strip_suffix('/')
        .unwrap_or_else(|| raw_base.trim_end_matches(['\t', '\n', '\r']));
    let url = format!("{base}/api/v4/user");
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "invalid token"], "Authentication failed — verify your GitLab Personal Access Token"),
        (&["http 403", "forbidden"], "Token lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by GitLab — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach GitLab — check network and GitLab URL"),
    ];
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[("PRIVATE-TOKEN", token), ("Content-Type", "application/json")]),
        None,
        cred_hdr("PRIVATE-TOKEN", token),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((s, _)) => {
            let txt = format!("HTTP {s} {}", status_reason_phrase(s)).trim_end().to_string();
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("GitLab", &txt, rules),
            }
        }
        Err(m) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("GitLab", &redact_secret_value(&m, token), rules),
        },
    }
}

pub(crate) async fn test_magento(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "accessToken");
    let domain = str_field(fields, "domain");
    if token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required".to_string(),
        };
    }
    if domain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Store domain is required".to_string(),
        };
    }
    if assert_hostname("magento", "domain", domain).is_err() {
        return ProbeAdapterResult::Fail {
            reason: "Connection target is not a public host — loopback, private, link-local, and metadata addresses are blocked.".to_string(),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {token}");
    let url = format!("https://{domain}/rest/V1/store/storeConfigs");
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
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Magento access token".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the access token may lack required permissions".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Magento — retry shortly".to_string(),
        },
        Ok((s, _)) => ProbeAdapterResult::Fail {
            reason: format!("Magento test failed: HTTP {s}"),
        },
        Err(m) => {
            let reason = if is_network_err(&m.to_ascii_lowercase()) {
                "Unable to reach Magento store — check your domain and network connection".to_string()
            } else {
                format!("Magento test failed: {}", redact_bearer(&redact_secret_value(&m, token)))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_mailchimp(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Mailchimp API key".to_string(),
        };
    }
    let dc = key.split('-').next_back().unwrap_or("");
    if dc.is_empty() || dc == key {
        return ProbeAdapterResult::Fail {
            reason: "Invalid API key format — key should end with -dc (e.g. abc123-us21)".to_string(),
        };
    }
    if assert_connector_subdomain(dc, "datacenter (API key suffix)").is_err() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Mailchimp API key".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {key}");
    let url = format!("https://{dc}.api.mailchimp.com/3.0/ping");
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "apikey", "api key"], "Authentication failed — verify your Mailchimp API key"),
        (&["http 403", "forbidden"], "API key lacks permission for this resource"),
        (&["http 429", "too many requests"], "Rate-limited by Mailchimp — retry shortly"),
        (&["invalid datacenter", "enotfound"], "Invalid API key format — key should end with -dc (e.g. abc123-us21)"),
        (&["econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Mailchimp — check network"),
    ];
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[("Authorization", &auth), ("Content-Type", "application/json")]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((s, _)) => {
            let txt = format!("HTTP {s} {}", status_reason_phrase(s)).trim_end().to_string();
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Mailchimp", &txt, rules),
            }
        }
        Err(m) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Mailchimp", &redact_bearer(&redact_secret_value(&m, key)), rules),
        },
    }
}

pub(crate) async fn test_okta(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    let raw_domain = str_field(fields, "domain");
    if key.is_empty() || raw_domain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Okta API token".to_string(),
        };
    }
    let mut domain = raw_domain.trim().strip_suffix('/').unwrap_or(raw_domain.trim()).to_string();
    let lower_d = domain.to_ascii_lowercase();
    if !(lower_d.starts_with("https://") || lower_d.starts_with("http://")) {
        domain = format!("https://{domain}");
    }
    let bare = domain
        .strip_prefix("https://")
        .or_else(|| domain.strip_prefix("HTTPS://"))
        .or_else(|| domain.strip_prefix("http://"))
        .or_else(|| domain.strip_prefix("HTTP://"))
        .unwrap_or(&domain);
    if let Err(e) = assert_hostname("okta", "domain", bare) {
        return ProbeAdapterResult::Fail {
            reason: format!("Okta test failed: {e}"),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let url = format!("{domain}/api/v1/users/me");
    let auth = format!("SSWS {key}");
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "invalid_token", "unauthorized"], "Authentication failed — verify your Okta API token"),
        (&["http 403", "forbidden"], "API token lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by Okta — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Okta — check network and domain"),
    ];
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
        Ok((s, _)) => {
            let txt = format!("HTTP {s} {}", status_reason_phrase(s)).trim_end().to_string();
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Okta", &txt, rules),
            }
        }
        Err(m) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Okta", &redact_secret_value(&m, key), rules),
        },
    }
}

pub(crate) async fn test_shopify(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let shop = str_field(fields, "shop");
    let token = str_field(fields, "accessToken");
    let re_shop = Regex::new(r"^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\.myshopify\.com$").expect("valid regex");
    if shop.is_empty() || !re_shop.is_match(shop) {
        return ProbeAdapterResult::Fail {
            reason: "Invalid shop domain — must be a *.myshopify.com domain (e.g. my-store.myshopify.com)".to_string(),
        };
    }
    if token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required".to_string(),
        };
    }
    let ver = fields
        .get("apiVersion")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("2025-10");
    let re_plain = Regex::new(r"^[A-Za-z0-9._:-]+$").expect("valid regex");
    if !re_plain.is_match(ver) || ver == "." || ver == ".." {
        return ProbeAdapterResult::Fail {
            reason: "Shopify test failed: Invalid apiVersion: only letters, digits, and any of . _ : - are allowed".to_string(),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let url = format!("https://{shop}/admin/api/{ver}/shop.json");
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[
            ("Accept", "application/json"),
            ("Content-Type", "application/json"),
            ("X-Shopify-Access-Token", token),
        ]),
        None,
        cred_hdr("X-Shopify-Access-Token", token),
        rt,
    )
    .await
    {
        Ok((200..=299, body)) => {
            if serde_json::from_slice::<Value>(&body).is_ok_and(|v| v.is_object()) {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Shopify test failed: The answer of Shopify could not be read: it is not what Shopify documents. Something between the runner and Shopify may have changed the answer.".to_string(),
                }
            }
        }
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your access token".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the access token may lack required permissions".to_string(),
        },
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Shop not found — verify the shop domain".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Shopify — retry shortly".to_string(),
        },
        Ok((s, _)) => {
            let txt = status_reason_phrase(s);
            let txt = if txt.is_empty() { format!("HTTP {s}") } else { txt.to_string() };
            ProbeAdapterResult::Fail {
                reason: format!("Shopify test failed: {txt}"),
            }
        }
        Err(m) => {
            let reason = if is_network_err(&m.to_ascii_lowercase()) {
                "Unable to reach Shopify — check your shop domain and network".to_string()
            } else {
                format!("Shopify test failed: {}", redact_secret_value(&m, token))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_shopware(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let access_key = str_field(fields, "accessKey");
    let secret_key = str_field(fields, "secretKey");
    let base_url = str_field(fields, "baseUrl");
    if access_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access Key ID is required".to_string(),
        };
    }
    if secret_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Secret Access Key is required".to_string(),
        };
    }
    if base_url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Store URL is required".to_string(),
        };
    }
    if has_bad_url_parts(base_url) {
        return ProbeAdapterResult::Fail {
            reason: "baseUrl is not a valid URL".to_string(),
        };
    }
    let normalised = strip_trailing_slashes_unless_root(base_url);
    let url = format!("{normalised}/api/oauth/token");
    let body = serde_json::to_vec(&json!({
        "grant_type": "client_credentials",
        "client_id": access_key,
        "client_secret": secret_key,
    }))
    .unwrap_or_default();
    match send_probe_http(
        &url,
        "POST",
        hdrs(&[("Accept", "application/json"), ("Content-Type", "application/json")]),
        Some(Bytes::from(body)),
        std::collections::HashMap::new(),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            let has_tok = serde_json::from_slice::<Value>(&b)
                .ok()
                .and_then(|v| v.get("access_token").and_then(Value::as_str).map(|s| !s.is_empty()))
                .unwrap_or(false);
            if has_tok {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Shopware returned no access token — check your Store URL".to_string(),
                }
            }
        }
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify the Access Key ID and the Secret Access Key of your Shopware integration".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the integration may lack required permissions".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Shopware — retry shortly".to_string(),
        },
        Ok((s, _)) => {
            let txt = format!("HTTP {s} {}", status_reason_phrase(s)).trim_end().to_string();
            ProbeAdapterResult::Fail {
                reason: format!("Shopware test failed: {txt}"),
            }
        }
        Err(m) => {
            let reason = if is_network_err(&m.to_ascii_lowercase()) {
                "Unable to reach Shopware — check your Store URL and network connection".to_string()
            } else {
                format!("Shopware test failed: {}", redact_secret_value(&m, secret_key))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_splunk(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "token");
    let base_url = str_field(fields, "baseUrl");
    if token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Bearer token is required".to_string(),
        };
    }
    if base_url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Base URL is required".to_string(),
        };
    }
    if has_bad_url_parts(base_url) {
        return ProbeAdapterResult::Fail {
            reason: "baseUrl is not a valid URL".to_string(),
        };
    }
    let token = match check_header_credential("token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let base = base_url
        .trim_end_matches(['\t', '\n', '\r'])
        .strip_suffix('/')
        .unwrap_or_else(|| base_url.trim_end_matches(['\t', '\n', '\r']));
    let url = format!("{base}/services/authentication/current-context?output_mode=json");
    let auth = format!("Bearer {token}");
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "invalid token", "authentication failed"], "Authentication failed — verify your Splunk token"),
        (&["http 403", "forbidden"], "Access denied — the token may lack required permissions"),
        (&["http 429", "rate limit", "too many requests"], "Rate-limited by Splunk — retry shortly"),
        (&["econnrefused", "enotfound", "etimedout"], "Unable to reach Splunk — check your Base URL and network connection"),
        (&["cert", "ssl", "tls"], "TLS/SSL error — if using a self-signed certificate, configure NODE_EXTRA_CA_CERTS"),
    ];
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
        Ok((s, _)) => {
            let txt = format!("HTTP {s} {}", status_reason_phrase(s)).trim_end().to_string();
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Splunk", &txt, rules),
            }
        }
        Err(m) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Splunk", &redact_bearer(&redact_secret_value(&m, token)), rules),
        },
    }
}

pub(crate) async fn test_workable(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    let subdomain = str_field(fields, "subdomain");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required".to_string(),
        };
    }
    if subdomain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Subdomain is required".to_string(),
        };
    }
    if let Err(e) = assert_connector_subdomain(subdomain, "subdomain") {
        return ProbeAdapterResult::Fail {
            reason: format!("Workable test failed: {e}"),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {key}");
    let url = format!("https://{subdomain}.workable.com/spi/v3/jobs?limit=1");
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "invalid", "unauthenticated"], "Authentication failed — verify your Workable access token"),
        (&["http 403", "forbidden"], "Access denied — the access token may lack required permissions"),
        (&["http 404", "not found"], "Subdomain not found — verify your Workable subdomain"),
        (&["http 429", "rate limit", "too many requests"], "Rate-limited by Workable — retry shortly"),
        (&["econnrefused", "enotfound", "etimedout"], "Unable to reach Workable — check your network connection and subdomain"),
    ];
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
        Ok((s, _)) => {
            let txt = format!("HTTP {s} {}", status_reason_phrase(s)).trim_end().to_string();
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Workable", &txt, rules),
            }
        }
        Err(m) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Workable", &redact_bearer(&redact_secret_value(&m, key)), rules),
        },
    }
}
