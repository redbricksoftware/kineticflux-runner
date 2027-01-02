//! Credential-test (`probe`) adapters for G6a vendors (10):
//! `chargebee`, `connectwise`, `elasticsearch`, `freshdesk`, `freshservice`,
//! `maxio`, `servicenow`, `woocommerce`, `wufoo`, `zendesk`.

use regex::Regex;
use serde_json::{Map, Value};

use crate::probe_adapters::{
    assert_connector_subdomain, base64_encode, check_header_credential, cred_hdr, hdrs,
    is_network_err, is_valid_subdomain_lc, map_std_err_with_body, redact_secret_value,
    send_probe_http, str_field, truncate_chars, ProbeAdapterResult, ProbeAdapterRuntime,
};

fn redact_basic_auth(s: &str, marker: &str, json_keys: &[&str]) -> String {
    let re_basic = Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").expect("valid regex");
    let s = re_basic.replace_all(s, format!("Basic {marker}"));
    let re_hdr = Regex::new(r"(?i)(Authorization:\s*)\S+").expect("valid regex");
    let mut out = re_hdr.replace_all(&s, format!("$1{marker}")).into_owned();
    for k in json_keys {
        let re_key =
            Regex::new(&format!(r#""{}"\s*:\s*"[^"]*""#, regex::escape(k))).expect("valid regex");
        out = re_key
            .replace_all(&out, format!(r#""{k}": "{marker}""#))
            .into_owned();
    }
    out
}

fn redact_auth_header_basic(s: &str, marker: &str, json_keys: &[&str]) -> String {
    let re_hdr =
        Regex::new(r"(?i)Authorization:\s*Basic\s+[A-Za-z0-9+/=]+").expect("valid regex");
    let mut out = re_hdr
        .replace_all(s, format!("Authorization: Basic {marker}"))
        .into_owned();
    for k in json_keys {
        let re_key =
            Regex::new(&format!(r#""{}"\s*:\s*"[^"]*""#, regex::escape(k))).expect("valid regex");
        out = re_key
            .replace_all(&out, format!(r#""{k}": "{marker}""#))
            .into_owned();
    }
    out
}

fn redact_chargebee_key(s: &str) -> String {
    redact_basic_auth(s, "[REDACTED]", &["apiKey"])
}

fn redact_freshdesk_key(s: &str) -> String {
    let s = redact_basic_auth(s, "[REDACTED]", &["apiKey"]);
    let re_bearer = Regex::new(r"Bearer\s+\S+").expect("valid regex");
    re_bearer.replace_all(&s, "Bearer [REDACTED]").into_owned()
}

fn redact_freshservice_key(s: &str) -> String {
    redact_auth_header_basic(s, "[redacted]", &["apiKey"])
}

fn redact_servicenow_key(s: &str) -> String {
    redact_auth_header_basic(s, "[redacted]", &["password"])
}

fn redact_woocommerce_key(s: &str) -> String {
    redact_auth_header_basic(s, "[redacted]", &["consumerKey", "consumerSecret"])
}

fn redact_wufoo_key(s: &str) -> String {
    redact_auth_header_basic(s, "[REDACTED]", &["apiKey"])
}

fn strip_trailing_slashes_unless_root(s: &str) -> String {
    // Mirrors JS `s.replace(/(?<!\/)\/+$/, '')` after WHATWG URL whitespace stripping.
    let s = s.trim_end_matches(['\t', '\n', '\r']);
    let without = s.trim_end_matches('/');
    if without.ends_with(':') {
        s.to_string()
    } else {
        without.to_string()
    }
}

fn map_basic_status_err(
    vendor_label: &str,
    status: u16,
    m401: &str,
    m403: &str,
    m404: Option<&str>,
    m429: &str,
) -> String {
    match status {
        401 => m401.to_string(),
        403 => m403.to_string(),
        404 if m404.is_some() => m404.unwrap().to_string(),
        429 => m429.to_string(),
        _ => format!("{vendor_label} test failed: HTTP {status}"),
    }
}

pub(crate) async fn test_chargebee(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let site = str_field(fields, "site");
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() || site.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Chargebee API key".to_string(),
        };
    }
    if let Err(msg) = assert_connector_subdomain(site, "site") {
        return ProbeAdapterResult::Fail {
            reason: format!("Chargebee test failed: {}", redact_chargebee_key(&msg)),
        };
    }
    let auth = format!("Basic {}", base64_encode(format!("{api_key}:").as_bytes()));
    let url = format!("https://{site}.chargebee.com/api/v2/subscriptions?limit=1");
    let rules: &[(&[&str], &str)] = &[
        (
            &["http 401", "unauthorized", "invalid credentials"],
            "Authentication failed — verify your Chargebee API key",
        ),
        (
            &["http 403", "forbidden"],
            "API key lacks permission for this resource",
        ),
        (
            &["http 429", "rate limit"],
            "Rate-limited by Chargebee — retry shortly",
        ),
        (
            &[
                "getaddrinfo enotfound",
                "econnrefused",
                "etimedout",
                "fetch failed",
                "network",
            ],
            "Unable to reach Chargebee — check network and site name",
        ),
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
        Ok((status, _)) => {
            let msg = format!("HTTP {status} ");
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Chargebee", &redact_chargebee_key(&msg), rules),
            }
        }
        Err(msg) => {
            let safe = redact_chargebee_key(&redact_secret_value(&msg, api_key));
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Chargebee", &safe, rules),
            }
        }
    }
}

pub(crate) async fn test_connectwise(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let client_id = str_field(fields, "clientId");
    let company_id = str_field(fields, "companyId");
    let public_key = str_field(fields, "publicKey");
    let private_key = str_field(fields, "privateKey");
    let site_url = str_field(fields, "siteUrl");
    if client_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Client ID is required".to_string(),
        };
    }
    if company_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Company ID is required".to_string(),
        };
    }
    if public_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Public key is required".to_string(),
        };
    }
    if private_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Private key is required".to_string(),
        };
    }
    if site_url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Site URL is required".to_string(),
        };
    }
    let client_id = match check_header_credential("client ID", client_id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let raw = format!("{company_id}+{public_key}:{private_key}");
    let auth = format!("Basic {}", base64_encode(raw.as_bytes()));
    let url = format!("https://{site_url}/v4_6_release/apis/3.0/system/info");
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[
            ("Authorization", &auth),
            ("clientId", client_id),
            ("Accept", "application/json"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: map_basic_status_err(
                "ConnectWise",
                status,
                "Authentication failed — verify your ConnectWise credentials (clientId, companyId, publicKey, privateKey)",
                "Access denied — the API member may lack required permissions",
                None,
                "Rate-limited by ConnectWise — retry shortly",
            ),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach ConnectWise — check your siteUrl and network connection"
                    .to_string()
            } else {
                format!(
                    "ConnectWise test failed: {}",
                    redact_secret_value(&msg, private_key)
                )
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_elasticsearch(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let base_url = str_field(fields, "baseUrl");
    let username = str_field(fields, "username");
    let password = str_field(fields, "password");
    if base_url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Base URL is required".to_string(),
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
    let normalized = strip_trailing_slashes_unless_root(base_url);
    let url = format!("{normalized}/");
    let auth = format!("Basic {}", base64_encode(format!("{username}:{password}").as_bytes()));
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
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: map_basic_status_err(
                "Elasticsearch",
                status,
                "Authentication failed — verify your Elasticsearch username and password",
                "Access denied — the credentials may lack required permissions",
                None,
                "Rate-limited by Elasticsearch — retry shortly",
            ),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if lower.contains("invalid url") || lower.contains("only absolute urls") {
                "Invalid base URL — ensure the URL includes the https:// protocol".to_string()
            } else if is_network_err(&lower) {
                "Unable to reach Elasticsearch — check the base URL and your network connection"
                    .to_string()
            } else {
                format!(
                    "Elasticsearch test failed: {}",
                    redact_secret_value(&msg, password)
                )
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_freshdesk(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let subdomain = str_field(fields, "subdomain");
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() || subdomain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Freshdesk API key".to_string(),
        };
    }
    if let Err(msg) = assert_connector_subdomain(subdomain, "subdomain") {
        return ProbeAdapterResult::Fail {
            reason: format!("Freshdesk test failed: {}", redact_freshdesk_key(&msg)),
        };
    }
    let auth = format!("Basic {}", base64_encode(format!("{api_key}:X").as_bytes()));
    let url = format!("https://{subdomain}.freshdesk.com/api/v2/tickets?per_page=1");
    let rules: &[(&[&str], &str)] = &[
        (
            &["http 401", "unauthorized", "invalid credentials"],
            "Authentication failed — verify your Freshdesk API key",
        ),
        (
            &["http 403", "forbidden"],
            "API key lacks permission for this resource",
        ),
        (
            &["http 429", "rate limit"],
            "Rate-limited by Freshdesk — retry shortly",
        ),
        (
            &[
                "getaddrinfo enotfound",
                "econnrefused",
                "etimedout",
                "fetch failed",
                "network",
            ],
            "Unable to reach Freshdesk — check network and subdomain",
        ),
    ];
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, _)) => {
            let msg = format!("HTTP {status} ");
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Freshdesk", &redact_freshdesk_key(&msg), rules),
            }
        }
        Err(msg) => {
            let safe = redact_freshdesk_key(&redact_secret_value(&msg, api_key));
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Freshdesk", &safe, rules),
            }
        }
    }
}

pub(crate) async fn test_freshservice(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let domain = str_field(fields, "domain");
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() || domain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Freshservice API key".to_string(),
        };
    }
    if let Err(msg) = assert_connector_subdomain(domain, "domain") {
        return ProbeAdapterResult::Fail {
            reason: format!("Freshservice test failed: {}", redact_freshservice_key(&msg)),
        };
    }
    let auth = format!("Basic {}", base64_encode(format!("{api_key}:X").as_bytes()));
    let url = format!("https://{domain}.freshservice.com/api/v2/tickets?per_page=1");
    let rules: &[(&[&str], &str)] = &[
        (
            &["http 401", "unauthorized", "invalid credentials"],
            "Authentication failed — verify your Freshservice API key",
        ),
        (
            &["http 403", "forbidden"],
            "API key lacks permission for this resource",
        ),
        (
            &["http 429", "rate limit"],
            "Rate-limited by Freshservice — retry shortly",
        ),
        (
            &[
                "getaddrinfo enotfound",
                "econnrefused",
                "etimedout",
                "fetch failed",
                "network",
            ],
            "Unable to reach Freshservice — check network and domain",
        ),
    ];
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, _)) => {
            let msg = format!("HTTP {status} ");
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body(
                    "Freshservice",
                    &redact_freshservice_key(&msg),
                    rules,
                ),
            }
        }
        Err(msg) => {
            let safe = redact_freshservice_key(&redact_secret_value(&msg, api_key));
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Freshservice", &safe, rules),
            }
        }
    }
}

pub(crate) async fn test_maxio(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    let subdomain = str_field(fields, "subdomain");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "API key is required".to_string(),
        };
    }
    if subdomain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Subdomain is required".to_string(),
        };
    }
    if let Err(msg) = assert_connector_subdomain(subdomain, "subdomain") {
        return ProbeAdapterResult::Fail {
            reason: format!("Maxio test failed: {msg}"),
        };
    }
    let auth = format!("Basic {}", base64_encode(format!("{api_key}:x").as_bytes()));
    let url = format!("https://{subdomain}.chargify.com/stats.json");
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
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: map_basic_status_err(
                "Maxio",
                status,
                "Authentication failed — verify your Maxio API key",
                "Access denied — the API key may lack required permissions",
                Some("Subdomain not found — verify your Chargify subdomain"),
                "Rate-limited by Maxio — retry shortly",
            ),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Maxio — verify your subdomain and network connection".to_string()
            } else {
                format!("Maxio test failed: {}", redact_secret_value(&msg, api_key))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_servicenow(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let instance = str_field(fields, "instance");
    let username = str_field(fields, "username");
    let password = str_field(fields, "password");
    if instance.is_empty() || username.is_empty() || password.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your ServiceNow username and password"
                .to_string(),
        };
    }
    if let Err(msg) = assert_connector_subdomain(instance, "instance") {
        return ProbeAdapterResult::Fail {
            reason: format!("ServiceNow test failed: {}", redact_servicenow_key(&msg)),
        };
    }
    let auth = format!("Basic {}", base64_encode(format!("{username}:{password}").as_bytes()));
    let url = format!("https://{instance}.service-now.com/api/now/table/sys_user?sysparm_limit=1");
    let rules: &[(&[&str], &str)] = &[
        (
            &["http 401", "unauthorized", "invalid credentials"],
            "Authentication failed — verify your ServiceNow username and password",
        ),
        (
            &["http 403", "forbidden"],
            "Credentials lack permission for this resource",
        ),
        (
            &["http 429", "rate limit"],
            "Rate-limited by ServiceNow — retry shortly",
        ),
        (
            &[
                "getaddrinfo enotfound",
                "econnrefused",
                "etimedout",
                "fetch failed",
                "network",
            ],
            "Unable to reach ServiceNow — check network and instance name",
        ),
    ];
    match send_probe_http(
        &url,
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
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, _)) => {
            let msg = format!("HTTP {status} ");
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body(
                    "ServiceNow",
                    &redact_servicenow_key(&msg),
                    rules,
                ),
            }
        }
        Err(msg) => {
            let safe = redact_servicenow_key(&redact_secret_value(&msg, password));
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("ServiceNow", &safe, rules),
            }
        }
    }
}

pub(crate) async fn test_woocommerce(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let store_url = str_field(fields, "storeUrl");
    let consumer_key = str_field(fields, "consumerKey");
    let consumer_secret = str_field(fields, "consumerSecret");
    if consumer_key.is_empty() || consumer_secret.is_empty() || store_url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason:
                "Authentication failed — verify your WooCommerce Consumer Key and Consumer Secret"
                    .to_string(),
        };
    }
    let normalized = store_url
        .trim_end_matches(['\t', '\n', '\r'])
        .strip_suffix('/')
        .unwrap_or_else(|| store_url.trim_end_matches(['\t', '\n', '\r']));
    let url = format!("{normalized}/wp-json/wc/v3/system_status");
    let auth = format!(
        "Basic {}",
        base64_encode(format!("{consumer_key}:{consumer_secret}").as_bytes())
    );
    let rules: &[(&[&str], &str)] = &[
        (
            &[
                "http 401",
                "unauthorized",
                "invalid credentials",
                "consumer_key_invalid",
                "consumer_secret_invalid",
            ],
            "Authentication failed — verify your WooCommerce Consumer Key and Consumer Secret",
        ),
        (
            &["http 403", "forbidden"],
            "Consumer key lacks permission for this resource — ensure Read/Write access is enabled",
        ),
        (
            &["http 429", "rate limit"],
            "Rate-limited by WooCommerce — retry shortly",
        ),
        (
            &[
                "getaddrinfo enotfound",
                "econnrefused",
                "etimedout",
                "fetch failed",
                "network",
            ],
            "Unable to reach WooCommerce store — check the Store URL and network connectivity",
        ),
    ];
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, body)) => {
            let text = String::from_utf8_lossy(&body);
            let scrubbed = redact_secret_value(&redact_secret_value(&text, consumer_key), consumer_secret);
            let safe = redact_woocommerce_key(&truncate_chars(&scrubbed, 200));
            let msg = format!("HTTP {status} : {safe}");
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("WooCommerce", &redact_woocommerce_key(&msg), rules),
            }
        }
        Err(msg) => {
            let scrubbed = redact_secret_value(&redact_secret_value(&msg, consumer_key), consumer_secret);
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body(
                    "WooCommerce",
                    &redact_woocommerce_key(&scrubbed),
                    rules,
                ),
            }
        }
    }
}

pub(crate) async fn test_wufoo(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    let subdomain = str_field(fields, "subdomain");
    if api_key.is_empty() || subdomain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Wufoo API key and subdomain".to_string(),
        };
    }
    if let Err(msg) = assert_connector_subdomain(subdomain, "subdomain") {
        return ProbeAdapterResult::Fail {
            reason: format!("Wufoo test failed: {}", redact_wufoo_key(&msg)),
        };
    }
    let auth = format!("Basic {}", base64_encode(format!("{api_key}:").as_bytes()));
    let url = format!("https://{subdomain}.wufoo.com/api/v3/forms.json");
    let rules: &[(&[&str], &str)] = &[
        (
            &["http 401", "unauthorized"],
            "Authentication failed — verify your Wufoo API key",
        ),
        (
            &["http 403", "forbidden"],
            "API key lacks permission for this resource",
        ),
        (
            &["http 429", "rate limit"],
            "Rate-limited by Wufoo — retry shortly",
        ),
        (
            &[
                "getaddrinfo enotfound",
                "econnrefused",
                "etimedout",
                "fetch failed",
                "network",
            ],
            "Unable to reach Wufoo — check network and subdomain",
        ),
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
        Ok((status, _)) => {
            let msg = format!("HTTP {status} ");
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Wufoo", &redact_wufoo_key(&msg), rules),
            }
        }
        Err(msg) => {
            let safe = redact_wufoo_key(&redact_secret_value(&msg, api_key));
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Wufoo", &safe, rules),
            }
        }
    }
}

pub(crate) async fn test_zendesk(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let subdomain = str_field(fields, "subdomain");
    let email = str_field(fields, "email");
    let api_token = str_field(fields, "apiToken");
    if !is_valid_subdomain_lc(subdomain) {
        return ProbeAdapterResult::Fail {
            reason:
                "Invalid subdomain — use only lowercase letters, numbers, and hyphens (e.g. acme)"
                    .to_string(),
        };
    }
    if email.is_empty() || api_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Email and API token are required".to_string(),
        };
    }
    let auth = format!(
        "Basic {}",
        base64_encode(format!("{email}/token:{api_token}").as_bytes())
    );
    let url = format!("https://{subdomain}.zendesk.com/api/v2/users/me");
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
        Ok((200, body)) => {
            let parsed: Option<Value> = serde_json::from_slice(&body).ok();
            let id_is_number = parsed
                .as_ref()
                .and_then(|v| v.get("user"))
                .and_then(|u| u.get("id"))
                .is_some_and(Value::is_number);
            if id_is_number {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Authentication failed — verify your email and API token".to_string(),
                }
            }
        }
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: match status {
                401 => "Authentication failed — verify your email and API token".to_string(),
                403 => "Access denied — the API token may lack required permissions".to_string(),
                404 => "Subdomain not found — verify the Zendesk subdomain".to_string(),
                429 => "Rate-limited by Zendesk — retry shortly".to_string(),
                _ => format!("Zendesk test failed: status {status}"),
            },
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Zendesk — check your subdomain and network".to_string()
            } else {
                format!(
                    "Zendesk test failed: {}",
                    redact_secret_value(&msg, api_token)
                )
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}
