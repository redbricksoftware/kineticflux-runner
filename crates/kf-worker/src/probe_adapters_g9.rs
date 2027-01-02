//! Credential-test (`probe`) adapters for G9 vendors (18):
//! `aircall`, `amplitude`, `bamboohr`, `bitbucket`, `campaign-monitor`, `chartmogul`,
//! `circleci`, `docparser`, `lever`, `mailgun`, `mixpanel`, `qualaroo`, `recurly`,
//! `segment`, `shipstation`, `toggl`, `twilio`, `unbounce`.

use regex::Regex;
use serde_json::{Map, Value};

use crate::probe_adapters::{
    assert_connector_subdomain, base64_encode, check_header_credential, cred_hdr, hdrs,
    http_err_text, is_network_err, map_std_err_with_body, percent_encode_segment, redact_bearer,
    redact_secret_value, send_probe_http, status_reason_phrase, str_field, truncate_chars,
    ProbeAdapterResult, ProbeAdapterRuntime,
};

fn redact_basic(s: &str) -> String {
    let re = Regex::new(r"(?i)(authorization:\s*)?basic\s+[A-Za-z0-9+/=]+").expect("valid regex");
    re.replace_all(s, "Basic [REDACTED]").into_owned()
}

fn map_std_status_reason(
    vendor_label: &str,
    status: u16,
    body: &[u8],
    secret: &str,
    rules: &[(&[&str], &str)],
    include_body: bool,
) -> String {
    let rp = status_reason_phrase(status);
    let msg = if include_body {
        let safe_body = redact_basic(&redact_bearer(&redact_secret_value(
            &truncate_chars(&String::from_utf8_lossy(body), 200),
            secret,
        )));
        http_err_text(status, rp, Some(&safe_body))
    } else {
        http_err_text(status, rp, None)
    };
    map_std_err_with_body(vendor_label, &msg, rules)
}

async fn simple_basic_factory(
    url: &str,
    user: &str,
    pass: &str,
    secret_to_redact: &str,
    accept: Option<&str>,
    content_type: Option<&str>,
    vendor_label: &str,
    include_body: bool,
    status_mode: bool,
    rules: &[(&[&str], &str)],
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let auth = format!("Basic {}", base64_encode(format!("{user}:{pass}").as_bytes()));
    let mut h = vec![("Authorization", auth.as_str())];
    if let Some(a) = accept {
        h.push(("Accept", a));
    }
    if let Some(ct) = content_type {
        h.push(("Content-Type", ct));
    }
    match send_probe_http(
        url,
        "GET",
        hdrs(&h),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, b)) => {
            if status_mode {
                let reason = match status {
                    401 => rules[0].1.to_string(),
                    403 => rules[1].1.to_string(),
                    429 => rules[2].1.to_string(),
                    _ => format!("{vendor_label} test failed: HTTP {status}"),
                };
                ProbeAdapterResult::Fail { reason }
            } else {
                ProbeAdapterResult::Fail {
                    reason: map_std_status_reason(vendor_label, status, &b, secret_to_redact, rules, include_body),
                }
            }
        }
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if status_mode {
                if is_network_err(&lower) {
                    rules[3].1.to_string()
                } else {
                    format!("{vendor_label} test failed: {}", redact_basic(&redact_secret_value(&msg, secret_to_redact)))
                }
            } else {
                map_std_err_with_body(vendor_label, &redact_basic(&redact_secret_value(&msg, secret_to_redact)), rules)
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_aircall(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_id = str_field(fields, "apiId");
    let api_token = str_field(fields, "apiToken");
    if api_id.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API ID is required".to_string() };
    }
    if api_token.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API Token is required".to_string() };
    }
    simple_basic_factory(
        "https://api.aircall.io/v1/company",
        api_id,
        api_token,
        api_token,
        Some("application/json"),
        None,
        "Aircall",
        false,
        true,
        &[
            (&[], "Authentication failed — verify your Aircall API ID and API Token"),
            (&[], "Access denied — the credentials may lack required permissions"),
            (&[], "Rate-limited by Aircall — retry shortly"),
            (&[], "Unable to reach Aircall — check your network connection"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_amplitude(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    let secret_key = str_field(fields, "secretKey");
    if api_key.is_empty() || secret_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Amplitude API Key and Secret Key".to_string(),
        };
    }
    let dashboard = match str_field(fields, "region") {
        "" | "us" => "https://amplitude.com/api/2",
        "eu" => "https://analytics.eu.amplitude.com/api/2",
        _ => {
            return ProbeAdapterResult::Fail {
                reason: "Amplitude test failed: The region of this Amplitude connection must be \"us\" or \"eu\".".to_string(),
            };
        }
    };
    simple_basic_factory(
        &format!("{dashboard}/taxonomy/event"),
        api_key,
        secret_key,
        secret_key,
        None,
        Some("application/json"),
        "Amplitude",
        true,
        false,
        &[
            (&["http 401", "unauthorized", "invalid credentials"], "Authentication failed — verify your Amplitude API Key and Secret Key"),
            (&["http 403", "forbidden"], "API credentials lack permission for this resource"),
            (&["http 429", "rate limit"], "Rate-limited by Amplitude — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Amplitude — check your network connection"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_bamboohr(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    let subdomain = str_field(fields, "subdomain");
    if api_key.is_empty() || subdomain.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your BambooHR API key".to_string(),
        };
    }
    if let Err(e) = assert_connector_subdomain(subdomain, "subdomain") {
        return ProbeAdapterResult::Fail { reason: format!("BambooHR test failed: {e}") };
    }
    simple_basic_factory(
        &format!("https://api.bamboohr.com/api/gateway.php/{subdomain}/v1/employees/directory"),
        api_key,
        "x",
        api_key,
        Some("application/json"),
        None,
        "BambooHR",
        true,
        false,
        &[
            (&["http 401", "unauthorized", "invalid credentials"], "Authentication failed — verify your BambooHR API key"),
            (&["http 403", "forbidden"], "API key lacks permission for this resource"),
            (&["http 429", "rate limit"], "Rate-limited by BambooHR — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach BambooHR — check network and subdomain"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_bitbucket(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let username = str_field(fields, "username");
    let app_pw = str_field(fields, "appPassword");
    if username.is_empty() || app_pw.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Atlassian account email and your Bitbucket API token. Bitbucket replaces app passwords with API tokens".to_string(),
        };
    }
    simple_basic_factory(
        "https://api.bitbucket.org/2.0/user",
        username,
        app_pw,
        app_pw,
        None,
        Some("application/json"),
        "Bitbucket",
        true,
        false,
        &[
            (&["http 401", "unauthorized", "invalid credentials"], "Authentication failed — verify your Atlassian account email and your Bitbucket API token. Bitbucket replaces app passwords with API tokens"),
            (&["http 403", "forbidden"], "The API token lacks permission (a scope) for this resource"),
            (&["http 429", "rate limit"], "Rate-limited by Bitbucket — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Bitbucket — check network connectivity"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_campaign_monitor(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API key is required".to_string() };
    }
    simple_basic_factory(
        "https://api.createsend.com/api/v3.3/clients.json",
        api_key,
        "",
        api_key,
        Some("application/json"),
        None,
        "Campaign Monitor",
        false,
        true,
        &[
            (&[], "Authentication failed — verify your Campaign Monitor API key"),
            (&[], "Access denied — the API key may lack required permissions"),
            (&[], "Rate-limited by Campaign Monitor — retry shortly"),
            (&[], "Unable to reach Campaign Monitor — check your network connection"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_chartmogul(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API key is required".to_string() };
    }
    simple_basic_factory(
        "https://api.chartmogul.com/v1/ping",
        api_key,
        "",
        api_key,
        Some("application/json"),
        None,
        "ChartMogul",
        false,
        true,
        &[
            (&[], "Authentication failed — verify your ChartMogul API key"),
            (&[], "Access denied — the API key may lack required permissions"),
            (&[], "Rate-limited by ChartMogul — retry shortly"),
            (&[], "Unable to reach ChartMogul — check your network connection"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_circleci(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "apiToken");
    if token.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API token is required".to_string() };
    }
    let token = match check_header_credential("API token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match send_probe_http(
        "https://circleci.com/api/v2/me",
        "GET",
        hdrs(&[
            ("Accept", "application/json"),
            ("Circle-Token", token),
        ]),
        None,
        cred_hdr("Circle-Token", token),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your CircleCI API token".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the API token may lack required permissions".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by CircleCI — retry shortly".to_string(),
        },
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: format!("CircleCI test failed: HTTP {status}"),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach CircleCI — check your network connection".to_string()
            } else {
                format!("CircleCI test failed: {}", redact_secret_value(&msg, token))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_docparser(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API key is required".to_string() };
    }
    simple_basic_factory(
        "https://api.docparser.com/v1/parsers",
        api_key,
        "",
        api_key,
        Some("application/json"),
        None,
        "Docparser",
        false,
        true,
        &[
            (&[], "Authentication failed — verify your Docparser API key"),
            (&[], "Access denied — the API key may lack required permissions"),
            (&[], "Rate-limited by Docparser — retry shortly"),
            (&[], "Unable to reach Docparser — check your network connection"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_lever(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API key is required".to_string() };
    }
    let auth = format!("Basic {}", base64_encode(format!("{api_key}:").as_bytes()));
    match send_probe_http(
        "https://api.lever.co/v1/postings?limit=1",
        "GET",
        hdrs(&[
            ("Accept", "application/json"),
            ("Authorization", &auth),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your API key".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the API key may lack required permissions".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited — retry shortly".to_string(),
        },
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: format!("Test failed: HTTP {status}"),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Lever API — check your network connection".to_string()
            } else {
                format!("Test failed: {}", redact_basic(&redact_secret_value(&msg, api_key)))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_mailgun(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Mailgun API key".to_string(),
        };
    }
    let base = match str_field(fields, "region") {
        "" | "us" => "https://api.mailgun.net/v3",
        "eu" => "https://api.eu.mailgun.net/v3",
        _ => {
            return ProbeAdapterResult::Fail {
                reason: "Mailgun test failed: The region of this Mailgun connection must be \"us\" or \"eu\".".to_string(),
            };
        }
    };
    simple_basic_factory(
        &format!("{base}/domains"),
        "api",
        api_key,
        api_key,
        None,
        None,
        "Mailgun",
        true,
        false,
        &[
            (&["http 401", "unauthorized", "invalid api key", "authentication"], "Authentication failed — verify your Mailgun API key"),
            (&["http 403", "forbidden"], "API key lacks permission for this resource"),
            (&["http 429", "rate limit"], "Rate-limited by Mailgun — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Mailgun — check network"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_mixpanel(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let username = str_field(fields, "username");
    let secret = str_field(fields, "secret");
    let project_id = str_field(fields, "projectId");
    if username.is_empty() || secret.is_empty() || project_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Service Account username, secret, and Project ID are all required".to_string(),
        };
    }
    let app = match str_field(fields, "region") {
        "" | "us" => "https://mixpanel.com/api/app",
        "eu" => "https://eu.mixpanel.com/api/app",
        "in" => "https://in.mixpanel.com/api/app",
        _ => {
            return ProbeAdapterResult::Fail {
                reason: "Mixpanel test failed: The region of this Mixpanel connection must be \"us\", \"eu\" or \"in\".".to_string(),
            };
        }
    };
    simple_basic_factory(
        &format!("{app}/me"),
        username,
        secret,
        secret,
        Some("application/json"),
        None,
        "Mixpanel",
        true,
        false,
        &[
            (&["http 401", "unauthorized"], "Authentication failed — verify your Service Account username and secret"),
            (&["http 403", "forbidden"], "Access denied — the Service Account may lack required permissions"),
            (&["http 404", "not found"], "Project not found — verify your Project ID"),
            (&["http 429", "rate limit", "too many requests"], "Rate-limited by Mixpanel — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Mixpanel — check your network connection"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_qualaroo(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    let user_token = str_field(fields, "userToken");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API key is required".to_string() };
    }
    if user_token.is_empty() {
        return ProbeAdapterResult::Fail { reason: "User token is required".to_string() };
    }
    simple_basic_factory(
        "https://app.qualaroo.com/api/v1/nudges",
        api_key,
        user_token,
        user_token,
        Some("application/json"),
        None,
        "Qualaroo",
        false,
        true,
        &[
            (&[], "Authentication failed — verify your Qualaroo API key and user token"),
            (&[], "Access denied — the credentials may lack required permissions"),
            (&[], "Rate-limited by Qualaroo — retry shortly"),
            (&[], "Unable to reach Qualaroo — check your network connection"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_recurly(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Recurly API key".to_string(),
        };
    }
    simple_basic_factory(
        "https://v3.recurly.com/sites",
        api_key,
        "",
        api_key,
        Some("application/vnd.recurly.v2021-02-25"),
        Some("application/json"),
        "Recurly",
        true,
        false,
        &[
            (&["http 401", "unauthorized", "invalid credentials"], "Authentication failed — verify your Recurly API key"),
            (&["http 403", "forbidden"], "API key lacks permission for this resource"),
            (&["http 429", "rate limit"], "Rate-limited by Recurly — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Recurly — check your network connection"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_segment(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let write_key = str_field(fields, "writeKey");
    if write_key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Segment write key".to_string(),
        };
    }
    let access_token = str_field(fields, "accessToken");
    if access_token.is_empty() {
        // Node's probeServer strips `reason` on `ok: true` responses.
        return ProbeAdapterResult::Ok;
    }
    let public_api = match str_field(fields, "region") {
        "" | "us" => "https://api.segmentapis.com",
        "eu" => "https://eu1.api.segmentapis.com",
        _ => {
            return ProbeAdapterResult::Fail {
                reason: "Segment test failed: The region of this Segment connection must be \"us\" or \"eu\".".to_string(),
            };
        }
    };
    let access_token = match check_header_credential("access token", access_token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "invalid credentials"], "Authentication failed — verify your Segment write key"),
        (&["http 403", "forbidden"], "Write key lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by Segment — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Segment — check network connectivity"),
    ];
    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        &format!("{public_api}/"),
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
        Ok((status, b)) => ProbeAdapterResult::Fail {
            reason: map_std_status_reason("Segment", status, &b, access_token, rules, true),
        },
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Segment", &redact_basic(&redact_bearer(&redact_secret_value(&msg, access_token))), rules),
        },
    }
}

pub(crate) async fn test_shipstation(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    let api_secret = str_field(fields, "apiSecret");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API Key is required".to_string() };
    }
    if api_secret.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API Secret is required".to_string() };
    }
    simple_basic_factory(
        "https://ssapi.shipstation.com/stores",
        api_key,
        api_secret,
        api_secret,
        Some("application/json"),
        None,
        "ShipStation",
        false,
        true,
        &[
            (&[], "Authentication failed — verify your ShipStation API Key and API Secret"),
            (&[], "Access denied — the credentials may lack required permissions"),
            (&[], "Rate-limited by ShipStation — retry shortly"),
            (&[], "Unable to reach ShipStation — check your network connection"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_toggl(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API key is required".to_string() };
    }
    simple_basic_factory(
        "https://api.track.toggl.com/api/v9/me",
        api_key,
        "api_token",
        api_key,
        Some("application/json"),
        None,
        "Toggl",
        false,
        true,
        &[
            (&[], "Authentication failed — verify your Toggl API token"),
            (&[], "Access denied — the API token may lack required permissions"),
            (&[], "Rate-limited by Toggl — retry shortly"),
            (&[], "Unable to reach Toggl — check your network connection"),
        ],
        rt,
    )
    .await
}

pub(crate) async fn test_twilio(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let sid = str_field(fields, "accountSid");
    let token = str_field(fields, "authToken");
    if sid.is_empty() || token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Both Account SID and Auth Token are required".to_string(),
        };
    }
    if sid.trim().is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Twilio test failed: accountSid must not be empty; no request was sent".to_string(),
        };
    }
    if sid.trim() == "." || sid.trim() == ".." {
        return ProbeAdapterResult::Fail {
            reason: "Twilio test failed: accountSid must not be \".\" or \"..\"; no request was sent".to_string(),
        };
    }
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized"], "Authentication failed — verify Twilio Account SID and Auth Token"),
        (&["http 404", "not found"], "Account SID not found — verify Twilio Account SID"),
        (&["http 429", "rate limit"], "Rate-limited by Twilio — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Twilio — check network"),
    ];
    let auth = format!("Basic {}", base64_encode(format!("{sid}:{token}").as_bytes()));
    let url = format!(
        "https://api.twilio.com/2010-04-01/Accounts/{}.json",
        percent_encode_segment(sid)
    );
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[("authorization", &auth)]),
        None,
        cred_hdr("authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, b)) => ProbeAdapterResult::Fail {
            reason: map_std_status_reason("Twilio", status, &b, token, rules, true),
        },
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Twilio", &redact_basic(&redact_secret_value(&msg, token)), rules),
        },
    }
}

pub(crate) async fn test_unbounce(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let api_key = str_field(fields, "apiKey");
    if api_key.is_empty() {
        return ProbeAdapterResult::Fail { reason: "API key is required".to_string() };
    }
    simple_basic_factory(
        "https://api.unbounce.com/accounts",
        api_key,
        "",
        api_key,
        Some("application/json"),
        None,
        "Unbounce",
        false,
        true,
        &[
            (&[], "Authentication failed — verify your Unbounce API key"),
            (&[], "Access denied — the API key may lack required permissions"),
            (&[], "Rate-limited by Unbounce — retry shortly"),
            (&[], "Unable to reach Unbounce — check your network connection"),
        ],
        rt,
    )
    .await
}
