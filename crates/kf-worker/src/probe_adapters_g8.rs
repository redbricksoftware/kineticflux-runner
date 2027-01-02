//! Credential-test (`probe`) adapters for G8 vendors (15):
//! `dropbox`, `facebook`, `gusto`, `instagram`, `ironclad`, `linkedin`, `pinterest`,
//! `quickbooks`, `ringcentral`, `smartsheet`, `square`, `whatsapp`, `xero`, `zoom`, `zuora`.

use std::collections::HashMap;

use bytes::Bytes;
use regex::Regex;
use serde_json::{Map, Value};

use crate::probe_adapters::{
    check_header_credential, cred_hdr, form_encode, hdrs, http_err_text, is_network_err,
    map_std_err_with_body, percent_encode_segment, redact_bearer, redact_secret_value,
    send_probe_http, status_reason_phrase, str_field, truncate_chars, ProbeAdapterResult,
    ProbeAdapterRuntime,
};

fn redact_meta_token_shape(s: &str) -> String {
    let re = Regex::new(r"\bEAA[A-Za-z0-9_-]{12,}").expect("valid regex");
    re.replace_all(s, "[redacted]").into_owned()
}

fn redact_meta_key(s: &str, token: &str) -> String {
    let s = redact_secret_value(s, token);
    let s = redact_bearer(&s);
    let re_qp = Regex::new(r"(?i)access_token=[^&\s]+").expect("valid regex");
    let s = re_qp.replace_all(&s, "access_token=[redacted]");
    let re_json = Regex::new(r#""accessToken"\s*:\s*"[^"]*""#).expect("valid regex");
    let s = re_json.replace_all(&s, r#""accessToken": "[redacted]""#);
    redact_meta_token_shape(&s)
}

fn extract_meta_err_msg(status: u16, body: &[u8], prefer_details: bool) -> String {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        if let Some(err) = v.get("error") {
            if prefer_details {
                if let Some(d) = err
                    .get("error_data")
                    .and_then(|ed| ed.get("details"))
                    .and_then(Value::as_str)
                {
                    return d.to_string();
                }
            }
            if let Some(m) = err.get("message").and_then(Value::as_str) {
                return m.to_string();
            }
        }
    }
    format!("HTTP {status}")
}

fn map_std_status_err(
    vendor_label: &str,
    status: u16,
    body: &[u8],
    secret: &str,
    rules: &[(&[&str], &str)],
    include_body: bool,
) -> String {
    let reason_phrase = status_reason_phrase(status);
    let msg = if include_body {
        let safe_body = redact_bearer(&redact_secret_value(
            &truncate_chars(&String::from_utf8_lossy(body), 200),
            secret,
        ));
        http_err_text(status, reason_phrase, Some(&safe_body))
    } else {
        http_err_text(status, reason_phrase, None)
    };
    map_std_err_with_body(vendor_label, &msg, rules)
}

pub(crate) async fn test_dropbox(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Dropbox access token".to_string(),
        };
    }
    let key = match check_header_credential("access token", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "invalid_access_token", "unauthorized"], "Authentication failed — verify your Dropbox access token"),
        (&["http 403", "forbidden"], "Access token lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by Dropbox — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Dropbox — check network"),
    ];
    let auth = format!("Bearer {key}");
    match send_probe_http(
        "https://api.dropboxapi.com/2/users/get_current_account",
        "POST",
        hdrs(&[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ]),
        Some(Bytes::from_static(b"null")),
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, b)) => ProbeAdapterResult::Fail {
            reason: map_std_status_err("Dropbox", status, &b, key, rules, true),
        },
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Dropbox", &redact_bearer(&redact_secret_value(&msg, key)), rules),
        },
    }
}

async fn test_meta_me(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
    vendor_label: &str,
    auth_fail: &str,
) -> ProbeAdapterResult {
    let token = str_field(fields, "accessToken");
    if token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: auth_fail.to_string(),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "invalid oauth access token", "access token"], auth_fail),
        (&["http 403", "forbidden"], "Access token lacks permission for this resource"),
        (&["http 429", "rate limit"], &format!("Rate-limited by {vendor_label} — retry shortly")),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], &format!("Unable to reach {vendor_label} — check network connectivity")),
    ];
    let auth = format!("Bearer {token}");
    match send_probe_http(
        "https://graph.facebook.com/v19.0/me?fields=id,name",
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
        Ok((status, b)) => {
            let err_body = extract_meta_err_msg(status, &b, false);
            let safe = redact_meta_key(&truncate_chars(&err_body, 200), token);
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body(vendor_label, &format!("HTTP {status}: {safe}"), rules),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body(vendor_label, &redact_meta_key(&msg, token), rules),
        },
    }
}

pub(crate) async fn test_facebook(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    test_meta_me(fields, rt, "Facebook", "Authentication failed — verify your Facebook Access Token").await
}

pub(crate) async fn test_instagram(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    test_meta_me(fields, rt, "Instagram", "Authentication failed — verify your Instagram Access Token").await
}

pub(crate) async fn test_gusto(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let company_uuid = str_field(fields, "companyUuid");
    let env = str_field(fields, "environment");
    let access_token = str_field(fields, "accessToken");
    let refresh_token = str_field(fields, "refreshToken");
    if company_uuid.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Company UUID is required. Connect via OAuth to populate it automatically.".to_string(),
        };
    }
    let base = match env {
        "production" => "https://api.gusto.com",
        "demo" => "https://api.gusto-demo.com",
        _ => {
            return ProbeAdapterResult::Fail {
                reason: "Environment must be either 'production' or 'demo'.".to_string(),
            };
        }
    };
    if access_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required.".to_string(),
        };
    }
    if refresh_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Refresh token is required.".to_string(),
        };
    }
    let access_token = match check_header_credential("access token", access_token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        &format!("{base}/v1/token_info"),
        "GET",
        hdrs(&[
            ("Accept", "application/json"),
            ("Authorization", &auth),
            ("X-Gusto-API-Version", "2026-12-01"),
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
                    reason: "Gusto test failed: The answer of Gusto could not be read: it is not what Gusto documents.".to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — the access token is expired or the connection is missing a required scope. Reconnect via OAuth.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Gusto — retry shortly.".to_string(),
        },
        Ok((status, b)) => {
            let msg = serde_json::from_slice::<Value>(&b)
                .ok()
                .and_then(|v| v.get("error").or_else(|| v.get("message")).and_then(Value::as_str).map(str::to_string))
                .unwrap_or_else(|| format!("HTTP {status}"));
            let safe = redact_bearer(&redact_secret_value(
                &redact_secret_value(&msg, access_token),
                refresh_token,
            ));
            ProbeAdapterResult::Fail {
                reason: format!("Unable to reach the Gusto API: {safe}"),
            }
        }
        Err(msg) => {
            let safe = if msg.to_ascii_lowercase().contains("etimedout") {
                "connect ETIMEDOUT".to_string()
            } else {
                redact_bearer(&redact_secret_value(&msg, access_token))
            };
            ProbeAdapterResult::Fail {
                reason: format!("Unable to reach the Gusto API: {safe}"),
            }
        }
    }
}

pub(crate) async fn test_ironclad(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "API key is required".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let host = match str_field(fields, "environment") {
        "eu" => "eu1.ironcladapp.com",
        "demo" => "demo.ironcladapp.com",
        _ => "ironcladapp.com",
    };
    let auth = format!("Bearer {key}");
    match send_probe_http(
        &format!("https://{host}/public/api/v1/workflows?page=0&pageSize=1"),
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
            reason: "Authentication failed — verify your Ironclad API key".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the API key may lack required permissions".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Ironclad — retry shortly".to_string(),
        },
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: format!("Ironclad test failed: HTTP {status}"),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Ironclad — check your network connection".to_string()
            } else {
                format!("Ironclad test failed: {}", redact_bearer(&redact_secret_value(&msg, key)))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_linkedin(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let person_id = str_field(fields, "personId");
    let access_token = str_field(fields, "accessToken");
    if person_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Person ID is required — populated automatically after OAuth. Connect via OAuth to populate it automatically.".to_string(),
        };
    }
    if access_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required".to_string(),
        };
    }
    let access_token = match check_header_credential("access token", access_token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        "https://api.linkedin.com/v2/userinfo",
        "GET",
        hdrs(&[
            ("Accept", "application/json"),
            ("Authorization", &auth),
            ("LinkedIn-Version", "202611"),
            ("X-Restli-Protocol-Version", "2.0.0"),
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
                    reason: "LinkedIn test failed: The answer of LinkedIn could not be read: it is not what LinkedIn documents.".to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — the access token may be expired or revoked. Reconnect via OAuth.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by LinkedIn — retry shortly".to_string(),
        },
        Ok(_) => ProbeAdapterResult::Fail {
            reason: "Unable to reach LinkedIn API: LinkedIn request failed".to_string(),
        },
        Err(msg) => {
            let safe = if msg.to_ascii_lowercase().contains("etimedout") {
                "connect ETIMEDOUT".to_string()
            } else {
                redact_bearer(&redact_secret_value(&msg, access_token))
            };
            ProbeAdapterResult::Fail {
                reason: format!("Unable to reach LinkedIn API: {safe}"),
            }
        }
    }
}

pub(crate) async fn test_pinterest(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let username = str_field(fields, "username");
    let access_token = str_field(fields, "accessToken");
    let refresh_token = str_field(fields, "refreshToken");
    if username.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Username is required — populated automatically after OAuth. Connect via OAuth to populate it automatically.".to_string(),
        };
    }
    if access_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required".to_string(),
        };
    }
    if refresh_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Refresh token is required".to_string(),
        };
    }
    let access_token = match check_header_credential("access token", access_token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        "https://api.pinterest.com/v5/user_account",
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
        Ok((200..=299, body)) => {
            if serde_json::from_slice::<Value>(&body).is_ok_and(|v| v.is_object()) {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Pinterest test failed: The answer of Pinterest could not be read: it is not what Pinterest documents.".to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — the access token may be expired or revoked. Reconnect via OAuth.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Pinterest — retry shortly".to_string(),
        },
        Ok(_) => ProbeAdapterResult::Fail {
            reason: "Unable to reach Pinterest API: Pinterest request failed".to_string(),
        },
        Err(msg) => {
            let safe = if msg.to_ascii_lowercase().contains("etimedout") {
                "connect ETIMEDOUT".to_string()
            } else {
                redact_bearer(&redact_secret_value(&msg, access_token))
            };
            ProbeAdapterResult::Fail {
                reason: format!("Unable to reach Pinterest API: {safe}"),
            }
        }
    }
}

pub(crate) async fn test_quickbooks(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let realm_id = str_field(fields, "realmId");
    let access_token = str_field(fields, "accessToken");
    let refresh_token = str_field(fields, "refreshToken");
    if realm_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Realm ID is required".to_string(),
        };
    }
    let valid_realm = (6..=20).contains(&realm_id.len()) && realm_id.bytes().all(|b| b.is_ascii_digit());
    if !valid_realm {
        return ProbeAdapterResult::Fail {
            reason: "Invalid Realm ID — must be 6–20 digits (e.g. 123146306453420)".to_string(),
        };
    }
    if access_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required".to_string(),
        };
    }
    if refresh_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Refresh token is required".to_string(),
        };
    }
    let access_token = match check_header_credential("access token", access_token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {access_token}");
    let url = format!("https://quickbooks.api.intuit.com/v3/company/{realm_id}/companyinfo/{realm_id}?minorversion=70");
    match send_probe_http(
        &url,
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
            reason: "Authentication failed — the access token may have expired. Reconnect via OAuth to get a fresh token.".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — verify that the connected account has the com.intuit.quickbooks.accounting scope.".to_string(),
        },
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Company not found — verify that the Realm ID matches the QuickBooks Online company you want to connect.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by QuickBooks — retry shortly.".to_string(),
        },
        Ok((status, _)) if status >= 500 => ProbeAdapterResult::Fail {
            reason: format!("QuickBooks server error (HTTP {status}) — the service may be temporarily unavailable."),
        },
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: format!("QuickBooks returned HTTP {status}."),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach QuickBooks Online — check network connectivity".to_string()
            } else {
                format!("QuickBooks test failed: {}", redact_bearer(&redact_secret_value(&msg, access_token)))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

pub(crate) async fn test_ringcentral(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let base = match str_field(fields, "environment") {
        "production" => "https://platform.ringcentral.com",
        "sandbox" => "https://platform.devtest.ringcentral.com",
        _ => {
            return ProbeAdapterResult::Fail {
                reason: "Environment must be \"sandbox\" or \"production\".".to_string(),
            };
        }
    };
    let access_token = str_field(fields, "accessToken");
    let refresh_token = str_field(fields, "refreshToken");
    if access_token.len() < 10 {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required.".to_string(),
        };
    }
    if refresh_token.len() < 10 {
        return ProbeAdapterResult::Fail {
            reason: "Refresh token is required.".to_string(),
        };
    }
    let access_token = match check_header_credential("access token", access_token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        &format!("{base}/restapi/v1.0/account/~/extension/~"),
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
        Ok((200..=299, body)) => {
            if serde_json::from_slice::<Value>(&body).is_ok_and(|v| v.is_object()) {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "RingCentral test failed: The answer of RingCentral could not be read: it is not what RingCentral documents.".to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — the access token may be expired. Reconnect via OAuth.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by RingCentral — retry shortly.".to_string(),
        },
        Ok(_) => ProbeAdapterResult::Fail {
            reason: "Unable to reach RingCentral API: RingCentral request failed".to_string(),
        },
        Err(msg) => {
            let safe = if msg.to_ascii_lowercase().contains("etimedout") {
                "connect ETIMEDOUT".to_string()
            } else {
                redact_bearer(&redact_secret_value(&msg, access_token))
            };
            ProbeAdapterResult::Fail {
                reason: format!("Unable to reach RingCentral API: {safe}"),
            }
        }
    }
}

pub(crate) async fn test_smartsheet(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "accessToken");
    if token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — access token is required".to_string(),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "invalid token"], "Authentication failed — verify your Smartsheet access token"),
        (&["http 403", "forbidden"], "Access token lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by Smartsheet — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Smartsheet — check your network connection"),
    ];
    let auth = format!("Bearer {token}");
    match send_probe_http(
        "https://api.smartsheet.com/2.0/users/me",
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
        Ok((status, b)) => ProbeAdapterResult::Fail {
            reason: map_std_status_err("Smartsheet", status, &b, token, rules, true),
        },
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Smartsheet", &redact_bearer(&redact_secret_value(&msg, token)), rules),
        },
    }
}

pub(crate) async fn test_square(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let merchant_id = str_field(fields, "merchantId");
    let access_token = str_field(fields, "accessToken");
    let refresh_token = str_field(fields, "refreshToken");
    if merchant_id.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Merchant ID is required. Connect via OAuth to populate it automatically.".to_string(),
        };
    }
    let base = match str_field(fields, "environment") {
        "production" => "https://connect.squareup.com",
        "sandbox" => "https://connect.squareupsandbox.com",
        _ => {
            return ProbeAdapterResult::Fail {
                reason: "Environment must be either 'production' or 'sandbox'.".to_string(),
            };
        }
    };
    if access_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required.".to_string(),
        };
    }
    if refresh_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Refresh token is required.".to_string(),
        };
    }
    let access_token = match check_header_credential("access token", access_token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        &format!("{base}/v2/locations"),
        "GET",
        hdrs(&[
            ("Accept", "application/json"),
            ("Authorization", &auth),
            ("Square-Version", "2026-07-15"),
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
                    reason: "Square test failed: The answer of Square could not be read: it is not what Square documents.".to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — the access token is expired or revoked, or the connection is missing a required scope. Reconnect via OAuth.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Square — retry shortly.".to_string(),
        },
        Ok(_) => ProbeAdapterResult::Fail {
            reason: "Unable to reach the Square API: Square request failed".to_string(),
        },
        Err(msg) => {
            let safe = if msg.to_ascii_lowercase().contains("etimedout") {
                "connect ETIMEDOUT".to_string()
            } else {
                redact_bearer(&redact_secret_value(&msg, access_token))
            };
            ProbeAdapterResult::Fail {
                reason: format!("Unable to reach the Square API: {safe}"),
            }
        }
    }
}

pub(crate) async fn test_whatsapp(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let token = str_field(fields, "accessToken");
    let phone_id = str_field(fields, "phoneNumberId");
    if token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Meta System User access token".to_string(),
        };
    }
    let valid_phone = (1..=32).contains(&phone_id.len()) && phone_id.bytes().all(|b| b.is_ascii_digit());
    if !valid_phone {
        return ProbeAdapterResult::Fail {
            reason: "Phone Number ID not found — verify it in App Dashboard → WhatsApp → API Setup (it is the numeric ID, not the phone number)".to_string(),
        };
    }
    let token = match check_header_credential("access token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rules: &[(&[&str], &str)] = &[
        (&["http 404", "does not exist"], "Phone Number ID not found — verify it in App Dashboard → WhatsApp → API Setup (it is the numeric ID, not the phone number)"),
        (&["http 401", "unauthorized", "invalid oauth access token", "session has expired"], "Authentication failed — verify your Meta System User access token"),
        (&["http 403", "forbidden", "permission"], "Token lacks permission for this phone number — grant whatsapp_business_messaging and assign the WhatsApp account to the System User"),
        (&["http 429", "rate limit"], "Rate-limited by Meta — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Meta Graph API — check network connectivity"),
    ];
    let auth = format!("Bearer {token}");
    let url = format!(
        "https://graph.facebook.com/v23.0/{}?fields=id,display_phone_number",
        percent_encode_segment(phone_id)
    );
    match send_probe_http(
        &url,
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
        Ok((status, b)) => {
            let err_body = extract_meta_err_msg(status, &b, true);
            let safe = redact_meta_key(&truncate_chars(&err_body, 200), token);
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("WhatsApp", &format!("HTTP {status}: {safe}"), rules),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("WhatsApp", &redact_meta_key(&msg, token), rules),
        },
    }
}

pub(crate) async fn test_xero(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let tenant_id = str_field(fields, "tenantId");
    let access_token = str_field(fields, "accessToken");
    let refresh_token = str_field(fields, "refreshToken");
    let re_uuid = Regex::new(r"(?i)^[0-9a-f-]{36}$").expect("valid regex");
    if tenant_id.is_empty() || !re_uuid.is_match(tenant_id) {
        return ProbeAdapterResult::Fail {
            reason: "Invalid tenant ID — must be a Xero organisation UUID (e.g. 12345678-1234-1234-1234-123456789012). Connect via OAuth to populate it automatically.".to_string(),
        };
    }
    if access_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required".to_string(),
        };
    }
    if refresh_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Refresh token is required".to_string(),
        };
    }
    let access_token = match check_header_credential("access token", access_token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        "https://api.xero.com/api.xro/2.0/Organisation",
        "GET",
        hdrs(&[
            ("Accept", "application/json"),
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            ("Xero-Tenant-Id", tenant_id),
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
                    reason: "Xero test failed: The answer of Xero could not be read: it is not what Xero documents.".to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — the access token may be expired. Reconnect via OAuth.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Xero — retry shortly".to_string(),
        },
        Ok((status, _)) if status >= 500 => ProbeAdapterResult::Fail {
            reason: "Unable to reach Xero API: Xero request failed".to_string(),
        },
        Ok(_) => ProbeAdapterResult::Fail {
            reason: "Xero test failed: Xero request failed".to_string(),
        },
        Err(msg) => {
            let safe = if msg.to_ascii_lowercase().contains("etimedout") {
                "connect ETIMEDOUT".to_string()
            } else {
                redact_bearer(&redact_secret_value(&msg, access_token))
            };
            ProbeAdapterResult::Fail {
                reason: format!("Unable to reach Xero API: {safe}"),
            }
        }
    }
}

pub(crate) async fn test_zoom(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let user_id = str_field(fields, "userId");
    let access_token = str_field(fields, "accessToken");
    let refresh_token = str_field(fields, "refreshToken");
    if user_id.len() < 8 {
        return ProbeAdapterResult::Fail {
            reason: "Invalid user ID — must be a Zoom user UUID. Connect via OAuth to populate it automatically.".to_string(),
        };
    }
    if access_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Access token is required".to_string(),
        };
    }
    if refresh_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Refresh token is required".to_string(),
        };
    }
    let access_token = match check_header_credential("access token", access_token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {access_token}");
    match send_probe_http(
        "https://api.zoom.us/v2/users/me",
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
        Ok((200..=299, body)) => {
            if serde_json::from_slice::<Value>(&body).is_ok_and(|v| v.is_object()) {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Zoom test failed: The answer of Zoom could not be read: it is not what Zoom documents.".to_string(),
                }
            }
        }
        Ok((401 | 403, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — the access token may be expired. Reconnect via OAuth.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Zoom — retry shortly".to_string(),
        },
        Ok(_) => ProbeAdapterResult::Fail {
            reason: "Unable to reach Zoom API: Zoom request failed".to_string(),
        },
        Err(msg) => {
            let safe = if msg.to_ascii_lowercase().contains("etimedout") {
                "connect ETIMEDOUT".to_string()
            } else {
                redact_bearer(&redact_secret_value(&msg, access_token))
            };
            ProbeAdapterResult::Fail {
                reason: format!("Unable to reach Zoom API: {safe}"),
            }
        }
    }
}

pub(crate) async fn test_zuora(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    let base_url = str_field(fields, "baseUrl");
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
    if base_url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Base URL is required".to_string(),
        };
    }
    if base_url.len() < 8 || !base_url.is_char_boundary(8) || !base_url[..8].eq_ignore_ascii_case("https://") {
        return ProbeAdapterResult::Fail {
            reason: "Base URL must begin with https://".to_string(),
        };
    }
    let base = base_url.trim_end_matches('/');
    let body = form_encode(&[
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("client_secret", client_secret),
    ]);
    let rules: &[(&[&str], &str)] = &[
        (&["http 400", "http 401", "unauthorized", "invalid credentials", "invalid token"], "Authentication failed — verify the Client ID, the Client Secret and the Base URL of your Zuora tenant"),
        (&["http 403", "forbidden"], "Access denied — the Zuora user of the OAuth client lacks permission"),
        (&["http 429", "rate limit"], "Rate-limited by Zuora — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Zuora — check network and base URL"),
    ];
    match send_probe_http(
        &format!("{base}/oauth/token"),
        "POST",
        hdrs(&[
            ("Accept", "application/json"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ]),
        Some(Bytes::from(body)),
        HashMap::new(),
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
                    reason: "Zuora returned no access token — check the Base URL".to_string(),
                }
            }
        }
        Ok((status, _)) => {
            let rp = status_reason_phrase(status);
            let msg = if rp.is_empty() {
                format!("HTTP {status}")
            } else {
                format!("HTTP {status} {rp}")
            };
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Zuora", &msg, rules),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Zuora", &redact_secret_value(&redact_bearer(&msg), client_secret), rules),
        },
    }
}
