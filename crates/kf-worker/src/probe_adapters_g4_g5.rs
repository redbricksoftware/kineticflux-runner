//! Credential-test (`probe`) adapters for G4 (3) + G5 (1) vendors:
//! `dynamics365`, `m365`, `power-bi`, `youtube`.

use bytes::Bytes;
use regex::Regex;
use serde_json::{Map, Value};
use url::Url;

use crate::probe_adapters::{
    check_header_credential, cred_hdr, form_encode, hdrs, is_network_err, percent_encode_segment,
    redact_secret_value, send_probe_http, str_field, ProbeAdapterResult, ProbeAdapterRuntime,
};

fn normalise_dataverse_url(input: &str) -> String {
    let trimmed = input.trim();
    let bytes = trimmed.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'/' {
        if end >= 2 && bytes[end - 2] == b'/' {
            end = bytes.len();
            break;
        }
        end -= 1;
    }
    let no_slash = trimmed.get(..end).unwrap_or(trimmed);
    let re = Regex::new(r"/api/data/v[0-9.]+$").expect("valid regex");
    re.replace(no_slash, "").into_owned()
}

fn dataverse_url_problem(raw: &str) -> Option<&'static str> {
    const MSG: &str = "dataverseUrl must be the https URL of a Dataverse environment, such as https://yourorg.crm.dynamics.com or https://yourorg.api.crm4.dynamics.com";
    let Ok(u) = Url::parse(raw.trim()) else {
        return Some(MSG);
    };
    if u.scheme() != "https" {
        return Some(MSG);
    }
    let host = u.host_str().unwrap_or("");
    let re = Regex::new(r"^[a-z0-9_-]+(\.api)?\.crm\d*\.dynamics\.com$").expect("valid regex");
    if re.is_match(host) {
        None
    } else {
        Some(MSG)
    }
}

fn is_valid_path_seg(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t == "." || t == ".." {
        return false;
    }
    !s.bytes()
        .any(|b| b < 0x20 || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
}

async fn try_ms_refresh(
    tenant_id: &str,
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
    scope: &str,
    rt: &ProbeAdapterRuntime,
) -> Option<String> {
    if !is_valid_path_seg(tenant_id) {
        return None;
    }
    let body = form_encode(&[
        ("grant_type", "refresh_token"),
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("refresh_token", refresh_token),
        ("scope", scope),
    ]);
    let url = format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
        percent_encode_segment(tenant_id)
    );
    let (status, resp_body) = send_probe_http(
        &url,
        "POST",
        hdrs(&[("Content-Type", "application/x-www-form-urlencoded")]),
        Some(Bytes::from(body)),
        std::collections::HashMap::new(),
        rt,
    )
    .await
    .ok()?;
    if !(200..=299).contains(&status) {
        return None;
    }
    serde_json::from_slice::<Value>(&resp_body)
        .ok()
        .and_then(|v| {
            v.get("access_token")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
}

pub(crate) async fn test_dynamics365(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let tenant_id = str_field(fields, "tenantId");
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    let access_token = str_field(fields, "accessToken");
    let refresh_token = str_field(fields, "refreshToken");
    let dv_url = str_field(fields, "dataverseUrl");

    if tenant_id.is_empty() || client_id.is_empty() || client_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "tenantId, clientId, and clientSecret are required".to_string(),
        };
    }
    if dv_url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "dataverseUrl is required".to_string(),
        };
    }
    if let Some(problem) = dataverse_url_problem(dv_url) {
        return ProbeAdapterResult::Fail {
            reason: problem.to_string(),
        };
    }
    if access_token.is_empty() && refresh_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Either accessToken or refreshToken is required".to_string(),
        };
    }

    let norm = normalise_dataverse_url(dv_url);
    let endpoint = format!("{norm}/api/data/v9.2/WhoAmI");
    let map_status = |status: u16| match status {
        401 => "Authentication failed — verify your access token or refresh token (must be issued for this Dataverse environment)".to_string(),
        403 => "Access denied — the application may lack required Dataverse permissions".to_string(),
        404 => "Dataverse environment not found — verify the dataverseUrl".to_string(),
        429 => "Rate-limited by Dataverse — retry shortly".to_string(),
        s => format!("Dataverse returned HTTP {s}"),
    };
    let map_net = |msg: &str, tok: &str| {
        if is_network_err(&msg.to_ascii_lowercase()) {
            "Unable to reach Dataverse — check the dataverseUrl and your network".to_string()
        } else {
            format!("Dynamics 365 test failed: {}", redact_secret_value(msg, tok))
        }
    };

    if !access_token.is_empty() {
        let access_token = match check_header_credential("access token", access_token) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let auth = format!("Bearer {access_token}");
        match send_probe_http(
            &endpoint,
            "GET",
            hdrs(&[
                ("Authorization", &auth),
                ("Accept", "application/json"),
                ("OData-MaxVersion", "4.0"),
                ("OData-Version", "4.0"),
            ]),
            None,
            cred_hdr("Authorization", &auth),
            rt,
        )
        .await
        {
            Ok((200..=299, _)) => return ProbeAdapterResult::Ok,
            Ok((401, _)) => {}
            Ok((s, _)) => return ProbeAdapterResult::Fail { reason: map_status(s) },
            Err(m) => return ProbeAdapterResult::Fail { reason: map_net(&m, access_token) },
        }
    }

    if !refresh_token.is_empty() {
        let scope = format!("{norm}/.default");
        let Some(new_tok) = try_ms_refresh(tenant_id, client_id, client_secret, refresh_token, &scope, rt).await else {
            return ProbeAdapterResult::Fail {
                reason: "Access token expired and token refresh failed — verify clientId, clientSecret, and refreshToken (must be scoped to this Dataverse environment)".to_string(),
            };
        };
        let auth = format!("Bearer {new_tok}");
        return match send_probe_http(
            &endpoint,
            "GET",
            hdrs(&[
                ("Authorization", &auth),
                ("Accept", "application/json"),
                ("OData-MaxVersion", "4.0"),
                ("OData-Version", "4.0"),
            ]),
            None,
            cred_hdr("Authorization", &auth),
            rt,
        )
        .await
        {
            Ok((200..=299, _)) => ProbeAdapterResult::Ok,
            Ok((s, _)) => ProbeAdapterResult::Fail { reason: map_status(s) },
            Err(m) => ProbeAdapterResult::Fail { reason: map_net(&m, &new_tok) },
        };
    }

    ProbeAdapterResult::Fail {
        reason: "Authentication failed — verify your credentials".to_string(),
    }
}

pub(crate) async fn test_m365(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let tenant_id = str_field(fields, "tenantId");
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    let access_token = str_field(fields, "accessToken");
    let refresh_token = str_field(fields, "refreshToken");

    if tenant_id.is_empty() || client_id.is_empty() || client_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "tenantId, clientId, and clientSecret are required".to_string(),
        };
    }
    if access_token.is_empty() && refresh_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Either accessToken or refreshToken is required".to_string(),
        };
    }

    let endpoint = "https://graph.microsoft.com/v1.0/me";
    let map_status = |status: u16| match status {
        401 => "Authentication failed — verify your access token or refresh token".to_string(),
        403 => "Access denied — the application may lack required Microsoft Graph permissions".to_string(),
        404 => "User not found — verify the tenant ID".to_string(),
        429 => "Rate-limited by Microsoft Graph — retry shortly".to_string(),
        s => format!("Microsoft Graph returned HTTP {s}"),
    };
    let map_net = |msg: &str, tok: &str| {
        if is_network_err(&msg.to_ascii_lowercase()) {
            "Unable to reach Microsoft Graph — check your network".to_string()
        } else {
            format!("Microsoft Graph test failed: {}", redact_secret_value(msg, tok))
        }
    };

    if !access_token.is_empty() {
        let access_token = match check_header_credential("access token", access_token) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let auth = format!("Bearer {access_token}");
        match send_probe_http(
            endpoint,
            "GET",
            hdrs(&[("Authorization", &auth)]),
            None,
            cred_hdr("Authorization", &auth),
            rt,
        )
        .await
        {
            Ok((200..=299, _)) => return ProbeAdapterResult::Ok,
            Ok((401, _)) => {}
            Ok((s, _)) => return ProbeAdapterResult::Fail { reason: map_status(s) },
            Err(m) => return ProbeAdapterResult::Fail { reason: map_net(&m, access_token) },
        }
    }

    if !refresh_token.is_empty() {
        let Some(new_tok) = try_ms_refresh(
            tenant_id,
            client_id,
            client_secret,
            refresh_token,
            "https://graph.microsoft.com/.default",
            rt,
        )
        .await
        else {
            return ProbeAdapterResult::Fail {
                reason: "Access token expired and token refresh failed — verify clientId, clientSecret, and refreshToken".to_string(),
            };
        };
        let auth = format!("Bearer {new_tok}");
        return match send_probe_http(
            endpoint,
            "GET",
            hdrs(&[("Authorization", &auth)]),
            None,
            cred_hdr("Authorization", &auth),
            rt,
        )
        .await
        {
            Ok((200..=299, _)) => ProbeAdapterResult::Ok,
            Ok((s, _)) => ProbeAdapterResult::Fail { reason: map_status(s) },
            Err(m) => ProbeAdapterResult::Fail { reason: map_net(&m, &new_tok) },
        };
    }

    ProbeAdapterResult::Fail {
        reason: "Authentication failed — verify your credentials".to_string(),
    }
}

pub(crate) async fn test_power_bi(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let tenant_id = str_field(fields, "tenantId");
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    let access_token = str_field(fields, "accessToken");
    let refresh_token = str_field(fields, "refreshToken");

    if tenant_id.is_empty() || client_id.is_empty() || client_secret.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "tenantId, clientId, and clientSecret are required".to_string(),
        };
    }
    if access_token.is_empty() && refresh_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Either accessToken or refreshToken is required".to_string(),
        };
    }

    let endpoint = "https://api.powerbi.com/v1.0/myorg/groups?$top=1";
    let map_status = |status: u16| match status {
        401 => "Authentication failed — verify your access token or refresh token (must be issued for the Power BI audience)".to_string(),
        403 => "Access denied — the application may lack required Power BI permissions".to_string(),
        429 => "Rate-limited by Power BI — retry shortly".to_string(),
        s => format!("Power BI returned HTTP {s}"),
    };
    let map_net = |msg: &str, tok: &str| {
        if is_network_err(&msg.to_ascii_lowercase()) {
            "Unable to reach Power BI API — check your network".to_string()
        } else {
            format!("Power BI test failed: {}", redact_secret_value(msg, tok))
        }
    };

    if !access_token.is_empty() {
        let access_token = match check_header_credential("access token", access_token) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let auth = format!("Bearer {access_token}");
        match send_probe_http(
            endpoint,
            "GET",
            hdrs(&[("Authorization", &auth)]),
            None,
            cred_hdr("Authorization", &auth),
            rt,
        )
        .await
        {
            Ok((200..=299, _)) => return ProbeAdapterResult::Ok,
            Ok((401, _)) => {}
            Ok((s, _)) => return ProbeAdapterResult::Fail { reason: map_status(s) },
            Err(m) => return ProbeAdapterResult::Fail { reason: map_net(&m, access_token) },
        }
    }

    if !refresh_token.is_empty() {
        let Some(new_tok) = try_ms_refresh(
            tenant_id,
            client_id,
            client_secret,
            refresh_token,
            "https://analysis.windows.net/powerbi/api/.default",
            rt,
        )
        .await
        else {
            return ProbeAdapterResult::Fail {
                reason: "Access token expired and token refresh failed — verify clientId, clientSecret, and refreshToken (must include Power BI scope)".to_string(),
            };
        };
        let auth = format!("Bearer {new_tok}");
        return match send_probe_http(
            endpoint,
            "GET",
            hdrs(&[("Authorization", &auth)]),
            None,
            cred_hdr("Authorization", &auth),
            rt,
        )
        .await
        {
            Ok((200..=299, _)) => ProbeAdapterResult::Ok,
            Ok((s, _)) => ProbeAdapterResult::Fail { reason: map_status(s) },
            Err(m) => ProbeAdapterResult::Fail { reason: map_net(&m, &new_tok) },
        };
    }

    ProbeAdapterResult::Fail {
        reason: "Authentication failed — verify your credentials".to_string(),
    }
}

fn youtube_limit_reached(body: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    if let Some(errs) = v
        .get("error")
        .and_then(|e| e.get("errors"))
        .and_then(Value::as_array)
    {
        for e in errs {
            if let Some(r) = e.get("reason").and_then(Value::as_str) {
                if matches!(
                    r,
                    "quotaExceeded"
                        | "dailyLimitExceeded"
                        | "rateLimitExceeded"
                        | "userRateLimitExceeded"
                ) {
                    return true;
                }
            }
        }
    }
    if let Some(details) = v
        .get("error")
        .and_then(|e| e.get("details"))
        .and_then(Value::as_array)
    {
        for d in details {
            if matches!(
                d.get("reason").and_then(Value::as_str),
                Some("RATE_LIMIT_EXCEEDED" | "QUOTA_EXCEEDED")
            ) {
                return true;
            }
        }
    }
    false
}

pub(crate) async fn test_youtube(
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    const QUOTA_EXCEEDED: &str =
        "Quota exceeded — the YouTube API quota has been reached; try again later";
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
    match send_probe_http(
        "https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=false&id=UC_x5XG1OV2P6uZZ5FSM9Ttw",
        "GET",
        hdrs(&[("Accept", "application/json"), ("x-goog-api-key", key)]),
        None,
        cred_hdr("x-goog-api-key", key),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((403, body)) if youtube_limit_reached(&body) => ProbeAdapterResult::Fail {
            reason: QUOTA_EXCEEDED.to_string(),
        },
        Ok((400, _)) => ProbeAdapterResult::Fail {
            reason: "Bad request — verify your API key is correct".to_string(),
        },
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your YouTube Data API key".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — check the API key is enabled for YouTube Data API v3 in Google Cloud Console".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: QUOTA_EXCEEDED.to_string(),
        },
        Ok((s, _)) => ProbeAdapterResult::Fail {
            reason: format!("YouTube test failed: HTTP {s}"),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach YouTube — check your network connection".to_string()
            } else {
                format!("YouTube test failed: {}", redact_secret_value(&msg, key))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}
