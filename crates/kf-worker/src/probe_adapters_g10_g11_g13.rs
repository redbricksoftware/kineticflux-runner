//! Credential-test (`probe`) adapters for the HTTP vendors of G10 (18), G11 (11) and G13 (4).
//!
//! Most of them send one request and turn the status into a sentence, so a vendor is a row of
//! `VENDORS` (its name, whether its answer is quoted, and the sentences) plus the request.
//! Mirrors `runner/src/connectors/<vendor>/_testCredentials.ts`. Wanted difference: no key of the
//! connection is ever in a reason, also not if the vendor repeats it in its answer. Node looks
//! only for texts like `Api-Key: …` with some vendors.

use std::collections::{HashMap, HashSet};

use bytes::Bytes;
use kf_engine::connectors::groups::{g10::treasuredata::td_base, g11::datadog::dd_base};
use kf_engine::js_number::js_parse_float;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::probe_adapters::{
    assert_connector_subdomain, base64_encode, check_header_credential, form_encode, hdrs,
    http_err_text, send_probe_http, status_reason_phrase, str_field,
    probe_adapters_g12::check_url_public, ProbeAdapterResult, ProbeAdapterRuntime,
};

type Fields = Map<String, Value>;
/// `Err` is a finished reason.
type Checked<T> = Result<T, String>;

/// The first rule that fits gives the reason: one of its statuses, or one of its texts in the message.
struct Rule(&'static [u16], &'static [&'static str], &'static str);

struct Vendor {
    label: &'static str,
    /// What the vendor answered stands in the reason of an unknown failure (200 characters of it).
    quotes_answer: bool,
    rules: &'static [Rule],
    unreachable: &'static str,
}

struct Call<'a> {
    method: &'a str,
    url: String,
    headers: Vec<(&'a str, String)>,
    /// Names of the headers that carry a key.
    secret_headers: &'a [&'a str],
    body: Option<Value>,
}

/// The connection's own values that must not appear anywhere.
fn secrets_of(fields: &Fields) -> HashSet<String> {
    const SECRET_FIELDS: &[&str] = &[
        "apiKey", "accessToken", "refreshToken", "integrationKey", "apiToken", "clientSecret",
        "appKey", "apiSecret", "userToken", "botToken", "token", "privateKey",
    ];
    SECRET_FIELDS
        .iter()
        .map(|k| str_field(fields, k).trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

impl Vendor {
    fn explain(&self, status: Option<u16>, message: &str) -> String {
        let lower = message.to_lowercase();
        for Rule(statuses, texts, reason) in self.rules {
            if status.is_some_and(|s| statuses.contains(&s)) || texts.iter().any(|t| lower.contains(t)) {
                return (*reason).to_string();
            }
        }
        format!("{} test failed: {message}", self.label)
    }

    /// The reason for an answer that is not a success.
    fn refused(&self, fields: &Fields, status: u16, body: &[u8]) -> String {
        if !self.quotes_answer {
            return self.explain(Some(status), &format!("HTTP {status}"));
        }
        // The keys go first: the cut could split one, and then nothing would find it.
        let text = kf_engine::redact::redact_secrets(&String::from_utf8_lossy(body), &secrets_of(fields));
        let text: String = text.chars().take(200).collect();
        self.explain(Some(status), &http_err_text(status, status_reason_phrase(status), Some(&text)))
    }

    /// Sends the request. The answer may have any status.
    async fn send(&self, fields: &Fields, rt: &ProbeAdapterRuntime, call: Call<'_>) -> Checked<(u16, Bytes)> {
        let mut headers: Vec<(&str, String)> = Vec::new();
        for (name, value) in call.headers {
            match check_header_credential(&format!("value for {name}"), &value) {
                Ok(v) => headers.push((name, v.to_string())),
                Err(ProbeAdapterResult::Fail { reason }) => return Err(reason),
                Err(ProbeAdapterResult::Ok) => unreachable!("a check fails with a reason"),
            }
        }
        let secret: HashMap<String, String> = headers
            .iter()
            .filter(|(name, _)| call.secret_headers.contains(name))
            .map(|(n, v)| (n.to_string(), v.clone()))
            .collect();
        let all: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let body = call.body.map(|b| match b {
            Value::String(form) => Bytes::from(form),
            other => Bytes::from(other.to_string()),
        });
        send_probe_http(&call.url, call.method, hdrs(&all), body, secret, rt).await.map_err(|message| {
            let message = kf_engine::redact::redact_secrets(&message, &secrets_of(fields));
            if message.starts_with("fetch failed") || message.starts_with("ETIMEDOUT") {
                // AdRoll's sentence has room for the cause.
                return self.unreachable.replace("{cause}", &message);
            }
            self.explain(None, &message)
        })
    }

    /// The usual check: a success says that the key works.
    async fn ask(&self, fields: &Fields, rt: &ProbeAdapterRuntime, call: Call<'_>) -> Checked<Bytes> {
        let (status, body) = self.send(fields, rt, call).await?;
        if (200..300).contains(&status) { Ok(body) } else { Err(self.refused(fields, status, &body)) }
    }

    /// The JSON of a success. `null` is a value.
    fn read(&self, body: &[u8]) -> Checked<Value> {
        serde_json::from_slice(body).map_err(|_| {
            let name = self.label;
            let what = if body.trim_ascii().is_empty() {
                format!("The answer of {name} could not be read: it is empty.")
            } else {
                format!("The answer of {name} could not be read: it is not what {name} documents. Something between the runner and {name} may have answered instead.")
            };
            self.explain(None, &what)
        })
    }
}

fn get<'a>(url: impl Into<String>, headers: Vec<(&'a str, String)>, secret_headers: &'a [&'a str]) -> Call<'a> {
    Call { method: "GET", url: url.into(), headers, secret_headers, body: None }
}

fn need(fields: &Fields, name: &str, reason: &str) -> Checked<()> {
    if str_field(fields, name).is_empty() { Err(reason.to_string()) } else { Ok(()) }
}

/// A query as `URLSearchParams` writes it.
fn query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish()
}

/// Without the slashes at the end.
fn base_of(url: &str) -> &str {
    url.trim_end_matches('/')
}

const JSON: &str = "application/json";

/// Runs the check of `vendor`, one of this file.
pub(crate) async fn test(vendor: &str, fields: &Fields, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    match check(vendor, fields, rt).await {
        Ok(()) => ProbeAdapterResult::Ok,
        Err(reason) => ProbeAdapterResult::Fail { reason },
    }
}

async fn check(vendor: &str, f: &Fields, rt: &ProbeAdapterRuntime) -> Checked<()> {
    let s = |name: &str| str_field(f, name).to_string();
    let accept = || ("Accept", JSON.to_string());
    let content = || ("Content-Type", JSON.to_string());
    match vendor {
        "activecampaign" => {
            let refused = ACTIVECAMPAIGN.rules[0].2;
            need(f, "apiKey", refused)?;
            need(f, "accountUrl", refused)?;
            let url = s("accountUrl");
            let base = base_of(&url);
            check_url_public(base, rt).await.map_err(|e| ACTIVECAMPAIGN.explain(None, &format!("accountUrl: {e}")))?;
            let call = get(format!("{base}/api/3/users/me"), vec![("Api-Token", s("apiKey")), accept()], &["Api-Token"]);
            let (status, _) = ACTIVECAMPAIGN.send(f, rt, call).await?;
            if (200..300).contains(&status) {
                return Ok(());
            }
            // Its answer is not quoted, only the words of the status.
            Err(ACTIVECAMPAIGN.explain(None, &format!("HTTP {status} {}", status_reason_phrase(status))))
        }
        "bigcommerce" => {
            need(f, "accessToken", BIGCOMMERCE.rules[0].2)?;
            need(f, "storeHash", BIGCOMMERCE.rules[0].2)?;
            let hash = s("storeHash");
            assert_connector_subdomain(&hash, "storeHash").map_err(|e| BIGCOMMERCE.explain(None, &e))?;
            let url = format!("https://api.bigcommerce.com/stores/{hash}/v2/store");
            BIGCOMMERCE.ask(f, rt, get(url, vec![("X-Auth-Token", s("accessToken")), accept(), content()], &["X-Auth-Token"])).await.map(drop)
        }
        "deepgram" => {
            need(f, "apiKey", DEEPGRAM.rules[0].2)?;
            let key = format!("Token {}", s("apiKey"));
            DEEPGRAM.ask(f, rt, get("https://api.deepgram.com/v1/projects", vec![("Authorization", key)], &["Authorization"])).await.map(drop)
        }
        "elevenlabs" => {
            need(f, "apiKey", ELEVENLABS.rules[0].2)?;
            let call = get("https://api.elevenlabs.io/v1/user", vec![("xi-api-key", s("apiKey"))], &["xi-api-key"]);
            let (status, body) = ELEVENLABS.send(f, rt, call).await?;
            // A key that may only make sound is a good key.
            let text = String::from_utf8_lossy(&body);
            let limited = matches!(status, 401 | 403)
                && (text.contains("\"missing_permissions\"") || text.contains("\"insufficient_permissions\""));
            if limited || (200..300).contains(&status) { Ok(()) } else { Err(ELEVENLABS.refused(f, status, &body)) }
        }
        "iterable" => {
            need(f, "apiKey", ITERABLE.rules[0].2)?;
            // A key works only in the data center of its project.
            let eu = if s("region") == "eu" { ".eu" } else { "" };
            ITERABLE.ask(f, rt, get(format!("https://api{eu}.iterable.com/api/channels"), vec![("Api-Key", s("apiKey")), content()], &["Api-Key"])).await.map(drop)
        }
        "jumpcloud" => {
            need(f, "apiKey", "API key is required")?;
            JUMPCLOUD.ask(f, rt, get("https://console.jumpcloud.com/api/systemusers?limit=1", vec![("x-api-key", s("apiKey")), accept()], &["x-api-key"])).await.map(drop)
        }
        "orderful" => {
            need(f, "apiKey", "API key is required")?;
            ORDERFUL.ask(f, rt, get("https://api.orderful.com/v3/transactions?limit=1", vec![accept(), ("orderful-api-key", s("apiKey"))], &["orderful-api-key"])).await.map(drop)
        }
        "ortto" => {
            need(f, "apiKey", "API key is required")?;
            need(f, "apiHost", "API host is required")?;
            let host = s("apiHost");
            let url = format!("{}/v1/person/get", base_of(&host));
            check_url_public(&url, rt).await.map_err(|e| ORTTO.explain(None, &format!("ortto.apiHost: {e}")))?;
            let mut call = get(url, vec![content(), accept(), ("X-Api-Key", s("apiKey"))], &["X-Api-Key"]);
            call.method = "POST";
            call.body = Some(json!({ "fields": ["str::first", "str::last", "str::email"], "limit": 1 }));
            ORTTO.ask(f, rt, call).await.map(drop)
        }
        "pendo" => {
            need(f, "integrationKey", "Integration key is required")?;
            let name = "x-pendo-integration-key";
            PENDO.ask(f, rt, get("https://app.pendo.io/api/v1/feature", vec![(name, s("integrationKey")), content(), accept()], &[name])).await.map(drop)
        }
        "pinecone" => {
            need(f, "apiKey", PINECONE.rules[0].2)?;
            PINECONE.ask(f, rt, get("https://api.pinecone.io/indexes", vec![("Api-Key", s("apiKey")), accept()], &["Api-Key"])).await.map(drop)
        }
        "qdrant" | "weaviate" => {
            need(f, "baseUrl", "Cluster URL is required")?;
            need(f, "apiKey", "API Key is required")?;
            let is_qdrant = vendor == "qdrant";
            let kind = if is_qdrant { &QDRANT } else { &WEAVIATE };
            let url = s("baseUrl");
            let base = base_of(&url);
            check_url_public(base, rt).await.map_err(|e| kind.explain(None, &format!("baseUrl: {e}")))?;
            let call = if is_qdrant {
                get(format!("{base}/collections"), vec![("api-key", s("apiKey")), accept()], &["api-key"])
            } else {
                get(format!("{base}/v1/schema"), vec![("Authorization", format!("Bearer {}", s("apiKey"))), accept()], &["Authorization"])
            };
            kind.ask(f, rt, call).await.map(drop)
        }
        "pipedrive" => {
            need(f, "apiKey", PIPEDRIVE.rules[0].2)?;
            PIPEDRIVE.ask(f, rt, get("https://api.pipedrive.com/v1/users/me", vec![accept(), ("x-api-token", s("apiKey"))], &["x-api-token"])).await.map(drop)
        }
        "qualtrics" => {
            need(f, "apiToken", "API token is required")?;
            need(f, "datacenterId", "Datacenter ID is required")?;
            let id = s("datacenterId");
            assert_connector_subdomain(&id, "datacenterId").map_err(|_| "Datacenter ID is invalid — expected a bare label such as \"iad1\" or \"fra1\" (no dots, slashes, or special characters)".to_string())?;
            QUALTRICS.ask(f, rt, get(format!("https://{id}.qualtrics.com/API/v3/whoami"), vec![accept(), ("X-API-TOKEN", s("apiToken"))], &["X-API-TOKEN"])).await.map(drop)
        }
        "smartrecruiters" => {
            need(f, "apiKey", "API key is required")?;
            SMARTRECRUITERS.ask(f, rt, get("https://api.smartrecruiters.com/jobs?limit=1", vec![("X-SmartToken", s("apiKey")), accept()], &["X-SmartToken"])).await.map(drop)
        }
        "treasuredata" => {
            need(f, "apiKey", "API key is required")?;
            let base = td_base(Some(str_field(f, "region"))).map_err(|e| TREASUREDATA.explain(None, &e.message))?;
            TREASUREDATA.ask(f, rt, get(format!("{base}/database/list"), vec![("Authorization", format!("TD1 {}", s("apiKey"))), accept()], &["Authorization"])).await.map(drop)
        }
        "zoho-books" => zoho(f, rt, Some("organizationId")).await,
        "zoho-crm" => zoho(f, rt, None).await,
        "zoho-desk" => zoho(f, rt, Some("orgId")).await,
        "adroll" => adroll(f, rt).await,
        "algolia" => {
            need(f, "applicationId", "Application ID is required")?;
            need(f, "apiKey", "API Key is required")?;
            let id = s("applicationId");
            if !id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
                return Err("Invalid Application ID — must contain uppercase letters and digits only (e.g. \"B1G2H3K4J5\")".to_string());
            }
            let call = get(
                format!("https://{id}-dsn.algolia.net/1/indexes"),
                vec![("X-Algolia-Application-Id", id), ("X-Algolia-API-Key", s("apiKey")), accept()],
                &["X-Algolia-API-Key"],
            );
            let (status, body) = ALGOLIA.send(f, rt, call).await?;
            let said = if status == 403 { String::from_utf8_lossy(&body).to_lowercase() } else { String::new() };
            // A key for searching only may not list the indexes, and is a good key.
            if (200..300).contains(&status) || said.contains("method not allowed") {
                return Ok(());
            }
            if said.contains("invalid application-id") {
                return Err(ALGOLIA.rules[0].2.to_string());
            }
            Err(ALGOLIA.refused(f, status, &body))
        }
        "copper" => {
            need(f, "apiKey", "API key is required")?;
            need(f, "email", "User email is required")?;
            let headers = vec![
                ("X-PW-AccessToken", s("apiKey")),
                ("X-PW-Application", "developer_api".to_string()),
                ("X-PW-UserEmail", s("email")),
                content(),
            ];
            COPPER.ask(f, rt, get("https://api.copper.com/developer_api/v1/account", headers, &["X-PW-AccessToken", "X-PW-UserEmail"])).await.map(drop)
        }
        "datadog" => {
            for name in ["apiKey", "appKey", "site"] {
                need(f, name, DATADOG.rules[0].2)?;
            }
            let base = dd_base(str_field(f, "site")).map_err(|e| DATADOG.explain(None, &e.message))?;
            let ask = |path: &str| {
                let headers = vec![("DD-API-KEY", s("apiKey")), ("DD-APPLICATION-KEY", s("appKey")), accept()];
                get(format!("{base}{path}"), headers, &["DD-API-KEY", "DD-APPLICATION-KEY"])
            };
            // The first address looks only at the API key.
            DATADOG.ask(f, rt, ask("/api/v1/validate")).await?;
            let (status, body) = DATADOG.send(f, rt, ask("/api/v1/monitor?page=0&page_size=1")).await?;
            match status {
                200..=299 => Ok(()),
                401 | 403 => Err("The API key is valid, but Datadog refused the application key. Verify it. If its scopes are limited, it needs \"monitors_read\"".to_string()),
                _ => Err(DATADOG.refused(f, status, &body)),
            }
        }
        "harvest" => {
            need(f, "accessToken", HARVEST.rules[0].2)?;
            need(f, "accountId", HARVEST.rules[0].2)?;
            let headers = vec![
                ("Authorization", format!("Bearer {}", s("accessToken"))),
                ("Harvest-Account-Id", s("accountId")),
                ("User-Agent", "KineticFlux/1.0".to_string()),
                accept(),
            ];
            HARVEST.ask(f, rt, get("https://api.harvestapp.com/v2/users/me", headers, &["Authorization"])).await.map(drop)
        }
        "jobvite" => {
            need(f, "apiKey", "API key is required")?;
            need(f, "apiSecret", "API secret is required")?;
            let q = query(&[("api", str_field(f, "apiKey")), ("sc", str_field(f, "apiSecret")), ("count", "1")]);
            JOBVITE.ask(f, rt, get(format!("https://api.jobvite.com/api/v2/job?{q}"), vec![accept()], &[])).await.map(drop)
        }
        "quickbase" => {
            need(f, "userToken", "User token is required")?;
            need(f, "realmHostname", "Realm hostname is required")?;
            let headers = vec![
                ("Authorization", format!("QB-USER-TOKEN {}", s("userToken"))),
                ("QB-Realm-Hostname", s("realmHostname")),
                accept(),
            ];
            let call = get("https://api.quickbase.com/v1/fields?tableId=__test__", headers, &["Authorization"]);
            let (status, body) = QUICKBASE.send(f, rt, call).await?;
            // There is no such table: who hears that has been let in.
            if matches!(status, 200..=299 | 400 | 404) { Ok(()) } else { Err(QUICKBASE.refused(f, status, &body)) }
        }
        "serpapi" => {
            need(f, "apiKey", "API key is required")?;
            let q = query(&[("api_key", str_field(f, "apiKey"))]);
            SERPAPI.ask(f, rt, get(format!("https://serpapi.com/account.json?{q}"), vec![accept()], &[])).await.map(drop)
        }
        "telegram" => {
            need(f, "botToken", "Bot token is required")?;
            let token = s("botToken");
            // It stands in the path.
            let plain = token.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
            if !plain || token == "." || token == ".." {
                return Err(TELEGRAM.explain(None, "Invalid bot token: only letters, digits, and any of . _ : - are allowed"));
            }
            let (status, body) = TELEGRAM.send(f, rt, get(format!("https://api.telegram.org/bot{token}/getMe"), vec![accept()], &[])).await?;
            let said_ok = serde_json::from_slice::<Value>(&body).is_ok_and(|b| b["ok"] == Value::Bool(true));
            if (200..300).contains(&status) && said_ok { Ok(()) } else { Err(TELEGRAM.refused(f, status, &body)) }
        }
        "trello" => {
            need(f, "apiKey", "API key and token are required")?;
            need(f, "token", "API key and token are required")?;
            let auth = format!("OAuth oauth_consumer_key=\"{}\", oauth_token=\"{}\"", s("apiKey"), s("token"));
            TRELLO.ask(f, rt, get("https://api.trello.com/1/members/me", vec![accept(), ("Authorization", auth)], &["Authorization"])).await.map(drop)
        }
        "zerobounce" => {
            need(f, "apiKey", "API key is required")?;
            let q = query(&[("api_key", str_field(f, "apiKey"))]);
            let body = ZEROBOUNCE.ask(f, rt, get(format!("https://api.zerobounce.net/v2/getcredits?{q}"), vec![accept()], &[])).await?;
            // A wrong key gets a success with -1.
            let credits = match &ZEROBOUNCE.read(&body)?["Credits"] {
                Value::String(text) => js_parse_float(text),
                Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
                _ => f64::NAN,
            };
            if credits >= 0.0 { Ok(()) } else { Err(ZEROBOUNCE.rules[0].2.to_string()) }
        }
        "braintree" => braintree(f, rt).await,
        "monday" => monday(f, rt).await,
        "newrelic" => newrelic(f, rt).await,
        other => unreachable!("{other} is not a vendor of this file"),
    }
}

async fn zoho(f: &Fields, rt: &ProbeAdapterRuntime, organization: Option<&str>) -> Checked<()> {
    const CENTERS: &[(&str, &str)] = &[
        ("com", "accounts.zoho.com"),
        ("eu", "accounts.zoho.eu"),
        ("in", "accounts.zoho.in"),
        ("com.au", "accounts.zoho.com.au"),
        ("jp", "accounts.zoho.jp"),
        ("ca", "accounts.zohocloud.ca"),
        ("sa", "accounts.zoho.sa"),
    ];
    need(f, "clientId", "Client ID is required")?;
    need(f, "clientSecret", "Client Secret is required")?;
    need(f, "refreshToken", "Refresh Token is required")?;
    if let Some(name) = organization {
        need(f, name, "Organization ID is required")?;
    }
    need(f, "dataCenter", "Data Center is required")?;
    let center = str_field(f, "dataCenter");
    let Some((_, host)) = CENTERS.iter().find(|(name, _)| *name == center) else {
        let names: Vec<&str> = CENTERS.iter().map(|(name, _)| *name).collect();
        return Err(format!("Unknown data center \"{center}\" — must be one of: {}", names.join(", ")));
    };
    let form = form_encode(&[
        ("grant_type", "refresh_token"),
        ("client_id", str_field(f, "clientId")),
        ("client_secret", str_field(f, "clientSecret")),
        ("refresh_token", str_field(f, "refreshToken")),
    ]);
    let mut call = get(format!("https://{host}/oauth/v2/token"), vec![("Content-Type", "application/x-www-form-urlencoded".to_string())], &[]);
    call.method = "POST";
    call.body = Some(Value::String(form));
    let (status, body) = ZOHO.send(f, rt, call).await?;
    // Zoho reports a refused key with a success, too, so only what it says counts.
    let answer: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if answer["access_token"].as_str().is_some_and(|t| !t.is_empty()) {
        return Ok(());
    }
    if answer["error"].is_string() {
        return Err(ZOHO.rules[0].2.to_string());
    }
    Err(ZOHO.explain(Some(status), &format!("HTTP {status}")))
}

async fn adroll(f: &Fields, rt: &ProbeAdapterRuntime) -> Checked<()> {
    need(f, "accessToken", "Access token is required.")?;
    need(f, "refreshToken", "Refresh token is required.")?;
    let client_id = std::env::var("ADROLL_CLIENT_ID").unwrap_or_default();
    if client_id.is_empty() {
        return Err("ADROLL_CLIENT_ID is not configured on this deployment. Contact your platform administrator.".to_string());
    }
    let call = get(
        format!("https://api.nextroll.com/audience/v1/advertisers?{}", query(&[("apikey", &client_id)])),
        vec![("Authorization", format!("Bearer {}", str_field(f, "accessToken"))), ("Accept", JSON.to_string()), ("Content-Type", JSON.to_string())],
        &["Authorization"],
    );
    let (status, body) = ADROLL.send(f, rt, call).await?;
    let answer = serde_json::from_slice::<Value>(&body);
    match status {
        204 | 205 => return Ok(()),
        // An empty answer counts as one that did not arrive.
        200..=299 if body.trim_ascii().is_empty() => return Err("Unable to reach AdRoll API: The answer of AdRoll could not be read: it is empty.".to_string()),
        200..=299 => return ADROLL.read(&body).map(drop),
        401 | 403 => return Err("Authentication failed — the access token may be expired or the connection is missing required scopes. Reconnect via OAuth.".to_string()),
        429 => return Err("Rate-limited by AdRoll — retry shortly.".to_string()),
        _ => {}
    }
    let answer = answer.unwrap_or(Value::Null);
    let said = [&answer["error_description"], &answer["error"], &answer["meta"]["msg"], &answer["message"]]
        .into_iter()
        .filter_map(Value::as_str)
        .find(|m| !m.is_empty())
        .unwrap_or("AdRoll request failed");
    let said = kf_engine::redact::redact_secrets(said, &secrets_of(f));
    let keys = Regex::new(r"(Bearer\s+|Basic\s+|apikey=)[^&\s]+").expect("valid regex");
    let said = keys.replace_all(&said, "${1}[REDACTED]");
    Err(if status >= 500 { format!("Unable to reach AdRoll API: {said}") } else { format!("AdRoll test failed: {said}") })
}

async fn braintree(f: &Fields, rt: &ProbeAdapterRuntime) -> Checked<()> {
    need(f, "publicKey", "Public key is required")?;
    need(f, "privateKey", "Private key is required")?;
    need(f, "merchantId", "Merchant ID is required")?;
    need(f, "environment", "Environment is required")?;
    let sandbox = if str_field(f, "environment") == "production" { "" } else { "sandbox." };
    let pair = base64_encode(format!("{}:{}", str_field(f, "publicKey"), str_field(f, "privateKey")).as_bytes());
    let call = Call {
        method: "POST",
        url: format!("https://payments.{sandbox}braintree-api.com/graphql"),
        headers: vec![
            ("Content-Type", JSON.to_string()),
            ("Accept", JSON.to_string()),
            ("Authorization", format!("Basic {pair}")),
            ("Braintree-Version", "2024-08-01".to_string()),
        ],
        secret_headers: &["Authorization"],
        body: Some(json!({ "query": "{ ping }" })),
    };
    let answer = BRAINTREE.read(&BRAINTREE.ask(f, rt, call).await?)?;
    if let Some(error) = answer["errors"].get(0) {
        let said = error["message"].as_str().unwrap_or("no reason given");
        let said = kf_engine::redact::redact_secrets(said, &secrets_of(f));
        let basic = Regex::new(r"(?i)Basic\s+[A-Za-z0-9+/=]+").expect("valid regex");
        return Err(format!("Braintree GraphQL error: {}", basic.replace_all(&said, "Basic [REDACTED]")));
    }
    if answer["data"]["ping"].as_str().is_some_and(|p| !p.is_empty()) {
        return Ok(());
    }
    Err("Unexpected response from Braintree — credentials may be invalid".to_string())
}

async fn monday(f: &Fields, rt: &ProbeAdapterRuntime) -> Checked<()> {
    need(f, "apiToken", "API token is required")?;
    let call = Call {
        method: "POST",
        url: "https://api.monday.com/v2".to_string(),
        headers: vec![
            ("Content-Type", JSON.to_string()),
            ("Accept", JSON.to_string()),
            ("Authorization", str_field(f, "apiToken").to_string()),
        ],
        secret_headers: &["Authorization"],
        body: Some(json!({ "query": "{ me { id name } }" })),
    };
    let answer = MONDAY.read(&MONDAY.ask(f, rt, call).await?)?;
    if let Some(error) = answer["errors"].get(0) {
        let said = kf_engine::redact::redact_secrets(error["message"].as_str().unwrap_or("GraphQL error"), &secrets_of(f));
        return Err(MONDAY.explain(None, &said));
    }
    match &answer["data"]["me"]["id"] {
        Value::String(id) if !id.is_empty() => Ok(()),
        Value::Number(_) => Ok(()),
        _ => Err("Monday.com token appears valid but returned no user info".to_string()),
    }
}

async fn newrelic(f: &Fields, rt: &ProbeAdapterRuntime) -> Checked<()> {
    need(f, "apiKey", NEWRELIC.rules[1].2)?;
    need(f, "accountId", NEWRELIC.rules[1].2)?;
    let key = ("Api-Key", str_field(f, "apiKey").to_string());
    let content = ("Content-Type", JSON.to_string());
    NEWRELIC.ask(f, rt, get("https://api.newrelic.com/v2/applications.json", vec![key.clone(), content.clone()], &["Api-Key"])).await?;

    // The key can be good and the account not: NRQL steps need both.
    let account = str_field(f, "accountId").trim();
    if account.is_empty() || !account.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NEWRELIC.explain(None, "The Account ID of the New Relic connection must be a number."));
    }
    let call = Call {
        method: "POST",
        url: "https://api.newrelic.com/graphql".to_string(),
        headers: vec![key, content, ("Accept", JSON.to_string())],
        secret_headers: &["Api-Key"],
        body: Some(json!({ "query": format!("{{ actor {{ account(id: {account}) {{ id }} }} }}") })),
    };
    let (status, body) = NEWRELIC.send(f, rt, call).await?;
    if !(200..300).contains(&status) {
        return Err(NEWRELIC.explain(None, &format!("New Relic API error: HTTP {status}")));
    }
    let answer = NEWRELIC.read(&body)?;
    let errors: Vec<&str> = answer["errors"].as_array().into_iter().flatten().map(|e| e["message"].as_str().unwrap_or("")).collect();
    if errors.is_empty() && !answer["data"]["actor"]["account"].is_null() {
        return Ok(());
    }
    let said = errors.join("; ");
    let said = if said.is_empty() { format!("no access to account {account}") } else { said };
    let said = kf_engine::redact::redact_secrets(&said, &secrets_of(f));
    let keys = Regex::new(r"NRAK-[A-Z0-9]+").expect("valid regex");
    Err(NEWRELIC.explain(None, &format!("New Relic refused the query: {}", keys.replace_all(&said, "NRAK-[REDACTED]"))))
}

const ACTIVECAMPAIGN: Vendor = Vendor {
    label: "ActiveCampaign",
    quotes_answer: false,
    rules: &[
        Rule(&[], &["http 401", "unauthorized", "invalid api key", "authentication"], "Authentication failed — verify your ActiveCampaign API key"),
        Rule(&[], &["http 403", "forbidden"], "API key lacks permission for this resource"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by ActiveCampaign — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network", "invalid url", "failed to parse"], "Unable to reach ActiveCampaign — check your Account URL and network"),
    ],
    unreachable: "Unable to reach ActiveCampaign — check your Account URL and network",
};

const BIGCOMMERCE: Vendor = Vendor {
    label: "BigCommerce",
    quotes_answer: true,
    rules: &[
        Rule(&[], &["http 401", "unauthorized", "invalid credentials"], "Authentication failed — verify your BigCommerce access token"),
        Rule(&[], &["http 403", "forbidden"], "Access token lacks the permission that this test needs — give it the scope \"Information & Settings: read-only\""),
        Rule(&[], &["http 404", "not found"], "Store not found — verify your store hash"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by BigCommerce — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach BigCommerce — check network and store hash"),
    ],
    unreachable: "Unable to reach BigCommerce — check network and store hash",
};

const DEEPGRAM: Vendor = Vendor {
    label: "Deepgram",
    quotes_answer: true,
    rules: &[
        Rule(&[], &["http 401", "invalid_api_key", "unauthorized"], "Authentication failed — verify your Deepgram API key"),
        Rule(&[], &["http 403", "forbidden"], "API key lacks permission for this resource"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by Deepgram — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Deepgram — check network"),
    ],
    unreachable: "Unable to reach Deepgram — check network",
};

const ELEVENLABS: Vendor = Vendor {
    label: "ElevenLabs",
    quotes_answer: true,
    rules: &[
        Rule(&[], &["http 401", "invalid_api_key", "unauthorized"], "Authentication failed — verify your ElevenLabs API key"),
        Rule(&[], &["http 403", "forbidden"], "API key lacks permission for this resource"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by ElevenLabs — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach ElevenLabs — check network"),
    ],
    unreachable: "Unable to reach ElevenLabs — check network",
};

const ITERABLE: Vendor = Vendor {
    label: "Iterable",
    quotes_answer: true,
    rules: &[
        Rule(&[], &["http 401", "unauthorized", "invalid api key", "authentication"], "Authentication failed — verify your Iterable API key"),
        Rule(&[], &["http 403", "forbidden"], "API key lacks permission for this resource"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by Iterable — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Iterable — check network"),
    ],
    unreachable: "Unable to reach Iterable — check network",
};

const JUMPCLOUD: Vendor = Vendor {
    label: "JumpCloud",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid api key"], "Authentication failed — verify your JumpCloud API key"),
        Rule(&[403], &["forbidden"], "Access denied — the API key may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by JumpCloud — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach JumpCloud — check your network connection"),
    ],
    unreachable: "Unable to reach JumpCloud — check your network connection",
};

const ORDERFUL: Vendor = Vendor {
    label: "Orderful",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid api key"], "Authentication failed — verify your Orderful API key"),
        Rule(&[403], &["forbidden"], "Access denied — the API key may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Orderful — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Orderful — check your network connection"),
    ],
    unreachable: "Unable to reach Orderful — check your network connection",
};

const ORTTO: Vendor = Vendor {
    label: "Ortto",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid api key"], "Authentication failed — verify your Ortto API key"),
        Rule(&[403], &["forbidden"], "Access denied — the API key may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Ortto — retry shortly"),
        Rule(&[], &["not in allowlist", "not allowed", "blocked", "private", "loopback", "link-local", "http not allowed"], "API host is not a public HTTPS endpoint — loopback, private, link-local, and metadata addresses are blocked."),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Ortto — check your API host URL and network connection"),
    ],
    unreachable: "Unable to reach Ortto — check your API host URL and network connection",
};

const PENDO: Vendor = Vendor {
    label: "Pendo",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid"], "Authentication failed — verify your Pendo integration key"),
        Rule(&[403], &["forbidden"], "Access denied — the integration key may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Pendo — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Pendo — check your network connection"),
    ],
    unreachable: "Unable to reach Pendo — check your network connection",
};

const PINECONE: Vendor = Vendor {
    label: "Pinecone",
    quotes_answer: true,
    rules: &[
        Rule(&[], &["http 401", "unauthorized"], "Authentication failed — verify your Pinecone API key"),
        Rule(&[], &["http 403", "forbidden"], "API key lacks permission for this resource"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by Pinecone — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Pinecone — check network"),
    ],
    unreachable: "Unable to reach Pinecone — check network",
};

const QDRANT: Vendor = Vendor {
    label: "Qdrant",
    quotes_answer: true,
    rules: &[
        Rule(&[], &["http 401", "unauthorized"], "Authentication failed — verify your Qdrant API key"),
        Rule(&[], &["http 403", "forbidden"], "API key lacks permission for this cluster"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by Qdrant — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach the Qdrant cluster — check the cluster URL and network"),
    ],
    unreachable: "Unable to reach the Qdrant cluster — check the cluster URL and network",
};

const WEAVIATE: Vendor = Vendor {
    label: "Weaviate",
    quotes_answer: true,
    rules: &[
        Rule(&[], &["http 401", "unauthorized"], "Authentication failed — verify your Weaviate API key"),
        Rule(&[], &["http 403", "forbidden"], "API key lacks permission for this cluster"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by Weaviate — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach the Weaviate cluster — check the cluster URL and network"),
    ],
    unreachable: "Unable to reach the Weaviate cluster — check the cluster URL and network",
};

const PIPEDRIVE: Vendor = Vendor {
    label: "Pipedrive",
    quotes_answer: true,
    rules: &[
        Rule(&[], &["http 401", "unauthorized"], "Authentication failed — verify your Pipedrive API token"),
        Rule(&[], &["http 403", "forbidden"], "Token lacks required permission — check API access in Settings"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by Pipedrive — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Pipedrive — check network"),
    ],
    unreachable: "Unable to reach Pipedrive — check network",
};

const QUALTRICS: Vendor = Vendor {
    label: "Qualtrics",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid api token"], "Authentication failed — verify your Qualtrics API token"),
        Rule(&[403], &["forbidden"], "Access denied — the API token may lack required permissions"),
        Rule(&[404], &["not found"], "Datacenter not found — verify your Qualtrics datacenter ID (e.g. iad1, sjc1, fra1)"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Qualtrics — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Qualtrics — check your datacenter ID and network connection"),
    ],
    unreachable: "Unable to reach Qualtrics — check your datacenter ID and network connection",
};

const SMARTRECRUITERS: Vendor = Vendor {
    label: "SmartRecruiters",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized"], "Authentication failed — verify your SmartRecruiters API key"),
        Rule(&[403], &["forbidden"], "Access denied — the API key may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by SmartRecruiters — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach SmartRecruiters — check your network connection"),
    ],
    unreachable: "Unable to reach SmartRecruiters — check your network connection",
};

const TREASUREDATA: Vendor = Vendor {
    label: "Treasure Data",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid api key"], "Authentication failed — verify your Treasure Data API key and the region of your account"),
        Rule(&[403], &["forbidden"], "Access denied — the API key may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Treasure Data — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Treasure Data — check your network connection"),
    ],
    unreachable: "Unable to reach Treasure Data — check your network connection",
};

const ALGOLIA: Vendor = Vendor {
    label: "Algolia",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid credentials"], "Authentication failed — verify your Algolia Application ID and API Key"),
        Rule(&[403], &["forbidden"], "Access denied — the API key may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Algolia — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Algolia — check your network connection"),
    ],
    unreachable: "Unable to reach Algolia — check your network connection",
};

const COPPER: Vendor = Vendor {
    label: "Copper",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid", "authentication"], "Authentication failed — verify your Copper API key and user email"),
        Rule(&[403], &["forbidden"], "Access denied — the API key may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Copper — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Copper — check your network connection"),
    ],
    unreachable: "Unable to reach Copper — check your network connection",
};

const DATADOG: Vendor = Vendor {
    label: "Datadog",
    quotes_answer: true,
    rules: &[
        Rule(&[], &["http 401", "http 403", "forbidden", "unauthorized", "invalid api key", "authentication"], "Authentication failed — verify your Datadog API key and application key"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by Datadog — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network", "invalid url", "failed to parse"], "Unable to reach Datadog — check your Site value and network"),
    ],
    unreachable: "Unable to reach Datadog — check your Site value and network",
};

const HARVEST: Vendor = Vendor {
    label: "Harvest",
    quotes_answer: true,
    rules: &[
        Rule(&[], &["http 401", "unauthorized", "invalid credentials"], "Authentication failed — verify your Harvest Personal Access Token"),
        Rule(&[], &["http 403", "forbidden"], "Access token lacks permission for this resource"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by Harvest — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Harvest — check network connectivity"),
    ],
    unreachable: "Unable to reach Harvest — check network connectivity",
};

const JOBVITE: Vendor = Vendor {
    label: "Jobvite",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized"], "Authentication failed — verify your Jobvite API key and secret"),
        Rule(&[403], &["forbidden"], "Access denied — the API credentials may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Jobvite — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Jobvite — check your network connection"),
    ],
    unreachable: "Unable to reach Jobvite — check your network connection",
};

const QUICKBASE: Vendor = Vendor {
    label: "Quickbase",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid user token"], "Authentication failed — verify your Quickbase user token"),
        Rule(&[403], &["forbidden"], "Access denied — the user token may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Quickbase — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Quickbase — check your network connection"),
    ],
    unreachable: "Unable to reach Quickbase — check your network connection",
};

const SERPAPI: Vendor = Vendor {
    label: "SerpAPI",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid api key"], "Authentication failed — verify your SerpAPI API key"),
        Rule(&[403], &["forbidden"], "Access denied — the API key may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by SerpAPI — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach SerpAPI — check your network connection"),
    ],
    unreachable: "Unable to reach SerpAPI — check your network connection",
};

const TELEGRAM: Vendor = Vendor {
    label: "Telegram",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid token", "not found"], "Authentication failed — verify your Telegram Bot Token"),
        Rule(&[403], &["forbidden"], "Access denied — the bot token may have been revoked"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Telegram — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Telegram — check your network connection"),
    ],
    unreachable: "Unable to reach Telegram — check your network connection",
};

const TRELLO: Vendor = Vendor {
    label: "Trello",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid token"], "Authentication failed — verify your API key and token"),
        Rule(&[403], &["forbidden"], "Access denied — the token may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Trello — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout", "fetch failed"], "Unable to reach Trello — check your network connection"),
    ],
    unreachable: "Unable to reach Trello — check your network connection",
};

const ZEROBOUNCE: Vendor = Vendor {
    label: "ZeroBounce",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "invalid api key"], "Authentication failed — verify your ZeroBounce API key"),
        Rule(&[403], &["forbidden"], "Access denied — the API key may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by ZeroBounce — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach ZeroBounce — check your network connection"),
    ],
    unreachable: "Unable to reach ZeroBounce — check your network connection",
};

const BRAINTREE: Vendor = Vendor {
    label: "Braintree",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "authentication"], "Authentication failed — verify your Braintree public key and private key"),
        Rule(&[403], &["forbidden"], "Access denied — the API keys may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Braintree — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Braintree — check your network connection"),
    ],
    unreachable: "Unable to reach Braintree — check your network connection",
};

const MONDAY: Vendor = Vendor {
    label: "Monday.com",
    quotes_answer: false,
    rules: &[
        Rule(&[401], &["unauthorized", "unauthenticated", "invalid token", "invalid api key"], "Authentication failed — verify your Monday.com API token"),
        Rule(&[403], &["forbidden"], "Access denied — the API token may lack required permissions"),
        Rule(&[429], &["rate limit", "too many requests"], "Rate-limited by Monday.com — retry shortly"),
        Rule(&[], &["econnrefused", "enotfound", "etimedout"], "Unable to reach Monday.com — check your network connection"),
    ],
    unreachable: "Unable to reach Monday.com — check your network connection",
};

const NEWRELIC: Vendor = Vendor {
    label: "New Relic",
    quotes_answer: true,
    rules: &[
        Rule(&[], &["http 403", "forbidden"], "API key lacks permission for this resource"),
        Rule(&[], &["http 401", "unauthorized", "invalid api key"], "Authentication failed — verify your New Relic API key"),
        Rule(&[], &["http 429", "rate limit"], "Rate-limited by New Relic — retry shortly"),
        Rule(&[], &["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach New Relic — check network connectivity"),
    ],
    unreachable: "Unable to reach New Relic — check network connectivity",
};

/// All three Zoho products sign in at the same place.
const ZOHO: Vendor = Vendor {
    label: "Zoho CRM credential",
    quotes_answer: false,
    rules: &[
        Rule(&[400], &[], "Authentication failed — verify your Client ID, Client Secret, and Refresh Token"),
        Rule(&[401], &[], "Authentication failed — Client ID or Client Secret is invalid"),
    ],
    unreachable: "Unable to reach Zoho accounts server — check your network and data center selection",
};

const ADROLL: Vendor = Vendor {
    label: "AdRoll",
    quotes_answer: false,
    rules: &[],
    unreachable: "Unable to reach AdRoll API: {cause}",
};
