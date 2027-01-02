//! Credential-test (`probe`) vendor registries, SSRF gate table, and ported adapters.
//!
//! Mirrors `runner/src/probe/probeAdapters.ts` and the individual
//! `runner/src/connectors/<vendor>/_testCredentials.ts` implementations.
//! Every known vendor has a check. One that is only in the list gets `AdapterDispatch::NotImplemented`
//! (HTTP `501 PROBE_NOT_IMPLEMENTED`), and a test looks that there is none.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kf_engine::http_guard::{
    guarded_fetch, is_blocked_hostname, is_blocked_ip, normalize_numeric_host,
    validate_and_pin_url, EffectWitness, HttpGuardError, HttpGuardOptions,
};
use regex::Regex;
use serde_json::{Map, Value};
use url::Url;

#[path = "probe_adapters_g3.rs"]
mod probe_adapters_g3;
#[path = "probe_adapters_g4_g5.rs"]
mod probe_adapters_g4_g5;
#[path = "probe_adapters_g6a.rs"]
mod probe_adapters_g6a;
#[path = "probe_adapters_g6b.rs"]
mod probe_adapters_g6b;
#[path = "probe_adapters_g7.rs"]
mod probe_adapters_g7;
#[path = "probe_adapters_g8.rs"]
mod probe_adapters_g8;
#[path = "probe_adapters_g9.rs"]
mod probe_adapters_g9;
#[path = "probe_adapters_clouds_databases.rs"]
mod probe_adapters_clouds_databases;
#[path = "probe_adapters_g10_g11_g13.rs"]
mod probe_adapters_g10_g11_g13;
#[path = "probe_adapters_g12.rs"]
mod probe_adapters_g12;
#[path = "probe_adapters_g17_a2.rs"]
mod probe_adapters_g17_a2;

pub const TEST_CREDENTIALS_TIMEOUT_SECS: u64 = 30;
const AZURE_OPENAI_DOMAINS: &[&str] = &["openai.azure.com", "services.ai.azure.com"];
const AZURE_OPENAI_HOSTS: &str = "*.openai.azure.com or *.services.ai.azure.com";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeAdapterResult {
    Ok,
    Fail { reason: String },
}

pub enum AdapterDispatch {
    Completed(ProbeAdapterResult),
    NotImplemented,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsrfGateKind {
    Url,
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsrfGateSpec {
    pub field: &'static str,
    pub kind: SsrfGateKind,
    pub optional: bool,
}

/// Runtime options passed to adapters (mostly test overrides; production uses defaults).
#[derive(Clone, Default)]
pub struct ProbeAdapterRuntime {
    pub deployed_env: Option<bool>,
    pub allow_insecure_http: bool,
    pub allow_private_ips: bool,
    pub http_origin_rewrites: HashMap<String, String>,
    pub extra_ca_cert_der: Option<Arc<Vec<u8>>>,
    pub http_timeout_ms: Option<u64>,
}

impl ProbeAdapterRuntime {
    pub fn is_deployed(&self) -> bool {
        self.deployed_env.unwrap_or_else(is_deployed_env)
    }

    /// The certificates of `NODE_EXTRA_CA_CERTS`, unless it has some already.
    pub(crate) fn load_extra_ca(&mut self) -> Result<(), String> {
        let path = std::env::var("NODE_EXTRA_CA_CERTS").unwrap_or_default();
        if self.extra_ca_cert_der.is_none() && !path.trim().is_empty() {
            let certificates = crate::config::load_extra_ca_pem_file(path.trim()).map_err(|e| e.to_string())?;
            self.extra_ca_cert_der = Some(Arc::new(certificates));
        }
        Ok(())
    }

    pub(crate) fn http_opts(&self, cred_headers: HashMap<String, String>) -> HttpGuardOptions {
        let timeout = self
            .http_timeout_ms
            .map(Duration::from_millis)
            .unwrap_or_else(|| Duration::from_secs(TEST_CREDENTIALS_TIMEOUT_SECS));
        HttpGuardOptions {
            timeout,
            max_redirects: 0,
            max_response_bytes: 1024 * 1024,
            allow_insecure_http: self.allow_insecure_http,
            allow_private_ips: self.allow_private_ips,
            credential_headers: cred_headers,
            cancel_rx: None,
            extra_ca_cert_der: self.extra_ca_cert_der.as_deref().cloned(),
            test_origin_rewrites: self.http_origin_rewrites.clone(),
            ..Default::default()
        }
    }

    fn rewrite_url(&self, raw_url: &str) -> String {
        if self.http_origin_rewrites.is_empty() {
            return raw_url.to_string();
        }
        let Ok(parsed) = Url::parse(raw_url) else {
            return raw_url.to_string();
        };
        let origin = parsed.origin().ascii_serialization();
        let Some(target_origin) = self.http_origin_rewrites.get(&origin) else {
            return raw_url.to_string();
        };
        let mut out = format!("{}{}", target_origin.trim_end_matches('/'), parsed.path());
        if let Some(q) = parsed.query() {
            out.push('?');
            out.push_str(q);
        }
        out
    }
}

/// Fail-safe allowlist matching `runner/src/shared/isDeployedEnv.ts`:
/// only explicit `development` or `test` (trimmed, ASCII-lowercased) relaxes SSRF checks.
pub fn is_deployed_env() -> bool {
    let raw = std::env::var("NODE_ENV").unwrap_or_default();
    let normalized = raw.trim().to_ascii_lowercase();
    !matches!(normalized.as_str(), "development" | "test")
}

/// Vendors registered as non-testable in `runner/src/probe/probeAdapters.ts` (`405`).
pub const NON_TESTABLE_VENDORS: &[&str] = &["discord", "generic_http"];

/// All 190 vendors in `runner/src/probe/probeAdapters.ts::PROBE_ADAPTERS`.
pub const KNOWN_PROBE_VENDORS: &[&str] = &[
    "activecampaign",
    "adp",
    "adroll",
    "aircall",
    "airtable",
    "algolia",
    "amplitude",
    "anaplan",
    "anthropic",
    "asana",
    "auth0",
    "aws-bedrock",
    "aws-comprehend",
    "aws-dynamodb",
    "aws-kinesis",
    "aws-lambda",
    "aws-redshift",
    "aws-sns",
    "azure-blob",
    "azure-cosmos-db",
    "azure-openai",
    "bamboohr",
    "bigcommerce",
    "bigquery",
    "bitbucket",
    "bitly",
    "box",
    "braintree",
    "calendly",
    "campaign-monitor",
    "canvas",
    "chargebee",
    "chartmogul",
    "circleci",
    "clearbit",
    "clickup",
    "cloudflare",
    "coda",
    "cohere",
    "confluence",
    "connectwise",
    "constantcontact",
    "contentful",
    "copper",
    "coupa",
    "cvent",
    "databricks",
    "datadog",
    "deepgram",
    "digitalocean",
    "docparser",
    "docusign",
    "domo",
    "drift",
    "dropbox",
    "dynamics365",
    "elasticsearch",
    "elevenlabs",
    "eventbrite",
    "facebook",
    "formstack",
    "freshdesk",
    "freshservice",
    "front",
    "gcs",
    "gemini",
    "github",
    "gitlab",
    "google",
    "greenhouse",
    "groq",
    "gusto",
    "harvest",
    "helpscout",
    "hubspot",
    "huggingface",
    "hunter",
    "instagram",
    "intercom",
    "ironclad",
    "iterable",
    "jira",
    "jobvite",
    "jumpcloud",
    "kafka",
    "klaviyo",
    "launchdarkly",
    "ldap",
    "lever",
    "linear",
    "linkedin",
    "m365",
    "magento",
    "mailchimp",
    "mailgun",
    "marketo",
    "maxio",
    "mcp",
    "mistral",
    "mixpanel",
    "monday",
    "mongodb",
    "mssql",
    "mysql",
    "newrelic",
    "notion",
    "okta",
    "ollama",
    "onelogin",
    "openai",
    "openrouter",
    "orderful",
    "ortto",
    "outreach",
    "pagerduty",
    "pandadoc",
    "paylocity",
    "paypal",
    "pendo",
    "perplexity",
    "pinecone",
    "pinterest",
    "pipedrive",
    "postgres",
    "postmark",
    "power-bi",
    "pubsub",
    "qdrant",
    "qualaroo",
    "qualtrics",
    "quickbase",
    "quickbooks",
    "rabbitmq",
    "recurly",
    "redis-streams",
    "render",
    "ringcentral",
    "s3",
    "salesforce",
    "salesloft",
    "segment",
    "sendgrid",
    "sentry",
    "serpapi",
    "servicenow",
    "sfmc",
    "sftp",
    "shipstation",
    "shopify",
    "shopware",
    "slack",
    "smartrecruiters",
    "smartsheet",
    "smtp",
    "snowflake",
    "splunk",
    "sqs",
    "square",
    "stripe",
    "sugarcrm",
    "surveymonkey",
    "tableau",
    "telegram",
    "todoist",
    "toggl",
    "treasuredata",
    "trello",
    "twilio",
    "typeform",
    "unbounce",
    "vercel",
    "vertex-ai",
    "weaviate",
    "webflow",
    "whatsapp",
    "woocommerce",
    "workable",
    "wrike",
    "wufoo",
    "xero",
    "yotpo",
    "youtube",
    "zendesk",
    "zerobounce",
    "zoho-books",
    "zoho-crm",
    "zoho-desk",
    "zoom",
    "zoominfo",
    "zuora",
];

pub fn is_non_testable_vendor(vendor: &str) -> bool {
    NON_TESTABLE_VENDORS.contains(&vendor)
}

pub fn is_known_probe_vendor(vendor: &str) -> bool {
    KNOWN_PROBE_VENDORS.contains(&vendor)
}

/// Exact 18-vendor table mirroring `runner/src/probe/probeAdapters.ts::SSRF_GATED_VENDORS`.
pub fn ssrf_gate_for(vendor: &str) -> Option<SsrfGateSpec> {
    match vendor {
        "sftp" => Some(SsrfGateSpec { field: "host", kind: SsrfGateKind::Host, optional: false }),
        "ollama" => Some(SsrfGateSpec { field: "baseUrl", kind: SsrfGateKind::Url, optional: false }),
        "redis-streams" => Some(SsrfGateSpec { field: "host", kind: SsrfGateKind::Host, optional: false }),
        "rabbitmq" => Some(SsrfGateSpec { field: "host", kind: SsrfGateKind::Host, optional: false }),
        "databricks" => Some(SsrfGateSpec { field: "host", kind: SsrfGateKind::Host, optional: false }),
        "okta" => Some(SsrfGateSpec { field: "domain", kind: SsrfGateKind::Host, optional: false }),
        "zuora" => Some(SsrfGateSpec { field: "baseUrl", kind: SsrfGateKind::Url, optional: false }),
        "gitlab" => Some(SsrfGateSpec { field: "baseUrl", kind: SsrfGateKind::Url, optional: true }),
        "woocommerce" => Some(SsrfGateSpec { field: "storeUrl", kind: SsrfGateKind::Url, optional: false }),
        "canvas" => Some(SsrfGateSpec { field: "domain", kind: SsrfGateKind::Host, optional: false }),
        "magento" => Some(SsrfGateSpec { field: "domain", kind: SsrfGateKind::Host, optional: false }),
        "connectwise" => Some(SsrfGateSpec { field: "siteUrl", kind: SsrfGateKind::Host, optional: false }),
        "elasticsearch" => Some(SsrfGateSpec { field: "baseUrl", kind: SsrfGateKind::Url, optional: false }),
        "qdrant" => Some(SsrfGateSpec { field: "baseUrl", kind: SsrfGateKind::Url, optional: false }),
        "weaviate" => Some(SsrfGateSpec { field: "baseUrl", kind: SsrfGateKind::Url, optional: false }),
        "splunk" => Some(SsrfGateSpec { field: "baseUrl", kind: SsrfGateKind::Url, optional: false }),
        "shopware" => Some(SsrfGateSpec { field: "baseUrl", kind: SsrfGateKind::Url, optional: false }),
        "sugarcrm" => Some(SsrfGateSpec { field: "instanceUrl", kind: SsrfGateKind::Url, optional: false }),
        _ => None,
    }
}

/// Evaluate the adapter-level SSRF gate (before checking whether the adapter is ported).
pub async fn check_ssrf_gate(
    vendor: &str,
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> Option<ProbeAdapterResult> {
    let spec = ssrf_gate_for(vendor)?;
    if !rt.is_deployed() {
        return None;
    }

    let raw = fields.get(spec.field).and_then(Value::as_str).unwrap_or("");
    let has_non_empty_str = fields
        .get(spec.field)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());

    if !has_non_empty_str {
        if spec.optional
            && matches!(
                fields.get(spec.field),
                None | Some(Value::Null) | Some(Value::String(_))
            )
            && raw.is_empty()
        {
            return None;
        }
        return Some(ProbeAdapterResult::Fail {
            reason: format!(
                "{} is missing from the submitted credentials, so its target could not be verified",
                spec.field
            ),
        });
    }

    // Canvas/Okta validate bare hostnames (after stripping scheme/trailing slash for Okta)
    // and report Node's Invalid domain message before DNS lookup.
    if vendor == "canvas" && !probe_adapters_g6b::is_bare_hostname(raw) {
        return Some(ProbeAdapterResult::Fail {
            reason: format!(
                "Canvas LMS test failed: Invalid domain: expected a bare hostname (letters, digits, hyphens, dots — no scheme, path, query, or userinfo), got: {}",
                serde_json::to_string(raw).unwrap_or_default()
            ),
        });
    }
    if vendor == "okta" {
        let no_ctl_ws = raw.trim_matches(['\r', '\n', '\t']);
        if no_ctl_ws.trim() != no_ctl_ws {
            return Some(ProbeAdapterResult::Fail {
                reason: format!("{} is not a valid URL", spec.field),
            });
        }
        let bare = probe_adapters_g6b::okta_bare_host(raw);
        if !probe_adapters_g6b::is_bare_hostname(&bare) {
            return Some(ProbeAdapterResult::Fail {
                reason: format!(
                    "Okta test failed: Invalid domain: expected a bare hostname (letters, digits, hyphens, dots — no scheme, path, query, or userinfo), got: {}",
                    serde_json::to_string(&bare).unwrap_or_default()
                ),
            });
        }
    }

    let candidate_url = match spec.kind {
        SsrfGateKind::Host if vendor == "okta" => {
            let bare = probe_adapters_g6b::okta_bare_host(raw);
            format!("https://{bare}")
        }
        SsrfGateKind::Host => {
            // Mirror `runner/src/engine/ssrf.ts::assertPublicHost`: bracket bare IPv6
            // literals (2+ colons, no leading `[`) so `https://[::1` and `https://u:p@...`
            // fail cleanly with "not a valid URL" instead of parsing host="https".
            let host_for_url = if raw.matches(':').count() >= 2 && !raw.starts_with('[') {
                format!("[{raw}]")
            } else {
                raw.to_string()
            };
            format!("https://{host_for_url}")
        }
        SsrfGateKind::Url => raw.to_string(),
    };

    let parsed = match Url::parse(&candidate_url) {
        Ok(u) => u,
        Err(_) => {
            return Some(ProbeAdapterResult::Fail {
                reason: format!("{} is not a valid URL", spec.field),
            });
        }
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return Some(ProbeAdapterResult::Fail {
            reason: format!("{} is not reachable from this host", spec.field),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Some(ProbeAdapterResult::Fail {
            reason: format!("{} is not reachable from this host", spec.field),
        });
    }
    let Some(host_str) = parsed.host_str() else {
        return Some(ProbeAdapterResult::Fail {
            reason: format!("{} is not a valid URL", spec.field),
        });
    };

    // Fast literal checks (always enforced even when loopback test origin rewrites are set).
    let stripped = host_str.trim_start_matches('[').trim_end_matches(']');
    let normalized = normalize_numeric_host(stripped);
    if is_blocked_hostname(stripped) || is_blocked_hostname(&normalized) {
        return Some(ProbeAdapterResult::Fail {
            reason: format!("{} is not reachable from this host", spec.field),
        });
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Some(ProbeAdapterResult::Fail {
                reason: format!("{} is not reachable from this host", spec.field),
            });
        }
    } else if let Ok(ip) = stripped.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Some(ProbeAdapterResult::Fail {
                reason: format!("{} is not reachable from this host", spec.field),
            });
        }
    }

    // In loopback replay tests, syntactically public hostnames with an explicit origin rewrite
    // need no DNS lookup, while IP literals / localhost / metadata remain strictly blocked above.
    let origin = parsed.origin().ascii_serialization();
    if rt.http_origin_rewrites.contains_key(&origin) {
        return None;
    }

    let check_opts = HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: false,
        ..Default::default()
    };
    if validate_and_pin_url(&candidate_url, &check_opts).await.is_err() {
        return Some(ProbeAdapterResult::Fail {
            reason: format!("{} is not reachable from this host", spec.field),
        });
    }
    None
}

pub type CustomProbeAdapter = Arc<
    dyn Fn(Map<String, Value>) -> Pin<Box<dyn Future<Output = ProbeAdapterResult> + Send>>
        + Send
        + Sync,
>;

/// Makes the check in a frame of its own, so that the caller's has room for a pointer only.
#[inline(never)]
fn on_heap<T, F: std::future::Future<Output = T>>(make: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(make())
}

pub async fn dispatch_vendor(
    vendor: &str,
    fields: &Map<String, Value>,
    rt: &ProbeAdapterRuntime,
) -> AdapterDispatch {
    // On the heap, each of them: the state of all in one frame is more than the stack of a thread of the worker.
    let res = match vendor {
        // ── G2 (18 vendors) ──────────────────────────────────────────────────
        "adp" | "aws-bedrock" | "aws-comprehend" | "aws-dynamodb" | "aws-kinesis" | "aws-lambda" | "aws-redshift" | "aws-sns" | "azure-blob" | "azure-cosmos-db" | "bigquery" | "databricks" | "gcs" | "kafka" | "mcp" | "mongodb" | "mssql" | "mysql" | "postgres" | "pubsub" | "rabbitmq" | "redis-streams" | "s3" | "smtp" | "snowflake" | "sqs" | "vertex-ai" => on_heap(|| probe_adapters_clouds_databases::test(vendor, fields, rt)).await,
        "activecampaign" | "adroll" | "algolia" | "bigcommerce" | "braintree" | "qdrant" | "weaviate" | "copper" | "datadog" | "deepgram" | "elevenlabs" | "harvest" | "iterable" | "jobvite" | "jumpcloud" | "monday" | "newrelic" | "orderful" | "ortto" | "pendo" | "pinecone" | "pipedrive" | "qualtrics" | "quickbase" | "serpapi" | "smartrecruiters" | "telegram" | "treasuredata" | "trello" | "zerobounce" | "zoho-books" | "zoho-crm" | "zoho-desk" => on_heap(|| probe_adapters_g10_g11_g13::test(vendor, fields, rt)).await,
        "airtable" => on_heap(|| test_airtable(fields, rt)).await,
        "asana" => on_heap(|| test_asana(fields, rt)).await,
        "calendly" => on_heap(|| test_calendly(fields, rt)).await,
        "clickup" => on_heap(|| test_clickup(fields, rt)).await,
        "cloudflare" => on_heap(|| test_cloudflare(fields, rt)).await,
        "coda" => on_heap(|| test_coda(fields, rt)).await,
        "digitalocean" => on_heap(|| test_digitalocean(fields, rt)).await,
        "klaviyo" => on_heap(|| test_klaviyo(fields, rt)).await,
        "pagerduty" => on_heap(|| test_pagerduty(fields, rt)).await,
        "pandadoc" => on_heap(|| test_pandadoc(fields, rt)).await,
        "postmark" => on_heap(|| test_postmark(fields, rt)).await,
        "render" => on_heap(|| test_render(fields, rt)).await,
        "sentry" => on_heap(|| test_sentry(fields, rt)).await,
        "todoist" => on_heap(|| test_todoist(fields, rt)).await,
        "typeform" => on_heap(|| test_typeform(fields, rt)).await,
        "vercel" => on_heap(|| test_vercel(fields, rt)).await,
        "webflow" => on_heap(|| test_webflow(fields, rt)).await,
        "wrike" => on_heap(|| test_wrike(fields, rt)).await,
        // ── CORE-R2 HTTP (11 vendors) ────────────────────────────────────────
        "ollama" => on_heap(|| test_ollama(fields, rt)).await,
        "openai" => on_heap(|| test_openai(fields, rt)).await,
        "anthropic" => on_heap(|| test_anthropic(fields, rt)).await,
        "gemini" => on_heap(|| test_gemini(fields, rt)).await,
        "groq" => on_heap(|| test_groq(fields, rt)).await,
        "mistral" => on_heap(|| test_mistral(fields, rt)).await,
        "openrouter" => on_heap(|| test_openrouter(fields, rt)).await,
        "perplexity" => on_heap(|| test_perplexity(fields, rt)).await,
        "azure-openai" => on_heap(|| test_azure_openai(fields, rt)).await,
        "sendgrid" => on_heap(|| test_sendgrid(fields, rt)).await,
        "google" => on_heap(|| test_google(fields, rt)).await,
        // ── G3 (9 vendors) ───────────────────────────────────────────────────
        "confluence" => on_heap(|| probe_adapters_g3::test_confluence(fields, rt)).await,
        "github" => on_heap(|| probe_adapters_g3::test_github(fields, rt)).await,
        "hubspot" => on_heap(|| probe_adapters_g3::test_hubspot(fields, rt)).await,
        "intercom" => on_heap(|| probe_adapters_g3::test_intercom(fields, rt)).await,
        "jira" => on_heap(|| probe_adapters_g3::test_jira(fields, rt)).await,
        "linear" => on_heap(|| probe_adapters_g3::test_linear(fields, rt)).await,
        "notion" => on_heap(|| probe_adapters_g3::test_notion(fields, rt)).await,
        "slack" => on_heap(|| probe_adapters_g3::test_slack(fields, rt)).await,
        "stripe" => on_heap(|| probe_adapters_g3::test_stripe(fields, rt)).await,
        // ── G4-G5 (4 vendors) ────────────────────────────────────────────────
        "dynamics365" => on_heap(|| probe_adapters_g4_g5::test_dynamics365(fields, rt)).await,
        "m365" => on_heap(|| probe_adapters_g4_g5::test_m365(fields, rt)).await,
        "power-bi" => on_heap(|| probe_adapters_g4_g5::test_power_bi(fields, rt)).await,
        "youtube" => on_heap(|| probe_adapters_g4_g5::test_youtube(fields, rt)).await,
        // ── G6a (10 vendors) ─────────────────────────────────────────────────
        "chargebee" => on_heap(|| probe_adapters_g6a::test_chargebee(fields, rt)).await,
        "connectwise" => on_heap(|| probe_adapters_g6a::test_connectwise(fields, rt)).await,
        "elasticsearch" => on_heap(|| probe_adapters_g6a::test_elasticsearch(fields, rt)).await,
        "freshdesk" => on_heap(|| probe_adapters_g6a::test_freshdesk(fields, rt)).await,
        "freshservice" => on_heap(|| probe_adapters_g6a::test_freshservice(fields, rt)).await,
        "maxio" => on_heap(|| probe_adapters_g6a::test_maxio(fields, rt)).await,
        "servicenow" => on_heap(|| probe_adapters_g6a::test_servicenow(fields, rt)).await,
        "woocommerce" => on_heap(|| probe_adapters_g6a::test_woocommerce(fields, rt)).await,
        "wufoo" => on_heap(|| probe_adapters_g6a::test_wufoo(fields, rt)).await,
        "zendesk" => on_heap(|| probe_adapters_g6a::test_zendesk(fields, rt)).await,
        // ── G6b (11 vendors) ─────────────────────────────────────────────────
        "auth0" => on_heap(|| probe_adapters_g6b::test_auth0(fields, rt)).await,
        "canvas" => on_heap(|| probe_adapters_g6b::test_canvas(fields, rt)).await,
        "docusign" => on_heap(|| probe_adapters_g6b::test_docusign(fields, rt)).await,
        "gitlab" => on_heap(|| probe_adapters_g6b::test_gitlab(fields, rt)).await,
        "magento" => on_heap(|| probe_adapters_g6b::test_magento(fields, rt)).await,
        "mailchimp" => on_heap(|| probe_adapters_g6b::test_mailchimp(fields, rt)).await,
        "okta" => on_heap(|| probe_adapters_g6b::test_okta(fields, rt)).await,
        "shopify" => on_heap(|| probe_adapters_g6b::test_shopify(fields, rt)).await,
        "shopware" => on_heap(|| probe_adapters_g6b::test_shopware(fields, rt)).await,
        "splunk" => on_heap(|| probe_adapters_g6b::test_splunk(fields, rt)).await,
        "workable" => on_heap(|| probe_adapters_g6b::test_workable(fields, rt)).await,
        // ── G7 (18 vendors) ──────────────────────────────────────────────────
        "bitly" => on_heap(|| probe_adapters_g7::test_bitly(fields, rt)).await,
        "clearbit" => on_heap(|| probe_adapters_g7::test_clearbit(fields, rt)).await,
        "cohere" => on_heap(|| probe_adapters_g7::test_cohere(fields, rt)).await,
        "constantcontact" => on_heap(|| probe_adapters_g7::test_constantcontact(fields, rt)).await,
        "contentful" => on_heap(|| probe_adapters_g7::test_contentful(fields, rt)).await,
        "drift" => on_heap(|| probe_adapters_g7::test_drift(fields, rt)).await,
        "eventbrite" => on_heap(|| probe_adapters_g7::test_eventbrite(fields, rt)).await,
        "formstack" => on_heap(|| probe_adapters_g7::test_formstack(fields, rt)).await,
        "front" => on_heap(|| probe_adapters_g7::test_front(fields, rt)).await,
        "greenhouse" => on_heap(|| probe_adapters_g7::test_greenhouse(fields, rt)).await,
        "helpscout" => on_heap(|| probe_adapters_g7::test_helpscout(fields, rt)).await,
        "huggingface" => on_heap(|| probe_adapters_g7::test_huggingface(fields, rt)).await,
        "hunter" => on_heap(|| probe_adapters_g7::test_hunter(fields, rt)).await,
        "launchdarkly" => on_heap(|| probe_adapters_g7::test_launchdarkly(fields, rt)).await,
        "outreach" => on_heap(|| probe_adapters_g7::test_outreach(fields, rt)).await,
        "salesloft" => on_heap(|| probe_adapters_g7::test_salesloft(fields, rt)).await,
        "surveymonkey" => on_heap(|| probe_adapters_g7::test_surveymonkey(fields, rt)).await,
        "yotpo" => on_heap(|| probe_adapters_g7::test_yotpo(fields, rt)).await,
        // ── G8 (15 vendors) ──────────────────────────────────────────────────
        "dropbox" => on_heap(|| probe_adapters_g8::test_dropbox(fields, rt)).await,
        "facebook" => on_heap(|| probe_adapters_g8::test_facebook(fields, rt)).await,
        "gusto" => on_heap(|| probe_adapters_g8::test_gusto(fields, rt)).await,
        "instagram" => on_heap(|| probe_adapters_g8::test_instagram(fields, rt)).await,
        "ironclad" => on_heap(|| probe_adapters_g8::test_ironclad(fields, rt)).await,
        "linkedin" => on_heap(|| probe_adapters_g8::test_linkedin(fields, rt)).await,
        "pinterest" => on_heap(|| probe_adapters_g8::test_pinterest(fields, rt)).await,
        "quickbooks" => on_heap(|| probe_adapters_g8::test_quickbooks(fields, rt)).await,
        "ringcentral" => on_heap(|| probe_adapters_g8::test_ringcentral(fields, rt)).await,
        "smartsheet" => on_heap(|| probe_adapters_g8::test_smartsheet(fields, rt)).await,
        "square" => on_heap(|| probe_adapters_g8::test_square(fields, rt)).await,
        "whatsapp" => on_heap(|| probe_adapters_g8::test_whatsapp(fields, rt)).await,
        "xero" => on_heap(|| probe_adapters_g8::test_xero(fields, rt)).await,
        "zoom" => on_heap(|| probe_adapters_g8::test_zoom(fields, rt)).await,
        "zuora" => on_heap(|| probe_adapters_g8::test_zuora(fields, rt)).await,
        // ── G9 (18 vendors) ──────────────────────────────────────────────────
        "aircall" => on_heap(|| probe_adapters_g9::test_aircall(fields, rt)).await,
        "amplitude" => on_heap(|| probe_adapters_g9::test_amplitude(fields, rt)).await,
        "bamboohr" => on_heap(|| probe_adapters_g9::test_bamboohr(fields, rt)).await,
        "bitbucket" => on_heap(|| probe_adapters_g9::test_bitbucket(fields, rt)).await,
        "campaign-monitor" => on_heap(|| probe_adapters_g9::test_campaign_monitor(fields, rt)).await,
        "chartmogul" => on_heap(|| probe_adapters_g9::test_chartmogul(fields, rt)).await,
        "circleci" => on_heap(|| probe_adapters_g9::test_circleci(fields, rt)).await,
        "docparser" => on_heap(|| probe_adapters_g9::test_docparser(fields, rt)).await,
        "lever" => on_heap(|| probe_adapters_g9::test_lever(fields, rt)).await,
        "mailgun" => on_heap(|| probe_adapters_g9::test_mailgun(fields, rt)).await,
        "mixpanel" => on_heap(|| probe_adapters_g9::test_mixpanel(fields, rt)).await,
        "qualaroo" => on_heap(|| probe_adapters_g9::test_qualaroo(fields, rt)).await,
        "recurly" => on_heap(|| probe_adapters_g9::test_recurly(fields, rt)).await,
        "segment" => on_heap(|| probe_adapters_g9::test_segment(fields, rt)).await,
        "shipstation" => on_heap(|| probe_adapters_g9::test_shipstation(fields, rt)).await,
        "toggl" => on_heap(|| probe_adapters_g9::test_toggl(fields, rt)).await,
        "twilio" => on_heap(|| probe_adapters_g9::test_twilio(fields, rt)).await,
        "unbounce" => on_heap(|| probe_adapters_g9::test_unbounce(fields, rt)).await,
        // ── G12 (14 vendors) ─────────────────────────────────────────────────
        "anaplan" => on_heap(|| probe_adapters_g12::test_anaplan(fields, rt)).await,
        "box" => on_heap(|| probe_adapters_g12::test_box(fields, rt)).await,
        "coupa" => on_heap(|| probe_adapters_g12::test_coupa(fields, rt)).await,
        "cvent" => on_heap(|| probe_adapters_g12::test_cvent(fields, rt)).await,
        "domo" => on_heap(|| probe_adapters_g12::test_domo(fields, rt)).await,
        "marketo" => on_heap(|| probe_adapters_g12::test_marketo(fields, rt)).await,
        "onelogin" => on_heap(|| probe_adapters_g12::test_onelogin(fields, rt)).await,
        "paylocity" => on_heap(|| probe_adapters_g12::test_paylocity(fields, rt)).await,
        "paypal" => on_heap(|| probe_adapters_g12::test_paypal(fields, rt)).await,
        "salesforce" => on_heap(|| probe_adapters_g12::test_salesforce(fields, rt)).await,
        "sfmc" => on_heap(|| probe_adapters_g12::test_sfmc(fields, rt)).await,
        "sugarcrm" => on_heap(|| probe_adapters_g12::test_sugarcrm(fields, rt)).await,
        "tableau" => on_heap(|| probe_adapters_g12::test_tableau(fields, rt)).await,
        "zoominfo" => on_heap(|| probe_adapters_g12::test_zoominfo(fields, rt)).await,
        // ── G17 agent2 (2 vendors) ───────────────────────────────────────────
        "sftp" => on_heap(|| probe_adapters_g17_a2::test_sftp(fields, rt)).await,
        "ldap" => on_heap(|| probe_adapters_g17_a2::test_ldap(fields, rt)).await,
        _ => return AdapterDispatch::NotImplemented,
    };
    AdapterDispatch::Completed(res)
}

pub(crate) fn str_field<'a>(fields: &'a Map<String, Value>, key: &str) -> &'a str {
    fields.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Shared credential check for header-sent fields (Job 26a / Job 27).
///
/// - Trims HTTP whitespace (`\t`, `\n`, `\r`, ` `) at both ends using
///   `kf_engine::http_guard::normalize_header_value` so header values match
///   Node/undici `Headers` normalization.
/// - Rejects any remaining character disallowed in HTTP header values
///   (`!kf_engine::http_guard::is_valid_header_value`, covering CTLs `< 0x20`
///   except `\t`, `0x7F`, internal `\r`/`\n`/`\0`, and code points `> U+00FF`
///   such as `U+FEFF` and `U+2028`) BEFORE any outbound request is sent.
/// - Never echoes the credential value.
pub fn check_header_credential<'a>(
    field_name: &str,
    raw: &'a str,
) -> Result<&'a str, ProbeAdapterResult> {
    let trimmed = kf_engine::http_guard::normalize_header_value(raw);
    if !kf_engine::http_guard::is_valid_header_value(trimmed) {
        return Err(ProbeAdapterResult::Fail {
            reason: format!(
                "The {field_name} contains a line break or another character that isn't allowed. Copy it again."
            ),
        });
    }
    Ok(trimmed)
}

pub(crate) fn redact_secret_value(text: &str, secret: &str) -> String {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return text.to_string();
    }
    text.replace(trimmed, "[redacted]")
}

pub(crate) fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

pub(crate) fn http_err_text(status: u16, reason: &str, safe_body: Option<&str>) -> String {
    match safe_body {
        Some(b) => format!("HTTP {status} {reason}: {b}"),
        None => format!("HTTP {status}"),
    }
}

pub(crate) fn status_reason_phrase(status: u16) -> &'static str {
    hyper::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("")
}

pub(crate) fn is_network_err(lower: &str) -> bool {
    lower.contains("econnrefused")
        || lower.contains("enotfound")
        || lower.contains("etimedout")
        || lower.contains("fetch failed")
        || lower.contains("network")
        || lower.contains("dns")
        || lower.contains("connection refused")
        || lower.contains("transport")
        || lower.contains("timed out")
        || lower.contains("premature close")
}

pub(crate) async fn send_probe_http(
    url: &str,
    method: &str,
    headers: HashMap<String, String>,
    body: Option<Bytes>,
    cred_headers: HashMap<String, String>,
    rt: &ProbeAdapterRuntime,
) -> Result<(u16, Bytes), String> {
    if kf_engine::connectors::groups::g8::common::has_dot_segment(url) {
        return Err(
            "The request path must not have \".\" or \"..\" as a part; no request was sent"
                .to_string(),
        );
    }
    let target_url = rt.rewrite_url(url);
    let opts = rt.http_opts(cred_headers);
    let witness = EffectWitness::default();
    match guarded_fetch(&target_url, method, headers, body, &opts, &witness).await {
        Ok(resp) => Ok((resp.status, resp.body)),
        Err(HttpGuardError::Timeout(_)) => Err("ETIMEDOUT: request timed out".to_string()),
        Err(HttpGuardError::InvalidHeader(_)) => {
            Err("A header contains a line break or another character that isn't allowed.".to_string())
        }
        Err(HttpGuardError::InvalidUrl(e)) => Err(format!("Invalid URL: {e}")),
        Err(err) => Err(format!("fetch failed: {err}")),
    }
}

pub(crate) fn hdrs(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

pub(crate) fn cred_hdr(name: &str, val: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    m.insert(name.to_string(), val.to_string());
    m
}

pub(crate) fn percent_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(&percent_encode_segment(k));
        out.push('=');
        out.push_str(&percent_encode_segment(v));
    }
    out
}

pub(crate) fn map_std_status(
    vendor_label: &str,
    status: u16,
    m401: &str,
    m403: &str,
    m429: &str,
) -> String {
    match status {
        401 => m401.to_string(),
        403 => m403.to_string(),
        429 => m429.to_string(),
        _ => format!("{vendor_label} test failed: HTTP {status}"),
    }
}

pub(crate) fn map_std_err_with_body(
    vendor_label: &str,
    msg: &str,
    rules: &[(&[&str], &str)],
) -> String {
    let lower = msg.to_ascii_lowercase();
    for (needles, reason) in rules {
        if needles.iter().any(|n| lower.contains(n)) {
            return (*reason).to_string();
        }
    }
    format!("{vendor_label} test failed: {msg}")
}

pub(crate) fn redact_bearer(s: &str) -> String {
    let re_hdr = Regex::new(r"(?i)Authorization:\s*Bearer\s+[^\s,]+").expect("valid regex");
    let s = re_hdr.replace_all(s, "Authorization: Bearer [redacted]");
    let re_tok = Regex::new(r"(?i)bearer\s+[A-Za-z0-9_\-./]{20,}").expect("valid regex");
    re_tok.replace_all(&s, "Bearer [redacted]").into_owned()
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(crate) fn is_valid_subdomain_ci(s: &str) -> bool {
    let re = Regex::new(r"(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$").expect("valid regex");
    re.is_match(s)
}

pub(crate) fn is_valid_subdomain_lc(s: &str) -> bool {
    let re = Regex::new(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$").expect("valid regex");
    re.is_match(s)
}

pub(crate) fn assert_connector_subdomain(value: &str, label: &str) -> Result<(), String> {
    if !is_valid_subdomain_ci(value) {
        let quoted = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string());
        return Err(format!(
            "Invalid {label}: expected a bare subdomain label (alphanumeric + hyphens, no dots or slashes), got: {quoted}"
        ));
    }
    Ok(())
}

pub(crate) fn assert_path_segment(name: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{name} must not be empty; no request was sent"));
    }
    let dot_re = Regex::new(r"(?i)^(?:\.|%2e){1,2}$").expect("valid regex");
    if dot_re.is_match(trimmed) {
        return Err(format!("{name} must not be \".\" or \"..\"; no request was sent"));
    }
    Ok(percent_encode_segment(value))
}

// ── G2 adapters (18) ─────────────────────────────────────────────────────────

async fn test_airtable(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let token = str_field(fields, "token");
    if token.len() < 20 {
        return ProbeAdapterResult::Fail {
            reason: "Token is required and must be at least 20 characters.".to_string(),
        };
    }
    let token = match check_header_credential("token", token) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {token}");
    let headers = hdrs(&[
        ("Authorization", &auth),
        ("Content-Type", "application/json"),
    ]);
    match send_probe_http(
        "https://api.airtable.com/v0/meta/whoami",
        "GET",
        headers,
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, body)) => {
            let parsed: Option<Value> = serde_json::from_slice(&body).ok();
            let has_id = parsed
                .as_ref()
                .and_then(|v| v.get("id"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            if has_id {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "The answer of Airtable could not be read. Try again.".to_string(),
                }
            }
        }
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your personal access token.".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — Airtable does not accept this token.".to_string(),
        },
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Endpoint not found — contact support.".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Airtable — retry shortly.".to_string(),
        },
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: format!("Airtable returned HTTP {status} — verify your token and try again."),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                "Unable to reach Airtable — check your network connection.".to_string()
            } else {
                format!("Airtable test failed: {}", redact_secret_value(&msg, token))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

async fn test_simple_bearer_body(
    fields: &Map<String, Value>,
    field_key: &str,
    empty_reason: &str,
    url: &str,
    accept_json: bool,
    vendor_label: &str,
    rules: &[(&[&str], &str)],
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    let key = str_field(fields, field_key);
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: empty_reason.to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {key}");
    let headers = if accept_json {
        hdrs(&[("Authorization", &auth), ("Accept", "application/json")])
    } else {
        hdrs(&[("Authorization", &auth)])
    };
    match send_probe_http(
        url,
        "GET",
        headers,
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, body)) => {
            let text = String::from_utf8_lossy(&body);
            let safe = redact_bearer(&truncate_chars(&redact_secret_value(&text, key), 200));
            let msg = http_err_text(status, status_reason_phrase(status), Some(&safe));
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body(vendor_label, &msg, rules),
            }
        }
        Err(msg) => {
            let safe = redact_bearer(&redact_secret_value(&msg, key));
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body(vendor_label, &safe, rules),
            }
        }
    }
}

async fn test_simple_header_status(
    url: &str,
    headers: HashMap<String, String>,
    cred_headers: HashMap<String, String>,
    secret: &str,
    vendor_label: &str,
    m401: &str,
    m403: &str,
    m429: &str,
    net_msg: &str,
    rt: &ProbeAdapterRuntime,
) -> ProbeAdapterResult {
    match send_probe_http(url, "GET", headers, None, cred_headers, rt).await {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: map_std_status(vendor_label, status, m401, m403, m429),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let reason = if is_network_err(&lower) {
                net_msg.to_string()
            } else {
                format!("{vendor_label} test failed: {}", redact_secret_value(&msg, secret))
            };
            ProbeAdapterResult::Fail { reason }
        }
    }
}

async fn test_asana(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    test_simple_bearer_body(
        fields,
        "apiKey",
        "Authentication failed — verify your Asana personal access token",
        "https://app.asana.com/api/1.0/users/me",
        false,
        "Asana",
        &[
            (&["http 401", "not_authorized", "unauthorized"], "Authentication failed — verify your Asana personal access token"),
            (&["http 403", "forbidden"], "Access token lacks permission for this resource"),
            (&["http 429", "rate limit"], "Rate-limited by Asana — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Asana — check network"),
        ],
        rt,
    )
    .await
}

async fn test_calendly(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    test_simple_bearer_body(
        fields,
        "apiKey",
        "Personal Access Token is required",
        "https://api.calendly.com/users/me",
        true,
        "Calendly",
        &[
            (&["http 401", "unauthorized"], "Authentication failed — verify your Calendly Personal Access Token"),
            (&["http 403", "forbidden"], "Token lacks required permission — check token scopes"),
            (&["http 429", "rate limit"], "Rate-limited by Calendly — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Calendly — check network"),
        ],
        rt,
    )
    .await
}

async fn test_clickup(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your ClickUp API token".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "token_not_found", "invalid token"], "Authentication failed — verify your ClickUp API token"),
        (&["http 403", "forbidden"], "API token lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by ClickUp — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach ClickUp — check your network connection"),
    ];
    match send_probe_http(
        "https://api.clickup.com/api/v2/user",
        "GET",
        hdrs(&[("Authorization", key), ("Content-Type", "application/json")]),
        None,
        cred_hdr("Authorization", key),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, body)) => {
            let safe = truncate_chars(&redact_secret_value(&String::from_utf8_lossy(&body), key), 200);
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("ClickUp", &http_err_text(status, status_reason_phrase(status), Some(&safe)), rules),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("ClickUp", &redact_secret_value(&msg, key), rules),
        },
    }
}

async fn test_cloudflare(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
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
    let auth = format!("Bearer {key}");
    match send_probe_http(
        "https://api.cloudflare.com/client/v4/user/tokens/verify",
        "GET",
        hdrs(&[("Accept", "application/json"), ("Authorization", &auth)]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, body)) => {
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                let Some(obj) = v.as_object() else {
                    return ProbeAdapterResult::Fail {
                        reason: "Cloudflare test failed: unexpected response shape".to_string(),
                    };
                };
                if obj.get("success").and_then(Value::as_bool) == Some(false) {
                    return ProbeAdapterResult::Fail {
                        reason: "Cloudflare reported the token as invalid".to_string(),
                    };
                }
                if let Some(status) = obj.get("result").and_then(|r| r.get("status")).and_then(Value::as_str) {
                    if status != "active" {
                        return ProbeAdapterResult::Fail {
                            reason: format!("Token status is \"{status}\" — expected \"active\""),
                        };
                    }
                }
            } else {
                return ProbeAdapterResult::Fail {
                    reason: "Cloudflare test failed: unexpected response shape".to_string(),
                };
            }
            ProbeAdapterResult::Ok
        }
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: map_std_status(
                "Cloudflare",
                status,
                "Authentication failed — verify your Cloudflare API token",
                "Access denied — the API token may lack required permissions",
                "Rate-limited by Cloudflare — retry shortly",
            ),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            ProbeAdapterResult::Fail {
                reason: if is_network_err(&lower) {
                    "Unable to reach Cloudflare — check your network connection".to_string()
                } else {
                    format!("Cloudflare test failed: {}", redact_secret_value(&msg, key))
                },
            }
        }
    }
}

async fn test_coda(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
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
    let auth = format!("Bearer {key}");
    test_simple_header_status(
        "https://coda.io/apis/v1/whoami",
        hdrs(&[("Authorization", &auth), ("Accept", "application/json")]),
        cred_hdr("Authorization", &auth),
        key,
        "Coda",
        "Authentication failed — verify your Coda API key",
        "Access denied — the API key may lack required permissions",
        "Rate-limited by Coda — retry shortly",
        "Unable to reach Coda — check your network connection",
        rt,
    )
    .await
}

async fn test_digitalocean(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "API token is required".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {key}");
    test_simple_header_status(
        "https://api.digitalocean.com/v2/account",
        hdrs(&[("Authorization", &auth), ("Accept", "application/json")]),
        cred_hdr("Authorization", &auth),
        key,
        "DigitalOcean",
        "Authentication failed — verify your DigitalOcean personal access token",
        "Access denied — the API token may lack required permissions",
        "Rate-limited by DigitalOcean — retry shortly",
        "Unable to reach DigitalOcean — check your network connection",
        rt,
    )
    .await
}

async fn test_klaviyo(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Klaviyo API key".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Klaviyo-API-Key {key}");
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "invalid api key", "authentication"], "Authentication failed — verify your Klaviyo API key"),
        (&["http 403", "forbidden"], "API key lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by Klaviyo — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Klaviyo — check network"),
    ];
    match send_probe_http(
        "https://a.klaviyo.com/api/accounts",
        "GET",
        hdrs(&[("Authorization", &auth), ("revision", "2024-10-15")]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, body)) => {
            let safe = truncate_chars(&redact_secret_value(&String::from_utf8_lossy(&body), key), 200);
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Klaviyo", &http_err_text(status, status_reason_phrase(status), Some(&safe)), rules),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Klaviyo", &redact_secret_value(&msg, key), rules),
        },
    }
}

async fn test_pagerduty(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your PagerDuty API key".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Token token={key}");
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "invalid credentials"], "Authentication failed — verify your PagerDuty API key"),
        (&["http 403", "forbidden"], "API key lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by PagerDuty — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach PagerDuty — check your network connection"),
    ];
    match send_probe_http(
        "https://api.pagerduty.com/abilities",
        "GET",
        hdrs(&[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            ("Accept", "application/vnd.pagerduty+json;version=2"),
        ]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, body)) => {
            let safe = truncate_chars(&redact_secret_value(&String::from_utf8_lossy(&body), key), 200);
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("PagerDuty", &http_err_text(status, status_reason_phrase(status), Some(&safe)), rules),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("PagerDuty", &redact_secret_value(&msg, key), rules),
        },
    }
}

async fn test_pandadoc(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your PandaDoc API key".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("API-Key {key}");
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "invalid credentials"], "Authentication failed — verify your PandaDoc API key"),
        (&["http 403", "forbidden"], "API key lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by PandaDoc — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach PandaDoc — check network connectivity"),
    ];
    match send_probe_http(
        "https://api.pandadoc.com/public/v1/documents?count=1",
        "GET",
        hdrs(&[("Authorization", &auth), ("Content-Type", "application/json")]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, body)) => {
            let safe = truncate_chars(&redact_secret_value(&String::from_utf8_lossy(&body), key), 200);
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("PandaDoc", &http_err_text(status, status_reason_phrase(status), Some(&safe)), rules),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("PandaDoc", &redact_secret_value(&msg, key), rules),
        },
    }
}

async fn test_postmark(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "serverToken");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Server API token is required".to_string(),
        };
    }
    let key = match check_header_credential("server token", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    test_simple_header_status(
        "https://api.postmarkapp.com/server",
        hdrs(&[("Accept", "application/json"), ("X-Postmark-Server-Token", key)]),
        cred_hdr("X-Postmark-Server-Token", key),
        key,
        "Postmark",
        "Authentication failed — verify your Postmark Server API Token",
        "Access denied — the server token may lack required permissions",
        "Rate-limited by Postmark — retry shortly",
        "Unable to reach Postmark — check your network connection",
        rt,
    )
    .await
}

async fn test_render(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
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
    let auth = format!("Bearer {key}");
    test_simple_header_status(
        "https://api.render.com/v1/owners",
        hdrs(&[("Accept", "application/json"), ("Authorization", &auth)]),
        cred_hdr("Authorization", &auth),
        key,
        "Render",
        "Authentication failed — verify your Render API key",
        "Access denied — the API key may lack required permissions",
        "Rate-limited by Render — retry shortly",
        "Unable to reach Render — check your network connection",
        rt,
    )
    .await
}

async fn test_sentry(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "authToken");
    let org = str_field(fields, "organization");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Auth token is required".to_string(),
        };
    }
    if org.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Organization slug is required".to_string(),
        };
    }
    let key = match check_header_credential("auth token", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {key}");
    let url = format!(
        "https://sentry.io/api/0/organizations/{}/",
        percent_encode_segment(org)
    );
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
            reason: "Authentication failed — verify your Sentry auth token".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the auth token may lack required permissions".to_string(),
        },
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Organization not found — verify your organization slug".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Sentry — retry shortly".to_string(),
        },
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: format!("Sentry test failed: HTTP {status}"),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            ProbeAdapterResult::Fail {
                reason: if is_network_err(&lower) {
                    "Unable to reach Sentry — check your network connection".to_string()
                } else {
                    format!("Sentry test failed: {}", redact_secret_value(&msg, key))
                },
            }
        }
    }
}

async fn test_todoist(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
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
    let auth = format!("Bearer {key}");
    test_simple_header_status(
        "https://api.todoist.com/api/v1/projects?limit=1",
        hdrs(&[("Accept", "application/json"), ("Authorization", &auth)]),
        cred_hdr("Authorization", &auth),
        key,
        "Todoist",
        "Authentication failed — verify your Todoist API token",
        "Access denied — the API token may lack required permissions",
        "Rate-limited by Todoist — retry shortly",
        "Unable to reach Todoist — check your network connection",
        rt,
    )
    .await
}

async fn test_typeform(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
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
    let auth = format!("Bearer {key}");
    match send_probe_http(
        "https://api.typeform.com/me",
        "GET",
        hdrs(&[("Authorization", &auth), ("Accept", "application/json")]),
        None,
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((401, _)) => ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Personal Access Token".to_string(),
        },
        Ok((403, _)) => ProbeAdapterResult::Fail {
            reason: "Access denied — the access token may lack required permissions".to_string(),
        },
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Resource not found — verify your Typeform account configuration".to_string(),
        },
        Ok((429, _)) => ProbeAdapterResult::Fail {
            reason: "Rate-limited by Typeform — retry shortly".to_string(),
        },
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: format!("Typeform test failed: HTTP {status}"),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            ProbeAdapterResult::Fail {
                reason: if is_network_err(&lower) {
                    "Unable to reach Typeform — check your network connection".to_string()
                } else {
                    format!("Typeform test failed: {}", redact_bearer(&redact_secret_value(&msg, key)))
                },
            }
        }
    }
}

async fn test_vercel(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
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
    let auth = format!("Bearer {key}");
    test_simple_header_status(
        "https://api.vercel.com/v2/user",
        hdrs(&[("Accept", "application/json"), ("Authorization", &auth)]),
        cred_hdr("Authorization", &auth),
        key,
        "Vercel",
        "Authentication failed — verify your Vercel API token",
        "Access denied — the API token may lack required permissions",
        "Rate-limited by Vercel — retry shortly",
        "Unable to reach Vercel — check your network connection",
        rt,
    )
    .await
}

async fn test_webflow(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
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
    let auth = format!("Bearer {key}");
    test_simple_header_status(
        "https://api.webflow.com/v2/sites",
        hdrs(&[("Accept", "application/json"), ("Authorization", &auth)]),
        cred_hdr("Authorization", &auth),
        key,
        "Webflow",
        "Authentication failed — verify your Webflow API token",
        "Access denied — the API token may lack required permissions",
        "Rate-limited by Webflow — retry shortly",
        "Unable to reach Webflow — check your network connection",
        rt,
    )
    .await
}

async fn test_wrike(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "accessToken");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Wrike permanent access token".to_string(),
        };
    }
    let key = match check_header_credential("access token", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {key}");
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "not_authorized", "unauthorized"], "Authentication failed — verify your Wrike permanent access token"),
        (&["http 403", "forbidden"], "Access token lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by Wrike — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Wrike — check network"),
    ];
    match send_probe_http(
        "https://www.wrike.com/api/v4/contacts?me=true",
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
            let safe = redact_bearer(&truncate_chars(&redact_secret_value(&String::from_utf8_lossy(&body), key), 200));
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Wrike", &http_err_text(status, status_reason_phrase(status), Some(&safe)), rules),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Wrike", &redact_bearer(&redact_secret_value(&msg, key)), rules),
        },
    }
}

// ── CORE-R2 HTTP adapters (11) ───────────────────────────────────────────────

async fn test_ollama(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let base_url = str_field(fields, "baseUrl");
    if base_url.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Base URL is required".to_string(),
        };
    }
    let parsed_base = match Url::parse(base_url) {
        Ok(u) => u,
        Err(_) => {
            return ProbeAdapterResult::Fail {
                reason: "Base URL is not a valid URL".to_string(),
            };
        }
    };
    let target = match parsed_base.join("/api/tags") {
        Ok(u) => u,
        Err(_) => {
            return ProbeAdapterResult::Fail {
                reason: "Base URL is not a valid URL".to_string(),
            };
        }
    };
    if rt.is_deployed() && target.scheme() != "https" {
        return ProbeAdapterResult::Fail {
            reason: "The Base URL must start with https://. An Ollama server that is reached over the internet needs a proxy with a certificate in front of it.".to_string(),
        };
    }
    match send_probe_http(
        target.as_str(),
        "GET",
        HashMap::new(),
        None,
        HashMap::new(),
        rt,
    )
    .await
    {
        Ok((200..=299, body)) => {
            if serde_json::from_slice::<Value>(&body).is_ok() {
                ProbeAdapterResult::Ok
            } else {
                ProbeAdapterResult::Fail {
                    reason: "Ollama test failed: invalid JSON response".to_string(),
                }
            }
        }
        Ok((404, _)) => ProbeAdapterResult::Fail {
            reason: "Reached host but /api/tags returned 404 — check the base URL".to_string(),
        },
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: format!("Ollama test failed: HTTP {status} {}", status_reason_phrase(status)).trim_end().to_string(),
        },
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            ProbeAdapterResult::Fail {
                reason: if is_network_err(&lower) {
                    "Unable to reach Ollama — check the base URL and that the server is running".to_string()
                } else {
                    format!("Ollama test failed: {msg}")
                },
            }
        }
    }
}

async fn test_openai(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    test_simple_bearer_body(
        fields,
        "apiKey",
        "Authentication failed — verify your OpenAI API key",
        "https://api.openai.com/v1/models",
        false,
        "OpenAI",
        &[
            (&["http 401", "invalid_api_key", "unauthorized"], "Authentication failed — verify your OpenAI API key"),
            (&["http 403", "forbidden"], "API key lacks permission for this resource"),
            (&["http 429", "rate limit"], "Rate-limited by OpenAI — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach OpenAI — check network"),
        ],
        rt,
    )
    .await
}

async fn test_anthropic(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Anthropic API key".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "invalid_api_key", "authentication_error", "unauthorized"], "Authentication failed — verify your Anthropic API key"),
        (&["http 403", "forbidden"], "API key lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by Anthropic — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Anthropic — check network"),
    ];
    let body = serde_json::json!({
        "model": "claude-haiku-5-5",
        "max_tokens": 1,
        "messages": [{"role": "user", "content": "hi"}]
    });
    match send_probe_http(
        "https://api.anthropic.com/v1/messages",
        "POST",
        hdrs(&[
            ("x-api-key", key),
            ("anthropic-version", "2023-06-01"),
            ("content-type", "application/json"),
        ]),
        Some(Bytes::from(serde_json::to_vec(&body).unwrap_or_default())),
        cred_hdr("x-api-key", key),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, b)) => {
            let safe = truncate_chars(&redact_secret_value(&String::from_utf8_lossy(&b), key), 200);
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Anthropic", &http_err_text(status, status_reason_phrase(status), Some(&safe)), rules),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Anthropic", &redact_secret_value(&msg, key), rules),
        },
    }
}

async fn test_gemini(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Gemini API key".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "http 400", "api_key_invalid", "invalid_api_key", "unauthorized"], "Authentication failed — verify your Gemini API key"),
        (&["http 403", "forbidden", "permission_denied"], "API key lacks permission — check API is enabled in Google Cloud console"),
        (&["http 429", "resource_exhausted", "rate limit"], "Rate-limited by Google AI — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Google AI — check network"),
    ];
    match send_probe_http(
        "https://generativelanguage.googleapis.com/v1/models",
        "GET",
        hdrs(&[("x-goog-api-key", key)]),
        None,
        cred_hdr("x-goog-api-key", key),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, b)) => {
            let safe = truncate_chars(&redact_secret_value(&String::from_utf8_lossy(&b), key), 200);
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Gemini", &http_err_text(status, status_reason_phrase(status), Some(&safe)), rules),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Gemini", &redact_secret_value(&msg, key), rules),
        },
    }
}

async fn test_groq(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    test_simple_bearer_body(
        fields,
        "apiKey",
        "Authentication failed — verify your Groq API key",
        "https://api.groq.com/openai/v1/models",
        true,
        "Groq",
        &[
            (&["http 401", "unauthorized", "invalid_api_key"], "Authentication failed — verify your Groq API key"),
            (&["http 403", "forbidden"], "API key lacks permission for this resource"),
            (&["http 429", "rate limit"], "Rate-limited by Groq — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Groq — check network"),
        ],
        rt,
    )
    .await
}

async fn test_mistral(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    if key.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Mistral API key".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth = format!("Bearer {key}");
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized", "invalid_api_key"], "Authentication failed — verify your Mistral API key"),
        (&["http 403", "forbidden"], "API key lacks permission for this resource"),
        (&["http 429", "rate limit"], "Rate-limited by Mistral — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Mistral — check network"),
    ];
    let body = serde_json::json!({
        "model": "mistral-small-latest",
        "max_tokens": 1,
        "messages": [{"role": "user", "content": "hi"}]
    });
    match send_probe_http(
        "https://api.mistral.ai/v1/chat/completions",
        "POST",
        hdrs(&[("Authorization", &auth), ("Content-Type", "application/json")]),
        Some(Bytes::from(serde_json::to_vec(&body).unwrap_or_default())),
        cred_hdr("Authorization", &auth),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, b)) => {
            let safe = redact_bearer(&truncate_chars(&redact_secret_value(&String::from_utf8_lossy(&b), key), 200));
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body("Mistral", &http_err_text(status, status_reason_phrase(status), Some(&safe)), rules),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Mistral", &redact_bearer(&redact_secret_value(&msg, key)), rules),
        },
    }
}

async fn test_openrouter(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    test_simple_bearer_body(
        fields,
        "apiKey",
        "Authentication failed — verify your OpenRouter API key",
        "https://openrouter.ai/api/v1/key",
        true,
        "OpenRouter",
        &[
            (&["http 401", "unauthorized", "invalid_api_key"], "Authentication failed — verify your OpenRouter API key"),
            (&["http 402", "insufficient credits"], "OpenRouter account is out of credits — add credits at openrouter.ai/credits"),
            (&["http 403", "forbidden"], "API key lacks permission for this resource"),
            (&["http 429", "rate limit"], "Rate-limited by OpenRouter — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach OpenRouter — check network"),
        ],
        rt,
    )
    .await
}

async fn test_perplexity(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    test_simple_bearer_body(
        fields,
        "apiKey",
        "Authentication failed — verify your Perplexity API key",
        "https://api.perplexity.ai/v1/models",
        true,
        "Perplexity",
        &[
            (&["http 401", "unauthorized", "invalid_api_key"], "Authentication failed — verify your Perplexity API key"),
            (&["http 403", "forbidden"], "API key lacks permission for this resource"),
            (&["http 429", "rate limit"], "Rate-limited by Perplexity — retry shortly"),
            (&["http 404"], "Perplexity credential check endpoint is unavailable — the key was not verified"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Perplexity — check network"),
        ],
        rt,
    )
    .await
}

fn is_azure_openai_host(hostname: &str) -> bool {
    let lower = hostname.to_ascii_lowercase();
    AZURE_OPENAI_DOMAINS
        .iter()
        .any(|d| lower.ends_with(&format!(".{d}")))
}

async fn test_azure_openai(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let key = str_field(fields, "apiKey");
    let endpoint = str_field(fields, "endpoint");
    if key.is_empty() || endpoint.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Azure OpenAI API key".to_string(),
        };
    }
    let key = match check_header_credential("API key", key) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let parsed = match Url::parse(endpoint) {
        Ok(u) => u,
        Err(e) => {
            return ProbeAdapterResult::Fail {
                reason: format!("Azure OpenAI test failed: {e}"),
            };
        }
    };
    let host = parsed.host_str().unwrap_or("");
    if !is_azure_openai_host(host) {
        return ProbeAdapterResult::Fail {
            reason: format!("The endpoint must be a {AZURE_OPENAI_HOSTS} host"),
        };
    }
    let url = format!("{}/openai/v1/models", parsed.origin().ascii_serialization());
    let rules: &[(&[&str], &str)] = &[
        (&["http 401", "unauthorized"], "Authentication failed — verify your Azure OpenAI API key"),
        (&["http 403", "forbidden"], "API key lacks permission for this resource"),
        (&["http 404", "resource not found", "not found"], "Endpoint not found — verify your Azure OpenAI endpoint URL"),
        (&["http 429", "rate limit"], "Rate-limited by Azure — retry shortly"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Azure OpenAI — check network and endpoint URL"),
    ];
    match send_probe_http(
        &url,
        "GET",
        hdrs(&[("api-key", key)]),
        None,
        cred_hdr("api-key", key),
        rt,
    )
    .await
    {
        Ok((200..=299, _)) => ProbeAdapterResult::Ok,
        Ok((status, _)) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body(
                "Azure OpenAI",
                format!("HTTP {status} {}", status_reason_phrase(status)).trim_end(),
                rules,
            ),
        },
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Azure OpenAI", &redact_secret_value(&msg, key), rules),
        },
    }
}

async fn test_sendgrid(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    test_simple_bearer_body(
        fields,
        "apiKey",
        "API Key is required",
        "https://api.sendgrid.com/v3/scopes",
        false,
        "SendGrid",
        &[
            (&["http 401", "unauthorized"], "Authentication failed — verify your SendGrid API key"),
            (&["http 403", "forbidden"], "API key does not have scope:read permission — generate a Full Access key"),
            (&["http 429", "rate limit"], "Rate-limited by SendGrid — retry shortly"),
            (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach SendGrid — check network"),
        ],
        rt,
    )
    .await
}

async fn test_google(fields: &Map<String, Value>, rt: &ProbeAdapterRuntime) -> ProbeAdapterResult {
    let client_id = str_field(fields, "clientId");
    let client_secret = str_field(fields, "clientSecret");
    let refresh_token = str_field(fields, "refreshToken");
    if client_id.is_empty() || client_secret.is_empty() || refresh_token.is_empty() {
        return ProbeAdapterResult::Fail {
            reason: "Authentication failed — verify your Google credentials".to_string(),
        };
    }
    let body = form_encode(&[
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("refresh_token", refresh_token),
        ("grant_type", "refresh_token"),
    ]);
    let redact_google = |s: &str| {
        let s = redact_secret_value(s, client_secret);
        let s = redact_secret_value(&s, refresh_token);
        let re_rt = Regex::new(r"1//[A-Za-z0-9_-]+").expect("valid regex");
        let s = re_rt.replace_all(&s, "[redacted-google-refresh-token]");
        let re_cs = Regex::new(r"GOCSPX-[A-Za-z0-9_-]+").expect("valid regex");
        re_cs.replace_all(&s, "[redacted-google-client-secret]").into_owned()
    };
    let rules: &[(&[&str], &str)] = &[
        (&["invalid_grant"], "Refresh token revoked or expired — re-authorise this Google connection"),
        (&["invalid_client", "unauthorized_client", "access_denied"], "Authentication failed — verify your Google client ID and secret"),
        (&["getaddrinfo enotfound", "econnrefused", "etimedout", "fetch failed", "network"], "Unable to reach Google — check network"),
        (&["http 429", "rate limit"], "Rate-limited by Google — retry shortly"),
        (&["http 400", "http 401"], "Authentication failed — verify your Google credentials"),
    ];
    match send_probe_http(
        "https://oauth2.googleapis.com/token",
        "POST",
        hdrs(&[("Content-Type", "application/x-www-form-urlencoded")]),
        Some(Bytes::from(body)),
        HashMap::new(),
        rt,
    )
    .await
    {
        Ok((200..=299, b)) => {
            let json: Value = match serde_json::from_slice(&b) {
                Ok(v) => v,
                Err(e) => {
                    return ProbeAdapterResult::Fail {
                        reason: map_std_err_with_body(
                            "Google",
                            &format!("HTTP 200 with unparseable JSON body: {e}"),
                            rules,
                        ),
                    };
                }
            };
            let has_err = json.get("error").and_then(Value::as_str).is_some_and(|s| !s.is_empty());
            let has_tok = json.get("access_token").and_then(Value::as_str).is_some_and(|s| !s.is_empty());
            if has_err || !has_tok {
                let detail = json
                    .get("error_description")
                    .or_else(|| json.get("error"))
                    .and_then(Value::as_str)
                    .unwrap_or("missing access_token in response");
                return ProbeAdapterResult::Fail {
                    reason: map_std_err_with_body(
                        "Google",
                        &redact_google(&format!("HTTP 200 but Google rejected the refresh exchange: {detail}")),
                        rules,
                    ),
                };
            }
            ProbeAdapterResult::Ok
        }
        Ok((status, b)) => {
            let safe = redact_google(&truncate_chars(&String::from_utf8_lossy(&b), 200));
            ProbeAdapterResult::Fail {
                reason: map_std_err_with_body(
                    "Google",
                    &http_err_text(status, status_reason_phrase(status), Some(&safe)),
                    rules,
                ),
            }
        }
        Err(msg) => ProbeAdapterResult::Fail {
            reason: map_std_err_with_body("Google", &redact_google(&msg), rules),
        },
    }
}
