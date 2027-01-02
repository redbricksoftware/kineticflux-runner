//! Exact port of `runner/src/components/llm/vendor-client-factory.ts`,
//! plus BYO construction for all 11 recorded providers.

use std::sync::Arc;

use serde_json::Map;
use serde_json::Value;

use crate::models::anthropic::AnthropicClient;
use crate::models::bedrock::BedrockClient;
use crate::models::google_genai::{GeminiClient, VertexAiClient};
use crate::models::http_common::ModelHttpContext;
use crate::models::mistral::MistralClient;
use crate::models::model_params::{claude_effort, openai_effort, Effort, OpenAiApi};
use crate::models::ollama::OllamaClient;
use crate::models::openai::{
    is_openai_compatible_provider, openai_compatible_config, AzureOpenAiClient, OpenAiClient,
    OpenAiClientConfig,
};
use crate::models::types::{ModelClient, ModelClientError, ModelCredential, ResolvedCandidate};

pub const EFFORTS: &[Effort] = &[
    Effort::Low,
    Effort::Medium,
    Effort::High,
    Effort::XHigh,
    Effort::Max,
];

#[derive(Debug, Clone, Default)]
pub struct VendorClientOptions {
    pub temperature: Option<f64>,
    pub max_tokens: Option<u32>,
    pub reasoning_effort: Option<Effort>,
}

fn parse_effort(val: &Value) -> Option<Effort> {
    match val.as_str()? {
        "low" => Some(Effort::Low),
        "medium" => Some(Effort::Medium),
        "high" => Some(Effort::High),
        "xhigh" => Some(Effort::XHigh),
        "max" => Some(Effort::Max),
        _ => None,
    }
}

fn effort_name(e: Effort) -> &'static str {
    match e {
        Effort::Low => "low",
        Effort::Medium => "medium",
        Effort::High => "high",
        Effort::XHigh => "xhigh",
        Effort::Max => "max",
    }
}

fn effort_notice(provider: &str, model: &str, effort: Effort) -> Option<String> {
    let is_openai = provider == "openai";
    let with_tools = if is_openai {
        openai_effort(model, Some(effort), OpenAiApi::Responses)
    } else {
        claude_effort(model, Some(effort))
    };
    let without = if is_openai {
        openai_effort(model, Some(effort), OpenAiApi::Chat)
    } else {
        with_tools
    };
    if without == Some(effort) {
        return None;
    }
    let start = format!(
        "The capability tier asks for the effort {}, but its model",
        effort_name(effort)
    );
    match without {
        None => Some(format!(
            "{start} does not take one, or is not known to, so it uses its own."
        )),
        Some(w) => {
            let suffix = if with_tools == Some(w) {
                ""
            } else {
                " without tools"
            };
            Some(format!(
                "{start} takes at most {}{suffix}, so it gets that.",
                effort_name(w)
            ))
        }
    }
}

/// Merge candidate tier config with step-level overrides (step values win).
pub fn candidate_options(
    provider: &str,
    model_slug: &str,
    config: &Map<String, Value>,
    step_temperature: Option<f64>,
    step_max_tokens: Option<u32>,
    warn: &mut dyn FnMut(String),
) -> VendorClientOptions {
    let reasoning_effort_val = config.get("reasoningEffort");
    let effort = reasoning_effort_val.and_then(parse_effort);
    if reasoning_effort_val.is_some() && !reasoning_effort_val.is_some_and(Value::is_null) && effort.is_none() {
        warn("The capability tier asks for an effort that is not known (low, medium, high, xhigh, max), so the model uses its own.".to_string());
    }
    if let Some(eff) = effort {
        if let Some(notice) = effort_notice(provider, model_slug, eff) {
            warn(notice);
        }
    }
    let temperature = step_temperature.or_else(|| config.get("temperature").and_then(Value::as_f64));
    let max_tokens = step_max_tokens.or_else(|| {
        config
            .get("maxOutputTokens")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
    });
    VendorClientOptions {
        temperature,
        max_tokens,
        reasoning_effort: effort,
    }
}

/// Build a KF-tier candidate client matching `vendor-client-factory.ts`.
pub fn build_tier_vendor_client(
    provider: &str,
    model: &str,
    credential: &ModelCredential,
    opts: &VendorClientOptions,
    http: ModelHttpContext,
) -> Result<Arc<dyn ModelClient>, ModelClientError> {
    match provider {
        "anthropic" => match credential {
            ModelCredential::ApiKey { api_key, .. } => Ok(Arc::new(AnthropicClient::new(
                model,
                api_key,
                opts.temperature,
                opts.max_tokens,
                opts.reasoning_effort,
                http,
            ))),
            _ => Err(ModelClientError::new(
                "anthropic requires an api_key credential",
                "anthropic",
                None,
            )),
        },
        "openai" => match credential {
            ModelCredential::ApiKey { api_key, .. } => Ok(Arc::new(OpenAiClient::new(
                model,
                api_key,
                OpenAiClientConfig {
                    temperature: opts.temperature,
                    max_tokens: opts.max_tokens,
                    reasoning_effort: opts.reasoning_effort,
                    ..Default::default()
                },
                http,
            ))),
            _ => Err(ModelClientError::new(
                "openai requires an api_key credential",
                "openai",
                None,
            )),
        },
        p if is_openai_compatible_provider(p) => {
            let vendor = openai_compatible_config(p).expect("checked");
            match credential {
                // `base_url` is deliberately ignored: these vendors have one fixed host.
                ModelCredential::ApiKey { api_key, .. } => Ok(Arc::new(OpenAiClient::new(
                    model,
                    api_key,
                    OpenAiClientConfig {
                        base_url: Some(vendor.base_url.to_string()),
                        provider: Some(vendor.provider.to_string()),
                        provider_label: Some(vendor.label.to_string()),
                        temperature: opts.temperature,
                        max_tokens: opts.max_tokens,
                        reasoning_effort: opts.reasoning_effort,
                        ..Default::default()
                    },
                    http,
                ))),
                _ => Err(ModelClientError::new(
                    format!("{p} requires an api_key credential"),
                    p,
                    None,
                )),
            }
        }
        "aws-bedrock" => match credential {
            ModelCredential::Aws {
                region,
                access_key_id,
                secret_access_key,
                session_token,
            } if !access_key_id.is_empty() && !secret_access_key.is_empty() => {
                Ok(Arc::new(BedrockClient::new(
                    model,
                    access_key_id,
                    secret_access_key,
                    session_token.clone(),
                    region,
                    opts.temperature,
                    opts.max_tokens,
                    opts.reasoning_effort,
                    http,
                )))
            }
            _ => Err(ModelClientError::new(
                "aws-bedrock requires an aws credential with keys",
                "aws-bedrock",
                None,
            )),
        },
        other => Err(ModelClientError::new(
            format!("Unsupported KF-tier provider '{other}'"),
            other,
            None,
        )),
    }
}

/// Build any of the 11 recorded vendor clients (BYO + KF-tier providers).
pub fn build_vendor_model_client(
    provider: &str,
    model: &str,
    credential: &ModelCredential,
    opts: &VendorClientOptions,
    http: ModelHttpContext,
) -> Result<Arc<dyn ModelClient>, ModelClientError> {
    match provider {
        "anthropic" | "openai" | "perplexity" | "groq" | "openrouter" | "aws-bedrock" => {
            build_tier_vendor_client(provider, model, credential, opts, http)
        }
        "azure-openai" => match credential {
            ModelCredential::AzureOpenAi {
                api_key,
                endpoint,
                deployment,
            } => Ok(Arc::new(AzureOpenAiClient::new(
                model,
                api_key,
                endpoint,
                deployment.clone(),
                opts.temperature,
                opts.max_tokens,
                opts.reasoning_effort,
                http,
            )?)),
            _ => Err(ModelClientError::new(
                "azure-openai requires an azure_openai credential",
                "azure-openai",
                None,
            )),
        },
        "gemini" => match credential {
            ModelCredential::ApiKey { api_key, .. } => Ok(Arc::new(GeminiClient::new(
                model,
                api_key,
                opts.temperature,
                opts.max_tokens,
                http,
            ))),
            _ => Err(ModelClientError::new(
                "gemini requires an api_key credential",
                "gemini",
                None,
            )),
        },
        "vertex-ai" => match credential {
            ModelCredential::GoogleServiceAccount {
                project_id,
                location,
                service_account_json,
            } => Ok(Arc::new(VertexAiClient::new(
                model,
                project_id,
                location,
                service_account_json,
                opts.temperature,
                opts.max_tokens,
                http,
            )?)),
            _ => Err(ModelClientError::new(
                "vertex-ai requires a google_service_account credential",
                "vertex-ai",
                None,
            )),
        },
        "mistral" => match credential {
            ModelCredential::ApiKey { api_key, .. } => Ok(Arc::new(MistralClient::new(
                model,
                api_key,
                opts.temperature,
                opts.max_tokens,
                http,
            ))),
            _ => Err(ModelClientError::new(
                "mistral requires an api_key credential",
                "mistral",
                None,
            )),
        },
        "ollama" => match credential {
            ModelCredential::Ollama { base_url } => Ok(Arc::new(OllamaClient::new(
                model,
                base_url,
                opts.temperature,
                opts.max_tokens,
                http,
            ))),
            _ => Err(ModelClientError::new(
                "ollama requires an ollama credential",
                "ollama",
                None,
            )),
        },
        other => Err(ModelClientError::new(
            format!("Unsupported LLM provider '{other}'"),
            other,
            None,
        )),
    }
}

pub fn build_client_for_candidate(
    candidate: &ResolvedCandidate,
    step_temperature: Option<f64>,
    step_max_tokens: Option<u32>,
    http: ModelHttpContext,
    warn: &mut dyn FnMut(String),
) -> Result<Arc<dyn ModelClient>, ModelClientError> {
    let opts = candidate_options(
        &candidate.provider,
        &candidate.model_slug,
        &candidate.config,
        step_temperature,
        step_max_tokens,
        warn,
    );
    build_tier_vendor_client(
        &candidate.provider,
        &candidate.model_slug,
        &candidate.credential,
        &opts,
        http,
    )
}
