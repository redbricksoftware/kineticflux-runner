//! Exact port of `runner/src/components/llm/tier-llm-client.ts` and `tier.errors.ts`.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::Value;

use crate::models::turn_guards::{
    is_unusable_answer, IMAGES_UNSUPPORTED_MESSAGE, LLM_IMAGES_UNSUPPORTED, LLM_OUTPUT_TRUNCATED,
    LLM_REFUSED,
};
use crate::models::types::{
    candidate_meets_needs, derive_request_needs, is_billed, is_window_exceeded,
    BillableModelUsage, ModelChatOptions, ModelClient, ModelClientError, ModelExtractResponse,
    ModelMessage, ModelResponse, ModelUsage, RequestNeeds, ResolvedCandidate, ToolDef,
    WINDOW_EXCEEDED_MESSAGE,
};

pub const TIER_CAPABILITY_MISS: &str = "TIER_CAPABILITY_MISS";
pub const TIER_FAILOVER_EXHAUSTED: &str = "TIER_FAILOVER_EXHAUSTED";
pub const TIER_INTERRUPTED: &str = "TIER_INTERRUPTED";
pub const TIER_CANDIDATE_DETERMINISTIC_FAILURE: &str = "TIER_CANDIDATE_DETERMINISTIC_FAILURE";

pub type FailureKind = &'static str;

pub trait CircuitBreaker: Send + Sync {
    fn pick_healthy_order(&self, candidates: Vec<ResolvedCandidate>) -> Vec<ResolvedCandidate>;
    fn report_success(&self, provider: &str);
    fn report_failure(&self, provider: &str, kind: FailureKind);
    fn report_skipped(&self, _provider: &str, _tier_key: &str, _reason: &str) {}
}

#[derive(Debug, Default, Clone)]
pub struct NoopCircuitBreaker;

impl CircuitBreaker for NoopCircuitBreaker {
    fn pick_healthy_order(&self, candidates: Vec<ResolvedCandidate>) -> Vec<ResolvedCandidate> {
        candidates
    }
    fn report_success(&self, _provider: &str) {}
    fn report_failure(&self, _provider: &str, _kind: FailureKind) {}
}

pub type BuildClientFn =
    Arc<dyn Fn(&ResolvedCandidate) -> Result<Arc<dyn ModelClient>, ModelClientError> + Send + Sync>;

#[derive(Clone)]
pub struct TierLlmClientOptions {
    pub tier_key: String,
    pub tier_version: String,
    pub candidates: Vec<ResolvedCandidate>,
    pub circuit_breaker: Arc<dyn CircuitBreaker>,
    pub build_client: BuildClientFn,
    pub temperature: Option<f64>,
    pub max_tokens: Option<u32>,
}

/// Failover is for a provider that is down, unreachable, rate limiting or
/// refusing its key. An answer that arrived but cannot be used (refused, cut off,
/// empty, malformed) is not such a failure: it was paid for, and moving on would
/// buy a second one unasked.
fn is_pre_commit_retryable(e: &ModelClientError) -> bool {
    if e.is_abort {
        return false;
    }
    match e.status_code {
        None => e.retryable,
        Some(429) => true,
        Some(s) if s >= 500 => true,
        Some(401 | 403) => true,
        Some(_) => false,
    }
}

struct TierState {
    committed: bool,
    paid: bool,
    serving: Option<(usize, ResolvedCandidate, Arc<dyn ModelClient>)>,
}

/// Composite `ModelClient` over a tier's ordered candidates with PRE-COMMIT failover.
/// - Before the vertex commits any observable output (first successful chat/extract),
///   a pre-commit-retryable failure on one candidate moves to the next.
/// - On success the serving candidate is PINNED; every later call uses only it.
/// - Capability need-gate runs per call; empty eligible set -> deterministic hard-fail.
pub struct TierLlmClient {
    options: TierLlmClientOptions,
    state: Mutex<TierState>,
}

impl TierLlmClient {
    pub fn new(options: TierLlmClientOptions) -> Self {
        Self {
            options,
            state: Mutex::new(TierState {
                committed: false,
                paid: false,
                serving: None,
            }),
        }
    }

    pub fn for_step_tier(&self) -> Self {
        Self::new(self.options.clone())
    }

    fn stamp(&self, usage: &ModelUsage, cand: &ResolvedCandidate) -> BillableModelUsage {
        BillableModelUsage {
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_creation_tokens: usage.cache_creation_tokens,
            cache_read_tokens: usage.cache_read_tokens,
            provider: cand.provider.clone(),
            model: cand.model_slug.clone(),
            provider_source: Some("KF_TIER".to_string()),
            tier_key: Some(self.options.tier_key.clone()),
            tier_version: Some(self.options.tier_version.clone()),
            duration_sec: usage.duration_sec,
            character_count: usage.character_count,
        }
    }

    fn names_of(needs: &RequestNeeds) -> Vec<&'static str> {
        let mut out = Vec::new();
        if needs.tools {
            out.push("tool calling");
        }
        if needs.vision {
            out.push("vision");
        }
        if needs.structured_output {
            out.push("structured output");
        }
        out
    }

    fn capability_miss_message(&self, needs: &RequestNeeds) -> String {
        let parts = Self::names_of(needs);
        let ctx = format!("context ~{} tokens", needs.estimated_prompt_tokens);
        let what = if parts.is_empty() {
            ctx
        } else {
            format!("{} (and {ctx})", parts.join(" + "))
        };
        format!(
            "Tier {} {} can't serve this step — no candidate model supports {what}. Choose a capable tier or switch this step to BYO.",
            self.options.tier_key, self.options.tier_version
        )
    }

    /// Tier-scoped message for a deterministic candidate failure — names tierKey/
    /// tierVersion + the HTTP status (if any) as a generic cause category, never
    /// the underlying provider/model (SEC-B-05).
    fn deterministic_error_message(&self, e: Option<&ModelClientError>) -> String {
        if let Some(err) = e {
            if err.code == LLM_IMAGES_UNSUPPORTED {
                return IMAGES_UNSUPPORTED_MESSAGE.to_string();
            }
            if is_unusable_answer(err) {
                let reason = if err.code == LLM_REFUSED {
                    "declined to answer this request. Change the prompt or the input and run the step again."
                } else if err.code == LLM_OUTPUT_TRUNCATED {
                    "reached the output token limit before it finished an answer. Raise \"Max Tokens\" on the Language Model step; the model's reasoning counts towards it."
                } else {
                    "could not produce output that matches the schema. Check that the prompt and the schema ask for the same fields."
                };
                return format!(
                    "The model for tier {} {} {reason}",
                    self.options.tier_key, self.options.tier_version
                );
            }
            if is_window_exceeded(err.status_code, &err.message) {
                return WINDOW_EXCEEDED_MESSAGE.to_string();
            }
            let cause = match err.status_code {
                Some(sc) => format!("a non-retryable status {sc} response"),
                None => "a non-retryable error".to_string(),
            };
            return format!(
                "Tier {} {} candidate failed with {cause} — not retried.",
                self.options.tier_key, self.options.tier_version
            );
        }
        format!(
            "Tier {} {} candidate failed with a non-retryable error — not retried.",
            self.options.tier_key, self.options.tier_version
        )
    }

    fn candidate_index(&self, cand: &ResolvedCandidate) -> usize {
        self.options
            .candidates
            .iter()
            .position(|c| c.provider == cand.provider && c.model_slug == cand.model_slug)
            .unwrap_or(0)
    }

    fn current_candidate(&self) -> Option<&ResolvedCandidate> {
        let idx = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.serving.as_ref().map(|(i, _, _)| *i));
        idx.and_then(|i| self.options.candidates.get(i))
            .or_else(|| self.options.candidates.first())
    }

    fn tier_err(
        &self,
        code: &'static str,
        message: String,
        retryable: bool,
        usage: Option<ModelUsage>,
        failed_calls: Vec<BillableModelUsage>,
    ) -> ModelClientError {
        let mut err = ModelClientError::new(message, "KF_TIER", None)
            .with_code(code)
            .with_retryable(retryable)
            .with_failed_calls(failed_calls);
        err.user_message = None;
        if let Some(u) = usage {
            if is_billed(Some(&u)) {
                err.usage = Some(u);
            }
        }
        err
    }

    async fn run<R, F, Fut>(&self, needs: RequestNeeds, call: F) -> Result<R, ModelClientError>
    where
        F: Fn(Arc<dyn ModelClient>) -> Fut,
        Fut: std::future::Future<Output = Result<R, ModelClientError>>,
        R: HasUsageAndFailedCalls,
    {
        // Once committed, pin to the serving candidate — no failover mid-conversation.
        let committed_entry = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.committed {
                st.serving.clone()
            } else {
                None
            }
        };

        if let Some((_serving_idx, cand, client)) = committed_entry {
            // Without the size: that is an estimate, and the provider knows whether the grown conversation fits.
            let missing = RequestNeeds {
                estimated_prompt_tokens: 0,
                ..needs
            };
            if !candidate_meets_needs(&cand.capabilities, &missing) {
                let msg = format!(
                    "The model of tier {} {} that has answered this step does not support {}. Use another Language Model step for this part, or switch to BYO.",
                    self.options.tier_key,
                    self.options.tier_version,
                    Self::names_of(&missing).join(" + ")
                );
                return Err(self.tier_err(TIER_CAPABILITY_MISS, msg, false, None, Vec::new()));
            }
            match call(client).await {
                Ok(result) => {
                    if is_billed(Some(result.usage())) {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.paid = true;
                    }
                    return Ok(result);
                }
                Err(e) => {
                    if e.is_abort {
                        return Err(e);
                    }
                    // Paid for, so not to be repeated with the whole run.
                    if is_unusable_answer(&e) || is_billed(e.usage.as_ref()) {
                        let msg = self.deterministic_error_message(Some(&e));
                        return Err(self.tier_err(
                            TIER_CANDIDATE_DETERMINISTIC_FAILURE,
                            msg,
                            false,
                            e.usage,
                            e.failed_calls,
                        ));
                    }
                    let paid = self.state.lock().unwrap_or_else(|e| e.into_inner()).paid;
                    if paid && is_pre_commit_retryable(&e) {
                        let msg = format!(
                            "The model for tier {} {} became unavailable partway through this step. Run the step again.",
                            self.options.tier_key, self.options.tier_version
                        );
                        return Err(self.tier_err(TIER_INTERRUPTED, msg, false, None, Vec::new()));
                    }
                    return Err(e);
                }
            }
        }

        // Need-gate: only candidates that can serve THIS request are eligible.
        let eligible: Vec<ResolvedCandidate> = self
            .options
            .candidates
            .iter()
            .filter(|c| candidate_meets_needs(&c.capabilities, &needs))
            .cloned()
            .collect();
        if eligible.is_empty() {
            let msg = self.capability_miss_message(&needs);
            return Err(self.tier_err(TIER_CAPABILITY_MISS, msg, false, None, Vec::new()));
        }

        let ordered = self.options.circuit_breaker.pick_healthy_order(eligible);
        let mut last_err: Option<ModelClientError> = None;
        let mut may_recover = false;
        let mut failed_calls: Vec<BillableModelUsage> = Vec::new();

        for cand in ordered {
            let client = match (self.options.build_client)(&cand) {
                Ok(c) => c,
                Err(e) => {
                    self.options.circuit_breaker.report_skipped(
                        &cand.provider,
                        &self.options.tier_key,
                        &e.message,
                    );
                    last_err = Some(e);
                    continue;
                }
            };
            match call(client.clone()).await {
                Ok(mut result) => {
                    self.options.circuit_breaker.report_success(&cand.provider);
                    let paid = is_billed(Some(result.usage())) || !failed_calls.is_empty();
                    let serving_idx = self.candidate_index(&cand);
                    {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.serving = Some((serving_idx, cand, client));
                        st.paid = paid;
                        st.committed = true;
                    }
                    if !failed_calls.is_empty() {
                        result.set_failed_calls(failed_calls);
                    }
                    return Ok(result);
                }
                Err(mut e) => {
                    let billed = e.usage.clone();
                    if e.is_abort {
                        if is_billed(billed.as_ref()) {
                            let serving_idx = self.candidate_index(&cand);
                            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                            st.serving = Some((serving_idx, cand, client));
                        }
                        if !failed_calls.is_empty() {
                            e.failed_calls = failed_calls;
                        }
                        return Err(e);
                    }
                    if is_pre_commit_retryable(&e) {
                        if let Some(u) = billed.as_ref().filter(|u| is_billed(Some(u))) {
                            failed_calls.push(self.stamp(u, &cand));
                        }
                        let kind = if e.status_code == Some(429) {
                            "rate_limit"
                        } else {
                            "error"
                        };
                        self.options.circuit_breaker.report_failure(&cand.provider, kind);
                        last_err = Some(e);
                        may_recover = true;
                        continue;
                    }
                    if is_unusable_answer(&e) || is_billed(billed.as_ref()) {
                        self.options.circuit_breaker.report_success(&cand.provider);
                        let serving_idx = self.candidate_index(&cand);
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.serving = Some((serving_idx, cand, client));
                    }
                    let msg = self.deterministic_error_message(Some(&e));
                    return Err(self.tier_err(
                        TIER_CANDIDATE_DETERMINISTIC_FAILURE,
                        msg,
                        false,
                        billed,
                        failed_calls,
                    ));
                }
            }
        }

        if !may_recover {
            let msg = self.deterministic_error_message(last_err.as_ref());
            return Err(self.tier_err(
                TIER_CANDIDATE_DETERMINISTIC_FAILURE,
                msg,
                false,
                last_err.and_then(|e| e.usage),
                Vec::new(),
            ));
        }

        let msg = format!(
            "All candidates for tier {} {} failed before committing output.",
            self.options.tier_key, self.options.tier_version
        );
        let retryable = failed_calls.is_empty();
        Err(self.tier_err(TIER_FAILOVER_EXHAUSTED, msg, retryable, None, failed_calls))
    }
}

trait HasUsageAndFailedCalls {
    fn usage(&self) -> &ModelUsage;
    fn set_failed_calls(&mut self, calls: Vec<BillableModelUsage>);
}

impl HasUsageAndFailedCalls for ModelResponse {
    fn usage(&self) -> &ModelUsage {
        &self.usage
    }
    fn set_failed_calls(&mut self, calls: Vec<BillableModelUsage>) {
        self.failed_calls = calls;
    }
}

impl HasUsageAndFailedCalls for ModelExtractResponse {
    fn usage(&self) -> &ModelUsage {
        &self.usage
    }
    fn set_failed_calls(&mut self, calls: Vec<BillableModelUsage>) {
        self.failed_calls = calls;
    }
}

#[async_trait]
impl ModelClient for TierLlmClient {
    fn provider(&self) -> &str {
        self.current_candidate()
            .map(|c| c.provider.as_str())
            .unwrap_or("unknown")
    }

    fn model(&self) -> &str {
        self.current_candidate()
            .map(|c| c.model_slug.as_str())
            .unwrap_or("unknown")
    }

    fn provider_source(&self) -> Option<&str> {
        Some("KF_TIER")
    }

    fn tier_key(&self) -> Option<&str> {
        Some(&self.options.tier_key)
    }

    fn tier_version(&self) -> Option<&str> {
        Some(&self.options.tier_version)
    }

    fn default_temperature(&self) -> Option<f64> {
        self.options.temperature
    }

    fn default_max_tokens(&self) -> Option<u32> {
        self.options.max_tokens
    }

    fn max_context_tokens(&self) -> Option<u64> {
        self.options
            .candidates
            .iter()
            .filter(|c| c.capabilities.supports_tool_calling)
            .map(|c| c.capabilities.max_context_tokens)
            .min()
    }

    fn for_step(&self) -> Option<Box<dyn ModelClient>> {
        Some(Box::new(self.for_step_tier()))
    }

    async fn chat(
        &self,
        messages: &[ModelMessage],
        tools: &[ToolDef],
        opts: &ModelChatOptions,
    ) -> Result<ModelResponse, ModelClientError> {
        let needs = derive_request_needs(messages, tools, false);
        let messages = messages.to_vec();
        let tools = tools.to_vec();
        let opts = opts.clone();
        self.run(needs, move |client| {
            let messages = messages.clone();
            let tools = tools.clone();
            let opts = opts.clone();
            async move { client.chat(&messages, &tools, &opts).await }
        })
        .await
    }

    async fn extract_json(
        &self,
        messages: &[ModelMessage],
        schema: &Value,
        opts: &ModelChatOptions,
    ) -> Result<ModelExtractResponse, ModelClientError> {
        let needs = derive_request_needs(messages, &[], true);
        let messages = messages.to_vec();
        let schema = schema.clone();
        let opts = opts.clone();
        self.run(needs, move |client| {
            let messages = messages.clone();
            let schema = schema.clone();
            let opts = opts.clone();
            async move { client.extract_json(&messages, &schema, &opts).await }
        })
        .await
    }
}
