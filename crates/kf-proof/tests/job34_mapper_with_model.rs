//! Job 34.3: the Data Mapper with a connected language model, compared with the real component of the Node runner:
//! what the model is asked, the result or the error, the checks of the budget and the recorded usage.

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use kf_engine::components::data_mapper_full::run_data_mapper_raw_async;
use kf_engine::components::r2c_steps::{R2cRunState, R2cStepContext};
use kf_engine::http_guard::EffectWitness;
use kf_engine::models::types::{
    ModelChatOptions, ModelClient, ModelClientError, ModelExtractResponse, ModelMessage, ModelResponse, ModelUsage, StopReason, ToolDef,
};
use kf_engine::raw_json::{RawJson, DEFAULT_MAX_DEPTH};
use kf_engine::runtime_services::{BudgetChecker, BudgetExceededError};
use serde_json::{json, Value};

struct ScriptedModel {
    model: String,
    answers: Mutex<std::vec::IntoIter<Value>>,
    calls: Mutex<Vec<Value>>,
}

fn usage_of(value: &Value) -> ModelUsage {
    ModelUsage {
        input_tokens: value["inputTokens"].as_u64().unwrap(),
        output_tokens: value["outputTokens"].as_u64().unwrap(),
        cache_read_tokens: value["cacheReadTokens"].as_u64(),
        ..Default::default()
    }
}

#[async_trait]
impl ModelClient for ScriptedModel {
    fn provider(&self) -> &str {
        if self.model.starts_with("claude") { "anthropic" } else { "openai" }
    }
    fn model(&self) -> &str {
        &self.model
    }
    async fn chat(&self, _: &[ModelMessage], _: &[ToolDef], _: &ModelChatOptions) -> Result<ModelResponse, ModelClientError> {
        unreachable!("the mapper only extracts")
    }
    async fn extract_json(&self, messages: &[ModelMessage], schema: &Value, opts: &ModelChatOptions) -> Result<ModelExtractResponse, ModelClientError> {
        let messages: Vec<Value> = messages.iter().map(|m| json!([m.role, m.text])).collect();
        self.calls.lock().unwrap().push(json!({"messages": messages, "schema": schema, "temperature": opts.temperature}));
        let next = self.answers.lock().unwrap().next().unwrap();
        if let Some(error) = next.get("error") {
            let status = error["status"].as_u64().unwrap() as u16;
            let made = ModelClientError::new(error["message"].as_str().unwrap(), self.provider(), Some(status));
            return Err(match error.get("usage") {
                Some(usage) => made.with_usage(usage_of(usage)),
                None => made,
            });
        }
        Ok(ModelExtractResponse { data: next["data"].clone(), usage: usage_of(&next["usage"]), stop_reason: StopReason::EndTurn, failed_calls: Vec::new() })
    }
}

struct CountedBudget {
    asked: AtomicU64,
    allowed: u64,
}

#[async_trait]
impl BudgetChecker for CountedBudget {
    async fn assert_can_proceed(&self) -> Result<(), BudgetExceededError> {
        if self.asked.fetch_add(1, Ordering::SeqCst) >= self.allowed {
            return Err(BudgetExceededError::new("org"));
        }
        Ok(())
    }
}

/// Whole numbers are equal however they are written.
fn plain(value: &Value) -> Value {
    let mut text = String::new();
    kf_engine::js_number::json_stringify_js(value, &mut text);
    serde_json::from_str(&text).unwrap()
}

async fn run_in_rust(case: &Value) -> Value {
    let model = Arc::new(ScriptedModel {
        model: case["model"].as_str().unwrap().into(),
        answers: Mutex::new(case["answers"].as_array().unwrap().clone().into_iter()),
        calls: Mutex::default(),
    });
    let state = Arc::new(R2cRunState::default());
    state.insert_handle("llm", model.clone());
    let budget = CountedBudget { asked: AtomicU64::new(0), allowed: case["budget"].as_u64().unwrap() };
    let witness = EffectWitness::default();
    let ctx = R2cStepContext {
        flow_run_id: "run",
        vertex_id: "mapper",
        organization_id: "org",
        flow_id: None,
        session_id: None,
        loop_iteration_path: None,
        upstream_llm_vertex_id: case["hasModel"].as_bool().unwrap().then_some("llm"),
        upstream_tool_vertex_ids: Vec::new(),
        state: &state,
        witness: &witness,
        allow_insecure_http: false,
        allow_private_ips: false,
        extra_ca_cert_der: None,
        cancel_rx: None,
        credential_resolver: None,
        tier_model_resolver: None,
        conversation_store: None,
        budget_checker: Some(&budget),
        http_origin_rewrites: None,
        schema_validate_timeout_ms: None,
        effect_scope: None,
        write_guard: None,
    };
    let source = RawJson::from_string(case["source"].to_string(), DEFAULT_MAX_DEPTH).unwrap();
    let result = match run_data_mapper_raw_async(&source, &case["config"], 10_000, &ctx, None, None).await {
        Ok(result) => json!({"ok": result.as_str()}),
        Err(error) => json!({"error": error.message, "retryable": error.retryable}),
    };
    let calls = plain(&Value::Array(model.calls.lock().unwrap().clone()));
    let recorded = serde_json::to_value(&*state.billing_usage.lock().unwrap()).unwrap();
    let warnings: Vec<String> = state.snapshot_step_logs().into_iter().map(|log| log.message).collect();
    json!({"node": result, "calls": calls, "recorded": recorded, "warnings": warnings, "asked": budget.asked.load(Ordering::SeqCst)})
}

#[tokio::test]
async fn job34_mapper_asks_the_connected_model_as_node_does() {
    let seed = std::env::var("KF_RANDOM_FLOW_SEED").unwrap_or_else(|_| "34003".into());
    let output = Command::new("node")
        .args([concat!(env!("CARGO_MANIFEST_DIR"), "/tools/data-mapper-model.mjs"), &seed, "4000"])
        .output()
        .expect("node");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let cases: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut diffs: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for case in &cases {
        let rust = run_in_rust(case).await;
        let kind = case["node"]["error"].as_str().map_or("ok".into(), |e| e.chars().take(34).collect::<String>());
        *seen.entry(format!("{} {kind}", case["config"]["mode"].as_str().unwrap())).or_default() += 1;
        for part in ["node", "calls", "recorded", "warnings", "asked"] {
            if plain(&rust[part]) != plain(&case[part]) {
                let config = &case["config"];
                diffs.entry(part).or_default().push(format!(
                    "{}\n    source {}\n    node {}\n    rust {}",
                    json!({"ai": config["ai"], "fields": config["dynamicFields"], "errorMode": config["errorMode"], "target": config["target"]["inferred"]}),
                    case["source"], case[part], rust[part]
                ));
                break;
            }
        }
    }
    println!("{} cases, {seen:#?}", cases.len());
    for (part, list) in &diffs {
        println!("DIFF {part}: {}", list.len());
        for diff in list.iter().take(4) {
            println!("  {}", diff.chars().take(1800).collect::<String>());
        }
    }
    assert!(diffs.is_empty());
    assert!(seen["ai ok"] > 300 && seen["manual ok"] > 300 && seen.len() > 10, "{seen:?}");
}
