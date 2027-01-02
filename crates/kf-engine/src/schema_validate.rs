//! JSON Schema: the real Ajv of the Node runner, in the JavaScript sandbox.
//!
//! What a schema means in detail (keywords beside `$ref`, the drafts, `nullable`, formats, patterns, the order and the words of
//! the errors) is what Ajv does, so the same version runs here. `tools/build-ajv.mjs` makes `assets/ajv.min.js`.

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::sync::watch;

use crate::components::core_steps::ValidationErrorDetail;
use crate::js_sandbox::{run_js_schema_check, JsSandboxError, SchemaCheckError};
use crate::memory_budget::MemoryBudget;

/// For one check, with the time that Ajv needs to load (about 30 ms).
const TIMEOUT_MS_DEFAULT: u64 = 1_000;
const TIMEOUT_MS_MIN: u64 = 200;
const TIMEOUT_MS_MAX: u64 = 10_000;
/// Enough for nearly every check. One that needs more is made again with `MOST_MEMORY_MB`.
const USUAL_MEMORY_MB: usize = 32;
const MOST_MEMORY_MB: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaValidateResult {
    pub valid: bool,
    pub errors: Vec<ValidationErrorDetail>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaValidateError {
    /// The schema is wrong or not allowed.
    Schema(String),
    /// The check itself didn't come to an end.
    Check(String),
}

impl SchemaValidateError {
    pub fn into_message(self) -> String {
        match self {
            Self::Schema(message) | Self::Check(message) => message,
        }
    }
}

/// `explicit`, else `KINETICFLUX_SCHEMA_VALIDATE_TIMEOUT_MS`, else one second.
fn timeout_ms(explicit: Option<u64>) -> u64 {
    let set = || std::env::var("KINETICFLUX_SCHEMA_VALIDATE_TIMEOUT_MS").ok()?.trim().parse().ok().filter(|ms| *ms > 0);
    explicit.or_else(set).map_or(TIMEOUT_MS_DEFAULT, |ms| ms.clamp(TIMEOUT_MS_MIN, TIMEOUT_MS_MAX))
}

/// Checks `data` against a schema that a customer wrote.
pub async fn validate_json_schema(
    schema: &Value,
    data: &Value,
    timeout: Option<u64>,
    cancel_rx: Option<watch::Receiver<bool>>,
    budget: Option<(Arc<MemoryBudget>, u64)>,
) -> Result<SchemaValidateResult, SchemaValidateError> {
    use SchemaValidateError::{Check, Schema};
    if !schema.is_object() && !schema.is_boolean() {
        return Err(Schema("validate requires schema to be an object or boolean".to_string()));
    }
    // Before anything runs: patterns that could take for ever.
    crate::schema_safety::assert_safe_json_schema(schema).map_err(Schema)?;
    let timeout_ms = timeout_ms(timeout);
    let input = json!({ "schema": schema, "data": data }).to_string();
    let mut checked = run_js_schema_check(input.clone(), timeout_ms, USUAL_MEMORY_MB, cancel_rx.clone(), budget.clone()).await;
    if matches!(checked, Err(SchemaCheckError::Sandbox(JsSandboxError::OutOfMemory))) {
        checked = run_js_schema_check(input, timeout_ms, MOST_MEMORY_MB, cancel_rx, budget).await;
    }
    let answer = match checked {
        Ok(answer) => answer,
        Err(SchemaCheckError::Schema(message)) => return Err(Schema(message)),
        Err(SchemaCheckError::Sandbox(JsSandboxError::Timeout(_))) => {
            return Err(Check(format!(
                "schema validate: stopped at the time limit of {timeout_ms} ms. A pattern in the schema can take too long, the data can be too large, or the worker is busy."
            )))
        }
        Err(SchemaCheckError::Sandbox(JsSandboxError::Aborted)) => return Err(Check("schema validate: aborted".to_string())),
        Err(SchemaCheckError::Sandbox(JsSandboxError::OutOfMemory)) => {
            return Err(Check(format!("schema validate: worker failed: it needs more than {MOST_MEMORY_MB} MB of memory")))
        }
        Err(SchemaCheckError::Sandbox(other)) => return Err(Check(format!("schema validate: worker failed: {other}"))),
    };
    let text = |error: &Value, name: &str| error[name].as_str().unwrap_or_default().to_string();
    let errors = answer["errors"].as_array().into_iter().flatten();
    Ok(SchemaValidateResult {
        valid: answer["valid"] == true,
        errors: errors.map(|error| ValidationErrorDetail { path: text(error, "path"), message: text(error, "message") }).collect(),
    })
}
