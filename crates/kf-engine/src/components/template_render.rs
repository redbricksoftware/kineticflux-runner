//! Template Render: the real Handlebars, in the JavaScript sandbox.
//!
//! Handlebars has many rules that nobody has written down (context depths, whitespace of lines that hold one tag only,
//! block parameters, inline partials, its messages), so the library of the Node runner runs here too, in the same
//! version: `assets/handlebars.min.js` is `dist/handlebars.min.js` of handlebars 4.7.10 (MIT), unchanged.

use std::sync::Arc;

use serde_json::{json, Map, Value};
use tokio::sync::watch;

use crate::js_sandbox::{run_js_template, JsSandboxError};
use crate::memory_budget::MemoryBudget;

pub const TEMPLATE_SIZE_CAP: usize = 512 * 1024;
pub const PARTIAL_SIZE_CAP: usize = TEMPLATE_SIZE_CAP;
pub const PARTIALS_TOTAL_CAP: usize = 2 * 1024 * 1024;
pub const TEMPLATE_OUTPUT_CAP_BYTES: usize = 10 * 1024 * 1024;
/// For one template. Real ones take milliseconds.
const TIMEOUT_MS: u64 = 10_000;
/// Enough for nearly every template. One that needs more is rendered again with `MOST_MEMORY_MB`: it changes nothing
/// outside, and so a small template does not have to wait until that much memory is free.
const USUAL_MEMORY_MB: usize = 32;
const MOST_MEMORY_MB: usize = 256;
/// A message can quote a name from the template, which can be megabytes long.
const MAX_MESSAGE_LENGTH: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateRenderOutput {
    pub rendered: String,
    pub byte_length: usize,
}

impl TemplateRenderOutput {
    pub fn to_value(&self) -> Value {
        json!({ "rendered": self.rendered, "byteLength": self.byte_length })
    }
}

/// `String.length`.
fn js_length(text: &str) -> usize {
    text.encode_utf16().count()
}

pub async fn run_template_render(
    inputs: &Value,
    cancel_rx: Option<watch::Receiver<bool>>,
    budget: Option<(Arc<MemoryBudget>, u64)>,
) -> Result<TemplateRenderOutput, String> {
    let template = inputs.get("template").and_then(Value::as_str).ok_or("Template Render: template must be a string")?;
    let data = inputs.get("data").unwrap_or(&Value::Null);
    if !matches!(data, Value::Null | Value::Object(_) | Value::Array(_)) {
        return Err("Data must be an object, whose keys are the variables of the template, or a list".into());
    }
    let length = js_length(template);
    if length > TEMPLATE_SIZE_CAP {
        return Err(format!("Template exceeds the 512 KB size cap ({length} bytes)."));
    }
    if !matches!(inputs.get("helpers"), None | Some(Value::Null)) && inputs["helpers"].as_object().is_none_or(|helpers| !helpers.is_empty()) {
        return Err("user-defined helpers are not supported in v1".into());
    }
    let none = Map::new();
    let partials = match inputs.get("partials") {
        None | Some(Value::Null) => &none,
        Some(partials) => partials.as_object().ok_or("Template Render: partials must be an object")?,
    };
    let mut total = 0;
    for (name, body) in partials {
        let length = js_length(body.as_str().ok_or_else(|| format!("Partial '{name}' must be a string"))?);
        if length > PARTIAL_SIZE_CAP {
            return Err(format!("Partial '{name}' exceeds the 512 KB size cap ({length} bytes)."));
        }
        total += length;
    }
    if total > PARTIALS_TOTAL_CAP {
        return Err(format!("Combined partial bodies exceed the 2 MB cap ({total} bytes)."));
    }

    let input = json!({
        "template": template,
        "data": data,
        "strictMode": inputs.get("strictMode").and_then(Value::as_bool).unwrap_or(false),
        "partials": partials,
        "maxBytes": TEMPLATE_OUTPUT_CAP_BYTES,
    })
    .to_string();
    let mut rendered = run_js_template(input.clone(), TIMEOUT_MS, USUAL_MEMORY_MB, cancel_rx.clone(), budget.clone()).await;
    if matches!(rendered, Err(JsSandboxError::OutOfMemory)) {
        rendered = run_js_template(input, TIMEOUT_MS, MOST_MEMORY_MB, cancel_rx, budget).await;
    }
    match rendered {
        Ok(rendered) => Ok(TemplateRenderOutput { byte_length: rendered.len(), rendered }),
        Err(JsSandboxError::User(message)) => Err(message.chars().take(MAX_MESSAGE_LENGTH).collect()),
        Err(JsSandboxError::Timeout(_)) => Err(format!("Template render failed: it took longer than {} seconds", TIMEOUT_MS / 1000)),
        Err(JsSandboxError::OutOfMemory) => Err(format!("Template render failed: it needs more than {MOST_MEMORY_MB} MB of memory")),
        Err(JsSandboxError::Aborted) => Err("Template render was cancelled".into()),
        Err(JsSandboxError::PoolTimeout(_)) => Err("Template render failed: the worker had no memory free for it".into()),
        Err(JsSandboxError::Worker(reason)) => Err(format!("Template render failed: {reason}")),
        Err(other) => Err(format!("Template render failed: {other}")),
    }
}
