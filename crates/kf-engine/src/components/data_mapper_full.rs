//! Complete `core.data-mapper@6` implementation matching `runner/src/components/data-mapper/`:
//! - Top-level `configSchema` validation (required `mappings` array, enum validation)
//! - `TransformStep`: `{ kind: "builtin", op, args }`, `{ kind: "js", source }`, and legacy `{ op, args }`
//! - All 9 builtins (`TRIM`, `LOWERCASE`, `UPPERCASE`, `IF_BLANK`, `DEFAULT`, `PARSE_NUMBER`,
//!   `PARSE_DATE` with UTC token parsing + QuickJS `new Date` fallback, `FORMAT_DATE` single-pass
//!   UTC tokens, `REGEX_REPLACE` via QuickJS-in-wasmtime with `MEASURED_REPLACE` — B8)
//! - JS transforms via QuickJS-in-wasmtime (`crate::js_sandbox`)
//! - Dynamic fields (`template`, `js`, `llm`) with Kahn's cycle detection + DFS topo sort
//! - Nested scopes (`$.items[]`), `scopeToTargetArrayPath`, copy-on-write `jsonPathWrite` + array cap
//! - AI mode (`schemaTreeToJsonSchema`, `wholePayload` vs `assertBound` + `fillPrompt`, `llm.extract_json`)
//! - Target `SchemaTreeDTO` validation (`validateAgainstSchema`) honoring `errorMode`
//! - `MappingBudget` (`DATA_MAPPER_MAX_RECORDS`, `DATA_MAPPER_MAX_TOTAL_MS`, `breathe()`, `exclude()`)
//! - `MapperUnavailableError` (`retryable: true`) for sandbox saturation / worker failure / retryable LLM

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{Datelike, TimeZone, Timelike, Utc};
use regex::Regex as RustRegex;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::sync::watch;

use async_trait::async_trait;
use crate::components::data_mapper::{parse_data_path, DataPathStep};
use crate::hash::{format_js_number, format_js_string};
use crate::js_number::parse_js_array_index;
use crate::js_sandbox::{
    run_js_parse_date_with_budget, run_js_regex_replace_with_budget, run_js_transform_with_budget,
    JsSandboxError,
};
use crate::memory_budget::MemoryBudget;
use crate::raw_json::{RawJson, DEFAULT_MAX_DEPTH};
use crate::components::r2c_steps::{ConnectedModel, R2cStepContext, R2cStepError};
use crate::models::types::ModelMessage;
use crate::runtime_services::BudgetExceededError;

const MAX_ARRAY_INDEX: usize = 10_000;
const ARRAY_GROW_WINDOW: usize = 1_000;
const REGEX_PATTERN_MAX: usize = 500;
const REGEX_INPUT_MAX: usize = 1_000_000;
const REGEX_REPLACEMENT_MAX: usize = 10_000;
const REGEX_OUTPUT_MAX: usize = 10_000_000;
const REGEX_TIMEOUT_MS: u64 = 100;
const QUICK_REGEX_TIMEOUT_MS: u64 = 1000;
const MAX_HOLD_MS: u64 = 15;
const DEFAULT_MAX_TOTAL_MS: u64 = 30_000;

#[derive(Debug, Clone)]
pub struct DataMapperError {
    pub code: &'static str,
    pub message: String,
    pub retryable: bool,
    /// What the connected model or the budget said, as the other AI steps report it.
    pub model_error: Option<Box<R2cStepError>>,
}

impl From<R2cStepError> for DataMapperError {
    fn from(error: R2cStepError) -> Self {
        Self {
            code: if error.cancelled {
                "ENGINE_CANCELLED"
            } else if error.error_type == BudgetExceededError::ERROR_TYPE {
                "BUDGET_EXCEEDED"
            } else {
                "ENGINE_VERTEX_FAILED"
            },
            message: error.message.clone(),
            retryable: error.retryable,
            model_error: Some(Box::new(error)),
        }
    }
}

/// The language model that is connected to the mapper. It checks the budget and records what each answer costs.
const MISSING_MODEL: &str = "DataMapperComponent: an LLM input is required when mode is \"ai\" or any dynamic field uses kind \"llm\". Wire an LLM component to the \"Language Model\" handle.";

#[async_trait]
pub trait MappingModel: Send + Sync {
    async fn extract_json(&self, messages: &[ModelMessage], schema: &Value, temperature: Option<f64>) -> Result<Value, DataMapperError>;
}

impl DataMapperError {
    pub fn plain(msg: impl Into<String>) -> Self {
        Self {
            code: "ENGINE_VERTEX_FAILED",
            message: msg.into(),
            retryable: false,
            model_error: None,
        }
    }

    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self {
            code: "DATA_MAPPER_UNAVAILABLE",
            message: format!("Data Mapper: {}", msg.into()),
            retryable: true,
            model_error: None,
        }
    }

    pub fn cancelled() -> Self {
        Self {
            code: "ENGINE_CANCELLED",
            message: "Aborted".to_string(),
            retryable: false,
            model_error: None,
        }
    }

    pub fn time_budget(max_ms: u64) -> Self {
        Self {
            code: "MAPPING_TIME_EXCEEDED",
            message: format!("runMapping: exceeded the {max_ms}ms cumulative transform time budget."),
            retryable: false,
            model_error: None,
        }
    }

    pub fn is_non_data_error(&self) -> bool {
        self.retryable
            || matches!(
                self.code,
                "DATA_MAPPER_UNAVAILABLE" | "ENGINE_CANCELLED" | "MAPPING_TIME_EXCEEDED" | "BUDGET_EXCEEDED"
            )
    }
}

#[derive(Debug, Clone)]
pub enum FullTransformStep {
    Builtin { op: String, args: Option<Value> },
    Js { source: String },
}

#[derive(Debug, Clone)]
pub struct FullFieldMapping {
    pub scope: String,
    pub source_path: String,
    pub target_path: String,
    pub transforms: Vec<FullTransformStep>,
}

#[derive(Debug, Clone)]
pub enum TemplateToken {
    Literal(String),
    FieldRef(String),
}

#[derive(Debug, Clone)]
pub enum DynamicFieldKind {
    Template(Vec<TemplateToken>),
    Js { source: String },
    Llm {
        prompt: String,
        bindings: Vec<String>,
        temperature: Option<f64>,
    },
}

#[derive(Debug, Clone)]
pub struct FullDynamicField {
    pub name: String,
    pub scope: String,
    pub output_type: String,
    pub kind: DynamicFieldKind,
}

#[derive(Debug, Clone)]
pub enum AiBindings {
    WholePayload,
    Paths(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct FullAiConfig {
    pub prompt: String,
    pub bindings: AiBindings,
    pub temperature: Option<f64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind")]
pub enum SchemaTree {
    #[serde(rename = "object")]
    Object {
        fields: Map<String, Value>,
        #[serde(default)]
        optional: bool,
    },
    #[serde(rename = "array")]
    Array {
        element: Box<SchemaTree>,
        #[serde(default)]
        optional: bool,
    },
    #[serde(rename = "scalar")]
    Scalar {
        #[serde(rename = "scalarType")]
        scalar_type: String,
        #[serde(default)]
        optional: bool,
    },
}

impl SchemaTree {
    fn from_value(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        let optional = obj.get("optional").and_then(Value::as_bool).unwrap_or(false);
        match obj.get("kind").and_then(Value::as_str)? {
            "object" => Some(Self::Object {
                fields: obj.get("fields")?.as_object()?.clone(),
                optional,
            }),
            "array" => Some(Self::Array {
                element: Box::new(Self::from_value(obj.get("element")?)?),
                optional,
            }),
            "scalar" => Some(Self::Scalar {
                scalar_type: obj.get("scalarType")?.as_str()?.to_string(),
                optional,
            }),
            _ => None,
        }
    }

    fn optional(&self) -> bool {
        match self {
            Self::Object { optional, .. }
            | Self::Array { optional, .. }
            | Self::Scalar { optional, .. } => *optional,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FullDataMapperConfig {
    pub mode: String,
    pub mappings: Vec<FullFieldMapping>,
    pub dynamic_fields: Vec<FullDynamicField>,
    pub ai: Option<FullAiConfig>,
    pub target_inferred: Option<SchemaTree>,
    pub output_mode: String,
    pub error_mode: String,
    pub fallback_payload: Option<Value>,
}

/// Validates and parses `DataMapperConfigDTO` matching `data-mapper.component.ts` `configSchema`.
pub fn parse_full_config(val: &Value) -> Result<FullDataMapperConfig, DataMapperError> {
    let Some(obj) = val.as_object() else {
        return Err(DataMapperError::plain(
            "DataMapperComponent: inputs.config (DataMapperConfigDTO) is required",
        ));
    };

    let mode = match obj.get("mode") {
        None | Some(Value::Null) => "manual".to_string(),
        Some(Value::String(s)) if matches!(s.as_str(), "manual" | "ai") => s.clone(),
        Some(other) => {
            return Err(DataMapperError::plain(format!(
                "config.mode: Invalid option: expected one of \"manual\"|\"ai\", got {other}"
            )));
        }
    };

    let error_mode = match obj.get("errorMode") {
        None | Some(Value::Null) => "fail".to_string(),
        Some(Value::String(s)) if matches!(s.as_str(), "fail" | "emitEmpty" | "fallback") => {
            s.clone()
        }
        Some(other) => {
            return Err(DataMapperError::plain(format!(
                "config.errorMode: Invalid option: expected one of \"fail\"|\"emitEmpty\"|\"fallback\", got {other}"
            )));
        }
    };

    let output_mode = match obj.get("outputMode") {
        None | Some(Value::Null) => "single".to_string(),
        Some(Value::String(s)) if matches!(s.as_str(), "single" | "wrapInArray") => s.clone(),
        Some(other) => {
            return Err(DataMapperError::plain(format!(
                "config.outputMode: Invalid option: expected one of \"single\"|\"wrapInArray\", got {other}"
            )));
        }
    };

    if let Some(cm) = obj.get("cacheMode") {
        if !cm.is_null() {
            match cm.as_str() {
                Some("always") | Some("byHash") => {}
                _ => {
                    return Err(DataMapperError::plain(format!(
                        "config.cacheMode: Invalid option: expected one of \"always\"|\"byHash\", got {cm}"
                    )));
                }
            }
        }
    }

    let mappings_arr = obj
        .get("mappings")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            DataMapperError::plain("config.mappings: Invalid input: expected array, received undefined")
        })?;

    let mut mappings = Vec::with_capacity(mappings_arr.len());
    for m in mappings_arr {
        let mo = m.as_object().ok_or_else(|| {
            DataMapperError::plain("config.mappings entry must be an object")
        })?;
        let scope = mo
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("$")
            .to_string();
        let source_path = mo
            .get("sourcePath")
            .and_then(Value::as_str)
            .ok_or_else(|| DataMapperError::plain("mapping missing sourcePath"))?
            .to_string();
        let target_path = mo
            .get("targetPath")
            .and_then(Value::as_str)
            .ok_or_else(|| DataMapperError::plain("mapping missing targetPath"))?
            .to_string();
        let mut transforms = Vec::new();
        if let Some(t_arr) = mo.get("transforms").and_then(Value::as_array) {
            for t in t_arr {
                let to = t.as_object().ok_or_else(|| {
                    DataMapperError::plain("transform step must be an object")
                })?;
                match to.get("kind").and_then(Value::as_str) {
                    Some("js") => {
                        let source = to
                            .get("source")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                DataMapperError::plain("js transform: source must be a string")
                            })?
                            .to_string();
                        transforms.push(FullTransformStep::Js { source });
                    }
                    Some("builtin") | None => {
                        let op = to
                            .get("op")
                            .and_then(Value::as_str)
                            .ok_or_else(|| DataMapperError::plain("missing field `op`"))?
                            .to_string();
                        let args = to.get("args").cloned();
                        transforms.push(FullTransformStep::Builtin { op, args });
                    }
                    Some(other) => {
                        return Err(DataMapperError::plain(format!(
                            "runPipeline: unknown step kind \"{other}\""
                        )));
                    }
                }
            }
        }
        mappings.push(FullFieldMapping {
            scope,
            source_path,
            target_path,
            transforms,
        });
    }

    let mut dynamic_fields = Vec::new();
    if let Some(df_val) = obj.get("dynamicFields") {
        if !df_val.is_null() {
            let df_arr = df_val.as_array().ok_or_else(|| {
                DataMapperError::plain("config.dynamicFields: expected array")
            })?;
            for d in df_arr {
                let do_ = d.as_object().ok_or_else(|| {
                    DataMapperError::plain("dynamic field must be an object")
                })?;
                let name = do_
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| DataMapperError::plain("dynamic field missing name"))?
                    .to_string();
                let scope = do_
                    .get("scope")
                    .and_then(Value::as_str)
                    .unwrap_or("$")
                    .to_string();
                let output_type = do_
                    .get("outputType")
                    .and_then(Value::as_str)
                    .unwrap_or("string")
                    .to_string();
                let kind_str = do_.get("kind").and_then(Value::as_str).unwrap_or("");
                let kind = match kind_str {
                    "template" => {
                        let tpl_obj = do_.get("template").and_then(Value::as_object).ok_or_else(|| {
                            DataMapperError::plain(format!(
                                "Dynamic field \"{name}\" is kind=template but has no template config"
                            ))
                        })?;
                        let mut tokens = Vec::new();
                        if let Some(arr) = tpl_obj.get("tokens").and_then(Value::as_array) {
                            for tok in arr {
                                let tk = tok.as_object().ok_or_else(|| {
                                    DataMapperError::plain("template token must be an object")
                                })?;
                                match tk.get("kind").and_then(Value::as_str) {
                                    Some("literal") => {
                                        let v = tk
                                            .get("value")
                                            .and_then(Value::as_str)
                                            .unwrap_or("")
                                            .to_string();
                                        tokens.push(TemplateToken::Literal(v));
                                    }
                                    Some("fieldRef") => {
                                        let p = tk
                                            .get("path")
                                            .and_then(Value::as_str)
                                            .unwrap_or("")
                                            .to_string();
                                        tokens.push(TemplateToken::FieldRef(p));
                                    }
                                    other => {
                                        return Err(DataMapperError::plain(format!(
                                            "unknown template token kind: {other:?}"
                                        )));
                                    }
                                }
                            }
                        }
                        DynamicFieldKind::Template(tokens)
                    }
                    "js" => {
                        let js_obj = do_.get("js").and_then(Value::as_object).ok_or_else(|| {
                            DataMapperError::plain(format!(
                                "Dynamic field \"{name}\" is kind=js but has no js config"
                            ))
                        })?;
                        let source = js_obj
                            .get("source")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        DynamicFieldKind::Js { source }
                    }
                    "llm" => {
                        let llm_obj = do_.get("llm").and_then(Value::as_object).ok_or_else(|| {
                            DataMapperError::plain(format!(
                                "Dynamic field \"{name}\" is kind=llm but has no llm config"
                            ))
                        })?;
                        let prompt = llm_obj
                            .get("prompt")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let bindings = llm_obj
                            .get("bindings")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let temperature = llm_obj.get("temperature").and_then(Value::as_f64);
                        DynamicFieldKind::Llm {
                            prompt,
                            bindings,
                            temperature,
                        }
                    }
                    other => {
                        return Err(DataMapperError::plain(format!(
                            "Unknown dynamic field kind: {other}"
                        )));
                    }
                };
                dynamic_fields.push(FullDynamicField {
                    name,
                    scope,
                    output_type,
                    kind,
                });
            }
        }
    }

    let ai = if let Some(ai_val) = obj.get("ai").and_then(Value::as_object) {
        let prompt = ai_val
            .get("prompt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let bindings = match ai_val.get("bindings") {
            Some(Value::String(s)) if s == "wholePayload" => AiBindings::WholePayload,
            Some(Value::Array(arr)) => AiBindings::Paths(
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
            ),
            _ => AiBindings::WholePayload,
        };
        let temperature = ai_val.get("temperature").and_then(Value::as_f64);
        Some(FullAiConfig {
            prompt,
            bindings,
            temperature,
        })
    } else {
        None
    };

    let target_inferred = obj
        .get("target")
        .and_then(|t| t.get("inferred"))
        .and_then(SchemaTree::from_value);

    let fallback_payload = obj.get("fallbackPayload").cloned();

    Ok(FullDataMapperConfig {
        mode,
        mappings,
        dynamic_fields,
        ai,
        target_inferred,
        output_mode,
        error_mode,
        fallback_payload,
    })
}

/// True when the config can run on the zero-`serde_json::Value` `RawJson` fast-path.
pub fn can_use_fast_path(cfg: &FullDataMapperConfig) -> bool {
    if cfg.mode != "manual" || !cfg.dynamic_fields.is_empty() || cfg.target_inferred.is_some() {
        return false;
    }
    cfg.mappings.iter().all(|m| {
        m.scope == "$"
            && m.transforms.iter().all(|t| match t {
                FullTransformStep::Js { .. } => false,
                FullTransformStep::Builtin { op, .. } => {
                    !matches!(
                        op.to_ascii_uppercase().as_str(),
                        "REGEX_REPLACE" | "PARSE_DATE" | "FORMAT_DATE"
                    )
                }
            })
    })
}

// ---------------------------------------------------------------------------
// MappingBudget (matching aggregateBounds.ts)
// ---------------------------------------------------------------------------

struct MappingBudget {
    spent: Duration,
    counting_since: Instant,
    last_yield: Instant,
    max_total: Duration,
    cancel_rx: Option<watch::Receiver<bool>>,
    memory_budget: Option<(Arc<MemoryBudget>, u64)>,
}

impl MappingBudget {
    fn new(
        cancel_rx: Option<watch::Receiver<bool>>,
        memory_budget: Option<(Arc<MemoryBudget>, u64)>,
    ) -> Self {
        let max_ms = std::env::var("DATA_MAPPER_MAX_TOTAL_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_MAX_TOTAL_MS);
        let now = Instant::now();
        Self {
            spent: Duration::ZERO,
            counting_since: now,
            last_yield: now,
            max_total: Duration::from_millis(max_ms),
            cancel_rx,
            memory_budget,
        }
    }

    fn is_aborted(&self) -> bool {
        self.cancel_rx.as_ref().is_some_and(|r| *r.borrow())
    }

    fn check(&self) -> Result<(), DataMapperError> {
        if self.is_aborted() {
            return Err(DataMapperError::cancelled());
        }
        let elapsed = self.spent + self.counting_since.elapsed();
        if elapsed > self.max_total {
            return Err(DataMapperError::time_budget(self.max_total.as_millis() as u64));
        }
        Ok(())
    }

    async fn breathe(&mut self) -> Result<(), DataMapperError> {
        if self.last_yield.elapsed() < Duration::from_millis(MAX_HOLD_MS) {
            return Ok(());
        }
        self.spent += self.counting_since.elapsed();
        tokio::task::yield_now().await;
        let now = Instant::now();
        self.counting_since = now;
        self.last_yield = now;
        self.check()
    }

    async fn exclude<T, F: std::future::Future<Output = T>>(&mut self, fut: F) -> T {
        self.spent += self.counting_since.elapsed();
        let res = fut.await;
        let now = Instant::now();
        self.counting_since = now;
        self.last_yield = now;
        res
    }
}

// ---------------------------------------------------------------------------
// JSON values supporting `undefined` distinctly from `null`
// ---------------------------------------------------------------------------

fn is_forbidden(seg: &str) -> bool {
    matches!(seg, "__proto__" | "constructor" | "prototype")
}

fn json_path_read<'a>(value: Option<&'a Value>, path: &str) -> Result<Option<&'a Value>, DataMapperError> {
    let segs = parse_data_path(path).map_err(DataMapperError::plain)?;
    let Some(mut cur) = value else {
        return Ok(None);
    };
    for seg in segs {
        match seg {
            DataPathStep::Prop(name) => {
                if is_forbidden(&name) {
                    return Ok(None);
                }
                match cur {
                    Value::Object(map) => match map.get(&name) {
                        Some(next) => cur = next,
                        None => return Ok(None),
                    },
                    _ => return Ok(None),
                }
            }
            DataPathStep::Index(idx) => match cur {
                Value::Array(arr) => match arr.get(idx) {
                    Some(next) => cur = next,
                    None => return Ok(None),
                },
                _ => return Ok(None),
            },
        }
    }
    Ok(Some(cur))
}

#[derive(Clone)]
enum JVal {
    Undef,
    Json(Value),
    Obj(Vec<(String, JVal)>),
    Arr(Vec<JVal>),
}

impl JVal {
    fn from_value(v: Value) -> Self {
        Self::Json(v)
    }

    fn into_json_for_prop(self) -> Option<Value> {
        match self {
            Self::Undef => None,
            Self::Json(v) => Some(v),
            Self::Obj(entries) => {
                let mut m = Map::new();
                for (k, v) in entries {
                    if let Some(jv) = v.into_json_for_prop() {
                        m.insert(k, jv);
                    }
                }
                Some(Value::Object(m))
            }
            Self::Arr(arr) => Some(Value::Array(
                arr.into_iter()
                    .map(|el| el.into_json_for_prop().unwrap_or(Value::Null))
                    .collect(),
            )),
        }
    }

    fn into_value(self) -> Value {
        self.into_json_for_prop().unwrap_or(Value::Null)
    }

    /// Opens an object or a list for writing, one level.
    fn open(&mut self) {
        match self {
            Self::Json(Value::Object(m)) => *self = Self::Obj(std::mem::take(m).into_iter().map(|(k, v)| (k, Self::Json(v))).collect()),
            Self::Json(Value::Array(a)) => *self = Self::Arr(std::mem::take(a).into_iter().map(Self::Json).collect()),
            _ => {}
        }
    }

    /// `jsonPathWrite`. What an earlier mapping put in the way is not written over: below a text, a number or `null` nothing
    /// can be written. A name below a list is lost, as it is in Node when the list becomes JSON.
    fn set_path(&mut self, path: &str, segs: &[DataPathStep], val: JVal) -> Result<(), DataMapperError> {
        let Some((first, rest)) = segs.split_first() else {
            return Err(DataMapperError::plain("jsonPath: cannot write to root path '$'"));
        };
        let Some((place, is_new)) = self.place(path, first)? else { return Ok(()) };
        let Some(next) = rest.first() else {
            *place = val;
            return Ok(());
        };
        if is_new {
            *place = if matches!(next, DataPathStep::Index(_)) { Self::Arr(Vec::new()) } else { Self::Obj(Vec::new()) };
        }
        place.set_path(path, rest, val)
    }

    /// The place for one step of a path, and whether nothing is there yet. `None`: what is written there is lost.
    fn place(&mut self, path: &str, step: &DataPathStep) -> Result<Option<(&mut Self, bool)>, DataMapperError> {
        let refuse = |holds: &str| {
            Err(DataMapperError::plain(format!(
                "jsonPath: cannot write '{path}', because another mapping put {holds} where this path needs an object or a list"
            )))
        };
        let check_growth = |idx: usize, length: usize| {
            if idx > MAX_ARRAY_INDEX || idx > length + ARRAY_GROW_WINDOW {
                return Err(DataMapperError::plain(format!(
                    "jsonPath: array index {idx} in path '{path}' exceeds the allowed bound (hard max {MAX_ARRAY_INDEX}, or current length {length} + grow window {ARRAY_GROW_WINDOW}) — refusing to grow the array to prevent unbounded memory allocation"
                )));
            }
            Ok(())
        };
        self.open();
        // `['0']` on a list is its first item.
        let item = match (&*self, step) {
            (Self::Arr(_), DataPathStep::Prop(name)) => name.parse::<u32>().ok().filter(|idx| idx.to_string() == *name),
            _ => None,
        };
        if let (Self::Arr(items), Some(idx)) = (&*self, item) {
            let is_new = idx as usize >= items.len();
            return Ok(self.place(path, &DataPathStep::Index(idx as usize))?.map(|(place, _)| (place, is_new)));
        }
        match (self, step) {
            (Self::Obj(entries), step) => {
                let key = match step {
                    DataPathStep::Prop(key) => key.clone(),
                    DataPathStep::Index(idx) => {
                        // Node takes the field `length` of the object for the length of a list.
                        let length = entries.iter().find(|(key, _)| key == "length").map(|(_, value)| value.clone().into_value());
                        let length = length.as_ref().and_then(Value::as_f64);
                        check_growth(*idx, length.map_or(MAX_ARRAY_INDEX, |length| length.max(0.0) as usize))?;
                        if let Some(length) = length {
                            if length <= *idx as f64 {
                                return refuse("an object with a field \"length\"");
                            }
                        }
                        idx.to_string()
                    }
                };
                let at = entries.iter().position(|(existing, _)| *existing == key);
                let is_new = match at {
                    Some(at) => matches!(step, DataPathStep::Index(_)) && matches!(entries[at].1, Self::Undef),
                    None => {
                        entries.push((key, Self::Undef));
                        true
                    }
                };
                let at = at.unwrap_or(entries.len() - 1);
                Ok(Some((&mut entries[at].1, is_new)))
            }
            (Self::Arr(items), DataPathStep::Index(idx)) => {
                check_growth(*idx, items.len())?;
                while items.len() <= *idx {
                    items.push(Self::Undef);
                }
                let is_new = matches!(items[*idx], Self::Undef);
                Ok(Some((&mut items[*idx], is_new)))
            }
            (Self::Arr(_), DataPathStep::Prop(name)) if name == "length" => refuse("a list, whose length cannot be written,"),
            (Self::Arr(_), DataPathStep::Prop(_)) => Ok(None),
            (Self::Undef | Self::Json(Value::Null), _) => refuse("an empty value"),
            (Self::Json(Value::String(_)), _) => refuse("a text"),
            (Self::Json(Value::Number(_)), _) => refuse("a number"),
            (Self::Json(_), _) => refuse("true or false"),
        }
    }
}

/// Serialize a `serde_json::Value` in exact JS key order (array indices ascending, then insertion order).
pub fn write_value_js_json(val: &Value, out: &mut String) {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if f.is_finite() {
                    out.push_str(&format_js_number(f));
                } else {
                    out.push_str("null");
                }
            } else {
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => out.push_str(&format_js_string(s)),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value_js_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut idx_keys: Vec<(u32, &str, &Value)> = Vec::new();
            let mut other_keys: Vec<(&str, &Value)> = Vec::new();
            for (k, v) in map {
                if let Some(n) = parse_js_array_index(k) {
                    idx_keys.push((n, k.as_str(), v));
                } else {
                    other_keys.push((k.as_str(), v));
                }
            }
            idx_keys.sort_by_key(|(n, _, _)| *n);
            out.push('{');
            let mut first = true;
            for (_, k, v) in idx_keys {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str(&format_js_string(k));
                out.push(':');
                write_value_js_json(v, out);
            }
            for (k, v) in other_keys {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str(&format_js_string(k));
                out.push(':');
                write_value_js_json(v, out);
            }
            out.push('}');
        }
    }
}

fn to_string_safe(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n
            .as_f64()
            .map(format_js_number)
            .unwrap_or_else(|| n.to_string()),
        Some(Value::Bool(b)) => if *b { "true" } else { "false" }.to_string(),
        Some(other) => {
            let mut s = String::new();
            write_value_js_json(other, &mut s);
            s
        }
    }
}

fn stringify_binding(val: Option<&Value>) -> String {
    to_string_safe(val)
}

fn is_js_ws(c: char) -> bool {
    crate::input_schema::is_js_whitespace(c)
}

fn parse_js_number_str(raw: &str) -> Option<f64> {
    if crate::input_schema::js_trim(raw).is_empty() {
        return None;
    }
    crate::js_number::js_string_to_number(raw)
}

// ---------------------------------------------------------------------------
// Date formatting & parsing (exact match of builtins.ts)
// ---------------------------------------------------------------------------

fn format_date_utc(dt: chrono::DateTime<Utc>, fmt: &str) -> String {
    let tokens: [(&str, String); 6] = [
        ("YYYY", dt.year().to_string()),
        ("MM", format!("{:02}", dt.month())),
        ("DD", format!("{:02}", dt.day())),
        ("HH", format!("{:02}", dt.hour())),
        ("mm", format!("{:02}", dt.minute())),
        ("ss", format!("{:02}", dt.second())),
    ];
    let mut out = String::with_capacity(fmt.len() + 4);
    let mut i = 0;
    'outer: while i < fmt.len() {
        let rest = &fmt[i..];
        for (tok, val) in &tokens {
            if rest.starts_with(tok) {
                out.push_str(val);
                i += tok.len();
                continue 'outer;
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_date_with_format(text: &str, fmt: &str) -> Result<chrono::DateTime<Utc>, DataMapperError> {
    let mut year: i32 = -1;
    let mut month: u32 = 1;
    let mut day: u32 = 1;
    let mut hour: u32 = 0;
    let mut minute: u32 = 0;
    let mut second: u32 = 0;
    let fail = || {
        let shown: String = text.chars().take(100).collect();
        DataMapperError::plain(format!(
            "PARSE_DATE: \"{shown}\" is not a date in the format {fmt}"
        ))
    };

    let input = text.trim_matches(is_js_ws);
    let fmt_t = fmt.trim_matches(is_js_ws);
    let mut fi = 0usize;
    let mut ii = 0usize;
    while fi < fmt_t.len() {
        let frest = &fmt_t[fi..];
        if let Some((tok, width)) = [
            ("YYYY", 4usize),
            ("MM", 2),
            ("DD", 2),
            ("HH", 2),
            ("mm", 2),
            ("ss", 2),
        ]
        .into_iter()
        .find(|(t, _)| frest.starts_with(t))
        {
            let slice = input.get(ii..ii + width).ok_or_else(fail)?;
            if slice.len() != width || !slice.bytes().all(|b| b.is_ascii_digit()) {
                return Err(fail());
            }
            let num: u32 = slice.parse().map_err(|_| fail())?;
            match tok {
                "YYYY" => year = num as i32,
                "MM" => month = num,
                "DD" => day = num,
                "HH" => hour = num,
                "mm" => minute = num,
                "ss" => second = num,
                _ => unreachable!(),
            }
            fi += width;
            ii += width;
        } else {
            let fch = frest.chars().next().unwrap();
            let ich = input.get(ii..).and_then(|s| s.chars().next()).ok_or_else(fail)?;
            if fch != ich {
                return Err(fail());
            }
            fi += fch.len_utf8();
            ii += ich.len_utf8();
        }
    }
    if year == -1 {
        return Err(DataMapperError::plain(format!(
            "PARSE_DATE: args.format \"{fmt}\" has no YYYY. It knows YYYY, MM, DD, HH, mm and ss."
        )));
    }
    if ii != input.len() {
        return Err(fail());
    }
    // Reject calendar rollovers (e.g. Feb 31 -> Mar 3).
    Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
        .single()
        .ok_or_else(fail)
}

async fn parse_js_date_to_utc(
    text: &str,
    cancel_rx: Option<watch::Receiver<bool>>,
    memory_budget: Option<(Arc<MemoryBudget>, u64)>,
) -> Result<chrono::DateTime<Utc>, DataMapperError> {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(text) {
        return Ok(dt.with_timezone(&Utc));
    }
    let iso = run_js_parse_date_with_budget(text, cancel_rx, memory_budget)
        .await
        .map_err(|e| DataMapperError::plain(e.to_string()))?;
    chrono::DateTime::parse_from_rfc3339(&iso)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|_| DataMapperError::plain(format!("invalid date: {text}")))
}

// ---------------------------------------------------------------------------
// REGEX_REPLACE expansion estimate (exact match of builtins.ts)
// ---------------------------------------------------------------------------

fn estimate_replacement_expansion(replacement: &str) -> (usize, usize) {
    let rb = replacement.as_bytes();
    let mut literal_chars = 0usize;
    let mut expansion_tokens = 0usize;
    let mut i = 0usize;
    while i < rb.len() {
        if rb[i] != b'$' || i + 1 >= rb.len() {
            literal_chars += 1;
            let ch = replacement[i..].chars().next().unwrap();
            i += ch.len_utf8();
            continue;
        }
        match rb[i + 1] {
            b'$' => {
                literal_chars += 1;
                i += 2;
            }
            b'&' | b'`' | b'\'' => {
                expansion_tokens += 1;
                i += 2;
            }
            b'<' => {
                expansion_tokens += 1;
                literal_chars += 2;
                i += 2;
            }
            b'0'..=b'9' => {
                expansion_tokens += 1;
                let two_digits = i + 2 < rb.len() && rb[i + 2].is_ascii_digit();
                if two_digits {
                    literal_chars += 1;
                    i += 3;
                } else {
                    i += 2;
                }
            }
            _ => {
                literal_chars += 1;
                i += 1;
            }
        }
    }
    (literal_chars, expansion_tokens)
}

fn is_quick_regex(pattern: &str, flags: &str, input_len: usize) -> bool {
    if input_len > 100_000 {
        return false;
    }
    if flags.contains('u') {
        return false;
    }
    // Simple conservative check matching Node's regexCost.ts fast-path: reject nested quantifiers.
    !pattern.contains(")+") && !pattern.contains(")*") && !pattern.contains("){")
}

// ---------------------------------------------------------------------------
// Transform pipeline (matching pipeline.ts + builtins.ts + jsTransform.ts)
// ---------------------------------------------------------------------------

fn map_sandbox_err(err: JsSandboxError) -> DataMapperError {
    match err {
        JsSandboxError::Aborted => DataMapperError::cancelled(),
        e if e.is_unavailable() => DataMapperError::unavailable(e.to_string()),
        other => DataMapperError::plain(other.to_string()),
    }
}

async fn apply_builtin(
    op: &str,
    value: Option<Value>,
    args: Option<&Value>,
    budget: &mut MappingBudget,
) -> Result<Option<Value>, DataMapperError> {
    let args_obj = args.and_then(Value::as_object);
    match op {
        "TRIM" => {
            let s = to_string_safe(value.as_ref());
            Ok(Some(Value::String(s.trim_matches(is_js_ws).to_string())))
        }
        "LOWERCASE" => Ok(Some(Value::String(
            to_string_safe(value.as_ref()).to_lowercase(),
        ))),
        "UPPERCASE" => Ok(Some(Value::String(
            to_string_safe(value.as_ref()).to_uppercase(),
        ))),
        "IF_BLANK" => {
            let r = args_obj
                .and_then(|a| a.get("replacement"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    DataMapperError::plain("IF_BLANK requires args.replacement: string")
                })?;
            let is_blank = matches!(value, None | Some(Value::Null))
                || matches!(value.as_ref(), Some(Value::String(s)) if s.is_empty());
            if is_blank {
                Ok(Some(Value::String(r.to_string())))
            } else {
                Ok(value)
            }
        }
        "DEFAULT" => {
            let default_val = args_obj
                .and_then(|a| a.get("value"))
                .ok_or_else(|| DataMapperError::plain("DEFAULT requires args.value"))?;
            if value.is_none() {
                Ok(Some(default_val.clone()))
            } else {
                Ok(value)
            }
        }
        "PARSE_NUMBER" => match value {
            None | Some(Value::Null) | Some(Value::Object(_)) | Some(Value::Array(_)) => {
                let label = to_string_safe(value.as_ref());
                let shown = if label.is_empty() { "empty" } else { &label };
                Err(DataMapperError::plain(format!(
                    "PARSE_NUMBER: not a number — {shown}"
                )))
            }
            Some(Value::Number(n)) => Ok(Some(Value::Number(n))),
            Some(Value::Bool(b)) => Ok(Some(json!(if b { 1 } else { 0 }))),
            Some(Value::String(s)) => match parse_js_number_str(&s) {
                Some(n) if n.is_finite() => {
                    let v = serde_json::Number::from_f64(n)
                        .map(Value::Number)
                        .unwrap_or(Value::Null);
                    Ok(Some(v))
                }
                Some(_) => Err(DataMapperError::plain(format!(
                    "PARSE_NUMBER: not a number — {s}"
                ))),
                None => {
                    let shown = if s.is_empty() { "empty" } else { &s };
                    Err(DataMapperError::plain(format!(
                        "PARSE_NUMBER: not a number — {shown}"
                    )))
                }
            },
        },
        "PARSE_DATE" => {
            let fmt = args_obj.and_then(|a| a.get("format")).and_then(Value::as_str);
            let text = to_string_safe(value.as_ref());
            if let Some(f) = fmt {
                if !f.trim_matches(is_js_ws).is_empty() {
                    let dt = parse_date_with_format(&text, f)?;
                    return Ok(Some(Value::String(
                        dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    )));
                }
            }
            let dt = parse_js_date_to_utc(&text, budget.cancel_rx.clone(), budget.memory_budget.clone())
                .await
                .map_err(|_| {
                    DataMapperError::plain(format!("PARSE_DATE: invalid date — {text}"))
                })?;
            Ok(Some(Value::String(
                dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            )))
        }
        "FORMAT_DATE" => {
            let fmt = args_obj
                .and_then(|a| a.get("format"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    DataMapperError::plain("FORMAT_DATE requires args.format: string")
                })?;
            let text = to_string_safe(value.as_ref());
            let dt = parse_js_date_to_utc(&text, budget.cancel_rx.clone(), budget.memory_budget.clone())
                .await
                .map_err(|_| {
                    DataMapperError::plain(format!("FORMAT_DATE: invalid date — {text}"))
                })?;
            Ok(Some(Value::String(format_date_utc(dt, fmt))))
        }
        "REGEX_REPLACE" => {
            let pattern = args_obj
                .and_then(|a| a.get("pattern"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    DataMapperError::plain("REGEX_REPLACE requires args.pattern: string")
                })?;
            let replacement = args_obj
                .and_then(|a| a.get("replacement"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    DataMapperError::plain("REGEX_REPLACE requires args.replacement: string")
                })?;
            let flags = args_obj
                .and_then(|a| a.get("flags"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if pattern.len() > REGEX_PATTERN_MAX {
                return Err(DataMapperError::plain(format!(
                    "REGEX_REPLACE: pattern exceeds {REGEX_PATTERN_MAX} chars"
                )));
            }
            if !flags
                .bytes()
                .all(|b| matches!(b, b'g' | b'i' | b'm' | b's' | b'u' | b'y'))
            {
                return Err(DataMapperError::plain(format!(
                    "REGEX_REPLACE: invalid flags '{flags}' (allowed: g,i,m,s,u,y)"
                )));
            }
            let input = to_string_safe(value.as_ref());
            let input_utf16_len = input.encode_utf16().count();
            if input_utf16_len > REGEX_INPUT_MAX {
                return Err(DataMapperError::plain(format!(
                    "REGEX_REPLACE: input exceeds {REGEX_INPUT_MAX} chars"
                )));
            }
            if replacement.encode_utf16().count() > REGEX_REPLACEMENT_MAX {
                return Err(DataMapperError::plain(format!(
                    "REGEX_REPLACE: replacement exceeds {REGEX_REPLACEMENT_MAX} chars"
                )));
            }
            let is_global = flags.contains('g');
            let max_matches = if is_global { input_utf16_len + 1 } else { 1 };
            let (lit, exp) = estimate_replacement_expansion(replacement);
            let worst_per_match = lit.saturating_add(exp.saturating_mul(input_utf16_len));
            let worst_case = input_utf16_len.saturating_add(max_matches.saturating_mul(worst_per_match));
            let measure = worst_case > REGEX_OUTPUT_MAX;

            let mut limit = REGEX_TIMEOUT_MS;
            let first = run_js_regex_replace_with_budget(
                &input,
                pattern,
                flags,
                replacement,
                measure,
                limit,
                REGEX_OUTPUT_MAX,
                budget.cancel_rx.clone(),
                budget.memory_budget.clone(),
            )
            .await;
            let res = match first {
                Err(JsSandboxError::Timeout(_)) if is_quick_regex(pattern, flags, input_utf16_len) => {
                    limit = QUICK_REGEX_TIMEOUT_MS;
                    run_js_regex_replace_with_budget(
                        &input,
                        pattern,
                        flags,
                        replacement,
                        measure,
                        limit,
                        REGEX_OUTPUT_MAX,
                        budget.cancel_rx.clone(),
                        budget.memory_budget.clone(),
                    )
                    .await
                }
                other => other,
            };
            match res {
                Ok(Some(s)) => {
                    if s.encode_utf16().count() > REGEX_OUTPUT_MAX {
                        return Err(DataMapperError::plain(format!(
                            "REGEX_REPLACE: produced output exceeds {REGEX_OUTPUT_MAX} bytes"
                        )));
                    }
                    Ok(Some(Value::String(s)))
                }
                Ok(None) => Err(DataMapperError::plain(format!(
                    "REGEX_REPLACE: replacement expansion would exceed {REGEX_OUTPUT_MAX} bytes of output (reduce replacement length / backreferences or input size)"
                ))),
                Err(JsSandboxError::Timeout(_)) => Err(DataMapperError::plain(format!(
                    "REGEX_REPLACE: stopped at the time limit of {limit} ms. Use a simpler pattern or a shorter text."
                ))),
                Err(JsSandboxError::Aborted) => Err(DataMapperError::cancelled()),
                Err(e) if e.is_unavailable() => Err(DataMapperError::unavailable(e.to_string())),
                Err(e) => Err(DataMapperError::plain(format!(
                    "REGEX_REPLACE: invalid pattern '{pattern}': {e}"
                ))),
            }
        }
        other => Err(DataMapperError::plain(format!(
            "applyBuiltin: unhandled op {other}"
        ))),
    }
}

async fn run_pipeline(
    steps: &[FullTransformStep],
    initial: Option<Value>,
    record_source: &Value,
    budget: &mut MappingBudget,
) -> Result<Option<Value>, DataMapperError> {
    let mut cur = initial;
    for (i, step) in steps.iter().enumerate() {
        if i > 0 {
            budget.breathe().await?;
        }
        let (tag, res) = match step {
            FullTransformStep::Builtin { op, args } => {
                (op.as_str(), apply_builtin(op, cur, args.as_ref(), budget).await)
            }
            FullTransformStep::Js { source } => (
                "JS",
                run_js_transform_with_budget(
                    source,
                    cur.as_ref(),
                    Some(record_source),
                    Some(100),
                    Some(8),
                    budget.cancel_rx.clone(),
                    budget.memory_budget.clone(),
                )
                .await
                .map_err(map_sandbox_err),
            ),
        };
        match res {
            Ok(next) => cur = next,
            Err(err) if err.is_non_data_error() => return Err(err),
            Err(err) => {
                return Err(DataMapperError::plain(format!(
                    "runPipeline: step {} ({tag}) failed: {}",
                    i + 1,
                    err.message
                )));
            }
        }
    }
    Ok(cur)
}

// ---------------------------------------------------------------------------
// Placeholders (matching placeholders.ts)
// ---------------------------------------------------------------------------

fn placeholder_re() -> &'static RustRegex {
    static RE: std::sync::OnceLock<RustRegex> = std::sync::OnceLock::new();
    RE.get_or_init(|| RustRegex::new(r"\{\{([^{}]*)\}\}").expect("placeholder regex"))
}

fn placeholder_paths(prompt: &str) -> Vec<String> {
    placeholder_re()
        .captures_iter(prompt)
        .filter_map(|c| {
            let p = c.get(1)?.as_str().trim();
            p.starts_with('$').then(|| p.to_string())
        })
        .collect()
}

fn assert_bound(prompt: &str, bindings: &[String]) -> Result<(), DataMapperError> {
    if bindings.is_empty() {
        return Ok(());
    }
    let unbound: Vec<String> = placeholder_paths(prompt)
        .into_iter()
        .filter(|p| !bindings.iter().any(|b| b == p))
        .map(|p| format!("{{{{{p}}}}}"))
        .collect();
    if !unbound.is_empty() {
        return Err(DataMapperError::plain(format!(
            "The prompt uses {}, which its field selection does not include.",
            unbound.join(", ")
        )));
    }
    Ok(())
}

fn fill_prompt<F>(
    prompt: &str,
    bindings: &[String],
    mut read: F,
) -> Result<String, DataMapperError>
where
    F: FnMut(&str) -> Result<Option<Value>, DataMapperError>,
{
    assert_bound(prompt, bindings)?;
    let mut out = String::with_capacity(prompt.len());
    let mut last = 0usize;
    for cap in placeholder_re().captures_iter(prompt) {
        let m = cap.get(0).unwrap();
        let inner = cap.get(1).unwrap().as_str().trim();
        out.push_str(&prompt[last..m.start()]);
        if inner.starts_with('$') {
            let val = read(inner)?;
            out.push_str(&stringify_binding(val.as_ref()));
        } else {
            out.push_str(m.as_str());
        }
        last = m.end();
    }
    out.push_str(&prompt[last..]);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Dynamic fields (matching dynamicFields.ts)
// ---------------------------------------------------------------------------

fn dynamic_ref_re() -> &'static RustRegex {
    static RE: std::sync::OnceLock<RustRegex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        RustRegex::new(r"\$dynamic\.([A-Za-z_$][A-Za-z0-9_$]*)").expect("dynamic ref regex")
    })
}

fn extract_deps(field: &FullDynamicField) -> HashSet<String> {
    let mut deps = HashSet::new();
    match &field.kind {
        DynamicFieldKind::Template(tokens) => {
            for t in tokens {
                if let TemplateToken::FieldRef(p) = t {
                    if let Some(rest) = p.strip_prefix("$dynamic.") {
                        if let Some(name) = rest.split('.').next() {
                            if !name.is_empty() {
                                deps.insert(name.to_string());
                            }
                        }
                    }
                }
            }
        }
        DynamicFieldKind::Js { source } => {
            for c in dynamic_ref_re().captures_iter(source) {
                if let Some(m) = c.get(1) {
                    deps.insert(m.as_str().to_string());
                }
            }
        }
        DynamicFieldKind::Llm { prompt, bindings, .. } => {
            for b in bindings.iter().chain(placeholder_paths(prompt).iter()) {
                if let Some(rest) = b.strip_prefix("$dynamic.") {
                    if let Some(name) = rest.split('.').next() {
                        if !name.is_empty() {
                            deps.insert(name.to_string());
                        }
                    }
                }
            }
        }
    }
    deps
}

fn topo_sort_dynamic_fields(fields: &[FullDynamicField]) -> Result<Vec<&FullDynamicField>, DataMapperError> {
    let by_name: HashMap<&str, &FullDynamicField> = fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let mut in_deg: HashMap<&str, usize> = fields.iter().map(|f| (f.name.as_str(), 0)).collect();
    let mut adj: HashMap<&str, Vec<&str>> = fields.iter().map(|f| (f.name.as_str(), Vec::new())).collect();

    for f in fields {
        for dep in extract_deps(f) {
            if let Some((dep_key, _)) = by_name.get_key_value(dep.as_str()) {
                *in_deg.entry(f.name.as_str()).or_default() += 1;
                adj.entry(*dep_key).or_default().push(f.name.as_str());
            }
        }
    }

    let mut q: VecDeque<&str> = fields
        .iter()
        .map(|f| f.name.as_str())
        .filter(|n| in_deg.get(n).copied().unwrap_or(0) == 0)
        .collect();
    let mut sorted = 0usize;
    while let Some(node) = q.pop_front() {
        sorted += 1;
        if let Some(nexts) = adj.get(node) {
            for &dep in nexts {
                if let Some(d) = in_deg.get_mut(dep) {
                    *d -= 1;
                    if *d == 0 {
                        q.push_back(dep);
                    }
                }
            }
        }
    }
    if sorted != fields.len() {
        let cycle: Vec<&str> = fields
            .iter()
            .map(|f| f.name.as_str())
            .filter(|n| in_deg.get(n).copied().unwrap_or(0) > 0)
            .collect();
        return Err(DataMapperError::plain(format!(
            "Dynamic fields contain a cycle among: {}",
            cycle.join(", ")
        )));
    }

    let mut visited = HashSet::new();
    let mut order = Vec::with_capacity(fields.len());
    fn visit<'a>(
        name: &'a str,
        by_name: &HashMap<&'a str, &'a FullDynamicField>,
        visited: &mut HashSet<&'a str>,
        order: &mut Vec<&'a FullDynamicField>,
    ) {
        if !visited.insert(name) {
            return;
        }
        let Some(&field) = by_name.get(name) else {
            return;
        };
        for dep in extract_deps(field) {
            if let Some((dk, _)) = by_name.get_key_value(dep.as_str()) {
                visit(dk, by_name, visited, order);
            }
        }
        order.push(field);
    }
    for f in fields {
        visit(f.name.as_str(), &by_name, &mut visited, &mut order);
    }
    Ok(order)
}

async fn evaluate_dynamic_fields(
    fields: &[FullDynamicField],
    record: &Value,
    error_mode: &str,
    model: Option<&dyn MappingModel>,
    budget: &mut MappingBudget,
) -> Result<(bool, Map<String, Value>), DataMapperError> {
    let scope_fields: Vec<FullDynamicField> = fields
        .iter()
        .filter(|f| f.scope == "$")
        .cloned()
        .collect();
    let sorted = topo_sort_dynamic_fields(&scope_fields)?;
    let mut dyn_values = Map::new();
    // `undefined` in Node: the field exists and has no value.
    let mut without_value: HashSet<&str> = HashSet::new();

    for field in sorted {
        budget.breathe().await?;
        let res: Result<Value, DataMapperError> = match &field.kind {
            DynamicFieldKind::Template(tokens) => {
                let mut s = String::new();
                let mut err = None;
                for tok in tokens {
                    match tok {
                        TemplateToken::Literal(lit) => s.push_str(lit),
                        TemplateToken::FieldRef(path) => {
                            if let Some(rest) = path.strip_prefix("$dynamic.") {
                                let name = rest.split('.').next().unwrap_or("");
                                s.push_str(&stringify_binding(dyn_values.get(name)));
                            } else {
                                match json_path_read(Some(record), path) {
                                    Ok(v) => s.push_str(&stringify_binding(v)),
                                    Err(e) => {
                                        err = Some(e);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                match err {
                    Some(e) => Err(e),
                    None => Ok(Value::String(s)),
                }
            }
            DynamicFieldKind::Js { source } => {
                let augmented = if let Some(obj) = record.as_object() {
                    let mut m = obj.clone();
                    m.insert("$dynamic".to_string(), Value::Object(dyn_values.clone()));
                    Value::Object(m)
                } else {
                    record.clone()
                };
                run_js_transform_with_budget(
                    source,
                    None,
                    Some(&augmented),
                    Some(100),
                    Some(8),
                    budget.cancel_rx.clone(),
                    budget.memory_budget.clone(),
                )
                .await
                .map(|o| o.unwrap_or(Value::Null))
                .map_err(map_sandbox_err)
            }
            DynamicFieldKind::Llm {
                prompt,
                bindings,
                temperature,
            } => {
                let Some(client) = model else {
                    return Err(DataMapperError::plain(format!(
                        "Dynamic field \"{}\" is kind=llm but no llmClient was provided",
                        field.name
                    )));
                };
                let filled = fill_prompt(prompt, bindings, |path| {
                    if let Some(rest) = path.strip_prefix("$dynamic.") {
                        let name = rest.split('.').next().unwrap_or("");
                        if !dyn_values.contains_key(name) && !without_value.contains(name) {
                            return Err(DataMapperError::plain(format!(
                                "The prompt uses {{{{{path}}}}}, but there is no dynamic field \"{name}\"."
                            )));
                        }
                        Ok(dyn_values.get(name).cloned())
                    } else {
                        Ok(json_path_read(Some(record), path)?.cloned())
                    }
                });
                match filled {
                    Err(e) => Err(e),
                    Ok(user_prompt) => {
                        let msgs = [ModelMessage::user(user_prompt)];
                        let schema = json!({
                            "type": "object",
                            "properties": { "value": { "type": field.output_type } },
                            "required": ["value"]
                        });
                        match budget.exclude(client.extract_json(&msgs, &schema, *temperature)).await {
                            Ok(Value::Null) => Err(DataMapperError::plain("Cannot read properties of null (reading 'value')")),
                            Ok(data) => match data.get("value") {
                                Some(value) => Ok(value.clone()),
                                None => {
                                    without_value.insert(&field.name);
                                    continue;
                                }
                            },
                            Err(e) => Err(e),
                        }
                    }
                }
            }
        };

        match res {
            Ok(v) => {
                dyn_values.insert(field.name.clone(), v);
            }
            Err(e) if e.is_non_data_error() => return Err(e),
            Err(e) => match error_mode {
                "fail" => return Err(e),
                "emitEmpty" => {
                    dyn_values.insert(field.name.clone(), Value::Null);
                }
                _ => return Ok((true, dyn_values)),
            },
        }
    }

    Ok((false, dyn_values))
}

// ---------------------------------------------------------------------------
// Schema conversion & validation (schemaTreeToJsonSchema.ts + schemaValidator.ts)
// ---------------------------------------------------------------------------

fn schema_tree_to_json_schema(tree: &SchemaTree) -> Value {
    match tree {
        SchemaTree::Scalar { scalar_type, .. } => json!({ "type": scalar_type }),
        SchemaTree::Array { element, .. } => {
            json!({ "type": "array", "items": schema_tree_to_json_schema(element) })
        }
        SchemaTree::Object { fields, .. } => {
            let mut props = Map::new();
            let mut required = Vec::new();
            for (k, child_val) in fields {
                if let Some(child) = SchemaTree::from_value(child_val) {
                    props.insert(k.clone(), schema_tree_to_json_schema(&child));
                    if !child.optional() {
                        required.push(Value::String(k.clone()));
                    }
                }
            }
            let mut out = Map::new();
            out.insert("type".to_string(), Value::String("object".to_string()));
            out.insert("properties".to_string(), Value::Object(props));
            if !required.is_empty() {
                out.insert("required".to_string(), Value::Array(required));
            }
            Value::Object(out)
        }
    }
}

fn describe_value(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn validate_against_schema(value: Option<&Value>, schema: &SchemaTree) -> Vec<String> {
    let mut errors = Vec::new();
    fn walk(value: Option<&Value>, schema: &SchemaTree, path: &str, errors: &mut Vec<String>) {
        let Some(v) = value.filter(|v| !v.is_null()) else {
            if !schema.optional() {
                errors.push(format!("{path}: missing required value"));
            }
            return;
        };
        match schema {
            SchemaTree::Object { fields, .. } => {
                let Some(obj) = v.as_object() else {
                    errors.push(format!("{path}: expected object, got {}", describe_value(v)));
                    return;
                };
                for (k, child_val) in fields {
                    let Some(child) = SchemaTree::from_value(child_val) else {
                        continue;
                    };
                    match obj.get(k) {
                        None if !child.optional() => {
                            errors.push(format!("{path}: missing required field '{k}'"));
                        }
                        None => {}
                        Some(cv) => walk(Some(cv), &child, &format!("{path}.{k}"), errors),
                    }
                }
            }
            SchemaTree::Array { element, .. } => {
                let Some(arr) = v.as_array() else {
                    errors.push(format!("{path}: expected array, got {}", describe_value(v)));
                    return;
                };
                for (i, el) in arr.iter().enumerate() {
                    walk(Some(el), element, &format!("{path}[{i}]"), errors);
                }
            }
            SchemaTree::Scalar { scalar_type, .. } => {
                let got = describe_value(v);
                if scalar_type == "null" {
                    if !v.is_null() {
                        errors.push(format!("{path}: expected null, got {got}"));
                    }
                } else if got != scalar_type {
                    errors.push(format!("{path}: expected {scalar_type}, got {got}"));
                }
            }
        }
    }
    walk(value, schema, "$", &mut errors);
    errors
}

// ---------------------------------------------------------------------------
// Nested scope helpers (matching runMapping.ts + nested.ts)
// ---------------------------------------------------------------------------

fn scope_to_source_path(scope: &str) -> &str {
    scope.strip_suffix("[]").unwrap_or(scope)
}

fn scope_to_target_array_path(scope: &str, cfg: &FullDataMapperConfig) -> String {
    let source_arr = scope_to_source_path(scope);
    for m in &cfg.mappings {
        if m.scope == "$" && m.source_path == source_arr {
            return m.target_path.clone();
        }
    }
    if let Ok(steps) = parse_data_path(source_arr) {
        if let Some(last_idx) = steps.iter().rposition(|s| matches!(s, DataPathStep::Prop(_))) {
            let mut out = String::from("$");
            for step in &steps[last_idx..] {
                match step {
                    DataPathStep::Prop(name) => {
                        let simple = !name.is_empty()
                            && (name.as_bytes()[0].is_ascii_alphabetic()
                                || matches!(name.as_bytes()[0], b'_' | b'$'))
                            && name.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')
                            });
                        if simple {
                            out.push('.');
                            out.push_str(name);
                        } else {
                            out.push_str("['");
                            for ch in name.chars() {
                                if ch == '\'' || ch == '\\' {
                                    out.push('\\');
                                }
                                out.push(ch);
                            }
                            out.push_str("']");
                        }
                    }
                    DataPathStep::Index(i) => {
                        out.push('[');
                        out.push_str(&i.to_string());
                        out.push(']');
                    }
                }
            }
            return out;
        }
    }
    format!("$.{}", source_arr.trim_start_matches("$."))
}

// ---------------------------------------------------------------------------
// Main async entry point
// ---------------------------------------------------------------------------

async fn run_one_record(
    record: &Value,
    cfg: &FullDataMapperConfig,
    root_mappings: &[&FullFieldMapping],
    nested_scopes: &[String],
    model: Option<&dyn MappingModel>,
    budget: &mut MappingBudget,
) -> Result<Value, DataMapperError> {
    let mut augmented = record.clone();

    if !cfg.dynamic_fields.is_empty() {
        let (stopped, dyn_map) = evaluate_dynamic_fields(
            &cfg.dynamic_fields,
            record,
            &cfg.error_mode,
            model,
            budget,
        )
        .await?;
        if stopped {
            return Ok(cfg.fallback_payload.clone().unwrap_or_else(|| json!({})));
        }
        if !dyn_map.is_empty() {
            if let Some(obj) = record.as_object() {
                let mut m = obj.clone();
                m.insert("$dynamic".to_string(), Value::Object(dyn_map));
                augmented = Value::Object(m);
            }
        }
    }

    let mut out = JVal::Obj(Vec::new());
    let mut record_failed = false;

    for m in root_mappings {
        budget.breathe().await?;
        let res: Result<(), DataMapperError> = async {
            let v = json_path_read(Some(&augmented), &m.source_path)?.cloned();
            let transformed = run_pipeline(&m.transforms, v, &augmented, budget).await?;
            let tgt_segs = parse_data_path(&m.target_path).map_err(DataMapperError::plain)?;
            let jv = transformed.map(JVal::from_value).unwrap_or(JVal::Undef);
            out.set_path(&m.target_path, &tgt_segs, jv)
        }
        .await;
        if let Err(err) = res {
            if err.is_non_data_error() {
                return Err(err);
            }
            match cfg.error_mode.as_str() {
                "fail" => {
                    return Err(DataMapperError::plain(format!(
                        "runMapping: {} → {}: {}",
                        m.source_path, m.target_path, err.message
                    )));
                }
                "emitEmpty" => {
                    let write_null = parse_data_path(&m.target_path)
                        .map_err(DataMapperError::plain)
                        .and_then(|segs| out.set_path(&m.target_path, &segs, JVal::Json(Value::Null)));
                    if write_null.is_err() {
                        if budget.is_aborted() {
                            return Err(DataMapperError::cancelled());
                        }
                        record_failed = true;
                        break;
                    }
                }
                _ => {
                    record_failed = true;
                    break;
                }
            }
        }
    }

    if record_failed {
        return Ok(cfg.fallback_payload.clone().unwrap_or_else(|| json!({})));
    }

    for scope in nested_scopes {
        let source_arr_path = scope_to_source_path(scope);
        let source_arr_opt = json_path_read(Some(&augmented), source_arr_path)?
            .and_then(Value::as_array)
            .cloned();
        let Some(source_arr) = source_arr_opt else {
            if cfg.error_mode == "fail" {
                return Err(DataMapperError::plain(format!(
                    "runMapping: nested scope '{scope}' resolved to non-array at '{source_arr_path}'"
                )));
            }
            continue;
        };
        let scoped: Vec<&FullFieldMapping> = cfg
            .mappings
            .iter()
            .filter(|m| m.scope == *scope)
            .collect();
        let mut results = Vec::with_capacity(source_arr.len());
        for (idx, elem) in source_arr.iter().enumerate() {
            if idx > 0 {
                budget.check()?;
            }
            let mut elem_out = JVal::Obj(Vec::new());
            let mut elem_failed = false;
            for m in &scoped {
                budget.breathe().await?;
                let res: Result<(), DataMapperError> = async {
                    let v = json_path_read(Some(elem), &m.source_path)?.cloned();
                    let transformed = run_pipeline(&m.transforms, v, elem, budget).await?;
                    let tgt_segs = parse_data_path(&m.target_path).map_err(DataMapperError::plain)?;
                    let jv = transformed.map(JVal::from_value).unwrap_or(JVal::Undef);
                    elem_out.set_path(&m.target_path, &tgt_segs, jv)
                }
                .await;
                if let Err(err) = res {
                    if err.is_non_data_error() {
                        return Err(err);
                    }
                    match cfg.error_mode.as_str() {
                        "fail" => {
                            return Err(DataMapperError::plain(format!(
                                "runNestedScope({scope}): {} → {}: {}",
                                m.source_path, m.target_path, err.message
                            )));
                        }
                        "emitEmpty" => {
                            let wn = parse_data_path(&m.target_path)
                                .map_err(DataMapperError::plain)
                                .and_then(|segs| {
                                    elem_out.set_path(&m.target_path, &segs, JVal::Json(Value::Null))
                                });
                            if wn.is_err() {
                                if budget.is_aborted() {
                                    return Err(DataMapperError::cancelled());
                                }
                                elem_failed = true;
                                break;
                            }
                        }
                        _ => {
                            elem_failed = true;
                            break;
                        }
                    }
                }
            }
            if elem_failed {
                results.push(cfg.fallback_payload.clone().unwrap_or_else(|| json!({})));
            } else {
                results.push(elem_out.into_value());
            }
        }
        let tgt_arr_path = scope_to_target_array_path(scope, cfg);
        let segs = parse_data_path(&tgt_arr_path).map_err(DataMapperError::plain)?;
        out.set_path(&tgt_arr_path, &segs, JVal::Json(Value::Array(results)))?;
    }

    let final_val = out.into_value();
    if let Some(ref inferred) = cfg.target_inferred {
        let errs = validate_against_schema(Some(&final_val), inferred);
        if !errs.is_empty() {
            match cfg.error_mode.as_str() {
                "fail" => {
                    return Err(DataMapperError::plain(format!(
                        "runMapping: output schema validation failed:\n{}",
                        errs.join("\n")
                    )));
                }
                "fallback" => {
                    return Ok(cfg.fallback_payload.clone().unwrap_or_else(|| json!({})));
                }
                _ => {}
            }
        }
    }

    Ok(final_val)
}

fn needs_model(cfg: &FullDataMapperConfig) -> bool {
    cfg.mode == "ai" || cfg.dynamic_fields.iter().any(|f| matches!(f.kind, DynamicFieldKind::Llm { .. }))
}

/// The author set a temperature on a part of the mapping that asks the model.
fn sets_temperature(cfg: &FullDataMapperConfig) -> bool {
    if cfg.mode == "ai" {
        return cfg.ai.as_ref().is_some_and(|ai| ai.temperature.is_some());
    }
    cfg.dynamic_fields.iter().any(|f| matches!(f.kind, DynamicFieldKind::Llm { temperature: Some(_), .. }))
}

/// Execute any valid `DataMapperConfigDTO` (manual or AI mode, dynamic fields, JS transforms,
/// nested scopes, schema validation, B8 sandboxed `REGEX_REPLACE`).
pub async fn run_data_mapper_full(
    source: &Value,
    cfg: &FullDataMapperConfig,
    max_records: usize,
    model: Option<&dyn MappingModel>,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<Value, DataMapperError> {
    run_data_mapper_full_with_budget(source, cfg, max_records, model, cancel_rx, None).await
}

pub async fn run_data_mapper_full_with_budget(
    source: &Value,
    cfg: &FullDataMapperConfig,
    max_records: usize,
    model: Option<&dyn MappingModel>,
    cancel_rx: Option<watch::Receiver<bool>>,
    memory_budget: Option<(Arc<MemoryBudget>, u64)>,
) -> Result<Value, DataMapperError> {
    // Reject nested-scope dynamic fields (finding runner-02-F6).
    let nested_dyn: Vec<&str> = cfg
        .dynamic_fields
        .iter()
        .filter(|f| f.scope != "$")
        .map(|f| f.scope.as_str())
        .collect();
    if !nested_dyn.is_empty() {
        let mut uniq = Vec::new();
        for s in nested_dyn {
            if !uniq.contains(&s) {
                uniq.push(s);
            }
        }
        return Err(DataMapperError::plain(format!(
            "runMapping: dynamic fields with nested scope ({}) are not yet supported. Only scope '$' (root) dynamic fields are evaluated. Change the dynamic field scope to '$' or remove the nested-scope dynamic fields.",
            uniq.join(", ")
        )));
    }

    if needs_model(cfg) && model.is_none() {
        return Err(DataMapperError::plain(MISSING_MODEL));
    }

    // AI mode branch (aiMode.ts).
    if cfg.mode == "ai" {
        let client = model.ok_or_else(|| DataMapperError::plain(MISSING_MODEL))?;
        let ai_cfg = cfg
            .ai
            .as_ref()
            .ok_or_else(|| DataMapperError::plain("runAiMapping: config.ai is required when mode is \"ai\""))?;
        let target_tree = cfg.target_inferred.as_ref().ok_or_else(|| {
            DataMapperError::plain("runAiMapping: config.target.inferred is required when mode is \"ai\"")
        })?;
        let target_schema = schema_tree_to_json_schema(target_tree);
        let user_content = match &ai_cfg.bindings {
            AiBindings::WholePayload => {
                let mut compact = String::new();
                write_value_js_json(source, &mut compact);
                let pretty = crate::js_number::indent_json(&compact);
                format!("{}\n\n```json\n{pretty}\n```", ai_cfg.prompt)
            }
            AiBindings::Paths(paths) => {
                // assert_bound error is an author error: errorMode does not apply.
                assert_bound(&ai_cfg.prompt, paths)?;
                let filled = fill_prompt(&ai_cfg.prompt, paths, |p| {
                    Ok(json_path_read(Some(source), p)?.cloned())
                });
                match filled {
                    Ok(s) => s,
                    Err(err) => {
                        return match cfg.error_mode.as_str() {
                            "fail" => Err(DataMapperError::plain(format!(
                                "runAiMapping: placeholder resolution failed: {}",
                                err.message
                            ))),
                            "fallback" => Ok(cfg.fallback_payload.clone().unwrap_or_else(|| json!({}))),
                            _ => Ok(Value::Null),
                        };
                    }
                }
            }
        };
        let msgs = [
            ModelMessage::system(
                "You are a data-mapping assistant. Transform the input data into the requested target schema. Return only valid JSON matching the schema.",
            ),
            ModelMessage::user(user_content),
        ];
        let answer = client.extract_json(&msgs, &target_schema, Some(ai_cfg.temperature.unwrap_or(0.0))).await?;
        let errs = validate_against_schema(Some(&answer), target_tree);
        if !errs.is_empty() {
            return match cfg.error_mode.as_str() {
                "fail" => Err(DataMapperError::plain(format!(
                    "runAiMapping: schema validation failed:\n{}",
                    errs.join("\n")
                ))),
                "fallback" => Ok(cfg.fallback_payload.clone().unwrap_or_else(|| json!({}))),
                _ => Ok(Value::Null),
            };
        }
        return Ok(answer);
    }

    // Manual mode planning.
    let mut nested_scopes: Vec<String> = Vec::new();
    let mut nested_source_paths: HashSet<&str> = HashSet::new();
    for m in &cfg.mappings {
        if m.scope != "$" {
            if !nested_scopes.contains(&m.scope) {
                nested_scopes.push(m.scope.clone());
            }
            nested_source_paths.insert(scope_to_source_path(&m.scope));
        }
    }
    let root_mappings: Vec<&FullFieldMapping> = cfg
        .mappings
        .iter()
        .filter(|m| m.scope == "$" && !nested_source_paths.contains(m.source_path.as_str()))
        .collect();

    let mut budget = MappingBudget::new(cancel_rx, memory_budget);
    let wrap = cfg.output_mode == "wrapInArray";

    let result = if let Some(arr) = source.as_array() {
        if arr.len() > max_records {
            return Err(DataMapperError::plain(format!(
                "runMapping: source array has {} records, exceeding the {max_records}-record cap. Split the input upstream, or raise DATA_MAPPER_MAX_RECORDS if you understand the memory/CPU tradeoff.",
                arr.len()
            )));
        }
        let mut records = Vec::with_capacity(arr.len());
        for (idx, rec) in arr.iter().enumerate() {
            if idx > 0 {
                budget.check()?;
            }
            let mapped =
                run_one_record(rec, cfg, &root_mappings, &nested_scopes, model, &mut budget)
                    .await?;
            records.push(mapped);
        }
        if wrap {
            Value::Array(vec![Value::Array(records)])
        } else {
            Value::Array(records)
        }
    } else {
        let mapped =
            run_one_record(source, cfg, &root_mappings, &nested_scopes, model, &mut budget)
                .await?;
        if wrap {
            Value::Array(vec![mapped])
        } else {
            mapped
        }
    };

    Ok(result)
}

/// Dispatches `core.data-mapper` to the fast `RawJson` path when possible,
/// or the full async QuickJS-in-wasmtime engine otherwise.
pub async fn run_data_mapper_raw_async(
    source: &RawJson,
    cfg_val: &Value,
    max_records: usize,
    ctx: &R2cStepContext<'_>,
    cancel_rx: Option<watch::Receiver<bool>>,
    budget_ctx: Option<(&Arc<MemoryBudget>, u64)>,
) -> Result<RawJson, DataMapperError> {
    let full_cfg = parse_full_config(cfg_val)?;
    let model = match needs_model(&full_cfg) {
        true => Some(ConnectedModel::connect(ctx, MISSING_MODEL, sets_temperature(&full_cfg)).await?),
        false => None,
    };
    if source.kind() == crate::raw_json::JsonKind::Array {
        let arr_len = source.array_len().ok().flatten().unwrap_or(0);
        if arr_len > max_records {
            return Err(DataMapperError::plain(format!(
                "runMapping: source array has {arr_len} records, exceeding the {max_records}-record cap. Split the input upstream, or raise DATA_MAPPER_MAX_RECORDS if you understand the memory/CPU tradeoff."
            )));
        }
    }
    if can_use_fast_path(&full_cfg) {
        let legacy_cfg: crate::components::data_mapper::DataMapperConfig =
            serde_json::from_value(cfg_val.clone())
                .map_err(|e| DataMapperError::plain(e.to_string()))?;
        return crate::components::data_mapper::run_data_mapper_with_budget(
            source,
            &legacy_cfg,
            budget_ctx,
        )
        .map_err(DataMapperError::plain);
    }
    let src_val: Value = crate::raw_json::parse_json_value_bounded(source.as_str(), DEFAULT_MAX_DEPTH)
        .map_err(|e| DataMapperError::plain(format!("invalid source JSON: {e}")))?;
    let result = run_data_mapper_full_with_budget(
        &src_val,
        &full_cfg,
        max_records,
        model.as_ref().map(|m| m as &dyn MappingModel),
        cancel_rx,
        budget_ctx.map(|(b, rid)| (Arc::clone(b), rid)),
    )
    .await?;
    let mut out = String::new();
    write_value_js_json(&result, &mut out);
    RawJson::from_string(out, DEFAULT_MAX_DEPTH).map_err(|e| DataMapperError::plain(e.to_string()))
}
