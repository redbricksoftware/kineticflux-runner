//! R2 d) agent & tool steps:
//! - `kineticflux.agent@5`
//! - `kineticflux.connector_toolset@2`
//! - `kineticflux.http_request_tool@3`

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use bytes::Bytes;
use futures_util::stream::{self, StreamExt};
use serde_json::{json, Map, Value};
use tokio::sync::watch;

use crate::components::r2c_steps::{R2cStepContext, R2cStepError};
use crate::connectors::registry::{
    self as connector_registry, ConnectorContext,
};
use crate::generic_http_auth::assert_safe_api_key_header_name;
use crate::http_guard::{
    error_evidence_of_http_guard_error, error_evidence_of_http_status, guarded_fetch,
    EffectWitness, HttpGuardError, HttpGuardOptions, HttpWriteGuard,
};
use crate::input_schema::{
    js_trim, validate_step_inputs_runtime,
};
use crate::models::turn_guards::{truncated_error, AnswerSource};
use crate::models::{
    add_model_usage, stamp_client_identity, BillableModelUsage, ModelChatOptions,
    ModelClientError, ModelMessage, ModelRole, ModelToolCall, ModelUsage, StopReason, ToolDef,
};
use crate::repeat_safety::{
    repeat_safety_of_http_request, EffectScope, ErrorEvidence, RepeatSafety,
};
use crate::runtime_services::{BudgetChecker, CredentialResolver, WriteGuard, WriteGuardError};

pub const AGENT_ID: &str = "kineticflux.agent";
pub const CONNECTOR_TOOLSET_ID: &str = "kineticflux.connector_toolset";
pub const HTTP_REQUEST_TOOL_ID: &str = "kineticflux.http_request_tool";

pub const R2D_STEP_VERSIONS: &[(&str, u64)] = &[
    (AGENT_ID, 5),
    (CONNECTOR_TOOLSET_ID, 2),
    (HTTP_REQUEST_TOOL_ID, 3),
];

pub fn all_versions() -> &'static [(&'static str, u64)] {
    R2D_STEP_VERSIONS
}

pub fn component_version(component_id: &str) -> Option<u64> {
    match component_id {
        AGENT_ID => Some(5),
        CONNECTOR_TOOLSET_ID => Some(2),
        HTTP_REQUEST_TOOL_ID => Some(3),
        _ => None,
    }
}

pub fn is_r2d_step(component_id: &str) -> bool {
    component_version(component_id).is_some()
}

pub fn r2d_repeat_safety(_component_id: &str, _data: &Value) -> &'static str {
    "read-only"
}

// ── Shared Tool Trait & Context ──────────────────────────────────────────────

const DEFAULT_SYSTEM_PROMPT: &str =
    "You are a helpful assistant that can use tools to accomplish tasks.\n\
Use the tools provided to gather information or perform actions as needed.\n\
When you have enough information to answer the user's request, respond directly.";

const CURRENT_DATE_TOOL: &str = "current_date";
const MAX_TOOL_NAME: usize = 64;
const DEFAULT_MAX_TOOL_CONCURRENCY: usize = 5;
const DEFAULT_MAX_TOOL_RESULT_CHARS: usize = 20_000;
const DEFAULT_MAX_TRANSCRIPT_BYTES: usize = 200_000;
const DEFAULT_WINDOW_TOKENS: u64 = 128_000;
const SHORTENED_CHARS: usize = 500;
const BRIEF_CHARS: usize = 100;
const RESULTS_SHARE: f64 = 0.5;
const ARGUMENTS_SHARE: f64 = 0.25;
const LIST_SHARE: f64 = 0.2;
const MIN_PART_BYTES: usize = 200;
const MIN_LIST_BYTES: usize = 1_000;
const NOTE_BYTES: usize = 50;
const MAX_HTTP_TOOL_RESPONSE_BYTES: usize = 10 * 1024 * 1024;

const MAY_HAVE_TAKEN_EFFECT: &str =
    "This call may already have taken effect. Do not repeat it unless you have checked that it did not.";
const UNSIGNED_SIGNATURE: &str = "skip_thought_signature_validator";

pub struct ToolCallContext<'a> {
    pub flow_run_id: &'a str,
    pub organization_id: &'a str,
    pub agent_vertex_id: &'a str,
    pub cancel_rx: Option<watch::Receiver<bool>>,
    pub http_opts: &'a HttpGuardOptions,
    pub witness: &'a EffectWitness,
    pub clock: &'a (dyn Fn() -> String + Send + Sync),
    pub effect_scope: Option<&'a Arc<EffectScope>>,
    pub write_guard: Option<&'a Arc<dyn WriteGuard>>,
}

#[derive(Debug, Clone)]
pub struct ToolCallError {
    pub message: String,
    pub is_abort: bool,
    pub taken_over: bool,
    pub repeat_unsafe: bool,
    pub evidence: ErrorEvidence,
}

impl ToolCallError {
    pub fn plain(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            is_abort: false,
            taken_over: false,
            repeat_unsafe: false,
            evidence: ErrorEvidence::default(),
        }
    }

    pub fn pre_send(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            is_abort: false,
            taken_over: false,
            repeat_unsafe: false,
            evidence: ErrorEvidence {
                proven_not_applied: true,
                ..Default::default()
            },
        }
    }

    pub fn with_evidence(
        msg: impl Into<String>,
        repeat_unsafe: bool,
        evidence: ErrorEvidence,
    ) -> Self {
        Self {
            message: msg.into(),
            is_abort: false,
            taken_over: false,
            repeat_unsafe,
            evidence,
        }
    }

    pub fn unsafe_effect(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            is_abort: false,
            taken_over: false,
            repeat_unsafe: true,
            evidence: ErrorEvidence {
                is_repeat_unsafe_mark: true,
                ..Default::default()
            },
        }
    }

    pub fn abort(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            is_abort: true,
            taken_over: false,
            repeat_unsafe: false,
            evidence: ErrorEvidence {
                is_lost_answer: true,
                ..Default::default()
            },
        }
    }

    pub fn taken_over() -> Self {
        Self {
            message: "Run was taken over by another worker".to_string(),
            is_abort: false,
            taken_over: true,
            repeat_unsafe: false,
            evidence: ErrorEvidence {
                proven_not_applied: true,
                ..Default::default()
            },
        }
    }
}

pub type BoxToolFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Value, ToolCallError>> + Send + 'a>>;

pub trait AgentTool: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn input_schema(&self) -> Value;
    fn repeat_safety(&self, args: &Value) -> RepeatSafety;
    fn validate_args(&self, args: &Value) -> Result<Value, String>;
    fn invoke<'a>(&'a self, args: Value, ctx: &'a ToolCallContext<'a>) -> BoxToolFuture<'a>;
    fn descriptor(&self) -> Value {
        json!({
            "$tool": {
                "name": self.name(),
                "description": self.description(),
                "inputSchema": self.input_schema(),
            }
        })
    }
}

struct RenamedTool {
    inner: Arc<dyn AgentTool>,
    name: String,
}

impl AgentTool for RenamedTool {
    fn name(&self) -> &str {
        &self.name
    }
    fn description(&self) -> &str {
        self.inner.description()
    }
    fn input_schema(&self) -> Value {
        self.inner.input_schema()
    }
    fn repeat_safety(&self, args: &Value) -> RepeatSafety {
        self.inner.repeat_safety(args)
    }
    fn validate_args(&self, args: &Value) -> Result<Value, String> {
        self.inner.validate_args(args)
    }
    fn invoke<'a>(&'a self, args: Value, ctx: &'a ToolCallContext<'a>) -> BoxToolFuture<'a> {
        self.inner.invoke(args, ctx)
    }
}

// ── Built-in current_date tool ───────────────────────────────────────────────

struct CurrentDateTool;

impl AgentTool for CurrentDateTool {
    fn name(&self) -> &str {
        CURRENT_DATE_TOOL
    }
    fn description(&self) -> &str {
        "Returns the current UTC date and time in ISO 8601 format."
    }
    fn input_schema(&self) -> Value {
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    }
    fn repeat_safety(&self, _args: &Value) -> RepeatSafety {
        RepeatSafety::ReadOnly
    }
    fn validate_args(&self, args: &Value) -> Result<Value, String> {
        if !args.is_object() {
            return Err("Invalid input: expected object".to_string());
        }
        Ok(args.clone())
    }
    fn invoke<'a>(&'a self, _args: Value, ctx: &'a ToolCallContext<'a>) -> BoxToolFuture<'a> {
        let now = (ctx.clock)();
        Box::pin(async move { Ok(Value::String(now)) })
    }
}

// ── Dispatch entrypoint ──────────────────────────────────────────────────────

pub async fn dispatch_r2d_step(
    component_id: &str,
    inputs: &Value,
    ctx: &R2cStepContext<'_>,
) -> Result<Value, R2cStepError> {
    match component_id {
        HTTP_REQUEST_TOOL_ID => run_http_request_tool(inputs, ctx).await,
        CONNECTOR_TOOLSET_ID => run_connector_toolset(inputs, ctx).await,
        AGENT_ID => run_agent(inputs, ctx).await,
        _ => Err(R2cStepError::plain_non_retryable(
            "Error",
            format!("Unsupported R2d step: {component_id}"),
        )),
    }
}

fn r2d_err_code(
    error_type: &'static str,
    code: Cow<'static, str>,
    message: impl Into<String>,
    retryable: bool,
    cancelled: bool,
) -> R2cStepError {
    R2cStepError {
        error_type,
        code,
        message: message.into(),
        user_message: None,
        retryable,
        retry_after_ms: None,
        cancelled,
        taken_over: false,
        evidence: ErrorEvidence::default(),
    }
}

fn build_http_opts(ctx: &R2cStepContext<'_>, timeout: Duration) -> HttpGuardOptions {
    HttpGuardOptions {
        timeout,
        allow_insecure_http: ctx.allow_insecure_http,
        allow_private_ips: ctx.allow_private_ips,
        on_customer_agent: ctx.state.on_customer_agent,
        extra_ca_cert_der: ctx.extra_ca_cert_der.map(|b| b.to_vec()),
        test_origin_rewrites: ctx.http_origin_rewrites.cloned().unwrap_or_default(),
        ..HttpGuardOptions::default()
    }
}

fn is_aborted(cancel_rx: &Option<watch::Receiver<bool>>) -> bool {
    cancel_rx.as_ref().is_some_and(|rx| *rx.borrow())
}

// ── 1. kineticflux.http_request_tool@3 ───────────────────────────────────────

enum ResolvedHttpToolAuth {
    None,
    Bearer { token: String },
    Basic { username: String, password: String },
    ApiKey { header_name: String, value: String },
    OAuth2Lazy {
        connector_instance_id: String,
        resolver: Arc<dyn CredentialResolver>,
    },
}

struct HttpRequestTool {
    name: String,
    description: String,
    method: String,
    url: String,
    headers: HashMap<String, String>,
    body_description: Option<String>,
    timeout_secs: u64,
    auth: ResolvedHttpToolAuth,
}

impl HttpRequestTool {
    fn has_body(&self) -> bool {
        matches!(self.method.as_str(), "POST" | "PUT" | "PATCH")
    }
}

fn apply_http_tool_auth(
    auth_headers: &mut HashMap<String, String>,
    cred_headers: &mut HashMap<String, String>,
    auth: &ResolvedHttpToolAuth,
    fresh_bearer: Option<&str>,
) -> Result<(), ToolCallError> {
    match auth {
        ResolvedHttpToolAuth::None => Ok(()),
        ResolvedHttpToolAuth::Bearer { token } => {
            let v = format!("Bearer {token}");
            auth_headers.insert("authorization".to_string(), v.clone());
            cred_headers.insert("authorization".to_string(), v);
            Ok(())
        }
        ResolvedHttpToolAuth::Basic { username, password } => {
            let v = format!("Basic {}", B64_STD.encode(format!("{username}:{password}")));
            auth_headers.insert("authorization".to_string(), v.clone());
            cred_headers.insert("authorization".to_string(), v);
            Ok(())
        }
        ResolvedHttpToolAuth::ApiKey { header_name, value } => {
            let safe = assert_safe_api_key_header_name(header_name)
                .map_err(ToolCallError::pre_send)?;
            auth_headers.insert(safe.clone(), value.clone());
            cred_headers.insert(safe, value.clone());
            Ok(())
        }
        ResolvedHttpToolAuth::OAuth2Lazy { .. } => {
            let tok = fresh_bearer
                .ok_or_else(|| ToolCallError::pre_send("connection is missing accessToken"))?;
            let v = format!("Bearer {tok}");
            auth_headers.insert("authorization".to_string(), v.clone());
            cred_headers.insert("authorization".to_string(), v);
            Ok(())
        }
    }
}

impl AgentTool for HttpRequestTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn input_schema(&self) -> Value {
        if self.has_body() {
            let desc = self
                .body_description
                .as_deref()
                .unwrap_or("Request body");
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "body": {
                        "type": "string",
                        "description": desc
                    }
                },
                "additionalProperties": false
            })
        } else {
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {},
                "additionalProperties": false
            })
        }
    }

    fn repeat_safety(&self, _args: &Value) -> RepeatSafety {
        repeat_safety_of_http_request(&self.method, &self.url, &self.headers)
    }

    fn validate_args(&self, args: &Value) -> Result<Value, String> {
        let Some(obj) = args.as_object() else {
            return Err("Invalid input: expected object".to_string());
        };
        if self.has_body() {
            if let Some(b) = obj.get("body") {
                if !b.is_string() && !b.is_null() {
                    return Err("Invalid input: expected string for body".to_string());
                }
            }
        }
        Ok(args.clone())
    }

    fn invoke<'a>(&'a self, args: Value, ctx: &'a ToolCallContext<'a>) -> BoxToolFuture<'a> {
        Box::pin(async move {
            let fresh_token = match &self.auth {
                ResolvedHttpToolAuth::OAuth2Lazy {
                    connector_instance_id,
                    resolver,
                } => {
                    let fresh = resolver
                        .resolve(connector_instance_id, ctx.flow_run_id)
                        .await
                        .map_err(|e| ToolCallError::pre_send(e.message))?;
                    let tok = fresh
                        .creds
                        .get("accessToken")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| ToolCallError::pre_send("connection is missing accessToken"))?;
                    Some(tok.to_string())
                }
                _ => None,
            };

            let mut headers = self.headers.clone();
            let mut opts = ctx.http_opts.clone();
            opts.timeout = Duration::from_secs(self.timeout_secs);
            opts.max_redirects = 0;
            opts.max_response_bytes = MAX_HTTP_TOOL_RESPONSE_BYTES;
            opts.cancel_rx = ctx.cancel_rx.clone();

            apply_http_tool_auth(
                &mut headers,
                &mut opts.credential_headers,
                &self.auth,
                fresh_token.as_deref(),
            )?;

            let body_bytes = if self.has_body() {
                args.get("body")
                    .and_then(Value::as_str)
                    .map(|s| Bytes::from(s.as_bytes().to_vec()))
            } else {
                None
            };

            let resp = guarded_fetch(
                &self.url,
                &self.method,
                headers,
                body_bytes,
                &opts,
                ctx.witness,
            )
            .await
            .map_err(|e| match e {
                HttpGuardError::Cancelled => ToolCallError::abort("The agent was stopped"),
                HttpGuardError::TakenOver => ToolCallError::taken_over(),
                other => {
                    let ev = error_evidence_of_http_guard_error(&other);
                    ToolCallError::with_evidence(other.to_string(), false, ev)
                }
            })?;

            let body_text = String::from_utf8_lossy(&resp.body).into_owned();
            if (200..300).contains(&resp.status) {
                return Ok(Value::String(body_text));
            }
            let snippet: String = body_text.chars().take(300).collect();
            Err(ToolCallError::with_evidence(
                format!("HTTP {}: {snippet}", resp.status),
                false,
                error_evidence_of_http_status(resp.status),
            ))
        })
    }
}

fn require_nonempty_cred<'a>(creds: &'a Value, field: &str, auth_type: &str) -> Result<&'a str, R2cStepError> {
    creds
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            r2d_err_code(
                "ConnectorError",
                Cow::Borrowed("CONNECTOR_AUTH_FAILED"),
                format!("http-request-tool: cannot apply \"{auth_type}\" auth — missing or empty field '{field}'"),
                false,
                false,
            )
        })
}

async fn run_http_request_tool(
    inputs: &Value,
    ctx: &R2cStepContext<'_>,
) -> Result<Value, R2cStepError> {
    let tool_name = inputs
        .get("toolName")
        .and_then(Value::as_str)
        .unwrap_or("http_request")
        .to_string();
    let tool_description = inputs
        .get("toolDescription")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let method = inputs
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_string();
    let url = inputs
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let body_description = inputs
        .get("bodyDescription")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let timeout_secs = inputs
        .get("timeout")
        .and_then(Value::as_u64)
        .unwrap_or(30);

    let mut parsed_headers = HashMap::new();
    if let Some(raw_headers) = inputs.get("headers").and_then(Value::as_str) {
        if !raw_headers.is_empty() {
            let h: Value = serde_json::from_str(raw_headers).map_err(|_| {
                R2cStepError::plain_non_retryable(
                    "Error",
                    r#"headers: must be a valid JSON object (e.g. {"Content-Type":"application/json"})"#,
                )
            })?;
            let Some(obj) = h.as_object() else {
                return Err(R2cStepError::plain_non_retryable(
                    "Error",
                    r#"headers: must be a valid JSON object (e.g. {"Content-Type":"application/json"})"#,
                ));
            };
            for (k, v) in obj {
                let Some(vs) = v.as_str() else {
                    let got = match v {
                        Value::Null => "null",
                        Value::Bool(_) => "boolean",
                        Value::Number(_) => "number",
                        Value::Array(_) | Value::Object(_) => "object",
                        Value::String(_) => "string",
                    };
                    return Err(R2cStepError::plain_non_retryable(
                        "Error",
                        format!("headers: value for \"{k}\" must be a string (got {got})"),
                    ));
                };
                parsed_headers.insert(k.to_ascii_lowercase(), vs.to_string());
            }
        }
    }

    let auth = if let Some(conn_id) = inputs
        .get("connectorInstanceId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let resolver = ctx.credential_resolver.ok_or_else(|| {
            R2cStepError::plain_non_retryable(
                "Error",
                "HttpRequestToolComponent requires ctx.connectorInstanceResolver when connectorInstanceId is set",
            )
        })?;
        let resolved = resolver
            .resolve(conn_id, ctx.flow_run_id)
            .await?;
        if resolved.vendor.as_deref() != Some("generic_http") {
            let got = resolved
                .vendor
                .as_deref()
                .unwrap_or(resolved.auth_type.as_str());
            return Err(R2cStepError::plain_non_retryable(
                "Error",
                format!("HttpRequestToolComponent: expected generic_http connector, got {got}"),
            ));
        }
        match resolved.auth_type.as_str() {
            "NONE" => ResolvedHttpToolAuth::None,
            "BEARER" => ResolvedHttpToolAuth::Bearer {
                token: require_nonempty_cred(&resolved.creds, "token", "BEARER")?.to_string(),
            },
            "BASIC" => ResolvedHttpToolAuth::Basic {
                username: require_nonempty_cred(&resolved.creds, "username", "BASIC")?.to_string(),
                password: require_nonempty_cred(&resolved.creds, "password", "BASIC")?.to_string(),
            },
            "API_KEY" => {
                let header_name =
                    require_nonempty_cred(&resolved.creds, "headerName", "API_KEY")?;
                let value = require_nonempty_cred(&resolved.creds, "value", "API_KEY")?;
                assert_safe_api_key_header_name(header_name).map_err(|reason| {
                    r2d_err_code(
                        "ConnectorError",
                        Cow::Borrowed("CONNECTOR_AUTH_FAILED"),
                        format!("http-request-tool: cannot apply \"API_KEY\" auth — {reason}"),
                        false,
                        false,
                    )
                })?;
                ResolvedHttpToolAuth::ApiKey {
                    header_name: header_name.to_string(),
                    value: value.to_string(),
                }
            }
            "OAUTH2_CLIENT_CREDENTIALS" => ResolvedHttpToolAuth::OAuth2Lazy {
                connector_instance_id: conn_id.to_string(),
                resolver: Arc::clone(resolver),
            },
            other => {
                return Err(r2d_err_code(
                    "ConnectorError",
                    Cow::Borrowed("CONNECTOR_AUTH_FAILED"),
                    format!(
                        "http-request-tool: unsupported auth mode \"{other}\" — this runner build cannot apply that auth mode"
                    ),
                    false,
                    false,
                ));
            }
        }
    } else {
        ResolvedHttpToolAuth::None
    };

    let tool: Arc<dyn AgentTool> = Arc::new(HttpRequestTool {
        name: tool_name,
        description: tool_description,
        method,
        url,
        headers: parsed_headers,
        body_description,
        timeout_secs,
        auth,
    });
    let desc = tool.descriptor();
    ctx.state.insert_tools(ctx.vertex_id, vec![tool]);
    Ok(json!({ "tools": [desc] }))
}

// ── 2. kineticflux.connector_toolset@2 ───────────────────────────────────────

/// What a model is told about a connector action, and which outputs it must not see: made from the Node runner by
/// `tools/export-connector-tools.mjs`. An action that is not in it cannot be a tool.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectorToolInfo {
    description: String,
    input_schema: Value,
    #[serde(default)]
    secret_outputs: Vec<String>,
}

fn connector_tool_info(component_id: &str) -> Option<&'static ConnectorToolInfo> {
    static TOOLS: std::sync::OnceLock<HashMap<String, ConnectorToolInfo>> = std::sync::OnceLock::new();
    TOOLS
        .get_or_init(|| serde_json::from_str(include_str!("../../assets/connector_tools.json")).expect("connector_tools.json"))
        .get(component_id)
}

struct DerivedConnectorTool {
    name: String,
    description: String,
    component_id: String,
    version: u64,
    connector_instance_id: String,
    info: &'static ConnectorToolInfo,
    resolver: Arc<dyn CredentialResolver>,
    counter: Arc<AtomicU64>,
    parent_vertex_id: String,
    parent_loop_iteration_path: Option<String>,
}

impl DerivedConnectorTool {
    fn child_inputs(&self, args: &Value) -> Value {
        let mut map = args.as_object().cloned().unwrap_or_default();
        map.insert(
            "connectorInstanceId".to_string(),
            Value::String(self.connector_instance_id.clone()),
        );
        Value::Object(map)
    }

    /// What the engine checks for a step, here for what the model gives (`refuseLostPlace`). An
    /// input that it leaves out takes its default, as the schema says.
    fn problem_of_args(&self, args: &Value) -> Option<String> {
        use crate::value_rules::{problem_of_place, problem_of_value};
        let step = crate::input_schema::step_inputs(&self.component_id)?;
        let args = args.as_object()?;
        if let Some((input, problem)) = problem_of_place(step, args, |name| args.get(name).map(|_| "x".to_string())) {
            return Some(format!("\"{input}\" {problem}"));
        }
        step.inputs.iter().find_map(|input| {
            let problem = problem_of_value(step, input, Some(args.get(&input.name)?), args)?;
            Some(format!("\"{}\" {problem} Give a value, or leave it out if it is optional.", input.name))
        })
    }
}

impl AgentTool for DerivedConnectorTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn input_schema(&self) -> Value {
        self.info.input_schema.clone()
    }

    fn repeat_safety(&self, args: &Value) -> RepeatSafety {
        let child = self.child_inputs(args);
        connector_registry::repeat_safety(&self.component_id, &child)
    }

    fn validate_args(&self, args: &Value) -> Result<Value, String> {
        let child = self.child_inputs(args);
        let mut validated =
            validate_step_inputs_runtime(&self.component_id, Some(self.version), &child, None)
                .map_err(|issues| {
                    issues
                        .iter()
                        .map(|i| i.format_short())
                        .collect::<Vec<_>>()
                        .join("; ")
                })?;
        // Strip the toolset-bound connectorInstanceId so the validated args match
        // Node's `argsSchema.parse(tc.input)` (used for idempotency hashing).
        if let Some(m) = validated.as_object_mut() {
            m.shift_remove("connectorInstanceId");
        }
        Ok(validated)
    }

    fn invoke<'a>(&'a self, args: Value, ctx: &'a ToolCallContext<'a>) -> BoxToolFuture<'a> {
        Box::pin(async move {
            if let Some(problem) = self.problem_of_args(&args) {
                return Err(ToolCallError::pre_send(problem));
            }
            let ordinal = self.counter.fetch_add(1, Ordering::Relaxed);
            // Match Node `derive-tools.ts:172`: hash JSON.stringify(args) without connectorInstanceId.
            let mut hash_args = args.clone();
            if let Some(m) = hash_args.as_object_mut() {
                m.shift_remove("connectorInstanceId");
            }
            let args_json = serde_json::to_string(&hash_args).unwrap_or_default();
            let digest = <sha2::Sha256 as sha2::Digest>::digest(args_json.as_bytes());
            let mut hex16 = String::with_capacity(16);
            for b in digest.iter().take(8) {
                use std::fmt::Write as _;
                let _ = write!(hex16, "{b:02x}");
            }
            let invocation_scope = format!("tool:{ordinal}:{hex16}");
            let child = self.child_inputs(&args);
            let validated =
                validate_step_inputs_runtime(&self.component_id, Some(self.version), &child, None)
                    .map_err(|issues| {
                        ToolCallError::pre_send(
                            issues
                                .iter()
                                .map(|i| i.format_short())
                                .collect::<Vec<_>>()
                                .join("; "),
                        )
                    })?;
            let conn = self
                .resolver
                .resolve(&self.connector_instance_id, ctx.flow_run_id)
                .await
                .map_err(|e| ToolCallError::pre_send(e.message))?;
            let cctx = ConnectorContext {
                component_id: &self.component_id,
                version: self.version,
                inputs: &validated,
                raw_inputs: &child,
                connection: Some(&conn),
                http_opts: ctx.http_opts,
                witness: ctx.witness,
                cancel_rx: ctx.cancel_rx.clone(),
                clock: ctx.clock,
                flow_run_id: ctx.flow_run_id,
                vertex_id: &self.parent_vertex_id,
                loop_iteration_path: self.parent_loop_iteration_path.as_deref(),
                idempotency_scope: Some(invocation_scope.as_str()),
                instant_rate_limit_sleep: false,
            };
            let mut outputs = connector_registry::execute(&cctx).await.map_err(|e| {
                if e.code == "ENGINE_TAKEN_OVER" {
                    ToolCallError::taken_over()
                } else {
                    let ev = ErrorEvidence {
                        proven_not_applied: matches!(
                            e.status,
                            Some(s) if crate::repeat_safety::is_refusal_status(s)
                        ),
                        input_refused: matches!(
                            e.status,
                            Some(400 | 401 | 403 | 404 | 422 | 429)
                        ),
                        http_status: e.status,
                        is_rate_limited_or_auth_failed: matches!(
                            e.code.as_str(),
                            "CONNECTOR_AUTH_FAILED" | "CONNECTOR_RATE_LIMITED"
                        ),
                        is_repeat_unsafe_mark: e.repeat_unsafe,
                        ..Default::default()
                    };
                    ToolCallError::with_evidence(e.message, e.repeat_unsafe, ev)
                }
            })?;
            if let Some(outputs) = outputs.as_object_mut() {
                outputs.retain(|name, _| !self.info.secret_outputs.contains(name));
            }
            Ok(outputs)
        })
    }
}

async fn run_connector_toolset(
    inputs: &Value,
    ctx: &R2cStepContext<'_>,
) -> Result<Value, R2cStepError> {
    let resolver = ctx.credential_resolver.ok_or_else(|| {
        R2cStepError::plain_non_retryable(
            "Error",
            "ConnectorToolsetComponent requires ctx.connectorInstanceResolver",
        )
    })?;
    let vendor = inputs
        .get("vendor")
        .and_then(Value::as_str)
        .unwrap_or("");
    let conn_id = inputs
        .get("connectorInstanceId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let actions = inputs
        .get("actions")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            R2cStepError::plain_non_retryable("Error", "actions must be an array")
        })?;

    let mut used_names = HashSet::new();
    let mut tools: Vec<Arc<dyn AgentTool>> = Vec::with_capacity(actions.len());
    let mut descriptors = Vec::with_capacity(actions.len());
    let counter = Arc::new(AtomicU64::new(0));

    for action in actions {
        let comp_name = action
            .get("componentName")
            .and_then(Value::as_str)
            .unwrap_or("");
        let component_id = format!("{vendor}.{comp_name}");
        let Some(version) = connector_registry::component_version(&component_id) else {
            return Err(R2cStepError::plain_non_retryable(
                "Error",
                format!("Unknown component: {component_id}"),
            ));
        };
        let Some(info) = connector_tool_info(&component_id) else {
            return Err(R2cStepError::plain_non_retryable(
                "Error",
                format!("Connector Toolset: action '{component_id}' is not tool-eligible"),
            ));
        };

        let name_ov = action
            .get("nameOverride")
            .and_then(Value::as_str)
            .map(js_trim)
            .filter(|s| !s.is_empty());
        let base_name = name_ov
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("{vendor}_{comp_name}"));
        let mut final_name = base_name.clone();
        let mut n = 2usize;
        while used_names.contains(&final_name) {
            final_name = format!("{base_name}_{n}");
            n += 1;
        }
        used_names.insert(final_name.clone());

        let desc = action
            .get("descriptionOverride")
            .and_then(Value::as_str)
            .map(js_trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| info.description.clone());

        let tool: Arc<dyn AgentTool> = Arc::new(DerivedConnectorTool {
            name: final_name,
            description: desc,
            component_id,
            version,
            connector_instance_id: conn_id.to_string(),
            info,
            resolver: Arc::clone(resolver),
            counter: Arc::clone(&counter),
            parent_vertex_id: ctx.vertex_id.to_string(),
            parent_loop_iteration_path: ctx.loop_iteration_path.map(ToString::to_string),
        });
        descriptors.push(tool.descriptor());
        tools.push(tool);
    }

    ctx.state.emit_stream_log(
        ctx.vertex_id,
        "info",
        &format!("Connector Toolset exposed {} tool(s) from {vendor}", tools.len()),
        None,
    );
    ctx.state.insert_tools(ctx.vertex_id, tools);
    Ok(json!({ "tools": descriptors }))
}

// ── 3. kineticflux.agent@5 ───────────────────────────────────────────────────

pub fn max_transcript_bytes_for(window_tokens: u64) -> usize {
    let scaled = ((window_tokens as f64 / DEFAULT_WINDOW_TOKENS as f64)
        * DEFAULT_MAX_TRANSCRIPT_BYTES as f64)
        .floor() as usize;
    scaled.min(DEFAULT_MAX_TRANSCRIPT_BYTES)
}

fn with_unique_names(tools: Vec<Arc<dyn AgentTool>>) -> Vec<Arc<dyn AgentTool>> {
    let taken: HashSet<String> = tools.iter().map(|t| t.name().to_string()).collect();
    let mut used: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(tools.len());
    for tool in tools {
        let orig = tool.name().to_string();
        let mut name = orig.clone();
        let mut n = 2usize;
        while used.contains(&name) || (name != orig && taken.contains(&name)) {
            let suffix = format!("_{n}");
            let max_prefix = MAX_TOOL_NAME.saturating_sub(suffix.len());
            let prefix: String = orig.chars().take(max_prefix).collect();
            name = format!("{prefix}{suffix}");
            n += 1;
        }
        used.insert(name.clone());
        if name == orig {
            out.push(tool);
        } else {
            out.push(Arc::new(RenamedTool { inner: tool, name }));
        }
    }
    out
}

struct ExecutorTurn {
    assistant: ModelMessage,
    tool_messages: Vec<ModelMessage>,
}

fn text_of(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn cut_text(text: &str, max_bytes: usize, total_len: usize) -> String {
    let mut kept = text;
    let need_note = if total_len > text.chars().count() {
        NOTE_BYTES
    } else {
        0
    };
    if text.len() + need_note > max_bytes {
        let limit = max_bytes.saturating_sub(NOTE_BYTES);
        let mut end = limit.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        kept = &text[..end];
    }
    let kept_chars = kept.chars().count();
    if kept_chars == total_len {
        kept.to_string()
    } else {
        format!(
            "{kept}\n...[truncated {} more characters]",
            total_len.saturating_sub(kept_chars)
        )
    }
}

fn cap_tool_result(result: &Value, max_chars: usize, max_bytes: usize) -> Value {
    if let Value::String(s) = result {
        let chars = s.chars().count();
        if chars <= max_chars && s.len() <= max_bytes {
            return result.clone();
        }
        let prefix: String = s.chars().take(max_chars).collect();
        return Value::String(cut_text(&prefix, max_bytes, chars));
    }
    let serialized = serde_json::to_string(result).unwrap_or_default();
    let chars = serialized.chars().count();
    if chars <= max_chars && serialized.len() <= max_bytes {
        return result.clone();
    }
    let prefix: String = serialized.chars().take(max_chars).collect();
    Value::String(cut_text(&prefix, max_bytes, chars))
}

fn share_of(bytes: usize, parts: usize) -> usize {
    (bytes / parts.max(1)).max(MIN_PART_BYTES)
}

fn shorten_object(input: &Map<String, Value>, max_bytes: usize) -> Map<String, Value> {
    let keys_bytes: usize = input.keys().map(|k| k.len()).sum();
    let avail = (max_bytes as f64 * 0.8).floor() as usize;
    let each = avail.saturating_sub(keys_bytes) / input.len().max(1);
    if each >= NOTE_BYTES {
        let mut short = Map::new();
        for (k, v) in input {
            let txt = text_of(v);
            if txt.len() <= each {
                short.insert(k.clone(), v.clone());
            } else {
                short.insert(
                    k.clone(),
                    Value::String(cut_text(&txt, each, txt.chars().count())),
                );
            }
        }
        if serde_json::to_string(&short).map(|s| s.len()).unwrap_or(usize::MAX) <= max_bytes {
            return short;
        }
    }
    let full = serde_json::to_string(input).unwrap_or_default();
    let mut m = Map::new();
    m.insert(
        "shortened".to_string(),
        Value::String(cut_text(
            &full,
            (max_bytes / 2).saturating_sub(NOTE_BYTES),
            full.chars().count(),
        )),
    );
    m
}

fn patch_provider_content(
    content: &[Value],
    inputs: &[Option<Map<String, Value>>],
) -> Option<Vec<Value>> {
    let mut call_idx = 0usize;
    let mut out = Vec::with_capacity(content.len());
    for entry in content {
        let mut cloned = entry.clone();
        if let Some(obj) = cloned.as_object_mut() {
            if let Some(parts) = obj.get_mut("parts").and_then(Value::as_array_mut) {
                for part in parts.iter_mut() {
                    if let Some(pobj) = part.as_object_mut() {
                        if let Some(fc) = pobj.get_mut("functionCall").and_then(Value::as_object_mut)
                        {
                            let replacement = inputs.get(call_idx).and_then(|o| o.as_ref());
                            call_idx += 1;
                            if let Some(new_args) = replacement {
                                fc.insert("args".to_string(), Value::Object(new_args.clone()));
                                if pobj.contains_key("thoughtSignature") {
                                    pobj.insert(
                                        "thoughtSignature".to_string(),
                                        Value::String(UNSIGNED_SIGNATURE.to_string()),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            if let Some(tcs) = obj.get_mut("tool_calls").and_then(Value::as_array_mut) {
                for tc in tcs.iter_mut() {
                    if let Some(tcobj) = tc.as_object_mut() {
                        if tcobj.get("type").and_then(Value::as_str) == Some("function") {
                            let replacement = inputs.get(call_idx).and_then(|o| o.as_ref());
                            call_idx += 1;
                            if let Some(new_args) = replacement {
                                if let Some(func) =
                                    tcobj.get_mut("function").and_then(Value::as_object_mut)
                                {
                                    func.insert(
                                        "arguments".to_string(),
                                        Value::String(
                                            serde_json::to_string(new_args).unwrap_or_default(),
                                        ),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        out.push(cloned);
    }
    if call_idx == inputs.len() {
        Some(out)
    } else {
        None
    }
}

fn shorten_arguments(mut message: ModelMessage, max_bytes: usize) -> ModelMessage {
    let Some(calls) = message.tool_calls.clone() else {
        return message;
    };
    let sizes: Vec<usize> = calls
        .iter()
        .map(|c| serde_json::to_string(&c.input).map(|s| s.len()).unwrap_or(0))
        .collect();
    let total: usize = sizes.iter().sum();
    if total <= max_bytes {
        return message;
    }
    let share = share_of(max_bytes, calls.len());
    let shorter: Vec<Option<Map<String, Value>>> = calls
        .iter()
        .zip(sizes.iter())
        .map(|(c, &sz)| {
            if sz <= share {
                None
            } else {
                Some(shorten_object(&c.input, share))
            }
        })
        .collect();
    let new_calls: Vec<ModelToolCall> = calls
        .into_iter()
        .zip(shorter.iter())
        .map(|(mut c, sh)| {
            if let Some(new_in) = sh {
                c.input = new_in.clone();
            }
            c
        })
        .collect();
    message.tool_calls = Some(new_calls);
    let old_pc = message.provider_content.take();
    if let Some(mut pc) = old_pc {
        if !pc.bound_to_history {
            let old_len = serde_json::to_string(&pc.content).map(|s| s.len()).unwrap_or(0);
            if let Some(patched) = patch_provider_content(&pc.content, &shorter) {
                let new_len = serde_json::to_string(&patched).map(|s| s.len()).unwrap_or(usize::MAX);
                if new_len <= old_len.saturating_sub(total).saturating_add(max_bytes) {
                    pc.content = patched;
                    message.provider_content = Some(pc);
                }
            }
        }
    }
    message
}

fn may_have_taken_effect(msg: &ModelMessage) -> bool {
    msg.is_error == Some(true)
        && msg
            .tool_result
            .as_ref()
            .is_some_and(|v| text_of(v).starts_with(MAY_HAVE_TAKEN_EFFECT))
}

fn list_turn(turn: &ExecutorTurn, index: usize, max_chars: usize) -> String {
    let calls: Vec<String> = turn
        .assistant
        .tool_calls
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|call| {
            let answer = turn
                .tool_messages
                .iter()
                .find(|m| m.tool_call_id.as_deref() == Some(call.id.as_str()));
            let outcome = match answer {
                Some(a) if may_have_taken_effect(a) => "error, may have taken effect",
                Some(a) if a.is_error == Some(true) => "error",
                _ => "ok",
            };
            let args_json = serde_json::to_string(&call.input).unwrap_or_default();
            let capped = cap_tool_result(&Value::String(args_json), max_chars, usize::MAX);
            format!("{}({}) -> {outcome}", call.name, text_of(&capped))
        })
        .collect();
    format!("- Iteration {}: {}", index + 1, calls.join("; "))
}

fn turn_size_bytes(turn: &ExecutorTurn) -> usize {
    let assistant_bytes = if let Some(ref pc) = turn.assistant.provider_content {
        serde_json::to_string(&pc.content).map(|s| s.len()).unwrap_or(0)
    } else {
        turn.assistant.text.as_deref().map(str::len).unwrap_or(0)
            + turn
                .assistant
                .tool_calls
                .as_ref()
                .and_then(|t| serde_json::to_string(t).ok())
                .map(|s| s.len())
                .unwrap_or(0)
    };
    let tool_bytes: usize = turn
        .tool_messages
        .iter()
        .filter_map(|m| m.tool_result.as_ref())
        .map(|v| text_of(v).len())
        .sum();
    assistant_bytes + tool_bytes
}

struct AgentState {
    turns: Vec<ExecutorTurn>,
    listed: usize,
    shortened: usize,
    max_transcript_bytes: usize,
    tools: Vec<Arc<dyn AgentTool>>,
}

impl AgentState {
    fn max_list_bytes(&self) -> usize {
        ((self.max_transcript_bytes as f64 * LIST_SHARE).floor() as usize).max(MIN_LIST_BYTES)
    }

    fn list_text(&self) -> String {
        if self.listed == 0 {
            return String::new();
        }
        let max_lb = self.max_list_bytes();
        let whole = self.turns[..self.listed]
            .iter()
            .enumerate()
            .map(|(i, t)| list_turn(t, i, SHORTENED_CHARS))
            .collect::<Vec<_>>()
            .join("\n");
        if whole.len() <= max_lb {
            return whole;
        }
        let known: HashSet<&str> = self.tools.iter().map(|t| t.name()).collect();
        let lines: Vec<String> = self.turns[..self.listed]
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let s = list_turn(t, i, BRIEF_CHARS);
                cut_text(&s, max_lb / 2, s.chars().count())
            })
            .collect();
        let mut room = max_lb / 2;
        let mut first = lines.len();
        while first > 0 && lines[first - 1].len() + 1 <= room {
            first -= 1;
            room -= lines[first].len() + 1;
        }
        if first == 0 {
            return lines.join("\n");
        }
        let mut counts: Vec<(String, usize)> = Vec::new();
        let mut unclear = 0usize;
        for turn in &self.turns[..first] {
            for call in turn.assistant.tool_calls.as_deref().unwrap_or(&[]) {
                let name = if known.contains(call.name.as_str()) {
                    call.name.as_str()
                } else {
                    "unknown tool"
                };
                if let Some(entry) = counts.iter_mut().find(|(n, _)| n == name) {
                    entry.1 += 1;
                } else {
                    counts.push((name.to_string(), 1));
                }
            }
            unclear += turn
                .tool_messages
                .iter()
                .filter(|m| may_have_taken_effect(m))
                .count();
        }
        let counted = counts
            .iter()
            .map(|(n, c)| format!("{n} {c}x"))
            .collect::<Vec<_>>()
            .join(", ");
        let unclear_note = if unclear > 0 {
            format!(", {unclear} of the calls failed and may have taken effect")
        } else {
            String::new()
        };
        let mut out = vec![format!(
            "- Iterations 1 to {first}, only counted{unclear_note}. Check what was done before you repeat a call that changes something: {}",
            cut_text(&counted, (max_lb / 2).saturating_sub(250), counted.chars().count())
        )];
        out.extend_from_slice(&lines[first..]);
        out.join("\n")
    }

    fn build_messages(&self, prefix: &[ModelMessage]) -> Vec<ModelMessage> {
        let mut out = prefix.to_vec();
        if self.listed > 0 {
            out.push(ModelMessage::user(format!(
                "[{} earlier tool-use iteration(s), listed to save room. These calls were made; do not make them again only because their results are missing.]\n{}",
                self.listed,
                self.list_text()
            )));
        }
        for turn in &self.turns[self.listed..] {
            out.push(turn.assistant.clone());
            out.extend(turn.tool_messages.iter().cloned());
        }
        out
    }

    fn keep_transcript_small(&mut self) {
        let mut size: usize = self.turns[self.listed..]
            .iter()
            .map(turn_size_bytes)
            .sum::<usize>()
            + self.list_text().len();
        if size <= self.max_transcript_bytes {
            return;
        }
        let target = self.max_transcript_bytes / 2;
        let last = self.turns.len().saturating_sub(1);
        while size > target && self.shortened < last {
            let idx = self.shortened;
            size = size.saturating_sub(turn_size_bytes(&self.turns[idx]));
            for m in &mut self.turns[idx].tool_messages {
                if let Some(ref r) = m.tool_result {
                    m.tool_result = Some(cap_tool_result(r, SHORTENED_CHARS, usize::MAX));
                }
            }
            size += turn_size_bytes(&self.turns[idx]);
            self.shortened += 1;
        }
        let mut list_len = self.list_text().len();
        while size > target && self.listed < last {
            let idx = self.listed;
            let turn_sz = turn_size_bytes(&self.turns[idx]);
            let added = list_turn(&self.turns[idx], idx, SHORTENED_CHARS).len();
            let longer = self.max_list_bytes().min(list_len + added);
            size = size.saturating_add(longer).saturating_sub(list_len + turn_sz);
            list_len = longer;
            self.listed += 1;
        }
        for turn in &mut self.turns {
            if turn
                .assistant
                .provider_content
                .as_ref()
                .is_some_and(|pc| pc.bound_to_history)
            {
                turn.assistant.provider_content = None;
            }
        }
    }
}

fn emit_cancellation_block(ctx: &R2cStepContext<'_>) {
    ctx.state.emit_content_block(
        ctx.vertex_id,
        json!({
            "type": "error",
            "reason": "cancelled",
            "message": "Run cancelled mid-execution",
        }),
    );
}

fn record_agent_usage(
    ctx: &R2cStepContext<'_>,
    llm: &dyn crate::models::ModelClient,
    failed_calls: &[BillableModelUsage],
    usage: &ModelUsage,
) {
    for f in failed_calls {
        let mut fc = f.clone();
        fc.cache_creation_tokens = Some(fc.cache_creation_tokens.unwrap_or(0));
        fc.cache_read_tokens = Some(fc.cache_read_tokens.unwrap_or(0));
        ctx.state.record_usage(ctx.vertex_id, fc);
    }
    // Match runner/src/components/agent/agent.component.ts:230,237 — record aggregate
    // (or partial) usage unconditionally, even when all token counts are zero.
    let normalized = ModelUsage {
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        cache_creation_tokens: Some(usage.cache_creation_tokens.unwrap_or(0)),
        cache_read_tokens: Some(usage.cache_read_tokens.unwrap_or(0)),
        ..Default::default()
    };
    ctx.state
        .record_usage(ctx.vertex_id, stamp_client_identity(&normalized, llm));
}

async fn check_budget(checker: Option<&dyn BudgetChecker>) -> Result<(), R2cStepError> {
    if let Some(b) = checker {
        if let Err(err) = b.assert_can_proceed().await {
            return Err(R2cStepError::budget_exceeded(err));
        }
    }
    Ok(())
}

async fn run_agent(
    inputs: &Value,
    ctx: &R2cStepContext<'_>,
) -> Result<Value, R2cStepError> {
    let llm_vid = ctx.upstream_llm_vertex_id.ok_or_else(|| {
        R2cStepError::plain_non_retryable(
            "Error",
            "Agent requires an upstream Language Model connected to 'llm'",
        )
    })?;
    let llm = ctx.state.get_handle(llm_vid).ok_or_else(|| {
        R2cStepError::plain_non_retryable(
            "Error",
            format!("Agent: upstream Language Model '{llm_vid}' handle not found"),
        )
    })?;

    let user_input = inputs.get("input").and_then(Value::as_str).unwrap_or("");
    let system_prompt = inputs
        .get("systemPrompt")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_SYSTEM_PROMPT);
    let max_iterations = inputs
        .get("maxIterations")
        .and_then(Value::as_u64)
        .unwrap_or(15) as usize;
    let add_current_date = inputs
        .get("addCurrentDateTool")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let mut connected_tools: Vec<Arc<dyn AgentTool>> = Vec::new();
    for src_vid in &ctx.upstream_tool_vertex_ids {
        if let Some(list) = ctx.state.get_tools(src_vid) {
            connected_tools.extend(list);
        }
    }
    if connected_tools.is_empty() {
        if let Some(arr) = inputs.get("tools").and_then(Value::as_array) {
            let flat: Vec<&Value> = arr
                .iter()
                .flat_map(|item| match item.as_array() {
                    Some(inner) => inner.iter().collect::<Vec<_>>(),
                    None => vec![item],
                })
                .collect();
            for item in flat {
                if item.get("name").and_then(Value::as_str) == Some(CURRENT_DATE_TOOL) {
                    connected_tools.push(Arc::new(CurrentDateTool));
                }
            }
        }
    }

    let mut all_tools = Vec::new();
    if add_current_date && !connected_tools.iter().any(|t| t.name() == CURRENT_DATE_TOOL) {
        all_tools.push(Arc::new(CurrentDateTool) as Arc<dyn AgentTool>);
    }
    all_tools.extend(connected_tools);
    let tools = with_unique_names(all_tools);
    let tool_defs: Vec<ToolDef> = tools
        .iter()
        .map(|t| ToolDef {
            name: t.name().to_string(),
            description: t.description().to_string(),
            input_schema: t.input_schema(),
        })
        .collect();

    let mut system_parts = vec![system_prompt.to_string()];
    let mut history_non_sys = Vec::new();
    if let Some(hist) = inputs.get("history").and_then(Value::as_array) {
        for item in hist {
            let role = item.get("role").and_then(Value::as_str).unwrap_or("USER");
            let text = item.get("text").and_then(Value::as_str).unwrap_or("");
            match role {
                "SYSTEM" => system_parts.push(text.to_string()),
                "ASSISTANT" => history_non_sys.push(ModelMessage::assistant(
                    Some(text.to_string()),
                    None,
                    None,
                )),
                _ => history_non_sys.push(ModelMessage::user(text.to_string())),
            }
        }
    }
    let mut prefix = vec![ModelMessage::system(system_parts.join("\n\n"))];
    prefix.extend(history_non_sys);
    prefix.push(ModelMessage::user(user_input.to_string()));

    let max_transcript_bytes = llm
        .max_context_tokens()
        .map(max_transcript_bytes_for)
        .unwrap_or(DEFAULT_MAX_TRANSCRIPT_BYTES);
    let mut state = AgentState {
        turns: Vec::new(),
        listed: 0,
        shortened: 0,
        max_transcript_bytes,
        tools,
    };
    let mut total_usage = ModelUsage::default();
    let mut failed_calls: Vec<BillableModelUsage> = Vec::new();
    let clock = || {
        ctx.state
            .clock
            .as_ref()
            .map(|c| c())
            .unwrap_or_else(|| chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
    };

    for _iter in 0..max_iterations {
        if is_aborted(&ctx.cancel_rx) {
            record_agent_usage(ctx, llm.as_ref(), &failed_calls, &total_usage);
            emit_cancellation_block(ctx);
            return Err(r2d_err_code(
                "DOMException",
                Cow::Borrowed("20"),
                "The agent was stopped",
                false,
                true,
            ));
        }
        if let Err(err) = check_budget(ctx.budget_checker).await {
            record_agent_usage(ctx, llm.as_ref(), &failed_calls, &total_usage);
            return Err(err);
        }

        let messages = state.build_messages(&prefix);
        let chat_opts = ModelChatOptions {
            temperature: llm.default_temperature(),
            max_tokens: llm.default_max_tokens(),
            cancel_rx: ctx.cancel_rx.clone(),
        };
        let response = match llm.chat(&messages, &tool_defs, &chat_opts).await {
            Ok(r) => r,
            Err(err) => {
                failed_calls.extend(err.failed_calls.iter().cloned());
                if let Some(ref u) = err.usage {
                    add_model_usage(&mut total_usage, u);
                }
                record_agent_usage(ctx, llm.as_ref(), &failed_calls, &total_usage);
                if err.is_abort {
                    emit_cancellation_block(ctx);
                }
                return Err(R2cStepError::llm_err(err));
            }
        };
        failed_calls.extend(response.failed_calls.iter().cloned());
        add_model_usage(&mut total_usage, &response.usage);

        if matches!(
            response.stop_reason,
            StopReason::EndTurn | StopReason::Stop | StopReason::MaxTokens
        ) {
            if response.stop_reason == StopReason::MaxTokens {
                if response.text.as_deref().unwrap_or("").is_empty()
                    || !response.tool_calls.is_empty()
                {
                    record_agent_usage(ctx, llm.as_ref(), &failed_calls, &total_usage);
                    let src = AnswerSource {
                        label: llm.model(),
                        provider: llm.provider(),
                        usage: response.usage,
                    };
                    return Err(R2cStepError::llm_err(truncated_error(&src)));
                }
                ctx.state.emit_log(
                    ctx.vertex_id,
                    "warn",
                    "The answer was cut off at the output token limit. Raise \"Max Tokens\" on the Language Model step.",
                    None,
                );
            }
            let text = response.text.unwrap_or_default();
            if !text.is_empty() {
                ctx.state.emit_content_block(
                    ctx.vertex_id,
                    json!({ "type": "text-delta", "text": text }),
                );
            }
            record_agent_usage(ctx, llm.as_ref(), &failed_calls, &total_usage);
            return Ok(json!({ "response": text }));
        }

        // StopReason::ToolUse
        if let Some(ref text) = response.text {
            if !text.is_empty() {
                ctx.state.emit_content_block(
                    ctx.vertex_id,
                    json!({ "type": "text-delta", "text": text }),
                );
            }
        }

        let calls = response.tool_calls;
        let max_bytes = share_of(
            (state.max_transcript_bytes as f64 * RESULTS_SHARE).floor() as usize,
            calls.len(),
        );
        let tools_snapshot = state.tools.clone();
        let parent_scope = ctx.effect_scope.cloned().unwrap_or_else(EffectScope::root);

        let dispatched: Vec<(usize, Result<ModelMessage, R2cStepError>)> = stream::iter(
            calls.iter().cloned().enumerate(),
        )
        .map(|(idx, tc)| {
            let tools_ref = tools_snapshot.clone();
            let parent_scope_c = Arc::clone(&parent_scope);
            let clock_ref = &clock;
            async move {
                if is_aborted(&ctx.cancel_rx) {
                    emit_cancellation_block(ctx);
                    return (
                        idx,
                        Err(r2d_err_code(
                            "DOMException",
                            Cow::Borrowed("20"),
                            "The agent was stopped",
                            false,
                            true,
                        )),
                    );
                }
                let Some(tool) = tools_ref.iter().find(|t| t.name() == tc.name) else {
                    let msg = format!("Tool '{}' not found.", tc.name);
                    ctx.state.emit_content_block(
                        ctx.vertex_id,
                        json!({
                            "type": "tool-use",
                            "toolCallId": tc.id,
                            "toolName": tc.name,
                            "toolInput": Value::Object(tc.input.clone()),
                        }),
                    );
                    ctx.state.emit_content_block(
                        ctx.vertex_id,
                        json!({
                            "type": "tool-result",
                            "toolCallId": tc.id,
                            "isError": true,
                            "output": msg,
                        }),
                    );
                    return (idx, Ok(ModelMessage::tool(tc.id, tc.name, Value::String(msg), true)));
                };
                let args_val = Value::Object(tc.input.clone());
                let validated = match tool.validate_args(&args_val) {
                    Ok(v) => v,
                    Err(msg) => {
                        ctx.state.emit_content_block(
                            ctx.vertex_id,
                            json!({
                                "type": "tool-use",
                                "toolCallId": tc.id,
                                "toolName": tc.name,
                                "toolInput": args_val,
                            }),
                        );
                        ctx.state.emit_content_block(
                            ctx.vertex_id,
                            json!({
                                "type": "tool-result",
                                "toolCallId": tc.id,
                                "isError": true,
                                "output": msg,
                            }),
                        );
                        return (idx, Ok(ModelMessage::tool(tc.id, tc.name, Value::String(msg), true)));
                    }
                };
                ctx.state.emit_content_block(
                    ctx.vertex_id,
                    json!({
                        "type": "tool-use",
                        "toolCallId": tc.id,
                        "toolName": tc.name,
                        "toolInput": args_val,
                    }),
                );

                // Per-tool budget check OUTSIDE tool error catch so BudgetExceededError aborts run.
                if let Err(err) = check_budget(ctx.budget_checker).await {
                    return (idx, Err(err));
                }
                if is_aborted(&ctx.cancel_rx) {
                    emit_cancellation_block(ctx);
                    return (
                        idx,
                        Err(r2d_err_code(
                            "DOMException",
                            Cow::Borrowed("20"),
                            "The agent was stopped",
                            false,
                            true,
                        )),
                    );
                }

                let start = Instant::now();
                let raw_safety = tool.repeat_safety(&validated);
                let child_safety = if raw_safety == RepeatSafety::ReadOnly {
                    RepeatSafety::ReadOnly
                } else {
                    RepeatSafety::Unsafe
                };
                let (tool_scope, tool_guard) = parent_scope_c.begin_step(&tc.id, child_safety);
                if child_safety != RepeatSafety::ReadOnly {
                    if let Some(wg) = ctx.write_guard {
                        if let Err(err) = wg.before_write(ctx.vertex_id, false).await {
                            tool_guard.finish_err(&ErrorEvidence {
                                proven_not_applied: true,
                                ..Default::default()
                            });
                            return match err {
                                WriteGuardError::TakenOver => (idx, Err(R2cStepError::taken_over())),
                                WriteGuardError::Cancelled => {
                                    emit_cancellation_block(ctx);
                                    (
                                        idx,
                                        Err(r2d_err_code(
                                            "DOMException",
                                            Cow::Borrowed("20"),
                                            "The agent was stopped",
                                            false,
                                            true,
                                        )),
                                    )
                                }
                                WriteGuardError::Other(msg) => {
                                    let dur = start.elapsed().as_millis() as u64;
                                    ctx.state.emit_content_block(
                                        ctx.vertex_id,
                                        json!({
                                            "type": "tool-result",
                                            "toolCallId": tc.id,
                                            "isError": true,
                                            "output": msg,
                                            "durationMs": dur,
                                        }),
                                    );
                                    ctx.state.emit_content_block(
                                        ctx.vertex_id,
                                        json!({
                                            "type": "error",
                                            "reason": "tool-error",
                                            "message": msg,
                                        }),
                                    );
                                    let capped = cap_tool_result(
                                        &Value::String(msg),
                                        DEFAULT_MAX_TOOL_RESULT_CHARS,
                                        max_bytes,
                                    );
                                    (idx, Ok(ModelMessage::tool(tc.id, tc.name, capped, true)))
                                }
                            };
                        }
                    }
                    if is_aborted(&ctx.cancel_rx) {
                        tool_guard.finish_err(&ErrorEvidence {
                            proven_not_applied: true,
                            ..Default::default()
                        });
                        emit_cancellation_block(ctx);
                        return (
                            idx,
                            Err(r2d_err_code(
                                "DOMException",
                                Cow::Borrowed("20"),
                                "The agent was stopped",
                                false,
                                true,
                            )),
                        );
                    }
                }

                let mut http_opts_call = build_http_opts(ctx, Duration::from_secs(30));
                http_opts_call.effect_scope = Some(Arc::clone(&tool_scope));
                http_opts_call.write_guard = if child_safety != RepeatSafety::ReadOnly {
                    ctx.write_guard.map(|g| HttpWriteGuard {
                        guard: Arc::clone(g),
                        vertex_id: ctx.vertex_id.to_string(),
                        harmless: false,
                    })
                } else {
                    None
                };
                let tctx = ToolCallContext {
                    flow_run_id: ctx.flow_run_id,
                    organization_id: ctx.organization_id,
                    agent_vertex_id: ctx.vertex_id,
                    cancel_rx: ctx.cancel_rx.clone(),
                    http_opts: &http_opts_call,
                    witness: ctx.witness,
                    clock: clock_ref,
                    effect_scope: Some(&tool_scope),
                    write_guard: ctx.write_guard,
                };
                match tool.invoke(validated, &tctx).await {
                    Ok(res) => {
                        tool_guard.finish_ok();
                        let dur = start.elapsed().as_millis() as u64;
                        ctx.state.emit_content_block(
                            ctx.vertex_id,
                            json!({
                                "type": "tool-result",
                                "toolCallId": tc.id,
                                "output": res,
                                "durationMs": dur,
                            }),
                        );
                        let capped = cap_tool_result(&res, DEFAULT_MAX_TOOL_RESULT_CHARS, max_bytes);
                        (idx, Ok(ModelMessage::tool(tc.id, tc.name, capped, false)))
                    }
                    Err(err) if err.taken_over => {
                        tool_guard.finish_err(&err.evidence);
                        (idx, Err(R2cStepError::taken_over()))
                    }
                    Err(err) if err.is_abort => {
                        tool_guard.finish_err(&err.evidence);
                        emit_cancellation_block(ctx);
                        (
                            idx,
                            Err(r2d_err_code(
                                "DOMException",
                                Cow::Borrowed("20"),
                                "The agent was stopped",
                                false,
                                true,
                            )),
                        )
                    }
                    Err(err) => {
                        let dur = start.elapsed().as_millis() as u64;
                        tool_guard.finish_err(&err.evidence);
                        let unsafe_now = parent_scope_c.unsafe_steps().contains(&tc.id);
                        let err_msg = if unsafe_now {
                            format!("{MAY_HAVE_TAKEN_EFFECT}\n{}", err.message)
                        } else {
                            err.message
                        };
                        ctx.state.emit_content_block(
                            ctx.vertex_id,
                            json!({
                                "type": "tool-result",
                                "toolCallId": tc.id,
                                "isError": true,
                                "output": err_msg,
                                "durationMs": dur,
                            }),
                        );
                        ctx.state.emit_content_block(
                            ctx.vertex_id,
                            json!({
                                "type": "error",
                                "reason": "tool-error",
                                "message": err_msg,
                            }),
                        );
                        let capped = cap_tool_result(
                            &Value::String(err_msg),
                            DEFAULT_MAX_TOOL_RESULT_CHARS,
                            max_bytes,
                        );
                        (idx, Ok(ModelMessage::tool(tc.id, tc.name, capped, true)))
                    }
                }
            }
        })
        .buffer_unordered(DEFAULT_MAX_TOOL_CONCURRENCY)
        .collect()
        .await;

        let mut ordered: Vec<(usize, Result<ModelMessage, R2cStepError>)> = dispatched;
        ordered.sort_by_key(|(i, _)| *i);
        let mut tool_messages = Vec::with_capacity(ordered.len());
        for (_, r) in ordered {
            match r {
                Ok(m) => tool_messages.push(m),
                Err(e) => {
                    record_agent_usage(ctx, llm.as_ref(), &failed_calls, &total_usage);
                    return Err(e);
                }
            }
        }

        let assistant_msg = shorten_arguments(
            ModelMessage {
                role: ModelRole::Assistant,
                text: response.text.filter(|s| !s.is_empty()),
                images: None,
                tool_calls: Some(calls),
                provider_content: response.provider_content,
                tool_call_id: None,
                tool_name: None,
                tool_result: None,
                is_error: None,
            },
            (state.max_transcript_bytes as f64 * ARGUMENTS_SHARE).floor() as usize,
        );
        state.turns.push(ExecutorTurn {
            assistant: assistant_msg,
            tool_messages,
        });
        state.keep_transcript_small();
    }

    record_agent_usage(ctx, llm.as_ref(), &failed_calls, &total_usage);
    Err(r2d_err_code(
        "AgentMaxIterationsError",
        Cow::Borrowed("ENGINE_VERTEX_FAILED"),
        format!("Agent exceeded maximum iterations ({max_iterations})."),
        false,
        false,
    ))
}

#[allow(dead_code)]
fn _unused_model_client_err(_: ModelClientError) {}
