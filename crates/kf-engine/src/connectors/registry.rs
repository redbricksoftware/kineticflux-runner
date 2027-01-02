//! Zero-conflict connector group registry.
//!
//! To add a new connector group (e.g. `g2`, `g6a`):
//! 1. Create `crates/kf-engine/src/connectors/groups/<group>/mod.rs` exposing `pub fn entries() -> Vec<ConnectorStepEntry>`.
//! 2. Add `pub mod <group>;` and `out.extend(<group>::entries());` in `crates/kf-engine/src/connectors/groups/mod.rs`.
//! 3. Add a group replay test `crates/kf-proof/tests/r4_<group>.rs`.
//! No edits to `engine.rs`, `kf-worker`, `input_schema.rs`, or `helpers.rs` are needed.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;

use serde_json::{Map, Value};
use tokio::sync::watch;

use crate::components::declarative_v1::{run_declarative_v1_at, ConnectorDescriptionV1};
use crate::components::triggers::EventFilterArgs;
use crate::connectors::helpers::ConnectorError;
use crate::http_guard::{EffectWitness, HttpGuardOptions};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorKind {
    Action,
    Trigger,
}

#[derive(Clone, Copy)]
pub enum RepeatSafetyRule {
    Static(RepeatSafety),
    Dynamic(fn(&Value) -> RepeatSafety),
}

pub struct ConnectorContext<'a> {
    pub component_id: &'a str,
    pub version: u64,
    pub inputs: &'a Value,
    pub raw_inputs: &'a Value,
    pub connection: Option<&'a ResolvedConnectorCreds>,
    pub http_opts: &'a HttpGuardOptions,
    pub witness: &'a EffectWitness,
    pub cancel_rx: Option<watch::Receiver<bool>>,
    pub clock: &'a (dyn Fn() -> String + Send + Sync),
    pub flow_run_id: &'a str,
    pub vertex_id: &'a str,
    pub loop_iteration_path: Option<&'a str>,
    pub idempotency_scope: Option<&'a str>,
    /// Test-only: skip sleeping inside `wait_out_rate_limits` (still enforces MAX_WAITS & caps).
    pub instant_rate_limit_sleep: bool,
}

impl<'a> ConnectorContext<'a> {
    /// Current clock timestamp in epoch milliseconds (from `self.clock`).
    pub fn now_ms(&self) -> i64 {
        let iso = (self.clock)();
        chrono::DateTime::parse_from_rfc3339(&iso)
            .map(|dt| dt.timestamp_millis())
            .unwrap_or_else(|_| chrono::Utc::now().timestamp_millis())
    }

    pub fn idempotency_context(&self) -> crate::connectors::idempotency::IdempotencyContext<'_> {
        crate::connectors::idempotency::IdempotencyContext {
            flow_run_id: self.flow_run_id,
            vertex_id: self.vertex_id,
            loop_iteration_path: self.loop_iteration_path,
            idempotency_scope: self.idempotency_scope,
        }
    }
}

pub type BoxConnectorFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Value, ConnectorError>> + Send + 'a>>;
pub type NativeStepFn = for<'a> fn(&'a ConnectorContext<'a>) -> BoxConnectorFuture<'a>;

pub enum ConnectorRunner {
    /// Closed declarative format v1 JSON description (parsed and cached once).
    Declarative(&'static str),
    /// Hand-written Rust connector step on shared helpers.
    Native(NativeStepFn),
}

pub struct ConnectorStepEntry {
    pub component_id: &'static str,
    pub version: u64,
    pub kind: ConnectorKind,
    pub repeat_safety: RepeatSafetyRule,
    pub event_filter: Option<fn(&EventFilterArgs<'_>) -> bool>,
    pub runner: ConnectorRunner,
}

struct RegistryIndex {
    entries: Vec<ConnectorStepEntry>,
    by_id: HashMap<&'static str, usize>,
    versions: Vec<(&'static str, u64)>,
    decl_cache: Vec<OnceLock<ConnectorDescriptionV1>>,
}

fn registry() -> &'static RegistryIndex {
    static REG: OnceLock<RegistryIndex> = OnceLock::new();
    REG.get_or_init(|| {
        let entries = crate::connectors::groups::all_entries();
        let mut by_id = HashMap::with_capacity(entries.len());
        let mut versions = Vec::with_capacity(entries.len());
        let mut decl_cache = Vec::with_capacity(entries.len());
        for (idx, e) in entries.iter().enumerate() {
            assert!(
                by_id.insert(e.component_id, idx).is_none(),
                "duplicate connector registration for {}",
                e.component_id
            );
            versions.push((e.component_id, e.version));
            decl_cache.push(OnceLock::new());
        }
        RegistryIndex {
            entries,
            by_id,
            versions,
            decl_cache,
        }
    })
}

pub fn all_versions() -> &'static [(&'static str, u64)] {
    &registry().versions
}

pub fn component_version(component_id: &str) -> Option<u64> {
    let reg = registry();
    reg.by_id.get(component_id).map(|&idx| reg.entries[idx].version)
}

pub fn is_connector_step(component_id: &str) -> bool {
    registry().by_id.contains_key(component_id)
}

pub fn is_connector_trigger(component_id: &str) -> bool {
    let reg = registry();
    reg.by_id
        .get(component_id)
        .is_some_and(|&idx| reg.entries[idx].kind == ConnectorKind::Trigger)
}

pub fn trigger_event_filter(component_id: &str) -> Option<fn(&EventFilterArgs<'_>) -> bool> {
    let reg = registry();
    reg.by_id
        .get(component_id)
        .and_then(|&idx| reg.entries[idx].event_filter)
}

pub fn repeat_safety(component_id: &str, inputs: &Value) -> RepeatSafety {
    let reg = registry();
    let Some(&idx) = reg.by_id.get(component_id) else {
        return RepeatSafety::Unsafe;
    };
    match reg.entries[idx].repeat_safety {
        RepeatSafetyRule::Static(s) => s,
        RepeatSafetyRule::Dynamic(f) => f(inputs),
    }
}

pub fn connector_kind(component_id: &str) -> Option<ConnectorKind> {
    let reg = registry();
    reg.by_id.get(component_id).map(|&idx| reg.entries[idx].kind)
}

pub async fn execute(ctx: &ConnectorContext<'_>) -> Result<Value, ConnectorError> {
    let reg = registry();
    let Some(&idx) = reg.by_id.get(ctx.component_id) else {
        return Err(ConnectorError::plain(
            "ENGINE_VERTEX_FAILED",
            "engine",
            format!("Unknown connector step '{}'", ctx.component_id),
        ));
    };
    let entry = &reg.entries[idx];
    let result = match &entry.runner {
        ConnectorRunner::Native(f) => f(ctx).await,
        ConnectorRunner::Declarative(spec_json) => {
            let desc = reg.decl_cache[idx].get_or_init(|| {
                ConnectorDescriptionV1::parse_and_validate(spec_json).unwrap_or_else(|e| {
                    panic!("invalid declarative spec for {}: {e}", entry.component_id)
                })
            });
            let empty_map = Map::new();
            let inputs_map = ctx.inputs.as_object().unwrap_or(&empty_map);
            let conn = ctx.connection.ok_or_else(|| {
                let inst_id = ctx
                    .inputs
                    .get("connectorInstanceId")
                    .or_else(|| ctx.raw_inputs.get("connectorInstanceId"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let msg = match inst_id {
                    Some(id) => format!("Connector instance not found: {id}"),
                    None => format!(
                        "{} requires a connected credential instance",
                        desc.vendor_display_name
                    ),
                };
                ConnectorError::plain("CONNECTOR_AUTH_FAILED", &desc.vendor, msg)
            })?;
            let creds_map = conn.creds.as_object().unwrap_or(&empty_map);
            run_declarative_v1_at(
                desc,
                inputs_map,
                &conn.auth_type,
                creds_map,
                ctx.http_opts,
                ctx.witness,
                None,
                None,
                Some(ctx.now_ms()),
            )
            .await
            .map_err(|e| ConnectorError {
                code: e.code,
                vendor: e.vendor,
                message: e.message,
                retryable: e.retryable,
                repeat_unsafe: e.repeat_unsafe,
                status: e.status,
                retry_after_ms: e.retry_after_ms,
                vendor_error: None,
            })
        }
    };
    match result {
        Ok(val) => {
            let writes = repeat_safety(ctx.component_id, ctx.inputs) != RepeatSafety::ReadOnly;
            crate::output_schema::validate_connector_output(ctx.component_id, &val, writes)?;
            Ok(val)
        }
        Err(e) => Err(e),
    }
}
