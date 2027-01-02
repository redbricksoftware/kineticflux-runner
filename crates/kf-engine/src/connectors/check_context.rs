//! What a connection check needs to run the code of a step: a check signs in exactly as the step does.

use serde_json::{json, Value};
use tokio::sync::watch;

use crate::connectors::registry::ConnectorContext;
use crate::http_guard::{EffectWitness, HttpGuardOptions};
use crate::runtime_services::ResolvedConnectorCreds;

pub struct CheckContext {
    creds: ResolvedConnectorCreds,
    http_opts: HttpGuardOptions,
    inputs: Value,
    witness: EffectWitness,
    cancel_rx: Option<watch::Receiver<bool>>,
}

impl CheckContext {
    pub fn new(vendor: &str, auth_type: &str, creds: Value, http_opts: HttpGuardOptions) -> Self {
        let creds = ResolvedConnectorCreds { vendor: Some(vendor.to_string()), auth_type: auth_type.to_string(), creds };
        let cancel_rx = http_opts.cancel_rx.clone();
        Self { creds, http_opts, inputs: json!({}), witness: EffectWitness::default(), cancel_rx }
    }

    pub fn step(&self) -> ConnectorContext<'_> {
        ConnectorContext {
            component_id: "connection-check",
            version: 1,
            inputs: &self.inputs,
            raw_inputs: &self.inputs,
            connection: Some(&self.creds),
            http_opts: &self.http_opts,
            witness: &self.witness,
            cancel_rx: self.cancel_rx.clone(),
            clock: &now,
            flow_run_id: "connection-check",
            vertex_id: "connection-check",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        }
    }
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
