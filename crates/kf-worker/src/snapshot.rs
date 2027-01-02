use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use kf_engine::engine::{RunSnapshot, SnapshotEdge, SnapshotNode};
use kf_engine::hash::{compute_vertex_config_hash, IncomingEdgeRef};
use kf_engine::raw_json::{RawJson, DEFAULT_MAX_DEPTH};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::metrics::WorkerMetrics;
use crate::run_source::{FlowRunRecord, RunSource};
use crate::svc_client::{SvcClientError, SvcInternalClient};

pub const NOT_SHOWN: &str = "not-shown";

fn is_uuid(s: &str) -> bool {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .expect("uuid regex")
    });
    re.is_match(s)
}

/// Checks whether a JSON value survives Postgres `jsonb` storage unchanged
/// (no NUL characters in keys or string values; numbers finite).
pub fn is_storable_unchanged(val: &Value) -> bool {
    match val {
        Value::Null | Value::Bool(_) => true,
        Value::Number(n) => n.as_f64().is_some_and(|f| f.is_finite()),
        Value::String(s) => !s.contains('\0'),
        Value::Array(_) | Value::Object(_) => {
            let mut stack = vec![val];
            while let Some(cur) = stack.pop() {
                match cur {
                    Value::Null | Value::Bool(_) => {}
                    Value::Number(n) => {
                        if !n.as_f64().is_some_and(|f| f.is_finite()) {
                            return false;
                        }
                    }
                    Value::String(s) => {
                        if s.contains('\0') {
                            return false;
                        }
                    }
                    Value::Array(arr) => {
                        for item in arr {
                            stack.push(item);
                        }
                    }
                    Value::Object(map) => {
                        for (k, v) in map {
                            if k.contains('\0') {
                                return false;
                            }
                            stack.push(v);
                        }
                    }
                }
            }
            true
        }
    }
}

/// Replaces NUL characters (`\0`) with `U+FFFD` in a plain text string destined for Postgres.
pub fn sanitize_pg_text(s: &str) -> String {
    if s.contains('\0') {
        s.replace('\0', "\u{FFFD}")
    } else {
        s.to_string()
    }
}

/// Replaces NUL characters (`\0`) with `U+FFFD` across all string values and keys iteratively
/// (never overflows the call stack on deeply nested JSON).
pub fn with_storable_text(val: &Value) -> Value {
    let mut out = val.clone();
    let mut stack: Vec<&mut Value> = vec![&mut out];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::String(s) => {
                if s.contains('\0') {
                    *s = s.replace('\0', "\u{FFFD}");
                }
            }
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                if map.keys().any(|k| k.contains('\0')) {
                    let old = std::mem::take(map);
                    for (k, v) in old {
                        map.insert(sanitize_pg_text(&k), v);
                    }
                }
                for v in map.values_mut() {
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
    out
}

/// BFS over reverse edges keeping only `target_vertex_id` and its transitive ancestors
/// (`runner/src/worker/sliceUpstream.ts`).
pub fn slice_upstream(
    nodes: &[SnapshotNode],
    edges: &[SnapshotEdge],
    target_vertex_id: &str,
) -> Result<(Vec<SnapshotNode>, Vec<SnapshotEdge>), String> {
    if !nodes.iter().any(|n| n.id == target_vertex_id) {
        return Err(format!(
            "sliceUpstream: target vertex '{target_vertex_id}' not in graph"
        ));
    }
    let mut upstream: HashMap<&str, Vec<&str>> = HashMap::new();
    for n in nodes {
        upstream.entry(n.id.as_str()).or_default();
    }
    for e in edges {
        upstream
            .entry(e.target.as_str())
            .or_default()
            .push(e.source.as_str());
    }
    let mut keep = HashSet::new();
    let mut q = VecDeque::new();
    q.push_back(target_vertex_id);
    while let Some(id) = q.pop_front() {
        if !keep.insert(id) {
            continue;
        }
        if let Some(parents) = upstream.get(id) {
            for &p in parents {
                q.push_back(p);
            }
        }
    }
    let kept_nodes = nodes
        .iter()
        .filter(|n| keep.contains(n.id.as_str()))
        .cloned()
        .collect();
    let kept_edges = edges
        .iter()
        .filter(|e| keep.contains(e.source.as_str()) && keep.contains(e.target.as_str()))
        .cloned()
        .collect();
    Ok((kept_nodes, kept_edges))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotValidationError {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_ref_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SecretBinding {
    pub node_id: String,
    pub input_name: String,
    pub secret_ref_id: String,
}

#[derive(Debug, Clone)]
pub struct StepUpgradeRecord {
    pub component_id: String,
    pub from: u64,
    pub to: u64,
    pub status: String,
}

pub struct PreparedRun {
    pub snapshot: RunSnapshot,
    pub secret_values_by_path: HashMap<String, String>,
    pub secret_values_by_ref_id: HashMap<String, String>,
    pub vertex_config_hashes: BTreeMap<String, String>,
    pub upgrades: Vec<StepUpgradeRecord>,
}

pub enum SnapshotPrepOutcome {
    Ready(PreparedRun),
    ValidationFailed(Vec<SnapshotValidationError>),
    InfraError {
        code: &'static str,
        error_type: &'static str,
        message: String,
        retryable: bool,
    },
}

/// Default manifest-declared `SECRET` / `SECRET_FILE` input fields (matches `manifests.generated.js`).
pub fn default_manifest_secret_inputs() -> HashMap<String, Vec<String>> {
    let mut map = HashMap::new();
    map.insert(
        "auth0.auth0_create_user".to_string(),
        vec!["password".to_string()],
    );
    map
}

/// Single rule matching `shared-dto/src/flow-graph/secretInputs.ts`:
/// only fields explicitly declared `SECRET` / `SECRET_FILE` in the component manifest count.
pub fn secret_inputs_of(
    raw_snapshot: &Value,
    manifest_secret_inputs: &HashMap<String, Vec<String>>,
    vertex_allowlist: Option<&HashSet<&str>>,
) -> Vec<SecretBinding> {
    let mut found = Vec::new();
    let Some(raw_nodes) = raw_snapshot.get("nodes").and_then(Value::as_array) else {
        return found;
    };
    for node in raw_nodes {
        if node.get("type").and_then(Value::as_str) != Some("component") {
            continue;
        }
        let Some(node_id) = node.get("id").and_then(Value::as_str) else {
            continue;
        };
        if vertex_allowlist.is_some_and(|allow| !allow.contains(node_id)) {
            continue;
        }
        let data = node.get("data").and_then(Value::as_object);
        let component_id = node
            .get("componentId")
            .and_then(Value::as_str)
            .or_else(|| data.and_then(|d| d.get("componentId")).and_then(Value::as_str));
        let Some(cid) = component_id else {
            continue;
        };
        let Some(secret_fields) = manifest_secret_inputs.get(cid) else {
            continue;
        };
        let Some(d) = data else {
            continue;
        };
        for input_name in secret_fields {
            if let Some(val) = d.get(input_name).and_then(Value::as_str) {
                if !val.is_empty() {
                    found.push(SecretBinding {
                        node_id: node_id.to_string(),
                        input_name: input_name.clone(),
                        secret_ref_id: val.to_string(),
                    });
                }
            }
        }
    }
    found
}

pub(crate) fn parse_nodes_and_edges(raw: &Value) -> Result<(Vec<SnapshotNode>, Vec<SnapshotEdge>), String> {
    let Some(obj) = raw.as_object() else {
        return Err("snapshot is not an object".to_string());
    };
    let Some(raw_nodes) = obj.get("nodes").and_then(Value::as_array) else {
        return Err("snapshot missing nodes array".to_string());
    };
    let Some(raw_edges) = obj.get("edges").and_then(Value::as_array) else {
        return Err("snapshot missing edges array".to_string());
    };
    let mut nodes = Vec::with_capacity(raw_nodes.len());
    for rn in raw_nodes {
        let id = rn
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "node missing id".to_string())?
            .to_string();
        let data = rn.get("data").cloned().unwrap_or_else(|| json!({}));
        let component_id = rn
            .get("componentId")
            .and_then(Value::as_str)
            .or_else(|| data.get("componentId").and_then(Value::as_str))
            .unwrap_or("")
            .to_string();
        if component_id.is_empty() {
            continue;
        }
        let component_version = rn
            .get("componentVersion")
            .cloned()
            .or_else(|| data.get("componentVersion").cloned())
            .unwrap_or_else(|| Value::from(1));
        nodes.push(SnapshotNode {
            id,
            component_id,
            component_version,
            data,
        });
    }
    let mut edges = Vec::with_capacity(raw_edges.len());
    for re in raw_edges {
        let Some(source) = re.get("source").and_then(Value::as_str) else {
            continue;
        };
        let Some(target) = re.get("target").and_then(Value::as_str) else {
            continue;
        };
        let source_handle = re
            .get("sourceHandle")
            .and_then(Value::as_str)
            .unwrap_or("out")
            .to_string();
        let target_handle = re
            .get("targetHandle")
            .and_then(Value::as_str)
            .unwrap_or("in")
            .to_string();
        let kind = re.get("kind").and_then(Value::as_str).map(str::to_owned);
        edges.push(SnapshotEdge {
            source: source.to_string(),
            source_handle,
            target: target.to_string(),
            target_handle,
            kind,
        });
    }
    Ok((nodes, edges))
}

fn live_component_version(component_id: &str) -> Option<u64> {
    kf_engine::engine::expected_component_version(component_id)
}

fn parse_version_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// The steps whose output another run has made already.
pub(crate) fn reused_steps(seed_outputs: Option<&Value>) -> HashSet<&str> {
    let seeds = seed_outputs.and_then(Value::as_object);
    seeds.into_iter().flatten().filter(|(_, output)| output.is_object()).map(|(id, _)| id.as_str()).collect()
}

/// The first step that has to run and is of a version that this program does not have, with its version and ours.
pub(crate) fn unfit_step<'a>(nodes: &'a [SnapshotNode], reused: &HashSet<&str>) -> Option<(&'a SnapshotNode, u64, u64)> {
    nodes.iter().filter(|node| !reused.contains(node.id.as_str())).find_map(|node| {
        let live = live_component_version(&node.component_id)?;
        let saved = parse_version_u64(&node.component_version).unwrap_or(1);
        (!kf_engine::engine::is_supported_component_version(&node.component_id, saved)).then_some((node, saved, live))
    })
}

/// Checks step upgrade status (from S2 `prepared_steps` when present) and live version
/// compatibility on non-reused steps BEFORE any secret resolution (`07:29`/`07:32 manager:`).
/// `kf-worker` never runs graph migrators itself; `svc` owns graph upgrades.
fn check_step_versions_before_secrets(
    nodes: &[SnapshotNode],
    seed_outputs: Option<&Value>,
    prepared_steps: Option<&Value>,
    metrics: &WorkerMetrics,
) -> Result<(), (&'static str, String, bool)> {
    let reused_ids = reused_steps(seed_outputs);

    // 1. Honor S2 `prepared_steps` verdicts for non-reused vertices (if provided).
    if let Some(entries) = prepared_steps.and_then(Value::as_array) {
        for entry in entries {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            let vertex_id = obj
                .get("vertexId")
                .or_else(|| obj.get("nodeId"))
                .and_then(Value::as_str);
            if let Some(vid) = vertex_id {
                if reused_ids.contains(vid) {
                    continue;
                }
            }
            let cid = obj
                .get("componentId")
                .and_then(Value::as_str)
                .unwrap_or("");
            let status = obj.get("status").and_then(Value::as_str).unwrap_or("");
            let step_ver = obj
                .get("version")
                .or_else(|| obj.get("from"))
                .and_then(parse_version_u64)
                .unwrap_or(0);
            let live = live_component_version(cid);
            match status {
                "decide" | "failed" => {
                    metrics.inc_step_upgrade(cid, step_ver, live.unwrap_or(0), status);
                    let msg = obj
                        .get("reason")
                        .or_else(|| obj.get("message"))
                        .and_then(Value::as_str)
                        .unwrap_or("Component upgrade requires user decision or failed");
                    return Err(("COMPONENT_UPGRADE", msg.to_string(), false));
                }
                "newer" => {
                    // Per 07:32 manager: ignore `newer` when version is supported by this worker.
                    if !kf_engine::engine::is_supported_component_version(cid, step_ver) {
                        metrics.inc_step_upgrade(cid, step_ver, live.unwrap_or(0), "newer");
                        let msg = format!(
                            "Step '{}' uses {} v{}, newer than worker live v{}",
                            vertex_id.unwrap_or("?"),
                            cid,
                            step_ver,
                            live.unwrap_or(0)
                        );
                        return Err(("COMPONENT_UPGRADE", msg, true));
                    }
                }
                _ => {}
            }
        }
    }

    // 2. Check node versions against this worker's live versions.
    if let Some((node, saved, live)) = unfit_step(nodes, &reused_ids) {
        if saved > live {
            metrics.inc_step_upgrade(&node.component_id, saved, live, "newer");
            return Err((
                "OUTDATED_VERTEX",
                format!(
                    "Step '{}' uses {} v{}, newer than worker live v{}",
                    node.id, node.component_id, saved, live
                ),
                true,
            ));
        }
        metrics.inc_step_upgrade(&node.component_id, saved, live, "outdated");
        return Err((
            "OUTDATED_VERTEX",
            format!(
                "Step '{}' uses {} v{}, older than worker live v{}",
                node.id, node.component_id, saved, live
            ),
            false,
        ));
    }
    Ok(())
}

/// Full snapshot preparation matching `runner/src/worker/loadSnapshotForRun.ts`.
pub async fn load_snapshot_for_run(
    run: &FlowRunRecord,
    run_source: &dyn RunSource,
    svc: Option<&SvcInternalClient>,
    metrics: &WorkerMetrics,
) -> SnapshotPrepOutcome {
    let defaults = default_manifest_secret_inputs();
    load_snapshot_for_run_with_manifests(run, run_source, svc, metrics, &defaults).await
}

pub async fn load_snapshot_for_run_with_manifests(
    run: &FlowRunRecord,
    run_source: &dyn RunSource,
    svc: Option<&SvcInternalClient>,
    metrics: &WorkerMetrics,
    manifest_secret_inputs: &HashMap<String, Vec<String>>,
) -> SnapshotPrepOutcome {
    // R1h.2: reject >512-level nesting in trigger inputs or seed outputs before execution.
    if let Err(err) = kf_engine::raw_json::check_value_depth(&run.inputs, DEFAULT_MAX_DEPTH) {
        return SnapshotPrepOutcome::InfraError {
            code: "INVALID_INPUT",
            error_type: "EngineError",
            message: err.to_string(),
            retryable: false,
        };
    }
    if let Some(ref seeds) = run.seed_outputs {
        if let Err(err) = kf_engine::raw_json::check_value_depth(seeds, DEFAULT_MAX_DEPTH) {
            return SnapshotPrepOutcome::InfraError {
                code: "INVALID_INPUT",
                error_type: "EngineError",
                message: err.to_string(),
                retryable: false,
            };
        }
    }
    let (all_nodes, all_edges) = match parse_nodes_and_edges(&run.flow_snapshot) {
        Ok(pair) => pair,
        Err(_) => {
            return SnapshotPrepOutcome::ValidationFailed(vec![SnapshotValidationError {
                code: "EMPTY_GRAPH".to_string(),
                reason: Some("SOURCE_EMPTY".to_string()),
                node_id: None,
                input_name: None,
                secret_ref_id: None,
            }]);
        }
    };
    if all_nodes.is_empty() {
        return SnapshotPrepOutcome::ValidationFailed(vec![SnapshotValidationError {
            code: "EMPTY_GRAPH".to_string(),
            reason: Some("SOURCE_EMPTY".to_string()),
            node_id: None,
            input_name: None,
            secret_ref_id: None,
        }]);
    }

    // Partial runs slice upstream before resolving any secrets.
    let (sliced_nodes, sliced_edges) = if let Some(ref target) = run.target_vertex_id {
        match slice_upstream(&all_nodes, &all_edges, target) {
            Ok(pair) => pair,
            Err(msg) => {
                return SnapshotPrepOutcome::InfraError {
                    code: "ENGINE_INVALID_GRAPH",
                    error_type: "EngineError",
                    message: msg,
                    retryable: false,
                };
            }
        }
    } else {
        (all_nodes.clone(), all_edges.clone())
    };

    // Compute per-vertex config hashes on the STORED graph (matches svc partial-run hashes).
    let mut vertex_config_hashes = BTreeMap::new();
    let allow_ids: Option<HashSet<String>> = run
        .target_vertex_id
        .as_ref()
        .map(|_| sliced_nodes.iter().map(|n| n.id.clone()).collect());
    let keep_ids: HashSet<&str> = sliced_nodes.iter().map(|n| n.id.as_str()).collect();
    for node in &all_nodes {
        if !keep_ids.contains(node.id.as_str()) {
            continue;
        }
        let incoming: Vec<IncomingEdgeRef> = all_edges
            .iter()
            .filter(|e| e.target == node.id)
            .map(|e| IncomingEdgeRef {
                from_vertex_id: e.source.clone(),
                from_output_name: e.source_handle.clone(),
                to_input_name: e.target_handle.clone(),
            })
            .collect();
        let ver_str = match &node.component_version {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        if let Ok(raw_data) = RawJson::from_string(
            serde_json::to_string(&node.data).unwrap_or_else(|_| "{}".to_string()),
            DEFAULT_MAX_DEPTH,
        ) {
            if let Ok(h) =
                compute_vertex_config_hash(&node.component_id, &ver_str, &raw_data, &incoming)
            {
                vertex_config_hashes.insert(node.id.clone(), h);
            }
        }
    }

    // Execute `preparedGraph.graph` when svc provided one; otherwise execute the stored (possibly sliced) graph.
    // `vertex_config_hashes` are ALWAYS computed from the stored `flow_snapshot` (never `preparedGraph.graph`),
    // matching `loadSnapshotForRun.ts:199-215`.
    let (exec_nodes, exec_edges, effective_steps, secret_source_graph, secret_allow_set, upgrades) =
        if let Some(ref pg) = run.prepared_graph {
            let (pg_nodes, pg_edges) = match parse_nodes_and_edges(&pg.graph) {
                Ok(pair) if !pair.0.is_empty() => pair,
                _ => {
                    return SnapshotPrepOutcome::ValidationFailed(vec![SnapshotValidationError {
                        code: "EMPTY_GRAPH".to_string(),
                        reason: Some("SOURCE_EMPTY".to_string()),
                        node_id: None,
                        input_name: None,
                        secret_ref_id: None,
                    }]);
                }
            };
            let upgrade_recs: Vec<StepUpgradeRecord> = pg
                .steps
                .iter()
                .filter_map(|entry| {
                    let obj = entry.as_object()?;
                    let component_id = obj.get("componentId")?.as_str()?.to_string();
                    let from = obj.get("from").and_then(parse_version_u64).unwrap_or(0);
                    let to = obj.get("to").and_then(parse_version_u64).unwrap_or(0);
                    let status = obj
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    Some(StepUpgradeRecord {
                        component_id,
                        from,
                        to,
                        status,
                    })
                })
                .collect();
            (
                pg_nodes,
                pg_edges,
                Some(Value::Array(pg.steps.clone())),
                &pg.graph,
                None,
                upgrade_recs,
            )
        } else {
            let allow_set: Option<HashSet<&str>> = allow_ids
                .as_ref()
                .map(|set| set.iter().map(String::as_str).collect());
            (
                sliced_nodes,
                sliced_edges,
                run.prepared_steps.clone(),
                &run.flow_snapshot,
                allow_set,
                Vec::new(),
            )
        };

    if let Err((code, message, retryable)) = check_step_versions_before_secrets(
        &exec_nodes,
        run.seed_outputs.as_ref(),
        effective_steps.as_ref(),
        metrics,
    ) {
        return SnapshotPrepOutcome::InfraError {
            code,
            error_type: "OutdatedVertexError",
            message,
            retryable,
        };
    }
    let upgraded_nodes = exec_nodes;
    let upgraded_edges = exec_edges;

    // Collect & validate secret bindings using ONLY manifest-declared SECRET/SECRET_FILE fields.
    let bindings = secret_inputs_of(secret_source_graph, manifest_secret_inputs, secret_allow_set.as_ref());
    let typed_in: Vec<&SecretBinding> = bindings.iter().filter(|b| !is_uuid(&b.secret_ref_id)).collect();
    if !typed_in.is_empty() {
        return SnapshotPrepOutcome::ValidationFailed(
            typed_in
                .into_iter()
                .map(|b| SnapshotValidationError {
                    code: "SECRET_REF_NOT_FOUND".to_string(),
                    reason: None,
                    node_id: Some(b.node_id.clone()),
                    input_name: Some(b.input_name.clone()),
                    secret_ref_id: Some(NOT_SHOWN.to_string()),
                })
                .collect(),
        );
    }

    let unique_ids: Vec<String> = {
        let mut seen = HashSet::new();
        bindings
            .iter()
            .filter(|b| seen.insert(b.secret_ref_id.clone()))
            .map(|b| b.secret_ref_id.clone())
            .collect()
    };

    let mut secret_values_by_path = HashMap::new();
    let mut secret_values_by_ref_id = HashMap::new();
    let mut secrets_vec = Vec::new();

    if !unique_ids.is_empty() {
        let rows = match run_source
            .get_secret_refs(&run.flow_run_id, &run.enqueue_nonce, &unique_ids)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return SnapshotPrepOutcome::InfraError {
                    code: "SECRET_REF_LOOKUP_FAILED",
                    error_type: "Error",
                    message: e.to_string(),
                    retryable: true,
                };
            }
        };
        let row_by_id: HashMap<&str, _> = rows
            .iter()
            .map(|r| (r.secret_ref_id.as_str(), r))
            .collect();
        let mut errs = Vec::new();
        for b in &bindings {
            let Some(row) = row_by_id.get(b.secret_ref_id.as_str()) else {
                errs.push(SnapshotValidationError {
                    code: "SECRET_REF_NOT_FOUND".to_string(),
                    reason: None,
                    node_id: Some(b.node_id.clone()),
                    input_name: Some(b.input_name.clone()),
                    secret_ref_id: Some(NOT_SHOWN.to_string()),
                });
                continue;
            };
            if row.organization_id != run.organization_id {
                errs.push(SnapshotValidationError {
                    code: "SECRET_REF_WRONG_ORG".to_string(),
                    reason: None,
                    node_id: Some(b.node_id.clone()),
                    input_name: Some(b.input_name.clone()),
                    secret_ref_id: Some(b.secret_ref_id.clone()),
                });
                continue;
            }
            if !row.is_active {
                errs.push(SnapshotValidationError {
                    code: "SECRET_REF_INACTIVE".to_string(),
                    reason: None,
                    node_id: Some(b.node_id.clone()),
                    input_name: Some(b.input_name.clone()),
                    secret_ref_id: Some(b.secret_ref_id.clone()),
                });
            }
        }
        if !errs.is_empty() {
            return SnapshotPrepOutcome::ValidationFailed(errs);
        }

        let Some(client) = svc else {
            return SnapshotPrepOutcome::InfraError {
                code: "SVC_NOT_CONFIGURED",
                error_type: "Error",
                message: "SVC_INTERNAL_URL is required to resolve secrets".to_string(),
                retryable: true,
            };
        };

        let resolved = match client.resolve_secrets(&run.flow_run_id, &unique_ids).await {
            Ok(m) => m,
            Err(SvcClientError::VaultLocked) => {
                return SnapshotPrepOutcome::InfraError {
                    code: "VAULT_LOCKED",
                    error_type: "VaultLockedRunError",
                    message: "Vault is locked; run cannot resolve secrets".to_string(),
                    retryable: true,
                };
            }
            Err(SvcClientError::VaultUnreachable) => {
                return SnapshotPrepOutcome::InfraError {
                    code: "VAULT_UNREACHABLE",
                    error_type: "VaultUnreachableRunError",
                    message: "Vault is unreachable; run cannot resolve secrets".to_string(),
                    retryable: true,
                };
            }
            Err(SvcClientError::MigrationInProgress) => {
                return SnapshotPrepOutcome::InfraError {
                    code: "MIGRATION_IN_PROGRESS",
                    error_type: "VaultMigrationInProgressRunError",
                    message: "Vault migration in progress".to_string(),
                    retryable: true,
                };
            }
            Err(SvcClientError::RunnerOrgMismatch) => {
                return SnapshotPrepOutcome::InfraError {
                    code: "RUNNER_ORG_MISMATCH",
                    error_type: "RunnerOrgMismatchRunError",
                    message: "Runner org mismatch resolving secrets".to_string(),
                    retryable: true,
                };
            }
            Err(e) => {
                return SnapshotPrepOutcome::InfraError {
                    code: "RESOLVE_SECRETS_FAILED",
                    error_type: "SvcResolveSecretsError",
                    message: e.to_string(),
                    retryable: true,
                };
            }
        };

        for b in &bindings {
            if let Some(row) = row_by_id.get(b.secret_ref_id.as_str()) {
                if let Some(plaintext) = resolved.get(&row.secret_ref_id) {
                    secret_values_by_path.insert(row.vault_path.clone(), plaintext.clone());
                    secret_values_by_ref_id.insert(row.secret_ref_id.clone(), plaintext.clone());
                    secrets_vec.push(plaintext.clone());
                }
            }
        }
    }

    // Build RunSnapshot inputs & seed outputs.
    let inputs: HashMap<String, Value> = match run.inputs {
        Value::Object(ref m) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        _ => HashMap::new(),
    };
    let seed_outputs: HashMap<String, Value> = match run.seed_outputs {
        Some(Value::Object(ref m)) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        _ => HashMap::new(),
    };
    // Never read `creds` or `secrets` from user-authored `flowSnapshot` (R1b.8).
    // Connector credentials arrive solely via `CredentialResolver` (`svc`), and
    // declared secrets arrive solely via `secret_values_by_ref_id`.
    let secret_outputs = kf_engine::engine::secret_outputs_by_step(&upgraded_nodes);
    let snapshot = RunSnapshot {
        run_id: run.flow_run_id.clone(),
        organization_id: Some(run.organization_id.clone()),
        nodes: upgraded_nodes,
        edges: upgraded_edges,
        inputs,
        creds: HashMap::new(),
        seed_outputs,
        seed_source_run_id: run.parent_flow_run_id.clone(),
        secrets: secrets_vec,
        secret_outputs,
    };

    SnapshotPrepOutcome::Ready(PreparedRun {
        snapshot,
        secret_values_by_path,
        secret_values_by_ref_id,
        vertex_config_hashes,
        upgrades,
    })
}
