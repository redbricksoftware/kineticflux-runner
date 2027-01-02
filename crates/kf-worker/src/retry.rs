use std::collections::{BTreeMap, HashSet};

use kf_engine::raw_json::RawJson;
use serde_json::{Map, Value};

use crate::snapshot::is_storable_unchanged;

pub const MAX_RETRIES: u32 = 10;
pub const BASE_DELAY_S: u64 = 30;
pub const CAP_S: u64 = 1800;
pub use kf_engine::engine::MASKED_SEED_KEY;

/// Pure auto-retry decision (`runner/src/worker/autoRetry.ts`).
pub fn should_auto_retry(auto_retry: bool, attempt: u32, max_retries: u32) -> bool {
    auto_retry && attempt < max_retries.min(MAX_RETRIES)
}

/// Exponential backoff with jitter and `Retry-After` floor clamped to `CAP_S`
/// (`runner/src/worker/retry.ts`).
pub fn compute_backoff_seconds(
    next_attempt: u32,
    jitter_ratio: f64,
    retry_after_ms: Option<f64>,
) -> u64 {
    let exp = next_attempt.saturating_sub(2).min(20);
    let base = (BASE_DELAY_S.saturating_mul(1u64 << exp)).min(CAP_S) as f64;
    let jittered = base * (1.0 + rand::random::<f64>() * jitter_ratio.clamp(0.0, 1.0));
    let hint_s = match retry_after_ms {
        Some(ms) if ms.is_finite() && ms > 0.0 => (ms / 1000.0).ceil() as u64,
        _ => 0,
    };
    (jittered.round() as u64).max(hint_s.min(CAP_S))
}

/// Builds `seedOutputs` for an auto-retry attempt, excluding failed vertices,
/// reduced (secret-stripped) non-seeded outputs, non-storable JSON values, and
/// preserving `MASKED_SEED` markers (`runner/src/worker/retrySeedOutputs.ts`).
pub fn build_retry_seed_outputs(
    outputs: &BTreeMap<String, BTreeMap<String, RawJson>>,
    failed_vertex_ids: &HashSet<String>,
    masked_seeds: &HashSet<String>,
    reduced_outputs: &[String],
) -> Option<Value> {
    let mut seed = Map::new();
    for (vertex_id, handles) in outputs {
        let was_masked = masked_seeds.contains(vertex_id);
        if failed_vertex_ids.contains(vertex_id)
            || (reduced_outputs.iter().any(|s| s == vertex_id) && !was_masked)
        {
            continue;
        }
        let mut obj = Map::new();
        let mut ok = true;
        for (handle, raw) in handles {
            let Ok(val) = kf_engine::raw_json::parse_json_value_bounded(
                raw.as_str(),
                kf_engine::raw_json::DEFAULT_MAX_DEPTH,
            ) else {
                ok = false;
                break;
            };
            if !is_storable_unchanged(&val) {
                ok = false;
                break;
            }
            obj.insert(handle.clone(), val);
        }
        if !ok || obj.is_empty() {
            continue;
        }
        if was_masked {
            obj.insert(MASKED_SEED_KEY.to_string(), Value::Bool(true));
        }
        seed.insert(vertex_id.clone(), Value::Object(obj));
    }
    if seed.is_empty() {
        None
    } else {
        Some(Value::Object(seed))
    }
}
