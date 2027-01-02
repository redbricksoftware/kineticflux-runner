//! Shared idempotency-key derivation for mutating connector calls.
//! Direct port of `runner/src/connectors/_idempotency.ts`.

use sha2::{Digest, Sha256};

const BASE32HEX_ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

pub struct IdempotencyContext<'a> {
    pub flow_run_id: &'a str,
    pub vertex_id: &'a str,
    pub loop_iteration_path: Option<&'a str>,
    pub idempotency_scope: Option<&'a str>,
}

/// Build the retry-stable idempotency key `${flowRunId}:${vertexId}[:loopPath][:scope]`.
pub fn run_idempotency_key(ctx: &IdempotencyContext<'_>) -> String {
    let mut key = format!("{}:{}", ctx.flow_run_id, ctx.vertex_id);
    if let Some(lp) = ctx.loop_iteration_path.filter(|s| !s.is_empty()) {
        key.push(':');
        key.push_str(lp);
    }
    if let Some(sc) = ctx.idempotency_scope.filter(|s| !s.is_empty()) {
        key.push(':');
        key.push_str(sc);
    }
    key
}

/// Return the key itself if `<= max_length`, otherwise a 32-char base32hex SHA-256 projection.
pub fn idempotency_key_up_to(max_length: usize, ctx: &IdempotencyContext<'_>) -> String {
    let key = run_idempotency_key(ctx);
    if key.len() <= max_length {
        key
    } else {
        idempotency_key_base32hex(&key, 32)
    }
}

/// Project an idempotency key onto a fixed-length lowercase base32hex string (RFC 4648 §7).
pub fn idempotency_key_base32hex(key: &str, length: usize) -> String {
    let digest = Sha256::digest(key.as_bytes());
    let mut out = String::with_capacity(length);
    for i in 0..length {
        let idx = (digest[i % digest.len()] & 0x1f) as usize;
        out.push(BASE32HEX_ALPHABET[idx] as char);
    }
    out
}
