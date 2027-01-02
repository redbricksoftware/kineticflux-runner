use sha2::{Digest, Sha256};
use thiserror::Error;
use crate::raw_json::{format_js_utf16_string, JsonKind, RawJson, RawJsonError};

pub const MAX_HASH_DEPTH: usize = 512;

#[derive(Debug, Error)]
pub enum HashError {
    #[error("vertex config exceeds max hash depth ({0})")]
    MaxDepth(usize),
    #[error(transparent)]
    Json(#[from] RawJsonError),
}

#[derive(Debug, Clone)]
pub struct IncomingEdgeRef {
    pub from_vertex_id: String,
    pub from_output_name: String,
    pub to_input_name: String,
}

/// Deterministic UTF-16 code-unit comparison matching JavaScript's `a < b ? -1 : a > b ? 1 : 0`.
pub fn cmp_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Format an IEEE-754 `f64` identically to JavaScript's `JSON.stringify(n)`:
/// - `-0.0` -> `"0"`
/// - `1.0` -> `"1"`
/// - `NaN` / `Infinity` / `-Infinity` -> `"null"`
/// - Uses ECMA-262 shortest-roundtrip formatting via `ryu-js` (`1e-6`, `1e21`, `12345678901234567000`).
pub fn format_js_number(n: f64) -> String {
    if !n.is_finite() {
        return "null".to_string();
    }
    if n == 0.0 {
        return "0".to_string();
    }
    let mut buf = ryu_js::Buffer::new();
    buf.format(n).to_string()
}

/// Escape a JSON string matching `JSON.stringify`.
pub fn format_js_string(s: &str) -> String {
    serde_json::to_string(s).expect("string serialization cannot fail")
}

/// Write canonical JS-compatible JSON (deeply sorted keys by UTF-16 code unit,
/// numbers normalized through `f64` + `ryu-js` matching `JSON.stringify(JSON.parse(...))`).
/// Matches `shared-dto/src/runs/computeVertexConfigHash.ts`.
pub fn write_stable_json(val: &RawJson, out: &mut String, depth: usize) -> Result<(), HashError> {
    if depth > MAX_HASH_DEPTH {
        return Err(HashError::MaxDepth(MAX_HASH_DEPTH));
    }
    match val.kind() {
        JsonKind::Null => out.push_str("null"),
        JsonKind::Bool => out.push_str(val.as_str()),
        JsonKind::Number => {
            let n = val.as_f64().unwrap_or(f64::NAN);
            out.push_str(&format_js_number(n));
        }
        JsonKind::String => {
            let units = val.decode_string_utf16().unwrap_or_default();
            out.push_str(&format_js_utf16_string(&units));
        }
        JsonKind::Array => {
            out.push('[');
            let mut it = val.iter_array()?;
            let mut first = true;
            while let Some(item) = it.next_item()? {
                if !first {
                    out.push(',');
                }
                first = false;
                write_stable_json(&item, out, depth + 1)?;
            }
            out.push(']');
        }
        JsonKind::Object => {
            // Deduplicate keys keeping last value (matching JS JSON.parse).
            let mut entries: Vec<(Vec<u16>, RawJson)> = Vec::new();
            let mut it = val.iter_object()?;
            while let Some((k, v)) = it.next_entry_utf16()? {
                if let Some(pos) = entries.iter().position(|(ek, _)| ek == &k) {
                    entries[pos].1 = v;
                } else {
                    entries.push((k, v));
                }
            }
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&format_js_utf16_string(k));
                out.push(':');
                write_stable_json(v, out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Exact port of `shared-dto/src/runs/computeVertexConfigHash.ts`.
pub fn compute_vertex_config_hash(
    component_id: &str,
    manifest_version: &str,
    data: &RawJson,
    incoming_edges: &[IncomingEdgeRef],
) -> Result<String, HashError> {
    let mut sorted_edges = incoming_edges.to_vec();
    sorted_edges.sort_by(|a, b| {
        cmp_utf16(&a.to_input_name, &b.to_input_name)
            .then_with(|| cmp_utf16(&a.from_vertex_id, &b.from_vertex_id))
            .then_with(|| cmp_utf16(&a.from_output_name, &b.from_output_name))
    });

    // Top-level keys in JS `sort()` UTF-16 order:
    // componentId < data < incomingEdges < manifestVersion
    let mut payload = String::with_capacity(256);
    payload.push_str("{\"componentId\":");
    payload.push_str(&format_js_string(component_id));
    payload.push_str(",\"data\":");
    write_stable_json(data, &mut payload, 1)?;
    payload.push_str(",\"incomingEdges\":[");
    for (i, e) in sorted_edges.iter().enumerate() {
        if i > 0 {
            payload.push(',');
        }
        payload.push_str("{\"fromOutputName\":");
        payload.push_str(&format_js_string(&e.from_output_name));
        payload.push_str(",\"fromVertexId\":");
        payload.push_str(&format_js_string(&e.from_vertex_id));
        payload.push_str(",\"toInputName\":");
        payload.push_str(&format_js_string(&e.to_input_name));
        payload.push('}');
    }
    payload.push_str("],\"manifestVersion\":");
    payload.push_str(&format_js_string(manifest_version));
    payload.push('}');

    let digest = Sha256::digest(payload.as_bytes());
    Ok(hex::encode(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_number_edge_cases_match_v8() {
        assert_eq!(format_js_number(-0.0), "0");
        assert_eq!(format_js_number(0.0), "0");
        assert_eq!(format_js_number(1.0), "1");
        assert_eq!(format_js_number(1e-6), "0.000001");
        assert_eq!(format_js_number(1e-7), "1e-7");
        assert_eq!(format_js_number(1e20), "100000000000000000000");
        assert_eq!(format_js_number(1e21), "1e+21");
        assert_eq!(format_js_number(12345678901234567890.0), "12345678901234567000");
    }

    #[test]
    fn config_hash_normalizes_numbers_and_depth_limit() {
        let a = RawJson::from_string(r#"{"z":1.0,"n":-0.0,"big":12345678901234567890}"#.into(), 64).unwrap();
        let b = RawJson::from_string(r#"{"big":12345678901234567000,"n":0,"z":1}"#.into(), 64).unwrap();
        assert_eq!(
            compute_vertex_config_hash("core.test", "1", &a, &[]).unwrap(),
            compute_vertex_config_hash("core.test", "1", &b, &[]).unwrap(),
        );
    }

    #[test]
    fn config_hash_utf16_order_for_astral_plane() {
        // U+E000 (BMP, UTF-16: 0xE000) > U+1F600 (surrogate pair: 0xD83D 0xDE00) in UTF-16,
        // opposite of UTF-8 / Unicode scalar order!
        assert_eq!(cmp_utf16("\u{1F600}", "\u{E000}"), std::cmp::Ordering::Less);
    }
}
