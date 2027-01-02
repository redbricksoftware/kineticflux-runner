use std::collections::HashMap;
use std::collections::HashSet;

use crate::hash::format_js_number;
use crate::paths::dot_path_raw;
use crate::raw_json::{JsonKind, RawJson, DEFAULT_MAX_DEPTH};

pub const DEFAULT_MERGE_MAX_OUTPUT_ROWS: usize = 1_000_000;

fn to_key_string(val: Option<&RawJson>) -> Option<String> {
    let v = val?;
    match v.kind() {
        JsonKind::String => v.decode_string_utf16().map(|u| String::from_utf16_lossy(&u)),
        JsonKind::Number => v.as_f64().map(format_js_number),
        JsonKind::Bool => v.as_bool().map(|b| if b { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

/// Exact JS object spread `{ ...left, ...right }` preserving JS insertion order (right wins in-place). Adds the names that
/// both have to `shared`.
fn merge_objects_raw(left: &RawJson, right: &RawJson, shared: &mut Vec<String>) -> Result<String, String> {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut lit = left.iter_object().map_err(|e| e.to_string())?;
    while let Some((k, v)) = lit.next_entry().map_err(|e| e.to_string())? {
        if let Some(pos) = entries.iter().position(|(ek, _)| ek == &k) {
            entries[pos].1 = v.as_str().to_string();
        } else {
            entries.push((k, v.as_str().to_string()));
        }
    }
    let left_count = entries.len();
    let mut new = Vec::new();
    let mut rit = right.iter_object().map_err(|e| e.to_string())?;
    while let Some((k, v)) = rit.next_entry().map_err(|e| e.to_string())? {
        if let Some(pos) = entries.iter().position(|(ek, _)| ek == &k) {
            entries[pos].1 = v.as_str().to_string();
            if pos < left_count && !shared.contains(&k) {
                new.push(k);
            }
        } else {
            entries.push((k, v.as_str().to_string()));
        }
    }
    // JavaScript gives the names that are numbers first.
    new.sort_by_key(|name| name.parse::<u32>().ok().filter(|number| number.to_string() == *name).unwrap_or(u32::MAX));
    shared.append(&mut new);
    let mut out = String::from("{");
    for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&crate::hash::format_js_string(k));
        out.push(':');
        out.push_str(v);
    }
    out.push('}');
    Ok(out)
}

/// Exact port of `runner/src/components/merge/merge.component.ts` preserving JS object key order. Gives the rows, and
/// warnings for the log of the step.
pub fn run_merge(
    left_raw: &RawJson,
    right_raw: &RawJson,
    mode: &str,
    left_key: Option<&str>,
    right_key: Option<&str>,
) -> Result<(RawJson, Vec<String>), String> {
    if left_raw.kind() != JsonKind::Array {
        return Err("MergeComponent: left must be an array".to_string());
    }
    if right_raw.kind() != JsonKind::Array {
        return Err("MergeComponent: right must be an array".to_string());
    }

    let mut left = Vec::new();
    let mut lit = left_raw.iter_array().map_err(|e| e.to_string())?;
    while let Some(item) = lit.next_item().map_err(|e| e.to_string())? {
        left.push(item);
    }
    let mut right = Vec::new();
    let mut rit = right_raw.iter_array().map_err(|e| e.to_string())?;
    while let Some(item) = rit.next_item().map_err(|e| e.to_string())? {
        right.push(item);
    }

    let max_rows = std::env::var("MERGE_MAX_OUTPUT_ROWS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MERGE_MAX_OUTPUT_ROWS);

    let cap_err = || {
        format!("MergeComponent: join output cap exceeded (> {max_rows} rows). Narrow the inputs or raise MERGE_MAX_OUTPUT_ROWS.")
    };

    if mode == "concat" {
        if left.len() + right.len() > max_rows {
            return Err(cap_err());
        }
        let mut out = String::from("[");
        let mut first = true;
        for item in left.iter().chain(right.iter()) {
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str(item.as_str());
        }
        out.push(']');
        return RawJson::from_string(out, DEFAULT_MAX_DEPTH).map(|rows| (rows, Vec::new())).map_err(|e| e.to_string());
    }

    let lk = left_key.map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| "MergeComponent: leftKey is required when mode is not \"concat\"".to_string())?;
    let rk = right_key.map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| "MergeComponent: rightKey is required when mode is not \"concat\"".to_string())?;
    if !matches!(mode, "inner" | "left" | "right" | "full") {
        return Err(format!("MergeComponent: unknown mode '{mode}'"));
    }

    let mut right_index: HashMap<String, Vec<usize>> = HashMap::new();
    for (ri, ritem) in right.iter().enumerate() {
        if ritem.kind() != JsonKind::Object {
            continue;
        }
        if let Some(k) = to_key_string(dot_path_raw(ritem, rk).map_err(|e| e.to_string())?.as_ref()) {
            right_index.entry(k).or_default().push(ri);
        }
    }

    let mut matched_right: HashSet<usize> = HashSet::new();
    let mut rows: Vec<String> = Vec::new();
    let mut warnings = Vec::new();
    let mut warned_keys: HashSet<&str> = HashSet::new();
    let mut shared_fields = Vec::new();
    let push_row = |rows: &mut Vec<String>, row: String| -> Result<(), String> {
        if rows.len() >= max_rows {
            return Err(cap_err());
        }
        rows.push(row);
        Ok(())
    };

    for litem in &left {
        if litem.kind() != JsonKind::Object {
            if matches!(mode, "left" | "full") {
                push_row(&mut rows, litem.as_str().to_string())?;
            }
            continue;
        }
        let Some(k) = to_key_string(dot_path_raw(litem, lk).map_err(|e| e.to_string())?.as_ref()) else {
            if matches!(mode, "left" | "full") {
                push_row(&mut rows, litem.as_str().to_string())?;
            }
            continue;
        };
        if let Some((key, matches)) = right_index.get_key_value(&k) {
            if matches.len() > 1 && warned_keys.insert(key) {
                warnings.push(format!(
                    "MergeComponent: right array has {} entries for key \"{key}\" — N×M rows will be produced.",
                    matches.len()
                ));
            }
            for &ri in matches {
                matched_right.insert(ri);
                push_row(&mut rows, merge_objects_raw(litem, &right[ri], &mut shared_fields)?)?;
            }
        } else if matches!(mode, "left" | "full") {
            push_row(&mut rows, litem.as_str().to_string())?;
        }
    }

    if !shared_fields.is_empty() {
        warnings.push(format!(
            "MergeComponent: right-side fields overwrote left-side fields on key collision ({}). Right wins on shared field names.",
            shared_fields.join(", ")
        ));
    }

    if matches!(mode, "right" | "full") {
        for (ri, ritem) in right.iter().enumerate() {
            if !matched_right.contains(&ri) {
                push_row(&mut rows, ritem.as_str().to_string())?;
            }
        }
    }

    let mut out = String::from("[");
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(r);
    }
    out.push(']');
    RawJson::from_string(out, DEFAULT_MAX_DEPTH).map(|rows| (rows, warnings)).map_err(|e| e.to_string())
}
