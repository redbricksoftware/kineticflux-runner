use std::collections::HashMap;
use std::sync::Arc;

use regress::Regex;
use serde::Deserialize;

use crate::hash::{format_js_number, format_js_string};
use crate::memory_budget::MemoryBudget;
use crate::raw_json::{format_js_utf16_string, write_js_canonical_json, JsonKind, RawJson, RawJsonError};

#[derive(Debug, Clone, Deserialize)]
pub struct DataMapperConfig {
    #[serde(default)]
    pub mappings: Vec<FieldMapping>,
    #[serde(rename = "outputMode", default)]
    pub output_mode: Option<String>,
    #[serde(rename = "errorMode", default)]
    pub error_mode: Option<String>,
    #[serde(rename = "fallbackPayload", default)]
    pub fallback_payload: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FieldMapping {
    #[serde(rename = "sourcePath")]
    pub source_path: String,
    #[serde(rename = "targetPath")]
    pub target_path: String,
    #[serde(default)]
    pub transforms: Vec<TransformStep>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TransformStep {
    pub op: String,
    #[serde(default)]
    pub args: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataPathStep {
    Prop(String),
    Index(usize),
}

fn is_forbidden_segment(name: &str) -> bool {
    matches!(name, "__proto__" | "constructor" | "prototype")
}

/// Exact port of `shared-dto/src/components/data-mapper/dataPath.ts`.
/// Supports `$`, `$.ident`, `$['quoted-name']` (only `\'` and `\\` escaped, no `{`/`}`), and `$.arr[0]`.
/// Rejects `$.34` and forbidden prototype keys in both forms.
pub fn parse_data_path(path: &str) -> Result<Vec<DataPathStep>, String> {
    if !path.starts_with('$') {
        return Err(format!("path must start with $: {path}"));
    }
    let bytes = path.as_bytes();
    let mut steps = Vec::new();
    let mut at = 1usize;
    while at < bytes.len() {
        if bytes[at] == b'.' {
            let start = at + 1;
            if start >= bytes.len() {
                return Err(format!("unparseable segment near '{}' in path '{path}'", &path[at..]));
            }
            let first = bytes[start];
            if !(first.is_ascii_alphabetic() || first == b'_' || first == b'$') {
                return Err(format!("unparseable segment near '{}' in path '{path}'", &path[at..]));
            }
            let mut end = start + 1;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'$')
            {
                end += 1;
            }
            let name = &path[start..end];
            if is_forbidden_segment(name) {
                return Err(format!("forbidden segment '{name}' in path '{path}'"));
            }
            steps.push(DataPathStep::Prop(name.to_string()));
            at = end;
        } else if bytes[at] == b'[' {
            if at + 1 >= bytes.len() {
                return Err(format!("unparseable segment near '{}' in path '{path}'", &path[at..]));
            }
            if bytes[at + 1] == b'\'' {
                let mut p = at + 2;
                let mut name = String::new();
                let mut closed = false;
                while p < bytes.len() {
                    let b = bytes[p];
                    if b == b'\'' {
                        if p + 1 < bytes.len() && bytes[p + 1] == b']' {
                            closed = true;
                            p += 2;
                            break;
                        }
                        return Err(format!("unparseable segment near '{}' in path '{path}'", &path[at..]));
                    }
                    if b == b'{' || b == b'}' {
                        return Err(format!("unparseable segment near '{}' in path '{path}'", &path[at..]));
                    }
                    if b == b'\\' {
                        if p + 1 >= bytes.len() || !matches!(bytes[p + 1], b'\'' | b'\\') {
                            return Err(format!("unparseable segment near '{}' in path '{path}'", &path[at..]));
                        }
                        name.push(bytes[p + 1] as char);
                        p += 2;
                    } else {
                        let ch = path[p..].chars().next().unwrap();
                        name.push(ch);
                        p += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(format!("unparseable segment near '{}' in path '{path}'", &path[at..]));
                }
                if is_forbidden_segment(&name) {
                    return Err(format!("forbidden segment '{name}' in path '{path}'"));
                }
                steps.push(DataPathStep::Prop(name));
                at = p;
            } else {
                let start = at + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                if end == start || end >= bytes.len() || bytes[end] != b']' {
                    return Err(format!("unparseable segment near '{}' in path '{path}'", &path[at..]));
                }
                let idx: usize = path[start..end]
                    .parse()
                    .map_err(|_| format!("unparseable segment near '{}' in path '{path}'", &path[at..]))?;
                steps.push(DataPathStep::Index(idx));
                at = end + 1;
            }
        } else {
            return Err(format!("unparseable segment near '{}' in path '{path}'", &path[at..]));
        }
    }
    Ok(steps)
}

/// Single-pass prefix trie compiled once from all mapping `sourcePath`s.
/// Walks each JSON object/array record ONCE instead of re-scanning once per mapping.
#[derive(Default)]
struct SourceTrie {
    /// Mapping indices whose sourcePath ends exactly at this node.
    leaves: Vec<usize>,
    /// Object property branches (UTF-16 key -> child node).
    props: HashMap<Box<[u16]>, SourceTrie>,
    /// Array index branches (index -> child node).
    indices: HashMap<usize, SourceTrie>,
    /// Maximum array index needed at this node (for early-stop streaming).
    max_index: Option<usize>,
}

impl SourceTrie {
    fn insert(&mut self, steps: &[DataPathStep], mapping_idx: usize) {
        if steps.is_empty() {
            self.leaves.push(mapping_idx);
            return;
        }
        match &steps[0] {
            DataPathStep::Prop(name) => {
                let key: Box<[u16]> = name.encode_utf16().collect::<Vec<u16>>().into_boxed_slice();
                self.props.entry(key).or_default().insert(&steps[1..], mapping_idx);
            }
            DataPathStep::Index(idx) => {
                self.max_index = Some(self.max_index.map_or(*idx, |m| m.max(*idx)));
                self.indices.entry(*idx).or_default().insert(&steps[1..], mapping_idx);
            }
        }
    }

    /// Populate `slots[mapping_idx]` for every matching mapping in a single recursive pass.
    /// Uses last-key-wins overwrite to match JS `JSON.parse` duplicate-key semantics.
    fn extract(&self, node: &RawJson, slots: &mut [Option<RawJson>]) -> Result<(), RawJsonError> {
        for &mi in &self.leaves {
            slots[mi] = Some(node.clone());
        }
        match node.kind() {
            JsonKind::Object if !self.props.is_empty() => {
                // Track matched slices so duplicate keys overwrite cleanly (and clear sub-leaves if needed).
                if self.props.len() == 1 {
                    let (k, child) = self.props.iter().next().unwrap();
                    let mut found = None;
                    let mut it = node.iter_object()?;
                    while let Some((ek, ev)) = it.next_entry_utf16()? {
                        if ek.as_slice() == k.as_ref() {
                            found = Some(ev);
                        }
                    }
                    if let Some(val) = found {
                        child.extract(&val, slots)?;
                    }
                } else {
                    let mut matched: HashMap<Box<[u16]>, RawJson> = HashMap::with_capacity(self.props.len().min(32));
                    let mut it = node.iter_object()?;
                    while let Some((ek, ev)) = it.next_entry_utf16()? {
                        if self.props.contains_key(ek.as_slice()) {
                            matched.insert(ek.into_boxed_slice(), ev);
                        }
                    }
                    for (k, val) in matched {
                        if let Some(child) = self.props.get(k.as_ref()) {
                            child.extract(&val, slots)?;
                        }
                    }
                }
            }
            JsonKind::Array if !self.indices.is_empty() => {
                let max_idx = self.max_index.unwrap_or(0);
                // If array indexing is sparse & large or already cached, use lazy O(1) `get_index_raw`.
                if max_idx >= 64 && self.indices.len() * 4 < max_idx {
                    for (&idx, child) in &self.indices {
                        if let Some(elem) = node.get_index_raw(idx)? {
                            child.extract(&elem, slots)?;
                        }
                    }
                } else {
                    let mut it = node.iter_array()?;
                    let mut i = 0usize;
                    while i <= max_idx {
                        let Some(elem) = it.next_item()? else { break };
                        if let Some(child) = self.indices.get(&i) {
                            child.extract(&elem, slots)?;
                        }
                        i += 1;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Apply deterministic field mappings over either a single JSON object or a streamed JSON array.
/// Never parses whole input replies into `serde_json::Value`.
pub fn run_data_mapper(source: &RawJson, cfg: &DataMapperConfig) -> Result<RawJson, String> {
    run_data_mapper_with_budget(source, cfg, None)
}

/// Same as `run_data_mapper`, charging growing output string bytes against an optional `MemoryBudget`.
pub fn run_data_mapper_with_budget(
    source: &RawJson,
    cfg: &DataMapperConfig,
    budget_ctx: Option<(&Arc<MemoryBudget>, u64)>,
) -> Result<RawJson, String> {
    // Pre-parse all source and target paths once (matching `parsePathCached` in TS).
    let mut parsed_mappings: Vec<(&FieldMapping, Vec<DataPathStep>, Vec<DataPathStep>)> =
        Vec::with_capacity(cfg.mappings.len());
    let mut trie = SourceTrie::default();
    for (mi, m) in cfg.mappings.iter().enumerate() {
        let src_steps = parse_data_path(&m.source_path)?;
        let tgt_steps = parse_data_path(&m.target_path)?;
        if tgt_steps.is_empty() {
            return Err("jsonPath: cannot write to root path '$'".to_string());
        }
        trie.insert(&src_steps, mi);
        parsed_mappings.push((m, src_steps, tgt_steps));
    }

    let is_simple_flat = parsed_mappings
        .iter()
        .all(|(_, _, tgt)| tgt.len() == 1 && matches!(&tgt[0], DataPathStep::Prop(k) if parse_js_array_index(k).is_none()));

    let error_mode = cfg.error_mode.as_deref().unwrap_or("fail");
    let wrap = cfg.output_mode.as_deref() == Some("wrapInArray");
    let mut out = String::new();
    let mut lease = budget_ctx.map(|(b, rid)| crate::memory_budget::MemoryLease::empty(Arc::clone(b), rid));
    let mut slots: Vec<Option<RawJson>> = vec![None; parsed_mappings.len()];
    match source.kind() {
        JsonKind::Array => {
            if wrap {
                out.push('[');
            }
            out.push('[');
            let mut it = source.iter_array().map_err(|e| e.to_string())?;
            let mut first = true;
            while let Some(item) = it.next_item().map_err(|e| e.to_string())? {
                if !first {
                    out.push(',');
                }
                first = false;
                map_one_record_trie(&item, &parsed_mappings, &trie, is_simple_flat, &mut slots, error_mode, cfg.fallback_payload.as_ref(), &mut out)?;
                if let Some(ref mut l) = lease {
                    let cap = out.capacity();
                    if cap >= l.bytes().saturating_add(64 * 1024) {
                        l.resize(cap).map_err(|e| e.to_string())?;
                    }
                }
            }
            out.push(']');
            if wrap {
                out.push(']');
            }
        }
        _ => {
            if wrap {
                out.push('[');
            }
            map_one_record_trie(source, &parsed_mappings, &trie, is_simple_flat, &mut slots, error_mode, cfg.fallback_payload.as_ref(), &mut out)?;
            if wrap {
                out.push(']');
            }
        }
    }
    if out.capacity() > out.len().saturating_add(64 * 1024) {
        out.shrink_to_fit();
    }
    if let Some(ref mut l) = lease {
        l.resize(out.len()).map_err(|e| e.to_string())?;
    }
    RawJson::parse_with_lease(out, 512, lease).map_err(|e| e.to_string())
}

/// Simple per-record target tree for supporting nested target paths (`$.a.b`, `$.arr[0]`, `$['34']`)
/// without keeping the entire input reply in `serde_json::Value`.
enum OutNode {
    Obj(Vec<(String, OutNode)>),
    Arr(Vec<OutNode>),
    Leaf(String), // canonical JSON string
    Undefined,
}

impl OutNode {
    fn set_path(&mut self, steps: &[DataPathStep], val: OutNode) -> Result<(), String> {
        if steps.is_empty() {
            *self = val;
            return Ok(());
        }
        let first = &steps[0];
        let rest = &steps[1..];
        match first {
            DataPathStep::Prop(k) => {
                if !matches!(self, OutNode::Obj(_)) {
                    *self = OutNode::Obj(Vec::new());
                }
                if let OutNode::Obj(entries) = self {
                    if let Some((_, existing)) = entries.iter_mut().find(|(ek, _)| ek == k) {
                        existing.set_path(rest, val)?;
                    } else if rest.is_empty() {
                        entries.push((k.clone(), val));
                    } else {
                        let mut child = if matches!(rest[0], DataPathStep::Index(_)) {
                            OutNode::Arr(Vec::new())
                        } else {
                            OutNode::Obj(Vec::new())
                        };
                        child.set_path(rest, val)?;
                        entries.push((k.clone(), child));
                    }
                }
                Ok(())
            }
            DataPathStep::Index(idx) => {
                if *idx > 10_000 {
                    return Err(format!("jsonPath: array index {idx} exceeds cap 10000"));
                }
                if !matches!(self, OutNode::Arr(_)) {
                    *self = OutNode::Arr(Vec::new());
                }
                if let OutNode::Arr(arr) = self {
                    if *idx > arr.len() + 1_000 {
                        return Err(format!("jsonPath: array index {idx} grows array too far from {}", arr.len()));
                    }
                    while arr.len() <= *idx {
                        arr.push(OutNode::Undefined);
                    }
                    if rest.is_empty() {
                        arr[*idx] = val;
                    } else {
                        if matches!(arr[*idx], OutNode::Undefined) {
                            arr[*idx] = if matches!(rest[0], DataPathStep::Index(_)) {
                                OutNode::Arr(Vec::new())
                            } else {
                                OutNode::Obj(Vec::new())
                            };
                        }
                        arr[*idx].set_path(rest, val)?;
                    }
                }
                Ok(())
            }
        }
    }

    fn write_js_json(&self, out: &mut String) {
        match self {
            OutNode::Undefined => out.push_str("null"),
            OutNode::Leaf(s) => out.push_str(s),
            OutNode::Arr(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_js_json(out);
                }
                out.push(']');
            }
            OutNode::Obj(entries) => {
                // JS key order: array-index keys ascending first, then remaining keys in insertion order.
                let mut idx_keys: Vec<(u32, &str, &OutNode)> = Vec::new();
                let mut other_keys: Vec<(&str, &OutNode)> = Vec::new();
                for (k, v) in entries {
                    if matches!(v, OutNode::Undefined) {
                        continue; // JSON.stringify omits undefined object properties
                    }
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
                    v.write_js_json(out);
                }
                for (k, v) in other_keys {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push_str(&format_js_string(k));
                    out.push(':');
                    v.write_js_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn parse_js_array_index(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v: u64 = s.parse().ok()?;
    if v < 4_294_967_295 { Some(v as u32) } else { None }
}

fn map_one_record_trie(
    record: &RawJson,
    mappings: &[(&FieldMapping, Vec<DataPathStep>, Vec<DataPathStep>)],
    trie: &SourceTrie,
    is_simple_flat: bool,
    slots: &mut [Option<RawJson>],
    error_mode: &str,
    fallback_payload: Option<&serde_json::Value>,
    out: &mut String,
) -> Result<(), String> {
    for s in slots.iter_mut() {
        *s = None;
    }
    trie.extract(record, slots).map_err(|e| e.to_string())?;

    // Fast path for flat object mappings (avoids allocating OutNode tree per record on 50 MB arrays).
    if is_simple_flat {
        let mut rec = String::from("{");
        let mut first = true;
        for (mi, (m, _src_steps, tgt_steps)) in mappings.iter().enumerate() {
            let target_key = match &tgt_steps[0] {
                DataPathStep::Prop(k) => k.as_str(),
                _ => unreachable!(),
            };
            let extracted = slots[mi].take();
            match apply_transforms(extracted, &m.transforms) {
                Ok(Some(transformed)) => {
                    if !first {
                        rec.push(',');
                    }
                    first = false;
                    rec.push_str(&format_js_string(target_key));
                    rec.push(':');
                    write_js_canonical_json(&transformed, &mut rec, 0).map_err(|e| e.to_string())?;
                }
                Ok(None) => {}
                Err(err) => {
                    let msg = err.into_message();
                    match error_mode {
                        "emitEmpty" => {
                            if !first {
                                rec.push(',');
                            }
                            first = false;
                            rec.push_str(&format_js_string(target_key));
                            rec.push_str(":null");
                        }
                        "fallback" => {
                            let fb = fallback_payload
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "{}".to_string());
                            out.push_str(&fb);
                            return Ok(());
                        }
                        _ => {
                            return Err(format!("runMapping: {} → {}: {}", m.source_path, m.target_path, msg));
                        }
                    }
                }
            }
        }
        rec.push('}');
        out.push_str(&rec);
        return Ok(());
    }

    let mut root = OutNode::Obj(Vec::new());
    for (mi, (m, _src_steps, tgt_steps)) in mappings.iter().enumerate() {
        let extracted = slots[mi].take();
        match apply_transforms(extracted, &m.transforms) {
            Ok(Some(transformed)) => {
                let canon = transformed.to_js_canonical_string().map_err(|e| e.to_string())?;
                root.set_path(tgt_steps, OutNode::Leaf(canon))?;
            }
            Ok(None) => {
                root.set_path(tgt_steps, OutNode::Undefined)?;
            }
            Err(err) => {
                let msg = err.into_message();
                match error_mode {
                    "emitEmpty" => {
                        root.set_path(tgt_steps, OutNode::Leaf("null".to_string()))?;
                    }
                    "fallback" => {
                        let fb = fallback_payload
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "{}".to_string());
                        out.push_str(&fb);
                        return Ok(());
                    }
                    _ => {
                        return Err(format!("runMapping: {} → {}: {}", m.source_path, m.target_path, msg));
                    }
                }
            }
        }
    }
    root.write_js_json(out);
    Ok(())
}

enum TransformError {
    Msg(String),
    Raw(RawJsonError),
}

impl TransformError {
    fn into_message(self) -> String {
        match self {
            Self::Msg(s) => s,
            Self::Raw(e) => e.to_string(),
        }
    }
}

impl From<RawJsonError> for TransformError {
    fn from(e: RawJsonError) -> Self {
        Self::Raw(e)
    }
}

/// Exact ECMAScript whitespace test (Unicode whitespace plus `\u{FEFF}` BOM).
fn is_js_ws(c: char) -> bool {
    crate::input_schema::is_js_whitespace(c)
}

fn trim_js(s: &str) -> &str {
    s.trim_matches(is_js_ws)
}

/// `PARSE_NUMBER`: JavaScript's `Number(text)`, but nothing for an empty text.
fn parse_js_number_str(raw: &str) -> Option<f64> {
    if crate::input_schema::js_trim(raw).is_empty() {
        return None;
    }
    crate::js_number::js_string_to_number(raw)
}

fn to_string_safe(val: Option<&RawJson>) -> String {
    match val {
        None => String::new(),
        Some(v) => match v.kind() {
            JsonKind::Null => String::new(),
            JsonKind::String => v
                .decode_string_utf16()
                .map(|u| String::from_utf16_lossy(&u))
                .unwrap_or_default(),
            JsonKind::Number => v
                .as_f64()
                .map(format_js_number)
                .unwrap_or_else(|| v.as_str().to_string()),
            JsonKind::Bool | JsonKind::Array | JsonKind::Object => {
                v.to_js_canonical_string().unwrap_or_else(|_| v.as_str().to_string())
            }
        },
    }
}

/// Exact ECMA-262 `GetSubstitution` replacement expansion (so `$1x` inserts capture 1 + literal `x`).
fn apply_js_substitution(
    input: &str,
    m: &regress::Match,
    replacement: &str,
) -> String {
    let pos = m.start();
    let match_end = m.end();
    let n_captures = m.captures.len();
    let rb = replacement.as_bytes();
    let mut out = String::with_capacity(replacement.len());
    let mut i = 0;
    while i < rb.len() {
        if rb[i] != b'$' || i + 1 >= rb.len() {
            let ch = replacement[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        match rb[i + 1] {
            b'$' => {
                out.push('$');
                i += 2;
            }
            b'&' => {
                out.push_str(m.as_str(input));
                i += 2;
            }
            b'`' => {
                out.push_str(&input[..pos]);
                i += 2;
            }
            b'\'' => {
                out.push_str(&input[match_end..]);
                i += 2;
            }
            b'<' => {
                if let Some(rel_close) = replacement[i + 2..].find('>') {
                    let gname = &replacement[i + 2..i + 2 + rel_close];
                    if let Some(range) = m.named_group(gname) {
                        out.push_str(&input[range]);
                    }
                    i = i + 2 + rel_close + 1;
                } else {
                    out.push('$');
                    i += 1;
                }
            }
            b'0'..=b'9' => {
                let d1 = (rb[i + 1] - b'0') as usize;
                let two = if i + 2 < rb.len() && rb[i + 2].is_ascii_digit() {
                    Some(d1 * 10 + (rb[i + 2] - b'0') as usize)
                } else {
                    None
                };
                if let Some(nn) = two {
                    if nn >= 1 && nn <= n_captures {
                        if let Some(range) = m.group(nn) {
                            out.push_str(&input[range]);
                        }
                        i += 3;
                        continue;
                    }
                }
                if d1 >= 1 && d1 <= n_captures {
                    if let Some(range) = m.group(d1) {
                        out.push_str(&input[range]);
                    }
                    i += 2;
                } else {
                    out.push('$');
                    i += 1;
                }
            }
            _ => {
                out.push('$');
                i += 1;
            }
        }
    }
    out
}

fn apply_transforms(initial: Option<RawJson>, steps: &[TransformStep]) -> Result<Option<RawJson>, TransformError> {
    let mut cur = initial;
    for step in steps {
        match step.op.to_ascii_uppercase().as_str() {
            "TRIM" => {
                let s = to_string_safe(cur.as_ref());
                cur = Some(RawJson::literal(&format_js_string(trim_js(&s))));
            }
            "LOWERCASE" => {
                let s = to_string_safe(cur.as_ref());
                cur = Some(RawJson::literal(&format_js_string(&s.to_lowercase())));
            }
            "UPPERCASE" => {
                let s = to_string_safe(cur.as_ref());
                cur = Some(RawJson::literal(&format_js_string(&s.to_uppercase())));
            }
            "IF_BLANK" => {
                let replacement = step
                    .args
                    .as_ref()
                    .and_then(|a| a.get("replacement"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| TransformError::Msg("IF_BLANK requires args.replacement: string".to_string()))?;
                let is_blank = match &cur {
                    None => true,
                    Some(v) if v.is_null() => true,
                    Some(v) if v.kind() == JsonKind::String => {
                        v.as_str() == "\"\""
                    }
                    _ => false,
                };
                if is_blank {
                    cur = Some(RawJson::literal(&format_js_string(replacement)));
                }
            }
            "DEFAULT" => {
                let args_obj = step
                    .args
                    .as_ref()
                    .and_then(|a| a.as_object())
                    .filter(|o| o.contains_key("value"))
                    .ok_or_else(|| TransformError::Msg("DEFAULT requires args.value".to_string()))?;
                if cur.is_none() {
                    let val = &args_obj["value"];
                    cur = Some(RawJson::literal(&val.to_string()));
                }
            }
            "PARSE_NUMBER" => {
                match &cur {
                    None => {
                        return Err(TransformError::Msg("PARSE_NUMBER: not a number — empty".to_string()));
                    }
                    Some(v) => match v.kind() {
                        JsonKind::Null | JsonKind::Object | JsonKind::Array => {
                            let label = to_string_safe(Some(v));
                            let shown = if label.is_empty() { "empty" } else { label.as_str() };
                            return Err(TransformError::Msg(format!("PARSE_NUMBER: not a number — {shown}")));
                        }
                        JsonKind::Number => {
                            let n = v.as_f64().unwrap_or(f64::NAN);
                            if n.is_nan() {
                                return Err(TransformError::Msg(format!("PARSE_NUMBER: not a number — {}", v.as_str())));
                            }
                            cur = Some(RawJson::literal(&format_js_number(n)));
                        }
                        JsonKind::Bool => {
                            let n = if v.as_bool() == Some(true) { 1.0 } else { 0.0 };
                            cur = Some(RawJson::literal(&format_js_number(n)));
                        }
                        JsonKind::String => {
                            let s = v
                                .decode_string_utf16()
                                .map(|u| String::from_utf16_lossy(&u))
                                .unwrap_or_default();
                            match parse_js_number_str(&s) {
                                Some(n) => {
                                    cur = Some(RawJson::literal(&format_js_number(n)));
                                }
                                None => {
                                    let shown = if s.is_empty() { "empty" } else { s.as_str() };
                                    return Err(TransformError::Msg(format!("PARSE_NUMBER: not a number — {shown}")));
                                }
                            }
                        }
                    },
                }
            }
            "REGEX_REPLACE" => {
                let s = to_string_safe(cur.as_ref());
                let pattern = step
                    .args
                    .as_ref()
                    .and_then(|a| a.get("pattern"))
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| TransformError::Msg("REGEX_REPLACE requires args.pattern: string".to_string()))?;
                let replacement = step
                    .args
                    .as_ref()
                    .and_then(|a| a.get("replacement"))
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| TransformError::Msg("REGEX_REPLACE requires args.replacement: string".to_string()))?;
                let flags = step
                    .args
                    .as_ref()
                    .and_then(|a| a.get("flags"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                if !flags.bytes().all(|b| matches!(b, b'g' | b'i' | b'm' | b's' | b'u' | b'y')) {
                    return Err(TransformError::Msg(format!(
                        "REGEX_REPLACE: invalid flags '{flags}' (allowed: g,i,m,s,u,y)"
                    )));
                }
                let is_global = flags.contains('g');
                let is_sticky = flags.contains('y');
                let mut re_flags = String::with_capacity(4);
                if flags.contains('i') {
                    re_flags.push('i');
                }
                if flags.contains('m') {
                    re_flags.push('m');
                }
                if flags.contains('s') {
                    re_flags.push('s');
                }
                if flags.contains('u') {
                    re_flags.push('u');
                }
                if pattern.len() <= 500 && replacement.len() <= 10_240 {
                    let re = Regex::with_flags(pattern, re_flags.as_str())
                        .map_err(|e| TransformError::Msg(format!("REGEX_REPLACE: invalid pattern '{pattern}': {e}")))?;
                    let mut out = String::with_capacity(s.len());
                    let mut last_end = 0usize;
                    if is_sticky {
                        let mut search_from = 0usize;
                        while search_from <= s.len() {
                            match re.find_from(&s, search_from).next() {
                                Some(m) if m.start() == search_from => {
                                    out.push_str(&s[last_end..m.start()]);
                                    out.push_str(&apply_js_substitution(&s, &m, replacement));
                                    last_end = m.end();
                                    if !is_global {
                                        break;
                                    }
                                    if m.start() == m.end() {
                                        if m.end() >= s.len() {
                                            break;
                                        }
                                        let ch = s[m.end()..].chars().next().unwrap();
                                        search_from = m.end() + ch.len_utf8();
                                    } else {
                                        search_from = m.end();
                                    }
                                }
                                _ => break,
                            }
                        }
                    } else if is_global {
                        for m in re.find_iter(&s) {
                            out.push_str(&s[last_end..m.start()]);
                            out.push_str(&apply_js_substitution(&s, &m, replacement));
                            last_end = m.end();
                        }
                    } else if let Some(m) = re.find(&s) {
                        out.push_str(&s[last_end..m.start()]);
                        out.push_str(&apply_js_substitution(&s, &m, replacement));
                        last_end = m.end();
                    }
                    out.push_str(&s[last_end..]);
                    if out.len() <= 10 * 1024 * 1024 {
                        let units: Vec<u16> = out.encode_utf16().collect();
                        cur = Some(RawJson::literal(&format_js_utf16_string(&units)));
                    } else {
                        return Err(TransformError::Msg("REGEX_REPLACE: produced output exceeds 10000000 bytes".to_string()));
                    }
                }
            }
            other => {
                return Err(TransformError::Msg(format!("applyBuiltin: unhandled op {other}")));
            }
        }
    }
    Ok(cur)
}
