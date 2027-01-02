use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use thiserror::Error;

use crate::memory_budget::MemoryLease;

pub const DEFAULT_MAX_DEPTH: usize = 512;
/// Detach a small sub-slice into its own buffer when the parent buffer is at least 64 KiB
/// and the retained slice is at most 1/4 of the parent's byte size.
pub const DETACH_MIN_BACKING_BYTES: usize = 64 * 1024;
pub const DETACH_RATIO: usize = 4;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RawJsonError {
    #[error("JSON nesting exceeds maximum depth ({0})")]
    MaxDepthExceeded(usize),
    #[error("invalid JSON at byte {pos}: {msg}")]
    Syntax { pos: usize, msg: &'static str },
    #[error("trailing content after JSON value at byte {0}")]
    Trailing(usize),
}

enum SliceIndex {
    Array(Vec<(usize, usize)>),
    Object(HashMap<Box<[u16]>, (usize, usize)>),
}

struct RawJsonBuf {
    text: String,
    lease: Option<MemoryLease>,
    cache: Mutex<SliceCache>,
}

#[derive(Default)]
struct SliceCache {
    seen_objects: HashSet<(usize, usize)>,
    indices: HashMap<(usize, usize), Arc<SliceIndex>>,
}

impl RawJsonBuf {
    fn new(text: String, lease: Option<MemoryLease>) -> Arc<Self> {
        Arc::new(Self {
            text,
            lease,
            cache: Mutex::new(SliceCache::default()),
        })
    }
}

/// Zero-copy slice into an immutable UTF-8 JSON buffer.
/// Stores NO `serde_json::Value` AST — keeping memory close to raw text size
/// (avoiding serde_json's ~9-11x expansion on ordinary records).
/// Small slices extracted from large buffers (>= 64 KiB, slice <= 1/4 backing)
/// are copied out via `detach_if_wasteful()` so parent buffers can be freed immediately.
#[derive(Clone)]
pub struct RawJson {
    buf: Arc<RawJsonBuf>,
    start: usize,
    end: usize,
}

impl RawJson {
    /// Validate a JSON text iteratively (no recursion; safe at any depth)
    /// and store it as an immutable shared buffer.
    pub fn parse(text: Arc<str>, max_depth: usize) -> Result<Self, RawJsonError> {
        let owned = text.to_string();
        Self::parse_with_lease(owned, max_depth, None)
    }

    /// Validate a JSON String with an optional `MemoryLease` attached to the backing buffer.
    pub fn parse_with_lease(text: String, max_depth: usize, lease: Option<MemoryLease>) -> Result<Self, RawJsonError> {
        let bytes = text.as_bytes();
        let (start, end) = scan_root(bytes, max_depth)?;
        Ok(Self { buf: RawJsonBuf::new(text, lease), start, end })
    }

    pub fn from_string(text: String, max_depth: usize) -> Result<Self, RawJsonError> {
        Self::parse_with_lease(text, max_depth, None)
    }

    /// The value, with the rules of `parse_json_value_js`.
    pub fn to_value(&self) -> serde_json::Value {
        parse_checked(self.as_str()).unwrap_or_default()
    }
}

/// Strictly iterative JSON depth check and parse capped at `max_depth`.
/// Rejects nesting > `max_depth` with `RawJsonError::MaxDepthExceeded(max_depth)` before
/// invoking `serde_json`, preventing stack overflows on JSON 100,000 levels deep while
/// cleanly accepting depths 129..=`max_depth`.
pub fn parse_json_value_bounded(
    raw: &str,
    max_depth: usize,
) -> Result<serde_json::Value, RawJsonError> {
    let bytes = raw.as_bytes();
    let (start, end) = scan_root(bytes, max_depth)?;
    parse_checked(&raw[start..end])
}

/// For a JSON text whose levels have been counted.
fn parse_checked(json: &str) -> Result<serde_json::Value, RawJsonError> {
    let parse = |json: &str| {
        let mut de = serde_json::Deserializer::from_str(json);
        de.disable_recursion_limit();
        serde::Deserialize::deserialize(&mut de)
    };
    parse(json).or_else(|_| parse(&rewrite_for_value(json))).map_err(|e: serde_json::Error| RawJsonError::Syntax {
        pos: e.column().saturating_sub(1),
        msg: "invalid JSON value",
    })
}

/// Iterative (zero-recursion) depth check over an already-constructed `serde_json::Value`.
pub fn check_value_depth(value: &serde_json::Value, max_depth: usize) -> Result<(), RawJsonError> {
    let mut stack: Vec<(&serde_json::Value, usize)> = Vec::new();
    match value {
        serde_json::Value::Object(_) | serde_json::Value::Array(_) => stack.push((value, 1)),
        _ => return Ok(()),
    }
    while let Some((cur, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(RawJsonError::MaxDepthExceeded(max_depth));
        }
        match cur {
            serde_json::Value::Object(map) => {
                for v in map.values() {
                    if matches!(v, serde_json::Value::Object(_) | serde_json::Value::Array(_)) {
                        stack.push((v, depth + 1));
                    }
                }
            }
            serde_json::Value::Array(arr) => {
                for v in arr {
                    if matches!(v, serde_json::Value::Object(_) | serde_json::Value::Array(_)) {
                        stack.push((v, depth + 1));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

impl RawJson {

    fn from_buf_slice(buf: Arc<RawJsonBuf>, start: usize, end: usize) -> Self {
        Self { buf, start, end }
    }

    /// Create a canonical small JSON literal (e.g. "null", "true", "0").
    pub fn literal(s: &str) -> Self {
        let owned = s.to_string();
        let len = owned.len();
        Self { buf: RawJsonBuf::new(owned, None), start: 0, end: len }
    }

    pub fn as_str(&self) -> &str {
        &self.buf.text[self.start..self.end]
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf.text.as_bytes()[self.start..self.end]
    }

    pub fn byte_len(&self) -> usize {
        self.end - self.start
    }

    pub fn backing_len(&self) -> usize {
        self.buf.text.len()
    }

    /// Stable address of the shared backing buffer, for deduplicating kept-result byte counts.
    pub fn backing_ptr(&self) -> usize {
        Arc::as_ptr(&self.buf) as usize
    }

    pub fn has_budget_lease(&self) -> bool {
        self.buf.lease.is_some()
    }

    /// If this slice is small relative to a large backing buffer (>= 64 KiB and
    /// `slice_len * 4 <= backing_len`), copy it into its own compact buffer so the
    /// large parent buffer can be dropped immediately.
    pub fn detach_if_wasteful(self) -> Self {
        let backing = self.buf.text.len();
        let slice_len = self.end - self.start;
        if backing >= DETACH_MIN_BACKING_BYTES && slice_len.saturating_mul(DETACH_RATIO) <= backing {
            let copied = self.buf.text[self.start..self.end].to_string();
            let new_len = copied.len();
            let new_lease = self.buf.lease.as_ref().and_then(|l| l.try_fork_detached(new_len));
            return Self {
                buf: RawJsonBuf::new(copied, new_lease),
                start: 0,
                end: new_len,
            };
        }
        self
    }

    /// Attach a `MemoryLease` if this buffer does not already hold one (used when wrapping
    /// existing buffers into engine outputs).
    pub fn ensure_lease(self, budget: &Arc<crate::memory_budget::MemoryBudget>, run_id: u64) -> Result<Self, crate::memory_budget::MemoryBudgetError> {
        if self.buf.lease.is_some() {
            return Ok(self);
        }
        let s = self.detach_if_wasteful();
        if s.buf.lease.is_some() {
            return Ok(s);
        }
        let len = s.buf.text.len();
        let lease = budget.try_alloc(run_id, len)?;
        if s.start == 0 && s.end == len {
            let owned = match Arc::try_unwrap(s.buf) {
                Ok(b) => b.text,
                Err(b) => b.text.clone(),
            };
            Ok(Self {
                buf: RawJsonBuf::new(owned, Some(lease)),
                start: 0,
                end: len,
            })
        } else {
            let copied = s.buf.text[s.start..s.end].to_string();
            let clen = copied.len();
            let mut lease = lease;
            let _ = lease.resize(clen);
            Ok(Self {
                buf: RawJsonBuf::new(copied, Some(lease)),
                start: 0,
                end: clen,
            })
        }
    }

    pub fn kind(&self) -> JsonKind {
        match self.as_bytes().first().copied() {
            Some(b'{') => JsonKind::Object,
            Some(b'[') => JsonKind::Array,
            Some(b'"') => JsonKind::String,
            Some(b't') | Some(b'f') => JsonKind::Bool,
            Some(b'n') => JsonKind::Null,
            Some(b'-') | Some(b'0'..=b'9') => JsonKind::Number,
            _ => JsonKind::Null,
        }
    }

    pub fn is_null(&self) -> bool {
        self.as_bytes() == b"null"
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self.as_bytes() {
            b"true" => Some(true),
            b"false" => Some(false),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        if self.kind() != JsonKind::Number {
            return None;
        }
        self.as_str().parse::<f64>().ok()
    }

    pub fn decode_string(&self) -> Option<String> {
        if self.kind() != JsonKind::String {
            return None;
        }
        let units = decode_json_string_utf16(self.as_str()).ok()?;
        String::from_utf16(&units).ok()
    }

    /// Decode a JSON string into exact UTF-16 code units, preserving lone surrogates.
    pub fn decode_string_utf16(&self) -> Option<Vec<u16>> {
        if self.kind() != JsonKind::String {
            return None;
        }
        decode_json_string_utf16(self.as_str()).ok()
    }

    /// Return canonical JS representation matching `JSON.stringify(JSON.parse(self.as_str()))`.
    pub fn to_js_canonical_string(&self) -> Result<String, RawJsonError> {
        let mut out = String::with_capacity(self.byte_len());
        write_js_canonical_json(self, &mut out, 0)?;
        Ok(out)
    }

    /// Return a `RawJson` sub-slice for a single object key (last match matching JS
    /// `JSON.parse` duplicate-key semantics). Lazily builds an O(1) index on the second
    /// lookup of an object slice >= 512 bytes. Detaches small slices from large parents.
    pub fn get_field(&self, key: &str) -> Result<Option<RawJson>, RawJsonError> {
        self.get_field_raw(key).map(|opt| opt.map(RawJson::detach_if_wasteful))
    }

    /// Like `get_field`, but does NOT detach the slice (for tight inner traversals where
    /// the parent buffer stays alive).
    pub fn get_field_raw(&self, key: &str) -> Result<Option<RawJson>, RawJsonError> {
        if self.kind() != JsonKind::Object {
            return Ok(None);
        }
        let key_u16: Vec<u16> = key.encode_utf16().collect();
        let slice_key = (self.start, self.end);
        let mut need_build = false;
        let cached_opt = {
            let mut cache = self.buf.cache.lock().expect("rawjson cache lock");
            if let Some(idx) = cache.indices.get(&slice_key) {
                Some(Arc::clone(idx))
            } else {
                if self.byte_len() >= 512 && !cache.seen_objects.insert(slice_key) {
                    need_build = true;
                }
                None
            }
        };

        if let Some(idx) = cached_opt {
            if let SliceIndex::Object(ref map) = *idx {
                return Ok(map.get(key_u16.as_slice()).map(|&(s, e)| RawJson::from_buf_slice(Arc::clone(&self.buf), s, e)));
            }
        }

        if need_build {
            let mut map: HashMap<Box<[u16]>, (usize, usize)> = HashMap::new();
            let mut found = None;
            let mut iter = self.iter_object()?;
            while let Some((k, v)) = iter.next_entry_utf16()? {
                if k == key_u16 {
                    found = Some((v.start, v.end));
                }
                map.insert(k.into_boxed_slice(), (v.start, v.end));
            }
            let idx = Arc::new(SliceIndex::Object(map));
            self.buf.cache.lock().expect("rawjson cache lock").indices.insert(slice_key, idx);
            return Ok(found.map(|(s, e)| RawJson::from_buf_slice(Arc::clone(&self.buf), s, e)));
        }

        let mut found = None;
        let mut iter = self.iter_object()?;
        while let Some((k, v)) = iter.next_entry_utf16()? {
            if k == key_u16 {
                found = Some(v);
            }
        }
        Ok(found)
    }

    /// Return a `RawJson` element at array index `idx`. Lazily builds an O(1) offset table
    /// once `idx >= 8` (eliminates quadratic `items[n]` loops). Detaches small slices.
    pub fn get_index(&self, idx: usize) -> Result<Option<RawJson>, RawJsonError> {
        self.get_index_raw(idx).map(|opt| opt.map(RawJson::detach_if_wasteful))
    }

    /// Like `get_index`, without detaching from the parent buffer.
    pub fn get_index_raw(&self, idx: usize) -> Result<Option<RawJson>, RawJsonError> {
        if self.kind() != JsonKind::Array {
            return Ok(None);
        }
        let slice_key = (self.start, self.end);
        let cached = self
            .buf
            .cache
            .lock()
            .expect("rawjson cache lock")
            .indices
            .get(&slice_key)
            .cloned();
        if let Some(c) = cached {
            if let SliceIndex::Array(ref offsets) = *c {
                return Ok(offsets.get(idx).map(|&(s, e)| RawJson::from_buf_slice(Arc::clone(&self.buf), s, e)));
            }
        }

        if idx < 8 {
            let mut it = self.iter_array()?;
            let mut i = 0;
            while let Some(item) = it.next_item()? {
                if i == idx {
                    return Ok(Some(item));
                }
                i += 1;
            }
            return Ok(None);
        }

        let mut offsets: Vec<(usize, usize)> = Vec::new();
        let mut it = self.iter_array()?;
        while let Some(item) = it.next_item()? {
            offsets.push((item.start, item.end));
        }
        let found = offsets.get(idx).copied();
        let arr_idx = Arc::new(SliceIndex::Array(offsets));
        self.buf
            .cache
            .lock()
            .expect("rawjson cache lock")
            .indices
            .insert(slice_key, arr_idx);
        Ok(found.map(|(s, e)| RawJson::from_buf_slice(Arc::clone(&self.buf), s, e)))
    }

    /// Extract a nested path such as `"user.email"`, `"items[0].name"`, or `"$.rows[2].id"`.
    pub fn get_path(&self, path: &str) -> Result<Option<RawJson>, RawJsonError> {
        let trimmed = path.strip_prefix("$.").or_else(|| path.strip_prefix('$')).unwrap_or(path);
        if trimmed.is_empty() {
            return Ok(Some(self.clone()));
        }
        let mut cur = self.clone();
        for seg in parse_path_segments(trimmed) {
            match seg {
                PathSeg::Key(k) => match cur.get_field_raw(k)? {
                    Some(next) => cur = next,
                    None => return Ok(None),
                },
                PathSeg::Index(idx) => match cur.get_index_raw(idx)? {
                    Some(next) => cur = next,
                    None => return Ok(None),
                },
            }
        }
        Ok(Some(cur.detach_if_wasteful()))
    }

    /// Streaming zero-copy iterator over JSON array items.
    pub fn iter_array(&self) -> Result<ArrayIter, RawJsonError> {
        if self.kind() != JsonKind::Array {
            return Err(RawJsonError::Syntax { pos: self.start, msg: "expected array" });
        }
        let bytes = self.buf.text.as_bytes();
        let pos = skip_ws(bytes, self.start + 1, self.end);
        Ok(ArrayIter {
            buf: Arc::clone(&self.buf),
            pos,
            end: self.end,
            done: pos < self.end && bytes[pos] == b']',
            first: true,
        })
    }

    /// Streaming zero-copy iterator over JSON object entries.
    pub fn iter_object(&self) -> Result<ObjectIter, RawJsonError> {
        if self.kind() != JsonKind::Object {
            return Err(RawJsonError::Syntax { pos: self.start, msg: "expected object" });
        }
        let bytes = self.buf.text.as_bytes();
        let pos = skip_ws(bytes, self.start + 1, self.end);
        Ok(ObjectIter {
            buf: Arc::clone(&self.buf),
            pos,
            end: self.end,
            done: pos < self.end && bytes[pos] == b'}',
            first: true,
        })
    }

    /// Count elements in an array without allocating a Vec.
    pub fn array_len(&self) -> Result<Option<usize>, RawJsonError> {
        if self.kind() != JsonKind::Array {
            return Ok(None);
        }
        let mut it = self.iter_array()?;
        let mut count = 0usize;
        while it.next_item()?.is_some() {
            count += 1;
        }
        Ok(Some(count))
    }
}

impl fmt::Debug for RawJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.as_str();
        if s.len() > 120 {
            write!(f, "RawJson({} bytes)", s.len())
        } else {
            write!(f, "RawJson({s})")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonKind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

#[derive(Debug, Clone, Copy)]
enum PathSeg<'a> {
    Key(&'a str),
    Index(usize),
}

fn parse_path_segments(path: &str) -> Vec<PathSeg<'_>> {
    let mut segs = Vec::new();
    for part in path.split('.').filter(|s| !s.is_empty()) {
        let mut rest = part;
        if let Some(bracket) = rest.find('[') {
            if bracket > 0 {
                segs.push(PathSeg::Key(&rest[..bracket]));
            }
            rest = &rest[bracket..];
            while let Some(after_open) = rest.strip_prefix('[') {
                if let Some(close) = after_open.find(']') {
                    let inside = &after_open[..close];
                    if let Ok(idx) = inside.parse::<usize>() {
                        segs.push(PathSeg::Index(idx));
                    } else if !inside.is_empty() {
                        segs.push(PathSeg::Key(inside.trim_matches(|c| c == '"' || c == '\'')));
                    }
                    rest = &after_open[close + 1..];
                } else {
                    break;
                }
            }
        } else {
            segs.push(PathSeg::Key(rest));
        }
    }
    segs
}

pub struct ArrayIter {
    buf: Arc<RawJsonBuf>,
    pos: usize,
    end: usize,
    done: bool,
    first: bool,
}

impl ArrayIter {
    pub fn next_item(&mut self) -> Result<Option<RawJson>, RawJsonError> {
        if self.done {
            return Ok(None);
        }
        let bytes = self.buf.text.as_bytes();
        let mut p = skip_ws(bytes, self.pos, self.end);
        if !self.first {
            if p >= self.end {
                return Err(RawJsonError::Syntax { pos: p, msg: "unterminated array" });
            }
            if bytes[p] == b']' {
                self.done = true;
                return Ok(None);
            }
            if bytes[p] != b',' {
                return Err(RawJsonError::Syntax { pos: p, msg: "expected ',' or ']'" });
            }
            p = skip_ws(bytes, p + 1, self.end);
        }
        self.first = false;
        let val_start = p;
        let val_end = skip_value(bytes, val_start, self.end, DEFAULT_MAX_DEPTH)?;
        self.pos = skip_ws(bytes, val_end, self.end);
        if self.pos < self.end && bytes[self.pos] == b']' {
            self.done = true;
        }
        Ok(Some(RawJson::from_buf_slice(Arc::clone(&self.buf), val_start, val_end)))
    }
}

pub struct ObjectIter {
    buf: Arc<RawJsonBuf>,
    pos: usize,
    end: usize,
    done: bool,
    first: bool,
}

impl ObjectIter {
    pub fn next_entry_utf16(&mut self) -> Result<Option<(Vec<u16>, RawJson)>, RawJsonError> {
        if self.done {
            return Ok(None);
        }
        let bytes = self.buf.text.as_bytes();
        let mut p = skip_ws(bytes, self.pos, self.end);
        if !self.first {
            if p >= self.end {
                return Err(RawJsonError::Syntax { pos: p, msg: "unterminated object" });
            }
            if bytes[p] == b'}' {
                self.done = true;
                return Ok(None);
            }
            if bytes[p] != b',' {
                return Err(RawJsonError::Syntax { pos: p, msg: "expected ',' or '}'" });
            }
            p = skip_ws(bytes, p + 1, self.end);
        }
        self.first = false;
        if p >= self.end || bytes[p] != b'"' {
            return Err(RawJsonError::Syntax { pos: p, msg: "expected object key string" });
        }
        let key_end = skip_string(bytes, p, self.end)?;
        let key = decode_json_string_utf16(&self.buf.text[p..key_end])?;
        p = skip_ws(bytes, key_end, self.end);
        if p >= self.end || bytes[p] != b':' {
            return Err(RawJsonError::Syntax { pos: p, msg: "expected ':'" });
        }
        p = skip_ws(bytes, p + 1, self.end);
        let val_start = p;
        let val_end = skip_value(bytes, val_start, self.end, DEFAULT_MAX_DEPTH)?;
        self.pos = skip_ws(bytes, val_end, self.end);
        if self.pos < self.end && bytes[self.pos] == b'}' {
            self.done = true;
        }
        Ok(Some((key, RawJson::from_buf_slice(Arc::clone(&self.buf), val_start, val_end))))
    }

    pub fn next_entry(&mut self) -> Result<Option<(String, RawJson)>, RawJsonError> {
        match self.next_entry_utf16()? {
            Some((k_u16, v)) => {
                let s = String::from_utf16_lossy(&k_u16);
                Ok(Some((s, v)))
            }
            None => Ok(None),
        }
    }
}

/// Decode a JSON string literal into exact UTF-16 code units, preserving lone surrogates.
pub fn decode_json_string_utf16(raw: &str) -> Result<Vec<u16>, RawJsonError> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return Err(RawJsonError::Syntax { pos: 0, msg: "invalid JSON string" });
    }
    let mut out = Vec::with_capacity(bytes.len() - 2);
    let mut i = 1;
    let end = bytes.len() - 1;
    while i < end {
        if bytes[i] == b'\\' {
            i += 1;
            if i >= end {
                return Err(RawJsonError::Syntax { pos: i, msg: "unterminated escape" });
            }
            match bytes[i] {
                b'"' => { out.push(b'"' as u16); i += 1; }
                b'\\' => { out.push(b'\\' as u16); i += 1; }
                b'/' => { out.push(b'/' as u16); i += 1; }
                b'b' => { out.push(0x0008); i += 1; }
                b'f' => { out.push(0x000c); i += 1; }
                b'n' => { out.push(b'\n' as u16); i += 1; }
                b'r' => { out.push(b'\r' as u16); i += 1; }
                b't' => { out.push(b'\t' as u16); i += 1; }
                b'u' => {
                    if i + 5 > end {
                        return Err(RawJsonError::Syntax { pos: i, msg: "short unicode escape" });
                    }
                    let hex_str = &raw[i + 1..i + 5];
                    let unit = u16::from_str_radix(hex_str, 16)
                        .map_err(|_| RawJsonError::Syntax { pos: i, msg: "invalid unicode escape" })?;
                    out.push(unit);
                    i += 5;
                }
                _ => return Err(RawJsonError::Syntax { pos: i, msg: "invalid escape" }),
            }
        } else {
            let ch = raw[i..end].chars().next().ok_or(RawJsonError::Syntax { pos: i, msg: "invalid utf-8" })?;
            let mut buf = [0u16; 2];
            out.extend_from_slice(ch.encode_utf16(&mut buf));
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

/// Serialize UTF-16 code units into a JSON string matching V8 `JSON.stringify`
/// (escaping lone surrogates as lowercase `\ud800`..`\udfff`).
pub fn format_js_utf16_string(units: &[u16]) -> String {
    let mut out = String::with_capacity(units.len() + 2);
    out.push('"');
    let mut i = 0;
    while i < units.len() {
        let u = units[i];
        match u {
            0x0022 => out.push_str(r#"\""#),
            0x005c => out.push_str(r#"\\"#),
            0x0008 => out.push_str(r#"\b"#),
            0x000c => out.push_str(r#"\f"#),
            0x000a => out.push_str(r#"\n"#),
            0x000d => out.push_str(r#"\r"#),
            0x0009 => out.push_str(r#"\t"#),
            0x0000..=0x001f => out.push_str(&format!(r#"\u{u:04x}"#)),
            0xd800..=0xdbff => {
                if i + 1 < units.len() && (0xdc00..=0xdfff).contains(&units[i + 1]) {
                    let pair = [u, units[i + 1]];
                    if let Ok(s) = String::from_utf16(&pair) {
                        out.push_str(&s);
                        i += 2;
                        continue;
                    }
                }
                out.push_str(&format!(r#"\u{u:04x}"#));
            }
            0xdc00..=0xdfff => {
                out.push_str(&format!(r#"\u{u:04x}"#));
            }
            _ => {
                if let Some(ch) = char::from_u32(u as u32) {
                    out.push(ch);
                } else {
                    out.push_str(&format!(r#"\u{u:04x}"#));
                }
            }
        }
        i += 1;
    }
    out.push('"');
    out
}

/// ECMA-262 array-index key check: canonical unsigned integer in `0..=4_294_967_294`.
fn parse_array_index_key(units: &[u16]) -> Option<u32> {
    if units.is_empty() || units.len() > 10 {
        return None;
    }
    if units.len() > 1 && units[0] == b'0' as u16 {
        return None;
    }
    let mut val: u64 = 0;
    for &u in units {
        if !(b'0' as u16..=b'9' as u16).contains(&u) {
            return None;
        }
        val = val * 10 + (u - b'0' as u16) as u64;
        if val >= 4_294_967_295 {
            return None;
        }
    }
    Some(val as u32)
}

/// Write canonical JSON matching `JSON.stringify(JSON.parse(...))`:
/// - Object keys: deduplicated keeping LAST value at FIRST insertion position;
///   array-index keys ascending first, then remaining string keys in insertion order.
/// - Numbers: IEEE-754 `f64` formatted via `ryu-js`.
/// - Strings: lone surrogates preserved as lowercase `\ud800`..`\udfff`.
pub fn write_js_canonical_json(val: &RawJson, out: &mut String, depth: usize) -> Result<(), RawJsonError> {
    CanonicalWriter { text: val.as_str(), at: 0, out }.value(depth)
}

/// Goes over the text once, however deep it is. The text was checked when it was parsed.
struct CanonicalWriter<'a> {
    text: &'a str,
    at: usize,
    out: &'a mut String,
}

impl<'a> CanonicalWriter<'a> {
    /// The next byte that is not white space.
    fn peek(&mut self) -> Result<u8, RawJsonError> {
        let bytes = self.text.as_bytes();
        self.at = skip_ws(bytes, self.at, bytes.len());
        bytes.get(self.at).copied().ok_or(RawJsonError::Syntax { pos: self.at, msg: "unexpected end" })
    }

    fn string(&mut self) -> Result<&'a str, RawJsonError> {
        let start = self.at;
        self.at = skip_string(self.text.as_bytes(), start, self.text.len())?;
        let text = self.text;
        Ok(&text[start..self.at])
    }

    fn value(&mut self, depth: usize) -> Result<(), RawJsonError> {
        if depth > DEFAULT_MAX_DEPTH {
            return Err(RawJsonError::MaxDepthExceeded(DEFAULT_MAX_DEPTH));
        }
        match self.peek()? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => {
                let literal = self.string()?;
                if literal.contains('\\') {
                    self.out.push_str(&format_js_utf16_string(&decode_json_string_utf16(literal)?));
                } else {
                    self.out.push_str(literal);
                }
                Ok(())
            }
            first @ (b't' | b'f' | b'n') => {
                let word = match first {
                    b't' => "true",
                    b'f' => "false",
                    _ => "null",
                };
                self.out.push_str(word);
                self.at += word.len();
                Ok(())
            }
            _ => {
                let start = self.at;
                self.at = skip_number(self.text.as_bytes(), start, self.text.len())?;
                let number = self.text[start..self.at].parse().unwrap_or(f64::NAN);
                self.out.push_str(&crate::hash::format_js_number(number));
                Ok(())
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<(), RawJsonError> {
        self.out.push('[');
        self.at += 1;
        loop {
            match self.peek()? {
                b']' => break,
                b',' => {
                    self.out.push(',');
                    self.at += 1;
                }
                _ => self.value(depth + 1)?,
            }
        }
        self.out.push(']');
        self.at += 1;
        Ok(())
    }

    fn object(&mut self, depth: usize) -> Result<(), RawJsonError> {
        self.out.push('{');
        self.at += 1;
        let start = self.out.len();
        // Where each member is in `out`, and its key if that is a number.
        let mut members: Vec<(Option<u32>, std::ops::Range<usize>)> = Vec::new();
        let mut known: HashMap<Vec<u16>, usize> = HashMap::new();
        let mut is_in_order = true;
        loop {
            match self.peek()? {
                b'}' => break,
                b',' => {
                    self.at += 1;
                    continue;
                }
                _ => {}
            }
            let key = decode_json_string_utf16(self.string()?)?;
            // The colon.
            self.peek()?;
            self.at += 1;
            if !members.is_empty() {
                self.out.push(',');
            }
            let from = self.out.len();
            self.out.push_str(&format_js_utf16_string(&key));
            self.out.push(':');
            self.value(depth + 1)?;
            let place = from..self.out.len();
            if let Some(&earlier) = known.get(&key) {
                members[earlier].1 = place;
                is_in_order = false;
            } else {
                let index = parse_array_index_key(&key);
                let before = members.last().map(|(index, _)| *index);
                is_in_order &= index.is_none() || before.is_none_or(|before| before.is_some_and(|before| Some(before) < index));
                known.insert(key, members.len());
                members.push((index, place));
            }
        }
        if !is_in_order {
            members.sort_by_key(|(index, _)| (index.is_none(), *index));
            let sorted = members.into_iter().map(|(_, place)| &self.out[place]).collect::<Vec<_>>().join(",");
            self.out.truncate(start);
            self.out.push_str(&sorted);
        }
        self.out.push('}');
        self.at += 1;
        Ok(())
    }
}

#[inline]
fn skip_ws(bytes: &[u8], mut p: usize, end: usize) -> usize {
    while p < end && matches!(bytes[p], b' ' | b'\t' | b'\r' | b'\n') {
        p += 1;
    }
    p
}

fn scan_root(bytes: &[u8], max_depth: usize) -> Result<(usize, usize), RawJsonError> {
    let start = skip_ws(bytes, 0, bytes.len());
    if start >= bytes.len() {
        return Err(RawJsonError::Syntax { pos: start, msg: "empty JSON input" });
    }
    let end = skip_value(bytes, start, bytes.len(), max_depth)?;
    let tail = skip_ws(bytes, end, bytes.len());
    if tail != bytes.len() {
        return Err(RawJsonError::Trailing(tail));
    }
    Ok((start, end))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Container {
    Object { expect_key: bool, need_colon: bool, need_value: bool, need_comma_or_end: bool },
    Array { need_value: bool, need_comma_or_end: bool },
}

/// Strictly iterative JSON validator & span finder — zero recursion.
fn skip_value(bytes: &[u8], start: usize, end: usize, max_depth: usize) -> Result<usize, RawJsonError> {
    let mut stack: Vec<Container> = Vec::new();
    let mut p = skip_ws(bytes, start, end);

    loop {
        if p >= end {
            return Err(RawJsonError::Syntax { pos: p, msg: "unexpected end of JSON" });
        }

        // If inside an object/array, consume structural framing first.
        if let Some(top) = stack.last_mut() {
            match top {
                Container::Object { expect_key, need_colon, need_value, need_comma_or_end } => {
                    if *need_comma_or_end {
                        match bytes[p] {
                            b'}' => {
                                stack.pop();
                                p = skip_ws(bytes, p + 1, end);
                                if stack.is_empty() {
                                    return Ok(trim_trailing_ws(bytes, start, p));
                                }
                                mark_parent_got_value(&mut stack);
                                continue;
                            }
                            b',' => {
                                *need_comma_or_end = false;
                                *expect_key = true;
                                p = skip_ws(bytes, p + 1, end);
                                continue;
                            }
                            _ => return Err(RawJsonError::Syntax { pos: p, msg: "expected ',' or '}'" }),
                        }
                    }
                    if *expect_key {
                        if bytes[p] == b'}' && !*need_value {
                            // Empty object {}
                            if stack_object_just_opened(bytes, p) {
                                stack.pop();
                                p = skip_ws(bytes, p + 1, end);
                                if stack.is_empty() {
                                    return Ok(trim_trailing_ws(bytes, start, p));
                                }
                                mark_parent_got_value(&mut stack);
                                continue;
                            }
                        }
                        if bytes[p] != b'"' {
                            return Err(RawJsonError::Syntax { pos: p, msg: "expected string key" });
                        }
                        p = skip_string(bytes, p, end)?;
                        p = skip_ws(bytes, p, end);
                        *expect_key = false;
                        *need_colon = true;
                        continue;
                    }
                    if *need_colon {
                        if bytes[p] != b':' {
                            return Err(RawJsonError::Syntax { pos: p, msg: "expected ':'" });
                        }
                        p = skip_ws(bytes, p + 1, end);
                        *need_colon = false;
                        *need_value = true;
                        continue;
                    }
                    // need_value is true — fall through to parse value
                    *need_value = false;
                    *need_comma_or_end = true;
                }
                Container::Array { need_value, need_comma_or_end } => {
                    if *need_comma_or_end {
                        match bytes[p] {
                            b']' => {
                                stack.pop();
                                p = skip_ws(bytes, p + 1, end);
                                if stack.is_empty() {
                                    return Ok(trim_trailing_ws(bytes, start, p));
                                }
                                mark_parent_got_value(&mut stack);
                                continue;
                            }
                            b',' => {
                                *need_comma_or_end = false;
                                *need_value = true;
                                p = skip_ws(bytes, p + 1, end);
                                continue;
                            }
                            _ => return Err(RawJsonError::Syntax { pos: p, msg: "expected ',' or ']'" }),
                        }
                    }
                    if bytes[p] == b']' {
                        stack.pop();
                        p = skip_ws(bytes, p + 1, end);
                        if stack.is_empty() {
                            return Ok(trim_trailing_ws(bytes, start, p));
                        }
                        mark_parent_got_value(&mut stack);
                        continue;
                    }
                    *need_value = false;
                    *need_comma_or_end = true;
                }
            }
        }

        // Parse a JSON value at `p`.
        match bytes[p] {
            b'{' => {
                if stack.len() + 1 > max_depth {
                    return Err(RawJsonError::MaxDepthExceeded(max_depth));
                }
                p = skip_ws(bytes, p + 1, end);
                if p < end && bytes[p] == b'}' {
                    p += 1;
                    if stack.is_empty() {
                        return Ok(p);
                    }
                    p = skip_ws(bytes, p, end);
                    continue;
                }
                stack.push(Container::Object {
                    expect_key: true,
                    need_colon: false,
                    need_value: false,
                    need_comma_or_end: false,
                });
            }
            b'[' => {
                if stack.len() + 1 > max_depth {
                    return Err(RawJsonError::MaxDepthExceeded(max_depth));
                }
                p = skip_ws(bytes, p + 1, end);
                if p < end && bytes[p] == b']' {
                    p += 1;
                    if stack.is_empty() {
                        return Ok(p);
                    }
                    p = skip_ws(bytes, p, end);
                    continue;
                }
                stack.push(Container::Array {
                    need_value: true,
                    need_comma_or_end: false,
                });
            }
            b'"' => {
                p = skip_string(bytes, p, end)?;
                if stack.is_empty() {
                    return Ok(p);
                }
                p = skip_ws(bytes, p, end);
            }
            b't' => {
                if bytes[p..end].starts_with(b"true") {
                    p += 4;
                } else {
                    return Err(RawJsonError::Syntax { pos: p, msg: "invalid literal" });
                }
                if stack.is_empty() {
                    return Ok(p);
                }
                p = skip_ws(bytes, p, end);
            }
            b'f' => {
                if bytes[p..end].starts_with(b"false") {
                    p += 5;
                } else {
                    return Err(RawJsonError::Syntax { pos: p, msg: "invalid literal" });
                }
                if stack.is_empty() {
                    return Ok(p);
                }
                p = skip_ws(bytes, p, end);
            }
            b'n' => {
                if bytes[p..end].starts_with(b"null") {
                    p += 4;
                } else {
                    return Err(RawJsonError::Syntax { pos: p, msg: "invalid literal" });
                }
                if stack.is_empty() {
                    return Ok(p);
                }
                p = skip_ws(bytes, p, end);
            }
            b'-' | b'0'..=b'9' => {
                p = skip_number(bytes, p, end)?;
                if stack.is_empty() {
                    return Ok(p);
                }
                p = skip_ws(bytes, p, end);
            }
            _ => return Err(RawJsonError::Syntax { pos: p, msg: "unexpected character" }),
        }
    }
}

fn mark_parent_got_value(_stack: &mut [Container]) {}

fn stack_object_just_opened(bytes: &[u8], pos: usize) -> bool {
    let mut i = pos;
    while i > 0 {
        i -= 1;
        if !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            return bytes[i] == b'{';
        }
    }
    false
}

fn trim_trailing_ws(bytes: &[u8], start: usize, mut end: usize) -> usize {
    while end > start && matches!(bytes[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    end
}

fn skip_string(bytes: &[u8], start: usize, end: usize) -> Result<usize, RawJsonError> {
    let mut p = start + 1;
    while p < end {
        match bytes[p] {
            b'"' => return Ok(p + 1),
            b'\\' => {
                p += 1;
                if p >= end {
                    return Err(RawJsonError::Syntax { pos: p, msg: "unterminated escape" });
                }
                match bytes[p] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => p += 1,
                    b'u' => {
                        if p + 5 > end {
                            return Err(RawJsonError::Syntax { pos: p, msg: "short unicode escape" });
                        }
                        for &h in &bytes[p + 1..p + 5] {
                            if !h.is_ascii_hexdigit() {
                                return Err(RawJsonError::Syntax { pos: p, msg: "invalid unicode escape" });
                            }
                        }
                        p += 5;
                    }
                    _ => return Err(RawJsonError::Syntax { pos: p, msg: "invalid escape" }),
                }
            }
            0x00..=0x1f => return Err(RawJsonError::Syntax { pos: p, msg: "unescaped control char" }),
            _ => p += 1,
        }
    }
    Err(RawJsonError::Syntax { pos: end, msg: "unterminated string" })
}

fn skip_number(bytes: &[u8], start: usize, end: usize) -> Result<usize, RawJsonError> {
    let mut p = start;
    if p < end && bytes[p] == b'-' {
        p += 1;
    }
    if p >= end {
        return Err(RawJsonError::Syntax { pos: p, msg: "incomplete number" });
    }
    if bytes[p] == b'0' {
        p += 1;
    } else if bytes[p].is_ascii_digit() {
        while p < end && bytes[p].is_ascii_digit() {
            p += 1;
        }
    } else {
        return Err(RawJsonError::Syntax { pos: p, msg: "invalid number" });
    }
    if p < end && bytes[p] == b'.' {
        p += 1;
        if p >= end || !bytes[p].is_ascii_digit() {
            return Err(RawJsonError::Syntax { pos: p, msg: "invalid fraction" });
        }
        while p < end && bytes[p].is_ascii_digit() {
            p += 1;
        }
    }
    if p < end && matches!(bytes[p], b'e' | b'E') {
        p += 1;
        if p < end && matches!(bytes[p], b'+' | b'-') {
            p += 1;
        }
        if p >= end || !bytes[p].is_ascii_digit() {
            return Err(RawJsonError::Syntax { pos: p, msg: "invalid exponent" });
        }
        while p < end && bytes[p].is_ascii_digit() {
            p += 1;
        }
    }
    Ok(p)
}

/// Return true if `input` contains an unpaired JSON `\uD800..\uDFFF` escape sequence
/// (respecting `\\` pairs and valid high+low surrogate pairs).
pub fn has_unpaired_surrogate_in_json(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\\') {
            i += 2;
            continue;
        }
        if bytes[i] == b'\\' && i + 5 < bytes.len() && bytes[i + 1] == b'u' {
            if let Some(hex_str) = input.get(i + 2..i + 6) {
                if let Ok(unit) = u16::from_str_radix(hex_str, 16) {
                    if (0xD800..=0xDBFF).contains(&unit) {
                        if bytes.get(i + 6) == Some(&b'\\') && bytes.get(i + 7) == Some(&b'u') {
                            if let Some(lo_hex) = input.get(i + 8..i + 12) {
                                if let Ok(lo) = u16::from_str_radix(lo_hex, 16) {
                                    if (0xDC00..=0xDFFF).contains(&lo) {
                                        i += 12;
                                        continue;
                                    }
                                }
                            }
                        }
                        return true;
                    } else if (0xDC00..=0xDFFF).contains(&unit) {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// What `JSON.parse` accepts and a Rust value cannot hold: numbers beyond the range of `f64` (`1e400`) become `null`, as
/// `JSON.stringify` writes them, and half an emoji (`\ud83d` alone) becomes `\u{FFFD}`.
fn rewrite_for_value(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_string = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if let Some(unit) = surrogate_escape(bytes, i) {
                if unit < 0xDC00 && surrogate_escape(bytes, i + 6).is_some_and(|next| next >= 0xDC00) {
                    out.push_str(&input[i..i + 12]);
                    i += 12;
                } else {
                    out.push('\u{FFFD}');
                    i += 6;
                }
                continue;
            }
            if b == b'\\' && i + 1 < bytes.len() {
                let end = if i + 1 < bytes.len() {
                    let ch_len = input[i + 1..].chars().next().map(char::len_utf8).unwrap_or(1);
                    i + 1 + ch_len
                } else {
                    bytes.len()
                };
                out.push_str(&input[i..end]);
                i = end;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            let ch_len = input[i..].chars().next().map(char::len_utf8).unwrap_or(1);
            out.push_str(&input[i..i + ch_len]);
            i += ch_len;
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            if let Ok(end) = skip_number(bytes, i, bytes.len()) {
                let tok = &input[i..end];
                let maybe_overflow = tok.len() > 300 || tok.contains(['e', 'E']);
                if maybe_overflow {
                    if let Err(e) = serde_json::from_str::<serde_json::Value>(tok) {
                        if e.to_string().contains("number out of range") {
                            out.push_str("null");
                            i = end;
                            continue;
                        }
                    }
                }
                out.push_str(tok);
                i = end;
                continue;
            }
        }
        let ch_len = input[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&input[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// Half of a character that UTF-16 writes in two: the escape `\uD800` to `\uDFFF` at a place.
fn surrogate_escape(bytes: &[u8], at: usize) -> Option<u16> {
    let digits = bytes.get(at..at + 6)?.strip_prefix(b"\\u")?;
    let unit = digits.iter().try_fold(0u16, |unit, c| Some(unit << 4 | (*c as char).to_digit(16)? as u16))?;
    (0xD800..=0xDFFF).contains(&unit).then_some(unit)
}

/// `JSON.parse`, see `rewrite_for_value` for the two differences. More than `DEFAULT_MAX_DEPTH` levels are an error.
pub fn parse_json_value_js(input: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str(input).or_else(|error| parse_json_value_bounded(input, DEFAULT_MAX_DEPTH).map_err(|_| error.to_string()))
}

/// Parse UTF-8 JSON bytes into `serde_json::Value` with JS overflow semantics.
pub fn parse_json_slice_js(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    parse_json_value_js(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_fields_and_paths_without_ast() {
        let j = RawJson::from_string(
            r#"{"rows":[{"id":1,"name":"Ada"},{"id":2,"name":"Grace"}],"meta":{"total":2}}"#.into(),
            512,
        )
        .unwrap();
        assert_eq!(j.get_path("meta.total").unwrap().unwrap().as_f64(), Some(2.0));
        assert_eq!(j.get_path("$.rows[1].name").unwrap().unwrap().decode_string().as_deref(), Some("Grace"));
        assert_eq!(j.get_field("rows").unwrap().unwrap().array_len().unwrap(), Some(2));
    }

    #[test]
    fn rejects_deep_json_without_stack_overflow() {
        let depth = 20_000;
        let mut s = String::with_capacity(depth * 6 + 10);
        for _ in 0..depth {
            s.push_str("{\"a\":");
        }
        s.push('1');
        for _ in 0..depth {
            s.push('}');
        }
        let err = RawJson::from_string(s, 512).unwrap_err();
        assert_eq!(err, RawJsonError::MaxDepthExceeded(512));
    }

    #[test]
    fn rejects_trailing_garbage_and_invalid_utf8_escapes() {
        assert!(matches!(RawJson::from_string("123 456".into(), 64), Err(RawJsonError::Trailing(_))));
        assert!(matches!(RawJson::from_string(r#"{"a":"\x"}"#.into(), 64), Err(RawJsonError::Syntax { .. })));
    }

    #[test]
    fn parses_overflow_numbers_as_null_like_js() {
        let v = parse_json_value_js(r#"{"a":1e400,"b":1,"c":-1e400,"d":5e308,"s":"1e400","u":1e-400,"arr":[1e400,2]}"#).unwrap();
        assert_eq!(v["a"], serde_json::Value::Null);
        assert_eq!(v["b"], serde_json::json!(1));
        assert_eq!(v["c"], serde_json::Value::Null);
        assert_eq!(v["d"], serde_json::Value::Null);
        assert_eq!(v["s"], serde_json::json!("1e400"));
        assert_eq!(v["u"], serde_json::json!(0.0));
        assert_eq!(v["arr"], serde_json::json!([null, 2]));
        assert_eq!(parse_json_value_js("1e400").unwrap(), serde_json::Value::Null);
        assert_eq!(parse_json_value_js("1.7976931348623157e+308").unwrap(), serde_json::json!(f64::MAX));
        assert!(parse_json_value_js(r#"{"a":1e400,"b":}"#).is_err());
        assert_eq!(
            parse_json_value_js(r#"["\ud83d","a\uDC00\ud83d\ude00b","\ud83d\ud83d\ude00","\\ud83d","\ud83d\\"]"#).unwrap(),
            serde_json::json!(["\u{FFFD}", "a\u{FFFD}😀b", "\u{FFFD}😀", "\\ud83d", "\u{FFFD}\\"])
        );
        assert!(parse_json_value_js(&format!("{}1{}", "[".repeat(400), "]".repeat(400))).is_ok());
        assert!(parse_json_value_js(&"[".repeat(100_000)).is_err());
        let raw = RawJson::from_string(format!(r#"{{"cut":"a\ud83d","n":{}1{}}}"#, "[".repeat(300), "]".repeat(300)), 512).unwrap();
        assert_eq!(raw.to_value()["cut"], "a\u{FFFD}");
        assert!(raw.to_value()["n"][0][0].is_array());
    }

    #[test]
    fn detects_unpaired_surrogates_in_json() {
        assert!(has_unpaired_surrogate_in_json(r#"{"a":"\ud800"}"#));
        assert!(has_unpaired_surrogate_in_json(r#"{"a":"\uDC00"}"#));
        assert!(has_unpaired_surrogate_in_json(r#"{"a":"\ud83d\ud83d"}"#));
        assert!(!has_unpaired_surrogate_in_json(r#"{"a":"\ud83d\ude00"}"#));
        assert!(!has_unpaired_surrogate_in_json(r#"{"a":"\\ud800"}"#));
        assert!(!has_unpaired_surrogate_in_json(r#"{"a":"\u{10f400}"}"#));
    }
}
